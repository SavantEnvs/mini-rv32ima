// libFuzzer harness for mini-rv32ima's emulator core (MiniRV32IMAStep in mini-rv32ima/mini-rv32ima.h).
//
// The input is a guest RAM image, exactly what `mini-rv32ima -f <image>` loads: it is copied to the start
// of guest RAM (physical 0x80000000), the default DTB and the processor state are placed at the end of RAM
// as the CLI's main() does, and the interpreter runs it for a bounded number of instructions with the CLI's
// "-l" (time locked to the instruction counter) and "-p" (no sleep on WFI) behaviour.
//
// The MMIO / CSR hooks are the CLI's own (mini-rv32ima.c), with host-side output sent to /dev/null and the
// keyboard reporting "no key", so every input's run depends only on the input.
//
// State kept across inputs: the RAM buffer (fully re-initialised per input) and the /dev/null FILE*.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "default64mbdtc.h"

// 1 MiB of guest RAM (the CLI default of 64 MiB would be memset on every input).
#define HARNESS_RAM_SIZE (1024 * 1024)
// Instruction budget per input: HARNESS_FLIPS calls of 1024 instructions, like the CLI loop with "-c".
#define HARNESS_FLIPS 128
#define HARNESS_INSTRS_PER_FLIP 1024

static uint32_t ram_amt = HARNESS_RAM_SIZE;
static int fail_on_all_faults = 0;
static FILE *sink;

static uint32_t HandleException(uint32_t ir, uint32_t retval);
static uint32_t HandleControlStore(uint32_t addy, uint32_t val);
static uint32_t HandleControlLoad(uint32_t addy);
static void HandleOtherCSRWrite(uint8_t *image, uint16_t csrno, uint32_t value);
static int32_t HandleOtherCSRRead(uint8_t *image, uint16_t csrno);

// Same hook block as mini-rv32ima.c.
#define MINIRV32WARN(x...) fprintf(sink, x);
#define MINIRV32_DECORATE static
#define MINI_RV32_RAM_SIZE ram_amt
#define MINIRV32_IMPLEMENTATION
#define MINIRV32_POSTEXEC(pc, ir, retval) { if (retval > 0) { if (fail_on_all_faults) { fprintf(sink, "FAULT\n"); return 3; } else retval = HandleException(ir, retval); } }
#define MINIRV32_HANDLE_MEM_STORE_CONTROL(addy, val) if (HandleControlStore(addy, val)) return val;
#define MINIRV32_HANDLE_MEM_LOAD_CONTROL(addy, rval) rval = HandleControlLoad(addy);
#define MINIRV32_OTHERCSR_WRITE(csrno, value) HandleOtherCSRWrite(image, csrno, value);
#define MINIRV32_OTHERCSR_READ(csrno, value) value = HandleOtherCSRRead(image, csrno);

#include "mini-rv32ima.h"

static uint8_t *ram_image;
static struct MiniRV32IMAState *core;

// Keyboard: never a key pending (the CLI reads stdin here).
static int IsKBHit(void) { return 0; }
static int ReadKBByte(void) { return -1; }

static uint32_t HandleException(uint32_t ir, uint32_t code) {
  (void)ir;
  return code;
}

static uint32_t HandleControlStore(uint32_t addy, uint32_t val) {
  if (addy == 0x10000000) {  // UART data
    fprintf(sink, "%c", val);
  } else if (addy == 0x11004004) {  // CLNT
    core->timermatchh = val;
  } else if (addy == 0x11004000) {
    core->timermatchl = val;
  } else if (addy == 0x11100000) {  // SYSCON
    core->pc = core->pc + 4;
    return val;
  }
  return 0;
}

static uint32_t HandleControlLoad(uint32_t addy) {
  if (addy == 0x10000005)
    return 0x60 | IsKBHit();
  else if (addy == 0x10000000 && IsKBHit())
    return ReadKBByte();
  else if (addy == 0x1100bffc)
    return core->timerh;
  else if (addy == 0x1100bff8)
    return core->timerl;
  return 0;
}

static void HandleOtherCSRWrite(uint8_t *image, uint16_t csrno, uint32_t value) {
  if (csrno == 0x136) {
    fprintf(sink, "%d", value);
  }
  if (csrno == 0x137) {
    fprintf(sink, "%08x", value);
  } else if (csrno == 0x138) {  // print a NUL-terminated guest string, as the CLI does
    uint32_t ptrstart = value - MINIRV32_RAM_IMAGE_OFFSET;
    uint32_t ptrend = ptrstart;
    if (ptrstart >= ram_amt) fprintf(sink, "DEBUG PASSED INVALID PTR (%08x)\n", value);
    while (ptrend < ram_amt) {
      if (image[ptrend] == 0) break;
      ptrend++;
    }
    if (ptrend != ptrstart) fwrite(image + ptrstart, ptrend - ptrstart, 1, sink);
  } else if (csrno == 0x139) {
    fputc(value, sink);
  }
}

static int32_t HandleOtherCSRRead(uint8_t *image, uint16_t csrno) {
  (void)image;
  if (csrno == 0x140) {
    if (!IsKBHit()) return -1;
    return ReadKBByte();
  }
  return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  sink = fopen("/dev/null", "w");
  if (!sink) abort();
  ram_image = malloc(ram_amt);
  if (!ram_image) abort();
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  uint32_t dtb_ptr = ram_amt - sizeof(default64mbdtb) - sizeof(struct MiniRV32IMAState);
  // The CLI refuses an empty image (fread of 0 bytes fails) and an image that does not fit in RAM; the
  // image must also sit below the DTB + state the CLI places at the end of RAM.
  if (size == 0 || size > dtb_ptr) return -1;

  memset(ram_image, 0, ram_amt);
  memcpy(ram_image, data, size);
  memcpy(ram_image + dtb_ptr, default64mbdtb, sizeof(default64mbdtb));

  core = (struct MiniRV32IMAState *)(ram_image + ram_amt - sizeof(struct MiniRV32IMAState));
  core->pc = MINIRV32_RAM_IMAGE_OFFSET;
  core->regs[10] = 0x00;                                     // hart ID
  core->regs[11] = dtb_ptr + MINIRV32_RAM_IMAGE_OFFSET;      // DTB physical address
  core->extraflags |= 3;                                     // machine mode

  // Patch the RAM size into the default DTB, as main() does.
  uint32_t *dtb = (uint32_t *)(ram_image + dtb_ptr);
  if (dtb[0x13c / 4] == 0x00c0ff03) {
    uint32_t validram = dtb_ptr;
    dtb[0x13c / 4] = (validram >> 24) | (((validram >> 16) & 0xff) << 8) |
                     (((validram >> 8) & 0xff) << 16) | ((validram & 0xff) << 24);
  }

  // The CLI's run loop with "-l -p": elapsed time follows the cycle counter, WFI does not sleep.
  uint64_t lastTime = 0;
  for (int flip = 0; flip < HARNESS_FLIPS; flip++) {
    uint64_t *this_ccount = (uint64_t *)&core->cyclel;
    uint32_t elapsedUs = *this_ccount - lastTime;
    lastTime += elapsedUs;
    int ret = MiniRV32IMAStep(core, ram_image, 0, elapsedUs, HARNESS_INSTRS_PER_FLIP);
    if (ret == 0) continue;
    if (ret == 1) { *this_ccount += HARNESS_INSTRS_PER_FLIP; continue; }
    break;  // 3 (fault), 0x5555 (poweroff), 0x7777 (reboot: the CLI reloads the same image), other
  }
  return 0;
}
