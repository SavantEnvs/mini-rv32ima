// libFuzzer harness for the mini-rv32ima CLI itself: upstream's main() in mini-rv32ima/mini-rv32ima.c,
// renamed cli_main and called with the files it reads written from the input.
//
// It runs
//     mini-rv32ima -m <ram> -c 65536 -l -p [-s] [-d] [-b <dtb>|-b disable] -f <image>
// so the image loader, the DTB file loader and its placement in RAM, the default-DTB RAM-size patch,
// the run loop, DumpState, the fault path, the CLI's MMIO/CSR hooks and its stdin keyboard (IsKBHit /
// ReadKBByte) are all upstream's code. -l (time locked to the instruction count), -p (no sleep on WFI)
// and the bounded -c make a run deterministic. The RAM size (-m) is one of 1 MiB, 64 KiB, 4 KiB or 2 KiB,
// never the 64 MiB default (a 64 MiB memset per input); the small sizes let a DTB file larger than RAM
// reach upstream's DTB placement (dtb_ptr = ram_amt - dtblen - sizeof(state) goes negative).
//
// Input layout:
//   byte 0        flags: bit0 -s (single step + DumpState per instruction), bit1 -d (fail on all faults),
//                 bits2-3 DTB: 0 = built-in default, 1 = "-b disable", 2/3 = "-b <file>",
//                 bits4-5 -m: 0 = 0x100000, 1 = 0x10000, 2 = 0x1000, 3 = 0x800 (all fit the 1.5 KiB default DTB)
//   byte 1        n = number of keyboard bytes the guest can read from stdin
//   n bytes       keyboard input (stdin is a pipe holding exactly these bytes, then EOF)
//   [DTB file only] 2 bytes little-endian dtb length d, then d bytes of DTB (clamped to what is left)
//   rest          the guest RAM image (the -f file)
//
// State kept across inputs, and why it is safe:
//   - the two scratch file paths (rewritten and truncated per input);
//   - stdout is /dev/null (the guest's console output is not part of the verdict);
//   - the CLI's file-scope globals are reset before each call (fail_on_all_faults, is_eofd, ram_amt via -m,
//     kernel_command_line stays NULL) and the RAM main() mallocs and never frees is freed after it returns;
//   - FILEs main() opens and does not close: upstream returns without fclose() on its -6/-7/-9 error paths
//     (image larger than -m, a failed or empty image fread, a failed or empty DTB fread). fopen/fclose in
//     mini-rv32ima.c go through a tracking wrapper, and any FILE still open when cli_main returns is closed,
//     so descriptors never accumulate across inputs;
//   - main() calls CaptureKeyboardInput() on every run, which does atexit(ResetKeyboardInput) and
//     signal(SIGINT, CtrlC). The atexit call is compiled out of the included file and the handler is
//     registered once in LLVMFuzzerInitialize instead, so the atexit list does not grow per input;
//     signal() is idempotent. Both only touch the terminal settings of fd 0, never input-dependent state.
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

// Every FILE the CLI opens, so the ones its error returns leave open can be closed after it returns.
#define MAX_TRACKED_FILES 8
static FILE *tracked_files[MAX_TRACKED_FILES];

static FILE *tracking_fopen(const char *path, const char *mode) {
  FILE *f = fopen(path, mode);
  if (!f) return f;
  for (int i = 0; i < MAX_TRACKED_FILES; i++) {
    if (!tracked_files[i]) {
      tracked_files[i] = f;
      return f;
    }
  }
  abort();  // main() never holds more than one FILE at a time; more is a harness bug.
}

static int tracking_fclose(FILE *f) {
  for (int i = 0; i < MAX_TRACKED_FILES; i++)
    if (tracked_files[i] == f) tracked_files[i] = 0;
  return fclose(f);
}

static void close_leftover_files(void) {
  for (int i = 0; i < MAX_TRACKED_FILES; i++) {
    if (tracked_files[i]) {
      fclose(tracked_files[i]);
      tracked_files[i] = 0;
    }
  }
}

#define main cli_main
#define fopen tracking_fopen
#define fclose tracking_fclose
#define atexit(fn) ((void)(fn), 0)
#include "mini-rv32ima.c"
#undef atexit
#undef fclose
#undef fopen
#undef main

static char image_path[4096];
static char dtb_path[4096];

static int make_scratch(char *out, size_t outlen, const char *tag) {
  const char *tmp = getenv("TMPDIR");
  if (!tmp || !tmp[0]) tmp = "/tmp";
  snprintf(out, outlen, "%s/mini-rv32ima-%s-XXXXXX", tmp, tag);
  int fd = mkstemp(out);
  if (fd < 0) return -1;
  close(fd);
  return 0;
}

static int write_file(const char *path, const uint8_t *data, size_t len) {
  FILE *f = fopen(path, "wb");
  if (!f) return -1;
  if (len && fwrite(data, 1, len, f) != len) {
    fclose(f);
    return -1;
  }
  return fclose(f);
}

// stdin becomes a pipe holding exactly the keyboard bytes, so FIONREAD reports them and, once drained,
// the CLI's write(0, 0, 0) probe fails on the read end and it sees EOF.
static int set_stdin(const uint8_t *kb, size_t n) {
  int p[2];
  if (pipe(p) != 0) return -1;
  if (n && write(p[1], kb, n) != (ssize_t)n) {
    close(p[0]);
    close(p[1]);
    return -1;
  }
  close(p[1]);
  if (dup2(p[0], 0) < 0) {
    close(p[0]);
    return -1;
  }
  close(p[0]);
  return 0;
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
  (void)argc;
  (void)argv;
  if (make_scratch(image_path, sizeof(image_path), "image") != 0 ||
      make_scratch(dtb_path, sizeof(dtb_path), "dtb") != 0) {
    perror("mkstemp");
    abort();
  }
  if (!freopen("/dev/null", "w", stdout)) {
    perror("freopen");
    abort();
  }
  atexit(ResetKeyboardInput);  // once, instead of once per input (see the header)
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
  if (size < 2) return -1;
  uint8_t flags = data[0];
  size_t nkb = data[1];
  data += 2;
  size -= 2;
  if (nkb > size) nkb = size;
  const uint8_t *kb = data;
  data += nkb;
  size -= nkb;

  static const char *const ram_sizes[4] = {"0x100000", "0x10000", "0x1000", "0x800"};
  int dtb_mode = (flags >> 2) & 3;
  if (dtb_mode >= 2) {
    if (size < 2) return -1;
    size_t dlen = (size_t)data[0] | ((size_t)data[1] << 8);
    data += 2;
    size -= 2;
    if (dlen > size) dlen = size;
    if (write_file(dtb_path, data, dlen) != 0) abort();
    data += dlen;
    size -= dlen;
  }
  if (write_file(image_path, data, size) != 0) abort();
  if (set_stdin(kb, nkb) != 0) abort();

  char *argv[16];
  int argc = 0;
  argv[argc++] = "mini-rv32ima";
  argv[argc++] = "-m";
  argv[argc++] = (char *)ram_sizes[(flags >> 4) & 3];
  argv[argc++] = "-c";
  argv[argc++] = "65536";
  argv[argc++] = "-l";
  argv[argc++] = "-p";
  if (flags & 1) argv[argc++] = "-s";
  if (flags & 2) argv[argc++] = "-d";
  if (dtb_mode == 1) {
    argv[argc++] = "-b";
    argv[argc++] = "disable";
  } else if (dtb_mode >= 2) {
    argv[argc++] = "-b";
    argv[argc++] = dtb_path;
  }
  argv[argc++] = "-f";
  argv[argc++] = image_path;
  argv[argc] = NULL;

  // Reset the CLI's file-scope state so this run depends only on this input.
  fail_on_all_faults = 0;
  is_eofd = 0;
  kernel_command_line = 0;
  ram_amt = 64 * 1024 * 1024;
  ram_image = 0;
  core = 0;

  cli_main(argc, argv);
  fflush(stdout);
  close_leftover_files();

  free(ram_image);
  ram_image = 0;
  core = 0;
  return 0;
}
