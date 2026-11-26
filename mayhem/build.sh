#!/usr/bin/env bash
#
# mayhem/build.sh — build mini-rv32ima's fuzz harness and the CLI the functional oracle runs.
#
# The project is a single header (mini-rv32ima/mini-rv32ima.h, the emulator core) plus the CLI
# (mini-rv32ima/mini-rv32ima.c). Upstream's Makefile `all` also needs a riscv32 buildroot cross-compiler
# for a guest image, so the host files are compiled directly here. No dependencies; nothing is fetched.
#
# Outputs (mayhem/out/, gitignored, recreated on every run):
#   fuzz_mini_rv32ima_step             libFuzzer target (Mayhemfile_mini_rv32ima_step)
#   fuzz_mini_rv32ima_step-standalone  run-once reproducer
#   fuzz_mini_rv32ima_cli              libFuzzer target over the CLI's main() (Mayhemfile_mini_rv32ima_cli)
#   fuzz_mini_rv32ima_cli-standalone   run-once reproducer
#   mini-rv32ima                       the upstream CLI, NORMAL flags, run by mayhem/test.sh
set -euo pipefail

[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH

: "${SANITIZER_FLAGS=-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer}"
: "${DEBUG_FLAGS:=-g -gdwarf-3}"
: "${CC:=clang}" ; : "${CXX:=clang++}" ; : "${LIB_FUZZING_ENGINE:=-fsanitize=fuzzer}"
: "${MAYHEM_JOBS:=$(nproc)}"
: "${COVERAGE_FLAGS=}"
: "${SRC:=/mayhem}"
export SANITIZER_FLAGS DEBUG_FLAGS CC CXX LIB_FUZZING_ENGINE MAYHEM_JOBS COVERAGE_FLAGS

cd "$SRC"
OUT="$SRC/mayhem/out"
mkdir -p "$OUT"

# The core reads and writes guest RAM through type-punned, possibly unaligned pointers
# (`*(uint32_t*)(image + ofs)`, mini-rv32ima.h MINIRV32_LOAD4/STORE4 etc.): that is the emulator's
# memory bus by design and trips UBSan's `alignment` check on nearly every input. Only that one check
# is relaxed; the rest of UBSan and ASan stay on and halting.
RELAX="-fno-sanitize=alignment"
SAN=""
[ -n "$SANITIZER_FLAGS" ] && SAN="$SANITIZER_FLAGS $RELAX"

HARNESS="$SRC/mayhem/mini_rv32ima_step/fuzz_mini_rv32ima_step.c"
INC="-I$SRC/mini-rv32ima"

# 1+2) The core is header-only: it is compiled (instrumented) inside the harness TU.
$CXX $SAN $DEBUG_FLAGS -c "$SRC/mayhem/lsan_off.cc" -o "$OUT/lsan_off.o"
# Fuzzer: the harness TU (and with it the core) is compiled with the engine flag so it carries
# libFuzzer's coverage instrumentation.
$CC $SAN $DEBUG_FLAGS $LIB_FUZZING_ENGINE $INC "$HARNESS" "$OUT/lsan_off.o" -lstdc++ \
    -o "$OUT/fuzz_mini_rv32ima_step"
# Standalone reproducer: the same harness against the run-once driver, no libFuzzer runtime.
$CC $SAN $DEBUG_FLAGS $INC "$STANDALONE_FUZZ_MAIN" "$HARNESS" "$OUT/lsan_off.o" -lstdc++ \
    -o "$OUT/fuzz_mini_rv32ima_step-standalone"

# The CLI's main() (mini-rv32ima.c, renamed cli_main) is compiled, instrumented, inside its harness TU.
CLI_HARNESS="$SRC/mayhem/mini_rv32ima_cli/fuzz_mini_rv32ima_cli.c"
$CC $SAN $DEBUG_FLAGS $LIB_FUZZING_ENGINE $INC "$CLI_HARNESS" "$OUT/lsan_off.o" -lstdc++ -lm \
    -o "$OUT/fuzz_mini_rv32ima_cli"
$CC $SAN $DEBUG_FLAGS $INC "$STANDALONE_FUZZ_MAIN" "$CLI_HARNESS" "$OUT/lsan_off.o" -lstdc++ -lm \
    -o "$OUT/fuzz_mini_rv32ima_cli-standalone"

# 3) The upstream CLI with normal flags (functional oracle for mayhem/test.sh).
$CC -O2 $COVERAGE_FLAGS $INC "$SRC/mini-rv32ima/mini-rv32ima.c" -o "$OUT/mini-rv32ima" -lm
