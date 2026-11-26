#!/usr/bin/env bash
#
# mayhem/test.sh — known-answer tests for the mini-rv32ima emulator (upstream ships no test suite).
#
# Each mayhem/tests/<name>.bin is a small hand-assembled RV32IMA guest image that computes values
# (ALU, M-extension incl. the INT32_MIN/-1 and divide-by-zero DIV/REM cases, a branch loop,
# loads/stores, UART MMIO, AMOs, CSRs), prints them through the emulator's debug CSRs (0x136 decimal,
# 0x137 hex, 0x139 char) and powers off via SYSCON. The upstream CLI built by build.sh runs it
# deterministically (-l: time locked to the instruction count, -p: no sleep) and its stdout must equal
# mayhem/tests/<name>.expected byte for byte.
set -uo pipefail
[ -n "${SOURCE_DATE_EPOCH:-}" ] || unset SOURCE_DATE_EPOCH
: "${SRC:=/mayhem}"
cd "$SRC"

emit_ctrf() {
  local tool="$1" passed="$2" failed="$3" skipped="${4:-0}" pending="${5:-0}" other="${6:-0}"
  local tests=$(( passed + failed + skipped + pending + other ))
  cat > "${CTRF_REPORT:-$SRC/ctrf-report.json}" <<JSON
{
  "results": {
    "tool": { "name": "$tool" },
    "summary": {
      "tests": $tests,
      "passed": $passed,
      "failed": $failed,
      "pending": $pending,
      "skipped": $skipped,
      "other": $other
    }
  }
}
JSON
  printf 'CTRF {"results":{"tool":{"name":"%s"},"summary":{"tests":%d,"passed":%d,"failed":%d,"pending":%d,"skipped":%d,"other":%d}}}\n' \
    "$tool" "$tests" "$passed" "$failed" "$pending" "$skipped" "$other"
  [ "$failed" -eq 0 ]
}

CLI="$SRC/mayhem/out/mini-rv32ima"
if [ ! -x "$CLI" ]; then
  echo "test.sh: $CLI missing — run mayhem/build.sh first" >&2
  emit_ctrf "known-answer" 0 1
  exit 1
fi

passed=0 failed=0
for img in "$SRC"/mayhem/tests/*.bin; do
  name=$(basename "$img" .bin)
  expected="$SRC/mayhem/tests/$name.expected"
  actual=$("$CLI" -f "$img" -c 100000 -l -p -m 0x100000 </dev/null 2>&1)
  if [ "$actual" == "$(cat "$expected")" ]; then
    echo "PASS $name"
    passed=$((passed + 1))
  else
    echo "FAIL $name: expected [$(cat "$expected")] got [$actual]"
    failed=$((failed + 1))
  fi
done
emit_ctrf "known-answer" "$passed" "$failed"
