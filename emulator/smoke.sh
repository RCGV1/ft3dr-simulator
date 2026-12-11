#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
export FT3DR_TRACE="$(mktemp "${TMPDIR:-/tmp}/ft3dr-smoke.XXXXXXXX")"
./emulator/run.sh "${FT3DR_SMOKE_STEPS:-6500000}"
grep -Eq '^MAIN .*reset=' "$FT3DR_TRACE"
grep -Eq '^SUB .*reset=' "$FT3DR_TRACE"
grep -q '^MAIN SHA-256 ' "$FT3DR_TRACE"
grep -q '^SUB SHA-256 ' "$FT3DR_TRACE"
if grep -q 'stopped:' "$FT3DR_TRACE"; then
    cat "$FT3DR_TRACE" >&2
    exit 1
fi
printf 'PASS: both images verified and advanced from reset. Trace: %s\n' "$FT3DR_TRACE"
