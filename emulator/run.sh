#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")/.."
root="$PWD"
if [[ -n "${JAVA_HOME_FT3DR:-}" ]]; then export JAVA_HOME="$JAVA_HOME_FT3DR"; fi
main="${FT3DR_MAIN:-$root/decoded/MAIN.bin}"
sub="${FT3DR_SUB:-$root/decoded/SUB.bin}"
if [[ ! -r "$main" || ! -r "$sub" ]]; then
    printf '%s\n' 'Set FT3DR_MAIN and FT3DR_SUB to your local FT3DR flash images.' >&2
    exit 66
fi
if [[ -n "${GHIDRA_HOME:-}" ]]; then
    headless="$GHIDRA_HOME/support/analyzeHeadless"
else
    headless=$(command -v analyzeHeadless || true)
fi
if [[ -z "$headless" || ! -x "$headless" ]]; then
    printf '%s\n' 'Set GHIDRA_HOME to Ghidra with the H8 and RX processor extensions installed.' >&2
    exit 69
fi
if [[ -d "$root/ghidra/config" && -z "${XDG_CONFIG_HOME:-}" ]]; then export XDG_CONFIG_HOME="$root/ghidra/config"; fi
if [[ -d "$root/ghidra/cache" && -z "${XDG_CACHE_HOME:-}" ]]; then export XDG_CACHE_HOME="$root/ghidra/cache"; fi
runtime="$(mktemp -d "${TMPDIR:-/tmp}/ft3dr-runtime.XXXXXXXX")"
trap 'rmdir -- "$runtime" 2>/dev/null || true' EXIT
trace="${FT3DR_TRACE:-$root/.local/trace.txt}"
mkdir -p "$(dirname "$trace")"
"$headless" "$runtime" Runtime -deleteProject -noanalysis -scriptPath "$root/emulator" \
    -preScript RunFt3dr.java "$main" "$sub" "${1:-100000}" "$trace" \
    "${FT3DR_EVENTS:-}" "${FT3DR_LIVE:-}" "${FT3DR_EEPROM:-}" \
    "${FT3DR_BLUETOOTH_PROBE:-}" "${FT3DR_SUPPLY:-}"
