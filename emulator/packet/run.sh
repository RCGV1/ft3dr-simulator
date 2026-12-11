#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
output="$(mktemp -d -t ft3dr-packet)"
trap 'unlink "$output/check" 2>/dev/null || true; rmdir "$output"' EXIT
clang -O2 -std=c11 -Wall -Wextra -I vendor/radiofoundry \
  check.c modem.c vendor/radiofoundry/aprs/*.c -o "$output/check"
"$output/check"
