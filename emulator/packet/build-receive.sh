#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
output="${1:?Specify an absolute output path for the receive library}"
clang -O2 -std=c11 -Wall -Wextra -dynamiclib -I vendor/radiofoundry \
    modem.c vendor/radiofoundry/aprs/*.c -o "$output"
