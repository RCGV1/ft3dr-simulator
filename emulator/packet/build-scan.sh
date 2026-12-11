#!/usr/bin/env bash
set -euo pipefail
cd "$(dirname "$0")"
clang -O2 -std=c11 -Wall -Wextra -dynamiclib -DCONFIG_SCAN=1 -I vendor/radiofoundry \
    scan-backend.c vendor/radiofoundry/radio/scan.c -o "${1:?output library path required}"
