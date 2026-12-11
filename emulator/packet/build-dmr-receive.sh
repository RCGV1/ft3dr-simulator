#!/bin/sh
set -eu
here=$(CDPATH= cd -- "$(dirname "$0")" && pwd)
source=$1
output=$2
core="$source/core"
cc -std=c11 -O2 -Wall -Wextra -dynamiclib -I"$source/hal" -I"$core" \
    "$here/dmr-receive.c" "$core/air/air_softmodem.c" "$core/dmr/fec/dmrFec.c" \
    "$core/dmr/dmrData.c" -o "$output"
