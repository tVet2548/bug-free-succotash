#!/usr/bin/env bash
# The static sample's minimal Mach-O wrapper has no __LINKEDIT.
# Use the Darwin linker for a main image intended for real dyld.
set -euo pipefail
destination=${1:?Pass the destination Mach-O path}
scratch=$(mktemp -d)
trap 'rm -rf -- "$scratch"' EXIT
"${CLANG:-clang}" -target arm64-apple-ios11.4.1 -c tools/relict-dyld-main.S -o "$scratch/main.o"
"${LD64_LLD:-ld64.lld}" -arch arm64 -platform_version ios 11.4.1 11.4.1 \
    -e _start -o "$destination" "$scratch/main.o"
