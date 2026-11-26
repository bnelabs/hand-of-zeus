#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_native_quality.sh output-directory [ld.lld]}
linker=${2:-}
compiler=${M10_CLANG:-clang}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

sources=("$here/native_quality.c" "$here/native_quality_main.c")
for architecture in arm64 x86_64; do
    "$compiler" -arch "$architecture" -O2 -fno-optimize-sibling-calls -fno-vectorize -fno-slp-vectorize \
        "${sources[@]}" -o "$output/quality-$architecture"
done
if [[ -n "$linker" ]]; then
    for mode in dwarf line-tables; do
        debug=-g
        if [[ $mode == line-tables ]]; then
            debug=-gline-tables-only
        fi
        for source in "${sources[@]}"; do
            object="$output/$(basename "$source" .c)-$mode.o"
            "$compiler" --target=x86_64-unknown-linux-gnu -O2 -fno-optimize-sibling-calls -fno-stack-protector \
                -ffreestanding -gdwarf-4 "$debug" -c "$source" -o "$object"
        done
        "$linker" -e main -o "$output/quality-elf-$mode" \
            "$output/native_quality-$mode.o" "$output/native_quality_main-$mode.o"
    done
fi
