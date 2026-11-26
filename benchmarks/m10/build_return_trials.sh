#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_return_trials.sh output-directory [ld.lld]}
linker=${2:-}
compiler=${M10_CLANG:-clang}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)
sources=("$here/return_trials.c" "$here/return_trials_main.c")
for architecture in arm64 x86_64; do
    "$compiler" -arch "$architecture" -O2 -fno-optimize-sibling-calls "${sources[@]}" -o "$output/return-trials-$architecture"
done
if [[ -n "$linker" ]]; then
    objects=()
    for source in "${sources[@]}"; do
        object="$output/$(basename "$source" .c).o"
        "$compiler" --target=x86_64-unknown-linux-gnu -O2 -fno-optimize-sibling-calls \
            -fno-stack-protector -ffreestanding -c "$source" -o "$object"
        objects+=("$object")
    done
    "$linker" -e main -o "$output/return-trials-elf-x86_64" "${objects[@]}"
fi
