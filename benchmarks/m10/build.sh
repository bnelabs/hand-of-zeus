#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:-$(mktemp -d "${TMPDIR:-/tmp}/hoz-m10.XXXXXXXX")}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

c_options=(-O2 -fno-vectorize -fno-slp-vectorize)
xcrun clang "${c_options[@]}" -arch arm64 -fno-optimize-sibling-calls "$here/fixture.c" -o "$output/arm64"
xcrun clang "${c_options[@]}" -arch arm64 "$here/fixture.c" -o "$output/arm64-tail"
xcrun clang "${c_options[@]}" -arch arm64 -DRENAME_FINGERPRINT "$here/fixture.c" -o "$output/arm64-renamed"
xcrun strip -x -o "$output/arm64-stripped" "$output/arm64-renamed"
xcrun clang "${c_options[@]}" -arch x86_64 -fno-optimize-sibling-calls "$here/fixture.c" -o "$output/x86_64"
xcrun clang++ -std=c++17 -O2 -arch arm64 -fno-optimize-sibling-calls "$here/fixture.cpp" -o "$output/cpp-arm64"
xcrun clang++ -std=c++17 -O0 -arch arm64 "$here/fixture.cpp" -o "$output/cpp-arm64-O0"
xcrun clang -O2 -arch arm64 -fno-optimize-sibling-calls "$here/semantics.c" -o "$output/semantics-arm64"
xcrun clang -O2 -arch arm64 -fno-optimize-sibling-calls -mllvm -aarch64-min-jump-table-entries=2 "$here/semantics.c" -o "$output/semantics-arm64-table"
xcrun clang -O2 -arch x86_64 -fno-optimize-sibling-calls "$here/semantics.c" "$here/semantics-x86_64.s" -o "$output/semantics-x86_64"
xcrun clang "${c_options[@]}" -arch arm64 -fno-optimize-sibling-calls "$here/abi.c" -o "$output/abi-arm64"
xcrun clang "${c_options[@]}" -arch x86_64 -fno-optimize-sibling-calls "$here/abi.c" -o "$output/abi-x86_64"

if [[ $(uname -m) == arm64 ]]; then
    for binary in arm64 arm64-tail arm64-renamed arm64-stripped cpp-arm64 cpp-arm64-O0 semantics-arm64 semantics-arm64-table abi-arm64; do
        "$output/$binary"
    done
fi
printf '%s\n' "$output"
