#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_milestone.sh output-directory [lld-link] [ld.lld]}
linker=${2:-lld-link}
elf_linker=${3:-ld.lld}
compiler=${M10_CLANG:-clang}
cpp=${M10_CLANGXX:-clang++}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

bash "$here/build_windows_loader.sh" "$output/loader" "$linker"
bash "$here/build_windows_seh_hardware.sh" "$output/hardware" "$linker"
bash "$here/build_windows_cpp_images.sh" "$output/copy" "$linker"

for variant in x86_64 padded; do
    padding=-UPADDED
    if [[ "$variant" == padded ]]; then padding=-DPADDED; fi
    "$compiler" -arch x86_64 -x assembler-with-cpp "$padding" \
        -c "$here/milestone-x86_64.s" -o "$output/fixture-$variant.o"
    "$compiler" -arch x86_64 -O2 -fno-optimize-sibling-calls "$here/milestone_abi.c" \
        "$output/fixture-$variant.o" -o "$output/abi-$variant"
done
"$compiler" --target=x86_64-pc-windows-msvc -O2 -fno-stack-protector -fno-optimize-sibling-calls \
    -c "$here/milestone_abi.c" -o "$output/abi-windows.obj"
"$linker" /nodefaultlib /entry:m10_fixture_main /subsystem:console /timestamp:0 \
    "/out:$output/abi-windows.exe" "$output/abi-windows.obj" "$output/loader/kernel32.lib"
"$cpp" -arch arm64 -O2 -fno-optimize-sibling-calls "$here/fixture.cpp" -o "$output/cpp-context"

# Supply a real ELF LSDA without requiring a Linux C++ sysroot on the Mac.
"$cpp" --target=x86_64-unknown-linux-gnu -ffreestanding -O2 -fexceptions -fcxx-exceptions \
    -c "$here/milestone_cleanup.cpp" -o "$output/elf-cleanup.o"
"$elf_linker" --unresolved-symbols=ignore-all -e m10_elf_cleanup -o "$output/elf-cleanup" "$output/elf-cleanup.o"
