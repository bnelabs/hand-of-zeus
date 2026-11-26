#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_windows_seh.sh output-directory [lld-link]}
linker=${2:-lld-link}
compiler=${M10_CLANG:-clang}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

printf 'LIBRARY ntdll.dll\nEXPORTS\n__C_specific_handler\n' > "$output/ntdll.def"
printf 'LIBRARY kernel32.dll\nEXPORTS\nRaiseException\nExitProcess\n' > "$output/kernel32.def"
for library in ntdll kernel32; do
    "$dlltool" -m i386:x86-64 -d "$output/$library.def" -l "$output/$library.lib"
done
for level in 0 2; do
    "$compiler" --target=x86_64-pc-windows-msvc -O"$level" -fms-extensions -fno-stack-protector \
        -c "$here/windows_seh.c" -o "$output/seh-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_windows_main /subsystem:console \
        "/out:$output/seh-O$level.exe" "$output/seh-O$level.obj" "$output/kernel32.lib" "$output/ntdll.lib"
    "$compiler" --target=x86_64-pc-windows-msvc -O"$level" -fms-extensions -fno-stack-protector \
        -c "$here/windows_seh_nested.c" -o "$output/seh-nested-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_windows_main /subsystem:console /timestamp:0 \
        "/out:$output/seh-nested-O$level.exe" "$output/seh-nested-O$level.obj" "$output/kernel32.lib" "$output/ntdll.lib"
done
