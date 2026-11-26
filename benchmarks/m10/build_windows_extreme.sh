#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_windows_extreme.sh output-directory [lld-link]}
linker=${2:-lld-link}
compiler=${M10_CLANG:-clang}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nVirtualAlloc\nVirtualProtect\nVirtualFree\nAddVectoredExceptionHandler\nRemoveVectoredExceptionHandler\n' > "$output/ext-kernel32.def"
printf 'LIBRARY ntdll.dll\nEXPORTS\n__C_specific_handler\n' > "$output/ext-ntdll.def"
"$dlltool" -m i386:x86-64 -d "$output/ext-kernel32.def" -l "$output/ext-kernel32.lib"
"$dlltool" -m i386:x86-64 -d "$output/ext-ntdll.def" -l "$output/ext-ntdll.lib"

"$compiler" --target=x86_64-pc-windows-msvc -O2 -fms-extensions -fno-stack-protector \
    -c "$here/windows_extreme.c" -o "$output/windows-extreme.obj"
"$compiler" --target=x86_64-pc-windows-msvc -c "$here/windows_extreme.s" -o "$output/windows-extreme-leaves.obj"
"$linker" /nodefaultlib /entry:m10_win_extreme_main /subsystem:console /timestamp:0 /nxcompat \
    "/out:$output/windows-extreme.exe" \
    "$output/windows-extreme.obj" "$output/windows-extreme-leaves.obj" \
    "$output/ext-kernel32.lib" "$output/ext-ntdll.lib"
