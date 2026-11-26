#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_windows_seh_hardware.sh output-directory [lld-link]}
linker=${2:-lld-link}
compiler=${M10_CLANG:-clang}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

printf 'LIBRARY ntdll.dll\nEXPORTS\n__C_specific_handler\nRtlCaptureContext\nRtlRestoreContext\nRtlRaiseException\nRtlRaiseStatus\nNtContinue\nRtlUnwindEx\n' > "$output/idiv-ntdll.def"
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\nSetErrorMode\nSetUnhandledExceptionFilter\nVirtualAlloc\nVirtualProtect\nVirtualFree\nAddVectoredExceptionHandler\nRemoveVectoredExceptionHandler\nAddVectoredContinueHandler\nRemoveVectoredContinueHandler\n' > "$output/idiv-kernel32.def"
for library in idiv-ntdll idiv-kernel32; do
    "$dlltool" -m i386:x86-64 -d "$output/$library.def" -l "$output/$library.lib"
done

"$compiler" --target=x86_64-pc-windows-msvc -O2 -fms-extensions -fno-stack-protector \
    -c "$here/windows_access.c" -o "$output/windows-access.obj"
"$compiler" --target=x86_64-pc-windows-msvc -c "$here/windows_access.s" -o "$output/windows-access-leaves.obj"
"$linker" /nodefaultlib /entry:m10_av_main /subsystem:console /timestamp:0 /nxcompat \
    "/map:$output/windows-access.map" "/out:$output/windows-access.exe" \
    "$output/windows-access.obj" "$output/windows-access-leaves.obj" \
    "$output/idiv-kernel32.lib" "$output/idiv-ntdll.lib"

"$compiler" --target=x86_64-pc-windows-msvc -O2 -fms-extensions -fasync-exceptions -fno-stack-protector \
    -c "$here/windows_dispatch.c" -o "$output/windows-dispatch.obj"
"$compiler" --target=x86_64-pc-windows-msvc -c "$here/windows_dispatch.s" -o "$output/windows-dispatch-leaves.obj"
"$linker" /nodefaultlib /entry:m10_dispatch_main /subsystem:console /timestamp:0 /nxcompat \
    "/map:$output/windows-dispatch.map" "/out:$output/windows-dispatch.exe" \
    "$output/windows-dispatch.obj" "$output/windows-dispatch-leaves.obj" \
    "$output/idiv-kernel32.lib" "$output/idiv-ntdll.lib"

"$compiler" --target=x86_64-pc-windows-msvc -c "$here/windows_idiv_leaf.s" -o "$output/idiv-leaf.obj"
"$compiler" --target=x86_64-pc-windows-msvc -c "$here/windows_split_seh.s" -o "$output/split-seh.obj"
for level in 0 2; do
    "$compiler" --target=x86_64-pc-windows-msvc -O"$level" -fms-extensions -fno-stack-protector \
        -c "$here/windows_seh_hardware.c" -o "$output/idiv-O$level.obj"
    for variant in resume uncaught ud2 chain xmm; do
        entry=m10_idiv_main
        if [[ "$variant" == uncaught ]]; then
            entry=m10_idiv_uncaught_main
        elif [[ "$variant" == ud2 ]]; then
            entry=m10_ud2_main
        elif [[ "$variant" == chain ]]; then
            entry=m10_chain_main
        elif [[ "$variant" == xmm ]]; then
            entry=m10_xmm_main
        fi
        label="idiv-$variant-O$level"
        "$linker" /nodefaultlib "/entry:$entry" /subsystem:console /timestamp:0 \
            "/map:$output/$label.map" "/out:$output/$label.exe" \
            "$output/idiv-O$level.obj" "$output/idiv-leaf.obj" \
            "$output/idiv-kernel32.lib" "$output/idiv-ntdll.lib"
    done
    "$compiler" --target=x86_64-pc-windows-msvc -O"$level" -fno-stack-protector \
        -c "$here/windows_split_seh.c" -o "$output/split-seh-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_split_entry /subsystem:console /timestamp:0 \
        "/map:$output/split-seh-O$level.map" "/out:$output/split-seh-O$level.exe" \
        "$output/split-seh-O$level.obj" "$output/split-seh.obj" \
        "$output/idiv-kernel32.lib" "$output/idiv-ntdll.lib"
done
