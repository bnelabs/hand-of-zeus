#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_windows_cpp.sh output-directory [lld-link]}
linker=${2:-lld-link}
compiler=${M10_CLANGXX:-clang++}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

printf 'LIBRARY vcruntime140.dll\nEXPORTS\n__CxxFrameHandler3\n_CxxThrowException\n' > "$output/exception-vcruntime.def"
printf 'LIBRARY vcruntime140_1.dll\nEXPORTS\n__CxxFrameHandler4\n' > "$output/exception-vcruntime-fh4.def"
printf 'LIBRARY kernel32.dll\nEXPORTS\nExitProcess\n' > "$output/exception-kernel32.def"
for library in exception-vcruntime exception-vcruntime-fh4 exception-kernel32; do
    "$dlltool" -m i386:x86-64 -d "$output/$library.def" -l "$output/$library.lib"
done
"$compiler" --target=x86_64-pc-windows-msvc -c "$here/windows_fh4.s" -o "$output/cpp-fh4.obj"
"$linker" /nodefaultlib /entry:m10_fh4_main /subsystem:console /timestamp:0 /export:m10_fh4_case \
    "/map:$output/cpp-fh4.map" "/out:$output/cpp-fh4.exe" "$output/cpp-fh4.obj" \
    "$output/exception-kernel32.lib" "$output/exception-vcruntime.lib" "$output/exception-vcruntime-fh4.lib"
for level in 0 2; do
    "$compiler" --target=x86_64-pc-windows-msvc -O"$level" -fcxx-exceptions -fexceptions \
        -fno-stack-protector -c "$here/windows_cpp_split.cpp" -o "$output/cpp-split-O$level.obj"
    for personality in 3 4; do
        split="cpp-split-fh$personality-O$level"
        "$compiler" --target=x86_64-pc-windows-msvc -DM10_FH="$personality" \
            -c "$here/windows_cpp_split.S" -o "$output/$split.obj"
        "$linker" /nodefaultlib /entry:m10_cpp_split_entry /subsystem:console /timestamp:0 \
            /export:m10_cpp_split_case "/map:$output/$split.map" "/out:$output/$split.exe" \
            "$output/$split.obj" "$output/cpp-split-O$level.obj" \
            "$output/exception-kernel32.lib" "$output/exception-vcruntime.lib" "$output/exception-vcruntime-fh4.lib"
    done
    "$compiler" --target=x86_64-pc-windows-msvc -O"$level" -fcxx-exceptions -fexceptions \
        -fno-stack-protector -c "$here/windows_cpp.cpp" -o "$output/cpp-eh3-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_cpp_main /subsystem:console /timestamp:0 \
        "/map:$output/cpp-eh3-O$level.map" "/out:$output/cpp-eh3-O$level.exe" \
        "$output/cpp-eh3-O$level.obj" "$output/exception-kernel32.lib" "$output/exception-vcruntime.lib"
    "$compiler" --target=x86_64-pc-windows-msvc -std=c++17 -O"$level" -fcxx-exceptions -fexceptions \
        -fno-stack-protector -c "$here/windows_cpp_nested.cpp" -o "$output/cpp-nested-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_cpp_nested_main /subsystem:console /timestamp:0 \
        "/map:$output/cpp-nested-O$level.map" "/out:$output/cpp-nested-O$level.exe" \
        "$output/cpp-nested-O$level.obj" "$output/exception-kernel32.lib" "$output/exception-vcruntime.lib"
done
