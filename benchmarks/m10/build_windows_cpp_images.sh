#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_windows_cpp_images.sh output-directory [lld-link]}
linker=${2:-lld-link}
compiler=${M10_CLANGXX:-clang++}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

cat > "$output/images-vcruntime.def" <<'DEF'
LIBRARY vcruntime140.dll
EXPORTS
__CxxFrameHandler3
_CxxThrowException
DEF
cat > "$output/images-kernel32.def" <<'DEF'
LIBRARY kernel32.dll
EXPORTS
ExitProcess
DEF
cat > "$output/images-msvcp140.def" <<'DEF'
LIBRARY msvcp140.dll
EXPORTS
?__ExceptionPtrAssign@@YAXPEAXPEBX@Z
?__ExceptionPtrCompare@@YA_NPEBX0@Z
?__ExceptionPtrCopy@@YAXPEAXPEBX@Z
?__ExceptionPtrCreate@@YAXPEAX@Z
?__ExceptionPtrCurrentException@@YAXPEAX@Z
?__ExceptionPtrDestroy@@YAXPEAX@Z
?__ExceptionPtrRethrow@@YAXPEBX@Z
?__ExceptionPtrToBool@@YA_NPEBX@Z
DEF
for library in images-vcruntime images-kernel32 images-msvcp140; do
    "$dlltool" -m i386:x86-64 -d "$output/$library.def" -l "$output/$library.lib"
done

for level in 0 2; do
    compile=(--target=x86_64-pc-windows-msvc -std=c++17 -O"$level" -fcxx-exceptions -fexceptions -fno-stack-protector -c)
    "$compiler" "${compile[@]}" "$here/windows_cpp_images_dll.cpp" -o "$output/m10-images-O$level.obj"
    "$linker" /dll /noentry /nodefaultlib /base:0x140000000 /fixed:no /dynamicbase:no /timestamp:0 \
        "/map:$output/m10-images-O$level.map" "/out:$output/m10-images-O$level.dll" \
        "/implib:$output/m10-images-O$level.lib" "$output/m10-images-O$level.obj" "$output/images-vcruntime.lib"

    "$compiler" "${compile[@]}" "$here/windows_cpp_images.cpp" -o "$output/cpp-images-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_images_main /subsystem:console /timestamp:0 \
        /base:0x140000000 /fixed /dynamicbase:no "/map:$output/cpp-images-O$level.map" \
        "/out:$output/cpp-images-O$level.exe" "$output/cpp-images-O$level.obj" \
        "$output/m10-images-O$level.lib" "$output/images-kernel32.lib" "$output/images-vcruntime.lib"

    "$compiler" "${compile[@]}" "$here/windows_exception_ptr.cpp" -o "$output/cpp-exception-ptr-O$level.obj"
    "$linker" /nodefaultlib /entry:m10_exceptionptr_main /subsystem:console /timestamp:0 \
        "/map:$output/cpp-exception-ptr-O$level.map" "/out:$output/cpp-exception-ptr-O$level.exe" \
        "$output/cpp-exception-ptr-O$level.obj" "$output/images-msvcp140.lib" \
        "$output/images-kernel32.lib" "$output/images-vcruntime.lib"
    "$linker" /nodefaultlib /entry:m10_exceptionptr_throwing_main /subsystem:console /timestamp:0 \
        "/map:$output/cpp-throwing-copy-O$level.map" "/out:$output/cpp-throwing-copy-O$level.exe" \
        "$output/cpp-exception-ptr-O$level.obj" "$output/images-msvcp140.lib" \
        "$output/images-kernel32.lib" "$output/images-vcruntime.lib"
done
