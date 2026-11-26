#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
images=${1:?Usage: build_windows_cpp_images_exception_ptr.sh image-directory output-directory [lld-link]}
output=${2:?Usage: build_windows_cpp_images_exception_ptr.sh image-directory output-directory [lld-link]}
linker=${3:-lld-link}
compiler=${M10_CLANGXX:-clang++}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
images=$(cd -- "$images" && pwd)
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

cat > "$output/compound-msvcp140.def" <<'DEF'
LIBRARY msvcp140.dll
EXPORTS
?__ExceptionPtrAssign@@YAXPEAXPEBX@Z
?__ExceptionPtrCompare@@YA_NPEBX0@Z
?__ExceptionPtrCopy@@YAXPEAXPEBX@Z
?__ExceptionPtrCreate@@YAXPEAX@Z
?__ExceptionPtrCurrentException@@YAXPEAX@Z
?__ExceptionPtrDestroy@@YAXPEAX@Z
?__ExceptionPtrRethrow@@YAXPEBX@Z
?__ExceptionPtrSwap@@YAXPEAX0@Z
?__ExceptionPtrToBool@@YA_NPEBX@Z
DEF
"$dlltool" -m i386:x86-64 -d "$output/compound-msvcp140.def" -l "$output/compound-msvcp140.lib"

for level in 0 2; do
    label="cpp-images-exception-ptr-O$level"
    "$compiler" --target=x86_64-pc-windows-msvc -std=c++17 -O"$level" -fcxx-exceptions -fexceptions \
        -fno-stack-protector -fno-unroll-loops -c "$here/windows_cpp_images_exception_ptr.cpp" \
        -o "$output/$label.obj"
    "$linker" /nodefaultlib /entry:m10_compound_main /subsystem:console /timestamp:0 \
        /base:0x140000000 /fixed /dynamicbase:no "/map:$output/$label.map" "/out:$output/$label.exe" \
        "$output/$label.obj" "$images/m10-images-O$level.lib" "$output/compound-msvcp140.lib" \
        "$images/images-kernel32.lib" "$images/images-vcruntime.lib"
    if [[ "$images" != "$output" ]]; then
        cp -- "$images/m10-images-O$level.dll" "$output/"
    fi
done
