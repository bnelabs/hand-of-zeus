#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_windows_loader.sh output-directory [lld-link]}
linker=${2:-lld-link}
compiler=${M10_CLANG:-clang}
dlltool=${M10_DLLTOOL:-llvm-dlltool}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

cat > "$output/leaf.def" <<'DEF'
LIBRARY leaf.dll
EXPORTS
leaf_value @17 NONAME
leaf_named @18
DEF
cat > "$output/facade.def" <<'DEF'
LIBRARY facade.dll
EXPORTS
leaf_through_facade=leaf.#17 @8
ready @41 NONAME
DEF
cat > "$output/kernel32.def" <<'DEF'
LIBRARY kernel32.dll
EXPORTS
ExitProcess
DEF
for library in leaf facade kernel32; do
    "$dlltool" -m i386:x86-64 -d "$output/$library.def" -l "$output/$library.lib"
done

compile=(--target=x86_64-pc-windows-msvc -O2 -fno-stack-protector -c "$here/windows_loader.c")
"$compiler" "${compile[@]}" -DLEAF -o "$output/leaf.obj"
"$compiler" "${compile[@]}" -DFACADE -o "$output/facade.obj"
"$compiler" "${compile[@]}" -o "$output/main.obj"
dll=(/dll /nodefaultlib /entry:dll_attach /fixed:no /dynamicbase /base:0x140000000 /timestamp:0)
"$linker" "${dll[@]}" /include:_tls_used "/def:$output/leaf.def" "/out:$output/leaf.dll" "/implib:$output/link-leaf.lib" \
    "$output/leaf.obj" "$output/kernel32.lib"
"$linker" "${dll[@]}" /include:_tls_used "/def:$output/facade.def" "/out:$output/facade.dll" "/implib:$output/link-facade.lib" \
    "$output/facade.obj" "$output/leaf.lib" "$output/kernel32.lib"
"$linker" /nodefaultlib /entry:m10_loader_entry /subsystem:console /fixed /dynamicbase:no /base:0x140000000 /timestamp:0 \
    "/out:$output/windows-loader.exe" "$output/main.obj" "$output/facade.lib" "$output/leaf.lib" "$output/kernel32.lib"

importless="$output/importless-tls"
mkdir -p -- "$importless"
cp -- "$output/windows-loader.exe" "$output/facade.dll" "$importless/"
"$compiler" "${compile[@]}" -DLEAF -DLEAF_IMPORTLESS_TLS -o "$importless/leaf.obj"
"$linker" "${dll[@]}" /include:_tls_used "/def:$output/leaf.def" \
    "/out:$importless/leaf.dll" "/implib:$importless/leaf.lib" "$importless/leaf.obj"

search="$output/search-path"
mkdir -p -- "$search/app" "$search/first" "$search/second"
cp -- "$output/windows-loader.exe" "$search/app/windows-loader.exe"
cp -- "$output/facade.dll" "$search/second/facade.dll"
for choice in first second; do
    value=7
    if [[ $choice == second ]]; then value=9; fi
    dir="$search/$choice"
    "$compiler" "${compile[@]}" -DLEAF -DLEAF_ATTACH_ONLY -DLEAF_INITIAL_STATE="$value" -o "$dir/leaf.obj"
    "$linker" "${dll[@]}" /base:0x180000000 "/def:$output/leaf.def" \
        "/out:$dir/leaf.dll" "/implib:$dir/leaf.lib" "$dir/leaf.obj"
done

tls_compile=(--target=x86_64-pc-windows-msvc -fno-stack-protector -c "$here/windows_static_tls.c")
for level in 0 2; do
    dir="$output/static-tls-O$level"
    mkdir -p -- "$dir"
    "$compiler" "${tls_compile[@]}" "-O$level" -DLEAF -o "$dir/leaf.obj"
    "$linker" /dll /nodefaultlib /entry:tls_attach /include:_tls_used /fixed:no /dynamicbase \
        /base:0x140000000 /timestamp:0 "/out:$dir/tls-leaf.dll" "/implib:$dir/tls-leaf.lib" \
        "$dir/leaf.obj" "$output/kernel32.lib"
    exe=(/nodefaultlib /entry:m10_tls_entry /include:_tls_used /subsystem:console /fixed /dynamicbase:no /base:0x140000000 /timestamp:0)
    "$compiler" "${tls_compile[@]}" "-O$level" -DWITH_DLL -o "$dir/with-dll.obj"
    "$compiler" "${tls_compile[@]}" "-O$level" -o "$dir/exe-only.obj"
    "$linker" "${exe[@]}" "/out:$dir/with-dll.exe" \
        "$dir/with-dll.obj" "$dir/tls-leaf.lib" "$output/kernel32.lib"
    "$linker" "${exe[@]}" "/out:$dir/exe-only.exe" "$dir/exe-only.obj" "$output/kernel32.lib"
done
