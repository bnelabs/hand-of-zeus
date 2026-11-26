#!/usr/bin/env bash
set -euo pipefail

here=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)
output=${1:?Usage: build_posix_dispatch.sh output-directory [ld.lld]}
elf_linker=${2:-/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin/ld.lld}
clang_bin=${M10_CLANG:-clang}
clangxx_bin=${M10_CLANGXX:-clang++}
mkdir -p -- "$output"
output=$(cd -- "$output" && pwd)

# macOS ARM64 & x86-64 Mach-O binaries
for arch in arm64 x86_64; do
    "$clang_bin" -arch "$arch" -O1 -fno-optimize-sibling-calls \
        "$here/posix_dispatch.c" -o "$output/posix_dispatch_${arch}_macho"
    "$clangxx_bin" -std=c++17 -arch "$arch" -O1 -fno-optimize-sibling-calls \
        "$here/posix_cpp.cpp" -o "$output/posix_cpp_${arch}_macho"
done

# Linux x86-64 ELF binaries linked against a minimal POSIX/Itanium-EH stub .so
cat > "$output/elf_posix_stubs.c" << 'EOF'
int sigaction(int s, const void *a, void *o) { (void)s; (void)a; (void)o; return 0; }
void *signal(int s, void *h) { (void)s; (void)h; return 0; }
int sigemptyset(void *s) { (void)s; return 0; }
int sigfillset(void *s) { (void)s; return 0; }
int sigaddset(void *s, int n) { (void)s; (void)n; return 0; }
void *mmap(void *a, unsigned long l, int p, int f, int fd, long o) { (void)a;(void)l;(void)p;(void)f;(void)fd;(void)o; return 0; }
int mprotect(void *a, unsigned long l, int p) { (void)a; (void)l; (void)p; return 0; }
int munmap(void *a, unsigned long l) { (void)a; (void)l; return 0; }
int getpagesize(void) { return 4096; }
long sysconf(int n) { (void)n; return 4096; }
void exit(int s) { (void)s; for(;;){} }
void abort(void) { for(;;){} }
void *__cxa_allocate_exception(unsigned long n) { (void)n; return 0; }
void __cxa_free_exception(void *p) { (void)p; }
void __cxa_throw(void *p, void *t, void *d) { (void)p; (void)t; (void)d; for(;;){} }
void *__cxa_begin_catch(void *p) { return p; }
void __cxa_end_catch(void) {}
void __cxa_rethrow(void) { for(;;){} }
void *__cxa_get_exception_ptr(void *p) { return p; }
void _Unwind_RaiseException(void *p) { (void)p; }
void _Unwind_Resume(void *p) { (void)p; for(;;){} }
int __gxx_personality_v0(int v, int a, unsigned long c, void *e, void *ctx) { (void)v;(void)a;(void)c;(void)e;(void)ctx; return 0; }
void _ZdlPvm(void *p, unsigned long n) { (void)p; (void)n; }
void _ZdlPv(void *p) { (void)p; }
void _ZSt9terminatev(void) { for(;;){} }
const void *_ZTVN10__cxxabiv117__class_type_infoE[4] = {0, 0, 0, 0};
const void *_ZTVN10__cxxabiv120__si_class_type_infoE[4] = {0, 0, 0, 0};
const void *_ZTVN10__cxxabiv121__vmi_class_type_infoE[4] = {0, 0, 0, 0};
const void *_ZTIi[2] = {0, "i"};
EOF

lld_exec() {
    /opt/homebrew/bin/python3 -c '
import os, sys
e = dict(os.environ)
e["DYLD_LIBRARY_PATH"] = "/private/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib:/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
os.execvpe(sys.argv[1], sys.argv[1:], e)
' "$elf_linker" "$@"
}

"$clang_bin" --target=x86_64-unknown-linux-gnu -ffreestanding -fPIC -O1 -c \
    "$output/elf_posix_stubs.c" -o "$output/elf_posix_stubs.o"
lld_exec -shared -soname libhoz_posix.so -o "$output/libhoz_posix.so" "$output/elf_posix_stubs.o"

"$clang_bin" --target=x86_64-unknown-linux-gnu -ffreestanding -fno-pic -fno-pie -O1 -fno-optimize-sibling-calls -c \
    "$here/posix_dispatch.c" -o "$output/posix_dispatch_x86_64_elf.o"
lld_exec --dynamic-linker=/lib64/ld-linux-x86-64.so.2 -e _start \
    -o "$output/posix_dispatch_x86_64_elf" "$output/posix_dispatch_x86_64_elf.o" "$output/libhoz_posix.so"

"$clangxx_bin" --target=x86_64-unknown-linux-gnu -std=c++17 -ffreestanding -fno-pic -fno-pie -O1 -fexceptions -fcxx-exceptions -frtti -fno-optimize-sibling-calls -c \
    "$here/posix_cpp.cpp" -o "$output/posix_cpp_x86_64_elf.o"
lld_exec --dynamic-linker=/lib64/ld-linux-x86-64.so.2 -e _start \
    -o "$output/posix_cpp_x86_64_elf" "$output/posix_cpp_x86_64_elf.o" "$output/libhoz_posix.so"
