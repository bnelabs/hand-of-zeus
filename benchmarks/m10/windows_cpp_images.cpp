#include "windows_cpp_images.h"

extern "C" __declspec(dllimport, noreturn) void ExitProcess(unsigned int);
extern "C" __declspec(dllimport) const void *m10_dll_base();
extern "C" __declspec(dllimport) const void *m10_dll_fault_type();
extern "C" __declspec(dllimport) int m10_dll_relocated(int);
extern "C" __declspec(dllimport) void m10_dll_throw(int, M10Mark);
extern "C" __declspec(dllimport) int m10_dll_catch(M10ThrowCallback, M10Mark);

static volatile int trace;

static __declspec(noinline) void mark(int digit) noexcept { trace = trace * 10 + digit; }

extern "C" __declspec(dllexport, noinline) int m10_images_trace() { return trace; }

extern "C" __declspec(dllexport, noinline) void m10_images_host_throw(int value, M10Mark append) {
    M10ImageScope cleanup{append, 6};
    append(5);
    throw M10ImageFault{value, append};
}

extern "C" __declspec(dllexport, noinline) int m10_images_forward() {
    trace = 0;
    try {
        m10_dll_throw(29, mark);
        return -1;
    } catch (const M10ImageFault &fault) {
        mark(3);
        return fault.value;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_images_reverse() {
    trace = 0;
    return m10_dll_catch(m10_images_host_throw, mark);
}

extern "C" void m10_images_main() {
    const auto preferred = reinterpret_cast<void *>(0x140000000ULL);
    if (&__ImageBase != preferred || m10_dll_base() == preferred)
        ExitProcess(1);
    if (m10_dll_fault_type() == &typeid(M10ImageFault) || m10_dll_relocated(29) != 42)
        ExitProcess(2);
    if (m10_images_forward() != 42 || m10_images_trace() != 1234)
        ExitProcess(3);
    if (m10_images_reverse() != 82 || m10_images_trace() != 56749)
        ExitProcess(4);
    ExitProcess(0);
}
