#include "windows_cpp_images.h"

extern "C" __declspec(dllimport, noreturn) void ExitProcess(unsigned int);
extern "C" __declspec(dllimport) const void *m10_dll_base();
extern "C" __declspec(dllimport) const void *m10_dll_fault_type();
extern "C" __declspec(dllimport) void m10_dll_throw(int, M10Mark);

__declspec(dllimport) void __ExceptionPtrCreate(void *) noexcept;
__declspec(dllimport) void __ExceptionPtrCurrentException(void *) noexcept;
__declspec(dllimport) void __ExceptionPtrCopy(void *, const void *) noexcept;
__declspec(dllimport) void __ExceptionPtrAssign(void *, const void *) noexcept;
__declspec(dllimport) void __ExceptionPtrSwap(void *, void *) noexcept;
__declspec(dllimport) bool __ExceptionPtrCompare(const void *, const void *) noexcept;
__declspec(dllimport) bool __ExceptionPtrToBool(const void *) noexcept;
__declspec(dllimport) void __ExceptionPtrDestroy(void *) noexcept;
__declspec(dllimport, noreturn) void __ExceptionPtrRethrow(const void *);

struct M10ExceptionPtr {
    void *record;
    void *owner;
};

static volatile unsigned trace;
static volatile unsigned long long original_address;

static __declspec(noinline) void mark(int digit) noexcept { trace = trace * 10 + digit; }

static bool image_types_match() {
    const auto *host = reinterpret_cast<const volatile char *>(&typeid(M10ImageFault));
    const auto *library = static_cast<const volatile char *>(m10_dll_fault_type());
    if (host == library)
        return false;
    const char expected[] = ".?AUM10ImageFault@@";
    const unsigned descriptor_name = 2 * sizeof(void *);
    for (unsigned i = 0; i < sizeof expected; ++i) {
        if (host[descriptor_name + i] != expected[i] || library[descriptor_name + i] != expected[i])
            return false;
    }
    return true;
}

extern "C" __declspec(dllexport, noinline) unsigned m10_compound_trace() { return trace; }

extern "C" __declspec(dllexport, noinline) int m10_compound_capture(M10ExceptionPtr *saved) {
    try {
        m10_dll_throw(29, mark);
        return -1;
    } catch (const M10ImageFault &fault) {
        original_address = reinterpret_cast<unsigned long long>(&fault);
        mark(3);
        __ExceptionPtrCurrentException(saved);
        return fault.value;
    }
}

extern "C" __declspec(dllexport, noinline) bool m10_compound_overwrite(unsigned seed) {
    constexpr unsigned count = 128;
    volatile unsigned long long words[count];
    for (unsigned i = 0; i < count; ++i)
        words[i] = static_cast<unsigned long long>(seed) + i;

    // Compare addresses numerically. Only read the new, live array.
    const auto start = reinterpret_cast<unsigned long long>(&words[0]);
    const auto old = original_address;
    if (old < start || old - start > sizeof words - sizeof(M10ImageFault))
        return false;
    const auto offset = old - start;
    if (offset % sizeof words[0] != 0)
        return false;
    const auto index = offset / sizeof words[0];
    return words[index] == seed + index && words[index + 1] == seed + index + 1;
}

extern "C" __declspec(dllexport, noinline) int m10_compound_delayed(const M10ExceptionPtr *saved) {
    try {
        __ExceptionPtrRethrow(saved);
    } catch (const M10ImageFault &fault) {
        if (fault.mark != mark)
            return -1;
        mark(5);
        return fault.value;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_compound_cycle() {
    const auto preferred = reinterpret_cast<void *>(0x140000000ULL);
    if (&__ImageBase != preferred || m10_dll_base() == preferred || !image_types_match())
        return 1;

    M10ExceptionPtr original, copied, assigned, moved;
    trace = 0;
    __ExceptionPtrCreate(&original);
    __ExceptionPtrCreate(&assigned);
    __ExceptionPtrCreate(&moved);
    if (m10_compound_capture(&original) != 42 || m10_compound_trace() != 1234)
        return 2;
    if (!m10_compound_overwrite(777))
        return 3;

    __ExceptionPtrCopy(&copied, &original);
    __ExceptionPtrAssign(&assigned, &copied);
    __ExceptionPtrSwap(&moved, &assigned);
    if (__ExceptionPtrToBool(&assigned) || !__ExceptionPtrCompare(&original, &moved))
        return 4;
    __ExceptionPtrDestroy(&assigned);
    __ExceptionPtrDestroy(&original);
    __ExceptionPtrDestroy(&copied);
    if (!__ExceptionPtrToBool(&moved) || m10_compound_trace() != 1234)
        return 5;

    if (m10_compound_delayed(&moved) != 42 || m10_compound_trace() != 123454)
        return 6;
    __ExceptionPtrDestroy(&moved);
    return m10_compound_trace() == 1234544 ? 0 : 7;
}

extern "C" void m10_compound_main() { ExitProcess(m10_compound_cycle()); }
