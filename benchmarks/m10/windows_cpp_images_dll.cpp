#include "windows_cpp_images.h"

static __declspec(noinline) int add_thirteen(int value) { return value + 13; }

// This live pointer requires a DIR64 relocation when the image moves.
static int (*volatile arithmetic)(int) = add_thirteen;

extern "C" __declspec(dllexport, noinline) const void *m10_dll_base() { return &__ImageBase; }

extern "C" __declspec(dllexport, noinline) const void *m10_dll_fault_type() {
    return &typeid(M10ImageFault);
}

extern "C" __declspec(dllexport, noinline) int m10_dll_relocated(int value) {
    return arithmetic(value);
}

extern "C" __declspec(dllexport, noinline) void m10_dll_throw(int value, M10Mark mark) {
    M10ImageScope cleanup{mark, 2};
    mark(1);
    throw M10ImageFault{m10_dll_relocated(value), mark};
}

extern "C" __declspec(dllexport, noinline) int m10_dll_catch(M10ThrowCallback callback, M10Mark mark) {
    M10ImageScope cleanup{mark, 9};
    try {
        callback(81, mark);
        return -1;
    } catch (const M10ImageFault &fault) {
        mark(7);
        return fault.value + 1;
    }
}
