#pragma once

namespace std { class type_info; }

using M10Mark = void (*)(int) noexcept;
using M10ThrowCallback = void (*)(int, M10Mark);

struct M10ImageFault {
    int value;
    M10Mark mark;

    __declspec(noinline) ~M10ImageFault() { mark(4); }
};

struct M10ImageScope {
    M10Mark mark;
    int digit;

    __declspec(noinline) ~M10ImageScope() { mark(digit); }
};

extern "C" unsigned char __ImageBase;

// Both images use compiler-generated local type descriptors and never call
// a virtual type_info method.
extern "C" const void *const m10_type_info_vtable[] __asm__("??_7type_info@@6B@") = {nullptr};
