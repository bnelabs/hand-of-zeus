extern "C" __declspec(dllimport, noreturn) void ExitProcess(unsigned int);
extern "C" const void *const m10_type_info_vtable[] __asm__("??_7type_info@@6B@") = {nullptr};

// The helpers have C++ linkage and operate on the two-pointer storage used
// by Microsoft STL exception_ptr on Win64.
__declspec(dllimport) void __ExceptionPtrCreate(void *) noexcept;
__declspec(dllimport) void __ExceptionPtrCurrentException(void *) noexcept;
__declspec(dllimport) void __ExceptionPtrCopy(void *, const void *) noexcept;
__declspec(dllimport) void __ExceptionPtrAssign(void *, const void *) noexcept;
__declspec(dllimport) bool __ExceptionPtrCompare(const void *, const void *) noexcept;
__declspec(dllimport) bool __ExceptionPtrToBool(const void *) noexcept;
__declspec(dllimport) void __ExceptionPtrDestroy(void *) noexcept;
__declspec(dllimport, noreturn) void __ExceptionPtrRethrow(const void *);

struct M10ExceptionPtr {
    void *record;
    void *owner;
};

static volatile unsigned trace;

static void mark(unsigned digit) { trace = trace * 10 + digit; }

struct M10HeldFault {
    int value;
    unsigned generation;

    explicit M10HeldFault(int value) : value(value), generation(0) {}

    __declspec(noinline) M10HeldFault(const M10HeldFault &source) noexcept
        : value(source.value), generation(source.generation + 1) {
        mark(1);
    }

    __declspec(noinline) ~M10HeldFault() { mark(generation + 2); }
};

extern "C" __declspec(dllexport, noinline) int m10_exceptionptr_capture(M10ExceptionPtr *saved, int value) {
    try {
        throw M10HeldFault(value);
    } catch (const M10HeldFault &fault) {
        __ExceptionPtrCurrentException(saved);
        return fault.value;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_exceptionptr_delayed(const M10ExceptionPtr *saved) {
    try {
        __ExceptionPtrRethrow(saved);
    } catch (const M10HeldFault &fault) {
        return fault.value + static_cast<int>(fault.generation) * 100;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_exceptionptr_cycle() {
    M10ExceptionPtr original, copy, assigned;
    trace = 0;
    __ExceptionPtrCreate(&original);
    __ExceptionPtrCreate(&assigned);
    __ExceptionPtrCurrentException(&assigned);
    if (__ExceptionPtrToBool(&original) || __ExceptionPtrToBool(&assigned))
        return 1;

    if (m10_exceptionptr_capture(&original, 31) != 31 || !__ExceptionPtrToBool(&original) || trace != 12)
        return 2;

    __ExceptionPtrCopy(&copy, &original);
    __ExceptionPtrAssign(&assigned, &copy);
    if (!__ExceptionPtrCompare(&original, &assigned) || !__ExceptionPtrToBool(&copy))
        return 3;
    __ExceptionPtrDestroy(&original);
    __ExceptionPtrDestroy(&copy);
    if (!__ExceptionPtrToBool(&assigned) || trace != 12)
        return 4;

    if (m10_exceptionptr_delayed(&assigned) != 231 || trace != 1214)
        return 5;
    __ExceptionPtrDestroy(&assigned);
    return trace == 12143 ? 0 : 6;
}

extern "C" void m10_exceptionptr_main() { ExitProcess(m10_exceptionptr_cycle()); }

struct CopyGuard {
    __declspec(noinline) ~CopyGuard() { mark(7); }
};

struct M10FailingCopy {
    int value;
    int fail_at;
    unsigned generation;

    M10FailingCopy(int value, int fail_at) : value(value), fail_at(fail_at), generation(0) {}

    __declspec(noinline) M10FailingCopy(const M10FailingCopy &source)
        : value(source.value), fail_at(source.fail_at), generation(source.generation + 1) {
        if (source.generation == static_cast<unsigned>(fail_at)) {
            CopyGuard guard;
            mark(5);
            throw value + 100;
        }
        mark(4);
    }

    __declspec(noinline) ~M10FailingCopy() { mark(2 + generation); }
};

__declspec(noinline) static void capture_copy_failure(M10ExceptionPtr *held, int fail_at) {
    try {
        throw M10FailingCopy(31, fail_at);
    } catch (const M10FailingCopy &) {
        __ExceptionPtrCurrentException(held);
    }
}

__declspec(noinline) static int delayed_copy_failure(const M10ExceptionPtr *held) {
    try {
        __ExceptionPtrRethrow(held);
    } catch (int value) {
        return value;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_exceptionptr_throwing_copy(int fail_at) {
    trace = 0;
    M10ExceptionPtr held;
    __ExceptionPtrCreate(&held);
    capture_copy_failure(&held, fail_at);
    const unsigned captured = fail_at ? 42 : 572;
    if (!__ExceptionPtrToBool(&held) || trace != captured)
        return 1;
    if (delayed_copy_failure(&held) != 131)
        return 2;
    __ExceptionPtrDestroy(&held);
    return trace == (fail_at ? 42573U : 572U) ? 0 : 3;
}

extern "C" void m10_exceptionptr_throwing_main() {
    const int initial = m10_exceptionptr_throwing_copy(0);
    const int delayed = m10_exceptionptr_throwing_copy(1);
    ExitProcess(initial * 10 + delayed);
}
