extern "C" __declspec(dllimport) void ExitProcess(unsigned int);
extern "C" const void *const type_info_vtable[] __asm__("??_7type_info@@6B@") = {nullptr};

static volatile unsigned trace;

static void mark(unsigned digit) {
    trace = trace * 10 + digit;
}

struct Scope {
    unsigned digit;
    __declspec(noinline) ~Scope() { mark(digit); }
};

struct Failure {
    int value;
    __declspec(noinline) ~Failure() { mark(7); }
};

static __declspec(noinline) void raise_failure(int value) {
    if (value != 0)
        throw Failure{value};
}

static __declspec(noinline) void rethrow_active() {
    throw;
}

extern "C" __declspec(dllexport, noinline) int m10_cpp_rethrow(int value) {
    trace = 0;
    try {
        Scope outer{5};
        try {
            Scope inner{1};
            raise_failure(value);
            return -1;
        } catch (const Failure &error) {
            mark(2);
            Scope handling{3};
            if (error.value == 23)
                rethrow_active();
            return -2;
        } catch (...) {
            mark(9);
            return -3;
        }
    } catch (const Failure &error) {
        mark(6);
        return error.value;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_cpp_replace() {
    trace = 0;
    try {
        try {
            raise_failure(31);
        } catch (const Failure &error) {
            Scope handling{2};
            if (error.value == 31)
                throw 41;
            return -1;
        }
    } catch (int value) {
        mark(4);
        return value;
    }
    return -2;
}

extern "C" __declspec(dllexport, noinline) int m10_cpp_recaught() {
    trace = 0;
    try {
        raise_failure(53);
    } catch (const Failure &outer) {
        mark(1);
        try {
            rethrow_active();
        } catch (const Failure &inner) {
            if (&outer != &inner)
                return -1;
            mark(2);
        }
        mark(3);
        return outer.value;
    }
    return -2;
}

struct FirstBase {
    int first;
};

struct SecondBase {
    int second;
    explicit SecondBase(int value) : second(value) {}
    __declspec(noinline) SecondBase(const SecondBase &old) : second(old.second) { mark(1); }
    __declspec(noinline) ~SecondBase() { mark(3); }
};

struct Derived : FirstBase, SecondBase {
    Derived(int first, int second) : FirstBase{first}, SecondBase{second} {}
};

extern "C" __declspec(dllexport, noinline) int m10_cpp_copy_base() {
    trace = 0;
    try {
        throw Derived{15, 67};
    } catch (SecondBase copy) {
        mark(2);
        return copy.second;
    }
}

struct VirtualBase {
    int value;
};

struct WithVirtualBase : FirstBase, virtual VirtualBase {
    explicit WithVirtualBase(int value) : FirstBase{17}, VirtualBase{value} {}
};

extern "C" __declspec(dllexport, noinline) int m10_cpp_virtual_ref() {
    try {
        throw WithVirtualBase{79};
    } catch (const VirtualBase &base) {
        return base.value;
    }
}

struct PointerBase {
    int value;
};

struct PointerDerived : FirstBase, PointerBase {};

extern "C" __declspec(dllexport, noinline) int m10_cpp_pointer_base(int use_null) {
    PointerDerived value{{17}, {83}};
    try {
        throw (use_null ? nullptr : &value);
    } catch (const PointerBase *base) {
        return base ? base->value : -1;
    }
}

extern "C" int m10_cpp_nested_main() {
    if (m10_cpp_rethrow(0) != -1 || trace != 15)
        ExitProcess(1);
    if (m10_cpp_rethrow(23) != 23 || trace != 123567)
        ExitProcess(2);
    if (m10_cpp_replace() != 41 || trace != 274)
        ExitProcess(3);
    if (m10_cpp_recaught() != 53 || trace != 1237)
        ExitProcess(4);
    if (m10_cpp_copy_base() != 67 || trace != 1233)
        ExitProcess(5);
    if (m10_cpp_virtual_ref() != 79)
        ExitProcess(6);
    if (m10_cpp_pointer_base(0) != 83 || m10_cpp_pointer_base(1) != -1)
        ExitProcess(7);
    ExitProcess(0);
    return 0;
}
