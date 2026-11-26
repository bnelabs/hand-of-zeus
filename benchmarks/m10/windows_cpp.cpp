extern "C" __declspec(dllimport) void ExitProcess(unsigned int);

// The fixture uses RTTI names in exception metadata and never calls a
// virtual type_info method. Keep a local vtable reference without CRT startup.
extern "C" const void *const type_info_vtable[] __asm__("??_7type_info@@6B@") = {nullptr};

struct M10Fault {
    int value;
};

static volatile int destroyed;

struct Guard {
    int count;
    __declspec(noinline) ~Guard() { destroyed = destroyed + count; }
};

static __declspec(noinline) int classify(int value) {
    if (value == 1)
        throw M10Fault{13};
    if (value == 2)
        throw 17;
    if (value == 3)
        throw 19L;
    return value * 5;
}

extern "C" __declspec(dllexport, noinline) int m10_cpp_catches(int value) {
    try {
        Guard guard{1};
        return classify(value) + 1;
    } catch (const M10Fault &fault) {
        return fault.value + 2;
    } catch (int code) {
        return code + 3;
    } catch (...) {
        return 101;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_cpp_nested(int value) {
    Guard outer{2};
    try {
        try {
            Guard inner{4};
            return classify(value) + 10;
        } catch (int code) {
            return code + 20;
        }
    } catch (const M10Fault &fault) {
        return fault.value + 30;
    } catch (...) {
        return 102;
    }
}

extern "C" __declspec(dllexport, noinline) int m10_cpp_cleanup_only(int value) {
    Guard first{8};
    Guard second{16};
    return classify(value);
}

extern "C" void m10_cpp_main() {
    if (m10_cpp_catches(0) != 1 || m10_cpp_catches(1) != 15 ||
        m10_cpp_catches(2) != 20 || m10_cpp_catches(3) != 101 || destroyed != 4)
        ExitProcess(1);
    if (m10_cpp_nested(0) != 10 || m10_cpp_nested(1) != 43 ||
        m10_cpp_nested(2) != 37 || m10_cpp_nested(3) != 102 || destroyed != 28)
        ExitProcess(2);
    try {
        if (m10_cpp_cleanup_only(0) != 0)
            ExitProcess(3);
        m10_cpp_cleanup_only(2);
        ExitProcess(4);
    } catch (int code) {
        if (code != 17 || destroyed != 76)
            ExitProcess(5);
    } catch (...) {
        ExitProcess(6);
    }
    ExitProcess(0);
}
