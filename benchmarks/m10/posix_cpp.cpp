#include <stdint.h>
#include <stddef.h>

extern "C" void exit(int status);

static int g_log = 0;

void push_event(int d) {
    g_log = g_log * 10 + d;
}

struct Base {
    int base_val;
    explicit Base(int v) : base_val(v) {}
    virtual int tag() const { return base_val + 1; }
    virtual ~Base() = default;
};

struct Derived : Base {
    int derived_val;
    Derived(int a, int b) : Base(a), derived_val(b) {}
    int tag() const override { return base_val * 10 + derived_val; }
};

struct Left {
    int lx = 100;
    virtual int left_fn() const { return lx; }
    virtual ~Left() = default;
};

struct Right {
    int rx = 200;
    virtual int right_fn() const { return rx; }
    virtual ~Right() = default;
};

struct Multi : Left, Right {
    int mx = 33;
    int right_fn() const override { return rx + mx; }
};

struct Guard {
    int code;
    explicit Guard(int c) : code(c) {}
    ~Guard() { push_event(code); }
};

__attribute__((noinline))
void throw_derived_inner(int a, int b) {
    Guard g(4);
    throw Derived(a, b);
}

__attribute__((noinline))
void middle_unwind(int a, int b) {
    Guard g(5);
    throw_derived_inner(a, b);
}

__attribute__((noinline))
void rethrow_middle(int mode) {
    try {
        Guard g(2);
        if (mode == 3) {
            throw Derived(7, 8);
        }
        throw 42;
    } catch (...) {
        push_event(3);
        throw;
    }
}

extern "C" __attribute__((noinline))
int cpp_dispatch_case(int mode) {
    g_log = 0;
    if (mode == 0) {
        try {
            throw Derived(3, 5);
        } catch (const Base &b) {
            return b.base_val * 100 + b.tag(); // 3 * 100 + 35 = 335
        }
    }
    if (mode == 1) {
        try {
            throw Multi();
        } catch (const Right &r) {
            return r.rx + r.right_fn(); // 200 + 233 = 433
        }
    }
    if (mode == 2) {
        try {
            middle_unwind(2, 9);
        } catch (const Derived &d) {
            return g_log * 100 + d.tag(); // g_log = 45 -> 4529
        }
    }
    if (mode == 3) {
        try {
            rethrow_middle(3);
        } catch (const Base &b) {
            return g_log * 100 + b.tag(); // g_log = 23 -> 2378
        }
    }
    if (mode == 4) {
        try {
            throw 42;
        } catch (int v) {
            return v + 100; // 142
        }
    }
    if (mode == 5) {
        throw Derived(1, 2);
    }
    return -1;
}

extern "C" __attribute__((noinline))
int cpp_main(void) {
    int sum = 0;
    for (int m = 0; m <= 4; m++) {
        sum += cpp_dispatch_case(m);
    }
    return sum; // 335 + 433 + 4529 + 2378 + 142 = 7817
}

#if defined(__APPLE__)
int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    return cpp_main() == 7817 ? 0 : 1;
}
#else
extern "C" void _start(void) {
    int res = cpp_main();
    exit(res == 7817 ? 0 : 1);
}
#endif
