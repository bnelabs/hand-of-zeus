#include <stdint.h>
#include <stddef.h>

#if defined(__APPLE__)
#include <signal.h>
#include <sys/ucontext.h>
#elif defined(__linux__)
typedef struct {
    unsigned long ss_sp;
    int ss_flags;
    size_t ss_size;
} hoz_stack_t;

typedef struct {
    int si_signo;
    int si_errno;
    int si_code;
    int _pad;
    void *si_addr;
    uint8_t _rest[104];
} siginfo_t;

struct sigaction {
    void (*sa_sigaction)(int, siginfo_t *, void *);
    unsigned long sa_mask[16];
    int sa_flags;
    void (*sa_restorer)(void);
};

typedef struct {
    unsigned long uc_flags;
    unsigned long uc_link;
    hoz_stack_t uc_stack;
    long long gregs[23];
} ucontext_t;

#define SA_SIGINFO 4
#define SIGSEGV 11
extern "C" int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
#endif

extern "C" void exit(int status);

static volatile int g_cpp_trace = 0;

struct Guard {
    int tag;
    explicit Guard(int t) : tag(t) {}
    ~Guard() { g_cpp_trace = g_cpp_trace * 10 + tag; }
};

struct BaseA {
    int a = 100;
    virtual int fa() const { return a; }
    virtual ~BaseA() = default;
};

struct BaseB {
    int b = 200;
    virtual int fb() const { return b + 7; }
    virtual ~BaseB() = default;
};

struct Combined : BaseA, BaseB {
    int c = 30;
    int fa() const override { return a + c; }     // 130
    int fb() const override { return b + c + 9; } // 239
};

static void on_segv_skip(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_cpp_trace = g_cpp_trace * 10 + 9;
#if defined(__APPLE__) && defined(__aarch64__)
    uc->uc_mcontext->__ss.__pc += 4u;
#elif defined(__APPLE__) && defined(__x86_64__)
    uc->uc_mcontext->__ss.__rip += 2u;
#elif defined(__linux__) && defined(__x86_64__)
    uc->gregs[16] += 2;
#endif
}

__attribute__((noinline))
static void throw_combined(void) {
    Guard g(4);
    throw Combined();
}

__attribute__((noinline))
static int rethrow_as_base_b(void) {
    try {
        Guard g(5);
        throw_combined();
    } catch (const BaseB &rb) {
        g_cpp_trace = g_cpp_trace * 10 + (rb.fb() % 10); // 239 % 10 = 9
        throw;
    }
    return 0;
}

extern "C" __attribute__((noinline))
int cpp_extreme_case(int mode) {
    g_cpp_trace = 0;
    if (mode == 0) {
        try {
            rethrow_as_base_b();
        } catch (const BaseA &ra) {
            // g_cpp_trace has 459 -> 459 * 1000 + 130 = 459130
            return g_cpp_trace * 1000 + ra.fa();
        }
    }
    if (mode == 1) {
        struct sigaction sa;
        uint8_t *raw = (uint8_t *)&sa;
        for (size_t i = 0; i < sizeof(sa); i++) {
            raw[i] = 0;
        }
        sa.sa_sigaction = on_segv_skip;
        sa.sa_flags = SA_SIGINFO;
        sigaction(SIGSEGV, &sa, nullptr);
        try {
            Guard g(7);
            uintptr_t bad = 0x12360000u;
#if defined(__aarch64__)
            __asm__ volatile("ldr w9, [%0]\n" :: "r"(bad) : "x9", "memory");
#else
            __asm__ volatile(".byte 0x8b, 0x01\n" :: "c"(bad) : "rax", "memory");
#endif
            throw Combined();
        } catch (const BaseB &rb) {
            // g_cpp_trace has 9 (from SIGSEGV) then 7 (from Guard dtor) -> 97 * 1000 + 239 = 97239
            return g_cpp_trace * 1000 + rb.fb();
        }
    }
    return -1;
}

extern "C" __attribute__((noinline))
int cpp_extreme_main(void) {
    return cpp_extreme_case(0) + cpp_extreme_case(1); // 459130 + 97239 = 556369
}

#if defined(__APPLE__)
int main(void) {
    return cpp_extreme_main() == 556369 ? 0 : 1;
}
#else
extern "C" void _start(void) {
    exit(cpp_extreme_main() == 556369 ? 0 : 1);
}
#endif
