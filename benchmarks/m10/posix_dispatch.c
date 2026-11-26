#include <stdint.h>
#include <stddef.h>

#if defined(__APPLE__)
#include <signal.h>
#include <sys/mman.h>
#include <sys/ucontext.h>
#include <unistd.h>
#define HOZ_SIGBUS SIGBUS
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
#define SIG_DFL ((void (*)(int, siginfo_t *, void *))0)
#define SIGILL 4
#define SIGTRAP 5
#define SIGFPE 8
#define SIGSEGV 11
#define HOZ_SIGBUS SIGSEGV
#define PROT_NONE 0
#define PROT_READ 1
#define PROT_WRITE 2
#define PROT_EXEC 4
#define MAP_PRIVATE 0x2
#define MAP_ANON 0x20
#define MAP_FAILED ((void *)-1)

int sigaction(int signum, const struct sigaction *act, struct sigaction *oldact);
void *mmap(void *addr, size_t length, int prot, int flags, int fd, long offset);
int mprotect(void *addr, size_t len, int prot);
int munmap(void *addr, size_t len);
int getpagesize(void);
void exit(int status);
#endif

static volatile uintptr_t g_fault_target = 0;
static volatile uint64_t g_page_size = 0;
static volatile int g_last_sig = 0;
static volatile int g_handler_hits = 0;
static volatile uintptr_t g_last_si_addr = 0;
static volatile uintptr_t g_expect_trap_pc = 0;

static void write_ucontext_pc(ucontext_t *uc, uint64_t pc) {
#if defined(__APPLE__) && defined(__aarch64__)
    uc->uc_mcontext->__ss.__pc = pc;
#elif defined(__APPLE__) && defined(__x86_64__)
    uc->uc_mcontext->__ss.__rip = pc;
#elif defined(__linux__) && defined(__x86_64__)
    uc->gregs[16] = (long long)pc;
#endif
}

static uint64_t read_ucontext_pc(const ucontext_t *uc) {
#if defined(__APPLE__) && defined(__aarch64__)
    return uc->uc_mcontext->__ss.__pc;
#elif defined(__APPLE__) && defined(__x86_64__)
    return uc->uc_mcontext->__ss.__rip;
#elif defined(__linux__) && defined(__x86_64__)
    return (uint64_t)uc->gregs[16];
#endif
}

static void write_ucontext_scratch(ucontext_t *uc, uint64_t val) {
#if defined(__APPLE__) && defined(__aarch64__)
    uc->uc_mcontext->__ss.__x[9] = val;
#elif defined(__APPLE__) && defined(__x86_64__)
    uc->uc_mcontext->__ss.__r10 = val;
#elif defined(__linux__) && defined(__x86_64__)
    uc->gregs[2] = (long long)val; // REG_R10
#endif
}

static void on_segv_skip(int sig, siginfo_t *info, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    g_last_sig = sig;
    g_last_si_addr = (uintptr_t)info->si_addr;
    g_handler_hits++;
#if defined(__aarch64__)
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4);
#else
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 2);
#endif
}

static void on_prot_fix_rw(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    g_last_sig = sig;
    g_last_si_addr = (uintptr_t)info->si_addr;
    g_handler_hits++;
    uintptr_t page = g_fault_target & ~(uintptr_t)(g_page_size - 1);
    mprotect((void *)page, (size_t)g_page_size, PROT_READ | PROT_WRITE);
}

static void on_sigill_step(int sig, siginfo_t *info, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    g_last_sig = sig;
    g_last_si_addr = (uintptr_t)info->si_addr;
    g_handler_hits++;
    write_ucontext_scratch(uc, 0x77);
#if defined(__aarch64__)
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4);
#else
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 2);
#endif
}

static void on_sigtrap_step(int sig, siginfo_t *info, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    g_last_sig = sig;
    g_last_si_addr = (uintptr_t)info->si_addr;
    if (read_ucontext_pc(uc) == (uint64_t)g_expect_trap_pc) {
        g_handler_hits++;
    }
#if defined(__aarch64__)
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4);
#endif
}

static void on_nx_fix_rx(int sig, siginfo_t *info, void *uctx) {
    (void)uctx;
    g_last_sig = sig;
    g_last_si_addr = (uintptr_t)info->si_addr;
    g_handler_hits++;
    uintptr_t page = g_fault_target & ~(uintptr_t)(g_page_size - 1);
    mprotect((void *)page, (size_t)g_page_size, PROT_READ | PROT_EXEC);
}

static void install_handler(int sig, void (*fn)(int, siginfo_t *, void *)) {
    struct sigaction sa;
    uint8_t *raw = (uint8_t *)&sa;
    for (size_t i = 0; i < sizeof(sa); i++) {
        raw[i] = 0;
    }
    sa.sa_sigaction = fn;
    sa.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa, NULL);
}

static void emit_jit_add2_plus(uint8_t *buf, uint8_t add_imm) {
#if defined(__aarch64__)
    uint32_t insns[3] = {
        0x0b000000u,                         // add w0, w0, w0
        0x11000000u | ((uint32_t)add_imm << 10), // add w0, w0, #imm
        0xd65f03c0u,                         // ret
    };
    const uint8_t *src = (const uint8_t *)insns;
    for (size_t i = 0; i < sizeof(insns); i++) {
        buf[i] = src[i];
    }
#else
    buf[0] = 0x8d; // lea eax, [rdi + rdi]
    buf[1] = 0x04;
    buf[2] = 0x3f;
    buf[3] = 0x83; // add eax, imm8
    buf[4] = 0xc0;
    buf[5] = add_imm;
    buf[6] = 0xc3; // ret
#endif
}

__attribute__((noinline))
int posix_dispatch_case(int mode) {
    g_page_size = (uint64_t)getpagesize();
    g_last_sig = 0;
    g_handler_hits = 0;
    g_last_si_addr = 0;

    if (mode == 0) {
        install_handler(SIGSEGV, on_segv_skip);
        uintptr_t bad = 0x12340000u;
        g_fault_target = bad;
        uint32_t out = 99;
#if defined(__aarch64__)
        __asm__ volatile(
            "mov x9, %1\n"
            "ldr %w0, [x9]\n"
            : "+r"(out) : "r"(bad) : "x9", "memory");
#else
        __asm__ volatile(
            ".byte 0x8b, 0x01\n"
            : "+a"(out) : "c"(bad) : "memory");
#endif
        return (g_last_sig == SIGSEGV && g_handler_hits == 1 && g_last_si_addr == bad && out == 99) ? 100 : -1;
    }

    if (mode == 1) {
        install_handler(HOZ_SIGBUS, on_prot_fix_rw);
        void *page = mmap(NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -2;
        volatile uint32_t *slot = (volatile uint32_t *)page;
        *slot = 0x11111111u;
        g_fault_target = (uintptr_t)page;
        if (mprotect(page, (size_t)g_page_size, PROT_READ) != 0) return -3;
        *slot = 0x55AA1234u;
        uint32_t readback = *slot;
        munmap(page, (size_t)g_page_size);
        return (g_last_sig == HOZ_SIGBUS && g_handler_hits == 1 && readback == 0x55AA1234u) ? 200 : -4;
    }

    if (mode == 2) {
        install_handler(SIGILL, on_sigill_step);
        uint64_t val = 0;
#if defined(__aarch64__)
        __asm__ volatile(
            "mov x9, #0\n"
            ".word 0x00000000\n"
            "mov %0, x9\n"
            : "=r"(val) :: "x9");
#else
        __asm__ volatile(
            "xorq %%r10, %%r10\n"
            ".byte 0x0f, 0x0b\n"
            "movq %%r10, %0\n"
            : "=r"(val) :: "r10");
#endif
        return (g_last_sig == SIGILL && g_handler_hits == 1 && val == 0x77) ? 300 : -5;
    }

    if (mode == 3) {
        install_handler(SIGTRAP, on_sigtrap_step);
        uintptr_t expected = 0;
#if defined(__aarch64__)
        __asm__ volatile(
            "adr %0, 1f\n"
            "str %0, %1\n"
            "1: brk #1\n"
            : "=&r"(expected), "=m"(g_expect_trap_pc) :: "memory");
#else
        __asm__ volatile(
            "leaq 2f(%%rip), %0\n"
            "movq %0, %1\n"
            "1: int3\n"
            "2:\n"
            : "=&r"(expected), "=m"(g_expect_trap_pc) :: "memory");
#endif
        (void)expected;
        return (g_last_sig == SIGTRAP && g_handler_hits == 1 && g_last_si_addr == g_expect_trap_pc) ? 400 : -6;
    }

    if (mode == 4) {
        void *page = mmap(NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -7;
        emit_jit_add2_plus((uint8_t *)page, 7);
        if (mprotect(page, (size_t)g_page_size, PROT_READ | PROT_EXEC) != 0) return -8;
        int (*fn)(int) = (int (*)(int))page;
        int res = fn(10);
        munmap(page, (size_t)g_page_size);
        return res; // 27
    }

    if (mode == 5) {
        install_handler(HOZ_SIGBUS, on_nx_fix_rx);
        void *page = mmap(NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -9;
        g_fault_target = (uintptr_t)page;
        emit_jit_add2_plus((uint8_t *)page, 9);
        int (*fn)(int) = (int (*)(int))page;
        int res = fn(10); // 29
        munmap(page, (size_t)g_page_size);
        return (g_last_sig == HOZ_SIGBUS && g_handler_hits == 1) ? res : -10;
    }

    if (mode == 6) {
        void *page = mmap(NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -11;
        emit_jit_add2_plus((uint8_t *)page, 7);
        mprotect(page, (size_t)g_page_size, PROT_READ | PROT_EXEC);
        int (*fn)(int) = (int (*)(int))page;
        int first = fn(10); // 27
        mprotect(page, (size_t)g_page_size, PROT_READ | PROT_WRITE);
        emit_jit_add2_plus((uint8_t *)page, 19);
        __builtin___clear_cache((char *)page, (char *)page + 16);
        mprotect(page, (size_t)g_page_size, PROT_READ | PROT_EXEC);
        int second = fn(10); // 39
        munmap(page, (size_t)g_page_size);
        return first * 100 + second; // 2739
    }

    if (mode == 7) {
        install_handler(SIGSEGV, on_segv_skip);
        void *page = mmap(NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -12;
        munmap(page, (size_t)g_page_size);
        uintptr_t unmapped = (uintptr_t)page;
        g_fault_target = unmapped;
        uint32_t out = 77;
#if defined(__aarch64__)
        __asm__ volatile(
            "mov x9, %1\n"
            "ldr %w0, [x9]\n"
            : "+r"(out) : "r"(unmapped) : "x9", "memory");
#else
        __asm__ volatile(
            ".byte 0x8b, 0x01\n"
            : "+a"(out) : "c"(unmapped) : "memory");
#endif
        return (g_last_sig == SIGSEGV && g_handler_hits == 1 && g_last_si_addr == unmapped && out == 77) ? 700 : -13;
    }

    if (mode == 8) {
        struct sigaction sa;
        uint8_t *raw = (uint8_t *)&sa;
        for (size_t i = 0; i < sizeof(sa); i++) {
            raw[i] = 0;
        }
        sa.sa_sigaction = (void (*)(int, siginfo_t *, void *))0;
        sigaction(SIGSEGV, &sa, NULL);
        volatile uint32_t *bad = (volatile uint32_t *)0x12340000u;
        return (int)*bad;
    }

    return -99;
}

__attribute__((noinline))
int posix_main(void) {
    int sum = 0;
    for (int m = 0; m <= 7; m++) {
        int r = posix_dispatch_case(m);
        if (r < 0) return -100 - m;
        sum += r;
    }
    return sum;
}

#if defined(__APPLE__)
int main(int argc, char **argv) {
    (void)argc;
    (void)argv;
    int res = posix_main();
    return res == 4495 ? 0 : 1;
}
#else
void _start(void) {
    int res = posix_main();
    exit(res == 4495 ? 0 : 1);
}
#endif
