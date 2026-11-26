#include <stdint.h>
#include <stddef.h>

#if defined(__APPLE__)
#include <setjmp.h>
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

typedef uint64_t sigjmp_buf[32];

#define SA_SIGINFO 4
#define SIGILL 4
#define SIGTRAP 5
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
int sigsetjmp(sigjmp_buf env, int savesigs);
__attribute__((noreturn)) void siglongjmp(sigjmp_buf env, int val);
void exit(int status);
#endif

static volatile uint64_t g_page_size = 0;
static volatile uint64_t g_nano_resume1 = 0;
static volatile uint64_t g_nest_acc = 0;
static volatile uintptr_t g_decrypt_page = 0;
static sigjmp_buf g_jmp_env;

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

static void on_nano_trap(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
#if defined(__APPLE__) && defined(__aarch64__)
    uint64_t seed = uc->uc_mcontext->__ss.__x[9];
    uc->uc_mcontext->__ss.__x[9] = (seed ^ 0x13u) + 5u;
    uc->uc_mcontext->__ss.__x[10] = 0x40u;
    uc->uc_mcontext->__ss.__cpsr =
        (uc->uc_mcontext->__ss.__cpsr & ~0xf0000000u) | 0x40000000u; // ZF = 1
    write_ucontext_pc(uc, g_nano_resume1);
#elif defined(__APPLE__) && defined(__x86_64__)
    uint64_t seed = uc->uc_mcontext->__ss.__rcx;
    uc->uc_mcontext->__ss.__rcx = (seed ^ 0x13u) + 5u;
    uc->uc_mcontext->__ss.__r10 = 0x40u;
    uc->uc_mcontext->__ss.__rflags |= 0x40u; // ZF = 1
    write_ucontext_pc(uc, g_nano_resume1);
#elif defined(__linux__) && defined(__x86_64__)
    uint64_t seed = (uint64_t)uc->gregs[14]; // REG_RCX
    uc->gregs[14] = (long long)((seed ^ 0x13u) + 5u);
    uc->gregs[2] = (long long)0x40u; // REG_R10
    uc->gregs[17] |= 0x40; // REG_EFL ZF = 1
    write_ucontext_pc(uc, g_nano_resume1);
#endif
}

static void on_nano_ill(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
#if defined(__APPLE__) && defined(__aarch64__)
    uc->uc_mcontext->__ss.__x[9] = uc->uc_mcontext->__ss.__x[9] + uc->uc_mcontext->__ss.__x[10] + 7u;
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4u);
#elif defined(__APPLE__) && defined(__x86_64__)
    uc->uc_mcontext->__ss.__rcx = uc->uc_mcontext->__ss.__rcx + uc->uc_mcontext->__ss.__r10 + 7u;
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 2u);
#elif defined(__linux__) && defined(__x86_64__)
    uc->gregs[14] = (long long)((uint64_t)uc->gregs[14] + (uint64_t)uc->gregs[2] + 7u);
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 2u);
#endif
}

static void on_nest_ill(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_nest_acc = g_nest_acc * 10u + 3u;
#if defined(__aarch64__)
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4u);
#else
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 2u);
#endif
}

static void on_nest_trap(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_nest_acc = g_nest_acc * 10u + 2u;
#if defined(__aarch64__)
    __asm__ volatile(".word 0x00000000\n");
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4u);
#else
    (void)uc;
    __asm__ volatile(".byte 0x0f, 0x0b\n");
#endif
    g_nest_acc = g_nest_acc * 10u + 4u;
}

static void on_nest_segv(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    g_nest_acc = g_nest_acc * 10u + 1u;
#if defined(__aarch64__)
    __asm__ volatile("brk #1\n");
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 4u);
#else
    __asm__ volatile("int3\n");
    write_ucontext_pc(uc, read_ucontext_pc(uc) + 2u);
#endif
    g_nest_acc = g_nest_acc * 10u + 5u;
}

static void on_segv_longjmp(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    (void)uctx;
    siglongjmp(g_jmp_env, 0x1337);
}

static void on_ill_decrypt_at_pc(int sig, siginfo_t *info, void *uctx) {
    (void)sig;
    (void)info;
    ucontext_t *uc = (ucontext_t *)uctx;
    uintptr_t page = g_decrypt_page;
    if (read_ucontext_pc(uc) != (uint64_t)page) {
        return;
    }
    mprotect((void *)page, (size_t)g_page_size, PROT_READ | PROT_WRITE);
    uint8_t *dst = (uint8_t *)page;
#if defined(__aarch64__)
    static const uint32_t dec[3] = {
        0x0b000000u,               // add w0, w0, w0
        0x11000000u | (11u << 10), // add w0, w0, #11
        0xd65f03c0u,               // ret
    };
    const uint8_t *src = (const uint8_t *)dec;
    for (size_t i = 0; i < sizeof(dec); i++) {
        dst[i] = src[i];
    }
    __builtin___clear_cache((char *)page, (char *)page + 12);
#else
    static const uint8_t enc[7] = {
        0x8d ^ 0x5a, 0x04 ^ 0x5a, 0x3f ^ 0x5a, 0x83 ^ 0x5a,
        0xc0 ^ 0x5a, 11u ^ 0x5a, 0xc3 ^ 0x5a,
    };
    for (size_t i = 0; i < sizeof(enc); i++) {
        dst[i] = enc[i] ^ 0x5a;
    }
#endif
    mprotect((void *)page, (size_t)g_page_size, PROT_READ | PROT_EXEC);
}

static void install_sig(int sig, void (*fn)(int, siginfo_t *, void *)) {
    struct sigaction sa;
    uint8_t *raw = (uint8_t *)&sa;
    for (size_t i = 0; i < sizeof(sa); i++) {
        raw[i] = 0;
    }
    sa.sa_sigaction = fn;
    sa.sa_flags = SA_SIGINFO;
    sigaction(sig, &sa, NULL);
}

#if defined(__aarch64__)
static void helper_make_rw(void *p, size_t sz) {
    mprotect(p, sz, PROT_READ | PROT_WRITE);
}
static void helper_make_rx(void *p, size_t sz) {
    __builtin___clear_cache((char *)p, (char *)p + 16);
    mprotect(p, sz, PROT_READ | PROT_EXEC);
}
#endif

__attribute__((noinline))
static void nested_fault_leaf(void) {
    volatile uint32_t *bad = (volatile uint32_t *)0x12350000u;
    (void)*bad;
}

__attribute__((noinline))
static void nested_fault_mid(void) {
    nested_fault_leaf();
}

/* Slot patched at test time to verify HoZ SSA-decompiles runtime-decrypted payload bytes cleanly */
__attribute__((noinline))
int runtime_payload_slot(int x) {
    volatile int z = x * 2;
    return z + 17;
}

__attribute__((noinline))
int posix_extreme_case(int mode) {
    g_page_size = (uint64_t)getpagesize();

    if (mode == 0) {
        install_sig(SIGTRAP, on_nano_trap);
        install_sig(SIGILL, on_nano_ill);
        uint64_t out = 0;
#if defined(__aarch64__)
        uint64_t resume_pc = 0;
        __asm__ volatile(
            "adr %1, 2f\n"
            "str %1, %2\n"
            "mov x9, #40\n"
            "cmp x9, #0\n" // ZF = 0
            "brk #1\n"
            ".word 0x00000000\n"
            "2: b.eq 3f\n"
            "mov x9, #9999\n"
            "b 4f\n"
            "3: .word 0x00000000\n"
            "4: mov %0, x9\n"
            : "=&r"(out), "=&r"(resume_pc), "=m"(g_nano_resume1)
            :: "x9", "x10", "cc", "memory");
#else
        uint64_t resume_pc = 0;
        __asm__ volatile(
            "leaq 2f(%%rip), %1\n"
            "movq %1, %2\n"
            "movq $40, %%rcx\n"
            "xorl %%eax, %%eax\n"
            "incl %%eax\n" // ZF = 0
            "int3\n"
            ".byte 0x0f, 0x0b\n"
            "2: je 3f\n"
            "movq $9999, %%rcx\n"
            "jmp 4f\n"
            "3: .byte 0x0f, 0x0b\n"
            "4: movq %%rcx, %0\n"
            : "=&r"(out), "=&r"(resume_pc), "=m"(g_nano_resume1)
            :: "rax", "rcx", "r10", "cc", "memory");
#endif
        return (int)out; // 135
    }

    if (mode == 1) {
        g_nest_acc = 0;
        install_sig(SIGSEGV, on_nest_segv);
        install_sig(SIGTRAP, on_nest_trap);
        install_sig(SIGILL, on_nest_ill);
        uintptr_t bad = 0x12340000u;
#if defined(__aarch64__)
        __asm__ volatile("ldr w9, [%0]\n" :: "r"(bad) : "x9", "memory");
#else
        __asm__ volatile(".byte 0x8b, 0x01\n" :: "c"(bad) : "rax", "memory");
#endif
        return (int)g_nest_acc; // 12345
    }

    if (mode == 2) {
        volatile uint64_t guard = 0x55aau;
        install_sig(SIGSEGV, on_segv_longjmp);
        int code = sigsetjmp(g_jmp_env, 1);
        if (code == 0) {
            nested_fault_mid();
            return -2;
        }
        return (guard == 0x55aau) ? code : -3; // 0x1337 = 4919
    }

    if (mode == 3) {
        install_sig(SIGILL, on_ill_decrypt_at_pc);
        void *page = mmap(NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -4;
        uint8_t *p = (uint8_t *)page;
        for (size_t i = 0; i < 32; i++) {
            p[i] = 0x90 ^ 0x5a;
        }
#if defined(__aarch64__)
        p[0] = 0; p[1] = 0; p[2] = 0; p[3] = 0; // udf #0
#else
        p[0] = 0x0f; p[1] = 0x0b; // ud2
#endif
        g_decrypt_page = (uintptr_t)page;
        mprotect(page, (size_t)g_page_size, PROT_READ | PROT_EXEC);
        int (*fn)(int) = (int (*)(int))page;
        int res = fn(10); // 31
        munmap(page, (size_t)g_page_size);
        return res;
    }

    if (mode == 4) {
#if defined(__aarch64__)
        uint8_t *pages = (uint8_t *)mmap(
            NULL, (size_t)(2u * g_page_size), PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (pages == MAP_FAILED) return -5;
        uint8_t *stage2 = pages + g_page_size;
        static const uint32_t stage2_raw[3] = {
            0x0b000000u,               // add w0, w0, w0
            0x11000000u | (17u << 10), // add w0, w0, #17
            0xd65f03c0u,               // ret
        };
        const uint8_t *s2 = (const uint8_t *)stage2_raw;
        for (size_t i = 0; i < sizeof(stage2_raw); i++) {
            stage2[i] = s2[i] ^ 0x5au;
        }
        helper_make_rw(stage2, (size_t)g_page_size);
        for (size_t i = 0; i < sizeof(stage2_raw); i++) {
            stage2[i] ^= 0x5au;
        }
        helper_make_rx(stage2, (size_t)g_page_size);
        int (*fn)(int) = (int (*)(int))stage2;
        int res = fn(10); // 37
        munmap(pages, (size_t)(2u * g_page_size));
        return res;
#else
        uint8_t *page = (uint8_t *)mmap(
            NULL, (size_t)g_page_size, PROT_READ | PROT_WRITE | PROT_EXEC, MAP_PRIVATE | MAP_ANON, -1, 0);
        if (page == MAP_FAILED) return -5;
        static const uint8_t stage1_and_enc[39] = {
            0x4c, 0x8d, 0x05, 0x19, 0x00, 0x00, 0x00, // lea r8, [rip + 0x19] -> 0x20
            0xb9, 0x07, 0x00, 0x00, 0x00,             // mov ecx, 7
            0x41, 0x80, 0x30, 0x5a,                   // xor byte ptr [r8], 0x5a
            0x49, 0xff, 0xc0,                         // inc r8
            0xff, 0xc9,                               // dec ecx
            0x75, 0xf5,                               // jnz -11
            0xeb, 0x07,                               // jmp +7 -> 0x20
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x8d ^ 0x5a, 0x04 ^ 0x5a, 0x3f ^ 0x5a, 0x83 ^ 0x5a,
            0xc0 ^ 0x5a, 17u ^ 0x5a, 0xc3 ^ 0x5a,
        };
        for (size_t i = 0; i < sizeof(stage1_and_enc); i++) {
            page[i] = stage1_and_enc[i];
        }
        int (*fn)(int) = (int (*)(int))page;
        int res = fn(10); // 37
        munmap(page, (size_t)g_page_size);
        return res;
#endif
    }

    return -99;
}

__attribute__((noinline))
int posix_extreme_main(void) {
    int sum = 0;
    sum += posix_extreme_case(0); // 135
    sum += posix_extreme_case(1); // 12345
    sum += posix_extreme_case(2); // 4919
    sum += posix_extreme_case(3); // 31
    sum += posix_extreme_case(4); // 37
    sum += runtime_payload_slot(0); // 17
    return sum; // 17484
}

#if defined(__APPLE__)
int main(void) {
    return posix_extreme_main() == 17484 ? 0 : 1;
}
#else
void _start(void) {
    exit(posix_extreme_main() == 17484 ? 0 : 1);
}
#endif
