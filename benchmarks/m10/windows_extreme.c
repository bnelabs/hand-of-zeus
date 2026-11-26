typedef unsigned long u32;
typedef unsigned long long u64;

__declspec(dllimport) __declspec(noreturn) void ExitProcess(u32);
__declspec(dllimport) void *VirtualAlloc(void *addr, u64 size, u32 type, u32 protect);
__declspec(dllimport) int VirtualProtect(void *addr, u64 size, u32 protect, u32 *old_protect);
__declspec(dllimport) int VirtualFree(void *addr, u64 size, u32 free_type);
__declspec(dllimport) void *AddVectoredExceptionHandler(u32 first, void *handler);
__declspec(dllimport) u32 RemoveVectoredExceptionHandler(void *handle);
void *_exception_info(void);

void m10_ext_rep_copy(void *dst, const void *src, u64 count);
int m10_ext_dr_tf_chain(void);
extern unsigned char m10_ext_int3_ip[], m10_ext_tf_ip[], m10_ext_dr_ip[];

struct exception_record {
    u32 code, flags;
    const void *chain, *address;
    u32 count, pad;
    u64 info[15];
};

struct __declspec(align(16)) amd64_context {
    unsigned char before_flags[0x30];
    u32 context_flags;
    unsigned char before_eflags[0x10];
    u32 eflags;
    u64 dr0, dr1, dr2, dr3, dr6, dr7;
    u64 rax, rcx, rdx, rbx, rsp, rbp;
    unsigned char before_rip[0x50];
    u64 rip;
    unsigned char tail[0x3d0];
};

struct exception_pointers {
    const struct exception_record *record;
    struct amd64_context *context;
};

_Static_assert(__builtin_offsetof(struct amd64_context, eflags) == 0x44, "CONTEXT.EFlags");
_Static_assert(__builtin_offsetof(struct amd64_context, dr0) == 0x48, "CONTEXT.Dr0");
_Static_assert(__builtin_offsetof(struct amd64_context, dr6) == 0x68, "CONTEXT.Dr6");
_Static_assert(__builtin_offsetof(struct amd64_context, dr7) == 0x70, "CONTEXT.Dr7");
_Static_assert(__builtin_offsetof(struct amd64_context, rip) == 0xf8, "CONTEXT.Rip");
_Static_assert(sizeof(struct amd64_context) == 0x4d0, "CONTEXT size");

static volatile void *g_veh_target = 0;
static volatile u64 g_guard_page = 0;
static volatile u64 g_chain_acc = 0;

static __declspec(noinline) int veh_decrypt_ud2(struct exception_pointers *p) {
    if (p->record->code == 0xc000001dUL && p->context->rip == (u64)g_veh_target) {
        // Decrypted: lea eax, [rcx + rcx*4]; add eax, 5; ret
        static const unsigned char enc[7] = {
            0x8d ^ 0x5a, 0x04 ^ 0x5a, 0x89 ^ 0x5a,
            0x83 ^ 0x5a, 0xc0 ^ 0x5a, 5u ^ 0x5a, 0xc3 ^ 0x5a,
        };
        volatile unsigned char *dst = (volatile unsigned char *)g_veh_target;
        for (unsigned i = 0; i < 7; i++) {
            dst[i] = enc[i] ^ 0x5a;
        }
        return -1; // EXCEPTION_CONTINUE_EXECUTION at same Rip!
    }
    return 0;
}

static __declspec(noinline) int veh_combo_handler(struct exception_pointers *p) {
    const struct exception_record *r = p->record;
    struct amd64_context *c = p->context;
    if (r->code == 0x80000001UL && r->info[1] == g_guard_page) {
        g_chain_acc = g_chain_acc * 10u + 1u;
        return -1; // Guard one-shot cleared by OS/HoZ
    }
    if (r->code == 0x80000003UL && c->rip == (u64)m10_ext_int3_ip) {
        g_chain_acc = g_chain_acc * 10u + 2u;
        c->rax = 30u;
        c->dr0 = (u64)m10_ext_dr_ip;
        c->dr7 = 0x1ULL;
        c->eflags |= 0x100U; // Arm TF while stepping over m10_ext_tf_ip onto DR0
        c->rip = (u64)m10_ext_tf_ip;
        return -1;
    }
    if (r->code == 0x80000004UL && c->rip == (u64)m10_ext_dr_ip && (c->dr6 & 0x4001ULL) == 0x4001ULL) {
        g_chain_acc = g_chain_acc * 10u + 3u;
        c->eflags &= ~0x100U;
        c->dr7 = 0;
        c->dr6 = 0;
        c->rax += 12u;
        return -1;
    }
    return 0;
}

/* Slot patched with runtime-decrypted stage2 bytes to verify SSA decompilation */
__declspec(dllexport) __declspec(noinline) int win_payload_slot(int x) {
    volatile int t = x * 2;
    return t + 21;
}

__declspec(dllexport) __declspec(noinline) u64 m10_win_extreme_case(u64 mode) {
    if (mode == 0) {
        // Mode 0: rep movsb onto RWX page -> Stage 1 decrypts Stage 2 in place without VirtualProtect
        static const unsigned char stub[39] = {
            0x4c, 0x8d, 0x05, 0x19, 0x00, 0x00, 0x00, // lea r8, [rip + 0x19] -> 0x20
            0xba, 0x07, 0x00, 0x00, 0x00,             // mov edx, 7
            0x41, 0x80, 0x30, 0x5a,                   // xor byte ptr [r8], 0x5a
            0x49, 0xff, 0xc0,                         // inc r8
            0xff, 0xca,                               // dec edx
            0x75, 0xf5,                               // jnz -11
            0xeb, 0x07,                               // jmp +7 -> 0x20
            0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            // Stage 2 (`lea eax, [rcx + rcx]; add eax, 21; ret`) ^ 0x5a
            0x8d ^ 0x5a, 0x04 ^ 0x5a, 0x09 ^ 0x5a,
            0x83 ^ 0x5a, 0xc0 ^ 0x5a, 21u ^ 0x5a, 0xc3 ^ 0x5a,
        };
        void *rwx = VirtualAlloc(0, 0x1000, 0x3000, 0x40);
        if (!rwx) return 1001;
        m10_ext_rep_copy(rwx, stub, sizeof(stub));
        int (*fn)(int) = (int (*)(int))rwx;
        int res = fn(10); // 41
        VirtualFree(rwx, 0, 0x8000);
        return (u64)res;
    }

    if (mode == 1) {
        // Mode 1: VEH catches ud2 at Rip, decrypts real code in place over ud2, continues at same Rip
        void *rwx = VirtualAlloc(0, 0x1000, 0x3000, 0x40);
        if (!rwx) return 1002;
        unsigned char *p = (unsigned char *)rwx;
        p[0] = 0x0f;
        p[1] = 0x0b; // ud2
        for (unsigned i = 2; i < 16; i++) p[i] = 0x90;
        g_veh_target = rwx;
        void *h = AddVectoredExceptionHandler(1, (void *)veh_decrypt_ud2);
        int (*fn)(int) = (int (*)(int))rwx;
        int res = fn(10); // 55
        RemoveVectoredExceptionHandler(h);
        VirtualFree(rwx, 0, 0x8000);
        return (u64)res;
    }

    if (mode == 2) {
        // Mode 2: PAGE_GUARD + int3 + TF + DR0 + SEH __finally
        void *page = VirtualAlloc(0, 0x1000, 0x3000, 0x04);
        if (!page) return 1003;
        volatile u32 *cell = (volatile u32 *)page;
        *cell = 77;
        u32 old_prot = 0;
        if (!VirtualProtect(page, 0x1000, 0x104, &old_prot)) return 1004; // PAGE_READWRITE | PAGE_GUARD
        g_guard_page = (u64)page;
        g_chain_acc = 0;

        void *h = AddVectoredExceptionHandler(1, (void *)veh_combo_handler);
        volatile u32 readback = *cell;
        int asm_res = 0;
        __try {
            __try {
                asm_res = m10_ext_dr_tf_chain();
            } __finally {
                g_chain_acc = g_chain_acc * 10u + 9u;
            }
        } __except (0) {
            return 1005;
        }
        RemoveVectoredExceptionHandler(h);
        VirtualFree(page, 0, 0x8000);
        return (readback == 77 && asm_res == 42) ? g_chain_acc : 1006; // 1239 or 12439
    }

    return 9999;
}

void m10_win_extreme_main(void) {
    if (m10_win_extreme_case(0) != 41) ExitProcess(1);
    if (m10_win_extreme_case(1) != 55) ExitProcess(2);
    if (m10_win_extreme_case(2) < 1000) ExitProcess(3);
    ExitProcess(0);
}
