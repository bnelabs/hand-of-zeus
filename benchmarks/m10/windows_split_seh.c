typedef unsigned long u32;
typedef unsigned long long u64;
__declspec(dllimport) void ExitProcess(u32);
__declspec(dllimport) u32 SetErrorMode(u32);

int m10_split_primary(unsigned mode);
extern char m10_split_fault_ip[], m10_split_continue_ip[];

struct exception_record {
    u32 code, flags;
    const void *chain, *address;
};

struct context {
    unsigned char before_eflags[0x44];
    u32 eflags;
    unsigned char before_rax[0x30];
    u64 rax;
    unsigned char before_rip[0x78];
    u64 rip;
    unsigned char before_xmm[0xa0];
    struct { u64 low, high; } xmm[16];
};

struct exception_pointers {
    const struct exception_record *record;
    struct context *context;
};

_Static_assert(__builtin_offsetof(struct context, rax) == 0x78, "Win64 RAX");
_Static_assert(__builtin_offsetof(struct context, rip) == 0xf8, "Win64 RIP");
_Static_assert(__builtin_offsetof(struct context, xmm) == 0x1a0, "Win64 XMM");

int m10_split_filter(struct exception_pointers *pointers, const unsigned *frame) {
    struct context *context = pointers->context;
    if (pointers->record->code != 0xc000001d ||
        pointers->record->address != m10_split_fault_ip ||
        context->rip != (u64)m10_split_fault_ip ||
        context->xmm[1].low != 0x1122334455667788ULL ||
        context->xmm[1].high != 0xffeeddccbbaa0099ULL)
        return 0;
    if (frame[8] != 0)
        return 1;
    context->rax = 123;
    context->eflags |= 1;
    context->xmm[1].low = 50;
    context->rip = (u64)m10_split_continue_ip;
    return -1;
}

void m10_split_cleanup(unsigned char abnormal, unsigned *frame) {
    if (abnormal == 1)
        frame[9] += 7;
}

__declspec(dllexport) __declspec(noinline) int m10_split_resume(unsigned mode) {
    return m10_split_primary(mode);
}

void m10_split_entry(void) {
    SetErrorMode(2);
    if (m10_split_resume(0) != 185)
        ExitProcess(1);
    ExitProcess(m10_split_resume(1) == 218 ? 0 : 2);
}
