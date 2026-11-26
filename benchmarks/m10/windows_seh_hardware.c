__declspec(dllimport) __declspec(noreturn) void ExitProcess(unsigned int);
__declspec(dllimport) unsigned int SetErrorMode(unsigned int);
void *_exception_info(void);

long long m10_idiv_leaf(long long numerator, long long denominator);
extern unsigned char m10_idiv_fault_ip[];
long long m10_ud2_leaf(void);
int m10_xmm_leaf(unsigned long long *out);
int m10_chain_primary(void);
extern unsigned char m10_ud2_fault_ip[], m10_ud2_continuation[];
extern unsigned char m10_xmm_fault_ip[], m10_xmm_continuation[];

#define MIN_I64 (-9223372036854775807LL - 1)
#define STATUS_INTEGER_DIVIDE_BY_ZERO 0xc0000094UL
#define STATUS_INTEGER_OVERFLOW 0xc0000095UL
#define STATUS_ILLEGAL_INSTRUCTION 0xc000001dUL

struct exception_record_prefix {
    unsigned long code, flags;
    const void *chain, *address;
};

struct vector_register {
    unsigned long long low, high;
};

struct amd64_context {
    unsigned char before_eflags[0x44];
    unsigned long eflags;
    unsigned char before_rax[0x30];
    unsigned long long rax, rcx;
    unsigned char before_rip[0x70];
    unsigned long long rip;
    unsigned char before_xmm[0xa0];
    struct vector_register xmm[16];
};

struct exception_pointers {
    const struct exception_record_prefix *record;
    struct amd64_context *context;
};

_Static_assert(__builtin_offsetof(struct amd64_context, rcx) == 0x80, "Win64 CONTEXT.Rcx");
_Static_assert(__builtin_offsetof(struct amd64_context, rip) == 0xf8, "Win64 CONTEXT.Rip");
_Static_assert(__builtin_offsetof(struct amd64_context, eflags) == 0x44, "Win64 CONTEXT.EFlags");
_Static_assert(__builtin_offsetof(struct amd64_context, xmm) == 0x1a0, "Win64 CONTEXT.Xmm0");

static volatile unsigned filters;
static volatile unsigned long last_fault;

static __declspec(noinline) int repair_divisor(struct exception_pointers *pointers)
{
    const struct exception_record_prefix *record = pointers->record;
    struct amd64_context *context = pointers->context;
    if ((record->flags & 1) != 0 || record->address != m10_idiv_fault_ip ||
        context->rip != (unsigned long long)m10_idiv_fault_ip)
        return 0;

    if (record->code == STATUS_INTEGER_DIVIDE_BY_ZERO && context->rcx == 0) {
        context->rcx = 4;
    } else if (record->code == STATUS_INTEGER_OVERFLOW &&
               context->rax == (unsigned long long)MIN_I64 && context->rcx == ~0ULL) {
        context->rcx = 2;
    } else {
        return 0;
    }
    last_fault = record->code;
    ++filters;
    return -1;
}

__declspec(dllexport) __declspec(noinline) long long m10_idiv_resume(long long numerator, long long denominator)
{
    __try {
        return m10_idiv_leaf(numerator, denominator);
    } __except (repair_divisor(_exception_info())) {
        return 1001;
    }
}

__declspec(dllexport) __declspec(noinline) unsigned m10_idiv_filters(void) { return filters; }
__declspec(dllexport) __declspec(noinline) unsigned long m10_idiv_last_fault(void) { return last_fault; }

__declspec(dllexport) __declspec(noinline) long long m10_idiv_uncaught_overflow(void)
{
    return m10_idiv_leaf(MIN_I64, -1);
}

void m10_idiv_main(void)
{
    if (m10_idiv_resume(-85, 5) != -17 || m10_idiv_filters() != 0)
        ExitProcess(1);
    if (m10_idiv_resume(-85, 0) != -21 || m10_idiv_filters() != 1 ||
        m10_idiv_last_fault() != STATUS_INTEGER_DIVIDE_BY_ZERO)
        ExitProcess(2);
    if (m10_idiv_resume(MIN_I64, -1) != MIN_I64 / 2 || m10_idiv_filters() != 2 ||
        m10_idiv_last_fault() != STATUS_INTEGER_OVERFLOW)
        ExitProcess(3);
    ExitProcess(0);
}

void m10_idiv_uncaught_main(void)
{
    SetErrorMode(2); // Suppress the crash dialog for this assertion process.
    m10_idiv_uncaught_overflow();
    ExitProcess(9);
}

static __declspec(noinline) int repair_illegal_instruction(struct exception_pointers *pointers)
{
    const struct exception_record_prefix *record = pointers->record;
    struct amd64_context *context = pointers->context;
    if (record->code != STATUS_ILLEGAL_INSTRUCTION || (record->flags & 1) != 0 ||
        record->address != m10_ud2_fault_ip ||
        context->rip != (unsigned long long)m10_ud2_fault_ip || (context->eflags & 1))
        return 0;
    context->rax = 123;
    context->eflags |= 1;
    context->rip = (unsigned long long)m10_ud2_continuation;
    return -1;
}

__declspec(dllexport) __declspec(noinline) long long m10_ud2_resume(void)
{
    __try {
        return m10_ud2_leaf();
    } __except (repair_illegal_instruction(_exception_info())) {
        return 1001;
    }
}

void m10_ud2_main(void) { ExitProcess(m10_ud2_resume() == 124 ? 0 : 1); }

static __declspec(noinline) int repair_xmm(struct exception_pointers *pointers)
{
    struct amd64_context *context = pointers->context;
    if (pointers->record->code != STATUS_ILLEGAL_INSTRUCTION ||
        pointers->record->address != m10_xmm_fault_ip ||
        context->rip != (unsigned long long)m10_xmm_fault_ip ||
        context->xmm[1].low != 0x1122334455667788ULL ||
        context->xmm[1].high != 0xffeeddccbbaa0099ULL)
        return 0;
    context->xmm[1].low = 0x7654321098abcdefULL;
    context->xmm[1].high = 0;
    context->rip = (unsigned long long)m10_xmm_continuation;
    return -1;
}

__declspec(dllexport) __declspec(noinline) int m10_xmm_resume(unsigned long long *out)
{
    __try {
        return m10_xmm_leaf(out);
    } __except (repair_xmm(_exception_info())) {
        return 1001;
    }
}

void m10_xmm_main(void) {
    unsigned long long out[2];
    int code = m10_xmm_resume(out);
    ExitProcess(code == 124 && out[0] == 0x7654321098abcdefULL && out[1] == 0 ? 0 : 1);
}

__declspec(dllexport) __declspec(noinline) int m10_chain_resume(void) {
    return m10_chain_primary() + 1;
}

void m10_chain_main(void) {
    SetErrorMode(2);
    ExitProcess(m10_chain_resume() == 78 ? 0 : 1);
}
