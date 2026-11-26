typedef unsigned long long u64;

__declspec(dllimport) __declspec(noreturn) void ExitProcess(unsigned int);
void *_exception_info(void);

u64 m10_av_read(const void *address);
u64 m10_av_write(void *address, u64 value);
u64 m10_av_rmw(void *address);
u64 m10_av_wide(void *address);
u64 m10_av_call(const void *address);
u64 m10_av_redirect(void);
extern unsigned char m10_av_read_ip[], m10_av_read_after[], m10_av_write_ip[], m10_av_rmw_ip[], m10_av_wide_ip[];
extern volatile u64 m10_av_tail;

struct exception_record {
    unsigned long code, flags;
    const void *chain, *address;
    unsigned long count;
    u64 info[15];
};

struct amd64_context {
    unsigned char before_eflags[0x44];
    unsigned long eflags;
    unsigned char before_rax[0x30];
    u64 rax, rcx;
    unsigned char before_rip[0x70];
    u64 rip;
};

struct exception_pointers {
    const struct exception_record *record;
    struct amd64_context *context;
};

_Static_assert(__builtin_offsetof(struct exception_record, info) == 0x20, "Win64 EXCEPTION_RECORD");
_Static_assert(__builtin_offsetof(struct amd64_context, rcx) == 0x80, "Win64 CONTEXT.Rcx");
_Static_assert(__builtin_offsetof(struct amd64_context, rip) == 0xf8, "Win64 CONTEXT.Rip");

static const volatile u64 read_only = 73;
static volatile u64 cell, wide[2], order;

static int matches(struct exception_pointers *p, const void *ip, u64 operation, u64 address)
{
    const struct exception_record *r = p->record;
    return r->code == 0xc0000005UL && (r->flags & 1) == 0 && r->count == 2 &&
           r->address == ip && p->context->rip == (u64)ip &&
           r->info[0] == operation && r->info[1] == address;
}

static __declspec(noinline) int repair(struct exception_pointers *p, unsigned mode)
{
    struct amd64_context *c = p->context;
    if (mode == 1 || mode == 2 || mode == 6) {
        if (!matches(p, m10_av_read_ip, 0, c->rcx))
            return 0;
        if (mode == 6) {
            order = order * 10 + 4;
            return 1;
        }
        if (mode == 1) {
            c->rcx = (u64)&read_only;
        } else {
            c->rax = 180;
            c->rip = (u64)m10_av_read_after;
        }
    } else if (mode == 3 || mode == 4) {
        u64 operation = (mode == 3 || c->rcx == (u64)&read_only) ? 1 : 0;
        if (!matches(p, mode == 3 ? m10_av_write_ip : m10_av_rmw_ip, operation, c->rcx) ||
            (mode == 4 && (c->eflags & 1) == 0))
            return 0;
        c->rcx = (u64)&cell;
    } else if (mode == 5) {
        if (!matches(p, m10_av_wide_ip, 1, (u64)(&m10_av_tail + 1)) ||
            c->rcx != (u64)&m10_av_tail || m10_av_tail != 67)
            return 0;
        c->rcx = (u64)wide;
    } else if (mode == 7) {
        if (!matches(p, (const void *)c->rcx, 8, c->rcx))
            return 0;
        c->rip = (u64)m10_av_redirect;
    } else {
        return 0;
    }
    return -1;
}

static __declspec(noinline) int search(struct exception_pointers *p)
{
    if (matches(p, m10_av_read_ip, 0, p->context->rcx))
        order = order * 10 + 1;
    return 0;
}

static __declspec(noinline) u64 search_then_unwind(const void *address)
{
    __try {
        __try {
            return m10_av_read(address);
        } __finally {
            order = order * 10 + 2;
        }
    } __except (search(_exception_info())) {
        return 1000;
    }
}

__declspec(dllexport) __declspec(noinline) u64 m10_av_case(unsigned mode, u64 address)
{
    cell = 19;
    order = 0;
    __try {
        if (mode == 3)
            return m10_av_write(address ? (void *)address : (void *)&read_only, 47);
        if (mode == 4)
            return m10_av_rmw(address ? (void *)address : (void *)&read_only);
        if (mode == 5) {
            m10_av_tail = 67;
            u64 value = m10_av_wide((void *)&m10_av_tail);
            return m10_av_tail == 67 && wide[0] == 41 ? value : 1005;
        }
        if (mode == 6)
            return search_then_unwind((void *)address);
        if (mode == 7)
            return m10_av_call(address ? (void *)address : (const void *)&read_only);
        if (mode == 8)
            return m10_av_call((const void *)m10_av_redirect);
        return m10_av_read(mode == 0 ? (const void *)&read_only : (void *)address);
    } __except (repair(_exception_info(), mode)) {
        return order * 10 + 3;
    }
}

void m10_av_main(void)
{
    if (m10_av_case(0, 0) != 76) ExitProcess(1);
    if (m10_av_case(1, 0x1000) != 76) ExitProcess(2);
    if (m10_av_case(1, 0x4000000120ULL) != 76) ExitProcess(3);
    if (m10_av_case(2, 0) != 183) ExitProcess(4);
    if (m10_av_case(3, 0) != 47) ExitProcess(5);
    if (m10_av_case(3, 0x4000000680ULL) != 47) ExitProcess(6);
    if (m10_av_case(4, 0) != 24) ExitProcess(7);
    if (m10_av_case(4, 0x2690000290ULL) != 24) ExitProcess(8);
    if (m10_av_case(5, 0) != 91) ExitProcess(9);
    if (m10_av_case(6, 0x17000) != 1423) ExitProcess(10);
    if (m10_av_case(7, 0) != 137) ExitProcess(11);
    if (m10_av_case(7, 0x46a0000630ULL) != 137) ExitProcess(12);
    if (m10_av_case(8, 0) != 137) ExitProcess(13);
    ExitProcess(0);
}
