typedef unsigned long u32;
typedef unsigned long long u64;

__declspec(dllimport) __declspec(noreturn) void ExitProcess(u32);
__declspec(dllimport) u32 SetErrorMode(u32);
__declspec(dllimport) void *SetUnhandledExceptionFilter(void *filter);
__declspec(dllimport) void *VirtualAlloc(void *addr, u64 size, u32 type, u32 protect);
__declspec(dllimport) int VirtualProtect(void *addr, u64 size, u32 protect, u32 *old_protect);
__declspec(dllimport) int VirtualFree(void *addr, u64 size, u32 free_type);
__declspec(dllimport) void *AddVectoredExceptionHandler(u32 first, void *handler);
__declspec(dllimport) u32 RemoveVectoredExceptionHandler(void *handle);
__declspec(dllimport) void *AddVectoredContinueHandler(u32 first, void *handler);
__declspec(dllimport) u32 RemoveVectoredContinueHandler(void *handle);
__declspec(dllimport) void RtlCaptureContext(void *context);
__declspec(dllimport) __declspec(noreturn) void RtlRestoreContext(void *context, void *record);
__declspec(dllimport) __declspec(noreturn) void RtlRaiseException(const void *record);
__declspec(dllimport) __declspec(noreturn) void RtlRaiseStatus(u32 status);
__declspec(dllimport) __declspec(noreturn) void NtContinue(void *context, int test_alert);
__declspec(dllimport) __declspec(noreturn) void RtlUnwindEx(
    void *target_frame,
    void *target_ip,
    const void *record,
    void *return_value,
    void *original_context,
    void *history_table);
void *_exception_info(void);

int m10_disp_int3(void);
int m10_disp_custom_frame(u64 mode);
int m10_disp_tf_entry(void);
int m10_disp_tail_jmp(const void *target);
int m10_disp_tail_target(void);
int m10_disp_leaf_call(const void *target);
int m10_disp_dr_probe(volatile u32 *cell);
u64 m10_disp_unwind_outer(u64 (*inner)(void));
int m10_disp_uef_int3(void);
extern unsigned char m10_disp_int3_ip[], m10_disp_int3_after[];
extern unsigned char m10_disp_custom_fault_ip[], m10_disp_custom_after[];
extern unsigned char m10_disp_tf_arm[], m10_disp_tf_step1[], m10_disp_tf_step2[], m10_disp_tf_done[];
extern unsigned char m10_disp_leaf_ret_ip[];
extern unsigned char m10_disp_dr_int3_ip[], m10_disp_dr_target[], m10_disp_dr_after_store[];
extern unsigned char m10_disp_unwind_resume[];
extern unsigned char m10_disp_uef_ip[], m10_disp_uef_after[];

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
    unsigned char before_xmm[0xa0];
    struct { u64 low, high; } xmm[16];
    unsigned char tail[0x230];
};

struct exception_pointers {
    const struct exception_record *record;
    struct amd64_context *context;
};

struct dispatcher_context {
    u64 control_pc;
    u64 image_base;
    u64 function_entry;
    u64 establisher_frame;
    u64 target_ip;
    struct amd64_context *context;
    u64 language_handler;
    const u32 *handler_data;
};

_Static_assert(__builtin_offsetof(struct exception_record, info) == 0x20, "EXCEPTION_RECORD.ExceptionInformation");
_Static_assert(__builtin_offsetof(struct amd64_context, context_flags) == 0x30, "CONTEXT.ContextFlags");
_Static_assert(__builtin_offsetof(struct amd64_context, eflags) == 0x44, "CONTEXT.EFlags");
_Static_assert(__builtin_offsetof(struct amd64_context, dr0) == 0x48, "CONTEXT.Dr0");
_Static_assert(__builtin_offsetof(struct amd64_context, dr6) == 0x68, "CONTEXT.Dr6");
_Static_assert(__builtin_offsetof(struct amd64_context, dr7) == 0x70, "CONTEXT.Dr7");
_Static_assert(__builtin_offsetof(struct amd64_context, rsp) == 0x98, "CONTEXT.Rsp");
_Static_assert(__builtin_offsetof(struct amd64_context, rip) == 0xf8, "CONTEXT.Rip");
_Static_assert(__builtin_offsetof(struct amd64_context, xmm) == 0x1a0, "CONTEXT.Xmm0");
_Static_assert(sizeof(struct amd64_context) == 0x4d0, "CONTEXT size");
_Static_assert(__builtin_offsetof(struct dispatcher_context, handler_data) == 0x38, "DISPATCHER_CONTEXT.HandlerData");

static const volatile u64 ro_target = 0x12345678ULL;
static volatile u64 trace;
static volatile int veh_tail_continue;
static volatile u64 active_tf_stage;
static volatile u64 active_mem_stage;
static volatile void *active_mem_page;
static volatile u64 active_dr_stage = 99;
static volatile u32 dr_watch_cell;

static __declspec(noinline) int guard_mem_veh(struct exception_pointers *p)
{
    const struct exception_record *r = p->record;
    struct amd64_context *c = p->context;
    void *page = (void *)active_mem_page;
    if (!page || r->count != 2 || r->info[0] != 8 || r->info[1] != (u64)page ||
        c->rip != (u64)page)
        return 0;
    if (active_mem_stage == 0 && r->code == 0xc0000005UL) {
        u32 old_prot = 0;
        if (!VirtualProtect(page, 0x1000, 0x120, &old_prot) || old_prot != 0x04)
            return 0;
        active_mem_stage = 1;
        trace = 1;
        return -1;
    }
    if (active_mem_stage == 1 && r->code == 0x80000001UL) {
        active_mem_stage = 2;
        trace = trace * 10 + 2;
        return -1;
    }
    return 0;
}

static __declspec(noinline) int dr_veh(struct exception_pointers *p)
{
    const struct exception_record *r = p->record;
    struct amd64_context *c = p->context;
    if (active_dr_stage == 0 && r->code == 0x80000003UL && c->rip == (u64)m10_disp_dr_int3_ip) {
        if ((c->context_flags & 0x10U) == 0)
            return 0;
        c->dr0 = (u64)m10_disp_dr_target;
        c->dr1 = (u64)&dr_watch_cell;
        c->dr6 = 0;
        c->dr7 = 0x00d00005ULL;
        c->rip = (u64)m10_disp_dr_target;
        active_dr_stage = 1;
        trace = 1;
        return -1;
    }
    if (active_dr_stage == 1 && r->code == 0x80000004UL && c->rip == (u64)m10_disp_dr_target &&
        (c->dr6 & 1) != 0) {
        c->eflags |= 0x10000U;
        c->rax += 100;
        active_dr_stage = 2;
        trace = trace * 10 + 2;
        return -1;
    }
    if (active_dr_stage == 2 && r->code == 0x80000004UL &&
        c->rip == (u64)m10_disp_dr_after_store && (c->dr6 & 2) != 0 &&
        dr_watch_cell == 0x12345678UL) {
        c->dr0 = 0;
        c->dr1 = 0;
        c->dr6 = 0;
        c->dr7 = 0;
        active_dr_stage = 3;
        trace = trace * 10 + 3;
        return -1;
    }
    return 0;
}

int m10_unwind_personality(
    const struct exception_record *rec,
    u64 establisher,
    struct amd64_context *ctx,
    const struct dispatcher_context *disp)
{
    (void)ctx;
    if (!disp || !disp->handler_data || *disp->handler_data != 0x24681357UL ||
        disp->establisher_frame != establisher ||
        disp->language_handler != (u64)m10_unwind_personality)
        return 1;
    if (rec->flags & 2)
        return 1;
    if (rec->code != 0xc0000005UL)
        return 1;
    trace = trace * 10 + 3;
    struct amd64_context scratch;
    RtlUnwindEx((void *)establisher, m10_disp_unwind_resume, rec, (void *)919ULL, &scratch, 0);
}

static __declspec(noinline) u64 unwind_inner(void)
{
    __try {
        return *(const volatile u64 *)0x19500;
    } __finally {
        trace = trace * 10 + 4;
    }
}

static __declspec(noinline) int status_filter(struct exception_pointers *p)
{
    const struct exception_record *r = p->record;
    return (r->code == 0xe1230099UL && (r->flags & 1) != 0) ? 1 : 0;
}

static __declspec(noinline) void nt_continue_helper(struct amd64_context *saved)
{
    NtContinue(saved, 0);
}

static __declspec(noinline) int nt_continue_case(void)
{
    volatile int phase = 0;
    struct amd64_context saved;
    RtlCaptureContext(&saved);
    if (phase == 0) {
        phase = 1;
        nt_continue_helper(&saved);
    }
    return phase == 1 ? 555 : 1;
}

static __declspec(noinline) int top_level_uef(struct exception_pointers *p)
{
    if (p->record->code != 0x80000003UL || p->record->address != m10_disp_uef_ip ||
        p->context->rip != (u64)m10_disp_uef_ip)
        return 0;
    p->context->rax = 777;
    p->context->rip = (u64)m10_disp_uef_after;
    return -1;
}

static __declspec(noinline) int veh_head(struct exception_pointers *p)
{
    if (p->record->code != 0x80000003UL || p->record->address != m10_disp_int3_ip ||
        p->context->rip != (u64)m10_disp_int3_ip)
        return 0;
    trace = trace * 10 + 1;
    p->context->rax = 30;
    return 0;
}

static __declspec(noinline) int veh_tail(struct exception_pointers *p)
{
    if (p->record->code != 0x80000003UL || p->record->address != m10_disp_int3_ip ||
        p->context->rip != (u64)m10_disp_int3_ip)
        return 0;
    if (veh_tail_continue) {
        if (p->context->rax != 10)
            return 0;
        trace = trace * 10 + 2;
        p->context->rax = 50;
        p->context->rip = (u64)m10_disp_int3_after;
        return -1;
    }
    if (p->context->rax != 30)
        return 0;
    trace = trace * 10 + 2;
    return 0;
}

static __declspec(noinline) int vch_observer(struct exception_pointers *p)
{
    if (p->record->code == 0x80000003UL && p->context->rax == 42 &&
        p->context->rip == (u64)m10_disp_int3_after)
        trace = trace * 10 + 4;
    return 0;
}

static __declspec(noinline) int seh_int3_filter(struct exception_pointers *p)
{
    if (p->record->code != 0x80000003UL || p->context->rax != 30 ||
        p->context->rip != (u64)m10_disp_int3_ip)
        return 0;
    trace = trace * 10 + 3;
    p->context->rax += 12;
    p->context->rip = (u64)m10_disp_int3_after;
    return -1;
}

int m10_custom_personality(
    const struct exception_record *rec,
    u64 establisher,
    struct amd64_context *ctx,
    const struct dispatcher_context *disp)
{
    if (!disp || !disp->handler_data || *disp->handler_data != 0x13572468UL ||
        disp->establisher_frame != establisher ||
        disp->language_handler != (u64)m10_custom_personality)
        return 1;
    u64 mode = *(const u64 *)(establisher + 32);
    if (rec->flags & 2) {
        trace = trace * 10 + 9;
        return 1;
    }
    if (rec->code != 0xc000001dUL || rec->address != m10_disp_custom_fault_ip ||
        ctx->rip != (u64)m10_disp_custom_fault_ip)
        return 1;
    if (mode == 0) {
        trace = trace * 10 + 7;
        ctx->rax = 200;
        ctx->rip = (u64)m10_disp_custom_after;
        return 0;
    }
    trace = trace * 10 + 8;
    return 1;
}

static __declspec(noinline) int tf_filter(struct exception_pointers *p)
{
    const struct exception_record *r = p->record;
    struct amd64_context *c = p->context;
    if (r->code == 0x80000003UL && r->address == m10_disp_tf_arm &&
        c->rip == (u64)m10_disp_tf_arm && active_tf_stage == 0) {
        active_tf_stage = 1;
        trace = 1;
        c->eflags |= 0x100U;
        c->rip = (u64)m10_disp_tf_step1;
        return -1;
    }
    if (r->code == 0x80000004UL && r->address == m10_disp_tf_step2 &&
        c->rip == (u64)m10_disp_tf_step2 && c->rax == 11 && active_tf_stage == 1) {
        active_tf_stage = 2;
        trace = trace * 10 + 2;
        c->eflags |= 0x100U;
        return -1;
    }
    if (r->code == 0x80000004UL && r->address == m10_disp_tf_done &&
        c->rip == (u64)m10_disp_tf_done && c->rax == 31 && active_tf_stage == 2) {
        active_tf_stage = 3;
        trace = trace * 10 + 3;
        c->eflags &= ~0x100U;
        return -1;
    }
    return 0;
}

static __declspec(noinline) int tail_nx_filter(struct exception_pointers *p)
{
    const struct exception_record *r = p->record;
    struct amd64_context *c = p->context;
    if (r->code != 0xc0000005UL || r->count != 2 || r->info[0] != 8 ||
        r->info[1] != (u64)&ro_target || r->address != &ro_target || c->rip != (u64)&ro_target)
        return 0;
    c->rip = (u64)m10_disp_tail_target;
    return -1;
}

static __declspec(noinline) int leaf_return_filter(struct exception_pointers *p, u64 target)
{
    const struct exception_record *r = p->record;
    struct amd64_context *c = p->context;
    if (r->code != 0xc0000005UL || r->count != 2 || r->info[0] != 8 ||
        r->info[1] != target || r->address != (const void *)target || c->rip != target)
        return 0;
    u64 ret_ip = *(const u64 *)c->rsp;
    if (ret_ip != (u64)m10_disp_leaf_ret_ip)
        return 0;
    c->rsp += 8;
    c->rax = 55;
    c->rip = ret_ip;
    return -1;
}

static __declspec(noinline) int nested_inner_filter(struct exception_pointers *p)
{
    return (p->record->code == 0xc0000005UL && p->record->info[0] == 0 &&
            p->record->info[1] == 0x19000) ? 1 : 0;
}

static __declspec(noinline) int nested_outer_filter(struct exception_pointers *p)
{
    if (p->record->code != 0xc0000005UL || p->record->info[0] != 0 ||
        p->record->info[1] != 0x18000)
        return 0;
    __try {
        return (int)*(const volatile u64 *)0x19000;
    } __except (nested_inner_filter(_exception_info())) {
        trace = trace * 10 + 5;
        return 1;
    }
}

static __declspec(noinline) int rtl_raise_filter(struct exception_pointers *p)
{
    const struct exception_record *r = p->record;
    if (r->code == 0xe1230077UL && r->count == 2 && r->info[0] == 0x11 && r->info[1] == 0x22)
        return 1;
    return 0;
}

static __declspec(noinline) void restore_helper(struct amd64_context *saved)
{
    RtlRestoreContext(saved, 0);
}

static __declspec(noinline) int capture_restore_case(void)
{
    volatile int phase = 0;
    struct amd64_context saved;
    RtlCaptureContext(&saved);
    if (phase == 0) {
        phase = 1;
        restore_helper(&saved);
    }
    return phase == 1 ? 888 : 1;
}

__declspec(dllexport) __declspec(noinline) int m10_disp_noncontinuable(void)
{
    struct exception_record rec = {0};
    rec.code = 0xe1230088UL;
    rec.flags = 1;
    __try {
        RtlRaiseException(&rec);
        return 1;
    } __except (-1) {
        return 999;
    }
}

__declspec(dllexport) __declspec(noinline) u64 m10_dispatch_case(unsigned mode)
{
    trace = 0;
    if (mode == 0) {
        void *h_tail = AddVectoredExceptionHandler(0, (void *)veh_tail);
        void *h_head = AddVectoredExceptionHandler(1, (void *)veh_head);
        void *h_vch = AddVectoredContinueHandler(1, (void *)vch_observer);
        veh_tail_continue = 0;
        int first = 0;
        __try {
            first = m10_disp_int3();
        } __except (seh_int3_filter(_exception_info())) {
            first = -1;
        }
        RemoveVectoredExceptionHandler(h_head);
        RemoveVectoredContinueHandler(h_vch);
        if (first != 47 || trace != 1234) {
            RemoveVectoredExceptionHandler(h_tail);
            return 10000 + trace;
        }
        trace = 0;
        veh_tail_continue = 1;
        int second = m10_disp_int3();
        RemoveVectoredExceptionHandler(h_tail);
        return (second == 55 && trace == 2) ? 4755 : 20000 + trace;
    }
    if (mode == 1) {
        int a = m10_disp_custom_frame(0);
        u64 t1 = trace;
        trace = 0;
        int b = 0;
        __try {
            b = m10_disp_custom_frame(1);
        } __except (1) {
            b = 300;
        }
        return (a == 217 && t1 == 7 && b == 300 && trace == 89) ? 217300 : 30000 + trace;
    }
    if (mode == 2) {
        active_tf_stage = 0;
        int val = 0;
        __try {
            val = m10_disp_tf_entry();
        } __except (tf_filter(_exception_info())) {
            val = -1;
        }
        return (val == 31 && trace == 123) ? 31123 : 40000 + trace;
    }
    if (mode == 3) {
        __try {
            return (u64)m10_disp_tail_jmp((const void *)&ro_target);
        } __except (tail_nx_filter(_exception_info())) {
            return 1;
        }
    }
    if (mode == 4) {
        __try {
            return (u64)m10_disp_leaf_call((const void *)0x4700001000ULL);
        } __except (leaf_return_filter(_exception_info(), 0x4700001000ULL)) {
            return 1;
        }
    }
    if (mode == 5) {
        __try {
            return *(const volatile u64 *)0x18000;
        } __except (nested_outer_filter(_exception_info())) {
            return trace == 5 ? 666 : 50000 + trace;
        }
    }
    if (mode == 6) {
        struct exception_record rec = {0};
        rec.code = 0xe1230077UL;
        rec.count = 2;
        rec.info[0] = 0x11;
        rec.info[1] = 0x22;
        int raised = 0;
        __try {
            RtlRaiseException(&rec);
        } __except (rtl_raise_filter(_exception_info())) {
            raised = 777;
        }
        if (raised != 777)
            return 60001;
        return (u64)capture_restore_case();
    }
    if (mode == 7) {
        unsigned char *buf = (unsigned char *)VirtualAlloc(0, 0x1000, 0x3000, 0x04);
        if (!buf)
            return 70001;
        buf[0] = 0x89; /* mov eax, ecx */
        buf[1] = 0xc8;
        buf[2] = 0x83; /* add eax, 0x20 */
        buf[3] = 0xc0;
        buf[4] = 0x20;
        buf[5] = 0xc3; /* ret */
        active_mem_page = buf;
        active_mem_stage = 0;
        void *h = AddVectoredExceptionHandler(1, (void *)guard_mem_veh);
        int (*fn)(int) = (int (*)(int))buf;
        int r1 = fn(5);
        u32 old_prot = 0;
        int ok1 = VirtualProtect(buf, 0x1000, 0x04, &old_prot);
        if (!ok1 || old_prot != 0x20) {
            RemoveVectoredExceptionHandler(h);
            VirtualFree(buf, 0, 0x8000);
            active_mem_page = 0;
            return 70002;
        }
        buf[4] = 0x50; /* add eax, 0x50 */
        int ok2 = VirtualProtect(buf, 0x1000, 0x20, &old_prot);
        int r2 = ok2 ? fn(5) : -1;
        RemoveVectoredExceptionHandler(h);
        active_mem_page = 0;
        int freed = VirtualFree(buf, 0, 0x8000);
        return (r1 == 37 && r2 == 85 && trace == 12 && freed) ? 3785 : 70000 + trace;
    }
    if (mode == 8) {
        dr_watch_cell = 0;
        active_dr_stage = 0;
        void *h = AddVectoredExceptionHandler(1, (void *)dr_veh);
        int r = m10_disp_dr_probe(&dr_watch_cell);
        RemoveVectoredExceptionHandler(h);
        active_dr_stage = 99;
        return (r == 122 && trace == 123 && dr_watch_cell == 0x12345678UL) ? 122123 : 80000 + trace;
    }
    if (mode == 9) {
        u64 r = m10_disp_unwind_outer(unwind_inner);
        return (r == 1004 && trace == 34) ? 100434 : 90000 + trace;
    }
    if (mode == 10) {
        int base = nt_continue_case();
        int caught = 0;
        __try {
            RtlRaiseStatus(0xe1230099UL);
        } __except (status_filter(_exception_info())) {
            caught = 444;
        }
        return (base == 555 && caught == 444) ? 999 : 100001;
    }
    if (mode == 11) {
        void *prev = SetUnhandledExceptionFilter((void *)top_level_uef);
        int r = m10_disp_uef_int3();
        SetUnhandledExceptionFilter(prev);
        return (u64)r;
    }
    return 0;
}

void m10_dispatch_main(void)
{
    SetErrorMode(2);
    if (m10_dispatch_case(0) != 4755) ExitProcess(1);
    if (m10_dispatch_case(1) != 217300) ExitProcess(2);
    if (m10_dispatch_case(2) != 31123) ExitProcess(3);
    if (m10_dispatch_case(3) != 444) ExitProcess(4);
    if (m10_dispatch_case(4) != 155) ExitProcess(5);
    if (m10_dispatch_case(5) != 666) ExitProcess(6);
    if (m10_dispatch_case(6) != 888) ExitProcess(7);
    if (m10_dispatch_case(7) != 3785) ExitProcess(8);
    if (m10_dispatch_case(8) != 122123) ExitProcess(9);
    if (m10_dispatch_case(9) != 100434) ExitProcess(10);
    if (m10_dispatch_case(10) != 999) ExitProcess(11);
    if (m10_dispatch_case(11) != 777) ExitProcess(12);
    ExitProcess(0);
}
