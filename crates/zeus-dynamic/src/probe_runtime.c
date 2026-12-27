/* zeus-probe live in-process runtime (C11, macOS ARM64/x86_64 & Linux) */
#define _GNU_SOURCE
#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

#ifdef __APPLE__
#include <libkern/OSCacheControl.h>
#include <mach-o/dyld.h>
#include <mach-o/loader.h>
#include <mach-o/nlist.h>
#include <mach/mach.h>
#include <mach/mach_vm.h>
#if defined(__aarch64__)
#include <mach/arm/thread_status.h>
#include <pthread/introspection.h>
#endif
#elif defined(__linux__)
#include <elf.h>
#include <link.h>
#endif

#define ZEUS_RING_MAGIC 0x5A45555350524231ULL
#define ZEUS_RING_VER 1U
#define ZEUS_RING_HDR 64U
#define ZEUS_REC_FIXED 136U
#define ZEUS_RING_CAP (256U * 1024U)
#define ZEUS_MAX_HOOKS 16
#define ZEUS_MAX_HW 4

typedef struct {
    uint64_t magic;
    uint32_t version;
    uint32_t reserved0;
    uint64_t capacity;
    uint64_t write_head;
    uint64_t read_tail;
    uint64_t dropped;
    uint64_t reserved[2];
} zeus_ring_hdr_t;

typedef struct {
    uint32_t id;
    char name[64];
    uintptr_t target_va;
    uintptr_t trampoline_va;
    uintptr_t bridge_va;
    uintptr_t ret_stub_va;
    uintptr_t guard_page;
    uint64_t saved_lr;
    int8_t hw_slot;
    uint8_t args_capture;
    uint8_t deref_arg0_str;
    uint8_t mode_stealth;
    uint8_t mode_stalk;
    uint8_t tpl_kind; /* 0=plain, 1=objc_filter, 2=swift_trace, 3=cbuf */
    uint8_t buf_arg_idx;
    int8_t len_arg_idx;
    uint8_t capture_ret;
    uint8_t active;
    uint8_t orig_bytes[32];
    uint64_t hit_count;
    char filter_cls[64];
    char filter_sel[64];
} zeus_hook_t;

static uint8_t *g_ring_map = NULL;
static zeus_hook_t g_hooks[ZEUS_MAX_HOOKS];
static size_t g_num_hooks = 0;
static intptr_t g_image_slide = 0;
static uintptr_t g_static_base = 0;
static uintptr_t g_exec_text_start = 0;
static uintptr_t g_exec_text_end = 0;
#ifdef __APPLE__
static const struct mach_header *g_exec_mh = NULL;
#endif
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;
static uint64_t g_seq = 0;
static uint8_t *g_jit_pool = NULL;
static size_t g_jit_used = 0;
static size_t g_jit_cap = 0;
static size_t g_page_size = 4096;
static struct sigaction g_prev_sigbus;
static struct sigaction g_prev_sigsegv;
static struct sigaction g_prev_sigtrap;
static void (*g_jit_prot_fn)(int) = NULL;
#if defined(__APPLE__) && defined(__aarch64__)
static uint8_t g_next_hw_slot = 0;
#define ZEUS_TLS_RET_DEPTH 64U
typedef struct {
    uint32_t hook_id;
    int8_t hw_slot;
    uint64_t orig_lr;
} zeus_tls_ret_frame_t;
static _Thread_local zeus_tls_ret_frame_t g_tls_ret_stack[ZEUS_TLS_RET_DEPTH];
static _Thread_local uint32_t g_tls_ret_sp = 0;
static _Thread_local uint32_t g_tls_disabled_mask = 0;
static pthread_introspection_hook_t g_prev_pthread_hook = NULL;
#endif
#define ZEUS_INLINE_RET_DEPTH 64U
typedef struct {
    uint32_t hook_id;
    uint64_t orig_ret;
} zeus_inline_ret_frame_t;
static _Thread_local zeus_inline_ret_frame_t g_inline_ret_stack[ZEUS_INLINE_RET_DEPTH];
static _Thread_local uint32_t g_inline_ret_sp = 0;

static uint64_t zeus_now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

static uint64_t zeus_tid(void) {
#ifdef __APPLE__
    uint64_t tid = 0;
    pthread_threadid_np(NULL, &tid);
    return tid;
#else
    return (uint64_t)(uintptr_t)pthread_self();
#endif
}

static uint64_t zeus_norm_pc(uintptr_t live_va) {
    if (live_va == 0) return 0;
    int64_t s = (int64_t)live_va - (int64_t)g_image_slide;
    return (s >= 0) ? (uint64_t)s : (uint64_t)live_va;
}

static void zeus_write_event_ex(uint8_t kind, uint32_t hook_id, uintptr_t pc,
                                uintptr_t ret_addr, uintptr_t indirect_target,
                                uint64_t ret_val, const uint64_t args[8],
                                const char *payload, size_t payload_len) {
    if (!g_ring_map) return;
    if (payload_len > 512) payload_len = 512;
    size_t aligned_pay = (payload_len + 7U) & ~7U;
    size_t total_len = ZEUS_REC_FIXED + aligned_pay;

    pthread_mutex_lock(&g_lock);
    zeus_ring_hdr_t *hdr = (zeus_ring_hdr_t *)g_ring_map;
    uint64_t cap = hdr->capacity;
    uint64_t wh = hdr->write_head;
    if (cap >= total_len) {
        uint8_t rec[ZEUS_REC_FIXED + 512];
        memset(rec, 0, total_len);
        uint32_t t32 = (uint32_t)total_len;
        uint32_t plen32 = (uint32_t)payload_len;
        uint64_t seq = ++g_seq;
        uint64_t ts = zeus_now_ns();
        uint64_t tid = zeus_tid();
        uint64_t npc = zeus_norm_pc(pc);
        uint64_t nret = zeus_norm_pc(ret_addr);
        uint64_t nind = zeus_norm_pc(indirect_target);

        memcpy(rec + 0, &t32, 4);
        rec[4] = kind;
        memcpy(rec + 8, &seq, 8);
        memcpy(rec + 16, &ts, 8);
        memcpy(rec + 24, &tid, 8);
        memcpy(rec + 32, &hook_id, 4);
        memcpy(rec + 36, &plen32, 4);
        memcpy(rec + 40, &npc, 8);
        memcpy(rec + 48, &nret, 8);
        memcpy(rec + 56, &nind, 8);
        memcpy(rec + 64, &ret_val, 8);
        for (int i = 0; i < 8; i++) {
            uint64_t a = args ? args[i] : 0ULL;
            memcpy(rec + 72 + i * 8, &a, 8);
        }
        if (payload && payload_len > 0) {
            memcpy(rec + ZEUS_REC_FIXED, payload, payload_len);
        }
        uint8_t *ring = g_ring_map + ZEUS_RING_HDR;
        for (size_t i = 0; i < total_len; i++) {
            ring[(wh + i) % cap] = rec[i];
        }
        __sync_synchronize();
        hdr->write_head = wh + total_len;
    }
    pthread_mutex_unlock(&g_lock);
}
static void zeus_write_event(uint8_t kind, uint32_t hook_id, uintptr_t pc,
                             uintptr_t ret_addr, uint64_t ret_val,
                             const uint64_t args[8], const char *payload,
                             size_t payload_len) {
    zeus_write_event_ex(kind, hook_id, pc, ret_addr, 0, ret_val, args, payload, payload_len);
}

static size_t zeus_safe_cstr(uintptr_t ptr, char *out, size_t max_len) {
    if (ptr < 0x10000ULL || max_len == 0) return 0;
#ifdef __APPLE__
    char tmp[256];
    size_t cap = max_len < sizeof(tmp) ? max_len : sizeof(tmp);
    size_t pg = g_page_size ? g_page_size : 4096U;
    size_t n = 0;
    while (n < cap) {
        uintptr_t cur = ptr + n;
        size_t rem_page = pg - (size_t)(cur & (pg - 1U));
        size_t chunk = cap - n;
        if (chunk > rem_page) chunk = rem_page;
        mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cur, (mach_vm_size_t)chunk,
                                   (mach_vm_address_t)(tmp + n), &got) != KERN_SUCCESS ||
            got == 0) {
            return 0;
        }
        for (size_t j = 0; j < (size_t)got; j++) {
            uint8_t c = (uint8_t)tmp[n];
            if (c == 0) return n;
            if (c < 0x20 || c > 0x7E) return 0;
            out[n++] = (char)c;
        }
    }
    return n;
#else
    if (ptr > 0x00007FFFFFFFFFFFULL) return 0;
    const char *s = (const char *)ptr;
    size_t n = 0;
    while (n < max_len) {
        uint8_t c = (uint8_t)s[n];
        if (c == 0) break;
        if (c < 0x20 || c > 0x7E) return 0;
        out[n++] = (char)c;
    }
    return n;
#endif
}

static size_t zeus_safe_bytes(uintptr_t ptr, uint8_t *out, size_t max_len) {
    if (ptr < 0x10000ULL || max_len == 0) return 0;
    if (max_len > 256U) max_len = 256U;
#ifdef __APPLE__
    size_t pg = g_page_size ? g_page_size : 4096U;
    size_t n = 0;
    while (n < max_len) {
        uintptr_t cur = ptr + n;
        size_t rem_page = pg - (size_t)(cur & (pg - 1U));
        size_t chunk = max_len - n;
        if (chunk > rem_page) chunk = rem_page;
        mach_vm_size_t got = 0;
        if (mach_vm_read_overwrite(mach_task_self(), (mach_vm_address_t)cur, (mach_vm_size_t)chunk,
                                   (mach_vm_address_t)(out + n), &got) != KERN_SUCCESS ||
            got == 0) {
            return n;
        }
        n += (size_t)got;
    }
    return n;
#else
    if (ptr > 0x00007FFFFFFFFFFFULL) return 0;
    memcpy(out, (const void *)ptr, max_len);
    return max_len;
#endif
}

static uint64_t zeus_on_inline_return(uint32_t hook_id, uint64_t ret_val) {
    uint64_t orig_ret = 0;
    while (g_inline_ret_sp > 0U) {
        g_inline_ret_sp--;
        zeus_inline_ret_frame_t frame = g_inline_ret_stack[g_inline_ret_sp];
        if (frame.hook_id == hook_id) {
            orig_ret = frame.orig_ret;
            break;
        }
    }
    if (hook_id < g_num_hooks) {
        zeus_hook_t *h = &g_hooks[hook_id];
        uint64_t args[8] = {0};
        char pbuf[128];
        int n = snprintf(pbuf, sizeof(pbuf), "ret:%s=0x%llx", h->name, (unsigned long long)ret_val);
        size_t plen = (n > 0) ? (size_t)n : 0;
        zeus_write_event(2 /* FunctionExit */, hook_id, h->target_va, (uintptr_t)orig_ret, ret_val, args, pbuf, plen);
    }
    return orig_ret;
}

static void zeus_on_hook(uint32_t hook_id, uint64_t *regs) {
    if (hook_id >= g_num_hooks) return;
    zeus_hook_t *h = &g_hooks[hook_id];
    __atomic_fetch_add(&h->hit_count, 1ULL, __ATOMIC_RELAXED);
    uint64_t args[8] = {0};
    int cnt = h->args_capture > 8 ? 8 : h->args_capture;
    for (int i = 0; i < cnt; i++) {
        args[i] = regs ? regs[i] : 0;
    }
    uintptr_t ret_addr = 0;
#ifdef __aarch64__
    if (regs) ret_addr = (uintptr_t)regs[8];
#elif defined(__x86_64__)
    if (regs) ret_addr = (uintptr_t)regs[7]; /* 7 pushed regs before caller ret_addr */
#endif
    char pbuf[256];
    size_t plen = 0;
    if (h->tpl_kind == 1U) {
#ifdef __APPLE__
        typedef void *(*fn_obj_getClass)(void *);
        typedef const char *(*fn_cls_getName)(void *);
        typedef const char *(*fn_sel_getName)(void *);
        static fn_obj_getClass p_objCls = NULL;
        static fn_cls_getName p_clsName = NULL;
        static fn_sel_getName p_selName = NULL;
        static int objc_syms_init = 0;
        if (!objc_syms_init) {
            p_objCls = (fn_obj_getClass)dlsym(RTLD_DEFAULT, "object_getClass");
            p_clsName = (fn_cls_getName)dlsym(RTLD_DEFAULT, "class_getName");
            p_selName = (fn_sel_getName)dlsym(RTLD_DEFAULT, "sel_getName");
            objc_syms_init = 1;
        }
        const char *cname = (p_objCls && p_clsName && args[0] >= 0x10000ULL) ? p_clsName(p_objCls((void *)(uintptr_t)args[0])) : "?";
        const char *sname = (p_selName && args[1] >= 0x10000ULL) ? p_selName((void *)(uintptr_t)args[1]) : "?";
        int n = snprintf(pbuf, sizeof(pbuf), "objc:[%s %s]", cname ? cname : "?", sname ? sname : "?");
        if (n > 0) plen = (size_t)n;
#endif
    } else if (h->tpl_kind == 2U) {
        int n = snprintf(pbuf, sizeof(pbuf), "swift:%s", h->name);
        if (n > 0) plen = (size_t)n;
    } else if (h->tpl_kind == 3U) {
        uintptr_t bptr = (uintptr_t)args[h->buf_arg_idx & 7U];
        uint8_t bbuf[256];
        size_t blen = 0;
        if (h->len_arg_idx >= 0) {
            size_t req_len = (size_t)args[h->len_arg_idx & 7U];
            if (req_len > sizeof(bbuf)) req_len = sizeof(bbuf);
            if (req_len > 0) blen = zeus_safe_bytes(bptr, bbuf, req_len);
        } else {
            blen = zeus_safe_cstr(bptr, (char *)bbuf, sizeof(bbuf));
        }
        if (blen > 0) {
            zeus_write_event(6 /* DecryptedBuffer */, hook_id, h->target_va, ret_addr, (uint64_t)bptr, args, (const char *)bbuf, blen);
        }
        int n = snprintf(pbuf, sizeof(pbuf), "cbuf:%s len=%zu", h->name, blen);
        if (n > 0) plen = (size_t)n;
    } else if (h->deref_arg0_str && args[0] != 0) {
        plen = zeus_safe_cstr((uintptr_t)args[0], pbuf, sizeof(pbuf));
    }
    if (plen == 0) {
        int n = snprintf(pbuf, sizeof(pbuf), "hook:%s", h->name);
        if (n > 0) plen = (size_t)n;
    }
    zeus_write_event(1 /* FunctionEnter */, hook_id, h->target_va, ret_addr, 0, args, pbuf, plen);
    if (h->capture_ret && h->ret_stub_va != 0 && !h->mode_stealth && regs && g_inline_ret_sp < ZEUS_INLINE_RET_DEPTH) {
#ifdef __aarch64__
        g_inline_ret_stack[g_inline_ret_sp].hook_id = hook_id;
        g_inline_ret_stack[g_inline_ret_sp].orig_ret = regs[-1];
        g_inline_ret_sp++;
        regs[-1] = (uint64_t)h->ret_stub_va;
#elif defined(__x86_64__)
        g_inline_ret_stack[g_inline_ret_sp].hook_id = hook_id;
        g_inline_ret_stack[g_inline_ret_sp].orig_ret = regs[7];
        g_inline_ret_sp++;
        regs[7] = (uint64_t)h->ret_stub_va;
#endif
    }
}

static void zeus_jit_write(int writable) {
    if (g_jit_prot_fn) g_jit_prot_fn(writable ? 0 : 1);
}

static uint8_t *zeus_jit_alloc(uintptr_t near_va, size_t sz) {
    sz = (sz + 15U) & ~15U;
    if (!g_jit_pool) {
        g_jit_cap = 64U * 1024U;
        int flags = MAP_PRIVATE | MAP_ANON;
#if defined(MAP_JIT) && defined(__aarch64__)
        flags |= MAP_JIT;
#endif
        void *hint = near_va ? (void *)((near_va + 0x200000ULL) & ~(uintptr_t)0xFFFFULL) : NULL;
        g_jit_pool = (uint8_t *)mmap(hint, g_jit_cap, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
        if (g_jit_pool == MAP_FAILED) {
            g_jit_pool = (uint8_t *)mmap(NULL, g_jit_cap, PROT_READ | PROT_WRITE | PROT_EXEC, flags, -1, 0);
        }
        if (g_jit_pool == MAP_FAILED) g_jit_pool = NULL;
    }
    if (!g_jit_pool || g_jit_used + sz > g_jit_cap) return NULL;
    uint8_t *p = g_jit_pool + g_jit_used;
    g_jit_used += sz;
    return p;
}

static void zeus_flush_icache(void *addr, size_t len) {
#ifdef __APPLE__
    sys_icache_invalidate(addr, len);
#else
    __builtin___clear_cache((char *)addr, (char *)addr + len);
#endif
}

static int zeus_patch_code(uintptr_t target, const uint8_t *bytes, size_t len) {
#ifdef __APPLE__
    mach_vm_address_t addr = (mach_vm_address_t)target;
    kern_return_t kr = mach_vm_protect(mach_task_self(), addr, (mach_vm_size_t)len,
                                       FALSE, VM_PROT_READ | VM_PROT_WRITE | VM_PROT_COPY);
    if (kr != KERN_SUCCESS) return -1;
    memcpy((void *)target, bytes, len);
    kr = mach_vm_protect(mach_task_self(), addr, (mach_vm_size_t)len,
                         FALSE, VM_PROT_READ | VM_PROT_EXECUTE);
    zeus_flush_icache((void *)target, len);
    return kr == KERN_SUCCESS ? 0 : -1;
#else
    uintptr_t pbase = target & ~(g_page_size - 1U);
    size_t plen = ((target + len) - pbase + g_page_size - 1U) & ~(g_page_size - 1U);
    if (mprotect((void *)pbase, plen, PROT_READ | PROT_WRITE | PROT_EXEC) != 0) return -1;
    memcpy((void *)target, bytes, len);
    mprotect((void *)pbase, plen, PROT_READ | PROT_EXEC);
    zeus_flush_icache((void *)target, len);
    return 0;
#endif
}

#ifdef __aarch64__
static int64_t s_ext(uint64_t val, int bits) {
    uint64_t s = 1ULL << (bits - 1);
    return (int64_t)((val ^ s) - s);
}
static void emit_u32(uint8_t **p, uint32_t w) {
    memcpy(*p, &w, 4);
    *p += 4;
}
static void emit_mov64_a64(uint8_t **p, uint8_t rd, uint64_t v) {
    emit_u32(p, 0xD2800000U | (((uint32_t)(v & 0xFFFFU)) << 5) | rd);
    emit_u32(p, 0xF2A00000U | (((uint32_t)((v >> 16) & 0xFFFFU)) << 5) | rd);
    emit_u32(p, 0xF2C00000U | (((uint32_t)((v >> 32) & 0xFFFFU)) << 5) | rd);
    emit_u32(p, 0xF2E00000U | (((uint32_t)((v >> 48) & 0xFFFFU)) << 5) | rd);
}
static void emit_abs_br_a64(uint8_t **p, uint8_t reg, uint64_t target) {
    emit_u32(p, 0x58000040U | (uint32_t)reg);
    emit_u32(p, 0xD61F0000U | ((uint32_t)reg << 5));
    memcpy(*p, &target, 8);
    *p += 8;
}
#ifdef __APPLE__
static void zeus_arm64_apply_hw_state(void) {
    arm_debug_state64_t dbg;
    memset(&dbg, 0, sizeof(dbg));
    for (size_t i = 0; i < g_num_hooks; i++) {
        if (g_hooks[i].mode_stealth && g_hooks[i].hw_slot >= 0 && g_hooks[i].hw_slot < ZEUS_MAX_HW && g_hooks[i].active) {
            int s = g_hooks[i].hw_slot;
            if ((g_tls_disabled_mask & (1U << (uint32_t)s)) == 0U) {
                dbg.__bvr[s] = (uint64_t)g_hooks[i].target_va;
                dbg.__bcr[s] = 0x1E5U;
            }
        }
    }
    thread_set_state(mach_thread_self(), ARM_DEBUG_STATE64, (thread_state_t)&dbg, ARM_DEBUG_STATE64_COUNT);
}
static void zeus_pthread_introspection_hook(unsigned int event, pthread_t thread, void *addr, size_t size) {
    if (g_prev_pthread_hook) g_prev_pthread_hook(event, thread, addr, size);
    if (event == PTHREAD_INTROSPECTION_THREAD_START && g_next_hw_slot > 0) {
        g_tls_disabled_mask = 0;
        g_tls_ret_sp = 0;
        zeus_arm64_apply_hw_state();
    }
}
static uint64_t zeus_on_stealth_return(uint32_t hook_id, uint64_t ret_val) {
    uint64_t args[8] = {0};
    uint64_t orig_lr = 0;
    if (hook_id < g_num_hooks) {
        zeus_hook_t *h = &g_hooks[hook_id];
        while (g_tls_ret_sp > 0U) {
            g_tls_ret_sp--;
            zeus_tls_ret_frame_t frame = g_tls_ret_stack[g_tls_ret_sp];
            if (frame.hw_slot >= 0 && frame.hw_slot < ZEUS_MAX_HW) {
                g_tls_disabled_mask &= ~(1U << (uint32_t)frame.hw_slot);
            }
            if (frame.hook_id == hook_id) {
                orig_lr = frame.orig_lr;
                break;
            }
        }
        zeus_write_event(2 /* FunctionExit */, hook_id, h->target_va, orig_lr, ret_val, args, "stealth_ret", 11);
        zeus_arm64_apply_hw_state();
    }
    return orig_lr;
}
static uintptr_t emit_arm64_stealth_ret_stub(uint32_t hook_id) {
    uint8_t *stub = zeus_jit_alloc(0, 80);
    if (!stub) return 0;
    zeus_jit_write(1);
    uint8_t *p = stub;
    emit_u32(&p, 0xA9BF07E0U); /* stp x0, x1, [sp, #-16]! */
    emit_u32(&p, 0xAA0003E1U); /* mov x1, x0 (ret_val) */
    emit_mov64_a64(&p, 0, (uint64_t)hook_id);
    emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_on_stealth_return);
    emit_u32(&p, 0xD63F0200U); /* blr x16 -> x0 = orig_lr */
    emit_u32(&p, 0xAA0003F0U); /* mov x16, x0 */
    emit_u32(&p, 0xA8C107E0U); /* ldp x0, x1, [sp], #16 */
    emit_u32(&p, 0xD61F0200U); /* br x16 */
    zeus_jit_write(0);
    zeus_flush_icache(stub, (size_t)(p - stub));
    return (uintptr_t)stub;
}
#endif
#endif
#if defined(__aarch64__) || defined(__x86_64__)
#define ZEUS_STALK_MAX_BLOCKS 512U
typedef struct {
    uintptr_t orig_pc;
    uintptr_t jit_va;
    uint32_t record_stores;
} zeus_stalk_entry_t;
static zeus_stalk_entry_t g_stalk_cache[ZEUS_STALK_MAX_BLOCKS];
static size_t g_stalk_count = 0;
static uint8_t *g_stalk_pool = NULL;
static size_t g_stalk_used = 0;
static size_t g_stalk_cap = 0;
static pthread_mutex_t g_stalk_lock = PTHREAD_MUTEX_INITIALIZER;
#ifdef __x86_64__
static _Thread_local uintptr_t g_stalk_store_addr = 0;
static _Thread_local uint32_t g_stalk_store_width = 0;
static _Thread_local uint8_t g_stalk_store_old[16];
static _Thread_local uint8_t g_stalk_store_active = 0;
#endif

static uint8_t *zeus_stalk_alloc(size_t sz) {
    sz = (sz + 15U) & ~15U;
    if (!g_stalk_pool) {
        g_stalk_cap = 512U * 1024U;
        int flags = MAP_PRIVATE | MAP_ANON;
#if defined(MAP_JIT) && defined(__aarch64__)
        flags |= MAP_JIT;
#endif
        g_stalk_pool = (uint8_t *)mmap(NULL, g_stalk_cap, PROT_READ | PROT_WRITE | PROT_EXEC,
                                       flags, -1, 0);
        if (g_stalk_pool == MAP_FAILED) g_stalk_pool = NULL;
    }
    if (!g_stalk_pool || g_stalk_used + sz > g_stalk_cap) return NULL;
    uint8_t *p = g_stalk_pool + g_stalk_used;
    g_stalk_used += sz;
    return p;
}
static void zeus_stalk_read_bytes(uintptr_t pc, uint8_t *dst, size_t n) {
    for (size_t off = 0; off < n; off++) {
        uintptr_t cur = pc + off;
        int patched = 0;
        for (size_t i = 0; i < g_num_hooks; i++) {
            if (g_hooks[i].mode_stalk && cur >= g_hooks[i].target_va && cur < g_hooks[i].target_va + 32U) {
                dst[off] = g_hooks[i].orig_bytes[cur - g_hooks[i].target_va];
                patched = 1;
                break;
            }
        }
        if (!patched) dst[off] = *(const uint8_t *)cur;
    }
}
#ifdef __aarch64__
static uint32_t zeus_stalk_read_insn(uintptr_t pc) {
    uint32_t w = 0;
    zeus_stalk_read_bytes(pc, (uint8_t *)&w, 4);
    return w;
}
#endif
static void zeus_stalk_on_bb(uintptr_t orig_pc) {
    uint64_t args[8] = {0};
    zeus_write_event_ex(8 /* BasicBlock */, 0, orig_pc, 0, 0, 0, args, NULL, 0);
}
#ifdef __aarch64__
static void zeus_stalk_on_store(uintptr_t orig_pc, uintptr_t addr, uint64_t new_val, uint32_t width) {
    if (addr < 0x10000ULL || width == 0 || width > 8) return;
    uint8_t buf[16];
    memcpy(buf, (const void *)addr, width);
    memcpy(buf + width, &new_val, width);
    uint64_t args[8] = {(uint64_t)addr, (uint64_t)width, new_val, 0, 0, 0, 0, 0};
    zeus_write_event_ex(7 /* MemWrite */, 0, orig_pc, 0, 0, 0, args, (const char *)buf, (size_t)width * 2U);
}
#endif
#ifdef __x86_64__
static void zeus_stalk_pre_store(uintptr_t addr, uint32_t width) {
    if (addr < 0x10000ULL || width == 0 || width > 16U) {
        g_stalk_store_active = 0;
        return;
    }
    g_stalk_store_addr = addr;
    g_stalk_store_width = width;
    memcpy(g_stalk_store_old, (const void *)addr, width);
    g_stalk_store_active = 1;
}
static void zeus_stalk_post_store(uintptr_t orig_pc) {
    if (!g_stalk_store_active || g_stalk_store_width == 0 || g_stalk_store_width > 16U) return;
    uint32_t w = g_stalk_store_width;
    uintptr_t addr = g_stalk_store_addr;
    uint8_t buf[32];
    memcpy(buf, g_stalk_store_old, w);
    memcpy(buf + w, (const void *)addr, w);
    uint64_t new_val = 0;
    memcpy(&new_val, buf + w, w < 8U ? w : 8U);
    uint64_t args[8] = {(uint64_t)addr, (uint64_t)w, new_val, 0, 0, 0, 0, 0};
    zeus_write_event_ex(7 /* MemWrite */, 0, orig_pc, 0, 0, 0, args, (const char *)buf, (size_t)w * 2U);
    g_stalk_store_active = 0;
}
#endif
static uintptr_t zeus_stalk_lookup(uintptr_t orig_pc, uint32_t record_stores);
static uintptr_t zeus_stalk_compile_block(uintptr_t start_pc, uint32_t record_stores);
static uintptr_t zeus_stalk_on_indirect(uintptr_t call_site, uintptr_t target, uint32_t record_stores) {
    uint64_t args[8] = {(uint64_t)target, 0, 0, 0, 0, 0, 0, 0};
    zeus_write_event_ex(3 /* IndirectCall */, 0, call_site, 0, target, 0, args, "stalk_ind", 9);
    return zeus_stalk_lookup(target, record_stores);
}
#endif
#ifdef __aarch64__
static void zeus_stalk_emit_save(uint8_t **p) {
    emit_u32(p, 0xD102C3FFU); /* sub sp, sp, #176 */
    emit_u32(p, 0xA90007E0U); /* stp x0, x1, [sp, #0] */
    emit_u32(p, 0xA9010FE2U); /* stp x2, x3, [sp, #16] */
    emit_u32(p, 0xA90217E4U); /* stp x4, x5, [sp, #32] */
    emit_u32(p, 0xA9031FE6U); /* stp x6, x7, [sp, #48] */
    emit_u32(p, 0xA90427E8U); /* stp x8, x9, [sp, #64] */
    emit_u32(p, 0xA9052FEAU); /* stp x10, x11, [sp, #80] */
    emit_u32(p, 0xA90637ECU); /* stp x12, x13, [sp, #96] */
    emit_u32(p, 0xA9073FEEU); /* stp x14, x15, [sp, #112] */
    emit_u32(p, 0xA90847F0U); /* stp x16, x17, [sp, #128] */
    emit_u32(p, 0xA90977F2U); /* stp x18, x29, [sp, #144] */
    emit_u32(p, 0xF90053FEU); /* str x30, [sp, #160] */
    emit_u32(p, 0xD53B4211U); /* mrs x17, nzcv */
    emit_u32(p, 0xF90057F1U); /* str x17, [sp, #168] */
}
static void zeus_stalk_emit_restore(uint8_t **p, int ret_to_x16) {
    if (ret_to_x16) {
        emit_u32(p, 0xF90043E0U); /* str x0, [sp, #128] */
    }
    emit_u32(p, 0xF94057F1U); /* ldr x17, [sp, #168] */
    emit_u32(p, 0xD51B4211U); /* msr nzcv, x17 */
    emit_u32(p, 0xA94007E0U); /* ldp x0, x1, [sp, #0] */
    emit_u32(p, 0xA9410FE2U); /* ldp x2, x3, [sp, #16] */
    emit_u32(p, 0xA94217E4U); /* ldp x4, x5, [sp, #32] */
    emit_u32(p, 0xA9431FE6U); /* ldp x6, x7, [sp, #48] */
    emit_u32(p, 0xA94427E8U); /* ldp x8, x9, [sp, #64] */
    emit_u32(p, 0xA9452FEAU); /* ldp x10, x11, [sp, #80] */
    emit_u32(p, 0xA94637ECU); /* ldp x12, x13, [sp, #96] */
    emit_u32(p, 0xA9473FEEU); /* ldp x14, x15, [sp, #112] */
    emit_u32(p, 0xA94847F0U); /* ldp x16, x17, [sp, #128] */
    emit_u32(p, 0xA94977F2U); /* ldp x18, x29, [sp, #144] */
    emit_u32(p, 0xF94053FEU); /* ldr x30, [sp, #160] */
    emit_u32(p, 0x9102C3FFU); /* add sp, sp, #176 */
}
static void zeus_stalk_emit_load_reg(uint8_t **p, uint8_t dst, uint8_t src) {
    if (src <= 18U) {
        uint32_t imm = (uint32_t)src; /* [sp, #(src*8)] */
        emit_u32(p, 0xF94003E0U | (imm << 10) | dst);
    } else if (src <= 28U) {
        emit_u32(p, 0xAA0003E0U | ((uint32_t)src << 16) | dst); /* mov dst, src */
    } else if (src == 29U) {
        emit_u32(p, 0xF94003E0U | (19U << 10) | dst); /* [sp, #152] */
    } else if (src == 30U) {
        emit_u32(p, 0xF94003E0U | (20U << 10) | dst); /* [sp, #160] */
    } else {
        emit_u32(p, 0xD2800000U | dst); /* mov dst, #0 (xzr) */
    }
}
static uintptr_t zeus_stalk_compile_block(uintptr_t start_pc, uint32_t record_stores) {
    uint8_t *blk = zeus_stalk_alloc(4096);
    if (!blk) return start_pc;
    zeus_jit_write(1);
    uint8_t *p = blk;

    /* Emit BasicBlock log at block entry */
    zeus_stalk_emit_save(&p);
    emit_mov64_a64(&p, 0, (uint64_t)start_pc);
    emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_on_bb);
    emit_u32(&p, 0xD63F0200U); /* blr x16 */
    zeus_stalk_emit_restore(&p, 0);

    uintptr_t cur = start_pc;
    for (size_t step = 0; step < 64 && (size_t)(p - blk) < 3500U; step++, cur += 4U) {
        uint32_t insn = zeus_stalk_read_insn(cur);

        /* Record non-stack stores (imm, unscaled, pre/post-index, register-offset) when record_stores != 0 */
        if (record_stores && ((insn & 0x3FC00000U) == 0x39000000U || (insn & 0x3FC00400U) == 0x38000000U ||
                              (insn & 0x3FE00C00U) == 0x38000400U || (insn & 0x3FE00C00U) == 0x38200800U)) {
            uint8_t rt = (uint8_t)(insn & 0x1FU);
            uint8_t rn = (uint8_t)((insn >> 5) & 0x1FU);
            if (rn != 31U) {
                uint32_t scale = insn >> 30;
                uint32_t width = 1U << scale;
                zeus_stalk_emit_save(&p);
                zeus_stalk_emit_load_reg(&p, 1, rn);
                if ((insn & 0x3FC00000U) == 0x39000000U) {
                    int64_t disp = (int64_t)(((insn >> 10) & 0xFFFU) << scale);
                    emit_mov64_a64(&p, 17, (uint64_t)disp);
                    emit_u32(&p, 0x8B110021U); /* add x1, x1, x17 */
                } else if ((insn & 0x3FE00C00U) == 0x38200800U) {
                    uint8_t rm = (uint8_t)((insn >> 16) & 0x1FU);
                    uint32_t opt = (insn >> 13) & 0x7U;
                    uint32_t sh = ((insn >> 12) & 1U) ? scale : 0U;
                    zeus_stalk_emit_load_reg(&p, 17, rm);
                    if (opt == 2U) emit_u32(&p, 0x2A1103F1U); /* uxtw x17, w17 */
                    else if (opt == 6U) emit_u32(&p, 0x93407E31U); /* sxtw x17, w17 */
                    emit_u32(&p, 0x8B110021U | (sh << 10)); /* add x1, x1, x17, lsl #sh */
                } else if ((insn & 0x3FE00C00U) == 0x38000000U || (insn & 0x3FE00C00U) == 0x38000C00U) {
                    int64_t disp = s_ext((insn >> 12) & 0x1FFU, 9);
                    emit_mov64_a64(&p, 17, (uint64_t)disp);
                    emit_u32(&p, 0x8B110021U);
                }
                zeus_stalk_emit_load_reg(&p, 2, rt);
                emit_mov64_a64(&p, 0, (uint64_t)cur);
                emit_mov64_a64(&p, 3, (uint64_t)width);
                emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_on_store);
                emit_u32(&p, 0xD63F0200U);
                zeus_stalk_emit_restore(&p, 0);
            }
        }

        if ((insn & 0x9F000000U) == 0x10000000U) { /* ADR */
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21);
            emit_mov64_a64(&p, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)cur + imm));
        } else if ((insn & 0x9F000000U) == 0x90000000U) { /* ADRP */
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21) << 12;
            emit_mov64_a64(&p, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)(cur & ~0xFFFULL) + imm));
        } else if ((insn & 0xFF000000U) == 0x58000000U || (insn & 0xFF000000U) == 0x18000000U) {
            uint8_t rt = (uint8_t)(insn & 0x1FU);
            int is64 = (insn & 0xFF000000U) == 0x58000000U;
            int64_t imm = s_ext((insn >> 5) & 0x7FFFFU, 19) << 2;
            emit_mov64_a64(&p, rt, (uint64_t)((int64_t)cur + imm));
            emit_u32(&p, (is64 ? 0xF9400000U : 0xB9400000U) | ((uint32_t)rt << 5) | rt);
        } else if ((insn & 0x7C000000U) == 0x14000000U) { /* B / BL imm26 */
            int link = (insn & 0x80000000U) != 0;
            int64_t imm = s_ext(insn & 0x03FFFFFFU, 26) << 2;
            uint64_t dest = (uint64_t)((int64_t)cur + imm);
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, dest);
            emit_mov64_a64(&p, 1, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            if (link) {
                emit_u32(&p, 0xD63F0200U); /* blr x16 */
            } else {
                emit_u32(&p, 0xD61F0200U); /* br x16 */
                break;
            }
        } else if ((insn & 0xFF000010U) == 0x54000000U || (insn & 0x7E000000U) == 0x34000000U ||
                   (insn & 0x7E000000U) == 0x36000000U) { /* B.cond / CBZ / CBNZ / TBZ / TBNZ */
            int is_tbz = (insn & 0x7E000000U) == 0x36000000U;
            int64_t imm = is_tbz ? (s_ext((insn >> 5) & 0x3FFFU, 14) << 2)
                                 : (s_ext((insn >> 5) & 0x7FFFFU, 19) << 2);
            uint64_t taken_pc = (uint64_t)((int64_t)cur + imm);
            uint64_t fall_pc = (uint64_t)(cur + 4U);
            uint32_t inv_op = ((insn & 0xFF000010U) == 0x54000000U)
                ? (insn ^ 0x1U)
                : (insn ^ 0x01000000U);
            uint8_t *patch_at = p;
            emit_u32(&p, 0); /* patched below once taken trampoline size is known */
            /* Taken branch path */
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, taken_pc);
            emit_mov64_a64(&p, 1, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            emit_u32(&p, 0xD61F0200U); /* br x16 */
            uint32_t words = (uint32_t)((p - patch_at) / 4);
            uint32_t patched = is_tbz
                ? ((inv_op & 0xFFF8001FU) | ((words & 0x3FFFU) << 5))
                : ((inv_op & 0xFF00001FU) | ((words & 0x7FFFFU) << 5));
            memcpy(patch_at, &patched, 4);
            /* Fallthrough path */
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, fall_pc);
            emit_mov64_a64(&p, 1, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            emit_u32(&p, 0xD61F0200U); /* br x16 */
            break;
        } else if ((insn & 0xFFFFFC1FU) == 0xD63F0000U || (insn & 0xFFFFFC1FU) == 0xD61F0000U) { /* BLR / BR Xn */
            int is_blr = (insn & 0xFFFFFC1FU) == 0xD63F0000U;
            uint8_t rn = (uint8_t)((insn >> 5) & 0x1FU);
            zeus_stalk_emit_save(&p);
            emit_mov64_a64(&p, 0, (uint64_t)cur);
            zeus_stalk_emit_load_reg(&p, 1, rn);
            emit_mov64_a64(&p, 2, (uint64_t)record_stores);
            emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_on_indirect);
            emit_u32(&p, 0xD63F0200U);
            zeus_stalk_emit_restore(&p, 1);
            if (is_blr) {
                emit_u32(&p, 0xD63F0200U); /* blr x16 */
            } else {
                emit_u32(&p, 0xD61F0200U); /* br x16 */
                break;
            }
        } else if (insn == 0xD65F03C0U) { /* RET */
            emit_u32(&p, insn);
            break;
        } else {
            emit_u32(&p, insn);
        }
    }
    zeus_jit_write(0);
    zeus_flush_icache(blk, (size_t)(p - blk));
    return (uintptr_t)blk;
}
static int install_stalk_hook(zeus_hook_t *h) {
    memcpy(h->orig_bytes, (const void *)h->target_va, 32);
    uint8_t *entry = zeus_jit_alloc(h->target_va, 256);
    if (!entry) return -1;
    uint8_t patch[16];
    int64_t d = (int64_t)(uintptr_t)entry - (int64_t)h->target_va;
    size_t stolen = (d >= -0x08000000LL && d <= 0x07FFFFFCLL) ? 4 : 16;

    zeus_jit_write(1);
    uint8_t *p = entry;
    uint32_t rec_stores = (h->mode_stalk == 2U) ? 1U : 0U;
    zeus_stalk_emit_save(&p);
    emit_mov64_a64(&p, 0, (uint64_t)h->target_va);
    emit_mov64_a64(&p, 1, (uint64_t)rec_stores);
    emit_mov64_a64(&p, 16, (uint64_t)(uintptr_t)zeus_stalk_lookup);
    emit_u32(&p, 0xD63F0200U);
    zeus_stalk_emit_restore(&p, 1);
    emit_u32(&p, 0xD61F0200U); /* br x16 */
    zeus_jit_write(0);
    zeus_flush_icache(entry, (size_t)(p - entry));

    if (stolen == 4) {
        uint32_t b_enc = 0x14000000U | (((uint32_t)(d >> 2)) & 0x03FFFFFFU);
        memcpy(patch, &b_enc, 4);
    } else {
        uint8_t *pp = patch;
        emit_abs_br_a64(&pp, 16, (uint64_t)(uintptr_t)entry);
    }
    h->bridge_va = (uintptr_t)entry;
    return zeus_patch_code(h->target_va, patch, stolen);
}
#elif defined(__x86_64__)
static void emit_u8_x64(uint8_t **p, uint8_t b) {
    **p = b;
    (*p)++;
}
static void emit_u32_x64(uint8_t **p, uint32_t v) {
    memcpy(*p, &v, 4);
    *p += 4;
}
static void emit_u64_x64(uint8_t **p, uint64_t v) {
    memcpy(*p, &v, 8);
    *p += 8;
}
static void emit_movabs_x64(uint8_t **p, uint8_t reg, uint64_t val) {
    emit_u8_x64(p, (reg >= 8U) ? 0x49U : 0x48U);
    emit_u8_x64(p, (uint8_t)(0xB8U + (reg & 7U)));
    emit_u64_x64(p, val);
}
static void emit_x64_save_regs(uint8_t **p) {
    /* lea rsp, [rsp - 136] (preserves rflags + 128B red zone + 8B slot) */
    uint8_t lea_dn[] = {0x48, 0x8D, 0xA4, 0x24, 0x78, 0xFF, 0xFF, 0xFF};
    memcpy(*p, lea_dn, sizeof(lea_dn)); *p += sizeof(lea_dn);
    emit_u8_x64(p, 0x9C); /* pushfq */
    uint8_t pushes[] = {
        0x50, 0x51, 0x52, 0x53, 0x55, 0x56, 0x57,
        0x41, 0x50, 0x41, 0x51, 0x41, 0x52, 0x41, 0x53,
        0x41, 0x54, 0x41, 0x55, 0x41, 0x56, 0x41, 0x57
    };
    memcpy(*p, pushes, sizeof(pushes)); *p += sizeof(pushes);
}
static void emit_x64_align_call(uint8_t **p, uint64_t fn_addr) {
    /* mov r11, rsp; and rsp, -16; sub rsp, 8; push r11; sub rsp, 128; save xmm0..7; call r11; restore xmm0..7; add rsp, 128; pop rsp */
    uint8_t pre[] = {
        0x49, 0x89, 0xE3, 0x48, 0x83, 0xE4, 0xF0, 0x48, 0x83, 0xEC, 0x08, 0x41, 0x53,
        0x48, 0x81, 0xEC, 0x80, 0x00, 0x00, 0x00
    };
    memcpy(*p, pre, sizeof(pre)); *p += sizeof(pre);
    for (uint8_t r = 0; r < 8U; r++) {
        emit_u8_x64(p, 0xF3U); emit_u8_x64(p, 0x0FU); emit_u8_x64(p, 0x7FU);
        emit_u8_x64(p, (uint8_t)(0x44U | (r << 3)));
        emit_u8_x64(p, 0x24U);
        emit_u8_x64(p, (uint8_t)(r * 16U));
    }
    emit_movabs_x64(p, 11, fn_addr);
    emit_u8_x64(p, 0x41); emit_u8_x64(p, 0xFF); emit_u8_x64(p, 0xD3); /* call r11 */
    for (uint8_t r = 0; r < 8U; r++) {
        emit_u8_x64(p, 0xF3U); emit_u8_x64(p, 0x0FU); emit_u8_x64(p, 0x6FU);
        emit_u8_x64(p, (uint8_t)(0x44U | (r << 3)));
        emit_u8_x64(p, 0x24U);
        emit_u8_x64(p, (uint8_t)(r * 16U));
    }
    uint8_t post[] = {0x48, 0x81, 0xC4, 0x80, 0x00, 0x00, 0x00, 0x5C};
    memcpy(*p, post, sizeof(post)); *p += sizeof(post);
}
static void emit_x64_restore_regs(uint8_t **p, int ret_to_slot) {
    if (ret_to_slot) {
        /* mov [rsp + 128], rax */
        uint8_t st[] = {0x48, 0x89, 0x84, 0x24, 0x80, 0x00, 0x00, 0x00};
        memcpy(*p, st, sizeof(st)); *p += sizeof(st);
    }
    uint8_t pops[] = {
        0x41, 0x5F, 0x41, 0x5E, 0x41, 0x5D, 0x41, 0x5C,
        0x41, 0x5B, 0x41, 0x5A, 0x41, 0x59, 0x41, 0x58,
        0x5F, 0x5E, 0x5D, 0x5B, 0x5A, 0x59, 0x58
    };
    memcpy(*p, pops, sizeof(pops)); *p += sizeof(pops);
    emit_u8_x64(p, 0x9D); /* popfq */
    /* lea rsp, [rsp + 136] */
    uint8_t lea_up[] = {0x48, 0x8D, 0xA4, 0x24, 0x88, 0x00, 0x00, 0x00};
    memcpy(*p, lea_up, sizeof(lea_up)); *p += sizeof(lea_up);
}
static void emit_x64_slot_jmp(uint8_t **p, int is_call) {
    /* jmp/call qword ptr [rsp - 136] */
    uint8_t code[] = {0xFF, is_call ? (uint8_t)0x94 : (uint8_t)0xA4, 0x24, 0x78, 0xFF, 0xFF, 0xFF};
    memcpy(*p, code, sizeof(code)); *p += sizeof(code);
}
static void emit_x64_load_saved_reg(uint8_t **p, uint8_t dst_reg, uint8_t src_reg) {
    static const int8_t slot_off[16] = {
        112, 104, 96, 88, -1, 80, 72, 64,
        56, 48, 40, 32, 24, 16, 8, 0
    };
    if (src_reg == 4U) {
        /* lea dst, [rsp + 264] */
        emit_u8_x64(p, (dst_reg >= 8U) ? 0x4CU : 0x48U);
        emit_u8_x64(p, 0x8DU);
        emit_u8_x64(p, (uint8_t)(0x84U | ((dst_reg & 7U) << 3)));
        emit_u8_x64(p, 0x24U);
        emit_u32_x64(p, 264U);
        return;
    }
    uint8_t off = (uint8_t)slot_off[src_reg & 15U];
    emit_u8_x64(p, (dst_reg >= 8U) ? 0x4CU : 0x48U);
    emit_u8_x64(p, 0x8BU);
    emit_u8_x64(p, (uint8_t)(0x44U | ((dst_reg & 7U) << 3)));
    emit_u8_x64(p, 0x24U);
    emit_u8_x64(p, off);
}

enum {
    X64_FLOW_NORMAL = 0,
    X64_FLOW_JMP = 1,
    X64_FLOW_CALL = 2,
    X64_FLOW_JCC = 3,
    X64_FLOW_IND_JMP = 4,
    X64_FLOW_IND_CALL = 5,
    X64_FLOW_RET = 6
};

typedef struct {
    size_t len;
    size_t rex_off;
    size_t modrm_off;
    size_t modrm_end;
    size_t disp_off;
    uint8_t rex;
    uint8_t modrm;
    uint8_t has_rex;
    uint8_t has_modrm;
    uint8_t is_rip_rel;
    uint8_t is_mem_store;
    uint8_t is_stos;
    uint8_t is_stack_mem;
    uint8_t store_width;
    uint8_t flow;
    uint8_t jcc_cc;
    int64_t rel_disp;
    uint64_t rip_target;
} zeus_x64_insn_t;

static int zeus_x64_decode(const uint8_t *p, uintptr_t pc, zeus_x64_insn_t *out) {
    memset(out, 0, sizeof(*out));
    size_t i = 0;
    int has_66 = 0, has_f2 = 0, has_f3 = 0;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) {
        out->len = 4;
        return 1;
    }
    while (i < 6 && (p[i] == 0x66 || p[i] == 0x67 || p[i] == 0xF0 || p[i] == 0xF2 ||
                     p[i] == 0xF3 || p[i] == 0x2E || p[i] == 0x36 || p[i] == 0x3E ||
                     p[i] == 0x26 || p[i] == 0x64 || p[i] == 0x65)) {
        if (p[i] == 0x66) has_66 = 1;
        else if (p[i] == 0xF2) has_f2 = 1;
        else if (p[i] == 0xF3) has_f3 = 1;
        i++;
    }
    if ((p[i] & 0xF0U) == 0x40U) {
        out->has_rex = 1;
        out->rex_off = i;
        out->rex = p[i++];
    }
    uint8_t rexw = (out->rex & 8U) != 0;
    uint8_t op = p[i++];
    int need_modrm = 0;
    size_t imm_bytes = 0;
    uint8_t op2 = 0;
    int is_0f = 0;

    if (op == 0x0F) {
        is_0f = 1;
        op2 = p[i++];
        if (op2 >= 0x80U && op2 <= 0x8FU) {
            int32_t d = 0;
            memcpy(&d, p + i, 4);
            out->flow = X64_FLOW_JCC;
            out->jcc_cc = (uint8_t)(op2 & 0x0FU);
            out->rel_disp = (int64_t)d;
            out->len = i + 4;
            return 1;
        }
        if (op2 == 0x05U || op2 == 0x31U || op2 == 0x0BU || op2 == 0xA2U || op2 == 0xAEU) {
            if (op2 == 0xAEU) need_modrm = 1;
            else { out->len = i; return 1; }
        } else if (op2 == 0x38U || op2 == 0x3AU) {
            (void)p[i++]; /* 3-byte opcode op3 */
            need_modrm = 1;
            if (op2 == 0x3AU) imm_bytes = 1;
        } else {
            need_modrm = 1;
            if (op2 == 0xBAU || op2 == 0x70U || op2 == 0x71U || op2 == 0x72U || op2 == 0x73U ||
                op2 == 0xA4U || op2 == 0xACU || op2 == 0xC2U || (op2 >= 0xC4U && op2 <= 0xC6U)) {
                imm_bytes = 1;
            }
        }
    } else if ((op >= 0x50U && op <= 0x5FU) || op == 0x90U || op == 0x98U || op == 0x99U ||
               op == 0xC9U || op == 0xCCU || op == 0xF4U || (op >= 0xA4U && op <= 0xA7U) ||
               (op >= 0xACU && op <= 0xAFU)) {
        out->len = i;
        return 1;
    } else if (op == 0xAAU || op == 0xABU) {
        out->is_mem_store = 1;
        out->is_stos = 1;
        out->store_width = (op == 0xAAU) ? 1U : (rexw ? 8U : (has_66 ? 2U : 4U));
        out->len = i;
        return 1;
    } else if (op == 0xC3U || op == 0xC2U) {
        out->flow = X64_FLOW_RET;
        out->len = i + (op == 0xC2U ? 2U : 0U);
        return 1;
    } else if (op == 0xE8U || op == 0xE9U) {
        int32_t d = 0;
        memcpy(&d, p + i, 4);
        out->flow = (op == 0xE8U) ? X64_FLOW_CALL : X64_FLOW_JMP;
        out->rel_disp = (int64_t)d;
        out->len = i + 4;
        return 1;
    } else if (op == 0xEBU) {
        int8_t d = (int8_t)p[i];
        out->flow = X64_FLOW_JMP;
        out->rel_disp = (int64_t)d;
        out->len = i + 1;
        return 1;
    } else if (op >= 0x70U && op <= 0x7FU) {
        int8_t d = (int8_t)p[i];
        out->flow = X64_FLOW_JCC;
        out->jcc_cc = (uint8_t)(op & 0x0FU);
        out->rel_disp = (int64_t)d;
        out->len = i + 1;
        return 1;
    } else if (op == 0x68U || op == 0xA9U) {
        out->len = i + (has_66 ? 2U : 4U);
        return 1;
    } else if (op == 0x6AU || op == 0xA8U) {
        out->len = i + 1U;
        return 1;
    } else if (op >= 0xB0U && op <= 0xB7U) {
        out->len = i + 1U;
        return 1;
    } else if (op >= 0xB8U && op <= 0xBFU) {
        out->len = i + (rexw ? 8U : (has_66 ? 2U : 4U));
        return 1;
    } else if (op < 0x40U) {
        uint8_t sub = op & 7U;
        if (sub < 4U) need_modrm = 1;
        else if (sub == 4U) { out->len = i + 1U; return 1; }
        else if (sub == 5U) { out->len = i + (has_66 ? 2U : 4U); return 1; }
        else return 0;
    } else if (op == 0x63U || (op >= 0x84U && op <= 0x8FU) || op == 0xD0U || op == 0xD1U ||
               op == 0xD2U || op == 0xD3U || op == 0xFEU || op == 0xFFU) {
        need_modrm = 1;
    } else if (op == 0x80U || op == 0x82U || op == 0x83U || op == 0xC0U || op == 0xC1U ||
               op == 0xC6U || op == 0x6BU) {
        need_modrm = 1;
        imm_bytes = 1;
    } else if (op == 0x81U || op == 0xC7U || op == 0x69U) {
        need_modrm = 1;
        imm_bytes = has_66 ? 2U : 4U;
    } else if (op == 0xF6U || op == 0xF7U) {
        need_modrm = 1;
    } else {
        return 0;
    }

    if (need_modrm) {
        out->has_modrm = 1;
        out->modrm_off = i;
        uint8_t m = p[i++];
        out->modrm = m;
        uint8_t mod = m >> 6, reg = (m >> 3) & 7U, rm = m & 7U;
        if (op == 0xF6U && (reg == 0U || reg == 1U)) imm_bytes = 1;
        else if (op == 0xF7U && (reg == 0U || reg == 1U)) imm_bytes = has_66 ? 2U : 4U;

        if (mod != 3U && rm == 4U) {
            uint8_t sib = p[i++];
            uint8_t base_reg = (uint8_t)((sib & 7U) | ((out->rex & 1U) << 3));
            if (mod == 0U && (sib & 7U) == 5U) {
                out->disp_off = i;
                i += 4;
            } else if (base_reg == 4U || base_reg == 5U) {
                out->is_stack_mem = 1;
            }
        } else if (mod == 0U && rm == 5U) {
            out->disp_off = i;
            out->is_rip_rel = 1;
            i += 4;
        } else if (mod != 3U) {
            uint8_t base_reg = (uint8_t)(rm | ((out->rex & 1U) << 3));
            if (base_reg == 4U || base_reg == 5U) out->is_stack_mem = 1;
        }
        if (mod == 1U) {
            if (!out->disp_off) out->disp_off = i;
            i += 1;
        } else if (mod == 2U) {
            if (!out->disp_off) out->disp_off = i;
            i += 4;
        }
        out->modrm_end = i;

        if (!is_0f && op == 0xFFU) {
            if (reg == 2U) out->flow = X64_FLOW_IND_CALL;
            else if (reg == 4U) out->flow = X64_FLOW_IND_JMP;
        }
        if (mod != 3U) {
            if (!is_0f) {
                if (op == 0x88U || op == 0xC6U || op == 0xFEU ||
                    (op < 0x38U && (op & 7U) == 0U) ||
                    ((op == 0x80U || op == 0x82U || op == 0xC0U || op == 0xD0U || op == 0xD2U) && reg < 7U)) {
                    out->is_mem_store = 1;
                    out->store_width = 1U;
                } else if (op == 0x89U || op == 0xC7U ||
                           (op < 0x38U && (op & 7U) == 1U) ||
                           ((op == 0x81U || op == 0x83U || op == 0xC1U || op == 0xD1U || op == 0xD3U) && reg < 7U) ||
                           (op == 0xFFU && reg <= 1U) ||
                           ((op == 0xF6U || op == 0xF7U) && (reg == 2U || reg == 3U))) {
                    out->is_mem_store = 1;
                    out->store_width = (op == 0xF6U) ? 1U : (rexw ? 8U : (has_66 ? 2U : 4U));
                }
            } else if (op2 == 0x11U || op2 == 0x29U || op2 == 0x7FU || op2 == 0xE7U) {
                out->is_mem_store = 1;
                out->store_width = (has_f2 || has_f3 || has_66) ? 16U : 16U;
            } else if (op2 == 0x7EU) {
                out->is_mem_store = 1;
                out->store_width = rexw ? 8U : 4U;
            } else if (op2 == 0xB0U || op2 == 0xC0U) {
                out->is_mem_store = 1;
                out->store_width = 1U;
            } else if (op2 == 0xB1U || op2 == 0xC1U) {
                out->is_mem_store = 1;
                out->store_width = rexw ? 8U : (has_66 ? 2U : 4U);
            }
        }
    }
    i += imm_bytes;
    out->len = i;
    if (out->is_rip_rel) {
        int32_t d = 0;
        memcpy(&d, p + out->disp_off, 4);
        out->rip_target = (uint64_t)((int64_t)(pc + out->len) + (int64_t)d);
    }
    return 1;
}

static void emit_x64_rip_relocated(uint8_t **p, const uint8_t *raw, const zeus_x64_insn_t *ins) {
    int64_t new_disp = (int64_t)ins->rip_target - (int64_t)((uintptr_t)(*p) + ins->len);
    if (new_disp >= INT32_MIN && new_disp <= INT32_MAX) {
        memcpy(*p, raw, ins->len);
        int32_t d32 = (int32_t)new_disp;
        memcpy((*p) + ins->disp_off, &d32, 4);
        *p += ins->len;
        return;
    }
    /* Far RIP-relative relocation via r11 (or r10 if reg==r11), saving scratch below red zone at [rsp-136] */
    uint8_t reg_field = (uint8_t)(((ins->modrm >> 3) & 7U) | ((ins->rex & 4U) ? 8U : 0U));
    uint8_t sc = (reg_field == 11U) ? 10U : 11U;
    /* mov [rsp - 136], sc */
    emit_u8_x64(p, 0x4CU); emit_u8_x64(p, 0x89U);
    emit_u8_x64(p, (uint8_t)(0x84U | ((sc & 7U) << 3)));
    emit_u8_x64(p, 0x24U); emit_u32_x64(p, 0xFFFFFF78U);
    emit_movabs_x64(p, sc, ins->rip_target);
    /* Rewrite ModRM [rip+disp32] -> [sc] (mod=0, rm=sc&7, REX.B=1) */
    if (ins->has_rex) {
        memcpy(*p, raw, ins->modrm_off);
        (*p)[ins->rex_off] |= 0x01U;
        *p += ins->modrm_off;
    } else {
        size_t pre_len = ins->modrm_off > 0 ? ins->modrm_off - 1U : 0;
        /* Insert REX.B=0x41 right before opcode (Wait: handle 0F two-byte opcode!) */
        size_t op_off = (ins->modrm_off >= 2 && raw[ins->modrm_off - 2] == 0x0F)
            ? ins->modrm_off - 2U : ins->modrm_off - 1U;
        if (op_off > 0) { memcpy(*p, raw, op_off); *p += op_off; }
        emit_u8_x64(p, 0x41U);
        size_t op_bytes = ins->modrm_off - op_off;
        memcpy(*p, raw + op_off, op_bytes); *p += op_bytes;
        (void)pre_len;
    }
    emit_u8_x64(p, (uint8_t)((ins->modrm & ~0xC7U) | (sc & 7U)));
    size_t tail = ins->len - (ins->disp_off + 4U);
    if (tail > 0) { memcpy(*p, raw + ins->disp_off + 4U, tail); *p += tail; }
    /* mov sc, [rsp - 136] */
    emit_u8_x64(p, 0x4CU); emit_u8_x64(p, 0x8BU);
    emit_u8_x64(p, (uint8_t)(0x84U | ((sc & 7U) << 3)));
    emit_u8_x64(p, 0x24U); emit_u32_x64(p, 0xFFFFFF78U);
}

static void emit_x64_lea_ea_to_rdi(uint8_t **p, const uint8_t *raw, const zeus_x64_insn_t *ins) {
    if (ins->is_stos) {
        /* rdi already holds destination; mov rdi, rdi is a no-op */
        return;
    }
    if (ins->is_rip_rel) {
        emit_movabs_x64(p, 7 /* rdi */, ins->rip_target);
        return;
    }
    uint8_t lea_rex = (uint8_t)(0x48U | (ins->rex & 0x03U));
    emit_u8_x64(p, lea_rex);
    emit_u8_x64(p, 0x8DU);
    emit_u8_x64(p, (uint8_t)((ins->modrm & 0xC7U) | (7U << 3)));
    size_t extra = ins->modrm_end - (ins->modrm_off + 1U);
    if (extra > 0) {
        memcpy(*p, raw + ins->modrm_off + 1U, extra);
        *p += extra;
    }
}

static uintptr_t zeus_stalk_compile_block(uintptr_t start_pc, uint32_t record_stores) {
    uint8_t *blk = zeus_stalk_alloc(8192);
    if (!blk) return start_pc;
    uint8_t *p = blk;

    /* Emit BasicBlock log at block entry */
    emit_x64_save_regs(&p);
    emit_movabs_x64(&p, 7 /* rdi */, (uint64_t)start_pc);
    emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_on_bb);
    emit_x64_restore_regs(&p, 0);

    uintptr_t cur = start_pc;
    uint8_t raw[32];
    for (size_t step = 0; step < 64 && (size_t)(p - blk) < 7000U; step++) {
        zeus_stalk_read_bytes(cur, raw, 16);
        zeus_x64_insn_t ins;
        if (!zeus_x64_decode(raw, cur, &ins) || ins.len == 0 || ins.len > 15U) {
            emit_movabs_x64(&p, 11, (uint64_t)cur);
            emit_u8_x64(&p, 0x41); emit_u8_x64(&p, 0xFF); emit_u8_x64(&p, 0xE3); /* jmp r11 */
            break;
        }

        if (record_stores && ins.is_mem_store && !ins.is_stack_mem && ins.store_width > 0) {
            emit_x64_save_regs(&p);
            emit_x64_lea_ea_to_rdi(&p, raw, &ins);
            emit_movabs_x64(&p, 6 /* rsi */, (uint64_t)ins.store_width);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_pre_store);
            emit_x64_restore_regs(&p, 0);
        }

        if (ins.flow == X64_FLOW_JMP) {
            uint64_t dest = (uint64_t)((int64_t)(cur + ins.len) + ins.rel_disp);
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, dest);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 0);
            break;
        } else if (ins.flow == X64_FLOW_CALL) {
            uint64_t dest = (uint64_t)((int64_t)(cur + ins.len) + ins.rel_disp);
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, dest);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 1);
        } else if (ins.flow == X64_FLOW_JCC) {
            uint64_t taken_pc = (uint64_t)((int64_t)(cur + ins.len) + ins.rel_disp);
            uint64_t fall_pc = (uint64_t)(cur + ins.len);
            emit_u8_x64(&p, 0x0FU);
            emit_u8_x64(&p, (uint8_t)(0x80U | (ins.jcc_cc ^ 1U)));
            uint8_t *patch_disp = p;
            emit_u32_x64(&p, 0);
            /* Taken path */
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, taken_pc);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 0);
            int32_t skip_sz = (int32_t)(p - (patch_disp + 4));
            memcpy(patch_disp, &skip_sz, 4);
            /* Fallthrough path */
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7, fall_pc);
            emit_movabs_x64(&p, 6, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, 0);
            break;
        } else if (ins.flow == X64_FLOW_IND_CALL || ins.flow == X64_FLOW_IND_JMP) {
            int is_call = (ins.flow == X64_FLOW_IND_CALL);
            uint8_t mod = ins.modrm >> 6, rm = ins.modrm & 7U;
            emit_x64_save_regs(&p);
            if (mod == 3U) {
                uint8_t target_reg = (uint8_t)(rm | ((ins.rex & 1U) << 3));
                emit_x64_load_saved_reg(&p, 6 /* rsi */, target_reg);
            } else if (ins.is_rip_rel) {
                emit_movabs_x64(&p, 6, ins.rip_target);
                emit_u8_x64(&p, 0x48U); emit_u8_x64(&p, 0x8BU); emit_u8_x64(&p, 0x36U); /* mov rsi, [rsi] */
            } else {
                emit_x64_lea_ea_to_rdi(&p, raw, &ins);
                emit_u8_x64(&p, 0x48U); emit_u8_x64(&p, 0x8BU); emit_u8_x64(&p, 0x37U); /* mov rsi, [rdi] */
            }
            emit_movabs_x64(&p, 7 /* rdi */, (uint64_t)cur);
            emit_movabs_x64(&p, 2 /* rdx */, (uint64_t)record_stores);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_on_indirect);
            emit_x64_restore_regs(&p, 1);
            emit_x64_slot_jmp(&p, is_call);
            if (!is_call) break;
        } else if (ins.flow == X64_FLOW_RET) {
            memcpy(p, raw, ins.len);
            p += ins.len;
            break;
        } else if (ins.is_rip_rel) {
            emit_x64_rip_relocated(&p, raw, &ins);
        } else {
            memcpy(p, raw, ins.len);
            p += ins.len;
        }

        if (record_stores && ins.is_mem_store && !ins.is_stack_mem && ins.store_width > 0) {
            emit_x64_save_regs(&p);
            emit_movabs_x64(&p, 7 /* rdi */, (uint64_t)cur);
            emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_post_store);
            emit_x64_restore_regs(&p, 0);
        }

        cur += ins.len;
    }
    zeus_flush_icache(blk, (size_t)(p - blk));
    return (uintptr_t)blk;
}
static int install_stalk_hook(zeus_hook_t *h) {
    memcpy(h->orig_bytes, (const void *)h->target_va, 32);
    uint8_t *entry = zeus_jit_alloc(h->target_va, 256);
    if (!entry) return -1;
    uint32_t rec_stores = (h->mode_stalk == 2U) ? 1U : 0U;
    uint8_t *p = entry;
    emit_x64_save_regs(&p);
    emit_movabs_x64(&p, 7, (uint64_t)h->target_va);
    emit_movabs_x64(&p, 6, (uint64_t)rec_stores);
    emit_x64_align_call(&p, (uint64_t)(uintptr_t)zeus_stalk_lookup);
    emit_x64_restore_regs(&p, 1);
    emit_x64_slot_jmp(&p, 0);
    zeus_flush_icache(entry, (size_t)(p - entry));

    int64_t rel = (int64_t)(uintptr_t)entry - (int64_t)(h->target_va + 5);
    size_t min_patch = (rel >= INT32_MIN && rel <= INT32_MAX) ? 5U : 14U;
    size_t stolen = 0;
    while (stolen < min_patch) {
        zeus_x64_insn_t ins;
        if (!zeus_x64_decode(h->orig_bytes + stolen, h->target_va + stolen, &ins) || ins.len == 0) {
            return -1;
        }
        stolen += ins.len;
        if (stolen > 32U) return -1;
    }
    uint8_t patch[32];
    if (min_patch == 5U) {
        patch[0] = 0xE9U;
        int32_t r32 = (int32_t)rel;
        memcpy(patch + 1, &r32, 4);
    } else {
        patch[0] = 0xFFU; patch[1] = 0x25U; memset(patch + 2, 0, 4);
        uint64_t eva = (uint64_t)(uintptr_t)entry;
        memcpy(patch + 6, &eva, 8);
    }
    for (size_t k = min_patch; k < stolen; k++) patch[k] = 0x90U;
    h->bridge_va = (uintptr_t)entry;
    return zeus_patch_code(h->target_va, patch, stolen);
}
#endif
#ifdef __aarch64__
static int install_inline_hook(zeus_hook_t *h) {
    uint8_t *tramp = zeus_jit_alloc(h->target_va, 192);
    uint8_t *bridge = zeus_jit_alloc(h->target_va, 192);
    if (!tramp || !bridge) return -1;
    uint8_t patch[16];
    int64_t d = (int64_t)(uintptr_t)bridge - (int64_t)h->target_va;
    size_t stolen = (d >= -0x08000000LL && d <= 0x07FFFFFCLL) ? 4 : 16;

    zeus_jit_write(1);
    uint8_t *tp = tramp;
    for (size_t idx = 0; idx < stolen / 4; idx++) {
        uintptr_t pc = h->target_va + idx * 4;
        uint32_t insn = 0;
        memcpy(&insn, (const void *)pc, 4);
        if ((insn & 0x9F000000U) == 0x10000000U) {
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21);
            emit_mov64_a64(&tp, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)pc + imm));
        } else if ((insn & 0x9F000000U) == 0x90000000U) {
            int64_t imm = s_ext((((insn >> 5) & 0x7FFFFULL) << 2) | ((insn >> 29) & 3ULL), 21) << 12;
            emit_mov64_a64(&tp, (uint8_t)(insn & 0x1FU), (uint64_t)((int64_t)(pc & ~0xFFFULL) + imm));
        } else if ((insn & 0x7C000000U) == 0x14000000U) {
            int link = (insn & 0x80000000U) != 0;
            int64_t imm = s_ext(insn & 0x03FFFFFFU, 26) << 2;
            uint64_t dest = (uint64_t)((int64_t)pc + imm);
            if (link) { emit_u32(&tp, 0x100000BEU); }
            emit_abs_br_a64(&tp, 17, dest);
        } else if ((insn & 0x7E000000U) == 0x34000000U) {
            int64_t imm = s_ext((insn >> 5) & 0x7FFFFU, 19) << 2;
            uint64_t dest = (uint64_t)((int64_t)pc + imm);
            emit_u32(&tp, ((insn & 0xFF00001FU) ^ 0x01000000U) | (5U << 5));
            emit_abs_br_a64(&tp, 17, dest);
        } else if ((insn & 0x7E000000U) == 0x36000000U) {
            int64_t imm = s_ext((insn >> 5) & 0x3FFFU, 14) << 2;
            uint64_t dest = (uint64_t)((int64_t)pc + imm);
            emit_u32(&tp, ((insn & 0xFFF8001FU) ^ 0x01000000U) | (5U << 5));
            emit_abs_br_a64(&tp, 17, dest);
        } else if ((insn & 0xFF000000U) == 0x58000000U || (insn & 0xFF000000U) == 0x18000000U) {
            uint8_t rt = (uint8_t)(insn & 0x1FU);
            int is64 = (insn & 0xFF000000U) == 0x58000000U;
            int64_t imm = s_ext((insn >> 5) & 0x7FFFFU, 19) << 2;
            emit_mov64_a64(&tp, rt, (uint64_t)((int64_t)pc + imm));
            emit_u32(&tp, (is64 ? 0xF9400000U : 0xB9400000U) | ((uint32_t)rt << 5) | rt);
        } else {
            emit_u32(&tp, insn);
        }
    }
    emit_abs_br_a64(&tp, 16, (uint64_t)(h->target_va + stolen));

    uint8_t *bp = bridge;
    emit_u32(&bp, 0xA9BA7BFDU);
    emit_u32(&bp, 0xA90107E0U);
    emit_u32(&bp, 0xA9020FE2U);
    emit_u32(&bp, 0xA90317E4U);
    emit_u32(&bp, 0xA9041FE6U);
    emit_u32(&bp, 0xF9002BFEU);
    emit_mov64_a64(&bp, 0, (uint64_t)h->id);
    emit_u32(&bp, 0x910043E1U);
    emit_mov64_a64(&bp, 16, (uint64_t)(uintptr_t)zeus_on_hook);
    emit_u32(&bp, 0xD63F0200U);
    emit_u32(&bp, 0xA9441FE6U);
    emit_u32(&bp, 0xA94317E4U);
    emit_u32(&bp, 0xA9420FE2U);
    emit_u32(&bp, 0xA94107E0U);
    emit_u32(&bp, 0xA8C67BFDU);
    emit_abs_br_a64(&bp, 16, (uint64_t)(uintptr_t)tramp);
    zeus_jit_write(0);
    zeus_flush_icache(tramp, (size_t)(tp - tramp));
    zeus_flush_icache(bridge, (size_t)(bp - bridge));

    if (stolen == 4) {
        uint32_t b_enc = 0x14000000U | (((uint32_t)(d >> 2)) & 0x03FFFFFFU);
        memcpy(patch, &b_enc, 4);
    } else {
        uint8_t *pp = patch;
        emit_abs_br_a64(&pp, 16, (uint64_t)(uintptr_t)bridge);
    }
    h->trampoline_va = (uintptr_t)tramp;
    h->bridge_va = (uintptr_t)bridge;
    if (h->capture_ret && h->ret_stub_va == 0) {
        uint8_t *rstub = zeus_jit_alloc(0, 80);
        if (rstub) {
            zeus_jit_write(1);
            uint8_t *rp = rstub;
            emit_u32(&rp, 0xA9BF07E0U); /* stp x0, x1, [sp, #-16]! */
            emit_u32(&rp, 0xAA0003E1U); /* mov x1, x0 */
            emit_mov64_a64(&rp, 0, (uint64_t)h->id);
            emit_mov64_a64(&rp, 16, (uint64_t)(uintptr_t)zeus_on_inline_return);
            emit_u32(&rp, 0xD63F0200U); /* blr x16 -> x0 = orig_ret */
            emit_u32(&rp, 0xAA0003F0U); /* mov x16, x0 */
            emit_u32(&rp, 0xA8C107E0U); /* ldp x0, x1, [sp], #16 */
            emit_u32(&rp, 0xD61F0200U); /* br x16 */
            zeus_jit_write(0);
            zeus_flush_icache(rstub, (size_t)(rp - rstub));
            h->ret_stub_va = (uintptr_t)rstub;
        }
    }
    return zeus_patch_code(h->target_va, patch, stolen);
}
#elif defined(__x86_64__)
static size_t zeus_x64_modrm_tail(const uint8_t *p, size_t i) {
    uint8_t m = p[i++];
    uint8_t mod = m >> 6, rm = m & 7;
    if (mod != 3 && rm == 4) {
        uint8_t sib = p[i++];
        if (mod == 0 && (sib & 7) == 5) i += 4;
    }
    if (mod == 1) i += 1;
    else if (mod == 2 || (mod == 0 && rm == 5)) i += 4;
    return i;
}
static size_t zeus_x64_insn_len(const uint8_t *p) {
    size_t i = 0;
    int opsize16 = 0;
    if (p[0] == 0xF3 && p[1] == 0x0F && p[2] == 0x1E && p[3] == 0xFA) return 4; /* endbr64 */
    while (p[i] == 0x66 || p[i] == 0x67 || p[i] == 0xF2 || p[i] == 0xF3) {
        if (p[i] == 0x66) opsize16 = 1;
        i++;
    }
    int rexw = 0;
    if ((p[i] & 0xF0) == 0x40) { rexw = (p[i] & 8) != 0; i++; }
    uint8_t op = p[i++];
    if ((op >= 0x50 && op <= 0x5F) || op == 0x90) return i;
    if (op >= 0xB8 && op <= 0xBF) return i + (rexw ? 8 : (opsize16 ? 2 : 4));
    if (op == 0x68) return i + (opsize16 ? 2 : 4);
    if (op == 0x6A) return i + 1;
    if (op == 0x0F) {
        uint8_t op2 = p[i++];
        if (op2 == 0xB6 || op2 == 0xB7 || op2 == 0xBE || op2 == 0xBF || op2 == 0xAF || op2 == 0x1F) {
            return zeus_x64_modrm_tail(p, i);
        }
        return 0;
    }
    if (op == 0x89 || op == 0x8B || op == 0x8D || op == 0x84 || op == 0x85 ||
        op == 0x31 || op == 0x33 || op == 0x39 || op == 0x3B || op == 0x29 ||
        op == 0x2B || op == 0x01 || op == 0x03 || op == 0x88 || op == 0x8A || op == 0xFF) {
        return zeus_x64_modrm_tail(p, i);
    }
    if (op == 0x83 || op == 0xC1) return zeus_x64_modrm_tail(p, i) + 1;
    if (op == 0x81 || op == 0xC7) return zeus_x64_modrm_tail(p, i) + (opsize16 ? 2 : 4);
    return 0;
}
static int install_inline_hook(zeus_hook_t *h) {
    const uint8_t *orig = (const uint8_t *)h->target_va;
    size_t stolen = 0;
    while (stolen < 5) {
        size_t l = zeus_x64_insn_len(orig + stolen);
        if (l == 0) return -1;
        stolen += l;
        if (stolen > 14) return -1;
    }
    uint8_t *tramp = zeus_jit_alloc(h->target_va, 128);
    uint8_t *bridge = zeus_jit_alloc(h->target_va, 128);
    if (!tramp || !bridge) return -1;
    zeus_jit_write(1);
    uint8_t *bp = bridge;
    uint8_t hdr[] = {0x50,0x41,0x51,0x41,0x50,0x51,0x52,0x56,0x57,0xBF};
    memcpy(bp, hdr, sizeof(hdr)); bp += sizeof(hdr);
    uint32_t hid = h->id;
    memcpy(bp, &hid, 4); bp += 4;
    uint8_t mid[] = {0x48,0x89,0xE6,0x48,0xB8};
    memcpy(bp, mid, sizeof(mid)); bp += sizeof(mid);
    uint64_t cb = (uint64_t)(uintptr_t)zeus_on_hook;
    memcpy(bp, &cb, 8); bp += 8;
    uint8_t tail[] = {0xFF,0xD0,0x5F,0x5E,0x5A,0x59,0x41,0x58,0x41,0x59,0x58,
                      0xFF,0x25,0x00,0x00,0x00,0x00};
    memcpy(bp, tail, sizeof(tail)); bp += sizeof(tail);
    uint64_t tva = (uint64_t)(uintptr_t)tramp;
    memcpy(bp, &tva, 8); bp += 8;
    memcpy(tramp, orig, stolen);
    uint8_t *tp = tramp + stolen;
    tp[0] = 0xFF; tp[1] = 0x25; memset(tp + 2, 0, 4);
    uint64_t ret_va = (uint64_t)(h->target_va + stolen);
    memcpy(tp + 6, &ret_va, 8);
    zeus_jit_write(0);
    zeus_flush_icache(tramp, (size_t)(tp + 14 - tramp));
    zeus_flush_icache(bridge, (size_t)(bp - bridge));

    uint8_t patch[14];
    int64_t rel = (int64_t)(uintptr_t)bridge - (int64_t)(h->target_va + 5);
    if (rel >= INT32_MIN && rel <= INT32_MAX) {
        patch[0] = 0xE9;
        int32_t r32 = (int32_t)rel;
        memcpy(patch + 1, &r32, 4);
        for (size_t k = 5; k < stolen; k++) patch[k] = 0x90;
        h->trampoline_va = (uintptr_t)tramp;
        h->bridge_va = (uintptr_t)bridge;
        if (h->capture_ret && h->ret_stub_va == 0) {
            uint8_t *rstub = zeus_jit_alloc(0, 64);
            if (rstub) {
                uint8_t *rp = rstub;
                emit_u8_x64(&rp, 0x50U); /* push rax */
                emit_u8_x64(&rp, 0x48U); emit_u8_x64(&rp, 0x83U); emit_u8_x64(&rp, 0xECU); emit_u8_x64(&rp, 0x08U); /* sub rsp, 8 */
                emit_u8_x64(&rp, 0xBFU); emit_u32_x64(&rp, h->id); /* mov edi, hook_id */
                emit_u8_x64(&rp, 0x48U); emit_u8_x64(&rp, 0x89U); emit_u8_x64(&rp, 0xC6U); /* mov rsi, rax */
                emit_movabs_x64(&rp, 11, (uint64_t)(uintptr_t)zeus_on_inline_return);
                emit_u8_x64(&rp, 0x41U); emit_u8_x64(&rp, 0xFFU); emit_u8_x64(&rp, 0xD3U); /* call r11 */
                emit_u8_x64(&rp, 0x48U); emit_u8_x64(&rp, 0x83U); emit_u8_x64(&rp, 0xC4U); emit_u8_x64(&rp, 0x08U); /* add rsp, 8 */
                emit_u8_x64(&rp, 0x49U); emit_u8_x64(&rp, 0x89U); emit_u8_x64(&rp, 0xC3U); /* mov r11, rax */
                emit_u8_x64(&rp, 0x58U); /* pop rax */
                emit_u8_x64(&rp, 0x41U); emit_u8_x64(&rp, 0xFFU); emit_u8_x64(&rp, 0xE3U); /* jmp r11 */
                zeus_flush_icache(rstub, (size_t)(rp - rstub));
                h->ret_stub_va = (uintptr_t)rstub;
            }
        }
        return zeus_patch_code(h->target_va, patch, stolen);
    }
    return -1;
}
#else
static int install_inline_hook(zeus_hook_t *h) { (void)h; return -1; }
#endif
#if defined(__aarch64__) || defined(__x86_64__)
static uintptr_t zeus_stalk_lookup(uintptr_t orig_pc, uint32_t record_stores) {
    if (orig_pc < g_exec_text_start || orig_pc >= g_exec_text_end) return orig_pc;
    pthread_mutex_lock(&g_stalk_lock);
    for (size_t i = 0; i < g_stalk_count; i++) {
        if (g_stalk_cache[i].orig_pc == orig_pc && g_stalk_cache[i].record_stores == record_stores) {
            uintptr_t hit = g_stalk_cache[i].jit_va;
            pthread_mutex_unlock(&g_stalk_lock);
            return hit;
        }
    }
    uintptr_t compiled = zeus_stalk_compile_block(orig_pc, record_stores);
    if (g_stalk_count < ZEUS_STALK_MAX_BLOCKS) {
        g_stalk_cache[g_stalk_count].orig_pc = orig_pc;
        g_stalk_cache[g_stalk_count].jit_va = compiled;
        g_stalk_cache[g_stalk_count].record_stores = record_stores;
        g_stalk_count++;
    }
    pthread_mutex_unlock(&g_stalk_lock);
    return compiled;
}
#endif

static void zeus_trap_handler(int sig, siginfo_t *info, void *uctx) {
    ucontext_t *uc = (ucontext_t *)uctx;
    uintptr_t pc = 0;
    uint64_t regs[9] = {0};
#if defined(__APPLE__) && defined(__aarch64__)
    pc = (uintptr_t)uc->uc_mcontext->__ss.__pc;
    for (int i = 0; i < 8; i++) regs[i] = uc->uc_mcontext->__ss.__x[i];
    regs[8] = uc->uc_mcontext->__ss.__lr;
    if (sig == SIGTRAP) {
        for (size_t i = 0; i < g_num_hooks; i++) {
            zeus_hook_t *h = &g_hooks[i];
            if (h->mode_stealth && h->hw_slot >= 0 && h->hw_slot < ZEUS_MAX_HW && h->active &&
                (g_tls_disabled_mask & (1U << (uint32_t)h->hw_slot)) == 0U &&
                h->target_va == pc) {
                g_tls_disabled_mask |= (1U << (uint32_t)h->hw_slot);
                zeus_arm64_apply_hw_state();
                zeus_on_hook(h->id, regs);
                if (h->ret_stub_va != 0 && g_tls_ret_sp < ZEUS_TLS_RET_DEPTH) {
                    g_tls_ret_stack[g_tls_ret_sp].hook_id = h->id;
                    g_tls_ret_stack[g_tls_ret_sp].hw_slot = h->hw_slot;
                    g_tls_ret_stack[g_tls_ret_sp].orig_lr = uc->uc_mcontext->__ss.__lr;
                    g_tls_ret_sp++;
                    uc->uc_mcontext->__ss.__lr = (uint64_t)h->ret_stub_va;
                }
                return;
            }
        }
    }
#elif defined(__APPLE__) && defined(__x86_64__)
    pc = (uintptr_t)uc->uc_mcontext->__ss.__rip;
    regs[0] = uc->uc_mcontext->__ss.__rdi;
    regs[1] = uc->uc_mcontext->__ss.__rsi;
    regs[2] = uc->uc_mcontext->__ss.__rdx;
    regs[3] = uc->uc_mcontext->__ss.__rcx;
    regs[4] = uc->uc_mcontext->__ss.__r8;
    regs[5] = uc->uc_mcontext->__ss.__r9;
    uintptr_t rsp = (uintptr_t)uc->uc_mcontext->__ss.__rsp;
    if (rsp > 0x10000ULL) regs[7] = *(const uint64_t *)rsp;
#else
    (void)uc;
#endif
    uintptr_t fault_page = pc & ~(g_page_size - 1U);
    uintptr_t si_page = info ? ((uintptr_t)info->si_addr & ~(g_page_size - 1U)) : 0;
    for (size_t i = 0; i < g_num_hooks; i++) {
        zeus_hook_t *h = &g_hooks[i];
        if (h->mode_stealth && h->guard_page != 0 && (fault_page == h->guard_page || si_page == h->guard_page)) {
            mprotect((void *)h->guard_page, g_page_size, PROT_READ | PROT_EXEC);
            if (h->target_va == pc) zeus_on_hook(h->id, regs);
            return;
        }
    }
    struct sigaction *prev = (sig == SIGTRAP) ? &g_prev_sigtrap : ((sig == SIGBUS) ? &g_prev_sigbus : &g_prev_sigsegv);
    if (prev->sa_flags & SA_SIGINFO) {
        prev->sa_sigaction(sig, info, uctx);
    } else if (prev->sa_handler != SIG_DFL && prev->sa_handler != SIG_IGN) {
        prev->sa_handler(sig);
    } else {
        signal(sig, SIG_DFL);
        raise(sig);
    }
}

#ifdef __APPLE__
static uintptr_t zeus_resolve_macho_symtab(const char *pat, int substring) {
    if (!g_exec_mh || !pat || !*pat) return 0;
    const struct mach_header_64 *mh64 = (const struct mach_header_64 *)g_exec_mh;
    const uint8_t *lc_ptr = (const uint8_t *)(mh64 + 1);
    uint64_t linkedit_vmaddr = 0;
    uint64_t linkedit_fileoff = 0;
    int has_linkedit = 0;
    const struct symtab_command *symcmd = NULL;

    for (uint32_t i = 0; i < mh64->ncmds; i++) {
        const struct load_command *lc = (const struct load_command *)lc_ptr;
        if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
            const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
            if (strcmp(seg->segname, "__LINKEDIT") == 0) {
                linkedit_vmaddr = seg->vmaddr;
                linkedit_fileoff = seg->fileoff;
                has_linkedit = 1;
            }
        } else if (lc->cmd == LC_SYMTAB && lc->cmdsize >= sizeof(struct symtab_command)) {
            symcmd = (const struct symtab_command *)lc;
        }
        lc_ptr += lc->cmdsize;
    }
    if (!has_linkedit || !symcmd || linkedit_vmaddr < linkedit_fileoff) return 0;
    uintptr_t linkedit_base = (uintptr_t)((int64_t)(linkedit_vmaddr - linkedit_fileoff) + (int64_t)g_image_slide);
    const struct nlist_64 *syms = (const struct nlist_64 *)(linkedit_base + symcmd->symoff);
    const char *strs = (const char *)(linkedit_base + symcmd->stroff);
    uintptr_t best_sub = 0;
    uintptr_t best_swift = 0;
    for (uint32_t i = 0; i < symcmd->nsyms; i++) {
        if ((syms[i].n_type & N_TYPE) != N_SECT || syms[i].n_value == 0 || syms[i].n_un.n_strx == 0) continue;
        const char *nm = strs + syms[i].n_un.n_strx;
        uintptr_t va = (uintptr_t)((int64_t)syms[i].n_value + (int64_t)g_image_slide);
        if (g_exec_text_start != 0 && (va < g_exec_text_start || va >= g_exec_text_end)) continue;
        if (!substring) {
            if (strcmp(nm, pat) == 0 || (nm[0] == '_' && strcmp(nm + 1, pat) == 0)) return va;
        } else if (strstr(nm, pat) != NULL && strstr(nm, ".eh") == NULL) {
            if (strstr(nm, "_$s") != NULL) {
                if (strstr(nm, "Tf4") != NULL) return va;
                if (best_swift == 0) best_swift = va;
            }
            if (best_sub == 0) best_sub = va;
        }
    }
    return best_swift ? best_swift : best_sub;
}
#endif

static uintptr_t zeus_resolve_target(const char *spec) {
#ifdef __APPLE__
    if (strncmp(spec, "sym:", 4) == 0) {
        uintptr_t p = zeus_resolve_macho_symtab(spec + 4, 0);
        if (p == 0) p = zeus_resolve_macho_symtab(spec + 4, 1);
        return p;
    }
    if (strncmp(spec, "swift:", 6) == 0) {
        return zeus_resolve_macho_symtab(spec + 6, 1);
    }
    if (strncmp(spec, "objc:", 5) == 0) {
        const char *rest = spec + 5;
        const char *sep = strchr(rest, ':');
        if (sep && sep > rest && sep[1] != '\0') {
            int is_class_method = 0;
            size_t cls_len = (size_t)(sep - rest);
            if (rest[0] == '+' || rest[0] == '-') {
                is_class_method = (rest[0] == '+');
                rest++;
                cls_len--;
            }
            char cls_name[128];
            if (cls_len > 0 && cls_len < sizeof(cls_name)) {
                memcpy(cls_name, rest, cls_len);
                cls_name[cls_len] = '\0';
                const char *sel_name = sep + 1;
                typedef void *(*fn_objc_getClass)(const char *);
                typedef void *(*fn_sel_registerName)(const char *);
                typedef void *(*fn_getMethod)(void *, void *);
                typedef void *(*fn_getImpl)(void *);
                fn_objc_getClass p_getClass = (fn_objc_getClass)dlsym(RTLD_DEFAULT, "objc_getClass");
                fn_sel_registerName p_selReg = (fn_sel_registerName)dlsym(RTLD_DEFAULT, "sel_registerName");
                fn_getMethod p_instM = (fn_getMethod)dlsym(RTLD_DEFAULT, "class_getInstanceMethod");
                fn_getMethod p_clsM = (fn_getMethod)dlsym(RTLD_DEFAULT, "class_getClassMethod");
                fn_getImpl p_getImpl = (fn_getImpl)dlsym(RTLD_DEFAULT, "method_getImplementation");
                if (p_getClass && p_selReg && p_getImpl) {
                    void *cls = p_getClass(cls_name);
                    void *sel = p_selReg(sel_name);
                    if (cls && sel) {
                        void *m = NULL;
                        if (is_class_method && p_clsM) m = p_clsM(cls, sel);
                        else if (p_instM) m = p_instM(cls, sel);
                        if (!m && !is_class_method && p_clsM) m = p_clsM(cls, sel);
                        if (m) {
                            void *imp = p_getImpl(m);
                            if (imp) return (uintptr_t)imp;
                        }
                    }
                }
            }
        }
        return 0;
    }
#endif
    if (spec[0] == '0' && (spec[1] == 'x' || spec[1] == 'X')) {
        uint64_t raw = strtoull(spec, NULL, 16);
        if (g_static_base != 0 && raw >= g_static_base) {
            return (uintptr_t)((int64_t)raw + (int64_t)g_image_slide);
        }
        return (uintptr_t)raw;
    }
    void *p = dlsym(RTLD_DEFAULT, spec);
    return (uintptr_t)p;
}

#ifdef __linux__
static int zeus_linux_phdr_cb(struct dl_phdr_info *info, size_t size, void *data) {
    (void)size; (void)data;
    if (info->dlpi_name && info->dlpi_name[0] != '\0') return 0;
    g_image_slide = (intptr_t)info->dlpi_addr;
    for (ElfW(Half) i = 0; i < info->dlpi_phnum; i++) {
        const ElfW(Phdr) *ph = &info->dlpi_phdr[i];
        if (ph->p_type == PT_LOAD && (ph->p_flags & PF_X) != 0U) {
            uintptr_t start = (uintptr_t)info->dlpi_addr + (uintptr_t)ph->p_vaddr;
            uintptr_t end = start + (uintptr_t)ph->p_memsz;
            if (g_exec_text_start == 0 || start < g_exec_text_start) g_exec_text_start = start;
            if (end > g_exec_text_end) g_exec_text_end = end;
        }
    }
    return 1;
}
#endif

__attribute__((constructor))
static void zeus_probe_init(void) {
    g_page_size = (size_t)sysconf(_SC_PAGESIZE);
    g_jit_prot_fn = (void (*)(int))dlsym(RTLD_DEFAULT, "pthread_jit_write_protect_np");
#ifdef __APPLE__
    g_static_base = 0x100000000ULL;
    uint32_t icnt = _dyld_image_count();
    for (uint32_t k = 0; k < icnt; k++) {
        const struct mach_header *mh = _dyld_get_image_header(k);
        if (mh && mh->filetype == MH_EXECUTE) {
            g_exec_mh = mh;
            g_image_slide = _dyld_get_image_vmaddr_slide(k);
            const struct mach_header_64 *mh64 = (const struct mach_header_64 *)mh;
            const uint8_t *lc_ptr = (const uint8_t *)(mh64 + 1);
            for (uint32_t i = 0; i < mh64->ncmds; i++) {
                const struct load_command *lc = (const struct load_command *)lc_ptr;
                if (lc->cmd == LC_SEGMENT_64 && lc->cmdsize >= sizeof(struct segment_command_64)) {
                    const struct segment_command_64 *seg = (const struct segment_command_64 *)lc;
                    if (strcmp(seg->segname, "__TEXT") == 0) {
                        g_exec_text_start = (uintptr_t)((int64_t)seg->vmaddr + (int64_t)g_image_slide);
                        g_exec_text_end = g_exec_text_start + (uintptr_t)seg->vmsize;
                        break;
                    }
                }
                lc_ptr += lc->cmdsize;
            }
            break;
        }
    }
#elif defined(__linux__)
    dl_iterate_phdr(zeus_linux_phdr_cb, NULL);
#endif
    const char *shm_path = getenv("ZEUS_PROBE_SHM");
    const char *targets = getenv("ZEUS_PROBE_TARGETS");
    if (!shm_path || !targets || !*targets) return;

    int fd = open(shm_path, O_RDWR | O_CREAT | O_TRUNC, 0600);
    if (fd < 0) return;
    size_t map_sz = ZEUS_RING_HDR + ZEUS_RING_CAP;
    if (ftruncate(fd, (off_t)map_sz) != 0) { close(fd); return; }
    g_ring_map = (uint8_t *)mmap(NULL, map_sz, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    if (g_ring_map == MAP_FAILED) { g_ring_map = NULL; return; }
    memset(g_ring_map, 0, map_sz);
    zeus_ring_hdr_t *hdr = (zeus_ring_hdr_t *)g_ring_map;
    hdr->magic = ZEUS_RING_MAGIC;
    hdr->version = ZEUS_RING_VER;
    hdr->capacity = ZEUS_RING_CAP;

    const char *mode_env = getenv("ZEUS_PROBE_MODE");
    int default_stealth = (mode_env && strcmp(mode_env, "stealth") == 0);

    char buf[1024];
    strncpy(buf, targets, sizeof(buf) - 1);
    buf[sizeof(buf) - 1] = '\0';
    char *saveptr = NULL;
    char *tok = strtok_r(buf, ",", &saveptr);
    int stealth_trap_installed = 0;
    while (tok && g_num_hooks < ZEUS_MAX_HOOKS) {
        zeus_hook_t *h = &g_hooks[g_num_hooks];
        memset(h, 0, sizeof(*h));
        h->id = (uint32_t)g_num_hooks;
        h->hw_slot = -1;
        h->args_capture = 4;
        h->deref_arg0_str = 1;
        h->mode_stealth = (uint8_t)default_stealth;

        char *at = strchr(tok, '@');
        if (at) {
            *at = '\0';
            if (strcmp(at + 1, "stealth") == 0) { h->mode_stealth = 1; h->mode_stalk = 0; }
            else if (strcmp(at + 1, "inline") == 0) { h->mode_stealth = 0; h->mode_stalk = 0; }
            else if (strcmp(at + 1, "inline_ret") == 0) { h->mode_stealth = 0; h->mode_stalk = 0; h->capture_ret = 1; }
            else if (strcmp(at + 1, "stalk") == 0) { h->mode_stealth = 0; h->mode_stalk = 1; }
            else if (strcmp(at + 1, "stalk_ttd") == 0) { h->mode_stealth = 0; h->mode_stalk = 2; }
        }
        if (strncmp(tok, "objc_filter:", 12) == 0) {
            const char *rest = tok + 12;
            const char *sep = strchr(rest, ':');
            if (sep && sep > rest && sep[1] != '\0') {
                size_t cl = (size_t)(sep - rest);
                if (cl >= sizeof(h->filter_cls)) cl = sizeof(h->filter_cls) - 1;
                memcpy(h->filter_cls, rest, cl);
                h->filter_cls[cl] = '\0';
                strncpy(h->filter_sel, sep + 1, sizeof(h->filter_sel) - 1);
                h->tpl_kind = 1U;
                h->capture_ret = 1U;
                h->deref_arg0_str = 0;
#ifdef __APPLE__
                typedef void *(*fn_getClass)(const char *);
                typedef void *(*fn_selReg)(const char *);
                typedef void *(*fn_getM)(void *, void *);
                typedef void *(*fn_getImp)(void *);
                typedef void *(*fn_copyM)(void *, unsigned int *);
                typedef void *(*fn_mName)(void *);
                typedef const char *(*fn_sName)(void *);
                typedef const char **(*fn_copyNamesImg)(const char *, unsigned int *);
                fn_getClass p_getCls = (fn_getClass)dlsym(RTLD_DEFAULT, "objc_getClass");
                fn_selReg p_selReg = (fn_selReg)dlsym(RTLD_DEFAULT, "sel_registerName");
                fn_getM p_instM = (fn_getM)dlsym(RTLD_DEFAULT, "class_getInstanceMethod");
                fn_getM p_clsM = (fn_getM)dlsym(RTLD_DEFAULT, "class_getClassMethod");
                fn_getImp p_getImp = (fn_getImp)dlsym(RTLD_DEFAULT, "method_getImplementation");
                fn_copyM p_copyM = (fn_copyM)dlsym(RTLD_DEFAULT, "class_copyMethodList");
                fn_mName p_mName = (fn_mName)dlsym(RTLD_DEFAULT, "method_getName");
                fn_sName p_sName = (fn_sName)dlsym(RTLD_DEFAULT, "sel_getName");
                fn_copyNamesImg p_imgCls = (fn_copyNamesImg)dlsym(RTLD_DEFAULT, "objc_copyClassNamesForImage");
                if (p_getCls && p_getImp && p_copyM && p_mName && p_sName) {
                    const char *img_name = _dyld_get_image_name(0);
                    unsigned int n_img_cls = 0;
                    const char **img_classes = (p_imgCls && img_name) ? p_imgCls(img_name, &n_img_cls) : NULL;
                    void *single_cls = (strchr(h->filter_cls, '*') == NULL) ? p_getCls(h->filter_cls) : NULL;
                    unsigned int total_cls = single_cls ? 1U : n_img_cls;
                    for (unsigned int ci = 0; ci < total_cls && g_num_hooks < ZEUS_MAX_HOOKS; ci++) {
                        const char *cname = single_cls ? h->filter_cls : img_classes[ci];
                        if (!cname) continue;
                        if (!single_cls && strcmp(h->filter_cls, "*") != 0 && strstr(cname, h->filter_cls) == NULL) continue;
                        void *cls = single_cls ? single_cls : p_getCls(cname);
                        if (!cls) continue;
                        unsigned int mcnt = 0;
                        void **mlist = (void **)p_copyM(cls, &mcnt);
                        if (mlist) {
                            for (unsigned int mi = 0; mi < mcnt && g_num_hooks < ZEUS_MAX_HOOKS; mi++) {
                                void *m = mlist[mi];
                                const char *sn = p_sName(p_mName(m));
                                if (!sn) continue;
                                if (strcmp(h->filter_sel, "*") != 0 && strstr(sn, h->filter_sel) == NULL) continue;
                                uintptr_t imp = (uintptr_t)p_getImp(m);
                                if (!imp) continue;
                                int dup = 0;
                                for (size_t k = 0; k < g_num_hooks; k++) {
                                    if (g_hooks[k].target_va == imp) { dup = 1; break; }
                                }
                                if (dup) continue;
                                zeus_hook_t *oh = &g_hooks[g_num_hooks];
                                memset(oh, 0, sizeof(*oh));
                                oh->id = (uint32_t)g_num_hooks;
                                oh->hw_slot = -1;
                                oh->args_capture = 4;
                                oh->tpl_kind = 1U;
                                oh->capture_ret = 1U;
                                snprintf(oh->name, sizeof(oh->name), "-[%s %s]", cname, sn);
                                strncpy(oh->filter_cls, h->filter_cls, sizeof(oh->filter_cls) - 1);
                                strncpy(oh->filter_sel, h->filter_sel, sizeof(oh->filter_sel) - 1);
                                oh->target_va = imp;
                                if (install_inline_hook(oh) == 0) {
                                    oh->active = 1;
                                    g_num_hooks++;
                                }
                            }
                            free(mlist);
                        }
                    }
                    if (img_classes) free((void *)img_classes);
                    (void)p_selReg; (void)p_instM; (void)p_clsM;
                }
#endif
                tok = strtok_r(NULL, ",", &saveptr);
                continue;
            }
        } else if (strncmp(tok, "swift_trace:", 12) == 0) {
            h->tpl_kind = 2U;
            h->capture_ret = 1U;
            h->deref_arg0_str = 0;
            h->args_capture = 6;
            strncpy(h->name, tok + 12, sizeof(h->name) - 1);
            char spec_buf[80];
            snprintf(spec_buf, sizeof(spec_buf), "swift:%s", h->name);
            h->target_va = zeus_resolve_target(spec_buf);
        } else if (strncmp(tok, "cbuf:", 5) == 0) {
            /* cbuf:<sym>:<buf_arg>:<len_arg_or_cstr> */
            char tmp_cb[128];
            strncpy(tmp_cb, tok + 5, sizeof(tmp_cb) - 1);
            tmp_cb[sizeof(tmp_cb) - 1] = '\0';
            char *c1 = strchr(tmp_cb, ':');
            if (c1) {
                *c1 = '\0';
                char *c2 = strchr(c1 + 1, ':');
                if (c2) {
                    *c2 = '\0';
                    h->buf_arg_idx = (uint8_t)atoi(c1 + 1);
                    h->len_arg_idx = (strcmp(c2 + 1, "cstr") == 0) ? -1 : (int8_t)atoi(c2 + 1);
                } else {
                    h->buf_arg_idx = (uint8_t)atoi(c1 + 1);
                    h->len_arg_idx = -1;
                }
            }
            h->tpl_kind = 3U;
            h->capture_ret = 1U;
            h->deref_arg0_str = 0;
            strncpy(h->name, tmp_cb, sizeof(h->name) - 1);
            char sym_spec[80];
            snprintf(sym_spec, sizeof(sym_spec), "sym:%s", h->name);
            h->target_va = zeus_resolve_target(sym_spec);
            if (h->target_va == 0) h->target_va = zeus_resolve_target(h->name);
        } else {
            char *rcolon = strrchr(tok, ':');
            if (rcolon && rcolon[1] != '\0') {
                int all_digits = 1;
                for (const char *d = rcolon + 1; *d; d++) {
                    if (*d < '0' || *d > '9') { all_digits = 0; break; }
                }
                if (all_digits) { *rcolon = '\0'; h->args_capture = (uint8_t)atoi(rcolon + 1); }
            }
            strncpy(h->name, tok, sizeof(h->name) - 1);
            h->target_va = zeus_resolve_target(h->name);
        }
        if (h->target_va != 0) {
            if (h->mode_stealth) {
                if (!stealth_trap_installed) {
                    struct sigaction sa;
                    memset(&sa, 0, sizeof(sa));
                    sa.sa_sigaction = zeus_trap_handler;
                    sa.sa_flags = SA_SIGINFO;
                    sigaction(SIGTRAP, &sa, &g_prev_sigtrap);
                    sigaction(SIGBUS, &sa, &g_prev_sigbus);
                    sigaction(SIGSEGV, &sa, &g_prev_sigsegv);
                    stealth_trap_installed = 1;
                }
#if defined(__APPLE__) && defined(__aarch64__)
                if (g_next_hw_slot < ZEUS_MAX_HW) {
                    h->hw_slot = (int8_t)(g_next_hw_slot++);
                    h->ret_stub_va = emit_arm64_stealth_ret_stub(h->id);
                    h->active = 1;
                } else
#endif
                {
                    h->guard_page = h->target_va & ~(g_page_size - 1U);
                    mprotect((void *)h->guard_page, g_page_size, PROT_NONE);
                    h->active = 1;
                }
            } else if (h->mode_stalk) {
#if defined(__aarch64__) || defined(__x86_64__)
                if (install_stalk_hook(h) == 0) h->active = 1;
#endif
            } else if (install_inline_hook(h) == 0) {
                h->active = 1;
            }
            if (h->active) g_num_hooks++;
        }
        tok = strtok_r(NULL, ",", &saveptr);
    }
#if defined(__APPLE__) && defined(__aarch64__)
    g_prev_pthread_hook = pthread_introspection_hook_install(zeus_pthread_introspection_hook);
    if (g_next_hw_slot > 0) zeus_arm64_apply_hw_state();
#endif
}
