typedef unsigned long u32;
__declspec(dllimport) void ExitProcess(u32);

#if defined(LEAF) || defined(FACADE)
#ifdef LEAF_ATTACH_ONLY
static volatile int state = LEAF_INITIAL_STATE;
#else
typedef void (*tls_callback)(void *, u32, void *);
#ifdef LEAF_IMPORTLESS_TLS
#define TLS_INDEX_UNASSIGNED 0xdeadbeefUL
static unsigned char tls_data[2] = {0xaf};
static volatile u32 tls_index = TLS_INDEX_UNASSIGNED;
#else
static unsigned char tls_data[2];
static volatile u32 tls_index;
#endif
static volatile int state = 1;

#if defined(FACADE)
__declspec(dllimport) int leaf_value(void);
#endif

static void on_tls(void *module, u32 reason, void *reserved) {
    (void)reserved;
    if (reason == 1) {
#ifdef LEAF_IMPORTLESS_TLS
        if (!module)
            return;
#else
        if (!module)
            ExitProcess(3);
#endif
#if defined(LEAF)
        state = 7;
#else
        state = leaf_value() + 3;
#endif
    }
}

static tls_callback const callbacks[] = {on_tls, 0};

const struct {
    const void *start, *end;
    volatile void *index;
    const tls_callback *callbacks;
    u32 zero_fill, characteristics;
} _tls_used = {tls_data, tls_data + 1, &tls_index, callbacks, 0, 0};
#endif

int dll_attach(void *module, u32 reason, void *reserved) {
    (void)reserved;
    if (reason == 1 && module) {
#ifdef LEAF_IMPORTLESS_TLS
        // Also detect a TLS allocation that did not run the callback.
        if (state == 1 && tls_index != TLS_INDEX_UNASSIGNED)
            state = 2;
#endif
        state *= 10;
    }
    return 1;
}

#if defined(LEAF)
int leaf_value(void) { return state; }
int leaf_named(void) { return state; }
#else
int ready(void) { return state; }
#endif

#else
__declspec(dllimport) int leaf_through_facade(void);
__declspec(dllimport) int leaf_named(void);
__declspec(dllimport) int ready(void);

__declspec(dllexport) __declspec(noinline) int m10_loader_result(void) {
    int forwarded = leaf_through_facade();
    int named = leaf_named();
    return forwarded == named ? forwarded * 1000 + ready() : forwarded * 1000000 + named * 1000 + ready();
}

void m10_loader_entry(void) {
    int value = m10_loader_result();
    ExitProcess(value == 70730 ? 0 : value ? (u32)value : 2);
}
#endif
