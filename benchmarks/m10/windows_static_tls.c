typedef unsigned long u32;
typedef void (*tls_callback)(void *, u32, void *);

__declspec(dllimport) void ExitProcess(u32);
#ifdef WITH_DLL
__declspec(dllimport) int tls_leaf(void);
#endif

#pragma section(".tls", read, write)
#pragma section(".tls$ZZZ", read, write)
__declspec(allocate(".tls")) static unsigned char tls_start;
__declspec(allocate(".tls$ZZZ")) static unsigned char tls_end;
u32 _tls_index;

#ifdef LEAF
__declspec(thread) static volatile int value = 7;
#else
__declspec(thread) static volatile int value = 5;
#endif
__declspec(thread) static volatile int zero;
static volatile int stage;

static void tls_first(void *module, u32 reason, void *reserved) {
    (void)reserved;
    if (reason != 1 || !module)
        return;
    if (zero != 0)
        ExitProcess(3);
#ifdef LEAF
    if (value != 7)
        ExitProcess(4);
    value = 13;
#else
    if (value != 5)
        ExitProcess(5);
#ifdef WITH_DLL
    if (tls_leaf() != 234)
        ExitProcess(6);
#endif
    value = 17;
#endif
    zero = 1;
    stage = 1;
}

static void tls_second(void *module, u32 reason, void *reserved) {
    (void)reserved;
    if (reason == 1 && module && zero == 1 && stage == 1) {
        value += 2;
        stage = 2;
    }
}

static tls_callback const callbacks[] = {tls_first, tls_second, 0};
const struct {
    const void *start, *end;
    void *index;
    const tls_callback *callbacks;
    u32 zero_fill, characteristics;
} _tls_used = {&tls_start, &tls_end, &_tls_index, callbacks, 16, 0x600000};

#ifdef LEAF
int tls_attach(void *module, u32 reason, void *reserved) {
    (void)reserved;
    if (reason == 1 && module && zero == 1 && value == 15 && stage == 2) {
        value = 23;
        stage = 4;
    }
    return 1;
}

__declspec(dllexport) int tls_leaf(void) {
    return value * 10 + stage;
}
#else
__declspec(dllexport) __declspec(noinline) int m10_tls_read(void) {
    int own = value * 10000 + stage * 1000;
#ifdef WITH_DLL
    return own + tls_leaf();
#else
    return own;
#endif
}

void m10_tls_entry(void) {
#ifdef WITH_DLL
    const int expected = 192234;
#else
    const int expected = 192000;
#endif
    int actual = m10_tls_read();
    ExitProcess(actual == expected ? 0 : actual ? (u32)actual : 2);
}
#endif
