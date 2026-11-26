#if defined(_WIN32)
#define EXPORTED __declspec(dllexport)
#else
#define EXPORTED __attribute__((visibility("default")))
#endif
#define PUBLIC EXPORTED __attribute__((noinline))

PUBLIC long long m10_sum8(long long a, long long b, long long c, long long d,
                          long long e, long long f, long long g, long long h) {
    return a + b * 2 + c * 3 + d * 4 + e * 5 + f * 6 + g * 7 + h * 8;
}

PUBLIC long long m10_sum_entry(long long seed) {
    return m10_sum8(seed, 11, 13, 17, 19, 23, 29, 31) + 1;
}

PUBLIC long long m10_variadic(int tag, ...) {
    __builtin_va_list args;
    __builtin_va_start(args, tag);
    double first = __builtin_va_arg(args, double);
    int middle = __builtin_va_arg(args, int);
    double last = __builtin_va_arg(args, double);
    long long value = tag + (long long)first * 10 + middle * 100 + (long long)last * 1000;
    if (tag < 0) {
        int extra = __builtin_va_arg(args, int);
        double extra_double = __builtin_va_arg(args, double);
        value += extra * 10000 + (long long)extra_double * 100000;
    }
    __builtin_va_end(args);
    return value;
}

PUBLIC long long m10_variadic_entry(int tag, double first, int middle, double last) {
    return m10_variadic(tag, first, middle, last) + 1;
}

PUBLIC long long m10_variadic_stack_entry(double first, int middle, double last) {
    return m10_variadic(-1, first, middle, last, 7, 6.5) + 1;
}

#ifdef _WIN32
int _fltused;
__declspec(dllimport) void ExitProcess(unsigned long);
void m10_fixture_main(void) {
    long long sum = m10_sum_entry(9);
    long long variadic = m10_variadic_entry(4, 1.5, 3, 2.5);
    long long stacked = m10_variadic_stack_entry(1.5, 3, 2.5);
    ExitProcess(sum == 823 && variadic == 2315 && stacked == 672310 ? 0 : 1);
}
#else
extern int m10_bit_memory(unsigned long long *base, long long bit, unsigned char *flags);
extern int m10_bit_memory_widths(void *base, int bit, unsigned char *flags);
extern int m10_packed_shuffle(unsigned *out, const unsigned *left, const unsigned *right);

static int verify_packed_shuffle(void) {
    const unsigned a[8] = {0x80000000U, 1, ~0U, 4, 5, 6, 0x7fffffffU, 8};
    const unsigned b[8] = {1, 1, 4, 0, 6, 4, 9, 0x80000000U};
    const unsigned expected[40] = {
        4, ~0U, 1, 0x80000000U, 5, 6, 0x7fffffffU, 8,
        1, 0x80000000U, 4, ~0U, 6, 5, 8, 0x7fffffffU,
        4, 4, 4, 4, 0, 0, 0, 0,
        0, 0, 0, 0, 0, ~0U, 0, ~0U,
        ~0U, 0, ~0U, 0, ~0U, 0, 0, 0,
    };
    unsigned out[40];
    if (m10_packed_shuffle(out, a, b) != 1)
        return 0;
    for (unsigned i = 0; i < 40; ++i)
        if (out[i] != expected[i])
            return 0;
    return 1;
}

static int verify_memory_bits(void) {
    unsigned long long words[5] = {0, 1ULL << 63, 1ULL << 47, 0, 0};
    unsigned char flags[4];
    if (m10_bit_memory(&words[2], -65, flags) || words[0] != (1ULL << 63) ||
        flags[0] || flags[1] != 1 || flags[2] != 1 || flags[3] != 1)
        return 0;
    if (m10_bit_memory(&words[2], -1, flags) || words[1] != (1ULL << 63) || flags[0] != 1)
        return 0;
    if (m10_bit_memory(&words[2], 64, flags) || words[3] != 1 || flags[0])
        return 0;
    return !m10_bit_memory_widths(&words[2], -1, flags)
        && flags[0] == 1 && flags[1] == 1 && flags[2] == 1;
}

int main(void) {
    return m10_sum_entry(9) == 823 && m10_variadic_entry(4, 1.5, 3, 2.5) == 2315 &&
        m10_variadic_stack_entry(1.5, 3, 2.5) == 672310 && verify_memory_bits() &&
        verify_packed_shuffle() ? 0 : 1;
}
#endif
