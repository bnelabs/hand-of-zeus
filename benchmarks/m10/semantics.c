#include <assert.h>
#include <stddef.h>
#include <stdint.h>

typedef uint32_t Quad __attribute__((vector_size(16)));

__attribute__((noinline))
void m10_vector(uint32_t *out, const uint32_t *left, const uint32_t *right) {
    Quad a;
    Quad b;
    __builtin_memcpy(&a, left, sizeof(a));
    __builtin_memcpy(&b, right, sizeof(b));
    const Quad mask = {1, 16, 256, 4096};
    Quad result = (a + b) ^ mask;
    __builtin_memcpy(out, &result, sizeof(result));
}

static volatile unsigned visited;

#define CASE_FUNCTION(N, RESULT)                              \
    __attribute__((noinline)) static int case_##N(int value) {  \
        visited = N;                                          \
        return value + RESULT;                                 \
    }

CASE_FUNCTION(1, 13)
CASE_FUNCTION(2, -85)
CASE_FUNCTION(3, 104)
CASE_FUNCTION(4, 50)

__attribute__((noinline))
int m10_switch(int mode, int value) {
    switch (mode) {
        case 19: return case_1(value);
        case 14:
        case 17: return case_2(value);
        case 16: return case_3(value);
        case 15: return case_4(value);
        default: return -1;
    }
}

__attribute__((noinline))
static uint64_t bounded(uint32_t value) {
    return (value & UINT32_C(0xff)) + UINT64_C(80);
}

__attribute__((noinline))
static uint64_t total(uint32_t value) {
    return bounded(value) + UINT64_C(9);
}

__attribute__((noinline))
uint64_t m10_range(uint32_t value) {
    return total(value) * 2;
}

__attribute__((noinline))
static uint64_t select_bits(uint64_t value, uint64_t mask) {
    return value & mask;
}

__attribute__((noinline))
uint64_t m10_specialized(uint64_t value) {
    return select_bits(value, UINT64_C(63)) + select_bits(value >> 6, UINT64_C(7));
}

#if defined(__x86_64__)
extern unsigned m10_flag_join(unsigned a, unsigned b, unsigned choose);
extern unsigned m10_carry(unsigned a, unsigned b);
extern uint64_t m10_subregister(uint64_t value, unsigned replacement);
extern unsigned m10_unordered(double a, double b);
#endif

int main(int argc, char **argv) {
    (void)argv;
    uint32_t left[] = {UINT32_MAX, 30, 70, UINT32_MAX - 10};
    uint32_t right[] = {1, 22, UINT32_MAX, 41};
    uint32_t out[4];
    m10_vector(out, left, right);
    assert(out[0] == 1 && out[1] == (52 ^ 16));
    assert(out[2] == (69 ^ 256) && out[3] == (30 ^ 4096));
    const int expected[] = {-1, -75, 60, 114, -75, -1, 23, -1};
    for (size_t i = 0; i < sizeof(expected) / sizeof(expected[0]); ++i) {
        assert(m10_switch((int)i + 13, 10) == expected[i]);
    }
    assert(m10_switch(-1, 10) == -1 && m10_switch(INT32_MAX, 10) == -1);
    assert(visited == 1);
    assert(m10_range(0) == 178 && m10_range(UINT32_MAX) == 688);
    assert(m10_specialized(0) == 0 && m10_specialized(UINT64_MAX) == 70);
#if defined(__x86_64__)
    assert(m10_flag_join(1, 2, 1) == 1 && m10_flag_join(1, 2, 0) == 0);
    assert(m10_flag_join(3, 2, 1) == 0 && m10_flag_join(3, 2, 0) == 1);
    assert(m10_flag_join(3, 3, 1) == 0 && m10_flag_join(3, 3, 0) == 0);
    assert(m10_carry(UINT32_MAX, 1) == 1 && m10_carry(1, 2) == 0);
    assert(m10_subregister(UINT64_C(0x1122334455667788), 0xaa) == UINT64_C(0x112233445566aa2a));
    assert(m10_unordered(__builtin_nan(""), 1.0) == 1 && m10_unordered(1.0, 2.0) == 0);
#endif
    return argc < 1;
}
