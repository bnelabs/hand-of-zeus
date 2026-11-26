#include <assert.h>
#include <stdint.h>

#include "abi.h"

__attribute__((noinline))
double m10_mix_leaf(uint32_t count, double x, float step, uint64_t key)
{
    double selected = x;
    if (key != (uint64_t)count || step < 0.25f)
        selected += x;
    return selected * x;
}

__attribute__((noinline))
double m10_mix_entry(float step, uint32_t count, double x, uint64_t key)
{
    return m10_mix_leaf(count, x, step, key) * 2;
}

__attribute__((noinline))
uint64_t m10_fp_scratch(uint64_t token, double x, double *out)
{
    *out = x * x;
    return token;
}

__attribute__((noinline))
void m10_store_void(volatile uint64_t *out, uint64_t value)
{
    *out = value;
}

__attribute__((noinline))
volatile uint64_t *m10_store_identity(volatile uint64_t *out, uint64_t value)
{
    *out = value;
    return out;
}

int main(void)
{
    assert(m10_mix_entry(0.25f, 7, 3.0, 7) == 18.0);
    assert(m10_mix_entry(0.125f, 7, 3.0, 7) == 36.0);
    assert(m10_mix_entry(__builtin_nanf(""), 7, 3.0, 7) == 18.0);
    assert(m10_mix_entry(0.25f, UINT32_MAX, -2.5, (uint64_t)UINT32_MAX + 1) == 25.0);
    double out = 0;
    assert(m10_fp_scratch(37, 2.5, &out) == 37 && out == 6.25);
    volatile uint64_t observed = 0;
    m10_store_void(&observed, UINT64_MAX);
    assert(observed == UINT64_MAX);
    assert(m10_store_identity(&observed, 17) == &observed && observed == 17);
}
