#include <stdint.h>

__attribute__((noinline))
void m10_trial_void(volatile uint64_t *out, uint64_t value)
{
    *out = value;
}

__attribute__((noinline))
volatile uint64_t *m10_trial_ignored_pointer(volatile uint64_t *out, uint64_t value)
{
    *out = value;
    return out;
}

__attribute__((noinline))
volatile uint64_t *m10_trial_branch_pointer(volatile uint64_t *out, uint64_t value)
{
    *out = value;
    return out;
}

__attribute__((noinline))
volatile uint64_t *m10_trial_forwarded_pointer(volatile uint64_t *out, uint64_t value)
{
    *out = value;
    return out;
}

__attribute__((noinline))
uint64_t m10_trial_written_result(volatile uint64_t *out, uint64_t value)
{
    *out = value;
    return value + 19;
}

__attribute__((noinline))
double m10_trial_fp_identity(double value)
{
    return value;
}

__attribute__((noinline))
void m10_trial_unobserved(volatile uint64_t *out, uint64_t value)
{
    *out = value;
}
