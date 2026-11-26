#include <stdint.h>

void m10_trial_void(volatile uint64_t *, uint64_t);
volatile uint64_t *m10_trial_ignored_pointer(volatile uint64_t *, uint64_t);
volatile uint64_t *m10_trial_branch_pointer(volatile uint64_t *, uint64_t);
volatile uint64_t *m10_trial_forwarded_pointer(volatile uint64_t *, uint64_t);
uint64_t m10_trial_written_result(volatile uint64_t *, uint64_t);
double m10_trial_fp_identity(double);

static volatile uint64_t supplement = 3;

__attribute__((noinline))
uint64_t m10_trial_branch_user(volatile uint64_t *out, uint64_t value, int use_result)
{
    volatile uint64_t *pointer = m10_trial_branch_pointer(out, value);
    if (use_result)
        return *pointer + supplement;
    return supplement;
}

__attribute__((noinline))
volatile uint64_t *m10_trial_forward(volatile uint64_t *out, uint64_t value)
{
    return m10_trial_forwarded_pointer(out, value);
}

__attribute__((noinline))
int m10_trial_fp_user(double value)
{
    return m10_trial_fp_identity(value) > 2.0;
}

int main(void)
{
    volatile uint64_t value = 0;
    m10_trial_void(&value, 11);
    if (value != 11)
        return 1;
    (void)m10_trial_ignored_pointer(&value, 13);
    if (value != 13)
        return 2;
    if (m10_trial_branch_user(&value, 17, 1) != 20 ||
            m10_trial_branch_user(&value, 19, 0) != 3 || value != 19)
        return 3;
    (void)m10_trial_forward(&value, 21);
    if (value != 21)
        return 4;
    (void)m10_trial_written_result(&value, 23);
    if (value != 23)
        return 5;
    return !m10_trial_fp_user(2.5) || m10_trial_fp_user(1.5);
}
