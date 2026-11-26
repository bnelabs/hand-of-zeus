#include "native_quality.h"
#include <stddef.h>

_Static_assert(offsetof(struct Reading, cell) == 4, "cell layout");
_Static_assert(offsetof(struct Reading, samples) == 12, "samples layout");
_Static_assert(offsetof(struct Reading, token) == 32, "token layout");

__attribute__((noinline))
uint32_t m10_cell(const struct Cell *cell)
{
    return cell->count + cell->weight;
}

__attribute__((noinline))
uint64_t m10_overlap(const volatile union Token *token)
{
    return (token->packed >> 32) + token->low;
}

__attribute__((noinline))
uint64_t m10_aggregate(const struct Reading *reading, uint32_t index)
{
    return (uint64_t)m10_cell(&reading->cell) + reading->status
        + reading->samples[index & 3U] + m10_overlap(&reading->token);
}

__attribute__((noinline))
uint64_t m10_aggregate_pair(const struct Pair *a, const struct Pair *b)
{
    return (uint64_t)m10_cell(&a->cell) + a->first + m10_cell(&b->cell) + b->second;
}

__attribute__((noinline))
void m10_void_store(volatile uint64_t *out, uint64_t value)
{
    *out = value;
}

__attribute__((noinline, nodebug))
void m10_void_tail(volatile uint64_t *out, uint64_t value)
{
    __attribute__((musttail)) return m10_void_store(out, value);
}

__attribute__((noinline))
volatile uint64_t *m10_identity_store(volatile uint64_t *out, uint64_t value)
{
    *out = value;
    return out;
}
