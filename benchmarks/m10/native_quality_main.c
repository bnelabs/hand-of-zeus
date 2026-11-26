#include "native_quality.h"

int main(void)
{
    volatile uint64_t slot = 0;
    m10_void_store(&slot, 11);
    if (slot != 11)
        return 1;
    volatile uint64_t *returned = m10_identity_store(&slot, 17);
    if (*returned != 17)
        return 2;
    const struct Reading reading = {
        .status = 3,
        .cell = { .count = 12, .weight = 5 },
        .samples = { 11, 23, 37, 59 },
        .token = { .packed = 0xABCULL << 32 | 0x1234ULL }
    };
    if (m10_aggregate(&reading, 6) != 3 + 12 + 5 + 37 + 0xABC + 0x1234)
        return 3;
    if (m10_aggregate(&reading, 11) != 3 + 12 + 5 + 59 + 0xABC + 0x1234)
        return 4;
    const struct Reading wide = {
        .status = 255,
        .cell = { .count = UINT32_MAX - 3, .weight = 1 },
        .samples = { UINT32_MAX },
        .token = { .packed = 0x100000001ULL }
    };
    if (m10_aggregate(&wide, 0) != (uint64_t)(UINT32_MAX - 2) + UINT32_MAX + 255 + 2)
        return 5;
    const struct Pair a = { .cell = { 12, 5, 0 }, .first = 25, .second = 101 };
    const struct Pair b = { .cell = { 15, 9, 0 }, .first = 103, .second = 37 };
    if (m10_aggregate_pair(&a, &b) != 103)
        return 6;
    return 0;
}
