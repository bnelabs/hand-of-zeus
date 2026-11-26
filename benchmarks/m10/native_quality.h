#include <stdint.h>

struct Cell {
    uint32_t count;
    uint16_t weight;
    uint16_t reserved;
};

union Token {
    uint64_t packed;
    uint16_t low;
};

struct Reading {
    uint8_t status;
    struct Cell cell;
    uint32_t samples[4];
    union Token token;
};

struct Pair {
    struct Cell cell;
    uint32_t first;
    uint32_t second;
};

uint32_t m10_cell(const struct Cell *cell);
uint64_t m10_overlap(const volatile union Token *token);
uint64_t m10_aggregate(const struct Reading *reading, uint32_t index);
uint64_t m10_aggregate_pair(const struct Pair *a, const struct Pair *b);
void m10_void_store(volatile uint64_t *out, uint64_t value);
volatile uint64_t *m10_identity_store(volatile uint64_t *out, uint64_t value);
