#include <assert.h>
#include <stddef.h>
#include <stdint.h>

struct Meter {
    uint32_t id;
    uint32_t count;
    int64_t stamp;
};

static volatile uint32_t counter;

__attribute__((noinline))
int64_t m10_read_stamp(const struct Meter *meter) {
    return meter->stamp;
}

__attribute__((noinline))
int64_t m10_record(const struct Meter *meter, uint32_t sample) {
    if (sample != 0) {
        counter += sample;
    }
    return m10_read_stamp(meter);
}

__attribute__((noinline))
int64_t m10_forward(const struct Meter *meter, uint32_t sample) {
    return m10_record(meter, sample);
}

__attribute__((noinline))
int64_t m10_entry(const struct Meter *meter, uint32_t sample) {
    int64_t stamp = m10_forward(meter, sample);
    counter ^= 1;
    return stamp;
}

__attribute__((noinline))
int m10_guard(const struct Meter *meter, uint32_t enabled) {
    if (meter && (enabled & 1) && meter->count > 4) {
        counter += meter->id;
        return 1;
    }
    return 0;
}

__attribute__((noinline))
uint32_t m10_accumulate(const struct Meter *meters, uint32_t count) {
    uint32_t total = 0;
    for (uint32_t index = 0; index < count; ++index) {
        total += meters[index].count;
    }
    return total;
}

#ifdef RENAME_FINGERPRINT
#define METER_DIGEST m10_renamed_digest
#else
#define METER_DIGEST m10_digest
#endif

__attribute__((noinline, used))
static uint64_t METER_DIGEST(const struct Meter *meter) {
    uint64_t mixed = (uint64_t)meter->stamp ^ ((uint64_t)meter->count << 17);
    return mixed + (meter->id * UINT64_C(37));
}

int main(int argc, char **argv) {
    (void)argv;
    struct Meter meters[] = {
        {3, 7, -9},
        {2, 11, 201},
    };
    uint32_t sample = (uint32_t)argc;
    assert(m10_entry(meters, sample) == -9);
    assert(counter == (sample ^ 1));
    assert(m10_entry(meters + 1, 0) == 201);
    assert(counter == sample);
    assert(m10_guard(NULL, 1) == 0);
    assert(m10_guard(meters, 2) == 0);
    assert(m10_guard(meters, 1) == 1);
    assert(counter == sample + 3);
    assert(m10_accumulate(meters, 0) == 0);
    assert(m10_accumulate(meters, 2) == 18);
    assert(METER_DIGEST(meters) == ((UINT64_MAX - 8) ^ (UINT64_C(7) << 17)) + 111);
    return 0;
}
