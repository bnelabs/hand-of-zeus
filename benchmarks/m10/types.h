struct Meter {
    uint32_t id;
    uint32_t count;
    int64_t stamp;
};
int64_t m10_read_stamp(const struct Meter *meter);
uint64_t m10_digest(const struct Meter *meter);
