#include <cassert>

struct Reader {
    virtual long read() const = 0;
    virtual ~Reader() = default;
};

struct Direct final : Reader {
    long value;
    explicit Direct(long input) : value(input) {}
    long read() const override { return value; }
};

struct Scaled final : Reader {
    long value;
    explicit Scaled(long input) : value(input) {}
    long read() const override { return value * 3; }
};

extern "C" __attribute__((noinline))
long m10_virtual(const Reader *reader) {
    return reader->read();
}

extern "C" __attribute__((noinline))
long m10_concrete(long value) {
    Direct reader(value);
    return m10_virtual(&reader);
}

extern "C" __attribute__((noinline))
long m10_reader_branch(const Reader *reader, bool pick) {
    if (pick)
        asm volatile("" : : "r"(reader) : "memory");
    else
        asm volatile("nop" : : "r"(reader) : "memory");
    return m10_virtual(reader);
}

extern "C" __attribute__((noinline))
long m10_concrete_branch(long value, bool pick) {
    Direct reader(value);
    return m10_reader_branch(&reader, pick);
}

__attribute__((noinline))
static long read_checked(long value) {
    if (value < 0) {
        throw value;
    }
    return value * 2;
}

extern "C" __attribute__((noinline))
long m10_exception(long value) {
    try {
        return read_checked(value);
    } catch (long invalid) {
        return -invalid;
    }
}

int main(int argc, char **) {
    Direct direct(argc);
    Scaled scaled(argc);
    assert(m10_virtual(&direct) == argc);
    assert(m10_virtual(&scaled) == argc * 3);
    assert(m10_concrete(argc) == argc);
    assert(m10_concrete_branch(argc, false) == argc);
    assert(m10_concrete_branch(argc, true) == argc);
    assert(m10_exception(argc) == argc * 2);
    assert(m10_exception(-argc) == argc);
}
