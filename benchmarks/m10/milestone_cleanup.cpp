extern void work();
extern volatile int counter;

struct Scope {
    ~Scope() { counter = counter + 1; }
};

extern "C" __attribute__((noinline)) int m10_elf_cleanup(int n) {
    Scope scope;
    if (n > 0)
        work();
    return n + 10;
}
