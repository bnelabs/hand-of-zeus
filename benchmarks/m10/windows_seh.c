__declspec(dllimport) void RaiseException(unsigned long code, unsigned long flags,
    unsigned long argument_count, const unsigned long long *arguments);
__declspec(dllimport) void ExitProcess(unsigned int status);

static __declspec(noinline) int guarded_worker(int value)
{
    if (value < 0)
        RaiseException(0xe1230007UL, 0, 0, 0);
    return value * 3;
}

__declspec(dllexport) __declspec(noinline) int m10_seh(int value)
{
    int result;
    __try {
        result = guarded_worker(value);
    } __except (1) {
        result = 77;
    }
    return result + 1;
}

unsigned long _exception_code(void);

__declspec(dllexport) __declspec(noinline) int m10_seh_filter(int value)
{
    int result;
    __try {
        result = guarded_worker(value);
    } __except (_exception_code() == 0xe1230007UL) {
        result = 91;
    }
    return result + 2;
}

__declspec(dllexport) __declspec(noinline) int m10_seh_finally(int value, volatile int *cleanups)
{
    int result;
    __try {
        result = guarded_worker(value);
    } __finally {
        *cleanups += 1;
    }
    return result;
}

__declspec(dllexport) __declspec(noinline) int m10_seh_separate(int left, int right)
{
    int first, second;
    __try {
        first = guarded_worker(left);
    } __except (1) {
        first = 70;
    }
    __try {
        second = guarded_worker(right);
    } __except (1) {
        second = 80;
    }
    return first + second;
}

__declspec(dllexport) __declspec(noinline) int m10_seh_two_calls(int left, int right)
{
    int result;
    __try {
        int first = guarded_worker(left);
        result = first + guarded_worker(right);
    } __except (1) {
        result = 97;
    }
    return result + 1;
}

static __declspec(noinline) int log_filter(unsigned long code, volatile int *order)
{
    *order = *order * 10 + 1;
    return code == 0xe1230007UL;
}

__declspec(dllexport) __declspec(noinline) int m10_seh_nested(int value, volatile int *order)
{
    int result;
    __try {
        __try {
            result = guarded_worker(value);
        } __finally {
            *order = *order * 10 + 2;
        }
    } __except (log_filter(_exception_code(), order)) {
        *order = *order * 10 + 3;
        result = 42;
    }
    return result;
}

__declspec(dllexport) __declspec(noinline) int m10_seh_continue(int value)
{
    __try {
        return guarded_worker(value);
    } __except (_exception_code() == 0xe1230007UL ? -1 : 0) {
        return 99;
    }
}

__declspec(dllexport) __declspec(noinline) int m10_seh_reject(int value)
{
    __try {
        return guarded_worker(value);
    } __except (_exception_code() == 0xe1230008UL) {
        return 99;
    }
}

struct fixture_exception_record {
    unsigned long code, flags;
    const void *inner, *address;
    unsigned long count;
    unsigned long long args[15];
};

struct fixture_exception_pointers {
    const struct fixture_exception_record *record;
    const void *context;
};

void *_exception_info(void);

__declspec(dllexport) __declspec(noinline) int m10_seh_parameters(unsigned long flags)
{
    unsigned long long args[2] = {7, 31};
    __try {
        RaiseException(0xe123000aUL, flags, 2, args);
        return 3;
    } __except (
        ((struct fixture_exception_pointers *)_exception_info())->record->count == 2 &&
        ((struct fixture_exception_pointers *)_exception_info())->record->args[1] == 31 ?
        (flags != 0 ? -1 : 1) : 0
    ) {
        return 9;
    }
}

void m10_windows_main(void)
{
    volatile int cleanups = 0;
    volatile int order = 0;
    if (m10_seh(3) != 10 || m10_seh(-1) != 78 ||
        m10_seh_filter(4) != 14 || m10_seh_filter(-1) != 93 ||
        m10_seh_finally(5, &cleanups) != 15 || cleanups != 1)
        ExitProcess(1);
    __try {
        m10_seh_finally(-1, &cleanups);
        ExitProcess(2);
    } __except (1) {
        if (cleanups != 2)
            ExitProcess(3);
    }
    if (m10_seh_separate(-1, 5) != 85 || m10_seh_separate(2, -1) != 86 ||
        m10_seh_two_calls(-1, 1) != 98 || m10_seh_two_calls(1, -1) != 98 ||
        m10_seh_two_calls(1, 2) != 10)
        ExitProcess(4);
    if (m10_seh_nested(-1, &order) != 42 || order != 123 ||
        m10_seh_continue(-1) != -3 || m10_seh_parameters(0) != 9)
        ExitProcess(5);
    ExitProcess(0);
}
