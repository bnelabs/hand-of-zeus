__declspec(dllimport) void RaiseException(unsigned long code, unsigned long flags,
    unsigned long argument_count, const unsigned long long *arguments);
__declspec(dllimport) void ExitProcess(unsigned int status);

unsigned long _exception_code(void);

static __declspec(noinline) int classify(int value)
{
    if (value == 1)
        RaiseException(0xe1230007UL, 0, 0, 0);
    if (value == 2)
        RaiseException(0xe1230008UL, 0, 0, 0);
    return value * 10;
}

__declspec(dllexport) __declspec(noinline) int m10_seh_nested_catches(int value)
{
    int result;
    __try {
        __try {
            result = classify(value);
        } __except (_exception_code() == 0xe1230007UL) {
            result = 77;
        }
    } __except (1) {
        result = 88;
    }
    return result + 1;
}

void m10_windows_main(void)
{
    if (m10_seh_nested_catches(3) != 31 || m10_seh_nested_catches(1) != 78 ||
        m10_seh_nested_catches(2) != 89)
        ExitProcess(1);
    ExitProcess(0);
}
