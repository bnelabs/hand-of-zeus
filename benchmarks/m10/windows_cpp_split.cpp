extern "C" __declspec(dllimport) void ExitProcess(unsigned);
extern "C" const void *const type_info_vtable[] __asm__("??_7type_info@@6B@") = {nullptr};

struct M10SplitFault {
    unsigned value;
};

struct Marker {
    unsigned digit;
    ~Marker();
};

extern "C" {
volatile unsigned m10_cpp_split_trace;
unsigned m10_cpp_split_case(unsigned value);

__declspec(noinline) void m10_cpp_split_throw(unsigned value) {
    throw M10SplitFault{value};
}

__declspec(noinline) void m10_cpp_split_destroy(Marker *marker) {
    marker->~Marker();
}

void m10_cpp_split_entry() {
    if (m10_cpp_split_case(0) != 11 || m10_cpp_split_trace != 0)
        ExitProcess(1);
    if (m10_cpp_split_case(6) != 106 || m10_cpp_split_trace != 213)
        ExitProcess(2);
    if (m10_cpp_split_case(7) != 207 || m10_cpp_split_trace != 213)
        ExitProcess(3);
    ExitProcess(0);
}
}

Marker::~Marker() {
    m10_cpp_split_trace = m10_cpp_split_trace * 10 + digit;
}
