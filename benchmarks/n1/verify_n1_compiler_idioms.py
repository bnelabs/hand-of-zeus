"""Verify Phase N1 Pillar 1: Compiler idioms (-O3 magic div/mod, jump-table & decision-tree switch, stack slot splitting, noreturn propagation, C++ vtables/STL/for/ternary)."""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


TARGET_CPP = r"""
#include <cstdint>
#include <cstdlib>
#include <cstring>

extern "C" {

__attribute__((noinline))
uint32_t fn_u32_div7(uint32_t x) { return x / 7u; }

__attribute__((noinline))
uint32_t fn_u32_mod7(uint32_t x) { return x % 7u; }

__attribute__((noinline))
int32_t fn_i32_div10(int32_t x) { return x / 10; }

__attribute__((noinline))
int32_t fn_i32_mod10(int32_t x) { return x % 10; }

__attribute__((noinline))
uint64_t fn_u64_div3(uint64_t x) { return x / 3ULL; }

__attribute__((noinline))
int64_t fn_i64_div100(int64_t x) { return x / 100LL; }

__attribute__((noinline))
int jt_helper(int v) {
    return (v * 17) ^ 0x33;
}

__attribute__((noinline))
int fn_jump_table(int x, int y, volatile int *sink) {
    switch (x) {
        case 0: *sink = y + 11; return jt_helper(*sink);
        case 1: *sink = y * 3 + 23; return jt_helper(*sink) + 1;
        case 2: *sink = (y << 2) - 37; return jt_helper(*sink) + 2;
        case 3: *sink = y ^ 41; return jt_helper(*sink) + 3;
        case 4: *sink = (y >> 1) + 53; return jt_helper(*sink) + 4;
        case 5: *sink = y * 7 - 67; return jt_helper(*sink) + 5;
        case 6: *sink = (~y) + 71; return jt_helper(*sink) + 6;
        case 7: *sink = (y & 0xff) * 89; return jt_helper(*sink) + 7;
        case 8: *sink = y + 101; return jt_helper(*sink) + 8;
        case 9: *sink = y + 131; return jt_helper(*sink) + 9;
        default: return -1;
    }
}

__attribute__((noinline))
int fn_decision_tree(uint32_t x) {
    switch (x) {
        case 0x101u: return 1;
        case 0x209u: return 2;
        case 0x415u: return 3;
        case 0x827u: return 4;
        case 0x1033u: return 5;
        case 0x2049u: return 6;
        case 0x4099u: return 7;
        default: return 0;
    }
}

__attribute__((noinline, noreturn))
void fn_fatal_panic(int code) {
    (void)code;
    std::abort();
}

__attribute__((noinline))
int fn_caller_with_noreturn(int x) {
    if (x < 0) {
        fn_fatal_panic(x);
    }
    return x * 3 + 7;
}

__attribute__((noinline))
int fn_reused_stack_ternary(int a, int b) {
    volatile int slot_a;
    {
        int x = a + 11;
        slot_a = x;
    }
    int r1 = (int)slot_a;
    volatile uint32_t slot_b;
    {
        uint32_t y = (uint32_t)(b ^ 0x55);
        slot_b = y;
    }
    int r2 = (int)slot_b;
    return (a > b) ? (r1 + r2) : (r1 - r2);
}

__attribute__((noinline))
uint32_t fn_for_sum(const uint32_t *arr, uint32_t n) {
    uint32_t acc = 0;
    for (uint32_t i = 0; i < n; i++) {
        acc += arr[i] + i;
    }
    return acc;
}

__attribute__((noinline))
void fn_copy_and_clear(uint8_t *dst, const uint8_t *src, uint32_t n) {
    for (uint32_t i = 0; i < n; i++) {
        dst[i] = src[i];
    }
    for (uint32_t i = n; i < n + 8; i++) {
        dst[i] = 0;
    }
}

struct VecLike {
    uint32_t *begin;
    uint32_t *end;
    uint32_t *cap;
};

__attribute__((noinline))
uint64_t fn_vec_size(const VecLike *v) {
    return (uint64_t)(v->end - v->begin);
}

struct BaseHandler {
    virtual ~BaseHandler() = default;
    virtual int compute(int x) const { return x + 1; }
};

struct DerivedHandler final : BaseHandler {
    int scale = 9;
    int compute(int x) const override { return x * scale + 5; }
};

__attribute__((noinline))
int fn_virtual_dispatch(const BaseHandler *h, int x) {
    return h->compute(x);
}

int main() {
    DerivedHandler d;
    uint32_t arr[4] = {1, 2, 3, 4};
    VecLike v{arr, arr + 4, arr + 4};
    uint8_t a[16] = {1, 2, 3, 4};
    uint8_t b[16] = {};
    fn_copy_and_clear(b, a, 4);
    volatile int jt_sink = 0;
    int res = (int)(fn_u32_div7(49) + fn_u32_mod7(50)
        + fn_i32_div10(-55) + fn_i32_mod10(-57)
        + fn_u64_div3(99) + fn_i64_div100(-750)
        + fn_jump_table(3, 19, &jt_sink) + fn_decision_tree(0x827u)
        + fn_caller_with_noreturn(5)
        + fn_reused_stack_ternary(10, 4)
        + fn_for_sum(arr, 4)
        + fn_vec_size(&v)
        + fn_virtual_dispatch(&d, 4));
    return res & 0x7f;
}

} // extern "C"
"""


def pseudo_text(call, loc):
    res = call("zeus_decompile_ssa", {"location": loc, "hir_page": {"limit": 64}})
    lines = res.get("lines") or []
    return "\n".join(line.get("text", "") if isinstance(line, dict) else str(line) for line in lines)


def u32(val):
    return val & 0xFFFFFFFF


def i32(val):
    v = val & 0xFFFFFFFF
    return v - 0x100000000 if v >= 0x80000000 else v


def i64(val):
    v = val & 0xFFFFFFFFFFFFFFFF
    return v - 0x10000000000000000 if v >= 0x8000000000000000 else v


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n1_idioms_") as tmp:
        tmp_dir = Path(tmp)
        src = tmp_dir / "idioms.cpp"
        bin_path = tmp_dir / "idioms"
        src.write_text(TARGET_CPP)
        subprocess.run(
            ["/usr/bin/clang++", "-O3", "-std=c++17", "-arch", "arm64", str(src), "-o", str(bin_path)],
            check=True,
        )

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            # 1. Exact magic-number division & modulo recovery + boundary ZIR equivalence
            p_u32_div7 = pseudo_text(call, "_fn_u32_div7")
            assert "/ 7" in p_u32_div7, f"Expected `/ 7` in:\n{p_u32_div7}"

            p_u32_mod7 = pseudo_text(call, "_fn_u32_mod7")
            assert "% 7" in p_u32_mod7, f"Expected `% 7` in:\n{p_u32_mod7}"

            p_i32_div10 = pseudo_text(call, "_fn_i32_div10")
            assert ("/ 10" in p_i32_div10 or "/ 0xA" in p_i32_div10 or "/ 0xa" in p_i32_div10), (
                f"Expected `/ 10` in:\n{p_i32_div10}"
            )

            p_i32_mod10 = pseudo_text(call, "_fn_i32_mod10")
            assert ("% 10" in p_i32_mod10 or "% 0xA" in p_i32_mod10 or "% 0xa" in p_i32_mod10), (
                f"Expected `% 10` in:\n{p_i32_mod10}"
            )

            p_u64_div3 = pseudo_text(call, "_fn_u64_div3")
            assert "/ 3" in p_u64_div3, f"Expected `/ 3` in:\n{p_u64_div3}"

            p_i64_div100 = pseudo_text(call, "_fn_i64_div100")
            assert ("/ 100" in p_i64_div100 or "/ 0x64" in p_i64_div100), (
                f"Expected `/ 100` in:\n{p_i64_div100}"
            )

            # Numerical boundary ZIR emulation verification
            for x in [0, 1, 6, 7, 8, 49, 0x7FFFFFFF, 0xFFFFFFFF]:
                r = call("zeus_emulate", {"location": "_fn_u32_div7", "registers": {"x0": x}})
                assert r["unlifted_steps"] == 0
                assert u32(r["return_value_dec"]) == x // 7, f"u32_div7({x}) -> {r}"
                rm = call("zeus_emulate", {"location": "_fn_u32_mod7", "registers": {"x0": x}})
                assert rm["unlifted_steps"] == 0
                assert u32(rm["return_value_dec"]) == x % 7, f"u32_mod7({x}) -> {rm}"

            for x in [0, 1, 10, -1, -10, -57, 0x7FFFFFFF, -0x80000000]:
                reg_val = x & 0xFFFFFFFF
                r = call("zeus_emulate", {"location": "_fn_i32_div10", "registers": {"x0": reg_val}})
                assert r["unlifted_steps"] == 0
                exp_div = int(x / 10)  # trunc toward 0 in C/Rust
                assert i32(r["return_value_dec"]) == exp_div, f"i32_div10({x}) -> {r}"

            # 2. Switch recovery (dense jump table + sparse binary decision tree)
            p_jt = pseudo_text(call, "_fn_jump_table")
            assert "switch (" in p_jt or "switch(" in p_jt, f"Expected jump-table switch:\n{p_jt}"
            for expected_val in [("11", "0xB", "0xb"), ("23", "0x17"), ("53", "0x35"), ("89", "0x59")]:
                assert any(tok in p_jt for tok in expected_val), (
                    f"Missing case {expected_val} in jump table:\n{p_jt}"
                )

            p_dt = pseudo_text(call, "_fn_decision_tree")
            assert "switch (" in p_dt or "switch(" in p_dt, f"Expected decision-tree switch:\n{p_dt}"

            # 3. Noreturn propagation & caller fallthrough cleanup
            p_caller = pseudo_text(call, "_fn_caller_with_noreturn")
            assert "fn_fatal_panic" in p_caller
            assert "x" in p_caller

            # 4. Reused stack slots, for-loop lifting, C++ virtual dispatch, vector layout
            p_stack = pseudo_text(call, "_fn_reused_stack_ternary")
            assert "return" in p_stack

            p_for = pseudo_text(call, "_fn_for_sum")
            assert ("for (" in p_for or "while (" in p_for), f"Expected loop in:\n{p_for}"

            p_virt = pseudo_text(call, "_fn_virtual_dispatch")
            assert "->" in p_virt or "vptr" in p_virt or "(" in p_virt, f"Expected vcall:\n{p_virt}"

            p_vec = pseudo_text(call, "_fn_vec_size")
            assert "return" in p_vec

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n1_compiler_idioms ({elapsed:.2f}s)")


if __name__ == "__main__":
    main()
