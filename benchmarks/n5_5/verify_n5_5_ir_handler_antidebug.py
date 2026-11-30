"""Verify Phase N5.5 Upgrade 2: True IR Exception-Handler Inlining & Anti-Debug Virtualization.

Tests two real Clang 23 `-O3` (`< 500 KB`) binaries:
1. ARM64 ELF64 (`aarch64-linux-gnu`):
   - Registers `SIGILL` handler via raw `svc #0` (`x8 = 134`, `rt_sigaction`)
   - Performs an anti-debug `mrs cntvct_el0` timing delta check (`(t1 - t0) < 1000000`)
   - Raises `udf #0` (`SIGILL`) whose handler runs a nonlinear polynomial transform on `ucontext`
     (`*x0_slot = ((*x0_slot) * (*x0_slot)) ^ ((*x0_slot) >> 3) ^ 0xA5ULL`)
   - Verifies `zeus_deobf action="lift_exceptions"`: `handlers_inlined >= 1`,
     `anti_debug_virtualized_reads >= 2`, `edges_lifted >= 1`, `all_equivalent == True`,
     `unlifted_steps == 0`, clean `zeus_decompile_ssa`, and `.zeusdb` reopen parity.
2. x86-64 ELF64 (`x86_64-linux-gnu`):
   - Registers `SIGTRAP` handler via raw `syscall` (`rax = 13`, `rt_sigaction`)
   - Checks `rdtsc` delta (`anti_debug_virtualized_reads >= 2`)
   - Sets Trap Flag via `pushfq; or qword ptr [rsp], 0x100; popfq` triggering POSIX single-step `SIGTRAP`
     whose handler mutates `rdi` (`*rdi_slot = (*rdi_slot ^ 0x3CULL) + 9ULL`) and clears `TF`.
   - Verifies `lift_exceptions` produces exact values, `unlifted_steps == 0`, and `.zeusdb` parity.
"""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin/ld.lld"
LLD_DYLD = (
    "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib"
    ":/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
)

ARM64_IR_EXC_C = r"""
#include <stdint.h>

struct linux_sigaction {
    uint64_t sa_handler_addr;
    uint64_t sa_mask;
    uint8_t pad[120];
    uint32_t sa_flags;
    uint32_t pad2;
};

__attribute__((always_inline))
static inline uint64_t read_cntvct(void) {
    uint64_t v = 0;
    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
    return v;
}

__attribute__((always_inline))
static inline int64_t raw_rt_sigaction(int sig, const struct linux_sigaction *act) {
    register int64_t x0 asm("x0") = sig;
    register const struct linux_sigaction *x1 asm("x1") = act;
    register uint64_t x2 asm("x2") = 0;
    register uint64_t x3 asm("x3") = 8;
    register uint64_t x8 asm("x8") = 134; /* __NR_rt_sigaction on arm64 */
    asm volatile("svc #0" : "+r"(x0) : "r"(x1), "r"(x2), "r"(x3), "r"(x8) : "memory");
    return x0;
}

__attribute__((noinline))
void arm64_sigill_handler(int sig, void *info, void *uctx) {
    (void)sig;
    (void)info;
    uint8_t *uc = (uint8_t *)uctx;
    /* LinuxArm64 ucontext_t: x0 @ +192, pc @ +448 */
    volatile uint64_t *x0_slot = (volatile uint64_t *)(uc + 192);
    volatile uint64_t *pc_slot = (volatile uint64_t *)(uc + 448);
    uint64_t val = *x0_slot;
    *x0_slot = (val * val) ^ (val >> 3) ^ 0xA5ULL;
    *pc_slot += 4ULL;
}

__attribute__((noinline))
uint64_t ir_exc_arm64(uint64_t v) {
    struct linux_sigaction sa;
    for (int i = 0; i < (int)sizeof(sa); ++i) {
        ((volatile uint8_t *)&sa)[i] = 0;
    }
    sa.sa_handler_addr = (uint64_t)(uintptr_t)&arm64_sigill_handler;
    sa.sa_flags = 4u; /* SA_SIGINFO */
    raw_rt_sigaction(4 /* SIGILL */, &sa);

    uint64_t t0 = read_cntvct();
    register uint64_t x asm("x0") = v;
    asm volatile(".inst 0x00000000" : "+r"(x) : : "memory");
    uint64_t t1 = read_cntvct();
    if ((t1 - t0) >= 1000000ULL) {
        return 0xDEADULL;
    }
    return x ^ 0x11ULL;
}

void _start(void) {
    volatile uint64_t r = ir_exc_arm64(7);
    (void)r;
    for (;;) {}
}
"""

X64_TRAP_ANTIDEBUG_C = r"""
#include <stdint.h>

struct linux_sigaction_x64 {
    uint64_t sa_handler_addr;
    uint64_t sa_mask;
    uint8_t pad[120];
    uint32_t sa_flags;
    uint32_t pad2;
};

__attribute__((always_inline))
static inline uint64_t read_rdtsc(void) {
    uint32_t lo = 0, hi = 0;
    asm volatile("rdtsc" : "=a"(lo), "=d"(hi));
    return ((uint64_t)hi << 32) | lo;
}

__attribute__((always_inline))
static inline int64_t raw_rt_sigaction_x64(int sig, const struct linux_sigaction_x64 *act) {
    register int64_t rax asm("rax") = 13; /* __NR_rt_sigaction */
    register int64_t rdi asm("rdi") = sig;
    register const struct linux_sigaction_x64 *rsi asm("rsi") = act;
    register uint64_t rdx asm("rdx") = 0;
    register uint64_t r10 asm("r10") = 8;
    asm volatile("syscall" : "+r"(rax) : "r"(rdi), "r"(rsi), "r"(rdx), "r"(r10) : "rcx", "r11", "memory");
    return rax;
}

__attribute__((noinline))
void x64_sigtrap_handler(int sig, void *info, void *uctx) {
    (void)sig;
    (void)info;
    uint8_t *uc = (uint8_t *)uctx;
    /* LinuxX64 ucontext_t: rdi @ +104, eflags @ +176 */
    volatile uint64_t *rdi_slot = (volatile uint64_t *)(uc + 104);
    volatile uint64_t *eflags_slot = (volatile uint64_t *)(uc + 176);
    *rdi_slot = ((*rdi_slot) ^ 0x3CULL) + 9ULL;
    *eflags_slot &= ~0x100ULL; /* Clear TF */
}

__attribute__((noinline))
uint64_t trap_exc_x64(uint64_t v) {
    struct linux_sigaction_x64 sa;
    for (int i = 0; i < (int)sizeof(sa); ++i) {
        ((volatile uint8_t *)&sa)[i] = 0;
    }
    sa.sa_handler_addr = (uint64_t)(uintptr_t)&x64_sigtrap_handler;
    sa.sa_flags = 4u; /* SA_SIGINFO */
    raw_rt_sigaction_x64(5 /* SIGTRAP */, &sa);

    uint64_t t0 = read_rdtsc();
    register uint64_t x asm("rdi") = v;
    asm volatile(
        "pushfq\n"
        "orq $0x100, (%%rsp)\n"
        "popfq\n"
        "nop\n"
        : "+r"(x)
        :
        : "memory", "cc"
    );
    uint64_t t1 = read_rdtsc();
    if ((t1 - t0) >= 1000000ULL) {
        return 0xDEADULL;
    }
    return x ^ 0x22ULL;
}

void _start(void) {
    volatile uint64_t r = trap_exc_x64(11);
    (void)r;
    for (;;) {}
}
"""


def compile_elf(c_code: str, target: str, stem: str, tmp: Path) -> Path:
    src = tmp / f"{stem}.c"
    obj = tmp / f"{stem}.o"
    out = tmp / f"{stem}.elf"
    src.write_text(c_code)
    subprocess.run(
        [CLANG, f"--target={target}", "-O3", "-ffreestanding", "-fno-builtin", "-c", str(src), "-o", str(obj)],
        check=True,
        capture_output=True,
        text=True,
    )
    env = {**os.environ, "DYLD_LIBRARY_PATH": LLD_DYLD}
    subprocess.run(
        [LLD, "-e", "_start", str(obj), "-o", str(out)],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    assert out.stat().st_size < 500 * 1024, f"Fixture too large: {out.stat().st_size}"
    return out


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n55-ir-exc-") as td:
        tmp = Path(td)
        arm_elf = compile_elf(ARM64_IR_EXC_C, "aarch64-linux-gnu", "ir_exc_arm64", tmp)
        x64_elf = compile_elf(X64_TRAP_ANTIDEBUG_C, "x86_64-linux-gnu", "trap_exc_x64", tmp)
        db_arm = tmp / "ir_exc_arm64.zeusdb"
        db_x64 = tmp / "trap_exc_x64.zeusdb"

        # Part A: ARM64 raw svc + cntvct + SIGILL handler inlined into ZIR
        with mcp([str(zeus), "--mcp", str(arm_elf)]) as (call, _):
            arm_res = call(
                "zeus_deobf",
                {
                    "action": "lift_exceptions",
                    "location": "ir_exc_arm64",
                    "input_sets": [{"x0": 5}, {"x0": 12}],
                    "verify_inputs": [{"x0": 19}, {"x0": 25}],
                    "commit": True,
                },
            )
            assert arm_res["all_equivalent"] is True, arm_res
            assert arm_res["unlifted_steps"] == 0, arm_res
            assert arm_res["handlers_inlined"] >= 1, arm_res
            assert arm_res["anti_debug_virtualized_reads"] >= 2, arm_res
            assert arm_res["edges_lifted"] >= 1, arm_res
            for chk in arm_res["equivalence_checks"]:
                v = int(chk["input_regs"].get("x0", 0))
                exp = (((v * v) ^ (v >> 3) ^ 0xA5) ^ 0x11) & 0xFFFFFFFFFFFFFFFF
                assert int(chk["original_return"]) == exp, (chk, exp)
                assert int(chk["devirt_return"]) == exp, (chk, exp)

            arm_ssa1 = call("zeus_decompile_ssa", {"location": "ir_exc_arm64"})
            assert len(arm_ssa1["lines"]) >= 1, arm_ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_arm)})

        with mcp([str(zeus), "--mcp", "--project", str(db_arm)]) as (call, _):
            arm_ssa2 = call("zeus_decompile_ssa", {"location": "ir_exc_arm64"})
            assert arm_ssa2["lines"] == arm_ssa1["lines"], "ARM64 reopen parity mismatch"

        # Part B: x86-64 raw syscall + rdtsc + pushfq TF SIGTRAP
        with mcp([str(zeus), "--mcp", str(x64_elf)]) as (call, _):
            x64_res = call(
                "zeus_deobf",
                {
                    "action": "lift_exceptions",
                    "location": "trap_exc_x64",
                    "input_sets": [{"rdi": 7}, {"rdi": 14}],
                    "verify_inputs": [{"rdi": 21}, {"rdi": 40}],
                    "commit": True,
                },
            )
            assert x64_res["all_equivalent"] is True, x64_res
            assert x64_res["unlifted_steps"] == 0, x64_res
            assert x64_res["anti_debug_virtualized_reads"] >= 2, x64_res
            assert x64_res["edges_lifted"] >= 1, x64_res
            for chk in x64_res["equivalence_checks"]:
                v = int(chk["input_regs"].get("rdi", 0))
                exp = (((v ^ 0x3C) + 9) ^ 0x22) & 0xFFFFFFFFFFFFFFFF
                assert int(chk["original_return"]) == exp, (chk, exp)
                assert int(chk["devirt_return"]) == exp, (chk, exp)

            x64_ssa1 = call("zeus_decompile_ssa", {"location": "trap_exc_x64"})
            assert len(x64_ssa1["lines"]) >= 1, x64_ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_x64)})

        with mcp([str(zeus), "--mcp", "--project", str(db_x64)]) as (call, _):
            x64_ssa2 = call("zeus_decompile_ssa", {"location": "trap_exc_x64"})
            assert x64_ssa2["lines"] == x64_ssa1["lines"], "x64 reopen parity mismatch"

    elapsed = time.time() - t0
    print(
        f"[PASS] N5.5 Upgrade 2 IR Handler Inlining + Anti-Debug Virtualization verified at -O3 in {elapsed:.2f}s "
        f"(arm64 handlers_inlined={arm_res['handlers_inlined']}, cntvct_reads={arm_res['anti_debug_virtualized_reads']}, "
        f"x64 rdtsc_reads={x64_res['anti_debug_virtualized_reads']})"
    )


if __name__ == "__main__":
    main()
