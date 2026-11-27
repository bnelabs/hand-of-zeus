"""Verify M14 Automated OLLVM / Tigress Deobfuscation Passes across Real Compiled Binaries:
Targets compiled live via Apple Clang & LLVM Clang+LLD:
  - ARM64 Mach-O (-O2 and -O0)
  - x86_64 Mach-O (-O2)
  - x86_64 Linux ELF (-O2)

Each binary contains:
  1. Control-Flow Flattening (CFF): switch-dispatcher state machine computing conditional arithmetic.
  2. Bogus Control Flow (BCF) + MBA: impossible opaque predicates (7*y^2 - 1 == x^2, (x*(x-1))&1 != 0)
     guarding dead decoy blocks, paired with real MBA expressions ((x^y) + 2*(x&y)) and ((x|y) + (x&y)).
  3. XOR-encrypted stack string + indirect dispatch.

Verifies:
  - `zeus_deobf` (`deobfuscate`) & `zeus_decompile_ssa` (`deobfuscate: true`):
    * Prune unreachable opaque decoy branches & simplify MBA expressions
    * Unflatten CFF dispatchers where identifiable cleanly
    * Recover encrypted secret string & indirect jump targets via ZIR emulation (`unlifted_steps == 0`)
    * Pass multi-input behavioral equivalence verification (`all_equivalent == true`, `unlifted_steps == 0`)
  - `.zeusdb` project save + reopen parity on deobfuscation overlays & traces.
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

LLVM_CLANG = "/opt/homebrew/opt/llvm/bin/clang"
LLD_DIR = "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/bin"
LLVM_ENV = {
    **os.environ,
    "PATH": f"{LLD_DIR}:{os.environ.get('PATH', '')}",
    "DYLD_LIBRARY_PATH": (
        "/var/folders/sl/kk7yqfld72l0gb8pmtzz06dh0000gn/T/zeus-m9-toolchain-1chgov3k/lld/23.1.6/lib"
        ":/opt/homebrew/opt/llvm/lib:/opt/homebrew/opt/zstd/lib"
    ),
}

OLLVM_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t cff_compute(uint64_t a, uint64_t b) {
    uint64_t acc = 0;
    uint32_t state = 0x1111U;
    asm volatile("" : "+r"(state), "+r"(acc));
    while (state != 0x9999U) {
        switch (state) {
            case 0x1111U:
                acc = a + 7ULL;
                asm volatile("" : "+r"(acc));
                state = ((a & 1ULL) != 0ULL) ? 0x2222U : 0x3333U;
                break;
            case 0x2222U:
                acc = acc * 3ULL + b;
                asm volatile("" : "+r"(acc));
                state = 0x4444U;
                break;
            case 0x3333U:
                acc = (acc ^ b) + 11ULL;
                asm volatile("" : "+r"(acc));
                state = 0x4444U;
                break;
            case 0x4444U:
                acc += 5ULL;
                asm volatile("" : "+r"(acc));
                state = 0x9999U;
                break;
            default:
                state = 0x9999U;
                break;
        }
        asm volatile("" : "+r"(state), "+r"(acc));
    }
    return acc;
}

__attribute__((noinline))
uint64_t bcf_opaque_and_mba(uint64_t x, uint64_t y) {
    uint64_t vx = x;
    uint64_t vy = y;
    asm volatile("" : "+r"(vx), "+r"(vy));

    // Opaque predicate 1 (always false: 7*y^2 - 1 != x^2 mod 2^64)
    if (7ULL * vy * vy - 1ULL == vx * vx) {
        return 0xDEADBEEFULL;
    }

    // Opaque predicate 2 (always false: (x * (x - 1)) % 2 == 0)
    uint64_t xm1 = vx - 1ULL;
    asm volatile("" : "+r"(xm1));
    if (((vx * xm1) & 1ULL) != 0ULL) {
        return 0xBAD00001ULL;
    }

    // MBA computation equivalent to 2 * (x + y)
    uint64_t xo = vx ^ vy;
    uint64_t an = vx & vy;
    uint64_t io = vx | vy;
    asm volatile("" : "+r"(xo), "+r"(an), "+r"(io));
    uint64_t s1 = xo + 2ULL * an;
    uint64_t s2 = io + an;
    return s1 + s2;
}

__attribute__((noinline))
static uint64_t disp_even(uint64_t x) { return x + 0x10ULL; }

__attribute__((noinline))
static uint64_t disp_odd(uint64_t x) { return x ^ 0x33ULL; }

typedef uint64_t (*disp_fn)(uint64_t);
static const disp_fn DISPATCH_TABLE[2] = { disp_even, disp_odd };

static const uint8_t ENC_SECRET[18] = {
    'H' ^ 0x5A, 'O' ^ 0x5A, 'Z' ^ 0x5A, '_' ^ 0x5A,
    'M' ^ 0x5A, '1' ^ 0x5A, '4' ^ 0x5A, '_' ^ 0x5A,
    'S' ^ 0x5A, 'E' ^ 0x5A, 'C' ^ 0x5A, 'R' ^ 0x5A,
    'E' ^ 0x5A, 'T' ^ 0x5A, '_' ^ 0x5A, 'O' ^ 0x5A,
    'K' ^ 0x5A, 0 ^ 0x5A
};

__attribute__((noinline))
uint64_t decrypt_secret_and_dispatch(uint64_t x) {
    volatile char buf[24];
    uint64_t acc = 0;
    for (int i = 0; i < 18; i++) {
        uint8_t b = ENC_SECRET[i];
        asm volatile("" : "+r"(b));
        char ch = (char)(b ^ 0x5AU);
        buf[i] = ch;
        acc = (acc * 33ULL) ^ (uint8_t)ch;
    }
    uint64_t res = DISPATCH_TABLE[x & 1ULL](x);
    return res + (uint8_t)buf[0] + (acc & 0xffULL);
}

int main(void) {
    volatile uint64_t a = cff_compute(3, 5);
    volatile uint64_t b = bcf_opaque_and_mba(10, 20);
    volatile uint64_t c = decrypt_secret_and_dispatch(4);
    return (int)((a + b + c) & 0x7fULL);
}
"""


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")


def expected_cff(a: int, b: int) -> int:
    acc = a + 7
    if (a & 1) != 0:
        acc = acc * 3 + b
    else:
        acc = (acc ^ b) + 11
    return (acc + 5) & 0xFFFFFFFFFFFFFFFF


def sym_for(call_fn, base_name: str) -> str:
    funcs = call_fn("zeus_list", {"kind": "functions", "query": base_name, "page": {"limit": 10}})["items"]
    for it in funcs:
        name = it["name"]
        if name == base_name or name == f"_{base_name}":
            return name
    raise AssertionError(f"Function {base_name} not found in {funcs}")


def check_target(zeus: Path, bin_path: Path, is_arm64: bool, db_path: Path, tag: str) -> None:
    reg_a, reg_b = ("x0", "x1") if is_arm64 else ("rdi", "rsi")
    inputs_2 = [{reg_a: 3, reg_b: 5}, {reg_a: 4, reg_b: 9}, {reg_a: 11, reg_b: 22}]
    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        cff_sym = sym_for(call, "cff_compute")
        bcf_sym = sym_for(call, "bcf_opaque_and_mba")
        sec_sym = sym_for(call, "decrypt_secret_and_dispatch")

        # 1. CFF unflattening + equivalence check
        cff_res = call(
            "zeus_deobf",
            {"action": "deobfuscate", "location": cff_sym, "test_inputs": inputs_2},
        )
        assert cff_res["unlifted_steps"] == 0, (tag, cff_res)
        assert cff_res["all_equivalent"] is True, (tag, cff_res)
        if tag.endswith("_O2"):
            assert cff_res["deobf_report"]["cff_dispatchers_removed"] >= 1, (
                tag,
                cff_res["deobf_report"],
            )
        for chk, inp in zip(cff_res["equivalence_checks"], inputs_2):
            exp = expected_cff(inp[reg_a], inp[reg_b])
            assert chk["original_return"] == exp and chk["deobf_return"] == exp, (tag, chk, exp)

        # Also verify zeus_decompile_ssa(deobfuscate=True) reports deobf_report while default does not
        ssa_plain = call("zeus_decompile_ssa", {"location": bcf_sym})
        assert "deobf_report" not in ssa_plain, ssa_plain
        ssa_deobf = call("zeus_decompile_ssa", {"location": bcf_sym, "deobfuscate": True})
        assert "deobf_report" in ssa_deobf, ssa_deobf

        # 2. BCF + MBA + equivalence check
        bcf_res = call(
            "zeus_deobf",
            {"action": "deobfuscate", "location": bcf_sym, "test_inputs": inputs_2},
        )
        assert bcf_res["unlifted_steps"] == 0, (tag, bcf_res)
        assert bcf_res["all_equivalent"] is True, (tag, bcf_res)
        for chk, inp in zip(bcf_res["equivalence_checks"], inputs_2):
            exp = 2 * (inp[reg_a] + inp[reg_b])
            assert chk["original_return"] == exp and chk["deobf_return"] == exp, (tag, chk, exp)
        bcf_text = "\n".join(line["text"] for line in bcf_res["lines"])
        if tag.endswith("_O2"):
            assert "deadbeef" not in bcf_text.lower() or bcf_res["deobf_report"]["opaque_branches_pruned"] >= 1, (
                tag,
                bcf_res["deobf_report"],
                bcf_text,
            )

        # 3. String decryption + indirect dispatch
        sec_res = call(
            "zeus_deobf",
            {"action": "deobfuscate", "location": sec_sym, "regs": {reg_a: 4}, "emulate_strings": True},
        )
        assert sec_res["unlifted_steps"] == 0, (tag, sec_res)
        recovered = [s["text"] for s in sec_res["recovered_strings"]]
        assert any("HOZ_M14_SECRET_OK" in s for s in recovered), (tag, recovered, sec_res)

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    # Reopen .zeusdb and verify trace_list / overlay persistence & decompilation parity
    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        ov_list = call2("zeus_deobf", {"action": "trace_list"})
        assert ov_list["deobf_overlays_count"] >= 3, (tag, ov_list)
        bcf_sym2 = sym_for(call2, "bcf_opaque_and_mba")
        ssa2 = call2("zeus_decompile_ssa", {"location": bcf_sym2, "deobfuscate": True})
        assert ssa2["lines"] == ssa_deobf["lines"], (tag, ssa2, ssa_deobf)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m14-ollvm-") as td:
        tmp = Path(td)
        src = tmp / "ollvm.c"
        src.write_text(OLLVM_C)

        arm64_o2 = tmp / "ollvm_arm64_O2"
        arm64_o0 = tmp / "ollvm_arm64_O0"
        x64_macho = tmp / "ollvm_x64_macho"
        x64_elf = tmp / "ollvm_x64_elf"

        run(["xcrun", "clang", "-arch", "arm64", "-O2", "-fno-stack-protector", "-Wl,-no_fixup_chains", str(src), "-o", str(arm64_o2)])
        run(["xcrun", "clang", "-arch", "arm64", "-O0", "-fno-stack-protector", "-Wl,-no_fixup_chains", str(src), "-o", str(arm64_o0)])
        run(["xcrun", "clang", "-arch", "x86_64", "-O2", "-fno-stack-protector", "-Wl,-no_fixup_chains", str(src), "-o", str(x64_macho)])
        run(
            [
                LLVM_CLANG,
                "--target=x86_64-unknown-linux-gnu",
                "-fuse-ld=lld",
                "-nostdlib",
                "-O2",
                "-e",
                "main",
                str(src),
                "-o",
                str(x64_elf),
            ],
            env=LLVM_ENV,
        )

        check_target(zeus, arm64_o2, True, tmp / "arm64_o2.zeusdb", "arm64_macho_O2")
        check_target(zeus, arm64_o0, True, tmp / "arm64_o0.zeusdb", "arm64_macho_O0")
        check_target(zeus, x64_macho, False, tmp / "x64_macho.zeusdb", "x86_64_macho_O2")
        check_target(zeus, x64_elf, False, tmp / "x64_elf.zeusdb", "x86_64_elf_O2")

    print(
        f"[PASS] M14 OLLVM Deobfuscation (ARM64 -O2/-O0, x86_64 Mach-O, x86_64 ELF + .zeusdb parity) verified in {time.time() - t0:.2f}s"
    )


if __name__ == "__main__":
    main()
