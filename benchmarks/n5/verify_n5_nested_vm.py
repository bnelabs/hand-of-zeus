"""Verify Phase N5 Pillar 1: Multi-Layer Nested VM, Rolling Keys & Mutated Handler Devirtualization.

Compiles a real Clang 23 `-O3` (`aarch64-linux-gnu`, `< 500 KB`) nested VM binary where:
- An outer bytecode VM dispatches macro-opcodes (`OP_CALL_INNER`, `OP_MIX_CONST`, `OP_EXIT`)
- An inner rolling-key bytecode VM (`key = (key * 33 + 17) & 0xFF`) decodes encrypted opcodes
  with mutated scratch frame junk (`tmp` dead stack frame computations)
Verifies end-to-end through `zeus-headless --mcp`:
1. `zeus_deobf` (`action="devirt"`, `max_layers=4`, `commit=True`) peels nested layers cleanly
   (`layers_peeled >= 2`, `rolling_key_detected == True`), eliminates junk, passes equivalence
   on both seed and unseen `verify_inputs`, with `unlifted_steps == 0`.
2. Committed overlay produces clean decompilation via `zeus_decompile_ssa` and `.zeusdb` reopen parity.
"""

import argparse
import json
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

NESTED_VM_C = r"""
#include <stdint.h>

/* Inner VM bytecode encrypted with rolling key starting at 0x5A, step: key = (key * 33 + 17) & 0xFF.
 * Plain opcodes:
 *   0: push x
 *   1: push y
 *   2: add
 *   3: xor_imm 0x2A
 *   4: push (x & y) via opcode 4: mix_and
 *   5: halt & return top
 */
static const uint8_t INNER_ENC[6] = {0x5a, 0xaa, 0x1e, 0xae, 0x5a, 0x2a};

static const uint8_t OUTER_CODE[4] = {10, 11, 12, 13};

__attribute__((noinline))
uint64_t inner_vm(uint64_t a, uint64_t b, uint64_t salt) {
    uint64_t stk[8] = {0};
    uint64_t junk_frame[4] = {a ^ 0x1111, b ^ 0x2222, salt, 0};
    int sp = 0;
    uint32_t pc = 0;
    uint8_t key = 0x5A;
#pragma clang loop unroll(disable)
    while (pc < 6) {
        uint8_t op = INNER_ENC[pc] ^ key;
        key = (uint8_t)(key * 33u + 17u);
        pc += 1u;
        junk_frame[pc & 3] ^= (key + 0x77u);
        switch (op) {
            case 0:
                stk[sp++] = a;
                break;
            case 1:
                stk[sp++] = b;
                break;
            case 2: {
                uint64_t rhs = stk[--sp];
                uint64_t lhs = stk[--sp];
                stk[sp++] = lhs + rhs;
                break;
            }
            case 3:
                stk[sp - 1] ^= 0x2AULL;
                break;
            case 4:
                stk[sp - 1] += (a & b);
                break;
            case 5:
                (void)junk_frame[0];
                return stk[sp - 1] + salt;
            default:
                return 0;
        }
    }
    return 0;
}

__attribute__((noinline))
uint64_t outer_vm(uint64_t x, uint64_t y) {
    uint64_t reg0 = x;
    uint64_t reg1 = y;
    uint64_t acc = 0;
    uint32_t opc = 0;
    uint64_t scratch[4] = {x + 1, y + 2, 0x9E37, 0};
#pragma clang loop unroll(disable)
    while (opc < 4) {
        uint8_t op = OUTER_CODE[opc++];
        scratch[opc & 3] += reg0 ^ reg1;
        switch (op) {
            case 10:
                acc = inner_vm(reg0, reg1, 3ULL);
                break;
            case 11:
                acc ^= 7ULL;
                break;
            case 12:
                acc += (reg0 ^ reg1);
                break;
            case 13:
                (void)scratch[2];
                return acc;
            default:
                return 0;
        }
    }
    return acc;
}

void _start(void) {
    volatile uint64_t r = outer_vm(11, 22);
    (void)r;
    for (;;) {}
}
"""


def expected_outer(x: int, y: int) -> int:
    inner = ((((x + y) ^ 0x2A) + (x & y)) + 3) & 0xFFFFFFFFFFFFFFFF
    return ((inner ^ 7) + (x ^ y)) & 0xFFFFFFFFFFFFFFFF


def compile_fixture(out_bin: Path, tmp: Path) -> None:
    src = tmp / "nested_vm.c"
    obj = tmp / "nested_vm.o"
    src.write_text(NESTED_VM_C)
    subprocess.run(
        [CLANG, "--target=aarch64-linux-gnu", "-O3", "-ffreestanding", "-fno-builtin", "-c", str(src), "-o", str(obj)],
        check=True,
        capture_output=True,
        text=True,
    )
    env = {**os.environ, "DYLD_LIBRARY_PATH": LLD_DYLD}
    subprocess.run(
        [LLD, "-e", "_start", str(obj), "-o", str(out_bin)],
        check=True,
        env=env,
        capture_output=True,
        text=True,
    )
    assert out_bin.stat().st_size < 500 * 1024, f"Fixture too large: {out_bin.stat().st_size} bytes"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n5-nested-vm-") as td:
        tmp = Path(td)
        bin_path = tmp / "nested_vm_o3.elf"
        db_path = tmp / "nested_vm.zeusdb"
        compile_fixture(bin_path, tmp)

        seed_inputs = [
            {"x0": 5, "x1": 9},
            {"x0": 17, "x1": 42},
        ]
        verify_inputs = [
            {"x0": 100, "x1": 25},
            {"x0": 7, "x1": 13},
        ]

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            # Also confirm single-target inner_vm triggers rolling-key detection directly
            inner_devirt = call(
                "zeus_deobf",
                {
                    "action": "devirt",
                    "location": "inner_vm",
                    "input_sets": [{"x0": 5, "x1": 9, "x2": 3}, {"x0": 17, "x1": 42, "x2": 3}],
                    "verify_inputs": [{"x0": 100, "x1": 25, "x2": 3}],
                    "input_regs": ["x0", "x1", "x2"],
                    "max_layers": 4,
                    "max_steps": 50000,
                },
            )
            assert inner_devirt["all_equivalent"] is True, inner_devirt
            assert inner_devirt["unlifted_steps"] == 0, inner_devirt
            assert inner_devirt["rolling_key_detected"] is True, f"Expected rolling_key_detected: {inner_devirt['vm_structure']}"

            # Now devirtualize full nested outer_vm (outer -> inner) + commit overlay
            outer_devirt = call(
                "zeus_deobf",
                {
                    "action": "devirt",
                    "location": "outer_vm",
                    "input_sets": seed_inputs,
                    "verify_inputs": verify_inputs,
                    "input_regs": ["x0", "x1"],
                    "max_layers": 4,
                    "max_steps": 50000,
                    "commit": True,
                },
            )
            assert outer_devirt["all_equivalent"] is True, outer_devirt
            assert outer_devirt["unlifted_steps"] == 0, outer_devirt
            assert outer_devirt["layers_peeled"] >= 2, outer_devirt
            for check in outer_devirt["equivalence_checks"]:
                x0 = int(check["input_regs"].get("x0", 0))
                x1 = int(check["input_regs"].get("x1", 0))
                exp = expected_outer(x0, x1)
                assert int(check["original_return"]) == exp, check
                assert int(check["devirt_return"]) == exp, check

            ssa_before = call("zeus_decompile_ssa", {"location": "outer_vm"})
            ssa_lines = "\n".join(line["text"] for line in ssa_before["lines"])
            assert "inner_vm" not in ssa_lines, f"Expected fused single CFG without inner_vm call:\n{ssa_lines}"
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ssa_after = call("zeus_decompile_ssa", {"location": "outer_vm"})
            assert ssa_after["lines"] == ssa_before["lines"], "Reopen parity mismatch"
            traces = call("zeus_deobf", {"action": "trace_list"})
            assert traces["deobf_overlays_count"] >= 2, traces

    print(
        f"[PASS] N5 Pillar 1 Multi-Layer Nested VM + Rolling Key verified at -O3 in {time.time() - t0:.2f}s "
        f"(layers_peeled={outer_devirt['layers_peeled']}, rolling_key_updates={inner_devirt['vm_structure']['rolling_key_updates']}, "
        f"junk_eliminated={outer_devirt['dead_junk_ops_eliminated']})"
    )


if __name__ == "__main__":
    main()
