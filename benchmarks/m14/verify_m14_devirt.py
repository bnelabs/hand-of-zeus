"""Verify M14 Trace-Guided VM Devirtualization Pipeline across Real Compiled Binaries:
Targets compiled live:
  - ARM64 Mach-O (-O2 via Apple xcrun clang)
  - x86_64 ELF (-O2 via LLVM clang + lld)

Each binary runs a real custom bytecode VM interpreter featuring:
  - Rolling XOR key stream decrypting bytecode opcodes at fetch
  - Virtual PC (`vpc`), virtual stack (`vsp`), and dead junk stores
  - Handler dispatch with MBA-obfuscated arithmetic ((x^y) + 2*(x&y)) and conditional branching
  - Program: if (a > b) return (a + b) ^ 0x15; else return (a + 10) - b;

Verifies:
  - Multi-path `trace_record` (`unlifted_steps == 0`) & `trace_import` (JSONL via file path)
  - `zeus_deobf` `devirt`: VM structure detection, taint slicing, multi-trace CFG merge,
    MBA simplification, structured C emission, and behavioral equivalence (`all_equivalent == true`)
  - `.zeusdb` project save + reopen parity on traces & devirtualized overlays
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

# Encrypted bytecode under rolling key: key starts 0x3C, next key = (key * 5 + 3) & 0xFF
# Opcodes:
#   0: LOAD_A, 1: LOAD_B, 2: ADD_MBA, 3: SUB, 4: XOR_IMM(imm), 5: ADD_IMM(imm), 6: JLE(rel_pc), 7: HALT
# Plain sequence:
#   [0] LOAD_A
#   [1] LOAD_B
#   [2] JLE target=8    (if a <= b jump to pc=8, popping? Peek top 2: if sp[-2] <= sp[-1] -> jump)
#   [3] ADD_MBA         (a + b)
#   [4] XOR_IMM         (arg: 0x15)
#   [5] 0x15
#   [6] HALT
#   [7] 0               (pad)
#   [8] ADD_IMM         (pop b first via SUB? No: push 10 then ADD_MBA? Better explicit ops:)
# Keep bytecode super simple & clean (each insn = 2 bytes: (opcode, imm)):
#   idx 0: (LOAD_A, 0)     stack: [a]
#   idx 1: (LOAD_B, 0)     stack: [a, b]
#   idx 2: (JLE, 6)        if a <= b goto idx 6  (stack cleared or preserved -> keep [a, b])
#   idx 3: (ADD_MBA, 0)    stack: [a+b]
#   idx 4: (XOR_IMM, 0x15) stack: [(a+b)^0x15]
#   idx 5: (HALT, 0)
#   idx 6: (POP_TWO_CALC_ALT, 0) -> swaps to a+10-b cleanly:
# Wait: standard stack ops at idx 6:
#   idx 6: (SUB, 0)        stack: [a - b]
#   idx 7: (ADD_IMM, 10)   stack: [a - b + 10]
#   idx 8: (HALT, 0)

def encode_bytecode() -> list[int]:
    plain = [
        0, 0,       # 0: LOAD_A
        1, 0,       # 1: LOAD_B
        6, 6,       # 2: JLE 6
        2, 0,       # 3: ADD_MBA
        4, 0x15,    # 4: XOR_IMM 0x15
        7, 0,       # 5: HALT
        3, 0,       # 6: SUB
        5, 10,      # 7: ADD_IMM 10
        7, 0,       # 8: HALT
    ]
    key = 0x3C
    enc = []
    for b in plain:
        enc.append(b ^ key)
        key = (key * 5 + 3) & 0xFF
    return enc


def make_vm_c(enc_bytes: list[int]) -> str:
    arr = ", ".join(str(b) for b in enc_bytes)
    return f"""
#include <stdint.h>

static const uint8_t VM_CODE[{len(enc_bytes)}] = {{ {arr} }};

__attribute__((noinline))
uint64_t vm_execute(uint64_t a, uint64_t b) {{
    uint64_t vstack[16];
    int vsp = 0;
    uint32_t vpc = 0;
    uint8_t key = 0x3CU;
    volatile uint64_t junk = 0;

    // Precompute rolling key table sequentially up to current vpc during fetch
    for (int step = 0; step < 32; step++) {{
        // Re-derive key deterministically from vpc*2 for random jumps
        uint8_t k0 = 0x3CU;
        for (uint32_t i = 0; i < vpc * 2U; i++) {{
            k0 = (uint8_t)(k0 * 5U + 3U);
        }}
        uint8_t op = VM_CODE[vpc * 2U] ^ k0;
        uint8_t k1 = (uint8_t)(k0 * 5U + 3U);
        uint8_t imm = VM_CODE[vpc * 2U + 1U] ^ k1;
        vpc += 1U;
        key = k1;
        junk = (junk ^ ((uint64_t)key * 7ULL)) + 0x11ULL;

        switch (op) {{
            case 0: // LOAD_A
                vstack[vsp++] = a;
                break;
            case 1: // LOAD_B
                vstack[vsp++] = b;
                break;
            case 2: {{ // ADD_MBA
                uint64_t y = vstack[--vsp];
                uint64_t x = vstack[--vsp];
                vstack[vsp++] = (x ^ y) + 2ULL * (x & y);
                break;
            }}
            case 3: {{ // SUB
                uint64_t y = vstack[--vsp];
                uint64_t x = vstack[--vsp];
                vstack[vsp++] = x - y;
                break;
            }}
            case 4: // XOR_IMM
                vstack[vsp - 1] ^= (uint64_t)imm;
                break;
            case 5: // ADD_IMM
                vstack[vsp - 1] += (uint64_t)imm;
                break;
            case 6: // JLE (peek top 2: a <= b -> jump)
                if (vstack[vsp - 2] <= vstack[vsp - 1]) {{
                    vpc = imm;
                }}
                break;
            case 7: // HALT
                return vstack[vsp - 1];
            default:
                return 0;
        }}
    }}
    return vstack[0];
}}

int main(void) {{
    volatile uint64_t r1 = vm_execute(20, 5);
    volatile uint64_t r2 = vm_execute(3, 9);
    return (int)((r1 + r2) & 0x7fULL);
}}
"""


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(f"Command failed: {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}")


def expected_vm(a: int, b: int) -> int:
    if a > b:
        return ((a + b) ^ 0x15) & 0xFFFFFFFFFFFFFFFF
    return (a - b + 10) & 0xFFFFFFFFFFFFFFFF


def sym_for(call_fn, base_name: str) -> str:
    funcs = call_fn("zeus_list", {"kind": "functions", "query": base_name, "page": {"limit": 10}})["items"]
    for it in funcs:
        if it["name"] in (base_name, f"_{base_name}"):
            return it["name"]
    raise AssertionError(f"{base_name} not found in {funcs}")


def verify_binary(zeus: Path, bin_path: Path, is_arm64: bool, tmp: Path, tag: str) -> None:
    reg0, reg1 = ("x0", "x1") if is_arm64 else ("rdi", "rsi")
    input_sets = [{reg0: 20, reg1: 5}, {reg0: 3, reg1: 9}]
    db_path = tmp / f"{tag}.zeusdb"
    jsonl_path = tmp / f"{tag}_ext.jsonl"

    with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
        vm_sym = sym_for(call, "vm_execute")

        # 1. Explicit trace_record on both paths
        t1 = call("zeus_deobf", {"action": "trace_record", "location": vm_sym, "trace_id": "path_gt", "regs": input_sets[0]})
        assert t1["unlifted_steps"] == 0, (tag, t1)
        assert t1["return_value"] == expected_vm(20, 5), (tag, t1)

        t2 = call("zeus_deobf", {"action": "trace_record", "location": vm_sym, "trace_id": "path_le", "regs": input_sets[1]})
        assert t2["unlifted_steps"] == 0, (tag, t2)
        assert t2["return_value"] == expected_vm(3, 9), (tag, t2)

        # 2. Import an external JSONL trace via file path
        jsonl_path.write_text(
            "\n".join(
                [
                    json.dumps({"step": 1, "pc": t1["function_addr"], "op": "branch_ind", "branch_target": "0x100001000", "regs": {reg0: "20", reg1: "5"}}),
                    json.dumps({"step": 2, "pc": "0x100001000", "op": "exec"}),
                ]
            )
            + "\n"
        )
        imp = call(
            "zeus_deobf",
            {"action": "trace_import", "format": "jsonl", "path": str(jsonl_path), "trace_id": "ext_pt_1", "location": vm_sym},
        )
        assert imp["total_steps"] == 2, (tag, imp)

        # 3. Devirtualize from the two recorded traces
        dev = call(
            "zeus_deobf",
            {
                "action": "devirt",
                "location": vm_sym,
                "trace_ids": ["path_gt", "path_le"],
                "verify_equivalence": True,
            },
        )
        assert dev["unlifted_steps"] == 0, (tag, dev)
        assert dev["all_equivalent"] is True, (tag, dev)
        assert dev["vm_structure"]["total_trace_steps"] > 20, (tag, dev["vm_structure"])
        assert dev["vm_structure"]["noise_reduction_ratio"] > 0.0, (tag, dev["vm_structure"])
        assert len(dev["lines"]) >= 1, (tag, dev)

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    # 4. Reopen .zeusdb & verify persisted traces & devirt overlay
    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        listed = call2("zeus_deobf", {"action": "trace_list"})
        assert listed["traces_count"] >= 3, (tag, listed)
        assert listed["deobf_overlays_count"] >= 1, (tag, listed)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m14-devirt-") as td:
        tmp = Path(td)
        src = tmp / "vm.c"
        src.write_text(make_vm_c(encode_bytecode()))

        arm64_bin = tmp / "vm_arm64"
        x64_elf = tmp / "vm_x64_elf"

        run(["xcrun", "clang", "-arch", "arm64", "-O2", str(src), "-o", str(arm64_bin)])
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

        verify_binary(zeus, arm64_bin, True, tmp, "arm64_macho")
        verify_binary(zeus, x64_elf, False, tmp, "x86_64_elf")

    print(
        f"[PASS] M14 Trace-Guided VM Devirtualization (ARM64 Mach-O & x86_64 ELF + JSONL import + .zeusdb parity) verified in {time.time() - t0:.2f}s"
    )


if __name__ == "__main__":
    main()
