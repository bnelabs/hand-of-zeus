"""Verify Phase N5.5 Upgrade 1: Threaded-Handler (Computed-Goto) Symbolic VM Lifter.

Compiles a real Clang 23 `-O3` (`aarch64-linux-gnu`, `< 500 KB`) binary implementing:
- A computed-goto (`goto *jtab[op]`) threaded-dispatch VM with no switch jump table
- Rolling bytecode key decryption (`key = (key * 33 + 17) & 0xFF`)
- Virtual stack (`vsp`) and scratch VTIL-style VM context mutations
- A data-dependent conditional virtual branch (`if (acc & 1)`) producing >= 2 virtual CFG blocks

Verifies end-to-end through `zeus-headless --mcp`:
1. `zeus_deobf` (`action="devirt"`, `commit=True`) detects threaded dispatch (`threaded_dispatch_detected == True`,
   `len(threaded_handler_sites) >= 3`), detects rolling keys (`rolling_key_detected == True`),
   reconstructs `virtual_cfg_blocks >= 2`, passes equivalence checks on seed + unseen `verify_inputs`
   with `unlifted_steps == 0`.
2. Committed overlay yields clean `zeus_decompile_ssa` output and `.zeusdb` reopen parity.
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

THREADED_VM_TEMPLATE = r"""
#include <stdint.h>

static volatile uint8_t THREADED_ENC[6] = {__ENC_BYTES__};

__attribute__((noinline))
uint64_t threaded_vm(uint64_t x, uint64_t y) {
    static const void * const jtab[6] = {
        &&op_init,
        &&op_mix,
        &&op_br,
        &&op_odd,
        &&op_even,
        &&op_halt,
    };
    uint64_t vctx[4] = {x ^ 0x1111ULL, y ^ 0x2222ULL, 0, 0};
    uint64_t vstk[4] = {0};
    uint32_t vsp = 0;
    uint32_t vpc = 0;
    uint8_t key = 0x5Au;
    uint64_t acc = 0;
    uint8_t op;

#define DISPATCH_NEXT()                                        \
    do {                                                       \
        if (vpc >= 6u) goto op_halt;                           \
        op = (uint8_t)(THREADED_ENC[vpc] ^ key);               \
        key = (uint8_t)(key * 33u + 17u);                      \
        vpc += 1u;                                             \
        if (op >= 6u) goto op_halt;                            \
        goto *jtab[op];                                        \
    } while (0)

    DISPATCH_NEXT();

op_init:
    vstk[vsp++ & 3u] = x + y;
    vctx[0] = vstk[0] ^ 0x77ULL;
    acc = x + y;
    DISPATCH_NEXT();

op_mix:
    acc ^= (x & y);
    vstk[vsp++ & 3u] = acc;
    vctx[1] = acc + 0x13ULL;
    DISPATCH_NEXT();

op_br:
    vctx[2] = acc ^ 0x55AAULL;
    if ((acc & 1ULL) == 0ULL) {
        /* Skip pc=3 (odd) and synchronize rolling key to pc=4 */
        key = (uint8_t)(key * 33u + 17u);
        vpc = 4u;
    }
    DISPATCH_NEXT();

op_odd:
    acc += 0x19ULL;
    vctx[3] = acc + 1ULL;
    /* Skip pc=4 (even) and synchronize rolling key to pc=5 */
    key = (uint8_t)(key * 33u + 17u);
    vpc = 5u;
    DISPATCH_NEXT();

op_even:
    acc ^= 0x27ULL;
    vctx[0] ^= acc;
    DISPATCH_NEXT();

op_halt:
    (void)vctx[0];
    return acc;
}

void _start(void) {
    volatile uint64_t r = threaded_vm(5, 9);
    (void)r;
    for (;;) {}
}
"""


def build_threaded_vm_c() -> str:
    k = 0x5A
    enc = []
    for op in range(6):
        enc.append(f"0x{(op ^ k):02X}")
        k = (k * 33 + 17) & 0xFF
    return THREADED_VM_TEMPLATE.replace("__ENC_BYTES__", ", ".join(enc))


def expected_threaded(x: int, y: int) -> int:
    acc = ((x + y) ^ (x & y)) & 0xFFFFFFFFFFFFFFFF
    if acc & 1:
        acc = (acc + 0x19) & 0xFFFFFFFFFFFFFFFF
    else:
        acc = (acc ^ 0x27) & 0xFFFFFFFFFFFFFFFF
    return acc


def compile_fixture(out_bin: Path, tmp: Path) -> None:
    src = tmp / "threaded_vm.c"
    obj = tmp / "threaded_vm.o"
    src.write_text(build_threaded_vm_c())
    subprocess.run(
        [
            CLANG,
            "--target=aarch64-linux-gnu",
            "-O3",
            "-ffreestanding",
            "-fno-builtin",
            "-c",
            str(src),
            "-o",
            str(obj),
        ],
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

    with tempfile.TemporaryDirectory(prefix="zeus-n55-threaded-vm-") as td:
        tmp = Path(td)
        bin_path = tmp / "threaded_vm_o3.elf"
        db_path = tmp / "threaded_vm.zeusdb"
        compile_fixture(bin_path, tmp)

        # Include both odd and even acc paths in seed/verify inputs
        seed_inputs = [
            {"x0": 4, "x1": 9},   # 4+9=13 (1101b), 4&9=0 -> 13 (odd)
            {"x0": 6, "x1": 10},  # 6+10=16, 6&10=2 -> 18 (even)
        ]
        verify_inputs = [
            {"x0": 15, "x1": 22},  # odd path
            {"x0": 12, "x1": 20},  # even path
        ]

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            dev = call(
                "zeus_deobf",
                {
                    "action": "devirt",
                    "location": "threaded_vm",
                    "input_sets": seed_inputs,
                    "verify_inputs": verify_inputs,
                    "input_regs": ["x0", "x1"],
                    "max_layers": 4,
                    "max_steps": 50000,
                    "commit": True,
                },
            )
            assert dev["all_equivalent"] is True, dev
            assert dev["unlifted_steps"] == 0, dev
            assert dev["threaded_dispatch_detected"] is True, dev
            assert len(dev["threaded_handler_sites"]) >= 3, dev
            assert dev["rolling_key_detected"] is True, dev
            assert dev["virtual_cfg_blocks"] >= 2, dev

            for chk in dev["equivalence_checks"]:
                x = int(chk["input_regs"].get("x0", 0))
                y = int(chk["input_regs"].get("x1", 0))
                exp = expected_threaded(x, y)
                assert int(chk["original_return"]) == exp, (chk, exp)
                assert int(chk["devirt_return"]) == exp, (chk, exp)

            ssa1 = call("zeus_decompile_ssa", {"location": "threaded_vm"})
            assert len(ssa1["lines"]) >= 1, ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ssa2 = call("zeus_decompile_ssa", {"location": "threaded_vm"})
            assert ssa2["lines"] == ssa1["lines"], "Reopen parity mismatch"
            traces = call("zeus_deobf", {"action": "trace_list"})
            assert traces["deobf_overlays_count"] >= 1, traces

    elapsed = time.time() - t0
    print(
        f"[PASS] N5.5 Upgrade 1 Threaded-Handler Symbolic VM verified at -O3 in {elapsed:.2f}s "
        f"(sites={len(dev['threaded_handler_sites'])}, vcfg_blocks={dev['virtual_cfg_blocks']}, "
        f"vtil_pruned={dev['vtil_context_stores_pruned']}, unlifted=0)"
    )


if __name__ == "__main__":
    main()
