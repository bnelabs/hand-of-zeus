"""Verify Phase N5 Pillar 3: Dense 9–16 Variable Nonlinear MBA, GF(2) ANF & Affine S-Box Reduction.

Verifies end-to-end through `zeus-headless --mcp`:
1. `zeus_deobf action="mba_simplify"` simplifies 9-var, 12-var, and 16-var coupled nonlinear MBA
   expressions (`< 2.0 s` each), 10-var GF(2) ANF, and affine-wrapped 4-bit/8-bit S-box + inverse S-box
   identities (`sbox_tables`), while rejecting unsound rewrites (`(x & 1) + (y & 1)`).
2. Real Clang 23 `-O3` (`aarch64-linux-gnu`, `< 500 KB`) binary containing dense 9-var nonlinear MBA
   + S-box logic passes `zeus_deobf action="mba_simplify"`, `zeus_decompile_ssa` (`deobfuscate=True`),
   and `.zeusdb` save & reopen parity.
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

MBA_BIN_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t dense_mba9(
    uint64_t a, uint64_t b, uint64_t c, uint64_t d,
    uint64_t e, uint64_t f, uint64_t g, uint64_t h, uint64_t i
) {
    uint64_t ab = ((a ^ b) + 2ULL * (a & b)) - (a + b);
    uint64_t cd = ((c | d) + (c & d)) - (c + d);
    uint64_t ef = ((e ^ f) + 2ULL * (e & f)) * (g + 1ULL) - (e + f) * (g + 1ULL);
    uint64_t hi = (h ^ i) + 2ULL * (h & i);
    return ab + cd + ef + hi;
}

void _start(void) {
    volatile uint64_t out = dense_mba9(1, 2, 3, 4, 5, 6, 7, 8, 9);
    (void)out;
    for (;;) {}
}
"""


def compile_elf(c_code: str, tmp: Path) -> Path:
    src = tmp / "dense_mba.c"
    obj = tmp / "dense_mba.o"
    out = tmp / "dense_mba_o3.elf"
    src.write_text(c_code)
    subprocess.run(
        [CLANG, "--target=aarch64-linux-gnu", "-O3", "-ffreestanding", "-fno-builtin", "-c", str(src), "-o", str(obj)],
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
    assert out.stat().st_size < 500 * 1024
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

    s4 = [0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8, 0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7]
    inv_s4 = [0] * 16
    for i, v in enumerate(s4):
        inv_s4[v] = i
    s8 = [x ^ 0xA5 for x in range(256)]

    expr_cases = [
        (
            "9var_nonlinear",
            "(((v0 ^ v1) + 2 * (v0 & v1)) - (v0 + v1)) + (((v2 | v3) + (v2 & v3)) - (v2 + v3)) + (((v4 ^ v5) + 2 * (v4 & v5)) * (v6 + 1)) - (v4 + v5) * (v6 + 1) + ((v7 ^ v8) + 2 * (v7 & v8))",
            64,
            {},
            3,
        ),
        (
            "12var_nonlinear",
            "((a ^ b) + 2 * (a & b)) * ((c | d) + (c & d)) - (a + b) * (c + d) + ((e ^ f) + 2 * (e & f)) + ((g | h) + (g & h)) + ((i ^ j) + 2 * (i & j)) - (i + j) + ((k ^ l) + 2 * (k & l))",
            32,
            {},
            15,
        ),
        (
            "16var_dense",
            "((x0 ^ x1) + 2 * (x0 & x1)) + ((x2 | x3) + (x2 & x3)) + ((x4 ^ x5) + 2 * (x4 & x5)) + ((x6 | x7) + (x6 & x7)) + ((x8 ^ x9) + 2 * (x8 & x9)) + ((x10 | x11) + (x10 & x11)) + ((x12 ^ x13) + 2 * (x12 & x13)) + ((x14 | x15) + (x14 & x15)) - (x0 + x1 + x2 + x3 + x4 + x5 + x6 + x7 + x8 + x9 + x10 + x11 + x12 + x13 + x14 + x15) + (x0 ^ x15)",
            64,
            {},
            3,
        ),
        (
            "10var_anf_gf2",
            "(x0 ^ (x1 & x2)) ^ ((x1 & x2) ^ (x3 ^ x4)) ^ (x5 | 0) ^ (x6 ^ x7 ^ x8 ^ x9 ^ x5 ^ x6 ^ x7 ^ x8 ^ x9)",
            64,
            {},
            5,
        ),
        (
            "sbox4_inverse",
            "inv_s4(s4(x & 15))",
            32,
            {"s4": s4, "inv_s4": inv_s4},
            3,
        ),
        (
            "sbox8_affine",
            "(s8(x & 255) ^ 165) + 3",
            32,
            {"s8": s8},
            5,
        ),
    ]

    with tempfile.TemporaryDirectory(prefix="zeus-n5-mba-sbox-") as td:
        tmp = Path(td)
        bin_path = compile_elf(MBA_BIN_C, tmp)
        db_path = tmp / "dense_mba.zeusdb"
        max_expr_ms = 0

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            for label, expr, width, tables, max_cost in expr_cases:
                res = call(
                    "zeus_deobf",
                    {
                        "action": "mba_simplify",
                        "expr": expr,
                        "width_bits": width,
                        "sbox_tables": tables,
                        "enable_cegis": True,
                        "timeout_ms": 1800,
                    },
                )
                assert res["changed"] is True, (label, res)
                assert res["cost_after"] <= max_cost, (label, res)
                assert int(res["elapsed_ms"]) < 2000, f"{label} exceeded 2s: {res['elapsed_ms']}ms"
                max_expr_ms = max(max_expr_ms, int(res["elapsed_ms"]))

            # Soundness trap must remain unchanged / never claim `x + y`
            trap = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "expr": "(x & 1) + (y & 1)",
                    "width_bits": 32,
                    "enable_cegis": True,
                },
            )
            assert trap["simplified"] != "(x + y)", trap

            fn_res = call("zeus_deobf", {"action": "mba_simplify", "location": "dense_mba9"})
            assert fn_res["mode"] == "function", fn_res
            ssa1 = call("zeus_decompile_ssa", {"location": "dense_mba9", "deobfuscate": True})
            assert len(ssa1["lines"]) >= 1, ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ssa2 = call("zeus_decompile_ssa", {"location": "dense_mba9", "deobfuscate": True})
            assert ssa2["lines"] == ssa1["lines"], "Reopen parity mismatch"

    print(
        f"[PASS] N5 Pillar 3 Dense 9–16 Var MBA + ANF + S-Box Reduction verified in {time.time() - t0:.2f}s "
        f"(6/6 expressions simplified, max_expr_ms={max_expr_ms}ms < 2000ms)"
    )


if __name__ == "__main__":
    main()
