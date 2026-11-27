"""Verify M14 Pure-Rust MBA Simplifier, Embedded Bitvector SMT Solver, and Live Z3 Adapter:
1. Width-aware (8/16/32/64-bit) linear MBA (SiMBA), polynomial MBA (GAMBA), and affine inversion.
2. Soundness traps: non-uniform masks ((x & 1) + (y & 1)) & non-theorems MUST never falsely prove/simplify.
3. Pure-Rust SMT engines: known_bits_interval, modular_ring (7*y*y - 1 != x*x), bit_blast_cdcl, assumptions.
4. Live external SMT-LIB2 solver adapter tested against /opt/homebrew/bin/z3.
"""

import argparse
from pathlib import Path
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

Z3_BIN = "/opt/homebrew/bin/z3"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    assert Path(Z3_BIN).is_file(), f"Expected host Z3 binary at {Z3_BIN}"
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-m14-mba-") as td:
        tmp = Path(td)
        dummy_bin = tmp / "dummy.bin"
        # Minimal valid AArch64 ret instruction raw image? Better: use builtin sample via no input arg!
        _ = dummy_bin

        with mcp([str(zeus), "--mcp"]) as (call, _):
            # 1. Width-aware MBA simplification across 8/16/32/64-bit
            mba_cases = [
                ("(x ^ y) + 2 * (x & y)", 8, "x + y"),
                ("(x ^ y) + 2 * (x & y)", 16, "x + y"),
                ("(x | y) + (x & y)", 32, "x + y"),
                ("2 * (x | y) - (x ^ y)", 64, "x + y"),
                ("(x & ~y) + (~x & y)", 32, "x ^ y"),
                ("((x ^ y) + 2 * (x & y)) + z", 32, None),
                ("(x + y) * (x + y) - x * x - y * y - 2 * x * y", 32, "0"),
                ("3 * x + 5", 32, None),
                ("(((3 * x + 5) * 2863311531) - 1431655767)", 32, "x"),
            ]
            for expr, width, expected in mba_cases:
                res = call(
                    "zeus_deobf",
                    {"action": "mba_simplify", "expr": expr, "width_bits": width},
                )
                assert res["width_bits"] == width, res
                if expected is not None:
                    assert res["changed"] is True, res
                    assert res["cost_after"] <= res["cost_before"], res
                    # Verify equivalence via SMT at narrow width or Z3 at wide width
                    eq_pred = f"({expr}) == ({res['simplified']})"
                    prove_args = {"action": "prove", "expr": eq_pred, "width_bits": width}
                    if width > 16:
                        prove_args["smt_solver"] = Z3_BIN
                    pr = call("zeus_deobf", prove_args)
                    assert pr["result"] == "ProvenTrue", (expr, res, pr)

            # Specifically verify quadratic cancellation -> "0"
            poly = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "expr": "(x + y) * (x + y) - x * x - y * y - 2 * x * y",
                    "width_bits": 64,
                },
            )
            assert poly["simplified"] in ("0", "0x0"), poly

            # Verify affine bijection inverse composition collapses cleanly or proves == x
            aff = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "expr": "((3 * x + 5) * 2863311531) - 1431655767",
                    "width_bits": 32,
                },
            )
            assert aff["simplified"] == "x", aff
            pr_aff = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": f"({aff['simplified']}) == x",
                    "width_bits": 32,
                    "smt_solver": Z3_BIN,
                },
            )
            assert pr_aff["result"] == "ProvenTrue", (aff, pr_aff)

            # 2. Soundness trap: non-uniform bitmask MUST NEVER unsafely become x + y
            trap = call(
                "zeus_deobf",
                {"action": "mba_simplify", "expr": "(x & 1) + (y & 1)", "width_bits": 32},
            )
            trap_eq = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": f"({trap['simplified']}) == ((x & 1) + (y & 1))",
                    "width_bits": 32,
                    "smt_solver": Z3_BIN,
                },
            )
            assert trap_eq["result"] == "ProvenTrue", (trap, trap_eq)
            trap_not_x_plus_y = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": f"({trap['simplified']}) == (x + y)",
                    "width_bits": 32,
                },
            )
            assert trap_not_x_plus_y["result"] != "ProvenTrue", (trap, trap_not_x_plus_y)

            # 3. Pure-Rust SMT theorem prover engines
            p_mod32 = call("zeus_deobf", {"action": "prove", "expr": "7 * y * y - 1 != x * x", "width_bits": 32})
            assert p_mod32["result"] == "ProvenTrue" and p_mod32["engine"] == "modular_ring", p_mod32

            p_mod64 = call("zeus_deobf", {"action": "prove", "expr": "7 * y * y - 1 != x * x", "width_bits": 64})
            assert p_mod64["result"] == "ProvenTrue" and p_mod64["engine"] == "modular_ring", p_mod64

            p_mod_false = call("zeus_deobf", {"action": "prove", "expr": "7 * y * y - 1 == x * x", "width_bits": 64})
            assert p_mod_false["result"] == "ProvenFalse", p_mod_false

            p_even = call("zeus_deobf", {"action": "prove", "expr": "(x * (x - 1)) % 2 == 0", "width_bits": 64})
            assert p_even["result"] == "ProvenTrue", p_even

            p_bw = call("zeus_deobf", {"action": "prove", "expr": "((x & y) | (x ^ y)) == (x | y)", "width_bits": 64})
            assert p_bw["result"] == "ProvenTrue" and p_bw["engine"] == "bit_blast_cdcl", p_bw

            p_cdcl8 = call("zeus_deobf", {"action": "prove", "expr": "((x ^ y) + 2 * (x & y)) == (x + y)", "width_bits": 8})
            assert p_cdcl8["result"] == "ProvenTrue" and p_cdcl8["engine"] == "bit_blast_cdcl", p_cdcl8

            p_cdcl16 = call("zeus_deobf", {"action": "prove", "expr": "((x ^ y) + 2 * (x & y)) == (x + y)", "width_bits": 16})
            assert p_cdcl16["result"] == "ProvenTrue" and p_cdcl16["engine"] == "bit_blast_cdcl", p_cdcl16

            # Assumptions handling (shared variable table)
            p_assump = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": "x + y == 10",
                    "assumptions": ["x == 3", "y == 7"],
                    "width_bits": 64,
                },
            )
            assert p_assump["result"] == "ProvenTrue", p_assump

            # Non-theorems MUST return Unknown / ProvenFalse, never ProvenTrue
            for bad in ["x * x == 4", "x + y == 10", "(x & 1) == 0", "(x & 0xff) == x"]:
                pr = call("zeus_deobf", {"action": "prove", "expr": bad, "width_bits": 32})
                assert pr["result"] == "Unknown", (bad, pr)

            # 4. External Z3 SMT-LIB2 adapter for 64-bit / 32-bit BV proofs beyond bitblast width bound
            p_z3 = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": "((x ^ y) + 2 * (x & y)) == (x + y)",
                    "width_bits": 64,
                    "smt_solver": Z3_BIN,
                },
            )
            assert p_z3["result"] == "ProvenTrue" and p_z3["engine"] == "smt_lib2_external", p_z3

            p_z3_affine = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": "(((3 * x + 5) * 2863311531) - 1431655767) == x",
                    "width_bits": 32,
                    "smt_solver": Z3_BIN,
                },
            )
            assert p_z3_affine["result"] == "ProvenTrue" and p_z3_affine["engine"] == "smt_lib2_external", p_z3_affine

            p_z3_non = call(
                "zeus_deobf",
                {
                    "action": "prove",
                    "expr": "(x * y) == (x + y)",
                    "width_bits": 64,
                    "smt_solver": Z3_BIN,
                },
            )
            assert p_z3_non["result"] == "Unknown", p_z3_non

    print(f"[PASS] M14 Pure-Rust MBA Simplifier + BV SMT Solver + Z3 Adapter verified in {time.time() - t0:.2f}s")


if __name__ == "__main__":
    main()
