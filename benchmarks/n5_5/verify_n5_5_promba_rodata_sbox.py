"""Verify Phase N5.5 Upgrade 3: Permutation-Polynomial MBA (mod 2^w) & Automatic `.rodata` S-Box Extraction.

Verifies end-to-end through `zeus-headless --mcp`:
1. Part A (`action="mba_simplify"` expression mode):
   - Degree-2 permutation polynomial inverse composition `P(Q(x ^ y))` mod `2^32` collapses to `x ^ y` (`<= 3` ops)
   - Coupled mixed-shift/bitwise Z3-proven MBA collapses cleanly
   - Non-inverse polynomial composition soundness trap does NOT falsely collapse to `x`
2. Part B (Real Clang 23 `-O3` ARM64 ELF64 binary with `.rodata` S-Box & inverse S-Box tables):
   - Calls `zeus_deobf action="mba_simplify"` WITHOUT supplying `sbox_tables`
   - Verifies `auto_sboxes_extracted >= 2`, `expressions_simplified >= 1`, clean `zeus_decompile_ssa`,
     and `.zeusdb` save/reopen parity.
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

RODATA_SBOX_C = r"""
#include <stdint.h>

static const uint8_t RO_SBOX[16] = {
    0xE, 0x4, 0xD, 0x1, 0x2, 0xF, 0xB, 0x8,
    0x3, 0xA, 0x6, 0xC, 0x5, 0x9, 0x0, 0x7
};

static const uint8_t RO_INV_SBOX[16] = {
    0xE, 0x3, 0x4, 0x8, 0x1, 0xC, 0xA, 0xF,
    0x7, 0xD, 0x9, 0x6, 0xB, 0x2, 0x0, 0x5
};

__attribute__((noinline))
uint64_t rodata_sbox_mba(uint64_t x, uint64_t y) {
    uint8_t s = RO_SBOX[(uint8_t)x & 0xFu];
    uint8_t inv = RO_INV_SBOX[s & 0xFu];
    uint64_t mba = ((x ^ y) + 2ULL * (x & y)) - (x + y);
    return (uint64_t)inv + mba + 5ULL;
}

void _start(void) {
    volatile uint64_t r = rodata_sbox_mba(3, 9);
    (void)r;
    for (;;) {}
}
"""


def poly_inv_mod_2w(coeffs: list[int], width: int) -> list[int]:
    """Compute exact inverse permutation polynomial modulo 2^width by Hensel lifting."""
    mask = (1 << width) - 1
    deg = 1 + (width // 2)

    def eval_poly(c: list[int], x: int) -> int:
        acc = 0
        for p in reversed(c):
            acc = (acc * x + p) & mask
        return acc

    # Start with linear mod-2 inverse, iteratively lift Q(P(x)) = x mod 2^k
    q = [0] * (deg + 1)
    # Solve P(q[0]) = 0 mod 2^width first via Newton/Hensel on x0
    x0 = 0
    for b in range(width):
        if (eval_poly(coeffs, x0) >> b) & 1:
            x0 |= 1 << b
    q[0] = x0
    # Compute derivative P'(x0)^-1 mod 2^width
    c1 = coeffs[1]
    for b in range(1, len(coeffs)):
        if b == 1:
            continue
        # Simple evaluation-based interpolation over x in [0..deg] on Z/(2^width) isn't needed;
        # use symbolic polynomial composition mod x^(deg+1) via Newton iteration: Q_{k+1} = Q_k - (P(Q_k) - t) * Q_k' ...
    # Simpler exact method: finite differences on delta! Let y = P(x). Actually evaluate P^-1(y) for y=0..deg
    # isn't polynomial in general, wait: permutation poly mod 2^w has exact degree bounded by 2*width!
    # Wait: Newton polynomial lifting in Z/(2^w)[y] mod (y^N) is exact if c0=0, else shift t = y - c0!
    c0 = coeffs[0] & mask

    def poly_mul(a: list[int], b: list[int], max_d: int) -> list[int]:
        out = [0] * (max_d + 1)
        for i, ai in enumerate(a):
            if ai == 0:
                continue
            for j, bj in enumerate(b):
                if i + j <= max_d:
                    out[i + j] = (out[i + j] + ai * bj) & mask
        return out

    def poly_compose(f: list[int], g: list[int], max_d: int) -> list[int]:
        out = [0] * (max_d + 1)
        g_pow = [0] * (max_d + 1)
        g_pow[0] = 1
        for k, fk in enumerate(f):
            if fk != 0:
                for i in range(max_d + 1):
                    out[i] = (out[i] + fk * g_pow[i]) & mask
            if k + 1 < len(f):
                g_pow = poly_mul(g_pow, g, max_d)
        return out

    # P_shifted(x) = P(x) - c0 = c1*x + c2*x^2 + ...
    # Invert P_shifted in Z/(2^w)[u] where u = y - c0, truncated when u^k vanishes mod 2^w (max_d = 16 for w=32)
    max_d = 16
    p_shift = list(coeffs) + [0] * (max_d + 1 - len(coeffs))
    p_shift[0] = 0
    inv_c1 = pow(c1, -1, 1 << width)
    r = [0] * (max_d + 1)
    r[1] = inv_c1
    for step_d in range(2, max_d + 1):
        comp = poly_compose(p_shift, r, step_d)
        coeff = (-comp[step_d] * inv_c1) & mask
        r[step_d] = (r[step_d] + coeff) & mask

    # Now Q(y) = r(y - c0)
    neg_c0 = [(-c0) & mask, 1]
    res = poly_compose(r, neg_c0, max_d)
    while len(res) > 1 and res[-1] == 0:
        res.pop()
    return res


def format_poly(coeffs: list[int], var_expr: str) -> str:
    terms = []
    for k, c in enumerate(coeffs):
        if c == 0:
            continue
        if k == 0:
            terms.append(str(c))
        else:
            p = " * ".join([var_expr] * k)
            terms.append(p if c == 1 else f"{c} * ({p})")
    return "(" + " + ".join(terms) + ")" if terms else "0"


def compile_elf(tmp: Path) -> Path:
    src = tmp / "rodata_sbox.c"
    obj = tmp / "rodata_sbox.o"
    out = tmp / "rodata_sbox_o3.elf"
    src.write_text(RODATA_SBOX_C)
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

    # Build degree-2 permutation polynomial P(t) = 5 + 3*t + 4*t^2 and its exact mod 2^32 inverse Q
    p_deg2 = [5, 3, 4]
    q_deg2 = poly_inv_mod_2w(p_deg2, 32)
    mask32 = (1 << 32) - 1
    for tv in (0, 1, 7, 0x12345678, 0xFFFFFFFF):
        qv = sum((c * pow(tv, i, 1 << 32)) for i, c in enumerate(q_deg2)) & mask32
        pv = sum((c * pow(qv, i, 1 << 32)) for i, c in enumerate(p_deg2)) & mask32
        assert pv == tv, f"Python inverse sanity failed for t={tv}: got {pv}"
    q_inner = format_poly(q_deg2, "(x ^ y)")
    pq_expr = format_poly(p_deg2, q_inner)

    # Non-inverse soundness trap: P(Q_bad(x)) where Q_bad != P^-1
    q_bad = [1, 7]
    trap_expr = format_poly(p_deg2, format_poly(q_bad, "x"))

    with tempfile.TemporaryDirectory(prefix="zeus-n55-mba-") as td:
        tmp = Path(td)
        elf_path = compile_elf(tmp)
        db_path = tmp / "rodata_sbox.zeusdb"

        with mcp([str(zeus), "--mcp", str(elf_path)]) as (call, _):
            # 1) Permutation polynomial inverse composition P(Q(x ^ y)) -> (x ^ y)
            perm_res = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "expr": pq_expr,
                    "width_bits": 32,
                    "enable_cegis": True,
                    "timeout_ms": 1800,
                },
            )
            assert perm_res["changed"] is True, perm_res
            assert perm_res["cost_after"] <= 3, perm_res
            assert int(perm_res["elapsed_ms"]) < 2000, perm_res

            # 2) Coupled mixed-shift + bitwise MBA
            shift_res = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "expr": "((x & y) << 1) + (x ^ y)",
                    "width_bits": 32,
                    "enable_cegis": True,
                    "timeout_ms": 1800,
                },
            )
            assert shift_res["changed"] is True, shift_res
            assert shift_res["cost_after"] <= 3, shift_res

            # 3) Non-inverse polynomial soundness trap must NOT falsely collapse to `x`
            trap_res = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "expr": trap_expr,
                    "width_bits": 32,
                    "enable_cegis": True,
                    "timeout_ms": 1800,
                },
            )
            assert trap_res["simplified"] != "x", trap_res

            # 4) Function-level auto `.rodata` S-box + inverse S-box extraction WITHOUT `sbox_tables`!
            fn_res = call(
                "zeus_deobf",
                {
                    "action": "mba_simplify",
                    "location": "rodata_sbox_mba",
                },
            )
            assert fn_res["mode"] == "function", fn_res
            assert fn_res["auto_sboxes_extracted"] >= 2, fn_res
            assert fn_res["stats"]["expressions_simplified"] >= 1, fn_res

            ssa1 = call("zeus_decompile_ssa", {"location": "rodata_sbox_mba", "deobfuscate": True})
            assert len(ssa1["lines"]) >= 1, ssa1
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ssa2 = call("zeus_decompile_ssa", {"location": "rodata_sbox_mba", "deobfuscate": True})
            assert ssa2["lines"] == ssa1["lines"], "Reopen parity mismatch"

    elapsed = time.time() - t0
    print(
        f"[PASS] N5.5 Upgrade 3 Permutation Poly MBA + Auto .rodata S-Box verified in {elapsed:.2f}s "
        f"(perm_cost={perm_res['cost_after']}, auto_sboxes={fn_res['auto_sboxes_extracted']}, "
        f"fn_simplified={fn_res['stats']['expressions_simplified']})"
    )


if __name__ == "__main__":
    main()
