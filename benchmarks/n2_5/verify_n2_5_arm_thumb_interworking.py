"""Verify Phase N2.5 Pillar 2a: Real Clang -O2 mixed ARM+Thumb interworking ELF ($a/$t/$d mapping symbols, blx, IT block, umull, clz, rbit, rev, bxeq lr)."""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_CLANG = Path("/opt/homebrew/opt/llvm/bin/clang")

MIXED_C = r"""
#include <stdint.h>

__attribute__((target("thumb"), noinline))
uint32_t thumb_mix(uint32_t a, uint32_t b) {
    uint32_t z = __builtin_ctz(a | 1u);
    uint32_t l = __builtin_clz(b | 1u);
    return (a > b) ? (a * b + z) : (a + b + l);
}

__attribute__((target("arm"), noinline))
uint32_t arm_caller(uint32_t a, uint32_t b) {
    uint32_t h = thumb_mix(a, b);
    uint64_t p = (uint64_t)h * (uint64_t)(b | 1u);
    uint32_t hi = (uint32_t)(p >> 32);
    uint32_t lo = (uint32_t)p;
    return __builtin_bswap32(lo) ^ hi;
}
"""


def oracle_thumb_mix(a: int, b: int) -> int:
    a &= 0xFFFF_FFFF
    b &= 0xFFFF_FFFF
    v = a | 1
    z = (v & -v).bit_length() - 1
    w = b | 1
    l = 32 - w.bit_length()
    if a > b:
        return (a * b + z) & 0xFFFF_FFFF
    return (a + b + l) & 0xFFFF_FFFF


def oracle_arm_caller(a: int, b: int) -> int:
    h = oracle_thumb_mix(a, b)
    p = (h * ((b | 1) & 0xFFFF_FFFF)) & 0xFFFF_FFFF_FFFF_FFFF
    hi = (p >> 32) & 0xFFFF_FFFF
    lo = p & 0xFFFF_FFFF
    bswap_lo = int.from_bytes(lo.to_bytes(4, "little"), "big")
    return (bswap_lo ^ hi) & 0xFFFF_FFFF


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    assert LLVM_CLANG.exists(), f"Missing {LLVM_CLANG}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_5_arm_") as tmp:
        tmp_dir = Path(tmp)
        c_path = tmp_dir / "mixed.c"
        obj_path = tmp_dir / "mixed.o"
        c_path.write_text(MIXED_C)
        subprocess.run(
            [
                str(LLVM_CLANG),
                "--target=armv7-none-eabi",
                "-mcpu=cortex-a15",
                "-O2",
                "-c",
                str(c_path),
                "-o",
                str(obj_path),
            ],
            check=True,
        )

        with mcp([str(zeus), "--mcp", str(obj_path)]) as (call, _):
            ov = call("zeus_overview", {})
            assert ov["coverage"]["functions"] >= 2, ov

            for fn in ("thumb_mix", "arm_caller"):
                dis = call("zeus_function", {"location": fn, "view": "assembly", "page": {"offset": 0, "limit": 64}})
                items = dis.get("items") or dis.get("rows") or dis.get("lines") or []
                assert len(items) > 0, f"{fn}: empty disassembly"
                for row in items:
                    mnem = (row.get("mnemonic", "") if isinstance(row, dict) else "").lower()
                    assert mnem not in (".byte", "invalid", "undefined"), f"{fn}: bad insn {row}"

                dec = call("zeus_decompile_ssa", {"location": fn})
                txt = "\n".join(line.get("text", "") for line in dec.get("lines", []))
                assert txt and "unlifted(" not in txt, f"{fn}: decompile issue: {txt}"

            cases = [
                (0x1234_5678, 0x0001_0003),
                (5, 0x8000_0010),
                (17, 17),
                (0xFFFF_0000, 0x0000_7FFF),
            ]
            for a, b in cases:
                r_thumb = call("zeus_emulate", {"location": "thumb_mix", "registers": {"r0": a, "r1": b}})
                assert r_thumb["unlifted_steps"] == 0, r_thumb
                assert r_thumb["return_value_dec"] == oracle_thumb_mix(a, b), (a, b, r_thumb)

                r_arm = call("zeus_emulate", {"location": "arm_caller", "registers": {"r0": a, "r1": b}})
                assert r_arm["unlifted_steps"] == 0, r_arm
                assert r_arm["return_value_dec"] == oracle_arm_caller(a, b), (a, b, r_arm)

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n2_5_arm_thumb_interworking: cases={len(cases)*2} unlifted=0 elapsed={elapsed:.2f}s")


if __name__ == "__main__":
    main()
