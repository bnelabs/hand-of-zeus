"""Verify Phase N2.5 Pillar 3: Real Clang -O2 Wasm SIMD128 + LLVM linking section C symbol recovery + tail calls + multi-memory."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_CLANG = Path("/opt/homebrew/opt/llvm/bin/clang")

WASM_SIMD_C = r"""
#include <wasm_simd128.h>
#include <stdint.h>

int32_t simd_dot4(const int32_t *a, const int32_t *b) {
    v128_t va = wasm_v128_load(a);
    v128_t vb = wasm_v128_load(b);
    v128_t vp = wasm_i32x4_mul(va, vb);
    v128_t vs = wasm_i32x4_add(vp, wasm_i32x4_shuffle(vp, vp, 2, 3, 0, 1));
    return wasm_i32x4_extract_lane(vs, 0) + wasm_i32x4_extract_lane(vs, 1);
}
"""


def uleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if v:
            out.append(b | 0x80)
        else:
            out.append(b)
            return bytes(out)


def sleb(v: int) -> bytes:
    out = bytearray()
    while True:
        b = v & 0x7F
        v >>= 7
        if (v == 0 and (b & 0x40) == 0) or (v == -1 and (b & 0x40) != 0):
            out.append(b)
            return bytes(out)
        out.append(b | 0x80)


def name_bytes(s: str) -> bytes:
    raw = s.encode("utf-8")
    return uleb(len(raw)) + raw


def sec(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb(len(payload)) + payload


def build_wasm2_tail_multimem_simd() -> bytes:
    # Type 0: (i32, i32) -> i32  (tail_sum)
    # Type 1: (i32) -> i32       (simd_and_multimem)
    sec_type = sec(1, uleb(2) + b"\x60\x02\x7f\x7f\x01\x7f" + b"\x60\x01\x7f\x01\x7f")
    sec_func = sec(3, uleb(2) + uleb(0) + uleb(1))
    # Two memories: mem0 (min=1), mem1 (min=1)
    sec_mem = sec(5, uleb(2) + b"\x00\x01" + b"\x00\x01")
    sec_exp = sec(
        7,
        uleb(2)
        + name_bytes("tail_sum")
        + b"\x00"
        + uleb(0)
        + name_bytes("simd_and_multimem")
        + b"\x00"
        + uleb(1),
    )

    # fn 0: tail_sum(n, acc): if n == 0 return acc; return_call tail_sum(n-1, acc+n)
    b0 = (
        b"\x00"
        + b"\x20\x00\x45\x04\x40\x20\x01\x0f\x0b"
        + b"\x20\x00\x41\x01\x6b"
        + b"\x20\x01\x20\x00\x6a"
        + b"\x12\x00"
        + b"\x0b"
    )
    # fn 1: local v128; i32x4.splat(r0) + i32x4.splat(3) -> local 1; store i32 to mem1[0], mem0[0]=99, load mem1[0] + extract_lane0
    b1 = (
        b"\x01\x01\x7b"
        + b"\x20\x00\xfd\x11\x20\x00\xfd\x11\xfd\xae\x01\x21\x01"  # v = i32x4.add(splat(x), splat(x))
        + b"\x41\x00\x20\x01\xfd\x1b\x00\x36\x42\x01\x00"          # mem1[0] = lane0 (via memidx flag 0x40 + memidx 1)
        + b"\x41\x00\x41\x63\x36\x02\x00"                          # mem0[0] = 99
        + b"\x41\x00\x28\x42\x01\x00"                              # load mem1[0]
        + b"\x0b"
    )
    sec_code = sec(10, uleb(2) + uleb(len(b0)) + b0 + uleb(len(b1)) + b1)
    return b"\x00asm\x01\x00\x00\x00" + sec_type + sec_func + sec_mem + sec_exp + sec_code


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    assert LLVM_CLANG.exists(), f"Missing {LLVM_CLANG}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_5_wasm_") as tmp:
        tmp_dir = Path(tmp)

        # 1. Real Clang -O2 wasm32 -msimd128 relocatable .o (tests linking custom section + SIMD128)
        c_path = tmp_dir / "wsimd.c"
        obj_path = tmp_dir / "wsimd.o"
        c_path.write_text(WASM_SIMD_C)
        subprocess.run(
            [str(LLVM_CLANG), "--target=wasm32", "-msimd128", "-O2", "-c", str(c_path), "-o", str(obj_path)],
            check=True,
        )

        with mcp([str(zeus), "--mcp", str(obj_path)]) as (call, _):
            ov = call("zeus_overview", {})
            assert ov["architecture"].lower() == "wasm", ov
            dec = call("zeus_decompile_ssa", {"location": "simd_dot4"})
            txt = "\n".join(line.get("text", "") for line in dec.get("lines", []))
            assert txt and "unlifted(" not in txt, txt

            va = [2, -3, 5, 7]
            vb = [11, 13, -17, 19]
            expected_dot = sum(x * y for x, y in zip(va, vb)) & 0xFFFF_FFFF
            res = call(
                "zeus_emulate",
                {
                    "location": "simd_dot4",
                    "registers": {"r0": 256, "r1": 320},
                    "memory": [
                        {"address": "0x100", "hex": b"".join(struct.pack("<i", v) for v in va).hex()},
                        {"address": "0x140", "hex": b"".join(struct.pack("<i", v) for v in vb).hex()},
                    ],
                },
            )
            assert res["unlifted_steps"] == 0, res
            assert res["return_value_dec"] == expected_dot, (res, expected_dot)

        # 2. Standalone Wasm 2.0 binary: tail calls + multi-memory + SIMD128 v128 locals
        w2_path = tmp_dir / "wasm2_features.wasm"
        w2_path.write_bytes(build_wasm2_tail_multimem_simd())
        with mcp([str(zeus), "--mcp", str(w2_path)]) as (call, _):
            ov2 = call("zeus_overview", {})
            assert len(ov2["wasm_module"]["memories"]) == 2, ov2

            r_tail = call("zeus_emulate", {"location": "tail_sum", "registers": {"r0": 25, "r1": 0}, "max_steps": 5000})
            assert r_tail["unlifted_steps"] == 0 and r_tail["return_value_dec"] == 325, r_tail

            r_mm = call("zeus_emulate", {"location": "simd_and_multimem", "registers": {"r0": 21}})
            assert r_mm["unlifted_steps"] == 0 and r_mm["return_value_dec"] == 42, r_mm

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n2_5_wasm_simd128_linking: linking_sym=simd_dot4 tail_sum(25)=325 multimem=42 elapsed={elapsed:.2f}s")


if __name__ == "__main__":
    main()
