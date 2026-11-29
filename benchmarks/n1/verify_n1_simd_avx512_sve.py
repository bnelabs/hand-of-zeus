"""Verify Phase N1 Pillar 2: Real LLVM-23 compiled x86-64 AVX-512 (EVEX) and ARM64 SVE/SVE2 decoding, ZIR lifting, and VLA emulation."""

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

AVX512_C = r"""
#define __MM_MALLOC_H
#include <immintrin.h>
#include <stdint.h>

__attribute__((noinline))
void avx512_masked_add_compress(const int32_t *a, const int32_t *b, int32_t *out, uint16_t mask) {
    __m512i va = _mm512_loadu_si512(a);
    __m512i vb = _mm512_loadu_si512(b);
    __mmask16 k = (__mmask16)mask;
    __m512i sum = _mm512_maskz_add_epi32(k, va, vb);
    _mm512_mask_compressstoreu_epi32(out, k, sum);
}

__attribute__((noinline))
void avx512_fma_ps(const float *a, const float *b, const float *c, float *out) {
    __m512 va = _mm512_loadu_ps(a);
    __m512 vb = _mm512_loadu_ps(b);
    __m512 vc = _mm512_loadu_ps(c);
    __m512 r = _mm512_fmadd_ps(va, vb, vc);
    _mm512_storeu_ps(out, r);
}
"""

SVE2_C = r"""
#include <arm_sve.h>
#include <stdint.h>

__attribute__((noinline))
uint32_t sve_sum_u32(const uint32_t *arr, uint64_t n) {
    svuint32_t acc = svdup_u32(0);
    svbool_t pg_all = svptrue_b32();
    for (uint64_t i = 0; i < n; i += svcntw()) {
        svbool_t pg = svwhilelt_b32(i, n);
        svuint32_t v = svld1_u32(pg, arr + i);
        acc = svadd_u32_m(pg, acc, v);
    }
    return (uint32_t)svaddv_u32(pg_all, acc);
}

__attribute__((noinline))
void sve2_eor3_u64(const uint64_t *a, const uint64_t *b, const uint64_t *c, uint64_t *out, uint64_t n) {
    for (uint64_t i = 0; i < n; i += svcntd()) {
        svbool_t pg = svwhilelt_b64(i, n);
        svuint64_t va = svld1_u64(pg, a + i);
        svuint64_t vb = svld1_u64(pg, b + i);
        svuint64_t vc = svld1_u64(pg, c + i);
        svuint64_t res = sveor3_u64(va, vb, vc);
        svst1_u64(pg, out + i, res);
    }
}
"""


def assert_clean_disasm(call, loc):
    rows = []
    offset = 0
    while True:
        dis = call("zeus_function", {"location": loc, "view": "assembly", "page": {"offset": offset, "limit": 64}})
        page_rows = dis.get("items") or dis.get("rows") or dis.get("lines") or []
        rows.extend(page_rows)
        nxt = dis.get("next_offset")
        if nxt is None:
            break
        offset = nxt
    assert len(rows) > 0, f"No instructions decoded for {loc}"
    for row in rows:
        mnem = (row.get("mnemonic", "") if isinstance(row, dict) else "").lower()
        txt = (row.get("text", str(row)) if isinstance(row, dict) else str(row)).lower()
        assert mnem not in ("invalid", "undefined", ".byte") and "invalid" not in txt, (
            f"Unrecognized instruction in {loc}: {row}"
        )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    assert LLVM_CLANG.exists(), f"Missing Homebrew LLVM 23 clang at {LLVM_CLANG}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n1_simd_") as tmp:
        tmp_dir = Path(tmp)
        x86_c = tmp_dir / "avx512.c"
        x86_o = tmp_dir / "avx512.o"
        sve_c = tmp_dir / "sve2.c"
        sve_o = tmp_dir / "sve2.o"
        x86_c.write_text(AVX512_C)
        sve_c.write_text(SVE2_C)

        subprocess.run(
            [
                str(LLVM_CLANG),
                "--target=x86_64-unknown-linux-gnu",
                "-O2",
                "-mavx512f",
                "-mavx512bw",
                "-mavx512dq",
                "-mavx512vl",
                "-c",
                str(x86_c),
                "-o",
                str(x86_o),
            ],
            check=True,
        )
        subprocess.run(
            [
                str(LLVM_CLANG),
                "--target=aarch64-unknown-linux-gnu",
                "-O2",
                "-march=armv8-a+sve2",
                "-c",
                str(sve_c),
                "-o",
                str(sve_o),
            ],
            check=True,
        )

        # 1. Verify AVX-512 EVEX decoding & bounded ZIR emulation
        a_hex = b"".join(struct.pack("<I", i + 1) for i in range(16)).hex()
        b_hex = b"".join(struct.pack("<I", (i + 1) * 10) for i in range(16)).hex()
        zeros_hex = (b"\x00" * 64).hex()

        fa_vals = [float(i + 1) for i in range(16)]
        fb_vals = [2.0] * 16
        fc_vals = [0.5] * 16
        fa_hex = b"".join(struct.pack("<f", v) for v in fa_vals).hex()
        fb_hex = b"".join(struct.pack("<f", v) for v in fb_vals).hex()
        fc_hex = b"".join(struct.pack("<f", v) for v in fc_vals).hex()

        with mcp([str(zeus), "--mcp", str(x86_o)]) as (call, _):
            assert_clean_disasm(call, "avx512_masked_add_compress")
            assert_clean_disasm(call, "avx512_fma_ps")

            r1 = call("zeus_emulate", {
                "location": "avx512_masked_add_compress",
                "registers": {
                    "rdi": "0x50000000",
                    "rsi": "0x50001000",
                    "rdx": "0x50002000",
                    "rcx": 0x8005,  # lanes 0, 2, 15
                },
                "memory": [
                    {"address": "0x50000000", "hex": a_hex},
                    {"address": "0x50001000", "hex": b_hex},
                    {"address": "0x50002000", "hex": zeros_hex},
                ],
                "write_page": {"offset": 0, "limit": 64},
            })
            assert r1["unlifted_steps"] == 0, f"AVX-512 unlifted steps: {r1}"
            # Inspect output via written_bytes / written_ranges
            wr = {int(w["address"], 16): bytes.fromhex(w["hex"]) for w in ((r1.get("written_ranges") or {}).get("items") or [])}
            out_buf = bytearray(64)
            for addr, data in wr.items():
                if 0x50002000 <= addr < 0x50002040:
                    off = addr - 0x50002000
                    out_buf[off:off + len(data)] = data
            vals = struct.unpack("<3I", bytes(out_buf[:12]))
            assert vals == (11, 33, 176), f"Expected compressed (11, 33, 176), got {vals}"

            r2 = call("zeus_emulate", {
                "location": "avx512_fma_ps",
                "registers": {
                    "rdi": "0x50003000",
                    "rsi": "0x50004000",
                    "rdx": "0x50005000",
                    "rcx": "0x50006000",
                },
                "memory": [
                    {"address": "0x50003000", "hex": fa_hex},
                    {"address": "0x50004000", "hex": fb_hex},
                    {"address": "0x50005000", "hex": fc_hex},
                    {"address": "0x50006000", "hex": zeros_hex},
                ],
                "write_page": {"offset": 0, "limit": 64},
            })
            assert r2["unlifted_steps"] == 0, f"AVX-512 FMA unlifted steps: {r2}"
            out_f = bytearray(64)
            for w in ((r2.get("written_ranges") or {}).get("items") or []):
                addr = int(w["address"], 16)
                data = bytes.fromhex(w["hex"])
                if 0x50006000 <= addr < 0x50006040:
                    off = addr - 0x50006000
                    out_f[off:off + len(data)] = data
            fvals = struct.unpack("<16f", bytes(out_f))
            expected_f = tuple(fa_vals[i] * 2.0 + 0.5 for i in range(16))
            assert fvals == expected_f, f"FMA mismatch: {fvals} != {expected_f}"

        # 2. Verify ARM64 SVE / SVE2 VLA execution across VL = 16, 32, 64 bytes
        arr_vals = list(range(1, 14))  # sum = 91
        arr_hex = b"".join(struct.pack("<I", v) for v in arr_vals).hex()
        e_a = [0x1111111122222222 + i for i in range(5)]
        e_b = [0x3333333344444444 ^ (i * 0x101) for i in range(5)]
        e_c = [0x5555555566666666 + i * 7 for i in range(5)]

        with mcp([str(zeus), "--mcp", str(sve_o)]) as (call, _):
            assert_clean_disasm(call, "sve_sum_u32")
            assert_clean_disasm(call, "sve2_eor3_u64")

            for vl in (16, 32, 64):
                rs = call("zeus_emulate", {
                    "location": "sve_sum_u32",
                    "registers": {"x0": "0x60000000", "x1": len(arr_vals)},
                    "memory": [{"address": "0x60000000", "hex": arr_hex}],
                    "sve_vl_bytes": vl,
                })
                assert rs["unlifted_steps"] == 0, f"SVE sum unlifted at VL={vl}: {rs}"
                assert (rs["return_value_dec"] & 0xFFFFFFFF) == sum(arr_vals), (
                    f"SVE sum mismatch at VL={vl}: {rs}"
                )

            reor = call("zeus_emulate", {
                "location": "sve2_eor3_u64",
                "registers": {
                    "x0": "0x61000000",
                    "x1": "0x61001000",
                    "x2": "0x61002000",
                    "x3": "0x61003000",
                    "x4": len(e_a),
                },
                "memory": [
                    {"address": "0x61000000", "hex": b"".join(struct.pack("<Q", v) for v in e_a).hex()},
                    {"address": "0x61001000", "hex": b"".join(struct.pack("<Q", v) for v in e_b).hex()},
                    {"address": "0x61002000", "hex": b"".join(struct.pack("<Q", v) for v in e_c).hex()},
                    {"address": "0x61003000", "hex": (b"\x00" * (len(e_a) * 8)).hex()},
                ],
                "sve_vl_bytes": 32,
                "write_page": {"offset": 0, "limit": 64},
            })
            assert reor["unlifted_steps"] == 0, f"SVE2 EOR3 unlifted: {reor}"
            out_e = bytearray(len(e_a) * 8)
            for w in ((reor.get("written_ranges") or {}).get("items") or []):
                addr = int(w["address"], 16)
                data = bytes.fromhex(w["hex"])
                if 0x61003000 <= addr < 0x61003000 + len(out_e):
                    off = addr - 0x61003000
                    out_e[off:off + len(data)] = data
            got_e = struct.unpack(f"<{len(e_a)}Q", bytes(out_e))
            exp_e = tuple(e_a[i] ^ e_b[i] ^ e_c[i] for i in range(len(e_a)))
            assert got_e == exp_e, f"SVE2 EOR3 mismatch: {got_e} != {exp_e}"

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n1_simd_avx512_sve ({elapsed:.2f}s)")


if __name__ == "__main__":
    main()
