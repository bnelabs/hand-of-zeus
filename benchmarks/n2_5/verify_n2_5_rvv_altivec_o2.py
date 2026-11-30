"""Verify Phase N2.5 Pillar 2b: Real Clang -O2 RISC-V RV64GCV (LMUL=m2, vsetvli, v0.t mask, vmacc) and PowerPC64 AltiVec/VSX (lxvw4x, stxvw4x, xxlxor, vperm, isel, cntlzd)."""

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

RVV_C = r"""
#include <riscv_vector.h>
#include <stdint.h>

void rvv_kernel(size_t n, uint32_t *out, const uint32_t *a, const uint32_t *b) {
    size_t vl;
    for (; n > 0; n -= vl, a += vl, b += vl, out += vl) {
        vl = __riscv_vsetvl_e32m2(n);
        vuint32m2_t va = __riscv_vle32_v_u32m2(a, vl);
        vuint32m2_t vb = __riscv_vle32_v_u32m2(b, vl);
        vbool16_t m = __riscv_vmsgtu_vx_u32m2_b16(va, 3, vl);
        vuint32m2_t vc = __riscv_vmacc_vx_u32m2_mu(m, va, 3, vb, vl);
        __riscv_vse32_v_u32m2(out, vc, vl);
    }
}
"""

PPC_C = r"""
#include <altivec.h>
#include <stdint.h>

uint64_t ppc_vec_kernel(uint32_t *out, const uint32_t *in_a, const uint32_t *in_b, uint64_t x, uint64_t y) {
    vector unsigned int va = vec_vsx_ld(0, in_a);
    vector unsigned int vb = vec_vsx_ld(0, in_b);
    vector unsigned int vc = vec_xor(va, vb);
    vec_vsx_st(vc, 0, out);
    uint64_t z = x ? (unsigned long)__builtin_clzll(x) : 64;
    return (y > z) ? (y + 10) : (z + 20);
}
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    assert LLVM_CLANG.exists(), f"Missing {LLVM_CLANG}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_5_vec_") as tmp:
        tmp_dir = Path(tmp)

        # 1. Real Clang -O2 RV64GCV LMUL=m2 + v0.t masked vmacc
        rvv_c = tmp_dir / "rvv.c"
        rvv_o = tmp_dir / "rvv.o"
        rvv_c.write_text(RVV_C)
        subprocess.run(
            [str(LLVM_CLANG), "--target=riscv64-unknown-elf", "-march=rv64gcv", "-O2", "-c", str(rvv_c), "-o", str(rvv_o)],
            check=True,
        )
        vec_a = [1, 4, 2, 7, 5, 3, 9, 6]
        vec_b = [10, 20, 30, 40, 50, 60, 70, 80]
        exp_rvv = [a + 3 * b if a > 3 else a for a, b in zip(vec_a, vec_b)]
        a_hex = b"".join(struct.pack("<I", x) for x in vec_a).hex()
        b_hex = b"".join(struct.pack("<I", x) for x in vec_b).hex()

        with mcp([str(zeus), "--mcp", str(rvv_o)]) as (call, _):
            dec = call("zeus_decompile_ssa", {"location": "rvv_kernel"})
            txt = "\n".join(line.get("text", "") for line in dec.get("lines", []))
            assert txt and "unlifted(" not in txt, txt

            res = call(
                "zeus_emulate",
                {
                    "location": "rvv_kernel",
                    "vlen_bytes": 16,
                    "registers": {"a0": 8, "a1": "0x200000", "a2": "0x201000", "a3": "0x202000"},
                    "memory": [
                        {"address": "0x201000", "hex": a_hex},
                        {"address": "0x202000", "hex": b_hex},
                    ],
                    "write_page": {"offset": 0, "limit": 16},
                    "max_steps": 5000,
                },
            )
            assert res["unlifted_steps"] == 0, res
            out_bytes = bytearray(32)
            for item in res["written_ranges"]["items"]:
                addr = int(item["address"], 16)
                raw = bytes.fromhex(item["hex"])
                for idx, byte in enumerate(raw):
                    p = addr + idx - 0x200000
                    if 0 <= p < 32:
                        out_bytes[p] = byte
            got_rvv = list(struct.unpack("<8I", out_bytes))
            assert got_rvv == exp_rvv, (got_rvv, exp_rvv)

        # 2. Real Clang -O2 PowerPC64 ELFv2 VSX/AltiVec + cntlzd + isel
        ppc_c = tmp_dir / "ppc.c"
        ppc_o = tmp_dir / "ppc.o"
        ppc_c.write_text(PPC_C)
        subprocess.run(
            [
                str(LLVM_CLANG),
                "--target=powerpc64-unknown-linux-gnu",
                "-mcpu=pwr7",
                "-maltivec",
                "-mabi=elfv2",
                "-O2",
                "-c",
                str(ppc_c),
                "-o",
                str(ppc_o),
            ],
            check=True,
        )
        pa = [0x11223344, 0x55667788, 0x99AABBCC, 0xDDEEFF00]
        pb = [0x01020304, 0x05060708, 0x090A0B0C, 0x0D0E0F10]
        exp_ppc = [x ^ y for x, y in zip(pa, pb)]
        pa_hex = b"".join(struct.pack(">I", v) for v in pa).hex()
        pb_hex = b"".join(struct.pack(">I", v) for v in pb).hex()

        with mcp([str(zeus), "--mcp", str(ppc_o)]) as (call, _):
            dec_p = call("zeus_decompile_ssa", {"location": "ppc_vec_kernel"})
            txt_p = "\n".join(line.get("text", "") for line in dec_p.get("lines", []))
            assert txt_p and "unlifted(" not in txt_p, txt_p

            # unaligned +4 address exercises AltiVec lvsl/vperm or VSX lxvw4x
            res_p = call(
                "zeus_emulate",
                {
                    "location": "ppc_vec_kernel",
                    "registers": {
                        "r3": "0x300004",
                        "r4": "0x301004",
                        "r5": "0x302004",
                        "r6": "0x00000000000F0000",  # clzll = 44
                        "r7": 50,  # y=50 > 44 -> 60
                    },
                    "memory": [
                        {"address": "0x301004", "hex": pa_hex},
                        {"address": "0x302004", "hex": pb_hex},
                    ],
                    "write_page": {"offset": 0, "limit": 16},
                    "max_steps": 5000,
                },
            )
            assert res_p["unlifted_steps"] == 0, res_p
            assert res_p["return_value_dec"] == 60, res_p
            ppc_out = bytearray(16)
            for item in res_p["written_ranges"]["items"]:
                addr = int(item["address"], 16)
                raw = bytes.fromhex(item["hex"])
                for idx, byte in enumerate(raw):
                    pos = addr + idx - 0x300004
                    if 0 <= pos < 16:
                        ppc_out[pos] = byte
            got_ppc = list(struct.unpack(">4I", ppc_out))
            assert got_ppc == exp_ppc, (got_ppc, exp_ppc)

    elapsed = time.perf_counter() - t0
    print(
        f"PASS verify_n2_5_rvv_altivec_o2: rvv_lmul_m2_v0t=8/8 "
        f"ppc64_vsx_unaligned=4/4 isel_ret=60 elapsed={elapsed:.2f}s"
    )


if __name__ == "__main__":
    main()
