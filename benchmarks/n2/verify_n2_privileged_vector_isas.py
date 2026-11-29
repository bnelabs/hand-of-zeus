"""Verify Phase N2 Pillar 2: Privileged, DSP & Vector ISAs (Thumb-2 IT/sys, PPC Book-E SPR + AltiVec VMX, MIPS delay-slot/beql/COP0, RISC-V RV64GC+RVV, Xtensa windows, TriCore CSA, SuperH)."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

LLVM_MC = Path("/opt/homebrew/opt/llvm/bin/llvm-mc")
LLVM_CLANG = Path("/opt/homebrew/opt/llvm/bin/clang")


def assemble_elf(triple: str, mattr: str, asm_text: str, out_obj: Path):
    cmd = [str(LLVM_CLANG), f"--target={triple}"]
    if mattr:
        for flag in mattr.split():
            cmd.append(flag)
    s_path = out_obj.with_suffix(".s")
    s_path.write_text(asm_text)
    subprocess.run([*cmd, "-c", str(s_path), "-o", str(out_obj)], check=True)


def run_raw_test(zeus: Path, tmp_dir: Path, tag: str, raw_arg: str, code: bytes, reg_in: dict, check_fn, extra_emu=None):
    p = tmp_dir / f"{tag}.bin"
    p.write_bytes(code)
    with mcp([str(zeus), "--mcp", "--raw", raw_arg, str(p)]) as (call, _):
        base = int(raw_arg.split(":")[1], 16)
        dis = call("zeus_function", {"location": hex(base), "view": "assembly", "page": {"offset": 0, "limit": 64}})
        items = dis.get("items") or dis.get("rows") or dis.get("lines") or []
        assert len(items) > 0, f"{tag}: empty disassembly"
        for row in items:
            mnem = (row.get("mnemonic", "") if isinstance(row, dict) else "").lower()
            assert mnem not in (".byte", "invalid", "undefined"), f"{tag}: bad insn {row}"
        req = {"location": hex(base), "registers": reg_in, "max_steps": 5000}
        if extra_emu:
            req.update(extra_emu)
        res = call("zeus_emulate", req)
        assert res["unlifted_steps"] == 0, f"{tag}: unlifted={res['unlifted_steps']}: {res}"
        check_fn(res)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    assert LLVM_CLANG.exists(), f"Missing {LLVM_CLANG}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_isa_") as tmp:
        tmp_dir = Path(tmp)

        # 1. ARM Thumb-2 IT block + sys instructions via LLVM 23 clang ELF object
        thumb_obj = tmp_dir / "thumb_it.o"
        assemble_elf(
            "thumbv7-unknown-linux-gnueabi",
            "-mcpu=cortex-m4 -mthumb",
            """
            .syntax unified
            .thumb
            .global thumb_it_fn
            .thumb_func
            thumb_it_fn:
                cmp r0, r1
                ite eq
                addeq r0, r0, r2
                subne r0, r0, r2
                ubfx r0, r0, #0, #16
                bx lr
            """,
            thumb_obj,
        )
        with mcp([str(zeus), "--mcp", str(thumb_obj)]) as (call, _):
            r_eq = call("zeus_emulate", {"location": "thumb_it_fn", "registers": {"r0": 20, "r1": 20, "r2": 5}})
            assert r_eq["unlifted_steps"] == 0 and r_eq["return_value_dec"] == 25, r_eq
            r_ne = call("zeus_emulate", {"location": "thumb_it_fn", "registers": {"r0": 20, "r1": 99, "r2": 5}})
            assert r_ne["unlifted_steps"] == 0 and r_ne["return_value_dec"] == 15, r_ne

        # 2. PowerPC64 Book-E SPR + AltiVec VMX via LLVM 23 clang ELF object
        ppc_obj = tmp_dir / "ppc_vmx.o"
        assemble_elf(
            "powerpc64-unknown-linux-gnu",
            "-mcpu=pwr7 -maltivec",
            """
            .text
            .global ppc_spr_vmx
            .type ppc_spr_vmx, @function
            ppc_spr_vmx:
                mtspr 272, 3
                mfspr 3, 272
                vspltisw 1, 4
                vadduwm 2, 1, 1
                li 4, 0
                stvx 2, 0, 5
                lvx 3, 0, 5
                blr
            """,
            ppc_obj,
        )
        with mcp([str(zeus), "--mcp", str(ppc_obj)]) as (call, _):
            buf_addr = "0x50000000"
            r_ppc = call("zeus_emulate", {
                "location": "ppc_spr_vmx",
                "registers": {"r3": 0x1357, "r5": buf_addr},
                "memory": [{"address": buf_addr, "hex": "00" * 16}],
                "write_page": {"offset": 0, "limit": 16},
            })
            assert r_ppc["unlifted_steps"] == 0, r_ppc
            assert r_ppc["return_value_dec"] == 0x1357, r_ppc
            assert r_ppc["registers"].get("sprg0") == 0x1357, r_ppc
            writes = r_ppc.get("written_ranges", {}).get("items", [])
            assert any(w["hex"] == "00000008" * 4 for w in writes), r_ppc.get("written_ranges")

        # 3. RISC-V RV64GCV (VLEN=128 vs VLEN=256) via LLVM 23 clang ELF object
        rv_obj = tmp_dir / "rvv.o"
        assemble_elf(
            "riscv64-unknown-linux-gnu",
            "-march=rv64gcv",
            """
            .text
            .global rvv_sum
            .type rvv_sum, @function
            rvv_sum:
                vsetvli t0, a1, e32, m1, ta, ma
                vle32.v v1, (a0)
                vadd.vx v1, v1, a2
                vredsum.vs v2, v1, v0
                vmv.x.s a0, v2
                ret
            """,
            rv_obj,
        )
        arr_hex = b"".join(struct.pack("<I", i + 1) for i in range(8)).hex()
        with mcp([str(zeus), "--mcp", str(rv_obj)]) as (call, _):
            r128 = call("zeus_emulate", {
                "location": "rvv_sum",
                "registers": {"a0": "0x40000000", "a1": 4, "a2": 10},
                "memory": [{"address": "0x40000000", "hex": arr_hex}],
                "vlen_bytes": 16,
            })
            assert r128["unlifted_steps"] == 0 and r128["return_value_dec"] == (11 + 12 + 13 + 14), r128
            r256 = call("zeus_emulate", {
                "location": "rvv_sum",
                "registers": {"a0": "0x40000000", "a1": 8, "a2": 10},
                "memory": [{"address": "0x40000000", "hex": arr_hex}],
                "vlen_bytes": 32,
            })
            assert r256["unlifted_steps"] == 0 and r256["return_value_dec"] == sum(range(11, 19)), r256

        # 4. MIPS32 likely branch + clz + CP0 (raw little-endian)
        mips_code = bytes([
            0x20, 0x10, 0x82, 0x70,  # clz $v0, $a0
            0x04, 0x00, 0x85, 0x50,  # beql $a0, $a1, +20 (target 0x1018)
            0x63, 0x00, 0x02, 0x24,  # addiu $v0, $zero, 99
            0x00, 0x60, 0x84, 0x40,  # mtc0 $a0, $12, 0
            0x00, 0x60, 0x02, 0x40,  # mfc0 $v0, $12, 0
            0x00, 0x00, 0x00, 0x00,  # nop
            0x08, 0x00, 0xE0, 0x03,  # jr $ra
            0x00, 0x00, 0x00, 0x00,  # nop
        ])
        run_raw_test(
            zeus, tmp_dir, "mips_beql_taken", "mips32:0x1000:little", mips_code,
            {"$a0": 0x00FF_0000, "$a1": 0x00FF_0000},
            lambda r: (_ for _ in ()).throw(AssertionError(r)) if r["return_value_dec"] != 99 else None,
        )
        run_raw_test(
            zeus, tmp_dir, "mips_beql_skip", "mips32:0x1000:little", mips_code,
            {"$a0": 0x00FF_0000, "$a1": 1},
            lambda r: (_ for _ in ()).throw(AssertionError(r)) if r["return_value_dec"] != 0x00FF_0000 else None,
        )

        # 5. SuperH mac.l + trapa + delay slot, TriCore svlcx/rslcx/ret, Xtensa entry/addi.n/retw.n
        sh_code = bytes([0x4F, 0x05, 0x01, 0xC3, 0x0B, 0x00, 0x1A, 0x00])
        run_raw_test(
            zeus, tmp_dir, "superh", "superh:0x2000:little", sh_code,
            {"r4": "0x10000", "r5": "0x10010"},
            lambda r: (_ for _ in ()).throw(AssertionError(r)) if r["return_value_dec"] != 42 else None,
            extra_emu={"memory": [
                {"address": "0x10000", "hex": struct.pack("<i", 6).hex()},
                {"address": "0x10010", "hex": struct.pack("<i", 7).hex()},
            ]},
        )

        tc_code = bytes([0x0D, 0x00, 0x00, 0x08, 0x82, 0x72, 0x0D, 0x00, 0x40, 0x08, 0x00, 0x90])
        run_raw_test(
            zeus, tmp_dir, "tricore", "tricore:0x3000:little", tc_code,
            {"d2": 0x55AA},
            lambda r: (_ for _ in ()).throw(AssertionError(r)) if r["return_value_dec"] != 0x55AA else None,
        )

        xt_code = bytes([0x36, 0x01, 0x04, 0xAB, 0x22, 0x1D, 0xF0])
        run_raw_test(
            zeus, tmp_dir, "xtensa", "xtensa:0x4000:little", xt_code,
            {"a2": 5},
            lambda r: (_ for _ in ()).throw(AssertionError(r)) if r["return_value_dec"] != 15 else None,
        )

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n2_privileged_vector_isas: 7/7 ISA families unlifted_steps=0 elapsed={elapsed:.2f}s")


if __name__ == "__main__":
    main()
