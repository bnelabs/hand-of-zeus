#!/usr/bin/env python3
"""Differential checks on synthetic automotive ISA programs, assembled outside HoZ."""

from __future__ import annotations

import argparse
import binascii
from dataclasses import dataclass, field
import hashlib
import os
from pathlib import Path
import runpy
import shutil
import struct
import subprocess
import tempfile

ROOT = Path(__file__).resolve().parents[2]
O1 = runpy.run_path(str(ROOT / "benchmarks/o1/verify_o1_ecu_soc.py"))
BASE = 0x1000
RAM = 0x4000
ORACLES = {
    "tricore": ("tricore:LE:32:tc29x", "little"),
    "rh850": ("V850:LE:32:v850e3v5", "little"),
    "hcs12": ("HCS-12:BE:24:default", "big"),
}
MANUAL_ONLY = {"c166": "little", "rx": "little"}


@dataclass(frozen=True)
class Run:
    seed: dict[str, int]
    observe: tuple[str, ...]
    memory: dict[int, bytes] = field(default_factory=dict)
    stop: int | str = "end"
    entry: int = 0
    manual_registers: dict[str, int] = field(default_factory=dict)
    manual_memory: dict[int, bytes] = field(default_factory=dict)
    oracle_error: str = ""

    def plan(self):
        stop = self.stop if isinstance(self.stop, str) else f"{self.stop:x}"
        seeds = ",".join(f"{key}={value:x}" for key, value in self.seed.items())
        memory = ",".join(f"{addr:x}={data.hex()}" for addr, data in self.memory.items())
        return f"run\t{self.entry:x}\t{stop}\t256\t{seeds}\t{','.join(self.observe)}\t{memory}"


@dataclass(frozen=True)
class Case:
    instructions: tuple[str | tuple[str, str] | tuple[int, str, str], ...]
    runs: tuple[Run, ...] = ()
    decompile: tuple[str, ...] = ()
    manual_reason: str = ""

    def write(self, path):
        rows = []
        for insn in self.instructions:
            offset, asm, selector = "+", insn, ""
            if isinstance(insn, tuple):
                *explicit, asm, selector = insn
                if explicit:
                    offset = f"{explicit[0]:x}"
            rows.append(f"insn\t{offset}\t{asm}\t{selector}")
        rows.extend(run.plan() for run in self.runs)
        path.write_text("\n".join(rows) + "\n")


@dataclass(frozen=True)
class ManualCase:
    # Offsets are relative to BASE. Address gaps can be encoded in HEX or S-Record.
    rows: tuple[tuple[int, str, str], ...]
    case: Case
    suffix: str = "bin"
    xrefs: tuple[tuple[str, int, str], ...] = ()


def tricore_audit():
    return {
        "n11_short_loop": Case((
            ("mov d2,#0", "len=2"), ("mov.u d3,#10", "len=4"), ("mov d4,#2", "len=2"),
            ("mov.a a2,d4", "len=2"), ("add d2,d3", "len=2"), (f"loop a2,{BASE + 0xa:#x}", "len=2"), "ret",
        ), (Run({}, ("d2", "d3", "d4", "a2"), stop="return"),)),
        "n11_crc32": Case((("mov.u d4,#0x1234", "len=4"), "extr.u d5,d4,#4,#8", "crc32 d2,d5,d4"),
            (Run({}, ("d4", "d5", "d2"),
                 manual_registers={"d4": 0x1234, "d5": 0x23, "d2": binascii.crc32(bytes.fromhex("00001234"), 0x23)},
                 oracle_error="Unimplemented CALLOTHER pcodeop (crc32)"),),
            manual_reason="Infineon TC1.6.2 CRC32 uses the reflected Ethernet polynomial with complemented seed and result"),
        "n11_integer": Case((
            ("mul d8,d4,d5", "len=4"), "madd d9,d6,d4,d5", "msub d10,d6,d4,d5",
            "extr d11,d4,#4,#8", "extr.u d12,d4,#4,#8", "insert d13,d4,d5,#8,#8",
            "dextr d14,d4,d5,#7", "min d2,d4,d5", "min.u d3,d4,d5", "max d4,d4,d5",
            "max.u d5,d4,d5", "sel d6,d7,d2,d3", "seln d7,d7,d2,d3",
            "rsub d15,d5,#100", ("mov.a a6,d5", "len=4"), ("mov.d d0,a6", "len=4"),
        ), tuple(Run({"d4": 0xfffff801, "d5": 31, "d6": 71, "d7": cond},
                     tuple(f"d{i}" for i in range(16)) + ("a6",)) for cond in (0, 19))),
        "n11_memory": Case(tuple(
            (f"{load} {reg},[a8]-0x10", f"op={load_op}")
            for load, reg, load_op in (("ld.b", "d4", "79"), ("ld.bu", "d5", "39"),
                                       ("ld.h", "d6", "c9"), ("ld.hu", "d7", "b9"),
                                       ("ld.w", "d8", "19"), ("ld.a", "a9", "99"))
        ) + tuple(
            (f"{store} [a8]0x{offset:x},{reg}", f"op={op}")
            for store, reg, offset, op in (("st.b", "d5", 0, "e9"), ("st.h", "d7", 2, "f9"),
                                           ("st.w", "d8", 4, "59"), ("st.a", "a9", 8, "b5"))
        ), (Run({"a8": RAM + 16}, ("d4", "d5", "d6", "d7", "d8", "a9"),
                {RAM: bytes.fromhex("a5fe8a12") + bytes(28)}),)),
        "n11_memory_bo": Case((
            ("ld.b d4,[a8]-0x10", "op=09"), ("ld.bu d5,[a8]-0x10", "op=09"),
            ("ld.h d6,[a8]-0x10", "op=09"), ("ld.hu d7,[a8]-0x10", "op=09"),
            ("ld.w d8,[a8+]-0x4", "op=09"), ("ld.a a9,[+a8]-0x4", "op=09"),
            ("st.b [a8]0xc,d5", "op=89"), ("st.h [a8]0xe,d7", "op=89"),
            ("st.w [a8+]0x4,d8", "op=89"), ("st.a [+a8]0x8,a9", "op=89"),
        ), (Run({"a8": RAM + 16}, ("d4", "d5", "d6", "d7", "d8", "a8", "a9"),
                {RAM: bytes.fromhex("a5fe8a12") + bytes(range(4, 40))}),)),
    }


def tricore_dsp():
    # Each input block models one controller sample. The output is the saturated Q15 command.
    coefficients = struct.pack("<iii", 0x40000000, 0x20000000, -0x20000000) + bytes(4)
    product = 0xffff0000 * 0x12345
    signed_product = -65536 * 0x12345

    def parts(register, value):
        return {f"d{register}": value & 0xffffffff, f"d{register + 1}": (value >> 32) & 0xffffffff}

    return {
        "tc_short_memory": Case((
            ("ld.w d4,[a8+]", "len=2"), ("ld.bu d5,[a8]", "len=2"), ("ld.h d6,[a8]", "len=2"),
            ("st.w [a8+],d4", "len=2"), ("st.b [a8+],d5", "len=2"), ("st.h [a8],d6", "len=2"),
        ), (Run({"a8": RAM}, ("d4", "d5", "d6", "a8"), {RAM: bytes(range(32))}),)),
        "tc_pid": Case((
            ("ld.w d4,[a8]0", "op=19"), ("ld.w d5,[a8]4", "op=19"), ("ld.w d6,[a8]8", "op=19"),
            "mul.q d7,d4,d5,#1", "madds.q d9,d7,d5,d6,#1", "madd.q d10,d9,d4l,d5l,#1",
            "msub.q d11,d10,d6l,d4l,#1", "sha d11,d11,#-16", "sat.h d2,d11", ("st.h [a8]12,d2", "op=f9"),
        ), (Run({"a8": RAM}, ("d4", "d5", "d6", "d7", "d9", "d10", "d11", "d2"), {RAM: coefficients},
                manual_registers={"d7": 0x10000000, "d9": 0x08000000, "d10": 0x08000000, "d11": 0x800, "d2": 0x800},
                manual_memory={RAM: coefficients[:12] + bytes.fromhex("00080000")}),),
            ("tricore_q_result",), "Infineon MUL.Q and MADDS.Q retain the full product before selecting the upper word"),
        "tc_saturate": Case((
            "adds d8,d4,d5", "adds.u d9,d6,d5", "subs d10,d7,d5", "subs.u d11,d5,d6", "abss d12,d7",
            ("sat.b d13,d7", "len=4"), ("sat.bu d14,d7", "len=4"), ("sat.h d2,d4", "len=4"), ("sat.hu d3,d6", "len=4"), "ret",
        ), (Run({"d4": 0x7fffffff, "d5": 1, "d6": 0xffffffff, "d7": 0x80000000},
                ("d8", "d9", "d10", "d11", "d12", "d13", "d14", "d2", "d3"), stop="return",
                manual_registers={"d8": 0x7fffffff, "d9": 0xffffffff, "d10": 0x80000000,
                                  "d11": 0, "d12": 0x7fffffff}),),
            manual_reason="Infineon TC1.6.2 ADDS, ADDS.U, SUBS, SUBS.U and ABSS saturate the untruncated result"),
        "tc_pair_memory": Case((
            ("ld.d e4,[a8+]0x8", "op=09"), ("mov d4,#0x7", "len=4"), ("st.d [a8]0x8,e4", "op=89"),
            ("ld.d e6,[a8]0x8", "op=09"), "extr.u d8,d7,d4/d5", "dextr d9,d7,d6,d8",
        ), (Run({"a8": RAM}, ("a8", "d4", "d5", "d6", "d7", "d8", "d9"),
                {RAM: struct.pack("<II", 0x2468ace0, 0x12345608) + bytes(24)}),)),
        "tc_pair_absolute": Case((
            ("ld.d e4,0x2000", "op=85"), ("add d5,#1", "len=2"), ("st.d 0x2008,e4", "op=a5"), "ret",
        ), (Run({}, ("d4", "d5"), {0x2000: struct.pack("<IIQ", 0x3456789a, 0x76543210, 0)}, stop="return"),)),
        "tc_pair_mac": Case((
            "mul e8,d4,d5", "madd e10,e8,d4,d5", "msub e12,e10,d4,d5", "mul.u e6,d4,d5",
            "madd.u e0,e6,d4,d5", "msub.u e2,e0,d4,d5", "ret",
        ), (Run({"d4": 127, "d5": 123}, tuple(f"d{i}" for i in range(14)), stop="return"),
            Run({"d4": 0xffff0000, "d5": 0x12345}, tuple(f"d{i}" for i in range(14)), stop="return",
                manual_registers=(parts(0, product * 2) | parts(2, product) | parts(6, product)
                                  | parts(8, signed_product) | parts(10, signed_product * 2) | parts(12, signed_product)))),
            manual_reason="Infineon extended MUL, MADD and MSUB use the full signed or unsigned product"),
        "tc_division": Case((
            "dvinit d8/d9,d4,d5", "dvstep d8/d9,d8/d9,d5", "dvstep d8/d9,d8/d9,d5",
            "dvstep d8/d9,d8/d9,d5", "dvstep d8/d9,d8/d9,d5", "dvadj d2/d3,d8/d9,d5",
            ("st.d [a8]0x8,e2", "op=89"),
        ), tuple(Run({"d4": dividend & 0xffffffff, "d5": divisor & 0xffffffff, "a8": RAM},
                     ("d2", "d3", "d8", "d9", "PSW"), {RAM: bytes(16)})
                 for dividend, divisor in [(157001, 37), (-157001, 37), (157001, -37), (-157001, -37), (-148, 37)]),
            ("tricore_dvstep",)),
        "tc_divide_setup": Case((
            "dvinit.u d6/d7,d4,d5", "dvinit.b d8/d9,d4,d5", "dvinit.bu d10/d11,d4,d5",
            "dvinit.h d12/d13,d4,d5", "dvinit.hu d14/d15,d4,d5", "dvstep.u d2/d3,d6/d7,d5",
        ), (Run({"d4": 0xffffff8a, "d5": 0x80000001}, tuple(f"d{i}" for i in range(2, 16)),
                manual_registers={"d2": 0xffff8a00, "d3": 0xff, "d6": 0xffffff8a, "d7": 0}),),
            manual_reason="Infineon DVSTEP.U writes E[c] and compares the trial subtraction as an unsigned remainder"),
        "tc_sensor_scale": Case((
            "madd.f d7,d6,d4,d5", "div.f d8,d7,d5", "ftoi d9,d8", "itof d10,d9",
            "mul.f d11,d4,d5", "add.f d12,d11,d6", "sub.f d13,d12,d11", "msub.f d14,d7,d4,d5",
            "cmp.f d2,d12,d7", ("st.w [a8]0x0,d10", "op=59"),
        ), (Run({"d4": 0x40000000, "d5": 0x3f000000, "d6": 0x3e800000, "a8": RAM},
                ("d2", "d7", "d8", "d9", "d10", "d11", "d12", "d13", "d14"), {RAM: bytes(4)}),),
            ("tricore_fmadd", "tricore_fdiv")),
        "tc_conversion_edges": Case((
            "ftoi d8,d4", "ftoiz d9,d4", "ftou d10,d4", "ftouz d11,d4", "utof d12,d5",
            "itof d13,d5", "ftoi d14,d6", "ftouz d15,d7", "updfl d3", "ftoi d2,d4",
        ), (Run({"d12": 0, "d4": 0x40600000, "d5": 0xffffffff, "d6": 0x7f800000,
                 "d7": 0xbf000000, "d3": 0xff02}, ("d8", "d9", "d10", "d11", "d12", "d13", "d14", "d15", "d2", "PSW"),
                manual_registers={"d8": 4, "d9": 3, "d10": 4, "d11": 3, "d12": 0x4f800000,
                                  "d14": 0x7fffffff, "d15": 0, "d2": 3, "PSW": 0x86000000}),),
            manual_reason="Infineon TC1.6.2 FTOI/FTOIZ/FTOU/FTOUZ, ITOF/UTOF and UPDFL; Ghidra omits rounding, flags or unsigned conversions"),
    }


def rh850_audit():
    return {
        "n11_memory": Case((
            ("ld.w -0x8[r6],r7", "len=4"), ("st.w r7,0x4[r6]", "len=4"),
            ("ld.bu -0x5[r6],r8", "len=4"), ("ld.bu 0x2[r6],r9", "len=4"),
            ("ld.hu -0x8[r6],r10", "len=4"), "sld.w 0x4[ep],r11", "sst.w r11,0x8[ep]",
        ), (Run({"r6": RAM + 8, "ep": RAM}, ("r7", "r8", "r9", "r10", "r11"),
                {RAM: bytes.fromhex("a5fe8a1280ff7081") + bytes(range(8, 24))}),)),
        "n11_branch": Case((
            (0, "mov 0x3,r6", "len=2"), (2, "add -0x1,r6", "len=2"),
            (4, f"bne {BASE + 2:#x}", "len=2"), (6, f"br {BASE + 0xa:#x}", "len=2"),
            (8, "mov 0x9,r6", "len=2"), (10, "mov r6,r10", "len=2"),
        ), (Run({}, ("r6", "r10")),)),
        "n11_call": Case((
            (0, f"jarl {BASE + 8:#x},lp", "len=4"), (4, "mov r6,r10", "len=2"),
            (6, f"br {BASE + 0xc:#x}", "len=2"), (8, "mov 0x7,r6", "len=2"),
            (10, "jmp [lp]", "len=2"), (12, "nop", "len=2"),
        ), (Run({}, ("r6", "r10", "lp")),)),
        "n11_frame": Case((
            "prepare {r20,r29,lp},0x2", "mov 0x7,r20", "mov 0x4,r29",
            "dispose 0x2,{r20,r29,lp}", "mov r20,r10", "ld.w -0xc[sp],r11", "ld.w -0x8[sp],r12", "ld.w -0x4[sp],r13",
        ), (Run({"sp": RAM + 32, "r20": 0x11223344, "r29": 0xfedcba98, "lp": 0xaabbccdd},
                ("r20", "r29", "lp", "sp", "r10", "r11", "r12", "r13")),)),
    }


def rh850_extended():
    return {
        "rh_filter": Case((
            ("mov 0x4000,r6", "len=6"), "set1 0x3,0x0[r6]", "sasfe r12", "tst1 0x3,0x0[r6]",
            "sasfe r12", "clr1 0x3,0x0[r6]", "sasfe r12", "not1 0x2,0x1[r6]", "sasfe r12",
            "mulf.s r14,r15,r16", "addf.s r16,r17,r17", "cvtf.sd r17,r18r19", "cvtf.sd r16,r20r21",
            "addf.d r20r21,r18r19,r22r23", "cvtf.ds r22r23,r24", "trncf.sw r24,r10", "st.w r10,0x4[r6]",
        ), (Run({"r14": 0x3f800000, "r15": 0x40000000, "r17": 0x3fc00000},
                ("r6", "r10", "r12", "r16", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "Zf"),
                {RAM: bytes(8)}),), ("float2float", "rh850_float_to_word")),
        "rh_register_bits": Case((
            "set1 r7,[r6]", "sasfe r12", "clr1 r7,[r6]", "sasfe r12", "not1 r7,[r6]",
            "sasfe r12", "tst1 r6,[r7]", "sasfe r12", "cmove r7,r6,r10",
        ), (Run({"r6": RAM, "r7": 0xb}, ("r10", "r12", "Zf"), {RAM: bytes(1)},
                manual_registers={"r10": RAM, "r12": 0b1010, "Zf": 0}, manual_memory={RAM: b"\x08"}),),
            manual_reason="Renesas V850E2M pp. 145, 163 and 175 use reg2[2:0] as the bit index; Ghidra does not mask it"),
        "rh_products": Case((
            "mul r6,r7,r8", "mulu 0x110,r9,r10", "mul -0x35,r11,r12", "mulu r6,r13,r14",
            "mac r6,r9,r20r21,r22r23", "macu r6,r7,r22r23,r24r25", "mov r24,r10", "jmp [lp]",
        ), (Run({"r6": 0xfffffffe, "r7": 7, "r9": 0x100000, "r11": 0xc0fff0, "r13": 0x80000,
                 "r20": 9, "r21": 7}, tuple(f"r{i}" for i in (7, 8, 9, 10, 11, 12, 13, 14, 22, 23, 24, 25)),
                stop="return"),)),
        "rh_divide": Case(("div r6,r7,r8", "divu r6,r9,r10", "divq r6,r11,r12", "divqu r6,r13,r14"),
            (Run({"r6": 7, "r7": 0xffffffaf, "r9": 0x80000000, "r11": 0xffffffaf, "r13": 0x80000000},
                 ("r7", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "OVf", "Sf", "Zf")),)),
        "rh_swap": Case(("bsw r7,r8", "bsh r7,r9", "hsw r7,r10", "hsh r7,r11",
                         "sxb r12", "sxh r13", "zxb r14", "zxh r15", "jmp [lp]"),
            (Run({"r7": 0xaa00f184, "r12": 0x1234ff80, "r13": 0x1234ff80, "r14": 0x1234ff80, "r15": 0x1234ff80},
                 ("r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "Sf", "Zf", "CYf"), stop="return",
                 manual_registers={"r8": 0x84f100aa, "r9": 0x00aa84f1, "r10": 0xf184aa00}),),
            manual_reason="Renesas V850E2M pp. 78–80 and 105–107 define the byte and halfword lane permutations"),
        "rh_float": Case((
            "cvtf.ws r6,r7", "cvtf.wd r6,r8r9", "cvtf.sw r7,r10", "trncf.dw r8r9,r12",
            "maddf.s r7,r14,r15,r17", "msubf.s r7,r14,r15,r18", "negf.s r18,r19", "absf.s r19,r20",
            "sqrtf.s r20,r21", "subf.s r15,r18,r24", "divf.s r14,r24,r25",
            "cvtf.sd r25,r26r27", "subf.d r8r9,r26r27,r28r29", "mulf.d r8r9,r28r29,r22r23",
        ), (Run({"r6": 6, "r14": 0x40000000, "r15": 0x40800000},
                ("r7", "r8", "r9", "r10", "r12", "r17", "r18", "r19", "r20", "r21", "r22", "r23", "r24", "r25", "FPSR")),)),
    }


def hcs12_programs():
    return {
        "hcs_sample": Case((
            "LDAA #0x01", "LDAB #0x80", "LDY #0x0002", "EMUL", "LDX #0x0007", "IDIV",
            "ADDD #0x0030", "STD 0x80", "LDAA #0x00", "LDAB #0x00", "LDD 0x80", "RTS",
        ), (Run({"SP": 0x3f00}, ("A", "B", "D", "IX", "IY", "CCR"), {0x80: bytes(2)}, stop="return"),), ("return",)),
        "hcs_indexed": Case(("LDX #0x0120", "LDY #0x0129", "LDAA 3,IX", "LDAB -2,IY",
                             "STD 0x80", "ADDA 0,IY", "ADDB 1,IX", "RTS"),
            (Run({"SP": 0x3f00}, ("A", "B", "D", "IX", "IY", "CCR"),
                 {0x0120: bytes(range(12)), 0x80: bytes(2)}, stop="return"),), ("return",)),
        "hcs_extended_divide": Case(("LDAA #0x12", "LDAB #0x34", "MUL", "STD 0x80",
                                    "LDY #0x0001", "LDD #0x0100", "LDX #0x0011",
                                    "EDIV", "STY 0x82", "STD 0x84", "RTS"),
            (Run({"SP": 0x3f00}, ("D", "IX", "IY", "CCR"), {0x80: bytes(6)}, stop="return"),), ("return",)),
        "hcs_interp": Case(("TBL 0,IX", "STAA 0x80", "ETBL 0,IY", "STD 0x82"),
            (Run({"SP": 0x3f00, "IX": 0x92, "IY": 0xa0, "B": 0x80}, ("D", "CCR"),
                 {0x80: bytes(4), 0x92: b"\x2c\x50", 0xa0: bytes.fromhex("ff38012c")},
                 manual_registers={"D": 50, "CCR": 0},
                 manual_memory={0x80: bytes.fromhex("3e000032"), 0x92: b"\x2c\x50", 0xa0: bytes.fromhex("ff38012c")},
                 oracle_error="Unimplemented CALLOTHER pcodeop (TableLookupAndInterpolate)"),),
            manual_reason="NXP S12CPU15UG ETBL and TBL interpolate adjacent entries with B/256"),
        "hcs_far_fixed": Case((
            (0, "CALL 0x1008,0x03", "len=4"), (4, "STAA 0x80", "len=2"),
            (6, "BRA 0x100c", "len=2"), (8, "ADDA #0x02", "len=2"),
            (10, "RTC", "len=1"), (11, "NOP", "len=1"), (12, "LDAB 0x80", "len=2"),
        ), (Run({"SP": 0x3f00, "PPAGE": 0x0f, "A": 3},
                ("A", "B", "PPAGE", "SP", "CCR"), {0x80: b"\0"}),)),
    }


def manual_programs():
    def sequence(*pairs):
        offset = 0
        rows = []
        for raw, asm in pairs:
            rows.append((offset, raw, asm))
            offset += len(bytes.fromhex(raw))
        return tuple(rows)

    return {
        "rh850": {
            "rh_compare_double_divide": ManualCase(sequence(
                ("ef8f2424", "cmpf.s OLT,r17,r15,2"),
                ("ef8f260c", "cmpf.s UN,r17,r15,3"),
                ("e8a77eb4", "divf.d r8r9,r20r21,r22r23"),
            ), Case((), (Run({"r15": 0x40800000, "r17": 0x40000000,
                              "r9": 0x40000000, "r21": 0x40140000}, (),
                            manual_registers={"fpsr": 1 << 26, "r22": 0, "r23": 0x40040000}),
                          Run({"r15": 0x40800000, "r17": 0x7fc00000,
                               "r9": 0x40000000, "r21": 0x40140000}, (),
                              manual_registers={"fpsr": 1 << 27, "r22": 0, "r23": 0x40040000}),
                          Run({"r15": 0x40800000, "r17": 0x7f800001,
                               "r9": 0x40000000, "r21": 0x40140000}, (),
                              manual_registers={"fpsr": (1 << 27) | (1 << 4), "r22": 0, "r23": 0x40040000})),
                             manual_reason="Renesas V850E2M pp. 343–344, 364 and 422"))
        },
        "hcs12": {
            "hcs_banked_hex": ManualCase((
                *sequence(("8602", "ldaa #2"), ("5a30", "staa 0x30"), ("b68020", "ldaa 0x8020"),
                          ("4a800003", "call 0x8000,3"), ("5a80", "staa 0x80"), ("3d", "rts")),
                (0x38000 - BASE, "bb8020", "adda 0x8020"),
                (0x38003 - BASE, "0a", "rtc"),
            ), Case((), (Run({"sp": 0x3f00}, (), {0x28020: b"\x10", 0x38020: b"\x21", 0x80: b"\0"},
                             manual_registers={"a": 0x31, "d": 0x3100, "ppage": 2, "sp": 0x3f02},
                             manual_memory={0x80: b"\x31"}),),
                   manual_reason="NXP S12CPU15UG CALL and RTC, extended ADD and PPAGE window"), "hex",
                (("ppage", 0x28020, "read"),)),
        },
        "c166": {
            "c166_paged_filter": ManualCase(sequence(
                ("e6001000", "mov dpp0,#16"), ("e6f12000", "mov r1,#0x20"), ("d7400200", "extp #2,#1"),
                ("f2f42000", "mov r4,0x20"), ("f2f52000", "mov r5,0x20"), ("d7000800", "exts #8,#1"),
                ("a861", "mov r6,[r1]"), ("e1a8", "movb rl4,#10"), ("1b56", "mulu r5,r6"),
                ("e077", "mov r7,#7"), ("5b77", "divu r7"), ("f6f42200", "mov 0x22,r4"),
                ("cb00", "ret"),
            ), Case((), (Run({"sp": 0xfc00}, (),
                             {0x8020: bytes.fromhex("3412"), 0x40020: bytes.fromhex("1e000000"), 0x80020: bytes.fromhex("0b00")},
                             manual_registers={"r4": 0x120a, "r5": 30, "r6": 11, "r7": 7,
                                               "mdl": 47, "mdh": 1, "ext_count": 0, "sp": 0xfc02},
                             manual_memory={0x40020: bytes.fromhex("1e000a12")}),), ("return",),
                   "Infineon C166 v2.0 MOV/MOVB, EXTP/EXTS, MULU and DIVU"), "srec",
                (("extp", 0x8020, "read"), ("dpp0", 0x40020, "read"), ("dpp0", 0x40022, "write"))),
            "c166_calls": ManualCase(sequence(
                ("ca000c10", "calla cc_uc,0x100c"), ("bb05", "callr 0x1010"), ("da001410", "calls 0x1014"),
                ("0d06", "jmpr cc_uc,0x1018"), ("e034", "mov r4,#3"), ("cb00", "ret"),
                ("e054", "mov r4,#5"), ("cb00", "ret"), ("e074", "mov r4,#7"), ("db00", "rets"),
                ("cc00", "nop"),
            ), Case((), (Run({"sp": 0xfc00}, (), manual_registers={"r4": 7, "sp": 0xfc00, "csp": 0}),),
                   manual_reason="Infineon C166 v2.0 CALLA, CALLR, CALLS, JMPR, RET and RETS")),
            "c166_signed_divide": ManualCase(sequence(
                ("0b56", "mul r5,r6"), ("4b77", "div r7"), ("cb00", "ret"),
            ), Case((), (Run({"r4": 42, "r5": 0xffca, "r6": 7, "r7": 11}, (),
                             manual_registers={"mdl": 0xffde, "mdh": 0xfffc, "mdc": 0x10, "psw": 1}),),
                   manual_reason="Infineon C166 v2.0 MUL pp. 101–102 and DIV p. 72")),
            "c166_context_and_reti": ManualCase(sequence(
                ("e60800fa", "mov cp,#0xfa00"), ("cc00", "nop"), ("f084", "mov r8,r4"),
                ("f6f84000", "mov 0x40,r8"), ("e60800fc", "mov cp,#0xfc00"), ("cc00", "nop"), ("fb88", "reti"),
            ), Case((), (Run({"sp": 0xfd00, "r4": 0x1234}, (),
                             {0xfa08: bytes.fromhex("efbe"), 0xfd00: bytes.fromhex("004012001009"), 0x40: bytes(2)},
                             manual_registers={"r4": 0x1234, "cp": 0xfc00, "sp": 0xfd06,
                                               "csp": 0x12, "psw": 0x910, "ip": 0x4000},
                             manual_memory={0x40: bytes.fromhex("efbe")}),),
                   manual_reason="Infineon C167CR CP and segmented interrupt frame, and C166 v2.0 RETI")),
        },
        "rx": {
            "rx_indirect_call": ManualCase(sequence(
                ("fb520c100000", "mov.l #0x100c,r5"), ("7f15", "jsr r5"), ("2e07", "bra.b 0x100f"),
                ("03", "nop"), ("03", "nop"), ("6671", "mov.l #7,r1"), ("02", "rts"), ("03", "nop"),
            ), Case((), (Run({"r0": 0x70000000}, (),
                             manual_registers={"r0": 0x70000000, "r1": 7, "r5": 0x100c}),),
                   manual_reason="Renesas RXv3 JSR and RTS")),
            "rx_sample_and_frame": ManualCase(sequence(
                ("6631", "mov.l #3,r1"), ("fb2240000000", "mov.l #0x40,r2"), ("6221", "add #2,r1"),
                ("390a00", "bsr.w 0x1014"), ("e72101", "mov.l r1,4[r2]"), ("2e11", "bra.b 0x1021"),
                ("03", "nop"), ("03", "nop"), ("6e25", "pushm r2-r5"), ("6603", "mov.l #0,r3"),
                ("6f25", "popm r2-r5"), ("6e25", "pushm r2-r5"), ("6040", "sub #4,r0"),
                ("3f2505", "rtsd #20,r2-r5"),
                ("03", "nop"),
            ), Case((), (Run({"r0": 0x70000000, "r3": 0x11223344, "r4": 0x55667788, "r5": 0x12345678}, (),
                             {0x40: bytes(8)},
                             manual_registers={"r1": 5, "r2": 0x40, "r3": 0x11223344, "r4": 0x55667788,
                                               "r5": 0x12345678, "r0": 0x70000000},
                             manual_memory={0x40: bytes.fromhex("0000000005000000")}),),
                   manual_reason="Renesas RXv3 MOV, ADD, BSR, PUSHM/POPM and RTSD")),
            "rx_product_and_sensor": ManualCase(sequence(
                ("4f32", "mul r3,r2"), ("fc1b42", "emul r4,r2"), ("fc2352", "div r5,r2"),
                ("fc2767", "divu r6,r7"), ("fc4728", "itof r2,r8"),
                ("fd72280000803f", "fadd #1.0,r8"), ("fc8fd8", "fmul r13,r8"),
                ("fc83c8", "fsub r12,r8"), ("fc93b8", "fdiv r11,r8"), ("fc9781", "ftoi r8,r1"), ("02", "rts"),
            ), Case((), (Run({"r2": 7, "r3": 3, "r4": 0xfffffffc, "r5": 3, "r6": 7, "r7": 0x80000000,
                              "r11": 0x40000000, "r12": 0x3f800000, "r13": 0x40000000}, (),
                             manual_registers={"r1": 0xffffffe5, "r2": 0xffffffe4, "r3": 0xffffffff,
                                               "r7": 306783378, "r8": 0xc1dc0000, "psw": 4, "fpsw": 0x40000140}),),
                   manual_reason="Renesas RXv3 MUL/EMUL, signed and unsigned division, and single-precision conversions")),
            "rx_float_status": ManualCase(sequence(
                ("fc4734", "itof r3,r4"), ("fc9781", "ftoi r8,r1"), ("02", "rts"),
            ), Case((), (Run({"r3": 16777217, "r8": 0x7fc00000, "fpsw": 0x102}, (),
                             manual_registers={"r4": 0x4b800001, "r1": 0x7fffffff, "fpsw": 0xc4000106}),
                          Run({"r3": 16777217, "r8": 1, "r1": 37, "fpsw": 1}, (),
                              manual_registers={"r4": 0x4b800000, "r1": 37, "fpsw": 0x40000081})),
                   ("rx_itof", "rx_ftoi"),
                   "Renesas RXv3 FPSW pp. 23–25, FTOI pp. 120–122 and ITOF pp. 127–128"), "elf"),
        },
    }


def assignments(row, key, value):
    return {key(k): value(v) for k, v in (item.split("=", 1) for item in row.split(",") if item)}


def ghidra_build(headless, java_home, directory, language, cases):
    directory.mkdir()
    scripts = directory / "scripts"
    scripts.mkdir()
    shutil.copy(Path(__file__).with_name("AssembleO2.java"), scripts)
    blank = directory / "empty.bin"
    blank.write_bytes(bytes(512))
    for name, case in cases.items():
        case.write(directory / f"{name}.plan")
    command = [str(headless), str(directory), "o2", "-import", str(blank), "-processor", language,
               "-loader", "BinaryLoader", "-loader-baseAddr", hex(BASE), "-noanalysis", "-max-cpu", "2",
               "-scriptPath", str(scripts), "-postScript", "AssembleO2.java", str(directory)]
    env = dict(os.environ, GHIDRA_HEADLESS_JAVA_OPTIONS=f"-Duser.home={directory}")
    if java_home:
        env["JAVA_HOME"] = str(java_home)
    proc = subprocess.run(command, env=env, cwd=directory, text=True, capture_output=True, timeout=120)
    prefix = "AssembleO2.java> O2"
    matches = [("O2" + line.split(prefix, 1)[1]).split(" (GhidraScript)", 1)[0].split("\t")
               for line in proc.stdout.splitlines() if prefix in line]
    if proc.returncode or not any(row[0] == "O2VERSION" for row in matches):
        raise RuntimeError("\n".join((proc.stdout + proc.stderr).splitlines()[-45:]))
    instructions = {name: {} for name in cases}
    runs = {}
    hashes = {}
    errors = []
    for marker, *row in matches:
        if marker == "O2VERSION":
            print(f"Ghidra {row[0]} {language}", flush=True)
        elif marker == "O2INSN":
            name, address, raw, mnemonic, display = row
            instructions[name][int(address.rsplit(":", 1)[-1], 16)] = (raw, mnemonic, display)
        elif marker == "O2SHA":
            name, sha = row
            assert hashlib.sha256((directory / f"{name}.bin").read_bytes()).hexdigest() == sha
            assert len(instructions[name]) == len(cases[name].instructions), (name, instructions[name])
            hashes[name] = sha
            print(f"  {name} SHA-256 {sha}")
        elif marker == "O2RUN":
            name, index, steps, pc, regs, memory, _ = row
            runs[name, int(index)] = (int(steps), int(pc.rsplit(":", 1)[-1], 16),
                                      assignments(regs, str, lambda v: int(v, 16)),
                                      assignments(memory, lambda k: int(k, 16), bytes.fromhex))
        elif marker == "O2ERROR":
            scope, message = row
            name, bracket, index = scope.partition("[")
            if bracket:
                index = int(index.removesuffix("]"))
                expected = cases[name].runs[index]
                if expected.oracle_error and expected.oracle_error in message:
                    assert set(expected.observe) <= expected.manual_registers.keys()
                    assert expected.memory.keys() <= expected.manual_memory.keys()
                    runs[name, index] = (0, 0, {}, {})
                    print(f"  {name}[{index}] Ghidra emulator stopped: {message}")
                    continue
            errors.append(f"Ghidra {' '.join(row)}")
    return instructions, runs, hashes, errors


def hoz_reg(name, architecture):
    lower = name.lower()
    if architecture == "rh850":
        return {"sp": "r3", "gp": "r4", "tp": "r5", "ep": "r30", "lp": "r31"}.get(lower, lower)
    if architecture == "hcs12":
        return {"ix": "x", "iy": "y"}.get(lower, lower)
    return lower


def hoz_mnemonic(mnemonic, architecture):
    if architecture == "rh850":
        for mnemonic_stem in ("sasf", "cmov"):
            if mnemonic.startswith(mnemonic_stem):
                return mnemonic_stem
    return mnemonic


def encode_manual(directory, name, manual):
    def hex_record(address, kind, data):
        fields = struct.pack(">BHB", len(data), address, kind) + data
        return ":" + (fields + bytes([-sum(fields) & 0xff])).hex()

    def s_record(kind, address, data):
        fields = bytes([len(data) + 5]) + address.to_bytes(4, "big") + data
        return f"S{kind}" + (fields + bytes([~sum(fields) & 0xff])).hex()

    instructions = {}
    contents = []
    end = 0
    for offset, raw, assembly in manual.rows:
        address = BASE + offset
        data = bytes.fromhex(raw)
        assert offset >= end
        if manual.suffix == "hex":
            contents.extend((hex_record(0, 4, (address >> 16).to_bytes(2, "big")),
                             hex_record(address & 0xffff, 0, data)))
        elif manual.suffix == "srec":
            contents.append(s_record(3, address, data))
        else:
            assert offset == end
            contents.append(data)
        end = offset + len(data)
        instructions[address] = (raw, assembly.split()[0], assembly)
    fixture = directory / f"{name}.{manual.suffix}"
    if manual.suffix == "hex":
        contents.extend((hex_record(0, 5, BASE.to_bytes(4, "big")), hex_record(0, 1, b"")))
    elif manual.suffix == "srec":
        contents.append(s_record(7, BASE, b""))
    if manual.suffix == "elf":
        text = b"".join(contents)
        ident = b"\x7fELF\x01\x01\x01" + bytes(9)
        header = ident + struct.pack("<HHIIIIIHHHHHH", 2, 173, 1, BASE, 52, 0, 0, 52, 32, 1, 40, 0, 0)
        load = struct.pack("<IIIIIIII", 1, 0x100, BASE, BASE, len(text), len(text), 5, 0x100)
        fixture.write_bytes((header + load).ljust(0x100, b"\0") + text)
    elif manual.suffix == "bin":
        fixture.write_bytes(b"".join(contents))
    else:
        fixture.write_text("\n".join(contents) + "\n")
    print(f"  {name} SHA-256 {hashlib.sha256(fixture.read_bytes()).hexdigest()}")
    return fixture, instructions


def compare(binary, fixture, architecture, endian, name, case, instructions, runs, xrefs=()):
    directory = fixture.parent
    launch = ["--output-dir", str(directory)]
    if fixture.suffix != ".elf":
        launch.extend(("--raw", f"{architecture}:{BASE:#x}:{endian}"))
    launch.extend(("--", str(fixture)))
    calls = [("zeus_list", {"kind": "instructions", "page": {"limit": 64}})]
    for run, _ in runs:
        calls.append(("zeus_emulate", {
            "location": hex(BASE + run.entry), "max_steps": 4096,
            "registers": {hoz_reg(k, architecture): v for k, v in run.seed.items()},
            "memory": [{"address": hex(addr), "hex": data.hex()} for addr, data in run.memory.items()],
            "write_page": {"limit": 64},
        }))
    calls.append(("zeus_decompile_ssa", {"location": hex(BASE)}))
    if xrefs:
        calls.append(("zeus_ecu", {"action": "sda_resolve"}))
    replies = O1["mcp"](binary, f"O2 {architecture} {name}", launch, calls)
    assembly = O1["unwrap"](replies[0])
    actual = {int(row["location"]["address"], 16): (row["bytes_hex"], row["mnemonic"])
              for row in assembly["items"]}
    issues = []
    if assembly["artifact"]["sha256"] != hashlib.sha256(fixture.read_bytes()).hexdigest():
        issues.append("HoZ opened a different artifact")
    for addr in actual.keys() - instructions.keys():
        issues.append(f"{addr:#x}: unexpected HoZ instruction {actual[addr]}")
    for addr, (raw, mnemonic, display) in instructions.items():
        observed = actual.get(addr)
        if not observed or bytes.fromhex(observed[0]) != bytes.fromhex(raw) or observed[1].lower() != hoz_mnemonic(mnemonic, architecture):
            issues.append(f"{addr:#x}: expected {raw} {display}, HoZ {observed}")
    for index, ((run, (_, _, regs, memory)), reply) in enumerate(zip(runs, replies[1:1 + len(runs)], strict=True)):
        if reply.get("isError"):
            issues.append(f"run {index}: {reply['content'][0]['text']}")
            continue
        result = O1["unwrap"](reply)
        if result["unlifted_steps"] or not (isinstance(result["stop_reason"], dict)
                                             and "Returned" in result["stop_reason"]):
            issues.append(f"run {index}: HoZ stopped with {result['stop_reason']} and "
                          f"{result['unlifted_steps']} unlifted steps")
        for reg, expected in (regs | run.manual_registers).items():
            flag_bits = {"Zf": 0, "Sf": 1, "OVf": 2, "CYf": 3, "SATf": 4}
            if architecture == "rh850" and reg in flag_bits:
                value = (result["registers"].get("psw", 0) >> flag_bits[reg]) & 1
            else:
                value = result["registers"].get(hoz_reg(reg, architecture), 0)
            if value != expected:
                oracle = "manual" if reg in run.manual_registers else "Ghidra"
                issues.append(f"run {index}: {reg} HoZ {value:#x}, {oracle} {expected:#x}")
        ranges = result["written_ranges"]
        if ranges.get("next_offset") is not None or any(row["truncated"] for row in ranges["items"]):
            issues.append(f"run {index}: incomplete memory-write evidence")
        written = {int(row["address"], 16) + i: byte for row in ranges["items"]
                   for i, byte in enumerate(bytes.fromhex(row["hex"]))}
        for addr, expected in (memory | run.manual_memory).items():
            observed = bytes(written.get(addr + i, byte) for i, byte in enumerate(run.memory[addr]))
            if observed != expected:
                oracle = "manual" if addr in run.manual_memory else "Ghidra"
                issues.append(f"run {index}: memory {addr:#x} HoZ {observed.hex()}, {oracle} {expected.hex()}")
    decomp = replies[1 + len(runs)]
    if decomp.get("isError"):
        issues.append(f"SSA: {decomp['content'][0]['text']}")
    else:
        lines = O1["unwrap"](decomp)["lines"]
        listing = "\n".join(line["text"] for line in lines)
        if not listing or "unlifted" in listing.lower():
            issues.append(f"SSA is empty or contains unlifted instructions: {listing}")
        for fragment in case.decompile:
            if fragment not in listing:
                issues.append(f"SSA listing lacks {fragment!r}: {listing}")
    if xrefs:
        observed = {(xref["base_register"], xref["target_va"], xref["access_kind"])
                    for xref in O1["unwrap"](replies[-1])["xrefs"]}
        for xref in xrefs:
            if xref not in observed:
                issues.append(f"SDA is missing {xref}, observed {sorted(observed)}")
    return issues


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zeus", type=Path, default=ROOT / "target/release/zeus-headless")
    parser.add_argument("--ghidra-headless", type=Path, required=True)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--isa", choices=(*ORACLES, *MANUAL_ONLY), action="append")
    parser.add_argument("--oracle-only", action="store_true")
    args = parser.parse_args()
    cases_by_arch = {"tricore": tricore_audit() | tricore_dsp(), "rh850": rh850_audit() | rh850_extended(),
                     "hcs12": hcs12_programs()}
    manual_by_arch = manual_programs()
    errors = []
    counts = {}
    with tempfile.TemporaryDirectory(prefix="hoz-o2-") as tmp:
        for architecture in args.isa or (*ORACLES, *MANUAL_ONLY):
            directory = Path(tmp).resolve() / architecture
            fixtures = []
            if architecture in ORACLES:
                cases = cases_by_arch[architecture]
                language, endian = ORACLES[architecture]
                instructions, runs, hashes, oracle_errors = ghidra_build(
                    args.ghidra_headless.resolve(), args.java_home, directory, language, cases)
                errors.extend(oracle_errors)
                for name, case in cases.items():
                    if name in hashes:
                        case_runs = [(run, runs[name, i]) for i, run in enumerate(case.runs) if (name, i) in runs]
                        if len(case_runs) != len(case.runs):
                            errors.append(f"{architecture}/{name}: missing Ghidra execution evidence")
                        fixtures.append((name, directory / f"{name}.bin", case, instructions[name], case_runs, ()))
                    else:
                        errors.append(f"{architecture}/{name}: missing Ghidra assembly evidence")
            else:
                endian = MANUAL_ONLY[architecture]
                directory.mkdir()
            for name, manual in manual_by_arch.get(architecture, {}).items():
                fixture, manual_insns = encode_manual(directory, name, manual)
                case_runs = [(run, (0, 0, {}, {})) for run in manual.case.runs]
                fixtures.append((name, fixture, manual.case, manual_insns, case_runs, manual.xrefs))
            for name, fixture, case, instructions, case_runs, xrefs in fixtures:
                if args.oracle_only:
                    for addr, (raw, _, display) in instructions.items():
                        print(f"  {addr:#x} {raw} {display}")
                    print(f"  {name} execution {case_runs}")
                    continue
                issues = compare(args.zeus.resolve(), fixture, architecture, endian, name,
                                 case, instructions, case_runs, xrefs)
                if issues:
                    errors.extend(f"{architecture}/{name}: {issue}" for issue in issues)
                else:
                    manual = sum(len(run.manual_registers) + len(run.manual_memory) for run, _ in case_runs)
                    print(f"  {name} matched {len(instructions)} instructions and {len(case_runs)} execution vectors"
                          + (f" ({manual} manual checks)" if manual else ""))
                    if manual:
                        assert case.manual_reason
                        print(f"    {case.manual_reason}")
                    passed = counts.setdefault(architecture, [0, 0, 0, 0, 0])
                    passed[0] += 1
                    passed[1] += len(instructions)
                    for run, (instructions_executed, _, _, _) in case_runs:
                        category = 4 if not instructions_executed else 3 if run.manual_registers or run.manual_memory else 2
                        passed[category] += 1
    for architecture, (fixtures, instructions, direct, mixed, manual) in counts.items():
        print(f"  {architecture}: {fixtures} fixtures, {instructions} instructions, "
              f"{direct} Ghidra, {mixed} mixed and {manual} manual execution vectors")
    if errors:
        raise SystemExit("\n".join(errors))


if __name__ == "__main__":
    main()
