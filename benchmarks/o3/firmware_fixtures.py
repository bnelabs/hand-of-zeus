"""Independent synthetic firmware images and their expected calibration data."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
import random
import runpy
import struct

ROOT = Path(__file__).resolve().parents[2]
O2 = runpy.run_path(str(ROOT / "benchmarks/o2/verify_o2_automotive_isas.py"))
O1 = O2["O1"]
BASE = 0x80000000
THUMB_BASE = 0x101000
DATA = BASE + 0x1000
X = BASE + 0x1100
Y = BASE + 0x1280
GRID = BASE + 0x1400
CUBOID = BASE + 0x1800
CUBE_GRID = BASE + 0x1600
CUBE_AXES = [BASE + 0x1500, BASE + 0x1540, BASE + 0x1580]
DEM = BASE + 0x1a00
NVM = BASE + 0x1b00
DCM = BASE + 0x1d00
ROM = BASE + 0x1f00
RAM = 0x70000100
OVC = 0x90000120
TC_HELPER = BASE + 0x100
TC_CUBE_HELPER = BASE + 0x140
TC_DTC_HANDLER = BASE + 0x180
THUMB_HELPER = THUMB_BASE + 0x80
THUMB_GRID = THUMB_BASE + 0x380
THUMB_CURVE = THUMB_BASE + 0x480
DTC_CODES = [0x030000, 0x511203, 0xC13708]


def torque(x, y):
    return 5.0 + 1.25 * x + 3.0 * y


def tricore_program():
    return O2["Case"]((
        "movh.a a0,#0xa000", "lea a0,[a0]0x1000", "call 0x1040",
        "movh.a a0,#0xa000", "lea a0,[a0]0x1000", "call 0x10a0",
        "ret",
        (0x40, "lea a4,[a0]0x100", "op=d9"),
        ("lea a5,[a0]0x280", "op=d9"), ("lea a6,[a0]0x400", "op=d9"),
        "mov d4,#5", "mov d5,#4", "call 0x1100", "ret",
        (0xa0, "lea a4,[a0]0x500", "op=d9"), ("lea a5,[a0]0x540", "op=d9"),
        ("lea a6,[a0]0x580", "op=d9"), ("lea a7,[a0]0x600", "op=d9"),
        "mov d4,#4", "mov d5,#3", "mov d6,#3", "call 0x1140", "ret",
        (0x100, "ld.w d15,[a4]0x0", ""), "jz d15,0x1138",
        "ld.w d15,[a5]0x2", "jz d15,0x1138",
        "ld.w d2,[a6]0x0", "ld.w d3,[a6]0x4",
        "ld.w d5,[a6]0x14", "ld.w d6,[a6]0x18",
        "add.f d2,d2,d3", "add.f d5,d5,d6", "add.f d2,d2,d5",
        "movh d7,#0x3e80", "mul.f d2,d2,d7", "ret",
        (0x138, "ret", ""),
        (0x140, "ld.h d0,[a4]0x0", ""), "ld.h d1,[a5]0x0", "ld.h d3,[a6]0x0",
        "ld.h d2,[a7]0x0", "mov d15,d6", "jz d15,0x1160",
        "mul d2,d2,d4", ("sh d2,#-1", "op=06"), "ret",
        (0x160, "ret", ""),
        (0x180, "movh.a a0,#0xa000", ""),
        ("lea a0,[a0]0x1a00", "op=d9"), "ld.w d2,[a0]0x4", "ret",
        (0x1a0, "mov d2,#1", ""), "ret",
        (0x1c0, "mov d2,#2", ""), "ret",
    ))


def thumb_program():
    def pointer(reg, address):
        return (f"movw {reg},#0x{address & 0xffff:x}", f"movt {reg},#0x{address >> 16:x}")

    return O2["Case"]((
        "push {lr}", *pointer("r0", THUMB_BASE + 0x280), *pointer("r1", THUMB_BASE + 0x2e0),
        *pointer("r2", THUMB_GRID), "movs r3,#0x5", "bl 0x1080", "pop {pc}",
        (0x80, "cmp r3,#0x0", ""), "beq 0x10a0", "ldrh r0,[r0,#0x0]", "ldrh r1,[r1,#0x2]",
        "muls r0,r1", "ldrh r0,[r2,#0x0]", "ldrh r1,[r2,#0x2]",
        "sxth r0,r0", "sxth r1,r1", "adds r0,r0,r1", "asrs r0,r0,#0x1", "bx lr",
        (0xa0, "bx lr", ""),
    ))


def packed_maps_and_bsw(variant):
    raw = bytearray(b"\xff" * 0x1000)

    def tc(address, data):
        offset = address - DATA
        raw[offset:offset + len(data)] = data

    tc(X, struct.pack("<5f", 800, 1600, 2400, 3600, 6000))
    tc(Y, struct.pack("<H4f", 4, 10.0, 25.0, 60.0, 100.0))
    tc(GRID, struct.pack("<20f", *(torque(x, y) for y in range(4) for x in range(5))))
    for va, data in zip(CUBE_AXES, [(-40, -10, 40, 140), (10, 35, 60), (-20, 0, 40)]):
        tc(va, struct.pack(f"<{len(data)}h", *data))
    tc(CUBE_GRID, struct.pack("<36h", *(-104 + i % 4 + (i // 4 % 3) * 5 + i // 12 * 10 for i in range(36))))
    ints = [-120000, -30000, 60000, 150000, 2, 9, 16, -200000, -100000, 100000]
    grid = [(-800000 + x * 30000 + y * 40000 + z * 250000) for z in range(3) for y in range(3) for x in range(4)]
    tc(CUBOID, struct.pack("<3H46i", 4, 3, 3, *ints, *grid))

    # Distinct damaged tables and unrelated bytes between the valid records.
    rng = random.Random(1249 + variant)
    tc(BASE + 0x1900, rng.randbytes(128))
    fake = struct.pack("<2H8f", 4, 4, 1.0, 5.0, 3.0, float("nan"), 10.0, 9.0, 7.0, 6.0)
    tc(BASE + 0x1980, fake + rng.randbytes(96))
    good_nvm = b"".join(struct.pack("<HHIIBBH", 71 + i, 12 + i, RAM + i * 32,
                                    ROM + i * 32, i + 1, i, 0) for i in range(3))
    tc(NVM, good_nvm)
    tc(BASE + 0x1c00, b"".join(struct.pack("<HHIIBBH", 90 + i, 4096, 0xdead0000 + i, ROM, 2, 0, 0)
                                for i in range(3)))
    tc(DEM, b"".join(struct.pack("<HBBIhh", 31 + i, 0x40, 0, code, 30 + i, -5 - i)
                        for i, code in enumerate(DTC_CODES)))
    tc(DCM, b"".join(struct.pack("<BBBBI", sid, 3, 0, 0, BASE + off)
                        for sid, off in [(0x10, 0x1a0), (0x19, 0x180), (0x22, 0x1c0)]))
    tc(ROM, rng.randbytes(96))
    return bytes(raw)


def build(directory, headless, java_home):
    tc_dir, thumb_dir = (directory / name for name in ["ghidra-tricore", "ghidra-thumb"])
    tc, _, tc_hash, errors = O2["ghidra_build"](headless, java_home, tc_dir, "tricore:LE:32:tc29x",
                                               {"tc": tricore_program()})
    assert not errors, errors
    th, _, th_hash, errors = O2["ghidra_build"](headless, java_home, thumb_dir, "ARM:LE:32:Cortex",
                                               {"thumb": thumb_program()})
    assert not errors, errors

    tc_path = tc_dir / "tc.bin"
    thumb = bytearray(b"\xff" * 0x600)
    th_code = (thumb_dir / "thumb.bin").read_bytes()
    thumb[:len(th_code)] = th_code
    thumb[0x280:0x28a] = struct.pack("<5h", -40, -10, 20, 60, 140)
    thumb[0x2e0:0x2ea] = struct.pack("<H4h", 4, -20, -10, 5, 45)
    thumb[0x380:0x3a8] = struct.pack("<20h", *(-80 + x * 3 + y * 11 for y in range(4) for x in range(5)))
    thumb[0x480:0x49a] = struct.pack("<H12h", 6, -40, -10, 0, 30, 70, 100, -180, -120, -100, -40, 0, 30)
    thumb_path = directory / "sensors.bin"
    thumb_path.write_bytes(thumb)
    print(f"Thumb flash SHA-256 {hashlib.sha256(thumb).hexdigest()}")

    def part(name, filename, base, data, executable=False, writable=False):
        (directory / filename).write_bytes(data)
        return {"name": name, "path": filename, "base": base, "executable": executable, "writable": writable}

    manifest = {
        "cores": [{
            "name": "engine", "architecture": "TriCore", "entry": BASE,
            "partitions": [
                part("PFlash_Code", "code.bin", BASE, tc_path.read_bytes(), executable=True),
                part("CalFlash", "calibration.bin", DATA, packed_maps_and_bsw(0)),
                part("DSPR", "ram.bin", RAM, b"\0" * 128, writable=True),
                part("Overlay RAM", "ovc.bin", OVC, struct.pack("<8f", *(torque(i % 5, i // 5) + 2.0 for i in range(8))), writable=True),
            ],
            "ovc": [{"block": 7, "otar": GRID & 0x0fffffff, "omask": 0x0fffffe0,
                     "rabr": (OVC & 0x0fffffff) | 0x08000000}],
        }]
    }
    manifest_path = directory / "engine.json"
    manifest_path.write_text(json.dumps(manifest))
    print(f"Assembled {len(tc['tc'])} TriCore and {len(th['thumb'])} Thumb instructions")
    return manifest_path, thumb_path, tc["tc"], th["thumb"]


def asap2(directory):
    path = directory / "conversions.a2l"
    path.write_text(f"""
ASAP2_VERSION 1 71
/begin PROJECT Bench "Synthetic independent conversion vectors"
/begin MODULE ECU ""
/begin MOD_COMMON "byte-addressed fixture" BYTE_ORDER MSB_LAST /end MOD_COMMON
/begin COMPU_METHOD Nm "Quarter-count torque and offset" LINEAR "%6.2" "Nm" COEFFS_LINEAR 4 10 /end COMPU_METHOD
/begin COMPU_METHOD Rpm "" IDENTICAL "%6.0" "rpm" /end COMPU_METHOD
/begin COMPU_METHOD Pct "" IDENTICAL "%6.1" "%" /end COMPU_METHOD
/begin COMPU_METHOD Id "" IDENTICAL "%6.2" "mV" /end COMPU_METHOD
/begin COMPU_METHOD Ratio "" RAT_FUNC "%6.3" "V" COEFFS 0 2 1 0 0 1 /end COMPU_METHOD
/begin COMPU_METHOD Nonlinear "" RAT_FUNC "%6.3" "V" COEFFS 0 4 6 0 2 8 /end COMPU_METHOD
/begin COMPU_METHOD Square "" RAT_FUNC "%6.2" "kPa" COEFFS 1 2 1 0 0 1 /end COMPU_METHOD
/begin COMPU_METHOD Mode "" TAB_VERB "%6.0" "" COMPU_TAB_REF Modes /end COMPU_METHOD
/begin COMPU_VTAB Modes "" TAB_VERB 2 0 "Coast" 2 "Drive" DEFAULT_VALUE "Other" /end COMPU_VTAB
/begin COMPU_METHOD Lookup "" TAB_INTP "%6.2" "bar" COMPU_TAB_REF Pressure /end COMPU_METHOD
/begin COMPU_METHOD Exact "" TAB_NOINTP "%6.2" "bar" COMPU_TAB_REF Discrete /end COMPU_METHOD
/begin COMPU_TAB Pressure "" TAB_INTP 3 10 26 0 1 5 11 /end COMPU_TAB
/begin COMPU_TAB Discrete "" TAB_NOINTP 2 0 0 2 25 DEFAULT_VALUE_NUMERIC -1 /end COMPU_TAB
/begin RECORD_LAYOUT ExternalXAxis AXIS_PTS_X 1 FLOAT32_IEEE INDEX_INCR DIRECT /end RECORD_LAYOUT
/begin RECORD_LAYOUT ExternalYAxis NO_AXIS_PTS_X 1 UWORD AXIS_PTS_X 2 FLOAT32_IEEE INDEX_INCR DIRECT /end RECORD_LAYOUT
/begin RECORD_LAYOUT TorqueGrid FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT /end RECORD_LAYOUT
/begin AXIS_PTS Xrpm "" 0x{X:x} NO_INPUT_QUANTITY ExternalXAxis 0 Rpm 5 0 8000 /end AXIS_PTS
/begin AXIS_PTS Yload "" 0x{Y:x} NO_INPUT_QUANTITY ExternalYAxis 0 Pct 4 0 100 /end AXIS_PTS
/begin CHARACTERISTIC TorqueLimit "F32 grid" MAP 0x{GRID:x} TorqueGrid 0 Nm 0 400
  /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY Rpm 5 0 8000 AXIS_PTS_REF Xrpm /end AXIS_DESCR
  /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY Pct 4 0 100 AXIS_PTS_REF Yload /end AXIS_DESCR
/end CHARACTERISTIC
/begin MEASUREMENT TorqueSample "" FLOAT32_IEEE Nm 1 0 0 400 ECU_ADDRESS 0x{GRID:x} /end MEASUREMENT
/begin MEASUREMENT Identity "" SWORD Id 1 0 -100 100 ECU_ADDRESS 0x{RAM:x} /end MEASUREMENT
/begin MEASUREMENT Rational "" UWORD Ratio 1 0 0 20 ECU_ADDRESS 0x{RAM + 2:x} /end MEASUREMENT
/begin MEASUREMENT NonlinearRatio "" FLOAT32_IEEE Nonlinear 1 0 -10 10 ECU_ADDRESS 0x{RAM + 4:x} /end MEASUREMENT
/begin MEASUREMENT Quadratic "" UWORD Square 1 0 0 20 ECU_ADDRESS 0x{RAM + 8:x} /end MEASUREMENT
/begin MEASUREMENT State "" UWORD Mode 1 0 0 10 ECU_ADDRESS 0x{RAM + 10:x} /end MEASUREMENT
/begin MEASUREMENT PressureSample "" UWORD Lookup 1 0 0 100 ECU_ADDRESS 0x{RAM + 12:x} /end MEASUREMENT
/begin MEASUREMENT ExactSample "" UWORD Exact 1 0 -1 25 ECU_ADDRESS 0x{RAM + 14:x} /end MEASUREMENT
/end MODULE
/end PROJECT
""")
    return path
