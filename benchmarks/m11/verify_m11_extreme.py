"""Verify M11 extreme retro, console, embedded, SLEIGH, and bank-switching challenges."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


def lz4_raw_literals(payload: bytes) -> bytes:
    """Encode raw bytes as a valid literal-only LZ4 block."""
    n = len(payload)
    out = bytearray()
    if n < 15:
        out.append(n << 4)
    else:
        out.append(0xF0)
        rem = n - 15
        while rem >= 255:
            out.append(255)
            rem -= 255
        out.append(rem)
    out.extend(payload)
    return bytes(out)


def both_m11(zeus: Path, binary: Path, verify_fn, *, raw_spec: str | None = None, name: str | None = None) -> int:
    label = name or binary.name
    with tempfile.TemporaryDirectory(prefix="hoz-m11-index-") as root:
        index = Path(root) / "fixture.zeusdb"
        idx_cmd = [str(zeus), "index", "--output", str(index)]
        direct_args = []
        if raw_spec is not None:
            idx_cmd.extend(["--raw", raw_spec])
            direct_args.extend(["--raw", raw_spec])
        idx_cmd.append(str(binary))
        direct_args.append(str(binary))
        subprocess.run(idx_cmd, check=True, stdout=subprocess.DEVNULL)

        results = {}
        counts = {}
        for mode, target in (("direct", direct_args), ("indexed", ["--project", str(index)])):
            with mcp([str(zeus), "--mcp", *target]) as (call, _):
                count, texts = verify_fn(call, mode)
                results[mode] = texts
                counts[mode] = count
                print(f"{label} {mode}: {count} checks passed")
        assert results["direct"] == results["indexed"], (
            f"{label} direct vs indexed pseudocode mismatch:\n"
            f"DIRECT:\n{results['direct']}\nINDEXED:\n{results['indexed']}"
        )
        return counts["direct"] + counts["indexed"]


def assert_ssa_and_emu(call, location, ret_reg, expected_ret, *, registers=None, memory=()):
    dec = call("zeus_decompile_ssa", {"location": location, "hir_page": {"limit": 64}})
    text = "\n".join(line["text"] for line in dec["lines"])
    assert "unlifted(" not in text, f"unlifted op in {location}:\n{text}"
    assert text.strip(), f"empty SSA output for {location}"

    args = {
        "location": location,
        "registers": registers or {},
        "memory": [{"address": hex(addr), "hex": data.hex()} for addr, data in memory],
        "max_steps": 50_000,
    }
    emu = call("zeus_emulate", args)
    assert emu["unlifted_steps"] == 0, emu
    assert "Returned" in emu["stop_reason"], (location, emu)
    assert emu["registers"][ret_reg] == expected_ret, (
        location,
        ret_reg,
        hex(emu["registers"].get(ret_reg, 0)),
        hex(expected_ret),
    )
    return text, emu


def verify_ppc32_dol(zeus: Path, out: Path) -> int:
    words = [
        0x3860_0000,  # li r3, 0
        0x38A0_0004,  # li r5, 4
        0x7CA9_03A6,  # mtctr r5
        0x3863_000A,  # addi r3, r3, 10  (loop * 4 = 40)
        0x4200_FFFC,  # bdnz -4
        0x3C80_8000,  # lis r4, 0x8000
        0x3884_4000,  # addi r4, r4, 0x4000
        0x80C4_0000,  # lwz r6, 0(r4)    (= 37)
        0x7C63_3214,  # add r3, r3, r6   (= 77)
        0xE024_0008,  # psq_l f1, 8(r4), 0, 0   (2.0f32, 3.0f32)
        0x1041_082A,  # ps_add f2, f1, f1       (4.0f32, 6.0f32)
        0xF044_0010,  # psq_st f2, 16(r4), 0, 0
        0x80E4_0014,  # lwz r7, 20(r4)   (= 0x40C00000 = 6.0f32 bits)
        0x7C63_3A14,  # add r3, r3, r7   (= 0x40C0004D)
        0x4E80_0020,  # blr
    ]
    dol = bytearray(0x160)
    struct.pack_into(">I", dol, 0x00, 0x100)  # text0 file_off
    struct.pack_into(">I", dol, 0x48, 0x8000_3100)  # text0 VA
    struct.pack_into(">I", dol, 0x90, 0x40)  # text0 size
    struct.pack_into(">I", dol, 0x1C, 0x140)  # data0 file_off
    struct.pack_into(">I", dol, 0x64, 0x8000_4000)  # data0 VA
    struct.pack_into(">I", dol, 0xAC, 0x20)  # data0 size
    struct.pack_into(">I", dol, 0xD8, 0x8000_5000)  # bss VA
    struct.pack_into(">I", dol, 0xDC, 0x40)  # bss size
    struct.pack_into(">I", dol, 0xE0, 0x8000_3100)  # entry
    for i, w in enumerate(words):
        struct.pack_into(">I", dol, 0x100 + i * 4, w)
    struct.pack_into(">IIff", dol, 0x140, 37, 0, 2.0, 3.0)
    path = out / "challenge_ppc32.dol"
    path.write_bytes(dol)
    assert path.stat().st_size < 65_536

    def check(call, _mode):
        ov = call("zeus_overview", {})
        assert ov["architecture"] == "PowerPc32" and ov["endian"] == "big", ov
        text, _ = assert_ssa_and_emu(call, "0x80003100", "r3", 0x40C0_004D)
        return 3, [text]

    return both_m11(zeus, path, check)


def verify_m68k_be(zeus: Path, out: Path) -> int:
    code = bytes([
        0x4E, 0x56, 0xFF, 0xF8,  # link.w a6, #-8
        0x48, 0xE7, 0x30, 0x00,  # movem.l d2-d3, -(a7)
        0x70, 0x00,              # moveq #0, d0
        0x74, 0x03,              # moveq #3, d2
        0x76, 0x05,              # moveq #5, d3
        0xD0, 0x83,              # add.l d3, d0
        0x51, 0xCA, 0xFF, 0xFC,  # dbra d2, -4  (d0 = 20)
        0xC0, 0xFC, 0x00, 0x03,  # mulu.w #3, d0 (d0 = 60)
        0x4C, 0xDF, 0x00, 0x0C,  # movem.l (a7)+, d2-d3
        0x4E, 0x5E,              # unlk a6
        0x4E, 0x75,              # rts
    ])
    path = out / "m68k_cisc.bin"
    path.write_bytes(code)

    def check(call, _mode):
        text, emu = assert_ssa_and_emu(
            call,
            "0x1000",
            "d0",
            60,
            registers={"d2": 0xAAAA_1111, "d3": 0xBBBB_2222},
        )
        assert emu["registers"]["d2"] == 0xAAAA_1111
        assert emu["registers"]["d3"] == 0xBBBB_2222
        return 4, [text]

    return both_m11(zeus, path, check, raw_spec="m68k:0x1000:be")


def verify_superh_be_and_le(zeus: Path, out: Path) -> int:
    sh2_be = bytes([
        0xD1, 0x03,  # mov.l @(0x1010), r1
        0xE0, 0x00,  # mov #0, r0
        0xE2, 0x03,  # mov #3, r2
        0x42, 0x10,  # dt r2
        0x8F, 0xFD,  # bf/s 0x1006
        0x30, 0x1C,  # add r1, r0
        0x00, 0x0B,  # rts
        0x70, 0x05,  # add #5, r0
        0x00, 0x00, 0x00, 0x0A,
    ])
    sh2_path = out / "sh2_be.bin"
    sh2_path.write_bytes(sh2_be)

    sh4_words = [0xE103, 0x415A, 0xF02D, 0xF19D, 0xF010, 0xF002, 0xF03D, 0x005A, 0x000B, 0x0009]
    sh4_le = b"".join(struct.pack("<H", w) for w in sh4_words)
    sh4_path = out / "sh4_le.bin"
    sh4_path.write_bytes(sh4_le)

    total = 0
    total += both_m11(
        zeus,
        sh2_path,
        lambda call, _m: (2, [assert_ssa_and_emu(call, "0x1000", "r0", 35)[0]]),
        raw_spec="sh:0x1000:be",
    )
    total += both_m11(
        zeus,
        sh4_path,
        lambda call, _m: (2, [assert_ssa_and_emu(call, "0x2000", "r0", 16)[0]]),
        raw_spec="sh:0x2000:le",
    )
    return total


def build_gb_header(rom: bytearray, cart_type: int = 0x01) -> None:
    rom[0x104:0x10C] = bytes([0xCE, 0xED, 0x66, 0x66, 0xCC, 0x0D, 0x00, 0x0B])
    rom[0x134:0x13B] = b"HOZM11\0"
    rom[0x147] = cart_type
    s = 0
    for b in rom[0x134:0x14D]:
        s = (s - b - 1) & 0xFF
    rom[0x14D] = s


def verify_gb_mbc1_and_smc(zeus: Path, out: Path) -> int:
    # Challenge 4: MBC1 cross-bank call (`call 0x4000` after MMIO write to 0x2000 = 2)
    gb = bytearray(3 * 0x4000)
    build_gb_header(gb, 0x01)
    gb[0x0100:0x0104] = bytes([0x00, 0xC3, 0x50, 0x01])
    # 0x0150: ld hl, 0x2000; ld a, 2; ld (hl), a; call 0x4000; ret
    gb[0x0150:0x015A] = bytes([0x21, 0x00, 0x20, 0x3E, 0x02, 0x77, 0xCD, 0x00, 0x40, 0xC9])
    # Bank 1 (0x4000): ld a, 11; ret
    gb[0x4000:0x4003] = bytes([0x3E, 0x0B, 0xC9])
    # Bank 2 (0x8000 file): ld a, 55; ret
    gb[0x8000:0x8003] = bytes([0x3E, 0x37, 0xC9])
    gb_path = out / "gb_cross_bank.gb"
    gb_path.write_bytes(gb)

    def check_gb(call, _mode):
        banks = call("zeus_banks", {})
        assert banks["count"] == 2, banks
        assert banks["banks"][0]["active"] is True and banks["banks"][0]["id"] == 1
        assert banks["banks"][0]["controller"] == "gb_mbc1"
        text, _ = assert_ssa_and_emu(call, "0x0150", "a", 55)
        switched = call("zeus_map_bank", {"action": "switch", "id": 2, "virtual_base": "0x4000"})
        assert switched["banks"][1]["active"] is True and switched["banks"][0]["active"] is False
        return 5, [text]

    total = both_m11(zeus, gb_path, check_gb)

    # Challenge 10b: Self-modifying Game Boy ROM writing `ld a, 42; ret` into WRAM 0xC000 & calling it
    smc = bytearray(0x4000)
    build_gb_header(smc, 0x00)
    smc[0x0100:0x0104] = bytes([0x00, 0xC3, 0x50, 0x01])
    # 0x0150:
    #   ld hl, 0xC000 (21 00 C0)
    #   ld a, 0x3E    (3E 3E)
    #   ldi (hl), a   (22)
    #   ld a, 42      (3E 2A)
    #   ldi (hl), a   (22)
    #   ld a, 0xC9    (3E C9)
    #   ld (hl), a    (77)
    #   call 0xC000   (CD 00 C0)
    #   ret           (C9)
    prog = bytes([
        0x21, 0x00, 0xC0,
        0x3E, 0x3E, 0x22,
        0x3E, 0x2A, 0x22,
        0x3E, 0xC9, 0x77,
        0xCD, 0x00, 0xC0,
        0xC9,
    ])
    smc[0x0150:0x0150 + len(prog)] = prog
    smc_path = out / "gb_smc.gb"
    smc_path.write_bytes(smc)

    total += both_m11(
        zeus,
        smc_path,
        lambda call, _m: (2, [assert_ssa_and_emu(call, "0x0150", "a", 42)[0]]),
    )
    return total


def verify_nes_ines(zeus: Path, out: Path) -> int:
    nes = bytearray([0xEA] * (16 + 2 * 0x4000))
    nes[0:16] = b"\x00" * 16
    nes[0:4] = b"NES\x1a"
    nes[4] = 2
    nes[6] = 0x20  # UxROM mapper 2
    nes[16] = 0x0F  # Bank 0 byte 0
    last = 16 + 0x4000
    struct.pack_into("<H", nes, last + 0x3FFC, 0xC000)
    # 0xC000:
    #   ldy #$01; lda ($10),y (0x3001 = 0x05);
    #   sed; clc; adc #$17; cld (BCD 0x05 + 0x17 = 0x22);
    #   clc; adc $8000 (0x22 + 0x0F = 0x31); rts
    nes[last:last + 16] = bytes([
        0xA0, 0x01, 0xB1, 0x10,
        0xF8, 0x18, 0x69, 0x17, 0xD8,
        0x18, 0x6D, 0x00, 0x80,
        0x60, 0xEA, 0xEA,
    ])
    path = out / "challenge_uxrom.nes"
    path.write_bytes(nes)

    def check(call, _mode):
        banks = call("zeus_banks", {})
        assert banks["count"] == 2 and banks["banks"][0]["controller"] == "nes_ux_rom", banks
        text, _ = assert_ssa_and_emu(
            call,
            "0xC000",
            "a",
            0x31,
            memory=[(0x0010, b"\x00\x30"), (0x3001, b"\x05")],
        )
        return 3, [text]

    return both_m11(zeus, path, check)


def verify_nso0_lz4(zeus: Path, out: Path) -> int:
    def arm64_b(delta: int) -> bytes:
        return struct.pack("<I", 0x1400_0000 | (((delta >> 2) & 0x03FF_FFFF)))

    text = bytearray(0x40)
    text[0x00:0x04] = arm64_b(0x28)
    struct.pack_into("<I", text, 0x04, 0x10)
    text[0x10:0x14] = b"MOD0"
    struct.pack_into("<i", text, 0x14, 0x70)  # 0x10 + 0x70 = 0x80
    for i, w in enumerate((0x5280_0260, 0x5280_02E1, 0x0B01_0000, 0xD65F_03C0)):
        struct.pack_into("<I", text, 0x28 + i * 4, w)

    rodata = bytearray(0x120)
    for i, (tag, val) in enumerate(((5, 0xE0), (6, 0x100), (4, 0x160), (10, 0x20), (11, 24), (0, 0))):
        struct.pack_into("<QQ", rodata, i * 16, tag, val)
    rodata[0x60:0x6A] = b"\0nso_calc\0"
    struct.pack_into("<IBBHQQ", rodata, 0x80 + 24, 1, 0x12, 0, 1, 0x28, 16)
    struct.pack_into("<II", rodata, 0xE0, 1, 2)

    ctext = lz4_raw_literals(bytes(text))
    cro = lz4_raw_literals(bytes(rodata))
    text_off = 0x100
    ro_off = text_off + len(ctext)
    nso = bytearray(ro_off + len(cro))
    nso[0:4] = b"NSO0"
    struct.pack_into("<I", nso, 0x0C, 0x03)
    struct.pack_into("<III", nso, 0x10, text_off, 0, len(text))
    struct.pack_into("<III", nso, 0x20, ro_off, 0x80, len(rodata))
    struct.pack_into("<I", nso, 0x3C, 0x40)
    struct.pack_into("<II", nso, 0x60, len(ctext), len(cro))
    nso[text_off:ro_off] = ctext
    nso[ro_off:] = cro

    path = out / "switch_mod0.nso"
    path.write_bytes(nso)

    def check(call, _mode):
        text_out, _ = assert_ssa_and_emu(call, "nso_calc", "x0", 42)
        return 2, [text_out]

    return both_m11(zeus, path, check)


def verify_n64_psx_ps2(zeus: Path, out: Path) -> int:
    # N64 .v64
    n64 = bytearray(0x1020)
    n64[0:4] = bytes([0x80, 0x37, 0x12, 0x40])
    struct.pack_into(">I", n64, 0x08, 0x8000_0400)
    n64[0x20:0x28] = b"HOZM11  "
    struct.pack_into(">IIII", n64, 0x1000, 0x2402_0013, 0x2442_0017, 0x03E0_0008, 0)
    for i in range(0, len(n64), 2):
        n64[i], n64[i + 1] = n64[i + 1], n64[i]
    n64_path = out / "boot.v64"
    n64_path.write_bytes(n64)

    # PSX-EXE
    psx = bytearray(0x840)
    psx[0:8] = b"PS-X EXE"
    struct.pack_into("<I", psx, 0x10, 0x8001_0000)
    struct.pack_into("<I", psx, 0x18, 0x8001_0000)
    struct.pack_into("<I", psx, 0x1C, 0x40)
    struct.pack_into("<IIII", psx, 0x800, 0x2402_001E, 0x2442_000C, 0x03E0_0008, 0)
    psx_path = out / "game.psx"
    psx_path.write_bytes(psx)

    # PS2 ELF overlay
    elf = bytearray(0x400)
    elf[0:7] = b"\x7fELF\x01\x01\x01"
    struct.pack_into("<HHII", elf, 16, 2, 8, 1, 0x0020_0000)
    shoff = 0x200
    struct.pack_into("<IIHHHHHH", elf, 32, shoff, 0, 52, 0, 0, 40, 4, 1)
    shstr = b"\0.shstrtab\0.ovl0\0.ovl1\0"
    elf[0x80:0x80 + len(shstr)] = shstr
    struct.pack_into("<II", elf, 0x100, 0x2402_000B, 0x03E0_0008)
    struct.pack_into("<II", elf, 0x140, 0x2402_0063, 0x03E0_0008)
    shdrs = [
        (1, 3, 0, 0, 0x80, len(shstr)),
        (11, 1, 6, 0x0020_0000, 0x100, 0x20),
        (17, 1, 6, 0x0020_0000, 0x140, 0x20),
    ]
    for idx, vals in enumerate(shdrs, start=1):
        struct.pack_into("<6I", elf, shoff + idx * 40, *vals)
    ovl_path = out / "ps2_overlay.elf"
    ovl_path.write_bytes(elf)

    def check_ovl(call, _mode):
        banks = call("zeus_banks", {})
        assert banks["count"] == 2 and banks["banks"][0]["overlay"] is True, banks
        assert banks["banks"][0]["controller"] == "psx_overlay"
        text, _ = assert_ssa_and_emu(call, "0x00200000", "$v0", 11)
        sw = call("zeus_map_bank", {"action": "switch", "id": 2, "virtual_base": "0x00200000"})
        assert sw["banks"][1]["active"] is True
        return 4, [text]

    total = 0
    total += both_m11(zeus, n64_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "n64_boot", "$v0", 42)[0]]))
    total += both_m11(zeus, psx_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "psx_start", "$v0", 42)[0]]))
    total += both_m11(zeus, ovl_path, check_ovl)
    return total


def verify_wasm_ihex_srec(zeus: Path, out: Path) -> int:
    # Standalone `.wasm`
    body = bytes([0x00, 0x41, 0x80, 0x02, 0x28, 0x02, 0x00, 0x41, 0x07, 0x6A, 0x0B])
    data_seg = bytes([1, 0, 0x41, 0x80, 0x02, 0x0B, 4, 35, 0, 0, 0])
    wasm = bytearray(b"\0asm\x01\0\0\0")
    wasm += bytes([1, 5, 1, 0x60, 0, 1, 0x7F])
    wasm += bytes([3, 2, 1, 0])
    wasm += bytes([7, 11, 1, 7]) + b"compute" + bytes([0, 0])
    wasm += bytes([10, len(body) + 2, 1, len(body)]) + body
    wasm += bytes([11, len(data_seg)]) + data_seg
    wasm_path = out / "module.wasm"
    wasm_path.write_bytes(wasm)

    # Intel HEX (8051)
    def ihex_rec(addr: int, rtype: int, payload: bytes) -> str:
        raw = bytes([len(payload), (addr >> 8) & 0xFF, addr & 0xFF, rtype]) + payload
        csum = ((-sum(raw)) & 0xFF)
        return ":" + (raw + bytes([csum])).hex().upper() + "\n"

    ihex_path = out / "fw.hex"
    ihex_path.write_text(ihex_rec(0x0000, 0, bytes([0x74, 0x13, 0x24, 0x17, 0x22])) + ihex_rec(0, 1, b""))

    # Motorola S-Record (m68k BE)
    def srec_line(kind: str, addr: int, payload: bytes) -> str:
        raw = bytes([2 + len(payload) + 1, (addr >> 8) & 0xFF, addr & 0xFF]) + payload
        csum = (~sum(raw)) & 0xFF
        return f"S{kind}" + (raw + bytes([csum])).hex().upper() + "\n"

    srec_path = out / "boot.srec"
    srec_path.write_text(
        srec_line("0", 0, b"HOZ")
        + srec_line("1", 0x1000, bytes([0x70, 0x0C, 0x06, 0x80, 0x00, 0x00, 0x00, 0x1E, 0x4E, 0x75]))
        + srec_line("9", 0x1000, b"")
    )

    total = 0
    total += both_m11(zeus, wasm_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "compute", "r0", 42)[0]]))
    total += both_m11(zeus, ihex_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x0000", "a", 42)[0]]))
    total += both_m11(zeus, srec_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x1000", "d0", 42)[0]]))
    return total


def verify_custom_sleigh_mcp(zeus: Path, out: Path) -> int:
    dummy = out / "dummy.bin"
    dummy.write_bytes(b"\x90\xc3")
    spec = """
define endian=big;
define alignment=2;
define space ram type=ram_space size=4 default;
define space register type=register_space size=4;
define register offset=0x0 size=4 [ r1 r2 ];
define token op16(16) opc=(8,15) imm=(0,7);
:setr2 imm is opc=0x10 & imm { r2 = r2 + imm; }
:beq_ds rel is opc=0x40 & imm [ rel = inst_next + (imm * 2); ] {
    delayslot(1);
    goto rel;
}
:ret is opc=0x50 & imm=0 { return [r2]; }
"""
    with mcp([str(zeus), "--mcp", "--raw", "x86_64:0x1000", str(dummy)]) as (call, _):
        res = call("zeus_sleigh_compile", {
            "source": spec,
            "format": "slaspec",
            "hex": "400210075000",
            "address": "0x1000",
            "endian": "big",
        })
        assert res["registers"] == 2 and res["tables"] >= 1 and res["zir_count"] >= 3, res
        insns = res["instructions"]
        assert [ins["mnemonic"] for ins in insns] == ["beq_ds", "setr2", "ret"], insns
        assert insns[0]["delay_slots"] == 1 and insns[0]["target"] == 0x1006, insns
        print("custom_sleigh_compile: 3 checks passed")
        return 3


def verify_playstation_and_cellspu(zeus: Path, out: Path) -> int:
    # 1. Cell SPU raw local-store loop (BE, 48 bytes)
    spu_words = [
        0x4080_0003, 0x4080_0204, 0x4081_0005, 0x1C01_C183,
        0x1CFF_C204, 0x4C00_0206, 0x217F_FE86, 0x2400_0283,
        0x4080_0003, 0x3400_0287, 0x1C03_8383, 0x3500_0000,
    ]
    spu_bin = out / "cellspu_ls.bin"
    spu_bin.write_bytes(b"".join(struct.pack(">I", w) for w in spu_words))

    # 2. PS3 SELF (`SCE\0`, zlib-compressed PPC64 BE ELF + `.opd`)
    shstrtab = b"\0.text\0.opd\0.shstrtab\0.symtab\0.strtab\0"
    strtab = b"\0ps3_main\0"
    seg = bytearray(0x100)
    struct.pack_into(">III", seg, 0, 0x3860_001E, 0x3863_000C, 0x4E80_0020)
    struct.pack_into(">QQ", seg, 0x20, 0x10000, 0x20000)  # .opd -> 0x10000
    struct.pack_into(">IBBHQQ", seg, 0x40 + 24, 1, 0x12, 0, 2, 0x10020, 12)
    seg[0x70:0x70 + len(strtab)] = strtab
    seg[0x80:0x80 + len(shstrtab)] = shstrtab
    shoff = 0x100 + len(seg)
    ehdr = bytearray(64 + 56)
    ehdr[0:7] = b"\x7fELF\x02\x02\x01"
    struct.pack_into(">HHII", ehdr, 16, 2, 21, 1, 0)
    struct.pack_into(">QQQ", ehdr, 24, 0x10020, 64, shoff)
    struct.pack_into(">HHHHHH", ehdr, 52, 64, 56, 1, 64, 6, 3)
    struct.pack_into(">IIQQQQQ", ehdr, 64, 1, 7, 0x100, 0x10000, 0x10000, len(seg), len(seg))
    shdrs = bytearray(6 * 64)
    for idx, vals in enumerate([
        (1, 1, 6, 0x10000, 0x100, 0x20, 0, 0),
        (7, 1, 3, 0x10020, 0x120, 0x10, 0, 0),
        (12, 3, 0, 0, 0x180, len(shstrtab), 0, 0),
        (22, 2, 0, 0, 0x140, 48, 5, 24),
        (30, 3, 0, 0, 0x170, len(strtab), 0, 0),
    ], start=1):
        struct.pack_into(">IIQQQQI", shdrs, idx * 64, *vals[:7])
        struct.pack_into(">Q", shdrs, idx * 64 + 56, vals[7])
    zseg = zlib.compress(bytes(seg))
    self_elf_off = 0x60
    sec_info_off = self_elf_off + len(ehdr)
    self_sh_off = sec_info_off + 32
    self_seg_off = self_sh_off + len(shdrs)
    ps3 = bytearray(self_seg_off + len(zseg))
    ps3[0:4] = b"SCE\0"
    struct.pack_into(">II", ps3, 4, 2, 4)
    struct.pack_into(">Q", ps3, 0x18, shoff + len(shdrs))
    struct.pack_into(">QQQQ", ps3, 0x30, self_elf_off, self_elf_off + 64, self_sh_off, sec_info_off)
    ps3[self_elf_off:sec_info_off] = ehdr
    struct.pack_into(">QQII", ps3, sec_info_off, self_seg_off, len(zseg), 2, 0)
    ps3[self_sh_off:self_seg_off] = shdrs
    ps3[self_seg_off:] = zseg
    ps3_path = out / "app_ps3.self"
    ps3_path.write_bytes(ps3)

    # 3. PS4/PS5 SELF (`PT_SCE_DYNLIBDATA` NIDs)
    def write_ps45(path: Path, magic: bytes, tag: bytes) -> None:
        code = bytes([0xB8, 0x13, 0, 0, 0, 0x83, 0xC0, 0x17, 0xC3])
        dyn = b"".join(
            struct.pack("<QQ", k, v)
            for k, v in ((0x6100_000F, 1), (0x6100_0035, 0), (0x6100_0037, 0x40), (0x6100_0039, 0x40), (0x6100_003F, 0x30), (0, 0))
        )
        dynlib = bytearray(0x70)
        s = b"\0libSceKernel.prx\09X8Y7Z6W5V4#A#B\0"
        dynlib[:len(s)] = s
        struct.pack_into("<IB", dynlib, 0x40 + 24, 18, 0x12)
        pp = struct.pack("<II", 16, 0) + tag + b"\0\0\0\0"
        eh = bytearray(64 + 4 * 56)
        eh[0:7] = b"\x7fELF\x02\x01\x01"
        struct.pack_into("<HHIQQ", eh, 16, 0xFE00, 62, 1, 0x40_0000, 64)
        struct.pack_into("<HHH", eh, 52, 64, 56, 4)
        for i, (pt, pf, off, va, sz) in enumerate([
            (1, 5, 0x200, 0x40_0000, len(code)),
            (2, 4, 0x240, 0x40_1000, len(dyn)),
            (0x6100_0000, 4, 0x2A0, 0, len(dynlib)),
            (0x6100_0001, 4, 0x310, 0, len(pp)),
        ]):
            struct.pack_into("<IIQQQQQ", eh, 64 + i * 56, pt, pf, off, va, va, sz, sz)
        blobs = [(0, zlib.compress(code), 0x808), (1, dyn, 0x800), (2, bytes(dynlib), 0x800), (3, pp, 0x800)]
        elf_off = 0x20 + 4 * 32
        buf = bytearray(elf_off + len(eh))
        buf[0:8] = magic + bytes([0, 1, 1, 7])
        struct.pack_into("<H", buf, 0x0C, elf_off + len(eh))
        struct.pack_into("<H", buf, 0x18, 4)
        buf[elf_off:] = eh
        for idx, pl, fl in blobs:
            off = len(buf)
            struct.pack_into("<QQQQ", buf, 0x20 + idx * 32, fl | (idx << 20), off, len(pl), len(pl))
            buf.extend(pl)
        path.write_bytes(buf)

    ps4_path = out / "eboot_ps4.self"
    ps5_path = out / "eboot_ps5.self"
    write_ps45(ps4_path, bytes([0x4F, 0x15, 0x3D, 0x1D]), b"ORBI")
    write_ps45(ps5_path, bytes([0x54, 0x14, 0xF5, 0xEE]), b"PROS")

    # 4. PSX-EXE MIPS32 delay-slot hazard (pre-slot beq condition + slot return value)
    psx = bytearray(0x840)
    psx[0:8] = b"PS-X EXE"
    struct.pack_into("<I", psx, 0x10, 0x8001_0000)
    struct.pack_into("<I", psx, 0x18, 0x8001_0000)
    struct.pack_into("<I", psx, 0x1C, 0x40)
    for i, w in enumerate((0x2408_0000, 0x1100_0003, 0x2508_0005, 0x2402_0063, 0x03E0_0008, 0, 0x03E0_0008, 0x2502_0025)):
        struct.pack_into("<I", psx, 0x800 + i * 4, w)
    mips_hazard = out / "psx_delay_hazard.exe"
    mips_hazard.write_bytes(psx)

    total = 0
    total += both_m11(zeus, spu_bin, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x1000", "r3", 42)[0]]), raw_spec="cellspu:0x1000", name="cellspu_ls")
    total += both_m11(zeus, ps3_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "ps3_main", "r3", 42)[0]]))
    total += both_m11(zeus, ps4_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x00400000", "rax", 42)[0]]))
    total += both_m11(zeus, ps5_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x00400000", "rax", 42)[0]]))
    total += both_m11(zeus, mips_hazard, lambda c, _m: (2, [assert_ssa_and_emu(c, "psx_start", "$v0", 42)[0]]))
    return total


def verify_xbox_xbe_and_xex2(zeus: Path, out: Path) -> int:
    base = 0x0001_0000
    xbe = bytearray(0x600)
    xbe[0:4] = b"XBEH"
    struct.pack_into("<III", xbe, 0x104, base, 0x400, 0x3000)
    struct.pack_into("<II", xbe, 0x11C, 2, base + 0x200)
    struct.pack_into("<I", xbe, 0x128, 0x0001_1000 ^ 0xA8FC_57AB)
    struct.pack_into("<I", xbe, 0x158, 0x0001_2000 ^ 0x5B6D_40B6)
    xbe[0x300:0x306] = b".text\0"
    xbe[0x310:0x317] = b".rdata\0"
    struct.pack_into("<6I", xbe, 0x200, 0x04, 0x0001_1000, 0x100, 0x400, 0x100, base + 0x300)
    struct.pack_into("<6I", xbe, 0x238, 0x01, 0x0001_2000, 0x100, 0x500, 0x100, base + 0x310)
    xbe[0x400:0x409] = bytes([0xB8, 0x13, 0, 0, 0, 0x83, 0xC0, 0x17, 0xC3])
    struct.pack_into("<II", xbe, 0x500, 0x8000_0001, 0x8000_0031)
    xbe_path = out / "default.xbe"
    xbe_path.write_bytes(xbe)

    inner_pe = bytearray(0x20C)
    inner_pe[0:2] = b"MZ"
    struct.pack_into("<I", inner_pe, 0x3C, 0x40)
    inner_pe[0x40:0x44] = b"PE\0\0"
    struct.pack_into("<HH", inner_pe, 0x44, 0x01F2, 1)
    struct.pack_into("<H", inner_pe, 0x54, 0xE0)
    struct.pack_into("<H", inner_pe, 0x58, 0x010B)
    struct.pack_into("<I", inner_pe, 0x58 + 16, 0x1000)
    struct.pack_into("<I", inner_pe, 0x58 + 28, 0x8200_0000)
    struct.pack_into("<I", inner_pe, 0x58 + 56, 0x2000)
    sec = 0x58 + 0xE0
    inner_pe[sec:sec + 8] = b".text\0\0\0"
    struct.pack_into("<IIII", inner_pe, sec + 8, 0x100, 0x1000, 0x100, 0x200)
    struct.pack_into("<I", inner_pe, sec + 36, 0x6000_0020)
    struct.pack_into(">III", inner_pe, 0x200, 0x3860_0013, 0x3863_0017, 0x4E80_0020)

    fmt_off = 0x18 + 4 * 8
    imp_off = fmt_off + 16
    libs = b"xboxkrnl.exe\0\0\0\0xam.xex\0"
    pe_off = (imp_off + 12 + len(libs) + 3) & ~3
    xex = bytearray(pe_off + len(inner_pe))
    xex[0:4] = b"XEX2"
    struct.pack_into(">I", xex, 0x08, pe_off)
    struct.pack_into(">I", xex, 0x14, 4)
    for i, (k, v) in enumerate((
        (0x0000_03FF, fmt_off), (0x0001_0100, 0x8200_1000), (0x0001_0201, 0x8200_0000), (0x0001_03FF, imp_off)
    )):
        struct.pack_into(">II", xex, 0x18 + i * 8, k, v)
    struct.pack_into(">IHHII", xex, fmt_off, 16, 0, 1, len(inner_pe), 0xF4)
    struct.pack_into(">II", xex, imp_off + 4, len(libs), 2)
    xex[imp_off + 12:imp_off + 12 + len(libs)] = libs
    xex[pe_off:] = inner_pe
    xex_path = out / "default.xex"
    xex_path.write_bytes(xex)

    total = 0
    total += both_m11(zeus, xbe_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x00011000", "eax", 42)[0]]))
    total += both_m11(zeus, xex_path, lambda c, _m: (2, [assert_ssa_and_emu(c, "0x82001000", "r3", 42)[0]]))
    return total


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve(strict=True)

    total = 0
    with tempfile.TemporaryDirectory(prefix="hoz-m11-bench-") as d:
        out = Path(d)
        total += verify_ppc32_dol(zeus, out)
        total += verify_m68k_be(zeus, out)
        total += verify_superh_be_and_le(zeus, out)
        total += verify_gb_mbc1_and_smc(zeus, out)
        total += verify_nes_ines(zeus, out)
        total += verify_nso0_lz4(zeus, out)
        total += verify_n64_psx_ps2(zeus, out)
        total += verify_wasm_ihex_srec(zeus, out)
        total += verify_custom_sleigh_mcp(zeus, out)
        total += verify_playstation_and_cellspu(zeus, out)
        total += verify_xbox_xbe_and_xex2(zeus, out)

    print(f"M11 extreme benchmark suite PASSED: {total} total checks verified (direct + indexed .zeusdb, unlifted_steps == 0)")


if __name__ == "__main__":
    main()
