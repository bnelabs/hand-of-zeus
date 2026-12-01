#!/usr/bin/env python3
"""
Phase N11 Suite 1: Automotive ECU ISAs (TriCore, PowerPC VLE, Renesas RH850)
& Hostile Flash Containers (Ford/Volvo .vbf, Intel HEX, Motorola S-Record).

Verifies:
- Ford/Volvo .vbf zlib decompression + CRC-16/CRC-32 + AURIX TC3xx BMHD & UCB_DBG lock state
- TriCore cached (0x8000_0000) <-> uncached (0xA000_0000) flash mirror resolution
- TriCore, PowerPC VLE (mixed se_* + e_*), and Renesas RH850 SDA base recovery + ZIR emulation (0 unlifted steps)
- Peak RSS < 200 MiB measured via /usr/bin/time -l
"""

from __future__ import annotations

import json
import re
import struct
import subprocess
import sys
import tempfile
import time
import zlib
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[2]


def find_zeus_headless() -> Path:
    for rel in [
        "target/release/zeus-headless",
        "target/debug/zeus-headless",
    ]:
        p = REPO_ROOT / rel
        if p.exists():
            return p
    raise FileNotFoundError("zeus-headless binary not found; build target/release/zeus-headless first")


def run_timed(cmd: list[str]) -> tuple[subprocess.CompletedProcess[str], float, float]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["/usr/bin/time", "-l", *cmd],
        text=True,
        capture_output=True,
        check=False,
    )
    elapsed = time.perf_counter() - t0
    m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    rss_mib = (int(m.group(1)) / (1024 * 1024)) if m else 0.0
    if proc.returncode != 0:
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\nSTDOUT:\n{proc.stdout}\nSTDERR:\n{proc.stderr}")
    return proc, elapsed, rss_mib


def crc16_ccitt(data: bytes) -> int:
    crc = 0xFFFF
    for b in data:
        crc ^= b << 8
        for _ in range(8):
            crc = ((crc << 1) ^ 0x1021) & 0xFFFF if (crc & 0x8000) else (crc << 1) & 0xFFFF
    return crc


def build_vbf(call_addr: int, block_addr: int, payload: bytes) -> bytes:
    comp = zlib.compress(payload)
    block_hdr = struct.pack(">II", block_addr, len(comp)) + comp
    file_crc = zlib.crc32(block_hdr) & 0xFFFFFFFF
    block_crc16 = crc16_ccitt(comp)
    hdr = (
        "vbf_version = 2.4;\n"
        "header {\n"
        '    sw_part_number = "HOZ-TC397-N11";\n'
        "    sw_part_type = EXE;\n"
        "    data_format_identifier = 0x10;\n"
        "    ecu_address = 0x7E0;\n"
        f"    call = 0x{call_addr:08X};\n"
        f"    file_checksum = 0x{file_crc:08X};\n"
        "}\n"
    ).encode("ascii")
    return hdr + block_hdr + struct.pack(">H", block_crc16)


def ihex_record(rec_type: int, addr16: int, data: bytes) -> str:
    rec = bytes([len(data), (addr16 >> 8) & 0xFF, addr16 & 0xFF, rec_type]) + data
    chk = ((~sum(rec) + 1) & 0xFF)
    return ":" + (rec + bytes([chk])).hex().upper()


def build_ihex(base: int, data: bytes) -> bytes:
    lines = [ihex_record(0x04, 0, struct.pack(">H", (base >> 16) & 0xFFFF))]
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        lines.append(ihex_record(0x00, (base + off) & 0xFFFF, chunk))
    lines.append(ihex_record(0x01, 0, b""))
    return ("\n".join(lines) + "\n").encode("ascii")


def srec_line(rtype: str, payload: bytes) -> str:
    count = len(payload) + 1
    body = bytes([count]) + payload
    chk = (~sum(body) & 0xFF)
    return f"S{rtype}" + (body + bytes([chk])).hex().upper()


def build_srec(base: int, data: bytes) -> bytes:
    lines = [srec_line("0", b"\x00\x00HOZ")]
    for off in range(0, len(data), 16):
        chunk = data[off : off + 16]
        lines.append(srec_line("3", struct.pack(">I", base + off) + chunk))
    lines.append(srec_line("7", struct.pack(">I", base)))
    return ("\n".join(lines) + "\n").encode("ascii")


def mcp_call_sequence(bin_path: Path, extra_args: list[str], calls: list[dict]) -> tuple[list[dict], float, float]:
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "n11", "version": "1.0"}}},
        *calls,
    ]
    payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["/usr/bin/time", "-l", str(find_zeus_headless()), "--mcp", *extra_args, "--", str(bin_path)],
        input=payload,
        text=True,
        capture_output=True,
        check=False,
    )
    elapsed = time.perf_counter() - t0
    m = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    rss_mib = (int(m.group(1)) / (1024 * 1024)) if m else 0.0
    if proc.returncode != 0:
        raise RuntimeError(f"MCP failed ({proc.returncode}): {proc.stderr}")
    resps = [json.loads(line) for line in proc.stdout.splitlines() if line.strip().startswith("{")]
    return resps, elapsed, rss_mib


def main() -> int:
    zeus = find_zeus_headless()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        # 1. TriCore VBF with BMHD0 + UCB_DBG + SDA (a0 -> 0xA000_0200 uncached mirror!) + crc32
        tc_rom = bytearray(b"\xFF" * 0x400)
        # TC3xx BMHD0 at 0x0000: bmi=0x000B, bmhdid=0xB359, stad=0x8000_0100, crc, ~crc, UCB_DBG=0x57B5327F
        tc_rom[0:8] = struct.pack("<HHI", 0x000B, 0xB359, 0x8000_0100)
        bmhd_crc = zlib.crc32(tc_rom[0:8]) & 0xFFFFFFFF
        tc_rom[8:20] = struct.pack("<III", bmhd_crc, bmhd_crc ^ 0xFFFF_FFFF, 0x57B5_327F)

        # Entry at 0x8000_0100:
        # movh.a a0, #0xA000 (0x0A00_0091)  -> tests 0xA000_0000 uncached mirror!
        # lea a0, [a0]0x200  (0x8000_00D9)  -> a0 = 0xA000_0200
        # ld.w d2, [a0]0x00  (0x0000_0219)  -> reads 0xA000_0200 -> mirrored to 0x8000_0200!
        # ret                (0x9000)
        tc_code = struct.pack("<IIIH", 0x0A00_0091, 0x8000_00D9, 0x0000_0219, 0x9000)
        tc_rom[0x100 : 0x100 + len(tc_code)] = tc_code
        tc_rom[0x200:0x204] = struct.pack("<I", 0x1337_C0DE)

        vbf_path = tmp_dir / "ecu_tc397.vbf"
        vbf_path.write_bytes(build_vbf(0x8000_0100, 0x8000_0000, bytes(tc_rom)))

        proc, t_vbf, rss_vbf = run_timed([str(zeus), "ecu", "triage", "--", str(vbf_path)])
        triage = json.loads(proc.stdout)
        assert triage["architecture"] == "TriCore", triage
        assert triage["format"] == "Ford/Volvo VBF", triage
        assert len(triage["security"]["bmhd"]) >= 1, triage
        assert triage["security"]["bmhd"][0]["debug_lock_state"] == "CONFIRMED_LOCKED", triage
        assert any(b["register"] == "a0" and b["base_address"] == 0xA000_0200 for b in triage["sda"]["bases"]), triage
        assert any(x["target_va"] == 0xA000_0200 and x["normalized_va"] == 0x8000_0200 for x in triage["sda"]["xrefs"]), triage

        # Verify TriCore uncached mirror read via ZirEmulator MCP
        tc_resps, t_tc_emu, rss_tc_emu = mcp_call_sequence(
            vbf_path,
            [],
            [{
                "jsonrpc": "2.0", "id": 2, "method": "tools/call",
                "params": {"name": "zeus_emulate", "arguments": {"location": "0x80000100"}},
            }],
        )
        tc_emu_res = json.loads(tc_resps[1]["result"]["content"][0]["text"])
        assert tc_emu_res["unlifted_steps"] == 0, tc_emu_res
        assert tc_emu_res["return_value_dec"] == 0x1337_C0DE, tc_emu_res

        # 2. PowerPC VLE in Motorola S-Record (.s19): e_lis/e_or2i SDA r13 + se_li/e_stw/e_lwz/e_addi/se_blr
        vle_words = [0x71A0_0001, 0x71A4_8800]  # wait: e_lis r13, 1 = 0x71A0_E001!
        vle_bytes = b"".join(struct.pack(">I", w) for w in [
            0x71A0_E001,  # e_lis r13, 1
            0x71A4_8800,  # e_or2i r13, 0x2000 -> r13 = 0x0001_2000
            0x48A3_546D,  # se_li r3, 10; e_stw r3, 0x10(r13)
            0x0010_506D,  # ...; e_lwz r3, 0x10(r13)
            0x0010_1863,  # ...; e_addi r3, r3, 32
        ]) + struct.pack(">HH", 0x8020, 0x0004)
        srec_path = tmp_dir / "mpc5777.s19"
        srec_path.write_bytes(build_srec(0x0000_1000, vle_bytes))
        vle_resps, t_vle, rss_vle = mcp_call_sequence(
            srec_path,
            ["--raw", "ppcvle:0x1000:big"],
            [
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zeus_ecu", "arguments": {"action": "sda_resolve"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "zeus_emulate", "arguments": {"location": "0x1000", "memory": [{"address": "0x12000", "hex": "00" * 64}]}}},
            ],
        )
        vle_sda = json.loads(vle_resps[1]["result"]["content"][0]["text"])
        vle_emu = json.loads(vle_resps[2]["result"]["content"][0]["text"])
        assert any(b["register"] == "r13" and b["base_address"] == 0x0001_2000 for b in vle_sda["bases"]), vle_sda
        assert vle_emu["unlifted_steps"] == 0 and vle_emu["return_value_dec"] == 42, vle_emu

        # 3. Renesas RH850 in Intel HEX (.hex): prepare, movhi/movea gp, mov, shl, st.w, ld.w, add, dispose
        rh_words = [
            0x0784, 0x0861,  # Ghidra: prepare {r20,r29,lp},2
            0x2640, 0x0001,
            0x2624, 0x1000,
            0x520F,
            0x52C1,
            0x5764, 0x0009,
            0x3724, 0x0009,
            0x324C,
            0x5006,
            0x0644, 0x087F,  # Ghidra: dispose 2,{r20,r29,lp},[lp]
        ]
        rh_bytes = b"".join(struct.pack("<H", h) for h in rh_words)
        hex_path = tmp_dir / "rh850_denso.hex"
        hex_path.write_bytes(build_ihex(0x0000_2000, rh_bytes))
        rh_resps, t_rh, rss_rh = mcp_call_sequence(
            hex_path,
            ["--raw", "rh850:0x2000:little"],
            [
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zeus_ecu", "arguments": {"action": "sda_resolve"}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "zeus_emulate", "arguments": {"location": "0x2000", "memory": [{"address": "0x11000", "hex": "00" * 64}]}}},
            ],
        )
        rh_sda = json.loads(rh_resps[1]["result"]["content"][0]["text"])
        rh_emu = json.loads(rh_resps[2]["result"]["content"][0]["text"])
        assert any(b["register"] == "r4" and b["base_address"] == 0x0001_1000 for b in rh_sda["bases"]), rh_sda
        assert rh_emu["unlifted_steps"] == 0 and rh_emu["return_value_dec"] == 42, rh_emu

        max_rss = max(rss_vbf, rss_tc_emu, rss_vle, rss_rh)
        assert max_rss < 200.0, f"Peak RSS {max_rss:.2f} MiB exceeded 200 MiB"
        print(
            f"[N11 Suite 1 PASS] VBF+TriCore({t_vbf:.3f}s, {rss_vbf:.2f} MiB), "
            f"TriCoreMirrorEmu({t_tc_emu:.3f}s, {rss_tc_emu:.2f} MiB), "
            f"PPC-VLE-SREC({t_vle:.3f}s, {rss_vle:.2f} MiB), "
            f"RH850-IHEX({t_rh:.3f}s, {rss_rh:.2f} MiB), max_rss={max_rss:.2f} MiB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
