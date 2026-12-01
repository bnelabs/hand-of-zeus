#!/usr/bin/env python3
"""
Phase N11 Suite 2: Pure-Rust Automotive Bus Forensics & Automated Unknown-Frame RE.

Verifies:
- Offline parsing of DBC, ARXML, ODX, PDX (ZIP+DEFLATE), A2L, ASC, BLF (zlib OBJ_LOG_CONTAINER),
  MDF4 (##DT), and PCAPNG (DoIP ISO 13400 + SOME/IP)
- ISO-TP multi-frame reassembly & UDS (0x22 DID / 0x27 Seed-Key / 0x31 RID) pairing
- Automated Unknown-Frame RE: rolling counter detection, CRC-8 SAE J1850 + DataID recovery,
  AUTOSAR E2E vs. SecOC CMAC separation, multiplexer discovery, and differential capture diffing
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
    for rel in ["target/release/zeus-headless", "target/debug/zeus-headless"]:
        p = REPO_ROOT / rel
        if p.exists():
            return p
    raise FileNotFoundError("zeus-headless binary not found")


def run_timed(cmd: list[str]) -> tuple[dict, float, float]:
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
        raise RuntimeError(f"Command failed ({proc.returncode}): {' '.join(cmd)}\n{proc.stderr}\n{proc.stdout}")
    return json.loads(proc.stdout), elapsed, rss_mib


def crc8_j1850(data: bytes) -> int:
    c = 0xFF
    for b in data:
        c ^= b
        for _ in range(8):
            c = ((c << 1) ^ 0x1D) & 0xFF if (c & 0x80) else (c << 1) & 0xFF
    return c ^ 0xFF


def build_blf_with_zlib(frames: list[tuple[int, bytes]]) -> bytes:
    # Inner CAN_MESSAGE (type=1): hdr(32 bytes) + body(16 bytes: ch:u16, flags:u8, dlc:u8, id:u32, data:8)
    inner = bytearray()
    for idx, (can_id, payload) in enumerate(frames):
        padded = payload.ljust(8, b"\x00")[:8]
        body = struct.pack("<HBBI", 1, 0, len(payload), can_id) + padded
        hdr = struct.pack("<4sHHIIQQ", b"LOBJ", 32, 2, 32 + len(body), 1, 0, idx * 1_000_000)
        inner.extend(hdr + body)
    comp = zlib.compress(bytes(inner))
    cont_body = struct.pack("<HHIQ", 2, 0, len(inner), 0) + comp
    cont_hdr = struct.pack("<4sHHII", b"LOBJ", 16, 1, 16 + len(cont_body), 10)
    logg = b"LOGG" + struct.pack("<I", 144) + b"\x00" * (144 - 8)
    return logg + cont_hdr + cont_body


def build_mf4(frames: list[tuple[float, int, bytes]]) -> bytes:
    buf = bytearray(b"MDF     " + b"\x00" * (64 - 8))
    recs = bytearray()
    for ts, can_id, payload in frames:
        recs.extend(struct.pack("<dIBB", ts, can_id, 1, len(payload)) + payload.ljust(8, b"\x00")[:8])
    dt_len = 24 + len(recs)
    buf.extend(struct.pack("<4sIQQ", b"##DT", 0, dt_len, 0) + recs)
    return bytes(buf)


def build_pcapng_doip_and_someip() -> bytes:
    def wrap_ipv4_tcp(src_p: int, dst_p: int, app: bytes) -> bytes:
        tcp = struct.pack(">HHIIHHHH", src_p, dst_p, 1, 1, 0x5018, 65535, 0, 0) + app
        ip = struct.pack(">BBHHHBBHII", 0x45, 0, 20 + len(tcp), 1, 0, 64, 6, 0, 0x0A000001, 0x0A000002) + tcp
        return b"\x00" * 12 + struct.pack(">H", 0x0800) + ip

    def epb(pkt: bytes, ts_us: int) -> bytes:
        pad = (-len(pkt)) & 3
        total = 32 + len(pkt) + pad
        return struct.pack("<IIIIII", 6, total, 0, ts_us >> 32, ts_us & 0xFFFFFFFF, len(pkt)) + struct.pack("<I", len(pkt)) + pkt + b"\x00" * pad + struct.pack("<I", total)

    shb = struct.pack("<IIIIQ", 0x0A0D0D0A, 28, 0x1A2B3C4D, 0x00000001, 0xFFFFFFFFFFFFFFFF) + struct.pack("<I", 28)
    # DoIP 0x8001 Diagnostic Message: sa=0x0E80, ta=0x1010, UDS 0x22 0xF1 0x90
    doip_req_body = struct.pack(">HH", 0x0E80, 0x1010) + bytes([0x22, 0xF1, 0x90])
    doip_req = struct.pack(">BBHI", 0x02, 0xFD, 0x8001, len(doip_req_body)) + doip_req_body
    # DoIP positive response 0x62 0xF1 0x90 + VIN
    doip_rsp_body = struct.pack(">HH", 0x1010, 0x0E80) + bytes([0x62, 0xF1, 0x90]) + b"WBA00000000000001"
    doip_rsp = struct.pack(">BBHI", 0x02, 0xFD, 0x8001, len(doip_rsp_body)) + doip_rsp_body
    # SOME/IP packet: service=0x1234, method=0x0001
    someip = struct.pack(">HHIIHHHH", 0x1234, 0x0001, 12, 0x0001, 0x0001, 0x0101, 0x0000, 0) + b"\xDE\xAD\xBE\xEF"

    return shb + epb(wrap_ipv4_tcp(50000, 13400, doip_req), 1000) + epb(wrap_ipv4_tcp(13400, 50000, doip_rsp), 2000) + epb(wrap_ipv4_tcp(30490, 30490, someip), 3000)


def build_pdx_zip(odx_xml: bytes) -> bytes:
    comp = zlib.compress(odx_xml)[2:-4]  # raw DEFLATE
    name = b"ecu_diag.odx-d"
    lfh = struct.pack("<IHHHHHIIIHH", 0x04034B50, 20, 0, 8, 0, 0, zlib.crc32(odx_xml) & 0xFFFFFFFF, len(comp), len(odx_xml), len(name), 0)
    return lfh + name + comp


def main() -> int:
    zeus = find_zeus_headless()
    with tempfile.TemporaryDirectory() as tmp:
        d = Path(tmp)

        dbc_path = d / "vehicle.dbc"
        dbc_path.write_text(
            'BO_ 256 EngineTorque: 8 EMS\n'
            ' SG_ Crc : 0|8@1+ (1,0) [0|255] "" Vector__XXX\n'
            ' SG_ AliveCnt : 8|4@1+ (1,0) [0|14] "" Vector__XXX\n'
            ' SG_ TorqueNm : 16|16@1+ (0.1,-500) [-500|1500] "Nm" Vector__XXX\n',
            encoding="utf-8",
        )
        arxml_path = d / "topology.arxml"
        arxml_path.write_text(
            "<AUTOSAR><ELEMENTS>"
            "<I-SIGNAL><SHORT-NAME>SigWheel</SHORT-NAME><LENGTH>16</LENGTH></I-SIGNAL>"
            "<I-SIGNAL-I-PDU><SHORT-NAME>PduWheel</SHORT-NAME><I-SIGNAL-TO-I-PDU-MAPPINGS>"
            "<I-SIGNAL-TO-I-PDU-MAPPING><I-SIGNAL-REF>/SigWheel</I-SIGNAL-REF><START-POSITION>0</START-POSITION></I-SIGNAL-TO-I-PDU-MAPPING>"
            "</I-SIGNAL-TO-I-PDU-MAPPINGS></I-SIGNAL-I-PDU>"
            "<CAN-FRAME><SHORT-NAME>WheelSpeed</SHORT-NAME><FRAME-LENGTH>8</FRAME-LENGTH><PDU-REF>/PduWheel</PDU-REF></CAN-FRAME>"
            "<CAN-FRAME-TRIGGERING><SHORT-NAME>TrgWheel</SHORT-NAME><IDENTIFIER>0x180</IDENTIFIER><FRAME-REF>/WheelSpeed</FRAME-REF></CAN-FRAME-TRIGGERING>"
            "</ELEMENTS></AUTOSAR>",
            encoding="utf-8",
        )
        odx_bytes = (
            b"<ODX><DIAG-SERVICES>"
            b"<DIAG-SERVICE><SHORT-NAME>ReadVIN</SHORT-NAME><REQUEST><PARAMS>"
            b'<PARAM SEMANTIC="SERVICE-ID"><SHORT-NAME>SID</SHORT-NAME><CODED-VALUE>0x22</CODED-VALUE></PARAM>'
            b'<PARAM SEMANTIC="DATA-ID"><SHORT-NAME>DID</SHORT-NAME><CODED-VALUE>0xF190</CODED-VALUE></PARAM>'
            b"</PARAMS></REQUEST></DIAG-SERVICE>"
            b"</DIAG-SERVICES></ODX>"
        )
        pdx_path = d / "diag.pdx"
        pdx_path.write_bytes(build_pdx_zip(odx_bytes))

        # Baseline vs Action ASC captures with E2E (0x100), SecOC (0x200), Mux (0x300), and action-only 0x400 + mutated bit on 0x350
        def make_asc(is_action: bool) -> str:
            lines = ["base hex timestamps absolute"]
            for seq in range(10):
                ts = seq * 0.01
                # 0x100: AUTOSAR E2E Profile 1 (CRC8 J1850 w/ DataID 0x00A5 at byte 0, 4-bit counter at byte 1)
                body = bytes([seq & 0x0F, 0x20, (seq * 5) & 0xFF, 0x11, 0x22, 0x33, 0x44])
                crc = crc8_j1850(body + b"\x00\xA5")
                p100 = bytes([crc]) + body
                lines.append(f"{ts:.6f} 1 100 Rx d 8 " + " ".join(f"{b:02X}" for b in p100))

                # 0x200: SecOC (freshness counter byte 4, pseudo-random 3-byte MAC bytes 5..8)
                h = ((0x9E3779B97F4A7C15 ^ seq) * 0xBF58476D1CE4E5B9) & 0xFFFFFFFFFFFFFFFF
                h ^= h >> 27
                mac = struct.pack(">Q", h)[:3]
                p200 = bytes([0xAA, 0xBB, 0xCC, 0xDD, seq]) + mac
                lines.append(f"{ts:.6f} 1 200 Rx d 8 " + " ".join(f"{b:02X}" for b in p200))

                # 0x300: Multiplexed frame (selector byte 0 in {0, 1, 2})
                mux_val = seq % 3
                p300 = bytes([mux_val, mux_val * 10 + 1, seq, 0, 0, 0, 0, 0])
                lines.append(f"{ts:.6f} 1 300 Rx d 8 " + " ".join(f"{b:02X}" for b in p300))

                # 0x350: Baseline constant, Action mutates byte 2 bit 3
                p350 = bytes([0x10, 0x20, 0x08 if (is_action and seq >= 2) else 0x00, 0x00, 0, 0, 0, 0])
                lines.append(f"{ts:.6f} 1 350 Rx d 8 " + " ".join(f"{b:02X}" for b in p350))

                if is_action and seq == 5:
                    lines.append(f"{ts + 0.002:.6f} 1 400 Rx d 8 DE AD BE EF 01 02 03 04")
            return "\n".join(lines) + "\n"

        base_asc = d / "baseline.asc"
        act_asc = d / "action.asc"
        base_asc.write_text(make_asc(False), encoding="utf-8")
        act_asc.write_text(make_asc(True), encoding="utf-8")

        blf_path = d / "trace.blf"
        blf_path.write_bytes(build_blf_with_zlib([
            (0x7E0, bytes([0x02, 0x27, 0x01, 0, 0, 0, 0, 0])),
            (0x7E8, bytes([0x06, 0x67, 0x01, 0x12, 0x34, 0x56, 0x78, 0])),
            (0x7E0, bytes([0x06, 0x27, 0x02, 0xAB, 0xCD, 0xEF, 0x01, 0])),
            (0x7E8, bytes([0x02, 0x67, 0x02, 0, 0, 0, 0, 0])),
        ]))
        mf4_path = d / "log.mf4"
        mf4_path.write_bytes(build_mf4([(0.01, 0x100, b"\x01\x02\x03\x04\x05\x06\x07\x08"), (0.02, 0x180, b"\x10\x20\x30\x40\x50\x60\x70\x80")]))
        pcapng_path = d / "eth.pcapng"
        pcapng_path.write_bytes(build_pcapng_doip_and_someip())

        # Verify DBC + PDX + BLF
        r1, t1, rss1 = run_timed([str(zeus), "ecu", "parse-bus", "--dbc", str(dbc_path), "--odx", str(pdx_path), "--capture", str(blf_path)])
        assert len(r1["bus_db"]["messages"]) == 1
        assert r1["diag_db"]["source_format"] == "PDX" and r1["diag_db"]["dids"][0]["did"] == 0xF190
        assert r1["capture"]["format"] == "BLF" and len(r1["capture"]["uds_transactions"]) == 2
        assert r1["capture"]["uds_transactions"][0]["seed_hex"] == "12345678"

        # Verify ARXML + MF4
        r2, t2, rss2 = run_timed([str(zeus), "ecu", "parse-bus", "--arxml", str(arxml_path), "--capture", str(mf4_path)])
        assert r2["bus_db"]["messages"][0]["id"] == 0x180
        assert r2["capture"]["format"] == "MF4" and len(r2["capture"]["frames"]) == 2

        # Verify PCAPNG DoIP + SOME/IP
        r3, t3, rss3 = run_timed([str(zeus), "ecu", "parse-bus", "--capture", str(pcapng_path)])
        assert r3["capture"]["format"] == "PCAPNG"
        assert len(r3["capture"]["doip_packets"]) == 2
        assert len(r3["capture"]["someip_packets"]) == 1
        assert r3["capture"]["uds_transactions"][0]["did"] == 0xF190

        # Verify Automated Unknown-Frame RE + Differential Capture Diffing
        r4, t4, rss4 = run_timed([str(zeus), "ecu", "frame-re", "--capture", str(act_asc), "--baseline", str(base_asc)])
        entries = {e["can_id"]: e for e in r4["frame_re"]["entries"]}
        e2e = entries[0x100]["auth_classification"]
        assert e2e["kind"] == "autosar_e2e" and e2e["algorithm"] == "CRC8_SAE_J1850" and e2e["data_id"] == 0x00A5, e2e
        assert entries[0x200]["auth_classification"]["kind"] == "sec_oc_cmac_candidate", entries[0x200]
        assert entries[0x300]["mux"]["selector_byte"] == 0, entries[0x300]
        assert 0x400 in r4["capture_diff"]["new_ids"], r4["capture_diff"]
        diff_350 = next(x for x in r4["capture_diff"]["diffs"] if x["can_id"] == 0x350)
        assert diff_350["newly_mutated_bytes"] == [2] and [2, 3] in diff_350["newly_mutated_bits"], diff_350

        max_rss = max(rss1, rss2, rss3, rss4)
        assert max_rss < 200.0, f"Peak RSS {max_rss:.2f} MiB exceeded 200 MiB"
        print(
            f"[N11 Suite 2 PASS] DBC+PDX+BLF({t1:.3f}s, {rss1:.2f} MiB), "
            f"ARXML+MF4({t2:.3f}s, {rss2:.2f} MiB), PCAPNG-DoIP/SOMEIP({t3:.3f}s, {rss3:.2f} MiB), "
            f"FrameRE+Diff({t4:.3f}s, {rss4:.2f} MiB), max_rss={max_rss:.2f} MiB"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
