#!/usr/bin/env python3
"""Verify self-contained ECU images, TC3xx data overlays and bidirectional IPC."""

from __future__ import annotations

import binascii
import json
import re
import struct
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HOST = 0x80010000
CAL = 0x80020020
HSM = HOST  # Intentional: this is a different core's address space.
HOST_MAILBOX = 0xF1000200
HSM_MAILBOX = 0x40003000
FLASH_PARAMS = 0xAF000000
HSM_PARAMS = 0x40009000
STOCK = 0x12345678
TUNED = 0x90ABCDEF


def tricore_hi(reg: int, value: int) -> int:
    return 0x91 | reg << 28 | ((value >> 16) & 0xFFFF) << 12


def tricore_bol(opcode: int, reg: int, base: int, offset: int) -> int:
    return (opcode | reg << 8 | base << 12 | (offset & 0x3F) << 16
            | ((offset >> 10) & 0x3F) << 22 | ((offset >> 6) & 0xF) << 28)


def ihex(address: int, data: bytes) -> str:
    def record(kind, offset, payload):
        raw = struct.pack(">BHB", len(payload), offset, kind) + payload
        return ":" + (raw + bytes([-sum(raw) & 255])).hex().upper()

    return "\n".join([
        record(4, 0, struct.pack(">H", address >> 16)),
        record(0, address & 0xFFFF, data),
        record(1, 0, b""),
        "",
    ])


def srec(address: int, data: bytes) -> str:
    def line(kind, payload):
        raw = bytes([len(payload) + 1]) + payload
        return kind + (raw + bytes([~sum(raw) & 255])).hex().upper()

    return line("S3", struct.pack(">I", address) + data) + "\n" + line("S7", b"\0" * 4) + "\n"


def vbf(address: int, data: bytes) -> bytes:
    block = struct.pack(">II", address, len(data)) + data
    header = (
        "vbf_version = 2.4;\nheader {\n"
        f"  call = 0x{address:X};\n  file_checksum = 0x{binascii.crc32(block):08X};\n"
        "  data_format_identifier = 0x00;\n}\n"
    ).encode()
    return header + block + struct.pack(">H", binascii.crc_hqx(data, 0xFFFF))


def elf_data(address: int, data: bytes) -> bytes:
    ident = b"\x7fELF\x01\x01\x01" + bytes(9)
    header = ident + struct.pack("<HHIIIIIHHHHHH", 2, 44, 1, 0, 52, 0, 0, 52, 32, 1, 0, 0, 0)
    segment = struct.pack("<8I", 1, 0x100, address, address, len(data), len(data), 4, 4)
    return (header + segment).ljust(0x100, b"\0") + data


def fixture(d: Path) -> tuple[Path, Path]:
    dumps = d / "dumps"
    dumps.mkdir()
    host_code = struct.pack(
        "<IIIIH", tricore_hi(8, HOST_MAILBOX), tricore_bol(0xD9, 8, 8, HOST_MAILBOX & 0xFFFF),
        tricore_bol(0x59, 4, 8, 0), tricore_bol(0x19, 2, 8, 4), 0x9000,
    )
    read_cal = struct.pack("<IIH", tricore_hi(1, CAL), tricore_bol(0x19, 2, 1, CAL & 0xFFFF), 0x9000)
    (dumps / "pflash.vbf").write_bytes(vbf(HOST, host_code + bytes(32 - len(host_code)) + read_cal))
    (dumps / "pflash1.elf").write_bytes(elf_data(0x80600000, b"PFL1"))
    (dumps / "boot.srec").write_text(srec(0x8000FFE0, b"BOOT"))
    stock_page = b"\xA5" * 32 + struct.pack("<I", STOCK) * 8 + b"\xA5" * 32
    (dumps / "cal.hex").write_text(ihex(CAL - 32, stock_page))
    (dumps / "overlay.bin").write_bytes(struct.pack("<I", TUNED) * 8)
    params = b"PARM"
    (dumps / "dflash.sgo").write_bytes(
        b"SGO1" + struct.pack("<6I", 1, 1, FLASH_PARAMS, len(params), len(params), 32)
        + b"\0\0\0\0" + params
    )
    (dumps / "extra.odx-f").write_text(
        "<ODX><FLASH><DATABLOCK><SHORT-NAME>Extension</SHORT-NAME>"
        "<START-ADDRESS>0x80020060</START-ADDRESS><DATA>4F445846</DATA>"
        "</DATABLOCK></FLASH></ODX>"
    )
    hsm_code = struct.pack(
        "<HHHHI", 0x4901, 0x6808, 0x6048, 0x4770, HSM_MAILBOX,
    )  # ldr r1,[pc,#4]; ldr r0,[r1]; str r0,[r1,#4]; bx lr; literal
    (dumps / "hsm.bin").write_bytes(hsm_code)
    (dumps / "ram.bin").write_bytes(b"\0" * 16)

    def part(name, file, **kwargs):
        return {"name": name, "path": f"dumps/{file}", **kwargs}

    registers = {"otar": CAL & 0x0FFFFFFF, "omask": 0x0FFFFFE0, "rabr": 0x08000120}
    shared_ram = part("RAM snapshot", "ram.bin", base=0x20005000, writable=True, executable=False)
    manifest = {
        "cores": [
            {
                "name": "host",
                "architecture": "TriCore",
                "entry": HOST,
                "entries": {"issue_command": HOST, "read_cal": HOST + 32},
                "partitions": [
                    part("Bootblock", "boot.srec", executable=False, writable=False),
                    part("PFlash0", "pflash.vbf"),
                    part("PFlash1", "pflash1.elf"),
                    part("CalFlash", "cal.hex", executable=False, writable=False),
                    part("DFlash", "dflash.sgo", executable=False),
                    part("Flash extension", "extra.odx-f", executable=False),
                    part("Overlay RAM", "overlay.bin", base=0x90000120, writable=True, executable=False),
                    shared_ram,
                ],
                "ovc": [{"block": 7, **registers}, {"block": 8, **registers}],
            },
            {
                "name": "hsm",
                "architecture": "Thumb",
                "entry": HSM | 1,
                "entries": {"hsm_service": HSM | 1},
                "partitions": [part("HSM flash", "hsm.bin", base=HSM), shared_ram],
            },
        ],
        "shared_regions": [
            {"name": "HT2HSM", "kind": "mailbox", "size": 4,
             "views": {"host": HOST_MAILBOX, "hsm": HSM_MAILBOX}},
            {"name": "HSM2HT", "kind": "mailbox", "size": 4,
             "views": {"host": HOST_MAILBOX + 4, "hsm": HSM_MAILBOX + 4}},
            {"name": "shared parameters", "kind": "shared_dflash", "size": len(params),
             "views": {"host": FLASH_PARAMS, "hsm": HSM_PARAMS}},
        ],
    }
    valid = d / "soc.json"
    valid.write_text(json.dumps(manifest))
    manifest["cores"][0]["partitions"].append(
        part("conflict", "ram.bin", base=HOST ^ 0x20000000, executable=False)
    )
    invalid = d / "overlap.json"
    invalid.write_text(json.dumps(manifest))
    return valid, invalid


def measured(binary: Path, label: str, *args: str, payload: str | None = None):
    proc = subprocess.run(
        ["/usr/bin/time", "-l", str(binary), *args],
        input=payload, text=True, capture_output=True, timeout=60,
    )
    assert proc.returncode == 0, (label, proc.stdout, proc.stderr)
    rss = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
    elapsed = re.search(r"([\d.]+)\s+real", proc.stderr)
    assert rss and elapsed, proc.stderr
    peak = int(rss[1]) / (1024 * 1024)
    assert 0 < peak < 200, (label, peak)
    print(f"{label}: wall={elapsed[1]}s peak_rss={peak:.2f} MiB")
    return proc.stdout


def cli(binary: Path, label: str, *args: str):
    return json.loads(measured(binary, label, "ecu", *args))


def mcp(binary: Path, label: str, launch: list[str], calls: list[tuple[str, dict]]):
    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2024-11-05", "capabilities": {},
                    "clientInfo": {"name": "o1-verifier", "version": "1"}}},
    ] + [
        {"jsonrpc": "2.0", "id": i, "method": "tools/call",
         "params": {"name": name, "arguments": args}}
        for i, (name, args) in enumerate(calls, 2)
    ]
    payload = "\n".join(json.dumps(message) for message in messages) + "\n"
    stdout = measured(binary, label, "--mcp", *launch, payload=payload)
    replies = {row["id"]: row for row in map(json.loads, stdout.splitlines()) if "id" in row}
    assert len(replies) == len(messages), stdout
    return [replies[i].get("result", replies[i].get("error")) for i in range(2, len(messages) + 1)]


def unwrap(reply: dict) -> dict:
    assert not reply.get("isError"), reply
    return json.loads(reply["content"][0]["text"])


def ecu(action, **kwargs):
    return ("zeus_ecu", {"action": action, **kwargs})


def overlay(address=CAL, **kwargs):
    return ecu("ovc_overlay", address=address, **kwargs)


def assert_read(reply: dict, expected: bytes):
    assert bytes.fromhex(unwrap(reply)["memory"]["hex"]) == expected, reply


def verify(binary: Path, d: Path):
    manifest, bad_manifest = fixture(d)
    project = d / "ecu.zeusdb"
    rejected = d / "rejected.zeusdb"
    conflict = cli(binary, "Overlap rejection", "assemble-flash", "--manifest", str(bad_manifest), "--project", str(rejected))
    assert conflict["project"] is None and not rejected.exists(), conflict
    assert any(row["kind"] == "overlap" and row["start"] == HOST
               for row in conflict["diagnostics"]["items"]), conflict
    core_page = cli(binary, "Mixed-format flash assembly", "assemble-flash", "--manifest", str(manifest),
                    "--project", str(project), "--limit", "1")
    assert project.is_file() and core_page["cores"]["total"] == 2 and core_page["cores"]["next_offset"] == 1, core_page
    assert any(row["kind"] == "gap" and row["start"] == 0x8000FFE4 and row["end"] == HOST
               for row in cli(binary, "Project diagnostics", "soc-ipc-graph", "--project", str(project),
                              "--view", "diagnostics")["items"])
    second = d / "mcp.zeusdb"
    mcp_report, = mcp(binary, "MCP assembly", [], [
        ecu("assemble_flash", manifest_path=str(manifest), project_path=str(second)),
    ])
    assert unwrap(mcp_report)["project"] == str(second) and second.is_file(), mcp_report

    # Reopening must use the embedded data; the original paths no longer exist.
    (d / "dumps").rename(d / "relocated_inputs")
    cli_graph = cli(binary, "CLI graph page", "soc-ipc-graph", "--project", str(project), "--limit", "1")
    assert cli_graph["total"] == 2 and cli_graph["next_offset"] == 1, cli_graph
    cli_overlay = cli(binary, "CLI overlay preview", "ovc-overlay", "--project", str(project),
                      "--address", hex(CAL), "--block", "7", "--enabled", "true")
    assert bytes.fromhex(cli_overlay["memory"]["hex"]) == struct.pack("<I", TUNED), cli_overlay

    calls = [
        ecu("soc_ipc_graph", limit=1), ecu("soc_ipc_graph", offset=1, limit=1),
        ecu("soc_ipc_graph", view="regions"),
        ecu("soc_ipc_graph", view="cores", offset=1, limit=1),
        overlay(HSM_PARAMS, core="hsm"), overlay(0x80600000), overlay(0x8000FFE0), overlay(0x80020060),
        overlay(),
        ("zeus_emulate", {"location": "host!read_cal"}),
        overlay(block=7, enabled=True, revision=1, limit=1),
        overlay(CAL ^ 0x20000000),
        overlay(CAL - 4, length=8),
        ("zeus_emulate", {"location": "host!read_cal"}),
        overlay(block=8, enabled=True, revision=2),
        overlay(block=7, enabled=False, revision=1),
        overlay(block=7, enabled=False, revision=2),
        ("zeus_emulate", {"location": "hsm!hsm_service",
                          "memory": [{"address": hex(HSM_MAILBOX), "hex": "78563412"}]}),
        ecu("soc_ipc_graph", limit=65),
        overlay(0x8002005E, length=4),
        ("zeus_function", {"location": "hsm!0x80010000", "view": "assembly"}),
        ("zeus_function", {"location": "host!issue_command", "view": "assembly"}),
        overlay(block=7, enabled=True, revision=3),
        ("zeus_save_findings", {}),
        overlay(0x8000FFEC),
        overlay(0x8F000000),
        ecu("assemble_flash", manifest_path=str(manifest), project_path=str(project)),
    ]
    replies = mcp(binary, "MCP reopen, IPC and ZirEmulator",
                  ["--project", str(project), "--output-dir", str(d)], calls)
    first, last = (unwrap(replies[i]) for i in [0, 1])
    assert first["next_offset"] == 1 and last["next_offset"] is None, (first, last)
    assert first["items"] == cli_graph["items"], (first, cli_graph)
    edges = {row["region"]: row for row in first["items"] + last["items"]}
    for region, writer, reader, writer_offset, reader_offset in [
        ("HT2HSM", "host", "hsm", 8, 2), ("HSM2HT", "hsm", "host", 4, 12)
    ]:
        edge = edges[region]
        assert (edge["writer"]["core"], edge["reader"]["core"]) == (writer, reader), edge
        assert edge["writer"]["instruction"] == HOST + writer_offset, edge
        assert edge["reader"]["instruction"] == HSM + reader_offset, edge
    assert any(r["inferred"] and r["kind"] == "shared_ram" for r in unwrap(replies[2])["items"])
    assert unwrap(replies[3])["items"][0]["architecture"] == "Thumb"
    for i, expected in enumerate([b"PARM", b"PFL1", b"BOOT", b"ODXF", struct.pack("<I", STOCK)], 4):
        assert_read(replies[i], expected)
    stock = unwrap(replies[9])
    assert (stock["return_value_dec"], stock["unlifted_steps"]) == (STOCK, 0), stock
    active = unwrap(replies[10])
    assert active["state_changed"] and active["banks"]["next_offset"] == 1
    assert active["artifact"]["mapping_revision"] == 2, active
    assert_read(replies[11], struct.pack("<I", TUNED))
    assert_read(replies[12], b"\xA5" * 4 + struct.pack("<I", TUNED))
    tuned = unwrap(replies[13])
    assert (tuned["return_value_dec"], tuned["unlifted_steps"]) == (TUNED, 0), tuned
    assert replies[14].get("isError") and "overlaps" in str(replies[14]), replies[14]
    assert replies[15].get("isError") and "stale" in str(replies[15]), replies[15]
    assert_read(replies[16], struct.pack("<I", STOCK))
    hsm = unwrap(replies[17])
    assert (hsm["return_value_dec"], hsm["unlifted_steps"]) == (STOCK, 0), hsm
    assert replies[18].get("isError") and "Pagination" in str(replies[18]), replies[18]
    assert_read(replies[19], b"\xA5\xA5OD")
    assert unwrap(replies[20])["function"]["name"] == "hsm_service", replies[20]
    assert unwrap(replies[21])["function"]["name"] == "issue_command", replies[21]
    saved = Path(unwrap(replies[23])["project"])
    assert saved.suffix == ".zeusdb", saved
    for reply in replies[24:26]:
        assert reply.get("isError") and "Unmapped" in str(reply), reply
    assert replies[26].get("isError") and "already exists" in str(replies[26]), replies[26]
    val = cli(binary, "Persisted overlay snapshot", "ovc-overlay", "--project", str(saved),
              "--address", hex(CAL ^ 0x20000000))
    assert bytes.fromhex(val["memory"]["hex"]) == struct.pack("<I", TUNED), val
    print("O1 PASS: seven input formats, two native core views, two directional IPC edges, OVC and HSM emulation")


if __name__ == "__main__":
    binary = Path(sys.argv[1]).resolve() if len(sys.argv) > 1 else ROOT / "target/release/zeus-headless"
    with tempfile.TemporaryDirectory(prefix="hoz-o1-") as directory:
        verify(binary, Path(directory))
