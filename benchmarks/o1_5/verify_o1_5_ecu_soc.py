#!/usr/bin/env python3
"""Compare HoZ to Ghidra on the same independently assembled ECU routines."""

from __future__ import annotations

import argparse
import binascii
from dataclasses import dataclass
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import struct
import subprocess
import tempfile
import zlib

ROOT = Path(__file__).resolve().parents[2]
O1 = runpy.run_path(str(ROOT / "benchmarks/o1/verify_o1_ecu_soc.py"))
BASE = 0x80010000
HOST_MAILBOX = 0xF1000200
HSM_MAILBOX = 0x40003000
PRIVATE_RAM = 0x20005000
VALUE = 0x12345678
COMMAND = 0x3210ABCD


@dataclass(frozen=True)
class Run:
    stop: int
    result_reg: str
    address_reg: str
    seed_address: int
    seed: bytes
    input_reg: str = "-"
    input_value: int = 0

    def line(self):
        return (f"run\t{self.stop:x}\t{self.result_reg}\t{self.seed_address:x}\t"
                f"{self.seed.hex()}\t{self.input_reg}\t{self.input_value:x}\t{self.address_reg}")


@dataclass(frozen=True)
class Fixture:
    instructions: list[tuple]
    runs: list[Run]
    data: tuple[tuple[int, bytes], ...] = ()

    def write(self, path: Path):
        rows = [(off, f"insn\t{off:x}\t{asm}" + (f"\t{selector[0]}" if selector else ""))
                for off, asm, *selector in self.instructions]
        rows.extend((off, f"data\t{off:x}\t{raw.hex()}") for off, raw in self.data)
        path.write_text("\n".join([line for _, line in sorted(rows)] + [run.line() for run in self.runs]) + "\n")


def words(*values: int) -> bytes:
    return struct.pack("<" + "I" * len(values), *values)


def tricore_fixtures():
    fixtures = {
        "host": Fixture([
            (0, "movh.a a8,#0xf100"),
            (4, "lea a8,[a8]0x200", "op=d9"),
            (8, "st.w [a8]0,d4", "op=59"),
            (12, "ld.w d2,[a8]4", "op=19"),
            (16, "ret", "len=2"),
        ], [Run(16, "d2", "a8", HOST_MAILBOX, words(0, VALUE), "d4", COMMAND)]),
        "host_direct": Fixture([
            (0, "movh.a a8,#0xf100"),
            (4, "st.w [a8]0x200,d4", "op=59"),
            (8, "ld.w d2,[a8]0x204", "op=19"),
            (12, "ret", "len=2"),
        ], [Run(12, "d2", "a8", HOST_MAILBOX, words(0, VALUE), "d4", COMMAND)]),
        "host_private": Fixture([
            (0, "movh.a a8,#0x2000"),
            (4, "st.w [a8]0x5000,d4", "op=59"),
            (8, "ld.w d2,[a8]0x5004", "op=19"),
            (12, "ret", "len=2"),
        ], [Run(12, "d2", "a8", PRIVATE_RAM, words(5, VALUE), "d4", COMMAND)]),
        "absolute": Fixture([
            (0, "lea a8,0x80003ac8", "op=c5"),
            (4, "ld.w d2,[a8]0", "op=19"),
            (8, "ret", "len=2"),
        ], [Run(8, "d2", "a8", 0x80003AC8, words(VALUE))]),
    }
    for name, instruction, selector, target in [
        ("bol_negative", "lea a8,[a8]-0x7cc", "op=d9", 0xF100F834),
        ("bo_negative", "lea a8,[a8]-0x10", "op=49", 0xF100FFF0),
    ]:
        fixtures[name] = Fixture([
            (0, "movh.a a8,#0xf101"),
            (4, instruction, selector),
            (8, "ld.w d2,[a8]0", "op=19"),
            (12, "ret", "len=2"),
        ], [Run(12, "d2", "a8", target, words(VALUE))])
    return fixtures


def thumb_fixtures():
    def thumb(*instructions):
        return [(off, asm, "len=2") for off, asm in instructions]

    def copy_at(offset):
        return [(offset, "ldr r0,[r1,#0x0]"), (offset + 2, "str r0,[r1,#0x4]"),
                (offset + 4, "bx lr")]

    def copy_run(stop, addr=HSM_MAILBOX, value=VALUE, r0=0):
        return Run(stop, "r0", "r1", addr, words(value, 0), "r0", r0)

    fixtures = {
        "hsm_straight": Fixture(
            thumb((0, f"ldr r1,[{BASE + 8:#x}]"), *copy_at(2)),
            [copy_run(6)], ((8, words(HSM_MAILBOX)),),
        ),
        "hsm_private": Fixture(
            thumb((0, f"ldr r1,[{BASE + 8:#x}]"), *copy_at(2)),
            [copy_run(6, PRIVATE_RAM)], ((8, words(PRIVATE_RAM)),),
        ),
        "hsm_branch": Fixture(
            thumb((0, f"ldr r1,[{BASE + 12:#x}]"), (2, f"b {BASE + 6:#x}"),
                  (4, "nop"), *copy_at(6)),
            [copy_run(10)], ((12, words(HSM_MAILBOX)),),
        ),
        "hsm_loop": Fixture(
            thumb((0, f"ldr r1,[{BASE + 16:#x}]"), (2, "movs r2,#2"),
                  (4, "subs r2,#1"), (6, f"bne {BASE + 4:#x}"), *copy_at(8)),
            [copy_run(12)], ((16, words(HSM_MAILBOX)),),
        ),
    }
    for name, alternative in [("hsm_agree", HSM_MAILBOX), ("hsm_disagree", HSM_MAILBOX + 0x10)]:
        fixtures[name] = Fixture(
            thumb((0, f"ldr r1,[{BASE + 0x20:#x}]"), (2, "cmp r0,#0"),
                  (4, f"beq {BASE + 0xa:#x}"), (6, f"ldr r1,[{BASE + 0x24:#x}]"),
                  (8, f"b {BASE + 0xc:#x}"), (10, "nop"), *copy_at(12)),
            [copy_run(16), copy_run(16, alternative, ~VALUE & 0xFFFFFFFF, 1)],
            ((0x20, words(HSM_MAILBOX, alternative)),),
        )
    return fixtures


def ghidra_build(headless: Path, env: dict, directory: Path, language: str, fixtures: dict):
    directory.mkdir()
    scripts = directory / "scripts"
    scripts.mkdir()
    shutil.copy(Path(__file__).with_name("AssembleO15.java"), scripts)
    blank = directory / "empty.bin"
    blank.write_bytes(bytes(256))
    for name, fixture in fixtures.items():
        fixture.write(directory / f"{name}.plan")
    command = [str(headless), str(directory), "o15", "-import", str(blank), "-processor", language,
               "-loader", "BinaryLoader", "-loader-baseAddr", hex(BASE), "-noanalysis", "-max-cpu", "2",
               "-scriptPath", str(scripts), "-postScript", "AssembleO15.java", str(directory)]
    env = dict(env, GHIDRA_HEADLESS_JAVA_OPTIONS=f"-Duser.home={directory}")
    proc = subprocess.run(command, env=env, cwd=directory, text=True, capture_output=True, timeout=90)
    log = proc.stdout + proc.stderr
    if proc.returncode or "REPORT SCRIPT ERROR" in log:
        raise RuntimeError(f"Ghidra failed to build {language}:\n" + "\n".join(log.splitlines()[-40:]))
    version = None
    disassembly = {name: {} for name in fixtures}
    runs = {}
    hashes = {}
    for marker, *fields in re.findall(r"O15(VERSION|INSN|RUN|SHA)\t([^\n]+)", proc.stdout):
        row = fields[0].split(" (GhidraScript)", 1)[0].strip().split("\t")
        if marker == "VERSION":
            version = row[0]
        elif marker == "SHA":
            hashes[row[0]] = row[1]
        elif marker == "INSN":
            name, address, raw, mnemonic = row
            disassembly[name][int(address.rsplit(":", 1)[-1], 16)] = (raw, mnemonic)
        else:
            name, index, value, memory, address_reg = row
            runs[name, int(index)] = (int(value, 16), bytes.fromhex(memory), int(address_reg, 16))

    assert version and len(hashes) == len(fixtures), "\n".join(proc.stdout.splitlines()[-25:])
    print(f"Ghidra {version}, {language}", flush=True)
    for name, case in fixtures.items():
        fixture_path = directory / f"{name}.bin"
        sha = hashlib.sha256(fixture_path.read_bytes()).hexdigest()
        assert sha == hashes[name], (sha, hashes[name])
        assert len(disassembly[name]) == len(case.instructions), (name, disassembly[name])
        print(f"  {name} SHA-256 {sha}")
    assert len(runs) == sum(len(case.runs) for case in fixtures.values())
    return disassembly, runs


def check_execution(binary: Path, directory: Path, fixtures: dict, reference: tuple, architecture: str):
    instructions, runs = reference

    def normalize(mnemonic):
        if architecture == "thumb":
            return mnemonic.lower().removesuffix(".w").replace(".", "")
        return mnemonic.lower()

    for name, case in fixtures.items():
        fixture = directory / f"{name}.bin"
        launch = ["--raw", f"{architecture}:{BASE:#x}:little", "--", str(fixture)]
        calls = [("zeus_function", {"location": hex(BASE), "view": "assembly"})]
        for run in case.runs:
            calls.append(("zeus_emulate", {
                "location": hex(BASE),
                "registers": {} if run.input_reg == "-" else {run.input_reg: run.input_value},
                "memory": [{"address": hex(run.seed_address), "hex": run.seed.hex()}],
                "write_page": {"limit": 64},
            }))
        rows, *results = [O1["unwrap"](r) for r in O1["mcp"](binary, f"Ghidra parity {name}", launch, calls)]
        actual = {int(row["location"]["address"], 16): (row["bytes_hex"], row["mnemonic"])
                  for row in rows["items"]}
        for addr, (raw, mnemonic) in instructions[name].items():
            observed = actual.get(addr)
            assert observed and bytes.fromhex(observed[0]) == bytes.fromhex(raw), (name, addr, observed, raw)
            assert normalize(observed[1]) == normalize(mnemonic), (name, addr, observed, mnemonic)
        for index, (result, run) in enumerate(zip(results, case.runs)):
            value, memory, address_reg = runs[name, index]
            observed = bytearray(run.seed)
            for write in result["written_ranges"]["items"]:
                start = int(write["address"], 16)
                for offset, byte in enumerate(bytes.fromhex(write["hex"])):
                    at = start + offset - run.seed_address
                    if 0 <= at < len(observed):
                        observed[at] = byte
            assert result["unlifted_steps"] == 0, (name, result)
            assert (result["return_value_dec"], observed, result["registers"][run.address_reg]) == (
                value, memory, address_reg), (name, index, result, memory.hex(), hex(address_reg))
        print(f"  {name} matched {len(instructions[name])} instructions and {len(results)} execution vectors")


def create_manifest(root: Path, host: Path, hsm: Path, private=False):
    paths = (host, hsm)
    cores = []
    for index, (name, architecture) in enumerate([("host", "TriCore"), ("hsm", "Thumb")]):
        partitions = [{"name": "code", "path": str(paths[index]), "base": BASE}]
        if private:
            ram = root / f"{name}_ram.bin"
            ram.write_bytes((name + " private RAM").encode().ljust(16, b"\0"))
            partitions.append({"name": "local RAM", "path": str(ram), "base": PRIVATE_RAM,
                               "executable": False, "writable": True})
        cores.append({"name": name, "architecture": architecture, "entry": BASE,
                      "entries": {f"{name}_entry": BASE}, "partitions": partitions})
    regions = [] if private else [
        {"name": name, "kind": "mailbox", "size": 4,
         "views": {"host": HOST_MAILBOX + offset, "hsm": HSM_MAILBOX + offset}}
        for offset, name in [(0, "HT2HSM"), (4, "HSM2HT")]
    ]
    return {"cores": cores, "shared_regions": regions}


def assemble(binary, root, label, manifest):
    manifest_path = root / f"{label}.json"
    manifest_path.write_text(json.dumps(manifest))
    db = root / f"{label}.zeusdb"
    result = O1["cli"](binary, f"Assemble {label}", "assemble-flash",
                       "--manifest", str(manifest_path), "--project", str(db))
    assert result["project"] == str(db) and db.exists(), result
    return db


def graph(binary: Path, db: Path):
    items, regions, xrefs = [O1["unwrap"](r) for r in O1["mcp"](binary, f"IPC {db.stem}",
        ["--project", str(db)], [
            O1["ecu"]("soc_ipc_graph"), O1["ecu"]("soc_ipc_graph", view="regions"),
            ("zeus_workspace", {"action": "xrefs", "kind": "soc_ipc"}),
        ])]
    return items["items"], regions["items"], xrefs["xrefs"]


def check_edges(binary, db, expected, hsm_instructions=None, private=False,
                host_instructions=(BASE + 8, BASE + 12)):
    edges, regions, xrefs = graph(binary, db)
    assert len(edges) == len(xrefs) == expected, (db, edges, xrefs)
    if private:
        assert any(region["inferred"] and set(region["views"].values()) == {PRIVATE_RAM}
                   for region in regions), regions
    if expected:
        by_name = {edge["region"]: edge for edge in edges}
        command, response = by_name["HT2HSM"], by_name["HSM2HT"]
        for edge, writer, waddr, reader, raddr in [
            (command, "host", HOST_MAILBOX, "hsm", HSM_MAILBOX),
            (response, "hsm", HSM_MAILBOX + 4, "host", HOST_MAILBOX + 4),
        ]:
            assert edge["evidence"] == "declared_region_static_access", edge
            assert (edge["writer"]["core"], edge["writer"]["address"]) == (writer, waddr), edge
            assert (edge["reader"]["core"], edge["reader"]["address"]) == (reader, raddr), edge
        assert (command["writer"]["instruction"], response["reader"]["instruction"]) == host_instructions
        assert (command["reader"]["instruction"], response["writer"]["instruction"]) == hsm_instructions


def check_ipc(binary, root, tri, arm, legacy):
    host_direct = tri / "host_direct.bin"
    direct_offsets = (BASE + 4, BASE + 8)
    for fixture, offsets in [("hsm_straight", (2, 4)), ("hsm_branch", (6, 8)),
                             ("hsm_agree", (12, 14)), ("hsm_loop", (8, 10)), ("hsm_disagree", None)]:
        host = tri / "host.bin" if fixture == "hsm_straight" else host_direct
        manifest = create_manifest(root, host, arm / f"{fixture}.bin")
        db = assemble(binary, root, fixture, manifest)
        access_sites = None if offsets is None else tuple(BASE + off for off in offsets)
        host_offsets = (BASE + 8, BASE + 12) if fixture == "hsm_straight" else direct_offsets
        check_edges(binary, db, 0 if offsets is None else 2, access_sites, host_instructions=host_offsets)
        if legacy and fixture == "hsm_branch":
            old_db = assemble(legacy, root, "legacy_branch", manifest)
            assert len(graph(legacy, old_db)[0]) == 0
            check_edges(binary, old_db, 2, access_sites, host_instructions=direct_offsets)
    if legacy:
        baseline = create_manifest(root, host_direct, arm / "hsm_straight.bin")
        assert len(graph(legacy, assemble(legacy, root, "legacy_straight", baseline))[0]) == 2
    private = create_manifest(root, tri / "host_private.bin", arm / "hsm_private.bin", private=True)
    check_edges(binary, assemble(binary, root, "private", private), 0, private=True)
    if legacy:
        old_private = assemble(legacy, root, "legacy_private", private)
        assert len(graph(legacy, old_private)[0]) == 2
        check_edges(binary, old_private, 0, private=True)
        print("  Rebuilt legacy IPC graph and workspace xrefs on reopen")


def check_vbf(binary, root: Path, host: Path, hsm: Path, legacy):
    # Use the assembled host bytes as data, with checksums generated independently.
    def block(addr, data, crc_source=None):
        checksum = binascii.crc_hqx(data if crc_source is None else crc_source, 0xFFFF)
        return struct.pack(">II", addr, len(data)) + data + struct.pack(">H", checksum)

    def vbf(body, checksum, dfi=0, separator="\n"):
        if isinstance(checksum, int):
            checksum = hex(checksum)
        field = "" if checksum is None else f"file_checksum = {checksum};"
        return (f'vbf_version = 2.4; /* header }} */ header {{ call = {BASE:#x}; '
                f'description = {{"text; file_checksum = 0xbad; }}"}}; '
                f'data_format_identifier = {dfi:#x}; {field} }}{separator}').encode() + body

    raw = host.read_bytes()
    first = block(BASE, raw)
    second = block(BASE + 0x1000, b"VC18")
    body = first + second
    complete_checksum = binascii.crc32(body)
    whitespace_body = block(0x20000000, b"calibration") + first
    vbf_path = root / "host.vbf"
    manifest = create_manifest(root, vbf_path, hsm)
    manifest["cores"][0]["partitions"][0].pop("base")
    for label, payload in [
        ("valid_body_crc", vbf(body, complete_checksum)),
        ("valid_legacy_crc", vbf(body, binascii.crc32(first[:-2] + second[:-2]))),
        ("valid_decoded_crc", vbf(compressed := block(BASE, zlib.compress(raw), raw), binascii.crc32(compressed), 0x10)),
        ("absent_file_crc", vbf(body, None)),
        ("valid_no_separator", vbf(whitespace_body, binascii.crc32(whitespace_body), separator="")),
        ("valid_crlf_separator", vbf(whitespace_body, binascii.crc32(whitespace_body), separator="\r\n")),
    ]:
        vbf_path.write_bytes(payload)
        check_edges(binary, assemble(binary, root, label, manifest), 2, (BASE + 2, BASE + 4))
    corrupt_block_crc = body[:-1] + bytes([body[-1] ^ 1])
    corrupt_payload = body[:8] + bytes([body[8] ^ 1]) + body[9:]
    legacy_header = (f"vbf_version = 2.4;\nheader {{\n  call = {BASE:#x};\n"
                     f"  file_checksum = {complete_checksum:#x};\n}}\n").encode()
    legacy_corrupt = legacy_header + body[:-3] + bytes([body[-3] ^ 1]) + body[-2:]
    for label, payload, reason in [
        ("corrupt_block_crc", vbf(corrupt_block_crc, binascii.crc32(corrupt_block_crc)), "block CRC-16 mismatch at 0x80011000"),
        ("corrupt_payload", vbf(corrupt_payload, binascii.crc32(corrupt_payload)), "block CRC-16 mismatch at 0x80010000"),
        ("legacy_corrupt_vbf", legacy_corrupt, "block CRC-16 mismatch at 0x80011000"),
        ("corrupt_file_crc", vbf(body, complete_checksum ^ 1), "file_checksum CRC-32 mismatch"),
        ("oversized_file_crc", vbf(body, "0x100000000"), "Invalid VBF file_checksum"),
        ("duplicate_file_crc", vbf(body, f"{complete_checksum:#x}; file_checksum = {complete_checksum:#x}"),
         "multiple file_checksum fields"),
        ("trailing_byte", vbf(body + b"\x00", complete_checksum), "trailing bytes"),
    ]:
        vbf_path.write_bytes(payload)
        if legacy and label == "legacy_corrupt_vbf":
            assemble(legacy, root, "old_imported_corrupt_vbf", manifest)
        manifest_path = root / f"{label}.json"
        manifest_path.write_text(json.dumps(manifest))
        output = root / f"{label}.zeusdb"
        proc = subprocess.run(["/usr/bin/time", "-l", str(binary), "ecu", "assemble-flash",
                               "--manifest", str(manifest_path), "--project", str(output)],
                              capture_output=True, text=True, timeout=30)
        assert proc.returncode != 0 and reason in proc.stderr and not output.exists(), (label, proc.stderr)
        rss = re.search(r"(\d+)\s+maximum resident set size", proc.stderr)
        elapsed = re.search(r"([\d.]+)\s+real", proc.stderr)
        assert rss and elapsed and 0 < (peak := int(rss[1]) / (1024 * 1024)) < 200, proc.stderr
        print(f"{label}: rejected before project creation, wall={elapsed[1]}s peak_rss={peak:.2f} MiB")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zeus", type=Path, default=ROOT / "target/release/zeus-headless")
    parser.add_argument("--ghidra-headless", type=Path, required=True)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--legacy-zeus", type=Path)
    args = parser.parse_args()
    env = dict(os.environ, GHIDRA_HEADLESS_MAXMEM="512M")
    if args.java_home:
        env.update(JAVA_HOME=str(args.java_home), PATH=str(args.java_home / "bin") + os.pathsep + env.get("PATH", ""))
    binary = args.zeus.resolve()
    legacy = args.legacy_zeus.resolve() if args.legacy_zeus else None
    with tempfile.TemporaryDirectory(prefix="hoz-o1-5-") as folder:
        directory = Path(folder).resolve()
        tri, arm = directory / "tricore", directory / "thumb"
        hosts, peers = tricore_fixtures(), thumb_fixtures()
        for path, language, cases, architecture in [
            (tri, "tricore:LE:32:default", hosts, "tricore"),
            (arm, "ARM:LE:32:Cortex", peers, "thumb"),
        ]:
            reference = ghidra_build(args.ghidra_headless.resolve(), env, path, language, cases)
            check_execution(binary, path, cases, reference, architecture)
        check_ipc(binary, directory, tri, arm, legacy)
        check_vbf(binary, directory, tri / "host.bin", arm / "hsm_straight.bin", legacy)
        print("O1.5 PASS")


if __name__ == "__main__":
    main()
