"""Compare identical passive ECU inputs with an independent oracle and a frozen O3 binary."""

from __future__ import annotations

import argparse
from decimal import Decimal
import hashlib
import json
from pathlib import Path
import random
import re
import secrets
import struct
import subprocess
from tempfile import TemporaryDirectory
import xml.etree.ElementTree as ET
import zipfile

from capture_fixtures import ethernet_frame, pcapng, xcp_packet

ROOT = Path(__file__).resolve().parents[2]
ASAM_ARCHIVE_HASH = "f796077a7e7e323cd25692c41f58363d63a4071e0efa6b0145866d1eef0ce74b"


def cli(binary, *args):
    result = subprocess.run(
        [str(binary), "ecu", *map(str, args)], text=True, capture_output=True, check=False, timeout=90
    )
    if result.returncode:
        raise RuntimeError(f"{binary.name} {args[0]}: {result.stderr or result.stdout}")
    return json.loads(result.stdout)


def udp_trace(path, packets):
    counters = {True: 65533, False: 907}
    frames = []
    for master, payload in packets:
        counter = counters[master]
        counters[master] = (counter + 1) & 0xffff
        if payload is not None:
            frames.append(ethernet_frame(xcp_packet(counter, payload), master))
    path.write_bytes(pcapng(frames))
    return path


def exchange(request, reply):
    return [(True, request), (False, reply)]


def connect(ag=1, max_cto=32):
    mode = {1: 0, 2: 2, 4: 4}[ag]
    return exchange(b"\xff\x00", bytes([0xff, 5, mode, max_cto, 64, 0, 1, 1]))


def read(address, data):
    return exchange(bytes([0xf4, len(data), 0, 0]) + address.to_bytes(4, "little"), b"\xff" + data)


def scoped_measurements(directory, rng):
    base = rng.randrange(0x12000000, 0x30000000, 0x1000)
    # The same names deliberately refer to different conversions and units.
    quantities = [rng.randrange(-1000, 1000) for _ in range(12)]
    expected = {}
    packets = connect()
    sections = ["ASAP2_VERSION 1 71", '/begin PROJECT Fixture ""']
    for i, order in enumerate(("little", "big")):
        name = f"Module{rng.getrandbits(24):06x}"
        keyword = "MSB_LAST" if order == "little" else "MSB_FIRST"
        gain, offset = rng.randrange(2, 10), rng.randrange(-40, 40)
        unit = ["V", "Nm"][i]
        label = f"valid{rng.getrandbits(24)}"
        lower = rng.randrange(10, 90)
        suffix = f"_{rng.getrandbits(32):08x}"
        scale_name, lookup_name, table_name, formula_name = (
            prefix + suffix for prefix in ("Scale", "Lookup", "Table", "Formula")
        )
        # Reuse names across modules even when the names change between seed runs.
        if i == 0:
            shared = scale_name, lookup_name, table_name, formula_name
        else:
            scale_name, lookup_name, table_name, formula_name = shared
        sections.extend([
            f'/begin MODULE {name} ""',
            f'/begin MOD_COMMON "" BYTE_ORDER {keyword} /end MOD_COMMON',
            f'/begin COMPU_METHOD {scale_name} "" LINEAR "%6.1" "{unit}" COEFFS_LINEAR {gain} {offset} /end COMPU_METHOD',
            f'/begin COMPU_METHOD {formula_name} "" FORM "%6.1" "{unit}" /begin FORMULA "({gain * 2} * X1) / 2e0 + ({offset})" /end FORMULA /end COMPU_METHOD',
            f'/begin COMPU_METHOD {lookup_name} "" TAB_VERB "%.0" "" COMPU_TAB_REF {table_name} /end COMPU_METHOD',
            f'/begin COMPU_VTAB_RANGE {table_name} "" 1 {lower} {lower + 10} "{label}" DEFAULT_VALUE "outside" /end COMPU_VTAB_RANGE',
        ])
        for j, value in enumerate([*quantities[i * 6:i * 6 + 6], lower + 4, lower + 12]):
            address = base + i * 0x1000 + j * 4
            signal = f"Channel{j}"
            method = [scale_name, formula_name, lookup_name][j // 3]
            if j == 2:
                shift = rng.randrange(1, 7)
                wire_value = rng.randrange(0, 65536)
                mask = 0x7f << shift
                value = (wire_value & mask) >> shift
                storage = f"UWORD {method} 0 0 0 65535 BIT_MASK {mask:#x}"
                payload = wire_value.to_bytes(2, order)
            else:
                storage = f"SWORD {method} 0 0 -32768 32767"
                payload = value.to_bytes(2, order, signed=True)
            sections.append(f'/begin MEASUREMENT {signal} "" {storage} ECU_ADDRESS {address:#x} /end MEASUREMENT')
            packets.extend(read(address, payload))
            physical = gain * value + offset if j < 6 else label if j == 6 else "outside"
            expected[name, signal] = (address, value, physical, unit if j < 6 else None)
        sections.append("/end MODULE")
    sections.append("/end PROJECT")
    a2l = directory / "scoped.a2l"
    a2l.write_text("\n".join(sections))
    return a2l, udp_trace(directory / "scoped.pcapng", packets), expected


def check_scopes(binary, fixture, raw):
    a2l, capture, expected = fixture
    result = cli(binary, "correlate", "--capture", capture, "--a2l", a2l, *raw)
    # Identify by address as well so a numeric result from the old binary can
    # be scored even when it did not return module provenance.
    rows = {
        item["address"]: (item.get("module"), item["name"], item["raw_value"],
                          item["physical_value"], item["unit"])
        for row in result["correlation"]["calibration_correlations"]
        for item in row["a2l_matches"]
    }
    comparable = [((module, signal, raw_value, physical, unit), rows.get(address))
                  for (module, signal), (address, raw_value, physical, unit) in expected.items()]
    conversions = sum(actual is not None and actual[1:] == want[1:] for want, actual in comparable)
    provenance = sum(actual is not None and actual[0] == want[0] for want, actual in comparable)
    return conversions, provenance


def block_transfers(directory, rng):
    fixtures = []
    for ag in (1, 2, 4):
        max_cto = rng.choice((8, 12, 16, 32))
        capacity = ((max_cto - max(2, ag)) // ag) * ag
        address = rng.randrange(0x10000000, 0x30000000, ag)
        value = rng.randbytes(2 * capacity + rng.randrange(1, capacity // ag + 1) * ag)
        mta = bytes([0xf6, 0, 0, 0]) + address.to_bytes(4, "little")
        for scenario in ("complete", "loss", "early_ack"):
            packets = connect(ag, max_cto) + exchange(mta, b"\xff")
            for offset in range(0, len(value), capacity):
                remaining = (len(value) - offset) // ag
                part = bytes([0xf0 if offset == 0 else 0xef, remaining])
                part += bytes(max(2, ag) - 2) + value[offset:offset + capacity]
                if scenario == "early_ack" and offset:
                    break
                packets.append((True, None if scenario == "loss" and offset == capacity else part))
            packets.append((False, b"\xff"))
            packets.extend(exchange(b"\xf5\x01", b"\xff" + bytes(2 * ag - 1)))
            path = udp_trace(directory / f"download-{ag}-{scenario}.pcapng", packets)
            fixtures.append((path, scenario == "complete", address, ag, value, capacity))
    return fixtures


def check_blocks(binary, fixtures):
    score = 0
    for path, complete, address, ag, value, capacity in fixtures:
        events = cli(binary, "parse-bus", "--capture", path)["capture"]["xcp_events"]
        transfer = next(event for event in events if event["command_name"] == "DOWNLOAD")
        upload = next(event for event in events if event["command_name"] == "UPLOAD")
        if complete:
            chunks = transfer.get("download_fragments", [])
            offsets = list(range(0, len(value), capacity))
            score += (
                transfer["status"] == "acknowledged"
                and bytes(transfer["raw_bytes"]) == value
                and [o["byte_offset"] for o in chunks] == offsets
                and [o["byte_count"] for o in chunks] == [min(capacity, len(value) - off) for off in offsets]
                and upload["address"] == address + len(value) // ag
            )
        else:
            score += transfer["status"] == "malformed" and upload["address"] is None
    return score


def compiled_flash(directory, rng, clang, objcopy):
    code_base, data_base, ram_base = 0x80000000, 0x81000000, 0x70000000
    code = directory / "ret.bin"
    code.write_bytes(bytes.fromhex("0090"))
    cal = bytearray(b"\xff") * (7 * 1024 * 1024)
    map_off = rng.randrange(4, 7) * 1024 * 1024 - 2
    nvm_off = 6 * 1024 * 1024 + rng.randrange(0, 0x400, 4)
    dem_off = nvm_off + 0x400
    first_id = rng.randrange(700, 1500)
    nx, ny = rng.randrange(5, 11), rng.randrange(4, 9)
    x = list(range(-100, -100 + nx * 10, 10))
    y = list(range(30, 30 + ny * 13, 13))
    scale = rng.randrange(1, 6)
    grid = [scale * i + 7 * j + 10 for j in range(ny) for i in range(nx)]
    source = f"""
typedef unsigned short u16;
typedef unsigned int u32;
typedef unsigned char u8;
struct __attribute__((packed)) Map {{ u16 nx, ny; float x[{nx}], y[{ny}], z[{nx * ny}]; }};
__attribute__((used, section(".fixture_map")))
const struct Map calibration = {{ {nx}, {ny},
    {{{', '.join(map(str, x))}}}, {{{', '.join(map(str, y))}}}, {{{', '.join(map(str, grid))}}} }};
struct NvM {{ u16 id, size; u32 ram, rom; u8 crc, management; u16 reserved; }};
struct Dem {{ u16 event; u8 severity, reserved; u32 dtc; short fail, pass; }};
"""
    block_ids = list(range(first_id, first_id + rng.randrange(3, 8)))
    dtcs = [rng.randrange(0x10000, 0xa00000) for _ in block_ids]
    for key, rows in [
        ("NvM", [(i, 11 + j, ram_base + j * 32, data_base + 0x2000 + j * 32,
                  j % 4, j % 3, 0) for j, i in enumerate(block_ids)]),
        ("Dem", [(i, 0x40, 0, dtc, 13 + j, -7 - j)
                  for j, (i, dtc) in enumerate(zip(block_ids, dtcs))]),
    ]:
        data = ", ".join("{" + ", ".join(map(str, row)) + "}" for row in rows)
        source += f'__attribute__((used, section(".fixture_{key}"))) const struct {key} rows_{key}[] = {{{data}}};\n'
    c_file = directory / "fixture.c"
    c_file.write_text(source)
    obj = directory / "fixture.o"
    subprocess.run([clang, "--target=armv7-none-eabi", "-std=c11", "-O2", "-c", c_file, "-o", obj],
                   check=True, timeout=30)
    for key, offset in (("map", map_off), ("NvM", nvm_off), ("Dem", dem_off)):
        part = directory / f"fixture_{key}.bin"
        copied = directory / f"copied_{key}.o"
        subprocess.run([objcopy, "--dump-section", f".fixture_{key}={part}", obj, copied],
                       check=True, timeout=30)
        encoded = part.read_bytes()
        cal[offset:offset + len(encoded)] = encoded
    (directory / "flash.bin").write_bytes(cal)
    (directory / "ram.bin").write_bytes(bytes(0x200))
    manifest = directory / "flash.json"
    manifest.write_text(json.dumps({"cores": [{"name": "ECU", "architecture": "TriCore",
        "entry": code_base, "partitions": [
            {"name": "Code", "path": code.name, "base": code_base, "executable": True},
            {"name": "Flash", "path": "flash.bin", "base": data_base},
            {"name": "RAM", "path": "ram.bin", "base": ram_base, "writable": True},
        ]}]}))
    return manifest, (data_base + map_off, x, y, grid), (data_base + nvm_off, block_ids), (data_base + dem_off, dtcs)


def check_flash(binary, directory, fixture):
    manifest, (address, x, y, grid), (nvm_address, block_ids), (dem_address, dtcs) = fixture
    project = directory / f"{binary.parents[2].name}.zeusdb"
    cli(binary, "assemble-flash", "--manifest", manifest, "--project", project)
    maps = cli(binary, "maps", "--project", project)["maps"]
    autosar = cli(binary, "autosar", "--project", project)["autosar"]
    map_ok = (
        len(maps) == 1 and maps[0]["address"] == address
        and maps[0]["x_axis_raw"] == x[:8] and maps[0]["y_axis_raw"] == y[:8]
        and (maps[0]["nx"], maps[0]["ny"]) == (len(x), len(y))
        and maps[0]["z_preview"] == grid[:8]
    )
    nvm_ok = [(row["table_va"], row["block_id"]) for row in autosar["nvm_blocks"]] == [
        (nvm_address, block) for block in block_ids]
    dem_ok = [(row["table_va"], row["dtc_code"]) for row in autosar["dem_dtcs"]] == [
        (dem_address, dtc) for dtc in dtcs]
    return sum((map_ok, nvm_ok, dem_ok))


def intel_hex_map(data):
    memory = {}
    upper = 0
    for line in data.decode("ascii").strip().strip("\x1a").splitlines():
        if not line:
            continue
        assert line.startswith(":")
        record = bytes.fromhex(line[1:])
        assert not sum(record) % 256 and record[0] == len(record) - 5
        address = int.from_bytes(record[1:3], "big")
        kind, payload = record[3], record[4:-1]
        if kind == 4:
            upper = int.from_bytes(payload, "big") << 16
        elif kind == 0:
            for offset, byte in enumerate(payload):
                location = upper + address + offset
                assert location not in memory
                memory[location] = byte
        elif kind == 1:
            break
        else:
            raise ValueError(f"Unexpected Intel HEX record {kind}")
    return memory


def asam_reference(directory, archive_path):
    digest = hashlib.sha256(archive_path.read_bytes()).hexdigest()
    if digest != ASAM_ARCHIVE_HASH:
        raise ValueError(f"Unexpected ASAM archive SHA-256 {digest}")
    with zipfile.ZipFile(archive_path) as archive:
        a2l = directory / "ASAP2_Demo_V171.a2l"
        flash = directory / "ASAP2_Demo_V171.hex"
        a2l.write_bytes(archive.read(a2l.name))
        flash.write_bytes(archive.read(flash.name))
        memory = intel_hex_map(flash.read_bytes())
        cdf = ET.fromstring(archive.read("ASAP2_Demo_V171.CDFX"))
    text = re.sub(r"/\*.*?\*/", "", a2l.read_text(encoding="utf-8-sig"), flags=re.S)
    names = dict(re.findall(r'/begin\s+CHARACTERISTIC\s+(\S+)\s+"(?:[^"\\]|\\.)*"\s+VALUE\s+(0x[0-9a-fA-F]+)', text))
    expected = {}
    for item in cdf.findall(".//SW-INSTANCE"):
        name = item.findtext("SHORT-NAME")
        physical = item.findall("./SW-VALUE-CONT/SW-VALUES-PHYS/V")
        if item.findtext("CATEGORY") == "VALUE" and name in names and len(physical) == 1:
            address = int(names[name], 16)
            if all(address + i in memory for i in range(8)):
                expected[name] = (address, Decimal(physical[0].text))
    packets = connect()
    for address in sorted({addr for addr, _ in expected.values()}):
        packets.extend(read(address, bytes(memory[address + i] for i in range(8))))
    instances = {item.findtext("SHORT-NAME"): item for item in cdf.findall(".//SW-INSTANCE")}
    curves = {}
    for name, item in instances.items():
        if item.findtext("CATEGORY") != "CURVE":
            continue
        values = decimals(item, "./SW-VALUE-CONT/SW-VALUES-PHYS//V")
        axis = item.find("./SW-AXIS-CONTS/SW-AXIS-CONT")
        points = []
        if axis is not None:
            shared = instances.get(axis.findtext("SW-INSTANCE-REF"))
            points = (
                decimals(shared, "./SW-VALUE-CONT/SW-VALUES-PHYS//V")
                if shared is not None else decimals(axis, "./SW-VALUES-PHYS//V")
            )
        if values:
            curves[name] = (values, points)
    return a2l, udp_trace(directory / "asam.pcapng", packets), expected, flash, curves


def decimals(element, selector):
    return [Decimal(value.text) for value in element.findall(selector)]


def agrees_with_decimal(value, wanted):
    # CDFX records rounded display values.
    tolerance = Decimal("0.5").scaleb(wanted.as_tuple().exponent)
    return isinstance(value, (int, float)) and abs(Decimal(str(value)) - wanted) <= tolerance


def score_asam(binary, fixture, raw):
    a2l, capture, expected, _, _ = fixture
    result = cli(binary, "correlate", "--capture", capture, "--a2l", a2l, *raw)
    rows = {}
    for row in result["correlation"]["calibration_correlations"]:
        for item in row["a2l_matches"]:
            if item["address"] == row["normalized_va"]:
                rows[item["name"]] = item["physical_value"]
    correct, mismatches, unresolved = 0, [], []
    for name, (_, wanted) in expected.items():
        value = rows.get(name)
        if value is None:
            unresolved.append(name)
        elif agrees_with_decimal(value, wanted):
            correct += 1
        else:
            mismatches.append((name, str(wanted), value))
    return correct, mismatches, unresolved


def score_asam_curves(binary, directory, fixture):
    a2l, _, _, flash, curves = fixture
    manifest = directory / "asam.json"
    # A sparse Intel HEX image supplies only calibration bytes. A separate
    # Thumb return instruction provides the ECU project's entry point.
    (directory / "entry.bin").write_bytes(bytes.fromhex("7047"))
    manifest.write_text(json.dumps({"cores": [{"name": "ASAM reference", "architecture": "Thumb",
        "entry": 0x08000001, "partitions": [
            {"name": "Entry", "path": "entry.bin", "base": 0x08000000, "executable": True},
            {"name": "Calibration", "path": flash.name, "executable": False},
        ]}]}))
    project = directory / "asam.zeusdb"
    cli(binary, "assemble-flash", "--manifest", manifest, "--project", project)
    rows = {}
    offset = 0
    while offset is not None:
        page = cli(binary, "maps", "--project", project, "--a2l", a2l,
                   "--offset", offset, "--limit", 64)
        rows.update({row["name"]: row for row in page["maps"]})
        offset = page["next_offset"]
    project.unlink()

    def matches_preview(expected, observed):
        limit = min(8, len(expected))
        return len(observed) == limit and all(
            agrees_with_decimal(got, wanted) for got, wanted in zip(observed, expected[:limit])
        )

    verified, mismatches, unresolved = 0, [], []
    for name, (values, axis) in curves.items():
        row = rows.get(name)
        if not row or not row.get("values_va") or not row.get("z_preview_physical"):
            unresolved.append(name)
        elif (row["nx"] == len(values) and matches_preview(values, row["z_preview_physical"])
              and (not axis or matches_preview(axis, row["x_axis_physical"]))):
            verified += 1
        else:
            mismatches.append(name)
    return verified, mismatches, unresolved


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--candidate", type=Path, default=ROOT / "target/release/zeus-headless")
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--seed", type=lambda x: int(x, 0))
    parser.add_argument("--clang", default="clang")
    parser.add_argument("--objcopy", default="llvm-objcopy")
    parser.add_argument("--asam-archive", type=Path)
    args = parser.parse_args()
    seed = secrets.randbits(64) if args.seed is None else args.seed
    print(f"Fixture seed {seed:#018x}")
    with TemporaryDirectory(prefix="hoz-o3-qualification-") as temporary:
        directory = Path(temporary)
        rng = random.Random(seed)
        firmware = compiled_flash(directory, rng, args.clang, args.objcopy)
        raw = ["--raw", "tricore:0x80000000:little", "--", directory / "ret.bin"]
        scopes = scoped_measurements(directory, rng)
        blocks = block_transfers(directory, rng)
        asam = asam_reference(directory, args.asam_archive) if args.asam_archive else None
        binaries = [("baseline", args.baseline), ("candidate", args.candidate)]
        for name, binary in binaries:
            if binary is None:
                continue
            binary = binary.resolve()
            print(f"{name} SHA-256 {hashlib.sha256(binary.read_bytes()).hexdigest()}")
            scores = (check_scopes(binary, scopes, raw), check_blocks(binary, blocks),
                      check_flash(binary, directory, firmware))
            scope_count = len(scopes[2])
            maxima = ((scope_count, scope_count), len(blocks), 3)
            print(f"{name} scoped conversions {scores[0][0]}/{scope_count}, "
                  f"module provenance {scores[0][1]}/{scope_count}, "
                  f"block cases {scores[1]}/{maxima[1]}, deep-flash checks {scores[2]}/3")
            if asam:
                correct, mismatches, unresolved = score_asam(binary, asam, raw)
                print(f"{name} ASAM scalars {correct}/{len(asam[2])} matched, "
                      f"{len(mismatches)} disagreed, {len(unresolved)} unresolved")
                for field in mismatches:
                    print(f"  mismatch {field}")
                for field in unresolved:
                    print(f"  unresolved {field}")
                correct, mismatches, unresolved = score_asam_curves(binary, directory, asam)
                print(f"{name} ASAM curves {correct}/{len(asam[4])} matched shape and preview, "
                      f"{len(mismatches)} disagreed, {len(unresolved)} unresolved")
                for field in mismatches:
                    print(f"  curve mismatch {field}")
                for field in unresolved:
                    print(f"  unresolved curve {field}")
            if name == "candidate" and scores != maxima:
                raise SystemExit("Generated qualification checks failed.")


if __name__ == "__main__":
    main()
