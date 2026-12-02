#!/usr/bin/env python3
"""Check offline calibration recovery against independent firmware and wire fixtures."""

from __future__ import annotations

import argparse
from decimal import Decimal
from pathlib import Path
import struct
import tempfile

from capture_fixtures import can_captures, ethernet_captures, XCP_MASTER, XCP_SLAVE
from firmware_fixtures import (
    BASE, CUBE_AXES, CUBE_GRID, CUBOID, DEM, DTC_CODES, GRID, NVM, O1, O2, RAM, ROOT,
    TC_CUBE_HELPER, TC_DTC_HANDLER, TC_HELPER, THUMB_BASE, THUMB_CURVE, THUMB_GRID, THUMB_HELPER,
    X, Y, asap2, build, torque,
)

MCP = O1["mcp"]
UNWRAP = O1["unwrap"]
ECU = O1["ecu"]


def cli(binary, label, *args):
    return O1["cli"](binary, label, *map(str, args))


def maps_by_address(result):
    return {item["address"]: item for item in result["maps"]}


def verify_disassembly(reply, instructions, offset):
    seen = {int(row["location"]["address"], 16): row["bytes_hex"] for row in reply["items"]}
    for address, (raw, _, _) in instructions.items():
        if address + offset in seen:
            assert seen[address + offset] == raw, (hex(address + offset), raw, seen)
    return seen


def check_firmware(binary, directory, manifest, thumb, tc_oracle, thumb_oracle, a2l):
    db = directory / "engine.zeusdb"
    cli(binary, "Assemble calibration project", "assemble-flash", "--manifest", manifest, "--project", db)
    args = ["--project", str(db)]
    stock = cli(binary, "TriCore blind calibration recovery", "maps", *args)
    maps = maps_by_address(stock)
    assert set(maps) == {GRID, CUBE_GRID, CUBOID}, [(hex(va), row["kind"]) for va, row in maps.items()]
    two = maps[GRID]
    assert (two["kind"], two["element_type"], two["nx"], two["ny"]) == ("map_2d_separate", "f32", 5, 4)
    assert (two["x_axis_va"], two["y_axis_va"], two["values_va"]) == (X, Y + 2, GRID)
    assert two["interpolation_helper"] == TC_HELPER
    assert two["z_preview"] == [torque(i % 5, i // 5) for i in range(8)]
    separate = maps[CUBE_GRID]
    assert (separate["kind"], separate["element_type"], separate["nx"], separate["ny"], separate["nz"]) == (
        "cuboid_3d_separate", "i16", 4, 3, 3)
    assert [separate[f"{axis}_axis_va"] for axis in "xyz"] == CUBE_AXES
    assert separate["interpolation_helper"] == TC_CUBE_HELPER
    inline = maps[CUBOID]
    assert (inline["kind"], inline["element_type"], inline["nx"], inline["ny"], inline["nz"]) == (
        "cuboid_3d", "i32", 4, 3, 3)
    assert inline["x_axis_raw"] == [-120000, -30000, 60000, 150000]
    assert inline["values_va"] == CUBOID + 6 + 10 * 4

    bsw = cli(binary, "NvM, Dem and Dcm recovery", "autosar", *args)["autosar"]
    nvm_rows = bsw["nvm_blocks"]
    assert [row["block_id"] for row in nvm_rows] == [71, 72, 73], nvm_rows
    assert [row["table_va"] for row in nvm_rows] == [NVM] * 3
    assert [row["block_length"] for row in nvm_rows] == [12, 13, 14]
    assert [row["crc_type"] for row in nvm_rows] == ["crc8", "crc16", "crc32"]
    assert [row["block_management"] for row in nvm_rows] == ["native", "redundant", "dataset"]
    assert [row["ram_block_va"] for row in nvm_rows] == [RAM, RAM + 32, RAM + 64]
    dem = bsw["dem_dtcs"]
    assert [(item["table_va"], item["event_id"], item["dtc_code"]) for item in dem] == [
        (DEM, 31 + i, code) for i, code in enumerate(DTC_CODES)]
    assert [item["dtc_text"] for item in dem] == ["P0300-00", "C1112-03", "U0137-08"]
    assert [item["debounce_pass_threshold"] for item in dem] == [-5, -6, -7]
    assert all(item["linked_sid_19_handler"] == TC_DTC_HANDLER for item in dem), dem
    assert any(row["sid"] == 0x19 and row["handler_va"] == TC_DTC_HANDLER for row in bsw["dcm_sids"])

    th_args = ["--raw", f"thumb:{THUMB_BASE:#x}:little", "--", str(thumb)]
    thumb_maps = maps_by_address(cli(binary, "Stripped Thumb signed maps", "maps",
                                    "--interp-helpers", f"{THUMB_HELPER:#x}", *th_args))
    assert set(thumb_maps) == {THUMB_GRID, THUMB_CURVE}, thumb_maps
    assert (thumb_maps[THUMB_GRID]["element_type"], thumb_maps[THUMB_GRID]["kind"]) == ("i16", "map_2d_separate")
    assert thumb_maps[THUMB_GRID]["x_axis_raw"] == [-40, -10, 20, 60, 140]
    assert thumb_maps[THUMB_GRID]["z_preview"][0] == -80
    assert thumb_maps[THUMB_CURVE]["kind"] == "curve_1d"
    assert thumb_maps[THUMB_CURVE]["element_type"] == "i16"
    th_disasm = UNWRAP(MCP(binary, "Thumb independent assembly bytes", th_args, [
        ("zeus_function", {"location": hex(THUMB_BASE), "view": "assembly", "page": {"limit": 64}})
    ])[0])
    th_seen = verify_disassembly(th_disasm, thumb_oracle, THUMB_BASE - O2["BASE"])
    assert all(va in th_seen for va in [THUMB_BASE, THUMB_BASE + 2, THUMB_BASE + 4 + 2]), th_seen

    export = directory / "recovered.a2l"
    physical = cli(binary, "Typed A2L export and physical ranges", "maps", "--a2l", a2l,
                   "--export-a2l", export, *args)
    named = maps_by_address(physical)[GRID]
    assert named["name"] == "TorqueLimit"
    assert named["x_axis_physical"] == [800, 1600, 2400, 3600, 6000]
    assert named["y_axis_physical"] == [10, 25, 60, 100]
    assert named["z_preview_physical"][:3] == [30, 35, 40]
    assert "800..6000 rpm" in named["annotation"] and "Nm" in named["annotation"], named
    imported = cli(binary, "Reparse synthesized A2L", "parse-bus", "--a2l", export)["a2l"]
    assert sorted(row["kind"] for row in imported["characteristics"]) == ["CUBOID", "CUBOID", "MAP"]
    assert {row["address"] for row in imported["axis_pts"]} == {X, Y, *CUBE_AXES}
    replayed = maps_by_address(cli(binary, "Reopen typed A2L layouts with firmware", "maps", "--a2l", export, *args))
    for va, original in maps.items():
        for field in ["nx", "ny", "nz", "element_type", "x_axis_va", "y_axis_va", "z_axis_va", "values_va", "z_preview"]:
            assert replayed[va][field] == original[field], (hex(va), field, replayed[va], original)
    return db, two


def check_mcp(binary, db, a2l, capture, two, tc_oracle):
    site = next(va for va in two["xref_sites"] if tc_oracle.get(va - BASE + O2["BASE"], ("", "", ""))[1] == "call")
    args = ["--project", str(db)]
    calls = [
        ("zeus_overview", {}),
        ("zeus_note", {"revision": 1, "location": hex(site), "note": "Original analyst note"}),
        ECU("maps", a2l_path=str(a2l), apply_annotations=True, revision=999),
        ECU("maps", a2l_path=str(a2l), apply_annotations=True),
        ECU("maps", a2l_path=str(a2l), limit=0),
        ECU("maps", a2l_path=str(a2l), limit=1, apply_annotations=True, revision=1),
        ECU("maps", a2l_path=str(a2l), offset=1, limit=1),
        ECU("maps", a2l_path=str(a2l), apply_annotations=True, revision=1),
        ("zeus_function", {"location": hex(site), "view": "assembly", "page": {"limit": 64}}),
        ("zeus_decompile_ssa", {"location": hex(site)}),
        ECU("autosar", view="nvm_blocks", offset=1, limit=1),
        ECU("autosar", view="dem_dtcs", offset=2, limit=1),
        ECU("parse_bus", capture_path=str(capture), view="xcp_events", offset=2, limit=1),
        ECU("ovc_overlay", block=7, enabled=True, revision=1, address=hex(GRID), length=4),
        ECU("maps", a2l_path=str(a2l), apply_annotations=True, revision=1),
        ECU("maps", a2l_path=str(a2l), limit=1, apply_annotations=True, revision=2),
        ("zeus_decompile_ssa", {"location": hex(site)}),
        ECU("ovc_overlay", block=7, enabled=False, revision=2),
        ECU("maps", a2l_path=str(a2l), limit=1),
    ]
    replies = MCP(binary, "MCP pages, revision gates, SSA comments and OVC reads", args, calls)
    errors = {2: "stale", 3: "revision", 4: "limit", 14: "stale"}
    for idx, reason in errors.items():
        assert replies[idx].get("isError") and reason in replies[idx]["content"][0]["text"].lower(), replies[idx]
    out = [None if idx in errors else UNWRAP(row) for idx, row in enumerate(replies)]
    assert out[0]["artifact"]["mapping_revision"] == 1
    assert out[5]["annotations_applied"] >= 2 and out[5]["next_offset"] == 1
    assert out[6]["maps"][0]["address"] == CUBE_GRID
    assert out[7]["annotations_applied"] == 0
    seen = verify_disassembly(out[8], tc_oracle, BASE - O2["BASE"])
    assert site in seen
    assert any("Nm" in row.get("comment", "") for row in out[8]["items"]), out[8]
    assert any("TorqueLimit" in line["text"] and "Nm" in line["text"] for line in out[9]["lines"]), out[9]
    assert out[10]["items"][0]["block_id"] == 72 and out[10]["next_offset"] == 2
    assert out[11]["items"][0]["event_id"] == 33 and out[11]["next_offset"] is None
    assert out[12]["items"][0]["command_name"] == "UPLOAD" and out[12]["next_offset"] == 3
    assert bytes.fromhex(out[13]["memory"]["hex"]) == struct.pack("<f", 7.0)
    assert out[15]["maps"][0]["z_preview_physical"][0] == 38.0
    assert any("Z=38.." in line["text"] for line in out[16]["lines"]), out[16]
    assert out[18]["maps"][0]["z_preview_physical"][0] == 30.0


def events_by_name(events, name):
    return [row for row in events if row["command_name"] == name]


def check_bus(binary, db, a2l, asc, blf, udp, tcp):
    base = ["--project", db, "--a2l", a2l]
    for path in (asc, blf):
        capture = cli(binary, f"Decode {path.suffix} XCP and CCP", "parse-bus", "--capture", path)["capture"]
        events = capture["xcp_events"]
        assert len(events) == 16, events
        assert events[0]["byte_order"] == "Little" and events[0]["address_granularity"] == 1
        upload = events_by_name(events, "UPLOAD")
        assert [row["address"] for row in upload] == [(GRID + 28) | 0x20000000, (GRID + 36) | 0x20000000]
        assert [row["error_name"] for row in events if row["status"] == "error"] == ["ERR_ACCESS_LOCKED", "ERR_CMD_SYNTAX"]
        samples = capture["xcp_daq_samples"]
        assert [row["address"] for row in samples] == [GRID | 0x20000000, RAM]
        assert bytes(samples[0]["raw_bytes"]) == struct.pack("<f", 32.25)
        assert bytes(samples[1]["raw_bytes"]) == struct.pack("<h", -38)
        ccp = capture["ccp_events"]
        assert len(ccp) == 10 and all(row["status"] == "acknowledged" for row in ccp), ccp
        assert [row["mta_index"] for row in events_by_name(ccp, "SET_MTA")] == [1, 0]
        assert len(capture["ccp_daq_samples"]) == 1
        assert bytes(capture["ccp_daq_samples"][0]["raw_bytes"]) == struct.pack("<f", 27.5)

    explicit = cli(binary, "Explicit CAN IDs and CLI pagination", "parse-bus", "--capture", asc,
                   "--xcp-can", f"{XCP_MASTER:#x},{XCP_SLAVE:#x}", "--can-channel", 1,
                   "--view", "xcp_events", "--offset", 3, "--limit", 1)
    assert explicit["items"][0]["command_name"] == "DOWNLOAD" and explicit["next_offset"] == 4

    parsed_udp = cli(binary, "Motorola XCP on UDP PCAPNG", "parse-bus", "--capture", udp)["capture"]
    assert len(parsed_udp["xcp_events"]) == 10
    assert parsed_udp["xcp_events"][0]["byte_order"] == "Big"
    assert parsed_udp["xcp_events"][0]["link"]["transport"] == "xcp_udp"
    assert parsed_udp["xcp_events"][-1]["address"] == GRID + 4
    assert parsed_udp["xcp_events"][-1]["counter"] == 10 and parsed_udp["xcp_events"][-1]["response_counter"] == 210
    parsed_tcp = cli(binary, "Segmented and reordered XCP TCP PCAP", "parse-bus", "--capture", tcp)["capture"]
    assert len(parsed_tcp["xcp_events"]) == 5, parsed_tcp
    assert parsed_tcp["xcp_events"][0]["address_granularity"] == 2
    assert parsed_tcp["xcp_events"][0]["link"]["transport"] == "xcp_tcp"
    assert [row["address"] for row in parsed_tcp["xcp_events"][2:]] == [GRID // 2 + i * 2 for i in range(3)]
    assert parsed_tcp["xcp_events"][-1]["status"] == "malformed"

    corr = cli(binary, "CAN bus to map cells, engineering units and DTC handler", "correlate",
               "--capture", asc, *base)["correlation"]
    dtc = corr["dtc_correlations"]
    assert len(dtc) == 1 and dtc[0]["event_id"] == 31 and dtc[0]["status"] == 0x2f
    assert dtc[0]["linked_sid_19_handler"] == TC_DTC_HANDLER
    rows = corr["calibration_correlations"]
    [patch] = [row for row in rows if row["observation"] == "DOWNLOAD" and row["status"] == "acknowledged"]
    assert patch["normalized_va"] == GRID + 32
    [cell] = patch["map_cells"]
    assert (cell["x_idx"], cell["y_idx"], cell["z_idx"]) == (3, 1, 0)
    assert cell["physical_value"] == 161.0
    assert any(ref["function_address"] is not None for ref in patch["firmware_xrefs"])
    sample = next(row for row in rows if row["observation"] == "DAQ" and row["link"]["transport"] == "xcp_can")
    assert any(item["name"] == "TorqueSample" and item["physical_value"] == 139.0 for item in sample["a2l_matches"])
    ccp_sample = next(row for row in rows if row["observation"] == "DAQ" and row["link"]["transport"] == "ccp_can")
    assert ccp_sample["map_cells"][0]["physical_value"] == 120.0

    udp_corr = cli(binary, "Independent ASAP2 physical conversion values", "correlate",
                   "--capture", udp, "--view", "calibration_correlations", *base)["items"]
    values = {
        entry["name"]: entry["physical_value"]
        for row in udp_corr if row["observation"] == "SHORT_UPLOAD"
        for entry in row["a2l_matches"]
    }
    raw = Decimal("1.5")
    expected = {
        "Identity": -40,
        "Rational": float((Decimal(11) - 1) / 2),
        "NonlinearRatio": float((8 * raw - 6) / (4 - 2 * raw)),
        "Quadratic": float(Decimal(9).sqrt() - 1),
        "State": "Drive",
        "PressureSample": float(11 + (Decimal(7) - 5) * (26 - 11) / (10 - 5)),
        "ExactSample": -1,
    }
    assert values == expected, (values, expected)
    tcp_corr = cli(binary, "Word-addressed TCP to byte-addressed map", "correlate",
                   "--capture", tcp, "--view", "calibration_correlations", *base)["items"]
    assert tcp_corr[2]["normalized_va"] == GRID + 4 and tcp_corr[2]["map_cells"][0]["x_idx"] == 1


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--zeus", type=Path, default=ROOT / "target/release/zeus-headless")
    parser.add_argument("--ghidra-headless", type=Path, required=True)
    parser.add_argument("--java-home", type=Path, required=True)
    args = parser.parse_args()
    binary = args.zeus.resolve()
    with tempfile.TemporaryDirectory(prefix="hoz-o3-") as name:
        directory = Path(name)
        a2l = asap2(directory)
        asc, blf = can_captures(directory)
        udp, tcp = ethernet_captures(directory)
        manifest, thumb, tc_oracle, thumb_oracle = build(directory, args.ghidra_headless, args.java_home)
        db, two = check_firmware(binary, directory, manifest, thumb, tc_oracle, thumb_oracle, a2l)
        check_mcp(binary, db, a2l, asc, two, tc_oracle)
        check_bus(binary, db, a2l, asc, blf, udp, tcp)
    print("O3 calibration, BSW, capture and correlation verification passed")


if __name__ == "__main__":
    main()
