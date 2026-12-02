"""Compare HoZ and stock Ghidra on one stripped firmware copy, scored after analysis."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
from tempfile import TemporaryDirectory
from time import monotonic


def run(*args, timeout=120, **kwargs):
    result = subprocess.run(list(map(str, args)), text=True, capture_output=True,
                            timeout=timeout, **kwargs)
    if result.returncode:
        raise RuntimeError(f"{args[0]} failed\n{result.stdout[-4000:]}\n{result.stderr[-4000:]}")
    return result.stdout


def oracle(elf, llvm, function_pattern, table_pattern):
    functions, tables = {}, {}
    for line in run(llvm / "llvm-nm", "-C", "--defined-only", "--print-size", "--radix=x", elf).splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) != 4:
            continue
        address, size, kind, name = fields
        if kind in "TtWw" and re.search(function_pattern, name):
            functions[int(address, 16) & ~1] = name
        elif kind in "RrDdVv" and re.search(table_pattern, name) and int(size, 16):
            tables[int(address, 16)] = name
    assembly = run(llvm / "llvm-objdump", "-d", "--triple=thumbv7em-none-eabi",
                   "--no-show-raw-insn", elf)
    calls = set()
    for source, target in re.findall(r"(?m)^\s*([0-9a-f]+):\s+blx?\s+0x([0-9a-f]+)\b", assembly):
        target = int(target, 16) & ~1
        if target in functions:
            calls.add((int(source, 16), target))
    if not (functions and calls and tables):
        raise ValueError("The oracle did not yield functions, calls, and default arrays.")
    return functions, calls, tables


def abi_oracle(elf, llvm):
    """Read function symbols and linked slot words without passing their names to either tool."""
    data = elf.read_bytes()
    if data[:6] not in (b"\x7fELF\x01\x01", b"\x7fELF\x01\x02"):
        raise ValueError("ABI evidence requires an ELF32 firmware.")
    endian = "<" if data[5] == 1 else ">"
    if struct.unpack_from(endian + "H", data, 18)[0] != 40:
        raise ValueError("ABI evidence requires an Arm firmware.")
    shoff, = struct.unpack_from(endian + "I", data, 32)
    stride, count = struct.unpack_from(endian + "HH", data, 46)
    sections = [struct.unpack_from(endian + "10I", data, shoff + i * stride) for i in range(count)]
    symbols = run(llvm / "llvm-readelf", "--symbols", "--wide", elf)
    rows = re.findall(r"(?m)^\s*\d+:\s+([0-9a-f]+)\s+(\d+)\s+(\w+)\s+\S+\s+\S+\s+(\d+)\s+(\S+)", symbols)
    entries = {int(va, 16) & ~1 for va, _, kind, _, _ in rows if kind == "FUNC"}
    slots = set()
    for va, size, kind, index, name in rows:
        if kind != "OBJECT" or not name.startswith("_ZTV"):
            continue
        section = sections[int(index)]
        address = int(va, 16)
        offset = address - section[3]
        if offset < 0 or offset + int(size) > section[5] or section[1] == 8:
            raise ValueError(f"Invalid vtable symbol extent at {va}.")
        for relative in range(8, int(size) - 3, 4):
            word, = struct.unpack_from(endian + "I", data, section[4] + offset + relative)
            if word & 1 and word & ~1 in entries:
                slots.add((address + relative, word & ~1))
    unwind = run(llvm / "llvm-readobj", "--unwind", elf)
    unwind_starts = {int(va, 16) & ~1 for va in re.findall(r"FunctionAddress: 0x([0-9a-fA-F]+)", unwind)}
    if not entries or not slots:
        raise ValueError("No linked functions or Thumb vtable slots were found in the oracle.")
    return entries, slots, unwind_starts & entries


def invoke_ghidra(headless, java, work, stripped, abi_evidence=False):
    output = work / "ghidra.tsv"
    script_path = Path(__file__).resolve().parent
    start = monotonic()
    log = run(headless, work, "stock-ghidra", "-import", stripped,
              "-processor", "ARM:LE:32:Cortex", "-max-cpu", 2, "-analysisTimeoutPerFile", 300,
              "-scriptPath", script_path, "-postScript", "ReadCalibrationEvidence.java", output,
              *(["data-slots"] if abi_evidence else []),
              "-deleteProject", timeout=330, env={**os.environ, "JAVA_HOME": str(java)})
    seconds = monotonic() - start
    if "Analysis timed out" in log or not output.exists():
        raise RuntimeError(f"Ghidra analysis incomplete\n{log[-4000:]}")
    functions, calls, data, slots = set(), set(), set(), set()
    for line in output.read_text().splitlines():
        kind, *values = line.split("\t")
        addresses = tuple(int(value, 16) for value in values)
        if kind == "function":
            functions.add(addresses[0])
        else:
            {"call": calls, "data": data, "data_slot": slots}[kind].add(addresses)
    if not functions:
        raise ValueError("No Ghidra functions found in the stock analysis.")
    result = (functions, calls, data, seconds)
    return (*result, slots) if abi_evidence else result


@contextmanager
def hoz_session(binary, artifact, work):
    with (work / "hoz-stderr.log").open("w+") as errors:
        with subprocess.Popen([str(binary), "--mcp", "--output-dir", str(work), "--", str(artifact)],
                              stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errors,
                              text=True) as process:
            sequence = 0

            def request(method, params):
                nonlocal sequence
                sequence += 1
                process.stdin.write(json.dumps({"id": sequence, "jsonrpc": "2.0",
                                               "method": method, "params": params}) + "\n")
                process.stdin.flush()
                reply = process.stdout.readline()
                if not reply:
                    errors.seek(0)
                    raise RuntimeError(f"HoZ MCP ended unexpectedly\n{errors.read()[-4000:]}")
                response = json.loads(reply)
                if "error" in response or response["id"] != sequence:
                    raise RuntimeError(response)
                return response["result"]

            request("initialize", {"protocolVersion": "2024-11-05", "capabilities": {},
                                   "clientInfo": {"name": "calibration-comparison", "version": "1"}})

            def tool(name, **arguments):
                reply = request("tools/call", {"name": name, "arguments": arguments})
                value = json.loads(reply["content"][0]["text"])
                if reply.get("isError"):
                    raise RuntimeError(value)
                return value

            try:
                yield tool
            finally:
                process.stdin.close()
                process.wait(timeout=10)


def pages(tool, name, **arguments):
    offset = 0
    while offset is not None:
        result = tool(name, **arguments, page={"limit": 64, "offset": offset})
        yield from result["items"]
        offset = result["next_offset"]


def invoke_hoz(binary, artifact, work, targets, tables, slot_origins=None):
    work.mkdir()
    start = monotonic()
    with hoz_session(binary, artifact, work) as tool:
        functions = {int(row["start"]["address"], 16)
                     for row in pages(tool, "zeus_list", kind="functions")}
        calls, data = set(), set()
        for address in sorted(set(targets) | set(tables)):
            for row in pages(tool, "zeus_references", location=hex(address), direction="incoming"):
                pair = (int(row["from"]["address"], 16), int(row["to"]["address"], 16))
                if row["kind"] == "Call":
                    calls.add(pair)
                elif row["kind"] == "Data":
                    data.add(pair)
        if slot_origins is not None:
            slots = {(int(row["from"]["address"], 16), int(row["to"]["address"], 16))
                     for address in sorted(slot_origins)
                     for row in pages(tool, "zeus_references", location=hex(address), direction="outgoing")
                     if row["kind"] == "Data"}
        functions_time = monotonic() - start
        maps = []
        offset = 0
        while offset is not None:
            reported = tool("zeus_ecu", action="maps", offset=offset, limit=64)
            maps.extend(reported["maps"])
            offset = reported["next_offset"]
    result = (functions, calls, data, functions_time, maps)
    return (*result, slots) if slot_origins is not None else result


def summarize(label, expected, result):
    functions, calls, data, seconds, *rest = result
    oracle_functions, oracle_calls, oracle_tables = expected
    table_refs = sorted(set(oracle_tables) & {target for _, target in data})
    unique_calls = {pair for pair in calls if pair[1] in oracle_functions}
    summary = {
        "tool": label,
        "seconds": round(seconds, 2),
        "total_functions": len(functions),
        "target_function_entries": [len(set(oracle_functions) & functions), len(oracle_functions)],
        "oracle_direct_calls_found": [len(oracle_calls & unique_calls), len(oracle_calls)],
        "extra_direct_calls_to_oracle_functions": len(unique_calls - oracle_calls),
        "table_starts_with_data_references": [len(table_refs), len(oracle_tables)],
        "referenced_names": [oracle_tables[addr] for addr in table_refs],
    }
    if rest:
        maps = rest[0]
        found = set(oracle_tables) & {row["values_va"] for row in maps}
        summary["automatic_map_candidates"] = len(maps)
        summary["oracle_table_starts_reported_as_map_values"] = [len(found), len(oracle_tables)]
    print(json.dumps(summary, sort_keys=True))


def summarize_abi(label, expected, functions, slot_xrefs, baseline=None):
    entries, slots, unwind_starts = expected
    origins = {source for source, _ in slots}
    methods = {target for _, target in slots}
    matches = {(source, target & ~1) for source, target in slot_xrefs if source in origins}
    summary = {
        "tool": label,
        "all_oracle_function_entries": [len(functions & entries), len(entries)],
        "discovered_entries_absent_from_oracle": len(functions - entries),
        "oracle_virtual_method_entries": [len(functions & methods), len(methods)],
        "oracle_unwind_function_entries": [len(functions & unwind_starts), len(unwind_starts)],
        "oracle_virtual_slots_with_exact_data_reference": [len(matches & slots), len(slots)],
        "extra_targets_at_oracle_slot_origins": len(matches - slots),
    }
    if baseline is not None:
        added, removed = functions - baseline, baseline - functions
        summary.update(added_oracle_entries=len(added & entries), added_entries_absent_from_oracle=len(added - entries),
                       removed_oracle_entries=len(removed & entries), removed_entries_absent_from_oracle=len(removed - entries))
    print(json.dumps(summary, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, help="One unstripped firmware ELF for the offline oracle.")
    parser.add_argument("--hoz", required=True, type=Path, action="append")
    parser.add_argument("--ghidra-headless", type=Path)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--llvm-bin", required=True, type=Path)
    parser.add_argument("--functions", default=r"interpolate[23]d<|Map3D<.*>::getValue\(")
    parser.add_argument("--tables", default=r"hardCoded.*Table")
    parser.add_argument("--abi-evidence", action="store_true", help="Also score Thumb vtable slots, virtual methods and EHABI function coverage.")
    args = parser.parse_args()
    if (args.ghidra_headless is None) != (args.java_home is None):
        parser.error("--ghidra-headless and --java-home must be provided together.")
    expected = oracle(args.elf, args.llvm_bin, args.functions, args.tables)
    abi = abi_oracle(args.elf, args.llvm_bin) if args.abi_evidence else None
    slot_origins = {source for source, _ in abi[1]} if abi else None
    with TemporaryDirectory(prefix="hoz-o3-real-firmware-") as temp:
        folder = Path(temp)
        stripped = folder / "stripped.elf"
        run(args.llvm_bin / "llvm-objcopy", "--strip-all", args.elf, stripped)
        headers = run(args.llvm_bin / "llvm-readobj", "--sections", stripped)
        assert ".symtab" not in headers and ".debug_" not in headers and ".stab" not in headers
        print(f"Oracle ELF SHA-256 {hashlib.sha256(args.elf.read_bytes()).hexdigest()}", flush=True)
        print(f"Shared stripped ELF SHA-256 {hashlib.sha256(stripped.read_bytes()).hexdigest()}", flush=True)
        baseline = None
        for i, binary in enumerate(args.hoz):
            binary = binary.resolve()
            print(f"HoZ {i} SHA-256 {hashlib.sha256(binary.read_bytes()).hexdigest()}", flush=True)
            label = f"HoZ {i}"
            result = invoke_hoz(binary, stripped, folder / f"hoz-{i}", expected[0], expected[2], slot_origins)
            summarize(label, expected, result[:5])
            if abi:
                summarize_abi(label, abi, result[0], result[5], baseline)
            if i == 0:
                baseline = result[0]
        if args.ghidra_headless:
            result = invoke_ghidra(args.ghidra_headless, args.java_home, folder, stripped, args.abi_evidence)
            summarize("stock Ghidra", expected, result[:4])
            if abi:
                summarize_abi("stock Ghidra", abi, result[0], result[4])


if __name__ == "__main__":
    main()
