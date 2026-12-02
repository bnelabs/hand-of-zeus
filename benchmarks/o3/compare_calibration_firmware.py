"""Compare HoZ and stock Ghidra on one stripped firmware copy, scored after analysis."""

from __future__ import annotations

import argparse
from contextlib import contextmanager
import hashlib
import json
import os
from pathlib import Path
import re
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


def invoke_ghidra(headless, java, work, stripped):
    output = work / "ghidra.tsv"
    script_path = Path(__file__).resolve().parent
    start = monotonic()
    log = run(headless, work, "stock-ghidra", "-import", stripped,
              "-processor", "ARM:LE:32:Cortex", "-max-cpu", 2, "-analysisTimeoutPerFile", 300,
              "-scriptPath", script_path, "-postScript", "ReadCalibrationEvidence.java", output,
              "-deleteProject", timeout=330, env={**os.environ, "JAVA_HOME": str(java)})
    seconds = monotonic() - start
    if "Analysis timed out" in log or not output.exists():
        raise RuntimeError(f"Ghidra analysis incomplete\n{log[-4000:]}")
    functions, calls, data = set(), set(), set()
    for line in output.read_text().splitlines():
        kind, *values = line.split("\t")
        addresses = tuple(int(value, 16) for value in values)
        if kind == "function":
            functions.add(addresses[0])
        else:
            (calls if kind == "call" else data).add(addresses)
    if not functions:
        raise ValueError("No Ghidra functions found in the stock analysis.")
    return functions, calls, data, seconds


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


def invoke_hoz(binary, artifact, work, targets, tables):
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
        functions_time = monotonic() - start
        maps = []
        offset = 0
        while offset is not None:
            reported = tool("zeus_ecu", action="maps", offset=offset, limit=64)
            maps.extend(reported["maps"])
            offset = reported["next_offset"]
    return functions, calls, data, functions_time, maps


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


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path, help="One unstripped firmware ELF for the offline oracle.")
    parser.add_argument("--hoz", required=True, type=Path, action="append")
    parser.add_argument("--ghidra-headless", type=Path)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--llvm-bin", required=True, type=Path)
    parser.add_argument("--functions", default=r"interpolate[23]d<|Map3D<.*>::getValue\(")
    parser.add_argument("--tables", default=r"hardCoded.*Table")
    args = parser.parse_args()
    if (args.ghidra_headless is None) != (args.java_home is None):
        parser.error("--ghidra-headless and --java-home must be provided together.")
    expected = oracle(args.elf, args.llvm_bin, args.functions, args.tables)
    with TemporaryDirectory(prefix="hoz-o3-real-firmware-") as temp:
        folder = Path(temp)
        stripped = folder / "stripped.elf"
        run(args.llvm_bin / "llvm-objcopy", "--strip-all", args.elf, stripped)
        headers = run(args.llvm_bin / "llvm-readobj", "--sections", stripped)
        assert ".symtab" not in headers and ".debug_" not in headers
        print(f"Oracle ELF SHA-256 {hashlib.sha256(args.elf.read_bytes()).hexdigest()}", flush=True)
        print(f"Shared stripped ELF SHA-256 {hashlib.sha256(stripped.read_bytes()).hexdigest()}", flush=True)
        for i, binary in enumerate(args.hoz):
            binary = binary.resolve()
            print(f"HoZ {i} SHA-256 {hashlib.sha256(binary.read_bytes()).hexdigest()}", flush=True)
            summarize(f"HoZ {i}", expected, invoke_hoz(binary, stripped, folder / f"hoz-{i}", expected[0], expected[2]))
        if args.ghidra_headless:
            summarize("stock Ghidra", expected, invoke_ghidra(args.ghidra_headless, args.java_home, folder, stripped))


if __name__ == "__main__":
    main()
