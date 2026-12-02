"""Compare exact Thumb floating-point instruction recovery on one shipped firmware ELF."""

from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
from pathlib import Path
import re
from tempfile import TemporaryDirectory
from time import monotonic

from compare_calibration_firmware import hoz_session, pages, run
from rover_calibration_vectors import PUBLISHED_SHA256 as ROVER_SHA256, vectors as rover_vectors


def read_oracle(elf, llvm, patterns, cpu):
    symbols = run(llvm / "llvm-nm", "-C", "--defined-only", "--print-size", elf)
    functions = {}
    for line in symbols.splitlines():
        fields = line.split(maxsplit=3)
        if len(fields) != 4:
            continue
        address, size, kind, name = fields
        if kind in "TtWw" and int(size, 16) and any(re.search(pattern, name) for pattern in patterns):
            functions[int(address, 16) & ~1] = (int(size, 16), name)
    if not functions:
        raise ValueError("No function symbols match the selectors.")
    expected = {}
    for start, (size, name) in functions.items():
        assembly = run(llvm / "llvm-objdump", "-d", "--triple=thumbv7em-none-eabi", f"--mcpu={cpu}",
                       f"--start-address={start}", f"--stop-address={start + size}", elf)
        rows = re.findall(r"(?m)^\s*([0-9a-f]+):\s+[0-9a-f]{4}\s+[0-9a-f]{4}\s+(v[a-z]+)(?:\.[\w.]+)?\s", assembly)
        if not rows:
            raise ValueError(f"{name} contains no selected floating-point instructions.")
        expected[start] = {int(address, 16): (mnemonic, 4) for address, mnemonic in rows}
    return functions, expected


def hoz_runtime(tool, vector):
    result = tool("zeus_emulate", location=hex(vector.start), max_steps=1000,
                  registers=vector.registers, write_page={"limit": 64},
                  memory=[{"address": hex(address), "hex": data.hex()} for address, data in vector.memory.items()])
    if result["unlifted_steps"] or "Returned" not in result["stop_reason"]:
        return False, f"{result['unlifted_steps']} unlifted steps, {result['stop_reason']}"
    writes = {}
    for row in result["written_ranges"]["items"]:
        address = int(row["address"], 16)
        writes.update((address + index, value) for index, value in enumerate(bytes.fromhex(row["hex"])))
    seed = {address + index: byte for address, data in vector.memory.items() for index, byte in enumerate(data)}
    observed = {}
    for key in vector.expected:
        if "/" in key:
            addr, size = key.split("/")
            addresses = range(int(addr, 16), int(addr, 16) + int(size))
            observed[key] = bytes(writes.get(byte, seed[byte]) for byte in addresses).hex()
        else:
            value = result["registers"].get(key)
            if value is not None:
                observed[key] = f"{value:x}"
    return observed == vector.expected, observed


def hoz(binary, stripped, folder, entries, vectors):
    folder.mkdir()
    start = monotonic()
    found, assembly, decompiled, runtime = set(), {}, {}, {}
    with hoz_session(binary, stripped, folder) as tool:
        known = {int(f["start"]["address"], 16) for f in pages(tool, "zeus_list", kind="functions")}
        for entry in entries.keys() & known:
            found.add(entry)
            for row in pages(tool, "zeus_function", location=hex(entry), view="assembly"):
                address = int(row["location"]["address"], 16)
                assembly[address] = (row["mnemonic"].lower().split(".")[0], row["size"])
            result = tool("zeus_decompile_ssa", location=hex(entry))
            decompiled[entry] = "\n".join(row["text"] for row in result["lines"])
        seconds = monotonic() - start
        for vector in vectors:
            runtime[vector.name] = hoz_runtime(tool, vector) if vector.start in found else (False, "entry absent")
    return found, assembly, decompiled, seconds, runtime


def ghidra(binary, java, stripped, folder, entries, vectors):
    start = monotonic()
    output = folder / "float.tsv"
    inputs = folder / "vectors.tsv"
    if vectors:
        inputs.write_text("\n".join(vector.ghidra_row() for vector in vectors) + "\n")
    selectors = [f"{entry:x}:{size:x}" for entry, (size, _) in sorted(entries.items())]
    log = run(binary, folder, "float-study", "-import", stripped,
              "-processor", "ARM:LE:32:Cortex", "-max-cpu", 2, "-analysisTimeoutPerFile", 480,
              "-scriptPath", Path(__file__).resolve().parent,
              "-postScript", "ReadFloatEvidence.java", output, inputs if vectors else "-", *selectors, "-deleteProject",
              timeout=580, env={**os.environ, "JAVA_HOME": str(java)})
    if "Analysis timed out" in log or not output.exists():
        raise RuntimeError(f"Ghidra analysis incomplete\n{log[-4000:]}")
    found, assembly, decompiled, runtime = set(), {}, {}, {}
    cases = {vector.name: vector for vector in vectors}
    for line in output.read_text().splitlines():
        kind, raw_address, *data = line.split("\t")
        if kind == "runtime":
            vector = cases[raw_address]
            if data[0] != "returned":
                runtime[raw_address] = False, data[1]
                continue
            observed = {key: value if "/" in key else f"{int(value, 16):x}"
                        for key, value in zip(vector.expected, data[1].split(","))}
            runtime[raw_address] = (observed == vector.expected, observed)
            continue
        address = int(raw_address, 16)
        if kind == "function":
            found.add(address)
        elif kind == "instruction":
            assembly[address] = (data[0].lower().split(".")[0], int(data[1]))
        elif kind == "pseudocode":
            decompiled[address] = base64.b64decode(data[0]).decode()
    if runtime.keys() != cases.keys():
        raise RuntimeError("Ghidra did not finish all execution vectors.")
    return found, assembly, decompiled, monotonic() - start, runtime


def summarize(label, entries, expected, result, show_code):
    found, assembly, decompiled, seconds, runtime = result
    print(json.dumps({"tool": label, "seconds": round(seconds, 2), "exact_function_entries": [len(found), len(entries)]}))
    for start, (_, name) in sorted(entries.items()):
        wanted = expected[start]
        observed = {address for address, value in wanted.items() if assembly.get(address) == value}
        code = decompiled.get(start)
        print(json.dumps({
            "tool": label, "address": hex(start), "function": name,
            "vfp_opcodes_correct": [len(observed), len(wanted)],
            "missing_vfp": sorted({wanted[address][0] for address in wanted.keys() - observed}),
            "pseudocode": code is not None,
            "explicit_unlifted_lines": code.count("unlifted(") if code is not None and label.startswith("HoZ") else None,
        }))
        if show_code and code is not None:
            print(code)
    for category in sorted({name.split("/")[0] for name in runtime}):
        cases = [(name, outcome) for name, outcome in runtime.items() if name.startswith(category + "/")]
        failures = [(name, observed) for name, (passed, observed) in cases if not passed]
        print(json.dumps({"tool": label, "vectors": category,
                          "exact_execution_vectors": [len(cases) - len(failures), len(cases)],
                          "first_mismatch": failures[0] if failures else None}))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("elf", type=Path)
    parser.add_argument("--functions", required=True, action="append", help="Regular expression on the offline symbol names.")
    parser.add_argument("--cpu", default="cortex-m7")
    parser.add_argument("--llvm-bin", required=True, type=Path)
    parser.add_argument("--hoz", action="append", type=Path, default=[])
    parser.add_argument("--ghidra-headless", type=Path)
    parser.add_argument("--java-home", type=Path)
    parser.add_argument("--show-code", action="store_true")
    parser.add_argument("--rover-vectors", action="store_true", help="Use the source-checked Rover 4.6.3 numerical oracle.")
    parser.add_argument("--seed", type=lambda text: int(text, 0), default=0x4F33)
    parser.add_argument("--samples", type=int, default=16)
    args = parser.parse_args()
    if bool(args.ghidra_headless) != bool(args.java_home) or not (args.hoz or args.ghidra_headless):
        parser.error("provide --hoz or both --ghidra-headless and --java-home")
    entries, expected = read_oracle(args.elf, args.llvm_bin, args.functions, args.cpu)
    digest = hashlib.sha256(args.elf.read_bytes()).hexdigest()
    if args.rover_vectors and (digest != ROVER_SHA256 or not 1 <= args.samples <= 128):
        parser.error("Rover vectors require the pinned CubeOrange artifact and 1–128 samples per routine")
    vectors = list(rover_vectors(entries, args.seed, args.samples)) if args.rover_vectors else []
    with TemporaryDirectory(prefix="hoz-o3-float-") as temp:
        folder = Path(temp)
        stripped = folder / "stripped.elf"
        run(args.llvm_bin / "llvm-objcopy", "--strip-all", args.elf, stripped)
        sections = run(args.llvm_bin / "llvm-readelf", "--sections", stripped)
        assert all(section not in sections for section in (".symtab", ".debug_", ".stab"))
        print("Oracle ELF SHA-256", digest, flush=True)
        print("Shared stripped ELF SHA-256", hashlib.sha256(stripped.read_bytes()).hexdigest(), flush=True)
        for index, binary in enumerate(args.hoz):
            binary = binary.resolve()
            print(f"HoZ {index} SHA-256", hashlib.sha256(binary.read_bytes()).hexdigest(), flush=True)
            summarize(f"HoZ {index}", entries, expected, hoz(binary, stripped, folder / f"hoz-{index}", entries, vectors), args.show_code)
        if args.ghidra_headless:
            summarize("stock Ghidra", entries, expected,
                      ghidra(args.ghidra_headless, args.java_home, stripped, folder, entries, vectors), args.show_code)


if __name__ == "__main__":
    main()
