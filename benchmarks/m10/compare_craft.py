"""Compare the same function addresses through the HoZ and Craft Anything MCP endpoints."""

import argparse
import hashlib
import json
from pathlib import Path
import statistics
import time

from compare_rea import locate, probe_hoz, validate
from hoz_probe import mcp


def probe(craft, binary, addresses, digest, evidence_path):
    batches = []
    start = time.perf_counter()
    with mcp([craft, "mcp", "--all-tools", "--deep"]) as (call, server):
        target = call("core_target_open", {"path": str(binary)})["result"]
        try:
            if target["sha256"] != digest:
                raise RuntimeError("Craft Anything opened a different artifact")
            for phase in range(2):
                if phase:
                    start = time.perf_counter()
                result = call("native_functions_decompile", {"addresses": addresses})
                batches.append({"seconds": time.perf_counter() - start, "evidence": result})
                rows = result["result"]["items"]
                if [int(item["input"], 16) for item in rows] != [int(address, 16) for address in addresses]:
                    raise RuntimeError("Craft Anything returned a different selector list")
                if any(item["ok"] and int(item["entry"], 16) != int(item["input"], 16) for item in rows):
                    raise RuntimeError("Craft Anything decompiled a different function")
            if evidence_path:
                call("core_evidence_export", {"path": str(evidence_path.resolve())})
        finally:
            call("core_target_close", {})
    return {"server": server, "target": target, "batches": batches}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("functions", nargs="+")
    parser.add_argument("--craft", default="craft-anything-cli")
    parser.add_argument("--hoz-batch", action="store_true", help="Use one HoZ MCP request per batch")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--output", required=True, type=Path)
    parser.add_argument("--evidence", type=Path)
    args = parser.parse_args()
    if args.runs < 1:
        parser.error("--runs must be positive")
    binary = args.binary.resolve(strict=True)
    addresses = locate(binary, args.functions)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    report = {
        "binary": str(binary),
        "sha256": digest,
        "functions": dict(zip(args.functions, addresses, strict=True)),
        "hoz_tool": "zeus_decompile_ssa_batch" if args.hoz_batch else "zeus_decompile_ssa",
        "hoz": [],
        "craft": [],
    }
    for trial in range(args.runs):
        for name in (("hoz", "craft") if trial % 2 == 0 else ("craft", "hoz")):
            if name == "hoz":
                run = probe_hoz(args.zeus.resolve(), binary, addresses, 1, args.hoz_batch)
                validate(name, run, addresses, digest)
            else:
                run = probe(args.craft, binary, addresses, digest, args.evidence if trial == 0 else None)
            report[name].append(run)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    for name in ("hoz", "craft"):
        first, warm = (
            statistics.median(record["batches"][i]["seconds"] for record in report[name])
            for i in (0, 1)
        )
        print(f"{name} first {first:.6f} s, warm {warm:.6f} s")


if __name__ == "__main__":
    main()
