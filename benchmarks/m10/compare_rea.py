"""Run HoZ and REA over the same native function addresses with fresh MCP servers."""

import argparse
import hashlib
import json
from pathlib import Path
import statistics
import subprocess
import time

from hoz_probe import McpToolError, mcp


def probe_hoz(zeus, binary, addresses, warm_batches, use_batch=False):
    results = []
    started = time.perf_counter()
    with mcp([zeus, "--mcp", binary]) as (call, server):
        for batch in range(1 + warm_batches):
            if batch:
                started = time.perf_counter()
            evidence = []
            if use_batch:
                batch_result = call("zeus_decompile_ssa_batch", {"locations": addresses})
                elapsed = time.perf_counter() - started
                for address, item in zip(addresses, batch_result["items"], strict=True):
                    if "error" in item:
                        if int(item["location"], 16) != int(address, 16):
                            raise RuntimeError("HoZ returned an error for a different address")
                        evidence.append({"address": address, "error": item["error"]})
                    else:
                        evidence.append({**item, "artifact": batch_result["artifact"], "call": batch_result["call"]})
            else:
                for address in addresses:
                    try:
                        evidence.append(call("zeus_decompile_ssa", {"location": address}))
                    except McpToolError as exc:
                        evidence.append({"address": address, "error": exc.args[0]})
                elapsed = time.perf_counter() - started
            results.append({"seconds": elapsed, "evidence": evidence})
    return {"server": server, "batches": results}


def probe_rea(rea, provider, binary, addresses, warm_batches):
    results = []
    started = time.perf_counter()
    with mcp([rea, "mcp"]) as (call, server):
        target = call("open_binary", {"provider_id": provider, "path": str(binary)})
        try:
            for batch in range(1 + warm_batches):
                if batch:
                    started = time.perf_counter()
                evidence = call("batch_decompile", {"addresses": addresses, "detail": "complete"})
                results.append({"seconds": time.perf_counter() - started, "evidence": evidence})
        finally:
            call("close_binary", {})
    return {"server": server, "target": target, "batches": results}


def locate(binary, selectors):
    if all(selector.startswith("0x") for selector in selectors):
        return [hex(int(selector, 16)) for selector in selectors]
    symbols = {}
    for line in subprocess.check_output(["xcrun", "llvm-nm", "-n", binary], text=True).splitlines():
        columns = line.split()
        if len(columns) == 3 and columns[1] in ("t", "T"):
            symbols[columns[2]] = hex(int(columns[0], 16))
    return [
        hex(int(selector, 16)) if selector.startswith("0x") else symbols[selector]
        for selector in selectors
    ]


def validate(name, run, addresses, sha256):
    """Reject identity drift while retaining each provider's missing-output outcomes."""
    for batch in run["batches"]:
        evidence = batch["evidence"]
        if name == "hoz":
            if [int(row["address"], 16) for row in evidence] != [int(addr, 16) for addr in addresses]:
                raise RuntimeError("HoZ returned a function outside the requested address list")
            if any(row["artifact"]["sha256"] != sha256 for row in evidence if "error" not in row):
                raise RuntimeError("HoZ opened a different artifact")
        else:
            if evidence["subject"]["identity"]["sha256"] != sha256:
                raise RuntimeError("REA opened a different artifact")
            items = evidence["normalized_result"]["items"]
            if [int(row["address"], 16) for row in items] != [int(addr, 16) for addr in addresses]:
                raise RuntimeError("REA returned a different selector list")
            for row, address in zip(items, addresses, strict=True):
                if row["status"] == "ok" and int(row["procedure"]["address"], 16) != int(address, 16):
                    raise RuntimeError("REA returned a function outside the requested address list")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("binary", type=Path)
    parser.add_argument("functions", nargs="+")
    parser.add_argument("--rea", default="rea", help="REA CLI executable")
    parser.add_argument("--provider", default="ghidra")
    parser.add_argument("--hoz-batch", action="store_true", help="Use one HoZ MCP request per batch")
    parser.add_argument("--runs", type=int, default=3)
    parser.add_argument("--warm-batches", type=int, default=1)
    parser.add_argument("--output", required=True, type=Path)
    args = parser.parse_args()
    if args.runs < 1 or args.warm_batches < 0:
        parser.error("runs must be positive and warm-batches must be nonnegative")
    binary = args.binary.resolve(strict=True)
    addresses = locate(binary, args.functions)
    with binary.open("rb") as source:
        digest = hashlib.file_digest(source, "sha256").hexdigest()
    report = {
        "sha256": digest,
        "binary": str(binary),
        "functions": dict(zip(args.functions, addresses, strict=True)),
        "provider": args.provider,
        "hoz_tool": "zeus_decompile_ssa_batch" if args.hoz_batch else "zeus_decompile_ssa",
        "hoz": [],
        "rea": [],
    }
    probes = [
        ("hoz", lambda: probe_hoz(args.zeus.resolve(), binary, addresses, args.warm_batches, args.hoz_batch)),
        ("rea", lambda: probe_rea(args.rea, args.provider, binary, addresses, args.warm_batches)),
    ]
    for trial in range(args.runs):
        for name, probe in probes if trial % 2 == 0 else reversed(probes):
            run = probe()
            validate(name, run, addresses, digest)
            report[name].append(run)
        args.output.write_text(json.dumps(report, indent=2) + "\n")
    for name, _ in probes:
        batches = [row["batches"] for row in report[name]]
        first = statistics.median(batch[0]["seconds"] for batch in batches)
        warm = [row["seconds"] for batch in batches for row in batch[1:]]
        print(f"{name}: first median {first:.6f} s")
        if warm:
            print(f"{name}: warm median {statistics.median(warm):.6f} s")


if __name__ == "__main__":
    main()
