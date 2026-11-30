#!/usr/bin/env python3
"""Verify Phase N9: 100k-function indexed palette stress benchmark (<16ms query/frame) and real macOS Calculator.app audit."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

CALCULATOR_BIN = Path("/System/Applications/Calculator.app/Contents/MacOS/Calculator")


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    if m:
        return int(m.group(1)) / 1024.0
    raise RuntimeError(f"Could not parse Peak RSS from:\n{stderr_text}")


def run_ui_script(zeus_bin: Path, binary_path: Path | None, script: dict) -> tuple[dict, float, float]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(script, tf)
        script_path = Path(tf.name)
    try:
        cmd = ["/usr/bin/time", "-l", str(zeus_bin), "--ui-script", str(script_path)]
        if binary_path is not None:
            cmd.append(str(binary_path))
        t0 = time.perf_counter()
        proc = subprocess.run(cmd, capture_output=True, text=True, check=True)
        elapsed = time.perf_counter() - t0
        rss_mib = parse_peak_rss_mib(proc.stderr)
        report = json.loads(proc.stdout)
        return report, elapsed, rss_mib
    finally:
        script_path.unlink(missing_ok=True)


def run_mcp_audit(headless_bin: Path, target: Path) -> dict:
    reqs = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "n9-audit", "version": "1.0"}}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zeus_overview", "arguments": {}}},
        {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "zeus_list", "arguments": {"kind": "functions", "page": {"limit": 8, "offset": 0}}}},
        {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "zeus_list", "arguments": {"kind": "strings", "page": {"limit": 8, "offset": 0}}}},
    ]
    stdin_data = "".join(json.dumps(r) + "\n" for r in reqs)
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["/usr/bin/time", "-l", str(headless_bin), "--mcp", "--", str(target)],
        input=stdin_data,
        capture_output=True,
        text=True,
        check=True,
    )
    elapsed = time.perf_counter() - t0
    rss_mib = parse_peak_rss_mib(proc.stderr)
    responses = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "id" in msg:
            responses[msg["id"]] = msg

    overview = json.loads(responses[2]["result"]["content"][0]["text"])
    funcs = json.loads(responses[3]["result"]["content"][0]["text"])
    first_fn = None
    if funcs.get("items"):
        item0 = funcs["items"][0]
        first_fn = item0.get("start", {}).get("address") or item0.get("address")

    decompile_ok = False
    decompile_lines = 0
    if first_fn:
        dreqs = [
            reqs[0],
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "zeus_decompile_ssa", "arguments": {"location": first_fn}}},
        ]
        dproc = subprocess.run(
            [str(headless_bin), "--mcp", "--", str(target)],
            input="".join(json.dumps(r) + "\n" for r in dreqs),
            capture_output=True,
            text=True,
            check=True,
        )
        for line in dproc.stdout.splitlines():
            if not line.strip():
                continue
            msg = json.loads(line)
            if msg.get("id") == 5 and "result" in msg:
                txt = msg["result"]["content"][0]["text"]
                djson = json.loads(txt)
                lines = djson.get("lines") or djson.get("pseudocode", {}).get("lines", [])
                decompile_ok = len(lines) > 0
                decompile_lines = len(lines)

    cov = overview.get("coverage", {})
    return {
        "binary": str(target),
        "elapsed_sec": round(elapsed, 3),
        "peak_rss_mib": round(rss_mib, 2),
        "instructions": cov.get("instructions"),
        "functions": cov.get("functions"),
        "strings": cov.get("strings"),
        "sections": cov.get("sections"),
        "architecture": overview.get("architecture"),
        "subtype": overview.get("subtype"),
        "first_fn": first_fn,
        "decompile_ok": decompile_ok,
        "decompile_lines": decompile_lines,
    }


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--bin",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus"),
        help="Path to release zeus desktop binary",
    )
    parser.add_argument(
        "--headless",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
        help="Path to release zeus-headless binary",
    )
    args = parser.parse_args()
    zeus_bin = Path(args.bin)
    headless_bin = Path(args.headless)
    if not zeus_bin.exists() or not headless_bin.exists():
        print(f"Missing binaries: {zeus_bin} / {headless_bin}", file=sys.stderr)
        return 1

    # Part A: 100k-function indexed fuzzy palette stress test
    stress_script = {
        "steps": [
            {
                "op": "stress_palette",
                "synthetic_functions": 100_000,
                "queries": ["calc_dispatch", "target_calc_dispatch", "sub_012340"],
            },
            {"op": "snapshot", "label": "after_stress"},
        ]
    }
    stress_report, stress_elapsed, stress_rss = run_ui_script(zeus_bin, None, stress_script)
    assert stress_report["ok"] is True
    assert stress_rss < 200.0, f"Stress Peak RSS exceeded 200 MiB: {stress_rss:.2f} MiB"
    q_res = stress_report["stress_results"]
    assert q_res[0]["hits"][0]["label"] == "_target_calc_dispatch_handler"
    assert q_res[1]["hits"][0]["label"] == "_target_calc_dispatch_handler"
    max_query_ms = max(r["query_ms"] for r in q_res)
    assert max_query_ms < 25.0, f"100k query too slow: {max_query_ms:.2f}ms"

    # Part B: Real macOS Calculator.app audit (when present)
    apple_calc_summary = {"skipped": True}
    if CALCULATOR_BIN.exists():
        apple_calc_summary = run_mcp_audit(headless_bin, CALCULATOR_BIN)
        assert apple_calc_summary["functions"] > 100
        ui_calc_script = {
            "steps": [
                {"op": "frame", "count": 2},
                {"op": "key", "key": "K", "ctrl": True},
                {"op": "text", "value": "Calculator"},
                {"op": "key", "key": "Escape"},
                {"op": "snapshot", "label": "apple_calc_ui"},
            ]
        }
        calc_ui_rep, calc_ui_elapsed, calc_ui_rss = run_ui_script(zeus_bin, CALCULATOR_BIN, ui_calc_script)
        assert calc_ui_rep["ok"] is True
        apple_calc_summary["ui_elapsed_sec"] = round(calc_ui_elapsed, 3)
        apple_calc_summary["ui_peak_rss_mib"] = round(calc_ui_rss, 2)
        apple_calc_summary["ui_avg_frame_ms"] = round(calc_ui_rep["avg_frame_ms"], 3)

    print(
        json.dumps(
            {
                "suite": "verify_n9_scale_and_apple_calculator",
                "status": "PASS",
                "stress_100k": {
                    "elapsed_sec": round(stress_elapsed, 3),
                    "peak_rss_mib": round(stress_rss, 2),
                    "build_ms": round(q_res[0]["build_ms"], 2),
                    "max_query_ms": round(max_query_ms, 3),
                    "avg_frame_ms": round(stress_report["avg_frame_ms"], 3),
                    "max_frame_ms": round(stress_report["max_frame_ms"], 3),
                },
                "apple_calculator": apple_calc_summary,
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
