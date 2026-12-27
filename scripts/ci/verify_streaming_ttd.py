"""Verify disk-backed streaming TTD engine (LZ4 chunks, reverse watchpoint, taint backslice) and < 256 MiB Peak RSS."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    if m:
        return int(m.group(1)) / 1024.0
    raise RuntimeError(f"Could not parse Peak RSS from time output:\n{stderr_text}")


def run_timed_mcp(cmd: list[str], calls: list[tuple[str, dict]]) -> tuple[list[dict], float]:
    reqs = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "zeus-ci-stream-ttd", "version": "1"},
                },
            }
        ),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    ]
    for idx, (tool_name, tool_args) in enumerate(calls, start=2):
        reqs.append(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": tool_args},
                }
            )
        )
    payload = "\n".join(reqs) + "\n"
    if sys.platform == "darwin":
        wrapped = ["/usr/bin/time", "-l", *cmd]
    elif sys.platform == "win32":
        wrapped = list(cmd)
    else:
        wrapped = ["/usr/bin/time", "-v", *cmd]
    proc = subprocess.run(wrapped, input=payload, capture_output=True, text=True, check=True)
    peak_mib = 0.0 if sys.platform == "win32" else parse_peak_rss_mib(proc.stderr)
    results = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("id", 0) >= 2:
            if "error" in msg:
                raise RuntimeError(f"MCP error: {msg['error']}")
            res = msg["result"]
            if res.get("isError"):
                raise RuntimeError(f"Tool error: {res['content']}")
            results.append(
                res["structuredContent"]
                if "structuredContent" in res
                else json.loads(res["content"][0]["text"])
            )
    return results, peak_mib


TINY_BIN = (
    # Minimal valid 64-bit ELF header + 1 instruction (ret)
    b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    + (2).to_bytes(2, "little")
    + (62).to_bytes(2, "little")
    + (1).to_bytes(4, "little")
    + (0x401000).to_bytes(8, "little")
    + (64).to_bytes(8, "little")
    + (0).to_bytes(8, "little")
    + (0).to_bytes(4, "little")
    + (64).to_bytes(2, "little")
    + (56).to_bytes(2, "little")
    + (1).to_bytes(2, "little")
    + (64).to_bytes(2, "little")
    + (0).to_bytes(2, "little")
    + (0).to_bytes(2, "little")
    # Program header
    + (1).to_bytes(4, "little")
    + (5).to_bytes(4, "little")
    + (0).to_bytes(8, "little")
    + (0x400000).to_bytes(8, "little")
    + (0x400000).to_bytes(8, "little")
    + (0x1020).to_bytes(8, "little")
    + (0x1020).to_bytes(8, "little")
    + (0x1000).to_bytes(8, "little")
    + b"\x90" * (0x1000 - 120)
    + b"\x48\x31\xc0\xc3"
    + b"\x90" * 28
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    parser.add_argument("--steps", type=int, default=2_000_000)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    steps = max(args.steps, 100_000)

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="zeus_ci_stream_ttd_") as tmpdir:
        tmp = Path(tmpdir)
        bin_path = tmp / "mini_x64.elf"
        bin_path.write_bytes(TINY_BIN)
        db_path = tmp / "stream_2m.zeusdb"

        # 1. Stream 2,000,000+ steps into .zeusdb LZ4 chunks + run seek/reverse_watchpoint/taint_backslice
        res1, rss1 = run_timed_mcp(
            [str(zeus), "--mcp", "--tools", "all", str(bin_path)],
            [
                ("zeus_workspace", {"action": "save_project", "output": str(db_path)}),
                (
                    "zeus_ttd",
                    {
                        "action": "stream_ingest",
                        "db_path": str(db_path),
                        "trace_id": "stream_2m",
                        "steps": steps,
                        "arch": "x86_64",
                    },
                ),
                ("zeus_ttd", {"action": "seek", "seq": steps, "stream": True}),
                (
                    "zeus_ttd",
                    {
                        "action": "reverse_watchpoint",
                        "address": "0x702000",
                        "size": 4,
                        "stream": True,
                    },
                ),
                (
                    "zeus_ttd",
                    {
                        "action": "taint_backslice",
                        "seq": steps - 3,
                        "address": "0x702000",
                        "size": 4,
                        "max_hops": 16,
                        "stream": True,
                    },
                ),
            ],
        )
        ingest_out, seek_out, rwh_out, slice_out = res1[1], res1[2], res1[3], res1[4]
        assert ingest_out["meta"]["total_steps"] == steps, ingest_out
        assert seek_out["seq"] == steps, seek_out
        assert rwh_out["hit"]["seq"] == steps - 3, rwh_out
        assert rwh_out["memory_hex"].lower() == "deadbeef", rwh_out
        assert len(slice_out["slice"]["steps"]) == 3, slice_out
        assert "0x700000" in slice_out["slice"]["root_sources"], slice_out
        assert rss1 < 256.0, f"Ingest+query Peak RSS {rss1:.2f} MiB >= 256 MiB!"

        # 2. Fresh reopen of .zeusdb auto-opens streaming TTD with constant RSS
        res2, rss2 = run_timed_mcp(
            [str(zeus), "--mcp", "--tools", "all", "--project", str(db_path)],
            [
                ("zeus_ttd", {"action": "seek", "seq": steps, "stream": True}),
                (
                    "zeus_ttd",
                    {
                        "action": "reverse_watchpoint",
                        "address": "0x702000",
                        "size": 4,
                        "stream": True,
                    },
                ),
                (
                    "zeus_ttd",
                    {
                        "action": "taint_backslice",
                        "seq": steps - 3,
                        "address": "0x702000",
                        "size": 4,
                        "max_hops": 16,
                        "stream": True,
                    },
                ),
            ],
        )
        assert res2[1]["hit"]["seq"] == steps - 3, res2[1]
        assert res2[2]["slice"]["steps"] == slice_out["slice"]["steps"], "Reopen mismatch"
        assert rss2 < 256.0, f"Reopen Peak RSS {rss2:.2f} MiB >= 256 MiB!"

    elapsed = time.perf_counter() - t0
    peak_max = max(rss1, rss2)
    print(
        f"[PASS] Streaming {steps:,}-step TTD + LZ4 + Reverse Watchpoint + Taint Backslice "
        f"in {elapsed:.2f}s (chunks={ingest_out['meta']['num_chunks']}, "
        f"ingest_rss={rss1:.1f} MiB, reopen_rss={rss2:.1f} MiB, max_rss={peak_max:.1f} MiB < 256 MiB)"
    )


if __name__ == "__main__":
    main()
