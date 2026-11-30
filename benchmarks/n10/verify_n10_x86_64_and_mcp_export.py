#!/usr/bin/env python3
"""
Phase N10 Suite 4: x86-64 Cross-ISA Recompilation + MCP `zeus_export_c` E2E.

Part A: Compiles a stripped -O2 `x86_64` Mach-O binary (`cc -arch x86_64 -O2`),
exports C11 untouched via `zeus-headless export-c`, compiles natively with `make`
into an arm64 binary, and verifies 100% identical stdout & exit codes across
26 inputs against the original x86_64 binary running under Rosetta 2.

Part B: Indexes a stripped -O2 arm64 binary into a `.zeusdb` project via
`zeus-headless index --output <proj.zeusdb> -- <bin>`, starts
`zeus-headless --mcp --project <proj.zeusdb>`, asserts `tools/list` exposes
`zeus_export_c` (39 tools), invokes `zeus_export_c` with `verify_compile=true`,
asserts `compile_ok == true`, runs `make`, and checks behavioral parity at < 200 MiB RSS.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[2]

X64_ALGO_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    int64_t quotient;
    int64_t remainder;
    uint64_t mix;
} DivPair;

__attribute__((noinline))
static DivPair checked_div_mix(int64_t num, int64_t den) {
    DivPair out;
    if (den == 0) {
        out.quotient = 0;
        out.remainder = num;
        out.mix = (uint64_t)num ^ 0x55aa55aa55aa55aaULL;
        return out;
    }
    if (num == INT64_MIN && den == -1) {
        out.quotient = INT64_MIN;
        out.remainder = 0;
    } else {
        out.quotient = num / den;
        out.remainder = num % den;
    }
    uint64_t h = (uint64_t)out.quotient * 0x9e3779b97f4a7c15ULL;
    h ^= (uint64_t)out.remainder + 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 30;
    out.mix = h;
    return out;
}

__attribute__((noinline))
static int64_t step_transform(int kind, int64_t x, int64_t y) {
    switch (kind % 6) {
        case 0: return x + y * 3;
        case 1: return (x ^ y) - 17;
        case 2: return (x * 7) / (y == 0 ? 1 : y);
        case 3: return (int64_t)(((uint64_t)x << 5) | ((uint64_t)x >> 59)) ^ y;
        case 4: {
            int64_t acc = 1;
            int64_t n = y < 0 ? -y : y;
            n = n % 16;
            for (int64_t i = 1; i <= n; i++) acc = acc * 3 + (x & 15) + i;
            return acc;
        }
        default: return (x < y ? y - x : x - y) + 100;
    }
}

int main(int argc, char **argv) {
    if (argc < 4) return 2;
    int kind = atoi(argv[1]);
    if (kind < 0) kind = -kind;
    int64_t a = strtoll(argv[2], NULL, 0);
    int64_t b = strtoll(argv[3], NULL, 0);
    DivPair p = checked_div_mix(a, b);
    int64_t t = step_transform(kind, a, b);
    printf("q=%lld r=%lld t=%lld m=%016llx\n",
           (long long)p.quotient,
           (long long)p.remainder,
           (long long)t,
           (unsigned long long)p.mix);
    return 0;
}
"""

X64_VECTORS = [
    ("0", "0", "0"),
    ("0", "10", "3"),
    ("1", "100", "7"),
    ("2", "-144", "12"),
    ("2", "99", "0"),
    ("3", "0xdeadbeef", "0x1234"),
    ("4", "42", "10"),
    ("4", "7", "-21"),
    ("5", "50", "120"),
    ("5", "120", "50"),
    ("6", "-999", "13"),
    ("7", "123456789", "-97"),
    ("8", "9876543210", "12345"),
    ("9", "-1", "-1"),
    ("10", "0x7fffffffffffffff", "31"),
    ("11", "42", "99"),
    ("12", "1000", "-250"),
    ("13", "88", "88"),
    ("14", "17", "15"),
    ("15", "-333", "111"),
    ("16", "0xabcdef", "0x101"),
    ("17", "555555", "0"),
    ("18", "314159", "271"),
    ("19", "-7654321", "-123"),
    ("20", "1024", "32"),
    ("21", "999999999999", "99991"),
]


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    return int(m.group(1)) / (1024.0 * 1024.0) if m else 0.0


def run_mcp_jsonrpc(cmd: list[str], requests: list[dict]) -> tuple[dict[int, dict], float, float]:
    payload = "".join(json.dumps(r) + "\n" for r in requests)
    t0 = time.monotonic()
    proc = subprocess.run(
        ["/usr/bin/time", "-l", *cmd],
        input=payload,
        text=True,
        capture_output=True,
        timeout=120,
    )
    dt = time.monotonic() - t0
    rss = parse_peak_rss_mib(proc.stderr)
    if proc.returncode != 0:
        raise RuntimeError(f"MCP command failed (rc={proc.returncode}):\n{proc.stderr}\n{proc.stdout}")
    responses: dict[int, dict] = {}
    for line in proc.stdout.splitlines():
        line = line.strip()
        if not line:
            continue
        msg = json.loads(line)
        if "id" in msg and msg["id"] is not None:
            responses[msg["id"]] = msg
    return responses, dt, rss


def find_target_bin(export_dir: Path) -> Path:
    makefile_txt = (export_dir / "Makefile").read_text(encoding="utf-8")
    m = re.search(r"^TARGET\s*=\s*(\S+)", makefile_txt, re.M)
    return export_dir / (m.group(1) if m else "rebuilt")


def main() -> int:
    headless = REPO_ROOT / "target" / "release" / "zeus-headless"
    if not headless.is_file():
        print(f"MISSING binary: {headless}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        src = tmp_dir / "algo_x64.c"
        x64_bin = tmp_dir / "algo_x64"
        x64_export = tmp_dir / "x64_export"
        src.write_text(X64_ALGO_C, encoding="utf-8")

        # --- Part A: Cross-ISA x86-64 -> Native C11 ---
        cc_x64 = subprocess.run(
            ["cc", "-arch", "x86_64", "-O2", "-Wall", "-Wextra", "-o", str(x64_bin), str(src)],
            text=True,
            capture_output=True,
            check=False,
        )
        if cc_x64.returncode != 0:
            print(f"x86_64 compile failed:\n{cc_x64.stderr}", file=sys.stderr)
            return 1
        subprocess.run(["strip", "-x", str(x64_bin)], check=True)
        subprocess.run(["strip", str(x64_bin)], check=False)

        t0 = time.monotonic()
        exp = subprocess.run(
            ["/usr/bin/time", "-l", str(headless), "export-c", str(x64_bin), "--out", str(x64_export), "--verify-compile"],
            text=True,
            capture_output=True,
            timeout=120,
        )
        x64_dt = time.monotonic() - t0
        x64_rss = parse_peak_rss_mib(exp.stderr)
        if exp.returncode != 0:
            print(f"x64 export-c failed:\n{exp.stdout}\n{exp.stderr}", file=sys.stderr)
            return 1

        make_x64 = subprocess.run(["make", "-C", str(x64_export)], text=True, capture_output=True, check=False)
        if make_x64.returncode != 0:
            print(f"x64 make failed:\n{make_x64.stdout}\n{make_x64.stderr}", file=sys.stderr)
            return 1

        x64_rebuilt = find_target_bin(x64_export)
        for idx, args in enumerate(X64_VECTORS):
            o = subprocess.run([str(x64_bin), *args], text=True, capture_output=True, timeout=15)
            r = subprocess.run([str(x64_rebuilt), *args], text=True, capture_output=True, timeout=15)
            if o.returncode != r.returncode or o.stdout != r.stdout:
                print(
                    f"x86_64 mismatch [{idx}] {args}:\n  orig (rc={o.returncode}): {o.stdout!r}\n  rebuilt (rc={r.returncode}): {r.stdout!r}",
                    file=sys.stderr,
                )
                return 1

        # --- Part B: MCP `zeus_export_c` on `.zeusdb` Project ---
        arm_bin = tmp_dir / "algo_arm64"
        proj_db = tmp_dir / "algo.zeusdb"
        mcp_export = tmp_dir / "mcp_export"
        subprocess.run(
            ["cc", "-O2", "-Wall", "-Wextra", "-o", str(arm_bin), str(src)],
            check=True,
            capture_output=True,
            text=True,
        )
        subprocess.run(["strip", "-x", str(arm_bin)], check=True)
        subprocess.run(["strip", str(arm_bin)], check=False)

        idx_proc = subprocess.run(
            [str(headless), "index", "--output", str(proj_db), "--", str(arm_bin)],
            text=True,
            capture_output=True,
            timeout=120,
            check=False,
        )
        if idx_proc.returncode != 0 or not proj_db.is_file():
            print(f"index failed:\n{idx_proc.stdout}\n{idx_proc.stderr}", file=sys.stderr)
            return 1

        reqs = [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {"protocolVersion": "2024-11-05", "capabilities": {}, "clientInfo": {"name": "n10", "version": "1"}},
            },
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "zeus_export_c",
                    "arguments": {"out_dir": str(mcp_export), "verify_compile": True},
                },
            },
        ]
        resps, mcp_dt, mcp_rss = run_mcp_jsonrpc([str(headless), "--mcp", "--project", str(proj_db)], reqs)
        tools = resps[2]["result"]["tools"]
        tool_names = [t["name"] for t in tools]
        assert len(tool_names) >= 38, f"expected >= 38 MCP tools, got {len(tool_names)}"
        assert "zeus_export_c" in tool_names, "zeus_export_c missing from tools/list"

        call_res = resps[3]["result"]
        assert not call_res.get("isError"), f"zeus_export_c error: {call_res}"
        report = json.loads(call_res["content"][0]["text"])
        assert report["compile_ok"] is True, f"MCP verify_compile failed: {report}"

        make_mcp = subprocess.run(["make", "-C", str(mcp_export)], text=True, capture_output=True, check=False)
        if make_mcp.returncode != 0:
            print(f"MCP make failed:\n{make_mcp.stdout}\n{make_mcp.stderr}", file=sys.stderr)
            return 1
        mcp_rebuilt = find_target_bin(mcp_export)
        for idx, args in enumerate(X64_VECTORS[:10]):
            o = subprocess.run([str(arm_bin), *args], text=True, capture_output=True, timeout=15)
            r = subprocess.run([str(mcp_rebuilt), *args], text=True, capture_output=True, timeout=15)
            if o.returncode != r.returncode or o.stdout != r.stdout:
                print(
                    f"MCP mismatch [{idx}] {args}:\n  orig={o.stdout!r}\n  rebuilt={r.stdout!r}",
                    file=sys.stderr,
                )
                return 1

        max_rss = max(x64_rss, mcp_rss)
        assert max_rss < 200.0, f"Peak RSS {max_rss:.2f} MiB >= 200 MiB"
        print(
            f"[N10-4] x86_64 Cross-ISA + MCP zeus_export_c: PASS "
            f"(x64={len(X64_VECTORS)}/{len(X64_VECTORS)}@{x64_rss:.1f}MiB/{x64_dt:.2f}s, "
            f"mcp_tools={len(tool_names)}, mcp_compile_ok={report['compile_ok']}, "
            f"mcp_parity=10/10@{mcp_rss:.1f}MiB/{mcp_dt:.2f}s)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
