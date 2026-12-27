#!/usr/bin/env python3
"""Check that advertised MCP tool counts in docs match the agent source.

Authoritative count: the unit test in crates/zeus-agent/src/lib.rs asserting
`defs.len(), N` where N includes the output-dir-gated zeus_save_findings.
Base tool count = N - 1 (zeus_save_findings only appears with --output-dir).

Docs that must agree:
- "<base>-tool MCP ..."            (README, AGENTS.md, llms.txt, wiki, packaging)
- "all <base> MCP tools"           (AGENTS.md, llms.txt, wiki)
- "`<base>` MCP tools (`<base+1>` with `--output-dir`" (README contract line)

Usage: python3 scripts/check-doc-sync.py   (exit 0 = in sync, 1 = drift)
"""
import pathlib
import re
import sys

root = pathlib.Path(__file__).resolve().parent.parent

lib = (root / "crates/zeus-agent/src/lib.rs").read_text()
m = re.search(r"const TOOLS:\s*&\[&str\]\s*=\s*&\[(.*?)\];", lib, re.S)
if not m:
    print("FAIL: cannot find const TOOLS in zeus-agent/src/lib.rs")
    sys.exit(1)
total = len(re.findall(r'"([^"]+)"', m.group(1)))  # includes zeus_save_findings
base = total - 1                                   # tools served without --output-dir

patterns = [
    re.compile(r"\b(\d+)-tool MCP"),
    re.compile(r"all \*{0,2}(\d+)\*{0,2} MCP tools"),
    re.compile(r"any of the (\d+) MCP tools"),
    re.compile(r"complete (\d+)-tool reference"),
    re.compile(r"`(\d+)` MCP tools \(`(\d+)` with `--output-dir`"),
]

files = [
    "README.md",
    "AGENTS.md",
    "llms.txt",
    "docs/wiki/Architecture.md",
    "docs/wiki/Home.md",
    "docs/wiki/MCP-and-AI-Agents.md",
    "packaging/linux/build-packages.sh",
]

errors = []
for rel in files:
    p = root / rel
    if not p.exists():
        continue
    text = p.read_text()
    for pat in patterns:
        for match in pat.finditer(text):
            groups = [int(g) for g in match.groups()]
            expected = groups[:1] + ([base + 1] if len(groups) > 1 else [])
            if groups != expected:
                line = text[: match.start()].count("\n") + 1
                errors.append(f"{rel}:{line}: found {groups}, expected {expected} ({match.group(0)!r})")

if errors:
    print(f"FAIL: expected base={base} (+1 with --output-dir)")
    for e in errors:
        print(" ", e)
    sys.exit(1)
print(f"OK: tool counts in sync (base={base}, {total} with --output-dir)")