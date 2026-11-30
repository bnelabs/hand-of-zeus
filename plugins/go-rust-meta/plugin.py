#!/usr/bin/env python3
"""Recover Go pclntab/buildinfo and Rust crate/panic metadata."""

from __future__ import annotations

import os
from pathlib import Path
import re
import sys

if "ZEUS_PLUGIN_SDK_DIR" in os.environ:
    sys.path.insert(0, os.environ["ZEUS_PLUGIN_SDK_DIR"])
else:
    for _p in Path(__file__).resolve().parents:
        _c = _p / "sdk" / "python"
        if _c.exists():
            sys.path.insert(0, str(_c))
            break

from zeus_plugin_sdk import (  # noqa: E402
    ZeusPluginClient,
    run_plugin,
    widget_badge,
    widget_markdown,
    widget_metric,
)

GO_PCLN_MAGICS = [
    ("Go 1.20+ pclntab", bytes.fromhex("f1ffffff0000")),
    ("Go 1.18-1.19 pclntab", bytes.fromhex("f0ffffff0000")),
    ("Go 1.16-1.17 pclntab", bytes.fromhex("faffffff0000")),
    ("Go 1.2-1.15 pclntab", bytes.fromhex("fbffffff0000")),
    ("Go BuildInfo", b"\xff Go buildinf:"),
]
RUST_VER_RE = re.compile(r"rustc/[0-9]+\.[0-9]+\.[0-9]+[^\s\x00]*")


def main(client: ZeusPluginClient, _params: dict) -> int:
    segs = client.list_segments()
    strs = client.list_all_strings()
    syms = client.list_all_symbols()
    findings: list[str] = []

    for seg in segs:
        va = int(seg.get("u64", 0))
        sz = min(int(seg.get("size", 0)), 1024 * 1024)
        off = 0
        while off < sz:
            take = min(32768, sz - off)
            buf = client.read_bytes(va + off, take)
            if not buf:
                break
            for label, magic in GO_PCLN_MAGICS:
                pos = buf.find(magic)
                if pos != -1:
                    hit = va + off + pos
                    client.emit_evidence(title=label, category="go-meta", address=hit, details=f"seg={seg.get('name','')}")
                    findings.append(f"{label} @ {hex(hit)}")
            if take < 32768:
                break
            off += 32704

    rust_markers = 0
    for st in strs:
        val = str(st.get("value", ""))
        u64 = int(st.get("u64", 0))
        if RUST_VER_RE.search(val) or "core::panicking" in val or "rust_begin_unwind" in val or "/cargo/registry/" in val or "main.go" in val or "runtime.main" in val:
            rust_markers += 1
            client.emit_evidence(title="Language runtime metadata string", category="lang-meta", address=u64, details=val[:96])
            findings.append(f"string @ {hex(u64)}: {val[:64]}")
            if rust_markers >= 16:
                break

    for s in syms:
        nm = str(s.get("name", ""))
        ea = s.get("u64")
        if ea is not None and ("gopclntab" in nm or "rust_panic" in nm or "rust_begin_unwind" in nm):
            client.emit_evidence(title=f"Runtime symbol {nm}", category="lang-meta", address=int(ea))
            findings.append(f"symbol {nm} @ {hex(int(ea))}")

    widgets = [
        widget_metric("Metadata Findings", str(len(findings))),
        widget_badge("GO-RUST-META", "info"),
    ]
    if findings:
        widgets.append(widget_markdown("\n".join(f"- {f}" for f in findings[:24])))
    client.register_panel("Go & Rust Metadata", widgets, plugin="go-rust-meta")
    client.log(f"go-rust-meta recovered {len(findings)} markers")
    return len(findings)


if __name__ == "__main__":
    run_plugin(main)
