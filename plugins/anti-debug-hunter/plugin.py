#!/usr/bin/env python3
"""Detect API-based and instruction-based anti-debugging checks."""

from __future__ import annotations

import os
from pathlib import Path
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

ANTI_DEBUG_SYMS = (
    "ptrace",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
    "NtSetInformationThread",
    "ProcessDebugPort",
    "ProcessDebugObjectHandle",
    "ProcessDebugFlags",
    "OutputDebugString",
    "sysctl",
    "PT_DENY_ATTACH",
    "TracerPid",
    "/proc/self/status",
)


def main(client: ZeusPluginClient, _params: dict) -> int:
    syms = client.list_all_symbols()
    strs = client.list_all_strings()
    funcs = client.list_functions(256)
    hits: list[dict[str, object]] = []

    for s in syms:
        nm = str(s.get("name", ""))
        ea = s.get("u64")
        if ea is not None and any(tok.lower() in nm.lower() for tok in ANTI_DEBUG_SYMS):
            client.emit_evidence(title=f"Anti-debug symbol: {nm}", category="anti-debug", address=int(ea))
            hits.append({"kind": "symbol", "detail": nm, "address": hex(int(ea))})

    for st in strs:
        sv = str(st.get("value", ""))
        ea = int(st.get("u64", 0))
        if any(tok.lower() in sv.lower() for tok in ANTI_DEBUG_SYMS):
            client.emit_evidence(title="Anti-debug string indicator", category="anti-debug", address=ea, details=sv[:64])
            hits.append({"kind": "string", "detail": sv[:48], "address": hex(ea)})

    for fn in funcs:
        start = fn.get("start")
        if start is None:
            continue
        for ins in client.read_disasm(start, 256):
            mnem = str(ins.get("mnemonic", "")).lower()
            ops = str(ins.get("operands", "")).lower()
            if (
                mnem in ("rdtsc", "rdtscp", "cpuid", "brk")
                or (mnem == "mrs" and ("cntvct" in ops or "cntpct" in ops))
                or ("ptrace" in ops)
                or ("gs:[0x60]" in ops or "gs:0x60" in ops or "fs:[0x30]" in ops or "fs:0x30" in ops)
            ):
                addr = int(ins["address"], 16) if isinstance(ins["address"], str) else int(ins["address"])
                client.emit_evidence(title=f"Anti-debug insn: {mnem} {ops}".strip(), category="anti-debug", address=addr)
                hits.append({"kind": "insn", "detail": f"{mnem} {ops}".strip(), "address": hex(addr)})

    widgets = [
        widget_metric("Anti-Debug Checks", str(len(hits))),
        widget_badge("ANTI-DEBUG", "warn" if hits else "info"),
    ]
    if hits:
        widgets.append(widget_markdown("\n".join(f"- `{h['kind']}` `{h['address']}`: {h['detail']}" for h in hits[:32])))
    client.register_panel("Anti-Debug Indicators", widgets, plugin="anti-debug-hunter")
    client.log(f"anti-debug-hunter found {len(hits)} indicator(s)")
    return len(hits)


if __name__ == "__main__":
    run_plugin(main)
