#!/usr/bin/env python3
"""ATT&CK / capability matcher scanning symbols, strings, and disassembly."""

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

RULES = [
    ("T1055.001", "Process Injection / Virtual Memory Allocation", ("VirtualAlloc", "WriteProcessMemory", "CreateRemoteThread", "NtMapViewOfSection", "mprotect", "mmap")),
    ("T1059.004", "Command and Scripting Interpreter", ("execve", "system", "popen", "ShellExecute", "CreateProcess", "/bin/sh")),
    ("T1071.001", "Application Layer Protocol: Web", ("connect", "socket", "InternetOpen", "HttpSendRequest", "CFURL", "http://", "https://")),
    ("T1547.001", "Persistence: Registry / Launch Agent", ("RegSetValue", "Software\\Microsoft\\Windows\\CurrentVersion\\Run", "LaunchAgents")),
    ("T1027", "Obfuscated Files or Information", ("VirtualProtect", "CryptDecrypt", "BCryptDecrypt", "AES_encrypt")),
    ("T1622", "Debugger Evasion", ("IsDebuggerPresent", "CheckRemoteDebuggerPresent", "ptrace", "PT_DENY_ATTACH", "sysctl")),
]


def main(client: ZeusPluginClient, _params: dict) -> int:
    info = client.get_binary_info()
    syms = client.list_all_symbols()
    strs = client.list_all_strings()
    funcs = client.list_functions(256)

    haystack_syms = [(int(s["u64"]), str(s["name"])) for s in syms if s.get("u64") is not None]
    haystack_funcs = [(int(f["start"], 16) if isinstance(f["start"], str) else int(f["start"]), str(f["name"])) for f in funcs if f.get("start") is not None]
    haystack_strs = [(int(st["u64"]), str(st["value"])) for st in strs if st.get("u64") is not None]

    findings: list[dict[str, object]] = []
    for tid, title, indicators in RULES:
        hits: list[tuple[int, str]] = []
        for addr, nm in haystack_syms + haystack_funcs:
            if any(ind.lower() in nm.lower() for ind in indicators):
                hits.append((addr, nm))
        for addr, sv in haystack_strs:
            if any(ind.lower() in sv.lower() for ind in indicators):
                hits.append((addr, sv[:64]))
        if hits:
            first_addr, sample = hits[0]
            client.emit_evidence(
                title=f"{tid} {title}",
                category="attck",
                address=first_addr,
                details=f"matched {len(hits)} indicator(s), e.g. {sample}",
            )
            findings.append({"technique": tid, "title": title, "hits": len(hits), "address": hex(first_addr)})

    widgets = [
        widget_metric("Binary", str(info.get("title", "target"))),
        widget_metric("ATT&CK Matches", str(len(findings))),
        widget_badge("CAPA-ATTCK", "warn" if findings else "info"),
    ]
    if findings:
        lines = [f"- **{f['technique']}** ({f['hits']} hits @ `{f['address']}`): {f['title']}" for f in findings]
        widgets.append(widget_markdown("\n".join(lines)))

    client.register_panel("CAPA ATT&CK Matches", widgets, plugin="capa-attck")
    client.log(f"capa-attck matched {len(findings)} rules")
    return len(findings)


if __name__ == "__main__":
    run_plugin(main)
