#!/usr/bin/env python3
"""Annotate raw syscall / svc instructions with ABI syscall names."""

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

LINUX_X64 = {0: "read", 1: "write", 2: "open", 3: "close", 9: "mmap", 10: "mprotect", 39: "getpid", 59: "execve", 60: "exit", 101: "ptrace", 231: "exit_group", 257: "openat"}
LINUX_ARM64 = {56: "openat", 57: "close", 63: "read", 64: "write", 93: "exit", 94: "exit_group", 117: "ptrace", 172: "getpid", 221: "execve", 222: "mmap", 226: "mprotect"}
DARWIN_ARM64 = {1: "exit", 3: "read", 4: "write", 5: "open", 6: "close", 20: "getpid", 26: "ptrace", 59: "execve", 74: "mprotect", 197: "mmap", 202: "sysctl"}

IMM_RE = re.compile(r"#?(0x[0-9a-fA-F]+|[0-9]+)$")


def _extract_imm(reg_names: tuple[str, ...], window: list[dict]) -> int | None:
    for ins in reversed(window):
        mnem = str(ins.get("mnemonic", "")).lower()
        ops = str(ins.get("operands", "")).lower()
        if any(mnem.startswith(p) for p in ("mov", "movz", "orr", "eor", "xor")):
            parts = [p.strip() for p in ops.split(",")]
            if len(parts) >= 2 and parts[0] in reg_names:
                if mnem.startswith(("xor", "eor")) and parts[0] == parts[1]:
                    return 0
                m = IMM_RE.search(parts[-1])
                if m:
                    tok = m.group(1)
                    return int(tok, 16) if tok.startswith("0x") else int(tok)
    return None


def main(client: ZeusPluginClient, _params: dict) -> int:
    info = client.get_binary_info()
    arch = str(info.get("architecture", "")).lower()
    fmt = str(info.get("format", "")).lower()
    funcs = client.list_functions(256)
    hits: list[str] = []

    if "aarch64" in arch or "arm64" in arch:
        table = DARWIN_ARM64 if "mach" in fmt else LINUX_ARM64
        regs = ("x16", "w16", "x8", "w8")
        sc_mnems = ("svc",)
    else:
        table = LINUX_X64
        regs = ("eax", "rax")
        sc_mnems = ("syscall", "int")

    for fn in funcs:
        start = fn.get("start")
        if start is None:
            continue
        insns = client.read_disasm(start, 256)
        for idx, ins in enumerate(insns):
            mnem = str(ins.get("mnemonic", "")).lower()
            ops = str(ins.get("operands", "")).lower()
            if mnem in sc_mnems and (mnem != "int" or "0x80" in ops):
                addr = int(ins["address"], 16) if isinstance(ins["address"], str) else int(ins["address"])
                nr = _extract_imm(regs, insns[max(0, idx - 6):idx])
                sname = table.get(nr, f"sys_{nr}") if nr is not None else "sys_unknown"
                label = f"syscall {sname}" + (f" (#{nr})" if nr is not None else "")
                client.add_comment(addr, label)
                hits.append(f"{hex(addr)}: {label} in {fn.get('name','')}")

    widgets = [
        widget_metric("Syscalls Annotated", str(len(hits))),
        widget_badge("SYSCALL-ANNOTATOR", "info"),
    ]
    if hits:
        widgets.append(widget_markdown("\n".join(f"- `{h}`" for h in hits[:32])))
    client.register_panel("Syscall Annotations", widgets, plugin="syscall-annotator")
    client.log(f"syscall-annotator tagged {len(hits)} syscall site(s)")
    return len(hits)


if __name__ == "__main__":
    run_plugin(main)
