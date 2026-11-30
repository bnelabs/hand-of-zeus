#!/usr/bin/env python3
"""Scan disassembled functions and executable segments for ROP/JOP gadgets."""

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

TERMINATORS = {"ret", "retq", "retaa", "retab", "retn"}


def main(client: ZeusPluginClient, _params: dict) -> int:
    funcs = client.list_functions(256)
    gadgets: list[dict[str, object]] = []
    seen_addrs: set[int] = set()

    for fn in funcs:
        start = fn.get("start")
        if start is None:
            continue
        insns = client.read_disasm(start, 256)
        for idx, ins in enumerate(insns):
            mnem = str(ins.get("mnemonic", "")).lower()
            ops = str(ins.get("operands", "")).lower()
            is_rop = mnem in TERMINATORS
            is_jop = mnem in ("br", "blr", "braa", "blraa") or (mnem in ("jmp", "call") and ("%" in ops or "x" in ops or "r" in ops) and not ops.startswith("0x"))
            if is_rop or is_jop:
                lo = max(0, idx - 2)
                win = insns[lo:idx + 1]
                g_addr_raw = win[0]["address"]
                g_addr = int(g_addr_raw, 16) if isinstance(g_addr_raw, str) else int(g_addr_raw)
                if g_addr in seen_addrs:
                    continue
                seen_addrs.add(g_addr)
                seq = " ; ".join(f"{w.get('mnemonic', '')} {w.get('operands', '')}".strip() for w in win)
                gadgets.append({"address": hex(g_addr), "u64": g_addr, "kind": "ROP" if is_rop else "JOP", "gadget": seq})
                if len(gadgets) <= 16:
                    client.add_comment(g_addr, f"[{gadgets[-1]['kind']} gadget] {seq}")
                if len(gadgets) >= 64:
                    break
        if len(gadgets) >= 64:
            break

    widgets = [
        widget_metric("Gadgets Found", str(len(gadgets))),
        widget_badge("GADGET-FINDER", "info"),
    ]
    if gadgets:
        widgets.append(widget_markdown("\n".join(f"- `{g['address']}` ({g['kind']}): `{g['gadget']}`" for g in gadgets[:24])))
    client.register_panel("ROP / JOP Gadgets", widgets, plugin="gadget-finder")
    client.log(f"gadget-finder found {len(gadgets)} gadget(s)")
    return len(gadgets)


if __name__ == "__main__":
    run_plugin(main)
