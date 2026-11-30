#!/usr/bin/env python3
"""Scan C++ _ZTV / RTTI symbols and pointer slots to rebuild vtables."""

from __future__ import annotations

import os
from pathlib import Path
import struct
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


def main(client: ZeusPluginClient, _params: dict) -> int:
    info = client.get_binary_info()
    ptr_sz = 8 if int(info.get("bits", 64)) == 64 else 4
    fmt_char = ("<" if info.get("endian", "little") == "little" else ">") + ("Q" if ptr_sz == 8 else "I")

    segs = client.list_segments()
    exec_ranges = [
        (int(s["u64"]), int(s["u64"]) + int(s["size"]))
        for s in segs
        if s.get("executable") and int(s.get("size", 0)) > 0
    ]
    syms = client.list_all_symbols()
    funcs = client.list_functions(512)
    fn_names: dict[int, str] = {}
    for fn in funcs:
        fs = int(fn["start"], 16) if isinstance(fn["start"], str) else int(fn["start"])
        fn_names[fs] = str(fn.get("name", hex(fs)))
    for s in syms:
        if s.get("u64") is not None:
            fn_names.setdefault(int(s["u64"]), str(s.get("name", "")))

    vtables: list[dict[str, object]] = []
    for s in syms:
        nm = str(s.get("name", ""))
        ea = s.get("u64")
        if ea is None or ("_ZTV" not in nm and "??_7" not in nm):
            continue
        va = int(ea)
        raw = client.read_bytes(va, 16 * ptr_sz)
        slots: list[str] = []
        for off in range(2 * ptr_sz, len(raw) - ptr_sz + 1, ptr_sz):
            target = struct.unpack(fmt_char, raw[off:off + ptr_sz])[0]
            in_exec = any(lo <= target < hi for lo, hi in exec_ranges)
            if target == 0 or (exec_ranges and not in_exec):
                if slots:
                    break
                continue
            slots.append(fn_names.get(target, hex(target)))
        client.add_comment(va, f"vtable {nm} slots={len(slots)}: {', '.join(slots[:8])}")
        vtables.append({"symbol": nm, "address": hex(va), "slots": slots})

    # Fallback scan of non-exec pointer runs >=3 entries into executable segments
    if not vtables and exec_ranges:
        for seg in segs:
            if seg.get("executable"):
                continue
            va = int(seg.get("u64", 0))
            sz = min(int(seg.get("size", 0)), 131072)
            raw = client.read_bytes(va, sz)
            run: list[int] = []
            for off in range(0, len(raw) - ptr_sz + 1, ptr_sz):
                ptr = struct.unpack(fmt_char, raw[off:off + ptr_sz])[0]
                if any(lo <= ptr < hi for lo, hi in exec_ranges):
                    run.append(ptr)
                else:
                    if len(run) >= 3:
                        vt_va = va + off - len(run) * ptr_sz
                        slots = [fn_names.get(t, hex(t)) for t in run[:8]]
                        client.add_comment(vt_va, f"inferred_vtable slots={len(run)}")
                        vtables.append({"symbol": f"vtable_{hex(vt_va)}", "address": hex(vt_va), "slots": slots})
                        if len(vtables) >= 16:
                            break
                    run.clear()

    widgets = [
        widget_metric("Vtables Rebuilt", str(len(vtables))),
        widget_badge("VTABLE-REBUILDER", "info"),
    ]
    if vtables:
        widgets.append(
            widget_markdown("\n".join(f"- **{v['symbol']}** @ `{v['address']}` ({len(v['slots'])} slots)" for v in vtables[:16]))
        )
    client.register_panel("Rebuilt C++ Vtables", widgets, plugin="vtable-rebuilder")
    client.log(f"vtable-rebuilder reconstructed {len(vtables)} vtable(s)")
    return len(vtables)


if __name__ == "__main__":
    run_plugin(main)
