#!/usr/bin/env python3
"""Export binary metadata, segments, functions, symbols, and strings cleanly."""

from __future__ import annotations

import json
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


def main(client: ZeusPluginClient, params: dict) -> int:
    args = params.get("args") or {}
    fmt = str(args.get("format", "json")).lower()
    output_path = args.get("output_path")

    info = client.get_binary_info()
    segs = client.list_segments()
    funcs = client.list_functions(256)
    syms = client.list_all_symbols(512)
    strs = client.list_all_strings(512)

    bundle = {
        "binary": info,
        "segments": segs,
        "functions": funcs,
        "symbols": syms,
        "strings": strs,
    }
    if fmt == "markdown":
        lines = [
            f"# {info.get('title', 'binary')}",
            f"- Format: `{info.get('format')}` Arch: `{info.get('architecture')}` Entry: `{info.get('entry')}`",
            f"- Segments: {len(segs)}, Functions: {len(funcs)}, Symbols: {len(syms)}, Strings: {len(strs)}",
            "## Functions",
        ]
        for f in funcs[:64]:
            s = f.get("start")
            addr = hex(s) if isinstance(s, int) else str(s)
            lines.append(f"- `{addr}` `{f.get('name', '')}`")
        rendered = "\n".join(lines) + "\n"
    elif fmt in ("c", "header", "c_header"):
        lines = [f"// Declarations exported for {info.get('title', 'binary')}"]
        for f in funcs[:128]:
            nm = str(f.get("name", "sub_0")).lstrip("_")
            lines.append(f"int64_t {nm}(void); // {f.get('start')}")
        rendered = "\n".join(lines) + "\n"
    else:
        rendered = json.dumps(bundle, indent=2)

    if output_path:
        Path(str(output_path)).write_text(rendered)

    client.log(rendered[:32768])
    client.register_panel(
        "Quick Export Summary",
        [
            widget_metric("Format", fmt),
            widget_metric("Functions", str(len(funcs))),
            widget_metric("Symbols / Strings", f"{len(syms)} / {len(strs)}"),
            widget_badge("QUICK-EXPORT", "info"),
        ],
        plugin="quick-export",
    )
    return len(funcs)


if __name__ == "__main__":
    run_plugin(main)
