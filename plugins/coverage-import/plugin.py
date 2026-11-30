#!/usr/bin/env python3
"""Import drcov v2 binary traces or JSON block-hit lists into HoZ annotations."""

from __future__ import annotations

import json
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


def _parse_addr(v: int | str) -> int:
    if isinstance(v, int):
        return v
    s = str(v).strip()
    return int(s, 16) if s.lower().startswith("0x") else int(s)


def _parse_drcov(path: Path, base: int) -> list[tuple[int, int]]:
    raw = path.read_bytes()
    marker = b"BB Table:"
    idx = raw.find(marker)
    if idx == -1:
        raise ValueError("Missing 'BB Table:' header in drcov file")
    nl = raw.find(b"\n", idx)
    body = raw[nl + 1:]
    blocks: list[tuple[int, int]] = []
    for off in range(0, len(body) - 7, 8):
        start_rva, size, _mod_id = struct.unpack("<IHH", body[off:off + 8])
        blocks.append((base + start_rva, size))
    return blocks


def main(client: ZeusPluginClient, params: dict) -> int:
    args = params.get("args") or {}
    info = client.get_binary_info()
    base = _parse_addr(info.get("image_base_u64") or 0)
    hits: list[tuple[int, int]] = []

    if isinstance(args.get("blocks"), list):
        for item in args["blocks"]:
            if isinstance(item, dict):
                hits.append((_parse_addr(item.get("address", 0)), int(item.get("size", 4))))
            else:
                hits.append((_parse_addr(item), 4))
    elif args.get("coverage_path"):
        cov_p = Path(str(args["coverage_path"]))
        if cov_p.suffix.lower() == ".json":
            doc = json.loads(cov_p.read_text())
            for item in doc.get("blocks", doc if isinstance(doc, list) else []):
                if isinstance(item, dict):
                    hits.append((_parse_addr(item.get("address", 0)), int(item.get("size", 4))))
                else:
                    hits.append((_parse_addr(item), 4))
        else:
            hits = _parse_drcov(cov_p, base)

    funcs = client.list_functions(512)
    covered_funcs: set[str] = set()
    annotated = 0
    for addr, bsz in hits[:512]:
        matched_fn = None
        for fn in funcs:
            fs = _parse_addr(fn.get("start", 0))
            fe = _parse_addr(fn.get("end", fs))
            if fs <= addr < max(fe, fs + 4):
                matched_fn = str(fn.get("name", hex(fs)))
                covered_funcs.add(matched_fn)
                break
        client.add_comment(addr, f"[cov hit len={bsz}]" + (f" ({matched_fn})" if matched_fn else ""))
        annotated += 1

    pct = (100.0 * len(covered_funcs) / max(1, len(funcs))) if funcs else 0.0
    widgets = [
        widget_metric("BB Hits Imported", str(annotated)),
        widget_metric("Covered Functions", f"{len(covered_funcs)}/{len(funcs)} ({pct:.1f}%)"),
        widget_badge("COVERAGE-IMPORT", "info"),
    ]
    if covered_funcs:
        widgets.append(widget_markdown("\n".join(f"- `{name}`" for name in sorted(covered_funcs)[:24])))
    client.register_panel("Dynamic Coverage Map", widgets, plugin="coverage-import")
    client.log(f"coverage-import annotated {annotated} blocks across {len(covered_funcs)} functions")
    return annotated


if __name__ == "__main__":
    run_plugin(main)
