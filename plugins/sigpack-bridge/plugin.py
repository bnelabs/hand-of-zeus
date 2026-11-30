#!/usr/bin/env python3
"""Fingerprint functions and match against user JSON signature packs or prefix patterns."""

from __future__ import annotations

import hashlib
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

BUILTIN_PROLOGUES = [
    ("x64_frame_setup", "554889e5"),
    ("arm64_stp_fp_lr", "fd7bbfa9"),
    ("arm64_pacibsp", "7f2303d5"),
    ("endbr64", "f30f1efa"),
]


def main(client: ZeusPluginClient, params: dict) -> int:
    args = params.get("args") or {}
    custom_sigs: dict[str, str] = {}
    if isinstance(args.get("signatures"), dict):
        custom_sigs.update({str(k).lower(): str(v) for k, v in args["signatures"].items()})
    elif args.get("pack_path"):
        data = json.loads(Path(str(args["pack_path"])).read_text())
        if isinstance(data, dict):
            custom_sigs.update({str(k).lower(): str(v) for k, v in data.items()})

    funcs = client.list_functions(256)
    matched: list[str] = []
    fingerprinted = 0
    for fn in funcs:
        start = fn.get("start")
        if start is None:
            continue
        addr = int(start, 16) if isinstance(start, str) else int(start)
        end_raw = fn.get("end")
        end_addr = (int(end_raw, 16) if isinstance(end_raw, str) else int(end_raw)) if end_raw is not None else 0
        insns = client.read_disasm(addr, 16)
        if end_addr > addr:
            insns = [
                i for i in insns
                if addr <= (int(i["address"], 16) if isinstance(i["address"], str) else int(i["address"])) < end_addr
            ]
        raw = client.read_bytes(addr, 32)
        mnem_seq = " ".join(str(i.get("mnemonic", "")).lower() for i in insns[:8])
        fp_sha = hashlib.sha256(mnem_seq.encode()).hexdigest()[:16]
        raw_hex = raw.hex()
        fingerprinted += 1

        if fp_sha in custom_sigs:
            sname = custom_sigs[fp_sha]
            client.rename_symbol(addr, sname)
            client.add_comment(addr, f"[sigpack] matched custom fingerprint {fp_sha} -> {sname}")
            matched.append(f"{hex(addr)} -> {sname} ({fp_sha})")
        elif any(raw_hex.startswith(hx) for _, hx in BUILTIN_PROLOGUES):
            tag = next(lbl for lbl, hx in BUILTIN_PROLOGUES if raw_hex.startswith(hx))
            client.add_comment(addr, f"[sigpack] prologue={tag} fp={fp_sha}")
            matched.append(f"{hex(addr)} ({fn.get('name','')}) prologue={tag} fp={fp_sha}")

    widgets = [
        widget_metric("Functions Fingerprinted", str(fingerprinted)),
        widget_metric("Signature Matches", str(len(matched))),
        widget_badge("SIGPACK-BRIDGE", "info"),
    ]
    if matched:
        widgets.append(widget_markdown("\n".join(f"- `{m}`" for m in matched[:24])))
    client.register_panel("Signature Pack Matches", widgets, plugin="sigpack-bridge")
    client.log(f"sigpack-bridge fingerprinted {fingerprinted} functions, matched {len(matched)}")
    return len(matched)


if __name__ == "__main__":
    run_plugin(main)
