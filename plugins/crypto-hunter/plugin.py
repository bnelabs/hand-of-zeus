#!/usr/bin/env python3
"""Scan binary segments for known cryptographic S-boxes and constants."""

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

AES_SBOX_HEAD = bytes.fromhex("637c777bf26b6fc53001672bfed7ab76")
AES_INV_SBOX_HEAD = bytes.fromhex("52096ad53036a538bf40a39e81f3d7fb")
SIGNATURES = [
    ("AES Forward S-Box", AES_SBOX_HEAD),
    ("AES Inverse S-Box", AES_INV_SBOX_HEAD),
    ("ChaCha20/Salsa20 Sigma", b"expand 32-byte k"),
    ("ChaCha20 Tau", b"expand 16-byte k"),
    ("SHA-256 H0-H3 (LE)", struct.pack("<4I", 0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A)),
    ("SHA-256 K0-K3 (LE)", struct.pack("<4I", 0x428A2F98, 0x71374491, 0xB5C0FBCF, 0xE9B5DBA5)),
    ("MD5 Sin Constants", struct.pack("<4I", 0xD76AA478, 0xE8C7B756, 0x242070DB, 0xC1BDCEEE)),
    ("CRC32 IEEE Poly (LE)", struct.pack("<II", 0x00000000, 0x77073096)),
]


def main(client: ZeusPluginClient, _params: dict) -> int:
    segs = client.list_segments()
    hits: list[dict[str, object]] = []
    seen: set[tuple[str, int]] = set()
    chunk = 32768

    for seg in segs:
        va = int(seg.get("u64", 0))
        sz = min(int(seg.get("size", 0)), 1024 * 1024)
        seg_name = str(seg.get("name", ""))
        off = 0
        while off < sz:
            take = min(chunk, sz - off)
            data = client.read_bytes(va + off, take)
            if not data:
                break
            for cname, pat in SIGNATURES:
                idx = data.find(pat)
                while idx != -1:
                    hit_va = va + off + idx
                    key = (cname, hit_va)
                    if key not in seen:
                        seen.add(key)
                        client.emit_evidence(
                            title=f"Crypto constant: {cname}",
                            category="crypto",
                            address=hit_va,
                            details=f"segment={seg_name}",
                        )
                        hits.append({"name": cname, "address": hex(hit_va), "segment": seg_name})
                    idx = data.find(pat, idx + 1)
            if take < chunk:
                break
            off += chunk - 64

    for fn in client.list_functions(256):
        start = fn.get("start")
        if start is None:
            continue
        for ins in client.read_disasm(start, 256):
            mnem = str(ins.get("mnemonic", "")).lower()
            algo = None
            if mnem in ("aesenc", "aesenclast", "aesdec", "aesdeclast", "aesimc", "aeskeygenassist", "vaesenc", "vaesenclast", "vaesdec", "vaesdeclast", "vaesimc"):
                algo = "AES-NI"
            elif mnem in ("sha256rnds2", "sha256msg1", "sha256msg2", "sha1rnds4", "sha1nexte", "sha1msg1", "sha1msg2"):
                algo = "SHA-NI"
            elif mnem in ("aese", "aesd", "aesmc"):
                algo = "ARMv8-AES"
            elif mnem in ("sha256h", "sha256h2", "sha256su0", "sha256su1", "sha1c", "sha1p", "sha1m", "sha1h"):
                algo = "ARMv8-SHA"
            if algo is not None:
                addr = int(ins["address"], 16) if isinstance(ins["address"], str) else int(ins["address"])
                key = (f"{algo}:{mnem}", addr)
                if key not in seen:
                    seen.add(key)
                    client.emit_evidence(
                        title=f"Hardware crypto insn: {algo} ({mnem})",
                        category="crypto",
                        address=addr,
                        details=f"fn={fn.get('name', '')}",
                    )
                    hits.append({"name": f"{algo} ({mnem})", "address": hex(addr), "segment": str(fn.get("name", ""))})

    widgets = [
        widget_metric("Segments Scanned", str(len(segs))),
        widget_metric("Crypto Constants", str(len(hits))),
        widget_badge("CRYPTO-HUNTER", "warn" if hits else "info"),
    ]
    if hits:
        widgets.append(widget_markdown("\n".join(f"- **{h['name']}** @ `{h['address']}` ({h['segment']})" for h in hits[:32])))
    client.register_panel("Crypto Constant Matches", widgets, plugin="crypto-hunter")
    client.log(f"crypto-hunter found {len(hits)} constant(s)")
    return len(hits)


if __name__ == "__main__":
    run_plugin(main)
