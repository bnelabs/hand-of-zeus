#!/usr/bin/env python3
"""Extract plaintext and single-byte XOR encoded C2 URLs and IPv4 indicators."""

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

URL_RE = re.compile(r"https?://[A-Za-z0-9.\-_:]+(?:/[A-Za-z0-9._\-/?=&%]*)?")
IP_RE = re.compile(r"\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}(?::[0-9]{1,5})?\b")


def _extract_ascii_runs(buf: bytes, min_len: int = 8) -> list[tuple[int, str]]:
    out: list[tuple[int, str]] = []
    cur = bytearray()
    start = 0
    for i, b in enumerate(buf):
        if 32 <= b <= 126:
            if not cur:
                start = i
            cur.append(b)
        else:
            if len(cur) >= min_len:
                out.append((start, cur.decode("ascii", errors="ignore")))
            cur.clear()
    if len(cur) >= min_len:
        out.append((start, cur.decode("ascii", errors="ignore")))
    return out


def main(client: ZeusPluginClient, _params: dict) -> int:
    strs = client.list_all_strings()
    segs = client.list_segments()
    iocs: list[dict[str, object]] = []
    seen: set[str] = set()

    for st in strs:
        val = str(st.get("value", ""))
        u64 = int(st.get("u64", 0))
        for rx, kind in ((URL_RE, "url"), (IP_RE, "ip")):
            for m in rx.finditer(val):
                tok = m.group(0)
                if tok not in seen:
                    seen.add(tok)
                    client.emit_evidence(title=f"C2 IOC ({kind}): {tok}", category="c2-ioc", address=u64)
                    iocs.append({"kind": kind, "value": tok, "address": hex(u64), "xor": 0})

    # Scan segments (including Mach-O __TEXT/__const and ELF .rodata/.data) with single-byte XOR crib
    prefixes = (b"http://", b"https://")
    for seg in segs:
        va = int(seg.get("u64", 0))
        sz = min(int(seg.get("size", 0)), 262144)
        if sz == 0:
            continue
        buf = client.read_bytes(va, sz)
        if not buf:
            continue
        for key in range(1, 256):
            crib0 = bytes(b ^ key for b in prefixes[0])
            crib1 = bytes(b ^ key for b in prefixes[1])
            for crib in (crib0, crib1):
                idx = buf.find(crib)
                while idx != -1:
                    dec = bytes(b ^ key for b in buf[idx:idx + 128])
                    runs = _extract_ascii_runs(dec, min_len=10)
                    if runs:
                        cand = runs[0][1]
                        m = URL_RE.match(cand)
                        if m:
                            tok = m.group(0)
                            if tok not in seen:
                                seen.add(tok)
                                hit_va = va + idx
                                client.emit_evidence(
                                    title=f"XOR(0x{key:02x}) C2 URL: {tok}",
                                    category="c2-xor",
                                    address=hit_va,
                                )
                                iocs.append({"kind": "xor-url", "value": tok, "address": hex(hit_va), "xor": key})
                    idx = buf.find(crib, idx + 1)

    widgets = [
        widget_metric("C2 IOCs Extracted", str(len(iocs))),
        widget_badge("C2-CONFIG", "warn" if iocs else "info"),
    ]
    if iocs:
        widgets.append(
            widget_markdown("\n".join(f"- `{i['kind']}` `{i['address']}` (xor=`0x{int(i['xor']):02x}`): `{i['value']}`" for i in iocs[:24]))
        )
    client.register_panel("C2 Config Extraction", widgets, plugin="c2-config-extractor")
    client.log(f"c2-config-extractor found {len(iocs)} IOC(s)")
    return len(iocs)


if __name__ == "__main__":
    run_plugin(main)
