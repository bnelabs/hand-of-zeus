#!/usr/bin/env python3
"""Verify Phase N7.5 Hardening Suite: zeus-plugin-v2 full-package signing,
persisted .zeusdb get_comment + EvidenceChain, ida_hexrays/HLIL compat, and streaming register_history."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402

TARGET_C = r"""
#include <stdint.h>
#include <stdio.h>

static const char *TAG = "ZEUS_N7_5_HARDENING_OK";

__attribute__((noinline))
uint64_t mix_value(uint64_t x) {
    return (x ^ 0x11223344ULL) + 7ULL;
}

int main(void) {
    printf("%s %llu\n", TAG, (unsigned long long)mix_value(9));
    return 0;
}
"""

EVIDENCE_AND_COMPAT_PLUGIN = r"""
import os, sys
sys.path.insert(0, os.environ["ZEUS_PLUGIN_SDK_DIR"])
from zeus_plugin_sdk import ZeusPluginClient, run_plugin
import ida_compat
import binja_compat

def main(client: ZeusPluginClient, params: dict) -> int:
    funcs = client.list_functions(64)
    target = next((f for f in funcs if "mix_value" in f.get("name", "")), funcs[0])
    ea = int(target["start"], 16) if isinstance(target["start"], str) else int(target["start"])

    # Verify persisted .zeusdb annotation returned via zeus/get_comment
    note = client.get_comment(ea)
    assert note == "persisted_note_n7_5", f"Expected persisted note, got {note!r}"

    # Verify zeus/emit_evidence records into EvidenceChain
    ev = client.emit_evidence(
        title="mix_value verified by N7.5 plugin",
        category="plugin_audit",
        address=ea,
        details=f"note={note}",
    )
    assert ev.get("ok") is True, ev

    # Verify IDAPython N7.5 additions: ida_hexrays, segment/entry helpers, patch_bytes
    ida_compat.install_modules(client)
    import idc, ida_bytes, ida_segment, ida_hexrays
    assert ida_hexrays.init_hexrays_plugin() is True
    assert ida_segment.get_segm_qty() >= 1
    assert ida_segment.getnseg(0) is not None
    assert idc.get_entry_qty() >= 0
    off_str = idc.get_func_off_str(ea)
    assert "mix_value" in off_str or off_str.startswith("sub_") or off_str.startswith("0x"), off_str
    cfunc = ida_hexrays.decompile(ea)
    assert len(cfunc.lines) >= 1 and len(str(cfunc)) > 0, cfunc
    assert len(cfunc.get_pseudocode()) == len(cfunc.lines)
    assert ida_bytes.patch_bytes(ea, b"\x1f\x20\x03\xd5") is True

    # Verify Binary Ninja N7.5 additions: Function.hlil, BinaryView.write, get_functions_by_name
    bv = binja_compat.install_modules(client)
    import binaryninja as bn
    by_name = bv.get_functions_by_name(target["name"])
    assert len(by_name) >= 1, f"Missing {target['name']} in {bv.functions}"
    hlil = by_name[0].hlil
    assert isinstance(hlil, bn.HighLevelILFunction)
    assert len(hlil) >= 1 and len(str(hlil)) > 0, hlil
    assert len(bv.get_strings()) >= 1
    assert bv.write(ea + 4, b"\x1f\x20\x03\xd5") == 4
    return len(cfunc.lines) + len(hlil)

if __name__ == "__main__":
    run_plugin(main)
"""


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    if m:
        return int(m.group(1)) / 1024.0
    raise RuntimeError(f"Could not parse Peak RSS from time output:\n{stderr_text}")


def run_timed_mcp(cmd: list[str], calls: list[tuple[str, dict]]) -> tuple[list[dict], float]:
    reqs = [
        json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "hoz-n7-5-verify", "version": "1"},
                },
            }
        ),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    ]
    for idx, (tool_name, tool_args) in enumerate(calls, start=2):
        reqs.append(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": idx,
                    "method": "tools/call",
                    "params": {"name": tool_name, "arguments": tool_args},
                }
            )
        )
    payload = "\n".join(reqs) + "\n"
    wrapped = ["/usr/bin/time", "-l" if sys.platform == "darwin" else "-v", *cmd]
    proc = subprocess.run(wrapped, input=payload, capture_output=True, text=True, check=True)
    peak_mib = parse_peak_rss_mib(proc.stderr)
    out = []
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("id", 0) >= 2:
            if "error" in msg:
                raise RuntimeError(f"MCP error: {msg['error']}")
            res = msg["result"]
            if res.get("isError"):
                raise RuntimeError(f"Tool error: {res['content']}")
            out.append(json.loads(res["content"][0]["text"]))
    return out, peak_mib


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    repo_root = Path(__file__).resolve().parents[2]
    sdk_dir = str((repo_root / "sdk" / "python").resolve())

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n7_5_") as td:
        tmp = Path(td)
        v_c = tmp / "v.c"
        v_c.write_text(TARGET_C)
        v_bin = tmp / "v_arm64"
        subprocess.run(["xcrun", "clang", "-O2", "-arch", "arm64", str(v_c), "-o", str(v_bin)], check=True)

        # 1. Build a signed plugin package with a sidecar helper.py under zeus-plugin-v2
        pdir = tmp / "n75-audit"
        pdir.mkdir()
        (pdir / "plugin.py").write_text(EVIDENCE_AND_COMPAT_PLUGIN)
        (pdir / "helper.py").write_text("MAGIC = 0x11223344\n")
        (pdir / "zeus-plugin.toml").write_text(
            '[plugin]\n'
            'name = "n75-audit"\n'
            'version = "1.0.0"\n'
            'kind = "ipc"\n'
            'entry = "plugin.py"\n'
            'role = "analyzer"\n'
            'capabilities = ["read_memory", "read_disasm", "read_ssa", "write_annotations", "write_patches"]\n'
            'description = "N7.5 hardening probe"\n'
            '\n[limits]\n'
            'timeout_ms = 5000\n'
        )
        reg_dir = tmp / "reg"
        trust_toml = tmp / "TRUSTED.toml"
        db_path = tmp / "n7_5_persist.zeusdb"
        ttd_db_path = tmp / "n7_5_ttd.zeusdb"

        with mcp([str(zeus), "--mcp", str(v_bin)]) as (call, _):
            signed = call("zeus_plugin", {
                "action": "registry_sign",
                "path": str(pdir),
                "signer_id": "n75-signer",
                "signer_passphrase": "n75-passphrase",
            })
            assert signed["verified"] and signed.get("package_sha256"), signed
            assert signed.get("package_file_count", 0) >= 2, signed
            trust_toml.write_text(f'[trusted_keys]\nn75-signer = "{signed["pubkey_hex"]}"\n')

            # 1a. Tamper tests against zeus-plugin-v2 full-package signing
            tamper = tmp / "tamper"
            shutil.copytree(pdir, tamper)
            orig_helper = (tamper / "helper.py").read_text()
            (tamper / "helper.py").write_text("MAGIC = 0xDEADBEEF\n")
            for label, restore in [
                ("modified sidecar helper.py", lambda: (tamper / "helper.py").write_text(orig_helper)),
            ]:
                try:
                    call("zeus_plugin", {"action": "registry_verify", "path": str(tamper), "trusted_keys_path": str(trust_toml)})
                    raise AssertionError(f"Expected rejection for {label}")
                except McpToolError as exc:
                    assert "package tree" in str(exc).lower() or "mismatch" in str(exc).lower(), str(exc)
                finally:
                    restore()

            (tamper / "injected.txt").write_text("rogue payload")
            try:
                call("zeus_plugin", {"action": "registry_verify", "path": str(tamper), "trusted_keys_path": str(trust_toml)})
                raise AssertionError("Expected rejection for injected sibling file")
            except McpToolError as exc:
                assert "package tree" in str(exc).lower(), str(exc)
            (tamper / "injected.txt").unlink()

            orig_toml = (tamper / "zeus-plugin.toml").read_text()
            (tamper / "zeus-plugin.toml").write_text(orig_toml.replace("timeout_ms = 5000", "timeout_ms = 99999"))
            try:
                call("zeus_plugin", {"action": "registry_verify", "path": str(tamper), "trusted_keys_path": str(trust_toml)})
                raise AssertionError("Expected rejection for raised timeout_ms")
            except McpToolError:
                pass
            (tamper / "zeus-plugin.toml").write_text(orig_toml.replace("[limits]", 'interpreter = "sh"\n\n[limits]'))
            try:
                call("zeus_plugin", {"action": "registry_verify", "path": str(tamper), "trusted_keys_path": str(trust_toml)})
                raise AssertionError("Expected rejection for injected interpreter")
            except McpToolError:
                pass

            # 2. Persist a comment into .zeusdb before plugin run
            funcs = call("zeus_list", {"kind": "functions", "page": {"offset": 0, "limit": 64}})["items"]
            mix_fn = next(f for f in funcs if "mix_value" in f["name"])
            mix_loc = mix_fn["start"]["address"] if isinstance(mix_fn["start"], dict) else mix_fn["start"]
            art = call("zeus_artifact", {})
            rev = art["artifact"]["mapping_revision"]
            call("zeus_note", {
                "revision": rev,
                "location": mix_loc,
                "note": "persisted_note_n7_5",
            })
            call("zeus_plugin", {
                "action": "registry_install",
                "path": str(pdir),
                "registry_dir": str(reg_dir),
                "trusted_keys_path": str(trust_toml),
                "enable": True,
            })
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # 3. Reopen .zeusdb, run plugin (verifying get_comment + emit_evidence + ida_hexrays + binja hlil)
        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            # Trigger lazy instruction decode on reopened .zeusdb before plugin SSA hostcall
            ssa_pre = call("zeus_decompile_ssa", {"location": mix_loc})
            assert len(ssa_pre.get("lines", [])) >= 1, ssa_pre
            res = call("zeus_plugin", {
                "action": "registry_run",
                "name": "n75-audit",
                "registry_dir": str(reg_dir),
                "trusted_keys_path": str(trust_toml),
                "sdk_dir": sdk_dir,
            })
            assert res["verified"] and res["trusted_signer"], res
            assert res.get("package_sha256"), res
            assert res.get("evidence_recorded") == 1, res
            assert res["return_value"] >= 2, res
            assert res["applied_mutations"] >= 2, res
            db_path2 = tmp / "n7_5_persist_post_plugin.zeusdb"
            call("zeus_workspace", {"action": "save_project", "output": str(db_path2)})

        # 4. Reopen saved .zeusdb & verify persisted EvidenceChain entry
        with mcp([str(zeus), "--mcp", "--project", str(db_path2)]) as (call, _):
            chain = call("zeus_verify", {"action": "verify_chain", "strict_revision": False})
            assert chain["valid"] is True and chain["entry_count"] >= 1, chain
            ev_list = call("zeus_verify", {"action": "list_evidence"})
            entries = ev_list.get("entries") or ev_list.get("chain", {}).get("entries", [])
            assert any(e.get("hypothesis_kind") == "plugin_audit" for e in entries), ev_list

        # 5. Verify streaming TTD register_history + bounded Peak RSS
        with mcp([str(zeus), "--mcp", str(v_bin)]) as (call, _):
            call("zeus_workspace", {"action": "save_project", "output": str(ttd_db_path)})
        res_ttd, rss_mib = run_timed_mcp(
            [str(zeus), "--mcp", "--project", str(ttd_db_path)],
            [
                (
                    "zeus_ttd",
                    {
                        "action": "stream_ingest",
                        "db_path": str(ttd_db_path),
                        "trace_id": "n75_stream",
                        "steps": 50_000,
                        "arch": "x86_64",
                    },
                ),
                (
                    "zeus_ttd",
                    {
                        "action": "register_history",
                        "register": "rax",
                        "limit": 16,
                        "stream": True,
                    },
                ),
            ],
        )
        rhist = res_ttd[1]
        assert rhist["streaming"] is True and rhist["entries_count"] == 16, rhist
        seqs = [e["seq"] for e in rhist["entries"]]
        assert seqs == list(range(16)), seqs
        assert rss_mib < 128.0, f"Streaming register_history Peak RSS {rss_mib:.2f} MiB >= 128 MiB"

    dt = time.perf_counter() - t0
    print(
        f"[PASS] Phase N7.5 Hardening verified in {dt:.2f}s "
        f"(v2 package tamper rejected, persisted comment + EvidenceChain survived .zeusdb reopen, "
        f"ida_hexrays/BinaryView.hlil patched & decompiled, streaming register_history Peak RSS {rss_mib:.1f} MiB)"
    )


if __name__ == "__main__":
    main()
