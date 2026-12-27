#!/usr/bin/env python3
"""Verify P-256 signed plugin registry security, capability/timeout limits, and .zeusdb persistence."""

from __future__ import annotations

import argparse
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_client import McpToolError, mcp  # noqa: E402

VICTIM_C = r"""
#include <stdint.h>
__attribute__((noinline)) uint64_t check_tag(uint64_t x) { return x ^ 0xA5A5A5A5ULL; }
int main(void) { return (int)(check_tag(123) & 1); }
"""

CAP_TEST_PLUGIN = r"""
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["ZEUS_PLUGIN_SDK_DIR"])
from zeus_plugin_sdk import ZeusPluginClient, run_plugin

def main(client: ZeusPluginClient, params: dict) -> int:
    args = params.get("args") or {}
    mode = args.get("mode", "ok")
    if mode == "write_without_cap":
        try:
            client.add_comment(0x100000000, "should fail")
            return 99
        except Exception as e:
            client.log(f"blocked:{e}")
            return -32003
    if mode == "hang":
        import time
        time.sleep(2.5)
        return 1
    info = client.get_binary_info()
    funcs = client.list_functions(32)
    if funcs:
        s = funcs[0]["start"]
        client.add_comment(s, "verified-signed-plugin-ok")
    return len(funcs) + (1000 if info.get("format") else 0)

if __name__ == "__main__":
    run_plugin(main)
"""


def write_toml(path: Path, *, name: str, entry: str, caps: list[str], timeout_ms: int = 4000) -> None:
    caps_s = ", ".join(f'"{c}"' for c in caps)
    path.write_text(
        f'[plugin]\nname = "{name}"\nversion = "1.0.0"\nkind = "ipc"\nentry = "{entry}"\n'
        f'role = "analyzer"\ncapabilities = [{caps_s}]\ndescription = "security test"\n'
        f'\n[limits]\ntimeout_ms = {timeout_ms}\n'
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    repo_root = Path(__file__).resolve().parents[2]
    sdk_dir = str((repo_root / "sdk" / "python").resolve())

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="zeus_ci_plugin_reg_") as td:
        tmp = Path(td)
        v_c = tmp / "v.c"
        v_c.write_text(VICTIM_C)
        if sys.platform == "darwin":
            v_bin = tmp / "v_arm64"
            subprocess.run(["xcrun", "clang", "-O2", "-arch", "arm64", str(v_c), "-o", str(v_bin)], check=True)
        elif sys.platform == "win32":
            cc = shutil.which("cc") or shutil.which("gcc") or shutil.which("clang")
            assert cc, "No C compiler (cc/gcc/clang) found on PATH"
            v_bin = tmp / "v_host.exe"
            subprocess.run([cc, "-O2", str(v_c), "-o", str(v_bin)], check=True)
        else:
            cc = shutil.which("clang") or shutil.which("cc") or shutil.which("gcc")
            assert cc, "No C compiler (clang/cc/gcc) found on PATH"
            v_bin = tmp / "v_host"
            subprocess.run([cc, "-O2", str(v_c), "-o", str(v_bin)], check=True)

        src_dir = tmp / "my-signed-plugin"
        src_dir.mkdir()
        (src_dir / "plugin.py").write_text(CAP_TEST_PLUGIN)
        write_toml(src_dir / "zeus-plugin.toml", name="my-signed-plugin", entry="plugin.py", caps=["read_memory", "read_disasm", "write_annotations"])

        reg_dir = tmp / "reg"
        trust_toml = tmp / "TRUSTED.toml"
        untrusted_toml = tmp / "UNTRUSTED.toml"
        db_path = tmp / "plugin_reg.zeusdb"

        # 1. Sign & build TrustedKeyRing
        with mcp([str(zeus), "--mcp", "--tools", "all", str(v_bin)]) as (call, _):
            signed = call("zeus_plugin", {
                "action": "registry_sign",
                "path": str(src_dir),
                "signer_id": "test-signer-1",
                "signer_passphrase": "test-passphrase-1",
            })
            assert signed["verified"], signed
            trust_toml.write_text(f'[trusted_keys]\ntest-signer-1 = "{signed["pubkey_hex"]}"\n')

            other = call("zeus_verify", {"action": "generate_keypair", "signer_id": "other", "signer_passphrase": "wrong-key"})
            pk = other.get("pubkey_hex") or other.get("public_key_hex")
            untrusted_toml.write_text(f'[trusted_keys]\nother = "{pk}"\n')

            # Reject untrusted pubkey
            failed_untrusted = False
            try:
                call("zeus_plugin", {"action": "registry_verify", "path": str(src_dir), "trusted_keys_path": str(untrusted_toml)})
            except McpToolError as exc:
                assert "trusted keyring" in str(exc), str(exc)
                failed_untrusted = True
            assert failed_untrusted

            # Install + execute signed plugin cleanly
            inst = call("zeus_plugin", {
                "action": "registry_install",
                "path": str(src_dir),
                "registry_dir": str(reg_dir),
                "trusted_keys_path": str(trust_toml),
                "enable": True,
            })
            assert inst["installed"] and inst["verified"] and inst["trusted_signer"], inst

            r1 = call("zeus_plugin", {
                "action": "registry_run",
                "name": "my-signed-plugin",
                "registry_dir": str(reg_dir),
                "trusted_keys_path": str(trust_toml),
                "sdk_dir": sdk_dir,
            })
            assert r1["return_value"] >= 1000 and r1["applied_mutations"] >= 1, r1

            # Disable & persist into .zeusdb
            dis = call("zeus_plugin", {
                "action": "registry_disable",
                "name": "my-signed-plugin",
                "registry_dir": str(reg_dir),
            })
            assert dis["enabled"] is False, dis
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Reopen .zeusdb & confirm disabled plugin remains blocked, then re-enable
        with mcp([str(zeus), "--mcp", "--tools", "all", "--project", str(db_path)]) as (call, _):
            lst = call("zeus_plugin", {"action": "registry_list", "registry_dir": str(reg_dir), "trusted_keys_path": str(trust_toml)})
            assert lst["plugins"][0]["enabled"] is False, lst
            blocked_dis = False
            try:
                call("zeus_plugin", {"action": "registry_run", "name": "my-signed-plugin", "registry_dir": str(reg_dir), "trusted_keys_path": str(trust_toml), "sdk_dir": sdk_dir})
            except McpToolError as exc:
                assert "disabled" in str(exc).lower(), str(exc)
                blocked_dis = True
            assert blocked_dis
            call("zeus_plugin", {"action": "registry_enable", "name": "my-signed-plugin", "registry_dir": str(reg_dir)})

        # Reject forged signature
        forged_dir = tmp / "forged"
        shutil.copytree(src_dir, forged_dir)
        toml_txt = (forged_dir / "zeus-plugin.toml").read_text()
        sig_line = [ln for ln in toml_txt.splitlines() if ln.startswith("signature_hex")][0]
        bad_sig = sig_line[:-4] + ("0000\"" if not sig_line.endswith("0000\"") else "1111\"")
        (forged_dir / "zeus-plugin.toml").write_text(toml_txt.replace(sig_line, bad_sig))
        r_bad_sig = subprocess.run([str(zeus), "plugin", "verify", str(forged_dir)], capture_output=True, text=True)
        assert r_bad_sig.returncode != 0, r_bad_sig.stdout

        # Reject path traversal
        trav_dir = tmp / "trav"
        trav_dir.mkdir()
        (trav_dir / "plugin.py").write_text("print('hi')")
        write_toml(trav_dir / "zeus-plugin.toml", name="trav", entry="../escape.py", caps=["read_memory"])
        r_trav = subprocess.run([str(zeus), "plugin", "verify", str(trav_dir)], capture_output=True, text=True)
        assert r_trav.returncode != 0, r_trav.stdout

        # Reject tampered payload inside registry
        inst_entry = reg_dir / "my-signed-plugin" / "plugin.py"
        orig_py = inst_entry.read_text()
        inst_entry.write_text(orig_py + "\n# tampered!\n")
        r_tamp = subprocess.run([str(zeus), "plugin", "run", "my-signed-plugin", "--registry", str(reg_dir), "--trusted-keys", str(trust_toml), "--sdk-dir", sdk_dir, "--", str(v_bin)], capture_output=True, text=True)
        assert r_tamp.returncode != 0 and "SHA-256 mismatch" in r_tamp.stderr, r_tamp.stderr

        # Test undeclared capability denial & timeout enforcement
        cap_dir = tmp / "readonly-plugin"
        cap_dir.mkdir()
        (cap_dir / "plugin.py").write_text(CAP_TEST_PLUGIN)
        write_toml(cap_dir / "zeus-plugin.toml", name="readonly-plugin", entry="plugin.py", caps=["read_memory"], timeout_ms=1000)
        subprocess.run([str(zeus), "plugin", "sign", str(cap_dir), "--signer-id", "test-signer-1", "--passphrase", "test-passphrase-1"], check=True, capture_output=True)
        subprocess.run([str(zeus), "plugin", "install", str(cap_dir), "--registry", str(reg_dir), "--trusted-keys", str(trust_toml)], check=True, capture_output=True)

        with mcp([str(zeus), "--mcp", "--tools", "all", str(v_bin)]) as (call, _):
            cap_res = call("zeus_plugin", {
                "action": "registry_run",
                "name": "readonly-plugin",
                "registry_dir": str(reg_dir),
                "trusted_keys_path": str(trust_toml),
                "sdk_dir": sdk_dir,
                "plugin_args": {"mode": "write_without_cap"},
            })
            assert "write_annotations" in cap_res["denied_capabilities"], cap_res

            timed_out = False
            try:
                call("zeus_plugin", {
                    "action": "registry_run",
                    "name": "readonly-plugin",
                    "registry_dir": str(reg_dir),
                    "trusted_keys_path": str(trust_toml),
                    "sdk_dir": sdk_dir,
                    "plugin_args": {"mode": "hang"},
                })
            except McpToolError as exc:
                assert "timed out" in str(exc).lower(), str(exc)
                timed_out = True
            assert timed_out

    dt = time.perf_counter() - t0
    print(f"[PASS] Signed Plugin Registry Security + Limits + .zeusdb Persistence in {dt:.2f}s (tamper/forged/untrusted/disabled/traversal/cap/timeout rejected)")


if __name__ == "__main__":
    main()
