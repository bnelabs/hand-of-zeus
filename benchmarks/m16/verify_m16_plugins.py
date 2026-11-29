"""Verify Phase M16 Pillar 2: Wasm (loader, deobfuscator, UI panel, capability/fuel/mem/ABI sandbox) & Python+Z3 IPC plugins."""

import argparse
import json
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402


TARGET_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint32_t xor_gate(uint32_t x) {
    return x ^ 0x5Au;
}

int main(void) {
    return (int)(xor_gate(0x3Fu) & 0xffu);
}
"""

PY_Z3_PLUGIN = r'''
import json, subprocess, sys

req = json.loads(sys.stdin.readline())
def rpc(method, params):
    sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 100, "method": method, "params": params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())

fns = rpc("zeus/list_functions", {"limit": 64})["result"]["functions"]
target = next((f for f in fns if "xor_gate" in f["name"]), fns[0])
addr = target["start"]
mem = rpc("zeus/read_bytes", {"address": addr, "length": 16})["result"]
assert mem["len"] > 0

# Invoke real Z3 solver to recover XOR key satisfying (key ^ 0x5A) == 0x3F
smt = "(set-logic QF_BV)\n(declare-const k (_ BitVec 8))\n(assert (= (bvxor k #x5a) #x3f))\n(check-sat)\n(get-value (k))\n"
z3_out = subprocess.check_output(["/opt/homebrew/bin/z3", "-in"], input=smt, text=True)
assert "sat" in z3_out and "#x65" in z3_out, z3_out

rpc("zeus/add_comment", {"address": addr, "comment": f"Z3 solved key=0x65 (bytes={mem['hex'][:8]})"})
rpc("zeus/rename_symbol", {"address": addr, "name": "z3_verified_xor_gate"})

# Attempt unauthorized patch -> must fail with -32003
denied = rpc("zeus/apply_patch", {"file_offset": 0, "hex": "90", "description": "unauth"})
assert denied["error"]["code"] == -32003, denied

rpc("zeus/emit_ui_panel", {
    "title": "Python Z3 Key Solver",
    "widgets": [
        {"kind": "metric", "label": "Recovered Key", "value": "0x65"},
        {"kind": "badge", "label": "Z3 SAT", "tone": "ok"},
        {"kind": "table", "columns": ["Function", "Key"], "rows": [[target["name"], "0x65"]]},
    ],
})

sys.stdout.write(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"return_value": 0x65}}) + "\n")
sys.stdout.flush()
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_m16_plugins_") as tmp:
        tmp_dir = Path(tmp)

        # 1. Wasm Custom Loader Plugin on proprietary ZBIN container
        # ARM64: mov w0, #0x2a; add w0, w0, w1; ret
        arm64_code = bytes.fromhex("400580520000010bc0035fd6")
        zbin_path = tmp_dir / "firmware.zbin"
        zbin_path.write_bytes(b"ZBIN" + struct.pack("<III", 16, len(arm64_code), 0) + arm64_code)

        loader_img_json = json.dumps({
            "name": "zbin_code",
            "format": "ZBIN",
            "architecture": "Arm64",
            "entry": 0x4000,
            "segments": [{
                "name": "__zbin_text",
                "virtual_address": 0x4000,
                "file_offset": 16,
                "file_size": len(arm64_code),
                "virtual_size": len(arm64_code),
                "executable": True,
            }],
            "symbols": [{"name": "zbin_entry", "address": 0x4000, "is_function": True}],
        }, separators=(",", ":"))
        loader_panel_json = json.dumps({
            "title": "ZBIN Container Loader",
            "widgets": [{"kind": "metric", "label": "Magic", "value": "ZBIN"}],
        }, separators=(",", ":"))
        loader_wat = f"""
        (module
          (import "env" "zeus_read_file_bytes" (func $rf (param i32 i32 i32) (result i32)))
          (import "env" "zeus_register_loader" (func $reg (param i32 i32) (result i32)))
          (import "env" "zeus_emit_ui_panel" (func $panel (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 1024) "{loader_img_json.replace('"', '\\"')}")
          (data (i32.const 2048) "{loader_panel_json.replace('"', '\\"')}")
          (func (export "zeus_abi_version") (result i32) (i32.const 2))
          (func (export "run") (result i32)
            (drop (call $rf (i32.const 0) (i32.const 0) (i32.const 4)))
            (if (i32.ne (i32.load (i32.const 0)) (i32.const 0x4e49425a))
              (then (return (i32.const -10))))
            (drop (call $panel (i32.const 2048) (i32.const {len(loader_panel_json)})))
            (call $reg (i32.const 1024) (i32.const {len(loader_img_json)}))))
        """

        zbin_db = tmp_dir / "zbin.zeusdb"
        with mcp([str(zeus), "--mcp", "--raw", "arm64:0x1000:little", str(zbin_path)]) as (call, _):
            lres = call("zeus_plugin", {
                "action": "run_wasm",
                "name": "zbin-loader",
                "role": "loader",
                "capabilities": ["read_memory", "register_loader", "render_ui_panel"],
                "source": loader_wat,
            })
            assert lres["return_value"] == 0, lres
            assert len(lres["mounted_loader_ids"]) == 1
            ws = call("zeus_workspace", {"action": "list"})
            assert ws["images_count"] == 2, ws
            fn_asm = call("zeus_function", {"location": "0x4000", "view": "assembly"})
            assert any(item["mnemonic"] == "ret" for item in fn_asm["items"]), fn_asm
            dec = call("zeus_decompile_ssa", {"location": "0x4000"})
            assert dec["lines"], dec
            call("zeus_workspace", {"action": "save_project", "output": str(zbin_db)})

        with mcp([str(zeus), "--mcp", "--project", str(zbin_db)]) as (call, _):
            panels = call("zeus_plugin", {"action": "list_panels"})
            assert panels["count"] == 1 and panels["panels"][0]["title"] == "ZBIN Container Loader"

        # 2. Real Clang ARM64 binary: Wasm Deobfuscator + Sandbox tests + Python/Z3 IPC plugin
        src_c = tmp_dir / "target.c"
        bin_path = tmp_dir / "target"
        src_c.write_text(TARGET_C)
        subprocess.run(
            ["xcrun", "clang", "-O1", "-arch", "arm64", str(src_c), "-o", str(bin_path)],
            check=True,
        )

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            fns = call("zeus_list", {"kind": "functions", "query": "xor_gate"})
            fn_va = int(fns["items"][0]["start"]["address"], 16)

            deobf_rule_json = json.dumps({
                "kind": "wasm_xor_pattern",
                "summary": "xor_imm=0x5A",
                "formula": "x ^ 0x5A",
            }, separators=(",", ":"))
            deobf_wat = f"""
            (module
              (import "env" "zeus_read_bytes" (func $rb (param i64 i32 i32) (result i32)))
              (import "env" "zeus_add_comment" (func $cmt (param i64 i32 i32) (result i32)))
              (import "env" "zeus_emit_deobf_rule" (func $rule (param i64 i32 i32) (result i32)))
              (import "env" "zeus_apply_patch" (func $patch (param i32 i32 i32 i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 64) "wasm deobf audited")
              (data (i32.const 128) "{deobf_rule_json.replace('"', '\\"')}")
              (data (i32.const 256) "\\90")
              (data (i32.const 272) "denied")
              (func (export "zeus_abi_version") (result i32) (i32.const 2))
              (func (export "run") (result i32)
                (drop (call $rb (i64.const {fn_va}) (i32.const 0) (i32.const 8)))
                (drop (call $cmt (i64.const {fn_va}) (i32.const 64) (i32.const 18)))
                (drop (call $rule (i64.const {fn_va}) (i32.const 128) (i32.const {len(deobf_rule_json)})))
                (call $patch (i32.const 0) (i32.const 256) (i32.const 1) (i32.const 272) (i32.const 6))))
            """
            dres = call("zeus_plugin", {
                "action": "run_wasm",
                "name": "wasm-deobf",
                "role": "deobfuscator",
                "capabilities": ["read_memory", "write_annotations", "deobfuscate_ir"],
                "source": deobf_wat,
            })
            assert dres["return_value"] == -1
            assert dres["denied_capabilities"] == ["write_patches"]
            assert dres["applied_mutations"] == 1
            assert dres["deobf_rules_count"] == 1

            # Fuel exhaustion trap
            try:
                call("zeus_plugin", {
                    "action": "run_wasm",
                    "name": "spin",
                    "capabilities": [],
                    "max_fuel": 5000,
                    "source": '(module (func (export "run") (result i32) (loop $l br $l) (i32.const 0)))',
                })
                raise AssertionError("Expected fuel exhaustion trap")
            except McpToolError as e:
                assert "fuel" in str(e).lower(), e

            # Linear memory cap rejection
            try:
                call("zeus_plugin", {
                    "action": "run_wasm",
                    "name": "bigmem",
                    "capabilities": [],
                    "max_memory_bytes": 524288,
                    "source": '(module (memory (export "memory") 100) (func (export "run") (result i32) (i32.const 0)))',
                })
                raise AssertionError("Expected memory cap error")
            except McpToolError:
                pass

            # ABI version mismatch
            try:
                call("zeus_plugin", {
                    "action": "run_wasm",
                    "name": "oldabi",
                    "capabilities": [],
                    "source": '(module (func (export "zeus_abi_version") (result i32) (i32.const 1)) (func (export "run") (result i32) (i32.const 0)))',
                })
                raise AssertionError("Expected ABI version rejection")
            except McpToolError as e:
                assert "abi" in str(e).lower(), e

            # 3. Out-of-process Python + Z3 IPC plugin
            py_script = tmp_dir / "z3_key_plugin.py"
            py_script.write_text(PY_Z3_PLUGIN)
            ipc_res = call("zeus_plugin", {
                "action": "run_ipc",
                "name": "py-z3-solver",
                "role": "composite",
                "capabilities": ["read_memory", "read_disasm", "write_annotations", "render_ui_panel"],
                "command": ["/opt/homebrew/bin/python3", "-B", str(py_script)],
                "timeout_ms": 5000,
            })
            assert ipc_res["return_value"] == 0x65, ipc_res
            assert ipc_res["denied_capabilities"] == ["write_patches"]
            assert ipc_res["applied_mutations"] == 2
            assert len(ipc_res["ui_panels"]) == 1

            # Timeout isolation
            try:
                call("zeus_plugin", {
                    "action": "run_ipc",
                    "name": "sleeper",
                    "capabilities": [],
                    "command": ["/opt/homebrew/bin/python3", "-B", "-c", "import time; time.sleep(5)"],
                    "timeout_ms": 150,
                })
                raise AssertionError("Expected IPC timeout")
            except McpToolError as e:
                assert "time" in str(e).lower(), e

            # Crash isolation
            try:
                call("zeus_plugin", {
                    "action": "run_ipc",
                    "name": "crasher",
                    "capabilities": [],
                    "command": ["/opt/homebrew/bin/python3", "-B", "-c", "import sys; sys.exit(17)"],
                })
                raise AssertionError("Expected IPC crash error")
            except McpToolError:
                pass

            # Save .zeusdb and verify parity after reopen
            target_db = tmp_dir / "plugins.zeusdb"
            dec_before = call("zeus_decompile_ssa", {"location": "z3_verified_xor_gate"})
            call("zeus_workspace", {"action": "save_project", "output": str(target_db)})

        with mcp([str(zeus), "--mcp", "--project", str(target_db)]) as (call, _):
            panels = call("zeus_plugin", {"action": "list_panels"})
            assert panels["count"] == 1 and panels["panels"][0]["title"] == "Python Z3 Key Solver"
            dec_after = call("zeus_decompile_ssa", {"location": "z3_verified_xor_gate"})
            assert dec_after["lines"][0]["text"] == dec_before["lines"][0]["text"]

    elapsed = time.perf_counter() - t0
    print(json.dumps({
        "suite": "m16_plugins",
        "status": "PASS",
        "elapsed_s": round(elapsed, 3),
        "checks": [
            "wasm_custom_zbin_loader_mount_disasm_ssa",
            "wasm_deobfuscator_capability_fuel_memory_abi_sandbox",
            "python_z3_ipc_plugin_timeout_crash_and_zeusdb_parity",
        ],
    }, indent=2))


if __name__ == "__main__":
    main()
