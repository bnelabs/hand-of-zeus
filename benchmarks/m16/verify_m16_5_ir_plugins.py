"""Verify Phase M16.5 Pillar 2.5: In-pass ZirTransform plugins, Python SDK, interactive UI widgets, and .zeusdb loader/transform reopen."""

import argparse
import json
import os
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


TARGET_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t check_gate(uint64_t x) {
    if (x > 1000ULL) {
        uint64_t decoy = 0xdeadbeefULL;
        asm volatile("" : "+r"(decoy));
        return decoy;
    }
    uint64_t ok = x + 0x1337ULL;
    asm volatile("" : "+r"(ok));
    return ok;
}

int main(void) {
    return (int)(check_gate(5ULL) & 0x7fULL);
}
"""

PY_SDK_PLUGIN = r'''
import sys
from pathlib import Path

from zeus_plugin_sdk import (
    run_plugin,
    widget_action_button,
    widget_address_link,
    widget_badge,
    widget_metric,
)

def main(client, params):
    fns = client.list_functions(limit=64)
    gate = next((f for f in fns if "check_gate" in f["name"]), fns[0])
    addr = gate["start"]
    dis = client.read_disasm(addr, max_insns=24)
    p_args = params.get("args") or params
    cbranch_va = p_args.get("cbranch_va", addr)
    want_taken = bool(p_args.get("want_taken", False))

    # Register custom loader segment from plugin
    client.register_loader({
        "name": "sdk_zbin_seg",
        "format": "ZBIN",
        "architecture": "Arm64",
        "entry": 0x9000,
        "segments": [{
            "name": "__sdk_text",
            "virtual_address": 0x9000,
            "file_offset": 0,
            "file_size": 8,
            "virtual_size": 8,
            "executable": True,
            "data_hex": "40058052c0035fd6"
        }],
        "symbols": [{"name": "sdk_custom_entry", "address": 0x9000, "is_function": True}],
    })

    client.emit_ir_transform({"kind": "prune_branch", "address": int(cbranch_va), "taken": want_taken})
    client.add_comment(addr, "SDK pruned unreachable >1000 branch")
    client.register_panel(
        "SDK Structural Explorer",
        [
            widget_metric("Gate Disasm Insns", str(len(dis))),
            widget_badge("PRUNED BRANCH", "ok"),
            widget_address_link("Jump to Gate", addr),
            widget_action_button("Re-Run Gate Audit", "rerun_gate", {"address": addr}),
        ],
    )
    return 1

run_plugin(main)
'''


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    sdk_py_dir = Path(__file__).resolve().parents[2] / "sdk" / "python"
    assert (sdk_py_dir / "zeus_plugin_sdk.py").exists()
    os.environ["PYTHONPATH"] = str(sdk_py_dir) + (
        ":" + os.environ["PYTHONPATH"] if os.environ.get("PYTHONPATH") else ""
    )

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_m16_5_ir_plugins_") as tmp:
        tmp_dir = Path(tmp)
        src_c = tmp_dir / "gate.c"
        bin_path = tmp_dir / "gate"
        src_c.write_text(TARGET_C)
        subprocess.run(
            ["xcrun", "clang", "-O1", "-arch", "arm64", str(src_c), "-o", str(bin_path)],
            check=True,
        )

        # 1. Verify Wasm zeus_emit_ir_transform permanently prunes branch in decompile_ssa
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            fns = call("zeus_list", {"kind": "functions", "query": "check_gate"})
            assert fns["items"], "check_gate missing"
            gate_addr = int(fns["items"][0]["start"]["address"], 16)

            fn_info = call("zeus_function", {"location": f"0x{gate_addr:X}", "view": "assembly"})
            cbranch_va = None
            want_taken = False
            for insn in fn_info.get("items", []):
                if insn.get("flow") == "conditional":
                    addr_hex = insn.get("address") or insn["location"]["address"]
                    cbranch_va = int(addr_hex, 16)
                    want_taken = insn.get("mnemonic", "").lower() in {
                        "b.ls",
                        "b.le",
                        "b.lo",
                        "b.cc",
                    }
                    break
            assert cbranch_va is not None, f"No conditional branch found in {fn_info}"

            before_text = "\n".join(
                l["text"]
                for l in call("zeus_decompile_ssa", {"location": f"0x{gate_addr:X}"})["lines"]
            )
            assert "deadbeef" in before_text.lower(), before_text

            xf_json = json.dumps({"kind": "prune_branch", "address": cbranch_va, "taken": want_taken})
            wat = f"""
            (module
              (import "env" "zeus_emit_ir_transform" (func $xf (param i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{xf_json.replace('"', '\\"')}")
              (func (export "run") (result i32)
                (call $xf (i32.const 0) (i32.const {len(xf_json)}))))
            """
            wres = call(
                "zeus_plugin",
                {
                    "action": "run_wasm",
                    "name": "wasm-ir-pruner",
                    "role": "deobfuscator",
                    "capabilities": ["deobfuscate_ir"],
                    "source": wat,
                },
            )
            assert wres["return_value"] == 0 and wres["ir_transforms_count"] == 1, wres

            after_wasm = "\n".join(
                l["text"]
                for l in call("zeus_decompile_ssa", {"location": f"0x{gate_addr:X}"})["lines"]
            )
            assert "deadbeef" not in after_wasm.lower(), after_wasm
            assert "1337" in after_wasm.lower(), after_wasm

        # 2. Verify Python SDK plugin (custom loader + AddressLink/ActionButton panel + IR transform)
        #    and full persistence across .zeusdb save & reopen!
        py_script = tmp_dir / "sdk_plugin.py"
        py_script.write_text(PY_SDK_PLUGIN)
        db_path = tmp_dir / "ir_plugins.zeusdb"

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            fns = call("zeus_list", {"kind": "functions", "query": "check_gate"})
            gate_addr = int(fns["items"][0]["start"]["address"], 16)
            fn_info = call("zeus_function", {"location": f"0x{gate_addr:X}", "view": "assembly"})
            cbranch_insn = next(
                i for i in fn_info["items"] if i.get("flow") == "conditional"
            )
            cbranch_va = int(cbranch_insn.get("address") or cbranch_insn["location"]["address"], 16)
            want_taken = cbranch_insn.get("mnemonic", "").lower() in {
                "b.ls",
                "b.le",
                "b.lo",
                "b.cc",
            }

            pres = call(
                "zeus_plugin",
                {
                    "action": "run_ipc",
                    "name": "sdk-py-composite",
                    "role": "composite",
                    "capabilities": [
                        "read_disasm",
                        "write_annotations",
                        "register_loader",
                        "deobfuscate_ir",
                        "render_ui_panel",
                    ],
                    "command": ["/opt/homebrew/bin/python3", "-B", str(py_script)],
                    "plugin_args": {"cbranch_va": cbranch_va, "want_taken": want_taken},
                },
            )
            assert pres["return_value"] == 1, pres
            assert pres["ir_transforms_count"] == 1, pres
            assert len(pres["mounted_loader_ids"]) == 1, pres
            widgets = pres["ui_panels"][0]["widgets"]
            assert any(w["kind"] == "address_link" for w in widgets), widgets
            assert any(w["kind"] == "action_button" for w in widgets), widgets

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        # Reopen .zeusdb and verify BOTH custom loader AND permanent IR pruning persisted!
        with mcp([str(zeus), "--mcp", str(db_path)]) as (call2, _):
            ws2 = call2("zeus_workspace", {"action": "list"})
            assert any(im["name"] == "sdk_zbin_seg" for im in ws2["images"]), ws2

            panels2 = call2("zeus_plugin", {"action": "list_panels"})["panels"]
            assert panels2 and any(
                w["kind"] == "address_link" for w in panels2[0]["widgets"]
            ), panels2

            reopened_text = "\n".join(
                l["text"]
                for l in call2("zeus_decompile_ssa", {"location": f"0x{gate_addr:X}"})["lines"]
            )
            assert "deadbeef" not in reopened_text.lower(), reopened_text
            assert "1337" in reopened_text.lower(), reopened_text

    dt = time.perf_counter() - t0
    print(f"PASS M16.5 Pillar 2.5 (In-Pass ZirTransform + Python SDK + Interactive Widgets + .zeusdb Auto-Remount) in {dt:.2f}s")


if __name__ == "__main__":
    main()
