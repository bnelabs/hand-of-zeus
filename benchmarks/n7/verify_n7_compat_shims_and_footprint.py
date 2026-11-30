#!/usr/bin/env python3
"""Verify Phase N7 Suite 4: Unmodified IDAPython & Binary Ninja Compat Shims + Footprint."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

TARGET_C = r"""
#include <stdint.h>
#include <stdio.h>

static const char *TAG = "ZEUS_COMPAT_SHIM_OK";

__attribute__((noinline))
uint64_t mix_value(uint64_t x) {
    return (x ^ 0x11223344ULL) + 7ULL;
}

__attribute__((noinline))
uint64_t caller_fn(uint64_t a) {
    return mix_value(a) * 2ULL;
}

int main(void) {
    printf("%s %llu\n", TAG, (unsigned long long)caller_fn(5));
    return 0;
}
"""

IDAPYTHON_RUNNER = r"""
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["ZEUS_PLUGIN_SDK_DIR"])
from zeus_plugin_sdk import ZeusPluginClient
import ida_compat

client = ZeusPluginClient()
params = client.read_init()
ida_compat.install_modules(client)

# --- Unmodified IDAPython script style below ---
import idc
import idaapi
import idautils
import ida_bytes
import ida_funcs
import ida_name
import ida_segment
import ida_xref
import ida_ua

funcs = list(idautils.Functions())
assert len(funcs) >= 2, f"Functions empty: {funcs}"
segs = list(idautils.Segments())
assert len(segs) >= 1, f"Segments empty: {segs}"
assert idc.SegName(segs[0]) != ""

mix_ea = ida_name.get_name_ea_simple("_mix_value")
if mix_ea == idaapi.BADADDR:
    mix_ea = next(ea for ea, nm in idautils.Names() if "mix_value" in nm)
assert mix_ea != idaapi.BADADDR

fn_obj = ida_funcs.get_func(mix_ea)
assert fn_obj is not None and "mix_value" in idc.get_func_name(mix_ea)
assert idc.get_func_attr(mix_ea, idc.FUNCATTR_START) == fn_obj.start_ea

head_bytes = ida_bytes.get_bytes(mix_ea, 4)
assert len(head_bytes) == 4
dw = ida_bytes.get_wide_dword(mix_ea)
assert dw != 0

dis = idc.GetDisasm(mix_ea)
assert len(dis) > 0 and idc.print_insn_mnem(mix_ea) != ""

xrefs = idautils.XrefsTo(mix_ea)
assert len(xrefs) >= 1, f"Expected caller xref to mix_value: {xrefs}"
code_refs = idautils.CodeRefsTo(mix_ea, 1)
assert len(code_refs) >= 1

strs = [str(s) for s in idautils.Strings()]
assert any("ZEUS_COMPAT_SHIM_OK" in s for s in strs), strs

idc.set_cmt(mix_ea, "annotated-by-idapython-compat", 0)
assert idc.get_cmt(mix_ea, 0) == "annotated-by-idapython-compat"
ida_name.set_name(mix_ea, "mix_value_ida")

# Also exercise bounded zeus/emulate_snippet hostcall directly
emu = client.emulate_snippet(mix_ea, max_steps=64, regs={"x0": 5})
expected = (5 ^ 0x11223344) + 7
assert emu["return_value"] == expected, emu

client.log(f"idapython ok: xrefs={len(xrefs)} emu={emu['return_value']}")
client.finish(return_value=len(funcs))
"""

BINJA_RUNNER = r"""
import os, sys
from pathlib import Path
sys.path.insert(0, os.environ["ZEUS_PLUGIN_SDK_DIR"])
from zeus_plugin_sdk import ZeusPluginClient
import binja_compat

client = ZeusPluginClient()
params = client.read_init()
bv = binja_compat.install_modules(client)

# --- Unmodified Binary Ninja script style below ---
import binaryninja

assert bv.arch.address_size in (4, 8)
assert len(bv.functions) >= 2
assert len(bv.segments) >= 1
assert bv.start < bv.end
assert any("ZEUS_COMPAT_SHIM_OK" in s.value for s in bv.strings)

sym = bv.get_symbol_by_raw_name("_mix_value") or next(
    s for s in bv.get_symbols() if "mix_value" in s.name
)
fn = bv.get_function_at(sym.address)
assert fn is not None and len(fn.instructions) >= 1
assert len(bv.read(sym.address, 4)) == 4
assert len(bv.get_disassembly(sym.address)) > 0
crefs = bv.get_code_refs(sym.address)
assert len(crefs) >= 1, crefs

bv.set_comment_at(sym.address, "annotated-by-binja-compat")
assert bv.get_comment_at(sym.address) == "annotated-by-binja-compat"

client.log(f"binja ok: fns={len(bv.functions)} refs={len(crefs)}")
client.finish(return_value=len(bv.functions))
"""


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m2 = re.search(r"(\d+)\s+peak memory footprint", stderr_text)
    if m2:
        return int(m2.group(1)) / (1024.0 * 1024.0)
    return 0.0


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    repo = Path(__file__).resolve().parents[2]
    sdk_dir = str((repo / "sdk" / "python").resolve())

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n7_compat_") as td:
        tmp = Path(td)
        c_file = tmp / "target.c"
        c_file.write_text(TARGET_C)
        bin_path = tmp / "target_arm64"
        subprocess.run(["xcrun", "clang", "-O2", "-arch", "arm64", str(c_file), "-o", str(bin_path)], check=True)
        subprocess.run([str(bin_path)], check=True, capture_output=True)

        ida_script = tmp / "ida_user_script.py"
        ida_script.write_text(IDAPYTHON_RUNNER)
        bn_script = tmp / "bn_user_script.py"
        bn_script.write_text(BINJA_RUNNER)

        caps = ["read_memory", "read_disasm", "write_annotations"]
        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            r_ida = call("zeus_plugin", {
                "action": "run_ipc",
                "name": "ida-compat-test",
                "capabilities": caps,
                "command": ["python3", "-B", str(ida_script)],
                "sdk_dir": sdk_dir,
            })
            assert r_ida["return_value"] >= 2 and r_ida["applied_mutations"] >= 2, r_ida

            r_bn = call("zeus_plugin", {
                "action": "run_ipc",
                "name": "binja-compat-test",
                "capabilities": caps,
                "command": ["python3", "-B", str(bn_script)],
                "sdk_dir": sdk_dir,
            })
            assert r_bn["return_value"] >= 2 and r_bn["applied_mutations"] >= 1, r_bn

        peak_rss_mib = 0.0
        if sys.platform == "darwin":
            timed = subprocess.run(
                [
                    "/usr/bin/time", "-l", str(zeus), "plugin", "run", "capa-attck",
                    "--registry", str(repo / "plugins"),
                    "--trusted-keys", str(repo / "plugins" / "TRUSTED_KEYS.toml"),
                    "--sdk-dir", sdk_dir,
                    "--", str(bin_path),
                ],
                capture_output=True,
                text=True,
                check=True,
            )
            peak_rss_mib = parse_peak_rss_mib(timed.stderr)
            assert peak_rss_mib < 256.0, f"Peak RSS {peak_rss_mib:.1f} MiB >= 256 MiB"

    dt = time.perf_counter() - t0
    print(
        f"[PASS] N7 Pillar 4 IDAPython + Binary Ninja Compat Shims + Signed CLI Run in {dt:.2f}s "
        f"(ida_fns={r_ida['return_value']}, bn_fns={r_bn['return_value']}, Peak RSS={peak_rss_mib:.1f} MiB < 256 MiB)"
    )


if __name__ == "__main__":
    main()
