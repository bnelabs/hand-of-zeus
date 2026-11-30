#!/usr/bin/env python3
"""Verify Phase N7 Suite 3: First-Party Signed Plugins 7..11 against real compiled binaries."""

from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

FIXTURE_B_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <sys/sysctl.h>
#include <sys/types.h>

static const char *PLAIN_C2 = "198.51.100.42:8443";
/* "https://c2.example.invalid/beacon" XOR 0x37 */
__attribute__((used))
static const uint8_t XOR_C2[34] = {
    'h'^0x37,'t'^0x37,'t'^0x37,'p'^0x37,'s'^0x37,':'^0x37,'/'^0x37,'/'^0x37,
    'c'^0x37,'2'^0x37,'.'^0x37,'e'^0x37,'x'^0x37,'a'^0x37,'m'^0x37,'p'^0x37,
    'l'^0x37,'e'^0x37,'.'^0x37,'i'^0x37,'n'^0x37,'v'^0x37,'a'^0x37,'l'^0x37,
    'i'^0x37,'d'^0x37,'/'^0x37,'b'^0x37,'e'^0x37,'a'^0x37,'c'^0x37,'o'^0x37,
    'n'^0x37,0
};

__attribute__((noinline))
uint64_t read_hw_timer(void) {
    uint64_t v = 0;
#if defined(__aarch64__)
    asm volatile("mrs %0, cntvct_el0" : "=r"(v));
#endif
    return v;
}

__attribute__((noinline))
int check_debugger_sysctl(void) {
    int mib[4] = {CTL_KERN, KERN_PROC, KERN_PROC_PID, 0};
    struct kinfo_proc info;
    size_t sz = sizeof(info);
    if (sz > 1000000) {
        return sysctl(mib, 4, &info, &sz, NULL, 0);
    }
    return 0;
}

__attribute__((noinline))
uint64_t target_sig_fn(uint64_t a, uint64_t b) {
    return (a * 3ULL + b) ^ 0x1337ULL;
}

int main(void) {
    uint64_t t = read_hw_timer();
    uint64_t r = target_sig_fn(t, 7) + (uint64_t)check_debugger_sysctl();
    printf("%s %02x r=%llu\n", PLAIN_C2, XOR_C2[0], (unsigned long long)r);
    return 0;
}
"""


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    repo = Path(__file__).resolve().parents[2]
    plugins_dir = str((repo / "plugins").resolve())
    trusted_keys = str((repo / "plugins" / "TRUSTED_KEYS.toml").resolve())
    sdk_dir = str((repo / "sdk" / "python").resolve())

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n7_p2_") as td:
        tmp = Path(td)
        c_path = tmp / "fixture_b.c"
        c_path.write_text(FIXTURE_B_C)
        bin_path = tmp / "fixture_b"
        subprocess.run(["xcrun", "clang", "-O1", "-arch", "arm64", str(c_path), "-o", str(bin_path)], check=True)
        subprocess.run([str(bin_path)], check=True, capture_output=True)

        export_json = tmp / "exported.json"
        db_path = tmp / "n7_plugins_b.zeusdb"

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            r_ad = call("zeus_plugin", {
                "action": "registry_run",
                "name": "anti-debug-hunter",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_ad["return_value"] >= 2, r_ad

            r_gd = call("zeus_plugin", {
                "action": "registry_run",
                "name": "gadget-finder",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_gd["return_value"] >= 2, r_gd

            r_c2 = call("zeus_plugin", {
                "action": "registry_run",
                "name": "c2-config-extractor",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_c2["return_value"] >= 2, r_c2
            logs_joined = "\n".join(r_c2.get("logs", []))
            assert "198.51.100.42:8443" in logs_joined, logs_joined
            assert "https://c2.example.invalid/beacon" in logs_joined, logs_joined

            # Build exact mnemonic fingerprint of target_sig_fn for sigpack-bridge
            fn_view = call("zeus_function", {"location": "_target_sig_fn", "view": "assembly", "page": {"limit": 16}})
            dis = fn_view.get("items") or fn_view.get("assembly", {}).get("items", [])
            mnem_seq = " ".join(i["mnemonic"].lower() for i in dis[:8])
            fp_sha = hashlib.sha256(mnem_seq.encode()).hexdigest()[:16]
            r_sp = call("zeus_plugin", {
                "action": "registry_run",
                "name": "sigpack-bridge",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
                "plugin_args": {"signatures": {fp_sha: "recovered_mix_fn"}},
            })
            assert r_sp["return_value"] >= 1, r_sp

            r_ex = call("zeus_plugin", {
                "action": "registry_run",
                "name": "quick-export",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
                "plugin_args": {"format": "json", "output_path": str(export_json)},
            })
            assert r_ex["return_value"] >= 2 and export_json.exists(), r_ex
            exp_data = json.loads(export_json.read_text())
            assert exp_data["binary"]["format"] == "Mach-O", exp_data["binary"]

            panels = call("zeus_plugin", {"action": "list_panels"})
            assert panels["count"] == 5, panels
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            reopen_panels = call("zeus_plugin", {"action": "list_panels"})
            assert reopen_panels["count"] == 5, reopen_panels

    dt = time.perf_counter() - t0
    print(
        f"[PASS] N7 Pillar 3 Signed First-Party Plugins 7..11 (anti-debug={r_ad['return_value']}, "
        f"gadgets={r_gd['return_value']}, c2={r_c2['return_value']}, sigpack={r_sp['return_value']}, "
        f"export_fns={r_ex['return_value']}) in {dt:.2f}s"
    )


if __name__ == "__main__":
    main()
