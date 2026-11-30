#!/usr/bin/env python3
"""Verify Phase N7 Suite 2: First-Party Signed Plugins 1..6 against real compiled binaries."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

FIXTURE_CPP = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

__attribute__((used))
static const uint8_t AES_SBOX_SAMPLE[16] = {
    0x63, 0x7c, 0x77, 0x7b, 0xf2, 0x6b, 0x6f, 0xc5,
    0x30, 0x01, 0x67, 0x2b, 0xfe, 0xd7, 0xab, 0x76
};
__attribute__((used))
static const char CHACHA_SIGMA[] = "expand 32-byte k";
__attribute__((used))
static const char GO_RUST_MARKERS[] = "\xff Go buildinf: rustc/1.80.0-core::panicking";

__attribute__((aligned(4), used))
static const uint8_t GO_PCLN_HEAD[8] = {0xf1, 0xff, 0xff, 0xff, 0x00, 0x00, 0x02, 0x08};

class CipherEngine {
public:
    virtual ~CipherEngine() = default;
    virtual uint64_t mix(uint64_t v) const { return v ^ 0x5A; }
    virtual uint64_t tag() const { return 0xCAFE; }
};

class XorEngine : public CipherEngine {
public:
    uint64_t mix(uint64_t v) const override { return v ^ AES_SBOX_SAMPLE[v & 15]; }
};

__attribute__((noinline))
long raw_getpid_svc(void) {
    long pid = 0;
#if defined(__aarch64__) && defined(__APPLE__)
    register long x16 asm("x16") = 20;
    register long x0 asm("x0");
    asm volatile("svc #0x80" : "=r"(x0) : "r"(x16) : "memory");
    pid = x0;
#elif defined(__aarch64__) && defined(__linux__)
    register long x8 asm("x8") = 172;
    register long x0 asm("x0");
    asm volatile("svc #0" : "=r"(x0) : "r"(x8) : "memory");
    pid = x0;
#endif
    return pid;
}

__attribute__((noinline))
void stage_exec(void) {
    volatile size_t sz = (size_t)sizeof(CHACHA_SIGMA) + (size_t)GO_PCLN_HEAD[0];
    if (sz > 1000000) {
        (void)mprotect(nullptr, 4096, PROT_READ | PROT_EXEC);
        (void)execve("/bin/sh", nullptr, nullptr);
    }
}

int main(int argc, char **argv) {
    (void)argv;
    CipherEngine *e = (argc > 1) ? new CipherEngine() : static_cast<CipherEngine *>(new XorEngine());
    uint64_t r = e->mix(3) ^ e->tag();
    delete e;
    stage_exec();
    printf("%s pid=%ld r=%llu\n", GO_RUST_MARKERS, raw_getpid_svc(), (unsigned long long)r);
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
    with tempfile.TemporaryDirectory(prefix="hoz_n7_p1_") as td:
        tmp = Path(td)
        cpp = tmp / "fixture_a.cpp"
        cpp.write_text(FIXTURE_CPP)
        bin_path = tmp / "fixture_a"
        subprocess.run(["xcrun", "clang++", "-std=c++17", "-O1", "-arch", "arm64", str(cpp), "-o", str(bin_path)], check=True)
        subprocess.run([str(bin_path)], check=True, capture_output=True)

        cov_json = tmp / "cov.json"
        db_path = tmp / "n7_plugins_a.zeusdb"

        with mcp([str(zeus), "--mcp", str(bin_path)]) as (call, _):
            funcs = call("zeus_list", {"kind": "functions", "page": {"limit": 64}})["items"]
            cov_blocks = [{"address": f["start"]["address"], "size": 16} for f in funcs[:4]]
            cov_json.write_text(json.dumps({"blocks": cov_blocks}))

            r_capa = call("zeus_plugin", {
                "action": "registry_run",
                "name": "capa-attck",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_capa["verified"] and r_capa["trusted_signer"] and r_capa["return_value"] >= 2, r_capa

            r_cry = call("zeus_plugin", {
                "action": "registry_run",
                "name": "crypto-hunter",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_cry["return_value"] >= 2, r_cry

            r_meta = call("zeus_plugin", {
                "action": "registry_run",
                "name": "go-rust-meta",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_meta["return_value"] >= 2, r_meta

            r_sys = call("zeus_plugin", {
                "action": "registry_run",
                "name": "syscall-annotator",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_sys["return_value"] >= 1, r_sys

            r_cov = call("zeus_plugin", {
                "action": "registry_run",
                "name": "coverage-import",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
                "plugin_args": {"coverage_path": str(cov_json)},
            })
            assert r_cov["return_value"] == len(cov_blocks), r_cov

            r_vt = call("zeus_plugin", {
                "action": "registry_run",
                "name": "vtable-rebuilder",
                "registry_dir": plugins_dir,
                "trusted_keys_path": trusted_keys,
                "sdk_dir": sdk_dir,
            })
            assert r_vt["return_value"] >= 1, r_vt

            panels = call("zeus_plugin", {"action": "list_panels"})
            assert panels["count"] == 6, panels
            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            panels_r = call("zeus_plugin", {"action": "list_panels"})
            assert panels_r["count"] == 6, panels_r

    dt = time.perf_counter() - t0
    print(
        f"[PASS] N7 Pillar 2 Signed First-Party Plugins 1..6 (capa-attck={r_capa['return_value']}, "
        f"crypto={r_cry['return_value']}, go-rust={r_meta['return_value']}, syscall={r_sys['return_value']}, "
        f"cov={r_cov['return_value']}, vtable={r_vt['return_value']}) in {dt:.2f}s"
    )


if __name__ == "__main__":
    main()
