"""Verify Phase N6 Pillar 3: Ergonomic Live ObjC/Swift/C Introspection Templates & Automated .dSYM/Build-ID Symbolication."""

import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


OBJC_C_VICTIM_MM = r"""
#import <Foundation/Foundation.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

@interface VaultObjC : NSObject
- (uint64_t)sealToken:(uint64_t)seed tag:(const char *)tag;
@end

@implementation VaultObjC
- (uint64_t)sealToken:(uint64_t)seed tag:(const char *)tag {
    (void)tag;
    return seed ^ 0x1122334455667788ULL;
}
@end

__attribute__((noinline))
int decrypt_buf(uint8_t *buf, size_t len) {
    for (size_t i = 0; i < len; i++) {
        buf[i] ^= 0x5A;
    }
    return (int)len;
}

int main(void) {
    @autoreleasepool {
        VaultObjC *v = [[VaultObjC alloc] init];
        uint64_t tok = [v sealToken:0xDEADBEEFCAFEBABEULL tag:"OBJC_LIVE"];
        const char *plain = "ZEUS_LIVE_CBUF_OK";
        uint8_t buf[32];
        size_t n = strlen(plain);
        memcpy(buf, plain, n + 1);
        int ret = decrypt_buf(buf, n);
        printf("objc=0x%llx cbuf_ret=%d\n", (unsigned long long)tok, ret);
    }
    return 0;
}
"""

SWIFT_VICTIM = r"""
import Foundation

final class VaultSwift {
    @inline(never)
    func decryptToken(_ seed: UInt64) -> UInt64 {
        return seed ^ 0xCAFEBABE12345678
    }
}

let s = VaultSwift()
let out = s.decryptToken(0x1122334455667788)
print(String(format: "swift_out=0x%llx", out))
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n6_introspect_") as tmpdir:
        tmp = Path(tmpdir)

        # 1. Export and compile libzeus_probe.dylib (arm64)
        probe_c = tmp / "zeus_probe.c"
        with mcp([str(zeus), "--mcp"]) as (call, _):
            exp = call("zeus_probe", {"action": "export_runtime_c", "output": str(probe_c)})
            assert exp["bytes"] > 15_000, exp
        probe_dylib = tmp / "libzeus_probe.dylib"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-shared",
                "-fPIC",
                "-Os",
                "-Wall",
                "-Wextra",
                "-Werror",
                "-arch",
                "arm64",
                str(probe_c),
                "-o",
                str(probe_dylib),
            ],
            check=True,
        )

        # 2. Compile ObjC + C Mach-O with -O2 -g (preserving .o so dsymutil emits full DWARF)
        objc_mm = tmp / "vault_objc.m"
        objc_mm.write_text(OBJC_C_VICTIM_MM)
        objc_obj = tmp / "vault_objc.o"
        objc_bin = tmp / "vault_objc"
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-arch",
                "arm64",
                "-O2",
                "-g",
                "-fobjc-arc",
                "-c",
                str(objc_mm),
                "-o",
                str(objc_obj),
            ],
            check=True,
        )
        subprocess.run(
            [
                "xcrun",
                "clang",
                "-arch",
                "arm64",
                "-framework",
                "Foundation",
                str(objc_obj),
                "-o",
                str(objc_bin),
            ],
            check=True,
        )
        dsym_path = tmp / "vault_objc.dSYM"
        subprocess.run(["xcrun", "dsymutil", str(objc_bin), "-o", str(dsym_path)], check=True)
        assert (dsym_path / "Contents/Resources/DWARF/vault_objc").exists()

        # Also stage local debuginfod/.build-id/<2>/<rest>.debug cache
        debuginfod_dir = tmp / "debuginfod"
        bid = "abcdef1234567890"
        bid_file = debuginfod_dir / ".build-id" / bid[:2] / f"{bid[2:]}.debug"
        bid_file.parent.mkdir(parents=True, exist_ok=True)
        bid_file.write_bytes((dsym_path / "Contents/Resources/DWARF/vault_objc").read_bytes())

        # 3. Compile Swift Mach-O
        swift_src = tmp / "vault_swift.swift"
        swift_src.write_text(SWIFT_VICTIM)
        swift_bin = tmp / "vault_swift"
        subprocess.run(["xcrun", "swiftc", "-O", str(swift_src), "-o", str(swift_bin)], check=True)

        # 4. Compile templates via zeus_probe action='compile_template'
        with mcp([str(zeus), "--mcp", str(objc_bin)]) as (call, _):
            tpl = call(
                "zeus_probe",
                {
                    "action": "compile_template",
                    "templates": [
                        {
                            "template": "objc_msg_send",
                            "class_pattern": "VaultObjC",
                            "selector_pattern": "sealToken:",
                        },
                        {
                            "template": "c_api_buffer",
                            "symbol": "decrypt_buf",
                            "buffer_arg": 0,
                            "length_arg": 1,
                        },
                    ],
                },
            )
            assert "objc_filter:VaultObjC:sealToken:" in tpl["targets_env"], tpl
            assert "cbuf:decrypt_buf:0:1" in tpl["targets_env"], tpl

        # 5. Execute live ObjC+C binary with generated template targets
        shm_objc = tmp / "objc_cbuf.shm"
        env = dict(os.environ)
        env["DYLD_INSERT_LIBRARIES"] = str(probe_dylib)
        env["ZEUS_PROBE_SHM"] = str(shm_objc)
        env["ZEUS_PROBE_TARGETS"] = tpl["targets_env"]
        r1 = subprocess.run([str(objc_bin)], env=env, capture_output=True, text=True, check=True)
        assert "cbuf_ret=17" in r1.stdout, r1.stdout

        # 6. Execute live Swift binary with swift_trace template
        shm_swift = tmp / "swift.shm"
        env["ZEUS_PROBE_TARGETS"] = "swift_trace:decryptToken"
        env["ZEUS_PROBE_SHM"] = str(shm_swift)
        r2 = subprocess.run([str(swift_bin)], env=env, capture_output=True, text=True, check=True)
        assert "swift_out=0xdbdc89fa475221f0" in r2.stdout, r2.stdout

        # 7. Ingest both rings, persist notes + EvidenceChain, symbolicate via .dSYM & debuginfod, save .zeusdb
        db_path = tmp / "n6_introspect.zeusdb"
        with mcp([str(zeus), "--mcp", str(objc_bin)]) as (call, _):
            ing1 = call(
                "zeus_probe",
                {
                    "action": "ingest_ring",
                    "path": str(shm_objc),
                    "apply": True,
                    "persist_notes": True,
                    "record_evidence": True,
                },
            )
            assert ing1["events_ingested"] >= 4, ing1
            assert ing1["notes_added"] >= 1, ing1
            assert ing1["evidence_seq"] == 1, ing1
            previews = [s["utf8_preview"] for s in ing1["feedback"]["recovered_strings"]]
            assert any("VaultObjC" in p and "sealToken:" in p for p in previews), previews
            assert any("ZEUS_LIVE_CBUF_OK" in p for p in previews), previews

            ing2 = call(
                "zeus_probe",
                {
                    "action": "ingest_ring",
                    "path": str(shm_swift),
                    "apply": True,
                    "persist_notes": True,
                    "record_evidence": True,
                },
            )
            assert ing2["events_ingested"] >= 2, ing2
            assert any(
                "swift:decryptToken" in s["utf8_preview"]
                for s in ing2["feedback"]["recovered_strings"]
            ), ing2["feedback"]

            # Symbolicate decrypt_buf address from .dSYM and local debuginfod
            fns = call(
                "zeus_list",
                {"kind": "functions", "query": "decrypt_buf", "page": {"limit": 64}},
            )["items"]
            dbuf_fn = next(f for f in fns if "decrypt_buf" in f["name"])
            dbuf_addr = dbuf_fn["start"]["address"]
            sym_dsym = call(
                "zeus_ttd",
                {
                    "action": "symbolicate",
                    "addresses": [dbuf_addr],
                    "dsym_paths": [str(dsym_path)],
                    "persist_notes": True,
                },
            )
            assert sym_dsym["frames"][0]["source"] in ("dwarf", "dwarf_line"), sym_dsym
            assert "decrypt_buf" in (sym_dsym["frames"][0]["symbol"] or ""), sym_dsym

            sym_bid = call(
                "zeus_ttd",
                {
                    "action": "symbolicate",
                    "addresses": [dbuf_addr],
                    "debuginfod_dirs": [str(debuginfod_dir)],
                    "build_id": bid,
                },
            )
            assert sym_bid["frames"][0]["source"] in ("dwarf", "dwarf_line"), sym_bid

            call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ev_list = call("zeus_verify", {"action": "list_evidence"})
            assert ev_list["entry_count"] >= 2, ev_list
            assert ev_list["valid"], ev_list
            fb_reopen = call("zeus_probe", {"action": "feedback_status"})
            assert fb_reopen["has_feedback"], fb_reopen

    elapsed = time.perf_counter() - t0
    print(
        f"[PASS] N6 Pillar 3 Live ObjC/Swift/C Introspection + .dSYM/Build-ID Symbolication in {elapsed:.2f}s "
        f"(objc_cbuf_events={ing1['events_ingested']}, swift_events={ing2['events_ingested']}, "
        f"evidence={ev_list['entry_count']})"
    )


if __name__ == "__main__":
    main()
