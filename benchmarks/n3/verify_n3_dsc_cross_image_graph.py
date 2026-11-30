"""Verify Phase N3 Pillar 3: Bounded Streaming Cross-Image DSC Index.

Exercises the live macOS host dyld_shared_cache_arm64e:
1. Stream-indexes 10 linked Apple frameworks into a temp .zeusdb under `/usr/bin/time -l`,
   asserting strictly `< 512 MiB` Peak RSS.
2. Queries cross-framework Export/Symbol callers (`query_symbol`), ObjC Selector IMPs +
   call sites (`query_selector`), and Swift protocols/conformances (`query_protocol`),
   plus `zeus_references` and `zeus_call_path`.
3. Reopens the saved `.zeusdb` in a fresh `zeus-headless --mcp --project <db>` process
   and asserts 100% deterministic parity.
"""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

HOST_DSC = Path("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e")

FRAMEWORKS = [
    "/System/Library/Frameworks/CoreFoundation.framework/Versions/A/CoreFoundation",
    "/System/Library/Frameworks/Foundation.framework/Versions/C/Foundation",
    "/System/Library/Frameworks/Security.framework/Versions/A/Security",
    "/usr/lib/libobjc.A.dylib",
    "/usr/lib/swift/libswiftCore.dylib",
    "/usr/lib/system/libdispatch.dylib",
    "/System/Library/Frameworks/CoreGraphics.framework/Versions/A/CoreGraphics",
    "/System/Library/Frameworks/CFNetwork.framework/Versions/A/CFNetwork",
    "/usr/lib/system/libsystem_c.dylib",
    "/System/Library/Frameworks/CoreServices.framework/Versions/A/CoreServices",
]


def parse_rss_mib(time_l_stderr: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", time_l_stderr)
    if not m:
        raise RuntimeError(f"Could not parse RSS from /usr/bin/time -l:\n{time_l_stderr}")
    return int(m.group(1)) / (1024.0 * 1024.0)


def run_timed_mcp_build(zeus: Path, dsc: Path, out_db: Path) -> tuple[dict, float]:
    reqs = [
        {
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-11-25",
                "capabilities": {},
                "clientInfo": {"name": "hoz-n3-dsc", "version": "1"},
            },
        },
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {
            "jsonrpc": "2.0",
            "id": 2,
            "method": "tools/call",
            "params": {
                "name": "zeus_dsc",
                "arguments": {
                    "action": "index_build",
                    "images": FRAMEWORKS,
                    "output": str(out_db),
                    "max_images": 16,
                },
            },
        },
    ]
    payload = "\n".join(json.dumps(r) for r in reqs) + "\n"
    proc = subprocess.run(
        ["/usr/bin/time", "-l", str(zeus), "--mcp", str(dsc)],
        input=payload,
        text=True,
        capture_output=True,
    )
    if proc.returncode != 0:
        raise RuntimeError(f"Timed DSC index build failed:\n{proc.stderr}\n{proc.stdout}")
    rss_mib = parse_rss_mib(proc.stderr)
    build_res = None
    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        msg = json.loads(line)
        if msg.get("id") == 2:
            if msg["result"].get("isError"):
                raise RuntimeError(f"zeus_dsc index_build error: {msg}")
            build_res = json.loads(msg["result"]["content"][0]["text"])
            break
    if build_res is None:
        raise RuntimeError(f"Missing index_build response in stdout:\n{proc.stdout}")
    return build_res, rss_mib


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("--dsc", type=Path, default=HOST_DSC)
    args = parser.parse_args()

    if not args.dsc.exists():
        print(f"SKIP: Host DSC not present at {args.dsc}")
        return 0

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="hoz-n3-dsc-graph-") as tmp_str:
        tmp = Path(tmp_str)
        db_path = tmp / "dsc_cross_10fw.zeusdb"

        build_res, peak_rss_mib = run_timed_mcp_build(args.zeus, args.dsc, db_path)
        assert peak_rss_mib < 512.0, f"Peak RSS {peak_rss_mib:.2f} MiB exceeded 512 MiB!"
        assert build_res["images_count"] == len(FRAMEWORKS), build_res
        assert build_res["symbols_count"] >= 5000, build_res
        assert build_res["selectors_count"] >= 5000, build_res
        assert build_res["edges_count"] >= 5000, build_res

        with mcp([str(args.zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            stats = call("zeus_dsc", {"action": "index_stats"})
            assert stats["images_count"] == build_res["images_count"], stats
            assert stats["edges_count"] == build_res["edges_count"], stats

            sym_cf = call("zeus_dsc", {
                "action": "query_symbol",
                "query": "_CFRelease",
                "limit": 100,
            })
            assert sym_cf["matches"], sym_cf
            caller_imgs = {c["from_image"] for c in sym_cf["callers"]}
            assert len(caller_imgs) >= 2, f"Expected cross-framework callers for _CFRelease: {sym_cf}"

            sel_len = call("zeus_dsc", {
                "action": "query_selector",
                "query": "length",
                "limit": 100,
            })
            assert sel_len["imps"], f"Expected IMPs for 'length': {sel_len}"
            assert sel_len["call_sites"], f"Expected call sites for 'length': {sel_len}"

            proto_sw = call("zeus_dsc", {
                "action": "query_protocol",
                "query": "Collection",
                "limit": 50,
            })
            assert proto_sw["protocols"] or proto_sw["conformances"], proto_sw

            # Check zeus_references integration via cross-index
            first_match = sym_cf["matches"][0]
            cf_va = f"0x{first_match['address']:X}"
            refs = call("zeus_references", {"location": cf_va, "direction": "incoming"})
            assert refs.get("dsc_index_xrefs"), f"Expected dsc_index_xrefs on {cf_va}: {refs}"

            # Check cross-image zeus_call_path (1-hop from a caller to _CFRelease)
            first_caller = sym_cf["callers"][0]
            caller_va = f"0x{first_caller['from_va']:X}"
            cp = call("zeus_call_path", {"from": caller_va, "to": cf_va})
            assert cp["found"] and cp["hops"] >= 1, cp

            # Also verify save_project preserves the 4 DSC index tables into a new .zeusdb
            saved_copy = tmp / "re_saved.zeusdb"
            call("zeus_workspace", {"action": "save_project", "output": str(saved_copy)})

        with mcp([str(args.zeus), "--mcp", "--project", str(saved_copy)]) as (call2, _):
            stats2 = call2("zeus_dsc", {"action": "index_stats"})
            sym_cf2 = call2("zeus_dsc", {"action": "query_symbol", "query": "_CFRelease", "limit": 100})
            sel_len2 = call2("zeus_dsc", {"action": "query_selector", "query": "length", "limit": 100})
            assert stats2["edges_count"] == stats["edges_count"]
            for key in ("query", "matches", "callers", "callees"):
                assert sym_cf2[key] == sym_cf[key], f"Mismatch on {key}"
            for key in ("selector", "imps", "call_sites", "sel_refs"):
                assert sel_len2[key] == sel_len[key], f"Mismatch on {key}"

        print(
            f"[PASS] Phase N3 Live 10-Framework DSC Cross-Image Graph in {time.monotonic() - t0:.2f}s "
            f"(peak_rss={peak_rss_mib:.2f} MiB < 512 MiB, symbols={stats['symbols_count']}, "
            f"selectors={stats['selectors_count']}, edges={stats['edges_count']}, "
            f"_CFRelease_caller_frameworks={len(caller_imgs)})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
