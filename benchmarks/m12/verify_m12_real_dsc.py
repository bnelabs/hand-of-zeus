"""Verify M12.5 selective read-only mounting, stub resolution, & metadata extraction on real host dyld_shared_cache_arm64e."""

import argparse
from pathlib import Path
import re
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402

HOST_DSC = Path("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e")
HEX_FALLBACK_RE = re.compile(r"!0x[0-9A-Fa-f]+$")


def mount_timed(call, query: str) -> tuple[dict, float]:
    t0 = time.monotonic()
    res = call("zeus_dsc", {"action": "mount", "query": query, "transitive_depth": 0})
    return res, time.monotonic() - t0


def pick_function(call, image_hint: str, filter_str: str) -> str | None:
    syms = call("zeus_dsc", {"action": "symbols", "image": image_hint, "filter": filter_str, "limit": 50})
    for s in syms.get("symbols", []):
        if s.get("address") and s.get("kind") == "Function":
            return s["address"]
    return None


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    parser.add_argument("--dsc", type=Path, default=HOST_DSC)
    args = parser.parse_args()

    if not args.dsc.exists():
        print(f"SKIP: Host DSC not present at {args.dsc}")
        return 0

    with tempfile.TemporaryDirectory(prefix="hoz-m12-real-dsc-") as tmp:
        t_open = time.monotonic()
        with mcp([str(args.zeus), "--mcp", str(args.dsc)]) as (call, _):
            t_info0 = time.monotonic()
            info = call("zeus_dsc", {"action": "info"})
            listed = call("zeus_dsc", {"action": "list", "query": "Security.framework", "limit": 20})
            t_info = time.monotonic() - t_info0
            assert info["images_count"] >= 4000, info
            assert info["subcaches_count"] >= 50, info
            assert info["relative_selector_base"] is not None, info
            assert any("Security.framework" in i["path"] for i in listed["images"]), listed
            print(f"[PASS] Real DSC info+list: {info['images_count']} images, {info['subcaches_count']} subcaches in {t_info:.3f}s")

            # 1. Security.framework
            mnt_sec, t_sec = mount_timed(call, "/System/Library/Frameworks/Security.framework")
            assert t_sec < 1.0, f"Selective Security.framework mount took {t_sec:.3f}s (>= 1.0s limit)"
            fn_loc = pick_function(call, "Security", "SecKeyCreate")
            if fn_loc is None:
                fns = call("zeus_list", {"kind": "functions", "filter": "SecKey", "page": {"limit": 10}})
                fn_loc = fns["items"][0]["address"]

            ssa_sec = call("zeus_decompile_ssa", {"location": fn_loc})
            assert ssa_sec["lines"], ssa_sec

            sec_xrefs = call("zeus_workspace", {"action": "xrefs", "image": "Security", "kind": "StubCall"})
            resolved_syms = 0
            for sx in sec_xrefs.get("xrefs", [])[:20]:
                try:
                    res = call("zeus_dsc", {"action": "resolve_stub", "address": sx["from_addr"]})
                except McpToolError:
                    continue
                assert res.get("target_va"), res
                sym = res.get("symbol") or ""
                if sym and not HEX_FALLBACK_RE.search(sym):
                    resolved_syms += 1
            ssa_text = "\n".join(line["text"] for line in ssa_sec["lines"])
            assert "CoreFoundation!0x" not in ssa_text, f"Unresolved hex fallback leaked into Security SSA:\n{ssa_text[:800]}"
            print(
                f"[PASS] Security.framework mount in {t_sec:.3f}s: fn={fn_loc}, "
                f"stubs={mnt_sec['stub_redirects_count']}, resolved_stub_syms={resolved_syms}"
            )

            # 2. Foundation.framework (ObjC metadata & objc_msgSend$selector stub decoding)
            mnt_fnd, t_fnd = mount_timed(call, "/System/Library/Frameworks/Foundation.framework")
            assert t_fnd < 3.0, f"Selective Foundation.framework mount took {t_fnd:.3f}s (>= 3.0s limit)"
            meta_fnd = call("zeus_metadata", {"image": "Foundation"})
            assert (
                meta_fnd["objc_classes_count"] >= 1
                or meta_fnd["objc_protocols_count"] >= 1
                or meta_fnd["objc_blocks_count"] >= 1
            ), meta_fnd
            fnd_xrefs = call("zeus_workspace", {"action": "xrefs", "image": "Foundation"})
            objc_stub_hits = [
                x for x in fnd_xrefs.get("xrefs", [])
                if "objc_msgSend$" in (x.get("symbol") or "")
            ]
            objc_stub_msg = ""
            if objc_stub_hits:
                first_objc = objc_stub_hits[0]
                rs = call("zeus_dsc", {"action": "resolve_stub", "address": first_objc["from_addr"]})
                assert rs.get("objc_selector"), rs
                objc_stub_msg = f", objc_stub_sel={rs['objc_selector']!r}"
            print(
                f"[PASS] Foundation.framework mount in {t_fnd:.3f}s: objc_classes={meta_fnd['objc_classes_count']}, "
                f"objc_blocks={meta_fnd['objc_blocks_count']}{objc_stub_msg}"
            )

            # 3. /usr/lib/swift/libswiftCore.dylib
            _, t_swift = mount_timed(call, "/usr/lib/swift/libswiftCore.dylib")
            assert t_swift < 3.0, f"Selective libswiftCore.dylib mount took {t_swift:.3f}s (>= 3.0s limit)"
            meta_sw = call("zeus_metadata", {"image": "libswiftCore.dylib"})
            assert (
                meta_sw["swift_types_count"] >= 1
                or meta_sw["swift_nominal_types_count"] >= 1
                or meta_sw["swift_protocols_count"] >= 1
                or meta_sw["swift_conformances_count"] >= 1
            ), meta_sw
            print(
                f"[PASS] libswiftCore.dylib mount in {t_swift:.3f}s: swift_nominal={meta_sw['swift_nominal_types_count']}, "
                f"swift_protocols={meta_sw['swift_protocols_count']}, swift_conformances={meta_sw['swift_conformances_count']}"
            )

            # 4. CoreFoundation.framework + secondary zero-clone SSA + multi-framework .zeusdb parity
            _, t_cf = mount_timed(call, "/System/Library/Frameworks/CoreFoundation.framework")
            assert t_cf < 3.0, f"Selective CoreFoundation.framework mount took {t_cf:.3f}s (>= 3.0s limit)"
            ws_multi = call("zeus_workspace", {"action": "list"})
            assert ws_multi["images_count"] >= 4, ws_multi

            cf_loc = pick_function(call, "CoreFoundation", "CFDataGetLength")
            if cf_loc is None:
                cf_loc = pick_function(call, "CoreFoundation", "CFArrayGetCount")
            if cf_loc is None:
                cf_loc = pick_function(call, "CoreFoundation", "CF")
            assert cf_loc is not None, "Expected a CoreFoundation function"
            ssa_cf = call("zeus_decompile_ssa", {"location": cf_loc})
            assert ssa_cf["lines"], ssa_cf
            print(
                f"[PASS] CoreFoundation.framework mount in {t_cf:.3f}s: images={ws_multi['images_count']}, "
                f"secondary SSA {cf_loc} ({len(ssa_cf['lines'])} lines)"
            )

            db_path = Path(tmp) / "multi_dsc.zeusdb"
            saved = call("zeus_workspace", {"action": "save_project", "output": str(db_path)})
            assert saved["images_count"] == ws_multi["images_count"], saved

        t_re0 = time.monotonic()
        with mcp([str(args.zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
            ws2 = call2("zeus_workspace", {"action": "list"})
            ssa_sec2 = call2("zeus_decompile_ssa", {"location": fn_loc})
            ssa_cf2 = call2("zeus_decompile_ssa", {"location": cf_loc})
            t_re = time.monotonic() - t_re0
            assert ws2["images_count"] == saved["images_count"], ws2
            assert ssa_sec2["lines"] == ssa_sec["lines"]
            assert ssa_cf2["lines"] == ssa_cf["lines"]
        t_total = time.monotonic() - t_open
        print(
            f"[PASS] 4-framework DSC .zeusdb save/reopen parity verified "
            f"(images={ws2['images_count']}, reopen={t_re:.3f}s, total={t_total:.3f}s)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
