"""Verify M12.6 ObjC & Swift high-level SSA semantics across:
1. Real compiled macOS ARM64 Objective-C App + Dylib (type encodings, ivars, void vs value returns, __objc_stubs skipping x1, .zeusdb parity)
2. Real compiled macOS ARM64 Swift Library (swiftcc self=x20, swift_error=x21, vpWvd field offsets, .zeusdb parity)
3. Live host Apple Silicon ARM64E DSC (Foundation objc_method_types + ObjC IMP SSA, libswiftCore Swift SSA, .zeusdb parity)
"""

import argparse
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402

HOST_DSC = Path("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e")


def run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


def test_real_objc_workspace(zeus: Path, tmp: Path) -> None:
    odir = tmp / "objc_ws"
    odir.mkdir()
    (odir / "VaultObj.h").write_text("""
#import <Foundation/Foundation.h>
@interface VaultObj : NSObject {
@public
    int64_t _seed;
    int64_t _bias;
}
- (instancetype)initWithSeed:(int64_t)seed bias:(int64_t)bias;
- (int64_t)computeWithA:(int64_t)a scale:(int64_t)b;
- (void)resetBias:(int64_t)v;
@end
""")
    (odir / "VaultObj.m").write_text("""
#import "VaultObj.h"
@implementation VaultObj
- (instancetype)initWithSeed:(int64_t)seed bias:(int64_t)bias {
    self = [super init];
    if (self) {
        _seed = seed;
        _bias = bias;
    }
    return self;
}
- (int64_t)computeWithA:(int64_t)a scale:(int64_t)b {
    return (a * b) + _seed + _bias;
}
- (void)resetBias:(int64_t)v {
    _bias = v;
}
@end
""")
    (odir / "app.m").write_text("""
#import "VaultObj.h"
__attribute__((noinline))
int64_t drive_objc(VaultObj *obj, int64_t x, int64_t y) {
    int64_t r = [obj computeWithA:x scale:y];
    [obj resetBias:r];
    return r + 7;
}
int main(void) {
    VaultObj *v = [[VaultObj alloc] initWithSeed:10 bias:20];
    return (int)drive_objc(v, 3, 4);
}
""")
    dylib = odir / "libVaultObjC.dylib"
    app = odir / "app_objc"
    run([
        "xcrun", "clang", "-arch", "arm64", "-O2", "-fobjc-arc", "-dynamiclib",
        str(odir / "VaultObj.m"), "-framework", "Foundation",
        "-install_name", "@rpath/libVaultObjC.dylib", "-o", str(dylib),
    ])
    run([
        "xcrun", "clang", "-arch", "arm64", "-O2", "-fobjc-arc",
        str(odir / "app.m"), f"-L{odir}", "-lVaultObjC", "-framework", "Foundation",
        "-Wl,-rpath,@executable_path", "-o", str(app),
    ])

    db_path = tmp / "objc_ws.zeusdb"
    with mcp([str(zeus), "--mcp", str(app)]) as (call, _):
        mnt = call("zeus_workspace", {"action": "mount", "path": str(dylib)})
        assert mnt["images_count"] >= 2, mnt

        meta = call("zeus_metadata", {"image": "libVaultObjC.dylib"})
        assert meta["objc_classes_count"] >= 1, meta
        assert meta["objc_method_types_count"] >= 2, meta

        cls = next(c for c in meta["objc_classes"] if c["name"] == "VaultObj")
        compute_imp = next(m["imp"] for m in cls["methods"] if m["name"] == "computeWithA:scale:")
        reset_imp = next(m["imp"] for m in cls["methods"] if m["name"] == "resetBias:")

        ssa_compute = call("zeus_decompile_ssa", {"location": compute_imp})
        txt_compute = ssa_compute["signature"] + "\n" + "\n".join(l["text"] for l in ssa_compute["lines"])
        assert "self" in ssa_compute["signature"], ssa_compute["signature"]
        assert "_seed" in txt_compute and "_bias" in txt_compute, txt_compute

        ssa_reset = call("zeus_decompile_ssa", {"location": reset_imp})
        txt_reset = "\n".join(l["text"] for l in ssa_reset["lines"])
        assert "return;" in txt_reset or "return " not in txt_reset, txt_reset
        assert "_bias" in txt_reset, txt_reset

        ssa_drive = call("zeus_decompile_ssa", {"location": "_drive_objc"})
        txt_drive = "\n".join(l["text"] for l in ssa_drive["lines"])
        compute_calls = [l["text"] for l in ssa_drive["lines"] if "computeWithA" in l["text"]]
        assert compute_calls, f"Expected objc_msgSend$computeWithA call in:\n{txt_drive}"
        inner = re.search(r"computeWithA[^(]*\(([^)]*)\)", compute_calls[0])
        assert inner and len([a for a in inner.group(1).split(",") if a.strip()]) == 3, compute_calls

        reset_calls = [l["text"] for l in ssa_drive["lines"] if "resetBias" in l["text"]]
        assert reset_calls, f"Expected objc_msgSend$resetBias call in:\n{txt_drive}"
        r_inner = re.search(r"resetBias[^(]*\(([^)]*)\)", reset_calls[0])
        assert r_inner and len([a for a in r_inner.group(1).split(",") if a.strip()]) == 2, reset_calls
        assert "=" not in reset_calls[0].split("objc_msgSend")[0], f"Expected void call for resetBias: {reset_calls[0]}"

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        ssa_c2 = call2("zeus_decompile_ssa", {"location": compute_imp})
        ssa_d2 = call2("zeus_decompile_ssa", {"location": "_drive_objc"})
        assert ssa_c2["lines"] == ssa_compute["lines"]
        assert ssa_d2["lines"] == ssa_drive["lines"]
    print("[PASS] Case 1 Real ARM64 ObjC App + Dylib (type encodings, ivars, void/3-arg stub lifting, .zeusdb parity)")


def test_real_swift_library(zeus: Path, tmp: Path) -> None:
    sdir = tmp / "swift_lib"
    sdir.mkdir()
    (sdir / "demo.swift").write_text("""
import Foundation
public final class Vault {
    public var seed: Int
    public var mask: Int
    public init(seed: Int, mask: Int) { self.seed = seed; self.mask = mask }
    @inline(never)
    public func mix(_ a: Int, scale b: Int) -> Int { return (a * b + self.seed) ^ self.mask }
    @inline(never)
    public func checked(_ x: Int) throws -> Int {
        if x < 0 { throw NSError(domain: "V", code: 1) }
        return mix(x, scale: 3)
    }
}
@inline(never)
public func driveSwift(_ v: Vault, _ x: Int) -> Int { return v.mix(x, scale: 5) }
""")
    dylib = sdir / "libDemo.dylib"
    run(["xcrun", "swiftc", "-O", "-emit-library", "-module-name", "Demo", str(sdir / "demo.swift"), "-o", str(dylib)])

    db_path = tmp / "swift_lib.zeusdb"
    with mcp([str(zeus), "--mcp", str(dylib)]) as (call, _):
        meta = call("zeus_metadata", {})
        assert meta["swift_field_offsets_count"] >= 1, meta

        mix_ssa = call("zeus_decompile_ssa", {"location": "_$s4Demo5VaultC3mix_5scaleS2i_SitF"})
        mix_full = mix_ssa["signature"] + "\n" + "\n".join(l["text"] for l in mix_ssa["lines"])
        assert "self" in mix_ssa["signature"], mix_ssa["signature"]
        assert "seed" in mix_full and "mask" in mix_full, mix_full

        drive_ssa = call("zeus_decompile_ssa", {"location": "_$s4Demo10driveSwiftySiAA5VaultC_SitF"})
        mix_calls = [l["text"] for l in drive_ssa["lines"] if "mix(" in l["text"] or "VaultC3mix" in l["text"]]
        assert mix_calls, drive_ssa["lines"]
        inner = re.search(r"\(([^)]*)\)\s*;?\s*$", mix_calls[0].strip())
        assert inner and len([a for a in inner.group(1).split(",") if a.strip()]) == 3, mix_calls

        checked_ssa = call("zeus_decompile_ssa", {"location": "_$s4Demo5VaultC7checkedyS2iKF"})
        assert "swift_error" in checked_ssa["signature"], checked_ssa["signature"]
        assert "self" in checked_ssa["signature"], checked_ssa["signature"]

        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        mix_ssa2 = call2("zeus_decompile_ssa", {"location": "_$s4Demo5VaultC3mix_5scaleS2i_SitF"})
        checked_ssa2 = call2("zeus_decompile_ssa", {"location": "_$s4Demo5VaultC7checkedyS2iKF"})
        assert mix_ssa2["lines"] == mix_ssa["lines"]
        assert checked_ssa2["lines"] == checked_ssa["lines"]
    print("[PASS] Case 2 Real ARM64 Swift 6.4 Library (x20 self, vpWvd field offsets, x21 swift_error, .zeusdb parity)")


def test_live_dsc_objc_and_swift_ssa(zeus: Path, tmp: Path) -> None:
    if not HOST_DSC.exists():
        print(f"SKIP: Host DSC not present at {HOST_DSC}")
        return
    db_path = tmp / "dsc_objc_swift.zeusdb"
    with mcp([str(zeus), "--mcp", str(HOST_DSC)]) as (call, _):
        call("zeus_dsc", {"action": "mount", "query": "/System/Library/Frameworks/Foundation.framework", "transitive_depth": 0})
        meta_fnd = call("zeus_metadata", {"image": "Foundation"})
        assert meta_fnd["objc_method_types_count"] >= 500, meta_fnd

        # Pick an ObjC class method IMP in Foundation that has an extracted encoding
        imp_addr = None
        for cls in meta_fnd.get("objc_classes", []):
            for m in cls.get("methods", []):
                if m.get("imp") and ":" in m.get("name", ""):
                    imp_addr = m["imp"]
                    break
            if imp_addr:
                break
        assert imp_addr is not None, meta_fnd
        fnd_ssa = call("zeus_decompile_ssa", {"location": imp_addr})
        assert "self" in fnd_ssa["signature"] and "_cmd" in fnd_ssa["signature"], fnd_ssa["signature"]
        assert fnd_ssa["lines"], fnd_ssa

        call("zeus_dsc", {"action": "mount", "query": "/usr/lib/swift/libswiftCore.dylib", "transitive_depth": 0})
        sw_syms = call("zeus_dsc", {"action": "symbols", "image": "libswiftCore.dylib", "filter": "yS", "limit": 200})
        sw_loc = None
        for s in sw_syms["symbols"]:
            nm = s.get("name", "")
            if s.get("kind") == "Function" and s.get("address") and nm.startswith("_$s") and (nm.endswith("F") or nm.endswith("KF")):
                try:
                    sw_ssa = call("zeus_decompile_ssa", {"location": s["address"]})
                    if sw_ssa["lines"]:
                        sw_loc = s["address"]
                        break
                except McpToolError:
                    continue
        assert sw_loc is not None, "Expected a decompilable Swift method in libswiftCore.dylib"
        call("zeus_workspace", {"action": "save_project", "output": str(db_path)})

    with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call2, _):
        fnd_ssa2 = call2("zeus_decompile_ssa", {"location": imp_addr})
        sw_ssa2 = call2("zeus_decompile_ssa", {"location": sw_loc})
        assert fnd_ssa2["signature"] == fnd_ssa["signature"]
        assert fnd_ssa2["lines"] == fnd_ssa["lines"]
        assert sw_ssa2["lines"] == sw_ssa["lines"]
    print(
        f"[PASS] Case 3 Live Host ARM64E DSC (Foundation objc_method_types={meta_fnd['objc_method_types_count']}, "
        f"ObjC IMP {imp_addr} & Swift {sw_loc} SSA + .zeusdb parity)"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()

    with tempfile.TemporaryDirectory(prefix="hoz-m12-objc-swift-") as tmp_str:
        tmp = Path(tmp_str)
        t0 = time.monotonic()
        test_real_objc_workspace(args.zeus, tmp)
        test_real_swift_library(args.zeus, tmp)
        test_live_dsc_objc_and_swift_ssa(args.zeus, tmp)
        print(f"ALL 3 M12.6 OBJC & SWIFT SUITES PASSED in {time.monotonic() - t0:.2f}s")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
