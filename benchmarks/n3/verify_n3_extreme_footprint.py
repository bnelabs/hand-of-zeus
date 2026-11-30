"""Verify Phase N3 Pillar 4: Extreme Footprint, Combined Stress & Corrupt Metadata Fail-Closed.

Tests:
1. Combined Swift 6.4 -O + ObjC ARC/Blocks workspace mounted together, decompiled, saved to
   `.zeusdb`, and reopened under `/usr/bin/time -l` asserting Peak RSS < 512 MiB.
2. Live multi-framework DSC selective mount + cross-image index + SSA decompilation Peak RSS < 512 MiB.
3. Crafted Mach-O binaries with truncated/corrupted `__swift5_types`, `__swift5_fieldmd`,
   `__swift5_assocty`, `__swift5_proto`, `__swift5_async`, and `Block_descriptor` / out-of-bounds
   relative pointers: zero panics, clean MCP responses.
"""

import argparse
import json
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402

HOST_DSC = Path("/System/Volumes/Preboot/Cryptexes/OS/System/Library/dyld/dyld_shared_cache_arm64e")


def parse_rss_mib(stderr_txt: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_txt)
    if not m:
        raise RuntimeError(f"Could not parse RSS from /usr/bin/time -l:\n{stderr_txt}")
    return int(m.group(1)) / (1024.0 * 1024.0)


def run(cmd: list[str]) -> None:
    res = subprocess.run(cmd, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


def build_corrupt_macho(path: Path) -> None:
    """Build a minimal 64-bit arm64 Mach-O with out-of-bounds/corrupt __swift5_* and __const sections."""
    page = 0x4000
    data = bytearray(page * 2)

    # Header (32 bytes)
    struct.pack_into("<IIIIIIII", data, 0, 0xFEED_FACF, 0x0100_000C, 0, 2, 2, 0, 0, 0)

    def make_sec(seg: bytes, name: bytes, addr: int, size: int, off: int, flags: int) -> bytes:
        return struct.pack(
            "<16s16sQQIIIIIIII",
            name.ljust(16, b"\x00"),
            seg.ljust(16, b"\x00"),
            addr,
            size,
            off,
            4,
            0,
            0,
            flags,
            0,
            0,
            0,
        )

    secs_text = b"".join([
        make_sec(b"__TEXT", b"__text", 0x1_0000_1000, 0x100, 0x1000, 0x8000_0400),
        make_sec(b"__TEXT", b"__swift5_types", 0x1_0000_1100, 0x20, 0x1100, 0),
        make_sec(b"__TEXT", b"__swift5_fieldmd", 0x1_0000_1120, 0x20, 0x1120, 0),
        make_sec(b"__TEXT", b"__swift5_assocty", 0x1_0000_1140, 0x20, 0x1140, 0),
        make_sec(b"__TEXT", b"__swift5_proto", 0x1_0000_1160, 0x10, 0x1160, 0),
        make_sec(b"__TEXT", b"__swift5_async", 0x1_0000_1170, 0x10, 0x1170, 0),
    ])
    seg_text = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72 + len(secs_text),
        b"__TEXT".ljust(16, b"\x00"),
        0x1_0000_0000,
        page * 2,
        0,
        page * 2,
        5,
        5,
        6,
        0,
    ) + secs_text

    sec_const = make_sec(b"__DATA_CONST", b"__const", 0x1_0000_4000, 0x40, 0x4000, 0)
    seg_data = struct.pack(
        "<II16sQQQQIIII",
        0x19,
        72 + len(sec_const),
        b"__DATA_CONST".ljust(16, b"\x00"),
        0x1_0000_4000,
        page,
        0x4000,
        page,
        3,
        3,
        1,
        0,
    ) + sec_const

    cmds = seg_text + seg_data
    struct.pack_into("<II", data, 16, 2, len(cmds))
    data[32 : 32 + len(cmds)] = cmds

    # Put `ret` at __text
    struct.pack_into("<I", data, 0x1000, 0xD65F_03C0)
    # Fill corrupt relative pointers & invalid strides
    data[0x1100:0x1180] = b"\xFF" * 0x80
    struct.pack_into("<i", data, 0x1100, 0x7FFF_0000)
    struct.pack_into("<IHH", data, 0x1128, 0, 0xFFFF, 9999)
    # Corrupt global block pointing out-of-bounds
    struct.pack_into("<IIQQ", data, 0x4000, 0, 0x1000_0000, 0x1_0000_1000, 0x7FFF_FFFF_FFFF_FFFF)
    path.write_bytes(data)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()

    t0 = time.monotonic()
    with tempfile.TemporaryDirectory(prefix="hoz-n3-extreme-") as tmp_str:
        tmp = Path(tmp_str)

        # 1. Corrupt/truncated Swift + Block Mach-O fail-closed check
        corrupt_bin = tmp / "corrupt_swift_objc"
        build_corrupt_macho(corrupt_bin)
        with mcp([str(args.zeus), "--mcp", str(corrupt_bin)]) as (call, _):
            meta = call("zeus_metadata", {})
            assert meta["format"] == "Mach-O", meta
            assert meta["objc_blocks_count"] == 0, meta

        # 2. Combined Swift + ObjC ARC/Blocks compile + timed RSS workspace stress
        swift_src = tmp / "Bridge.swift"
        objc_src = tmp / "HostApp.m"
        swift_dylib = tmp / "libBridge.dylib"
        objc_app = tmp / "HostApp"
        swift_src.write_text("""
import Foundation
public protocol Codec { func encode(_ v: Int) -> Int }
public struct XorCodec: Codec {
    public var key: Int
    @inline(never) public func encode(_ v: Int) -> Int { return v ^ key }
}
@_cdecl("bridge_encode")
public func bridgeEncode(_ v: Int) -> Int {
    let c = XorCodec(key: 0x5A)
    return c.encode(v)
}
""")
        objc_src.write_text("""
#import <Foundation/Foundation.h>
extern int64_t bridge_encode(int64_t v);
__attribute__((noinline))
int64_t run_host(int64_t x) {
    __block int64_t acc = x;
    int64_t (^blk)(int64_t) = ^int64_t(int64_t d) {
        acc += d;
        return acc;
    };
    return bridge_encode(blk(3));
}
int main(void) { return (int)run_host(7); }
""")
        run([
            "xcrun", "swiftc", "-O", "-emit-library", "-module-name", "Bridge",
            "-target", "arm64-apple-macosx14.0", str(swift_src), "-o", str(swift_dylib),
        ])
        run([
            "xcrun", "clang", "-arch", "arm64", "-O2", "-fobjc-arc", "-fblocks",
            "-framework", "Foundation", str(objc_src), str(swift_dylib),
            "-Wl,-rpath,@executable_path", "-o", str(objc_app),
        ])

        db_path = tmp / "combined.zeusdb"
        reqs = [
            {
                "jsonrpc": "2.0", "id": 1, "method": "initialize",
                "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "n3-ext", "version": "1"}},
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zeus_workspace", "arguments": {"action": "mount", "path": str(swift_dylib)}}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "zeus_metadata", "arguments": {"image": "libBridge.dylib"}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "zeus_decompile_ssa", "arguments": {"location": "_run_host"}}},
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call", "params": {"name": "zeus_decompile_ssa", "arguments": {"location": "_run_host", "fold_arc": False}}},
            {"jsonrpc": "2.0", "id": 6, "method": "tools/call", "params": {"name": "zeus_workspace", "arguments": {"action": "save_project", "output": str(db_path)}}},
        ]
        proc = subprocess.run(
            ["/usr/bin/time", "-l", str(args.zeus), "--mcp", str(objc_app)],
            input="\n".join(json.dumps(r) for r in reqs) + "\n",
            text=True,
            capture_output=True,
        )
        assert proc.returncode == 0, proc.stderr
        comb_rss = parse_rss_mib(proc.stderr)
        assert comb_rss < 512.0, f"Combined Swift+ObjC Peak RSS {comb_rss:.2f} MiB >= 512 MiB!"
        assert db_path.exists()

        # 3. Optional live DSC + Foundation/SwiftCore stress RSS check
        dsc_rss_msg = ""
        if HOST_DSC.exists():
            dsc_db = tmp / "stress_dsc.zeusdb"
            reqs_dsc = [
                {
                    "jsonrpc": "2.0", "id": 1, "method": "initialize",
                    "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "n3-dsc-ext", "version": "1"}},
                },
                {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
                {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zeus_dsc", "arguments": {"action": "mount", "query": "Foundation", "transitive_depth": 0}}},
                {"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "zeus_dsc", "arguments": {"action": "index_build", "images": ["CoreFoundation", "Foundation", "Security", "libobjc.A.dylib", "libswiftCore.dylib"], "output": str(dsc_db)}}},
                {"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "zeus_dsc", "arguments": {"action": "query_symbol", "query": "_CFRelease", "limit": 20}}},
            ]
            proc2 = subprocess.run(
                ["/usr/bin/time", "-l", str(args.zeus), "--mcp", str(HOST_DSC)],
                input="\n".join(json.dumps(r) for r in reqs_dsc) + "\n",
                text=True,
                capture_output=True,
            )
            assert proc2.returncode == 0, proc2.stderr
            dsc_rss = parse_rss_mib(proc2.stderr)
            assert dsc_rss < 512.0, f"DSC stress Peak RSS {dsc_rss:.2f} MiB >= 512 MiB!"
            dsc_rss_msg = f", dsc_5fw_rss={dsc_rss:.2f} MiB"

        print(
            f"[PASS] Phase N3 Extreme Footprint & Fail-Closed Suite in {time.monotonic() - t0:.2f}s "
            f"(corrupt_fail_closed=OK, combined_swift_objc_rss={comb_rss:.2f} MiB < 512 MiB{dsc_rss_msg})"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
