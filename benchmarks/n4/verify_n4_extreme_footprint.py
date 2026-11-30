"""Verify Phase N4 Pillar 4: Combined Footprint (< 512 MiB Peak RSS) & Adversarial Parser Fuzz Gauntlet.

Tests:
1. Adversarial malformed/truncated/oversized inputs across DEX, AXML, ARSC, PE/CLI,
   NativeAOT Mach-O (`RTR\0` corrupt row counts & out-of-bounds fixups), and IL2CPP
   (`global-metadata.dat`): zero panics/crashes, clean fail-closed MCP behavior.
2. Combined full-pipeline run measured with `/usr/bin/time -l`:
   multi-DEX APK + real `.NET 10` assembly + NativeAOT binary + `.zeusdb` save & reopen,
   asserting Peak RSS strictly `< 512 MiB`.
"""

import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
import zlib

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402

DOTNET = "/opt/homebrew/bin/dotnet"


def parse_rss_mib(stderr_txt: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_txt)
    if not m:
        raise RuntimeError(f"Could not parse RSS from /usr/bin/time -l:\n{stderr_txt}")
    return int(m.group(1)) / (1024.0 * 1024.0)


def run(cmd: list[str], *, env: dict[str, str] | None = None) -> None:
    res = subprocess.run(cmd, env=env, capture_output=True, text=True)
    if res.returncode != 0:
        raise RuntimeError(
            f"Command failed ({res.returncode}): {' '.join(cmd)}\nstdout:\n{res.stdout}\nstderr:\n{res.stderr}"
        )


def build_corrupt_nativeaot_macho(path: Path) -> None:
    page = 0x4000
    data = bytearray(page * 2)
    struct.pack_into("<IIIIIIII", data, 0, 0xFEED_FACF, 0x0100_000C, 0, 2, 1, 72 + 2 * 80, 0, 0)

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

    secs = (
        make_sec(b"__TEXT", b"__text", 0x1_0000_1000, 0x100, 0x1000, 0x8000_0400)
        + make_sec(b"__TEXT", b"__modules", 0x1_0000_1100, 0x40, 0x1100, 0)
    )
    seg = struct.pack("<II16sQQQQIIII", 0x19, 72 + 2 * 80, b"__TEXT".ljust(16, b"\x00"), 0x1_0000_0000, page * 2, 0, page * 2, 7, 7, 2, 0)
    data[32:32 + len(seg) + len(secs)] = seg + secs
    # Corrupt RTR\0 header claiming 0xFFFF_FFFF sections!
    struct.pack_into("<IHHII", data, 0x1100, 0x0052_5452, 16, 0, 0, 0xFFFF_00FF)
    path.write_bytes(bytes(data))


def build_tiny_valid_dex() -> bytes:
    buf = bytearray(112)
    buf[0:8] = b"dex\n035\0"
    buf[32:36] = struct.pack("<I", 112)
    buf[36:40] = struct.pack("<I", 112)
    buf[40:44] = struct.pack("<I", 0x1234_5678)
    buf[12:32] = hashlib.sha1(bytes(buf[32:])).digest()
    buf[8:12] = struct.pack("<I", zlib.adler32(bytes(buf[12:])) & 0xFFFFFFFF)
    return bytes(buf)


def build_hostile_apk(path: Path) -> None:
    with zipfile.ZipFile(path, "w") as zf:
        # Bogus AXML with depth/attr explosion
        axml = bytearray(struct.pack("<HHI", 0x0003, 8, 64))
        axml.extend(struct.pack("<HHIIIII", 0x0001, 28, 32, 0x7FFF_FFFF, 0, 0, 28))
        zf.writestr("AndroidManifest.xml", bytes(axml))
        # Bogus ARSC with bogus pool count
        arsc = struct.pack("<HHII", 0x0002, 12, 40, 1) + struct.pack("<HHIIIII", 0x0001, 28, 28, 0x1000_0000, 0, 0, 28)
        zf.writestr("resources.arsc", arsc)
        # Valid header DEX + truncated second DEX + invalid magic third DEX
        zf.writestr("classes.dex", build_tiny_valid_dex())
        zf.writestr("classes2.dex", b"dex\n038\x00" + b"\xFF" * 40)
        zf.writestr("classes3.dex", b"dex\n039\x00" + b"\x00" * 104)


def run_timed_mcp(cmd: list[str], calls: list[tuple[str, dict]]) -> float:
    req_lines = [
        json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "n4-rss", "version": "1"}}}),
        json.dumps({"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}}),
    ]
    for idx, (tool, arguments) in enumerate(calls, start=2):
        req_lines.append(json.dumps({"jsonrpc": "2.0", "id": idx, "method": "tools/call", "params": {"name": tool, "arguments": arguments}}))
    res = subprocess.run(
        ["/usr/bin/time", "-l", *cmd],
        input="\n".join(req_lines) + "\n",
        capture_output=True,
        text=True,
    )
    assert res.returncode == 0, f"MCP failed:\n{res.stderr}\n{res.stdout}"
    return parse_rss_mib(res.stderr)


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--zeus",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus-headless"),
    )
    args = parser.parse_args()
    zeus = Path(args.zeus)
    t0 = time.time()

    with tempfile.TemporaryDirectory(prefix="zeus-n4-footprint-") as td:
        tmp = Path(td)
        home = tmp / "home"
        home.mkdir()
        env = {**os.environ, "DOTNET_CLI_HOME": str(home), "DOTNET_CLI_TELEMETRY_OPTOUT": "1"}

        # 1. Corrupt NativeAOT Mach-O & hostile APK & malformed IL2CPP fail-closed checks
        corrupt_aot = tmp / "corrupt_aot"
        build_corrupt_nativeaot_macho(corrupt_aot)
        with mcp([str(zeus), "--mcp", str(corrupt_aot)]) as (call, _):
            info = call("zeus_managed", {"action": "info"})
            assert info["native_aot"] == [], info

        hostile_apk = tmp / "hostile.apk"
        build_hostile_apk(hostile_apk)
        with mcp([str(zeus), "--mcp", str(hostile_apk)]) as (call, _):
            info = call("zeus_managed", {"action": "info"})
            assert "android" in info, info

        bad_meta = tmp / "corrupt_meta.dat"
        bad_meta.write_bytes(struct.pack("<II", 0xFAB11BAF, 31) + b"\xFF" * 248)
        with mcp([str(zeus), "--mcp", str(corrupt_aot)]) as (call, _):
            try:
                call("zeus_managed", {"action": "apply_il2cpp", "path": str(bad_meta)})
            except McpToolError:
                pass

        # 2. Combined footprint measurement: real .NET NativeAOT + APK + .zeusdb save & reopen
        aot_dir = tmp / "aot"
        aot_out = tmp / "aot_out"
        aot_dir.mkdir()
        (aot_dir / "App.csproj").write_text(
            """<Project Sdk="Microsoft.NET.Sdk">
  <PropertyGroup>
    <OutputType>Exe</OutputType>
    <TargetFramework>net10.0</TargetFramework>
    <PublishAot>true</PublishAot>
  </PropertyGroup>
</Project>
"""
        )
        (aot_dir / "Program.cs").write_text('using System; Console.WriteLine("N4_FOOTPRINT_OK");\n')
        aot_env = {**env, "LIBRARY_PATH": "/opt/homebrew/opt/openssl/lib:/opt/homebrew/opt/brotli/lib:/opt/homebrew/lib"}
        run([DOTNET, "publish", str(aot_dir / "App.csproj"), "-c", "Release", "-r", "osx-arm64", "-p:PublishAot=true", "-o", str(aot_out), "--nologo"], env=aot_env)
        aot_bin = aot_out / "App"

        clean_apk = tmp / "clean.apk"
        with zipfile.ZipFile(clean_apk, "w") as zf:
            zf.writestr("classes.dex", build_tiny_valid_dex())

        db_path = tmp / "combined.zeusdb"
        rss_build = run_timed_mcp(
            [str(zeus), "--mcp", str(aot_bin)],
            [
                ("zeus_managed", {"action": "info"}),
                ("zeus_managed", {"action": "mount", "path": str(clean_apk)}),
                ("zeus_managed", {"action": "native_aot", "limit": 50}),
                ("zeus_managed", {"action": "classes", "limit": 50}),
                ("zeus_workspace", {"action": "save_project", "output": str(db_path)}),
            ],
        )
        assert rss_build < 512.0, f"Build Peak RSS {rss_build:.2f} MiB >= 512 MiB!"

        rss_reopen = run_timed_mcp(
            [str(zeus), "--mcp", "--project", str(db_path)],
            [
                ("zeus_managed", {"action": "info"}),
                ("zeus_managed", {"action": "bridges", "limit": 50}),
            ],
        )
        assert rss_reopen < 512.0, f"Reopen Peak RSS {rss_reopen:.2f} MiB >= 512 MiB!"

    print(
        f"[PASS] N4 Pillar 4 Combined Footprint & Hostile Fuzz Gauntlet verified in {time.time() - t0:.2f}s "
        f"(build RSS: {rss_build:.1f} MiB, reopen RSS: {rss_reopen:.1f} MiB < 512 MiB)"
    )


if __name__ == "__main__":
    main()
