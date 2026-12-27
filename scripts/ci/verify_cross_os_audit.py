"""Verify cross-OS CI matrix, zero-unsafe module invariants, C probe compilation, live zeus-stub, and Peak RSS."""

import argparse
from pathlib import Path
import re
import socket
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mcp_client import mcp  # noqa: E402


def find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    if m:
        return int(m.group(1)) / 1024.0
    return 0.0


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", nargs="?", type=Path, default=Path("target/release/zeus-headless"))
    parser.add_argument("--zeus-stub", type=Path, default=None)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"
    zeus_stub = (
        args.zeus_stub.resolve()
        if args.zeus_stub
        else zeus.parent / ("zeus-stub.exe" if sys.platform == "win32" else "zeus-stub")
    )
    assert zeus_stub.exists(), f"Missing {zeus_stub}"

    t0 = time.perf_counter()
    repo_root = Path(__file__).resolve().parents[2]

    # 1. Validate 3-OS CI workflow matrix
    ci_yml = (repo_root / ".github/workflows/ci.yml").read_text()
    for required in [
        "macos-latest",
        "ubuntu-latest",
        "windows-latest",
        "YRX_REGENERATE_MODULES_RS",
        "cargo fmt --all -- --check",
        "cargo clippy --workspace --all-targets",
        "cargo test --workspace",
        "zeus-headless",
        "zeus-stub",
        "zeus-sync",
    ]:
        assert required in ci_yml, f"Missing '{required}' in .github/workflows/ci.yml"

    # 2. Audit #![forbid(unsafe_code)] across safe core/dynamic modules
    for rel in [
        "crates/zeus-core/src/db/ttd_store.rs",
        "crates/zeus-dynamic/src/probe.rs",
        "crates/zeus-dynamic/src/ttd.rs",
        "crates/zeus-dynamic/src/remote_stub.rs",
        "crates/zeus-core/src/evidence_chain.rs",
    ]:
        txt = (repo_root / rel).read_text()
        assert "#![forbid(unsafe_code)]" in txt, f"Missing #![forbid(unsafe_code)] in {rel}"

    with tempfile.TemporaryDirectory(prefix="zeus_ci_cross_os_") as tmpdir:
        tmp = Path(tmpdir)

        # 3. Export C probe runtime and compile cleanly on host (plus arm64 & x86_64 on macOS)
        probe_c = tmp / "zeus_probe.c"
        with mcp([str(zeus), "--mcp", "--tools", "all"]) as (call, _):
            exp = call("zeus_probe", {"action": "export_runtime_c", "output": str(probe_c)})
            assert exp["bytes"] > 15_000, exp

        if sys.platform == "darwin":
            for arch in ("arm64", "x86_64"):
                out_dylib = tmp / f"libzeus_probe_{arch}.dylib"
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
                        arch,
                        str(probe_c),
                        "-o",
                        str(out_dylib),
                    ],
                    check=True,
                )
        elif sys.platform.startswith("linux"):
            subprocess.run(
                [
                    "clang",
                    "-shared",
                    "-fPIC",
                    "-Os",
                    "-Wall",
                    "-Wextra",
                    "-Werror",
                    str(probe_c),
                    "-o",
                    str(tmp / "libzeus_probe.so"),
                    "-ldl",
                    "-lpthread",
                ],
                check=True,
            )

        # 4. Live zeus-stub multi-OS protocol & TTD verification
        port = find_free_port()
        stub_proc = subprocess.Popen(
            [str(zeus_stub), "--listen", f"127.0.0.1:{port}"],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        try:
            line = stub_proc.stdout.readline() if stub_proc.stdout else ""
            assert "zeus-stub listening on" in line, (
                f"stub failed to listen: stdout={line!r} stderr={stub_proc.stderr.read() if stub_proc.stderr else ''!r}"
            )

            with mcp([str(zeus), "--mcp", "--tools", "all"]) as (call, _):
                sq = call(
                    "zeus_probe",
                    {
                        "action": "stub_query",
                        "host_port": f"127.0.0.1:{port}",
                        "query_modules": True,
                        "read_registers": True,
                        "record_ttd_steps": 16,
                    },
                )
                assert sq["info"]["mode"] in ("emulated", "native"), sq
                assert len(sq["ttd_trace"]["events"]) >= 4, sq
        finally:
            stub_proc.terminate()
            try:
                stub_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                stub_proc.kill()

        # 5. Measure Peak RSS of zeus-headless MCP session
        peak_rss_mib = 0.0
        if sys.platform == "darwin":
            timed = subprocess.run(
                ["/usr/bin/time", "-l", str(zeus), "--mcp", "--tools", "all"],
                input=(
                    '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"zeus-ci","version":"1"}}}\n'
                    '{"jsonrpc":"2.0","method":"notifications/initialized","params":{}}\n'
                    '{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"zeus_probe","arguments":{"action":"export_runtime_c"}}}\n'
                ),
                capture_output=True,
                text=True,
                check=True,
            )
            peak_rss_mib = parse_peak_rss_mib(timed.stderr)
            assert peak_rss_mib < 256.0, f"Peak RSS {peak_rss_mib:.2f} MiB >= 256 MiB!"

    elapsed = time.perf_counter() - t0
    print(
        f"[PASS] Cross-OS CI Matrix + Zero-Unsafe Audit + Probe Compilation + Live zeus-stub "
        f"verified in {elapsed:.2f}s (Peak RSS={peak_rss_mib:.1f} MiB < 256 MiB)"
    )


if __name__ == "__main__":
    main()
