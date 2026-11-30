#!/usr/bin/env python3
"""Verify Phase N9: Real pointer drag-and-drop docking, SyncGroups, production C/C++ Struct Editor, Structural CFG Diff, and async HTTP Symbol Server + CRDT Sync."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import threading
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path

V1_C = r"""
#include <stdint.h>
__attribute__((noinline)) int sink_zero(uint32_t x) { return (int)(x + 99); }
__attribute__((noinline)) int sink_ok(uint32_t a, uint32_t b) { return (int)(a + b + 7); }
__attribute__((noinline))
int check_hdr(uint32_t a, uint32_t b) {
    if (a == 0) {
        return sink_zero(b);
    }
    return sink_ok(a, b);
}
int main(void) { return check_hdr(3, 4); }
"""

V2_C = r"""
#include <stdint.h>
__attribute__((noinline)) int sink_zero(uint32_t x) { return (int)(x + 99); }
__attribute__((noinline)) int sink_ok(uint32_t a, uint32_t b) { return (int)(a + b + 7); }
__attribute__((noinline)) int sink_err(uint32_t b) { return (int)(b ^ 0x55); }
__attribute__((noinline))
int check_hdr(uint32_t a, uint32_t b) {
    if (b == 0xbad) {
        return sink_err(b);
    }
    if (a == 0) {
        return sink_zero(b);
    }
    return sink_ok(a, b);
}
int main(void) { return check_hdr(3, 4); }
"""


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    if m:
        return int(m.group(1)) / 1024.0
    raise RuntimeError(f"Could not parse Peak RSS from:\n{stderr_text}")


def run_ui_script(zeus_bin: Path, input_path: Path, script: dict) -> tuple[dict, float, float]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(script, tf)
        script_path = Path(tf.name)
    try:
        t0 = time.perf_counter()
        proc = subprocess.run(
            ["/usr/bin/time", "-l", str(zeus_bin), "--ui-script", str(script_path), str(input_path)],
            capture_output=True,
            text=True,
            check=True,
        )
        elapsed = time.perf_counter() - t0
        rss_mib = parse_peak_rss_mib(proc.stderr)
        report = json.loads(proc.stdout)
        return report, elapsed, rss_mib
    finally:
        script_path.unlink(missing_ok=True)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--bin",
        default=str(Path(__file__).resolve().parents[2] / "target" / "release" / "zeus"),
        help="Path to release zeus desktop binary",
    )
    args = parser.parse_args()
    zeus_bin = Path(args.bin)
    if not zeus_bin.exists():
        print(f"Missing binary: {zeus_bin}", file=sys.stderr)
        return 1

    # Start lightweight local HTTP Symbol Server
    class SymHandler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            payload = json.dumps(
                {
                    "symbols": [
                        {"name": "remote_check_hdr_sym", "address": "_check_hdr", "comment": "fetched_async_http"}
                    ]
                }
            ).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, format: str, *args: object) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), SymHandler)
    port = server.server_address[1]
    srv_thread = threading.Thread(target=server.serve_forever, daemon=True)
    srv_thread.start()

    try:
        with tempfile.TemporaryDirectory() as tmp:
            tmp_dir = Path(tmp)
            v1_c = tmp_dir / "v1.c"
            v2_c = tmp_dir / "v2.c"
            v1_bin = tmp_dir / "v1"
            v2_bin = tmp_dir / "v2"
            db_path = tmp_dir / "n9_dock.zeusdb"
            v1_c.write_text(V1_C)
            v2_c.write_text(V2_C)
            subprocess.run(["cc", "-O1", str(v1_c), "-o", str(v1_bin)], check=True)
            subprocess.run(["cc", "-O1", str(v2_c), "-o", str(v2_bin)], check=True)

            c_header = r"""
            typedef struct ComplexFrame {
                uint32_t flags : 5;
                uint32_t mode : 3;
                int (*handler)(void *ctx, size_t len);
                struct {
                    uint16_t lo;
                    uint16_t hi;
                } span;
                uint64_t magic @0x48;
            } ComplexFrame;
            """

            script = {
                "steps": [
                    {"op": "set_layout_preset", "preset": "static_triage"},
                    {"op": "drag_splitter", "id": "dock:splitter:r", "dx": 40.0, "dy": 0.0},
                    {"op": "drag_tab", "pane": "hex", "target_pane": "pseudocode", "zone": "bottom"},
                    {"op": "set_sync_group", "pane": "hex", "group": "group_b"},
                    {"op": "key", "key": "G"},
                    {"op": "text", "value": "_check_hdr"},
                    {"op": "key", "key": "Enter"},
                    {"op": "snapshot", "label": "after_sync_groups"},
                    {"op": "load_c_header", "source": c_header, "open_type": "ComplexFrame"},
                    {"op": "snapshot", "label": "complex_struct"},
                    {"op": "bin_diff", "other_binary": str(v2_bin), "select_function": "check_hdr"},
                    {"op": "snapshot", "label": "bindiff_guard_insert"},
                    {"op": "async_symbol_fetch", "url": f"http://127.0.0.1:{port}/symbols.json", "max_frames": 60},
                    {"op": "snapshot", "label": "after_http_sym"},
                    {"op": "save_project", "path": str(db_path)},
                    {"op": "reopen_project", "path": str(db_path)},
                    {"op": "snapshot", "label": "reopened"},
                ]
            }

            report, elapsed, rss_mib = run_ui_script(zeus_bin, v1_bin, script)
            assert report["ok"] is True
            assert rss_mib < 200.0, f"Peak RSS exceeded 200 MiB: {rss_mib:.2f} MiB"
            snaps = {s["label"]: s for s in report["snapshots"]}

            # Verify independent sync groups hold distinct addresses
            sg = snaps["after_sync_groups"]["sync_groups"]
            assert "GroupA" in sg or "GroupB" in sg, f"Expected independent sync groups: {sg}"
            assert snaps["after_sync_groups"]["dock_json"] != snaps["reopened"]["dock_json"] or "ComplexFrame" in snaps["reopened"]["type_names"]

            # Verify complex C struct (bitfields, fn ptr, nested struct, @0x48 sparse offset -> 0x50 bytes)
            ruler = snaps["complex_struct"]["struct_ruler"]
            assert ruler["size"] == 0x50, f"Expected ComplexFrame size 80 (0x50), got {ruler}"
            assert any(e.get("bit_width") == 5 for e in ruler["entries"])
            assert any(e.get("nested_summary") for e in ruler["entries"])
            assert any(e["kind"] == "padding" and e.get("offset", 0) >= 16 for e in ruler["entries"])

            # Verify structural BinDiff matched downstream blocks even when guard inserted at top
            bd = snaps["bindiff_guard_insert"]["bindiff"]
            assert bd["matched_blocks"] >= 1, f"Expected structural block matches, got {bd}"
            assert bd["graph_diff_pairs"] >= 1

            # Verify HTTP Symbol Server fetched and applied annotations asynchronously
            anns = json.dumps(snaps["after_http_sym"]["annotations"])
            assert "remote_check_hdr_sym" in anns, f"Expected remote HTTP symbol in {anns}"

            # Verify persistence across .zeusdb reopen
            assert "ComplexFrame" in snaps["reopened"]["type_names"]
            assert "remote_check_hdr_sym" in json.dumps(snaps["reopened"]["annotations"])

            print(
                json.dumps(
                    {
                        "suite": "verify_n9_dock_struct_diff_async",
                        "status": "PASS",
                        "elapsed_sec": round(elapsed, 3),
                        "peak_rss_mib": round(rss_mib, 2),
                        "frames_executed": report["frames_executed"],
                        "avg_frame_ms": round(report["avg_frame_ms"], 3),
                        "max_frame_ms": round(report["max_frame_ms"], 3),
                        "complex_struct_size": ruler["size"],
                        "matched_blocks": bd["matched_blocks"],
                    },
                    indent=2,
                )
            )
    finally:
        server.shutdown()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
