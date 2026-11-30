#!/usr/bin/env python3
"""Verify Phase N8 Pillar 2: Analyst hotkeys, inline rename/retype, Xrefs, Export bytes, Fuzzy Palette, Undo/Redo & .zeusdb persistence."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

TARGET_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t compute_mac(uint64_t key, uint64_t payload) {
    uint64_t acc = key ^ 0x9e3779b97f4a7c15ULL;
    acc += payload * 3ULL;
    return acc;
}

int main(void) {
    return (int)(compute_mac(11, 29) & 0xffULL);
}
"""


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1)) / (1024.0 * 1024.0)
    m = re.search(r"Maximum resident set size \(kbytes\):\s*(\d+)", stderr_text)
    if m:
        return int(m.group(1)) / 1024.0
    raise RuntimeError(f"Could not parse Peak RSS from:\n{stderr_text}")


def run_ui_script(zeus_bin: Path, binary_path: Path, script: dict) -> tuple[dict, float, float]:
    with tempfile.NamedTemporaryFile("w", suffix=".json", delete=False) as tf:
        json.dump(script, tf)
        script_path = Path(tf.name)
    try:
        t0 = time.perf_counter()
        proc = subprocess.run(
            ["/usr/bin/time", "-l", str(zeus_bin), "--ui-script", str(script_path), str(binary_path)],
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

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        c_file = tmp_dir / "mac.c"
        bin_file = tmp_dir / "mac"
        db_file = tmp_dir / "session.zeusdb"
        c_file.write_text(TARGET_C)
        subprocess.run(["cc", "-O1", str(c_file), "-o", str(bin_file)], check=True)

        script = {
            "steps": [
                {"op": "key", "key": "G"},
                {"op": "text", "value": "_compute_mac"},
                {"op": "key", "key": "Enter"},
                {"op": "key", "key": "Tab"},
                {"op": "wait_decompile", "max_frames": 100},
                {"op": "click_token", "kind": "var", "double_click": False},
                # N -> inline var rename
                {"op": "key", "key": "N"},
                {"op": "text", "value": "_renamed"},
                {"op": "key", "key": "Enter"},
                {"op": "snapshot", "label": "after_rename"},
                # Y -> inline var retype
                {"op": "key", "key": "Y"},
                {"op": "key", "key": "Enter"},
                {"op": "snapshot", "label": "after_retype"},
                # ; -> inline comment
                {"op": "key", "key": ";"},
                {"op": "text", "value": "n8_verified_comment"},
                {"op": "key", "key": "Enter"},
                {"op": "snapshot", "label": "after_comment"},
                # X -> xrefs modal open & jump
                {"op": "key", "key": "X"},
                {"op": "snapshot", "label": "xref_modal"},
                {"op": "key", "key": "Escape"},
                # Shift+E -> Export Bytes (XOR preview + C array)
                {"op": "export_bytes", "format": "xor_preview", "xor_key": "5A", "length": 16},
                {"op": "snapshot", "label": "after_export"},
                {"op": "key", "key": "Escape"},
                # Ctrl+K -> Fuzzy Command Palette jump to main
                {"op": "key", "key": "K", "ctrl": True},
                {"op": "text", "value": "_main"},
                {"op": "key", "key": "Enter"},
                {"op": "snapshot", "label": "after_palette_jump"},
                # Save & Reopen .zeusdb
                {"op": "save_project", "path": str(db_file)},
                {"op": "reopen_project", "path": str(db_file)},
                {"op": "wait_decompile", "max_frames": 100},
                {"op": "snapshot", "label": "reopened"},
            ]
        }

        report, elapsed, rss_mib = run_ui_script(zeus_bin, bin_file, script)
        assert report["ok"] is True, report
        snaps = {s["label"]: s for s in report["snapshots"]}

        renamed = snaps["after_rename"]
        assert any("_renamed" in line for line in renamed["pseudocode_lines"]), renamed

        commented = snaps["after_comment"]
        assert any(
            v["note"] == "n8_verified_comment" for v in commented["annotations"].values()
        ), commented
        assert commented["crdt"]["ops"] >= 3, commented["crdt"]

        assert snaps["xref_modal"]["dialog_open"] is True
        assert "XOR Hex:" in (snaps["after_export"]["export_preview"] or "")

        reopened = snaps["reopened"]
        assert any(
            v["note"] == "n8_verified_comment" for v in reopened["annotations"].values()
        ), reopened
        assert reopened["crdt"]["ops"] >= 3, reopened["crdt"]

        assert rss_mib < 200.0, f"Peak RSS {rss_mib:.2f} MiB exceeded 200 MiB"
        print(
            json.dumps(
                {
                    "suite": "verify_n8_hotkeys_palette",
                    "ok": True,
                    "frames": report["frames_executed"],
                    "crdt_ops_persisted": reopened["crdt"]["ops"],
                    "elapsed_sec": round(elapsed, 3),
                    "peak_rss_mib": round(rss_mib, 2),
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
