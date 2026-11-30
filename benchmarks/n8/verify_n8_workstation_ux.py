#!/usr/bin/env python3
"""Verify Phase N8 Pillar 4: End-to-End Pro Workstation Session & < 200 MiB Peak RSS Proof."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

WORKSTATION_C = r"""
#include <stdint.h>

struct Packet {
    uint32_t kind;
    uint32_t length;
    uint64_t checksum;
};

__attribute__((noinline))
uint64_t verify_packet(struct Packet *pkt, uint64_t seed) {
    uint64_t sum = seed ^ pkt->kind;
    for (uint32_t i = 0; i < pkt->length; ++i) {
        sum = (sum * 131ULL) + i;
    }
    return sum ^ pkt->checksum;
}

int main(void) {
    struct Packet p = { 2, 5, 0x12345678ULL };
    return (int)(verify_packet(&p, 17) & 0x7fULL);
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
        c_file = tmp_dir / "workstation.c"
        bin_file = tmp_dir / "workstation"
        db_file = tmp_dir / "pro_workstation.zeusdb"
        c_file.write_text(WORKSTATION_C)
        subprocess.run(["cc", "-O1", str(c_file), "-o", str(bin_file)], check=True)

        # Full end-to-end analyst flow:
        # G -> jump verify_packet -> Tab (Pseudocode) -> click Var token -> N (rename) ->
        # Y (retype) -> X (Xrefs) -> Space (CFG/Linear) -> inline struct edit ->
        # CRDT conflict diff -> save/reopen .zeusdb
        script = {
            "steps": [
                {"op": "key", "key": "G"},
                {"op": "text", "value": "_verify_packet"},
                {"op": "key", "key": "Enter"},
                {"op": "key", "key": "Tab"},
                {"op": "wait_decompile", "max_frames": 100},
                {"op": "click_token", "kind": "var", "double_click": False},
                {"op": "snapshot", "label": "token_selected"},
                {"op": "key", "key": "N"},
                {"op": "text", "value": "_n8"},
                {"op": "key", "key": "Enter"},
                {"op": "key", "key": "Y"},
                {"op": "key", "key": "Enter"},
                {"op": "key", "key": "X"},
                {"op": "snapshot", "label": "xref_open"},
                {"op": "key", "key": "Escape"},
                {"op": "key", "key": "Tab"},
                {"op": "key", "key": "Space"},
                {"op": "snapshot", "label": "space_toggled"},
                {"op": "set_layout_preset", "preset": "decompiler_focus"},
                {
                    "op": "struct_editor",
                    "name": "Packet",
                    "packed": False,
                    "fields": [
                        {"name": "kind", "type": "uint32_t", "array_len": 1},
                        {"name": "length", "type": "uint32_t", "array_len": 1},
                        {"name": "checksum", "type": "uint64_t", "array_len": 1},
                    ],
                    "apply": True,
                },
                {
                    "op": "crdt_conflict_demo",
                    "base_name": "verify_packet_base",
                    "local_name": "verify_packet_local",
                    "remote_name": "verify_packet_remote",
                    "strategy": "keep_local",
                },
                {"op": "save_project", "path": str(db_file)},
                {"op": "reopen_project", "path": str(db_file)},
                {"op": "wait_decompile", "max_frames": 100},
                {"op": "snapshot", "label": "final_reopened"},
            ]
        }

        report, elapsed, rss_mib = run_ui_script(zeus_bin, bin_file, script)
        assert report["ok"] is True, report
        snaps = {s["label"]: s for s in report["snapshots"]}

        assert snaps["token_selected"]["highlighted_occurrences"] >= 1
        assert snaps["xref_open"]["dialog_open"] is True
        assert snaps["space_toggled"]["view"] in ("Disassembly", "Flow")
        reopened = snaps["final_reopened"]
        assert reopened["dock_enabled"] is True
        assert reopened["dock_preset"] == "DecompilerFocus"
        assert "Packet" in reopened["type_names"]
        assert reopened["crdt"]["conflicts"] == 0
        assert rss_mib < 200.0, f"Peak RSS {rss_mib:.2f} MiB exceeded 200 MiB"

        print(
            json.dumps(
                {
                    "suite": "verify_n8_workstation_ux",
                    "ok": True,
                    "frames": report["frames_executed"],
                    "elapsed_sec": round(elapsed, 3),
                    "peak_rss_mib": round(rss_mib, 2),
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
