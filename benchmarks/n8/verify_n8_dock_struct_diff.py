#!/usr/bin/env python3
"""Verify Phase N8 Pillar 3: Dockable split-tree presets, Inline Struct Editor, CRDT 3-way conflict diff & BinDiff viewer."""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

V1_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t process_packet(uint64_t tag, uint64_t val) {
    return (tag << 8) + val;
}

int main(void) {
    return (int)process_packet(3, 9);
}
"""

V2_C = r"""
#include <stdint.h>

__attribute__((noinline))
uint64_t process_packet(uint64_t tag, uint64_t val) {
    uint64_t mixed = (tag << 8) ^ (val * 5ULL);
    return mixed + 17ULL;
}

int main(void) {
    return (int)process_packet(3, 9);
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
        c1 = tmp_dir / "v1.c"
        c2 = tmp_dir / "v2.c"
        b1 = tmp_dir / "v1"
        b2 = tmp_dir / "v2"
        db_file = tmp_dir / "dock_diff.zeusdb"
        c1.write_text(V1_C)
        c2.write_text(V2_C)
        subprocess.run(["cc", "-O1", str(c1), "-o", str(b1)], check=True)
        subprocess.run(["cc", "-O1", str(c2), "-o", str(b2)], check=True)

        script = {
            "steps": [
                {"op": "set_layout_preset", "preset": "static_triage"},
                {"op": "snapshot", "label": "preset_triage"},
                {"op": "set_layout_preset", "preset": "live_debug_ttd"},
                {"op": "snapshot", "label": "preset_debug"},
                {"op": "set_layout_preset", "preset": "multiplayer_review"},
                {"op": "snapshot", "label": "preset_multiplayer"},
                {"op": "set_layout_preset", "preset": "decompiler_focus"},
                {"op": "dock_split", "axis": "vertical", "pane": "hex"},
                {"op": "dock_resize", "ratio": 0.38},
                {"op": "snapshot", "label": "preset_decompiler_custom"},
                {
                    "op": "struct_editor",
                    "name": "TelemetryFrame",
                    "packed": False,
                    "fields": [
                        {"name": "kind", "type": "uint8_t", "array_len": 1},
                        {"name": "word", "type": "uint64_t", "array_len": 1},
                    ],
                    "split_index": 1,
                    "apply": True,
                },
                {"op": "snapshot", "label": "after_struct_edit"},
                {
                    "op": "crdt_conflict_demo",
                    "base_name": "proc_base",
                    "local_name": "proc_local",
                    "remote_name": "proc_remote",
                    "strategy": "edit_merged",
                    "merged_text": "proc_consensus_v2",
                },
                {"op": "snapshot", "label": "after_crdt_resolve"},
                {"op": "bin_diff", "other_binary": str(b2), "select_function": "process_packet"},
                {"op": "snapshot", "label": "after_bindiff"},
                {"op": "save_project", "path": str(db_file)},
                {"op": "reopen_project", "path": str(db_file)},
                {"op": "snapshot", "label": "reopened"},
            ]
        }

        report, elapsed, rss_mib = run_ui_script(zeus_bin, b1, script)
        assert report["ok"] is True, report
        snaps = {s["label"]: s for s in report["snapshots"]}

        assert snaps["preset_triage"]["dock_preset"] == "StaticTriage"
        assert snaps["preset_debug"]["dock_preset"] == "LiveDebugTtd"
        assert snaps["preset_multiplayer"]["dock_preset"] == "MultiplayerReview"
        custom = snaps["preset_decompiler_custom"]
        assert custom["dock_enabled"] is True
        assert custom["dock_preset"] == "DecompilerFocus"

        st = snaps["after_struct_edit"]
        assert "TelemetryFrame" in st["type_names"], st["type_names"]
        ruler = st["struct_ruler"]
        assert ruler is not None and ruler["size"] == 12, ruler
        assert any(e["kind"] == "padding" and e["size"] == 3 for e in ruler["entries"]), ruler

        crdt = snaps["after_crdt_resolve"]["crdt"]
        assert crdt["conflicts"] == 0, crdt
        assert crdt["resolved_conflicts"] >= 1, crdt
        assert any(
            v["label"] == "proc_consensus_v2"
            for v in snaps["after_crdt_resolve"]["annotations"].values()
        )

        bd = snaps["after_bindiff"]["bindiff"]
        assert bd["modified"] >= 1, bd
        assert bd["block_diff_count"] >= 1, bd
        assert any(p["op"] in ("~", "+", "-") for p in bd["pseudocode_diff"]), bd

        reopened = snaps["reopened"]
        assert reopened["dock_enabled"] is True
        assert reopened["dock_preset"] == "DecompilerFocus"
        assert "TelemetryFrame" in reopened["type_names"]
        assert any(
            v["label"] == "proc_consensus_v2" for v in reopened["annotations"].values()
        )

        assert rss_mib < 200.0, f"Peak RSS {rss_mib:.2f} MiB exceeded 200 MiB"
        print(
            json.dumps(
                {
                    "suite": "verify_n8_dock_struct_diff",
                    "ok": True,
                    "frames": report["frames_executed"],
                    "struct_size_bytes": ruler["size"],
                    "bindiff_modified": bd["modified"],
                    "elapsed_sec": round(elapsed, 3),
                    "peak_rss_mib": round(rss_mib, 2),
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
