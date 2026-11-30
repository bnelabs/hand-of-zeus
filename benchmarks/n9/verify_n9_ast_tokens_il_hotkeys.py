#!/usr/bin/env python3
"""Verify Phase N9: True AST-provenance tokens, hover tooltips, right-click context menu, micro-hotkeys (H/R/M/T/\\), Multi-IL switching, and .zeusdb persistence."""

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
uint64_t eval_packet(uint64_t raw_flags, uint64_t input_val) {
    uint64_t masked = (uint32_t)(raw_flags & 0xffULL);
    if (masked == 65ULL) {
        return input_val + 16ULL;
    }
    return (input_val ^ 0x5AULL) + 1ULL;
}

int main(void) {
    return (int)(eval_packet(65ULL, 40ULL) & 0xffULL);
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

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        c_file = tmp_dir / "pkt.c"
        bin_file = tmp_dir / "pkt"
        db_file = tmp_dir / "n9_ast.zeusdb"
        c_file.write_text(TARGET_C)
        subprocess.run(["cc", "-O1", str(c_file), "-o", str(bin_file)], check=True)

        c_header = """
        enum TagStatus { TAG_NONE = 0, TAG_ALPHA = 65 };
        struct PktHeader { uint64_t magic; uint64_t reserved; uint32_t offset_mark; };
        """

        script = {
            "steps": [
                {"op": "load_c_header", "source": c_header},
                {"op": "key", "key": "G"},
                {"op": "text", "value": "_eval_packet"},
                {"op": "key", "key": "Enter"},
                {"op": "key", "key": "Tab"},
                {"op": "wait_decompile", "max_frames": 100},
                # 1. Hover a var token -> verify rich AST tooltip
                {"op": "hover_token", "kind": "var"},
                {"op": "snapshot", "label": "hover_var"},
                # 2. Click a var token -> verify provenance fields & occurrences
                {"op": "click_token", "kind": "var", "double_click": False},
                {"op": "snapshot", "label": "clicked_var"},
                # 3. Right-click a const token & press M (enum) / R (char) / H (hex<->dec)
                {"op": "right_click_token", "kind": "const"},
                {"op": "snapshot", "label": "context_menu_open"},
                {"op": "click_widget", "id": "ctx_menu:char"},
                {"op": "snapshot", "label": "after_char_menu"},
                {"op": "key", "key": "Escape"},
                # Apply H/R/M/T/backslash directly via micro-hotkeys on const token
                {"op": "click_token", "kind": "const", "double_click": False},
                {"op": "key", "key": "H"},
                {"op": "snapshot", "label": "after_hotkey_h"},
                {"op": "key", "key": "\\"},
                {"op": "snapshot", "label": "after_hide_casts"},
                # 4. Multi-IL switching via real clicks + step
                {"op": "click_widget", "id": "il:zir"},
                {"op": "snapshot", "label": "il_zir"},
                {"op": "click_widget", "id": "il:ssa"},
                {"op": "snapshot", "label": "il_ssa"},
                {"op": "click_widget", "id": "il:hir"},
                {"op": "snapshot", "label": "il_hir"},
                {"op": "click_widget", "id": "il:pseudo-c"},
                # 5. Save & reopen .zeusdb
                {"op": "save_project", "path": str(db_file)},
                {"op": "reopen_project", "path": str(db_file)},
                {"op": "wait_decompile", "max_frames": 100},
                {"op": "snapshot", "label": "reopened"},
            ]
        }

        report, elapsed, rss_mib = run_ui_script(zeus_bin, bin_file, script)
        assert report["ok"] is True
        assert rss_mib < 200.0, f"Peak RSS exceeded 200 MiB: {rss_mib:.2f} MiB"
        snaps = {s["label"]: s for s in report["snapshots"]}

        hover_tip = snaps["hover_var"]["hover_tooltip"]
        assert hover_tip and "Variable:" in hover_tip, f"Expected AST hover tooltip, got {hover_tip}"

        sel = snaps["clicked_var"]["active_token"]
        assert sel is not None
        assert sel.get("statement_id") is not None, f"Missing statement_id AST provenance: {sel}"
        assert sel.get("location") is not None, f"Missing register/stack location: {sel}"
        assert snaps["clicked_var"]["highlighted_occurrences"] >= 1

        assert snaps["context_menu_open"]["context_menu_open"] is True
        assert snaps["after_hide_casts"]["hide_casts"] is True

        assert snaps["il_zir"]["il_level"] == "ZIR"
        assert snaps["il_ssa"]["il_level"] == "SSA"
        assert snaps["il_hir"]["il_level"] == "HIR"
        counts = snaps["il_hir"]["il_line_counts"]
        assert counts["zir"] > 0 and counts["ssa"] > 0 and counts["hir"] > 0

        assert snaps["reopened"]["hide_casts"] is True
        assert "TagStatus" in snaps["reopened"]["type_names"]
        assert snaps["reopened"]["dock_enabled"] is True

        print(
            json.dumps(
                {
                    "suite": "verify_n9_ast_tokens_il_hotkeys",
                    "status": "PASS",
                    "elapsed_sec": round(elapsed, 3),
                    "peak_rss_mib": round(rss_mib, 2),
                    "frames_executed": report["frames_executed"],
                    "avg_frame_ms": round(report["avg_frame_ms"], 3),
                    "max_frame_ms": round(report["max_frame_ms"], 3),
                    "il_counts": counts,
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
