#!/usr/bin/env python3
"""Verify Phase N8 Pillar 1: Span-tagged AST tokenized pseudocode & synchronized multi-pane engine."""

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

struct Telemetry {
    uint32_t seq;
    uint32_t value;
    uint64_t flags;
};

__attribute__((noinline))
uint64_t fold_telemetry(const struct Telemetry *pkt, uint64_t salt) {
    uint64_t acc = salt;
    for (uint32_t i = 0; i < pkt->seq; ++i) {
        acc = (acc * 33ULL) ^ (uint64_t)(pkt->value + i);
    }
    return acc ^ pkt->flags;
}

int main(void) {
    struct Telemetry t = { 4, 19, 0x55AAULL };
    return (int)(fold_telemetry(&t, 7) & 0x7fULL);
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
        c_file = tmp_dir / "telemetry.c"
        bin_file = tmp_dir / "telemetry"
        c_file.write_text(TARGET_C)
        subprocess.run(["cc", "-O1", str(c_file), "-o", str(bin_file)], check=True)

        script = {
            "steps": [
                {"op": "key", "key": "G"},
                {"op": "text", "value": "_fold_telemetry"},
                {"op": "key", "key": "Enter"},
                {"op": "key", "key": "Tab"},
                {"op": "wait_decompile", "max_frames": 100},
                {"op": "snapshot", "label": "decompiled"},
                {"op": "click_token", "kind": "var", "double_click": False},
                {"op": "snapshot", "label": "after_token_click"},
                {"op": "key", "key": "Tab"},
                {"op": "snapshot", "label": "toggled_disasm"},
                {"op": "key", "key": "Space"},
                {"op": "snapshot", "label": "toggled_graph_or_linear"},
                {"op": "key", "key": "Tab"},
                {"op": "snapshot", "label": "back_to_pseudocode"},
            ]
        }

        report, elapsed, rss_mib = run_ui_script(zeus_bin, bin_file, script)
        assert report["ok"] is True, report
        snaps = {s["label"]: s for s in report["snapshots"]}

        decomp = snaps["decompiled"]
        assert decomp["view"] == "Pseudocode", decomp
        kinds = set(decomp["token_kinds_present"])
        assert {"keyword", "var"}.issubset(kinds), f"Unexpected token kinds: {kinds}"
        assert decomp["rendered_token_count"] > 5, decomp

        clicked = snaps["after_token_click"]
        assert clicked["active_token"] is not None, clicked
        assert clicked["highlighted_occurrences"] >= 1, clicked

        disasm = snaps["toggled_disasm"]
        assert disasm["view"] in ("Disassembly", "Flow"), disasm
        assert disasm["address"] == clicked["address"], (disasm, clicked)
        assert disasm["hex_offset"] == clicked["hex_offset"], (disasm, clicked)

        toggled = snaps["toggled_graph_or_linear"]
        assert toggled["view"] != disasm["view"], (toggled, disasm)
        assert toggled["address"] == clicked["address"], (toggled, clicked)

        back = snaps["back_to_pseudocode"]
        assert back["view"] == "Pseudocode", back

        assert rss_mib < 200.0, f"Peak RSS {rss_mib:.2f} MiB exceeded 200 MiB"
        print(
            json.dumps(
                {
                    "suite": "verify_n8_tokenized_sync",
                    "ok": True,
                    "frames": report["frames_executed"],
                    "token_kinds": sorted(kinds),
                    "highlighted_occurrences": clicked["highlighted_occurrences"],
                    "synced_address": clicked["address"],
                    "elapsed_sec": round(elapsed, 3),
                    "peak_rss_mib": round(rss_mib, 2),
                },
                indent=2,
            )
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
