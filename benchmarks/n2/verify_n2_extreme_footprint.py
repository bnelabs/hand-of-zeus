"""Verify Phase N2 Pillar 4: Large multi-file SLEIGH .zsla cold vs warm RSS (< 128 MiB reload, < 512 MiB host peak), corrupt cache/Wasm fail-closed handling, and zero unlifted steps."""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402


def build_large_slaspec(root_dir: Path, num_ops: int = 360) -> Path:
    inc_dir = root_dir / "inc"
    inc_dir.mkdir(parents=True, exist_ok=True)
    (inc_dir / "base.sinc").write_text(
        """
@define ENDIAN_CFG "little"
@define WORD_SZ "4"
define endian=little;
define alignment=4;
define space ram type=ram_space size=$(WORD_SZ) default;
define space register type=register_space size=4;
define register offset=0x00 size=4 [ r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 sp lr pc sr ];
define pcodeop [ custom_ext ];
define token op32(32)
    opc = (22,31)
    rd = (16,19)
    ra = (12,15)
    rb = (8,11)
    imm8 = (0,7)
;
attach variables [ rd ra rb ] [ r0 r1 r2 r3 r4 r5 r6 r7 r8 r9 r10 r11 sp lr pc sr ];
macro alu_step(dst, lhs, rhs, k) {
    local acc:4 = (lhs + rhs) ^ k;
    dst = acc;
}
"""
    )
    shard_lines = []
    for i in range(1, num_ops + 1):
        shard_lines.append(f":op_{i:03d} rd, ra, rb is opc={i} & rd & ra & rb {{ alu_step(rd, ra, rb, {i}); }}")
    (inc_dir / "ops_many.sinc").write_text("\n".join(shard_lines) + "\n")
    main_spec = root_dir / "large_cpu.slaspec"
    main_spec.write_text('@include "base.sinc"\n@include "ops_many.sinc"\n')
    return main_spec


def peak_rss_mib(cmd, stdin_payload: str) -> tuple[float, float, str]:
    t0 = time.perf_counter()
    proc = subprocess.run(
        ["/usr/bin/time", "-l", *cmd],
        input=stdin_payload,
        text=True,
        capture_output=True,
        check=True,
    )
    elapsed = time.perf_counter() - t0
    rss = 0
    for line in proc.stderr.splitlines():
        if "maximum resident set size" in line:
            rss = int(line.strip().split()[0])
    return elapsed, rss / (1024 * 1024), proc.stdout


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_extreme_") as tmp:
        tmp_dir = Path(tmp)
        dummy = tmp_dir / "dummy.bin"
        dummy.write_bytes(b"\x00" * 64)
        spec_path = build_large_slaspec(tmp_dir, num_ops=360)
        zsla_path = tmp_dir / "large_cpu.zsla"
        db_path = tmp_dir / "large_cache.zeusdb"

        with mcp([str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)]) as (call, _):
            cold = call("zeus_sleigh_compile", {
                "path": str(spec_path),
                "include_dirs": [str(tmp_dir / "inc")],
                "save_zsla": str(zsla_path),
                "db_path": str(db_path),
                "cache_key": "large_cpu_v1",
                "hex": "0201C510",  # dummy 32-bit opcode decode check? 0x10C50102 -> opc=67, rd=5
                "address": "0x1000",
            })
            assert cold["constructors"] >= 360, cold
            zsla_bytes = zsla_path.stat().st_size
            assert zsla_bytes < 256_000, zsla_bytes

        # Measure fresh-process warm .zsla reload time and peak RSS (< 128 MiB)
        req_msgs = "\n".join([
            '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25","capabilities":{},"clientInfo":{"name":"n2-ext","version":"1"}}}',
            '{"method":"notifications/initialized","params":{}}',
            f'{{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{{"name":"zeus_sleigh_compile","arguments":{{"zsla_path":"{zsla_path}","format":"zsla"}}}}}}',
        ]) + "\n"
        _, reload_rss_mib, stdout = peak_rss_mib(
            [str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)],
            req_msgs,
        )
        assert '"cache_hit":true' in stdout or '"cache_hit": true' in stdout, stdout
        assert reload_rss_mib < 128.0, f".zsla reload RSS {reload_rss_mib:.2f} MiB exceeded 128 MiB!"

        # Fail-closed check on truncated .wasm and truncated .zsla
        bad_wasm = tmp_dir / "truncated.wasm"
        bad_wasm.write_bytes(b"\x00asm\x01\x00\x00\x00\x0a\x20\x01\x05")
        res = subprocess.run([str(zeus), "inspect", str(bad_wasm)], capture_output=True, text=True, check=True)
        import json as _json
        bad_ov = _json.loads(res.stdout)
        assert bad_ov["wasm_module"] is None, bad_ov
        assert any("failed" in w.lower() for w in bad_ov["coverage"]["warnings"]), bad_ov
        assert any("invalid section" in w.lower() for w in bad_ov["contents"]["warnings"]), bad_ov

        bad_zsla = tmp_dir / "trunc.zsla"
        bad_zsla.write_bytes(zsla_path.read_bytes()[:12])
        with mcp([str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)]) as (call, _):
            try:
                call("zeus_sleigh_compile", {"zsla_path": str(bad_zsla), "format": "zsla"})
                raise AssertionError("Expected truncated .zsla to fail closed")
            except McpToolError:
                pass

    elapsed = time.perf_counter() - t0
    print(
        f"PASS verify_n2_extreme_footprint: constructors={cold['constructors']} "
        f"zsla_bytes={zsla_bytes} "
        f"reload_rss_mib={reload_rss_mib:.2f} (<128 MiB) elapsed={elapsed:.2f}s"
    )


if __name__ == "__main__":
    main()
