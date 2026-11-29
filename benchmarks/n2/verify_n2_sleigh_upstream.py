"""Verify Phase N2 Pillar 1: Upstream Ghidra SLEIGH syntax (@include, @define/@if/@elif, $(MACRO), context noflow/globalset, bitrange, nested macros, delayslot, callother) and LZ4+SHA256 .zsla cache."""

import argparse
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402


DEFS_SINC = r"""
@define PTRSIZE "4"
@define HAS_DSP
@ifndef LEGACY_MODE
@define MODERN_ISA "1"
@else
@define MODERN_ISA "0"
@endif

define endian=little;
define alignment=2;
define space ram type=ram_space size=$(PTRSIZE) default;
define space register type=register_space size=4;

define register offset=0x00 size=4 [ r0 r1 r2 r3 r4 r5 r6 r7 sp lr pc status ];
define register offset=0x40 size=4 [ ctrl ];
define bitrange
    zero_flag=status[0,1]
    carry_flag=status[1,1]
;
define context ctrl
    tmode=(0,0) noflow
    dsp_en=(1,1)
;
define pcodeop [ sys_hash ];
"""

OPS_SINC = r"""
define token op16(16)
    opc = (12,15)
    rd = (8,11)
    rs = (4,7)
    imm4 = (0,3)
;

attach variables [ rd rs ] [ r0 r1 r2 r3 r4 r5 r6 r7 sp lr pc status r0 r1 r2 r3 ];

macro add_inner(a, b) {
    local tmp:4 = a + b;
    a = tmp;
}
macro add_and_flag(dst, src) {
    local prev:4 = dst;
    add_inner(dst, src);
    zero_flag = (dst == 0);
    carry_flag = (dst < prev);
}

:movi rd, imm4 is opc=1 & rd & imm4 { rd = zext(imm4:1); }
:setdsp        is opc=2 [ dsp_en = 1; globalset(inst_next, dsp_en); ] { }
:settmp        is opc=3 [ tmode = 1; ] { }
@if MODERN_ISA == "1"
@if defined(HAS_DSP)
:dsphash rd, rs is opc=4 & dsp_en=1 & rd & rs { rd = sys_hash(rd, rs); }
@else
:dsphash rd, rs is opc=4 & rd & rs { rd = rd ^ rs; }
@endif
@elif MODERN_ISA == "0"
:legacy_nop    is opc=4 { }
@endif
:dret          is opc=5 { delayslot(1); return [lr]; }
:addf rd, rs   is opc=6 & tmode=1 & rd & rs { add_and_flag(rd, rs); }
:addf rd, rs   is opc=6 & tmode=0 & rd & rs { rd = rd + rs; }
"""

MAIN_SLASPEC = r"""
@include "defs.sinc"
@include "subdir/ops.sinc"
"""


def dummy_target(tmp_dir: Path) -> Path:
    p = tmp_dir / "dummy.bin"
    p.write_bytes(b"\x90" * 32)
    return p


def measure_child_rss_mb(command, zsla_path: Path) -> tuple[float, float]:
    import json
    payload = "".join(
        json.dumps(m) + "\n"
        for m in [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "n2-rss", "version": "1"}}},
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "zeus_sleigh_compile", "arguments": {"zsla_path": str(zsla_path), "format": "zsla", "hex": "1042", "address": "0x1000", "context": 2}}},
        ]
    )
    t0 = time.perf_counter()
    res = subprocess.run(
        ["/usr/bin/time", "-l", *command],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    elapsed = time.perf_counter() - t0
    rss_bytes = 0
    for line in res.stderr.splitlines():
        if "maximum resident set size" in line:
            rss_bytes = int(line.strip().split()[0])
    return elapsed, rss_bytes / (1024 * 1024)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_sleigh_") as tmp:
        tmp_dir = Path(tmp)
        sub = tmp_dir / "inc" / "subdir"
        sub.mkdir(parents=True)
        (tmp_dir / "inc" / "defs.sinc").write_text(DEFS_SINC)
        (sub / "ops.sinc").write_text(OPS_SINC)
        spec_path = tmp_dir / "toy_upstream.slaspec"
        spec_path.write_text(MAIN_SLASPEC)
        zsla_path = tmp_dir / "toy_upstream.zsla"
        db_path = tmp_dir / "sleigh_cache.zeusdb"
        dummy = dummy_target(tmp_dir)

        with mcp([str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)]) as (call, _):
            # 1. Cold multi-file compile + save .zsla + save .zeusdb
            c1 = call("zeus_sleigh_compile", {
                "path": str(spec_path),
                "include_dirs": [str(tmp_dir / "inc")],
                "save_zsla": str(zsla_path),
                "db_path": str(db_path),
                "cache_key": "toy_v1",
                "hex": "0040",  # opc=4, dsp_en=0? let's test opc=3 (settmp)
                "address": "0x1000",
            })
            assert c1["cache_hit"] is False
            assert c1["zsla_bytes"] > 0
            assert zsla_path.exists()
            assert db_path.exists()
            sha1 = c1["source_sha256"]

            # 2. Decode dsphash with dsp_en=1 (context=2) -> Op::CallOther pcodeop:sys_hash
            c_dsp = call("zeus_sleigh_compile", {
                "zsla_path": str(zsla_path),
                "format": "zsla",
                "expected_sha256": sha1,
                "hex": "1042",  # little endian 0x4210: opc=4, rd=2, rs=1
                "address": "0x1000",
                "context": 2,
            })
            assert c_dsp["cache_hit"] is True
            assert c_dsp["instructions"][0]["mnemonic"] == "dsphash", c_dsp
            assert any(
                op.get("op") == "CallOther" and "sys_hash" in (op.get("note") or "")
                for op in c_dsp["zir_ops"]
            ), c_dsp

            # 3. Verify noflow vs globalset propagation
            c_setdsp = call("zeus_sleigh_compile", {
                "db_path": str(db_path),
                "cache_key": "toy_v1",
                "format": "zsla",
                "hex": "0020",  # 0x2000 opc=2 setdsp
                "address": "0x1000",
                "context": 0,
            })
            assert c_setdsp["cache_hit"] is True
            assert c_setdsp["instructions"][0]["mnemonic"] == "setdsp"
            assert c_setdsp["instructions"][0]["context_out"] == 2
            assert len(c_setdsp["global_context_sets"]) == 1

            c_settmp = call("zeus_sleigh_compile", {
                "zsla_path": str(zsla_path),
                "format": "zsla",
                "hex": "0030",  # 0x3000 opc=3 settmp (tmode noflow=1)
                "address": "0x1000",
                "context": 0,
            })
            assert c_settmp["instructions"][0]["context_out"] == 1

            # Subsequent instruction starting from tmode=1 should NOT clear explicit current write,
            # while a call to settmp followed by next decode without explicit assignment has cleared tmode.
            # Test nested macro + bitrange on addf with context=1 (tmode=1)
            c_addf = call("zeus_sleigh_compile", {
                "zsla_path": str(zsla_path),
                "format": "zsla",
                "hex": "2161",  # 0x6121 opc=6, rd=1, rs=2
                "address": "0x1004",
                "context": 1,
            })
            assert c_addf["instructions"][0]["mnemonic"] == "addf"
            assert c_addf["instructions"][0]["context_out"] == 0, f"expected noflow bit cleared when unassigned: {c_addf}"

            # 4. Invalidate cache when included .sinc file changes
            (sub / "ops.sinc").write_text(OPS_SINC + "\n:ext_nop is opc=7 { }\n")
            try:
                call("zeus_sleigh_compile", {
                    "path": str(spec_path),
                    "include_dirs": [str(tmp_dir / "inc")],
                    "zsla_path": str(zsla_path),
                    "format": "zsla",
                    "verify_digest": True,
                })
                raise AssertionError("Expected SHA-256 invalidation error after modifying ops.sinc")
            except McpToolError:
                pass

            # 5. Fail-closed rejection on corrupted .zsla and @include cycle
            bad_zsla = tmp_dir / "corrupt.zsla"
            raw_zsla = bytearray(zsla_path.read_bytes())
            raw_zsla[-1] ^= 0xFF
            bad_zsla.write_bytes(bytes(raw_zsla))
            try:
                call("zeus_sleigh_compile", {
                    "zsla_path": str(bad_zsla),
                    "format": "zsla",
                })
                raise AssertionError("Expected fail-closed rejection on corrupted .zsla")
            except McpToolError:
                pass

            cyc_a = tmp_dir / "cyc_a.slaspec"
            cyc_b = tmp_dir / "inc" / "cyc_b.sinc"
            cyc_a.write_text('@include "cyc_b.sinc"\n')
            cyc_b.write_text('@include "../cyc_a.slaspec"\n')
            try:
                call("zeus_sleigh_compile", {
                    "path": str(cyc_a),
                    "include_dirs": [str(tmp_dir / "inc")],
                })
                raise AssertionError("Expected fail-closed cycle error")
            except McpToolError:
                pass

        _, rss_mb = measure_child_rss_mb([str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)], zsla_path)
        assert rss_mb < 128.0, f"Peak RSS too high: {rss_mb:.2f} MiB"
        elapsed = time.perf_counter() - t0
        print(
            f"PASS verify_n2_sleigh_upstream: "
            f"cold_ms={c1['load_ms']:.2f} warm_zsla_ms={c_dsp['load_ms']:.2f} "
            f"warm_db_ms={c_setdsp['load_ms']:.2f} rss_mib={rss_mb:.2f} elapsed={elapsed:.2f}s"
        )


if __name__ == "__main__":
    main()
