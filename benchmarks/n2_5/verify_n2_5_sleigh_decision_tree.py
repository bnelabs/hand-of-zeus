"""Verify Phase N2.5 Pillar 1: Compiled SLEIGH TableDecisionTree (1,024+ constructors), ..., with:[...], expr(off) subpiece, inst_next2, lzcount/popcount/FP intrinsics, and .zsla v2 cache."""

import argparse
from pathlib import Path
import struct
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import McpToolError, mcp  # noqa: E402


def build_large_slaspec() -> str:
    lines = [
        "define endian=little;",
        "define alignment=2;",
        "define space ram type=ram_space size=4 default;",
        "define space register type=register_space size=4;",
        "define register offset=0x00 size=8 [ r0 r1 r2 r3 ];",
        "define context ctf mode=(0,1);",
        "define token op16(16) opc=(6,15) rd=(3,5) rs=(0,2);",
        "attach variables [ rd rs ] [ r0 r1 r2 r3 r0 r1 r2 r3 ];",
        "with : [ mode = 1; ] {",
        "    :skip2 rd is opc=0x3FE & rd & rs=0 { r0 = inst_next2; }",
        "}",
        ":sub_op rd is ... opc=0x3FD & rd & rs=0 {",
        "    local x:8 = r1;",
        "    rd = zext(x(4):4) + lzcount(x) + popcount(x);",
        "}",
        ":fp_op rd, rs is opc=0x3FC & rd & rs {",
        "    local f:8 = sqrt(abs(rs));",
        "    rd = float2float(f);",
        "}",
    ]
    for k in range(1024):
        lines.append(f":op_{k:04d} rd, rs is opc={k} & rd & rs {{ rd = rd + rs + {k}; }}")
    return "\n".join(lines) + "\n"


def measure_child_rss_mb(command, zsla_path: Path) -> float:
    import json

    word = ((0x3FD << 6) | (1 << 3)).to_bytes(2, "little")
    hex_str = (b"\x00\x00" + word).hex()
    payload = "".join(
        json.dumps(m) + "\n"
        for m in [
            {
                "jsonrpc": "2.0",
                "id": 1,
                "method": "initialize",
                "params": {
                    "protocolVersion": "2025-11-25",
                    "capabilities": {},
                    "clientInfo": {"name": "n2_5-rss", "version": "1"},
                },
            },
            {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
            {
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "zeus_sleigh_compile",
                    "arguments": {
                        "zsla_path": str(zsla_path),
                        "format": "zsla",
                        "hex": hex_str,
                        "address": "0x2000",
                    },
                },
            },
        ]
    )
    proc = subprocess.run(
        ["/usr/bin/time", "-l", *command],
        input=payload,
        text=True,
        capture_output=True,
        check=True,
    )
    for line in proc.stderr.splitlines():
        if "maximum resident set size" in line:
            return int(line.strip().split()[0]) / (1024.0 * 1024.0)
    raise AssertionError(f"Could not parse RSS from: {proc.stderr}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n2_5_sleigh_") as tmp:
        tmp_dir = Path(tmp)
        spec_path = tmp_dir / "large1024.slaspec"
        spec_path.write_text(build_large_slaspec())
        zsla_path = tmp_dir / "large1024.zsla"
        dummy = tmp_dir / "dummy.bin"
        dummy.write_bytes(b"\x90" * 32)

        with mcp([str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)]) as (call, _):
            # 1. Cold compile 1,027 constructors & build TableDecisionTree + .zsla v2
            c1 = call(
                "zeus_sleigh_compile",
                {
                    "path": str(spec_path),
                    "save_zsla": str(zsla_path),
                },
            )
            assert c1["constructors"] >= 1027, c1
            assert c1["decision_nodes"] > 16, c1
            assert c1["decision_max_depth"] <= 12, c1
            sha1 = c1["source_sha256"]

            # 2. Warm .zsla v2 reload + verify ellipsis, inst_next2, subpiece, lzcount, popcount, fp intrinsics
            skip2_word = ((0x3FE << 6) | (1 << 3)).to_bytes(2, "little")
            skip2_hex = (skip2_word + b"\x11\x22\x33\x44").hex()
            warm_times = []
            for _ in range(5):
                w = call(
                    "zeus_sleigh_compile",
                    {
                        "zsla_path": str(zsla_path),
                        "format": "zsla",
                        "expected_sha256": sha1,
                        "hex": skip2_hex,
                        "address": "0x1000",
                    },
                )
                assert w["cache_hit"] is True, w
                assert w["decision_nodes"] == c1["decision_nodes"], w
                warm_times.append(w["load_ms"])
                assert w["instructions"][0]["mnemonic"] == "skip2", w
                assert w["instructions"][0]["context_out"] == 1, w

            best_warm_ms = min(warm_times)
            assert best_warm_ms < 5.0, f"Warm .zsla v2 reload too slow: {best_warm_ms:.3f} ms"

            sub_word = ((0x3FD << 6) | (1 << 3)).to_bytes(2, "little")
            l_sub = call(
                "zeus_sleigh_compile",
                {
                    "zsla_path": str(zsla_path),
                    "format": "zsla",
                    "hex": (b"\x00\x00" + sub_word).hex(),
                    "address": "0x2000",
                },
            )
            assert l_sub["instructions"][0]["mnemonic"] == "sub_op", l_sub
            notes = [op.get("note") or "" for op in l_sub["zir_ops"]]
            assert any("lzcount" in n for n in notes) and any("popcount" in n for n in notes), l_sub

            fp_word = ((0x3FC << 6) | (1 << 3) | 2).to_bytes(2, "little")
            l_fp = call(
                "zeus_sleigh_compile",
                {
                    "zsla_path": str(zsla_path),
                    "format": "zsla",
                    "hex": fp_word.hex(),
                    "address": "0x3000",
                },
            )
            assert l_fp["instructions"][0]["mnemonic"] == "fp_op", l_fp
            fp_notes = [op.get("note") or "" for op in l_fp["zir_ops"]]
            assert any("sqrt" in n for n in fp_notes) and any("float2float" in n for n in fp_notes), l_fp

            # 3. Fail-closed corruption rejection
            bad_zsla = tmp_dir / "bad.zsla"
            raw = bytearray(zsla_path.read_bytes())
            raw[len(raw) // 2] ^= 0x5A
            bad_zsla.write_bytes(bytes(raw))
            try:
                call("zeus_sleigh_compile", {"zsla_path": str(bad_zsla), "format": "zsla"})
                raise AssertionError("Expected corrupted .zsla rejection")
            except McpToolError:
                pass

        # 4. Built-in PPC64 lzcount + isel emulation sanity
        ppc_raw = tmp_dir / "ppc_lzc.bin"
        ppc_words = [
            0x7C87_0074,  # cntlzd r7, r4
            0x7C28_3800,  # cmpd cr0, r8, r7
            0x7C68_385E,  # iselgt r3, r8, r7
            0x4E80_0020,  # blr
        ]
        ppc_raw.write_bytes(b"".join(struct.pack(">I", w) for w in ppc_words))
        with mcp([str(zeus), "--mcp", "--raw", "ppc64:0x1000", str(ppc_raw)]) as (call, _):
            res = call("zeus_emulate", {"location": "0x1000", "registers": {"r4": 0x0000_0000_000F_0000, "r8": 100}})
            assert res["unlifted_steps"] == 0 and res["return_value_dec"] == 100, res

        rss_mb = measure_child_rss_mb([str(zeus), "--mcp", "--raw", "arm64:0x1000", str(dummy)], zsla_path)
        assert rss_mb < 128.0, f"Peak RSS too high: {rss_mb:.2f} MiB"

    elapsed = time.perf_counter() - t0
    print(
        f"PASS verify_n2_5_sleigh_decision_tree: constructors={c1['constructors']} "
        f"nodes={c1['decision_nodes']} depth={c1['decision_max_depth']} "
        f"warm_ms={best_warm_ms:.3f}ms rss={rss_mb:.2f}MiB elapsed={elapsed:.2f}s"
    )


if __name__ == "__main__":
    main()
