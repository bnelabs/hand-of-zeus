"""Verify Phase N1 Pillar 3: WARP v2 structural signatures (.zsigpack in redb), call-graph disambiguation, `zeus siggen` CLI, offline `.dSYM` symbol resolver, and `.zeusdb` parity."""

import argparse
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


LIB_H = r"""
#pragma once
#include <stdint.h>

uint32_t mini_crc32(const uint8_t *buf, uint32_t len);
uint64_t mini_fnv1a(const uint8_t *buf, uint32_t len);
uint32_t mini_rot_mix(uint32_t a, uint32_t b);
uint32_t mini_xorshift32(uint32_t state);
int32_t  mini_clamp_i32(int32_t x, int32_t lo, int32_t hi);
uint32_t mini_popcnt_sw(uint32_t x);
uint32_t mini_gcd(uint32_t a, uint32_t b);
uint64_t mini_pow_mod(uint64_t base, uint64_t exp, uint64_t mod);
uint32_t mini_leaf_alpha(uint32_t x);
uint32_t mini_leaf_beta(uint32_t x);
uint32_t mini_wrap_alpha(uint32_t x);
uint32_t mini_wrap_beta(uint32_t x);
"""

LIB_C = r"""
#include "mini.h"

uint32_t mini_crc32(const uint8_t *buf, uint32_t len) {
    uint32_t crc = 0xFFFFFFFFu;
    for (uint32_t i = 0; i < len; i++) {
        crc ^= buf[i];
        for (int j = 0; j < 8; j++) {
            crc = (crc >> 1) ^ (0xEDB88320u & (uint32_t)(-(int32_t)(crc & 1u)));
        }
    }
    return ~crc;
}

uint64_t mini_fnv1a(const uint8_t *buf, uint32_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (uint32_t i = 0; i < len; i++) {
        h ^= buf[i];
        h *= 1099511628211ULL;
    }
    return h;
}

uint32_t mini_rot_mix(uint32_t a, uint32_t b) {
    uint32_t x = a ^ 0x9E3779B9u;
    uint32_t y = b + 0x85EBCA6Bu;
    x = ((x << 13) | (x >> 19)) + y;
    y = ((y << 17) | (y >> 15)) ^ x;
    return x * 0xC2B2AE35u ^ y;
}

uint32_t mini_xorshift32(uint32_t state) {
    uint32_t x = state ? state : 0x243F6A88u;
    x ^= x << 13;
    x ^= x >> 17;
    x ^= x << 5;
    return x;
}

int32_t mini_clamp_i32(int32_t x, int32_t lo, int32_t hi) {
    if (x < lo) return lo;
    if (x > hi) return hi;
    return x;
}

uint32_t mini_popcnt_sw(uint32_t x) {
    x = x - ((x >> 1) & 0x55555555u);
    x = (x & 0x33333333u) + ((x >> 2) & 0x33333333u);
    return (((x + (x >> 4)) & 0x0F0F0F0Fu) * 0x01010101u) >> 24;
}

uint32_t mini_gcd(uint32_t a, uint32_t b) {
    while (b != 0) {
        uint32_t t = a % b;
        a = b;
        b = t;
    }
    return a;
}

uint64_t mini_pow_mod(uint64_t base, uint64_t exp, uint64_t mod) {
    uint64_t res = 1;
    base %= mod;
    while (exp > 0) {
        if (exp & 1ULL) res = (res * base) % mod;
        base = (base * base) % mod;
        exp >>= 1;
    }
    return res;
}

__attribute__((noinline))
uint32_t mini_leaf_alpha(uint32_t x) {
    return (x * 0x45d9f3bu) ^ (x >> 16);
}

__attribute__((noinline))
uint32_t mini_leaf_beta(uint32_t x) {
    return (x + 0x27d4eb2du) * 0x165667b1u;
}

__attribute__((noinline))
uint32_t mini_wrap_alpha(uint32_t x) {
    uint32_t v = mini_leaf_alpha(x);
    return (v ^ 0xA5A5u) + 19u;
}

__attribute__((noinline))
uint32_t mini_wrap_beta(uint32_t x) {
    uint32_t v = mini_leaf_beta(x);
    return (v ^ 0xA5A5u) + 19u;
}
"""

APP_C = r"""
#include "mini.h"

int main(int argc, char **argv) {
    uint8_t msg[4] = {'h', 'o', 'z', (uint8_t)argc};
    uint32_t a = mini_crc32(msg, 4);
    uint64_t b = mini_fnv1a(msg, 4);
    uint32_t c = mini_rot_mix(a, (uint32_t)b);
    uint32_t d = mini_xorshift32(c);
    int32_t e = mini_clamp_i32((int32_t)d, -100, 100);
    uint32_t f = mini_popcnt_sw((uint32_t)e);
    uint32_t g = mini_gcd(f + 12u, 36u);
    uint64_t h = mini_pow_mod(g + 3u, 5u, 97u);
    uint32_t i = mini_wrap_alpha((uint32_t)h);
    uint32_t j = mini_wrap_beta(i);
    (void)argv;
    return (int)(j & 0x7fu);
}
"""

OTHER_C = r"""
int main(void) { return 42; }
"""


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n1_warp_") as tmp:
        d = Path(tmp)
        (d / "mini.h").write_text(LIB_H)
        (d / "mini.c").write_text(LIB_C)
        (d / "app.c").write_text(APP_C)
        (d / "other.c").write_text(OTHER_C)

        subprocess.run(
            ["/usr/bin/clang", "-O2", "-g", "-arch", "arm64", "-c", str(d / "mini.c"), "-o", str(d / "mini.o")],
            check=True,
        )
        subprocess.run(["/usr/bin/ar", "rcs", str(d / "libmini.a"), str(d / "mini.o")], check=True)
        subprocess.run(
            ["/usr/bin/clang", "-O2", "-g", "-arch", "arm64", "-c", str(d / "app.c"), "-o", str(d / "app.o")],
            check=True,
        )
        subprocess.run(
            ["/usr/bin/clang", "-O2", "-arch", "arm64", str(d / "app.o"), str(d / "libmini.a"), "-o", str(d / "app")],
            check=True,
        )
        subprocess.run(
            ["/usr/bin/dsymutil", str(d / "app"), "-o", str(d / "good_dsym/app.dSYM")],
            check=True,
        )
        subprocess.run(
            ["/usr/bin/clang", "-O2", "-g", "-arch", "arm64", "-c", str(d / "other.c"), "-o", str(d / "other.o")],
            check=True,
        )
        subprocess.run(
            ["/usr/bin/clang", "-O2", "-arch", "arm64", str(d / "other.o"), "-o", str(d / "other")],
            check=True,
        )
        subprocess.run(
            ["/usr/bin/dsymutil", str(d / "other"), "-o", str(d / "bad_dsym/other.dSYM")],
            check=True,
        )
        subprocess.run(["/usr/bin/strip", str(d / "app")], check=True)

        # Keep ground-truth symbol -> VA mapping by building an unstripped twin at identical code? Wait:
        # we can inspect the dSYM DWARF via offline resolver OR check recovered names against mini_*!
        pack_path = d / "mini.zsigpack"
        cli_db = d / "cli_warp.zeusdb"

        # 1. `zeus siggen` CLI build `.zsigpack` from libmini.a + header
        build_out = subprocess.run(
            [str(zeus), "siggen", str(d / "libmini.a"), "--output", str(pack_path), "--header", str(d / "mini.h")],
            capture_output=True,
            text=True,
            check=True,
        )
        build_rep = json.loads(build_out.stdout)
        assert build_rep["version"] == 2
        assert build_rep["entry_count"] >= 12, build_rep
        assert build_rep["prototype_count"] >= 10, build_rep

        # 2. `zeus siggen --match` CLI against stripped Mach-O binary + save .zeusdb
        match_out = subprocess.run(
            [
                str(zeus),
                "siggen",
                "--match",
                str(pack_path),
                str(d / "app"),
                "--apply",
                "--min-confidence",
                "0.75",
                "--save-project",
                str(cli_db),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        match_rep = json.loads(match_out.stdout)
        matched_syms = {m["matched_symbol"].lstrip("_") for m in match_rep["matches"]}
        expected_syms = {
            "mini_crc32", "mini_fnv1a", "mini_rot_mix", "mini_xorshift32",
            "mini_clamp_i32", "mini_popcnt_sw", "mini_gcd", "mini_pow_mod",
            "mini_leaf_alpha", "mini_leaf_beta", "mini_wrap_alpha", "mini_wrap_beta",
        }
        hits = expected_syms & matched_syms
        recall = len(hits) / len(expected_syms)
        assert recall >= 0.85, f"WARP recall too low ({recall:.2%}): hits={hits}, full={match_rep}"
        assert "mini_wrap_alpha" in matched_syms and "mini_wrap_beta" in matched_syms, (
            f"Call-graph disambiguation missed wrappers: {match_rep}"
        )

        # 3. Verify CLI-saved .zeusdb opens in fresh MCP session with exact names & types
        with mcp([str(zeus), "--mcp", "--project", str(cli_db)]) as (call, _):
            flist = call("zeus_list", {"kind": "functions", "page": {"limit": 64}})
            names = {f["name"].lstrip("_") for f in flist["items"]}
            assert len(expected_syms & names) >= int(len(expected_syms) * 0.85), f"Reopened .zeusdb missing WARP names: {names}"
            tlist = call("zeus_types", {"action": "list"})
            fn_protos = tlist.get("functions") or {}
            assert any("mini_crc32" in k for k in fn_protos), f"Missing WARP prototype in .zeusdb: {fn_protos}"

        # 4. Verify offline `.dSYM` symbol resolver (wrong UUID rejected, right UUID matched, network_used=false)
        mcp_db = d / "dsym.zeusdb"
        with mcp([str(zeus), "--mcp", str(d / "app")]) as (call, _):
            miss = call("zeus_signatures", {
                "action": "resolve_symbols",
                "symbol_dirs": [str(d / "bad_dsym")],
                "allow_network": False,
                "apply": True,
            })
            assert not miss["network_used"]
            assert miss["resolved_count"] == 0
            assert miss["mismatched_artifacts"] >= 1, miss

            hit = call("zeus_signatures", {
                "action": "resolve_symbols",
                "symbol_dirs": [str(d / "good_dsym")],
                "allow_network": False,
                "apply": True,
            })
            assert not hit["network_used"]
            assert hit["resolved_count"] >= 12, hit
            resolved_names = {s["name"].lstrip("_") for s in hit["symbols"]}
            assert expected_syms.issubset(resolved_names), f"dSYM missing symbols: {expected_syms - resolved_names}"

            call("zeus_workspace", {"action": "save_project", "output": str(mcp_db)})

        with mcp([str(zeus), "--mcp", "--project", str(mcp_db)]) as (call, _):
            flist2 = call("zeus_list", {"kind": "functions", "page": {"limit": 64}})
            names2 = {f["name"].lstrip("_") for f in flist2["items"]}
            assert expected_syms.issubset(names2), f"Reopened dSYM .zeusdb missing names: {expected_syms - names2}"

    elapsed = time.perf_counter() - t0
    print(f"PASS verify_n1_warp_signatures (recall={recall:.1%}, elapsed={elapsed:.2f}s)")


if __name__ == "__main__":
    main()
