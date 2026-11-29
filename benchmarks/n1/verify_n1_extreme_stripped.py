"""Verify Phase N1 Pillar 4: Combined stripped -O3 C++ binary end-to-end (< 512 MiB peak RSS, WARP + SSA decompile + .zeusdb parity)."""

import argparse
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import time

sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "m10"))
from hoz_probe import mcp  # noqa: E402


LIB_H = r"""
#pragma once
#include <stdint.h>
uint32_t lib_adler32(const uint8_t *buf, uint32_t len);
uint64_t lib_splitmix64(uint64_t x);
uint32_t lib_divmod_mix(uint32_t x);
"""

LIB_C = r"""
#include "lib.h"

uint32_t lib_adler32(const uint8_t *buf, uint32_t len) {
    uint32_t s1 = 1, s2 = 0;
    for (uint32_t i = 0; i < len; i++) {
        s1 = (s1 + buf[i]) % 65521u;
        s2 = (s2 + s1) % 65521u;
    }
    return (s2 << 16) | s1;
}

uint64_t lib_splitmix64(uint64_t x) {
    x += 0x9e3779b97f4a7c15ULL;
    x = (x ^ (x >> 30)) * 0xbf58476d1ce4e5b9ULL;
    x = (x ^ (x >> 27)) * 0x94d049bb133111ebULL;
    return x ^ (x >> 31);
}

uint32_t lib_divmod_mix(uint32_t x) {
    return (x / 7u) * 31u + (x % 10u);
}
"""

APP_CPP = r"""
#include <cstdint>
#include <cstdlib>
extern "C" {
#include "lib.h"
}

struct Processor {
    virtual ~Processor() = default;
    virtual uint32_t step(uint32_t x) const { return x ^ 1u; }
};

struct TurboProcessor final : Processor {
    uint32_t bias = 17;
    uint32_t step(uint32_t x) const override {
        switch (x & 7u) {
            case 0: return x / 3u + bias;
            case 1: return x % 7u + bias;
            case 2: return x * 5u + 3u;
            case 3: return x ^ 0x5A5Au;
            case 4: return x + 99u;
            case 5: return x - 11u;
            case 6: return (x >> 2) + 7u;
            default: return x + bias;
        }
    }
};

__attribute__((noinline, noreturn))
static void fatal_abort(void) {
    std::abort();
}

__attribute__((noinline))
static uint32_t run_pipeline(const Processor *p, const uint8_t *buf, uint32_t n) {
    if (n == 0) {
        fatal_abort();
    }
    uint32_t a = lib_adler32(buf, n);
    uint64_t s = lib_splitmix64(a);
    uint32_t d = lib_divmod_mix((uint32_t)s);
    return p->step(d);
}

int main(int argc, char **argv) {
    TurboProcessor tp;
    uint8_t buf[8] = {1, 2, 3, 4, 5, 6, 7, (uint8_t)argc};
    (void)argv;
    return (int)(run_pipeline(&tp, buf, 8) & 0x7fu);
}
"""


def parse_max_rss_bytes(stderr_text):
    # macOS `/usr/bin/time -l` reports `maximum resident set size` in bytes.
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if m:
        return int(m.group(1))
    m2 = re.search(r"(\d+)\s+peak memory footprint", stderr_text)
    return int(m2.group(1)) if m2 else None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("zeus", type=Path)
    args = parser.parse_args()
    zeus = args.zeus.resolve()
    assert zeus.exists(), f"Missing {zeus}"

    t0 = time.perf_counter()
    with tempfile.TemporaryDirectory(prefix="hoz_n1_extreme_") as tmp:
        d = Path(tmp)
        (d / "lib.h").write_text(LIB_H)
        (d / "lib.c").write_text(LIB_C)
        (d / "app.cpp").write_text(APP_CPP)

        subprocess.run(
            ["/usr/bin/clang", "-O3", "-arch", "arm64", "-c", str(d / "lib.c"), "-o", str(d / "lib.o")],
            check=True,
        )
        subprocess.run(["/usr/bin/ar", "rcs", str(d / "libext.a"), str(d / "lib.o")], check=True)
        subprocess.run(
            ["/usr/bin/clang++", "-O3", "-std=c++17", "-arch", "arm64", str(d / "app.cpp"), str(d / "libext.a"), "-o", str(d / "app")],
            check=True,
        )
        subprocess.run(["/usr/bin/strip", str(d / "app")], check=True)

        pack_path = d / "ext.zsigpack"
        db_path = d / "extreme.zeusdb"
        subprocess.run(
            [str(zeus), "siggen", str(d / "libext.a"), "--output", str(pack_path), "--header", str(d / "lib.h")],
            check=True,
            capture_output=True,
        )

        # Measure peak RSS under /usr/bin/time -l for WARP match + .zeusdb index
        timed = subprocess.run(
            [
                "/usr/bin/time",
                "-l",
                str(zeus),
                "siggen",
                "--match",
                str(pack_path),
                str(d / "app"),
                "--apply",
                "--save-project",
                str(db_path),
            ],
            capture_output=True,
            text=True,
            check=True,
        )
        rss_bytes = parse_max_rss_bytes(timed.stderr)
        assert rss_bytes is not None, f"Could not parse RSS from:\n{timed.stderr}"
        rss_mib = rss_bytes / (1024 * 1024)
        assert rss_mib < 512.0, f"Peak RSS exceeded 512 MiB: {rss_mib:.1f} MiB"

        rep = json.loads(timed.stdout)
        matched_syms = {m["matched_symbol"].lstrip("_") for m in rep["matches"]}
        assert len({"lib_adler32", "lib_splitmix64", "lib_divmod_mix"} & matched_syms) >= 2, rep

        # Reopen `.zeusdb` in a fresh MCP session and decompile recovered functions + app functions
        with mcp([str(zeus), "--mcp", "--project", str(db_path)]) as (call, _):
            ov = call("zeus_overview", {})
            assert ov["coverage"]["functions"] >= 4
            decompiled_divmod = call("zeus_decompile_ssa", {"location": "_lib_divmod_mix", "hir_page": {"limit": 64}})
            txt = "\n".join(
                l.get("text", "") if isinstance(l, dict) else str(l)
                for l in (decompiled_divmod.get("lines") or [])
            )
            assert "/ 7" in txt and ("% 10" in txt or "% 0xA" in txt or "% 0xa" in txt), (
                f"Expected div/mod recovery after .zeusdb reload:\n{txt}"
            )

            # Check entry/main decompiles without failure
            all_funcs = call("zeus_list", {"kind": "functions", "page": {"limit": 64}})["items"]
            assert len(all_funcs) >= 4
            for fn in all_funcs[:8]:
                addr = fn["start"]["address"] if isinstance(fn.get("start"), dict) else fn.get("address")
                dres = call("zeus_decompile_ssa", {"location": addr, "hir_page": {"limit": 64}})
                assert len(dres.get("lines") or []) > 0

    elapsed = time.perf_counter() - t0
    assert elapsed < 20.0, f"Extreme stripped suite too slow: {elapsed:.2f}s"
    print(f"PASS verify_n1_extreme_stripped (peak_rss={rss_mib:.1f} MiB, elapsed={elapsed:.2f}s)")


if __name__ == "__main__":
    main()
