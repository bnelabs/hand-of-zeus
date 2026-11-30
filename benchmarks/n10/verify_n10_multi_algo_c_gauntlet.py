#!/usr/bin/env python3
"""
Phase N10 Suite 2: Multi-Algorithmic C11 Recompilation Gauntlet.

Compiles 3 distinct stripped -O2 ARM64 C programs:
  1. LZ77-style / RLE sliding-window compressor & decompressor (`lz_codec`)
  2. CRC32 table-driven + FNV/SplitMix64 bit-twiddling hasher (`bit_hash`)
  3. Recursive expression/command evaluator with a 12-case switch & structs (`tok_eval`)

Exports each untouched via `zeus-headless export-c <bin> --out <dir> --verify-compile`,
builds via `make -C <dir>`, and asserts 100% identical stdout + exit codes across 60
test inputs (20 per binary) at < 200 MiB Peak RSS.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True
REPO_ROOT = Path(__file__).resolve().parents[2]

LZ_CODEC_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

__attribute__((noinline))
static size_t rle_lz_compress(const uint8_t *src, size_t len, uint8_t *dst) {
    size_t i = 0, o = 0;
    while (i < len) {
        size_t best_dist = 0, best_len = 0;
        size_t win_start = i > 63 ? i - 63 : 0;
        for (size_t d = 1; d <= i - win_start; d++) {
            size_t m = 0;
            while (i + m < len && m < 15 && src[i - d + (m % d)] == src[i + m]) {
                m++;
            }
            if (m >= 3 && m > best_len) {
                best_len = m;
                best_dist = d;
            }
        }
        if (best_len >= 3) {
            dst[o++] = (uint8_t)(0x80u | ((best_len - 3) & 0x0fu));
            dst[o++] = (uint8_t)best_dist;
            i += best_len;
        } else {
            size_t lit_start = i;
            size_t lit_len = 0;
            while (i < len && lit_len < 63) {
                size_t check_len = 0;
                size_t ws = i > 63 ? i - 63 : 0;
                for (size_t d = 1; d <= i - ws; d++) {
                    size_t m = 0;
                    while (i + m < len && m < 4 && src[i - d + (m % d)] == src[i + m]) m++;
                    if (m >= 3) { check_len = m; break; }
                }
                if (check_len >= 3 && lit_len > 0) break;
                i++;
                lit_len++;
            }
            dst[o++] = (uint8_t)(lit_len & 0x3fu);
            for (size_t k = 0; k < lit_len; k++) dst[o++] = src[lit_start + k];
        }
    }
    return o;
}

__attribute__((noinline))
static int rle_lz_decompress(const uint8_t *src, size_t len, uint8_t *dst, size_t max_out, size_t *out_len) {
    size_t i = 0, o = 0;
    while (i < len) {
        uint8_t tag = src[i++];
        if (tag & 0x80u) {
            if (i >= len) return -1;
            size_t mlen = (size_t)(tag & 0x0fu) + 3;
            size_t dist = (size_t)src[i++];
            if (dist == 0 || dist > o || o + mlen > max_out) return -1;
            for (size_t k = 0; k < mlen; k++) {
                dst[o] = dst[o - dist];
                o++;
            }
        } else {
            size_t l = (size_t)(tag & 0x3fu);
            if (l == 0 || i + l > len || o + l > max_out) return -1;
            for (size_t k = 0; k < l; k++) dst[o++] = src[i++];
        }
    }
    *out_len = o;
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const char *in = argv[1];
    size_t len = strlen(in);
    if (len > 512) return 3;
    uint8_t comp[1200];
    uint8_t decomp[1200];
    size_t clen = rle_lz_compress((const uint8_t *)in, len, comp);
    size_t dlen = 0;
    int rc = rle_lz_decompress(comp, clen, decomp, sizeof(decomp) - 1, &dlen);
    decomp[dlen] = '\0';
    printf("rc=%d clen=%zu dlen=%zu match=%d out=%s\n",
           rc, clen, dlen, (dlen == len && memcmp(in, decomp, len) == 0) ? 1 : 0, (const char *)decomp);
    return rc == 0 ? 0 : 4;
}
"""

BIT_HASH_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <string.h>

static uint32_t CRC_TABLE[256];
static int CRC_READY = 0;

__attribute__((noinline))
static void init_crc_table(void) {
    if (CRC_READY) return;
    for (uint32_t i = 0; i < 256; i++) {
        uint32_t c = i;
        for (int b = 0; b < 8; b++) {
            c = (c & 1u) ? (0xedb88320u ^ (c >> 1)) : (c >> 1);
        }
        CRC_TABLE[i] = c;
    }
    CRC_READY = 1;
}

__attribute__((noinline))
static uint32_t compute_crc32(const uint8_t *data, size_t len) {
    init_crc_table();
    uint32_t crc = 0xffffffffu;
    for (size_t i = 0; i < len; i++) {
        crc = CRC_TABLE[(crc ^ data[i]) & 0xffu] ^ (crc >> 8);
    }
    return crc ^ 0xffffffffu;
}

__attribute__((noinline))
static uint64_t rotl64(uint64_t x, int r) {
    return (x << r) | (x >> (64 - r));
}

__attribute__((noinline))
static uint64_t mix_digest64(const uint8_t *data, size_t len, uint32_t crc) {
    uint64_t h = 0xcbf29ce484222325ULL ^ ((uint64_t)crc << 17);
    for (size_t i = 0; i < len; i++) {
        h ^= (uint64_t)data[i] + 0x9e3779b97f4a7c15ULL;
        h = rotl64(h, 27) * 0xbf58476d1ce4e5b9ULL;
    }
    h ^= h >> 30;
    h *= 0xbf58476d1ce4e5b9ULL;
    h ^= h >> 27;
    h *= 0x94d049bb133111ebULL;
    h ^= h >> 31;
    return h;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    const uint8_t *s = (const uint8_t *)argv[1];
    size_t len = strlen(argv[1]);
    uint32_t c = compute_crc32(s, len);
    uint64_t d = mix_digest64(s, len, c);
    printf("%08x:%016llx\n", c, (unsigned long long)d);
    return 0;
}
"""

TOK_EVAL_C = r"""
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

typedef struct {
    const char *cur;
    int64_t reg[4];
    int err;
} EvalVM;

static int64_t eval_node(EvalVM *vm, int depth);

__attribute__((noinline))
static void skip_ws(EvalVM *vm) {
    while (*vm->cur == ' ' || *vm->cur == '\t') vm->cur++;
}

__attribute__((noinline))
static int64_t dispatch_opcode(EvalVM *vm, int code, int64_t a, int64_t b) {
    switch (code) {
        case 0: return a + b;
        case 1: return a - b;
        case 2: return a * b;
        case 3: return b ? (a / b) : 0;
        case 4: return b ? (a % b) : 0;
        case 5: return a & b;
        case 6: return a | b;
        case 7: return a ^ b;
        case 8: return a << (b & 31);
        case 9: return (int64_t)((uint64_t)a >> (b & 31));
        case 10: return a < b ? a : b;
        case 11: return a > b ? a : b;
        default: vm->err = 1; return 0;
    }
}

__attribute__((noinline))
static int parse_code_char(char ch) {
    switch (ch) {
        case 'A': return 0;
        case 'S': return 1;
        case 'M': return 2;
        case 'D': return 3;
        case 'R': return 4;
        case 'N': return 5;
        case 'O': return 6;
        case 'X': return 7;
        case 'L': return 8;
        case 'U': return 9;
        case 'm': return 10;
        case 'x': return 11;
        default: return -1;
    }
}

__attribute__((noinline))
static int64_t eval_node(EvalVM *vm, int depth) {
    if (depth > 32) { vm->err = 2; return 0; }
    skip_ws(vm);
    char ch = *vm->cur;
    if (ch == '\0') { vm->err = 3; return 0; }
    if (ch == '(') {
        vm->cur++;
        skip_ws(vm);
        char opch = *vm->cur;
        int code = parse_code_char(opch);
        if (code < 0) { vm->err = 4; return 0; }
        vm->cur++;
        int64_t a = eval_node(vm, depth + 1);
        int64_t b = eval_node(vm, depth + 1);
        skip_ws(vm);
        if (*vm->cur == ')') vm->cur++;
        else vm->err = 5;
        return dispatch_opcode(vm, code, a, b);
    }
    if (ch == 'r' && vm->cur[1] >= '0' && vm->cur[1] <= '3') {
        int idx = vm->cur[1] - '0';
        vm->cur += 2;
        return vm->reg[idx];
    }
    char *endp = NULL;
    int64_t val = strtoll(vm->cur, &endp, 0);
    if (endp == vm->cur) { vm->err = 6; return 0; }
    vm->cur = endp;
    return val;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    EvalVM vm;
    vm.cur = argv[1];
    vm.reg[0] = 7;
    vm.reg[1] = 19;
    vm.reg[2] = -5;
    vm.reg[3] = 1024;
    vm.err = 0;
    int64_t ans = eval_node(&vm, 0);
    printf("val=%lld err=%d\n", (long long)ans, vm.err);
    return vm.err ? 1 : 0;
}
"""

LZ_INPUTS = [
    "",
    "a",
    "aaaaaa",
    "abababababababab",
    "hello world",
    "the quick brown fox jumps over the lazy dog",
    "abcabcabcabcabcabcabcabc123123123",
    "0123456789" * 6,
    "xyz" * 25,
    "compress_me_please_compress_me_please_compress",
    "AAAABBBBCCCCDDDDEEEEFFFFGGGG",
    "11223344556677889900aabbccddeeff",
    "foo_bar_baz_foo_bar_baz_qux_quux",
    "short",
    "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    "mixed123mixed456mixed123mixed456",
    "line1;line2;line1;line2;line3",
    "alpha-beta-gamma-alpha-beta-delta",
    "((((nested))))((((nested))))",
    "single_unique_chars_abcdefghijklmnop",
]

HASH_INPUTS = [
    "",
    "a",
    "abc",
    "message digest",
    "abcdefghijklmnopqrstuvwxyz",
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
    "The quick brown fox jumps over the lazy dog",
    "The quick brown fox jumps over the lazy cog",
    "123456789",
    "0",
    "00",
    "ff00ff00ff00ff00",
    "deadbeefcafebabe",
    "hand-of-zeus-n10",
    "crc32_splitmix_test_vector_1",
    "crc32_splitmix_test_vector_2",
    "zzzzzzzzzzzzzzzzzzzzzzzzzzzzzzzz",
    "!\x40#$%^&*()-_=+[]{}|;:,.<>?/",
    "prefix_same_suffix_a",
    "prefix_same_suffix_b",
]

TOK_INPUTS = [
    "42",
    "-99",
    "(A 10 20)",
    "(S 100 37)",
    "(M -6 7)",
    "(D 144 12)",
    "(D 10 0)",
    "(R 107 10)",
    "(R 10 0)",
    "(N 0xff 0x0f)",
    "(O 0xa0 0x05)",
    "(X 0x1234 0x00ff)",
    "(L 3 4)",
    "(U -1 56)",
    "(m r0 r2)",
    "(x r1 r3)",
    "(A (M r0 r1) (S r3 r2))",
    "(X (L 1 8) (m 500 (D r3 r0)))",
    "(Z 1 2)",
    "(A 1 2",
]


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    return int(m.group(1)) / (1024.0 * 1024.0) if m else 0.0


def run_suite_target(
    headless: Path,
    tmp_dir: Path,
    name: str,
    c_src: str,
    inputs: list[str],
) -> tuple[int, float, dict]:
    src = tmp_dir / f"{name}.c"
    orig = tmp_dir / f"{name}_orig"
    export_dir = tmp_dir / f"{name}_export"
    src.write_text(c_src, encoding="utf-8")

    subprocess.run(
        ["cc", "-O2", "-Wall", "-Wextra", "-o", str(orig), str(src)],
        check=True,
        capture_output=True,
        text=True,
    )
    subprocess.run(["strip", "-x", str(orig)], check=True)
    subprocess.run(["strip", str(orig)], check=False)

    t0 = time.monotonic()
    exp = subprocess.run(
        ["/usr/bin/time", "-l", str(headless), "export-c", str(orig), "--out", str(export_dir), "--verify-compile"],
        text=True,
        capture_output=True,
        timeout=120,
    )
    dt = time.monotonic() - t0
    rss = parse_peak_rss_mib(exp.stderr)
    if exp.returncode != 0:
        raise RuntimeError(f"{name} export-c failed (rc={exp.returncode}):\n{exp.stdout}\n{exp.stderr}")

    manifest = json.loads((export_dir / "manifest.json").read_text(encoding="utf-8"))
    make_res = subprocess.run(["make", "-C", str(export_dir)], text=True, capture_output=True, check=False)
    if make_res.returncode != 0:
        raise RuntimeError(f"{name} make failed:\n{make_res.stdout}\n{make_res.stderr}")

    makefile_txt = (export_dir / "Makefile").read_text(encoding="utf-8")
    m_target = re.search(r"^TARGET\s*=\s*(\S+)", makefile_txt, re.M)
    rebuilt = export_dir / (m_target.group(1) if m_target else "rebuilt")
    if not rebuilt.is_file():
        raise RuntimeError(f"{name} missing rebuilt binary {rebuilt}")

    passed = 0
    for idx, vec in enumerate(inputs):
        o = subprocess.run([str(orig), vec], text=True, capture_output=True, timeout=15)
        r = subprocess.run([str(rebuilt), vec], text=True, capture_output=True, timeout=15)
        if o.returncode != r.returncode or o.stdout != r.stdout:
            raise RuntimeError(
                f"{name} input[{idx}] {vec!r} mismatch:\n"
                f"  orig (rc={o.returncode}): {o.stdout!r}\n"
                f"  rebuilt (rc={r.returncode}): {r.stdout!r}"
            )
        passed += 1
    return passed, rss, {"sec": round(dt, 3), "funcs": len(manifest["functions"]), "compile_ok": manifest["compile_ok"]}


def main() -> int:
    headless = REPO_ROOT / "target" / "release" / "zeus-headless"
    if not headless.is_file():
        print(f"MISSING binary: {headless}", file=sys.stderr)
        return 1

    total_passed = 0
    max_rss = 0.0
    details = []
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        for name, src, vecs in [
            ("lz_codec", LZ_CODEC_C, LZ_INPUTS),
            ("bit_hash", BIT_HASH_C, HASH_INPUTS),
            ("tok_eval", TOK_EVAL_C, TOK_INPUTS),
        ]:
            passed, rss, info = run_suite_target(headless, tmp_dir, name, src, vecs)
            total_passed += passed
            max_rss = max(max_rss, rss)
            details.append(f"{name}:{passed}/{len(vecs)}@{rss:.1f}MiB/{info['sec']}s")
            assert rss < 200.0, f"{name} Peak RSS {rss:.2f} MiB >= 200 MiB"

    print(f"[N10-2] Multi-Algo C11 Gauntlet: PASS (total={total_passed}/60, max_rss={max_rss:.2f} MiB, {', '.join(details)})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
