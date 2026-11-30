#!/usr/bin/env python3
"""
Phase N10 Suite 1: Scientific Calculator 1-Click Verbatim C11 Export & Recompilation.

Builds the N9 -O2 stripped ARM64 scientific calculator, runs:
  zeus-headless export-c <stripped> --out <export_dir> --verify-compile
Runs `make -C <export_dir>` on the 100% untouched emitted C11 project, asserts zero
pseudo-intrinsics in funcs.c, Peak RSS < 200 MiB, and 100% identical stdout and
exit codes against the stripped original binary across 60 --eval vectors + 4
multi-step stateful stdin sessions.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
import tempfile
import time
from pathlib import Path

sys.dont_write_bytecode = True

REPO_ROOT = Path(__file__).resolve().parents[2]
N9_PATH = REPO_ROOT / "benchmarks" / "n9" / "verify_n9_calculator_roundtrip.py"


def load_n9_calc():
    spec = importlib.util.spec_from_file_location("n9_calc", N9_PATH)
    mod = importlib.util.module_from_spec(spec)
    assert spec.loader is not None
    spec.loader.exec_module(mod)
    return mod


EVAL_VECTORS = [
    "0",
    "1",
    "-1",
    "42",
    "-42",
    "1+2*3",
    "(1+2)*3",
    "100-45+12",
    "120/5/3",
    "99%10",
    "2*3*4*5",
    "((10+20)*(30-15))/5",
    "abs(0)",
    "abs(12345)",
    "abs(-12345)",
    "abs(-9223372036854775807)",
    "abs(10-99)",
    "sq(0)",
    "sq(1)",
    "sq(-1)",
    "sq(12)",
    "sq(-15)",
    "sq(1024)",
    "pop(0)",
    "pop(1)",
    "pop(255)",
    "pop(1023)",
    "pop(0xdeadbeef)",
    "pop(0x5555555555555555)",
    "pop(-1)",
    "fib(0)",
    "fib(1)",
    "fib(2)",
    "fib(5)",
    "fib(10)",
    "fib(20)",
    "fib(35)",
    "fib(40)",
    "fib(-3)",
    "fib(100)",
    "sq(fib(6))+abs(-17)",
    "fib(pop(0x3ff))",
    "abs(sq(-7)-100)",
    "pop(sq(16)-1)",
    "fib(abs(-12))%97",
    "sq(2+3)*abs(-4)",
    "1<<0",
    "0xff&0x0f",
    "0xaa|0x55",
    "0x1234^0x00ff",
    "100/0",
    "100%0",
    "-100/3",
    "-100%3",
    "fib(pop(15)+sq(2))",
    "sq(abs(-9)+fib(4))",
    "abs(sq(3)-sq(5))*pop(0x7f)",
    "fib(15)-fib(14)-fib(13)",
    "((sq(8)-abs(-14))*fib(7))%1000",
    "pop(sq(abs(-11))+fib(11))",
]

SESSIONS = [
    "10+20\nSTO0\n5*5\nSTO1\nans+100\nHEX\nCHK\nDEC\nans\n",
    "fib(10)\nSTO0\nsq(ans)\nSTO2\nHEX\nans\nCHK\nDEC\npop(0xdeadbeef)\nSTO3\nCHK\n",
    "abs(-42)\nSTO0\nSTO1\nSTO2\nSTO3\nHEX\nCHK\nDEC\nfib(12)\nans*2\nCHK\n",
    "1+2+3\n10/0\n99%0\npop(-1)\nSTO0\nHEX\nCHK\n",
]


def run_cli_time(args: list[str], cwd: Path | None = None) -> tuple[subprocess.CompletedProcess[str], float, float]:
    t0 = time.monotonic()
    proc = subprocess.run(
        ["/usr/bin/time", "-l", *args],
        cwd=str(cwd) if cwd else None,
        text=True,
        capture_output=True,
        timeout=120,
    )
    dt = time.monotonic() - t0
    rss = parse_peak_rss_mib(proc.stderr)
    return proc, dt, rss


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    if not m:
        return 0.0
    return int(m.group(1)) / (1024.0 * 1024.0)


def run_bin(binary: Path, args: list[str], stdin_data: str | None = None) -> tuple[int, str]:
    proc = subprocess.run(
        [str(binary), *args],
        input=stdin_data,
        text=True,
        capture_output=True,
        timeout=30,
    )
    return proc.returncode, proc.stdout


def main() -> int:
    assert len(EVAL_VECTORS) == 60, f"expected 60 vectors, got {len(EVAL_VECTORS)}"
    assert len(SESSIONS) == 4, f"expected 4 sessions, got {len(SESSIONS)}"

    headless = REPO_ROOT / "target" / "release" / "zeus-headless"
    if not headless.is_file():
        print(f"MISSING binary: {headless}", file=sys.stderr)
        return 1

    n9 = load_n9_calc()
    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)
        src_c = tmp_dir / "calc.c"
        orig_bin = tmp_dir / "calc_orig"
        export_dir = tmp_dir / "exported_calc"
        src_c.write_text(n9.CALC_C, encoding="utf-8")

        cc_res = subprocess.run(
            ["cc", "-O2", "-Wall", "-Wextra", "-o", str(orig_bin), str(src_c)],
            text=True,
            capture_output=True,
            check=False,
        )
        if cc_res.returncode != 0:
            print("Original compile failed:\n" + cc_res.stderr, file=sys.stderr)
            return 1
        subprocess.run(["strip", "-x", str(orig_bin)], check=True)
        subprocess.run(["strip", str(orig_bin)], check=False)

        # Verify symbols are stripped
        nm_res = subprocess.run(["nm", str(orig_bin)], text=True, capture_output=True, check=False)
        for hidden in ("op_fib", "op_popcnt", "exec_line", "parse_expr", "eval_unary_name"):
            if hidden in nm_res.stdout:
                print(f"Binary not stripped properly: {hidden} found in nm", file=sys.stderr)
                return 1

        exp_proc, exp_sec, exp_rss = run_cli_time(
            [str(headless), "export-c", str(orig_bin), "--out", str(export_dir), "--verify-compile"]
        )
        if exp_proc.returncode != 0:
            print(f"export-c failed (rc={exp_proc.returncode}):\n{exp_proc.stdout}\n{exp_proc.stderr}", file=sys.stderr)
            return 1

        manifest_path = export_dir / "manifest.json"
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
        funcs_c = (export_dir / "funcs.c").read_text(encoding="utf-8")
        for forbidden in ("arm64_pl(", "arm64_ne(", "arm64_sub_flags(", "arm64_and_flags(", "vector_splat_u64("):
            if forbidden in funcs_c:
                print(f"Forbidden pseudo-intrinsic `{forbidden}` leaked into funcs.c", file=sys.stderr)
                return 1

        # Also verify standalone `make` on untouched emitted project
        make_res = subprocess.run(
            ["make", "-C", str(export_dir)],
            text=True,
            capture_output=True,
            check=False,
        )
        if make_res.returncode != 0:
            print(f"make failed:\n{make_res.stdout}\n{make_res.stderr}", file=sys.stderr)
            return 1

        makefile_txt = (export_dir / "Makefile").read_text(encoding="utf-8")
        m_target = re.search(r"^TARGET\s*=\s*(\S+)", makefile_txt, re.M)
        target_name = m_target.group(1) if m_target else "rebuilt"
        rebuilt_bin = export_dir / target_name
        if not rebuilt_bin.is_file():
            print(f"Missing rebuilt binary: {rebuilt_bin}", file=sys.stderr)
            return 1

        eval_passes = 0
        for idx, expr in enumerate(EVAL_VECTORS):
            o_rc, o_out = run_bin(orig_bin, ["--eval", expr])
            r_rc, r_out = run_bin(rebuilt_bin, ["--eval", expr])
            if o_rc != r_rc or o_out != r_out:
                print(
                    f"EVAL MISMATCH [{idx}] {expr!r}:\n  orig (rc={o_rc}): {o_out!r}\n  rebuilt (rc={r_rc}): {r_out!r}",
                    file=sys.stderr,
                )
                return 1
            eval_passes += 1

        sess_passes = 0
        for idx, sess in enumerate(SESSIONS):
            o_rc, o_out = run_bin(orig_bin, [], stdin_data=sess)
            r_rc, r_out = run_bin(rebuilt_bin, [], stdin_data=sess)
            if o_rc != r_rc or o_out != r_out:
                print(
                    f"SESSION MISMATCH [{idx}]:\n  orig (rc={o_rc}): {o_out!r}\n  rebuilt (rc={r_rc}): {r_out!r}",
                    file=sys.stderr,
                )
                return 1
            sess_passes += 1

        assert exp_rss < 200.0, f"Peak RSS {exp_rss:.2f} MiB exceeded 200 MiB budget"
        print(
            f"[N10-1] Scientific Calculator Verbatim Export: PASS "
            f"(funcs={len(manifest['functions'])}, idiomatic={manifest['idiomatic_clean_count']}, "
            f"assisted={manifest['runtime_assisted_count']}, compile_ok={manifest['compile_ok']}, "
            f"eval={eval_passes}/60, sessions={sess_passes}/4, "
            f"export_s={exp_sec:.3f}, rss={exp_rss:.2f} MiB)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
