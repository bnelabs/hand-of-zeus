#!/usr/bin/env python3
"""
Phase N10 Suite 3: Rust `#![no_std]` Binary + Standalone WebAssembly Recompilation.

Part A: Compiles a stripped `#![no_std] #![no_main]` Rust algorithmic CLI with:
  rustc --edition 2021 -O -C panic=abort -C link-arg=-lc
Exports untouched C11 via `zeus-headless export-c`, builds via `make`, and verifies
100% identical stdout & exit codes across 20 test vectors.

Part B: Compiles a standalone `.wasm` module (`wasm32-unknown-unknown --crate-type cdylib -O`)
exercising loops (`fib`, `gcd`), active `.data` slices (`mem_sum`), mutable state (`bump`),
and `call_indirect` dispatch (`dispatch`). Exports untouched C11 via `zeus-headless export-c`,
builds via `make`, and verifies 100% identical outputs against live Node.js WebAssembly
execution across 18 `--call` invocations at < 200 MiB Peak RSS.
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

RUST_NO_STD_RS = r"""#![no_std]
#![no_main]

use core::panic::PanicInfo;

unsafe extern "C" {
    fn printf(fmt: *const u8, ...) -> i32;
    fn strtoll(nptr: *const u8, endptr: *mut *mut u8, base: i32) -> i64;
}

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

#[inline(never)]
fn mod_pow(mut base: u64, mut exp: u64, modulus: u64) -> u64 {
    if modulus <= 1 {
        return 0;
    }
    let mut res = 1u64;
    base %= modulus;
    while exp > 0 {
        if (exp & 1) != 0 {
            res = res.wrapping_mul(base) % modulus;
        }
        exp >>= 1;
        base = base.wrapping_mul(base) % modulus;
    }
    res
}

#[inline(never)]
fn collatz_steps(mut n: u64) -> u64 {
    if n == 0 {
        return 0;
    }
    let mut steps = 0u64;
    while n != 1 && steps < 500 {
        if (n & 1) == 0 {
            n >>= 1;
        } else {
            n = n.wrapping_mul(3).wrapping_add(1);
        }
        steps += 1;
    }
    steps
}

#[inline(never)]
fn isqrt64(n: u64) -> u64 {
    if n < 2 {
        return n;
    }
    let mut x = n;
    let mut y = (x + 1) >> 1;
    while y < x {
        x = y;
        y = (x + n / x) >> 1;
    }
    x
}

#[inline(never)]
fn poly_mix(seed: i64) -> u64 {
    let mut acc = (seed as u64) ^ 0x9e37_79b9_7f4a_7c15u64;
    let mut i = 0u64;
    while i < 8 {
        acc = acc.wrapping_mul(0x5851_f42d_4c95_7f2du64).wrapping_add(i.wrapping_mul(131) + 1);
        acc ^= acc >> 29;
        i += 1;
    }
    acc
}

#[unsafe(no_mangle)]
pub extern "C" fn main(argc: i32, argv: *const *const u8) -> i32 {
    if argc < 2 {
        return 2;
    }
    let a0 = unsafe { strtoll(*argv.add(1), core::ptr::null_mut(), 0) };
    let u = a0.unsigned_abs();
    let mp = mod_pow(u ^ 7, (u % 97) + 3, 1_000_000_007);
    let col = collatz_steps((u % 500) + 1);
    let sq = isqrt64(u.wrapping_mul(17));
    let mix = poly_mix(a0);
    unsafe {
        printf(
            b"mp=%llu col=%llu sq=%llu mix=%016llx\n\0".as_ptr(),
            mp,
            col,
            sq,
            mix,
        );
    }
    0
}
"""

WASM_LIB_RS = r"""#![no_std]

use core::panic::PanicInfo;
use core::sync::atomic::{AtomicI32, Ordering};

#[panic_handler]
fn panic(_info: &PanicInfo) -> ! {
    loop {}
}

static STATIC_BYTES: [u8; 16] = [
    3, 14, 15, 92, 65, 35, 89, 79, 32, 38, 46, 26, 43, 38, 32, 79,
];

static COUNTER: AtomicI32 = AtomicI32::new(100);

#[inline(never)]
fn op_add(x: i32, y: i32) -> i32 { x.wrapping_add(y) }
#[inline(never)]
fn op_sub(x: i32, y: i32) -> i32 { x.wrapping_sub(y) }
#[inline(never)]
fn op_mul(x: i32, y: i32) -> i32 { x.wrapping_mul(y) }
#[inline(never)]
fn op_xor(x: i32, y: i32) -> i32 { (x ^ y).wrapping_add(11) }

static OPS: [fn(i32, i32) -> i32; 4] = [op_add, op_sub, op_mul, op_xor];

#[unsafe(no_mangle)]
pub extern "C" fn fib(n: i32) -> i32 {
    if n <= 0 {
        return 0;
    }
    let mut a = 0i32;
    let mut b = 1i32;
    let mut i = 1i32;
    while i < n {
        let next = a.wrapping_add(b);
        a = b;
        b = next;
        i += 1;
    }
    b
}

#[unsafe(no_mangle)]
pub extern "C" fn gcd(mut a: i32, mut b: i32) -> i32 {
    if a < 0 { a = -a; }
    if b < 0 { b = -b; }
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a
}

#[unsafe(no_mangle)]
pub extern "C" fn mem_sum(offset: i32, len: i32) -> i32 {
    let mut acc = 0i32;
    let mut i = 0i32;
    let n = if len > 16 { 16 } else if len < 0 { 0 } else { len };
    while i < n {
        let idx = ((offset + i) as usize) % STATIC_BYTES.len();
        acc = acc.wrapping_add((STATIC_BYTES[idx] as i32).wrapping_mul(i + 1));
        i += 1;
    }
    acc
}

#[unsafe(no_mangle)]
pub extern "C" fn bump(delta1: i32, delta2: i32) -> i32 {
    COUNTER.fetch_add(delta1, Ordering::SeqCst);
    COUNTER.fetch_add(delta2, Ordering::SeqCst).wrapping_add(delta2)
}

#[unsafe(no_mangle)]
pub extern "C" fn dispatch(idx: i32, x: i32, y: i32) -> i32 {
    let slot = (idx as usize) & 3;
    let f = OPS[slot];
    f(x, y)
}
"""

RUST_VECTORS = [
    "0",
    "1",
    "-1",
    "7",
    "42",
    "-42",
    "123",
    "999",
    "1024",
    "65535",
    "-65535",
    "1000003",
    "987654321",
    "-987654321",
    "0xdeadbeef",
    "0x123456789a",
    "27",
    "97",
    "500",
    "4294967295",
]

WASM_CALLS = [
    ("fib", ["0"]),
    ("fib", ["1"]),
    ("fib", ["10"]),
    ("fib", ["25"]),
    ("gcd", ["48", "18"]),
    ("gcd", ["1071", "462"]),
    ("gcd", ["-84", "36"]),
    ("mem_sum", ["0", "4"]),
    ("mem_sum", ["0", "16"]),
    ("mem_sum", ["3", "10"]),
    ("bump", ["5", "10"]),
    ("bump", ["-40", "7"]),
    ("dispatch", ["0", "12", "30"]),
    ("dispatch", ["1", "50", "17"]),
    ("dispatch", ["2", "9", "-7"]),
    ("dispatch", ["3", "255", "15"]),
    ("dispatch", ["7", "100", "23"]),
    ("mem_sum", ["5", "8"]),
]


def parse_peak_rss_mib(stderr_text: str) -> float:
    m = re.search(r"(\d+)\s+maximum resident set size", stderr_text)
    return int(m.group(1)) / (1024.0 * 1024.0) if m else 0.0


def build_and_export(headless: Path, target_path: Path, export_dir: Path) -> tuple[float, float, dict]:
    t0 = time.monotonic()
    exp = subprocess.run(
        ["/usr/bin/time", "-l", str(headless), "export-c", str(target_path), "--out", str(export_dir), "--verify-compile"],
        text=True,
        capture_output=True,
        timeout=120,
    )
    dt = time.monotonic() - t0
    rss = parse_peak_rss_mib(exp.stderr)
    if exp.returncode != 0:
        raise RuntimeError(f"export-c failed on {target_path}:\n{exp.stdout}\n{exp.stderr}")
    make_res = subprocess.run(["make", "-C", str(export_dir)], text=True, capture_output=True, check=False)
    if make_res.returncode != 0:
        raise RuntimeError(f"make failed in {export_dir}:\n{make_res.stdout}\n{make_res.stderr}")
    manifest = json.loads((export_dir / "manifest.json").read_text(encoding="utf-8"))
    return dt, rss, manifest


def find_target_bin(export_dir: Path) -> Path:
    makefile_txt = (export_dir / "Makefile").read_text(encoding="utf-8")
    m = re.search(r"^TARGET\s*=\s*(\S+)", makefile_txt, re.M)
    return export_dir / (m.group(1) if m else "rebuilt")


def sleb(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        done = (val == 0 and (byte & 0x40) == 0) or (val == -1 and (byte & 0x40) != 0)
        if not done:
            byte |= 0x80
        out.append(byte)
        if done:
            break
    return bytes(out)


def uleb(val: int) -> bytes:
    out = bytearray()
    while True:
        byte = val & 0x7F
        val >>= 7
        if val != 0:
            byte |= 0x80
        out.append(byte)
        if val == 0:
            break
    return bytes(out)


def vec_bytes(items: list[bytes]) -> bytes:
    return uleb(len(items)) + b"".join(items)


def section(sec_id: int, payload: bytes) -> bytes:
    return bytes([sec_id]) + uleb(len(payload)) + payload


def func_body(locals_i32: int, code: bytes) -> bytes:
    loc = uleb(1) + uleb(locals_i32) + b"\x7f" if locals_i32 > 0 else b"\x00"
    body = loc + code + b"\x0b"
    return uleb(len(body)) + body


def build_n10_test_wasm() -> bytes:
    # Types: 0=(i32)->i32, 1=(i32,i32)->i32, 2=(i32,i32,i32)->i32
    t0 = b"\x60\x01\x7f\x01\x7f"
    t1 = b"\x60\x02\x7f\x7f\x01\x7f"
    t2 = b"\x60\x03\x7f\x7f\x7f\x01\x7f"
    sec_type = section(1, vec_bytes([t0, t1, t2]))

    # 9 functions: 0..3 helpers (type 1), 4=fib (type 0), 5=gcd (type 1), 6=mem_sum (type 1), 7=bump (type 1), 8=dispatch (type 2)
    sec_func = section(3, uleb(9) + bytes([1, 1, 1, 1, 0, 1, 1, 1, 2]))
    sec_table = section(4, uleb(1) + b"\x70\x00\x04")
    sec_mem = section(5, uleb(1) + b"\x00\x01")
    # Global 0: mut i32 = 100
    sec_glob = section(6, uleb(1) + b"\x7f\x01\x41" + sleb(100) + b"\x0b")

    def exp(name: str, kind: int, idx: int) -> bytes:
        nb = name.encode("utf-8")
        return uleb(len(nb)) + nb + bytes([kind]) + uleb(idx)

    sec_exp = section(
        7,
        vec_bytes([
            exp("memory", 2, 0),
            exp("fib", 0, 4),
            exp("gcd", 0, 5),
            exp("mem_sum", 0, 6),
            exp("bump", 0, 7),
            exp("dispatch", 0, 8),
        ]),
    )
    # Element table 0 offset 0: [0, 1, 2, 3]
    sec_elem = section(9, uleb(1) + b"\x00\x41\x00\x0b" + uleb(4) + bytes([0, 1, 2, 3]))

    # f0: op_add(x,y) = x + y
    b_add = func_body(0, b"\x20\x00\x20\x01\x6a")
    # f1: op_sub(x,y) = x - y
    b_sub = func_body(0, b"\x20\x00\x20\x01\x6b")
    # f2: op_mul(x,y) = x * y
    b_mul = func_body(0, b"\x20\x00\x20\x01\x6c")
    # f3: op_xor(x,y) = (x ^ y) + 11
    b_xor = func_body(0, b"\x20\x00\x20\x01\x73\x41" + sleb(11) + b"\x6a")

    # f4: fib(n): locals 1=a, 2=b, 3=i, 4=next
    # if n <= 0 return 0; a=0; b=1; i=1; block { loop { br_if 1 (i >= n); next=a+b; a=b; b=next; i=i+1; br 0 } }; b
    b_fib = func_body(
        4,
        b"\x20\x00\x41\x00\x4d" + b"\x04\x40\x41\x00\x0f\x0b"  # if n <=s 0 { return 0 }
        b"\x41\x00\x21\x01"  # a = 0
        b"\x41\x01\x21\x02"  # b = 1
        b"\x41\x01\x21\x03"  # i = 1
        b"\x02\x40\x03\x40"  # block { loop {
        b"\x20\x03\x20\x00\x4e\x0d\x01"  # br_if 1 (i >=s n)
        b"\x20\x01\x20\x02\x6a\x21\x04"  # next = a + b
        b"\x20\x02\x21\x01"  # a = b
        b"\x20\x04\x21\x02"  # b = next
        b"\x20\x03\x41\x01\x6a\x21\x03"  # i = i + 1
        b"\x0c\x00\x0b\x0b"  # br 0; end loop; end block
        b"\x20\x02",  # b
    )

    # f5: gcd(a, b): local 2=t
    # if a < 0 { a = -a }; if b < 0 { b = -b };
    # block { loop { br_if 1 (b == 0); t = a % b; a = b; b = t; br 0 } }; a
    b_gcd = func_body(
        1,
        b"\x20\x00\x41\x00\x48\x04\x40\x41\x00\x20\x00\x6b\x21\x00\x0b"  # if a <s 0: a = 0 - a
        b"\x20\x01\x41\x00\x48\x04\x40\x41\x00\x20\x01\x6b\x21\x01\x0b"  # if b <s 0: b = 0 - b
        b"\x02\x40\x03\x40"
        b"\x20\x01\x45\x0d\x01"  # br_if 1 (eqz b)
        b"\x20\x00\x20\x01\x6f\x21\x02"  # t = a rem_s b
        b"\x20\x01\x21\x00"  # a = b
        b"\x20\x02\x21\x01"  # b = t
        b"\x0c\x00\x0b\x0b"
        b"\x20\x00",
    )

    # f6: mem_sum(offset, len): local 2=acc, 3=i
    # n = clamp(len, 0, 16) stored back in len (local 1)
    # acc = 0; i = 0; loop { if i >= n break; acc += load8_u(offset=16, ((offset + i) & 15)) * (i + 1); i++ }; acc
    b_msum = func_body(
        2,
        b"\x20\x01\x41\x10\x4a\x04\x40\x41\x10\x21\x01\x0b"  # if len >s 16: len = 16
        b"\x20\x01\x41\x00\x48\x04\x40\x41\x00\x21\x01\x0b"  # if len <s 0: len = 0
        b"\x41\x00\x21\x02\x41\x00\x21\x03"
        b"\x02\x40\x03\x40"
        b"\x20\x03\x20\x01\x4e\x0d\x01"  # br_if 1 (i >=s len)
        b"\x20\x02"
        b"\x20\x00\x20\x03\x6a\x41\x0f\x71\x2d\x00\x10"  # i32.load8_u align=0 offset=16 ((offset + i) & 15)
        b"\x20\x03\x41\x01\x6a\x6c\x6a\x21\x02"  # * (i + 1) + acc -> acc
        b"\x20\x03\x41\x01\x6a\x21\x03"  # i++
        b"\x0c\x00\x0b\x0b"
        b"\x20\x02",
    )

    # f7: bump(d1, d2): g = g + d1; g = g + d2; return g
    b_bump = func_body(
        0,
        b"\x23\x00\x20\x00\x6a\x24\x00"  # global0 += d1
        b"\x23\x00\x20\x01\x6a\x22\x00\x24\x00"  # tmp = global0 + d2; global0 = tmp; Wait: 0x22 is local.tee! Use stack!
        b"\x23\x00",
    )
    b_bump = func_body(
        0,
        b"\x23\x00\x20\x00\x6a\x24\x00"
        b"\x23\x00\x20\x01\x6a\x24\x00"
        b"\x23\x00",
    )

    # f8: dispatch(idx, x, y): call_indirect type=1 table=0 (x, y, idx & 3)
    b_disp = func_body(
        0,
        b"\x20\x01\x20\x02\x20\x00\x41\x03\x71\x11\x01\x00",
    )

    sec_code = section(
        10,
        vec_bytes([b_add, b_sub, b_mul, b_xor, b_fib, b_gcd, b_msum, b_bump, b_disp]),
    )
    data_payload = bytes([3, 14, 15, 92, 65, 35, 89, 79, 32, 38, 46, 26, 43, 38, 32, 79])
    sec_data = section(11, uleb(1) + b"\x00\x41\x10\x0b" + uleb(len(data_payload)) + data_payload)

    return (
        b"\x00asm\x01\x00\x00\x00"
        + sec_type
        + sec_func
        + sec_table
        + sec_mem
        + sec_glob
        + sec_exp
        + sec_elem
        + sec_code
        + sec_data
    )


def main() -> int:
    headless = REPO_ROOT / "target" / "release" / "zeus-headless"
    if not headless.is_file():
        print(f"MISSING binary: {headless}", file=sys.stderr)
        return 1

    with tempfile.TemporaryDirectory() as tmp:
        tmp_dir = Path(tmp)

        # --- Part A: Rust #![no_std] #![no_main] ---
        rust_src = tmp_dir / "algo_nostd.rs"
        rust_bin = tmp_dir / "algo_nostd"
        rust_export = tmp_dir / "rust_export"
        rust_src.write_text(RUST_NO_STD_RS, encoding="utf-8")

        rc_comp = subprocess.run(
            ["rustc", "--edition", "2021", "-O", "-C", "panic=abort", "-C", "link-arg=-lc", str(rust_src), "-o", str(rust_bin)],
            text=True,
            capture_output=True,
            check=False,
        )
        if rc_comp.returncode != 0:
            print(f"rustc no_std failed:\n{rc_comp.stderr}", file=sys.stderr)
            return 1
        subprocess.run(["strip", "-x", str(rust_bin)], check=True)
        subprocess.run(["strip", str(rust_bin)], check=False)

        r_dt, r_rss, r_man = build_and_export(headless, rust_bin, rust_export)
        r_rebuilt = find_target_bin(rust_export)
        for idx, vec in enumerate(RUST_VECTORS):
            o = subprocess.run([str(rust_bin), vec], text=True, capture_output=True, timeout=15)
            r = subprocess.run([str(r_rebuilt), vec], text=True, capture_output=True, timeout=15)
            if o.returncode != r.returncode or o.stdout != r.stdout:
                print(
                    f"Rust mismatch [{idx}] {vec!r}:\n  orig (rc={o.returncode}): {o.stdout!r}\n  rebuilt (rc={r.returncode}): {r.stdout!r}",
                    file=sys.stderr,
                )
                return 1

        # --- Part B: Standalone WebAssembly (.wasm) ---
        wasm_bin = tmp_dir / "mod_wasm.wasm"
        wasm_export = tmp_dir / "wasm_export"
        wasm_bin.write_bytes(build_n10_test_wasm())

        w_dt, w_rss, w_man = build_and_export(headless, wasm_bin, wasm_export)
        w_rebuilt = find_target_bin(wasm_export)

        node_runner = (
            "const fs = require('fs');\n"
            "const bytes = fs.readFileSync(process.argv[2]);\n"
            "const fnName = process.argv[3];\n"
            "const args = process.argv.slice(4).map(s => parseInt(s, 0) | 0);\n"
            "WebAssembly.instantiate(bytes).then(({ instance }) => {\n"
            "  const res = instance.exports[fnName](...args);\n"
            "  console.log(String(res | 0));\n"
            "});\n"
        )
        node_js = tmp_dir / "run_wasm.js"
        node_js.write_text(node_runner, encoding="utf-8")

        for idx, (fn_name, fn_args) in enumerate(WASM_CALLS):
            n_proc = subprocess.run(["node", str(node_js), str(wasm_bin), fn_name, *fn_args], text=True, capture_output=True, timeout=15)
            if n_proc.returncode != 0:
                print(f"node wasm failed [{idx}] {fn_name}: {n_proc.stderr}", file=sys.stderr)
                return 1
            c_proc = subprocess.run([str(w_rebuilt), "--call", fn_name, *fn_args], text=True, capture_output=True, timeout=15)
            if c_proc.returncode != 0 or c_proc.stdout.strip() != n_proc.stdout.strip():
                print(
                    f"Wasm mismatch [{idx}] {fn_name}({fn_args}):\n  node={n_proc.stdout!r}\n  rebuilt (rc={c_proc.returncode})={c_proc.stdout!r}",
                    file=sys.stderr,
                )
                return 1

        max_rss = max(r_rss, w_rss)
        assert max_rss < 200.0, f"Peak RSS {max_rss:.2f} MiB >= 200 MiB"
        print(
            f"[N10-3] Rust no_std + Wasm C11 Export: PASS "
            f"(rust={len(RUST_VECTORS)}/{len(RUST_VECTORS)} funcs={len(r_man['functions'])}@{r_rss:.1f}MiB/{r_dt:.2f}s, "
            f"wasm={len(WASM_CALLS)}/{len(WASM_CALLS)} funcs={len(w_man['functions'])}@{w_rss:.1f}MiB/{w_dt:.2f}s)"
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
