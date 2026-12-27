#![forbid(unsafe_code)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::process::Command;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use wasmi::{Engine, Linker, Module, Store};
use zeus_analysis::analysis::Analysis;
use zeus_decompiler::decompile_ssa;

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0, |d| d.as_nanos());
        let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &std::path::Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn leb_u32(mut v: u32, out: &mut Vec<u8>) {
    loop {
        let mut b = (v & 0x7F) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn leb_i32(mut v: i32, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn leb_i64(mut v: i64, out: &mut Vec<u8>) {
    loop {
        let b = (v & 0x7F) as u8;
        v >>= 7;
        let done = (v == 0 && (b & 0x40) == 0) || (v == -1 && (b & 0x40) != 0);
        out.push(if done { b } else { b | 0x80 });
        if done {
            break;
        }
    }
}

fn sec(id: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = vec![id];
    leb_u32(payload.len() as u32, &mut out);
    out.extend_from_slice(payload);
    out
}

fn enc_str(s: &str, out: &mut Vec<u8>) {
    leb_u32(s.len() as u32, out);
    out.extend_from_slice(s.as_bytes());
}

fn enc_type(params: &[u8], results: &[u8], out: &mut Vec<u8>) {
    out.push(0x60);
    leb_u32(params.len() as u32, out);
    out.extend_from_slice(params);
    leb_u32(results.len() as u32, out);
    out.extend_from_slice(results);
}

fn enc_body(locals: &[(u32, u8)], code: &[u8], out: &mut Vec<u8>) {
    let mut body = Vec::new();
    leb_u32(locals.len() as u32, &mut body);
    for &(cnt, vt) in locals {
        leb_u32(cnt, &mut body);
        body.push(vt);
    }
    body.extend_from_slice(code);
    body.push(0x0B); // end
    leb_u32(body.len() as u32, out);
    out.extend_from_slice(&body);
}

const I32: u8 = 0x7F;
const I64: u8 = 0x7E;
const F64: u8 = 0x7C;

/// Builds a self-contained Wasm 1.0/2.0 test module with 5 pure-compute functions:
///  0. `eqz_guard(ptr: i32, len: i32, limit: i32) -> i32`
///  1. `switch_table(op: i32, x: i32) -> i32`
///  2. `loop_accum(n: i32, seed: i32) -> i32`
///  3. `i64_signext_ops(a: i32, b: i64, c: i32) -> i64`
///  4. `global_f64_sat(delta: i32, x: f64, scale: f64) -> i32`
///  5. `f64_select_arith(a: f64, b: f64, c: f64, flag: i32) -> i32`
fn build_diff_wasm_module() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    // Section 1: Types
    let mut types = Vec::new();
    leb_u32(6, &mut types);
    enc_type(&[I32, I32, I32], &[I32], &mut types); // 0: eqz_guard
    enc_type(&[I32, I32], &[I32], &mut types); // 1: switch_table, loop_accum
    enc_type(&[I32, I64, I32], &[I64], &mut types); // 2: i64_signext_ops
    enc_type(&[I32, F64, F64], &[I32], &mut types); // 3: global_f64_sat
    enc_type(&[], &[I32], &mut types); // 4: unused helper
    enc_type(&[F64, F64, F64, I32], &[I32], &mut types); // 5: f64_select_arith
    wasm.extend(sec(1, &types));

    // Section 3: Functions
    let mut funcs = Vec::new();
    leb_u32(6, &mut funcs);
    funcs.extend([0, 1, 1, 2, 3, 5]);
    wasm.extend(sec(3, &funcs));

    // Section 5: Memory (1 page) so linear memory exists (tests no bogus g_4000 too!)
    let mut mem = Vec::new();
    leb_u32(1, &mut mem);
    mem.push(0x00);
    leb_u32(1, &mut mem);
    wasm.extend(sec(5, &mem));

    // Section 6: Globals (mutable i32 g0 = 17)
    let mut globals = Vec::new();
    leb_u32(1, &mut globals);
    globals.push(I32);
    globals.push(0x01); // mutable
    globals.push(0x41); // i32.const
    leb_i32(17, &mut globals);
    globals.push(0x0B); // end
    wasm.extend(sec(6, &globals));

    // Section 7: Exports
    let names = [
        "eqz_guard",
        "switch_table",
        "loop_accum",
        "i64_signext_ops",
        "global_f64_sat",
        "f64_select_arith",
    ];
    let mut exports = Vec::new();
    leb_u32(names.len() as u32, &mut exports);
    for (idx, name) in names.iter().enumerate() {
        enc_str(name, &mut exports);
        exports.push(0x00); // func
        leb_u32(idx as u32, &mut exports);
    }
    wasm.extend(sec(7, &exports));

    // Section 10: Code
    let mut code_sec = Vec::new();
    leb_u32(6, &mut code_sec);

    // 0: eqz_guard(ptr=0, len=1, limit=2) -> i32
    // if (len == 0) return -1;
    // if (ptr == 0) unreachable;
    // if (limit == 0) return len;
    // return (len <s limit) ? len : limit;  // using select!
    let mut c0 = Vec::new();
    c0.extend([0x20, 0x01, 0x45, 0x04, 0x40]); // local.get 1; i32.eqz; if void
    c0.push(0x41);
    leb_i32(-1, &mut c0);
    c0.extend([0x0F, 0x0B]); // return; end
    c0.extend([0x20, 0x00, 0x45, 0x04, 0x40]); // local.get 0; i32.eqz; if void
    c0.extend([0x00, 0x0B]); // unreachable; end
    c0.extend([0x20, 0x02, 0x45, 0x04, 0x40]); // local.get 2; i32.eqz; if void
    c0.extend([0x20, 0x01, 0x0F, 0x0B]); // local.get 1; return; end
    c0.extend([0x20, 0x01, 0x20, 0x02]); // val1=len, val2=limit
    c0.extend([0x20, 0x01, 0x20, 0x02, 0x48]); // len <s limit
    c0.push(0x1B); // select
    enc_body(&[], &c0, &mut code_sec);

    // 1: switch_table(op=0, x=1) -> i32 (10 arms + default)
    let mut c1 = Vec::new();
    for _ in 0..11 {
        c1.extend([0x02, 0x40]); // 11 nested block void
    }
    c1.extend([0x20, 0x00, 0x0E]); // local.get 0; br_table
    leb_u32(10, &mut c1);
    for d in 0u32..10 {
        leb_u32(d, &mut c1);
    }
    leb_u32(10, &mut c1); // default -> outer block
    // case 0: return x + 11
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(11, &mut c1);
    c1.extend([0x6A, 0x0F]);
    // case 1: return (x * 3) ^ 0x55
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(3, &mut c1);
    c1.extend([0x6C, 0x41]);
    leb_i32(0x55, &mut c1);
    c1.extend([0x73, 0x0F]);
    // case 2: return x - 77
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(77, &mut c1);
    c1.extend([0x6B, 0x0F]);
    // case 3: return (x << 2) + 9
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(2, &mut c1);
    c1.extend([0x74, 0x41]);
    leb_i32(9, &mut c1);
    c1.extend([0x6A, 0x0F]);
    // case 4: return (x >>u 1) ^ 0xaa
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(1, &mut c1);
    c1.extend([0x76, 0x41]);
    leb_i32(0xAA, &mut c1);
    c1.extend([0x73, 0x0F]);
    // case 5: return x * 13 + 5
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(13, &mut c1);
    c1.extend([0x6C, 0x41]);
    leb_i32(5, &mut c1);
    c1.extend([0x6A, 0x0F]);
    // case 6: return (x ^ -1) + 42
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(-1, &mut c1);
    c1.extend([0x73, 0x41]);
    leb_i32(42, &mut c1);
    c1.extend([0x6A, 0x0F]);
    // case 7: return (x ^ 0x1234) + 7
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(0x1234, &mut c1);
    c1.extend([0x73, 0x41]);
    leb_i32(7, &mut c1);
    c1.extend([0x6A, 0x0F]);
    // case 8: return x * 7 - 19
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(7, &mut c1);
    c1.extend([0x6C, 0x41]);
    leb_i32(19, &mut c1);
    c1.extend([0x6B, 0x0F]);
    // case 9: return (x + 100) ^ 0x3f
    c1.push(0x0B);
    c1.extend([0x20, 0x01, 0x41]);
    leb_i32(100, &mut c1);
    c1.extend([0x6A, 0x41]);
    leb_i32(0x3F, &mut c1);
    c1.extend([0x73, 0x0F]);
    // default: return -999
    c1.push(0x0B);
    c1.push(0x41);
    leb_i32(-999, &mut c1);
    enc_body(&[], &c1, &mut code_sec);

    // 2: loop_accum(n=0, seed=1) -> i32
    // local 2 = i = 0; local 3 = acc = seed;
    // clamp n <= 64 (if n >u 64: n = 64)
    // loop:
    //   if (i >=u n) break;
    //   if (i >=s 5) acc ^= (i * 17); else acc += (seed ^ i);
    //   i += 1;
    //   continue;
    let mut c2 = Vec::new();
    c2.extend([0x20, 0x00, 0x41]);
    leb_i32(64, &mut c2);
    c2.extend([0x4B, 0x04, 0x40]); // if n >u 64
    c2.push(0x41);
    leb_i32(64, &mut c2);
    c2.extend([0x21, 0x00, 0x0B]); // n = 64; end
    c2.extend([0x20, 0x01, 0x21, 0x03]); // acc = seed
    c2.extend([0x02, 0x40, 0x03, 0x40]); // block; loop
    c2.extend([0x20, 0x02, 0x20, 0x00, 0x4F, 0x0D, 0x01]); // br_if 1 if i >=u n
    c2.extend([0x20, 0x02, 0x41]);
    leb_i32(5, &mut c2);
    c2.extend([0x4E, 0x04, 0x40]); // if i >=s 5
    c2.extend([0x20, 0x03, 0x20, 0x02, 0x41]);
    leb_i32(17, &mut c2);
    c2.extend([0x6C, 0x73, 0x21, 0x03]); // acc ^= i * 17
    c2.push(0x05); // else
    c2.extend([0x20, 0x03, 0x20, 0x01, 0x20, 0x02, 0x73, 0x6A, 0x21, 0x03]); // acc += seed ^ i
    c2.push(0x0B); // end if
    c2.extend([0x20, 0x02, 0x41, 0x01, 0x6A, 0x21, 0x02]); // i += 1
    c2.extend([0x0C, 0x00]); // br loop
    c2.extend([0x0B, 0x0B]); // end loop; end block
    c2.extend([0x20, 0x03]); // return acc
    enc_body(&[(2, I32)], &c2, &mut code_sec);

    // 3: i64_signext_ops(a: i32=0, b: i64=1, c: i32=2) -> i64
    // t0 = (i64)i32.extend8_s(a)
    // t1 = (i64)(u32)i32.extend16_s(c)
    // t2 = i64.extend8_s(b) ^ i64.extend16_s(b) ^ i64.extend32_s(b)
    // if (i64.eqz(b)) return (t0 + t1) + 0x4000;
    // return (t2 + (t0 << 3)) - (i64)i32.wrap_i64(b) + t1;
    let mut c3 = Vec::new();
    c3.extend([0x20, 0x00, 0xC0, 0xAC, 0x21, 0x03]); // l3 = extend_i32_s(extend8_s(a))
    c3.extend([0x20, 0x02, 0xC1, 0xAD, 0x21, 0x04]); // l4 = extend_i32_u(extend16_s(c))
    c3.extend([0x20, 0x01, 0x50, 0x04, 0x40]); // if (b == 0)
    c3.extend([0x20, 0x03, 0x20, 0x04, 0x7C, 0x42]);
    leb_i64(0x4000, &mut c3);
    c3.extend([0x7C, 0x0F, 0x0B]); // return l3 + l4 + 0x4000; end
    c3.extend([0x20, 0x01, 0xC2]); // extend8_s(b)
    c3.extend([0x20, 0x01, 0xC3, 0x85]); // ^ extend16_s(b)
    c3.extend([0x20, 0x01, 0xC4, 0x85]); // ^ extend32_s(b)
    c3.extend([0x20, 0x03, 0x42, 0x03, 0x86, 0x7C]); // + (l3 << 3)
    c3.extend([0x20, 0x01, 0xA7, 0xAC, 0x7D]); // - extend_i32_s(wrap(b))
    c3.extend([0x20, 0x04, 0x7C]); // + l4
    enc_body(&[(2, I64)], &c3, &mut code_sec);

    // 4: global_f64_sat(delta: i32=0, x: f64=1, scale: f64=2) -> i32
    // g0 = g0 + delta;
    // prod = (x + 1.5) * scale;
    // s = trunc_sat_f64_s(prod);
    // u = trunc_sat_f64_u(prod);
    // bits = clz(g0) + ctz(delta) + popcnt(s ^ u);
    // if (prod < 0.0 || prod >= 1000.0) return rotl(s ^ g0, 3) ^ bits;
    // return rotr(u + g0, 5) + bits;
    let mut c4 = Vec::new();
    c4.extend([0x23, 0x00, 0x20, 0x00, 0x6A, 0x24, 0x00]); // g0 = g0 + delta
    c4.extend([0x20, 0x01, 0x44]);
    c4.extend_from_slice(&1.5_f64.to_le_bytes());
    c4.extend([0xA0, 0x20, 0x02, 0xA2, 0x21, 0x03]); // prod = (x + 1.5) * scale
    c4.extend([0x20, 0x03, 0xFC, 0x02, 0x21, 0x04]); // s = i32.trunc_sat_f64_s(prod)
    c4.extend([0x20, 0x03, 0xFC, 0x03, 0x21, 0x05]); // u = i32.trunc_sat_f64_u(prod)
    c4.extend([0x23, 0x00, 0x67]); // clz(g0)
    c4.extend([0x20, 0x00, 0x68, 0x6A]); // + ctz(delta)
    c4.extend([0x20, 0x04, 0x20, 0x05, 0x73, 0x69, 0x6A]); // + popcnt(s ^ u)
    c4.extend([0x21, 0x06]); // bits
    c4.extend([0x20, 0x03, 0x44]);
    c4.extend_from_slice(&0.0_f64.to_le_bytes());
    c4.push(0x63); // prod < 0.0
    c4.extend([0x20, 0x03, 0x44]);
    c4.extend_from_slice(&1000.0_f64.to_le_bytes());
    c4.push(0x66); // prod >= 1000.0
    c4.extend([0x72, 0x04, 0x40]); // or; if void
    c4.extend([0x20, 0x04, 0x23, 0x00, 0x73, 0x41, 0x03, 0x77]); // rotl(s ^ g0, 3)
    c4.extend([0x20, 0x06, 0x73, 0x0F, 0x0B]); // ^ bits; return; end
    c4.extend([0x20, 0x05, 0x23, 0x00, 0x6A, 0x41, 0x05, 0x78]); // rotr(u + g0, 5)
    c4.extend([0x20, 0x06, 0x6A]); // + bits
    enc_body(&[(1, F64), (3, I32)], &c4, &mut code_sec);

    // 5: f64_select_arith(a: f64=0, b: f64=1, c: f64=2, flag: i32=3) -> i32
    // Exercises f64 sub/mul/div, finite constants (0.0, 1.0, -8.0, -80.0, -180.0, 0.5),
    // f64 select mixing constants & expressions, f64.ne NaN check, f64.gt, and trunc_sat_f64_u.
    // diff = a - (b * (c - (-180.0)));
    // clamped = (diff != diff) ? 0.0 : diff;
    // base = (clamped > 0.0) ? ((flag != 0) ? 1.0 : c) : -80.0;
    // scaled = (base - (-8.0)) * 0.5;
    // return (int)trunc_sat_f64_u(scaled);
    let mut c5 = Vec::new();
    c5.extend([0x20, 0x00, 0x20, 0x01, 0x20, 0x02, 0x44]); // a, b, c
    c5.extend_from_slice(&(-180.0_f64).to_le_bytes());
    c5.extend([0xA1, 0xA2, 0xA1, 0x21, 0x04]); // l4 = a - (b * (c - (-180.0)))
    c5.extend([0x44]);
    c5.extend_from_slice(&0.0_f64.to_le_bytes());
    c5.extend([0x20, 0x04]); // 0.0, l4
    c5.extend([0x20, 0x04, 0x20, 0x04, 0x62]); // l4 != l4
    c5.push(0x1B); // select -> l5 = clamped
    c5.extend([0x21, 0x05]);
    // sel_val = (flag != 0) ? 1.0 : c
    c5.push(0x44);
    c5.extend_from_slice(&1.0_f64.to_le_bytes());
    c5.extend([0x20, 0x02, 0x20, 0x03, 0x1B]); // select(1.0, c, flag)
    c5.push(0x44);
    c5.extend_from_slice(&(-80.0_f64).to_le_bytes());
    c5.extend([0x20, 0x05, 0x44]);
    c5.extend_from_slice(&0.0_f64.to_le_bytes());
    c5.extend([0x64, 0x1B]); // (clamped > 0.0) ? sel_val : -80.0
    c5.push(0x44);
    c5.extend_from_slice(&(-8.0_f64).to_le_bytes());
    c5.push(0xA1); // - (-8.0)
    c5.push(0x44);
    c5.extend_from_slice(&0.5_f64.to_le_bytes());
    c5.push(0xA2); // * 0.5
    c5.extend([0xFC, 0x03]); // i32.trunc_sat_f64_u
    enc_body(&[(2, F64)], &c5, &mut code_sec);

    wasm.extend(sec(10, &code_sec));
    wasm
}

fn compile_and_run_c(tmp: &TempDir, tag: &str, code: &str, driver: &str) -> String {
    try_compile_and_run_c(tmp, tag, code, driver).expect("compiled c should succeed")
}

fn try_compile_and_run_c(
    tmp: &TempDir,
    tag: &str,
    code: &str,
    driver: &str,
) -> Result<String, String> {
    let c_path = tmp.path().join(format!("{tag}.c"));
    let bin_path = tmp.path().join(format!("{tag}.bin"));
    let full = format!("#include <stdint.h>\n#include <stddef.h>\n{code}\n{driver}\n");
    std::fs::write(&c_path, &full).expect("write c source");
    let cc = Command::new("gcc")
        .args(["-std=c11", "-O1", "-o"])
        .arg(&bin_path)
        .arg(&c_path)
        .arg("-lm")
        .output()
        .expect("run gcc");
    assert!(
        cc.status.success(),
        "gcc failed for {tag}:\nstderr:\n{}\n--- SOURCE ---\n{full}",
        String::from_utf8_lossy(&cc.stderr)
    );
    let run = Command::new(&bin_path).output().expect("run compiled c");
    if !run.status.success() {
        return Err(format!(
            "compiled {tag} exited abnormally ({:?}): {}",
            run.status,
            String::from_utf8_lossy(&run.stderr)
        ));
    }
    Ok(String::from_utf8(run.stdout).expect("utf8 stdout"))
}

#[derive(Clone)]
struct Lcg(u64);
impl Lcg {
    fn next_u32(&mut self) -> u32 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        (self.0 >> 32) as u32
    }
    fn next_u64(&mut self) -> u64 {
        (u64::from(self.next_u32()) << 32) | u64::from(self.next_u32())
    }
}

#[test]
fn wasmi_bit_exact_differential_suite() {
    let wasm_bytes = build_diff_wasm_module();
    let engine = Engine::default();
    let module = Module::new(&engine, &wasm_bytes[..]).expect("wasmi parse module");
    let linker = Linker::new(&engine);
    let mut store = Store::new(&engine, ());
    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .expect("wasmi instantiate");

    let analysis =
        Analysis::analyze(Arc::from(wasm_bytes.as_slice()), None, None).expect("hoz analyze");
    let wasm_info = analysis.layout.wasm.as_deref().expect("wasm layout");
    let tmp = TempDir::new("hoz_wasmi_diff");
    let mut rng = Lcg(0xDEAD_BEEF_CAFE_BABE);

    // 1. eqz_guard (including verifying trap inputs trap in wasmi!)
    {
        let wf = &wasm_info.functions[0];
        let res = decompile_ssa(&analysis, wf.va, None).expect("decompile eqz_guard");
        let code = res.pseudocode.text(&wf.name);
        assert!(
            code.contains("uint32_t r0")
                && code.contains("uint32_t r1")
                && code.contains("uint32_t r2"),
            "missing typed params in eqz_guard:\n{code}"
        );
        let f = instance
            .get_typed_func::<(i32, i32, i32), i32>(&store, "eqz_guard")
            .expect("eqz_guard export");
        // Verify ptr==0, len!=0 traps in wasmi
        assert!(
            f.call(&mut store, (0, 5, 10)).is_err(),
            "expected wasm trap"
        );

        let mut vecs: Vec<(i32, i32, i32)> = vec![
            (0, 0, 0),
            (0, 0, 7),
            (1, 0, 5),
            (1, 5, 0),
            (1, -5, 10),
            (1, 10, -5),
            (1, i32::MIN, i32::MAX),
            (1, i32::MAX, i32::MIN),
            (1, 7, 7),
        ];
        for _ in 0..40 {
            let p = (rng.next_u32() | 1) as i32;
            let len = rng.next_u32() as i32;
            let lim = rng.next_u32() as i32;
            vecs.push((p, len, lim));
        }

        let mut driver = String::from("#include <stdio.h>\nint main(void) {\n");
        let mut expected = String::new();
        for &(p, len, lim) in &vecs {
            let got = f.call(&mut store, (p, len, lim)).expect("eqz_guard call");
            writeln!(expected, "{}", got as u32).unwrap();
            writeln!(
                driver,
                "    printf(\"%u\\n\", (uint32_t)eqz_guard({}u, {}u, {}u));",
                p as u32, len as u32, lim as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "eqz_guard", &code, &driver);
        assert_eq!(actual, expected, "eqz_guard mismatch!\nHoZ C:\n{code}");

        // Negative control: inverting `== 0` -> `!= 0` MUST fail against wasmi!
        assert!(
            code.contains("== 0"),
            "expected explicit `== 0` in eqz_guard:\n{code}"
        );
        let mutated = code.replacen("== 0", "!= 0", 1);
        let bad_actual = try_compile_and_run_c(&tmp, "eqz_guard_mutated", &mutated, &driver);
        assert_ne!(
            bad_actual.ok().as_deref(),
            Some(expected.as_str()),
            "negative control failed: mutated eqz polarity still matched wasmi!"
        );
    }

    // 2. switch_table
    {
        let wf = &wasm_info.functions[1];
        let res = decompile_ssa(&analysis, wf.va, None).expect("decompile switch_table");
        let code = res.pseudocode.text(&wf.name);
        assert!(
            code.contains("uint32_t r0") && code.contains("uint32_t r1"),
            "missing typed params in switch_table:\n{code}"
        );
        let f = instance
            .get_typed_func::<(i32, i32), i32>(&store, "switch_table")
            .expect("switch_table export");
        let mut driver = String::from("#include <stdio.h>\nint main(void) {\n");
        let mut expected = String::new();
        for op in -1..=11 {
            for &x in &[0i32, 1, -1, 42, -12345, i32::MAX, i32::MIN] {
                let got = f.call(&mut store, (op, x)).expect("switch_table call");
                writeln!(expected, "{}", got as u32).unwrap();
                writeln!(
                    driver,
                    "    printf(\"%u\\n\", (uint32_t)switch_table({}u, {}u));",
                    op as u32, x as u32
                )
                .unwrap();
            }
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "switch_table", &code, &driver);
        assert_eq!(actual, expected, "switch_table mismatch!\nHoZ C:\n{code}");
    }

    // 3. loop_accum
    {
        let wf = &wasm_info.functions[2];
        let res = decompile_ssa(&analysis, wf.va, None).expect("decompile loop_accum");
        let code = res.pseudocode.text(&wf.name);
        let f = instance
            .get_typed_func::<(i32, i32), i32>(&store, "loop_accum")
            .expect("loop_accum export");
        let mut vecs = vec![
            (0, 0),
            (1, 17),
            (5, -1),
            (10, 123),
            (64, -77),
            (200, 9),
            (-1, 5),
        ];
        for _ in 0..25 {
            vecs.push(((rng.next_u32() % 80) as i32, rng.next_u32() as i32));
        }
        let mut driver = String::from("#include <stdio.h>\nint main(void) {\n");
        let mut expected = String::new();
        for &(n, seed) in &vecs {
            let got = f.call(&mut store, (n, seed)).expect("loop_accum call");
            writeln!(expected, "{}", got as u32).unwrap();
            writeln!(
                driver,
                "    printf(\"%u\\n\", (uint32_t)loop_accum({}u, {}u));",
                n as u32, seed as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "loop_accum", &code, &driver);
        assert_eq!(actual, expected, "loop_accum mismatch!\nHoZ C:\n{code}");
    }

    // 4. i64_signext_ops (also verifies literal 0x4000 is NOT misclassified as g_4000!)
    {
        let wf = &wasm_info.functions[3];
        let res = decompile_ssa(&analysis, wf.va, None).expect("decompile i64_signext_ops");
        let code = res.pseudocode.text(&wf.name);
        assert!(
            !code.contains("g_4000"),
            "i32.const/i64.const 0x4000 must stay literal, not g_4000:\n{code}"
        );
        let f = instance
            .get_typed_func::<(i32, i64, i32), i64>(&store, "i64_signext_ops")
            .expect("i64_signext_ops export");
        let mut vecs: Vec<(i32, i64, i32)> = vec![
            (0, 0, 0),
            (-1, 0, 0x8000),
            (0x7F, -1, 0x7FFF),
            (0x80, i64::MIN, -1),
            (0x1FF, i64::MAX, 0x1_8000),
            (-128, 0x1234_5678_9ABC_DEF0_u64 as i64, -32768),
        ];
        for _ in 0..35 {
            vecs.push((
                rng.next_u32() as i32,
                rng.next_u64() as i64,
                rng.next_u32() as i32,
            ));
        }
        let mut driver =
            String::from("#include <stdio.h>\n#include <inttypes.h>\nint main(void) {\n");
        let mut expected = String::new();
        for &(a, b, c) in &vecs {
            let got = f.call(&mut store, (a, b, c)).expect("i64_signext_ops call");
            writeln!(expected, "{}", got as u64).unwrap();
            writeln!(
                driver,
                "    printf(\"%\" PRIu64 \"\\n\", (uint64_t)i64_signext_ops({}u, {}ULL, {}u));",
                a as u32, b as u64, c as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "i64_signext_ops", &code, &driver);
        assert_eq!(
            actual, expected,
            "i64_signext_ops mismatch!\nHoZ C:\n{code}"
        );
    }

    // 5. global_f64_sat (mutable global initialized to 17 + f64 + trunc_sat + bit ops)
    {
        let wf = &wasm_info.functions[4];
        let res = decompile_ssa(&analysis, wf.va, None).expect("decompile global_f64_sat");
        let code = res.pseudocode.text(&wf.name);
        assert!(
            code.contains("wasm_globals["),
            "expected stateful wasm_globals array:\n{code}"
        );
        assert!(
            code.contains("0x11ULL"),
            "expected global 0 init value 17 (0x11ULL):\n{code}"
        );
        let f = instance
            .get_typed_func::<(i32, f64, f64), i32>(&store, "global_f64_sat")
            .expect("global_f64_sat export");
        let vecs: Vec<(i32, f64, f64)> = vec![
            (0, 0.0, 1.0),
            (5, -42.7, 2.0),
            (-100, 10.5, 3.5),
            (1, f64::NAN, 1.0),
            (2, f64::INFINITY, 1.0),
            (3, f64::NEG_INFINITY, 1.0),
            (0x8000_0000_u32 as i32, 1e12, 1.0),
            (-1, 500.0, 2.0),
            (7, -0.5, 1.0),
        ];
        let mut driver = String::from("#include <stdio.h>\n#include <math.h>\nint main(void) {\n");
        let mut expected = String::new();
        for &(d, x, s) in &vecs {
            let got = f.call(&mut store, (d, x, s)).expect("global_f64_sat call");
            writeln!(expected, "{}", got as u32).unwrap();
            let xs = if x.is_nan() {
                "(0.0/0.0)".to_owned()
            } else if x.is_infinite() {
                if x.is_sign_positive() {
                    "(1.0/0.0)".to_owned()
                } else {
                    "(-1.0/0.0)".to_owned()
                }
            } else {
                format!("{x:.17e}")
            };
            writeln!(
                driver,
                "    printf(\"%u\\n\", (uint32_t)global_f64_sat({}u, {xs}, {s:.17e}));",
                d as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "global_f64_sat", &code, &driver);
        assert_eq!(actual, expected, "global_f64_sat mismatch!\nHoZ C:\n{code}");
    }

    // 6. f64_select_arith (exact IEEE-754 literals, FP select & no bogus double_from_bits)
    {
        let wf = &wasm_info.functions[5];
        let res = decompile_ssa(&analysis, wf.va, None).expect("decompile f64_select_arith");
        let code = res.pseudocode.text(&wf.name);
        assert!(
            !code.contains("double_from_bits("),
            "finite f64 constants/arithmetic/select must not emit double_from_bits:\n{code}"
        );
        assert!(
            code.contains("1.0") && code.contains("-180.0") && code.contains("-8.0"),
            "expected readable finite f64 literals in f64_select_arith:\n{code}"
        );
        let f = instance
            .get_typed_func::<(f64, f64, f64, i32), i32>(&store, "f64_select_arith")
            .expect("f64_select_arith export");
        let vecs: Vec<(f64, f64, f64, i32)> = vec![
            (10.0, 0.5, -170.0, 0),
            (10.0, 0.5, -170.0, 1),
            (100.0, 1.0, 20.0, 0),
            (100.0, 1.0, 20.0, 1),
            (0.0, 2.0, -200.0, 0),
            (0.0, 2.0, -200.0, 1),
            (f64::NAN, 1.0, 5.0, 0),
            (1.0, f64::INFINITY, 5.0, 1),
            (1.0, f64::NEG_INFINITY, 5.0, 0),
            (-50.0, 1.0, -100.0, 1),
            (1e9, 0.25, 100.0, 0),
        ];
        let mut driver = String::from("#include <stdio.h>\n#include <math.h>\nint main(void) {\n");
        let mut expected = String::new();
        for &(a, b, c, fl) in &vecs {
            let got = f
                .call(&mut store, (a, b, c, fl))
                .expect("f64_select_arith call");
            writeln!(expected, "{}", got as u32).unwrap();
            let fmt_f = |x: f64| {
                if x.is_nan() {
                    "(0.0/0.0)".to_owned()
                } else if x.is_infinite() {
                    if x.is_sign_positive() {
                        "(1.0/0.0)".to_owned()
                    } else {
                        "(-1.0/0.0)".to_owned()
                    }
                } else {
                    format!("{x:.17e}")
                }
            };
            writeln!(
                driver,
                "    printf(\"%u\\n\", (uint32_t)f64_select_arith({}, {}, {}, {}));",
                fmt_f(a),
                fmt_f(b),
                fmt_f(c),
                fl
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "f64_select_arith", &code, &driver);
        assert_eq!(
            actual, expected,
            "f64_select_arith mismatch!\nHoZ C:\n{code}"
        );
    }
}

#[test]
fn truncated_wasm_callee_does_not_become_false_noreturn() {
    // Build a Wasm module where `big_callee(x: i32) -> i32` has an early `unreachable`
    // trap branch followed by >260 `nop` instructions (exceeding CallGraphBudget::lazy()'s
    // 192-instruction callee cap!) and then returns `x + 1`.
    // `caller(x: i32) -> i32` calls `big_callee(x)` and returns `res ^ 0x55AA`.
    // Without the truncated_bodies guard, `big_callee` was falsely inferred as noreturn
    // and `caller`'s post-call `^ 0x55AA` return was pruned!
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    let mut types = Vec::new();
    leb_u32(1, &mut types);
    enc_type(&[I32], &[I32], &mut types);
    wasm.extend(sec(1, &types));

    let mut funcs = Vec::new();
    leb_u32(2, &mut funcs);
    funcs.extend([0, 0]); // func 0 = big_callee, func 1 = caller
    wasm.extend(sec(3, &funcs));

    let mut exports = Vec::new();
    leb_u32(2, &mut exports);
    enc_str("big_callee", &mut exports);
    exports.push(0x00);
    leb_u32(0, &mut exports);
    enc_str("caller", &mut exports);
    exports.push(0x00);
    leb_u32(1, &mut exports);
    wasm.extend(sec(7, &exports));

    let mut code_sec = Vec::new();
    leb_u32(2, &mut code_sec);

    let mut callee = Vec::new();
    callee.extend([0x20, 0x00, 0x45, 0x04, 0x40, 0x00, 0x0B]); // if (x == 0) unreachable;
    callee.extend(std::iter::repeat_n(0x01u8, 260)); // 260 nops (> 192 lazy cap)
    callee.extend([0x20, 0x00, 0x41, 0x01, 0x6A]); // x + 1
    enc_body(&[], &callee, &mut code_sec);

    let mut caller = Vec::new();
    caller.extend([0x20, 0x00, 0x10, 0x00]); // call big_callee(x)
    caller.push(0x41);
    leb_i32(0x55AA, &mut caller);
    caller.push(0x73); // ^ 0x55AA
    enc_body(&[], &caller, &mut code_sec);

    wasm.extend(sec(10, &code_sec));

    let analysis =
        Analysis::analyze(Arc::from(wasm.as_slice()), None, None).expect("analyze trunc callee");
    let caller_va = analysis
        .layout
        .wasm
        .as_deref()
        .expect("wasm info")
        .functions[1]
        .va;
    let res = decompile_ssa(&analysis, caller_va, None).expect("decompile caller");
    let code = res.pseudocode.text("caller");
    assert!(
        code.contains("0x55AA"),
        "post-call XOR 0x55AA was falsely pruned as unreachable after truncated callee!\n{code}"
    );
}

fn build_mem_div_loop_wasm_module() -> Vec<u8> {
    let mut wasm = b"\0asm\x01\0\0\0".to_vec();

    // Types: 0=(i32,i32)->i32, 1=(i32,i32,i32)->i32, 2=(i64,i64)->i64
    let mut types = Vec::new();
    leb_u32(3, &mut types);
    enc_type(&[I32, I32], &[I32], &mut types);
    enc_type(&[I32, I32, I32], &[I32], &mut types);
    enc_type(&[I64, I64], &[I64], &mut types);
    wasm.extend(sec(1, &types));

    // Functions:
    //  0: mem_ops(off, val) -> i32  (active data + load8_s/load16_u/load/load64/store/fill/copy)
    //  1: div_rem_i32(a, b, mode) -> i32 (div_s, rem_s, div_u)
    //  2: div_rem_i64(a, b) -> i64 (div_s, rem_s)
    //  3: nested_brtable_mem(n, seed) -> i32 (nested loop + br_table + stateful memory writes)
    let mut funcs = Vec::new();
    leb_u32(4, &mut funcs);
    funcs.extend([0, 1, 2, 0]);
    wasm.extend(sec(3, &funcs));

    // Memory: 2 pages (128 KiB)
    let mut mem = Vec::new();
    leb_u32(1, &mut mem);
    mem.push(0x00);
    leb_u32(2, &mut mem);
    wasm.extend(sec(5, &mem));

    // Exports
    let names = [
        "mem_ops",
        "div_rem_i32",
        "div_rem_i64",
        "nested_brtable_mem",
    ];
    let mut exports = Vec::new();
    leb_u32(names.len() as u32 + 1, &mut exports);
    enc_str("memory", &mut exports);
    exports.push(0x02);
    leb_u32(0, &mut exports);
    for (idx, name) in names.iter().enumerate() {
        enc_str(name, &mut exports);
        exports.push(0x00);
        leb_u32(idx as u32, &mut exports);
    }
    wasm.extend(sec(7, &exports));

    // Code
    let mut code = Vec::new();
    leb_u32(4, &mut code);

    // 0: mem_ops(off, val):
    //   store i32 val at off (intentionally NO masking so OOB traps!)
    //   memory.fill(0x200, 0x5A, 16)
    //   memory.copy(0x240, 0x100, 16)
    //   return i32.load8_s(0x100) + i32.load16_u(0x102) + i32.load(off) + i32.wrap_i64(i64.load(0x108)) + i32.load8_u(0x205) + i32.load8_u(0x242)
    let mut c0 = Vec::new();
    c0.extend([0x20, 0x00, 0x20, 0x01, 0x36, 0x02, 0x00]); // i32.store(off, val)
    c0.extend([0x41]);
    leb_i32(0x200, &mut c0);
    c0.extend([0x41]);
    leb_i32(0x5A, &mut c0);
    c0.extend([0x41, 0x10, 0xFC, 0x0B, 0x00]); // memory.fill
    c0.extend([0x41]);
    leb_i32(0x240, &mut c0);
    c0.extend([0x41]);
    leb_i32(0x100, &mut c0);
    c0.extend([0x41, 0x10, 0xFC, 0x0A, 0x00, 0x00]); // memory.copy
    c0.extend([0x41]);
    leb_i32(0x100, &mut c0);
    c0.extend([0x2C, 0x00, 0x00]); // i32.load8_s
    c0.extend([0x41]);
    leb_i32(0x102, &mut c0);
    c0.extend([0x2F, 0x01, 0x00, 0x6A]); // + i32.load16_u
    c0.extend([0x20, 0x00, 0x28, 0x02, 0x00, 0x6A]); // + i32.load(off)
    c0.extend([0x41]);
    leb_i32(0x108, &mut c0);
    c0.extend([0x29, 0x03, 0x00, 0xA7, 0x6A]); // + wrap_i64(i64.load(0x108))
    c0.extend([0x41]);
    leb_i32(0x205, &mut c0);
    c0.extend([0x2D, 0x00, 0x00, 0x6A]); // + i32.load8_u(0x205)
    c0.extend([0x41]);
    leb_i32(0x242, &mut c0);
    c0.extend([0x2D, 0x00, 0x00, 0x6A]); // + i32.load8_u(0x242)
    enc_body(&[], &c0, &mut code);

    // 1: div_rem_i32(a, b, mode): 0=div_s, 1=rem_s, else=div_u
    let mut c1 = Vec::new();
    c1.extend([0x20, 0x02, 0x45, 0x04, 0x40]); // if mode == 0
    c1.extend([0x20, 0x00, 0x20, 0x01, 0x6D, 0x0F, 0x0B]); // return div_s(a, b)
    c1.extend([0x20, 0x02, 0x41, 0x01, 0x46, 0x04, 0x40]); // if mode == 1
    c1.extend([0x20, 0x00, 0x20, 0x01, 0x6F, 0x0F, 0x0B]); // return rem_s(a, b)
    c1.extend([0x20, 0x00, 0x20, 0x01, 0x6E]); // return div_u(a, b)
    enc_body(&[], &c1, &mut code);

    // 2: div_rem_i64(a, b) -> div_s(a, b) ^ rem_s(a, b)
    let mut c2 = Vec::new();
    c2.extend([0x20, 0x00, 0x20, 0x01, 0x7F]); // i64.div_s
    c2.extend([0x20, 0x00, 0x20, 0x01, 0x81]); // i64.rem_s
    c2.push(0x85); // i64.xor
    enc_body(&[], &c2, &mut code);

    // 3: nested_brtable_mem(n, seed) -> i32
    // Clamp n <= 8. Outer i=0..n, inner j=0..3.
    // On (i+j) & 3: br_table 0->acc+=seed+i, 1->acc^=j*31, 2->store acc at 0x300+i*4, default->acc=(acc<<1)^i
    let mut c3 = Vec::new();
    c3.extend([
        0x20, 0x00, 0x41, 0x08, 0x4B, 0x04, 0x40, 0x41, 0x08, 0x21, 0x00, 0x0B,
    ]);
    c3.extend([0x20, 0x01, 0x21, 0x04]); // acc = seed
    c3.extend([0x02, 0x40, 0x03, 0x40]); // outer block/loop
    c3.extend([0x20, 0x02, 0x20, 0x00, 0x4F, 0x0D, 0x01]); // if i >=u n break outer
    c3.extend([0x41, 0x00, 0x21, 0x03]); // j = 0
    c3.extend([0x02, 0x40, 0x03, 0x40]); // inner block/loop
    c3.extend([0x20, 0x03, 0x41, 0x03, 0x4F, 0x0D, 0x01]); // if j >=u 3 break inner
    c3.extend([0x02, 0x40, 0x02, 0x40, 0x02, 0x40, 0x02, 0x40]); // 4 blocks for br_table
    c3.extend([0x20, 0x02, 0x20, 0x03, 0x6A, 0x41, 0x03, 0x71]); // (i + j) & 3
    c3.extend([0x0E, 0x03, 0x00, 0x01, 0x02, 0x03]); // br_table 3 arms + default
    // case 0
    c3.push(0x0B);
    c3.extend([
        0x20, 0x04, 0x20, 0x01, 0x20, 0x02, 0x6A, 0x6A, 0x21, 0x04, 0x0C, 0x02,
    ]);
    // case 1
    c3.push(0x0B);
    c3.extend([
        0x20, 0x04, 0x20, 0x03, 0x41, 0x1F, 0x6C, 0x73, 0x21, 0x04, 0x0C, 0x01,
    ]);
    // case 2
    c3.push(0x0B);
    c3.extend([0x41]);
    leb_i32(0x300, &mut c3);
    c3.extend([
        0x20, 0x02, 0x41, 0x02, 0x74, 0x6A, 0x20, 0x04, 0x36, 0x02, 0x00, 0x0C, 0x00,
    ]);
    // default
    c3.push(0x0B);
    c3.extend([0x20, 0x04, 0x41, 0x01, 0x74, 0x20, 0x02, 0x73, 0x21, 0x04]);
    // j++; br inner
    c3.extend([
        0x20, 0x03, 0x41, 0x01, 0x6A, 0x21, 0x03, 0x0C, 0x00, 0x0B, 0x0B,
    ]);
    // i++; br outer
    c3.extend([
        0x20, 0x02, 0x41, 0x01, 0x6A, 0x21, 0x02, 0x0C, 0x00, 0x0B, 0x0B,
    ]);
    c3.extend([0x20, 0x04, 0x41]);
    leb_i32(0x300, &mut c3);
    c3.extend([0x28, 0x02, 0x00, 0x73]); // acc ^ mem[0x300]
    enc_body(&[(3, I32)], &c3, &mut code);
    wasm.extend(sec(10, &code));

    // Section 11: Active data segment at 0x100 with negative byte (0xF6 = -10) and multi-byte values
    let mut data = Vec::new();
    leb_u32(1, &mut data);
    data.push(0x00);
    data.push(0x41);
    leb_i32(0x100, &mut data);
    data.push(0x0B);
    let seg: [u8; 16] = [
        0xF6, 0x12, 0xCD, 0xAB, 0x01, 0x02, 0x03, 0x04, 0xEF, 0xBE, 0xAD, 0xDE, 0x78, 0x56, 0x34,
        0x12,
    ];
    leb_u32(seg.len() as u32, &mut data);
    data.extend_from_slice(&seg);
    wasm.extend(sec(11, &data));
    wasm
}

fn wrap_wasm_mem_c(raw_c: &str, init_at_100: &[u8]) -> String {
    let filtered: String = raw_c
        .lines()
        .filter(|ln| {
            let t = ln.trim();
            !t.starts_with("#include ")
                && !t.starts_with("extern void *memset(")
                && !t.starts_with("extern void *memcpy(")
                && !t.starts_with("extern void *memmove(")
        })
        .collect::<Vec<_>>()
        .join("\n");
    let mut s = filtered
        .replace("memset(", "__t_memset(")
        .replace("memcpy(", "__t_memcpy(")
        .replace("memmove(", "__t_memmove(")
        .replace("(const void *)(uintptr_t)(", "(uint32_t)(")
        .replace("(void *)(uintptr_t)(", "(uint32_t)(");
    // Rewrite `*(TYPE *)(uintptr_t)EXPR` to bounds-checked `__t_ptr`.
    const MARKER: &str = " *)(uintptr_t)";
    let mut out = String::with_capacity(s.len() + 256);
    let mut rest = s.as_str();
    while let Some(pos) = rest.find(MARKER) {
        let prefix = &rest[..pos];
        let after = &rest[pos + MARKER.len()..];
        let Some(open_pos) = prefix.rfind("*(") else {
            out.push_str(&rest[..pos + MARKER.len()]);
            rest = after;
            continue;
        };
        let ty = prefix[open_pos + 2..].trim();
        let ok_ty = matches!(
            ty,
            "uint8_t"
                | "int8_t"
                | "uint16_t"
                | "int16_t"
                | "uint32_t"
                | "int32_t"
                | "uint64_t"
                | "int64_t"
        );
        if !ok_ty {
            out.push_str(&rest[..pos + MARKER.len()]);
            rest = after;
            continue;
        }
        let ab = after.as_bytes();
        let expr_len = if ab.first() == Some(&b'(') {
            let mut d = 0usize;
            let mut len = 0usize;
            for (i, &b) in ab.iter().enumerate() {
                if b == b'(' {
                    d += 1;
                } else if b == b')' {
                    d = d.saturating_sub(1);
                    if d == 0 {
                        len = i + 1;
                        break;
                    }
                }
            }
            len
        } else {
            ab.iter()
                .take_while(|&&b| b.is_ascii_alphanumeric() || b == b'_' || b == b'.')
                .count()
        };
        if expr_len == 0 {
            out.push_str(&rest[..pos + MARKER.len()]);
            rest = after;
            continue;
        }
        out.push_str(&prefix[..open_pos]);
        write!(
            out,
            "(*({ty} *)__t_ptr((uint32_t)({}), sizeof({ty})))",
            &after[..expr_len]
        )
        .unwrap();
        rest = &after[expr_len..];
    }
    out.push_str(rest);
    s = out;
    let init_len = init_at_100.len();
    let init_hex: String = init_at_100.iter().map(|b| format!("0x{b:02X},")).collect();
    format!(
        "#include <stdint.h>\n#include <stddef.h>\n#include <string.h>\n\
static uint8_t __t_mem[131072];\n\
static const uint8_t __t_seg[{init_len}] = {{{init_hex}}};\n\
static inline void __t_reset(void) {{ memset(__t_mem, 0, sizeof(__t_mem)); memcpy(__t_mem + 0x100u, __t_seg, sizeof(__t_seg)); }}\n\
static inline uint8_t *__t_ptr(uint32_t off, size_t sz) {{ if ((uint64_t)off + sz > sizeof(__t_mem)) __builtin_trap(); return __t_mem + off; }}\n\
static inline void *__t_memset(uint32_t d, int c, size_t n) {{ if ((uint64_t)d + n > sizeof(__t_mem)) __builtin_trap(); return memset(__t_mem + d, c, n); }}\n\
static inline void *__t_memcpy(uint32_t d, uint32_t src, size_t n) {{ if ((uint64_t)d + n > sizeof(__t_mem) || (uint64_t)src + n > sizeof(__t_mem)) __builtin_trap(); return memcpy(__t_mem + d, __t_mem + src, n); }}\n\
static inline void *__t_memmove(uint32_t d, uint32_t src, size_t n) {{ if ((uint64_t)d + n > sizeof(__t_mem) || (uint64_t)src + n > sizeof(__t_mem)) __builtin_trap(); return memmove(__t_mem + d, __t_mem + src, n); }}\n\
{s}\n"
    )
}

#[test]
fn wasmi_expanded_mem_div_traps_and_nested_brtable_suite() {
    let wasm_bytes = build_mem_div_loop_wasm_module();
    let engine = Engine::default();
    let module = Module::new(&engine, &wasm_bytes[..]).expect("wasmi parse expanded module");
    let linker = Linker::new(&engine);
    let analysis =
        Analysis::analyze(Arc::from(wasm_bytes.as_slice()), None, None).expect("hoz analyze");
    let wasm_info = analysis.layout.wasm.as_deref().expect("wasm layout");
    let tmp = TempDir::new("hoz_wasmi_expanded");
    let seg: [u8; 16] = [
        0xF6, 0x12, 0xCD, 0xAB, 0x01, 0x02, 0x03, 0x04, 0xEF, 0xBE, 0xAD, 0xDE, 0x78, 0x56, 0x34,
        0x12,
    ];

    // 1. mem_ops (active data, load8_s, load16_u, load, load64, store, fill, copy + OOB trap + negative control)
    {
        let wf = &wasm_info.functions[0];
        let raw_c = decompile_ssa(&analysis, wf.va, None)
            .expect("decompile mem_ops")
            .pseudocode
            .text(&wf.name);
        let wrapped = wrap_wasm_mem_c(&raw_c, &seg);
        let vecs = [(0x400i32, 0x12345678i32), (0x500, -42), (0x100, 0x11223344)];
        let mut expected = String::new();
        let mut driver = String::from("#include <stdio.h>\nint main(void) {\n");
        for &(off, val) in &vecs {
            let mut store = Store::new(&engine, ());
            let inst = linker
                .instantiate_and_start(&mut store, &module)
                .expect("inst");
            let f = inst
                .get_typed_func::<(i32, i32), i32>(&store, "mem_ops")
                .unwrap();
            let got = f.call(&mut store, (off, val)).expect("mem_ops call");
            writeln!(expected, "{}", got as u32).unwrap();
            writeln!(
                driver,
                "    __t_reset(); printf(\"%u\\n\", (uint32_t)mem_ops({off}u, {}u));",
                val as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "mem_ops", &wrapped, &driver);
        assert_eq!(actual, expected, "mem_ops mismatch!\nHoZ C:\n{raw_c}");

        // OOB trap agreement (offset 131070 overflows 2-page memory)
        let mut store = Store::new(&engine, ());
        let inst = linker
            .instantiate_and_start(&mut store, &module)
            .expect("inst");
        let f = inst
            .get_typed_func::<(i32, i32), i32>(&store, "mem_ops")
            .unwrap();
        assert!(
            f.call(&mut store, (131070, 9)).is_err(),
            "wasmi must trap OOB"
        );
        let oob_drv = "#include <stdio.h>\nint main(void) { __t_reset(); printf(\"%d\\n\", mem_ops(131070u, 9u)); return 0; }\n";
        assert!(
            try_compile_and_run_c(&tmp, "mem_ops_oob", &wrapped, oob_drv).is_err(),
            "compiled C must trap OOB just like wasmi"
        );

        // Negative control: corrupting active data offset 0x100 -> 0x101 must fail!
        let bad_wrapped = wrapped.replacen("0x100", "0x101", 1);
        let bad_res = try_compile_and_run_c(&tmp, "mem_ops_mutated", &bad_wrapped, &driver);
        assert_ne!(
            bad_res.ok().as_deref(),
            Some(expected.as_str()),
            "negative control failed: mutated mem_ops still matched wasmi!"
        );
    }

    // 2. div_rem_i32 (normal vectors + div_s/rem_s/div_u traps + rem_s(INT32_MIN, -1) == 0!)
    {
        let wf = &wasm_info.functions[1];
        let raw_c = decompile_ssa(&analysis, wf.va, None)
            .expect("decompile div_rem_i32")
            .pseudocode
            .text(&wf.name);
        let ok_vecs = [
            (100i32, 7, 0),
            (-100, 7, 0),
            (100, -7, 0),
            (i32::MIN, 2, 0),
            (-100, 7, 1),
            (i32::MIN, -1, 1), // MUST return 0, NOT trap!
            (u32::MAX as i32, 3, 2),
        ];
        let mut expected = String::new();
        let mut driver = String::from("#include <stdio.h>\nint main(void) {\n");
        let mut store = Store::new(&engine, ());
        let inst = linker
            .instantiate_and_start(&mut store, &module)
            .expect("inst");
        let f = inst
            .get_typed_func::<(i32, i32, i32), i32>(&store, "div_rem_i32")
            .unwrap();
        for &(a, b, mode) in &ok_vecs {
            let got = f.call(&mut store, (a, b, mode)).expect("div_rem_i32 ok");
            writeln!(expected, "{}", got as u32).unwrap();
            writeln!(
                driver,
                "    printf(\"%u\\n\", (uint32_t)div_rem_i32({}u, {}u, {mode}u));",
                a as u32, b as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "div_rem_i32", &raw_c, &driver);
        assert_eq!(actual, expected, "div_rem_i32 mismatch!\nHoZ C:\n{raw_c}");

        for (tag, a, b, mode) in [
            ("div_s_zero", 10i32, 0i32, 0),
            ("div_s_overflow", i32::MIN, -1, 0),
            ("rem_s_zero", 10, 0, 1),
            ("div_u_zero", 10, 0, 2),
        ] {
            assert!(
                f.call(&mut store, (a, b, mode)).is_err(),
                "wasmi must trap {tag}"
            );
            let td = format!(
                "#include <stdio.h>\nint main(void) {{ printf(\"%d\\n\", div_rem_i32({}u, {}u, {mode}u)); return 0; }}\n",
                a as u32, b as u32
            );
            assert!(
                try_compile_and_run_c(&tmp, tag, &raw_c, &td).is_err(),
                "compiled C must trap {tag}"
            );
        }
    }

    // 3. div_rem_i64 (normal + INT64_MIN / -1 trap)
    {
        let wf = &wasm_info.functions[2];
        let raw_c = decompile_ssa(&analysis, wf.va, None)
            .expect("decompile div_rem_i64")
            .pseudocode
            .text(&wf.name);
        let mut store = Store::new(&engine, ());
        let inst = linker
            .instantiate_and_start(&mut store, &module)
            .expect("inst");
        let f = inst
            .get_typed_func::<(i64, i64), i64>(&store, "div_rem_i64")
            .unwrap();
        let ok_vecs = [
            (1_000_000_000_000i64, 97i64),
            (-987_654_321_012i64, 13i64),
            (i64::MIN, 2i64),
        ];
        let mut expected = String::new();
        let mut driver =
            String::from("#include <stdio.h>\n#include <inttypes.h>\nint main(void) {\n");
        for &(a, b) in &ok_vecs {
            let got = f.call(&mut store, (a, b)).expect("div_rem_i64 ok");
            writeln!(expected, "{}", got as u64).unwrap();
            writeln!(
                driver,
                "    printf(\"%\" PRIu64 \"\\n\", (uint64_t)div_rem_i64({}ULL, {}ULL));",
                a as u64, b as u64
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "div_rem_i64", &raw_c, &driver);
        assert_eq!(actual, expected, "div_rem_i64 mismatch!\nHoZ C:\n{raw_c}");
        assert!(f.call(&mut store, (i64::MIN, -1)).is_err());
        let td = format!(
            "#include <stdio.h>\nint main(void) {{ printf(\"%lld\\n\", (long long)div_rem_i64({}ULL, {}ULL)); return 0; }}\n",
            i64::MIN as u64,
            (-1i64) as u64
        );
        assert!(
            try_compile_and_run_c(&tmp, "div_rem_i64_ovf", &raw_c, &td).is_err(),
            "compiled C must trap i64 INT64_MIN / -1"
        );
    }

    // 4. nested_brtable_mem
    {
        let wf = &wasm_info.functions[3];
        let raw_c = decompile_ssa(&analysis, wf.va, None)
            .expect("decompile nested_brtable_mem")
            .pseudocode
            .text(&wf.name);
        let wrapped = wrap_wasm_mem_c(&raw_c, &seg);
        let mut expected = String::new();
        let mut driver = String::from("#include <stdio.h>\nint main(void) {\n");
        for &(n, seed) in &[(0i32, 17i32), (1, 5), (4, 123), (8, -77), (20, 999)] {
            let mut store = Store::new(&engine, ());
            let inst = linker
                .instantiate_and_start(&mut store, &module)
                .expect("inst");
            let f = inst
                .get_typed_func::<(i32, i32), i32>(&store, "nested_brtable_mem")
                .unwrap();
            let got = f.call(&mut store, (n, seed)).expect("nested_brtable_mem");
            writeln!(expected, "{}", got as u32).unwrap();
            writeln!(
                driver,
                "    __t_reset(); printf(\"%u\\n\", (uint32_t)nested_brtable_mem({n}u, {}u));",
                seed as u32
            )
            .unwrap();
        }
        driver.push_str("    return 0;\n}\n");
        let actual = compile_and_run_c(&tmp, "nested_brtable_mem", &wrapped, &driver);
        assert_eq!(
            actual, expected,
            "nested_brtable_mem mismatch!\nHoZ C:\n{raw_c}"
        );
    }
}
