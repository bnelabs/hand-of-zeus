#![forbid(unsafe_code)]

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_arch::decode::Flow;
use zeus_core::arch::Architecture;
use zeus_dynamic::{EmuStopReason, emulate_analysis_function};
use zeus_ir::Op;
use zeus_ir::frame::Frame;

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hoz_x1_{prefix}_{}_{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir_all(&dir).expect("create temp dir");
        Self(dir)
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn find_symbol_addr(analysis: &Analysis, name: &str) -> u64 {
    analysis
        .functions
        .iter()
        .find(|f| f.name == name || f.name.trim_start_matches('_') == name)
        .map(|f| f.start)
        .unwrap_or_else(|| panic!("symbol {name} not found in binary"))
}

#[cfg(unix)]
#[test]
fn real_ubuntu_system_elfs_structured_lifting() {
    let binaries = [
        ("/usr/bin/tar", 150usize),
        ("/usr/bin/gzip", usize::MAX),
        ("/usr/bin/grep", 150usize),
    ];

    for (path, fn_limit) in binaries {
        let Ok(raw) = std::fs::read(path) else {
            panic!("expected Ubuntu system binary at {path}");
        };
        let bytes: Arc<[u8]> = Arc::from(raw);
        let analysis = Analysis::analyze(bytes, None, None)
            .unwrap_or_else(|err| panic!("analyze {path}: {err}"));

        let mut decoded_non_byte = 0usize;
        let mut missing_structured = 0usize;
        let mut mis_split_prefix = 0usize;
        let mut rep_structured = 0usize;
        let mut lock_structured = 0usize;

        let decoded_all = analysis.decode_index_range(0..analysis.instruction_count());
        for insn in decoded_all.as_ref() {
            if insn.mnemonic == ".byte" {
                continue;
            }
            decoded_non_byte += 1;
            if matches!(
                insn.mnemonic.as_str(),
                "rep" | "repe" | "repz" | "repne" | "repnz" | "lock"
            ) {
                mis_split_prefix += 1;
            }
            match &insn.structured {
                Some(s) => {
                    if s.prefixes.rep || s.prefixes.repe || s.prefixes.repne {
                        rep_structured += 1;
                    }
                    if s.prefixes.lock {
                        lock_structured += 1;
                    }
                }
                None => missing_structured += 1,
            }
        }

        assert!(decoded_non_byte > 1_000, "{path}: too few decoded insns");
        assert_eq!(
            missing_structured, 0,
            "{path}: {missing_structured}/{decoded_non_byte} decoded insns missing structured payload"
        );
        assert_eq!(
            mis_split_prefix, 0,
            "{path}: still had {mis_split_prefix} mis-split rep/lock mnemonics"
        );

        let mut lifted_funcs = 0usize;
        let mut total_zir = 0usize;
        let mut total_unimpl = 0usize;
        let mut total_opaque = 0usize;
        let mut calls_with_known_sp = 0usize;

        for func in analysis.functions.iter().take(fn_limit) {
            let Ok(body) = analysis.function_body(func, 24_000) else {
                continue;
            };
            let blocks = body.graph.native_blocks(&body.instructions);
            let frames = Frame::at_blocks(analysis.layout.architecture, &blocks);
            for (bidx, (_, rows, _)) in blocks.iter().enumerate() {
                let mut frame = frames[bidx];
                for row in *rows {
                    let after = frame.after(analysis.layout.architecture, row);
                    if row.flow == Flow::Call && after.sp_offset().is_some() {
                        calls_with_known_sp += 1;
                    }
                    frame = after;
                }
            }
            let zir = zeus_ir::lift_blocks(&func.name, analysis.layout.architecture, &blocks);
            lifted_funcs += 1;
            for block in &zir.blocks {
                for insn in &block.insns {
                    total_zir += 1;
                    if insn.op == Op::Unimplemented {
                        total_unimpl += 1;
                    } else if insn.op == Op::Opaque {
                        total_opaque += 1;
                    }
                }
            }
        }

        eprintln!(
            "[X1] {path}: decoded={decoded_non_byte}, rep={rep_structured}, lock={lock_structured}, \
             lifted_funcs={lifted_funcs}, zir={total_zir}, unimpl={total_unimpl}, opaque={total_opaque}, \
             calls_sp_known={calls_with_known_sp}"
        );

        assert_eq!(
            total_unimpl, 0,
            "{path}: expected 0 Op::Unimplemented after X1 (unmodeled ops must be Op::Opaque)"
        );
        assert!(
            calls_with_known_sp > 0,
            "{path}: expected Frame tracking to preserve sp across calls"
        );
        if path == "/usr/bin/gzip" {
            // X0 baseline had 64 Op::Unimplemented across all 141 functions of /usr/bin/gzip
            assert!(
                total_opaque < 64,
                "/usr/bin/gzip Op::Opaque={total_opaque} did not improve below X0 baseline 64"
            );
        }
    }
}

const X86_C_FIXTURE: &str = r#"
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>

__attribute__((noinline))
uint64_t rep_copy_checksum(uint64_t seed) {
    uint8_t src[32];
    uint8_t dst[32];
    uint8_t fill = (uint8_t)(seed & 0xffu);
    void *d1 = dst;
    size_t c1 = 32;
    __asm__ __volatile__("rep stosb" : "+D"(d1), "+c"(c1) : "a"(fill) : "memory");
    for (int i = 0; i < 32; ++i) {
        src[i] = (uint8_t)((seed + (uint64_t)i * 17u) ^ 0x5au);
    }
    void *d2 = dst;
    const void *s2 = src;
    size_t c2 = 32;
    __asm__ __volatile__("rep movsb" : "+D"(d2), "+S"(s2), "+c"(c2) : : "memory");
    uint64_t acc = 0x12345678ULL;
    for (int i = 0; i < 32; ++i) {
        acc = (acc * 33ULL) ^ dst[i];
    }
    return acc;
}

__attribute__((noinline))
uint64_t atomic_xadd_cmpxchg(uint64_t init, uint64_t delta, uint64_t expected, uint64_t desired) {
    volatile uint64_t cell = init;
    uint64_t prev = __sync_fetch_and_add(&cell, delta);
    uint64_t exp_val = expected;
    int swapped = __atomic_compare_exchange_n(&cell, &exp_val, desired, 0, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
    return prev + cell + (uint64_t)swapped * 1000ULL + exp_val;
}

__attribute__((noinline))
uint64_t subreg_high_byte_mix(uint64_t x) {
    uint64_t out = x & 0xffff0000ULL;
    __asm__ __volatile__(
        "addb $0x15, %%al\n\t"
        "xorb $0x3c, %%ah\n\t"
        : "+a"(out)
        :
        : "cc"
    );
    uint16_t lo16 = (uint16_t)out;
    uint8_t lo8 = (uint8_t)out;
    return (out & 0xffffffffULL) ^ ((uint64_t)lo16 << 8) ^ (uint64_t)lo8;
}

__attribute__((noinline))
int64_t sse_double_mix(int64_t a, int64_t b) {
    volatile double da = (double)a * 1.5;
    volatile double db = (double)b + 2.25;
    double sum = da + db;
    return (int64_t)(sum * 4.0);
}

__attribute__((noinline))
int64_t deep_frame_callee(int64_t x, int64_t y) {
    volatile int64_t buf[16];
    int64_t acc = x ^ y;
    for (int i = 0; i < 16; ++i) {
        buf[i] = acc + i * 7;
    }
    for (int i = 0; i < 16; ++i) {
        acc += buf[i];
    }
    return acc;
}

__attribute__((noinline))
int64_t deep_frame_caller(int64_t a, int64_t b) {
    volatile int64_t local_arr[16];
    for (int i = 0; i < 16; ++i) {
        local_arr[i] = (a + i) * (b + 1);
    }
    int64_t sub = deep_frame_callee(a + local_arr[3], b ^ local_arr[7]);
    return sub + local_arr[15];
}

int main(void) {
    uint64_t r1 = rep_copy_checksum(0x2aULL);
    uint64_t r2a = atomic_xadd_cmpxchg(100, 25, 125, 999);
    uint64_t r2b = atomic_xadd_cmpxchg(100, 25, 111, 999);
    uint64_t r3 = subreg_high_byte_mix(0x11223344ULL);
    int64_t r4 = sse_double_mix(7, 3);
    int64_t r5 = deep_frame_caller(11, 5);
    printf("%llu %llu %llu %llu %lld %lld\n",
        (unsigned long long)r1,
        (unsigned long long)r2a,
        (unsigned long long)r2b,
        (unsigned long long)r3,
        (long long)r4,
        (long long)r5);
    return 0;
}
"#;

fn expected_x86_fixture_vals() -> [u64; 6] {
    let mut acc = 0x1234_5678u64;
    for i in 0..32u64 {
        let b = (0x2au64 + i * 17) ^ 0x5a;
        acc = acc.wrapping_mul(33) ^ (b & 0xff);
    }
    let r2a = 100u64 + 999 + 1000 + 125;
    let r2b = 100u64 + 125 + 125;
    let out = 0x1122_0000u64 | (0x3cu64 << 8) | 0x15u64;
    let r3 = out ^ ((out & 0xffff) << 8) ^ (out & 0xff);
    let r4 = (((7.0 * 1.5) + (3.0 + 2.25)) * 4.0) as i64 as u64;
    let local_arr: Vec<i64> = (0..16i64).map(|i| (11 + i) * 6).collect();
    let mut sub_acc = (11 + local_arr[3]) ^ (5 ^ local_arr[7]);
    let base_sub = sub_acc;
    for i in 0..16i64 {
        sub_acc += base_sub + i * 7;
    }
    let r5 = (sub_acc + local_arr[15]) as u64;
    [acc, r2a, r2b, r3, r4, r5]
}

#[cfg(unix)]
#[test]
fn real_compiled_c_x86_64_gcc_and_clang_matches_native() {
    let dir = TempDir::new("x86_c");
    let src_path = dir.path().join("fixture.c");
    std::fs::write(&src_path, X86_C_FIXTURE).expect("write fixture.c");

    #[cfg(target_os = "macos")]
    let toolchains: Vec<(&str, Vec<&str>)> = vec![(
        "clang",
        vec!["-arch", "x86_64", "-O2", "-msse4.2", "-fno-stack-protector"],
    )];
    #[cfg(not(target_os = "macos"))]
    let toolchains: Vec<(&str, Vec<&str>)> = vec![
        (
            "gcc",
            vec!["-O2", "-msse4.2", "-fno-stack-protector", "-no-pie"],
        ),
        (
            "clang",
            vec!["-O2", "-msse4.2", "-fno-stack-protector", "-no-pie"],
        ),
    ];

    for (compiler, extra_flags) in toolchains {
        let bin_path = dir.path().join(format!("fixture_{compiler}"));
        let mut cmd = Command::new(compiler);
        cmd.args(&extra_flags)
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path);
        let compile = cmd
            .output()
            .unwrap_or_else(|e| panic!("run {compiler}: {e}"));
        assert!(
            compile.status.success(),
            "{compiler} failed: {}",
            String::from_utf8_lossy(&compile.stderr)
        );

        let [
            exp_rep,
            exp_atom_hit,
            exp_atom_miss,
            exp_subreg,
            exp_sse,
            exp_deep,
        ] = match Command::new(&bin_path).output() {
            Ok(native_out) if native_out.status.success() => {
                let stdout = String::from_utf8_lossy(&native_out.stdout);
                let vals: Vec<&str> = stdout.split_whitespace().collect();
                assert_eq!(vals.len(), 6, "unexpected stdout from {compiler}: {stdout}");
                [
                    vals[0].parse().unwrap(),
                    vals[1].parse().unwrap(),
                    vals[2].parse().unwrap(),
                    vals[3].parse().unwrap(),
                    vals[4].parse::<i64>().unwrap() as u64,
                    vals[5].parse::<i64>().unwrap() as u64,
                ]
            }
            _ if cfg!(target_os = "macos") => expected_x86_fixture_vals(),
            Ok(native_out) => panic!(
                "{compiler} binary crashed: {}",
                String::from_utf8_lossy(&native_out.stderr)
            ),
            Err(e) => panic!("execute {compiler} binary: {e}"),
        };

        let raw = std::fs::read(&bin_path).expect("read compiled ELF");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze ELF");

        // Verify structured prefixes on rep_* and atomic_*
        let rep_addr = find_symbol_addr(&analysis, "rep_copy_checksum");
        let rep_fn = analysis.function(rep_addr).unwrap();
        let rep_body = analysis.function_entry_instructions(rep_fn, 512).unwrap();
        assert!(
            rep_body.iter().any(|i| i
                .structured
                .as_ref()
                .is_some_and(|s| s.prefixes.rep && i.mnemonic.starts_with("rep "))),
            "{compiler}: expected rep instruction with structured prefix"
        );

        let atom_addr = find_symbol_addr(&analysis, "atomic_xadd_cmpxchg");
        let atom_fn = analysis.function(atom_addr).unwrap();
        let atom_body = analysis.function_entry_instructions(atom_fn, 512).unwrap();
        assert!(
            atom_body.iter().any(|i| i
                .structured
                .as_ref()
                .is_some_and(|s| s.prefixes.lock && i.mnemonic.starts_with("lock "))),
            "{compiler}: expected lock instruction with structured prefix"
        );

        // Verify Frame::at_blocks preserves sp_offset across the call in deep_frame_caller
        let caller_addr = find_symbol_addr(&analysis, "deep_frame_caller");
        let caller_fn = analysis.function(caller_addr).unwrap();
        let caller_body = analysis.function_body(caller_fn, 24_000).unwrap();
        let caller_blocks = caller_body.graph.native_blocks(&caller_body.instructions);
        let caller_frames = Frame::at_blocks(Architecture::X86_64, &caller_blocks);
        let mut saw_call_with_valid_sp = false;
        for (bidx, (_, rows, _)) in caller_blocks.iter().enumerate() {
            let mut f = caller_frames[bidx];
            for row in *rows {
                let after = f.after(Architecture::X86_64, row);
                if row.flow == Flow::Call && after.sp_offset().is_some() {
                    saw_call_with_valid_sp = true;
                }
                f = after;
            }
        }
        assert!(
            saw_call_with_valid_sp,
            "{compiler}: deep_frame_caller lost sp_offset across Flow::Call"
        );

        // Emulate every function and check exact native agreement + 0 unlifted steps
        let base_regs = |args: &[(&str, u64)]| {
            let mut m = BTreeMap::from([("rsp".to_owned(), 0x7fff_0000u64)]);
            for &(k, v) in args {
                m.insert(k.to_owned(), v);
            }
            m
        };

        let emu_rep = emulate_analysis_function(
            &analysis,
            rep_addr,
            &base_regs(&[("rdi", 0x2a)]),
            &[],
            50_000,
        )
        .expect("emu rep_copy_checksum");
        assert_eq!(emu_rep.unlifted_steps, 0, "{compiler} rep unlifted");
        assert_eq!(
            emu_rep.stop_reason,
            EmuStopReason::Returned(exp_rep),
            "{compiler} rep_copy_checksum mismatch"
        );

        let emu_atom_hit = emulate_analysis_function(
            &analysis,
            atom_addr,
            &base_regs(&[("rdi", 100), ("rsi", 25), ("rdx", 125), ("rcx", 999)]),
            &[],
            10_000,
        )
        .expect("emu atomic hit");
        assert_eq!(
            emu_atom_hit.unlifted_steps, 0,
            "{compiler} atomic hit unlifted"
        );
        assert_eq!(
            emu_atom_hit.stop_reason,
            EmuStopReason::Returned(exp_atom_hit),
            "{compiler} atomic hit mismatch"
        );

        let emu_atom_miss = emulate_analysis_function(
            &analysis,
            atom_addr,
            &base_regs(&[("rdi", 100), ("rsi", 25), ("rdx", 111), ("rcx", 999)]),
            &[],
            10_000,
        )
        .expect("emu atomic miss");
        assert_eq!(
            emu_atom_miss.unlifted_steps, 0,
            "{compiler} atomic miss unlifted"
        );
        assert_eq!(
            emu_atom_miss.stop_reason,
            EmuStopReason::Returned(exp_atom_miss),
            "{compiler} atomic miss mismatch"
        );

        let subreg_addr = find_symbol_addr(&analysis, "subreg_high_byte_mix");
        let emu_subreg = emulate_analysis_function(
            &analysis,
            subreg_addr,
            &base_regs(&[("rdi", 0x1122_3344)]),
            &[],
            10_000,
        )
        .expect("emu subreg_high_byte_mix");
        assert_eq!(emu_subreg.unlifted_steps, 0, "{compiler} subreg unlifted");
        assert_eq!(
            emu_subreg.stop_reason,
            EmuStopReason::Returned(exp_subreg),
            "{compiler} subreg_high_byte_mix mismatch"
        );

        let sse_addr = find_symbol_addr(&analysis, "sse_double_mix");
        let emu_sse = emulate_analysis_function(
            &analysis,
            sse_addr,
            &base_regs(&[("rdi", 7), ("rsi", 3)]),
            &[],
            10_000,
        )
        .expect("emu sse_double_mix");
        assert_eq!(emu_sse.unlifted_steps, 0, "{compiler} sse unlifted");
        assert_eq!(
            emu_sse.stop_reason,
            EmuStopReason::Returned(exp_sse),
            "{compiler} sse_double_mix mismatch"
        );

        let emu_deep = emulate_analysis_function(
            &analysis,
            caller_addr,
            &base_regs(&[("rdi", 11), ("rsi", 5)]),
            &[],
            50_000,
        )
        .expect("emu deep_frame_caller");
        assert_eq!(emu_deep.unlifted_steps, 0, "{compiler} deep unlifted");
        assert_eq!(
            emu_deep.stop_reason,
            EmuStopReason::Returned(exp_deep),
            "{compiler} deep_frame_caller mismatch"
        );
    }
}

const ARM_C_FIXTURE: &str = r#"
#include <stdint.h>

__attribute__((noinline))
uint32_t arm_leaf_mix(uint32_t a, uint32_t b, uint32_t n) {
    uint32_t acc = a ^ 0x55aa3311u;
    for (uint32_t i = 0; i < n; ++i) {
        acc = ((acc << 3) | (acc >> 29)) + b + i * 7u;
    }
    return acc;
}

__attribute__((noinline))
uint32_t arm_frame_caller(uint32_t x, uint32_t y) {
    volatile uint32_t buf[8];
    for (int i = 0; i < 8; ++i) {
        buf[i] = x + (uint32_t)(i * 13);
    }
    uint32_t r = arm_leaf_mix(buf[3], y, 5);
    return r + buf[7];
}

int main(void) {
    return (int)arm_frame_caller(19, 23);
}
"#;

fn expected_arm_frame_caller(x: u32, y: u32) -> u32 {
    let mut buf = [0u32; 8];
    for (i, slot) in buf.iter_mut().enumerate() {
        *slot = x.wrapping_add((i as u32).wrapping_mul(13));
    }
    let mut acc = buf[3] ^ 0x55aa_3311u32;
    for i in 0..5u32 {
        acc = acc
            .rotate_left(3)
            .wrapping_add(y)
            .wrapping_add(i.wrapping_mul(7));
    }
    acc.wrapping_add(buf[7])
}

#[cfg(unix)]
#[test]
fn real_cross_compiled_arm64_and_thumb_structured_and_frame() {
    let dir = TempDir::new("arm_cross");
    let src_path = dir.path().join("arm_fixture.c");
    std::fs::write(&src_path, ARM_C_FIXTURE).expect("write arm_fixture.c");

    let expected = u64::from(expected_arm_frame_caller(19, 23));

    type TargetSpec<'a> = (
        &'a str,
        Vec<&'a str>,
        Architecture,
        &'a str,
        [&'a str; 2],
        &'a str,
    );
    let mut targets: Vec<TargetSpec<'_>> = Vec::new();
    for (cc, flags, expect_arch, stack_reg, arg_regs, link_reg) in [
        (
            "aarch64-linux-gnu-gcc",
            vec!["-O2", "-fno-stack-protector", "-no-pie"],
            Architecture::Arm64,
            "sp",
            ["x0", "x1"],
            "x30",
        ),
        (
            "arm-linux-gnueabihf-gcc",
            vec!["-O2", "-mthumb", "-fno-stack-protector", "-no-pie"],
            Architecture::Thumb,
            "sp",
            ["r0", "r1"],
            "lr",
        ),
    ] {
        if Command::new(cc)
            .arg("--version")
            .output()
            .is_ok_and(|o| o.status.success())
        {
            targets.push((cc, flags, expect_arch, stack_reg, arg_regs, link_reg));
        }
    }
    #[cfg(target_os = "macos")]
    targets.push((
        "clang",
        vec!["-arch", "arm64", "-O2", "-fno-stack-protector"],
        Architecture::Arm64,
        "sp",
        ["x0", "x1"],
        "x30",
    ));
    if targets.is_empty() {
        return;
    }

    for (cc, flags, expect_arch, stack_reg, arg_regs, link_reg) in targets {
        let bin_path = dir.path().join(format!("arm_bin_{cc}"));
        let out = Command::new(cc)
            .args(&flags)
            .arg(&src_path)
            .arg("-o")
            .arg(&bin_path)
            .output()
            .unwrap_or_else(|e| panic!("run {cc}: {e}"));
        assert!(
            out.status.success(),
            "{cc} failed: {}",
            String::from_utf8_lossy(&out.stderr)
        );

        let raw = std::fs::read(&bin_path).expect("read ARM ELF");
        let analysis = Analysis::analyze(Arc::from(raw), None, None).expect("analyze ARM ELF");
        let caller_addr = find_symbol_addr(&analysis, "arm_frame_caller");
        assert_eq!(analysis.layout.architecture_at(caller_addr), expect_arch);

        let decoded_all = analysis.decode_index_range(0..analysis.instruction_count());
        let missing_structured = decoded_all
            .as_ref()
            .iter()
            .filter(|i| i.mnemonic != ".byte" && i.structured.is_none())
            .count();
        assert_eq!(
            missing_structured, 0,
            "{cc}: found {missing_structured} non-.byte instructions without StructuredInsn"
        );

        let caller_fn = analysis.function(caller_addr).unwrap();
        let caller_body = analysis.function_body(caller_fn, 24_000).unwrap();
        let caller_blocks = caller_body.graph.native_blocks(&caller_body.instructions);
        let caller_frames = Frame::at_blocks(expect_arch, &caller_blocks);

        let mut saw_negative_sp = false;
        for (bidx, (_, rows, _)) in caller_blocks.iter().enumerate() {
            let mut f = caller_frames[bidx];
            if f.sp_offset().is_some_and(|off| off < 0) {
                saw_negative_sp = true;
            }
            for row in *rows {
                f = f.after(expect_arch, row);
                if f.sp_offset().is_some_and(|off| off < 0) {
                    saw_negative_sp = true;
                }
            }
        }
        assert!(
            saw_negative_sp,
            "{cc}: expected Frame::at_blocks to track negative sp_offset across prologue"
        );

        let seeds = BTreeMap::from([
            (arg_regs[0].to_owned(), 19u64),
            (arg_regs[1].to_owned(), 23u64),
            (stack_reg.to_owned(), 0x7fff_0000u64),
            (link_reg.to_owned(), 0xDEAD_BEE0u64),
        ]);
        let emu = emulate_analysis_function(&analysis, caller_addr, &seeds, &[], 50_000)
            .unwrap_or_else(|e| panic!("{cc} emulate arm_frame_caller: {e}"));
        assert_eq!(emu.unlifted_steps, 0, "{cc} had unlifted steps");
        let ret_val = match emu.stop_reason {
            EmuStopReason::Returned(v) => v & 0xffff_ffff,
            other => panic!("{cc} unexpected stop reason: {other:?}"),
        };
        assert_eq!(ret_val, expected, "{cc} emulation result mismatch");
    }
}
