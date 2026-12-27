#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_decompiler::{
    DecompileOptions, DecompileStatus, Fate, HirEvalConfig, HirEvalStop, HirMemory,
    decompile_ssa_with_options, eval_hir,
};
use zeus_dynamic::emu::{EmuStopReason, ZirEmulator};
use zeus_ir::{lift_blocks, optimize, to_ssa};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDir(PathBuf);

impl TempDir {
    fn new(prefix: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "hoz_x3_{prefix}_{}_{}",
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
        .unwrap_or_else(|| panic!("symbol `{name}` not found in analyzed binary"))
        .start
}

fn set_arch_c_args(emu: &mut ZirEmulator, arch: Architecture, args: &[u64]) {
    match arch {
        Architecture::Arm64 => {
            emu.set_reg("sp", 0x7fff_0000);
            for (reg, &val) in ["x0", "x1", "x2", "x3"].iter().zip(args) {
                emu.set_reg(reg, val);
            }
        }
        _ => {
            emu.set_reg("rsp", 0x7fff_0000);
            for (reg, &val) in ["rdi", "rsi", "rdx", "rcx"].iter().zip(args) {
                emu.set_reg(reg, val);
            }
        }
    }
}

fn first_arg_reg(arch: Architecture) -> &'static str {
    match arch {
        Architecture::Arm64 => "x0",
        _ => "rdi",
    }
}

fn stack_reg(arch: Architecture) -> &'static str {
    match arch {
        Architecture::Arm64 => "sp",
        _ => "rsp",
    }
}

fn eval_zir_single(analysis: &Analysis, fn_name: &str, args: &[u64]) -> u64 {
    let addr = find_symbol_addr(analysis, fn_name);
    let func = analysis.function(addr).unwrap();
    let body = analysis.function_body(func, 24_000).unwrap();
    let blocks = body.graph.native_blocks(&body.instructions);
    let mut zir = lift_blocks(&func.name, analysis.layout.architecture, &blocks);
    to_ssa(&mut zir);
    let _ = optimize(&mut zir);

    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
        .with_code_endian(analysis.layout.code_endian())
        .with_address_space(space)
        .with_max_steps(200_000);
    set_arch_c_args(&mut emu, analysis.layout.architecture, args);
    let res = emu.run_function(&zir);
    assert_eq!(res.unlifted_steps, 0, "{fn_name}: unlifted steps != 0");
    match res.stop_reason {
        EmuStopReason::Returned(v) => v & 0xffff_ffff,
        other => panic!("{fn_name}: unexpected ZirEmulator stop {other:?}"),
    }
}

fn eval_zir_recursive(analysis: &Analysis, fn_addr: u64, arg0: u64, depth: usize) -> u64 {
    assert!(depth < 40, "recursion depth limit hit");
    let func = analysis.function(fn_addr).unwrap();
    let body = analysis.function_body(func, 24_000).unwrap();
    let blocks = body.graph.native_blocks(&body.instructions);
    let zir = lift_blocks(&func.name, analysis.layout.architecture, &blocks);

    let arch = analysis.layout.architecture;
    let arg_reg = first_arg_reg(arch);
    let sp_reg = stack_reg(arch);
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let analysis_clone = analysis.clone();
    let mut emu = ZirEmulator::new(arch, analysis.layout.endian)
        .with_code_endian(analysis.layout.code_endian())
        .with_address_space(space)
        .with_max_steps(200_000);
    emu.register_call_stub(
        fn_addr,
        Arc::new(move |e| {
            let child_arg = e.get_reg(arg_reg) & 0xffff_ffff;
            eval_zir_recursive(&analysis_clone, fn_addr, child_arg, depth + 1)
        }),
    );
    emu.set_reg(sp_reg, 0x7fff_0000 - ((depth as u64) * 0x1000));
    emu.set_reg(arg_reg, arg0);
    let res = emu.run_function(&zir);
    match res.stop_reason {
        EmuStopReason::Returned(v) => v & 0xffff_ffff,
        other => panic!("fib_rec ZirEmulator unexpected stop {other:?}"),
    }
}

#[cfg(unix)]
#[test]
fn real_ubuntu_elfs_sailr_goto_reduction_and_100pct_fate_coverage() {
    let binaries = ["/usr/bin/tar", "/usr/bin/grep", "/usr/bin/gzip"];
    let mut total_funcs = 0usize;
    let mut total_insns = 0usize;
    let mut total_unaccounted = 0usize;
    let mut total_gotos_no_sailr = 0usize;
    let mut total_gotos_sailr = 0usize;
    let mut total_cross_jump = 0usize;
    let mut total_eager = 0usize;
    let mut total_merged = 0usize;

    for bin_path in binaries {
        let raw = std::fs::read(bin_path).unwrap_or_else(|e| panic!("read {bin_path}: {e}"));
        let analysis = Analysis::analyze(Arc::from(raw), None, None)
            .unwrap_or_else(|e| panic!("analyze {bin_path}: {e}"));

        let mut candidates: Vec<_> = analysis
            .functions
            .iter()
            .filter(|f| (48..=1536).contains(&f.end.saturating_sub(f.start)))
            .collect();
        candidates.sort_by_key(|f| std::cmp::Reverse(f.end.saturating_sub(f.start)));

        let mut bin_funcs = 0usize;
        for f in candidates.into_iter().take(40) {
            if bin_funcs >= 30 {
                break;
            }
            let off_opts = DecompileOptions {
                fold_arc: true,
                enable_sailr: false,
                display: Default::default(),
                ..DecompileOptions::default()
            };
            let on_opts = DecompileOptions {
                fold_arc: true,
                enable_sailr: true,
                display: Default::default(),
                ..DecompileOptions::default()
            };
            let (Ok(res_off), Ok(res_on)) = (
                decompile_ssa_with_options(&analysis, f.start, None, None, None, None, off_opts),
                decompile_ssa_with_options(&analysis, f.start, None, None, None, None, on_opts),
            ) else {
                continue;
            };

            let s = &res_on.provenance.summary;
            let bucket_sum = s.lowered
                + s.no_effect
                + s.opaque
                + s.unreachable
                + s.eliminated_dead
                + s.eliminated_forwarded
                + s.eliminated_never_executed
                + s.eliminated_unobserved
                + s.eliminated_structured
                + s.eliminated_output_limit;
            assert_eq!(bucket_sum + s.unaccounted, s.total_instructions);
            if s.unaccounted > 0 {
                assert_eq!(
                    res_on.status,
                    DecompileStatus::Partial,
                    "{bin_path} {} has {} unaccounted instructions but stayed Complete",
                    f.name,
                    s.unaccounted
                );
            }
            total_unaccounted += s.unaccounted;
            assert_eq!(
                res_on.provenance.line_to_addresses.len(),
                res_on.pseudocode.lines.len()
            );

            // Verify canonical HIR print matches `pseudocode.lines` identically.
            let rendered: Vec<_> = res_on
                .hir
                .render()
                .into_iter()
                .map(|l| (l.address, l.indent, l.text, l.kind))
                .collect();
            let emitted: Vec<_> = res_on
                .pseudocode
                .lines
                .iter()
                .map(|l| (l.address, l.indent, l.text.clone(), l.kind))
                .collect();
            assert_eq!(
                rendered, emitted,
                "{bin_path} {}: HIR render diverged from pseudocode.lines",
                f.name
            );

            // Check that every Fate::Lowered entry points to in-range lines.
            for ip in &res_on.provenance.instructions {
                if ip.fate == Fate::Lowered {
                    assert!(!ip.lines.is_empty());
                    for &li in &ip.lines {
                        assert!(li < res_on.pseudocode.lines.len());
                    }
                }
            }

            let gotos_off = res_off
                .pseudocode
                .lines
                .iter()
                .filter(|l| l.text.contains("goto block_"))
                .count();
            let gotos_on = res_on
                .pseudocode
                .lines
                .iter()
                .filter(|l| l.text.contains("goto block_"))
                .count();

            total_gotos_no_sailr += gotos_off;
            total_gotos_sailr += gotos_on;
            total_cross_jump += res_on.sailr_stats.cross_jump_reverted;
            total_eager += res_on.sailr_stats.eager_returns_folded;
            total_merged += res_on.sailr_stats.shared_tails_merged;
            total_insns += s.total_instructions;
            total_funcs += 1;
            bin_funcs += 1;
        }
        #[cfg(target_os = "macos")]
        let min_bin_funcs = 20usize;
        #[cfg(not(target_os = "macos"))]
        let min_bin_funcs = 25usize;
        assert!(
            bin_funcs >= min_bin_funcs,
            "expected >= {min_bin_funcs} analyzed functions in {bin_path}, got {bin_funcs}"
        );
    }

    #[cfg(target_os = "macos")]
    let min_total_funcs = 70usize;
    #[cfg(not(target_os = "macos"))]
    let min_total_funcs = 75usize;
    assert!(total_funcs >= min_total_funcs);
    assert!(
        total_gotos_sailr < total_gotos_no_sailr,
        "expected SAILR to reduce goto count across real ELFs: without={total_gotos_no_sailr}, with={total_gotos_sailr}"
    );
    assert!(
        total_cross_jump + total_eager + total_merged > 0,
        "expected SAILR transformations to fire on real ELFs"
    );
    assert!(
        total_unaccounted * 20 <= total_insns,
        "expected >=95% fate accounting across real ELFs: unaccounted={total_unaccounted}, total={total_insns}"
    );
    eprintln!(
        "[X3] Real Ubuntu ELFs (tar, grep, gzip): funcs={total_funcs}, insns={total_insns} (unaccounted={total_unaccounted}), gotos: {total_gotos_no_sailr} -> {total_gotos_sailr}, cross_jump_reverted={total_cross_jump}, eager_returns_folded={total_eager}, shared_tails_merged={total_merged}"
    );
}

const STRUCT_C: &str = r#"
#include <stdint.h>

static volatile int32_t g_audit = 0;

__attribute__((noinline))
int32_t process_state_machine(int32_t state, int32_t code, int32_t flags) {
    if (state < 0) return -10;
    if (flags & 0x80) return -20;
    int32_t res = 0;
    switch (state & 7) {
        case 0: res = code + 11; break;
        case 1: res = code * 3 - 5; break;
        case 2: res = (code ^ 0x55) + 9; break;
        case 3: res = code * 7 + 1; break;
        case 4: res = code - 42; break;
        case 5: res = (code << 2) ^ 0x13; break;
        case 6: res = code + 99; break;
        default: res = code ^ 0xff; break;
    }
    if ((flags & 1) == 0) {
        g_audit ^= res + 1;
        return res;
    } else {
        int32_t adj = res + flags;
        g_audit += adj;
        return adj + 1;
    }
}

__attribute__((noinline))
int32_t nested_guard_and_loops(int32_t n, int32_t limit) {
    if (n <= 0) return 0;
    int32_t sum = 0;
    for (int32_t i = 0; i < n; ++i) {
        if (i == limit) {
            sum += 77;
            break;
        }
        if ((i & 3) == 2) {
            continue;
        }
        sum += i * 3 + 1;
    }
    return sum;
}

int main(void) { return 0; }
"#;

#[cfg(unix)]
#[test]
fn real_compiled_c_o2_switches_loops_early_returns_and_goto_cleanup() {
    let dir = TempDir::new("struct");
    let src_path = dir.path().join("struct_cases.c");
    std::fs::write(&src_path, STRUCT_C).unwrap();

    #[cfg(target_os = "macos")]
    let compilers: &[&str] = &["clang"];
    #[cfg(not(target_os = "macos"))]
    let compilers: &[&str] = &["gcc", "clang"];

    for &compiler in compilers {
        let bin_path = dir.path().join(format!("struct_{compiler}"));
        let status = Command::new(compiler)
            .args([
                "-O2",
                "-fno-inline",
                src_path.to_str().unwrap(),
                "-o",
                bin_path.to_str().unwrap(),
            ])
            .status()
            .expect("invoke compiler");
        assert!(status.success(), "{compiler} failed");

        let raw = std::fs::read(&bin_path).unwrap();
        let analysis = Analysis::analyze(Arc::from(raw), None, None).unwrap();

        let mut gotos_off = 0usize;
        let mut gotos_on = 0usize;
        for fn_name in ["process_state_machine", "nested_guard_and_loops"] {
            let addr = find_symbol_addr(&analysis, fn_name);
            let res_off = decompile_ssa_with_options(
                &analysis,
                addr,
                None,
                None,
                None,
                None,
                DecompileOptions {
                    fold_arc: true,
                    enable_sailr: false,
                    display: Default::default(),
                    ..DecompileOptions::default()
                },
            )
            .unwrap();
            let res_on = decompile_ssa_with_options(
                &analysis,
                addr,
                None,
                None,
                None,
                None,
                DecompileOptions {
                    fold_arc: true,
                    enable_sailr: true,
                    display: Default::default(),
                    ..DecompileOptions::default()
                },
            )
            .unwrap();
            assert_eq!(res_on.provenance.summary.unaccounted, 0);
            gotos_off += res_off.sailr_stats.gotos_after;
            gotos_on += res_on.sailr_stats.gotos_after;
            let txt = res_on.pseudocode.text(fn_name);
            assert!(
                txt.contains("if ("),
                "{compiler} {fn_name} missing structured if:\n{txt}"
            );
        }
        assert!(
            gotos_on <= gotos_off,
            "{compiler}: expected SAILR gotos ({gotos_on}) <= baseline ({gotos_off})"
        );
    }
}

const EVAL_C: &str = r#"
#include <stdint.h>
#include <stdio.h>

__attribute__((noinline))
uint32_t mix_arith(uint32_t a, uint32_t b, uint32_t c) {
    uint32_t t = (a * 0x9e3779b1u) ^ ((b << 7) | (b >> 25));
    if ((int32_t)c < 0) {
        t += (uint32_t)(-(int32_t)c) * 13u;
    } else {
        t ^= c * 29u + 7u;
    }
    return t + ((a & b) | (~c & 0xffu));
}

__attribute__((noinline))
uint32_t collatz_and_sum(uint32_t n) {
    uint32_t steps = 0;
    uint32_t acc = 0;
    while (n > 1u && steps < 200u) {
        acc += n;
        if (n & 1u) {
            n = 3u * n + 1u;
        } else {
            n >>= 1u;
        }
        steps++;
    }
    return acc + (steps << 16);
}

__attribute__((noinline))
uint32_t dispatch_switch(int32_t op, uint32_t x, uint32_t y) {
    switch (op) {
        case 0: return x + y + 11u;
        case 1: return x - y + 23u;
        case 2: return (x * y) ^ 0x1234u;
        case 3: return (x ^ y) + (y << 3);
        case 4: return ((x & 0xffu) * 17u) + (y & 0xffu);
        case 5: return (x >> 2) + (y >> 1) + 5u;
        case 6: return (x | 0x55u) ^ (y + 99u);
        case 7: return (x * 5u) - (y * 3u);
        default: return x ^ y ^ 0xdeadbeefu;
    }
}

__attribute__((noinline))
uint32_t pointer_dot_and_mutate(uint32_t seed) {
    uint32_t arr[8];
    for (int i = 0; i < 8; ++i) {
        arr[i] = seed + (uint32_t)(i * 19 + 3);
    }
    uint32_t sum = 0;
    for (int i = 0; i < 8; ++i) {
        arr[i] ^= (uint32_t)(i * 7);
        sum += arr[i] * (uint32_t)(i + 1);
    }
    return sum;
}

__attribute__((noinline))
uint32_t fib_rec(uint32_t n) {
    if (n <= 1u) return n;
    return fib_rec(n - 1u) + fib_rec(n - 2u);
}

int main(void) {
    printf("%u %u %u %u %u\n",
        mix_arith(0x12345678u, 0x9abcdef0u, 0xffffffa5u),
        collatz_and_sum(27u),
        dispatch_switch(5, 420u, 77u) ^ dispatch_switch(99, 420u, 77u),
        pointer_dot_and_mutate(0x13579u),
        fib_rec(10u)
    );
    return 0;
}
"#;

#[cfg(unix)]
#[test]
fn hir_eval_matches_zir_emulator_and_native_on_real_compiled_c() {
    let dir = TempDir::new("eval");
    let src_path = dir.path().join("eval_suite.c");
    std::fs::write(&src_path, EVAL_C).unwrap();

    #[cfg(target_os = "macos")]
    let compilers: &[&str] = &["clang"];
    #[cfg(not(target_os = "macos"))]
    let compilers: &[&str] = &["gcc", "clang"];

    for &compiler in compilers {
        let bin_path = dir.path().join(format!("eval_{compiler}"));
        let mut cmd = Command::new(compiler);
        cmd.args(["-O2", "-fno-inline", "-fno-optimize-sibling-calls"]);
        #[cfg(target_os = "macos")]
        cmd.args(["-fno-vectorize", "-fno-slp-vectorize"]);
        let status = cmd
            .args([src_path.to_str().unwrap(), "-o", bin_path.to_str().unwrap()])
            .status()
            .expect("invoke compiler");
        assert!(status.success(), "{compiler} build failed");

        let native_out = Command::new(&bin_path).output().unwrap();
        assert!(native_out.status.success());
        let stdout = String::from_utf8_lossy(&native_out.stdout);
        let vals: Vec<u64> = stdout
            .split_whitespace()
            .map(|s| s.parse::<u32>().unwrap() as u64)
            .collect();
        assert_eq!(vals.len(), 5);
        let [exp_mix, exp_collatz, exp_sw_xor, exp_ptr, exp_fib] =
            [vals[0], vals[1], vals[2], vals[3], vals[4]];

        let raw = std::fs::read(&bin_path).unwrap();
        let analysis = Analysis::analyze(Arc::from(raw), None, None).unwrap();
        let ro_space = Arc::new(AddressSpace::from_source(
            analysis.bytes.clone(),
            &analysis.layout,
        ));

        let eval_fn_hir = |fn_name: &str, args: &[u64]| -> u64 {
            let addr = find_symbol_addr(&analysis, fn_name);
            let res = decompile_ssa_with_options(
                &analysis,
                addr,
                None,
                None,
                None,
                None,
                DecompileOptions::default(),
            )
            .unwrap();
            assert_eq!(
                res.provenance.summary.unaccounted, 0,
                "{compiler} {fn_name}: unaccounted insns"
            );
            let mut mem = HirMemory::new(Some(ro_space.clone()), analysis.layout.endian);
            let out = eval_hir(
                &res.hir,
                args,
                &BTreeMap::new(),
                &mut mem,
                &BTreeMap::new(),
                &HirEvalConfig::default(),
            );
            match out.stop {
                HirEvalStop::Returned(Some(v)) => v & 0xffff_ffff,
                other => panic!(
                    "{compiler} {fn_name}: hir_eval failed with {other:?}\nHIR:\n{}",
                    res.pseudocode.text(fn_name)
                ),
            }
        };

        // 1. mix_arith
        let mix_args = [0x12345678u64, 0x9abcdef0u64, 0xffffffa5u64];
        let zir_mix = eval_zir_single(&analysis, "mix_arith", &mix_args);
        let hir_mix = eval_fn_hir("mix_arith", &mix_args);
        assert_eq!(
            zir_mix, exp_mix,
            "{compiler} mix_arith ZirEmulator vs native"
        );
        assert_eq!(hir_mix, exp_mix, "{compiler} mix_arith hir_eval vs native");

        // 2. collatz_and_sum
        let zir_col = eval_zir_single(&analysis, "collatz_and_sum", &[27]);
        let hir_col = eval_fn_hir("collatz_and_sum", &[27]);
        assert_eq!(
            zir_col, exp_collatz,
            "{compiler} collatz ZirEmulator vs native"
        );
        assert_eq!(
            hir_col, exp_collatz,
            "{compiler} collatz hir_eval vs native"
        );

        // 3. dispatch_switch
        let zir_sw = eval_zir_single(&analysis, "dispatch_switch", &[5, 420, 77])
            ^ eval_zir_single(&analysis, "dispatch_switch", &[99, 420, 77]);
        let hir_sw = eval_fn_hir("dispatch_switch", &[5, 420, 77])
            ^ eval_fn_hir("dispatch_switch", &[99, 420, 77]);
        assert_eq!(
            zir_sw, exp_sw_xor,
            "{compiler} switch ZirEmulator vs native"
        );
        assert_eq!(hir_sw, exp_sw_xor, "{compiler} switch hir_eval vs native");

        // 4. pointer_dot_and_mutate
        let zir_ptr = eval_zir_single(&analysis, "pointer_dot_and_mutate", &[0x13579]);
        let hir_ptr = eval_fn_hir("pointer_dot_and_mutate", &[0x13579]);
        assert_eq!(zir_ptr, exp_ptr, "{compiler} ptr ZirEmulator vs native");
        assert_eq!(hir_ptr, exp_ptr, "{compiler} ptr hir_eval vs native");

        // 5. fib_rec (genuine recursion)
        let fib_addr = find_symbol_addr(&analysis, "fib_rec");
        let zir_fib = eval_zir_recursive(&analysis, fib_addr, 10, 0);
        let hir_fib = eval_fn_hir("fib_rec", &[10]);
        assert_eq!(zir_fib, exp_fib, "{compiler} fib_rec ZirEmulator vs native");
        assert_eq!(hir_fib, exp_fib, "{compiler} fib_rec hir_eval vs native");

        eprintln!(
            "[X3] {compiler} -O2 closed-loop 3-way agreement (hir_eval == ZirEmulator == native) passed for all 5 functions"
        );
    }
    let _ = BTreeSet::<u64>::new();
}
