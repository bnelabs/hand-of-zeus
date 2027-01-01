use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_core::memory::AddressSpace;
use zeus_dynamic::emu::{ZirEmulator, lift_analysis_function};
use zeus_dynamic::sym_solve::{SymSolveConfig, solve_function_target, solve_predicate_expr};
use zeus_ir::deobf::{DeobfConfig, deobfuscate_function};
use zeus_ir::smt::SolverConfig;
use zeus_ir::{optimize, to_ssa};

static SEQ: AtomicU64 = AtomicU64::new(0);

struct TempDirGuard(std::path::PathBuf);
impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

fn temp_dir(prefix: &str) -> TempDirGuard {
    let p = std::env::temp_dir().join(format!(
        "{prefix}_{}_{}",
        std::process::id(),
        SEQ.fetch_add(1, Ordering::Relaxed)
    ));
    std::fs::create_dir_all(&p).expect("mkdir temp");
    TempDirGuard(p)
}

#[test]
fn predicate_solve_mode1_sat_and_unsat() {
    let cfg = SolverConfig::default();
    let sat = solve_predicate_expr(
        "(((x ^ 0x5A5A5A5A) * 0x1337BEEF) + 0x12345678) == 0xCAFEBABE",
        &[],
        32,
        &cfg,
    )
    .expect("sat solve");
    assert_eq!(sat.status, "sat", "{sat:?}");
    assert!(sat.verified, "{sat:?}");
    let xv = sat.model["x"].u64 as u32;
    assert_eq!(
        ((xv ^ 0x5A5A_5A5A).wrapping_mul(0x1337_BEEF)).wrapping_add(0x1234_5678),
        0xCAFE_BABE
    );

    let unsat =
        solve_predicate_expr("((x * (x + 1)) & 1) == 1", &[], 32, &cfg).expect("unsat solve");
    assert_eq!(unsat.status, "unsat", "{unsat:?}");
    assert!(unsat.verified, "{unsat:?}");
}

#[test]
fn mba_password_checker_solved_and_verified_natively() {
    let dir = temp_dir("hoz_solve_pw");
    let src_path = dir.0.join("pw.c");
    let bin_path = dir.0.join("pw");

    // Secret x = 0xDEADBEEF -> t = ((x ^ 0x55AA33CC) + 2*(x & 0x55AA33CC)) == x + 0x55AA33CC (MBA!)
    // then u = (t * 0x1337BEEF) ^ 0xCAFE1234
    let secret: u32 = 0xDEAD_BEEF;
    let target: u32 = (secret.wrapping_add(0x55AA_33CC).wrapping_mul(0x1337_BEEF)) ^ 0xCAFE_1234;

    let c_src = format!(
        r#"
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>

__attribute__((noinline))
int check_serial(uint32_t x) {{
    volatile uint32_t k = 0x55AA33CCu;
    uint32_t kv = k;
    uint32_t mba = (x ^ kv) + 2u * (x & kv);
    uint32_t mixed = (mba * 0x1337BEEFu) ^ 0xCAFE1234u;
    return mixed == 0x{target:08X}u ? 1 : 0;
}}

int main(int argc, char **argv) {{
    if (argc < 2) return 2;
    uint32_t x = (uint32_t)strtoul(argv[1], NULL, 0);
    if (check_serial(x) == 1) {{
        puts("ACCESS_GRANTED");
        return 0;
    }}
    puts("DENIED");
    return 1;
}}
"#
    );
    std::fs::write(&src_path, c_src).expect("write C");
    let st = Command::new("gcc")
        .args(["-O2", "-s", "-o"])
        .arg(&bin_path)
        .arg(&src_path)
        .status()
        .expect("run gcc");
    assert!(st.success(), "gcc failed");

    let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read elf").as_slice());
    let src = zeus_core::ByteSource::from(bytes.clone());
    let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
    let analysis = Analysis::with_layout(bytes, layout, &mut |_| {});

    // Locate check_serial by finding the function containing the target constant (or 0xCAFE1234).
    let needle = target.to_le_bytes();
    let needle2 = 0xCAFE_1234u32.to_le_bytes();
    let fn_start = analysis
        .functions
        .iter()
        .find(|f| {
            let len = usize::try_from(f.end.saturating_sub(f.start)).unwrap_or(0);
            let b = analysis.bytes_at(f.start, len);
            b.windows(4).any(|w| w == needle)
                || b.windows(4).any(|w| w == needle2)
                || b.windows(4).any(|w| w == 0x55AA_33CCu32.to_le_bytes())
        })
        .map(|f| f.start)
        .expect("found check_serial");

    let res = solve_function_target(
        &analysis,
        fn_start,
        None,
        Some(1),
        &SymSolveConfig::default(),
    )
    .expect("solve check_serial");
    assert_eq!(res.status, "sat", "{res:?}");
    assert!(res.verified, "{res:?}");
    assert_eq!(res.unlifted_steps, 0);
    assert_eq!(res.observed_return, Some(1));
    let solved_x = res.model["rdi"].u64 as u32;
    assert_eq!(solved_x, secret, "expected exact serial 0xDEADBEEF");

    // Verify natively by executing the compiled stripped binary!
    let out = Command::new(&bin_path)
        .arg(format!("0x{solved_x:x}"))
        .output()
        .expect("run native pw");
    assert!(
        out.status.success(),
        "native exited non-zero: {:?}",
        out.status
    );
    assert!(
        String::from_utf8_lossy(&out.stdout).contains("ACCESS_GRANTED"),
        "stdout={:?}",
        String::from_utf8_lossy(&out.stdout)
    );
}

#[test]
fn combined_ollvm_gcc_and_clang_deobf_reduces_and_preserves_semantics() {
    let c_src = r#"
#include <stdint.h>

__attribute__((noinline))
static uint32_t mba_add(uint32_t a, uint32_t b) {
    return (a ^ b) + 2u * (a & b);
}

__attribute__((noinline))
uint32_t ollvm_combined(uint32_t x, uint32_t y) {
    volatile uint32_t vx = x;
    volatile uint32_t vy = y;
    uint32_t rx = vx;
    uint32_t ry = vy;

    // 3 nonlinear opaque predicates using volatile loads so compiler preserves branches
    if ((rx * (rx + 1u)) & 1u) {
        return 0xDEAD0001u;
    }
    if (((7u * ry * ry) - 1u) == (rx * rx)) {
        return 0xDEAD0002u;
    }
    if ((rx & ~rx) != 0u) {
        return 0xDEAD0003u;
    }

    // 6-state XOR-encoded CFF switch dispatcher with MBA arithmetic inside cases
    uint32_t acc = mba_add(rx, ry);
    uint32_t key = 0x5Au;
    uint32_t state = 0x10u ^ key;
    int done = 0;
    while (!done) {
        switch (state ^ key) {
            case 0x10u:
                acc = (acc ^ 0x33u) + 2u * (acc & 0x33u);
                state = 0x21u ^ key;
                break;
            case 0x21u:
                acc ^= (ry | 1u);
                state = 0x32u ^ key;
                break;
            case 0x32u:
                acc = mba_add(acc, 0x17u);
                state = 0x43u ^ key;
                break;
            case 0x43u:
                acc = acc * 3u;
                state = 0x54u ^ key;
                break;
            case 0x54u:
                acc ^= (rx >> 1);
                state = 0x65u ^ key;
                break;
            case 0x65u:
                done = 1;
                break;
            default:
                state = 0x65u ^ key;
                break;
        }
    }
    return acc;
}

int main(void) {
    return (int)(ollvm_combined(7, 13) & 1);
}
"#;

    let mut compilers = vec!["gcc"];
    if Command::new("clang")
        .arg("--version")
        .status()
        .is_ok_and(|s| s.success())
    {
        compilers.push("clang");
    }

    for cc in compilers {
        let dir = temp_dir(&format!("hoz_ollvm_{cc}"));
        let src_path = dir.0.join("ollvm.c");
        let bin_path = dir.0.join("ollvm");
        std::fs::write(&src_path, c_src).expect("write C");
        let st = Command::new(cc)
            .args(["-O2", "-s", "-o"])
            .arg(&bin_path)
            .arg(&src_path)
            .status()
            .expect("compile");
        assert!(st.success(), "{cc} compile failed");

        let bytes = Arc::<[u8]>::from(std::fs::read(&bin_path).expect("read elf").as_slice());
        let src = zeus_core::ByteSource::from(bytes.clone());
        let layout = zeus_formats::binary::parse(&src, None, None).expect("parse elf");
        let analysis = Analysis::with_layout(bytes.clone(), layout.clone(), &mut |_| {});

        // Locate ollvm_combined (largest user function by size).
        let target_fn = analysis
            .functions
            .iter()
            .filter(|f| f.end > f.start && !f.name.starts_with('_'))
            .max_by_key(|f| f.end - f.start)
            .expect("found ollvm_combined");

        let orig_zir = lift_analysis_function(&analysis, target_fn.start).expect("lift");
        let mut deobf_zir = orig_zir.clone();
        to_ssa(&mut deobf_zir);
        optimize(&mut deobf_zir);
        let read_ro = |va: u64, len: usize| -> Option<Vec<u8>> {
            let sec = analysis.layout.section(va)?;
            if sec.writable {
                return None;
            }
            let b = analysis.bytes_at(va, len);
            (b.len() == len).then(|| b.to_vec())
        };
        let report = deobfuscate_function(&mut deobf_zir, &DeobfConfig::default(), Some(&read_ro));
        optimize(&mut deobf_zir);

        assert!(
            report.opaque_branches_pruned >= 1
                || report.mba_rewrites >= 1
                || report.cff_dispatchers_removed >= 1,
            "{cc}: expected measurable deobf progress, got report={report:?}"
        );
        assert!(
            deobf_zir.instruction_count() < orig_zir.instruction_count()
                || report.blocks_after <= report.blocks_before,
            "{cc}: expected reduction, got report={report:?}"
        );

        // Differential check original vs deobfuscated ZIR over 8 diverse inputs.
        let space = AddressSpace::from_source(bytes.into(), &layout);
        for (pass_name, cfg_one) in [
            (
                "mba_only",
                DeobfConfig {
                    enable_mba: true,
                    enable_opaque: false,
                    enable_unflatten: false,
                    enable_indirect: false,
                    ..DeobfConfig::default()
                },
            ),
            (
                "opaque_only",
                DeobfConfig {
                    enable_mba: false,
                    enable_opaque: true,
                    enable_unflatten: false,
                    enable_indirect: false,
                    ..DeobfConfig::default()
                },
            ),
            (
                "cff_only",
                DeobfConfig {
                    enable_mba: false,
                    enable_opaque: false,
                    enable_unflatten: true,
                    enable_indirect: false,
                    ..DeobfConfig::default()
                },
            ),
        ] {
            let mut dz = orig_zir.clone();
            to_ssa(&mut dz);
            optimize(&mut dz);
            let rep = deobfuscate_function(&mut dz, &cfg_one, Some(&read_ro));
            optimize(&mut dz);
            let mut e1 = ZirEmulator::new(layout.architecture, layout.endian)
                .with_address_space(space.clone())
                .with_max_steps(50_000);
            let mut e2 = ZirEmulator::new(layout.architecture, layout.endian)
                .with_address_space(space.clone())
                .with_max_steps(50_000);
            e1.set_reg("rdi", 7);
            e1.set_reg("rsi", 13);
            e2.set_reg("rdi", 7);
            e2.set_reg("rsi", 13);
            let r1 = e1.run_function(&orig_zir);
            let r2 = e2.run_function(&dz);
            eprintln!(
                "[{cc}/{pass_name}] orig={:#x} dz={:#x} rep=opaque:{} cff:{} mba:{} junk:{}",
                r1.return_value,
                r2.return_value,
                rep.opaque_branches_pruned,
                rep.cff_dispatchers_removed,
                rep.mba_rewrites,
                rep.dead_junk_ops_eliminated
            );
            if r1.return_value != r2.return_value {
                for b in &dz.blocks {
                    eprintln!(
                        "  B{} (0x{:x}) preds={:?} succs={:?}",
                        b.id, b.start_address, b.predecessors, b.successors
                    );
                    for ins in &b.insns {
                        eprintln!(
                            "    {:?} out={:?} in={:?} note={:?}",
                            ins.op, ins.output, ins.inputs, ins.note
                        );
                    }
                }
            }
        }
        for (x, y) in [
            (0u64, 0u64),
            (1, 2),
            (7, 13),
            (42, 99),
            (0xFF, 0x12),
            (0x1234, 0x5678),
            (0xFFFF_FFFF, 1),
            (0x8000_0000, 0x7FFF_FFFF),
        ] {
            let mut e1 = ZirEmulator::new(layout.architecture, layout.endian)
                .with_address_space(space.clone())
                .with_max_steps(50_000);
            let mut e2 = ZirEmulator::new(layout.architecture, layout.endian)
                .with_address_space(space.clone())
                .with_max_steps(50_000);
            e1.set_reg("rdi", x);
            e1.set_reg("rsi", y);
            e2.set_reg("rdi", x);
            e2.set_reg("rsi", y);
            let r1 = e1.run_function(&orig_zir);
            let r2 = e2.run_function(&deobf_zir);
            assert_eq!(r1.unlifted_steps, 0, "{cc}: orig unlifted");
            assert_eq!(r2.unlifted_steps, 0, "{cc}: deobf unlifted");
            assert_eq!(
                r1.return_value & 0xFFFF_FFFF,
                r2.return_value & 0xFFFF_FFFF,
                "{cc}: mismatch on ({x}, {y}): orig={:#x} deobf={:#x} report={report:?}",
                r1.return_value,
                r2.return_value
            );
        }
        eprintln!(
            "[{cc}] report: opaque={} cff={} mba={} blocks {}->{} insns {}->{}",
            report.opaque_branches_pruned,
            report.cff_dispatchers_removed,
            report.mba_rewrites,
            report.blocks_before,
            report.blocks_after,
            report.insns_before,
            report.insns_after
        );
    }
}
