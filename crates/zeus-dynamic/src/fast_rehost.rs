#![forbid(unsafe_code)]
//! Compiled-C11 fast-rehosting coordinator: prepares MMIO/IRQ models via `ZirEmulator`,
//! parses native `fuzz_engine` coverage/crash telemetry, and hands confirmed crashes
//! back to `ZirEmulator` + `TTD` for deterministic minimization and taint backslicing.

use crate::ecu_fuzz::{
    FuzzConfig, FuzzFinding, FuzzInputDelivery, FuzzReport, analyze_crash_with_ttd,
    build_rehost_emulator, decode_hex_bytes, decode_packet_frames, default_protocol_seeds,
    discover_cortex_m_irq_schedule, encode_hex, execute_fuzz_candidate, minimize_crash_input,
    resolve_firmware_entry, stack_register_name,
};
use crate::mmio_model::{FaultEvent, FaultKind, FaultMonitorConfig};
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::path::Path;
use std::process::Command;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_core::mmio::{IrqScheduleConfig, MmioModelSet, MmioRange};

#[derive(Clone, Debug)]
pub struct FastRehostPrep {
    pub entry_va: u64,
    pub learned_models: MmioModelSet,
    pub irq_schedule: Option<IrqScheduleConfig>,
    pub irq_handler_vas: Vec<u64>,
    pub irq_vector_nums: Vec<u32>,
    pub systick_va: Option<u64>,
    pub initial_sp: u64,
    pub fault_monitor: FaultMonitorConfig,
    pub seed_inputs: Vec<Vec<u8>>,
    pub discovery_blocks: BTreeSet<u64>,
    pub discovery_edges: BTreeSet<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeCrashRecord {
    pub kind_code: u8,
    pub pc: u64,
    pub fault_addr: u64,
    pub iter: usize,
    pub input: Vec<u8>,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct NativeFuzzSummary {
    pub iterations_executed: usize,
    pub elapsed_ms: u64,
    pub execs_per_sec: f64,
    pub corpus_size: usize,
    pub new_coverage_inputs: usize,
    pub unique_edges: usize,
    pub covered_blocks: usize,
    pub total_crashes: usize,
    pub unique_crashes: usize,
    pub covered_bb_pcs: Vec<u64>,
    pub crashes: Vec<NativeCrashRecord>,
}

fn normalize_pc(arch: Architecture, va: u64) -> u64 {
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        va & !1
    } else {
        va
    }
}

fn resolve_irq_handlers(
    analysis: &Analysis,
    irq: Option<&IrqScheduleConfig>,
) -> (Vec<u64>, Vec<u32>) {
    let Some(cfg) = irq else {
        return (Vec::new(), Vec::new());
    };
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut vas = Vec::new();
    let mut vecs = Vec::new();
    let mut seen = BTreeSet::new();
    for &vec_num in &cfg.active_vectors {
        if vec_num == 15 {
            continue;
        }
        let slot_addr = cfg.vector_table_base.saturating_add(u64::from(vec_num) * 4);
        if let Some(bytes) = space.read_virtual(slot_addr, 4)
            && bytes.len() == 4
        {
            let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let pc = normalize_pc(analysis.layout.architecture, u64::from(raw));
            if pc != 0
                && analysis
                    .layout
                    .section(pc)
                    .is_some_and(|s| s.executable && s.contains_file_address(pc))
                && seen.insert(pc)
            {
                vas.push(pc);
                vecs.push(vec_num);
            }
        }
    }
    (vas, vecs)
}

fn resolve_systick_va(analysis: &Analysis, irq: Option<&IrqScheduleConfig>) -> Option<u64> {
    let cfg = irq?;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let slot_addr = cfg.vector_table_base.saturating_add(15 * 4);
    let bytes = space.read_virtual(slot_addr, 4)?;
    if bytes.len() != 4 {
        return None;
    }
    let raw = u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    let pc = normalize_pc(analysis.layout.architecture, u64::from(raw));
    if pc != 0
        && analysis
            .layout
            .section(pc)
            .is_some_and(|s| s.executable && s.contains_file_address(pc))
        && space.read_virtual(pc, 2).as_deref() != Some(&[0xFE, 0xE7][..])
    {
        Some(pc)
    } else {
        None
    }
}

pub fn prepare_fast_rehost(
    analysis: &Analysis,
    config: &FuzzConfig,
) -> Result<FastRehostPrep, String> {
    let arch = analysis.layout.architecture;
    let entry_va = match config.harness_va {
        Some(va) => normalize_pc(arch, va),
        None => resolve_firmware_entry(analysis, config.boot_entry_va)?,
    };
    let irq_schedule = if config.irq_schedule.is_some() {
        config.irq_schedule.clone()
    } else {
        discover_cortex_m_irq_schedule(analysis)
    };
    let (irq_handler_vas, irq_vector_nums) = resolve_irq_handlers(analysis, irq_schedule.as_ref());
    let systick_va = resolve_systick_va(analysis, irq_schedule.as_ref());

    let mut emu = build_rehost_emulator(
        analysis,
        config.svd.clone(),
        config.initial_models.clone(),
        irq_schedule.clone(),
        config.boot_max_steps.min(15_000),
        &[],
    );
    let boot_va = resolve_firmware_entry(analysis, config.boot_entry_va)?;
    let _ = emu.run_with_analysis(analysis, boot_va, config.max_call_depth)?;

    let learned_models = emu
        .mmio_engine()
        .map(|e| e.model_set.clone())
        .or_else(|| config.initial_models.clone())
        .unwrap_or_default();

    let sp_name = stack_register_name(arch);
    let raw_sp = if emu.stack_base != 0 {
        emu.stack_base
    } else {
        emu.get_reg(sp_name)
    };
    let initial_sp = if raw_sp != 0 {
        raw_sp
    } else if arch == Architecture::Arm64 {
        0x4001_0000
    } else {
        0x2002_0000
    };

    let mut monitor = config.fault_monitor.clone();
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        monitor
            .allowed_mmio_ranges
            .retain(|r| r.start < 0xF000_0000);
    }
    if initial_sp != 0 {
        monitor.stack_min = initial_sp.saturating_sub(0x8000);
        monitor.stack_max = initial_sp.saturating_add(0x400);
        if matches!(arch, Architecture::Thumb | Architecture::Arm)
            && (0x2000_0000..=0x2010_0000).contains(&initial_sp)
            && let Some(min_sram) = monitor
                .ram_ranges
                .iter()
                .filter(|r| (0x2000_0000..=0x2010_0000).contains(&r.start))
                .map(|r| r.start)
                .min()
        {
            monitor.stack_min = monitor.stack_min.min(min_sram);
            if initial_sp >= min_sram {
                monitor.ram_ranges.push(MmioRange {
                    start: min_sram,
                    end: initial_sp.saturating_add(0x400),
                });
            }
        }
        if !monitor
            .ram_ranges
            .iter()
            .any(|r| r.contains(initial_sp.saturating_sub(4)))
        {
            monitor.ram_ranges.push(MmioRange {
                start: monitor.stack_min,
                end: monitor.stack_max,
            });
        }
    }

    let seed_inputs = if config.seed_inputs.is_empty() {
        default_protocol_seeds(config.protocol, config.packet_sequence)
    } else {
        config.seed_inputs.clone()
    };

    Ok(FastRehostPrep {
        entry_va,
        learned_models,
        irq_schedule,
        irq_handler_vas,
        irq_vector_nums,
        systick_va,
        initial_sp,
        fault_monitor: monitor,
        seed_inputs,
        discovery_blocks: emu.covered_blocks().iter().copied().collect(),
        discovery_edges: emu.edge_coverage_hashes().iter().copied().collect(),
    })
}

pub fn parse_native_fuzz_output(stdout: &str) -> Result<NativeFuzzSummary, String> {
    let mut summary = NativeFuzzSummary::default();
    let mut saw_summary = false;
    for line in stdout.lines() {
        if let Some(rest) = line.strip_prefix("FAST_FUZZ_SUMMARY ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() < 9 {
                return Err(format!("Malformed FAST_FUZZ_SUMMARY line: {line}"));
            }
            summary.iterations_executed = parts[0].trim_end_matches('u').parse().unwrap_or(0);
            summary.elapsed_ms = parts[1].parse().unwrap_or(1).max(1);
            summary.execs_per_sec = parts[2].parse().unwrap_or(0.0);
            summary.corpus_size = parts[3].parse().unwrap_or(0);
            summary.new_coverage_inputs = parts[4].parse().unwrap_or(0);
            summary.unique_edges = parts[5].parse().unwrap_or(0);
            summary.covered_blocks = parts[6].parse().unwrap_or(0);
            summary.total_crashes = parts[7].parse().unwrap_or(0);
            summary.unique_crashes = parts[8].parse().unwrap_or(0);
            saw_summary = true;
        } else if let Some(rest) = line.strip_prefix("COVERED_BBS") {
            for tok in rest.split_whitespace() {
                if let Ok(pc) = u64::from_str_radix(tok, 16) {
                    summary.covered_bb_pcs.push(pc);
                }
            }
        } else if let Some(rest) = line.strip_prefix("CRASH ") {
            let parts: Vec<&str> = rest.split_whitespace().collect();
            if parts.len() >= 5 {
                let kind_code = parts[0].parse::<u8>().unwrap_or(0);
                let pc = u64::from_str_radix(parts[1], 16).unwrap_or(0);
                let fault_addr = u64::from_str_radix(parts[2], 16).unwrap_or(0);
                let iter = parts[3].parse::<usize>().unwrap_or(0);
                let input = decode_hex_bytes(parts[4]);
                summary.crashes.push(NativeCrashRecord {
                    kind_code,
                    pc,
                    fault_addr,
                    iter,
                    input,
                });
            }
        }
    }
    if !saw_summary {
        return Err("Missing FAST_FUZZ_SUMMARY from native fuzz engine.".into());
    }
    Ok(summary)
}

pub fn run_native_fuzz_engine(binary: &Path) -> Result<NativeFuzzSummary, String> {
    let resolved = if cfg!(windows) && !binary.exists() && binary.with_extension("exe").exists() {
        binary.with_extension("exe")
    } else {
        binary.to_path_buf()
    };
    let out = Command::new(&resolved).output().map_err(|e| {
        format!(
            "Failed to execute native fuzz engine {}: {e}",
            resolved.display()
        )
    })?;
    if !out.status.success() {
        let stderr = String::from_utf8_lossy(&out.stderr);
        return Err(format!(
            "Native fuzz engine exited with {}: {stderr}",
            out.status
        ));
    }
    let stdout = String::from_utf8_lossy(&out.stdout);
    parse_native_fuzz_output(&stdout)
}

fn fault_kind_from_code(code: u8) -> FaultKind {
    match code {
        1 => FaultKind::ReadOnlyFlashWrite,
        2 => FaultKind::OutOfBoundsRamWrite,
        3 => FaultKind::StackOverflow,
        4 => FaultKind::IllegalMmioWrite,
        _ => FaultKind::UnmappedMemoryAccess,
    }
}

pub fn finalize_fast_rehost_report(
    analysis: &Analysis,
    config: &FuzzConfig,
    prep: &FastRehostPrep,
    native: NativeFuzzSummary,
    wall_elapsed_ms: u64,
) -> Result<FuzzReport, String> {
    let arch = analysis.layout.architecture;
    let whole_firmware_mode = config.harness_va.is_none()
        && config.boot_stop_pcs.is_empty()
        && matches!(config.delivery, FuzzInputDelivery::MmioStream);

    let mut valid_bbs: BTreeSet<u64> = prep
        .discovery_blocks
        .iter()
        .copied()
        .filter(|&pc| {
            analysis
                .layout
                .section(pc)
                .is_some_and(|s| s.executable && s.contains_file_address(pc))
        })
        .collect();
    for &pc in &native.covered_bb_pcs {
        let norm = normalize_pc(arch, pc);
        if analysis
            .layout
            .section(norm)
            .is_some_and(|s| s.executable && s.contains_file_address(norm))
        {
            valid_bbs.insert(norm);
        }
    }

    let mut findings = Vec::new();
    let mut confirmed_total_crashes = 0usize;
    if !native.crashes.is_empty() {
        let mut clean_models = prep.learned_models.clone();
        if let Some(irq) = &prep.irq_schedule
            && clean_models.irq_schedule.is_none()
        {
            clean_models.irq_schedule = Some(irq.clone());
        }
        let mut emu = build_rehost_emulator(
            analysis,
            config.svd.clone(),
            Some(clean_models),
            prep.irq_schedule.clone(),
            config.max_steps_per_iter,
            &[],
        );
        if prep.initial_sp != 0 {
            emu.set_reg(stack_register_name(arch), prep.initial_sp);
        }
        let mut monitor = prep.fault_monitor.clone();
        monitor.watchdog_steps = if whole_firmware_mode {
            None
        } else {
            Some(config.max_steps_per_iter)
        };
        let boot_snap = emu.freeze_cow_snapshot();
        emu.set_fault_monitor(Some(monitor));
        emu.max_steps = config.max_steps_per_iter;

        let mut seen_keys: BTreeSet<(FaultKind, u64)> = BTreeSet::new();
        for rec in &native.crashes {
            let confirmed = execute_fuzz_candidate(
                analysis,
                &mut emu,
                &boot_snap,
                prep.entry_va,
                config.max_call_depth,
                &config.delivery,
                config.packet_sequence,
                whole_firmware_mode,
                &rec.input,
            )?;
            let Some(fault) = confirmed else {
                // Only report crashes deterministically confirmed by ZirEmulator!
                continue;
            };
            confirmed_total_crashes += 1;
            if !seen_keys.insert((fault.kind, fault.pc)) {
                continue;
            }
            let minimized = if config.minimize_crashes {
                minimize_crash_input(
                    analysis,
                    &mut emu,
                    &boot_snap,
                    prep.entry_va,
                    config.max_call_depth,
                    &config.delivery,
                    config.packet_sequence,
                    whole_firmware_mode,
                    &rec.input,
                    fault.kind,
                    fault.pc,
                )?
            } else {
                rec.input.clone()
            };
            let ttd_analysis = if config.ttd_backslice_crashes {
                analyze_crash_with_ttd(
                    analysis,
                    &mut emu,
                    &boot_snap,
                    prep.entry_va,
                    config.max_call_depth,
                    &config.delivery,
                    config.packet_sequence,
                    &minimized,
                    &fault,
                )
            } else {
                None
            };
            let frames_hex = if config.packet_sequence {
                decode_packet_frames(&minimized)
                    .into_iter()
                    .map(encode_hex)
                    .collect()
            } else {
                vec![encode_hex(&minimized)]
            };
            findings.push(FuzzFinding {
                id: findings.len() + 1,
                fault: FaultEvent {
                    kind: if fault.kind == FaultKind::UnmappedMemoryAccess && rec.kind_code != 0 {
                        fault_kind_from_code(rec.kind_code)
                    } else {
                        fault.kind
                    },
                    pc: fault.pc,
                    fault_addr: fault.fault_addr,
                    step: fault.step,
                    detail: fault.detail,
                },
                discovered_at_iter: rec.iter,
                original_len: rec.input.len(),
                minimized_len: minimized.len(),
                original_input_hex: encode_hex(&rec.input),
                minimized_input_hex: encode_hex(&minimized),
                frames_hex,
                ttd_analysis,
            });
        }
    }

    let covered_blocks = valid_bbs.len().max(native.covered_blocks);
    let unique_edges = native.unique_edges.max(prep.discovery_edges.len());

    Ok(FuzzReport {
        architecture: arch.label().into(),
        protocol: config.protocol.as_str().into(),
        boot_entry_va: Some(prep.entry_va),
        harness_va: prep.entry_va,
        iterations_executed: native.iterations_executed,
        elapsed_ms: native
            .elapsed_ms
            .max(1)
            .max(wall_elapsed_ms.min(native.elapsed_ms)),
        execs_per_sec: native.execs_per_sec,
        corpus_size: native.corpus_size,
        new_coverage_inputs: native.new_coverage_inputs,
        unique_edges,
        covered_blocks,
        total_crashes: confirmed_total_crashes,
        unique_crashes: findings.len(),
        findings,
        mmio_models: prep.learned_models.clone(),
        covered_block_pcs: valid_bbs.into_iter().collect(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_native_fuzz_summary_and_crashes() {
        let out = "\
FAST_FUZZ_SUMMARY 5000 120 41666.7 38 14 240 125 3 1
COVERED_BBS 8000020 8000044 8000100
CRASH 1 8000100 8000000 42 deadbeef
";
        let parsed = parse_native_fuzz_output(out).expect("parse native output");
        assert_eq!(parsed.iterations_executed, 5000);
        assert_eq!(parsed.elapsed_ms, 120);
        assert_eq!(parsed.covered_blocks, 125);
        assert_eq!(
            parsed.covered_bb_pcs,
            vec![0x0800_0020, 0x0800_0044, 0x0800_0100]
        );
        assert_eq!(parsed.crashes.len(), 1);
        assert_eq!(parsed.crashes[0].kind_code, 1);
        assert_eq!(parsed.crashes[0].pc, 0x0800_0100);
        assert_eq!(parsed.crashes[0].input, vec![0xDE, 0xAD, 0xBE, 0xEF]);
    }
}
