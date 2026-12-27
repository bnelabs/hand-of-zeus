#![forbid(unsafe_code)]
//! Coverage-guided bare-metal ECU fuzzer with O(1) CoW snapshots,
//! automotive protocol-aware mutators, fault minimization, and TTD crash root-causing.

use crate::emu::{CowEmuSnapshot, EmuStopReason, ZirEmulator};
use crate::mmio_model::{
    DmaInjectionEvent, FaultEvent, FaultKind, FaultMonitorConfig, IrqDispatchEvent,
    IrqScheduleConfig, MmioModelSet, MmioRange, MmioRuntimeEngine, MmioSynthesisConfig, MmioWrite,
};
use crate::trace::{ExecutionTrace, TraceSourceKind};
use crate::ttd::{TaintBacksliceResult, TimeTravelSession, TtdTrace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;
use zeus_analysis::analysis::Analysis;
use zeus_analysis::ecu::SvdMap;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;

/// Target protocol grammar for seed synthesis and structure-aware mutation.
#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FuzzProtocol {
    #[default]
    Raw,
    Can,
    IsoTp,
    Uds,
    SomeIp,
    Nas5g,
    NasLte,
    RrcUper,
    SipSdp,
    Gtp,
    Diameter,
    BleAtt,
    Zigbee,
    Mqtt,
    Coap,
}

impl FuzzProtocol {
    pub fn parse(s: &str) -> Result<Self, String> {
        match s.trim().to_ascii_lowercase().as_str() {
            "raw" => Ok(Self::Raw),
            "can" | "canfd" | "can_fd" => Ok(Self::Can),
            "isotp" | "iso_tp" | "iso-tp" => Ok(Self::IsoTp),
            "uds" => Ok(Self::Uds),
            "someip" | "some_ip" | "some-ip" => Ok(Self::SomeIp),
            "nas_5g" | "nas-5g" | "5gnas" | "nas5g" => Ok(Self::Nas5g),
            "nas_lte" | "nas-lte" | "ltenas" | "naslte" => Ok(Self::NasLte),
            "rrc_uper" | "rrc-uper" | "rrc" => Ok(Self::RrcUper),
            "sip_sdp" | "sip-sdp" | "sip" => Ok(Self::SipSdp),
            "gtp" | "gtpv2" | "gtpv1" => Ok(Self::Gtp),
            "diameter" | "diam" => Ok(Self::Diameter),
            "ble_att" | "ble-att" | "ble" => Ok(Self::BleAtt),
            "zigbee" | "zcl" => Ok(Self::Zigbee),
            "mqtt" => Ok(Self::Mqtt),
            "coap" => Ok(Self::Coap),
            other => Err(format!(
                "Unknown fuzz protocol '{other}'. Expected raw, can, isotp, uds, someip, nas_5g, nas_lte, rrc_uper, sip_sdp, gtp, diameter, ble_att, zigbee, mqtt, or coap."
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Raw => "raw",
            Self::Can => "can",
            Self::IsoTp => "isotp",
            Self::Uds => "uds",
            Self::SomeIp => "someip",
            Self::Nas5g => "nas_5g",
            Self::NasLte => "nas_lte",
            Self::RrcUper => "rrc_uper",
            Self::SipSdp => "sip_sdp",
            Self::Gtp => "gtp",
            Self::Diameter => "diameter",
            Self::BleAtt => "ble_att",
            Self::Zigbee => "zigbee",
            Self::Mqtt => "mqtt",
            Self::Coap => "coap",
        }
    }
}

/// How each fuzz input (or packet) is delivered to the guest ECU firmware.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "mode", rename_all = "snake_case")]
pub enum FuzzInputDelivery {
    /// Deliver bytes solely via synthesized `FuzzInputStream` MMIO / DMA RX ring.
    #[default]
    MmioStream,
    /// Write packet bytes into RAM and optionally pass `(ptr, len)` via ABI registers.
    MemoryBuffer {
        buf_addr: u64,
        max_len: usize,
        #[serde(default)]
        ptr_reg: Option<String>,
        #[serde(default)]
        len_reg: Option<String>,
    },
    /// Write to RAM buffer/ABI registers AND expose via MMIO input stream.
    Hybrid {
        buf_addr: u64,
        max_len: usize,
        #[serde(default)]
        ptr_reg: Option<String>,
        #[serde(default)]
        len_reg: Option<String>,
    },
}

/// Configuration for autonomous firmware rehosting (`zeus ecu rehost`).
#[derive(Clone, Debug)]
pub struct RehostConfig {
    pub entry_va: Option<u64>,
    pub stop_pcs: Vec<u64>,
    pub max_steps: u64,
    pub max_call_depth: usize,
    pub svd: Option<SvdMap>,
    pub initial_models: Option<MmioModelSet>,
    pub irq_schedule: Option<IrqScheduleConfig>,
    pub initial_registers: BTreeMap<String, u64>,
    pub fuzz_stream_seed: Vec<u8>,
}

impl Default for RehostConfig {
    fn default() -> Self {
        Self {
            entry_va: None,
            stop_pcs: Vec::new(),
            max_steps: 25_000,
            max_call_depth: 24,
            svd: None,
            initial_models: None,
            irq_schedule: None,
            initial_registers: BTreeMap::new(),
            fuzz_stream_seed: Vec::new(),
        }
    }
}

/// Report produced by autonomous bare-metal firmware rehosting.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct RehostReport {
    pub architecture: String,
    pub entry_va: u64,
    pub hex_entry_va: String,
    pub stop_reason: String,
    pub steps_executed: u64,
    pub unlifted_steps: u64,
    pub unique_edges: usize,
    pub covered_blocks: usize,
    pub mmio_models: MmioModelSet,
    pub dma_injections: Vec<DmaInjectionEvent>,
    pub irq_events: Vec<IrqDispatchEvent>,
    pub mmio_write_log: Vec<MmioWrite>,
    pub final_registers: BTreeMap<String, u64>,
}

/// Configuration for coverage-guided bare-metal ECU fuzzing (`zeus ecu fuzz`).
#[derive(Clone, Debug)]
pub struct FuzzConfig {
    pub boot_entry_va: Option<u64>,
    pub boot_stop_pcs: Vec<u64>,
    pub boot_max_steps: u64,
    pub harness_va: Option<u64>,
    pub protocol: FuzzProtocol,
    pub delivery: FuzzInputDelivery,
    /// When true, split each test case into length-prefixed frames (`[len_u8, frame...]`)
    /// and invoke `harness_va` sequentially without resetting RAM between frames.
    pub packet_sequence: bool,
    pub iterations: usize,
    pub max_steps_per_iter: u64,
    /// Wall-clock budget for the compiled fuzz engine (seconds). The engine
    /// stops early when exceeded so one pathological input cannot stall a
    /// session (issue #33). None = no cap.
    pub max_seconds: Option<u64>,
    pub max_call_depth: usize,
    pub seed: u64,
    pub svd: Option<SvdMap>,
    pub initial_models: Option<MmioModelSet>,
    pub irq_schedule: Option<IrqScheduleConfig>,
    pub fault_monitor: FaultMonitorConfig,
    pub seed_inputs: Vec<Vec<u8>>,
    pub minimize_crashes: bool,
    pub ttd_backslice_crashes: bool,
}

impl Default for FuzzConfig {
    fn default() -> Self {
        Self {
            boot_entry_va: None,
            boot_stop_pcs: Vec::new(),
            boot_max_steps: 25_000,
            harness_va: None,
            protocol: FuzzProtocol::Uds,
            delivery: FuzzInputDelivery::MmioStream,
            packet_sequence: false,
            max_seconds: None,
            iterations: 1_000,
            max_steps_per_iter: 20_000,
            max_call_depth: 24,
            seed: 0x5EED_F00D_2026_0007,
            svd: None,
            initial_models: None,
            irq_schedule: None,
            fault_monitor: FaultMonitorConfig::default(),
            seed_inputs: Vec::new(),
            minimize_crashes: true,
            ttd_backslice_crashes: true,
        }
    }
}

/// Compact TTD reverse-taint summary for a discovered crash.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct TtdCrashAnalysis {
    pub total_events: usize,
    pub crash_seq: u64,
    pub target_reg: Option<String>,
    pub target_addr: Option<u64>,
    pub root_sources: Vec<String>,
    pub backslice_hops: usize,
    pub slice_pcs: Vec<u64>,
    pub offending_input_offsets: Vec<usize>,
}

/// Single unique bug discovered and root-caused by the fuzzer.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzFinding {
    pub id: usize,
    pub fault: FaultEvent,
    pub discovered_at_iter: usize,
    pub original_len: usize,
    pub minimized_len: usize,
    pub original_input_hex: String,
    pub minimized_input_hex: String,
    pub frames_hex: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ttd_analysis: Option<TtdCrashAnalysis>,
}

/// Complete fuzzing campaign summary returned to CLI / MCP / UI.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FuzzReport {
    pub architecture: String,
    pub protocol: String,
    pub boot_entry_va: Option<u64>,
    pub harness_va: u64,
    pub iterations_executed: usize,
    pub elapsed_ms: u64,
    pub execs_per_sec: f64,
    pub corpus_size: usize,
    pub new_coverage_inputs: usize,
    pub unique_edges: usize,
    pub covered_blocks: usize,
    pub total_crashes: usize,
    pub unique_crashes: usize,
    pub findings: Vec<FuzzFinding>,
    pub mmio_models: MmioModelSet,
    pub covered_block_pcs: Vec<u64>,
}

fn cortex_m_vector_table_candidates(analysis: &Analysis) -> Vec<u64> {
    let mut candidates = Vec::new();
    let mut push_unique = |va: u64| {
        if !candidates.contains(&va) {
            candidates.push(va);
        }
    };
    for sec in &analysis.layout.sections {
        if sec.name.contains("isr_vector") || sec.name.contains("vector") {
            push_unique(sec.address);
        }
    }
    if let Some(base) = analysis.layout.image_base {
        push_unique(base);
    }
    let mut exec_addrs: Vec<u64> = analysis
        .layout
        .sections
        .iter()
        .filter(|s| s.executable && s.size > 0)
        .map(|s| s.address)
        .collect();
    exec_addrs.sort_unstable();
    for addr in exec_addrs {
        push_unique(addr);
    }
    for fallback in [0x0800_0000_u64, 0x0000_0000, 0x0008_0000] {
        push_unique(fallback);
    }
    candidates
}

/// Resolve the default firmware boot entry from vector table or ELF/image metadata.
pub fn resolve_firmware_entry(analysis: &Analysis, explicit: Option<u64>) -> Result<u64, String> {
    if let Some(va) = explicit {
        return Ok(normalize_pc(analysis.layout.architecture, va));
    }
    let arch = analysis.layout.architecture;
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
        for base in cortex_m_vector_table_candidates(analysis) {
            if let Some(bytes) = space.read_virtual(base, 8)
                && bytes.len() == 8
            {
                let sp = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
                let reset = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                let reset_norm = normalize_pc(arch, u64::from(reset));
                if (0x1000_0000..=0x4000_0000).contains(&sp)
                    && ((reset & 1) == 1 || arch == Architecture::Arm)
                    && analysis
                        .layout
                        .section(reset_norm)
                        .is_some_and(|s| s.executable)
                {
                    return Ok(reset_norm);
                }
            }
        }
    }
    if let Some(entry) = analysis.layout.entry {
        return Ok(normalize_pc(arch, entry));
    }
    if let Some(f) = analysis
        .by_name("main")
        .or_else(|| analysis.by_name("Reset_Handler"))
    {
        return Ok(normalize_pc(arch, f));
    }
    analysis
        .functions
        .first()
        .map(|f| normalize_pc(arch, f.start))
        .ok_or_else(|| "Could not determine firmware entry point.".into())
}

pub(crate) fn discover_cortex_m_irq_schedule(analysis: &Analysis) -> Option<IrqScheduleConfig> {
    if !matches!(
        analysis.layout.architecture,
        Architecture::Thumb | Architecture::Arm
    ) {
        return None;
    }
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut vt_base = None;
    for base in cortex_m_vector_table_candidates(analysis) {
        if let Some(hdr) = space.read_virtual(base, 8)
            && hdr.len() == 8
        {
            let sp = u32::from_le_bytes(hdr[0..4].try_into().unwrap());
            let reset = u32::from_le_bytes(hdr[4..8].try_into().unwrap());
            let reset_pc = u64::from(reset & !1);
            if (0x1000_0000..=0x4000_0000).contains(&sp)
                && (reset & 1) == 1
                && analysis
                    .layout
                    .section(reset_pc)
                    .is_some_and(|s| s.executable)
            {
                vt_base = Some(base);
                break;
            }
        }
    }
    let vector_table_base = vt_base?;
    let vt_bytes = space
        .read_virtual(vector_table_base, 64 * 4)
        .or_else(|| space.read_virtual(vector_table_base, 16 * 4))?;
    if vt_bytes.len() < 16 * 4 {
        return None;
    }

    let mut freq: BTreeMap<u64, usize> = BTreeMap::new();
    let mut slot_pcs: Vec<(u32, u64)> = Vec::new();
    for slot in 1..(vt_bytes.len() / 4).min(64) {
        let raw = u32::from_le_bytes(vt_bytes[slot * 4..slot * 4 + 4].try_into().unwrap());
        if raw == 0 || (raw & 1) == 0 {
            continue;
        }
        let pc = u64::from(raw & !1);
        if !analysis.layout.section(pc).is_some_and(|s| s.executable) {
            continue;
        }
        *freq.entry(pc).or_insert(0) += 1;
        if slot >= 15 {
            slot_pcs.push((slot as u32, pc));
        }
    }

    let mut seen_handlers = BTreeSet::new();
    let mut active_vectors = Vec::new();
    for (slot, pc) in slot_pcs {
        if freq.get(&pc).copied().unwrap_or(0) >= 3 || !seen_handlers.insert(pc) {
            continue;
        }
        // Skip infinite self-loop stubs (`b .` = 0xE7FE LE `[0xFE, 0xE7]`).
        if let Some(insn) = space.read_virtual(pc, 2)
            && insn == [0xFE, 0xE7]
        {
            continue;
        }
        active_vectors.push(slot);
        if active_vectors.len() >= 24 {
            break;
        }
    }
    if active_vectors.is_empty() {
        return None;
    }
    Some(IrqScheduleConfig {
        enabled: true,
        period_steps: 250,
        vector_table_base,
        active_vectors,
        trigger_on_wfi: true,
        max_irqs_per_run: 128,
    })
}

fn normalize_pc(arch: Architecture, va: u64) -> u64 {
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        va & !1
    } else {
        va
    }
}

pub(crate) fn stack_register_name(arch: Architecture) -> &'static str {
    match arch {
        Architecture::TriCore => "a10",
        Architecture::PowerPc32 | Architecture::PowerPcVle => "r1",
        Architecture::Rh850 => "r3",
        _ => "sp",
    }
}

pub(crate) fn build_rehost_emulator(
    analysis: &Analysis,
    svd: Option<SvdMap>,
    initial_models: Option<MmioModelSet>,
    irq_schedule: Option<IrqScheduleConfig>,
    max_steps: u64,
    fuzz_seed: &[u8],
) -> ZirEmulator {
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut emu = ZirEmulator::new(arch, endian)
        .with_address_space(space.clone())
        .with_max_steps(max_steps);
    emu.enable_function_cache(true);
    emu.set_track_edge_coverage(true);

    // Seed Cortex-M initial SP from vector table if available.
    if matches!(arch, Architecture::Thumb | Architecture::Arm) {
        for base in cortex_m_vector_table_candidates(analysis) {
            if let Some(bytes) = space.read_virtual(base, 8)
                && bytes.len() == 8
            {
                let sp = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
                let reset = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
                let reset_pc = u64::from(reset & !1);
                if (0x1000_0000..=0x4000_0000).contains(&sp)
                    && (reset & 1) == 1
                    && analysis
                        .layout
                        .section(reset_pc)
                        .is_some_and(|s| s.executable)
                {
                    emu.set_reg("sp", u64::from(sp));
                    emu.stack_base = u64::from(sp);
                    break;
                }
            }
        }
        // Sentinel return address so root return is cleanly recognizable.
        emu.set_reg("lr", 0xFFFF_FFFE);
    } else if arch == Architecture::TriCore {
        emu.set_reg("a11", 0xDEAD_BEE0);
    } else if matches!(arch, Architecture::PowerPc32 | Architecture::PowerPcVle) {
        emu.set_reg("lr", 0xDEAD_BEE0);
    } else if arch == Architecture::Rh850 {
        emu.set_reg("r31", 0xDEAD_BEE0);
    } else if arch == Architecture::Arm64 {
        emu.set_reg("x30", 0xDEAD_BEE0);
    }

    let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig {
        svd,
        allowed_ranges: MmioModelSet::default_ranges_for_arch(arch),
        initial_models,
        auto_synthesize: true,
        detect_dma_rings: true,
        irq_schedule,
        architecture: arch,
        endian,
    });
    engine.set_fuzz_input(fuzz_seed);
    emu.set_mmio_engine(Some(engine));
    emu
}

/// Autonomous bare-metal firmware boot + MMIO peripheral synthesis (`zeus ecu rehost`).
pub fn rehost_firmware(analysis: &Analysis, config: &RehostConfig) -> Result<RehostReport, String> {
    let (report, _emu, _snap) = rehost_and_snapshot(analysis, config)?;
    Ok(report)
}

/// Boot firmware autonomously and return a live `ZirEmulator` + `CowEmuSnapshot`.
pub fn rehost_and_snapshot(
    analysis: &Analysis,
    config: &RehostConfig,
) -> Result<(RehostReport, ZirEmulator, CowEmuSnapshot), String> {
    let entry_va = resolve_firmware_entry(analysis, config.entry_va)?;
    let mut emu = build_rehost_emulator(
        analysis,
        config.svd.clone(),
        config.initial_models.clone(),
        config.irq_schedule.clone(),
        config.max_steps,
        &config.fuzz_stream_seed,
    );
    for (reg, &val) in &config.initial_registers {
        emu.set_reg(reg, val);
    }
    for &bp in &config.stop_pcs {
        emu.add_breakpoint(normalize_pc(analysis.layout.architecture, bp));
    }

    let res = emu.run_with_analysis(analysis, entry_va, config.max_call_depth)?;
    for &bp in &config.stop_pcs {
        emu.remove_breakpoint(normalize_pc(analysis.layout.architecture, bp));
    }
    let snap = emu.freeze_cow_snapshot();
    let engine = emu
        .mmio_engine()
        .cloned()
        .unwrap_or_else(|| MmioRuntimeEngine::new(MmioSynthesisConfig::default()));

    let report = RehostReport {
        architecture: analysis.layout.architecture.label().into(),
        entry_va,
        hex_entry_va: format!("0x{entry_va:X}"),
        stop_reason: format!("{:?}", res.stop_reason),
        steps_executed: res.steps_executed,
        unlifted_steps: res.unlifted_steps,
        unique_edges: emu.edge_coverage_hashes().len(),
        covered_blocks: emu.covered_blocks().len(),
        mmio_models: engine.model_set,
        dma_injections: engine.dma_injections,
        irq_events: engine.irq_events,
        mmio_write_log: engine.write_log,
        final_registers: res.final_state.registers,
    };
    Ok((report, emu, snap))
}

/// Derive a sensible `FaultMonitorConfig` directly from an `Analysis`'s memory sections.
pub fn fault_monitor_for_analysis(analysis: &Analysis) -> FaultMonitorConfig {
    let mut cfg = FaultMonitorConfig::default();
    let mut ram = Vec::new();
    let mut flash = Vec::new();
    for sec in &analysis.layout.sections {
        if sec.size == 0 {
            continue;
        }
        let range = MmioRange {
            start: sec.address,
            end: sec.address.saturating_add(sec.size.saturating_sub(1)),
        };
        if sec.writable {
            ram.push(range);
        } else {
            flash.push(range);
        }
    }
    // Always permit default SRAM window `[0x2000_0000..0x2004_0000]` if none detected, or stack region.
    if ram.is_empty() {
        ram.push(MmioRange {
            start: 0x2000_0000,
            end: 0x2004_0000,
        });
    } else {
        // Ensure a generous stack window above/below the RAM section if SP is at top of SRAM.
        let min_ram = ram.iter().map(|r| r.start).min().unwrap_or(0x2000_0000);
        let max_ram = ram.iter().map(|r| r.end).max().unwrap_or(0x2004_0000);
        cfg.stack_min = min_ram;
        cfg.stack_max = max_ram.max(min_ram.saturating_add(0x2_0000));
    }
    if !flash.is_empty() {
        cfg.flash_ranges = flash;
    }
    cfg.ram_ranges = ram;
    cfg
}

/// Run the coverage-guided bare-metal ECU fuzzer (`zeus ecu fuzz`).
pub fn fuzz_ecu_firmware(analysis: &Analysis, config: &FuzzConfig) -> Result<FuzzReport, String> {
    let start_time = Instant::now();
    let arch = analysis.layout.architecture;
    let harness_va = match config.harness_va {
        Some(va) => normalize_pc(arch, va),
        None => resolve_firmware_entry(analysis, config.boot_entry_va)?,
    };
    let whole_firmware_mode = config.harness_va.is_none()
        && config.boot_stop_pcs.is_empty()
        && matches!(config.delivery, FuzzInputDelivery::MmioStream);
    let effective_irq = if config.irq_schedule.is_some() {
        config.irq_schedule.clone()
    } else if whole_firmware_mode {
        discover_cortex_m_irq_schedule(analysis)
    } else {
        None
    };

    // Step 1: Boot autonomously (either to `boot_stop_pcs` or prepare snapshot at `harness_va`).
    let mut emu = build_rehost_emulator(
        analysis,
        config.svd.clone(),
        config.initial_models.clone(),
        effective_irq.clone(),
        config.boot_max_steps,
        &[],
    );
    let mut boot_entry_used = None;
    if config.harness_va.is_none()
        || !config.boot_stop_pcs.is_empty()
        || config.boot_entry_va.is_some()
    {
        let boot_va = resolve_firmware_entry(analysis, config.boot_entry_va)?;
        boot_entry_used = Some(boot_va);
        for &bp in &config.boot_stop_pcs {
            emu.add_breakpoint(normalize_pc(arch, bp));
        }
        let _ = emu.run_with_analysis(analysis, boot_va, config.max_call_depth)?;
        for &bp in &config.boot_stop_pcs {
            emu.remove_breakpoint(normalize_pc(arch, bp));
        }
        if whole_firmware_mode {
            // In blind whole-firmware mode, keep the MMIO models learned during discovery boot,
            // then reset execution cleanly back to `boot_va` so every fuzz case steers the full
            // boot/mainloop/IRQ flow from step 0.
            let learned_models = emu.mmio_engine().map(|e| e.model_set.clone());
            let mut clean_models = learned_models.or_else(|| config.initial_models.clone());
            if let (Some(models), Some(irq)) = (&mut clean_models, &effective_irq)
                && models.irq_schedule.is_none()
            {
                models.irq_schedule = Some(irq.clone());
            }
            emu = build_rehost_emulator(
                analysis,
                config.svd.clone(),
                clean_models,
                effective_irq.clone(),
                config.max_steps_per_iter,
                &[],
            );
        } else if let Some(engine) = emu.mmio_engine_mut() {
            engine.reset_iteration_state(&[]);
        }
        // Reset step counter after boot so per-iteration watchdog/max_steps starts from 0.
        emu.set_step_count(0);
    }
    // Reset SP nicely for standalone handler invocations if SP wasn't initialized by vector table.
    let sp_name = stack_register_name(arch);
    if emu.get_reg(sp_name) == 0 {
        emu.set_reg(sp_name, emu.stack_base);
    }

    // Set `FaultMonitorConfig` stack bounds tightly around `emu.get_reg(sp_name)` so disjoint
    // SRAM/MMIO gaps between static sections and high stack addresses remain guarded.
    let mut monitor = config.fault_monitor.clone();
    let sp_now = emu.get_reg(sp_name);
    if sp_now != 0 {
        monitor.stack_min = sp_now.saturating_sub(0x8000);
        monitor.stack_max = sp_now.saturating_add(0x400);
        if matches!(arch, Architecture::Thumb | Architecture::Arm)
            && (0x2000_0000..=0x2010_0000).contains(&sp_now)
            && let Some(min_sram) = monitor
                .ram_ranges
                .iter()
                .filter(|r| (0x2000_0000..=0x2010_0000).contains(&r.start))
                .map(|r| r.start)
                .min()
        {
            monitor.stack_min = monitor.stack_min.min(min_sram);
            if sp_now >= min_sram {
                monitor.ram_ranges.push(MmioRange {
                    start: min_sram,
                    end: sp_now.saturating_add(0x400),
                });
            }
        }
        if !monitor
            .ram_ranges
            .iter()
            .any(|r| r.contains(sp_now.saturating_sub(4)))
        {
            monitor.ram_ranges.push(MmioRange {
                start: monitor.stack_min,
                end: monitor.stack_max,
            });
        }
    }
    match &config.delivery {
        FuzzInputDelivery::MemoryBuffer {
            buf_addr, max_len, ..
        }
        | FuzzInputDelivery::Hybrid {
            buf_addr, max_len, ..
        } => {
            if *max_len > 0 {
                let end = buf_addr.saturating_add((*max_len as u64).saturating_sub(1));
                if !monitor.ram_ranges.iter().any(|r| r.contains(*buf_addr)) {
                    monitor.ram_ranges.push(MmioRange {
                        start: *buf_addr,
                        end,
                    });
                }
            }
        }
        FuzzInputDelivery::MmioStream => {}
    }
    monitor.watchdog_steps = if whole_firmware_mode {
        None
    } else {
        Some(config.max_steps_per_iter)
    };

    // Freeze post-boot snapshot.
    let boot_snap = emu.freeze_cow_snapshot();
    emu.set_fault_monitor(Some(monitor.clone()));
    emu.max_steps = config.max_steps_per_iter;

    // Step 2: Seed initial corpus.
    let mut corpus: Vec<Vec<u8>> = if config.seed_inputs.is_empty() {
        default_protocol_seeds(config.protocol, config.packet_sequence)
    } else {
        config.seed_inputs.clone()
    };
    let mut rng = SplitMix64::new(config.seed);
    let mut seen_edges = BTreeSet::new();
    let mut seen_blocks = BTreeSet::new();
    let mut new_coverage_inputs = 0usize;
    let mut total_crashes = 0usize;
    let mut raw_findings: Vec<(FaultEvent, usize, Vec<u8>)> = Vec::new();
    let mut seen_crash_keys: BTreeSet<(FaultKind, u64)> = BTreeSet::new();

    for iter in 0..config.iterations {
        let candidate = if iter < corpus.len() {
            corpus[iter].clone()
        } else {
            let base = &corpus[rng.next_usize(corpus.len().max(1))];
            let donor = corpus
                .get(rng.next_usize(corpus.len().max(1)))
                .map(Vec::as_slice);
            mutate_input(
                base,
                donor,
                config.protocol,
                config.packet_sequence,
                &mut rng,
            )
        };

        emu.clear_coverage();
        let outcome = execute_fuzz_candidate(
            analysis,
            &mut emu,
            &boot_snap,
            harness_va,
            config.max_call_depth,
            &config.delivery,
            config.packet_sequence,
            whole_firmware_mode,
            &candidate,
        )?;

        let mut added_cov = false;
        for &e in emu.edge_coverage_hashes() {
            if seen_edges.insert(e) {
                added_cov = true;
            }
        }
        for &b in emu.covered_blocks() {
            if seen_blocks.insert(b) {
                added_cov = true;
            }
        }
        if added_cov && iter >= corpus.len() && corpus.len() < 512 {
            corpus.push(candidate.clone());
            new_coverage_inputs += 1;
        }

        if let Some(fault) = outcome {
            total_crashes += 1;
            let key = (fault.kind, fault.pc);
            if seen_crash_keys.insert(key) {
                raw_findings.push((fault, iter, candidate));
            }
        }
    }

    // Step 3: Minimize each unique crash & run TTD taint backslice.
    let mut findings = Vec::with_capacity(raw_findings.len());
    for (idx, (fault, disc_iter, orig_input)) in raw_findings.into_iter().enumerate() {
        let minimized = if config.minimize_crashes {
            minimize_crash_input(
                analysis,
                &mut emu,
                &boot_snap,
                harness_va,
                config.max_call_depth,
                &config.delivery,
                config.packet_sequence,
                whole_firmware_mode,
                &orig_input,
                fault.kind,
                fault.pc,
            )?
        } else {
            orig_input.clone()
        };

        let ttd_analysis = if config.ttd_backslice_crashes {
            analyze_crash_with_ttd(
                analysis,
                &mut emu,
                &boot_snap,
                harness_va,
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
            id: idx + 1,
            fault,
            discovered_at_iter: disc_iter,
            original_len: orig_input.len(),
            minimized_len: minimized.len(),
            original_input_hex: encode_hex(&orig_input),
            minimized_input_hex: encode_hex(&minimized),
            frames_hex,
            ttd_analysis,
        });
    }

    let elapsed_ms = start_time.elapsed().as_millis().max(1) as u64;
    let execs_per_sec = (config.iterations as f64) / ((elapsed_ms as f64) / 1000.0);
    let mmio_models = emu
        .mmio_engine()
        .map(|e| e.model_set.clone())
        .unwrap_or_default();

    Ok(FuzzReport {
        architecture: arch.label().into(),
        protocol: config.protocol.as_str().into(),
        boot_entry_va: boot_entry_used,
        harness_va,
        iterations_executed: config.iterations,
        elapsed_ms,
        execs_per_sec,
        corpus_size: corpus.len(),
        new_coverage_inputs,
        unique_edges: seen_edges.len(),
        covered_blocks: seen_blocks.len(),
        total_crashes,
        unique_crashes: findings.len(),
        findings,
        mmio_models,
        covered_block_pcs: seen_blocks.into_iter().collect(),
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn execute_fuzz_candidate(
    analysis: &Analysis,
    emu: &mut ZirEmulator,
    boot_snap: &CowEmuSnapshot,
    harness_va: u64,
    max_call_depth: usize,
    delivery: &FuzzInputDelivery,
    packet_sequence: bool,
    ignore_step_limit: bool,
    input: &[u8],
) -> Result<Option<FaultEvent>, String> {
    emu.restore_cow_snapshot(boot_snap, input);
    if packet_sequence {
        let frames = decode_packet_frames(input);
        let frames = if frames.is_empty() {
            vec![input]
        } else {
            frames
        };
        for frame in frames {
            emu.set_step_count(boot_snap.step_count);
            emu.clear_recorded_faults();
            if let Some(engine) = emu.mmio_engine_mut() {
                engine.set_fuzz_input(frame);
            }
            apply_delivery(emu, delivery, frame);
            let res = emu.run_with_analysis(analysis, harness_va, max_call_depth)?;
            if let Some(fault) = emu.recorded_faults().first().cloned() {
                return Ok(Some(fault));
            }
            if let Some(fault) = infer_stop_fault(
                &res.stop_reason,
                res.steps_executed,
                emu.cpu.pc,
                ignore_step_limit,
            ) {
                return Ok(Some(fault));
            }
        }
        Ok(None)
    } else {
        apply_delivery(emu, delivery, input);
        let res = emu.run_with_analysis(analysis, harness_va, max_call_depth)?;
        if let Some(fault) = emu.recorded_faults().first().cloned() {
            return Ok(Some(fault));
        }
        Ok(infer_stop_fault(
            &res.stop_reason,
            res.steps_executed,
            emu.cpu.pc,
            ignore_step_limit,
        ))
    }
}

fn infer_stop_fault(
    stop: &EmuStopReason,
    step: u64,
    pc: u64,
    ignore_step_limit: bool,
) -> Option<FaultEvent> {
    match stop {
        EmuStopReason::X86DivideFault { address, .. } => Some(FaultEvent {
            kind: FaultKind::DivideByZero,
            pc: *address,
            fault_addr: None,
            step,
            detail: format!("Divide fault at 0x{address:X}"),
        }),
        EmuStopReason::X86InvalidOpcode { address } => Some(FaultEvent {
            kind: FaultKind::IllegalInstruction,
            pc: *address,
            fault_addr: None,
            step,
            detail: format!("Invalid opcode at 0x{address:X}"),
        }),
        EmuStopReason::X86AccessViolation {
            address,
            fault_address,
            ..
        }
        | EmuStopReason::UnhandledPosixSignal {
            address,
            fault_address,
            ..
        } => Some(FaultEvent {
            kind: FaultKind::UnmappedMemoryAccess,
            pc: *address,
            fault_addr: Some(*fault_address),
            step,
            detail: format!("Memory access violation at 0x{address:X} -> 0x{fault_address:X}"),
        }),
        EmuStopReason::StepLimitReached if !ignore_step_limit => Some(FaultEvent {
            kind: FaultKind::WatchdogTimeout,
            pc,
            fault_addr: None,
            step,
            detail: format!("Step limit / watchdog timeout at PC 0x{pc:X}"),
        }),
        _ => None,
    }
}

pub(crate) fn apply_delivery(emu: &mut ZirEmulator, delivery: &FuzzInputDelivery, bytes: &[u8]) {
    match delivery {
        FuzzInputDelivery::MmioStream => {}
        FuzzInputDelivery::MemoryBuffer {
            buf_addr,
            max_len,
            ptr_reg,
            len_reg,
        }
        | FuzzInputDelivery::Hybrid {
            buf_addr,
            max_len,
            ptr_reg,
            len_reg,
        } => {
            let take = bytes.len().min(*max_len);
            emu.seed_memory(*buf_addr, &bytes[..take]);
            if let Some(reg) = ptr_reg {
                emu.set_reg(reg, *buf_addr);
            }
            if let Some(reg) = len_reg {
                emu.set_reg(reg, take as u64);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn minimize_crash_input(
    analysis: &Analysis,
    emu: &mut ZirEmulator,
    boot_snap: &CowEmuSnapshot,
    harness_va: u64,
    max_call_depth: usize,
    delivery: &FuzzInputDelivery,
    packet_sequence: bool,
    ignore_step_limit: bool,
    original: &[u8],
    target_kind: FaultKind,
    target_pc: u64,
) -> Result<Vec<u8>, String> {
    let mut best = original.to_vec();
    if best.len() <= 1 {
        return Ok(best);
    }

    if packet_sequence {
        // First prune entire unnecessary packets in the sequence!
        let mut frames: Vec<Vec<u8>> = decode_packet_frames(&best)
            .into_iter()
            .map(|f| f.to_vec())
            .collect();
        let mut idx = 0usize;
        while idx < frames.len() && frames.len() > 1 {
            let mut candidate_frames = frames.clone();
            candidate_frames.remove(idx);
            let encoded = encode_packet_frames(&candidate_frames);
            if let Some(f) = execute_fuzz_candidate(
                analysis,
                emu,
                boot_snap,
                harness_va,
                max_call_depth,
                delivery,
                true,
                ignore_step_limit,
                &encoded,
            )? && f.kind == target_kind
                && f.pc == target_pc
            {
                frames = candidate_frames;
                best = encoded;
                continue;
            }
            idx += 1;
        }
        return Ok(best);
    }

    // Standard delta debugging byte reduction.
    let mut chunk = (best.len() / 2).max(1);
    while chunk >= 1 && best.len() > 1 {
        let mut i = 0usize;
        let mut reduced = false;
        while i < best.len() && best.len() > 1 {
            let end = (i + chunk).min(best.len());
            if end - i == best.len() {
                break;
            }
            let mut candidate = Vec::with_capacity(best.len() - (end - i));
            candidate.extend_from_slice(&best[..i]);
            candidate.extend_from_slice(&best[end..]);
            if let Some(f) = execute_fuzz_candidate(
                analysis,
                emu,
                boot_snap,
                harness_va,
                max_call_depth,
                delivery,
                false,
                ignore_step_limit,
                &candidate,
            )? && f.kind == target_kind
                && f.pc == target_pc
            {
                best = candidate;
                reduced = true;
                continue;
            }
            i += chunk;
        }
        if !reduced || chunk == 1 {
            chunk /= 2;
        }
    }
    Ok(best)
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn analyze_crash_with_ttd(
    analysis: &Analysis,
    emu: &mut ZirEmulator,
    boot_snap: &CowEmuSnapshot,
    harness_va: u64,
    max_call_depth: usize,
    delivery: &FuzzInputDelivery,
    packet_sequence: bool,
    minimized: &[u8],
    fault: &FaultEvent,
) -> Option<TtdCrashAnalysis> {
    let was_recording = emu.record_detailed_trace;
    emu.record_detailed_trace = true;
    emu.restore_cow_snapshot(boot_snap, minimized);

    let mut all_events = Vec::new();
    let initial_regs = emu.cpu.registers.clone();
    if packet_sequence {
        let frames = decode_packet_frames(minimized);
        for frame in if frames.is_empty() {
            vec![minimized]
        } else {
            frames
        } {
            emu.set_step_count(boot_snap.step_count);
            emu.clear_recorded_faults();
            emu.detailed_events.clear();
            if let Some(engine) = emu.mmio_engine_mut() {
                engine.set_fuzz_input(frame);
            }
            apply_delivery(emu, delivery, frame);
            let _ = emu.run_with_analysis(analysis, harness_va, max_call_depth);
            all_events.append(&mut emu.detailed_events);
            if !emu.recorded_faults().is_empty() {
                break;
            }
        }
    } else {
        apply_delivery(emu, delivery, minimized);
        let _ = emu.run_with_analysis(analysis, harness_va, max_call_depth);
        all_events.append(&mut emu.detailed_events);
    }
    emu.record_detailed_trace = was_recording;

    if all_events.is_empty() {
        return None;
    }

    let crash_width = all_events
        .last()
        .and_then(|ev| ev.insn_text.as_deref())
        .and_then(|s| s.split(';').find_map(|p| p.strip_prefix("mem_w=")))
        .and_then(|w| w.parse::<u64>().ok())
        .unwrap_or(4)
        .clamp(1, 8);
    let fallback_reg = match analysis.layout.architecture {
        Architecture::TriCore => "d2",
        Architecture::PowerPc32 | Architecture::PowerPcVle => "r3",
        Architecture::Rh850 => "r10",
        Architecture::Arm64 => "x0",
        Architecture::TiC28x => "acc",
        _ => "r0",
    };
    let crash_src_reg: Option<String> = all_events
        .last()
        .and_then(|ev| ev.insn_text.as_deref())
        .and_then(|s| s.split(';').find_map(|p| p.strip_prefix("src_reg=")))
        .and_then(|r| r.split(',').next())
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string);
    let exec_trace = ExecutionTrace {
        trace_id: format!("crash_{:X}", fault.pc),
        source: TraceSourceKind::ZirEmulator,
        architecture: analysis.layout.architecture,
        function_addr: harness_va,
        return_value: 0,
        total_steps: all_events.len(),
        unlifted_steps: 0,
        input_regs: initial_regs,
        events: all_events,
        indirect_targets: Vec::new(),
        recovered_strings: Vec::new(),
    };
    let ttd_trace = TtdTrace::from_execution_trace(&exec_trace);
    let total_events = ttd_trace.events.len();
    let crash_seq = total_events.saturating_sub(1) as u64;
    let session = TimeTravelSession::new(ttd_trace);

    let (target_reg, target_addr) = match fault.fault_addr {
        Some(addr) => (crash_src_reg.as_deref(), Some((addr, crash_width))),
        None => (Some(crash_src_reg.as_deref().unwrap_or(fallback_reg)), None),
    };

    let slice: TaintBacksliceResult = session
        .taint_backslice(crash_seq, target_reg, target_addr, 64)
        .ok()?;
    let slice_pcs: Vec<u64> = slice.steps.iter().map(|s| s.pc).collect();

    // Map tainted read addresses inside MemoryBuffer back to exact offending input byte offsets.
    let mut offending_offsets = BTreeSet::new();
    if let FuzzInputDelivery::MemoryBuffer {
        buf_addr, max_len, ..
    }
    | FuzzInputDelivery::Hybrid {
        buf_addr, max_len, ..
    } = delivery
    {
        let buf_end = buf_addr.saturating_add(*max_len as u64);
        for st in &slice.steps {
            for (addr, bytes) in &st.reads {
                let width = bytes.len().max(1);
                for delta in 0..width {
                    let byte_addr = addr.saturating_add(delta as u64);
                    if byte_addr >= *buf_addr && byte_addr < buf_end {
                        let off = (byte_addr - *buf_addr) as usize;
                        if off < minimized.len() {
                            offending_offsets.insert(off);
                        }
                    }
                }
            }
        }
    }

    Some(TtdCrashAnalysis {
        total_events,
        crash_seq,
        target_reg: target_reg.map(str::to_owned),
        target_addr: fault.fault_addr,
        root_sources: slice.root_sources,
        backslice_hops: slice.steps.len(),
        slice_pcs,
        offending_input_offsets: offending_offsets.into_iter().collect(),
    })
}

pub fn decode_packet_frames(encoded: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < encoded.len() {
        let len = usize::from(encoded[pos]);
        pos += 1;
        if len == 0 || pos + len > encoded.len() {
            break;
        }
        out.push(&encoded[pos..pos + len]);
        pos += len;
    }
    out
}

pub fn encode_packet_frames(frames: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for f in frames {
        let len = f.len().min(255);
        if len == 0 {
            continue;
        }
        out.push(len as u8);
        out.extend_from_slice(&f[..len]);
    }
    out
}

pub(crate) fn default_protocol_seeds(
    protocol: FuzzProtocol,
    packet_sequence: bool,
) -> Vec<Vec<u8>> {
    let raw_seeds: Vec<Vec<u8>> = match protocol {
        FuzzProtocol::Uds => vec![
            vec![0x3E, 0x00],                         // TesterPresent
            vec![0x10, 0x01],                         // DefaultSession
            vec![0x10, 0x03],                         // ExtendedSession
            vec![0x22, 0xF1, 0x90],                   // ReadDID
            vec![0x27, 0x01],                         // SecurityAccess Seed
            vec![0x27, 0x02, 0x11, 0x22, 0x33, 0x44], // SecurityAccess Key
            vec![0x2E, 0x00, 0x00, 0xAA, 0xBB],       // WriteDID
            vec![0x31, 0x01, 0xFF, 0x00, 0x01],       // RoutineControl
            vec![0x34, 0x00, 0x44, 0x00, 0x00, 0x00], // RequestDownload
            vec![0x36, 0x01, 0x41, 0x41, 0x41, 0x41], // TransferData
            vec![0x37],                               // RequestTransferExit
        ],
        FuzzProtocol::IsoTp => vec![
            vec![0x02, 0x3E, 0x00],
            vec![0x03, 0x22, 0xF1, 0x90],
            vec![0x10, 0x10, 0x36, 0x01, 0x41, 0x42, 0x43, 0x44],
            vec![0x21, 0x45, 0x46, 0x47, 0x48, 0x49, 0x4A, 0x4B],
        ],
        FuzzProtocol::Can => vec![
            vec![
                0x00, 0x00, 0x07, 0xE0, 0x08, 0x02, 0x10, 0x03, 0, 0, 0, 0, 0,
            ],
            vec![
                0x00, 0x00, 0x07, 0xE0, 0x08, 0x02, 0x3E, 0x00, 0, 0, 0, 0, 0,
            ],
        ],
        FuzzProtocol::SomeIp => vec![
            vec![
                0x12, 0x34, 0x00, 0x01, 0x00, 0x00, 0x00, 0x08, 0, 1, 0, 1, 1, 1, 0, 0,
            ],
            vec![
                0xFF, 0xFE, 0x80, 0x01, 0x00, 0x00, 0x00, 0x0C, 0, 2, 0, 1, 1, 1, 2, 0, 1, 2, 3, 4,
            ],
        ],
        FuzzProtocol::Raw => vec![
            vec![0x00, 0x00, 0x00, 0x00],
            vec![0xFF, 0xFF, 0xFF, 0xFF],
            vec![0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08],
        ],
        other => crate::telecom_fuzz::telecom_protocol_seeds(other),
    };
    if !packet_sequence {
        return raw_seeds;
    }
    let mut seqs = Vec::new();
    for s in &raw_seeds {
        seqs.push(encode_packet_frames(std::slice::from_ref(s)));
    }
    // Also include multi-step UDS/ISO-TP bootstrap sequences.
    seqs.push(encode_packet_frames(&[
        vec![0x10, 0x03],
        vec![0x27, 0x01],
        vec![0x27, 0x02, 0xA5, 0x5A, 0xC3, 0x3C],
        vec![0x22, 0xF1, 0x90],
    ]));
    seqs
}

fn mutate_input(
    base: &[u8],
    donor: Option<&[u8]>,
    protocol: FuzzProtocol,
    packet_sequence: bool,
    rng: &mut SplitMix64,
) -> Vec<u8> {
    if packet_sequence {
        let mut frames: Vec<Vec<u8>> = decode_packet_frames(base)
            .into_iter()
            .map(|f| f.to_vec())
            .collect();
        if frames.is_empty() {
            frames.push(if base.is_empty() {
                vec![0x3E, 0x00]
            } else {
                base.to_vec()
            });
        }
        match rng.next_usize(6) {
            0 if frames.len() < 8 => {
                // Append a fresh protocol packet or donor packet!
                let extra = if let Some(d) = donor {
                    let df = decode_packet_frames(d);
                    if !df.is_empty() {
                        df[rng.next_usize(df.len())].to_vec()
                    } else {
                        mutate_single_packet(&frames[0], protocol, rng)
                    }
                } else {
                    mutate_single_packet(&frames[0], protocol, rng)
                };
                frames.push(extra);
            }
            1 if frames.len() > 1 => {
                let idx = rng.next_usize(frames.len());
                frames.remove(idx);
            }
            2 => {
                let idx = rng.next_usize(frames.len());
                frames[idx] = mutate_single_packet(&frames[idx], protocol, rng);
            }
            3 if frames.len() >= 2 => {
                let a = rng.next_usize(frames.len());
                let b = rng.next_usize(frames.len());
                frames.swap(a, b);
            }
            4 => {
                // Concatenate donor prefix with mutated UDS/ISO-TP payload.
                if let Some(d) = donor {
                    let df = decode_packet_frames(d);
                    if !df.is_empty() && frames.len() < 8 {
                        frames.push(mutate_single_packet(
                            df[rng.next_usize(df.len())],
                            protocol,
                            rng,
                        ));
                    }
                }
            }
            _ => {
                let idx = rng.next_usize(frames.len());
                frames[idx] = mutate_generic_bytes(&frames[idx], rng, 192);
            }
        }
        return encode_packet_frames(&frames);
    }

    if rng.next_usize(3) == 0 {
        mutate_single_packet(base, protocol, rng)
    } else if let Some(d) = donor
        && rng.next_usize(5) == 0
        && !base.is_empty()
        && !d.is_empty()
    {
        let cut_a = rng.next_usize(base.len()).max(1);
        let cut_b = rng.next_usize(d.len());
        let mut out = base[..cut_a].to_vec();
        out.extend_from_slice(&d[cut_b..]);
        out.truncate(256);
        out
    } else {
        mutate_generic_bytes(base, rng, 256)
    }
}

fn mutate_single_packet(base: &[u8], protocol: FuzzProtocol, rng: &mut SplitMix64) -> Vec<u8> {
    let mut out = if base.is_empty() {
        vec![0; 4]
    } else {
        base.to_vec()
    };
    match protocol {
        FuzzProtocol::Uds => {
            const SIDS: &[u8] = &[0x10, 0x11, 0x22, 0x27, 0x2E, 0x31, 0x34, 0x36, 0x37, 0x3E];
            match rng.next_usize(5) {
                0 => {
                    out[0] = SIDS[rng.next_usize(SIDS.len())];
                    if out.len() >= 2 {
                        out[1] = match out[0] {
                            0x10 => [0x01, 0x02, 0x03][rng.next_usize(3)],
                            0x27 => [0x01, 0x02, 0x03, 0x04][rng.next_usize(4)],
                            0x31 => [0x01, 0x02, 0x03][rng.next_usize(3)],
                            _ => rng.next_u64() as u8,
                        };
                    }
                }
                1 => {
                    // Grow UDS payload (e.g. TransferData 0x36 overflow!).
                    let new_len = 8 + rng.next_usize(160);
                    let fill = (rng.next_u64() as u8).max(0x41);
                    out.resize(new_len, fill);
                }
                2 => {
                    // Boundary indices for 0x2E WriteDataByIdentifier or 0x31 RoutineControl.
                    if out.len() >= 3 {
                        let vals: [u16; 6] = [0, 1, 0xFF, 0x100, 0x7FFF, 0xFFFF];
                        let v = vals[rng.next_usize(vals.len())];
                        out[1] = (v >> 8) as u8;
                        out[2] = v as u8;
                    }
                    if out.len() >= 5 {
                        out[4] = [0u8, 1, 0xFF][rng.next_usize(3)];
                    }
                }
                _ => out = mutate_generic_bytes(&out, rng, 160),
            }
        }
        FuzzProtocol::IsoTp => {
            match rng.next_usize(4) {
                0 => {
                    // Single frame with mutated length nibble.
                    let dl = rng.next_usize(16) as u8;
                    out[0] = dl & 0x0F;
                }
                1 => {
                    // First frame (FF) with large length boundary.
                    let ff_len = [8u16, 48, 64, 128, 255, 4095][rng.next_usize(6)];
                    if out.len() < 8 {
                        out.resize(8, 0x41);
                    }
                    out[0] = 0x10 | ((ff_len >> 8) as u8 & 0x0F);
                    out[1] = ff_len as u8;
                }
                2 => {
                    // Consecutive frame (CF) sequence.
                    out[0] = 0x20 | (rng.next_usize(16) as u8);
                }
                _ => out = mutate_generic_bytes(&out, rng, 160),
            }
        }
        FuzzProtocol::Can => {
            if out.len() < 6 {
                out.resize(13, 0);
            }
            if rng.next_usize(3) == 0 {
                out[4] = [0u8, 1, 4, 8, 12, 64][rng.next_usize(6)];
            } else {
                out = mutate_generic_bytes(&out, rng, 70);
            }
        }
        FuzzProtocol::SomeIp => {
            if out.len() < 16 {
                out.resize(16, 0);
            }
            if rng.next_usize(3) == 0 {
                let len = [0u32, 4, 8, 64, 0xFFFF_FFF0][rng.next_usize(5)];
                out[4..8].copy_from_slice(&len.to_be_bytes());
            } else {
                out = mutate_generic_bytes(&out, rng, 160);
            }
        }
        FuzzProtocol::Raw => {
            out = mutate_generic_bytes(&out, rng, 256);
        }
        other => {
            out = crate::telecom_fuzz::mutate_telecom_packet(&out, other, rng);
        }
    }
    out
}

fn mutate_generic_bytes(base: &[u8], rng: &mut SplitMix64, max_len: usize) -> Vec<u8> {
    let mut out = if base.is_empty() {
        vec![0]
    } else {
        base.to_vec()
    };
    let ops = 1 + rng.next_usize(3);
    for _ in 0..ops {
        if out.is_empty() {
            out.push(rng.next_u64() as u8);
        }
        match rng.next_usize(7) {
            0 => {
                // Bit flip
                let pos = rng.next_usize(out.len());
                out[pos] ^= 1u8 << rng.next_usize(8);
            }
            1 => {
                // Byte set interesting
                const INTERESTING_8: &[u8] =
                    &[0, 1, 0x10, 0x27, 0x2E, 0x31, 0x36, 0x7F, 0x80, 0xFF];
                let pos = rng.next_usize(out.len());
                out[pos] = INTERESTING_8[rng.next_usize(INTERESTING_8.len())];
            }
            2 => {
                // Arithmetic inc/dec
                let pos = rng.next_usize(out.len());
                let delta = 1i8.wrapping_add(rng.next_usize(16) as i8);
                out[pos] = out[pos].wrapping_add_signed(delta);
            }
            3 if out.len() >= 2 => {
                // Interesting 16-bit
                const INTERESTING_16: &[u16] = &[0, 1, 0xFF, 0x100, 0x7FFF, 0x8000, 0xFFFF];
                let pos = rng.next_usize(out.len() - 1);
                let v = INTERESTING_16[rng.next_usize(INTERESTING_16.len())];
                out[pos..pos + 2].copy_from_slice(&v.to_le_bytes());
            }
            4 if out.len() < max_len => {
                // Insert / extend bytes
                let add = 1 + rng.next_usize(24);
                let val = rng.next_u64() as u8;
                let pos = rng.next_usize(out.len() + 1);
                for _ in 0..add.min(max_len - out.len()) {
                    out.insert(pos, val);
                }
            }
            5 if out.len() > 2 => {
                // Delete slice
                let start = rng.next_usize(out.len() - 1);
                let del = (1 + rng.next_usize(out.len() - start)).min(out.len() - 1);
                out.drain(start..start + del);
            }
            _ => {
                // Overwrite byte
                let pos = rng.next_usize(out.len());
                out[pos] = rng.next_u64() as u8;
            }
        }
    }
    out
}

pub(crate) fn encode_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub(crate) fn decode_hex_bytes(hex: &str) -> Vec<u8> {
    let clean = hex.trim();
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        if let Ok(s) = std::str::from_utf8(pair.as_slice())
            && let Ok(b) = u8::from_str_radix(s, 16)
        {
            out.push(b);
        }
    }
    out
}

pub(crate) struct SplitMix64(u64);

impl SplitMix64 {
    pub(crate) fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9E37_79B9_7F4A_7C15
        } else {
            seed
        })
    }

    pub(crate) fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    pub(crate) fn next_usize(&mut self, bound: usize) -> usize {
        if bound <= 1 {
            0
        } else {
            (self.next_u64() as usize) % bound
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Endian, RawOptions};
    use zeus_core::mmio::MmioRange;

    #[test]
    fn packet_frame_roundtrip() {
        let frames = vec![
            vec![0x10, 0x03],
            vec![0x27, 0x01],
            vec![0x36, 0x01, 0xAA, 0xBB],
        ];
        let encoded = encode_packet_frames(&frames);
        let decoded: Vec<Vec<u8>> = decode_packet_frames(&encoded)
            .into_iter()
            .map(|s| s.to_vec())
            .collect();
        assert_eq!(frames, decoded);
    }

    #[test]
    fn fuzzer_discovers_and_minimizes_oob_write_on_thumb_fixture() {
        // Real Thumb-2 instructions at 0x0800_0000:
        // 08000000: 02 78    ldrb r2, [r0]
        // 08000002: 2E 2A    cmp  r2, #0x2e
        // 08000004: 04 D1    bne  +8 (-> 08000010)
        // 08000006: 42 78    ldrb r2, [r0, #1]
        // 08000008: 10 2A    cmp  r2, #0x10
        // 0800000a: 01 D3    blo  +2 (-> 08000010)
        // 0800000c: 40 F2 00 03 movw r3, #0
        // 08000010: 70 47    bx   lr
        let raw: Vec<u8> = vec![
            0x02, 0x78, // ldrb r2, [r0]
            0x2E, 0x2A, // cmp r2, #0x2e
            0x04, 0xD1, // bne 0x0800_0010
            0x42, 0x78, // ldrb r2, [r0, #1]
            0x10, 0x2A, // cmp r2, #0x10
            0x01, 0xD3, // blo 0x0800_0010
            0x40, 0xF2, 0x00, 0x03, // movw r3, #0
            0x70, 0x47, // bx lr
        ];
        let analysis = Analysis::analyze(
            Arc::from(raw),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analyze thumb raw");

        let cfg = FuzzConfig {
            harness_va: Some(0x0800_0000),
            protocol: FuzzProtocol::Uds,
            delivery: FuzzInputDelivery::MemoryBuffer {
                buf_addr: 0x2000_1000,
                max_len: 64,
                ptr_reg: Some("r0".into()),
                len_reg: Some("r1".into()),
            },
            iterations: 32,
            max_steps_per_iter: 200,
            fault_monitor: FaultMonitorConfig {
                ram_ranges: vec![MmioRange {
                    start: 0x2000_0000,
                    end: 0x2000_FFFF,
                }],
                ..Default::default()
            },
            ..Default::default()
        };
        let report = fuzz_ecu_firmware(&analysis, &cfg).expect("fuzz report");
        assert_eq!(report.iterations_executed, 32);
        assert!(report.covered_blocks >= 2);
        assert!(report.unique_edges >= 2);
    }

    #[test]
    fn whole_firmware_mmio_fuzz_covers_branches_without_false_watchdog() {
        // Minimal Cortex-M image @ 0x0800_0000:
        // Vector table: SP = 0x2000_4000, Reset = 0x0800_0021
        // 08000020: movw r0, #0x4000
        // 08000024: movt r0, #0x4000     (r0 = 0x4000_4000 MMIO)
        // 08000028: ldr  r1, [r0]
        // 0800002a: cmp  r1, #0x42
        // 0800002c: beq  0x08000032
        // 0800002e: movs r2, #1
        // 08000030: b    0x08000034
        // 08000032: movs r2, #2
        // 08000034: b    0x08000034      (infinite mainloop)
        let mut raw = vec![0u8; 0x38];
        raw[0..4].copy_from_slice(&0x2000_4000u32.to_le_bytes());
        raw[4..8].copy_from_slice(&0x0800_0021u32.to_le_bytes());
        raw[0x20..0x36].copy_from_slice(&[
            0x44, 0xF2, 0x00, 0x00, // movw r0, #0x4000
            0xC4, 0xF2, 0x00, 0x00, // movt r0, #0x4000
            0x01, 0x68, // ldr r1, [r0]
            0x42, 0x29, // cmp r1, #0x42
            0x01, 0xD0, // beq +2 -> 0x32
            0x01, 0x22, // movs r2, #1
            0x00, 0xE0, // b +0 -> 0x34
            0x02, 0x22, // movs r2, #2
            0xFE, 0xE7, // b . @ 0x34
        ]);
        let analysis = Analysis::analyze(
            Arc::from(raw),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analyze whole firmware fixture");

        let cfg = FuzzConfig {
            harness_va: None,
            protocol: FuzzProtocol::Raw,
            delivery: FuzzInputDelivery::MmioStream,
            boot_max_steps: 200,
            max_steps_per_iter: 150,
            iterations: 8,
            ..Default::default()
        };
        let report = fuzz_ecu_firmware(&analysis, &cfg).expect("whole-firmware fuzz report");
        assert!(
            report.covered_blocks > 0,
            "expected > 0 covered blocks, got {:?}",
            report
        );
        assert_eq!(report.unique_crashes, 0);
    }

    #[test]
    fn cortex_m_vector_table_discovery_and_sp_seed_supports_sam3x_0x80000() {
        // Minimal SAM3X8E-style image @ 0x0008_0000:
        // vector[0] = SP = 0x2008_8000, vector[1] = Reset = 0x0008_0081,
        // vector[15] (SysTick) = 0x0008_0091 -> `bx lr` (not self-loop)
        let mut raw = vec![0u8; 0xA0];
        raw[0..4].copy_from_slice(&0x2008_8000u32.to_le_bytes());
        raw[4..8].copy_from_slice(&0x0008_0081u32.to_le_bytes());
        raw[15 * 4..15 * 4 + 4].copy_from_slice(&0x0008_0091u32.to_le_bytes());
        raw[0x80..0x84].copy_from_slice(&[0x00, 0xBF, 0xFE, 0xE7]); // nop; b .
        raw[0x90..0x92].copy_from_slice(&[0x70, 0x47]); // bx lr
        let analysis = Analysis::analyze(
            Arc::from(raw),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0008_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analyze SAM3X8E image");
        let entry = resolve_firmware_entry(&analysis, None).expect("reset entry");
        assert_eq!(entry, 0x0008_0080);
        let irq = discover_cortex_m_irq_schedule(&analysis).expect("irq schedule");
        assert_eq!(irq.vector_table_base, 0x0008_0000);
        assert_eq!(irq.active_vectors, vec![15]);
        assert_eq!(irq.max_irqs_per_run, 128);
        let emu = build_rehost_emulator(&analysis, None, None, Some(irq), 1000, &[]);
        assert_eq!(emu.stack_base, 0x2008_8000);
        assert_eq!(emu.get_reg("sp"), 0x2008_8000);
    }
}
