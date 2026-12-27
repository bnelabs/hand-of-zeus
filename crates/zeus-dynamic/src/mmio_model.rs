#![forbid(unsafe_code)]
//! Autonomous bare-metal MMIO peripheral modeling, DMA ring detection,
//! deterministic IRQ scheduling, and runtime fault/invariant monitors.

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::ecu::SvdMap;
use zeus_core::arch::{Architecture, Endian};
pub use zeus_core::mmio::{
    DmaRingSpec, IrqScheduleConfig, MmioModelEntry, MmioModelSet, MmioRange, MmioRegisterModel,
    MmioWrite,
};
use zeus_ir::arm64::{Condition, FlagOperation};
use zeus_ir::smt::{BvExpr, BvPred, SolverConfig, bv_mask, eval_pred, find_model};
use zeus_ir::{Op, Space, VarNode, ZirFunction};

const MAX_SLICE_BLOCKS: usize = 16;
const MAX_SLICE_INSNS: usize = 256;
const SPIN_ESCALATION_THRESHOLD: u64 = 4;

/// Configuration for autonomous MMIO modeling and peripheral emulation.
#[derive(Clone, Debug)]
pub struct MmioSynthesisConfig {
    pub svd: Option<SvdMap>,
    pub allowed_ranges: Vec<MmioRange>,
    pub initial_models: Option<MmioModelSet>,
    pub auto_synthesize: bool,
    pub detect_dma_rings: bool,
    pub irq_schedule: Option<IrqScheduleConfig>,
    pub architecture: Architecture,
    pub endian: Endian,
}

impl Default for MmioSynthesisConfig {
    fn default() -> Self {
        Self {
            svd: None,
            allowed_ranges: Vec::new(),
            initial_models: None,
            auto_synthesize: true,
            detect_dma_rings: true,
            irq_schedule: None,
            architecture: Architecture::Thumb,
            endian: Endian::Little,
        }
    }
}

/// Recorded DMA injection event performed by the autonomous peripheral engine.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DmaInjectionEvent {
    pub step: u64,
    pub pc: u64,
    pub trigger_reg: u64,
    pub dst_ram_addr: u64,
    pub bytes_injected: usize,
}

/// Recorded IRQ dispatch event performed by the deterministic IRQ scheduler.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IrqDispatchEvent {
    pub step: u64,
    pub from_pc: u64,
    pub vector_num: u32,
    pub handler_pc: u64,
    pub via_wfi: bool,
}

/// Fault / invariant category detected by the bare-metal runtime monitor.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FaultKind {
    StackOverflow,
    StackUnderflow,
    ReturnAddressCorruption,
    OutOfBoundsRamWrite,
    ReadOnlyFlashWrite,
    IllegalMmioWrite,
    UnmappedMemoryAccess,
    DivideByZero,
    IllegalInstruction,
    WatchdogTimeout,
}

impl FaultKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::StackOverflow => "stack_overflow",
            Self::StackUnderflow => "stack_underflow",
            Self::ReturnAddressCorruption => "return_address_corruption",
            Self::OutOfBoundsRamWrite => "out_of_bounds_ram_write",
            Self::ReadOnlyFlashWrite => "read_only_flash_write",
            Self::IllegalMmioWrite => "illegal_mmio_write",
            Self::UnmappedMemoryAccess => "unmapped_memory_access",
            Self::DivideByZero => "divide_by_zero",
            Self::IllegalInstruction => "illegal_instruction",
            Self::WatchdogTimeout => "watchdog_timeout",
        }
    }
}

/// Detailed bare-metal fault event captured during execution.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FaultEvent {
    pub kind: FaultKind,
    pub pc: u64,
    pub fault_addr: Option<u64>,
    pub step: u64,
    pub detail: String,
}

/// Runtime memory/stack/MMIO safety oracle configuration for bare-metal fuzzing.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FaultMonitorConfig {
    pub ram_ranges: Vec<MmioRange>,
    pub flash_ranges: Vec<MmioRange>,
    pub allowed_mmio_ranges: Vec<MmioRange>,
    pub stack_min: u64,
    pub stack_max: u64,
    pub check_shadow_stack: bool,
    pub check_oob_ram_write: bool,
    pub check_flash_write: bool,
    pub check_illegal_mmio_write: bool,
    pub check_div_zero: bool,
    pub check_unmapped_read: bool,
    pub watchdog_steps: Option<u64>,
}

impl Default for FaultMonitorConfig {
    fn default() -> Self {
        Self {
            ram_ranges: vec![MmioRange {
                start: 0x2000_0000,
                end: 0x3FFF_FFFF,
            }],
            flash_ranges: vec![
                MmioRange {
                    start: 0x0000_0000,
                    end: 0x0FFF_FFFF,
                },
                MmioRange {
                    start: 0x0800_0000,
                    end: 0x0FFF_FFFF,
                },
            ],
            allowed_mmio_ranges: MmioModelSet::default_bare_metal_ranges(),
            stack_min: 0x2000_0000,
            stack_max: 0x2004_0000,
            check_shadow_stack: true,
            check_oob_ram_write: true,
            check_flash_write: true,
            check_illegal_mmio_write: true,
            check_div_zero: true,
            check_unmapped_read: false,
            watchdog_steps: Some(100_000),
        }
    }
}

/// Autonomous MMIO modeling, DMA injection, and IRQ scheduling engine.
#[derive(Clone, Debug)]
pub struct MmioRuntimeEngine {
    pub model_set: MmioModelSet,
    pub svd: Option<SvdMap>,
    pub auto_synthesize: bool,
    pub detect_dma_rings: bool,
    pub fuzz_input: Vec<u8>,
    pub fuzz_cursor: usize,
    pub last_written: BTreeMap<u64, u64>,
    pub read_counts: BTreeMap<(u64, u64), u64>,
    pub addr_read_counts: BTreeMap<u64, u64>,
    pub write_log: Vec<MmioWrite>,
    pub dma_injections: Vec<DmaInjectionEvent>,
    pub irq_events: Vec<IrqDispatchEvent>,
    pub irqs_fired: u32,
    pub next_irq_step: u64,
    pub next_irq_vec_idx: usize,
    pub pending_dma_ram_writes: Vec<(u64, Vec<u8>)>,
    dma_candidate_addr: BTreeMap<(u64, u64), (u64, u64)>,
    dma_candidate_len: BTreeMap<(u64, u64), usize>,
    pub architecture: Architecture,
    pub endian: Endian,
    last_site_values: BTreeMap<(u64, u64), u64>,
    counter_values: BTreeMap<u64, u64>,
    fifo_levels: BTreeMap<u64, u64>,
}

impl MmioRuntimeEngine {
    pub fn new(config: MmioSynthesisConfig) -> Self {
        let mut model_set = config.initial_models.unwrap_or_default();
        if model_set.architecture.is_empty() {
            model_set.architecture = config.architecture.label().to_owned();
        }
        if model_set.allowed_ranges.is_empty() {
            model_set.allowed_ranges = if config.allowed_ranges.is_empty() {
                MmioModelSet::default_ranges_for_arch(config.architecture)
            } else {
                config.allowed_ranges
            };
        }
        if model_set.device_name.is_none() {
            model_set.device_name = config.svd.as_ref().map(|s| s.device_name.clone());
        }
        if let Some(irq) = config.irq_schedule {
            model_set.irq_schedule = Some(irq);
        }
        let next_irq_step = model_set
            .irq_schedule
            .as_ref()
            .filter(|c| c.enabled)
            .map_or(u64::MAX, |c| c.period_steps.max(1));
        Self {
            model_set,
            svd: config.svd,
            auto_synthesize: config.auto_synthesize,
            detect_dma_rings: config.detect_dma_rings,
            fuzz_input: Vec::new(),
            fuzz_cursor: 0,
            last_written: BTreeMap::new(),
            read_counts: BTreeMap::new(),
            addr_read_counts: BTreeMap::new(),
            write_log: Vec::new(),
            dma_injections: Vec::new(),
            irq_events: Vec::new(),
            irqs_fired: 0,
            next_irq_step,
            next_irq_vec_idx: 0,
            pending_dma_ram_writes: Vec::new(),
            dma_candidate_addr: BTreeMap::new(),
            dma_candidate_len: BTreeMap::new(),
            architecture: config.architecture,
            endian: config.endian,
            last_site_values: BTreeMap::new(),
            counter_values: BTreeMap::new(),
            fifo_levels: BTreeMap::new(),
        }
    }

    pub fn set_fuzz_input(&mut self, bytes: &[u8]) {
        self.fuzz_input.clear();
        self.fuzz_input.extend_from_slice(bytes);
        self.fuzz_cursor = 0;
    }

    pub fn reset_iteration_state(&mut self, fuzz_input: &[u8]) {
        self.set_fuzz_input(fuzz_input);
        self.last_written.clear();
        self.read_counts.clear();
        self.addr_read_counts.clear();
        self.write_log.clear();
        self.dma_injections.clear();
        self.irq_events.clear();
        self.irqs_fired = 0;
        self.next_irq_vec_idx = 0;
        self.pending_dma_ram_writes.clear();
        self.dma_candidate_addr.clear();
        self.dma_candidate_len.clear();
        self.last_site_values.clear();
        self.counter_values.clear();
        self.fifo_levels.clear();
        self.next_irq_step = self
            .model_set
            .irq_schedule
            .as_ref()
            .filter(|c| c.enabled)
            .map_or(u64::MAX, |c| c.period_steps.max(1));
    }

    /// Determine whether `addr` falls inside a modeled, SVD, or heuristic MMIO range.
    pub fn is_mmio_address(&self, addr: u64, width: u16, has_backing_segment: bool) -> bool {
        if self.model_set.entries.iter().any(|e| e.mmio_addr == addr) {
            return true;
        }
        if let Some(svd) = &self.svd
            && svd.lookup_access(addr, width.clamp(1, 8) as u8).is_some()
        {
            return true;
        }
        !has_backing_segment && self.model_set.is_mmio_address(addr)
    }

    /// Handle an MMIO read, synthesizing or escalating the register model if needed.
    #[allow(clippy::too_many_arguments)]
    pub fn handle_read(
        &mut self,
        func: Option<&ZirFunction>,
        block_id: usize,
        insn_idx: usize,
        mmio_addr: u64,
        pc_site: u64,
        width: u16,
        regs: &BTreeMap<String, u64>,
    ) -> u64 {
        let width_bytes = width.clamp(1, 8) as u8;
        let width_mask = bv_mask((width_bytes * 8).clamp(8, 64));
        let site_hits = {
            let cnt = self.read_counts.entry((mmio_addr, pc_site)).or_insert(0);
            *cnt += 1;
            *cnt
        };
        let addr_hits = {
            let cnt = self.addr_read_counts.entry(mmio_addr).or_insert(0);
            *cnt += 1;
            *cnt
        };

        let existing = self.model_set.lookup(mmio_addr, pc_site).cloned();
        let needs_synthesis = match &existing {
            None => self.auto_synthesize,
            Some(entry) => {
                self.auto_synthesize
                    && ((entry.pc_site != 0 && entry.pc_site != pc_site && site_hits == 1)
                        || (site_hits == SPIN_ESCALATION_THRESHOLD
                            && matches!(
                                entry.model,
                                MmioRegisterModel::Constant { .. }
                                    | MmioRegisterModel::Passthrough { .. }
                            )))
            }
        };

        if needs_synthesis {
            let synthesized = func
                .and_then(|f| {
                    synthesize_model_for_load(
                        f,
                        block_id,
                        insn_idx,
                        mmio_addr,
                        pc_site,
                        width_bytes,
                        regs,
                        self.svd.as_ref(),
                        self.last_written.get(&mmio_addr).copied(),
                        site_hits >= SPIN_ESCALATION_THRESHOLD,
                    )
                })
                .unwrap_or_else(|| {
                    self.heuristic_fallback_model(
                        mmio_addr,
                        width_bytes,
                        site_hits >= SPIN_ESCALATION_THRESHOLD,
                    )
                });
            let (peripheral, register) = self.svd_names(mmio_addr, width_bytes);
            let merged_model = if let Some(prev) = &existing {
                let conflicting_site_model = prev.pc_site != pc_site
                    && match (&prev.model, &synthesized.0) {
                        (
                            MmioRegisterModel::MaskSatisfy {
                                required_set: s1,
                                required_clear: c1,
                                ..
                            },
                            MmioRegisterModel::MaskSatisfy {
                                required_set: s2,
                                required_clear: c2,
                                ..
                            },
                        ) => (*s1 & *c2) != 0 || (*s2 & *c1) != 0,
                        (
                            MmioRegisterModel::MaskSatisfy { .. }
                            | MmioRegisterModel::Constant { .. },
                            MmioRegisterModel::MaskSatisfy { .. }
                            | MmioRegisterModel::Constant { .. },
                        ) => {
                            (prev.model.eval_default(None, 0) & width_mask)
                                != (synthesized.0.eval_default(None, 0) & width_mask)
                        }
                        _ => false,
                    };
                if conflicting_site_model {
                    synthesized.0
                } else {
                    merge_models(&prev.model, &synthesized.0)
                }
            } else {
                synthesized.0
            };
            self.model_set.upsert(MmioModelEntry {
                mmio_addr,
                pc_site,
                width: width_bytes,
                peripheral,
                register,
                model: merged_model,
                synthesis_note: Some(synthesized.1),
                read_hits: site_hits,
            });
        } else if let Some(entry) = self.model_set.lookup_mut(mmio_addr, pc_site) {
            entry.read_hits = entry.read_hits.saturating_add(1);
        }

        let model = self
            .model_set
            .lookup(mmio_addr, pc_site)
            .map(|e| e.model.clone())
            .unwrap_or(MmioRegisterModel::Passthrough { reset_value: 0 });

        let val = match model {
            MmioRegisterModel::Constant { value } => value & width_mask,
            MmioRegisterModel::MaskSatisfy {
                required_set,
                required_clear,
                base_value,
            } => {
                let seed = self
                    .last_written
                    .get(&mmio_addr)
                    .copied()
                    .unwrap_or(base_value);
                ((seed | required_set) & !required_clear) & width_mask
            }
            MmioRegisterModel::Passthrough { reset_value } => {
                self.last_written
                    .get(&mmio_addr)
                    .copied()
                    .unwrap_or(reset_value)
                    & width_mask
            }
            MmioRegisterModel::ToggleBits {
                initial,
                toggle_mask,
            } => {
                let prev = self
                    .last_site_values
                    .get(&(mmio_addr, pc_site))
                    .copied()
                    .unwrap_or(initial ^ toggle_mask);
                let next = if addr_hits == 1 {
                    initial
                } else {
                    prev ^ toggle_mask
                };
                self.last_site_values.insert((mmio_addr, pc_site), next);
                next & width_mask
            }
            MmioRegisterModel::FuzzInputStream {
                width: stream_w,
                bitmask,
                default_value,
            } => {
                let n = usize::from(stream_w.clamp(1, 8).min(width_bytes));
                let val = self.consume_fuzz_int(n).unwrap_or(default_value);
                (val & bitmask) & width_mask
            }
            MmioRegisterModel::MonotonicCounter {
                initial,
                step,
                mask,
            } => {
                let entry = self.counter_values.entry(mmio_addr).or_insert(initial);
                let out = *entry & mask & width_mask;
                *entry = entry.wrapping_add(step as u64) & mask;
                out
            }
            MmioRegisterModel::BitfieldStateMachine {
                status_set_mask,
                status_clear_mask,
                rx_ready_mask,
                tx_ready_mask,
                fifo_count_shift,
                fifo_count_mask,
                ..
            } => {
                let written = self.last_written.get(&mmio_addr).copied().unwrap_or(0);
                let mut val = (written | status_set_mask | tx_ready_mask) & !status_clear_mask;
                if rx_ready_mask != 0 {
                    let has_fuzz = self.fuzz_cursor < self.fuzz_input.len();
                    if has_fuzz || (addr_hits & 1) == 1 {
                        val |= rx_ready_mask;
                    }
                }
                if fifo_count_mask != 0 {
                    let default_lvl = if self.fuzz_cursor < self.fuzz_input.len() {
                        ((self.fuzz_input.len() - self.fuzz_cursor).min(3) as u64).max(1)
                    } else {
                        0
                    };
                    let lvl = *self.fifo_levels.entry(mmio_addr).or_insert(default_lvl);
                    val = (val & !(fifo_count_mask << fifo_count_shift))
                        | ((lvl & fifo_count_mask) << fifo_count_shift);
                }
                val & width_mask
            }
        };
        if matches!(self.architecture, Architecture::Arm | Architecture::Thumb) {
            if let Some((periph_word, word_bit)) = decode_arm_bitband_periph(mmio_addr)
                && let Some(hw_word) = zeus_core::mmio::cortex_m_hw_clock_read(
                    periph_word,
                    self.last_written.get(&periph_word).copied().unwrap_or(0),
                    addr_hits.saturating_sub(1),
                    u64::from(u32::MAX),
                )
            {
                return ((hw_word >> word_bit) & 1) & width_mask;
            }
            if let Some(hw_val) = zeus_core::mmio::cortex_m_hw_clock_read(
                mmio_addr,
                self.last_written.get(&mmio_addr).copied().unwrap_or(0),
                addr_hits.saturating_sub(1),
                width_mask,
            ) {
                return if matches!(mmio_addr, 0x4002_1000 | 0x4002_3800) {
                    (val | hw_val) & width_mask
                } else {
                    hw_val & width_mask
                };
            }
        }
        val & width_mask
    }

    /// Handle an MMIO write, updating latch state, logging, and triggering DMA ring injection.
    pub fn handle_write(
        &mut self,
        mmio_addr: u64,
        pc_site: u64,
        step: u64,
        width: u16,
        value: u64,
        ram_ranges: &[MmioRange],
    ) {
        let width_bytes = width.clamp(1, 8) as u8;
        let width_mask = bv_mask((width_bytes * 8).clamp(8, 64));
        let masked = value & width_mask;
        self.last_written.insert(mmio_addr, masked);
        if matches!(self.architecture, Architecture::Arm | Architecture::Thumb)
            && let Some((periph_word, word_bit)) = decode_arm_bitband_periph(mmio_addr)
        {
            let cur = self.last_written.entry(periph_word).or_insert(0);
            if (masked & 1) != 0 {
                *cur |= 1u64 << word_bit;
            } else {
                *cur &= !(1u64 << word_bit);
            }
        }
        if self.write_log.len() < zeus_core::mmio::MAX_MMIO_WRITES {
            self.write_log.push(MmioWrite {
                address: mmio_addr,
                width: width_bytes,
                value: masked,
            });
        }
        if self.auto_synthesize
            && !self
                .model_set
                .entries
                .iter()
                .any(|e| e.mmio_addr == mmio_addr)
        {
            let (peripheral, register) = self.svd_names(mmio_addr, width_bytes);
            self.model_set.upsert(MmioModelEntry {
                mmio_addr,
                pc_site,
                width: width_bytes,
                peripheral,
                register,
                model: MmioRegisterModel::Passthrough {
                    reset_value: masked,
                },
                synthesis_note: Some("write-observed MMIO register".into()),
                read_hits: 0,
            });
        }

        if let Some(MmioRegisterModel::BitfieldStateMachine {
            fifo_count_mask,
            release_write_mask,
            ..
        }) = self
            .model_set
            .lookup(mmio_addr, pc_site)
            .map(|e| &e.model)
            .cloned()
            && fifo_count_mask != 0
            && (release_write_mask == 0 || (masked & release_write_mask) != 0)
            && let Some(lvl) = self.fifo_levels.get_mut(&mmio_addr)
        {
            if *lvl > 0 {
                *lvl -= 1;
            }
            if *lvl == 0 && self.fuzz_cursor < self.fuzz_input.len() {
                *lvl = ((self.fuzz_input.len() - self.fuzz_cursor).min(3) as u64).max(1);
            }
        }

        // Check explicit DMA rings first.
        let mut dma_triggered = false;
        for ring in self.model_set.dma_rings.clone() {
            if ring.ctrl_addr == Some(mmio_addr) && (masked & 1) != 0 {
                let dst = self
                    .last_written
                    .get(&ring.addr_reg)
                    .copied()
                    .unwrap_or(ring.default_buf_addr);
                let len = ring
                    .len_reg
                    .and_then(|r| self.last_written.get(&r).copied())
                    .map_or(ring.max_len, |l| (l as usize).clamp(1, ring.max_len));
                if dst != 0 && self.inject_dma_bytes(step, pc_site, mmio_addr, dst, len) {
                    if let Some(status_reg) = ring.status_reg {
                        let prev = self.last_written.get(&status_reg).copied().unwrap_or(0);
                        self.last_written
                            .insert(status_reg, prev | ring.status_ready_mask);
                    }
                    dma_triggered = true;
                }
            }
        }

        if self.detect_dma_rings && !dma_triggered {
            let key = dma_channel_bucket(mmio_addr);
            let points_to_ram = ram_ranges.iter().any(|r| r.contains(masked));
            if points_to_ram && masked != 0 {
                self.dma_candidate_addr.insert(key, (mmio_addr, masked));
                // If an adjacent length register was already written or is SVD-named CMAR/M0AR/SAR/RPR/DADR:
                let is_dma_addr = self.svd_names(mmio_addr, width_bytes).1.is_some_and(|n| {
                    let up = n.to_ascii_uppercase();
                    up.contains("CMAR")
                        || up.contains("M0AR")
                        || up.contains("M1AR")
                        || up.contains("MAR")
                        || up.contains("SAR")
                        || up.contains("DAR")
                        || up.contains("DADR")
                        || up.contains("SADR")
                        || up.contains("ADDR")
                        || up.contains("RXPTR")
                        || up.contains("RPR")
                        || up.contains("TCD")
                        || up.contains("DMA")
                });
                if is_dma_addr && !self.fuzz_input.is_empty() {
                    let len = self.dma_candidate_len.get(&key).copied().unwrap_or(64);
                    self.inject_dma_bytes(step, pc_site, mmio_addr, masked, len);
                }
            } else if (masked & 1) != 0
                && (masked == 1 || self.dma_candidate_len.contains_key(&key))
                && !self.fuzz_input.is_empty()
                && let Some(&(addr_reg, dst_addr)) = self
                    .dma_candidate_addr
                    .get(&key)
                    .or_else(|| self.dma_candidate_addr.get(&(key.0, 0)))
                && addr_reg != mmio_addr
            {
                let len = self
                    .dma_candidate_len
                    .get(&key)
                    .or_else(|| self.dma_candidate_len.get(&(key.0, 0)))
                    .copied()
                    .unwrap_or(64);
                self.inject_dma_bytes(step, pc_site, mmio_addr, dst_addr, len);
            } else if (1..=4096).contains(&masked) && self.dma_candidate_addr.contains_key(&key) {
                self.dma_candidate_len.insert(key, masked as usize);
            }
        }
    }

    fn inject_dma_bytes(
        &mut self,
        step: u64,
        pc: u64,
        trigger_reg: u64,
        dst_ram_addr: u64,
        max_len: usize,
    ) -> bool {
        if self.fuzz_cursor >= self.fuzz_input.len() || max_len == 0 {
            return false;
        }
        let avail = self.fuzz_input.len() - self.fuzz_cursor;
        let take = avail.min(max_len);
        let slice = self.fuzz_input[self.fuzz_cursor..self.fuzz_cursor + take].to_vec();
        self.fuzz_cursor += take;
        self.pending_dma_ram_writes.push((dst_ram_addr, slice));
        self.dma_injections.push(DmaInjectionEvent {
            step,
            pc,
            trigger_reg,
            dst_ram_addr,
            bytes_injected: take,
        });
        true
    }

    fn consume_fuzz_int(&mut self, byte_count: usize) -> Option<u64> {
        if self.fuzz_cursor >= self.fuzz_input.len() {
            return None;
        }
        let take = (self.fuzz_input.len() - self.fuzz_cursor).min(byte_count.clamp(1, 8));
        let mut buf = [0u8; 8];
        let slice = &self.fuzz_input[self.fuzz_cursor..self.fuzz_cursor + take];
        self.fuzz_cursor += take;
        match self.endian {
            Endian::Little => {
                buf[..take].copy_from_slice(slice);
                Some(u64::from_le_bytes(buf))
            }
            Endian::Big => {
                buf[8 - byte_count.clamp(1, 8)..8 - byte_count.clamp(1, 8) + take]
                    .copy_from_slice(slice);
                Some(u64::from_be_bytes(buf))
            }
        }
    }

    /// Check if the deterministic IRQ scheduler should fire an interrupt on this step or WFI hint.
    pub fn poll_irq_due(&mut self, step: u64, on_wfi: bool) -> Option<(u32, u64)> {
        let cfg = self.model_set.irq_schedule.as_ref()?;
        if !cfg.enabled || cfg.active_vectors.is_empty() || self.irqs_fired >= cfg.max_irqs_per_run
        {
            return None;
        }
        let due = (on_wfi && cfg.trigger_on_wfi) || step >= self.next_irq_step;
        if !due {
            return None;
        }
        let vec_num = cfg.active_vectors[self.next_irq_vec_idx % cfg.active_vectors.len()];
        self.next_irq_vec_idx += 1;
        self.irqs_fired += 1;
        self.next_irq_step = step.saturating_add(cfg.period_steps.max(1));
        Some((vec_num, cfg.vector_table_base))
    }

    fn svd_names(&self, addr: u64, width: u8) -> (Option<String>, Option<String>) {
        if let Some(svd) = &self.svd
            && let Some(reg) = svd.lookup_access(addr, width)
        {
            return (Some(reg.peripheral.clone()), Some(reg.name.clone()));
        }
        (None, None)
    }

    fn heuristic_fallback_model(
        &self,
        mmio_addr: u64,
        width: u8,
        escalate_spin: bool,
    ) -> (MmioRegisterModel, String) {
        let (periph_name, reg_name) = self.svd_names(mmio_addr, width);
        let width_mask = bv_mask((width * 8).clamp(8, 64));
        if matches!(mmio_addr, 0xE000_E018 | 0xE000_1004) {
            let step = if mmio_addr == 0xE000_E018 { -64 } else { 64 };
            let initial = if mmio_addr == 0xE000_E018 {
                0x00FF_FFFF
            } else {
                0
            };
            return (
                MmioRegisterModel::MonotonicCounter {
                    initial,
                    step,
                    mask: 0x00FF_FFFF_u64.max(if mmio_addr == 0xE000_1004 {
                        0xFFFF_FFFF
                    } else {
                        0x00FF_FFFF
                    }),
                },
                "Cortex-M SysTick/DWT monotonic counter".into(),
            );
        }
        if mmio_addr == 0xE000_E010 {
            return (
                MmioRegisterModel::BitfieldStateMachine {
                    status_set_mask: 0x0001_0000,
                    status_clear_mask: 0,
                    rx_ready_mask: 0,
                    tx_ready_mask: 0,
                    coupled_data_addr: None,
                    fifo_count_shift: 0,
                    fifo_count_mask: 0,
                    release_write_mask: 0,
                },
                "Cortex-M SysTick->CTRL COUNTFLAG state machine".into(),
            );
        }
        if matches!(mmio_addr, 0x4002_1000 | 0x4002_3800) {
            return (
                MmioRegisterModel::BitfieldStateMachine {
                    status_set_mask: 0x0A02_0002,
                    status_clear_mask: 0,
                    rx_ready_mask: 0,
                    tx_ready_mask: 0,
                    coupled_data_addr: None,
                    fifo_count_shift: 0,
                    fifo_count_mask: 0,
                    release_write_mask: 0,
                },
                "STM32 RCC_CR ready-bit state machine".into(),
            );
        }
        if matches!(mmio_addr, 0x4002_1004 | 0x4002_3808) {
            return (
                MmioRegisterModel::BitfieldStateMachine {
                    status_set_mask: 0,
                    status_clear_mask: 0,
                    rx_ready_mask: 0,
                    tx_ready_mask: 0,
                    coupled_data_addr: None,
                    fifo_count_shift: 0,
                    fifo_count_mask: 0,
                    release_write_mask: 0,
                },
                "STM32 RCC_CFGR SW->SWS state machine".into(),
            );
        }
        if let Some(name) = reg_name {
            let upper = name.to_ascii_uppercase();
            if upper.contains("RDR")
                || upper.contains("RXDR")
                || upper.contains("RXDA")
                || upper.contains("RXBUF")
                || upper.contains("RBR")
                || upper == "DR"
            {
                return (
                    MmioRegisterModel::FuzzInputStream {
                        width,
                        bitmask: width_mask,
                        default_value: 0,
                    },
                    format!("SVD data register heuristic ({name})"),
                );
            }
            if upper == "CNT" || upper == "VAL" || upper == "CYCCNT" || upper.starts_with("TIM") {
                return (
                    MmioRegisterModel::MonotonicCounter {
                        initial: 0,
                        step: 16,
                        mask: width_mask,
                    },
                    format!("SVD timer counter heuristic ({name})"),
                );
            }
            if (upper == "SR" || upper == "ISR" || upper == "RF0R" || upper == "RF1R")
                && let Some(periph) = periph_name.as_deref()
            {
                let pu = periph.to_ascii_uppercase();
                if pu.contains("CAN") && upper.starts_with("RF") {
                    return (
                        MmioRegisterModel::BitfieldStateMachine {
                            status_set_mask: 0,
                            status_clear_mask: 0,
                            rx_ready_mask: 0,
                            tx_ready_mask: 0,
                            coupled_data_addr: None,
                            fifo_count_shift: 0,
                            fifo_count_mask: 0x3,
                            release_write_mask: 0x20,
                        },
                        format!("SVD CAN FIFO status heuristic ({periph}.{name})"),
                    );
                }
                if pu.contains("USART") || pu.contains("UART") || pu.contains("SPI") {
                    return (
                        MmioRegisterModel::BitfieldStateMachine {
                            status_set_mask: 0,
                            status_clear_mask: 0,
                            rx_ready_mask: 0x20,
                            tx_ready_mask: 0x80,
                            coupled_data_addr: Some(mmio_addr.saturating_add(4)),
                            fifo_count_shift: 0,
                            fifo_count_mask: 0,
                            release_write_mask: 0,
                        },
                        format!("SVD serial status heuristic ({periph}.{name})"),
                    );
                }
            }
        }
        if escalate_spin {
            return (
                MmioRegisterModel::ToggleBits {
                    initial: 0,
                    toggle_mask: width_mask,
                },
                "Spin escalation toggle model".into(),
            );
        }
        if self.last_written.contains_key(&mmio_addr) {
            (
                MmioRegisterModel::Passthrough { reset_value: 0 },
                "Passthrough read-back of last written value".into(),
            )
        } else {
            (
                MmioRegisterModel::Passthrough { reset_value: 0 },
                "Default unmodeled passthrough (zero reset)".into(),
            )
        }
    }

    pub fn export_models_json(&self) -> Result<String, String> {
        self.model_set.to_json()
    }
}

fn dma_channel_bucket(mmio_addr: u64) -> (u64, u64) {
    // STM32F1 DMA1/DMA2: base + 0x08 + ch * 0x14
    if (0x4002_0000..=0x4002_07FF).contains(&mmio_addr) {
        let periph = mmio_addr & !0x3FF;
        let off = mmio_addr & 0x3FF;
        let bucket = if off >= 0x08 {
            (off - 0x08) / 0x14 + 1
        } else {
            0
        };
        return (periph, bucket);
    }
    // STM32F4/F7/H7 DMA1/DMA2: base + 0x10 + stream * 0x18
    if (0x4002_6000..=0x4002_67FF).contains(&mmio_addr) {
        let periph = mmio_addr & !0x3FF;
        let off = mmio_addr & 0x3FF;
        let bucket = if off >= 0x10 {
            (off - 0x10) / 0x18 + 1
        } else {
            0
        };
        return (periph, bucket);
    }
    // SAM3X8E PDC channels live at peripheral + 0x100..0x124
    if (0x400E_0600..=0x400E_0BFF).contains(&mmio_addr) {
        let periph = mmio_addr & !0x1FF;
        let bucket = (mmio_addr & 0x1FF) >> 5;
        return (periph, bucket);
    }
    // Infineon AURIX DMA: 0xF001_0000..0xF001_FFFF (0x40-byte channel spacing)
    if (0xF001_0000..=0xF001_FFFF).contains(&mmio_addr) {
        let periph = mmio_addr & !0xFFF;
        let bucket = (mmio_addr & 0xFFF) >> 6;
        return (periph, bucket);
    }
    (mmio_addr & !0xFFF, 0)
}

fn merge_models(prev: &MmioRegisterModel, next: &MmioRegisterModel) -> MmioRegisterModel {
    prev.merge(next)
}

#[derive(Clone)]
enum SymVal {
    Expr(BvExpr),
    Pred(BvPred),
    Flags {
        op: FlagOperation,
        lhs: BvExpr,
        rhs: BvExpr,
        bits: u8,
    },
}

fn var_key(v: &VarNode) -> Option<String> {
    match v.space {
        Space::Temp => Some(format!("t:{}", v.offset)),
        Space::Register => v
            .name
            .as_ref()
            .map(|n| format!("r:{}", n.to_ascii_lowercase())),
        _ => None,
    }
}

fn resolve_sym_expr(
    v: &VarNode,
    env: &BTreeMap<String, SymVal>,
    concrete_regs: &BTreeMap<String, u64>,
    default_bits: u8,
) -> Option<BvExpr> {
    let bits = (v.size.clamp(1, 8) as u8 * 8).clamp(8, 64);
    if v.space == Space::Constant {
        return Some(BvExpr::c(v.offset, bits));
    }
    if let Some(key) = var_key(v)
        && let Some(val) = env.get(&key)
    {
        return match val {
            SymVal::Expr(e) => Some(adjust_width(e.clone(), bits)),
            SymVal::Pred(p) => Some(BvExpr::Ite {
                cond: Box::new(p.clone()),
                then_e: Box::new(BvExpr::c(1, bits)),
                else_e: Box::new(BvExpr::c(0, bits)),
            }),
            SymVal::Flags { .. } => None,
        };
    }
    if v.space == Space::Register
        && let Some(name) = &v.name
    {
        let lower = name.to_ascii_lowercase();
        let val = concrete_regs.get(&lower).copied().unwrap_or(0);
        return Some(BvExpr::c(val, bits.max(default_bits)));
    }
    None
}

fn adjust_width(expr: BvExpr, target: u8) -> BvExpr {
    let cur = expr.width();
    if cur == target {
        expr
    } else if cur < target {
        BvExpr::ZExt {
            expr: Box::new(expr),
            to_width: target,
        }
    } else {
        BvExpr::Trunc {
            expr: Box::new(expr),
            to_width: target,
        }
    }
}

fn expr_depends_on_var0(expr: &BvExpr) -> bool {
    match expr {
        BvExpr::Var { id, .. } => *id == 0,
        BvExpr::Const { .. } => false,
        BvExpr::Neg(a)
        | BvExpr::Not(a)
        | BvExpr::ZExt { expr: a, .. }
        | BvExpr::SExt { expr: a, .. }
        | BvExpr::Trunc { expr: a, .. } => expr_depends_on_var0(a),
        BvExpr::Add(a, b)
        | BvExpr::Sub(a, b)
        | BvExpr::Mul(a, b)
        | BvExpr::UDiv(a, b)
        | BvExpr::URem(a, b)
        | BvExpr::And(a, b)
        | BvExpr::Or(a, b)
        | BvExpr::Xor(a, b)
        | BvExpr::Shl(a, b)
        | BvExpr::LShr(a, b)
        | BvExpr::AShr(a, b) => expr_depends_on_var0(a) || expr_depends_on_var0(b),
        BvExpr::Ite {
            cond,
            then_e,
            else_e,
        } => {
            pred_depends_on_var0(cond)
                || expr_depends_on_var0(then_e)
                || expr_depends_on_var0(else_e)
        }
    }
}

fn pred_depends_on_var0(pred: &BvPred) -> bool {
    match pred {
        BvPred::Bool(_) => false,
        BvPred::Not(p) => pred_depends_on_var0(p),
        BvPred::And(a, b) | BvPred::Or(a, b) => pred_depends_on_var0(a) || pred_depends_on_var0(b),
        BvPred::Eq(a, b)
        | BvPred::Ne(a, b)
        | BvPred::ULt(a, b)
        | BvPred::ULe(a, b)
        | BvPred::SLt(a, b)
        | BvPred::SLe(a, b) => expr_depends_on_var0(a) || expr_depends_on_var0(b),
    }
}

fn flag_cond_to_pred(
    op: FlagOperation,
    cond: Condition,
    lhs: &BvExpr,
    rhs: &BvExpr,
    bits: u8,
) -> Option<BvPred> {
    let l = adjust_width(lhs.clone(), bits);
    let r = adjust_width(rhs.clone(), bits);
    let zero = BvExpr::c(0, bits);
    let sign_bit = BvExpr::c(1u64 << (bits - 1), bits);
    match op {
        FlagOperation::And => {
            let anded = BvExpr::And(Box::new(l), Box::new(r));
            match cond {
                Condition::Eq => Some(BvPred::Eq(anded, zero)),
                Condition::Ne => Some(BvPred::Ne(anded, zero)),
                Condition::Mi => Some(BvPred::Ne(
                    BvExpr::And(Box::new(anded), Box::new(sign_bit)),
                    zero,
                )),
                Condition::Pl => Some(BvPred::Eq(
                    BvExpr::And(Box::new(anded), Box::new(sign_bit)),
                    zero,
                )),
                _ => None,
            }
        }
        FlagOperation::AndNot => {
            let anded = BvExpr::And(Box::new(l), Box::new(BvExpr::Not(Box::new(r))));
            match cond {
                Condition::Eq => Some(BvPred::Eq(anded, zero)),
                Condition::Ne => Some(BvPred::Ne(anded, zero)),
                _ => None,
            }
        }
        FlagOperation::Subtract => match cond {
            Condition::Eq => Some(BvPred::Eq(l, r)),
            Condition::Ne => Some(BvPred::Ne(l, r)),
            Condition::Lo => Some(BvPred::ULt(l, r)),
            Condition::Ls => Some(BvPred::ULe(l, r)),
            Condition::Hs => Some(BvPred::Not(Box::new(BvPred::ULt(l, r)))),
            Condition::Hi => Some(BvPred::Not(Box::new(BvPred::ULe(l, r)))),
            Condition::Lt => Some(BvPred::SLt(l, r)),
            Condition::Le => Some(BvPred::SLe(l, r)),
            Condition::Ge => Some(BvPred::Not(Box::new(BvPred::SLt(l, r)))),
            Condition::Gt => Some(BvPred::Not(Box::new(BvPred::SLe(l, r)))),
            Condition::Mi => Some(BvPred::SLt(BvExpr::Sub(Box::new(l), Box::new(r)), zero)),
            Condition::Pl => Some(BvPred::Not(Box::new(BvPred::SLt(
                BvExpr::Sub(Box::new(l), Box::new(r)),
                zero,
            )))),
            _ => None,
        },
        FlagOperation::Add => {
            let sum = BvExpr::Add(Box::new(l), Box::new(r));
            match cond {
                Condition::Eq => Some(BvPred::Eq(sum, zero)),
                Condition::Ne => Some(BvPred::Ne(sum, zero)),
                _ => None,
            }
        }
        _ => None,
    }
}

/// Extract direct bitmask requirements when `pred` constrains `Var(0) & mask` or `(Var(0) >> sh) & mask`.
fn extract_shl_masked_bit(
    expr: &BvExpr,
    expected_zero: bool,
    width_bits: u8,
) -> Option<(u64, u64)> {
    let full = bv_mask(width_bits);
    let BvExpr::And(a, b) = expr else {
        return None;
    };
    let (inner, c) = match (a.as_ref(), b.as_ref()) {
        (inner, BvExpr::Const { value, .. }) | (BvExpr::Const { value, .. }, inner) => {
            (inner, *value)
        }
        _ => return None,
    };
    let mut cur = inner;
    loop {
        match cur {
            BvExpr::ZExt { expr: sub, .. } | BvExpr::Trunc { expr: sub, .. } => cur = sub,
            BvExpr::And(x, y) if x == y => cur = x,
            _ => break,
        }
    }
    let BvExpr::Shl(base, shift_expr) = cur else {
        return None;
    };
    let BvExpr::Const { value: sh_u64, .. } = shift_expr.as_ref() else {
        return None;
    };
    if *sh_u64 >= u64::from(width_bits) {
        return None;
    }
    let unshifted_mask = c >> (*sh_u64 as u32);
    let (m, sh) = unwrap_var0_mask(base, full)?;
    let eff_m = m & unshifted_mask;
    if eff_m == 0 {
        return None;
    }
    if expected_zero {
        Some((0, (eff_m << sh) & full))
    } else {
        let bit = 1u64 << eff_m.trailing_zeros();
        Some(((bit << sh) & full, 0))
    }
}

fn extract_mask_satisfy(pred: &BvPred, width_bits: u8) -> Option<(u64, u64)> {
    let full = bv_mask(width_bits);
    match pred {
        BvPred::Not(inner) => match inner.as_ref() {
            BvPred::Eq(lhs, rhs) => {
                extract_mask_satisfy(&BvPred::Ne(lhs.clone(), rhs.clone()), width_bits)
            }
            BvPred::Ne(lhs, rhs) => {
                extract_mask_satisfy(&BvPred::Eq(lhs.clone(), rhs.clone()), width_bits)
            }
            _ => None,
        },
        BvPred::Eq(lhs, rhs) => {
            let (expr, expected) = match (lhs, rhs) {
                (e, BvExpr::Const { value, .. }) | (BvExpr::Const { value, .. }, e) => (e, *value),
                _ => return None,
            };
            if expected == 0
                && let Some(pair) = extract_shl_masked_bit(expr, true, width_bits)
            {
                return Some(pair);
            }
            extract_expr_mask(expr, expected, full)
        }
        BvPred::Ne(lhs, rhs) => {
            let (expr, not_expected) = match (lhs, rhs) {
                (e, BvExpr::Const { value, .. }) | (BvExpr::Const { value, .. }, e) => (e, *value),
                _ => return None,
            };
            if not_expected == 0 {
                if let Some(pair) = extract_shl_masked_bit(expr, false, width_bits) {
                    return Some(pair);
                }
                // `(x & mask) != 0` -> set all bits in mask (or lowest bit if multi-bit).
                if let Some((mask, shift)) = unwrap_var0_mask(expr, full) {
                    let bit = if mask == 0 {
                        0
                    } else {
                        1u64 << mask.trailing_zeros()
                    };
                    return Some(((bit << shift) & full, 0));
                }
            }
            None
        }
        _ => None,
    }
}

fn unwrap_var0_mask(expr: &BvExpr, full: u64) -> Option<(u64, u32)> {
    match expr {
        BvExpr::Var { id: 0, .. } => Some((full, 0)),
        BvExpr::ZExt { expr: inner, .. } => unwrap_var0_mask(inner, full),
        BvExpr::Trunc {
            expr: inner,
            to_width,
        } => {
            let (m, sh) = unwrap_var0_mask(inner, full)?;
            let trunc_mask = bv_mask(*to_width) << sh;
            Some((m & trunc_mask, sh))
        }
        BvExpr::And(a, b) if a == b => unwrap_var0_mask(a, full),
        BvExpr::And(a, b) => match (a.as_ref(), b.as_ref()) {
            (inner, BvExpr::Const { value, .. }) | (BvExpr::Const { value, .. }, inner) => {
                let (m, sh) = unwrap_var0_mask(inner, full)?;
                Some((m & *value, sh))
            }
            _ => None,
        },
        BvExpr::LShr(inner, shift_expr) => {
            if let BvExpr::Const { value, .. } = shift_expr.as_ref() {
                let (m, sh) = unwrap_var0_mask(inner, full)?;
                let s = (*value as u32).min(63);
                Some((m >> s, sh + s))
            } else {
                None
            }
        }
        BvExpr::Shl(inner, shift_expr) => {
            if let BvExpr::Const { value, .. } = shift_expr.as_ref() {
                let (m, sh) = unwrap_var0_mask(inner, full)?;
                let s = (*value as u32).min(63);
                if sh >= s {
                    Some(((m << s) & full, sh - s))
                } else {
                    None
                }
            } else {
                None
            }
        }
        _ => None,
    }
}

fn extract_expr_mask(expr: &BvExpr, expected: u64, full: u64) -> Option<(u64, u64)> {
    let (mask, shift) = unwrap_var0_mask(expr, full)?;
    let req_set = ((expected & mask) << shift) & full;
    let req_clr = ((mask & !expected) << shift) & full;
    Some((req_set, req_clr))
}

fn solve_exit_predicate(pred: &BvPred, width_bits: u8) -> Option<u64> {
    let full = bv_mask(width_bits);
    if let Some((req_set, req_clr)) = extract_mask_satisfy(pred, width_bits) {
        let candidate = req_set & !req_clr & full;
        let env = BTreeMap::from([(0usize, candidate)]);
        if eval_pred(pred, &env) {
            return Some(candidate);
        }
    }
    let mut env = BTreeMap::new();
    for bit in 0..u32::from(width_bits) {
        for candidate in [1u64 << bit, full ^ (1u64 << bit)] {
            env.insert(0, candidate & full);
            if eval_pred(pred, &env) {
                return Some(candidate & full);
            }
        }
    }
    find_model(pred, &[], &SolverConfig::default())
        .and_then(|m| m.get(&0).copied())
        .map(|v| v & full)
}

fn resolve_concrete_u64(v: &VarNode, concrete: &BTreeMap<String, u64>) -> Option<u64> {
    if v.space == Space::Constant {
        return Some(v.offset);
    }
    var_key(v).and_then(|k| concrete.get(&k).copied())
}

fn update_concrete_vals(insn: &zeus_ir::ZirInsn, concrete: &mut BTreeMap<String, u64>) {
    let Some(dst) = &insn.output else {
        return;
    };
    let Some(key) = var_key(dst) else {
        return;
    };
    let val = match insn.op {
        Op::Copy => insn
            .inputs
            .first()
            .and_then(|v| resolve_concrete_u64(v, concrete)),
        Op::Add | Op::Sub => {
            if let (Some(a), Some(b)) = (insn.inputs.first(), insn.inputs.get(1))
                && let (Some(va), Some(vb)) = (
                    resolve_concrete_u64(a, concrete),
                    resolve_concrete_u64(b, concrete),
                )
            {
                Some(if insn.op == Op::Add {
                    va.wrapping_add(vb)
                } else {
                    va.wrapping_sub(vb)
                })
            } else {
                None
            }
        }
        _ => None,
    };
    if let Some(v) = val {
        concrete.insert(key, v);
    } else {
        concrete.remove(&key);
    }
}

/// Decode an ARMv7-M peripheral bit-band alias (`0x4200_0000..0x43FF_FFFF`) into
/// `(peripheral_word_addr, bit_index)`.
fn decode_arm_bitband_periph(addr: u64) -> Option<(u64, u32)> {
    if !(0x4200_0000..=0x43FF_FFFF).contains(&addr) {
        return None;
    }
    let bwo = addr - 0x4200_0000;
    let byte_off = bwo >> 5;
    let periph_word = 0x4000_0000 + (byte_off & !3);
    let word_bit = (((byte_off & 3) * 8) + ((bwo >> 2) & 7)) as u32;
    Some((periph_word, word_bit))
}

/// Shortest directed BFS distance (in CFG blocks) from `from` to `goal`, capped at `max_hops`.
fn shortest_hops_to(
    func: &ZirFunction,
    from: usize,
    goal: usize,
    max_hops: usize,
) -> Option<usize> {
    if from == goal {
        return Some(0);
    }
    let mut visited = BTreeSet::new();
    let mut q = VecDeque::new();
    visited.insert(from);
    q.push_back((from, 0usize));
    while let Some((cur, depth)) = q.pop_front() {
        if depth >= max_hops {
            continue;
        }
        let blk = func
            .blocks
            .get(cur)
            .filter(|b| b.id == cur)
            .or_else(|| func.blocks.iter().find(|b| b.id == cur))?;
        for &succ in &blk.successors {
            if succ == goal {
                return Some(depth + 1);
            }
            if visited.insert(succ) {
                q.push_back((succ, depth + 1));
            }
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn synthesize_model_for_load(
    func: &ZirFunction,
    start_block_id: usize,
    load_insn_idx: usize,
    mmio_addr: u64,
    load_pc: u64,
    width_bytes: u8,
    regs: &BTreeMap<String, u64>,
    svd: Option<&SvdMap>,
    last_written: Option<u64>,
    escalate_spin: bool,
) -> Option<(MmioRegisterModel, String)> {
    let start_block = func.blocks.get(start_block_id)?;
    let load_insn = start_block.insns.get(load_insn_idx)?;
    let load_addr_node = load_insn.inputs.first()?.clone();
    let out_var = load_insn.output.as_ref()?;
    let out_key = var_key(out_var)?;
    let bits = (width_bytes * 8).clamp(8, 64);
    let width_mask = bv_mask(bits);

    let mut init_concrete: BTreeMap<String, u64> = regs
        .iter()
        .map(|(k, &v)| (format!("r:{}", k.to_ascii_lowercase()), v))
        .collect();
    for insn in start_block.insns.iter().take(load_insn_idx) {
        update_concrete_vals(insn, &mut init_concrete);
    }

    let mut init_env = BTreeMap::new();
    init_env.insert(out_key, SymVal::Expr(BvExpr::v(0, bits)));

    let mut queue = VecDeque::new();
    queue.push_back((start_block_id, load_insn_idx + 1, init_env, init_concrete));
    let mut visited_blocks = BTreeSet::new();
    let mut blocks_explored = 0usize;
    let mut stored_to_ram = false;
    let mut rmw_to_mmio = false;
    let mut passed_to_call = false;
    let mut acc_set = 0u64;
    let mut acc_clr = 0u64;
    let mut has_mask = false;
    let mut first_const: Option<u64> = None;

    while let Some((bid, start_idx, mut env, mut concrete)) = queue.pop_front() {
        if blocks_explored >= MAX_SLICE_BLOCKS || !visited_blocks.insert(bid) {
            continue;
        }
        blocks_explored += 1;
        let Some(block) = func.blocks.get(bid) else {
            continue;
        };
        for (insns_seen, insn) in block.insns.iter().skip(start_idx).enumerate() {
            if insns_seen >= MAX_SLICE_INSNS {
                break;
            }
            update_concrete_vals(insn, &mut concrete);
            match insn.op {
                Op::Copy => {
                    if let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && let Some(key) = var_key(dst)
                    {
                        if let Some(src_key) = var_key(src)
                            && let Some(sv) = env.get(&src_key).cloned()
                        {
                            env.insert(key, sv);
                        } else if let Some(expr) = resolve_sym_expr(src, &env, regs, bits)
                            && expr_depends_on_var0(&expr)
                        {
                            env.insert(key, SymVal::Expr(expr));
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::ZExt => {
                    if let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && let Some(key) = var_key(dst)
                    {
                        if let Some(e) = resolve_sym_expr(src, &env, regs, bits)
                            && expr_depends_on_var0(&e)
                        {
                            let to_w = (dst.size.clamp(1, 8) as u8 * 8).clamp(8, 64);
                            env.insert(
                                key,
                                SymVal::Expr(BvExpr::ZExt {
                                    expr: Box::new(e),
                                    to_width: to_w,
                                }),
                            );
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::SExt => {
                    if let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && let Some(key) = var_key(dst)
                    {
                        if let Some(e) = resolve_sym_expr(src, &env, regs, bits)
                            && expr_depends_on_var0(&e)
                        {
                            let to_w = (dst.size.clamp(1, 8) as u8 * 8).clamp(8, 64);
                            env.insert(
                                key,
                                SymVal::Expr(BvExpr::SExt {
                                    expr: Box::new(e),
                                    to_width: to_w,
                                }),
                            );
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::Trunc => {
                    if let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && let Some(key) = var_key(dst)
                    {
                        if let Some(e) = resolve_sym_expr(src, &env, regs, bits)
                            && expr_depends_on_var0(&e)
                        {
                            let to_w = (dst.size.clamp(1, 8) as u8 * 8).clamp(8, 64);
                            env.insert(
                                key,
                                SymVal::Expr(BvExpr::Trunc {
                                    expr: Box::new(e),
                                    to_width: to_w,
                                }),
                            );
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::Not | Op::Neg => {
                    if let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && let Some(key) = var_key(dst)
                        && let Some(e) = resolve_sym_expr(src, &env, regs, bits)
                        && expr_depends_on_var0(&e)
                    {
                        let wrapped = if insn.op == Op::Not {
                            BvExpr::Not(Box::new(e))
                        } else {
                            BvExpr::Neg(Box::new(e))
                        };
                        env.insert(key, SymVal::Expr(wrapped));
                    }
                }
                Op::And | Op::Or | Op::Xor | Op::Add | Op::Sub | Op::Shl | Op::LShr | Op::AShr => {
                    if let (Some(dst), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let Some(key) = var_key(dst)
                    {
                        if insn.op == Op::Or
                            && key == "r:nzcv"
                            && let Some(ak) = var_key(a)
                            && let Some(SymVal::Flags {
                                op,
                                lhs,
                                rhs,
                                bits: fb,
                            }) = env.get(&ak).cloned()
                        {
                            env.insert(
                                key,
                                SymVal::Flags {
                                    op,
                                    lhs,
                                    rhs,
                                    bits: fb,
                                },
                            );
                            continue;
                        }
                        if let (Some(ea), Some(eb)) = (
                            resolve_sym_expr(a, &env, regs, bits),
                            resolve_sym_expr(b, &env, regs, bits),
                        ) && (expr_depends_on_var0(&ea) || expr_depends_on_var0(&eb))
                        {
                            let w = ea.width().max(eb.width());
                            let ea = adjust_width(ea, w);
                            let eb = adjust_width(eb, w);
                            let combined = match insn.op {
                                Op::And => BvExpr::And(Box::new(ea), Box::new(eb)),
                                Op::Or => BvExpr::Or(Box::new(ea), Box::new(eb)),
                                Op::Xor => BvExpr::Xor(Box::new(ea), Box::new(eb)),
                                Op::Add => BvExpr::Add(Box::new(ea), Box::new(eb)),
                                Op::Sub => BvExpr::Sub(Box::new(ea), Box::new(eb)),
                                Op::Shl => BvExpr::Shl(Box::new(ea), Box::new(eb)),
                                Op::LShr => BvExpr::LShr(Box::new(ea), Box::new(eb)),
                                Op::AShr => BvExpr::AShr(Box::new(ea), Box::new(eb)),
                                _ => unreachable!(),
                            };
                            env.insert(key, SymVal::Expr(combined));
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe => {
                    if let (Some(dst), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let Some(key) = var_key(dst)
                    {
                        if let (Some(ea), Some(eb)) = (
                            resolve_sym_expr(a, &env, regs, bits),
                            resolve_sym_expr(b, &env, regs, bits),
                        ) && (expr_depends_on_var0(&ea) || expr_depends_on_var0(&eb))
                        {
                            let w = ea.width().max(eb.width());
                            let ea = adjust_width(ea, w);
                            let eb = adjust_width(eb, w);
                            let pred = match insn.op {
                                Op::Eq => BvPred::Eq(ea, eb),
                                Op::Ne => BvPred::Ne(ea, eb),
                                Op::ULt => BvPred::ULt(ea, eb),
                                Op::ULe => BvPred::ULe(ea, eb),
                                Op::SLt => BvPred::SLt(ea, eb),
                                Op::SLe => BvPred::SLe(ea, eb),
                                _ => unreachable!(),
                            };
                            env.insert(key, SymVal::Pred(pred));
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::Arm64Flags(kind) => {
                    if let (Some(dst), Some(a), Some(b)) =
                        (&insn.output, insn.inputs.first(), insn.inputs.get(1))
                        && let Some(key) = var_key(dst)
                    {
                        if let (Some(ea), Some(eb)) = (
                            resolve_sym_expr(a, &env, regs, bits),
                            resolve_sym_expr(b, &env, regs, bits),
                        ) && (expr_depends_on_var0(&ea) || expr_depends_on_var0(&eb))
                        {
                            let fb = (a.size.clamp(1, 8) as u8 * 8).clamp(8, 64);
                            env.insert(
                                key,
                                SymVal::Flags {
                                    op: kind,
                                    lhs: adjust_width(ea, fb),
                                    rhs: adjust_width(eb, fb),
                                    bits: fb,
                                },
                            );
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::Arm64Condition(cond) => {
                    if let (Some(dst), Some(src)) = (&insn.output, insn.inputs.first())
                        && let Some(key) = var_key(dst)
                        && let Some(src_key) = var_key(src)
                        && let Some(SymVal::Flags {
                            op,
                            lhs,
                            rhs,
                            bits: fb,
                        }) = env.get(&src_key)
                    {
                        if let Some(pred) = flag_cond_to_pred(*op, cond, lhs, rhs, *fb) {
                            env.insert(key, SymVal::Pred(pred));
                        } else {
                            env.remove(&key);
                        }
                    }
                }
                Op::Store => {
                    if let (Some(addr_node), Some(val_node)) =
                        (insn.inputs.first(), insn.inputs.get(1))
                        && let Some(e) = resolve_sym_expr(val_node, &env, regs, bits)
                        && expr_depends_on_var0(&e)
                    {
                        let sp_val = regs
                            .get("sp")
                            .or_else(|| regs.get("r13"))
                            .or_else(|| regs.get("a10"))
                            .or_else(|| regs.get("r1"))
                            .copied();
                        let is_stack_spill = addr_node.space == Space::Stack
                            || resolve_concrete_u64(addr_node, &concrete).is_some_and(|va| {
                                sp_val.is_some_and(|sp| sp != 0 && va.abs_diff(sp) <= 0x400)
                            });
                        let is_mmio_target = *addr_node == load_addr_node
                            || resolve_concrete_u64(addr_node, &concrete).is_some_and(|va| {
                                va == mmio_addr
                                    || (0x4000_0000..=0x5FFF_FFFF).contains(&va)
                                    || va >= 0xE000_0000
                            });
                        if is_mmio_target {
                            rmw_to_mmio = true;
                        } else if !is_stack_spill {
                            stored_to_ram = true;
                        }
                    }
                }
                Op::Call | Op::CallInd => {
                    let arg_depends = [
                        "r:r0", "r:r1", "r:r2", "r:r3", "r:a4", "r:d4", "r:d5", "r:r6", "r:r7",
                        "r:x0", "r:x1", "r:x2", "r:x3",
                    ]
                    .iter()
                    .any(|k| match env.get(*k) {
                        Some(SymVal::Expr(e)) => expr_depends_on_var0(e),
                        Some(SymVal::Pred(p)) => pred_depends_on_var0(p),
                        _ => false,
                    });
                    if arg_depends {
                        passed_to_call = true;
                    }
                }
                Op::CBranch => {
                    if let (Some(cond_var), Some(target_var)) =
                        (insn.inputs.first(), insn.inputs.get(1))
                        && let Some(cond_key) = var_key(cond_var)
                    {
                        let cond_pred = match env.get(&cond_key) {
                            Some(SymVal::Pred(p)) => Some(p.clone()),
                            Some(SymVal::Expr(e)) => {
                                Some(BvPred::Ne(e.clone(), BvExpr::c(0, e.width())))
                            }
                            _ => None,
                        };
                        if let Some(pred) = cond_pred
                            && pred_depends_on_var0(&pred)
                        {
                            let target_addr = target_var.offset;
                            let taken_block_id = func
                                .blocks
                                .iter()
                                .find(|b| b.start_address == target_addr)
                                .map(|b| b.id);
                            let fallthrough_block_id = block
                                .successors
                                .iter()
                                .copied()
                                .find(|&s| Some(s) != taken_block_id);
                            let taken_loops = target_addr <= load_pc
                                || taken_block_id == Some(start_block_id)
                                || taken_block_id
                                    .and_then(|tb| shortest_hops_to(func, tb, start_block_id, 12))
                                    .is_some_and(|d_t| {
                                        fallthrough_block_id
                                            .and_then(|fb| {
                                                shortest_hops_to(func, fb, start_block_id, 12)
                                            })
                                            .is_none_or(|d_f| d_t < d_f)
                                    });
                            let exit_pred = if taken_loops {
                                BvPred::Not(Box::new(pred.clone()))
                            } else {
                                pred.clone()
                            };
                            if let Some((req_set, req_clr)) = extract_mask_satisfy(&exit_pred, bits)
                            {
                                acc_set |= req_set;
                                acc_clr = (acc_clr | req_clr) & !acc_set;
                                has_mask = true;
                            } else if first_const.is_none()
                                && let Some(val) = solve_exit_predicate(&exit_pred, bits)
                            {
                                first_const = Some(val);
                            }
                        }
                    }
                }
                _ => {
                    if let Some(dst) = &insn.output
                        && let Some(key) = var_key(dst)
                    {
                        env.remove(&key);
                    }
                }
            }
        }
        for &succ in &block.successors {
            if !visited_blocks.contains(&succ) {
                queue.push_back((succ, 0, env.clone(), concrete.clone()));
            }
        }
    }

    if has_mask {
        return Some((
            MmioRegisterModel::MaskSatisfy {
                required_set: acc_set,
                required_clear: acc_clr,
                base_value: 0,
            },
            format!(
                "Multi-block SMT/bitmask spin-exit synthesis at PC 0x{load_pc:X}: set=0x{acc_set:X}, clear=0x{acc_clr:X}"
            ),
        ));
    }

    if let Some(val) = first_const {
        return Some((
            MmioRegisterModel::Constant { value: val },
            format!("Multi-block SMT branch-exit synthesis at PC 0x{load_pc:X}: value=0x{val:X}"),
        ));
    }

    if rmw_to_mmio && !stored_to_ram {
        return Some((
            MmioRegisterModel::Passthrough {
                reset_value: last_written.unwrap_or(0),
            },
            format!("Read-modify-write MMIO control register at PC 0x{load_pc:X} -> Passthrough"),
        ));
    }

    if stored_to_ram || passed_to_call {
        let is_svd_status = svd
            .and_then(|s| s.lookup_access(mmio_addr, width_bytes))
            .is_some_and(|r| {
                let u = r.name.to_ascii_uppercase();
                u.contains("SR") || u.contains("STAT") || u.contains("CR") || u.contains("CFGR")
            });
        if !is_svd_status {
            return Some((
                MmioRegisterModel::FuzzInputStream {
                    width: width_bytes,
                    bitmask: width_mask,
                    default_value: 0,
                },
                format!("Data-flow to RAM/call at PC 0x{load_pc:X} -> FuzzInputStream"),
            ));
        }
    }

    if escalate_spin {
        return Some((
            MmioRegisterModel::ToggleBits {
                initial: 0,
                toggle_mask: width_mask,
            },
            format!("Repeated-poll escalation at PC 0x{load_pc:X} -> ToggleBits"),
        ));
    }

    last_written.map(|w| {
        (
            MmioRegisterModel::Passthrough { reset_value: w },
            format!("Latched passthrough at PC 0x{load_pc:X}"),
        )
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_ir::ZirBlock;

    #[test]
    fn synthesizes_mask_satisfy_from_thumb_spin_loop() {
        let r0 = VarNode::reg("r0", 4);
        let nzcv = VarNode::reg("nzcv", 1);
        let addr_reg = VarNode::reg("r1", 4);
        let t_and = VarNode::temp(1, 1);
        let t_cond = VarNode::temp(2, 1);
        let zir = ZirFunction {
            name: "rcc_wait".into(),
            architecture: Architecture::Thumb,
            is_ssa: false,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x0800_0100,
                insns: vec![
                    zeus_ir::ZirInsn {
                        address: 0x0800_0100,
                        op: Op::Load,
                        output: Some(r0.clone()),
                        inputs: vec![addr_reg],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_0102,
                        op: Op::Arm64Flags(FlagOperation::And),
                        output: Some(t_and),
                        inputs: vec![r0, VarNode::constant(0x0002_0000, 4)],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_0102,
                        op: Op::Copy,
                        output: Some(nzcv.clone()),
                        inputs: vec![VarNode::temp(1, 1)],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_0106,
                        op: Op::Arm64Condition(Condition::Eq),
                        output: Some(t_cond.clone()),
                        inputs: vec![nzcv],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_0106,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![t_cond, VarNode::constant(0x0800_0100, 4)],
                        note: None,
                    },
                ],
                predecessors: vec![0],
                successors: vec![0, 1],
            }],
        };

        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig {
            auto_synthesize: true,
            architecture: Architecture::Thumb,
            endian: Endian::Little,
            ..Default::default()
        });
        let val = engine.handle_read(
            Some(&zir),
            0,
            0,
            0x4002_3800,
            0x0800_0100,
            4,
            &BTreeMap::new(),
        );
        assert_ne!(val & 0x0002_0000, 0);
        let entry = engine
            .model_set
            .lookup(0x4002_3800, 0x0800_0100)
            .expect("synthesized model");
        assert!(matches!(
            entry.model,
            MmioRegisterModel::MaskSatisfy {
                required_set: 0x0002_0000,
                ..
            }
        ));
    }

    #[test]
    fn synthesizes_fuzz_input_stream_when_stored_to_ram() {
        let r0 = VarNode::reg("r0", 1);
        let r1 = VarNode::reg("r1", 4);
        let r2 = VarNode::reg("r2", 4);
        let zir = ZirFunction {
            name: "uart_rx".into(),
            architecture: Architecture::Thumb,
            is_ssa: false,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x0800_0200,
                insns: vec![
                    zeus_ir::ZirInsn {
                        address: 0x0800_0200,
                        op: Op::Load,
                        output: Some(r0.clone()),
                        inputs: vec![r1],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_0202,
                        op: Op::Store,
                        output: None,
                        inputs: vec![r2, r0],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig {
            auto_synthesize: true,
            architecture: Architecture::Thumb,
            endian: Endian::Little,
            ..Default::default()
        });
        engine.set_fuzz_input(&[0x55, 0xAA]);
        assert_eq!(
            engine.handle_read(
                Some(&zir),
                0,
                0,
                0x4001_1004,
                0x0800_0200,
                1,
                &BTreeMap::new()
            ),
            0x55
        );
        assert_eq!(
            engine.handle_read(
                Some(&zir),
                0,
                0,
                0x4001_1004,
                0x0800_0200,
                1,
                &BTreeMap::new()
            ),
            0xAA
        );
    }

    #[test]
    fn multi_block_ten_hop_synthesis_accumulates_masks() {
        let r0 = VarNode::reg("r0", 4);
        let r1 = VarNode::reg("r1", 4);
        let nzcv = VarNode::reg("nzcv", 1);
        let mut blocks = Vec::new();
        blocks.push(ZirBlock {
            id: 0,
            start_address: 0x0800_1000,
            insns: vec![zeus_ir::ZirInsn {
                address: 0x0800_1000,
                op: Op::Load,
                output: Some(r0.clone()),
                inputs: vec![r1],
                note: None,
            }],
            predecessors: vec![],
            successors: vec![1],
        });
        for i in 1..9 {
            blocks.push(ZirBlock {
                id: i,
                start_address: 0x0800_1000 + (i as u64) * 4,
                insns: vec![zeus_ir::ZirInsn {
                    address: 0x0800_1000 + (i as u64) * 4,
                    op: Op::Nop,
                    output: None,
                    inputs: vec![],
                    note: None,
                }],
                predecessors: vec![i - 1],
                successors: vec![i + 1],
            });
        }
        let t_and = VarNode::temp(10, 1);
        let t_cond = VarNode::temp(11, 1);
        blocks.push(ZirBlock {
            id: 9,
            start_address: 0x0800_1024,
            insns: vec![
                zeus_ir::ZirInsn {
                    address: 0x0800_1024,
                    op: Op::Arm64Flags(FlagOperation::And),
                    output: Some(t_and),
                    inputs: vec![r0, VarNode::constant(0x0000_0080, 4)],
                    note: None,
                },
                zeus_ir::ZirInsn {
                    address: 0x0800_1024,
                    op: Op::Copy,
                    output: Some(nzcv.clone()),
                    inputs: vec![VarNode::temp(10, 1)],
                    note: None,
                },
                zeus_ir::ZirInsn {
                    address: 0x0800_1026,
                    op: Op::Arm64Condition(Condition::Eq),
                    output: Some(t_cond.clone()),
                    inputs: vec![nzcv],
                    note: None,
                },
                zeus_ir::ZirInsn {
                    address: 0x0800_1026,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![t_cond, VarNode::constant(0x0800_1000, 4)],
                    note: None,
                },
            ],
            predecessors: vec![8],
            successors: vec![0, 10],
        });
        let zir = ZirFunction {
            name: "deep_poll".into(),
            architecture: Architecture::Thumb,
            is_ssa: false,
            entry: 0,
            blocks,
        };
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig::default());
        let v = engine.handle_read(
            Some(&zir),
            0,
            0,
            0x4001_2000,
            0x0800_1000,
            4,
            &BTreeMap::new(),
        );
        assert_ne!(v & 0x80, 0);
    }

    #[test]
    fn monotonic_counter_and_bitfield_state_machines_progress() {
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig::default());
        // SysTick->VAL (0xE000_E018) automatically synthesizes MonotonicCounter.
        let v0 = engine.handle_read(None, 0, 0, 0xE000_E018, 0x0800_0300, 4, &BTreeMap::new());
        let v1 = engine.handle_read(None, 0, 0, 0xE000_E018, 0x0800_0300, 4, &BTreeMap::new());
        assert_ne!(v0, v1);

        // CAN_RF0R BitfieldStateMachine decrements FIFO count on release write (bit 5 = 0x20).
        engine.model_set.upsert(MmioModelEntry {
            mmio_addr: 0x4000_640C,
            pc_site: 0,
            width: 4,
            peripheral: Some("CAN1".into()),
            register: Some("RF0R".into()),
            model: MmioRegisterModel::BitfieldStateMachine {
                status_set_mask: 0,
                status_clear_mask: 0,
                rx_ready_mask: 0,
                tx_ready_mask: 0,
                coupled_data_addr: None,
                fifo_count_shift: 0,
                fifo_count_mask: 0x3,
                release_write_mask: 0x20,
            },
            synthesis_note: None,
            read_hits: 0,
        });
        engine.set_fuzz_input(&[0x11, 0x22, 0x33]);
        let f0 = engine.handle_read(None, 0, 0, 0x4000_640C, 0x0800_0400, 4, &BTreeMap::new());
        assert_eq!(f0 & 0x3, 3);
        engine.handle_write(0x4000_640C, 0x0800_0404, 1, 4, 0x20, &[]);
        let f1 = engine.handle_read(None, 0, 0, 0x4000_640C, 0x0800_0400, 4, &BTreeMap::new());
        assert_eq!(f1 & 0x3, 2);
    }

    #[test]
    fn concurrent_dma_channels_do_not_clobber_each_other() {
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig::default());
        engine.set_fuzz_input(&[1, 2, 3, 4, 5, 6, 7, 8]);
        let ram = [MmioRange {
            start: 0x2000_0000,
            end: 0x2002_0000,
        }];
        // STM32F1 DMA1 Channel 2 CMAR (0x4002_0028) & Channel 3 CMAR (0x4002_003C)
        engine.handle_write(0x4002_0028, 0x0800_0500, 1, 4, 0x2000_1000, &ram);
        engine.handle_write(0x4002_0024, 0x0800_0504, 2, 4, 4, &ram);
        engine.handle_write(0x4002_003C, 0x0800_0508, 3, 4, 0x2000_2000, &ram);
        engine.handle_write(0x4002_0038, 0x0800_050C, 4, 4, 4, &ram);
        // Enable Channel 2 CCR (0x4002_001C) then Channel 3 CCR (0x4002_0030)
        engine.handle_write(0x4002_001C, 0x0800_0510, 5, 4, 1, &ram);
        engine.handle_write(0x4002_0030, 0x0800_0514, 6, 4, 1, &ram);
        assert_eq!(engine.pending_dma_ram_writes.len(), 2);
        assert_eq!(engine.pending_dma_ram_writes[0].0, 0x2000_1000);
        assert_eq!(engine.pending_dma_ram_writes[1].0, 0x2000_2000);
    }

    #[test]
    fn rmw_mmio_control_register_synthesizes_passthrough_not_fuzz_stream() {
        let r1 = VarNode::reg("r1", 4);
        let r2 = VarNode::reg("r2", 4);
        let t0 = VarNode::temp(0, 4);
        let t1 = VarNode::temp(1, 4);
        let t2 = VarNode::temp(2, 4);
        // Models Thumb: ldr r2, [r1, #0xc]; orr r2, r2, #0x20; str r2, [r1, #0xc]
        let zir = ZirFunction {
            name: "enable_rxneie".into(),
            architecture: Architecture::Thumb,
            is_ssa: false,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x0800_6900,
                insns: vec![
                    zeus_ir::ZirInsn {
                        address: 0x0800_6900,
                        op: Op::Add,
                        output: Some(t0.clone()),
                        inputs: vec![r1.clone(), VarNode::constant(0xC, 4)],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_6900,
                        op: Op::Load,
                        output: Some(r2.clone()),
                        inputs: vec![t0],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_6904,
                        op: Op::Or,
                        output: Some(t1.clone()),
                        inputs: vec![r2.clone(), VarNode::constant(0x20, 4)],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_6904,
                        op: Op::Copy,
                        output: Some(r2.clone()),
                        inputs: vec![t1],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_6908,
                        op: Op::Add,
                        output: Some(t2.clone()),
                        inputs: vec![r1, VarNode::constant(0xC, 4)],
                        note: None,
                    },
                    zeus_ir::ZirInsn {
                        address: 0x0800_6908,
                        op: Op::Store,
                        output: None,
                        inputs: vec![t2, r2],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig {
            auto_synthesize: true,
            architecture: Architecture::Thumb,
            endian: Endian::Little,
            ..Default::default()
        });
        engine.set_fuzz_input(&[0xAA, 0xBB, 0xCC]);
        let regs = BTreeMap::from([("r1".to_owned(), 0x4000_4400u64)]);
        let _ = engine.handle_read(Some(&zir), 0, 0, 0x4000_440C, 0x0800_6900, 4, &regs);
        let entry = engine
            .model_set
            .lookup(0x4000_440C, 0x0800_6900)
            .expect("synthesized RMW model");
        assert!(
            matches!(entry.model, MmioRegisterModel::Passthrough { .. }),
            "expected Passthrough for RMW MMIO control register, got {:?}",
            entry.model
        );
    }

    #[test]
    fn arm_peripheral_bitband_write_sets_rcc_pllon_and_pllrdy() {
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig {
            auto_synthesize: true,
            architecture: Architecture::Thumb,
            endian: Endian::Little,
            ..Default::default()
        });
        // STM32 RCC->CR bit 24 (PLLON) peripheral bit-band alias = 0x4242_0060
        engine.handle_write(0x4242_0060, 0x0800_5460, 1, 4, 1, &[]);
        let rcc_cr = engine.handle_read(None, 0, 0, 0x4002_1000, 0x0800_5470, 4, &BTreeMap::new());
        assert_ne!(rcc_cr & (1 << 24), 0, "PLLON should be set: 0x{rcc_cr:X}");
        assert_ne!(rcc_cr & (1 << 25), 0, "PLLRDY should be set: 0x{rcc_cr:X}");
    }

    #[test]
    fn shl_sign_bit_skip_to_two_hop_loop_latch_synthesizes_mask_satisfy() {
        let r0 = VarNode::reg("r0", 4);
        let r2 = VarNode::reg("r2", 4);
        let nzcv = VarNode::reg("nzcv", 1);
        let t_shl = VarNode::temp(0, 4);
        let t_cond = VarNode::temp(1, 1);
        // Simulate: ldr r2, [r0]; lsls r2, r2, #26; bpl 0x0800_0054 (2-hop loop latch -> 0x0800_002c)
        let zir = ZirFunction {
            name: "poll_uart_sr".into(),
            architecture: Architecture::Thumb,
            is_ssa: false,
            entry: 0,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x0800_002c,
                    insns: vec![
                        zeus_ir::ZirInsn {
                            address: 0x0800_002c,
                            op: Op::Load,
                            output: Some(r2.clone()),
                            inputs: vec![r0],
                            note: None,
                        },
                        zeus_ir::ZirInsn {
                            address: 0x0800_0030,
                            op: Op::Shl,
                            output: Some(t_shl.clone()),
                            inputs: vec![r2.clone(), VarNode::constant(26, 4)],
                            note: None,
                        },
                        zeus_ir::ZirInsn {
                            address: 0x0800_0030,
                            op: Op::Arm64Flags(FlagOperation::And),
                            output: Some(nzcv.clone()),
                            inputs: vec![t_shl.clone(), t_shl],
                            note: None,
                        },
                        zeus_ir::ZirInsn {
                            address: 0x0800_0032,
                            op: Op::Arm64Condition(Condition::Pl),
                            output: Some(t_cond.clone()),
                            inputs: vec![nzcv],
                            note: None,
                        },
                        zeus_ir::ZirInsn {
                            address: 0x0800_0032,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![t_cond, VarNode::constant(0x0800_0054, 4)],
                            note: None,
                        },
                    ],
                    predecessors: vec![3],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x0800_0034,
                    insns: vec![],
                    predecessors: vec![0],
                    successors: vec![2],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x0800_0054,
                    insns: vec![],
                    predecessors: vec![0, 1],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x0800_005c,
                    insns: vec![],
                    predecessors: vec![2],
                    successors: vec![0],
                },
            ],
        };
        let mut engine = MmioRuntimeEngine::new(MmioSynthesisConfig {
            auto_synthesize: true,
            architecture: Architecture::Thumb,
            endian: Endian::Little,
            ..Default::default()
        });
        let val = engine.handle_read(
            Some(&zir),
            0,
            0,
            0x4001_1000,
            0x0800_002c,
            4,
            &BTreeMap::new(),
        );
        assert_ne!(val & 0x20, 0, "expected bit 0x20 set, got 0x{val:X}");
        let entry = engine
            .model_set
            .lookup(0x4001_1000, 0x0800_002c)
            .expect("synthesized mask model");
        assert!(
            matches!(
                entry.model,
                MmioRegisterModel::MaskSatisfy {
                    required_set: 0x20,
                    ..
                }
            ),
            "expected MaskSatisfy(0x20), got {:?}",
            entry.model
        );
    }
}
