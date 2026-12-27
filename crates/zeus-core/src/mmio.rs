#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_REGISTERS: usize = 4096;
const MAX_READ_VALUES: usize = 65_536;
pub const MAX_MMIO_WRITES: usize = 65_536;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct MmioScript {
    pub mmio_reads: BTreeMap<u64, Vec<u64>>,
    /// Map each latched register address to its reset value.
    pub read_returns_last_write: BTreeMap<u64, u64>,
    pub mmio_write_addresses: BTreeSet<u64>,
}

impl MmioScript {
    pub fn is_empty(&self) -> bool {
        self.mmio_reads.is_empty()
            && self.read_returns_last_write.is_empty()
            && self.mmio_write_addresses.is_empty()
    }

    pub fn addresses(&self) -> Result<BTreeSet<u64>, String> {
        let addresses: BTreeSet<_> = self
            .mmio_reads
            .keys()
            .chain(self.read_returns_last_write.keys())
            .chain(&self.mmio_write_addresses)
            .copied()
            .collect();
        let read_count = self
            .mmio_reads
            .values()
            .map(Vec::len)
            .fold(0, usize::saturating_add);
        if addresses.len() > MAX_REGISTERS || read_count > MAX_READ_VALUES {
            return Err("The MMIO script exceeds the register or read-value limit.".into());
        }
        Ok(addresses)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MmioWrite {
    pub address: u64,
    /// Access width in bytes.
    pub width: u8,
    pub value: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct Register {
    reads: VecDeque<u64>,
    latch: Option<u64>,
}

/// State for exact-address, deterministic MMIO accesses in an offline run.
#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct MmioState {
    registers: BTreeMap<u64, Register>,
    writes: Vec<MmioWrite>,
}

fn mask(width: u16) -> Result<u64, String> {
    if !(1..=8).contains(&width) {
        return Err(format!("Unsupported MMIO access width {width}."));
    }
    Ok(u64::MAX >> (64 - u32::from(width) * 8))
}

impl MmioState {
    pub fn new(script: &MmioScript) -> Result<Self, String> {
        let registers = script
            .addresses()?
            .into_iter()
            .map(|address| {
                let reads = script
                    .mmio_reads
                    .get(&address)
                    .map_or_else(VecDeque::new, |values| values.iter().copied().collect());
                let latch = script.read_returns_last_write.get(&address).copied();
                (address, Register { reads, latch })
            })
            .collect();
        Ok(Self {
            registers,
            writes: Vec::new(),
        })
    }

    pub fn read(&mut self, address: u64, width: u16) -> Result<Option<u64>, String> {
        let Some(register) = self.registers.get_mut(&address) else {
            return Ok(None);
        };
        let mask = mask(width)?;
        let value = register
            .reads
            .pop_front()
            .or(register.latch)
            .ok_or_else(|| format!("No scripted MMIO read remains at 0x{address:X}."))?;
        Ok(Some(value & mask))
    }

    pub fn write(&mut self, address: u64, width: u16, value: u64) -> Result<bool, String> {
        let Some(register) = self.registers.get_mut(&address) else {
            return Ok(false);
        };
        let value = value & mask(width)?;
        if self.writes.len() >= MAX_MMIO_WRITES {
            return Err("The MMIO write log reached its limit.".into());
        }
        if let Some(latch) = &mut register.latch {
            *latch = value;
        }
        self.writes.push(MmioWrite {
            address,
            width: width as u8,
            value,
        });
        Ok(true)
    }

    pub fn writes(&self) -> &[MmioWrite] {
        &self.writes
    }
}

/// Synthesized or analyst-pinned peripheral MMIO register behavior model.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum MmioRegisterModel {
    /// Always return a constant value (e.g., chip ID, revision, fixed ready status).
    Constant { value: u64 },
    /// Satisfy bitmask constraints `(val & required_set) == required_set` and `(val & required_clear) == 0`.
    MaskSatisfy {
        required_set: u64,
        required_clear: u64,
        #[serde(default)]
        base_value: u64,
    },
    /// Return the most recently written value to this MMIO register.
    Passthrough {
        #[serde(default)]
        reset_value: u64,
    },
    /// Start at `initial` and XOR `toggle_mask` on every read (e.g., TX-empty / RX-ready alternation).
    ToggleBits {
        #[serde(default)]
        initial: u64,
        toggle_mask: u64,
    },
    /// Draw bytes from the active fuzzer / input stream masked to `bitmask`.
    FuzzInputStream {
        width: u8,
        bitmask: u64,
        #[serde(default)]
        default_value: u64,
    },
    /// Monotonically advancing counter register (SysTick->VAL, DWT->CYCCNT, TIMx->CNT, AURIX STM).
    MonotonicCounter {
        #[serde(default)]
        initial: u64,
        #[serde(default = "default_counter_step")]
        step: i64,
        #[serde(default = "default_u32_mask")]
        mask: u64,
    },
    /// Multi-bit peripheral status/control state machine (RCC, USART_SR, CAN_RF0R, SPI_SR, SysTick->CTRL).
    BitfieldStateMachine {
        #[serde(default)]
        status_set_mask: u64,
        #[serde(default)]
        status_clear_mask: u64,
        #[serde(default)]
        rx_ready_mask: u64,
        #[serde(default)]
        tx_ready_mask: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        coupled_data_addr: Option<u64>,
        #[serde(default)]
        fifo_count_shift: u8,
        #[serde(default)]
        fifo_count_mask: u64,
        #[serde(default)]
        release_write_mask: u64,
    },
}

fn default_counter_step() -> i64 {
    1
}

fn default_u32_mask() -> u64 {
    0xFFFF_FFFF
}

impl MmioRegisterModel {
    pub fn eval_default(&self, last_written: Option<u64>, read_count: u64) -> u64 {
        match self {
            Self::Constant { value } => *value,
            Self::MaskSatisfy {
                required_set,
                required_clear,
                base_value,
            } => (*base_value | *required_set) & !*required_clear,
            Self::Passthrough { reset_value } => last_written.unwrap_or(*reset_value),
            Self::ToggleBits {
                initial,
                toggle_mask,
            } => {
                if read_count.is_multiple_of(2) {
                    *initial
                } else {
                    *initial ^ *toggle_mask
                }
            }
            Self::FuzzInputStream {
                bitmask,
                default_value,
                ..
            } => *default_value & *bitmask,
            Self::MonotonicCounter {
                initial,
                step,
                mask,
            } => initial.wrapping_add((*step as u64).wrapping_mul(read_count)) & *mask,
            Self::BitfieldStateMachine {
                status_set_mask,
                status_clear_mask,
                rx_ready_mask,
                tx_ready_mask,
                ..
            } => {
                let base = last_written.unwrap_or(0);
                (base | *status_set_mask | *tx_ready_mask | *rx_ready_mask) & !*status_clear_mask
            }
        }
    }

    /// Merge two synthesized MMIO register models observed for the same peripheral address.
    pub fn merge(&self, next: &Self) -> Self {
        match (self, next) {
            (
                Self::MaskSatisfy {
                    required_set: s1,
                    required_clear: c1,
                    base_value: b1,
                },
                Self::MaskSatisfy {
                    required_set: s2,
                    required_clear: c2,
                    base_value: b2,
                },
            ) => Self::MaskSatisfy {
                required_set: *s1 | *s2,
                required_clear: (*c1 | *c2) & !(*s1 | *s2),
                base_value: *b1 | *b2,
            },
            (
                Self::BitfieldStateMachine {
                    status_set_mask: s1,
                    status_clear_mask: c1,
                    rx_ready_mask: r1,
                    tx_ready_mask: t1,
                    coupled_data_addr: d1,
                    fifo_count_shift: fs1,
                    fifo_count_mask: fm1,
                    release_write_mask: rw1,
                },
                Self::MaskSatisfy {
                    required_set,
                    required_clear,
                    ..
                },
            )
            | (
                Self::MaskSatisfy {
                    required_set,
                    required_clear,
                    ..
                },
                Self::BitfieldStateMachine {
                    status_set_mask: s1,
                    status_clear_mask: c1,
                    rx_ready_mask: r1,
                    tx_ready_mask: t1,
                    coupled_data_addr: d1,
                    fifo_count_shift: fs1,
                    fifo_count_mask: fm1,
                    release_write_mask: rw1,
                },
            ) => Self::BitfieldStateMachine {
                status_set_mask: *s1 | *required_set,
                status_clear_mask: (*c1 | *required_clear) & !(*s1 | *required_set),
                rx_ready_mask: *r1,
                tx_ready_mask: *t1,
                coupled_data_addr: *d1,
                fifo_count_shift: *fs1,
                fifo_count_mask: *fm1,
                release_write_mask: *rw1,
            },
            (
                Self::BitfieldStateMachine {
                    status_set_mask: s1,
                    status_clear_mask: c1,
                    rx_ready_mask: r1,
                    tx_ready_mask: t1,
                    coupled_data_addr: d1,
                    fifo_count_shift: fs1,
                    fifo_count_mask: fm1,
                    release_write_mask: rw1,
                },
                Self::BitfieldStateMachine {
                    status_set_mask: s2,
                    status_clear_mask: c2,
                    rx_ready_mask: r2,
                    tx_ready_mask: t2,
                    coupled_data_addr: d2,
                    fifo_count_shift: fs2,
                    fifo_count_mask: fm2,
                    release_write_mask: rw2,
                },
            ) => Self::BitfieldStateMachine {
                status_set_mask: *s1 | *s2,
                status_clear_mask: (*c1 | *c2) & !(*s1 | *s2),
                rx_ready_mask: *r1 | *r2,
                tx_ready_mask: *t1 | *t2,
                coupled_data_addr: (*d1).or(*d2),
                fifo_count_shift: if *fm1 != 0 { *fs1 } else { *fs2 },
                fifo_count_mask: *fm1 | *fm2,
                release_write_mask: *rw1 | *rw2,
            },
            (Self::Constant { value: a }, Self::Constant { value: b }) if a != b => {
                Self::MaskSatisfy {
                    required_set: *a | *b,
                    required_clear: 0,
                    base_value: *a | *b,
                }
            }
            (
                Self::Constant { value },
                Self::MaskSatisfy {
                    required_set,
                    required_clear,
                    base_value,
                },
            )
            | (
                Self::MaskSatisfy {
                    required_set,
                    required_clear,
                    base_value,
                },
                Self::Constant { value },
            ) => Self::MaskSatisfy {
                required_set: *required_set | *value,
                required_clear: *required_clear & !*value,
                base_value: *base_value | *value,
            },
            (mask @ Self::MaskSatisfy { .. }, Self::Passthrough { .. })
            | (Self::Passthrough { .. }, mask @ Self::MaskSatisfy { .. }) => mask.clone(),
            (
                bf @ Self::BitfieldStateMachine { .. },
                Self::Passthrough { .. } | Self::Constant { .. },
            )
            | (
                Self::Passthrough { .. } | Self::Constant { .. },
                bf @ Self::BitfieldStateMachine { .. },
            ) => bf.clone(),
            (
                Self::FuzzInputStream {
                    width: w1,
                    bitmask: m1,
                    default_value: d1,
                },
                Self::FuzzInputStream {
                    width: w2,
                    bitmask: m2,
                    default_value: d2,
                },
            ) => Self::FuzzInputStream {
                width: (*w1).max(*w2),
                bitmask: *m1 | *m2,
                default_value: *d1 | *d2,
            },
            (
                fuzz @ Self::FuzzInputStream { .. },
                Self::Passthrough { .. } | Self::Constant { .. },
            )
            | (
                Self::Passthrough { .. } | Self::Constant { .. },
                fuzz @ Self::FuzzInputStream { .. },
            ) => fuzz.clone(),
            (
                cnt @ Self::MonotonicCounter { .. },
                Self::Passthrough { .. } | Self::Constant { .. },
            ) => cnt.clone(),
            _ => next.clone(),
        }
    }
}

/// Hardware clock/PLL/SysTick register semantics shared across Cortex-M rehosts.
pub fn cortex_m_hw_clock_read(
    mmio_addr: u64,
    written: u64,
    tick: u64,
    width_mask: u64,
) -> Option<u64> {
    let v = match mmio_addr {
        // STM32F1/F4 RCC->CR: HSIRDY (bit 1), HSERDY (bit 17), PLLRDY (bit 25), PLLI2SRDY (bit 27)
        0x4002_1000 | 0x4002_3800 => written | ((written & 0x0501_0001) << 1) | 0x0000_0003,
        // STM32 RCC->CFGR: SWS [3:2] mirrors SW [1:0]
        0x4002_1004 | 0x4002_3808 => (written & !0xC) | ((written & 0x3) << 2),
        // STM32 RCC->BDCR / CSR: LSERDY / LSIRDY
        0x4002_1020 | 0x4002_1024 | 0x4002_3870 | 0x4002_3874 => written | ((written & 0x1) << 1),
        // STM32F1/F4 FLASH->ACR: readback passthrough (wait states / prefetch)
        0x4002_2000 | 0x4002_3C00 => written,
        // Atmel SAM3X8E PMC_SR: MOSCXTS | LOCKA | MCKRDY | MOSCSELS | MOSCRCS | PCKRDY
        0x400E_0668 => written | 0x0003_000F,
        // ARMv7-M SysTick->CTRL: pulse COUNTFLAG (bit 16)
        0xE000_E010 => written | if (tick & 1) != 0 { 0x1_0000 } else { 0 },
        // ARMv7-M SysTick->VAL: monotonic down-counter
        0xE000_E018 => (0x00FF_FFFF_u64.wrapping_sub(tick.wrapping_mul(64))) & 0x00FF_FFFF,
        _ => return None,
    };
    Some(v & width_mask)
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MmioModelEntry {
    pub mmio_addr: u64,
    #[serde(default)]
    pub pc_site: u64,
    pub width: u8,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub peripheral: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub register: Option<String>,
    pub model: MmioRegisterModel,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub synthesis_note: Option<String>,
    #[serde(default)]
    pub read_hits: u64,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MmioRange {
    pub start: u64,
    pub end: u64,
}

impl MmioRange {
    pub fn contains(&self, addr: u64) -> bool {
        addr >= self.start && addr <= self.end
    }
}

/// Detected or configured DMA RX ring / buffer-transfer descriptor.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DmaRingSpec {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ctrl_addr: Option<u64>,
    pub addr_reg: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub len_reg: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub status_reg: Option<u64>,
    #[serde(default)]
    pub status_ready_mask: u64,
    #[serde(default)]
    pub default_buf_addr: u64,
    #[serde(default = "default_dma_max_len")]
    pub max_len: usize,
}

fn default_dma_max_len() -> usize {
    256
}

/// Deterministic IRQ scheduling configuration for polling/RTOS ECU firmware.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct IrqScheduleConfig {
    pub enabled: bool,
    pub period_steps: u64,
    pub vector_table_base: u64,
    #[serde(default)]
    pub active_vectors: Vec<u32>,
    #[serde(default = "default_true")]
    pub trigger_on_wfi: bool,
    #[serde(default = "default_max_irqs")]
    pub max_irqs_per_run: u32,
}

fn default_true() -> bool {
    true
}

fn default_max_irqs() -> u32 {
    32
}

impl Default for IrqScheduleConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            period_steps: 2_500,
            vector_table_base: 0,
            active_vectors: Vec::new(),
            trigger_on_wfi: true,
            max_irqs_per_run: 32,
        }
    }
}

/// Serializable collection of synthesized MMIO models, DMA rings, and IRQ schedule.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MmioModelSet {
    #[serde(default)]
    pub architecture: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub device_name: Option<String>,
    #[serde(default)]
    pub allowed_ranges: Vec<MmioRange>,
    #[serde(default)]
    pub entries: Vec<MmioModelEntry>,
    #[serde(default)]
    pub dma_rings: Vec<DmaRingSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub irq_schedule: Option<IrqScheduleConfig>,
}

impl MmioModelSet {
    pub fn default_bare_metal_ranges() -> Vec<MmioRange> {
        vec![
            MmioRange {
                start: 0x4000_0000,
                end: 0x5FFF_FFFF,
            },
            MmioRange {
                start: 0xE000_0000,
                end: 0xE00F_FFFF,
            },
            MmioRange {
                start: 0xF000_0000,
                end: 0xFFFF_FFFF,
            },
        ]
    }

    pub fn default_ranges_for_arch(arch: crate::arch::Architecture) -> Vec<MmioRange> {
        match arch {
            crate::arch::Architecture::Arm | crate::arch::Architecture::Thumb => vec![
                MmioRange {
                    start: 0x4000_0000,
                    end: 0x5FFF_FFFF,
                },
                MmioRange {
                    start: 0xE000_0000,
                    end: 0xE00F_FFFF,
                },
            ],
            _ => Self::default_bare_metal_ranges(),
        }
    }

    pub fn is_mmio_address(&self, addr: u64) -> bool {
        if self.entries.iter().any(|e| e.mmio_addr == addr) {
            return true;
        }
        if self.allowed_ranges.is_empty() {
            Self::default_bare_metal_ranges()
                .iter()
                .any(|r| r.contains(addr))
        } else {
            self.allowed_ranges.iter().any(|r| r.contains(addr))
        }
    }

    pub fn lookup(&self, mmio_addr: u64, pc_site: u64) -> Option<&MmioModelEntry> {
        self.entries
            .iter()
            .find(|e| e.mmio_addr == mmio_addr && e.pc_site == pc_site)
            .or_else(|| {
                self.entries
                    .iter()
                    .find(|e| e.mmio_addr == mmio_addr && e.pc_site == 0)
            })
            .or_else(|| self.entries.iter().find(|e| e.mmio_addr == mmio_addr))
    }

    pub fn lookup_mut(&mut self, mmio_addr: u64, pc_site: u64) -> Option<&mut MmioModelEntry> {
        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.mmio_addr == mmio_addr && e.pc_site == pc_site)
        {
            return self.entries.get_mut(idx);
        }
        if let Some(idx) = self
            .entries
            .iter()
            .position(|e| e.mmio_addr == mmio_addr && e.pc_site == 0)
        {
            return self.entries.get_mut(idx);
        }
        let idx = self.entries.iter().position(|e| e.mmio_addr == mmio_addr)?;
        self.entries.get_mut(idx)
    }

    pub fn upsert(&mut self, entry: MmioModelEntry) {
        if let Some(existing) = self
            .entries
            .iter_mut()
            .find(|e| e.mmio_addr == entry.mmio_addr && e.pc_site == entry.pc_site)
        {
            *existing = entry;
        } else {
            self.entries.push(entry);
            self.entries.sort_by_key(|e| (e.mmio_addr, e.pc_site));
        }
    }

    pub fn to_json(&self) -> Result<String, String> {
        serde_json::to_string_pretty(self).map_err(|e| format!("Serialize MmioModelSet: {e}"))
    }

    pub fn from_json(json: &str) -> Result<Self, String> {
        serde_json::from_str(json).map_err(|e| format!("Deserialize MmioModelSet: {e}"))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fifo_latch_and_width_are_deterministic() {
        let mut state = MmioState::new(&MmioScript {
            mmio_reads: BTreeMap::from([(0x40, vec![0x1234, 0x7890]), (0x44, vec![1])]),
            read_returns_last_write: BTreeMap::from([(0x40, 0x5678)]),
            ..MmioScript::default()
        })
        .unwrap();
        assert_eq!(state.read(0x40, 1).unwrap(), Some(0x34));
        assert!(state.write(0x40, 2, 0x123456).unwrap());
        assert_eq!(state.read(0x40, 4).unwrap(), Some(0x7890));
        assert_eq!(state.read(0x40, 4).unwrap(), Some(0x3456));
        assert_eq!(state.read(0x100, 1).unwrap(), None);
        assert_eq!(state.read(0x44, 4).unwrap(), Some(1));
        assert!(state.read(0x44, 4).is_err());
        assert_eq!(
            state.writes(),
            &[MmioWrite {
                address: 0x40,
                width: 2,
                value: 0x3456
            }]
        );
    }
}
