use crate::arch::RawOptions;
use serde::{Deserialize, Serialize};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum BankController {
    #[default]
    None,
    GbMbc1,
    GbMbc3,
    GbMbc5,
    NesUxRom,
    NesMmc1,
    NesMmc3,
    SnesLoRom,
    SnesHiRom,
    PsxOverlay,
    TriCoreOvc,
    EcuFlashAlias,
    Custom,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MemoryBank {
    pub id: u16,
    pub name: String,
    pub group: String,
    pub virtual_base: u64,
    pub size: u64,
    pub file_offset: usize,
    pub file_size: usize,
    pub executable: bool,
    pub writable: bool,
    pub active: bool,
    #[serde(default)]
    pub overlay: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub linear_base: Option<u64>,
    #[serde(default)]
    pub controller: BankController,
}

impl MemoryBank {
    /// TC3xx OVC redirects data. Older project files also used this controller
    /// for PFlash aliases, which have distinct instruction-fetch semantics.
    pub fn redirects_tricore_data(&self) -> bool {
        self.controller == BankController::TriCoreOvc
            && self.linear_base.is_some()
            && self.group != "TriCore Mirror"
    }

    pub fn contains_virtual(&self, address: u64) -> bool {
        address >= self.virtual_base && address - self.virtual_base < self.size
    }

    pub fn contains_linear(&self, address: u64) -> bool {
        self.linear_base
            .is_some_and(|base| address >= base && address - base < self.size)
    }

    pub fn virtual_to_linear(&self, vaddr: u64) -> Option<u64> {
        let base = self.linear_base?;
        self.contains_virtual(vaddr)
            .then(|| base.wrapping_add(vaddr - self.virtual_base))
    }

    pub fn linear_to_virtual(&self, laddr: u64) -> Option<u64> {
        let base = self.linear_base?;
        self.contains_linear(laddr)
            .then(|| self.virtual_base.wrapping_add(laddr - base))
    }
}

/// Activate or deactivate the cached and uncached views of one OVC block.
pub fn set_tricore_ovc(banks: &mut [MemoryBank], block: u16, enabled: bool) -> Result<(), String> {
    if !banks
        .iter()
        .any(|b| b.redirects_tricore_data() && b.id == block)
    {
        return Err(format!("OVC block {block} is not mapped."));
    }
    if enabled
        && banks
            .iter()
            .filter(|b| b.redirects_tricore_data() && b.id == block)
            .any(|b| {
                banks.iter().any(|other| {
                    other.redirects_tricore_data()
                        && other.active
                        && other.id != block
                        && other.virtual_base < b.virtual_base.saturating_add(b.size)
                        && b.virtual_base < other.virtual_base.saturating_add(other.size)
                })
            })
    {
        return Err(format!("OVC block {block} overlaps an enabled block."));
    }
    for bank in banks
        .iter_mut()
        .filter(|b| b.redirects_tricore_data() && b.id == block)
    {
        bank.active = enabled;
    }
    Ok(())
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Mapping {
    Image,
    Native {
        offset: usize,
        length: usize,
    },
    Raw {
        offset: usize,
        length: usize,
        options: RawOptions,
        code_start: usize,
        entry: usize,
    },
}

impl Mapping {
    pub fn is_image(self) -> bool {
        matches!(self, Self::Image)
    }
}
