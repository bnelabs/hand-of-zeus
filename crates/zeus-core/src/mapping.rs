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
