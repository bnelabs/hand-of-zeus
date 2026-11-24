use serde::{Deserialize, Serialize};
use std::ops::Range;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Architecture {
    Arm64,
    Arm,
    Thumb,
    X86,
    X86_64,
    RiscV32,
    RiscV64,
    Mips32,
    Mips64,
    Avr,
    Other(u32),
}

impl Architecture {
    pub const RAW: [Self; 10] = [
        Self::Arm64,
        Self::Arm,
        Self::Thumb,
        Self::X86,
        Self::X86_64,
        Self::RiscV32,
        Self::RiscV64,
        Self::Mips32,
        Self::Mips64,
        Self::Avr,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Arm64 => "ARM64",
            Self::Arm => "ARM",
            Self::Thumb => "Thumb",
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
            Self::RiscV32 => "RISC-V 32",
            Self::RiscV64 => "RISC-V 64",
            Self::Mips32 => "MIPS32",
            Self::Mips64 => "MIPS64",
            Self::Avr => "AVR",
            Self::Other(_) => "Unknown CPU",
        }
    }

    pub fn bits(self) -> u8 {
        match self {
            Self::Arm64 | Self::X86_64 | Self::RiscV64 | Self::Mips64 => 64,
            Self::Avr => 16,
            _ => 32,
        }
    }

    pub fn macho(cpu: u32) -> Self {
        match cpu {
            7 => Self::X86,
            0x01000007 => Self::X86_64,
            12 => Self::Arm,
            0x0100000c => Self::Arm64,
            _ => Self::Other(cpu),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum Endian {
    Little,
    Big,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Slice {
    pub architecture: Architecture,
    pub subtype: Option<String>,
    pub range: Range<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RawOptions {
    pub architecture: Architecture,
    pub base: u64,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Section {
    pub group: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub offset: usize,
    pub file_size: usize,
    pub executable: bool,
    pub writable: bool,
}

impl Section {
    pub fn contains(&self, address: u64) -> bool {
        address >= self.address && address - self.address < self.size
    }

    pub fn contains_file_address(&self, address: u64) -> bool {
        address >= self.address && address - self.address < self.file_size as u64
    }

    pub fn bytes<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        file.get(self.offset..self.offset.saturating_add(self.file_size))
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum SymbolKind {
    Function,
    Data,
    Import,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Symbol {
    pub name: String,
    pub address: Option<u64>,
    pub size: u64,
    pub kind: SymbolKind,
}

#[derive(Clone, Debug)]
pub struct Layout {
    pub format: &'static str,
    pub architecture: Architecture,
    pub subtype: Option<String>,
    pub endian: Endian,
    pub bits: u8,
    pub image_base: Option<u64>,
    pub entry: Option<u64>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub libraries: Vec<String>,
    pub function_starts: Vec<u64>,
    pub slice: Range<usize>,
    pub slices: Vec<Slice>,
    pub slice_index: usize,
    pub raw: Option<RawOptions>,
}

impl Layout {
    pub fn new(format: &'static str, architecture: Architecture, endian: Endian, bits: u8) -> Self {
        Self {
            format,
            architecture,
            subtype: None,
            endian,
            bits,
            image_base: None,
            entry: None,
            sections: Vec::new(),
            symbols: Vec::new(),
            libraries: Vec::new(),
            function_starts: Vec::new(),
            slice: 0..0,
            slices: Vec::new(),
            slice_index: 0,
            raw: None,
        }
    }

    pub fn section(&self, address: u64) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.contains(address))
    }

    pub fn file_offset(&self, address: u64) -> Option<usize> {
        let section = self
            .sections
            .iter()
            .find(|s| s.contains_file_address(address))?;
        Some(self.slice.start + section.offset + (address - section.address) as usize)
    }

    pub fn address_at(&self, offset: usize) -> Option<u64> {
        let local = offset.checked_sub(self.slice.start)?;
        let section = self
            .sections
            .iter()
            .find(|s| local >= s.offset && local - s.offset < s.file_size)?;
        Some(section.address + (local - section.offset) as u64)
    }

    pub fn firmware_image(length: usize) -> Self {
        Self::file_bytes("Firmware image", length)
    }

    pub fn file_bytes(format: &'static str, length: usize) -> Self {
        let mut layout = Self::new(format, Architecture::Other(0), Endian::Little, 0);
        layout.slice = 0..length;
        layout.sections.push(Section {
            group: "Image".into(),
            name: "File bytes".into(),
            address: 0,
            size: length as u64,
            offset: 0,
            file_size: length,
            executable: false,
            writable: false,
        });
        layout
    }
}
