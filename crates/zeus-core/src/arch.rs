use crate::mapping::MemoryBank;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::Arc,
};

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
    Mos6502,
    Wdc65816,
    Z80,
    Sm83,
    M68k,
    PowerPc32,
    PowerPc64,
    SuperH,
    Xtensa,
    TriCore,
    Mcs51,
    Sparc32,
    Sparc64,
    S390x,
    Hexagon,
    Ebpf,
    Wasm,
    CellSpu,
    PowerPcVle,
    Rh850,
    Other(u32),
    Hcs12,
    C166,
    Rx,
}

impl Architecture {
    pub const RAW: [Self; 33] = [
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
        Self::Mos6502,
        Self::Wdc65816,
        Self::Z80,
        Self::Sm83,
        Self::M68k,
        Self::PowerPc32,
        Self::PowerPc64,
        Self::SuperH,
        Self::Xtensa,
        Self::TriCore,
        Self::Mcs51,
        Self::Sparc32,
        Self::Sparc64,
        Self::S390x,
        Self::Hexagon,
        Self::Ebpf,
        Self::Wasm,
        Self::CellSpu,
        Self::PowerPcVle,
        Self::Rh850,
        Self::Hcs12,
        Self::C166,
        Self::Rx,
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
            Self::Mos6502 => "6502",
            Self::Wdc65816 => "65C816",
            Self::Z80 => "Z80",
            Self::Sm83 => "SM83 (Game Boy)",
            Self::M68k => "m68k",
            Self::PowerPc32 => "PowerPC 32",
            Self::PowerPc64 => "PowerPC 64",
            Self::SuperH => "SuperH",
            Self::Xtensa => "Xtensa",
            Self::TriCore => "TriCore",
            Self::Mcs51 => "8051",
            Self::Sparc32 => "SPARC 32",
            Self::Sparc64 => "SPARC 64",
            Self::S390x => "s390x",
            Self::Hexagon => "Hexagon",
            Self::Ebpf => "eBPF",
            Self::Wasm => "WebAssembly",
            Self::CellSpu => "Cell SPU",
            Self::PowerPcVle => "PowerPC VLE",
            Self::Rh850 => "Renesas RH850",
            Self::Hcs12 => "HCS12",
            Self::C166 => "C166",
            Self::Rx => "Renesas RX",
            Self::Other(_) => "Unknown CPU",
        }
    }

    pub fn bits(self) -> u8 {
        match self {
            Self::Arm64
            | Self::X86_64
            | Self::RiscV64
            | Self::Mips64
            | Self::PowerPc64
            | Self::Sparc64
            | Self::S390x
            | Self::Ebpf => 64,
            Self::Avr
            | Self::Mos6502
            | Self::Wdc65816
            | Self::Z80
            | Self::Sm83
            | Self::Mcs51
            | Self::Hcs12
            | Self::C166 => 16,
            _ => 32,
        }
    }

    pub fn default_endian(self) -> Endian {
        match self {
            Self::M68k
            | Self::PowerPc32
            | Self::PowerPc64
            | Self::PowerPcVle
            | Self::Sparc32
            | Self::Sparc64
            | Self::S390x
            | Self::CellSpu
            | Self::Hcs12 => Endian::Big,
            _ => Endian::Little,
        }
    }

    pub fn from_name(name: &str) -> Option<Self> {
        let lower = name.trim().to_ascii_lowercase();
        match lower.as_str() {
            "arm64" | "aarch64" => Some(Self::Arm64),
            "arm" | "arm32" | "armv7" => Some(Self::Arm),
            "thumb" | "thumb2" => Some(Self::Thumb),
            "x86" | "i386" | "x86_32" => Some(Self::X86),
            "x86_64" | "x86-64" | "amd64" | "x64" => Some(Self::X86_64),
            "riscv32" | "rv32" => Some(Self::RiscV32),
            "riscv64" | "rv64" | "riscv" => Some(Self::RiscV64),
            "mips32" | "mips" => Some(Self::Mips32),
            "mips64" => Some(Self::Mips64),
            "avr" => Some(Self::Avr),
            "6502" | "mos6502" => Some(Self::Mos6502),
            "65816" | "65c816" | "wdc65816" => Some(Self::Wdc65816),
            "z80" => Some(Self::Z80),
            "sm83" | "gb" | "gameboy" => Some(Self::Sm83),
            "m68k" | "68k" | "68000" => Some(Self::M68k),
            "ppc" | "ppc32" | "powerpc" | "powerpc32" => Some(Self::PowerPc32),
            "ppc64" | "powerpc64" => Some(Self::PowerPc64),
            "sh" | "sh2" | "sh4" | "superh" => Some(Self::SuperH),
            "xtensa" | "esp32" => Some(Self::Xtensa),
            "tricore" => Some(Self::TriCore),
            "8051" | "mcs51" => Some(Self::Mcs51),
            "sparc" | "sparc32" => Some(Self::Sparc32),
            "sparc64" | "sparcv9" => Some(Self::Sparc64),
            "s390x" | "s390" => Some(Self::S390x),
            "hexagon" | "q6" => Some(Self::Hexagon),
            "ebpf" | "bpf" => Some(Self::Ebpf),
            "wasm" | "webassembly" => Some(Self::Wasm),
            "spu" | "cellspu" | "cell_spu" | "cell-spu" => Some(Self::CellSpu),
            "ppcvle" | "ppc32vle" | "ppc-vle" | "vle" | "mpc5xxx" | "powerpc vle" => {
                Some(Self::PowerPcVle)
            }
            "rh850" | "v850" | "v850e" | "v850e2" | "renesas rh850" => Some(Self::Rh850),
            "hcs12" | "hc12" | "68hc12" | "s12" | "s12x" | "hcs12x" => Some(Self::Hcs12),
            "c166" | "c167" | "st10" | "xc166" | "xc16x" => Some(Self::C166),
            "rx" | "rxv1" | "rxv2" | "rxv3" | "renesas rx" => Some(Self::Rx),
            _ => None,
        }
    }

    pub fn macho(cpu: u32) -> Self {
        match cpu {
            6 => Self::M68k,
            7 => Self::X86,
            0x01000007 => Self::X86_64,
            12 => Self::Arm,
            0x0100000c => Self::Arm64,
            18 => Self::PowerPc32,
            0x01000012 => Self::PowerPc64,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub endian: Option<Endian>,
}

impl RawOptions {
    pub fn resolved_endian(self) -> Endian {
        self.endian
            .unwrap_or_else(|| self.architecture.default_endian())
    }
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
    /// Optional owned/decompressed/byte-swapped bytes overriding `file[offset..offset+file_size]`.
    pub data: Option<Arc<[u8]>>,
}

impl Section {
    pub fn backed_size(&self) -> usize {
        self.data.as_ref().map_or(self.file_size, |d| d.len())
    }

    pub fn contains(&self, address: u64) -> bool {
        address >= self.address && address - self.address < self.size
    }

    pub fn contains_file_address(&self, address: u64) -> bool {
        address >= self.address && address - self.address < self.backed_size() as u64
    }

    pub fn bytes<'a>(&'a self, file: &'a [u8]) -> &'a [u8] {
        if let Some(data) = &self.data {
            return data.as_ref();
        }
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Symbol {
    pub name: String,
    pub address: Option<u64>,
    pub size: u64,
    pub kind: SymbolKind,
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum PeSymbol {
    Name(String),
    Ordinal(u32),
}

#[derive(Clone, Debug)]
pub enum PeExportTarget {
    Address(u64),
    Forward { library: String, symbol: PeSymbol },
}

#[derive(Clone, Debug)]
pub struct PeExport {
    pub ordinal: u32,
    pub names: Vec<String>,
    pub target: PeExportTarget,
}

#[derive(Clone, Debug)]
pub struct PeTlsTemplate {
    /// File offsets relative to the selected PE slice.
    pub initialized: Range<usize>,
    pub index: u64,
    pub zero_fill: u64,
    pub alignment: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DscPacMeta {
    pub target_va: u64,
    pub key: String,
    pub diversity: u16,
    pub addr_div: bool,
    pub slide_version: u32,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct DebugIdentity {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub macho_uuid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub elf_build_id: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_pdb_guid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_pdb_age: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pe_pdb_path: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash, Serialize, Deserialize)]
pub enum WasmValType {
    I32,
    I64,
    F32,
    F64,
    V128,
    FuncRef,
    ExternRef,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmFuncType {
    pub params: Vec<WasmValType>,
    pub results: Vec<WasmValType>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum WasmImportKind {
    Function,
    Table,
    Memory,
    Global,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmImport {
    pub module: String,
    pub name: String,
    pub kind: WasmImportKind,
    pub type_idx: u32,
    pub func_idx: Option<u32>,
    pub va: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmTable {
    pub min: u32,
    pub max: Option<u32>,
    pub entries: Vec<Option<u32>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmMemory {
    pub min_pages: u32,
    pub max_pages: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmGlobal {
    pub val_type: WasmValType,
    pub mutable: bool,
    pub init_value: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmExport {
    pub name: String,
    pub kind: u8,
    pub index: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct WasmFuncInfo {
    pub func_idx: u32,
    pub type_idx: u32,
    pub va: u64,
    pub size: u64,
    pub locals: Vec<WasmValType>,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Default, Serialize, Deserialize)]
pub struct WasmModuleInfo {
    pub types: Vec<WasmFuncType>,
    pub imports: Vec<WasmImport>,
    pub imported_func_count: u32,
    pub tables: Vec<WasmTable>,
    pub memories: Vec<WasmMemory>,
    pub globals: Vec<WasmGlobal>,
    pub exports: Vec<WasmExport>,
    pub start_func: Option<u32>,
    pub functions: Vec<WasmFuncInfo>,
    pub data_count: Option<u32>,
}

impl WasmModuleInfo {
    pub fn func_va(&self, func_idx: u32) -> Option<u64> {
        if func_idx < self.imported_func_count {
            self.imports
                .iter()
                .find(|imp| imp.kind == WasmImportKind::Function && imp.func_idx == Some(func_idx))
                .and_then(|imp| imp.va)
        } else {
            let def_idx = usize::try_from(func_idx - self.imported_func_count).ok()?;
            self.functions.get(def_idx).map(|f| f.va)
        }
    }

    pub fn func_type_idx(&self, func_idx: u32) -> Option<u32> {
        if func_idx < self.imported_func_count {
            self.imports
                .iter()
                .find(|imp| imp.kind == WasmImportKind::Function && imp.func_idx == Some(func_idx))
                .map(|imp| imp.type_idx)
        } else {
            let def_idx = usize::try_from(func_idx - self.imported_func_count).ok()?;
            self.functions.get(def_idx).map(|f| f.type_idx)
        }
    }

    pub fn func_type(&self, type_idx: u32) -> Option<&WasmFuncType> {
        usize::try_from(type_idx)
            .ok()
            .and_then(|i| self.types.get(i))
    }

    pub fn func_by_va(&self, va: u64) -> Option<&WasmFuncInfo> {
        self.functions.iter().find(|f| f.va == va)
    }

    pub fn import_by_va(&self, va: u64) -> Option<&WasmImport> {
        self.imports
            .iter()
            .find(|imp| imp.kind == WasmImportKind::Function && imp.va == Some(va))
    }

    pub fn call_indirect_candidates(&self, table_idx: u32, type_idx: u32) -> Vec<(u32, u64)> {
        let Some(table) = usize::try_from(table_idx)
            .ok()
            .and_then(|i| self.tables.get(i))
        else {
            return Vec::new();
        };
        let mut out = Vec::new();
        for (slot, entry) in table.entries.iter().enumerate() {
            if let Some(fidx) = *entry
                && self.func_type_idx(fidx) == Some(type_idx)
                && let Some(va) = self.func_va(fidx)
                && let Ok(slot_u32) = u32::try_from(slot)
            {
                out.push((slot_u32, va));
            }
        }
        out
    }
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
    pub unwind_ends: BTreeMap<u64, u64>,
    /// File-backed Itanium exception tables referenced by a frame description.
    pub itanium_lsda: BTreeMap<u64, u64>,
    /// DWARF sections outside the virtual address space, relative to the selected slice.
    pub dwarf_sections: BTreeMap<String, Range<usize>>,
    pub debug_void_functions: BTreeSet<u64>,
    pub macho_chained_fixups: Option<Range<usize>>,
    pub macho_rpaths: Vec<String>,
    pub macho_reexports: Vec<String>,
    pub macho_got_imports: BTreeMap<u64, String>,
    pub macho_export_reexports: BTreeMap<String, (String, String)>,
    pub elf_soname: Option<String>,
    /// A linked Arm ELF declares the VFP variant of AAPCS32 in e_flags.
    pub elf_arm_vfp_abi: bool,
    pub elf_rpath: Vec<String>,
    pub elf_runpath: Vec<String>,
    pub elf_got_imports: BTreeMap<u64, String>,
    pub elf_ifuncs: BTreeMap<u64, u64>,
    pub elf_weak_symbols: BTreeSet<String>,
    pub dsc_pac_pointers: BTreeMap<u64, DscPacMeta>,
    /// PE SizeOfImage, including the headers and the reserved gaps between sections.
    pub pe_image_size: Option<u64>,
    pub pe_exports: Vec<PeExport>,
    pub pe_ordinal_imports: BTreeMap<u64, u16>,
    pub pe_is_dll: bool,
    /// At least one of the import and IAT directory RVAs is nonzero.
    pub pe_has_import_or_iat: bool,
    pub pe_tls_callbacks: Vec<u64>,
    pub pe_tls_template: Option<PeTlsTemplate>,
    pub pe_base_relocations: Option<Range<usize>>,
    pub pe_unwind_info: BTreeMap<u64, u64>,
    /// Entry addresses referenced by validated Win64 C exception tables.
    pub pe_seh_funclets: Vec<u64>,
    pub debug_identity: DebugIdentity,
    pub slice: Range<usize>,
    pub slices: Vec<Slice>,
    pub slice_index: usize,
    pub raw: Option<RawOptions>,
    pub banks: Vec<MemoryBank>,
    pub wasm: Option<Box<WasmModuleInfo>>,
    pub mode_spans: Vec<ModeSpan>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ModeSpan {
    pub start: u64,
    pub end: u64,
    pub architecture: Architecture,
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
            unwind_ends: BTreeMap::new(),
            itanium_lsda: BTreeMap::new(),
            dwarf_sections: BTreeMap::new(),
            debug_void_functions: BTreeSet::new(),
            macho_chained_fixups: None,
            macho_rpaths: Vec::new(),
            macho_reexports: Vec::new(),
            macho_got_imports: BTreeMap::new(),
            macho_export_reexports: BTreeMap::new(),
            elf_soname: None,
            elf_arm_vfp_abi: false,
            elf_rpath: Vec::new(),
            elf_runpath: Vec::new(),
            elf_got_imports: BTreeMap::new(),
            elf_ifuncs: BTreeMap::new(),
            elf_weak_symbols: BTreeSet::new(),
            dsc_pac_pointers: BTreeMap::new(),
            pe_image_size: None,
            pe_exports: Vec::new(),
            pe_ordinal_imports: BTreeMap::new(),
            pe_is_dll: false,
            pe_has_import_or_iat: false,
            pe_tls_callbacks: Vec::new(),
            pe_tls_template: None,
            pe_base_relocations: None,
            pe_unwind_info: BTreeMap::new(),
            pe_seh_funclets: Vec::new(),
            debug_identity: DebugIdentity::default(),
            slice: 0..0,
            slices: Vec::new(),
            slice_index: 0,
            raw: None,
            banks: Vec::new(),
            wasm: None,
            mode_spans: Vec::new(),
        }
    }

    pub fn architecture_at(&self, address: u64) -> Architecture {
        if let Ok(idx) = self.mode_spans.binary_search_by(|span| {
            if address < span.start {
                std::cmp::Ordering::Greater
            } else if address >= span.end {
                std::cmp::Ordering::Less
            } else {
                std::cmp::Ordering::Equal
            }
        }) {
            return self.mode_spans[idx].architecture;
        }
        self.architecture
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
            .find(|s| s.data.is_none() && s.contains_file_address(address))?;
        Some(self.slice.start + section.offset + (address - section.address) as usize)
    }

    pub fn address_at(&self, offset: usize) -> Option<u64> {
        let local = offset.checked_sub(self.slice.start)?;
        let section = self
            .sections
            .iter()
            .find(|s| s.data.is_none() && local >= s.offset && local - s.offset < s.file_size)?;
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
            data: None,
        });
        layout
    }
}
