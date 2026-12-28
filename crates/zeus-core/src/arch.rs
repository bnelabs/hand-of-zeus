use crate::mapping::MemoryBank;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
    sync::Arc,
};

/// Canonical name for an ARM32 integer register or its ABI alias.
pub fn arm32_register(name: &str) -> String {
    let lower = name.trim().to_ascii_lowercase();
    match lower.as_str() {
        "a1" => "r0".into(),
        "a2" => "r1".into(),
        "a3" => "r2".into(),
        "a4" => "r3".into(),
        "v1" => "r4".into(),
        "v2" => "r5".into(),
        "v3" => "r6".into(),
        "v4" => "r7".into(),
        "v5" => "r8".into(),
        "v6" | "sb" => "r9".into(),
        "v7" | "sl" => "r10".into(),
        "v8" | "fp" => "r11".into(),
        "ip" => "r12".into(),
        "r13" => "sp".into(),
        "r14" => "lr".into(),
        "r15" => "pc".into(),
        _ => lower,
    }
}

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
    TiC28x,
    GtmMcs,
    Rl78,
}

impl Architecture {
    pub const RAW: [Self; 36] = [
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
        Self::TiC28x,
        Self::GtmMcs,
        Self::Rl78,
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
            Self::TiC28x => "TI C28x",
            Self::GtmMcs => "Bosch GTM MCS",
            Self::Rl78 => "Renesas RL78",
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
            | Self::C166
            | Self::Rl78 => 16,
            _ => 32,
        }
    }

    /// Number of bytes per architectural address unit (`2` for TI C28x 16-bit word-addressed space).
    pub fn address_unit_bytes(self) -> u8 {
        match self {
            Self::TiC28x => 2,
            _ => 1,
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
            "c28x" | "tic28x" | "ti_c28x" | "ti-c28x" | "c2000" | "tms320c28x" | "tms320c2000" => {
                Some(Self::TiC28x)
            }
            "gtm" | "gtm_mcs" | "gtm-mcs" | "gtmmcs" | "mcs" | "bosch gtm mcs" => {
                Some(Self::GtmMcs)
            }
            "rl78" | "renesas rl78" | "rl78-g13" | "rl78-g14" | "rl78-f13" | "rl78-f14" => {
                Some(Self::Rl78)
            }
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PeRichEntry {
    pub prod_id: u16,
    pub build_id: u16,
    pub count: u32,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct MachoDyldInfo {
    pub rebase: Option<Range<usize>>,
    pub bind: Option<Range<usize>>,
    pub weak_bind: Option<Range<usize>>,
    pub lazy_bind: Option<Range<usize>>,
    pub export: Option<Range<usize>>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MachoEncryptionInfo {
    pub cryptoff: u32,
    pub cryptsize: u32,
    pub cryptid: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MachoFilesetEntry {
    pub vmaddr: u64,
    pub fileoff: u64,
    pub entry_id: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct MachoSegmentInfo {
    pub name: String,
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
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
        if let Ok(idx) = self.functions.binary_search_by_key(&va, |f| f.va) {
            return self.functions.get(idx);
        }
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

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ElfNote {
    pub name: String,
    pub note_type: u32,
    pub desc: Vec<u8>,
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
    /// Cold split fragments mapped as `cold_start -> (cold_end, parent_start)`.
    pub cold_fragment_parents: BTreeMap<u64, (u64, u64)>,
    /// Non-monotonic `.eh_frame` fragments awaiting on-demand parent branch verification.
    pub cold_fragment_candidates: BTreeMap<u64, (u64, u64)>,
    /// File-backed Itanium exception tables referenced by a frame description.
    pub itanium_lsda: BTreeMap<u64, u64>,
    /// DWARF sections outside the virtual address space, relative to the selected slice.
    pub dwarf_sections: BTreeMap<String, Range<usize>>,
    /// Decompressed DWARF sections (`SHF_COMPRESSED` or `.zdebug_*`) keyed by canonical `.debug_*` name.
    pub dwarf_decompressed: BTreeMap<String, Arc<[u8]>>,
    /// Diagnostic flag set when trailing sections were clamped or section headers fell back to `PT_LOAD`.
    pub truncated: bool,
    pub truncated_sections: Vec<String>,
    pub debug_void_functions: BTreeSet<u64>,
    pub macho_chained_fixups: Option<Range<usize>>,
    pub macho_dyld_info: Option<MachoDyldInfo>,
    pub macho_segments: Vec<MachoSegmentInfo>,
    pub macho_code_signature: Option<Range<usize>>,
    pub macho_encryption: Option<MachoEncryptionInfo>,
    pub macho_fileset_entries: Vec<MachoFilesetEntry>,
    pub macho_rpaths: Vec<String>,
    pub macho_reexports: Vec<String>,
    pub macho_got_imports: BTreeMap<u64, String>,
    pub macho_export_reexports: BTreeMap<String, (String, String)>,
    pub elf_soname: Option<String>,
    /// A linked Arm ELF declares the VFP variant of AAPCS32 in e_flags.
    pub elf_arm_vfp_abi: bool,
    /// A big-endian Arm ELF uses BE-8 (little-endian code, big-endian data).
    pub elf_arm_be8: bool,
    /// A MIPS ELF declares `EF_MIPS_ARCH_ASE_M16` or has an odd-address function entry/symbol.
    pub elf_mips16: bool,
    /// A MIPS ELF declares `EF_MIPS_ARCH_ASE_MICROMIPS`.
    pub elf_micromips: bool,
    /// An ELF had no valid section headers (`e_shnum == 0` / corrupt shdrs) and fell back to `PT_LOAD`.
    pub elf_sectionless: bool,
    pub elf_rpath: Vec<String>,
    pub elf_runpath: Vec<String>,
    pub elf_got_imports: BTreeMap<u64, String>,
    /// MIPS PIC local GOT slot range `[start, end)` (`DT_PLTGOT + 2*ptr .. DT_PLTGOT + DT_MIPS_LOCAL_GOTNO*ptr`).
    pub elf_mips_local_got_range: Option<(u64, u64)>,
    pub elf_ifuncs: BTreeMap<u64, u64>,
    pub elf_relative_targets: BTreeMap<u64, u64>,
    pub pe_iat_slots: BTreeSet<u64>,
    pub elf_weak_symbols: BTreeSet<String>,
    pub elf_osabi: Option<u8>,
    pub elf_notes: Vec<ElfNote>,
    /// ELF `e_type` (3 = ET_DYN) — PIE evidence when paired with PT_INTERP/DF_1_PIE.
    pub elf_e_type: Option<u16>,
    /// PT_GNU_RELRO program header present.
    pub elf_has_relro: bool,
    /// PT_INTERP program header present.
    pub elf_pt_interp: bool,
    /// DT_BIND_NOW, DT_FLAGS[DF_BIND_NOW], or DT_FLAGS_1[DF_1_NOW].
    pub elf_bind_now: bool,
    /// DT_FLAGS_1[DF_1_PIE] — linker-declared position-independent executable.
    pub elf_df1_pie: bool,
    pub dsc_pac_pointers: BTreeMap<u64, DscPacMeta>,
    /// PE SizeOfImage, including the headers and the reserved gaps between sections.
    pub pe_image_size: Option<u64>,
    pub pe_exports: Vec<PeExport>,
    pub pe_ordinal_imports: BTreeMap<u64, u16>,
    pub pe_is_dll: bool,
    /// At least one of the import and IAT directory RVAs is nonzero.
    pub pe_has_import_or_iat: bool,
    /// PE optional-header `DllCharacteristics` flags (mitigation evidence).
    pub pe_dll_characteristics: Option<u16>,
    /// PE optional-header `Subsystem` field (10..=13 = UEFI).
    pub pe_subsystem: Option<u16>,
    /// PE optional-header `(MajorLinkerVersion, MinorLinkerVersion)`.
    pub pe_linker_version: Option<(u8, u8)>,
    /// PE optional-header `SectionAlignment`.
    pub pe_section_alignment: Option<u32>,
    pub pe_tls_callbacks: Vec<u64>,
    pub pe_tls_template: Option<PeTlsTemplate>,
    pub pe_base_relocations: Option<Range<usize>>,
    pub pe_unwind_info: BTreeMap<u64, u64>,
    /// Entry addresses referenced by validated Win64 C exception tables.
    pub pe_seh_funclets: Vec<u64>,
    pub pe_rich_entries: Vec<PeRichEntry>,
    pub pe_guard_flags: Option<u32>,
    pub pe_cfg_functions: Vec<u64>,
    /// Cached PE x64 exception personality addresses (`(va, kind_tag)` where
    /// `1 = C`, `2 = Cpp(3)`, `3 = Cpp(4)`, `bit 7 set = Import slot`).
    /// `Some(_)` means `binary::pe()` already scanned `symbols`; `None` falls back to scanning.
    pub pe_known_personalities: Option<Vec<(u64, u8)>>,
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
            cold_fragment_parents: BTreeMap::new(),
            cold_fragment_candidates: BTreeMap::new(),
            itanium_lsda: BTreeMap::new(),
            dwarf_sections: BTreeMap::new(),
            dwarf_decompressed: BTreeMap::new(),
            truncated: false,
            truncated_sections: Vec::new(),
            debug_void_functions: BTreeSet::new(),
            macho_chained_fixups: None,
            macho_dyld_info: None,
            macho_segments: Vec::new(),
            macho_code_signature: None,
            macho_encryption: None,
            macho_fileset_entries: Vec::new(),
            macho_rpaths: Vec::new(),
            macho_reexports: Vec::new(),
            macho_got_imports: BTreeMap::new(),
            macho_export_reexports: BTreeMap::new(),
            elf_soname: None,
            elf_arm_vfp_abi: false,
            elf_arm_be8: false,
            elf_mips16: false,
            elf_micromips: false,
            elf_sectionless: false,
            elf_rpath: Vec::new(),
            elf_runpath: Vec::new(),
            elf_got_imports: BTreeMap::new(),
            elf_mips_local_got_range: None,
            elf_ifuncs: BTreeMap::new(),
            elf_relative_targets: BTreeMap::new(),
            pe_iat_slots: BTreeSet::new(),
            elf_weak_symbols: BTreeSet::new(),
            elf_osabi: None,
            elf_notes: Vec::new(),
            elf_e_type: None,
            elf_has_relro: false,
            elf_pt_interp: false,
            elf_bind_now: false,
            elf_df1_pie: false,
            dsc_pac_pointers: BTreeMap::new(),
            pe_image_size: None,
            pe_exports: Vec::new(),
            pe_ordinal_imports: BTreeMap::new(),
            pe_is_dll: false,
            pe_has_import_or_iat: false,
            pe_dll_characteristics: None,
            pe_subsystem: None,
            pe_linker_version: None,
            pe_section_alignment: None,
            pe_tls_callbacks: Vec::new(),
            pe_tls_template: None,
            pe_base_relocations: None,
            pe_unwind_info: BTreeMap::new(),
            pe_seh_funclets: Vec::new(),
            pe_rich_entries: Vec::new(),
            pe_guard_flags: None,
            pe_cfg_functions: Vec::new(),
            pe_known_personalities: None,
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

    pub fn is_uefi(&self) -> bool {
        self.format == "PE" && matches!(self.pe_subsystem, Some(10..=13))
    }

    pub fn cold_fragment_parent(&self, address: u64) -> Option<(u64, u64, u64)> {
        let (&start, &(end, parent)) = self.cold_fragment_parents.range(..=address).next_back()?;
        (address < end).then_some((start, end, parent))
    }

    pub fn cold_fragment_candidate(&self, address: u64) -> Option<(u64, u64, u64)> {
        let (&start, &(end, parent)) = self
            .cold_fragment_candidates
            .range(..=address)
            .next_back()?;
        (address < end).then_some((start, end, parent))
    }

    pub fn uefi_subsystem_name(&self) -> Option<&'static str> {
        if self.format != "PE" {
            return None;
        }
        match self.pe_subsystem {
            Some(10) => Some("EFI Application"),
            Some(11) => Some("EFI Boot Service Driver"),
            Some(12) => Some("EFI Runtime Driver"),
            Some(13) => Some("EFI ROM"),
            _ => None,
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

    pub fn has_dwarf_section(&self, name: &str) -> bool {
        let alt = name.strip_prefix('.').map(|rest| format!("__{rest}"));
        let check = |key: &str| {
            self.dwarf_sections.contains_key(key)
                || self.dwarf_decompressed.contains_key(key)
                || self.sections.iter().any(|s| s.name == key)
        };
        check(name) || alt.as_deref().is_some_and(check)
    }

    pub fn dwarf_section_len(&self, name: &str) -> usize {
        let alt = name.strip_prefix('.').map(|rest| format!("__{rest}"));
        let lookup = |key: &str| -> Option<usize> {
            self.dwarf_decompressed
                .get(key)
                .map(|b| b.len())
                .or_else(|| self.dwarf_sections.get(key).map(|r| r.len()))
                .or_else(|| {
                    self.sections
                        .iter()
                        .find(|s| s.name == key)
                        .map(|s| s.backed_size())
                })
        };
        lookup(name)
            .or_else(|| alt.as_deref().and_then(lookup))
            .unwrap_or(0)
    }

    pub fn address_unit_bytes(&self) -> u8 {
        self.architecture.address_unit_bytes()
    }

    pub fn code_endian(&self) -> Endian {
        if matches!(self.architecture, Architecture::Arm | Architecture::Thumb)
            && self.endian == Endian::Big
            && self.elf_arm_be8
        {
            Endian::Little
        } else {
            self.endian
        }
    }

    pub fn contains_file_address(&self, section: &Section, address: u64) -> bool {
        let unit = u64::from(self.address_unit_bytes());
        section.contains(address)
            && (address - section.address).saturating_mul(unit) < section.backed_size() as u64
    }

    pub fn section(&self, address: u64) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.contains(address))
    }

    pub fn is_import_or_got_slot(&self, address: u64) -> bool {
        self.elf_got_imports.contains_key(&address)
            || self.elf_ifuncs.contains_key(&address)
            || self.elf_relative_targets.contains_key(&address)
            || self.macho_got_imports.contains_key(&address)
            || self.pe_iat_slots.contains(&address)
            || self.pe_ordinal_imports.contains_key(&address)
            || self
                .section(address)
                .is_some_and(|section| section.name == ".idata")
    }

    pub fn file_offset(&self, address: u64) -> Option<usize> {
        let unit = usize::from(self.address_unit_bytes());
        let section = self
            .sections
            .iter()
            .find(|s| s.data.is_none() && self.contains_file_address(s, address))?;
        let delta = usize::try_from(address - section.address)
            .ok()?
            .checked_mul(unit)?;
        Some(self.slice.start + section.offset + delta)
    }

    pub fn address_at(&self, offset: usize) -> Option<u64> {
        let unit = usize::from(self.address_unit_bytes());
        let local = offset.checked_sub(self.slice.start)?;
        let section = self
            .sections
            .iter()
            .find(|s| s.data.is_none() && local >= s.offset && local - s.offset < s.file_size)?;
        Some(section.address + ((local - section.offset) / unit) as u64)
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
