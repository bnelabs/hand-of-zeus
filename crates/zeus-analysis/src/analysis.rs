use crate::arm_vtables::find_vptr_stores;
use crate::cortex_m;
use crate::demand::{
    self, DemandState, FUNCTION_BUDGET, LARGE_CODE_BYTES, LARGE_FILE_BYTES, PREVIEW_BUDGET,
    STARTUP_FUNCTIONS, Window,
};
use crate::flirt::{self, FlirtMatch};
use crate::index::{self};
use crate::signatures::{self, BinaryFingerprint, SignatureHit, SignatureRule};
use crate::yara::{self, YaraHit};
use rayon::prelude::*;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, HashSet, VecDeque, hash_map::Entry},
    fmt,
    ops::{Deref, DerefMut, Range},
    path::Path,
    sync::{Arc, OnceLock},
};
use zeus_arch::decode::{CompactInsn, Decoder, Flow, Instruction, immediate, signed_immediate};
#[cfg(test)]
use zeus_core::arch::Section;
use zeus_core::{
    ByteSource,
    arch::{Architecture, Endian, Layout, Symbol, SymbolKind},
    db::{IndexKind, ProjectIndex},
};
pub use zeus_formats::binary::{
    ExceptionMechanism, ExceptionSite, WindowsCppCatchableType, WindowsCppFrame, WindowsCppHandler,
    WindowsCppThrowInfo,
};
use zeus_formats::{
    binary, demangle,
    metadata::{self, RuntimeMetadata},
};
use zeus_types::{
    FunctionSignature, TypeLibrary, default_convention,
    importer::{dwarf_prototypes, embedded_dwarf_types},
};

pub const DEFAULT_STRING_LENGTH: usize = 5;
pub const MAX_FILE_BYTES: usize = zeus_core::MAX_FILE_BYTES;
pub(crate) const VIRTUAL_FUNCTION_SOURCE: &str = "Itanium vtable slot";
const MAX_INSTRUCTIONS: usize = 4_000_000;
// A raw flash extent may include megabytes of padding that become individual
// instruction rows. Bound eager analysis before any rows are allocated.
const ECU_EAGER_CODE_BYTES: usize = 2 * 1024 * 1024;
const MAX_STRINGS: usize = 100_000;
const INITIAL_STRING_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct Function {
    pub start: u64,
    pub end: u64,
    pub name: String,
    pub source: &'static str,
}

/// A function body and its CFG, with graph indices relative to `instructions`.
pub struct FunctionBody<'a> {
    pub instructions: Cow<'a, [Instruction]>,
    pub graph: Graph,
}

#[derive(Clone)]
pub struct TextString {
    pub address: u64,
    pub text: String,
    pub length: usize,
    pub encoding: &'static str,
}

#[derive(
    Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, serde::Serialize, serde::Deserialize,
)]
#[repr(u8)]
pub enum ReferenceKind {
    Call,
    Branch,
    Data,
}

impl ReferenceKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Call => "Call",
            Self::Branch => "Branch",
            Self::Data => "Data",
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Reference {
    pub from: u64,
    pub to: u64,
    pub kind: ReferenceKind,
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct StructOverlay {
    pub type_name: String,
    pub count: usize,
}

/// Copy-on-Write shared vector wrapper so cloning `Analysis` shares large decoded buffers in O(1).
pub struct SharedVec<T>(Arc<Vec<T>>);

impl<T> SharedVec<T> {
    pub fn as_slice(&self) -> &[T] {
        self.0.as_slice()
    }
}

impl<T> Clone for SharedVec<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> Default for SharedVec<T> {
    fn default() -> Self {
        Self(Arc::new(Vec::new()))
    }
}

impl<T> From<Vec<T>> for SharedVec<T> {
    fn from(value: Vec<T>) -> Self {
        Self(Arc::new(value))
    }
}

impl<T: fmt::Debug> fmt::Debug for SharedVec<T> {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        self.0.fmt(f)
    }
}

impl<T> AsRef<[T]> for SharedVec<T> {
    fn as_ref(&self) -> &[T] {
        self.0.as_slice()
    }
}

impl<T> Deref for SharedVec<T> {
    type Target = Vec<T>;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl<T: Clone> DerefMut for SharedVec<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}

impl<'a, T> IntoIterator for &'a SharedVec<T> {
    type Item = &'a T;
    type IntoIter = std::slice::Iter<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        self.0.iter()
    }
}

impl<'a, T: Clone> IntoIterator for &'a mut SharedVec<T> {
    type Item = &'a mut T;
    type IntoIter = std::slice::IterMut<'a, T>;

    fn into_iter(self) -> Self::IntoIter {
        Arc::make_mut(&mut self.0).iter_mut()
    }
}

pub struct EmbeddedDwarf {
    pub types: TypeLibrary,
    pub prototypes: BTreeMap<u64, FunctionSignature>,
}

/// Shared symbol lookup tables built once per `Analysis` for zero-clone decompilation tokenization.
#[derive(Clone, Debug, Default)]
pub struct SymbolLookup {
    pub by_name: HashMap<String, u64>,
    pub by_addr: HashMap<u64, String>,
}

#[derive(Clone)]
pub struct Analysis {
    pub bytes: ByteSource,
    pub layout: Layout,
    pub hash: String,
    pub instructions: SharedVec<Instruction>,
    pub compact_instructions: SharedVec<CompactInsn>,
    compact_extra_data_targets: Arc<BTreeMap<u64, u64>>,
    compact_adrp_refs: Arc<Vec<(u64, u64)>>,
    pub functions: Vec<Function>,
    pub strings: Vec<TextString>,
    pub warnings: Vec<String>,
    pub fingerprint: BinaryFingerprint,
    pub metadata: RuntimeMetadata,
    pub noreturn_functions: BTreeSet<u64>,
    pub demangled_names: BTreeMap<u64, String>,
    pub data_overrides: BTreeMap<u64, u8>,
    pub struct_overlays: BTreeMap<u64, StructOverlay>,
    incoming: SharedVec<Reference>,
    outgoing: SharedVec<Reference>,
    pub(crate) cpp_virtual_references: Vec<Reference>,
    cortex_m_references: Vec<Reference>,
    names: BTreeMap<u64, String>,
    function_index: BTreeMap<u64, usize>,
    demand: Option<DemandState>,
    project_index: Option<Arc<ProjectIndex>>,
    embedded_debug: Arc<OnceLock<Option<EmbeddedDwarf>>>,
    symbol_lookup: Arc<OnceLock<Arc<SymbolLookup>>>,
    lazy_pdb: Option<Arc<zeus_formats::debuginfo::LazyPdbIndex>>,
    pub interproc_summaries: Option<Arc<HashMap<u64, zeus_core::db::StoredInterprocSummary>>>,
}

/// Shared copy-on-write handle to `Analysis` so `Document` and `Workspace` avoid duplicating
/// large analysis tables while preserving cheap isolated mutation when refcount == 1.
#[derive(Clone)]
pub struct SharedAnalysis(Arc<Analysis>);

impl SharedAnalysis {
    pub fn new(analysis: Analysis) -> Self {
        Self(Arc::new(analysis))
    }

    pub fn as_arc(&self) -> &Arc<Analysis> {
        &self.0
    }

    pub fn ptr_eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.0, &other.0)
    }

    pub fn strong_count(&self) -> usize {
        Arc::strong_count(&self.0)
    }

    pub fn empty_sentinel() -> Self {
        static SENTINEL: OnceLock<SharedAnalysis> = OnceLock::new();
        SENTINEL
            .get_or_init(|| {
                let bytes = ByteSource::from(Arc::<[u8]>::from(&[][..]));
                let layout = Layout::new("", Architecture::X86_64, Endian::Little, 64);
                let empty = Analysis {
                    bytes,
                    layout,
                    hash: String::new(),
                    instructions: SharedVec::default(),
                    compact_instructions: SharedVec::default(),
                    compact_extra_data_targets: Arc::new(BTreeMap::new()),
                    compact_adrp_refs: Arc::new(Vec::new()),
                    functions: Vec::new(),
                    strings: Vec::new(),
                    warnings: Vec::new(),
                    fingerprint: signatures::BinaryFingerprint::default(),
                    metadata: RuntimeMetadata::default(),
                    noreturn_functions: BTreeSet::new(),
                    demangled_names: BTreeMap::new(),
                    data_overrides: BTreeMap::new(),
                    struct_overlays: BTreeMap::new(),
                    incoming: SharedVec::default(),
                    outgoing: SharedVec::default(),
                    cpp_virtual_references: Vec::new(),
                    cortex_m_references: Vec::new(),
                    names: BTreeMap::new(),
                    function_index: BTreeMap::new(),
                    demand: None,
                    project_index: None,
                    embedded_debug: Arc::new(OnceLock::new()),
                    symbol_lookup: Arc::new(OnceLock::new()),
                    lazy_pdb: None,
                    interproc_summaries: None,
                };
                Self(Arc::new(empty))
            })
            .clone()
    }
}

impl From<Analysis> for SharedAnalysis {
    fn from(analysis: Analysis) -> Self {
        Self::new(analysis)
    }
}

impl From<Arc<Analysis>> for SharedAnalysis {
    fn from(arc: Arc<Analysis>) -> Self {
        Self(arc)
    }
}

impl AsRef<Analysis> for SharedAnalysis {
    fn as_ref(&self) -> &Analysis {
        &self.0
    }
}

impl Deref for SharedAnalysis {
    type Target = Analysis;

    fn deref(&self) -> &Self::Target {
        &self.0
    }
}

impl DerefMut for SharedAnalysis {
    fn deref_mut(&mut self) -> &mut Self::Target {
        Arc::make_mut(&mut self.0)
    }
}

fn decode_section_with_layout(
    layout: &Layout,
    sec_bytes: &[u8],
    base_addr: u64,
    cap: usize,
    out: &mut Vec<Instruction>,
) -> bool {
    let unit = usize::from(layout.address_unit_bytes().max(1));
    if !layout.mode_spans.is_empty() {
        let sec_end = base_addr.saturating_add((sec_bytes.len() / unit) as u64);
        let mut ok = true;
        let mut matched_span = false;
        for span in &layout.mode_spans {
            if span.end <= base_addr || span.start >= sec_end {
                continue;
            }
            let s = span.start.max(base_addr);
            let e = span.end.min(sec_end);
            let lo = (s - base_addr) as usize * unit;
            let hi = (e - base_addr) as usize * unit;
            if hi > lo
                && let Ok(mut span_dec) = Decoder::for_layout(layout, span.architecture)
            {
                matched_span = true;
                ok &= span_dec.section(&sec_bytes[lo..hi], s, cap, out);
            }
        }
        if matched_span {
            return ok;
        }
    }
    let Ok(mut dec) = Decoder::for_layout(layout, layout.architecture_at(base_addr)) else {
        return false;
    };
    dec.section(sec_bytes, base_addr, cap, out)
}

fn is_non_literal_metadata_section(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.starts_with(".note.")
        || matches!(
            lower.as_str(),
            ".dynstr"
                | ".strtab"
                | ".shstrtab"
                | ".dynsym"
                | ".symtab"
                | ".gnu.version"
                | ".gnu.version_d"
                | ".gnu.version_r"
                | ".hash"
                | ".gnu.hash"
                | ".eh_frame"
                | ".eh_frame_hdr"
                | ".rela.dyn"
                | ".rela.plt"
                | ".rel.dyn"
                | ".rel.plt"
                | ".interp"
                | ".comment"
                | ".plt"
                | ".plt.sec"
                | ".plt.got"
                | ".got"
                | ".got.plt"
                | "__eh_frame"
                | "__unwind_info"
        )
}

impl Analysis {
    pub fn read(path: &Path) -> Result<Arc<[u8]>, String> {
        zeus_core::read_bounded_file(path)
    }

    pub fn analyze(
        bytes: Arc<[u8]>,
        slice: Option<usize>,
        raw: Option<zeus_core::arch::RawOptions>,
    ) -> Result<Self, String> {
        let layout = binary::parse(&bytes, slice, raw)?;
        Ok(Self::with_layout(bytes, layout, &mut |_| {}))
    }

    pub fn with_layout(
        bytes: Arc<[u8]>,
        layout: Layout,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        stage("fingerprint_file");
        let hash = zeus_core::sha256_hex(&bytes);
        Self::with_source(bytes.into(), layout, hash, false, stage)
    }

    pub fn with_source_and_hash(
        bytes: ByteSource,
        layout: Layout,
        hash: String,
        force_on_demand: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        Self::with_source_inner(bytes, layout, hash, false, force_on_demand, false, stage)
    }

    pub(crate) fn with_source_and_hash_skip_metadata(
        bytes: ByteSource,
        layout: Layout,
        hash: String,
        force_on_demand: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        Self::with_source_inner(bytes, layout, hash, false, force_on_demand, true, stage)
    }

    pub(crate) fn with_source(
        bytes: ByteSource,
        layout: Layout,
        hash: String,
        indexed: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        Self::with_source_inner(bytes, layout, hash, indexed, false, false, stage)
    }

    pub fn with_source_lazy(
        bytes: ByteSource,
        mut layout: Layout,
        hash: String,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        stage("index_lazy");
        let mut names = BTreeMap::new();
        let mut demangled_names = BTreeMap::new();
        let mut noreturn_functions = BTreeSet::new();
        let mut metadata = RuntimeMetadata::default();
        if metadata::has_go_hint(&bytes, &layout) {
            let (go_functions, go_module) = metadata::extract_go_functions(&bytes, &layout);
            metadata.go_functions = go_functions;
            metadata.go_module = go_module;
        }
        apply_go_functions_to_layout(&mut layout, &metadata.go_functions, &mut names);
        for class in &metadata.cpp_classes {
            names
                .entry(class.type_info)
                .or_insert_with(|| format!("typeinfo for {}", class.name));
            for vt in &class.vtables {
                let vt_label = match class.abi {
                    metadata::CppAbi::Msvc => format!("{}::`vftable'", class.name),
                    metadata::CppAbi::Itanium => format!("vtable for {}", class.name),
                };
                names.entry(vt.address_point).or_insert(vt_label);
                for slot in &vt.slots {
                    if let Some(target) = slot.target
                        && layout.section(target).is_some_and(|s| s.executable)
                    {
                        layout.function_starts.push(target);
                        if let Some(sym) = &slot.symbol {
                            names.entry(target).or_insert_with(|| sym.clone());
                        }
                    }
                }
            }
        }
        for symbol in &layout.symbols {
            if let Some(address) = symbol.address {
                names.entry(address).or_insert_with(|| symbol.name.clone());
                if let Some(pretty) = demangle::demangle(&symbol.name) {
                    demangled_names.entry(address).or_insert(pretty);
                }
                if is_noreturn_symbol(&symbol.name) {
                    noreturn_functions.insert(address);
                }
            }
        }
        let embedded_starts =
            fast_lazy_embedded_function_starts(&layout, &bytes[layout.slice.clone()]);
        if !embedded_starts.is_empty() {
            layout.function_starts.extend(embedded_starts);
        }
        let vec_refs = cortex_m::table_references(&layout, &bytes[layout.slice.clone()]);
        if !vec_refs.is_empty() {
            layout.function_starts.extend(vec_refs.iter().map(|r| r.to));
        }
        let mut demand = DemandState::fast_lazy();
        let mut functions = collect_functions(
            &[],
            &layout,
            Some(&bytes[layout.slice.clone()]),
            Some(&demand.calls),
            &[],
            (&[], &[], &[]),
        );
        demand.apply_function_extents(&mut functions);
        let function_index = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        Self {
            bytes,
            layout,
            hash,
            instructions: SharedVec::default(),
            compact_instructions: SharedVec::default(),
            compact_extra_data_targets: Arc::new(BTreeMap::new()),
            compact_adrp_refs: Arc::new(Vec::new()),
            functions,
            strings: Vec::new(),
            warnings: Vec::new(),
            fingerprint: signatures::BinaryFingerprint::default(),
            metadata,
            noreturn_functions,
            demangled_names,
            data_overrides: BTreeMap::new(),
            struct_overlays: BTreeMap::new(),
            incoming: SharedVec::default(),
            outgoing: SharedVec::default(),
            cpp_virtual_references: Vec::new(),
            cortex_m_references: Vec::new(),
            names,
            function_index,
            demand: Some(demand),
            project_index: None,
            embedded_debug: Arc::new(OnceLock::new()),
            symbol_lookup: Arc::new(OnceLock::new()),
            lazy_pdb: None,
            interproc_summaries: None,
        }
    }

    pub fn with_lazy_pdb(mut self, pdb_path: std::path::PathBuf) -> Self {
        let base = self.layout.image_base.unwrap_or_else(|| {
            self.layout
                .sections
                .iter()
                .map(|s| s.address)
                .min()
                .unwrap_or(0)
                & !0xfff
        });
        self.lazy_pdb = Some(Arc::new(zeus_formats::debuginfo::LazyPdbIndex::new(
            pdb_path, base,
        )));
        self
    }

    pub fn lazy_pdb_path(&self) -> Option<&std::path::Path> {
        self.lazy_pdb.as_deref().map(|p| p.path())
    }

    pub fn resolve_pdb_symbol_name(&self, query: &str) -> Option<u64> {
        self.lazy_pdb.as_deref().and_then(|p| p.lookup_name(query))
    }

    pub fn with_source_for_export(
        bytes: ByteSource,
        mut layout: Layout,
        hash: String,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        let mut warnings = Vec::new();
        let (compact_instructions, compact_extra_data_targets, compact_adrp_refs) = {
            let payload = &bytes[layout.slice.clone()];
            let mut exec_sections: Vec<_> = layout
                .sections
                .iter()
                .filter(|section| section.executable)
                .collect();
            exec_sections.sort_by_key(|section| section.address);
            let total_exec_bytes = exec_sections.iter().fold(0usize, |total, section| {
                total.saturating_add(section.bytes(payload).len())
            });
            stage("decode_instructions");
            if let Err(error) = Decoder::for_layout(&layout, layout.architecture) {
                warnings.push(error);
                (Vec::new(), BTreeMap::new(), Vec::new())
            } else {
                let (c_insns, c_extra, c_adrp, c_warnings) =
                    crate::compact::decode_compact_sections(
                        &layout,
                        payload,
                        &exec_sections,
                        total_exec_bytes,
                    );
                warnings.extend(c_warnings);
                if c_insns.is_empty() {
                    warnings.push("No mapped instructions were found.".into());
                }
                (c_insns, c_extra, c_adrp)
            }
        };

        stage("index_code");
        let prep = prepare_symbols_and_metadata(&bytes, &mut layout, false);
        let payload = &bytes[layout.slice.clone()];
        let functions = crate::compact::collect_functions_compact(
            &compact_instructions,
            &layout,
            payload,
            &bytes,
            &prep.cpp_virtual_references,
            &[],
            &compact_adrp_refs,
            &compact_extra_data_targets,
        );
        // Drop compact instruction and target buffers right after function boundary discovery
        // so streaming C export only retains function descriptors + strings (~100-150 MiB saved).
        drop(compact_instructions);
        drop(compact_extra_data_targets);
        drop(compact_adrp_refs);

        stage("collect_strings");
        let (strings, _) = collect_strings(&layout, payload, None);
        if strings.len() == MAX_STRINGS {
            warnings.push("The string list reached its 100,000-item limit.".into());
        }
        let function_index = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();

        Self {
            bytes,
            layout,
            hash,
            instructions: SharedVec::default(),
            compact_instructions: SharedVec::default(),
            compact_extra_data_targets: Arc::new(BTreeMap::new()),
            compact_adrp_refs: Arc::new(Vec::new()),
            functions,
            strings,
            warnings,
            fingerprint: signatures::BinaryFingerprint::default(),
            metadata: prep.metadata,
            noreturn_functions: prep.noreturn_functions,
            demangled_names: prep.demangled_names,
            data_overrides: BTreeMap::new(),
            struct_overlays: BTreeMap::new(),
            incoming: SharedVec::default(),
            outgoing: SharedVec::default(),
            cpp_virtual_references: prep.cpp_virtual_references,
            cortex_m_references: Vec::new(),
            names: prep.names,
            function_index,
            demand: Some(DemandState::fast_lazy()),
            project_index: None,
            embedded_debug: Arc::new(OnceLock::new()),
            symbol_lookup: Arc::new(OnceLock::new()),
            lazy_pdb: None,
            interproc_summaries: None,
        }
    }

    fn with_source_inner(
        bytes: ByteSource,
        layout: Layout,
        hash: String,
        indexed: bool,
        force_on_demand: bool,
        skip_metadata: bool,
        stage: &mut dyn FnMut(&'static str),
    ) -> Self {
        let payload = &bytes[layout.slice.clone()];
        let mut layout = layout;
        if layout.mode_spans.is_empty() {
            let inferred_spans = crate::embedded_vectors::arm_thumb_mode_spans(&layout, payload);
            if !inferred_spans.is_empty() {
                layout.mode_spans = inferred_spans;
            }
        }
        let mut warnings = Vec::new();
        let mut instructions = Vec::new();
        let mut exec_sections: Vec<_> = layout
            .sections
            .iter()
            .filter(|section| section.executable)
            .collect();
        exec_sections.sort_by_key(|section| section.address);
        let total_exec_bytes = exec_sections.iter().fold(0usize, |total, section| {
            total.saturating_add(section.bytes(payload).len())
        });
        let has_code_sections = !exec_sections.is_empty();
        let is_ecu_flash_or_raw = matches!(
            layout.format,
            "Raw"
                | "Raw binary"
                | "Intel HEX"
                | "Motorola S-Record"
                | "UF2"
                | "Ford/Volvo VBF"
                | "VAG SGO"
                | "VAG FRF"
                | "ASAM ODX-F"
                | "ODX-F"
                | "BMW Flash"
                | "GM GBF"
                | "OEM Block"
        ) || layout.format
            == zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT;
        let on_demand = force_on_demand
            || indexed
            || bytes.len() > LARGE_FILE_BYTES
            || total_exec_bytes > LARGE_CODE_BYTES
            || (is_ecu_flash_or_raw && total_exec_bytes > ECU_EAGER_CODE_BYTES);
        let use_compact = !on_demand
            && has_code_sections
            && total_exec_bytes > 32 * 1024
            && matches!(
                layout.architecture,
                Architecture::X86 | Architecture::X86_64 | Architecture::Arm64
            )
            && layout.mode_spans.is_empty()
            && !is_ecu_flash_or_raw;
        let mut compact_instructions = Vec::new();
        let mut compact_extra_data_targets = BTreeMap::new();
        let mut compact_adrp_refs = Vec::new();
        if has_code_sections && !on_demand && use_compact {
            stage("decode_instructions");
            if let Err(error) = Decoder::for_layout(&layout, layout.architecture) {
                warnings.push(error);
            } else {
                let (c_insns, c_extra, c_adrp, c_warnings) =
                    crate::compact::decode_compact_sections(
                        &layout,
                        payload,
                        &exec_sections,
                        total_exec_bytes,
                    );
                compact_instructions = c_insns;
                compact_extra_data_targets = c_extra;
                compact_adrp_refs = c_adrp;
                warnings.extend(c_warnings);
                if compact_instructions.is_empty() {
                    warnings.push("No mapped instructions were found.".into());
                }
            }
        } else if has_code_sections && !on_demand {
            stage("decode_instructions");
            if let Err(error) = Decoder::for_layout(&layout, layout.architecture) {
                warnings.push(error);
            } else {
                let unit = usize::from(layout.address_unit_bytes().max(1));
                let automotive_widths = matches!(
                    layout.architecture,
                    Architecture::TriCore
                        | Architecture::Rh850
                        | Architecture::PowerPcVle
                        | Architecture::TiC28x
                        | Architecture::Rl78
                        | Architecture::Xtensa
                ) || layout
                    .mode_spans
                    .iter()
                    .any(|span| span.architecture == Architecture::PowerPcVle);
                let est_width = match layout.architecture {
                    Architecture::Thumb | Architecture::RiscV32 | Architecture::RiscV64 => 2,
                    Architecture::Arm
                    | Architecture::Arm64
                    | Architecture::Mips32
                    | Architecture::Mips64
                    | Architecture::PowerPc32
                    | Architecture::PowerPc64
                    | Architecture::Sparc32
                    | Architecture::Sparc64
                    | Architecture::Hexagon
                    | Architecture::CellSpu
                    | Architecture::GtmMcs => 4,
                    Architecture::Rh850 | Architecture::TiC28x => 2,
                    _ => 3,
                };
                instructions.reserve_exact((total_exec_bytes / est_width).min(MAX_INSTRUCTIONS));
                let xtensa_starts = crate::iot_calls::xtensa_entry_starts(&layout, payload);
                let is_mips16 = crate::iot_calls::is_mips16e_binary(&layout, payload);
                for section in exec_sections {
                    let sec_bytes = section.bytes(payload);
                    let proportional = ((MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
                        / total_exec_bytes.max(1) as u128)
                        as usize;
                    let section_cap = instructions
                        .len()
                        .saturating_add(proportional.clamp(4_096, MAX_INSTRUCTIONS))
                        .min(MAX_INSTRUCTIONS);
                    let sec_start_idx = instructions.len();
                    let complete = Decoder::for_layout(&layout, layout.architecture)
                        .map(|mut dec| {
                            if automotive_widths
                                || matches!(
                                    layout.architecture,
                                    Architecture::X86 | Architecture::X86_64
                                )
                            {
                                // Trusted entries delimit variable-width code even when an inline
                                // table or a boot header leaves the linear scan misaligned.
                                let starts = layout
                                    .function_starts
                                    .iter()
                                    .copied()
                                    .chain(xtensa_starts.iter().copied())
                                    .chain(layout.entry)
                                    .chain(layout.symbols.iter().filter_map(|symbol| {
                                        (symbol.kind == SymbolKind::Function)
                                            .then_some(symbol.address)
                                            .flatten()
                                    }));
                                let ends: BTreeSet<_> = starts
                                    .filter(|&address| {
                                        layout.contains_file_address(section, address)
                                    })
                                    .map(|address| (address - section.address) as usize * unit)
                                    .filter(|&offset| offset > 0)
                                    .chain(std::iter::once(sec_bytes.len()))
                                    .collect();
                                let ranges: Vec<(usize, usize)> =
                                    if layout.architecture == Architecture::Xtensa {
                                        // Split strictly at every trusted entry/prologue in Xtensa
                                        // sections (even < 32 KiB IRAM) so linear decode never
                                        // misaligns across inline l32r literal pools before entry.
                                        let mut exact = Vec::with_capacity(ends.len());
                                        let mut chunk_start = 0usize;
                                        for end in ends {
                                            if end > chunk_start {
                                                exact.push((chunk_start, end));
                                                chunk_start = end;
                                            }
                                        }
                                        if chunk_start < sec_bytes.len() {
                                            exact.push((chunk_start, sec_bytes.len()));
                                        }
                                        exact
                                    } else {
                                        let mut grouped = Vec::new();
                                        let mut chunk_start = 0usize;
                                        for end in ends {
                                            if end - chunk_start >= 32 * 1024 {
                                                grouped.push((chunk_start, end));
                                                chunk_start = end;
                                            }
                                        }
                                        if chunk_start < sec_bytes.len() {
                                            grouped.push((chunk_start, sec_bytes.len()));
                                        }
                                        grouped
                                    };
                                let mut complete = true;
                                if ranges.len() > 1
                                    && (!automotive_widths
                                        || layout.architecture == Architecture::Xtensa)
                                {
                                    let decoded_chunks: Vec<(bool, Vec<Instruction>)> = ranges
                                        .par_iter()
                                        .map(|&(start, end)| {
                                            let mut local = Vec::new();
                                            let segment = &sec_bytes[start..end];
                                            let address = section.address + (start / unit) as u64;
                                            let ok =
                                                Decoder::for_layout(&layout, layout.architecture)
                                                    .map(|mut local_dec| {
                                                        local_dec.section(
                                                            segment,
                                                            address,
                                                            section_cap
                                                                .saturating_sub(sec_start_idx),
                                                            &mut local,
                                                        )
                                                    })
                                                    .unwrap_or(false);
                                            (ok, local)
                                        })
                                        .collect();
                                    for (ok, local) in decoded_chunks {
                                        if instructions.len() >= section_cap {
                                            complete = false;
                                            break;
                                        }
                                        let room = section_cap - instructions.len();
                                        if local.len() > room {
                                            instructions.extend(local.into_iter().take(room));
                                            complete = false;
                                            break;
                                        }
                                        instructions.extend(local);
                                        complete &= ok;
                                    }
                                } else {
                                    for (start, end) in ranges {
                                        if instructions.len() == section_cap {
                                            return false;
                                        }
                                        let segment = &sec_bytes[start..end];
                                        let address = section.address + (start / unit) as u64;
                                        complete &= if automotive_widths {
                                            decode_section_with_layout(
                                                &layout,
                                                segment,
                                                address,
                                                section_cap,
                                                &mut instructions,
                                            )
                                        } else {
                                            dec.section(
                                                segment,
                                                address,
                                                section_cap,
                                                &mut instructions,
                                            )
                                        };
                                    }
                                }
                                complete
                            } else if is_mips16 {
                                crate::iot_calls::mips16e_decode_section(
                                    &layout,
                                    sec_bytes,
                                    section.address,
                                    section_cap,
                                    &mut instructions,
                                )
                            } else {
                                let (decode_bytes, decode_addr) = if section.address == 0
                                    && sec_bytes.starts_with(b"\x7fELF")
                                    && layout.mode_spans.is_empty()
                                {
                                    let min_code = layout
                                        .function_starts
                                        .iter()
                                        .copied()
                                        .chain(layout.entry)
                                        .chain(layout.symbols.iter().filter_map(|s| {
                                            (s.kind == SymbolKind::Function)
                                                .then_some(s.address)
                                                .flatten()
                                        }))
                                        .map(|a| a & !1)
                                        .filter(|&a| a >= 0x40 && a < sec_bytes.len() as u64)
                                        .min();
                                    if let Some(m) = min_code {
                                        let skip = ((m as usize) & !3).min(sec_bytes.len());
                                        (&sec_bytes[skip..], skip as u64)
                                    } else {
                                        (sec_bytes, section.address)
                                    }
                                } else {
                                    (sec_bytes, section.address)
                                };
                                let fixed_width_4 = matches!(
                                    layout.architecture,
                                    Architecture::Arm64
                                        | Architecture::Arm
                                        | Architecture::Mips32
                                        | Architecture::Mips64
                                        | Architecture::PowerPc32
                                        | Architecture::PowerPc64
                                        | Architecture::Sparc32
                                        | Architecture::Sparc64
                                        | Architecture::CellSpu
                                );
                                let ok = if fixed_width_4
                                    && layout.mode_spans.is_empty()
                                    && decode_bytes.len() >= 128 * 1024
                                {
                                    let chunk_len = 64 * 1024usize;
                                    let chunks: Vec<(usize, &[u8])> = decode_bytes
                                        .chunks(chunk_len)
                                        .enumerate()
                                        .map(|(idx, c)| (idx * chunk_len, c))
                                        .collect();
                                    let decoded_chunks: Vec<(bool, Vec<Instruction>)> = chunks
                                        .par_iter()
                                        .map(|&(rel_off, chunk)| {
                                            let mut local = Vec::new();
                                            let addr = decode_addr + (rel_off / unit) as u64;
                                            let chunk_ok = decode_section_with_layout(
                                                &layout,
                                                chunk,
                                                addr,
                                                section_cap.saturating_sub(sec_start_idx),
                                                &mut local,
                                            );
                                            (chunk_ok, local)
                                        })
                                        .collect();
                                    let mut all_ok = true;
                                    for (chunk_ok, local) in decoded_chunks {
                                        if instructions.len() >= section_cap {
                                            all_ok = false;
                                            break;
                                        }
                                        let room = section_cap - instructions.len();
                                        if local.len() > room {
                                            instructions.extend(local.into_iter().take(room));
                                            all_ok = false;
                                            break;
                                        }
                                        instructions.extend(local);
                                        all_ok &= chunk_ok;
                                    }
                                    all_ok
                                } else {
                                    decode_section_with_layout(
                                        &layout,
                                        decode_bytes,
                                        decode_addr,
                                        section_cap,
                                        &mut instructions,
                                    )
                                };
                                if layout.architecture == Architecture::Wasm {
                                    finalize_wasm_section_insns(
                                        &mut instructions[sec_start_idx..],
                                        layout.wasm.as_deref(),
                                    );
                                }
                                ok
                            }
                        })
                        .unwrap_or(false);
                    if !complete {
                        warnings.push(format!(
                            "Instruction decoding stopped in {}. The file and its bytes are still available.",
                            section.name
                        ));
                    }
                }
            }
            if instructions.is_empty() {
                warnings.push("No mapped instructions were found.".into());
            }
        }
        if !instructions.is_sorted_by_key(|instruction| instruction.address) {
            instructions.sort_unstable_by_key(|instruction| instruction.address);
        }
        if instructions
            .windows(2)
            .any(|pair| pair[0].address == pair[1].address)
        {
            instructions.dedup_by_key(|instruction| instruction.address);
        }
        if instructions.capacity() > instructions.len() + instructions.len() / 8 {
            instructions.shrink_to_fit();
        }
        crate::rh850_table::exclude_data(&mut instructions, &layout, payload);
        crate::automotive_table::exclude_data(&mut instructions, &layout, payload);
        crate::iot_calls::exclude_xtensa_literals(&mut instructions, &layout);

        stage("index_code");
        let PreparedMetadata {
            names,
            demangled_names,
            noreturn_functions,
            metadata,
            mut cpp_virtual_references,
        } = prepare_symbols_and_metadata(&bytes, &mut layout, skip_metadata);
        let mut vector_table = cortex_m::table_references(&layout, payload);
        vector_table.extend(crate::embedded_vectors::arm_table_references(
            &layout, payload,
        ));
        vector_table.extend(crate::embedded_vectors::rl78_table_references(
            &layout, payload,
        ));

        let mut demand = (on_demand && has_code_sections).then(DemandState::default);
        if let Some(demand) = demand.as_mut()
            && !indexed
        {
            stage("decode_function_seeds");
            if let Err(error) = Decoder::for_layout(&layout, layout.architecture) {
                warnings.push(error);
            } else {
                let seeds = collect_functions(
                    &[],
                    &layout,
                    Some(payload),
                    Some(&demand.calls),
                    &cpp_virtual_references,
                    (&vector_table, &[], &[]),
                );
                let entry = layout.entry.and_then(|entry| {
                    seeds
                        .binary_search_by_key(&entry, |function| function.start)
                        .ok()
                });
                let mut initial = Vec::with_capacity(STARTUP_FUNCTIONS);
                initial.extend(entry.map(|index| (&seeds[index], FUNCTION_BUDGET)));
                initial.extend(
                    seeds
                        .iter()
                        .filter(|function| Some(function.start) != layout.entry)
                        .take(STARTUP_FUNCTIONS - initial.len())
                        .map(|function| (function, PREVIEW_BUDGET)),
                );
                let decoded: Vec<_> = initial
                    .par_iter()
                    .map(|(function, budget)| {
                        let (rows, body) = demand::decode_body(
                            &layout,
                            payload,
                            function,
                            &noreturn_functions,
                            *budget,
                        );
                        (function.start, rows, body)
                    })
                    .collect();
                for (start, rows, body) in decoded {
                    demand.record_calls(&rows);
                    demand.hot.push_back((
                        Window::Function(start),
                        rows.iter().map(|row| row.address).collect(),
                    ));
                    instructions.extend(rows);
                    demand.bodies.insert(start, body);
                }
                instructions.sort_by_key(|row| row.address);
                instructions.dedup_by_key(|row| row.address);
            }
            warnings.push("Code and references cover the initial function seeds and the currently loaded windows.".into());
        }
        cpp_virtual_references.extend(find_vptr_stores(&instructions, &layout, payload));
        let vector_installs = installed_vectors(&instructions, &layout, payload);
        let callback_arguments = cortex_m::callback_arguments(&instructions, &layout, payload);
        let mut functions = if indexed {
            Vec::new()
        } else if use_compact {
            crate::compact::collect_functions_compact(
                &compact_instructions,
                &layout,
                payload,
                &bytes,
                &cpp_virtual_references,
                &vector_table,
                &compact_adrp_refs,
                &compact_extra_data_targets,
            )
        } else {
            collect_functions(
                &instructions,
                &layout,
                Some(payload),
                demand.as_ref().map(|state| &state.calls),
                &cpp_virtual_references,
                (&vector_table, &vector_installs, &callback_arguments),
            )
        };
        if let Some(demand) = demand.as_mut() {
            demand.apply_function_extents(&mut functions);
        } else if !use_compact {
            crate::thumb_data::exclude_inline_data(
                &layout,
                payload,
                &noreturn_functions,
                &functions,
                &mut instructions,
            );
            refine_vector_bodies(
                &layout,
                payload,
                &noreturn_functions,
                &mut functions,
                &mut instructions,
            );
        }
        let function_index = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        let mut outgoing = if use_compact {
            let mut refs = crate::compact::collect_references_compact(
                &compact_instructions,
                &layout,
                &compact_adrp_refs,
                &compact_extra_data_targets,
            );
            refs.extend(crate::compact::discover_jump_tables_compact(
                &compact_instructions,
                &layout,
                payload,
                &bytes,
                &BTreeMap::new(),
            ));
            refs
        } else {
            let mut refs = collect_references(&instructions, &layout, payload);
            refs.extend(discover_jump_tables(&instructions, &layout, payload));
            refs
        };
        outgoing.extend_from_slice(&cpp_virtual_references);
        let cortex_m_references: Vec<_> = vector_table
            .into_iter()
            .chain(vector_installs)
            .chain(callback_arguments)
            .collect();
        outgoing.extend_from_slice(&cortex_m_references);
        outgoing.sort_unstable();
        outgoing.dedup();
        outgoing.shrink_to_fit();
        let mut incoming = Vec::with_capacity(outgoing.len());
        incoming.extend_from_slice(&outgoing);
        incoming.sort_unstable_by_key(|r| (r.to, r.from, r.kind));
        stage("collect_strings");
        let (strings, strings_limited) =
            collect_strings(&layout, payload, on_demand.then_some(INITIAL_STRING_BYTES));
        if strings.len() == MAX_STRINGS {
            warnings.push("The string list reached its 100,000-item limit.".into());
        }
        if strings_limited {
            warnings
                .push("Opening indexed strings from the first 8 MiB of eligible sections.".into());
        }
        let fingerprint_bytes = if on_demand {
            &bytes[..bytes.len().min(INITIAL_STRING_BYTES)]
        } else {
            &bytes
        };
        let fingerprint = signatures::fingerprint_binary(fingerprint_bytes, &layout);

        let mut instance = Self {
            bytes,
            layout,
            hash,
            instructions: SharedVec::from(instructions),
            compact_instructions: SharedVec::from(compact_instructions),
            compact_extra_data_targets: Arc::new(compact_extra_data_targets),
            compact_adrp_refs: Arc::new(compact_adrp_refs),
            functions,
            strings,
            warnings,
            fingerprint,
            metadata,
            noreturn_functions,
            demangled_names,
            data_overrides: BTreeMap::new(),
            struct_overlays: BTreeMap::new(),
            incoming: SharedVec::from(incoming),
            outgoing: SharedVec::from(outgoing),
            cpp_virtual_references,
            cortex_m_references,
            names,
            function_index,
            demand,
            project_index: None,
            embedded_debug: Arc::new(OnceLock::new()),
            symbol_lookup: Arc::new(OnceLock::new()),
            lazy_pdb: None,
            interproc_summaries: None,
        };
        if !indexed && instance.layout.format == "Mach-O" {
            instance.recover_objc_stack_blocks();
        }
        instance
    }

    pub fn project_index(&self) -> Option<&ProjectIndex> {
        self.project_index.as_deref()
    }

    pub fn embedded_debug(&self) -> Option<&EmbeddedDwarf> {
        let has_dwarf = self.layout.has_dwarf_section(".debug_info");
        let pdb_path = self.lazy_pdb_path();
        if !has_dwarf && pdb_path.is_none() {
            return None;
        }
        self.embedded_debug
            .get_or_init(|| {
                let info = if has_dwarf {
                    zeus_formats::debuginfo::parse_dwarf_from_layout(&self.bytes, &self.layout)?
                } else {
                    let base = self.layout.image_base.unwrap_or_else(|| {
                        self.layout
                            .sections
                            .iter()
                            .map(|s| s.address)
                            .min()
                            .unwrap_or(0)
                            & !0xfff
                    });
                    zeus_formats::debuginfo::parse_pdb_types_and_prototypes(pdb_path?, base).ok()?
                };
                let types = embedded_dwarf_types(&info);
                let convention = default_convention(self.layout.architecture, self.layout.format);
                let prototypes = dwarf_prototypes(&info, &types, convention);
                Some(EmbeddedDwarf { types, prototypes })
            })
            .as_ref()
    }

    pub fn indexed_strings(
        &self,
        mut skip: usize,
        limit: usize,
        mut matches: impl FnMut(&TextString) -> bool,
    ) -> Result<(Vec<TextString>, bool), String> {
        let Some(index) = self.project_index() else {
            return Ok((Vec::new(), false));
        };
        let mut entries = Vec::new();
        let mut more = false;
        index.scan(IndexKind::String, 0..=u64::MAX, |address, encoded| {
            let string = index::read_string(address, encoded)?;
            if matches(&string) {
                if skip != 0 {
                    skip -= 1;
                } else if entries.len() < limit {
                    entries.push(string);
                } else {
                    more = true;
                    return Ok(false);
                }
            }
            Ok(true)
        })?;
        Ok((entries, more))
    }

    pub(crate) fn attach_project_index(&mut self, store: ProjectIndex) -> Result<(), String> {
        let mut functions = Vec::new();
        let mut limits = BTreeMap::new();
        let mut coverage = BTreeMap::new();
        store.scan(IndexKind::Function, 0..=u64::MAX, |address, row| {
            let mut body = index::read_function(row)?;
            let Some(section) = self.layout.sections.iter().find(|section| {
                section.executable && self.layout.contains_file_address(section, body.start)
            }) else {
                return Err("Invalid function bounds in the project index.".into());
            };
            let unit = u64::from(self.layout.address_unit_bytes().max(1));
            let sec_file_end = section
                .address
                .saturating_add((section.backed_size() as u64) / unit);
            let limit = body.limit.min(sec_file_end);
            let end = body.end.min(limit);
            if body.start != address || end <= body.start || limit <= body.start {
                return Err("Invalid function bounds in the project index.".into());
            }
            body.limit = limit;
            body.end = end;
            body.coverage.end = body.coverage.end.min(end);
            limits.insert(address, body.limit);
            coverage.insert(address, body.coverage);
            functions.push(body.into_function());
            Ok(true)
        })?;
        let funclets = &self.layout.pe_seh_funclets;
        if funclets.iter().any(|address| !limits.contains_key(address)) {
            // Older stores may omit leaf routines referenced only from SEH tables.
            // Keep the existing index and decode those additional bodies on demand.
            for mut function in collect_functions(
                &[],
                &self.layout,
                None,
                Some(&BTreeMap::new()),
                &[],
                (&[], &[], &[]),
            ) {
                if funclets.binary_search(&function.start).is_err()
                    || limits.contains_key(&function.start)
                {
                    continue;
                }
                if let Some((&next, _)) = limits.range(function.start..).next() {
                    function.end = function.end.min(next);
                }
                limits.insert(function.start, function.end);
                functions.push(function);
            }
            functions.sort_unstable_by_key(|function| function.start);
        }
        if let Some(demand) = &mut self.demand {
            demand.function_limits = limits;
            demand.bodies = coverage;
        }
        self.functions = functions;
        self.function_index = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        self.project_index = Some(Arc::new(store));
        Ok(())
    }

    pub fn is_on_demand(&self) -> bool {
        self.demand.is_some()
    }

    pub fn is_fast_lazy(&self) -> bool {
        self.demand.as_ref().is_some_and(|d| d.fast_lazy)
    }

    pub fn is_body_capped(&self, start: u64) -> bool {
        self.demand
            .as_ref()
            .and_then(|state| state.bodies.get(&start))
            .is_some_and(|body| body.capped)
    }

    pub fn has_loaded_body(&self, start: u64) -> bool {
        if self.has_compact_instructions() {
            return self
                .instruction_index(start)
                .is_some_and(|index| self.compact_instructions[index].address == start);
        }
        self.demand.as_ref().is_none_or(|state| {
            state.is_manual(start)
                || (state
                    .hot
                    .iter()
                    .any(|(key, _)| *key == Window::Function(start))
                    && state.bodies.get(&start).is_some_and(|body| !body.capped))
        }) && self
            .instruction_index(start)
            .is_some_and(|index| self.instructions[index].address == start)
    }

    /// Expand a known function body before constructing its assembly, CFG, or pseudocode.
    pub fn ensure_function_decoded(&mut self, address: u64) -> bool {
        if self.demand.is_none() {
            return false;
        }
        let address = if self.function(address).is_none()
            && (address & 1) == 1
            && (matches!(
                self.layout.architecture_at(address & !1),
                Architecture::Thumb
            ) || (self.layout.elf_mips16
                && matches!(
                    self.layout.architecture_at(address & !1),
                    Architecture::Mips32
                )))
            && self
                .layout
                .section(address & !1)
                .is_some_and(|s| s.executable && self.layout.contains_file_address(s, address & !1))
        {
            address & !1
        } else {
            address
        };
        let mut changed = false;
        for pass in 0..2 {
            if self.is_fast_lazy()
                && self.function(address).is_none()
                && let Some(section) = self
                    .layout
                    .section(address)
                    .filter(|s| s.executable && self.layout.contains_file_address(s, address))
            {
                let unit = u64::from(self.layout.address_unit_bytes().max(1));
                let sec_end = section
                    .address
                    .saturating_add((section.backed_size() as u64) / unit);
                let next_start = self.functions
                    [self.functions.partition_point(|f| f.start <= address)..]
                    .first()
                    .map_or(sec_end, |f| f.start);
                let end = sec_end.min(next_start).max(address.saturating_add(1));
                let provisional = Function {
                    start: address,
                    end,
                    name: format!("sub_{address:x}"),
                    source: "OnDemand",
                };
                let idx = self.functions.partition_point(|f| f.start < address);
                if let Some(prev) = idx.checked_sub(1).and_then(|i| self.functions.get_mut(i))
                    && prev.end > address
                {
                    prev.end = address;
                    if let Some(demand) = self.demand.as_mut()
                        && let Some(limit) = demand.function_limits.get_mut(&prev.start)
                        && *limit > address
                    {
                        *limit = address;
                    }
                }
                self.functions.insert(idx, provisional);
                self.function_index = self
                    .functions
                    .iter()
                    .enumerate()
                    .map(|(index, function)| (function.start, index))
                    .collect();
                if let Some(demand) = self.demand.as_mut() {
                    demand.function_limits.insert(address, end);
                }
            }
            let Some(demand) = self.demand.as_ref() else {
                return changed;
            };
            let Some(function) = self.function(address) else {
                return changed;
            };
            let start = function.start;
            if function.source == "User"
                && demand.is_manual(start)
                && self.instruction_index(start).is_some()
            {
                return changed;
            }
            let Some(&limit) = demand.function_limits.get(&start) else {
                return changed;
            };
            let mut function = Function {
                end: limit,
                ..function.clone()
            };
            let exception_entries: Vec<_> = self.exception_entries(&function).collect();
            if !exception_entries.is_empty()
                && let Some(&end) = self.layout.unwind_ends.get(&start)
            {
                function.end = function.end.max(end);
            }
            let window = Window::Function(start);
            let demand = self.demand.as_mut().expect("on-demand analysis");
            let is_fast_lazy = demand.fast_lazy;
            let resident = demand.touch(window);
            if resident
                && demand
                    .bodies
                    .get(&start)
                    .is_some_and(|body| !body.capped || body.budget >= FUNCTION_BUDGET)
            {
                if pass == 0 && is_fast_lazy && start < address {
                    let capped_before = demand
                        .bodies
                        .get(&start)
                        .is_some_and(|b| b.capped && b.end <= address);
                    if capped_before && let Some(&index) = self.function_index.get(&start) {
                        self.functions[index].end = address;
                        demand.function_limits.insert(start, address);
                    }
                    if self.function(address).is_none() {
                        continue;
                    }
                }
                return changed;
            }
            let (mut rows, body) = self
                .project_index
                .as_ref()
                .and_then(|store| {
                    index::read_body(store, start, FUNCTION_BUDGET)
                        .ok()
                        .flatten()
                        .filter(|(rows, _)| contains_exception_entries(rows, &exception_entries))
                })
                .unwrap_or_else(|| {
                    demand.read_or_decode_with_exceptions(
                        &self.layout,
                        &self.bytes,
                        &function,
                        &self.noreturn_functions,
                        Some(&exception_entries),
                    )
                });
            demand.remove(window, &mut self.instructions);
            demand.admit(
                window,
                rows.iter().map(|row| row.address).collect(),
                &mut self.instructions,
            );
            demand.bodies.insert(start, body);
            // Prefer seeded decoding over arbitrary linear windows while preserving explicit edits.
            rows.retain(|row| {
                let first = self
                    .instructions
                    .partition_point(|existing| existing.address < row.address)
                    .saturating_sub(1);
                let end = row.address.saturating_add(u64::from(row.size));
                !self.instructions[first..]
                    .iter()
                    .take_while(|old| old.address < end)
                    .any(|old| {
                        demand.is_manual(old.address)
                            && old.address.saturating_add(u64::from(old.size)) > row.address
                    })
            });
            let has_new_target = !is_fast_lazy
                && rows.iter().any(|row| {
                    row.flow == Flow::Call
                        && row
                            .target
                            .is_some_and(|target| !self.function_index.contains_key(&target))
                });
            let has_vptr_stores = !is_fast_lazy
                && self.project_index.is_none()
                && !find_vptr_stores(&rows, &self.layout, &self.bytes[self.layout.slice.clone()])
                    .is_empty();
            let has_vector_install = !is_fast_lazy
                && self.project_index.is_none()
                && !installed_vectors(&rows, &self.layout, &self.bytes[self.layout.slice.clone()])
                    .is_empty();
            let has_indirect_jump = is_fast_lazy
                && rows
                    .iter()
                    .any(|row| row.flow == Flow::Jump && row.target.is_none());
            demand.record_calls(&rows);
            self.instructions.retain(|old| {
                let end = old.address.saturating_add(u64::from(old.size));
                let next = rows.partition_point(|row| row.address < end);
                next.checked_sub(1).is_none_or(|index| {
                    let replacement = &rows[index];
                    replacement
                        .address
                        .saturating_add(u64::from(replacement.size))
                        <= old.address
                })
            });
            self.instructions.extend(rows);
            self.instructions.sort_by_key(|row| row.address);
            if !is_fast_lazy
                && (has_new_target || has_vptr_stores || has_vector_install)
                && self.project_index.is_none()
            {
                self.refresh_graph_and_refs();
            } else {
                if let Some(&index) = self.function_index.get(&start) {
                    demand.apply_extent(&mut self.functions[index], limit);
                }
                if !is_fast_lazy || has_indirect_jump {
                    self.refresh_references();
                }
            }
            if self.layout.format == "Mach-O" {
                self.recover_objc_stack_blocks_for(start);
            }
            changed = true;
            if pass == 0 && is_fast_lazy && start < address {
                if self.function(address).is_none() {
                    continue;
                }
                let capped_before = self
                    .demand
                    .as_ref()
                    .and_then(|d| d.bodies.get(&start))
                    .is_some_and(|b| b.capped && b.end <= address);
                if capped_before && let Some(&index) = self.function_index.get(&start) {
                    self.functions[index].end = address;
                    if let Some(d) = self.demand.as_mut() {
                        d.function_limits.insert(start, address);
                    }
                    continue;
                }
            }
            break;
        }
        changed
    }

    pub fn display_name(&self, address: u64) -> Option<&str> {
        self.demangled_names
            .get(&address)
            .or_else(|| self.names.get(&address))
            .map(String::as_str)
            .or_else(|| {
                self.lazy_pdb.as_deref().and_then(|pdb| {
                    self.layout
                        .section(address)
                        .is_some_and(|s| s.executable)
                        .then(|| pdb.lookup_public_va(address))
                        .flatten()
                })
            })
    }

    /// The last scanned string entry at an exact address, preserving encoding metadata.
    pub fn string_entry_at(&self, address: u64) -> Option<&TextString> {
        let end = self
            .strings
            .partition_point(|string| string.address <= address);
        self.strings[..end]
            .last()
            .filter(|string| string.address == address)
    }

    /// The last scanned string at an exact address, from the address-sorted resident list.
    pub fn string_at(&self, address: u64) -> Option<&str> {
        self.string_entry_at(address)
            .map(|string| string.text.as_str())
    }

    /// Look up a resident string or decode a bounded ASCII/UTF-16LE C string from mapped bytes.
    /// Returns `(text, is_wide)` where `is_wide == true` indicates UTF-16LE encoding.
    pub fn string_or_rodata_with_encoding_at(&self, address: u64) -> Option<(Cow<'_, str>, bool)> {
        if self
            .layout
            .section(address)
            .is_some_and(|sec| is_non_literal_metadata_section(&sec.name))
        {
            return None;
        }
        if let Some(entry) = self.string_entry_at(address) {
            return Some((
                Cow::Borrowed(entry.text.as_str()),
                entry.encoding == "UTF-16",
            ));
        }
        let sec = self.layout.section(address)?;
        let is_uefi_data = self.layout.is_uefi() && !sec.executable;
        if (sec.writable && !is_uefi_data)
            || (sec.executable && !self.layout.elf_sectionless && self.layout.raw.is_none())
        {
            return None;
        }
        let unit = usize::from(self.layout.address_unit_bytes().max(1));
        let rel = usize::try_from(address.checked_sub(sec.address)?).ok()? * unit;
        let payload = self.bytes.get(self.layout.slice.clone())?;
        let sec_bytes = sec.bytes(payload);
        let slice = sec_bytes.get(rel..rel.saturating_add(256).min(sec_bytes.len()))?;
        let is_c_str_byte =
            |b: u8| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t');
        let decode_utf16le = || -> Option<String> {
            if self.layout.endian != binary::Endian::Little || (rel & 1) != 0 {
                return None;
            }
            let mut chars = Vec::new();
            for &[lo, hi] in slice.as_chunks::<2>().0 {
                if lo == 0 && hi == 0 {
                    break;
                }
                if hi != 0 || !is_c_str_byte(lo) || chars.len() >= 128 {
                    return None;
                }
                chars.push(lo);
            }
            (chars.len() >= 2).then(|| String::from_utf8_lossy(&chars).into_owned())
        };
        if sec.writable && is_uefi_data {
            if let Some(wide) = decode_utf16le() {
                return Some((Cow::Owned(wide), true));
            }
            return None;
        }
        if let Some(nul) = slice.iter().position(|&b| b == 0) {
            let name_lower = sec.name.to_ascii_lowercase();
            let is_explicit_str_sec = name_lower.contains("cstring") || name_lower.contains(".str");
            let is_str_sec = is_explicit_str_sec || name_lower.contains("rodata");
            let mut narrow_ok = true;
            if is_str_sec && !is_explicit_str_sec && nul < 2 {
                let starts_c_str_at = |pos: usize, min_len: usize| -> bool {
                    sec_bytes
                        .get(pos..pos.saturating_add(256).min(sec_bytes.len()))
                        .and_then(|s| s.iter().position(|&b| b == 0).map(|n| (s, n)))
                        .is_some_and(|(s, n)| {
                            n >= min_len && s[..n].iter().all(|&b| is_c_str_byte(b))
                        })
                };
                let preceded_by_c_str_tail = |pos: usize, min_len: usize| -> bool {
                    pos >= min_len
                        && sec_bytes[pos - min_len..pos]
                            .iter()
                            .all(|&b| is_c_str_byte(b))
                };
                narrow_ok = if nul == 1 {
                    preceded_by_c_str_tail(rel, 4)
                        || ((rel == 0 || sec_bytes[rel - 1] == 0)
                            && (starts_c_str_at(rel + 2, 4)
                                || (starts_c_str_at(rel + 2, 2)
                                    && rel >= 5
                                    && preceded_by_c_str_tail(rel - 1, 4))))
                } else {
                    starts_c_str_at(rel + 1, 4)
                        && (preceded_by_c_str_tail(rel, 4)
                            || (rel > 0
                                && sec_bytes[rel - 1] == 0
                                && preceded_by_c_str_tail(rel - 1, 4))
                            || (rel > 0
                                && sec_bytes[rel - 1] != 0
                                && sec_bytes[rel.saturating_sub(32)..rel]
                                    .iter()
                                    .enumerate()
                                    .any(|(k, &b)| {
                                        b == 0
                                            && preceded_by_c_str_tail(rel.saturating_sub(32) + k, 4)
                                    })))
                };
            } else if (nul == 0 && !name_lower.contains("cstring"))
                || (!is_str_sec && nul < 4)
                || (!is_explicit_str_sec && nul < 2)
            {
                narrow_ok = false;
            }
            if narrow_ok {
                let raw = &slice[..nul];
                if raw.iter().all(|&b| is_c_str_byte(b)) {
                    return Some((Cow::Owned(String::from_utf8_lossy(raw).into_owned()), false));
                }
            }
        }
        decode_utf16le().map(|wide| (Cow::Owned(wide), true))
    }

    /// Look up a resident string or decode a bounded C string directly from read-only mapped bytes.
    pub fn string_or_rodata_at(&self, address: u64) -> Option<Cow<'_, str>> {
        self.string_or_rodata_with_encoding_at(address)
            .map(|(text, _)| text)
    }

    pub fn is_noreturn(&self, address: u64) -> bool {
        self.noreturn_functions.contains(&address)
    }

    /// Assign or update a symbol/stub display name at `address` without changing `function.source`.
    pub fn set_symbol_name(&mut self, address: u64, name: impl Into<String>) {
        let name = name.into();
        let trimmed = name.trim();
        if trimmed.is_empty() {
            return;
        }
        self.names.insert(address, trimmed.to_owned());
        if let Some(pretty) = demangle::demangle(trimmed) {
            self.demangled_names.insert(address, pretty);
        }
        self.symbol_lookup = Arc::new(OnceLock::new());
    }

    /// Assign or update a user-visible symbol/function name at `address`.
    pub fn rename_symbol(&mut self, address: u64, name: String) {
        let trimmed = name.trim();
        if trimmed.is_empty() {
            self.names.remove(&address);
            self.demangled_names.remove(&address);
        } else {
            self.names.insert(address, trimmed.to_owned());
            if let Some(pretty) = demangle::demangle(trimmed) {
                self.demangled_names.insert(address, pretty);
            } else {
                self.demangled_names.remove(&address);
            }
            if let Some(&idx) = self.function_index.get(&address) {
                self.functions[idx].name = trimmed.to_owned();
                self.functions[idx].source = "User";
            }
        }
        self.symbol_lookup = Arc::new(OnceLock::new());
    }

    pub fn scan_signatures_builtin(&self) -> Vec<SignatureHit> {
        let rules = signatures::builtin_signatures();
        signatures::scan_signatures(&self.bytes, Some(&self.layout), &rules, 512)
    }

    pub fn scan_signatures(&self, rules: &[SignatureRule], max_hits: usize) -> Vec<SignatureHit> {
        signatures::scan_signatures(&self.bytes, Some(&self.layout), rules, max_hits)
    }

    /// Match FLIRT `.pat` text signatures against recognized functions.
    pub fn match_flirt_pat(
        &mut self,
        pat_source: &str,
        apply_names: bool,
        max_hits: usize,
    ) -> Result<Vec<FlirtMatch>, String> {
        let patterns = flirt::parse_pat_file(pat_source)?;
        let hits = flirt::match_flirt_patterns(self, &patterns, max_hits);
        if apply_names {
            self.apply_flirt_names(&hits);
        }
        Ok(hits)
    }

    /// Match a FLIRT binary `.sig` (v5–v10) database via prefix/wildcard trie.
    pub fn match_flirt_sig(
        &mut self,
        sig_bytes: &[u8],
        apply_names: bool,
        max_hits: usize,
    ) -> Result<Vec<FlirtMatch>, String> {
        let (_, trie) = flirt::FlirtTrie::from_sig_bytes(sig_bytes)?;
        let hits = trie.match_analysis(self, max_hits);
        if apply_names {
            self.apply_flirt_names(&hits);
        }
        Ok(hits)
    }

    /// Match the built-in pure-Rust FLIRT database against recognized functions.
    pub fn match_flirt_builtin(&mut self, apply_names: bool, max_hits: usize) -> Vec<FlirtMatch> {
        let patterns = flirt::builtin_flirt_patterns();
        let hits = flirt::match_flirt_patterns(self, &patterns, max_hits);
        if apply_names {
            self.apply_flirt_names(&hits);
        }
        hits
    }

    /// Rename unnamed `sub_*` / `fn_*` functions using matched FLIRT symbol names.
    pub fn apply_flirt_names(&mut self, hits: &[FlirtMatch]) -> usize {
        let mut renamed = 0usize;
        for hit in hits {
            if let Some(func) = self.function(hit.address)
                && (func.name.starts_with("sub_") || func.name.starts_with("fn_"))
            {
                self.rename_symbol(hit.address, hit.matched_symbol.clone());
                renamed += 1;
            }
        }
        renamed
    }

    pub fn scan_yara_builtin(&self) -> Result<Vec<YaraHit>, String> {
        yara::scan_builtin(&self.bytes, Some(&self.layout))
    }

    pub fn scan_yara_custom(&self, source: &str) -> Result<Vec<YaraHit>, String> {
        yara::scan_custom(&self.bytes, Some(&self.layout), source)
    }

    /// Synchronize symbol names, demangled names, and noreturn markers from `self.layout.symbols`.
    pub fn sync_symbols_from_layout(&mut self) {
        self.project_index = None;
        for symbol in &self.layout.symbols {
            if let Some(address) = symbol.address {
                self.names
                    .entry(address)
                    .or_insert_with(|| symbol.name.clone());
                if let Some(pretty) = demangle::demangle(&symbol.name) {
                    self.demangled_names.entry(address).or_insert(pretty);
                }
                if is_noreturn_symbol(&symbol.name) {
                    self.noreturn_functions.insert(address);
                }
            }
        }
        if let Some(demand) = self.demand.as_mut() {
            demand.bodies.clear();
            demand.code_index = Arc::default();
        }
        self.symbol_lookup = Arc::new(OnceLock::new());
        self.refresh_graph_and_refs();
    }

    pub fn refresh_graph_and_refs(&mut self) {
        let payload = &self.bytes[self.layout.slice.clone()];
        if self.has_compact_instructions() {
            self.cpp_virtual_references = cpp_virtual_references(&self.layout, &self.metadata);
            self.cpp_virtual_references.sort_unstable();
            self.cpp_virtual_references.dedup();
            let mut vector_table = cortex_m::table_references(&self.layout, payload);
            vector_table.extend(crate::embedded_vectors::arm_table_references(
                &self.layout,
                payload,
            ));
            vector_table.extend(crate::embedded_vectors::rl78_table_references(
                &self.layout,
                payload,
            ));
            let user_functions: Vec<Function> = self
                .functions
                .iter()
                .filter(|f| f.source == "User")
                .cloned()
                .collect();
            let mut functions = crate::compact::collect_functions_compact(
                &self.compact_instructions,
                &self.layout,
                payload,
                &self.bytes,
                &self.cpp_virtual_references,
                &vector_table,
                &self.compact_adrp_refs,
                &self.compact_extra_data_targets,
            );
            self.cortex_m_references = vector_table;
            for uf in user_functions {
                functions.retain(|f| f.start != uf.start);
                functions.push(uf);
            }
            functions.sort_by_key(|f| f.start);
            for i in 0..functions.len().saturating_sub(1) {
                let next_start = functions[i + 1].start;
                if functions[i].end > next_start {
                    functions[i].end = next_start;
                }
            }
            self.functions = functions;
            self.function_index = self
                .functions
                .iter()
                .enumerate()
                .map(|(index, function)| (function.start, index))
                .collect();
            self.symbol_lookup = Arc::new(OnceLock::new());
            self.refresh_references();
            return;
        }
        crate::rh850_table::exclude_data(&mut self.instructions, &self.layout, payload);
        crate::automotive_table::exclude_data(&mut self.instructions, &self.layout, payload);
        self.cpp_virtual_references = cpp_virtual_references(&self.layout, &self.metadata);
        self.cpp_virtual_references.extend(find_vptr_stores(
            &self.instructions,
            &self.layout,
            &self.bytes[self.layout.slice.clone()],
        ));
        self.cpp_virtual_references.sort_unstable();
        self.cpp_virtual_references.dedup();
        let mut vector_table = cortex_m::table_references(&self.layout, payload);
        vector_table.extend(crate::embedded_vectors::arm_table_references(
            &self.layout,
            payload,
        ));
        vector_table.extend(crate::embedded_vectors::rl78_table_references(
            &self.layout,
            payload,
        ));
        let vector_installs = installed_vectors(&self.instructions, &self.layout, payload);
        let callback_arguments =
            cortex_m::callback_arguments(&self.instructions, &self.layout, payload);
        let user_functions: Vec<Function> = self
            .functions
            .iter()
            .filter(|f| f.source == "User")
            .cloned()
            .collect();
        let mut functions = collect_functions(
            &self.instructions,
            &self.layout,
            Some(payload),
            self.demand.as_ref().map(|state| &state.calls),
            &self.cpp_virtual_references,
            (&vector_table, &vector_installs, &callback_arguments),
        );
        self.cortex_m_references = vector_table
            .into_iter()
            .chain(vector_installs)
            .chain(callback_arguments)
            .collect();
        for uf in user_functions {
            functions.retain(|f| f.start != uf.start);
            functions.push(uf);
        }
        functions.sort_by_key(|f| f.start);
        for i in 0..functions.len().saturating_sub(1) {
            let next_start = functions[i + 1].start;
            if functions[i].end > next_start {
                functions[i].end = next_start;
            }
        }
        if let Some(demand) = self.demand.as_mut() {
            demand.apply_function_extents(&mut functions);
        } else {
            crate::thumb_data::exclude_inline_data(
                &self.layout,
                payload,
                &self.noreturn_functions,
                &functions,
                &mut self.instructions,
            );
            refine_vector_bodies(
                &self.layout,
                payload,
                &self.noreturn_functions,
                &mut functions,
                &mut self.instructions,
            );
        }
        self.functions = functions;
        self.function_index = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        self.symbol_lookup = Arc::new(OnceLock::new());
        self.refresh_references();
    }

    fn refresh_references(&mut self) {
        let payload = self
            .bytes
            .get(self.layout.slice.clone())
            .unwrap_or_default();
        let mut outgoing = if self.has_compact_instructions() {
            let mut refs = crate::compact::collect_references_compact(
                &self.compact_instructions,
                &self.layout,
                &self.compact_adrp_refs,
                &self.compact_extra_data_targets,
            );
            refs.extend(crate::compact::discover_jump_tables_compact(
                &self.compact_instructions,
                &self.layout,
                payload,
                &self.bytes,
                &self.data_overrides,
            ));
            refs
        } else {
            let mut refs = collect_references(&self.instructions, &self.layout, payload);
            refs.extend(discover_jump_tables(
                &self.instructions,
                &self.layout,
                payload,
            ));
            refs
        };
        outgoing.extend_from_slice(&self.cpp_virtual_references);
        outgoing.extend_from_slice(&self.cortex_m_references);
        for blk in &self.metadata.objc_blocks {
            if let Some(inv) = blk.invoke_address
                && self.layout.section(inv).is_some_and(|s| s.executable)
            {
                let from = blk.caller_site.unwrap_or(blk.literal_address);
                if from != 0 {
                    outgoing.push(Reference {
                        from,
                        to: inv,
                        kind: ReferenceKind::Call,
                    });
                }
            }
        }
        outgoing.sort_unstable();
        outgoing.dedup();
        outgoing.shrink_to_fit();
        let mut incoming = Vec::with_capacity(outgoing.len());
        incoming.extend_from_slice(&outgoing);
        incoming.sort_unstable_by_key(|r| (r.to, r.from, r.kind));
        self.outgoing = SharedVec::from(outgoing);
        self.incoming = SharedVec::from(incoming);
    }

    pub fn recover_objc_stack_blocks(&mut self) {
        if self.layout.format != "Mach-O" || self.layout.bits != 64 {
            return;
        }
        let fn_starts: Vec<u64> = self.functions.iter().map(|f| f.start).collect();
        self.recover_objc_stack_blocks_list(&fn_starts);
    }

    fn recover_objc_stack_blocks_for(&mut self, fn_start: u64) {
        if self.layout.format != "Mach-O" || self.layout.bits != 64 {
            return;
        }
        self.recover_objc_stack_blocks_list(&[fn_start]);
    }

    fn recover_objc_stack_blocks_list(&mut self, initial_fns: &[u64]) {
        let bytes_handle = self.bytes.clone();
        let payload = bytes_handle
            .get(self.layout.slice.clone())
            .unwrap_or(&bytes_handle[..]);
        let mut to_scan: Vec<u64> = initial_fns.to_vec();
        let mut scanned: BTreeSet<u64> = BTreeSet::new();
        let mut added_any = false;

        for _pass in 0..2 {
            let mut next_invokes = Vec::new();
            for fn_start in to_scan.drain(..) {
                if !scanned.insert(fn_start) {
                    continue;
                }
                let Some(func) = self.function(fn_start).cloned() else {
                    continue;
                };
                let slice_cow = self.decode_range(func.start, func.end);
                if slice_cow.is_empty() {
                    continue;
                }
                let outer_block = self
                    .metadata
                    .objc_blocks
                    .iter()
                    .find(|b| b.invoke_address == Some(func.start));
                let outer_byref_offsets: BTreeSet<u64> = outer_block
                    .map(|b| {
                        b.captures
                            .iter()
                            .filter(|c| c.is_byref)
                            .map(|c| c.offset)
                            .collect()
                    })
                    .unwrap_or_default();

                let discovered = crate::objc_blocks::scan_function_stack_blocks(
                    payload,
                    &self.layout,
                    &slice_cow,
                    func.start,
                    outer_block.is_some(),
                    &outer_byref_offsets,
                );
                for blk in discovered {
                    let already = self.metadata.objc_blocks.iter().any(|existing| {
                        existing.invoke_address == blk.invoke_address
                            && existing.descriptor_address == blk.descriptor_address
                            && existing.caller_function == blk.caller_function
                    });
                    if already {
                        continue;
                    }
                    if let Some(inv) = blk.invoke_address
                        && self.layout.section(inv).is_some_and(|s| s.executable)
                    {
                        self.layout.function_starts.push(inv);
                        self.names
                            .entry(inv)
                            .or_insert_with(|| format!("__block_invoke_0x{inv:X}"));
                        next_invokes.push(inv);
                    }
                    if self.metadata.objc_blocks.len() < 512 {
                        self.metadata.objc_blocks.push(blk);
                        added_any = true;
                    }
                }
            }
            if next_invokes.is_empty() {
                break;
            }
            self.layout.function_starts.sort_unstable();
            self.layout.function_starts.dedup();
            self.refresh_graph_and_refs();
            for &inv in &next_invokes {
                self.ensure_function_decoded(inv);
            }
            to_scan = next_invokes;
        }
        if added_any || !self.metadata.objc_blocks.is_empty() {
            self.refresh_references();
        }
    }

    /// Re-decode executable sections overlapping `changed_offsets` against `patched_bytes`
    /// and refresh functions, CFG/call references, and jump tables.
    pub fn redecode_patched(
        &mut self,
        patched_bytes: impl Into<ByteSource>,
        changed_offsets: &[Range<usize>],
    ) {
        self.bytes = patched_bytes.into();
        if changed_offsets.is_empty() {
            return;
        }
        self.embedded_debug = Arc::new(OnceLock::new());
        self.project_index = None;
        if let Some(demand) = self.demand.as_mut() {
            demand.bodies.clear();
            demand.calls.clear();
            demand.code_index = Arc::default();
        }
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return;
        };
        let refresh_virtual_tables = thumb_elf(&self.layout);
        if refresh_virtual_tables {
            self.metadata.cpp_classes =
                metadata::extract_runtime_metadata(&self.bytes, &self.layout).cpp_classes;
        }
        let exec_sections: Vec<_> = self
            .layout
            .sections
            .iter()
            .filter(|s| s.executable && s.backed_size() != 0)
            .cloned()
            .collect();
        if self.has_compact_instructions() {
            let exec_refs: Vec<&_> = exec_sections.iter().collect();
            let total_exec_bytes: usize = exec_refs
                .iter()
                .map(|s| s.bytes(payload).len())
                .sum::<usize>()
                .max(1);
            let (c_insns, c_extra, c_adrp, _) = crate::compact::decode_compact_sections(
                &self.layout,
                payload,
                &exec_refs,
                total_exec_bytes,
            );
            self.compact_instructions = SharedVec::from(c_insns);
            self.compact_extra_data_targets = Arc::new(c_extra);
            self.compact_adrp_refs = Arc::new(c_adrp);
            let saved_overrides = self.data_overrides.clone();
            for (addr, width) in saved_overrides {
                self.define_data_inner(addr, width);
            }
            self.refresh_graph_and_refs();
            return;
        }
        let total_exec_bytes: usize = exec_sections
            .iter()
            .map(|s| s.bytes(payload).len())
            .sum::<usize>()
            .max(1);
        let mut touched_addr_ranges: Vec<Range<u64>> = Vec::new();
        let mut replacement_insns = Vec::new();
        for section in exec_sections {
            let sec_file_start = self.layout.slice.start + section.offset;
            let sec_file_end = sec_file_start.saturating_add(section.file_size);
            let overlapping: Vec<&Range<usize>> = changed_offsets
                .iter()
                .filter(|r| r.start < sec_file_end && r.end > sec_file_start)
                .collect();
            if overlapping.is_empty() {
                continue;
            }
            let sec_bytes = section.bytes(payload);
            let sec_base_arch = self.layout.architecture_at(section.address);
            let fixed_step = match sec_base_arch {
                Architecture::Arm64
                | Architecture::Arm
                | Architecture::RiscV32
                | Architecture::RiscV64
                | Architecture::Mips32
                | Architecture::Mips64
                | Architecture::PowerPc32
                | Architecture::PowerPc64
                | Architecture::Sparc32
                | Architecture::Sparc64
                | Architecture::Hexagon
                | Architecture::CellSpu => Some(4usize),
                Architecture::Ebpf => Some(8usize),
                _ => None,
            };

            if sec_bytes.len() > 65_536 && self.layout.mode_spans.is_empty() {
                let unit = usize::from(self.layout.address_unit_bytes().max(1));
                let Ok(mut decoder) = Decoder::for_layout(&self.layout, sec_base_arch) else {
                    continue;
                };
                let mut sec_ranges: Vec<Range<usize>> = overlapping
                    .iter()
                    .filter_map(|r| {
                        let start = r.start.saturating_sub(sec_file_start).min(sec_bytes.len());
                        let end = r
                            .end
                            .min(sec_file_end)
                            .saturating_sub(sec_file_start)
                            .min(sec_bytes.len());
                        (end > start).then_some(start..end)
                    })
                    .collect();
                sec_ranges.sort_by_key(|r| r.start);
                for patch_rel in sec_ranges {
                    if let Some(step) = fixed_step {
                        let win_rel_start = (patch_rel.start / step) * step;
                        let win_rel_end = patch_rel
                            .end
                            .div_ceil(step)
                            .saturating_mul(step)
                            .min(sec_bytes.len());
                        if win_rel_end > win_rel_start {
                            let win_va_start = section.address + (win_rel_start / unit) as u64;
                            let win_va_end = section.address + (win_rel_end / unit) as u64;
                            let mut local = Vec::new();
                            let cap = ((win_rel_end - win_rel_start) / step).max(1) + 4;
                            let _ = decoder.section(
                                &sec_bytes[win_rel_start..win_rel_end],
                                win_va_start,
                                cap,
                                &mut local,
                            );
                            touched_addr_ranges.push(win_va_start..win_va_end);
                            replacement_insns.extend(local);
                        }
                    } else {
                        let patch_va_start = section.address + (patch_rel.start / unit) as u64;
                        let patch_va_end = section.address + (patch_rel.end.div_ceil(unit)) as u64;
                        let prev_idx = self
                            .instructions
                            .partition_point(|ins| ins.address <= patch_va_start);
                        let win_va_start = prev_idx
                            .checked_sub(1)
                            .map(|i| self.instructions[i].address)
                            .filter(|&a| a >= section.address && a <= patch_va_start)
                            .unwrap_or(patch_va_start);
                        let mut rel = (win_va_start - section.address) as usize * unit;
                        let mut local = Vec::new();
                        for _ in 0..512 {
                            if rel >= sec_bytes.len() {
                                break;
                            }
                            let va = section.address + (rel / unit) as u64;
                            if va >= patch_va_end
                                && self
                                    .instructions
                                    .binary_search_by_key(&va, |ins| ins.address)
                                    .is_ok()
                            {
                                break;
                            }
                            if let Some(insn) = decoder.decode_one(&sec_bytes[rel..], va)
                                && insn.size > 0
                                && usize::from(insn.size) * unit <= sec_bytes.len() - rel
                            {
                                let sz = usize::from(insn.size) * unit;
                                local.push(insn);
                                rel += sz;
                            } else {
                                let sz = decoder.undecoded_width(&sec_bytes[rel..]);
                                let operands = sec_bytes[rel..rel + sz]
                                    .iter()
                                    .map(|byte| format!("0x{byte:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                local.push(Instruction {
                                    address: va,
                                    size: (sz / unit).max(1) as u8,
                                    mnemonic: ".byte".into(),
                                    operands,
                                    flow: Flow::Linear,
                                    target: None,
                                    data_target: None,
                                    delay_slots: 0,
                                    packet_flags: 0,
                                    sleigh: None,
                                    structured: None,
                                });
                                rel += sz;
                            }
                        }
                        let win_va_end = section.address + (rel / unit) as u64;
                        if win_va_end > win_va_start {
                            touched_addr_ranges.push(win_va_start..win_va_end);
                            replacement_insns.extend(local);
                        }
                    }
                }
                continue;
            }

            let unit = usize::from(self.layout.address_unit_bytes().max(1));
            let sec_addr_len = (section.backed_size() / unit) as u64;
            let proportional = ((MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
                / total_exec_bytes as u128) as usize;
            let existing_start = self
                .instructions
                .partition_point(|ins| ins.address < section.address);
            let existing_end = self
                .instructions
                .partition_point(|ins| ins.address < section.address + sec_addr_len);
            let cap = proportional
                .clamp(4_096, MAX_INSTRUCTIONS)
                .max(existing_end.saturating_sub(existing_start));
            let mut local = Vec::new();
            let complete = decode_section_with_layout(
                &self.layout,
                sec_bytes,
                section.address,
                cap,
                &mut local,
            );
            let covered_end = if complete {
                section.address + sec_addr_len
            } else {
                local
                    .last()
                    .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
                    .unwrap_or(section.address)
            };
            touched_addr_ranges.push(section.address..covered_end);
            replacement_insns.extend(local);

            for patch_range in overlapping {
                let local_off = (patch_range.start.saturating_sub(sec_file_start) / unit) * unit;
                let patch_addr = section.address + (local_off / unit) as u64;
                if patch_addr >= covered_end
                    && let Some(tail) = sec_bytes.get(local_off..)
                {
                    let mut extra = Vec::new();
                    let _ = decode_section_with_layout(
                        &self.layout,
                        tail,
                        patch_addr,
                        4_096,
                        &mut extra,
                    );
                    let extra_end = extra
                        .last()
                        .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
                        .unwrap_or(patch_addr);
                    if extra_end > patch_addr {
                        touched_addr_ranges.push(patch_addr..extra_end);
                        replacement_insns.extend(extra);
                    }
                }
            }
        }
        let redecoded_code = !touched_addr_ranges.is_empty();
        if redecoded_code {
            self.instructions.retain(|ins| {
                !touched_addr_ranges
                    .iter()
                    .any(|range| range.contains(&ins.address))
            });
            self.instructions.extend(replacement_insns);
            self.instructions.sort_by_key(|ins| ins.address);
            self.instructions.dedup_by_key(|ins| ins.address);
            if let Some(demand) = self.demand.as_mut() {
                for range in touched_addr_ranges {
                    let first = self
                        .instructions
                        .partition_point(|row| row.address < range.start);
                    let last = self
                        .instructions
                        .partition_point(|row| row.address < range.end);
                    let addresses = self.instructions[first..last]
                        .iter()
                        .map(|row| row.address)
                        .collect();
                    demand.admit(
                        Window::Linear(range.start),
                        addresses,
                        &mut self.instructions,
                    );
                }
                demand.record_calls(&self.instructions);
            }
            let saved_overrides = self.data_overrides.clone();
            for (addr, width) in saved_overrides {
                self.define_data_inner(addr, width);
            }
        }
        if redecoded_code || self.is_on_demand() || refresh_virtual_tables {
            self.refresh_graph_and_refs();
        }
    }

    /// Decode instructions on demand at an executable address missed by initial limits.
    pub fn ensure_decoded_at(&mut self, address: u64, window_insns: usize) -> bool {
        let expanded = self.ensure_function_decoded(address);
        if let Some(index) = self.instruction_index(address) {
            if let Some(demand) = self.demand.as_mut() {
                demand.touch_row(self.instructions[index].address);
            }
            return expanded;
        }
        let Some(section) = self
            .layout
            .section(address)
            .filter(|s| s.executable && self.layout.contains_file_address(s, address))
            .cloned()
        else {
            return false;
        };
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return false;
        };
        let arch_at = self.layout.architecture_at(address);
        let Ok(mut decoder) = Decoder::for_layout(&self.layout, arch_at) else {
            return false;
        };
        let unit = usize::from(self.layout.address_unit_bytes().max(1));
        let local = (address - section.address) as usize * unit;
        let sec_bytes = section.bytes(payload);
        let code_end = section
            .address
            .saturating_add((sec_bytes.len() / unit) as u64);
        let next_function = if self.is_on_demand() {
            self.function_index
                .range((
                    std::ops::Bound::Excluded(address),
                    std::ops::Bound::Unbounded,
                ))
                .next()
                .map_or(code_end, |(&start, _)| start.min(code_end))
        } else {
            code_end
        };
        let next_existing = self
            .instructions
            .get(
                self.instructions
                    .partition_point(|ins| ins.address < address),
            )
            .map(|ins| ins.address)
            .unwrap_or(code_end)
            .min(next_function);
        let limit_len = usize::try_from(next_existing.saturating_sub(address))
            .unwrap_or(usize::MAX)
            .saturating_mul(unit);
        let Some(tail) = sec_bytes.get(local..) else {
            return false;
        };
        let slice = &tail[..tail.len().min(limit_len)];
        let mut extra = Vec::new();
        let budget = if self.is_on_demand() {
            window_insns.clamp(1, FUNCTION_BUDGET)
        } else {
            window_insns.max(1)
        };
        let _ = decoder.section(slice, address, budget, &mut extra);
        if extra.is_empty() {
            return expanded;
        }
        if let Some(demand) = self.demand.as_mut() {
            let addresses = extra.iter().map(|row| row.address).collect();
            demand.admit(Window::Linear(address), addresses, &mut self.instructions);
        }
        self.instructions.extend(extra);
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        if self.is_on_demand() {
            self.refresh_references();
        } else {
            self.refresh_graph_and_refs();
        }
        true
    }

    fn materialize_instructions_from_compact(&mut self) {
        if self.compact_instructions.is_empty() {
            return;
        }
        let decoded = crate::compact::decode_compact_slice(
            &self.bytes,
            &self.layout,
            &self.data_overrides,
            &self.compact_instructions,
        );
        self.instructions = SharedVec::from(decoded);
        self.compact_instructions = SharedVec::default();
        self.compact_extra_data_targets = Arc::new(BTreeMap::new());
        self.compact_adrp_refs = Arc::new(Vec::new());
    }

    /// Force code decoding starting at `address` and optionally declare/name a user function.
    pub fn define_code(
        &mut self,
        address: u64,
        window_insns: usize,
        create_fn_name: Option<String>,
    ) -> bool {
        self.materialize_instructions_from_compact();
        let Some(section) = self
            .layout
            .section(address)
            .filter(|s| self.layout.contains_file_address(s, address))
            .cloned()
        else {
            return false;
        };
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return false;
        };
        let arch_at = self.layout.architecture_at(address);
        let Ok(mut decoder) = Decoder::for_layout(&self.layout, arch_at) else {
            return false;
        };
        let unit = usize::from(self.layout.address_unit_bytes().max(1));
        let local = (address - section.address) as usize * unit;
        let Some(tail) = section.bytes(payload).get(local..) else {
            return false;
        };
        let mut decoded = Vec::new();
        let _ = decoder.section(tail, address, window_insns.clamp(1, 4_096), &mut decoded);
        if decoded.is_empty() {
            return false;
        }
        let decoded_end = decoded
            .last()
            .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
            .unwrap_or(address);
        let stale_overrides: Vec<u64> = self
            .data_overrides
            .range(address..decoded_end)
            .map(|(&a, _)| a)
            .collect();
        for a in stale_overrides {
            self.data_overrides.remove(&a);
        }
        self.instructions.retain(|ins| {
            let end = ins.address.saturating_add(u64::from(ins.size));
            end <= address || ins.address >= decoded_end
        });
        self.instructions.extend(decoded);
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        self.record_code_edit(address..decoded_end);
        let edited = self.instruction_range(address, decoded_end);
        if let Some(demand) = self.demand.as_mut() {
            demand.record_calls(&self.instructions[edited]);
        }

        if create_fn_name.is_some() || self.function(address).is_none() {
            let name = create_fn_name
                .clone()
                .filter(|n| !n.trim().is_empty())
                .unwrap_or_else(|| format!("sub_{address:X}"));
            if let Some(explicit) = create_fn_name.filter(|n| !n.trim().is_empty()) {
                self.names.insert(address, explicit);
            }
            self.functions.retain(|f| f.start != address);
            self.functions.push(Function {
                start: address,
                end: decoded_end,
                name,
                source: "User",
            });
        }
        self.refresh_graph_and_refs();
        true
    }

    fn define_data_inner(&mut self, address: u64, width: u8) -> bool {
        let width = match width {
            1 | 2 | 4 | 8 => width,
            _ => 1,
        };
        let bytes = self.bytes_at(address, usize::from(width)).to_vec();
        if bytes.is_empty() {
            return false;
        }
        let big = self.layout.endian == binary::Endian::Big;
        let (mnemonic, len, operands) = match (width, bytes.len()) {
            (8, 8) => {
                let arr: [u8; 8] = bytes.try_into().unwrap();
                let val = if big {
                    u64::from_be_bytes(arr)
                } else {
                    u64::from_le_bytes(arr)
                };
                ("dq", 8_u8, format!("0x{val:016X}"))
            }
            (4, 4..) => {
                let arr: [u8; 4] = bytes[..4].try_into().unwrap();
                let val = if big {
                    u32::from_be_bytes(arr)
                } else {
                    u32::from_le_bytes(arr)
                };
                ("dd", 4_u8, format!("0x{val:08X}"))
            }
            (2, 2..) => {
                let arr: [u8; 2] = bytes[..2].try_into().unwrap();
                let val = if big {
                    u16::from_be_bytes(arr)
                } else {
                    u16::from_le_bytes(arr)
                };
                ("dw", 2_u8, format!("0x{val:04X}"))
            }
            _ => ("db", 1_u8, format!("0x{:02X}", bytes[0])),
        };
        let end_addr = address.saturating_add(u64::from(len));
        let overlapping: Vec<u64> = self
            .data_overrides
            .range(address..end_addr)
            .map(|(&a, _)| a)
            .collect();
        for a in overlapping {
            self.data_overrides.remove(&a);
        }
        self.data_overrides.insert(address, len);
        if self.has_compact_instructions() {
            self.compact_instructions.retain(|ins| {
                let ins_end = ins.address.saturating_add(u64::from(ins.size));
                ins_end <= address || ins.address >= end_addr
            });
            let foff = u32::try_from(self.layout.file_offset(address).unwrap_or(0)).unwrap_or(0);
            self.compact_instructions.push(CompactInsn {
                address,
                target_or_data: 0,
                file_offset: foff,
                size: len,
                flags: CompactInsn::encode_flow(Flow::Linear),
                packet_flags: 0,
                aux: 0,
            });
            self.compact_instructions.sort_by_key(|ins| ins.address);
            self.compact_instructions.dedup_by_key(|ins| ins.address);
            self.record_code_edit(address..end_addr);
            return true;
        }
        self.instructions.retain(|ins| {
            let ins_end = ins.address.saturating_add(u64::from(ins.size));
            ins_end <= address || ins.address >= end_addr
        });
        self.instructions.push(Instruction {
            address,
            size: len,
            mnemonic: mnemonic.into(),
            operands,
            flow: Flow::Linear,
            target: None,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        });
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        self.record_code_edit(address..end_addr);
        true
    }

    /// Mark an address as data of width 1, 2, 4, or 8 bytes.
    pub fn define_data(&mut self, address: u64, width: u8) -> bool {
        if !self.define_data_inner(address, width) {
            return false;
        }
        self.refresh_graph_and_refs();
        true
    }

    fn define_struct_overlay_inner(
        &mut self,
        address: u64,
        type_name: &str,
        count: usize,
        types: &zeus_types::TypeLibrary,
    ) -> Result<usize, String> {
        self.materialize_instructions_from_compact();
        let ty = types
            .get(type_name)
            .ok_or_else(|| format!("Type `{type_name}` is not defined in the type library."))?;
        let ptr_bytes = u64::from(self.layout.bits / 8).max(4);
        let layout = zeus_types::compute_layout(ty, types, ptr_bytes)?;
        let elem_size = usize::try_from(layout.size)
            .ok()
            .filter(|&sz| sz > 0)
            .ok_or_else(|| format!("Type `{type_name}` has zero byte size."))?;
        let count = count.clamp(1, 256);
        let total_bytes = elem_size
            .checked_mul(count)
            .ok_or_else(|| "Struct array byte size overflow.".to_owned())?;
        if self.bytes_at(address, elem_size).len() < elem_size {
            return Err(format!(
                "Insufficient mapped bytes at 0x{address:X} for `{type_name}` ({elem_size} B)."
            ));
        }
        let end_addr = address.saturating_add(total_bytes as u64);
        let stale_data: Vec<u64> = self
            .data_overrides
            .range(address..end_addr)
            .map(|(&a, _)| a)
            .collect();
        for a in stale_data {
            self.data_overrides.remove(&a);
        }
        let stale_overlays: Vec<u64> = self
            .struct_overlays
            .range(address..end_addr)
            .map(|(&a, _)| a)
            .collect();
        for a in stale_overlays {
            self.struct_overlays.remove(&a);
        }
        self.instructions.retain(|ins| {
            let ins_end = ins.address.saturating_add(u64::from(ins.size));
            ins_end <= address || ins.address >= end_addr
        });

        let big = self.layout.endian == binary::Endian::Big;
        let mut emitted = 0usize;
        for idx in 0..count {
            let elem_base = address.saturating_add((idx * elem_size) as u64);
            let idx_prefix = if count > 1 {
                format!("[{idx}]")
            } else {
                String::new()
            };
            if layout.fields.is_empty() {
                let raw = self.bytes_at(elem_base, elem_size);
                if raw.is_empty() {
                    break;
                }
                let size = raw.len().clamp(1, 255) as u8;
                let (mnemonic, val) = format_overlay_value(raw, big);
                self.instructions.push(Instruction {
                    address: elem_base,
                    size,
                    mnemonic: mnemonic.into(),
                    operands: format!("{val} ; {type_name}{idx_prefix}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                    delay_slots: 0,
                    packet_flags: 0,
                    sleigh: None,
                    structured: None,
                });
                emitted += 1;
            } else {
                for field in &layout.fields {
                    let fsize = usize::try_from(field.size).unwrap_or(1).max(1);
                    let faddr = elem_base.saturating_add(field.offset);
                    let raw = self.bytes_at(faddr, fsize);
                    if raw.is_empty() {
                        break;
                    }
                    let size = raw.len().clamp(1, 255) as u8;
                    let (mnemonic, val) = format_overlay_value(raw, big);
                    self.instructions.push(Instruction {
                        address: faddr,
                        size,
                        mnemonic: mnemonic.into(),
                        operands: format!("{val} ; {type_name}{idx_prefix}.{}", field.name),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                        delay_slots: 0,
                        packet_flags: 0,
                        sleigh: None,
                        structured: None,
                    });
                    emitted += 1;
                }
            }
        }
        if emitted == 0 {
            return Err("No bytes available to emit struct overlay.".into());
        }
        self.struct_overlays.insert(
            address,
            StructOverlay {
                type_name: type_name.to_owned(),
                count,
            },
        );
        self.instructions.sort_by_key(|ins| ins.address);
        self.instructions.dedup_by_key(|ins| ins.address);
        self.record_code_edit(address..end_addr);
        Ok(emitted)
    }

    /// Apply a typed struct/typedef (or array of `count` elements) at `address`.
    pub fn define_struct_overlay(
        &mut self,
        address: u64,
        type_name: &str,
        count: usize,
        types: &zeus_types::TypeLibrary,
    ) -> Result<usize, String> {
        let emitted = self.define_struct_overlay_inner(address, type_name, count, types)?;
        self.refresh_graph_and_refs();
        Ok(emitted)
    }

    /// Clear a typed struct/array overlay starting at `address` back to raw `.byte` rows.
    pub fn clear_struct_overlay(&mut self, address: u64) -> bool {
        if self.struct_overlays.contains_key(&address) {
            self.undefine_at(address)
        } else {
            false
        }
    }

    /// Re-apply all stored struct/array overlays (e.g., after live patching or `.zeusdb` load).
    pub fn reapply_struct_overlays(&mut self, types: &zeus_types::TypeLibrary) {
        if self.struct_overlays.is_empty() {
            return;
        }
        let saved: Vec<(u64, StructOverlay)> = self
            .struct_overlays
            .iter()
            .map(|(&addr, ov)| (addr, ov.clone()))
            .collect();
        for (addr, ov) in saved {
            let _ = self.define_struct_overlay_inner(addr, &ov.type_name, ov.count, types);
        }
        self.refresh_graph_and_refs();
    }

    /// Clear code or data/struct definition at `address` back to raw `.byte` rows.
    pub fn undefine_at(&mut self, address: u64) -> bool {
        self.materialize_instructions_from_compact();
        self.project_index = None;
        let mut had_override = self.data_overrides.remove(&address).is_some();
        let removed_overlay = self.struct_overlays.remove(&address);
        had_override |= removed_overlay.is_some();
        self.functions
            .retain(|f| !(f.source == "User" && f.start == address));
        let Some(idx) = self.instruction_index(address) else {
            if had_override {
                self.refresh_graph_and_refs();
            }
            return had_override;
        };
        if let Some(ov) = removed_overlay {
            let prefix_single = format!("; {}", ov.type_name);
            let prefix_dot = format!("; {}.", ov.type_name);
            let prefix_arr = format!("; {}[", ov.type_name);
            let to_clear: Vec<(u64, u8)> = self.instructions[idx..]
                .iter()
                .take_while(|row| {
                    row.operands.contains(&prefix_dot)
                        || row.operands.contains(&prefix_arr)
                        || row.operands.ends_with(&prefix_single)
                })
                .map(|row| (row.address, row.size))
                .collect();
            self.instructions
                .retain(|row| !to_clear.iter().any(|&(a, _)| a == row.address));
            for (row_addr, row_size) in to_clear {
                let bytes = self.bytes_at(row_addr, usize::from(row_size)).to_vec();
                for (offset, b) in bytes.into_iter().enumerate() {
                    self.instructions.push(Instruction {
                        address: row_addr.saturating_add(offset as u64),
                        size: 1,
                        mnemonic: ".byte".into(),
                        operands: format!("0x{b:02X}"),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                        delay_slots: 0,
                        packet_flags: 0,
                        sleigh: None,
                        structured: None,
                    });
                }
            }
        } else {
            let ins = self.instructions.remove(idx);
            let bytes = self.bytes_at(ins.address, usize::from(ins.size)).to_vec();
            for (offset, b) in bytes.into_iter().enumerate() {
                self.instructions.push(Instruction {
                    address: ins.address.saturating_add(offset as u64),
                    size: 1,
                    mnemonic: ".byte".into(),
                    operands: format!("0x{b:02X}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                    delay_slots: 0,
                    packet_flags: 0,
                    sleigh: None,
                    structured: None,
                });
            }
        }
        self.instructions.sort_by_key(|row| row.address);
        self.instructions.dedup_by_key(|row| row.address);
        self.refresh_graph_and_refs();
        true
    }

    pub fn default_address(&self) -> u64 {
        self.layout
            .entry
            .or_else(|| self.functions.first().map(|f| f.start))
            .or_else(|| self.layout.sections.first().map(|s| s.address))
            .unwrap_or_default()
    }

    fn record_code_edit(&mut self, range: Range<u64>) {
        self.project_index = None;
        if let Some(demand) = self.demand.as_mut() {
            demand.calls.retain(|from, _| !range.contains(from));
            if !demand
                .manual
                .iter()
                .any(|old| old.start <= range.start && old.end >= range.end)
            {
                demand.manual.push(range);
            }
        }
    }

    #[inline]
    pub fn has_compact_instructions(&self) -> bool {
        !self.compact_instructions.is_empty()
    }

    #[inline]
    pub fn instruction_count(&self) -> usize {
        if !self.compact_instructions.is_empty() {
            self.compact_instructions.len()
        } else {
            self.instructions.len()
        }
    }

    pub fn instruction_index(&self, address: u64) -> Option<usize> {
        if !self.compact_instructions.is_empty() {
            let index = self
                .compact_instructions
                .partition_point(|instruction| instruction.address <= address)
                .checked_sub(1)?;
            let instruction = &self.compact_instructions[index];
            return (address - instruction.address < u64::from(instruction.size)).then_some(index);
        }
        let index = self
            .instructions
            .partition_point(|instruction| instruction.address <= address)
            .checked_sub(1)?;
        let instruction = &self.instructions[index];
        (address - instruction.address < u64::from(instruction.size)).then_some(index)
    }

    pub fn instruction_range(&self, start: u64, end: u64) -> Range<usize> {
        if !self.compact_instructions.is_empty() {
            let s = self
                .compact_instructions
                .partition_point(|instruction| instruction.address < start);
            let e = self
                .compact_instructions
                .partition_point(|instruction| instruction.address < end);
            return s..e;
        }
        let start = self
            .instructions
            .partition_point(|instruction| instruction.address < start);
        let end = self
            .instructions
            .partition_point(|instruction| instruction.address < end);
        start..end
    }

    pub fn instruction_address_at(&self, index: usize) -> Option<u64> {
        if !self.compact_instructions.is_empty() {
            self.compact_instructions.get(index).map(|c| c.address)
        } else {
            self.instructions.get(index).map(|i| i.address)
        }
    }

    pub fn instruction_size_at(&self, index: usize) -> Option<u8> {
        if !self.compact_instructions.is_empty() {
            self.compact_instructions.get(index).map(|c| c.size)
        } else {
            self.instructions.get(index).map(|i| i.size)
        }
    }

    pub fn instruction_flow_at(&self, index: usize) -> Option<Flow> {
        if !self.compact_instructions.is_empty() {
            self.compact_instructions.get(index).map(|c| c.flow())
        } else {
            self.instructions.get(index).map(|i| i.flow)
        }
    }

    pub fn instruction_target_at(&self, index: usize) -> Option<u64> {
        if !self.compact_instructions.is_empty() {
            self.compact_instructions
                .get(index)
                .and_then(|c| c.target())
        } else {
            self.instructions.get(index).and_then(|i| i.target)
        }
    }

    pub fn instruction_data_target_at(&self, index: usize) -> Option<u64> {
        if !self.compact_instructions.is_empty() {
            let c = self.compact_instructions.get(index)?;
            if c.has_dual_target() {
                self.compact_extra_data_targets.get(&c.address).copied()
            } else {
                c.data_target()
            }
        } else {
            self.instructions.get(index).and_then(|i| i.data_target)
        }
    }

    pub fn decode_instruction_at_index(&self, index: usize) -> Option<Instruction> {
        if !self.compact_instructions.is_empty() {
            let c = *self.compact_instructions.get(index)?;
            let mut dec =
                Decoder::for_layout(&self.layout, self.layout.architecture_at(c.address)).ok()?;
            return crate::compact::decode_one_compact(
                &self.bytes,
                &self.layout,
                &self.data_overrides,
                c,
                &mut dec,
            );
        }
        self.instructions.get(index).cloned()
    }

    pub fn decode_compact_slice(&self, compact: &[CompactInsn]) -> Vec<Instruction> {
        crate::compact::decode_compact_slice(
            &self.bytes,
            &self.layout,
            &self.data_overrides,
            compact,
        )
    }

    pub fn decode_index_range(&self, range: Range<usize>) -> Cow<'_, [Instruction]> {
        if !self.compact_instructions.is_empty() {
            let slice = self.compact_instructions.get(range).unwrap_or(&[]);
            return Cow::Owned(self.decode_compact_slice(slice));
        }
        Cow::Borrowed(self.instructions.get(range).unwrap_or(&[]))
    }

    pub fn decode_range(&self, start: u64, end: u64) -> Cow<'_, [Instruction]> {
        let range = self.instruction_range(start, end);
        self.decode_index_range(range)
    }

    pub fn symbol_lookup(&self) -> Arc<SymbolLookup> {
        Arc::clone(self.symbol_lookup.get_or_init(|| {
            let mut by_name = HashMap::with_capacity(self.functions.len() + self.names.len());
            let mut by_addr = HashMap::with_capacity(self.functions.len() + self.names.len());
            for f in &self.functions {
                by_name.insert(f.name.clone(), f.start);
                by_addr.entry(f.start).or_insert_with(|| f.name.clone());
            }
            for (&addr, sym) in &self.names {
                by_name.entry(sym.clone()).or_insert(addr);
                by_addr.entry(addr).or_insert_with(|| sym.clone());
            }
            Arc::new(SymbolLookup { by_name, by_addr })
        }))
    }

    pub fn exception_sites(&self, function: &Function) -> Option<Vec<ExceptionSite>> {
        let range = function.start..function.end;
        match self.layout.format {
            "PE" => binary::pe_exception_sites(&self.bytes, &self.layout, range),
            "Mach-O" => binary::macho_exception_sites(&self.bytes, &self.layout, range),
            "ELF" => binary::elf_exception_sites(&self.bytes, &self.layout, range),
            _ => None,
        }
    }

    pub fn windows_cpp_frame(
        &self,
        function: u64,
        control_pc: u64,
    ) -> Option<Result<WindowsCppFrame, &'static str>> {
        binary::pe_cpp_frame(&self.bytes, &self.layout, function, control_pc)
    }

    pub fn windows_cpp_throw_info(&self, address: u64) -> Option<WindowsCppThrowInfo> {
        binary::pe_cpp_throw_info(&self.bytes, &self.layout, address)
    }

    fn exception_entries(&self, function: &Function) -> impl Iterator<Item = u64> {
        let range = function.start..function.end;
        let sites = match self.layout.format {
            "PE" => self.bytes.get(self.layout.slice.clone()).and_then(|image| {
                binary::pe_c_exception_sites_in_image(image, &self.layout, range.clone())
            }),
            "ELF" if self.layout.itanium_lsda.contains_key(&function.start) => {
                self.exception_sites(function)
            }
            _ => None,
        };
        let is_elf_lsda =
            self.layout.format == "ELF" && self.layout.itanium_lsda.contains_key(&function.start);
        sites.into_iter().flatten().filter_map(move |site| {
            let valid_mech = matches!(
                site.mechanism,
                ExceptionMechanism::WindowsExcept { .. } | ExceptionMechanism::Itanium
            );
            let reachable_pad = range.contains(&site.landing_pad)
                || (is_elf_lsda
                    && site.landing_pad != 0
                    && self
                        .layout
                        .section(site.landing_pad)
                        .is_some_and(|s| s.executable && !s.name.starts_with(".plt")));
            (valid_mech && reachable_pad).then_some(site.landing_pad)
        })
    }

    /// Read a complete, budgeted body without admitting it to the analysis code cache.
    pub fn function_body(
        &self,
        function: &Function,
        instruction_limit: usize,
    ) -> Result<FunctionBody<'_>, String> {
        let mut indexed_body = false;
        let mut precomputed_exceptions: Option<Vec<u64>> = None;
        let instructions = if self.has_compact_instructions() {
            let mut range = self.instruction_range(function.start, function.end);
            if range.is_empty() || self.compact_instructions[range.start].address != function.start
            {
                return Err("The function entry has not been decoded.".into());
            }
            if range.len() > instruction_limit {
                if let Some(trimmed) = crate::compact::trim_to_reachable_compact(
                    &self.compact_instructions[range.clone()],
                    self.outgoing(function.start, function.end),
                    self.exception_entries(function),
                    instruction_limit,
                ) {
                    range.end = range.start + trimmed;
                } else {
                    return Err("The function exceeds the instruction budget.".into());
                }
            }
            let mut rows = self.decode_compact_slice(&self.compact_instructions[range]);
            let extra = self.collect_pe_chained_segments(function, &rows, instruction_limit);
            let cold = self.collect_elf_cold_chunks(function, &rows, instruction_limit);
            let mut references = if extra.is_empty() && cold.is_empty() {
                None
            } else {
                rows.extend(extra);
                rows.extend(cold);
                rows.sort_by_key(|r| r.address);
                rows.dedup_by_key(|r| r.address);
                let mut refs = discover_jump_tables(
                    &rows,
                    &self.layout,
                    &self.bytes[self.layout.slice.clone()],
                );
                refs.sort_unstable();
                Some(refs)
            };
            let graph = Graph::from_rows_with_entries_at_with_noreturn(
                &rows,
                references
                    .as_deref()
                    .unwrap_or_else(|| self.outgoing(function.start, function.end)),
                0,
                3_000,
                function.start,
                self.exception_entries(function),
                Some(&self.noreturn_functions),
            )?;
            let _ = &mut references;
            return Ok(FunctionBody {
                instructions: Cow::Owned(rows),
                graph,
            });
        } else if self.has_loaded_body(function.start) {
            let mut range = self.instruction_range(function.start, function.end);
            if range.len() > instruction_limit {
                if let Some(trimmed) = trim_to_reachable_span(
                    &self.instructions[range.clone()],
                    self.outgoing(function.start, function.end),
                    self.exception_entries(function),
                    instruction_limit,
                ) {
                    range.end = range.start + trimmed;
                } else {
                    return Err("The function exceeds the instruction budget.".into());
                }
            }
            let base = &self.instructions[range];
            let extra = self.collect_pe_chained_segments(function, base, instruction_limit);
            let cold = self.collect_elf_cold_chunks(function, base, instruction_limit);
            if extra.is_empty() && cold.is_empty() {
                Cow::Borrowed(base)
            } else {
                let mut rows = base.to_vec();
                rows.extend(extra);
                rows.extend(cold);
                rows.sort_by_key(|r| r.address);
                rows.dedup_by_key(|r| r.address);
                Cow::Owned(rows)
            }
        } else if let Some((mut rows, mut coverage)) = self
            .project_index()
            .map(|store| index::read_body(store, function.start, instruction_limit))
            .transpose()?
            .flatten()
        {
            indexed_body = true;
            let entries: Vec<_> = self.exception_entries(function).collect();
            if !contains_exception_entries(&rows, &entries)
                && let Some(&end) = self.layout.unwind_ends.get(&function.start)
            {
                let carrier_function = Function {
                    end: function.end.max(end),
                    ..function.clone()
                };
                (rows, coverage) = demand::decode_body(
                    &self.layout,
                    &self.bytes[self.layout.slice.clone()],
                    &carrier_function,
                    &self.noreturn_functions,
                    instruction_limit,
                );
            }
            if coverage.capped {
                return Err("The function body is truncated in the project index.".into());
            }
            Cow::Owned(rows)
        } else if self.project_index().is_some()
            && self
                .layout
                .pe_seh_funclets
                .binary_search(&function.start)
                .is_err()
        {
            return Err("The function body is missing from the project index.".into());
        } else if let Some(demand) = self.demand.as_ref() {
            let mut target_fn = function.clone();
            if let Some(&limit) = demand.function_limits.get(&function.start) {
                target_fn.end = limit;
            }
            let exception_entries: Vec<_> = self.exception_entries(&target_fn).collect();
            if !exception_entries.is_empty()
                && let Some(&end) = self.layout.unwind_ends.get(&function.start)
            {
                target_fn.end = target_fn.end.max(end);
            }
            let cold_ok = |addr: u64| self.is_cold_chunk_target_for(function.start, addr);
            let cold_noreturn_ok = |addr: u64| self.is_cold_noreturn_target(addr);
            let (rows, coverage) = demand::decode_body_with_options(
                &self.layout,
                &self.bytes[self.layout.slice.clone()],
                &target_fn,
                &self.noreturn_functions,
                instruction_limit,
                Some(&exception_entries),
                Some(&cold_ok),
                Some(&cold_noreturn_ok),
            );
            precomputed_exceptions = Some(exception_entries);
            if coverage.capped {
                return Err("The function exceeds the instruction budget.".into());
            }
            Cow::Owned(rows)
        } else {
            return Err("The function body has not been decoded.".into());
        };
        if instructions
            .binary_search_by_key(&function.start, |row| row.address)
            .is_err()
        {
            return Err("The function entry has not been decoded.".into());
        }

        let indirect_jump = instructions
            .iter()
            .any(|row| row.flow == Flow::Jump && row.target.is_none());
        let references = if !indirect_jump {
            Cow::Borrowed(&[][..])
        } else if matches!(instructions, Cow::Borrowed(_)) {
            Cow::Borrowed(self.outgoing(function.start, function.end))
        } else if indexed_body {
            self.query_references(false, function.start..=function.end.saturating_sub(1))?
        } else {
            let mut references = discover_jump_tables(
                &instructions,
                &self.layout,
                &self.bytes[self.layout.slice.clone()],
            );
            references.sort_unstable();
            Cow::Owned(references)
        };
        let graph = if let Some(entries) = precomputed_exceptions {
            Graph::from_rows_with_entries_at_with_noreturn(
                &instructions,
                &references,
                0,
                3_000,
                function.start,
                entries,
                Some(&self.noreturn_functions),
            )?
        } else {
            Graph::from_rows_with_entries_at_with_noreturn(
                &instructions,
                &references,
                0,
                3_000,
                function.start,
                self.exception_entries(function),
                Some(&self.noreturn_functions),
            )?
        };
        Ok(FunctionBody {
            instructions,
            graph,
        })
    }

    /// Decode a bounded, read-only provisional function body at `address` without mutating
    /// analysis caches (used during fast-lazy interprocedural/noreturn inspection of callees).
    pub fn decode_provisional_function_body(
        &self,
        address: u64,
        instruction_limit: usize,
    ) -> Option<FunctionBody<'_>> {
        let section = self.layout.section(address)?;
        if !section.executable
            || section.name.starts_with(".plt")
            || section.name.contains("stubs")
            || !self.layout.contains_file_address(section, address)
        {
            return None;
        }
        let unit = u64::from(self.layout.address_unit_bytes().max(1));
        let sec_end = section
            .address
            .saturating_add((section.backed_size() as u64) / unit);
        let next_start = self.functions[self.functions.partition_point(|f| f.start <= address)..]
            .first()
            .map_or(sec_end, |f| f.start);
        let end = sec_end.min(next_start).max(address.saturating_add(1));
        let provisional = Function {
            start: address,
            end,
            name: format!("sub_{address:x}"),
            source: "Provisional",
        };
        let (rows, coverage) = demand::decode_body_with_options(
            &self.layout,
            &self.bytes[self.layout.slice.clone()],
            &provisional,
            &self.noreturn_functions,
            instruction_limit,
            None,
            None,
            None,
        );
        if rows.is_empty()
            || coverage.capped
            || rows
                .binary_search_by_key(&address, |row| row.address)
                .is_err()
        {
            return None;
        }
        let graph = Graph::from_rows_with_entries_at(&rows, &[], 0, 3_000, address, []).ok()?;
        Some(FunctionBody {
            instructions: Cow::Owned(rows),
            graph,
        })
    }

    fn is_owned_cold_target(&self, owner_start: u64, target: u64) -> bool {
        self.layout
            .cold_fragment_parent(target)
            .is_some_and(|(_, _, parent)| parent == owner_start)
            || self
                .layout
                .cold_fragment_candidate(target)
                .is_some_and(|(_, _, parent)| parent == owner_start)
    }

    fn is_cold_chunk_target_for(&self, owner_start: u64, target: u64) -> bool {
        if self.is_owned_cold_target(owner_start, target) {
            return self
                .layout
                .section(target)
                .is_some_and(|s| s.executable && !s.name.starts_with(".plt"));
        }
        self.is_cold_chunk_target(target)
    }

    fn is_cold_chunk_target(&self, target: u64) -> bool {
        self.layout
            .section(target)
            .is_some_and(|s| s.executable && !s.name.starts_with(".plt"))
            && self.display_name(target).is_none_or(|n| {
                n.ends_with(".cold") || n.contains(".cold.") || n.starts_with("sub_")
            })
    }

    fn is_cold_noreturn_target(&self, target: u64) -> bool {
        if self.noreturn_functions.contains(&target) {
            return true;
        }
        let Some(raw) = self.display_name(target) else {
            return false;
        };
        let s = raw
            .split("@@")
            .next()
            .unwrap_or(raw)
            .split('@')
            .next()
            .unwrap_or(raw);
        let trimmed = s.trim_start_matches(['.', '_']);
        matches!(
            s,
            "abort"
                | "__stack_chk_fail"
                | "_Unwind_Resume"
                | "__cxa_throw"
                | "__cxa_rethrow"
                | "exit"
                | "_exit"
                | "_Exit"
                | "err"
                | "errx"
                | "verr"
                | "verrx"
                | "__assert_fail"
        ) || matches!(
            trimmed,
            "abort" | "exit" | "err" | "errx" | "verr" | "verrx"
        ) || s.contains("__throw_")
    }

    fn collect_elf_cold_chunks(
        &self,
        function: &Function,
        base_rows: &[Instruction],
        instruction_limit: usize,
    ) -> Vec<Instruction> {
        if self.layout.format == "PE" || base_rows.len() >= instruction_limit {
            return Vec::new();
        }
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return Vec::new();
        };
        let unit = usize::from(self.layout.address_unit_bytes().max(1));
        let mut seeds: BTreeSet<u64> = BTreeSet::new();
        for row in base_rows {
            if matches!(row.flow, Flow::Conditional | Flow::Jump)
                && let Some(target) = row.target
                && !(function.start..function.end).contains(&target)
                && self.is_cold_chunk_target_for(function.start, target)
            {
                let owned_cold = self.is_owned_cold_target(function.start, target);
                if (row.flow == Flow::Conditional || owned_cold)
                    && seeds.len() < if owned_cold { 32 } else { 8 }
                {
                    seeds.insert(target);
                }
            }
        }
        if self.layout.format == "ELF"
            && self.layout.itanium_lsda.contains_key(&function.start)
            && let Some(sites) = self.exception_sites(function)
        {
            for site in sites {
                if site.landing_pad != 0
                    && site.mechanism == ExceptionMechanism::Itanium
                    && let Some(sec) = self.layout.sections.iter().find(|s| {
                        s.executable && self.layout.contains_file_address(s, site.landing_pad)
                    })
                {
                    if !(function.start..function.end).contains(&site.landing_pad)
                        && !sec.name.starts_with(".plt")
                        && seeds.len() < 32
                    {
                        seeds.insert(site.landing_pad);
                    } else if let Some(lp_row) =
                        base_rows.iter().find(|r| r.address == site.landing_pad)
                    {
                        let mut scan = lp_row.address;
                        let Ok(mut dec) =
                            Decoder::for_layout(&self.layout, self.layout.architecture_at(scan))
                        else {
                            continue;
                        };
                        let sec_bytes = sec.bytes(payload);
                        for _ in 0..8 {
                            if !self.layout.contains_file_address(sec, scan) {
                                break;
                            }
                            let off = (scan - sec.address) as usize * unit;
                            let Some(tail) = sec_bytes.get(off..) else {
                                break;
                            };
                            let Some(row) = dec
                                .decode_one(tail, scan)
                                .filter(|r| r.size > 0 && usize::from(r.size) * unit <= tail.len())
                            else {
                                break;
                            };
                            if matches!(row.flow, Flow::Jump | Flow::Conditional)
                                && let Some(t) = row.target
                                && !(function.start..function.end).contains(&t)
                                && self.is_cold_chunk_target_for(function.start, t)
                                && seeds.len() < 32
                            {
                                seeds.insert(t);
                                if row.flow == Flow::Jump {
                                    break;
                                }
                            }
                            if matches!(row.flow, Flow::Jump | Flow::Return) {
                                break;
                            }
                            let Some(next) = scan.checked_add(u64::from(row.size)) else {
                                break;
                            };
                            scan = next;
                        }
                    }
                }
            }
        }
        if seeds.is_empty() {
            return Vec::new();
        }
        let mut extra: Vec<Instruction> = Vec::new();
        let mut seen: BTreeSet<u64> = base_rows.iter().map(|r| r.address).collect();
        for seed in seeds {
            if base_rows.len() + extra.len() >= instruction_limit {
                break;
            }
            let owned_seed = self.is_owned_cold_target(function.start, seed);
            let max_cold_insns = if owned_seed { 256usize } else { 64usize };
            let Some(section) = self
                .layout
                .sections
                .iter()
                .find(|s| s.executable && self.layout.contains_file_address(s, seed))
            else {
                continue;
            };
            let sec_bytes = section.bytes(payload);
            let Ok(mut decoder) =
                Decoder::for_layout(&self.layout, self.layout.architecture_at(seed))
            else {
                continue;
            };
            let mut chunk_pending = VecDeque::from([seed]);
            let mut chunk_count = 0usize;
            while let Some(mut addr) = chunk_pending.pop_front() {
                while chunk_count < max_cold_insns
                    && base_rows.len() + extra.len() < instruction_limit
                {
                    if (function.start..function.end).contains(&addr)
                        || !seen.insert(addr)
                        || !self.layout.contains_file_address(section, addr)
                    {
                        break;
                    }
                    let off = (addr - section.address) as usize * unit;
                    let Some(tail) = sec_bytes.get(off..) else {
                        break;
                    };
                    let Some(row) = decoder
                        .decode_one(tail, addr)
                        .filter(|r| r.size > 0 && usize::from(r.size) * unit <= tail.len())
                    else {
                        break;
                    };
                    let Some(next) = addr.checked_add(u64::from(row.size)) else {
                        break;
                    };
                    let flow = row.flow;
                    let tgt = row.target;
                    let is_trap = matches!(row.mnemonic.as_str(), "ud2" | "int3" | "hlt" | "brk");
                    extra.push(row);
                    chunk_count += 1;
                    if is_trap {
                        break;
                    }
                    if matches!(flow, Flow::Conditional | Flow::Jump)
                        && let Some(t) = tgt
                        && !(function.start..function.end).contains(&t)
                        && self.layout.contains_file_address(section, t)
                        && self.is_cold_chunk_target_for(function.start, t)
                        && (flow == Flow::Conditional
                            || self.is_owned_cold_target(function.start, t))
                    {
                        chunk_pending.push_back(t);
                    }
                    if matches!(flow, Flow::Jump | Flow::Return)
                        || (flow == Flow::Call
                            && tgt.is_some_and(|t| self.is_cold_noreturn_target(t)))
                    {
                        break;
                    }
                    addr = next;
                }
            }
        }
        extra
    }

    fn collect_pe_chained_segments(
        &self,
        function: &Function,
        base_rows: &[Instruction],
        instruction_limit: usize,
    ) -> Vec<Instruction> {
        if self.layout.format != "PE" || base_rows.len() >= instruction_limit {
            return Vec::new();
        }
        let payload = match self.bytes.get(self.layout.slice.clone()) {
            Some(p) => p,
            None => return Vec::new(),
        };
        let mut seen_segs: BTreeSet<u64> = BTreeSet::new();
        let mut queue: VecDeque<u64> = VecDeque::new();
        let mut extra: Vec<Instruction> = Vec::new();
        let enqueue_from = |rows: &[Instruction], queue: &mut VecDeque<u64>| {
            for row in rows {
                if matches!(row.flow, Flow::Jump | Flow::Conditional)
                    && let Some(target) = row.target
                    && target >= function.end
                    && binary::pe_shared_runtime_frame(
                        &self.bytes,
                        &self.layout,
                        function.start,
                        target,
                    )
                {
                    queue.push_back(target);
                }
            }
            if let Some(last) = rows.last()
                && !matches!(last.flow, Flow::Jump | Flow::Return)
                && !(last.flow == Flow::Call
                    && last
                        .target
                        .is_some_and(|t| self.noreturn_functions.contains(&t)))
            {
                let fallthrough = last.address.saturating_add(u64::from(last.size));
                if fallthrough >= function.end
                    && binary::pe_shared_runtime_frame(
                        &self.bytes,
                        &self.layout,
                        function.start,
                        fallthrough,
                    )
                {
                    queue.push_back(fallthrough);
                }
            }
        };
        enqueue_from(base_rows, &mut queue);
        while let Some(target) = queue.pop_front() {
            if base_rows.len() + extra.len() >= instruction_limit {
                break;
            }
            let Some(seg_start) = binary::pe_runtime_segment(&self.layout, target) else {
                continue;
            };
            if seg_start < function.end || !seen_segs.insert(seg_start) {
                continue;
            }
            let seg_end = self
                .layout
                .unwind_ends
                .get(&seg_start)
                .copied()
                .unwrap_or(seg_start);
            if seg_end <= seg_start {
                continue;
            }
            let seg_range = self.instruction_range(seg_start, seg_end);
            if !seg_range.is_empty() {
                if self.has_compact_instructions() {
                    if self.compact_instructions[seg_range.start].address == seg_start {
                        let seg_rows =
                            self.decode_compact_slice(&self.compact_instructions[seg_range]);
                        enqueue_from(&seg_rows, &mut queue);
                        extra.extend(seg_rows);
                        continue;
                    }
                } else if !self.instructions.is_empty()
                    && self.instructions[seg_range.start].address == seg_start
                {
                    let seg_rows = &self.instructions[seg_range];
                    enqueue_from(seg_rows, &mut queue);
                    extra.extend_from_slice(seg_rows);
                    continue;
                }
            }
            let remaining = instruction_limit.saturating_sub(base_rows.len() + extra.len());
            let seg_fn = Function {
                name: function.name.clone(),
                start: seg_start,
                end: seg_end,
                source: function.source,
            };
            let (seg_rows, _) = demand::decode_body(
                &self.layout,
                payload,
                &seg_fn,
                &self.noreturn_functions,
                remaining,
            );
            if !seg_rows.is_empty() {
                enqueue_from(&seg_rows, &mut queue);
                extra.extend(seg_rows);
            }
        }
        extra
    }

    /// A control-flow-bounded Thumb body, when the exits and any inline table
    /// targets can all be accounted for from the mapped bytes.
    pub fn closed_thumb_function_body(
        &self,
        function: &Function,
        instruction_limit: usize,
    ) -> Option<FunctionBody<'static>> {
        let payload = self.bytes.get(self.layout.slice.clone())?;
        let (rows, _) = demand::complete_thumb_body(
            &self.layout,
            payload,
            function,
            &self.noreturn_functions,
            instruction_limit,
        )?;
        let mut references = discover_jump_tables(&rows, &self.layout, payload);
        references.sort_unstable();
        let graph = Graph::from_rows(&rows, &references, 0, 3_000).ok()?;
        Some(FunctionBody {
            instructions: Cow::Owned(rows),
            graph,
        })
    }

    /// Read a bounded executable entry identified by external metadata, such
    /// as a PE filter that has no symbol or runtime-function entry of its own.
    pub fn detached_function_body(
        &self,
        address: u64,
        instruction_limit: usize,
    ) -> Result<FunctionBody<'static>, String> {
        let unit = u64::from(self.layout.address_unit_bytes().max(1));
        let section = self
            .layout
            .section(address)
            .filter(|section| {
                section.executable && self.layout.contains_file_address(section, address)
            })
            .ok_or("The entry is outside file-backed executable code.")?;
        let section_end = section
            .address
            .saturating_add((section.backed_size() as u64) / unit);
        let next = self
            .functions
            .partition_point(|function| function.start <= address);
        let end = self
            .functions
            .get(next)
            .map_or(section_end, |function| section_end.min(function.start));
        let function = Function {
            start: address,
            end: end.min(address.saturating_add(64 * 1024)),
            name: String::new(),
            source: "Metadata",
        };
        let payload = self
            .bytes
            .get(self.layout.slice.clone())
            .ok_or("Invalid image slice.")?;
        let (instructions, coverage) = demand::decode_body(
            &self.layout,
            payload,
            &function,
            &self.noreturn_functions,
            instruction_limit,
        );
        if coverage.capped || instructions.first().map(|row| row.address) != Some(address) {
            return Err(
                "Could not read the detached function within the instruction budget.".into(),
            );
        }
        let graph = Graph::from_rows(&instructions, &[], 0, 3_000).map_err(str::to_owned)?;
        Ok(FunctionBody {
            instructions: Cow::Owned(instructions),
            graph,
        })
    }

    /// Read the contiguous entry block up to `limit` instructions, without warming the code cache.
    pub fn function_entry_instructions(
        &self,
        function: &Function,
        limit: usize,
    ) -> Result<Cow<'_, [Instruction]>, String> {
        if limit == 0 || function.start >= function.end {
            return Ok(Cow::Borrowed(&[]));
        }
        if self.has_compact_instructions() {
            let live =
                &self.compact_instructions[self.instruction_range(function.start, function.end)];
            let mut next = function.start;
            let mut count = 0usize;
            for c in live.iter().take(limit) {
                if c.address != next {
                    break;
                }
                count += 1;
                next = c.address.saturating_add(u64::from(c.size));
                if c.flow() != Flow::Linear || next >= function.end || count == limit {
                    break;
                }
            }
            return Ok(Cow::Owned(self.decode_compact_slice(&live[..count])));
        }
        let live = &self.instructions[self.instruction_range(function.start, function.end)];
        let mut next = function.start;
        let mut count = 0;
        for row in live.iter().take(limit) {
            if row.address != next {
                break;
            }
            count += 1;
            next = row.address.saturating_add(u64::from(row.size));
            if row.flow != Flow::Linear || next >= function.end || count == limit {
                return Ok(Cow::Borrowed(&live[..count]));
            }
        }
        if let Some(store) = self.project_index() {
            let mut rows = Vec::new();
            next = function.start;
            store.scan(
                IndexKind::Instruction,
                function.start..=function.end - 1,
                |address, encoded| {
                    if address != next {
                        return Ok(false);
                    }
                    let row = index::read_instruction(address, encoded)?;
                    next = address.saturating_add(u64::from(row.size));
                    let continues = row.flow == Flow::Linear;
                    rows.push(row);
                    Ok(continues && rows.len() < limit)
                },
            )?;
            return Ok(Cow::Owned(rows));
        }
        if count == 0 && self.is_on_demand() {
            let Some(section) = self.layout.sections.iter().find(|section| {
                section.executable && self.layout.contains_file_address(section, function.start)
            }) else {
                return Ok(Cow::Borrowed(&[]));
            };
            let unit = usize::from(self.layout.address_unit_bytes().max(1));
            let payload = &self.bytes[self.layout.slice.clone()];
            let sec_bytes = section.bytes(payload);
            let start_off = (function.start - section.address) as usize * unit;
            let end_off = function
                .end
                .saturating_sub(section.address)
                .saturating_mul(unit as u64)
                .min(sec_bytes.len() as u64) as usize;
            let (Some(bytes), Ok(mut decoder)) = (
                sec_bytes.get(start_off..end_off),
                Decoder::for_layout(&self.layout, self.layout.architecture_at(function.start)),
            ) else {
                return Ok(Cow::Borrowed(&[]));
            };
            let mut rows = Vec::new();
            let mut cursor = function.start;
            while rows.len() < limit && cursor < function.end {
                let offset = (cursor - function.start) as usize * unit;
                let Some(tail) = bytes.get(offset..) else {
                    break;
                };
                let Some(row) = decoder
                    .decode_one(tail, cursor)
                    .filter(|r| r.size > 0 && usize::from(r.size) * unit <= tail.len())
                else {
                    break;
                };
                let continues = row.flow == Flow::Linear;
                cursor = row.address.saturating_add(u64::from(row.size));
                rows.push(row);
                if !continues {
                    break;
                }
            }
            return Ok(Cow::Owned(rows));
        }
        Ok(Cow::Borrowed(&live[..count]))
    }

    pub fn resolved_cold_fragment_parent(&self, address: u64) -> Option<(u64, u64, u64)> {
        if let Some(hit) = self.layout.cold_fragment_parent(address) {
            return Some(hit);
        }
        let (c_start, c_end, parent) = self.layout.cold_fragment_candidate(address)?;
        let parent_end = self
            .layout
            .unwind_ends
            .get(&parent)
            .copied()
            .or_else(|| {
                self.function_index
                    .get(&parent)
                    .map(|&idx| self.functions[idx].end)
            })
            .filter(|&e| e > parent)?;
        let section = self
            .layout
            .sections
            .iter()
            .find(|s| s.executable && self.layout.contains_file_address(s, parent))?;
        let payload = self.bytes.get(self.layout.slice.clone())?;
        let sec_bytes = section.bytes(payload);
        let unit = usize::from(self.layout.address_unit_bytes().max(1));
        let start_off = (parent - section.address) as usize * unit;
        let end_off = parent_end
            .saturating_sub(section.address)
            .saturating_mul(unit as u64)
            .min(sec_bytes.len() as u64) as usize;
        let slice = sec_bytes.get(start_off..end_off)?;
        let mut decoder =
            Decoder::for_layout(&self.layout, self.layout.architecture_at(parent)).ok()?;
        let mut cur = 0usize;
        let mut count = 0usize;
        while cur < slice.len() && count < 4096 {
            let addr = parent + (cur / unit) as u64;
            let Some(row) = decoder
                .decode_one(&slice[cur..], addr)
                .filter(|r| r.size > 0 && usize::from(r.size) * unit <= slice.len() - cur)
            else {
                break;
            };
            if matches!(row.flow, Flow::Conditional | Flow::Jump)
                && row.target.is_some_and(|t| (c_start..c_end).contains(&t))
            {
                return Some((c_start, c_end, parent));
            }
            cur += usize::from(row.size) * unit;
            count += 1;
        }
        None
    }

    pub fn function(&self, address: u64) -> Option<&Function> {
        if let Some((_, _, parent)) = self.resolved_cold_fragment_parent(address)
            && let Some((&_, &index)) = self.function_index.range(..=parent).next_back()
        {
            let function = &self.functions[index];
            if parent < function.end {
                return Some(function);
            }
        }
        let (&_, &index) = self.function_index.range(..=address).next_back()?;
        let function = &self.functions[index];
        (address < function.end).then_some(function)
    }

    pub fn symbol(&self, address: u64) -> Option<&str> {
        self.names.get(&address).map(String::as_str).or_else(|| {
            self.function_index
                .get(&address)
                .map(|&index| self.functions[index].name.as_str())
        })
    }

    pub fn by_name(&self, label: &str) -> Option<u64> {
        self.names
            .iter()
            .find(|(_, name)| name.as_str() == label)
            .map(|(&address, _)| address)
            .or_else(|| {
                self.functions
                    .iter()
                    .find(|function| function.name == label)
                    .map(|function| function.start)
            })
    }

    pub fn named_addresses(&self) -> impl Iterator<Item = (u64, &str)> {
        self.names
            .iter()
            .map(|(&address, name)| (address, name.as_str()))
    }

    pub fn incoming(&self, address: u64) -> &[Reference] {
        let first = self.incoming.partition_point(|r| r.to < address);
        let rest = &self.incoming[first..];
        let count = rest.partition_point(|r| r.to == address);
        &rest[..count]
    }

    pub fn outgoing(&self, start: u64, end: u64) -> &[Reference] {
        let first = self
            .outgoing
            .partition_point(|reference| reference.from < start);
        let last = self
            .outgoing
            .partition_point(|reference| reference.from < end);
        &self.outgoing[first..last]
    }

    pub fn query_references(
        &self,
        incoming: bool,
        addresses: std::ops::RangeInclusive<u64>,
    ) -> Result<Cow<'_, [Reference]>, String> {
        if let Some(index) = self.project_index() {
            let mut rows = Vec::new();
            index.references(incoming, addresses, |row| {
                rows.extend(index::reference(row));
                true
            })?;
            return Ok(Cow::Owned(rows));
        }
        let start = *addresses.start();
        let end = *addresses.end();
        if start > end {
            return Ok(Cow::Borrowed(&[]));
        }
        Ok(Cow::Borrowed(if incoming {
            self.incoming(start)
        } else {
            self.outgoing(start, end.saturating_add(1))
        }))
    }

    pub fn shortest_call_path(&self, from: &Function, to: &Function) -> Option<Vec<Reference>> {
        let mut queue = VecDeque::from([from]);
        let mut previous = HashMap::<u64, (u64, Reference)>::new();
        while let Some(function) = queue.pop_front() {
            if function.start == to.start {
                let mut path = Vec::new();
                let mut address = to.start;
                while address != from.start {
                    let (caller, call) = previous[&address];
                    path.push(call);
                    address = caller;
                }
                path.reverse();
                return Some(path);
            }
            let references = self
                .query_references(false, function.start..=function.end - 1)
                .ok()?;
            for &call in references.iter() {
                let is_direct_call = call.kind == ReferenceKind::Call;
                let is_tail_call = call.kind == ReferenceKind::Branch
                    && (call.to < function.start || call.to >= function.end);
                if (!is_direct_call && !is_tail_call)
                    || call.to == from.start
                    || call.to == function.start
                {
                    continue;
                }
                let Some(&callee) = self.function_index.get(&call.to) else {
                    continue;
                };
                if let Entry::Vacant(entry) = previous.entry(call.to) {
                    entry.insert((function.start, call));
                    queue.push_back(&self.functions[callee]);
                }
            }
        }
        None
    }

    pub fn bytes_at(&self, address: u64, count: usize) -> &[u8] {
        if let Some(bank) = self
            .layout
            .banks
            .iter()
            .rev()
            .find(|bank| bank.active && bank.contains_virtual(address))
            .or_else(|| {
                self.layout
                    .banks
                    .iter()
                    .find(|bank| bank.contains_linear(address))
            })
        {
            let base = if bank.active && bank.contains_virtual(address) {
                bank.virtual_base
            } else {
                bank.linear_base.unwrap_or(bank.virtual_base)
            };
            let delta = (address - base) as usize;
            if delta < bank.file_size {
                let start = self
                    .layout
                    .slice
                    .start
                    .saturating_add(bank.file_offset + delta);
                let avail = (bank.file_size - delta).min(count);
                return self.bytes.get(start..start + avail).unwrap_or_default();
            }
        }
        if let Some(section) = self
            .layout
            .section(address)
            .filter(|s| s.data.is_some() && self.layout.contains_file_address(s, address))
            && let Some(data) = &section.data
        {
            let delta = (address - section.address) as usize
                * usize::from(self.layout.address_unit_bytes().max(1));
            return data
                .get(delta..delta.saturating_add(count).min(data.len()))
                .unwrap_or_default();
        }
        let Some(offset) = self.layout.file_offset(address) else {
            return &[];
        };
        self.bytes
            .get(offset..offset.saturating_add(count))
            .unwrap_or_default()
    }
}

pub(crate) fn trim_to_reachable_span(
    instructions: &[Instruction],
    references: &[Reference],
    entries: impl IntoIterator<Item = u64>,
    instruction_limit: usize,
) -> Option<usize> {
    if instructions.is_empty() || instruction_limit == 0 {
        return None;
    }
    let mut pending = vec![0usize];
    for addr in entries {
        if let Ok(idx) = instructions.binary_search_by_key(&addr, |row| row.address) {
            pending.push(idx);
        }
    }
    let mut visited = BTreeSet::new();
    let mut max_idx = 0usize;
    while let Some(mut idx) = pending.pop() {
        while idx < instructions.len() && visited.insert(idx) {
            if visited.len() > instruction_limit {
                return None;
            }
            max_idx = max_idx.max(idx);
            let row = &instructions[idx];
            if matches!(row.flow, Flow::Conditional | Flow::Jump) {
                if let Some(target) = row.target
                    && let Ok(t_idx) = instructions.binary_search_by_key(&target, |r| r.address)
                {
                    pending.push(t_idx);
                } else if row.flow == Flow::Jump && row.target.is_none() {
                    let first = references.partition_point(|r| r.from < row.address);
                    for reference in references[first..]
                        .iter()
                        .take_while(|r| r.from == row.address)
                    {
                        if reference.kind == ReferenceKind::Branch
                            && let Ok(t_idx) =
                                instructions.binary_search_by_key(&reference.to, |r| r.address)
                        {
                            pending.push(t_idx);
                        }
                    }
                }
            }
            if row.delay_slots() == 1
                && matches!(row.flow, Flow::Conditional | Flow::Jump | Flow::Return)
                && let Some(slot) = instructions.get(idx + 1)
                && row.address.saturating_add(u64::from(row.size)) == slot.address
            {
                if visited.insert(idx + 1) {
                    if visited.len() > instruction_limit {
                        return None;
                    }
                    max_idx = max_idx.max(idx + 1);
                }
                if row.flow == Flow::Conditional
                    && let Some(next) = instructions.get(idx + 2)
                    && slot.address.saturating_add(u64::from(slot.size)) == next.address
                {
                    idx += 2;
                    continue;
                }
                break;
            }
            if matches!(row.flow, Flow::Jump | Flow::Return) {
                break;
            }
            if let Some(next) = instructions.get(idx + 1)
                && row.address.saturating_add(u64::from(row.size)) == next.address
            {
                idx += 1;
            } else {
                break;
            }
        }
    }
    let span = max_idx + 1;
    (span <= instruction_limit).then_some(span)
}

fn contains_exception_entries(rows: &[Instruction], entries: &[u64]) -> bool {
    entries
        .iter()
        .all(|entry| rows.binary_search_by_key(entry, |row| row.address).is_ok())
}

fn format_overlay_value(bytes: &[u8], big: bool) -> (&'static str, String) {
    match bytes.len() {
        1 => ("db", format!("0x{:02X}", bytes[0])),
        2 => {
            let val = if big {
                u16::from_be_bytes([bytes[0], bytes[1]])
            } else {
                u16::from_le_bytes([bytes[0], bytes[1]])
            };
            ("dw", format!("0x{val:04X}"))
        }
        4 => {
            let arr: [u8; 4] = bytes[..4].try_into().unwrap();
            let val = if big {
                u32::from_be_bytes(arr)
            } else {
                u32::from_le_bytes(arr)
            };
            ("dd", format!("0x{val:08X}"))
        }
        8 => {
            let arr: [u8; 8] = bytes[..8].try_into().unwrap();
            let val = if big {
                u64::from_be_bytes(arr)
            } else {
                u64::from_le_bytes(arr)
            };
            ("dq", format!("0x{val:016X}"))
        }
        _ => {
            let hex: Vec<String> = bytes.iter().take(8).map(|b| format!("{b:02X}")).collect();
            let suffix = if bytes.len() > 8 { " …" } else { "" };
            (".bytes", format!("[{}{}]", hex.join(" "), suffix))
        }
    }
}

pub(crate) fn is_noreturn_symbol(name: &str) -> bool {
    let base = name
        .split('@')
        .next()
        .unwrap_or(name)
        .split('$')
        .next()
        .unwrap_or(name);
    let clean = base.trim_start_matches('_');
    matches!(
        clean,
        "abort"
            | "exit"
            | "Exit"
            | "quick_exit"
            | "stack_chk_fail"
            | "assert_fail"
            | "assert_rtn"
            | "cxa_throw"
            | "cxa_rethrow"
            | "Unwind_Resume"
            | "rust_begin_unwind"
            | "ExitProcess"
            | "TerminateProcess"
            | "longjmp"
            | "siglongjmp"
            | "err"
            | "errx"
            | "panic"
    ) || name.contains("panicking::panic")
}

fn refine_vector_bodies(
    layout: &Layout,
    payload: &[u8],
    noreturn: &BTreeSet<u64>,
    functions: &mut [Function],
    instructions: &mut Vec<Instruction>,
) {
    for function in functions.iter_mut().filter(|f| {
        matches!(
            f.source,
            cortex_m::VECTOR_SOURCE | cortex_m::INSTALL_SOURCE | cortex_m::CALLBACK_SOURCE
        )
    }) {
        let Some((rows, coverage)) =
            demand::complete_thumb_body(layout, payload, function, noreturn, FUNCTION_BUDGET)
        else {
            continue;
        };
        let first = instructions.partition_point(|row| row.address < function.start);
        let end = instructions.partition_point(|row| row.address < coverage.end);
        let crosses = |index: usize, address| {
            index.checked_sub(1).is_some_and(|prior| {
                let row = &instructions[prior];
                row.address + u64::from(row.size) > address
            })
        };
        if crosses(first, function.start) || crosses(end, coverage.end) {
            continue;
        }
        instructions.splice(first..end, rows);
        function.end = coverage.end;
    }
}

fn fast_lazy_embedded_function_starts(layout: &Layout, payload: &[u8]) -> Vec<u64> {
    if layout.architecture == Architecture::Xtensa {
        return crate::iot_calls::xtensa_entry_starts(layout, payload);
    }
    if layout.architecture == Architecture::RiscV32 && layout.format == "ESP32 Firmware" {
        return crate::iot_calls::riscv_fast_entry_starts(layout, payload);
    }
    if !matches!(
        layout.architecture,
        Architecture::Arm
            | Architecture::Thumb
            | Architecture::Mips32
            | Architecture::Mips64
            | Architecture::RiscV32
            | Architecture::RiscV64
    ) {
        return Vec::new();
    }
    let unit = u64::from(layout.address_unit_bytes().max(1));
    let exec_sections: Vec<_> = layout
        .sections
        .iter()
        .filter(|s| {
            s.executable
                && s.backed_size() >= 8
                && !s.name.starts_with(".plt")
                && !s.name.contains("stubs")
        })
        .collect();
    if exec_sections.is_empty() {
        return Vec::new();
    }
    let total_exec_bytes: usize = exec_sections.iter().map(|s| s.backed_size()).sum();
    let is_eligible_exec = |va: u64| -> bool {
        exec_sections
            .iter()
            .any(|s| layout.contains_file_address(s, va))
    };
    let mut seeded = BTreeSet::new();
    for sym in &layout.symbols {
        if sym.kind == SymbolKind::Function
            && let Some(raw) = sym.address
        {
            let addr = if layout.architecture == Architecture::Mips32 && (raw & 1) == 1 {
                raw & !1
            } else {
                raw
            };
            if is_eligible_exec(addr) {
                seeded.insert(addr);
            }
        }
    }
    for &addr in &layout.function_starts {
        if is_eligible_exec(addr) {
            seeded.insert(addr);
        }
    }
    if let Some(entry) = layout.entry
        && is_eligible_exec(entry)
    {
        seeded.insert(entry);
    }
    let is_mips32_pic_lazy = layout.architecture == Architecture::Mips32
        && layout.elf_sectionless
        && layout.format == "ELF";
    if seeded.len() > 1
        && !is_mips32_pic_lazy
        && seeded.len().saturating_mul(2048) >= total_exec_bytes
    {
        return Vec::new();
    }
    if matches!(
        layout.architecture,
        Architecture::RiscV32 | Architecture::RiscV64
    ) {
        return crate::iot_calls::riscv_fast_entry_starts(layout, payload);
    }

    let mut declared_ranges = BTreeMap::new();
    for sym in &layout.symbols {
        if sym.kind == SymbolKind::Function
            && sym.size > 0
            && let Some(raw) = sym.address
        {
            let addr = if layout.architecture == Architecture::Mips32 && (raw & 1) == 1 {
                raw & !1
            } else {
                raw
            };
            declared_ranges.insert(addr, addr.saturating_add(sym.size));
        }
    }
    for (&start, &end) in &layout.unwind_ends {
        if end > start {
            declared_ranges
                .entry(start)
                .and_modify(|cur| *cur = (*cur).max(end))
                .or_insert(end);
        }
    }

    let read_u16 = |b: &[u8], off: usize| -> u16 {
        let arr = [b[off], b[off + 1]];
        match layout.endian {
            Endian::Little => u16::from_le_bytes(arr),
            Endian::Big => u16::from_be_bytes(arr),
        }
    };
    let read_u32 = |b: &[u8], off: usize| -> u32 {
        let arr = [b[off], b[off + 1], b[off + 2], b[off + 3]];
        match layout.endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        }
    };

    let mut found = BTreeSet::new();
    for sec in &exec_sections {
        let sec_bytes = sec.bytes(payload);
        if sec_bytes.len() < 4 {
            continue;
        }
        let sec_arch = layout.architecture_at(sec.address);
        match sec_arch {
            Architecture::Thumb => {
                let is_thumb_push = |off: usize| -> bool {
                    if off + 2 > sec_bytes.len() {
                        return false;
                    }
                    let h0 = read_u16(sec_bytes, off);
                    if (h0 & 0xFF00) == 0xB500 {
                        return true;
                    }
                    if off + 4 <= sec_bytes.len() {
                        let h1 = read_u16(sec_bytes, off + 2);
                        if (h0 == 0xE92D && (h1 & 0xC000) == 0x4000)
                            || (h0 == 0xF84D && h1 == 0xED04)
                        {
                            return true;
                        }
                    }
                    false
                };
                let prev_is_clean = |off: usize| -> bool {
                    if off == 0 {
                        return true;
                    }
                    if off < 2 {
                        return false;
                    }
                    let p2 = read_u16(sec_bytes, off - 2);
                    if matches!(p2, 0x4770 | 0xBF00 | 0x46C0 | 0x0000 | 0xDEFF)
                        || (p2 & 0xFF00) == 0xBD00
                        || (p2 & 0xF800) == 0xE000
                        || (p2 & 0xFF87) == 0x4700
                    {
                        return true;
                    }
                    if off >= 4 {
                        let p4 = read_u16(sec_bytes, off - 4);
                        if (p4 == 0xE8BD && (p2 & 0x8000) != 0)
                            || (p4 == 0xF85D && p2 == 0xFB04)
                            || ((p4 & 0xF800) == 0xF000 && (p2 & 0xD000) == 0x9000)
                        {
                            return true;
                        }
                    }
                    false
                };
                let target_halfword_valid = |tgt: u64| -> bool {
                    exec_sections.iter().any(|s| {
                        if !layout.contains_file_address(s, tgt) {
                            return false;
                        }
                        let s_bytes = s.bytes(payload);
                        let off = ((tgt - s.address) * unit) as usize;
                        off + 2 <= s_bytes.len()
                            && !matches!(read_u16(s_bytes, off), 0x0000 | 0xFFFF)
                    })
                };

                let mut off = 0usize;
                while off + 2 <= sec_bytes.len() {
                    let hw0 = read_u16(sec_bytes, off);
                    let va = sec.address.saturating_add((off as u64) / unit);
                    let clean = prev_is_clean(off);
                    if clean && is_thumb_push(off) {
                        found.insert(va);
                    }
                    let is_32 = matches!(hw0 >> 11, 0x1D..=0x1F) && off + 4 <= sec_bytes.len();
                    if is_32 {
                        let hw1 = read_u16(sec_bytes, off + 2);
                        if va.is_multiple_of(4)
                            && off + 6 <= sec_bytes.len()
                            && is_thumb_push(off + 4)
                            && ((hw0 == 0xF44F && hw1 == 0x5C80)
                                || (clean && matches!(hw0, 0xF44F | 0xF04F | 0xF240 | 0xF8DF)))
                        {
                            found.insert(va);
                        }
                        if (hw0 & 0xF800) == 0xF000 && (hw1 & 0xD000) == 0xD000 {
                            let s = u32::from((hw0 >> 10) & 1);
                            let imm10 = u32::from(hw0 & 0x3FF);
                            let j1 = u32::from((hw1 >> 13) & 1);
                            let j2 = u32::from((hw1 >> 11) & 1);
                            let imm11 = u32::from(hw1 & 0x7FF);
                            let i1 = (!(j1 ^ s)) & 1;
                            let i2 = (!(j2 ^ s)) & 1;
                            let raw25 =
                                (s << 24) | (i1 << 23) | (i2 << 22) | (imm10 << 12) | (imm11 << 1);
                            let imm25 = (((raw25 << 7) as i32) >> 7) as i64;
                            let tgt = va.wrapping_add(4).wrapping_add_signed(imm25) & 0xFFFF_FFFF;
                            if (tgt & 1) == 0 && target_halfword_valid(tgt) {
                                found.insert(tgt);
                            }
                        }
                        off += 4;
                    } else {
                        off += 2;
                    }
                }
            }
            Architecture::Arm => {
                let mut off = 0usize;
                while off + 4 <= sec_bytes.len() {
                    let w = read_u32(sec_bytes, off);
                    let va = sec.address.saturating_add((off as u64) / unit);
                    let prev_clean = if off == 0 {
                        true
                    } else {
                        let p = read_u32(sec_bytes, off - 4);
                        p == 0xE12F_FF1E
                            || (p & 0xFFFF_8000) == 0xE8BD_8000
                            || (p & 0xFF00_0000) == 0xEA00_0000
                            || p == 0xE1A0_0000
                            || p == 0xE320_F000
                            || p == 0x0000_0000
                    };
                    if prev_clean && ((w & 0xFFFF_C000) == 0xE92D_4000 || w == 0xE52D_E004) {
                        found.insert(va);
                    }
                    if (w & 0xFF00_0000) == 0xEB00_0000 {
                        let off26 = ((((w & 0x00FF_FFFF) << 8) as i32) >> 6) as i64;
                        let tgt = va.wrapping_add(8).wrapping_add_signed(off26) & 0xFFFF_FFFF;
                        if tgt.is_multiple_of(4) && is_eligible_exec(tgt) {
                            found.insert(tgt);
                        }
                    }
                    off += 4;
                }
            }
            Architecture::Mips32 | Architecture::Mips64 => {
                let mut gp_starts = BTreeSet::new();
                let mut sp_starts = BTreeSet::new();
                let mut off = 0usize;
                while off + 4 <= sec_bytes.len() {
                    let w = read_u32(sec_bytes, off);
                    let va = sec.address.saturating_add((off as u64) / unit);
                    if crate::iot_calls::is_mips32_cpload_at(sec_bytes, off, layout.endian) {
                        gp_starts.insert(va);
                        found.insert(va);
                    } else if (w & 0xFFFF_0000) == 0x3C1C_0000 {
                        let mut has_addiu = false;
                        let mut has_addu = false;
                        for j in 1..=6usize {
                            if off + j * 4 + 4 <= sec_bytes.len() {
                                let w2 = read_u32(sec_bytes, off + j * 4);
                                if (w2 & 0xFFFF_0000) == 0x279C_0000 {
                                    has_addiu = true;
                                }
                                if w2 == 0x0399_E021 {
                                    has_addu = true;
                                }
                            }
                        }
                        if has_addiu && has_addu {
                            gp_starts.insert(va);
                            found.insert(va);
                        }
                    }
                    if (w & 0xFFFF_8000) == 0x27BD_8000 || (w & 0xFFFF_8000) == 0x67BD_8000 {
                        let prev_clean = off == 0
                            || read_u32(sec_bytes, off - 4) == 0
                            || (off >= 8 && {
                                let p2 = read_u32(sec_bytes, off - 8);
                                p2 == 0x03E0_0008
                                    || p2 == 0x0320_0008
                                    || (p2 & 0xFC00_0000) == 0x0800_0000
                                    || (p2 & 0xFFFF_0000) == 0x1000_0000
                            });
                        if prev_clean {
                            for j in 1..=12usize {
                                if off + j * 4 + 4 <= sec_bytes.len() {
                                    let w2 = read_u32(sec_bytes, off + j * 4);
                                    if (w2 & 0xFFFF_0000) == 0xAFBF_0000
                                        || (w2 & 0xFFFF_0000) == 0xFFBF_0000
                                    {
                                        sp_starts.insert(va);
                                        break;
                                    }
                                }
                            }
                        }
                    }
                    if (w & 0xFC00_0000) == 0x0C00_0000 {
                        let tgt = (va.wrapping_add(4) & 0xFFFF_FFFF_F000_0000)
                            | (u64::from(w & 0x03FF_FFFF) << 2);
                        if is_eligible_exec(tgt) {
                            found.insert(tgt);
                        }
                    }
                    if (w & 0xFFFF_0000) == 0x0411_0000 {
                        let imm = i64::from((w & 0xFFFF) as i16) << 2;
                        let mut tgt = va.wrapping_add(4).wrapping_add_signed(imm);
                        if layout.bits == 32 {
                            tgt &= 0xFFFF_FFFF;
                        }
                        if tgt != va.wrapping_add(8) && is_eligible_exec(tgt) {
                            found.insert(tgt);
                        }
                    }
                    if off + 12 <= sec_bytes.len()
                        && crate::iot_calls::is_mips_lazy_stub_at(sec_bytes, off, layout.endian)
                    {
                        found.insert(va);
                    }
                    off += 4;
                }
                for va in sp_starts {
                    let inside_gp =
                        (1..=6u64).any(|k| gp_starts.contains(&va.saturating_sub(k * 4)));
                    if !inside_gp {
                        found.insert(va);
                    }
                }
            }
            _ => {}
        }
    }

    found
        .into_iter()
        .filter(|&addr| {
            !declared_ranges
                .range(..=addr)
                .next_back()
                .is_some_and(|(&start, &end)| addr > start && addr < end)
        })
        .collect()
}

pub(crate) fn collect_functions(
    instructions: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
    known_calls: Option<&BTreeMap<u64, u64>>,
    cpp_virtual_references: &[Reference],
    (vector_table, vector_installs, callback_arguments): (&[Reference], &[Reference], &[Reference]),
) -> Vec<Function> {
    let mut seeds = BTreeMap::<u64, (String, u64, &'static str)>::new();
    let on_demand = known_calls.is_some();
    let is_instruction = |address| {
        instructions
            .binary_search_by_key(&address, |row| row.address)
            .is_ok()
    };
    let is_mapped_code = |address| {
        layout
            .sections
            .iter()
            .any(|s| s.executable && layout.contains_file_address(s, address))
    };
    let is_seed = |address| {
        if on_demand {
            is_mapped_code(address)
        } else {
            is_instruction(address)
        }
    };

    for symbol in &layout.symbols {
        if let Some(raw_addr) = symbol.address
            && symbol.kind == SymbolKind::Function
        {
            let address = if layout.architecture == Architecture::Mips32 && (raw_addr & 1) == 1 {
                raw_addr & !1
            } else {
                raw_addr
            };
            if is_seed(address) {
                seeds
                    .entry(address)
                    .or_insert_with(|| (symbol.name.clone(), symbol.size, "Symbol table"));
            }
        }
    }
    for &address in &layout.function_starts {
        if is_seed(address) {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, "Function starts table"));
        }
    }
    if let Some(address) = layout.entry.filter(|&address| is_seed(address)) {
        seeds
            .entry(address)
            .or_insert_with(|| ("entry".into(), 0, "File entry point"));
    }
    for (&start, &end) in &layout.unwind_ends {
        let merged_end = crate::compact::merge_unwind_end(&layout.unwind_ends, &seeds, end);
        if let Some((_, size, _)) = seeds.get_mut(&start)
            && *size == 0
        {
            *size = merged_end.saturating_sub(start);
        }
    }
    // Filter out tiny (<= 16B) unnamed .text.unlikely cold/abort tail thunks
    // (e.g. `call abort@plt`, `ud2`) that are not called directly as standalone functions.
    {
        let noreturn_addrs: BTreeSet<u64> = layout
            .symbols
            .iter()
            .filter_map(|s| is_noreturn_symbol(&s.name).then_some(s.address).flatten())
            .collect();
        let called_addrs: BTreeSet<u64> = instructions
            .iter()
            .filter(|row| row.flow == Flow::Call)
            .filter_map(|row| row.target)
            .collect();
        let mut tiny_thunks = Vec::new();
        for (&start, (_, size, source)) in &seeds {
            if *source != "Function starts table"
                || *size == 0
                || *size > 16
                || Some(start) == layout.entry
                || called_addrs.contains(&start)
            {
                continue;
            }
            let end = start.saturating_add(*size);
            let block: Vec<Instruction> = {
                let lo = instructions.partition_point(|r| r.address < start);
                let hi = instructions.partition_point(|r| r.address < end);
                if lo < hi {
                    instructions[lo..hi].to_vec()
                } else if let Some(bytes) = payload
                    && let Some(sec) = layout
                        .sections
                        .iter()
                        .find(|s| s.executable && layout.contains_file_address(s, start))
                    && let Ok(mut dec) = Decoder::for_layout(layout, layout.architecture_at(start))
                {
                    let unit = usize::from(layout.address_unit_bytes().max(1));
                    let sec_bytes = sec.bytes(bytes);
                    let off = (start - sec.address) as usize * unit;
                    let max_len = (*size as usize * unit).min(sec_bytes.len().saturating_sub(off));
                    let mut tmp = Vec::new();
                    if let Some(slice) = sec_bytes.get(off..off + max_len) {
                        let mut cur = 0usize;
                        while cur < slice.len() && tmp.len() < 8 {
                            let addr = start + (cur / unit) as u64;
                            let Some(row) = dec.decode_one(&slice[cur..], addr).filter(|r| {
                                r.size > 0 && usize::from(r.size) * unit <= slice.len() - cur
                            }) else {
                                break;
                            };
                            cur += usize::from(row.size) * unit;
                            tmp.push(row);
                        }
                    }
                    tmp
                } else {
                    Vec::new()
                }
            };
            if !block.is_empty()
                && !block.iter().any(|r| r.flow == Flow::Return)
                && block.iter().all(|r| {
                    matches!(
                        r.mnemonic.as_str(),
                        "endbr64"
                            | "endbr32"
                            | "push"
                            | "mov"
                            | "nop"
                            | "ud2"
                            | "hlt"
                            | "int3"
                            | "brk"
                            | "udf"
                            | "bti"
                    ) || (matches!(r.flow, Flow::Call | Flow::Jump)
                        && r.target.is_some_and(|t| noreturn_addrs.contains(&t)))
                })
                && block.iter().any(|r| {
                    matches!(r.mnemonic.as_str(), "ud2" | "hlt" | "brk" | "udf")
                        || (matches!(r.flow, Flow::Call | Flow::Jump)
                            && r.target.is_some_and(|t| noreturn_addrs.contains(&t)))
                })
            {
                tiny_thunks.push(start);
            }
        }
        for addr in tiny_thunks {
            seeds.remove(&addr);
        }
    }
    if layout.elf_sectionless
        && let Some(bytes) = payload
    {
        let mut undecodable = Vec::new();
        for (&start, (_, _, source)) in &seeds {
            if *source != "Function starts table" || Some(start) == layout.entry {
                continue;
            }
            let can_decode = layout
                .sections
                .iter()
                .find(|s| s.executable && layout.contains_file_address(s, start))
                .and_then(|sec| {
                    let unit = usize::from(layout.address_unit_bytes().max(1));
                    let sec_bytes = sec.bytes(bytes);
                    let off = (start - sec.address) as usize * unit;
                    let tail = sec_bytes.get(off..)?;
                    let mut dec =
                        Decoder::for_layout(layout, layout.architecture_at(start)).ok()?;
                    dec.decode_one(tail, start)
                        .filter(|r| r.size > 0 && usize::from(r.size) * unit <= tail.len())
                })
                .is_some();
            if !can_decode {
                undecodable.push(start);
            }
        }
        for addr in undecodable {
            seeds.remove(&addr);
        }
    }
    let mut declared_ranges = BTreeMap::new();
    for (&address, (_, size, _)) in &seeds {
        if *size > 0 {
            declared_ranges.insert(address, address.saturating_add(*size));
        }
    }
    for (&start, &end) in &layout.unwind_ends {
        if end > start {
            declared_ranges
                .entry(start)
                .and_modify(|cur: &mut u64| *cur = (*cur).max(end))
                .or_insert(end);
        }
    }
    let mut raw_roots: Vec<u64> = Vec::new();
    if let Some(entry) = layout.entry.filter(|&address| is_seed(address)) {
        raw_roots.push(entry);
    }
    for reference in vector_table {
        if is_seed(reference.to) {
            raw_roots.push(reference.to);
        }
    }
    for (address, _) in arm_stripped_entries(instructions, layout, payload) {
        if is_seed(address) {
            raw_roots.push(address);
        }
    }
    let raw_reachable = (layout.raw.is_some() && !on_demand)
        .then(|| reachable_code_multi(instructions, &raw_roots));
    let decoded_calls = instructions.iter().enumerate().filter_map(|(index, row)| {
        if on_demand
            || row.flow != Flow::Call
            || raw_reachable
                .as_ref()
                .is_some_and(|reachable| !reachable[index])
        {
            return None;
        }
        let t = row.target.filter(|&t| {
            t != row.address && t != row.address.saturating_add(u64::from(row.size))
        })?;
        if layout.architecture == Architecture::Xtensa {
            if !t.is_multiple_of(4) {
                return None;
            }
            if index > 0
                && instructions[index - 1].mnemonic == ".byte"
                && instructions[index - 1]
                    .address
                    .saturating_add(u64::from(instructions[index - 1].size))
                    == row.address
            {
                return None;
            }
            let tidx = instructions.binary_search_by_key(&t, |r| r.address).ok()?;
            let tgt = &instructions[tidx];
            if tgt.mnemonic == ".byte" {
                return None;
            }
            let is_win_call = matches!(row.mnemonic.as_str(), "call4" | "call8" | "call12");
            if is_win_call {
                if tgt.mnemonic != "entry" {
                    return None;
                }
            } else if row.mnemonic == "call0"
                && tgt.mnemonic != "entry"
                && !layout
                    .section(t)
                    .is_some_and(|s| s.name.contains("vectors"))
                && !crate::tricore_calls::is_clean_boundary(
                    instructions,
                    layout,
                    tidx,
                    &["nop", "nop.n"],
                )
            {
                return None;
            }
        }
        Some(t)
    });
    let targets = known_calls
        .into_iter()
        .flat_map(|calls| calls.values().copied())
        .chain(decoded_calls);
    for address in targets {
        if on_demand {
            if !is_mapped_code(address) {
                continue;
            }
        } else if let Ok(target) = instructions.binary_search_by_key(&address, |row| row.address) {
            if raw_reachable
                .as_ref()
                .is_some_and(|reachable| !reachable[target])
            {
                continue;
            }
        } else {
            continue;
        }
        let in_declared_function = declared_ranges
            .range(..=address)
            .next_back()
            .is_some_and(|(_, &end)| address < end);
        let is_import_stub = layout.section(address).is_some_and(|section| {
            section.name.contains("stubs") || section.name.starts_with(".plt")
        });
        if !in_declared_function && !is_import_stub {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, "Direct call target"));
        }
    }
    for (references, source) in [
        (cpp_virtual_references, VIRTUAL_FUNCTION_SOURCE),
        (vector_table, cortex_m::VECTOR_SOURCE),
        (callback_arguments, cortex_m::CALLBACK_SOURCE),
        (
            vector_installs,
            if thumb_elf(layout) {
                cortex_m::INSTALL_SOURCE
            } else {
                crate::embedded_vectors::SOURCE
            },
        ),
    ] {
        for reference in references {
            if layout.architecture == Architecture::Rl78
                && source == crate::embedded_vectors::SOURCE
                && reference.kind == ReferenceKind::Data
            {
                continue;
            }
            let address = reference.to;
            if is_seed(address)
                && !declared_ranges
                    .range(..=address)
                    .next_back()
                    .is_some_and(|(_, &end)| address < end)
            {
                seeds
                    .entry(address)
                    .or_insert_with(|| (format!("sub_{address:X}"), 0, source));
            }
        }
    }
    if !on_demand
        && layout.format == "PE"
        && let Some(bytes) = payload
    {
        let cond_targets: BTreeSet<u64> = if matches!(
            layout.architecture,
            Architecture::X86 | Architecture::X86_64
        ) {
            instructions
                .iter()
                .filter(|r| r.flow == Flow::Conditional)
                .filter_map(|r| r.target)
                .collect()
        } else {
            BTreeSet::new()
        };
        for (address, source) in crate::compact::pe_reloc_and_ilt_entries(layout, bytes) {
            if source == "PE relocation target" && cond_targets.contains(&address) {
                continue;
            }
            if is_seed(address)
                && !declared_ranges
                    .range(..=address)
                    .next_back()
                    .is_some_and(|(_, &end)| address < end)
            {
                seeds
                    .entry(address)
                    .or_insert_with(|| (format!("sub_{address:X}"), 0, source));
            }
        }
    }
    for (address, source) in crate::rh850_calls::targets(instructions, layout, payload)
        .into_iter()
        .chain(crate::tricore_calls::targets(instructions, layout, payload))
        .chain(crate::ppc_calls::targets(instructions, layout, payload))
        .chain(crate::iot_calls::targets(instructions, layout, payload))
        .chain(crate::hexagon_calls::targets(instructions, layout, payload))
        .chain(arm_stripped_entries(instructions, layout, payload))
        .chain(c28x_stripped_entries(instructions, layout))
        .chain(arm64_x64_vtable_entries(instructions, layout, payload))
        .chain(if on_demand {
            Vec::new()
        } else {
            x86_arm64_stripped_entries(instructions, layout, &seeds, &declared_ranges)
        })
    {
        if is_seed(address)
            && !declared_ranges
                .range(..=address)
                .next_back()
                .is_some_and(|(_, &end)| address < end)
        {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, source));
        }
    }
    for start in crate::thumb_tail::discover(instructions, layout, &seeds) {
        seeds.entry(start).or_insert_with(|| {
            (
                format!("sub_{start:X}"),
                0,
                crate::thumb_tail::TAIL_FUNCTION_SOURCE,
            )
        });
    }
    for start in crate::ppc_tail::discover(instructions, layout, &seeds) {
        seeds.insert(
            start,
            (format!("sub_{start:X}"), 0, "VLE frame-restoring tail jump"),
        );
    }
    let unit = u64::from(layout.address_unit_bytes().max(1));
    for section in layout
        .sections
        .iter()
        .filter(|s| s.executable && s.backed_size() != 0)
    {
        let end = section.address + (section.backed_size() as u64) / unit;
        if seeds.range(section.address..end).next().is_none() && is_seed(section.address) {
            seeds.insert(section.address, (section.name.clone(), 0, "Section start"));
        }
    }

    let mut functions = Vec::with_capacity(seeds.len());
    let mut seeds = seeds.into_iter().peekable();
    while let Some((start, (name, size, source))) = seeds.next() {
        let Some(section) = layout.sections.iter().find(|section| {
            if on_demand {
                section.executable && layout.contains_file_address(section, start)
            } else {
                section.contains(start)
            }
        }) else {
            continue;
        };
        let section_end = section
            .address
            .saturating_add((section.backed_size() as u64) / unit);
        let decoded_end = if on_demand {
            section_end
        } else {
            let last_instruction = instructions.partition_point(|row| row.address < section_end);
            instructions
                .get(last_instruction.saturating_sub(1))
                .map(|row| row.address.saturating_add(u64::from(row.size)))
                .unwrap_or(start)
        };
        let limit = seeds
            .peek()
            .map_or(decoded_end, |(next, _)| (*next).min(decoded_end));
        let end = if size == 0 {
            limit
        } else {
            start.saturating_add(size).min(limit)
        };
        if end > start {
            functions.push(Function {
                start,
                end,
                name,
                source,
            });
        }
    }
    functions
}

fn arm_stripped_entries(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    if !(matches!(layout.architecture, Architecture::Arm | Architecture::Thumb)
        || has_thumb_code(layout))
        || !matches!(
            layout.format,
            "ELF"
                | zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT
                | "Raw"
                | "Raw binary"
                | "Intel HEX"
                | "Motorola S-Record"
                | "UF2"
        )
        || rows.is_empty()
    {
        return Vec::new();
    }
    let mut cond_targets = BTreeSet::new();
    let mut all_branch_targets = BTreeSet::new();
    let mut literal_pool_addrs = BTreeSet::new();
    for r in rows {
        if let Some(t) = r.target {
            all_branch_targets.insert(t);
            if r.flow == Flow::Conditional {
                cond_targets.insert(t);
            }
        }
        let m = r.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        if m.starts_with("ldr")
            && let Some(dt) = r.data_target
        {
            literal_pool_addrs.insert(dt);
            literal_pool_addrs.insert(dt.saturating_add(2));
            let aligned = dt & !3;
            literal_pool_addrs.insert(aligned);
            literal_pool_addrs.insert(aligned.saturating_add(2));
        }
    }
    let mut found = BTreeSet::new();
    if let Some(bytes) = payload {
        crate::tricore_calls::collect_elf_data_pointers(
            rows,
            layout,
            bytes,
            &cond_targets,
            4,
            &["nop"],
            &mut found,
        );
    }
    let is_exec_target = |va: u64| -> bool {
        va != 0
            && layout.section(va).is_some_and(|s| {
                s.executable
                    && s.contains_file_address(va)
                    && !s.name.contains("stubs")
                    && !s.name.starts_with(".plt")
            })
    };
    let is_arm_prologue = |row: &Instruction| {
        let m = row.mnemonic.trim_end_matches(".w");
        (matches!(m, "push" | "stmdb" | "stmfd")
            && row.operands.contains("lr")
            && (row.mnemonic.starts_with("push") || row.operands.starts_with("sp!")))
            || (m == "str" && row.operands.contains("lr") && row.operands.contains("[sp"))
    };
    let is_non_lr_prologue = |row: &Instruction| {
        let base = row.mnemonic.trim_end_matches(".w");
        (matches!(base, "push" | "stmdb" | "stmfd")
            && (row.mnemonic.starts_with("push") || row.operands.starts_with("sp!"))
            && (row.operands.contains("r4")
                || row.operands.contains("r5")
                || row.operands.contains("r6")
                || row.operands.contains("r7")))
            || base == "vpush"
    };

    let is_delayed_prologue = |idx: usize| -> bool {
        let Some(first) = rows.get(idx) else {
            return false;
        };
        if literal_pool_addrs.contains(&first.address) {
            return false;
        }
        let Some(second) = rows.get(idx + 1) else {
            return false;
        };
        if first.address.saturating_add(u64::from(first.size)) != second.address {
            return false;
        }
        if !first.address.is_multiple_of(4) && second.address.is_multiple_of(4) {
            return false;
        }
        let fm = first.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        if fm == "movs" && matches!(first.operands.trim(), "r0, r0" | "r0, #0") {
            return false;
        }
        matches!(fm, "ldr" | "mov" | "movs" | "adr") && is_arm_prologue(second)
    };
    let is_short_leaf = |cand_idx: usize| -> bool {
        let first = &rows[cand_idx];
        if literal_pool_addrs.contains(&first.address)
            || !crate::tricore_calls::is_clean_boundary(rows, layout, cand_idx, &["nop"])
        {
            return false;
        }
        let fm = first.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        if matches!(fm, "nop" | "udf" | ".word" | ".half" | ".short" | ".byte")
            || (fm == "movs" && first.operands.trim() == "r0, r0")
        {
            return false;
        }
        for r in &rows[cand_idx..rows.len().min(cand_idx + 6)] {
            let rm = r.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
            if matches!(rm, "udf" | ".word" | ".half" | ".short" | ".byte")
                || (r.address != first.address && is_arm_prologue(r))
            {
                return false;
            }
            if matches!(r.flow, Flow::Return | Flow::Jump) {
                return true;
            }
        }
        false
    };
    let is_vtable_entry_idx = |cand_idx: usize| -> bool {
        let row = &rows[cand_idx];
        crate::tricore_calls::is_clean_boundary(rows, layout, cand_idx, &["nop"])
            || is_arm_prologue(row)
            || is_delayed_prologue(cand_idx)
            || (row.mnemonic == "bx" && row.operands.trim() == "lr")
    };

    if let Some(bytes) = payload
        && layout.format == "ELF"
    {
        // 1. Static constructors / destructors tables (.init_array, constructors, .fini_array, .ctors, .dtors)
        for sec in &layout.sections {
            let is_init_tbl = matches!(
                sec.name.as_str(),
                ".init_array"
                    | ".fini_array"
                    | ".preinit_array"
                    | ".ctors"
                    | ".dtors"
                    | "constructors"
                    | "destructors"
            ) || sec.name.starts_with(".init_array.")
                || sec.name.starts_with(".fini_array.");
            if !is_init_tbl || sec.backed_size() < 4 {
                continue;
            }
            for chunk in sec.bytes(bytes).as_chunks::<4>().0 {
                let raw = match layout.endian {
                    zeus_core::arch::Endian::Little => u32::from_le_bytes(*chunk),
                    zeus_core::arch::Endian::Big => u32::from_be_bytes(*chunk),
                };
                if raw == 0 || raw == u32::MAX {
                    continue;
                }
                let raw64 = u64::from(raw);
                let cand = if matches!(layout.architecture_at(raw64 & !1), Architecture::Thumb)
                    && (raw64 & 1) != 0
                {
                    raw64 & !1
                } else if raw64.is_multiple_of(4) {
                    raw64
                } else {
                    continue;
                };
                if is_exec_target(cand)
                    && !cond_targets.contains(&cand)
                    && rows.binary_search_by_key(&cand, |r| r.address).is_ok()
                {
                    found.insert((cand, "ELF init/fini array constructor"));
                }
            }
        }

        // 2. Multi-entry C++ vtables / inplace_function tables / callback structs in .rodata/.data
        //    AND (for real >=256-insn firmware whose linker merges .rodata into .text) inside .text.
        let is_data_or_flash_ptr = |w: u32| -> bool {
            let va = u64::from(w);
            va >= 0x0800_0000
                && !cond_targets.contains(&(va & !1))
                && layout
                    .section(va)
                    .is_some_and(|s| s.contains_file_address(va))
        };
        for sec in &layout.sections {
            if sec.backed_size() < 16 {
                continue;
            }
            let scan_exec = rows.len() >= 256 && sec.executable;
            let scan_ro = !sec.executable
                && (sec.name.starts_with(".rodata") || sec.name.starts_with(".data"));
            if !scan_ro && !scan_exec {
                continue;
            }
            let sec_bytes = sec.bytes(bytes);
            let words: Vec<u32> = sec_bytes
                .as_chunks::<4>()
                .0
                .iter()
                .map(|c| match layout.endian {
                    zeus_core::arch::Endian::Little => u32::from_le_bytes(*c),
                    zeus_core::arch::Endian::Big => u32::from_be_bytes(*c),
                })
                .collect();
            let valid_slot = |w: u32| -> Option<u64> {
                if w == 0 || (w & 1) == 0 {
                    return None;
                }
                let cand = u64::from(w & !1);
                if is_exec_target(cand)
                    && !cond_targets.contains(&cand)
                    && let Ok(cand_idx) = rows.binary_search_by_key(&cand, |r| r.address)
                    && is_vtable_entry_idx(cand_idx)
                {
                    Some(cand)
                } else {
                    None
                }
            };
            let valid_strong_slot = |w: u32| -> Option<u64> {
                if w == 0 || (w & 1) == 0 {
                    return None;
                }
                let cand = u64::from(w & !1);
                if is_exec_target(cand)
                    && !cond_targets.contains(&cand)
                    && let Ok(cand_idx) = rows.binary_search_by_key(&cand, |r| r.address)
                    && (is_arm_prologue(&rows[cand_idx])
                        || is_delayed_prologue(cand_idx)
                        || (rows[cand_idx].mnemonic == "bx"
                            && rows[cand_idx].operands.trim() == "lr"))
                {
                    Some(cand)
                } else {
                    None
                }
            };
            let multi_slot = |w: u32| {
                if !sec.executable {
                    return valid_slot(w);
                }
                if w == 0 || (w & 1) == 0 {
                    return None;
                }
                let cand = u64::from(w & !1);
                if is_exec_target(cand)
                    && !cond_targets.contains(&cand)
                    && !literal_pool_addrs.contains(&cand)
                    && let Ok(cand_idx) = rows.binary_search_by_key(&cand, |r| r.address)
                    && (is_arm_prologue(&rows[cand_idx])
                        || is_delayed_prologue(cand_idx)
                        || (rows[cand_idx].mnemonic == "bx"
                            && rows[cand_idx].operands.trim() == "lr")
                        || is_short_leaf(cand_idx))
                {
                    Some(cand)
                } else {
                    None
                }
            };
            let mut wi = if rows.len() >= 256 { 0usize } else { 2usize };
            while wi + 1 < words.len() {
                if let Some(first_fn) = multi_slot(words[wi])
                    && multi_slot(words[wi + 1]).is_some()
                {
                    let itanium_hdr_ok = rows.len() >= 256
                        || (wi >= 2
                            && (-0x1_0000..=0).contains(&(words[wi - 2] as i32))
                            && (words[wi - 1] == 0
                                || layout
                                    .section(u64::from(words[wi - 1]))
                                    .is_some_and(|s| !s.executable)));
                    if itanium_hdr_ok {
                        found.insert((first_fn, "ARM/Thumb C++ vtable slot"));
                        wi += 1;
                        while wi < words.len() {
                            if let Some(fn_va) = multi_slot(words[wi]) {
                                found.insert((fn_va, "ARM/Thumb C++ vtable slot"));
                                wi += 1;
                            } else {
                                break;
                            }
                        }
                        continue;
                    }
                }
                if rows.len() >= 256
                    && let Some(fn_va) = if sec.executable {
                        valid_strong_slot(words[wi])
                    } else {
                        valid_slot(words[wi])
                    }
                    && !all_branch_targets.contains(&fn_va)
                {
                    let has_adj_ptr = (1..=3).any(|d| {
                        words.get(wi + d).copied().is_some_and(is_data_or_flash_ptr)
                            || (wi >= d && is_data_or_flash_ptr(words[wi - d]))
                    });
                    if has_adj_ptr {
                        found.insert((fn_va, "ARM/Thumb embedded callback descriptor"));
                    }
                }
                wi += 1;
            }
        }
    }

    for (idx, row) in rows.iter().enumerate() {
        if literal_pool_addrs.contains(&row.address) {
            continue;
        }
        let allow_prologue = if is_arm_prologue(row) {
            !all_branch_targets.contains(&row.address)
                && (crate::tricore_calls::is_clean_boundary(rows, layout, idx, &["nop"])
                    || (idx > 0
                        && rows[idx - 1].flow == Flow::Conditional
                        && row.address.is_multiple_of(4)
                        && !rows[idx - 1].target.is_some_and(|t| {
                            t > row.address && t <= row.address.saturating_add(0x400)
                        })))
        } else {
            rows.len() >= 256
                && !all_branch_targets.contains(&row.address)
                && (is_non_lr_prologue(row) || is_delayed_prologue(idx))
                && crate::tricore_calls::is_clean_boundary(rows, layout, idx, &["nop"])
        };
        if allow_prologue && !cond_targets.contains(&row.address) && is_exec_target(row.address) {
            found.insert((row.address, "ARM function prologue"));
        }
    }

    // 3. Real stripped firmware: consumed literal-pool callback pointers & clean post-return
    //    leaf functions (guarded by rows.len() >= 256 to avoid synthetic small test decoys)
    if rows.len() >= 256 && payload.is_some() {
        // 3a. Literal-pool callback loads consumed as indirect call / struct callback / arg reg
        for idx in 0..rows.len() {
            let row = &rows[idx];
            let mnem = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
            if mnem != "ldr" {
                continue;
            }
            let Some(dt) = row.data_target else {
                continue;
            };
            let Some(dst_reg) = row.operands.split(',').next().map(str::trim) else {
                continue;
            };
            let Some(raw) =
                crate::tricore_calls::read_u32_at_va(layout, payload.unwrap_or(&[]), dt)
            else {
                continue;
            };
            if (raw & 1) == 0 {
                continue;
            }
            let cand = u64::from(raw & !1);
            if !is_exec_target(cand) || cond_targets.contains(&cand) {
                continue;
            }
            let Ok(cand_idx) = rows.binary_search_by_key(&cand, |r| r.address) else {
                continue;
            };
            if !crate::tricore_calls::is_clean_boundary(rows, layout, cand_idx, &["nop"]) {
                continue;
            }
            let cand_row = &rows[cand_idx];
            if !(is_arm_prologue(cand_row)
                || is_delayed_prologue(cand_idx)
                || (cand_row.mnemonic == "bx" && cand_row.operands.trim() == "lr"))
            {
                continue;
            }
            let mut consumed = false;
            for look in &rows[idx + 1..rows.len().min(idx + 14)] {
                let lm = look.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
                if lm.starts_with("st") || lm == "bx" || lm == "blx" {
                    if look
                        .operands
                        .split([',', ' ', '[', ']'])
                        .any(|t| t == dst_reg)
                    {
                        consumed = true;
                        break;
                    }
                } else if matches!(dst_reg, "r0" | "r1" | "r2" | "r3")
                    && look.flow == Flow::Call
                    && !all_branch_targets.contains(&cand)
                {
                    consumed = true;
                    break;
                } else if look.flow == Flow::Return
                    || look.flow == Flow::Jump
                    || look
                        .operands
                        .split(',')
                        .next()
                        .is_some_and(|d| d.trim() == dst_reg)
                {
                    break;
                }
            }
            if consumed {
                found.insert((cand, "ARM/Thumb consumed literal callback"));
            }
        }
    }

    // 3b. Clean post-terminator leaf functions not targeted by internal branches
    //     Enabled for Thumb images with >= 16 instructions (and larger ARM images >= 256).
    let thumb_leaf_scan = layout.architecture == Architecture::Thumb && rows.len() >= 16;
    if (rows.len() >= 256 || thumb_leaf_scan) && payload.is_some() {
        let jump_crosses_boundary = |from: u64, to: u64| -> bool {
            let lo = from.min(to);
            let hi = from.max(to);
            let lo_idx = rows.partition_point(|r| r.address <= lo);
            let hi_idx = rows.partition_point(|r| r.address < hi);
            lo_idx < hi_idx
                && rows[lo_idx..hi_idx]
                    .iter()
                    .any(|r| r.flow == Flow::Return || is_arm_prologue(r))
        };
        let mut enclosing_max_tgt = 0u64;
        for idx in 0..rows.len() {
            let cur = &rows[idx];
            if is_arm_prologue(cur) {
                enclosing_max_tgt = 0;
            }
            let prev_enclosing_max_tgt = enclosing_max_tgt;
            if matches!(cur.flow, Flow::Conditional | Flow::Jump)
                && let Some(tgt) = cur.target
                && tgt > cur.address
                && layout.section(tgt).is_some_and(|s| s.executable)
            {
                let cur_sec = layout.section(cur.address).map(|s| s.address);
                let tgt_sec = layout.section(tgt).map(|s| s.address);
                let is_intra_jump =
                    cur.flow == Flow::Conditional || !jump_crosses_boundary(cur.address, tgt);
                if cur_sec == tgt_sec && is_intra_jump {
                    enclosing_max_tgt = enclosing_max_tgt.max(tgt);
                }
            }
            if idx == 0 {
                continue;
            }
            let cm = cur.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
            let aligned = if layout.architecture_at(cur.address) == Architecture::Thumb {
                cur.address.is_multiple_of(2)
            } else {
                cur.address.is_multiple_of(4)
            };
            if !aligned
                || !is_exec_target(cur.address)
                || all_branch_targets.contains(&cur.address)
                || cur.address <= prev_enclosing_max_tgt
                || literal_pool_addrs.contains(&cur.address)
                || matches!(cm, "nop" | "udf" | ".word" | ".half" | ".short" | ".byte")
                || !crate::tricore_calls::is_clean_boundary(rows, layout, idx, &["nop"])
            {
                continue;
            }
            let near_switch = rows[idx.saturating_sub(32)..idx]
                .iter()
                .any(|r| matches!(r.mnemonic.as_str(), "tbb" | "tbh"));
            if near_switch {
                continue;
            }
            let is_term = |r: &Instruction| {
                r.flow == Flow::Return
                    || (r.flow == Flow::Jump
                        && r.target
                            .is_some_and(|t| t < r.address || jump_crosses_boundary(r.address, t)))
            };
            let prev = &rows[idx - 1];
            let prev_is_end =
                is_term(prev) || (prev.mnemonic == "nop" && idx >= 2 && is_term(&rows[idx - 2]));
            if !prev_is_end {
                continue;
            }
            let ends_cleanly = rows[idx..rows.len().min(idx + 64)]
                .iter()
                .take_while(|r| r.address == cur.address || !is_arm_prologue(r))
                .any(|r| matches!(r.flow, Flow::Return | Flow::Jump | Flow::Call));
            if ends_cleanly {
                found.insert((cur.address, "ARM/Thumb post-return leaf function"));
            }
        }
    }

    for row in rows.iter().filter(|r| r.flow == Flow::Jump) {
        let Some(target) = row.target else {
            continue;
        };
        let is_valid_tail_target = layout.section(target).is_some_and(|s| {
            s.executable
                && s.contains_file_address(target)
                && !s.name.contains("stubs")
                && !s.name.starts_with(".plt")
        });
        if target == row.address || cond_targets.contains(&target) || !is_valid_tail_target {
            continue;
        }
        let Ok(target_idx) = rows.binary_search_by_key(&target, |r| r.address) else {
            continue;
        };
        if !crate::tricore_calls::is_clean_boundary(rows, layout, target_idx, &["nop"]) {
            continue;
        }
        let lo = row.address.min(target);
        let hi = row.address.max(target);
        let lo_idx = rows.partition_point(|r| r.address <= lo);
        let hi_idx = rows.partition_point(|r| r.address < hi);
        let crosses_boundary = rows[lo_idx..hi_idx]
            .iter()
            .any(|r| r.flow == Flow::Return || is_arm_prologue(r));
        if crosses_boundary {
            found.insert((target, "ARM/Thumb tail-call target"));
        }
    }
    found.into_iter().collect()
}

fn arm64_x64_vtable_entries(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    let Some(payload) = payload else {
        return Vec::new();
    };
    if !matches!(
        layout.architecture,
        Architecture::Arm64 | Architecture::X86_64
    ) || layout.bits != 64
        || rows.is_empty()
    {
        return Vec::new();
    }
    let read_u64 = |va: u64| -> Option<u64> {
        let off = layout.file_offset(va)?.checked_sub(layout.slice.start)?;
        let arr: [u8; 8] = payload.get(off..off + 8)?.try_into().ok()?;
        Some(match layout.endian {
            Endian::Little => u64::from_le_bytes(arr),
            Endian::Big => u64::from_be_bytes(arr),
        })
    };
    let is_exec = |va: u64| -> bool {
        va != 0
            && layout
                .section(va)
                .is_some_and(|s| s.executable && layout.contains_file_address(s, va))
    };
    let is_ro_ptr = |va: u64| -> bool {
        va == 0
            || layout
                .section(va)
                .is_some_and(|s| !s.executable && layout.contains_file_address(s, va))
    };

    // Collect all data addresses referenced from .text via adrp+add / adr / lea
    let mut text_data_refs = BTreeSet::new();
    let mut arm64_pages: HashMap<String, u64> = HashMap::new();
    for row in rows {
        if layout.architecture == Architecture::Arm64 {
            let mut ops = row.operands.split(',').map(str::trim);
            let dst = ops.next().unwrap_or_default();
            let src = ops.next().unwrap_or_default();
            let third = ops.next().unwrap_or_default();
            match row.mnemonic.as_str() {
                "adrp" => {
                    if let Some(p) = row.data_target.or_else(|| immediate(src)) {
                        arm64_pages.insert(dst.to_owned(), p);
                    }
                }
                "adr" => {
                    if let Some(a) = row.data_target.or_else(|| immediate(src)) {
                        text_data_refs.insert(a);
                    }
                }
                "add" if !row.operands.contains("lsl") => {
                    if let Some(&page) = arm64_pages.get(src)
                        && let Some(off) = immediate(third)
                        && let Some(addr) = page.checked_add(off)
                    {
                        text_data_refs.insert(addr);
                    }
                }
                _ => {}
            }
        } else if let Some(addr) = row.data_target {
            text_data_refs.insert(addr);
        }
    }

    let mut found = BTreeSet::new();
    for &addr_point in &text_data_refs {
        let Some(vt_start) = addr_point.checked_sub(16) else {
            continue;
        };
        let Some(offset_to_top) = read_u64(vt_start).map(|v| v as i64) else {
            continue;
        };
        let Some(rtti_ptr) = read_u64(vt_start + 8) else {
            continue;
        };
        if !(-8192..=0).contains(&offset_to_top) || !is_ro_ptr(rtti_ptr) {
            continue;
        }
        let mut slots = Vec::new();
        for idx in 0..128u64 {
            let Some(slot_va) = read_u64(addr_point + idx * 8) else {
                break;
            };
            if !is_exec(slot_va) {
                break;
            }
            slots.push(slot_va);
        }
        if !slots.is_empty() {
            for va in slots {
                found.insert((va, VIRTUAL_FUNCTION_SOURCE));
            }
        }
    }
    found.into_iter().collect()
}

fn x86_arm64_stripped_entries(
    rows: &[Instruction],
    layout: &Layout,
    seeds: &BTreeMap<u64, (String, u64, &'static str)>,
    declared_ranges: &BTreeMap<u64, u64>,
) -> Vec<(u64, &'static str)> {
    if rows.len() < 2
        || !matches!(
            layout.architecture,
            Architecture::X86 | Architecture::X86_64 | Architecture::Arm64
        )
    {
        return Vec::new();
    }
    let is_in_declared = |addr: u64| -> bool {
        seeds.contains_key(&addr)
            || declared_ranges
                .range(..=addr)
                .next_back()
                .is_some_and(|(_, &end)| addr < end)
    };
    let is_exec_non_stub = |addr: u64| -> bool {
        layout.section(addr).is_some_and(|s| {
            s.executable
                && layout.contains_file_address(s, addr)
                && !s.name.contains("stubs")
                && !s.name.starts_with(".plt")
        })
    };
    let mut branch_targets = BTreeSet::new();
    for r in rows {
        if matches!(r.flow, Flow::Conditional | Flow::Jump)
            && let Some(t) = r.target
        {
            branch_targets.insert(t);
        }
    }
    let is_padding_or_term = |r: &Instruction| -> bool {
        matches!(r.flow, Flow::Return | Flow::Jump)
            || matches!(
                r.mnemonic.as_str(),
                "nop" | "int3" | "ud2" | "hlt" | "brk" | "udf"
            )
    };
    let is_clean_gap = |idx: usize| -> bool {
        if idx == 0 {
            return true;
        }
        let cur = &rows[idx];
        let prev = &rows[idx - 1];
        let prev_end = prev.address.saturating_add(u64::from(prev.size));
        if prev_end != cur.address {
            return true;
        }
        if layout.section(prev.address).map(|s| &s.name)
            != layout.section(cur.address).map(|s| &s.name)
        {
            return true;
        }
        is_padding_or_term(prev)
    };
    let is_prologue_at = |idx: usize| -> bool {
        let cur = &rows[idx];
        let next = rows
            .get(idx + 1)
            .filter(|n| cur.address.saturating_add(u64::from(cur.size)) == n.address);
        match layout.architecture {
            Architecture::X86_64 => {
                if cur.mnemonic == "endbr64" {
                    return true;
                }
                if cur.mnemonic == "push" {
                    let op = cur.operands.trim();
                    if op == "rbp"
                        && next.is_some_and(|n| {
                            n.mnemonic == "mov" && n.operands.replace(' ', "") == "rbp,rsp"
                        })
                    {
                        return true;
                    }
                    if matches!(op, "r12" | "r13" | "r14" | "r15" | "rbx")
                        && next.is_some_and(|n| {
                            n.mnemonic == "push"
                                || (n.mnemonic == "sub" && n.operands.starts_with("rsp"))
                        })
                    {
                        return true;
                    }
                }
                cur.mnemonic == "sub"
                    && cur.operands.starts_with("rsp,")
                    && idx > 0
                    && matches!(rows[idx - 1].mnemonic.as_str(), "nop" | "int3")
            }
            Architecture::X86 => {
                if cur.mnemonic == "endbr32" {
                    return true;
                }
                if cur.mnemonic == "push"
                    && cur.operands.trim() == "ebp"
                    && next.is_some_and(|n| {
                        n.mnemonic == "mov" && n.operands.replace(' ', "") == "ebp,esp"
                    })
                {
                    return true;
                }
                cur.mnemonic == "mov"
                    && cur.operands.replace(' ', "") == "edi,edi"
                    && next.is_some_and(|n| n.mnemonic == "push" && n.operands.trim() == "ebp")
            }
            Architecture::Arm64 => {
                if matches!(cur.mnemonic.as_str(), "pacibsp" | "paciasp" | "bti") {
                    return true;
                }
                if cur.mnemonic == "stp"
                    && (cur.operands.contains("x29, x30, [sp, #-")
                        || ((cur.operands.contains("x19,") || cur.operands.contains("x21,"))
                            && cur.operands.contains("]!")))
                {
                    return true;
                }
                cur.mnemonic == "sub"
                    && cur.operands.starts_with("sp, sp, #")
                    && next.is_some_and(|n| n.mnemonic == "stp" && n.operands.contains("x29, x30"))
            }
            _ => false,
        }
    };

    let is_pe = layout.format == "PE";
    let pe_leaf_enabled =
        is_pe && layout.architecture == Architecture::X86_64 && !layout.unwind_ends.is_empty();
    let declared_ends: BTreeSet<u64> = if pe_leaf_enabled {
        declared_ranges.values().copied().collect()
    } else {
        BTreeSet::new()
    };
    let is_x86_pad = |r: &Instruction| -> bool { matches!(r.mnemonic.as_str(), "nop" | "int3") };
    let is_x86_term = |r: &Instruction| -> bool {
        matches!(r.flow, Flow::Return | Flow::Jump) || matches!(r.mnemonic.as_str(), "ud2" | "hlt")
    };
    let is_pe_leaf_boundary = |idx: usize| -> bool {
        let cur = &rows[idx];
        if declared_ends.contains(&cur.address) {
            return true;
        }
        if idx == 0 || !is_x86_pad(&rows[idx - 1]) {
            return false;
        }
        let mut p = idx;
        while p > 0 {
            let prev = &rows[p - 1];
            let next_addr = rows[p].address;
            if prev.address.saturating_add(u64::from(prev.size)) != next_addr {
                return true;
            }
            if layout.section(prev.address).map(|s| &s.name)
                != layout.section(next_addr).map(|s| &s.name)
            {
                return true;
            }
            if !is_x86_pad(prev) {
                return is_x86_term(prev) || declared_ends.contains(&next_addr);
            }
            if declared_ends.contains(&prev.address) {
                return true;
            }
            p -= 1;
        }
        true
    };
    let is_bounded_leaf_body = |start_idx: usize| -> bool {
        let start_sec = layout.section(rows[start_idx].address).map(|s| &s.name);
        for step in 0..64usize {
            let Some(cur) = rows.get(start_idx + step) else {
                return false;
            };
            if step > 0 {
                let prev = &rows[start_idx + step - 1];
                if prev.address.saturating_add(u64::from(prev.size)) != cur.address
                    || layout.section(cur.address).map(|s| &s.name) != start_sec
                    || is_in_declared(cur.address)
                {
                    return false;
                }
            }
            if matches!(cur.mnemonic.as_str(), ".byte" | "int3")
                || (cur.mnemonic == "add" && cur.operands.replace(' ', "") == "[rax],al")
            {
                return false;
            }
            if matches!(cur.flow, Flow::Return | Flow::Jump) {
                return true;
            }
        }
        false
    };

    let mut found = BTreeMap::<u64, &'static str>::new();
    for (idx, row) in rows.iter().enumerate() {
        if !is_exec_non_stub(row.address) {
            continue;
        }
        let in_decl = is_in_declared(row.address);
        if !is_pe && in_decl {
            continue;
        }
        if !in_decl && !branch_targets.contains(&row.address) {
            if is_clean_gap(idx) && is_prologue_at(idx) {
                found.insert(row.address, "Prologue heuristic");
            } else if pe_leaf_enabled
                && row.address.is_multiple_of(16)
                && !matches!(
                    row.mnemonic.as_str(),
                    "nop" | "int3" | "ud2" | "hlt" | ".byte"
                )
                && !(row.mnemonic == "add" && row.operands.replace(' ', "") == "[rax],al")
                && is_pe_leaf_boundary(idx)
                && is_bounded_leaf_body(idx)
            {
                found.entry(row.address).or_insert("PE leaf gap heuristic");
            }
        }
        let src_ok = !is_pe || in_decl;
        if src_ok
            && row.flow == Flow::Jump
            && let Some(target) = row.target
            && target != row.address
            && is_exec_non_stub(target)
            && !is_in_declared(target)
            && let Ok(tidx) = rows.binary_search_by_key(&target, |r| r.address)
            && (is_clean_gap(tidx) || is_prologue_at(tidx))
        {
            let same_declared = declared_ranges
                .range(..=row.address)
                .next_back()
                .is_some_and(|(&start, &end)| row.address < end && target >= start && target < end);
            let same_enclosing_seed =
                seeds
                    .range(..=row.address)
                    .next_back()
                    .is_some_and(|(&start, _)| {
                        let next = seeds
                            .range((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded))
                            .next()
                            .map(|(&n, _)| n)
                            .unwrap_or(u64::MAX);
                        target >= start && target < next
                    });
            if !same_declared && !same_enclosing_seed {
                found.entry(target).or_insert("Tail-call target");
            }
        }
    }
    found.into_iter().collect()
}

fn c28x_stripped_entries(rows: &[Instruction], layout: &Layout) -> Vec<(u64, &'static str)> {
    if layout.architecture != Architecture::TiC28x || rows.len() < 2 {
        return Vec::new();
    }
    let branch_targets: BTreeSet<u64> = rows
        .iter()
        .filter(|r| matches!(r.flow, Flow::Conditional | Flow::Jump))
        .filter_map(|r| r.target)
        .collect();
    let mut found = Vec::new();
    for (idx, row) in rows.iter().enumerate() {
        let is_opener = matches!(
            row.mnemonic.as_str(),
            "eallow" | "asp" | "addb" | "subb" | "movw" | "spm" | "movl" | "mov32" | "movb"
        );
        if is_opener
            && !branch_targets.contains(&row.address)
            && layout
                .section(row.address)
                .is_some_and(|s| s.executable && s.contains_file_address(row.address))
            && crate::tricore_calls::is_clean_boundary(rows, layout, idx, &["nop"])
        {
            found.push((row.address, "TI C28x post-return entry"));
        }
    }
    found
}

fn apply_go_functions_to_layout(
    layout: &mut Layout,
    go_functions: &[(u64, String)],
    names: &mut BTreeMap<u64, String>,
) {
    if go_functions.is_empty() {
        return;
    }
    let mut existing_fn_addrs: HashSet<u64> = layout
        .symbols
        .iter()
        .filter(|sym| sym.kind == SymbolKind::Function)
        .filter_map(|sym| sym.address)
        .collect();
    for (va, go_name) in go_functions {
        if layout.section(*va).is_some_and(|s| s.executable) {
            layout.function_starts.push(*va);
            names.entry(*va).or_insert_with(|| go_name.clone());
            if existing_fn_addrs.insert(*va) {
                layout.symbols.push(Symbol {
                    name: go_name.clone(),
                    address: Some(*va),
                    size: 0,
                    kind: SymbolKind::Function,
                });
            }
        }
    }
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
}

fn cpp_virtual_references(_layout: &Layout, metadata: &RuntimeMetadata) -> Vec<Reference> {
    metadata
        .cpp_classes
        .iter()
        .flat_map(|class| &class.vtables)
        .flat_map(|table| {
            table.slots.iter().filter_map(|slot| {
                Some(Reference {
                    from: table.address_point.checked_add(slot.offset)?,
                    to: slot.target?,
                    kind: ReferenceKind::Data,
                })
            })
        })
        .take(65_536)
        .collect()
}

pub(crate) fn thumb_elf(layout: &Layout) -> bool {
    matches!(
        layout.format,
        "ELF"
            | zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT
            | "Raw"
            | "Raw binary"
            | "Intel HEX"
            | "Motorola S-Record"
            | "UF2"
    ) && layout.architecture == Architecture::Thumb
        && layout.bits == 32
}

pub(crate) fn has_thumb_code(layout: &Layout) -> bool {
    matches!(
        layout.format,
        "ELF"
            | zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT
            | "Raw"
            | "Raw binary"
            | "Intel HEX"
            | "Motorola S-Record"
            | "UF2"
    ) && layout.bits == 32
        && (layout.architecture == Architecture::Thumb
            || (layout.architecture == Architecture::Arm
                && layout
                    .mode_spans
                    .iter()
                    .any(|span| span.architecture == Architecture::Thumb)))
}

pub(crate) fn installed_vectors(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    if thumb_elf(layout) {
        cortex_m::installed_vectors(rows, layout, payload)
    } else {
        crate::embedded_vectors::references(rows, layout, payload)
    }
}

fn reachable_code_multi(instructions: &[Instruction], entries: &[u64]) -> Vec<bool> {
    // Raw mappings can contain inline data, so start at verified entries/vectors/prologues and follow decoded control flow.
    let mut reached = vec![false; instructions.len()];
    let mut pending: Vec<u64> = entries.to_vec();
    while let Some(mut address) = pending.pop() {
        let Ok(start) = instructions.binary_search_by_key(&address, |row| row.address) else {
            continue;
        };
        for (row, seen) in instructions[start..].iter().zip(&mut reached[start..]) {
            if *seen || row.address != address || row.mnemonic == ".byte" {
                break;
            }
            *seen = true;
            pending.extend(row.target);
            if matches!(row.flow, Flow::Return | Flow::Jump) {
                break;
            }
            address = address.saturating_add(u64::from(row.size));
        }
    }
    reached
}

pub(crate) fn arm_image_word(layout: &Layout, payload: &[u8], address: u64) -> Option<u32> {
    let section = layout.section(address)?;
    let offset = usize::try_from(address.checked_sub(section.address)?).ok()?;
    let word: [u8; 4] = section
        .bytes(payload)
        .get(offset..offset.checked_add(4)?)?
        .try_into()
        .ok()?;
    Some(match layout.endian {
        Endian::Little => u32::from_le_bytes(word),
        Endian::Big => u32::from_be_bytes(word),
    })
}

fn thumb_pointer_record(layout: &Layout, payload: &[u8], address: u64) -> bool {
    if !address.is_multiple_of(4) {
        return false;
    }
    let mut points_to_data = false;
    let mut first_callback = None;
    let mut distinct_callbacks = false;
    // Embedded read-only descriptors can share an executable section with
    // instructions. A run of backed data pointers and distinct Thumb-tagged
    // callbacks supplies evidence even when the ELF data symbols are stripped.
    for offset in (0..32_u64).step_by(4) {
        let Some(pointer) = address
            .checked_add(offset)
            .and_then(|field| arm_image_word(layout, payload, field))
            .map(u64::from)
        else {
            break;
        };
        let target = pointer & !1;
        let Some(section) = layout
            .section(target)
            .filter(|section| section.contains_file_address(target))
        else {
            break;
        };
        if pointer & 1 == 1
            && section.executable
            && layout.architecture_at(target) == Architecture::Thumb
        {
            distinct_callbacks |= *first_callback.get_or_insert(target) != target;
        } else if pointer != 0
            && pointer.is_multiple_of(4)
            && !section.writable
            && pointer != address
        {
            points_to_data = true;
        } else {
            break;
        }
        if points_to_data && distinct_callbacks {
            return true;
        }
    }
    false
}

/// Read the address loaded by a full-width ARM or Thumb PC-relative literal load.
fn arm_literal_data_pointer(
    instruction: &Instruction,
    pool: u64,
    layout: &Layout,
    payload: &[u8],
) -> Option<u64> {
    if !matches!(instruction.mnemonic.as_str(), "ldr" | "ldr.w" | "ldr.n")
        || instruction.flow != Flow::Linear
        || !pool.is_multiple_of(4)
        || !matches!(
            layout.architecture_at(instruction.address),
            Architecture::Arm | Architecture::Thumb
        )
    {
        return None;
    }
    let address = u64::from(arm_image_word(layout, payload, pool)?);
    let section = layout.section(address)?;
    if !section.contains_file_address(address) {
        return None;
    }
    // The load and the materialized pointer have separate xrefs.
    (!section.executable
        || (!section.writable
            && layout.architecture_at(instruction.address) == Architecture::Thumb
            && thumb_pointer_record(layout, payload, address)))
    .then_some(address)
}

pub(crate) fn collect_references(
    instructions: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    let mut references = Vec::new();
    let mut pages = HashMap::<&str, (u64, u64)>::new();
    let is_mips = matches!(
        layout.architecture,
        Architecture::Mips32 | Architecture::Mips64
    );
    let mips_mask = if layout.architecture == Architecture::Mips32 {
        0xFFFF_FFFFu64
    } else {
        u64::MAX
    };
    let mut mips_hi = HashMap::<&str, (u64, u64)>::new();
    let mut mips_clear_pending = false;
    for instruction in instructions {
        let address = instruction.address;
        if let Some(to) = instruction
            .target
            .filter(|&to| layout.section(to).is_some())
        {
            let kind = if instruction.flow == Flow::Call {
                ReferenceKind::Call
            } else {
                ReferenceKind::Branch
            };
            references.push(Reference {
                from: address,
                to,
                kind,
            });
        }
        if instruction.flow == Flow::Call
            && layout.architecture == Architecture::Wasm
            && instruction.mnemonic == "call_indirect"
            && let Some(wasm) = layout.wasm.as_deref()
        {
            let (type_idx, table_idx) = parse_wasm_call_indirect(&instruction.operands);
            for (_, cand_va) in wasm.call_indirect_candidates(table_idx, type_idx) {
                if layout.section(cand_va).is_some() {
                    references.push(Reference {
                        from: address,
                        to: cand_va,
                        kind: ReferenceKind::Call,
                    });
                }
            }
        }
        let mut data_target = instruction.data_target;
        if layout.architecture == Architecture::Arm64 {
            let mut operands = instruction.operands.split(',').map(str::trim);
            let destination = operands.next().unwrap_or_default();
            let source = operands.next().unwrap_or_default();
            if instruction.mnemonic == "adrp" {
                if let Some(page) = immediate(source) {
                    pages.insert(destination, (page, address));
                }
            } else {
                if instruction.mnemonic == "add"
                    && !instruction.operands.contains("lsl")
                    && let Some(&(page, origin)) = pages.get(source)
                    && address.saturating_sub(origin) <= 24
                {
                    data_target = operands
                        .next()
                        .and_then(immediate)
                        .and_then(|offset| page.checked_add(offset));
                }
                pages.remove(destination);
            }
        } else if is_mips {
            let mut operands = instruction.operands.split(',').map(str::trim);
            let dst = operands.next().unwrap_or_default();
            let op1 = operands.next().unwrap_or_default();
            let mnem = instruction.mnemonic.as_str();
            if mnem == "lui" {
                if let Some(imm16) = immediate(op1) {
                    let hi = if layout.architecture == Architecture::Mips64 {
                        i64::from(((imm16 & 0xFFFF) << 16) as i32) as u64
                    } else {
                        (imm16 & 0xFFFF) << 16
                    };
                    mips_hi.insert(dst, (hi, address));
                } else {
                    mips_hi.remove(dst);
                }
            } else {
                let is_store = matches!(
                    mnem,
                    "sb" | "sh"
                        | "swl"
                        | "sw"
                        | "swr"
                        | "sd"
                        | "sdl"
                        | "sdr"
                        | "sc"
                        | "scd"
                        | "swc1"
                        | "sdc1"
                );
                let is_load = matches!(
                    mnem,
                    "lb" | "lh"
                        | "lwl"
                        | "lw"
                        | "lbu"
                        | "lhu"
                        | "lwr"
                        | "lwu"
                        | "ld"
                        | "ldl"
                        | "ldr"
                        | "ll"
                        | "lld"
                        | "lwc1"
                        | "ldc1"
                );
                if matches!(mnem, "addiu" | "addi" | "daddiu") {
                    if let Some(&(hi, origin)) = mips_hi.get(op1)
                        && address.saturating_sub(origin) <= 64
                        && let Some(simm) = operands.next().and_then(signed_immediate)
                    {
                        data_target = Some(hi.wrapping_add(simm as u64) & mips_mask);
                    }
                } else if mnem == "ori" {
                    if let Some(&(hi, origin)) = mips_hi.get(op1)
                        && address.saturating_sub(origin) <= 64
                        && let Some(uimm) = operands.next().and_then(immediate)
                    {
                        data_target = Some((hi | (uimm & 0xFFFF)) & mips_mask);
                    }
                } else if (is_load || is_store)
                    && let Some((off_s, base_s)) =
                        op1.strip_suffix(')').and_then(|s| s.split_once('('))
                    && let Some(&(hi, origin)) = mips_hi.get(base_s.trim())
                    && address.saturating_sub(origin) <= 64
                {
                    let off_s = off_s.trim();
                    let simm = if off_s.is_empty() {
                        Some(0i64)
                    } else {
                        signed_immediate(off_s)
                    };
                    if let Some(simm) = simm {
                        data_target = Some(hi.wrapping_add(simm as u64) & mips_mask);
                    }
                }
                if !is_store
                    && instruction.flow == Flow::Linear
                    && !matches!(mnem, "nop" | "pref" | "cache")
                    && !dst.is_empty()
                {
                    mips_hi.remove(dst);
                }
            }
        }
        if let Some(to) = data_target.filter(|&to| layout.section(to).is_some()) {
            references.push(Reference {
                from: address,
                to,
                kind: ReferenceKind::Data,
            });
            if let Some(pointer) = arm_literal_data_pointer(instruction, to, layout, payload) {
                references.push(Reference {
                    from: address,
                    to: pointer,
                    kind: ReferenceKind::Data,
                });
            }
        }
        if is_mips {
            if mips_clear_pending {
                mips_hi.clear();
                mips_clear_pending = false;
            }
            if instruction.flow != Flow::Linear {
                if instruction.delay_slots() > 0 {
                    mips_clear_pending = true;
                } else {
                    mips_hi.clear();
                }
            }
        } else if instruction.flow != Flow::Linear {
            pages.clear();
        }
    }
    references.sort_unstable();
    references.dedup();
    references
}

fn parse_wasm_call_indirect(operands: &str) -> (u32, u32) {
    let mut tidx = 0u32;
    let mut table = 0u32;
    for part in operands.split(',') {
        let p = part.trim();
        if let Some(v) = p.strip_prefix("type=") {
            tidx = v.trim().parse::<u32>().unwrap_or(0);
        } else if let Some(v) = p.strip_prefix("table=") {
            table = v.trim().parse::<u32>().unwrap_or(0);
        }
    }
    (tidx, table)
}

fn finalize_wasm_section_insns(
    insns: &mut [Instruction],
    wasm: Option<&zeus_core::arch::WasmModuleInfo>,
) {
    let mut depth = 0usize;
    for insn in insns {
        match insn.mnemonic.as_str() {
            "block" | "loop" | "if" => depth = depth.saturating_add(1),
            "end" => {
                if depth > 0 {
                    depth -= 1;
                    insn.flow = Flow::Linear;
                } else {
                    insn.flow = Flow::Return;
                }
            }
            "call" => {
                if let Some(w) = wasm
                    && let Ok(fidx) = insn.operands.trim().parse::<u32>()
                {
                    insn.target = w.func_va(fidx);
                }
            }
            _ => {}
        }
    }
}

fn parse_operand_addr(insn: &Instruction) -> Option<u64> {
    if let Some(target) = insn.data_target {
        return Some(target);
    }
    let ops = insn.operands.as_str();
    if let (Some(l), Some(r)) = (ops.find('['), ops.rfind(']'))
        && l < r
    {
        let inner = ops[l + 1..r].trim();
        if let Some(addr) = immediate(inner) {
            return Some(addr);
        }
        if let Some(rest) = inner.strip_prefix("rip").map(str::trim) {
            if let Some(disp) = rest.strip_prefix('+').map(str::trim).and_then(immediate) {
                return insn
                    .address
                    .checked_add(u64::from(insn.size))
                    .and_then(|next| next.checked_add(disp));
            }
            if let Some(disp) = rest.strip_prefix('-').map(str::trim).and_then(immediate) {
                return insn
                    .address
                    .checked_add(u64::from(insn.size))
                    .and_then(|next| next.checked_sub(disp));
            }
        }
        if let Some((_, tail)) = inner.rsplit_once('+')
            && let Some(disp) = immediate(tail.trim())
            && disp >= 0x100
        {
            return Some(disp);
        }
    }
    ops.split(',')
        .next_back()
        .map(str::trim)
        .and_then(immediate)
}

/// Apple's AArch64 compiler emits compact relative jump tables with a byte or halfword
/// load followed by an address scaled in four-byte instruction units.
fn arm64_compact_switch(
    setup: &[Instruction],
    branch: &Instruction,
    layout: &Layout,
    payload: &[u8],
) -> Option<Vec<u64>> {
    fn address(setup: &[Instruction], register: &str, remaining: usize) -> Option<u64> {
        if remaining == 0 {
            return None;
        }
        for (i, row) in setup.iter().enumerate().rev() {
            if row.flow == Flow::Call {
                return None;
            }
            let operands = zeus_arch::decode::split_operands(&row.operands);
            if operands.first().copied() != Some(register) {
                continue;
            }
            return match (row.mnemonic.as_str(), operands.as_slice()) {
                ("adr" | "adrp", [_, _]) => row.data_target,
                ("add", [_, source, offset]) => {
                    address(&setup[..i], source, remaining - 1)?.checked_add(immediate(offset)?)
                }
                _ => None,
            };
        }
        None
    }
    let (load, add, is_signed_ext, shift_bits) = match setup {
        [_, load, add] if add.mnemonic == "add" => (load, add, false, 2u64),
        [prefix @ .., load, adr_or_add, add]
            if add.mnemonic == "add" && adr_or_add.mnemonic == "adr" =>
        {
            let _ = prefix;
            (load, add, false, 2u64)
        }
        [.., load, add] if add.mnemonic == "add" => (load, add, false, 2u64),
        _ => return None,
    };
    let (prefix, adr_opt): (&[Instruction], Option<&Instruction>) = match setup {
        [prefix @ .., load_i, adr_i, add_i]
            if std::ptr::eq(load_i, load)
                && std::ptr::eq(add_i, add)
                && adr_i.mnemonic == "adr" =>
        {
            (prefix, Some(adr_i))
        }
        [prefix @ .., load_i, add_i] if std::ptr::eq(load_i, load) && std::ptr::eq(add_i, add) => {
            (prefix, None)
        }
        _ => return None,
    };
    let _ = (is_signed_ext, shift_bits);
    let add_operands = zeus_arch::decode::split_operands(&add.operands);
    let [destination, label, displacement, shift] = add_operands.as_slice() else {
        return None;
    };
    if *destination != branch.operands.trim() {
        return None;
    }
    let shift_low = shift.trim().to_ascii_lowercase();
    let (signed_disp, shift_amt) = if let Some(rest) = shift_low.strip_prefix("lsl") {
        (false, immediate(rest)?)
    } else if let Some(rest) = shift_low.strip_prefix("sxtb") {
        (
            true,
            if rest.trim().is_empty() {
                0
            } else {
                immediate(rest)?
            },
        )
    } else if let Some(rest) = shift_low.strip_prefix("sxth") {
        (
            true,
            if rest.trim().is_empty() {
                0
            } else {
                immediate(rest)?
            },
        )
    } else if let Some(rest) = shift_low.strip_prefix("uxtb") {
        (
            false,
            if rest.trim().is_empty() {
                0
            } else {
                immediate(rest)?
            },
        )
    } else {
        let rest = shift_low.strip_prefix("uxth")?;
        (
            false,
            if rest.trim().is_empty() {
                0
            } else {
                immediate(rest)?
            },
        )
    };
    if shift_amt != 2 {
        return None;
    }
    let load_operands = zeus_arch::decode::split_operands(&load.operands);
    let [loaded, memory] = load_operands.as_slice() else {
        return None;
    };
    if loaded.strip_prefix('w')?
        != displacement
            .strip_prefix('x')
            .or_else(|| displacement.strip_prefix('w'))?
    {
        return None;
    }
    let memory = zeus_arch::decode::split_operands(memory.strip_prefix('[')?.strip_suffix(']')?);
    let (base, selector, width) = match (load.mnemonic.as_str(), memory.as_slice()) {
        ("ldrb", [base, selector]) => (*base, *selector, 1),
        ("ldrb", [base, selector, ext])
            if matches!(ext.trim().to_ascii_lowercase().as_str(), "uxtw" | "sxtw") =>
        {
            (*base, *selector, 1)
        }
        ("ldrh", [base, selector, shift]) if immediate(shift.strip_prefix("lsl")?)? == 1 => {
            (*base, *selector, 2)
        }
        _ => return None,
    };
    let mut sel_num = selector
        .strip_prefix('x')
        .or_else(|| selector.strip_prefix('w'))?
        .to_owned();
    let mut guard = None;
    for i in (0..prefix.len()).rev() {
        let row = &prefix[i];
        if matches!(
            row.mnemonic.as_str(),
            "b.hi" | "b.hs" | "b.ls" | "b.lo" | "b.cc" | "b.cs"
        ) && i > 0
            && prefix[i - 1].mnemonic == "cmp"
            && let Some((register, bound)) = prefix[i - 1].operands.split_once(',')
            && register
                .trim()
                .strip_prefix('w')
                .or_else(|| register.trim().strip_prefix('x'))
                == Some(sel_num.as_str())
            && let Some(bound) = immediate(bound)
        {
            let entries = if matches!(row.mnemonic.as_str(), "b.hi" | "b.ls") {
                bound.checked_add(1)?
            } else {
                bound
            };
            if (2..=512).contains(&entries) {
                guard = Some(entries);
                break;
            }
        }
        if matches!(
            row.mnemonic.as_str(),
            "mov" | "uxtw" | "sxtw" | "ubfx" | "and"
        ) {
            let ops = zeus_arch::decode::split_operands(&row.operands);
            if ops.len() >= 2
                && ops[0]
                    .strip_prefix('w')
                    .or_else(|| ops[0].strip_prefix('x'))
                    == Some(sel_num.as_str())
                && let Some(src_num) = ops[1]
                    .strip_prefix('w')
                    .or_else(|| ops[1].strip_prefix('x'))
            {
                sel_num = src_num.to_owned();
            }
        }
    }
    let guard = guard?;
    let table = address(prefix, base, 4)?;
    let code = if let Some(adr_i) = adr_opt
        && zeus_arch::decode::split_operands(&adr_i.operands)
            .first()
            .copied()
            == Some(label)
    {
        adr_i.data_target.or_else(|| address(prefix, label, 4))?
    } else {
        address(prefix, label, 4)?
    };
    let data_section = layout.section(table)?;
    if data_section.writable
        || !data_section.contains_file_address(table.checked_add(guard * width - 1)?)
    {
        return None;
    }
    let start = layout.file_offset(table)?.checked_sub(layout.slice.start)?;
    let end = start.checked_add(usize::try_from(guard * width).ok()?)?;
    payload
        .get(start..end)?
        .chunks_exact(width as usize)
        .map(|bytes| {
            let displacement: i64 = match bytes {
                [byte] => {
                    if signed_disp {
                        i64::from(*byte as i8)
                    } else {
                        i64::from(*byte)
                    }
                }
                &[a, b] => {
                    let raw = match layout.endian {
                        binary::Endian::Little => u16::from_le_bytes([a, b]),
                        binary::Endian::Big => u16::from_be_bytes([a, b]),
                    };
                    if signed_disp {
                        i64::from(raw as i16)
                    } else {
                        i64::from(raw)
                    }
                }
                _ => return None,
            };
            Some(code.wrapping_add_signed(displacement.wrapping_mul(4)))
        })
        .collect()
}

pub fn detect_x86_pic_thunk_reg(
    target: u64,
    layout: &Layout,
    payload: &[u8],
) -> Option<&'static str> {
    if layout.architecture != Architecture::X86 {
        return None;
    }
    let off = layout
        .file_offset(target)
        .and_then(|o| o.checked_sub(layout.slice.start))?;
    let bytes = payload.get(off..off + 4)?;
    // Exact 2-instruction thunk: `mov r32, dword ptr [esp]; ret` (`8b <modrm> 24 c3`).
    if bytes[0] != 0x8b || bytes[2] != 0x24 || bytes[3] != 0xc3 {
        return None;
    }
    let modrm = bytes[1];
    if (modrm & 0xc7) != 0x04 {
        return None;
    }
    match (modrm >> 3) & 7 {
        0 => Some("eax"),
        1 => Some("ecx"),
        2 => Some("edx"),
        3 => Some("ebx"),
        5 => Some("ebp"),
        6 => Some("esi"),
        7 => Some("edi"),
        _ => None, // reject esp (4)
    }
}

fn parse_signed_hex_or_dec(s: &str) -> Option<i64> {
    let t = s.trim();
    if let Some(neg) = t.strip_prefix('-') {
        immediate(neg).map(|v| -(v as i64))
    } else if let Some(pos) = t.strip_prefix('+') {
        immediate(pos).map(|v| v as i64)
    } else {
        immediate(t).map(|v| v as i64)
    }
}

/// Extract `(reg, disp)` when `insn` computes or loads from `[reg + ... +/- disp]`.
fn parse_x86_indexed_base_disp(
    insn: &Instruction,
    pic_bases: &BTreeMap<String, u64>,
) -> Option<(u64, i64)> {
    if insn.flow != Flow::Linear
        || !matches!(insn.mnemonic.as_str(), "mov" | "lea" | "movzx" | "movsx")
    {
        return None;
    }
    let l = insn.operands.find('[')?;
    let r = insn.operands.rfind(']')?;
    if l >= r {
        return None;
    }
    let inner = &insn.operands[l + 1..r];
    let mut base_val: Option<u64> = None;
    let mut disp: i64 = 0;
    let mut cur = String::new();
    let mut sign: i64 = 1;
    let flush = |tok: &mut String, sign: i64, base_val: &mut Option<u64>, disp: &mut i64| -> bool {
        let owned = tok.trim().to_owned();
        tok.clear();
        let t = owned.as_str();
        if t.is_empty() {
            return true;
        }
        if t.contains('*') {
            return true;
        }
        if let Some(&got) = pic_bases.get(t) {
            if sign < 0 {
                return false;
            }
            *base_val = Some(got);
            return true;
        }
        if let Some(v) = immediate(t) {
            *disp = disp.wrapping_add(sign.wrapping_mul(v as i64));
        }
        true
    };
    for ch in inner.chars() {
        match ch {
            '+' => {
                if !flush(&mut cur, sign, &mut base_val, &mut disp) {
                    return None;
                }
                sign = 1;
            }
            '-' => {
                if !flush(&mut cur, sign, &mut base_val, &mut disp) {
                    return None;
                }
                sign = -1;
            }
            _ => cur.push(ch),
        }
    }
    if !flush(&mut cur, sign, &mut base_val, &mut disp) {
        return None;
    }
    base_val.map(|g| (g, disp))
}

pub(crate) fn collect_x86_pic_bases(
    insns: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> BTreeMap<String, u64> {
    let mut bases = BTreeMap::new();
    if layout.architecture != Architecture::X86 {
        return bases;
    }
    let is_gp32 = |r: &str| matches!(r, "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp");
    for i in 0..insns.len() {
        let insn = &insns[i];
        if insn.flow != Flow::Call {
            continue;
        }
        let Some(target) = insn.target else {
            continue;
        };
        let next_pc = insn.address.wrapping_add(u64::from(insn.size));
        let (pic_reg, scan_from) =
            if let Some(reg) = detect_x86_pic_thunk_reg(target, layout, payload) {
                (reg, i + 1)
            } else if target == next_pc
                && let Some(next_insn) = insns.get(i + 1)
                && next_insn.mnemonic == "pop"
                && is_gp32(next_insn.operands.trim())
            {
                (next_insn.operands.trim(), i + 2)
            } else {
                continue;
            };
        let scan_end = (scan_from + 6).min(insns.len());
        for probe in &insns[scan_from..scan_end] {
            if matches!(probe.flow, Flow::Call | Flow::Jump | Flow::Return) {
                break;
            }
            if probe.mnemonic == "add"
                && let Some((dst, rhs)) = probe.operands.split_once(',')
                && dst.trim() == pic_reg
                && let Some(imm) = parse_signed_hex_or_dec(rhs)
            {
                let got = (next_pc as u32).wrapping_add(imm as u32) as u64;
                bases.insert(pic_reg.to_owned(), got);
                break;
            }
            if probe.mnemonic == "lea"
                && let Some((dst, rhs)) = probe.operands.split_once(',')
                && dst.trim() == pic_reg
                && let (Some(l), Some(r)) = (rhs.find('['), rhs.rfind(']'))
                && l < r
            {
                let inner = &rhs[l + 1..r];
                if let Some((b, off)) = inner.split_once('+')
                    && b.trim() == pic_reg
                    && let Some(imm) = parse_signed_hex_or_dec(off)
                {
                    let got = (next_pc as u32).wrapping_add(imm as u32) as u64;
                    bases.insert(pic_reg.to_owned(), got);
                    break;
                }
                if let Some((b, off)) = inner.split_once('-')
                    && b.trim() == pic_reg
                    && let Some(imm) = parse_signed_hex_or_dec(off)
                {
                    let got = (next_pc as u32).wrapping_sub(imm as u32) as u64;
                    bases.insert(pic_reg.to_owned(), got);
                    break;
                }
            }
        }
    }
    bases
}

pub(crate) fn hoisted_jump_table_base_regs(
    prior: &[Instruction],
    branch: &Instruction,
) -> Vec<String> {
    let mut regs = Vec::new();
    let is_gp = |r: &str| {
        matches!(
            r,
            "rax"
                | "rbx"
                | "rcx"
                | "rdx"
                | "rsi"
                | "rdi"
                | "r8"
                | "r9"
                | "r10"
                | "r11"
                | "r12"
                | "r13"
                | "r14"
                | "r15"
                | "eax"
                | "ebx"
                | "ecx"
                | "edx"
                | "esi"
                | "edi"
                | "ebp"
                | "sl"
                | "fp"
                | "ip"
        ) || r
            .strip_prefix(['x', 'w'])
            .and_then(|n| n.parse::<u8>().ok())
            .is_some_and(|n| n <= 30)
            || r.strip_prefix('r')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| n <= 12)
            || r.strip_prefix('s')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| n <= 11)
            || r.strip_prefix('a')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| n <= 7)
            || r.strip_prefix('t')
                .and_then(|n| n.parse::<u8>().ok())
                .is_some_and(|n| n <= 6)
    };
    let mut push_reg = |r: &str| {
        if is_gp(r) && !regs.iter().any(|existing| existing == r) {
            regs.push(r.to_owned());
        }
    };
    let tail_start = prior.len().saturating_sub(6);
    for insn in prior[tail_start..].iter().rev() {
        if matches!(
            insn.mnemonic.as_str(),
            "add" | "sh1add" | "sh2add" | "sh3add" | "add.uw"
        ) {
            let ops = zeus_arch::decode::split_operands(&insn.operands);
            for src in ops.iter().skip(1) {
                push_reg(src.trim());
            }
        }
        if let (Some(l), Some(r)) = (insn.operands.find('['), insn.operands.rfind(']'))
            && l < r
        {
            let inner = &insn.operands[l + 1..r];
            for term in inner.split(['+', '-']) {
                let t = term.trim();
                if !t.contains('*') {
                    push_reg(t);
                }
            }
        }
    }
    if let (Some(l), Some(r)) = (branch.operands.find('['), branch.operands.rfind(']'))
        && l < r
    {
        let inner = &branch.operands[l + 1..r];
        for term in inner.split(['+', '-', ',']) {
            let t = term.trim();
            if !t.contains('*') {
                push_reg(t);
            }
        }
    } else if !branch.operands.trim().is_empty() {
        let breg = branch.operands.trim();
        if !regs.iter().any(|existing| existing == breg) {
            regs.push(breg.to_owned());
        }
    }
    regs
}

pub(crate) fn parse_lea_reg_target(insn: &Instruction, base_regs: &[String]) -> Option<u64> {
    if insn.flow != Flow::Linear || insn.mnemonic != "lea" {
        return None;
    }
    let (dst, _) = insn.operands.split_once(',')?;
    let dst = dst.trim();
    if !base_regs.iter().any(|r| r == dst) {
        return None;
    }
    parse_operand_addr(insn)
}

pub(crate) fn resolve_indirect_jump_targets(
    history: &[Instruction],
    branch: &Instruction,
    layout: &Layout,
    payload: &[u8],
    is_valid_case_target: impl FnMut(u64) -> bool,
) -> Vec<u64> {
    resolve_indirect_jump_targets_with_extra(
        history,
        branch,
        layout,
        payload,
        &[],
        is_valid_case_target,
    )
}

pub(crate) fn resolve_indirect_jump_targets_with_extra(
    history: &[Instruction],
    branch: &Instruction,
    layout: &Layout,
    payload: &[u8],
    extra_tables: &[u64],
    is_valid_case_target: impl FnMut(u64) -> bool,
) -> Vec<u64> {
    let empty = BTreeMap::new();
    resolve_indirect_jump_targets_with_pic(
        history,
        branch,
        layout,
        payload,
        extra_tables,
        &empty,
        is_valid_case_target,
    )
}

pub(crate) fn resolve_indirect_jump_targets_with_pic(
    history: &[Instruction],
    branch: &Instruction,
    layout: &Layout,
    payload: &[u8],
    extra_tables: &[u64],
    extra_pic_bases: &BTreeMap<String, u64>,
    mut is_valid_case_target: impl FnMut(u64) -> bool,
) -> Vec<u64> {
    let arch = layout.architecture_at(branch.address);
    if arch == Architecture::Thumb && crate::thumb_table::is_dispatch(branch) {
        let refs: Vec<&Instruction> = history.iter().collect();
        if !crate::thumb_table::enters_after_compare(history, &refs, branch)
            && let Some((_, targets)) = crate::thumb_table::table(layout, payload, &refs, branch)
        {
            return targets;
        }
        if matches!(branch.mnemonic.as_str(), "tbb" | "tbh") {
            return Vec::new();
        }
    }
    if arch == Architecture::Arm64
        && let Some(targets) = arm64_compact_switch(history, branch, layout, payload)
        && targets.iter().copied().all(&mut is_valid_case_target)
    {
        return targets;
    }

    let ptr_bytes = if layout.bits >= 64 { 8 } else { 4 };
    let read_u32 = |off: usize| -> Option<u32> {
        let s: [u8; 4] = payload.get(off..off + 4)?.try_into().ok()?;
        Some(match layout.endian {
            binary::Endian::Little => u32::from_le_bytes(s),
            binary::Endian::Big => u32::from_be_bytes(s),
        })
    };
    let read_u64 = |off: usize| -> Option<u64> {
        let s: [u8; 8] = payload.get(off..off + 8)?.try_into().ok()?;
        Some(match layout.endian {
            binary::Endian::Little => u64::from_le_bytes(s),
            binary::Endian::Big => u64::from_be_bytes(s),
        })
    };

    let mut cmp_bound: Option<usize> = None;
    let mut sub_bound: Option<usize> = None;
    let mut last_bound_idx: Option<usize> = None;
    let mut table_candidates: Vec<u64> = extra_tables.to_vec();
    let mut adr_bases: Vec<u64> = Vec::new();
    let mut arm64_pages: HashMap<String, (u64, u64)> = HashMap::new();
    let mut rv_imms: HashMap<String, u64> = HashMap::new();
    let mut rv_pages: HashMap<String, (u64, u64)> = HashMap::new();
    let pic_bases = if arch == Architecture::X86 {
        let mut merged = extra_pic_bases.clone();
        for (reg, got) in collect_x86_pic_bases(history, layout, payload) {
            merged.insert(reg, got);
        }
        merged
    } else {
        BTreeMap::new()
    };

    for (hidx, prev) in history.iter().enumerate() {
        if matches!(prev.flow, Flow::Call | Flow::Jump | Flow::Return) {
            cmp_bound = None;
            sub_bound = None;
            last_bound_idx = None;
        }
        let is_cmp = prev.mnemonic == "cmp";
        let is_sub_branch = matches!(prev.mnemonic.as_str(), "sub" | "subs")
            && history
                .get(hidx + 1)
                .is_some_and(|n| n.flow == Flow::Conditional);
        if (is_cmp || is_sub_branch)
            && let Some(imm) = prev.operands.split(',').nth(1).and_then(immediate)
            && (1..=2047).contains(&imm)
        {
            let mut next_cond: Option<&str> = None;
            let look_end = (hidx + 5).min(history.len());
            for probe in &history[hidx + 1..look_end] {
                if probe.flow == Flow::Conditional {
                    next_cond = Some(probe.mnemonic.as_str());
                    break;
                }
                if matches!(probe.flow, Flow::Call | Flow::Jump | Flow::Return)
                    || probe.mnemonic == "cmp"
                {
                    break;
                }
            }
            let is_range_branch = matches!(
                next_cond,
                Some(
                    "ja" | "jnbe"
                        | "jae"
                        | "jnb"
                        | "jnc"
                        | "jb"
                        | "jnae"
                        | "jc"
                        | "jbe"
                        | "jna"
                        | "jg"
                        | "jnle"
                        | "jge"
                        | "jnl"
                        | "jl"
                        | "jnge"
                        | "jle"
                        | "jng"
                        | "b.hi"
                        | "b.hs"
                        | "b.cs"
                        | "b.lo"
                        | "b.cc"
                        | "b.ls"
                )
            );
            if is_range_branch {
                let entries = match next_cond {
                    Some(
                        "jae" | "jnb" | "jnc" | "jb" | "jnae" | "jc" | "b.hs" | "b.cs" | "b.lo"
                        | "b.cc",
                    ) => imm as usize,
                    _ => imm as usize + 1,
                };
                if is_cmp {
                    cmp_bound = Some(entries);
                } else {
                    sub_bound = Some(entries);
                }
                last_bound_idx = Some(hidx);
            }
        }
        if arch == Architecture::Arm64 {
            let mut ops = prev.operands.split(',').map(str::trim);
            let dst = ops.next().unwrap_or_default();
            let src = ops.next().unwrap_or_default();
            if prev.mnemonic == "adrp"
                && let Some(page) = immediate(src)
            {
                arm64_pages.insert(dst.to_owned(), (page, prev.address));
            } else if prev.mnemonic == "adr" {
                let target = prev.data_target.or_else(|| {
                    let s = src.trim_start_matches('#');
                    if let Some(neg) = s.strip_prefix('-') {
                        immediate(neg).map(|m| prev.address.wrapping_sub(m))
                    } else {
                        immediate(s).map(|m| prev.address.wrapping_add(m))
                    }
                });
                if let Some(addr) = target {
                    adr_bases.push(addr);
                }
            } else if prev.mnemonic == "add"
                && !prev.operands.contains("lsl")
                && let Some(&(page, origin)) = arm64_pages.get(src)
                && prev.address.saturating_sub(origin) <= 48
                && let Some(off) = ops.next().and_then(immediate)
                && let Some(addr) = page.checked_add(off)
                && layout.file_offset(addr).is_some()
            {
                table_candidates.push(addr);
            }
        }
        if matches!(
            layout.architecture_at(prev.address),
            Architecture::Arm | Architecture::Thumb
        ) && prev.flow == Flow::Linear
            && let Some(addr) = prev
                .data_target
                .filter(|&a| layout.file_offset(a).is_some())
        {
            table_candidates.push(addr);
            adr_bases.push(addr);
        }
        if arch == Architecture::X86
            && !pic_bases.is_empty()
            && let Some((got_base, disp)) = parse_x86_indexed_base_disp(prev, &pic_bases)
        {
            let table_va = (got_base as i64).wrapping_add(disp) as u32 as u64;
            if layout.file_offset(table_va).is_some() {
                table_candidates.push(table_va);
                if !adr_bases.contains(&got_base) {
                    adr_bases.push(got_base);
                }
            }
        }
        if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
            let ops = zeus_arch::decode::split_operands(&prev.operands);
            match (prev.mnemonic.as_str(), ops.as_slice()) {
                ("li" | "c.li", [dst, imm_s]) => {
                    if let Some(imm) = immediate(imm_s) {
                        rv_imms.insert((*dst).to_owned(), imm);
                    }
                }
                ("addi" | "c.addi", [dst, src, imm_s]) if *src == "zero" || *src == "x0" => {
                    if let Some(imm) = zeus_arch::decode::signed_immediate(imm_s) {
                        rv_imms.insert((*dst).to_owned(), imm as u64);
                    }
                }
                ("auipc", [dst, imm_s]) => {
                    let page = prev.data_target.or_else(|| {
                        zeus_arch::decode::signed_immediate(imm_s)
                            .map(|d| prev.address.wrapping_add_signed(d.wrapping_shl(12)))
                    });
                    if let Some(addr) = page {
                        rv_pages.insert((*dst).to_owned(), (addr, prev.address));
                    }
                }
                ("addi", [dst, src, imm_s]) => {
                    let resolved = prev.data_target.or_else(|| {
                        let &(page, origin) = rv_pages.get(*src)?;
                        if prev.address.saturating_sub(origin) > 48 {
                            return None;
                        }
                        let off = zeus_arch::decode::signed_immediate(imm_s)?;
                        Some(page.wrapping_add_signed(off))
                    });
                    if let Some(addr) = resolved
                        && layout.file_offset(addr).is_some()
                    {
                        table_candidates.push(addr);
                        if !adr_bases.contains(&addr) {
                            adr_bases.push(addr);
                        }
                        if *dst != *src {
                            rv_pages.insert((*dst).to_owned(), (addr, prev.address));
                        }
                    }
                }
                ("bltu" | "bgeu" | "bleu" | "bgtu", [lhs, rhs, _]) => {
                    let imm = rv_imms
                        .get(*lhs)
                        .copied()
                        .or_else(|| rv_imms.get(*rhs).copied());
                    if let Some(v) = imm
                        && (1..=2047).contains(&v)
                    {
                        let entries = match prev.mnemonic.as_str() {
                            "bltu" | "bgeu" => v as usize + 1,
                            "bleu" | "bgtu" => v as usize + 1,
                            _ => v as usize + 1,
                        };
                        cmp_bound = Some(entries);
                        last_bound_idx = Some(hidx);
                    }
                }
                _ => {}
            }
        }
        if prev.flow == Flow::Linear
            && let Some(addr) = parse_operand_addr(prev)
        {
            if layout.file_offset(addr).is_some() {
                table_candidates.push(addr);
            }
            if layout.format == "PE"
                && let Some(img_base) = layout.image_base
                && let Some(va) = img_base.checked_add(addr)
                && layout.file_offset(va).is_some()
            {
                table_candidates.push(va);
            }
        }
    }
    if let Some(addr) = parse_operand_addr(branch) {
        if layout.file_offset(addr).is_some() {
            table_candidates.push(addr);
        }
        if layout.format == "PE"
            && let Some(img_base) = layout.image_base
            && let Some(va) = img_base.checked_add(addr)
            && layout.file_offset(va).is_some()
        {
            table_candidates.push(va);
        }
    }

    let mut has_byte_table_load = false;
    let mut has_half_table_load = false;
    let mut has_word_table_load = false;
    let mut byte_table_candidates: Vec<u64> = Vec::new();
    let mut word_table_candidates: Vec<u64> = Vec::new();
    let push_pe_or_direct = |addr: u64, dst: &mut Vec<u64>| {
        if layout.file_offset(addr).is_some() {
            dst.push(addr);
        }
        if layout.format == "PE"
            && let Some(img_base) = layout.image_base
            && let Some(va) = img_base.checked_add(addr)
            && layout.file_offset(va).is_some()
        {
            dst.push(va);
        }
    };
    let table_load_start = last_bound_idx
        .map(|i| i + 1)
        .unwrap_or_else(|| history.len().saturating_sub(6));
    let is_rv = matches!(arch, Architecture::RiscV32 | Architecture::RiscV64);
    for prev in &history[table_load_start..] {
        let ops = prev.operands.as_str();
        if is_rv && prev.mnemonic == "lw" {
            has_word_table_load = true;
            continue;
        }
        let is_indexed_mem = ops.contains('[')
            && (ops.contains('+')
                || ops.contains('*')
                || ops.split('[').nth(1).is_some_and(|m| m.contains(',')));
        if !is_indexed_mem {
            continue;
        }
        if matches!(
            prev.mnemonic.as_str(),
            "ldrb" | "ldurb" | "ldrsb" | "ldursb"
        ) || (matches!(prev.mnemonic.as_str(), "movsx" | "movzx") && ops.contains("byte ptr"))
        {
            has_byte_table_load = true;
            if let Some(addr) = parse_operand_addr(prev) {
                push_pe_or_direct(addr, &mut byte_table_candidates);
            }
        }
        if matches!(
            prev.mnemonic.as_str(),
            "ldrh" | "ldrsh" | "ldurh" | "ldursh"
        ) || (matches!(prev.mnemonic.as_str(), "movsx" | "movzx") && ops.contains("word ptr"))
        {
            has_half_table_load = true;
        }
        if matches!(prev.mnemonic.as_str(), "ldrsw" | "movsxd")
            || (matches!(prev.mnemonic.as_str(), "movsx" | "movzx" | "mov" | "ldr")
                && ops.contains("dword ptr"))
        {
            has_word_table_load = true;
            if let Some(addr) = parse_operand_addr(prev) {
                push_pe_or_direct(addr, &mut word_table_candidates);
            }
        }
    }

    let bound = cmp_bound.or(sub_bound);
    if has_byte_table_load
        && has_word_table_load
        && !byte_table_candidates.is_empty()
        && !word_table_candidates.is_empty()
    {
        for &byte_tbl in byte_table_candidates.iter().rev() {
            let Some(byte_off) = layout
                .file_offset(byte_tbl)
                .and_then(|off| off.checked_sub(layout.slice.start))
            else {
                continue;
            };
            let bounded_max_idx = if let Some(entries) = bound.filter(|e| (2..=2048).contains(e)) {
                let Some(indices) = payload.get(byte_off..byte_off + entries) else {
                    continue;
                };
                let Some(&max_idx_u8) = indices.iter().max() else {
                    continue;
                };
                let max_idx = usize::from(max_idx_u8);
                if max_idx == 0 || max_idx >= entries {
                    continue;
                }
                Some(max_idx)
            } else {
                None
            };
            for &word_tbl in word_table_candidates.iter().rev() {
                let max_idx = if let Some(m) = bounded_max_idx {
                    m
                } else if byte_tbl > word_tbl && (byte_tbl - word_tbl).is_multiple_of(4) {
                    let max_slots = ((byte_tbl - word_tbl) / 4) as usize;
                    if !(2..=64).contains(&max_slots) {
                        continue;
                    }
                    let Some(head) = payload.get(byte_off..byte_off + 2) else {
                        continue;
                    };
                    if !head.iter().all(|&b| usize::from(b) < max_slots) {
                        continue;
                    }
                    max_slots - 1
                } else {
                    continue;
                };
                let Some(word_off) = layout
                    .file_offset(word_tbl)
                    .and_then(|off| off.checked_sub(layout.slice.start))
                else {
                    continue;
                };
                let mut rel_bases: Vec<u64> = adr_bases.iter().copied().rev().collect();
                if let Some(img_base) = layout.image_base.filter(|_| layout.format == "PE")
                    && !rel_bases.contains(&img_base)
                {
                    rel_bases.push(img_base);
                }
                if !rel_bases.contains(&word_tbl) {
                    rel_bases.push(word_tbl);
                }
                for rel_base in rel_bases {
                    let mut unique_targets = Vec::with_capacity(max_idx + 1);
                    let mut ok = true;
                    for j in 0..=max_idx {
                        let Some(raw) = read_u32(word_off + j * 4) else {
                            ok = false;
                            break;
                        };
                        let target = rel_base.wrapping_add(raw as i32 as i64 as u64);
                        if !is_valid_case_target(target) {
                            ok = false;
                            break;
                        }
                        unique_targets.push(target);
                    }
                    if ok && !unique_targets.is_empty() {
                        let mut deduped = Vec::with_capacity(unique_targets.len());
                        for t in unique_targets {
                            if !deduped.contains(&t) {
                                deduped.push(t);
                            }
                        }
                        return deduped;
                    }
                }
            }
        }
    }

    let max_entries = bound.unwrap_or(256).clamp(2, 2048);
    let min_entries = bound.unwrap_or(2);
    for table_addr in table_candidates.into_iter().rev() {
        let Some(base_off) = layout
            .file_offset(table_addr)
            .and_then(|off| off.checked_sub(layout.slice.start))
        else {
            continue;
        };

        let mut rel_bases: Vec<u64> = adr_bases.iter().copied().rev().collect();
        if let Some(img_base) = layout.image_base.filter(|_| layout.format == "PE")
            && !rel_bases.contains(&img_base)
        {
            rel_bases.push(img_base);
        }
        if !rel_bases.contains(&table_addr) {
            rel_bases.push(table_addr);
        }

        // Encoding 1: Pointer-sized absolute targets
        let mut abs_targets = Vec::new();
        for i in 0..max_entries {
            let off = base_off + i * ptr_bytes;
            let candidate = if ptr_bytes == 8 {
                read_u64(off)
            } else {
                read_u32(off).and_then(|v| {
                    if arch == Architecture::Thumb {
                        (v & 1 == 1).then_some(u64::from(v & !1))
                    } else {
                        Some(u64::from(v))
                    }
                })
            };
            if let Some(target) = candidate.filter(|&t| is_valid_case_target(t)) {
                abs_targets.push(target);
            } else {
                break;
            }
        }
        if abs_targets.len() >= min_entries {
            return abs_targets;
        }

        // Encoding 2: Signed 32-bit offsets relative to `adr` base, `image_base`, or `table_addr`
        if has_word_table_load || (!has_byte_table_load && !has_half_table_load) {
            for &rel_base in &rel_bases {
                let mut rel32_targets = Vec::new();
                for i in 0..max_entries {
                    let off = base_off + i * 4;
                    if let Some(raw) = read_u32(off) {
                        let mut target = rel_base.wrapping_add(raw as i32 as i64 as u64);
                        if ptr_bytes == 4 {
                            target &= 0xffff_ffff;
                        }
                        if is_valid_case_target(target) {
                            rel32_targets.push(target);
                            continue;
                        }
                    }
                    break;
                }
                if rel32_targets.len() >= min_entries {
                    return rel32_targets;
                }
            }
        }

        // Encoding 3: Signed 16-bit scaled offsets (* 4 relative to `rel_base`)
        if has_half_table_load || !has_byte_table_load {
            for &rel_base in &rel_bases {
                let mut rel16_targets = Vec::new();
                for i in 0..max_entries {
                    let off = base_off + i * 2;
                    let Some(pair) = payload.get(off..off + 2).and_then(|s| s.try_into().ok())
                    else {
                        break;
                    };
                    let signed = match layout.endian {
                        binary::Endian::Little => i16::from_le_bytes(pair),
                        binary::Endian::Big => i16::from_be_bytes(pair),
                    };
                    let target = rel_base.wrapping_add(i64::from(signed).wrapping_mul(4) as u64);
                    if is_valid_case_target(target) {
                        rel16_targets.push(target);
                    } else {
                        break;
                    }
                }
                if rel16_targets.len() >= min_entries {
                    return rel16_targets;
                }
            }
        }

        // Encoding 4: Unsigned u16 scaled *4 / signed unscaled i16 (only when ldrh/movzx word precedes branch)
        if has_half_table_load {
            for &rel_base in &rel_bases {
                let mut u16_targets = Vec::new();
                for i in 0..max_entries {
                    let off = base_off + i * 2;
                    let Some(pair) = payload.get(off..off + 2).and_then(|s| s.try_into().ok())
                    else {
                        break;
                    };
                    let val = match layout.endian {
                        binary::Endian::Little => u16::from_le_bytes(pair),
                        binary::Endian::Big => u16::from_be_bytes(pair),
                    };
                    let target = rel_base.wrapping_add(u64::from(val) * 4);
                    if is_valid_case_target(target) {
                        u16_targets.push(target);
                    } else {
                        break;
                    }
                }
                if u16_targets.len() >= min_entries {
                    return u16_targets;
                }
                let mut i16_unscaled_targets = Vec::new();
                for i in 0..max_entries {
                    let off = base_off + i * 2;
                    let Some(pair) = payload.get(off..off + 2).and_then(|s| s.try_into().ok())
                    else {
                        break;
                    };
                    let val = match layout.endian {
                        binary::Endian::Little => i16::from_le_bytes(pair),
                        binary::Endian::Big => i16::from_be_bytes(pair),
                    };
                    let target = rel_base.wrapping_add(i64::from(val) as u64);
                    if is_valid_case_target(target) {
                        i16_unscaled_targets.push(target);
                    } else {
                        break;
                    }
                }
                if i16_unscaled_targets.len() >= min_entries {
                    return i16_unscaled_targets;
                }
            }
        }
        if has_byte_table_load {
            for &rel_base in &rel_bases {
                let mut u8_targets = Vec::new();
                for i in 0..max_entries {
                    let Some(&val) = payload.get(base_off + i) else {
                        break;
                    };
                    let target = rel_base.wrapping_add(u64::from(val) * 4);
                    if is_valid_case_target(target) {
                        u8_targets.push(target);
                    } else {
                        break;
                    }
                }
                if u8_targets.len() >= min_entries {
                    return u8_targets;
                }
                for scale in [4i64, 1i64] {
                    let mut i8_targets = Vec::new();
                    for i in 0..max_entries {
                        let Some(&val) = payload.get(base_off + i) else {
                            break;
                        };
                        let target =
                            rel_base.wrapping_add(i64::from(val as i8).wrapping_mul(scale) as u64);
                        if is_valid_case_target(target) {
                            i8_targets.push(target);
                        } else {
                            break;
                        }
                    }
                    if i8_targets.len() >= min_entries {
                        return i8_targets;
                    }
                }
            }
        }
    }
    Vec::new()
}

pub(crate) fn discover_jump_tables(
    instructions: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    if layout.architecture == Architecture::Rh850 {
        return crate::rh850_table::references(instructions, layout, payload);
    }
    let mut jump_refs = if matches!(
        layout.architecture,
        Architecture::TriCore | Architecture::PowerPcVle
    ) || layout
        .mode_spans
        .iter()
        .any(|span| span.architecture == Architecture::PowerPcVle)
    {
        crate::automotive_table::references(instructions, layout, payload)
    } else {
        Vec::new()
    };
    let proven_dispatches: BTreeSet<_> = jump_refs.iter().map(|reference| reference.from).collect();

    for (idx, insn) in instructions.iter().enumerate() {
        if insn.flow != Flow::Jump
            || insn.target.is_some()
            || insn.operands.trim().is_empty()
            || proven_dispatches.contains(&insn.address)
        {
            continue;
        }
        let Some(jmp_sec) = layout.section(insn.address) else {
            continue;
        };
        let jmp_sec_end = jmp_sec.address.saturating_add(jmp_sec.file_size as u64);
        let window_start = idx.saturating_sub(48);
        let is_valid_case_target = |addr: u64| -> bool {
            addr >= jmp_sec.address
                && addr < jmp_sec_end
                && instructions
                    .binary_search_by_key(&addr, |row| row.address)
                    .is_ok()
        };
        let mut resolved = resolve_indirect_jump_targets(
            &instructions[window_start..idx],
            insn,
            layout,
            payload,
            is_valid_case_target,
        );
        if resolved.is_empty() && layout.architecture == Architecture::X86_64 {
            let base_regs = hoisted_jump_table_base_regs(&instructions[window_start..idx], insn);
            if !base_regs.is_empty() {
                let scan_start = idx.saturating_sub(4096);
                let mut extra_tables = Vec::new();
                for prev in &instructions[scan_start..window_start] {
                    if prev.address < jmp_sec.address || prev.address >= jmp_sec_end {
                        continue;
                    }
                    if let Some(addr) = parse_lea_reg_target(prev, &base_regs)
                        && layout.file_offset(addr).is_some()
                    {
                        extra_tables.push(addr);
                    }
                }
                if !extra_tables.is_empty() {
                    resolved = resolve_indirect_jump_targets_with_extra(
                        &instructions[window_start..idx],
                        insn,
                        layout,
                        payload,
                        &extra_tables,
                        is_valid_case_target,
                    );
                }
            }
        } else if resolved.is_empty() && layout.architecture == Architecture::X86 {
            let base_regs = hoisted_jump_table_base_regs(&instructions[window_start..idx], insn);
            if !base_regs.is_empty() {
                let scan_start = idx.saturating_sub(4096);
                let pic_bases =
                    collect_x86_pic_bases(&instructions[scan_start..window_start], layout, payload);
                let filtered: BTreeMap<String, u64> = pic_bases
                    .into_iter()
                    .filter(|(r, _)| base_regs.iter().any(|br| br == r))
                    .collect();
                if !filtered.is_empty() {
                    resolved = resolve_indirect_jump_targets_with_pic(
                        &instructions[window_start..idx],
                        insn,
                        layout,
                        payload,
                        &[],
                        &filtered,
                        is_valid_case_target,
                    );
                }
            }
        }
        for to in resolved {
            jump_refs.push(Reference {
                from: insn.address,
                to,
                kind: ReferenceKind::Branch,
            });
        }
    }
    jump_refs
}

fn collect_strings(
    layout: &Layout,
    data: &[u8],
    byte_budget: Option<usize>,
) -> (Vec<TextString>, bool) {
    let mut results = Vec::new();
    let limited = visit_strings(layout, data, byte_budget, |value| {
        results.push(value);
        Ok::<_, std::convert::Infallible>(results.len() < MAX_STRINGS)
    })
    .unwrap();
    results.sort_by_key(|string| string.address);
    (results, limited)
}

pub(crate) fn visit_strings<E>(
    layout: &Layout,
    data: &[u8],
    byte_budget: Option<usize>,
    mut visit: impl FnMut(TextString) -> Result<bool, E>,
) -> Result<bool, E> {
    let mut remaining = byte_budget.unwrap_or(usize::MAX);
    let mut limited = false;
    for section in layout
        .sections
        .iter()
        .filter(|s| !s.executable || layout.raw.is_some() || layout.elf_sectionless)
    {
        let full_section = section.bytes(data);
        let data = &full_section[..full_section.len().min(remaining)];
        remaining -= data.len();
        limited |= data.len() < full_section.len();
        for (width, label) in [(1, "ASCII"), (2, "UTF-16")] {
            for alignment in 0..width {
                let mut start = alignment;
                let mut chars = Vec::new();
                for (index, pair) in data
                    .get(alignment..)
                    .unwrap_or_default()
                    .chunks_exact(width)
                    .enumerate()
                {
                    let (value, high) = if width == 1 || layout.endian == binary::Endian::Little {
                        (pair[0], pair.get(1).copied().unwrap_or(0))
                    } else {
                        (pair[1], pair[0])
                    };
                    let offset = alignment + index * width;
                    if high == 0
                        && (value.is_ascii_graphic()
                            || matches!(value, b' ' | b'\n' | b'\r' | b'\t'))
                    {
                        if chars.is_empty() {
                            start = offset;
                        }
                        if chars.len() < 4096 {
                            chars.push(value);
                        }
                    } else {
                        if value == 0 && high == 0 && chars.len() >= DEFAULT_STRING_LENGTH {
                            let length = (offset - start) / width;
                            if !visit(TextString {
                                address: section.address + start as u64,
                                text: String::from_utf8_lossy(&chars).into_owned(),
                                length,
                                encoding: label,
                            })? {
                                return Ok(limited);
                            }
                        }
                        chars.clear();
                    }
                }
            }
        }
    }
    Ok(limited)
}

#[derive(Clone, Copy, Debug, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EdgeKind {
    Taken,
    Fallthrough,
    Jump,
}

pub struct GraphNode {
    pub address: u64,
    pub instructions: Range<usize>,
    pub rank: usize,
}

pub struct GraphEdge {
    pub from: usize,
    pub to: usize,
    pub kind: EdgeKind,
}

pub struct Graph {
    pub nodes: Vec<GraphNode>,
    pub edges: Vec<GraphEdge>,
}

impl Graph {
    /// Native instruction slices with fallthrough first in each block's successor list.
    pub fn native_blocks<'a>(
        &self,
        instructions: &'a [Instruction],
    ) -> Vec<(u64, &'a [Instruction], Vec<usize>)> {
        self.nodes
            .iter()
            .enumerate()
            .map(|(index, node)| {
                let first = self.edges.partition_point(|edge| edge.from < index);
                let edges = self.edges[first..]
                    .iter()
                    .take_while(|edge| edge.from == index);
                let mut successors: Vec<_> = edges
                    .clone()
                    .filter(|edge| matches!(edge.kind, EdgeKind::Fallthrough))
                    .map(|edge| edge.to)
                    .last()
                    .into_iter()
                    .collect();
                for edge in edges {
                    if !matches!(edge.kind, EdgeKind::Fallthrough) && !successors.contains(&edge.to)
                    {
                        successors.push(edge.to);
                    }
                }
                (
                    node.address,
                    &instructions[node.instructions.clone()],
                    successors,
                )
            })
            .collect()
    }

    pub fn build(analysis: &Analysis, function: &Function) -> Result<Self, &'static str> {
        Self::collect(analysis, function, 8_000, 600)
    }

    pub fn for_pseudocode(analysis: &Analysis, function: &Function) -> Result<Self, &'static str> {
        Self::collect(analysis, function, 24_000, 3_000)
    }

    fn collect(
        analysis: &Analysis,
        function: &Function,
        instruction_limit: usize,
        block_limit: usize,
    ) -> Result<Self, &'static str> {
        if analysis.is_body_capped(function.start) {
            return Err(
                "This function exceeds the decoding budget for this view. Use linear code to inspect it.",
            );
        }
        let mut range = analysis.instruction_range(function.start, function.end);
        if range.is_empty() {
            return Err("This function has no decoded instructions.");
        }
        if analysis.has_compact_instructions() {
            if range.len() > instruction_limit {
                if let Some(trimmed) = crate::compact::trim_to_reachable_compact(
                    &analysis.compact_instructions[range.clone()],
                    analysis.outgoing(function.start, function.end),
                    analysis.exception_entries(function),
                    instruction_limit,
                ) {
                    range.end = range.start + trimmed;
                } else {
                    return Err(
                        "This function exceeds the instruction limit for this view. Use linear code to inspect it.",
                    );
                }
            }
            let slice = &analysis.compact_instructions[range.clone()];
            if slice[0].address != function.start {
                return Err("The function entry has not been decoded.");
            }
            return crate::compact::graph_from_compact_with_entries(
                slice,
                analysis.outgoing(function.start, function.end),
                range.start,
                block_limit,
                analysis.exception_entries(function),
            );
        }
        if range.len() > instruction_limit {
            if let Some(trimmed) = trim_to_reachable_span(
                &analysis.instructions[range.clone()],
                analysis.outgoing(function.start, function.end),
                analysis.exception_entries(function),
                instruction_limit,
            ) {
                range.end = range.start + trimmed;
            } else {
                return Err(
                    "This function exceeds the instruction limit for this view. Use linear code to inspect it.",
                );
            }
        }
        let instructions = &analysis.instructions[range.clone()];
        if instructions[0].address != function.start {
            return Err("The function entry has not been decoded.");
        }
        Self::from_rows_with_entries(
            instructions,
            analysis.outgoing(function.start, function.end),
            range.start,
            block_limit,
            analysis.exception_entries(function),
        )
    }

    pub fn from_rows(
        instructions: &[Instruction],
        references: &[Reference],
        base_index: usize,
        block_limit: usize,
    ) -> Result<Self, &'static str> {
        Self::from_rows_with_entries(instructions, references, base_index, block_limit, [])
    }

    fn from_rows_with_entries(
        instructions: &[Instruction],
        references: &[Reference],
        base_index: usize,
        block_limit: usize,
        entries: impl IntoIterator<Item = u64>,
    ) -> Result<Self, &'static str> {
        let Some(first) = instructions.first() else {
            return Err("This function has no decoded instructions.");
        };
        Self::from_rows_with_entries_at(
            instructions,
            references,
            base_index,
            block_limit,
            first.address,
            entries,
        )
    }

    fn from_rows_with_entries_at(
        instructions: &[Instruction],
        references: &[Reference],
        base_index: usize,
        block_limit: usize,
        entry_address: u64,
        entries: impl IntoIterator<Item = u64>,
    ) -> Result<Self, &'static str> {
        Self::from_rows_with_entries_at_with_noreturn(
            instructions,
            references,
            base_index,
            block_limit,
            entry_address,
            entries,
            None,
        )
    }

    fn from_rows_with_entries_at_with_noreturn(
        instructions: &[Instruction],
        references: &[Reference],
        base_index: usize,
        block_limit: usize,
        entry_address: u64,
        entries: impl IntoIterator<Item = u64>,
        noreturn: Option<&BTreeSet<u64>>,
    ) -> Result<Self, &'static str> {
        if instructions.is_empty() {
            return Err("This function has no decoded instructions.");
        }
        let outgoing = |address| {
            let first = references.partition_point(|reference| reference.from < address);
            references[first..]
                .iter()
                .take_while(move |reference| reference.from == address)
        };
        let locations: BTreeSet<_> = instructions
            .iter()
            .map(|instruction| instruction.address)
            .collect();
        if !locations.contains(&entry_address) {
            return Err("The function entry has not been decoded.");
        }
        let mut starts = BTreeSet::from([entry_address]);
        starts.extend(
            entries
                .into_iter()
                .filter(|entry| locations.contains(entry)),
        );
        let mut index = 0;
        let mut pkt_has_term = false;
        while index < instructions.len() {
            let instruction = &instructions[index];
            if matches!(instruction.flow, Flow::Conditional | Flow::Jump) {
                if let Some(target) = instruction
                    .target
                    .filter(|target| locations.contains(target))
                {
                    starts.insert(target);
                } else if instruction.flow == Flow::Jump && instruction.target.is_none() {
                    for reference in outgoing(instruction.address) {
                        if reference.kind == ReferenceKind::Branch
                            && locations.contains(&reference.to)
                        {
                            starts.insert(reference.to);
                        }
                    }
                }
            }
            if matches!(instruction.mnemonic.as_str(), "loop0" | "loop1")
                && let Some(target) = instruction
                    .data_target
                    .filter(|target| locations.contains(target))
            {
                starts.insert(target);
            }
            if instruction.delay_slots() == 1
                && matches!(
                    instruction.flow,
                    Flow::Conditional | Flow::Jump | Flow::Return
                )
                && let Some(slot) = instructions.get(index + 1)
                && instruction
                    .address
                    .saturating_add(u64::from(instruction.size))
                    == slot.address
            {
                if let Some(after) = instructions.get(index + 2) {
                    starts.insert(after.address);
                }
                pkt_has_term = false;
                index += 2;
                continue;
            }
            let in_vliw_packet = instruction.packet_flags != 0
                && (instruction.packet_flags & zeus_arch::decode::PKT_END) == 0;
            let is_noreturn_call = |ins: &Instruction| {
                ins.flow == Flow::Call
                    && ins
                        .target
                        .is_some_and(|t| noreturn.is_some_and(|set| set.contains(&t)))
            };
            let row_term = matches!(
                instruction.flow,
                Flow::Conditional | Flow::Jump | Flow::Return
            ) || is_noreturn_call(instruction)
                || instruction.operands.contains(":endloop0")
                || instruction.operands.contains(":endloop1")
                || (instruction.packet_flags
                    & (zeus_arch::decode::PKT_ENDLOOP0 | zeus_arch::decode::PKT_ENDLOOP1))
                    != 0;
            if in_vliw_packet {
                pkt_has_term |= row_term;
                if let Some(next) = instructions.get(index + 1)
                    && instruction
                        .address
                        .saturating_add(u64::from(instruction.size))
                        != next.address
                {
                    starts.insert(next.address);
                    pkt_has_term = false;
                }
            } else {
                let any_term = pkt_has_term || row_term;
                pkt_has_term = false;
                if let Some(next) = instructions.get(index + 1)
                    && (any_term
                        || instruction
                            .address
                            .saturating_add(u64::from(instruction.size))
                            != next.address)
                {
                    starts.insert(next.address);
                }
            }
            index += 1;
        }
        if starts.len() > block_limit {
            return Err(
                "This function exceeds the block limit for this view. Use linear code to inspect it.",
            );
        }
        let mut starts = starts.into_iter().peekable();
        let mut nodes = Vec::new();
        while let Some(address) = starts.next() {
            let first = instructions.partition_point(|row| row.address < address);
            let end = starts.peek().map_or(instructions.len(), |end| {
                instructions.partition_point(|row| row.address < *end)
            });
            nodes.push(GraphNode {
                address,
                instructions: base_index + first..base_index + end,
                rank: usize::MAX,
            });
        }
        if let Some(entry_node) = nodes.iter().position(|node| node.address == entry_address)
            && entry_node != 0
        {
            nodes.swap(0, entry_node);
        }
        let by_start: BTreeMap<_, _> = nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (node.address, index))
            .collect();
        let mut edges = Vec::new();
        for (index, node) in nodes.iter().enumerate() {
            let start_idx = node.instructions.start - base_index;
            let end_idx = node.instructions.end - 1 - base_index;
            let last_row = &instructions[end_idx];
            if last_row.packet_flags != 0 {
                // Evaluate VLIW packet control flow across the final packet in this block.
                let mut pkt_start = end_idx;
                while pkt_start > start_idx
                    && (instructions[pkt_start].packet_flags & zeus_arch::decode::PKT_START) == 0
                {
                    pkt_start -= 1;
                }
                let mut has_uncond_term = false;
                for row in &instructions[pkt_start..=end_idx] {
                    if matches!(row.flow, Flow::Jump | Flow::Return) {
                        has_uncond_term = true;
                    }
                    if matches!(row.flow, Flow::Conditional | Flow::Jump) {
                        if let Some(to) = row
                            .target
                            .and_then(|address| by_start.get(&address).copied())
                        {
                            let kind = if row.flow == Flow::Conditional {
                                EdgeKind::Taken
                            } else {
                                EdgeKind::Jump
                            };
                            edges.push(GraphEdge {
                                from: index,
                                to,
                                kind,
                            });
                        } else if row.flow == Flow::Jump && row.target.is_none() {
                            let mut seen_targets = BTreeSet::new();
                            for reference in outgoing(row.address) {
                                if reference.kind == ReferenceKind::Branch
                                    && let Some(&to) = by_start.get(&reference.to)
                                    && seen_targets.insert(to)
                                {
                                    edges.push(GraphEdge {
                                        from: index,
                                        to,
                                        kind: EdgeKind::Jump,
                                    });
                                }
                            }
                        }
                    }
                }
                if !has_uncond_term
                    && let Some(&next_idx) =
                        by_start.get(&last_row.address.saturating_add(u64::from(last_row.size)))
                {
                    edges.push(GraphEdge {
                        from: index,
                        to: next_idx,
                        kind: EdgeKind::Fallthrough,
                    });
                }
                if last_row.operands.contains(":endloop0")
                    || last_row.operands.contains(":endloop1")
                    || (last_row.packet_flags
                        & (zeus_arch::decode::PKT_ENDLOOP0 | zeus_arch::decode::PKT_ENDLOOP1))
                        != 0
                {
                    let want_loop1 = last_row.operands.contains(":endloop1")
                        || (last_row.packet_flags & zeus_arch::decode::PKT_ENDLOOP1) != 0;
                    if let Some(loop_tgt) = instructions[..=end_idx]
                        .iter()
                        .rev()
                        .find(|ins| ins.mnemonic == if want_loop1 { "loop1" } else { "loop0" })
                        .and_then(|ins| ins.data_target)
                        .and_then(|addr| by_start.get(&addr).copied())
                    {
                        edges.push(GraphEdge {
                            from: index,
                            to: loop_tgt,
                            kind: EdgeKind::Taken,
                        });
                    }
                }
                continue;
            }
            let branch_row = if node.instructions.len() >= 2 {
                let prev = &instructions[end_idx - 1];
                if prev.delay_slots() == 1
                    && matches!(prev.flow, Flow::Conditional | Flow::Jump | Flow::Return)
                {
                    prev
                } else {
                    last_row
                }
            } else {
                last_row
            };
            if matches!(branch_row.flow, Flow::Conditional | Flow::Jump) {
                if let Some(to) = branch_row
                    .target
                    .and_then(|address| by_start.get(&address).copied())
                {
                    let kind = if branch_row.flow == Flow::Conditional {
                        EdgeKind::Taken
                    } else {
                        EdgeKind::Jump
                    };
                    edges.push(GraphEdge {
                        from: index,
                        to,
                        kind,
                    });
                } else if branch_row.flow == Flow::Jump && branch_row.target.is_none() {
                    let mut seen_targets = BTreeSet::new();
                    for reference in outgoing(branch_row.address) {
                        if reference.kind == ReferenceKind::Branch
                            && let Some(&to) = by_start.get(&reference.to)
                            && seen_targets.insert(to)
                        {
                            edges.push(GraphEdge {
                                from: index,
                                to,
                                kind: EdgeKind::Jump,
                            });
                        }
                    }
                }
            }
            let is_noreturn_branch = branch_row.flow == Flow::Call
                && branch_row
                    .target
                    .is_some_and(|t| noreturn.is_some_and(|set| set.contains(&t)));
            if !matches!(branch_row.flow, Flow::Jump | Flow::Return)
                && !is_noreturn_branch
                && let Some(&next_idx) =
                    by_start.get(&last_row.address.saturating_add(u64::from(last_row.size)))
            {
                edges.push(GraphEdge {
                    from: index,
                    to: next_idx,
                    kind: EdgeKind::Fallthrough,
                });
            }
            if branch_row.operands.contains(":endloop0")
                || branch_row.operands.contains(":endloop1")
            {
                let want_loop1 = branch_row.operands.contains(":endloop1");
                if let Some(loop_tgt) = instructions[..=end_idx]
                    .iter()
                    .rev()
                    .find(|ins| ins.mnemonic == if want_loop1 { "loop1" } else { "loop0" })
                    .and_then(|ins| ins.data_target)
                    .and_then(|addr| by_start.get(&addr).copied())
                {
                    edges.push(GraphEdge {
                        from: index,
                        to: loop_tgt,
                        kind: EdgeKind::Taken,
                    });
                }
            }
        }
        nodes[0].rank = 0;
        let mut pending = VecDeque::from([0]);
        while let Some(node) = pending.pop_front() {
            let rank = nodes[node].rank + 1;
            let first = edges.partition_point(|edge| edge.from < node);
            for edge in edges[first..].iter().take_while(|edge| edge.from == node) {
                if nodes[edge.to].rank == usize::MAX {
                    nodes[edge.to].rank = rank;
                    pending.push_back(edge.to);
                }
            }
        }
        let mut orphan_rank = nodes
            .iter()
            .map(|node| node.rank)
            .filter(|&rank| rank != usize::MAX)
            .max()
            .unwrap_or(0)
            + 1;
        for node in &mut nodes {
            if node.rank == usize::MAX {
                node.rank = orphan_rank;
                orphan_rank += 1;
            }
        }
        Ok(Self { nodes, edges })
    }
}

struct PreparedMetadata {
    names: BTreeMap<u64, String>,
    demangled_names: BTreeMap<u64, String>,
    noreturn_functions: BTreeSet<u64>,
    metadata: metadata::RuntimeMetadata,
    cpp_virtual_references: Vec<Reference>,
}

fn prepare_symbols_and_metadata(
    bytes: &ByteSource,
    layout: &mut Layout,
    skip_metadata: bool,
) -> PreparedMetadata {
    let mut names = BTreeMap::new();
    let mut demangled_names = BTreeMap::new();
    let mut noreturn_functions = BTreeSet::new();
    for symbol in &layout.symbols {
        if let Some(address) = symbol.address {
            names.entry(address).or_insert_with(|| symbol.name.clone());
            if let Some(pretty) = demangle::demangle(&symbol.name) {
                demangled_names.entry(address).or_insert(pretty);
            }
            if is_noreturn_symbol(&symbol.name) {
                noreturn_functions.insert(address);
            }
        }
    }

    let metadata = if skip_metadata {
        metadata::RuntimeMetadata::default()
    } else {
        metadata::extract_runtime_metadata(bytes, layout)
    };
    for cls in &metadata.objc_classes {
        for (method, imp) in &cls.methods {
            if let Some(va) = imp
                && layout.section(*va).is_some_and(|s| s.executable)
            {
                layout.function_starts.push(*va);
                names
                    .entry(*va)
                    .or_insert_with(|| format!("-[{} {method}]", cls.name));
            }
        }
    }
    apply_go_functions_to_layout(layout, &metadata.go_functions, &mut names);
    for class in &metadata.cpp_classes {
        names
            .entry(class.type_info)
            .or_insert_with(|| format!("typeinfo for {}", class.name));
        for vt in &class.vtables {
            let vt_label = match class.abi {
                metadata::CppAbi::Msvc => format!("{}::`vftable'", class.name),
                metadata::CppAbi::Itanium => format!("vtable for {}", class.name),
            };
            names.entry(vt.address_point).or_insert(vt_label);
            for slot in &vt.slots {
                if let Some(target) = slot.target
                    && layout.section(target).is_some_and(|s| s.executable)
                {
                    layout.function_starts.push(target);
                    if let Some(sym) = &slot.symbol {
                        names.entry(target).or_insert_with(|| sym.clone());
                    }
                }
            }
        }
    }
    for blk in &metadata.objc_blocks {
        if let Some(va) = blk.invoke_address
            && layout.section(va).is_some_and(|s| s.executable)
        {
            layout.function_starts.push(va);
            names
                .entry(va)
                .or_insert_with(|| format!("__block_invoke_0x{:X}", blk.literal_address));
        }
    }
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
    let cpp_virtual_references = cpp_virtual_references(layout, &metadata);
    PreparedMetadata {
        names,
        demangled_names,
        noreturn_functions,
        metadata,
        cpp_virtual_references,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        analysis::{EdgeKind, ReferenceKind},
        demand::CODE_WINDOWS,
    };
    use zeus_core::arch::RawOptions;

    #[test]
    fn sample_links_instructions_functions_strings_and_file_bytes() {
        let bytes = Arc::from(include_bytes!("../../../demo/signal-survey").as_slice());
        let analysis = Analysis::analyze(bytes, None, None).unwrap();
        assert_eq!(analysis.layout.format, "Mach-O");
        assert_eq!(analysis.layout.architecture, Architecture::Arm64);
        assert!(analysis.layout.entry.is_some());
        let start = analysis.by_name("_summarize_readings").unwrap();
        let normalize = analysis.by_name("_normalize_sample").unwrap();
        let function = analysis.function(start).unwrap();
        let offset = analysis.layout.file_offset(start).unwrap();
        assert_eq!(analysis.layout.address_at(offset), Some(start));
        assert_eq!(
            analysis.bytes_at(start, 4),
            &analysis.bytes[offset..offset + 4]
        );
        let call = analysis
            .outgoing(start, function.end)
            .iter()
            .find(|reference| reference.kind == ReferenceKind::Call && reference.to == normalize)
            .unwrap();
        assert!(analysis.incoming(normalize).contains(call));
        let graph = Graph::build(&analysis, function).unwrap();
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| matches!(edge.kind, EdgeKind::Taken))
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| matches!(edge.kind, EdgeKind::Taken)
                    && graph.nodes[edge.to].address <= graph.nodes[edge.from].address)
        );
        assert!(
            graph
                .edges
                .iter()
                .any(|edge| matches!(edge.kind, EdgeKind::Fallthrough))
        );
        let string = analysis
            .strings
            .iter()
            .find(|string| string.text == "Strong signal")
            .unwrap();
        assert!(
            analysis
                .incoming(string.address)
                .iter()
                .any(|reference| reference.kind == ReferenceKind::Data)
        );
        assert!(
            analysis
                .strings
                .iter()
                .any(|string| string.text.contains("Signal survey:"))
        );
        assert!(
            analysis
                .layout
                .symbols
                .iter()
                .any(|symbol| symbol.name == "_printf" && symbol.address.is_some())
        );
    }

    #[test]
    fn sample_call_path_follows_calls_in_order() {
        let bytes = Arc::from(include_bytes!("../../../demo/signal-survey").as_slice());
        let analysis = Analysis::analyze(bytes, None, None).unwrap();
        let function = |name| analysis.function(analysis.by_name(name).unwrap()).unwrap();
        let main = function("_main");
        let report = function("_print_report");
        let summarize = function("_summarize_readings");
        let normalize = function("_normalize_sample");

        let calls = analysis.shortest_call_path(main, normalize).unwrap();
        assert_eq!(calls.len(), 3);
        for (call, (caller, callee)) in
            calls
                .iter()
                .zip([(main, report), (report, summarize), (summarize, normalize)])
        {
            assert_eq!(call.to, callee.start);
            assert_eq!(call.kind, ReferenceKind::Call);
            assert!(analysis.outgoing(caller.start, caller.end).contains(call));
        }
        assert!(analysis.shortest_call_path(normalize, main).is_none());
        assert_eq!(analysis.shortest_call_path(main, main), Some(vec![]));
    }

    #[test]
    fn raw_x86_preserves_address_base_and_direct_jump() {
        let bytes = Arc::from([0x75_u8, 0x02, 0x90, 0xc3, 0xc3]);
        let analysis = Analysis::analyze(
            bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        assert_eq!(analysis.layout.file_offset(0x4004), Some(4));
        assert_eq!(analysis.instructions[0].target, Some(0x4004));
        assert_eq!(analysis.instructions[0].flow, Flow::Conditional);
        assert_eq!(analysis.instructions[2].flow, Flow::Return);
        assert_eq!(analysis.incoming(0x4004)[0].from, 0x4000);
    }

    #[test]
    fn demand_index_reloads_evicted_functions_and_preserves_explicit_edits() {
        let base = 0x1000;
        let body = [0x31, 0xc0, 0xeb, 0x03, 0xcc, 0xcc, 0xcc, 0xc3];
        let mut bytes = vec![0u8; LARGE_CODE_BYTES + 32];
        let starts: Vec<_> = (0..STARTUP_FUNCTIONS + CODE_WINDOWS + 2)
            .map(|index| {
                let offset = index * 16;
                bytes[offset..offset + body.len()].copy_from_slice(&body);
                base + offset as u64
            })
            .collect();
        let mut layout = binary::parse(
            &bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base,
                endian: None,
            }),
        )
        .unwrap();
        layout.function_starts.clone_from(&starts);
        let mut analysis = Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {});

        assert!(analysis.is_on_demand());
        assert_eq!(analysis.functions.len(), starts.len());
        assert_eq!(analysis.instructions.len(), STARTUP_FUNCTIONS * 3);
        assert!(analysis.define_data(base, 2));
        let first_deferred = starts[STARTUP_FUNCTIONS];
        assert!(analysis.instruction_index(first_deferred).is_none());
        for &start in &starts[STARTUP_FUNCTIONS..] {
            assert!(analysis.ensure_function_decoded(start));
        }
        assert!(analysis.instruction_index(first_deferred).is_none());
        assert!(analysis.instructions.len() <= CODE_WINDOWS * 3 + 1);
        assert_eq!(
            analysis.instructions[analysis.instruction_index(base).unwrap()].mnemonic,
            "dw"
        );

        let index = analysis
            .demand
            .as_ref()
            .unwrap()
            .code_index
            .get()
            .unwrap()
            .as_ref()
            .unwrap();
        let limit = starts[STARTUP_FUNCTIONS + 1];
        assert!(index.read_body(first_deferred, limit).unwrap().is_some());
        assert!(analysis.ensure_function_decoded(first_deferred));
        let function = analysis.function(first_deferred).unwrap();
        assert_eq!(function.end, first_deferred + body.len() as u64);
        assert_eq!(Graph::build(&analysis, function).unwrap().nodes.len(), 2);
        assert!(analysis.instruction_index(first_deferred + 4).is_none());
    }

    #[test]
    fn thumb_literal_load_references_both_the_pool_and_the_mapped_data() {
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        let section = |name: &str, address, offset, file_size, executable| Section {
            group: String::new(),
            name: name.into(),
            address,
            size: file_size as u64,
            offset,
            file_size,
            executable,
            writable: false,
            data: None,
        };
        layout.sections = vec![
            section(".text", 0x1000, 0, 64, true),
            section(".rodata", 0x13000, 64, 8, false),
        ];
        let mut payload = vec![0; 72];
        payload[..4].copy_from_slice(&[0, 0x48, 0x70, 0x47]); // ldr r0, [pc]; bx lr
        for (start, words) in [
            (16, [0x1001_u32, 0x13004, 0x1003]),
            (32, [0x1001, 0x13004, 0x1001]),
        ] {
            for (field, word) in words.into_iter().enumerate() {
                let offset = start + field * 4;
                payload[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
            }
        }
        let mut instructions = Vec::new();
        assert!(
            Decoder::new(Architecture::Thumb, Endian::Little)
                .unwrap()
                .section(&payload[..4], 0x1000, 8, &mut instructions)
        );

        for (pointer, expected) in [
            (0x13004u32, vec![0x1004, 0x13004]),
            (0x1010, vec![0x1004, 0x1010]),
            (0x1020, vec![0x1004]),
            (0x1000, vec![0x1004]),
            (0x13008, vec![0x1004]),
        ] {
            payload[4..8].copy_from_slice(&pointer.to_le_bytes());
            let refs = collect_references(&instructions, &layout, &payload);
            assert!(
                refs.iter()
                    .all(|r| r.from == 0x1000 && r.kind == ReferenceKind::Data)
            );
            assert_eq!(refs.iter().map(|r| r.to).collect::<Vec<_>>(), expected);
        }
    }

    #[test]
    fn raw_thumb_discovers_calls_reachable_from_the_entry() {
        let bytes = Arc::from([
            0x00, 0xb5, // push {lr}
            0x00, 0xf0, 0x01, 0xf8, // bl 0x4008
            0x00, 0xbd, // pop {pc}
            0x00, 0xb5, // push {lr}
            0x00, 0xf0, 0x03, 0xf8, // bl 0x4014
            0x00, 0xbd, // pop {pc}
            0x00, 0xf0, 0x02, 0xf8, // unreachable bl 0x4018
            0x03, 0x20, // movs r0, #3
            0x70, 0x47, // bx lr
            0x70, 0x47, // bx lr
        ]);
        let analysis = Analysis::analyze(
            bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let starts: Vec<_> = analysis
            .functions
            .iter()
            .map(|function| function.start)
            .collect();
        assert_eq!(starts, [0x4000, 0x4008, 0x4014]);
        let path = analysis
            .shortest_call_path(&analysis.functions[0], &analysis.functions[2])
            .unwrap();
        let calls: Vec<_> = path
            .iter()
            .map(|reference| (reference.from, reference.to))
            .collect();
        assert_eq!(calls, [(0x4002, 0x4008), (0x400A, 0x4014)]);
    }

    #[test]
    fn shortest_call_path_follows_tail_calls_and_ignores_intra_function_jumps() {
        // x86_64:
        //   0x1000 entry: call 0x1010; ret
        //   0x1010 mid:   test edi, edi; je 0x1019 (intra-func); jmp 0x1020 (tail call); ret
        //   0x1020 leaf:  push rbp; mov rbp, rsp; call 0x1030; pop rbp; ret
        //   0x1030 tgt:   ret
        //   0x1040 aux:   call 0x1020; ret (distinct caller so leaf is its own function)
        let bytes: Arc<[u8]> = Arc::from([
            // 0x1000: call 0x1010; ret; pad
            0xe8, 0x0b, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, // 0x1010: test edi, edi; je 0x1019; jmp 0x1020; ret; pad
            0x85, 0xff, 0x74, 0x05, 0xe9, 0x07, 0x00, 0x00, 0x00, 0xc3, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, // 0x1020: push rbp; mov rbp, rsp; call 0x1030; pop rbp; ret; pad
            0x55, 0x48, 0x89, 0xe5, 0xe8, 0x07, 0x00, 0x00, 0x00, 0x5d, 0xc3, 0x90, 0x90, 0x90,
            0x90, 0x90, // 0x1030: ret; pad
            0xc3, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90, 0x90,
            0x90, 0x90, // 0x1040: call 0x1020; ret
            0xe8, 0xdb, 0xff, 0xff, 0xff, 0xc3,
        ]);
        let mut analysis = Analysis::analyze(
            bytes,
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let entry_idx = analysis.function_index[&0x1000];
        let mid_idx = analysis.function_index[&0x1010];
        let leaf_idx = if let Some(&idx) = analysis.function_index.get(&0x1020) {
            idx
        } else {
            let mut f = analysis.functions[entry_idx].clone();
            f.start = 0x1020;
            f.end = 0x102b;
            f.name = "leaf".into();
            let idx = analysis.functions.len();
            analysis.functions.push(f);
            analysis.function_index.insert(0x1020, idx);
            idx
        };
        if analysis.functions[mid_idx].end > 0x101a {
            analysis.functions[mid_idx].end = 0x101a;
        }
        let tgt_idx = analysis.function_index[&0x1030];
        let entry = &analysis.functions[entry_idx];
        let mid = &analysis.functions[mid_idx];
        let leaf = &analysis.functions[leaf_idx];
        let tgt = &analysis.functions[tgt_idx];
        assert!(mid.end <= leaf.start);

        // Single tail-call hop
        let tail_only = analysis
            .shortest_call_path(mid, leaf)
            .expect("expected single tail-call hop");
        assert_eq!(tail_only.len(), 1);
        assert_eq!(tail_only[0].kind, ReferenceKind::Branch);
        assert_eq!((tail_only[0].from, tail_only[0].to), (0x1014, 0x1020));

        // Multi-hop: call -> tail-call jmp -> call
        let multi = analysis
            .shortest_call_path(entry, tgt)
            .expect("expected multi-hop call->jmp->call path");
        let edges: Vec<_> = multi.iter().map(|r| (r.from, r.to, r.kind)).collect();
        assert_eq!(
            edges,
            [
                (0x1000, 0x1010, ReferenceKind::Call),
                (0x1014, 0x1020, ReferenceKind::Branch),
                (0x1024, 0x1030, ReferenceKind::Call),
            ]
        );

        // No reverse edge
        assert!(analysis.shortest_call_path(tgt, entry).is_none());
    }

    #[test]
    fn all_raw_processor_modes_decode_an_instruction() {
        let fixtures: [(Architecture, &[u8], &str); 36] = [
            (Architecture::Arm64, &[0xc0, 0x03, 0x5f, 0xd6], "ret"),
            (Architecture::Arm, &[0x1e, 0xff, 0x2f, 0xe1], "bx"),
            (Architecture::Thumb, &[0x70, 0x47], "bx"),
            (Architecture::X86, &[0xc3], "ret"),
            (Architecture::X86_64, &[0xc3], "ret"),
            (Architecture::RiscV32, &[0x13, 0x05, 0x15, 0x00], "addi"),
            (Architecture::RiscV64, &[0x13, 0x05, 0x15, 0x00], "addi"),
            (Architecture::Mips32, &[0x08, 0x00, 0xe0, 0x03], "jr"),
            (Architecture::Mips64, &[0x08, 0x00, 0xe0, 0x03], "jr"),
            (Architecture::Avr, &[0x08, 0x95], "ret"),
            (Architecture::Mos6502, &[0x60], "rts"),
            (Architecture::Wdc65816, &[0x6b], "rtl"),
            (Architecture::Z80, &[0xc9], "ret"),
            (Architecture::Sm83, &[0xc9], "ret"),
            (Architecture::M68k, &[0x4e, 0x75], "rts"),
            (Architecture::PowerPc32, &[0x4e, 0x80, 0x00, 0x20], "blr"),
            (Architecture::PowerPc64, &[0x4e, 0x80, 0x00, 0x20], "blr"),
            (Architecture::SuperH, &[0x0b, 0x00], "rts"),
            (Architecture::Xtensa, &[0x0d, 0xf0], "ret.n"),
            (Architecture::TriCore, &[0x00, 0x90], "ret"),
            (Architecture::Mcs51, &[0x22], "ret"),
            (Architecture::Sparc32, &[0x01, 0x00, 0x00, 0x00], "nop"),
            (Architecture::Sparc64, &[0x01, 0x00, 0x00, 0x00], "nop"),
            (Architecture::S390x, &[0x07, 0xfe], "br"),
            (Architecture::Hexagon, &[0x00, 0xc0, 0x9f, 0x52], "jumpr"),
            (
                Architecture::Ebpf,
                &[0x95, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00],
                "exit",
            ),
            (Architecture::Wasm, &[0x01], "nop"),
            (Architecture::CellSpu, &[0x35, 0x00, 0x00, 0x00], "bi"),
            (Architecture::PowerPcVle, &[0x00, 0x04], "se_blr"),
            (Architecture::Rh850, &[0x7F, 0x00], "jmp"),
            (Architecture::Hcs12, &[0x3d], "rts"),
            (Architecture::C166, &[0xcb, 0x00], "ret"),
            (Architecture::Rx, &[0x02], "rts"),
            (Architecture::TiC28x, &[0x06, 0x00], "lretr"),
            (Architecture::GtmMcs, &[0x00, 0x00, 0x00, 0x03], "RET"),
            (Architecture::Rl78, &[0xd7], "RET"),
        ];
        assert_eq!(
            fixtures.map(|(architecture, _, _)| architecture),
            Architecture::RAW
        );
        for (architecture, bytes, mnemonic) in fixtures {
            let analysis = Analysis::analyze(
                Arc::from(bytes),
                None,
                Some(RawOptions {
                    architecture,
                    base: 0x4000,
                    endian: None,
                }),
            )
            .unwrap();
            assert!(
                analysis.warnings.is_empty(),
                "{architecture:?}: {:?}",
                analysis.warnings
            );
            assert_eq!(analysis.instructions.len(), 1, "{architecture:?}");
            assert_eq!(
                analysis.instructions[0].mnemonic, mnemonic,
                "{architecture:?}"
            );
        }
    }

    #[test]
    fn parsers_accept_minimal_executables_and_reject_truncated_headers() {
        fn bytes(buf: &mut [u8], at: usize, value: &[u8]) {
            buf[at..at + value.len()].copy_from_slice(value);
        }

        let mut elf = vec![0; 0x102];
        bytes(&mut elf, 0, b"\x7fELF\x02\x01\x01");
        bytes(&mut elf, 16, &2_u16.to_le_bytes());
        bytes(&mut elf, 18, &62_u16.to_le_bytes());
        bytes(&mut elf, 20, &1_u32.to_le_bytes());
        bytes(&mut elf, 24, &0x400100_u64.to_le_bytes());
        bytes(&mut elf, 32, &64_u64.to_le_bytes());
        bytes(&mut elf, 52, &64_u16.to_le_bytes());
        bytes(&mut elf, 54, &56_u16.to_le_bytes());
        bytes(&mut elf, 56, &1_u16.to_le_bytes());
        bytes(&mut elf, 64, &1_u32.to_le_bytes());
        bytes(&mut elf, 68, &5_u32.to_le_bytes());
        bytes(&mut elf, 72, &0x100_u64.to_le_bytes());
        bytes(&mut elf, 80, &0x400100_u64.to_le_bytes());
        bytes(&mut elf, 96, &2_u64.to_le_bytes());
        bytes(&mut elf, 104, &2_u64.to_le_bytes());
        bytes(&mut elf, 0x100, &[0x90, 0xc3]);
        assert!(binary::parse(&elf[..63], None, None).is_err());
        assert_eq!(
            binary::embedded_extent(&elf, binary::Embedded::Elf),
            Some(elf.len())
        );
        assert_eq!(
            binary::embedded_extent(&elf[..0x101], binary::Embedded::Elf),
            None
        );
        let linux = Analysis::analyze(elf.into(), None, None).unwrap();
        assert_eq!(linux.layout.format, "ELF");
        assert_eq!(linux.default_address(), 0x400100);
        assert_eq!(linux.instructions[1].mnemonic, "ret");

        let mut pe = vec![0; 0x400];
        bytes(&mut pe, 0, b"MZ");
        bytes(&mut pe, 0x3c, &0x80_u32.to_le_bytes());
        bytes(&mut pe, 0x80, b"PE\0\0");
        bytes(&mut pe, 0x84, &0x8664_u16.to_le_bytes());
        bytes(&mut pe, 0x86, &1_u16.to_le_bytes());
        bytes(&mut pe, 0x94, &0xf0_u16.to_le_bytes());
        bytes(&mut pe, 0x98, &0x20b_u16.to_le_bytes());
        bytes(&mut pe, 0xa8, &0x1000_u32.to_le_bytes());
        bytes(&mut pe, 0xb0, &0x140000000_u64.to_le_bytes());
        bytes(&mut pe, 0xd4, &0x200_u32.to_le_bytes());
        bytes(&mut pe, 0x188, b".text\0\0\0");
        bytes(&mut pe, 0x190, &2_u32.to_le_bytes());
        bytes(&mut pe, 0x194, &0x1000_u32.to_le_bytes());
        bytes(&mut pe, 0x198, &0x200_u32.to_le_bytes());
        bytes(&mut pe, 0x19c, &0x200_u32.to_le_bytes());
        bytes(&mut pe, 0x1ac, &0x6000_0020_u32.to_le_bytes());
        bytes(&mut pe, 0x200, &[0x90, 0xc3]);
        assert!(binary::parse(&pe[..0x180], None, None).is_err());
        assert_eq!(
            binary::embedded_extent(&pe, binary::Embedded::Pe),
            Some(pe.len())
        );
        let windows = Analysis::analyze(pe.into(), None, None).unwrap();
        assert_eq!(windows.layout.format, "PE");
        assert_eq!(windows.default_address(), 0x140001000);
        assert_eq!(windows.layout.file_offset(0x140001001), Some(0x201));
        assert_eq!(windows.instructions[1].mnemonic, "ret");
    }

    #[test]
    fn discovers_indirect_jump_table_targets() {
        // x86-64 switch dispatcher at 0x2000 with 3 relative i32 jump-table entries at 0x2034:
        //   0x2000: 83 F8 02          cmp eax, 2
        //   0x2003: 77 1B             ja 0x2020
        //   0x2005: 48 8D 0D 28 00 00 00  lea rcx, [rip + 0x28] -> 0x2034
        //   0x200C: 48 63 04 81       movsxd rax, dword ptr [rcx + rax*4]
        //   0x2010: 48 01 C8          add rax, rcx
        //   0x2013: FF E0             jmp rax
        //   0x2015..0x2020: nops/ret
        //   0x2020: case 0 (mov eax, 10; ret)
        //   0x2026: case 1 (mov eax, 20; ret)
        //   0x202C: case 2 (mov eax, 30; ret)
        //   0x2032..0x2034: nop; nop
        //   0x2034: [-20i32, -14i32, -8i32]
        let mut raw = vec![
            0x83, 0xF8, 0x02, // cmp eax, 2
            0x77, 0x1B, // ja 0x2020
            0x48, 0x8D, 0x0D, 0x28, 0x00, 0x00, 0x00, // lea rcx, [rip + 0x28]
            0x48, 0x63, 0x04, 0x81, // movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xC8, // add rax, rcx
            0xFF, 0xE0, // jmp rax
        ];
        raw.resize(0x20, 0x90);
        raw.extend_from_slice(&[0xB8, 10, 0, 0, 0, 0xC3]); // 0x2020
        raw.extend_from_slice(&[0xB8, 20, 0, 0, 0, 0xC3]); // 0x2026
        raw.extend_from_slice(&[0xB8, 30, 0, 0, 0, 0xC3]); // 0x202C
        raw.extend_from_slice(&[0x90, 0x90]); // 0x2032..0x2034
        for rel in [-20i32, -14i32, -8i32] {
            raw.extend_from_slice(&rel.to_le_bytes());
        }

        let analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x2000,
                endian: None,
            }),
        )
        .unwrap();
        let targets: Vec<u64> = analysis
            .outgoing(0x2013, 0x2014)
            .iter()
            .filter(|r| r.kind == ReferenceKind::Branch)
            .map(|r| r.to)
            .collect();
        assert_eq!(targets, vec![0x2020, 0x2026, 0x202C]);

        // Verify Graph::for_pseudocode wires all 3 switch targets as outgoing Jump edges
        let func = analysis.function(0x2000).unwrap();
        let graph = Graph::for_pseudocode(&analysis, func).unwrap();
        let jmp_node_idx = graph
            .nodes
            .iter()
            .position(|n| {
                analysis.instructions[n.instructions.clone()]
                    .iter()
                    .any(|i| i.address == 0x2013)
            })
            .unwrap();
        let edge_addrs: Vec<u64> = graph
            .edges
            .iter()
            .filter(|e| e.from == jmp_node_idx && matches!(e.kind, EdgeKind::Jump))
            .map(|e| graph.nodes[e.to].address)
            .collect();
        assert_eq!(edge_addrs, vec![0x2020, 0x2026, 0x202C]);
    }

    #[test]
    fn discovers_arm64_adr_relative_jump_table_and_wires_cfg() {
        // Apple Clang ARM64 switch pattern at 0x10000:
        //   0x10000: cmp w0, #2
        //   0x10004: b.hi 0x10040
        //   0x10008: adrp x17, 0x10000
        //   0x1000C: add x17, x17, #0x44 -> table at 0x10044
        //   0x10010: ldrsw x16, [x17, x0, lsl #2]
        //   0x10014: adr x17, 0x10014
        //   0x10018: add x16, x17, x16
        //   0x1001C: br x16
        //   0x10020: case 0 (mov w0, #10; ret)
        //   0x10028: case 1 (mov w0, #20; ret)
        //   0x10030: case 2 (mov w0, #30; ret)
        //   0x10038..0x10040: nop; nop
        //   0x10040: default (mov w0, #0; ret) - wait align table at 0x10048
        let mut words: Vec<u32> = vec![
            0x7100_081F, // 0x10000: cmp w0, #2
            0x5400_0208, // 0x10004: b.hi +0x40 -> 0x10044? Let's encode imm19 = 0x10 -> +0x40 = 0x10044
            0x9000_0011, // 0x10008: adrp x17, 0x10000
            0x9101_3231, // 0x1000C: add x17, x17, #0x4c (0x1004C)
            0xF860_7A30, // 0x10010: ldr x16, [x17, x0, lsl #3] / ldrsw -> let's use real ldrsw: 0xB8A0_7A30
            0x1000_0011, // 0x10014: adr x17, #0 -> 0x10014
            0x8B10_0230, // 0x10018: add x16, x17, x16
            0xD61F_0200, // 0x1001C: br x16
            0x5280_0140, // 0x10020: mov w0, #10
            0xD65F_03C0, // 0x10024: ret
            0x5280_0280, // 0x10028: mov w0, #20
            0xD65F_03C0, // 0x1002C: ret
            0x5280_03C0, // 0x10030: mov w0, #30
            0xD65F_03C0, // 0x10034: ret
            0xD503_201F, // 0x10038: nop
            0xD503_201F, // 0x1003C: nop
            0xD503_201F, // 0x10040: nop
            0x5280_0000, // 0x10044: mov w0, #0
            0xD65F_03C0, // 0x10048: ret
        ];
        // Fix ldrsw x16, [x17, x0, lsl #2]: bit31..22 = 10_111_000_10 (0xB8A0) | Rm=0 (x0) | opt=011 S=1 10 | Rn=17 | Rt=16
        words[4] = 0xB8A0_7A30;
        // Relative to adr base 0x10014: cases at 0x10020 (+0x0c), 0x10028 (+0x14), 0x10030 (+0x1c)
        let mut raw = Vec::new();
        for w in words {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        for rel in [0x0Ci32, 0x14i32, 0x1Ci32] {
            raw.extend_from_slice(&rel.to_le_bytes());
        }
        let analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();
        let targets: Vec<u64> = analysis
            .outgoing(0x1001C, 0x10020)
            .iter()
            .filter(|r| r.kind == ReferenceKind::Branch)
            .map(|r| r.to)
            .collect();
        assert_eq!(targets, vec![0x10020, 0x10028, 0x10030]);
        let func = analysis.function(0x10000).unwrap();
        let graph = Graph::for_pseudocode(&analysis, func).unwrap();
        let br_idx = graph
            .nodes
            .iter()
            .position(|n| {
                analysis.instructions[n.instructions.clone()]
                    .iter()
                    .any(|i| i.address == 0x1001C)
            })
            .unwrap();
        let edge_addrs: Vec<u64> = graph
            .edges
            .iter()
            .filter(|e| e.from == br_idx && matches!(e.kind, EdgeKind::Jump))
            .map(|e| graph.nodes[e.to].address)
            .collect();
        assert_eq!(edge_addrs, vec![0x10020, 0x10028, 0x10030]);
    }

    #[test]
    fn discovers_arm64_compact_byte_switch_across_mov_selector_copy() {
        let words: Vec<u32> = vec![
            0x7100_241F, // 0x10000: cmp w0, #9
            0x5400_01C8, // 0x10004: b.hi 0x1003C
            0x2A00_03E8, // 0x10008: mov w8, w0
            0x9000_0009, // 0x1000C: adrp x9, 0x10000
            0x9101_4129, // 0x10010: add x9, x9, #0x50
            0x1000_008A, // 0x10014: adr x10, 0x10024
            0x3868_692B, // 0x10018: ldrb w11, [x9, x8]
            0x8B0B_094A, // 0x1001C: add x10, x10, x11, lsl #2
            0xD61F_0140, // 0x10020: br x10
            0x5280_0140, // 0x10024: mov w0, #10
            0xD65F_03C0, // 0x10028: ret
            0x5280_0280, // 0x1002C: mov w0, #20
            0xD65F_03C0, // 0x10030: ret
            0x5280_03C0, // 0x10034: mov w0, #30
            0xD65F_03C0, // 0x10038: ret
            0x5280_0000, // 0x1003C: mov w0, #0 (default)
            0xD65F_03C0, // 0x10040: ret
            0xD503_201F, // 0x10044: nop
            0xD503_201F, // 0x10048: nop
            0xD503_201F, // 0x1004C: nop
        ];
        let mut raw = Vec::new();
        for w in words {
            raw.extend_from_slice(&w.to_le_bytes());
        }
        // 0x10050: 10 byte displacements (*4 relative to 0x10024 -> 0x10024, 0x1002C, 0x10034)
        raw.extend_from_slice(&[0, 2, 4, 0, 2, 4, 0, 2, 4, 0, 0, 0]);
        let analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();
        let mut targets: Vec<u64> = analysis
            .outgoing(0x10020, 0x10024)
            .iter()
            .filter(|r| r.kind == ReferenceKind::Branch)
            .map(|r| r.to)
            .collect();
        targets.sort_unstable();
        targets.dedup();
        assert_eq!(targets, vec![0x10024, 0x1002C, 0x10034]);
    }

    #[test]
    fn redecode_patched_updates_disassembly_and_reverts_cleanly() {
        use zeus_core::patch::PatchLayer;

        // Raw ARM64: mov x0, #1; ret (two 4-byte instructions at 0x10000)
        let original: Arc<[u8]> = Arc::from([
            0x20, 0x00, 0x80, 0xD2, // mov x0, #1
            0xC0, 0x03, 0x5F, 0xD6, // ret
        ]);
        let mut analysis = Analysis::analyze(
            Arc::clone(&original),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();
        assert_eq!(analysis.instructions[0].mnemonic, "mov");

        let mut layer = PatchLayer::new();
        layer
            .record(
                &original,
                0,
                Some(0x10000),
                vec![0x1F, 0x20, 0x03, 0xD5],
                "nop first insn",
            )
            .unwrap();
        let patched: Arc<[u8]> = Arc::from(layer.apply_to(&original));
        let changed = layer.active_ranges();
        analysis.redecode_patched(patched, &changed);
        assert_eq!(analysis.instructions[0].mnemonic, "nop");
        assert_eq!(analysis.bytes_at(0x10000, 4), &[0x1F, 0x20, 0x03, 0xD5]);

        // Reverting back to original bytes re-decodes back to `mov`.
        analysis.redecode_patched(Arc::clone(&original), &changed);
        assert_eq!(analysis.instructions[0].mnemonic, "mov");
    }

    #[test]
    fn code_and_data_typing_and_on_demand_decoding_work() {
        let mut raw = vec![
            0x20, 0x00, 0x80, 0xD2, // 0x10000: mov x0, #1
            0xC0, 0x03, 0x5F, 0xD6, // 0x10004: ret
            0x78, 0x56, 0x34, 0x12, // 0x10008: data word 0x12345678
        ];
        raw.extend_from_slice(&[0x1F, 0x20, 0x03, 0xD5]); // 0x1000C: nop
        let mut analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();

        assert!(analysis.define_data(0x10008, 4));
        let idx = analysis.instruction_index(0x10008).unwrap();
        assert_eq!(analysis.instructions[idx].mnemonic, "dd");
        assert_eq!(analysis.instructions[idx].operands, "0x12345678");
        assert_eq!(analysis.data_overrides.get(&0x10008), Some(&4));

        assert!(analysis.undefine_at(0x10008));
        assert!(analysis.data_overrides.is_empty());
        let idx = analysis.instruction_index(0x10008).unwrap();
        assert_eq!(analysis.instructions[idx].mnemonic, ".byte");

        assert!(analysis.define_code(0x10000, 4, Some("entry_user".into())));
        assert_eq!(
            analysis.function(0x10000).map(|f| f.name.as_str()),
            Some("entry_user")
        );

        // Simulate clearing trailing decoded instructions, then ensure_decoded_at restores them.
        analysis.instructions.retain(|ins| ins.address < 0x1000C);
        assert!(analysis.instruction_index(0x1000C).is_none());
        assert!(analysis.ensure_decoded_at(0x1000C, 16));
        assert_eq!(
            analysis
                .instruction_index(0x1000C)
                .map(|i| analysis.instructions[i].mnemonic.as_str()),
            Some("nop")
        );
    }

    #[test]
    fn redecode_patched_localizes_large_section_patches() {
        use zeus_core::patch::PatchLayer;

        // 256 KiB ARM64 section (> 65_536 B triggers localized window redecode)
        let mut raw = Vec::with_capacity(65_536 * 4);
        for _ in 0..65_536 {
            raw.extend_from_slice(&[0x1F, 0x20, 0x03, 0xD5]); // nop
        }
        let original: Arc<[u8]> = Arc::from(raw);
        let mut analysis = Analysis::analyze(
            Arc::clone(&original),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();
        assert_eq!(analysis.instructions.len(), 65_536);

        let mut layer = PatchLayer::new();
        layer
            .record(
                &original,
                0x20000,
                Some(0x30000),
                vec![0xC0, 0x03, 0x5F, 0xD6], // ret
                "patch ret in large section",
            )
            .unwrap();
        let patched: Arc<[u8]> = Arc::from(layer.apply_to(&original));
        analysis.redecode_patched(patched, &layer.active_ranges());

        let hit = analysis.instruction_index(0x30000).unwrap();
        assert_eq!(analysis.instructions[hit].mnemonic, "ret");
        let prev = analysis.instruction_index(0x2FFFC).unwrap();
        assert_eq!(analysis.instructions[prev].mnemonic, "nop");
        let next = analysis.instruction_index(0x30004).unwrap();
        assert_eq!(analysis.instructions[next].mnemonic, "nop");
    }

    #[test]
    fn struct_overlay_emits_typed_field_rows_and_clears_cleanly() {
        let mut lib = zeus_types::TypeLibrary::default();
        lib.load_c_header("struct pkt { uint32_t magic; uint16_t len; uint16_t flags; };")
            .unwrap();
        let mut raw = Vec::new();
        raw.extend_from_slice(&0xDEADBEEF_u32.to_le_bytes());
        raw.extend_from_slice(&0x0040_u16.to_le_bytes());
        raw.extend_from_slice(&0x0001_u16.to_le_bytes());
        raw.extend_from_slice(&0xCAFEBABE_u32.to_le_bytes());
        raw.extend_from_slice(&0x0080_u16.to_le_bytes());
        raw.extend_from_slice(&0x0002_u16.to_le_bytes());
        let mut analysis = Analysis::analyze(
            raw.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();

        let emitted = analysis
            .define_struct_overlay(0x10000, "pkt", 2, &lib)
            .unwrap();
        assert_eq!(emitted, 6);
        assert_eq!(
            analysis.struct_overlays.get(&0x10000),
            Some(&StructOverlay {
                type_name: "pkt".into(),
                count: 2
            })
        );
        let idx0 = analysis.instruction_index(0x10000).unwrap();
        assert!(analysis.instructions[idx0].operands.contains("0xDEADBEEF"));
        assert!(
            analysis.instructions[idx0]
                .operands
                .contains("pkt[0].magic")
        );
        let idx5 = analysis.instruction_index(0x1000E).unwrap();
        assert!(
            analysis.instructions[idx5]
                .operands
                .contains("pkt[1].flags")
        );

        assert!(analysis.undefine_at(0x10000));
        assert!(analysis.struct_overlays.is_empty());
        let idx0_after = analysis.instruction_index(0x10000).unwrap();
        assert_eq!(analysis.instructions[idx0_after].mnemonic, ".byte");
    }

    #[test]
    fn stripped_arm_tail_call_and_c28x_post_return_entries_are_discovered() {
        // Stripped ARM ELF: entry at 0x1000 jumps (tail call `b 0x1008`) past `bx lr` at 0x1004
        // into unreferenced helper 0x1008 (`mov r0, #1; bx lr`).
        let mut arm_bytes = Vec::new();
        for w in [
            0xea000000_u32, // 0x1000: b 0x1008
            0xe12fff1e_u32, // 0x1004: bx lr
            0xe3a00001_u32, // 0x1008: mov r0, #1
            0xe12fff1e_u32, // 0x100c: bx lr
        ] {
            arm_bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut arm_layout = Layout::new("ELF", Architecture::Arm, Endian::Little, 32);
        arm_layout.entry = Some(0x1000);
        arm_layout.slice = 0..arm_bytes.len();
        arm_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: arm_bytes.len() as u64,
            offset: 0,
            file_size: arm_bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let arm = Analysis::with_layout(Arc::from(arm_bytes), arm_layout, &mut |_| {});
        assert!(
            arm.functions.iter().any(|f| f.start == 0x1008),
            "expected stripped ARM tail-call target at 0x1008: {:?}",
            arm.functions.iter().map(|f| f.start).collect::<Vec<_>>()
        );

        // Stripped TI C28x: function at 0x4000 returns at 0x4001 (`lretr`),
        // followed by standalone unreferenced ISR/helper at 0x4002 (`asp; movb acc, #1; lretr`).
        let c28_words: &[u16] = &[
            0x5201, // 0x4000: cmp al, #1 / or nop -> 0x7700 (nop)
            0x0006, // 0x4001: lretr
            0x761B, // 0x4002: asp
            0x0201, // 0x4003: movb acc, #1
            0x0006, // 0x4004: lretr
        ];
        let c28_bytes: Vec<u8> = c28_words.iter().flat_map(|w| w.to_le_bytes()).collect();
        let c28 = Analysis::analyze(
            c28_bytes.into(),
            None,
            Some(RawOptions {
                architecture: Architecture::TiC28x,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        assert!(
            c28.functions.iter().any(|f| f.start == 0x4002),
            "expected stripped C28x post-return entry at 0x4002: {:?}",
            c28.functions.iter().map(|f| f.start).collect::<Vec<_>>()
        );
    }

    #[test]
    fn lazy_switch_cfg_matches_eager_and_skips_cold_abort_thunks() {
        // 1. Compare eager vs lazy CFG block counts on the x86-64 switch test pattern
        //    (including a pre-cmp byte selector load `movzx eax, byte ptr [r15]`).
        let mut raw = vec![
            0x41, 0x0F, 0xB6, 0x07, // 0x2000: movzx eax, byte ptr [r15]
            0x83, 0xF8, 0x02, // 0x2004: cmp eax, 2
            0x77, 0x1B, // 0x2007: ja 0x2024
            0x48, 0x8D, 0x0D, 0x28, 0x00, 0x00, 0x00, // 0x2009: lea rcx, [rip + 0x28]
            0x48, 0x63, 0x04, 0x81, // 0x2010: movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xC8, // 0x2014: add rax, rcx
            0xFF, 0xE0, // 0x2017: jmp rax
        ];
        raw.resize(0x24, 0x90);
        raw.extend_from_slice(&[0xB8, 10, 0, 0, 0, 0xC3]); // 0x2024
        raw.extend_from_slice(&[0xB8, 20, 0, 0, 0, 0xC3]); // 0x202A
        raw.extend_from_slice(&[0xB8, 30, 0, 0, 0, 0xC3]); // 0x2030
        raw.extend_from_slice(&[0x90, 0x90]);
        for rel in [-20i32, -14i32, -8i32] {
            raw.extend_from_slice(&rel.to_le_bytes());
        }

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x2000);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x2000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let bytes: Arc<[u8]> = Arc::from(raw);
        let eager = Analysis::with_layout(Arc::clone(&bytes), layout.clone(), &mut |_| {});
        let lazy = Analysis::with_source_lazy(bytes.into(), layout, "hash".into(), &mut |_| {});
        let eager_body = eager
            .function_body(eager.function(0x2000).unwrap(), 1024)
            .unwrap();
        let lazy_body = lazy
            .function_body(lazy.function(0x2000).unwrap(), 1024)
            .unwrap();
        let reachable_addrs = |g: &Graph| -> BTreeSet<u64> {
            let mut visited = BTreeSet::new();
            let mut stack = vec![0usize];
            while let Some(idx) = stack.pop() {
                if let Some(node) = g.nodes.get(idx)
                    && visited.insert(node.address)
                {
                    for e in &g.edges {
                        if e.from == idx {
                            stack.push(e.to);
                        }
                    }
                }
            }
            visited
        };
        let lazy_addrs = reachable_addrs(&lazy_body.graph);
        let eager_addrs = reachable_addrs(&eager_body.graph);
        assert_eq!(lazy_addrs, eager_addrs);
        assert_eq!(lazy_addrs.len(), 5);
        let switch_targets = |g: &Graph| -> Vec<u64> {
            let sw = g.nodes.iter().position(|n| n.address == 0x2009).unwrap();
            let mut out: Vec<u64> = g
                .edges
                .iter()
                .filter(|e| e.from == sw)
                .map(|e| g.nodes[e.to].address)
                .collect();
            out.sort_unstable();
            out
        };
        assert_eq!(
            switch_targets(&lazy_body.graph),
            vec![0x2024, 0x202A, 0x2030]
        );
        assert_eq!(
            switch_targets(&eager_body.graph),
            vec![0x2024, 0x202A, 0x2030]
        );

        // 2. Cold 5-byte `call abort@plt` FDE thunk is filtered out instead of becoming a bogus function.
        let mut thunk_code = vec![
            0xE8, 0x0B, 0x00, 0x00, 0x00, // 0x1000: call 0x1010 (abort@plt) -> 5B cold FDE
            0x55, 0x48, 0x89, 0xE5, 0x31, 0xC0,
            0xC3, // 0x1005: real_fn (push rbp; mov rbp, rsp; xor eax, eax; ret)
        ];
        thunk_code.resize(0x10, 0x90);
        thunk_code.extend_from_slice(&[0xC3]); // 0x1010: abort@plt stub
        let mut tlayout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        tlayout.slice = 0..thunk_code.len();
        tlayout.entry = Some(0x1005);
        tlayout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x10,
            offset: 0,
            file_size: 0x10,
            executable: true,
            writable: false,
            data: None,
        });
        tlayout.sections.push(Section {
            group: "Memory".into(),
            name: ".plt".into(),
            address: 0x1010,
            size: 1,
            offset: 0x10,
            file_size: 1,
            executable: true,
            writable: false,
            data: None,
        });
        tlayout.symbols.push(zeus_core::arch::Symbol {
            name: "abort@plt".into(),
            address: Some(0x1010),
            size: 1,
            kind: SymbolKind::Import,
        });
        tlayout.function_starts.push(0x1000);
        tlayout.unwind_ends.insert(0x1000, 0x1005);
        tlayout.function_starts.push(0x1005);
        tlayout.unwind_ends.insert(0x1005, 0x100C);
        let t_an = Analysis::with_layout(Arc::from(thunk_code), tlayout, &mut |_| {});
        assert!(!t_an.functions.iter().any(|f| f.start == 0x1000));
        assert!(t_an.functions.iter().any(|f| f.start == 0x1005));
    }

    #[test]
    fn compact_mode_replaces_fat_instructions_with_on_demand_decode_and_cfg() {
        use zeus_core::patch::PatchLayer;

        // > 32 KiB ELF x86_64 .text triggers compact instruction mode.
        let mut raw = vec![0x90u8; 40 * 1024];
        // Place a switch function at 0x2000 (offset 0)
        let fn_bytes = [
            0x41, 0x0F, 0xB6, 0x07, // 0x2000: movzx eax, byte ptr [r15]
            0x83, 0xF8, 0x02, // 0x2004: cmp eax, 2
            0x77, 0x1B, // 0x2007: ja 0x2024
            0x48, 0x8D, 0x0D, 0x28, 0x00, 0x00, 0x00, // 0x2009: lea rcx, [rip + 0x28]
            0x48, 0x63, 0x04, 0x81, // 0x2010: movsxd rax, [rcx + rax*4]
            0x48, 0x01, 0xC8, // 0x2014: add rax, rcx
            0xFF, 0xE0, // 0x2017: jmp rax
        ];
        raw[..fn_bytes.len()].copy_from_slice(&fn_bytes);
        raw[0x24..0x2A].copy_from_slice(&[0xB8, 10, 0, 0, 0, 0xC3]); // 0x2024
        raw[0x2A..0x30].copy_from_slice(&[0xB8, 20, 0, 0, 0, 0xC3]); // 0x202A
        raw[0x30..0x36].copy_from_slice(&[0xB8, 30, 0, 0, 0, 0xC3]); // 0x2030
        for (i, rel) in [-20i32, -14i32, -8i32].into_iter().enumerate() {
            let off = 0x38 + i * 4;
            raw[off..off + 4].copy_from_slice(&rel.to_le_bytes());
        }

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x2000);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x2000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let original: Arc<[u8]> = Arc::from(raw);
        let mut analysis = Analysis::with_layout(Arc::clone(&original), layout, &mut |_| {});

        assert!(analysis.has_compact_instructions());
        assert!(analysis.instructions.is_empty());
        assert!(analysis.instruction_count() > 35_000);
        assert_eq!(std::mem::size_of::<zeus_arch::CompactInsn>(), 24);

        let f = analysis.function(0x2000).unwrap().clone();
        let body = analysis.function_body(&f, 1024).unwrap();
        assert_eq!(body.instructions[0].mnemonic, "movzx");
        assert!(body.graph.nodes.len() >= 5);

        let graph_only = Graph::for_pseudocode(&analysis, &f).unwrap();
        assert_eq!(graph_only.nodes.len(), body.graph.nodes.len());

        // Test define_data on compact mode
        assert!(analysis.define_data(0x2038, 4));
        let didx = analysis.instruction_index(0x2038).unwrap();
        assert_eq!(
            analysis.decode_instruction_at_index(didx).unwrap().mnemonic,
            "dd"
        );

        // Test redecode_patched on compact mode
        let mut layer = PatchLayer::new();
        layer
            .record(&original, 0x100, None, vec![0xC3], "patch ret")
            .unwrap();
        let patched: Arc<[u8]> = Arc::from(layer.apply_to(&original));
        analysis.redecode_patched(patched, &layer.active_ranges());
        let pidx = analysis.instruction_index(0x2100).unwrap();
        assert_eq!(
            analysis.decode_instruction_at_index(pidx).unwrap().mnemonic,
            "ret"
        );
    }

    #[test]
    fn lazy_and_full_analysis_name_go_pclntab_functions_for_elf_and_pe() {
        // 1. ELF with .gopclntab (Go 1.20+ 0xFFFFFFF1)
        let mut elf_blob = vec![0xC3u8; 0x300];
        let mut elf_layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        elf_layout.slice = 0..elf_blob.len();
        elf_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x401000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        elf_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".gopclntab".into(),
            address: 0x410000,
            size: 0x200,
            offset: 0x100,
            file_size: 0x200,
            executable: false,
            writable: false,
            data: None,
        });
        let p = 0x100usize;
        elf_blob[p..p + 4].copy_from_slice(&0xFFFF_FFF1_u32.to_le_bytes());
        elf_blob[p + 6] = 1;
        elf_blob[p + 7] = 8;
        elf_blob[p + 8..p + 16].copy_from_slice(&1_u64.to_le_bytes());
        elf_blob[p + 24..p + 32].copy_from_slice(&0x401000_u64.to_le_bytes());
        elf_blob[p + 32..p + 40].copy_from_slice(&0x60_u64.to_le_bytes());
        elf_blob[p + 64..p + 72].copy_from_slice(&0x80_u64.to_le_bytes());
        elf_blob[p + 0x60..p + 0x6B].copy_from_slice(b"main.alpha\0");
        elf_blob[p + 0x80..p + 0x84].copy_from_slice(&0x20_u32.to_le_bytes());
        elf_blob[p + 0x84..p + 0x88].copy_from_slice(&0x20_u32.to_le_bytes());
        elf_blob[p + 0xA4..p + 0xA8].copy_from_slice(&0_i32.to_le_bytes());

        let elf_arc: Arc<[u8]> = Arc::from(elf_blob);
        let elf_lazy = Analysis::with_source_lazy(
            elf_arc.clone().into(),
            elf_layout.clone(),
            "elf_go".into(),
            &mut |_| {},
        );
        let elf_full = Analysis::with_layout(elf_arc, elf_layout, &mut |_| {});
        assert_eq!(
            elf_lazy.function(0x401020).map(|f| f.name.as_str()),
            Some("main.alpha")
        );
        assert_eq!(
            elf_lazy.names.get(&0x401020).map(String::as_str),
            Some("main.alpha")
        );
        assert_eq!(
            elf_full.function(0x401020).map(|f| f.name.as_str()),
            Some("main.alpha")
        );

        // 2. PE with .rdata pclntab + .data "\xff Go buildinf:" + moduledata (textStart == 0)
        let mut pe_blob = vec![0u8; 0x500];
        pe_blob[..0x100].fill(0xC3);
        let mut pe_layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        pe_layout.slice = 0..pe_blob.len();
        pe_layout.image_base = Some(0x1_4000_0000);
        pe_layout.sections.push(Section {
            group: "Image".into(),
            name: ".text".into(),
            address: 0x1_4000_1000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        pe_layout.sections.push(Section {
            group: "Image".into(),
            name: ".rdata".into(),
            address: 0x1_4001_0000,
            size: 0x200,
            offset: 0x100,
            file_size: 0x200,
            executable: false,
            writable: false,
            data: None,
        });
        pe_layout.sections.push(Section {
            group: "Image".into(),
            name: ".data".into(),
            address: 0x1_4002_0000,
            size: 0x200,
            offset: 0x300,
            file_size: 0x200,
            executable: false,
            writable: true,
            data: None,
        });
        let q = 0x120usize;
        pe_blob[q..q + 4].copy_from_slice(&0xFFFF_FFF1_u32.to_le_bytes());
        pe_blob[q + 6] = 1;
        pe_blob[q + 7] = 8;
        pe_blob[q + 8..q + 16].copy_from_slice(&1_u64.to_le_bytes());
        pe_blob[q + 24..q + 32].copy_from_slice(&0_u64.to_le_bytes());
        pe_blob[q + 32..q + 40].copy_from_slice(&0x50_u64.to_le_bytes());
        pe_blob[q + 64..q + 72].copy_from_slice(&0x80_u64.to_le_bytes());
        pe_blob[q + 0x50..q + 0x5D].copy_from_slice(b"main.winBeta\0");
        pe_blob[q + 0x80..q + 0x84].copy_from_slice(&0x40_u32.to_le_bytes());
        pe_blob[q + 0x84..q + 0x88].copy_from_slice(&0x10_u32.to_le_bytes());
        pe_blob[q + 0x94..q + 0x98].copy_from_slice(&0_i32.to_le_bytes());
        // .data+0x00: Go buildinfo marker
        pe_blob[0x300..0x30E].copy_from_slice(b"\xff Go buildinf:");
        pe_blob[0x30F] = 2;
        pe_blob[0x320] = 8;
        pe_blob[0x321..0x329].copy_from_slice(b"go1.27.5");
        // .data+0x40: moduledata
        let md = 0x340usize;
        pe_blob[md..md + 8].copy_from_slice(&0x1_4001_0020_u64.to_le_bytes());
        pe_blob[md + 8..md + 16].copy_from_slice(&0x1_4001_0070_u64.to_le_bytes());
        pe_blob[md + 22 * 8..md + 23 * 8].copy_from_slice(&0x1_4000_1000_u64.to_le_bytes());

        let pe_arc: Arc<[u8]> = Arc::from(pe_blob);
        let pe_lazy = Analysis::with_source_lazy(
            pe_arc.clone().into(),
            pe_layout.clone(),
            "pe_go".into(),
            &mut |_| {},
        );
        let pe_full = Analysis::with_layout(pe_arc, pe_layout, &mut |_| {});
        assert_eq!(
            pe_lazy.function(0x1_4000_1040).map(|f| f.name.as_str()),
            Some("main.winBeta")
        );
        assert_eq!(
            pe_lazy.names.get(&0x1_4000_1040).map(String::as_str),
            Some("main.winBeta")
        );
        assert_eq!(
            pe_full.function(0x1_4000_1040).map(|f| f.name.as_str()),
            Some("main.winBeta")
        );
    }

    #[test]
    fn with_source_for_export_discovers_compact_callees_without_retaining_tables() {
        let mut raw = vec![0x90u8; 40 * 1024];
        // Caller at 0x2000 calls unsymbolized internal callee at 0x2040 and returns.
        // call rel32 (+0x3B from 0x2005 => 0x2040): E8 3B 00 00 00 ; ret: C3
        raw[0x00..0x06].copy_from_slice(&[0xE8, 0x3B, 0x00, 0x00, 0x00, 0xC3]);
        // Unsymbolized internal callee at 0x2040: mov eax, 42; ret
        raw[0x40..0x46].copy_from_slice(&[0xB8, 42, 0, 0, 0, 0xC3]);

        let mut layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x2000);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x2000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });

        let analysis = Analysis::with_source_for_export(
            Arc::<[u8]>::from(raw).into(),
            layout,
            "pe_export_compact".into(),
            &mut |_| {},
        );
        assert!(analysis.is_on_demand());
        assert!(analysis.compact_instructions.is_empty());
        assert!(analysis.incoming.is_empty());
        assert!(analysis.outgoing.is_empty());
        assert!(analysis.function(0x2000).is_some());
        assert!(
            analysis.function(0x2040).is_some(),
            "compact call-target discovery should recover unsymbolized PE internal callees"
        );
        let callee = analysis.function(0x2040).unwrap();
        let body = analysis.function_body(callee, 1024).unwrap();
        assert_eq!(body.instructions[0].mnemonic, "mov");
    }

    #[test]
    fn resolve_hoisted_lea_and_pe64_two_level_jump_table() {
        // Construct a PE64 image payload containing a two-level jump table:
        // rel_base = 0x1000, byte_table @ 0x1080 = [0, 1, 0], dword_table @ 0x1090 = [0x0100, 0x0140]
        // -> resolved targets: 0x1100 and 0x1140.
        let mut payload = vec![0u8; 0x200];
        payload[0x80..0x83].copy_from_slice(&[0, 1, 0]);
        payload[0x90..0x94].copy_from_slice(&0x0100_u32.to_le_bytes());
        payload[0x94..0x98].copy_from_slice(&0x0140_u32.to_le_bytes());

        let mut layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..payload.len();
        layout.image_base = Some(0x1000);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: payload.len() as u64,
            offset: 0,
            file_size: payload.len(),
            executable: true,
            writable: false,
            data: None,
        });

        let insn = |address: u64,
                    mnemonic: &str,
                    operands: &[&str],
                    data_target: Option<u64>,
                    flow: Flow| {
            Instruction {
                address,
                size: 4,
                mnemonic: mnemonic.into(),
                operands: operands.join(", "),
                flow,
                target: None,
                data_target,
                delay_slots: 0,
                packet_flags: 0,
                sleigh: None,
                structured: None,
            }
        };
        let history = vec![
            // Hoisted `lea r12, [rip + ...]` above range check
            insn(
                0x1010,
                "lea",
                &["r12", "[rip + 0xe9]"],
                Some(0x1000),
                Flow::Linear,
            ),
            insn(0x1017, "cmp", &["eax", "2"], None, Flow::Linear),
            insn(0x101a, "ja", &["0x1160"], None, Flow::Conditional),
            insn(
                0x1020,
                "movzx",
                &["ecx", "byte ptr [r12 + rax + 0x80]"],
                Some(0x80),
                Flow::Linear,
            ),
            insn(
                0x1028,
                "mov",
                &["eax", "dword ptr [r12 + rcx*4 + 0x90]"],
                Some(0x90),
                Flow::Linear,
            ),
            insn(0x1030, "add", &["rax", "r12"], None, Flow::Linear),
        ];
        let branch = insn(0x1033, "jmp", &["rax"], None, Flow::Jump);
        let targets = resolve_indirect_jump_targets_with_extra(
            &history,
            &branch,
            &layout,
            &payload,
            &[],
            |va| (0x1000..0x1200).contains(&va),
        );
        assert_eq!(targets, vec![0x1100, 0x1140]);

        // Also verify unguarded path (`cmp`/`ja` not in `history`) when byte_table > word_table.
        // word_table @ 0x1090 (before byte_table @ 0x1098): 2 slots = 8 bytes
        let mut unguarded_payload = vec![0u8; 0x200];
        unguarded_payload[0x90..0x94].copy_from_slice(&0x0100_u32.to_le_bytes());
        unguarded_payload[0x94..0x98].copy_from_slice(&0x0140_u32.to_le_bytes());
        unguarded_payload[0x98..0x9b].copy_from_slice(&[0, 1, 0]);
        let unguarded_history = vec![
            insn(
                0x1020,
                "movzx",
                &["eax", "byte ptr [rbx + rax + 0x98]"],
                Some(0x98),
                Flow::Linear,
            ),
            insn(
                0x1028,
                "mov",
                &["ecx", "dword ptr [rbx + rax*4 + 0x90]"],
                Some(0x90),
                Flow::Linear,
            ),
            insn(0x1030, "add", &["rcx", "rbx"], None, Flow::Linear),
        ];
        let u_targets = resolve_indirect_jump_targets_with_extra(
            &unguarded_history,
            &branch,
            &layout,
            &unguarded_payload,
            &[],
            |va| (0x1000..0x1200).contains(&va),
        );
        assert_eq!(u_targets, vec![0x1100, 0x1140]);
    }

    #[test]
    fn fast_lazy_discovers_stripped_thumb_and_mips32_functions() {
        // 1. Stripped Thumb ELF
        let mut thumb_raw = vec![0u8; 0x100];
        let write_hws = |buf: &mut [u8], off: usize, hws: &[u16]| {
            for (i, &hw) in hws.iter().enumerate() {
                buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&hw.to_le_bytes());
            }
        };
        // 0x1000: mov.w ip, #4096; push.w {r4, lr}; bl 0x1020; pop.w {r4, pc}
        write_hws(
            &mut thumb_raw,
            0x00,
            &[
                0xF44F, 0x5C80, 0xE92D, 0x4010, 0xF000, 0xF80A, 0xE8BD, 0x8010,
            ],
        );
        // 0x1020: push {r4, lr}; nop; pop {r4, pc}
        write_hws(&mut thumb_raw, 0x20, &[0xB510, 0xBF00, 0xBD10]);
        // 0x1026: push {r4, lr}; nop; pop {r4, pc}
        write_hws(&mut thumb_raw, 0x26, &[0xB510, 0xBF00, 0xBD10]);

        let mut thumb_layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        thumb_layout.slice = 0..thumb_raw.len();
        thumb_layout.entry = Some(0x1000);
        thumb_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: thumb_raw.len() as u64,
            offset: 0,
            file_size: thumb_raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let thumb_lazy = Analysis::with_source_lazy(
            Arc::<[u8]>::from(thumb_raw).into(),
            thumb_layout,
            "thumb_lazy".into(),
            &mut |_| {},
        );
        let thumb_starts: Vec<u64> = thumb_lazy.functions.iter().map(|f| f.start).collect();
        assert!(thumb_starts.contains(&0x1000), "{thumb_starts:x?}");
        assert!(thumb_starts.contains(&0x1020), "{thumb_starts:x?}");
        assert!(thumb_starts.contains(&0x1026), "{thumb_starts:x?}");
        assert!(
            thumb_lazy
                .functions
                .windows(2)
                .all(|w| w[0].end <= w[1].start)
        );

        // 2. Stripped MIPS32 LE ELF
        let mut mips_raw = vec![0u8; 0x100];
        let write_ws = |buf: &mut [u8], off: usize, ws: &[u32]| {
            for (i, &w) in ws.iter().enumerate() {
                buf[off + i * 4..off + i * 4 + 4].copy_from_slice(&w.to_le_bytes());
            }
        };
        // 0x400000: PIC gp prologue + inner addiu $sp, -0x20 + sw $ra + jal 0x400040 + nop + jr $ra + nop
        write_ws(
            &mut mips_raw,
            0x00,
            &[
                0x3C1C_0010,
                0x279C_0100,
                0x0399_E021,
                0x27BD_FFE0,
                0xAFBF_001C,
                0x0C10_0010,
                0x0000_0000,
                0x03E0_0008,
                0x0000_0000,
                // 0x400024: bal 0x400050; nop
                0x0411_000A,
                0x0000_0000,
            ],
        );
        // 0x400040: jr $ra; nop
        write_ws(&mut mips_raw, 0x40, &[0x03E0_0008, 0x0000_0000]);
        // 0x400050: addiu $sp, -0x10; sw $ra, 0xc($sp); jr $ra; nop
        write_ws(
            &mut mips_raw,
            0x50,
            &[0x27BD_FFF0, 0xAFBF_000C, 0x03E0_0008, 0x0000_0000],
        );

        let mut mips_layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        mips_layout.slice = 0..mips_raw.len();
        mips_layout.entry = Some(0x400000);
        mips_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x400000,
            size: mips_raw.len() as u64,
            offset: 0,
            file_size: mips_raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let mips_lazy = Analysis::with_source_lazy(
            Arc::<[u8]>::from(mips_raw).into(),
            mips_layout,
            "mips_lazy".into(),
            &mut |_| {},
        );
        let mips_starts: Vec<u64> = mips_lazy.functions.iter().map(|f| f.start).collect();
        assert!(mips_starts.contains(&0x400000), "{mips_starts:x?}");
        assert!(
            !mips_starts.contains(&0x40000C),
            "inner addiu $sp of PIC prologue should not split function: {mips_starts:x?}"
        );
        assert!(mips_starts.contains(&0x400040), "{mips_starts:x?}");
        assert!(mips_starts.contains(&0x400050), "{mips_starts:x?}");
        assert!(
            mips_lazy
                .functions
                .windows(2)
                .all(|w| w[0].end <= w[1].start)
        );
    }

    #[test]
    fn ensure_function_decoded_splits_undecoded_gap_on_fast_lazy() {
        let mut raw = vec![0x90u8; 0x80];
        // 0x1000: xor eax, eax; ret
        raw[0x00..0x03].copy_from_slice(&[0x31, 0xC0, 0xC3]);
        // 0x1020: mov eax, 7; ret
        raw[0x20..0x26].copy_from_slice(&[0xB8, 7, 0, 0, 0, 0xC3]);

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x1000);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });

        let mut lazy = Analysis::with_source_lazy(
            Arc::<[u8]>::from(raw).into(),
            layout,
            "gap_split".into(),
            &mut |_| {},
        );
        assert_eq!(lazy.function(0x1020).map(|f| f.start), Some(0x1000));
        assert!(lazy.ensure_function_decoded(0x1020));
        assert_eq!(lazy.function(0x1000).map(|f| f.end), Some(0x1003));
        assert_eq!(lazy.function(0x1020).map(|f| f.start), Some(0x1020));
        assert!(lazy.instruction_index(0x1020).is_some());
    }

    #[test]
    fn sectionless_elf_recovers_pt_load_strings_and_rodata() {
        let mut elf = vec![0u8; 0x200];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // ELFCLASS32
        elf[5] = 1; // ELFDATA2LSB
        elf[6] = 1;
        elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&8_u16.to_le_bytes()); // EM_MIPS
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x0040_0100_u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52_u32.to_le_bytes());
        elf[40..42].copy_from_slice(&52_u16.to_le_bytes());
        elf[42..44].copy_from_slice(&32_u16.to_le_bytes());
        elf[44..46].copy_from_slice(&1_u16.to_le_bytes());
        elf[46..48].copy_from_slice(&40_u16.to_le_bytes());
        let ph = 52;
        elf[ph..ph + 4].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
        elf[ph + 8..ph + 12].copy_from_slice(&0x0040_0000_u32.to_le_bytes());
        elf[ph + 12..ph + 16].copy_from_slice(&0x0040_0000_u32.to_le_bytes());
        elf[ph + 16..ph + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        elf[ph + 20..ph + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        elf[ph + 24..ph + 28].copy_from_slice(&5_u32.to_le_bytes()); // PF_R | PF_X
        let needle = b"Usage: %s [<options>]\0";
        elf[0x180..0x180 + needle.len()].copy_from_slice(needle);

        let mut layout =
            zeus_formats::binary::parse(&elf, None, None).expect("parse sectionless elf");
        layout.slice = 0..elf.len();
        assert!(layout.elf_sectionless);
        let analysis = Analysis::with_layout(Arc::from(elf), layout, &mut |_| {});
        assert!(
            analysis
                .strings
                .iter()
                .any(|s| s.address == 0x0040_0180 && s.text == "Usage: %s [<options>]"),
            "expected string in sectionless PT_LOAD, got {} strings",
            analysis.strings.len()
        );
        assert_eq!(
            analysis.string_or_rodata_at(0x0040_0180).as_deref(),
            Some("Usage: %s [<options>]")
        );
    }

    #[test]
    fn mips16e_on_demand_body_uses_mips16e_decoder() {
        let mut raw = vec![0u8; 0x100];
        // Place MIPS16e function at 2-byte-aligned offset 0x42:
        // save $ra, 104 (0x64fd LE), reserved i8 (0x6600 LE), restore $ra, 104 (0x647d LE)
        raw[0x42..0x44].copy_from_slice(&0x64fd_u16.to_le_bytes());
        raw[0x44..0x46].copy_from_slice(&0x6600_u16.to_le_bytes());
        raw[0x46..0x48].copy_from_slice(&0x647d_u16.to_le_bytes());

        let mut layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        layout.slice = 0..raw.len();
        layout.elf_mips16 = true;
        layout.elf_sectionless = true;
        layout.entry = Some(0x0040_0042);
        layout.function_starts.push(0x0040_0042);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: "LOAD 0".into(),
            address: 0x0040_0000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let lazy = Analysis::with_source_lazy(
            Arc::<[u8]>::from(raw).into(),
            layout,
            "mips16_lazy".into(),
            &mut |_| {},
        );
        let func = lazy.function(0x0040_0042).expect("function at 0x400042");
        let body = lazy.function_body(func, 128).expect("decode mips16e body");
        assert_eq!(body.instructions[0].mnemonic, "save");
        assert_eq!(body.instructions[1].mnemonic, "i8");
        assert_eq!(body.instructions[2].mnemonic, "restore");
    }

    #[test]
    fn mips32_lui_addiu_ori_and_load_emit_data_xrefs() {
        let mut raw = vec![0u8; 0x200];
        let words: &[u32] = &[
            0x3c05_0054, // 0x400000: lui $a1, 0x54
            0x8fbc_0030, // 0x400004: lw $gp, 0x30($sp)
            0x24a5_6bdc, // 0x400008: addiu $a1, $a1, 0x6bdc -> 0x546bdc
            0x3c06_0054, // 0x40000c: lui $a2, 0x54
            0x34c6_1234, // 0x400010: ori $a2, $a2, 0x1234 -> 0x541234
            0x3c02_0055, // 0x400014: lui $v0, 0x55
            0xd442_2258, // 0x400018: ldc1 $f2, 0x2258($v0) -> 0x552258
            0x3c03_0054, // 0x40001c: lui $v1, 0x54
            0x0411_0001, // 0x400020: bgezal $zero, 0x400028 (delay slot below)
            0x2463_6bdc, // 0x400024: addiu $v1, $v1, 0x6bdc -> 0x546bdc
            0x03e0_0008, // 0x400028: jr $ra
            0x0000_0000, // 0x40002c: nop
        ];
        for (i, w) in words.iter().enumerate() {
            raw[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::Mips32, Endian::Big, 32);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x0040_0000);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x0040_0000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".rodata".into(),
            address: 0x0054_0000,
            size: 0x2_0000,
            offset: 0,
            file_size: 0x200,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
        let str_refs = analysis.incoming(0x0054_6bdc);
        assert!(
            str_refs
                .iter()
                .any(|r| r.from == 0x0040_0008 && r.kind == ReferenceKind::Data),
            "expected lui+addiu xref at 0x400008: {str_refs:?}"
        );
        assert!(
            str_refs
                .iter()
                .any(|r| r.from == 0x0040_0024 && r.kind == ReferenceKind::Data),
            "expected delay-slot lui+addiu xref at 0x400024: {str_refs:?}"
        );
        assert!(
            analysis
                .incoming(0x0054_1234)
                .iter()
                .any(|r| r.from == 0x0040_0010 && r.kind == ReferenceKind::Data)
        );
        assert!(
            analysis
                .incoming(0x0055_2258)
                .iter()
                .any(|r| r.from == 0x0040_0018 && r.kind == ReferenceKind::Data)
        );
    }

    #[test]
    fn short_rodata_strings_inline_only_in_string_context() {
        let mut raw = vec![0u8; 0x200];
        let s1 = b"Please type 'yes' or 'no': \0 \t\0";
        raw[0x10..0x10 + s1.len()].copy_from_slice(s1);
        let s2 = b"assemble buildmic\0\x2b\x06\x01\x05\x05\x02\0../../ssh-ed25519-sk.c\0";
        raw[0x60..0x60 + s2.len()].copy_from_slice(s2);
        // Numeric double table (0.0, 1.0, and 0x20 followed by zeros).
        raw[0xc0..0xc8].copy_from_slice(&0.0_f64.to_le_bytes());
        raw[0xc8..0xd0].copy_from_slice(&1.0_f64.to_le_bytes());
        raw[0xd0..0xd8].copy_from_slice(&0x20_u64.to_le_bytes());

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".rodata".into(),
            address: 0x000a_0000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
        assert_eq!(
            analysis.string_or_rodata_at(0x000a_002a).as_deref(),
            Some(" ")
        );
        assert_eq!(
            analysis.string_or_rodata_at(0x000a_0078).as_deref(),
            Some("")
        );
        assert_eq!(analysis.string_or_rodata_at(0x000a_00c0), None);
        assert_eq!(analysis.string_or_rodata_at(0x000a_00c8), None);
        assert_eq!(analysis.string_or_rodata_at(0x000a_00d0), None);
    }

    #[test]
    fn elf_backward_cold_chunk_keeps_entry_at_node_zero_and_preserves_call() {
        // Synthetic x86_64 .text @ 0x1000..0x1100:
        //   0x1010 (cold chunk): call 0x1000 (abort stub); ret (0xc3)
        //   0x1000 (abort stub, named): ud2 (0x0f 0x0b)
        //   0x1040 (main fn): test rdi, rdi (48 85 ff); je 0x1010 (74 cc); ret (c3)
        let mut raw = vec![0u8; 0x100];
        // 0x1000: ud2
        raw[0x00..0x02].copy_from_slice(&[0x0f, 0x0b]);
        // 0x1010: call 0x1000 (e8 eb ff ff ff); ret (c3)
        raw[0x10..0x16].copy_from_slice(&[0xe8, 0xeb, 0xff, 0xff, 0xff, 0xc3]);
        // 0x1040: test rdi, rdi (48 85 ff); je 0x1010 (0f 84 c7 ff ff ff); ret (c3)
        raw[0x40..0x4a].copy_from_slice(&[
            0x48, 0x85, 0xff, // 0x1040
            0x0f, 0x84, 0xc7, 0xff, 0xff, 0xff, // 0x1043 -> 0x1010
            0xc3, // 0x1049
        ]);

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.entry = Some(0x1040);
        layout.function_starts = vec![0x1000, 0x1040];
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let raw: Arc<[u8]> = Arc::from(raw);
        let analysis = Analysis::with_layout(Arc::clone(&raw), layout, &mut |_| {});
        let func = analysis.function(0x1040).expect("main function present");
        let body = analysis
            .function_body(func, 1024)
            .expect("function_body with backward cold chunk");
        assert_eq!(body.graph.nodes[0].address, 0x1040);
        assert!(
            body.instructions
                .iter()
                .any(|r| r.address == 0x1010 && r.flow == Flow::Call),
            "expected cold call at 0x1010 in body: {:?}",
            body.instructions
                .iter()
                .map(|r| (format!("{:#x}", r.address), &r.mnemonic))
                .collect::<Vec<_>>()
        );
        let cold_idx = body
            .graph
            .nodes
            .iter()
            .position(|n| n.address == 0x1010)
            .expect("cold node present");
        let ret_idx = body
            .graph
            .nodes
            .iter()
            .position(|n| n.address == 0x1049)
            .expect("fallthrough ret node present");
        assert!(
            body.graph
                .edges
                .iter()
                .any(|e| e.from == 0 && e.to == cold_idx && matches!(e.kind, EdgeKind::Taken))
        );
        assert!(
            body.graph
                .edges
                .iter()
                .any(|e| e.from == 0 && e.to == ret_idx && matches!(e.kind, EdgeKind::Fallthrough))
        );

        // Unnamed synthetic stub at 0x1010 IS attached, while a real named symbol is NOT.
        let mut named_layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        named_layout.slice = 0..raw.len();
        named_layout.entry = Some(0x1040);
        named_layout.function_starts = vec![0x1000, 0x1040];
        named_layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        named_layout.symbols.push(zeus_core::arch::Symbol {
            name: "real_named_helper".into(),
            address: Some(0x1010),
            size: 0x10,
            kind: zeus_core::arch::SymbolKind::Function,
        });
        let named_analysis = Analysis::with_layout(Arc::clone(&raw), named_layout, &mut |_| {});
        let named_func = named_analysis.function(0x1040).expect("main present");
        let named_body = named_analysis
            .function_body(named_func, 1024)
            .expect("function_body with named target");
        assert!(
            !named_body.instructions.iter().any(|r| r.address == 0x1010),
            "real named symbol must not be absorbed as a cold chunk"
        );
    }

    #[test]
    fn metadata_sections_never_resolve_as_string_literals() {
        let mut raw = vec![0u8; 0x100];
        raw[0x10..0x18].copy_from_slice(b"close_w\0");
        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..raw.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".dynstr".into(),
            address: 0x1200,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(raw), layout, &mut |_| {});
        assert_eq!(analysis.string_or_rodata_at(0x1210), None);
    }

    #[test]
    fn detect_x86_pic_thunk_all_gprs_and_rejects_esp_or_non_thunks() {
        let mut raw = vec![0u8; 0x80];
        let cases: &[(usize, u8, Option<&str>)] = &[
            (0x00, 0x04, Some("eax")),
            (0x08, 0x0c, Some("ecx")),
            (0x10, 0x14, Some("edx")),
            (0x18, 0x1c, Some("ebx")),
            (0x20, 0x24, None), // esp rejected
            (0x28, 0x2c, Some("ebp")),
            (0x30, 0x34, Some("esi")),
            (0x38, 0x3c, Some("edi")),
        ];
        for &(off, modrm, _) in cases {
            raw[off..off + 4].copy_from_slice(&[0x8b, modrm, 0x24, 0xc3]);
        }
        // Non-thunk (extra instruction / wrong opcode).
        raw[0x40..0x44].copy_from_slice(&[0x8b, 0x1c, 0x24, 0x90]);
        raw[0x48..0x4c].copy_from_slice(&[0x89, 0x1c, 0x24, 0xc3]);
        let mut layout = Layout::new("ELF", Architecture::X86, Endian::Little, 32);
        layout.slice = 0..raw.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        for &(off, _, expected) in cases {
            assert_eq!(
                detect_x86_pic_thunk_reg(0x1000 + off as u64, &layout, &raw),
                expected
            );
        }
        assert_eq!(detect_x86_pic_thunk_reg(0x1040, &layout, &raw), None);
        assert_eq!(detect_x86_pic_thunk_reg(0x1048, &layout, &raw), None);
    }

    #[test]
    fn collect_x86_pic_bases_thunk_and_inline_call_pop() {
        let mut raw = vec![0u8; 0x20];
        raw[0..4].copy_from_slice(&[0x8b, 0x1c, 0x24, 0xc3]); // mov ebx, [esp]; ret
        let mut layout = Layout::new("ELF", Architecture::X86, Endian::Little, 32);
        layout.slice = 0..raw.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1400,
            size: raw.len() as u64,
            offset: 0,
            file_size: raw.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let mk = |addr, size, mnem: &str, ops: &str, flow, target| Instruction {
            address: addr,
            size,
            mnemonic: mnem.into(),
            operands: ops.into(),
            flow,
            target,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let thunk_seq = vec![
            mk(0x1420, 5, "call", "0x1400", Flow::Call, Some(0x1400)),
            mk(0x1425, 6, "add", "ebx, 0x2bdb", Flow::Linear, None),
        ];
        let bases = collect_x86_pic_bases(&thunk_seq, &layout, &raw);
        assert_eq!(bases.get("ebx").copied(), Some(0x4000));

        let inline_seq = vec![
            mk(0x1500, 5, "call", "0x1505", Flow::Call, Some(0x1505)),
            mk(0x1505, 1, "pop", "ecx", Flow::Linear, None),
            mk(0x1506, 6, "add", "ecx, 0x2afb", Flow::Linear, None),
        ];
        let bases2 = collect_x86_pic_bases(&inline_seq, &layout, &raw);
        assert_eq!(bases2.get("ecx").copied(), Some(0x4000));
    }

    #[test]
    fn got_relative_i386_jump_table_discovery() {
        // Code at 0x1000..0x1040, .rodata at 0x2000..0x2020, GOT = 0x4000.
        let mut raw = vec![0u8; 0x120];
        // Thunk `mov ecx, [esp]; ret` at 0x1000.
        raw[0..4].copy_from_slice(&[0x8b, 0x0c, 0x24, 0xc3]);
        // Jump table at file offset 0x100 (VA 0x2000 = GOT 0x4000 - 0x2000).
        // 3 signed i32 offsets relative to GOT 0x4000 pointing to 0x1020, 0x1028, 0x1030.
        for (i, target) in [0x1020i32, 0x1028i32, 0x1030i32].into_iter().enumerate() {
            let rel = target - 0x4000i32;
            raw[0x100 + i * 4..0x104 + i * 4].copy_from_slice(&rel.to_le_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::X86, Endian::Little, 32);
        layout.slice = 0..raw.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x80,
            offset: 0,
            file_size: 0x80,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".rodata".into(),
            address: 0x2000,
            size: 0x20,
            offset: 0x100,
            file_size: 0x20,
            executable: false,
            writable: false,
            data: None,
        });
        let mk = |addr, size, mnem: &str, ops: &str, flow, target| Instruction {
            address: addr,
            size,
            mnemonic: mnem.into(),
            operands: ops.into(),
            flow,
            target,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let history = vec![
            mk(0x1008, 5, "call", "0x1000", Flow::Call, Some(0x1000)),
            mk(0x100d, 6, "add", "ecx, 0x2ff3", Flow::Linear, None),
            mk(0x1013, 3, "cmp", "edx, 0x2", Flow::Linear, None),
            mk(0x1016, 2, "ja", "0x1038", Flow::Conditional, Some(0x1038)),
            mk(
                0x1018,
                7,
                "mov",
                "edi, dword ptr [ecx + edx*4 - 0x2000]",
                Flow::Linear,
                None,
            ),
            mk(0x101f, 2, "add", "edi, ecx", Flow::Linear, None),
        ];
        let branch = mk(0x1021, 2, "jmp", "edi", Flow::Jump, None);
        let targets = resolve_indirect_jump_targets(&history, &branch, &layout, &raw, |a| {
            matches!(a, 0x1020 | 0x1028 | 0x1030)
        });
        assert_eq!(targets, vec![0x1020, 0x1028, 0x1030]);
    }

    #[test]
    fn string_or_rodata_with_encoding_distinguishes_ascii_and_utf16le() {
        let mut bytes = vec![0u8; 0x200];
        let ascii = b"HelloWorld\0";
        bytes[0..ascii.len()].copy_from_slice(ascii);
        let wide: [u8; 12] = [b'S', 0, b'e', 0, b't', 0, b'u', 0, b'p', 0, 0, 0];
        bytes[0x40..0x40 + wide.len()].copy_from_slice(&wide);

        let mut layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        layout.pe_subsystem = Some(11);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: "Data".into(),
            name: ".rdata".into(),
            address: 0x1000,
            size: bytes.len() as u64,
            offset: 0,
            file_size: bytes.len(),
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_source_lazy(
            Arc::<[u8]>::from(bytes).into(),
            layout,
            String::new(),
            &mut |_| {},
        );
        assert_eq!(
            analysis
                .string_or_rodata_with_encoding_at(0x1000)
                .map(|(s, w)| (s.into_owned(), w)),
            Some(("HelloWorld".to_owned(), false))
        );
        assert_eq!(
            analysis
                .string_or_rodata_with_encoding_at(0x1040)
                .map(|(s, w)| (s.into_owned(), w)),
            Some(("Setup".to_owned(), true))
        );
    }

    #[test]
    fn xtensa_entry_in_small_iram_is_never_swallowed() {
        // Construct a < 32 KiB IRAM section with misleading literal-pool bytes before
        // an authoritative `layout.entry` (`entry a1, 48; movi.n a10, 0; retw.n`).
        let mut bytes = vec![0xFFu8; 0x200];
        // Put literal-pool-like bytes before 0x100 so naive linear decode misaligns
        bytes[0..3].copy_from_slice(&[0x82, 0x00, 0x01]);
        bytes[3..6].copy_from_slice(&[0x36, 0x61, 0x00]); // decoy unaligned
        let entry_off = 0x100usize;
        let entry_va = 0x4037_4000u64 + entry_off as u64;
        // entry a1, 48; movi.n a10, 0; retw.n
        bytes[entry_off..entry_off + 7]
            .copy_from_slice(&[0x36, 0x61, 0x00, 0x0c, 0x0a, 0x1d, 0xf0]);

        let mut layout = Layout::new("ESP32 Firmware", Architecture::Xtensa, Endian::Little, 32);
        layout.entry = Some(entry_va);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: "ESP32".into(),
            name: ".iram0.text".into(),
            address: 0x4037_4000,
            size: bytes.len() as u64,
            offset: 0,
            file_size: bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {});
        let func = analysis
            .function(entry_va)
            .expect("entry function discovered");
        assert_eq!(
            func.start, entry_va,
            "layout.entry 0x{entry_va:x} was swallowed into sub_0x{:x}",
            func.start
        );
        assert_eq!(func.name, "entry");
    }

    #[test]
    fn xtensa_lazy_discovers_entries_and_decodes_on_demand() {
        // Two Xtensa functions at 4-byte aligned offsets in a synthetic ESP32 image.
        let mut bytes = vec![0x00u8; 0x100];
        let base = 0x4037_4000u64;
        // func0 @ +0x00: entry a1, 32; movi.n a10, 7; retw.n
        bytes[0x00..0x07].copy_from_slice(&[0x36, 0x41, 0x00, 0x0C, 0x7A, 0x1D, 0xF0]);
        // func1 @ +0x20: entry a1, 32; movi.n a10, 3; retw.n
        bytes[0x20..0x27].copy_from_slice(&[0x36, 0x41, 0x00, 0x0C, 0x3A, 0x1D, 0xF0]);

        let mut layout = Layout::new("ESP32 Firmware", Architecture::Xtensa, Endian::Little, 32);
        layout.entry = Some(base);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: "ESP32".into(),
            name: ".iram0.text".into(),
            address: base,
            size: bytes.len() as u64,
            offset: 0,
            file_size: bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let mut lazy = Analysis::with_source_lazy(
            Arc::<[u8]>::from(bytes).into(),
            layout,
            "esp32-lazy-test".into(),
            &mut |_| {},
        );
        assert!(
            lazy.instructions.is_empty(),
            "lazy mode must not eagerly disassemble"
        );
        assert_eq!(lazy.function(base).map(|f| f.start), Some(base));
        assert_eq!(
            lazy.function(base + 0x20).map(|f| f.start),
            Some(base + 0x20)
        );
        assert!(lazy.ensure_function_decoded(base + 0x20));
        assert!(
            lazy.instructions
                .iter()
                .any(|ins| ins.address == base + 0x20),
            "on-demand decode must populate target function instructions"
        );
    }

    #[test]
    fn thumb_post_return_leaf_starting_with_cbnz_is_discovered() {
        let base = 0x0800_0000u64;
        let mut code = Vec::new();
        // Function 1 (prologue + body >= 16 total insns): push {r4, lr}; 12x movs r4, #0; pop {r4, pc}
        code.extend_from_slice(&[0x10, 0xb5]);
        for _ in 0..12 {
            code.extend_from_slice(&[0x00, 0x24]);
        }
        code.extend_from_slice(&[0x10, 0xbd]);
        let leaf_off = code.len();
        // Leaf starting with forward cbnz r0, +4; b.n .; ldr r0, [r0, #56]; bx lr
        code.extend_from_slice(&[
            0x00, 0xb9, // cbnz r0, +4
            0xfe, 0xe7, // b.n .
            0x80, 0x6b, // ldr r0, [r0, #0x38]
            0x70, 0x47, // bx lr
        ]);
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(base);
        layout.slice = 0..code.len();
        layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: base,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});
        let leaf_va = base + leaf_off as u64;
        assert_eq!(
            analysis.function(leaf_va).map(|f| f.start),
            Some(leaf_va),
            "expected Thumb leaf starting with cbnz at 0x{leaf_va:x} to be discovered"
        );
    }

    #[test]
    fn cold_fragment_parent_resolves_owning_function() {
        let mut code = vec![0x90u8; 0x200];
        // Parent function at 0x2000: ret (0xC3)
        code[0x100] = 0xC3;
        // Cold fragment at 0x1F40 (outside parent range): ud2 (0x0F 0x0B)
        code[0x40] = 0x0F;
        code[0x41] = 0x0B;
        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..code.len();
        layout.sections.push(Section {
            group: "ELF".into(),
            name: ".text".into(),
            address: 0x1F00,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.function_starts.push(0x2000);
        layout.unwind_ends.insert(0x2000, 0x2020);
        layout
            .cold_fragment_parents
            .insert(0x1F40, (0x1F60, 0x2000));
        let analysis = Analysis::with_layout(Arc::from(code), layout, &mut |_| {});
        assert_eq!(analysis.function(0x1F48).map(|f| f.start), Some(0x2000));
        assert_eq!(
            analysis.layout.cold_fragment_parent(0x1F48),
            Some((0x1F40, 0x1F60, 0x2000))
        );
        assert_eq!(analysis.layout.cold_fragment_parent(0x1F60), None);
    }

    #[test]
    fn arm64_signed_byte_compact_switch_with_adr_and_b_ls_recovers_all_targets() {
        // Real GCC 15 AArch64 compact switch pattern:
        //   0x1000: cmp w0, #3
        //   0x1004: b.ls 0x1010
        //   0x1008: mov w0, #-1
        //   0x100c: ret
        //   0x1010: adrp x3, 0x2000
        //   0x1014: add x3, x3, #0x10
        //   0x1018: ldrb w3, [x3, w0, uxtw]
        //   0x101c: adr x0, 0x1028
        //   0x1020: add x3, x0, w3, sxtb #2
        //   0x1024: br x3
        let mut image = vec![0u8; 0x3000];
        let tbl_off = 0x2010usize;
        image[tbl_off] = 0; // -> 0x1028 + 0
        image[tbl_off + 1] = 2; // -> 0x1028 + 8
        image[tbl_off + 2] = 0xfe; // -2 -> 0x1028 - 8
        image[tbl_off + 3] = 4; // -> 0x1028 + 16
        let mut layout = Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..image.len();
        layout.sections.push(Section {
            group: "ELF".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x1000,
            offset: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "ELF".into(),
            name: ".rodata".into(),
            address: 0x2000,
            size: 0x1000,
            offset: 0x2000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: None,
        });
        let mk = |address, mnemonic: &str, operands: &str, flow, data_target| Instruction {
            address,
            size: 4,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow,
            target: None,
            data_target,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let setup = vec![
            mk(0x1000, "cmp", "w0, #0x3", Flow::Linear, None),
            mk(0x1004, "b.ls", "#0x1010", Flow::Conditional, None),
            mk(0x1008, "mov", "w0, #-0x1", Flow::Linear, None),
            mk(0x100c, "ret", "", Flow::Return, None),
            mk(0x1010, "adrp", "x3, #0x2000", Flow::Linear, Some(0x2000)),
            mk(0x1014, "add", "x3, x3, #0x10", Flow::Linear, None),
            mk(0x1018, "ldrb", "w3, [x3, w0, uxtw]", Flow::Linear, None),
            mk(0x101c, "adr", "x0, #0x1028", Flow::Linear, Some(0x1028)),
            mk(0x1020, "add", "x3, x0, w3, sxtb #2", Flow::Linear, None),
        ];
        let branch = mk(0x1024, "br", "x3", Flow::Jump, None);
        let targets = resolve_indirect_jump_targets(&setup, &branch, &layout, &image, |_| true);
        assert_eq!(targets, vec![0x1028, 0x1030, 0x1020, 0x1038]);
    }

    #[test]
    fn riscv_pic_rel32_jump_table_and_hoisted_base_regs_recover_targets() {
        let mut image = vec![0u8; 0x3000];
        let tbl_va = 0x2000u64;
        for (i, tgt) in [0x1020i32, 0x1030, 0x1040].into_iter().enumerate() {
            let rel = (tgt as i64 - tbl_va as i64) as i32;
            image[0x2000 + i * 4..0x2004 + i * 4].copy_from_slice(&rel.to_le_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::RiscV64, Endian::Little, 64);
        layout.slice = 0..image.len();
        layout.sections.push(Section {
            group: "ELF".into(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x1000,
            offset: 0x1000,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "ELF".into(),
            name: ".rodata".into(),
            address: 0x2000,
            size: 0x1000,
            offset: 0x2000,
            file_size: 0x1000,
            executable: false,
            writable: false,
            data: None,
        });
        let mk = |address, mnemonic: &str, operands: &str, flow, data_target| Instruction {
            address,
            size: 4,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow,
            target: None,
            data_target,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        };
        let setup = vec![
            mk(0x1000, "li", "a5, 2", Flow::Linear, None),
            mk(0x1004, "bltu", "a5, a0, 0x1080", Flow::Conditional, None),
            mk(0x1008, "auipc", "a4, 0x1", Flow::Linear, Some(0x2008)),
            mk(0x100c, "addi", "a4, a4, -8", Flow::Linear, Some(0x2000)),
            mk(0x1010, "sh2add", "a0, a0, a4", Flow::Linear, None),
            mk(0x1014, "lw", "a5, 0(a0)", Flow::Linear, None),
            mk(0x1018, "add", "a5, a5, a4", Flow::Linear, None),
        ];
        let branch = mk(0x101c, "c.jr", "zero, 0(a5)", Flow::Jump, None);
        let targets = resolve_indirect_jump_targets(&setup, &branch, &layout, &image, |a| {
            matches!(a, 0x1020 | 0x1030 | 0x1040)
        });
        assert_eq!(targets, vec![0x1020, 0x1030, 0x1040]);

        let hoisted = hoisted_jump_table_base_regs(
            &[mk(0x1010, "sh3add", "a5, a4, s2", Flow::Linear, None)],
            &branch,
        );
        assert!(hoisted.contains(&"s2".to_owned()), "got {hoisted:?}");
    }
}
