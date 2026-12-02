use crate::arm_vtables::find_vptr_stores;
use crate::demand::{
    self, DemandState, FUNCTION_BUDGET, LARGE_CODE_BYTES, LARGE_FILE_BYTES, PREVIEW_BUDGET,
    STARTUP_FUNCTIONS, Window,
};
use crate::flirt::{self, FlirtMatch};
use crate::index::{self, IndexedFunction};
use crate::signatures::{self, BinaryFingerprint, SignatureHit, SignatureRule};
use crate::yara::{self, YaraHit};
use rayon::prelude::*;
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet, HashMap, VecDeque, hash_map::Entry},
    ops::Range,
    path::Path,
    sync::{Arc, OnceLock},
};
use zeus_arch::decode::{Decoder, Flow, Instruction, immediate};
use zeus_core::{
    ByteSource,
    arch::{Architecture, Endian, Layout, Section, SymbolKind},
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
const MIN_PARALLEL_DECODE_BYTES: usize = 64 * 1024;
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

pub struct EmbeddedDwarf {
    pub types: TypeLibrary,
    pub prototypes: BTreeMap<u64, FunctionSignature>,
}

#[derive(Clone)]
pub struct Analysis {
    pub bytes: ByteSource,
    pub layout: Layout,
    pub hash: String,
    pub instructions: Vec<Instruction>,
    pub functions: Vec<Function>,
    pub strings: Vec<TextString>,
    pub warnings: Vec<String>,
    pub fingerprint: BinaryFingerprint,
    pub metadata: RuntimeMetadata,
    pub noreturn_functions: BTreeSet<u64>,
    pub demangled_names: BTreeMap<u64, String>,
    pub data_overrides: BTreeMap<u64, u8>,
    pub struct_overlays: BTreeMap<u64, StructOverlay>,
    incoming: BTreeMap<u64, Vec<Reference>>,
    outgoing: Vec<Reference>,
    pub(crate) cpp_virtual_references: Vec<Reference>,
    names: BTreeMap<u64, String>,
    function_index: BTreeMap<u64, usize>,
    demand: Option<DemandState>,
    project_index: Option<Arc<ProjectIndex>>,
    embedded_debug: Arc<OnceLock<Option<EmbeddedDwarf>>>,
}

fn decode_section_with_layout(
    layout: &Layout,
    sec_bytes: &[u8],
    base_addr: u64,
    cap: usize,
    out: &mut Vec<Instruction>,
) -> bool {
    if !layout.mode_spans.is_empty() {
        let sec_end = base_addr.saturating_add(sec_bytes.len() as u64);
        let mut ok = true;
        let mut matched_span = false;
        for span in &layout.mode_spans {
            if span.end <= base_addr || span.start >= sec_end {
                continue;
            }
            let s = span.start.max(base_addr);
            let e = span.end.min(sec_end);
            let lo = (s - base_addr) as usize;
            let hi = (e - base_addr) as usize;
            if hi > lo
                && let Ok(mut span_dec) = Decoder::new(span.architecture, layout.endian)
            {
                matched_span = true;
                ok &= span_dec.section(&sec_bytes[lo..hi], s, cap, out);
            }
        }
        if matched_span {
            return ok;
        }
    }
    let Ok(mut dec) = Decoder::new(layout.architecture_at(base_addr), layout.endian) else {
        return false;
    };
    dec.section(sec_bytes, base_addr, cap, out)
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
        let mut warnings = Vec::new();
        let mut instructions = Vec::new();
        let exec_sections: Vec<_> = layout
            .sections
            .iter()
            .filter(|section| section.executable)
            .collect();
        let total_exec_bytes = exec_sections.iter().fold(0usize, |total, section| {
            total.saturating_add(section.bytes(payload).len())
        });
        let has_code_sections = !exec_sections.is_empty();
        let on_demand = force_on_demand
            || indexed
            || bytes.len() > LARGE_FILE_BYTES
            || total_exec_bytes > LARGE_CODE_BYTES;
        if has_code_sections && !on_demand {
            stage("decode_instructions");
            if let Err(error) = Decoder::new(layout.architecture, layout.endian) {
                warnings.push(error);
            } else {
                let decode_section = |section: &&Section| {
                    let sec_bytes = section.bytes(payload);
                    let proportional = ((MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
                        / total_exec_bytes.max(1) as u128)
                        as usize;
                    let per_section_cap = proportional.clamp(4_096, MAX_INSTRUCTIONS);
                    let mut local = Vec::new();
                    let complete = Decoder::new(layout.architecture, layout.endian)
                        .map(|mut dec| {
                            if matches!(
                                layout.architecture,
                                Architecture::X86 | Architecture::X86_64
                            ) {
                                // Code and inline jump-table data share sections on x86. Restart
                                // decoding at trusted entries instead of inheriting a bad boundary.
                                let starts = layout
                                    .function_starts
                                    .iter()
                                    .copied()
                                    .chain(layout.entry)
                                    .chain(layout.symbols.iter().filter_map(|symbol| {
                                        (symbol.kind == SymbolKind::Function)
                                            .then_some(symbol.address)
                                            .flatten()
                                    }));
                                let ends: BTreeSet<_> = starts
                                    .filter(|&address| section.contains_file_address(address))
                                    .map(|address| (address - section.address) as usize)
                                    .filter(|&offset| offset > 0)
                                    .chain(std::iter::once(sec_bytes.len()))
                                    .collect();
                                let mut complete = true;
                                let mut start = 0;
                                for end in ends {
                                    if local.len() == per_section_cap {
                                        return false;
                                    }
                                    complete &= dec.section(
                                        &sec_bytes[start..end],
                                        section.address + start as u64,
                                        per_section_cap,
                                        &mut local,
                                    );
                                    start = end;
                                }
                                complete
                            } else {
                                let ok = decode_section_with_layout(
                                    &layout,
                                    sec_bytes,
                                    section.address,
                                    per_section_cap,
                                    &mut local,
                                );
                                if layout.architecture == Architecture::Wasm {
                                    finalize_wasm_section_insns(&mut local, layout.wasm.as_deref());
                                }
                                ok
                            }
                        })
                        .unwrap_or(false);
                    (section.name.clone(), complete, local)
                };
                let decoded_sections: Vec<_> =
                    if exec_sections.len() > 1 && total_exec_bytes >= MIN_PARALLEL_DECODE_BYTES {
                        exec_sections.par_iter().map(decode_section).collect()
                    } else {
                        exec_sections.iter().map(decode_section).collect()
                    };
                for (name, complete, mut chunk) in decoded_sections {
                    if !complete {
                        warnings.push(format!(
                            "Instruction decoding stopped in {name}. The file and its bytes are still available."
                        ));
                    }
                    let remaining = MAX_INSTRUCTIONS.saturating_sub(instructions.len());
                    if chunk.len() > remaining {
                        chunk.truncate(remaining);
                    }
                    if instructions.is_empty() {
                        instructions = chunk;
                    } else {
                        instructions.extend(chunk);
                    }
                }
            }
            if instructions.is_empty() {
                warnings.push("No mapped instructions were found.".into());
            }
        }
        instructions.sort_by_key(|instruction| instruction.address);
        instructions.dedup_by_key(|instruction| instruction.address);

        stage("index_code");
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

        let mut layout = layout;
        let metadata = if skip_metadata {
            metadata::RuntimeMetadata::default()
        } else {
            metadata::extract_runtime_metadata(&bytes, &layout)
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
        for (va, go_name) in &metadata.go_functions {
            if layout.section(*va).is_some_and(|s| s.executable) {
                layout.function_starts.push(*va);
                names.entry(*va).or_insert_with(|| go_name.clone());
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
        let mut cpp_virtual_references = cpp_virtual_references(&layout, &metadata);

        let mut demand = (on_demand && has_code_sections).then(DemandState::default);
        if let Some(demand) = demand.as_mut()
            && !indexed
        {
            stage("decode_function_seeds");
            if let Err(error) = Decoder::new(layout.architecture, layout.endian) {
                warnings.push(error);
            } else {
                let seeds =
                    collect_functions(&[], &layout, Some(&demand.calls), &cpp_virtual_references);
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
        let mut functions = if indexed {
            Vec::new()
        } else {
            collect_functions(
                &instructions,
                &layout,
                demand.as_ref().map(|state| &state.calls),
                &cpp_virtual_references,
            )
        };
        if let Some(demand) = demand.as_mut() {
            demand.apply_function_extents(&mut functions);
        }
        let function_index = functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        let mut outgoing = collect_references(&instructions, &layout, payload);
        outgoing.extend(discover_jump_tables(&instructions, &layout, payload));
        outgoing.extend_from_slice(&cpp_virtual_references);
        outgoing.sort_unstable();
        outgoing.dedup();
        let mut incoming = BTreeMap::<u64, Vec<_>>::new();
        for &reference in &outgoing {
            incoming.entry(reference.to).or_default().push(reference);
        }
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
            instructions,
            functions,
            strings,
            warnings,
            fingerprint,
            metadata,
            noreturn_functions,
            demangled_names,
            data_overrides: BTreeMap::new(),
            struct_overlays: BTreeMap::new(),
            incoming,
            outgoing,
            cpp_virtual_references,
            names,
            function_index,
            demand,
            project_index: None,
            embedded_debug: Arc::new(OnceLock::new()),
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
        if !self.layout.dwarf_sections.contains_key(".debug_info")
            && !self
                .layout
                .sections
                .iter()
                .any(|section| matches!(section.name.as_str(), ".debug_info" | "__debug_info"))
        {
            return None;
        }
        self.embedded_debug
            .get_or_init(|| {
                let info =
                    zeus_formats::debuginfo::parse_dwarf_from_layout(&self.bytes, &self.layout)?;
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
            let body: IndexedFunction = index::decode(row)?;
            if body.start != address
                || body.end <= body.start
                || body.end > body.limit
                || !self.layout.sections.iter().any(|section| {
                    section.executable
                        && section.contains_file_address(body.start)
                        && section.contains_file_address(body.limit - 1)
                })
            {
                return Err("Invalid function bounds in the project index.".into());
            }
            limits.insert(address, body.limit);
            coverage.insert(address, body.coverage);
            functions.push(body.into_function());
            Ok(true)
        })?;
        let funclets = &self.layout.pe_seh_funclets;
        if funclets.iter().any(|address| !limits.contains_key(address)) {
            // Older stores may omit leaf routines referenced only from SEH tables.
            // Keep the existing index and decode those additional bodies on demand.
            for mut function in collect_functions(&[], &self.layout, Some(&BTreeMap::new()), &[]) {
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

    pub fn is_body_capped(&self, start: u64) -> bool {
        self.demand
            .as_ref()
            .and_then(|state| state.bodies.get(&start))
            .is_some_and(|body| body.capped)
    }

    pub(crate) fn has_loaded_body(&self, start: u64) -> bool {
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
        let Some(demand) = self.demand.as_ref() else {
            return false;
        };
        let Some(function) = self.function(address) else {
            return false;
        };
        let start = function.start;
        if function.source == "User"
            && demand.is_manual(start)
            && self.instruction_index(start).is_some()
        {
            return false;
        }
        let Some(&limit) = demand.function_limits.get(&start) else {
            return false;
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
        let resident = demand.touch(window);
        if resident
            && demand
                .bodies
                .get(&start)
                .is_some_and(|body| !body.capped || body.budget >= FUNCTION_BUDGET)
        {
            return false;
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
                demand.read_or_decode(
                    &self.layout,
                    &self.bytes,
                    &function,
                    &self.noreturn_functions,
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
        let has_new_target = rows.iter().any(|row| {
            row.flow == Flow::Call
                && row
                    .target
                    .is_some_and(|target| !self.function_index.contains_key(&target))
        });
        let has_vptr_stores = self.project_index.is_none()
            && !find_vptr_stores(&rows, &self.layout, &self.bytes[self.layout.slice.clone()])
                .is_empty();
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
        if (has_new_target || has_vptr_stores) && self.project_index.is_none() {
            self.refresh_graph_and_refs();
        } else {
            if let Some(&index) = self.function_index.get(&start) {
                demand.apply_extent(&mut self.functions[index], limit);
            }
            self.refresh_references();
        }
        if self.layout.format == "Mach-O" {
            self.recover_objc_stack_blocks_for(start);
        }
        true
    }

    pub fn display_name(&self, address: u64) -> Option<&str> {
        self.demangled_names
            .get(&address)
            .or_else(|| self.names.get(&address))
            .map(String::as_str)
    }

    /// The last scanned string at an exact address, from the address-sorted resident list.
    pub fn string_at(&self, address: u64) -> Option<&str> {
        let end = self
            .strings
            .partition_point(|string| string.address <= address);
        self.strings[..end]
            .last()
            .filter(|string| string.address == address)
            .map(|string| string.text.as_str())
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
    }

    pub fn scan_signatures_builtin(&self) -> Vec<SignatureHit> {
        let rules = signatures::builtin_signatures();
        signatures::scan_signatures(&self.bytes, Some(&self.layout), &rules, 512)
    }

    pub fn scan_signatures(&self, rules: &[SignatureRule], max_hits: usize) -> Vec<SignatureHit> {
        signatures::scan_signatures(&self.bytes, Some(&self.layout), rules, max_hits)
    }

    /// Match IDA FLIRT `.pat` text signatures against recognized functions.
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
        self.refresh_graph_and_refs();
    }

    pub fn refresh_graph_and_refs(&mut self) {
        self.cpp_virtual_references = cpp_virtual_references(&self.layout, &self.metadata);
        self.cpp_virtual_references.extend(find_vptr_stores(
            &self.instructions,
            &self.layout,
            &self.bytes[self.layout.slice.clone()],
        ));
        self.cpp_virtual_references.sort_unstable();
        self.cpp_virtual_references.dedup();
        let user_functions: Vec<Function> = self
            .functions
            .iter()
            .filter(|f| f.source == "User")
            .cloned()
            .collect();
        let mut functions = collect_functions(
            &self.instructions,
            &self.layout,
            self.demand.as_ref().map(|state| &state.calls),
            &self.cpp_virtual_references,
        );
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
        }
        self.functions = functions;
        self.function_index = self
            .functions
            .iter()
            .enumerate()
            .map(|(index, function)| (function.start, index))
            .collect();
        self.refresh_references();
    }

    fn refresh_references(&mut self) {
        let payload = self
            .bytes
            .get(self.layout.slice.clone())
            .unwrap_or_default();
        let mut outgoing = collect_references(&self.instructions, &self.layout, payload);
        outgoing.extend(discover_jump_tables(
            &self.instructions,
            &self.layout,
            payload,
        ));
        outgoing.extend_from_slice(&self.cpp_virtual_references);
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
        let mut incoming = BTreeMap::<u64, Vec<_>>::new();
        for &reference in &outgoing {
            incoming.entry(reference.to).or_default().push(reference);
        }
        self.outgoing = outgoing;
        self.incoming = incoming;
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
                let start_idx = self
                    .instructions
                    .partition_point(|ins| ins.address < func.start);
                let end_idx = self
                    .instructions
                    .partition_point(|ins| ins.address < func.end);
                if end_idx <= start_idx {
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
                    &self.instructions[start_idx..end_idx],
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
                let Ok(mut decoder) = Decoder::new(sec_base_arch, self.layout.endian) else {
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
                            let win_va_start = section.address + win_rel_start as u64;
                            let win_va_end = section.address + win_rel_end as u64;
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
                        let patch_va_start = section.address + patch_rel.start as u64;
                        let patch_va_end = section.address + patch_rel.end as u64;
                        let prev_idx = self
                            .instructions
                            .partition_point(|ins| ins.address <= patch_va_start);
                        let win_va_start = prev_idx
                            .checked_sub(1)
                            .map(|i| self.instructions[i].address)
                            .filter(|&a| a >= section.address && a <= patch_va_start)
                            .unwrap_or(patch_va_start);
                        let mut rel = (win_va_start - section.address) as usize;
                        let mut local = Vec::new();
                        let invalid_stride = decoder.invalid_stride();
                        for _ in 0..512 {
                            if rel >= sec_bytes.len() {
                                break;
                            }
                            let va = section.address + rel as u64;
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
                                && usize::from(insn.size) <= sec_bytes.len() - rel
                            {
                                let sz = usize::from(insn.size);
                                local.push(insn);
                                rel += sz;
                            } else {
                                let sz = invalid_stride.min(sec_bytes.len() - rel).max(1);
                                let operands = sec_bytes[rel..rel + sz]
                                    .iter()
                                    .map(|byte| format!("0x{byte:02X}"))
                                    .collect::<Vec<_>>()
                                    .join(", ");
                                local.push(Instruction {
                                    address: va,
                                    size: sz as u8,
                                    mnemonic: ".byte".into(),
                                    operands,
                                    flow: Flow::Linear,
                                    target: None,
                                    data_target: None,
                                    delay_slots: 0,
                                    sleigh: None,
                                });
                                rel += sz;
                            }
                        }
                        let win_va_end = section.address + rel as u64;
                        if win_va_end > win_va_start {
                            touched_addr_ranges.push(win_va_start..win_va_end);
                            replacement_insns.extend(local);
                        }
                    }
                }
                continue;
            }

            let proportional = ((MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
                / total_exec_bytes as u128) as usize;
            let existing_start = self
                .instructions
                .partition_point(|ins| ins.address < section.address);
            let existing_end = self.instructions.partition_point(|ins| {
                ins.address < section.address + section.backed_size() as u64
            });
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
                section.address + section.backed_size() as u64
            } else {
                local
                    .last()
                    .map(|ins| ins.address.saturating_add(u64::from(ins.size)))
                    .unwrap_or(section.address)
            };
            touched_addr_ranges.push(section.address..covered_end);
            replacement_insns.extend(local);

            for patch_range in overlapping {
                let local_off = patch_range.start.saturating_sub(sec_file_start);
                let patch_addr = section.address + local_off as u64;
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
            .filter(|s| s.executable && s.contains_file_address(address))
            .cloned()
        else {
            return false;
        };
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return false;
        };
        let arch_at = self.layout.architecture_at(address);
        let Ok(mut decoder) = Decoder::new(arch_at, self.layout.endian) else {
            return false;
        };
        let local = (address - section.address) as usize;
        let sec_bytes = section.bytes(payload);
        let code_end = section.address.saturating_add(sec_bytes.len() as u64);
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
        let limit_len =
            usize::try_from(next_existing.saturating_sub(address)).unwrap_or(usize::MAX);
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

    /// Force code decoding starting at `address` and optionally declare/name a user function.
    pub fn define_code(
        &mut self,
        address: u64,
        window_insns: usize,
        create_fn_name: Option<String>,
    ) -> bool {
        let Some(section) = self
            .layout
            .section(address)
            .filter(|s| s.contains_file_address(address))
            .cloned()
        else {
            return false;
        };
        let Some(payload) = self.bytes.get(self.layout.slice.clone()) else {
            return false;
        };
        let arch_at = self.layout.architecture_at(address);
        let Ok(mut decoder) = Decoder::new(arch_at, self.layout.endian) else {
            return false;
        };
        let local = (address - section.address) as usize;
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
            sleigh: None,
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
                let (mnemonic, val) = format_overlay_value(raw, big);
                self.instructions.push(Instruction {
                    address: elem_base,
                    size: raw.len().clamp(1, 255) as u8,
                    mnemonic: mnemonic.into(),
                    operands: format!("{val} ; {type_name}{idx_prefix}"),
                    flow: Flow::Linear,
                    target: None,
                    data_target: None,
                    delay_slots: 0,
                    sleigh: None,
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
                    let (mnemonic, val) = format_overlay_value(raw, big);
                    self.instructions.push(Instruction {
                        address: faddr,
                        size: raw.len().clamp(1, 255) as u8,
                        mnemonic: mnemonic.into(),
                        operands: format!("{val} ; {type_name}{idx_prefix}.{}", field.name),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                        delay_slots: 0,
                        sleigh: None,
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
                        sleigh: None,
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
                    sleigh: None,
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

    pub fn instruction_index(&self, address: u64) -> Option<usize> {
        let index = self
            .instructions
            .partition_point(|instruction| instruction.address <= address)
            .checked_sub(1)?;
        let instruction = &self.instructions[index];
        (address - instruction.address < u64::from(instruction.size)).then_some(index)
    }

    pub fn instruction_range(&self, start: u64, end: u64) -> Range<usize> {
        let start = self
            .instructions
            .partition_point(|instruction| instruction.address < start);
        let end = self
            .instructions
            .partition_point(|instruction| instruction.address < end);
        start..end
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
        sites.into_iter().flatten().filter_map(move |site| {
            (range.contains(&site.landing_pad)
                && matches!(
                    site.mechanism,
                    ExceptionMechanism::WindowsExcept { .. } | ExceptionMechanism::Itanium
                ))
            .then_some(site.landing_pad)
        })
    }

    /// Read a complete, budgeted body without admitting it to the analysis code cache.
    pub fn function_body(
        &self,
        function: &Function,
        instruction_limit: usize,
    ) -> Result<FunctionBody<'_>, String> {
        let mut indexed_body = false;
        let instructions = if self.has_loaded_body(function.start) {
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
            Cow::Borrowed(&self.instructions[range])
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
        } else if self.is_on_demand() {
            let (rows, coverage) = demand::decode_body(
                &self.layout,
                &self.bytes[self.layout.slice.clone()],
                function,
                &self.noreturn_functions,
                instruction_limit,
            );
            if coverage.capped {
                return Err("The function exceeds the instruction budget.".into());
            }
            Cow::Owned(rows)
        } else {
            return Err("The function body has not been decoded.".into());
        };
        if instructions.first().map(|row| row.address) != Some(function.start) {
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
        let graph = Graph::from_rows_with_entries(
            &instructions,
            &references,
            0,
            3_000,
            self.exception_entries(function),
        )?;
        Ok(FunctionBody {
            instructions,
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
        let section = self
            .layout
            .section(address)
            .filter(|section| section.executable && section.contains_file_address(address))
            .ok_or("The entry is outside file-backed executable code.")?;
        let section_end = section.address.saturating_add(section.backed_size() as u64);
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
        let Some(store) = self.project_index() else {
            return Ok(Cow::Borrowed(&live[..count]));
        };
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
        Ok(Cow::Owned(rows))
    }

    pub fn function(&self, address: u64) -> Option<&Function> {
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
        self.incoming
            .get(&address)
            .map(Vec::as_slice)
            .unwrap_or_default()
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
                if call.kind != ReferenceKind::Call || call.to == from.start {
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
            .filter(|s| s.data.is_some() && s.contains_file_address(address))
            && let Some(data) = &section.data
        {
            let delta = (address - section.address) as usize;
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

fn is_noreturn_symbol(name: &str) -> bool {
    let clean = name.trim_start_matches('_');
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

pub(crate) fn collect_functions(
    instructions: &[Instruction],
    layout: &Layout,
    known_calls: Option<&BTreeMap<u64, u64>>,
    cpp_virtual_references: &[Reference],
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
            .any(|s| s.executable && s.contains_file_address(address))
    };
    let is_seed = |address| {
        if on_demand {
            is_mapped_code(address)
        } else {
            is_instruction(address)
        }
    };

    for symbol in &layout.symbols {
        if let Some(address) = symbol.address
            && symbol.kind == SymbolKind::Function
            && is_seed(address)
        {
            seeds
                .entry(address)
                .or_insert_with(|| (symbol.name.clone(), symbol.size, "Symbol table"));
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
    if on_demand {
        for (&start, &end) in &layout.unwind_ends {
            if let Some((_, size, _)) = seeds.get_mut(&start)
                && *size == 0
            {
                *size = end.saturating_sub(start);
            }
        }
    }
    let mut declared_ranges = BTreeMap::new();
    for (&address, (_, size, _)) in &seeds {
        if *size > 0 {
            declared_ranges.insert(address, address.saturating_add(*size));
        }
    }
    let raw_reachable =
        (layout.raw.is_some() && !on_demand).then(|| reachable_code(instructions, layout.entry));
    let decoded_calls = instructions.iter().enumerate().filter_map(|(index, row)| {
        (!on_demand
            && row.flow == Flow::Call
            && raw_reachable
                .as_ref()
                .is_none_or(|reachable| reachable[index]))
        .then(|| {
            row.target.filter(|&t| {
                t != row.address && t != row.address.saturating_add(u64::from(row.size))
            })
        })
        .flatten()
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
    for reference in cpp_virtual_references {
        let address = reference.to;
        if is_seed(address)
            && !declared_ranges
                .range(..=address)
                .next_back()
                .is_some_and(|(_, &end)| address < end)
        {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, VIRTUAL_FUNCTION_SOURCE));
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
    for section in layout
        .sections
        .iter()
        .filter(|s| s.executable && s.backed_size() != 0)
    {
        let end = section.address + section.backed_size() as u64;
        if seeds.range(section.address..end).next().is_none() && is_seed(section.address) {
            seeds.insert(section.address, (section.name.clone(), 0, "Section start"));
        }
    }

    let mut functions = Vec::with_capacity(seeds.len());
    let mut seeds = seeds.into_iter().peekable();
    while let Some((start, (name, size, source))) = seeds.next() {
        let Some(section) = layout.sections.iter().find(|section| {
            if on_demand {
                section.executable && section.contains_file_address(start)
            } else {
                section.contains(start)
            }
        }) else {
            continue;
        };
        let section_end = section.address.saturating_add(section.backed_size() as u64);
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

fn cpp_virtual_references(layout: &Layout, metadata: &RuntimeMetadata) -> Vec<Reference> {
    if !thumb_elf(layout) {
        return Vec::new();
    }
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
        .collect()
}

pub(crate) fn thumb_elf(layout: &Layout) -> bool {
    layout.format == "ELF" && layout.architecture == Architecture::Thumb && layout.bits == 32
}

fn reachable_code(instructions: &[Instruction], entry: Option<u64>) -> Vec<bool> {
    // Raw mappings can contain inline data, so start at the entry and follow decoded control flow.
    let mut reached = vec![false; instructions.len()];
    let mut pending: Vec<_> = entry.into_iter().collect();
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
        if instruction.flow != Flow::Linear {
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
    let [prefix @ .., load, add] = setup else {
        return None;
    };
    if add.mnemonic != "add" {
        return None;
    }
    let add_operands = zeus_arch::decode::split_operands(&add.operands);
    let [destination, label, displacement, shift] = add_operands.as_slice() else {
        return None;
    };
    if *destination != branch.operands.trim() || immediate(shift.strip_prefix("lsl")?)? != 2 {
        return None;
    }
    let load_operands = zeus_arch::decode::split_operands(&load.operands);
    let [loaded, memory] = load_operands.as_slice() else {
        return None;
    };
    if loaded.strip_prefix('w')? != displacement.strip_prefix('x')? {
        return None;
    }
    let memory = zeus_arch::decode::split_operands(memory.strip_prefix('[')?.strip_suffix(']')?);
    let (base, selector, width) = match (load.mnemonic.as_str(), memory.as_slice()) {
        ("ldrb", [base, selector]) => (*base, *selector, 1),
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
        if matches!(row.mnemonic.as_str(), "b.hi" | "b.hs")
            && i > 0
            && prefix[i - 1].mnemonic == "cmp"
            && let Some((register, bound)) = prefix[i - 1].operands.split_once(',')
            && register
                .trim()
                .strip_prefix('w')
                .or_else(|| register.trim().strip_prefix('x'))
                == Some(sel_num.as_str())
            && let Some(bound) = immediate(bound)
        {
            let entries = if row.mnemonic == "b.hi" {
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
    let code = address(prefix, label, 4)?;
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
            let displacement = match bytes {
                [byte] => u64::from(*byte),
                &[a, b] => u64::from(match layout.endian {
                    binary::Endian::Little => u16::from_le_bytes([a, b]),
                    binary::Endian::Big => u16::from_be_bytes([a, b]),
                }),
                _ => return None,
            };
            code.checked_add(displacement * 4)
        })
        .collect()
}

pub(crate) fn discover_jump_tables(
    instructions: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    let mut jump_refs = Vec::new();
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

    for (idx, insn) in instructions.iter().enumerate() {
        if insn.flow != Flow::Jump || insn.target.is_some() || insn.operands.trim().is_empty() {
            continue;
        }
        let Some(jmp_sec) = layout.section(insn.address) else {
            continue;
        };
        let jmp_sec_end = jmp_sec.address.saturating_add(jmp_sec.file_size as u64);
        let window_start = idx.saturating_sub(24);
        let is_valid_case_target = |addr: u64| -> bool {
            addr >= jmp_sec.address
                && addr < jmp_sec_end
                && instructions
                    .binary_search_by_key(&addr, |row| row.address)
                    .is_ok()
        };
        if layout.architecture == Architecture::Arm64
            && let Some(targets) =
                arm64_compact_switch(&instructions[window_start..idx], insn, layout, payload)
            && targets.iter().copied().all(is_valid_case_target)
        {
            jump_refs.extend(targets.into_iter().map(|to| Reference {
                from: insn.address,
                to,
                kind: ReferenceKind::Branch,
            }));
            continue;
        }

        let mut bound: Option<usize> = None;
        let mut table_candidates: Vec<u64> = Vec::new();
        let mut adr_bases: Vec<u64> = Vec::new();
        let mut has_byte_table_load = false;
        let mut has_half_table_load = false;
        let mut arm64_pages: HashMap<String, (u64, u64)> = HashMap::new();

        for prev in &instructions[window_start..idx] {
            if matches!(prev.mnemonic.as_str(), "cmp" | "sub" | "subs")
                && let Some(imm) = prev.operands.split(',').nth(1).and_then(immediate)
                && (1..=512).contains(&imm)
            {
                bound = Some(imm as usize + 1);
            }
            if matches!(
                prev.mnemonic.as_str(),
                "ldrb" | "ldurb" | "ldrsb" | "ldursb"
            ) || (matches!(prev.mnemonic.as_str(), "movsx" | "movzx")
                && prev.operands.contains("byte ptr"))
            {
                has_byte_table_load = true;
            }
            if matches!(
                prev.mnemonic.as_str(),
                "ldrh" | "ldrsh" | "ldurh" | "ldursh"
            ) || (matches!(prev.mnemonic.as_str(), "movsx" | "movzx")
                && prev.operands.contains("word ptr"))
            {
                has_half_table_load = true;
            }
            if layout.architecture == Architecture::Arm64 {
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
            if prev.flow == Flow::Linear
                && let Some(addr) =
                    parse_operand_addr(prev).filter(|&a| layout.file_offset(a).is_some())
            {
                table_candidates.push(addr);
            }
        }

        let max_entries = bound.unwrap_or(64).clamp(2, 513);
        let min_entries = bound.unwrap_or(2);
        'tables: for table_addr in table_candidates.into_iter().rev() {
            // `payload` is already sliced by `layout.slice`, so subtract `layout.slice.start`.
            let Some(base_off) = layout
                .file_offset(table_addr)
                .and_then(|off| off.checked_sub(layout.slice.start))
            else {
                continue;
            };

            let mut rel_bases: Vec<u64> = adr_bases.iter().copied().rev().collect();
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
                    read_u32(off).map(u64::from)
                };
                if let Some(target) = candidate.filter(|&t| is_valid_case_target(t)) {
                    abs_targets.push(target);
                } else {
                    break;
                }
            }
            if abs_targets.len() >= min_entries {
                for to in abs_targets {
                    jump_refs.push(Reference {
                        from: insn.address,
                        to,
                        kind: ReferenceKind::Branch,
                    });
                }
                break 'tables;
            }

            // Encoding 2: Signed 32-bit offsets relative to `adr` base or `table_addr`
            if !has_byte_table_load && !has_half_table_load {
                for &rel_base in &rel_bases {
                    let mut rel32_targets = Vec::new();
                    for i in 0..max_entries {
                        let off = base_off + i * 4;
                        if let Some(raw) = read_u32(off) {
                            let target = rel_base.wrapping_add(raw as i32 as i64 as u64);
                            if is_valid_case_target(target) {
                                rel32_targets.push(target);
                                continue;
                            }
                        }
                        break;
                    }
                    if rel32_targets.len() >= min_entries {
                        for to in rel32_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
                    }
                }
            }

            // Encoding 3: Signed 16-bit scaled offsets (* 4 relative to `rel_base`)
            if !has_byte_table_load {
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
                        let target =
                            rel_base.wrapping_add(i64::from(signed).wrapping_mul(4) as u64);
                        if is_valid_case_target(target) {
                            rel16_targets.push(target);
                        } else {
                            break;
                        }
                    }
                    if rel16_targets.len() >= min_entries {
                        for to in rel16_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
                    }
                }
            }

            // Encoding 4: Unsigned u8/u16 scaled *4 tables (only when ldrb/ldrh precedes branch)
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
                        for to in u16_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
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
                        for to in i16_unscaled_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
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
                        for to in u8_targets {
                            jump_refs.push(Reference {
                                from: insn.address,
                                to,
                                kind: ReferenceKind::Branch,
                            });
                        }
                        break 'tables;
                    }
                    for scale in [4i64, 1i64] {
                        let mut i8_targets = Vec::new();
                        for i in 0..max_entries {
                            let Some(&val) = payload.get(base_off + i) else {
                                break;
                            };
                            let target = rel_base
                                .wrapping_add(i64::from(val as i8).wrapping_mul(scale) as u64);
                            if is_valid_case_target(target) {
                                i8_targets.push(target);
                            } else {
                                break;
                            }
                        }
                        if i8_targets.len() >= min_entries {
                            for to in i8_targets {
                                jump_refs.push(Reference {
                                    from: insn.address,
                                    to,
                                    kind: ReferenceKind::Branch,
                                });
                            }
                            break 'tables;
                        }
                    }
                }
            }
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
        .filter(|s| !s.executable || layout.raw.is_some())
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
        let mut starts = BTreeSet::from([first.address]);
        starts.extend(
            entries
                .into_iter()
                .filter(|entry| locations.contains(entry)),
        );
        let mut index = 0;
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
                index += 2;
                continue;
            }
            if let Some(next) = instructions.get(index + 1)
                && (matches!(
                    instruction.flow,
                    Flow::Conditional | Flow::Jump | Flow::Return
                ) || instruction
                    .address
                    .saturating_add(u64::from(instruction.size))
                    != next.address)
            {
                starts.insert(next.address);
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
        let by_start: BTreeMap<_, _> = nodes
            .iter()
            .enumerate()
            .map(|(index, node)| (node.address, index))
            .collect();
        let mut edges = Vec::new();
        for (index, node) in nodes.iter().enumerate() {
            let end_idx = node.instructions.end - 1 - base_index;
            let last_row = &instructions[end_idx];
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
            if !matches!(branch_row.flow, Flow::Jump | Flow::Return)
                && nodes.get(index + 1).is_some_and(|next| {
                    last_row.address.saturating_add(u64::from(last_row.size)) == next.address
                })
            {
                edges.push(GraphEdge {
                    from: index,
                    to: index + 1,
                    kind: EdgeKind::Fallthrough,
                });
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
    fn all_raw_processor_modes_decode_an_instruction() {
        let fixtures: [(Architecture, &[u8], &str); 33] = [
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
}
