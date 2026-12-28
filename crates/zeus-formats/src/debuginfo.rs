//! Pure-Rust DWARF (`gimli`) and Windows PDB (`pdb`) debug-information loaders.

use crate::demangle;
use gimli::{
    AttributeValue, BaseAddresses, BigEndian, DebugInfoOffset, DebuggingInformationEntry, Dwarf,
    EhFrame, EndianSlice, LittleEndian, Reader, RunTimeEndian, Unit, UnitOffset, UnwindSection,
};
use pdb::{
    FallibleIterator, MachineType, PDB, PrimitiveKind, SymbolData, SymbolIndex, TypeData,
    TypeFinder, TypeIndex, Variant,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap, HashSet},
    io::Cursor,
    ops::Range,
    path::{Path, PathBuf},
    sync::{Mutex, OnceLock},
};
use zeus_core::arch::{Endian, Layout, Symbol, SymbolKind};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugInlinedCall {
    pub name: String,
    pub low_pc: u64,
    pub high_pc: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub call_line: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugFunction {
    pub name: String,
    pub demangled: Option<String>,
    pub low_pc: u64,
    pub high_pc: Option<u64>,
    pub source_file: Option<String>,
    pub line: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub returns_void: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub prototype: Option<DebugPrototype>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub locals: Vec<DebugField>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub inlined: Vec<DebugInlinedCall>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugPrototype {
    pub result: (String, Option<u64>),
    pub parameters: Vec<DebugField>,
    pub variadic: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugField {
    pub name: String,
    pub type_name: String,
    pub offset: Option<u64>,
    pub byte_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub array_lengths: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bit_size: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugEnumVariant {
    pub name: String,
    pub value: i64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugType {
    pub name: String,
    pub kind: String,
    pub byte_size: Option<u64>,
    #[serde(default)]
    pub fields: Vec<DebugField>,
    #[serde(default)]
    pub variants: Vec<DebugEnumVariant>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub underlying_type: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugGlobal {
    pub name: String,
    pub address: u64,
    pub type_name: String,
    pub byte_size: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugInfo {
    pub format: String,
    pub functions: Vec<DebugFunction>,
    pub types: Vec<DebugType>,
    pub source_files: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub line_rows: Vec<DebugLineRow>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub globals: Vec<DebugGlobal>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugLineRow {
    pub address: u64,
    pub file: String,
    pub line: u32,
}

/// Extract function starts from an ELF/Mach-O `.eh_frame` section via pure-Rust `gimli`.
pub fn parse_eh_frame_starts(
    eh_frame_bytes: &[u8],
    eh_frame_vaddr: u64,
    endian: Endian,
    address_size: u8,
) -> Vec<u64> {
    let mut starts: Vec<_> = eh_frame_ranges(eh_frame_bytes, eh_frame_vaddr, endian, address_size)
        .into_iter()
        .map(|frame| frame.range.start)
        .collect();
    starts.sort_unstable();
    starts.dedup();
    starts
}

pub(crate) struct EhFrameRange {
    pub range: Range<u64>,
    pub lsda: Option<u64>,
    pub is_cold_split: bool,
}

pub(crate) fn eh_frame_ranges(
    eh_frame_bytes: &[u8],
    eh_frame_vaddr: u64,
    endian: Endian,
    address_size: u8,
) -> Vec<EhFrameRange> {
    let mut ranges = Vec::new();
    match endian {
        Endian::Little => {
            collect_eh_frame(
                EhFrame::new(eh_frame_bytes, LittleEndian),
                eh_frame_vaddr,
                address_size,
                &mut ranges,
            );
        }
        Endian::Big => {
            collect_eh_frame(
                EhFrame::new(eh_frame_bytes, BigEndian),
                eh_frame_vaddr,
                address_size,
                &mut ranges,
            );
        }
    }
    ranges
}

fn collect_eh_frame<R: Reader<Offset = usize>>(
    mut eh_frame: EhFrame<R>,
    eh_frame_vaddr: u64,
    address_size: u8,
    out: &mut Vec<EhFrameRange>,
) {
    eh_frame.set_address_size(address_size);
    let bases = BaseAddresses::default().set_eh_frame(eh_frame_vaddr);
    let mut entries = eh_frame.entries(&bases);
    let mut cies = BTreeMap::new();
    let mut cie_cold = BTreeMap::new();
    while let Ok(Some(entry)) = entries.next() {
        match entry {
            gimli::CieOrFde::Cie(cie) => {
                let mut reg_ops = 0usize;
                let mut cfa_ops = 0usize;
                let mut insns = cie.instructions(&eh_frame, &bases);
                while let Ok(Some(inst)) = insns.next() {
                    match inst {
                        gimli::CallFrameInstruction::Offset { .. }
                        | gimli::CallFrameInstruction::ValOffset { .. }
                        | gimli::CallFrameInstruction::Register { .. } => {
                            reg_ops += 1;
                        }
                        gimli::CallFrameInstruction::DefCfa { .. }
                        | gimli::CallFrameInstruction::DefCfaRegister { .. }
                        | gimli::CallFrameInstruction::DefCfaOffset { .. } => {
                            cfa_ops += 1;
                        }
                        _ => {}
                    }
                }
                let is_cold = reg_ops >= 2 || cfa_ops >= 2;
                cie_cold.insert(cie.offset(), is_cold);
                cies.insert(cie.offset(), cie);
            }
            gimli::CieOrFde::Fde(partial) => {
                if let Ok(fde) = partial.parse(|_, _, offset| {
                    cies.get(&offset.0)
                        .cloned()
                        .ok_or(gimli::Error::NoUnwindInfoForAddress)
                }) {
                    let start = fde.initial_address();
                    if start != 0
                        && let Some(end) = start.checked_add(fde.len())
                    {
                        let cie_is_cold =
                            cie_cold.get(&fde.cie().offset()).copied().unwrap_or(false);
                        let mut pc_delta = 0u64;
                        let mut def_cfa_at_zero = false;
                        let mut def_cfa_at_le1 = false;
                        let mut offsets_at_zero = 0usize;
                        let mut offsets_at_le1 = 0usize;
                        let mut insns = fde.instructions(&eh_frame, &bases);
                        let code_align = fde.cie().code_alignment_factor();
                        while let Ok(Some(inst)) = insns.next() {
                            match inst {
                                gimli::CallFrameInstruction::AdvanceLoc { delta } => {
                                    pc_delta =
                                        pc_delta.saturating_add(u64::from(delta) * code_align);
                                }
                                gimli::CallFrameInstruction::SetLoc { address } => {
                                    if address >= start {
                                        pc_delta = address - start;
                                    }
                                }
                                gimli::CallFrameInstruction::DefCfa { .. }
                                | gimli::CallFrameInstruction::DefCfaRegister { .. } => {
                                    if pc_delta == 0 {
                                        def_cfa_at_zero = true;
                                    }
                                    if pc_delta <= 1 {
                                        def_cfa_at_le1 = true;
                                    }
                                }
                                gimli::CallFrameInstruction::Offset { .. }
                                | gimli::CallFrameInstruction::ValOffset { .. }
                                | gimli::CallFrameInstruction::Register { .. } => {
                                    if pc_delta == 0 {
                                        offsets_at_zero += 1;
                                    }
                                    if pc_delta <= 1 {
                                        offsets_at_le1 += 1;
                                    }
                                }
                                _ => {}
                            }
                        }
                        let is_cold_split = cie_is_cold
                            || def_cfa_at_zero
                            || offsets_at_zero > 0
                            || (def_cfa_at_le1 && offsets_at_le1 >= 2);
                        out.push(EhFrameRange {
                            range: start..end,
                            lsda: fde.lsda().and_then(|pointer| match pointer {
                                gimli::Pointer::Direct(address) => Some(address),
                                gimli::Pointer::Indirect(_) => None,
                            }),
                            is_cold_split,
                        });
                    }
                }
            }
        }
    }
}

/// Parse DWARF debug info directly from sections present in a parsed `Layout`.
pub fn parse_dwarf_from_layout(bytes: &[u8], layout: &Layout) -> Option<DebugInfo> {
    let payload = bytes.get(layout.slice.clone())?;
    parse_dwarf_from_payload(payload, layout)
}

/// Parse DWARF debug info from a slice payload matching `section.offset` values in `layout`.
pub fn parse_dwarf_from_payload(payload: &[u8], layout: &Layout) -> Option<DebugInfo> {
    let sections = dwarf_sections(payload, layout);
    if !sections.contains_key(".debug_info") {
        return None;
    }
    parse_dwarf(&sections, layout.endian).ok()
}

fn dwarf_sections<'a>(payload: &'a [u8], layout: &'a Layout) -> BTreeMap<String, &'a [u8]> {
    let mut sections: BTreeMap<_, _> = layout
        .dwarf_sections
        .iter()
        .filter_map(|(name, range)| Some((name.clone(), payload.get(range.clone())?)))
        .collect();
    for (name, bytes) in &layout.dwarf_decompressed {
        sections.insert(name.clone(), bytes.as_ref());
    }
    for section in &layout.sections {
        if section.name.starts_with(".debug_") || section.name.starts_with("__debug_") {
            let normalized = section
                .name
                .strip_prefix("__")
                .map(|rest| format!(".{rest}"))
                .unwrap_or_else(|| section.name.clone());
            sections
                .entry(normalized)
                .or_insert_with(|| section.bytes(payload));
        }
    }
    sections
}

/// Parse DWARF sections (`.debug_info`, `.debug_abbrev`, `.debug_str`, `.debug_line`, ...).
pub fn parse_dwarf(
    sections: &BTreeMap<String, &[u8]>,
    endian: Endian,
) -> Result<DebugInfo, String> {
    let mut info = DebugInfo {
        format: "DWARF".into(),
        ..Default::default()
    };
    let mut files = BTreeSet::new();
    visit_dwarf_units(sections, endian, |unit| {
        info.functions.extend(unit.functions);
        info.types.extend(unit.types);
        info.globals.extend(unit.globals);
        info.source_files.extend(
            unit.source_files
                .into_iter()
                .filter(|file| files.insert(file.clone())),
        );
        Ok(())
    })?;
    Ok(info)
}

/// Extract address -> `(file, line)` rows from DWARF `.debug_line` tables in `layout`.
pub fn parse_dwarf_line_rows(bytes: &[u8], layout: &Layout) -> Vec<DebugLineRow> {
    let Some(payload) = bytes.get(layout.slice.clone()) else {
        return Vec::new();
    };
    let sections = dwarf_sections(payload, layout);
    if !sections.contains_key(".debug_line") || !sections.contains_key(".debug_info") {
        return Vec::new();
    }
    let Ok(dwarf) = load_dwarf(&sections, layout.endian) else {
        return Vec::new();
    };
    let mut rows_out = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        let Some(program) = unit.line_program.clone() else {
            continue;
        };
        let mut rows = program.rows();
        while let Ok(Some((hdr, row))) = rows.next_row() {
            if row.end_sequence() {
                continue;
            }
            let Some(line) = row.line().map(|l| l.get() as u32) else {
                continue;
            };
            let file = row
                .file(hdr)
                .and_then(|f| dwarf.attr_string(&unit, f.path_name()).ok())
                .map(|s| s.to_string_lossy().into_owned())
                .unwrap_or_default();
            rows_out.push(DebugLineRow {
                address: row.address(),
                file,
                line,
            });
        }
    }
    rows_out.sort_by_key(|r| r.address);
    rows_out.dedup_by_key(|r| r.address);
    rows_out
}

/// Emit types one compilation unit at a time from borrowed debug sections.
pub fn visit_dwarf_types(
    bytes: &[u8],
    layout: &Layout,
    mut visit: impl FnMut(DebugType) -> Result<(), String>,
) -> Result<(), String> {
    let Some(payload) = bytes.get(layout.slice.clone()) else {
        return Ok(());
    };
    let sections = dwarf_sections(payload, layout);
    if !sections.contains_key(".debug_info") {
        return Ok(());
    }
    visit_dwarf_units(&sections, layout.endian, |unit| {
        for ty in unit.types {
            visit(ty)?;
        }
        Ok(())
    })
}

pub(crate) fn dwarf_functions_from_payload(payload: &[u8], layout: &Layout) -> Vec<DebugFunction> {
    let sections = dwarf_sections(payload, layout);
    if !sections.contains_key(".debug_info") {
        return Vec::new();
    }
    let Ok(dwarf) = load_dwarf(&sections, layout.endian) else {
        return Vec::new();
    };
    let mut functions = Vec::new();
    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        let mut entries = unit.entries();
        while let Ok(Some(entry)) = entries.next_dfs() {
            if entry.tag() == gimli::DW_TAG_subprogram {
                functions.extend(extract_dwarf_subprogram(
                    &dwarf,
                    &unit,
                    std::slice::from_ref(&unit),
                    entry,
                    &[],
                ));
            }
        }
    }
    functions
}

fn load_dwarf<'a>(
    sections: &BTreeMap<String, &'a [u8]>,
    endian: Endian,
) -> Result<Dwarf<EndianSlice<'a, RunTimeEndian>>, String> {
    let rt_endian = match endian {
        Endian::Little => RunTimeEndian::Little,
        Endian::Big => RunTimeEndian::Big,
    };
    let load = |id: gimli::SectionId| -> Result<EndianSlice<'_, RunTimeEndian>, gimli::Error> {
        let data = sections.get(id.name()).copied().unwrap_or(&[]);
        Ok(EndianSlice::new(data, rt_endian))
    };
    Dwarf::load(load).map_err(|e| format!("Failed to load DWARF sections: {e}"))
}

fn attr_type_ref<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
    val: Option<AttributeValue<R>>,
) -> Option<DebugInfoOffset<usize>> {
    match val? {
        AttributeValue::UnitRef(off) => off.to_debug_info_offset(&unit.header),
        AttributeValue::DebugInfoRef(off) => Some(off),
        _ => None,
    }
}

struct DwarfMeta<'a> {
    stubs: &'a HashMap<DebugInfoOffset<usize>, DwarfTypeStub>,
    abstract_names: &'a HashMap<DebugInfoOffset<usize>, String>,
    abstract_types: &'a HashMap<DebugInfoOffset<usize>, DebugInfoOffset<usize>>,
    abstract_links: &'a HashMap<DebugInfoOffset<usize>, DebugInfoOffset<usize>>,
    anon_aggregates: &'a mut HashMap<DebugInfoOffset<usize>, DebugType>,
}

fn dwarf_global_addr<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
    entry: &DebuggingInformationEntry<R>,
) -> Option<u64> {
    let AttributeValue::Exprloc(expr) = entry.attr_value(gimli::DW_AT_location)? else {
        return None;
    };
    let mut ops = expr.operations(unit.encoding());
    if let Ok(Some(gimli::Operation::Address { address })) = ops.next()
        && matches!(ops.next(), Ok(None))
        && address != 0
    {
        return Some(address);
    }
    None
}

fn unwrap_qualifiers(
    mut off: DebugInfoOffset<usize>,
    stubs: &HashMap<DebugInfoOffset<usize>, DwarfTypeStub>,
) -> DebugInfoOffset<usize> {
    for _ in 0..8 {
        let Some(stub) = stubs.get(&off) else {
            break;
        };
        if matches!(
            stub.tag,
            gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type
        ) && let Some(inner) = stub.inner
        {
            off = inner;
        } else {
            break;
        }
    }
    off
}

fn visit_dwarf_units(
    sections: &BTreeMap<String, &[u8]>,
    endian: Endian,
    mut visit: impl FnMut(DebugInfo) -> Result<(), String>,
) -> Result<(), String> {
    let dwarf = load_dwarf(sections, endian)?;

    let mut units_vec = Vec::new();
    let mut unit_headers = dwarf.units();
    while let Ok(Some(header)) = unit_headers.next() {
        if let Ok(unit) = dwarf.unit(header) {
            units_vec.push(unit);
        }
    }

    let mut global_stubs = HashMap::<DebugInfoOffset<usize>, DwarfTypeStub>::new();
    let mut abstract_names = HashMap::<DebugInfoOffset<usize>, String>::new();
    let mut abstract_types = HashMap::<DebugInfoOffset<usize>, DebugInfoOffset<usize>>::new();
    let mut abstract_links = HashMap::<DebugInfoOffset<usize>, DebugInfoOffset<usize>>::new();
    for unit in &units_vec {
        let mut entries = unit.entries();
        while let Ok(Some(entry)) = entries.next_dfs() {
            let tag = entry.tag();
            let Some(global_off) = entry.offset().to_debug_info_offset(&unit.header) else {
                continue;
            };
            if matches!(
                tag,
                gimli::DW_TAG_subprogram | gimli::DW_TAG_formal_parameter | gimli::DW_TAG_variable
            ) {
                if let Some(origin) = dwarf_die_origin(unit, entry) {
                    abstract_links.insert(global_off, origin);
                }
                if let Some(raw_name) = entry
                    .attr_value(gimli::DW_AT_linkage_name)
                    .or_else(|| entry.attr_value(gimli::DW_AT_MIPS_linkage_name))
                    .or_else(|| entry.attr_value(gimli::DW_AT_name))
                    .and_then(|v| dwarf.attr_string(unit, v).ok())
                    .map(|s| s.to_string_lossy().into_owned())
                    .filter(|s| !s.is_empty())
                {
                    abstract_names.insert(global_off, raw_name);
                }
                if let Some(ty_off) = attr_type_ref(unit, entry.attr_value(gimli::DW_AT_type)) {
                    abstract_types.insert(global_off, ty_off);
                }
            }
            if matches!(
                tag,
                gimli::DW_TAG_base_type
                    | gimli::DW_TAG_pointer_type
                    | gimli::DW_TAG_reference_type
                    | gimli::DW_TAG_const_type
                    | gimli::DW_TAG_volatile_type
                    | gimli::DW_TAG_restrict_type
                    | gimli::DW_TAG_typedef
                    | gimli::DW_TAG_structure_type
                    | gimli::DW_TAG_union_type
                    | gimli::DW_TAG_class_type
                    | gimli::DW_TAG_enumeration_type
                    | gimli::DW_TAG_array_type
            ) {
                let name = dwarf_entry_name(&dwarf, unit, entry);
                let byte_size = entry
                    .attr_value(gimli::DW_AT_byte_size)
                    .and_then(|v| v.udata_value())
                    .or_else(|| {
                        matches!(
                            tag,
                            gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type
                        )
                        .then_some(u64::from(unit.encoding().address_size))
                    });
                let inner = attr_type_ref(unit, entry.attr_value(gimli::DW_AT_type));
                global_stubs.insert(
                    global_off,
                    DwarfTypeStub {
                        tag,
                        name,
                        byte_size,
                        inner,
                        array_lengths: if tag == gimli::DW_TAG_array_type {
                            dwarf_array_lengths(unit, entry.offset())
                                .filter(|lengths| !lengths.is_empty())
                                .unwrap_or_else(|| vec![0])
                        } else {
                            Vec::new()
                        },
                    },
                );
            }
        }
    }

    let mut anon_aggregates = HashMap::<DebugInfoOffset<usize>, DebugType>::new();
    let mut meta = DwarfMeta {
        stubs: &global_stubs,
        abstract_names: &abstract_names,
        abstract_types: &abstract_types,
        abstract_links: &abstract_links,
        anon_aggregates: &mut anon_aggregates,
    };

    for unit in &units_vec {
        let mut info = DebugInfo::default();
        let mut unit_files = Vec::new();
        if let Some(ref line_program) = unit.line_program {
            let header = line_program.header();
            for file in header.file_names() {
                if let Ok(name) = dwarf.attr_string(unit, file.path_name()) {
                    let s = name.to_string_lossy().into_owned();
                    if !info.source_files.contains(&s) {
                        info.source_files.push(s.clone());
                    }
                    unit_files.push(s);
                }
            }
        }

        if let Ok(mut tree) = unit.entries_tree(None)
            && let Ok(root) = tree.root()
        {
            walk_dwarf_tree(
                &dwarf,
                unit,
                &units_vec,
                root,
                &unit_files,
                &mut meta,
                &mut info,
                0,
            );
        }
        visit(info)?;
    }

    Ok(())
}

#[derive(Clone)]
struct DwarfTypeStub {
    tag: gimli::DwTag,
    name: Option<String>,
    byte_size: Option<u64>,
    inner: Option<DebugInfoOffset<usize>>,
    array_lengths: Vec<u64>,
}

fn dwarf_array_lengths<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
    offset: UnitOffset<usize>,
) -> Option<Vec<u64>> {
    let mut tree = unit.entries_tree(Some(offset)).ok()?;
    let mut children = tree.root().ok()?.children();
    let mut lengths = Vec::new();
    while let Some(node) = children.next().ok()? {
        let entry = node.entry();
        if entry.tag() != gimli::DW_TAG_subrange_type {
            continue;
        }
        let len = entry
            .attr_value(gimli::DW_AT_count)
            .and_then(|v| v.udata_value())
            .or_else(|| {
                let upper = entry.attr_value(gimli::DW_AT_upper_bound)?.udata_value()?;
                let lower = entry
                    .attr_value(gimli::DW_AT_lower_bound)
                    .and_then(|v| v.udata_value())
                    .unwrap_or(0);
                upper.checked_sub(lower)?.checked_add(1)
            })?;
        lengths.push(len);
        if lengths.len() > 16 {
            return None;
        }
    }
    Some(lengths)
}

fn resolved_array_lengths(
    mut at: DebugInfoOffset<usize>,
    stubs: &HashMap<DebugInfoOffset<usize>, DwarfTypeStub>,
) -> Vec<u64> {
    let mut levels = Vec::new();
    for _ in 0..16 {
        let Some(stub) = stubs.get(&at) else { break };
        levels.extend(stub.array_lengths.iter().copied());
        if !matches!(
            stub.tag,
            gimli::DW_TAG_typedef
                | gimli::DW_TAG_array_type
                | gimli::DW_TAG_const_type
                | gimli::DW_TAG_volatile_type
                | gimli::DW_TAG_restrict_type
        ) || levels.len() >= 16
        {
            break;
        }
        let Some(next) = stub.inner else { break };
        at = next;
    }
    levels
}

fn resolve_dwarf_type(
    offset: DebugInfoOffset<usize>,
    stubs: &HashMap<DebugInfoOffset<usize>, DwarfTypeStub>,
    depth: usize,
) -> (String, Option<u64>) {
    if depth > 8 {
        return ("void *".into(), None);
    }
    let Some(stub) = stubs.get(&offset) else {
        return ("uintptr_t".into(), None);
    };
    match stub.tag {
        gimli::DW_TAG_pointer_type | gimli::DW_TAG_reference_type => {
            if let Some(inner) = stub.inner {
                let (base, size) = resolve_dwarf_type(inner, stubs, depth + 1);
                let base = match (base.as_str(), size) {
                    ("long" | "long int", Some(4)) => "int32_t".into(),
                    ("long" | "long int", Some(8)) => "int64_t".into(),
                    ("unsigned long" | "unsigned long int" | "long unsigned int", Some(4)) => {
                        "uint32_t".into()
                    }
                    ("unsigned long" | "unsigned long int" | "long unsigned int", Some(8)) => {
                        "uint64_t".into()
                    }
                    _ => base,
                };
                if base.ends_with('*') {
                    (format!("{base}*"), stub.byte_size)
                } else {
                    (format!("{base} *"), stub.byte_size)
                }
            } else {
                ("void *".into(), stub.byte_size)
            }
        }
        gimli::DW_TAG_const_type | gimli::DW_TAG_volatile_type | gimli::DW_TAG_restrict_type => {
            if let Some(inner) = stub.inner {
                resolve_dwarf_type(inner, stubs, depth + 1)
            } else {
                ("void".into(), stub.byte_size)
            }
        }
        gimli::DW_TAG_typedef => {
            if let Some(name) = &stub.name {
                let size = stub.byte_size.or_else(|| {
                    stub.inner
                        .and_then(|inner| resolve_dwarf_type(inner, stubs, depth + 1).1)
                });
                (name.clone(), size)
            } else if let Some(inner) = stub.inner {
                resolve_dwarf_type(inner, stubs, depth + 1)
            } else {
                ("int".into(), stub.byte_size)
            }
        }
        gimli::DW_TAG_array_type => {
            if let Some(inner) = stub.inner {
                let (elem, sz) = resolve_dwarf_type(inner, stubs, depth + 1);
                (elem, stub.byte_size.or(sz))
            } else {
                ("uint8_t".into(), stub.byte_size)
            }
        }
        _ => (
            stub.name.clone().unwrap_or_else(|| "uint64_t".into()),
            stub.byte_size,
        ),
    }
}

fn dwarf_member_offset<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
    entry: &DebuggingInformationEntry<R>,
) -> Option<u64> {
    let val = entry.attr_value(gimli::DW_AT_data_member_location)?;
    if let Some(u) = val.udata_value() {
        return Some(u);
    }
    if let AttributeValue::Exprloc(expr) = val {
        let mut ops = expr.operations(unit.encoding());
        if let Ok(Some(gimli::Operation::PlusConstant { value })) = ops.next()
            && matches!(ops.next(), Ok(None))
        {
            return Some(value);
        }
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn collect_subprogram_children<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &Unit<R>,
    units: &[Unit<R>],
    node: gimli::EntriesTreeNode<'_, '_, R>,
    unit_files: &[String],
    meta: &mut DwarfMeta<'_>,
    info: &mut DebugInfo,
    prototype: &mut Option<DebugPrototype>,
    locals: &mut Vec<DebugField>,
    inlined: &mut Vec<DebugInlinedCall>,
    depth: usize,
) {
    if depth >= 256 {
        return;
    }
    let mut children = node.children();
    while let Ok(Some(child)) = children.next() {
        let entry = child.entry();
        match entry.tag() {
            gimli::DW_TAG_formal_parameter => {
                if let Some(proto) = prototype.as_mut() {
                    let ty_off =
                        attr_type_ref(unit, entry.attr_value(gimli::DW_AT_type)).or_else(|| {
                            let origin = dwarf_die_origin(unit, entry)?;
                            resolve_abstract_chain(origin, meta.abstract_types, meta.abstract_links)
                                .copied()
                        });
                    if let Some(off) = ty_off
                        && meta.stubs.contains_key(&off)
                    {
                        let (type_name, byte_size) = resolve_dwarf_type(off, meta.stubs, 0);
                        let pname = dwarf_entry_name(dwarf, unit, entry)
                            .or_else(|| {
                                let origin = dwarf_die_origin(unit, entry)?;
                                resolve_abstract_chain(
                                    origin,
                                    meta.abstract_names,
                                    meta.abstract_links,
                                )
                                .cloned()
                            })
                            .unwrap_or_else(|| format!("arg{}", proto.parameters.len()));
                        proto.parameters.push(DebugField {
                            name: pname,
                            type_name,
                            offset: None,
                            byte_size,
                            array_lengths: Vec::new(),
                            bit_size: None,
                        });
                    } else {
                        *prototype = None;
                    }
                }
            }
            gimli::DW_TAG_unspecified_parameters => {
                if let Some(proto) = prototype.as_mut() {
                    proto.variadic = true;
                }
            }
            gimli::DW_TAG_variable => {
                let var_name = dwarf_entry_name(dwarf, unit, entry).or_else(|| {
                    let origin = dwarf_die_origin(unit, entry)?;
                    resolve_abstract_chain(origin, meta.abstract_names, meta.abstract_links)
                        .cloned()
                });
                if let Some(var_name) = var_name
                    && locals.len() < 512
                {
                    let ty_off =
                        attr_type_ref(unit, entry.attr_value(gimli::DW_AT_type)).or_else(|| {
                            let origin = dwarf_die_origin(unit, entry)?;
                            resolve_abstract_chain(origin, meta.abstract_types, meta.abstract_links)
                                .copied()
                        });
                    let (type_name, byte_size, array_lengths) = match ty_off {
                        Some(off) if meta.stubs.contains_key(&off) => {
                            let (tn, sz) = resolve_dwarf_type(off, meta.stubs, 0);
                            (tn, sz, resolved_array_lengths(off, meta.stubs))
                        }
                        _ => ("uintptr_t".into(), None, Vec::new()),
                    };
                    locals.push(DebugField {
                        name: var_name,
                        type_name,
                        offset: None,
                        byte_size,
                        array_lengths,
                        bit_size: None,
                    });
                }
            }
            gimli::DW_TAG_inlined_subroutine => {
                if inlined.len() < 512
                    && let Some((low_pc, high_pc)) = extract_die_pc_range(dwarf, unit, entry)
                {
                    let name = dwarf_entry_name(dwarf, unit, entry)
                        .or_else(|| {
                            let origin = dwarf_die_origin(unit, entry)?;
                            resolve_abstract_chain(origin, meta.abstract_names, meta.abstract_links)
                                .cloned()
                        })
                        .unwrap_or_else(|| format!("inlined_0x{low_pc:X}"));
                    let call_file = entry
                        .attr_value(gimli::DW_AT_call_file)
                        .and_then(|v| v.udata_value())
                        .and_then(|idx| idx.checked_sub(1))
                        .and_then(|idx| unit_files.get(idx as usize).cloned());
                    let call_line = entry
                        .attr_value(gimli::DW_AT_call_line)
                        .and_then(|v| v.udata_value());
                    inlined.push(DebugInlinedCall {
                        name,
                        low_pc,
                        high_pc,
                        call_file,
                        call_line,
                    });
                }
                collect_subprogram_children(
                    dwarf,
                    unit,
                    units,
                    child,
                    unit_files,
                    meta,
                    info,
                    &mut None,
                    locals,
                    inlined,
                    depth + 1,
                );
            }
            gimli::DW_TAG_lexical_block => {
                collect_subprogram_children(
                    dwarf,
                    unit,
                    units,
                    child,
                    unit_files,
                    meta,
                    info,
                    &mut None,
                    locals,
                    inlined,
                    depth + 1,
                );
            }
            _ => {
                walk_dwarf_tree(dwarf, unit, units, child, unit_files, meta, info, depth + 1);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_dwarf_tree<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &Unit<R>,
    units: &[Unit<R>],
    node: gimli::EntriesTreeNode<'_, '_, R>,
    unit_files: &[String],
    meta: &mut DwarfMeta<'_>,
    info: &mut DebugInfo,
    depth: usize,
) {
    if depth >= 256 {
        return;
    }
    let tag = node.entry().tag();
    match tag {
        gimli::DW_TAG_subprogram => {
            let mut function = extract_dwarf_subprogram_with_meta(
                dwarf,
                unit,
                units,
                node.entry(),
                unit_files,
                Some(meta.abstract_names),
                Some(meta.abstract_links),
            );
            let ret_type_off = attr_type_ref(unit, node.entry().attr_value(gimli::DW_AT_type))
                .or_else(|| {
                    let origin = dwarf_die_origin(unit, node.entry())?;
                    resolve_abstract_chain(origin, meta.abstract_types, meta.abstract_links)
                        .copied()
                });
            let mut prototype = function.as_ref().and_then(|func| {
                if node
                    .entry()
                    .attr_value(gimli::DW_AT_calling_convention)
                    .is_some_and(|convention| {
                        !matches!(
                            convention,
                            AttributeValue::CallingConvention(gimli::DW_CC_normal)
                        )
                    })
                {
                    return None;
                }
                let result = match ret_type_off {
                    Some(offset) if meta.stubs.contains_key(&offset) => {
                        resolve_dwarf_type(offset, meta.stubs, 0)
                    }
                    None if func.returns_void == Some(true) => ("void".into(), Some(0)),
                    _ => return None,
                };
                Some(DebugPrototype {
                    result,
                    parameters: Vec::new(),
                    variadic: false,
                })
            });
            let mut locals = Vec::new();
            let mut inlined = Vec::new();
            collect_subprogram_children(
                dwarf,
                unit,
                units,
                node,
                unit_files,
                meta,
                info,
                &mut prototype,
                &mut locals,
                &mut inlined,
                depth + 1,
            );
            if let Some(func) = &mut function {
                func.prototype = prototype;
                func.locals = locals;
                func.inlined = inlined;
            }
            info.functions.extend(function);
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_class_type => {
            let die_off = node.entry().offset().to_debug_info_offset(&unit.header);
            let name = dwarf_entry_name(dwarf, unit, node.entry());
            let byte_size = node
                .entry()
                .attr_value(gimli::DW_AT_byte_size)
                .and_then(|v| v.udata_value());
            let kind = if tag == gimli::DW_TAG_union_type {
                "union"
            } else {
                "struct"
            };
            let mut fields = Vec::new();
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                let ctag = child.entry().tag();
                if ctag == gimli::DW_TAG_member {
                    let fname = dwarf_entry_name(dwarf, unit, child.entry())
                        .unwrap_or_else(|| format!("field_{}", fields.len()));
                    let (type_name, fsize, array_lengths) =
                        match attr_type_ref(unit, child.entry().attr_value(gimli::DW_AT_type)) {
                            Some(off) => {
                                let (name, size) = resolve_dwarf_type(off, meta.stubs, 0);
                                (name, size, resolved_array_lengths(off, meta.stubs))
                            }
                            _ => ("uint64_t".into(), None, Vec::new()),
                        };
                    let offset = dwarf_member_offset(unit, child.entry());
                    fields.push(DebugField {
                        name: fname,
                        type_name,
                        offset,
                        byte_size: fsize,
                        array_lengths,
                        bit_size: child
                            .entry()
                            .attr_value(gimli::DW_AT_bit_size)
                            .and_then(|value| value.udata_value()),
                    });
                } else {
                    walk_dwarf_tree(dwarf, unit, units, child, unit_files, meta, info, depth + 1);
                }
            }
            if let Some(name) = name {
                info.types.push(DebugType {
                    name,
                    kind: kind.into(),
                    byte_size,
                    fields,
                    variants: Vec::new(),
                    underlying_type: None,
                });
            } else if !fields.is_empty()
                && let Some(off) = die_off
            {
                meta.anon_aggregates.insert(
                    off,
                    DebugType {
                        name: String::new(),
                        kind: kind.into(),
                        byte_size,
                        fields,
                        variants: Vec::new(),
                        underlying_type: None,
                    },
                );
            }
        }
        gimli::DW_TAG_enumeration_type => {
            let die_off = node.entry().offset().to_debug_info_offset(&unit.header);
            let name = dwarf_entry_name(dwarf, unit, node.entry());
            let byte_size = node
                .entry()
                .attr_value(gimli::DW_AT_byte_size)
                .and_then(|v| v.udata_value());
            let mut variants = Vec::new();
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                if child.entry().tag() == gimli::DW_TAG_enumerator
                    && let Some(vname) = dwarf_entry_name(dwarf, unit, child.entry())
                {
                    let val = child
                        .entry()
                        .attr_value(gimli::DW_AT_const_value)
                        .and_then(|v| {
                            v.sdata_value()
                                .or_else(|| v.udata_value().map(|u| u as i64))
                        })
                        .unwrap_or(variants.len() as i64);
                    variants.push(DebugEnumVariant {
                        name: vname,
                        value: val,
                    });
                }
            }
            if let Some(name) = name {
                info.types.push(DebugType {
                    name,
                    kind: "enum".into(),
                    byte_size,
                    fields: Vec::new(),
                    variants,
                    underlying_type: None,
                });
            } else if !variants.is_empty()
                && let Some(off) = die_off
            {
                meta.anon_aggregates.insert(
                    off,
                    DebugType {
                        name: String::new(),
                        kind: "enum".into(),
                        byte_size,
                        fields: Vec::new(),
                        variants,
                        underlying_type: None,
                    },
                );
            }
        }
        gimli::DW_TAG_typedef => {
            if let Some(name) = dwarf_entry_name(dwarf, unit, node.entry()) {
                let mut byte_size = node
                    .entry()
                    .attr_value(gimli::DW_AT_byte_size)
                    .and_then(|v| v.udata_value());
                let raw_target = attr_type_ref(unit, node.entry().attr_value(gimli::DW_AT_type));
                if let Some(off) = raw_target
                    && let Some(anon) = meta
                        .anon_aggregates
                        .get(&unwrap_qualifiers(off, meta.stubs))
                        .cloned()
                {
                    info.types.push(DebugType {
                        name,
                        kind: anon.kind,
                        byte_size: byte_size.or(anon.byte_size),
                        fields: anon.fields,
                        variants: anon.variants,
                        underlying_type: None,
                    });
                } else {
                    let underlying_type = raw_target.map(|off| {
                        let (target_name, target_size) = resolve_dwarf_type(off, meta.stubs, 0);
                        byte_size = byte_size.or(target_size);
                        target_name
                    });
                    info.types.push(DebugType {
                        name,
                        kind: "typedef".into(),
                        byte_size,
                        fields: Vec::new(),
                        variants: Vec::new(),
                        underlying_type,
                    });
                }
            }
        }
        gimli::DW_TAG_variable => {
            if let Some(address) = dwarf_global_addr(unit, node.entry()) {
                let name = node
                    .entry()
                    .attr_value(gimli::DW_AT_linkage_name)
                    .or_else(|| node.entry().attr_value(gimli::DW_AT_MIPS_linkage_name))
                    .or_else(|| node.entry().attr_value(gimli::DW_AT_name))
                    .and_then(|v| dwarf.attr_string(unit, v).ok())
                    .and_then(|s| s.to_string_lossy().ok().map(|c| c.into_owned()))
                    .filter(|s| !s.is_empty())
                    .or_else(|| {
                        let origin = dwarf_die_origin(unit, node.entry())?;
                        resolve_abstract_chain(origin, meta.abstract_names, meta.abstract_links)
                            .cloned()
                    });
                let ty_off = attr_type_ref(unit, node.entry().attr_value(gimli::DW_AT_type))
                    .or_else(|| {
                        let origin = dwarf_die_origin(unit, node.entry())?;
                        resolve_abstract_chain(origin, meta.abstract_types, meta.abstract_links)
                            .copied()
                    });
                if let (Some(name), Some(off)) = (name, ty_off)
                    && meta.stubs.contains_key(&off)
                {
                    let (type_name, byte_size) = resolve_dwarf_type(off, meta.stubs, 0);
                    info.globals.push(DebugGlobal {
                        name,
                        address,
                        type_name,
                        byte_size,
                    });
                }
            }
        }
        _ => {
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                walk_dwarf_tree(dwarf, unit, units, child, unit_files, meta, info, depth + 1);
            }
        }
    }
}

fn extract_die_pc_range<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &Unit<R>,
    entry: &DebuggingInformationEntry<R>,
) -> Option<(u64, Option<u64>)> {
    if let Some(low_val) = entry.attr_value(gimli::DW_AT_low_pc)
        && let Ok(Some(low_pc)) = dwarf.attr_address(unit, low_val)
    {
        let high_pc = entry
            .attr_value(gimli::DW_AT_high_pc)
            .and_then(|v| match v {
                AttributeValue::Udata(delta) => low_pc.checked_add(delta),
                AttributeValue::Data1(d) => low_pc.checked_add(u64::from(d)),
                AttributeValue::Data2(d) => low_pc.checked_add(u64::from(d)),
                AttributeValue::Data4(d) => low_pc.checked_add(u64::from(d)),
                AttributeValue::Data8(d) => low_pc.checked_add(d),
                _ => dwarf.attr_address(unit, v).ok().flatten(),
            });
        return Some((low_pc, high_pc));
    }
    if entry.attr_value(gimli::DW_AT_ranges).is_some()
        && let Ok(mut ranges) = dwarf.die_ranges(unit, entry)
    {
        let mut min_low: Option<u64> = None;
        let mut max_high: Option<u64> = None;
        while let Ok(Some(r)) = ranges.next() {
            if r.begin != 0 && r.end > r.begin {
                min_low = Some(min_low.map_or(r.begin, |m| m.min(r.begin)));
                max_high = Some(max_high.map_or(r.end, |m| m.max(r.end)));
            }
        }
        if let Some(low) = min_low {
            return Some((low, max_high));
        }
    }
    None
}

fn extract_dwarf_subprogram<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &gimli::Unit<R>,
    units: &[gimli::Unit<R>],
    entry: &DebuggingInformationEntry<R>,
    unit_files: &[String],
) -> Option<DebugFunction> {
    extract_dwarf_subprogram_with_meta(dwarf, unit, units, entry, unit_files, None, None)
}

fn resolve_abstract_chain<'a, T>(
    mut off: DebugInfoOffset<usize>,
    direct: &'a HashMap<DebugInfoOffset<usize>, T>,
    links: &HashMap<DebugInfoOffset<usize>, DebugInfoOffset<usize>>,
) -> Option<&'a T> {
    for _ in 0..8 {
        if let Some(val) = direct.get(&off) {
            return Some(val);
        }
        off = *links.get(&off)?;
    }
    None
}

fn dwarf_die_origin<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
    entry: &DebuggingInformationEntry<R>,
) -> Option<DebugInfoOffset<usize>> {
    attr_type_ref(
        unit,
        entry
            .attr_value(gimli::DW_AT_abstract_origin)
            .or_else(|| entry.attr_value(gimli::DW_AT_specification)),
    )
}

fn extract_dwarf_subprogram_with_meta<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &gimli::Unit<R>,
    units: &[gimli::Unit<R>],
    entry: &DebuggingInformationEntry<R>,
    unit_files: &[String],
    abstract_names: Option<&HashMap<DebugInfoOffset<usize>, String>>,
    abstract_links: Option<&HashMap<DebugInfoOffset<usize>, DebugInfoOffset<usize>>>,
) -> Option<DebugFunction> {
    let (low_pc, high_pc) = extract_die_pc_range(dwarf, unit, entry)?;
    let raw_name = entry
        .attr_value(gimli::DW_AT_linkage_name)
        .or_else(|| entry.attr_value(gimli::DW_AT_MIPS_linkage_name))
        .or_else(|| entry.attr_value(gimli::DW_AT_name))
        .and_then(|v| dwarf.attr_string(unit, v).ok())
        .and_then(|s| s.to_string_lossy().ok().map(|c| c.into_owned()))
        .or_else(|| {
            let origin = dwarf_die_origin(unit, entry)?;
            let names = abstract_names?;
            if let Some(links) = abstract_links {
                resolve_abstract_chain(origin, names, links).cloned()
            } else {
                names.get(&origin).cloned()
            }
        })?;
    let demangled = demangle::demangle(&raw_name);
    let line = entry
        .attr_value(gimli::DW_AT_decl_line)
        .and_then(|v| v.udata_value());
    let source_file = entry
        .attr_value(gimli::DW_AT_decl_file)
        .and_then(|v| v.udata_value())
        .and_then(|idx| idx.checked_sub(1))
        .and_then(|idx| unit_files.get(idx as usize).cloned());
    Some(DebugFunction {
        name: raw_name,
        demangled,
        low_pc,
        high_pc,
        source_file,
        line,
        returns_void: dwarf_return_declaration(unit, units, entry, false, 8),
        prototype: None,
        locals: Vec::new(),
        inlined: Vec::new(),
    })
}

// Line-table-only DIEs omit signatures. Treat an absent type as void only
// when a complete prototype is advertised on the DIE or its declaration.
fn dwarf_return_declaration<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
    units: &[Unit<R>],
    entry: &DebuggingInformationEntry<R>,
    prototyped: bool,
    depth: u8,
) -> Option<bool> {
    if depth == 0 || entry.tag() != gimli::DW_TAG_subprogram {
        return None;
    }
    if entry.attr_value(gimli::DW_AT_type).is_some() {
        return Some(false);
    }
    let prototyped = prototyped
        || matches!(
            entry.attr_value(gimli::DW_AT_prototyped),
            Some(AttributeValue::Flag(true))
        );
    if let Some(declaration) = entry
        .attr_value(gimli::DW_AT_abstract_origin)
        .or_else(|| entry.attr_value(gimli::DW_AT_specification))
    {
        return match declaration {
            AttributeValue::UnitRef(offset) => dwarf_return_declaration(
                unit,
                units,
                &unit.entry(offset).ok()?,
                prototyped,
                depth - 1,
            ),
            AttributeValue::DebugInfoRef(doff) => {
                let target_unit = units
                    .iter()
                    .find(|u| doff.to_unit_offset(&u.header).is_some())?;
                let uoff = doff.to_unit_offset(&target_unit.header)?;
                dwarf_return_declaration(
                    target_unit,
                    units,
                    &target_unit.entry(uoff).ok()?,
                    prototyped,
                    depth - 1,
                )
            }
            _ => None,
        };
    }
    prototyped.then_some(true)
}

fn dwarf_entry_name<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &gimli::Unit<R>,
    entry: &DebuggingInformationEntry<R>,
) -> Option<String> {
    let val = entry.attr_value(gimli::DW_AT_name)?;
    let s = dwarf.attr_string(unit, val).ok()?;
    let text = s.to_string_lossy().ok()?.into_owned();
    (!text.is_empty()).then_some(text)
}

/// Zero-allocation MSF 7.00 PDB header + Stream 1 identity probe.
/// Reads only the MSF header, directory page-map entry, and Stream 1 page 0 directly
/// from the mapped PDB bytes without materializing PDB streams.
fn fast_msf7_pdb_identity(bytes: &[u8]) -> Option<(String, u32)> {
    const MSF7_MAGIC: &[u8; 32] = b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0";
    if bytes.get(..32) != Some(MSF7_MAGIC.as_slice()) || bytes.len() < 56 {
        return None;
    }
    let read_u32 = |off: usize| -> Option<u32> {
        let slice = bytes.get(off..off.checked_add(4)?)?;
        Some(u32::from_le_bytes(slice.try_into().ok()?))
    };
    let block_size = usize::try_from(read_u32(32)?).ok()?;
    if !block_size.is_power_of_two() || !(512..=65536).contains(&block_size) {
        return None;
    }
    let num_directory_bytes = usize::try_from(read_u32(44)?).ok()?;
    if num_directory_bytes < 12 {
        return None;
    }
    let block_map_addr = usize::try_from(read_u32(52)?).ok()?;
    let block_map_base = block_map_addr.checked_mul(block_size)?;
    let read_dir_u32 = |dir_byte_offset: usize| -> Option<u32> {
        if dir_byte_offset.checked_add(4)? > num_directory_bytes {
            return None;
        }
        let map_idx = dir_byte_offset / block_size;
        let in_block = dir_byte_offset % block_size;
        let dir_block = usize::try_from(read_u32(
            block_map_base.checked_add(map_idx.checked_mul(4)?)?,
        )?)
        .ok()?;
        let phys_off = dir_block.checked_mul(block_size)?.checked_add(in_block)?;
        read_u32(phys_off)
    };

    let num_streams = usize::try_from(read_dir_u32(0)?).ok()?;
    if num_streams < 2 {
        return None;
    }
    let stream0_size = read_dir_u32(4)?;
    let stream1_size = read_dir_u32(8)?;
    if stream1_size == u32::MAX || stream1_size < 28 {
        return None;
    }
    let stream0_blocks = if stream0_size == u32::MAX {
        0
    } else {
        usize::try_from(stream0_size).ok()?.div_ceil(block_size)
    };
    let stream1_block0_dir_off = 1usize
        .checked_add(num_streams)?
        .checked_add(stream0_blocks)?
        .checked_mul(4)?;
    let stream1_block0 = usize::try_from(read_dir_u32(stream1_block0_dir_off)?).ok()?;
    let s1_off = stream1_block0.checked_mul(block_size)?;
    let s1 = bytes.get(s1_off..s1_off.checked_add(28)?)?;
    let version = u32::from_le_bytes(s1[0..4].try_into().ok()?);
    if version < 2000_0404 {
        return None;
    }
    let age = u32::from_le_bytes(s1[8..12].try_into().ok()?);
    let d1 = u32::from_le_bytes(s1[12..16].try_into().ok()?);
    let d2 = u16::from_le_bytes(s1[16..18].try_into().ok()?);
    let d3 = u16::from_le_bytes(s1[18..20].try_into().ok()?);
    let d4 = &s1[20..28];
    let guid = format!(
        "{d1:08X}{d2:04X}{d3:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
        d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
    );
    Some((guid, age))
}

/// Parse a Windows `.pdb` file's CodeView identity `(32-char uppercase hex GUID, age)`.
pub fn pdb_identity(bytes: &[u8]) -> Option<(String, u32)> {
    if bytes.len() < 32 || bytes.starts_with(b"BSJB") {
        return None;
    }
    fast_msf7_pdb_identity(bytes).or_else(|| pdb_source_identity(Cursor::new(bytes)))
}

/// Parse a Windows `.pdb` file's CodeView identity `(32-char uppercase hex GUID, age)` from disk
/// using memory-mapped I/O without reading the entire file into the heap.
pub fn pdb_file_identity(path: &Path) -> Option<(String, u32)> {
    let source = open_pdb_file(path).ok()?;
    if source.0.len() < 32 || source.0.get(0..4) == Some(b"BSJB") {
        return None;
    }
    fast_msf7_pdb_identity(&source.0).or_else(|| pdb_source_identity(source))
}

fn pdb_source_identity<'s>(source: impl pdb::Source<'s> + 's) -> Option<(String, u32)> {
    let mut pdb = PDB::open(source).ok()?;
    let info = pdb.pdb_information().ok()?;
    let b = info.guid.as_bytes();
    let mut guid = String::with_capacity(32);
    for byte in b {
        guid.push_str(&format!("{byte:02X}"));
    }
    Some((guid, info.age))
}

/// Locate a companion `.pdb` alongside a PE binary:
/// 1. Original CodeView RSDS basename in the binary's parent directory.
/// 2. Binary path with `.pdb` extension.
/// 3. Bounded sibling `*.pdb` scan (max 32 files) strictly matched by RSDS GUID + Age.
pub fn find_companion_pdb(bin_path: &Path, layout: &Layout) -> Option<PathBuf> {
    if layout.format != "PE" {
        return None;
    }
    let dir = bin_path.parent()?;
    let expected = layout
        .debug_identity
        .pe_pdb_guid
        .as_deref()
        .zip(layout.debug_identity.pe_pdb_age);

    let matches_candidate = |cand: &Path, require_rsds: bool| -> bool {
        if !cand.is_file() {
            return false;
        }
        if let Some((guid, age)) = expected {
            pdb_file_identity(cand).is_some_and(|(g, a)| g.eq_ignore_ascii_case(guid) && a == age)
        } else {
            !require_rsds
        }
    };

    let mut visited: HashSet<PathBuf> = HashSet::new();

    if let Some(pdb_raw) = layout.debug_identity.pe_pdb_path.as_deref()
        && let Some(basename) = pdb_raw.rsplit(['\\', '/']).next().filter(|s| !s.is_empty())
    {
        let cand = dir.join(basename);
        visited.insert(cand.clone());
        if matches_candidate(&cand, false) {
            return Some(cand);
        }
    }

    let stem_cand = bin_path.with_extension("pdb");
    if visited.insert(stem_cand.clone()) && matches_candidate(&stem_cand, false) {
        return Some(stem_cand);
    }

    if expected.is_some()
        && let Ok(entries) = std::fs::read_dir(dir)
    {
        let mut siblings: Vec<PathBuf> = entries
            .filter_map(|e| e.ok().map(|entry| entry.path()))
            .filter(|p| {
                p.extension()
                    .and_then(|ext| ext.to_str())
                    .is_some_and(|ext| ext.eq_ignore_ascii_case("pdb"))
            })
            .collect();
        siblings.sort();
        let mut checked = 0usize;
        for cand in siblings {
            if !visited.insert(cand.clone()) {
                continue;
            }
            if checked >= 32 {
                break;
            }
            checked += 1;
            if matches_candidate(&cand, true) {
                return Some(cand);
            }
        }
    }

    None
}

/// Parse a Windows `.pdb` file in pure Rust extracting public/global symbols and UDT types.
pub fn parse_pdb(bytes: &[u8]) -> Result<DebugInfo, String> {
    parse_pdb_source(Cursor::new(bytes), true)
}

fn parse_pdb_source<'s>(
    source: impl pdb::Source<'s> + 's,
    import_types: bool,
) -> Result<DebugInfo, String> {
    let mut pdb = PDB::open(source).map_err(|e| format!("Invalid PDB file: {e}"))?;
    let address_map = pdb
        .address_map()
        .map_err(|e| format!("Could not read PDB address map: {e}"))?;

    let ptr_size = pdb
        .debug_information()
        .ok()
        .and_then(|dbi| dbi.machine_type().ok())
        .map(|m| match m {
            MachineType::X86
            | MachineType::Arm
            | MachineType::ArmNT
            | MachineType::Thumb
            | MachineType::RiscV32
            | MachineType::Mips16
            | MachineType::PowerPC
            | MachineType::SH4 => 4u64,
            _ => 8u64,
        })
        .unwrap_or(8);

    let mut info = DebugInfo {
        format: "PDB".into(),
        ..Default::default()
    };
    let mut func_by_rva: HashMap<u64, usize> = HashMap::new();

    if let Ok(symbols) = pdb.global_symbols() {
        let mut iter = symbols.iter();
        while let Ok(Some(sym)) = iter.next() {
            if let Ok(parsed) = sym.parse() {
                match parsed {
                    SymbolData::Public(pub_sym) if pub_sym.function || pub_sym.code => {
                        if let Some(rva) = pub_sym.offset.to_rva(&address_map) {
                            let rva_u64 = u64::from(rva.0);
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                func_by_rva.entry(rva_u64)
                            {
                                let name = pub_sym.name.to_string().into_owned();
                                let demangled = demangle::demangle(&name);
                                e.insert(info.functions.len());
                                info.functions.push(DebugFunction {
                                    name,
                                    demangled,
                                    low_pc: rva_u64,
                                    high_pc: None,
                                    source_file: None,
                                    line: None,
                                    returns_void: None,
                                    prototype: None,
                                    locals: Vec::new(),
                                    inlined: Vec::new(),
                                });
                            }
                        }
                    }
                    SymbolData::Procedure(proc_sym) => {
                        if let Some(rva) = proc_sym.offset.to_rva(&address_map) {
                            let rva_u64 = u64::from(rva.0);
                            let name = proc_sym.name.to_string().into_owned();
                            let demangled = demangle::demangle(&name);
                            let high_pc = Some(rva_u64 + u64::from(proc_sym.len));
                            if let Some(&idx) = func_by_rva.get(&rva_u64) {
                                let f = &mut info.functions[idx];
                                f.name = name;
                                f.demangled = demangled;
                                f.high_pc = high_pc;
                            } else {
                                func_by_rva.insert(rva_u64, info.functions.len());
                                info.functions.push(DebugFunction {
                                    name,
                                    demangled,
                                    low_pc: rva_u64,
                                    high_pc,
                                    source_file: None,
                                    line: None,
                                    returns_void: None,
                                    prototype: None,
                                    locals: Vec::new(),
                                    inlined: Vec::new(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    let tpi_opt = pdb.type_information().ok();
    let finder_opt = tpi_opt.as_ref().map(|tpi| {
        let mut finder = tpi.finder();
        let mut populate = tpi.iter();
        while let Ok(Some(_item)) = populate.next() {
            finder.update(&populate);
        }
        finder
    });

    if import_types && let (Some(tpi), Some(finder)) = (tpi_opt.as_ref(), finder_opt.as_ref()) {
        scan_pdb_types_with_finder(tpi, finder, ptr_size, |ty| {
            info.types.push(ty);
            Ok(())
        })?;
    }

    let string_table = pdb.string_table().ok();
    let mut seen_files: HashSet<String> = HashSet::new();
    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            let Ok(Some(mod_info)) = pdb.module_info(&module) else {
                continue;
            };
            if let Ok(mut mod_syms) = mod_info.symbols() {
                let mut active_proc: Option<(usize, SymbolIndex)> = None;
                let mut seen_params: HashSet<String> = HashSet::new();
                while let Ok(Some(sym)) = mod_syms.next() {
                    if let Some((_, end_idx)) = active_proc
                        && sym.index() >= end_idx
                    {
                        active_proc = None;
                        seen_params.clear();
                    }
                    let Ok(parsed) = sym.parse() else {
                        continue;
                    };
                    match parsed {
                        SymbolData::Procedure(proc_sym) => {
                            let Some(rva) = proc_sym.offset.to_rva(&address_map) else {
                                active_proc = None;
                                continue;
                            };
                            let rva_u64 = u64::from(rva.0);
                            let name = proc_sym.name.to_string().into_owned();
                            let demangled = demangle::demangle(&name);
                            let high_pc = Some(rva_u64 + u64::from(proc_sym.len));
                            let (prototype, returns_void) = finder_opt
                                .as_ref()
                                .and_then(|finder| {
                                    resolve_pdb_procedure_type(
                                        finder,
                                        proc_sym.type_index,
                                        ptr_size,
                                    )
                                })
                                .map(|(proto, rvoid)| (Some(proto), rvoid))
                                .unwrap_or((None, None));
                            let fidx = if let Some(&existing_idx) = func_by_rva.get(&rva_u64) {
                                let f = &mut info.functions[existing_idx];
                                f.name = name;
                                f.demangled = demangled;
                                f.high_pc = high_pc;
                                if f.prototype.is_none() {
                                    f.prototype = prototype;
                                }
                                if f.returns_void.is_none() {
                                    f.returns_void = returns_void;
                                }
                                existing_idx
                            } else {
                                let idx = info.functions.len();
                                func_by_rva.insert(rva_u64, idx);
                                info.functions.push(DebugFunction {
                                    name,
                                    demangled,
                                    low_pc: rva_u64,
                                    high_pc,
                                    source_file: None,
                                    line: None,
                                    returns_void,
                                    prototype,
                                    locals: Vec::new(),
                                    inlined: Vec::new(),
                                });
                                idx
                            };
                            active_proc = Some((fidx, proc_sym.end));
                            seen_params.clear();
                        }
                        SymbolData::Local(loc) => {
                            if let Some((fidx, _)) = active_proc {
                                let loc_name = loc.name.to_string().into_owned();
                                let (type_name, byte_size, array_lengths) = finder_opt
                                    .as_ref()
                                    .map(|finder| {
                                        let (tn, sz) =
                                            resolve_pdb_type(finder, loc.type_index, 0, ptr_size);
                                        let arr = resolve_pdb_array_lengths(
                                            finder,
                                            loc.type_index,
                                            ptr_size,
                                        );
                                        (tn, sz, arr)
                                    })
                                    .unwrap_or_else(|| {
                                        ("uintptr_t".into(), Some(ptr_size), Vec::new())
                                    });
                                if loc.flags.isparam {
                                    if seen_params.insert(loc_name.clone()) {
                                        let func = &mut info.functions[fidx];
                                        let proto =
                                            func.prototype.get_or_insert_with(|| DebugPrototype {
                                                result: ("void".into(), Some(0)),
                                                parameters: Vec::new(),
                                                variadic: false,
                                            });
                                        let idx = seen_params.len() - 1;
                                        if let Some(slot) = proto.parameters.get_mut(idx) {
                                            slot.name = loc_name;
                                            if slot.type_name.is_empty() {
                                                slot.type_name = type_name;
                                                slot.byte_size = byte_size;
                                                slot.array_lengths = array_lengths;
                                            }
                                        } else {
                                            proto.parameters.push(DebugField {
                                                name: loc_name,
                                                type_name,
                                                offset: None,
                                                byte_size,
                                                array_lengths,
                                                bit_size: None,
                                            });
                                        }
                                    }
                                } else if info.functions[fidx].locals.len() < 512 {
                                    info.functions[fidx].locals.push(DebugField {
                                        name: loc_name,
                                        type_name,
                                        offset: None,
                                        byte_size,
                                        array_lengths,
                                        bit_size: None,
                                    });
                                }
                            }
                        }
                        SymbolData::RegisterRelative(reg) => {
                            if let Some((fidx, _)) = active_proc
                                && info.functions[fidx].locals.len() < 512
                            {
                                let loc_name = reg.name.to_string().into_owned();
                                let (type_name, byte_size, array_lengths) = finder_opt
                                    .as_ref()
                                    .map(|finder| {
                                        let (tn, sz) =
                                            resolve_pdb_type(finder, reg.type_index, 0, ptr_size);
                                        let arr = resolve_pdb_array_lengths(
                                            finder,
                                            reg.type_index,
                                            ptr_size,
                                        );
                                        (tn, sz, arr)
                                    })
                                    .unwrap_or_else(|| {
                                        ("uintptr_t".into(), Some(ptr_size), Vec::new())
                                    });
                                info.functions[fidx].locals.push(DebugField {
                                    name: loc_name,
                                    type_name,
                                    offset: u64::try_from(reg.offset).ok(),
                                    byte_size,
                                    array_lengths,
                                    bit_size: None,
                                });
                            }
                        }
                        _ => {}
                    }
                }
            }
            if let Ok(line_prog) = mod_info.line_program() {
                let mut lines = line_prog.lines();
                let mut file_cache: HashMap<pdb::FileIndex, String> = HashMap::new();
                while let Ok(Some(line)) = lines.next() {
                    let file_path = if let Some(cached) = file_cache.get(&line.file_index) {
                        cached.clone()
                    } else if let Some(st) = string_table.as_ref()
                        && let Ok(finfo) = line_prog.get_file_info(line.file_index)
                        && let Ok(raw_s) = finfo.name.to_raw_string(st)
                    {
                        let s = raw_s.to_string().into_owned();
                        if !s.is_empty() && seen_files.insert(s.clone()) {
                            info.source_files.push(s.clone());
                        }
                        file_cache.insert(line.file_index, s.clone());
                        s
                    } else {
                        String::new()
                    };
                    if let Some(rva) = line.offset.to_rva(&address_map) {
                        let rva_u64 = u64::from(rva.0);
                        if let Some(&fidx) = func_by_rva.get(&rva_u64) {
                            let func = &mut info.functions[fidx];
                            if func.line.is_none() {
                                func.line = Some(u64::from(line.line_start));
                            }
                            if func.source_file.is_none() && !file_path.is_empty() {
                                func.source_file = Some(file_path.clone());
                            }
                        }
                        if info.line_rows.len() < 500_000 && !file_path.is_empty() {
                            info.line_rows.push(DebugLineRow {
                                address: rva_u64,
                                file: file_path,
                                line: line.line_start,
                            });
                        }
                    }
                }
            }
        }
    }
    drop(finder_opt);
    drop(tpi_opt);
    Ok(info)
}

fn scan_pdb_types<'s>(
    pdb: &mut PDB<'s, impl pdb::Source<'s> + 's>,
    visit: impl FnMut(DebugType) -> Result<(), String>,
) -> Result<(), String> {
    let ptr_size = pdb
        .debug_information()
        .ok()
        .and_then(|dbi| dbi.machine_type().ok())
        .map(|m| match m {
            MachineType::X86
            | MachineType::Arm
            | MachineType::ArmNT
            | MachineType::Thumb
            | MachineType::RiscV32
            | MachineType::Mips16
            | MachineType::PowerPC
            | MachineType::SH4 => 4u64,
            _ => 8u64,
        })
        .unwrap_or(8);
    if let Ok(tpi) = pdb.type_information() {
        let mut finder = tpi.finder();
        let mut populate = tpi.iter();
        while let Ok(Some(_item)) = populate.next() {
            finder.update(&populate);
        }
        scan_pdb_types_with_finder(&tpi, &finder, ptr_size, visit)?;
    }
    Ok(())
}

fn scan_pdb_types_with_finder<'s, 'f>(
    tpi: &'f pdb::TypeInformation<'s>,
    finder: &TypeFinder<'f>,
    ptr_size: u64,
    mut visit: impl FnMut(DebugType) -> Result<(), String>,
) -> Result<(), String> {
    let mut iter = tpi.iter();
    while let Ok(Some(item)) = iter.next() {
        if let Ok(parsed) = item.parse() {
            match parsed {
                TypeData::Class(c) if !c.properties.forward_reference() => {
                    let fields = c
                        .fields
                        .map(|idx| collect_pdb_fields(finder, idx, ptr_size))
                        .unwrap_or_default();
                    visit(DebugType {
                        name: c.name.to_string().into_owned(),
                        kind: format!("{:?}", c.kind).to_ascii_lowercase(),
                        byte_size: Some(c.size),
                        fields,
                        variants: Vec::new(),
                        underlying_type: None,
                    })?;
                }
                TypeData::Union(u) if !u.properties.forward_reference() => {
                    let fields = collect_pdb_fields(finder, u.fields, ptr_size);
                    visit(DebugType {
                        name: u.name.to_string().into_owned(),
                        kind: "union".into(),
                        byte_size: Some(u.size),
                        fields,
                        variants: Vec::new(),
                        underlying_type: None,
                    })?;
                }
                TypeData::Enumeration(e) if !e.properties.forward_reference() => {
                    let variants = collect_pdb_enum_variants(finder, e.fields);
                    let byte_size = resolve_pdb_type(finder, e.underlying_type, 0, ptr_size)
                        .1
                        .or(Some(4));
                    visit(DebugType {
                        name: e.name.to_string().into_owned(),
                        kind: "enum".into(),
                        byte_size,
                        fields: Vec::new(),
                        variants,
                        underlying_type: None,
                    })?;
                }
                _ => {}
            }
        }
    }
    Ok(())
}

/// Lazily parse PDB TPI types (structs/unions/enums), procedure prototypes (including param
/// names), and typed global data objects without reading line programs or non-param locals.
/// Returned addresses are absolute VAs (`image_base + RVA`).
pub fn parse_pdb_types_and_prototypes(path: &Path, image_base: u64) -> Result<DebugInfo, String> {
    let source = open_pdb_file(path)?;
    if source.0.get(0..4) == Some(b"BSJB") {
        return Ok(DebugInfo::default());
    }
    let mut pdb = PDB::open(source).map_err(|e| format!("Invalid PDB file: {e}"))?;
    let address_map = pdb
        .address_map()
        .map_err(|e| format!("Could not read PDB address map: {e}"))?;
    let ptr_size = pdb
        .debug_information()
        .ok()
        .and_then(|dbi| dbi.machine_type().ok())
        .map(|m| match m {
            MachineType::X86
            | MachineType::Arm
            | MachineType::ArmNT
            | MachineType::Thumb
            | MachineType::RiscV32
            | MachineType::Mips16
            | MachineType::PowerPC
            | MachineType::SH4 => 4u64,
            _ => 8u64,
        })
        .unwrap_or(8);

    let mut info = DebugInfo {
        format: "PDB".into(),
        ..Default::default()
    };
    let tpi_opt = pdb.type_information().ok();
    let finder_opt = tpi_opt.as_ref().map(|tpi| {
        let mut finder = tpi.finder();
        let mut populate = tpi.iter();
        while let Ok(Some(_item)) = populate.next() {
            finder.update(&populate);
        }
        finder
    });
    if let (Some(tpi), Some(finder)) = (tpi_opt.as_ref(), finder_opt.as_ref()) {
        scan_pdb_types_with_finder(tpi, finder, ptr_size, |ty| {
            info.types.push(ty);
            Ok(())
        })?;
    }

    let mut func_by_va: HashMap<u64, usize> = HashMap::new();
    let mut seen_globals: HashSet<u64> = HashSet::new();
    let record_proc = |proc_sym: pdb::ProcedureSymbol<'_>,
                       functions: &mut Vec<DebugFunction>,
                       by_va: &mut HashMap<u64, usize>|
     -> Option<usize> {
        let rva = proc_sym.offset.to_rva(&address_map)?;
        let va = image_base.checked_add(u64::from(rva.0))?;
        let name = proc_sym.name.to_string().into_owned();
        let demangled = demangle::demangle(&name);
        let high_pc = va.checked_add(u64::from(proc_sym.len));
        let (prototype, returns_void) = finder_opt
            .as_ref()
            .and_then(|finder| resolve_pdb_procedure_type(finder, proc_sym.type_index, ptr_size))
            .map(|(proto, rvoid)| (Some(proto), rvoid))
            .unwrap_or((None, None));
        let fidx = if let Some(&existing_idx) = by_va.get(&va) {
            let f = &mut functions[existing_idx];
            f.name = name;
            f.demangled = demangled;
            f.high_pc = high_pc;
            if f.prototype.is_none() {
                f.prototype = prototype;
            }
            if f.returns_void.is_none() {
                f.returns_void = returns_void;
            }
            existing_idx
        } else {
            let idx = functions.len();
            by_va.insert(va, idx);
            functions.push(DebugFunction {
                name,
                demangled,
                low_pc: va,
                high_pc,
                source_file: None,
                line: None,
                returns_void,
                prototype,
                locals: Vec::new(),
                inlined: Vec::new(),
            });
            idx
        };
        Some(fidx)
    };
    let mut record_data = |data_sym: pdb::DataSymbol<'_>| {
        let Some(finder) = finder_opt.as_ref() else {
            return;
        };
        let Some(rva) = data_sym.offset.to_rva(&address_map) else {
            return;
        };
        let Some(va) = image_base.checked_add(u64::from(rva.0)) else {
            return;
        };
        if !seen_globals.insert(va) {
            return;
        }
        let (type_name, byte_size) = resolve_pdb_type(finder, data_sym.type_index, 0, ptr_size);
        let is_aggregate = !type_name.ends_with('*')
            && !matches!(
                type_name.as_str(),
                "void"
                    | "bool"
                    | "int8_t"
                    | "uint8_t"
                    | "int16_t"
                    | "uint16_t"
                    | "int32_t"
                    | "uint32_t"
                    | "int64_t"
                    | "uint64_t"
                    | "float"
                    | "double"
                    | "uintptr_t"
            );
        if is_aggregate {
            info.globals.push(DebugGlobal {
                name: data_sym.name.to_string().into_owned(),
                address: va,
                type_name,
                byte_size,
            });
        }
    };

    if let Ok(symbols) = pdb.global_symbols() {
        let mut iter = symbols.iter();
        while let Ok(Some(sym)) = iter.next() {
            if let Ok(parsed) = sym.parse() {
                match parsed {
                    SymbolData::Procedure(proc_sym) => {
                        let _ = record_proc(proc_sym, &mut info.functions, &mut func_by_va);
                    }
                    SymbolData::Data(data_sym) => {
                        record_data(data_sym);
                    }
                    _ => {}
                }
            }
        }
    }

    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            let Ok(Some(mod_info)) = pdb.module_info(&module) else {
                continue;
            };
            if let Ok(mut mod_syms) = mod_info.symbols() {
                let mut active_proc: Option<(usize, SymbolIndex)> = None;
                let mut seen_params: HashSet<String> = HashSet::new();
                while let Ok(Some(sym)) = mod_syms.next() {
                    if let Some((_, end_idx)) = active_proc
                        && sym.index() >= end_idx
                    {
                        active_proc = None;
                        seen_params.clear();
                    }
                    let Ok(parsed) = sym.parse() else {
                        continue;
                    };
                    match parsed {
                        SymbolData::Procedure(proc_sym) => {
                            let end = proc_sym.end;
                            active_proc =
                                record_proc(proc_sym, &mut info.functions, &mut func_by_va)
                                    .map(|fidx| (fidx, end));
                            seen_params.clear();
                        }
                        SymbolData::Local(loc) if loc.flags.isparam => {
                            if let Some((fidx, _)) = active_proc {
                                let loc_name = loc.name.to_string().into_owned();
                                if seen_params.insert(loc_name.clone()) {
                                    let (type_name, byte_size, array_lengths) = finder_opt
                                        .as_ref()
                                        .map(|finder| {
                                            let (tn, sz) = resolve_pdb_type(
                                                finder,
                                                loc.type_index,
                                                0,
                                                ptr_size,
                                            );
                                            let arr = resolve_pdb_array_lengths(
                                                finder,
                                                loc.type_index,
                                                ptr_size,
                                            );
                                            (tn, sz, arr)
                                        })
                                        .unwrap_or_else(|| {
                                            ("uintptr_t".into(), Some(ptr_size), Vec::new())
                                        });
                                    let func = &mut info.functions[fidx];
                                    let proto =
                                        func.prototype.get_or_insert_with(|| DebugPrototype {
                                            result: ("void".into(), Some(0)),
                                            parameters: Vec::new(),
                                            variadic: false,
                                        });
                                    let idx = seen_params.len() - 1;
                                    if let Some(slot) = proto.parameters.get_mut(idx) {
                                        slot.name = loc_name;
                                        if slot.type_name.is_empty() {
                                            slot.type_name = type_name;
                                            slot.byte_size = byte_size;
                                            slot.array_lengths = array_lengths;
                                        }
                                    } else {
                                        proto.parameters.push(DebugField {
                                            name: loc_name,
                                            type_name,
                                            offset: None,
                                            byte_size,
                                            array_lengths,
                                            bit_size: None,
                                        });
                                    }
                                }
                            }
                        }
                        SymbolData::Data(data_sym) => {
                            record_data(data_sym);
                        }
                        _ => {}
                    }
                }
            }
        }
    }
    drop(finder_opt);
    drop(tpi_opt);
    Ok(info)
}

/// Apply PDB public/procedure symbols onto an existing `Layout` (`image_base + RVA`).
pub fn apply_pdb_to_layout(layout: &mut Layout, pdb_bytes: &[u8]) -> Result<DebugInfo, String> {
    let info = parse_pdb(pdb_bytes)?;
    apply_pdb_symbols(layout, &info);
    Ok(info)
}

/// Read the requested PDB streams directly from the file and apply public/procedure symbols.
pub fn apply_pdb_file(
    layout: &mut Layout,
    path: &Path,
    import_types: bool,
) -> Result<DebugInfo, String> {
    let source = open_pdb_file(path)?;
    if source.0.get(0..4) == Some(b"BSJB") {
        return Ok(DebugInfo::default());
    }
    let info = parse_pdb_source(source, import_types)?;
    apply_pdb_symbols(layout, &info);
    Ok(info)
}

/// Fast symbols-only PDB loader for lazy and full binary opening.
/// Extracts public and module procedure symbols while skipping TPI type graphs, locals, and lines.
pub fn apply_pdb_file_symbols_only(layout: &mut Layout, path: &Path) -> Result<usize, String> {
    let source = open_pdb_file(path)?;
    if source.0.get(0..4) == Some(b"BSJB") {
        return Ok(0);
    }
    let info = parse_pdb_symbols_only(source)?;
    let count = info.functions.len();
    apply_pdb_symbols(layout, &info);
    Ok(count)
}

fn parse_pdb_symbols_only<'s>(source: impl pdb::Source<'s> + 's) -> Result<DebugInfo, String> {
    let mut pdb = PDB::open(source).map_err(|e| format!("Invalid PDB file: {e}"))?;
    let address_map = pdb
        .address_map()
        .map_err(|e| format!("Could not read PDB address map: {e}"))?;

    let mut info = DebugInfo {
        format: "PDB".into(),
        ..Default::default()
    };
    let mut func_by_rva: HashMap<u64, usize> = HashMap::new();

    if let Ok(symbols) = pdb.global_symbols() {
        let mut iter = symbols.iter();
        while let Ok(Some(sym)) = iter.next() {
            if let Ok(parsed) = sym.parse() {
                match parsed {
                    SymbolData::Public(pub_sym) if pub_sym.function || pub_sym.code => {
                        if let Some(rva) = pub_sym.offset.to_rva(&address_map) {
                            let rva_u64 = u64::from(rva.0);
                            if let std::collections::hash_map::Entry::Vacant(e) =
                                func_by_rva.entry(rva_u64)
                            {
                                e.insert(info.functions.len());
                                info.functions.push(DebugFunction {
                                    name: pub_sym.name.to_string().into_owned(),
                                    demangled: None,
                                    low_pc: rva_u64,
                                    high_pc: None,
                                    source_file: None,
                                    line: None,
                                    returns_void: None,
                                    prototype: None,
                                    locals: Vec::new(),
                                    inlined: Vec::new(),
                                });
                            }
                        }
                    }
                    SymbolData::Procedure(proc_sym) => {
                        if let Some(rva) = proc_sym.offset.to_rva(&address_map) {
                            let rva_u64 = u64::from(rva.0);
                            let name = proc_sym.name.to_string().into_owned();
                            let high_pc = Some(rva_u64 + u64::from(proc_sym.len));
                            if let Some(&idx) = func_by_rva.get(&rva_u64) {
                                let f = &mut info.functions[idx];
                                f.name = name;
                                f.high_pc = high_pc;
                            } else {
                                func_by_rva.insert(rva_u64, info.functions.len());
                                info.functions.push(DebugFunction {
                                    name,
                                    demangled: None,
                                    low_pc: rva_u64,
                                    high_pc,
                                    source_file: None,
                                    line: None,
                                    returns_void: None,
                                    prototype: None,
                                    locals: Vec::new(),
                                    inlined: Vec::new(),
                                });
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if let Ok(dbi) = pdb.debug_information()
        && let Ok(mut modules) = dbi.modules()
    {
        while let Ok(Some(module)) = modules.next() {
            let Ok(Some(mod_info)) = pdb.module_info(&module) else {
                continue;
            };
            if let Ok(mut mod_syms) = mod_info.symbols() {
                while let Ok(Some(sym)) = mod_syms.next() {
                    if !sym.starts_scope() {
                        continue;
                    }
                    if let Ok(SymbolData::Procedure(proc_sym)) = sym.parse()
                        && let Some(rva) = proc_sym.offset.to_rva(&address_map)
                    {
                        let rva_u64 = u64::from(rva.0);
                        let name = proc_sym.name.to_string().into_owned();
                        let high_pc = Some(rva_u64 + u64::from(proc_sym.len));
                        if let Some(&idx) = func_by_rva.get(&rva_u64) {
                            let f = &mut info.functions[idx];
                            f.name = name;
                            f.high_pc = high_pc;
                        } else {
                            func_by_rva.insert(rva_u64, info.functions.len());
                            info.functions.push(DebugFunction {
                                name,
                                demangled: None,
                                low_pc: rva_u64,
                                high_pc,
                                source_file: None,
                                line: None,
                                returns_void: None,
                                prototype: None,
                                locals: Vec::new(),
                                inlined: Vec::new(),
                            });
                        }
                    }
                }
            }
        }
    }

    Ok(info)
}

#[derive(Debug)]
struct LazyPdbPublics {
    by_rva: HashMap<u32, String>,
    section_contribs: Vec<(u32, u32, usize)>,
}

/// Indexed hash-on-demand PDB symbol lookup for fast lazy PE opens.
/// Construction performs zero PDB stream parsing; public symbols are indexed on first query
/// and individual DBI module streams are parsed on demand only for matching section contributions.
#[derive(Debug)]
pub struct LazyPdbIndex {
    path: PathBuf,
    image_base: u64,
    publics: OnceLock<Option<LazyPdbPublics>>,
    module_cache: Mutex<HashMap<usize, HashMap<u32, String>>>,
}

impl LazyPdbIndex {
    pub fn new(path: PathBuf, image_base: u64) -> Self {
        Self {
            path,
            image_base,
            publics: OnceLock::new(),
            module_cache: Mutex::new(HashMap::new()),
        }
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    fn init_publics(&self) -> Option<&LazyPdbPublics> {
        self.publics
            .get_or_init(|| {
                let source = open_pdb_file(&self.path).ok()?;
                if source.0.get(0..4) == Some(b"BSJB") {
                    return None;
                }
                let mut pdb = PDB::open(source).ok()?;
                let address_map = pdb.address_map().ok()?;
                let mut by_rva = HashMap::new();
                if let Ok(symbols) = pdb.global_symbols() {
                    let mut iter = symbols.iter();
                    while let Ok(Some(sym)) = iter.next() {
                        if let Ok(parsed) = sym.parse() {
                            match parsed {
                                SymbolData::Public(pub_sym) if pub_sym.function || pub_sym.code => {
                                    if let Some(rva) = pub_sym.offset.to_rva(&address_map) {
                                        by_rva.entry(rva.0).or_insert_with(|| {
                                            let raw = pub_sym.name.to_string().into_owned();
                                            maybe_demangle_pdb_name(raw)
                                        });
                                    }
                                }
                                SymbolData::Procedure(proc_sym) => {
                                    if let Some(rva) = proc_sym.offset.to_rva(&address_map) {
                                        let raw = proc_sym.name.to_string().into_owned();
                                        by_rva.insert(rva.0, maybe_demangle_pdb_name(raw));
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                }
                let mut section_contribs = Vec::new();
                if let Ok(dbi) = pdb.debug_information()
                    && let Ok(mut contribs) = dbi.section_contributions()
                {
                    while let Ok(Some(contrib)) = contribs.next() {
                        if contrib.size == 0 {
                            continue;
                        }
                        if let Some(rva) = contrib.offset.to_rva(&address_map) {
                            let start = rva.0;
                            let end = start.saturating_add(contrib.size);
                            section_contribs.push((start, end, contrib.module));
                        }
                    }
                }
                section_contribs.sort_unstable_by_key(|&(start, _, _)| start);
                Some(LazyPdbPublics {
                    by_rva,
                    section_contribs,
                })
            })
            .as_ref()
    }

    pub fn lookup_public_va(&self, va: u64) -> Option<&str> {
        let rva = u32::try_from(va.checked_sub(self.image_base)?).ok()?;
        let publics = self.init_publics()?;
        publics.by_rva.get(&rva).map(String::as_str)
    }

    pub fn lookup_va_owned(&self, va: u64) -> Option<String> {
        let rva = u32::try_from(va.checked_sub(self.image_base)?).ok()?;
        let publics = self.init_publics()?;
        if let Some(name) = publics.by_rva.get(&rva) {
            return Some(name.clone());
        }
        let pos = publics
            .section_contribs
            .partition_point(|&(start, _, _)| start <= rva);
        let module_idx = (0..pos).rev().find_map(|i| {
            let (start, end, mod_idx) = publics.section_contribs[i];
            (rva >= start && rva < end).then_some(mod_idx)
        })?;
        {
            let cache = self.module_cache.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(mod_map) = cache.get(&module_idx) {
                return mod_map.get(&rva).cloned();
            }
        }
        let source = open_pdb_file(&self.path).ok()?;
        let mut pdb = PDB::open(source).ok()?;
        let address_map = pdb.address_map().ok()?;
        let dbi = pdb.debug_information().ok()?;
        let mut modules = dbi.modules().ok()?;
        let mut idx = 0usize;
        let mut target_module = None;
        while let Ok(Some(m)) = modules.next() {
            if idx == module_idx {
                target_module = Some(m);
                break;
            }
            idx += 1;
        }
        let module = target_module?;
        let mut mod_map = HashMap::new();
        if let Ok(Some(mod_info)) = pdb.module_info(&module)
            && let Ok(mut mod_syms) = mod_info.symbols()
        {
            while let Ok(Some(sym)) = mod_syms.next() {
                if !sym.starts_scope() {
                    continue;
                }
                if let Ok(SymbolData::Procedure(proc_sym)) = sym.parse()
                    && let Some(sym_rva) = proc_sym.offset.to_rva(&address_map)
                {
                    let raw = proc_sym.name.to_string().into_owned();
                    mod_map.insert(sym_rva.0, maybe_demangle_pdb_name(raw));
                }
            }
        }
        let hit = mod_map.get(&rva).cloned();
        let mut cache = self.module_cache.lock().unwrap_or_else(|e| e.into_inner());
        cache.insert(module_idx, mod_map);
        hit
    }

    pub fn lookup_name(&self, query: &str) -> Option<u64> {
        let publics = self.init_publics()?;
        let demangled_query = demangle::demangle(query);
        for (&rva, name) in &publics.by_rva {
            if name == query || demangled_query.as_deref() == Some(name.as_str()) {
                return self.image_base.checked_add(u64::from(rva));
            }
        }
        None
    }
}

fn maybe_demangle_pdb_name(raw: String) -> String {
    if raw.starts_with('?') || raw.starts_with("_Z") || raw.starts_with("_R") {
        demangle::demangle(&raw).unwrap_or(raw)
    } else {
        raw
    }
}

/// Visit codeview types without retaining the stream or the decoded type records on the heap.
pub fn visit_pdb_types(
    path: &Path,
    visit: impl FnMut(DebugType) -> Result<(), String>,
) -> Result<(), String> {
    let source = open_pdb_file(path)?;
    if source.0.get(0..4) == Some(b"BSJB") {
        // Roslyn .NET Portable PDB (`BSJB` CLI metadata stream); CodeView MSF types are absent.
        return Ok(());
    }
    let mut pdb = PDB::open(source).map_err(|error| format!("Invalid PDB file. {error}"))?;
    scan_pdb_types(&mut pdb, visit)
}

fn open_pdb_file(path: &Path) -> Result<PdbSource, String> {
    zeus_core::ByteSource::open(path)
        .map(PdbSource)
        .map_err(|error| format!("Could not open {}. {error}", path.display()))
}

#[derive(Debug)]
struct PdbSource(zeus_core::ByteSource);

#[derive(Debug)]
struct PdbView {
    source: zeus_core::ByteSource,
    range: Range<usize>,
}

impl pdb::SourceView<'_> for PdbView {
    fn as_slice(&self) -> &[u8] {
        &self.source[self.range.clone()]
    }
}

impl<'s> pdb::Source<'s> for PdbSource {
    fn view(
        &mut self,
        slices: &[pdb::SourceSlice],
    ) -> std::io::Result<Box<dyn pdb::SourceView<'s>>> {
        let invalid = || {
            std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "PDB stream extends past its source.",
            )
        };
        let mut length = 0usize;
        let mut ranges = Vec::with_capacity(slices.len());
        for slice in slices {
            let start = usize::try_from(slice.offset).map_err(|_| invalid())?;
            let end = start
                .checked_add(slice.size)
                .filter(|&end| end <= self.0.len())
                .ok_or_else(invalid)?;
            length = length
                .checked_add(slice.size)
                .filter(|&len| len <= self.0.len())
                .ok_or_else(invalid)?;
            ranges.push(start..end);
        }
        if let (Some(first), Some(last)) = (ranges.first(), ranges.last())
            && ranges.windows(2).all(|pair| pair[0].end == pair[1].start)
        {
            return Ok(Box::new(PdbView {
                source: self.0.clone(),
                range: first.start..last.end,
            }));
        }
        let source = zeus_core::ByteSource::from_chunks(
            ranges.into_iter().map(|range| &self.0[range]),
            length,
        )?;
        Ok(Box::new(PdbView {
            source,
            range: 0..length,
        }))
    }
}

fn apply_pdb_symbols(layout: &mut Layout, info: &DebugInfo) {
    let base = layout
        .image_base
        .unwrap_or_else(|| layout.sections.iter().map(|s| s.address).min().unwrap_or(0) & !0xfff);
    let mut existing: BTreeSet<u64> = layout.symbols.iter().filter_map(|s| s.address).collect();
    for func in &info.functions {
        if func.low_pc == 0 {
            continue;
        }
        let Some(va) = base.checked_add(func.low_pc) else {
            continue;
        };
        let is_exec = layout.section(va).is_some_and(|s| s.executable);
        if is_exec {
            layout.function_starts.push(va);
        }
        if existing.insert(va) {
            let size = func
                .high_pc
                .and_then(|end| end.checked_sub(func.low_pc))
                .unwrap_or(0);
            layout.symbols.push(Symbol {
                name: func.name.clone(),
                address: Some(va),
                size,
                kind: if is_exec {
                    SymbolKind::Function
                } else {
                    SymbolKind::Data
                },
            });
        }
    }
}

fn resolve_pdb_procedure_type(
    finder: &TypeFinder<'_>,
    idx: TypeIndex,
    ptr_size: u64,
) -> Option<(DebugPrototype, Option<bool>)> {
    let item = finder.find(idx).ok()?;
    let (return_type, argument_list, this_pointer) = match item.parse().ok()? {
        TypeData::Procedure(proc) => (proc.return_type, proc.argument_list, None),
        TypeData::MemberFunction(mf) => {
            (Some(mf.return_type), mf.argument_list, mf.this_pointer_type)
        }
        _ => return None,
    };
    let (result, returns_void) = match return_type {
        Some(ret_idx) => {
            let resolved = resolve_pdb_type(finder, ret_idx, 0, ptr_size);
            let is_void = resolved.0 == "void";
            (resolved, Some(is_void))
        }
        None => (("void".into(), Some(0)), Some(true)),
    };
    let mut parameters = Vec::new();
    if let Some(this_idx) = this_pointer {
        let (type_name, byte_size) = resolve_pdb_type(finder, this_idx, 0, ptr_size);
        parameters.push(DebugField {
            name: "this_ptr".into(),
            type_name,
            offset: None,
            byte_size,
            array_lengths: Vec::new(),
            bit_size: None,
        });
    }
    if let Ok(arg_item) = finder.find(argument_list)
        && let Ok(TypeData::ArgumentList(args)) = arg_item.parse()
    {
        for (i, &arg_idx) in args.arguments.iter().enumerate() {
            let (type_name, byte_size) = resolve_pdb_type(finder, arg_idx, 0, ptr_size);
            let array_lengths = resolve_pdb_array_lengths(finder, arg_idx, ptr_size);
            parameters.push(DebugField {
                name: format!("arg{i}"),
                type_name,
                offset: None,
                byte_size,
                array_lengths,
                bit_size: None,
            });
        }
    }
    Some((
        DebugPrototype {
            result,
            parameters,
            variadic: false,
        },
        returns_void,
    ))
}

fn resolve_pdb_array_lengths(
    finder: &TypeFinder<'_>,
    mut idx: TypeIndex,
    ptr_size: u64,
) -> Vec<u64> {
    for _ in 0..8 {
        let Ok(item) = finder.find(idx) else {
            return Vec::new();
        };
        match item.parse() {
            Ok(TypeData::Modifier(m)) => idx = m.underlying_type,
            Ok(TypeData::Array(a)) => {
                let (_, elem_sz) = resolve_pdb_type(finder, a.element_type, 0, ptr_size);
                let mut prev = elem_sz.unwrap_or(1).max(1);
                let mut dims = Vec::with_capacity(a.dimensions.len());
                for &dim_bytes in &a.dimensions {
                    let dim_u64 = u64::from(dim_bytes);
                    dims.push(dim_u64 / prev);
                    prev = dim_u64.max(1);
                }
                dims.reverse();
                return dims;
            }
            _ => return Vec::new(),
        }
    }
    Vec::new()
}

fn collect_pdb_fields(
    finder: &TypeFinder<'_>,
    list_idx: TypeIndex,
    ptr_size: u64,
) -> Vec<DebugField> {
    let mut fields = Vec::new();
    let mut current = Some(list_idx);
    for _ in 0..64 {
        let Some(idx) = current.take() else {
            break;
        };
        let Ok(item) = finder.find(idx) else {
            break;
        };
        let Ok(TypeData::FieldList(list)) = item.parse() else {
            break;
        };
        for member in list.fields {
            if let TypeData::Member(m) = member {
                let (type_name, byte_size, bit_size) = match finder
                    .find(m.field_type)
                    .ok()
                    .and_then(|it| it.parse().ok())
                {
                    Some(TypeData::Bitfield(bf)) => {
                        let (tn, sz) = resolve_pdb_type(finder, bf.underlying_type, 0, ptr_size);
                        (tn, sz, Some(u64::from(bf.length)))
                    }
                    _ => {
                        let (tn, sz) = resolve_pdb_type(finder, m.field_type, 0, ptr_size);
                        (tn, sz, None)
                    }
                };
                let array_lengths = resolve_pdb_array_lengths(finder, m.field_type, ptr_size);
                fields.push(DebugField {
                    name: m.name.to_string().into_owned(),
                    type_name,
                    offset: Some(m.offset),
                    byte_size,
                    array_lengths,
                    bit_size,
                });
            }
        }
        current = list.continuation;
    }
    fields
}

fn collect_pdb_enum_variants(
    finder: &TypeFinder<'_>,
    list_idx: TypeIndex,
) -> Vec<DebugEnumVariant> {
    let mut variants = Vec::new();
    let mut current = Some(list_idx);
    for _ in 0..64 {
        let Some(idx) = current.take() else {
            break;
        };
        let Ok(item) = finder.find(idx) else {
            break;
        };
        let Ok(TypeData::FieldList(list)) = item.parse() else {
            break;
        };
        for member in list.fields {
            if let TypeData::Enumerate(ev) = member {
                let value = match ev.value {
                    Variant::U8(v) => i64::from(v),
                    Variant::I8(v) => i64::from(v),
                    Variant::U16(v) => i64::from(v),
                    Variant::I16(v) => i64::from(v),
                    Variant::U32(v) => i64::from(v),
                    Variant::I32(v) => i64::from(v),
                    Variant::U64(v) => v as i64,
                    Variant::I64(v) => v,
                };
                variants.push(DebugEnumVariant {
                    name: ev.name.to_string().into_owned(),
                    value,
                });
            }
        }
        current = list.continuation;
    }
    variants
}

fn resolve_pdb_type(
    finder: &TypeFinder<'_>,
    idx: TypeIndex,
    depth: usize,
    ptr_size: u64,
) -> (String, Option<u64>) {
    if depth > 8 {
        return ("void *".into(), Some(ptr_size));
    }
    let Ok(item) = finder.find(idx) else {
        return ("uint64_t".into(), None);
    };
    match item.parse() {
        Ok(TypeData::Primitive(st)) => {
            let (name, size) = match st.kind {
                PrimitiveKind::Void => ("void", None),
                PrimitiveKind::Bool8 => ("bool", Some(1)),
                PrimitiveKind::Char | PrimitiveKind::I8 | PrimitiveKind::RChar => {
                    ("int8_t", Some(1))
                }
                PrimitiveKind::UChar | PrimitiveKind::U8 => ("uint8_t", Some(1)),
                PrimitiveKind::Short | PrimitiveKind::I16 => ("int16_t", Some(2)),
                PrimitiveKind::UShort | PrimitiveKind::U16 | PrimitiveKind::WChar => {
                    ("uint16_t", Some(2))
                }
                PrimitiveKind::Long | PrimitiveKind::I32 => ("int32_t", Some(4)),
                PrimitiveKind::ULong | PrimitiveKind::U32 => ("uint32_t", Some(4)),
                PrimitiveKind::Quad | PrimitiveKind::I64 => ("int64_t", Some(8)),
                PrimitiveKind::UQuad | PrimitiveKind::U64 => ("uint64_t", Some(8)),
                PrimitiveKind::F32 => ("float", Some(4)),
                PrimitiveKind::F64 => ("double", Some(8)),
                _ => ("uintptr_t", Some(ptr_size)),
            };
            if st.indirection.is_some() {
                (format!("{name} *"), Some(ptr_size))
            } else {
                (name.into(), size)
            }
        }
        Ok(TypeData::Pointer(p)) => {
            let (base, _) = resolve_pdb_type(finder, p.underlying_type, depth + 1, ptr_size);
            (format!("{base} *"), Some(ptr_size))
        }
        Ok(TypeData::Modifier(m)) => {
            resolve_pdb_type(finder, m.underlying_type, depth + 1, ptr_size)
        }
        Ok(TypeData::Bitfield(bf)) => {
            resolve_pdb_type(finder, bf.underlying_type, depth + 1, ptr_size)
        }
        Ok(TypeData::Class(c)) => {
            let size = (!c.properties.forward_reference()).then_some(c.size);
            (c.name.to_string().into_owned(), size)
        }
        Ok(TypeData::Union(u)) => {
            let size = (!u.properties.forward_reference()).then_some(u.size);
            (u.name.to_string().into_owned(), size)
        }
        Ok(TypeData::Enumeration(e)) => {
            let size = if e.properties.forward_reference() {
                None
            } else {
                resolve_pdb_type(finder, e.underlying_type, depth + 1, ptr_size)
                    .1
                    .or(Some(4))
            };
            (e.name.to_string().into_owned(), size)
        }
        Ok(TypeData::Array(a)) => resolve_pdb_type(finder, a.element_type, depth + 1, ptr_size),
        _ => ("uint64_t".into(), None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_pdb_gracefully_and_handles_empty_dwarf() {
        assert!(parse_pdb(b"not a pdb").is_err());
        let empty = BTreeMap::new();
        let parsed = parse_dwarf(&empty, Endian::Little).unwrap();
        assert_eq!(parsed.format, "DWARF");
        assert!(parsed.functions.is_empty());
    }

    #[test]
    fn dwarf_typedef_cross_cu_ref_addr_ranges_locals_and_inlined_calls() {
        let mut abbrev = Vec::new();
        // 1: DW_TAG_compile_unit (0x11), children=1, DW_AT_low_pc(0x11)/DW_FORM_addr(0x01)
        abbrev.extend_from_slice(&[0x01, 0x11, 0x01, 0x11, 0x01, 0x00, 0x00]);
        // 2: DW_TAG_base_type (0x24), children=0, DW_AT_name/string, DW_AT_byte_size/data1
        abbrev.extend_from_slice(&[0x02, 0x24, 0x00, 0x03, 0x08, 0x0b, 0x0b, 0x00, 0x00]);
        // 3: DW_TAG_typedef (0x16), children=0, DW_AT_name/string, DW_AT_type/ref4
        abbrev.extend_from_slice(&[0x03, 0x16, 0x00, 0x03, 0x08, 0x49, 0x13, 0x00, 0x00]);
        // 4: DW_TAG_subprogram (0x2e), children=1, name/string, ranges/sec_offset, type/ref_addr
        abbrev.extend_from_slice(&[
            0x04, 0x2e, 0x01, 0x03, 0x08, 0x55, 0x17, 0x49, 0x10, 0x00, 0x00,
        ]);
        // 5: DW_TAG_variable (0x34), children=0, name/string, type/ref_addr
        abbrev.extend_from_slice(&[0x05, 0x34, 0x00, 0x03, 0x08, 0x49, 0x10, 0x00, 0x00]);
        // 6: DW_TAG_inlined_subroutine (0x1d), children=0, name/string, low_pc/addr, high_pc/data4
        abbrev.extend_from_slice(&[
            0x06, 0x1d, 0x00, 0x03, 0x08, 0x11, 0x01, 0x12, 0x06, 0x00, 0x00,
        ]);
        abbrev.push(0x00);

        let build_cu = |body: &[u8]| -> Vec<u8> {
            let unit_len = (7 + body.len()) as u32;
            let mut out = Vec::new();
            out.extend_from_slice(&unit_len.to_le_bytes());
            out.extend_from_slice(&4u16.to_le_bytes()); // DWARF v4
            out.extend_from_slice(&0u32.to_le_bytes()); // debug_abbrev_offset
            out.push(8); // address_size
            out.extend_from_slice(body);
            out
        };

        // CU1: defines uint32_t at DIE offset 0x14 (11 + 9 bytes) and typedef my_handle_t -> uint32_t.
        let mut cu1_body = Vec::new();
        cu1_body.push(1); // abbrev 1: compile_unit
        cu1_body.extend_from_slice(&0x1000u64.to_le_bytes());
        let uint32_off = (11 + cu1_body.len()) as u32;
        assert_eq!(uint32_off, 0x14);
        cu1_body.push(2); // abbrev 2: base_type
        cu1_body.extend_from_slice(b"uint32_t\0");
        cu1_body.push(4);
        let typedef_off = (11 + cu1_body.len()) as u32;
        cu1_body.push(3); // abbrev 3: typedef
        cu1_body.extend_from_slice(b"my_handle_t\0");
        cu1_body.extend_from_slice(&uint32_off.to_le_bytes());
        cu1_body.push(0); // end children

        // CU2: subprogram referencing DW_AT_ranges and CU1's typedef/base type via DW_FORM_ref_addr.
        let mut cu2_body = Vec::new();
        cu2_body.push(1); // abbrev 1: compile_unit
        cu2_body.extend_from_slice(&0x2000u64.to_le_bytes());
        cu2_body.push(4); // abbrev 4: subprogram
        cu2_body.extend_from_slice(b"range_fn\0");
        cu2_body.extend_from_slice(&0u32.to_le_bytes()); // .debug_ranges offset 0
        cu2_body.extend_from_slice(&uint32_off.to_le_bytes()); // cross-CU ref_addr
        cu2_body.push(5); // abbrev 5: variable
        cu2_body.extend_from_slice(b"local_handle\0");
        cu2_body.extend_from_slice(&typedef_off.to_le_bytes()); // cross-CU ref_addr to typedef
        cu2_body.push(6); // abbrev 6: inlined_subroutine
        cu2_body.extend_from_slice(b"inline_helper\0");
        cu2_body.extend_from_slice(&0x2010u64.to_le_bytes());
        cu2_body.extend_from_slice(&0x10u32.to_le_bytes());
        cu2_body.push(0); // end subprogram children
        cu2_body.push(0); // end CU2 children

        let mut debug_info = build_cu(&cu1_body);
        debug_info.extend_from_slice(&build_cu(&cu2_body));

        let mut debug_ranges = Vec::new();
        for pair in [(0x00u64, 0x30u64), (0x40u64, 0x58u64), (0u64, 0u64)] {
            debug_ranges.extend_from_slice(&pair.0.to_le_bytes());
            debug_ranges.extend_from_slice(&pair.1.to_le_bytes());
        }

        let mut sections = BTreeMap::new();
        sections.insert(".debug_info".to_string(), debug_info.as_slice());
        sections.insert(".debug_abbrev".to_string(), abbrev.as_slice());
        sections.insert(".debug_ranges".to_string(), debug_ranges.as_slice());

        let parsed = parse_dwarf(&sections, Endian::Little).unwrap();
        let td = parsed
            .types
            .iter()
            .find(|t| t.name == "my_handle_t")
            .expect("typedef my_handle_t missing");
        assert_eq!(td.kind, "typedef");
        assert_eq!(td.underlying_type.as_deref(), Some("uint32_t"));

        let func = parsed
            .functions
            .iter()
            .find(|f| f.name == "range_fn")
            .expect("DW_AT_ranges function missing");
        assert_eq!(func.low_pc, 0x2000);
        assert_eq!(func.high_pc, Some(0x2058));
        assert_eq!(
            func.prototype.as_ref().map(|p| p.result.clone()),
            Some(("uint32_t".to_string(), Some(4)))
        );
        assert_eq!(func.locals.len(), 1);
        assert_eq!(func.locals[0].name, "local_handle");
        assert_eq!(func.locals[0].type_name, "my_handle_t");
        assert_eq!(func.inlined.len(), 1);
        assert_eq!(func.inlined[0].name, "inline_helper");
        assert_eq!(func.inlined[0].low_pc, 0x2010);
        assert_eq!(func.inlined[0].high_pc, Some(0x2020));
    }

    fn build_minimal_pdb(guid_bytes: [u8; 16], age: u32) -> Vec<u8> {
        let page_size = 4096usize;
        let mut out = vec![0u8; page_size * 6];
        // Page 0: MSF 7.00 header
        out[0..32].copy_from_slice(b"Microsoft C/C++ MSF 7.00\r\n\x1aDS\0\0\0");
        out[32..36].copy_from_slice(&(page_size as u32).to_le_bytes());
        out[36..40].copy_from_slice(&1u32.to_le_bytes()); // free_page_map
        out[40..44].copy_from_slice(&6u32.to_le_bytes()); // pages_used
        out[44..48].copy_from_slice(&16u32.to_le_bytes()); // directory_size
        out[48..52].copy_from_slice(&0u32.to_le_bytes()); // reserved
        out[52..56].copy_from_slice(&3u32.to_le_bytes()); // stream_table_location_location = page 3

        // Page 3: stream directory page list -> [page 4]
        out[3 * page_size..3 * page_size + 4].copy_from_slice(&4u32.to_le_bytes());

        // Page 4: stream directory (num_streams=2, sizes=[0, 32], stream1_pages=[5])
        let dir_off = 4 * page_size;
        out[dir_off..dir_off + 4].copy_from_slice(&2u32.to_le_bytes());
        out[dir_off + 4..dir_off + 8].copy_from_slice(&0u32.to_le_bytes());
        out[dir_off + 8..dir_off + 12].copy_from_slice(&32u32.to_le_bytes());
        out[dir_off + 12..dir_off + 16].copy_from_slice(&5u32.to_le_bytes());

        // Page 5: Stream 1 (PDBInformation)
        let s1 = 5 * page_size;
        out[s1..s1 + 4].copy_from_slice(&20000404u32.to_le_bytes()); // VC70
        out[s1 + 4..s1 + 8].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        out[s1 + 8..s1 + 12].copy_from_slice(&age.to_le_bytes());
        // PDB stores Uuid fields in LE (u32, u16, u16) followed by 8 bytes, matching RSDS
        out[s1 + 12..s1 + 28].copy_from_slice(&guid_bytes);
        out[s1 + 28..s1 + 32].copy_from_slice(&0u32.to_le_bytes()); // names_size
        out
    }

    fn format_rsds_guid(raw: &[u8; 16]) -> String {
        let d1 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let d2 = u16::from_le_bytes(raw[4..6].try_into().unwrap());
        let d3 = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        format!(
            "{d1:08X}{d2:04X}{d3:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
            raw[8], raw[9], raw[10], raw[11], raw[12], raw[13], raw[14], raw[15]
        )
    }

    #[test]
    fn find_companion_pdb_matches_stem_codeview_renamed_and_rejects_mismatch() {
        struct TempDir(PathBuf);
        impl Drop for TempDir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
        let dir = std::env::temp_dir().join(format!(
            "zeus_ab3_pdb_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let _guard = TempDir(dir.clone());
        let dir = dir.as_path();
        let guid_raw = [
            0x8A, 0xBE, 0x91, 0xD8, 0x2B, 0x43, 0x4D, 0x1F, 0xAF, 0x00, 0xC8, 0x1E, 0xB8, 0x87,
            0x98, 0xE7,
        ];
        let guid_hex = format_rsds_guid(&guid_raw);
        let pdb_bytes = build_minimal_pdb(guid_raw, 1);
        assert_eq!(pdb_identity(&pdb_bytes), Some((guid_hex.clone(), 1)));

        let mut layout = Layout::new(
            "PE",
            zeus_core::arch::Architecture::X86_64,
            Endian::Little,
            64,
        );
        layout.debug_identity.pe_pdb_guid = Some(guid_hex.clone());
        layout.debug_identity.pe_pdb_age = Some(1);
        layout.debug_identity.pe_pdb_path = Some(r"C:\build\Release\orig_name.pdb".into());

        let bin_path = dir.join("app_x64.dll");
        std::fs::write(&bin_path, b"MZ").unwrap();

        // 1. Mismatched GUID and mismatched Age are rejected
        let wrong_guid = build_minimal_pdb([0x11; 16], 1);
        let wrong_age = build_minimal_pdb(guid_raw, 2);
        std::fs::write(dir.join("app_x64.pdb"), &wrong_guid).unwrap();
        std::fs::write(dir.join("other_wrong_age.pdb"), &wrong_age).unwrap();
        assert_eq!(find_companion_pdb(&bin_path, &layout), None);

        // 2. Renamed sibling PDB matches strictly via RSDS GUID + Age
        let renamed_pdb = dir.join("renamed_symbols.pdb");
        std::fs::write(&renamed_pdb, &pdb_bytes).unwrap();
        assert_eq!(
            find_companion_pdb(&bin_path, &layout),
            Some(renamed_pdb.clone())
        );

        // 3. Exact binary stem overrides renamed scan when valid
        std::fs::write(dir.join("app_x64.pdb"), &pdb_bytes).unwrap();
        assert_eq!(
            find_companion_pdb(&bin_path, &layout),
            Some(dir.join("app_x64.pdb"))
        );

        // 4. CodeView RSDS basename takes priority over exact stem
        let cv_pdb = dir.join("orig_name.pdb");
        std::fs::write(&cv_pdb, &pdb_bytes).unwrap();
        assert_eq!(find_companion_pdb(&bin_path, &layout), Some(cv_pdb));
    }

    #[test]
    fn fast_msf7_identity_and_lazy_pdb_index_work_without_eager_load() {
        let guid_raw = [
            0x12, 0x34, 0x56, 0x78, 0x9A, 0xBC, 0xDE, 0xF0, 0x11, 0x22, 0x33, 0x44, 0x55, 0x66,
            0x77, 0x88,
        ];
        let pdb_bytes = build_minimal_pdb(guid_raw, 7);
        assert_eq!(
            fast_msf7_pdb_identity(&pdb_bytes),
            pdb_source_identity(Cursor::new(&pdb_bytes))
        );

        let tmp =
            std::env::temp_dir().join(format!("zeus_bc1_lazy_pdb_{}.pdb", std::process::id()));
        std::fs::write(&tmp, &pdb_bytes).unwrap();
        let idx = LazyPdbIndex::new(tmp.clone(), 0x1_8000_0000);
        assert_eq!(idx.path(), tmp.as_path());
        assert!(idx.publics.get().is_none());
        assert_eq!(idx.lookup_public_va(0x1_8000_1000), None);
        let _ = std::fs::remove_file(&tmp);
    }
}
