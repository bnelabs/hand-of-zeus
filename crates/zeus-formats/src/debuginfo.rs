//! Pure-Rust DWARF (`gimli`) and Windows PDB (`pdb`) debug-information loaders.

use crate::demangle;
use gimli::{
    AttributeValue, BaseAddresses, BigEndian, DebuggingInformationEntry, Dwarf, EhFrame,
    EndianSlice, LittleEndian, Reader, RunTimeEndian, Unit, UnitOffset, UnwindSection,
};
use pdb::{
    FallibleIterator, PDB, PrimitiveKind, SymbolData, TypeData, TypeFinder, TypeIndex, Variant,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, HashMap},
    io::Cursor,
    ops::Range,
    path::Path,
};
use zeus_core::arch::{Endian, Layout, Symbol, SymbolKind};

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
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugInfo {
    pub format: String,
    pub functions: Vec<DebugFunction>,
    pub types: Vec<DebugType>,
    pub source_files: Vec<String>,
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
    while let Ok(Some(entry)) = entries.next() {
        match entry {
            gimli::CieOrFde::Cie(cie) => {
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
                        out.push(EhFrameRange {
                            range: start..end,
                            lsda: fde.lsda().and_then(|pointer| match pointer {
                                gimli::Pointer::Direct(address) => Some(address),
                                gimli::Pointer::Indirect(_) => None,
                            }),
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
    for section in &layout.sections {
        if section.name.starts_with(".debug_") || section.name.starts_with("__debug_") {
            let normalized = section
                .name
                .strip_prefix("__")
                .map(|rest| format!(".{rest}"))
                .unwrap_or_else(|| section.name.clone());
            sections.insert(normalized, section.bytes(payload));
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
                functions.extend(extract_dwarf_subprogram(&dwarf, &unit, entry, &[]));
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

fn visit_dwarf_units(
    sections: &BTreeMap<String, &[u8]>,
    endian: Endian,
    mut visit: impl FnMut(DebugInfo) -> Result<(), String>,
) -> Result<(), String> {
    let dwarf = load_dwarf(sections, endian)?;

    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
        let mut info = DebugInfo::default();
        let mut unit_files = Vec::new();
        if let Some(ref line_program) = unit.line_program {
            let header = line_program.header();
            for file in header.file_names() {
                if let Ok(name) = dwarf.attr_string(&unit, file.path_name()) {
                    let s = name.to_string_lossy().into_owned();
                    if !info.source_files.contains(&s) {
                        info.source_files.push(s.clone());
                    }
                    unit_files.push(s);
                }
            }
        }

        let mut type_stubs = HashMap::<UnitOffset<usize>, DwarfTypeStub>::new();
        {
            let mut entries = unit.entries();
            while let Ok(Some(entry)) = entries.next_dfs() {
                let tag = entry.tag();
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
                    let name = dwarf_entry_name(&dwarf, &unit, entry);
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
                    let inner = match entry.attr_value(gimli::DW_AT_type) {
                        Some(AttributeValue::UnitRef(off)) => Some(off),
                        _ => None,
                    };
                    type_stubs.insert(
                        entry.offset(),
                        DwarfTypeStub {
                            tag,
                            name,
                            byte_size,
                            inner,
                            array_lengths: if tag == gimli::DW_TAG_array_type {
                                dwarf_array_lengths(&unit, entry.offset())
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

        if let Ok(mut tree) = unit.entries_tree(None)
            && let Ok(root) = tree.root()
        {
            walk_dwarf_tree(&dwarf, &unit, root, &unit_files, &type_stubs, &mut info, 0);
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
    inner: Option<UnitOffset<usize>>,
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
    mut at: UnitOffset<usize>,
    stubs: &HashMap<UnitOffset<usize>, DwarfTypeStub>,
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
    offset: UnitOffset<usize>,
    stubs: &HashMap<UnitOffset<usize>, DwarfTypeStub>,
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

fn walk_dwarf_tree<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &Unit<R>,
    node: gimli::EntriesTreeNode<'_, '_, R>,
    unit_files: &[String],
    stubs: &HashMap<UnitOffset<usize>, DwarfTypeStub>,
    info: &mut DebugInfo,
    depth: usize,
) {
    if depth >= 256 {
        return;
    }
    let tag = node.entry().tag();
    match tag {
        gimli::DW_TAG_subprogram => {
            let mut function = extract_dwarf_subprogram(dwarf, unit, node.entry(), unit_files);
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
                let result = match node.entry().attr_value(gimli::DW_AT_type) {
                    Some(AttributeValue::UnitRef(offset)) if stubs.contains_key(&offset) => {
                        resolve_dwarf_type(offset, stubs, 0)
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
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                if let Some(proto) = &mut prototype {
                    let entry = child.entry();
                    match entry.tag() {
                        gimli::DW_TAG_formal_parameter => {
                            if let Some(AttributeValue::UnitRef(off)) =
                                entry.attr_value(gimli::DW_AT_type)
                                && stubs.contains_key(&off)
                            {
                                let (type_name, byte_size) = resolve_dwarf_type(off, stubs, 0);
                                proto.parameters.push(DebugField {
                                    name: dwarf_entry_name(dwarf, unit, entry).unwrap_or_else(
                                        || format!("arg{}", proto.parameters.len()),
                                    ),
                                    type_name,
                                    offset: None,
                                    byte_size,
                                    array_lengths: Vec::new(),
                                    bit_size: None,
                                });
                            } else {
                                prototype = None;
                            }
                        }
                        gimli::DW_TAG_unspecified_parameters => proto.variadic = true,
                        _ => {}
                    }
                }
                walk_dwarf_tree(dwarf, unit, child, unit_files, stubs, info, depth + 1);
            }
            if let Some(func) = &mut function {
                func.prototype = prototype;
            }
            info.functions.extend(function);
        }
        gimli::DW_TAG_structure_type | gimli::DW_TAG_union_type | gimli::DW_TAG_class_type => {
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
                        match child.entry().attr_value(gimli::DW_AT_type) {
                            Some(AttributeValue::UnitRef(off)) => {
                                let (name, size) = resolve_dwarf_type(off, stubs, 0);
                                (name, size, resolved_array_lengths(off, stubs))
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
                    walk_dwarf_tree(dwarf, unit, child, unit_files, stubs, info, depth + 1);
                }
            }
            if let Some(name) = name {
                info.types.push(DebugType {
                    name,
                    kind: kind.into(),
                    byte_size,
                    fields,
                    variants: Vec::new(),
                });
            }
        }
        gimli::DW_TAG_enumeration_type => {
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
                });
            }
        }
        gimli::DW_TAG_typedef => {
            if let Some(name) = dwarf_entry_name(dwarf, unit, node.entry()) {
                let byte_size = node
                    .entry()
                    .attr_value(gimli::DW_AT_byte_size)
                    .and_then(|v| v.udata_value());
                info.types.push(DebugType {
                    name,
                    kind: "typedef".into(),
                    byte_size,
                    fields: Vec::new(),
                    variants: Vec::new(),
                });
            }
        }
        _ => {
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                walk_dwarf_tree(dwarf, unit, child, unit_files, stubs, info, depth + 1);
            }
        }
    }
}

fn extract_dwarf_subprogram<R: Reader<Offset = usize>>(
    dwarf: &Dwarf<R>,
    unit: &gimli::Unit<R>,
    entry: &DebuggingInformationEntry<R>,
    unit_files: &[String],
) -> Option<DebugFunction> {
    let low_pc = dwarf
        .attr_address(unit, entry.attr_value(gimli::DW_AT_low_pc)?)
        .ok()??;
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
    let raw_name = entry
        .attr_value(gimli::DW_AT_linkage_name)
        .or_else(|| entry.attr_value(gimli::DW_AT_MIPS_linkage_name))
        .or_else(|| entry.attr_value(gimli::DW_AT_name))
        .and_then(|v| dwarf.attr_string(unit, v).ok())
        .and_then(|s| s.to_string_lossy().ok().map(|c| c.into_owned()))?;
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
        returns_void: dwarf_return_declaration(unit, entry, false, 8),
        prototype: None,
    })
}

// Line-table-only DIEs omit signatures. Treat an absent type as void only
// when a complete prototype is advertised on the DIE or its declaration.
fn dwarf_return_declaration<R: Reader<Offset = usize>>(
    unit: &Unit<R>,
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
        let AttributeValue::UnitRef(offset) = declaration else {
            return None;
        };
        return dwarf_return_declaration(unit, &unit.entry(offset).ok()?, prototyped, depth - 1);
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

/// Parse a Windows `.pdb` file's CodeView identity `(32-char uppercase hex GUID, age)`.
pub fn pdb_identity(bytes: &[u8]) -> Option<(String, u32)> {
    let mut pdb = PDB::open(Cursor::new(bytes)).ok()?;
    let info = pdb.pdb_information().ok()?;
    let b = info.guid.as_bytes();
    let mut guid = String::with_capacity(32);
    for byte in b {
        guid.push_str(&format!("{byte:02X}"));
    }
    Some((guid, info.age))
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

    let mut info = DebugInfo {
        format: "PDB".into(),
        ..Default::default()
    };

    if let Ok(symbols) = pdb.global_symbols() {
        let mut iter = symbols.iter();
        while let Ok(Some(sym)) = iter.next() {
            if let Ok(parsed) = sym.parse() {
                match parsed {
                    SymbolData::Public(pub_sym) => {
                        if let Some(rva) = pub_sym.offset.to_rva(&address_map) {
                            let name = pub_sym.name.to_string().into_owned();
                            let demangled = demangle::demangle(&name);
                            info.functions.push(DebugFunction {
                                name,
                                demangled,
                                low_pc: u64::from(rva.0),
                                high_pc: None,
                                source_file: None,
                                line: None,
                                returns_void: None,
                                prototype: None,
                            });
                        }
                    }
                    SymbolData::Procedure(proc_sym) => {
                        if let Some(rva) = proc_sym.offset.to_rva(&address_map) {
                            let name = proc_sym.name.to_string().into_owned();
                            let demangled = demangle::demangle(&name);
                            info.functions.push(DebugFunction {
                                name,
                                demangled,
                                low_pc: u64::from(rva.0),
                                high_pc: Some(u64::from(rva.0) + u64::from(proc_sym.len)),
                                source_file: None,
                                line: None,
                                returns_void: None,
                                prototype: None,
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    if import_types {
        scan_pdb_types(&mut pdb, |ty| {
            info.types.push(ty);
            Ok(())
        })?;
    }
    Ok(info)
}

fn scan_pdb_types<'s>(
    pdb: &mut PDB<'s, impl pdb::Source<'s> + 's>,
    mut visit: impl FnMut(DebugType) -> Result<(), String>,
) -> Result<(), String> {
    if let Ok(tpi) = pdb.type_information() {
        let mut finder = tpi.finder();
        let mut populate = tpi.iter();
        while let Ok(Some(_item)) = populate.next() {
            finder.update(&populate);
        }
        let mut iter = tpi.iter();
        while let Ok(Some(item)) = iter.next() {
            if let Ok(parsed) = item.parse() {
                match parsed {
                    TypeData::Class(c) if !c.properties.forward_reference() => {
                        let fields = c
                            .fields
                            .map(|idx| collect_pdb_fields(&finder, idx))
                            .unwrap_or_default();
                        visit(DebugType {
                            name: c.name.to_string().into_owned(),
                            kind: format!("{:?}", c.kind).to_ascii_lowercase(),
                            byte_size: Some(c.size),
                            fields,
                            variants: Vec::new(),
                        })?;
                    }
                    TypeData::Union(u) if !u.properties.forward_reference() => {
                        let fields = collect_pdb_fields(&finder, u.fields);
                        visit(DebugType {
                            name: u.name.to_string().into_owned(),
                            kind: "union".into(),
                            byte_size: Some(u.size),
                            fields,
                            variants: Vec::new(),
                        })?;
                    }
                    TypeData::Enumeration(e) if !e.properties.forward_reference() => {
                        let variants = collect_pdb_enum_variants(&finder, e.fields);
                        visit(DebugType {
                            name: e.name.to_string().into_owned(),
                            kind: "enum".into(),
                            byte_size: None,
                            fields: Vec::new(),
                            variants,
                        })?;
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(())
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
        layout.function_starts.push(va);
        if existing.insert(va) {
            let size = func
                .high_pc
                .and_then(|end| end.checked_sub(func.low_pc))
                .unwrap_or(0);
            layout.symbols.push(Symbol {
                name: func.name.clone(),
                address: Some(va),
                size,
                kind: SymbolKind::Function,
            });
        }
    }
}

fn collect_pdb_fields(finder: &TypeFinder<'_>, list_idx: TypeIndex) -> Vec<DebugField> {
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
                let (type_name, byte_size) = resolve_pdb_type(finder, m.field_type, 0);
                fields.push(DebugField {
                    name: m.name.to_string().into_owned(),
                    type_name,
                    offset: Some(m.offset),
                    byte_size,
                    array_lengths: Vec::new(),
                    bit_size: None,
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
) -> (String, Option<u64>) {
    if depth > 8 {
        return ("void *".into(), Some(8));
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
                _ => ("uintptr_t", Some(8)),
            };
            if st.indirection.is_some() {
                (format!("{name} *"), Some(8))
            } else {
                (name.into(), size)
            }
        }
        Ok(TypeData::Pointer(p)) => {
            let (base, _) = resolve_pdb_type(finder, p.underlying_type, depth + 1);
            (format!("{base} *"), Some(8))
        }
        Ok(TypeData::Modifier(m)) => resolve_pdb_type(finder, m.underlying_type, depth + 1),
        Ok(TypeData::Class(c)) => (c.name.to_string().into_owned(), Some(c.size)),
        Ok(TypeData::Union(u)) => (u.name.to_string().into_owned(), Some(u.size)),
        Ok(TypeData::Enumeration(e)) => (e.name.to_string().into_owned(), Some(4)),
        Ok(TypeData::Array(a)) => resolve_pdb_type(finder, a.element_type, depth + 1),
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
}
