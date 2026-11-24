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
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DebugField {
    pub name: String,
    pub type_name: String,
    pub offset: Option<u64>,
    pub byte_size: Option<u64>,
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

/// Extract function starts from an ELF/Mach-O `.eh_frame` section via pure-Rust `gimli`.
pub fn parse_eh_frame_starts(
    eh_frame_bytes: &[u8],
    eh_frame_vaddr: u64,
    endian: Endian,
    address_size: u8,
) -> Vec<u64> {
    let mut starts = Vec::new();
    match endian {
        Endian::Little => {
            collect_eh_frame(
                EhFrame::new(eh_frame_bytes, LittleEndian),
                eh_frame_vaddr,
                address_size,
                &mut starts,
            );
        }
        Endian::Big => {
            collect_eh_frame(
                EhFrame::new(eh_frame_bytes, BigEndian),
                eh_frame_vaddr,
                address_size,
                &mut starts,
            );
        }
    }
    starts.sort_unstable();
    starts.dedup();
    starts
}

fn collect_eh_frame<R: Reader<Offset = usize>>(
    mut eh_frame: EhFrame<R>,
    eh_frame_vaddr: u64,
    address_size: u8,
    out: &mut Vec<u64>,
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
                    if start != 0 {
                        out.push(start);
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
    let mut sections = BTreeMap::<String, &[u8]>::new();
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
    if !sections.contains_key(".debug_info") {
        return None;
    }
    parse_dwarf(&sections, layout.endian).ok()
}

/// Parse DWARF sections (`.debug_info`, `.debug_abbrev`, `.debug_str`, `.debug_line`, ...).
pub fn parse_dwarf(
    sections: &BTreeMap<String, &[u8]>,
    endian: Endian,
) -> Result<DebugInfo, String> {
    let rt_endian = match endian {
        Endian::Little => RunTimeEndian::Little,
        Endian::Big => RunTimeEndian::Big,
    };
    let load = |id: gimli::SectionId| -> Result<EndianSlice<'_, RunTimeEndian>, gimli::Error> {
        let data = sections.get(id.name()).copied().unwrap_or(&[]);
        Ok(EndianSlice::new(data, rt_endian))
    };
    let dwarf = Dwarf::load(load).map_err(|e| format!("Failed to load DWARF sections: {e}"))?;

    let mut info = DebugInfo {
        format: "DWARF".into(),
        ..Default::default()
    };

    let mut units = dwarf.units();
    while let Ok(Some(header)) = units.next() {
        let Ok(unit) = dwarf.unit(header) else {
            continue;
        };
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
                        .and_then(|v| v.udata_value());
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
                        },
                    );
                }
            }
        }

        if let Ok(mut tree) = unit.entries_tree(None)
            && let Ok(root) = tree.root()
        {
            walk_dwarf_tree(&dwarf, &unit, root, &unit_files, &type_stubs, &mut info);
        }
    }

    Ok(info)
}

#[derive(Clone)]
struct DwarfTypeStub {
    tag: gimli::DwTag,
    name: Option<String>,
    byte_size: Option<u64>,
    inner: Option<UnitOffset<usize>>,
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
                let (base, _) = resolve_dwarf_type(inner, stubs, depth + 1);
                if base.ends_with('*') {
                    (format!("{base}*"), stub.byte_size.or(Some(8)))
                } else {
                    (format!("{base} *"), stub.byte_size.or(Some(8)))
                }
            } else {
                ("void *".into(), stub.byte_size.or(Some(8)))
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
        if let Ok(Some(gimli::Operation::PlusConstant { value })) = ops.next() {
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
) {
    let tag = node.entry().tag();
    match tag {
        gimli::DW_TAG_subprogram => {
            if let Some(func) = extract_dwarf_subprogram(dwarf, unit, node.entry(), unit_files) {
                info.functions.push(func);
            }
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                walk_dwarf_tree(dwarf, unit, child, unit_files, stubs, info);
            }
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
            let mut nested_children = Vec::new();
            let mut children = node.children();
            while let Ok(Some(child)) = children.next() {
                let ctag = child.entry().tag();
                if ctag == gimli::DW_TAG_member {
                    let fname = dwarf_entry_name(dwarf, unit, child.entry())
                        .unwrap_or_else(|| format!("field_{}", fields.len()));
                    let (type_name, fsize) = match child.entry().attr_value(gimli::DW_AT_type) {
                        Some(AttributeValue::UnitRef(off)) => resolve_dwarf_type(off, stubs, 0),
                        _ => ("uint64_t".into(), None),
                    };
                    let offset = dwarf_member_offset(unit, child.entry());
                    fields.push(DebugField {
                        name: fname,
                        type_name,
                        offset,
                        byte_size: fsize,
                    });
                } else {
                    nested_children.push(child.entry().offset());
                }
            }
            let _ = nested_children;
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
                walk_dwarf_tree(dwarf, unit, child, unit_files, stubs, info);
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
    let low_pc = match entry.attr_value(gimli::DW_AT_low_pc)? {
        AttributeValue::Addr(addr) => addr,
        _ => return None,
    };
    let high_pc = entry
        .attr_value(gimli::DW_AT_high_pc)
        .and_then(|v| match v {
            AttributeValue::Addr(addr) => Some(addr),
            AttributeValue::Udata(delta) => low_pc.checked_add(delta),
            AttributeValue::Data1(d) => low_pc.checked_add(u64::from(d)),
            AttributeValue::Data2(d) => low_pc.checked_add(u64::from(d)),
            AttributeValue::Data4(d) => low_pc.checked_add(u64::from(d)),
            AttributeValue::Data8(d) => low_pc.checked_add(d),
            _ => None,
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
    })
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

/// Parse a Windows `.pdb` file in pure Rust extracting public/global symbols and UDT types.
pub fn parse_pdb(bytes: &[u8]) -> Result<DebugInfo, String> {
    let cursor = Cursor::new(bytes);
    let mut pdb = PDB::open(cursor).map_err(|e| format!("Invalid PDB file: {e}"))?;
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
                            });
                        }
                    }
                    _ => {}
                }
            }
        }
    }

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
                        info.types.push(DebugType {
                            name: c.name.to_string().into_owned(),
                            kind: format!("{:?}", c.kind).to_ascii_lowercase(),
                            byte_size: Some(c.size),
                            fields,
                            variants: Vec::new(),
                        });
                    }
                    TypeData::Union(u) if !u.properties.forward_reference() => {
                        let fields = collect_pdb_fields(&finder, u.fields);
                        info.types.push(DebugType {
                            name: u.name.to_string().into_owned(),
                            kind: "union".into(),
                            byte_size: Some(u.size),
                            fields,
                            variants: Vec::new(),
                        });
                    }
                    TypeData::Enumeration(e) if !e.properties.forward_reference() => {
                        let variants = collect_pdb_enum_variants(&finder, e.fields);
                        info.types.push(DebugType {
                            name: e.name.to_string().into_owned(),
                            kind: "enum".into(),
                            byte_size: None,
                            fields: Vec::new(),
                            variants,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(info)
}

/// Apply PDB public/procedure symbols onto an existing `Layout` (`image_base + RVA`).
pub fn apply_pdb_to_layout(layout: &mut Layout, pdb_bytes: &[u8]) -> Result<DebugInfo, String> {
    let info = parse_pdb(pdb_bytes)?;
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
    Ok(info)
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
