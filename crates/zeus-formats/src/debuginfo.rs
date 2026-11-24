//! Pure-Rust DWARF (`gimli`) and Windows PDB (`pdb`) debug-information loaders.

use crate::demangle;
use gimli::{
    AttributeValue, BaseAddresses, BigEndian, DebuggingInformationEntry, Dwarf, EhFrame,
    EndianSlice, LittleEndian, Reader, RunTimeEndian, UnwindSection,
};
use pdb::{FallibleIterator, PDB, SymbolData, TypeData};
use serde::{Deserialize, Serialize};
use std::{collections::BTreeMap, io::Cursor};
use zeus_core::arch::{Endian, Layout};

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
pub struct DebugType {
    pub name: String,
    pub kind: String,
    pub byte_size: Option<u64>,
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

        let mut entries = unit.entries();
        while let Ok(Some(entry)) = entries.next_dfs() {
            match entry.tag() {
                gimli::DW_TAG_subprogram => {
                    if let Some(func) = extract_dwarf_subprogram(&dwarf, &unit, entry, &unit_files)
                    {
                        info.functions.push(func);
                    }
                }
                gimli::DW_TAG_structure_type
                | gimli::DW_TAG_union_type
                | gimli::DW_TAG_enumeration_type
                | gimli::DW_TAG_typedef => {
                    if let Some(name) = dwarf_entry_name(&dwarf, &unit, entry) {
                        let kind = match entry.tag() {
                            gimli::DW_TAG_structure_type => "struct",
                            gimli::DW_TAG_union_type => "union",
                            gimli::DW_TAG_enumeration_type => "enum",
                            _ => "typedef",
                        };
                        let byte_size = entry
                            .attr_value(gimli::DW_AT_byte_size)
                            .and_then(|v| v.udata_value());
                        info.types.push(DebugType {
                            name,
                            kind: kind.into(),
                            byte_size,
                        });
                    }
                }
                _ => {}
            }
        }
    }

    Ok(info)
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
        let mut iter = tpi.iter();
        while let Ok(Some(item)) = iter.next() {
            if let Ok(parsed) = item.parse() {
                match parsed {
                    TypeData::Class(c) if !c.properties.forward_reference() => {
                        info.types.push(DebugType {
                            name: c.name.to_string().into_owned(),
                            kind: format!("{:?}", c.kind).to_ascii_lowercase(),
                            byte_size: Some(c.size),
                        });
                    }
                    TypeData::Union(u) if !u.properties.forward_reference() => {
                        info.types.push(DebugType {
                            name: u.name.to_string().into_owned(),
                            kind: "union".into(),
                            byte_size: Some(u.size),
                        });
                    }
                    TypeData::Enumeration(e) if !e.properties.forward_reference() => {
                        info.types.push(DebugType {
                            name: e.name.to_string().into_owned(),
                            kind: "enum".into(),
                            byte_size: None,
                        });
                    }
                    _ => {}
                }
            }
        }
    }

    Ok(info)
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
