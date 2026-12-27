#![forbid(unsafe_code)]
//! Deep pure-Rust Swift 5/6 reflection, protocol/witness, value-witness, and async continuation parser.

use super::{
    MetadataMemory, RuntimeMetadata, read_cstr_mem, read_i32_mem, read_u32_mem, read_word_mem,
    resolve_relative_indirectable_mem,
};
use crate::swift_demangle;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::{Endian, Layout};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftFieldInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mangled_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default)]
    pub is_var: bool,
    #[serde(default)]
    pub is_indirect: bool,
    #[serde(default)]
    pub is_empty_case: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u64>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftNominalType {
    pub name: String,
    pub kind: String,
    pub address: u64,
    #[serde(default)]
    pub is_generic: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_descriptor: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qualified_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub access_function: Option<u64>,
    #[serde(default)]
    pub num_fields: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<SwiftFieldInfo>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftProtocolRequirement {
    pub slot: usize,
    pub kind: String,
    #[serde(default)]
    pub is_instance: bool,
    #[serde(default)]
    pub is_async: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_impl: Option<u64>,
    pub descriptor_va: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftProtocolInfo {
    pub name: String,
    pub address: u64,
    pub requirement_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub associated_types: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requirements: Vec<SwiftProtocolRequirement>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftWitnessEntry {
    pub slot: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub requirement_va: Option<u64>,
    pub implementation_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symbol_name: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftConformanceInfo {
    pub descriptor_address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub protocol_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default)]
    pub flags: u32,
    #[serde(default)]
    pub is_resilient: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub witness_table_pattern: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witnesses: Vec<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub witness_entries: Vec<SwiftWitnessEntry>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftAssociatedTypeInfo {
    pub address: u64,
    pub conforming_type: String,
    pub protocol_name: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub records: Vec<(String, String)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftValueWitnessTable {
    pub address: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    pub size: u64,
    pub stride: u64,
    pub flags: u32,
    pub extra_inhabitant_count: u32,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub slots: Vec<(String, u64)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftMetadataAccessor {
    pub address: u64,
    pub type_name: String,
    pub symbol: String,
    #[serde(default)]
    pub is_generic: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftAsyncInfo {
    pub function_address: u64,
    pub resume_address: u64,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub context_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_index: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume_name: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SwiftFieldDescriptorInfo {
    pub address: u64,
    pub owner_name: String,
    pub kind: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fields: Vec<SwiftFieldInfo>,
}

fn read_u16_mem(mem: &dyn MetadataMemory, va: u64, endian: Endian) -> Option<u16> {
    let bytes = mem.read_va(va, 2)?;
    let raw: [u8; 2] = bytes.as_ref().try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(raw),
        Endian::Big => u16::from_be_bytes(raw),
    })
}

fn resolve_relative_direct(slot_va: u64, rel: i32) -> Option<u64> {
    (rel != 0).then(|| slot_va.wrapping_add_signed(i64::from(rel)))
}

fn read_context_name(mem: &dyn MetadataMemory, desc_va: u64, endian: Endian) -> Option<String> {
    let nrel = read_i32_mem(mem, desc_va.checked_add(8)?, endian)?;
    let nva = resolve_relative_direct(desc_va + 8, nrel)?;
    read_cstr_mem(mem, nva, 256)
}

fn resolve_qualified_name(
    mem: &dyn MetadataMemory,
    desc_va: u64,
    ptr_size: usize,
    endian: Endian,
) -> Option<String> {
    let mut parts = Vec::new();
    let mut cur = desc_va;
    for _ in 0..8 {
        let flags = read_u32_mem(mem, cur, endian)?;
        let kind = flags & 0x1F;
        let name = if matches!(kind, 0 | 3 | 16 | 17 | 18) {
            read_context_name(mem, cur, endian)
        } else {
            None
        };
        if let Some(n) = name
            && !n.is_empty()
        {
            parts.push(n);
        }
        let parent_rel = read_i32_mem(mem, cur.checked_add(4)?, endian)?;
        let Some(parent_va) =
            resolve_relative_indirectable_mem(mem, cur + 4, parent_rel, ptr_size, endian)
        else {
            break;
        };
        if parent_va == cur || mem.read_va(parent_va, 12).is_none() {
            break;
        }
        cur = parent_va;
    }
    if parts.is_empty() {
        return None;
    }
    parts.reverse();
    Some(parts.join("."))
}

fn parse_field_descriptor_at(
    mem: &dyn MetadataMemory,
    fd_va: u64,
    endian: Endian,
    field_offsets: Option<&Vec<(String, u64)>>,
) -> Option<(String, String, Vec<SwiftFieldInfo>, usize)> {
    let owner_rel = read_i32_mem(mem, fd_va, endian)?;
    let owner_mangled = resolve_relative_direct(fd_va, owner_rel)
        .and_then(|va| read_cstr_mem(mem, va, 256))
        .unwrap_or_default();
    let owner_name = if owner_mangled.is_empty() {
        String::new()
    } else {
        swift_demangle::demangle_swift_type_ref(&owner_mangled)
    };
    let kind_u16 = read_u16_mem(mem, fd_va + 8, endian)?;
    let record_size = usize::from(read_u16_mem(mem, fd_va + 10, endian)?);
    let num_fields = read_u32_mem(mem, fd_va + 12, endian)? as usize;

    // Validate header sanity so truncated/corrupt sections fail closed without huge walks.
    if record_size != 0 && !(12..=64).contains(&record_size) {
        return None;
    }
    let stride = if num_fields == 0 {
        12
    } else {
        if record_size < 12 {
            return None;
        }
        record_size
    };
    let capped_fields = num_fields.min(512);
    let kind_str = match kind_u16 {
        0 => "Struct",
        1 => "Class",
        2 => "Enum",
        3 => "MultiPayloadEnum",
        4 => "Protocol",
        5 => "ClassProtocol",
        6 => "ObjCProtocol",
        7 => "ObjCClass",
        _ => "Unknown",
    }
    .to_owned();

    let mut fields = Vec::with_capacity(capped_fields);
    let mut seq_off = 0u64;
    let is_linear_struct = kind_u16 == 0;
    for idx in 0..capped_fields {
        let rec_va = fd_va.checked_add(16 + (idx * stride) as u64)?;
        let Some(flags) = read_u32_mem(mem, rec_va, endian) else {
            break;
        };
        let type_rel = read_i32_mem(mem, rec_va + 4, endian).unwrap_or(0);
        let name_rel = read_i32_mem(mem, rec_va + 8, endian).unwrap_or(0);
        let name = resolve_relative_direct(rec_va + 8, name_rel)
            .and_then(|va| read_cstr_mem(mem, va, 256))
            .unwrap_or_else(|| format!("field_{idx}"));
        let mangled_type = resolve_relative_direct(rec_va + 4, type_rel)
            .and_then(|va| read_cstr_mem(mem, va, 256));
        let type_name = mangled_type
            .as_deref()
            .map(swift_demangle::demangle_swift_type_ref);
        let is_indirect = (flags & 0x1) != 0;
        let is_var = (flags & 0x2) != 0;
        let is_empty_case = matches!(kind_u16, 2 | 3) && mangled_type.is_none();

        let explicit_offset = field_offsets.and_then(|offs| {
            offs.iter()
                .find(|(fname, _)| fname == &name)
                .map(|(_, off)| *off)
        });
        let offset = if explicit_offset.is_some() {
            explicit_offset
        } else if is_linear_struct {
            let (sz, align) = infer_swift_type_size_align(type_name.as_deref());
            let aligned = align_up(seq_off, align);
            seq_off = aligned.saturating_add(sz);
            Some(aligned)
        } else {
            None
        };

        fields.push(SwiftFieldInfo {
            name,
            mangled_type,
            type_name,
            is_var,
            is_indirect,
            is_empty_case,
            offset,
        });
    }
    let total_bytes = 16usize.saturating_add(num_fields.min(2048).saturating_mul(stride));
    Some((owner_name, kind_str, fields, total_bytes))
}

fn align_up(val: u64, align: u64) -> u64 {
    let a = align.max(1);
    (val + (a - 1)) & !(a - 1)
}

fn infer_swift_type_size_align(ty: Option<&str>) -> (u64, u64) {
    match ty.unwrap_or("") {
        "Bool" | "Int8" | "UInt8" => (1, 1),
        "Int16" | "UInt16" => (2, 2),
        "Int32" | "UInt32" | "Float" => (4, 4),
        "String" => (16, 8),
        t if t.starts_with("any ") || t == "Any" => (40, 8),
        _ => (8, 8),
    }
}

fn requirement_kind_name(flags: u32) -> &'static str {
    match flags & 0x0F {
        0 => "BaseProtocol",
        1 => "Method",
        2 => "Init",
        3 => "Getter",
        4 => "Setter",
        5 => "ReadCoroutine",
        6 => "ModifyCoroutine",
        7 => "AssociatedTypeAccess",
        8 => "AssociatedConformanceAccess",
        _ => "Requirement",
    }
}

fn resolve_conformance_type(
    mem: &dyn MetadataMemory,
    conf_va: u64,
    flags: u32,
    ptr_size: usize,
    endian: Endian,
) -> (Option<u64>, Option<String>) {
    let type_rel = read_i32_mem(mem, conf_va + 4, endian).unwrap_or(0);
    if type_rel == 0 {
        return (None, None);
    }
    let slot_va = conf_va + 4;
    let type_ref_kind = (flags >> 3) & 0x7;
    if flags == 0 {
        let va = resolve_relative_indirectable_mem(mem, slot_va, type_rel, ptr_size, endian);
        let name = va.and_then(|tva| read_context_name(mem, tva, endian));
        return (va, name);
    }
    match type_ref_kind {
        // DirectTypeDescriptor
        0 => {
            let va = resolve_relative_direct(slot_va, type_rel);
            let name = va.and_then(|tva| {
                resolve_qualified_name(mem, tva, ptr_size, endian)
                    .or_else(|| read_context_name(mem, tva, endian))
            });
            (va, name)
        }
        // IndirectTypeDescriptor
        1 => {
            let ind_va = resolve_relative_direct(slot_va, type_rel);
            let va = ind_va.and_then(|slot| {
                read_word_mem(mem, slot, ptr_size, endian)
                    .and_then(|raw| mem.decode_pointer(raw, slot))
            });
            let name = va.and_then(|tva| {
                resolve_qualified_name(mem, tva, ptr_size, endian)
                    .or_else(|| read_context_name(mem, tva, endian))
            });
            (va, name)
        }
        // DirectObjCClassName
        2 => {
            let va = resolve_relative_direct(slot_va, type_rel);
            let name = va.and_then(|cva| read_cstr_mem(mem, cva, 256));
            (va, name)
        }
        // IndirectObjCClass
        3 => {
            let ind_va = resolve_relative_direct(slot_va, type_rel);
            let cls_va = ind_va.and_then(|slot| {
                read_word_mem(mem, slot, ptr_size, endian)
                    .and_then(|raw| mem.decode_pointer(raw, slot))
            });
            (cls_va, None)
        }
        _ => {
            let va = resolve_relative_indirectable_mem(mem, slot_va, type_rel, ptr_size, endian);
            let name = va.and_then(|tva| read_context_name(mem, tva, endian));
            (va, name)
        }
    }
}

pub(super) fn extract_swift_with_memory(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    meta: &mut RuntimeMetadata,
) {
    let ptr_size = if layout.bits >= 64 { 8 } else { 4 };
    let endian = layout.endian;

    // Index symbols by address & role for fast requirement/witness/accessor/async pairing.
    let mut sym_by_addr: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut tq_req_names: BTreeMap<u64, String> = BTreeMap::new();
    for sym in &layout.symbols {
        let Some(addr) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        sym_by_addr.entry(addr).or_default().push(sym.name.clone());
        if sym.name.ends_with("Tq")
            && let Some(info) = swift_demangle::parse_swift_symbol(&sym.name)
        {
            tq_req_names.insert(addr, info.member_name);
        }
    }

    // 0. Swift direct field offset globals (`*vpWvd`) extracted upfront so nominal types & fieldmd can attach them.
    for sym in &layout.symbols {
        let Some(addr) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        if !sym.name.ends_with("vpWvd") {
            continue;
        }
        let Some(info) = swift_demangle::parse_swift_symbol(&sym.name) else {
            continue;
        };
        let Some(owner) = info.owner_type else {
            continue;
        };
        if let Some(offset) = read_word_mem(mem, addr, ptr_size, endian)
            && offset < 0x10_000
        {
            let fields = meta.swift_field_offsets.entry(owner).or_default();
            if !fields.iter().any(|(n, _)| n == &info.member_name) {
                fields.push((info.member_name, offset));
            }
        }
    }

    // 1. Nominal type descriptors (`__swift5_types`, `__swift5_types2`, `.swift5_types`)
    let mut seen_swift_types: BTreeSet<String> = meta.swift_types.iter().cloned().collect();
    for section in layout.sections.iter().filter(|s| {
        matches!(
            s.name.as_str(),
            "__swift5_types"
                | ".swift5_types"
                | "swift5_types"
                | "__swift5_types2"
                | ".swift5_types2"
        )
    }) {
        let count = (section.backed_size() / 4).min(8_192);
        for i in 0..count {
            let entry_va = section.address.saturating_add((i * 4) as u64);
            let Some(rel) = read_i32_mem(mem, entry_va, endian) else {
                break;
            };
            let Some(desc_va) = resolve_relative_direct(entry_va, rel) else {
                continue;
            };
            let Some(flags) = read_u32_mem(mem, desc_va, endian) else {
                continue;
            };
            let Some(name) = read_context_name(mem, desc_va, endian) else {
                continue;
            };
            if seen_swift_types.insert(name.clone()) {
                meta.swift_types.push(name.clone());
            }
            let raw_kind = flags & 0x1F;
            let kind = match raw_kind {
                16 => "Class",
                17 => "Struct",
                18 => "Enum",
                _ => "Type",
            }
            .to_owned();
            let is_generic = (flags & 0x80) != 0;
            let qualified_name = resolve_qualified_name(mem, desc_va, ptr_size, endian);
            let access_function = read_i32_mem(mem, desc_va + 12, endian)
                .and_then(|r| resolve_relative_direct(desc_va + 12, r))
                .filter(|&va| mem.is_executable(va));
            let field_descriptor = read_i32_mem(mem, desc_va + 16, endian)
                .and_then(|r| resolve_relative_direct(desc_va + 16, r));

            let num_fields = match raw_kind {
                17 => read_u32_mem(mem, desc_va + 20, endian).unwrap_or(0),
                16 => read_u32_mem(mem, desc_va + 36, endian).unwrap_or(0),
                18 => {
                    let payload =
                        read_u32_mem(mem, desc_va + 20, endian).unwrap_or(0) & 0x00FF_FFFF;
                    let empty = read_u32_mem(mem, desc_va + 24, endian).unwrap_or(0);
                    payload.saturating_add(empty)
                }
                _ => 0,
            };

            let known_offsets = meta.swift_field_offsets.get(&name).cloned();
            let fields = field_descriptor
                .and_then(|fd_va| {
                    parse_field_descriptor_at(mem, fd_va, endian, known_offsets.as_ref())
                })
                .map(|(_, _, flds, _)| flds)
                .unwrap_or_default();

            if raw_kind == 17 && !fields.is_empty() {
                let entry = meta.swift_field_offsets.entry(name.clone()).or_default();
                for f in &fields {
                    if let Some(off) = f.offset
                        && !entry.iter().any(|(n, _)| n == &f.name)
                    {
                        entry.push((f.name.clone(), off));
                    }
                }
            }

            meta.swift_nominal_types.push(SwiftNominalType {
                name,
                kind,
                address: desc_va,
                is_generic,
                field_descriptor,
                qualified_name,
                access_function,
                num_fields,
                fields,
            });
        }
    }

    // 1b. Walk `__swift5_fieldmd` / `.swift5_fieldmd` directly (covers structs/classes/enums/extensions).
    for section in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), "__swift5_fieldmd" | ".swift5_fieldmd"))
    {
        let max_bytes = section.backed_size().min(1024 * 1024);
        let mut off = 0usize;
        let mut records = 0usize;
        while off + 16 <= max_bytes && records < 4_096 {
            let fd_va = section.address.saturating_add(off as u64);
            let Some((owner_name, kind_str, fields, consumed)) =
                parse_field_descriptor_at(mem, fd_va, endian, None)
            else {
                break;
            };
            if consumed < 16 {
                break;
            }
            if !owner_name.is_empty() || !fields.is_empty() {
                meta.swift_field_descriptors.push(SwiftFieldDescriptorInfo {
                    address: fd_va,
                    owner_name,
                    kind: kind_str,
                    fields,
                });
            }
            off = off.saturating_add(consumed);
            records += 1;
        }
    }

    // 1c. Count reflection strings in `__swift5_reflstr` / `.swift5_reflstr` (bounded).
    for section in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), "__swift5_reflstr" | ".swift5_reflstr"))
    {
        let max_bytes = section.backed_size().min(256 * 1024);
        if let Some(bytes) = mem.read_va(section.address, max_bytes) {
            let mut cnt = 0usize;
            for chunk in bytes.split(|&b| b == 0) {
                if !chunk.is_empty() && chunk.iter().all(|&b| b.is_ascii() && !b.is_ascii_control())
                {
                    cnt += 1;
                }
            }
            meta.swift_reflection_strings_count =
                meta.swift_reflection_strings_count.saturating_add(cnt);
        }
    }

    // 2. Swift protocols (`__swift5_protos` / `.swift5_protos`)
    let mut proto_by_va: BTreeMap<u64, usize> = BTreeMap::new();
    for section in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), "__swift5_protos" | ".swift5_protos"))
    {
        let count = (section.backed_size() / 4).min(4_096);
        for i in 0..count {
            let entry_va = section.address.saturating_add((i * 4) as u64);
            let Some(rel) = read_i32_mem(mem, entry_va, endian) else {
                break;
            };
            let Some(proto_va) = resolve_relative_direct(entry_va, rel) else {
                continue;
            };
            let Some(name) = read_context_name(mem, proto_va, endian) else {
                continue;
            };
            let req_cnt = read_u32_mem(mem, proto_va + 16, endian).unwrap_or(0) as usize;
            let capped_req = req_cnt.min(512);
            let associated_types = read_i32_mem(mem, proto_va + 20, endian)
                .and_then(|r| resolve_relative_direct(proto_va + 20, r))
                .and_then(|va| read_cstr_mem(mem, va, 512))
                .map(|s| {
                    s.split_whitespace()
                        .filter(|t| !t.is_empty())
                        .map(str::to_owned)
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();

            let mut requirements = Vec::with_capacity(capped_req);
            for r in 0..capped_req {
                let req_va = proto_va + 24 + (r * 8) as u64;
                let Some(rflags) = read_u32_mem(mem, req_va, endian) else {
                    break;
                };
                let def_rel = read_i32_mem(mem, req_va + 4, endian).unwrap_or(0);
                let default_impl = resolve_relative_direct(req_va + 4, def_rel)
                    .filter(|&va| mem.is_executable(va));
                let req_name = tq_req_names.get(&req_va).cloned();
                requirements.push(SwiftProtocolRequirement {
                    slot: r + 1,
                    kind: requirement_kind_name(rflags).to_owned(),
                    is_instance: (rflags & 0x10) != 0,
                    is_async: (rflags & 0x40) != 0,
                    name: req_name,
                    default_impl,
                    descriptor_va: req_va,
                });
            }
            let idx = meta.swift_protocols.len();
            proto_by_va.insert(proto_va, idx);
            meta.swift_protocols.push(SwiftProtocolInfo {
                name,
                address: proto_va,
                requirement_count: req_cnt.min(4096),
                associated_types,
                requirements,
            });
        }
    }

    // 3. Swift protocol conformances & witness tables (`__swift5_proto` / `.swift5_proto`)
    let mut seen_wt_patterns: BTreeSet<u64> = meta
        .swift_conformances
        .iter()
        .filter_map(|c| c.witness_table_pattern)
        .collect();
    for section in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), "__swift5_proto" | ".swift5_proto"))
    {
        let count = (section.backed_size() / 4).min(8_192);
        for i in 0..count {
            let entry_va = section.address.saturating_add((i * 4) as u64);
            let Some(rel) = read_i32_mem(mem, entry_va, endian) else {
                break;
            };
            let Some(conf_va) = resolve_relative_direct(entry_va, rel) else {
                continue;
            };
            let proto_rel = read_i32_mem(mem, conf_va, endian).unwrap_or(0);
            let proto_va =
                resolve_relative_indirectable_mem(mem, conf_va, proto_rel, ptr_size, endian);
            let protocol_name = proto_va.and_then(|p| {
                proto_by_va
                    .get(&p)
                    .map(|&idx| meta.swift_protocols[idx].name.clone())
                    .or_else(|| read_context_name(mem, p, endian))
            });
            let flags = read_u32_mem(mem, conf_va + 12, endian).unwrap_or(0);
            let (type_address, type_name) =
                resolve_conformance_type(mem, conf_va, flags, ptr_size, endian);

            let wt_rel = read_i32_mem(mem, conf_va + 8, endian).unwrap_or(0);
            let witness_table_pattern = resolve_relative_direct(conf_va + 8, wt_rel);
            let is_resilient = (flags & (1 << 16)) != 0;

            let mut witnesses = Vec::new();
            let mut witness_entries = Vec::new();
            let proto_reqs = proto_va
                .and_then(|p| proto_by_va.get(&p))
                .map(|&idx| meta.swift_protocols[idx].requirements.as_slice())
                .unwrap_or(&[]);

            if let Some(wt_va) = witness_table_pattern {
                let slot_limit = proto_reqs.len().clamp(16, 64) as u64;
                for w in 0..slot_limit {
                    let slot = wt_va + w * ptr_size as u64;
                    if let Some(raw) = read_word_mem(mem, slot, ptr_size, endian)
                        && let Some(target) = mem.decode_pointer(raw, slot)
                        && mem.is_executable(target)
                    {
                        witnesses.push(target);
                        let req_opt = if w > 0 {
                            proto_reqs.get((w - 1) as usize)
                        } else {
                            None
                        };
                        let symbol_name = sym_by_addr.get(&target).and_then(|v| v.first()).cloned();
                        let requirement_name = req_opt.and_then(|r| r.name.clone()).or_else(|| {
                            symbol_name.as_deref().and_then(|s| {
                                swift_demangle::parse_swift_symbol(s).map(|i| i.member_name)
                            })
                        });
                        witness_entries.push(SwiftWitnessEntry {
                            slot: w as usize,
                            requirement_name,
                            requirement_va: req_opt.map(|r| r.descriptor_va),
                            implementation_va: target,
                            symbol_name,
                        });
                    }
                }
            }

            // Parse trailing resilient witnesses when `HasResilientWitnesses` (bit 16) is set.
            if is_resilient {
                let mut cursor = conf_va + 16;
                // Retroactive conformance (bit 6): 1 i32 relative ptr
                if (flags & (1 << 6)) != 0 {
                    cursor += 4;
                }
                // Conditional requirements count (bits 8..15): 8 bytes each
                let cond_cnt = u64::from((flags >> 8) & 0xFF);
                cursor += cond_cnt * 8;
                // Generic witness table header (bit 17): 12 bytes + optional private data
                if (flags & (1 << 17)) != 0 {
                    cursor += 12;
                }
                if let Some(num_resilient) = read_u32_mem(mem, cursor, endian) {
                    let n = (num_resilient as usize).min(256);
                    for r in 0..n {
                        let rw_va = cursor + 4 + (r * 8) as u64;
                        let req_rel = read_i32_mem(mem, rw_va, endian).unwrap_or(0);
                        let impl_rel = read_i32_mem(mem, rw_va + 4, endian).unwrap_or(0);
                        let req_va = resolve_relative_indirectable_mem(
                            mem, rw_va, req_rel, ptr_size, endian,
                        );
                        let Some(impl_va) = resolve_relative_direct(rw_va + 4, impl_rel)
                            .filter(|&va| mem.is_executable(va))
                        else {
                            continue;
                        };
                        if !witnesses.contains(&impl_va) {
                            witnesses.push(impl_va);
                            let sym_name =
                                sym_by_addr.get(&impl_va).and_then(|v| v.first()).cloned();
                            let req_name = req_va
                                .and_then(|va| tq_req_names.get(&va).cloned())
                                .or_else(|| {
                                    sym_name.as_deref().and_then(|s| {
                                        swift_demangle::parse_swift_symbol(s).map(|i| i.member_name)
                                    })
                                });
                            witness_entries.push(SwiftWitnessEntry {
                                slot: witness_entries.len() + 1,
                                requirement_name: req_name,
                                requirement_va: req_va,
                                implementation_va: impl_va,
                                symbol_name: sym_name,
                            });
                        }
                    }
                }
            }

            if protocol_name.is_some() || witness_table_pattern.is_some() {
                if let Some(wt) = witness_table_pattern {
                    seen_wt_patterns.insert(wt);
                }
                meta.swift_conformances.push(SwiftConformanceInfo {
                    descriptor_address: conf_va,
                    protocol_name,
                    protocol_address: proto_va,
                    type_address,
                    type_name,
                    flags,
                    is_resilient,
                    witness_table_pattern,
                    witnesses,
                    witness_entries,
                });
            }
        }
    }

    // 3b. Symbol-backed Swift witness tables (`*WP`) and witness thunks (`*TW`) for conformances
    for sym in &layout.symbols {
        let Some(addr) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        if sym.name.ends_with("WP") && !layout.section(addr).is_some_and(|s| s.executable) {
            // Walk pointer table at `addr`
            let mut entries = Vec::new();
            let mut ptrs = Vec::new();
            for w in 0..32u64 {
                let slot = addr + w * ptr_size as u64;
                let Some(raw) = read_word_mem(mem, slot, ptr_size, endian) else {
                    break;
                };
                if let Some(target) = mem.decode_pointer(raw, slot)
                    && mem.is_executable(target)
                {
                    ptrs.push(target);
                    let sname = sym_by_addr.get(&target).and_then(|v| v.first()).cloned();
                    let rname = sname
                        .as_deref()
                        .and_then(|s| swift_demangle::parse_swift_symbol(s).map(|i| i.member_name));
                    entries.push(SwiftWitnessEntry {
                        slot: w as usize,
                        requirement_name: rname,
                        requirement_va: None,
                        implementation_va: target,
                        symbol_name: sname,
                    });
                }
            }
            if !entries.is_empty() && seen_wt_patterns.insert(addr) {
                let info = swift_demangle::parse_swift_symbol(&sym.name);
                meta.swift_conformances.push(SwiftConformanceInfo {
                    descriptor_address: addr,
                    protocol_name: info.as_ref().map(|i| i.full_name.clone()),
                    protocol_address: None,
                    type_address: None,
                    type_name: info.and_then(|i| i.owner_type),
                    flags: 0,
                    is_resilient: false,
                    witness_table_pattern: Some(addr),
                    witnesses: ptrs,
                    witness_entries: entries,
                });
            }
        }
    }

    // 3c. Associated type records (`__swift5_assocty` / `.swift5_assocty`)
    for section in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), "__swift5_assocty" | ".swift5_assocty"))
    {
        let max_bytes = section.backed_size().min(512 * 1024);
        let mut off = 0usize;
        let mut count = 0usize;
        while off + 16 <= max_bytes && count < 2_048 {
            let rec_va = section.address.saturating_add(off as u64);
            let Some(conf_type_rel) = read_i32_mem(mem, rec_va, endian) else {
                break;
            };
            let Some(proto_rel) = read_i32_mem(mem, rec_va + 4, endian) else {
                break;
            };
            let Some(num_assoc) = read_u32_mem(mem, rec_va + 8, endian) else {
                break;
            };
            let Some(assoc_rec_sz) = read_u32_mem(mem, rec_va + 12, endian) else {
                break;
            };
            let stride = assoc_rec_sz as usize;
            if num_assoc > 128 || (num_assoc > 0 && !(8..=64).contains(&stride)) {
                break;
            }
            let conforming_type = resolve_relative_direct(rec_va, conf_type_rel)
                .and_then(|va| read_cstr_mem(mem, va, 256))
                .map(|m| swift_demangle::demangle_swift_type_ref(&m))
                .unwrap_or_default();
            let protocol_name = resolve_relative_direct(rec_va + 4, proto_rel)
                .and_then(|va| read_cstr_mem(mem, va, 256))
                .map(|m| swift_demangle::demangle_swift_type_ref(&m))
                .unwrap_or_default();
            let mut records = Vec::new();
            for a in 0..num_assoc as usize {
                let item_va = rec_va + 16 + (a * stride) as u64;
                let Some(nrel) = read_i32_mem(mem, item_va, endian) else {
                    break;
                };
                let Some(trel) = read_i32_mem(mem, item_va + 4, endian) else {
                    break;
                };
                if let Some(aname) = resolve_relative_direct(item_va, nrel)
                    .and_then(|va| read_cstr_mem(mem, va, 128))
                {
                    let sub_ty = resolve_relative_direct(item_va + 4, trel)
                        .and_then(|va| read_cstr_mem(mem, va, 256))
                        .map(|m| swift_demangle::demangle_swift_type_ref(&m))
                        .unwrap_or_else(|| "Any".into());
                    records.push((aname, sub_ty));
                }
            }
            let step = 16usize.saturating_add((num_assoc as usize).saturating_mul(stride.max(8)));
            if step < 16 {
                break;
            }
            if !conforming_type.is_empty() || !records.is_empty() {
                meta.swift_associated_types.push(SwiftAssociatedTypeInfo {
                    address: rec_va,
                    conforming_type,
                    protocol_name,
                    records,
                });
            }
            off = off.saturating_add(step);
            count += 1;
        }
    }

    // 3d. Value Witness Tables (`*WV` / `*VW`) & Generic Metadata Accessors (`*Ma`)
    const VWT_SLOT_NAMES: &[&str] = &[
        "initializeBufferWithCopyOfBuffer",
        "destroy",
        "initializeWithCopy",
        "assignWithCopy",
        "initializeWithTake",
        "assignWithTake",
        "getEnumTagSinglePayload",
        "storeEnumTagSinglePayload",
    ];
    let generic_by_name: BTreeSet<String> = meta
        .swift_nominal_types
        .iter()
        .filter(|t| t.is_generic)
        .map(|t| t.name.clone())
        .collect();
    let generic_by_accessor: BTreeSet<u64> = meta
        .swift_nominal_types
        .iter()
        .filter(|t| t.is_generic)
        .filter_map(|t| t.access_function)
        .collect();
    let mut seen_accessors: BTreeSet<u64> = meta
        .swift_metadata_accessors
        .iter()
        .map(|m| m.address)
        .collect();
    for sym in &layout.symbols {
        let Some(addr) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        if sym.name.ends_with("Ma") && mem.is_executable(addr) {
            let info = swift_demangle::parse_swift_symbol(&sym.name);
            let type_name = info
                .as_ref()
                .and_then(|i| i.owner_type.clone())
                .unwrap_or_else(|| sym.name.clone());
            let is_generic =
                generic_by_name.contains(&type_name) || generic_by_accessor.contains(&addr);
            if seen_accessors.insert(addr) {
                meta.swift_metadata_accessors.push(SwiftMetadataAccessor {
                    address: addr,
                    type_name,
                    symbol: sym.name.clone(),
                    is_generic,
                });
            }
        } else if (sym.name.ends_with("WV") || sym.name.ends_with("VW"))
            && !mem.is_executable(addr)
            && ptr_size == 8
        {
            let mut slots = Vec::new();
            for (idx, &sname) in VWT_SLOT_NAMES.iter().enumerate() {
                let slot_va = addr + (idx * 8) as u64;
                if let Some(raw) = read_word_mem(mem, slot_va, 8, endian)
                    && let Some(target) = mem.decode_pointer(raw, slot_va)
                    && mem.is_executable(target)
                {
                    slots.push((sname.to_owned(), target));
                }
            }
            let size = read_word_mem(mem, addr + 0x40, 8, endian).unwrap_or(0);
            let stride = read_word_mem(mem, addr + 0x48, 8, endian).unwrap_or(0);
            let flags = read_u32_mem(mem, addr + 0x50, endian).unwrap_or(0);
            let extra_inhabitant_count = read_u32_mem(mem, addr + 0x54, endian).unwrap_or(0);
            if (flags & 0x20_0000) != 0 {
                for (off, sname) in [
                    (0x58u64, "getEnumTag"),
                    (0x60u64, "destructiveProjectEnumData"),
                    (0x68u64, "destructiveInjectEnumTag"),
                ] {
                    if let Some(raw) = read_word_mem(mem, addr + off, 8, endian)
                        && let Some(target) = mem.decode_pointer(raw, addr + off)
                        && mem.is_executable(target)
                    {
                        slots.push((sname.to_owned(), target));
                    }
                }
            }
            let type_name =
                swift_demangle::parse_swift_symbol(&sym.name).and_then(|i| i.owner_type);
            if (!slots.is_empty() || size > 0) && meta.swift_value_witness_tables.len() < 1_024 {
                meta.swift_value_witness_tables
                    .push(SwiftValueWitnessTable {
                        address: addr,
                        type_name,
                        size,
                        stride,
                        flags,
                        extra_inhabitant_count,
                        slots,
                    });
            }
        }
    }

    // 4. Swift async functions & resume continuations (`__swift5_async` + `*Tu` context sizes + `TY0_`/`TQ0_`/`TQ1_` pairing)
    let mut seen_async_pairs: BTreeSet<(u64, u64)> = meta
        .swift_async_functions
        .iter()
        .map(|a| (a.function_address, a.resume_address))
        .collect();
    let mut async_ctx_sizes: BTreeMap<u64, u32> = BTreeMap::new();
    for sym in &layout.symbols {
        let Some(addr) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        if sym.name.ends_with("Tu")
            && let Some(fn_rel) = read_i32_mem(mem, addr, endian)
            && let Some(ctx_sz) = read_u32_mem(mem, addr + 4, endian)
            && let Some(fn_va) = resolve_relative_direct(addr, fn_rel)
            && ctx_sz > 0
            && ctx_sz < 0x10_0000
        {
            async_ctx_sizes.insert(fn_va, ctx_sz);
        }
    }

    for section in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), "__swift5_async" | ".swift5_async"))
    {
        let count = (section.size / 8).min(4_096);
        for idx in 0..count {
            let slot = section.address + idx * 8;
            let Some(fn_rel) = read_i32_mem(mem, slot, endian) else {
                continue;
            };
            let Some(res_rel) = read_i32_mem(mem, slot + 4, endian) else {
                continue;
            };
            if fn_rel == 0 || res_rel == 0 {
                continue;
            }
            let function_address = slot.wrapping_add_signed(i64::from(fn_rel));
            let resume_address = slot
                .saturating_add(4)
                .wrapping_add_signed(i64::from(res_rel));
            if seen_async_pairs.insert((function_address, resume_address)) {
                meta.swift_async_functions.push(SwiftAsyncInfo {
                    function_address,
                    resume_address,
                    kind: "section_async".into(),
                    context_size: async_ctx_sizes.get(&function_address).copied(),
                    resume_index: None,
                    function_name: sym_by_addr
                        .get(&function_address)
                        .and_then(|v| v.first())
                        .cloned(),
                    resume_name: sym_by_addr
                        .get(&resume_address)
                        .and_then(|v| v.first())
                        .cloned(),
                });
            }
        }
    }

    let mut base_async_syms: Vec<(String, u64, String)> = Vec::new();
    let mut resume_syms: Vec<(String, u64, Option<u32>, String)> = Vec::new();
    for sym in &layout.symbols {
        let Some(addr) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        let clean = sym.name.trim_start_matches('_');
        let resume_match = (0u32..10).find_map(|idx| {
            let ty = format!("TY{idx}_");
            let tq = format!("TQ{idx}_");
            clean
                .strip_suffix(&ty)
                .or_else(|| clean.strip_suffix(&tq))
                .map(|pref| (pref.to_owned(), idx))
        });
        if let Some((prefix, r_idx)) = resume_match {
            resume_syms.push((prefix, addr, Some(r_idx), sym.name.clone()));
        } else if clean.contains(".resume.") {
            let prefix = clean.split(".resume.").next().unwrap_or(clean).to_owned();
            resume_syms.push((prefix, addr, None, sym.name.clone()));
        } else if (clean.starts_with("$s") && clean.contains("Ya") && !clean.ends_with("Tu"))
            || clean.contains("async_func")
            || clean.ends_with("_async")
        {
            base_async_syms.push((clean.to_owned(), addr, sym.name.clone()));
        }
    }
    for (base_name, fn_addr, raw_fn_name) in base_async_syms {
        for (pref, res_addr, r_idx, raw_res_name) in &resume_syms {
            if (base_name.starts_with(pref.as_str()) || pref.starts_with(base_name.as_str()))
                && seen_async_pairs.insert((fn_addr, *res_addr))
            {
                meta.swift_async_functions.push(SwiftAsyncInfo {
                    function_address: fn_addr,
                    resume_address: *res_addr,
                    kind: "swift_task_resume".into(),
                    context_size: async_ctx_sizes.get(&fn_addr).copied(),
                    resume_index: *r_idx,
                    function_name: Some(raw_fn_name.clone()),
                    resume_name: Some(raw_res_name.clone()),
                });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metadata::extract_runtime_metadata;
    use zeus_core::arch::{Architecture, Section, Symbol, SymbolKind};

    #[test]
    fn parses_swift_fieldmd_assocty_protos_resilient_conformances_and_vwt() {
        let mut blob = vec![0u8; 0x900];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_1000,
                size: 0x200,
                offset: 0x0,
                file_size: 0x200,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_types".into(),
                address: 0x1_0000_2000,
                size: 4,
                offset: 0x200,
                file_size: 4,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__const".into(),
                address: 0x1_0000_2008,
                size: 0xF8,
                offset: 0x208,
                file_size: 0xF8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_fieldmd".into(),
                address: 0x1_0000_2100,
                size: 40,
                offset: 0x300,
                file_size: 40,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_assocty".into(),
                address: 0x1_0000_2200,
                size: 24,
                offset: 0x400,
                file_size: 24,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_reflstr".into(),
                address: 0x1_0000_2300,
                size: 0x100,
                offset: 0x500,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_protos".into(),
                address: 0x1_0000_2400,
                size: 4,
                offset: 0x600,
                file_size: 4,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__const".into(),
                address: 0x1_0000_2408,
                size: 0xF8,
                offset: 0x608,
                file_size: 0xF8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_proto".into(),
                address: 0x1_0000_2500,
                size: 4,
                offset: 0x700,
                file_size: 4,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__const".into(),
                address: 0x1_0000_2508,
                size: 0xF8,
                offset: 0x708,
                file_size: 0xF8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA_CONST".into(),
                name: "__const".into(),
                address: 0x1_0000_3000,
                size: 0x100,
                offset: 0x800,
                file_size: 0x100,
                executable: false,
                writable: true,
                data: None,
            },
        ];

        // Strings in __swift5_reflstr (VA 0x1_0000_2300, file 0x500)
        blob[0x500..0x507].copy_from_slice(b"Engine\0");
        blob[0x508..0x50E].copy_from_slice(b"count\0");
        blob[0x510..0x515].copy_from_slice(b"name\0");
        blob[0x518..0x51B].copy_from_slice(b"Si\0");
        blob[0x51C..0x51F].copy_from_slice(b"SS\0");
        blob[0x520..0x52A].copy_from_slice(b"4Demo6Eng\0");
        blob[0x52C..0x538].copy_from_slice(b"4Demo5ProtP\0");
        blob[0x53A..0x541].copy_from_slice(b"Output\0");
        blob[0x542..0x54D].copy_from_slice(b"ComputePrt\0");

        // Struct NominalTypeDescriptor at 0x1_0000_2010 (file 0x210), pointed to by __swift5_types[0] (+0x10)
        blob[0x200..0x204].copy_from_slice(&0x10_i32.to_le_bytes());
        // flags = 17 (Struct)
        blob[0x210..0x214].copy_from_slice(&17_u32.to_le_bytes());
        // name at 0x218 -> 0x1_0000_2300 (delta = 0x2E8)
        blob[0x218..0x21C].copy_from_slice(&0x2E8_i32.to_le_bytes());
        // access_function at 0x21C -> 0x1_0000_1020 (delta = -0xFFC)
        blob[0x21C..0x220].copy_from_slice(&(-0xFFC_i32).to_le_bytes());
        // field_descriptor at 0x220 -> 0x1_0000_2100 (delta = 0xE0)
        blob[0x220..0x224].copy_from_slice(&0xE0_i32.to_le_bytes());
        // num_fields = 2 at 0x224
        blob[0x224..0x228].copy_from_slice(&2_u32.to_le_bytes());

        // FieldDescriptor at 0x1_0000_2100 (file 0x300): 2 fields, stride 12
        // owner_mangled at +0 -> 0x2320 (delta = 0x220)
        blob[0x300..0x304].copy_from_slice(&0x220_i32.to_le_bytes());
        // kind = 0 (Struct), record_size = 12, num_fields = 2
        blob[0x308..0x30A].copy_from_slice(&0_u16.to_le_bytes());
        blob[0x30A..0x30C].copy_from_slice(&12_u16.to_le_bytes());
        blob[0x30C..0x310].copy_from_slice(&2_u32.to_le_bytes());
        // Field 0 at 0x310 (VA 0x1_0000_2110): var Int count
        blob[0x310..0x314].copy_from_slice(&2_u32.to_le_bytes());
        blob[0x314..0x318].copy_from_slice(&(0x2318_i32 - 0x2114).to_le_bytes());
        blob[0x318..0x31C].copy_from_slice(&(0x2308_i32 - 0x2118).to_le_bytes());
        // Field 1 at 0x31C (VA 0x1_0000_211C): let String name
        blob[0x31C..0x320].copy_from_slice(&0_u32.to_le_bytes());
        blob[0x320..0x324].copy_from_slice(&(0x231C_i32 - 0x2120).to_le_bytes());
        blob[0x324..0x328].copy_from_slice(&(0x2310_i32 - 0x2124).to_le_bytes());

        // AssociatedTypeDescriptor at 0x1_0000_2200 (file 0x400): 1 record
        blob[0x400..0x404].copy_from_slice(&(0x2320_i32 - 0x2200).to_le_bytes());
        blob[0x404..0x408].copy_from_slice(&(0x232C_i32 - 0x2204).to_le_bytes());
        blob[0x408..0x40C].copy_from_slice(&1_u32.to_le_bytes());
        blob[0x40C..0x410].copy_from_slice(&8_u32.to_le_bytes());
        blob[0x410..0x414].copy_from_slice(&(0x233A_i32 - 0x2210).to_le_bytes());
        blob[0x414..0x418].copy_from_slice(&(0x2318_i32 - 0x2214).to_le_bytes());

        // ProtocolDescriptor at 0x1_0000_2410 (file 0x610)
        blob[0x600..0x604].copy_from_slice(&0x10_i32.to_le_bytes());
        blob[0x618..0x61C].copy_from_slice(&(0x2342_i32 - 0x2418).to_le_bytes());
        blob[0x620..0x624].copy_from_slice(&1_u32.to_le_bytes()); // num_requirements = 1
        blob[0x624..0x628].copy_from_slice(&(0x233A_i32 - 0x2424).to_le_bytes()); // assoc = "Output"
        // Requirement 0 at 0x628 (VA 0x1_0000_2428): Method | Instance (0x11)
        blob[0x628..0x62C].copy_from_slice(&0x11_u32.to_le_bytes());

        // Conformance at 0x1_0000_2510 (file 0x710): DirectTypeDescriptor (flags = 0x0)
        blob[0x700..0x704].copy_from_slice(&0x10_i32.to_le_bytes());
        blob[0x710..0x714].copy_from_slice(&(0x2410_i32 - 0x2510).to_le_bytes());
        blob[0x714..0x718].copy_from_slice(&(0x2010_i32 - 0x2514).to_le_bytes());
        blob[0x718..0x71C].copy_from_slice(&(0x3000_i32 - 0x2518).to_le_bytes());
        // Witness table at 0x1_0000_3000 (file 0x800): slot 1 = 0x1_0000_1080
        blob[0x808..0x810].copy_from_slice(&0x1_0000_1080_u64.to_le_bytes());

        // VWT at 0x1_0000_3080 (file 0x880): destroy @ +8 -> 0x1_0000_10C0, size=24, stride=24
        blob[0x888..0x890].copy_from_slice(&0x1_0000_10C0_u64.to_le_bytes());
        blob[0x8C0..0x8C8].copy_from_slice(&24_u64.to_le_bytes());
        blob[0x8C8..0x8D0].copy_from_slice(&24_u64.to_le_bytes());

        layout.symbols = vec![
            Symbol {
                name: "_$s4Demo10ComputePrtP7computeSiyFTq".into(),
                kind: SymbolKind::Data,
                size: 8,
                address: Some(0x1_0000_2428),
            },
            Symbol {
                name: "_$s4Demo6EngineVAA10ComputePrtAA7computeSiyFTW".into(),
                kind: SymbolKind::Function,
                size: 0,
                address: Some(0x1_0000_1080),
            },
            Symbol {
                name: "_$s4Demo6EngineVWV".into(),
                kind: SymbolKind::Data,
                size: 0,
                address: Some(0x1_0000_3080),
            },
            Symbol {
                name: "_$s4Demo6EngineVMa".into(),
                kind: SymbolKind::Function,
                size: 0,
                address: Some(0x1_0000_1020),
            },
        ];

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.swift_nominal_types.len(), 1);
        let nt = &meta.swift_nominal_types[0];
        assert_eq!(nt.name, "Engine");
        assert_eq!(nt.access_function, Some(0x1_0000_1020));
        assert_eq!(nt.fields.len(), 2);
        assert_eq!(nt.fields[0].name, "count");
        assert_eq!(nt.fields[0].type_name.as_deref(), Some("Int"));
        assert_eq!(nt.fields[0].offset, Some(0));
        assert_eq!(nt.fields[1].name, "name");
        assert_eq!(nt.fields[1].type_name.as_deref(), Some("String"));
        assert_eq!(nt.fields[1].offset, Some(8));

        assert_eq!(meta.swift_associated_types.len(), 1);
        assert_eq!(
            meta.swift_associated_types[0].records,
            vec![("Output".into(), "Int".into())]
        );

        assert_eq!(meta.swift_protocols.len(), 1);
        assert_eq!(meta.swift_protocols[0].associated_types, vec!["Output"]);
        assert_eq!(
            meta.swift_protocols[0].requirements[0].name.as_deref(),
            Some("compute")
        );

        assert_eq!(meta.swift_conformances.len(), 1);
        assert_eq!(
            meta.swift_conformances[0].type_name.as_deref(),
            Some("Engine")
        );
        assert_eq!(meta.swift_conformances[0].witness_entries.len(), 1);
        assert_eq!(
            meta.swift_conformances[0].witness_entries[0]
                .requirement_name
                .as_deref(),
            Some("compute")
        );

        assert_eq!(meta.swift_value_witness_tables.len(), 1);
        assert_eq!(meta.swift_value_witness_tables[0].size, 24);
        assert_eq!(meta.swift_metadata_accessors.len(), 1);
        assert!(meta.swift_reflection_strings_count >= 5);
    }

    #[test]
    fn truncated_corrupt_swift_sections_fail_closed() {
        let mut blob = vec![0xFFu8; 0x80];
        blob[0x10..0x14].copy_from_slice(&0x7FFF_FFFF_i32.to_le_bytes());
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__swift5_fieldmd".into(),
                address: 0x1000,
                size: 0x20,
                offset: 0,
                file_size: 0x20,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_assocty".into(),
                address: 0x2000,
                size: 0x20,
                offset: 0x20,
                file_size: 0x20,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_proto".into(),
                address: 0x3000,
                size: 0x10,
                offset: 0x40,
                file_size: 0x10,
                executable: false,
                writable: false,
                data: None,
            },
        ];
        let meta = extract_runtime_metadata(&blob, &layout);
        assert!(meta.swift_nominal_types.is_empty());
        assert!(meta.swift_associated_types.is_empty());
    }
}
