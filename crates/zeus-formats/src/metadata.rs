//! Pure-Rust runtime metadata extraction for Objective-C, Go (`gopclntab`),
//! Swift (`swift5_types`), and C++ vtables/RTTI.

use crate::demangle;
use serde::{Deserialize, Serialize};
use std::{borrow::Cow, collections::BTreeMap};
use zeus_core::arch::{Architecture, Endian, Layout};

mod cpp;
pub mod objc_blocks;
pub mod swift;
pub(crate) use cpp::macho_got_import;
pub use cpp::{
    CppAbi, CppBase, CppBaseLocation, CppClass, CppVirtualSlot, CppVtable, MachoFixupEntry,
    MachoFixupTarget, macho_chained_fixup_entries, macho_dyld_info_entries, macho_got_entries,
};
pub use objc_blocks::{ObjcBlockCapture, ObjcBlockInfo};
pub use swift::{
    SwiftAssociatedTypeInfo, SwiftAsyncInfo, SwiftConformanceInfo, SwiftFieldDescriptorInfo,
    SwiftFieldInfo, SwiftMetadataAccessor, SwiftNominalType, SwiftProtocolInfo,
    SwiftProtocolRequirement, SwiftValueWitnessTable, SwiftWitnessEntry,
};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcIvarInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_encoding: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcClassInfo {
    pub name: String,
    pub address: u64,
    pub superclass: Option<String>,
    pub methods: Vec<(String, Option<u64>)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metaclass: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superclass_address: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_methods: Vec<(String, Option<u64>)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ivars: Vec<ObjcIvarInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub protocols: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcProtocolInfo {
    pub name: String,
    pub address: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub adopted_protocols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub instance_methods: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub class_methods: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ObjcCategoryInfo {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub class_name: Option<String>,
    pub address: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub methods: Vec<(String, Option<u64>)>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct GoModuleData {
    pub pclntab_va: u64,
    pub text_start: u64,
    pub text_end: u64,
    pub min_pc: u64,
    pub max_pc: u64,
    pub func_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_version: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RuntimeMetadata {
    pub objc_classes: Vec<ObjcClassInfo>,
    pub go_functions: Vec<(u64, String)>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub go_module: Option<GoModuleData>,
    pub swift_types: Vec<String>,
    pub cpp_vtables: Vec<(u64, String)>,
    #[serde(default)]
    pub cpp_classes: Vec<CppClass>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objc_protocols: Vec<ObjcProtocolInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objc_categories: Vec<ObjcCategoryInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objc_blocks: Vec<ObjcBlockInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objc_selector_refs: Vec<(u64, String)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub objc_super_refs: Vec<(u64, u64)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_nominal_types: Vec<SwiftNominalType>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_protocols: Vec<SwiftProtocolInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_conformances: Vec<SwiftConformanceInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_async_functions: Vec<SwiftAsyncInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_field_descriptors: Vec<SwiftFieldDescriptorInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_associated_types: Vec<SwiftAssociatedTypeInfo>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_value_witness_tables: Vec<SwiftValueWitnessTable>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub swift_metadata_accessors: Vec<SwiftMetadataAccessor>,
    #[serde(default)]
    pub swift_reflection_strings_count: usize,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub objc_method_types: BTreeMap<u64, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub objc_selector_types: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub swift_field_offsets: BTreeMap<String, Vec<(String, u64)>>,
}

impl RuntimeMetadata {
    pub fn is_empty(&self) -> bool {
        self.objc_classes.is_empty()
            && self.go_functions.is_empty()
            && self.swift_types.is_empty()
            && self.cpp_vtables.is_empty()
            && self.cpp_classes.is_empty()
            && self.objc_protocols.is_empty()
            && self.objc_categories.is_empty()
            && self.objc_blocks.is_empty()
            && self.objc_method_types.is_empty()
            && self.objc_selector_types.is_empty()
            && self.swift_field_offsets.is_empty()
            && self.swift_nominal_types.is_empty()
            && self.swift_protocols.is_empty()
            && self.swift_conformances.is_empty()
            && self.swift_async_functions.is_empty()
            && self.swift_field_descriptors.is_empty()
            && self.swift_associated_types.is_empty()
            && self.swift_value_witness_tables.is_empty()
            && self.swift_metadata_accessors.is_empty()
            && self.go_module.is_none()
    }
}

/// Virtual memory view used for cross-image / DSC metadata resolution.
pub trait MetadataMemory {
    fn read_va(&self, va: u64, len: usize) -> Option<Cow<'_, [u8]>>;
    fn read_va_up_to(&self, va: u64, max_len: usize) -> Option<Cow<'_, [u8]>> {
        if let Some(full) = self.read_va(va, max_len) {
            return Some(full);
        }
        if max_len == 0 {
            return None;
        }
        let mut lo = 1usize;
        let mut hi = max_len;
        let mut best = 0usize;
        while lo <= hi {
            let mid = lo + (hi - lo) / 2;
            if self.read_va(va, mid).is_some() {
                best = mid;
                lo = mid + 1;
            } else {
                hi = mid - 1;
            }
        }
        (best > 0).then(|| self.read_va(va, best)).flatten()
    }
    fn is_executable(&self, va: u64) -> bool;
    fn relative_selector_base(&self) -> Option<u64> {
        None
    }
    fn decode_pointer(&self, raw: u64, _slot_va: u64) -> Option<u64> {
        Some(raw)
    }
}

struct SliceMemory<'a> {
    bytes: &'a [u8],
    layout: &'a Layout,
}

impl<'a> MetadataMemory for SliceMemory<'a> {
    fn read_va(&self, va: u64, len: usize) -> Option<Cow<'_, [u8]>> {
        let sec = self
            .layout
            .sections
            .iter()
            .find(|s| s.contains_file_address(va))?;
        let delta = usize::try_from(va - sec.address).ok()?;
        let payload = self
            .bytes
            .get(self.layout.slice.clone())
            .unwrap_or(self.bytes);
        let slice = sec.bytes(payload);
        slice.get(delta..delta.checked_add(len)?).map(Cow::Borrowed)
    }

    fn read_va_up_to(&self, va: u64, max_len: usize) -> Option<Cow<'_, [u8]>> {
        let sec = self
            .layout
            .sections
            .iter()
            .find(|s| s.contains_file_address(va))?;
        let delta = usize::try_from(va - sec.address).ok()?;
        let payload = self
            .bytes
            .get(self.layout.slice.clone())
            .unwrap_or(self.bytes);
        let slice = sec.bytes(payload);
        let end = delta.saturating_add(max_len).min(slice.len());
        (delta < end).then(|| Cow::Borrowed(&slice[delta..end]))
    }

    fn is_executable(&self, va: u64) -> bool {
        self.layout.section(va).is_some_and(|s| s.executable)
    }

    fn decode_pointer(&self, raw: u64, _slot_va: u64) -> Option<u64> {
        normalize_ptr_mem(raw, self.layout, self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ObjCLimits {
    pub max_classes: usize,
    pub max_entries: usize,
}

impl Default for ObjCLimits {
    fn default() -> Self {
        Self {
            max_classes: 131_072,
            max_entries: 262_144,
        }
    }
}

/// Extract ObjC, Go, Swift, and C++ runtime metadata strictly from bounded slice bytes.
pub fn extract_runtime_metadata(bytes: &[u8], layout: &Layout) -> RuntimeMetadata {
    extract_runtime_metadata_with_objc_limits(bytes, layout, ObjCLimits::default())
}

/// Extract runtime metadata with explicit Objective-C safety bounds.
pub fn extract_runtime_metadata_with_objc_limits(
    bytes: &[u8],
    layout: &Layout,
    limits: ObjCLimits,
) -> RuntimeMetadata {
    let mem = SliceMemory { bytes, layout };
    extract_runtime_metadata_with_memory_and_limits(&mem, bytes, layout, limits)
}

/// Parse an Objective-C `Block_descriptor_1` strictly from bounded slice bytes.
pub fn parse_objc_block_descriptor_slice(
    bytes: &[u8],
    layout: &Layout,
    desc_va: u64,
    flags_hint: Option<u32>,
) -> Option<objc_blocks::ParsedBlockDescriptor> {
    let mem = SliceMemory { bytes, layout };
    objc_blocks::parse_block_descriptor(&mem, layout, desc_va, flags_hint)
}

/// Extract ObjC, Go, Swift, and C++ runtime metadata across a cross-image `MetadataMemory`.
pub fn extract_runtime_metadata_with_memory(
    mem: &dyn MetadataMemory,
    base_bytes: &[u8],
    layout: &Layout,
) -> RuntimeMetadata {
    extract_runtime_metadata_with_memory_and_limits(mem, base_bytes, layout, ObjCLimits::default())
}

fn extract_runtime_metadata_with_memory_and_limits(
    mem: &dyn MetadataMemory,
    base_bytes: &[u8],
    layout: &Layout,
    limits: ObjCLimits,
) -> RuntimeMetadata {
    let mut meta = RuntimeMetadata::default();
    extract_objc_with_memory(mem, layout, &mut meta, limits);
    extract_go_pclntab(base_bytes, layout, &mut meta);
    swift::extract_swift_with_memory(mem, layout, &mut meta);
    extract_cpp_vtables(layout, &mut meta.cpp_vtables);
    meta.cpp_classes = cpp::recover(base_bytes, layout);
    merge_recovered_cpp_vtables(&meta.cpp_classes, &mut meta.cpp_vtables);
    meta
}

pub(super) fn read_u32_at(bytes: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn read_i32_at(bytes: &[u8], off: usize, endian: Endian) -> Option<i32> {
    read_u32_at(bytes, off, endian).map(|v| v as i32)
}

pub(super) fn read_word_at(
    bytes: &[u8],
    off: usize,
    ptr_size: usize,
    endian: Endian,
) -> Option<u64> {
    match ptr_size {
        8 => {
            let raw: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
            Some(match endian {
                Endian::Little => u64::from_le_bytes(raw),
                Endian::Big => u64::from_be_bytes(raw),
            })
        }
        4 => read_u32_at(bytes, off, endian).map(u64::from),
        _ => None,
    }
}

fn read_cstr(bytes: &[u8], off: usize, max_len: usize) -> Option<String> {
    let slice = bytes.get(off..)?;
    let len = slice.iter().take(max_len).position(|&b| b == 0)?;
    if len == 0 {
        return None;
    }
    let text = std::str::from_utf8(&slice[..len]).ok()?;
    text.chars()
        .all(|c| !c.is_control())
        .then(|| text.to_owned())
}

pub(super) fn read_u32_mem(mem: &dyn MetadataMemory, va: u64, endian: Endian) -> Option<u32> {
    let bytes = mem.read_va(va, 4)?;
    read_u32_at(&bytes, 0, endian)
}

pub(super) fn read_i32_mem(mem: &dyn MetadataMemory, va: u64, endian: Endian) -> Option<i32> {
    read_u32_mem(mem, va, endian).map(|v| v as i32)
}

pub(super) fn read_word_mem(
    mem: &dyn MetadataMemory,
    va: u64,
    ptr_size: usize,
    endian: Endian,
) -> Option<u64> {
    let bytes = mem.read_va(va, ptr_size)?;
    read_word_at(&bytes, 0, ptr_size, endian)
}

pub(super) fn read_cstr_mem(mem: &dyn MetadataMemory, va: u64, max_len: usize) -> Option<String> {
    let bytes = mem.read_va_up_to(va, max_len)?;
    if let Some(s) = read_cstr(&bytes, 0, bytes.len()) {
        return Some(s);
    }
    // Handle Swift 5.9+ inline symbolic references (`0x01` direct rel32 / `0x02` indirect rel32).
    let mut out = String::new();
    let mut i = 0usize;
    while i < bytes.len() && bytes[i] != 0 {
        let b = bytes[i];
        if (b == 1 || b == 2) && i + 5 <= bytes.len() {
            let rel = i32::from_le_bytes(bytes[i + 1..i + 5].try_into().unwrap_or([0; 4]));
            let slot_va = va.saturating_add((i + 1) as u64);
            let target_va = slot_va.wrapping_add_signed(i64::from(rel));
            let resolved_va = if b == 2 {
                read_word_mem(mem, target_va, 8, Endian::Little)
                    .and_then(|raw| mem.decode_pointer(raw, target_va))
            } else {
                Some(target_va)
            };
            if let Some(tva) = resolved_va
                && let Some(sym_bytes) = mem.read_va(tva + 8, 4)
                && let Some(nrel) = read_i32_at(&sym_bytes, 0, Endian::Little)
                && let Some(name_bytes) = mem.read_va(
                    tva.saturating_add(8).wrapping_add_signed(i64::from(nrel)),
                    64,
                )
                && let Some(inner) = read_cstr(&name_bytes, 0, name_bytes.len())
            {
                if !out.is_empty() {
                    out.push('.');
                }
                out.push_str(&inner);
            }
            i += 5;
        } else if !char::from(b).is_control() {
            out.push(b as char);
            i += 1;
        } else {
            break;
        }
    }
    (!out.is_empty()).then_some(out)
}

fn normalize_ptr_mem(raw: u64, layout: &Layout, mem: &dyn MetadataMemory) -> Option<u64> {
    if raw == 0 {
        return None;
    }
    if mem.read_va(raw, 1).is_some() {
        return Some(raw);
    }
    let image_base = layout.image_base.or_else(|| {
        layout
            .sections
            .iter()
            .find(|s| s.group == "__TEXT" || s.name == ".text")
            .map(|s| s.address)
    });
    if layout.architecture == Architecture::Arm64 {
        let auth = (raw >> 63) & 1 != 0;
        let bind = (raw >> 62) & 1 != 0;
        if bind && layout.image_base.is_some() {
            return None;
        }
        let target = if auth {
            raw & 0xFFFF_FFFF
        } else {
            raw & 0x0000_07FF_FFFF_FFFF
        };
        if let Some(base) = image_base
            && let Some(candidate) = base.checked_add(target)
            && mem.read_va(candidate, 1).is_some()
        {
            return Some(candidate);
        }
        if target != 0 && mem.read_va(target, 1).is_some() {
            return Some(target);
        }
    } else {
        if (raw >> 63) != 0 && layout.image_base.is_some() {
            return None;
        }
        if let Some(base) = image_base {
            let low36 = raw & 0x0000_000F_FFFF_FFFF;
            if let Some(candidate) = base.checked_add(low36)
                && mem.read_va(candidate, 1).is_some()
            {
                return Some(candidate);
            }
        }
    }
    let low48 = raw & 0x0000_FFFF_FFFF_FFFF;
    if low48 != 0 && mem.read_va(low48, 1).is_some() {
        return Some(low48);
    }
    None
}

fn read_objc_method_list_mem(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    ml_va: u64,
    ptr_size: usize,
) -> Vec<(String, Option<u64>, Option<String>)> {
    let mut methods = Vec::new();
    let (Some(flags), Some(count)) = (
        read_u32_mem(mem, ml_va, layout.endian),
        read_u32_mem(mem, ml_va + 4, layout.endian),
    ) else {
        return methods;
    };
    let is_relative = (flags & 0x8000_0000) != 0;
    let direct_sel = (flags & 0x4000_0000) != 0;
    let direct_types = (flags & 0x2000_0000) != 0;
    let entsize = (flags & 0x0000_FFFC) as usize;
    let default_size = if is_relative { 12 } else { 3 * ptr_size };
    let stride = entsize.max(default_size);
    let method_count = (count as usize).min(2_048);
    let rel_sel_base = mem.relative_selector_base();

    for m in 0..method_count {
        let entry_va = ml_va.saturating_add(8 + (m * stride) as u64);
        if is_relative {
            let Some(name_rel) = read_i32_mem(mem, entry_va, layout.endian) else {
                break;
            };
            let types_rel = read_i32_mem(mem, entry_va + 4, layout.endian);
            let Some(imp_rel) = read_i32_mem(mem, entry_va + 8, layout.endian) else {
                break;
            };
            let mname = if direct_sel {
                rel_sel_base
                    .and_then(|base| {
                        read_cstr_mem(mem, base.wrapping_add_signed(i64::from(name_rel)), 256)
                    })
                    .or_else(|| {
                        read_cstr_mem(mem, entry_va.wrapping_add_signed(i64::from(name_rel)), 256)
                    })
            } else {
                let sel_target_va = entry_va.wrapping_add_signed(i64::from(name_rel));
                read_word_mem(mem, sel_target_va, ptr_size, layout.endian)
                    .and_then(|p| mem.decode_pointer(p, sel_target_va))
                    .and_then(|va| read_cstr_mem(mem, va, 256))
                    .or_else(|| read_cstr_mem(mem, sel_target_va, 256))
            };
            let mtypes = types_rel
                .filter(|&r| r != 0)
                .and_then(|r| {
                    if direct_types {
                        rel_sel_base
                            .and_then(|base| {
                                read_cstr_mem(mem, base.saturating_add(u64::from(r as u32)), 256)
                            })
                            .or_else(|| {
                                read_cstr_mem(
                                    mem,
                                    entry_va.saturating_add(4).wrapping_add_signed(i64::from(r)),
                                    256,
                                )
                            })
                    } else {
                        read_cstr_mem(
                            mem,
                            entry_va.saturating_add(4).wrapping_add_signed(i64::from(r)),
                            256,
                        )
                    }
                })
                .filter(|enc| enc.bytes().next().is_some_and(|b| b.is_ascii()));
            let imp_va = entry_va
                .saturating_add(8)
                .wrapping_add_signed(i64::from(imp_rel));
            let imp = mem.is_executable(imp_va).then_some(imp_va);
            if let Some(mname) = mname {
                methods.push((mname, imp, mtypes));
            }
        } else if let Some(name_raw) = read_word_mem(mem, entry_va, ptr_size, layout.endian) {
            let mname = mem
                .decode_pointer(name_raw, entry_va)
                .and_then(|va| read_cstr_mem(mem, va, 256));
            let mtypes = read_word_mem(mem, entry_va + ptr_size as u64, ptr_size, layout.endian)
                .and_then(|raw| mem.decode_pointer(raw, entry_va + ptr_size as u64))
                .and_then(|va| read_cstr_mem(mem, va, 256));
            let imp = read_word_mem(
                mem,
                entry_va + (2 * ptr_size) as u64,
                ptr_size,
                layout.endian,
            )
            .and_then(|raw| mem.decode_pointer(raw, entry_va + (2 * ptr_size) as u64))
            .filter(|&va| mem.is_executable(va));
            if let Some(mname) = mname {
                methods.push((mname, imp, mtypes));
            }
        }
    }
    methods
}

fn read_objc_protocol_list_mem(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    plist_va: u64,
    ptr_size: usize,
) -> Vec<String> {
    let mut out = Vec::new();
    let Some(count) = read_word_mem(mem, plist_va, ptr_size, layout.endian) else {
        return out;
    };
    let name_off = if ptr_size == 8 { 8 } else { 4 };
    for i in 0..(count as usize).min(256) {
        let slot = plist_va + ((1 + i) * ptr_size) as u64;
        let Some(raw) = read_word_mem(mem, slot, ptr_size, layout.endian) else {
            break;
        };
        if let Some(p_va) = mem.decode_pointer(raw, slot)
            && let Some(n_raw) = read_word_mem(mem, p_va + name_off, ptr_size, layout.endian)
            && let Some(n_va) = mem.decode_pointer(n_raw, p_va + name_off)
            && let Some(pname) = read_cstr_mem(mem, n_va, 256)
        {
            out.push(pname);
        }
    }
    out
}

fn read_objc_ivar_list_mem(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    ilist_va: u64,
    ptr_size: usize,
) -> Vec<ObjcIvarInfo> {
    let mut out = Vec::new();
    let (Some(entsize), Some(count)) = (
        read_u32_mem(mem, ilist_va, layout.endian),
        read_u32_mem(mem, ilist_va + 4, layout.endian),
    ) else {
        return out;
    };
    let stride = (entsize as usize).max(if ptr_size == 8 { 32 } else { 20 });
    for i in 0..(count as usize).min(512) {
        let entry = ilist_va + 8 + (i * stride) as u64;
        let offset = read_word_mem(mem, entry, ptr_size, layout.endian)
            .and_then(|raw| mem.decode_pointer(raw, entry))
            .and_then(|va| read_u32_mem(mem, va, layout.endian));
        let Some(name_raw) = read_word_mem(mem, entry + ptr_size as u64, ptr_size, layout.endian)
        else {
            continue;
        };
        let Some(name_va) = mem.decode_pointer(name_raw, entry + ptr_size as u64) else {
            continue;
        };
        let Some(name) = read_cstr_mem(mem, name_va, 256) else {
            continue;
        };
        let type_encoding =
            read_word_mem(mem, entry + (2 * ptr_size) as u64, ptr_size, layout.endian)
                .and_then(|raw| mem.decode_pointer(raw, entry + (2 * ptr_size) as u64))
                .and_then(|va| read_cstr_mem(mem, va, 256));
        out.push(ObjcIvarInfo {
            name,
            type_encoding,
            offset,
        });
    }
    out
}

fn extract_objc_with_memory(
    mem: &dyn MetadataMemory,
    layout: &Layout,
    meta: &mut RuntimeMetadata,
    limits: ObjCLimits,
) {
    let ptr_size = if layout.bits >= 64 { 8 } else { 4 };
    let (name_field_off, methods_field_off, protos_field_off, ivars_field_off) = if ptr_size == 8 {
        (24u64, 32u64, 40u64, 48u64)
    } else {
        (16u64, 20u64, 24u64, 28u64)
    };

    if let Some(classlist) = layout
        .sections
        .iter()
        .find(|s| s.name == "__objc_classlist")
    {
        let max_entries = (classlist.backed_size() / ptr_size).min(limits.max_entries);
        let mut visited_classes = 0_usize;
        for i in 0..max_entries {
            if visited_classes >= limits.max_classes {
                break;
            }
            let slot_va = classlist.address + (i * ptr_size) as u64;
            let Some(raw_cls) = read_word_mem(mem, slot_va, ptr_size, layout.endian) else {
                break;
            };
            let Some(cls_va) = mem.decode_pointer(raw_cls, slot_va) else {
                continue;
            };
            let ro_slot = cls_va + (4 * ptr_size) as u64;
            let Some(raw_ro) = read_word_mem(mem, ro_slot, ptr_size, layout.endian) else {
                continue;
            };
            let Some(ro_va) = mem.decode_pointer(raw_ro & !0x7, ro_slot).map(|v| v & !0x7) else {
                continue;
            };
            let Some(name_raw) =
                read_word_mem(mem, ro_va + name_field_off, ptr_size, layout.endian)
            else {
                continue;
            };
            let Some(name_va) = mem.decode_pointer(name_raw, ro_va + name_field_off) else {
                continue;
            };
            let Some(cls_name) = read_cstr_mem(mem, name_va, 256) else {
                continue;
            };

            let metaclass = read_word_mem(mem, cls_va, ptr_size, layout.endian)
                .and_then(|isa_raw| mem.decode_pointer(isa_raw, cls_va));
            let superclass_address =
                read_word_mem(mem, cls_va + ptr_size as u64, ptr_size, layout.endian)
                    .and_then(|sup_raw| mem.decode_pointer(sup_raw, cls_va + ptr_size as u64));
            let superclass = superclass_address.and_then(|sup_va| {
                let ro =
                    read_word_mem(mem, sup_va + (4 * ptr_size) as u64, ptr_size, layout.endian)?;
                let ro_va = mem
                    .decode_pointer(ro & !0x7, sup_va + (4 * ptr_size) as u64)
                    .map(|v| v & !0x7)?;
                let n_raw = read_word_mem(mem, ro_va + name_field_off, ptr_size, layout.endian)?;
                let n_va = mem.decode_pointer(n_raw, ro_va + name_field_off)?;
                read_cstr_mem(mem, n_va, 256)
            });

            let mut record_methods = |raw_list: Vec<(String, Option<u64>, Option<String>)>| -> Vec<(String, Option<u64>)> {
                raw_list
                    .into_iter()
                    .map(|(sel, imp, enc)| {
                        if let Some(enc) = enc {
                            if let Some(va) = imp {
                                meta.objc_method_types.insert(va, enc.clone());
                            }
                            meta.objc_selector_types.entry(sel.clone()).or_insert(enc);
                        }
                        (sel, imp)
                    })
                    .collect()
            };

            let methods = read_word_mem(mem, ro_va + methods_field_off, ptr_size, layout.endian)
                .and_then(|ml_raw| mem.decode_pointer(ml_raw, ro_va + methods_field_off))
                .map(|ml_va| {
                    record_methods(read_objc_method_list_mem(mem, layout, ml_va, ptr_size))
                })
                .unwrap_or_default();

            let class_methods = metaclass
                .and_then(|mc_va| {
                    let mc_ro =
                        read_word_mem(mem, mc_va + (4 * ptr_size) as u64, ptr_size, layout.endian)?;
                    let mc_ro_va = mem
                        .decode_pointer(mc_ro & !0x7, mc_va + (4 * ptr_size) as u64)
                        .map(|v| v & !0x7)?;
                    let ml_raw =
                        read_word_mem(mem, mc_ro_va + methods_field_off, ptr_size, layout.endian)?;
                    let ml_va = mem.decode_pointer(ml_raw, mc_ro_va + methods_field_off)?;
                    Some(record_methods(read_objc_method_list_mem(
                        mem, layout, ml_va, ptr_size,
                    )))
                })
                .unwrap_or_default();

            let protocols = read_word_mem(mem, ro_va + protos_field_off, ptr_size, layout.endian)
                .and_then(|pl_raw| mem.decode_pointer(pl_raw, ro_va + protos_field_off))
                .map(|pl_va| read_objc_protocol_list_mem(mem, layout, pl_va, ptr_size))
                .unwrap_or_default();

            let ivars = read_word_mem(mem, ro_va + ivars_field_off, ptr_size, layout.endian)
                .and_then(|il_raw| mem.decode_pointer(il_raw, ro_va + ivars_field_off))
                .map(|il_va| read_objc_ivar_list_mem(mem, layout, il_va, ptr_size))
                .unwrap_or_default();

            meta.objc_classes.push(ObjcClassInfo {
                name: cls_name,
                address: cls_va,
                superclass,
                methods,
                metaclass,
                superclass_address,
                class_methods,
                ivars,
                protocols,
            });
            visited_classes += 1;
        }
    }

    if let Some(protolist) = layout
        .sections
        .iter()
        .find(|s| s.name == "__objc_protolist")
    {
        let max_entries = (protolist.backed_size() / ptr_size).min(limits.max_entries);
        for i in 0..max_entries {
            let slot_va = protolist.address + (i * ptr_size) as u64;
            let Some(raw) = read_word_mem(mem, slot_va, ptr_size, layout.endian) else {
                break;
            };
            let Some(p_va) = mem.decode_pointer(raw, slot_va) else {
                continue;
            };
            let n_off = ptr_size as u64;
            let Some(n_raw) = read_word_mem(mem, p_va + n_off, ptr_size, layout.endian) else {
                continue;
            };
            let Some(n_va) = mem.decode_pointer(n_raw, p_va + n_off) else {
                continue;
            };
            let Some(name) = read_cstr_mem(mem, n_va, 256) else {
                continue;
            };
            let adopted_protocols =
                read_word_mem(mem, p_va + (2 * ptr_size) as u64, ptr_size, layout.endian)
                    .and_then(|raw| mem.decode_pointer(raw, p_va + (2 * ptr_size) as u64))
                    .map(|va| read_objc_protocol_list_mem(mem, layout, va, ptr_size))
                    .unwrap_or_default();
            let instance_methods =
                read_word_mem(mem, p_va + (3 * ptr_size) as u64, ptr_size, layout.endian)
                    .and_then(|raw| mem.decode_pointer(raw, p_va + (3 * ptr_size) as u64))
                    .map(|va| {
                        read_objc_method_list_mem(mem, layout, va, ptr_size)
                            .into_iter()
                            .map(|(m, _, enc)| {
                                if let Some(enc) = enc {
                                    meta.objc_selector_types.entry(m.clone()).or_insert(enc);
                                }
                                m
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            let class_methods =
                read_word_mem(mem, p_va + (4 * ptr_size) as u64, ptr_size, layout.endian)
                    .and_then(|raw| mem.decode_pointer(raw, p_va + (4 * ptr_size) as u64))
                    .map(|va| {
                        read_objc_method_list_mem(mem, layout, va, ptr_size)
                            .into_iter()
                            .map(|(m, _, enc)| {
                                if let Some(enc) = enc {
                                    meta.objc_selector_types.entry(m.clone()).or_insert(enc);
                                }
                                m
                            })
                            .collect()
                    })
                    .unwrap_or_default();
            meta.objc_protocols.push(ObjcProtocolInfo {
                name,
                address: p_va,
                adopted_protocols,
                instance_methods,
                class_methods,
            });
        }
    }

    if let Some(catlist) = layout.sections.iter().find(|s| s.name == "__objc_catlist") {
        let max_entries = (catlist.backed_size() / ptr_size).min(limits.max_entries);
        for i in 0..max_entries {
            let slot_va = catlist.address + (i * ptr_size) as u64;
            let Some(raw) = read_word_mem(mem, slot_va, ptr_size, layout.endian) else {
                break;
            };
            let Some(c_va) = mem.decode_pointer(raw, slot_va) else {
                continue;
            };
            let Some(name_raw) = read_word_mem(mem, c_va, ptr_size, layout.endian) else {
                continue;
            };
            let Some(name) = mem
                .decode_pointer(name_raw, c_va)
                .and_then(|va| read_cstr_mem(mem, va, 256))
            else {
                continue;
            };
            let class_name = read_word_mem(mem, c_va + ptr_size as u64, ptr_size, layout.endian)
                .and_then(|raw| mem.decode_pointer(raw, c_va + ptr_size as u64))
                .and_then(|cls_va| {
                    let ro = read_word_mem(
                        mem,
                        cls_va + (4 * ptr_size) as u64,
                        ptr_size,
                        layout.endian,
                    )?;
                    let ro_va = mem
                        .decode_pointer(ro & !0x7, cls_va + (4 * ptr_size) as u64)
                        .map(|v| v & !0x7)?;
                    let nr = read_word_mem(mem, ro_va + name_field_off, ptr_size, layout.endian)?;
                    let nv = mem.decode_pointer(nr, ro_va + name_field_off)?;
                    read_cstr_mem(mem, nv, 256)
                });
            let methods = read_word_mem(mem, c_va + (2 * ptr_size) as u64, ptr_size, layout.endian)
                .and_then(|raw| mem.decode_pointer(raw, c_va + (2 * ptr_size) as u64))
                .map(|va| {
                    read_objc_method_list_mem(mem, layout, va, ptr_size)
                        .into_iter()
                        .map(|(sel, imp, enc)| {
                            if let Some(enc) = enc {
                                if let Some(imp_va) = imp {
                                    meta.objc_method_types.insert(imp_va, enc.clone());
                                }
                                meta.objc_selector_types.entry(sel.clone()).or_insert(enc);
                            }
                            (sel, imp)
                        })
                        .collect()
                })
                .unwrap_or_default();
            meta.objc_categories.push(ObjcCategoryInfo {
                name,
                class_name,
                address: c_va,
                methods,
            });
        }
    }

    if let Some(selrefs) = layout.sections.iter().find(|s| s.name == "__objc_selrefs") {
        let max_entries = (selrefs.backed_size() / ptr_size).min(limits.max_entries);
        for i in 0..max_entries {
            let slot_va = selrefs.address + (i * ptr_size) as u64;
            let Some(raw) = read_word_mem(mem, slot_va, ptr_size, layout.endian) else {
                break;
            };
            if let Some(sel_va) = mem.decode_pointer(raw, slot_va)
                && let Some(sel_name) = read_cstr_mem(mem, sel_va, 256)
            {
                meta.objc_selector_refs.push((slot_va, sel_name));
            }
        }
    }

    if let Some(superrefs) = layout
        .sections
        .iter()
        .find(|s| s.name == "__objc_superrefs")
    {
        let max_entries = (superrefs.backed_size() / ptr_size).min(limits.max_entries);
        for i in 0..max_entries {
            let slot_va = superrefs.address + (i * ptr_size) as u64;
            let Some(raw) = read_word_mem(mem, slot_va, ptr_size, layout.endian) else {
                break;
            };
            if let Some(cls_va) = mem.decode_pointer(raw, slot_va) {
                meta.objc_super_refs.push((slot_va, cls_va));
            }
        }
    }

    // Global ObjC block literal scanner on 64-bit Mach-O __DATA/__DATA_CONST sections.
    objc_blocks::extract_global_blocks(mem, layout, meta);
}

const MAX_GO_FUNCTIONS: usize = 1_000_000;

fn locate_go_pclntab<'a>(
    payload: &'a [u8],
    layout: &'a Layout,
    ptr_size: usize,
) -> Option<(&'a [u8], u64)> {
    if let Some(section) = layout
        .sections
        .iter()
        .find(|s| s.name == ".gopclntab" || s.name == "__gopclntab")
    {
        let slice = section.bytes(payload);
        if slice.len() >= 16 {
            return Some((slice, section.address));
        }
    }
    let magics: &[u32] = &[0xFFFF_FFF1, 0xFFFF_FFF0, 0xFFFF_FFFA, 0xFFFF_FFFB];
    let mut candidates: Vec<&zeus_core::arch::Section> = layout
        .sections
        .iter()
        .filter(|s| !s.executable && s.backed_size() >= 64)
        .collect();
    candidates.sort_by_key(|s| {
        if matches!(s.name.as_str(), ".rdata" | ".rodata" | "__rodata") {
            0
        } else {
            1
        }
    });
    for sec in candidates {
        let data = sec.bytes(payload);
        for &magic in magics {
            let magic_bytes = match layout.endian {
                Endian::Little => magic.to_le_bytes(),
                Endian::Big => magic.to_be_bytes(),
            };
            let prefix = [
                magic_bytes[0],
                magic_bytes[1],
                magic_bytes[2],
                magic_bytes[3],
                0x00,
                0x00,
            ];
            let mut search_start = 0usize;
            while let Some(rel) = data[search_start..]
                .windows(prefix.len())
                .position(|w| w == prefix)
            {
                let off = search_start + rel;
                search_start = off + 4;
                if !off.is_multiple_of(4) || off + 8 + 8 * ptr_size > data.len() {
                    continue;
                }
                let tab = &data[off..];
                let min_lc = tab[6];
                let tab_ptr = usize::from(tab[7]);
                if !matches!(min_lc, 1 | 2 | 4) || tab_ptr != ptr_size {
                    continue;
                }
                let Some(nfunc) = read_word_at(tab, 8, ptr_size, layout.endian) else {
                    continue;
                };
                if nfunc == 0 || nfunc > MAX_GO_FUNCTIONS as u64 {
                    continue;
                }
                let valid_header = match magic {
                    0xFFFF_FFF0 | 0xFFFF_FFF1 => {
                        let fn_off = read_word_at(tab, 8 + 3 * ptr_size, ptr_size, layout.endian)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(usize::MAX);
                        let pcln_off = read_word_at(tab, 8 + 7 * ptr_size, ptr_size, layout.endian)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(usize::MAX);
                        fn_off < tab.len()
                            && pcln_off < tab.len()
                            && tab.len() - pcln_off >= (nfunc as usize).saturating_mul(8)
                    }
                    0xFFFF_FFFA => {
                        let fn_off = read_word_at(tab, 8 + 2 * ptr_size, ptr_size, layout.endian)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(usize::MAX);
                        let pcln_off = read_word_at(tab, 8 + 6 * ptr_size, ptr_size, layout.endian)
                            .and_then(|v| usize::try_from(v).ok())
                            .unwrap_or(usize::MAX);
                        fn_off < tab.len()
                            && pcln_off < tab.len()
                            && tab.len() - pcln_off >= (nfunc as usize).saturating_mul(ptr_size * 2)
                    }
                    0xFFFF_FFFB => {
                        tab.len() >= 8 + ptr_size + (nfunc as usize).saturating_mul(ptr_size * 2)
                    }
                    _ => false,
                };
                if valid_header {
                    return Some((tab, sec.address.saturating_add(off as u64)));
                }
            }
        }
    }
    None
}

fn find_go_moduledata(
    payload: &[u8],
    layout: &Layout,
    pclntab_va: u64,
    funcname_va: Option<u64>,
    pcln_va: Option<u64>,
    ptr_size: usize,
) -> Option<(u64, u64, u64, u64)> {
    let needle = match (ptr_size, layout.endian) {
        (8, Endian::Little) => pclntab_va.to_le_bytes().to_vec(),
        (8, Endian::Big) => pclntab_va.to_be_bytes().to_vec(),
        (4, Endian::Little) => (pclntab_va as u32).to_le_bytes().to_vec(),
        (4, Endian::Big) => (pclntab_va as u32).to_be_bytes().to_vec(),
        _ => return None,
    };
    let mut sections: Vec<&zeus_core::arch::Section> = layout
        .sections
        .iter()
        .filter(|s| !s.executable && s.backed_size() >= 24 * ptr_size)
        .collect();
    sections.sort_by_key(|s| {
        if s.name.contains("noptrdata") || s.name == ".data" || s.name == "__data" {
            0
        } else {
            1
        }
    });
    for sec in sections {
        let data = sec.bytes(payload);
        let mut pos = 0usize;
        while let Some(rel) = data[pos..]
            .windows(needle.len())
            .position(|w| w == needle.as_slice())
        {
            let off = pos + rel;
            pos = off + ptr_size;
            if !off.is_multiple_of(ptr_size) || off + 24 * ptr_size > data.len() {
                continue;
            }
            let md_funcname = read_word_at(data, off + ptr_size, ptr_size, layout.endian)?;
            let md_pcln = read_word_at(data, off + 13 * ptr_size, ptr_size, layout.endian)?;
            let matches_funcname = funcname_va.is_some_and(|v| v == md_funcname);
            let matches_pcln = pcln_va.is_some_and(|v| v == md_pcln);
            if matches_funcname || matches_pcln {
                let min_pc = read_word_at(data, off + 20 * ptr_size, ptr_size, layout.endian)?;
                let max_pc = read_word_at(data, off + 21 * ptr_size, ptr_size, layout.endian)?;
                let text = read_word_at(data, off + 22 * ptr_size, ptr_size, layout.endian)?;
                let etext = read_word_at(data, off + 23 * ptr_size, ptr_size, layout.endian)?;
                return Some((text, etext, min_pc, max_pc));
            }
        }
    }
    None
}

fn find_go_version(payload: &[u8], layout: &Layout) -> Option<String> {
    const MARKER: &[u8] = b"\xff Go buildinf:";
    let mut sections: Vec<&zeus_core::arch::Section> = layout
        .sections
        .iter()
        .filter(|s| !s.executable && s.backed_size() >= 32)
        .collect();
    sections.sort_by_key(|s| {
        if s.name.contains("buildinfo") {
            0
        } else if matches!(
            s.name.as_str(),
            ".data" | "__data" | ".rdata" | ".rodata" | "__rodata"
        ) {
            1
        } else {
            2
        }
    });
    for sec in sections {
        let raw = sec.bytes(payload);
        let data = if sec.name.contains("buildinfo") {
            raw
        } else {
            &raw[..raw.len().min(262_144)]
        };
        if let Some(pos) = data.windows(MARKER.len()).position(|w| w == MARKER) {
            let hdr = &data[pos..];
            // Go 1.18+ inline string starts at +32 (varint len) if flags & 2 != 0.
            if hdr.len() > 34 && (hdr[15] & 2) != 0 {
                let len = usize::from(hdr[32] & 0x7F);
                if len > 2
                    && 33 + len <= hdr.len()
                    && let Ok(ver) = std::str::from_utf8(&hdr[33..33 + len])
                    && ver.starts_with("go1.")
                {
                    return Some(ver.to_owned());
                }
            }
            // Fallback: scan printable `go1.X...` near buildinf.
            let win = &hdr[..hdr.len().min(256)];
            if let Some(gpos) = win.windows(4).position(|w| w == b"go1.") {
                let tail = &win[gpos..];
                let end = tail
                    .iter()
                    .take(32)
                    .position(|&b| !(b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_')))
                    .unwrap_or(tail.len().min(32));
                if let Ok(ver) = std::str::from_utf8(&tail[..end]) {
                    return Some(ver.to_owned());
                }
            }
        }
    }
    None
}

/// Fast check whether an image contains Go runtime sections or `.go.buildinfo` markers.
pub fn has_go_hint(bytes: &[u8], layout: &Layout) -> bool {
    if layout.sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            ".gopclntab"
                | "__gopclntab"
                | ".go.buildinfo"
                | "__go_buildinfo"
                | ".note.go.buildid"
                | ".go.module"
        )
    }) {
        return true;
    }
    const MARKER: &[u8] = b"\xff Go buildinf:";
    let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
    for sec in &layout.sections {
        if !sec.executable
            && matches!(
                sec.name.as_str(),
                ".data" | "__data" | ".rdata" | ".rodata" | "__rodata"
            )
        {
            let data = sec.bytes(payload);
            let head = &data[..data.len().min(262_144)];
            if head.windows(MARKER.len()).any(|w| w == MARKER) {
                return true;
            }
        }
    }
    // PE Go binaries embed pclntab inside `.rdata` (no `.gopclntab` section) and may place
    // buildinfo past the first 256 KiB of `.data`.
    if layout.format == "PE"
        && layout
            .sections
            .iter()
            .any(|s| s.name == ".rdata" && s.backed_size() >= 65_536)
    {
        let hint_ptr_size = usize::from((layout.bits / 8).max(4));
        if locate_go_pclntab(payload, layout, hint_ptr_size).is_some() {
            return true;
        }
    }
    false
}

/// Extract the Go toolchain version string (e.g., `"go1.27.4"`) if present in `.go.buildinfo` or `.data`.
pub fn detect_go_version(bytes: &[u8], layout: &Layout) -> Option<String> {
    let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
    find_go_version(payload, layout)
}

/// Extract Go `pclntab` function entries and module metadata without scanning ObjC/Swift/C++.
pub fn extract_go_functions(
    bytes: &[u8],
    layout: &Layout,
) -> (Vec<(u64, String)>, Option<GoModuleData>) {
    let mut meta = RuntimeMetadata::default();
    extract_go_pclntab(bytes, layout, &mut meta);
    (meta.go_functions, meta.go_module)
}

fn extract_go_pclntab(bytes: &[u8], layout: &Layout, meta: &mut RuntimeMetadata) {
    let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
    let hint_ptr_size = usize::from((layout.bits / 8).max(4));
    let Some((tab, pclntab_va)) = locate_go_pclntab(payload, layout, hint_ptr_size) else {
        return;
    };
    let endian = layout.endian;
    let Some(magic) = read_u32_at(tab, 0, endian) else {
        return;
    };
    let Some(&ptr_byte) = tab.get(7) else {
        return;
    };
    let ptr_size = usize::from(ptr_byte);
    if !matches!(ptr_size, 4 | 8) {
        return;
    }

    let go_version = find_go_version(payload, layout);
    let fallback_text_va = layout
        .sections
        .iter()
        .find(|s| s.executable && matches!(s.name.as_str(), ".text" | "__text"))
        .or_else(|| layout.sections.iter().find(|s| s.executable))
        .map(|s| s.address)
        .unwrap_or(0);

    match magic {
        // Go 1.18+ (`0xFFFFFFF0`) and Go 1.20+ (`0xFFFFFFF1`)
        0xFFFF_FFF0 | 0xFFFF_FFF1 => {
            let Some(nfunc) = read_word_at(tab, 8, ptr_size, endian) else {
                return;
            };
            let Some(raw_text_start) = read_word_at(tab, 8 + 2 * ptr_size, ptr_size, endian) else {
                return;
            };
            let Some(funcname_off) = read_word_at(tab, 8 + 3 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(pcln_off) = read_word_at(tab, 8 + 7 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(funcnames) = tab.get(funcname_off..) else {
                return;
            };
            let Some(ftab) = tab.get(pcln_off..) else {
                return;
            };
            let md = if raw_text_start == 0 {
                find_go_moduledata(
                    payload,
                    layout,
                    pclntab_va,
                    Some(pclntab_va.saturating_add(funcname_off as u64)),
                    Some(pclntab_va.saturating_add(pcln_off as u64)),
                    ptr_size,
                )
            } else {
                None
            };
            let effective_text_start = if raw_text_start != 0 {
                raw_text_start
            } else if let Some((md_text, _, _, _)) = md
                && md_text != 0
                && layout.section(md_text).is_some_and(|s| s.executable)
            {
                md_text
            } else {
                fallback_text_va
            };
            let count = (nfunc as usize).min(MAX_GO_FUNCTIONS);
            for i in 0..count {
                let Some(entry_off) = read_u32_at(ftab, i * 8, endian) else {
                    break;
                };
                let Some(func_info_off) =
                    read_u32_at(ftab, i * 8 + 4, endian).and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(name_off) = read_i32_at(ftab, func_info_off + 4, endian)
                    .and_then(|v| usize::try_from(v).ok())
                else {
                    continue;
                };
                if let Some(fname) = read_cstr(funcnames, name_off, 512) {
                    let va = effective_text_start.saturating_add(u64::from(entry_off));
                    meta.go_functions.push((va, fname));
                }
            }
            let (md_text, md_etext, min_pc, max_pc) =
                md.unwrap_or((effective_text_start, 0, effective_text_start, 0));
            meta.go_module = Some(GoModuleData {
                pclntab_va,
                text_start: if md_text != 0 {
                    md_text
                } else {
                    effective_text_start
                },
                text_end: md_etext,
                min_pc,
                max_pc,
                func_count: meta.go_functions.len(),
                go_version,
            });
        }
        // Go 1.16 (`0xFFFFFFFA`)
        0xFFFF_FFFA => {
            let Some(nfunc) = read_word_at(tab, 8, ptr_size, endian) else {
                return;
            };
            let Some(funcname_off) = read_word_at(tab, 8 + 2 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(pcln_off) = read_word_at(tab, 8 + 6 * ptr_size, ptr_size, endian)
                .and_then(|v| usize::try_from(v).ok())
            else {
                return;
            };
            let Some(funcnames) = tab.get(funcname_off..) else {
                return;
            };
            let Some(ftab) = tab.get(pcln_off..) else {
                return;
            };
            let stride = ptr_size * 2;
            let count = (nfunc as usize).min(MAX_GO_FUNCTIONS);
            for i in 0..count {
                let Some(va) = read_word_at(ftab, i * stride, ptr_size, endian) else {
                    break;
                };
                let Some(func_info_off) =
                    read_word_at(ftab, i * stride + ptr_size, ptr_size, endian)
                        .and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(name_off) = read_i32_at(ftab, func_info_off + ptr_size, endian)
                    .and_then(|v| usize::try_from(v).ok())
                else {
                    continue;
                };
                if let Some(fname) = read_cstr(funcnames, name_off, 512) {
                    meta.go_functions.push((va, fname));
                }
            }
            meta.go_module = Some(GoModuleData {
                pclntab_va,
                text_start: fallback_text_va,
                text_end: 0,
                min_pc: meta.go_functions.first().map_or(0, |f| f.0),
                max_pc: meta.go_functions.last().map_or(0, |f| f.0),
                func_count: meta.go_functions.len(),
                go_version,
            });
        }
        // Go 1.2 - 1.15 (`0xFFFFFFFB`)
        0xFFFF_FFFB => {
            let Some(nfunc) = read_word_at(tab, 8, ptr_size, endian) else {
                return;
            };
            let Some(ftab) = tab.get(8 + ptr_size..) else {
                return;
            };
            let stride = ptr_size * 2;
            let count = (nfunc as usize).min(MAX_GO_FUNCTIONS);
            for i in 0..count {
                let Some(va) = read_word_at(ftab, i * stride, ptr_size, endian) else {
                    break;
                };
                let Some(func_info_off) =
                    read_word_at(ftab, i * stride + ptr_size, ptr_size, endian)
                        .and_then(|v| usize::try_from(v).ok())
                else {
                    break;
                };
                let Some(name_off) = read_i32_at(tab, func_info_off + ptr_size, endian)
                    .and_then(|v| usize::try_from(v).ok())
                else {
                    continue;
                };
                if let Some(fname) = read_cstr(tab, name_off, 512) {
                    meta.go_functions.push((va, fname));
                }
            }
            meta.go_module = Some(GoModuleData {
                pclntab_va,
                text_start: fallback_text_va,
                text_end: 0,
                min_pc: meta.go_functions.first().map_or(0, |f| f.0),
                max_pc: meta.go_functions.last().map_or(0, |f| f.0),
                func_count: meta.go_functions.len(),
                go_version,
            });
        }
        _ => {}
    }
}

pub(super) fn resolve_relative_indirectable_mem(
    mem: &dyn MetadataMemory,
    slot_va: u64,
    rel: i32,
    ptr_size: usize,
    endian: Endian,
) -> Option<u64> {
    if rel == 0 {
        return None;
    }
    let low_bit = (rel & 1) != 0;
    let target = slot_va.wrapping_add_signed(i64::from(rel & !1));
    if low_bit {
        read_word_mem(mem, target, ptr_size, endian).and_then(|raw| mem.decode_pointer(raw, target))
    } else {
        Some(target)
    }
}

fn extract_cpp_vtables(layout: &Layout, out: &mut Vec<(u64, String)>) {
    for sym in &layout.symbols {
        let Some(addr) = sym.address else {
            continue;
        };
        if sym.name.starts_with("_ZTV")
            || sym.name.starts_with("__ZTV")
            || sym.name.starts_with("_ZTI")
            || sym.name.starts_with("__ZTI")
            || sym.name.starts_with("??_7")
        {
            let pretty = demangle::demangle(&sym.name).unwrap_or_else(|| sym.name.clone());
            out.push((addr, pretty));
            if out.len() >= 4_096 {
                break;
            }
        }
    }
}

fn merge_recovered_cpp_vtables(classes: &[CppClass], out: &mut Vec<(u64, String)>) {
    let mut seen: std::collections::BTreeSet<u64> = out.iter().map(|(addr, _)| *addr).collect();
    for class in classes {
        for vt in &class.vtables {
            if out.len() >= 4_096 {
                return;
            }
            if seen.insert(vt.address_point) {
                let label = match class.abi {
                    CppAbi::Msvc => {
                        if vt.offset_to_top == 0 {
                            format!("{}::`vftable'", class.name)
                        } else {
                            format!(
                                "{}::`vftable'{{for offset {}}}",
                                class.name, vt.offset_to_top
                            )
                        }
                    }
                    CppAbi::Itanium => format!("vtable for {}", class.name),
                };
                out.push((vt.address_point, label));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Section, Symbol, SymbolKind};

    #[test]
    fn extracts_go_swift_and_cpp_metadata() {
        // Build a synthetic image containing a minimal Go 1.20+ pclntab, Swift types record, and C++ vtable symbol.
        let mut blob = vec![0u8; 0x300];
        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..blob.len();

        // Section 0: .gopclntab at VA 0x10000, file offset 0x0, size 0x100
        blob[0..4].copy_from_slice(&0xFFFF_FFF1_u32.to_le_bytes());
        blob[6] = 1; // minLC
        blob[7] = 8; // ptrSize
        blob[8..16].copy_from_slice(&1_u64.to_le_bytes()); // nfunc
        blob[24..32].copy_from_slice(&0x401000_u64.to_le_bytes()); // textStart
        blob[32..40].copy_from_slice(&0x60_u64.to_le_bytes()); // funcnameOffset
        blob[64..72].copy_from_slice(&0x80_u64.to_le_bytes()); // pclnOffset
        blob[0x60..0x69].copy_from_slice(b"main.main");
        // functab entry 0 at 0x80: entryOff=0x20, funcOff=0x20 (relative to pclnOffset)
        blob[0x80..0x84].copy_from_slice(&0x20_u32.to_le_bytes());
        blob[0x84..0x88].copy_from_slice(&0x20_u32.to_le_bytes());
        // _func at 0x80 + 0x20 = 0xA0: nameOff = 0 at +4
        blob[0xA4..0xA8].copy_from_slice(&0_i32.to_le_bytes());

        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".gopclntab".into(),
            address: 0x10000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: None,
        });

        // Section 1: .swift5_types at VA 0x20000, file offset 0x100
        // Entry at 0x20000 points +0x10 -> descriptor at 0x20010 (file 0x110).
        blob[0x100..0x104].copy_from_slice(&0x10_i32.to_le_bytes());
        // Descriptor name_rel at +8 (VA 0x20018) -> +0x18 -> name at 0x20030 (file 0x130)
        blob[0x118..0x11c].copy_from_slice(&0x18_i32.to_le_bytes());
        blob[0x130..0x13C].copy_from_slice(b"PacketParser");

        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".swift5_types".into(),
            address: 0x20000,
            size: 0x100,
            offset: 0x100,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: None,
        });

        layout.symbols.push(Symbol {
            name: "_ZTV4Node".into(),
            address: Some(0x30000),
            size: 32,
            kind: SymbolKind::Data,
        });

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.go_functions, vec![(0x401020, "main.main".into())]);
        assert_eq!(meta.swift_types, vec!["PacketParser".to_owned()]);
        assert_eq!(meta.cpp_vtables.len(), 1);
        assert_eq!(meta.cpp_vtables[0].0, 0x30000);
    }

    #[test]
    fn extracts_arm64e_chained_objc_classes() {
        let mut blob = vec![0u8; 0x600];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.image_base = Some(0x1_0000_0000);

        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_2000,
                size: 0x100,
                offset: 0x0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__objc_methname".into(),
                address: 0x1_0000_3000,
                size: 0x100,
                offset: 0x100,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__objc_classname".into(),
                address: 0x1_0000_3100,
                size: 0x100,
                offset: 0x200,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA_CONST".into(),
                name: "__objc_classlist".into(),
                address: 0x1_0000_4000,
                size: 8,
                offset: 0x300,
                file_size: 8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA".into(),
                name: "__objc_data".into(),
                address: 0x1_0000_5000,
                size: 0x200,
                offset: 0x400,
                file_size: 0x200,
                executable: false,
                writable: true,
                data: None,
            },
        ];

        blob[0x100..0x10b].copy_from_slice(b"calculate:\0");
        blob[0x200..0x20b].copy_from_slice(b"CalcEngine\0");
        // __objc_classlist[0] -> unauth rebase offset 0x5000 -> VA 0x1_0000_5000
        blob[0x300..0x308].copy_from_slice(&0x0008_0000_0000_5000_u64.to_le_bytes());
        // objc_class at 0x400: superclass = auth bind (must decode as None), data = auth rebase 0x5080 | 0x2
        blob[0x408..0x410].copy_from_slice(&0xC00D_B5AB_0000_0819_u64.to_le_bytes());
        blob[0x420..0x428].copy_from_slice(&0x8025_61F8_0000_5082_u64.to_le_bytes());
        // class_ro_t at 0x480: name -> 0x3100, baseMethods -> 0x5100
        blob[0x480 + 24..0x480 + 32].copy_from_slice(&0x0008_0000_0000_3100_u64.to_le_bytes());
        blob[0x480 + 32..0x480 + 40].copy_from_slice(&0x0008_0000_0000_5100_u64.to_le_bytes());
        // relative direct-selector method list at 0x500 (VA 0x1_0000_5100)
        blob[0x500..0x504].copy_from_slice(&0xC000_000C_u32.to_le_bytes());
        blob[0x504..0x508].copy_from_slice(&1_u32.to_le_bytes());
        let name_rel: i32 = -0x2108;
        let imp_rel: i32 = -0x30D0;
        blob[0x508..0x50c].copy_from_slice(&name_rel.to_le_bytes());
        blob[0x510..0x514].copy_from_slice(&imp_rel.to_le_bytes());

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.objc_classes.len(), 1);
        assert_eq!(meta.objc_classes[0].name, "CalcEngine");
        assert_eq!(meta.objc_classes[0].superclass, None);
        assert_eq!(
            meta.objc_classes[0].methods,
            vec![("calculate:".into(), Some(0x1_0000_2040))]
        );
    }

    #[test]
    fn decodes_macho_chained_fixups_rebase_and_bind_chains() {
        let mut blob = vec![0u8; 0x5000];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.image_base = Some(0x1_0000_0000);
        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_0000,
                size: 0x4000,
                offset: 0x0,
                file_size: 0x4000,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA_CONST".into(),
                name: "__const".into(),
                address: 0x1_0000_4000,
                size: 0x100,
                offset: 0x4000,
                file_size: 0x100,
                executable: false,
                writable: false,
                data: None,
            },
        ];
        // Build LC_DYLD_CHAINED_FIXUPS table at offset 0x4800..0x4900
        let f = 0x4800usize;
        layout.macho_chained_fixups = Some(f..0x4900);
        // Header: version=0, starts_off=28, imports_off=80, symbols_off=96, imports_count=1, imports_fmt=1, syms_fmt=0
        blob[f..f + 4].copy_from_slice(&0u32.to_le_bytes());
        blob[f + 4..f + 8].copy_from_slice(&28u32.to_le_bytes());
        blob[f + 8..f + 12].copy_from_slice(&80u32.to_le_bytes());
        blob[f + 12..f + 16].copy_from_slice(&96u32.to_le_bytes());
        blob[f + 16..f + 20].copy_from_slice(&1u32.to_le_bytes());
        blob[f + 20..f + 24].copy_from_slice(&1u32.to_le_bytes());
        blob[f + 24..f + 28].copy_from_slice(&0u32.to_le_bytes());
        // dyld_chained_starts_in_image at f+28: seg_count=2, seg_info_offset=[0, 12]
        blob[f + 28..f + 32].copy_from_slice(&2u32.to_le_bytes());
        blob[f + 32..f + 36].copy_from_slice(&0u32.to_le_bytes());
        blob[f + 36..f + 40].copy_from_slice(&12u32.to_le_bytes());
        // dyld_chained_starts_in_segment at f+40: size=24, page_size=0x4000, fmt=6 (PTR_64_OFFSET), seg_off=0x4000, page_count=1, page_start[0]=0
        let s = f + 40;
        blob[s..s + 4].copy_from_slice(&24u32.to_le_bytes());
        blob[s + 4..s + 6].copy_from_slice(&0x4000u16.to_le_bytes());
        blob[s + 6..s + 8].copy_from_slice(&6u16.to_le_bytes());
        blob[s + 8..s + 16].copy_from_slice(&0x4000u64.to_le_bytes());
        blob[s + 20..s + 22].copy_from_slice(&1u16.to_le_bytes());
        blob[s + 22..s + 24].copy_from_slice(&0u16.to_le_bytes());
        // Import[0]: name_offset = 1 -> "_printf\0" at symbols+1
        blob[f + 80..f + 84].copy_from_slice(&(1u32 << 9).to_le_bytes());
        blob[f + 96..f + 105].copy_from_slice(b"\0_printf\0");
        // Chain in __const at 0x4000:
        // slot 0x4000 -> Rebase target offset 0x1200, next = 2*4 = 8 bytes
        let rebase_word = 0x1200u64 | (2u64 << 51);
        blob[0x4000..0x4008].copy_from_slice(&rebase_word.to_le_bytes());
        // slot 0x4008 -> Bind ordinal 0, next = 0
        let bind_word = 1u64 << 63;
        blob[0x4008..0x4010].copy_from_slice(&bind_word.to_le_bytes());

        let entries = macho_chained_fixup_entries(&blob, &layout);
        assert_eq!(
            entries,
            vec![
                MachoFixupEntry {
                    slot_va: 0x1_0000_4000,
                    target: MachoFixupTarget::Rebase(0x1_0000_1200),
                },
                MachoFixupEntry {
                    slot_va: 0x1_0000_4008,
                    target: MachoFixupTarget::Bind {
                        symbol: "_printf".into(),
                        addend: 0,
                    },
                },
            ]
        );
    }

    #[test]
    fn extracts_swift_protocols_conformances_and_async_functions() {
        let mut blob = vec![0u8; 0x300];
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections = vec![
            Section {
                group: "__TEXT".into(),
                name: "__text".into(),
                address: 0x1_0000_1000,
                size: 0x100,
                offset: 0x0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_protos".into(),
                address: 0x1_0000_2000,
                size: 4,
                offset: 0x100,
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
                offset: 0x108,
                file_size: 0xF8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_proto".into(),
                address: 0x1_0000_2040,
                size: 4,
                offset: 0x140,
                file_size: 4,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__TEXT".into(),
                name: "__swift5_async".into(),
                address: 0x1_0000_2100,
                size: 8,
                offset: 0x200,
                file_size: 8,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "__DATA".into(),
                name: "__const".into(),
                address: 0x1_0000_3000,
                size: 0x40,
                offset: 0x280,
                file_size: 0x40,
                executable: false,
                writable: true,
                data: None,
            },
        ];

        // Protocol record in __swift5_protos (0x100 -> VA 0x1_0000_2000) points +0x10 -> 0x1_0000_2010 (file 0x110).
        blob[0x100..0x104].copy_from_slice(&0x10_i32.to_le_bytes());
        // ProtocolDescriptor: flags(0), parent(4), name_rel(+8 -> +0x10 = 0x1_0000_2028 = file 0x128)
        blob[0x118..0x11c].copy_from_slice(&0x10_i32.to_le_bytes());
        blob[0x128..0x132].copy_from_slice(b"Renderable");

        // Conformance record in __swift5_proto (0x140 -> VA 0x1_0000_2040) points +0x10 -> 0x1_0000_2050 (file 0x150).
        blob[0x140..0x144].copy_from_slice(&0x10_i32.to_le_bytes());
        // protocol_rel at 0x1_0000_2050 -> -0x40 -> 0x1_0000_2010 (Renderable)
        blob[0x150..0x154].copy_from_slice(&(-0x40_i32).to_le_bytes());
        // type_rel at 0x1_0000_2054 -> 0
        // witness_table_pattern_rel at 0x1_0000_2058 -> 0x1_0000_3000 (delta = 0xFA8)
        blob[0x158..0x15c].copy_from_slice(&0xFA8_i32.to_le_bytes());
        // Witness table entry 0 at 0x1_0000_3000 (file 0x280) -> executable function 0x1_0000_1040
        blob[0x280..0x288].copy_from_slice(&0x1_0000_1040_u64.to_le_bytes());

        // Async record in __swift5_async (file 0x200 -> VA 0x1_0000_2100): fn -0x10E0 (0x1_0000_1020), resume -0x10B4 (0x1_0000_1050)
        blob[0x200..0x204].copy_from_slice(&(-0x10E0_i32).to_le_bytes());
        blob[0x204..0x208].copy_from_slice(&(-0x10B4_i32).to_le_bytes());

        layout.symbols = vec![
            Symbol {
                name: "_$s4Demo9fetchDataSSyYaF".into(),
                kind: SymbolKind::Function,
                size: 0,
                address: Some(0x1_0000_1060),
            },
            Symbol {
                name: "_$s4Demo9fetchDataSSyYaFTQ0_".into(),
                kind: SymbolKind::Function,
                size: 0,
                address: Some(0x1_0000_1080),
            },
        ];

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(meta.swift_protocols.len(), 1);
        assert_eq!(meta.swift_protocols[0].name, "Renderable");
        assert_eq!(meta.swift_conformances.len(), 1);
        assert_eq!(
            meta.swift_conformances[0].protocol_name.as_deref(),
            Some("Renderable")
        );
        assert_eq!(meta.swift_conformances[0].witnesses, vec![0x1_0000_1040]);
        assert!(
            meta.swift_async_functions.iter().any(|a| {
                a.function_address == 0x1_0000_1020 && a.resume_address == 0x1_0000_1050
            })
        );
        assert!(
            meta.swift_async_functions.iter().any(|a| {
                a.function_address == 0x1_0000_1060 && a.resume_address == 0x1_0000_1080
            })
        );
        assert!(!meta.is_empty());
    }

    #[test]
    fn scans_go_pclntab_in_pe_rdata_with_moduledata_unbounded() {
        let mut blob = vec![0u8; 0x500];
        let mut layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.sections = vec![
            Section {
                group: "Image".into(),
                name: ".text".into(),
                address: 0x1_4000_1000,
                size: 0x100,
                offset: 0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "Image".into(),
                name: ".rdata".into(),
                address: 0x1_4001_0000,
                size: 0x200,
                offset: 0x100,
                file_size: 0x200,
                executable: false,
                writable: false,
                data: None,
            },
            Section {
                group: "Image".into(),
                name: ".data".into(),
                address: 0x1_4002_0000,
                size: 0x200,
                offset: 0x300,
                file_size: 0x200,
                executable: false,
                writable: true,
                data: None,
            },
        ];

        // Go 1.20+ pclntab inside .rdata at offset +0x20 (VA 0x1_4001_0020) with textStart == 0!
        let p = 0x120usize;
        blob[p..p + 4].copy_from_slice(&0xFFFF_FFF1_u32.to_le_bytes());
        blob[p + 6] = 1; // minLC
        blob[p + 7] = 8; // ptrSize
        blob[p + 8..p + 16].copy_from_slice(&1_u64.to_le_bytes()); // nfunc
        blob[p + 24..p + 32].copy_from_slice(&0_u64.to_le_bytes()); // textStart = 0 (PIE/PE)
        blob[p + 32..p + 40].copy_from_slice(&0x50_u64.to_le_bytes()); // funcnameOffset
        blob[p + 64..p + 72].copy_from_slice(&0x80_u64.to_le_bytes()); // pclnOffset
        blob[p + 0x50..p + 0x5D].copy_from_slice(b"main.winEntry");
        blob[p + 0x80..p + 0x84].copy_from_slice(&0x40_u32.to_le_bytes()); // entryOff
        blob[p + 0x84..p + 0x88].copy_from_slice(&0x10_u32.to_le_bytes()); // funcOff
        blob[p + 0x94..p + 0x98].copy_from_slice(&0_i32.to_le_bytes()); // nameOff

        // moduledata at .data+0x10 (file 0x310): pcHeader, funcnametab.ptr, ..., text @ +22*8
        let md = 0x310usize;
        blob[md..md + 8].copy_from_slice(&0x1_4001_0020_u64.to_le_bytes());
        blob[md + 8..md + 16].copy_from_slice(&0x1_4001_0070_u64.to_le_bytes());
        blob[md + 22 * 8..md + 23 * 8].copy_from_slice(&0x1_4000_1000_u64.to_le_bytes());

        let meta = extract_runtime_metadata(&blob, &layout);
        assert_eq!(
            meta.go_functions,
            vec![(0x1_4000_1040, "main.winEntry".into())]
        );
        assert_eq!(meta.go_module.as_ref().unwrap().text_start, 0x1_4000_1000);
    }
}
