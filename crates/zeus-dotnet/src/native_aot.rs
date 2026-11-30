#![forbid(unsafe_code)]
//! Pure-Rust .NET NativeAOT (`PublishAot=true`) static binary parser and reconstructor.
//!
//! Recovers `ReadyToRunHeader` (`RTR\0`) module tables, `FrozenObject` / dehydrated `System.String`
//! heaps, `MethodTable` / `EEType` layouts & executable vtable targets, `GCInfo` / `DispatchMap` counts,
//! reflection blob sizes, and demangled C# class/method names across Mach-O, ELF, and PE NativeAOT binaries.

use crate::pe_cli::{le16, le32, le64};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::arch::{Layout, SymbolKind};

const RTR_MAGIC: u32 = 0x0052_5452; // "RTR\0"

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeAotSection {
    pub id: u32,
    pub name: String,
    pub flags: u32,
    pub start_va: u64,
    pub end_va: u64,
    pub size: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeAotFrozenString {
    pub va: u64,
    pub value: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeAotMethodTable {
    pub va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub name: Option<String>,
    pub component_size: u16,
    pub flags: u32,
    pub base_size: u32,
    pub vtable_slots: u16,
    pub interface_count: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub base_type_va: Option<u64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub vtable_targets: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeAotMethod {
    pub name: String,
    pub class_name: String,
    pub method_name: String,
    pub native_va: u64,
    pub size: u32,
    pub source: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct NativeAotInfo {
    pub format: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub rtr_header_va: Option<u64>,
    pub major_version: u16,
    pub minor_version: u16,
    pub flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module_section_name: Option<String>,
    pub has_hydrated_section: bool,
    pub sections: Vec<NativeAotSection>,
    pub frozen_strings: Vec<NativeAotFrozenString>,
    pub method_tables: Vec<NativeAotMethodTable>,
    pub methods: Vec<NativeAotMethod>,
    pub gc_info_count: usize,
    pub dispatch_map_count: usize,
    pub reflection_blob_size: usize,
}

pub fn native_aot_section_name(id: u32) -> &'static str {
    match id {
        100 => "CompilerIdentifier",
        101 => "ImportSections",
        102 => "RuntimeFunctions",
        103 => "MethodDefEntryPoints",
        104 => "InstanceMethodEntryPoints",
        106 => "AvailableTypes",
        200 => "StringTable",
        201 => "GCStaticRegion",
        202 => "ThreadStaticRegion",
        203 => "InterfaceDispatchTable",
        204 => "TypeManagerIndirection",
        205 => "EagerCctor",
        206 => "FrozenObjectRegion",
        207 => "GCStaticDesc",
        208 => "ThreadStaticOffsetRegion",
        209 => "ThreadStaticGCDescRegion",
        210 => "ThreadStaticIndex",
        211 => "LoopHijackFlag",
        212 => "ImportAddressTables",
        213 => "ModuleInitializerList",
        214 => "DehydratedData",
        300 => "ReadOnlyBlobRegion",
        301 => "BlobIdResourceIndex",
        302 => "BlobIdResourceData",
        303 => "BlobIdStackTraceEmbeddedMetadata",
        304 => "BlobIdStackTraceMethodRvaToTokenMapping",
        305 => "BlobIdNativeLayoutInfo",
        306 => "BlobIdNativeReferences",
        307 => "BlobIdGenericsHashtable",
        308 => "BlobIdNativeStatics",
        309 => "BlobIdStaticsInfoHashtable",
        310 => "BlobIdGenericMethodsHashtable",
        311 => "BlobIdExactMethodInstantiations",
        312 => "ExternalReferencesTable",
        313 => "ReadOnlyData",
        324 => "EmbeddedMetadata",
        _ => "ModuleSection",
    }
}

pub fn is_native_aot_binary(bytes: &[u8], layout: &Layout) -> bool {
    let has_aot_sec = layout.sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "__modules"
                | ".modules"
                | "__managedcode"
                | ".managed"
                | "__dehydrated_data"
                | ".dotnet_eh_table"
                | "hydrated"
                | "__hydrated"
                | ".hydrated"
        )
    });
    if has_aot_sec {
        return true;
    }
    let has_aot_sym = layout.symbols.iter().any(|s| {
        s.name.contains("ReadyToRunHeader")
            || s.name.contains("RhpNewFast")
            || s.name.contains("S_P_CoreLib")
            || s.name.contains("__managedcode")
    });
    has_aot_sym && find_rtr_header(bytes, layout).is_some()
}

/// Parse a NativeAOT Mach-O, ELF, or native PE binary (non-CLI) and recover NativeAOT metadata.
pub fn parse_native_aot(bytes: &[u8], layout: &Layout) -> Option<NativeAotInfo> {
    if !is_native_aot_binary(bytes, layout) {
        return None;
    }

    let ptr_bytes = usize::from(layout.bits / 8).clamp(4, 8);
    let payload = if layout.slice.is_empty() {
        bytes
    } else {
        bytes.get(layout.slice.clone()).unwrap_or(bytes)
    };
    let rela_ptrs = collect_elf_rela_ptrs(payload, layout, ptr_bytes);

    let has_hydrated_section = layout.sections.iter().any(|s| {
        matches!(
            s.name.as_str(),
            "hydrated" | "__hydrated" | ".hydrated" | "__dehydrated_data"
        )
    });
    let module_section_name = layout
        .sections
        .iter()
        .find(|s| matches!(s.name.as_str(), "__modules" | ".modules"))
        .map(|s| s.name.clone());

    let (rtr_header_va, major_version, minor_version, flags, sections) = parse_rtr_module_table(
        payload, layout, ptr_bytes, &rela_ptrs,
    )
    .unwrap_or((None, 0, 0, 0, Vec::new()));

    // Require either a valid RTR\0 header or explicit NativeAOT managedcode/module sections with symbols.
    if rtr_header_va.is_none()
        && !layout
            .sections
            .iter()
            .any(|s| matches!(s.name.as_str(), "__managedcode" | "__modules" | ".modules"))
    {
        return None;
    }

    let frozen_strings = extract_frozen_strings(payload, layout, &sections, ptr_bytes, &rela_ptrs);
    let mut method_tables =
        extract_method_tables(payload, layout, &sections, ptr_bytes, &rela_ptrs);
    let methods = extract_native_aot_methods(layout, &mut method_tables);
    if sections.is_empty()
        && methods.is_empty()
        && method_tables.is_empty()
        && frozen_strings.is_empty()
    {
        return None;
    }

    let gc_info_count = layout.unwind_ends.len().max(
        sections
            .iter()
            .filter(|s| matches!(s.id, 102 | 207))
            .map(|s| (s.size / 16).max(1) as usize)
            .sum(),
    );
    let dispatch_map_count: usize = sections
        .iter()
        .filter(|s| s.id == 203)
        .map(|s| (s.size as usize / ptr_bytes.max(1)).max(1))
        .sum();
    let reflection_blob_size: usize = sections
        .iter()
        .filter(|s| (300..=340).contains(&s.id))
        .map(|s| s.size as usize)
        .sum();

    Some(NativeAotInfo {
        format: layout.format.to_owned(),
        rtr_header_va,
        major_version,
        minor_version,
        flags,
        module_section_name,
        has_hydrated_section,
        sections,
        frozen_strings,
        method_tables,
        methods,
        gc_info_count,
        dispatch_map_count,
        reflection_blob_size,
    })
}

fn collect_elf_rela_ptrs(payload: &[u8], layout: &Layout, ptr_bytes: usize) -> BTreeMap<u64, u64> {
    let mut rela_ptrs = BTreeMap::new();
    if layout.format != "ELF" || ptr_bytes != 8 {
        return rela_ptrs;
    }
    let base = layout.image_base.unwrap_or(0);
    for rel_sec in layout.sections.iter().filter(|s| s.name == ".rela.dyn") {
        for chunk in rel_sec
            .bytes(payload)
            .as_chunks::<24>()
            .0
            .iter()
            .take(200_000)
        {
            let r_off = le64(chunk, 0).unwrap_or(0);
            let r_info = le64(chunk, 8).unwrap_or(0);
            let r_type = r_info & 0xFFFF_FFFF;
            let r_addend = le64(chunk, 16).unwrap_or(0) as i64;
            if matches!(r_type, 8 | 1027 | 37 | 1032) {
                let slot_va = base.saturating_add(r_off);
                let target_va = base.wrapping_add_signed(r_addend);
                rela_ptrs.insert(slot_va, target_va);
            }
        }
    }
    rela_ptrs
}

fn decode_aot_pointer(
    raw: u64,
    slot_va: u64,
    layout: &Layout,
    rela_ptrs: &BTreeMap<u64, u64>,
) -> Option<u64> {
    if raw == 0 {
        return rela_ptrs.get(&slot_va).copied();
    }
    if layout.section(raw).is_some() {
        return Some(raw);
    }
    if layout.format == "Mach-O" && layout.macho_chained_fixups.is_some() {
        let is_arm64e = layout
            .subtype
            .as_deref()
            .is_some_and(|s| s.starts_with("arm64e"));
        let target = if is_arm64e {
            if raw >> 63 == 0 {
                raw & ((1u64 << 43) - 1)
            } else {
                raw & 0xFFFF_FFFF
            }
        } else {
            raw & ((1u64 << 36) - 1)
        };
        if let Some(base) = layout.image_base
            && let Some(cand) = base.checked_add(target)
            && layout.section(cand).is_some()
        {
            return Some(cand);
        }
        if layout.section(target).is_some() {
            return Some(target);
        }
    }
    if layout.format == "PE"
        && let Some(base) = layout.image_base
        && let Some(cand) = base.checked_add(raw)
        && layout.section(cand).is_some()
    {
        return Some(cand);
    }
    None
}

fn read_va_slice<'a>(
    payload: &'a [u8],
    layout: &'a Layout,
    va: u64,
    len: usize,
) -> Option<&'a [u8]> {
    let sec = layout.section(va)?;
    let delta = usize::try_from(va.checked_sub(sec.address)?).ok()?;
    sec.bytes(payload).get(delta..delta.checked_add(len)?)
}

fn read_ptr_at(
    payload: &[u8],
    layout: &Layout,
    va: u64,
    ptr_bytes: usize,
    rela_ptrs: &BTreeMap<u64, u64>,
) -> Option<u64> {
    let raw = if ptr_bytes == 8 {
        le64(read_va_slice(payload, layout, va, 8)?, 0)?
    } else {
        u64::from(le32(read_va_slice(payload, layout, va, 4)?, 0)?)
    };
    decode_aot_pointer(raw, va, layout, rela_ptrs)
}

fn find_rtr_header(payload: &[u8], layout: &Layout) -> Option<u64> {
    // 1. Symbol-assisted fast path (`___ReadyToRunHeader` or `_ReadyToRunHeader`).
    for sym in &layout.symbols {
        if sym.name.contains("ReadyToRunHeader")
            && let Some(va) = sym.address
        {
            for delta in [0u64, 8, 16, 24] {
                let probe = va.saturating_add(delta);
                if read_va_slice(payload, layout, probe, 4).and_then(|b| le32(b, 0))
                    == Some(RTR_MAGIC)
                {
                    return Some(probe);
                }
            }
        }
    }

    // 2. Priority section scan (`__modules`, `.modules`, `__data`, `.rodata`, `.rdata`, `.data.rel.ro`, `__const`).
    let mut priority: Vec<&zeus_core::arch::Section> = layout
        .sections
        .iter()
        .filter(|s| !s.executable && s.backed_size() >= 16)
        .collect();
    priority.sort_by_key(|s| match s.name.as_str() {
        "__modules" | ".modules" => 0usize,
        "__data" | ".data" | ".data.rel.ro" => 1,
        "__const" | ".rodata" | ".rdata" => 2,
        _ => 3,
    });

    for sec in priority {
        let sdata = sec.bytes(payload);
        let scan_len = sdata.len().min(2 * 1024 * 1024);
        let mut off = 0usize;
        while off + 16 <= scan_len {
            if let Some(rel) = sdata[off..scan_len].windows(4).position(|w| w == b"RTR\0") {
                let pos = off + rel;
                if pos + 16 <= scan_len {
                    let maj = le16(sdata, pos + 4).unwrap_or(0);
                    let nsec16 = le16(sdata, pos + 12).unwrap_or(0);
                    let nsec32 = le32(sdata, pos + 12).unwrap_or(0);
                    let esz = sdata[pos + 14];
                    if (1..=64).contains(&maj)
                        && ((nsec16 > 0 && nsec16 <= 256 && matches!(esz, 16 | 24))
                            || (nsec32 > 0 && nsec32 <= 128))
                    {
                        return Some(sec.address.saturating_add(pos as u64));
                    }
                }
                off = pos + 4;
            } else {
                break;
            }
        }
    }
    None
}

#[allow(clippy::type_complexity)]
fn parse_rtr_module_table(
    payload: &[u8],
    layout: &Layout,
    ptr_bytes: usize,
    rela_ptrs: &BTreeMap<u64, u64>,
) -> Option<(Option<u64>, u16, u16, u32, Vec<NativeAotSection>)> {
    let hdr_va = find_rtr_header(payload, layout)?;
    let hdr = read_va_slice(payload, layout, hdr_va, 16)?;
    if le32(hdr, 0)? != RTR_MAGIC {
        return None;
    }
    let major = le16(hdr, 4)?;
    let minor = le16(hdr, 6)?;
    let flags = le32(hdr, 8)?;
    let nsec16 = usize::from(le16(hdr, 12)?);
    let entry_size = usize::from(hdr[14]);

    let (count, stride) = if matches!(entry_size, 16 | 24) && nsec16 > 0 && nsec16 <= 256 {
        (nsec16, entry_size)
    } else {
        let nsec32 = (le32(hdr, 12)? as usize).min(128);
        (nsec32, 12usize)
    };

    let mut sections = Vec::with_capacity(count);
    let rows_va = hdr_va.saturating_add(16);
    for i in 0..count {
        let row_va = rows_va.saturating_add((i * stride) as u64);
        let Some(row) = read_va_slice(payload, layout, row_va, stride) else {
            break;
        };
        if stride == 24 {
            let id = le32(row, 0).unwrap_or(0);
            let sflags = le32(row, 4).unwrap_or(0);
            let raw_start = le64(row, 8).unwrap_or(0);
            let raw_end = le64(row, 16).unwrap_or(0);
            let start_va =
                decode_aot_pointer(raw_start, row_va + 8, layout, rela_ptrs).unwrap_or(raw_start);
            let end_va =
                decode_aot_pointer(raw_end, row_va + 16, layout, rela_ptrs).unwrap_or(raw_end);
            let size = end_va.saturating_sub(start_va);
            sections.push(NativeAotSection {
                id,
                name: native_aot_section_name(id).to_owned(),
                flags: sflags,
                start_va,
                end_va,
                size,
            });
        } else if stride == 16 {
            let id = le32(row, 0).unwrap_or(0);
            let sflags = le32(row, 4).unwrap_or(0);
            let raw_start = u64::from(le32(row, 8).unwrap_or(0));
            let raw_end = u64::from(le32(row, 12).unwrap_or(0));
            let start_va =
                decode_aot_pointer(raw_start, row_va + 8, layout, rela_ptrs).unwrap_or(raw_start);
            let end_va =
                decode_aot_pointer(raw_end, row_va + 12, layout, rela_ptrs).unwrap_or(raw_end);
            let size = end_va.saturating_sub(start_va);
            sections.push(NativeAotSection {
                id,
                name: native_aot_section_name(id).to_owned(),
                flags: sflags,
                start_va,
                end_va,
                size,
            });
        } else {
            let id = le32(row, 0).unwrap_or(0);
            let rva = le32(row, 4).unwrap_or(0);
            let size = u64::from(le32(row, 8).unwrap_or(0));
            let base = layout.image_base.unwrap_or(0);
            let start_va = base.saturating_add(u64::from(rva));
            sections.push(NativeAotSection {
                id,
                name: native_aot_section_name(id).to_owned(),
                flags: 0,
                start_va,
                end_va: start_va.saturating_add(size),
                size,
            });
        }
    }
    let _ = ptr_bytes;
    Some((Some(hdr_va), major, minor, flags, sections))
}

fn extract_frozen_strings(
    payload: &[u8],
    layout: &Layout,
    sections: &[NativeAotSection],
    ptr_bytes: usize,
    rela_ptrs: &BTreeMap<u64, u64>,
) -> Vec<NativeAotFrozenString> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();

    // 1. Backed FrozenObjectRegion (id == 206): `[MethodTable*][u32 len][UTF-16LE chars]`
    for sec in sections.iter().filter(|s| s.id == 206 && s.size > 0) {
        let len = (sec.size as usize).min(2 * 1024 * 1024);
        if let Some(buf) = read_va_slice(payload, layout, sec.start_va, len)
            && buf.iter().any(|&b| b != 0)
        {
            let mut off = 0usize;
            while off + ptr_bytes + 6 <= buf.len() && out.len() < 1024 {
                let va = sec.start_va + off as u64;
                if read_ptr_at(payload, layout, va, ptr_bytes, rela_ptrs).is_some()
                    && let Some(slen) = le32(buf, off + ptr_bytes).map(|v| v as usize)
                    && (3..=256).contains(&slen)
                    && let Some(str_end) = off.checked_add(ptr_bytes + 4 + slen * 2)
                    && str_end <= buf.len()
                    && let Some(s) = decode_ascii_utf16(&buf[off + ptr_bytes + 4..str_end])
                {
                    if seen.insert(s.clone()) {
                        out.push(NativeAotFrozenString { va, value: s });
                    }
                    off = (str_end + 2).next_multiple_of(ptr_bytes);
                    continue;
                }
                off += ptr_bytes;
            }
        }
    }

    // 2. Dehydrated / GCStaticDesc / ReadOnlyData streams (id 207 / 214 / 313 / __const / .rodata / .rdata):
    //    `[u32 char_len][UTF-16LE printable chars]`
    let mut scan_ranges: Vec<(u64, usize)> = sections
        .iter()
        .filter(|s| matches!(s.id, 207 | 214 | 313) && s.size >= 16)
        .map(|s| (s.start_va, (s.size as usize).min(512 * 1024)))
        .collect();
    if scan_ranges.is_empty() {
        for sec in &layout.sections {
            if matches!(sec.name.as_str(), "__const" | ".rodata" | ".rdata")
                && sec.backed_size() >= 16
            {
                scan_ranges.push((sec.address, sec.backed_size().min(512 * 1024)));
            }
        }
    }

    for (base_va, len) in scan_ranges {
        let Some(buf) = read_va_slice(payload, layout, base_va, len) else {
            continue;
        };
        let mut off = 0usize;
        while off + 12 <= buf.len() && out.len() < 1024 {
            let slen = le32(buf, off).unwrap_or(0) as usize;
            if (6..=256).contains(&slen)
                && let Some(min_end) = off.checked_add(3 + slen * 2)
                && min_end <= buf.len()
            {
                let exact_end = off + 4 + slen * 2;
                let (matched, adv_end) = if exact_end <= buf.len()
                    && let Some(s) = decode_ascii_utf16(&buf[off + 4..exact_end])
                {
                    (Some(s), exact_end)
                } else if let Some(s) = decode_dehydrated_ascii_utf16(&buf[off + 4..min_end], slen)
                {
                    // CoreCLR `DehydratedData` trims trailing 0x00 high bytes at the end of records.
                    (Some(s), min_end)
                } else {
                    (None, off + 1)
                };
                if let Some(s) = matched
                    && s.bytes().all(|b| b.is_ascii_graphic() || b == b' ')
                {
                    if seen.insert(s.clone()) {
                        out.push(NativeAotFrozenString {
                            va: base_va + off as u64,
                            value: s,
                        });
                    }
                    off = adv_end;
                    continue;
                }
            }
            off += 1;
        }
    }

    out
}

fn decode_dehydrated_ascii_utf16(bytes: &[u8], char_len: usize) -> Option<String> {
    if char_len < 6 || bytes.len() != char_len * 2 - 1 {
        return None;
    }
    let mut s = String::with_capacity(char_len);
    for k in 0..char_len - 1 {
        let lo = bytes[k * 2];
        let hi = bytes[k * 2 + 1];
        if hi != 0 || !(0x20..=0x7E).contains(&lo) {
            return None;
        }
        s.push(lo as char);
    }
    let last_lo = bytes[(char_len - 1) * 2];
    if !(0x20..=0x7E).contains(&last_lo) {
        return None;
    }
    s.push(last_lo as char);
    Some(s)
}

fn decode_ascii_utf16(bytes: &[u8]) -> Option<String> {
    if bytes.is_empty() || !bytes.len().is_multiple_of(2) {
        return None;
    }
    let mut units = Vec::with_capacity(bytes.len() / 2);
    for pair in bytes.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if !(0x0020..=0x007E).contains(&u) {
            return None;
        }
        units.push(u);
    }
    String::from_utf16(&units).ok()
}

fn extract_method_tables(
    payload: &[u8],
    layout: &Layout,
    sections: &[NativeAotSection],
    ptr_bytes: usize,
    rela_ptrs: &BTreeMap<u64, u64>,
) -> Vec<NativeAotMethodTable> {
    let mut candidates: BTreeMap<u64, Option<String>> = BTreeMap::new();

    // 1. Symbols (`__ZTV*`, `*_EEType`, `*MethodTable*`).
    for sym in &layout.symbols {
        if sym.kind != SymbolKind::Import
            && let Some(va) = sym.address
            && va != 0
            && (sym.name.starts_with("__ZTV")
                || sym.name.starts_with("_ZTV")
                || sym.name.contains("EEType")
                || sym.name.contains("MethodTable"))
        {
            let clean = demangle_aot_type_name(&sym.name);
            candidates.insert(va, clean);
        }
    }

    // 2. TypeManagerIndirection (204) & FrozenObject headers (206).
    for sec in sections
        .iter()
        .filter(|s| s.id == 206 && s.size >= ptr_bytes as u64)
    {
        let len = (sec.size as usize).min(256 * 1024);
        if let Some(buf) = read_va_slice(payload, layout, sec.start_va, len)
            && buf.iter().any(|&b| b != 0)
        {
            for off in (0..buf.len().saturating_sub(ptr_bytes)).step_by(ptr_bytes) {
                if let Some(mt) = read_ptr_at(
                    payload,
                    layout,
                    sec.start_va + off as u64,
                    ptr_bytes,
                    rela_ptrs,
                ) && layout.section(mt).is_some_and(|s| !s.executable)
                {
                    candidates.entry(mt).or_insert(None);
                    if candidates.len() >= 512 {
                        break;
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_mts = BTreeSet::new();
    for (va, name) in candidates.into_iter().take(512) {
        if let Some(mt) = validate_method_table_at(payload, layout, va, name, ptr_bytes, rela_ptrs)
            && seen_mts.insert(mt.va)
        {
            out.push(mt);
        }
    }

    // 3. Structural MethodTable scan in data sections when symbols don't yield enough MethodTables.
    if out.len() < 16 {
        for sec in &layout.sections {
            if sec.executable
                || !matches!(
                    sec.name.as_str(),
                    "__const" | "__data" | ".data.rel.ro" | ".rodata" | ".rdata" | ".data"
                )
            {
                continue;
            }
            let scan_len = sec.backed_size().min(256 * 1024);
            for off in (0..scan_len.saturating_sub(32)).step_by(ptr_bytes) {
                let va = sec.address + off as u64;
                if seen_mts.contains(&va) {
                    continue;
                }
                if let Some(mt) =
                    validate_method_table_at(payload, layout, va, None, ptr_bytes, rela_ptrs)
                    && seen_mts.insert(mt.va)
                {
                    out.push(mt);
                    if out.len() >= 256 {
                        break;
                    }
                }
            }
        }
    }

    out
}

fn validate_method_table_at(
    payload: &[u8],
    layout: &Layout,
    va: u64,
    name: Option<String>,
    ptr_bytes: usize,
    rela_ptrs: &BTreeMap<u64, u64>,
) -> Option<NativeAotMethodTable> {
    // CoreCLR NativeAOT MethodTable (EEType) header layout:
    //   +0x00: u16 ComponentSize (or u16 Flags/ComponentSize)
    //   +0x02: u16 Flags / BaseSize upper
    //   +0x04: u32 BaseSize
    //   +0x08: RelatedType (pointer or union, ptr_bytes)
    //   +0x08+ptr_bytes: u16 NumVtableSlots
    //   +0x0A+ptr_bytes: u16 NumInterfaces
    //   +0x0C+ptr_bytes: u32 HashCode
    //   +0x10+ptr_bytes: vtable[NumVtableSlots]
    let min_hdr = 16 + ptr_bytes;
    let hdr = read_va_slice(payload, layout, va, min_hdr)?;
    let component_size = le16(hdr, 0)?;
    let flags = le32(hdr, 0)?;
    let base_size = le32(hdr, 4)?;
    if !(16..=65_536).contains(&base_size) {
        return None;
    }
    let vtable_slots = le16(hdr, 8 + ptr_bytes)?;
    let interface_count = le16(hdr, 10 + ptr_bytes)?;
    if vtable_slots > 256 || interface_count > 128 {
        return None;
    }
    let base_type_va = read_ptr_at(payload, layout, va + 8, ptr_bytes, rela_ptrs);

    let vtable_base = va.saturating_add(min_hdr as u64);
    let mut vtable_targets = Vec::new();
    for slot in 0..usize::from(vtable_slots.min(64)) {
        if let Some(tgt) = read_ptr_at(
            payload,
            layout,
            vtable_base + (slot * ptr_bytes) as u64,
            ptr_bytes,
            rela_ptrs,
        ) && layout.section(tgt).is_some_and(|s| s.executable)
        {
            vtable_targets.push(tgt);
        }
    }
    if name.is_none() && vtable_targets.is_empty() {
        return None;
    }

    Some(NativeAotMethodTable {
        va,
        name,
        component_size,
        flags,
        base_size,
        vtable_slots,
        interface_count,
        base_type_va,
        vtable_targets,
    })
}

fn demangle_aot_type_name(sym: &str) -> Option<String> {
    let s = sym.trim_start_matches('_');
    if let Some(rest) = s.strip_prefix("ZTV") {
        let digits: String = rest.chars().take_while(|c| c.is_ascii_digit()).collect();
        if let Ok(len) = digits.parse::<usize>() {
            let tail = &rest[digits.len()..];
            if tail.len() >= len {
                return Some(tail[..len].replace('_', "."));
            }
        }
    }
    if let Some(stem) = s.strip_suffix("_EEType") {
        return Some(stem.replace('_', "."));
    }
    if s.contains("MethodTable") || s.contains("EEType") {
        return Some(s.to_owned());
    }
    None
}

fn split_native_aot_symbol(sym: &str) -> Option<(String, String)> {
    let s = sym.trim_start_matches('_');
    if s.starts_with("ZTV")
        || s.starts_with("lsda")
        || s.starts_with("__writableData")
        || s.starts_with("Rhp")
        || s.starts_with("OBJC_")
    {
        return None;
    }
    let (cls_raw, mth_raw) = s.split_once("__")?;
    if cls_raw.is_empty() || mth_raw.is_empty() {
        return None;
    }
    let cls = cls_raw
        .strip_prefix("S_P_CoreLib_")
        .map(|r| format!("System.Private.CoreLib.{}", r.replace('_', ".")))
        .unwrap_or_else(|| cls_raw.replace('_', "."));
    Some((cls, mth_raw.to_owned()))
}

fn extract_native_aot_methods(
    layout: &Layout,
    method_tables: &mut [NativeAotMethodTable],
) -> Vec<NativeAotMethod> {
    let mut out = Vec::new();
    let mut seen_vas = BTreeSet::new();

    for sym in &layout.symbols {
        if sym.kind == SymbolKind::Import {
            continue;
        }
        let Some(va) = sym.address.filter(|&a| a != 0) else {
            continue;
        };
        if !layout.section(va).is_some_and(|s| s.executable) {
            continue;
        }
        if let Some((cls, mth)) = split_native_aot_symbol(&sym.name)
            && seen_vas.insert(va)
        {
            let size = layout
                .unwind_ends
                .get(&va)
                .map(|&end| end.saturating_sub(va) as u32)
                .unwrap_or(0);
            out.push(NativeAotMethod {
                name: format!("{cls}.{mth}"),
                class_name: cls,
                method_name: mth,
                native_va: va,
                size,
                source: "symbol".into(),
            });
            if out.len() >= 4096 {
                break;
            }
        }
    }

    // Fallback for stripped NativeAOT binaries: recover vtable slots + `__managedcode` function starts.
    for mt in method_tables.iter() {
        let cls_name = mt
            .name
            .clone()
            .unwrap_or_else(|| format!("MethodTable_0x{:X}", mt.va));
        for (slot_idx, &va) in mt.vtable_targets.iter().enumerate() {
            if seen_vas.insert(va) && out.len() < 4096 {
                let mth_name = format!("vslot_{slot_idx}");
                let size = layout
                    .unwind_ends
                    .get(&va)
                    .map(|&end| end.saturating_sub(va) as u32)
                    .unwrap_or(0);
                out.push(NativeAotMethod {
                    name: format!("{cls_name}.{mth_name}"),
                    class_name: cls_name.clone(),
                    method_name: mth_name,
                    native_va: va,
                    size,
                    source: "vtable".into(),
                });
            }
        }
    }

    if out.is_empty() {
        for &va in &layout.function_starts {
            if layout
                .section(va)
                .is_some_and(|s| s.name == "__managedcode" || s.name == ".managed")
                && seen_vas.insert(va)
                && out.len() < 1024
            {
                let mth_name = format!("sub_{va:X}");
                let size = layout
                    .unwind_ends
                    .get(&va)
                    .map(|&end| end.saturating_sub(va) as u32)
                    .unwrap_or(0);
                out.push(NativeAotMethod {
                    name: format!("ManagedCode.{mth_name}"),
                    class_name: "ManagedCode".into(),
                    method_name: mth_name,
                    native_va: va,
                    size,
                    source: "managedcode_section".into(),
                });
            }
        }
    }

    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, Endian, Section, Symbol};

    #[test]
    fn parses_synthetic_native_aot_and_fails_closed_on_corrupt_input() {
        // Corrupt truncated RTR\0 header -> None, zero panics
        let corrupt = b"RTR\0\x10\x00\x00\x00\x00\x00\x00\x00\xFF\x00\x18\x01";
        let mut layout = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        layout.image_base = Some(0x1_0000_0000);
        layout.sections.push(Section {
            group: "__DATA".into(),
            name: "__modules".into(),
            address: 0x1_0000_2000,
            size: corrupt.len() as u64,
            offset: 0,
            file_size: corrupt.len(),
            executable: false,
            writable: true,
            data: None,
        });
        assert!(parse_native_aot(corrupt, &layout).is_none());

        // Build valid NativeAOT image with __managedcode, RTR\0 (v16.0, 24-byte row), FrozenObject string & MethodTable
        let mut img = vec![0u8; 0x3000];
        // __TEXT.__managedcode at offset 0x0000..0x1000 (VA 0x1_0000_0000)
        img[0x100..0x104].copy_from_slice(&0xD65F_03C0u32.to_le_bytes()); // RET
        // __DATA.__data at offset 0x1000..0x2000 (VA 0x1_0000_1000):
        //   0x1000: MethodTable (base_size=24, vtable_slots=1, vtable[0]=0x1_0000_0100)
        //   0x1100: RTR\0 header (1 row: id=206 FrozenObjectRegion -> 0x1_0000_2000..0x1_0000_2040)
        img[0x1004..0x1008].copy_from_slice(&24u32.to_le_bytes());
        img[0x1010..0x1012].copy_from_slice(&1u16.to_le_bytes()); // 1 vtable slot
        img[0x1018..0x1020].copy_from_slice(&0x1_0000_0100u64.to_le_bytes());

        img[0x1100..0x1104].copy_from_slice(b"RTR\0");
        img[0x1104..0x1106].copy_from_slice(&16u16.to_le_bytes());
        img[0x110C..0x110E].copy_from_slice(&1u16.to_le_bytes()); // 1 section
        img[0x110E] = 24;
        img[0x110F] = 1;
        img[0x1110..0x1114].copy_from_slice(&206u32.to_le_bytes());
        img[0x1114..0x1118].copy_from_slice(&1u32.to_le_bytes());
        img[0x1118..0x1120].copy_from_slice(&0x1_0000_2000u64.to_le_bytes());
        img[0x1120..0x1128].copy_from_slice(&0x1_0000_2040u64.to_le_bytes());

        // __DATA.hydrated (FrozenObjectRegion) at 0x2000 (VA 0x1_0000_2000): [MT*][len=9]["ZEUS_AOT!"]
        img[0x2000..0x2008].copy_from_slice(&0x1_0000_1000u64.to_le_bytes());
        img[0x2008..0x200C].copy_from_slice(&9u32.to_le_bytes());
        for (i, ch) in "ZEUS_AOT!".encode_utf16().enumerate() {
            img[0x200C + i * 2..0x200E + i * 2].copy_from_slice(&ch.to_le_bytes());
        }

        let mut l2 = Layout::new("Mach-O", Architecture::Arm64, Endian::Little, 64);
        l2.image_base = Some(0x1_0000_0000);
        l2.sections.push(Section {
            group: "__TEXT".into(),
            name: "__managedcode".into(),
            address: 0x1_0000_0000,
            size: 0x1000,
            offset: 0,
            file_size: 0x1000,
            executable: true,
            writable: false,
            data: None,
        });
        l2.sections.push(Section {
            group: "__DATA".into(),
            name: "__data".into(),
            address: 0x1_0000_1000,
            size: 0x1000,
            offset: 0x1000,
            file_size: 0x1000,
            executable: false,
            writable: true,
            data: None,
        });
        l2.sections.push(Section {
            group: "__DATA".into(),
            name: "hydrated".into(),
            address: 0x1_0000_2000,
            size: 0x1000,
            offset: 0x2000,
            file_size: 0x1000,
            executable: false,
            writable: true,
            data: None,
        });
        l2.symbols.push(Symbol {
            name: "_Demo_App__Run".into(),
            kind: SymbolKind::Function,
            address: Some(0x1_0000_0100),
            size: 4,
        });
        l2.symbols.push(Symbol {
            name: "_Demo_App_EEType".into(),
            kind: SymbolKind::Data,
            address: Some(0x1_0000_1000),
            size: 32,
        });

        let aot = parse_native_aot(&img, &l2).expect("parse native aot");
        assert_eq!(aot.rtr_header_va, Some(0x1_0000_1100));
        assert_eq!(aot.sections.len(), 1);
        assert_eq!(aot.sections[0].name, "FrozenObjectRegion");
        assert!(aot.frozen_strings.iter().any(|s| s.value == "ZEUS_AOT!"));
        assert!(!aot.method_tables.is_empty());
        assert_eq!(aot.method_tables[0].vtable_targets, vec![0x1_0000_0100]);
        assert!(aot.methods.iter().any(|m| m.name == "Demo.App.Run"));
    }
}
