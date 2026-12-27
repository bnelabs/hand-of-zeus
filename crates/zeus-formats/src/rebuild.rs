#![forbid(unsafe_code)]
//! Pure-Rust Unpacked Binary Rebuilder (ELF64, PE32+ Win64, Mach-O 64-bit).
//!
//! Materializes runtime-decrypted/unpacked memory overlays back into valid on-disk
//! executables with updated OEP, section/segment permissions, reconstructed PE import
//! directory tables (IAT/ILT), PE CheckSum, and Mach-O `LC_CODE_SIGNATURE` digests.

use crate::patch_export::{update_macho_code_signature, update_pe_checksum};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_core::{
    arch::{Architecture, Endian, Layout},
    sha256_hex,
};

fn default_true_opt() -> bool {
    true
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveredImport {
    pub slot_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub thunk_va: Option<u64>,
    pub library: String,
    pub symbol: String,
    pub resolved_va: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RebuildOptions {
    #[serde(default = "default_true_opt")]
    pub relocate_iat: bool,
    #[serde(default = "default_true_opt")]
    pub rebuild_pdata: bool,
    #[serde(default = "default_true_opt")]
    pub rebuild_reloc: bool,
    #[serde(default)]
    pub recovered_functions: Vec<(u64, u64)>,
}

impl Default for RebuildOptions {
    fn default() -> Self {
        Self {
            relocate_iat: true,
            rebuild_pdata: true,
            rebuild_reloc: true,
            recovered_functions: Vec::new(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RebuildReport {
    pub format: String,
    pub oep: u64,
    pub bytes_patched: usize,
    pub section_appended: bool,
    pub imports_rebuilt: usize,
    #[serde(default)]
    pub iat_relocs_rewritten: usize,
    #[serde(default)]
    pub pdata_entries_rebuilt: usize,
    #[serde(default)]
    pub unwind_codes_emitted: usize,
    #[serde(default)]
    pub base_relocs_rebuilt: usize,
    pub checksum_updated: bool,
    pub signature_updated: bool,
    pub sha256: String,
}

pub fn rebuild_unpacked_binary(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
) -> Result<(Vec<u8>, RebuildReport), String> {
    rebuild_unpacked_binary_with_options(
        original,
        layout,
        memory_overlay,
        oep,
        imports,
        &RebuildOptions::default(),
    )
}

pub fn rebuild_unpacked_binary_with_options(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
    options: &RebuildOptions,
) -> Result<(Vec<u8>, RebuildReport), String> {
    let slice_bytes = if layout.slice.is_empty() {
        original
    } else {
        original.get(layout.slice.clone()).unwrap_or(original)
    };
    match layout.format {
        "ELF" if layout.bits == 64 => {
            rebuild_elf64(slice_bytes, layout, memory_overlay, oep, imports, options)
        }
        "PE" if layout.bits == 64 => {
            rebuild_pe64(slice_bytes, layout, memory_overlay, oep, imports, options)
        }
        "PE" if layout.bits == 32 => {
            rebuild_pe32(slice_bytes, layout, memory_overlay, oep, imports, options)
        }
        "Mach-O" if layout.bits == 64 => {
            rebuild_macho64(slice_bytes, layout, memory_overlay, oep, imports, options)
        }
        other => Err(format!(
            "Binary rebuild currently supports 64-bit ELF, PE, and Mach-O (got {other} {}-bit).",
            layout.bits
        )),
    }
}

fn build_got_slot_map(
    imports: &[RecoveredImport],
    got_map: &BTreeMap<u64, String>,
) -> BTreeMap<u64, u64> {
    let mut sym_to_got: BTreeMap<String, u64> = BTreeMap::new();
    for (&slot, sym) in got_map {
        sym_to_got.entry(sym.clone()).or_insert(slot);
        if let Some(stripped) = sym.strip_prefix('_') {
            sym_to_got.entry(stripped.to_string()).or_insert(slot);
        }
    }
    let mut map = BTreeMap::new();
    for imp in imports {
        if imp.slot_va == 0 {
            continue;
        }
        if let Some(tv) = imp.thunk_va
            && tv != 0
            && tv != imp.slot_va
        {
            map.insert(imp.slot_va, tv);
            continue;
        }
        let clean_sym = imp.symbol.strip_prefix('_').unwrap_or(&imp.symbol);
        if let Some(&target_got) = sym_to_got
            .get(&imp.symbol)
            .or_else(|| sym_to_got.get(clean_sym))
            && target_got != imp.slot_va
        {
            map.insert(imp.slot_va, target_got);
        }
    }
    map
}

fn rewrite_x86_64_rip_iat_slots(
    buf: &mut [u8],
    file_off: usize,
    len: usize,
    base_va: u64,
    va_bias: i128,
    slot_map: &BTreeMap<u64, u64>,
) -> usize {
    if slot_map.is_empty() || file_off.checked_add(len).is_none_or(|e| e > buf.len()) {
        return 0;
    }
    let mut rewritten = 0usize;
    let mut i = 0usize;
    while i + 6 <= len {
        let abs = file_off + i;
        let (op_len, disp_rel) = if buf[abs] == 0xFF && matches!(buf[abs + 1], 0x15 | 0x25) {
            (6usize, 2usize)
        } else if i + 7 <= len
            && matches!(buf[abs], 0x48 | 0x4C)
            && matches!(buf[abs + 1], 0x8B | 0x8D)
            && (buf[abs + 2] & 0xC7) == 0x05
        {
            (7usize, 3usize)
        } else {
            i += 1;
            continue;
        };
        if i + op_len > len {
            break;
        }
        let disp_abs = abs + disp_rel;
        let Ok(d_bytes): Result<[u8; 4], _> = buf[disp_abs..disp_abs + 4].try_into() else {
            break;
        };
        let disp32 = i32::from_le_bytes(d_bytes);
        let new_insn_end = base_va.wrapping_add((i + op_len) as u64);
        let old_insn_end = (i128::from(new_insn_end).wrapping_add(va_bias)) as u64;
        let old_target = old_insn_end.wrapping_add(disp32 as i64 as u64);
        if let Some(&new_slot_va) = slot_map.get(&old_target) {
            let new_delta = i128::from(new_slot_va) - i128::from(new_insn_end);
            if let Ok(new_disp) = i32::try_from(new_delta) {
                buf[disp_abs..disp_abs + 4].copy_from_slice(&new_disp.to_le_bytes());
                rewritten += 1;
                i += op_len;
                continue;
            }
        }
        i += 1;
    }
    rewritten
}

fn rewrite_arm64_adrp_got_slots(
    buf: &mut [u8],
    file_off: usize,
    len: usize,
    base_va: u64,
    va_bias: i128,
    slot_map: &BTreeMap<u64, u64>,
) -> usize {
    if slot_map.is_empty() || len < 8 || file_off.checked_add(len).is_none_or(|e| e > buf.len()) {
        return 0;
    }
    let mut rewritten = 0usize;
    let mut i = 0usize;
    while i + 8 <= len {
        let abs = file_off + i;
        let Some(w1) = read_u32(buf, abs, Endian::Little) else {
            break;
        };
        if (w1 & 0x9F00_0000) != 0x9000_0000 {
            i += 4;
            continue;
        }
        let rd = w1 & 0x1F;
        if rd == 31 {
            i += 4;
            continue;
        }
        let immlo = i64::from((w1 >> 29) & 0x3);
        let immhi = i64::from((w1 >> 5) & 0x7_FFFF);
        let imm21 = (immhi << 2) | immlo;
        let sext_pages = (imm21 << 43) >> 43;
        let pc_new = base_va.wrapping_add(i as u64);
        let pc_old = (i128::from(pc_new).wrapping_add(va_bias)) as u64;
        let old_page = (pc_old & !0xFFF).wrapping_add((sext_pages << 12) as u64);

        let mut matched_pair = false;
        for step in 1usize..=4 {
            let j = i + step * 4;
            if j + 4 > len {
                break;
            }
            let Some(w2) = read_u32(buf, file_off + j, Endian::Little) else {
                break;
            };
            let is_ldr64 = (w2 & 0xFFC0_0000) == 0xF940_0000;
            let is_add64 = (w2 & 0xFFC0_0000) == 0x9100_0000;
            if !(is_ldr64 || is_add64) {
                continue;
            }
            let rn = (w2 >> 5) & 0x1F;
            if rn != rd {
                continue;
            }
            let imm12 = u64::from((w2 >> 10) & 0xFFF);
            let page_off = if is_ldr64 { imm12 * 8 } else { imm12 };
            let old_target = old_page.wrapping_add(page_off);
            if let Some(&new_va) = slot_map.get(&old_target) {
                let delta_pages = (i128::from(new_va & !0xFFF) - i128::from(pc_new & !0xFFF)) >> 12;
                if (-1_048_576..=1_048_575).contains(&delta_pages)
                    && (!is_ldr64 || (new_va & 7) == 0)
                {
                    let u21 = (delta_pages as i64 as u64) & 0x1F_FFFF;
                    let new_immlo = ((u21 & 0x3) as u32) << 29;
                    let new_immhi = (((u21 >> 2) & 0x7_FFFF) as u32) << 5;
                    let new_w1 = (w1 & 0x9F00_001F) | new_immlo | new_immhi;

                    let new_page_off = new_va & 0xFFF;
                    let new_imm12 = if is_ldr64 {
                        (new_page_off >> 3) as u32
                    } else {
                        new_page_off as u32
                    };
                    let new_w2 = (w2 & 0xFFC0_03FF) | ((new_imm12 & 0xFFF) << 10);
                    write_u32(buf, abs, new_w1, Endian::Little);
                    write_u32(buf, file_off + j, new_w2, Endian::Little);
                    rewritten += 1;
                    matched_pair = true;
                    i = j + 4;
                    break;
                }
            }
        }
        if !matched_pair {
            i += 4;
        }
    }
    rewritten
}

fn collect_x86_64_e8_targets(code: &[u8], base_va: u64, min_va: u64, max_va: u64) -> Vec<u64> {
    let mut targets = Vec::new();
    let mut i = 0usize;
    while i + 5 <= code.len() {
        if code[i] == 0xE8 {
            if let Ok(b) = code[i + 1..i + 5].try_into() {
                let disp = i32::from_le_bytes(b);
                let target = base_va
                    .wrapping_add((i + 5) as u64)
                    .wrapping_add(disp as i64 as u64);
                if target >= min_va && target < max_va {
                    targets.push(target);
                }
            }
            i += 5;
        } else {
            i += 1;
        }
    }
    targets
}

fn pe_rva_to_file_off(
    buf: &[u8],
    sec_table_off: usize,
    section_count: usize,
    rva: u32,
) -> Option<usize> {
    for i in 0..section_count {
        let sh = sec_table_off + i * 40;
        if sh + 40 > buf.len() {
            break;
        }
        let sec_va = read_u32(buf, sh + 12, Endian::Little)?;
        let sec_vsize = read_u32(buf, sh + 8, Endian::Little).unwrap_or(0);
        let sec_raw_size = read_u32(buf, sh + 16, Endian::Little).unwrap_or(0);
        let sec_raw_ptr = read_u32(buf, sh + 20, Endian::Little)?;
        let span = sec_vsize.max(sec_raw_size);
        if rva >= sec_va && rva < sec_va.saturating_add(span) {
            let delta = (rva - sec_va) as usize;
            if delta < sec_raw_size as usize {
                return Some(sec_raw_ptr as usize + delta);
            }
        }
    }
    None
}

fn read_u16(buf: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let b: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(b),
        Endian::Big => u16::from_be_bytes(b),
    })
}

fn read_u32(buf: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let b: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(b),
        Endian::Big => u32::from_be_bytes(b),
    })
}

fn read_u64(buf: &[u8], off: usize, endian: Endian) -> Option<u64> {
    let b: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u64::from_le_bytes(b),
        Endian::Big => u64::from_be_bytes(b),
    })
}

fn write_u16(buf: &mut [u8], off: usize, val: u16, endian: Endian) {
    if let Some(slot) = buf.get_mut(off..off + 2) {
        let bytes = match endian {
            Endian::Little => val.to_le_bytes(),
            Endian::Big => val.to_be_bytes(),
        };
        slot.copy_from_slice(&bytes);
    }
}

fn write_u32(buf: &mut [u8], off: usize, val: u32, endian: Endian) {
    if let Some(slot) = buf.get_mut(off..off + 4) {
        let bytes = match endian {
            Endian::Little => val.to_le_bytes(),
            Endian::Big => val.to_be_bytes(),
        };
        slot.copy_from_slice(&bytes);
    }
}

fn write_u64(buf: &mut [u8], off: usize, val: u64, endian: Endian) {
    if let Some(slot) = buf.get_mut(off..off + 8) {
        let bytes = match endian {
            Endian::Little => val.to_le_bytes(),
            Endian::Big => val.to_be_bytes(),
        };
        slot.copy_from_slice(&bytes);
    }
}

fn patch_overlay_into_sections(
    out: &mut [u8],
    layout: &Layout,
    overlay: &BTreeMap<u64, u8>,
) -> (usize, BTreeMap<u64, u8>) {
    let mut patched = 0usize;
    let mut unmapped = BTreeMap::new();
    for (&va, &byte) in overlay {
        if let Some(sec) = layout
            .sections
            .iter()
            .find(|s| s.data.is_none() && s.contains_file_address(va))
        {
            let file_off = sec.offset + (va - sec.address) as usize;
            if file_off < out.len() {
                if out[file_off] != byte {
                    out[file_off] = byte;
                }
                patched += 1;
                continue;
            }
        }
        unmapped.insert(va, byte);
    }
    (patched, unmapped)
}

/// Split unmapped overlay writes into contiguous clusters (`gap <= 64 KiB`) and pick the
/// unpack payload cluster containing `oep` (or the largest non-stack cluster within 8 MiB),
/// so stack/scratch writes near `0x7FFF_...` do not inflate `span` past the 8 MiB safety cap.
fn select_unpack_cluster(
    unmapped: &BTreeMap<u64, u8>,
    oep: u64,
) -> Option<(u64, u64, BTreeMap<u64, u8>)> {
    const MAX_GAP: u64 = 0x1_0000;
    const MAX_SPAN: usize = 8 * 1024 * 1024;
    let mut clusters: Vec<(u64, u64, usize)> = Vec::new();
    for &va in unmapped.keys() {
        match clusters.last_mut() {
            Some((_start, end, count)) if va.saturating_sub(*end) <= MAX_GAP => {
                *end = va;
                *count += 1;
            }
            _ => clusters.push((va, va, 1)),
        }
    }
    let chosen = clusters
        .iter()
        .copied()
        .find(|&(start, end, _)| {
            oep >= (start & !0xFFF)
                && oep <= end
                && (end.saturating_sub(start).saturating_add(1) as usize) <= MAX_SPAN
        })
        .or_else(|| {
            clusters
                .iter()
                .copied()
                .filter(|&(start, end, _)| {
                    start < 0x7000_0000_0000
                        && (end.saturating_sub(start).saturating_add(1) as usize) <= MAX_SPAN
                })
                .max_by_key(|&(_, _, count)| count)
        })
        .or_else(|| {
            clusters
                .into_iter()
                .filter(|&(start, end, _)| {
                    (end.saturating_sub(start).saturating_add(1) as usize) <= MAX_SPAN
                })
                .max_by_key(|&(_, _, count)| count)
        })?;
    let mut slice = BTreeMap::new();
    for (&va, &byte) in unmapped.range(chosen.0..=chosen.1) {
        slice.insert(va, byte);
    }
    Some((chosen.0, chosen.1, slice))
}

// ============================================================================
// ELF64 Rebuilder
// ============================================================================

fn rebuild_elf64(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
    options: &RebuildOptions,
) -> Result<(Vec<u8>, RebuildReport), String> {
    if original.len() < 64 || !original.starts_with(b"\x7fELF") || original[4] != 2 {
        return Err("Invalid 64-bit ELF header.".into());
    }
    let endian = layout.endian;
    let mut out = original.to_vec();

    // Patch bytes falling into existing PT_LOAD file-backed ranges first, then section map
    let e_phoff = read_u64(&out, 32, endian).ok_or("Missing e_phoff")? as usize;
    let e_phentsize = read_u16(&out, 54, endian).unwrap_or(56) as usize;
    let e_phnum = read_u16(&out, 56, endian).unwrap_or(0) as usize;

    let mut pt_loads = Vec::new();
    for idx in 0..e_phnum {
        let off = e_phoff + idx * e_phentsize;
        if off + 56 > out.len() {
            break;
        }
        let p_type = read_u32(&out, off, endian).unwrap_or(0);
        if p_type == 1 {
            let p_flags = read_u32(&out, off + 4, endian).unwrap_or(0);
            let p_offset = read_u64(&out, off + 8, endian).unwrap_or(0);
            let p_vaddr = read_u64(&out, off + 16, endian).unwrap_or(0);
            let p_filesz = read_u64(&out, off + 32, endian).unwrap_or(0);
            let p_memsz = read_u64(&out, off + 40, endian).unwrap_or(0);
            pt_loads.push((idx, off, p_flags, p_offset, p_vaddr, p_filesz, p_memsz));
        }
    }

    let mut bytes_patched = 0usize;
    let mut unmapped = BTreeMap::new();
    for (&va, &byte) in memory_overlay {
        let mut applied = false;
        for &(_, _, _, p_off, p_vaddr, p_filesz, _) in &pt_loads {
            if va >= p_vaddr && va < p_vaddr.saturating_add(p_filesz) {
                let foff = p_off as usize + (va - p_vaddr) as usize;
                if foff < out.len() {
                    out[foff] = byte;
                    bytes_patched += 1;
                    applied = true;
                    break;
                }
            }
        }
        if !applied
            && let Some(sec) = layout
                .sections
                .iter()
                .find(|s| s.data.is_none() && s.contains_file_address(va))
        {
            let foff = sec.offset + (va - sec.address) as usize;
            if foff < out.len() {
                out[foff] = byte;
                bytes_patched += 1;
                applied = true;
            }
        }
        if !applied {
            unmapped.insert(va, byte);
        }
    }

    // Ensure OEP segment has PF_R | PF_X (5)
    let mut oep_in_pt_load = false;
    for &(_, ph_off, p_flags, _, p_vaddr, p_filesz, _) in &pt_loads {
        if oep >= p_vaddr && oep < p_vaddr.saturating_add(p_filesz) {
            write_u32(&mut out, ph_off + 4, p_flags | 5, endian);
            oep_in_pt_load = true;
        }
    }

    // If unmapped bytes exist (e.g. heap/anon unpacked code) or OEP isn't file-backed in PT_LOAD,
    // append a clean page-aligned PT_LOAD and relocate the phdr table to EOF.
    let mut section_appended = false;
    let mut unpack_region: Option<(usize, usize, u64, i128)> = None;
    let needs_extra_load = !unmapped.is_empty() || !oep_in_pt_load;
    if needs_extra_load
        && let Some((min_va, max_va, unpack_bytes)) = select_unpack_cluster(&unmapped, oep)
    {
        let span = max_va.saturating_sub(min_va).saturating_add(1);
        if span <= 8 * 1024 * 1024 {
            let page_va = min_va & !0xFFF;
            let page_off = out.len().next_multiple_of(0x1000);
            let va_delta = (min_va - page_va) as usize;
            let payload_len = (va_delta + span as usize).next_multiple_of(0x1000);
            out.resize(page_off + payload_len, 0);
            for (&va, &byte) in &unpack_bytes {
                let off = page_off + (va - page_va) as usize;
                if off < out.len() {
                    out[off] = byte;
                    bytes_patched += 1;
                }
            }
            unpack_region = Some((page_off, payload_len, page_va, 0));

            // Relocate program headers to EOF + append 1 PT_LOAD
            let new_phoff = out.len().next_multiple_of(8);
            out.resize(new_phoff, 0);
            let orig_ph_end = e_phoff + e_phnum * e_phentsize;
            if orig_ph_end <= original.len() && e_phentsize >= 56 {
                let old_phdrs = out[e_phoff..orig_ph_end].to_vec();
                out.extend_from_slice(&old_phdrs);
                let new_ph_off = out.len();
                out.resize(new_ph_off + e_phentsize, 0);
                write_u32(&mut out, new_ph_off, 1, endian); // PT_LOAD
                write_u32(&mut out, new_ph_off + 4, 7, endian); // PF_R | PF_W | PF_X
                write_u64(&mut out, new_ph_off + 8, page_off as u64, endian);
                write_u64(&mut out, new_ph_off + 16, page_va, endian);
                write_u64(&mut out, new_ph_off + 24, page_va, endian);
                write_u64(&mut out, new_ph_off + 32, payload_len as u64, endian);
                write_u64(&mut out, new_ph_off + 40, payload_len as u64, endian);
                write_u64(&mut out, new_ph_off + 48, 0x1000, endian);

                write_u64(&mut out, 32, new_phoff as u64, endian);
                write_u16(&mut out, 56, (e_phnum + 1) as u16, endian);
                section_appended = true;
            }
        }
    }

    // Optional GOT / IAT relocation rewriting inside unpacked & OEP executable PT_LOAD regions
    let mut iat_relocs_rewritten = 0usize;
    if options.relocate_iat {
        let slot_map = build_got_slot_map(imports, &layout.elf_got_imports);
        if !slot_map.is_empty() {
            let rewrite_span =
                |buf: &mut [u8], foff: usize, len: usize, va: u64, bias: i128| match layout
                    .architecture
                {
                    Architecture::X86_64 => {
                        rewrite_x86_64_rip_iat_slots(buf, foff, len, va, bias, &slot_map)
                    }
                    Architecture::Arm64 => {
                        rewrite_arm64_adrp_got_slots(buf, foff, len, va, bias, &slot_map)
                    }
                    _ => 0,
                };
            if let Some((foff, len, va, bias)) = unpack_region {
                iat_relocs_rewritten += rewrite_span(&mut out, foff, len, va, bias);
            }
            for &(_, _, _, p_off, p_vaddr, p_filesz, _) in &pt_loads {
                if p_filesz > 0 && oep >= p_vaddr && oep < p_vaddr.saturating_add(p_filesz) {
                    iat_relocs_rewritten +=
                        rewrite_span(&mut out, p_off as usize, p_filesz as usize, p_vaddr, 0);
                }
            }
        }
    }

    // Update ELF64 section flags (`SHF_EXECINSTR` = 0x4) for any SHT_PROGBITS section containing `oep`
    let e_shoff = read_u64(&out, 40, endian).unwrap_or(0) as usize;
    let e_shentsize = read_u16(&out, 58, endian).unwrap_or(0) as usize;
    let e_shnum = read_u16(&out, 60, endian).unwrap_or(0) as usize;
    if e_shoff > 0 && e_shentsize >= 64 {
        for idx in 0..e_shnum {
            let Some(sh_off) = e_shoff.checked_add(idx * e_shentsize) else {
                break;
            };
            if sh_off + 64 > out.len() {
                break;
            }
            let sh_type = read_u32(&out, sh_off + 4, endian).unwrap_or(0);
            let sh_flags = read_u64(&out, sh_off + 8, endian).unwrap_or(0);
            let sh_addr = read_u64(&out, sh_off + 16, endian).unwrap_or(0);
            let sh_size = read_u64(&out, sh_off + 32, endian).unwrap_or(0);
            if sh_type == 1 && oep >= sh_addr && oep < sh_addr.saturating_add(sh_size) {
                write_u64(&mut out, sh_off + 8, sh_flags | 0x4, endian);
            }
        }
    }

    // Update ELF64 e_entry
    write_u64(&mut out, 24, oep, endian);

    let sha256 = sha256_hex(&out);
    Ok((
        out,
        RebuildReport {
            format: "ELF64".into(),
            oep,
            bytes_patched,
            section_appended,
            imports_rebuilt: imports.len(),
            iat_relocs_rewritten,
            pdata_entries_rebuilt: 0,
            unwind_codes_emitted: 0,
            base_relocs_rebuilt: 0,
            checksum_updated: false,
            signature_updated: false,
            sha256,
        },
    ))
}

// ============================================================================
// PE32+ (Win64) Rebuilder with IAT / Import Directory / UNWIND_INFO / .reloc2
// ============================================================================

/// Decode common Win64 function prologues (`push reg`, `sub rsp, imm`, `mov rbp, rsp`)
/// into spec-compliant 4-byte aligned `UNWIND_INFO` + descending-offset `UNWIND_CODE` slots.
fn build_x64_unwind_info(code: &[u8]) -> (Vec<u8>, usize) {
    let limit = code.len().min(48);
    let mut off = 0usize;
    let mut entries: Vec<(u8, u8, Vec<u16>)> = Vec::new();
    let mut frame_reg: u8 = 0;

    while off < limit {
        let b0 = code[off];
        if (0x50..=0x57).contains(&b0) {
            // push r64 (1 byte) -> UWOP_PUSH_NONVOL (0), info = b0 - 0x50
            off += 1;
            entries.push((off as u8, ((b0 - 0x50) << 4), Vec::new()));
        } else if b0 == 0x41 && off + 1 < limit && (0x50..=0x57).contains(&code[off + 1]) {
            // push r8..r15 (2 bytes) -> UWOP_PUSH_NONVOL (0), info = 8 + (b1 - 0x50)
            let reg = 8 + (code[off + 1] - 0x50);
            off += 2;
            entries.push((off as u8, (reg << 4), Vec::new()));
        } else if b0 == 0x48 && off + 4 <= limit && code[off + 1] == 0x83 && code[off + 2] == 0xEC {
            // sub rsp, imm8
            let imm = u32::from(code[off + 3]);
            off += 4;
            if imm >= 8 && imm % 8 == 0 {
                if imm <= 128 {
                    let info = ((imm / 8) - 1) as u8;
                    entries.push((off as u8, (info << 4) | 2, Vec::new())); // UWOP_ALLOC_SMALL
                } else {
                    entries.push((off as u8, 1, vec![(imm / 8) as u16])); // UWOP_ALLOC_LARGE
                }
            }
        } else if b0 == 0x48 && off + 7 <= limit && code[off + 1] == 0x81 && code[off + 2] == 0xEC {
            // sub rsp, imm32
            let imm = u32::from_le_bytes(code[off + 3..off + 7].try_into().unwrap_or([0; 4]));
            off += 7;
            if imm >= 8 && imm % 8 == 0 {
                let slots = imm / 8;
                if slots <= 0xFFFF {
                    entries.push((off as u8, 1, vec![slots as u16]));
                } else {
                    entries.push((
                        off as u8,
                        (1 << 4) | 1,
                        vec![(imm & 0xFFFF) as u16, (imm >> 16) as u16],
                    ));
                }
            }
        } else if b0 == 0x48
            && off + 3 <= limit
            && ((code[off + 1] == 0x89 && code[off + 2] == 0xE5)
                || (code[off + 1] == 0x8B && code[off + 2] == 0xEC))
        {
            // mov rbp, rsp
            off += 3;
            frame_reg = 5;
            entries.push((off as u8, 3, Vec::new())); // UWOP_SET_FPREG
        } else {
            break;
        }
    }

    let logical_ops = entries.len();
    let prolog_size = off as u8;
    entries.sort_by_key(|a| std::cmp::Reverse(a.0));
    let mut raw_slots: Vec<u16> = Vec::new();
    for (code_off, op_info, extra) in entries {
        let primary = u16::from(code_off) | (u16::from(op_info) << 8);
        raw_slots.push(primary);
        raw_slots.extend_from_slice(&extra);
    }
    let count_of_codes = raw_slots.len() as u8;
    if !raw_slots.len().is_multiple_of(2) {
        raw_slots.push(0);
    }
    let mut out = Vec::with_capacity(4 + raw_slots.len() * 2);
    out.push(0x01); // Version=1, Flags=0
    out.push(prolog_size);
    out.push(count_of_codes);
    out.push(frame_reg);
    for slot in raw_slots {
        out.extend_from_slice(&slot.to_le_bytes());
    }
    (out, logical_ops)
}

fn rewrite_x86_32_abs_iat_slots(
    buf: &mut [u8],
    file_off: usize,
    len: usize,
    slot_map: &BTreeMap<u64, u64>,
) -> usize {
    if slot_map.is_empty() || file_off.checked_add(len).is_none_or(|e| e > buf.len()) {
        return 0;
    }
    let mut rewritten = 0usize;
    let mut i = 0usize;
    while i + 5 <= len {
        let abs = file_off + i;
        let (op_len, imm_rel) =
            if i + 6 <= len && buf[abs] == 0xFF && matches!(buf[abs + 1], 0x15 | 0x25) {
                (6usize, 2usize)
            } else if buf[abs] == 0xA1 {
                (5usize, 1usize)
            } else {
                i += 1;
                continue;
            };
        let imm_abs = abs + imm_rel;
        let Ok(d_bytes): Result<[u8; 4], _> = buf[imm_abs..imm_abs + 4].try_into() else {
            break;
        };
        let old_slot = u64::from(u32::from_le_bytes(d_bytes));
        if let Some(&new_slot_va) = slot_map.get(&old_slot)
            && let Ok(new_u32) = u32::try_from(new_slot_va)
        {
            buf[imm_abs..imm_abs + 4].copy_from_slice(&new_u32.to_le_bytes());
            rewritten += 1;
            i += op_len;
            continue;
        }
        i += 1;
    }
    rewritten
}

fn materialize_pe_virtual_sections(
    out: &mut Vec<u8>,
    original: &[u8],
    sec_table_off: usize,
    section_count: usize,
    image_base: u64,
    file_align: usize,
    memory_overlay: &BTreeMap<u64, u8>,
) -> (usize, Vec<std::ops::Range<u64>>) {
    let mut materialized_bytes_patched = 0usize;
    let mut materialized_ranges: Vec<std::ops::Range<u64>> = Vec::new();
    for i in 0..section_count {
        let sh = sec_table_off + i * 40;
        if sh + 40 > out.len() {
            break;
        }
        let vsize = u64::from(read_u32(out, sh + 8, Endian::Little).unwrap_or(0));
        let rva = u64::from(read_u32(out, sh + 12, Endian::Little).unwrap_or(0));
        let raw_size = u64::from(read_u32(out, sh + 16, Endian::Little).unwrap_or(0));
        let raw_ptr = u64::from(read_u32(out, sh + 20, Endian::Little).unwrap_or(0));
        if vsize <= raw_size {
            continue;
        }
        let Some(sec_va) = image_base.checked_add(rva) else {
            continue;
        };
        let Some(sec_end) = sec_va.checked_add(vsize) else {
            continue;
        };
        if !memory_overlay
            .range(sec_va..sec_end)
            .any(|(&va, _)| va - sec_va >= raw_size)
        {
            continue;
        }
        let new_raw_off = out.len().next_multiple_of(file_align);
        let new_raw_size = (vsize as usize).next_multiple_of(file_align);
        out.resize(new_raw_off + new_raw_size, 0);
        if raw_size > 0
            && let Ok(rp) = usize::try_from(raw_ptr)
            && let Ok(rs) = usize::try_from(raw_size)
            && let Some(src_slice) = original.get(rp..rp + rs)
        {
            out[new_raw_off..new_raw_off + rs].copy_from_slice(src_slice);
        }
        for (&va, &byte) in memory_overlay.range(sec_va..sec_end) {
            let off = new_raw_off + (va - sec_va) as usize;
            if off < out.len() {
                out[off] = byte;
                materialized_bytes_patched += 1;
            }
        }
        write_u32(out, sh + 16, new_raw_size as u32, Endian::Little);
        write_u32(out, sh + 20, new_raw_off as u32, Endian::Little);
        materialized_ranges.push(sec_va..sec_end);
    }
    (materialized_bytes_patched, materialized_ranges)
}

#[allow(clippy::too_many_arguments)]
fn expand_pe_headers_if_needed(
    out: &mut Vec<u8>,
    pe_off: usize,
    opt_off: usize,
    data_dir_off: usize,
    sec_table_off: usize,
    cur_sec_count: usize,
    extra_needed: usize,
    file_align: usize,
    size_of_headers: &mut usize,
) {
    if extra_needed == 0 {
        return;
    }
    let needed = sec_table_off + (cur_sec_count + extra_needed) * 40;
    if needed <= *size_of_headers {
        return;
    }
    let mut min_rva = u32::MAX;
    for i in 0..cur_sec_count {
        let sh = sec_table_off + i * 40;
        if sh + 40 > out.len() {
            break;
        }
        let rva = read_u32(out, sh + 12, Endian::Little).unwrap_or(0);
        if rva > 0 {
            min_rva = min_rva.min(rva);
        }
    }
    let mut new_soh = needed.next_multiple_of(file_align);
    if min_rva != u32::MAX && new_soh > min_rva as usize {
        // Fit as many extra headers as possible without overlapping the first section RVA.
        let capped = (min_rva as usize) / file_align * file_align;
        if capped <= *size_of_headers {
            return;
        }
        new_soh = capped;
    }
    let old_soh = *size_of_headers;
    if new_soh <= old_soh || old_soh > out.len() {
        return;
    }
    let shift = new_soh - old_soh;
    out.splice(old_soh..old_soh, std::iter::repeat_n(0u8, shift));
    write_u32(out, opt_off + 60, new_soh as u32, Endian::Little);
    let old_soh_u32 = old_soh as u32;
    let shift_u32 = shift as u32;
    for i in 0..cur_sec_count {
        let sh = sec_table_off + i * 40;
        if sh + 40 > out.len() {
            break;
        }
        for ptr_off in [20usize, 24, 28] {
            if let Some(v) = read_u32(out, sh + ptr_off, Endian::Little)
                && v >= old_soh_u32
            {
                write_u32(
                    out,
                    sh + ptr_off,
                    v.saturating_add(shift_u32),
                    Endian::Little,
                );
            }
        }
    }
    if let Some(sym_ptr) = read_u32(out, pe_off + 8, Endian::Little)
        && sym_ptr >= old_soh_u32
    {
        write_u32(
            out,
            pe_off + 8,
            sym_ptr.saturating_add(shift_u32),
            Endian::Little,
        );
    }
    let num_dirs = read_u32(out, data_dir_off - 4, Endian::Little).unwrap_or(0);
    if num_dirs >= 5 && data_dir_off + 40 <= out.len() {
        // Clear Authenticode DataDirectory[4] (file offset invalidated by unpacking/expansion).
        write_u32(out, data_dir_off + 32, 0, Endian::Little);
        write_u32(out, data_dir_off + 36, 0, Endian::Little);
    }
    *size_of_headers = new_soh;
}

/// Build contiguous `.idata2` (descriptors + contiguous IAT block + ILT tables + strings/IBNs).
/// Returns `(idata_bytes, desc_table_size, iat_block_off, iat_block_len, imports_rebuilt, slot_map)`.
fn build_pe_idata2(
    idata_rva: u32,
    image_base: u64,
    imports: &[RecoveredImport],
    is_pe64: bool,
) -> (Vec<u8>, u32, u32, u32, usize, BTreeMap<u64, u64>) {
    type ImportAliasList = Vec<(u64, Option<u64>)>;
    let entry_sz = if is_pe64 { 8usize } else { 4usize };
    let mut by_dll: BTreeMap<String, BTreeMap<String, ImportAliasList>> = BTreeMap::new();
    let mut dll_display: BTreeMap<String, String> = BTreeMap::new();
    for imp in imports {
        let key = imp.library.to_ascii_lowercase();
        dll_display
            .entry(key.clone())
            .or_insert_with(|| imp.library.clone());
        by_dll
            .entry(key)
            .or_default()
            .entry(imp.symbol.clone())
            .or_default()
            .push((imp.slot_va, imp.thunk_va));
    }

    let desc_count = by_dll.len();
    let desc_table_size = (desc_count + 1) * 20;
    let mut idata = vec![0u8; desc_table_size];
    // Align contiguous IAT block to entry_sz (8 or 4).
    while !idata.len().is_multiple_of(entry_sz) {
        idata.push(0);
    }
    let iat_block_off = idata.len();
    let mut dll_iat_offs: Vec<usize> = Vec::with_capacity(desc_count);
    for items in by_dll.values() {
        dll_iat_offs.push(idata.len());
        idata.resize(idata.len() + (items.len() + 1) * entry_sz, 0);
    }
    let iat_block_len = idata.len() - iat_block_off;

    let mut dll_ilt_offs: Vec<usize> = Vec::with_capacity(desc_count);
    for items in by_dll.values() {
        dll_ilt_offs.push(idata.len());
        idata.resize(idata.len() + (items.len() + 1) * entry_sz, 0);
    }

    let mut imports_rebuilt = 0usize;
    let mut old_slot_to_new_iat: BTreeMap<u64, u64> = BTreeMap::new();
    for (dll_idx, (dll_key, sym_map)) in by_dll.iter().enumerate() {
        let desc_off = dll_idx * 20;
        let iat_off = dll_iat_offs[dll_idx];
        let ilt_off = dll_ilt_offs[dll_idx];
        let iat_rva = idata_rva + iat_off as u32;
        let ilt_rva = idata_rva + ilt_off as u32;

        let dll_name = dll_display[dll_key].as_str();
        let dll_name_rva = idata_rva + idata.len() as u32;
        idata.extend_from_slice(dll_name.as_bytes());
        idata.push(0);
        if !idata.len().is_multiple_of(2) {
            idata.push(0);
        }

        for (j, (sym, aliases)) in sym_map.iter().enumerate() {
            let thunk_val: u64 = if let Some(ord_str) = sym.strip_prefix("Ordinal_")
                && let Ok(ord) = ord_str.parse::<u16>()
            {
                if is_pe64 {
                    (1u64 << 63) | u64::from(ord)
                } else {
                    0x8000_0000u64 | u64::from(ord)
                }
            } else {
                let ibn_rva = idata_rva + idata.len() as u32;
                idata.extend_from_slice(&0u16.to_le_bytes()); // Hint
                idata.extend_from_slice(sym.as_bytes());
                idata.push(0);
                if !idata.len().is_multiple_of(2) {
                    idata.push(0);
                }
                u64::from(ibn_rva)
            };
            if is_pe64 {
                write_u64(&mut idata, ilt_off + j * 8, thunk_val, Endian::Little);
                write_u64(&mut idata, iat_off + j * 8, thunk_val, Endian::Little);
            } else {
                write_u32(
                    &mut idata,
                    ilt_off + j * 4,
                    thunk_val as u32,
                    Endian::Little,
                );
                write_u32(
                    &mut idata,
                    iat_off + j * 4,
                    thunk_val as u32,
                    Endian::Little,
                );
            }
            let new_iat_va = image_base
                .saturating_add(u64::from(iat_rva))
                .saturating_add((j * entry_sz) as u64);
            for &(slot_va, thunk_va) in aliases {
                if slot_va != 0 {
                    old_slot_to_new_iat.insert(slot_va, new_iat_va);
                }
                if let Some(tv) = thunk_va
                    && tv != 0
                {
                    old_slot_to_new_iat.insert(tv, new_iat_va);
                }
            }
            imports_rebuilt += 1;
        }
        write_u32(&mut idata, desc_off, ilt_rva, Endian::Little);
        write_u32(&mut idata, desc_off + 12, dll_name_rva, Endian::Little);
        write_u32(&mut idata, desc_off + 16, iat_rva, Endian::Little);
    }
    (
        idata,
        desc_table_size as u32,
        iat_block_off as u32,
        iat_block_len as u32,
        imports_rebuilt,
        old_slot_to_new_iat,
    )
}

fn rebuild_pe64(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
    options: &RebuildOptions,
) -> Result<(Vec<u8>, RebuildReport), String> {
    if original.len() < 0x100 || !original.starts_with(b"MZ") {
        return Err("Invalid PE header.".into());
    }
    let pe_off = read_u32(original, 0x3c, Endian::Little).ok_or("Missing PE offset")? as usize;
    if original.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("Invalid PE signature.".into());
    }
    let opt_off = pe_off + 24;
    if read_u16(original, opt_off, Endian::Little) != Some(0x20b) {
        return Err("Expected PE32+ (64-bit) optional header.".into());
    }

    let image_base = layout
        .image_base
        .or_else(|| read_u64(original, opt_off + 24, Endian::Little))
        .ok_or("Missing PE ImageBase")?;
    let section_count = read_u16(original, pe_off + 6, Endian::Little).unwrap_or(0) as usize;
    let opt_size = read_u16(original, pe_off + 20, Endian::Little).unwrap_or(0) as usize;
    let sec_align = read_u32(original, opt_off + 32, Endian::Little)
        .unwrap_or(0x1000)
        .max(0x1000) as usize;
    let file_align = read_u32(original, opt_off + 36, Endian::Little)
        .unwrap_or(0x200)
        .max(0x200) as usize;
    let mut size_of_headers =
        read_u32(original, opt_off + 60, Endian::Little).unwrap_or(0x400) as usize;
    let sec_table_off = opt_off + opt_size;

    let mut out = original.to_vec();
    let (materialized_bytes_patched, materialized_ranges) = materialize_pe_virtual_sections(
        &mut out,
        original,
        sec_table_off,
        section_count,
        image_base,
        file_align,
        memory_overlay,
    );

    let remaining_overlay;
    let patch_overlay = if materialized_ranges.is_empty() {
        memory_overlay
    } else {
        remaining_overlay = memory_overlay
            .iter()
            .filter(|&(&va, _)| !materialized_ranges.iter().any(|r| r.contains(&va)))
            .map(|(&va, &b)| (va, b))
            .collect::<BTreeMap<u64, u8>>();
        &remaining_overlay
    };
    let (mut bytes_patched, unmapped) =
        patch_overlay_into_sections(&mut out, layout, patch_overlay);
    bytes_patched += materialized_bytes_patched;

    // Upgrade characteristics on section containing OEP to RX
    let oep_rva = oep
        .checked_sub(image_base)
        .ok_or("OEP is below PE ImageBase")?;
    let mut max_end_rva = 0u64;
    for i in 0..section_count {
        let sh = sec_table_off + i * 40;
        if sh + 40 > out.len() {
            break;
        }
        let vsize = u64::from(read_u32(&out, sh + 8, Endian::Little).unwrap_or(0));
        let rva = u64::from(read_u32(&out, sh + 12, Endian::Little).unwrap_or(0));
        let raw_size = u64::from(read_u32(&out, sh + 16, Endian::Little).unwrap_or(0));
        let span = vsize.max(raw_size);
        max_end_rva = max_end_rva.max(rva + span);
        if oep_rva >= rva && oep_rva < rva + span {
            let chars = read_u32(&out, sh + 36, Endian::Little).unwrap_or(0);
            write_u32(&mut out, sh + 36, chars | 0x6000_0020, Endian::Little);
        }
    }

    let mut section_appended = false;
    let mut next_rva = (max_end_rva as usize).next_multiple_of(sec_align);
    let mut cur_sec_count = section_count;
    let mut final_oep_rva = oep_rva;
    let mut unpack_region: Option<(usize, usize, u64, i128, usize, usize)> = None;
    let unpack_cluster = select_unpack_cluster(&unmapped, oep);
    let extra_needed = usize::from(unpack_cluster.is_some())
        + usize::from(!imports.is_empty())
        + usize::from(options.rebuild_pdata)
        + usize::from(options.rebuild_reloc);
    expand_pe_headers_if_needed(
        &mut out,
        pe_off,
        opt_off,
        opt_off + 112,
        sec_table_off,
        cur_sec_count,
        extra_needed,
        file_align,
        &mut size_of_headers,
    );

    // Append `.unpack` section if there are unmapped overlay bytes (e.g. VirtualAlloc buffer)
    if let Some((min_va, max_va, unpack_bytes)) = unpack_cluster {
        let span = max_va.saturating_sub(min_va).saturating_add(1) as usize;
        if span <= 8 * 1024 * 1024 && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers {
            let page_va = min_va & !0xFFF;
            let rva = page_va.saturating_sub(image_base);
            let target_rva = if (rva as usize) >= next_rva && rva < (next_rva as u64) + 0x1000_0000
            {
                (rva as usize).next_multiple_of(sec_align)
            } else {
                next_rva
            };
            let raw_off = out.len().next_multiple_of(file_align);
            let payload_len = ((min_va - page_va) as usize + span).next_multiple_of(file_align);
            out.resize(raw_off + payload_len, 0);
            for (&va, &byte) in &unpack_bytes {
                let off = raw_off + (va - page_va) as usize;
                if off < out.len() {
                    out[off] = byte;
                    bytes_patched += 1;
                }
            }
            if oep >= page_va && oep <= max_va {
                final_oep_rva = (target_rva as u64) + (oep - page_va);
            }
            let unpack_base_va = image_base.saturating_add(target_rva as u64);
            let va_bias = i128::from(page_va) - i128::from(unpack_base_va);
            unpack_region = Some((
                raw_off,
                payload_len,
                unpack_base_va,
                va_bias,
                target_rva,
                ((min_va - page_va) as usize + span),
            ));
            let sh = sec_table_off + cur_sec_count * 40;
            out[sh..sh + 8].copy_from_slice(b".unpack\0");
            write_u32(&mut out, sh + 8, payload_len as u32, Endian::Little);
            write_u32(&mut out, sh + 12, target_rva as u32, Endian::Little);
            write_u32(&mut out, sh + 16, payload_len as u32, Endian::Little);
            write_u32(&mut out, sh + 20, raw_off as u32, Endian::Little);
            write_u32(&mut out, sh + 36, 0xE000_0020, Endian::Little); // RWX code
            cur_sec_count += 1;
            next_rva = target_rva + payload_len.next_multiple_of(sec_align);
            section_appended = true;
        }
    }

    // Reconstruct PE Import Directory (`.idata2`) if `imports` non-empty and header has room
    let mut imports_rebuilt = 0usize;
    let mut old_slot_to_new_iat: BTreeMap<u64, u64> = BTreeMap::new();
    if !imports.is_empty() && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers {
        let idata_rva = next_rva as u32;
        let (idata, desc_table_size, iat_block_off, iat_block_len, built, slot_map) =
            build_pe_idata2(idata_rva, image_base, imports, true);
        imports_rebuilt = built;
        old_slot_to_new_iat = slot_map;

        let vsize = idata.len() as u32;
        let raw_off = out.len().next_multiple_of(file_align);
        let raw_size = idata.len().next_multiple_of(file_align);
        out.resize(raw_off, 0);
        out.extend_from_slice(&idata);
        out.resize(raw_off + raw_size, 0);

        let sh = sec_table_off + cur_sec_count * 40;
        out[sh..sh + 8].copy_from_slice(b".idata2\0");
        write_u32(&mut out, sh + 8, vsize, Endian::Little);
        write_u32(&mut out, sh + 12, idata_rva, Endian::Little);
        write_u32(&mut out, sh + 16, raw_size as u32, Endian::Little);
        write_u32(&mut out, sh + 20, raw_off as u32, Endian::Little);
        write_u32(&mut out, sh + 36, 0xC000_0040, Endian::Little); // RW initialized data
        cur_sec_count += 1;
        next_rva = (idata_rva as usize) + (vsize as usize).next_multiple_of(sec_align);
        section_appended = true;

        // Point DataDirectory[1] (Import Table) and DataDirectory[12] (IAT) to .idata2
        let num_dirs = read_u32(&out, opt_off + 108, Endian::Little).unwrap_or(0);
        if num_dirs >= 2 && opt_off + 112 + 16 <= out.len() {
            write_u32(&mut out, opt_off + 112 + 8, idata_rva, Endian::Little);
            write_u32(
                &mut out,
                opt_off + 112 + 12,
                desc_table_size,
                Endian::Little,
            );
        }
        if num_dirs >= 13 && opt_off + 112 + 104 <= out.len() {
            write_u32(
                &mut out,
                opt_off + 112 + 96,
                idata_rva + iat_block_off,
                Endian::Little,
            );
            write_u32(&mut out, opt_off + 112 + 100, iat_block_len, Endian::Little);
        }
    }

    // Rewrite x86-64 RIP-relative IAT accesses (`call/jmp/mov/lea [rip+disp32]`) to point at `.idata2`
    let mut iat_relocs_rewritten = 0usize;
    if options.relocate_iat && !old_slot_to_new_iat.is_empty() {
        if let Some((raw_off, len, base_va, va_bias, _, _)) = unpack_region {
            iat_relocs_rewritten += rewrite_x86_64_rip_iat_slots(
                &mut out,
                raw_off,
                len,
                base_va,
                va_bias,
                &old_slot_to_new_iat,
            );
        }
        for i in 0..section_count {
            let sh = sec_table_off + i * 40;
            if sh + 40 > out.len() {
                break;
            }
            let rva = u64::from(read_u32(&out, sh + 12, Endian::Little).unwrap_or(0));
            let vsize = u64::from(read_u32(&out, sh + 8, Endian::Little).unwrap_or(0));
            let raw_size = read_u32(&out, sh + 16, Endian::Little).unwrap_or(0) as usize;
            let raw_ptr = read_u32(&out, sh + 20, Endian::Little).unwrap_or(0) as usize;
            let span = vsize.max(raw_size as u64);
            if raw_size > 0 && oep_rva >= rva && oep_rva < rva + span {
                iat_relocs_rewritten += rewrite_x86_64_rip_iat_slots(
                    &mut out,
                    raw_ptr,
                    raw_size,
                    image_base.saturating_add(rva),
                    0,
                    &old_slot_to_new_iat,
                );
            }
        }
    }

    // Rebuild Win64 `.pdata2` (`RUNTIME_FUNCTION` + decoded prologue `UNWIND_INFO`)
    let mut pdata_entries_rebuilt = 0usize;
    let mut unwind_codes_emitted = 0usize;
    if options.rebuild_pdata && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers {
        let mut rf_map: BTreeMap<u32, (u32, Option<u32>)> = BTreeMap::new();
        let num_dirs = read_u32(&out, opt_off + 108, Endian::Little).unwrap_or(0);
        if num_dirs >= 4 && opt_off + 112 + 32 <= out.len() {
            let ex_rva = read_u32(&out, opt_off + 112 + 24, Endian::Little).unwrap_or(0);
            let ex_size = read_u32(&out, opt_off + 112 + 28, Endian::Little).unwrap_or(0);
            if ex_rva != 0
                && ex_size >= 12
                && let Some(ex_off) = pe_rva_to_file_off(&out, sec_table_off, cur_sec_count, ex_rva)
            {
                let count = ((ex_size as usize) / 12).min(4096);
                for k in 0..count {
                    let row = ex_off + k * 12;
                    if row + 12 > out.len() {
                        break;
                    }
                    let b = read_u32(&out, row, Endian::Little).unwrap_or(0);
                    let e = read_u32(&out, row + 4, Endian::Little).unwrap_or(0);
                    let u = read_u32(&out, row + 8, Endian::Little).unwrap_or(0);
                    if b > 0 && e > b && u > 0 {
                        rf_map.insert(b, (e, Some(u)));
                    }
                }
            }
        }

        // Collect recovered unpacked function candidates
        let mut new_cands: Vec<(u32, Option<u32>)> = Vec::new();
        let oep32 = u32::try_from(final_oep_rva).unwrap_or(0);
        if oep32 > 0 {
            new_cands.push((oep32, None));
        }
        let bias_delta = unpack_region.map(|(_, _, _, b, _, _)| b).unwrap_or(0);
        for &(s_va, e_va) in &options.recovered_functions {
            let adj_s = (i128::from(s_va) - bias_delta) as u64;
            let adj_e = (i128::from(e_va) - bias_delta) as u64;
            if let Ok(sr) = u32::try_from(adj_s.saturating_sub(image_base))
                && sr > 0
            {
                let er = u32::try_from(adj_e.saturating_sub(image_base))
                    .ok()
                    .filter(|&x| x > sr);
                new_cands.push((sr, er));
            }
        }
        if let Some((raw_off, _, base_va, _, target_rva, actual_span)) = unpack_region
            && raw_off + actual_span <= out.len()
        {
            let unpack_max_va = base_va.saturating_add(actual_span as u64);
            for t_va in collect_x86_64_e8_targets(
                &out[raw_off..raw_off + actual_span],
                base_va,
                base_va,
                unpack_max_va,
            ) {
                if let Ok(r) = u32::try_from(t_va.saturating_sub(image_base))
                    && r >= target_rva as u32
                {
                    new_cands.push((r, None));
                }
            }
        }

        let mut added_starts = Vec::new();
        for (sr, er_opt) in new_cands {
            if let std::collections::btree_map::Entry::Vacant(e) = rf_map.entry(sr) {
                e.insert((er_opt.unwrap_or(0), None));
                added_starts.push(sr);
            }
        }

        if !added_starts.is_empty() && !rf_map.is_empty() {
            let pdata2_rva = next_rva as u32;
            let entries: Vec<u32> = rf_map.keys().copied().collect();
            let rf_table_bytes = entries.len() * 12;
            let mut pdata_sec = vec![0u8; rf_table_bytes];
            let max_code_end = unpack_region
                .map(|(_, _, _, _, trva, span)| (trva + span) as u32)
                .unwrap_or(next_rva as u32);

            for (idx, &begin_rva) in entries.iter().enumerate() {
                let (mut end_rva, orig_unwind) = rf_map[&begin_rva];
                if end_rva <= begin_rva {
                    let next_begin = entries.get(idx + 1).copied().unwrap_or(max_code_end);
                    end_rva = if next_begin > begin_rva {
                        next_begin.min(begin_rva.saturating_add(0x4000))
                    } else {
                        begin_rva.saturating_add(16)
                    };
                }
                let unwind_rva = if let Some(u) = orig_unwind {
                    u
                } else {
                    let u_rva = pdata2_rva + pdata_sec.len() as u32;
                    let code_slice =
                        pe_rva_to_file_off(&out, sec_table_off, cur_sec_count, begin_rva)
                            .and_then(|foff| out.get(foff..out.len().min(foff + 48)))
                            .unwrap_or(&[]);
                    let (unwind_bytes, n_ops) = build_x64_unwind_info(code_slice);
                    pdata_sec.extend_from_slice(&unwind_bytes);
                    unwind_codes_emitted += n_ops;
                    pdata_entries_rebuilt += 1;
                    u_rva
                };
                let row = idx * 12;
                write_u32(&mut pdata_sec, row, begin_rva, Endian::Little);
                write_u32(&mut pdata_sec, row + 4, end_rva, Endian::Little);
                write_u32(&mut pdata_sec, row + 8, unwind_rva, Endian::Little);
            }

            let vsize = pdata_sec.len() as u32;
            let raw_off = out.len().next_multiple_of(file_align);
            let raw_size = pdata_sec.len().next_multiple_of(file_align);
            out.resize(raw_off, 0);
            out.extend_from_slice(&pdata_sec);
            out.resize(raw_off + raw_size, 0);

            let sh = sec_table_off + cur_sec_count * 40;
            out[sh..sh + 8].copy_from_slice(b".pdata2\0");
            write_u32(&mut out, sh + 8, vsize, Endian::Little);
            write_u32(&mut out, sh + 12, pdata2_rva, Endian::Little);
            write_u32(&mut out, sh + 16, raw_size as u32, Endian::Little);
            write_u32(&mut out, sh + 20, raw_off as u32, Endian::Little);
            write_u32(&mut out, sh + 36, 0x4000_0040, Endian::Little); // Read-only initialized data
            cur_sec_count += 1;
            next_rva = (pdata2_rva as usize) + (vsize as usize).next_multiple_of(sec_align);
            section_appended = true;

            if num_dirs >= 4 && opt_off + 112 + 32 <= out.len() {
                write_u32(&mut out, opt_off + 112 + 24, pdata2_rva, Endian::Little);
                write_u32(
                    &mut out,
                    opt_off + 112 + 28,
                    rf_table_bytes as u32,
                    Endian::Little,
                );
            }
        }
    }

    // Rebuild PE64 `.reloc2` (`IMAGE_REL_BASED_DIR64`) preserving existing relocs + new `.unpack` abs refs
    let mut base_relocs_rebuilt = 0usize;
    if options.rebuild_reloc
        && let Some((raw_off, _, _, _, target_rva, actual_span)) = unpack_region
        && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers
        && raw_off + actual_span <= out.len()
    {
        let mut reloc_rvas: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        let num_dirs = read_u32(&out, opt_off + 108, Endian::Little).unwrap_or(0);
        if num_dirs >= 6 && opt_off + 112 + 48 <= out.len() {
            let rel_rva = read_u32(&out, opt_off + 112 + 40, Endian::Little).unwrap_or(0);
            let rel_size = read_u32(&out, opt_off + 112 + 44, Endian::Little).unwrap_or(0) as usize;
            if rel_rva != 0
                && rel_size >= 8
                && let Some(mut cur_off) =
                    pe_rva_to_file_off(&out, sec_table_off, cur_sec_count, rel_rva)
            {
                let end_off = (cur_off + rel_size).min(out.len());
                while cur_off + 8 <= end_off {
                    let page_rva = read_u32(&out, cur_off, Endian::Little).unwrap_or(0);
                    let blk_sz = read_u32(&out, cur_off + 4, Endian::Little).unwrap_or(0) as usize;
                    if blk_sz < 8 || cur_off + blk_sz > end_off {
                        break;
                    }
                    let count = (blk_sz - 8) / 2;
                    for j in 0..count {
                        let ent = read_u16(&out, cur_off + 8 + j * 2, Endian::Little).unwrap_or(0);
                        if (ent >> 12) == 10 {
                            reloc_rvas.insert(page_rva.saturating_add(u32::from(ent & 0x0FFF)));
                        }
                    }
                    cur_off += blk_sz;
                }
            }
        }

        let slice = &out[raw_off..raw_off + actual_span];
        let max_img_va = image_base
            .saturating_add(next_rva as u64)
            .max(image_base.saturating_add(0x10_0000));
        let mut new_unpacked_relocs = 0usize;
        let mut p = 0usize;
        while p + 10 <= slice.len() {
            if matches!(slice[p], 0x48 | 0x49) && (0xB8..=0xBF).contains(&slice[p + 1]) {
                let imm = u64::from_le_bytes(slice[p + 2..p + 10].try_into().unwrap_or([0; 8]));
                if imm >= image_base && imm < max_img_va {
                    let r = (target_rva as u32).saturating_add((p + 2) as u32);
                    if reloc_rvas.insert(r) {
                        new_unpacked_relocs += 1;
                    }
                }
                p += 10;
            } else {
                p += 1;
            }
        }

        if new_unpacked_relocs > 0 && !reloc_rvas.is_empty() {
            let mut by_page: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
            for r in reloc_rvas {
                by_page
                    .entry(r & !0xFFF)
                    .or_default()
                    .push(0xA000u16 | ((r as u16) & 0x0FFF));
            }
            let reloc2_rva = next_rva as u32;
            let mut reloc_sec = Vec::new();
            for (page_rva, mut entries) in by_page {
                base_relocs_rebuilt += entries.len();
                if !entries.len().is_multiple_of(2) {
                    entries.push(0);
                }
                let blk_sz = (8 + entries.len() * 2) as u32;
                reloc_sec.extend_from_slice(&page_rva.to_le_bytes());
                reloc_sec.extend_from_slice(&blk_sz.to_le_bytes());
                for e in entries {
                    reloc_sec.extend_from_slice(&e.to_le_bytes());
                }
            }
            let vsize = reloc_sec.len() as u32;
            let raw_off_r = out.len().next_multiple_of(file_align);
            let raw_size_r = reloc_sec.len().next_multiple_of(file_align);
            out.resize(raw_off_r, 0);
            out.extend_from_slice(&reloc_sec);
            out.resize(raw_off_r + raw_size_r, 0);

            let sh = sec_table_off + cur_sec_count * 40;
            out[sh..sh + 8].copy_from_slice(b".reloc2\0");
            write_u32(&mut out, sh + 8, vsize, Endian::Little);
            write_u32(&mut out, sh + 12, reloc2_rva, Endian::Little);
            write_u32(&mut out, sh + 16, raw_size_r as u32, Endian::Little);
            write_u32(&mut out, sh + 20, raw_off_r as u32, Endian::Little);
            write_u32(&mut out, sh + 36, 0x4200_0040, Endian::Little); // RO discardable initialized data
            cur_sec_count += 1;
            next_rva = (reloc2_rva as usize) + (vsize as usize).next_multiple_of(sec_align);
            section_appended = true;

            if num_dirs >= 6 && opt_off + 112 + 48 <= out.len() {
                write_u32(&mut out, opt_off + 112 + 40, reloc2_rva, Endian::Little);
                write_u32(&mut out, opt_off + 112 + 44, vsize, Endian::Little);
            }
        }
    }

    // Update NumberOfSections, AddressOfEntryPoint, SizeOfImage, and PE CheckSum
    write_u16(&mut out, pe_off + 6, cur_sec_count as u16, Endian::Little);
    write_u32(
        &mut out,
        opt_off + 16,
        u32::try_from(final_oep_rva).unwrap_or(oep_rva as u32),
        Endian::Little,
    );
    write_u32(&mut out, opt_off + 56, next_rva as u32, Endian::Little);
    let checksum_updated = update_pe_checksum(&mut out);

    let sha256 = sha256_hex(&out);
    Ok((
        out,
        RebuildReport {
            format: "PE64".into(),
            oep,
            bytes_patched,
            section_appended,
            imports_rebuilt,
            iat_relocs_rewritten,
            pdata_entries_rebuilt,
            unwind_codes_emitted,
            base_relocs_rebuilt,
            checksum_updated,
            signature_updated: false,
            sha256,
        },
    ))
}

fn rebuild_pe32(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
    options: &RebuildOptions,
) -> Result<(Vec<u8>, RebuildReport), String> {
    if original.len() < 0x100 || !original.starts_with(b"MZ") {
        return Err("Invalid PE header.".into());
    }
    let pe_off = read_u32(original, 0x3c, Endian::Little).ok_or("Missing PE offset")? as usize;
    if original.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return Err("Invalid PE signature.".into());
    }
    let opt_off = pe_off + 24;
    if read_u16(original, opt_off, Endian::Little) != Some(0x10b) {
        return Err("Expected PE32 (32-bit) optional header.".into());
    }

    let image_base = layout
        .image_base
        .or_else(|| read_u32(original, opt_off + 28, Endian::Little).map(u64::from))
        .ok_or("Missing PE32 ImageBase")?;
    let section_count = read_u16(original, pe_off + 6, Endian::Little).unwrap_or(0) as usize;
    let opt_size = read_u16(original, pe_off + 20, Endian::Little).unwrap_or(0) as usize;
    let sec_align = read_u32(original, opt_off + 32, Endian::Little)
        .unwrap_or(0x1000)
        .max(0x1000) as usize;
    let file_align = read_u32(original, opt_off + 36, Endian::Little)
        .unwrap_or(0x200)
        .max(0x200) as usize;
    let mut size_of_headers =
        read_u32(original, opt_off + 60, Endian::Little).unwrap_or(0x400) as usize;
    let sec_table_off = opt_off + opt_size;
    let data_dir_off = opt_off + 96;

    let mut out = original.to_vec();
    let (materialized_bytes_patched, materialized_ranges) = materialize_pe_virtual_sections(
        &mut out,
        original,
        sec_table_off,
        section_count,
        image_base,
        file_align,
        memory_overlay,
    );
    let remaining_overlay;
    let patch_overlay = if materialized_ranges.is_empty() {
        memory_overlay
    } else {
        remaining_overlay = memory_overlay
            .iter()
            .filter(|&(&va, _)| !materialized_ranges.iter().any(|r| r.contains(&va)))
            .map(|(&va, &b)| (va, b))
            .collect::<BTreeMap<u64, u8>>();
        &remaining_overlay
    };
    let (mut bytes_patched, unmapped) =
        patch_overlay_into_sections(&mut out, layout, patch_overlay);
    bytes_patched += materialized_bytes_patched;

    let oep_rva = oep
        .checked_sub(image_base)
        .ok_or("OEP is below PE32 ImageBase")?;
    let mut max_end_rva = 0u64;
    for i in 0..section_count {
        let sh = sec_table_off + i * 40;
        if sh + 40 > out.len() {
            break;
        }
        let vsize = u64::from(read_u32(&out, sh + 8, Endian::Little).unwrap_or(0));
        let rva = u64::from(read_u32(&out, sh + 12, Endian::Little).unwrap_or(0));
        let raw_size = u64::from(read_u32(&out, sh + 16, Endian::Little).unwrap_or(0));
        let span = vsize.max(raw_size);
        max_end_rva = max_end_rva.max(rva + span);
        if oep_rva >= rva && oep_rva < rva + span {
            let chars = read_u32(&out, sh + 36, Endian::Little).unwrap_or(0);
            write_u32(&mut out, sh + 36, chars | 0x6000_0020, Endian::Little);
        }
    }

    let mut section_appended = false;
    let mut next_rva = (max_end_rva as usize).next_multiple_of(sec_align);
    let mut cur_sec_count = section_count;
    let mut final_oep_rva = oep_rva;
    let mut unpack_region: Option<(usize, usize, usize, usize)> = None;
    let unpack_cluster = select_unpack_cluster(&unmapped, oep);
    let extra_needed = usize::from(unpack_cluster.is_some())
        + usize::from(!imports.is_empty())
        + usize::from(options.rebuild_reloc);
    expand_pe_headers_if_needed(
        &mut out,
        pe_off,
        opt_off,
        data_dir_off,
        sec_table_off,
        cur_sec_count,
        extra_needed,
        file_align,
        &mut size_of_headers,
    );

    if let Some((min_va, max_va, unpack_bytes)) = unpack_cluster {
        let span = max_va.saturating_sub(min_va).saturating_add(1) as usize;
        if span <= 8 * 1024 * 1024 && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers {
            let page_va = min_va & !0xFFF;
            let rva = page_va.saturating_sub(image_base);
            let target_rva = if (rva as usize) >= next_rva && rva < (next_rva as u64) + 0x1000_0000
            {
                (rva as usize).next_multiple_of(sec_align)
            } else {
                next_rva
            };
            let raw_off = out.len().next_multiple_of(file_align);
            let payload_len = ((min_va - page_va) as usize + span).next_multiple_of(file_align);
            out.resize(raw_off + payload_len, 0);
            for (&va, &byte) in &unpack_bytes {
                let off = raw_off + (va - page_va) as usize;
                if off < out.len() {
                    out[off] = byte;
                    bytes_patched += 1;
                }
            }
            if oep >= page_va && oep <= max_va {
                final_oep_rva = (target_rva as u64) + (oep - page_va);
            }
            unpack_region = Some((
                raw_off,
                payload_len,
                target_rva,
                (min_va - page_va) as usize + span,
            ));
            let sh = sec_table_off + cur_sec_count * 40;
            out[sh..sh + 8].copy_from_slice(b".unpack\0");
            write_u32(&mut out, sh + 8, payload_len as u32, Endian::Little);
            write_u32(&mut out, sh + 12, target_rva as u32, Endian::Little);
            write_u32(&mut out, sh + 16, payload_len as u32, Endian::Little);
            write_u32(&mut out, sh + 20, raw_off as u32, Endian::Little);
            write_u32(&mut out, sh + 36, 0xE000_0020, Endian::Little);
            cur_sec_count += 1;
            next_rva = target_rva + payload_len.next_multiple_of(sec_align);
            section_appended = true;
        }
    }

    let mut imports_rebuilt = 0usize;
    let mut old_slot_to_new_iat: BTreeMap<u64, u64> = BTreeMap::new();
    let num_dirs = read_u32(&out, opt_off + 92, Endian::Little).unwrap_or(0);
    if !imports.is_empty() && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers {
        let idata_rva = next_rva as u32;
        let (idata, desc_table_size, iat_block_off, iat_block_len, built, slot_map) =
            build_pe_idata2(idata_rva, image_base, imports, false);
        imports_rebuilt = built;
        old_slot_to_new_iat = slot_map;

        let vsize = idata.len() as u32;
        let raw_off = out.len().next_multiple_of(file_align);
        let raw_size = idata.len().next_multiple_of(file_align);
        out.resize(raw_off, 0);
        out.extend_from_slice(&idata);
        out.resize(raw_off + raw_size, 0);

        let sh = sec_table_off + cur_sec_count * 40;
        out[sh..sh + 8].copy_from_slice(b".idata2\0");
        write_u32(&mut out, sh + 8, vsize, Endian::Little);
        write_u32(&mut out, sh + 12, idata_rva, Endian::Little);
        write_u32(&mut out, sh + 16, raw_size as u32, Endian::Little);
        write_u32(&mut out, sh + 20, raw_off as u32, Endian::Little);
        write_u32(&mut out, sh + 36, 0xC000_0040, Endian::Little);
        cur_sec_count += 1;
        next_rva = (idata_rva as usize) + (vsize as usize).next_multiple_of(sec_align);
        section_appended = true;

        if num_dirs >= 2 && data_dir_off + 16 <= out.len() {
            write_u32(&mut out, data_dir_off + 8, idata_rva, Endian::Little);
            write_u32(&mut out, data_dir_off + 12, desc_table_size, Endian::Little);
        }
        if num_dirs >= 13 && data_dir_off + 104 <= out.len() {
            write_u32(
                &mut out,
                data_dir_off + 96,
                idata_rva + iat_block_off,
                Endian::Little,
            );
            write_u32(&mut out, data_dir_off + 100, iat_block_len, Endian::Little);
        }
    }

    let mut iat_relocs_rewritten = 0usize;
    if options.relocate_iat && !old_slot_to_new_iat.is_empty() {
        if let Some((raw_off, len, _, _)) = unpack_region {
            iat_relocs_rewritten +=
                rewrite_x86_32_abs_iat_slots(&mut out, raw_off, len, &old_slot_to_new_iat);
        }
        for i in 0..section_count {
            let sh = sec_table_off + i * 40;
            if sh + 40 > out.len() {
                break;
            }
            let rva = u64::from(read_u32(&out, sh + 12, Endian::Little).unwrap_or(0));
            let vsize = u64::from(read_u32(&out, sh + 8, Endian::Little).unwrap_or(0));
            let raw_size = read_u32(&out, sh + 16, Endian::Little).unwrap_or(0) as usize;
            let raw_ptr = read_u32(&out, sh + 20, Endian::Little).unwrap_or(0) as usize;
            let span = vsize.max(raw_size as u64);
            if raw_size > 0 && oep_rva >= rva && oep_rva < rva + span {
                iat_relocs_rewritten +=
                    rewrite_x86_32_abs_iat_slots(&mut out, raw_ptr, raw_size, &old_slot_to_new_iat);
            }
        }
    }

    let mut base_relocs_rebuilt = 0usize;
    if options.rebuild_reloc
        && let Some((raw_off, _, target_rva, actual_span)) = unpack_region
        && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers
        && raw_off + actual_span <= out.len()
    {
        let mut reloc_rvas: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
        if num_dirs >= 6 && data_dir_off + 48 <= out.len() {
            let rel_rva = read_u32(&out, data_dir_off + 40, Endian::Little).unwrap_or(0);
            let rel_size = read_u32(&out, data_dir_off + 44, Endian::Little).unwrap_or(0) as usize;
            if rel_rva != 0
                && rel_size >= 8
                && let Some(mut cur_off) =
                    pe_rva_to_file_off(&out, sec_table_off, cur_sec_count, rel_rva)
            {
                let end_off = (cur_off + rel_size).min(out.len());
                while cur_off + 8 <= end_off {
                    let page_rva = read_u32(&out, cur_off, Endian::Little).unwrap_or(0);
                    let blk_sz = read_u32(&out, cur_off + 4, Endian::Little).unwrap_or(0) as usize;
                    if blk_sz < 8 || cur_off + blk_sz > end_off {
                        break;
                    }
                    for j in 0..(blk_sz - 8) / 2 {
                        let ent = read_u16(&out, cur_off + 8 + j * 2, Endian::Little).unwrap_or(0);
                        if (ent >> 12) == 3 {
                            reloc_rvas.insert(page_rva.saturating_add(u32::from(ent & 0x0FFF)));
                        }
                    }
                    cur_off += blk_sz;
                }
            }
        }
        let slice = &out[raw_off..raw_off + actual_span];
        let min_va32 = image_base as u32;
        let max_va32 = min_va32.saturating_add((next_rva as u32).max(0x10_0000));
        let mut new_relocs = 0usize;
        let mut p = 0usize;
        while p + 5 <= slice.len() {
            let imm_off = if p + 6 <= slice.len()
                && slice[p] == 0xFF
                && matches!(slice[p + 1], 0x15 | 0x25)
            {
                Some((p + 2, 6))
            } else if slice[p] == 0xA1 || (0xB8..=0xBF).contains(&slice[p]) {
                Some((p + 1, 5))
            } else {
                None
            };
            if let Some((io, step)) = imm_off {
                let imm = u32::from_le_bytes(slice[io..io + 4].try_into().unwrap_or([0; 4]));
                if imm >= min_va32
                    && imm < max_va32
                    && reloc_rvas.insert((target_rva as u32).saturating_add(io as u32))
                {
                    new_relocs += 1;
                }
                p += step;
            } else {
                p += 1;
            }
        }
        if new_relocs > 0 && !reloc_rvas.is_empty() {
            let mut by_page: BTreeMap<u32, Vec<u16>> = BTreeMap::new();
            for r in reloc_rvas {
                by_page
                    .entry(r & !0xFFF)
                    .or_default()
                    .push(0x3000u16 | ((r as u16) & 0x0FFF));
            }
            let reloc2_rva = next_rva as u32;
            let mut reloc_sec = Vec::new();
            for (page_rva, mut entries) in by_page {
                base_relocs_rebuilt += entries.len();
                if !entries.len().is_multiple_of(2) {
                    entries.push(0);
                }
                let blk_sz = (8 + entries.len() * 2) as u32;
                reloc_sec.extend_from_slice(&page_rva.to_le_bytes());
                reloc_sec.extend_from_slice(&blk_sz.to_le_bytes());
                for e in entries {
                    reloc_sec.extend_from_slice(&e.to_le_bytes());
                }
            }
            let vsize = reloc_sec.len() as u32;
            let raw_off_r = out.len().next_multiple_of(file_align);
            let raw_size_r = reloc_sec.len().next_multiple_of(file_align);
            out.resize(raw_off_r, 0);
            out.extend_from_slice(&reloc_sec);
            out.resize(raw_off_r + raw_size_r, 0);

            let sh = sec_table_off + cur_sec_count * 40;
            out[sh..sh + 8].copy_from_slice(b".reloc2\0");
            write_u32(&mut out, sh + 8, vsize, Endian::Little);
            write_u32(&mut out, sh + 12, reloc2_rva, Endian::Little);
            write_u32(&mut out, sh + 16, raw_size_r as u32, Endian::Little);
            write_u32(&mut out, sh + 20, raw_off_r as u32, Endian::Little);
            write_u32(&mut out, sh + 36, 0x4200_0040, Endian::Little);
            cur_sec_count += 1;
            next_rva = (reloc2_rva as usize) + (vsize as usize).next_multiple_of(sec_align);
            section_appended = true;

            if num_dirs >= 6 && data_dir_off + 48 <= out.len() {
                write_u32(&mut out, data_dir_off + 40, reloc2_rva, Endian::Little);
                write_u32(&mut out, data_dir_off + 44, vsize, Endian::Little);
            }
        }
    }

    write_u16(&mut out, pe_off + 6, cur_sec_count as u16, Endian::Little);
    write_u32(
        &mut out,
        opt_off + 16,
        u32::try_from(final_oep_rva).unwrap_or(oep_rva as u32),
        Endian::Little,
    );
    write_u32(&mut out, opt_off + 56, next_rva as u32, Endian::Little);
    let checksum_updated = update_pe_checksum(&mut out);

    let sha256 = sha256_hex(&out);
    Ok((
        out,
        RebuildReport {
            format: "PE32".into(),
            oep,
            bytes_patched,
            section_appended,
            imports_rebuilt,
            iat_relocs_rewritten,
            pdata_entries_rebuilt: 0,
            unwind_codes_emitted: 0,
            base_relocs_rebuilt,
            checksum_updated,
            signature_updated: false,
            sha256,
        },
    ))
}

// ============================================================================
// Mach-O 64-bit Rebuilder
// ============================================================================

fn rebuild_macho64(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
    options: &RebuildOptions,
) -> Result<(Vec<u8>, RebuildReport), String> {
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_MAIN: u32 = 0x8000_0028;

    if original.len() < 32 || read_u32(original, 0, Endian::Little) != Some(MH_MAGIC_64) {
        return Err("Invalid 64-bit little-endian Mach-O header.".into());
    }
    let endian = Endian::Little;
    let mut out = original.to_vec();
    let (mut bytes_patched, unmapped) =
        patch_overlay_into_sections(&mut out, layout, memory_overlay);

    let mut ncmds = read_u32(&out, 16, endian).unwrap_or(0);
    let mut sizeofcmds = read_u32(&out, 20, endian).unwrap_or(0) as usize;
    let cmds_end = 32usize.saturating_add(sizeofcmds).min(out.len());

    let mut text_vmaddr = None::<u64>;
    let mut oep_fileoff = None::<u64>;
    let mut first_sec_fileoff = u64::MAX;
    let mut max_vmend = 0u64;
    let mut exec_segs: Vec<(u64, u64, u64)> = Vec::new();
    let mut cursor = 32usize;
    for _ in 0..ncmds.min(4096) {
        if cursor + 8 > cmds_end {
            break;
        }
        let cmd = read_u32(&out, cursor, endian).unwrap_or(0);
        let cmdsize = read_u32(&out, cursor + 4, endian).unwrap_or(0) as usize;
        if cmdsize < 8 || cursor + cmdsize > cmds_end {
            break;
        }
        if cmd == LC_SEGMENT_64 && cmdsize >= 72 {
            let segname = &out[cursor + 8..cursor + 24];
            let vmaddr = read_u64(&out, cursor + 24, endian).unwrap_or(0);
            let vmsize = read_u64(&out, cursor + 32, endian).unwrap_or(0);
            let fileoff = read_u64(&out, cursor + 40, endian).unwrap_or(0);
            let filesize = read_u64(&out, cursor + 48, endian).unwrap_or(0);
            if segname.starts_with(b"__TEXT") {
                text_vmaddr = Some(vmaddr);
            }
            if !segname.starts_with(b"__PAGEZERO") {
                max_vmend = max_vmend.max(vmaddr.saturating_add(vmsize));
            }
            let initprot = read_u32(&out, cursor + 60, endian).unwrap_or(0);
            let nsects = read_u32(&out, cursor + 64, endian).unwrap_or(0) as usize;
            for sidx in 0..nsects.min(256) {
                let sec_off = cursor + 72 + sidx * 80;
                if sec_off + 80 > cmds_end {
                    break;
                }
                let foff_s = u64::from(read_u32(&out, sec_off + 48, endian).unwrap_or(0));
                if foff_s > 0 {
                    first_sec_fileoff = first_sec_fileoff.min(foff_s);
                }
            }
            if vmsize > 0 && (initprot & 4 != 0 || (oep >= vmaddr && oep < vmaddr + vmsize)) {
                exec_segs.push((fileoff, filesize, vmaddr));
            }
            if vmsize > 0 && oep >= vmaddr && oep < vmaddr.saturating_add(vmsize) {
                oep_fileoff = Some(fileoff + (oep - vmaddr));
                let maxprot = read_u32(&out, cursor + 56, endian).unwrap_or(0);
                write_u32(&mut out, cursor + 56, maxprot | 5, endian);
                write_u32(&mut out, cursor + 60, initprot | 5, endian);

                for sidx in 0..nsects.min(256) {
                    let sec_off = cursor + 72 + sidx * 80;
                    if sec_off + 80 > cmds_end {
                        break;
                    }
                    let sec_addr = read_u64(&out, sec_off + 32, endian).unwrap_or(0);
                    let sec_size = read_u64(&out, sec_off + 40, endian).unwrap_or(0);
                    if sec_size > 0 && oep >= sec_addr && oep < sec_addr.saturating_add(sec_size) {
                        let flags = read_u32(&out, sec_off + 64, endian).unwrap_or(0);
                        write_u32(&mut out, sec_off + 64, flags | 0x8000_0400, endian);
                    }
                }
            }
        }
        cursor += cmdsize;
    }

    let mut section_appended = false;
    let mut oep_final = oep;
    let mut unpack_region: Option<(usize, usize, u64, i128)> = None;
    if !unmapped.is_empty()
        && let Some((min_va, max_va, unpack_bytes)) = select_unpack_cluster(&unmapped, oep)
    {
        let span = max_va.saturating_sub(min_va).saturating_add(1) as usize;
        let cmd_end_pos = 32usize.saturating_add(sizeofcmds);
        let needed_cmd_bytes = 72usize + 80usize;
        let page_align = if layout.architecture == Architecture::Arm64 {
            0x4000usize
        } else {
            0x1000usize
        };
        if span <= 8 * 1024 * 1024
            && u64::try_from(cmd_end_pos + needed_cmd_bytes).unwrap_or(u64::MAX) > first_sec_fileoff
            && first_sec_fileoff >= cmd_end_pos as u64
            && text_vmaddr.is_some_and(|t| t >= page_align as u64)
        {
            let shift = page_align as u64;
            out.splice(
                cmd_end_pos..cmd_end_pos,
                std::iter::repeat_n(0u8, page_align),
            );
            let old_text_vm = text_vmaddr.unwrap_or(0);
            let mut cur_c = 32usize;
            for _ in 0..ncmds.min(4096) {
                if cur_c + 8 > cmd_end_pos {
                    break;
                }
                let cmd = read_u32(&out, cur_c, endian).unwrap_or(0);
                let cmdsize = read_u32(&out, cur_c + 4, endian).unwrap_or(0) as usize;
                if cmdsize < 8 || cur_c + cmdsize > cmd_end_pos {
                    break;
                }
                match cmd {
                    LC_SEGMENT_64 if cmdsize >= 72 => {
                        let sname = out[cur_c + 8..cur_c + 24].to_vec();
                        let vmaddr = read_u64(&out, cur_c + 24, endian).unwrap_or(0);
                        let vmsize = read_u64(&out, cur_c + 32, endian).unwrap_or(0);
                        let foff = read_u64(&out, cur_c + 40, endian).unwrap_or(0);
                        let fsz = read_u64(&out, cur_c + 48, endian).unwrap_or(0);
                        if sname.starts_with(b"__PAGEZERO") {
                            if vmaddr.saturating_add(vmsize) > old_text_vm.saturating_sub(shift) {
                                write_u64(
                                    &mut out,
                                    cur_c + 32,
                                    vmsize.saturating_sub(shift),
                                    endian,
                                );
                            }
                        } else if sname.starts_with(b"__TEXT") && foff == 0 {
                            let new_vm = vmaddr.saturating_sub(shift);
                            write_u64(&mut out, cur_c + 24, new_vm, endian);
                            write_u64(&mut out, cur_c + 32, vmsize.saturating_add(shift), endian);
                            write_u64(&mut out, cur_c + 48, fsz.saturating_add(shift), endian);
                            text_vmaddr = Some(new_vm);
                        } else if foff > 0 {
                            write_u64(&mut out, cur_c + 40, foff.saturating_add(shift), endian);
                        }
                        let nsects = read_u32(&out, cur_c + 64, endian).unwrap_or(0) as usize;
                        for sidx in 0..nsects.min(256) {
                            let soff = cur_c + 72 + sidx * 80;
                            if soff + 80 > cur_c + cmdsize {
                                break;
                            }
                            let sf = read_u32(&out, soff + 48, endian).unwrap_or(0);
                            if sf > 0 {
                                write_u32(
                                    &mut out,
                                    soff + 48,
                                    sf.saturating_add(page_align as u32),
                                    endian,
                                );
                            }
                            let rel = read_u32(&out, soff + 56, endian).unwrap_or(0);
                            if rel > 0 {
                                write_u32(
                                    &mut out,
                                    soff + 56,
                                    rel.saturating_add(page_align as u32),
                                    endian,
                                );
                            }
                        }
                    }
                    0x02 if cmdsize >= 24 => {
                        // LC_SYMTAB
                        for off_f in [8, 16] {
                            let v = read_u32(&out, cur_c + off_f, endian).unwrap_or(0);
                            if v > 0 {
                                write_u32(
                                    &mut out,
                                    cur_c + off_f,
                                    v.saturating_add(page_align as u32),
                                    endian,
                                );
                            }
                        }
                    }
                    0x0B if cmdsize >= 80 => {
                        // LC_DYSYMTAB
                        for off_f in [32, 40, 48, 56, 64, 72] {
                            let v = read_u32(&out, cur_c + off_f, endian).unwrap_or(0);
                            if v > 0 {
                                write_u32(
                                    &mut out,
                                    cur_c + off_f,
                                    v.saturating_add(page_align as u32),
                                    endian,
                                );
                            }
                        }
                    }
                    0x22 | 0x8000_0022 if cmdsize >= 48 => {
                        // LC_DYLD_INFO / LC_DYLD_INFO_ONLY
                        for off_f in [8, 16, 24, 32, 40] {
                            let v = read_u32(&out, cur_c + off_f, endian).unwrap_or(0);
                            if v > 0 {
                                write_u32(
                                    &mut out,
                                    cur_c + off_f,
                                    v.saturating_add(page_align as u32),
                                    endian,
                                );
                            }
                        }
                    }
                    0x1D | 0x1E | 0x26 | 0x29 | 0x2B | 0x2E | 0x8000_0033 | 0x8000_0034
                        if cmdsize >= 16 =>
                    {
                        // linkedit_data_command (`LC_CODE_SIGNATURE`, `LC_FUNCTION_STARTS`, `LC_DYLD_CHAINED_FIXUPS`, etc.)
                        let v = read_u32(&out, cur_c + 8, endian).unwrap_or(0);
                        if v > 0 {
                            write_u32(
                                &mut out,
                                cur_c + 8,
                                v.saturating_add(page_align as u32),
                                endian,
                            );
                        }
                    }
                    _ => {}
                }
                cur_c += cmdsize;
            }
            first_sec_fileoff = first_sec_fileoff.saturating_add(shift);
            if let Some(ref mut of) = oep_fileoff {
                *of = of.saturating_add(shift);
            }
            for es in &mut exec_segs {
                if es.0 > 0 {
                    es.0 = es.0.saturating_add(shift);
                } else {
                    es.1 = es.1.saturating_add(shift);
                }
            }
        }

        if span <= 8 * 1024 * 1024
            && u64::try_from(cmd_end_pos + needed_cmd_bytes).unwrap_or(u64::MAX)
                <= first_sec_fileoff
        {
            let page_va = min_va & !((page_align as u64) - 1);
            let va_delta = (min_va - page_va) as usize;
            let page_off = out.len().next_multiple_of(page_align);
            let payload_len = (va_delta + span).next_multiple_of(page_align);
            let unpack_vmaddr = if page_va >= max_vmend {
                page_va
            } else {
                max_vmend.next_multiple_of(page_align as u64)
            };
            out.resize(page_off + payload_len, 0);
            for (&va, &byte) in &unpack_bytes {
                let off = page_off + (va - page_va) as usize;
                if off < out.len() {
                    out[off] = byte;
                    bytes_patched += 1;
                }
            }
            if oep >= page_va && oep <= max_va {
                oep_final = unpack_vmaddr.saturating_add(oep - page_va);
                oep_fileoff = Some((page_off as u64).saturating_add(oep - page_va));
            }
            let va_bias = i128::from(page_va) - i128::from(unpack_vmaddr);
            unpack_region = Some((page_off, payload_len, unpack_vmaddr, va_bias));

            // Write LC_SEGMENT_64 (`__UNPACK`) + 1 section_64 (`__text`)
            let mut seg_cmd = vec![0u8; needed_cmd_bytes];
            write_u32(&mut seg_cmd, 0, LC_SEGMENT_64, endian);
            write_u32(&mut seg_cmd, 4, needed_cmd_bytes as u32, endian);
            seg_cmd[8..8 + 8].copy_from_slice(b"__UNPACK");
            write_u64(&mut seg_cmd, 24, unpack_vmaddr, endian);
            write_u64(&mut seg_cmd, 32, payload_len as u64, endian);
            write_u64(&mut seg_cmd, 40, page_off as u64, endian);
            write_u64(&mut seg_cmd, 48, payload_len as u64, endian);
            write_u32(&mut seg_cmd, 56, 7, endian); // maxprot RWX
            write_u32(&mut seg_cmd, 60, 7, endian); // initprot RWX
            write_u32(&mut seg_cmd, 64, 1, endian); // nsects

            let sec = 72usize;
            seg_cmd[sec..sec + 6].copy_from_slice(b"__text");
            seg_cmd[sec + 16..sec + 24].copy_from_slice(b"__UNPACK");
            write_u64(
                &mut seg_cmd,
                sec + 32,
                unpack_vmaddr + va_delta as u64,
                endian,
            );
            write_u64(&mut seg_cmd, sec + 40, span as u64, endian);
            write_u32(&mut seg_cmd, sec + 48, (page_off + va_delta) as u32, endian);
            write_u32(&mut seg_cmd, sec + 52, 4, endian);
            write_u32(&mut seg_cmd, sec + 64, 0x8000_0400, endian);

            out[cmd_end_pos..cmd_end_pos + needed_cmd_bytes].copy_from_slice(&seg_cmd);
            ncmds += 1;
            sizeofcmds += needed_cmd_bytes;
            write_u32(&mut out, 16, ncmds, endian);
            write_u32(&mut out, 20, sizeofcmds as u32, endian);
            section_appended = true;
        }
    }

    let mut iat_relocs_rewritten = 0usize;
    if options.relocate_iat {
        let slot_map = build_got_slot_map(imports, &layout.macho_got_imports);
        if !slot_map.is_empty() {
            let rewrite_span =
                |buf: &mut [u8], foff: usize, len: usize, va: u64, bias: i128| match layout
                    .architecture
                {
                    Architecture::Arm64 => {
                        rewrite_arm64_adrp_got_slots(buf, foff, len, va, bias, &slot_map)
                    }
                    Architecture::X86_64 => {
                        rewrite_x86_64_rip_iat_slots(buf, foff, len, va, bias, &slot_map)
                    }
                    _ => 0,
                };
            if let Some((foff, len, va, bias)) = unpack_region {
                iat_relocs_rewritten += rewrite_span(&mut out, foff, len, va, bias);
            }
            for &(foff, fsz, vmaddr) in &exec_segs {
                if fsz > 0 {
                    iat_relocs_rewritten +=
                        rewrite_span(&mut out, foff as usize, fsz as usize, vmaddr, 0);
                }
            }
        }
    }

    let cmds_end2 = 32usize.saturating_add(sizeofcmds).min(out.len());
    if let Some(entry_off) = text_vmaddr
        .and_then(|base| oep_final.checked_sub(base))
        .or(oep_fileoff)
    {
        let mut c2 = 32usize;
        for _ in 0..ncmds.min(4096) {
            if c2 + 8 > cmds_end2 {
                break;
            }
            let cmd = read_u32(&out, c2, endian).unwrap_or(0);
            let cmdsize = read_u32(&out, c2 + 4, endian).unwrap_or(0) as usize;
            if cmdsize < 8 || c2 + cmdsize > cmds_end2 {
                break;
            }
            if cmd == LC_MAIN && cmdsize >= 24 {
                write_u64(&mut out, c2 + 8, entry_off, endian);
            }
            c2 += cmdsize;
        }
    }

    let signature_updated = update_macho_code_signature(&mut out);
    let sha256 = sha256_hex(&out);
    Ok((
        out,
        RebuildReport {
            format: "Mach-O64".into(),
            oep: oep_final,
            bytes_patched,
            section_appended,
            imports_rebuilt: imports.len(),
            iat_relocs_rewritten,
            pdata_entries_rebuilt: 0,
            unwind_codes_emitted: 0,
            base_relocs_rebuilt: 0,
            checksum_updated: false,
            signature_updated,
            sha256,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::binary::parse;
    use zeus_core::ByteSource;

    #[test]
    fn rebuilds_elf64_with_unpacked_overlay_and_oep() {
        // Minimal valid ELF64 little-endian binary with 1 PT_LOAD
        let mut elf = vec![0u8; 0x200];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little
        elf[6] = 1; // version
        write_u16(&mut elf, 16, 2, Endian::Little); // ET_EXEC
        write_u16(&mut elf, 18, 0xb7, Endian::Little); // AArch64
        write_u32(&mut elf, 20, 1, Endian::Little);
        write_u64(&mut elf, 24, 0x400100, Endian::Little); // e_entry
        write_u64(&mut elf, 32, 64, Endian::Little); // e_phoff
        write_u16(&mut elf, 52, 64, Endian::Little); // e_ehsize
        write_u16(&mut elf, 54, 56, Endian::Little); // e_phentsize
        write_u16(&mut elf, 56, 1, Endian::Little); // e_phnum

        // PT_LOAD covering [0x400000..0x400200)
        write_u32(&mut elf, 64, 1, Endian::Little); // PT_LOAD
        write_u32(&mut elf, 64 + 4, 6, Endian::Little); // RW
        write_u64(&mut elf, 64 + 8, 0, Endian::Little);
        write_u64(&mut elf, 64 + 16, 0x400000, Endian::Little);
        write_u64(&mut elf, 64 + 24, 0x400000, Endian::Little);
        write_u64(&mut elf, 64 + 32, 0x200, Endian::Little);
        write_u64(&mut elf, 64 + 40, 0x200, Endian::Little);
        write_u64(&mut elf, 64 + 48, 0x1000, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(elf.as_slice()));
        let layout = parse(&src, None, None).expect("parse minimal ELF64");

        // Unpacked ARM64 `mov x0, #42; ret` at 0x400180
        let mut overlay = BTreeMap::new();
        let code = [0x40, 0x05, 0x80, 0xd2, 0xc0, 0x03, 0x5f, 0xd6];
        for (i, &b) in code.iter().enumerate() {
            overlay.insert(0x400180 + i as u64, b);
        }

        let (rebuilt, report) =
            rebuild_unpacked_binary(&elf, &layout, &overlay, 0x400180, &[]).expect("rebuild ELF64");
        assert_eq!(report.oep, 0x400180);
        assert_eq!(report.bytes_patched, 8);

        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse rebuilt ELF64");
        assert_eq!(layout2.entry, Some(0x400180));
        assert_eq!(&rebuilt[0x180..0x188], &code);
    }

    #[test]
    fn rebuilds_pe64_with_oep_iat_and_checksum() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x8664, Endian::Little); // AMD64
        write_u16(&mut pe, 0x86, 1, Endian::Little); // 1 section
        write_u16(&mut pe, 0x94, 0xf0, Endian::Little); // SizeOfOptionalHeader
        write_u16(&mut pe, 0x96, 0x22, Endian::Little); // Characteristics

        let opt = 0x98;
        write_u16(&mut pe, opt, 0x20b, Endian::Little); // PE32+
        write_u32(&mut pe, opt + 16, 0x1000, Endian::Little); // AddressOfEntryPoint
        write_u64(&mut pe, opt + 24, 0x1_4000_0000, Endian::Little); // ImageBase
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little); // SectionAlignment
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little); // FileAlignment
        write_u32(&mut pe, opt + 56, 0x2000, Endian::Little); // SizeOfImage
        write_u32(&mut pe, opt + 60, 0x200, Endian::Little); // SizeOfHeaders
        write_u32(&mut pe, opt + 108, 16, Endian::Little); // NumberOfRvaAndSizes

        let sh = opt + 0xf0;
        pe[sh..sh + 8].copy_from_slice(b".text\0\0\0");
        write_u32(&mut pe, sh + 8, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 12, 0x1000, Endian::Little);
        write_u32(&mut pe, sh + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 36, 0xC000_0040, Endian::Little); // RW data initially

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse minimal PE64");

        let mut overlay = BTreeMap::new();
        overlay.insert(0x1_4000_1080, 0xB8); // mov eax, 7; ret
        overlay.insert(0x1_4000_1081, 0x07);
        overlay.insert(0x1_4000_1085, 0xC3);

        let imports = vec![RecoveredImport {
            slot_va: 0x1_4000_2000,
            thunk_va: None,
            library: "kernel32.dll".into(),
            symbol: "ExitProcess".into(),
            resolved_va: 0x7FF0_0000,
        }];

        let (rebuilt, report) =
            rebuild_unpacked_binary(&pe, &layout, &overlay, 0x1_4000_1080, &imports)
                .expect("rebuild PE64");
        assert!(report.section_appended);
        assert_eq!(report.imports_rebuilt, 1);
        assert!(report.checksum_updated);

        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse rebuilt PE64");
        assert_eq!(layout2.entry, Some(0x1_4000_1080));
        assert!(layout2.libraries.iter().any(|l| l == "kernel32.dll"));
    }

    #[test]
    fn rebuilds_pe64_unpack_cluster_ignores_distant_stack_writes() {
        // Same minimal PE32+, but with unpack payload in unmapped VA 0x1_4001_0000 and
        // unrelated stack writes around 0x7FFF_F000 (span >> 8 MiB overall).
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x8664, Endian::Little);
        write_u16(&mut pe, 0x86, 1, Endian::Little);
        write_u16(&mut pe, 0x94, 0xf0, Endian::Little);
        write_u16(&mut pe, 0x96, 0x22, Endian::Little);
        let opt = 0x98;
        write_u16(&mut pe, opt, 0x20b, Endian::Little);
        write_u32(&mut pe, opt + 16, 0x1000, Endian::Little);
        write_u64(&mut pe, opt + 24, 0x1_4000_0000, Endian::Little);
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little);
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 56, 0x2000, Endian::Little);
        write_u32(&mut pe, opt + 60, 0x400, Endian::Little);
        write_u32(&mut pe, opt + 108, 16, Endian::Little);
        let sh = opt + 0xf0;
        pe[sh..sh + 8].copy_from_slice(b".text\0\0\0");
        write_u32(&mut pe, sh + 8, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 12, 0x1000, Endian::Little);
        write_u32(&mut pe, sh + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 36, 0x6000_0020, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse minimal PE64");

        let mut overlay = BTreeMap::new();
        // Distant stack scratch bytes
        for off in 0..16u64 {
            overlay.insert(0x7FFF_F000 + off, 0xAA);
        }
        // Unpacked VirtualAlloc OEP code at 0x1_4001_0000 (`mov eax, 99; ret`)
        let code = [0xB8, 0x63, 0x00, 0x00, 0x00, 0xC3];
        for (i, &b) in code.iter().enumerate() {
            overlay.insert(0x1_4001_0000 + i as u64, b);
        }

        let (rebuilt, report) = rebuild_unpacked_binary(&pe, &layout, &overlay, 0x1_4001_0000, &[])
            .expect("rebuild PE64 with distant stack overlay");
        assert!(report.section_appended);
        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse rebuilt PE64");
        assert_eq!(layout2.entry, Some(0x1_4001_0000));
        let unpack_sec = layout2
            .sections
            .iter()
            .find(|s| s.name == ".unpack")
            .expect(".unpack section present");
        assert!(unpack_sec.contains_file_address(0x1_4001_0000));
    }

    #[test]
    fn rewrites_pe64_rip_relative_iat_calls_and_rebuilds_pdata_entries() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x8664, Endian::Little);
        write_u16(&mut pe, 0x86, 1, Endian::Little);
        write_u16(&mut pe, 0x94, 0xf0, Endian::Little);
        write_u16(&mut pe, 0x96, 0x22, Endian::Little);
        let opt = 0x98;
        write_u16(&mut pe, opt, 0x20b, Endian::Little);
        write_u32(&mut pe, opt + 16, 0x1000, Endian::Little);
        write_u64(&mut pe, opt + 24, 0x1_4000_0000, Endian::Little);
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little);
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 56, 0x2000, Endian::Little);
        write_u32(&mut pe, opt + 60, 0x400, Endian::Little);
        write_u32(&mut pe, opt + 108, 16, Endian::Little);
        let sh = opt + 0xf0;
        pe[sh..sh + 8].copy_from_slice(b".text\0\0\0");
        write_u32(&mut pe, sh + 8, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 12, 0x1000, Endian::Little);
        write_u32(&mut pe, sh + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 36, 0x6000_0020, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse minimal PE64");

        // Unpacked code at 0x1_4001_0000:
        // +0: E8 +10 (call internal callee 0x1_4001_000F)
        // +5: FF 15 disp32 (call qword ptr [0x1_4001_8000]) -> insn end = 0x1_4001_000B, disp = +0x7FF5
        // +11: C3
        // +15: C3 (helper callee)
        let mut overlay = BTreeMap::new();
        let oep_va = 0x1_4001_0000u64;
        let old_slot_va = 0x1_4001_8000u64;
        let disp_old = (old_slot_va as i64 - (oep_va + 11) as i64) as i32;
        let mut code = vec![0xE8, 0x0A, 0x00, 0x00, 0x00, 0xFF, 0x15];
        code.extend_from_slice(&disp_old.to_le_bytes());
        code.extend_from_slice(&[0xC3, 0x90, 0x90, 0x90, 0xC3]);
        for (i, &b) in code.iter().enumerate() {
            overlay.insert(oep_va + i as u64, b);
        }

        let imports = vec![RecoveredImport {
            slot_va: old_slot_va,
            thunk_va: None,
            library: "kernel32.dll".into(),
            symbol: "GetTickCount".into(),
            resolved_va: 0x7FF0_1234,
        }];
        let opts = RebuildOptions {
            relocate_iat: true,
            rebuild_pdata: true,
            rebuild_reloc: true,
            recovered_functions: vec![(oep_va, oep_va + 12), (oep_va + 15, oep_va + 16)],
        };
        let (rebuilt, report) =
            rebuild_unpacked_binary_with_options(&pe, &layout, &overlay, oep_va, &imports, &opts)
                .expect("rebuild PE64 with IAT relocs + .pdata2");
        assert!(report.iat_relocs_rewritten >= 1, "{report:?}");
        assert!(report.pdata_entries_rebuilt >= 2, "{report:?}");

        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse rebuilt PE64");
        assert!(
            !layout2.unwind_ends.is_empty(),
            "expected .pdata unwind_ends"
        );
        assert!(layout2.libraries.iter().any(|l| l == "kernel32.dll"));

        // Verify rewritten FF 15 displacement points to the newly generated .idata2 IAT slot
        let idata_sec = layout2
            .sections
            .iter()
            .find(|s| s.name == ".idata2")
            .expect(".idata2 section");
        let unpack_sec = layout2
            .sections
            .iter()
            .find(|s| s.name == ".unpack")
            .expect(".unpack section");
        let call_off = unpack_sec.offset + 5;
        let new_disp = i32::from_le_bytes(rebuilt[call_off + 2..call_off + 6].try_into().unwrap());
        let target = (unpack_sec.address + 11).wrapping_add(new_disp as i64 as u64);
        assert!(
            idata_sec.contains_file_address(target),
            "target {target:#x} should land inside .idata2 [{:#x}..{:#x})",
            idata_sec.address,
            idata_sec.address + idata_sec.size
        );
    }

    #[test]
    fn rewrites_arm64_adrp_ldr_got_slots() {
        // Construct `ADRP X16, 0x410000` followed by `LDR X16, [X16, #0x100]` at PC 0x400100 -> 0x410100
        // Rewrite `0x410100` -> `0x421208`:
        // PC = 0x400100 (page 0x400000), old target page = 0x410000 (+16 pages), new target page = 0x421000 (+33 pages), off = 0x208 (/8 = 0x41)
        // Build ADRP cleanly: bit31=1, op28..24=10000 => 0x9000_0000, rd=16, immhi=(16>>2)
        let adrp_in: u32 = 0x9000_0010 | ((16u32 >> 2) << 5);
        let ldr_in: u32 = 0xF940_0210 | ((0x100u32 >> 3) << 10); // LDR X16, [X16, #0x100]
        let mut buf = Vec::new();
        buf.extend_from_slice(&adrp_in.to_le_bytes());
        buf.extend_from_slice(&ldr_in.to_le_bytes());
        let mut slot_map = BTreeMap::new();
        slot_map.insert(0x410100u64, 0x421208u64);
        let count = rewrite_arm64_adrp_got_slots(&mut buf, 0, 8, 0x400100, 0, &slot_map);
        assert_eq!(count, 1);
        let w1 = u32::from_le_bytes(buf[0..4].try_into().unwrap());
        let w2 = u32::from_le_bytes(buf[4..8].try_into().unwrap());
        let immlo = i64::from((w1 >> 29) & 3);
        let immhi = i64::from((w1 >> 5) & 0x7_FFFF);
        let imm21 = (immhi << 2) | immlo;
        let page = (0x400100u64 & !0xFFF).wrapping_add((imm21 << 12) as u64);
        let off = u64::from((w2 >> 10) & 0xFFF) * 8;
        assert_eq!(page + off, 0x421208);
    }

    #[test]
    fn rebuilds_pe64_with_real_unwind_codes_and_reloc2() {
        // Construct PE64 with `push rbp; push rbx; sub rsp, 0x28; mov rbp, rsp` + `mov rax, imm64_in_img; ret`
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x8664, Endian::Little);
        write_u16(&mut pe, 0x86, 1, Endian::Little);
        write_u16(&mut pe, 0x94, 0xf0, Endian::Little);
        write_u16(&mut pe, 0x96, 0x22, Endian::Little);
        let opt = 0x98;
        write_u16(&mut pe, opt, 0x20b, Endian::Little);
        write_u32(&mut pe, opt + 16, 0x1000, Endian::Little);
        write_u64(&mut pe, opt + 24, 0x1_4000_0000, Endian::Little);
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little);
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 56, 0x2000, Endian::Little);
        write_u32(&mut pe, opt + 60, 0x400, Endian::Little);
        write_u32(&mut pe, opt + 108, 16, Endian::Little);
        let sh = opt + 0xf0;
        pe[sh..sh + 8].copy_from_slice(b".text\0\0\0");
        write_u32(&mut pe, sh + 8, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 12, 0x1000, Endian::Little);
        write_u32(&mut pe, sh + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh + 20, 0x400, Endian::Little);
        write_u32(&mut pe, sh + 36, 0x6000_0020, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse minimal pe");
        let mut overlay = BTreeMap::new();
        let oep_va = 0x1_4000_2000u64;
        // push rbp (55); push rbx (53); sub rsp, 0x28 (48 83 EC 28); mov rbp, rsp (48 89 E5); mov rax, 0x140001010 (48 B8 ...); ret (C3)
        let mut code = vec![
            0x55u8, 0x53, 0x48, 0x83, 0xEC, 0x28, 0x48, 0x89, 0xE5, 0x48, 0xB8,
        ];
        code.extend_from_slice(&0x1_4000_1010u64.to_le_bytes());
        code.push(0xC3);
        for (i, &b) in code.iter().enumerate() {
            overlay.insert(oep_va + i as u64, b);
        }
        let (rebuilt, report) = rebuild_unpacked_binary_with_options(
            &pe,
            &layout,
            &overlay,
            oep_va,
            &[],
            &RebuildOptions::default(),
        )
        .expect("rebuild PE64 with unwind + reloc2");
        assert!(report.pdata_entries_rebuilt >= 1, "{report:?}");
        assert!(report.unwind_codes_emitted >= 4, "{report:?}");
        assert!(report.base_relocs_rebuilt >= 1, "{report:?}");
        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse PE64");
        assert!(layout2.sections.iter().any(|s| s.name == ".pdata2"));
        assert!(layout2.sections.iter().any(|s| s.name == ".reloc2"));
    }

    #[test]
    fn rebuilds_tight_header_macho64_shifting_chained_fixups() {
        // Zero-headroom Mach-O 64-bit (`first_sec_fileoff == 32 + sizeofcmds == 256`) with __PAGEZERO, __TEXT, __LINKEDIT, LC_MAIN, LC_DYLD_CHAINED_FIXUPS
        let mut macho = vec![0u8; 0x8000];
        let endian = Endian::Little;
        write_u32(&mut macho, 0, 0xfeed_facf, endian);
        write_u32(&mut macho, 4, 0x0100_000c, endian); // CPU_TYPE_ARM64
        write_u32(&mut macho, 8, 0, endian);
        write_u32(&mut macho, 12, 2, endian); // MH_EXECUTE
        write_u32(&mut macho, 16, 4, endian); // ncmds
        // __PAGEZERO(72) + __TEXT(72+80) + LC_DYLD_CHAINED_FIXUPS(16) + LC_MAIN(24) = 264 bytes
        let sizeofcmds = 72u32 + 152 + 16 + 24;
        let first_off = 32u32 + sizeofcmds; // ZERO headroom right before __text!
        write_u32(&mut macho, 20, sizeofcmds, endian);

        let mut c = 32usize;
        // 1. __PAGEZERO
        write_u32(&mut macho, c, 0x19, endian);
        write_u32(&mut macho, c + 4, 72, endian);
        macho[c + 8..c + 18].copy_from_slice(b"__PAGEZERO");
        write_u64(&mut macho, c + 32, 0x1_0000_0000, endian);
        c += 72;
        // 2. __TEXT + __text at fileoff `first_off`, addr `0x1_0000_0000 + first_off`
        write_u32(&mut macho, c, 0x19, endian);
        write_u32(&mut macho, c + 4, 152, endian);
        macho[c + 8..c + 14].copy_from_slice(b"__TEXT");
        write_u64(&mut macho, c + 24, 0x1_0000_0000, endian);
        write_u64(&mut macho, c + 32, 0x4000, endian);
        write_u64(&mut macho, c + 48, 0x4000, endian);
        write_u32(&mut macho, c + 56, 7, endian);
        write_u32(&mut macho, c + 60, 5, endian);
        write_u32(&mut macho, c + 64, 1, endian);
        let sc = c + 72;
        macho[sc..sc + 6].copy_from_slice(b"__text");
        macho[sc + 16..sc + 22].copy_from_slice(b"__TEXT");
        write_u64(
            &mut macho,
            sc + 32,
            0x1_0000_0000 + u64::from(first_off),
            endian,
        );
        write_u64(&mut macho, sc + 40, 0x40, endian);
        write_u32(&mut macho, sc + 48, first_off, endian);
        c += 152;
        // 3. LC_DYLD_CHAINED_FIXUPS (`0x8000_0034`) at offset 0x4000
        write_u32(&mut macho, c, 0x8000_0034, endian);
        write_u32(&mut macho, c + 4, 16, endian);
        write_u32(&mut macho, c + 8, 0x4000, endian);
        write_u32(&mut macho, c + 12, 0x40, endian);
        c += 16;
        // 4. LC_MAIN
        write_u32(&mut macho, c, 0x8000_0028, endian);
        write_u32(&mut macho, c + 4, 24, endian);
        write_u64(&mut macho, c + 8, u64::from(first_off), endian);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(macho.as_slice()));
        let layout = parse(&src, None, None).expect("parse tight Mach-O64");
        let mut overlay = BTreeMap::new();
        let oep_va = 0x1_0000_8000u64;
        // ret (c0 03 5f d6)
        for (i, &b) in [0xc0u8, 0x03, 0x5f, 0xd6].iter().enumerate() {
            overlay.insert(oep_va + i as u64, b);
        }
        let (rebuilt, report) = rebuild_unpacked_binary_with_options(
            &macho,
            &layout,
            &overlay,
            oep_va,
            &[],
            &RebuildOptions::default(),
        )
        .expect("rebuild tight-header Mach-O64");
        assert!(report.section_appended, "{report:?}");
        // Verify LC_DYLD_CHAINED_FIXUPS offset shifted by +0x4000 (`0x4000 -> 0x8000`)
        let shifted_fixup_off = read_u32(&rebuilt, 32 + 72 + 152 + 8, endian).unwrap();
        assert_eq!(shifted_fixup_off, 0x8000);
        // Re-parse cleanly via binary parser
        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse expanded Mach-O64");
        assert_eq!(layout2.entry, Some(oep_va));
        assert!(layout2.sections.iter().any(|s| s.group == "__UNPACK"));
    }

    #[test]
    fn rebuild_pe64_materializes_virtual_only_section_overlay() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x8664, Endian::Little);
        write_u16(&mut pe, 0x86, 2, Endian::Little);
        write_u16(&mut pe, 0x94, 0xf0, Endian::Little);
        write_u16(&mut pe, 0x96, 0x22, Endian::Little);

        let opt = 0x98;
        write_u16(&mut pe, opt, 0x20b, Endian::Little);
        write_u32(&mut pe, opt + 16, 0x3000, Endian::Little); // stub entry
        write_u64(&mut pe, opt + 24, 0x40_0000, Endian::Little); // ImageBase
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little);
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 56, 0x4000, Endian::Little);
        write_u32(&mut pe, opt + 60, 0x400, Endian::Little);
        write_u32(&mut pe, opt + 108, 16, Endian::Little);

        let sh = opt + 0xf0;
        pe[sh..sh + 8].copy_from_slice(b"UPX0\0\0\0\0");
        write_u32(&mut pe, sh + 8, 0x2000, Endian::Little); // VirtualSize
        write_u32(&mut pe, sh + 12, 0x1000, Endian::Little); // VirtualAddress
        write_u32(&mut pe, sh + 16, 0, Endian::Little); // SizeOfRawData = 0
        write_u32(&mut pe, sh + 20, 0x400, Endian::Little);
        write_u32(&mut pe, sh + 36, 0xE000_0080, Endian::Little);

        let sh2 = sh + 40;
        pe[sh2..sh2 + 8].copy_from_slice(b"UPX1\0\0\0\0");
        write_u32(&mut pe, sh2 + 8, 0x1000, Endian::Little);
        write_u32(&mut pe, sh2 + 12, 0x3000, Endian::Little);
        write_u32(&mut pe, sh2 + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh2 + 20, 0x400, Endian::Little);
        write_u32(&mut pe, sh2 + 36, 0xE000_0040, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse virtual-only PE64");
        let oep_va = 0x40_14f0u64;
        let mut overlay = BTreeMap::new();
        for (i, &b) in [0xB8u8, 0x37, 0x13, 0x00, 0x00, 0xC3].iter().enumerate() {
            overlay.insert(oep_va + i as u64, b);
        }
        let (rebuilt, report) = rebuild_unpacked_binary_with_options(
            &pe,
            &layout,
            &overlay,
            oep_va,
            &[],
            &RebuildOptions::default(),
        )
        .expect("rebuild PE64 with virtual-only UPX0");
        assert_eq!(report.bytes_patched, 6);
        assert_eq!(read_u32(&rebuilt, sh + 16, Endian::Little), Some(0x2000));
        let new_raw_off = read_u32(&rebuilt, sh + 20, Endian::Little).unwrap() as usize;
        assert!(new_raw_off >= 0x600);
        assert_eq!(
            &rebuilt[new_raw_off + 0x4f0..new_raw_off + 0x4f6],
            &[0xB8, 0x37, 0x13, 0x00, 0x00, 0xC3]
        );
        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse materialized PE64");
        assert_eq!(layout2.entry, Some(oep_va));
        assert!(!layout2.sections.iter().any(|s| s.name == ".unpack"));
    }

    #[test]
    fn rebuild_pe64_expands_tight_headers_and_emits_idata2_and_pdata2() {
        // Mirrors tight 3-section geometry: sec_table_off = 0x188, end = 0x200, SizeOfHeaders = 0x200.
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x8664, Endian::Little);
        write_u16(&mut pe, 0x86, 3, Endian::Little);
        write_u16(&mut pe, 0x94, 0xf0, Endian::Little);
        write_u16(&mut pe, 0x96, 0x22, Endian::Little);
        let opt = 0x98;
        write_u16(&mut pe, opt, 0x20b, Endian::Little);
        write_u32(&mut pe, opt + 16, 0x3000, Endian::Little);
        write_u64(&mut pe, opt + 24, 0x40_0000, Endian::Little);
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little);
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 56, 0x5000, Endian::Little);
        write_u32(&mut pe, opt + 60, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 108, 16, Endian::Little);

        let sh0 = opt + 0xf0; // 0x188
        pe[sh0..sh0 + 8].copy_from_slice(b"UPX0\0\0\0\0");
        write_u32(&mut pe, sh0 + 8, 0x2000, Endian::Little);
        write_u32(&mut pe, sh0 + 12, 0x1000, Endian::Little);
        write_u32(&mut pe, sh0 + 16, 0, Endian::Little);
        write_u32(&mut pe, sh0 + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh0 + 36, 0xE000_0080, Endian::Little);

        let sh1 = sh0 + 40;
        pe[sh1..sh1 + 8].copy_from_slice(b"UPX1\0\0\0\0");
        write_u32(&mut pe, sh1 + 8, 0x1000, Endian::Little);
        write_u32(&mut pe, sh1 + 12, 0x3000, Endian::Little);
        write_u32(&mut pe, sh1 + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh1 + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh1 + 36, 0xE000_0040, Endian::Little);

        let sh2 = sh1 + 40;
        pe[sh2..sh2 + 8].copy_from_slice(b".rsrc\0\0\0");
        write_u32(&mut pe, sh2 + 8, 0x1000, Endian::Little);
        write_u32(&mut pe, sh2 + 12, 0x4000, Endian::Little);
        write_u32(&mut pe, sh2 + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh2 + 20, 0x400, Endian::Little);
        write_u32(&mut pe, sh2 + 36, 0xC000_0040, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse tight PE64");
        let oep_va = 0x40_14f0u64;
        let mut overlay = BTreeMap::new();
        for (i, &b) in [0x48u8, 0x83, 0xEC, 0x28, 0xC3].iter().enumerate() {
            overlay.insert(oep_va + i as u64, b);
        }
        let imports = vec![
            RecoveredImport {
                slot_va: 0x40_2000,
                thunk_va: None,
                library: "KERNEL32.dll".into(),
                symbol: "VirtualAlloc".into(),
                resolved_va: 0x7FF8_0010_0800,
            },
            RecoveredImport {
                slot_va: 0x40_2008,
                thunk_va: None,
                library: "kernel32.dll".into(),
                symbol: "VirtualAlloc".into(),
                resolved_va: 0x7FF8_0010_0800,
            },
            RecoveredImport {
                slot_va: 0x40_2010,
                thunk_va: None,
                library: "USER32.dll".into(),
                symbol: "Ordinal_42".into(),
                resolved_va: 0x7FF8_0030_0010,
            },
        ];
        let (rebuilt, report) = rebuild_unpacked_binary_with_options(
            &pe,
            &layout,
            &overlay,
            oep_va,
            &imports,
            &RebuildOptions::default(),
        )
        .expect("rebuild tight PE64");
        assert_eq!(report.format, "PE64");
        assert_eq!(report.imports_rebuilt, 2); // deduped VirtualAlloc + Ordinal_42
        assert_eq!(read_u32(&rebuilt, opt + 60, Endian::Little), Some(0x400));
        assert!(read_u32(&rebuilt, opt + 112 + 8, Endian::Little).unwrap() != 0);
        assert!(read_u32(&rebuilt, opt + 112 + 96, Endian::Little).unwrap() != 0);
        assert!(report.pdata_entries_rebuilt >= 1);
        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse expanded PE64");
        assert!(layout2.sections.iter().any(|s| s.name == ".idata2"));
        assert!(layout2.sections.iter().any(|s| s.name == ".pdata2"));
        assert!(
            layout2
                .libraries
                .iter()
                .any(|l| l.eq_ignore_ascii_case("kernel32.dll"))
        );
        assert!(
            layout2
                .libraries
                .iter()
                .any(|l| l.eq_ignore_ascii_case("user32.dll"))
        );
    }

    #[test]
    fn rebuild_pe32_materializes_virtual_section_expands_headers_and_rebuilds_idata2() {
        let mut pe = vec![0u8; 0x400];
        pe[0..2].copy_from_slice(b"MZ");
        write_u32(&mut pe, 0x3c, 0x80, Endian::Little);
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        write_u16(&mut pe, 0x84, 0x014c, Endian::Little); // x86
        write_u16(&mut pe, 0x86, 3, Endian::Little);
        write_u16(&mut pe, 0x94, 0xe0, Endian::Little); // PE32 opt header size
        write_u16(&mut pe, 0x96, 0x0102, Endian::Little);
        let opt = 0x98;
        write_u16(&mut pe, opt, 0x10b, Endian::Little); // PE32
        write_u32(&mut pe, opt + 16, 0x3000, Endian::Little);
        write_u32(&mut pe, opt + 28, 0x40_0000, Endian::Little); // ImageBase
        write_u32(&mut pe, opt + 32, 0x1000, Endian::Little);
        write_u32(&mut pe, opt + 36, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 56, 0x5000, Endian::Little);
        write_u32(&mut pe, opt + 60, 0x200, Endian::Little);
        write_u32(&mut pe, opt + 92, 16, Endian::Little);

        let sh0 = opt + 0xe0; // 0x178
        pe[sh0..sh0 + 8].copy_from_slice(b"UPX0\0\0\0\0");
        write_u32(&mut pe, sh0 + 8, 0x2000, Endian::Little);
        write_u32(&mut pe, sh0 + 12, 0x1000, Endian::Little);
        write_u32(&mut pe, sh0 + 16, 0, Endian::Little);
        write_u32(&mut pe, sh0 + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh0 + 36, 0xE000_0080, Endian::Little);

        let sh1 = sh0 + 40;
        pe[sh1..sh1 + 8].copy_from_slice(b"UPX1\0\0\0\0");
        write_u32(&mut pe, sh1 + 8, 0x1000, Endian::Little);
        write_u32(&mut pe, sh1 + 12, 0x3000, Endian::Little);
        write_u32(&mut pe, sh1 + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh1 + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh1 + 36, 0xE000_0040, Endian::Little);

        let sh2 = sh1 + 40;
        pe[sh2..sh2 + 8].copy_from_slice(b".rsrc\0\0\0");
        write_u32(&mut pe, sh2 + 8, 0x1000, Endian::Little);
        write_u32(&mut pe, sh2 + 12, 0x4000, Endian::Little);
        write_u32(&mut pe, sh2 + 16, 0x200, Endian::Little);
        write_u32(&mut pe, sh2 + 20, 0x200, Endian::Little);
        write_u32(&mut pe, sh2 + 36, 0xC000_0040, Endian::Little);

        let src = ByteSource::from(std::sync::Arc::<[u8]>::from(pe.as_slice()));
        let layout = parse(&src, None, None).expect("parse tight PE32");
        let oep_va = 0x40_1200u64;
        let mut overlay = BTreeMap::new();
        // `call dword ptr [0x402000]; ret`
        for (i, &b) in [0xFFu8, 0x15, 0x00, 0x20, 0x40, 0x00, 0xC3]
            .iter()
            .enumerate()
        {
            overlay.insert(oep_va + i as u64, b);
        }
        let imports = vec![RecoveredImport {
            slot_va: 0x40_2000,
            thunk_va: None,
            library: "kernel32.dll".into(),
            symbol: "ExitProcess".into(),
            resolved_va: 0x7600_1000,
        }];
        let (rebuilt, report) = rebuild_unpacked_binary_with_options(
            &pe,
            &layout,
            &overlay,
            oep_va,
            &imports,
            &RebuildOptions::default(),
        )
        .expect("rebuild tight PE32");
        assert_eq!(report.format, "PE32");
        assert_eq!(report.imports_rebuilt, 1);
        assert_eq!(report.iat_relocs_rewritten, 1);
        assert_eq!(read_u32(&rebuilt, opt + 60, Endian::Little), Some(0x400));
        let src2 = ByteSource::from(std::sync::Arc::<[u8]>::from(rebuilt.as_slice()));
        let layout2 = parse(&src2, None, None).expect("re-parse rebuilt PE32");
        assert_eq!(layout2.entry, Some(oep_va));
        let idata2 = layout2
            .sections
            .iter()
            .find(|s| s.name == ".idata2")
            .expect(".idata2");
        let upx0_raw = read_u32(&rebuilt, sh0 + 20, Endian::Little).unwrap() as usize;
        let patched_slot = u64::from(read_u32(&rebuilt, upx0_raw + 0x202, Endian::Little).unwrap());
        assert!(
            patched_slot >= idata2.address && patched_slot < idata2.address + idata2.size,
            "patched slot {patched_slot:#x} not in .idata2 [{:#x}..{:#x})",
            idata2.address,
            idata2.address + idata2.size
        );
    }
}
