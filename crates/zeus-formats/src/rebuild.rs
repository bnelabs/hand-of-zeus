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
    arch::{Endian, Layout},
    sha256_hex,
};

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
pub struct RebuildReport {
    pub format: String,
    pub oep: u64,
    pub bytes_patched: usize,
    pub section_appended: bool,
    pub imports_rebuilt: usize,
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
    let slice_bytes = original.get(layout.slice.clone()).unwrap_or(original);
    match layout.format {
        "ELF" if layout.bits == 64 => {
            rebuild_elf64(slice_bytes, layout, memory_overlay, oep, imports)
        }
        "PE" if layout.bits == 64 => {
            rebuild_pe64(slice_bytes, layout, memory_overlay, oep, imports)
        }
        "Mach-O" if layout.bits == 64 => {
            rebuild_macho64(slice_bytes, layout, memory_overlay, oep, imports)
        }
        other => Err(format!(
            "Binary rebuild currently supports 64-bit ELF, PE, and Mach-O (got {other} {}-bit).",
            layout.bits
        )),
    }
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
            checksum_updated: false,
            signature_updated: false,
            sha256,
        },
    ))
}

// ============================================================================
// PE32+ (Win64) Rebuilder with IAT / Import Directory Reconstruction
// ============================================================================

fn rebuild_pe64(
    original: &[u8],
    layout: &Layout,
    memory_overlay: &BTreeMap<u64, u8>,
    oep: u64,
    imports: &[RecoveredImport],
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
    let size_of_headers =
        read_u32(original, opt_off + 60, Endian::Little).unwrap_or(0x400) as usize;
    let sec_table_off = opt_off + opt_size;

    let mut out = original.to_vec();
    let (mut bytes_patched, unmapped) =
        patch_overlay_into_sections(&mut out, layout, memory_overlay);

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

    // Append `.unpack` section if there are unmapped overlay bytes (e.g. VirtualAlloc buffer)
    if let Some((min_va, max_va, unpack_bytes)) = select_unpack_cluster(&unmapped, oep) {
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
    if !imports.is_empty() && sec_table_off + (cur_sec_count + 1) * 40 <= size_of_headers {
        let mut by_dll: BTreeMap<String, Vec<&RecoveredImport>> = BTreeMap::new();
        for imp in imports {
            by_dll.entry(imp.library.clone()).or_default().push(imp);
        }

        let idata_rva = next_rva as u32;
        let mut idata = Vec::new();
        let desc_count = by_dll.len();
        let desc_table_size = (desc_count + 1) * 20;
        idata.resize(desc_table_size, 0);

        for (dll_idx, (dll_name, items)) in by_dll.iter().enumerate() {
            let desc_off = dll_idx * 20;
            let ilt_rva = idata_rva + idata.len() as u32;
            let ilt_off = idata.len();
            idata.resize(ilt_off + (items.len() + 1) * 8, 0);

            let iat_rva = idata_rva + idata.len() as u32;
            let iat_off = idata.len();
            idata.resize(iat_off + (items.len() + 1) * 8, 0);

            let dll_name_rva = idata_rva + idata.len() as u32;
            idata.extend_from_slice(dll_name.as_bytes());
            idata.push(0);
            if idata.len() % 2 != 0 {
                idata.push(0);
            }

            for (j, imp) in items.iter().enumerate() {
                let ibn_rva = idata_rva + idata.len() as u32;
                idata.extend_from_slice(&0u16.to_le_bytes()); // Hint
                idata.extend_from_slice(imp.symbol.as_bytes());
                idata.push(0);
                if idata.len() % 2 != 0 {
                    idata.push(0);
                }
                write_u64(
                    &mut idata,
                    ilt_off + j * 8,
                    u64::from(ibn_rva),
                    Endian::Little,
                );
                write_u64(
                    &mut idata,
                    iat_off + j * 8,
                    u64::from(ibn_rva),
                    Endian::Little,
                );
                imports_rebuilt += 1;
            }

            // If all items share an existing contiguous slot region? Otherwise point FirstThunk to `iat_rva`
            write_u32(&mut idata, desc_off, ilt_rva, Endian::Little);
            write_u32(&mut idata, desc_off + 12, dll_name_rva, Endian::Little);
            write_u32(&mut idata, desc_off + 16, iat_rva, Endian::Little);
        }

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

        // Point DataDirectory[1] (Import Table) to .idata2
        let num_dirs = read_u32(&out, opt_off + 108, Endian::Little).unwrap_or(0);
        if num_dirs >= 2 && opt_off + 112 + 16 <= out.len() {
            write_u32(&mut out, opt_off + 112 + 8, idata_rva, Endian::Little);
            write_u32(
                &mut out,
                opt_off + 112 + 12,
                desc_table_size as u32,
                Endian::Little,
            );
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
) -> Result<(Vec<u8>, RebuildReport), String> {
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_SEGMENT_64: u32 = 0x19;
    const LC_MAIN: u32 = 0x8000_0028;

    if original.len() < 32 || read_u32(original, 0, Endian::Little) != Some(MH_MAGIC_64) {
        return Err("Invalid 64-bit little-endian Mach-O header.".into());
    }
    let endian = Endian::Little;
    let mut out = original.to_vec();
    let (bytes_patched, _) = patch_overlay_into_sections(&mut out, layout, memory_overlay);

    let ncmds = read_u32(&out, 16, endian).unwrap_or(0);
    let sizeofcmds = read_u32(&out, 20, endian).unwrap_or(0) as usize;
    let cmds_end = 32usize.saturating_add(sizeofcmds).min(out.len());

    let mut text_vmaddr = None::<u64>;
    let mut oep_fileoff = None::<u64>;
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
            if segname.starts_with(b"__TEXT") {
                text_vmaddr = Some(vmaddr);
            }
            if vmsize > 0 && oep >= vmaddr && oep < vmaddr.saturating_add(vmsize) {
                oep_fileoff = Some(fileoff + (oep - vmaddr));
                let maxprot = read_u32(&out, cursor + 56, endian).unwrap_or(0);
                let initprot = read_u32(&out, cursor + 60, endian).unwrap_or(0);
                write_u32(&mut out, cursor + 56, maxprot | 5, endian);
                write_u32(&mut out, cursor + 60, initprot | 5, endian);

                let nsects = read_u32(&out, cursor + 64, endian).unwrap_or(0) as usize;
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

    if let Some(entry_off) = text_vmaddr
        .and_then(|base| oep.checked_sub(base))
        .or(oep_fileoff)
    {
        let mut c2 = 32usize;
        for _ in 0..ncmds.min(4096) {
            if c2 + 8 > cmds_end {
                break;
            }
            let cmd = read_u32(&out, c2, endian).unwrap_or(0);
            let cmdsize = read_u32(&out, c2 + 4, endian).unwrap_or(0) as usize;
            if cmdsize < 8 || c2 + cmdsize > cmds_end {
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
            oep,
            bytes_patched,
            section_appended: false,
            imports_rebuilt: imports.len(),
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
}
