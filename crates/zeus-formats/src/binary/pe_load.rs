use super::{Architecture, Endian, Layout, Reader, pe_unwind::record};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
use zeus_core::arch::{PeExport, PeExportTarget, PeSymbol};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PePageRegion {
    pub range: Range<u64>,
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// Return page-aligned virtual memory protection regions for a PE32+ x86-64 image.
pub fn pe64_page_regions(data: &[u8], layout: &Layout) -> Vec<PePageRegion> {
    if layout.format != "PE" || layout.bits != 64 || layout.architecture != Architecture::X86_64 {
        return Vec::new();
    }
    let Some(base) = layout.image_base else {
        return Vec::new();
    };
    let Some(image) = data.get(layout.slice.clone()) else {
        return Vec::new();
    };
    let file = Reader {
        data: image,
        endian: Endian::Little,
    };
    let Some(pe_offset) = file.u32(0x3c).map(|v| v as usize) else {
        return Vec::new();
    };
    if file.bytes(pe_offset, 4) != Some(b"PE\0\0") {
        return Vec::new();
    }
    let Some(coff) = file.record(pe_offset + 4, 20) else {
        return Vec::new();
    };
    let section_count = coff.u16(2).unwrap_or(0) as usize;
    let opt_size = coff.u16(16).unwrap_or(0) as usize;
    let Some(optional) = file.record(pe_offset + 24, opt_size) else {
        return Vec::new();
    };
    if optional.u16(0) != Some(0x20b) {
        return Vec::new();
    }
    let size_of_headers = u64::from(optional.u32(60).unwrap_or(0x400));
    let Some(table) = file.record(pe_offset + 24 + opt_size, section_count * 40) else {
        return Vec::new();
    };
    let mut regions = Vec::with_capacity(section_count + 1);
    let mut first_section = None::<u64>;
    for index in 0..section_count {
        let Some(section) = table.record(index * 40, 40) else {
            break;
        };
        let virtual_size = u64::from(section.u32(8).unwrap_or(0));
        let rva = u64::from(section.u32(12).unwrap_or(0));
        let raw_size = u64::from(section.u32(16).unwrap_or(0));
        let flags = section.u32(36).unwrap_or(0);
        let mapped_size = (if virtual_size != 0 {
            virtual_size
        } else {
            raw_size
        })
        .next_multiple_of(0x1000);
        if mapped_size == 0 {
            continue;
        }
        let Some(start) = base.checked_add(rva) else {
            continue;
        };
        let Some(end) = start.checked_add(mapped_size) else {
            continue;
        };
        if rva != 0 {
            first_section = Some(first_section.map_or(start, |cur| cur.min(start)));
        }
        let write = flags & 0x8000_0000 != 0;
        let execute = flags & 0x2000_0000 != 0;
        let read = flags & (0x4000_0000 | 0x8000_0000 | 0x2000_0000) != 0;
        regions.push(PePageRegion {
            range: start..end,
            read,
            write,
            execute,
        });
    }
    let header_size = size_of_headers.max(1).next_multiple_of(0x1000);
    if let Some(mut header_end) = base.checked_add(header_size) {
        if let Some(first) = first_section
            && first > base
        {
            header_end = header_end.min(first);
        }
        if header_end > base {
            regions.push(PePageRegion {
                range: base..header_end,
                read: true,
                write: false,
                execute: false,
            });
        }
    }
    regions.sort_by_key(|region| region.range.start);
    regions
}

pub(super) fn exports(image: &[u8], layout: &Layout, directory: u32, size: u32) -> Vec<PeExport> {
    let Some(base) = layout.image_base else {
        return Vec::new();
    };
    let Some(end) = directory
        .checked_add(size)
        .filter(|_| directory != 0 && size >= 40)
    else {
        return Vec::new();
    };
    let view = |rva: u32| record(image, layout, base.checked_add(u64::from(rva))?);
    let Some(header) = view(directory).and_then(|reader| reader.record(0, 40)) else {
        return Vec::new();
    };
    let (
        Some(ordinal_base),
        Some(raw_count),
        Some(raw_name_count),
        Some(addr_rva),
        Some(ptr_rva),
        Some(ord_rva),
    ) = (
        header.u32(16),
        header.u32(20),
        header.u32(24),
        header.u32(28),
        header.u32(32),
        header.u32(36),
    )
    else {
        return Vec::new();
    };
    let count = (raw_count as usize).min(500_000);
    let name_count = (raw_name_count as usize).min(500_000);
    let Some(addresses) = view(addr_rva) else {
        return Vec::new();
    };
    let string = |rva: u32, limit: usize| {
        let bytes = view(rva)?.data;
        let end = bytes
            .iter()
            .take(limit.min(4096))
            .position(|&byte| byte == 0)?;
        (end != 0).then(|| String::from_utf8_lossy(&bytes[..end]).into_owned())
    };
    let mut names = BTreeMap::<usize, Vec<String>>::new();
    if let (Some(pointers), Some(indices)) = (view(ptr_rva), view(ord_rva)) {
        for index in 0..name_count {
            let Some(slot) = indices.u16(index * 2).map(usize::from) else {
                break;
            };
            if slot < count
                && let Some(name) = pointers.u32(index * 4).and_then(|rva| string(rva, 4096))
            {
                names.entry(slot).or_default().push(name);
            }
        }
    }
    let mut result = Vec::new();
    for index in 0..count {
        let Some(rva) = addresses.u32(index * 4) else {
            break;
        };
        if rva == 0 {
            continue;
        }
        let Some(ordinal) = ordinal_base.checked_add(index as u32) else {
            break;
        };
        let target = if (directory..end).contains(&rva) {
            let Some(text) = string(rva, (end - rva) as usize) else {
                continue;
            };
            let Some((library, label)) = text.rsplit_once('.') else {
                continue;
            };
            if library.is_empty() || label.is_empty() {
                continue;
            }
            let symbol = if let Some(ordinal) = label.strip_prefix('#') {
                let Ok(ordinal) = ordinal.parse() else {
                    continue;
                };
                PeSymbol::Ordinal(ordinal)
            } else {
                PeSymbol::Name(label.to_owned())
            };
            PeExportTarget::Forward {
                library: library.to_owned(),
                symbol,
            }
        } else {
            let Some(address) = base.checked_add(u64::from(rva)) else {
                continue;
            };
            if layout.section(address).is_none() {
                continue;
            }
            PeExportTarget::Address(address)
        };
        result.push(PeExport {
            ordinal,
            names: names.remove(&index).unwrap_or_default(),
            target,
        });
    }
    result
}

/// Return the load reservation for a PE32+ x86-64 image, including unbacked gaps.
pub fn pe64_mapped_range(layout: &Layout) -> Option<Range<u64>> {
    if layout.format != "PE" || layout.bits != 64 || layout.architecture != Architecture::X86_64 {
        return None;
    }
    let base = layout.image_base?;
    let size = layout.pe_image_size?;
    let end = base.checked_add(size)?;
    if base < 0x10000
        || !base.is_multiple_of(0x10000)
        || end > 0x8000_0000_0000
        || layout.sections.iter().any(|section| {
            section.address < base
                || section.size > end.saturating_sub(section.address)
                || section.address >= end
        })
    {
        return None;
    }
    Some(base..end)
}

/// Rebase a validated x64 PE using its base relocation directory. File offsets remain stable.
pub fn rebase_pe64(data: &[u8], layout: &Layout, base: u64) -> Result<Vec<u8>, String> {
    let mapped = pe64_mapped_range(layout).ok_or("Invalid Win64 PE image reservation.")?;
    let size = mapped.end - mapped.start;
    if base < 0x10000 || !base.is_multiple_of(0x10000) || base > 0x8000_0000_0000 - size {
        return Err("Invalid destination Win64 PE image reservation.".into());
    }
    if layout.slice != (0..data.len()) {
        return Err("PE rebasing requires the complete image bytes.".into());
    }
    let file = Reader {
        data,
        endian: Endian::Little,
    };
    let header = file.u32(0x3c).ok_or("Missing PE header location.")? as usize;
    if file.u16(header + 22).is_none_or(|flags| flags & 1 != 0) {
        return Err("PE image has stripped base relocations.".into());
    }
    let mut bytes = data.to_vec();
    let delta = base.wrapping_sub(mapped.start);
    if layout.pe_base_relocations.is_some() {
        visit_dir64(data, layout, mapped.start, |_, offset, value| {
            bytes[offset..offset + 8].copy_from_slice(&value.wrapping_add(delta).to_le_bytes());
        })?;
    }
    // RVAs in the import, exception and relocation tables remain unchanged.
    let base_offset = header + 48;
    bytes
        .get_mut(base_offset..base_offset + 8)
        .ok_or("Missing PE image base field.")?
        .copy_from_slice(&base.to_le_bytes());
    Ok(bytes)
}

/// File-backed code addresses stored in DIR64-relocated data.
pub fn pe64_relocated_code_targets(data: &[u8], layout: &Layout) -> BTreeSet<u64> {
    let mut targets = BTreeSet::new();
    let Some(base) = pe64_mapped_range(layout).map(|mapped| mapped.start) else {
        return targets;
    };
    let result = visit_dir64(data, layout, base, |address, _, value| {
        let points_inside_unwind_range = layout
            .unwind_ends
            .range(..value)
            .next_back()
            .is_some_and(|(_, &end)| value < end);
        if !points_inside_unwind_range
            && layout
                .section(address)
                .is_some_and(|section| !section.executable)
            && layout
                .section(value)
                .is_some_and(|section| section.executable && section.contains_file_address(value))
        {
            targets.insert(value);
        }
    });
    if result.is_err() {
        targets.clear();
    }
    targets
}

fn visit_dir64(
    data: &[u8],
    layout: &Layout,
    base: u64,
    mut visit: impl FnMut(u64, usize, u64),
) -> Result<(), String> {
    let directory = layout
        .pe_base_relocations
        .clone()
        .ok_or("PE image has no base relocation directory.")?;
    let directory_len = directory.len();
    let file = Reader {
        data,
        endian: Endian::Little,
    };
    let offset = layout
        .slice
        .start
        .checked_add(directory.start)
        .ok_or("Invalid PE base relocation directory.")?;
    let relocations = file
        .record(offset, directory_len)
        .ok_or("Invalid PE base relocation directory.")?;
    let mut patched = BTreeSet::new();
    let mut cursor = 0;
    while cursor < directory_len {
        let block_error = || format!("Invalid PE base relocation block at 0x{cursor:X}.");
        let page = relocations
            .u32(cursor)
            .filter(|page| page.is_multiple_of(4096))
            .ok_or_else(block_error)?;
        let length = relocations
            .u32(cursor + 4)
            .filter(|length| *length >= 8 && length.is_multiple_of(4))
            .ok_or_else(block_error)? as usize;
        let block = relocations.record(cursor, length).ok_or_else(block_error)?;
        for index in (8..length).step_by(2) {
            let entry = block.u16(index).ok_or_else(block_error)?;
            match entry >> 12 {
                0 => continue,
                10 => {}
                kind => return Err(format!("Unsupported Win64 PE relocation type {kind}.")),
            }
            let address = base + u64::from(page) + u64::from(entry & 0xfff);
            let offset = layout
                .file_offset(address)
                .filter(|offset| offset.checked_add(7) == layout.file_offset(address + 7))
                .ok_or_else(|| format!("PE relocation at 0x{address:X} has no backing bytes."))?;
            if patched
                .range(offset.saturating_sub(7)..=offset + 7)
                .next()
                .is_some()
            {
                return Err(format!("Overlapping PE relocations at 0x{address:X}."));
            }
            patched.insert(offset);
            let value = file.word(offset, true).ok_or_else(block_error)?;
            visit(address, offset, value);
        }
        cursor += length;
    }
    Ok(())
}
