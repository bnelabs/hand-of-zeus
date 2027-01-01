use super::{ExceptionCatch, ExceptionMechanism, ExceptionSite, Reader};
use gimli::{EndianSlice, Reader as DwarfReader, RunTimeEndian};
use std::ops::Range;
use zeus_core::arch::{Endian, Layout};

const PAGE_SIZE: usize = 4096;
const MAX_ENTRIES: usize = 500_000;
const NOT_FUNCTION_START: u32 = 0x8000_0000;

fn first_level_index(section: Reader<'_>) -> Option<Reader<'_>> {
    if section.u32(0) != Some(1) {
        return None;
    }
    let offset = section.u32(20)? as usize;
    let count = section.u32(24)? as usize;
    (2..=MAX_ENTRIES).contains(&count).then_some(())?;
    section.record(offset, count.checked_mul(12)?)
}

/// Compact-unwind locations are candidate starts. Linkers can coalesce adjacent encodings.
pub(super) fn function_offsets(section: Reader<'_>) -> Vec<u32> {
    let Some((index, common)) = first_level_index(section).and_then(|index| {
        let common = section.record(
            section.u32(4)? as usize,
            (section.u32(8)? as usize).checked_mul(4)?,
        )?;
        Some((index, common))
    }) else {
        return Vec::new();
    };

    let mut offsets = Vec::new();
    let mut remaining = MAX_ENTRIES;
    for at in (0..index.data.len().saturating_sub(12))
        .step_by(12)
        .take(MAX_ENTRIES)
    {
        if remaining == 0 {
            break;
        }
        let (Some(start), Some(end), Some(page_off)) =
            (index.u32(at), index.u32(at + 12), index.u32(at + 4))
        else {
            continue;
        };
        let page = page_off as usize;
        let Some(page) =
            section.record(page, PAGE_SIZE.min(section.data.len().saturating_sub(page)))
        else {
            continue;
        };
        if end <= start {
            continue;
        }
        let Some((entries, count)) = page
            .u16(4)
            .zip(page.u16(6))
            .map(|(offset, count)| (offset as usize, (count as usize).min(remaining)))
        else {
            continue;
        };
        remaining -= count;
        match page.u32(0) {
            Some(2) if entries >= 8 => {
                for at in (entries..).step_by(8).take(count) {
                    let Some((offset, encoding)) = page.u32(at).zip(page.u32(at + 4)) else {
                        break;
                    };
                    if (start..end).contains(&offset)
                        && encoding != 0
                        && encoding & NOT_FUNCTION_START == 0
                    {
                        offsets.push(offset);
                    }
                }
            }
            Some(3) if entries >= 12 => {
                let Some(local) = page
                    .u16(8)
                    .zip(page.u16(10))
                    .and_then(|(offset, count)| page.record(offset as usize, count as usize * 4))
                else {
                    continue;
                };
                let common_count = common.data.len() / 4;
                for at in (entries..).step_by(4).take(count) {
                    let Some(entry) = page.u32(at) else { break };
                    let Some(offset) = start.checked_add(entry & 0x00ff_ffff) else {
                        continue;
                    };
                    let index = (entry >> 24) as usize;
                    let encoding = if index < common_count {
                        common.u32(index * 4)
                    } else {
                        local.u32((index - common_count) * 4)
                    };
                    if (start..end).contains(&offset)
                        && encoding
                            .is_some_and(|value| value != 0 && value & NOT_FUNCTION_START == 0)
                    {
                        offsets.push(offset);
                    }
                }
            }
            _ => {}
        }
    }
    offsets
}

/// Read the call-site table owned by the function's compact-unwind entry.
fn macho_compact_lsda(file: &[u8], layout: &Layout, function_start: u64) -> Option<u64> {
    let base = layout.image_base?;
    let offset = u32::try_from(function_start.checked_sub(base)?).ok()?;
    let image = file.get(layout.slice.clone())?;
    let unwind = layout
        .sections
        .iter()
        .find(|section| section.name == "__unwind_info")?;
    let section = Reader {
        data: unwind.bytes(image),
        endian: layout.endian,
    };
    let index = first_level_index(section)?;
    let mut page = None;
    for at in (0..index.data.len() - 12).step_by(12) {
        if (index.u32(at)?..index.u32(at + 12)?).contains(&offset) {
            page = Some(at);
            break;
        }
    }
    let page = page?;
    let start = index.u32(page + 8)? as usize;
    let end = index.u32(page + 20)? as usize;
    let descriptions = section.record(start, end.checked_sub(start)?)?;
    if !descriptions.data.len().is_multiple_of(8) {
        return None;
    }
    let mut table = None;
    for at in (0..descriptions.data.len()).step_by(8) {
        if descriptions.u32(at)? == offset {
            if table.is_some() {
                return None;
            }
            table = Some(base.checked_add(u64::from(descriptions.u32(at + 4)?))?);
        }
    }
    table
}

pub fn exception_sites(
    file: &[u8],
    layout: &Layout,
    function: Range<u64>,
) -> Option<Vec<ExceptionSite>> {
    if layout.format != "Mach-O" {
        return None;
    }
    let table = macho_compact_lsda(file, layout, function.start)
        .or_else(|| layout.itanium_lsda.get(&function.start).copied())?;
    recover_sites(file, layout, function, table)
}

pub fn elf_exception_sites(
    file: &[u8],
    layout: &Layout,
    function: Range<u64>,
) -> Option<Vec<ExceptionSite>> {
    let table = *layout.itanium_lsda.get(&function.start)?;
    let end = *layout.unwind_ends.get(&function.start)?;
    recover_sites(file, layout, function.start..end, table)
}

fn recover_sites(
    file: &[u8],
    layout: &Layout,
    function: Range<u64>,
    table: u64,
) -> Option<Vec<ExceptionSite>> {
    let image = file.get(layout.slice.clone())?;
    let section = layout.sections.iter().find(|section| {
        (section.name == "__gcc_except_tab" || section.name.starts_with(".gcc_except_table"))
            && section.contains_file_address(table)
    })?;
    let first = usize::try_from(table - section.address).ok()?;
    let next = layout
        .itanium_lsda
        .values()
        .copied()
        .filter(|&next| next > table && section.contains_file_address(next))
        .min()
        .map_or(section.file_size, |next| (next - section.address) as usize);
    let data = section.bytes(image).get(first..next)?;
    let mut sites = parse_call_sites(data, layout.endian, layout.bits / 8, function, table)?;
    for catch in sites.iter_mut().flat_map(|site| &mut site.catches) {
        if let Some(reference) = catch.reference {
            let symbol = if catch.indirect && layout.format == "Mach-O" {
                crate::metadata::macho_got_import(file, layout, reference)
            } else {
                (|| {
                    let reference = if catch.indirect {
                        let ptr_val = layout.section(reference).and_then(|pointer| {
                            let offset =
                                usize::try_from(reference.checked_sub(pointer.address)?).ok()?;
                            Reader {
                                data: pointer.bytes(image),
                                endian: layout.endian,
                            }
                            .word(offset, layout.bits == 64)
                        });
                        match ptr_val {
                            Some(v) if v != 0 => v,
                            _ if layout.format == "ELF" => {
                                if let Some(got_name) = layout.elf_got_imports.get(&reference) {
                                    return Some(got_name.clone());
                                }
                                reference
                            }
                            _ => return None,
                        }
                    } else {
                        reference
                    };
                    layout
                        .symbols
                        .iter()
                        .find(|symbol| {
                            symbol.address == Some(reference)
                                && symbol.name.trim_start_matches('_').starts_with("ZTI")
                        })
                        .map(|symbol| symbol.name.clone())
                })()
            };
            catch.type_name = symbol
                .as_deref()
                .filter(|name| name.trim_start_matches('_').starts_with("ZTI"))
                .and_then(crate::demangle::demangle)
                .and_then(|name| name.strip_prefix("typeinfo for ").map(str::to_owned));
        }
    }
    Some(sites)
}

fn parse_call_sites(
    data: &[u8],
    endian: Endian,
    address_size: u8,
    function: Range<u64>,
    table: u64,
) -> Option<Vec<ExceptionSite>> {
    let endian = match endian {
        Endian::Little => RunTimeEndian::Little,
        Endian::Big => RunTimeEndian::Big,
    };
    let mut reader = EndianSlice::new(data, endian);
    // A default LPStart is relative to the function entry. Other bases require relocation data.
    if reader.read_u8().ok()? != 0xff {
        return None;
    }
    let type_encoding = reader.read_u8().ok()?;
    let type_end = if type_encoding == 0xff {
        data.len()
    } else {
        let relative = usize::try_from(reader.read_uleb128().ok()?).ok()?;
        (data.len() - reader.len()).checked_add(relative)?
    };
    let encoding = reader.read_u8().ok()?;
    let length = usize::try_from(reader.read_uleb128().ok()?).ok()?;
    let mut sites = reader.split(length).ok()?;
    let action_start = data.len() - reader.len();
    let actions = data.get(action_start..type_end)?;
    let mut result = Vec::new();
    let mut previous_end = function.start;
    let mut remaining = 4_096;
    while !sites.is_empty() {
        remaining = usize::checked_sub(remaining, 1)?;
        let start =
            function
                .start
                .checked_add(call_site_value(&mut sites, encoding, address_size)?)?;
        let end = start.checked_add(call_site_value(&mut sites, encoding, address_size)?)?;
        let landing = call_site_value(&mut sites, encoding, address_size)?;
        let action = sites.read_uleb128().ok()?;
        if start < previous_end || end > function.end {
            return None;
        }
        previous_end = end;
        if landing != 0 && end > start {
            let landing_pad = function.start.checked_add(landing)?;
            if !function.contains(&landing_pad) {
                return None;
            }
            let (filters, action_end) = action_filters(actions, endian, action)?;
            if type_encoding == 0xff && filters.iter().any(|&item| item != 0) {
                return None;
            }
            let catches = filters
                .iter()
                .copied()
                .filter(|&filter| filter > 0)
                .filter_map(|filter| {
                    decode_catch(
                        data,
                        endian,
                        address_size,
                        table,
                        type_end,
                        type_encoding,
                        action_start + action_end,
                        filter,
                    )
                })
                .collect();
            result.push(ExceptionSite {
                range: start..end,
                landing_pad,
                table,
                filters,
                catches,
                mechanism: ExceptionMechanism::Itanium,
            });
        }
    }
    Some(result)
}

fn call_site_value(
    reader: &mut EndianSlice<'_, RunTimeEndian>,
    encoding: u8,
    address_size: u8,
) -> Option<u64> {
    match encoding {
        0x00 => reader.read_address(address_size).ok(),
        0x01 => reader.read_uleb128().ok(),
        0x02 => reader.read_u16().ok().map(u64::from),
        0x03 => reader.read_u32().ok().map(u64::from),
        0x04 => reader.read_u64().ok(),
        0x09 => reader.read_sleb128().ok()?.try_into().ok(),
        0x0a => reader.read_i16().ok()?.try_into().ok(),
        0x0b => reader.read_i32().ok()?.try_into().ok(),
        0x0c => reader.read_i64().ok()?.try_into().ok(),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
fn decode_catch(
    data: &[u8],
    endian: RunTimeEndian,
    address_size: u8,
    table: u64,
    type_end: usize,
    encoding: u8,
    action_end: usize,
    filter: i64,
) -> Option<ExceptionCatch> {
    let format = encoding & 0x0f;
    let size = match format {
        0 => usize::from(address_size),
        2 | 0x0a => 2,
        3 | 0x0b => 4,
        4 | 0x0c => 8,
        _ => return None,
    };
    let at = type_end.checked_sub(usize::try_from(filter).ok()?.checked_mul(size)?)?;
    if at < action_end {
        return None;
    }
    let mut entry = EndianSlice::new(data.get(at..at.checked_add(size)?)?, endian);
    let raw = match format {
        0x0a => i64::from(entry.read_i16().ok()?) as u64,
        0x0b => i64::from(entry.read_i32().ok()?) as u64,
        0x0c => entry.read_i64().ok()? as u64,
        _ => call_site_value(&mut entry, format, address_size)?,
    };
    let reference = if raw == 0 {
        None
    } else {
        Some(match encoding & 0x70 {
            0 => raw,
            0x10 => {
                let base = table.checked_add(at as u64)?;
                if format >= 0x0a {
                    base.checked_add_signed(raw as i64)?
                } else {
                    base.checked_add(raw)?
                }
            }
            _ => return None,
        })
    };
    Some(ExceptionCatch {
        filter,
        reference,
        indirect: encoding & 0x80 != 0,
        type_name: None,
    })
}

fn action_filters(data: &[u8], endian: RunTimeEndian, action: u64) -> Option<(Vec<i64>, usize)> {
    if action == 0 {
        return Some((vec![0], 0));
    }
    let mut offset = usize::try_from(action - 1).ok()?;
    let mut filters = Vec::new();
    let mut seen = std::collections::BTreeSet::new();
    let mut end = 0;
    while seen.len() < 256 && seen.insert(offset) {
        let mut reader = EndianSlice::new(data.get(offset..)?, endian);
        filters.push(reader.read_sleb128().ok()?);
        let next_field = data.len() - reader.len();
        let relative = reader.read_sleb128().ok()?;
        end = end.max(data.len() - reader.len());
        if relative == 0 {
            return Some((filters, end));
        }
        offset = next_field.checked_add_signed(isize::try_from(relative).ok()?)?;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_the_landing_pad_and_rejects_truncated_or_cyclic_actions() {
        let data = [
            0xff, 0x9b, 0x11, 1, 8, 0x0c, 4, 0x1c, 1, 0x10, 0x24, 0, 0, 1, 0, 0, 0x48, 0x38, 0, 0,
        ];
        assert_eq!(
            parse_call_sites(&data, Endian::Little, 8, 0x5d8..0x60c, 0x838),
            Some(vec![ExceptionSite {
                range: 0x5e4..0x5e8,
                landing_pad: 0x5f4,
                table: 0x838,
                filters: vec![1],
                mechanism: ExceptionMechanism::Itanium,
                catches: vec![ExceptionCatch {
                    filter: 1,
                    reference: Some(0x4090),
                    indirect: true,
                    type_name: None
                }],
            },])
        );
        for cut in 0..data.len() {
            assert!(
                parse_call_sites(&data[..cut], Endian::Little, 8, 0x5d8..0x60c, 0x838).is_none()
            );
        }
        assert_eq!(action_filters(&[1, 0x7f], RunTimeEndian::Little, 1), None);
        assert_eq!(
            action_filters(&[1, 2, 0, 2, 0, 0], RunTimeEndian::Little, 1),
            Some((vec![1, 2], 5))
        );
    }

    #[test]
    fn reads_regular_and_compressed_pages_without_seeding_continuations() {
        let mut data = [0u8; 128];
        let mut word =
            |at: usize, value: u32| data[at..at + 4].copy_from_slice(&value.to_le_bytes());
        word(0, 1);
        word(4, 28);
        word(8, 1);
        word(20, 32);
        word(24, 3);
        word(28, 0x0100_0000);
        word(32, 0x1000);
        word(36, 72);
        word(44, 0x2000);
        word(48, 96);
        word(56, 0x3000);
        word(72, 2);
        word(76, (2 << 16) | 8);
        word(80, 0x1000);
        word(84, 0x0100_0000);
        word(88, 0x1010);
        word(92, NOT_FUNCTION_START | 0x0100_0000);
        word(96, 3);
        word(100, (2 << 16) | 12);
        word(104, (1 << 16) | 20);
        word(108, 0);
        word(112, (1 << 24) | 0x20);
        word(116, 0x0200_0000);

        let reader = Reader {
            data: &data,
            endian: Endian::Little,
        };
        assert_eq!(function_offsets(reader), vec![0x1000, 0x2000, 0x2020]);
        for length in 0..data.len() {
            let _ = function_offsets(Reader {
                data: &data[..length],
                ..reader
            });
        }
    }
}
