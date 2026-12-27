//! Windows x64 language exception tables referenced by validated UNWIND_INFO records.

use super::{ExceptionMechanism, ExceptionSite, Reader, pe_cpp};
use std::ops::Range;
use zeus_core::arch::{Architecture, Endian, Layout, SymbolKind};

const MAX_SCOPES: usize = 4096;
const MAX_CHAIN_LENGTH: usize = 16;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct PeCustomHandler {
    pub personality: u64,
    pub handler_data: u64,
    pub function_entry: Option<u64>,
    pub image_base: u64,
    pub flags: u8,
    pub frame: u8,
}

struct UnwindRecord<'a> {
    info: Reader<'a>,
    unwind: u64,
    payload: usize,
    primary: u64,
    frame: u8,
    flags: u8,
}

#[derive(PartialEq)]
enum ScopeUse {
    Discovery,
    Analysis,
    Dispatch,
}

pub fn runtime_segment(layout: &Layout, address: u64) -> Option<u64> {
    let (&start, _) = layout.pe_unwind_info.range(..=address).next_back()?;
    (address < *layout.unwind_ends.get(&start)?).then_some(start)
}

pub fn shared_runtime_frame(file: &[u8], layout: &Layout, from: u64, to: u64) -> bool {
    let frame = || {
        let image = file.get(layout.slice.clone())?;
        let base = layout.image_base?;
        let source = runtime_segment(layout, from)?;
        let target = runtime_segment(layout, to)?;
        let primary = unwind_record(image, layout, base, source)?.primary;
        Some(executable(layout, to) && in_runtime_frame(image, layout, base, primary, target))
    };
    frame().unwrap_or(false)
}

fn in_runtime_frame(image: &[u8], layout: &Layout, base: u64, primary: u64, segment: u64) -> bool {
    unwind_record(image, layout, base, segment).is_some_and(|record| record.primary == primary)
}

/// Header fields needed to dispatch the language handler of a runtime segment.
pub fn dispatch_header(file: &[u8], layout: &Layout, function: u64) -> Option<(u8, u8)> {
    let image = file.get(layout.slice.clone())?;
    let record = unwind_record(image, layout, layout.image_base?, function)?;
    Some((record.flags, record.frame))
}

/// Resolve a non-CRT custom language exception handler from a Win64 `.pdata`/`.xdata` entry.
pub fn custom_handler(file: &[u8], layout: &Layout, segment: u64) -> Option<PeCustomHandler> {
    let image = file.get(layout.slice.clone())?;
    custom_handler_in_image(image, layout, segment)
}

fn custom_handler_in_image(image: &[u8], layout: &Layout, segment: u64) -> Option<PeCustomHandler> {
    if layout.format != "PE" || layout.architecture != Architecture::X86_64 {
        return None;
    }
    let base = layout.image_base?;
    let UnwindRecord {
        info,
        unwind,
        payload,
        frame,
        flags: flags @ 1..=3,
        ..
    } = unwind_record(image, layout, base, segment)?
    else {
        return None;
    };
    let personality = base.checked_add(u64::from(info.u32(payload)?))?;
    if !executable(layout, personality)
        || personality_language(image, layout, personality).is_some()
    {
        return None;
    }
    let handler_data = unwind.checked_add((payload + 4) as u64)?;
    let function_entry = runtime_function_address(image, layout, base, segment);
    Some(PeCustomHandler {
        personality,
        handler_data,
        function_entry,
        image_base: base,
        flags,
        frame,
    })
}

/// Single `.pdata` / `.xdata` pass collecting C SEH filters/finally pads and custom
/// personality handlers that have no `.pdata` entry or direct call of their own.
pub(super) fn collect_exception_funclets_and_handlers(image: &[u8], layout: &Layout) -> Vec<u64> {
    if layout.format != "PE" || layout.architecture != Architecture::X86_64 {
        return Vec::new();
    }
    let Some(base) = layout.image_base else {
        return Vec::new();
    };
    let mut out = Vec::new();
    let mut last_sec_idx: Option<usize> = None;
    for (&start, &unwind) in &layout.pe_unwind_info {
        if unwind == 0 {
            continue;
        }
        let Some(info) = record_with_hint(image, layout, unwind, &mut last_sec_idx) else {
            continue;
        };
        let Some(&head) = info.data.first() else {
            continue;
        };
        if !matches!(head & 7, 1 | 2) {
            continue;
        }
        let flags = head >> 3;
        if flags == 0 {
            continue;
        }
        let record = if (1..=3).contains(&flags) {
            let (Some(&slot_byte), Some(&frame)) = (info.data.get(2), info.data.get(3)) else {
                continue;
            };
            let slots = usize::from(slot_byte).next_multiple_of(2);
            let payload = 4 + slots * 2;
            UnwindRecord {
                info,
                unwind,
                payload,
                primary: start,
                frame,
                flags,
            }
        } else if flags == 4 {
            let Some(chained) =
                unwind_record_with_hint(image, layout, base, start, &mut last_sec_idx)
            else {
                continue;
            };
            if !(1..=3).contains(&chained.flags) {
                continue;
            }
            chained
        } else {
            continue;
        };
        let Some(personality_rva) = record.info.u32(record.payload) else {
            continue;
        };
        let Some(personality) = base.checked_add(u64::from(personality_rva)) else {
            continue;
        };
        if !executable(layout, personality) {
            continue;
        }
        match personality_language(image, layout, personality) {
            None => out.push(personality),
            Some(Personality::C) => {
                let Some(&end) = layout.unwind_ends.get(&start) else {
                    continue;
                };
                if let Some(sites) = parse_c_exception_sites(
                    image,
                    layout,
                    base,
                    start..end,
                    record.primary,
                    &record.info,
                    record.unwind,
                    record.payload,
                    personality,
                    ScopeUse::Discovery,
                ) {
                    for site in sites {
                        let candidate = match site.mechanism {
                            ExceptionMechanism::WindowsExcept { filter, .. } => filter,
                            ExceptionMechanism::WindowsFinally { .. } => Some(site.landing_pad),
                            _ => None,
                        };
                        if let Some(address) = candidate
                            && runtime_segment(layout, address).is_none()
                        {
                            out.push(address);
                        }
                    }
                }
            }
            Some(Personality::Cpp(_)) => {}
        }
    }
    out
}

fn runtime_function_address(image: &[u8], layout: &Layout, base: u64, segment: u64) -> Option<u64> {
    let target_rva = u32::try_from(segment.checked_sub(base)?).ok()?;
    let file = Reader {
        data: image,
        endian: Endian::Little,
    };
    let pe_offset = file.u32(0x3c)? as usize;
    if file.bytes(pe_offset, 4) != Some(b"PE\0\0") {
        return None;
    }
    let coff = file.record(pe_offset + 4, 20)?;
    let opt_size = coff.u16(16)? as usize;
    let optional = file.record(pe_offset + 24, opt_size)?;
    if optional.u16(0) != Some(0x20b) {
        return None;
    }
    let dir_count = optional.u32(108).unwrap_or(0);
    let (dir_va, dir_bytes, dir_len) = if dir_count > 3
        && let Some(pdata_rva) = optional.u32(112 + 24).filter(|&rva| rva != 0)
        && let Some(pdata_size) = optional.u32(112 + 28).filter(|&sz| sz >= 12)
        && let Some(dir_va) = base.checked_add(u64::from(pdata_rva))
        && let Some(reader) = record(image, layout, dir_va)
    {
        (dir_va, reader, (pdata_size as usize).min(reader.data.len()))
    } else {
        let pdata = layout.sections.iter().find(|s| s.name == ".pdata")?;
        let dir_bytes = Reader {
            data: pdata.bytes(image),
            endian: Endian::Little,
        };
        (
            pdata.address,
            dir_bytes,
            pdata.file_size.min(dir_bytes.data.len()),
        )
    };
    let count = (dir_len / 12).min(500_000);
    let mut lo = 0usize;
    let mut hi = count;
    while lo < hi {
        let mid = lo + (hi - lo) / 2;
        let entry = dir_bytes.record(mid * 12, 12)?;
        let begin = entry.u32(0)?;
        match begin.cmp(&target_rva) {
            std::cmp::Ordering::Less => lo = mid + 1,
            std::cmp::Ordering::Greater => hi = mid,
            std::cmp::Ordering::Equal => return dir_va.checked_add((mid * 12) as u64),
        }
    }
    for idx in 0..count {
        let entry = dir_bytes.record(idx * 12, 12)?;
        if entry.u32(0) == Some(target_rva) {
            return dir_va.checked_add((idx * 12) as u64);
        }
    }
    None
}

pub fn exception_sites(
    file: &[u8],
    layout: &Layout,
    function: Range<u64>,
) -> Option<Vec<ExceptionSite>> {
    exception_sites_in_image(file.get(layout.slice.clone())?, layout, function)
}

pub fn exception_sites_in_image(
    image: &[u8],
    layout: &Layout,
    function: Range<u64>,
) -> Option<Vec<ExceptionSite>> {
    read_exception_sites(image, layout, function, ScopeUse::Analysis)
}

/// Resolve C++ exception state using the PE runtime function rather than an inferred body.
pub fn cpp_frame(
    file: &[u8],
    layout: &Layout,
    segment: u64,
    control_pc: u64,
) -> Option<Result<pe_cpp::WindowsCppFrame, &'static str>> {
    if layout.format != "PE" || layout.architecture != Architecture::X86_64 {
        return None;
    }
    let image = file.get(layout.slice.clone())?;
    let base = layout.image_base?;
    let UnwindRecord {
        info,
        payload: offset,
        flags: 1..=3,
        ..
    } = unwind_record(image, layout, base, segment)?
    else {
        return None;
    };
    let personality = base.checked_add(u64::from(info.u32(offset)?))?;
    let Personality::Cpp(version) = personality_language(image, layout, personality)? else {
        return None;
    };
    // The resolved record supplies the handler data. The active segment
    // supplies the PC range and the base for segment-relative EH4 state.
    let end = *layout.unwind_ends.get(&segment)?;
    let frame = info
        .u32(offset + 4)
        .filter(|rva| *rva != 0)
        .and_then(|rva| {
            let table = base.checked_add(u64::from(rva))?;
            let range = segment..end;
            if !range.contains(&control_pc) {
                return None;
            }
            pe_cpp::active_frame(image, layout, range, control_pc, version, table)
        });
    Some(frame.ok_or("invalid or unavailable Windows C++ exception state"))
}

/// Read C SEH scopes for instruction discovery within one runtime segment.
pub fn c_exception_sites_in_image(
    image: &[u8],
    layout: &Layout,
    function: Range<u64>,
) -> Option<Vec<ExceptionSite>> {
    read_exception_sites(image, layout, function, ScopeUse::Discovery)
}

/// Read the original C scope ranges for dispatch and unwind containment checks.
pub fn c_dispatch_sites(file: &[u8], layout: &Layout, segment: u64) -> Option<Vec<ExceptionSite>> {
    let image = file.get(layout.slice.clone())?;
    let end = *layout.unwind_ends.get(&segment)?;
    read_exception_sites(image, layout, segment..end, ScopeUse::Dispatch)
}

fn read_exception_sites(
    image: &[u8],
    layout: &Layout,
    function: Range<u64>,
    usage: ScopeUse,
) -> Option<Vec<ExceptionSite>> {
    if layout.format != "PE" || layout.architecture != Architecture::X86_64 {
        return None;
    }
    let base = layout.image_base?;
    let UnwindRecord {
        info,
        unwind,
        payload,
        primary,
        flags: 1..=3,
        ..
    } = unwind_record(image, layout, base, function.start)?
    else {
        return None;
    };
    let personality = base.checked_add(u64::from(info.u32(payload)?))?;
    if !executable(layout, personality) {
        return None;
    }
    let language = personality_language(image, layout, personality)?;
    let _ = unwind.checked_add((payload + 4) as u64)?;
    let site_end = *layout.unwind_ends.get(&function.start)?;
    if let Personality::Cpp(version) = language {
        if usage != ScopeUse::Analysis {
            return None;
        }
        let info_address = info
            .u32(payload + 4)
            .filter(|rva| *rva != 0)
            .and_then(|rva| base.checked_add(u64::from(rva)))?;
        return pe_cpp::exception_sites(
            image,
            layout,
            function.start..site_end,
            personality,
            version,
            info_address,
        );
    }
    parse_c_exception_sites(
        image,
        layout,
        base,
        function,
        primary,
        &info,
        unwind,
        payload,
        personality,
        usage,
    )
}

#[allow(clippy::too_many_arguments)]
fn parse_c_exception_sites(
    image: &[u8],
    layout: &Layout,
    base: u64,
    function: Range<u64>,
    primary: u64,
    info: &Reader<'_>,
    unwind: u64,
    payload: usize,
    personality: u64,
    usage: ScopeUse,
) -> Option<Vec<ExceptionSite>> {
    let table = unwind.checked_add((payload + 4) as u64)?;
    let site_end = *layout.unwind_ends.get(&function.start)?;
    let count = usize::try_from(info.u32(payload + 4)?).ok()?;
    if count > MAX_SCOPES {
        return None;
    }
    let rows = info.bytes(payload + 8, count * 16)?;
    let mut result = Vec::with_capacity(count);
    for row in rows.as_chunks::<16>().0 {
        let scope = Reader {
            data: row,
            endian: Endian::Little,
        };
        let address = |offset| base.checked_add(u64::from(scope.u32(offset)?));
        let begin = address(0)?;
        let end = address(4)?;
        if end <= begin || !executable(layout, begin) || !executable(layout, end - 1) {
            return None;
        }
        // The same scope table can describe multiple chained runtime segments.
        if end <= function.start || begin >= site_end {
            continue;
        }
        let range = if usage == ScopeUse::Dispatch {
            begin..end
        } else {
            begin.max(function.start)..end.min(site_end)
        };
        let handler = scope.u32(8)?;
        let (landing_pad, mechanism) = if scope.u32(12)? == 0 {
            let handler = address(8)?;
            if scope.u32(8)? <= 1 || !executable(layout, handler) {
                return None;
            }
            (handler, ExceptionMechanism::WindowsFinally { personality })
        } else {
            let landing = address(12)?;
            if !executable(layout, landing) {
                return None;
            }
            if !(function.start..site_end).contains(&landing)
                && !runtime_segment(layout, landing)
                    .is_some_and(|segment| in_runtime_frame(image, layout, base, primary, segment))
            {
                return None;
            }
            let filter = if handler == 1 {
                None
            } else {
                let handler = address(8)?;
                if scope.u32(8)? == 0 || !executable(layout, handler) {
                    return None;
                }
                Some(handler)
            };
            (
                landing,
                ExceptionMechanism::WindowsExcept {
                    personality,
                    filter,
                },
            )
        };
        result.push(ExceptionSite {
            range,
            landing_pad,
            table,
            filters: Vec::new(),
            catches: Vec::new(),
            mechanism,
        });
    }
    Some(result)
}

fn unwind_record<'a>(
    image: &'a [u8],
    layout: &'a Layout,
    base: u64,
    start: u64,
) -> Option<UnwindRecord<'a>> {
    unwind_record_with_hint(image, layout, base, start, &mut None)
}

fn unwind_record_with_hint<'a>(
    image: &'a [u8],
    layout: &'a Layout,
    base: u64,
    mut start: u64,
    last_sec_idx: &mut Option<usize>,
) -> Option<UnwindRecord<'a>> {
    let mut seen = Vec::new();
    let mut initial_frame = None;
    for _ in 0..MAX_CHAIN_LENGTH {
        let unwind = *layout.pe_unwind_info.get(&start)?;
        if seen.contains(&start) {
            return None;
        }
        let info = record_with_hint(image, layout, unwind, last_sec_idx)?;
        let head = *info.data.first()?;
        if !matches!(head & 7, 1 | 2) {
            return None;
        }
        let frame = *info.data.get(3)?;
        if *initial_frame.get_or_insert(frame) != frame {
            return None;
        }
        let slots = usize::from(*info.data.get(2)?).next_multiple_of(2);
        let payload = 4 + slots * 2;
        let flags = head >> 3;
        match flags {
            0..=3 => {
                return Some(UnwindRecord {
                    info,
                    unwind,
                    payload,
                    primary: start,
                    frame,
                    flags,
                });
            }
            4 => {
                let begin = base.checked_add(u64::from(info.u32(payload)?))?;
                let end = base.checked_add(u64::from(info.u32(payload + 4)?))?;
                let next = base.checked_add(u64::from(info.u32(payload + 8)?))?;
                if layout.unwind_ends.get(&begin) != Some(&end)
                    || layout.pe_unwind_info.get(&begin) != Some(&next)
                {
                    return None;
                }
                seen.push(start);
                start = begin;
            }
            _ => return None,
        }
    }
    None
}

pub(super) fn executable(layout: &Layout, address: u64) -> bool {
    layout.sections.iter().any(|section| {
        section.executable && section.contains(address) && section.contains_file_address(address)
    })
}

pub(super) fn record<'a>(image: &'a [u8], layout: &'a Layout, address: u64) -> Option<Reader<'a>> {
    record_with_hint(image, layout, address, &mut None)
}

fn record_with_hint<'a>(
    image: &'a [u8],
    layout: &'a Layout,
    address: u64,
    last_sec_idx: &mut Option<usize>,
) -> Option<Reader<'a>> {
    let section = if let Some(idx) = *last_sec_idx
        && let Some(sec) = layout.sections.get(idx)
        && sec.contains_file_address(address)
    {
        sec
    } else {
        let idx = layout
            .sections
            .iter()
            .position(|section| section.contains_file_address(address))?;
        *last_sec_idx = Some(idx);
        &layout.sections[idx]
    };
    let offset = usize::try_from(address - section.address).ok()?;
    Some(Reader {
        data: section.bytes(image).get(offset..)?,
        endian: Endian::Little,
    })
}

enum Personality {
    C,
    Cpp(u8),
}

fn personality_tag(name: &str) -> Option<u8> {
    match name.rsplit('!').next()? {
        "__C_specific_handler" => Some(1),
        "__CxxFrameHandler3" | "__GSHandlerCheck_EH" => Some(2),
        "__CxxFrameHandler4" | "__GSHandlerCheck_EH4" => Some(3),
        _ => None,
    }
}

fn personality_from_tag(tag: u8) -> Option<Personality> {
    match tag & 0x7f {
        1 => Some(Personality::C),
        2 => Some(Personality::Cpp(3)),
        3 => Some(Personality::Cpp(4)),
        _ => None,
    }
}

/// Pre-index known SEH/C++ personality symbol addresses once during PE parsing so
/// per-function exception site queries never linearly scan `layout.symbols`.
pub(super) fn index_known_personalities(layout: &mut Layout) {
    let mut entries = Vec::new();
    for symbol in &layout.symbols {
        let Some(addr) = symbol.address else {
            continue;
        };
        if !matches!(symbol.kind, SymbolKind::Function | SymbolKind::Import) {
            continue;
        }
        if let Some(tag) = personality_tag(&symbol.name) {
            let encoded = if symbol.kind == SymbolKind::Import {
                tag | 0x80
            } else {
                tag
            };
            entries.push((addr, encoded));
        }
    }
    layout.pe_known_personalities = Some(entries);
}

fn personality_language(image: &[u8], layout: &Layout, address: u64) -> Option<Personality> {
    let iat_slot = || -> Option<u64> {
        let entry = record(image, layout, address)?;
        let prefix = if entry.data.starts_with(&[0xf3, 0x0f, 0x1e, 0xfa]) {
            4
        } else {
            0
        };
        // The import stub uses a RIP-relative JMP through its IAT slot.
        if entry.bytes(prefix, 2) != Some(&[0xff, 0x25]) {
            return None;
        }
        entry.u32(prefix + 2).and_then(|displacement| {
            address
                .checked_add((prefix + 6) as u64)?
                .checked_add_signed(i64::from(displacement as i32))
        })
    };

    if let Some(entries) = layout.pe_known_personalities.as_deref() {
        if entries.is_empty() {
            return None;
        }
        if let Some(&(_, tag)) = entries
            .iter()
            .find(|&&(va, tag)| va == address && (tag & 0x80) == 0)
        {
            return personality_from_tag(tag);
        }
        let slot = iat_slot()?;
        return entries
            .iter()
            .find(|&&(va, tag)| va == slot && (tag & 0x80) != 0)
            .and_then(|&(_, tag)| personality_from_tag(tag));
    }

    let named = |where_, kind| {
        layout.symbols.iter().find_map(|symbol| {
            if symbol.address != Some(where_) || symbol.kind != kind {
                return None;
            }
            personality_tag(&symbol.name).and_then(personality_from_tag)
        })
    };
    if let Some(language) = named(address, SymbolKind::Function) {
        return Some(language);
    }
    iat_slot().and_then(|slot| named(slot, SymbolKind::Import))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Section;

    #[test]
    fn follows_only_chains_to_confirmed_runtime_entries() {
        let mut layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        let base = 0x140000000u64;
        layout.image_base = Some(base);
        layout.sections.push(Section {
            group: String::new(),
            name: ".xdata".into(),
            address: base + 0x3000,
            size: 0x40,
            offset: 0,
            file_size: 0x40,
            executable: false,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: base + 0x1000,
            size: 0x500,
            offset: 0x40,
            file_size: 0x500,
            executable: true,
            writable: false,
            data: None,
        });
        layout.unwind_ends.insert(base + 0x1000, base + 0x1100);
        layout.unwind_ends.insert(base + 0x1200, base + 0x1300);
        layout.unwind_ends.insert(base + 0x1400, base + 0x1500);
        layout.pe_unwind_info.insert(base + 0x1000, base + 0x3000);
        layout.pe_unwind_info.insert(base + 0x1200, base + 0x3020);
        layout.pe_unwind_info.insert(base + 0x1400, base + 0x3010);

        let mut bytes = [0u8; 0x540];
        layout.slice = 0..bytes.len();
        bytes[0] = 1 | (1 << 3);
        bytes[0x10] = 1;
        bytes[0x20] = 1 | (4 << 3);
        bytes[0x24..0x28].copy_from_slice(&0x1000u32.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&0x1100u32.to_le_bytes());
        bytes[0x2c..0x30].copy_from_slice(&0x3000u32.to_le_bytes());
        let record = unwind_record(&bytes, &layout, base, base + 0x1200).unwrap();
        assert_eq!(
            (record.unwind, record.payload, record.primary),
            (base + 0x3000, 4, base + 0x1000)
        );
        assert!(shared_runtime_frame(
            &bytes,
            &layout,
            base + 0x1240,
            base + 0x1040
        ));
        assert!(!shared_runtime_frame(
            &bytes,
            &layout,
            base + 0x1240,
            base + 0x1440
        ));
        assert!(!shared_runtime_frame(
            &bytes,
            &layout,
            base + 0x1240,
            base + 0x1100
        ));
        bytes[0x23] = 5;
        assert!(unwind_record(&bytes, &layout, base, base + 0x1200).is_none());
        bytes[0x23] = 0;

        bytes[0x28..0x2c].copy_from_slice(&0x1101u32.to_le_bytes());
        assert!(unwind_record(&bytes, &layout, base, base + 0x1200).is_none());
        bytes[0x24..0x28].copy_from_slice(&0x1200u32.to_le_bytes());
        bytes[0x28..0x2c].copy_from_slice(&0x1300u32.to_le_bytes());
        bytes[0x2c..0x30].copy_from_slice(&0x3020u32.to_le_bytes());
        assert!(unwind_record(&bytes, &layout, base, base + 0x1200).is_none());
    }

    #[test]
    fn resolves_custom_personality_handler_and_handler_data() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        pe[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes());
        pe[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
        pe[0x120..0x124].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[0x124..0x128].copy_from_slice(&12_u32.to_le_bytes());

        // .text at RVA 0x1000
        pe[0x188..0x190].copy_from_slice(b".text\0\0\0");
        pe[0x190..0x194].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x194..0x198].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x198..0x19c].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x19c..0x1a0].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x1ac..0x1b0].copy_from_slice(&0x6000_0020_u32.to_le_bytes());

        // .pdata at RVA 0x2000 (holds RUNTIME_FUNCTION + UNWIND_INFO)
        let s1 = 0x188 + 40;
        pe[s1..s1 + 8].copy_from_slice(b".pdata\0\0");
        pe[s1 + 8..s1 + 12].copy_from_slice(&0x100_u32.to_le_bytes());
        pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());

        pe[0x200..0x202].copy_from_slice(&[0x0f, 0x0b]); // ud2
        pe[0x240..0x242].copy_from_slice(&[0x31, 0xc0]); // personality: xor eax, eax; ret
        pe[0x242] = 0xc3;

        // RUNTIME_FUNCTION at RVA 0x2000 -> UNWIND_INFO at RVA 0x2020
        pe[0x400..0x404].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x404..0x408].copy_from_slice(&0x1010_u32.to_le_bytes());
        pe[0x408..0x40c].copy_from_slice(&0x2020_u32.to_le_bytes());

        // UNWIND_INFO at 0x420: version 1 | EHANDLER | UHANDLER (flags=3 -> 0x19)
        pe[0x420] = 0x19;
        pe[0x424..0x428].copy_from_slice(&0x1040_u32.to_le_bytes()); // personality RVA
        pe[0x428..0x42c].copy_from_slice(&0x1357_2468_u32.to_le_bytes()); // handler data

        let layout = crate::binary::parse(&pe, None, None).unwrap();
        let handler = custom_handler(&pe, &layout, 0x140001000).unwrap();
        assert_eq!(handler.personality, 0x140001040);
        assert_eq!(handler.handler_data, 0x140002028);
        assert_eq!(handler.function_entry, Some(0x140002000));
        assert_eq!(handler.flags, 3);
        assert!(layout.function_starts.contains(&0x140001040));
    }

    #[test]
    fn indexed_personalities_and_binary_search_match_personality_lookup() {
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        pe[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
        pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        pe[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes());
        pe[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
        pe[0x120..0x124].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[0x124..0x128].copy_from_slice(&24_u32.to_le_bytes());

        pe[0x188..0x190].copy_from_slice(b".text\0\0\0");
        pe[0x190..0x194].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x194..0x198].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x198..0x19c].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x19c..0x1a0].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x1ac..0x1b0].copy_from_slice(&0x6000_0020_u32.to_le_bytes());

        let s1 = 0x188 + 40;
        pe[s1..s1 + 8].copy_from_slice(b".pdata\0\0");
        pe[s1 + 8..s1 + 12].copy_from_slice(&0x100_u32.to_le_bytes());
        pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());

        // Two sorted RUNTIME_FUNCTION entries at 0x2000 and 0x200C
        pe[0x400..0x404].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x404..0x408].copy_from_slice(&0x1010_u32.to_le_bytes());
        pe[0x408..0x40c].copy_from_slice(&0x2040_u32.to_le_bytes());
        pe[0x40c..0x410].copy_from_slice(&0x1020_u32.to_le_bytes());
        pe[0x410..0x414].copy_from_slice(&0x1030_u32.to_le_bytes());
        pe[0x414..0x418].copy_from_slice(&0x2050_u32.to_le_bytes());

        let mut layout = crate::binary::parse(&pe, None, None).unwrap();
        assert!(layout.pe_known_personalities.is_some());
        assert_eq!(
            runtime_function_address(&pe, &layout, 0x140000000, 0x140001020),
            Some(0x14000200c)
        );
        layout.symbols.push(zeus_core::arch::Symbol {
            name: "VCRUNTIME140.dll!__C_specific_handler".into(),
            address: Some(0x140001040),
            size: 0,
            kind: SymbolKind::Function,
        });
        index_known_personalities(&mut layout);
        assert!(matches!(
            personality_language(&pe, &layout, 0x140001040),
            Some(Personality::C)
        ));
    }
}
