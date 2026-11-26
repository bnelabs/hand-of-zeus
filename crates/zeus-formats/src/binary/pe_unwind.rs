//! Windows x64 language exception tables referenced by validated UNWIND_INFO records.

use super::{ExceptionMechanism, ExceptionSite, Reader, pe_cpp};
use std::ops::Range;
use zeus_core::arch::{Architecture, Endian, Layout, SymbolKind};

const MAX_SCOPES: usize = 4096;
const MAX_CHAIN_LENGTH: usize = 16;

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

/// Leaf filters and cleanup routines may have no symbol or runtime entry of their own.
pub(super) fn c_exception_funclets(image: &[u8], layout: &Layout) -> Vec<u64> {
    if layout.architecture != Architecture::X86_64 {
        return Vec::new();
    }
    layout
        .pe_unwind_info
        .keys()
        .filter_map(|&start| {
            let end = *layout.unwind_ends.get(&start)?;
            c_exception_sites_in_image(image, layout, start..end)
        })
        .flatten()
        .filter_map(|site| match site.mechanism {
            ExceptionMechanism::WindowsExcept { filter, .. } => filter,
            ExceptionMechanism::WindowsFinally { .. } => Some(site.landing_pad),
            _ => None,
        })
        .filter(|&address| runtime_segment(layout, address).is_none())
        .collect()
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
    let table = unwind.checked_add((payload + 4) as u64)?;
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
    layout: &Layout,
    base: u64,
    mut start: u64,
) -> Option<UnwindRecord<'a>> {
    let mut seen = Vec::new();
    let mut initial_frame = None;
    for _ in 0..MAX_CHAIN_LENGTH {
        let unwind = *layout.pe_unwind_info.get(&start)?;
        if seen.contains(&start) {
            return None;
        }
        let info = record(image, layout, unwind)?;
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

pub(super) fn record<'a>(image: &'a [u8], layout: &Layout, address: u64) -> Option<Reader<'a>> {
    let section = layout
        .sections
        .iter()
        .find(|section| section.contains_file_address(address))?;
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

fn personality_language(image: &[u8], layout: &Layout, address: u64) -> Option<Personality> {
    let named = |where_, kind| {
        layout.symbols.iter().find_map(|symbol| {
            if symbol.address != Some(where_) || symbol.kind != kind {
                return None;
            }
            match symbol.name.rsplit('!').next()? {
                "__C_specific_handler" => Some(Personality::C),
                "__CxxFrameHandler3" | "__GSHandlerCheck_EH" => Some(Personality::Cpp(3)),
                "__CxxFrameHandler4" | "__GSHandlerCheck_EH4" => Some(Personality::Cpp(4)),
                _ => None,
            }
        })
    };
    if let Some(language) = named(address, SymbolKind::Function) {
        return Some(language);
    }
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
    entry
        .u32(prefix + 2)
        .and_then(|displacement| {
            address
                .checked_add((prefix + 6) as u64)?
                .checked_add_signed(i64::from(displacement as i32))
        })
        .and_then(|slot| named(slot, SymbolKind::Import))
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
}
