use std::ops::Range;
pub use zeus_core::arch::{
    Architecture, Endian, Layout, RawOptions, Section, Slice, Symbol, SymbolKind,
};
use zeus_core::arch::{PeExportTarget, PeTlsTemplate};

mod arm_exidx;
mod console;
mod embedded;
mod lzx;
mod macho_unwind;
mod pe_cpp;
mod pe_load;
mod pe_unwind;
mod rebase;
pub use embedded::{Embedded, embedded_extent, has_native_header};
pub use macho_unwind::elf_exception_sites;
pub use macho_unwind::exception_sites as macho_exception_sites;
pub use pe_cpp::{
    WindowsCppCatchableType, WindowsCppCleanup, WindowsCppFrame, WindowsCppHandler,
    WindowsCppThrowInfo, throw_info as pe_cpp_throw_info,
};
pub use pe_load::{
    PePageRegion, pe64_mapped_range, pe64_page_regions, pe64_relocated_code_targets, rebase_pe64,
};
pub use pe_unwind::{
    PeCustomHandler, c_dispatch_sites as pe_c_dispatch_sites,
    c_exception_sites_in_image as pe_c_exception_sites_in_image, cpp_frame as pe_cpp_frame,
    custom_handler as pe_custom_handler, dispatch_header as pe_dispatch_header,
    exception_sites as pe_exception_sites, exception_sites_in_image as pe_exception_sites_in_image,
    runtime_segment as pe_runtime_segment, shared_runtime_frame as pe_shared_runtime_frame,
};
pub use rebase::{rebase_elf, rebase_macho};

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExceptionSite {
    pub range: Range<u64>,
    pub landing_pad: u64,
    pub table: u64,
    /// Itanium selectors. Zero denotes cleanup and positive values index the type table.
    pub filters: Vec<i64>,
    pub catches: Vec<ExceptionCatch>,
    pub mechanism: ExceptionMechanism,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, serde::Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ExceptionMechanism {
    Itanium,
    WindowsExcept {
        personality: u64,
        filter: Option<u64>,
    },
    WindowsFinally {
        personality: u64,
    },
    WindowsCppCatch {
        personality: u64,
        version: u8,
        try_low: u32,
        try_high: u32,
        catch_high: u32,
        adjectives: u32,
        object_offset: Option<i32>,
        continuations: [Option<u64>; 2],
    },
    WindowsCppCleanup {
        personality: u64,
        version: u8,
        state: u32,
        next_state: i32,
        object_offset: Option<u32>,
        indirect_object: bool,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize)]
pub struct ExceptionCatch {
    /// Itanium type-table selector or the one-based Windows handler index in a try block.
    pub filter: i64,
    /// An encoded zero means catch-all. An unrecognized encoding has no catch record.
    pub reference: Option<u64>,
    pub indirect: bool,
    pub type_name: Option<String>,
}

#[derive(Clone, Copy)]
struct Reader<'a> {
    data: &'a [u8],
    endian: Endian,
}

impl<'a> Reader<'a> {
    fn bytes(self, offset: usize, length: usize) -> Option<&'a [u8]> {
        self.data.get(offset..offset.checked_add(length)?)
    }

    fn record(self, offset: usize, length: usize) -> Option<Self> {
        Some(Self {
            data: self.bytes(offset, length)?,
            endian: self.endian,
        })
    }

    fn u16(self, at: usize) -> Option<u16> {
        let bytes = self.bytes(at, 2)?.try_into().ok()?;
        Some(match self.endian {
            Endian::Little => u16::from_le_bytes(bytes),
            Endian::Big => u16::from_be_bytes(bytes),
        })
    }

    fn u32(self, at: usize) -> Option<u32> {
        let bytes = self.bytes(at, 4)?.try_into().ok()?;
        Some(match self.endian {
            Endian::Little => u32::from_le_bytes(bytes),
            Endian::Big => u32::from_be_bytes(bytes),
        })
    }

    fn word(self, at: usize, wide: bool) -> Option<u64> {
        if !wide {
            return self.u32(at).map(u64::from);
        }
        let bytes = self.bytes(at, 8)?.try_into().ok()?;
        Some(match self.endian {
            Endian::Little => u64::from_le_bytes(bytes),
            Endian::Big => u64::from_be_bytes(bytes),
        })
    }

    fn name(self, at: usize) -> String {
        name(self.data.get(at..).unwrap_or_default())
    }
}

fn name(data: &[u8]) -> String {
    let length = data
        .iter()
        .take(4096)
        .position(|byte| *byte == 0)
        .unwrap_or(data.len().min(4096));
    String::from_utf8_lossy(&data[..length]).into_owned()
}

fn range(offset: u64, size: u64, length: usize) -> Option<Range<usize>> {
    let start = usize::try_from(offset).ok()?;
    let end = start.checked_add(usize::try_from(size).ok()?)?;
    (end <= length).then_some(start..end)
}

fn slices(data: &[u8]) -> Result<Vec<Slice>, String> {
    let (endian, wide) = match data.get(..4) {
        Some([0xca, 0xfe, 0xba, 0xbe]) => (Endian::Big, false),
        Some([0xca, 0xfe, 0xba, 0xbf]) => (Endian::Big, true),
        Some([0xbe, 0xba, 0xfe, 0xca]) => (Endian::Little, false),
        Some([0xbf, 0xba, 0xfe, 0xca]) => (Endian::Little, true),
        _ => return Ok(Vec::new()),
    };
    let reader = Reader { data, endian };
    let count = reader.u32(4).unwrap_or_default() as usize;
    let stride = if wide { 32 } else { 20 };
    if count == 0 || count > 128 || reader.bytes(8, count * stride).is_none() {
        return Err("Invalid universal Mach-O header.".into());
    }
    let mut result = Vec::with_capacity(count);
    for index in 0..count {
        let record = reader.record(8 + index * stride, stride).unwrap();
        let size_offset = if wide { 16 } else { 12 };
        let offset = record.word(8, wide).unwrap();
        let size = record.word(size_offset, wide).unwrap();
        let range =
            range(offset, size, data.len()).ok_or("Invalid universal Mach-O slice range.")?;
        let cputype = record.u32(0).unwrap();
        let cpusubtype = record.u32(4).unwrap();
        result.push(Slice {
            architecture: Architecture::macho(cputype),
            subtype: macho_subtype(cputype, cpusubtype),
            range,
        });
    }
    Ok(result)
}

fn macho_subtype(cputype: u32, cpusubtype: u32) -> Option<String> {
    if cputype == 0x0100000c && (cpusubtype & 0x00ffffff) == 2 {
        Some("arm64e (PAC)".into())
    } else {
        None
    }
}

pub fn parse(
    data: &[u8],
    requested_slice: Option<usize>,
    raw: Option<RawOptions>,
) -> Result<Layout, String> {
    if data.is_empty() {
        return Err("The selected file is empty.".into());
    }
    if let Some(options) = raw {
        if crate::ecu_flash::looks_like_vbf(data) {
            return crate::ecu_flash::parse_vbf(data, Some(options));
        }
        if crate::ecu_flash::looks_like_sgo(data) {
            return crate::ecu_flash::parse_sgo(data, Some(options));
        }
        if crate::ecu_flash::looks_like_odx_flash(data) {
            return crate::ecu_flash::parse_odx_flash(data, Some(options));
        }
        if console::is_text_hex_format(data)
            && let Some(parsed) = console::parse_console(data, Some(options))
        {
            let mut layout = parsed?;
            layout
                .sections
                .retain(|section| section.address.checked_add(section.size).is_some());
            layout.sections.sort_by_key(|section| section.address);
            layout.slice = 0..data.len();
            layout.raw = Some(options);
            return Ok(layout);
        }
        let mut layout = Layout::new(
            "Raw binary",
            options.architecture,
            options.resolved_endian(),
            options.architecture.bits(),
        );
        options
            .base
            .checked_add(data.len() as u64)
            .ok_or("The raw image exceeds the address range.")?;
        layout.entry = Some(options.base);
        layout.slice = 0..data.len();
        layout.raw = Some(options);
        layout.sections.push(Section {
            group: "Image".into(),
            name: "bytes".into(),
            address: options.base,
            size: data.len() as u64,
            offset: 0,
            file_size: data.len(),
            executable: true,
            writable: false,
            data: None,
        });
        crate::ecu_flash::attach_tricore_flash_mirror(&mut layout);
        return Ok(layout);
    }

    let candidates = slices(data)?;
    let slice_index = requested_slice.unwrap_or_else(|| {
        let preferred = if cfg!(target_arch = "aarch64") {
            Architecture::Arm64
        } else {
            Architecture::X86_64
        };
        candidates
            .iter()
            .position(|slice| slice.architecture == preferred)
            .unwrap_or(0)
    });
    let selected = if candidates.is_empty() && slice_index == 0 {
        0..data.len()
    } else {
        candidates
            .get(slice_index)
            .ok_or("That architecture slice is unavailable.")?
            .range
            .clone()
    };
    let payload = &data[selected.clone()];
    let mut layout = match payload.get(..4) {
        Some([0xcf, 0xfa, 0xed, 0xfe]) => macho(payload, Endian::Little, true),
        Some([0xfe, 0xed, 0xfa, 0xcf]) => macho(payload, Endian::Big, true),
        Some([0xce, 0xfa, 0xed, 0xfe]) => macho(payload, Endian::Little, false),
        Some([0xfe, 0xed, 0xfa, 0xce]) => macho(payload, Endian::Big, false),
        Some(b"\x7fELF") => elf(payload),
        _ if payload.starts_with(b"MZ") => pe(payload),
        _ => {
            if crate::ecu_flash::looks_like_vbf(payload) {
                crate::ecu_flash::parse_vbf(payload, None)
            } else if crate::ecu_flash::looks_like_sgo(payload) {
                crate::ecu_flash::parse_sgo(payload, None)
            } else if crate::ecu_flash::looks_like_odx_flash(payload) {
                crate::ecu_flash::parse_odx_flash(payload, None)
            } else if let Some(result) = console::parse_console(payload, None) {
                result
            } else {
                Err("This file has no recognized Mach-O, ELF, PE, console, or embedded header. Use Open raw if you know its CPU.".into())
            }
        }
    }?;
    layout
        .sections
        .retain(|section| section.address.checked_add(section.size).is_some());
    layout.sections.sort_by_key(|section| section.address);
    layout.slice = selected;
    layout.slices = candidates;
    layout.slice_index = slice_index;
    Ok(layout)
}

fn macho(data: &[u8], endian: Endian, wide: bool) -> Result<Layout, String> {
    let file = Reader { data, endian };
    let header_size = if wide { 32 } else { 28 };
    let header = file
        .record(0, header_size)
        .ok_or("Truncated Mach-O header.")?;
    let cputype = header.u32(4).unwrap();
    let cpusubtype = header.u32(8).unwrap();
    let mut layout = Layout::new(
        "Mach-O",
        Architecture::macho(cputype),
        endian,
        if wide { 64 } else { 32 },
    );
    layout.subtype = macho_subtype(cputype, cpusubtype);
    let count = header.u32(16).unwrap() as usize;
    let command_size = header.u32(20).unwrap() as usize;
    let commands = file
        .record(header_size, command_size)
        .ok_or("Truncated Mach-O load commands.")?;
    if count > command_size / 8 {
        return Err("Invalid Mach-O load command count.".into());
    }
    let mut cursor = 0;
    let mut text_address = None::<u64>;
    let mut main_offset = None::<u64>;
    let mut symbols = None;
    let mut starts = None;
    let mut indirect = None;
    let mut exports_trie = None;
    let mut stubs = Vec::new();
    for _ in 0..count {
        let kind = commands
            .u32(cursor)
            .ok_or("Truncated Mach-O load command.")?;
        let size = commands
            .u32(cursor + 4)
            .ok_or("Truncated Mach-O load command.")? as usize;
        let command = commands
            .record(cursor, size)
            .filter(|part| part.data.len() >= 8)
            .ok_or("Invalid Mach-O load command size.")?;
        cursor += size;
        match kind {
            1 | 0x19 => {
                let segment_wide = kind == 0x19;
                let (segment_header, stride) = if segment_wide { (72, 80) } else { (56, 68) };
                if size < segment_header {
                    return Err("Truncated Mach-O segment.".into());
                }
                let group = name(command.bytes(8, 16).unwrap());
                let address = command.word(24, segment_wide).unwrap();
                if group == "__TEXT" {
                    text_address = Some(address);
                }
                let protection = command.u32(segment_header - 12).unwrap();
                let section_count = command.u32(segment_header - 8).unwrap() as usize;
                if section_count > (size - segment_header) / stride {
                    return Err("Invalid Mach-O section count.".into());
                }
                for index in 0..section_count {
                    let section = command
                        .record(segment_header + index * stride, stride)
                        .unwrap();
                    let label = name(section.bytes(0, 16).unwrap());
                    let address = section.word(32, segment_wide).unwrap();
                    let declared_size = section
                        .word(if segment_wide { 40 } else { 36 }, segment_wide)
                        .unwrap();
                    let offset = section.u32(if segment_wide { 48 } else { 40 }).unwrap() as usize;
                    let flags = section
                        .u32(stride - if segment_wide { 16 } else { 12 })
                        .unwrap();
                    let section_type = flags & 0xff;
                    let file_size = if matches!(section_type, 1 | 0xc | 0x12) {
                        0
                    } else {
                        range(offset as u64, declared_size, data.len())
                            .map(|r| r.len())
                            .unwrap_or(0)
                    };
                    let executable = flags & 0x80000400 != 0 || section_type == 8;
                    if section_type == 8 {
                        let first = section
                            .u32(stride - if segment_wide { 12 } else { 8 })
                            .unwrap();
                        let width = section
                            .u32(stride - if segment_wide { 8 } else { 4 })
                            .unwrap();
                        if width != 0 && file_size != 0 {
                            stubs.push((address, file_size, first as usize, width as usize));
                        }
                    }
                    layout.sections.push(Section {
                        group: group.clone(),
                        name: label,
                        address,
                        size: declared_size,
                        offset,
                        file_size,
                        executable,
                        writable: protection & 2 != 0,
                        data: None,
                    });
                }
            }
            2 => symbols = command.record(0, 24),
            0xb => indirect = command.record(0, 80),
            0xc | 0x18 | 0x80000018 | 0x1f | 0x8000001f | 0x80000023 | 0x20 => {
                if let Some(offset) = command.u32(8) {
                    let library = command.name(offset as usize);
                    if !library.is_empty() {
                        layout.libraries.push(library.clone());
                        if matches!(kind, 0x1f | 0x8000001f) {
                            layout.macho_reexports.push(library);
                        }
                    }
                }
            }
            0x8000001c => {
                if let Some(offset) = command.u32(8) {
                    let rpath = command.name(offset as usize);
                    if !rpath.is_empty() {
                        layout.macho_rpaths.push(rpath);
                    }
                }
            }
            0x26 => starts = command.u32(8).zip(command.u32(12)),
            0x80000033 => exports_trie = command.u32(8).zip(command.u32(12)),
            0x22 | 0x80000022 if exports_trie.is_none() => {
                if let (Some(off), Some(sz)) = (command.u32(40), command.u32(44))
                    && sz > 0
                {
                    exports_trie = Some((off, sz));
                }
            }
            0x80000034 => {
                layout.macho_chained_fixups =
                    command
                        .u32(8)
                        .zip(command.u32(12))
                        .and_then(|(offset, size)| {
                            range(u64::from(offset), u64::from(size), data.len())
                        });
            }
            0x80000028 => main_offset = command.word(8, true),
            0x1b => {
                if let Some(u) = command.bytes(8, 16) {
                    layout.debug_identity.macho_uuid = Some(format!(
                        "{:02X}{:02X}{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}-{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                        u[0],
                        u[1],
                        u[2],
                        u[3],
                        u[4],
                        u[5],
                        u[6],
                        u[7],
                        u[8],
                        u[9],
                        u[10],
                        u[11],
                        u[12],
                        u[13],
                        u[14],
                        u[15]
                    ));
                }
            }
            _ => {}
        }
    }
    layout.image_base = text_address;
    layout.entry = text_address
        .zip(main_offset)
        .and_then(|(base, offset)| base.checked_add(offset));
    if let Some((base, (offset, size))) = text_address.zip(starts)
        && let Some(encoded) = file.bytes(offset as usize, size as usize)
    {
        let mut address = base;
        let mut delta = 0_u64;
        let mut shift = 0;
        for &byte in encoded {
            let Some(part) = u64::from(byte & 0x7f).checked_shl(shift) else {
                break;
            };
            delta |= part;
            if byte & 0x80 != 0 {
                shift += 7;
                continue;
            }
            if delta == 0 || layout.function_starts.len() >= 500_000 {
                break;
            }
            let Some(next) = address.checked_add(delta) else {
                break;
            };
            address = next;
            layout.function_starts.push(address);
            delta = 0;
            shift = 0;
        }
    }
    if let Some(table) = symbols {
        let offset = table.u32(8).unwrap() as usize;
        let count = table.u32(12).unwrap() as usize;
        let strings = file.record(
            table.u32(16).unwrap() as usize,
            table.u32(20).unwrap() as usize,
        );
        let stride = if wide { 16 } else { 12 };
        let mut imported = std::collections::HashMap::new();
        if let Some(strings) = strings {
            for index in 0..count.min(500_000) {
                let Some(record) = file.record(offset + index * stride, stride) else {
                    break;
                };
                let kind = record.data[4];
                if kind & 0xe0 != 0 {
                    continue;
                }
                let mut address = record.word(8, wide).unwrap();
                let label = strings.name(record.u32(0).unwrap() as usize);
                if label.is_empty()
                    || ((kind & 1) == 0 && (label.starts_with("ltmp") || label.starts_with("Ltmp")))
                {
                    continue;
                }
                let section = record.data[5] as usize;
                let symbol_kind = match kind & 0x0e {
                    0 if kind & 1 != 0 && address == 0 => {
                        imported.insert(index, layout.symbols.len());
                        SymbolKind::Import
                    }
                    0x0e if section != 0 => {
                        if layout
                            .sections
                            .get(section - 1)
                            .is_some_and(|s| s.executable)
                        {
                            if layout.architecture == Architecture::Arm {
                                address &= !1;
                            }
                            SymbolKind::Function
                        } else {
                            SymbolKind::Data
                        }
                    }
                    _ => continue,
                };
                layout.symbols.push(Symbol {
                    name: label,
                    address: (symbol_kind != SymbolKind::Import).then_some(address),
                    kind: symbol_kind,
                    size: 0,
                });
            }
        }
        if let Some(table) = indirect {
            let offset = table.u32(56).unwrap() as usize;
            let count = table.u32(60).unwrap() as usize;
            for (base, size, first, stride) in stubs {
                for slot in 0..(size / stride).min(count.saturating_sub(first)) {
                    let Some(symbol) = file.u32(offset + (first + slot) * 4) else {
                        break;
                    };
                    if let Some(&index) = imported.get(&(symbol as usize)) {
                        layout.symbols[index].address = base.checked_add((slot * stride) as u64);
                    }
                }
            }
        }
    }
    if let Some(base) = text_address {
        let mut starts = Vec::new();
        for section in layout
            .sections
            .iter()
            .filter(|section| section.name == "__unwind_info")
        {
            let unwind = Reader {
                data: section.bytes(data),
                endian,
            };
            starts.extend(
                macho_unwind::function_offsets(unwind)
                    .into_iter()
                    .filter_map(|offset| {
                        let address = base.checked_add(u64::from(offset))?;
                        layout
                            .sections
                            .iter()
                            .any(|section| {
                                section.executable && section.contains_file_address(address)
                            })
                            .then_some(address)
                    }),
            );
        }
        layout.function_starts.extend(starts);
    }
    harvest_eh_frame_and_dwarf(data, &mut layout);
    if let (Some(base), Some((exp_off, exp_sz))) = (layout.image_base, exports_trie)
        && exp_sz > 0
        && let Some(trie) = file.bytes(exp_off as usize, (exp_sz as usize).min(4 * 1024 * 1024))
    {
        for exp in crate::dsc::parse_macho_exports_trie(trie, base) {
            if let Some(ord) = exp.reexport_library_ordinal
                && ord > 0
                && let Some(dep_lib) = layout.libraries.get((ord as usize).saturating_sub(1))
            {
                let target_sym = exp.reexport_name.unwrap_or_else(|| exp.name.clone());
                layout
                    .macho_export_reexports
                    .insert(exp.name.clone(), (dep_lib.clone(), target_sym));
            } else if let Some(addr) = exp.address {
                let is_exec = layout.section(addr).is_some_and(|s| s.executable);
                if is_exec && !layout.function_starts.contains(&addr) {
                    layout.function_starts.push(addr);
                }
                if !layout
                    .symbols
                    .iter()
                    .any(|s| s.address == Some(addr) && s.name == exp.name)
                {
                    layout.symbols.push(Symbol {
                        name: exp.name,
                        address: Some(addr),
                        size: 0,
                        kind: if is_exec {
                            SymbolKind::Function
                        } else {
                            SymbolKind::Data
                        },
                    });
                }
            }
        }
    }
    for (slot_va, imp_opt, _) in crate::metadata::macho_got_entries(data, &layout) {
        if let Some(name) = imp_opt {
            layout.macho_got_imports.insert(slot_va, name);
        }
    }
    Ok(layout)
}

fn harvest_eh_frame_and_dwarf(payload: &[u8], layout: &mut Layout) {
    let addr_size = if layout.bits >= 64 { 8 } else { 4 };
    let mut eh_ranges = Vec::new();
    for section in &layout.sections {
        if section.name == ".eh_frame" || section.name == "__eh_frame" {
            eh_ranges.extend(crate::debuginfo::eh_frame_ranges(
                section.bytes(payload),
                section.address,
                layout.endian,
                addr_size,
            ));
        }
    }
    for frame in eh_ranges {
        let range = frame.range;
        record_unwind_range(layout, range.start, range.end);
        if let Some(table) = frame.lsda
            && layout.unwind_ends.get(&range.start) == Some(&range.end)
            && layout.section(table).is_some_and(|section| {
                section.name.starts_with(".gcc_except_table")
                    && section.contains_file_address(table)
            })
        {
            layout.itanium_lsda.entry(range.start).or_insert(table);
        }
    }
    let mut return_declarations = std::collections::BTreeMap::new();
    for func in crate::debuginfo::dwarf_functions_from_payload(payload, layout) {
        if layout.section(func.low_pc).is_some_and(|s| s.executable) {
            if let Some(returns_void) = func.returns_void {
                return_declarations
                    .entry(func.low_pc)
                    .and_modify(|all_void| *all_void &= returns_void)
                    .or_insert(returns_void);
            }
            layout.function_starts.push(func.low_pc);
            layout.symbols.push(Symbol {
                name: func.demangled.unwrap_or(func.name),
                address: Some(func.low_pc),
                size: func.high_pc.map_or(0, |hi| hi.saturating_sub(func.low_pc)),
                kind: SymbolKind::Function,
            });
        }
    }
    layout.debug_void_functions.extend(
        return_declarations
            .into_iter()
            .filter_map(|(address, all_void)| all_void.then_some(address)),
    );
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
}

fn record_unwind_range(layout: &mut Layout, start: u64, end: u64) {
    if let Some(section) = layout.section(start).filter(|section| section.executable) {
        let bounded = end > start && section.contains_file_address(end - 1);
        layout.function_starts.push(start);
        if bounded {
            layout.unwind_ends.entry(start).or_insert(end);
        }
    }
}

pub(super) fn elf(data: &[u8]) -> Result<Layout, String> {
    let wide = match data.get(4) {
        Some(1) => false,
        Some(2) => true,
        _ => return Err("Unknown ELF class.".into()),
    };
    let endian = match data.get(5) {
        Some(1) => Endian::Little,
        Some(2) => Endian::Big,
        _ => return Err("Unknown ELF byte order.".into()),
    };
    let file = Reader { data, endian };
    let header = file
        .record(0, if wide { 64 } else { 52 })
        .ok_or("Truncated ELF header.")?;
    let architecture = match header.u16(18).unwrap() {
        2 => Architecture::Sparc32,
        3 => Architecture::X86,
        4 => Architecture::M68k,
        8 if wide => Architecture::Mips64,
        8 => Architecture::Mips32,
        20 => Architecture::PowerPc32,
        21 => Architecture::PowerPc64,
        22 => Architecture::S390x,
        23 => Architecture::CellSpu,
        36 | 87 | 195 => Architecture::Rh850,
        40 => Architecture::Arm,
        42 => Architecture::SuperH,
        43 => Architecture::Sparc64,
        44 => Architecture::TriCore,
        53 => Architecture::Hcs12,
        116 => Architecture::C166,
        173 => Architecture::Rx,
        62 => Architecture::X86_64,
        83 => Architecture::Avr,
        94 => Architecture::Xtensa,
        164 => Architecture::Hexagon,
        165 => Architecture::Mcs51,
        183 => Architecture::Arm64,
        243 if wide => Architecture::RiscV64,
        243 => Architecture::RiscV32,
        247 => Architecture::Ebpf,
        other => Architecture::Other(other.into()),
    };
    let mut layout = Layout::new("ELF", architecture, endian, if wide { 64 } else { 32 });
    let elf_type = header.u16(16).unwrap_or(0);
    if !wide && architecture == Architecture::Arm && matches!(elf_type, 2 | 3) {
        // EF_ARM_ABI_FLOAT_HARD in the Arm ELF header.
        layout.elf_arm_vfp_abi = header.u32(36).is_some_and(|flags| flags & 0x600 == 0x400);
    }
    if elf_type == 0xFFA0 {
        layout.subtype = Some("PSP PRX".into());
    } else if elf_type == 0xFF80 {
        layout.subtype = Some("PS2 IRX".into());
    } else if elf_type == 0xFE00 {
        layout.subtype = Some("Sony SCE Exec".into());
    } else if elf_type == 0xFE10 {
        layout.subtype = Some("Sony SCE Reloc".into());
    } else if elf_type == 0xFE18 {
        layout.subtype = Some("Sony SCE PRX".into());
    }
    let entry = header.word(24, wide).unwrap();
    layout.entry = (entry != 0).then_some(if architecture == Architecture::Arm {
        entry & !1
    } else {
        entry
    });
    let relocatable = elf_type == 1;
    let section_offset = usize::try_from(header.word(if wide { 40 } else { 32 }, wide).unwrap())
        .map_err(|_| "Invalid ELF section table offset.")?;
    let positions = if wide { [58, 60, 62] } else { [46, 48, 50] };
    let stride = header.u16(positions[0]).unwrap() as usize;
    let mut count = header.u16(positions[1]).unwrap() as usize;
    let mut name_index = header.u16(positions[2]).unwrap() as usize;
    if section_offset != 0 {
        if stride < if wide { 64 } else { 40 } {
            return Err("Invalid ELF section entry size.".into());
        }
        let first = file
            .record(section_offset, stride)
            .ok_or("Truncated ELF section table.")?;
        if count == 0 {
            count = usize::try_from(first.word(if wide { 32 } else { 20 }, wide).unwrap())
                .map_err(|_| "Invalid ELF extended section count.")?;
        }
        if name_index == 0xffff {
            name_index = first.u32(if wide { 40 } else { 24 }).unwrap() as usize;
        }
    }
    let table_size = count
        .checked_mul(stride)
        .ok_or("Invalid ELF section table length.")?;
    let table = file
        .record(section_offset, table_size)
        .ok_or("Truncated ELF section table.")?;
    if count > 65_536 || (count > 0 && section_offset == 0) {
        return Err("Invalid ELF section count.".into());
    }
    let get_section = |index: usize| {
        if index >= count {
            return None;
        }
        table.record(index * stride, stride)
    };
    let file_range = |section: Reader<'_>| {
        let offset = section.word(if wide { 24 } else { 16 }, wide)?;
        let size = section.word(if wide { 32 } else { 20 }, wide)?;
        range(offset, size, data.len())
    };
    let names = get_section(name_index)
        .and_then(file_range)
        .map(|r| &data[r]);
    let mut bases = vec![None; count];
    let mut sec_to_layout = vec![None; count];
    let mut next_reloc_base = 0x1000_u64;
    for (index, base) in bases.iter_mut().enumerate().skip(1) {
        let section = get_section(index).unwrap();
        let flags = section.word(8, wide).unwrap();
        let name_offset = section.u32(0).unwrap() as usize;
        let label = names
            .and_then(|n| n.get(name_offset..))
            .map(name)
            .filter(|n| !n.is_empty());
        if flags & 2 == 0 {
            if layout.debug_identity.elf_build_id.is_none()
                && section.u32(4) == Some(7)
                && let Some(range) = file_range(section)
            {
                layout.debug_identity.elf_build_id = parse_elf_gnu_build_id(&data[range], endian);
            }
            if flags & 0x800 == 0
                && section.u32(4) == Some(1)
                && let Some(label) = label.filter(|name| name.starts_with(".debug_"))
                && let Some(range) = file_range(section)
            {
                layout.dwarf_sections.insert(label, range);
            }
            continue;
        }
        if layout.debug_identity.elf_build_id.is_none()
            && (section.u32(4) == Some(7) || label.as_deref() == Some(".note.gnu.build-id"))
            && let Some(range) = file_range(section)
        {
            layout.debug_identity.elf_build_id = parse_elf_gnu_build_id(&data[range], endian);
        }
        let size = section.word(if wide { 32 } else { 20 }, wide).unwrap();
        let address = if relocatable {
            let assigned = next_reloc_base;
            next_reloc_base = assigned
                .checked_add(size.max(1))
                .and_then(|end| end.checked_add(15))
                .ok_or("Relocatable ELF sections exceed the address range.")?
                & !15;
            assigned
        } else {
            section.word(if wide { 16 } else { 12 }, wide).unwrap()
        };
        *base = Some(address);
        let file_bytes = (section.u32(4) != Some(8))
            .then(|| file_range(section))
            .flatten();
        let (offset, file_size) = file_bytes.map(|r| (r.start, r.len())).unwrap_or_default();
        sec_to_layout[index] = Some(layout.sections.len());
        layout.sections.push(Section {
            group: if relocatable {
                "Object".into()
            } else {
                "Memory".into()
            },
            name: label.unwrap_or_else(|| format!("section {index}")),
            address,
            size,
            offset,
            file_size,
            executable: flags & 4 != 0,
            writable: flags & 1 != 0,
            data: None,
        });
    }
    if !relocatable {
        let mut by_va: std::collections::BTreeMap<u64, Vec<usize>> =
            std::collections::BTreeMap::new();
        for (idx, sec) in layout.sections.iter().enumerate() {
            if sec.executable && sec.file_size > 0 {
                by_va.entry(sec.address).or_default().push(idx);
            }
        }
        let mut to_remove = Vec::new();
        let mut bank_seq = 1u16;
        for (va, indices) in by_va {
            if indices.len() < 2 {
                continue;
            }
            for (slot, &sec_idx) in indices.iter().enumerate() {
                let sec = &layout.sections[sec_idx];
                layout.banks.push(zeus_core::mapping::MemoryBank {
                    id: bank_seq,
                    name: sec.name.clone(),
                    group: "Overlay".into(),
                    virtual_base: va,
                    size: sec.size,
                    file_offset: sec.offset,
                    file_size: sec.file_size,
                    executable: true,
                    writable: sec.writable,
                    active: slot == 0,
                    overlay: true,
                    linear_base: Some(0x1000_0000 + u64::from(bank_seq) * 0x0100_0000),
                    controller: zeus_core::mapping::BankController::PsxOverlay,
                });
                bank_seq = bank_seq.saturating_add(1);
                if slot > 0 {
                    to_remove.push(sec_idx);
                }
            }
        }
        to_remove.sort_unstable();
        for idx in to_remove.into_iter().rev() {
            layout.sections.remove(idx);
        }
    }
    if layout.sections.is_empty() || layout.debug_identity.elf_build_id.is_none() {
        let offset = usize::try_from(header.word(if wide { 32 } else { 28 }, wide).unwrap())
            .map_err(|_| "Invalid ELF program table offset.")?;
        let stride = header.u16(if wide { 54 } else { 42 }).unwrap() as usize;
        let count = header.u16(if wide { 56 } else { 44 }).unwrap() as usize;
        if count > 0 && stride < if wide { 56 } else { 32 } {
            return Err("Invalid ELF program entry size.".into());
        }
        if let Some(programs) = file.record(offset, count * stride) {
            let need_sections = layout.sections.is_empty();
            for index in 0..count {
                let p = programs.record(index * stride, stride).unwrap();
                let p_type = p.u32(0);
                if p_type == Some(4)
                    && layout.debug_identity.elf_build_id.is_none()
                    && let (Some(off), Some(fsz)) = (
                        p.word(if wide { 8 } else { 4 }, wide),
                        p.word(if wide { 32 } else { 16 }, wide),
                    )
                    && let Some(r) = range(off, fsz, data.len())
                {
                    layout.debug_identity.elf_build_id = parse_elf_gnu_build_id(&data[r], endian);
                }
                if !need_sections || p_type != Some(1) {
                    continue;
                }
                let flags = p.u32(if wide { 4 } else { 24 }).unwrap();
                let address = p.word(if wide { 16 } else { 8 }, wide).unwrap();
                let offset = p.word(if wide { 8 } else { 4 }, wide).unwrap();
                let file_size = p.word(if wide { 32 } else { 16 }, wide).unwrap();
                let size = p.word(if wide { 40 } else { 20 }, wide).unwrap();
                let (offset, file_size) = range(offset, file_size.min(size), data.len())
                    .map(|r| (r.start, r.len()))
                    .unwrap_or_default();
                layout.sections.push(Section {
                    group: "Memory".into(),
                    name: format!("LOAD {index}"),
                    address,
                    size,
                    offset,
                    file_size,
                    executable: flags & 1 != 0,
                    writable: flags & 2 != 0,
                    data: None,
                });
            }
        } else if layout.sections.is_empty() {
            return Err("Truncated ELF program table.".into());
        }
    }
    let mut saw_thumb_map = false;
    let mut saw_arm_map = false;
    let mut thumb_funcs = 0usize;
    let mut arm_funcs = 0usize;
    let mut arm_map_marks: Vec<(usize, u64, Option<Architecture>)> = Vec::new();
    for index in 1..count {
        let section = get_section(index).unwrap();
        let kind = section.u32(4).unwrap();
        if !matches!(kind, 2 | 6 | 11) {
            continue;
        }
        let Some(entries) = file_range(section) else {
            continue;
        };
        let link = section.u32(if wide { 40 } else { 24 }).unwrap() as usize;
        let Some(strings) = get_section(link).and_then(file_range) else {
            continue;
        };
        let strings = &data[strings];
        let record_size = if kind == 6 {
            if wide { 16 } else { 8 }
        } else if wide {
            24
        } else {
            16
        };
        let stride =
            usize::try_from(section.word(if wide { 56 } else { 36 }, wide).unwrap()).unwrap_or(0);
        if stride < record_size {
            continue;
        }
        for entry in data[entries].chunks_exact(stride).take(500_000) {
            let record = Reader {
                data: entry,
                endian,
            };
            if kind == 6 {
                let tag = record.word(0, wide).unwrap();
                if tag == 0 {
                    break;
                }
                if matches!(tag, 1 | 14 | 15 | 29) {
                    let offset = record.word(if wide { 8 } else { 4 }, wide).unwrap();
                    if let Ok(offset) = usize::try_from(offset)
                        && let Some(bytes) = strings.get(offset..)
                    {
                        let text = name(bytes);
                        match tag {
                            1 => layout.libraries.push(text),
                            14 => {
                                if !text.is_empty() {
                                    layout.elf_soname = Some(text);
                                }
                            }
                            15 => {
                                for entry in text.split(':').filter(|s| !s.is_empty()) {
                                    layout.elf_rpath.push(entry.to_owned());
                                }
                            }
                            29 => {
                                for entry in text.split(':').filter(|s| !s.is_empty()) {
                                    layout.elf_runpath.push(entry.to_owned());
                                }
                            }
                            _ => {}
                        }
                    }
                }
                continue;
            }
            let offset = record.u32(0).unwrap() as usize;
            let label = strings.get(offset..).map(name).unwrap_or_default();
            if label.is_empty() {
                continue;
            }
            let info = record.data[if wide { 4 } else { 12 }];
            let section_index = record.u16(if wide { 6 } else { 14 }).unwrap() as usize;
            let value = record.word(if wide { 8 } else { 4 }, wide).unwrap();
            let size = record.word(if wide { 16 } else { 8 }, wide).unwrap();
            if architecture == Architecture::Arm && section_index != 0 {
                let mark_mode = if label == "$t" || label.starts_with("$t.") {
                    saw_thumb_map = true;
                    Some(Some(Architecture::Thumb))
                } else if label == "$a" || label.starts_with("$a.") {
                    saw_arm_map = true;
                    Some(Some(Architecture::Arm))
                } else if label == "$d" || label.starts_with("$d.") {
                    Some(None)
                } else {
                    None
                };
                if let Some(mode_opt) = mark_mode {
                    let va = if relocatable {
                        bases
                            .get(section_index)
                            .copied()
                            .flatten()
                            .and_then(|b| b.checked_add(value))
                    } else {
                        Some(value)
                    };
                    if let Some(va) = va {
                        arm_map_marks.push((section_index, va & !1, mode_opt));
                    }
                }
            }
            let symbol_kind = match (section_index, info & 0xf) {
                (0, _) if info >> 4 != 0 => SymbolKind::Import,
                (_, 2 | 10) => SymbolKind::Function,
                (_, 1) => SymbolKind::Data,
                _ => continue,
            };
            if architecture == Architecture::Arm
                && symbol_kind == SymbolKind::Function
                && section_index != 0
            {
                if (value & 1) == 1 {
                    thumb_funcs += 1;
                } else if value != 0 {
                    arm_funcs += 1;
                }
            }
            let address = if symbol_kind == SymbolKind::Import {
                None
            } else if relocatable {
                bases
                    .get(section_index)
                    .copied()
                    .flatten()
                    .and_then(|base| base.checked_add(value))
            } else if layout.section(value).is_some() {
                Some(value)
            } else {
                None
            };
            if address.is_some() || symbol_kind == SymbolKind::Import {
                if symbol_kind != SymbolKind::Import && (info >> 4) == 2 {
                    layout.elf_weak_symbols.insert(label.clone());
                    let bare = label.split('@').next().unwrap_or(&label);
                    if !bare.is_empty() && bare != label {
                        layout.elf_weak_symbols.insert(bare.to_owned());
                    }
                }
                layout.symbols.push(Symbol {
                    name: label,
                    kind: symbol_kind,
                    size,
                    address: address.map(|addr| {
                        if architecture == Architecture::Arm && symbol_kind == SymbolKind::Function
                        {
                            addr & !1
                        } else {
                            addr
                        }
                    }),
                });
            }
        }
    }
    if architecture == Architecture::Arm {
        if !saw_arm_map
            && (saw_thumb_map || (entry & 1) == 1 || (thumb_funcs > 0 && arm_funcs == 0))
        {
            layout.architecture = Architecture::Thumb;
        }
        arm_map_marks.sort_by_key(|&(sec, va, _)| (sec, va));
        arm_map_marks.dedup_by_key(|item| (item.0, item.1));
        for sec in &layout.sections {
            if !sec.executable || sec.size == 0 {
                continue;
            }
            let sec_start = sec.address;
            let sec_end = sec.address.saturating_add(sec.size);
            let marks: Vec<(u64, Option<Architecture>)> = arm_map_marks
                .iter()
                .filter(|&&(_, va, _)| va >= sec_start && va < sec_end)
                .map(|&(_, va, m)| (va, m))
                .collect();
            for i in 0..marks.len() {
                let (span_start, Some(arch)) = marks[i] else {
                    continue;
                };
                let span_end = marks
                    .get(i + 1)
                    .map_or(sec_end, |&(next_va, _)| next_va)
                    .min(sec_end);
                if span_end > span_start {
                    layout.mode_spans.push(zeus_core::arch::ModeSpan {
                        start: span_start,
                        end: span_end,
                        architecture: arch,
                    });
                }
            }
        }
        layout.mode_spans.sort_by_key(|s| s.start);
        if !wide && matches!(elf_type, 2 | 3) {
            // Linker scripts can rename the output section. Its ELF type identifies the index.
            for section in (1..count).filter_map(get_section) {
                if section.u32(4) != Some(0x7000_0001)
                    || section.u32(8).unwrap_or(0) & 0x87 != 0x82
                    || !section
                        .u32(24)
                        .and_then(|link| get_section(link as usize))
                        .and_then(|text| text.u32(8))
                        .is_some_and(|flags| flags & 6 == 6)
                {
                    continue;
                }
                if let Some(bytes) = file_range(section) {
                    let address = u64::from(section.u32(12).unwrap());
                    let starts = arm_exidx::starts(&layout, data, &data[bytes], address);
                    layout.function_starts.extend(starts);
                }
            }
        }
    }
    if relocatable {
        apply_relocatable_elf_relocs(
            data,
            count,
            wide,
            endian,
            architecture,
            &bases,
            &sec_to_layout,
            &get_section,
            &file_range,
            &mut layout,
        );
    }
    harvest_elf_plt_stubs(
        data,
        count,
        wide,
        endian,
        names,
        &get_section,
        &file_range,
        architecture,
        &mut layout,
    );
    harvest_eh_frame_and_dwarf(data, &mut layout);
    resolve_ppc64_opd(data, &mut layout);
    harvest_sce_dynlib(data, wide, endian, &header, &file, &mut layout);
    Ok(layout)
}

fn parse_elf_gnu_build_id(note_bytes: &[u8], endian: Endian) -> Option<String> {
    let reader = Reader {
        data: note_bytes,
        endian,
    };
    let mut pos = 0usize;
    while pos + 12 <= note_bytes.len() {
        let namesz = reader.u32(pos)? as usize;
        let descsz = reader.u32(pos + 4)? as usize;
        let ntype = reader.u32(pos + 8)?;
        let name_start = pos + 12;
        let name_padded = (namesz + 3) & !3;
        let desc_start = name_start.checked_add(name_padded)?;
        let desc_padded = (descsz + 3) & !3;
        let next_pos = desc_start.checked_add(desc_padded)?;
        if desc_start.checked_add(descsz)? > note_bytes.len() || next_pos > note_bytes.len() {
            break;
        }
        let name_bytes = &note_bytes[name_start..name_start + namesz];
        if ntype == 3 && descsz > 0 && name_bytes == b"GNU\0" {
            let mut hex = String::with_capacity(descsz * 2);
            for b in &note_bytes[desc_start..desc_start + descsz] {
                hex.push_str(&format!("{b:02x}"));
            }
            return Some(hex);
        }
        pos = next_pos;
    }
    None
}

#[allow(clippy::too_many_arguments)]
fn apply_relocatable_elf_relocs<'a>(
    data: &'a [u8],
    count: usize,
    wide: bool,
    endian: Endian,
    architecture: Architecture,
    bases: &[Option<u64>],
    sec_to_layout: &[Option<usize>],
    get_section: &impl Fn(usize) -> Option<Reader<'a>>,
    file_range: &impl Fn(Reader<'a>) -> Option<Range<usize>>,
    layout: &mut Layout,
) {
    let write_u32 = |buf: &mut [u8], off: usize, val: u32| {
        if let Some(slot) = buf.get_mut(off..off + 4) {
            let bytes = match endian {
                Endian::Big => val.to_be_bytes(),
                Endian::Little => val.to_le_bytes(),
            };
            slot.copy_from_slice(&bytes);
        }
    };
    let read_u32 = |buf: &[u8], off: usize| -> Option<u32> {
        let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
        Some(match endian {
            Endian::Big => u32::from_be_bytes(bytes),
            Endian::Little => u32::from_le_bytes(bytes),
        })
    };

    for index in 1..count {
        let Some(sec) = get_section(index) else {
            continue;
        };
        let sh_type = sec.u32(4).unwrap_or(0);
        if sh_type != 4 && sh_type != 9 {
            continue;
        }
        let is_rela = sh_type == 4;
        let symtab_idx = sec.u32(if wide { 40 } else { 24 }).unwrap_or(0) as usize;
        let target_sec_idx = sec.u32(if wide { 44 } else { 28 }).unwrap_or(0) as usize;
        let Some(layout_idx) = sec_to_layout.get(target_sec_idx).copied().flatten() else {
            continue;
        };
        let Some(target_base) = bases.get(target_sec_idx).copied().flatten() else {
            continue;
        };
        let Some(symtab_sec) = get_section(symtab_idx) else {
            continue;
        };
        let Some(symtab_range) = file_range(symtab_sec) else {
            continue;
        };
        let Some(symtab_bytes) = data.get(symtab_range) else {
            continue;
        };
        let sym_entry_size = if wide { 24 } else { 16 };
        let sym_stride = usize::try_from(
            symtab_sec
                .word(if wide { 56 } else { 36 }, wide)
                .unwrap_or(0),
        )
        .unwrap_or(sym_entry_size)
        .max(sym_entry_size);
        let Some(rel_bytes) = file_range(sec).and_then(|r| data.get(r)) else {
            continue;
        };
        let min_entry = if is_rela {
            if wide { 24 } else { 12 }
        } else if wide {
            16
        } else {
            8
        };
        let rel_stride = usize::try_from(sec.word(if wide { 56 } else { 36 }, wide).unwrap_or(0))
            .unwrap_or(min_entry)
            .max(min_entry);

        let resolve_sym = |sym_idx: usize| -> Option<u64> {
            let start = sym_idx.checked_mul(sym_stride)?;
            let sym = Reader {
                data: symtab_bytes.get(start..start.checked_add(sym_entry_size)?)?,
                endian,
            };
            let st_shndx = sym.u16(if wide { 6 } else { 14 })? as usize;
            let st_value = sym.word(if wide { 8 } else { 4 }, wide)?;
            bases
                .get(st_shndx)
                .copied()
                .flatten()?
                .checked_add(st_value)
        };

        let mut patched_sections: std::collections::BTreeMap<usize, Vec<u8>> =
            std::collections::BTreeMap::new();

        for chunk in rel_bytes.chunks_exact(rel_stride).take(500_000) {
            let rec = Reader {
                data: chunk,
                endian,
            };
            let Some(r_offset) = rec.word(0, wide) else {
                continue;
            };
            let Some(r_info) = rec.word(if wide { 8 } else { 4 }, wide) else {
                continue;
            };
            let r_addend: i64 = if is_rela {
                if wide {
                    rec.word(16, true).unwrap_or(0) as i64
                } else {
                    rec.u32(8).unwrap_or(0) as i32 as i64
                }
            } else {
                0
            };
            let (sym_idx, r_type) = if wide {
                ((r_info >> 32) as usize, (r_info & 0xFFFF_FFFF) as u32)
            } else {
                ((r_info >> 8) as usize, (r_info & 0xFF) as u32)
            };
            let Some(sym_va) = resolve_sym(sym_idx) else {
                continue;
            };
            let Some(reloc_va) = target_base.checked_add(r_offset) else {
                continue;
            };
            let Ok(off) = usize::try_from(r_offset) else {
                continue;
            };

            let buf = patched_sections
                .entry(layout_idx)
                .or_insert_with(|| layout.sections[layout_idx].bytes(data).to_vec());

            match (architecture, r_type) {
                (Architecture::Ebpf, 10) => {
                    // R_BPF_64_32: patch imm32 in BPF-to-BPF call (opcode 0x85, src=1)
                    if off.checked_add(8).is_some_and(|end| end <= buf.len())
                        && buf[off] == 0x85
                        && (buf[off + 1] >> 4) == 1
                        && let Some(existing) = read_u32(buf, off + 4)
                    {
                        let imm = ((sym_va as i64).wrapping_sub(reloc_va as i64) / 8)
                            .wrapping_add(i64::from(existing as i32))
                            .wrapping_add(r_addend) as i32;
                        write_u32(buf, off + 4, imm as u32);
                    }
                }
                (Architecture::Sparc32 | Architecture::Sparc64, 7) => {
                    // R_SPARC_WDISP30: 30-bit PC-relative word displacement
                    if off.checked_add(4).is_some_and(|end| end <= buf.len())
                        && let Some(orig) = read_u32(buf, off)
                    {
                        let disp = ((sym_va as i64)
                            .wrapping_add(r_addend)
                            .wrapping_sub(reloc_va as i64)
                            >> 2) as u32;
                        let patched = (orig & 0xC000_0000) | (disp & 0x3FFF_FFFF);
                        write_u32(buf, off, patched);
                    }
                }
                (Architecture::Sparc32 | Architecture::Sparc64, 8) => {
                    // R_SPARC_WDISP22
                    if off.checked_add(4).is_some_and(|end| end <= buf.len())
                        && let Some(orig) = read_u32(buf, off)
                    {
                        let disp = ((sym_va as i64)
                            .wrapping_add(r_addend)
                            .wrapping_sub(reloc_va as i64)
                            >> 2) as u32;
                        let patched = (orig & 0xFFC0_0000) | (disp & 0x003F_FFFF);
                        write_u32(buf, off, patched);
                    }
                }
                (Architecture::Sparc32 | Architecture::Sparc64, 9) => {
                    // R_SPARC_HI22
                    if off.checked_add(4).is_some_and(|end| end <= buf.len())
                        && let Some(orig) = read_u32(buf, off)
                    {
                        let val = ((sym_va as i64).wrapping_add(r_addend) as u32) >> 10;
                        let patched = (orig & 0xFFC0_0000) | (val & 0x003F_FFFF);
                        write_u32(buf, off, patched);
                    }
                }
                (Architecture::Sparc32 | Architecture::Sparc64, 12) => {
                    // R_SPARC_LO10
                    if off.checked_add(4).is_some_and(|end| end <= buf.len())
                        && let Some(orig) = read_u32(buf, off)
                    {
                        let val = ((sym_va as i64).wrapping_add(r_addend) as u32) & 0x3FF;
                        let patched = (orig & 0xFFFF_FC00) | val;
                        write_u32(buf, off, patched);
                    }
                }
                (Architecture::Sparc32 | Architecture::Sparc64, 3)
                    if off.checked_add(4).is_some_and(|end| end <= buf.len()) =>
                {
                    // R_SPARC_32
                    let val = (sym_va as i64).wrapping_add(r_addend) as u32;
                    write_u32(buf, off, val);
                }
                (Architecture::Arm, 1 | 28 | 29)
                    if off.checked_add(4).is_some_and(|end| end <= buf.len()) =>
                {
                    // R_ARM_PC24 (1), R_ARM_CALL (28), R_ARM_JUMP24 (29)
                    if let Some(orig) = read_u32(buf, off) {
                        let addend = i64::from(((orig as i32) << 8) >> 6);
                        let is_thumb = (sym_va & 1) != 0;
                        let target = (sym_va & !1) as i64;
                        let disp = target.wrapping_add(addend).wrapping_sub(reloc_va as i64);
                        let imm24 = ((disp >> 2) as u32) & 0x00FF_FFFF;
                        let patched = if r_type == 28 && is_thumb {
                            let h = (((disp >> 1) & 1) as u32) << 24;
                            0xFA00_0000 | h | imm24
                        } else {
                            (orig & 0xFF00_0000) | imm24
                        };
                        write_u32(buf, off, patched);
                    }
                }
                (Architecture::Arm, 10)
                    if off.checked_add(4).is_some_and(|end| end <= buf.len()) =>
                {
                    // R_ARM_THM_CALL (10): 32-bit Thumb BL / BLX
                    let target_arm = (sym_va & 1) == 0;
                    let target = (sym_va & !1) as i64;
                    let pc = (reloc_va as i64).wrapping_add(4);
                    let mut disp = target.wrapping_sub(pc);
                    if target_arm {
                        disp = (target - (pc & !3)) & !3;
                    }
                    let s = ((disp >> 24) & 1) as u16;
                    let j1 = ((((disp >> 23) & 1) ^ 1) ^ s as i64) as u16;
                    let j2 = ((((disp >> 22) & 1) ^ 1) ^ s as i64) as u16;
                    let imm10 = ((disp >> 12) & 0x3FF) as u16;
                    let imm11 = ((disp >> 1) & 0x7FF) as u16;
                    let hw0 = 0xF000u16 | (s << 10) | imm10;
                    let hw1 = (if target_arm { 0xC000u16 } else { 0xD000u16 })
                        | (j1 << 13)
                        | (j2 << 11)
                        | imm11;
                    buf[off..off + 2].copy_from_slice(&hw0.to_le_bytes());
                    buf[off + 2..off + 4].copy_from_slice(&hw1.to_le_bytes());
                }
                (Architecture::Arm, 2)
                    if off.checked_add(4).is_some_and(|end| end <= buf.len()) =>
                {
                    // R_ARM_ABS32
                    if let Some(orig) = read_u32(buf, off) {
                        let val = (sym_va as u32).wrapping_add(orig);
                        write_u32(buf, off, val);
                    }
                }
                (Architecture::Arm, 3)
                    if off.checked_add(4).is_some_and(|end| end <= buf.len()) =>
                {
                    // R_ARM_REL32
                    if let Some(orig) = read_u32(buf, off) {
                        let val = ((sym_va as i64)
                            .wrapping_add(i64::from(orig as i32))
                            .wrapping_sub(reloc_va as i64))
                            as u32;
                        write_u32(buf, off, val);
                    }
                }
                _ => {}
            }
        }
        for (lidx, buf) in patched_sections {
            layout.sections[lidx].data = Some(std::sync::Arc::from(buf));
        }
    }
}

fn resolve_ppc64_opd(data: &[u8], layout: &mut Layout) {
    if layout.architecture != Architecture::PowerPc64 || layout.endian != Endian::Big {
        return;
    }
    let Some(opd_sec) = layout
        .sections
        .iter()
        .find(|sec| sec.name == ".opd" && sec.file_size >= 8)
        .cloned()
    else {
        return;
    };
    let exec_ranges: Vec<(u64, u64)> = layout
        .sections
        .iter()
        .filter(|s| s.executable)
        .filter_map(|s| Some((s.address, s.address.checked_add(s.size)?)))
        .collect();
    let read_opd_target = |va: u64| -> Option<u64> {
        if va < opd_sec.address || va.checked_add(8)? > opd_sec.address.checked_add(opd_sec.size)? {
            return None;
        }
        let delta = usize::try_from(va - opd_sec.address).ok()?;
        let bytes = opd_sec.bytes(data).get(delta..delta.checked_add(8)?)?;
        let target = u64::from_be_bytes(bytes.try_into().ok()?);
        (target != 0 && exec_ranges.iter().any(|&(s, e)| target >= s && target < e))
            .then_some(target)
    };
    if let Some(entry) = layout.entry
        && let Some(resolved) = read_opd_target(entry)
    {
        layout.entry = Some(resolved);
        if !layout.function_starts.contains(&resolved) {
            layout.function_starts.push(resolved);
        }
    }
    for sym in &mut layout.symbols {
        if sym.kind == SymbolKind::Function
            && let Some(va) = sym.address
            && let Some(resolved) = read_opd_target(va)
        {
            sym.address = Some(resolved);
            if !layout.function_starts.contains(&resolved) {
                layout.function_starts.push(resolved);
            }
        }
    }
}

fn harvest_sce_dynlib(
    data: &[u8],
    wide: bool,
    endian: Endian,
    header: &Reader<'_>,
    file: &Reader<'_>,
    layout: &mut Layout,
) {
    if !wide {
        return;
    }
    let phoff = usize::try_from(header.word(32, true).unwrap_or(0)).unwrap_or(0);
    let phentsize = header.u16(54).unwrap_or(0) as usize;
    let phnum = header.u16(56).unwrap_or(0) as usize;
    if phnum == 0 || phentsize < 56 {
        return;
    }
    let Some(programs) = phnum
        .checked_mul(phentsize)
        .and_then(|total| file.record(phoff, total))
    else {
        return;
    };

    let mut dynlib_range = None;
    let mut dynamic_range = None;
    for index in 0..phnum {
        let Some(p) = programs.record(index * phentsize, phentsize) else {
            break;
        };
        let p_type = p.u32(0).unwrap_or(0);
        let p_offset = p.word(8, true).unwrap_or(0);
        let p_filesz = p.word(32, true).unwrap_or(0);
        match p_type {
            2 => dynamic_range = range(p_offset, p_filesz, data.len()),
            0x6100_0000 => dynlib_range = range(p_offset, p_filesz, data.len()),
            0x6100_0001 | 0x6100_0002 => {
                if let Some(r) = range(p_offset, p_filesz, data.len())
                    && data[r.clone()].windows(4).any(|w| w == b"PROS")
                {
                    layout.subtype = Some("PS5 Prospero".into());
                } else if layout
                    .subtype
                    .as_deref()
                    .is_some_and(|s| s.starts_with("Sony SCE"))
                {
                    layout.subtype = Some("PS4 Orbis".into());
                }
            }
            _ => {}
        }
    }

    let (Some(dyn_r), Some(dynlib_r)) = (dynamic_range, dynlib_range) else {
        return;
    };
    let dyn_bytes = &data[dyn_r];
    let dynlib_bytes = &data[dynlib_r];

    let mut strtab_off: Option<usize> = None;
    let mut strtab_sz: usize = 0;
    let mut symtab_off: Option<usize> = None;
    let mut symtab_sz: usize = 0;
    let mut jmprel_off: Option<usize> = None;
    let mut pltrel_sz: usize = 0;
    let mut needed_offsets: Vec<usize> = Vec::new();

    for entry in dyn_bytes.as_chunks::<16>().0.iter().take(4096) {
        let rec = Reader {
            data: entry,
            endian,
        };
        let tag = rec.word(0, true).unwrap_or(0);
        let val = rec.word(8, true).unwrap_or(0);
        if tag == 0 {
            break;
        }
        match tag {
            // DT_STRTAB / DT_SCE_STRTAB
            5 | 0x6100_0035 => strtab_off = usize::try_from(val).ok(),
            // DT_STRSZ / DT_SCE_STRSZ
            10 | 0x6100_0037 => strtab_sz = usize::try_from(val).unwrap_or(0),
            // DT_SYMTAB / DT_SCE_SYMTAB
            6 | 0x6100_0039 => symtab_off = usize::try_from(val).ok(),
            // DT_SCE_SYMTABSZ
            0x6100_003F => symtab_sz = usize::try_from(val).unwrap_or(0),
            // DT_JMPREL / DT_SCE_JMPREL
            23 | 0x6100_0029 => jmprel_off = usize::try_from(val).ok(),
            // DT_PLTRELSZ / DT_SCE_PLTRELSZ
            2 | 0x6100_002D => pltrel_sz = usize::try_from(val).unwrap_or(0),
            // DT_NEEDED / DT_SCE_NEEDED_MODULE (low 32 bits hold strtab offset)
            1 | 0x6100_000F => {
                needed_offsets.push((val & 0xFFFF_FFFF) as usize);
            }
            _ => {}
        }
    }

    let Some(str_off) = strtab_off.filter(|&o| o < dynlib_bytes.len()) else {
        return;
    };
    let str_end = if strtab_sz > 0 {
        str_off.saturating_add(strtab_sz).min(dynlib_bytes.len())
    } else {
        dynlib_bytes.len()
    };
    let strings = &dynlib_bytes[str_off..str_end];

    for off in needed_offsets {
        if let Some(slice) = strings.get(off..) {
            let lib = name(slice);
            if !lib.is_empty() && !layout.libraries.contains(&lib) {
                layout.libraries.push(lib);
            }
        }
    }

    let mut sym_names: Vec<String> = Vec::new();
    if let Some(sym_off) = symtab_off
        && sym_off < dynlib_bytes.len()
    {
        let sym_end = if symtab_sz > 0 {
            sym_off.saturating_add(symtab_sz).min(dynlib_bytes.len())
        } else {
            dynlib_bytes.len()
        };
        for entry in dynlib_bytes[sym_off..sym_end]
            .as_chunks::<24>()
            .0
            .iter()
            .take(100_000)
        {
            let rec = Reader {
                data: entry,
                endian,
            };
            let st_name = rec.u32(0).unwrap_or(0) as usize;
            let st_info = rec.data[4];
            let st_shndx = rec.u16(6).unwrap_or(0);
            let st_value = rec.word(8, true).unwrap_or(0);
            let st_size = rec.word(16, true).unwrap_or(0);
            let raw_label = strings.get(st_name..).map(name).unwrap_or_default();
            let resolved = resolve_sce_nid_name(&raw_label);
            sym_names.push(resolved.clone());
            if resolved.is_empty() {
                continue;
            }
            let kind = match (st_shndx, st_info & 0xf) {
                (0, _) => SymbolKind::Import,
                (_, 2 | 10) => SymbolKind::Function,
                (_, 1) => SymbolKind::Data,
                _ if st_value != 0 => SymbolKind::Function,
                _ => continue,
            };
            let address = (kind != SymbolKind::Import && st_value != 0).then_some(st_value);
            if !layout
                .symbols
                .iter()
                .any(|s| s.name == resolved && s.address == address)
            {
                layout.symbols.push(Symbol {
                    name: resolved,
                    kind,
                    size: st_size,
                    address,
                });
            }
        }
    }

    if let Some(rel_off) = jmprel_off
        && rel_off < dynlib_bytes.len()
    {
        let rel_end = if pltrel_sz > 0 {
            rel_off.saturating_add(pltrel_sz).min(dynlib_bytes.len())
        } else {
            dynlib_bytes.len()
        };
        for entry in dynlib_bytes[rel_off..rel_end]
            .as_chunks::<24>()
            .0
            .iter()
            .take(100_000)
        {
            let rec = Reader {
                data: entry,
                endian,
            };
            let r_offset = rec.word(0, true).unwrap_or(0);
            let r_info = rec.word(8, true).unwrap_or(0);
            let sym_idx = (r_info >> 32) as usize;
            if r_offset == 0 {
                continue;
            }
            if let Some(label) = sym_names.get(sym_idx).filter(|s| !s.is_empty())
                && !layout
                    .symbols
                    .iter()
                    .any(|s| s.address == Some(r_offset) && s.name == *label)
            {
                layout.symbols.push(Symbol {
                    name: label.clone(),
                    kind: SymbolKind::Import,
                    size: 8,
                    address: Some(r_offset),
                });
            }
        }
    }
}

fn resolve_sce_nid_name(raw: &str) -> String {
    let nid = raw.split('#').next().unwrap_or(raw);
    const SCE_NIDS: &[(&str, &str)] = &[
        ("1jfXLRVzisc", "sceKernelUsleep"),
        ("_ZR-hG7aDHw", "sceKernelSleep"),
        ("4J2sUJmuHZQ", "sceKernelGetProcessTime"),
        ("fgxnMeTNUtY", "sceKernelGetProcessTimeCounter"),
        ("wzvqT4UqKX8", "sceKernelLoadStartModule"),
        ("QKd0qM58Qes", "sceKernelStopUnloadModule"),
        ("LwG8g3niqwA", "sceKernelDlsym"),
        ("OlftfYofqMI", "sceKernelCreateThread"),
        ("V57qSpEs4Ko", "sceKernelStartThread"),
        ("Nk4Ar0dg_iw", "sceKernelExitThread"),
        ("188x57JYp0g", "sceKernelCreateSema"),
        ("Zxa0VhQVTsk", "sceKernelWaitSema"),
        ("4czppHBiriw", "sceKernelSignalSema"),
        ("rTXw65xmLIA", "sceKernelAllocateDirectMemory"),
        ("L_Q3LEjIbgA", "sceKernelMapDirectMemory"),
        ("1G3lF1Gg1k8", "sceKernelOpen"),
        ("Cg4srZ6TKbU", "sceKernelRead"),
        ("4wSze92BhLI", "sceKernelWrite"),
        ("UK2Tl2DWUns", "sceKernelClose"),
        ("eV9wAD2riIA", "sceKernelStat"),
        ("g8cM39EUZ6o", "sceSysmoduleLoadModule"),
        ("eR2bZFAAU0Q", "sceSysmoduleUnloadModule"),
        ("gQX-4GDQjpM", "malloc"),
        ("2X5agFjKxMc", "calloc"),
        ("Y7aJ1uydPMo", "realloc"),
        ("tIhsqj0qsFE", "free"),
        ("Q3VBxCXhUHs", "memcpy"),
        ("8zTFvBIAIN8", "memset"),
        ("-P6FRGH4LfA", "memmove"),
        ("DfivPArhucg", "memcmp"),
        ("j4ViWNHEgww", "strlen"),
        ("Ovb2dSJOAuE", "strcmp"),
        ("hcuQgD53UxM", "printf"),
        ("eLdDw6l0_bU", "snprintf"),
        ("uMei1W9uyNo", "exit"),
        ("tsvEmnenz48", "__cxa_atexit"),
    ];
    SCE_NIDS
        .iter()
        .find_map(|&(k, v)| (k == nid).then(|| v.to_owned()))
        .unwrap_or_else(|| raw.to_owned())
}

#[allow(clippy::too_many_arguments)]
fn harvest_elf_plt_stubs<'a>(
    data: &'a [u8],
    count: usize,
    wide: bool,
    endian: Endian,
    names: Option<&'a [u8]>,
    get_section: &impl Fn(usize) -> Option<Reader<'a>>,
    file_range: &impl Fn(Reader<'a>) -> Option<Range<usize>>,
    architecture: Architecture,
    layout: &mut Layout,
) {
    let plt_sec = layout.sections.iter().find(|s| s.name == ".plt.sec");
    let plt = layout.sections.iter().find(|s| s.name == ".plt");
    let plt_window = if let Some(s) = plt_sec {
        Some((s.address, 16_u64, s.address.saturating_add(s.size)))
    } else if let Some(s) = plt {
        let plt0 = match architecture {
            Architecture::Arm64 => 32_u64,
            Architecture::X86_64 | Architecture::X86 => 16_u64,
            _ => 16_u64,
        };
        let first = s.address.saturating_add(plt0);
        let end = s.address.saturating_add(s.size);
        (first < end).then_some((first, 16_u64, end))
    } else {
        None
    };

    for index in 1..count {
        let Some(sec) = get_section(index) else {
            continue;
        };
        let sh_type = sec.u32(4).unwrap();
        if sh_type != 4 && sh_type != 9 {
            continue;
        }
        let name_off = sec.u32(0).unwrap() as usize;
        let sec_name = names
            .and_then(|n| n.get(name_off..))
            .map(name)
            .unwrap_or_default();
        let is_plt_rel = sec_name == ".rela.plt" || sec_name == ".rel.plt";
        let is_dyn_rel = sec_name == ".rela.dyn" || sec_name == ".rel.dyn";
        if !is_plt_rel && !is_dyn_rel {
            continue;
        }
        let Some(rel_bytes) = file_range(sec).and_then(|r| data.get(r)) else {
            continue;
        };
        let min_rel = if sh_type == 4 {
            if wide { 24 } else { 12 }
        } else if wide {
            16
        } else {
            8
        };
        let rel_stride = usize::try_from(sec.word(if wide { 56 } else { 36 }, wide).unwrap_or(0))
            .unwrap_or(0)
            .max(min_rel);
        let symtab_idx = sec.u32(if wide { 40 } else { 24 }).unwrap() as usize;
        let Some(symtab_sec) = get_section(symtab_idx) else {
            continue;
        };
        let Some(symtab_bytes) = file_range(symtab_sec).and_then(|r| data.get(r)) else {
            continue;
        };
        let sym_stride = usize::try_from(
            symtab_sec
                .word(if wide { 56 } else { 36 }, wide)
                .unwrap_or(0),
        )
        .unwrap_or(0)
        .max(if wide { 24 } else { 16 });
        let strtab_idx = symtab_sec.u32(if wide { 40 } else { 24 }).unwrap() as usize;
        let Some(strtab) = get_section(strtab_idx)
            .and_then(file_range)
            .and_then(|r| data.get(r))
        else {
            continue;
        };

        for (slot, chunk) in rel_bytes.chunks_exact(rel_stride).enumerate().take(65_536) {
            let rec = Reader {
                data: chunk,
                endian,
            };
            let Some(r_offset) = rec.word(0, wide) else {
                break;
            };
            let Some(r_info) = rec.word(if wide { 8 } else { 4 }, wide) else {
                break;
            };
            let r_type = if wide {
                r_info & 0xFFFF_FFFF
            } else {
                r_info & 0xFF
            };
            let is_irelative = (architecture == Architecture::X86_64 && r_type == 37)
                || (architecture == Architecture::Arm64 && r_type == 1032)
                || (architecture == Architecture::X86 && r_type == 42);
            if is_irelative && r_offset != 0 {
                let resolver = if sh_type == 4 {
                    rec.word(if wide { 16 } else { 8 }, wide).unwrap_or(0)
                } else {
                    0
                };
                if resolver != 0 {
                    layout.elf_ifuncs.insert(r_offset, resolver);
                    if layout.section(resolver).is_some_and(|s| s.executable)
                        && !layout.function_starts.contains(&resolver)
                    {
                        layout.function_starts.push(resolver);
                    }
                    if let Some((first_stub, stub_size, plt_end)) = plt_window
                        && is_plt_rel
                    {
                        let stub_va = first_stub.saturating_add((slot as u64) * stub_size);
                        if stub_va < plt_end {
                            layout.elf_ifuncs.insert(stub_va, resolver);
                        }
                    }
                }
                continue;
            }
            let sym_idx = if wide {
                (r_info >> 32) as usize
            } else {
                (r_info >> 8) as usize
            };
            if sym_idx == 0 {
                continue;
            }
            let Some(sym_off) = sym_idx.checked_mul(sym_stride) else {
                continue;
            };
            let Some(sym_rec) = Reader {
                data: symtab_bytes,
                endian,
            }
            .record(sym_off, sym_stride) else {
                continue;
            };
            let st_info = sym_rec
                .data
                .get(if wide { 4 } else { 12 })
                .copied()
                .unwrap_or(0);
            let st_type = st_info & 0x0f;
            if st_type == 10 && r_offset != 0 {
                // STT_GNU_IFUNC referenced via JUMP_SLOT / GLOB_DAT in a shared DSO.
                let resolver = sym_rec.word(if wide { 8 } else { 4 }, wide).unwrap_or(0);
                if resolver != 0 {
                    layout.elf_ifuncs.insert(r_offset, resolver);
                    if layout.section(resolver).is_some_and(|s| s.executable)
                        && !layout.function_starts.contains(&resolver)
                    {
                        layout.function_starts.push(resolver);
                    }
                    if is_plt_rel && let Some((first_stub, stub_size, plt_end)) = plt_window {
                        let stub_va = first_stub.saturating_add((slot as u64) * stub_size);
                        if stub_va < plt_end {
                            layout.elf_ifuncs.insert(stub_va, resolver);
                        }
                    }
                    continue;
                }
            }
            let st_name = sym_rec.u32(0).unwrap() as usize;
            let sym_name = strtab.get(st_name..).map(name).unwrap_or_default();
            if sym_name.is_empty() {
                continue;
            }
            let bare_name = sym_name.split('@').next().unwrap_or(&sym_name).to_owned();
            if r_offset != 0 {
                layout.elf_got_imports.insert(r_offset, bare_name.clone());
            }
            if is_plt_rel && let Some((first_stub, stub_size, plt_end)) = plt_window {
                let stub_va = first_stub.saturating_add((slot as u64) * stub_size);
                if stub_va < plt_end {
                    layout.symbols.push(Symbol {
                        name: format!("{bare_name}@plt"),
                        kind: SymbolKind::Import,
                        size: stub_size,
                        address: Some(stub_va),
                    });
                }
            }
        }
    }
}

pub(super) fn pe(data: &[u8]) -> Result<Layout, String> {
    let file = Reader {
        data,
        endian: Endian::Little,
    };
    let offset = file.u32(0x3c).ok_or("Truncated DOS header.")? as usize;
    if file.bytes(offset, 4) != Some(b"PE\0\0") {
        return Err("This DOS image has no PE header.".into());
    }
    let coff = file
        .record(offset + 4, 20)
        .ok_or("Truncated PE file header.")?;
    let architecture = match coff.u16(0).unwrap() {
        0x14c | 0x4708 | 0x7a35 => Architecture::X86,
        0x8664 | 0xc020 | 0xfd1d | 0x2ba0 => Architecture::X86_64,
        0x1c0 => Architecture::Arm,
        0x1c2 | 0x1c4 => Architecture::Thumb,
        0xaa64 | 0xec20 | 0xd11d | 0x07a0 => Architecture::Arm64,
        0x5032 => Architecture::RiscV32,
        0x5064 => Architecture::RiscV64,
        other => Architecture::Other(other.into()),
    };
    let opt_size = coff.u16(16).unwrap() as usize;
    let optional = file
        .record(offset + 24, opt_size)
        .ok_or("Truncated PE optional header.")?;
    let wide = match optional.u16(0) {
        Some(0x20b) => true,
        Some(0x10b) => false,
        _ => return Err("Unknown PE optional header.".into()),
    };
    let base = optional
        .word(if wide { 24 } else { 28 }, wide)
        .ok_or("Missing PE image base.")?;
    let count = coff.u16(2).unwrap() as usize;
    let table = file
        .record(offset + 24 + opt_size, count * 40)
        .ok_or("Truncated PE section table.")?;
    let mut layout = Layout::new(
        "PE",
        architecture,
        Endian::Little,
        if wide { 64 } else { 32 },
    );
    layout.image_base = Some(base);
    layout.pe_image_size = optional.u32(56).filter(|&size| size != 0).map(u64::from);
    layout.pe_is_dll = coff.u16(18).is_some_and(|flags| flags & 0x2000 != 0);
    let entry = optional.u32(16).ok_or("Missing PE entry point.")?;
    layout.entry = (entry != 0)
        .then(|| base.checked_add(entry.into()))
        .flatten();
    for index in 0..count {
        let section = table.record(index * 40, 40).unwrap();
        let virtual_size = section.u32(8).unwrap() as u64;
        let rva = section.u32(12).unwrap();
        let backing_size = section.u32(16).unwrap() as u64;
        let memory_size = if virtual_size == 0 {
            backing_size
        } else {
            virtual_size
        };
        let offset = section.u32(20).unwrap() as usize;
        let flags = section.u32(36).unwrap();
        let file_size = range(offset as u64, backing_size.min(memory_size), data.len())
            .map(|r| r.len())
            .unwrap_or(0);
        let address = base
            .checked_add(rva.into())
            .ok_or("PE section address exceeds the image range.")?;
        layout.sections.push(Section {
            group: "Image".into(),
            name: name(section.bytes(0, 8).unwrap()),
            address,
            size: memory_size,
            offset,
            file_size,
            executable: flags & 0x20000000 != 0,
            writable: flags & 0x80000000 != 0,
            data: None,
        });
    }
    let directory_count = optional.u32(if wide { 108 } else { 92 }).unwrap_or(0);
    let directories = if wide { 112 } else { 96 };
    layout.pe_has_import_or_iat = [1, 12].into_iter().any(|index| {
        directory_count > index && optional.u32(directories + index as usize * 8).unwrap_or(0) != 0
    });
    let rva_offset = |rva: u32, sections: &[Section]| {
        let address = base.checked_add(rva.into())?;
        let section = sections
            .iter()
            .find(|section| section.contains_file_address(address))?;
        Some(section.offset + (address - section.address) as usize)
    };
    if directory_count > 5
        && let Some((rva, size)) = optional
            .u32(directories + 40)
            .zip(optional.u32(directories + 44))
        && rva != 0
        && size != 0
        && let Some(offset) = rva_offset(rva, &layout.sections)
        && let Some(end_rva) = rva.checked_add(size - 1)
        && rva_offset(end_rva, &layout.sections) == offset.checked_add(size as usize - 1)
    {
        layout.pe_base_relocations = range(offset as u64, u64::from(size), data.len());
    }
    if directory_count > 6
        && let Some((dbg_rva, dbg_size)) = optional
            .u32(directories + 48)
            .zip(optional.u32(directories + 52))
        && dbg_rva != 0
        && dbg_size >= 28
        && let Some(dbg_off) = rva_offset(dbg_rva, &layout.sections)
    {
        let entry_count = (dbg_size as usize / 28).min(64);
        for idx in 0..entry_count {
            let Some(entry) = file.record(dbg_off + idx * 28, 28) else {
                break;
            };
            if entry.u32(12) != Some(2) {
                continue;
            }
            let cv_size = entry.u32(16).unwrap_or(0) as usize;
            let raw_ptr = entry.u32(24).unwrap_or(0) as usize;
            let raw_rva = entry.u32(20).unwrap_or(0);
            let cv_off = if raw_ptr != 0 {
                Some(raw_ptr)
            } else if raw_rva != 0 {
                rva_offset(raw_rva, &layout.sections)
            } else {
                None
            };
            if let Some(off) = cv_off
                && let Some(cv) = file.bytes(off, cv_size.min(4096))
                && cv.len() >= 24
                && &cv[..4] == b"RSDS"
            {
                let d1 = u32::from_le_bytes(cv[4..8].try_into().unwrap());
                let d2 = u16::from_le_bytes(cv[8..10].try_into().unwrap());
                let d3 = u16::from_le_bytes(cv[10..12].try_into().unwrap());
                let d4 = &cv[12..20];
                let age = u32::from_le_bytes(cv[20..24].try_into().unwrap());
                layout.debug_identity.pe_pdb_guid = Some(format!(
                    "{d1:08X}{d2:04X}{d3:04X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}{:02X}",
                    d4[0], d4[1], d4[2], d4[3], d4[4], d4[5], d4[6], d4[7]
                ));
                layout.debug_identity.pe_pdb_age = Some(age);
                let pdb_name = name(&cv[24..]);
                if !pdb_name.is_empty() {
                    layout.debug_identity.pe_pdb_path = Some(pdb_name);
                }
                break;
            }
        }
    }
    if directory_count > 1 {
        let directory = optional.u32(directories + 8).unwrap_or(0);
        if directory != 0 {
            let descriptor_count =
                (optional.u32(directories + 12).unwrap_or(0) as usize / 20).min(8192);
            if let Some(offset) = rva_offset(directory, &layout.sections) {
                let word_len = if wide { 8 } else { 4 };
                let ordinal_flag = if wide { 1 << 63 } else { 1 << 31 };
                for index in 0..descriptor_count {
                    let Some(descriptor) = file.record(offset + index * 20, 20) else {
                        break;
                    };
                    let name_rva = descriptor.u32(12).unwrap();
                    let iat = descriptor.u32(16).unwrap();
                    if name_rva == 0 || iat == 0 {
                        break;
                    }
                    let Some(name_offset) = rva_offset(name_rva, &layout.sections) else {
                        continue;
                    };
                    let library = file.name(name_offset);
                    layout.libraries.push(library.clone());
                    let lookup = descriptor.u32(0).filter(|rva| *rva != 0).unwrap_or(iat);
                    let Some(table_offset) = rva_offset(lookup, &layout.sections) else {
                        continue;
                    };
                    for slot in 0..65_536 {
                        if layout.symbols.len() >= 500_000 {
                            break;
                        }
                        let Some(value) = file
                            .word(table_offset + slot * word_len, wide)
                            .filter(|v| *v != 0)
                        else {
                            break;
                        };
                        let address = base.checked_add(u64::from(iat) + (slot * word_len) as u64);
                        let label = if value & ordinal_flag != 0 {
                            let ordinal = (value & 0xffff) as u16;
                            if let Some(address) = address {
                                layout.pe_ordinal_imports.insert(address, ordinal);
                            }
                            format!("ordinal {ordinal}")
                        } else if let Some(offset) = u32::try_from(value)
                            .ok()
                            .and_then(|v| rva_offset(v, &layout.sections))
                        {
                            file.name(offset + 2)
                        } else {
                            continue;
                        };
                        layout.symbols.push(Symbol {
                            name: format!("{library}!{label}"),
                            size: 0,
                            kind: SymbolKind::Import,
                            address,
                        });
                    }
                }
            }
        }
    }
    // Delay Import Directory (directory index 13, byte offset 104).
    if directory_count > 13
        && let Some(delay_dir) = optional.u32(directories + 104).filter(|&r| r != 0)
        && let Some(mut offset) = rva_offset(delay_dir, &layout.sections)
    {
        for _ in 0..4_096 {
            let Some(desc) = file.record(offset, 32) else {
                break;
            };
            offset += 32;
            let attrs = desc.u32(0).unwrap_or(0);
            let dll_val = desc.u32(4).unwrap_or(0);
            let iat_val = desc.u32(12).unwrap_or(0);
            let int_val = desc.u32(16).unwrap_or(0);
            if dll_val == 0 && iat_val == 0 && int_val == 0 {
                break;
            }
            let to_rva = |val: u32| -> Option<u32> {
                if attrs & 1 != 0 {
                    Some(val)
                } else {
                    u64::from(val)
                        .checked_sub(base)
                        .and_then(|d| u32::try_from(d).ok())
                }
            };
            let Some(dll_rva) = to_rva(dll_val) else {
                continue;
            };
            let Some(dll_off) = rva_offset(dll_rva, &layout.sections) else {
                continue;
            };
            let library = file.name(dll_off);
            if !library.is_empty()
                && !layout
                    .libraries
                    .iter()
                    .any(|l| l.eq_ignore_ascii_case(&library))
            {
                layout.libraries.push(library.clone());
            }
            let Some(iat_rva) = to_rva(iat_val) else {
                continue;
            };
            let lookup_rva = to_rva(int_val).unwrap_or(iat_rva);
            let Some(table_off) = rva_offset(lookup_rva, &layout.sections) else {
                continue;
            };
            let word_len = if wide { 8 } else { 4 };
            let ordinal_flag = if wide { 1_u64 << 63 } else { 1_u64 << 31 };
            for slot in 0..16_384 {
                if layout.symbols.len() >= 500_000 {
                    break;
                }
                let Some(val) = file
                    .word(table_off + slot * word_len, wide)
                    .filter(|v| *v != 0)
                else {
                    break;
                };
                let address = base.checked_add(u64::from(iat_rva) + (slot * word_len) as u64);
                let label = if val & ordinal_flag != 0 {
                    let ord = (val & 0xFFFF) as u16;
                    if let Some(addr) = address {
                        layout.pe_ordinal_imports.insert(addr, ord);
                    }
                    format!("ordinal {ord}")
                } else if let Some(hint_rva) = if attrs & 1 != 0 {
                    u32::try_from(val).ok()
                } else {
                    val.checked_sub(base).and_then(|d| u32::try_from(d).ok())
                } && let Some(name_off) = rva_offset(hint_rva, &layout.sections)
                {
                    file.name(name_off + 2)
                } else {
                    continue;
                };
                layout.symbols.push(Symbol {
                    name: format!("{library}!{label}"),
                    size: 0,
                    kind: SymbolKind::Import,
                    address,
                });
            }
        }
    }
    if directory_count > 0 {
        let directory = optional.u32(directories).unwrap_or(0);
        let size = optional.u32(directories + 4).unwrap_or(0);
        layout.pe_exports = pe_load::exports(data, &layout, directory, size);
        let mut named = Vec::new();
        for export in &layout.pe_exports {
            let PeExportTarget::Address(address) = export.target else {
                continue;
            };
            let Some(section) = layout.section(address) else {
                continue;
            };
            let kind = if section.executable {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            };
            if export.names.is_empty() && section.executable {
                layout.function_starts.push(address);
            }
            named.extend(export.names.iter().map(|label| Symbol {
                name: label.clone(),
                address: Some(address),
                size: 0,
                kind,
            }));
        }
        // The PE name table is sorted independently of ordinal order.
        named.sort_by(|left, right| left.name.cmp(&right.name));
        layout.symbols.extend(named);
    }
    // Harvest stripped Win64 function starts from Exception Directory (`.pdata`, index 3) or `.pdata` section.
    let pdata_regions: Vec<(usize, usize)> = if wide {
        let from_dir = (directory_count > 3)
            .then(|| {
                let pdata_rva = optional.u32(directories + 24).unwrap_or(0);
                let pdata_size = optional.u32(directories + 28).unwrap_or(0) as usize;
                if pdata_rva == 0 || pdata_size < 12 || !pdata_size.is_multiple_of(12) {
                    return None;
                }
                let first = rva_offset(pdata_rva, &layout.sections)?;
                let last_rva = pdata_rva.checked_add(u32::try_from(pdata_size - 1).ok()?)?;
                (rva_offset(last_rva, &layout.sections) == first.checked_add(pdata_size - 1))
                    .then_some((first, pdata_size))
            })
            .flatten();
        if let Some(region) = from_dir {
            vec![region]
        } else {
            layout
                .sections
                .iter()
                .filter(|s| s.name == ".pdata" && s.file_size >= 12)
                .map(|s| (s.offset, s.file_size))
                .collect()
        }
    } else {
        Vec::new()
    };
    for (offset, byte_len) in pdata_regions {
        let count = (byte_len / 12).min(500_000);
        for idx in 0..count {
            let Some(entry) = file.record(offset + idx * 12, 12) else {
                break;
            };
            let begin_rva = entry.u32(0).unwrap();
            let end_rva = entry.u32(4).unwrap();
            if begin_rva == 0 || end_rva <= begin_rva {
                continue;
            }
            if let (Some(start), Some(end)) = (
                base.checked_add(u64::from(begin_rva)),
                base.checked_add(u64::from(end_rva)),
            ) {
                if architecture == Architecture::X86_64 {
                    record_unwind_range(&mut layout, start, end);
                    if layout.unwind_ends.get(&start) == Some(&end)
                        && let Some(info) = entry
                            .u32(8)
                            .filter(|&rva| rva != 0 && rva.is_multiple_of(4))
                            .and_then(|rva| base.checked_add(u64::from(rva)))
                        && layout.file_offset(info).is_some()
                    {
                        layout
                            .pe_unwind_info
                            .entry(start)
                            .and_modify(|prior| {
                                if *prior != info {
                                    *prior = 0;
                                }
                            })
                            .or_insert(info);
                    }
                } else if layout
                    .section(start)
                    .is_some_and(|section| section.executable)
                {
                    layout.function_starts.push(start);
                }
            }
        }
    }
    // Harvest TLS callback addresses (Directory index 9) so pre-entry callbacks are never missed.
    if directory_count > 9 {
        let tls_rva = optional.u32(directories + 72).unwrap_or(0);
        let tls_entry_size = if wide { 40 } else { 24 };
        if tls_rva != 0
            && optional.u32(directories + 76).unwrap_or(0) >= tls_entry_size as u32
            && let Some(offset) = rva_offset(tls_rva, &layout.sections)
            && let Some(last) = tls_rva.checked_add(tls_entry_size as u32 - 1)
            && rva_offset(last, &layout.sections) == offset.checked_add(tls_entry_size - 1)
            && let Some(tls) = file.record(offset, tls_entry_size)
        {
            layout.pe_tls_template = (|| {
                let word = if wide { 8 } else { 4 };
                let start = tls.word(0, wide)?;
                let end = tls.word(word, wide)?;
                let index = tls.word(2 * word, wide)?;
                let index_section = layout.section(index)?;
                if !index_section.writable || !index_section.contains(index.checked_add(3)?) {
                    return None;
                }
                let length = end.checked_sub(start)?;
                let initialized = if length == 0 {
                    0..0
                } else {
                    let section = layout.section(start)?;
                    if !section.contains(end - 1) {
                        return None;
                    }
                    let local = usize::try_from(start - section.address).ok()?;
                    let backed = u64::try_from(section.file_size.saturating_sub(local))
                        .ok()?
                        .min(length) as usize;
                    let offset = section.offset.checked_add(local)?;
                    if backed == 0 {
                        0..0
                    } else {
                        offset..offset.checked_add(backed)?
                    }
                };
                let zero_fill =
                    u64::from(tls.u32(4 * word)?).checked_add(length - initialized.len() as u64)?;
                let alignment = (tls.u32(4 * word + 4)? >> 20) & 0xf;
                Some(PeTlsTemplate {
                    initialized,
                    index,
                    zero_fill,
                    alignment: 1 << alignment.saturating_sub(1).min(13),
                })
            })();
            let callbacks_va = tls.word(if wide { 24 } else { 12 }, wide).unwrap_or(0);
            if let Some(rva) = callbacks_va
                .checked_sub(base)
                .and_then(|d| u32::try_from(d).ok())
                && let Some(cb_offset) = rva_offset(rva, &layout.sections)
            {
                let word_len = if wide { 8 } else { 4 };
                for idx in 0..64 {
                    let Some(cb_va) = file
                        .word(cb_offset + idx * word_len, wide)
                        .filter(|&v| v != 0)
                    else {
                        break;
                    };
                    if layout.section(cb_va).is_some_and(|s| s.executable) {
                        layout.function_starts.push(cb_va);
                        layout.pe_tls_callbacks.push(cb_va);
                        layout.symbols.push(Symbol {
                            name: format!("tls_callback_{idx}"),
                            address: Some(cb_va),
                            size: 0,
                            kind: SymbolKind::Function,
                        });
                    }
                }
            }
        }
    }
    layout.pe_seh_funclets = pe_unwind::c_exception_funclets(data, &layout);
    layout
        .pe_seh_funclets
        .extend(pe_unwind::custom_exception_handlers(data, &layout));
    layout.pe_seh_funclets.sort_unstable();
    layout.pe_seh_funclets.dedup();
    layout.function_starts.extend(&layout.pe_seh_funclets);
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
    Ok(layout)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pe_extracts_image_base_and_pdata_runtime_functions() {
        let mut pe = vec![0u8; 0x600];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes()); // x86-64
        pe[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes()); // 2 sections
        pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes()); // opt header size
        pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes()); // PE32+
        pe[0xa8..0xac].copy_from_slice(&0x1000_u32.to_le_bytes()); // entry RVA
        pe[0xb0..0xb8].copy_from_slice(&0x140000000_u64.to_le_bytes()); // image base
        pe[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes()); // directory count
        pe[0x120..0x124].copy_from_slice(&0x2000_u32.to_le_bytes()); // Exception Dir (idx 3) RVA
        pe[0x124..0x128].copy_from_slice(&24_u32.to_le_bytes()); // 2 RUNTIME_FUNCTION entries

        // Section 0: .text at RVA 0x1000, raw 0x200
        pe[0x188..0x190].copy_from_slice(b".text\0\0\0");
        pe[0x190..0x194].copy_from_slice(&0x20_u32.to_le_bytes());
        pe[0x194..0x198].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x198..0x19c].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x19c..0x1a0].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x1ac..0x1b0].copy_from_slice(&0x6000_0020_u32.to_le_bytes());

        // Section 1: .pdata at RVA 0x2000, raw 0x400
        let s1 = 0x188 + 40;
        pe[s1..s1 + 8].copy_from_slice(b".pdata\0\0");
        pe[s1 + 8..s1 + 12].copy_from_slice(&24_u32.to_le_bytes());
        pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());

        pe[0x200..0x202].copy_from_slice(&[0x90, 0xc3]);
        pe[0x210..0x212].copy_from_slice(&[0x90, 0xc3]);

        // RUNTIME_FUNCTION[0]: [0x1000..0x1002], RUNTIME_FUNCTION[1]: [0x1010..0x1012]
        pe[0x400..0x404].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x404..0x408].copy_from_slice(&0x1002_u32.to_le_bytes());
        pe[0x40c..0x410].copy_from_slice(&0x1010_u32.to_le_bytes());
        pe[0x410..0x414].copy_from_slice(&0x1012_u32.to_le_bytes());

        let layout = parse(&pe, None, None).unwrap();
        assert_eq!(layout.image_base, Some(0x140000000));
        assert!(layout.function_starts.contains(&0x140001000));
        assert!(layout.function_starts.contains(&0x140001010));
    }

    #[test]
    fn elf_parses_plt_relocation_stub_names_and_macho_arm64e_subtype() {
        // Minimal 64-bit little-endian ELF with a PLT and a non-allocated DWARF section.
        let mut elf = vec![0u8; 0x800];
        elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes()); // e_entry
        let shoff = 0x500usize;
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64_u16.to_le_bytes()); // e_shentsize
        elf[60..62].copy_from_slice(&7_u16.to_le_bytes()); // e_shnum
        elf[62..64].copy_from_slice(&1_u16.to_le_bytes()); // e_shstrndx = 1

        // Section name strings at 0x100
        let shstr = b"\0.shstrtab\0.plt\0.dynsym\0.dynstr\0.rela.plt\0.debug_info\0";
        elf[0x100..0x100 + shstr.len()].copy_from_slice(shstr);
        // .dynstr at 0x180: "\0puts\0"
        elf[0x180..0x186].copy_from_slice(b"\0puts\0");
        // .dynsym at 0x200 (2 entries * 24 bytes): entry 1 st_name = 1 ("puts")
        elf[0x200 + 24..0x200 + 28].copy_from_slice(&1_u32.to_le_bytes());
        // .rela.plt at 0x280 (1 entry * 24 bytes): r_info = (1 << 32) | 7
        elf[0x280 + 8..0x280 + 16].copy_from_slice(&((1_u64 << 32) | 7).to_le_bytes());
        // .plt code bytes at 0x300 (32 bytes = PLT0 + 1 stub at 0x401010)
        elf[0x300..0x320].fill(0x90);

        let write_shdr = |buf: &mut [u8],
                          idx: usize,
                          name_off: u32,
                          ty: u32,
                          flags: u64,
                          addr: u64,
                          off: u64,
                          size: u64,
                          link: u32,
                          entsize: u64| {
            let b = shoff + idx * 64;
            buf[b..b + 4].copy_from_slice(&name_off.to_le_bytes());
            buf[b + 4..b + 8].copy_from_slice(&ty.to_le_bytes());
            buf[b + 8..b + 16].copy_from_slice(&flags.to_le_bytes());
            buf[b + 16..b + 24].copy_from_slice(&addr.to_le_bytes());
            buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
            buf[b + 32..b + 40].copy_from_slice(&size.to_le_bytes());
            buf[b + 40..b + 44].copy_from_slice(&link.to_le_bytes());
            buf[b + 56..b + 64].copy_from_slice(&entsize.to_le_bytes());
        };
        write_shdr(&mut elf, 1, 1, 3, 0, 0, 0x100, shstr.len() as u64, 0, 0);
        write_shdr(&mut elf, 2, 11, 1, 6, 0x401000, 0x300, 0x20, 0, 16); // .plt
        write_shdr(&mut elf, 3, 16, 11, 2, 0x402000, 0x200, 48, 4, 24); // .dynsym -> link 4
        write_shdr(&mut elf, 4, 24, 3, 2, 0x402100, 0x180, 6, 0, 0); // .dynstr
        write_shdr(&mut elf, 5, 32, 4, 2, 0x402200, 0x280, 24, 3, 24); // .rela.plt -> link 3
        let debug_name = (shstr.len() - b".debug_info\0".len()) as u32;
        write_shdr(&mut elf, 6, debug_name, 1, 0, 0, 0x380, 4, 0, 0);

        let parsed = parse(&elf, None, None).unwrap();
        assert_eq!(parsed.dwarf_sections[".debug_info"], 0x380..0x384);
        assert_eq!(parsed.address_at(0x380), None);
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "puts@plt" && s.address == Some(0x401010)),
            "{:?}",
            parsed.symbols
        );

        // Minimal thin Mach-O arm64e (cpusubtype 0x80000002 with PAC bits) + LC_UUID
        let mut macho_bin = vec![0u8; 64];
        macho_bin[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        macho_bin[4..8].copy_from_slice(&0x0100_000c_u32.to_le_bytes()); // CPU_TYPE_ARM64
        macho_bin[8..12].copy_from_slice(&0x8000_0002_u32.to_le_bytes()); // CPU_SUBTYPE_ARM64E
        macho_bin[16..20].copy_from_slice(&1_u32.to_le_bytes()); // ncmds = 1
        macho_bin[20..24].copy_from_slice(&24_u32.to_le_bytes()); // sizeofcmds = 24
        macho_bin[32..36].copy_from_slice(&0x1b_u32.to_le_bytes()); // LC_UUID
        macho_bin[36..40].copy_from_slice(&24_u32.to_le_bytes()); // cmdsize
        macho_bin[40..56].copy_from_slice(&[
            0x01, 0x23, 0x45, 0x67, 0x89, 0xab, 0xcd, 0xef, 0x10, 0x32, 0x54, 0x76, 0x98, 0xba,
            0xdc, 0xfe,
        ]);
        let m_layout = parse(&macho_bin, None, None).unwrap();
        assert_eq!(m_layout.subtype.as_deref(), Some("arm64e (PAC)"));
        assert_eq!(
            m_layout.debug_identity.macho_uuid.as_deref(),
            Some("01234567-89AB-CDEF-1032-547698BADCFE")
        );

        // Minimal ELF build-id parser check
        let mut note = Vec::new();
        note.extend_from_slice(&4_u32.to_le_bytes());
        note.extend_from_slice(&4_u32.to_le_bytes());
        note.extend_from_slice(&3_u32.to_le_bytes());
        note.extend_from_slice(b"GNU\0");
        note.extend_from_slice(&[0xde, 0xad, 0xbe, 0xef]);
        assert_eq!(
            parse_elf_gnu_build_id(&note, Endian::Little).as_deref(),
            Some("deadbeef")
        );

        // Minimal PE with IMAGE_DIRECTORY_ENTRY_DEBUG -> RSDS CodeView record
        let mut pe_bin = vec![0u8; 0x300];
        pe_bin[0..2].copy_from_slice(b"MZ");
        pe_bin[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe_bin[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe_bin[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes()); // x86_64
        pe_bin[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes()); // 1 section
        pe_bin[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes()); // SizeOfOptionalHeader
        let opt = 0x98usize;
        pe_bin[opt..opt + 2].copy_from_slice(&0x20b_u16.to_le_bytes()); // PE32+
        pe_bin[opt + 24..opt + 32].copy_from_slice(&0x0001_4000_0000_u64.to_le_bytes());
        pe_bin[opt + 108..opt + 112].copy_from_slice(&7_u32.to_le_bytes()); // NumberOfRvaAndSizes
        // DataDirectory[6] = IMAGE_DIRECTORY_ENTRY_DEBUG at opt + 112 + 48
        pe_bin[opt + 112 + 48..opt + 112 + 52].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe_bin[opt + 112 + 52..opt + 112 + 56].copy_from_slice(&28_u32.to_le_bytes());
        // Section header at 0x98 + 0xf0 = 0x188
        let sh = opt + 0xf0;
        pe_bin[sh..sh + 6].copy_from_slice(b".rdata");
        pe_bin[sh + 8..sh + 12].copy_from_slice(&0x100_u32.to_le_bytes()); // VirtualSize
        pe_bin[sh + 12..sh + 16].copy_from_slice(&0x1000_u32.to_le_bytes()); // VirtualAddress
        pe_bin[sh + 16..sh + 20].copy_from_slice(&0x100_u32.to_le_bytes()); // SizeOfRawData
        pe_bin[sh + 20..sh + 24].copy_from_slice(&0x200_u32.to_le_bytes()); // PointerToRawData
        // IMAGE_DEBUG_DIRECTORY at 0x200
        pe_bin[0x200 + 12..0x200 + 16].copy_from_slice(&2_u32.to_le_bytes()); // Type = CODEVIEW
        pe_bin[0x200 + 16..0x200 + 20].copy_from_slice(&36_u32.to_le_bytes()); // SizeOfData
        pe_bin[0x200 + 20..0x200 + 24].copy_from_slice(&0x1040_u32.to_le_bytes()); // AddressOfRawData
        pe_bin[0x200 + 24..0x200 + 28].copy_from_slice(&0x240_u32.to_le_bytes()); // PointerToRawData
        // RSDS record at 0x240
        pe_bin[0x240..0x244].copy_from_slice(b"RSDS");
        pe_bin[0x244..0x248].copy_from_slice(&0x1122_3344_u32.to_le_bytes());
        pe_bin[0x248..0x24a].copy_from_slice(&0x5566_u16.to_le_bytes());
        pe_bin[0x24a..0x24c].copy_from_slice(&0x7788_u16.to_le_bytes());
        pe_bin[0x24c..0x254].copy_from_slice(&[0x99, 0xaa, 0xbb, 0xcc, 0xdd, 0xee, 0xff, 0x00]);
        pe_bin[0x254..0x258].copy_from_slice(&3_u32.to_le_bytes());
        pe_bin[0x258..0x264].copy_from_slice(b"C:\\app.pdb\0\0");
        let pe_layout = parse(&pe_bin, None, None).unwrap();
        assert_eq!(
            pe_layout.debug_identity.pe_pdb_guid.as_deref(),
            Some("112233445566778899AABBCCDDEEFF00")
        );
        assert_eq!(pe_layout.debug_identity.pe_pdb_age, Some(3));
        assert_eq!(
            pe_layout.debug_identity.pe_pdb_path.as_deref(),
            Some("C:\\app.pdb")
        );
    }
}
