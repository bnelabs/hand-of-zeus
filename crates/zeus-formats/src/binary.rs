use std::{collections::HashSet, ops::Range};
pub use zeus_core::arch::{
    Architecture, Endian, Layout, RawOptions, Section, Slice, Symbol, SymbolKind,
};
use zeus_core::arch::{PeExportTarget, PeTlsTemplate};

mod arm_exidx;
pub(crate) mod console;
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

fn range_clamped(offset: u64, size: u64, length: usize) -> Option<(Range<usize>, bool)> {
    let start = usize::try_from(offset).ok()?;
    if size == 0 {
        return (start <= length).then_some((start..start, false));
    }
    if start >= length {
        return None;
    }
    if let Some(end) = usize::try_from(size)
        .ok()
        .and_then(|s| start.checked_add(s))
        && end <= length
    {
        return Some((start..end, false));
    }
    Some((start..length, true))
}

const MAX_DWARF_DECOMPRESSED: usize = 128 * 1024 * 1024;

fn decompress_dwarf_bytes(
    raw: &[u8],
    shf_compressed: bool,
    wide: bool,
    endian: Endian,
    label: &str,
) -> Option<(String, std::sync::Arc<[u8]>)> {
    use std::io::Read as _;
    let canonical = if let Some(rest) = label.strip_prefix(".zdebug_") {
        format!(".debug_{rest}")
    } else if let Some(rest) = label.strip_prefix("__zdebug_") {
        format!(".debug_{rest}")
    } else {
        label.to_owned()
    };
    let (ch_type, payload) = if shf_compressed {
        let reader = Reader { data: raw, endian };
        let hdr_len = if wide { 24 } else { 12 };
        if raw.len() < hdr_len {
            return None;
        }
        let ch_type = reader.u32(0)?;
        (ch_type, &raw[hdr_len..])
    } else if (label.starts_with(".zdebug_") || label.starts_with("__zdebug_"))
        && raw.len() >= 12
        && &raw[..4] == b"ZLIB"
    {
        (1u32, &raw[12..])
    } else {
        return None;
    };
    let mut out = Vec::new();
    let ok = match ch_type {
        // ELFCOMPRESS_ZLIB
        1 => {
            let mut dec =
                flate2::read::ZlibDecoder::new(payload).take(MAX_DWARF_DECOMPRESSED as u64);
            dec.read_to_end(&mut out).is_ok()
        }
        // ELFCOMPRESS_ZSTD
        2 => {
            let Ok(dec) = ruzstd::decoding::StreamingDecoder::new(payload) else {
                return None;
            };
            dec.take(MAX_DWARF_DECOMPRESSED as u64)
                .read_to_end(&mut out)
                .is_ok()
        }
        _ => false,
    };
    ok.then(|| (canonical, std::sync::Arc::from(out)))
}

fn is_ignored_elf_notype_label(label: &str) -> bool {
    label.starts_with("$a")
        || label.starts_with("$t")
        || label.starts_with("$d")
        || label.starts_with("$x")
        || label.starts_with(".L")
        || matches!(
            label,
            "_etext"
                | "_edata"
                | "_end"
                | "__bss_start"
                | "__executable_start"
                | "__ehdr_start"
                | "_DYNAMIC"
                | "_GLOBAL_OFFSET_TABLE_"
                | "__TMC_END__"
                | "__FRAME_END__"
                | "__JCR_END__"
                | "__dso_handle"
        )
        || label.starts_with("__start_")
        || label.starts_with("__stop_")
        || label.starts_with("__init_array")
        || label.starts_with("__fini_array")
        || label.starts_with("__preinit_array")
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
        let record = reader
            .record(8 + index * stride, stride)
            .ok_or("Invalid universal Mach-O slice.")?;
        let size_offset = if wide { 16 } else { 12 };
        let offset = record
            .word(8, wide)
            .ok_or("Invalid universal Mach-O slice offset.")?;
        let size = record
            .word(size_offset, wide)
            .ok_or("Invalid universal Mach-O slice size.")?;
        let range =
            range(offset, size, data.len()).ok_or("Invalid universal Mach-O slice range.")?;
        let cputype = record.u32(0).ok_or("Invalid universal Mach-O cputype.")?;
        let cpusubtype = record
            .u32(4)
            .ok_or("Invalid universal Mach-O cpusubtype.")?;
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
        if crate::ecu_flash::looks_like_frf(data) {
            return crate::ecu_flash::parse_frf(data, Some(options));
        }
        if crate::ecu_flash::looks_like_bmw_flash(data) {
            return crate::ecu_flash::parse_bmw_flash(data, Some(options));
        }
        if crate::ecu_flash::looks_like_gbf(data) {
            return crate::ecu_flash::parse_gbf(data, Some(options));
        }
        if crate::ecu_flash::looks_like_oem_block_header(data) {
            return crate::ecu_flash::parse_oem_block_container(data, Some(options));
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
        if options.architecture == Architecture::Thumb && data.len() >= 8 {
            let sp = match options.resolved_endian() {
                Endian::Little => u32::from_le_bytes([data[0], data[1], data[2], data[3]]),
                Endian::Big => u32::from_be_bytes([data[0], data[1], data[2], data[3]]),
            };
            let reset = match options.resolved_endian() {
                Endian::Little => u32::from_le_bytes([data[4], data[5], data[6], data[7]]),
                Endian::Big => u32::from_be_bytes([data[4], data[5], data[6], data[7]]),
            };
            let reset_va = u64::from(reset & !1);
            if sp.is_multiple_of(4)
                && (0x1000_0000..=0x4000_0000).contains(&sp)
                && (reset & 1) == 1
                && reset_va >= options.base
                && reset_va < options.base.saturating_add(data.len() as u64)
            {
                layout.entry = Some(reset_va);
            }
        }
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
            } else if crate::ecu_flash::looks_like_frf(payload) {
                crate::ecu_flash::parse_frf(payload, None)
            } else if crate::ecu_flash::looks_like_bmw_flash(payload) {
                crate::ecu_flash::parse_bmw_flash(payload, None)
            } else if crate::ecu_flash::looks_like_gbf(payload) {
                crate::ecu_flash::parse_gbf(payload, None)
            } else if crate::ecu_flash::looks_like_oem_block_header(payload) {
                crate::ecu_flash::parse_oem_block_container(payload, None)
            } else if crate::ecu_flash::looks_like_odx_flash(payload) {
                crate::ecu_flash::parse_odx_flash(payload, None)
            } else if crate::ti_coff::looks_like_ti_coff(payload) {
                crate::ti_coff::parse_ti_coff(payload)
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
    let cputype = header.u32(4).ok_or("Truncated Mach-O header.")?;
    let cpusubtype = header.u32(8).ok_or("Truncated Mach-O header.")?;
    let mut layout = Layout::new(
        "Mach-O",
        Architecture::macho(cputype),
        endian,
        if wide { 64 } else { 32 },
    );
    layout.subtype = macho_subtype(cputype, cpusubtype);
    layout.slice = 0..data.len();
    let count = header.u32(16).ok_or("Truncated Mach-O header.")? as usize;
    let command_size = header.u32(20).ok_or("Truncated Mach-O header.")? as usize;
    let commands = file
        .record(header_size, command_size)
        .ok_or("Truncated Mach-O load commands.")?;
    if count > command_size / 8 {
        return Err("Invalid Mach-O load command count.".into());
    }
    let mut cursor = 0;
    let mut text_address = None::<u64>;
    let mut main_offset = None::<u64>;
    let mut thread_entry = None::<u64>;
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
                let group = name(command.bytes(8, 16).ok_or("Truncated Mach-O segment.")?);
                let address = command
                    .word(24, segment_wide)
                    .ok_or("Truncated Mach-O segment.")?;
                let vmsize = command
                    .word(if segment_wide { 32 } else { 28 }, segment_wide)
                    .ok_or("Truncated Mach-O segment.")?;
                let fileoff = command
                    .word(if segment_wide { 40 } else { 32 }, segment_wide)
                    .ok_or("Truncated Mach-O segment.")?;
                let filesize = command
                    .word(if segment_wide { 48 } else { 36 }, segment_wide)
                    .ok_or("Truncated Mach-O segment.")?;
                layout
                    .macho_segments
                    .push(zeus_core::arch::MachoSegmentInfo {
                        name: group.clone(),
                        vmaddr: address,
                        vmsize,
                        fileoff,
                        filesize,
                    });
                if group == "__TEXT" {
                    text_address = Some(address);
                }
                let protection = command
                    .u32(segment_header - 12)
                    .ok_or("Truncated Mach-O segment.")?;
                let section_count = command
                    .u32(segment_header - 8)
                    .ok_or("Truncated Mach-O segment.")?
                    as usize;
                if section_count > (size - segment_header) / stride {
                    return Err("Invalid Mach-O section count.".into());
                }
                for index in 0..section_count {
                    let section = command
                        .record(segment_header + index * stride, stride)
                        .ok_or("Truncated Mach-O section.")?;
                    let label = name(section.bytes(0, 16).ok_or("Truncated Mach-O section.")?);
                    let address = section
                        .word(32, segment_wide)
                        .ok_or("Truncated Mach-O section.")?;
                    let declared_size = section
                        .word(if segment_wide { 40 } else { 36 }, segment_wide)
                        .ok_or("Truncated Mach-O section.")?;
                    let offset = section
                        .u32(if segment_wide { 48 } else { 40 })
                        .ok_or("Truncated Mach-O section.")?
                        as usize;
                    let flags = section
                        .u32(stride - if segment_wide { 16 } else { 12 })
                        .ok_or("Truncated Mach-O section.")?;
                    let section_type = flags & 0xff;
                    let file_size = if matches!(section_type, 1 | 0xc | 0x12) {
                        0
                    } else if let Some((r, clamped)) =
                        range_clamped(offset as u64, declared_size, data.len())
                    {
                        if clamped {
                            layout.truncated = true;
                            layout.truncated_sections.push(label.clone());
                        }
                        r.len()
                    } else {
                        0
                    };
                    let executable = flags & 0x80000400 != 0 || section_type == 8;
                    if section_type == 8 {
                        let first = section
                            .u32(stride - if segment_wide { 12 } else { 8 })
                            .unwrap_or(0);
                        let width = section
                            .u32(stride - if segment_wide { 8 } else { 4 })
                            .unwrap_or(0);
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
            0x4 | 0x5 => {
                // LC_THREAD / LC_UNIXTHREAD
                if thread_entry.is_none()
                    && let (Some(flavor), Some(u32_count)) = (command.u32(8), command.u32(12))
                {
                    let state_bytes = (u32_count as usize).saturating_mul(4);
                    if let Some(state) = command.record(16, state_bytes) {
                        let pc = match (layout.architecture, flavor) {
                            (Architecture::X86_64, 4) if u32_count >= 42 => {
                                state.word(16 * 8, true)
                            }
                            (Architecture::X86, 1) if u32_count >= 16 => {
                                state.u32(10 * 4).map(u64::from)
                            }
                            (Architecture::Arm64, 6) if u32_count >= 68 => state.word(32 * 8, true),
                            (Architecture::Arm, 1) if u32_count >= 17 => {
                                state.u32(15 * 4).map(|v| u64::from(v & !1))
                            }
                            (Architecture::PowerPc32, 1) if u32_count >= 40 => {
                                state.u32(0).map(u64::from)
                            }
                            (Architecture::PowerPc64, 5) if u32_count >= 76 => state.word(0, true),
                            _ => None,
                        };
                        if let Some(entry_va) = pc.filter(|&v| v != 0) {
                            thread_entry = Some(entry_va);
                        }
                    }
                }
            }
            0x1d => {
                // LC_CODE_SIGNATURE
                layout.macho_code_signature = command
                    .u32(8)
                    .zip(command.u32(12))
                    .and_then(|(off, sz)| range(u64::from(off), u64::from(sz), data.len()));
            }
            0x21 | 0x2c => {
                // LC_ENCRYPTION_INFO / LC_ENCRYPTION_INFO_64
                if let (Some(cryptoff), Some(cryptsize), Some(cryptid)) =
                    (command.u32(8), command.u32(12), command.u32(16))
                {
                    layout.macho_encryption = Some(zeus_core::arch::MachoEncryptionInfo {
                        cryptoff,
                        cryptsize,
                        cryptid,
                    });
                }
            }
            0x26 => starts = command.u32(8).zip(command.u32(12)),
            0x80000033 => exports_trie = command.u32(8).zip(command.u32(12)),
            0x22 | 0x80000022 => {
                let opt_range = |off_idx: usize, sz_idx: usize| {
                    let off = command.u32(off_idx)?;
                    let sz = command.u32(sz_idx)?;
                    (sz > 0).then(|| range(u64::from(off), u64::from(sz), data.len()))?
                };
                layout.macho_dyld_info = Some(zeus_core::arch::MachoDyldInfo {
                    rebase: opt_range(8, 12),
                    bind: opt_range(16, 20),
                    weak_bind: opt_range(24, 28),
                    lazy_bind: opt_range(32, 36),
                    export: opt_range(40, 44),
                });
                if exports_trie.is_none()
                    && let (Some(off), Some(sz)) = (command.u32(40), command.u32(44))
                    && sz > 0
                {
                    exports_trie = Some((off, sz));
                }
            }
            0x80000035 => {
                // LC_FILESET_ENTRY
                if let (Some(vmaddr), Some(fileoff), Some(name_off)) = (
                    command.word(8, true),
                    command.word(16, true),
                    command.u32(24),
                ) {
                    let entry_id = command.name(name_off as usize);
                    layout
                        .macho_fileset_entries
                        .push(zeus_core::arch::MachoFilesetEntry {
                            vmaddr,
                            fileoff,
                            entry_id,
                        });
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
        .and_then(|(base, offset)| base.checked_add(offset))
        .or(thread_entry);
    if let Some(entry_va) = layout.entry
        && layout.section(entry_va).is_some_and(|s| s.executable)
    {
        layout.function_starts.push(entry_va);
    }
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
        let offset = table.u32(8).unwrap_or(0) as usize;
        let count = table.u32(12).unwrap_or(0) as usize;
        let strings = table
            .u32(16)
            .zip(table.u32(20))
            .and_then(|(off, len)| file.record(off as usize, len as usize));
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
                let Some(mut address) = record.word(8, wide) else {
                    continue;
                };
                let Some(strx) = record.u32(0) else {
                    continue;
                };
                let label = strings.name(strx as usize);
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
            let offset = table.u32(56).unwrap_or(0) as usize;
            let count = table.u32(60).unwrap_or(0) as usize;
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
        let mut seen_starts: std::collections::HashSet<u64> =
            layout.function_starts.iter().copied().collect();
        let mut seen_symbols: std::collections::HashSet<(Option<u64>, String)> = layout
            .symbols
            .iter()
            .map(|s| (s.address, s.name.clone()))
            .collect();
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
                if is_exec && seen_starts.insert(addr) {
                    layout.function_starts.push(addr);
                }
                if seen_symbols.insert((Some(addr), exp.name.clone())) {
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
    if layout.macho_dyld_info.is_some() {
        for entry in crate::metadata::macho_dyld_info_entries(data, &layout) {
            if let crate::metadata::MachoFixupTarget::Bind { symbol, .. } = entry.target {
                layout
                    .macho_got_imports
                    .entry(entry.slot_va)
                    .or_insert(symbol);
            }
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
    let sym_addrs: std::collections::BTreeSet<u64> = layout
        .symbols
        .iter()
        .filter(|s| !s.name.ends_with(".cold") && !s.name.contains(".cold."))
        .filter_map(|s| s.address)
        .collect();
    let is_regular_exec = |l: &Layout, addr: u64| {
        l.section(addr).is_some_and(|s| {
            s.executable
                && !matches!(
                    s.name.as_str(),
                    ".plt" | ".plt.sec" | ".plt.got" | ".init" | ".fini"
                )
        })
    };
    let mut last_hot: Option<(u64, u64)> = None;
    for frame in eh_ranges {
        let range = frame.range;
        let exec_ok = is_regular_exec(layout, range.start);
        let attach_to_parent = if frame.is_cold_split
            && exec_ok
            && Some(range.start) != layout.entry
            && !sym_addrs.contains(&range.start)
            && let Some((prev_start, prev_end)) = last_hot
            && range.start != prev_end
            && range.start != prev_start
        {
            Some(prev_start)
        } else {
            None
        };
        if let Some(parent_start) = attach_to_parent {
            record_unwind_fragment(layout, range.start, range.end);
            if range.end > range.start {
                layout
                    .cold_fragment_parents
                    .insert(range.start, (range.end, parent_start));
            }
        } else {
            record_unwind_range(layout, range.start, range.end);
            if exec_ok {
                if let Some((prev_start, _)) = last_hot
                    && range.start < prev_start
                    && Some(range.start) != layout.entry
                    && !sym_addrs.contains(&range.start)
                    && range.end > range.start
                {
                    layout
                        .cold_fragment_candidates
                        .insert(range.start, (range.end, prev_start));
                }
                if !frame.is_cold_split {
                    last_hot = Some((range.start, range.end));
                }
            }
        }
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
    let debug_info_bytes = layout.dwarf_section_len(".debug_info");
    let has_symtab_funcs = layout
        .symbols
        .iter()
        .filter(|s| s.kind == SymbolKind::Function)
        .take(64)
        .count()
        >= 64;
    let skip_eager_dwarf =
        debug_info_bytes > 2 * 1024 * 1024 || (has_symtab_funcs && debug_info_bytes > 512 * 1024);
    if !skip_eager_dwarf {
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
    }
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

fn record_unwind_fragment(layout: &mut Layout, start: u64, end: u64) {
    if let Some(section) = layout.section(start).filter(|section| section.executable)
        && end > start
        && section.contains_file_address(end - 1)
    {
        layout.unwind_ends.entry(start).or_insert(end);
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
    let raw_arch = header.u16(18).ok_or("Truncated ELF header.")?;
    let architecture = match raw_arch {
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
        141 => Architecture::TiC28x,
        173 => Architecture::Rx,
        197 => Architecture::Rl78,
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
    layout.elf_e_type = header.u16(16);
    layout.elf_osabi = data.get(7).copied();
    // The PowerPC ELF ABI uses this bit in both section and segment flags.
    const PPC_VLE: u32 = 0x1000_0000;
    let mut vle_sections = std::collections::BTreeSet::new();
    let elf_type = header.u16(16).unwrap_or(0);
    if !wide && architecture == Architecture::Arm {
        let e_flags = header.u32(36).unwrap_or(0);
        if matches!(elf_type, 2 | 3) {
            // EF_ARM_ABI_FLOAT_HARD in the Arm ELF header.
            layout.elf_arm_vfp_abi = e_flags & 0x600 == 0x400;
        }
        // EF_ARM_BE8 (0x0080_0000): BE-8 has little-endian instructions and big-endian data.
        layout.elf_arm_be8 = endian == Endian::Big && (e_flags & 0x0080_0000) != 0;
        if endian == Endian::Big && layout.subtype.is_none() {
            layout.subtype = Some(if layout.elf_arm_be8 {
                "ARM BE-8".into()
            } else {
                "ARM BE-32".into()
            });
        }
    }
    if matches!(architecture, Architecture::Mips32 | Architecture::Mips64) {
        let e_flags = header.u32(if wide { 48 } else { 36 }).unwrap_or(0);
        layout.elf_mips16 = (e_flags & 0x0400_0000) != 0;
        layout.elf_micromips = (e_flags & 0x0200_0000) != 0;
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
    let entry = header.word(24, wide).ok_or("Truncated ELF header.")?;
    if matches!(architecture, Architecture::Mips32 | Architecture::Mips64) && (entry & 1) == 1 {
        layout.elf_mips16 = true;
    }
    layout.entry = (entry != 0).then_some(if architecture == Architecture::Arm {
        entry & !1
    } else {
        entry
    });
    let relocatable = elf_type == 1;
    let ph_offset = usize::try_from(
        header
            .word(if wide { 32 } else { 28 }, wide)
            .ok_or("Truncated ELF header.")?,
    )
    .map_err(|_| "Invalid ELF program table offset.")?;
    let ph_stride = header
        .u16(if wide { 54 } else { 42 })
        .ok_or("Truncated ELF header.")? as usize;
    let ph_count = header
        .u16(if wide { 56 } else { 44 })
        .ok_or("Truncated ELF header.")? as usize;
    if ph_count > 0 && ph_stride < if wide { 56 } else { 32 } {
        return Err("Invalid ELF program entry size.".into());
    }
    let programs_table = (ph_count > 0)
        .then(|| {
            ph_count
                .checked_mul(ph_stride)
                .and_then(|sz| file.record(ph_offset, sz))
        })
        .flatten();
    let has_valid_pt_load = programs_table.is_some_and(|programs| {
        (0..ph_count).any(|idx| {
            programs
                .record(idx * ph_stride, ph_stride)
                .is_some_and(|p| {
                    p.u32(0) == Some(1) && p.word(if wide { 40 } else { 20 }, wide).unwrap_or(0) > 0
                })
        })
    });

    let parse_section_table = || -> Result<(Option<Reader<'_>>, usize, usize, usize), String> {
        let section_offset = usize::try_from(
            header
                .word(if wide { 40 } else { 32 }, wide)
                .ok_or("Truncated ELF header.")?,
        )
        .map_err(|_| "Invalid ELF section table offset.")?;
        let positions = if wide { [58, 60, 62] } else { [46, 48, 50] };
        let stride = header.u16(positions[0]).ok_or("Truncated ELF header.")? as usize;
        let mut count = header.u16(positions[1]).ok_or("Truncated ELF header.")? as usize;
        let mut name_index = header.u16(positions[2]).ok_or("Truncated ELF header.")? as usize;
        if section_offset != 0 {
            if stride < if wide { 64 } else { 40 } {
                return Err("Invalid ELF section entry size.".into());
            }
            let first = file
                .record(section_offset, stride)
                .ok_or("Truncated ELF section table.")?;
            if count == 0 {
                count = usize::try_from(
                    first
                        .word(if wide { 32 } else { 20 }, wide)
                        .ok_or("Truncated ELF section table.")?,
                )
                .map_err(|_| "Invalid ELF extended section count.")?;
            }
            if name_index == 0xffff {
                name_index = first
                    .u32(if wide { 40 } else { 24 })
                    .ok_or("Truncated ELF section table.")? as usize;
            }
        }
        if count > 65_536 || (count > 0 && section_offset == 0) {
            return Err("Invalid ELF section count.".into());
        }
        if count == 0 {
            return Ok((None, stride, 0, name_index));
        }
        let table_size = count
            .checked_mul(stride)
            .ok_or("Invalid ELF section table length.")?;
        let table = file
            .record(section_offset, table_size)
            .ok_or("Truncated ELF section table.")?;
        Ok((Some(table), stride, count, name_index))
    };
    let (table, stride, count, name_index) = match parse_section_table() {
        Ok(parsed) => parsed,
        Err(err) => {
            if has_valid_pt_load && !relocatable {
                layout.truncated = true;
                (None, 0, 0, 0)
            } else {
                return Err(err);
            }
        }
    };
    let get_section = |index: usize| {
        if index >= count {
            return None;
        }
        table?.record(index * stride, stride)
    };
    let file_range = |section: Reader<'_>| {
        let offset = section.word(if wide { 24 } else { 16 }, wide)?;
        let size = section.word(if wide { 32 } else { 20 }, wide)?;
        range(offset, size, data.len())
    };
    let file_range_clamped = |section: Reader<'_>| {
        let offset = section.word(if wide { 24 } else { 16 }, wide)?;
        let size = section.word(if wide { 32 } else { 20 }, wide)?;
        range_clamped(offset, size, data.len())
    };
    let names = get_section(name_index)
        .and_then(file_range)
        .map(|r| &data[r]);
    let mut bases = vec![None; count];
    let mut sec_to_layout = vec![None; count];
    let mut next_reloc_base = 0x1000_u64;
    for (index, base) in bases.iter_mut().enumerate().skip(1) {
        let Some(section) = get_section(index) else {
            continue;
        };
        let (Some(flags), Some(raw_name_off)) = (section.word(8, wide), section.u32(0)) else {
            continue;
        };
        let name_offset = raw_name_off as usize;
        let label = names
            .and_then(|n| n.get(name_offset..))
            .map(name)
            .filter(|n| !n.is_empty());
        if flags & 2 == 0 {
            if section.u32(4) == Some(7)
                && let Some(range) = file_range(section)
            {
                collect_elf_notes(&data[range.clone()], endian, &mut layout.elf_notes);
                if layout.debug_identity.elf_build_id.is_none() {
                    layout.debug_identity.elf_build_id =
                        parse_elf_gnu_build_id(&data[range], endian);
                }
            }
            if section.u32(4) == Some(1)
                && let Some(label) =
                    label.filter(|name| name.starts_with(".debug_") || name.starts_with(".zdebug_"))
                && let Some(range) = file_range(section)
            {
                if flags & 0x800 != 0 || label.starts_with(".zdebug_") {
                    if let Some((canon, decompressed)) = decompress_dwarf_bytes(
                        &data[range],
                        flags & 0x800 != 0,
                        wide,
                        endian,
                        &label,
                    ) {
                        layout.dwarf_decompressed.insert(canon, decompressed);
                    }
                } else {
                    layout.dwarf_sections.insert(label, range);
                }
            }
            continue;
        }
        if (section.u32(4) == Some(7) || label.as_deref() == Some(".note.gnu.build-id"))
            && let Some(range) = file_range(section)
        {
            collect_elf_notes(&data[range.clone()], endian, &mut layout.elf_notes);
            if layout.debug_identity.elf_build_id.is_none() {
                layout.debug_identity.elf_build_id = parse_elf_gnu_build_id(&data[range], endian);
            }
        }
        let Some(size) = section.word(if wide { 32 } else { 20 }, wide) else {
            continue;
        };
        let address = if relocatable {
            let assigned = next_reloc_base;
            next_reloc_base = assigned
                .checked_add(size.max(1))
                .and_then(|end| end.checked_add(15))
                .ok_or("Relocatable ELF sections exceed the address range.")?
                & !15;
            assigned
        } else {
            section
                .word(if wide { 16 } else { 12 }, wide)
                .ok_or("Truncated ELF section address.")?
        };
        *base = Some(address);
        let sec_label = label.unwrap_or_else(|| format!("section {index}"));
        let file_bytes = (section.u32(4) != Some(8))
            .then(|| file_range_clamped(section))
            .flatten();
        let (offset, file_size) = file_bytes
            .map(|(r, clamped)| {
                if clamped {
                    layout.truncated = true;
                    layout.truncated_sections.push(sec_label.clone());
                }
                (r.start, r.len())
            })
            .unwrap_or_default();
        if architecture == Architecture::PowerPc32 && flags & u64::from(PPC_VLE) != 0 {
            vle_sections.insert((address, offset));
        }
        sec_to_layout[index] = Some(layout.sections.len());
        let unit = u64::from(architecture.address_unit_bytes().max(1));
        layout.sections.push(Section {
            group: if relocatable {
                "Object".into()
            } else {
                "Memory".into()
            },
            name: sec_label,
            address,
            size: size.div_ceil(unit),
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
    {
        let offset = header
            .word(if wide { 32 } else { 28 }, wide)
            .and_then(|v| usize::try_from(v).ok())
            .ok_or("Invalid ELF program table offset.")?;
        let stride = header
            .u16(if wide { 54 } else { 42 })
            .ok_or("Truncated ELF header.")? as usize;
        let count = header
            .u16(if wide { 56 } else { 44 })
            .ok_or("Truncated ELF header.")? as usize;
        if count > 0 && stride < if wide { 56 } else { 32 } {
            return Err("Invalid ELF program entry size.".into());
        }
        if let Some(programs) = count
            .checked_mul(stride)
            .and_then(|sz| file.record(offset, sz))
        {
            let need_sections = layout.sections.is_empty();
            let unit = u64::from(architecture.address_unit_bytes().max(1));
            for index in 0..count {
                let Some(p) = programs.record(index * stride, stride) else {
                    break;
                };
                let p_type = p.u32(0);
                if p_type == Some(4)
                    && let (Some(off), Some(fsz)) = (
                        p.word(if wide { 8 } else { 4 }, wide),
                        p.word(if wide { 32 } else { 16 }, wide),
                    )
                    && let Some(r) = range(off, fsz, data.len())
                {
                    collect_elf_notes(&data[r.clone()], endian, &mut layout.elf_notes);
                    if layout.debug_identity.elf_build_id.is_none() {
                        layout.debug_identity.elf_build_id =
                            parse_elf_gnu_build_id(&data[r], endian);
                    }
                }
                if p_type != Some(1) {
                    continue;
                }
                let (
                    Some(flags),
                    Some(vaddr),
                    Some(paddr),
                    Some(raw_offset),
                    Some(raw_file_size),
                    Some(size),
                ) = (
                    p.u32(if wide { 4 } else { 24 }),
                    p.word(if wide { 16 } else { 8 }, wide),
                    p.word(if wide { 24 } else { 12 }, wide),
                    p.word(if wide { 8 } else { 4 }, wide),
                    p.word(if wide { 32 } else { 16 }, wide),
                    p.word(if wide { 40 } else { 20 }, wide),
                )
                else {
                    continue;
                };
                let (file_off, file_size) =
                    range_clamped(raw_offset, raw_file_size.min(size), data.len())
                        .map(|(r, clamped)| {
                            if clamped {
                                layout.truncated = true;
                                layout.truncated_sections.push(format!("LOAD {index}"));
                            }
                            (r.start, r.len())
                        })
                        .unwrap_or_default();
                if need_sections {
                    layout.elf_sectionless = true;
                    if architecture == Architecture::PowerPc32 && flags & PPC_VLE != 0 {
                        vle_sections.insert((vaddr, file_off));
                    }
                    layout.sections.push(Section {
                        group: "Memory".into(),
                        name: format!("LOAD {index}"),
                        address: vaddr,
                        size,
                        offset: file_off,
                        file_size,
                        executable: flags & 1 != 0,
                        writable: flags & 2 != 0,
                        data: None,
                    });
                } else if !relocatable
                    && file_size > 0
                    && paddr != vaddr
                    && (paddr != 0 || layout.sections.iter().any(|s| s.address == 0))
                {
                    let lma_addr = paddr / unit;
                    let lma_size = (file_size as u64).div_ceil(unit);
                    let lma_end = lma_addr.saturating_add(lma_size);
                    let overlaps = layout.sections.iter().any(|s| {
                        s.size > 0
                            && lma_addr < s.address.saturating_add(s.size)
                            && lma_end > s.address
                    });
                    if !overlaps {
                        layout.sections.push(Section {
                            group: "Memory".into(),
                            name: format!(".lma.load{index}"),
                            address: lma_addr,
                            size: lma_size,
                            offset: file_off,
                            file_size,
                            executable: false,
                            writable: false,
                            data: None,
                        });
                    }
                }
            }
        } else if layout.sections.is_empty() {
            return Err("Truncated ELF program table.".into());
        }
    }
    if layout.subtype.is_none()
        && (layout.elf_osabi == Some(9) || layout.elf_notes.iter().any(|note| note.name == "QNX"))
    {
        layout.subtype = Some("QNX Neutrino".into());
    }
    if !vle_sections.is_empty() {
        let code_sections = layout
            .sections
            .iter()
            .filter(|section| section.executable && section.file_size != 0);
        let modes = code_sections.filter_map(|section| {
            let architecture = if vle_sections.contains(&(section.address, section.offset)) {
                Architecture::PowerPcVle
            } else {
                Architecture::PowerPc32
            };
            Some(zeus_core::arch::ModeSpan {
                start: section.address,
                end: section.address.checked_add(section.file_size as u64)?,
                architecture,
            })
        });
        layout.mode_spans.extend(modes);
        layout.mode_spans.sort_unstable_by_key(|span| span.start);
        if (!layout.mode_spans.is_empty()
            && layout
                .mode_spans
                .iter()
                .all(|span| span.architecture == Architecture::PowerPcVle))
            || layout
                .entry
                .is_some_and(|entry| layout.architecture_at(entry) == Architecture::PowerPcVle)
        {
            layout.architecture = Architecture::PowerPcVle;
        }
    }
    let mut saw_thumb_map = false;
    let mut saw_arm_map = false;
    let mut thumb_funcs = 0usize;
    let mut arm_funcs = 0usize;
    let mut arm_map_marks: Vec<(usize, u64, Option<Architecture>)> = Vec::new();
    for index in 1..count {
        let Some(section) = get_section(index) else {
            continue;
        };
        let Some(kind) = section.u32(4) else {
            continue;
        };
        if !matches!(kind, 2 | 6 | 11) {
            continue;
        }
        let Some(entries) = file_range(section) else {
            continue;
        };
        let Some(link_raw) = section.u32(if wide { 40 } else { 24 }) else {
            continue;
        };
        let link = link_raw as usize;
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
        let stride = section
            .word(if wide { 56 } else { 36 }, wide)
            .and_then(|v| usize::try_from(v).ok())
            .unwrap_or(0);
        if stride < record_size {
            continue;
        }
        for entry in data[entries].chunks_exact(stride).take(500_000) {
            let record = Reader {
                data: entry,
                endian,
            };
            if kind == 6 {
                let Some(tag) = record.word(0, wide) else {
                    break;
                };
                if tag == 0 {
                    break;
                }
                if matches!(tag, 1 | 14 | 15 | 29) {
                    let Some(offset) = record.word(if wide { 8 } else { 4 }, wide) else {
                        continue;
                    };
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
            let (Some(raw_off), Some(raw_sec_idx), Some(value), Some(size)) = (
                record.u32(0),
                record.u16(if wide { 6 } else { 14 }),
                record.word(if wide { 8 } else { 4 }, wide),
                record.word(if wide { 16 } else { 8 }, wide),
            ) else {
                continue;
            };
            let offset = raw_off as usize;
            let label = strings.get(offset..).map(name).unwrap_or_default();
            if label.is_empty() {
                continue;
            }
            let info = record.data[if wide { 4 } else { 12 }];
            let section_index = raw_sec_idx as usize;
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
                (sec, 0) if sec != 0 && sec < 0xff00 && !is_ignored_elf_notype_label(&label) => {
                    let is_exec = if relocatable {
                        sec_to_layout
                            .get(sec)
                            .copied()
                            .flatten()
                            .and_then(|i| layout.sections.get(i))
                            .is_some_and(|s| s.executable)
                    } else {
                        let check_va = if architecture == Architecture::Arm {
                            value & !1
                        } else {
                            value
                        };
                        value != 0 && layout.section(check_va).is_some_and(|s| s.executable)
                    };
                    if is_exec {
                        SymbolKind::Function
                    } else {
                        continue;
                    }
                }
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
            if matches!(architecture, Architecture::Mips32 | Architecture::Mips64)
                && symbol_kind == SymbolKind::Function
                && section_index != 0
                && (value & 1) == 1
            {
                layout.elf_mips16 = true;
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
                if let Some(bytes) = file_range(section)
                    && let Some(raw_addr) = section.u32(12)
                {
                    let address = u64::from(raw_addr);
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
    harvest_elf_init_arrays(
        data,
        count,
        wide,
        endian,
        names,
        &get_section,
        &file_range,
        architecture,
        relocatable,
        &mut layout,
    );
    harvest_mips_pdr(
        data,
        count,
        wide,
        endian,
        names,
        &get_section,
        &file_range,
        architecture,
        relocatable,
        &mut layout,
    );
    if !relocatable {
        harvest_elf_dynamic_phdrs(
            data,
            wide,
            endian,
            architecture,
            table.is_none() || count == 0,
            &header,
            &file,
            &mut layout,
        );
        if matches!(architecture, Architecture::Mips32 | Architecture::Mips64)
            && layout.elf_mips_local_got_range.is_none()
        {
            harvest_mips_static_got(data, wide, endian, architecture, &mut layout);
        }
    }
    harvest_eh_frame_and_dwarf(data, &mut layout);
    resolve_ppc64_opd(data, &mut layout);
    harvest_sce_dynlib(data, wide, endian, &header, &file, &mut layout);
    layout.function_starts.sort_unstable();
    layout.function_starts.dedup();
    Ok(layout)
}

fn harvest_mips_static_got(
    data: &[u8],
    wide: bool,
    endian: Endian,
    architecture: Architecture,
    layout: &mut Layout,
) {
    let Some(sec) = layout.sections.iter().find(|s| s.name == ".got") else {
        return;
    };
    let ptr_size = if wide { 8usize } else { 4usize };
    let min_bytes = (2 * ptr_size) as u64;
    let file_size = sec.file_size as u64;
    if sec.size <= min_bytes || file_size <= min_bytes {
        return;
    }
    let start = sec.address.saturating_add(min_bytes);
    let usable_len = sec.size.min(file_size).min((16_384 * ptr_size) as u64);
    let end = sec.address.saturating_add(usable_len);
    if end <= start {
        return;
    }
    layout.elf_mips_local_got_range = Some((start, end));
    let sec_bytes = sec.bytes(data);
    let rdr = Reader {
        data: sec_bytes,
        endian,
    };
    let slots = (sec_bytes.len() / ptr_size).min(8192);
    for idx in 2..slots {
        if let Some(raw) = rdr.word(idx * ptr_size, wide) {
            let target = if architecture == Architecture::Mips32 {
                raw & !1
            } else {
                raw
            };
            if target > 0x100
                && ((target & 0xFFFF) != 0 || Some(target) == layout.entry)
                && layout
                    .sections
                    .iter()
                    .any(|s| s.executable && s.contains_file_address(target))
            {
                layout.function_starts.push(target);
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn harvest_mips_pdr<'a>(
    data: &'a [u8],
    count: usize,
    wide: bool,
    endian: Endian,
    names: Option<&'a [u8]>,
    get_section: &dyn Fn(usize) -> Option<Reader<'a>>,
    file_range: &dyn Fn(Reader<'a>) -> Option<std::ops::Range<usize>>,
    architecture: Architecture,
    relocatable: bool,
    layout: &mut Layout,
) {
    if relocatable || wide || architecture != Architecture::Mips32 {
        return;
    }
    let Some(table) = names else {
        return;
    };
    for section in (1..count).filter_map(get_section) {
        let sec_name = section
            .u32(0)
            .and_then(|off| table.get(off as usize..))
            .map(name)
            .unwrap_or_default();
        if sec_name != ".pdr" {
            continue;
        }
        let Some(range) = file_range(section) else {
            continue;
        };
        let Some(slice) = data.get(range) else {
            continue;
        };
        if slice.len() < 32 || !slice.len().is_multiple_of(32) {
            continue;
        }
        for chunk in slice.as_chunks::<32>().0.iter().take(65_536) {
            let rec = Reader {
                data: chunk,
                endian,
            };
            let Some(raw) = rec.u32(0) else {
                continue;
            };
            let adr = u64::from(raw);
            if adr != 0
                && adr.is_multiple_of(4)
                && layout
                    .sections
                    .iter()
                    .any(|s| s.executable && s.contains_file_address(adr))
            {
                layout.function_starts.push(adr);
            }
        }
        break;
    }
}

#[allow(clippy::too_many_arguments)]
fn harvest_elf_dynamic_phdrs(
    data: &[u8],
    wide: bool,
    endian: Endian,
    architecture: Architecture,
    no_section_headers: bool,
    header: &Reader<'_>,
    file: &Reader<'_>,
    layout: &mut Layout,
) {
    let Some(phoff) = header
        .word(if wide { 32 } else { 28 }, wide)
        .and_then(|v| usize::try_from(v).ok())
    else {
        return;
    };
    let phentsize = header.u16(if wide { 54 } else { 42 }).unwrap_or(0) as usize;
    let phnum = header.u16(if wide { 56 } else { 44 }).unwrap_or(0) as usize;
    if phnum == 0 || phentsize < if wide { 56 } else { 32 } {
        return;
    }
    let Some(programs) = file.record(phoff, phnum * phentsize) else {
        return;
    };
    let mut dyn_range: Option<std::ops::Range<usize>> = None;
    for index in 0..phnum {
        let Some(p) = programs.record(index * phentsize, phentsize) else {
            break;
        };
        // No early break: PT_GNU_RELRO/PT_INTERP may follow PT_DYNAMIC.
        if p.u32(0) == Some(2) && dyn_range.is_none() {
            let off = p.word(if wide { 8 } else { 4 }, wide).unwrap_or(0);
            let fsz = p.word(if wide { 32 } else { 16 }, wide).unwrap_or(0);
            dyn_range = range(off, fsz, data.len());
        }
        match p.u32(0) {
            Some(0x6474_E552) => layout.elf_has_relro = true, // PT_GNU_RELRO
            Some(3) => layout.elf_pt_interp = true,           // PT_INTERP
            _ => {}
        }
    }
    let Some(dyn_range) = dyn_range else {
        return;
    };
    let va_to_off = |va: u64| -> Option<usize> {
        let sec = layout
            .sections
            .iter()
            .find(|s| s.contains_file_address(va))?;
        let rel = usize::try_from(va.checked_sub(sec.address)?).ok()?;
        sec.offset.checked_add(rel)
    };
    let is_exec = |va: u64| -> bool {
        layout
            .sections
            .iter()
            .any(|s| s.executable && s.contains_file_address(va))
    };

    let esz = if wide { 16 } else { 8 };
    let mut strtab_va: Option<u64> = None;
    let mut strsz: usize = 0;
    let mut symtab_va: Option<u64> = None;
    let mut syment: usize = if wide { 24 } else { 16 };
    let mut hash_va: Option<u64> = None;
    let mut gnu_hash_va: Option<u64> = None;
    let mut mips_symtabno: Option<usize> = None;
    let mut pltgot_va: Option<u64> = None;
    let mut mips_local_gotno: Option<usize> = None;
    let mut mips_gotsym: Option<usize> = None;
    let mut jmprel_va: Option<u64> = None;
    let mut pltrelsz: Option<usize> = None;
    let mut pltrel_type: Option<u64> = None;
    let mut rela_va: Option<u64> = None;
    let mut relasz: Option<usize> = None;
    let mut relaent: Option<usize> = None;
    let mut rel_va: Option<u64> = None;
    let mut relsz: Option<usize> = None;
    let mut relent: Option<usize> = None;
    let mut init_va: Option<u64> = None;
    let mut fini_va: Option<u64> = None;
    let mut init_array: Option<(u64, u64)> = None;
    let mut fini_array: Option<(u64, u64)> = None;
    let mut needed_offs = Vec::new();
    let mut soname_off: Option<usize> = None;

    for entry in data[dyn_range].chunks_exact(esz) {
        let rec = Reader {
            data: entry,
            endian,
        };
        let tag = rec.word(0, wide).unwrap_or(0);
        let val = rec.word(if wide { 8 } else { 4 }, wide).unwrap_or(0);
        match tag {
            0 => break,
            1 => needed_offs.push(val as usize),
            2 => pltrelsz = usize::try_from(val).ok(),
            3 => pltgot_va = Some(val),
            4 => hash_va = Some(val),
            5 => strtab_va = Some(val),
            6 => symtab_va = Some(val),
            7 => rela_va = Some(val),
            8 => relasz = usize::try_from(val).ok(),
            9 => relaent = usize::try_from(val).ok().filter(|&v| v > 0),
            10 => strsz = usize::try_from(val).unwrap_or(0).min(4 * 1024 * 1024),
            11 => {
                syment = usize::try_from(val)
                    .unwrap_or(syment)
                    .max(if wide { 24 } else { 16 })
            }
            12 => init_va = Some(val),
            13 => fini_va = Some(val),
            14 => soname_off = Some(val as usize),
            17 => rel_va = Some(val),
            18 => relsz = usize::try_from(val).ok(),
            19 => relent = usize::try_from(val).ok().filter(|&v| v > 0),
            20 => pltrel_type = Some(val),
            23 => jmprel_va = Some(val),
            25 => init_array = Some((val, init_array.map_or(0, |x| x.1))),
            26 => fini_array = Some((val, fini_array.map_or(0, |x| x.1))),
            27 => init_array = Some((init_array.map_or(0, |x| x.0), val)),
            28 => fini_array = Some((fini_array.map_or(0, |x| x.0), val)),
            24 => layout.elf_bind_now = true, // DT_BIND_NOW
            30 => {
                // DT_FLAGS: DF_BIND_NOW = 0x8
                if val & 0x8 != 0 {
                    layout.elf_bind_now = true;
                }
            }
            0x6FFF_FFFB => {
                // DT_FLAGS_1: DF_1_NOW = 0x1, DF_1_PIE = 0x0800_0000
                if val & 0x1 != 0 {
                    layout.elf_bind_now = true;
                }
                if val & 0x0800_0000 != 0 {
                    layout.elf_df1_pie = true;
                }
            }
            0x6FFF_FEF5 => gnu_hash_va = Some(val),
            0x7000_000A => mips_local_gotno = usize::try_from(val).ok(),
            0x7000_0011 => mips_symtabno = usize::try_from(val).ok(),
            0x7000_0013 => mips_gotsym = usize::try_from(val).ok(),
            _ => {}
        }
    }

    let mask_target = |raw: u64| -> u64 {
        if matches!(
            architecture,
            Architecture::Arm | Architecture::Thumb | Architecture::Mips32
        ) {
            raw & !1
        } else {
            raw
        }
    };

    let ptr_size = if wide { 8 } else { 4 };
    if no_section_headers {
        for cand in [init_va, fini_va].into_iter().flatten() {
            let t = mask_target(cand);
            if t != 0 && is_exec(t) {
                layout.function_starts.push(t);
            }
        }
        for (arr_va, arr_sz) in [init_array, fini_array].into_iter().flatten() {
            if arr_va == 0 || arr_sz == 0 || arr_sz > 1024 * 1024 {
                continue;
            }
            if let Some(off) = va_to_off(arr_va)
                && let Some(slice) =
                    data.get(off..off.saturating_add(arr_sz as usize).min(data.len()))
            {
                let rdr = Reader {
                    data: slice,
                    endian,
                };
                for pos in (0..slice.len()).step_by(ptr_size) {
                    if pos + ptr_size > slice.len() {
                        break;
                    }
                    if let Some(raw) = rdr.word(pos, wide) {
                        if raw == 0
                            || (!wide && raw == u64::from(u32::MAX))
                            || (wide && raw == u64::MAX)
                        {
                            continue;
                        }
                        let t = mask_target(raw);
                        if is_exec(t) {
                            layout.function_starts.push(t);
                        }
                    }
                }
            }
        }
    }

    // Harvest MIPS local GOT function pointers (PIC GOT entries [2..local_gotno])
    if matches!(architecture, Architecture::Mips32 | Architecture::Mips64)
        && let (Some(got_va), Some(local_no)) = (pltgot_va, mips_local_gotno)
        && let Some(got_off) = va_to_off(got_va)
    {
        if local_no > 2 {
            let start = got_va.saturating_add((2 * ptr_size) as u64);
            let end = got_va.saturating_add((local_no.min(16_384) * ptr_size) as u64);
            layout.elf_mips_local_got_range = Some((start, end));
        }
        let count = local_no.min(8192);
        if let Some(slice) =
            data.get(got_off..got_off.saturating_add(count * ptr_size).min(data.len()))
        {
            let rdr = Reader {
                data: slice,
                endian,
            };
            for idx in 2..count {
                if let Some(raw) = rdr.word(idx * ptr_size, wide) {
                    let t = mask_target(raw);
                    let is_known_root =
                        Some(t) == layout.entry || Some(t) == init_va || Some(t) == fini_va;
                    if t > 0x100
                        && is_exec(t)
                        && ((t & 0xFFFF) != 0 || is_known_root)
                        && (!no_section_headers
                            || (!init_va.is_some_and(|iv| t < iv)
                                && !fini_va.is_some_and(|fv| t > fv)))
                    {
                        layout.function_starts.push(t);
                    }
                }
            }
        }
    }

    if let Some(str_va) = strtab_va
        && let Some(str_off) = va_to_off(str_va)
    {
        let max_len = if strsz > 0 {
            strsz.min(data.len().saturating_sub(str_off))
        } else {
            (256 * 1024).min(data.len().saturating_sub(str_off))
        };
        let dynstr = &data[str_off..str_off + max_len];
        if no_section_headers {
            for off in needed_offs {
                if let Some(s) = dynstr.get(off..).map(name).filter(|s| !s.is_empty()) {
                    layout.libraries.push(s);
                }
            }
            if let Some(off) = soname_off
                && let Some(s) = dynstr.get(off..).map(name).filter(|s| !s.is_empty())
            {
                layout.elf_soname = Some(s);
            }
        }

        if let Some(sym_va) = symtab_va
            && let Some(sym_off) = va_to_off(sym_va)
        {
            let mut nsyms = mips_symtabno.unwrap_or(0);
            if nsyms == 0
                && let Some(hva) = hash_va
                && let Some(hoff) = va_to_off(hva)
                && let Some(nchain) = file.u32(hoff + 4)
            {
                nsyms = nchain as usize;
            }
            if nsyms == 0
                && let Some(ghva) = gnu_hash_va
                && let Some(ghoff) = va_to_off(ghva)
                && let (Some(nbuckets), Some(symoffset), Some(bloom_size)) =
                    (file.u32(ghoff), file.u32(ghoff + 4), file.u32(ghoff + 8))
            {
                let bloom_bytes = (bloom_size as usize).saturating_mul(ptr_size);
                let buckets_off = ghoff.saturating_add(16).saturating_add(bloom_bytes);
                let chains_off = buckets_off.saturating_add((nbuckets as usize).saturating_mul(4));
                let mut max_sym = symoffset as usize;
                for b in 0..(nbuckets as usize).min(65_536) {
                    if let Some(idx) = file.u32(buckets_off + b * 4)
                        && (idx as usize) >= symoffset as usize
                    {
                        for cur in (idx as usize..).take(4096) {
                            let chain_pos = chains_off + (cur - symoffset as usize) * 4;
                            let Some(val) = file.u32(chain_pos) else {
                                break;
                            };
                            max_sym = max_sym.max(cur + 1);
                            if (val & 1) != 0 {
                                break;
                            }
                        }
                    }
                }
                nsyms = max_sym;
            }
            if nsyms == 0 && str_va > sym_va {
                nsyms = usize::try_from(str_va - sym_va).unwrap_or(0) / syment;
            }
            let default_rela_stride = if wide { 24 } else { 12 };
            let default_rel_stride = if wide { 16 } else { 8 };
            let plt_is_rela = pltrel_type == Some(7) || (pltrel_type.is_none() && wide);
            let reloc_tables = [
                (
                    jmprel_va,
                    pltrelsz,
                    if plt_is_rela {
                        relaent.unwrap_or(default_rela_stride)
                    } else {
                        relent.unwrap_or(default_rel_stride)
                    },
                ),
                (rela_va, relasz, relaent.unwrap_or(default_rela_stride)),
                (rel_va, relsz, relent.unwrap_or(default_rel_stride)),
            ];
            let mut max_reloc_sym = 0usize;
            for (tab_va_opt, tab_sz_opt, stride) in reloc_tables {
                let (Some(tab_va), Some(tab_sz)) = (tab_va_opt, tab_sz_opt) else {
                    continue;
                };
                if tab_va == 0 || tab_sz == 0 || stride < if wide { 16 } else { 8 } {
                    continue;
                }
                let Some(tab_off) = va_to_off(tab_va) else {
                    continue;
                };
                let max_bytes = tab_sz
                    .min(65_536usize.saturating_mul(stride))
                    .min(data.len().saturating_sub(tab_off));
                let Some(slice) = data.get(tab_off..tab_off.saturating_add(max_bytes)) else {
                    continue;
                };
                for chunk in slice.chunks_exact(stride) {
                    let rec = Reader {
                        data: chunk,
                        endian,
                    };
                    let Some(r_info) = rec.word(if wide { 8 } else { 4 }, wide) else {
                        break;
                    };
                    let sym_idx = if wide {
                        (r_info >> 32) as usize
                    } else {
                        (r_info >> 8) as usize
                    };
                    max_reloc_sym = max_reloc_sym.max(sym_idx.saturating_add(1));
                }
            }
            nsyms = nsyms
                .max(max_reloc_sym)
                .min(data.len().saturating_sub(sym_off) / syment);
            let nsyms = nsyms.min(100_000);
            let sym_end = sym_off.saturating_add(nsyms * syment).min(data.len());
            let mut dyn_sym_names: Vec<Option<String>> = Vec::with_capacity(nsyms);
            for chunk in data[sym_off..sym_end].chunks_exact(syment) {
                let rec = Reader {
                    data: chunk,
                    endian,
                };
                let st_name = rec.u32(0).unwrap_or(0) as usize;
                let info = chunk[if wide { 4 } else { 12 }];
                let shndx = rec.u16(if wide { 6 } else { 14 }).unwrap_or(0);
                let value = rec.word(if wide { 8 } else { 4 }, wide).unwrap_or(0);
                let size = rec.word(if wide { 16 } else { 8 }, wide).unwrap_or(0);
                let label = dynstr.get(st_name..).map(name).unwrap_or_default();
                let bare = (!label.is_empty())
                    .then(|| label.split('@').next().unwrap_or(label.as_str()).to_owned());
                dyn_sym_names.push(bare);
                if label.is_empty() || !no_section_headers {
                    continue;
                }
                let kind = match (shndx, info & 0xf) {
                    (0, _) if info >> 4 != 0 => SymbolKind::Import,
                    (_, 2 | 10) => SymbolKind::Function,
                    (_, 1) => SymbolKind::Data,
                    (sec, 0)
                        if sec != 0
                            && sec < 0xff00
                            && !is_ignored_elf_notype_label(&label)
                            && value != 0
                            && is_exec(mask_target(value)) =>
                    {
                        SymbolKind::Function
                    }
                    _ => continue,
                };
                let addr = if kind == SymbolKind::Import {
                    None
                } else {
                    let a = if kind == SymbolKind::Function {
                        mask_target(value)
                    } else {
                        value
                    };
                    layout.section(a).is_some().then_some(a)
                };
                if kind == SymbolKind::Function
                    && let Some(a) = addr
                    && is_exec(a)
                {
                    layout.function_starts.push(a);
                }
                if addr.is_some() || kind == SymbolKind::Import {
                    layout.symbols.push(Symbol {
                        name: label,
                        kind,
                        size,
                        address: addr,
                    });
                }
            }

            // MIPS PIC global GOT imports: entries [local_gotno..] correspond positionally
            // to .dynsym indices [DT_MIPS_GOTSYM .. DT_MIPS_SYMTABNO).
            if matches!(architecture, Architecture::Mips32 | Architecture::Mips64)
                && let (Some(got_va), Some(local_no), Some(gotsym)) =
                    (pltgot_va, mips_local_gotno, mips_gotsym)
            {
                let end_sym = dyn_sym_names.len().min(gotsym.saturating_add(16_384));
                for sym_idx in gotsym..end_sym {
                    if let Some(Some(bare_name)) = dyn_sym_names.get(sym_idx) {
                        let slot_idx = local_no.saturating_add(sym_idx - gotsym);
                        let got_slot_va =
                            got_va.saturating_add((slot_idx.saturating_mul(ptr_size)) as u64);
                        if got_slot_va != 0 {
                            layout
                                .elf_got_imports
                                .entry(got_slot_va)
                                .or_insert_with(|| bare_name.clone());
                        }
                    }
                }
            }

            // sstrip (`e_shnum == 0`) dynamic relocation GOT import recovery
            if no_section_headers {
                for (tab_va_opt, tab_sz_opt, stride) in reloc_tables {
                    let (Some(tab_va), Some(tab_sz)) = (tab_va_opt, tab_sz_opt) else {
                        continue;
                    };
                    if tab_va == 0 || tab_sz == 0 || stride < if wide { 16 } else { 8 } {
                        continue;
                    }
                    let Some(tab_off) = va_to_off(tab_va) else {
                        continue;
                    };
                    let max_bytes = tab_sz
                        .min(65_536usize.saturating_mul(stride))
                        .min(data.len().saturating_sub(tab_off));
                    let Some(slice) = data.get(tab_off..tab_off.saturating_add(max_bytes)) else {
                        continue;
                    };
                    for chunk in slice.chunks_exact(stride) {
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
                        let sym_idx = if wide {
                            (r_info >> 32) as usize
                        } else {
                            (r_info >> 8) as usize
                        };
                        let r_type = if wide {
                            r_info & 0xFFFF_FFFF
                        } else {
                            r_info & 0xFF
                        };
                        let is_rel = (architecture == Architecture::X86_64 && r_type == 8)
                            || (architecture == Architecture::Arm64 && r_type == 1027)
                            || (architecture == Architecture::X86 && r_type == 8);
                        if sym_idx == 0
                            && is_rel
                            && r_offset != 0
                            && stride >= if wide { 24 } else { 12 }
                        {
                            if let Some(target) = rec
                                .word(if wide { 16 } else { 8 }, wide)
                                .filter(|&t| t != 0)
                                && is_exec(target)
                            {
                                layout
                                    .elf_relative_targets
                                    .entry(r_offset)
                                    .or_insert(target);
                            }
                            continue;
                        }
                        if sym_idx == 0 || r_offset == 0 {
                            continue;
                        }
                        if let Some(Some(bare_name)) = dyn_sym_names.get(sym_idx) {
                            layout
                                .elf_got_imports
                                .entry(r_offset)
                                .or_insert_with(|| bare_name.clone());
                        }
                    }
                }
            }
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn harvest_elf_init_arrays<'a>(
    data: &'a [u8],
    count: usize,
    wide: bool,
    endian: Endian,
    names: Option<&'a [u8]>,
    get_section: &dyn Fn(usize) -> Option<Reader<'a>>,
    file_range: &dyn Fn(Reader<'a>) -> Option<std::ops::Range<usize>>,
    architecture: Architecture,
    relocatable: bool,
    layout: &mut Layout,
) {
    if relocatable {
        return;
    }
    let ptr_size = if wide { 8 } else { 4 };
    for section in (1..count).filter_map(get_section) {
        let Some(sh_type) = section.u32(4) else {
            continue;
        };
        let sec_name = names
            .and_then(|table| {
                section
                    .u32(0)
                    .and_then(|off| table.get(off as usize..))
                    .map(name)
            })
            .unwrap_or_default();
        let is_init_table = matches!(sh_type, 14..=16)
            || sec_name.starts_with(".init_array")
            || sec_name.starts_with(".fini_array")
            || sec_name.starts_with(".preinit_array")
            || sec_name.starts_with(".ctors")
            || sec_name.starts_with(".dtors");
        if !is_init_table {
            continue;
        }
        let Some(bytes) = file_range(section) else {
            continue;
        };
        let slice = &data[bytes];
        let reader = Reader {
            data: slice,
            endian,
        };
        for offset in (0..slice.len()).step_by(ptr_size) {
            if offset + ptr_size > slice.len() {
                break;
            }
            let Some(mut target) = reader.word(offset, wide) else {
                continue;
            };
            if target == 0
                || (!wide && target == u64::from(u32::MAX))
                || (wide && target == u64::MAX)
            {
                continue;
            }
            if matches!(architecture, Architecture::Arm | Architecture::Thumb) {
                target &= !1;
            }
            if layout
                .sections
                .iter()
                .any(|s| s.executable && s.contains_file_address(target))
            {
                layout.function_starts.push(target);
            }
        }
    }
}

fn collect_elf_notes(note_bytes: &[u8], endian: Endian, out: &mut Vec<zeus_core::arch::ElfNote>) {
    let reader = Reader {
        data: note_bytes,
        endian,
    };
    let mut pos = 0usize;
    while pos + 12 <= note_bytes.len() && out.len() < 64 {
        let Some(namesz) = reader.u32(pos).map(|v| v as usize) else {
            break;
        };
        let Some(descsz) = reader.u32(pos + 4).map(|v| v as usize) else {
            break;
        };
        let Some(note_type) = reader.u32(pos + 8) else {
            break;
        };
        let name_start = pos + 12;
        let name_padded = (namesz + 3) & !3;
        let Some(desc_start) = name_start.checked_add(name_padded) else {
            break;
        };
        let desc_padded = (descsz + 3) & !3;
        let Some(next_pos) = desc_start.checked_add(desc_padded) else {
            break;
        };
        if desc_start
            .checked_add(descsz)
            .is_none_or(|e| e > note_bytes.len())
            || next_pos > note_bytes.len()
        {
            break;
        }
        let raw_name = &note_bytes[name_start..name_start + namesz];
        let trimmed = raw_name.strip_suffix(&[0]).unwrap_or(raw_name);
        let name = String::from_utf8_lossy(trimmed).into_owned();
        let desc = note_bytes[desc_start..desc_start + descsz.min(4096)].to_vec();
        let note = zeus_core::arch::ElfNote {
            name,
            note_type,
            desc,
        };
        if !out.contains(&note) {
            out.push(note);
        }
        pos = next_pos;
    }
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
        let (plt0, stub_size) = match architecture {
            Architecture::Arm64 | Architecture::RiscV64 | Architecture::RiscV32 => (32_u64, 16_u64),
            Architecture::Arm | Architecture::Thumb => (20_u64, 12_u64),
            Architecture::X86_64 | Architecture::X86 => (16_u64, 16_u64),
            _ => (16_u64, 16_u64),
        };
        let first = s.address.saturating_add(plt0);
        let end = s.address.saturating_add(s.size);
        (first < end).then_some((first, stub_size, end))
    } else {
        None
    };

    for index in 1..count {
        let Some(sec) = get_section(index) else {
            continue;
        };
        let (Some(sh_type), Some(raw_name_off)) = (sec.u32(4), sec.u32(0)) else {
            continue;
        };
        if sh_type != 4 && sh_type != 9 {
            continue;
        }
        let name_off = raw_name_off as usize;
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
        let Some(symtab_raw) = sec.u32(if wide { 40 } else { 24 }) else {
            continue;
        };
        let symtab_idx = symtab_raw as usize;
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
        let Some(strtab_raw) = symtab_sec.u32(if wide { 40 } else { 24 }) else {
            continue;
        };
        let strtab_idx = strtab_raw as usize;
        let Some(strtab) = get_section(strtab_idx)
            .and_then(file_range)
            .and_then(|r| data.get(r))
        else {
            continue;
        };

        for (slot, chunk) in rel_bytes.chunks_exact(rel_stride).enumerate().take(262_144) {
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
            let is_relative = (architecture == Architecture::X86_64 && r_type == 8)
                || (architecture == Architecture::Arm64 && r_type == 1027)
                || (architecture == Architecture::X86 && r_type == 8);
            if is_relative && sh_type == 4 && r_offset != 0 {
                if let Some(target) = rec
                    .word(if wide { 16 } else { 8 }, wide)
                    .filter(|&t| t != 0)
                    && layout.section(target).is_some_and(|s| s.executable)
                {
                    layout.elf_relative_targets.insert(r_offset, target);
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
            let Some(st_name_raw) = sym_rec.u32(0) else {
                continue;
            };
            let st_name = st_name_raw as usize;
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

    if architecture == Architecture::X86_64
        && (!layout.elf_got_imports.is_empty() || !layout.elf_ifuncs.is_empty())
        && let Some(plt_got) = layout.sections.iter().find(|s| s.name == ".plt.got")
    {
        let sec_bytes = plt_got.bytes(data);
        let base_va = plt_got.address;
        let existing_addrs: std::collections::BTreeSet<u64> =
            layout.symbols.iter().filter_map(|s| s.address).collect();
        let mut off = 0usize;
        while off + 6 <= sec_bytes.len() {
            let stub_va = base_va.saturating_add(off as u64);
            let parsed = if let Some(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25, d0, d1, d2, d3]) =
                sec_bytes.get(off..off + 10)
            {
                let disp = i32::from_le_bytes([d0, d1, d2, d3]);
                let got_va = stub_va
                    .wrapping_add(10)
                    .wrapping_add(i64::from(disp) as u64);
                Some((got_va, 16_u64, 16_usize))
            } else if let Some(&[0xf2, 0xff, 0x25, d0, d1, d2, d3]) = sec_bytes.get(off..off + 7) {
                let disp = i32::from_le_bytes([d0, d1, d2, d3]);
                let got_va = stub_va.wrapping_add(7).wrapping_add(i64::from(disp) as u64);
                Some((got_va, 8_u64, 8_usize))
            } else if let Some(&[0xff, 0x25, d0, d1, d2, d3]) = sec_bytes.get(off..off + 6) {
                let disp = i32::from_le_bytes([d0, d1, d2, d3]);
                let got_va = stub_va.wrapping_add(6).wrapping_add(i64::from(disp) as u64);
                Some((got_va, 8_u64, 8_usize))
            } else {
                None
            };
            if let Some((got_va, stub_size, step)) = parsed {
                if let Some(bare_name) = layout.elf_got_imports.get(&got_va)
                    && !existing_addrs.contains(&stub_va)
                {
                    layout.symbols.push(Symbol {
                        name: format!("{bare_name}@plt"),
                        kind: SymbolKind::Import,
                        size: stub_size,
                        address: Some(stub_va),
                    });
                } else if let Some(&resolver) = layout.elf_ifuncs.get(&got_va) {
                    layout.elf_ifuncs.insert(stub_va, resolver);
                }
                off += step;
            } else {
                off += 1;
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
    let machine = coff.u16(0).ok_or("Truncated PE file header.")?;
    let architecture = match machine {
        0x14c | 0x4708 | 0x7a35 => Architecture::X86,
        0x8664 | 0xc020 | 0xfd1d | 0x2ba0 => Architecture::X86_64,
        0x1c0 => Architecture::Arm,
        0x1c2 | 0x1c4 => Architecture::Thumb,
        0xaa64 | 0xec20 | 0xd11d | 0x07a0 => Architecture::Arm64,
        0x5032 => Architecture::RiscV32,
        0x5064 => Architecture::RiscV64,
        other => Architecture::Other(other.into()),
    };
    let opt_size = coff.u16(16).ok_or("Truncated PE file header.")? as usize;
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
    let count = coff.u16(2).ok_or("Truncated PE file header.")? as usize;
    let table_offset = offset
        .checked_add(24)
        .and_then(|v| v.checked_add(opt_size))
        .ok_or("PE section table offset overflow.")?;
    let table_len = count
        .checked_mul(40)
        .ok_or("PE section table size overflow.")?;
    let table = file
        .record(table_offset, table_len)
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
    // DllCharacteristics sits at optional-header offset 70 (0x46) in both PE32
    // and PE32+ (offset 68 is the Subsystem field).
    layout.pe_subsystem = optional.u16(68);
    layout.pe_linker_version = optional.bytes(2, 2).map(|b| (b[0], b[1]));
    layout.pe_section_alignment = optional.u32(32);
    layout.pe_dll_characteristics = optional.u16(70);
    // Rich header (`DanS` .. `Rich` + XOR key) between DOS stub and PE signature.
    if offset > 0x48
        && let Some(dos_stub) = data.get(..offset)
        && let Some(rich_pos) = dos_stub.windows(4).rposition(|w| w == b"Rich")
        && let Some(xor_key) = file.u32(rich_pos + 4)
        && rich_pos >= 0x58
    {
        let dans_masked = 0x536E_6144_u32 ^ xor_key;
        let mut scan = rich_pos.saturating_sub(4);
        let mut dans_pos = None;
        while scan >= 0x40 {
            if file.u32(scan) == Some(dans_masked) {
                dans_pos = Some(scan);
                break;
            }
            if scan < 4 {
                break;
            }
            scan -= 4;
        }
        if let Some(dans) = dans_pos {
            let mut cursor = dans + 16;
            while cursor + 8 <= rich_pos && layout.pe_rich_entries.len() < 256 {
                let comp_id = file.u32(cursor).unwrap_or(0) ^ xor_key;
                let entry_count = file.u32(cursor + 4).unwrap_or(0) ^ xor_key;
                if comp_id != 0 || entry_count != 0 {
                    layout.pe_rich_entries.push(zeus_core::arch::PeRichEntry {
                        prod_id: (comp_id >> 16) as u16,
                        build_id: (comp_id & 0xFFFF) as u16,
                        count: entry_count,
                    });
                }
                cursor += 8;
            }
        }
    }
    let ptr_symtab = coff.u32(8).unwrap_or(0) as usize;
    let num_syms = coff.u32(12).unwrap_or(0) as usize;
    let coff_strtab: Option<&[u8]> = if ptr_symtab != 0
        && let Some(strtab_off) = num_syms
            .checked_mul(18)
            .and_then(|s| ptr_symtab.checked_add(s))
        && let Some(strtab_sz) = file.u32(strtab_off).filter(|&s| s >= 4)
    {
        data.get(
            strtab_off
                ..strtab_off
                    .saturating_add(strtab_sz as usize)
                    .min(data.len()),
        )
    } else {
        None
    };
    let entry = optional.u32(16).ok_or("Missing PE entry point.")?;
    layout.entry = (entry != 0)
        .then(|| base.checked_add(entry.into()))
        .flatten();
    for index in 0..count {
        let Some(section) = table.record(index * 40, 40) else {
            break;
        };
        let (
            Some(virtual_size_u32),
            Some(rva),
            Some(backing_size_u32),
            Some(offset_u32),
            Some(flags),
            Some(raw_name_bytes),
        ) = (
            section.u32(8),
            section.u32(12),
            section.u32(16),
            section.u32(20),
            section.u32(36),
            section.bytes(0, 8),
        )
        else {
            continue;
        };
        let virtual_size = virtual_size_u32 as u64;
        let backing_size = backing_size_u32 as u64;
        let memory_size = if virtual_size == 0 {
            backing_size
        } else {
            virtual_size
        };
        let offset = offset_u32 as usize;
        let raw_name = name(raw_name_bytes);
        let sec_name = if let Some(off_str) = raw_name.strip_prefix('/')
            && let Ok(str_off) = off_str.parse::<usize>()
            && let Some(strtab) = coff_strtab
            && let Some(bytes) = strtab.get(str_off..)
        {
            let resolved = name(bytes);
            if resolved.is_empty() {
                raw_name
            } else {
                resolved
            }
        } else {
            raw_name
        };
        let file_size = if let Some((r, clamped)) =
            range_clamped(offset as u64, backing_size.min(memory_size), data.len())
        {
            if clamped {
                layout.truncated = true;
                layout.truncated_sections.push(sec_name.clone());
            }
            r.len()
        } else {
            0
        };
        if file_size > 0
            && (sec_name.starts_with(".debug_") || sec_name.starts_with(".zdebug_"))
            && let Some(sec_bytes) = data.get(offset..offset + file_size)
        {
            if sec_name.starts_with(".zdebug_") {
                if let Some((canon, decompressed)) =
                    decompress_dwarf_bytes(sec_bytes, false, wide, Endian::Little, &sec_name)
                {
                    layout.dwarf_decompressed.insert(canon, decompressed);
                }
            } else {
                layout
                    .dwarf_sections
                    .insert(sec_name.clone(), offset..offset + file_size);
            }
        }
        let address = base
            .checked_add(rva.into())
            .ok_or("PE section address exceeds the image range.")?;
        layout.sections.push(Section {
            group: "Image".into(),
            name: sec_name,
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
                && let (Ok(d1_b), Ok(d2_b), Ok(d3_b), Ok(age_b)) = (
                    <[u8; 4]>::try_from(&cv[4..8]),
                    <[u8; 2]>::try_from(&cv[8..10]),
                    <[u8; 2]>::try_from(&cv[10..12]),
                    <[u8; 4]>::try_from(&cv[20..24]),
                )
            {
                let d1 = u32::from_le_bytes(d1_b);
                let d2 = u16::from_le_bytes(d2_b);
                let d3 = u16::from_le_bytes(d3_b);
                let d4 = &cv[12..20];
                let age = u32::from_le_bytes(age_b);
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
                    let (Some(name_rva), Some(iat)) = (descriptor.u32(12), descriptor.u32(16))
                    else {
                        break;
                    };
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
                        if let Some(addr) = address {
                            layout.pe_iat_slots.insert(addr);
                        }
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
                if let Some(addr) = address {
                    layout.pe_iat_slots.insert(addr);
                }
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
    // Recover MinGW/GCC PE COFF symbol table entries when present.
    if ptr_symtab != 0 && num_syms > 0 && ptr_symtab < data.len() {
        let mut existing_addrs: HashSet<u64> =
            layout.symbols.iter().filter_map(|s| s.address).collect();
        let mut i = 0usize;
        let max_syms = num_syms.min(500_000);
        while i < max_syms && layout.symbols.len() < 500_000 {
            let Some(sym) = file.record(ptr_symtab + i * 18, 18) else {
                break;
            };
            let Some(name_bytes) = sym.bytes(0, 8) else {
                break;
            };
            let value = sym.u32(8).unwrap_or(0);
            let section_number = sym.u16(12).unwrap_or(0) as i16;
            let sym_type = sym.u16(14).unwrap_or(0);
            let storage_class = sym.bytes(16, 1).map_or(0, |b| b[0]);
            let num_aux = sym.bytes(17, 1).map_or(0, |b| b[0]);
            i = i.saturating_add(1 + usize::from(num_aux));

            if section_number < 1 || !matches!(storage_class, 2 | 3) {
                continue;
            }
            let sym_name = if name_bytes[0..4] == [0, 0, 0, 0] {
                let str_off = u32::from_le_bytes([
                    name_bytes[4],
                    name_bytes[5],
                    name_bytes[6],
                    name_bytes[7],
                ]) as usize;
                coff_strtab
                    .and_then(|st| st.get(str_off..))
                    .map(name)
                    .unwrap_or_default()
            } else {
                name(name_bytes)
            };
            if sym_name.is_empty()
                || sym_name.starts_with('.')
                || matches!(
                    sym_name.as_str(),
                    "__CTOR_LIST__" | "___CTOR_LIST__" | "__DTOR_LIST__" | "___DTOR_LIST__"
                )
            {
                continue;
            }
            let Some(sec) = layout.sections.get((section_number - 1) as usize) else {
                continue;
            };
            let Some(va) = sec.address.checked_add(u64::from(value)) else {
                continue;
            };
            if !sec.contains_file_address(va) {
                continue;
            }
            let is_func =
                sec.executable && (sym_type == 0x20 || (storage_class == 2 && sym_type == 0));
            if is_func {
                layout.function_starts.push(va);
            }
            if existing_addrs.insert(va) {
                layout.symbols.push(Symbol {
                    name: sym_name,
                    address: Some(va),
                    size: 0,
                    kind: if is_func {
                        SymbolKind::Function
                    } else {
                        SymbolKind::Data
                    },
                });
            }
        }
    }
    // Harvest stripped Win64/ARM64 function starts from Exception Directory (`.pdata`, index 3) or `.pdata` section.
    let pdata_stride = if architecture == Architecture::Arm64 {
        8
    } else {
        12
    };
    let pdata_regions: Vec<(usize, usize)> = if wide {
        let from_dir = (directory_count > 3)
            .then(|| {
                let pdata_rva = optional.u32(directories + 24).unwrap_or(0);
                let pdata_size = optional.u32(directories + 28).unwrap_or(0) as usize;
                if pdata_rva == 0 || pdata_size < pdata_stride {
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
                .filter(|s| s.name == ".pdata" && s.file_size >= pdata_stride)
                .map(|s| (s.offset, s.file_size))
                .collect()
        }
    } else {
        Vec::new()
    };
    for (offset, byte_len) in pdata_regions {
        if architecture == Architecture::Arm64 {
            let count = (byte_len / 8).min(500_000);
            for idx in 0..count {
                let Some(entry) = file.record(offset + idx * 8, 8) else {
                    break;
                };
                let (Some(begin_rva), Some(unwind_data)) = (entry.u32(0), entry.u32(4)) else {
                    continue;
                };
                if begin_rva == 0 {
                    continue;
                }
                let Some(start) = base.checked_add(u64::from(begin_rva)) else {
                    continue;
                };
                let flag = unwind_data & 0x3;
                let (func_len, is_arm64_fragment) = if flag != 0 {
                    (u64::from((unwind_data >> 2) & 0x7FF) * 4, false)
                } else if let Some(xoff) = rva_offset(unwind_data, &layout.sections)
                    && let Some(hdr) = file.u32(xoff)
                {
                    let len = u64::from(hdr & 0x3_FFFF) * 4;
                    let e_bit = (hdr >> 21) & 1;
                    let mut ep_cnt = ((hdr >> 22) & 0x1F) as usize;
                    let mut cw = ((hdr >> 27) & 0x1F) as usize;
                    let mut uc_off = xoff.saturating_add(4);
                    if ep_cnt == 0
                        && cw == 0
                        && let Some(ext) = file.u32(uc_off)
                    {
                        ep_cnt = (ext & 0xFFFF) as usize;
                        cw = ((ext >> 16) & 0xFF) as usize;
                        uc_off = uc_off.saturating_add(4);
                    }
                    let is_frag = if e_bit == 0 {
                        uc_off = uc_off.saturating_add(ep_cnt.saturating_mul(4));
                        cw > 0 && data.get(uc_off) == Some(&0xE5)
                    } else {
                        false
                    };
                    (len, is_frag)
                } else {
                    (0, false)
                };
                if func_len > 0
                    && let Some(end) = start.checked_add(func_len)
                {
                    if is_arm64_fragment {
                        record_unwind_fragment(&mut layout, start, end);
                    } else {
                        record_unwind_range(&mut layout, start, end);
                    }
                } else if !is_arm64_fragment
                    && layout
                        .section(start)
                        .is_some_and(|section| section.executable)
                {
                    layout.function_starts.push(start);
                }
            }
            continue;
        }
        let count = (byte_len / 12).min(500_000);
        for idx in 0..count {
            let Some(entry) = file.record(offset + idx * 12, 12) else {
                break;
            };
            let (Some(begin_rva), Some(end_rva)) = (entry.u32(0), entry.u32(4)) else {
                continue;
            };
            if begin_rva == 0 || end_rva <= begin_rva {
                continue;
            }
            if let (Some(start), Some(end)) = (
                base.checked_add(u64::from(begin_rva)),
                base.checked_add(u64::from(end_rva)),
            ) {
                if architecture == Architecture::X86_64 {
                    let info_rva = entry.u32(8).unwrap_or(0);
                    let is_chained = info_rva != 0
                        && rva_offset(info_rva, &layout.sections)
                            .and_then(|o| data.get(o))
                            .is_some_and(|&head| (head >> 3) == 4);
                    if is_chained {
                        record_unwind_fragment(&mut layout, start, end);
                    } else {
                        record_unwind_range(&mut layout, start, end);
                    }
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
    // Load Config Directory (index 10): x86 SEHandlerTable and Control Flow Guard (GuardCFFunctionTable).
    if directory_count > 10 {
        let lc_rva = optional.u32(directories + 80).unwrap_or(0);
        let lc_dir_size = optional.u32(directories + 84).unwrap_or(0) as usize;
        if lc_rva != 0
            && lc_dir_size >= 4
            && let Some(lc_off) = rva_offset(lc_rva, &layout.sections)
            && let Some(declared_size) = file.u32(lc_off).map(|s| s as usize)
        {
            let lc_len = declared_size
                .min(lc_dir_size)
                .min(data.len().saturating_sub(lc_off));
            if let Some(lc) = file.record(lc_off, lc_len) {
                if !wide
                    && lc_len >= 72
                    && let (Some(seh_va), Some(seh_count)) = (
                        lc.u32(0x40).map(u64::from),
                        lc.u32(0x44).map(|c| c as usize),
                    )
                    && seh_count > 0
                    && let Some(seh_rva) =
                        seh_va.checked_sub(base).and_then(|d| u32::try_from(d).ok())
                    && let Some(seh_off) = rva_offset(seh_rva, &layout.sections)
                {
                    for idx in 0..seh_count.min(65_536) {
                        let Some(rva) = file.u32(seh_off + idx * 4) else {
                            break;
                        };
                        if let Some(va) = base.checked_add(u64::from(rva))
                            && layout.section(va).is_some_and(|s| s.executable)
                        {
                            layout.function_starts.push(va);
                            layout.pe_seh_funclets.push(va);
                        }
                    }
                }
                let cfg_offsets = if wide && lc_len >= 148 {
                    Some((0x80usize, 0x88usize, 0x90usize))
                } else if !wide && lc_len >= 92 {
                    Some((0x50usize, 0x54usize, 0x58usize))
                } else {
                    None
                };
                if let Some((table_off, count_off, flags_off)) = cfg_offsets
                    && let (Some(cfg_va), Some(cfg_count), Some(guard_flags)) = (
                        lc.word(table_off, wide),
                        lc.word(count_off, wide)
                            .and_then(|c| usize::try_from(c).ok()),
                        lc.u32(flags_off),
                    )
                {
                    layout.pe_guard_flags = Some(guard_flags);
                    let extra_bytes = ((guard_flags >> 28) & 0xF) as usize;
                    let entry_stride = 4 + extra_bytes;
                    if cfg_va >= base
                        && cfg_count > 0
                        && let Some(cfg_rva) =
                            cfg_va.checked_sub(base).and_then(|d| u32::try_from(d).ok())
                        && let Some(cfg_off) = rva_offset(cfg_rva, &layout.sections)
                    {
                        for idx in 0..cfg_count.min(200_000) {
                            let Some(rva) = file.u32(cfg_off + idx * entry_stride) else {
                                break;
                            };
                            if let Some(va) = base.checked_add(u64::from(rva))
                                && layout.section(va).is_some_and(|s| s.executable)
                            {
                                layout.function_starts.push(va);
                                layout.pe_cfg_functions.push(va);
                            }
                        }
                    }
                }
            }
        }
    }
    pe_unwind::index_known_personalities(&mut layout);
    layout
        .pe_seh_funclets
        .extend(pe_unwind::collect_exception_funclets_and_handlers(
            data, &layout,
        ));
    layout.pe_seh_funclets.sort_unstable();
    layout.pe_seh_funclets.dedup();
    layout.function_starts.extend(&layout.pe_seh_funclets);
    harvest_eh_frame_and_dwarf(data, &mut layout);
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
        // Subsystem at optional+68 (0x98+0x44) = 3 (CUI); DllCharacteristics at
        // optional+70 (0x98+0x46) = ASLR|NX_COMPAT|NO_ISOLATION. Pins the
        // offset so a future shift cannot silently read Subsystem instead.
        pe[0xdc..0xde].copy_from_slice(&3_u16.to_le_bytes());
        pe[0xde..0xe0].copy_from_slice(&0x0160_u16.to_le_bytes());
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
        assert_eq!(layout.pe_dll_characteristics, Some(0x0160));
        assert!(layout.function_starts.contains(&0x140001000));
        assert!(layout.function_starts.contains(&0x140001010));
    }

    #[test]
    fn pe_subsystem_detects_uefi_10_to_13_and_leaves_gui_cui_non_uefi() {
        let make_pe = |wide: bool, subsystem: u16| -> Vec<u8> {
            let mut pe = vec![0u8; 0x400];
            pe[0..2].copy_from_slice(b"MZ");
            pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
            pe[0x80..0x84].copy_from_slice(b"PE\0\0");
            // COFF header
            let machine: u16 = if wide { 0x8664 } else { 0x014c };
            let opt_size: u16 = if wide { 0xf0 } else { 0xe0 };
            pe[0x84..0x86].copy_from_slice(&machine.to_le_bytes());
            pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes());
            pe[0x94..0x96].copy_from_slice(&opt_size.to_le_bytes());
            // Optional header
            let opt = 0x98;
            let magic: u16 = if wide { 0x20b } else { 0x10b };
            pe[opt..opt + 2].copy_from_slice(&magic.to_le_bytes());
            pe[opt + 2] = 14; // MajorLinkerVersion
            pe[opt + 3] = 38; // MinorLinkerVersion
            pe[opt + 16..opt + 20].copy_from_slice(&0x1000_u32.to_le_bytes()); // Entry
            if wide {
                pe[opt + 24..opt + 32].copy_from_slice(&0x0_u64.to_le_bytes());
            } else {
                pe[opt + 28..opt + 32].copy_from_slice(&0x0_u32.to_le_bytes());
            }
            pe[opt + 32..opt + 36].copy_from_slice(&0x1000_u32.to_le_bytes()); // SectionAlignment
            pe[opt + 68..opt + 70].copy_from_slice(&subsystem.to_le_bytes());
            // Section header
            let s0 = opt + opt_size as usize;
            pe[s0..s0 + 5].copy_from_slice(b".text");
            pe[s0 + 8..s0 + 12].copy_from_slice(&0x10_u32.to_le_bytes());
            pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
            pe[s0 + 16..s0 + 20].copy_from_slice(&0x10_u32.to_le_bytes());
            pe[s0 + 20..s0 + 24].copy_from_slice(&0x200_u32.to_le_bytes());
            pe[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
            pe[0x200] = 0xc3;
            pe
        };

        for (subsys, expected_name) in [
            (10u16, "EFI Application"),
            (11, "EFI Boot Service Driver"),
            (12, "EFI Runtime Driver"),
            (13, "EFI ROM"),
        ] {
            for wide in [true, false] {
                let pe = make_pe(wide, subsys);
                let layout = parse(&pe, None, None).unwrap();
                assert_eq!(layout.format, "PE");
                assert_eq!(layout.pe_subsystem, Some(subsys));
                assert_eq!(layout.pe_linker_version, Some((14, 38)));
                assert_eq!(layout.pe_section_alignment, Some(0x1000));
                assert!(layout.is_uefi());
                assert_eq!(layout.uefi_subsystem_name(), Some(expected_name));
            }
        }

        for non_uefi in [2u16, 3] {
            let pe = make_pe(true, non_uefi);
            let layout = parse(&pe, None, None).unwrap();
            assert_eq!(layout.pe_subsystem, Some(non_uefi));
            assert!(!layout.is_uefi());
            assert_eq!(layout.uefi_subsystem_name(), None);
        }
    }

    #[test]
    fn ihex_detects_avr_bootloader_images() {
        use zeus_core::arch::Architecture;
        // Build an Intel HEX image with the structural profile of an AVR
        // boot section: type-03 start-segment record, no data at 0x0000,
        // image ending on a power-of-two flash boundary (issue #12).
        let mut hex = String::new();
        let body: Vec<u8> = (0x00u8..0x40).cycle().take(0x200).collect();
        for (i, chunk) in body.chunks(16).enumerate() {
            let addr = 0x7E00u16.wrapping_add(i as u16 * 16);
            let mut rec = vec![chunk.len() as u8];
            rec.push((addr >> 8) as u8);
            rec.push(addr as u8);
            rec.push(0);
            rec.extend_from_slice(chunk);
            let sum: u8 = rec.iter().fold(0, |a, &b| a.wrapping_add(b));
            rec.push(sum.wrapping_neg());
            hex.push(':');
            for b in &rec {
                hex.push_str(&format!("{b:02X}"));
            }
            hex.push('\n');
        }
        hex.push_str(":0400000300007E007B\n");
        hex.push_str(":00000001FF\n");
        let layout = super::parse(hex.as_bytes(), None, None).unwrap();
        assert_eq!(layout.format, "Intel HEX");
        assert_eq!(layout.architecture, Architecture::Avr);

        // Same payload without the type-03 record stays MCS-51.
        let hex_no_ss: String = hex
            .lines()
            .filter(|l| !l.starts_with(":04000003"))
            .map(|l| format!("{l}\n"))
            .collect();
        let layout2 = super::parse(&hex_no_ss.into_bytes(), None, None).unwrap();
        assert_eq!(layout2.architecture, Architecture::Mcs51);

        // Data covering the reset vector at 0x0000 also stays MCS-51.
        let mut rec = vec![1u8, 0x00, 0x00, 0, 0x22];
        let sum: u8 = rec.iter().fold(0, |a, &b| a.wrapping_add(b));
        rec.push(sum.wrapping_neg());
        let mut hex_reset = String::new();
        hex_reset.push(':');
        for b in &rec {
            hex_reset.push_str(&format!("{b:02X}"));
        }
        hex_reset.push('\n');
        hex_reset.push_str(&hex);
        let layout3 = super::parse(hex_reset.as_bytes(), None, None).unwrap();
        assert_eq!(layout3.architecture, Architecture::Mcs51);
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

    #[test]
    fn elf_parses_qnx_osabi_and_notes() {
        let mut elf = vec![0u8; 0x300];
        elf[0..8].copy_from_slice(b"\x7fELF\x02\x01\x01\x09"); // ELFOSABI_QNX = 9
        elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183_u16.to_le_bytes()); // EM_AARCH64
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x400000_u64.to_le_bytes());
        elf[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
        elf[56..58].copy_from_slice(&2_u16.to_le_bytes());

        // PHDR 0: PT_LOAD
        elf[64..68].copy_from_slice(&1_u32.to_le_bytes());
        elf[68..72].copy_from_slice(&5_u32.to_le_bytes());
        elf[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        elf[80..88].copy_from_slice(&0x400000_u64.to_le_bytes());
        elf[96..104].copy_from_slice(&0x100_u64.to_le_bytes());
        elf[104..112].copy_from_slice(&0x100_u64.to_le_bytes());

        // PHDR 1: PT_NOTE at 0x200
        let note_off = 0x200usize;
        let mut notes = Vec::new();
        notes.extend_from_slice(&4_u32.to_le_bytes());
        notes.extend_from_slice(&8_u32.to_le_bytes());
        notes.extend_from_slice(&3_u32.to_le_bytes());
        notes.extend_from_slice(b"QNX\0");
        notes.extend_from_slice(&0x20000_u32.to_le_bytes());
        notes.extend_from_slice(&0x1000_u32.to_le_bytes());
        let fullpath = b"/sbin/veh_gateway\0";
        notes.extend_from_slice(&4_u32.to_le_bytes());
        notes.extend_from_slice(&(fullpath.len() as u32).to_le_bytes());
        notes.extend_from_slice(&1_u32.to_le_bytes());
        notes.extend_from_slice(b"QNX\0");
        notes.extend_from_slice(fullpath);
        while !notes.len().is_multiple_of(4) {
            notes.push(0);
        }
        elf[note_off..note_off + notes.len()].copy_from_slice(&notes);
        let p1 = 64 + 56;
        elf[p1..p1 + 4].copy_from_slice(&4_u32.to_le_bytes()); // PT_NOTE
        elf[p1 + 8..p1 + 16].copy_from_slice(&(note_off as u64).to_le_bytes());
        elf[p1 + 32..p1 + 40].copy_from_slice(&(notes.len() as u64).to_le_bytes());

        let layout = parse(&elf, None, None).unwrap();
        assert_eq!(layout.elf_osabi, Some(9));
        assert_eq!(layout.subtype.as_deref(), Some("QNX Neutrino"));
        assert_eq!(layout.elf_notes.len(), 2);
        assert_eq!(layout.elf_notes[0].name, "QNX");
        assert_eq!(layout.elf_notes[0].note_type, 3);
        assert_eq!(layout.elf_notes[1].note_type, 1);
    }

    #[test]
    fn elf_maps_disjoint_pt_load_flash_lma_when_sections_exist() {
        let mut elf = vec![0u8; 0x400];
        let shstr = b"\0.text\0.data\0.shstrtab\0";
        elf[0x180..0x180 + shstr.len()].copy_from_slice(shstr);
        elf[0x100..0x110]
            .copy_from_slice(&[0x00, 0xbf, 0x70, 0x47, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        elf[0x120..0x124].copy_from_slice(&0xDEAD_BEEF_u32.to_le_bytes());

        // ELF32 little-endian ARM executable
        elf[0..16].copy_from_slice(b"\x7fELF\x01\x01\x01\x00\0\0\0\0\0\0\0\0");
        elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&40_u16.to_le_bytes()); // EM_ARM
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..28].copy_from_slice(&0x0800_0001_u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52_u32.to_le_bytes()); // e_phoff
        elf[32..36].copy_from_slice(&0x200_u32.to_le_bytes()); // e_shoff
        elf[40..42].copy_from_slice(&52_u16.to_le_bytes()); // e_ehsize
        elf[42..44].copy_from_slice(&32_u16.to_le_bytes()); // e_phentsize
        elf[44..46].copy_from_slice(&3_u16.to_le_bytes()); // e_phnum
        elf[46..48].copy_from_slice(&40_u16.to_le_bytes()); // e_shentsize
        elf[48..50].copy_from_slice(&4_u16.to_le_bytes()); // e_shnum
        elf[50..52].copy_from_slice(&3_u16.to_le_bytes()); // e_shstrndx

        let write_phdr =
            |buf: &mut [u8], idx: usize, vaddr: u32, paddr: u32, off: u32, sz: u32, flags: u32| {
                let p = 52 + idx * 32;
                buf[p..p + 4].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
                buf[p + 4..p + 8].copy_from_slice(&off.to_le_bytes());
                buf[p + 8..p + 12].copy_from_slice(&vaddr.to_le_bytes());
                buf[p + 12..p + 16].copy_from_slice(&paddr.to_le_bytes());
                buf[p + 16..p + 20].copy_from_slice(&sz.to_le_bytes());
                buf[p + 20..p + 24].copy_from_slice(&sz.to_le_bytes());
                buf[p + 24..p + 28].copy_from_slice(&flags.to_le_bytes());
            };
        // PHDR 0: .text (vaddr == paddr)
        write_phdr(&mut elf, 0, 0x0800_0000, 0x0800_0000, 0x100, 0x10, 5);
        // PHDR 1: .data with Flash LMA at 0x0800_1000
        write_phdr(&mut elf, 1, 0x2000_0000, 0x0800_1000, 0x120, 4, 6);
        // PHDR 2: spurious paddr == 0 (when no section starts at 0) must not map
        write_phdr(&mut elf, 2, 0x2000_0100, 0, 0x120, 4, 6);

        let write_shdr = |buf: &mut [u8],
                          idx: usize,
                          name: u32,
                          sh_type: u32,
                          flags: u32,
                          addr: u32,
                          off: u32,
                          sz: u32| {
            let s = 0x200 + idx * 40;
            buf[s..s + 4].copy_from_slice(&name.to_le_bytes());
            buf[s + 4..s + 8].copy_from_slice(&sh_type.to_le_bytes());
            buf[s + 8..s + 12].copy_from_slice(&flags.to_le_bytes());
            buf[s + 12..s + 16].copy_from_slice(&addr.to_le_bytes());
            buf[s + 16..s + 20].copy_from_slice(&off.to_le_bytes());
            buf[s + 20..s + 24].copy_from_slice(&sz.to_le_bytes());
        };
        write_shdr(&mut elf, 1, 1, 1, 6, 0x0800_0000, 0x100, 0x10); // .text
        write_shdr(&mut elf, 2, 7, 1, 3, 0x2000_0000, 0x120, 4); // .data
        write_shdr(&mut elf, 3, 13, 3, 0, 0, 0x180, shstr.len() as u32); // .shstrtab

        let layout = parse(&elf, None, None).unwrap();
        assert!(layout.section(0x2000_0000).is_some());
        let lma = layout
            .section(0x0800_1000)
            .expect("Flash LMA of .data should be mapped");
        assert_eq!(lma.name, ".lma.load1");
        assert!(!lma.executable);
        assert!(!lma.writable);
        assert_eq!(lma.offset, 0x120);
        assert_eq!(lma.file_size, 4);
        assert!(layout.section(0).is_none());
    }

    #[test]
    fn elf_sstrip_jmprel_populates_got_imports() {
        // Minimal ELF64 with e_shnum == 0 (`sstrip`) and PT_DYNAMIC DT_JMPREL pointing to GOT slot.
        let mut elf = vec![0u8; 0x800];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // 64-bit
        elf[5] = 1; // little endian
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&62u16.to_le_bytes()); // x86_64
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[32..40].copy_from_slice(&64u64.to_le_bytes()); // e_phoff
        elf[54..56].copy_from_slice(&56u16.to_le_bytes()); // e_phentsize
        elf[56..58].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        let base = 0x40_0000u64;
        // PT_LOAD covering [0..0x800) -> [0x400000..0x400800)
        let write_phdr =
            |buf: &mut [u8], idx: usize, p_type: u32, p_flags: u32, off: u64, va: u64, sz: u64| {
                let p = 64 + idx * 56;
                buf[p..p + 4].copy_from_slice(&p_type.to_le_bytes());
                buf[p + 4..p + 8].copy_from_slice(&p_flags.to_le_bytes());
                buf[p + 8..p + 16].copy_from_slice(&off.to_le_bytes());
                buf[p + 16..p + 24].copy_from_slice(&va.to_le_bytes());
                buf[p + 24..p + 32].copy_from_slice(&va.to_le_bytes());
                buf[p + 32..p + 40].copy_from_slice(&sz.to_le_bytes());
                buf[p + 40..p + 48].copy_from_slice(&sz.to_le_bytes());
                buf[p + 48..p + 56].copy_from_slice(&0x1000u64.to_le_bytes());
            };
        write_phdr(&mut elf, 0, 1, 7, 0, base, 0x800);
        write_phdr(&mut elf, 1, 2, 6, 0x200, base + 0x200, 10 * 16);

        // .dynstr at 0x400
        let dynstr = b"\0system@GLIBC_2.2.5\0";
        elf[0x400..0x400 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym at 0x480: idx 0 (null), idx 1 (import `system`)
        let sym1 = 0x480 + 24;
        elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes()); // st_name = 1
        elf[sym1 + 4] = 0x12; // STB_GLOBAL | STT_FUNC

        // .rela.plt at 0x500: single Elf64_Rela for GOT slot 0x40_0700 -> sym 1
        let got_slot = base + 0x700;
        let rela = 0x500;
        elf[rela..rela + 8].copy_from_slice(&got_slot.to_le_bytes());
        let r_info = (1u64 << 32) | 7u64;
        elf[rela + 8..rela + 16].copy_from_slice(&r_info.to_le_bytes());

        // PT_DYNAMIC at 0x200
        let dyn_entries = [
            (5u64, base + 0x400),         // DT_STRTAB
            (10u64, dynstr.len() as u64), // DT_STRSZ
            (6u64, base + 0x480),         // DT_SYMTAB
            (11u64, 24u64),               // DT_SYMENT
            (23u64, base + 0x500),        // DT_JMPREL
            (2u64, 24u64),                // DT_PLTRELSZ
            (20u64, 7u64),                // DT_PLTREL = DT_RELA
            (9u64, 24u64),                // DT_RELAENT
            (0u64, 0u64),
        ];
        for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
            let p = 0x200 + i * 16;
            elf[p..p + 8].copy_from_slice(&tag.to_le_bytes());
            elf[p + 8..p + 16].copy_from_slice(&val.to_le_bytes());
        }

        let layout = parse(&elf, None, None).unwrap();
        assert_eq!(
            layout.elf_got_imports.get(&got_slot).map(String::as_str),
            Some("system")
        );
    }

    #[test]
    fn elf_mips_pic_dynamic_populates_global_got_imports() {
        // Minimal MIPS32 LE ELF with DT_PLTGOT, DT_MIPS_LOCAL_GOTNO=3, DT_MIPS_GOTSYM=1, DT_MIPS_SYMTABNO=3
        let mut elf = vec![0u8; 0x800];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // 32-bit
        elf[5] = 1; // LE
        elf[6] = 1;
        elf[16..18].copy_from_slice(&3u16.to_le_bytes()); // ET_DYN
        elf[18..20].copy_from_slice(&8u16.to_le_bytes()); // EM_MIPS
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // e_phoff
        elf[42..44].copy_from_slice(&32u16.to_le_bytes()); // e_phentsize
        elf[44..46].copy_from_slice(&2u16.to_le_bytes()); // e_phnum

        let base = 0x40_0000u32;
        let write_phdr32 =
            |buf: &mut [u8], idx: usize, p_type: u32, p_flags: u32, off: u32, va: u32, sz: u32| {
                let p = 52 + idx * 32;
                buf[p..p + 4].copy_from_slice(&p_type.to_le_bytes());
                buf[p + 4..p + 8].copy_from_slice(&off.to_le_bytes());
                buf[p + 8..p + 12].copy_from_slice(&va.to_le_bytes());
                buf[p + 12..p + 16].copy_from_slice(&va.to_le_bytes());
                buf[p + 16..p + 20].copy_from_slice(&sz.to_le_bytes());
                buf[p + 20..p + 24].copy_from_slice(&sz.to_le_bytes());
                buf[p + 24..p + 28].copy_from_slice(&p_flags.to_le_bytes());
                buf[p + 28..p + 32].copy_from_slice(&0x1000u32.to_le_bytes());
            };
        write_phdr32(&mut elf, 0, 1, 7, 0, base, 0x800);
        write_phdr32(&mut elf, 1, 2, 6, 0x200, base + 0x200, 10 * 8);

        let dynstr = b"\0getenv\0system\0";
        elf[0x400..0x400 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym at 0x480: 3 x 16-byte entries (null, getenv@1, system@8)
        let sym1 = 0x480 + 16;
        elf[sym1..sym1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[sym1 + 12] = 0x12;
        let sym2 = 0x480 + 32;
        elf[sym2..sym2 + 4].copy_from_slice(&8u32.to_le_bytes());
        elf[sym2 + 12] = 0x12;

        let got_va = base + 0x600;
        let dyn_entries = [
            (5u32, base + 0x400),         // DT_STRTAB
            (10u32, dynstr.len() as u32), // DT_STRSZ
            (6u32, base + 0x480),         // DT_SYMTAB
            (11u32, 16u32),               // DT_SYMENT
            (3u32, got_va),               // DT_PLTGOT
            (0x7000_000A, 3u32),          // DT_MIPS_LOCAL_GOTNO
            (0x7000_0011, 3u32),          // DT_MIPS_SYMTABNO
            (0x7000_0013, 1u32),          // DT_MIPS_GOTSYM
            (0u32, 0u32),
        ];
        for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
            let p = 0x200 + i * 8;
            elf[p..p + 4].copy_from_slice(&tag.to_le_bytes());
            elf[p + 4..p + 8].copy_from_slice(&val.to_le_bytes());
        }

        let layout = parse(&elf, None, None).unwrap();
        assert_eq!(
            layout
                .elf_got_imports
                .get(&(u64::from(got_va) + 3 * 4))
                .map(String::as_str),
            Some("getenv")
        );
        assert_eq!(
            layout
                .elf_got_imports
                .get(&(u64::from(got_va) + 4 * 4))
                .map(String::as_str),
            Some("system")
        );
    }

    #[test]
    fn elf_mips_static_got_harvests_local_range_and_function_starts_le_and_be() {
        for (ei_data, is_be) in [(1u8, false), (2u8, true)] {
            let mut elf = vec![0u8; 0x1200];
            let put16 = |b: &mut [u8], off: usize, v: u16| {
                let bs = if is_be {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                b[off..off + 2].copy_from_slice(&bs);
            };
            let put32 = |b: &mut [u8], off: usize, v: u32| {
                let bs = if is_be {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                b[off..off + 4].copy_from_slice(&bs);
            };
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 1; // ELF32
            elf[5] = ei_data;
            elf[6] = 1;
            put16(&mut elf, 16, 2); // ET_EXEC
            put16(&mut elf, 18, 8); // EM_MIPS
            put32(&mut elf, 20, 1);
            put32(&mut elf, 24, 0x40_0400); // e_entry
            put32(&mut elf, 32, 0x1000); // e_shoff
            put16(&mut elf, 46, 40); // e_shentsize
            put16(&mut elf, 48, 4); // e_shnum
            put16(&mut elf, 50, 3); // e_shstrndx

            // .shstrtab at 0x800
            let shstr = b"\0.text\0.got\0.shstrtab\0";
            elf[0x800..0x800 + shstr.len()].copy_from_slice(shstr);

            // .got at 0x600 (VA 0x40_0600): [0, 0x80000000, 0x400420, 0x0]
            put32(&mut elf, 0x600, 0);
            put32(&mut elf, 0x604, 0x8000_0000);
            put32(&mut elf, 0x608, 0x40_0420);
            put32(&mut elf, 0x60C, 0);

            // Section 1: .text
            let s1 = 0x1000 + 40;
            put32(&mut elf, s1, 1);
            put32(&mut elf, s1 + 4, 1); // SHT_PROGBITS
            put32(&mut elf, s1 + 8, 6); // SHF_ALLOC | SHF_EXECINSTR
            put32(&mut elf, s1 + 12, 0x40_0400);
            put32(&mut elf, s1 + 16, 0x400);
            put32(&mut elf, s1 + 20, 0x100);
            // Section 2: .got
            let s2 = 0x1000 + 80;
            put32(&mut elf, s2, 7);
            put32(&mut elf, s2 + 4, 1);
            put32(&mut elf, s2 + 8, 3); // SHF_WRITE | SHF_ALLOC
            put32(&mut elf, s2 + 12, 0x40_0600);
            put32(&mut elf, s2 + 16, 0x600);
            put32(&mut elf, s2 + 20, 0x10);
            // Section 3: .shstrtab
            let s3 = 0x1000 + 120;
            put32(&mut elf, s3, 12);
            put32(&mut elf, s3 + 4, 3); // SHT_STRTAB
            put32(&mut elf, s3 + 16, 0x800);
            put32(&mut elf, s3 + 20, shstr.len() as u32);

            let layout = parse(&elf, None, None).unwrap();
            assert_eq!(
                layout.elf_mips_local_got_range,
                Some((0x40_0608, 0x40_0610))
            );
            assert!(
                layout.function_starts.contains(&0x40_0420),
                "expected .got target function start (is_be={is_be}): {:?}",
                layout.function_starts
            );
        }
    }

    #[test]
    fn elf_mips64_be_dynamic_populates_global_got_imports() {
        let mut elf = vec![0u8; 0x900];
        let put16 = |b: &mut [u8], off: usize, v: u16| {
            b[off..off + 2].copy_from_slice(&v.to_be_bytes());
        };
        let put32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_be_bytes());
        };
        let put64 = |b: &mut [u8], off: usize, v: u64| {
            b[off..off + 8].copy_from_slice(&v.to_be_bytes());
        };
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 2; // ELF64
        elf[5] = 2; // BE
        elf[6] = 1;
        put16(&mut elf, 16, 3); // ET_DYN
        put16(&mut elf, 18, 8); // EM_MIPS
        put32(&mut elf, 20, 1);
        put64(&mut elf, 32, 64); // e_phoff
        put16(&mut elf, 54, 56); // e_phentsize
        put16(&mut elf, 56, 2); // e_phnum

        let base = 0x10_0000u64;
        let write_phdr64 =
            |buf: &mut [u8], idx: usize, p_type: u32, p_flags: u32, off: u64, va: u64, sz: u64| {
                let p = 64 + idx * 56;
                put32(buf, p, p_type);
                put32(buf, p + 4, p_flags);
                put64(buf, p + 8, off);
                put64(buf, p + 16, va);
                put64(buf, p + 24, va);
                put64(buf, p + 32, sz);
                put64(buf, p + 40, sz);
                put64(buf, p + 48, 0x1000);
            };
        write_phdr64(&mut elf, 0, 1, 7, 0, base, 0x900);
        write_phdr64(&mut elf, 1, 2, 6, 0x200, base + 0x200, 10 * 16);

        let dynstr = b"\0puts\0printf\0";
        elf[0x400..0x400 + dynstr.len()].copy_from_slice(dynstr);

        // .dynsym at 0x480: 3 x 24-byte ELF64 entries
        let sym1 = 0x480 + 24;
        put32(&mut elf, sym1, 1);
        elf[sym1 + 4] = 0x12;
        let sym2 = 0x480 + 48;
        put32(&mut elf, sym2, 6);
        elf[sym2 + 4] = 0x12;

        let got_va = base + 0x600;
        let dyn_entries = [
            (5u64, base + 0x400),         // DT_STRTAB
            (10u64, dynstr.len() as u64), // DT_STRSZ
            (6u64, base + 0x480),         // DT_SYMTAB
            (11u64, 24u64),               // DT_SYMENT
            (3u64, got_va),               // DT_PLTGOT
            (0x7000_000A, 3u64),          // DT_MIPS_LOCAL_GOTNO
            (0x7000_0011, 3u64),          // DT_MIPS_SYMTABNO
            (0x7000_0013, 1u64),          // DT_MIPS_GOTSYM
            (0u64, 0u64),
        ];
        for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
            let p = 0x200 + i * 16;
            put64(&mut elf, p, tag);
            put64(&mut elf, p + 8, val);
        }

        let layout = parse(&elf, None, None).unwrap();
        assert_eq!(
            layout.elf_mips_local_got_range,
            Some((got_va + 16, got_va + 24))
        );
        assert_eq!(
            layout
                .elf_got_imports
                .get(&(got_va + 3 * 8))
                .map(String::as_str),
            Some("puts")
        );
        assert_eq!(
            layout
                .elf_got_imports
                .get(&(got_va + 4 * 8))
                .map(String::as_str),
            Some("printf")
        );
    }

    #[test]
    fn elf_mips32_pdr_harvests_function_starts_le_and_be() {
        for (ei_data, is_be) in [(1u8, false), (2u8, true)] {
            let mut elf = vec![0u8; 0x1200];
            let put16 = |b: &mut [u8], off: usize, v: u16| {
                let bs = if is_be {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                b[off..off + 2].copy_from_slice(&bs);
            };
            let put32 = |b: &mut [u8], off: usize, v: u32| {
                let bs = if is_be {
                    v.to_be_bytes()
                } else {
                    v.to_le_bytes()
                };
                b[off..off + 4].copy_from_slice(&bs);
            };
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 1; // ELF32
            elf[5] = ei_data;
            elf[6] = 1;
            put16(&mut elf, 16, 2); // ET_EXEC
            put16(&mut elf, 18, 8); // EM_MIPS
            put32(&mut elf, 20, 1);
            put32(&mut elf, 24, 0x40_0400);
            put32(&mut elf, 32, 0x1000); // e_shoff
            put16(&mut elf, 46, 40);
            put16(&mut elf, 48, 4);
            put16(&mut elf, 50, 3);

            let shstr = b"\0.text\0.pdr\0.shstrtab\0";
            elf[0x800..0x800 + shstr.len()].copy_from_slice(shstr);

            // .pdr at 0x600: two 32-byte records (0x400400, 0x400488)
            put32(&mut elf, 0x600, 0x40_0400);
            put32(&mut elf, 0x620, 0x40_0488);

            // Section 1: .text
            let s1 = 0x1000 + 40;
            put32(&mut elf, s1, 1);
            put32(&mut elf, s1 + 4, 1);
            put32(&mut elf, s1 + 8, 6);
            put32(&mut elf, s1 + 12, 0x40_0400);
            put32(&mut elf, s1 + 16, 0x400);
            put32(&mut elf, s1 + 20, 0x100);
            // Section 2: .pdr (non-ALLOC)
            let s2 = 0x1000 + 80;
            put32(&mut elf, s2, 7);
            put32(&mut elf, s2 + 4, 1);
            put32(&mut elf, s2 + 8, 0);
            put32(&mut elf, s2 + 12, 0);
            put32(&mut elf, s2 + 16, 0x600);
            put32(&mut elf, s2 + 20, 64);
            // Section 3: .shstrtab
            let s3 = 0x1000 + 120;
            put32(&mut elf, s3, 12);
            put32(&mut elf, s3 + 4, 3);
            put32(&mut elf, s3 + 16, 0x800);
            put32(&mut elf, s3 + 20, shstr.len() as u32);

            let layout = parse(&elf, None, None).unwrap();
            assert!(
                layout.function_starts.contains(&0x40_0400)
                    && layout.function_starts.contains(&0x40_0488),
                "expected .pdr function starts (is_be={is_be}): {:?}",
                layout.function_starts
            );
        }
    }

    #[test]
    fn elf_compressed_dwarf_corrupt_shdr_notype_and_clamped_truncation() {
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write as _;

        // 1. ELF with SHF_COMPRESSED (zlib) .debug_info, GNU .zdebug_str, STT_NOTYPE in .text, and clamped trailing section.
        let mut elf = vec![0u8; 0x900];
        elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
        elf[18..20].copy_from_slice(&62_u16.to_le_bytes()); // EM_X86_64
        elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        let shoff = 0x500usize;
        elf[40..48].copy_from_slice(&(shoff as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&64_u16.to_le_bytes());
        elf[58..60].copy_from_slice(&64_u16.to_le_bytes());
        elf[60..62].copy_from_slice(&7_u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1_u16.to_le_bytes());

        let shstr = b"\0.shstrtab\0.text\0.symtab\0.strtab\0.debug_info\0.zdebug_str\0";
        elf[0x100..0x100 + shstr.len()].copy_from_slice(shstr);
        // .text at 0x200..0x220 (Wait: trailing .rodata clamped past EOF; .text at 0x200)
        elf[0x200..0x210].fill(0x90);
        // .strtab at 0x220: "\0_start\0.Ltmp\0" (14 bytes)
        elf[0x220..0x22E].copy_from_slice(b"\0_start\0.Ltmp\0");
        // .symtab at 0x240: 3 x 24B entries (null, _start STT_NOTYPE in sec 2, .Ltmp STT_NOTYPE in sec 2)
        elf[0x240 + 24..0x240 + 28].copy_from_slice(&1_u32.to_le_bytes());
        elf[0x240 + 28] = 0x10; // STB_GLOBAL | STT_NOTYPE
        elf[0x240 + 30..0x240 + 32].copy_from_slice(&2_u16.to_le_bytes());
        elf[0x240 + 32..0x240 + 40].copy_from_slice(&0x401000_u64.to_le_bytes());
        elf[0x240 + 48..0x240 + 52].copy_from_slice(&8_u32.to_le_bytes());
        elf[0x240 + 52] = 0x00; // STB_LOCAL | STT_NOTYPE
        elf[0x240 + 54..0x240 + 56].copy_from_slice(&2_u16.to_le_bytes());
        elf[0x240 + 56..0x240 + 64].copy_from_slice(&0x401004_u64.to_le_bytes());

        // SHF_COMPRESSED (zlib) .debug_info at 0x300
        let raw_dbg = b"DWARF_INFO_TEST";
        let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
        zenc.write_all(raw_dbg).unwrap();
        let compressed_dbg = zenc.finish().unwrap();
        let mut chdr = Vec::new();
        chdr.extend_from_slice(&1_u32.to_le_bytes()); // ELFCOMPRESS_ZLIB
        chdr.extend_from_slice(&0_u32.to_le_bytes());
        chdr.extend_from_slice(&(raw_dbg.len() as u64).to_le_bytes());
        chdr.extend_from_slice(&1_u64.to_le_bytes());
        chdr.extend_from_slice(&compressed_dbg);
        elf[0x300..0x300 + chdr.len()].copy_from_slice(&chdr);

        // GNU .zdebug_str at 0x380
        let raw_str = b"\0hello_zdebug\0";
        let mut zenc2 = ZlibEncoder::new(Vec::new(), Compression::default());
        zenc2.write_all(raw_str).unwrap();
        let comp2 = zenc2.finish().unwrap();
        let mut zgnu = Vec::from(&b"ZLIB"[..]);
        zgnu.extend_from_slice(&(raw_str.len() as u64).to_be_bytes());
        zgnu.extend_from_slice(&comp2);
        elf[0x380..0x380 + zgnu.len()].copy_from_slice(&zgnu);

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
        // .text declared slightly past EOF (0x8f0 + 0x40 > 0x900) -> clamped to 0x10!
        elf[0x8f0..0x900].fill(0xc3);
        write_shdr(&mut elf, 2, 11, 1, 6, 0x401000, 0x8f0, 0x40, 0, 0);
        write_shdr(&mut elf, 3, 17, 2, 0, 0, 0x240, 72, 4, 24);
        write_shdr(&mut elf, 4, 25, 3, 0, 0, 0x220, 13, 0, 0);
        write_shdr(&mut elf, 5, 33, 1, 0x800, 0, 0x300, chdr.len() as u64, 0, 0);
        write_shdr(&mut elf, 6, 45, 1, 0, 0, 0x380, zgnu.len() as u64, 0, 0);

        let parsed = parse(&elf, None, None).unwrap();
        assert!(parsed.truncated);
        assert!(parsed.truncated_sections.contains(&".text".to_owned()));
        assert_eq!(parsed.section(0x401000).unwrap().file_size, 0x10);
        assert_eq!(
            parsed
                .dwarf_decompressed
                .get(".debug_info")
                .map(|b| b.as_ref()),
            Some(&raw_dbg[..])
        );
        assert_eq!(
            parsed
                .dwarf_decompressed
                .get(".debug_str")
                .map(|b| b.as_ref()),
            Some(&raw_str[..])
        );
        assert!(
            parsed
                .symbols
                .iter()
                .any(|s| s.name == "_start" && s.kind == SymbolKind::Function)
        );
        assert!(!parsed.symbols.iter().any(|s| s.name == ".Ltmp"));

        // 2. Corrupt e_shoff/e_shnum falls back cleanly to PT_LOAD when valid PT_LOAD exists.
        let mut corrupt_elf = vec![0u8; 0x300];
        corrupt_elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        corrupt_elf[16..18].copy_from_slice(&2_u16.to_le_bytes());
        corrupt_elf[18..20].copy_from_slice(&62_u16.to_le_bytes());
        corrupt_elf[20..24].copy_from_slice(&1_u32.to_le_bytes());
        corrupt_elf[24..32].copy_from_slice(&0x401000_u64.to_le_bytes());
        corrupt_elf[32..40].copy_from_slice(&64_u64.to_le_bytes()); // e_phoff
        corrupt_elf[40..48].copy_from_slice(&0xDEAD_BEEF_u64.to_le_bytes()); // corrupt e_shoff
        corrupt_elf[54..56].copy_from_slice(&56_u16.to_le_bytes());
        corrupt_elf[56..58].copy_from_slice(&1_u16.to_le_bytes()); // phnum=1
        corrupt_elf[58..60].copy_from_slice(&64_u16.to_le_bytes());
        corrupt_elf[60..62].copy_from_slice(&99_u16.to_le_bytes()); // bogus e_shnum
        // PT_LOAD
        corrupt_elf[64..68].copy_from_slice(&1_u32.to_le_bytes());
        corrupt_elf[68..72].copy_from_slice(&5_u32.to_le_bytes());
        corrupt_elf[72..80].copy_from_slice(&0x100_u64.to_le_bytes());
        corrupt_elf[80..88].copy_from_slice(&0x401000_u64.to_le_bytes());
        corrupt_elf[96..104].copy_from_slice(&0x100_u64.to_le_bytes());
        corrupt_elf[104..112].copy_from_slice(&0x100_u64.to_le_bytes());
        let fallback = parse(&corrupt_elf, None, None).unwrap();
        assert!(fallback.truncated);
        assert_eq!(fallback.sections.len(), 1);
        assert_eq!(fallback.sections[0].name, "LOAD 0");
    }

    #[test]
    fn pe_arm64_pdata_rich_cfg_coff_and_macho_commands() {
        // PE ARM64 with Rich header, COFF string table (/4 -> .debug_info), 8-byte .pdata, and Load Config CFG table.
        let mut pe = vec![0u8; 0x800];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        // Rich header at 0x40..0x60 with xor key 0x12345678
        let key = 0x1234_5678_u32;
        pe[0x40..0x44].copy_from_slice(&(0x536E_6144_u32 ^ key).to_le_bytes()); // DanS
        pe[0x44..0x48].copy_from_slice(&key.to_le_bytes());
        pe[0x48..0x4c].copy_from_slice(&key.to_le_bytes());
        pe[0x4c..0x50].copy_from_slice(&key.to_le_bytes());
        let comp_id = (0x0104_u32 << 16) | 33210_u32;
        pe[0x50..0x54].copy_from_slice(&(comp_id ^ key).to_le_bytes());
        pe[0x54..0x58].copy_from_slice(&(5_u32 ^ key).to_le_bytes());
        pe[0x58..0x5c].copy_from_slice(b"Rich");
        pe[0x5c..0x60].copy_from_slice(&key.to_le_bytes());

        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0xAA64_u16.to_le_bytes()); // ARM64
        pe[0x86..0x88].copy_from_slice(&3_u16.to_le_bytes()); // 3 sections
        pe[0x8c..0x90].copy_from_slice(&0x700_u32.to_le_bytes()); // PointerToSymbolTable
        pe[0x90..0x94].copy_from_slice(&0_u32.to_le_bytes()); // NumberOfSymbols
        pe[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        let opt = 0x98usize;
        pe[opt..opt + 2].copy_from_slice(&0x20b_u16.to_le_bytes());
        pe[opt + 16..opt + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[opt + 24..opt + 32].copy_from_slice(&0x1_8000_0000_u64.to_le_bytes());
        pe[opt + 108..opt + 112].copy_from_slice(&11_u32.to_le_bytes());
        // Exception Dir (idx 3) at opt+112+24 -> RVA 0x2000, size 16 (2 ARM64 entries)
        pe[opt + 112 + 24..opt + 112 + 28].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[opt + 112 + 28..opt + 112 + 32].copy_from_slice(&16_u32.to_le_bytes());
        // Load Config Dir (idx 10) at opt+112+80 -> RVA 0x2040, size 160
        pe[opt + 112 + 80..opt + 112 + 84].copy_from_slice(&0x2040_u32.to_le_bytes());
        pe[opt + 112 + 84..opt + 112 + 88].copy_from_slice(&160_u32.to_le_bytes());

        // Section 0: .text at RVA 0x1000, raw 0x200
        let s0 = opt + 0xf0;
        pe[s0..s0 + 5].copy_from_slice(b".text");
        pe[s0 + 8..s0 + 12].copy_from_slice(&0x100_u32.to_le_bytes());
        pe[s0 + 12..s0 + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[s0 + 16..s0 + 20].copy_from_slice(&0x100_u32.to_le_bytes());
        pe[s0 + 20..s0 + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
        // Section 1: .rdata at RVA 0x2000, raw 0x300
        let s1 = s0 + 40;
        pe[s1..s1 + 6].copy_from_slice(b".rdata");
        pe[s1 + 8..s1 + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[s1 + 12..s1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe[s1 + 16..s1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[s1 + 20..s1 + 24].copy_from_slice(&0x300_u32.to_le_bytes());
        pe[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
        // Section 2: /4 -> ".debug_info" from COFF strtab at 0x700
        let s2 = s1 + 40;
        pe[s2..s2 + 2].copy_from_slice(b"/4");
        pe[s2 + 8..s2 + 12].copy_from_slice(&0x10_u32.to_le_bytes());
        pe[s2 + 12..s2 + 16].copy_from_slice(&0x3000_u32.to_le_bytes());
        pe[s2 + 16..s2 + 20].copy_from_slice(&0x10_u32.to_le_bytes());
        pe[s2 + 20..s2 + 24].copy_from_slice(&0x500_u32.to_le_bytes());
        pe[s2 + 36..s2 + 40].copy_from_slice(&0x4200_0040_u32.to_le_bytes());
        pe[0x700..0x704].copy_from_slice(&20_u32.to_le_bytes());
        pe[0x704..0x710].copy_from_slice(b".debug_info\0");

        // .pdata[0]: RVA 0x1000, packed flag=1, len=4*4=16B -> (4<<2)|1 = 0x11
        pe[0x300..0x304].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x304..0x308].copy_from_slice(&0x11_u32.to_le_bytes());
        // .pdata[1]: RVA 0x1020, xdata at RVA 0x2020 (raw 0x320) -> hdr len = 8*4=32B
        pe[0x308..0x30c].copy_from_slice(&0x1020_u32.to_le_bytes());
        pe[0x30c..0x310].copy_from_slice(&0x2020_u32.to_le_bytes());
        pe[0x320..0x324].copy_from_slice(&8_u32.to_le_bytes());
        // Load Config at RVA 0x2040 (raw 0x340): Size=160, GuardCFFunctionTable=0x1_8000_2100, Count=1, GuardFlags=0x100
        pe[0x340..0x344].copy_from_slice(&160_u32.to_le_bytes());
        pe[0x340 + 0x80..0x340 + 0x88].copy_from_slice(&0x1_8000_2100_u64.to_le_bytes());
        pe[0x340 + 0x88..0x340 + 0x90].copy_from_slice(&1_u64.to_le_bytes());
        pe[0x340 + 0x90..0x340 + 0x94].copy_from_slice(&0x100_u32.to_le_bytes());
        // CFG table at RVA 0x2100 (raw 0x400) -> RVA 0x1040
        pe[0x400..0x404].copy_from_slice(&0x1040_u32.to_le_bytes());

        let layout = parse(&pe, None, None).unwrap();
        assert_eq!(layout.pe_rich_entries.len(), 1);
        assert_eq!(layout.pe_rich_entries[0].build_id, 33210);
        assert_eq!(layout.unwind_ends.get(&0x1_8000_1000), Some(&0x1_8000_1010));
        assert_eq!(layout.unwind_ends.get(&0x1_8000_1020), Some(&0x1_8000_1040));
        assert_eq!(layout.pe_guard_flags, Some(0x100));
        assert_eq!(layout.pe_cfg_functions, vec![0x1_8000_1040]);
        assert!(layout.has_dwarf_section(".debug_info"));

        // Mach-O with LC_SEGMENT_64, LC_UNIXTHREAD, LC_CODE_SIGNATURE, LC_ENCRYPTION_INFO_64, LC_DYLD_INFO_ONLY
        let mut m = vec![0u8; 0x400];
        m[0..4].copy_from_slice(&[0xcf, 0xfa, 0xed, 0xfe]);
        m[4..8].copy_from_slice(&0x0100_0007_u32.to_le_bytes()); // x86_64
        m[16..20].copy_from_slice(&5_u32.to_le_bytes()); // ncmds
        let mut cur = 32usize;
        // cmd 0: LC_SEGMENT_64 (__TEXT at 0x100001000, fileoff 0, size 0x400, 1 section __text)
        m[cur..cur + 4].copy_from_slice(&0x19_u32.to_le_bytes());
        m[cur + 4..cur + 8].copy_from_slice(&152_u32.to_le_bytes());
        m[cur + 8..cur + 14].copy_from_slice(b"__TEXT");
        m[cur + 24..cur + 32].copy_from_slice(&0x1_0000_1000_u64.to_le_bytes());
        m[cur + 32..cur + 40].copy_from_slice(&0x400_u64.to_le_bytes());
        m[cur + 48..cur + 56].copy_from_slice(&0x400_u64.to_le_bytes());
        m[cur + 60..cur + 64].copy_from_slice(&5_u32.to_le_bytes());
        m[cur + 64..cur + 68].copy_from_slice(&1_u32.to_le_bytes());
        m[cur + 72..cur + 78].copy_from_slice(b"__text");
        m[cur + 72 + 32..cur + 72 + 40].copy_from_slice(&0x1_0000_1000_u64.to_le_bytes());
        m[cur + 72 + 40..cur + 72 + 48].copy_from_slice(&0x400_u64.to_le_bytes());
        m[cur + 72 + 64..cur + 72 + 68].copy_from_slice(&0x8000_0400_u32.to_le_bytes());
        cur += 152;
        // cmd 1: LC_UNIXTHREAD (flavor 4, count 42 -> rip at +16 + 16*8 = +144)
        m[cur..cur + 4].copy_from_slice(&0x5_u32.to_le_bytes());
        m[cur + 4..cur + 8].copy_from_slice(&184_u32.to_le_bytes());
        m[cur + 8..cur + 12].copy_from_slice(&4_u32.to_le_bytes());
        m[cur + 12..cur + 16].copy_from_slice(&42_u32.to_le_bytes());
        m[cur + 16 + 128..cur + 16 + 136].copy_from_slice(&0x1_0000_1080_u64.to_le_bytes());
        cur += 184;
        // cmd 2: LC_CODE_SIGNATURE (off 0x380, sz 0x20)
        m[cur..cur + 4].copy_from_slice(&0x1d_u32.to_le_bytes());
        m[cur + 4..cur + 8].copy_from_slice(&16_u32.to_le_bytes());
        m[cur + 8..cur + 12].copy_from_slice(&0x380_u32.to_le_bytes());
        m[cur + 12..cur + 16].copy_from_slice(&0x20_u32.to_le_bytes());
        cur += 16;
        // cmd 3: LC_ENCRYPTION_INFO_64 (off 0x200, sz 0x100, cryptid 1)
        m[cur..cur + 4].copy_from_slice(&0x2c_u32.to_le_bytes());
        m[cur + 4..cur + 8].copy_from_slice(&24_u32.to_le_bytes());
        m[cur + 8..cur + 12].copy_from_slice(&0x200_u32.to_le_bytes());
        m[cur + 12..cur + 16].copy_from_slice(&0x100_u32.to_le_bytes());
        m[cur + 16..cur + 20].copy_from_slice(&1_u32.to_le_bytes());
        cur += 24;
        // cmd 4: LC_DYLD_INFO_ONLY with bind stream at 0x360..0x374
        m[cur..cur + 4].copy_from_slice(&0x8000_0022_u32.to_le_bytes());
        m[cur + 4..cur + 8].copy_from_slice(&48_u32.to_le_bytes());
        m[cur + 16..cur + 20].copy_from_slice(&0x360_u32.to_le_bytes());
        m[cur + 20..cur + 24].copy_from_slice(&16_u32.to_le_bytes());
        cur += 48;
        m[20..24].copy_from_slice(&((cur - 32) as u32).to_le_bytes());
        // Bind opcodes: SET_SEGMENT_AND_OFFSET_ULEB(seg=0, off=0x200), SET_SYMBOL "_puts\0", DO_BIND, DONE
        let bind_ops: &[u8] = &[
            0x70, 0x80, 0x04, 0x40, b'_', b'p', b'u', b't', b's', 0x00, 0x90, 0x00,
        ];
        m[0x360..0x360 + bind_ops.len()].copy_from_slice(bind_ops);

        let m_layout = parse(&m, None, None).unwrap();
        assert_eq!(m_layout.entry, Some(0x1_0000_1080));
        assert_eq!(m_layout.macho_code_signature, Some(0x380..0x3a0));
        assert_eq!(m_layout.macho_encryption.unwrap().cryptid, 1);
        assert_eq!(
            m_layout
                .macho_got_imports
                .get(&0x1_0000_1200)
                .map(String::as_str),
            Some("_puts")
        );
    }

    #[test]
    fn parses_mingw_pe_coff_symbol_table_short_and_long_names() {
        let mut pe = vec![0u8; 0x900];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes()); // AMD64
        pe[0x86..0x88].copy_from_slice(&1_u16.to_le_bytes()); // NumberOfSections = 1
        pe[0x8c..0x90].copy_from_slice(&0x400_u32.to_le_bytes()); // PointerToSymbolTable
        pe[0x90..0x94].copy_from_slice(&5_u32.to_le_bytes()); // NumberOfSymbols = 5
        pe[0x94..0x96].copy_from_slice(&240_u16.to_le_bytes()); // SizeOfOptionalHeader
        pe[0x96..0x98].copy_from_slice(&0x2022_u16.to_le_bytes());

        // Optional header at 0x98
        pe[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        pe[0x98 + 16..0x98 + 20].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x98 + 24..0x98 + 32].copy_from_slice(&0x1_4000_0000_u64.to_le_bytes());
        pe[0x98 + 56..0x98 + 60].copy_from_slice(&0x3000_u32.to_le_bytes());

        // Section 0 (.text) at 0x188: RVA 0x1000, raw 0x200..0x400
        pe[0x188..0x190].copy_from_slice(b".text\0\0\0");
        pe[0x190..0x194].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x194..0x198].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe[0x198..0x19c].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x19c..0x1a0].copy_from_slice(&0x200_u32.to_le_bytes());
        pe[0x1ac..0x1b0].copy_from_slice(&0x6000_0020_u32.to_le_bytes());

        // COFF symbol table at 0x400 (5 records * 18B = 90B -> string table at 0x45a)
        let sym_base = 0x400usize;
        // Sym 0: short external function `foo` at +0x10
        pe[sym_base..sym_base + 8].copy_from_slice(b"foo\0\0\0\0\0");
        pe[sym_base + 8..sym_base + 12].copy_from_slice(&0x10_u32.to_le_bytes());
        pe[sym_base + 12..sym_base + 14].copy_from_slice(&1_i16.to_le_bytes());
        pe[sym_base + 14..sym_base + 16].copy_from_slice(&0x20_u16.to_le_bytes());
        pe[sym_base + 16] = 2; // EXTERNAL

        // Sym 1: long static function via string table offset 4 (`very_long_mingw_helper`) at +0x30
        let s1 = sym_base + 18;
        pe[s1 + 4..s1 + 8].copy_from_slice(&4_u32.to_le_bytes());
        pe[s1 + 8..s1 + 12].copy_from_slice(&0x30_u32.to_le_bytes());
        pe[s1 + 12..s1 + 14].copy_from_slice(&1_i16.to_le_bytes());
        pe[s1 + 14..s1 + 16].copy_from_slice(&0x20_u16.to_le_bytes());
        pe[s1 + 16] = 3; // STATIC

        // Sym 2: `.text` section symbol (must be skipped)
        let s2 = sym_base + 36;
        pe[s2..s2 + 8].copy_from_slice(b".text\0\0\0");
        pe[s2 + 12..s2 + 14].copy_from_slice(&1_i16.to_le_bytes());
        pe[s2 + 16] = 3;

        // Sym 3: `__CTOR_LIST__` sentinel (must be skipped)
        let s3 = sym_base + 54;
        pe[s3 + 4..s3 + 8].copy_from_slice(&27_u32.to_le_bytes());
        pe[s3 + 8..s3 + 12].copy_from_slice(&0x50_u32.to_le_bytes());
        pe[s3 + 12..s3 + 14].copy_from_slice(&1_i16.to_le_bytes());
        pe[s3 + 16] = 2;

        // Sym 4: IAT thunk `imp_fn` (type 0, external) at +0x70
        let s4 = sym_base + 72;
        pe[s4..s4 + 8].copy_from_slice(b"imp_fn\0\0");
        pe[s4 + 8..s4 + 12].copy_from_slice(&0x70_u32.to_le_bytes());
        pe[s4 + 12..s4 + 14].copy_from_slice(&1_i16.to_le_bytes());
        pe[s4 + 16] = 2;

        // String table at 0x45a
        let str_off = sym_base + 5 * 18;
        let strs = b"very_long_mingw_helper\0__CTOR_LIST__\0";
        let strtab_sz = (4 + strs.len()) as u32;
        pe[str_off..str_off + 4].copy_from_slice(&strtab_sz.to_le_bytes());
        pe[str_off + 4..str_off + 4 + strs.len()].copy_from_slice(strs);

        let layout = parse(&pe, None, None).unwrap();
        let fn_names: Vec<(&str, u64)> = layout
            .symbols
            .iter()
            .filter(|s| s.kind == SymbolKind::Function)
            .filter_map(|s| Some((s.name.as_str(), s.address?)))
            .collect();
        assert!(fn_names.contains(&("foo", 0x1_4000_1010)), "{fn_names:?}");
        assert!(
            fn_names.contains(&("very_long_mingw_helper", 0x1_4000_1030)),
            "{fn_names:?}"
        );
        assert!(
            fn_names.contains(&("imp_fn", 0x1_4000_1070)),
            "{fn_names:?}"
        );
        assert!(
            !fn_names
                .iter()
                .any(|(n, _)| *n == ".text" || *n == "__CTOR_LIST__")
        );
    }

    #[test]
    fn harvest_elf_plt_got_stubs_resolves_endbr64_and_jmp_slots() {
        // Build two stubs inside `.plt.got` at VA 0x4000:
        // [0x4000..0x4010]: f3 0f 1e fa ff 25 <disp32> (16B) -> rip = 0x400a -> target 0x20000
        // [0x4010..0x4018]: ff 25 <disp32> (8B)             -> rip = 0x4016 -> target 0x20008
        let mut plt_got = vec![0x90u8; 24];
        let d0: i32 = (0x20000_i64 - 0x400a_i64) as i32;
        plt_got[0..6].copy_from_slice(&[0xf3, 0x0f, 0x1e, 0xfa, 0xff, 0x25]);
        plt_got[6..10].copy_from_slice(&d0.to_le_bytes());

        let d1: i32 = (0x20008_i64 - 0x4016_i64) as i32;
        plt_got[16..18].copy_from_slice(&[0xff, 0x25]);
        plt_got[18..22].copy_from_slice(&d1.to_le_bytes());

        let mut layout = Layout::new("ELF", Architecture::X86_64, Endian::Little, 64);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".plt.got".into(),
            address: 0x4000,
            size: plt_got.len() as u64,
            offset: 0,
            file_size: plt_got.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.elf_got_imports.insert(0x20000, "free".into());
        layout
            .elf_got_imports
            .insert(0x20008, "OSSL_DECODER_free".into());

        harvest_elf_plt_stubs(
            &plt_got,
            0,
            true,
            Endian::Little,
            None,
            &|_| None,
            &|_| None,
            Architecture::X86_64,
            &mut layout,
        );
        assert!(layout.symbols.iter().any(|s| {
            s.name == "free@plt" && s.address == Some(0x4000) && s.kind == SymbolKind::Import
        }));
        assert!(layout.symbols.iter().any(|s| {
            s.name == "OSSL_DECODER_free@plt"
                && s.address == Some(0x4010)
                && s.kind == SymbolKind::Import
        }));
    }

    #[test]
    fn elf_mips_ase_flags_odd_entry_and_sectionless_detection() {
        let build_mips_elf = |e_entry: u32, e_flags: u32| -> Vec<u8> {
            let mut elf = vec![0u8; 0x200];
            elf[0..4].copy_from_slice(b"\x7fELF");
            elf[4] = 1; // ELFCLASS32
            elf[5] = 1; // ELFDATA2LSB
            elf[6] = 1; // EV_CURRENT
            elf[16..18].copy_from_slice(&2_u16.to_le_bytes()); // ET_EXEC
            elf[18..20].copy_from_slice(&8_u16.to_le_bytes()); // EM_MIPS
            elf[20..24].copy_from_slice(&1_u32.to_le_bytes()); // EV_CURRENT
            elf[24..28].copy_from_slice(&e_entry.to_le_bytes());
            elf[28..32].copy_from_slice(&52_u32.to_le_bytes()); // e_phoff
            elf[36..40].copy_from_slice(&e_flags.to_le_bytes());
            elf[40..42].copy_from_slice(&52_u16.to_le_bytes()); // e_ehsize
            elf[42..44].copy_from_slice(&32_u16.to_le_bytes()); // e_phentsize
            elf[44..46].copy_from_slice(&1_u16.to_le_bytes()); // e_phnum
            elf[46..48].copy_from_slice(&40_u16.to_le_bytes()); // e_shentsize
            // e_shnum = 0 (sectionless / sstrip)
            let ph = 52;
            elf[ph..ph + 4].copy_from_slice(&1_u32.to_le_bytes()); // PT_LOAD
            elf[ph + 4..ph + 8].copy_from_slice(&0_u32.to_le_bytes()); // p_offset
            elf[ph + 8..ph + 12].copy_from_slice(&0x0040_0000_u32.to_le_bytes()); // p_vaddr
            elf[ph + 12..ph + 16].copy_from_slice(&0x0040_0000_u32.to_le_bytes()); // p_paddr
            elf[ph + 16..ph + 20].copy_from_slice(&0x200_u32.to_le_bytes()); // p_filesz
            elf[ph + 20..ph + 24].copy_from_slice(&0x200_u32.to_le_bytes()); // p_memsz
            elf[ph + 24..ph + 28].copy_from_slice(&5_u32.to_le_bytes()); // PF_R | PF_X
            elf[ph + 28..ph + 32].copy_from_slice(&0x1000_u32.to_le_bytes());
            elf
        };

        let m16 =
            parse(&build_mips_elf(0x0040_0100, 0x7400_1005), None, None).expect("parse mips16 elf");
        assert!(m16.elf_mips16);
        assert!(!m16.elf_micromips);
        assert!(m16.elf_sectionless);

        let umips =
            parse(&build_mips_elf(0x0040_0100, 0x0200_0000), None, None).expect("parse umips elf");
        assert!(!umips.elf_mips16);
        assert!(umips.elf_micromips);
        assert!(umips.elf_sectionless);

        let odd = parse(&build_mips_elf(0x0040_0101, 0), None, None).expect("parse odd-entry mips");
        assert!(odd.elf_mips16);
        assert_eq!(odd.entry, Some(0x0040_0101));
        assert!(odd.elf_sectionless);
    }

    #[test]
    fn pe_pdata_filters_chained_and_arm64_end_c_fragments() {
        // 1. Win64 x86_64: primary + UNW_FLAG_CHAININFO (flags == 4)
        let mut pe64 = vec![0u8; 0x600];
        pe64[0..2].copy_from_slice(b"MZ");
        pe64[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
        pe64[0x80..0x84].copy_from_slice(b"PE\0\0");
        pe64[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
        pe64[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
        pe64[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
        pe64[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
        pe64[0xb0..0xb8].copy_from_slice(&0x180000000_u64.to_le_bytes());
        pe64[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
        pe64[0x120..0x124].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe64[0x124..0x128].copy_from_slice(&24_u32.to_le_bytes());
        let s0 = 0x188;
        pe64[s0..s0 + 5].copy_from_slice(b".text");
        pe64[s0 + 8..s0 + 12].copy_from_slice(&0x40_u32.to_le_bytes());
        pe64[s0 + 12..s0 + 16].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe64[s0 + 16..s0 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe64[s0 + 20..s0 + 24].copy_from_slice(&0x200_u32.to_le_bytes());
        pe64[s0 + 36..s0 + 40].copy_from_slice(&0x6000_0020_u32.to_le_bytes());
        let s1 = s0 + 40;
        pe64[s1..s1 + 6].copy_from_slice(b".pdata");
        pe64[s1 + 8..s1 + 12].copy_from_slice(&0x80_u32.to_le_bytes());
        pe64[s1 + 12..s1 + 16].copy_from_slice(&0x2000_u32.to_le_bytes());
        pe64[s1 + 16..s1 + 20].copy_from_slice(&0x200_u32.to_le_bytes());
        pe64[s1 + 20..s1 + 24].copy_from_slice(&0x400_u32.to_le_bytes());
        pe64[s1 + 36..s1 + 40].copy_from_slice(&0x4000_0040_u32.to_le_bytes());
        // RUNTIME_FUNCTION[0]: [0x1000..0x1010], UNWIND_INFO at RVA 0x2040 (flags = 0)
        pe64[0x400..0x404].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe64[0x404..0x408].copy_from_slice(&0x1010_u32.to_le_bytes());
        pe64[0x408..0x40c].copy_from_slice(&0x2040_u32.to_le_bytes());
        pe64[0x440] = 0x01; // ver=1, flags=0
        // RUNTIME_FUNCTION[1]: [0x1010..0x1020], UNWIND_INFO at RVA 0x2050 (flags = 4 = UNW_FLAG_CHAININFO)
        pe64[0x40c..0x410].copy_from_slice(&0x1010_u32.to_le_bytes());
        pe64[0x410..0x414].copy_from_slice(&0x1020_u32.to_le_bytes());
        pe64[0x414..0x418].copy_from_slice(&0x2050_u32.to_le_bytes());
        pe64[0x450] = (4 << 3) | 1; // ver=1, flags=4

        let l64 = parse(&pe64, None, None).expect("parse x64 pe");
        assert!(l64.function_starts.contains(&0x180001000));
        assert!(!l64.function_starts.contains(&0x180001010));
        assert_eq!(l64.unwind_ends.get(&0x180001000), Some(&0x180001010));
        assert_eq!(l64.unwind_ends.get(&0x180001010), Some(&0x180001020));
        assert_eq!(l64.pe_unwind_info.get(&0x180001010), Some(&0x180002050));

        // 2. Win64 ARM64: primary (flag=0, first_uc=0xE4) + fragment (flag=0, E=0, first_uc=0xE5)
        let mut pe_arm = pe64;
        pe_arm[0x84..0x86].copy_from_slice(&0xAA64_u16.to_le_bytes());
        pe_arm[0x124..0x128].copy_from_slice(&16_u32.to_le_bytes());
        pe_arm[0x400..0x420].fill(0);
        // entry 0: RVA 0x1000, xdata at RVA 0x2040 -> hdr: len=4 (16B), E=0, ep_cnt=0, cw=1
        pe_arm[0x400..0x404].copy_from_slice(&0x1000_u32.to_le_bytes());
        pe_arm[0x404..0x408].copy_from_slice(&0x2040_u32.to_le_bytes());
        let hdr0 = 4_u32 | (1_u32 << 27);
        pe_arm[0x440..0x444].copy_from_slice(&hdr0.to_le_bytes());
        pe_arm[0x444] = 0xE4; // end
        // entry 1: RVA 0x1010, xdata at RVA 0x2050 -> hdr: len=4 (16B), E=0, ep_cnt=0, cw=1, first_uc=0xE5
        pe_arm[0x408..0x40c].copy_from_slice(&0x1010_u32.to_le_bytes());
        pe_arm[0x40c..0x410].copy_from_slice(&0x2050_u32.to_le_bytes());
        pe_arm[0x450..0x454].copy_from_slice(&hdr0.to_le_bytes());
        pe_arm[0x454] = 0xE5; // end_c (fragment)

        let larm = parse(&pe_arm, None, None).expect("parse arm64 pe");
        assert!(larm.function_starts.contains(&0x180001000));
        assert!(!larm.function_starts.contains(&0x180001010));
        assert_eq!(larm.unwind_ends.get(&0x180001000), Some(&0x180001010));
        assert_eq!(larm.unwind_ends.get(&0x180001010), Some(&0x180001020));
    }

    #[test]
    fn elf_mips32_be_sectionless_filters_page_base_and_rodata_got_entries() {
        let mut elf = vec![0u8; 0x32000];
        let put16 = |b: &mut [u8], off: usize, v: u16| {
            b[off..off + 2].copy_from_slice(&v.to_be_bytes());
        };
        let put32 = |b: &mut [u8], off: usize, v: u32| {
            b[off..off + 4].copy_from_slice(&v.to_be_bytes());
        };
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // ELF32
        elf[5] = 2; // BE
        elf[6] = 1;
        put16(&mut elf, 16, 3); // ET_DYN
        put16(&mut elf, 18, 8); // EM_MIPS
        put32(&mut elf, 20, 1);
        put32(&mut elf, 24, 0x4990); // e_entry
        put32(&mut elf, 28, 52); // e_phoff
        put16(&mut elf, 42, 32); // e_phentsize
        put16(&mut elf, 44, 2); // e_phnum (0 section headers)
        // PT_LOAD covering [0, 0x31000) RX
        let p0 = 52;
        put32(&mut elf, p0, 1); // PT_LOAD
        put32(&mut elf, p0 + 4, 0);
        put32(&mut elf, p0 + 8, 0);
        put32(&mut elf, p0 + 12, 0);
        put32(&mut elf, p0 + 16, 0x31000);
        put32(&mut elf, p0 + 20, 0x31000);
        put32(&mut elf, p0 + 24, 5); // PF_R | PF_X
        put32(&mut elf, p0 + 28, 0x10000);
        // PT_DYNAMIC at 0x200
        let p1 = 52 + 32;
        put32(&mut elf, p1, 2); // PT_DYNAMIC
        put32(&mut elf, p1 + 4, 0x200);
        put32(&mut elf, p1 + 8, 0x200);
        put32(&mut elf, p1 + 12, 0x200);
        put32(&mut elf, p1 + 16, 8 * 8);
        put32(&mut elf, p1 + 20, 8 * 8);
        put32(&mut elf, p1 + 24, 6);
        put32(&mut elf, p1 + 28, 4);

        let got_va = 0x30800u32;
        let dyn_entries = [
            (12u32, 0x202cu32),     // DT_INIT
            (13u32, 0x2e860u32),    // DT_FINI
            (3u32, got_va),         // DT_PLTGOT
            (0x7000_000Au32, 6u32), // DT_MIPS_LOCAL_GOTNO
            (0u32, 0u32),
        ];
        for (i, (tag, val)) in dyn_entries.into_iter().enumerate() {
            put32(&mut elf, 0x200 + i * 8, tag);
            put32(&mut elf, 0x200 + i * 8 + 4, val);
        }
        // Local GOT slots [2..6]
        put32(&mut elf, got_va as usize + 8, 0x10000); // page base -> skip
        put32(&mut elf, got_va as usize + 12, 0x30000); // > DT_FINI (.rodata) -> skip
        put32(&mut elf, got_va as usize + 16, 0x01000); // < DT_INIT (headers) -> skip
        put32(&mut elf, got_va as usize + 20, 0x05200); // real code -> keep

        let layout = parse(&elf, None, None).expect("parse sectionless mips32 be");
        assert!(layout.function_starts.contains(&0x05200));
        assert!(!layout.function_starts.contains(&0x10000));
        assert!(!layout.function_starts.contains(&0x30000));
        assert!(!layout.function_starts.contains(&0x01000));
    }
}
