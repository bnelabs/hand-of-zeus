use serde::{Deserialize, Serialize};
use std::ops::Range;

mod embedded;
pub use embedded::{Embedded, embedded_extent, has_native_header};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum Architecture {
    Arm64,
    Arm,
    Thumb,
    X86,
    X86_64,
    RiscV32,
    RiscV64,
    Other(u32),
}

impl Architecture {
    pub const RAW: [Self; 7] = [
        Self::Arm64,
        Self::Arm,
        Self::Thumb,
        Self::X86,
        Self::X86_64,
        Self::RiscV32,
        Self::RiscV64,
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Arm64 => "ARM64",
            Self::Arm => "ARM",
            Self::Thumb => "Thumb",
            Self::X86 => "x86",
            Self::X86_64 => "x86-64",
            Self::RiscV32 => "RISC-V 32",
            Self::RiscV64 => "RISC-V 64",
            Self::Other(_) => "Unknown CPU",
        }
    }

    fn bits(self) -> u8 {
        match self {
            Self::Arm64 | Self::X86_64 | Self::RiscV64 => 64,
            _ => 32,
        }
    }

    fn macho(cpu: u32) -> Self {
        match cpu {
            7 => Self::X86,
            0x01000007 => Self::X86_64,
            12 => Self::Arm,
            0x0100000c => Self::Arm64,
            _ => Self::Other(cpu),
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Endian {
    Little,
    Big,
}

#[derive(Clone, Debug)]
pub struct Slice {
    pub architecture: Architecture,
    pub range: Range<usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RawOptions {
    pub architecture: Architecture,
    pub base: u64,
}

pub struct Section {
    pub group: String,
    pub name: String,
    pub address: u64,
    pub size: u64,
    pub offset: usize,
    pub file_size: usize,
    pub executable: bool,
    pub writable: bool,
}

impl Section {
    pub fn contains(&self, address: u64) -> bool {
        address >= self.address && address - self.address < self.size
    }

    pub fn contains_file_address(&self, address: u64) -> bool {
        address >= self.address && address - self.address < self.file_size as u64
    }

    pub fn bytes<'a>(&self, file: &'a [u8]) -> &'a [u8] {
        file.get(self.offset..self.offset.saturating_add(self.file_size))
            .unwrap_or_default()
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SymbolKind {
    Function,
    Data,
    Import,
}

pub struct Symbol {
    pub name: String,
    pub address: Option<u64>,
    pub size: u64,
    pub kind: SymbolKind,
}

pub struct Layout {
    pub format: &'static str,
    pub architecture: Architecture,
    pub endian: Endian,
    pub bits: u8,
    pub entry: Option<u64>,
    pub sections: Vec<Section>,
    pub symbols: Vec<Symbol>,
    pub libraries: Vec<String>,
    pub function_starts: Vec<u64>,
    pub slice: Range<usize>,
    pub slices: Vec<Slice>,
    pub slice_index: usize,
    pub raw: Option<RawOptions>,
}

impl Layout {
    fn new(format: &'static str, architecture: Architecture, endian: Endian, bits: u8) -> Self {
        Self {
            format,
            architecture,
            endian,
            bits,
            entry: None,
            sections: Vec::new(),
            symbols: Vec::new(),
            libraries: Vec::new(),
            function_starts: Vec::new(),
            slice: 0..0,
            slices: Vec::new(),
            slice_index: 0,
            raw: None,
        }
    }

    pub fn section(&self, address: u64) -> Option<&Section> {
        self.sections
            .iter()
            .find(|section| section.contains(address))
    }

    pub fn file_offset(&self, address: u64) -> Option<usize> {
        let section = self
            .sections
            .iter()
            .find(|s| s.contains_file_address(address))?;
        Some(self.slice.start + section.offset + (address - section.address) as usize)
    }

    pub fn address_at(&self, offset: usize) -> Option<u64> {
        let local = offset.checked_sub(self.slice.start)?;
        let section = self
            .sections
            .iter()
            .find(|s| local >= s.offset && local - s.offset < s.file_size)?;
        Some(section.address + (local - section.offset) as u64)
    }

    pub fn firmware_image(length: usize) -> Self {
        Self::file_bytes("Firmware image", length)
    }

    pub fn file_bytes(format: &'static str, length: usize) -> Self {
        let mut layout = Self::new(format, Architecture::Other(0), Endian::Little, 0);
        layout.slice = 0..length;
        layout.sections.push(Section {
            group: "Image".into(),
            name: "File bytes".into(),
            address: 0,
            size: length as u64,
            offset: 0,
            file_size: length,
            executable: false,
            writable: false,
        });
        layout
    }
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
        result.push(Slice {
            architecture: Architecture::macho(record.u32(0).unwrap()),
            range,
        });
    }
    Ok(result)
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
        let mut layout = Layout::new(
            "Raw binary",
            options.architecture,
            Endian::Little,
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
        });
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
        _ => Err("This file has no recognized Mach-O, ELF, or PE header. Use Open raw if you know its CPU.".into()),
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
    let mut layout = Layout::new(
        "Mach-O",
        Architecture::macho(header.u32(4).unwrap()),
        endian,
        if wide { 64 } else { 32 },
    );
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
                    });
                }
            }
            2 => symbols = command.record(0, 24),
            0xb => indirect = command.record(0, 80),
            0xc | 0x18 | 0x80000018 | 0x1f | 0x8000001f | 0x80000023 | 0x20 => {
                if let Some(offset) = command.u32(8) {
                    let library = command.name(offset as usize);
                    if !library.is_empty() {
                        layout.libraries.push(library);
                    }
                }
            }
            0x26 => starts = command.u32(8).zip(command.u32(12)),
            0x80000028 => main_offset = command.word(8, true),
            _ => {}
        }
    }
    layout.entry = text_address
        .zip(main_offset)
        .and_then(|(base, offset)| base.checked_add(offset));
    if let Some((base, (offset, size))) = text_address.zip(starts) {
        if let Some(encoded) = file.bytes(offset as usize, size as usize) {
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
                if label.is_empty() {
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
    Ok(layout)
}

fn elf(data: &[u8]) -> Result<Layout, String> {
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
        3 => Architecture::X86,
        40 => Architecture::Arm,
        62 => Architecture::X86_64,
        183 => Architecture::Arm64,
        243 if wide => Architecture::RiscV64,
        243 => Architecture::RiscV32,
        other => Architecture::Other(other.into()),
    };
    let mut layout = Layout::new("ELF", architecture, endian, if wide { 64 } else { 32 });
    let entry = header.word(24, wide).unwrap();
    layout.entry = (entry != 0).then_some(if architecture == Architecture::Arm {
        entry & !1
    } else {
        entry
    });
    let relocatable = header.u16(16) == Some(1);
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
    let mut next_reloc_base = 0x1000_u64;
    for (index, base) in bases.iter_mut().enumerate().skip(1) {
        let section = get_section(index).unwrap();
        let flags = section.word(8, wide).unwrap();
        if flags & 2 == 0 {
            continue;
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
        let name_offset = section.u32(0).unwrap() as usize;
        let label = names
            .and_then(|n| n.get(name_offset..))
            .map(name)
            .filter(|n| !n.is_empty())
            .unwrap_or_else(|| format!("section {index}"));
        let file_bytes = (section.u32(4) != Some(8))
            .then(|| file_range(section))
            .flatten();
        let (offset, file_size) = file_bytes.map(|r| (r.start, r.len())).unwrap_or_default();
        layout.sections.push(Section {
            group: if relocatable {
                "Object".into()
            } else {
                "Memory".into()
            },
            name: label,
            address,
            size,
            offset,
            file_size,
            executable: flags & 4 != 0,
            writable: flags & 1 != 0,
        });
    }
    if layout.sections.is_empty() {
        let offset = usize::try_from(header.word(if wide { 32 } else { 28 }, wide).unwrap())
            .map_err(|_| "Invalid ELF program table offset.")?;
        let stride = header.u16(if wide { 54 } else { 42 }).unwrap() as usize;
        let count = header.u16(if wide { 56 } else { 44 }).unwrap() as usize;
        if count > 0 && stride < if wide { 56 } else { 32 } {
            return Err("Invalid ELF program entry size.".into());
        }
        let programs = file
            .record(offset, count * stride)
            .ok_or("Truncated ELF program table.")?;
        for index in 0..count {
            let p = programs.record(index * stride, stride).unwrap();
            if p.u32(0) != Some(1) {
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
            });
        }
    }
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
                if tag == 1 {
                    let offset = record.word(if wide { 8 } else { 4 }, wide).unwrap();
                    if let Ok(offset) = usize::try_from(offset) {
                        if let Some(bytes) = strings.get(offset..) {
                            layout.libraries.push(name(bytes));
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
            let symbol_kind = match (section_index, info & 0xf) {
                (0, _) if info >> 4 != 0 => SymbolKind::Import,
                (_, 2 | 10) => SymbolKind::Function,
                (_, 1) => SymbolKind::Data,
                _ => continue,
            };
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
    Ok(layout)
}

fn pe(data: &[u8]) -> Result<Layout, String> {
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
        0x14c => Architecture::X86,
        0x8664 => Architecture::X86_64,
        0x1c0 => Architecture::Arm,
        0x1c2 | 0x1c4 => Architecture::Thumb,
        0xaa64 => Architecture::Arm64,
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
        });
    }
    let directory_count = optional.u32(if wide { 108 } else { 92 }).unwrap_or(0);
    let directories = if wide { 112 } else { 96 };
    let rva_offset = |rva: u32, sections: &[Section]| {
        let address = base.checked_add(rva.into())?;
        let section = sections
            .iter()
            .find(|section| section.contains_file_address(address))?;
        Some(section.offset + (address - section.address) as usize)
    };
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
                        let label = if value & ordinal_flag != 0 {
                            format!("ordinal {}", value & 0xffff)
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
                            address: base.checked_add(u64::from(iat) + (slot * word_len) as u64),
                        });
                    }
                }
            }
        }
    }
    if directory_count > 0 {
        let directory = optional.u32(directories).unwrap_or(0);
        let size = optional.u32(directories + 4).unwrap_or(0);
        if directory != 0 {
            if let Some(export) =
                rva_offset(directory, &layout.sections).and_then(|at| file.record(at, 40))
            {
                let functions = rva_offset(export.u32(28).unwrap(), &layout.sections);
                let names = rva_offset(export.u32(32).unwrap(), &layout.sections);
                let ordinals = rva_offset(export.u32(36).unwrap(), &layout.sections);
                if let (Some(functions), Some(names), Some(ordinals)) = (functions, names, ordinals)
                {
                    let function_count = export.u32(20).unwrap() as usize;
                    for index in 0..(export.u32(24).unwrap() as usize).min(500_000) {
                        let Some(ordinal) = file
                            .u16(ordinals + index * 2)
                            .map(usize::from)
                            .filter(|ord| *ord < function_count)
                        else {
                            continue;
                        };
                        let Some(rva) = file.u32(functions + ordinal * 4).filter(|rva| *rva != 0)
                        else {
                            continue;
                        };
                        if rva >= directory && rva - directory < size {
                            continue;
                        }
                        let label = file
                            .u32(names + index * 4)
                            .and_then(|rva| rva_offset(rva, &layout.sections))
                            .map(|offset| file.name(offset))
                            .unwrap_or_default();
                        let Some(address) = base.checked_add(rva.into()) else {
                            continue;
                        };
                        let Some(section) = layout.section(address) else {
                            continue;
                        };
                        if !label.is_empty() {
                            layout.symbols.push(Symbol {
                                name: label,
                                address: Some(address),
                                size: 0,
                                kind: if section.executable {
                                    SymbolKind::Function
                                } else {
                                    SymbolKind::Data
                                },
                            });
                        }
                    }
                }
            }
        }
    }
    Ok(layout)
}
