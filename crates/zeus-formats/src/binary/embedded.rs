use super::{Endian, Reader};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Embedded {
    Elf,
    Pe,
    MachO,
}

impl Embedded {
    pub const SIGNATURES: [(&'static [u8], Self); 6] = [
        (b"\x7fELF", Self::Elf),
        (b"MZ", Self::Pe),
        (b"\xcf\xfa\xed\xfe", Self::MachO),
        (b"\xfe\xed\xfa\xcf", Self::MachO),
        (b"\xce\xfa\xed\xfe", Self::MachO),
        (b"\xfe\xed\xfa\xce", Self::MachO),
    ];

    pub fn label(self) -> &'static str {
        match self {
            Self::Elf => "ELF executable",
            Self::Pe => "PE executable",
            Self::MachO => "Mach-O executable",
        }
    }

    pub fn extension(self) -> &'static str {
        match self {
            Self::Elf => "elf",
            Self::Pe => "exe",
            Self::MachO => "macho",
        }
    }
}

pub fn has_native_header(data: &[u8]) -> bool {
    matches!(
        data.get(..4),
        Some(b"\xca\xfe\xba\xbe" | b"\xca\xfe\xba\xbf" | b"\xbe\xba\xfe\xca" | b"\xbf\xba\xfe\xca")
    ) || Embedded::SIGNATURES.iter().any(|(magic, format)| {
        data.starts_with(magic)
            && (*format != Embedded::Pe
                || pe_offset(Reader {
                    data,
                    endian: Endian::Little,
                })
                .is_some())
    }) || super::console::has_console_header(data)
        || crate::ecu_flash::looks_like_vbf(data)
        || crate::ecu_flash::looks_like_sgo(data)
        || crate::ecu_flash::looks_like_odx_flash(data)
        || crate::ti_coff::looks_like_ti_coff(data)
}

pub fn embedded_extent(data: &[u8], format: Embedded) -> Option<usize> {
    match format {
        Embedded::Elf => elf_extent(data),
        Embedded::Pe => pe_extent(data),
        Embedded::MachO => macho_extent(data),
    }
}

fn payload_end(file: Reader<'_>, offset: u64, length: u64) -> Option<usize> {
    if length == 0 {
        return Some(0);
    }
    let end = usize::try_from(offset.checked_add(length)?).ok()?;
    (end <= file.data.len()).then_some(end)
}

fn elf_extent(data: &[u8]) -> Option<usize> {
    let wide = match data.get(4)? {
        1 => false,
        2 => true,
        _ => return None,
    };
    let endian = match data.get(5)? {
        1 => Endian::Little,
        2 => Endian::Big,
        _ => return None,
    };
    let file = Reader { data, endian };
    let header_size = if wide { 64 } else { 52 };
    let header = file.record(0, header_size)?;
    let sizes = if wide { 52 } else { 40 };
    if data[6] != 1
        || header.u32(20)? != 1
        || !(1..=4).contains(&header.u16(16)?)
        || usize::from(header.u16(sizes)?) != header_size
    {
        return None;
    }
    let ph_size = usize::from(header.u16(sizes + 2)?);
    let ph_count = usize::from(header.u16(sizes + 4)?);
    let sh_size = usize::from(header.u16(sizes + 6)?);
    let sh_count = usize::from(header.u16(sizes + 8)?);
    let ph_offset = usize::try_from(header.word(if wide { 32 } else { 28 }, wide)?).ok()?;
    let sh_offset = usize::try_from(header.word(if wide { 40 } else { 32 }, wide)?).ok()?;
    if (ph_count == 0 && sh_count == 0)
        || (ph_count == 0) != (ph_offset == 0)
        || (sh_count == 0) != (sh_offset == 0)
        || ph_count > 1024
        || sh_count > 8192
    {
        return None;
    }
    let mut end = header_size;
    if ph_count != 0 {
        if ph_size < if wide { 56 } else { 32 } || ph_offset < header_size {
            return None;
        }
        let table = file.record(ph_offset, ph_size * ph_count)?;
        end = end.max(ph_offset + table.data.len());
        for index in 0..ph_count {
            let entry = table.record(index * ph_size, ph_size)?;
            if entry.u32(0)? == 0 {
                continue;
            }
            let offset = entry.word(if wide { 8 } else { 4 }, wide)?;
            let length = entry.word(if wide { 32 } else { 16 }, wide)?;
            end = end.max(payload_end(file, offset, length)?);
        }
    }
    if sh_count != 0 {
        if sh_size < if wide { 64 } else { 40 } || sh_offset < header_size {
            return None;
        }
        let table = file.record(sh_offset, sh_size * sh_count)?;
        end = end.max(sh_offset + table.data.len());
        for index in 1..sh_count {
            let entry = table.record(index * sh_size, sh_size)?;
            if matches!(entry.u32(4)?, 0 | 8) {
                continue;
            }
            let offset = entry.word(if wide { 24 } else { 16 }, wide)?;
            let length = entry.word(if wide { 32 } else { 20 }, wide)?;
            end = end.max(payload_end(file, offset, length)?);
        }
    }
    Some(end)
}

fn pe_offset(file: Reader<'_>) -> Option<usize> {
    let offset = file.u32(0x3c)? as usize;
    (offset >= 64 && file.bytes(offset, 4)? == b"PE\0\0").then_some(offset)
}

fn pe_extent(data: &[u8]) -> Option<usize> {
    let file = Reader {
        data,
        endian: Endian::Little,
    };
    let offset = pe_offset(file)?;
    let coff = file.record(offset + 4, 20)?;
    let count = usize::from(coff.u16(2)?);
    let optional_size = usize::from(coff.u16(16)?);
    let optional = file.record(offset + 24, optional_size)?;
    let directories = match optional.u16(0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    if !(1..=96).contains(&count) || optional_size < directories {
        return None;
    }
    let table_start = offset + 24 + optional_size;
    let table = file.record(table_start, count * 40)?;
    let mut end = optional.u32(60)? as usize;
    if end < table_start + table.data.len() || end > data.len() {
        return None;
    }
    for index in 0..count {
        let section = table.record(index * 40, 40)?;
        let length = u64::from(section.u32(16)?);
        let offset = u64::from(section.u32(20)?);
        end = end.max(payload_end(file, offset, length)?);
    }
    if optional.u32(directories - 4)? > 4 {
        let offset = u64::from(optional.u32(directories + 32)?);
        let size = u64::from(optional.u32(directories + 36)?);
        end = end.max(payload_end(file, offset, size)?);
    }
    Some(end)
}

fn macho_extent(data: &[u8]) -> Option<usize> {
    let (endian, wide) = match data.get(..4)? {
        b"\xcf\xfa\xed\xfe" => (Endian::Little, true),
        b"\xfe\xed\xfa\xcf" => (Endian::Big, true),
        b"\xce\xfa\xed\xfe" => (Endian::Little, false),
        b"\xfe\xed\xfa\xce" => (Endian::Big, false),
        _ => return None,
    };
    let file = Reader { data, endian };
    let header_size = if wide { 32 } else { 28 };
    let count = file.u32(16)? as usize;
    let commands = file.record(header_size, file.u32(20)? as usize)?;
    if count == 0 || count > 4096 || count > commands.data.len() / 8 {
        return None;
    }
    let mut end = header_size + commands.data.len();
    let mut cursor = 0;
    let mut has_payload = false;
    for _ in 0..count {
        let kind = commands.u32(cursor)?;
        let size = commands.u32(cursor + 4)? as usize;
        if size < 8 || !size.is_multiple_of(4) {
            return None;
        }
        let command = commands.record(cursor, size)?;
        cursor += size;
        if matches!((wide, kind), (true, 0x19) | (false, 1)) {
            let (minimum, stride, offset_at, length_at) = if wide {
                (72, 80, 40, 48)
            } else {
                (56, 68, 32, 36)
            };
            if size < minimum || command.u32(minimum - 8)? as usize > (size - minimum) / stride {
                return None;
            }
            let length = command.word(length_at, wide)?;
            end = end.max(payload_end(file, command.word(offset_at, wide)?, length)?);
            has_payload |= length > 0;
        }
    }
    (has_payload && cursor == commands.data.len()).then_some(end)
}
