use super::*;

pub(super) fn wasm(bytes: &[u8]) -> Report {
    let mut report = Report::new("WebAssembly");
    if !bytes.starts_with(b"\0asm\x01\0\0\0") {
        report
            .warnings
            .push("Only version 1 core modules can be indexed.".into());
        return report;
    }
    let mut remaining = &bytes[8..];
    while !remaining.is_empty() && !report.truncated {
        let offset = bytes.len() - remaining.len();
        let Some((id, body)) = wasm_section(&mut remaining) else {
            report
                .warnings
                .push(format!("Invalid section at file offset 0x{offset:X}."));
            break;
        };
        let mut custom = body;
        let name = match id {
            0 => wasm_name(&mut custom).unwrap_or("Custom").into(),
            1 => "Types".into(),
            2 => "Imports".into(),
            3 => "Functions".into(),
            4 => "Tables".into(),
            5 => "Memories".into(),
            6 => "Globals".into(),
            7 => "Exports".into(),
            8 => "Start".into(),
            9 => "Elements".into(),
            10 => "Code".into(),
            11 => "Data".into(),
            12 => "Data count".into(),
            13 => "Tags".into(),
            _ => format!("Section {id}"),
        };
        report.add(Entry::new(
            name,
            "Section",
            Some(offset),
            Some(body.len() as u64),
            "Section body size",
        ));
        if matches!(id, 2 | 7) {
            let body_offset = bytes.len() - remaining.len() - body.len();
            if wasm_interface(&mut report, id == 2, body, body_offset).is_none() {
                report.warnings.push(format!(
                    "The interface section at 0x{offset:X} contains an invalid or unsupported entry."
                ));
            }
        }
    }
    report
}

fn wasm_section<'a>(bytes: &mut &'a [u8]) -> Option<(u8, &'a [u8])> {
    let id = byte(bytes)?;
    let length = leb_u32(bytes)? as usize;
    Some((id, take(bytes, length)?))
}

fn wasm_name<'a>(bytes: &mut &'a [u8]) -> Option<&'a str> {
    let length = leb_u32(bytes)? as usize;
    std::str::from_utf8(take(bytes, length)?).ok()
}

fn wasm_interface(report: &mut Report, import: bool, mut bytes: &[u8], base: usize) -> Option<()> {
    let total = bytes.len();
    let count = leb_u32(&mut bytes)?;
    for _ in 0..count {
        if report.entries.len() == MAX_ENTRIES {
            report.truncated = true;
            return Some(());
        }
        let offset = base + total - bytes.len();
        let module = if import {
            Some(wasm_name(&mut bytes)?)
        } else {
            None
        };
        let name = wasm_name(&mut bytes)?;
        let kind = byte(&mut bytes)?;
        let ty = match kind {
            0 => "Function",
            1 => "Table",
            2 => "Memory",
            3 => "Global",
            4 => "Tag",
            _ => return None,
        };
        let detail = if let Some(module) = module {
            wasm_import_type(kind, &mut bytes)?;
            let end = module.floor_char_boundary(MAX_NAME_BYTES);
            format!("{ty} from {}", &module[..end])
        } else {
            format!("{ty} index {}", leb_u32(&mut bytes)?)
        };
        report.add(Entry::new(
            name,
            if import { "Import" } else { "Export" },
            Some(offset),
            None,
            detail,
        ));
    }
    bytes.is_empty().then_some(())
}

fn wasm_import_type(kind: u8, bytes: &mut &[u8]) -> Option<()> {
    match kind {
        0 => {
            leb_u32(bytes)?;
        }
        1 => {
            wasm_value_type(bytes)?;
            wasm_limits(bytes)?;
        }
        2 => wasm_limits(bytes)?,
        3 => {
            wasm_value_type(bytes)?;
            (byte(bytes)? <= 1).then_some(())?;
        }
        4 => {
            (byte(bytes)? == 0).then_some(())?;
            leb_u32(bytes)?;
        }
        _ => return None,
    }
    Some(())
}

fn wasm_value_type(bytes: &mut &[u8]) -> Option<()> {
    if matches!(byte(bytes)?, 0x63 | 0x64) {
        leb(bytes, 5, 0xff)?; // signed heap type
    }
    Some(())
}

fn wasm_limits(bytes: &mut &[u8]) -> Option<()> {
    let flags = byte(bytes)?;
    if flags & !0x07 != 0 {
        return None;
    }
    for _ in 0..=usize::from(flags & 1) {
        if flags & 4 == 0 {
            leb_u32(bytes)?;
        } else {
            leb(bytes, 10, 1)?;
        }
    }
    Some(())
}

pub(super) fn dex(bytes: &[u8]) -> Report {
    let mut report = Report::new("Android DEX");
    if inspect_dex(bytes, &mut report).is_none() {
        report.warnings.push("The DEX header or index is invalid or unsupported. Standard little-endian DEX versions 035–040 are indexed.".into());
    }
    report
}

fn inspect_dex(bytes: &[u8], report: &mut Report) -> Option<()> {
    let version = slice(bytes, 0, 8)?;
    if !version.starts_with(b"dex\n")
        || !matches!(
            &version[4..],
            b"035\0" | b"037\0" | b"038\0" | b"039\0" | b"040\0"
        )
        || le32(bytes, 36)? != 112
        || le32(bytes, 40)? != 0x12345678
    {
        return None;
    }
    let size = le32(bytes, 32)? as usize;
    if size < 112 {
        return None;
    }
    let bytes = bytes.get(..size)?;
    let strings = DexTable::read(bytes, 56, 4)?;
    let types = DexTable::read(bytes, 64, 4)?;
    let methods = DexTable::read(bytes, 88, 8)?;
    let classes = DexTable::read(bytes, 96, 32)?;
    report.add(Entry::new(
        format!("DEX {}", String::from_utf8_lossy(&version[4..7])),
        "Header",
        Some(0),
        Some(112),
        format!(
            "{} class definitions · {} method IDs",
            classes.count, methods.count
        ),
    ));
    let string = |id: usize| {
        let offset = strings.offset(id)?;
        let mut data = bytes.get(le32(bytes, offset)? as usize..)?;
        leb_u32(&mut data)?;
        let raw = nul_string(data, 0, MAX_NAME_BYTES)?;
        Some(String::from_utf8_lossy(raw))
    };
    let descriptor = |id: usize| string(le32(bytes, types.offset(id)?)? as usize);
    // Keep space for both classes and methods in large DEX files.
    let class_limit = MAX_ENTRIES / 2;
    for index in 0..classes.count.min(class_limit) {
        let offset = classes.offset(index)?;
        let class = descriptor(le32(bytes, offset)? as usize)?;
        report.add(Entry::new(
            class,
            "Class definition",
            Some(offset),
            Some(32),
            "Class descriptor",
        ));
    }
    let method_limit = MAX_ENTRIES - report.entries.len();
    for index in 0..methods.count.min(method_limit) {
        let offset = methods.offset(index)?;
        let class = descriptor(le16(bytes, offset)? as usize)?;
        let prototype = le16(bytes, offset + 2)?;
        let name = string(le32(bytes, offset + 4)? as usize)?;
        report.add(Entry::new(
            format!("{class} → {name}"),
            "Method ID",
            Some(offset),
            Some(8),
            format!("Prototype index {prototype} · {name}"),
        ));
    }
    report.truncated = classes.count > class_limit || methods.count > method_limit;
    Some(())
}

struct DexTable {
    start: usize,
    count: usize,
    stride: usize,
}

impl DexTable {
    fn read(bytes: &[u8], header: usize, stride: usize) -> Option<Self> {
        let count = le32(bytes, header)? as usize;
        let start = le32(bytes, header + 4)? as usize;
        if count != 0 && start < 112 {
            return None;
        }
        slice(bytes, start, count.checked_mul(stride)?)?;
        Some(Self {
            start,
            count,
            stride,
        })
    }

    fn offset(&self, index: usize) -> Option<usize> {
        if index >= self.count {
            return None;
        }
        Some(self.start + index * self.stride)
    }
}

fn take<'a>(bytes: &mut &'a [u8], length: usize) -> Option<&'a [u8]> {
    let (first, tail) = bytes.split_at_checked(length)?;
    *bytes = tail;
    Some(first)
}

fn byte(bytes: &mut &[u8]) -> Option<u8> {
    Some(take(bytes, 1)?[0])
}

fn leb_u32(bytes: &mut &[u8]) -> Option<u32> {
    Some(leb(bytes, 5, 0x0f)? as u32)
}

fn leb(bytes: &mut &[u8], length: usize, last_limit: u8) -> Option<u64> {
    let mut value = 0;
    for index in 0..length {
        let next = byte(bytes)?;
        if index == length - 1 && next > last_limit {
            return None;
        }
        value |= u64::from(next & 0x7f) << (index * 7);
        if next & 0x80 == 0 {
            return Some(value);
        }
    }
    None
}
