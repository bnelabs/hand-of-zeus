use super::*;
use std::ops::Range;

const STRINGS: usize = 1;
const GUID: usize = 2;
const BLOB: usize = 4;

pub(super) fn inspect(bytes: &[u8]) -> Option<Report> {
    let pe = le32(bytes, 0x3c)? as usize;
    let coff = slice(bytes, pe, 24)?;
    if !coff.starts_with(b"PE\0\0") {
        return None;
    }
    let optional_length = le16(coff, 20)? as usize;
    let optional = slice(bytes, pe + 24, optional_length)?;
    let directories = match le16(optional, 0)? {
        0x10b => 96,
        0x20b => 112,
        _ => return None,
    };
    if le32(optional, directories - 4)? <= 14 {
        return None;
    }
    let cli_rva = le32(optional, directories + 14 * 8)?;
    let cli_size = le32(optional, directories + 14 * 8 + 4)?;
    if cli_rva == 0 || cli_size == 0 {
        return None;
    }
    let mut report = Report::new(".NET assembly");
    let metadata = || {
        (cli_size >= 72).then_some(())?;
        let sections = slice(
            bytes,
            pe + 24 + optional_length,
            le16(coff, 6)? as usize * 40,
        )?;
        let header_size = le32(optional, 60)?;
        let offset = rva_offset(bytes, sections, header_size, cli_rva, 72)?;
        let cli = slice(bytes, offset, 72)?;
        (le32(cli, 0)? >= 72).then_some(())?;
        let metadata_rva = le32(cli, 8)?;
        let metadata_length = le32(cli, 12)?;
        let offset = rva_offset(bytes, sections, header_size, metadata_rva, metadata_length)?;
        Some((offset, slice(bytes, offset, metadata_length as usize)?))
    };
    if metadata()
        .and_then(|(offset, bytes)| metadata_streams(&mut report, bytes, offset))
        .is_none()
    {
        report
            .warnings
            .push("The CLI metadata is truncated, invalid, or unsupported.".into());
    }
    Some(report)
}

fn rva_offset(
    bytes: &[u8],
    sections: &[u8],
    header_size: u32,
    rva: u32,
    length: u32,
) -> Option<usize> {
    if rva != 0 && rva < header_size && length <= header_size - rva {
        slice(bytes, rva as usize, length as usize)?;
        return Some(rva as usize);
    }
    let mut found = None;
    for section in sections.as_chunks::<40>().0 {
        let base = le32(section, 12)?;
        let raw_len = le32(section, 16)?;
        let raw_start = le32(section, 20)?;
        if let Some(delta) = rva.checked_sub(base)
            && delta < raw_len
            && length <= raw_len - delta
        {
            let offset = (raw_start as usize).checked_add(delta as usize)?;
            slice(bytes, offset, length as usize)?;
            if found.replace(offset).is_some() {
                return None;
            }
        }
    }
    found
}

fn metadata_streams(report: &mut Report, bytes: &[u8], base: usize) -> Option<()> {
    if !bytes.starts_with(b"BSJB") {
        return None;
    }
    let version_len = le32(bytes, 12)? as usize;
    let header = 16usize.checked_add(version_len)?;
    let version = nul_string(bytes, 16, version_len.min(256))?;
    let count = le16(bytes, header.checked_add(2)?)? as usize;
    let mut cursor = header.checked_add(4)?;
    let mut strings = None;
    let mut tables = None;
    report.add(Entry::new(
        String::from_utf8_lossy(version),
        "Runtime version",
        Some(base + 16),
        Some(version_len as u64),
        format!("{count} metadata streams"),
    ));
    for _ in 0..count.min(64) {
        let offset = le32(bytes, cursor)? as usize;
        let length = le32(bytes, cursor + 4)? as usize;
        let name = nul_string(bytes, cursor + 8, 32)?;
        cursor += 8 + (name.len() + 1).next_multiple_of(4);
        let stream = slice(bytes, offset, length)?;
        report.add(Entry::new(
            String::from_utf8_lossy(name),
            "Metadata stream",
            Some(base + offset),
            Some(length as u64),
            "",
        ));
        match name {
            b"#Strings" => strings = Some(stream),
            b"#~" | b"#-" => tables = Some((stream, base + offset)),
            _ => {}
        }
    }
    report.truncated = count > 64;
    if let Some((tables, offset)) = tables {
        definitions(report, tables, offset, strings?)?;
    }
    Some(())
}

const MODULE: usize = 0;
const TYPE_REF: usize = 1;
const TYPE_DEF: usize = 2;
const FIELD_PTR: usize = 3;
const FIELD: usize = 4;
const METHOD_PTR: usize = 5;
const METHOD: usize = 6;
const PARAM_PTR: usize = 7;
const PARAM: usize = 8;

fn definitions(report: &mut Report, tables: &[u8], base: usize, strings: &[u8]) -> Option<()> {
    let valid = le64(tables, 8)?;
    let heap_flags = *tables.get(6)? as usize;
    let mut cursor = 24;
    let mut rows = [0; 64];
    for (table, count) in rows.iter_mut().enumerate() {
        if valid & (1 << table) != 0 {
            *count = le32(tables, cursor)? as usize;
            cursor += 4;
        }
    }
    if heap_flags & 0x40 != 0 {
        cursor += 4; // ExtraData in an uncompressed metadata tables stream.
    }
    let heap = |bit| if heap_flags & bit != 0 { 4 } else { 2 };
    let index = |table: usize| if rows[table] >= 65_536 { 4 } else { 2 };
    let coded = |tables: &[usize]| {
        if tables.iter().any(|&table| rows[table] >= 16_384) {
            4
        } else {
            2
        }
    };
    let string_width = heap(STRINGS);
    let blob_width = heap(BLOB);
    let strides = [
        2 + string_width + 3 * heap(GUID),                     // Module
        coded(&[MODULE, TYPE_REF, 26, 35]) + 2 * string_width, // TypeRef
        4 + 2 * string_width
            + coded(&[TYPE_DEF, TYPE_REF, 27])
            + index(pointer_target(valid, FIELD_PTR, FIELD))
            + index(pointer_target(valid, METHOD_PTR, METHOD)), // TypeDef
        index(FIELD),                                          // FieldPtr
        2 + string_width + blob_width,                         // Field
        index(METHOD),                                         // MethodPtr
        8 + string_width + blob_width + index(pointer_target(valid, PARAM_PTR, PARAM)), // MethodDef
    ];
    let mut ranges: [Range<usize>; 7] = std::array::from_fn(|_| 0..0);
    for (table, stride) in strides.into_iter().enumerate() {
        let end = cursor.checked_add(rows[table].checked_mul(stride)?)?;
        tables.get(cursor..end)?;
        ranges[table] = cursor..end;
        cursor = end;
    }
    let string = |record: &[u8], offset: usize| {
        let index = if string_width == 4 {
            le32(record, offset)? as usize
        } else {
            le16(record, offset)? as usize
        };
        Some(String::from_utf8_lossy(nul_string(
            strings,
            index,
            MAX_NAME_BYTES,
        )?))
    };
    let class_limit = MAX_ENTRIES / 2;
    for (index, record) in tables[ranges[TYPE_DEF].clone()]
        .chunks_exact(strides[TYPE_DEF])
        .take(class_limit)
        .enumerate()
    {
        let name = string(record, 4)?;
        let namespace = string(record, 4 + string_width)?;
        let qualified_name = if namespace.is_empty() {
            name.into_owned()
        } else {
            format!("{namespace}.{name}")
        };
        report.add(Entry::new(
            qualified_name,
            "Type definition",
            Some(base + ranges[TYPE_DEF].start + index * strides[TYPE_DEF]),
            Some(strides[TYPE_DEF] as u64),
            format!("Token 0x{:08X}", (index + 1) | 0x0200_0000),
        ));
    }
    let method_limit = MAX_ENTRIES - report.entries.len();
    for (index, record) in tables[ranges[METHOD].clone()]
        .chunks_exact(strides[METHOD])
        .take(method_limit)
        .enumerate()
    {
        let name = string(record, 8)?;
        let rva = le32(record, 0)?;
        let token = format!("Token 0x{:08X}", (index + 1) | 0x0600_0000);
        report.add(Entry::new(
            name,
            "Method definition",
            Some(base + ranges[METHOD].start + index * strides[METHOD]),
            Some(strides[METHOD] as u64),
            if rva == 0 {
                token
            } else {
                format!("{token} · code RVA 0x{rva:X}")
            },
        ));
    }
    report.truncated |= rows[TYPE_DEF] > class_limit || rows[METHOD] > method_limit;
    Some(())
}

fn pointer_target(valid: u64, pointer: usize, target: usize) -> usize {
    if valid & (1 << pointer) != 0 {
        pointer
    } else {
        target
    }
}
