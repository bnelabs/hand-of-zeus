//! Pure-Rust Android `resources.arsc` parser and `ResStringPool` / `Res_value` decoder.

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub(crate) const RES_STRING_POOL_TYPE: u16 = 0x0001;
pub(crate) const RES_TABLE_TYPE: u16 = 0x0002;
pub(crate) const RES_XML_TYPE: u16 = 0x0003;
pub(crate) const RES_XML_START_NAMESPACE_TYPE: u16 = 0x0100;
pub(crate) const RES_XML_END_NAMESPACE_TYPE: u16 = 0x0101;
pub(crate) const RES_XML_START_ELEMENT_TYPE: u16 = 0x0102;
pub(crate) const RES_XML_END_ELEMENT_TYPE: u16 = 0x0103;
pub(crate) const RES_XML_CDATA_TYPE: u16 = 0x0104;
pub(crate) const RES_XML_RESOURCE_MAP_TYPE: u16 = 0x0180;
pub(crate) const RES_TABLE_PACKAGE_TYPE: u16 = 0x0200;
pub(crate) const RES_TABLE_TYPE_TYPE: u16 = 0x0201;

const UTF8_FLAG: u32 = 1 << 8;
const FLAG_COMPLEX: u16 = 0x0001;
const FLAG_SPARSE: u8 = 0x01;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceEntry {
    pub id: u32,
    pub package: String,
    pub type_name: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value: Option<String>,
    pub r_name: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ResourceTable {
    pub packages: Vec<String>,
    pub entries: BTreeMap<u32, ResourceEntry>,
}

impl ResourceTable {
    pub fn resolve(&self, id: u32) -> Option<&ResourceEntry> {
        self.entries.get(&id)
    }

    pub fn format_inline(&self, id: u32) -> Option<String> {
        let entry = self.entries.get(&id)?;
        match &entry.value {
            Some(val) if entry.type_name == "string" => {
                Some(format!("{} /* {:?} */", entry.r_name, val))
            }
            Some(val) => Some(format!("{} /* {} */", entry.r_name, val)),
            None => Some(entry.r_name.clone()),
        }
    }

    pub fn parse(bytes: &[u8]) -> Result<Self, String> {
        let (chunk_type, hdr_size, total_size) = read_chunk_header(bytes, 0)?;
        if chunk_type != RES_TABLE_TYPE || hdr_size < 12 {
            return Err("Not a valid Android resources.arsc table.".into());
        }
        let pkg_count = read_u32(bytes, 8).ok_or("Truncated ResTable_header.")? as usize;
        let bound = (total_size as usize).min(bytes.len());
        let mut table = Self::default();
        let mut global_pool = Vec::new();
        let mut pos = hdr_size as usize;

        while pos + 8 <= bound && table.packages.len() <= pkg_count.min(64).saturating_add(4) {
            let (ct, chdr, csize) = read_chunk_header(bytes, pos)?;
            let cend = pos.saturating_add(csize as usize).min(bound);
            if cend <= pos || (chdr as usize) < 8 {
                break;
            }
            match ct {
                RES_STRING_POOL_TYPE => {
                    if let Ok(pool) = parse_string_pool(&bytes[pos..cend]) {
                        global_pool = pool;
                    }
                }
                RES_TABLE_PACKAGE_TYPE => {
                    let _ = parse_package(&bytes[pos..cend], &global_pool, &mut table);
                }
                _ => {}
            }
            pos = cend;
        }
        Ok(table)
    }
}

fn parse_package(
    chunk: &[u8],
    global_pool: &[String],
    table: &mut ResourceTable,
) -> Result<(), String> {
    if chunk.len() < 288 {
        return Err("Truncated ResTable_package header.".into());
    }
    let hdr_size = (read_u16(chunk, 2).ok_or("Truncated package header.")? as usize)
        .max(288)
        .min(chunk.len());
    let pkg_id = read_u32(chunk, 8).ok_or("Truncated package id.")?;
    let pkg_name = read_utf16_fixed(&chunk[12..268]);
    if !pkg_name.is_empty() && !table.packages.contains(&pkg_name) {
        table.packages.push(pkg_name.clone());
    }
    let type_strings_off = read_u32(chunk, 268).ok_or("Truncated typeStrings offset.")? as usize;
    let key_strings_off = read_u32(chunk, 276).ok_or("Truncated keyStrings offset.")? as usize;

    let type_pool = if type_strings_off >= hdr_size && type_strings_off + 28 <= chunk.len() {
        let (_, _, sz) = read_chunk_header(chunk, type_strings_off)?;
        let end = type_strings_off
            .saturating_add(sz as usize)
            .min(chunk.len());
        parse_string_pool(&chunk[type_strings_off..end]).unwrap_or_default()
    } else {
        Vec::new()
    };
    let key_pool = if key_strings_off >= hdr_size && key_strings_off + 28 <= chunk.len() {
        let (_, _, sz) = read_chunk_header(chunk, key_strings_off)?;
        let end = key_strings_off.saturating_add(sz as usize).min(chunk.len());
        parse_string_pool(&chunk[key_strings_off..end]).unwrap_or_default()
    } else {
        Vec::new()
    };

    let mut pos = hdr_size;
    let mut chunk_guard = 0usize;
    while pos + 8 <= chunk.len() && chunk_guard < 65_536 {
        chunk_guard += 1;
        let (ct, chdr, csize) = read_chunk_header(chunk, pos)?;
        let cend = pos.saturating_add(csize as usize).min(chunk.len());
        if cend <= pos || (chdr as usize) < 8 {
            break;
        }
        if ct == RES_TABLE_TYPE_TYPE {
            parse_type_chunk(
                &chunk[pos..cend],
                pkg_id,
                &pkg_name,
                &type_pool,
                &key_pool,
                global_pool,
                table,
            );
        }
        pos = cend;
    }
    Ok(())
}

fn parse_type_chunk(
    chunk: &[u8],
    pkg_id: u32,
    pkg_name: &str,
    type_pool: &[String],
    key_pool: &[String],
    global_pool: &[String],
    table: &mut ResourceTable,
) {
    if chunk.len() < 20 {
        return;
    }
    let hdr_size = read_u16(chunk, 2).unwrap_or(0) as usize;
    let type_id = chunk[8];
    if type_id == 0 {
        return;
    }
    let flags = chunk[9];
    let entry_count = read_u32(chunk, 12).unwrap_or(0) as usize;
    let entries_start = read_u32(chunk, 16).unwrap_or(0) as usize;
    if hdr_size < 20 || hdr_size > chunk.len() || entries_start > chunk.len() {
        return;
    }
    let type_name = type_pool
        .get(usize::from(type_id - 1))
        .cloned()
        .unwrap_or_else(|| format!("type_{type_id}"));
    let is_sparse = (flags & FLAG_SPARSE) != 0;
    let table_slice = &chunk[hdr_size..];
    let max_entries = entry_count.min(table_slice.len() / 4).min(65_536);

    for i in 0..max_entries {
        let (res_idx, rel_off) = if is_sparse {
            let Some(idx) = read_u16(table_slice, i * 4) else {
                break;
            };
            let Some(off_div4) = read_u16(table_slice, i * 4 + 2) else {
                break;
            };
            if off_div4 == 0xFFFF {
                continue;
            }
            (u32::from(idx), usize::from(off_div4) * 4)
        } else {
            let Some(off) = read_u32(table_slice, i * 4) else {
                break;
            };
            if off == 0xFFFF_FFFF {
                continue;
            }
            (i as u32, off as usize)
        };
        let Some(entry_off) = entries_start.checked_add(rel_off) else {
            continue;
        };
        if entry_off + 8 > chunk.len() {
            continue;
        }
        let entry_size = read_u16(chunk, entry_off).unwrap_or(0) as usize;
        let entry_flags = read_u16(chunk, entry_off + 2).unwrap_or(0);
        let key_idx = read_u32(chunk, entry_off + 4).unwrap_or(0) as usize;
        let key_name = key_pool
            .get(key_idx)
            .cloned()
            .unwrap_or_else(|| format!("res_{res_idx:04x}"));
        let res_id = (pkg_id << 24) | (u32::from(type_id) << 16) | (res_idx & 0xFFFF);
        let value = if (entry_flags & FLAG_COMPLEX) != 0 {
            entry_off
                .checked_add(entry_size.max(8))
                .and_then(|bag_off| bag_off.checked_add(4))
                .filter(|&off| off + 4 <= chunk.len())
                .and_then(|off| read_u32(chunk, off))
                .map(|count| format!("bag({count} items)"))
        } else {
            entry_off
                .checked_add(entry_size.max(8))
                .and_then(|val_off| decode_res_value(chunk, val_off, global_pool, None))
        };
        let r_name = format!("R.{type_name}.{key_name}");
        table
            .entries
            .entry(res_id)
            .or_insert_with(|| ResourceEntry {
                id: res_id,
                package: pkg_name.to_owned(),
                type_name: type_name.clone(),
                name: key_name,
                value,
                r_name,
            });
    }
}

pub(crate) fn decode_res_value(
    buf: &[u8],
    off: usize,
    pool: &[String],
    res_table: Option<&ResourceTable>,
) -> Option<String> {
    if off + 8 > buf.len() {
        return None;
    }
    let _size = read_u16(buf, off)?;
    let data_type = buf[off + 3];
    let data = read_u32(buf, off + 4)?;
    match data_type {
        0x00 => None,
        0x01 => Some(res_table.and_then(|t| t.resolve(data)).map_or_else(
            || format!("@0x{data:08X}"),
            |e| format!("@{}/{}", e.type_name, e.name),
        )),
        0x02 => Some(format!("?0x{data:08X}")),
        0x03 => pool.get(data as usize).cloned(),
        0x04 => Some(format!("{}", f32::from_bits(data))),
        0x05 => {
            let units = ["px", "dp", "sp", "pt", "in", "mm"];
            let unit = units.get((data & 0xF) as usize).copied().unwrap_or("px");
            Some(format!("{}{}", data >> 8, unit))
        }
        0x10 => Some(format!("{}", data as i32)),
        0x11 => Some(format!("0x{data:X}")),
        0x12 => Some(if data != 0 { "true" } else { "false" }.into()),
        0x1c..=0x1f => Some(format!("#{data:08X}")),
        _ => Some(format!("0x{data:X}")),
    }
}

pub(crate) fn parse_string_pool(chunk: &[u8]) -> Result<Vec<String>, String> {
    if chunk.len() < 28 {
        return Err("Truncated ResStringPool header.".into());
    }
    let (ct, hdr_size, _csize) = read_chunk_header(chunk, 0)?;
    if ct != RES_STRING_POOL_TYPE {
        return Err("Expected RES_STRING_POOL_TYPE chunk.".into());
    }
    let string_count =
        (read_u32(chunk, 8).ok_or("Truncated string pool count.")? as usize).min(2_000_000);
    let flags = read_u32(chunk, 16).ok_or("Truncated string pool flags.")?;
    let strings_start = read_u32(chunk, 20).ok_or("Truncated string pool start.")? as usize;
    let is_utf8 = (flags & UTF8_FLAG) != 0;
    let offsets_base = (hdr_size as usize).max(28);
    if offsets_base > chunk.len() {
        return Ok(Vec::new());
    }
    let bounded_count = string_count.min(chunk.len().saturating_sub(offsets_base) / 4);
    let mut out = Vec::with_capacity(bounded_count);

    for i in 0..bounded_count {
        let Some(off_pos) = offsets_base.checked_add(i * 4) else {
            break;
        };
        let Some(rel_off) = read_u32(chunk, off_pos) else {
            break;
        };
        let Some(off) = strings_start.checked_add(rel_off as usize) else {
            out.push(String::new());
            continue;
        };
        if off >= chunk.len() {
            out.push(String::new());
            continue;
        }
        if is_utf8 {
            let mut p = off;
            let _utf16_len = read_pool_len8(chunk, &mut p);
            let byte_len = read_pool_len8(chunk, &mut p);
            if p >= chunk.len() {
                out.push(String::new());
                continue;
            }
            let end = p
                .saturating_add(byte_len.min(chunk.len().saturating_sub(p)))
                .min(chunk.len());
            out.push(String::from_utf8_lossy(&chunk[p..end]).into_owned());
        } else {
            let mut p = off;
            let char_len = read_pool_len16(chunk, &mut p);
            if p >= chunk.len() {
                out.push(String::new());
                continue;
            }
            let max_bytes = chunk.len().saturating_sub(p);
            let byte_len = char_len.saturating_mul(2).min(max_bytes);
            let end = p.saturating_add(byte_len).min(chunk.len());
            let mut units = Vec::with_capacity((end - p) / 2);
            for pair in chunk[p..end].as_chunks::<2>().0 {
                units.push(u16::from_le_bytes([pair[0], pair[1]]));
            }
            out.push(String::from_utf16_lossy(&units));
        }
    }
    Ok(out)
}

fn read_pool_len8(buf: &[u8], pos: &mut usize) -> usize {
    let Some(&b0) = buf.get(*pos) else {
        return 0;
    };
    *pos += 1;
    if (b0 & 0x80) != 0 {
        let b1 = buf.get(*pos).copied().unwrap_or(0);
        *pos += 1;
        ((usize::from(b0 & 0x7F)) << 8) | usize::from(b1)
    } else {
        usize::from(b0)
    }
}

fn read_pool_len16(buf: &[u8], pos: &mut usize) -> usize {
    let Some(u0) = read_u16(buf, *pos) else {
        return 0;
    };
    *pos += 2;
    if (u0 & 0x8000) != 0 {
        let u1 = read_u16(buf, *pos).unwrap_or(0);
        *pos += 2;
        ((usize::from(u0 & 0x7FFF)) << 16) | usize::from(u1)
    } else {
        usize::from(u0)
    }
}

fn read_utf16_fixed(slice: &[u8]) -> String {
    let mut units = Vec::new();
    for pair in slice.as_chunks::<2>().0 {
        let u = u16::from_le_bytes([pair[0], pair[1]]);
        if u == 0 {
            break;
        }
        units.push(u);
    }
    String::from_utf16_lossy(&units)
}

pub(crate) fn read_chunk_header(buf: &[u8], off: usize) -> Result<(u16, u16, u32), String> {
    if off + 8 > buf.len() {
        return Err("Truncated ResChunk_header.".into());
    }
    Ok((
        read_u16(buf, off).ok_or("Truncated ResChunk_header type.")?,
        read_u16(buf, off + 2).ok_or("Truncated ResChunk_header headerSize.")?,
        read_u32(buf, off + 4).ok_or("Truncated ResChunk_header size.")?,
    ))
}

pub(crate) fn read_u16(buf: &[u8], off: usize) -> Option<u16> {
    let raw: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

pub(crate) fn read_u32(buf: &[u8], off: usize) -> Option<u32> {
    let raw: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

pub(crate) fn read_i32(buf: &[u8], off: usize) -> Option<i32> {
    read_u32(buf, off).map(|v| v as i32)
}
