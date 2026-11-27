//! Pure-Rust `@kotlin.Metadata` protobuf wire decoder and coroutine/property extractor.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KotlinProperty {
    pub name: String,
    pub flags: u32,
    pub is_var: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KotlinFunction {
    pub name: String,
    pub flags: u32,
    pub is_suspend: bool,
    pub value_params: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KotlinClassMetadata {
    pub kind: i32,
    pub kind_label: String,
    pub metadata_version: Vec<i32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fq_name: Option<String>,
    #[serde(default)]
    pub is_data_class: bool,
    #[serde(default)]
    pub is_companion: bool,
    #[serde(default)]
    pub has_coroutines: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<KotlinProperty>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<KotlinFunction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub string_table: Vec<String>,
}

pub fn decode_kotlin_metadata(
    kind: i32,
    mv: Vec<i32>,
    d1: &[String],
    d2: &[String],
) -> KotlinClassMetadata {
    let kind_label = match kind {
        1 => "Class",
        2 => "FileFacade",
        3 => "SyntheticClass",
        4 => "MultiFileClassFacade",
        5 => "MultiFileClassPart",
        _ => "Unknown",
    }
    .to_owned();
    let mut meta = KotlinClassMetadata {
        kind,
        kind_label,
        metadata_version: mv,
        string_table: d2.to_vec(),
        ..KotlinClassMetadata::default()
    };
    let proto_bytes = decode_bit_encoding(d1);
    if !proto_bytes.is_empty() {
        match kind {
            1 => parse_proto_class(&proto_bytes, d2, &mut meta),
            2 | 5 => parse_proto_package(&proto_bytes, d2, &mut meta),
            3 => parse_proto_function(&proto_bytes, d2, &mut meta),
            _ => {}
        }
    }
    if d2.iter().any(|s| {
        s.contains("Continuation")
            || s.contains("invokeSuspend")
            || s.contains("COROUTINE_SUSPENDED")
    }) {
        meta.has_coroutines = true;
    }
    meta
}

/// Decode Kotlin `BitEncoding` (`d1` string array -> protobuf bytes).
/// Supports both standard 7-to-8-bit packed `d1` strings and direct raw byte strings.
pub fn decode_bit_encoding(d1: &[String]) -> Vec<u8> {
    if d1.is_empty() {
        return Vec::new();
    }
    let mut raw_chars: Vec<u16> = Vec::new();
    for s in d1 {
        raw_chars.extend(s.encode_utf16());
    }
    if raw_chars.is_empty() {
        return Vec::new();
    }
    // Raw-byte escape prefix used when bit-packing isn't smaller (`\u0000` in Kotlin BitEncoding).
    if raw_chars.first() == Some(&0) && raw_chars.len() > 1 {
        return raw_chars[1..].iter().map(|&c| (c & 0xFF) as u8).collect();
    }
    // Standard 7-to-8 bit decoding from low 7 bits of each char.
    let mut out = Vec::with_capacity((raw_chars.len() * 7) / 8 + 1);
    let mut bit_buf: u32 = 0;
    let mut bit_cnt: u32 = 0;
    for ch in raw_chars {
        bit_buf |= u32::from(ch & 0x7F) << bit_cnt;
        bit_cnt += 7;
        while bit_cnt >= 8 {
            out.push((bit_buf & 0xFF) as u8);
            bit_buf >>= 8;
            bit_cnt -= 8;
        }
    }
    out
}

fn read_varint(buf: &[u8], pos: &mut usize) -> Option<u64> {
    let mut val = 0u64;
    let mut shift = 0u32;
    for _ in 0..10 {
        let &b = buf.get(*pos)?;
        *pos += 1;
        val |= u64::from(b & 0x7F) << shift;
        if (b & 0x80) == 0 {
            return Some(val);
        }
        shift += 7;
    }
    None
}

fn next_field<'a>(buf: &'a [u8], pos: &mut usize) -> Option<(u32, u8, FieldVal<'a>)> {
    if *pos >= buf.len() {
        return None;
    }
    let tag = read_varint(buf, pos)?;
    let field_num = (tag >> 3) as u32;
    let wire = (tag & 0x7) as u8;
    let val = match wire {
        0 => FieldVal::Varint(read_varint(buf, pos)?),
        1 => {
            let end = pos.checked_add(8)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            FieldVal::Bytes(slice)
        }
        2 => {
            let len = read_varint(buf, pos)? as usize;
            let end = pos.checked_add(len)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            FieldVal::Bytes(slice)
        }
        5 => {
            let end = pos.checked_add(4)?;
            let slice = buf.get(*pos..end)?;
            *pos = end;
            FieldVal::Bytes(slice)
        }
        _ => return None,
    };
    Some((field_num, wire, val))
}

enum FieldVal<'a> {
    Varint(u64),
    Bytes(&'a [u8]),
}

fn parse_proto_class(bytes: &[u8], strings: &[String], meta: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(flags)) => {
                // Kotlin Class flags: bit 10/6/modality/kind
                meta.is_data_class = (flags & (1 << 8)) != 0;
                meta.is_companion = ((flags >> 6) & 0x7) == 6;
            }
            (2, FieldVal::Varint(idx)) => {
                if let Some(name) = strings.get(idx as usize) {
                    meta.fq_name = Some(name.replace('/', "."));
                }
            }
            (9, FieldVal::Bytes(sub)) => parse_proto_function(sub, strings, meta),
            (10, FieldVal::Bytes(sub)) => parse_proto_property(sub, strings, meta),
            _ => {}
        }
    }
}

fn parse_proto_package(bytes: &[u8], strings: &[String], meta: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (3, FieldVal::Bytes(sub)) => parse_proto_function(sub, strings, meta),
            (4, FieldVal::Bytes(sub)) => parse_proto_property(sub, strings, meta),
            _ => {}
        }
    }
}

fn parse_proto_function(bytes: &[u8], strings: &[String], meta: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    let mut flags = 0u32;
    let mut name: Option<String> = None;
    let mut params = Vec::new();
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(f)) => flags = f as u32,
            (6, FieldVal::Varint(idx)) => {
                name = strings.get(idx as usize).cloned();
            }
            (8, FieldVal::Bytes(sub)) => {
                if let Some(pname) = parse_proto_value_param(sub, strings) {
                    params.push(pname);
                }
            }
            _ => {}
        }
    }
    if let Some(name) = name {
        // Kotlin Function flag bit 10 (`0x400`) = IS_SUSPEND (or explicit Continuation param)
        let is_suspend = (flags & 0x400) != 0
            || params
                .iter()
                .any(|p| p == "$completion" || p == "continuation");
        if is_suspend {
            meta.has_coroutines = true;
        }
        meta.functions.push(KotlinFunction {
            name,
            flags,
            is_suspend,
            value_params: params,
        });
    }
}

fn parse_proto_value_param(bytes: &[u8], strings: &[String]) -> Option<String> {
    let mut pos = 0usize;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        if field == 2
            && let FieldVal::Varint(idx) = val
        {
            return strings.get(idx as usize).cloned();
        }
    }
    None
}

fn parse_proto_property(bytes: &[u8], strings: &[String], meta: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    let mut flags = 0u32;
    let mut name: Option<String> = None;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(f)) => flags = f as u32,
            (6, FieldVal::Varint(idx)) => {
                name = strings.get(idx as usize).cloned();
            }
            _ => {}
        }
    }
    if let Some(name) = name {
        meta.properties.push(KotlinProperty {
            name,
            flags,
            is_var: (flags & 0x100) != 0,
        });
    }
}
