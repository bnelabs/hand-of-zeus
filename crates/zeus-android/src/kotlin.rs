//! Pure-Rust `@kotlin.Metadata` protobuf wire decoder and coroutine/property extractor.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KotlinValueParam {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default)]
    pub is_nullable: bool,
    #[serde(default)]
    pub has_default_value: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KotlinProperty {
    pub name: String,
    pub flags: u32,
    pub is_var: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub type_name: Option<String>,
    #[serde(default)]
    pub is_nullable: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct KotlinFunction {
    pub name: String,
    pub flags: u32,
    pub is_suspend: bool,
    pub value_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub return_type: Option<String>,
    #[serde(default)]
    pub return_nullable: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub param_details: Vec<KotlinValueParam>,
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
    pub is_sealed: bool,
    #[serde(default)]
    pub is_object: bool,
    #[serde(default)]
    pub is_value_class: bool,
    #[serde(default)]
    pub has_coroutines: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sealed_subclasses: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub constructors: Vec<Vec<KotlinValueParam>>,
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
        // Real `kotlinc` `d1` payloads begin with a varint-length-delimited `JvmProtoBuf.StringTableTypes`
        // followed by the `ProtoBuf.Class` / `Package` / `Function` message, whereas compact fixtures may
        // embed the raw `ProtoBuf` message directly. Support both cleanly.
        let mut merged_strings = d2.to_vec();
        let payload = if let Some((st_extra, rest)) = try_split_jvm_string_table(&proto_bytes) {
            if !st_extra.is_empty() && merged_strings.is_empty() {
                merged_strings = st_extra;
            }
            rest
        } else {
            &proto_bytes[..]
        };

        match kind {
            1 => parse_proto_class(payload, &merged_strings, &mut meta),
            2 | 5 => parse_proto_package(payload, &merged_strings, &mut meta),
            3 => parse_proto_function(payload, &merged_strings, &mut meta),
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

/// Detect standard Kotlin JVM metadata framing: `[varint len][JvmProtoBuf.StringTableTypes][ProtoBuf.*]`.
fn try_split_jvm_string_table(bytes: &[u8]) -> Option<(Vec<String>, &[u8])> {
    let mut pos = 0usize;
    let first_len = usize::try_from(read_varint(bytes, &mut pos)?).ok()?;
    if pos == 0 || first_len == 0 || pos.checked_add(first_len)? > bytes.len() {
        return None;
    }
    // Check that the prefix looks like JvmProtoBuf.StringTableTypes (field 1 = repeated Record, field 5 = local_name).
    let st_slice = &bytes[pos..pos + first_len];
    let rest = &bytes[pos + first_len..];
    if rest.is_empty() {
        return None;
    }
    let mut st_pos = 0usize;
    let mut valid_records = 0usize;
    let mut strings = Vec::new();
    while st_pos < st_slice.len() {
        let (field, _, val) = next_field(st_slice, &mut st_pos)?;
        if field == 1
            && let FieldVal::Bytes(rec) = val
        {
            valid_records += 1;
            let mut rpos = 0usize;
            while let Some((rf, _, rv)) = next_field(rec, &mut rpos) {
                if rf == 2
                    && let FieldVal::Bytes(s) = rv
                {
                    strings.push(String::from_utf8_lossy(s).into_owned());
                }
            }
        }
    }
    if valid_records > 0 && st_pos == st_slice.len() {
        Some((strings, rest))
    } else {
        None
    }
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
        if raw_chars.len() > 4 * 1024 * 1024 {
            break;
        }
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
            let len = usize::try_from(read_varint(buf, pos)?).ok()?;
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

fn parse_proto_type(bytes: &[u8], strings: &[String]) -> (Option<String>, bool) {
    let mut pos = 0usize;
    let mut nullable = false;
    let mut type_name: Option<String> = None;
    let mut type_args: Vec<String> = Vec::new();
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(v)) => nullable = v != 0,
            (2, FieldVal::Bytes(sub)) => {
                // ProtoBuf.Type.Argument { projection = 1, type = 2 }
                let mut apos = 0usize;
                while let Some((af, _, av)) = next_field(sub, &mut apos) {
                    if af == 2
                        && let FieldVal::Bytes(ty_sub) = av
                    {
                        let (tn, tnull) = parse_proto_type(ty_sub, strings);
                        if let Some(name) = tn {
                            type_args.push(if tnull { format!("{name}?") } else { name });
                        }
                    }
                }
            }
            (9, FieldVal::Varint(idx)) => {
                if let Some(raw) = strings.get(idx as usize) {
                    type_name = Some(raw.replace('/', "."));
                }
            }
            (10, FieldVal::Varint(tp_id)) => {
                type_name.get_or_insert_with(|| format!("T{tp_id}"));
            }
            (11, FieldVal::Varint(idx)) => {
                if type_name.is_none()
                    && let Some(raw) = strings.get(idx as usize)
                {
                    type_name = Some(raw.replace('/', "."));
                }
            }
            _ => {}
        }
    }
    if let Some(ref mut base) = type_name
        && !type_args.is_empty()
    {
        *base = format!("{base}<{}>", type_args.join(", "));
    }
    (type_name, nullable)
}

fn parse_proto_class(bytes: &[u8], strings: &[String], meta: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(flags)) => {
                // Kotlin Flags:
                // - modality (bits 4..=5): 3 = SEALED
                // - class kind (bits 6..=8): 5 = OBJECT, 6 = COMPANION_OBJECT
                // - IS_DATA: bit 8 (0x100 in compact/legacy) or bit 10 (0x400 in ProtoBuf.Class)
                // - IS_INLINE/IS_VALUE: bit 11 (0x800)
                let modality = (flags >> 4) & 0x3;
                let cls_kind = (flags >> 6) & 0x7;
                meta.is_sealed = modality == 3;
                meta.is_object = cls_kind == 5;
                meta.is_companion = cls_kind == 6;
                meta.is_data_class = (flags & ((1 << 8) | (1 << 10))) != 0 && !meta.is_sealed;
                meta.is_value_class = (flags & (1 << 11)) != 0;
            }
            (2, FieldVal::Varint(idx)) => {
                if let Some(name) = strings.get(idx as usize) {
                    meta.fq_name = Some(name.replace('/', "."));
                }
            }
            (8, FieldVal::Bytes(sub)) => {
                let ctor_params = parse_proto_constructor(sub, strings);
                if !ctor_params.is_empty() {
                    meta.constructors.push(ctor_params);
                }
            }
            (9, FieldVal::Bytes(sub)) => parse_proto_function(sub, strings, meta),
            (10, FieldVal::Bytes(sub)) => parse_proto_property(sub, strings, meta),
            (16, FieldVal::Varint(idx)) => {
                if let Some(sub_name) = strings.get(idx as usize) {
                    meta.sealed_subclasses.push(sub_name.replace('/', "."));
                }
            }
            (16, FieldVal::Bytes(packed)) => {
                let mut ppos = 0usize;
                while ppos < packed.len() {
                    let Some(idx) = read_varint(packed, &mut ppos) else {
                        break;
                    };
                    if let Some(sub_name) = strings.get(idx as usize) {
                        meta.sealed_subclasses.push(sub_name.replace('/', "."));
                    }
                }
            }
            _ => {}
        }
    }
}

fn parse_proto_constructor(bytes: &[u8], strings: &[String]) -> Vec<KotlinValueParam> {
    let mut pos = 0usize;
    let mut params = Vec::new();
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        if field == 2
            && let FieldVal::Bytes(sub) = val
            && let Some(p) = parse_proto_value_param(sub, strings)
        {
            params.push(p);
        }
    }
    params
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
    let mut param_details = Vec::new();
    let mut return_type = None;
    let mut return_nullable = false;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(f)) => flags = f as u32,
            (3, FieldVal::Bytes(sub)) => {
                let (rt, rnull) = parse_proto_type(sub, strings);
                return_type = rt;
                return_nullable = rnull;
            }
            (6, FieldVal::Varint(idx)) => {
                name = strings.get(idx as usize).cloned();
            }
            (8, FieldVal::Bytes(sub)) => {
                if let Some(vp) = parse_proto_value_param(sub, strings) {
                    params.push(vp.name.clone());
                    param_details.push(vp);
                }
            }
            _ => {}
        }
    }
    if let Some(name) = name {
        // Kotlin Function flag bit 10 (`0x400`) or bit 14 (`0x4000` in newer metadata) = IS_SUSPEND
        let is_suspend = (flags & (0x400 | 0x4000)) != 0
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
            return_type,
            return_nullable,
            param_details,
        });
    }
}

fn parse_proto_value_param(bytes: &[u8], strings: &[String]) -> Option<KotlinValueParam> {
    let mut pos = 0usize;
    let mut flags = 0u32;
    let mut name: Option<String> = None;
    let mut type_name: Option<String> = None;
    let mut is_nullable = false;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(f)) => flags = f as u32,
            (2, FieldVal::Varint(idx)) => {
                name = strings.get(idx as usize).cloned();
            }
            (3, FieldVal::Bytes(sub)) => {
                let (tn, nullable) = parse_proto_type(sub, strings);
                type_name = tn;
                is_nullable = nullable;
            }
            _ => {}
        }
    }
    let name = name?;
    // ProtoBuf.ValueParameter.DECLARES_DEFAULT_VALUE is bit 1 (`0x02`) or bit 6 (`0x40` with visibility prefix).
    let has_default_value = (flags & (0x02 | 0x40)) != 0;
    Some(KotlinValueParam {
        name,
        type_name,
        is_nullable,
        has_default_value,
    })
}

fn parse_proto_property(bytes: &[u8], strings: &[String], meta: &mut KotlinClassMetadata) {
    let mut pos = 0usize;
    let mut flags = 0u32;
    let mut name: Option<String> = None;
    let mut type_name = None;
    let mut is_nullable = false;
    while let Some((field, _, val)) = next_field(bytes, &mut pos) {
        match (field, val) {
            (1, FieldVal::Varint(f)) => flags = f as u32,
            (3, FieldVal::Bytes(sub)) => {
                let (tn, nullable) = parse_proto_type(sub, strings);
                type_name = tn;
                is_nullable = nullable;
            }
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
            is_var: (flags & (0x100 | 0x800)) != 0,
            type_name,
            is_nullable,
        });
    }
}
