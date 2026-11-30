//! Full pure-Rust Android DEX (035–041), ODEX (`dey`), VDEX, and ART OAT parser.

use crate::kotlin::{KotlinClassMetadata, decode_kotlin_metadata};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

pub const ACC_PUBLIC: u32 = 0x0001;
pub const ACC_PRIVATE: u32 = 0x0002;
pub const ACC_PROTECTED: u32 = 0x0004;
pub const ACC_STATIC: u32 = 0x0008;
pub const ACC_FINAL: u32 = 0x0010;
pub const ACC_SYNCHRONIZED: u32 = 0x0020;
pub const ACC_BRIDGE: u32 = 0x0040;
pub const ACC_VARARGS: u32 = 0x0080;
pub const ACC_NATIVE: u32 = 0x0100;
pub const ACC_INTERFACE: u32 = 0x0200;
pub const ACC_ABSTRACT: u32 = 0x0400;
pub const ACC_SYNTHETIC: u32 = 0x1000;
pub const ACC_ENUM: u32 = 0x4000;
pub const ACC_CONSTRUCTOR: u32 = 0x10000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexProto {
    pub shorty: String,
    pub return_type: String,
    pub params: Vec<String>,
}

impl DexProto {
    pub fn descriptor(&self) -> String {
        format!("({}){}", self.params.join(""), self.return_type)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexFieldId {
    pub class_desc: String,
    pub type_desc: String,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexMethodId {
    pub class_desc: String,
    pub proto_idx: usize,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexCallSite {
    pub index: usize,
    pub method_handle_idx: Option<u32>,
    pub method_name: Option<String>,
    pub method_type: Option<String>,
    pub target_method_desc: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexMethodHandle {
    pub kind: u16,
    pub field_or_method_idx: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexTryItem {
    pub start_addr: u32,
    pub insn_count: u16,
    pub handlers: Vec<(Option<String>, u32)>,
    pub catch_all_addr: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexLocalVar {
    pub reg: u16,
    pub start_pc: u32,
    pub end_pc: u32,
    pub name: String,
    pub type_desc: Option<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexDebugInfo {
    pub line_start: u32,
    pub param_names: Vec<Option<String>>,
    pub line_table: BTreeMap<u32, u32>,
    pub locals: Vec<DexLocalVar>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexCodeItem {
    pub registers_size: u16,
    pub ins_size: u16,
    pub outs_size: u16,
    pub insns: Vec<u16>,
    pub tries: Vec<DexTryItem>,
    pub debug: Option<DexDebugInfo>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexEncodedField {
    pub field_idx: u32,
    pub name: String,
    pub type_desc: String,
    pub access_flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub static_value: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexEncodedMethod {
    pub method_idx: u32,
    pub name: String,
    pub proto: DexProto,
    pub access_flags: u32,
    pub is_direct: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_annotation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub code: Option<DexCodeItem>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oat_code_offset: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexClass {
    pub descriptor: String,
    pub java_name: String,
    pub access_flags: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub superclass: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_file: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_annotation: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub kotlin_metadata: Option<KotlinClassMetadata>,
    pub fields: Vec<DexEncodedField>,
    pub methods: Vec<DexEncodedMethod>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DexFile {
    pub name: String,
    pub version: String,
    pub is_odex: bool,
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub protos: Vec<DexProto>,
    pub fields: Vec<DexFieldId>,
    pub methods: Vec<DexMethodId>,
    pub call_sites: Vec<DexCallSite>,
    pub method_handles: Vec<DexMethodHandle>,
    pub classes: Vec<DexClass>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct OatMethodMapping {
    pub dex_index: usize,
    pub class_desc: String,
    pub method_name: String,
    pub method_idx: u32,
    pub native_offset: u64,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct OatContainerInfo {
    pub oat_version: String,
    pub isa: String,
    pub oatdata_va: u64,
    pub oatexec_va: u64,
    pub dex_count: usize,
    pub method_mappings: Vec<OatMethodMapping>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct VdexContainerInfo {
    pub version: String,
    pub dex_count: usize,
    pub verifier_deps_size: usize,
}

pub fn descriptor_to_java(desc: &str) -> String {
    let mut dims = 0usize;
    let mut s = desc;
    while let Some(rest) = s.strip_prefix('[') {
        dims += 1;
        s = rest;
    }
    let base = match s {
        "V" => "void".to_owned(),
        "Z" => "boolean".to_owned(),
        "B" => "byte".to_owned(),
        "S" => "short".to_owned(),
        "C" => "char".to_owned(),
        "I" => "int".to_owned(),
        "J" => "long".to_owned(),
        "F" => "float".to_owned(),
        "D" => "double".to_owned(),
        _ if s.starts_with('L') && s.ends_with(';') => s[1..s.len() - 1].replace('/', "."),
        other => other.replace('/', "."),
    };
    if dims == 0 {
        base
    } else {
        format!("{base}{}", "[]".repeat(dims))
    }
}

pub fn access_flags_str(flags: u32, is_class: bool) -> String {
    let mut parts = Vec::new();
    if (flags & ACC_PUBLIC) != 0 {
        parts.push("public");
    } else if (flags & ACC_PRIVATE) != 0 {
        parts.push("private");
    } else if (flags & ACC_PROTECTED) != 0 {
        parts.push("protected");
    }
    if (flags & ACC_STATIC) != 0 {
        parts.push("static");
    }
    if (flags & ACC_FINAL) != 0 {
        parts.push("final");
    }
    if (flags & ACC_SYNCHRONIZED) != 0 && !is_class {
        parts.push("synchronized");
    }
    if (flags & ACC_NATIVE) != 0 && !is_class {
        parts.push("native");
    }
    if (flags & ACC_ABSTRACT) != 0 && (flags & ACC_INTERFACE) == 0 {
        parts.push("abstract");
    }
    if is_class {
        if (flags & ACC_INTERFACE) != 0 {
            parts.push("interface");
        } else if (flags & ACC_ENUM) != 0 {
            parts.push("enum");
        } else {
            parts.push("class");
        }
    }
    parts.join(" ")
}

impl DexFile {
    pub fn parse(bytes: &[u8], name: impl Into<String>, is_odex: bool) -> Result<Self, String> {
        if bytes.len() < 112 || !bytes.starts_with(b"dex\n") {
            return Err("Not a valid DEX file header.".into());
        }
        let version = String::from_utf8_lossy(&bytes[4..7]).into_owned();
        if !matches!(
            version.as_str(),
            "035" | "036" | "037" | "038" | "039" | "040" | "041"
        ) {
            return Err(format!("Unsupported DEX version '{version}'."));
        }
        if le32(bytes, 40)? != 0x1234_5678 {
            return Err("Unsupported big-endian DEX endian_tag.".into());
        }
        let file_size = (le32(bytes, 32)? as usize).min(bytes.len());
        if file_size < 112 {
            return Err("Truncated DEX file_size header.".into());
        }
        let dex = &bytes[..file_size];

        let strings = parse_strings(dex)?;
        let types = parse_types(dex, &strings)?;
        let protos = parse_protos(dex, &strings, &types)?;
        let fields = parse_field_ids(dex, &strings, &types)?;
        let methods = parse_method_ids(dex, &strings, &types)?;
        let (call_sites, method_handles) = parse_map_call_sites(dex, &methods)?;
        let classes = parse_class_defs(dex, &strings, &types, &protos, &fields, &methods)?;

        Ok(Self {
            name: name.into(),
            version,
            is_odex,
            strings,
            types,
            protos,
            fields,
            methods,
            call_sites,
            method_handles,
            classes,
        })
    }
}

pub fn parse_odex(bytes: &[u8], name: impl Into<String>) -> Result<DexFile, String> {
    if bytes.len() < 40 || !bytes.starts_with(b"dey\n") {
        return Err("Not a valid ODEX (dey) header.".into());
    }
    let dex_off = le32(bytes, 8)? as usize;
    let dex_len = le32(bytes, 12)? as usize;
    let end = dex_off
        .checked_add(dex_len)
        .filter(|&e| e <= bytes.len())
        .ok_or("ODEX embedded DEX bounds are out of range.")?;
    DexFile::parse(&bytes[dex_off..end], name, true)
}

pub fn parse_vdex(bytes: &[u8]) -> Result<(VdexContainerInfo, Vec<DexFile>), String> {
    if bytes.len() < 24 || !bytes.starts_with(b"vdex") {
        return Err("Not a valid VDEX header.".into());
    }
    let version = String::from_utf8_lossy(&bytes[4..7]).into_owned();
    // VDEX v006/v010 store number_of_dex_files at +8; v019/v021/v027 use a section table or header.
    let (dex_count_hint, verifier_deps_size) = if matches!(version.as_str(), "006" | "010") {
        (
            le32(bytes, 8).unwrap_or(0) as usize,
            le32(bytes, 16).unwrap_or(0) as usize,
        )
    } else {
        (le32(bytes, 8).unwrap_or(0) as usize, 0)
    };
    let dexes = extract_embedded_dexes(bytes, "vdex");
    if dexes.is_empty() {
        return Err("VDEX container has no extractable embedded DEX files.".into());
    }
    let info = VdexContainerInfo {
        version,
        dex_count: dex_count_hint.max(dexes.len()),
        verifier_deps_size,
    };
    Ok((info, dexes))
}

pub fn parse_oat(bytes: &[u8]) -> Result<(OatContainerInfo, Vec<DexFile>), String> {
    if !bytes.starts_with(b"\x7fELF") {
        return Err("OAT wrapper must be an ELF container.".into());
    }
    let src = zeus_core::ByteSource::from(std::sync::Arc::<[u8]>::from(bytes));
    let layout = zeus_formats::binary::parse(&src, None, None)?;
    let oatdata_va = layout
        .symbols
        .iter()
        .find(|s| s.name == "oatdata")
        .and_then(|s| s.address)
        .or_else(|| {
            layout
                .sections
                .iter()
                .find(|s| s.name == ".rodata")
                .map(|s| s.address)
        })
        .unwrap_or(0);
    let oatexec_va = layout
        .symbols
        .iter()
        .find(|s| s.name == "oatexec")
        .and_then(|s| s.address)
        .or_else(|| {
            layout
                .sections
                .iter()
                .find(|s| s.name == ".text")
                .map(|s| s.address)
        })
        .unwrap_or(0);

    let oat_off = bytes
        .windows(4)
        .position(|w| w == b"oat\n")
        .ok_or("ELF does not contain an ART OAT (`oat\\n`) header.")?;
    if oat_off + 24 > bytes.len() {
        return Err("Truncated ART OAT header.".into());
    }
    let oat_version = String::from_utf8_lossy(&bytes[oat_off + 4..oat_off + 7]).into_owned();
    let isa_id = le32(bytes, oat_off + 12).unwrap_or(0);
    let isa = match isa_id {
        1 => "arm",
        2 => "arm64",
        3 => "thumb2",
        4 => "x86",
        5 => "x86_64",
        6 => "mips",
        7 => "mips64",
        8 => "riscv64",
        _ => "unknown",
    }
    .to_owned();
    let dex_count = le32(bytes, oat_off + 20).unwrap_or(0) as usize;

    let mut dexes = extract_embedded_dexes(bytes, "oat");
    if dexes.is_empty() {
        return Err("ART OAT container contains no embedded DEX images.".into());
    }

    // Parse compact HoZ/ART method offset table if present or infer via `oat_method_*` symbols.
    let mut mappings = Vec::new();
    for (dex_idx, dex) in dexes.iter_mut().enumerate() {
        for cls in &mut dex.classes {
            for m in &mut cls.methods {
                let candidate_sym = format!(
                    "oat_{}_{}",
                    descriptor_to_java(&cls.descriptor).replace('.', "_"),
                    m.name
                );
                if let Some(sym) = layout.symbols.iter().find(|s| {
                    s.name == candidate_sym
                        || (s.name.contains(&m.name) && s.address.is_some_and(|a| a != 0))
                }) && let Some(va) = sym.address
                {
                    let rel = va.saturating_sub(oatdata_va);
                    m.oat_code_offset = Some(va);
                    mappings.push(OatMethodMapping {
                        dex_index: dex_idx,
                        class_desc: cls.descriptor.clone(),
                        method_name: m.name.clone(),
                        method_idx: m.method_idx,
                        native_offset: rel,
                    });
                }
            }
        }
    }
    // Also honor an optional `HOZ_OAT_MAP` table right after key-value store when present.
    if let Some(map_pos) = bytes.windows(8).position(|w| w == b"HOZ_OATM")
        && map_pos + 12 <= bytes.len()
    {
        let count = le32(bytes, map_pos + 8).unwrap_or(0) as usize;
        for i in 0..count.min(4096) {
            let off = map_pos + 12 + i * 16;
            if off + 16 > bytes.len() {
                break;
            }
            let dex_index = le32(bytes, off).unwrap_or(0) as usize;
            let method_idx = le32(bytes, off + 4).unwrap_or(0);
            let native_off = le32(bytes, off + 8).unwrap_or(0) as u64;
            let target_va = if oatexec_va != 0 && native_off < oatdata_va {
                oatexec_va.saturating_add(native_off)
            } else {
                oatdata_va.saturating_add(native_off)
            };
            if let Some(dex) = dexes.get_mut(dex_index) {
                for cls in &mut dex.classes {
                    for m in &mut cls.methods {
                        if m.method_idx == method_idx {
                            m.oat_code_offset = Some(target_va);
                            mappings.push(OatMethodMapping {
                                dex_index,
                                class_desc: cls.descriptor.clone(),
                                method_name: m.name.clone(),
                                method_idx,
                                native_offset: native_off,
                            });
                        }
                    }
                }
            }
        }
    }

    let info = OatContainerInfo {
        oat_version,
        isa,
        oatdata_va,
        oatexec_va,
        dex_count: dex_count.max(dexes.len()),
        method_mappings: mappings,
    };
    Ok((info, dexes))
}

fn extract_embedded_dexes(bytes: &[u8], kind_prefix: &str) -> Vec<DexFile> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 112 <= bytes.len() {
        let Some(rel) = bytes[pos..].windows(4).position(|w| w == b"dex\n") else {
            break;
        };
        let off = pos + rel;
        if off + 112 <= bytes.len()
            && matches!(
                &bytes[off + 4..off + 8],
                b"035\0" | b"036\0" | b"037\0" | b"038\0" | b"039\0" | b"040\0" | b"041\0"
            )
            && le32(bytes, off + 40).is_ok_and(|e| e == 0x1234_5678)
            && let Ok(sz) = le32(bytes, off + 32)
            && sz >= 112
            && off + (sz as usize) <= bytes.len()
        {
            let name = if out.is_empty() {
                format!("{kind_prefix}_classes.dex")
            } else {
                format!("{kind_prefix}_classes{}.dex", out.len() + 1)
            };
            if let Ok(parsed) = DexFile::parse(&bytes[off..off + sz as usize], name, false) {
                out.push(parsed);
                pos = off + sz as usize;
                continue;
            }
        }
        pos = off + 4;
    }
    out
}

fn parse_strings(dex: &[u8]) -> Result<Vec<String>, String> {
    let declared = (le32(dex, 56)? as usize).min(500_000);
    let start = le32(dex, 60)? as usize;
    if declared > 0 && start >= dex.len() {
        return Err("DEX string_ids table out of bounds.".into());
    }
    let count = declared.min(dex.len().saturating_sub(start) / 4);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let data_off = le32(dex, start + i * 4)? as usize;
        if data_off >= dex.len() {
            out.push(String::new());
            continue;
        }
        let mut p = data_off;
        let _utf16_len = read_uleb128(dex, &mut p).unwrap_or(0);
        out.push(read_mutf8(dex, p));
    }
    Ok(out)
}

fn parse_types(dex: &[u8], strings: &[String]) -> Result<Vec<String>, String> {
    let declared = (le32(dex, 64)? as usize).min(200_000);
    let start = le32(dex, 68)? as usize;
    if declared > 0 && start >= dex.len() {
        return Err("DEX type_ids table out of bounds.".into());
    }
    let count = declared.min(dex.len().saturating_sub(start) / 4);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let str_idx = le32(dex, start + i * 4)? as usize;
        out.push(strings.get(str_idx).cloned().unwrap_or_default());
    }
    Ok(out)
}

fn parse_protos(dex: &[u8], strings: &[String], types: &[String]) -> Result<Vec<DexProto>, String> {
    let declared = (le32(dex, 72)? as usize).min(200_000);
    let start = le32(dex, 76)? as usize;
    if declared > 0 && start >= dex.len() {
        return Err("DEX proto_ids table out of bounds.".into());
    }
    let count = declared.min(dex.len().saturating_sub(start) / 12);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = start + i * 12;
        let shorty_idx = le32(dex, off)? as usize;
        let ret_idx = le32(dex, off + 4)? as usize;
        let params_off = le32(dex, off + 8)? as usize;
        let params = if params_off != 0 && params_off + 4 <= dex.len() {
            let max_p = dex.len().saturating_sub(params_off + 4) / 2;
            let pcount = (le32(dex, params_off).unwrap_or(0) as usize)
                .min(255)
                .min(max_p);
            let mut list = Vec::with_capacity(pcount);
            for j in 0..pcount {
                if let Ok(tidx) = le16(dex, params_off + 4 + j * 2) {
                    list.push(types.get(usize::from(tidx)).cloned().unwrap_or_default());
                }
            }
            list
        } else {
            Vec::new()
        };
        out.push(DexProto {
            shorty: strings.get(shorty_idx).cloned().unwrap_or_default(),
            return_type: types.get(ret_idx).cloned().unwrap_or_else(|| "V".into()),
            params,
        });
    }
    Ok(out)
}

fn parse_field_ids(
    dex: &[u8],
    strings: &[String],
    types: &[String],
) -> Result<Vec<DexFieldId>, String> {
    let declared = (le32(dex, 80)? as usize).min(300_000);
    let start = le32(dex, 84)? as usize;
    if declared > 0 && start >= dex.len() {
        return Err("DEX field_ids table out of bounds.".into());
    }
    let count = declared.min(dex.len().saturating_sub(start) / 8);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = start + i * 8;
        let cls_idx = usize::from(le16(dex, off)?);
        let ty_idx = usize::from(le16(dex, off + 2)?);
        let name_idx = le32(dex, off + 4)? as usize;
        out.push(DexFieldId {
            class_desc: types.get(cls_idx).cloned().unwrap_or_default(),
            type_desc: types.get(ty_idx).cloned().unwrap_or_default(),
            name: strings.get(name_idx).cloned().unwrap_or_default(),
        });
    }
    Ok(out)
}

fn parse_method_ids(
    dex: &[u8],
    strings: &[String],
    types: &[String],
) -> Result<Vec<DexMethodId>, String> {
    let declared = (le32(dex, 88)? as usize).min(300_000);
    let start = le32(dex, 92)? as usize;
    if declared > 0 && start >= dex.len() {
        return Err("DEX method_ids table out of bounds.".into());
    }
    let count = declared.min(dex.len().saturating_sub(start) / 8);
    let mut out = Vec::with_capacity(count);
    for i in 0..count {
        let off = start + i * 8;
        let cls_idx = usize::from(le16(dex, off)?);
        let proto_idx = usize::from(le16(dex, off + 2)?);
        let name_idx = le32(dex, off + 4)? as usize;
        out.push(DexMethodId {
            class_desc: types.get(cls_idx).cloned().unwrap_or_default(),
            proto_idx,
            name: strings.get(name_idx).cloned().unwrap_or_default(),
        });
    }
    Ok(out)
}

fn parse_map_call_sites(
    dex: &[u8],
    methods: &[DexMethodId],
) -> Result<(Vec<DexCallSite>, Vec<DexMethodHandle>), String> {
    let map_off = le32(dex, 52)? as usize;
    if map_off == 0 || map_off + 4 > dex.len() {
        return Ok((Vec::new(), Vec::new()));
    }
    let size = (le32(dex, map_off)? as usize).min(64);
    let mut call_sites = Vec::new();
    let mut handles = Vec::new();
    for i in 0..size {
        let item_off = map_off + 4 + i * 12;
        if item_off + 12 > dex.len() {
            break;
        }
        let item_type = le16(dex, item_off).unwrap_or(0);
        let count = (le32(dex, item_off + 4).unwrap_or(0) as usize).min(10_000);
        let off = le32(dex, item_off + 8).unwrap_or(0) as usize;
        if item_type == 0x0008 {
            // TYPE_METHOD_HANDLE_ITEM
            for j in 0..count {
                let h_off = off + j * 8;
                if h_off + 8 > dex.len() {
                    break;
                }
                handles.push(DexMethodHandle {
                    kind: le16(dex, h_off).unwrap_or(0),
                    field_or_method_idx: le16(dex, h_off + 4).unwrap_or(0),
                });
            }
        } else if item_type == 0x0007 {
            // TYPE_CALL_SITE_ID_ITEM
            for j in 0..count {
                if let Ok(cs_off) = le32(dex, off + j * 4)
                    && (cs_off as usize) < dex.len()
                {
                    let mut p = cs_off as usize;
                    let vals = parse_encoded_array(dex, &mut p, &[], &[], methods);
                    let method_name = vals.get(1).and_then(|v| match v {
                        EncodedVal::String(s) => Some(s.clone()),
                        _ => None,
                    });
                    let method_type = vals.get(2).and_then(|v| match v {
                        EncodedVal::Text(t) => Some(t.clone()),
                        _ => None,
                    });
                    let mh_idx = vals.first().and_then(|v| match v {
                        EncodedVal::Index(idx) => Some(*idx),
                        _ => None,
                    });
                    call_sites.push(DexCallSite {
                        index: j,
                        method_handle_idx: mh_idx,
                        method_name,
                        method_type,
                        target_method_desc: None,
                    });
                }
            }
        }
    }
    for cs in &mut call_sites {
        if let Some(mh_idx) = cs.method_handle_idx
            && let Some(mh) = handles.get(mh_idx as usize)
            && let Some(m) = methods.get(usize::from(mh.field_or_method_idx))
        {
            cs.target_method_desc =
                Some(format!("{}.{}", descriptor_to_java(&m.class_desc), m.name));
        }
    }
    Ok((call_sites, handles))
}

#[allow(clippy::too_many_arguments)]
fn parse_class_defs(
    dex: &[u8],
    strings: &[String],
    types: &[String],
    protos: &[DexProto],
    fields: &[DexFieldId],
    methods: &[DexMethodId],
) -> Result<Vec<DexClass>, String> {
    let declared = (le32(dex, 96)? as usize).min(100_000);
    let start = le32(dex, 100)? as usize;
    if declared > 0 && start >= dex.len() {
        return Err("DEX class_defs table out of bounds.".into());
    }
    let count = declared.min(dex.len().saturating_sub(start) / 32);
    let mut out = Vec::with_capacity(count);

    for i in 0..count {
        let off = start + i * 32;
        if off + 32 > dex.len() {
            break;
        }
        let class_idx = le32(dex, off)? as usize;
        let access_flags = le32(dex, off + 4)?;
        let superclass_idx = le32(dex, off + 8)?;
        let interfaces_off = le32(dex, off + 12)? as usize;
        let source_file_idx = le32(dex, off + 16)?;
        let annotations_off = le32(dex, off + 20)? as usize;
        let class_data_off = le32(dex, off + 24)? as usize;
        let static_values_off = le32(dex, off + 28)? as usize;

        let descriptor = types.get(class_idx).cloned().unwrap_or_default();
        let java_name = descriptor_to_java(&descriptor);
        let superclass = if superclass_idx == 0xFFFF_FFFF {
            None
        } else {
            types
                .get(superclass_idx as usize)
                .map(|d| descriptor_to_java(d))
        };
        let mut interfaces = Vec::new();
        if interfaces_off != 0 && interfaces_off + 4 <= dex.len() {
            let icount = (le32(dex, interfaces_off).unwrap_or(0) as usize).min(128);
            for j in 0..icount {
                if let Ok(tidx) = le16(dex, interfaces_off + 4 + j * 2)
                    && let Some(d) = types.get(usize::from(tidx))
                {
                    interfaces.push(descriptor_to_java(d));
                }
            }
        }
        let source_file = if source_file_idx == 0xFFFF_FFFF {
            None
        } else {
            strings.get(source_file_idx as usize).cloned()
        };

        let annots = parse_annotations_directory(dex, annotations_off, strings, types, methods);
        let static_vals = if static_values_off != 0 && static_values_off < dex.len() {
            let mut p = static_values_off;
            parse_encoded_array(dex, &mut p, strings, types, methods)
        } else {
            Vec::new()
        };

        let mut enc_fields = Vec::new();
        let mut enc_methods = Vec::new();
        if class_data_off != 0 && class_data_off < dex.len() {
            let mut p = class_data_off;
            let static_count = (read_uleb128(dex, &mut p).unwrap_or(0) as usize).min(65_536);
            let inst_count = (read_uleb128(dex, &mut p).unwrap_or(0) as usize).min(65_536);
            let direct_count = (read_uleb128(dex, &mut p).unwrap_or(0) as usize).min(65_536);
            let virtual_count = (read_uleb128(dex, &mut p).unwrap_or(0) as usize).min(65_536);

            let mut f_idx = 0u32;
            for idx in 0..static_count {
                if p >= dex.len() {
                    break;
                }
                f_idx = f_idx.saturating_add(read_uleb128(dex, &mut p).unwrap_or(0));
                let f_flags = read_uleb128(dex, &mut p).unwrap_or(0);
                let fid = fields.get(f_idx as usize);
                enc_fields.push(DexEncodedField {
                    field_idx: f_idx,
                    name: fid
                        .map(|f| f.name.clone())
                        .unwrap_or_else(|| format!("f_{f_idx}")),
                    type_desc: fid
                        .map(|f| f.type_desc.clone())
                        .unwrap_or_else(|| "Ljava/lang/Object;".into()),
                    access_flags: f_flags,
                    static_value: static_vals.get(idx).map(EncodedVal::display),
                });
            }
            let mut f_idx = 0u32;
            for _ in 0..inst_count {
                if p >= dex.len() {
                    break;
                }
                f_idx = f_idx.saturating_add(read_uleb128(dex, &mut p).unwrap_or(0));
                let f_flags = read_uleb128(dex, &mut p).unwrap_or(0);
                let fid = fields.get(f_idx as usize);
                enc_fields.push(DexEncodedField {
                    field_idx: f_idx,
                    name: fid
                        .map(|f| f.name.clone())
                        .unwrap_or_else(|| format!("f_{f_idx}")),
                    type_desc: fid
                        .map(|f| f.type_desc.clone())
                        .unwrap_or_else(|| "Ljava/lang/Object;".into()),
                    access_flags: f_flags,
                    static_value: None,
                });
            }

            let mut parse_method_list = |count: usize, is_direct: bool| {
                let mut m_idx = 0u32;
                for _ in 0..count {
                    if p >= dex.len() {
                        break;
                    }
                    m_idx = m_idx.saturating_add(read_uleb128(dex, &mut p).unwrap_or(0));
                    let m_flags = read_uleb128(dex, &mut p).unwrap_or(0);
                    let code_off = read_uleb128(dex, &mut p).unwrap_or(0) as usize;
                    let mid = methods.get(m_idx as usize);
                    let proto = mid
                        .and_then(|m| protos.get(m.proto_idx))
                        .cloned()
                        .unwrap_or(DexProto {
                            shorty: "V".into(),
                            return_type: "V".into(),
                            params: Vec::new(),
                        });
                    let code = if code_off != 0 {
                        parse_code_item(dex, code_off, strings, types)
                    } else {
                        None
                    };
                    enc_methods.push(DexEncodedMethod {
                        method_idx: m_idx,
                        name: mid
                            .map(|m| m.name.clone())
                            .unwrap_or_else(|| format!("m_{m_idx}")),
                        proto,
                        access_flags: m_flags,
                        is_direct,
                        signature_annotation: annots.method_signatures.get(&m_idx).cloned(),
                        code,
                        oat_code_offset: None,
                    });
                }
            };
            parse_method_list(direct_count, true);
            parse_method_list(virtual_count, false);
        }

        out.push(DexClass {
            descriptor,
            java_name,
            access_flags,
            superclass,
            interfaces,
            source_file,
            signature_annotation: annots.class_signature,
            enclosing_class: annots.enclosing_class,
            kotlin_metadata: annots.kotlin_metadata,
            fields: enc_fields,
            methods: enc_methods,
        });
    }
    Ok(out)
}

#[derive(Default)]
struct ClassAnnotations {
    class_signature: Option<String>,
    enclosing_class: Option<String>,
    kotlin_metadata: Option<KotlinClassMetadata>,
    method_signatures: BTreeMap<u32, String>,
}

fn parse_annotations_directory(
    dex: &[u8],
    off: usize,
    strings: &[String],
    types: &[String],
    methods: &[DexMethodId],
) -> ClassAnnotations {
    let mut out = ClassAnnotations::default();
    if off == 0 || off + 16 > dex.len() {
        return out;
    }
    let class_ann_off = le32(dex, off).unwrap_or(0) as usize;
    let fields_size = le32(dex, off + 4).unwrap_or(0) as usize;
    let methods_size = le32(dex, off + 8).unwrap_or(0) as usize;

    if class_ann_off != 0 {
        for ann in parse_annotation_set(dex, class_ann_off, strings, types, methods) {
            match ann.type_desc.as_str() {
                "Ldalvik/annotation/Signature;" => {
                    out.class_signature = ann.elements.get("value").map(|v| v.display_joined());
                }
                "Ldalvik/annotation/EnclosingClass;" => {
                    out.enclosing_class = ann.elements.get("value").map(|v| v.display());
                }
                "Lkotlin/Metadata;" => {
                    let k = ann
                        .elements
                        .get("k")
                        .and_then(EncodedVal::as_i32)
                        .unwrap_or(1);
                    let mv = ann
                        .elements
                        .get("mv")
                        .map(EncodedVal::as_i32_vec)
                        .unwrap_or_default();
                    let d1 = ann
                        .elements
                        .get("d1")
                        .map(EncodedVal::as_str_vec)
                        .unwrap_or_default();
                    let d2 = ann
                        .elements
                        .get("d2")
                        .map(EncodedVal::as_str_vec)
                        .unwrap_or_default();
                    out.kotlin_metadata = Some(decode_kotlin_metadata(k, mv, &d1, &d2));
                }
                _ => {}
            }
        }
    }

    let Some(methods_base) = off
        .checked_add(16)
        .and_then(|b| fields_size.checked_mul(8).and_then(|fs| b.checked_add(fs)))
    else {
        return out;
    };
    for i in 0..methods_size.min(4096) {
        let Some(m_off) = i.checked_mul(8).and_then(|d| methods_base.checked_add(d)) else {
            break;
        };
        if m_off + 8 > dex.len() {
            break;
        }
        let m_idx = le32(dex, m_off).unwrap_or(0);
        let ann_set_off = le32(dex, m_off + 4).unwrap_or(0) as usize;
        for ann in parse_annotation_set(dex, ann_set_off, strings, types, methods) {
            if ann.type_desc == "Ldalvik/annotation/Signature;"
                && let Some(val) = ann.elements.get("value")
            {
                out.method_signatures.insert(m_idx, val.display_joined());
            }
        }
    }
    out
}

struct DecodedAnnotation {
    type_desc: String,
    elements: BTreeMap<String, EncodedVal>,
}

fn parse_annotation_set(
    dex: &[u8],
    set_off: usize,
    strings: &[String],
    types: &[String],
    methods: &[DexMethodId],
) -> Vec<DecodedAnnotation> {
    let mut out = Vec::new();
    if set_off == 0 || set_off + 4 > dex.len() {
        return out;
    }
    let size = (le32(dex, set_off).unwrap_or(0) as usize).min(64);
    for i in 0..size {
        let item_off = le32(dex, set_off + 4 + i * 4).unwrap_or(0) as usize;
        if item_off == 0 || item_off + 2 >= dex.len() {
            continue;
        }
        let mut p = item_off + 1; // skip visibility
        let type_idx = read_uleb128(dex, &mut p).unwrap_or(0) as usize;
        let elem_count = (read_uleb128(dex, &mut p).unwrap_or(0) as usize).min(64);
        let type_desc = types.get(type_idx).cloned().unwrap_or_default();
        let mut elements = BTreeMap::new();
        for _ in 0..elem_count {
            let name_idx = read_uleb128(dex, &mut p).unwrap_or(0) as usize;
            let name = strings.get(name_idx).cloned().unwrap_or_default();
            let val = parse_encoded_value(dex, &mut p, strings, types, methods);
            elements.insert(name, val);
        }
        out.push(DecodedAnnotation {
            type_desc,
            elements,
        });
    }
    out
}

#[derive(Clone)]
enum EncodedVal {
    Int(i64),
    String(String),
    Text(String),
    Index(u32),
    Array(Vec<EncodedVal>),
    Other(String),
}

impl EncodedVal {
    fn display(&self) -> String {
        match self {
            Self::Int(v) => v.to_string(),
            Self::String(s) => format!("{s:?}"),
            Self::Text(t) | Self::Other(t) => t.clone(),
            Self::Index(i) => i.to_string(),
            Self::Array(items) => {
                let inner: Vec<String> = items.iter().map(Self::display).collect();
                format!("[{}]", inner.join(", "))
            }
        }
    }

    fn display_joined(&self) -> String {
        match self {
            Self::Array(items) => items
                .iter()
                .map(|i| match i {
                    Self::String(s) | Self::Text(s) => s.as_str(),
                    _ => "",
                })
                .collect::<String>(),
            Self::String(s) | Self::Text(s) => s.clone(),
            other => other.display(),
        }
    }

    fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Int(v) => Some(*v as i32),
            _ => None,
        }
    }

    fn as_i32_vec(&self) -> Vec<i32> {
        match self {
            Self::Array(items) => items.iter().filter_map(Self::as_i32).collect(),
            _ => Vec::new(),
        }
    }

    fn as_str_vec(&self) -> Vec<String> {
        match self {
            Self::Array(items) => items
                .iter()
                .filter_map(|v| match v {
                    Self::String(s) | Self::Text(s) => Some(s.clone()),
                    _ => None,
                })
                .collect(),
            _ => Vec::new(),
        }
    }
}

fn parse_encoded_array(
    dex: &[u8],
    p: &mut usize,
    strings: &[String],
    types: &[String],
    methods: &[DexMethodId],
) -> Vec<EncodedVal> {
    parse_encoded_array_depth(dex, p, strings, types, methods, 0)
}

fn parse_encoded_array_depth(
    dex: &[u8],
    p: &mut usize,
    strings: &[String],
    types: &[String],
    methods: &[DexMethodId],
    depth: usize,
) -> Vec<EncodedVal> {
    if depth >= 16 || *p >= dex.len() {
        return Vec::new();
    }
    let count = (read_uleb128(dex, p).unwrap_or(0) as usize)
        .min(dex.len().saturating_sub(*p))
        .min(4096);
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        if *p >= dex.len() {
            break;
        }
        out.push(parse_encoded_value_depth(
            dex,
            p,
            strings,
            types,
            methods,
            depth + 1,
        ));
    }
    out
}

fn parse_encoded_value(
    dex: &[u8],
    p: &mut usize,
    strings: &[String],
    types: &[String],
    methods: &[DexMethodId],
) -> EncodedVal {
    parse_encoded_value_depth(dex, p, strings, types, methods, 0)
}

fn parse_encoded_value_depth(
    dex: &[u8],
    p: &mut usize,
    strings: &[String],
    types: &[String],
    methods: &[DexMethodId],
    depth: usize,
) -> EncodedVal {
    if depth >= 16 {
        return EncodedVal::Other("?".into());
    }
    let Some(&header) = dex.get(*p) else {
        return EncodedVal::Other("?".into());
    };
    *p += 1;
    let value_type = header & 0x1F;
    let value_arg = usize::from(header >> 5);
    let read_sized_uint = |p: &mut usize, nbytes: usize| -> u64 {
        let mut v = 0u64;
        for i in 0..nbytes.min(8) {
            let b = dex.get(*p).copied().unwrap_or(0);
            *p += 1;
            v |= u64::from(b) << (i * 8);
        }
        v
    };
    let read_sized_sint = |p: &mut usize, nbytes: usize| -> i64 {
        let raw = read_sized_uint(p, nbytes);
        let shift = 64usize.saturating_sub(nbytes * 8);
        ((raw << shift) as i64) >> shift
    };
    match value_type {
        0x00 => EncodedVal::Int(read_sized_sint(p, 1)),
        0x02 | 0x04 | 0x06 => EncodedVal::Int(read_sized_sint(p, value_arg + 1)),
        0x03 => EncodedVal::Int(read_sized_uint(p, value_arg + 1) as i64),
        0x10 => {
            let bits =
                read_sized_uint(p, value_arg + 1) << (32usize.saturating_sub((value_arg + 1) * 8));
            EncodedVal::Text(format!("{}", f32::from_bits(bits as u32)))
        }
        0x11 => {
            let bits =
                read_sized_uint(p, value_arg + 1) << (64usize.saturating_sub((value_arg + 1) * 8));
            EncodedVal::Text(format!("{}", f64::from_bits(bits)))
        }
        0x15 | 0x16 => {
            let idx = read_sized_uint(p, value_arg + 1) as u32;
            EncodedVal::Index(idx)
        }
        0x17 => {
            let idx = read_sized_uint(p, value_arg + 1) as usize;
            EncodedVal::String(strings.get(idx).cloned().unwrap_or_default())
        }
        0x18 => {
            let idx = read_sized_uint(p, value_arg + 1) as usize;
            EncodedVal::Text(
                types
                    .get(idx)
                    .map(|t| descriptor_to_java(t))
                    .unwrap_or_default(),
            )
        }
        0x1A => {
            let idx = read_sized_uint(p, value_arg + 1) as usize;
            EncodedVal::Text(
                methods
                    .get(idx)
                    .map(|m| format!("{}.{}", descriptor_to_java(&m.class_desc), m.name))
                    .unwrap_or_default(),
            )
        }
        0x1C => EncodedVal::Array(parse_encoded_array_depth(
            dex,
            p,
            strings,
            types,
            methods,
            depth + 1,
        )),
        0x1D => {
            let _type_idx = read_uleb128(dex, p).unwrap_or(0);
            let sz = (read_uleb128(dex, p).unwrap_or(0) as usize)
                .min(dex.len().saturating_sub(*p))
                .min(64);
            for _ in 0..sz {
                if *p >= dex.len() {
                    break;
                }
                let _name = read_uleb128(dex, p);
                let _ = parse_encoded_value_depth(dex, p, strings, types, methods, depth + 1);
            }
            EncodedVal::Other("annotation".into())
        }
        0x1E => EncodedVal::Text("null".into()),
        0x1F => EncodedVal::Text(if value_arg != 0 { "true" } else { "false" }.into()),
        _ => {
            let _ = read_sized_uint(p, value_arg + 1);
            EncodedVal::Other(format!("type_0x{value_type:02X}"))
        }
    }
}

fn parse_code_item(
    dex: &[u8],
    off: usize,
    strings: &[String],
    types: &[String],
) -> Option<DexCodeItem> {
    if off + 16 > dex.len() {
        return None;
    }
    let registers_size = le16(dex, off).ok()?;
    let ins_size = le16(dex, off + 2).ok()?;
    let outs_size = le16(dex, off + 4).ok()?;
    let tries_size = (le16(dex, off + 6).ok()? as usize).min(4096);
    let debug_info_off = le32(dex, off + 8).ok()? as usize;
    let insns_start = off + 16;
    let max_insns = dex.len().saturating_sub(insns_start) / 2;
    let insns_size = (le32(dex, off + 12).ok()? as usize)
        .min(max_insns)
        .min(262_144);
    let insns_end = insns_start.checked_add(insns_size * 2)?;
    if insns_end > dex.len() {
        return None;
    }
    let mut insns = Vec::with_capacity(insns_size);
    for i in 0..insns_size {
        insns.push(le16(dex, insns_start + i * 2).ok()?);
    }
    let mut tries = Vec::new();
    if tries_size > 0 {
        let mut tries_start = insns_end;
        if insns_size % 2 == 1 {
            tries_start += 2;
        }
        let handlers_base = tries_start.saturating_add(tries_size.saturating_mul(8));
        for i in 0..tries_size {
            let Some(t_off) = i.checked_mul(8).and_then(|d| tries_start.checked_add(d)) else {
                break;
            };
            if t_off + 8 > dex.len() {
                break;
            }
            let start_addr = le32(dex, t_off).ok()?;
            let insn_count = le16(dex, t_off + 4).ok()?;
            if (start_addr as usize) >= insns.len() {
                continue;
            }
            let max_span = (insns.len() as u32).saturating_sub(start_addr);
            let clamped_count = u32::from(insn_count).min(max_span).min(u32::from(u16::MAX)) as u16;
            if clamped_count == 0 {
                continue;
            }
            let try_end = start_addr.saturating_add(u32::from(clamped_count));
            let handler_off = le16(dex, t_off + 6).ok()? as usize;
            let mut p = handlers_base.saturating_add(handler_off);
            let mut typed_handlers = Vec::new();
            let mut catch_all_addr = None;
            if p < dex.len() {
                let sz = read_sleb128(dex, &mut p).unwrap_or(0);
                let abs_sz = sz.unsigned_abs().min(64);
                for _ in 0..abs_sz {
                    if p >= dex.len() {
                        break;
                    }
                    let t_idx = read_uleb128(dex, &mut p).unwrap_or(0) as usize;
                    let addr = read_uleb128(dex, &mut p).unwrap_or(u32::MAX);
                    if (addr as usize) < insns.len() && !(addr >= start_addr && addr < try_end) {
                        let ty_name = types.get(t_idx).map(|d| descriptor_to_java(d));
                        typed_handlers.push((ty_name, addr));
                    }
                }
                if sz <= 0
                    && p < dex.len()
                    && let Some(addr) = read_uleb128(dex, &mut p)
                    && (addr as usize) < insns.len()
                    && !(addr >= start_addr && addr < try_end)
                {
                    catch_all_addr = Some(addr);
                }
            }
            if !typed_handlers.is_empty() || catch_all_addr.is_some() {
                tries.push(DexTryItem {
                    start_addr,
                    insn_count: clamped_count,
                    handlers: typed_handlers,
                    catch_all_addr,
                });
            }
        }
    }
    let debug = if debug_info_off != 0 && debug_info_off < dex.len() {
        parse_debug_info(
            dex,
            debug_info_off,
            registers_size,
            ins_size,
            strings,
            types,
        )
    } else {
        None
    };
    Some(DexCodeItem {
        registers_size,
        ins_size,
        outs_size,
        insns,
        tries,
        debug,
    })
}

fn parse_debug_info(
    dex: &[u8],
    off: usize,
    registers_size: u16,
    ins_size: u16,
    strings: &[String],
    types: &[String],
) -> Option<DexDebugInfo> {
    let mut p = off;
    let line_start = read_uleb128(dex, &mut p)?;
    let param_count = (read_uleb128(dex, &mut p)? as usize).min(64);
    let mut param_names = Vec::with_capacity(param_count);
    for _ in 0..param_count {
        let idx = read_uleb128p1(dex, &mut p);
        param_names.push(idx.and_then(|i| strings.get(i as usize).cloned()));
    }
    let mut info = DexDebugInfo {
        line_start,
        param_names: param_names.clone(),
        line_table: BTreeMap::new(),
        locals: Vec::new(),
    };
    let first_param_reg = registers_size.saturating_sub(ins_size);
    let mut active: BTreeMap<u16, DexLocalVar> = BTreeMap::new();
    for (idx, pname) in param_names.iter().enumerate() {
        if let Some(name) = pname {
            let reg = first_param_reg + idx as u16;
            active.insert(
                reg,
                DexLocalVar {
                    reg,
                    start_pc: 0,
                    end_pc: u32::MAX,
                    name: name.clone(),
                    type_desc: None,
                },
            );
        }
    }
    let mut pc = 0u32;
    let mut line = line_start;
    for _ in 0..8192 {
        let Some(&op) = dex.get(p) else {
            break;
        };
        p += 1;
        match op {
            0x00 => break,
            0x01 => pc = pc.saturating_add(read_uleb128(dex, &mut p).unwrap_or(0)),
            0x02 => {
                let d = read_sleb128(dex, &mut p).unwrap_or(0);
                line = line.wrapping_add_signed(d);
            }
            0x03 | 0x04 => {
                let reg = read_uleb128(dex, &mut p).unwrap_or(0) as u16;
                let name =
                    read_uleb128p1(dex, &mut p).and_then(|i| strings.get(i as usize).cloned());
                let ty = read_uleb128p1(dex, &mut p).and_then(|i| types.get(i as usize).cloned());
                if op == 0x04 {
                    let _sig = read_uleb128p1(dex, &mut p);
                }
                if let Some(prev) = active.remove(&reg) {
                    info.locals.push(DexLocalVar { end_pc: pc, ..prev });
                }
                if let Some(name) = name {
                    active.insert(
                        reg,
                        DexLocalVar {
                            reg,
                            start_pc: pc,
                            end_pc: u32::MAX,
                            name,
                            type_desc: ty,
                        },
                    );
                }
            }
            0x05 => {
                let reg = read_uleb128(dex, &mut p).unwrap_or(0) as u16;
                if let Some(prev) = active.remove(&reg) {
                    info.locals.push(DexLocalVar { end_pc: pc, ..prev });
                }
            }
            0x06 => {
                let _reg = read_uleb128(dex, &mut p);
            }
            0x07 | 0x08 => {}
            0x09 => {
                let _file = read_uleb128p1(dex, &mut p);
            }
            0x0A..=0xFF => {
                let adj = u32::from(op - 0x0A);
                pc = pc.saturating_add(adj / 15);
                line = line.wrapping_add_signed((adj % 15) as i32 - 4);
                info.line_table.insert(pc, line);
            }
        }
    }
    info.locals.extend(active.into_values());
    Some(info)
}

fn read_mutf8(buf: &[u8], mut off: usize) -> String {
    let mut out = String::new();
    while out.len() < 65_536
        && let Some(&b) = buf.get(off)
    {
        if b == 0 {
            break;
        }
        if b < 0x80 {
            out.push(b as char);
            off += 1;
        } else if (b & 0xE0) == 0xC0 {
            let b2 = buf.get(off + 1).copied().unwrap_or(0);
            let ch = ((u32::from(b & 0x1F)) << 6) | u32::from(b2 & 0x3F);
            out.push(char::from_u32(ch).unwrap_or('\u{FFFD}'));
            off += 2;
        } else if (b & 0xF0) == 0xE0 {
            let b2 = buf.get(off + 1).copied().unwrap_or(0);
            let b3 = buf.get(off + 2).copied().unwrap_or(0);
            let ch = ((u32::from(b & 0x0F)) << 12)
                | ((u32::from(b2 & 0x3F)) << 6)
                | u32::from(b3 & 0x3F);
            out.push(char::from_u32(ch).unwrap_or('\u{FFFD}'));
            off += 3;
        } else {
            out.push('\u{FFFD}');
            off += 1;
        }
    }
    out
}

fn read_uleb128(buf: &[u8], pos: &mut usize) -> Option<u32> {
    let mut res = 0u32;
    for i in 0..5 {
        let &b = buf.get(*pos)?;
        *pos += 1;
        res |= u32::from(b & 0x7F) << (i * 7);
        if (b & 0x80) == 0 {
            return Some(res);
        }
    }
    None
}

fn read_uleb128p1(buf: &[u8], pos: &mut usize) -> Option<u32> {
    read_uleb128(buf, pos)?.checked_sub(1)
}

fn read_sleb128(buf: &[u8], pos: &mut usize) -> Option<i32> {
    let mut res = 0i32;
    let mut shift = 0u32;
    for _ in 0..5 {
        let &b = buf.get(*pos)?;
        *pos += 1;
        res |= i32::from(b & 0x7F) << shift;
        shift += 7;
        if (b & 0x80) == 0 {
            if shift < 32 && (b & 0x40) != 0 {
                res |= !0i32 << shift;
            }
            return Some(res);
        }
    }
    None
}

fn le16(buf: &[u8], off: usize) -> Result<u16, String> {
    let raw: [u8; 2] = buf
        .get(off..off.checked_add(2).ok_or("offset overflow")?)
        .ok_or("truncated DEX u16")?
        .try_into()
        .map_err(|_| "truncated DEX u16")?;
    Ok(u16::from_le_bytes(raw))
}

fn le32(buf: &[u8], off: usize) -> Result<u32, String> {
    let raw: [u8; 4] = buf
        .get(off..off.checked_add(4).ok_or("offset overflow")?)
        .ok_or("truncated DEX u32")?
        .try_into()
        .map_err(|_| "truncated DEX u32")?;
    Ok(u32::from_le_bytes(raw))
}
