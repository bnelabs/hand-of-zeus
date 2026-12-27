//! Full ECMA-335 PE/CLI header, `#~`/`#-` metadata tables, method bodies, EH clauses, and P/Invoke parser.

use crate::sig::{
    CilType, MethodSig, decode_cil_type, decode_compressed_uint, decode_field_sig,
    decode_local_var_sig, decode_method_sig,
};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::ops::Range;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EhClause {
    pub flags: u32,
    pub try_offset: u32,
    pub try_length: u32,
    pub handler_offset: u32,
    pub handler_length: u32,
    pub class_token: u32,
    pub filter_offset: u32,
}

impl EhClause {
    pub fn kind_label(&self) -> &'static str {
        match self.flags {
            0x0000 => "catch",
            0x0001 => "filter",
            0x0002 => "finally",
            0x0004 => "fault",
            _ => "catch",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CilMethodBody {
    pub max_stack: u16,
    pub local_var_sig_token: u32,
    pub local_types: Vec<CilType>,
    pub init_locals: bool,
    pub code: Vec<u8>,
    pub eh_clauses: Vec<EhClause>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotNetField {
    pub token: u32,
    pub name: String,
    pub flags: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub field_type: Option<CilType>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub offset: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub constant: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotNetParam {
    pub sequence: u16,
    pub flags: u16,
    pub name: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PInvokeInfo {
    pub method_token: u32,
    pub mapping_flags: u16,
    pub module_name: String,
    pub entry_point: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotNetMethod {
    pub token: u32,
    pub rva: u32,
    pub impl_flags: u16,
    pub flags: u16,
    pub name: String,
    pub signature: MethodSig,
    pub params: Vec<DotNetParam>,
    pub generic_params: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pinvoke: Option<PInvokeInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_machine_type: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub state_machine_kind: Option<String>,
    #[serde(default)]
    pub is_compiler_generated: bool,
    #[serde(default)]
    pub is_extension: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub body: Option<CilMethodBody>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotNetProperty {
    pub name: String,
    pub flags: u16,
    pub getter_token: Option<u32>,
    pub setter_token: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotNetEvent {
    pub name: String,
    pub flags: u16,
    pub add_token: Option<u32>,
    pub remove_token: Option<u32>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DotNetTypeDef {
    pub token: u32,
    pub flags: u32,
    pub namespace: String,
    pub name: String,
    pub full_name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extends: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub interfaces: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_token: Option<u32>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub generic_params: Vec<String>,
    #[serde(default)]
    pub is_compiler_generated: bool,
    #[serde(default)]
    pub is_record: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub record_declaration: Option<String>,
    pub fields: Vec<DotNetField>,
    pub methods: Vec<DotNetMethod>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub properties: Vec<DotNetProperty>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub events: Vec<DotNetEvent>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CliAssemblyInfo {
    pub assembly_name: String,
    pub runtime_version: String,
    pub is_pe64: bool,
    pub image_base: u64,
    pub entry_point_token: u32,
    pub cli_flags: u32,
    pub managed_native_rva: u32,
    pub managed_native_size: u32,
    pub type_refs: BTreeMap<u32, String>,
    pub member_refs: BTreeMap<u32, (String, String, Option<MethodSig>)>,
    pub type_specs: BTreeMap<u32, String>,
    pub method_specs: BTreeMap<u32, (String, String, u32)>,
    pub user_strings: BTreeMap<u32, String>,
    pub types: Vec<DotNetTypeDef>,
}

pub fn is_dotnet_pe(bytes: &[u8]) -> bool {
    parse_pe_cli_offsets(bytes).is_some()
}

pub(crate) struct PeSectionMap {
    pub is_pe64: bool,
    pub machine: u16,
    pub image_base: u64,
    pub header_size: u32,
    pub sections: Vec<(u32, u32, u32)>, // (rva, raw_size, raw_ptr)
    pub cli_rva: u32,
}

impl PeSectionMap {
    pub fn rva_to_offset(&self, rva: u32) -> Option<usize> {
        if rva != 0 && rva < self.header_size {
            return Some(rva as usize);
        }
        for &(sec_rva, raw_size, raw_ptr) in &self.sections {
            if let Some(delta) = rva.checked_sub(sec_rva)
                && delta < raw_size
            {
                return (raw_ptr as usize).checked_add(delta as usize);
            }
        }
        None
    }
}

pub(crate) fn parse_pe_cli_offsets(bytes: &[u8]) -> Option<PeSectionMap> {
    if bytes.len() < 0x80 || !bytes.starts_with(b"MZ") {
        return None;
    }
    let pe = le32(bytes, 0x3C)? as usize;
    if bytes.get(pe..pe + 4) != Some(b"PE\0\0") {
        return None;
    }
    let machine = le16(bytes, pe + 4)?;
    let nsec = usize::from(le16(bytes, pe + 6)?);
    let opt_sz = usize::from(le16(bytes, pe + 20)?);
    let opt = pe + 24;
    let magic = le16(bytes, opt)?;
    let (is_pe64, dir_off, image_base) = match magic {
        0x010B => (false, 96usize, u64::from(le32(bytes, opt + 28)?)),
        0x020B => (true, 112usize, le64(bytes, opt + 24)?),
        _ => return None,
    };
    let num_dirs = le32(bytes, opt + dir_off - 4)?;
    if num_dirs <= 14 {
        return None;
    }
    let cli_rva = le32(bytes, opt + dir_off + 14 * 8)?;
    let cli_size = le32(bytes, opt + dir_off + 14 * 8 + 4)?;
    if cli_rva == 0 || cli_size < 72 {
        return None;
    }
    let header_size = le32(bytes, opt + 60)?;
    let sec_base = opt + opt_sz;
    let mut sections = Vec::with_capacity(nsec.min(96));
    for i in 0..nsec.min(96) {
        let off = sec_base + i * 40;
        if off + 40 > bytes.len() {
            break;
        }
        let rva = le32(bytes, off + 12)?;
        let raw_sz = le32(bytes, off + 16)?;
        let raw_ptr = le32(bytes, off + 20)?;
        sections.push((rva, raw_sz, raw_ptr));
    }
    Some(PeSectionMap {
        is_pe64,
        machine,
        image_base,
        header_size,
        sections,
        cli_rva,
    })
}

pub fn parse_cli_assembly(bytes: &[u8]) -> Result<CliAssemblyInfo, String> {
    let pe = parse_pe_cli_offsets(bytes).ok_or("Not a valid .NET PE/CLI assembly.")?;
    let cli_off = pe
        .rva_to_offset(pe.cli_rva)
        .ok_or("Invalid COR20 header RVA.")?;
    if cli_off + 72 > bytes.len() {
        return Err("Truncated IMAGE_COR20_HEADER.".into());
    }
    let meta_rva = le32(bytes, cli_off + 8).ok_or("Missing CLI metadata RVA.")?;
    let meta_size = le32(bytes, cli_off + 12).ok_or("Missing CLI metadata size.")? as usize;
    let cli_flags = le32(bytes, cli_off + 16).unwrap_or(0);
    let entry_point_token = le32(bytes, cli_off + 20).unwrap_or(0);
    let managed_native_rva = le32(bytes, cli_off + 64).unwrap_or(0);
    let managed_native_size = le32(bytes, cli_off + 68).unwrap_or(0);

    let meta_off = pe
        .rva_to_offset(meta_rva)
        .ok_or("Invalid CLI metadata RVA.")?;
    let meta_end = meta_off
        .checked_add(meta_size)
        .filter(|&e| e <= bytes.len())
        .ok_or("CLI metadata exceeds PE bounds.")?;
    let meta = &bytes[meta_off..meta_end];
    if !meta.starts_with(b"BSJB") {
        return Err("CLI metadata root missing BSJB signature.".into());
    }
    let ver_len = le32(meta, 12).ok_or("Truncated BSJB header.")? as usize;
    let runtime_version = read_nul_utf8(meta, 16, ver_len.min(256));
    let stream_hdr = 16usize.checked_add(ver_len).ok_or("BSJB overflow.")?;
    let stream_count = usize::from(le16(meta, stream_hdr + 2).ok_or("Missing stream count.")?);
    let mut cursor = stream_hdr + 4;
    let mut strings_heap: &[u8] = &[];
    let mut us_heap: &[u8] = &[];
    let mut blob_heap: &[u8] = &[];
    let mut tables_stream: &[u8] = &[];
    for _ in 0..stream_count.min(32) {
        let s_off = le32(meta, cursor).ok_or("Truncated stream header.")? as usize;
        let s_len = le32(meta, cursor + 4).ok_or("Truncated stream length.")? as usize;
        let s_name = read_nul_utf8(meta, cursor + 8, 32);
        cursor += 8 + (s_name.len() + 1).next_multiple_of(4);
        let s_end = s_off
            .checked_add(s_len)
            .filter(|&e| e <= meta.len())
            .ok_or("Stream out of bounds.")?;
        let slice = &meta[s_off..s_end];
        match s_name.as_str() {
            "#Strings" => strings_heap = slice,
            "#US" => us_heap = slice,
            "#Blob" => blob_heap = slice,
            "#~" | "#-" => tables_stream = slice,
            _ => {}
        }
    }
    if tables_stream.len() < 24 {
        return Err("Missing #~ / #- CLI tables stream.".into());
    }
    let heap_sizes = tables_stream[6];
    let valid = le64(tables_stream, 8).ok_or("Invalid #~ Valid mask.")?;
    let mut tpos = 24usize;
    let mut row_counts = [0usize; 64];
    for (tid, count) in row_counts.iter_mut().enumerate() {
        if (valid & (1u64 << tid)) != 0 {
            *count = le32(tables_stream, tpos).ok_or("Truncated row count.")? as usize;
            tpos += 4;
        }
    }
    if (heap_sizes & 0x40) != 0 {
        tpos += 4; // ExtraData in #-
    }

    let str_w = if (heap_sizes & 0x01) != 0 { 4 } else { 2 };
    let guid_w = if (heap_sizes & 0x02) != 0 { 4 } else { 2 };
    let blob_w = if (heap_sizes & 0x04) != 0 { 4 } else { 2 };
    let idx_w = |tid: usize| -> usize { if row_counts[tid] >= 65_536 { 4 } else { 2 } };
    let ptr_or_target = |ptr: usize, target: usize| -> usize {
        if (valid & (1u64 << ptr)) != 0 {
            ptr
        } else {
            target
        }
    };
    let coded_w = |bits: u32, tables: &[usize]| -> usize {
        let limit = 1usize << (16 - bits);
        if tables.iter().any(|&t| t < 64 && row_counts[t] >= limit) {
            4
        } else {
            2
        }
    };

    let resolution_scope_w = coded_w(2, &[0x00, 0x1A, 0x23, 0x01]);
    let typedef_or_ref_w = coded_w(2, &[0x02, 0x01, 0x1B]);
    let has_constant_w = coded_w(2, &[0x04, 0x08, 0x17]);
    let has_ca_w = coded_w(
        5,
        &[
            0x06, 0x04, 0x01, 0x02, 0x08, 0x09, 0x0A, 0x00, 0x0E, 0x17, 0x14, 0x11, 0x1A, 0x1B,
            0x20, 0x23, 0x26, 0x27, 0x28, 0x2A, 0x2C, 0x2B,
        ],
    );
    let has_fm_w = coded_w(1, &[0x04, 0x08]);
    let has_sec_w = coded_w(2, &[0x02, 0x06, 0x20]);
    let member_ref_parent_w = coded_w(3, &[0x02, 0x01, 0x1A, 0x06, 0x1B]);
    let has_sem_w = coded_w(1, &[0x14, 0x17]);
    let method_def_or_ref_w = coded_w(1, &[0x06, 0x0A]);
    let member_fwd_w = coded_w(1, &[0x04, 0x06]);
    let impl_w = coded_w(2, &[0x26, 0x23, 0x27]);
    let ca_type_w = coded_w(3, &[0x06, 0x0A]);
    let type_or_method_w = coded_w(1, &[0x02, 0x06]);

    let field_list_w = idx_w(ptr_or_target(0x03, 0x04));
    let method_list_w = idx_w(ptr_or_target(0x05, 0x06));
    let param_list_w = idx_w(ptr_or_target(0x07, 0x08));
    let event_list_w = idx_w(ptr_or_target(0x13, 0x14));
    let prop_list_w = idx_w(ptr_or_target(0x16, 0x17));

    let strides: [usize; 45] = [
        2 + str_w + 3 * guid_w,                                          // 0x00 Module
        resolution_scope_w + 2 * str_w,                                  // 0x01 TypeRef
        4 + 2 * str_w + typedef_or_ref_w + field_list_w + method_list_w, // 0x02 TypeDef
        idx_w(0x04),                                                     // 0x03 FieldPtr
        2 + str_w + blob_w,                                              // 0x04 Field
        idx_w(0x06),                                                     // 0x05 MethodPtr
        8 + str_w + blob_w + param_list_w,                               // 0x06 MethodDef
        idx_w(0x08),                                                     // 0x07 ParamPtr
        4 + str_w,                                                       // 0x08 Param
        idx_w(0x02) + typedef_or_ref_w,                                  // 0x09 InterfaceImpl
        member_ref_parent_w + str_w + blob_w,                            // 0x0A MemberRef
        2 + has_constant_w + blob_w,                                     // 0x0B Constant
        has_ca_w + ca_type_w + blob_w,                                   // 0x0C CustomAttribute
        has_fm_w + blob_w,                                               // 0x0D FieldMarshal
        2 + has_sec_w + blob_w,                                          // 0x0E DeclSecurity
        6 + idx_w(0x02),                                                 // 0x0F ClassLayout
        4 + idx_w(0x04),                                                 // 0x10 FieldLayout
        blob_w,                                                          // 0x11 StandAloneSig
        idx_w(0x02) + event_list_w,                                      // 0x12 EventMap
        idx_w(0x14),                                                     // 0x13 EventPtr
        2 + str_w + typedef_or_ref_w,                                    // 0x14 Event
        idx_w(0x02) + prop_list_w,                                       // 0x15 PropertyMap
        idx_w(0x17),                                                     // 0x16 PropertyPtr
        2 + str_w + blob_w,                                              // 0x17 Property
        2 + idx_w(0x06) + has_sem_w,                                     // 0x18 MethodSemantics
        idx_w(0x02) + 2 * method_def_or_ref_w,                           // 0x19 MethodImpl
        str_w,                                                           // 0x1A ModuleRef
        blob_w,                                                          // 0x1B TypeSpec
        2 + member_fwd_w + str_w + idx_w(0x1A),                          // 0x1C ImplMap
        4 + idx_w(0x04),                                                 // 0x1D FieldRVA
        8,                                                               // 0x1E ENCLog
        4,                                                               // 0x1F ENCMap
        16 + blob_w + 2 * str_w,                                         // 0x20 Assembly
        4,                                                               // 0x21 AssemblyProcessor
        12,                                                              // 0x22 AssemblyOS
        12 + 2 * blob_w + 2 * str_w,                                     // 0x23 AssemblyRef
        4 + idx_w(0x23),                // 0x24 AssemblyRefProcessor
        12 + idx_w(0x23),               // 0x25 AssemblyRefOS
        4 + str_w + blob_w,             // 0x26 File
        8 + 2 * str_w + impl_w,         // 0x27 ExportedType
        8 + str_w + impl_w,             // 0x28 ManifestResource
        2 * idx_w(0x02),                // 0x29 NestedClass
        4 + type_or_method_w + str_w,   // 0x2A GenericParam
        method_def_or_ref_w + blob_w,   // 0x2B MethodSpec
        idx_w(0x2A) + typedef_or_ref_w, // 0x2C GenericParamConstraint
    ];

    let mut table_ranges: [Range<usize>; 45] = std::array::from_fn(|_| 0..0);
    for (tid, stride) in strides.into_iter().enumerate() {
        if (valid & (1u64 << tid)) == 0 {
            continue;
        }
        let byte_len = row_counts[tid]
            .checked_mul(stride)
            .ok_or("CLI table size overflow.")?;
        let end = tpos
            .checked_add(byte_len)
            .filter(|&e| e <= tables_stream.len())
            .ok_or_else(|| format!("CLI table 0x{tid:02X} exceeds #~ stream."))?;
        table_ranges[tid] = tpos..end;
        tpos = end;
    }

    let get_row = |tid: usize, row1: usize| -> Option<&[u8]> {
        if row1 == 0 || row1 > row_counts[tid] {
            return None;
        }
        let stride = strides[tid];
        let start = table_ranges[tid].start + (row1 - 1) * stride;
        tables_stream.get(start..start + stride)
    };
    let read_idx = |rec: &[u8], off: usize, width: usize| -> u32 {
        if width == 4 {
            le32(rec, off).unwrap_or(0)
        } else {
            u32::from(le16(rec, off).unwrap_or(0))
        }
    };
    let read_str = |idx: u32| -> String { read_nul_utf8(strings_heap, idx as usize, 1024) };
    let read_blob = |idx: u32| -> &[u8] {
        let mut p = idx as usize;
        if p == 0 || p >= blob_heap.len() {
            return &[];
        }
        let len = decode_compressed_uint(blob_heap, &mut p).unwrap_or(0) as usize;
        blob_heap
            .get(p..p.saturating_add(len).min(blob_heap.len()))
            .unwrap_or(&[])
    };

    // Assembly name
    let assembly_name = if let Some(arow) = get_row(0x20, 1) {
        read_str(read_idx(arow, 16 + blob_w, str_w))
    } else if let Some(mrow) = get_row(0x00, 1) {
        read_str(read_idx(mrow, 2, str_w))
    } else {
        "DotNetAssembly".into()
    };

    // NestedClass map (nested TypeDef row -> enclosing TypeDef row)
    let mut nested_map: BTreeMap<u32, u32> = BTreeMap::new();
    for i in 1..=row_counts[0x29] {
        if let Some(r) = get_row(0x29, i) {
            let nested = read_idx(r, 0, idx_w(0x02));
            let enc = read_idx(r, idx_w(0x02), idx_w(0x02));
            nested_map.insert(nested, enc);
        }
    }

    // TypeRef & TypeDef base name resolver
    let mut type_refs = BTreeMap::new();
    for i in 1..=row_counts[0x01] {
        if let Some(r) = get_row(0x01, i) {
            let name = read_str(read_idx(r, resolution_scope_w, str_w));
            let ns = read_str(read_idx(r, resolution_scope_w + str_w, str_w));
            let fq = if ns.is_empty() {
                name
            } else {
                format!("{ns}.{name}")
            };
            type_refs.insert(0x0100_0000 | (i as u32), fq);
        }
    }

    let mut type_def_names: BTreeMap<u32, String> = BTreeMap::new();
    for i in 1..=row_counts[0x02] {
        if let Some(r) = get_row(0x02, i) {
            let name = read_str(read_idx(r, 4, str_w));
            let ns = read_str(read_idx(r, 4 + str_w, str_w));
            let fq = if ns.is_empty() {
                name
            } else {
                format!("{ns}.{name}")
            };
            type_def_names.insert(0x0200_0000 | (i as u32), fq);
        }
    }
    // Qualify nested TypeDef names as Enclosing+Nested
    let mut full_typedef_names = BTreeMap::new();
    for (&tok, base_name) in &type_def_names {
        let mut chain = vec![base_name.clone()];
        let mut cur = tok & 0x00FF_FFFF;
        for _ in 0..8 {
            if let Some(&enc_row) = nested_map.get(&cur) {
                let enc_tok = 0x0200_0000 | enc_row;
                if let Some(en) = type_def_names.get(&enc_tok) {
                    chain.push(en.clone());
                }
                cur = enc_row;
            } else {
                break;
            }
        }
        chain.reverse();
        full_typedef_names.insert(tok, chain.join("+"));
    }

    let resolve_type_base = |tok: u32| -> String {
        match tok >> 24 {
            0x02 => full_typedef_names
                .get(&tok)
                .cloned()
                .unwrap_or_else(|| format!("TypeDef_0x{tok:X}")),
            0x01 => type_refs
                .get(&tok)
                .cloned()
                .unwrap_or_else(|| format!("TypeRef_0x{tok:X}")),
            _ => format!("TypeSpec_0x{tok:X}"),
        }
    };

    // TypeSpec (0x1B)
    let mut type_specs = BTreeMap::new();
    for i in 1..=row_counts[0x1B] {
        if let Some(r) = get_row(0x1B, i) {
            let b = read_blob(read_idx(r, 0, blob_w));
            let mut p = 0usize;
            let formatted = decode_cil_type(b, &mut p, &resolve_type_base)
                .map(|t| t.format_cs())
                .unwrap_or_else(|| format!("TypeSpec_{i}"));
            type_specs.insert(0x1B00_0000 | (i as u32), formatted);
        }
    }

    let resolve_type = |tok: u32| -> String {
        match tok >> 24 {
            0x1B => type_specs
                .get(&tok)
                .cloned()
                .unwrap_or_else(|| format!("TypeSpec_0x{tok:X}")),
            _ => resolve_type_base(tok),
        }
    };

    // ModuleRef (0x1A) & ImplMap (0x1C) P/Invoke
    let mut module_refs = BTreeMap::new();
    for i in 1..=row_counts[0x1A] {
        if let Some(r) = get_row(0x1A, i) {
            module_refs.insert(i as u32, read_str(read_idx(r, 0, str_w)));
        }
    }
    let mut pinvoke_map: BTreeMap<u32, PInvokeInfo> = BTreeMap::new();
    for i in 1..=row_counts[0x1C] {
        if let Some(r) = get_row(0x1C, i) {
            let flags = le16(r, 0).unwrap_or(0);
            let coded = read_idx(r, 2, member_fwd_w);
            if (coded & 1) == 1 {
                // MethodDef
                let m_tok = 0x0600_0000 | (coded >> 1);
                let imp_name = read_str(read_idx(r, 2 + member_fwd_w, str_w));
                let mod_idx = read_idx(r, 2 + member_fwd_w + str_w, idx_w(0x1A));
                let module_name = module_refs.get(&mod_idx).cloned().unwrap_or_default();
                pinvoke_map.insert(
                    m_tok,
                    PInvokeInfo {
                        method_token: m_tok,
                        mapping_flags: flags,
                        module_name,
                        entry_point: imp_name,
                    },
                );
            }
        }
    }

    // FieldLayout (0x10) & Constant (0x0B)
    let mut field_offsets: BTreeMap<u32, u32> = BTreeMap::new();
    for i in 1..=row_counts[0x10] {
        if let Some(r) = get_row(0x10, i) {
            let off = le32(r, 0).unwrap_or(0);
            let f_row = read_idx(r, 4, idx_w(0x04));
            field_offsets.insert(0x0400_0000 | f_row, off);
        }
    }
    let mut field_constants: BTreeMap<u32, String> = BTreeMap::new();
    for i in 1..=row_counts[0x0B] {
        if let Some(r) = get_row(0x0B, i) {
            let ctype = r[0];
            let coded = read_idx(r, 2, has_constant_w);
            if (coded & 3) == 0 {
                let f_tok = 0x0400_0000 | (coded >> 2);
                let val_blob = read_blob(read_idx(r, 2 + has_constant_w, blob_w));
                field_constants.insert(f_tok, format_constant_blob(ctype, val_blob));
            }
        }
    }

    // GenericParam (0x2A)
    let mut generic_params_map: BTreeMap<u32, Vec<(u16, String)>> = BTreeMap::new();
    for i in 1..=row_counts[0x2A] {
        if let Some(r) = get_row(0x2A, i) {
            let num = le16(r, 0).unwrap_or(0);
            let owner_coded = read_idx(r, 4, type_or_method_w);
            let owner_tok = if (owner_coded & 1) == 0 {
                0x0200_0000 | (owner_coded >> 1)
            } else {
                0x0600_0000 | (owner_coded >> 1)
            };
            let name = read_str(read_idx(r, 4 + type_or_method_w, str_w));
            generic_params_map
                .entry(owner_tok)
                .or_default()
                .push((num, name));
        }
    }

    // InterfaceImpl (0x09)
    let mut interfaces_map: BTreeMap<u32, Vec<String>> = BTreeMap::new();
    for i in 1..=row_counts[0x09] {
        if let Some(r) = get_row(0x09, i) {
            let cls_row = read_idx(r, 0, idx_w(0x02));
            let iface_coded = read_idx(r, idx_w(0x02), typedef_or_ref_w);
            let iface_tok = crate::sig::decode_type_def_or_ref_token(iface_coded);
            interfaces_map
                .entry(0x0200_0000 | cls_row)
                .or_default()
                .push(resolve_type(iface_tok));
        }
    }

    // MemberRef (0x0A)
    let mut member_refs = BTreeMap::new();
    for i in 1..=row_counts[0x0A] {
        if let Some(r) = get_row(0x0A, i) {
            let parent_coded = read_idx(r, 0, member_ref_parent_w);
            let parent_tok = match parent_coded & 0x7 {
                0 => 0x0200_0000 | (parent_coded >> 3),
                1 => 0x0100_0000 | (parent_coded >> 3),
                2 => 0x1A00_0000 | (parent_coded >> 3),
                3 => 0x0600_0000 | (parent_coded >> 3),
                4 => 0x1B00_0000 | (parent_coded >> 3),
                _ => 0,
            };
            let owner_name = match parent_tok >> 24 {
                0x01 | 0x02 | 0x1B => resolve_type(parent_tok),
                _ => "Module".into(),
            };
            let mname = read_str(read_idx(r, member_ref_parent_w, str_w));
            let sig_blob = read_blob(read_idx(r, member_ref_parent_w + str_w, blob_w));
            let msig = if sig_blob.first().copied() != Some(0x06) {
                let mut p = 0usize;
                decode_method_sig(sig_blob, &mut p, &resolve_type)
            } else {
                None
            };
            member_refs.insert(0x0A00_0000 | (i as u32), (owner_name, mname, msig));
        }
    }

    // MethodSpec (0x2B)
    let mut method_specs = BTreeMap::new();
    for i in 1..=row_counts[0x2B] {
        if let Some(r) = get_row(0x2B, i) {
            let coded = read_idx(r, 0, method_def_or_ref_w);
            let mtok = if (coded & 1) == 0 {
                0x0600_0000 | (coded >> 1)
            } else {
                0x0A00_0000 | (coded >> 1)
            };
            let (owner, base_name) = if (mtok >> 24) == 0x0A {
                member_refs
                    .get(&mtok)
                    .map(|(o, n, _)| (o.clone(), n.clone()))
                    .unwrap_or_else(|| ("Module".into(), format!("Method_0x{mtok:X}")))
            } else {
                ("Module".into(), format!("Method_0x{mtok:X}"))
            };
            let inst_blob = read_blob(read_idx(r, method_def_or_ref_w, blob_w));
            let mut p = 1usize; // skip 0x0A GENRICINST
            let cnt = decode_compressed_uint(inst_blob, &mut p).unwrap_or(0) as usize;
            let mut args = Vec::new();
            for _ in 0..cnt.min(16) {
                if let Some(t) = decode_cil_type(inst_blob, &mut p, &resolve_type) {
                    args.push(t.format_cs());
                }
            }
            let formatted_name = if args.is_empty() {
                base_name
            } else {
                format!("{base_name}<{}>", args.join(", "))
            };
            method_specs.insert(0x2B00_0000 | (i as u32), (owner, formatted_name, mtok));
        }
    }

    // CustomAttribute (0x0C) -> AsyncStateMachine / IteratorStateMachine / CompilerGenerated / Extension
    let mut state_machines: BTreeMap<u32, (String, String)> = BTreeMap::new();
    let mut compiler_gen_tokens: std::collections::BTreeSet<u32> =
        std::collections::BTreeSet::new();
    let mut extension_tokens: std::collections::BTreeSet<u32> = std::collections::BTreeSet::new();
    for i in 1..=row_counts[0x0C] {
        if let Some(r) = get_row(0x0C, i) {
            let parent_coded = read_idx(r, 0, has_ca_w);
            let parent_tok = decode_has_custom_attribute(parent_coded);
            let ca_type_coded = read_idx(r, has_ca_w, ca_type_w);
            let ca_tok = match ca_type_coded & 0x7 {
                2 => 0x0600_0000 | (ca_type_coded >> 3),
                3 => 0x0A00_0000 | (ca_type_coded >> 3),
                _ => 0,
            };
            let attr_owner = member_refs
                .get(&ca_tok)
                .map(|(o, _, _)| o.as_str())
                .unwrap_or("");
            if attr_owner.contains("AsyncStateMachineAttribute") {
                let blob = read_blob(read_idx(r, has_ca_w + ca_type_w, blob_w));
                if let Some(sm) = decode_ca_type_arg(blob) {
                    state_machines.insert(parent_tok, ("async".into(), sm));
                }
            } else if attr_owner.contains("IteratorStateMachineAttribute") {
                let blob = read_blob(read_idx(r, has_ca_w + ca_type_w, blob_w));
                if let Some(sm) = decode_ca_type_arg(blob) {
                    state_machines.insert(parent_tok, ("iterator".into(), sm));
                }
            } else if attr_owner.contains("CompilerGeneratedAttribute") {
                compiler_gen_tokens.insert(parent_tok);
            } else if attr_owner.contains("ExtensionAttribute") {
                extension_tokens.insert(parent_tok);
            }
        }
    }

    // MethodSemantics (0x18) -> Property / Event accessors
    let mut prop_getters: BTreeMap<u32, u32> = BTreeMap::new();
    let mut prop_setters: BTreeMap<u32, u32> = BTreeMap::new();
    let mut evt_adds: BTreeMap<u32, u32> = BTreeMap::new();
    let mut evt_removes: BTreeMap<u32, u32> = BTreeMap::new();
    for i in 1..=row_counts[0x18] {
        if let Some(r) = get_row(0x18, i) {
            let sem = le16(r, 0).unwrap_or(0);
            let m_row = read_idx(r, 2, idx_w(0x06));
            let m_tok = 0x0600_0000 | m_row;
            let assoc = read_idx(r, 2 + idx_w(0x06), has_sem_w);
            let is_prop = (assoc & 1) == 1;
            let row_id = assoc >> 1;
            if is_prop {
                if (sem & 0x02) != 0 {
                    prop_getters.insert(row_id, m_tok);
                } else if (sem & 0x01) != 0 {
                    prop_setters.insert(row_id, m_tok);
                }
            } else if (sem & 0x08) != 0 {
                evt_adds.insert(row_id, m_tok);
            } else if (sem & 0x10) != 0 {
                evt_removes.insert(row_id, m_tok);
            }
        }
    }

    // PropertyMap (0x15) & EventMap (0x12)
    let mut type_props: BTreeMap<u32, Vec<DotNetProperty>> = BTreeMap::new();
    for i in 1..=row_counts[0x15] {
        if let Some(r) = get_row(0x15, i) {
            let td_row = read_idx(r, 0, idx_w(0x02));
            let start = read_idx(r, idx_w(0x02), prop_list_w) as usize;
            let end = get_row(0x15, i + 1).map_or(row_counts[0x17] + 1, |nr| {
                read_idx(nr, idx_w(0x02), prop_list_w) as usize
            });
            let mut list = Vec::new();
            for p_idx in start..end {
                let actual = if (valid & (1u64 << 0x16)) != 0 {
                    get_row(0x16, p_idx).map_or(p_idx, |pr| read_idx(pr, 0, idx_w(0x17)) as usize)
                } else {
                    p_idx
                };
                if let Some(pr) = get_row(0x17, actual) {
                    let pflags = le16(pr, 0).unwrap_or(0);
                    let pname = read_str(read_idx(pr, 2, str_w));
                    list.push(DotNetProperty {
                        name: pname,
                        flags: pflags,
                        getter_token: prop_getters.get(&(actual as u32)).copied(),
                        setter_token: prop_setters.get(&(actual as u32)).copied(),
                    });
                }
            }
            type_props.insert(0x0200_0000 | td_row, list);
        }
    }
    let mut type_events: BTreeMap<u32, Vec<DotNetEvent>> = BTreeMap::new();
    for i in 1..=row_counts[0x12] {
        if let Some(r) = get_row(0x12, i) {
            let td_row = read_idx(r, 0, idx_w(0x02));
            let start = read_idx(r, idx_w(0x02), event_list_w) as usize;
            let end = get_row(0x12, i + 1).map_or(row_counts[0x14] + 1, |nr| {
                read_idx(nr, idx_w(0x02), event_list_w) as usize
            });
            let mut list = Vec::new();
            for e_idx in start..end {
                let actual = if (valid & (1u64 << 0x13)) != 0 {
                    get_row(0x13, e_idx).map_or(e_idx, |er| read_idx(er, 0, idx_w(0x14)) as usize)
                } else {
                    e_idx
                };
                if let Some(er) = get_row(0x14, actual) {
                    let eflags = le16(er, 0).unwrap_or(0);
                    let ename = read_str(read_idx(er, 2, str_w));
                    list.push(DotNetEvent {
                        name: ename,
                        flags: eflags,
                        add_token: evt_adds.get(&(actual as u32)).copied(),
                        remove_token: evt_removes.get(&(actual as u32)).copied(),
                    });
                }
            }
            type_events.insert(0x0200_0000 | td_row, list);
        }
    }

    // StandAloneSig (0x11)
    let mut standalone_sigs: BTreeMap<u32, Vec<CilType>> = BTreeMap::new();
    for i in 1..=row_counts[0x11] {
        if let Some(r) = get_row(0x11, i) {
            let blob = read_blob(read_idx(r, 0, blob_w));
            let locals = decode_local_var_sig(blob, &resolve_type);
            standalone_sigs.insert(0x1100_0000 | (i as u32), locals);
        }
    }

    // UserStrings (#US)
    let user_strings = parse_user_strings(us_heap);

    // Build TypeDefs with Fields & Methods
    let mut types = Vec::with_capacity(row_counts[0x02].min(100_000));
    for td_row in 1..=row_counts[0x02] {
        let Some(td) = get_row(0x02, td_row) else {
            continue;
        };
        let td_tok = 0x0200_0000 | (td_row as u32);
        let flags = le32(td, 0).unwrap_or(0);
        let name = read_str(read_idx(td, 4, str_w));
        let namespace = read_str(read_idx(td, 4 + str_w, str_w));
        let full_name = full_typedef_names
            .get(&td_tok)
            .cloned()
            .unwrap_or_else(|| name.clone());
        let extends_coded = read_idx(td, 4 + 2 * str_w, typedef_or_ref_w);
        let extends = if extends_coded != 0 {
            Some(resolve_type(crate::sig::decode_type_def_or_ref_token(
                extends_coded,
            )))
        } else {
            None
        };
        let f_start = read_idx(td, 4 + 2 * str_w + typedef_or_ref_w, field_list_w) as usize;
        let f_end = get_row(0x02, td_row + 1).map_or(row_counts[0x04] + 1, |nr| {
            read_idx(nr, 4 + 2 * str_w + typedef_or_ref_w, field_list_w) as usize
        });
        let m_start = read_idx(
            td,
            4 + 2 * str_w + typedef_or_ref_w + field_list_w,
            method_list_w,
        ) as usize;
        let m_end = get_row(0x02, td_row + 1).map_or(row_counts[0x06] + 1, |nr| {
            read_idx(
                nr,
                4 + 2 * str_w + typedef_or_ref_w + field_list_w,
                method_list_w,
            ) as usize
        });

        let mut fields = Vec::new();
        for f_idx in f_start..f_end {
            let actual = if (valid & (1u64 << 0x03)) != 0 {
                get_row(0x03, f_idx).map_or(f_idx, |fr| read_idx(fr, 0, idx_w(0x04)) as usize)
            } else {
                f_idx
            };
            let Some(fr) = get_row(0x04, actual) else {
                continue;
            };
            let f_tok = 0x0400_0000 | (actual as u32);
            let f_flags = le16(fr, 0).unwrap_or(0);
            let fname = read_str(read_idx(fr, 2, str_w));
            let f_blob = read_blob(read_idx(fr, 2 + str_w, blob_w));
            fields.push(DotNetField {
                token: f_tok,
                name: fname,
                flags: f_flags,
                field_type: decode_field_sig(f_blob, &resolve_type),
                offset: field_offsets.get(&f_tok).copied(),
                constant: field_constants.get(&f_tok).cloned(),
            });
        }

        let mut methods = Vec::new();
        for m_idx in m_start..m_end {
            let actual = if (valid & (1u64 << 0x05)) != 0 {
                get_row(0x05, m_idx).map_or(m_idx, |mr| read_idx(mr, 0, idx_w(0x06)) as usize)
            } else {
                m_idx
            };
            let Some(mr) = get_row(0x06, actual) else {
                continue;
            };
            let m_tok = 0x0600_0000 | (actual as u32);
            let rva = le32(mr, 0).unwrap_or(0);
            let impl_flags = le16(mr, 4).unwrap_or(0);
            let m_flags = le16(mr, 6).unwrap_or(0);
            let mname = read_str(read_idx(mr, 8, str_w));
            let sig_blob = read_blob(read_idx(mr, 8 + str_w, blob_w));
            let mut spos = 0usize;
            let signature =
                decode_method_sig(sig_blob, &mut spos, &resolve_type).unwrap_or_default();

            let p_start = read_idx(mr, 8 + str_w + blob_w, param_list_w) as usize;
            let p_end = get_row(0x06, actual + 1).map_or(row_counts[0x08] + 1, |nr| {
                read_idx(nr, 8 + str_w + blob_w, param_list_w) as usize
            });
            let mut params = Vec::new();
            for p_idx in p_start..p_end {
                let p_actual = if (valid & (1u64 << 0x07)) != 0 {
                    get_row(0x07, p_idx).map_or(p_idx, |pr| read_idx(pr, 0, idx_w(0x08)) as usize)
                } else {
                    p_idx
                };
                if let Some(pr) = get_row(0x08, p_actual) {
                    params.push(DotNetParam {
                        flags: le16(pr, 0).unwrap_or(0),
                        sequence: le16(pr, 2).unwrap_or(0),
                        name: read_str(read_idx(pr, 4, str_w)),
                    });
                }
            }

            let mut gparams = generic_params_map.get(&m_tok).cloned().unwrap_or_default();
            gparams.sort_by_key(|(n, _)| *n);
            let body = if rva != 0 {
                pe.rva_to_offset(rva)
                    .and_then(|off| parse_cil_method_body(bytes, off, &standalone_sigs))
            } else {
                None
            };
            let sm = state_machines.get(&m_tok);

            methods.push(DotNetMethod {
                token: m_tok,
                rva,
                impl_flags,
                flags: m_flags,
                name: mname,
                signature,
                params,
                generic_params: gparams.into_iter().map(|(_, n)| n).collect(),
                pinvoke: pinvoke_map.get(&m_tok).cloned(),
                state_machine_kind: sm.map(|(k, _)| k.clone()),
                state_machine_type: sm.map(|(_, t)| t.clone()),
                is_compiler_generated: compiler_gen_tokens.contains(&m_tok),
                is_extension: extension_tokens.contains(&m_tok),
                body,
            });
        }

        let mut td_gparams = generic_params_map.get(&td_tok).cloned().unwrap_or_default();
        td_gparams.sort_by_key(|(n, _)| *n);

        let (is_record, record_declaration) = detect_cs_record(&name, extends.as_deref(), &methods);

        types.push(DotNetTypeDef {
            token: td_tok,
            flags,
            namespace,
            name,
            full_name,
            extends,
            interfaces: interfaces_map.remove(&td_tok).unwrap_or_default(),
            enclosing_token: nested_map
                .get(&(td_row as u32))
                .map(|&enc| 0x0200_0000 | enc),
            generic_params: td_gparams.into_iter().map(|(_, n)| n).collect(),
            is_compiler_generated: compiler_gen_tokens.contains(&td_tok),
            is_record,
            record_declaration,
            fields,
            methods,
            properties: type_props.remove(&td_tok).unwrap_or_default(),
            events: type_events.remove(&td_tok).unwrap_or_default(),
        });
    }

    Ok(CliAssemblyInfo {
        assembly_name,
        runtime_version,
        is_pe64: pe.is_pe64,
        image_base: pe.image_base,
        entry_point_token,
        cli_flags,
        managed_native_rva,
        managed_native_size,
        type_refs,
        member_refs,
        type_specs,
        method_specs,
        user_strings,
        types,
    })
}

fn parse_cil_method_body(
    bytes: &[u8],
    off: usize,
    standalone_sigs: &BTreeMap<u32, Vec<CilType>>,
) -> Option<CilMethodBody> {
    let b0 = *bytes.get(off)?;
    match b0 & 0x3 {
        0x2 => {
            // Tiny format: upper 6 bits = code size
            let size = usize::from(b0 >> 2);
            let code = bytes.get(off + 1..off + 1 + size)?.to_vec();
            Some(CilMethodBody {
                max_stack: 8,
                local_var_sig_token: 0,
                local_types: Vec::new(),
                init_locals: false,
                code,
                eh_clauses: Vec::new(),
            })
        }
        0x3 => {
            // Fat format: 12-byte header
            if off + 12 > bytes.len() {
                return None;
            }
            let flags = le16(bytes, off)?;
            let hdr_dwords = usize::from((flags >> 12) & 0xF);
            let hdr_bytes = hdr_dwords * 4;
            if hdr_bytes < 12 {
                return None;
            }
            let max_stack = le16(bytes, off + 2)?;
            let code_size = le32(bytes, off + 4)? as usize;
            let local_var_sig_token = le32(bytes, off + 8)?;
            let code_start = off.checked_add(hdr_bytes)?;
            let code_end = code_start.checked_add(code_size)?;
            let code = bytes.get(code_start..code_end)?.to_vec();
            let mut eh_clauses = Vec::new();
            if (flags & 0x0008) != 0 {
                // CorILMethod_MoreSects
                let mut sec_off = code_end.next_multiple_of(4);
                for _ in 0..8 {
                    if sec_off + 4 > bytes.len() {
                        break;
                    }
                    let kind = bytes[sec_off];
                    let is_eh = (kind & 0x3F) == 0x01;
                    let is_fat = (kind & 0x40) != 0;
                    let has_more = (kind & 0x80) != 0;
                    if is_eh {
                        if is_fat {
                            let data_sz = (le32(bytes, sec_off).unwrap_or(0) >> 8) as usize;
                            if data_sz < 4 {
                                break;
                            }
                            let count = (data_sz.saturating_sub(4) / 24).min(256);
                            for i in 0..count {
                                let c = sec_off + 4 + i * 24;
                                if c + 24 > bytes.len() {
                                    break;
                                }
                                eh_clauses.push(EhClause {
                                    flags: le32(bytes, c).unwrap_or(0),
                                    try_offset: le32(bytes, c + 4).unwrap_or(0),
                                    try_length: le32(bytes, c + 8).unwrap_or(0),
                                    handler_offset: le32(bytes, c + 12).unwrap_or(0),
                                    handler_length: le32(bytes, c + 16).unwrap_or(0),
                                    class_token: le32(bytes, c + 20).unwrap_or(0),
                                    filter_offset: le32(bytes, c + 20).unwrap_or(0),
                                });
                            }
                            sec_off = sec_off.saturating_add(data_sz);
                        } else {
                            let data_sz = usize::from(bytes[sec_off + 1]);
                            if data_sz < 4 {
                                break;
                            }
                            let count = (data_sz.saturating_sub(4) / 12).min(256);
                            for i in 0..count {
                                let c = sec_off + 4 + i * 12;
                                if c + 12 > bytes.len() {
                                    break;
                                }
                                eh_clauses.push(EhClause {
                                    flags: u32::from(le16(bytes, c).unwrap_or(0)),
                                    try_offset: u32::from(le16(bytes, c + 2).unwrap_or(0)),
                                    try_length: u32::from(bytes[c + 4]),
                                    handler_offset: u32::from(le16(bytes, c + 5).unwrap_or(0)),
                                    handler_length: u32::from(bytes[c + 7]),
                                    class_token: le32(bytes, c + 8).unwrap_or(0),
                                    filter_offset: le32(bytes, c + 8).unwrap_or(0),
                                });
                            }
                            sec_off += data_sz.max(4);
                        }
                    }
                    if !has_more {
                        break;
                    }
                }
            }
            let local_types = standalone_sigs
                .get(&local_var_sig_token)
                .cloned()
                .unwrap_or_default();
            Some(CilMethodBody {
                max_stack,
                local_var_sig_token,
                local_types,
                init_locals: (flags & 0x0010) != 0,
                code,
                eh_clauses,
            })
        }
        _ => None,
    }
}

fn parse_user_strings(us: &[u8]) -> BTreeMap<u32, String> {
    let mut out = BTreeMap::new();
    let mut pos = 1usize; // skip initial 0 byte
    while pos < us.len() && out.len() < 200_000 {
        let tok = 0x7000_0000 | (pos as u32);
        let Some(byte_len) = decode_compressed_uint(us, &mut pos).map(|v| v as usize) else {
            break;
        };
        if byte_len == 0 {
            continue;
        }
        let end = pos.saturating_add(byte_len).min(us.len());
        let char_bytes = &us[pos..end];
        let utf16_len = char_bytes.len().saturating_sub(1) / 2;
        let mut units = Vec::with_capacity(utf16_len);
        for chunk in char_bytes[..utf16_len * 2].as_chunks::<2>().0 {
            units.push(u16::from_le_bytes([chunk[0], chunk[1]]));
        }
        out.insert(tok, String::from_utf16_lossy(&units));
        pos = end;
    }
    out
}

fn detect_cs_record(
    type_name: &str,
    extends: Option<&str>,
    methods: &[DotNetMethod],
) -> (bool, Option<String>) {
    let has_clone = methods.iter().any(|m| m.name == "<Clone>$");
    let has_eq_contract = methods.iter().any(|m| m.name == "get_EqualityContract");
    let has_print = methods.iter().any(|m| m.name == "PrintMembers");
    let has_equals = methods.iter().any(|m| m.name == "Equals");
    let is_rec = has_clone || has_eq_contract || (has_print && has_equals);
    if !is_rec {
        return (false, None);
    }
    let is_struct = extends.is_some_and(|e| e.ends_with("ValueType"));
    let kw = if is_struct { "record struct" } else { "record" };
    let clean_name = type_name.split('`').next().unwrap_or(type_name);
    let primary_ctor = methods
        .iter()
        .filter(|m| m.name == ".ctor" && !m.signature.params.is_empty())
        .max_by_key(|m| m.signature.params.len());
    let decl = if let Some(ctor) = primary_ctor {
        let params: Vec<String> = ctor
            .signature
            .params
            .iter()
            .enumerate()
            .map(|(idx, pty)| {
                let pname = ctor
                    .params
                    .iter()
                    .find(|p| usize::from(p.sequence) == idx + 1)
                    .map(|p| p.name.clone())
                    .filter(|n| !n.is_empty())
                    .unwrap_or_else(|| format!("arg{idx}"));
                format!("{} {pname}", pty.format_cs())
            })
            .collect();
        format!("public {kw} {clean_name}({});", params.join(", "))
    } else {
        format!("public {kw} {clean_name};")
    };
    (true, Some(decl))
}

fn decode_has_custom_attribute(coded: u32) -> u32 {
    let tag = coded & 0x1F;
    let row = coded >> 5;
    let table = match tag {
        0 => 0x06,
        1 => 0x04,
        2 => 0x01,
        3 => 0x02,
        4 => 0x08,
        5 => 0x09,
        6 => 0x0A,
        7 => 0x00,
        8 => 0x0E,
        9 => 0x17,
        10 => 0x14,
        11 => 0x11,
        12 => 0x1A,
        13 => 0x1B,
        14 => 0x20,
        15 => 0x23,
        16 => 0x26,
        17 => 0x27,
        18 => 0x28,
        19 => 0x2A,
        20 => 0x2C,
        21 => 0x2B,
        _ => 0x06,
    };
    (table << 24) | row
}

fn decode_ca_type_arg(blob: &[u8]) -> Option<String> {
    if blob.len() < 4 || blob[0..2] != [0x01, 0x00] {
        return None;
    }
    let mut pos = 2usize;
    let len = decode_compressed_uint(blob, &mut pos)? as usize;
    let end = pos.checked_add(len)?.min(blob.len());
    let raw = std::str::from_utf8(&blob[pos..end]).ok()?;
    Some(raw.split(',').next().unwrap_or(raw).trim().to_owned())
}

fn format_constant_blob(ctype: u8, blob: &[u8]) -> String {
    match ctype {
        0x02 if !blob.is_empty() => if blob[0] != 0 { "true" } else { "false" }.into(),
        0x08 if blob.len() >= 4 => format!("{}", le32(blob, 0).unwrap_or(0) as i32),
        0x0A if blob.len() >= 8 => format!("{}", le64(blob, 0).unwrap_or(0) as i64),
        0x0E => {
            let units: Vec<u16> = blob
                .as_chunks::<2>()
                .0
                .iter()
                .map(|c| u16::from_le_bytes([c[0], c[1]]))
                .collect();
            format!("{:?}", String::from_utf16_lossy(&units))
        }
        _ => format!(
            "0x{}",
            blob.iter().map(|b| format!("{b:02X}")).collect::<String>()
        ),
    }
}

fn read_nul_utf8(buf: &[u8], off: usize, limit: usize) -> String {
    let Some(slice) = buf.get(off..) else {
        return String::new();
    };
    let end = slice
        .iter()
        .take(limit)
        .position(|&b| b == 0)
        .unwrap_or(slice.len().min(limit));
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

pub(crate) fn le16(buf: &[u8], off: usize) -> Option<u16> {
    let raw: [u8; 2] = buf.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

pub(crate) fn le32(buf: &[u8], off: usize) -> Option<u32> {
    let raw: [u8; 4] = buf.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

pub(crate) fn le64(buf: &[u8], off: usize) -> Option<u64> {
    let raw: [u8; 8] = buf.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_le_bytes(raw))
}
