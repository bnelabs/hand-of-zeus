//! Pure-Rust Android reverse engineering crate (`#![forbid(unsafe_code)]`):
//! Binary AXML (`AndroidManifest.xml`), `resources.arsc`, DEX/ODEX/VDEX/OAT,
//! Dalvik disassembly & SSA decompilation, Kotlin `@Metadata`, and JNI bridge resolution.

#![forbid(unsafe_code)]

pub mod arsc;
pub mod axml;
pub mod dalvik;
pub mod decompile;
pub mod dex;
pub mod jni;
pub mod kotlin;

use arsc::ResourceTable;
use axml::AndroidManifest;
use dalvik::format_smali;
use decompile::{
    AndroidDecompileOptions, DalvikDecompileResult, DalvikTaintReport, decompile_method_in_bundle,
    trace_dalvik_taint_in_bundle,
};
use dex::{
    ACC_NATIVE, DexClass, DexEncodedMethod, DexFile, OatContainerInfo, VdexContainerInfo,
    descriptor_to_java, parse_oat, parse_odex, parse_vdex,
};
use serde::{Deserialize, Serialize};
use zeus_core::workspace::ManagedKind;
use zeus_formats::artifact::read_zip_members_matching;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidBundle {
    pub name: String,
    pub kind: ManagedKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest: Option<AndroidManifest>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resources: Option<ResourceTable>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vdex: Option<VdexContainerInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oat: Option<OatContainerInfo>,
    pub dex_files: Vec<DexFile>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AndroidMethodSummary {
    pub dex_name: String,
    pub class_name: String,
    pub method_name: String,
    pub descriptor: String,
    pub access_flags: u32,
    pub is_native: bool,
    pub is_suspend: bool,
    pub has_code: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oat_code_offset: Option<u64>,
}

pub fn is_android_managed_bytes(bytes: &[u8]) -> bool {
    bytes.starts_with(b"dex\n")
        || bytes.starts_with(b"dey\n")
        || bytes.starts_with(b"vdex")
        || (bytes.starts_with(b"\x7fELF") && bytes.windows(4).any(|w| w == b"oat\n"))
}

impl AndroidBundle {
    pub fn from_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let name = name.into();
        if zeus_formats::apk::is_apk_or_zip(bytes) {
            Self::from_apk_bytes(bytes, name)
        } else if bytes.starts_with(b"dex\n") {
            Self::from_dex_bytes(bytes, name)
        } else if bytes.starts_with(b"dey\n") {
            Self::from_odex_bytes(bytes, name)
        } else if bytes.starts_with(b"vdex") {
            Self::from_vdex_bytes(bytes, name)
        } else if bytes.starts_with(b"\x7fELF") && bytes.windows(4).any(|w| w == b"oat\n") {
            Self::from_oat_bytes(bytes, name)
        } else {
            Err("Unrecognized Android managed container format.".into())
        }
    }

    pub fn from_apk_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let members = read_zip_members_matching(bytes, |p| {
            p == "AndroidManifest.xml"
                || p == "resources.arsc"
                || (p.ends_with(".dex") && !p.contains('/'))
        })?;
        let mut arsc_bytes: Option<&[u8]> = None;
        let mut manifest_bytes: Option<&[u8]> = None;
        let mut dex_members: Vec<(&str, &[u8])> = Vec::new();
        for (path, data) in &members {
            if path == "resources.arsc" {
                arsc_bytes = Some(data);
            } else if path == "AndroidManifest.xml" {
                manifest_bytes = Some(data);
            } else if path.ends_with(".dex") {
                dex_members.push((path.as_str(), data));
            }
        }
        dex_members.sort_by_key(|(p, _)| {
            let num = p
                .strip_prefix("classes")
                .and_then(|s| s.strip_suffix(".dex"))
                .and_then(|n| {
                    if n.is_empty() {
                        Some(1usize)
                    } else {
                        n.parse::<usize>().ok()
                    }
                })
                .unwrap_or(usize::MAX);
            (num, (*p).to_owned())
        });

        let resources = arsc_bytes.and_then(|b| ResourceTable::parse(b).ok());
        let manifest =
            manifest_bytes.and_then(|b| AndroidManifest::parse(b, resources.as_ref()).ok());
        let mut dex_files = Vec::with_capacity(dex_members.len());
        let mut first_dex_err: Option<String> = None;
        for (dex_name, dex_bytes) in dex_members {
            match DexFile::parse(dex_bytes, dex_name, false) {
                Ok(parsed) => dex_files.push(parsed),
                Err(err) => {
                    if first_dex_err.is_none() {
                        first_dex_err = Some(err);
                    }
                }
            }
        }
        if dex_files.is_empty() && manifest.is_none() && resources.is_none() {
            return Err(first_dex_err.unwrap_or_else(|| {
                "APK contains neither DEX bytecode nor AndroidManifest.xml.".into()
            }));
        }
        Ok(Self {
            name: name.into(),
            kind: ManagedKind::Apk,
            manifest,
            resources,
            vdex: None,
            oat: None,
            dex_files,
        })
    }

    pub fn from_dex_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let name = name.into();
        let dex = DexFile::parse(bytes, name.clone(), false)?;
        Ok(Self {
            name,
            kind: ManagedKind::Dex,
            manifest: None,
            resources: None,
            vdex: None,
            oat: None,
            dex_files: vec![dex],
        })
    }

    pub fn from_odex_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let name = name.into();
        let dex = parse_odex(bytes, name.clone())?;
        Ok(Self {
            name,
            kind: ManagedKind::Odex,
            manifest: None,
            resources: None,
            vdex: None,
            oat: None,
            dex_files: vec![dex],
        })
    }

    pub fn from_vdex_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let (info, dex_files) = parse_vdex(bytes)?;
        Ok(Self {
            name: name.into(),
            kind: ManagedKind::Vdex,
            manifest: None,
            resources: None,
            vdex: Some(info),
            oat: None,
            dex_files,
        })
    }

    pub fn from_oat_bytes(bytes: &[u8], name: impl Into<String>) -> Result<Self, String> {
        let (info, dex_files) = parse_oat(bytes)?;
        Ok(Self {
            name: name.into(),
            kind: ManagedKind::Oat,
            manifest: None,
            resources: None,
            vdex: None,
            oat: Some(info),
            dex_files,
        })
    }

    pub fn all_classes(&self) -> Vec<(&DexFile, &DexClass)> {
        self.dex_files
            .iter()
            .flat_map(|d| d.classes.iter().map(move |c| (d, c)))
            .collect()
    }

    pub fn all_methods(&self) -> Vec<AndroidMethodSummary> {
        let mut out = Vec::new();
        for dex in &self.dex_files {
            for cls in &dex.classes {
                for m in &cls.methods {
                    let is_suspend = cls
                        .kotlin_metadata
                        .as_ref()
                        .and_then(|k| k.functions.iter().find(|f| f.name == m.name))
                        .is_some_and(|f| f.is_suspend)
                        || m.proto.params.iter().any(|p| p.contains("Continuation"));
                    out.push(AndroidMethodSummary {
                        dex_name: dex.name.clone(),
                        class_name: cls.java_name.clone(),
                        method_name: m.name.clone(),
                        descriptor: m.proto.descriptor(),
                        access_flags: m.access_flags,
                        is_native: (m.access_flags & ACC_NATIVE) != 0,
                        is_suspend,
                        has_code: m.code.is_some(),
                        oat_code_offset: m.oat_code_offset,
                    });
                }
            }
        }
        out
    }

    pub fn find_method<'a>(
        &'a self,
        class_query: Option<&str>,
        method_query: &str,
    ) -> Option<(&'a DexFile, &'a DexClass, &'a DexEncodedMethod)> {
        let (cls_filter, mth_name) = if let Some((c, m)) = method_query.rsplit_once('.') {
            (Some(c), m)
        } else {
            (class_query, method_query)
        };
        let (mth_name, desc_filter) = if let Some((m, d)) = mth_name.split_once('(') {
            (m, Some(format!("({d}")))
        } else {
            (mth_name, None)
        };
        for dex in &self.dex_files {
            for cls in &dex.classes {
                if let Some(cf) = cls_filter
                    && !cls.java_name.eq_ignore_ascii_case(cf)
                    && !cls.java_name.ends_with(&format!(".{cf}"))
                    && !cls.descriptor.eq_ignore_ascii_case(cf)
                {
                    continue;
                }
                for m in &cls.methods {
                    if m.name == mth_name
                        && desc_filter
                            .as_deref()
                            .is_none_or(|d| m.proto.descriptor() == d)
                    {
                        return Some((dex, cls, m));
                    }
                }
            }
        }
        None
    }

    pub fn disassemble_method(
        &self,
        class_query: Option<&str>,
        method_query: &str,
    ) -> Result<Vec<String>, String> {
        let (dex, _cls, method) = self
            .find_method(class_query, method_query)
            .ok_or_else(|| format!("Android method '{method_query}' not found."))?;
        let Some(code) = &method.code else {
            return Ok(vec![format!(
                "    // {} {} has no Dalvik code_item (native/abstract)",
                method.name,
                method.proto.descriptor()
            )]);
        };
        Ok(format_smali(dex, code, self.resources.as_ref()))
    }

    pub fn resolve_class<'a>(&'a self, class_query: &str) -> Option<(&'a DexFile, &'a DexClass)> {
        for dex in &self.dex_files {
            for cls in &dex.classes {
                if cls.java_name.eq_ignore_ascii_case(class_query)
                    || cls.java_name.ends_with(&format!(".{class_query}"))
                    || cls.descriptor.eq_ignore_ascii_case(class_query)
                {
                    return Some((dex, cls));
                }
            }
        }
        None
    }

    pub fn decompile_method(
        &self,
        class_query: Option<&str>,
        method_query: &str,
    ) -> Result<DalvikDecompileResult, String> {
        self.decompile_method_with_options(class_query, method_query, false)
    }

    pub fn decompile_method_with_options(
        &self,
        class_query: Option<&str>,
        method_query: &str,
        raw_kotlin: bool,
    ) -> Result<DalvikDecompileResult, String> {
        let (dex, cls, method) = self
            .find_method(class_query, method_query)
            .ok_or_else(|| format!("Android method '{method_query}' not found."))?;
        Ok(decompile_method_in_bundle(
            &self.dex_files,
            dex,
            cls,
            method,
            self.resources.as_ref(),
            AndroidDecompileOptions { raw_kotlin },
        ))
    }

    pub fn trace_taint(
        &self,
        class_query: Option<&str>,
        method_query: &str,
        seed_param_idx: Option<usize>,
        seed_substring: Option<&str>,
    ) -> Result<DalvikTaintReport, String> {
        let (dex, cls, method) = self
            .find_method(class_query, method_query)
            .ok_or_else(|| format!("Android method '{method_query}' not found."))?;
        Ok(trace_dalvik_taint_in_bundle(
            &self.dex_files,
            dex,
            cls,
            method,
            seed_param_idx,
            seed_substring,
        ))
    }

    /// Collect all internal Dalvik call edges (`caller_fq -> callee_fq`) including R8 reflection targets.
    pub fn call_edges(&self) -> Vec<(String, String)> {
        let mut edges = Vec::new();
        for dex in &self.dex_files {
            for cls in &dex.classes {
                for m in &cls.methods {
                    let Some(code) = &m.code else { continue };
                    let caller = format!("{}.{}", cls.java_name, m.name);
                    let (insns, _) = dalvik::disassemble_code(dex, code, None);
                    let mut const_strs: std::collections::BTreeMap<u16, String> =
                        std::collections::BTreeMap::new();
                    let mut cls_regs: std::collections::BTreeMap<u16, String> =
                        std::collections::BTreeMap::new();
                    let mut last_ret_cls: Option<String> = None;
                    for di in insns {
                        match di.opcode {
                            0x1A | 0x1B => {
                                if let (Some(&r), Some(idx)) = (di.regs.first(), di.ref_idx)
                                    && let Some(s) = dex.strings.get(idx as usize)
                                {
                                    const_strs.insert(r, s.clone());
                                }
                            }
                            0x1C => {
                                if let (Some(&r), Some(idx)) = (di.regs.first(), di.ref_idx)
                                    && let Some(td) = dex.types.get(idx as usize)
                                {
                                    cls_regs.insert(r, descriptor_to_java(td));
                                }
                            }
                            0x0C => {
                                if let (Some(&r), Some(c)) = (di.regs.first(), last_ret_cls.take())
                                {
                                    cls_regs.insert(r, c);
                                }
                            }
                            0x6E..=0x78 => {
                                if let Some(idx) = di.ref_idx
                                    && let Some(target) = dex.methods.get(idx as usize)
                                {
                                    let t_cls = descriptor_to_java(&target.class_desc);
                                    let callee = format!("{t_cls}.{}", target.name);
                                    edges.push((caller.clone(), callee));
                                    if t_cls == "java.lang.Class" && target.name == "forName" {
                                        last_ret_cls = di
                                            .regs
                                            .first()
                                            .and_then(|r| const_strs.get(r))
                                            .cloned();
                                    } else if t_cls == "java.lang.Class"
                                        && matches!(
                                            target.name.as_str(),
                                            "getDeclaredMethod" | "getMethod"
                                        )
                                        && let Some(rc) =
                                            di.regs.first().and_then(|r| cls_regs.get(r))
                                        && let Some(rm) =
                                            di.regs.get(1).and_then(|r| const_strs.get(r))
                                    {
                                        edges.push((caller.clone(), format!("{rc}.{rm}")));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
            }
        }
        edges
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::jni::{jni_function_signature, mangle_jni_symbol};
    use zeus_types::CallingConvention;

    fn uleb128(mut v: u32) -> Vec<u8> {
        let mut out = Vec::new();
        loop {
            let mut b = (v & 0x7F) as u8;
            v >>= 7;
            if v != 0 {
                b |= 0x80;
            }
            out.push(b);
            if v == 0 {
                break;
            }
        }
        out
    }

    #[test]
    fn jni_mangling_and_signature_synthesis() {
        assert_eq!(
            mangle_jni_symbol("com.zeus.Vault", "mix_v1", None),
            "Java_com_zeus_Vault_mix_1v1"
        );
        let sig = jni_function_signature(
            false,
            "(ILjava/lang/String;[B)J",
            CallingConvention::Aapcs64,
            64,
        )
        .expect("jni sig");
        assert_eq!(sig.params.len(), 5);
        assert_eq!(sig.params[0].0, "env");
        assert_eq!(sig.params[1].0, "thiz");
    }

    #[test]
    fn parses_arsc_axml_and_minimal_dex() {
        // Build minimal DEX with 1 class `Lcom/zeus/Test;` and 1 method `add(II)I`.
        let strings = ["I", "Lcom/zeus/Test;", "add", "secret_key"];
        let mut dex = vec![0u8; 112];
        dex[0..8].copy_from_slice(b"dex\n035\0");
        dex[36..40].copy_from_slice(&112u32.to_le_bytes());
        dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());

        // string_ids at 112
        let str_ids_off = dex.len();
        dex.resize(str_ids_off + strings.len() * 4, 0);
        // type_ids: 0 -> "I", 1 -> "Lcom/zeus/Test;"
        let type_ids_off = dex.len();
        dex.extend_from_slice(&0u32.to_le_bytes());
        dex.extend_from_slice(&1u32.to_le_bytes());
        // proto_ids: (II)I
        let proto_params_off = dex.len();
        dex.extend_from_slice(&2u32.to_le_bytes());
        dex.extend_from_slice(&0u16.to_le_bytes());
        dex.extend_from_slice(&0u16.to_le_bytes());
        let proto_ids_off = dex.len();
        dex.extend_from_slice(&0u32.to_le_bytes()); // shorty
        dex.extend_from_slice(&0u32.to_le_bytes()); // ret I
        dex.extend_from_slice(&(proto_params_off as u32).to_le_bytes());
        // method_ids: Lcom/zeus/Test;.add(II)I
        let method_ids_off = dex.len();
        dex.extend_from_slice(&1u16.to_le_bytes());
        dex.extend_from_slice(&0u16.to_le_bytes());
        dex.extend_from_slice(&2u32.to_le_bytes());

        // code_item: 3 regs, 2 ins, add-int v0, v1, v2 (0x0090 0x0201), return v0 (0x000F)
        let code_off = dex.len();
        dex.extend_from_slice(&3u16.to_le_bytes()); // registers_size
        dex.extend_from_slice(&2u16.to_le_bytes()); // ins_size
        dex.extend_from_slice(&0u16.to_le_bytes()); // outs_size
        dex.extend_from_slice(&0u16.to_le_bytes()); // tries_size
        dex.extend_from_slice(&0u32.to_le_bytes()); // debug_info_off
        dex.extend_from_slice(&3u32.to_le_bytes()); // insns_size
        dex.extend_from_slice(&0x0090u16.to_le_bytes());
        dex.extend_from_slice(&0x0201u16.to_le_bytes());
        dex.extend_from_slice(&0x000Fu16.to_le_bytes());

        // class_data_item
        let class_data_off = dex.len();
        dex.extend(uleb128(0));
        dex.extend(uleb128(0));
        dex.extend(uleb128(0));
        dex.extend(uleb128(1));
        dex.extend(uleb128(0)); // method_idx diff 0
        dex.extend(uleb128(dex::ACC_PUBLIC | dex::ACC_STATIC));
        dex.extend(uleb128(code_off as u32));

        // class_defs
        let class_defs_off = dex.len();
        dex.extend_from_slice(&1u32.to_le_bytes()); // class_idx
        dex.extend_from_slice(&dex::ACC_PUBLIC.to_le_bytes());
        dex.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        dex.extend_from_slice(&0u32.to_le_bytes());
        dex.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes());
        dex.extend_from_slice(&0u32.to_le_bytes());
        dex.extend_from_slice(&(class_data_off as u32).to_le_bytes());
        dex.extend_from_slice(&0u32.to_le_bytes());

        // string data
        for (idx, s) in strings.iter().enumerate() {
            let s_off = dex.len() as u32;
            dex[str_ids_off + idx * 4..str_ids_off + idx * 4 + 4]
                .copy_from_slice(&s_off.to_le_bytes());
            dex.extend(uleb128(s.len() as u32));
            dex.extend_from_slice(s.as_bytes());
            dex.push(0);
        }

        let total = dex.len() as u32;
        dex[32..36].copy_from_slice(&total.to_le_bytes());
        dex[56..60].copy_from_slice(&(strings.len() as u32).to_le_bytes());
        dex[60..64].copy_from_slice(&(str_ids_off as u32).to_le_bytes());
        dex[64..68].copy_from_slice(&2u32.to_le_bytes());
        dex[68..72].copy_from_slice(&(type_ids_off as u32).to_le_bytes());
        dex[72..76].copy_from_slice(&1u32.to_le_bytes());
        dex[76..80].copy_from_slice(&(proto_ids_off as u32).to_le_bytes());
        dex[88..92].copy_from_slice(&1u32.to_le_bytes());
        dex[92..96].copy_from_slice(&(method_ids_off as u32).to_le_bytes());
        dex[96..100].copy_from_slice(&1u32.to_le_bytes());
        dex[100..104].copy_from_slice(&(class_defs_off as u32).to_le_bytes());

        let bundle = AndroidBundle::from_dex_bytes(&dex, "classes.dex").expect("parse dex");
        let dec = bundle
            .decompile_method(Some("com.zeus.Test"), "add")
            .expect("decompile");
        assert!(dec.text.contains("return (arg0 + arg1);"), "{}", dec.text);
        let taint = bundle
            .trace_taint(Some("com.zeus.Test"), "add", Some(0), None)
            .expect("taint");
        assert!(taint.returns_tainted);
    }

    #[test]
    fn fuzz_hardened_parsers_never_panic() {
        // Bogus ARSC string_count = 0x7FFF_FFFF in 32-byte chunk
        let mut bogus_arsc = vec![0u8; 64];
        bogus_arsc[0..2].copy_from_slice(&0x0002u16.to_le_bytes()); // RES_TABLE_TYPE
        bogus_arsc[2..4].copy_from_slice(&12u16.to_le_bytes());
        bogus_arsc[4..8].copy_from_slice(&64u32.to_le_bytes());
        bogus_arsc[8..12].copy_from_slice(&1u32.to_le_bytes());
        bogus_arsc[12..14].copy_from_slice(&0x0001u16.to_le_bytes()); // RES_STRING_POOL_TYPE
        bogus_arsc[14..16].copy_from_slice(&28u16.to_le_bytes());
        bogus_arsc[16..20].copy_from_slice(&52u32.to_le_bytes());
        bogus_arsc[20..24].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes()); // string_count
        let _ = ResourceTable::parse(&bogus_arsc);

        // Bogus AXML negative attr name & massive attr count
        let mut bogus_axml = vec![0u8; 96];
        bogus_axml[0..2].copy_from_slice(&0x0003u16.to_le_bytes()); // RES_XML_TYPE
        bogus_axml[2..4].copy_from_slice(&8u16.to_le_bytes());
        bogus_axml[4..8].copy_from_slice(&96u32.to_le_bytes());
        bogus_axml[8..10].copy_from_slice(&0x0102u16.to_le_bytes()); // START_ELEMENT
        bogus_axml[10..12].copy_from_slice(&16u16.to_le_bytes());
        bogus_axml[12..16].copy_from_slice(&88u32.to_le_bytes());
        bogus_axml[36..38].copy_from_slice(&0xFFFFu16.to_le_bytes()); // attr_count
        bogus_axml[48..52].copy_from_slice(&(-5i32).to_le_bytes()); // negative attr name
        let _ = AndroidManifest::parse(&bogus_axml, None);

        // Bogus DEX with huge string_ids_size
        let mut bogus_dex = vec![0u8; 128];
        bogus_dex[0..8].copy_from_slice(b"dex\n039\0");
        bogus_dex[32..36].copy_from_slice(&128u32.to_le_bytes());
        bogus_dex[40..44].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        bogus_dex[56..60].copy_from_slice(&0x7FFF_FFFFu32.to_le_bytes());
        bogus_dex[60..64].copy_from_slice(&0x1000_0000u32.to_le_bytes());
        assert!(DexFile::parse(&bogus_dex, "bad.dex", false).is_err());

        // Bogus Dalvik FillArrayData payload with giant count
        let code = dex::DexCodeItem {
            registers_size: 2,
            ins_size: 0,
            outs_size: 0,
            insns: vec![0x0300, 8, 0xFFFF, 0x7FFF, 1, 2],
            tries: Vec::new(),
            debug: None,
        };
        let empty_dex = DexFile {
            name: "empty.dex".into(),
            version: "035".into(),
            is_odex: false,
            strings: Vec::new(),
            types: Vec::new(),
            protos: Vec::new(),
            fields: Vec::new(),
            methods: Vec::new(),
            call_sites: Vec::new(),
            method_handles: Vec::new(),
            classes: Vec::new(),
        };
        let (_, payloads) = dalvik::disassemble_code(&empty_dex, &code, None);
        assert!(payloads.contains_key(&0));
    }

    #[test]
    fn decodes_kotlin_sealed_and_nullable_metadata() {
        fn varint(mut v: u64) -> Vec<u8> {
            let mut out = Vec::new();
            loop {
                let mut b = (v & 0x7F) as u8;
                v >>= 7;
                if v != 0 {
                    b |= 0x80;
                }
                out.push(b);
                if v == 0 {
                    break;
                }
            }
            out
        }
        fn field_bytes(num: u32, data: &[u8]) -> Vec<u8> {
            let mut out = varint(u64::from((num << 3) | 2));
            out.extend(varint(data.len() as u64));
            out.extend_from_slice(data);
            out
        }
        fn field_varint(num: u32, v: u64) -> Vec<u8> {
            let mut out = varint(u64::from(num << 3));
            out.extend(varint(v));
            out
        }

        let d2 = vec![
            "com/zeus/Result".into(),    // 0
            "kotlin/String".into(),      // 1
            "fetch".into(),              // 2
            "token".into(),              // 3
            "com/zeus/Result$Ok".into(), // 4
        ];
        // Type: nullable=true (field 1 = 1), class_name=1 (field 9 = 1)
        let mut ty = field_varint(1, 1);
        ty.extend(field_varint(9, 1));
        // ValueParam: flags=0x02 (default), name=3 ("token"), type=ty
        let mut vp = field_varint(1, 0x02);
        vp.extend(field_varint(2, 3));
        vp.extend(field_bytes(3, &ty));
        // Function: flags=0x400 (suspend), name=2 ("fetch"), value_param=vp
        let mut fn_msg = field_varint(1, 0x400);
        fn_msg.extend(field_varint(6, 2));
        fn_msg.extend(field_bytes(8, &vp));
        // Class: flags = 3 << 4 (SEALED), fq_name=0, function=fn_msg, sealed_subclass=4
        let mut cls_msg = field_varint(1, 3 << 4);
        cls_msg.extend(field_varint(2, 0));
        cls_msg.extend(field_bytes(9, &fn_msg));
        cls_msg.extend(field_varint(16, 4));

        // Escape-raw d1 format (`\u0000` + bytes)
        let raw_s: String = std::iter::once('\0')
            .chain(cls_msg.iter().map(|&b| char::from(b)))
            .collect();
        let meta = kotlin::decode_kotlin_metadata(1, vec![1, 9, 0], &[raw_s], &d2);
        assert!(meta.is_sealed);
        assert!(meta.has_coroutines);
        assert_eq!(meta.sealed_subclasses, vec!["com.zeus.Result$Ok"]);
        assert_eq!(meta.functions.len(), 1);
        assert!(meta.functions[0].is_suspend);
        assert!(meta.functions[0].param_details[0].is_nullable);
        assert!(meta.functions[0].param_details[0].has_default_value);
    }
}
