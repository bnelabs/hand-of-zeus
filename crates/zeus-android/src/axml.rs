//! Pure-Rust Android Binary AXML (`AndroidManifest.xml`) decoder.

use crate::arsc::{
    RES_STRING_POOL_TYPE, RES_XML_CDATA_TYPE, RES_XML_END_ELEMENT_TYPE, RES_XML_END_NAMESPACE_TYPE,
    RES_XML_RESOURCE_MAP_TYPE, RES_XML_START_ELEMENT_TYPE, RES_XML_START_NAMESPACE_TYPE,
    RES_XML_TYPE, ResourceTable, decode_res_value, parse_string_pool, read_chunk_header, read_i32,
    read_u16, read_u32,
};
use serde::{Deserialize, Serialize};
use std::fmt::Write;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ManifestComponent {
    pub kind: String,
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exported: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub permission: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intent_actions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub intent_categories: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AndroidManifest {
    pub package: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_code: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub version_name: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub min_sdk: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub target_sdk: Option<String>,
    #[serde(default)]
    pub debuggable: bool,
    #[serde(default)]
    pub allow_backup: bool,
    #[serde(default = "default_true")]
    pub extract_native_libs: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub application_name: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub permissions: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub components: Vec<ManifestComponent>,
    pub xml: String,
}

fn default_true() -> bool {
    true
}

impl AndroidManifest {
    pub fn parse(bytes: &[u8], resources: Option<&ResourceTable>) -> Result<Self, String> {
        // Support plain-text XML fallback gracefully if a fixture/APK provides text manifest.
        if bytes.trim_ascii_start().starts_with(b"<") {
            let text = String::from_utf8_lossy(bytes).into_owned();
            return Ok(Self {
                xml: text,
                ..Self::default()
            });
        }
        let (ct, hdr_size, total_size) = read_chunk_header(bytes, 0)?;
        if ct != RES_XML_TYPE {
            return Err("Not a valid Android binary XML (AXML) chunk.".into());
        }
        let bound = (total_size as usize).min(bytes.len());
        let mut pool: Vec<String> = Vec::new();
        let mut res_map: Vec<u32> = Vec::new();
        let mut namespaces: Vec<(String, String)> = Vec::new();
        let mut ns_emitted = false;
        let mut xml = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n");
        let mut indent = 0usize;
        let mut manifest = Self {
            extract_native_libs: true,
            ..Self::default()
        };
        let mut current_component: Option<ManifestComponent> = None;
        let mut in_intent_filter = false;

        let mut pos = (hdr_size as usize).max(8);
        let mut chunk_guard = 0usize;
        while pos + 8 <= bound && chunk_guard < 65_536 && xml.len() < 2 * 1024 * 1024 {
            chunk_guard += 1;
            let (chunk_type, chunk_hdr, chunk_size) = read_chunk_header(bytes, pos)?;
            let cend = pos.saturating_add(chunk_size as usize).min(bound);
            if cend <= pos || (chunk_hdr as usize) < 8 || chunk_size < 8 {
                break;
            }
            let chunk = &bytes[pos..cend];
            match chunk_type {
                RES_STRING_POOL_TYPE => {
                    if let Ok(parsed_pool) = parse_string_pool(chunk) {
                        pool = parsed_pool;
                    }
                }
                RES_XML_RESOURCE_MAP_TYPE => {
                    let count = ((chunk.len().saturating_sub(8)) / 4).min(65_536);
                    res_map.reserve(count);
                    for i in 0..count {
                        if let Some(id) = read_u32(chunk, 8 + i * 4) {
                            res_map.push(id);
                        }
                    }
                }
                RES_XML_START_NAMESPACE_TYPE => {
                    if chunk.len() >= 24 && namespaces.len() < 64 {
                        let prefix_idx = read_i32(chunk, 16).unwrap_or(-1);
                        let uri_idx = read_i32(chunk, 20).unwrap_or(-1);
                        let prefix = pool_get(&pool, prefix_idx).unwrap_or("android").to_owned();
                        let uri = pool_get(&pool, uri_idx)
                            .unwrap_or("http://schemas.android.com/apk/res/android")
                            .to_owned();
                        namespaces.push((prefix, uri));
                    }
                }
                RES_XML_END_NAMESPACE_TYPE => {
                    if chunk.len() >= 24 {
                        let prefix_idx = read_i32(chunk, 16).unwrap_or(-1);
                        if let Some(prefix) = pool_get(&pool, prefix_idx)
                            && let Some(idx) = namespaces.iter().rposition(|(p, _)| p == prefix)
                        {
                            namespaces.remove(idx);
                        }
                    }
                }
                RES_XML_START_ELEMENT_TYPE => {
                    if chunk.len() >= 36 {
                        let ns_idx = read_i32(chunk, 16).unwrap_or(-1);
                        let name_idx = read_i32(chunk, 20).unwrap_or(-1);
                        let attr_start = read_u16(chunk, 24).unwrap_or(20) as usize;
                        let attr_size = read_u16(chunk, 26).unwrap_or(20).max(20) as usize;
                        let attr_count =
                            (read_u16(chunk, 28).unwrap_or(0) as usize).min(chunk.len() / 20);
                        let tag = pool_get(&pool, name_idx).unwrap_or("node").to_owned();
                        let elem_ns = ns_prefix(&pool, &namespaces, ns_idx);

                        let pad = "  ".repeat(indent.min(64));
                        let _ = write!(xml, "{pad}<");
                        if let Some(p) = elem_ns {
                            let _ = write!(xml, "{p}:");
                        }
                        xml.push_str(&tag);
                        if !ns_emitted && indent == 0 {
                            ns_emitted = true;
                            for (p, u) in &namespaces {
                                let _ = write!(xml, " xmlns:{p}=\"{}\"", escape_xml(u));
                            }
                        }

                        let attr_base = 16usize.saturating_add(attr_start);
                        let mut attrs: Vec<(String, String)> = Vec::with_capacity(attr_count);
                        for i in 0..attr_count {
                            let Some(off) = attr_base.checked_add(i.saturating_mul(attr_size))
                            else {
                                break;
                            };
                            if off + 20 > chunk.len() {
                                break;
                            }
                            let a_ns = read_i32(chunk, off).unwrap_or(-1);
                            let a_name_idx = read_i32(chunk, off + 4).unwrap_or(-1);
                            let raw_val_idx = read_i32(chunk, off + 8).unwrap_or(-1);
                            let mut a_name = pool_get(&pool, a_name_idx)
                                .filter(|s| !s.is_empty())
                                .map(str::to_owned)
                                .unwrap_or_else(|| {
                                    usize::try_from(a_name_idx)
                                        .ok()
                                        .and_then(|idx| res_map.get(idx))
                                        .map(|id| android_attr_name(*id))
                                        .unwrap_or_else(|| format!("attr_{a_name_idx}"))
                                });
                            if let Some(p) = ns_prefix(&pool, &namespaces, a_ns)
                                && !a_name.contains(':')
                            {
                                a_name = format!("{p}:{a_name}");
                            }
                            let a_val = pool_get(&pool, raw_val_idx)
                                .map(|raw| {
                                    if let Some(hex) = raw.strip_prefix('@')
                                        && let Ok(id) = u32::from_str_radix(hex, 16)
                                        && let Some(e) = resources.and_then(|t| t.resolve(id))
                                    {
                                        return format!("@{}/{}", e.type_name, e.name);
                                    }
                                    raw.to_owned()
                                })
                                .or_else(|| decode_res_value(chunk, off + 12, &pool, resources))
                                .unwrap_or_default();
                            let _ = write!(xml, " {a_name}=\"{}\"", escape_xml(&a_val));
                            attrs.push((a_name, a_val));
                        }
                        xml.push_str(">\n");
                        indent = indent.saturating_add(1).min(64);

                        update_manifest_model(
                            &tag,
                            &attrs,
                            &mut manifest,
                            &mut current_component,
                            &mut in_intent_filter,
                        );
                    }
                }
                RES_XML_END_ELEMENT_TYPE => {
                    if chunk.len() >= 24 {
                        let ns_idx = read_i32(chunk, 16).unwrap_or(-1);
                        let name_idx = read_i32(chunk, 20).unwrap_or(-1);
                        let tag = pool_get(&pool, name_idx).unwrap_or("node");
                        indent = indent.saturating_sub(1);
                        let pad = "  ".repeat(indent);
                        if let Some(p) = ns_prefix(&pool, &namespaces, ns_idx) {
                            let _ = writeln!(xml, "{pad}</{p}:{tag}>");
                        } else {
                            let _ = writeln!(xml, "{pad}</{tag}>");
                        }
                        if tag == "intent-filter" {
                            in_intent_filter = false;
                        } else if matches!(
                            tag,
                            "activity" | "activity-alias" | "service" | "receiver" | "provider"
                        ) && let Some(comp) = current_component.take()
                        {
                            manifest.components.push(comp);
                        }
                    }
                }
                RES_XML_CDATA_TYPE if chunk.len() >= 28 => {
                    let data_idx = read_i32(chunk, 16).unwrap_or(-1);
                    if let Some(text) = pool_get(&pool, data_idx) {
                        let pad = "  ".repeat(indent);
                        let _ = writeln!(xml, "{pad}{}", escape_xml(text));
                    }
                }
                _ => {}
            }
            pos = cend;
        }
        if let Some(comp) = current_component.take() {
            manifest.components.push(comp);
        }
        manifest.xml = xml;
        Ok(manifest)
    }
}

fn update_manifest_model(
    tag: &str,
    attrs: &[(String, String)],
    manifest: &mut AndroidManifest,
    current_component: &mut Option<ManifestComponent>,
    in_intent_filter: &mut bool,
) {
    let find_attr = |key: &str| -> Option<String> {
        let suffix = format!(":{key}");
        attrs
            .iter()
            .find(|(k, _)| k == key || k.ends_with(&suffix))
            .map(|(_, v)| v.clone())
    };
    match tag {
        "manifest" => {
            if let Some(pkg) = find_attr("package") {
                manifest.package = pkg;
            }
            manifest.version_code = find_attr("versionCode");
            manifest.version_name = find_attr("versionName");
        }
        "uses-sdk" => {
            manifest.min_sdk = find_attr("minSdkVersion");
            manifest.target_sdk = find_attr("targetSdkVersion");
        }
        "uses-permission" | "uses-permission-sdk-23" => {
            if let Some(name) = find_attr("name")
                && !manifest.permissions.contains(&name)
            {
                manifest.permissions.push(name);
            }
        }
        "application" => {
            if let Some(v) = find_attr("debuggable") {
                manifest.debuggable = v == "true" || v == "1";
            }
            if let Some(v) = find_attr("allowBackup") {
                manifest.allow_backup = v == "true" || v == "1";
            }
            if let Some(v) = find_attr("extractNativeLibs") {
                manifest.extract_native_libs = v == "true" || v == "1";
            }
            manifest.application_name = find_attr("name");
        }
        "activity" | "activity-alias" | "service" | "receiver" | "provider" => {
            let exported = find_attr("exported").map(|v| v == "true" || v == "1");
            *current_component = Some(ManifestComponent {
                kind: tag.to_owned(),
                name: find_attr("name").unwrap_or_default(),
                exported,
                permission: find_attr("permission"),
                intent_actions: Vec::new(),
                intent_categories: Vec::new(),
            });
        }
        "intent-filter" => {
            *in_intent_filter = true;
        }
        "action" if *in_intent_filter => {
            if let (Some(comp), Some(name)) = (current_component.as_mut(), find_attr("name")) {
                comp.intent_actions.push(name);
            }
        }
        "category" if *in_intent_filter => {
            if let (Some(comp), Some(name)) = (current_component.as_mut(), find_attr("name")) {
                comp.intent_categories.push(name);
            }
        }
        _ => {}
    }
}

fn pool_get(pool: &[String], idx: i32) -> Option<&str> {
    if idx < 0 {
        None
    } else {
        pool.get(idx as usize).map(String::as_str)
    }
}

fn ns_prefix<'a>(
    pool: &[String],
    namespaces: &'a [(String, String)],
    ns_idx: i32,
) -> Option<&'a str> {
    let uri = pool_get(pool, ns_idx)?;
    namespaces
        .iter()
        .rev()
        .find(|(_, u)| u == uri)
        .map(|(p, _)| p.as_str())
}

fn escape_xml(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn android_attr_name(res_id: u32) -> String {
    match res_id {
        0x0101_0003 => "name".into(),
        0x0101_0006 => "permission".into(),
        0x0101_000e => "enabled".into(),
        0x0101_000f => "debuggable".into(),
        0x0101_0010 => "exported".into(),
        0x0101_020c => "minSdkVersion".into(),
        0x0101_021b => "versionCode".into(),
        0x0101_021c => "versionName".into(),
        0x0101_0270 => "targetSdkVersion".into(),
        0x0101_0280 => "allowBackup".into(),
        0x0101_04ea => "extractNativeLibs".into(),
        _ => format!("attr_0x{res_id:08X}"),
    }
}
