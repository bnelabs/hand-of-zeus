//! Pure-Rust Android APK native `.so` bundle discovery and JNI export indexer.

use crate::{artifact::read_zip_members_matching, binary};
use serde::{Deserialize, Serialize};
use zeus_core::arch::SymbolKind;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct JniExport {
    pub symbol: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub java_class: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub java_method: Option<String>,
    pub address: u64,
}

#[derive(Clone, Debug)]
pub struct ApkNativeLib {
    pub abi: String,
    pub path: String,
    pub basename: String,
    pub bytes: Vec<u8>,
    pub jni_exports: Vec<JniExport>,
}

/// Return `true` when `head` begins with a ZIP/APK header (`PK\x03\x04` or `PK\x05\x06`).
pub fn is_apk_or_zip(head: &[u8]) -> bool {
    head.starts_with(b"PK\x03\x04") || head.starts_with(b"PK\x05\x06")
}

fn abi_from_member_path(path: &str) -> Option<(&str, &str)> {
    let rest = path.strip_prefix("lib/")?;
    let (abi, file) = rest.split_once('/')?;
    if abi.is_empty() || !file.ends_with(".so") || file.contains('/') {
        return None;
    }
    Some((abi, file))
}

fn unmangle_jni_component(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len());
    let bytes = raw.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'_' && i + 1 < bytes.len() {
            match bytes[i + 1] {
                b'1' => {
                    out.push('_');
                    i += 2;
                    continue;
                }
                b'2' => {
                    out.push(';');
                    i += 2;
                    continue;
                }
                b'3' => {
                    out.push('[');
                    i += 2;
                    continue;
                }
                b'0' if i + 5 < bytes.len() => {
                    if let Ok(hex) = std::str::from_utf8(&bytes[i + 2..i + 6])
                        && let Ok(code) = u16::from_str_radix(hex, 16)
                        && let Some(ch) = char::from_u32(u32::from(code))
                    {
                        out.push(ch);
                        i += 6;
                        continue;
                    }
                }
                _ => {}
            }
        }
        out.push(bytes[i] as char);
        i += 1;
    }
    out
}

/// Decode a JNI native export symbol (`Java_<pkg>_<cls>_<method>[__<sig>]` or `JNI_OnLoad`).
pub fn decode_jni_name(symbol: &str) -> Option<(String, String)> {
    if symbol == "JNI_OnLoad" || symbol == "JNI_OnUnload" {
        return Some(("JNI".into(), symbol.into()));
    }
    let body = symbol.strip_prefix("Java_")?;
    let core = body.split("__").next().unwrap_or(body);
    // Find the rightmost `_` separating class from method (not an escape `_0`/`_1`/`_2`/`_3`).
    let bytes = core.as_bytes();
    let split_idx = (1..bytes.len().saturating_sub(1))
        .rev()
        .find(|&i| bytes[i] == b'_' && !matches!(bytes[i + 1], b'0' | b'1' | b'2' | b'3'))?;
    let cls_raw = &core[..split_idx];
    let method_raw = &core[split_idx + 1..];
    if cls_raw.is_empty() || method_raw.is_empty() {
        return None;
    }
    let class_name = unmangle_jni_component(cls_raw).replace('_', ".");
    let method_name = unmangle_jni_component(method_raw);
    Some((class_name, method_name))
}

/// List available native ABIs present under `lib/<abi>/*.so` in an APK byte slice.
pub fn list_apk_abis(bytes: &[u8]) -> Result<Vec<String>, String> {
    let mut abis = Vec::new();
    if let Some(report) = crate::artifact::inspect(bytes) {
        for entry in report.entries {
            if let Some((abi, _)) = abi_from_member_path(&entry.name)
                && !abis.iter().any(|existing| existing == abi)
            {
                abis.push(abi.to_owned());
            }
        }
    }
    if abis.is_empty() {
        let members = read_zip_members_matching(bytes, |p| abi_from_member_path(p).is_some())?;
        for (path, _) in members {
            if let Some((abi, _)) = abi_from_member_path(&path)
                && !abis.iter().any(|existing| existing == abi)
            {
                abis.push(abi.to_owned());
            }
        }
    }
    Ok(abis)
}

/// Extract all `lib/<abi>/*.so` ELF libraries for the chosen ABI (defaulting to `arm64-v8a` -> `x86_64` -> `armeabi-v7a`).
pub fn extract_apk_native_libs(
    bytes: &[u8],
    requested_abi: Option<&str>,
) -> Result<Vec<ApkNativeLib>, String> {
    let available = list_apk_abis(bytes)?;
    if available.is_empty() {
        return Err("APK contains no native shared libraries under lib/<abi>/*.so.".into());
    }
    let chosen_abi = match requested_abi {
        Some(abi) => {
            if !available.iter().any(|a| a == abi) {
                return Err(format!(
                    "Requested APK ABI `{abi}` not found (available: {}).",
                    available.join(", ")
                ));
            }
            abi.to_owned()
        }
        None => ["arm64-v8a", "x86_64", "armeabi-v7a", "x86"]
            .iter()
            .find(|pref| available.iter().any(|a| a == *pref))
            .map(|s| (*s).to_owned())
            .unwrap_or_else(|| available[0].clone()),
    };

    let members = read_zip_members_matching(bytes, |p| {
        abi_from_member_path(p).is_some_and(|(abi, _)| abi == chosen_abi)
    })?;
    let mut libs = Vec::with_capacity(members.len());
    for (path, so_bytes) in members {
        let Some((abi, basename)) = abi_from_member_path(&path) else {
            continue;
        };
        let mut jni_exports = Vec::new();
        if let Ok(layout) = binary::parse(&so_bytes, None, None) {
            for sym in &layout.symbols {
                if sym.kind == SymbolKind::Import {
                    continue;
                }
                let Some(addr) = sym.address.filter(|&a| a != 0) else {
                    continue;
                };
                if let Some((cls, method)) = decode_jni_name(&sym.name) {
                    jni_exports.push(JniExport {
                        symbol: sym.name.clone(),
                        java_class: Some(cls),
                        java_method: Some(method),
                        address: addr,
                    });
                }
            }
        }
        libs.push(ApkNativeLib {
            abi: abi.to_owned(),
            path: path.clone(),
            basename: basename.to_owned(),
            bytes: so_bytes,
            jni_exports,
        });
    }
    Ok(libs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn stored_zip(entries: &[(&str, &[u8])]) -> Vec<u8> {
        let mut out = Vec::new();
        let mut central = Vec::new();
        for (name, data) in entries {
            let local_off = out.len() as u32;
            let name_bytes = name.as_bytes();
            let crc = crc32_simple(data);
            out.extend_from_slice(b"PK\x03\x04");
            out.extend_from_slice(&20u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes()); // stored
            out.extend_from_slice(&0u32.to_le_bytes());
            out.extend_from_slice(&crc.to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(data.len() as u32).to_le_bytes());
            out.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            out.extend_from_slice(&0u16.to_le_bytes());
            out.extend_from_slice(name_bytes);
            out.extend_from_slice(data);

            central.extend_from_slice(b"PK\x01\x02");
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&20u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&crc.to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(data.len() as u32).to_le_bytes());
            central.extend_from_slice(&(name_bytes.len() as u16).to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u16.to_le_bytes());
            central.extend_from_slice(&0u32.to_le_bytes());
            central.extend_from_slice(&local_off.to_le_bytes());
            central.extend_from_slice(name_bytes);
        }
        let cd_off = out.len() as u32;
        out.extend_from_slice(&central);
        out.extend_from_slice(b"PK\x05\x06");
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        out.extend_from_slice(&(central.len() as u32).to_le_bytes());
        out.extend_from_slice(&cd_off.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out
    }

    fn crc32_simple(data: &[u8]) -> u32 {
        let mut crc = 0xFFFF_FFFF_u32;
        for &b in data {
            crc ^= u32::from(b);
            for _ in 0..8 {
                let mask = (crc & 1).wrapping_neg();
                crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
            }
        }
        !crc
    }

    #[test]
    fn decodes_jni_names_and_extracts_apk_native_libs() {
        assert_eq!(
            decode_jni_name("Java_com_zeus_demo_Bridge_computeHash_1v2"),
            Some(("com.zeus.demo.Bridge".into(), "computeHash_v2".into()))
        );
        assert_eq!(
            decode_jni_name("JNI_OnLoad"),
            Some(("JNI".into(), "JNI_OnLoad".into()))
        );
        let apk = stored_zip(&[
            ("AndroidManifest.xml", b"manifest"),
            ("lib/arm64-v8a/libnative.so", b"\x7fELF"),
            ("lib/x86_64/libnative.so", b"\x7fELF"),
        ]);
        let abis = list_apk_abis(&apk).expect("abis");
        assert_eq!(abis, vec!["arm64-v8a", "x86_64"]);
        let libs = extract_apk_native_libs(&apk, None).expect("extract");
        assert_eq!(libs.len(), 1);
        assert_eq!(libs[0].abi, "arm64-v8a");
        assert_eq!(libs[0].basename, "libnative.so");
    }
}
