//! Pure-Rust FLIRT-style masked byte-pattern matcher (`.zsig`) and
//! compiler / runtime / packer fingerprinting.

use memchr::memchr_iter;
use serde::{Deserialize, Serialize};
use zeus_core::arch::Layout;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureRule {
    pub name: String,
    pub category: String,
    pub pattern: String,
    pub bytes: Vec<Option<u8>>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SignatureHit {
    pub name: String,
    pub category: String,
    pub file_offset: usize,
    pub address: Option<u64>,
    pub length: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct BinaryFingerprint {
    pub languages: Vec<String>,
    pub compilers: Vec<String>,
    pub packers: Vec<String>,
    pub mitigations: Vec<String>,
}

impl SignatureRule {
    /// Parse a space-separated hex pattern with `??` wildcards, e.g. `"55 48 89 E5 ?? ?? 48 83 EC"`.
    pub fn parse(
        name: impl Into<String>,
        category: impl Into<String>,
        pattern: &str,
    ) -> Result<Self, String> {
        let mut bytes = Vec::new();
        for token in pattern.split_whitespace() {
            if token == "??" || token == "?" {
                bytes.push(None);
            } else if token.len() == 2 {
                let value = u8::from_str_radix(token, 16)
                    .map_err(|_| format!("Invalid hex byte `{token}` in signature pattern."))?;
                bytes.push(Some(value));
            } else {
                return Err(format!(
                    "Invalid pattern token `{token}` (expected 2 hex chars or `??`)."
                ));
            }
        }
        if bytes.is_empty() || bytes.iter().all(Option::is_none) {
            return Err("Signature pattern must include at least one concrete byte.".into());
        }
        Ok(Self {
            name: name.into(),
            category: category.into(),
            pattern: pattern.trim().to_owned(),
            bytes,
        })
    }
}

/// Built-in `.zsig` signature database for common prologues, thunks, and runtime stubs.
pub fn builtin_signatures() -> Vec<SignatureRule> {
    let defs = [
        ("x86_64.sysv_frame_prologue", "prologue", "55 48 89 E5"),
        (
            "x86_64.cet_endbr64_prologue",
            "prologue",
            "F3 0F 1E FA 55 48 89 E5",
        ),
        (
            "x86_64.msvc_hotpatch_prologue",
            "prologue",
            "48 89 5C 24 ?? 57 48 83 EC ??",
        ),
        (
            "arm64.stp_fp_lr_prologue",
            "prologue",
            "FD 7B ?? A9 FD ?? 00 91",
        ),
        ("arm64.pacibsp_prologue", "prologue", "7F 23 03 D5"),
        ("thumb.push_lr_prologue", "prologue", "?? B5"),
        ("upx.magic_header", "packer", "55 50 58 21"),
        ("pyinstaller.cookie", "packer", "4D 45 49 0C 0B 0A 0B 0E"),
    ];
    defs.into_iter()
        .filter_map(|(name, cat, pat)| SignatureRule::parse(name, cat, pat).ok())
        .collect()
}

/// Scan `bytes` for all occurrences of `rules` (bounded to `max_hits` total hits).
pub fn scan_signatures(
    bytes: &[u8],
    layout: Option<&Layout>,
    rules: &[SignatureRule],
    max_hits: usize,
) -> Vec<SignatureHit> {
    let mut hits = Vec::new();
    for rule in rules {
        if hits.len() >= max_hits {
            break;
        }
        let Some((anchor_pos, anchor_byte)) = rule
            .bytes
            .iter()
            .enumerate()
            .find_map(|(idx, b)| b.map(|v| (idx, v)))
        else {
            continue;
        };
        let pat_len = rule.bytes.len();
        if bytes.len() < pat_len {
            continue;
        }
        for found in memchr_iter(anchor_byte, bytes) {
            if found < anchor_pos {
                continue;
            }
            let start = found - anchor_pos;
            if start + pat_len > bytes.len() {
                break;
            }
            let matched = rule
                .bytes
                .iter()
                .enumerate()
                .all(|(i, expected)| expected.is_none_or(|b| bytes[start + i] == b));
            if matched {
                hits.push(SignatureHit {
                    name: rule.name.clone(),
                    category: rule.category.clone(),
                    file_offset: start,
                    address: layout.and_then(|l| l.address_at(start)),
                    length: pat_len,
                });
                if hits.len() >= max_hits {
                    break;
                }
            }
        }
    }
    hits.sort_by_key(|h| (h.file_offset, h.name.clone()));
    hits
}

/// Fingerprint source language, toolchain, packer, and basic hardening indicators.
pub fn fingerprint_binary(bytes: &[u8], layout: &Layout) -> BinaryFingerprint {
    let mut fp = BinaryFingerprint::default();
    let has_section = |needle: &str| layout.sections.iter().any(|s| s.name.contains(needle));
    let has_symbol = |needle: &str| layout.symbols.iter().any(|s| s.name.contains(needle));
    let has_bytes = |needle: &[u8]| memchr::memmem::find(bytes, needle).is_some();

    // Languages & runtimes
    if has_section(".rustc")
        || has_symbol("rust_begin_unwind")
        || has_bytes(b"core::panicking")
        || has_bytes(b"rustc/")
    {
        fp.languages.push("Rust".into());
    }
    if has_section("gopclntab") || has_bytes(b"Go buildinfo") || has_bytes(b"go.buildid") {
        fp.languages.push("Go".into());
    }
    if has_section("swift5_") || has_symbol("swift_allocObject") {
        fp.languages.push("Swift".into());
    }
    if has_section("objc_") || has_symbol("objc_msgSend") {
        fp.languages.push("Objective-C".into());
    }
    if layout
        .symbols
        .iter()
        .any(|s| s.name.starts_with("_Z") || s.name.starts_with("__Z") || s.name.starts_with('?'))
    {
        fp.languages.push("C++".into());
    }
    if fp.languages.is_empty() && layout.bits > 0 {
        fp.languages.push("C / Native".into());
    }

    // Compilers
    if has_bytes(b"Apple clang") || has_bytes(b"clang version") {
        fp.compilers.push("Clang / LLVM".into());
    }
    if has_bytes(b"GCC: (") {
        fp.compilers.push("GCC".into());
    }
    if has_bytes(b"Rich") && layout.format == "PE" {
        fp.compilers.push("MSVC (Rich header)".into());
    }

    // Packers & bundlers
    if has_section("UPX") || has_bytes(b"UPX!") {
        fp.packers.push("UPX".into());
    }
    if has_bytes(b"MEI\x0c\x0b\x0a\x0b\x0e") {
        fp.packers.push("PyInstaller".into());
    }

    // Hardening indicators
    if has_symbol("__stack_chk_fail") || has_symbol("__security_check_cookie") {
        fp.mitigations.push("Stack Canary".into());
    }
    if has_bytes(&[0xf3, 0x0f, 0x1e, 0xfa]) || has_bytes(&[0x7f, 0x23, 0x03, 0xd5]) {
        fp.mitigations.push("CFI / PAC / CET".into());
    }
    if layout
        .sections
        .iter()
        .all(|s| !(s.executable && s.writable))
        && layout.sections.iter().any(|s| s.executable)
    {
        fp.mitigations.push("W^X Segments".into());
    }

    fp
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn masked_zsig_matches_wildcards_with_exact_offsets() {
        let rule = SignatureRule::parse("demo.sig", "test", "55 ?? 89 E5").unwrap();
        let data = [0x00, 0x55, 0x48, 0x89, 0xE5, 0xC3, 0x55, 0x99, 0x89, 0xE5];
        let hits = scan_signatures(&data, None, &[rule], 16);
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].file_offset, 1);
        assert_eq!(hits[1].file_offset, 6);
    }
}
