#![forbid(unsafe_code)]
//! Pure-Rust pattern & optional YARA-X scanning engine with a built-in
//! cryptography, credentials, and reverse-engineering capability rule pack.

use serde::{Deserialize, Serialize};
use zeus_core::arch::Layout;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct YaraOccurrence {
    pub identifier: String,
    pub file_offset: usize,
    pub address: Option<u64>,
    pub length: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct YaraHit {
    pub rule: String,
    pub namespace: String,
    pub tags: Vec<String>,
    pub occurrences: Vec<YaraOccurrence>,
}

#[cfg(feature = "yara")]
mod yara_x_backend {
    use super::*;
    use std::sync::OnceLock;

    const BUILTIN_RULES: &str = r#"
rule crypto_aes_sbox : crypto {
    strings:
        $sbox = { 63 7C 77 7B F2 6B 6F C5 30 01 67 2B FE D7 AB 76 }
        $inv_sbox = { 52 09 6A D5 30 36 A5 38 BF 40 A3 9E 81 F3 D7 FB }
    condition:
        any of them
}

rule crypto_sha256_constants : crypto {
    strings:
        $k_le = { 98 2F 8A 42 91 44 37 71 CF FB C0 B5 A5 DB B5 E9 }
        $k_be = { 42 8A 2F 98 71 37 44 91 B5 C0 FB CF E9 B5 DB A5 }
        $iv_le = { 67 E6 09 6A 85 AE 67 BB 72 F3 6E 3C 3A F5 4F A5 }
    condition:
        any of them
}

rule crypto_chacha_salsa : crypto {
    strings:
        $sigma = "expand 32-byte k" ascii
        $tau = "expand 16-byte k" ascii
    condition:
        any of them
}

rule crypto_crc32_ieee : crypto {
    strings:
        $tbl_le = { 00 00 00 00 96 30 07 77 2C 61 0E EE BA 51 09 99 }
        $tbl_be = { 00 00 00 00 77 07 30 96 EE 0E 61 2C 99 09 51 BA }
    condition:
        any of them
}

rule artifact_pem_private_key : credentials {
    strings:
        $rsa = "-----BEGIN RSA PRIVATE KEY-----" ascii
        $ec = "-----BEGIN EC PRIVATE KEY-----" ascii
        $pkcs8 = "-----BEGIN PRIVATE KEY-----" ascii
        $openssh = "-----BEGIN OPENSSH PRIVATE KEY-----" ascii
    condition:
        any of them
}

rule capability_anti_debug : security {
    strings:
        $win1 = "IsDebuggerPresent" ascii wide
        $win2 = "CheckRemoteDebuggerPresent" ascii wide
        $win3 = "NtQueryInformationProcess" ascii wide
        $unix1 = "PT_DENY_ATTACH" ascii
    condition:
        any of them
}

rule packer_upx_markers : packer {
    strings:
        $upx0 = "UPX0" ascii
        $upx1 = "UPX1" ascii
        $sig = "UPX!" ascii
    condition:
        $sig or ($upx0 and $upx1)
}
"#;

    static BUILTIN_COMPILED: OnceLock<Result<yara_x::Rules, String>> = OnceLock::new();

    fn compile_rules(source: &str) -> Result<yara_x::Rules, String> {
        let mut compiler = yara_x::Compiler::new();
        compiler
            .add_source(source)
            .map_err(|e| format!("YARA rule compilation failed: {e}"))?;
        Ok(compiler.build())
    }

    fn scan_with_rules(
        rules: &yara_x::Rules,
        bytes: &[u8],
        layout: Option<&Layout>,
    ) -> Result<Vec<YaraHit>, String> {
        let mut scanner = yara_x::Scanner::new(rules);
        let results = scanner
            .scan(bytes)
            .map_err(|e| format!("YARA scan failed: {e}"))?;
        let mut hits = Vec::new();
        for matched in results.matching_rules() {
            let mut occurrences = Vec::new();
            for pattern in matched.patterns() {
                let ident = pattern.identifier().to_owned();
                for m in pattern.matches().take(32) {
                    let range = m.range();
                    occurrences.push(YaraOccurrence {
                        identifier: ident.clone(),
                        file_offset: range.start,
                        address: layout.and_then(|l| l.address_at(range.start)),
                        length: range.len(),
                    });
                }
            }
            hits.push(YaraHit {
                rule: matched.identifier().to_owned(),
                namespace: matched.namespace().to_owned(),
                tags: matched.tags().map(|t| t.identifier().to_owned()).collect(),
                occurrences,
            });
        }
        Ok(hits)
    }

    pub(super) fn scan_builtin_impl(
        bytes: &[u8],
        layout: Option<&Layout>,
    ) -> Result<Vec<YaraHit>, String> {
        let rules = BUILTIN_COMPILED
            .get_or_init(|| compile_rules(BUILTIN_RULES))
            .as_ref()
            .map_err(Clone::clone)?;
        scan_with_rules(rules, bytes, layout)
    }

    pub(super) fn scan_custom_impl(
        bytes: &[u8],
        layout: Option<&Layout>,
        rule_source: &str,
    ) -> Result<Vec<YaraHit>, String> {
        let rules = compile_rules(rule_source)?;
        scan_with_rules(&rules, bytes, layout)
    }
}

#[cfg(not(feature = "yara"))]
mod lite_backend {
    use super::*;
    use memchr::memmem;

    fn find_pattern(
        bytes: &[u8],
        layout: Option<&Layout>,
        identifier: &str,
        needle: &[u8],
        out: &mut Vec<YaraOccurrence>,
    ) {
        for pos in memmem::find_iter(bytes, needle).take(32) {
            out.push(YaraOccurrence {
                identifier: identifier.to_owned(),
                file_offset: pos,
                address: layout.and_then(|l| l.address_at(pos)),
                length: needle.len(),
            });
        }
    }

    fn utf16le(ascii: &[u8]) -> Vec<u8> {
        let mut wide = Vec::with_capacity(ascii.len() * 2);
        for &b in ascii {
            wide.push(b);
            wide.push(0);
        }
        wide
    }

    fn find_ascii_or_wide(
        bytes: &[u8],
        layout: Option<&Layout>,
        identifier: &str,
        ascii: &[u8],
        out: &mut Vec<YaraOccurrence>,
    ) {
        let mut count = 0usize;
        for pos in memmem::find_iter(bytes, ascii) {
            if count >= 32 {
                break;
            }
            out.push(YaraOccurrence {
                identifier: identifier.to_owned(),
                file_offset: pos,
                address: layout.and_then(|l| l.address_at(pos)),
                length: ascii.len(),
            });
            count += 1;
        }
        if count < 32 {
            let wide = utf16le(ascii);
            for pos in memmem::find_iter(bytes, &wide) {
                if count >= 32 {
                    break;
                }
                out.push(YaraOccurrence {
                    identifier: identifier.to_owned(),
                    file_offset: pos,
                    address: layout.and_then(|l| l.address_at(pos)),
                    length: wide.len(),
                });
                count += 1;
            }
        }
    }

    pub(super) fn scan_builtin_impl(
        bytes: &[u8],
        layout: Option<&Layout>,
    ) -> Result<Vec<YaraHit>, String> {
        let mut hits = Vec::new();

        // 1. crypto_aes_sbox
        {
            let mut occ = Vec::new();
            find_pattern(
                bytes,
                layout,
                "$sbox",
                &[
                    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE,
                    0xD7, 0xAB, 0x76,
                ],
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$inv_sbox",
                &[
                    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81,
                    0xF3, 0xD7, 0xFB,
                ],
                &mut occ,
            );
            if !occ.is_empty() {
                hits.push(YaraHit {
                    rule: "crypto_aes_sbox".into(),
                    namespace: "default".into(),
                    tags: vec!["crypto".into()],
                    occurrences: occ,
                });
            }
        }

        // 2. crypto_sha256_constants
        {
            let mut occ = Vec::new();
            find_pattern(
                bytes,
                layout,
                "$k_le",
                &[
                    0x98, 0x2F, 0x8A, 0x42, 0x91, 0x44, 0x37, 0x71, 0xCF, 0xFB, 0xC0, 0xB5, 0xA5,
                    0xDB, 0xB5, 0xE9,
                ],
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$k_be",
                &[
                    0x42, 0x8A, 0x2F, 0x98, 0x71, 0x37, 0x44, 0x91, 0xB5, 0xC0, 0xFB, 0xCF, 0xE9,
                    0xB5, 0xDB, 0xA5,
                ],
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$iv_le",
                &[
                    0x67, 0xE6, 0x09, 0x6A, 0x85, 0xAE, 0x67, 0xBB, 0x72, 0xF3, 0x6E, 0x3C, 0x3A,
                    0xF5, 0x4F, 0xA5,
                ],
                &mut occ,
            );
            if !occ.is_empty() {
                hits.push(YaraHit {
                    rule: "crypto_sha256_constants".into(),
                    namespace: "default".into(),
                    tags: vec!["crypto".into()],
                    occurrences: occ,
                });
            }
        }

        // 3. crypto_chacha_salsa
        {
            let mut occ = Vec::new();
            find_pattern(bytes, layout, "$sigma", b"expand 32-byte k", &mut occ);
            find_pattern(bytes, layout, "$tau", b"expand 16-byte k", &mut occ);
            if !occ.is_empty() {
                hits.push(YaraHit {
                    rule: "crypto_chacha_salsa".into(),
                    namespace: "default".into(),
                    tags: vec!["crypto".into()],
                    occurrences: occ,
                });
            }
        }

        // 4. crypto_crc32_ieee
        {
            let mut occ = Vec::new();
            find_pattern(
                bytes,
                layout,
                "$tbl_le",
                &[
                    0x00, 0x00, 0x00, 0x00, 0x96, 0x30, 0x07, 0x77, 0x2C, 0x61, 0x0E, 0xEE, 0xBA,
                    0x51, 0x09, 0x99,
                ],
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$tbl_be",
                &[
                    0x00, 0x00, 0x00, 0x00, 0x77, 0x07, 0x30, 0x96, 0xEE, 0x0E, 0x61, 0x2C, 0x99,
                    0x09, 0x51, 0xBA,
                ],
                &mut occ,
            );
            if !occ.is_empty() {
                hits.push(YaraHit {
                    rule: "crypto_crc32_ieee".into(),
                    namespace: "default".into(),
                    tags: vec!["crypto".into()],
                    occurrences: occ,
                });
            }
        }

        // 5. artifact_pem_private_key
        {
            let mut occ = Vec::new();
            find_pattern(
                bytes,
                layout,
                "$rsa",
                b"-----BEGIN RSA PRIVATE KEY-----",
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$ec",
                b"-----BEGIN EC PRIVATE KEY-----",
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$pkcs8",
                b"-----BEGIN PRIVATE KEY-----",
                &mut occ,
            );
            find_pattern(
                bytes,
                layout,
                "$openssh",
                b"-----BEGIN OPENSSH PRIVATE KEY-----",
                &mut occ,
            );
            if !occ.is_empty() {
                hits.push(YaraHit {
                    rule: "artifact_pem_private_key".into(),
                    namespace: "default".into(),
                    tags: vec!["credentials".into()],
                    occurrences: occ,
                });
            }
        }

        // 6. capability_anti_debug
        {
            let mut occ = Vec::new();
            find_ascii_or_wide(bytes, layout, "$win1", b"IsDebuggerPresent", &mut occ);
            find_ascii_or_wide(
                bytes,
                layout,
                "$win2",
                b"CheckRemoteDebuggerPresent",
                &mut occ,
            );
            find_ascii_or_wide(
                bytes,
                layout,
                "$win3",
                b"NtQueryInformationProcess",
                &mut occ,
            );
            find_pattern(bytes, layout, "$unix1", b"PT_DENY_ATTACH", &mut occ);
            if !occ.is_empty() {
                hits.push(YaraHit {
                    rule: "capability_anti_debug".into(),
                    namespace: "default".into(),
                    tags: vec!["security".into()],
                    occurrences: occ,
                });
            }
        }

        // 7. packer_upx_markers (`$sig or ($upx0 and $upx1)`)
        {
            let mut upx0 = Vec::new();
            let mut upx1 = Vec::new();
            let mut sig = Vec::new();
            find_pattern(bytes, layout, "$upx0", b"UPX0", &mut upx0);
            find_pattern(bytes, layout, "$upx1", b"UPX1", &mut upx1);
            find_pattern(bytes, layout, "$sig", b"UPX!", &mut sig);
            if !sig.is_empty() || (!upx0.is_empty() && !upx1.is_empty()) {
                let mut occ = Vec::new();
                occ.extend(upx0);
                occ.extend(upx1);
                occ.extend(sig);
                hits.push(YaraHit {
                    rule: "packer_upx_markers".into(),
                    namespace: "default".into(),
                    tags: vec!["packer".into()],
                    occurrences: occ,
                });
            }
        }

        Ok(hits)
    }

    pub(super) fn scan_custom_impl(
        _bytes: &[u8],
        _layout: Option<&Layout>,
        _rule_source: &str,
    ) -> Result<Vec<YaraHit>, String> {
        Err(
            "Custom YARA-X rule compilation is disabled in this build; rebuild with `--features yara` to enable YARA-X."
                .into(),
        )
    }
}

/// Scan bytes with Hand of Zeus's built-in rule pack (YARA-X when `yara` feature is enabled,
/// lightweight `memchr::memmem` matcher otherwise).
pub fn scan_builtin(bytes: &[u8], layout: Option<&Layout>) -> Result<Vec<YaraHit>, String> {
    #[cfg(feature = "yara")]
    {
        yara_x_backend::scan_builtin_impl(bytes, layout)
    }
    #[cfg(not(feature = "yara"))]
    {
        lite_backend::scan_builtin_impl(bytes, layout)
    }
}

/// Compile and run custom YARA-X rule source text against `bytes`.
pub fn scan_custom(
    bytes: &[u8],
    layout: Option<&Layout>,
    rule_source: &str,
) -> Result<Vec<YaraHit>, String> {
    #[cfg(feature = "yara")]
    {
        yara_x_backend::scan_custom_impl(bytes, layout, rule_source)
    }
    #[cfg(not(feature = "yara"))]
    {
        lite_backend::scan_custom_impl(bytes, layout, rule_source)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn builtin_yara_detects_aes_sbox_chacha_and_pem_key() {
        let mut payload = Vec::new();
        payload.extend_from_slice(b"header padding ");
        payload.extend_from_slice(&[
            0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7,
            0xAB, 0x76,
        ]);
        payload.extend_from_slice(b" expand 32-byte k ");
        payload.extend_from_slice(b"-----BEGIN PRIVATE KEY-----");

        let hits = scan_builtin(&payload, None).unwrap();
        let names: Vec<&str> = hits.iter().map(|h| h.rule.as_str()).collect();
        assert!(names.contains(&"crypto_aes_sbox"), "{names:?}");
        assert!(names.contains(&"crypto_chacha_salsa"), "{names:?}");
        assert!(names.contains(&"artifact_pem_private_key"), "{names:?}");
    }

    #[cfg(feature = "yara")]
    #[test]
    fn custom_yara_rule_scans_with_exact_offsets() {
        let rule = r#"rule find_zeus { strings: $a = "ZEUS_MAGIC" condition: $a }"#;
        let hits = scan_custom(b"01234ZEUS_MAGIC999", None, rule).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "find_zeus");
        assert_eq!(hits[0].occurrences[0].file_offset, 5);
        assert_eq!(hits[0].occurrences[0].length, 10);
    }

    #[cfg(not(feature = "yara"))]
    #[test]
    fn custom_yara_reports_feature_gate_honestly_when_disabled() {
        let err = scan_custom(b"abc", None, "rule r { condition: true }").unwrap_err();
        assert!(err.contains("--features yara"), "{err}");
    }
}
