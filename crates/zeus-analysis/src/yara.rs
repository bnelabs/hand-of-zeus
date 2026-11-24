//! Pure-Rust YARA-X scanning engine with a built-in cryptography,
//! credentials, and reverse-engineering capability rule pack.

use serde::{Deserialize, Serialize};
use std::sync::OnceLock;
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

/// Scan bytes with Hand of Zeus's built-in pure-Rust YARA-X rule pack.
pub fn scan_builtin(bytes: &[u8], layout: Option<&Layout>) -> Result<Vec<YaraHit>, String> {
    let rules = BUILTIN_COMPILED
        .get_or_init(|| compile_rules(BUILTIN_RULES))
        .as_ref()
        .map_err(Clone::clone)?;
    scan_with_rules(rules, bytes, layout)
}

/// Compile and run custom YARA-X rule source text against `bytes`.
pub fn scan_custom(
    bytes: &[u8],
    layout: Option<&Layout>,
    rule_source: &str,
) -> Result<Vec<YaraHit>, String> {
    let rules = compile_rules(rule_source)?;
    scan_with_rules(&rules, bytes, layout)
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

    #[test]
    fn custom_yara_rule_scans_with_exact_offsets() {
        let rule = r#"rule find_zeus { strings: $a = "ZEUS_MAGIC" condition: $a }"#;
        let hits = scan_custom(b"01234ZEUS_MAGIC999", None, rule).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].rule, "find_zeus");
        assert_eq!(hits[0].occurrences[0].file_offset, 5);
        assert_eq!(hits[0].occurrences[0].length, 10);
    }
}
