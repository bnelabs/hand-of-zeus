//! Pure-Rust IDA FLIRT `.pat` signature parser, FLAIR CCITT-16 CRC engine,
//! and function-level matcher.

use crate::analysis::Analysis;
use serde::{Deserialize, Serialize};

/// Parsed entry from an IDA FLIRT `.pat` text database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlirtPattern {
    pub leading: Vec<Option<u8>>,
    pub crc_len: u8,
    pub crc16: u16,
    pub total_len: u16,
    pub primary_name: String,
    pub public_names: Vec<(u16, String)>,
    pub tail: Vec<Option<u8>>,
}

/// Matched function hit produced by [`match_flirt_patterns`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlirtMatch {
    pub address: u64,
    pub function_name: String,
    pub matched_symbol: String,
    pub pattern_len: u16,
    pub crc_verified: bool,
}

/// Standard IDA FLAIR CRC16-CCITT (`0x8408` reflected polynomial, init `0xFFFF`,
/// bitwise-inverted and byte-swapped output).
pub fn flirt_crc16(data: &[u8]) -> u16 {
    if data.is_empty() {
        return 0;
    }
    let mut crc: u16 = 0xFFFF;
    for &byte in data {
        let mut cur = u16::from(byte);
        for _ in 0..8 {
            if ((crc ^ cur) & 1) != 0 {
                crc = (crc >> 1) ^ 0x8408;
            } else {
                crc >>= 1;
            }
            cur >>= 1;
        }
    }
    (!crc).swap_bytes()
}

fn is_masked_hex_token(tok: &str) -> bool {
    let (chunks, rem) = tok.as_bytes().as_chunks::<2>();
    !chunks.is_empty()
        && rem.is_empty()
        && chunks
            .iter()
            .all(|pair| pair == b".." || pair.iter().all(|b| b.is_ascii_hexdigit()))
}

fn parse_masked_hex(tok: &str) -> Result<Vec<Option<u8>>, String> {
    let (chunks, rem) = tok.as_bytes().as_chunks::<2>();
    if chunks.is_empty() || !rem.is_empty() {
        return Err(format!("Invalid FLIRT byte pattern length in `{tok}`."));
    }
    let mut out = Vec::with_capacity(chunks.len());
    for pair in chunks {
        if pair == b".." {
            out.push(None);
        } else {
            let s = std::str::from_utf8(pair).map_err(|_| "Non-UTF8 hex pair".to_owned())?;
            let val =
                u8::from_str_radix(s, 16).map_err(|_| format!("Invalid FLIRT hex byte `{s}`"))?;
            out.push(Some(val));
        }
    }
    Ok(out)
}

/// Parse an IDA FLIRT `.pat` signature database into structured [`FlirtPattern`] rules.
pub fn parse_pat_file(source: &str) -> Result<Vec<FlirtPattern>, String> {
    let mut patterns = Vec::new();
    for (line_no, raw_line) in source.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') || line == "---" {
            continue;
        }
        let tokens: Vec<&str> = line.split_whitespace().collect();
        if tokens.len() < 6 {
            return Err(format!(
                "FLIRT .pat line {}: expected at least 6 whitespace fields, got {}",
                line_no + 1,
                tokens.len()
            ));
        }
        let leading = parse_masked_hex(tokens[0])?;
        let crc_len = u8::from_str_radix(tokens[1], 16).map_err(|_| {
            format!(
                "FLIRT line {}: invalid CRC length `{}`",
                line_no + 1,
                tokens[1]
            )
        })?;
        let crc16 = u16::from_str_radix(tokens[2], 16)
            .map_err(|_| format!("FLIRT line {}: invalid CRC16 `{}`", line_no + 1, tokens[2]))?;
        let total_len = u16::from_str_radix(tokens[3], 16).map_err(|_| {
            format!(
                "FLIRT line {}: invalid total length `{}`",
                line_no + 1,
                tokens[3]
            )
        })?;

        let mut public_names = Vec::new();
        let mut tail = Vec::new();
        let mut i = 4usize;
        while i < tokens.len() {
            let tok = tokens[i];
            if let Some(off_hex) = tok.strip_prefix(':') {
                let off = u16::from_str_radix(off_hex.trim_start_matches('+'), 16).unwrap_or(0);
                if let Some(&name) = tokens.get(i + 1) {
                    public_names.push((off, name.to_owned()));
                    i += 2;
                    continue;
                }
            } else if tok.starts_with('^') || tok.starts_with('@') {
                if tokens.get(i + 1).is_some() {
                    i += 2;
                    continue;
                }
            } else if i + 1 == tokens.len() && is_masked_hex_token(tok) {
                tail = parse_masked_hex(tok)?;
                i += 1;
                continue;
            }
            i += 1;
        }

        let primary_name = public_names
            .iter()
            .find(|(off, _)| *off == 0)
            .or_else(|| public_names.first())
            .map(|(_, name)| name.clone())
            .ok_or_else(|| {
                format!(
                    "FLIRT line {}: pattern has no `:OFFSET NAME` public symbol",
                    line_no + 1
                )
            })?;

        patterns.push(FlirtPattern {
            leading,
            crc_len,
            crc16,
            total_len,
            primary_name,
            public_names,
            tail,
        });
    }
    Ok(patterns)
}

fn matches_mask(bytes: &[u8], mask: &[Option<u8>]) -> bool {
    if bytes.len() < mask.len() {
        return false;
    }
    bytes
        .iter()
        .zip(mask.iter())
        .all(|(&actual, expected)| expected.is_none_or(|b| b == actual))
}

/// Built-in pure-Rust `.pat` signatures for common ARM64 / x86-64 CRT & trap helpers.
pub fn builtin_flirt_patterns() -> Vec<FlirtPattern> {
    const BUILTIN_PAT_DB: &str = "\
# x86-64 System V / MSVC common CRT thunks
F30F1EFA31C0C3 00 0000 0007 :0000 _return_zero_cet
31C0C3 00 0000 0003 :0000 _return_zero_stub
B801000000C3 00 0000 0006 :0000 _return_one_stub
4885FF74..89F848FF..4889.. 00 0000 000E :0000 _strlen_scan_x64
# ARM64 minimal stubs & traps
E0031F2AC0035FD6 00 0000 0008 :0000 _return_zero_arm64
200080D2C0035FD6 00 0000 0008 :0000 _return_one_arm64
7F2303D5FD7B..A9 00 0000 0008 :0000 _pacibsp_frame_stub
200020D4 00 0000 0004 :0000 _brk_abort_trap
---
";
    parse_pat_file(BUILTIN_PAT_DB).unwrap_or_default()
}

/// Match parsed FLIRT patterns against every recognized function start in `analysis`.
pub fn match_flirt_patterns(
    analysis: &Analysis,
    patterns: &[FlirtPattern],
    max_hits: usize,
) -> Vec<FlirtMatch> {
    let cap = max_hits.clamp(1, 4_096);
    let mut hits = Vec::new();
    if patterns.is_empty() {
        return hits;
    }
    for func in &analysis.functions {
        if hits.len() >= cap {
            break;
        }
        for pat in patterns {
            let lead_len = pat.leading.len();
            let crc_len = usize::from(pat.crc_len);
            let need = lead_len + crc_len + pat.tail.len();
            let slice = analysis.bytes_at(func.start, need);
            if slice.len() < need {
                continue;
            }
            if !matches_mask(&slice[..lead_len], &pat.leading) {
                continue;
            }
            if crc_len > 0 && flirt_crc16(&slice[lead_len..lead_len + crc_len]) != pat.crc16 {
                continue;
            }
            if !pat.tail.is_empty() && !matches_mask(&slice[lead_len + crc_len..need], &pat.tail) {
                continue;
            }
            hits.push(FlirtMatch {
                address: func.start,
                function_name: func.name.clone(),
                matched_symbol: pat.primary_name.clone(),
                pattern_len: pat.total_len,
                crc_verified: crc_len > 0,
            });
            break;
        }
    }
    hits
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn flirt_pat_matches_wildcards_tail_crc16_and_renames_unnamed_sub() {
        // Synthetic function at 0x10000:
        // leading (4 B): [0xFD, 0x7B, 0xBF, 0xA9] (mask FD7B..A9)
        // crc payload (4 B): [0xFD, 0x03, 0x00, 0x91]
        // tail (4 B): [0xC0, 0x03, 0x5F, 0xD6] (ret)
        let crc = flirt_crc16(&[0xFD, 0x03, 0x00, 0x91]);
        let pat_good =
            format!("FD7B..A9 04 {crc:04X} 000C :0000 _demo_flirt_helper C0035FD6\n---\n");
        let pat_bad_crc = format!(
            "FD7B..A9 04 {:04X} 000C :0000 _wrong_crc C0035FD6\n---\n",
            crc ^ 0x0001
        );

        let raw: Arc<[u8]> = Arc::from([
            0x02, 0x00, 0x00, 0x94, // 0x10000: bl 0x10008
            0xC0, 0x03, 0x5F, 0xD6, // 0x10004: ret (entry)
            0xFD, 0x7B, 0xBF, 0xA9, // 0x10008: stp x29, x30, [sp, #-16]!
            0xFD, 0x03, 0x00, 0x91, // 0x1000C: mov x29, sp
            0xC0, 0x03, 0x5F, 0xD6, // 0x10010: ret
        ]);
        let mut analysis = Analysis::analyze(
            raw,
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x10000,
                endian: None,
            }),
        )
        .unwrap();
        assert_eq!(
            analysis.function(0x10008).map(|f| f.name.as_str()),
            Some("sub_10008")
        );

        let bad_hits = analysis.match_flirt_pat(&pat_bad_crc, true, 16).unwrap();
        assert!(bad_hits.is_empty());

        let good_hits = analysis.match_flirt_pat(&pat_good, true, 16).unwrap();
        assert_eq!(good_hits.len(), 1);
        assert_eq!(good_hits[0].address, 0x10008);
        assert!(good_hits[0].crc_verified);
        assert_eq!(good_hits[0].matched_symbol, "_demo_flirt_helper");
        assert_eq!(
            analysis.function(0x10008).map(|f| f.name.as_str()),
            Some("_demo_flirt_helper")
        );
    }

    #[test]
    fn builtin_flirt_database_parses_cleanly() {
        let patterns = builtin_flirt_patterns();
        assert!(patterns.len() >= 8);
        assert_ne!(flirt_crc16(b"123456789"), 0);
    }
}
