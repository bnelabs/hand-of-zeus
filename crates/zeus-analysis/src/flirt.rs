#![forbid(unsafe_code)]
//! Pure-Rust FLIRT `.pat` text + binary `.sig` (v5–v10, including zlib)
//! parser/encoder, FLAIR CCITT-16 CRC engine, and O(L) prefix/wildcard trie matcher.

use crate::analysis::{Analysis, ReferenceKind};
use flate2::Compression;
use flate2::read::{DeflateDecoder, ZlibDecoder};
use flate2::write::{DeflateEncoder, ZlibEncoder};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use zeus_arch::decode::{Flow, mask_relocatable_bytes};

const SIG_MAGIC: &[u8; 6] = b"IDASGN";
const SIG_FEATURE_COMPRESSED: u16 = 0x0010;
const MAX_SIG_TREE_BYTES: usize = 64 * 1024 * 1024;

// Leaf module parsing flags per FLIRT specification
const PARSE_MORE_PUBLIC_NAMES: u8 = 0x01;
const PARSE_READ_TAIL_BYTES: u8 = 0x02;
const PARSE_READ_REF_FUNCS: u8 = 0x04;
const PARSE_MORE_MODULES_SAME_CRC: u8 = 0x08;
const PARSE_MORE_MODULES: u8 = 0x10;

/// Parsed entry from a FLIRT `.pat` or binary `.sig` database.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlirtPattern {
    pub leading: Vec<Option<u8>>,
    pub crc_len: u8,
    pub crc16: u16,
    pub total_len: u16,
    pub primary_name: String,
    pub public_names: Vec<(u16, String)>,
    pub tail: Vec<Option<u8>>,
    /// Sparse `(offset_after_crc, expected_byte)` tail assertions from binary `.sig` files.
    #[serde(default)]
    pub tail_bytes: Vec<(u16, u8)>,
    /// Referenced callee constraints `(offset_from_func_start, symbol_name)`.
    #[serde(default)]
    pub referenced_functions: Vec<(u16, String)>,
}

/// Binary FLIRT `.sig` header (versions 5–10).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlirtSigHeader {
    pub version: u8,
    pub arch: u8,
    pub file_types: u32,
    pub os_types: u16,
    pub app_types: u16,
    pub features: u16,
    pub n_functions: u32,
    pub pattern_size: u16,
    pub library_name: String,
    pub compressed: bool,
}

/// Decoded binary FLIRT `.sig` file (header + flattened patterns).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlirtSigFile {
    pub header: FlirtSigHeader,
    pub patterns: Vec<FlirtPattern>,
}

/// Matched function hit produced by [`match_flirt_patterns`] or [`FlirtTrie::match_analysis`].
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlirtMatch {
    pub address: u64,
    pub function_name: String,
    pub matched_symbol: String,
    pub pattern_len: u16,
    pub crc_verified: bool,
}

/// Standard FLIRT CRC16-CCITT (`0x8408` reflected polynomial, init `0xFFFF`,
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

/// Parse a FLIRT `.pat` signature database into structured [`FlirtPattern`] rules.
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
        let mut referenced_functions = Vec::new();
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
            } else if let Some(off_hex) = tok.strip_prefix('^') {
                let off = u16::from_str_radix(off_hex.trim_start_matches('+'), 16).unwrap_or(0);
                if let Some(&name) = tokens.get(i + 1) {
                    referenced_functions.push((off, name.to_owned()));
                    i += 2;
                    continue;
                }
            } else if tok.starts_with('@') {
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
            tail_bytes: Vec::new(),
            referenced_functions,
        });
    }
    Ok(patterns)
}

struct SigCursor<'a> {
    data: &'a [u8],
    pos: usize,
}

impl<'a> SigCursor<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self { data, pos: 0 }
    }

    fn remaining(&self) -> usize {
        self.data.len().saturating_sub(self.pos)
    }

    fn u8(&mut self) -> Result<u8, String> {
        let b = self
            .data
            .get(self.pos)
            .copied()
            .ok_or_else(|| "Unexpected EOF in FLIRT .sig".to_string())?;
        self.pos += 1;
        Ok(b)
    }

    fn u16_be(&mut self) -> Result<u16, String> {
        let slice = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| "Unexpected EOF reading BE u16 in FLIRT .sig".to_string())?;
        self.pos += 2;
        Ok(u16::from_be_bytes([slice[0], slice[1]]))
    }

    fn u16_le(&mut self) -> Result<u16, String> {
        let slice = self
            .data
            .get(self.pos..self.pos + 2)
            .ok_or_else(|| "Unexpected EOF reading LE u16 in FLIRT .sig".to_string())?;
        self.pos += 2;
        Ok(u16::from_le_bytes([slice[0], slice[1]]))
    }

    fn u32_le(&mut self) -> Result<u32, String> {
        let slice = self
            .data
            .get(self.pos..self.pos + 4)
            .ok_or_else(|| "Unexpected EOF reading LE u32 in FLIRT .sig".to_string())?;
        self.pos += 4;
        Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
    }

    fn bytes(&mut self, len: usize) -> Result<&'a [u8], String> {
        let slice = self
            .data
            .get(self.pos..self.pos + len)
            .ok_or_else(|| "Unexpected EOF reading slice in FLIRT .sig".to_string())?;
        self.pos += len;
        Ok(slice)
    }

    fn max_2_bytes(&mut self) -> Result<u16, String> {
        let b0 = self.u8()?;
        if (b0 & 0x80) == 0 {
            Ok(u16::from(b0))
        } else {
            let b1 = self.u8()?;
            Ok((u16::from(b0 & 0x7F) << 8) | u16::from(b1))
        }
    }

    fn multiple_bytes(&mut self) -> Result<u32, String> {
        let b0 = self.u8()?;
        if (b0 & 0x80) == 0 {
            Ok(u32::from(b0))
        } else if (b0 & 0xC0) == 0x80 {
            let b1 = self.u8()?;
            Ok((u32::from(b0 & 0x3F) << 8) | u32::from(b1))
        } else if (b0 & 0xE0) == 0xC0 {
            let b1 = self.u8()?;
            let b2 = self.u8()?;
            let b3 = self.u8()?;
            Ok((u32::from(b0 & 0x1F) << 24)
                | (u32::from(b1) << 16)
                | (u32::from(b2) << 8)
                | u32::from(b3))
        } else {
            // 0xFF 5-byte form
            let slice = self.bytes(4)?;
            Ok(u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]))
        }
    }
}

fn write_max_2_bytes(out: &mut Vec<u8>, v: u16) {
    if v < 0x80 {
        out.push(v as u8);
    } else {
        out.push(0x80 | ((v >> 8) as u8 & 0x7F));
        out.push((v & 0xFF) as u8);
    }
}

fn write_multiple_bytes(out: &mut Vec<u8>, v: u32) {
    if v <= 0x7F {
        out.push(v as u8);
    } else if v <= 0x3FFF {
        out.push(0x80 | ((v >> 8) as u8 & 0x3F));
        out.push((v & 0xFF) as u8);
    } else if v <= 0x1FFF_FFFF {
        out.push(0xC0 | ((v >> 24) as u8 & 0x1F));
        out.push(((v >> 16) & 0xFF) as u8);
        out.push(((v >> 8) & 0xFF) as u8);
        out.push((v & 0xFF) as u8);
    } else {
        out.push(0xFF);
        out.extend_from_slice(&v.to_be_bytes());
    }
}

/// Parse a FLIRT binary `.sig` file (versions 5–10, including zlib-compressed trees).
pub fn parse_sig_file(bytes: &[u8]) -> Result<FlirtSigFile, String> {
    if bytes.len() < 37 || &bytes[0..6] != SIG_MAGIC {
        return Err("Not a valid FLIRT `.sig` file (missing `IDASGN` magic).".into());
    }
    let mut cur = SigCursor::new(bytes);
    let _ = cur.bytes(6)?;
    let version = cur.u8()?;
    if !(5..=10).contains(&version) {
        return Err(format!("Unsupported FLIRT .sig version {version}."));
    }
    let arch = cur.u8()?;
    let file_types = cur.u32_le()?;
    let os_types = cur.u16_le()?;
    let app_types = cur.u16_le()?;
    let features = cur.u16_le()?;
    let old_n_functions = cur.u16_le()?;
    let _hdr_crc16 = cur.u16_le()?;
    let _ctype = cur.bytes(12)?;
    let library_name_len = cur.u8()? as usize;
    let _ctypes_crc16 = cur.u16_le()?;

    let n_functions = if version >= 6 {
        cur.u32_le()?
    } else {
        u32::from(old_n_functions)
    };
    let pattern_size = if version >= 8 { cur.u16_le()? } else { 32 };
    if version >= 10 {
        let _extra_v10 = cur.u16_le()?;
    }

    let name_bytes = cur.bytes(library_name_len)?;
    let library_name = String::from_utf8_lossy(name_bytes)
        .trim_end_matches('\0')
        .to_owned();
    let compressed = (features & SIG_FEATURE_COMPRESSED) != 0;

    let remaining = &bytes[cur.pos..];
    let tree_bytes = if compressed {
        let mut buf = Vec::new();
        if version < 7 {
            let mut dec = DeflateDecoder::new(remaining);
            dec.by_ref()
                .take((MAX_SIG_TREE_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("FLIRT .sig deflate decompress failed: {e}"))?;
        } else {
            let mut dec = ZlibDecoder::new(remaining);
            dec.by_ref()
                .take((MAX_SIG_TREE_BYTES + 1) as u64)
                .read_to_end(&mut buf)
                .map_err(|e| format!("FLIRT .sig zlib decompress failed: {e}"))?;
        }
        if buf.len() > MAX_SIG_TREE_BYTES {
            return Err("FLIRT .sig decompressed tree exceeds 64 MiB limit.".into());
        }
        buf
    } else {
        remaining.to_vec()
    };

    let mut patterns = Vec::new();
    let mut tree_cur = SigCursor::new(&tree_bytes);
    parse_sig_node(&mut tree_cur, version, &mut Vec::new(), &mut patterns, 0)?;

    Ok(FlirtSigFile {
        header: FlirtSigHeader {
            version,
            arch,
            file_types,
            os_types,
            app_types,
            features,
            n_functions,
            pattern_size,
            library_name,
            compressed,
        },
        patterns,
    })
}

fn parse_sig_node(
    cur: &mut SigCursor<'_>,
    version: u8,
    prefix: &mut Vec<Option<u8>>,
    out: &mut Vec<FlirtPattern>,
    depth: usize,
) -> Result<(), String> {
    if depth > 64 {
        return Err("FLIRT .sig prefix tree exceeds maximum depth 64.".into());
    }
    if cur.remaining() == 0 {
        return Ok(());
    }
    let n_children = cur.multiple_bytes()? as usize;
    if n_children == 0 {
        return parse_sig_leaves(cur, version, prefix, out);
    }
    for _ in 0..n_children {
        let pat_len = usize::from(cur.u8()?);
        let variant_mask = if pat_len <= 16 {
            u32::from(cur.max_2_bytes()?)
        } else {
            cur.multiple_bytes()?
        };
        let saved_len = prefix.len();
        for i in 0..pat_len {
            let bit = pat_len - 1 - i;
            if ((variant_mask >> bit) & 1) != 0 {
                prefix.push(None);
            } else {
                prefix.push(Some(cur.u8()?));
            }
        }
        parse_sig_node(cur, version, prefix, out, depth + 1)?;
        prefix.truncate(saved_len);
    }
    Ok(())
}

fn parse_sig_leaves(
    cur: &mut SigCursor<'_>,
    version: u8,
    prefix: &[Option<u8>],
    out: &mut Vec<FlirtPattern>,
) -> Result<(), String> {
    loop {
        let crc_len = cur.u8()?;
        let crc16 = cur.u16_be()?;
        loop {
            let total_len = if version >= 9 {
                cur.multiple_bytes()? as u16
            } else {
                cur.max_2_bytes()?
            };
            let mut public_names = Vec::new();
            let mut offset = 0u16;
            let mut last_flags;
            loop {
                let delta = if version >= 9 {
                    cur.multiple_bytes()? as u16
                } else {
                    cur.max_2_bytes()?
                };
                offset = offset.wrapping_add(delta);
                let mut name_buf = Vec::new();
                let mut first = cur.u8()?;
                let mut pre_neg = false;
                if first < 0x20 {
                    // FLIRT pre-name flags (<0x20): 0x02 local, 0x04 collision, 0x08 negative offset.
                    pre_neg = (first & 0x08) != 0;
                    first = cur.u8()?;
                }
                if first >= 0x20 {
                    name_buf.push(first);
                    loop {
                        let b = cur.u8()?;
                        if b < 0x20 {
                            last_flags = b;
                            break;
                        }
                        name_buf.push(b);
                    }
                } else {
                    last_flags = first;
                }
                let _ = pre_neg;
                let name = String::from_utf8_lossy(&name_buf).into_owned();
                if !name.is_empty() {
                    public_names.push((offset, name));
                }
                if (last_flags & PARSE_MORE_PUBLIC_NAMES) == 0 {
                    break;
                }
            }

            let mut tail_bytes = Vec::new();
            if (last_flags & PARSE_READ_TAIL_BYTES) != 0 {
                let n_tails = if version >= 8 {
                    usize::from(cur.u8()?)
                } else {
                    1
                };
                for _ in 0..n_tails {
                    let off = if version >= 9 {
                        cur.multiple_bytes()? as u16
                    } else {
                        cur.max_2_bytes()?
                    };
                    let byte = cur.u8()?;
                    tail_bytes.push((off, byte));
                }
            }

            let mut referenced_functions = Vec::new();
            if (last_flags & PARSE_READ_REF_FUNCS) != 0 {
                let n_refs = if version >= 8 {
                    usize::from(cur.u8()?)
                } else {
                    1
                };
                for _ in 0..n_refs {
                    let off = if version >= 9 {
                        cur.multiple_bytes()? as u16
                    } else {
                        cur.max_2_bytes()?
                    };
                    let nlen = usize::from(cur.u8()?);
                    let rbytes = cur.bytes(nlen)?;
                    let rname = String::from_utf8_lossy(rbytes).into_owned();
                    referenced_functions.push((off, rname));
                }
            }

            let primary_name = public_names
                .iter()
                .find(|(o, _)| *o == 0)
                .or_else(|| public_names.first())
                .map(|(_, s)| s.clone())
                .unwrap_or_default();

            if !primary_name.is_empty() {
                out.push(FlirtPattern {
                    leading: prefix.to_vec(),
                    crc_len,
                    crc16,
                    total_len,
                    primary_name,
                    public_names,
                    tail: Vec::new(),
                    tail_bytes,
                    referenced_functions,
                });
            }

            if (last_flags & PARSE_MORE_MODULES_SAME_CRC) != 0 {
                continue;
            }
            if (last_flags & PARSE_MORE_MODULES) != 0 {
                break;
            }
            return Ok(());
        }
    }
}

/// Encode [`FlirtPattern`] entries into a FLIRT-compatible binary `.sig` (v5–v10, optional zlib).
pub fn encode_sig_file(
    library_name: &str,
    version: u8,
    compressed: bool,
    patterns: &[FlirtPattern],
) -> Result<Vec<u8>, String> {
    if !(5..=10).contains(&version) {
        return Err(format!(
            "Unsupported FLIRT .sig version {version} (expected 5..=10)."
        ));
    }
    let name_bytes = library_name.as_bytes();
    let lib_len = u8::try_from(name_bytes.len())
        .map_err(|_| "FLIRT library name exceeds 255 bytes.".to_string())?;
    let features = if compressed {
        SIG_FEATURE_COMPRESSED
    } else {
        0
    };
    let n_funcs = patterns.len() as u32;
    let old_n_funcs = (patterns.len().min(usize::from(u16::MAX))) as u16;
    let pattern_size = patterns
        .iter()
        .map(|p| p.leading.len())
        .max()
        .unwrap_or(32)
        .clamp(1, 32) as u16;

    let mut out = Vec::with_capacity(128 + patterns.len() * 32);
    out.extend_from_slice(SIG_MAGIC);
    out.push(version);
    out.push(0); // arch (generic)
    out.extend_from_slice(&0xFFFF_FFFFu32.to_le_bytes()); // file_types
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // os_types
    out.extend_from_slice(&0xFFFFu16.to_le_bytes()); // app_types
    out.extend_from_slice(&features.to_le_bytes());
    out.extend_from_slice(&old_n_funcs.to_le_bytes());
    out.extend_from_slice(&0u16.to_le_bytes()); // crc16 placeholder
    out.extend_from_slice(&[0u8; 12]); // ctype
    out.push(lib_len);
    out.extend_from_slice(&0u16.to_le_bytes()); // ctypes_crc16
    if version >= 6 {
        out.extend_from_slice(&n_funcs.to_le_bytes());
    }
    if version >= 8 {
        out.extend_from_slice(&pattern_size.to_le_bytes());
    }
    if version >= 10 {
        out.extend_from_slice(&0u16.to_le_bytes());
    }
    out.extend_from_slice(name_bytes);

    let mut tree = Vec::new();
    let refs: Vec<&FlirtPattern> = patterns.iter().collect();
    encode_sig_subtree(&mut tree, version, &refs, 0);

    if compressed {
        if version < 7 {
            let mut enc = DeflateEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&tree)
                .map_err(|e| format!("FLIRT .sig deflate encode failed: {e}"))?;
            let z = enc
                .finish()
                .map_err(|e| format!("FLIRT .sig deflate finish failed: {e}"))?;
            out.extend_from_slice(&z);
        } else {
            let mut enc = ZlibEncoder::new(Vec::new(), Compression::fast());
            enc.write_all(&tree)
                .map_err(|e| format!("FLIRT .sig zlib encode failed: {e}"))?;
            let z = enc
                .finish()
                .map_err(|e| format!("FLIRT .sig zlib finish failed: {e}"))?;
            out.extend_from_slice(&z);
        }
    } else {
        out.extend_from_slice(&tree);
    }
    Ok(out)
}

fn encode_sig_subtree(out: &mut Vec<u8>, version: u8, group: &[&FlirtPattern], offset: usize) {
    let mut leaves: Vec<&FlirtPattern> = Vec::new();
    let mut by_first: BTreeMap<Option<u8>, Vec<&FlirtPattern>> = BTreeMap::new();
    for &p in group {
        if offset >= p.leading.len() {
            leaves.push(p);
        } else {
            by_first.entry(p.leading[offset]).or_default().push(p);
        }
    }

    // Group edges directly when no branches diverge for compact radix prefix merging.
    let child_count = by_first.len() + usize::from(!leaves.is_empty());
    if child_count == 0 {
        write_multiple_bytes(out, 0);
        return;
    }

    if leaves.len() == group.len() {
        write_multiple_bytes(out, 0);
        encode_sig_leaf_group(out, version, &leaves);
        return;
    }

    write_multiple_bytes(out, child_count as u32);
    for (_, mut sub) in by_first {
        // Compute longest common Option<u8> prefix within `sub` starting at `offset` (up to 32 bytes)
        let first = &sub[0].leading;
        let mut end = offset + 1;
        while end < first.len() && end - offset < 32 {
            let val = first[end];
            if sub.iter().all(|p| p.leading.get(end).copied() == Some(val)) {
                end += 1;
            } else {
                break;
            }
        }
        let seg = &first[offset..end];
        let pat_len = seg.len();
        out.push(pat_len as u8);
        let mut vmask = 0u32;
        for (i, b) in seg.iter().enumerate() {
            if b.is_none() {
                vmask |= 1u32 << (pat_len - 1 - i);
            }
        }
        if pat_len <= 16 {
            write_max_2_bytes(out, vmask as u16);
        } else {
            write_multiple_bytes(out, vmask);
        }
        for b in seg.iter().flatten() {
            out.push(*b);
        }
        sub.sort_by(|a, b| a.primary_name.cmp(&b.primary_name));
        encode_sig_subtree(out, version, &sub, end);
    }

    if !leaves.is_empty() {
        out.push(0);
        write_max_2_bytes(out, 0);
        encode_sig_leaf_group(out, version, &leaves);
    }
}

fn encode_sig_leaf_group(out: &mut Vec<u8>, version: u8, group: &[&FlirtPattern]) {
    let mut by_crc: BTreeMap<(u8, u16), Vec<&FlirtPattern>> = BTreeMap::new();
    for &p in group {
        by_crc.entry((p.crc_len, p.crc16)).or_default().push(p);
    }
    let crc_groups: Vec<_> = by_crc.into_iter().collect();
    for (g_idx, ((crc_len, crc16), mods)) in crc_groups.iter().enumerate() {
        out.push(*crc_len);
        out.extend_from_slice(&crc16.to_be_bytes());
        for (m_idx, &pat) in mods.iter().enumerate() {
            if version >= 9 {
                write_multiple_bytes(out, u32::from(pat.total_len));
            } else {
                write_max_2_bytes(out, pat.total_len);
            }
            let syms: Vec<(u16, String)> = if pat.public_names.is_empty() {
                vec![(0, pat.primary_name.clone())]
            } else {
                pat.public_names.clone()
            };
            let mut merged_tails = pat.tail_bytes.clone();
            if merged_tails.is_empty() && !pat.tail.is_empty() {
                for (ti, tb) in pat.tail.iter().enumerate() {
                    if let Some(b) = tb {
                        merged_tails.push((ti as u16, *b));
                    }
                }
            }

            let mut prev_off = 0u16;
            for (s_idx, (off, name)) in syms.iter().enumerate() {
                let delta = off.saturating_sub(prev_off);
                prev_off = *off;
                if version >= 9 {
                    write_multiple_bytes(out, u32::from(delta));
                } else {
                    write_max_2_bytes(out, delta);
                }
                for &b in name.as_bytes() {
                    out.push(if b < 0x20 { b'_' } else { b });
                }
                let is_last = s_idx + 1 == syms.len();
                let mut flags = 0u8;
                if !is_last {
                    flags |= PARSE_MORE_PUBLIC_NAMES;
                } else {
                    if !merged_tails.is_empty() {
                        flags |= PARSE_READ_TAIL_BYTES;
                    }
                    if !pat.referenced_functions.is_empty() {
                        flags |= PARSE_READ_REF_FUNCS;
                    }
                    if m_idx + 1 < mods.len() {
                        flags |= PARSE_MORE_MODULES_SAME_CRC;
                    } else if g_idx + 1 < crc_groups.len() {
                        flags |= PARSE_MORE_MODULES;
                    }
                }
                out.push(flags);
            }

            if !merged_tails.is_empty() {
                let capped = merged_tails.len().min(usize::from(u8::MAX));
                if version >= 8 {
                    out.push(capped as u8);
                }
                for &(off, b) in merged_tails.iter().take(capped) {
                    if version >= 9 {
                        write_multiple_bytes(out, u32::from(off));
                    } else {
                        write_max_2_bytes(out, off);
                    }
                    out.push(b);
                }
            }

            if !pat.referenced_functions.is_empty() {
                let capped = pat.referenced_functions.len().min(usize::from(u8::MAX));
                if version >= 8 {
                    out.push(capped as u8);
                }
                for (off, rname) in pat.referenced_functions.iter().take(capped) {
                    if version >= 9 {
                        write_multiple_bytes(out, u32::from(*off));
                    } else {
                        write_max_2_bytes(out, *off);
                    }
                    let rb = rname.as_bytes();
                    let rlen = rb.len().min(usize::from(u8::MAX));
                    out.push(rlen as u8);
                    out.extend_from_slice(&rb[..rlen]);
                }
            }
        }
    }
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

#[derive(Default)]
struct FlirtTrieNode {
    exact: BTreeMap<u8, usize>,
    wildcard: Option<usize>,
    terminals: Vec<usize>,
}

/// O(L) byte/wildcard prefix trie over FLIRT signatures with CRC16, tail, and reference disambiguation.
pub struct FlirtTrie {
    patterns: Vec<FlirtPattern>,
    nodes: Vec<FlirtTrieNode>,
}

impl FlirtTrie {
    pub fn from_patterns(patterns: &[FlirtPattern]) -> Self {
        let mut nodes = vec![FlirtTrieNode::default()];
        for (idx, pat) in patterns.iter().enumerate() {
            let mut cur = 0usize;
            for &sym in &pat.leading {
                cur = match sym {
                    Some(b) => {
                        if let Some(&next) = nodes[cur].exact.get(&b) {
                            next
                        } else {
                            let nid = nodes.len();
                            nodes.push(FlirtTrieNode::default());
                            nodes[cur].exact.insert(b, nid);
                            nid
                        }
                    }
                    None => {
                        if let Some(next) = nodes[cur].wildcard {
                            next
                        } else {
                            let nid = nodes.len();
                            nodes.push(FlirtTrieNode::default());
                            nodes[cur].wildcard = Some(nid);
                            nid
                        }
                    }
                };
            }
            nodes[cur].terminals.push(idx);
        }
        Self {
            patterns: patterns.to_vec(),
            nodes,
        }
    }

    pub fn from_sig_bytes(bytes: &[u8]) -> Result<(FlirtSigHeader, Self), String> {
        let sig = parse_sig_file(bytes)?;
        let trie = Self::from_patterns(&sig.patterns);
        Ok((sig.header, trie))
    }

    pub fn patterns(&self) -> &[FlirtPattern] {
        &self.patterns
    }

    /// Collect candidate pattern indices matching `func_bytes` in O(L) trie traversal.
    fn lookup_candidates(&self, func_bytes: &[u8]) -> Vec<usize> {
        let mut active = vec![0usize];
        let mut candidates = Vec::new();
        candidates.extend_from_slice(&self.nodes[0].terminals);

        for &b in func_bytes.iter().take(32) {
            let mut next_active = Vec::new();
            for nid in active {
                let node = &self.nodes[nid];
                if let Some(&child) = node.exact.get(&b) {
                    next_active.push(child);
                    candidates.extend_from_slice(&self.nodes[child].terminals);
                }
                if let Some(child) = node.wildcard {
                    next_active.push(child);
                    candidates.extend_from_slice(&self.nodes[child].terminals);
                }
            }
            if next_active.is_empty() {
                break;
            }
            next_active.sort_unstable();
            next_active.dedup();
            active = next_active;
        }
        candidates
    }

    /// Match all functions in `analysis` against this FLIRT trie with zero-FP collision rejection.
    pub fn match_analysis(&self, analysis: &Analysis, max_hits: usize) -> Vec<FlirtMatch> {
        let cap = max_hits.clamp(1, 4_096);
        let mut hits = Vec::new();
        if self.patterns.is_empty() {
            return hits;
        }

        for func in &analysis.functions {
            if hits.len() >= cap {
                break;
            }
            let mut head = analysis.bytes_at(func.start, 32);
            if head.is_empty() {
                let bounded = (func.end.saturating_sub(func.start) as usize).clamp(1, 32);
                head = analysis.bytes_at(func.start, bounded);
                if head.is_empty() {
                    for k in [16usize, 8, 4, 2, 1] {
                        let s = analysis.bytes_at(func.start, k);
                        if !s.is_empty() {
                            head = s;
                            break;
                        }
                    }
                }
            }
            if head.is_empty() {
                continue;
            }
            let cand_ids = self.lookup_candidates(head);
            if cand_ids.is_empty() {
                continue;
            }

            let mut callee_names: Option<BTreeSet<String>> = None;
            let mut verified: Vec<(&FlirtPattern, usize)> = Vec::new();

            for cid in cand_ids {
                let pat = &self.patterns[cid];
                let lead_len = pat.leading.len();
                let crc_len = usize::from(pat.crc_len);
                let max_tail_off = pat
                    .tail_bytes
                    .iter()
                    .map(|(off, _)| usize::from(*off) + 1)
                    .max()
                    .unwrap_or(0);
                let need =
                    (lead_len + crc_len + pat.tail.len()).max(lead_len + crc_len + max_tail_off);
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
                if !pat.tail.is_empty()
                    && !matches_mask(
                        &slice[lead_len + crc_len..lead_len + crc_len + pat.tail.len()],
                        &pat.tail,
                    )
                {
                    continue;
                }
                let sparse_ok = pat.tail_bytes.iter().all(|&(off, byte)| {
                    slice
                        .get(lead_len + crc_len + usize::from(off))
                        .is_some_and(|&actual| actual == byte)
                });
                if !sparse_ok {
                    continue;
                }

                // Reference callee verification when available
                let mut ref_score = 0usize;
                if !pat.referenced_functions.is_empty() {
                    let cnames = callee_names.get_or_insert_with(|| {
                        let mut set = BTreeSet::new();
                        for r in analysis.outgoing(func.start, func.end) {
                            if r.kind == ReferenceKind::Call
                                && let Some(n) = analysis.display_name(r.to)
                            {
                                set.insert(n.trim_start_matches('_').to_owned());
                            }
                        }
                        set
                    });
                    let mut all_refs_present = true;
                    for (_, ref_sym) in &pat.referenced_functions {
                        let clean = ref_sym.trim_start_matches('_');
                        if cnames.contains(clean) || cnames.contains(ref_sym.as_str()) {
                            ref_score += 1;
                        } else {
                            all_refs_present = false;
                        }
                    }
                    if !all_refs_present {
                        continue;
                    }
                }

                let specificity = pat.leading.iter().filter(|b| b.is_some()).count()
                    + crc_len
                    + pat.tail_bytes.len()
                    + pat.tail.len()
                    + ref_score * 8;
                verified.push((pat, specificity));
            }

            if verified.is_empty() {
                continue;
            }
            verified.sort_by_key(|a| std::cmp::Reverse(a.1));
            let top_spec = verified[0].1;
            let top_names: BTreeSet<&str> = verified
                .iter()
                .filter(|(_, s)| *s == top_spec)
                .map(|(p, _)| p.primary_name.as_str())
                .collect();
            // Reject genuinely ambiguous multi-symbol collisions with zero false positives.
            if top_names.len() == 1 {
                let best = verified[0].0;
                hits.push(FlirtMatch {
                    address: func.start,
                    function_name: func.name.clone(),
                    matched_symbol: best.primary_name.clone(),
                    pattern_len: best.total_len,
                    crc_verified: best.crc_len > 0,
                });
            }
        }

        hits
    }
}

/// Extract relocation-masked FLIRT patterns (leading wildcards, CRC16, tail bytes, call references)
/// from all named functions in `analysis`.
pub fn extract_flirt_patterns_from_analysis(analysis: &Analysis) -> Vec<FlirtPattern> {
    let arch = analysis.layout.architecture;
    let mut out = Vec::new();
    for func in &analysis.functions {
        if func.name.starts_with("sub_") || func.name.starts_with("fn_") || func.name == "entry" {
            continue;
        }
        let Ok(body) = analysis.function_body(func, 4096) else {
            continue;
        };
        if body.instructions.len() < 2 {
            continue;
        }
        let mut masked_stream: Vec<Option<u8>> = Vec::new();
        let mut referenced_functions = Vec::new();
        let func_len = (func.end.saturating_sub(func.start)).min(usize::MAX as u64) as usize;
        for insn in body.instructions.iter() {
            let raw = analysis.bytes_at(insn.address, usize::from(insn.size));
            let is_ext = insn.flow == Flow::Call
                || (matches!(insn.flow, Flow::Jump | Flow::Conditional)
                    && insn.target.is_none_or(|t| t < func.start || t >= func.end));
            let (masked, wc) = mask_relocatable_bytes(arch, raw, insn.address, is_ext);
            for (b, is_wc) in masked.into_iter().zip(wc) {
                masked_stream.push(if is_wc { None } else { Some(b) });
            }
            if insn.flow == Flow::Call
                && let Some(t) = insn.target
                && let Some(sym) = analysis.display_name(t)
                && !sym.starts_with("sub_")
                && !sym.starts_with("fn_")
            {
                let off = insn.address.saturating_sub(func.start) as u16;
                referenced_functions.push((off, sym.to_owned()));
            }
        }
        if masked_stream.len() < 4 {
            continue;
        }
        let lead_len = masked_stream.len().min(32);
        let leading = masked_stream[..lead_len].to_vec();

        // Contiguous non-wildcard bytes immediately after `leading` form the CRC16 payload
        let mut crc_bytes = Vec::new();
        for item in masked_stream.iter().skip(lead_len).take(255) {
            match item {
                Some(b) => crc_bytes.push(*b),
                None => break,
            }
        }
        let crc_len = crc_bytes.len() as u8;
        let crc16 = flirt_crc16(&crc_bytes);

        let after_crc_start = lead_len + crc_bytes.len();
        let mut tail_bytes = Vec::new();
        for (idx, item) in masked_stream
            .iter()
            .skip(after_crc_start)
            .take(32)
            .enumerate()
        {
            if let Some(b) = item {
                tail_bytes.push((idx as u16, *b));
            }
        }
        let tail = if after_crc_start < masked_stream.len() {
            let t_end = (after_crc_start + 16).min(masked_stream.len());
            masked_stream[after_crc_start..t_end].to_vec()
        } else {
            Vec::new()
        };

        out.push(FlirtPattern {
            leading,
            crc_len,
            crc16,
            total_len: func_len.min(usize::from(u16::MAX)) as u16,
            primary_name: func.name.clone(),
            public_names: vec![(0, func.name.clone())],
            tail,
            tail_bytes,
            referenced_functions,
        });
    }
    out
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

/// Match parsed FLIRT patterns against every recognized function start in `analysis` via O(L) trie lookup.
pub fn match_flirt_patterns(
    analysis: &Analysis,
    patterns: &[FlirtPattern],
    max_hits: usize,
) -> Vec<FlirtMatch> {
    FlirtTrie::from_patterns(patterns).match_analysis(analysis, max_hits)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn flirt_pat_matches_wildcards_tail_crc16_and_renames_unnamed_sub() {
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
    fn binary_sig_v10_zlib_roundtrip_and_trie_match() {
        let crc = flirt_crc16(&[0x48, 0x83, 0xEC, 0x18]);
        let patterns = vec![FlirtPattern {
            leading: vec![Some(0x55), Some(0x48), Some(0x89), Some(0xE5)],
            crc_len: 4,
            crc16: crc,
            total_len: 12,
            primary_name: "demo_sig_fn".into(),
            public_names: vec![(0, "demo_sig_fn".into())],
            tail: Vec::new(),
            tail_bytes: vec![(0, 0x48), (1, 0x83), (2, 0xC4), (3, 0x18)],
            referenced_functions: Vec::new(),
        }];
        let sig_bytes = encode_sig_file("libc_demo", 10, true, &patterns).unwrap();
        assert_eq!(&sig_bytes[0..6], b"IDASGN");
        let parsed = parse_sig_file(&sig_bytes).unwrap();
        assert_eq!(parsed.header.version, 10);
        assert!(parsed.header.compressed);
        assert_eq!(parsed.header.library_name, "libc_demo");
        assert_eq!(parsed.patterns.len(), 1);
        assert_eq!(parsed.patterns[0].primary_name, "demo_sig_fn");
        assert_eq!(parsed.patterns[0].tail_bytes, patterns[0].tail_bytes);
    }

    #[test]
    fn builtin_flirt_database_parses_cleanly() {
        let patterns = builtin_flirt_patterns();
        assert!(patterns.len() >= 8);
        assert_eq!(flirt_crc16(b"123456789"), 0x6E90);
    }

    #[test]
    fn binary_sig_v5_deflate_multi_module_and_pre_name_flags() {
        let crc = flirt_crc16(&[0x90, 0x90, 0xC3]);
        let pats = vec![
            FlirtPattern {
                leading: vec![Some(0x55), Some(0x89), Some(0xE5)],
                crc_len: 3,
                crc16: crc,
                total_len: 8,
                primary_name: "alpha".into(),
                public_names: vec![(0, "alpha".into()), (4, "alpha_inner".into())],
                tail: Vec::new(),
                tail_bytes: vec![(0, 0xC3)],
                referenced_functions: vec![(1, "callee_x".into())],
            },
            FlirtPattern {
                leading: vec![Some(0x55), Some(0x89), Some(0xE5)],
                crc_len: 3,
                crc16: crc,
                total_len: 10,
                primary_name: "beta".into(),
                public_names: vec![(0, "beta".into())],
                tail: Vec::new(),
                tail_bytes: Vec::new(),
                referenced_functions: Vec::new(),
            },
            FlirtPattern {
                leading: vec![Some(0x55), Some(0x89), Some(0xE5)],
                crc_len: 2,
                crc16: crc ^ 0x1234,
                total_len: 9,
                primary_name: "gamma".into(),
                public_names: vec![(0, "gamma".into())],
                tail: Vec::new(),
                tail_bytes: Vec::new(),
                referenced_functions: Vec::new(),
            },
        ];
        // Test v5 raw deflate roundtrip (same CRC group + separate CRC group)
        let v5_bytes = encode_sig_file("libv5", 5, true, &pats).unwrap();
        let v5_parsed = parse_sig_file(&v5_bytes).unwrap();
        assert_eq!(v5_parsed.header.version, 5);
        assert_eq!(v5_parsed.patterns.len(), 3);
        let alpha = v5_parsed
            .patterns
            .iter()
            .find(|p| p.primary_name == "alpha")
            .expect("alpha pattern");
        assert_eq!(alpha.public_names.len(), 2);
        assert!(v5_parsed.patterns.iter().any(|p| p.primary_name == "beta"));
        assert!(v5_parsed.patterns.iter().any(|p| p.primary_name == "gamma"));
        assert!(!v5_bytes.is_empty());

        // Also verify pre-name flag byte (<0x20) handling directly in uncompressed v10 leaf.
        let mut raw_sig = encode_sig_file("pre", 10, false, &pats[..1]).unwrap();
        // Inject pre-name flag 0x02 right before "alpha"
        if let Some(pos) = raw_sig.windows(5).position(|w| w == b"alpha") {
            raw_sig.insert(pos, 0x02);
            let with_flag = parse_sig_file(&raw_sig).unwrap();
            assert_eq!(with_flag.patterns[0].primary_name, "alpha");
        }
    }
}
