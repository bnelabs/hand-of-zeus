#![forbid(unsafe_code)]

use super::{
    BootSecurityReport, FlashDiagnostic, FlashDiagnosticKind, MAX_CONTAINER_EXPANDED,
    attach_tricore_flash_mirror, crc16_ccitt, decompress_automotive_lzss,
    decompress_zlib_or_deflate, infer_ecu_arch, looks_like_odx_flash, looks_like_sgo,
    looks_like_vbf, parse_odx_flash, parse_sgo, parse_vbf_with_meta, scan_boot_security_headers,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{io::Read, sync::Arc};
use zeus_core::arch::{Endian, Layout, RawOptions, Section};

const HIGH_ENTROPY_THRESHOLD: f64 = 7.55;

fn digest_to_hex(digest: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(digest.len() * 2);
    for &b in digest {
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn sha256_hex(bytes: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    digest_to_hex(&hasher.finalize())
}

fn layout_payload_sha256(layout: &Layout, fallback: &[u8]) -> String {
    let mut hasher = Sha256::new();
    let mut any = false;
    for sec in &layout.sections {
        if sec.group.contains("Mirror") {
            continue;
        }
        if let Some(data) = &sec.data {
            hasher.update(data.as_ref());
            any = true;
        }
    }
    if !any {
        hasher.update(fallback);
    }
    digest_to_hex(&hasher.finalize())
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlashBlockInspection {
    pub index: usize,
    pub name: String,
    pub address: u64,
    pub raw_size: usize,
    pub stored_size: usize,
    pub compression: String,
    pub encrypted: bool,
    pub shannon_entropy: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_kind: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_expected: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_computed: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checksum_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct OemBlockHeaderInfo {
    pub vendor: String,
    pub address: u64,
    pub offset: usize,
    pub sw_version: Option<String>,
    pub block_count: usize,
    pub checksums_valid: usize,
    pub checksums_failed: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlashInspectionReport {
    pub container_kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sw_part_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_part_number: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sw_version: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub signature_present: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_checksum_expected: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_checksum_computed: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub global_checksum_valid: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub blocks: Vec<FlashBlockInspection>,
    pub oem_headers: Vec<OemBlockHeaderInfo>,
    pub diagnostics: Vec<FlashDiagnostic>,
    pub boot_security: BootSecurityReport,
}

pub fn shannon_entropy(bytes: &[u8]) -> f64 {
    if bytes.is_empty() {
        return 0.0;
    }
    let mut counts = [0usize; 256];
    for &b in bytes {
        counts[usize::from(b)] += 1;
    }
    let len = bytes.len() as f64;
    let mut entropy = 0.0;
    for count in counts {
        if count > 0 {
            let p = count as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

pub fn is_high_entropy_block(bytes: &[u8], raw_entropy: f64) -> bool {
    if bytes.len() < 256 || raw_entropy < 7.10 {
        return false;
    }
    let mut seen = [false; 256];
    for &b in bytes {
        seen[usize::from(b)] = true;
    }
    let distinct = seen.iter().filter(|&&s| s).count();
    let correction =
        (distinct.saturating_sub(1) as f64) / (2.0 * bytes.len() as f64 * std::f64::consts::LN_2);
    raw_entropy + correction >= HIGH_ENTROPY_THRESHOLD
}

pub fn additive_checksum_32(bytes: &[u8], endian: Endian) -> u32 {
    let mut sum = 0u32;
    let (chunks, rem) = bytes.as_chunks::<4>();
    for chunk in chunks {
        let word = match endian {
            Endian::Little => u32::from_le_bytes(*chunk),
            Endian::Big => u32::from_be_bytes(*chunk),
        };
        sum = sum.wrapping_add(word);
    }
    if !rem.is_empty() {
        let mut tail = [0u8; 4];
        tail[..rem.len()].copy_from_slice(rem);
        let word = match endian {
            Endian::Little => u32::from_le_bytes(tail),
            Endian::Big => u32::from_be_bytes(tail),
        };
        sum = sum.wrapping_add(word);
    }
    sum
}

pub fn additive_checksum_16(bytes: &[u8], endian: Endian) -> u16 {
    let mut sum = 0u16;
    let (chunks, rem) = bytes.as_chunks::<2>();
    for chunk in chunks {
        let word = match endian {
            Endian::Little => u16::from_le_bytes(*chunk),
            Endian::Big => u16::from_be_bytes(*chunk),
        };
        sum = sum.wrapping_add(word);
    }
    if let Some(&last) = rem.first() {
        let tail = match endian {
            Endian::Little => u16::from_le_bytes([last, 0]),
            Endian::Big => u16::from_be_bytes([last, 0]),
        };
        sum = sum.wrapping_add(tail);
    }
    sum
}

/// Pure-Rust automotive PackBits-style RLE decoder (`<0x80 => literal run of n+1`, `>=0x80 => repeat next byte (257-n) times`).
pub fn decompress_automotive_rle(input: &[u8], expected_len: Option<usize>) -> Vec<u8> {
    let cap = expected_len
        .unwrap_or(input.len() * 2)
        .min(MAX_CONTAINER_EXPANDED);
    let mut out = Vec::with_capacity(cap);
    let mut i = 0usize;
    while i < input.len() && out.len() < MAX_CONTAINER_EXPANDED {
        if let Some(limit) = expected_len
            && out.len() >= limit
        {
            break;
        }
        let ctrl = input[i];
        i += 1;
        if ctrl < 0x80 {
            let count = usize::from(ctrl) + 1;
            let take = count.min(input.len().saturating_sub(i));
            out.extend_from_slice(&input[i..i + take]);
            i += take;
        } else if ctrl > 0x80 {
            let count = 257usize - usize::from(ctrl);
            let Some(&val) = input.get(i) else {
                break;
            };
            i += 1;
            let limit =
                expected_len.map_or(MAX_CONTAINER_EXPANDED, |l| l.min(MAX_CONTAINER_EXPANDED));
            let avail = limit.saturating_sub(out.len()).min(count);
            out.resize(out.len() + avail, val);
        }
    }
    out
}

/// Pure-Rust automotive LZ77 decoder (token byte flags: `0x00..0x7F => (val+1) literal bytes`, `>=0x80 => 2-byte match (len=(ctrl&0x7F)+3, dist_u8+1)`).
pub fn decompress_automotive_lz77(input: &[u8], expected_len: Option<usize>) -> Vec<u8> {
    let cap = expected_len
        .unwrap_or(input.len() * 2)
        .min(MAX_CONTAINER_EXPANDED);
    let mut out = Vec::with_capacity(cap);
    let mut i = 0usize;
    while i < input.len() && out.len() < MAX_CONTAINER_EXPANDED {
        if let Some(limit) = expected_len
            && out.len() >= limit
        {
            break;
        }
        let tag = input[i];
        i += 1;
        if tag < 0x80 {
            let lit_len = usize::from(tag) + 1;
            let take = lit_len.min(input.len().saturating_sub(i));
            out.extend_from_slice(&input[i..i + take]);
            i += take;
        } else {
            let match_len = usize::from(tag & 0x7F) + 3;
            let Some(&dist_raw) = input.get(i) else {
                break;
            };
            i += 1;
            let dist = usize::from(dist_raw) + 1;
            if dist > out.len() {
                break;
            }
            for _ in 0..match_len {
                if out.len() >= MAX_CONTAINER_EXPANDED
                    || expected_len.is_some_and(|l| out.len() >= l)
                {
                    break;
                }
                let b = out[out.len() - dist];
                out.push(b);
            }
        }
    }
    out
}

fn read_u16(data: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let raw: [u8; 2] = data.get(off..off + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(raw),
        Endian::Big => u16::from_be_bytes(raw),
    })
}

fn read_u32(data: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let raw: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn checksum_compute(kind: u8, bytes: &[u8], endian: Endian) -> Option<(&'static str, u32)> {
    match kind {
        1 => Some(("crc32", crc32fast::hash(bytes))),
        2 => Some(("crc16_ccitt", u32::from(crc16_ccitt(bytes)))),
        3 => Some(("additive32", additive_checksum_32(bytes, endian))),
        4 => Some(("additive16", u32::from(additive_checksum_16(bytes, endian)))),
        _ => None,
    }
}

fn make_diagnostic(
    core: &str,
    kind: FlashDiagnosticKind,
    start: u64,
    size: usize,
    partition: &str,
    detail: String,
) -> FlashDiagnostic {
    FlashDiagnostic {
        core: core.to_owned(),
        kind,
        start,
        end: start.saturating_add(size as u64),
        previous_partition: partition.to_owned(),
        next_partition: partition.to_owned(),
        detail: Some(detail),
    }
}

struct BlockDiagInput<'a> {
    core: &'a str,
    name: &'a str,
    address: u64,
    stored: &'a [u8],
    raw: &'a [u8],
    comp_name: &'a str,
    encrypted: bool,
    checksum_ok: Option<(String, u32, u32, bool)>,
}

fn evaluate_block_diagnostics(
    input: BlockDiagInput<'_>,
    diagnostics: &mut Vec<FlashDiagnostic>,
) -> FlashBlockInspection {
    let BlockDiagInput {
        core,
        name,
        address,
        stored,
        raw,
        comp_name,
        encrypted,
        checksum_ok,
    } = input;
    let entropy = shannon_entropy(raw);
    if encrypted {
        diagnostics.push(make_diagnostic(
            core,
            FlashDiagnosticKind::EncryptedBlock,
            address,
            raw.len(),
            name,
            format!("Block '{name}' is marked encrypted (entropy={entropy:.2}); skipping instruction decode."),
        ));
    } else if is_high_entropy_block(raw, entropy) {
        diagnostics.push(make_diagnostic(
            core,
            FlashDiagnosticKind::HighEntropyBlock,
            address,
            raw.len(),
            name,
            format!("Block '{name}' has high Shannon entropy ({entropy:.2} bits/byte), likely encrypted or opaque compressed payload."),
        ));
    }
    if comp_name != "none" && !encrypted {
        diagnostics.push(make_diagnostic(
            core,
            FlashDiagnosticKind::CompressedBlock,
            address,
            raw.len(),
            name,
            format!(
                "Block '{name}' decompressed from {comp_name} ({} -> {} bytes).",
                stored.len(),
                raw.len()
            ),
        ));
    }
    let (checksum_kind, checksum_expected, checksum_computed, checksum_valid) =
        if let Some((kind, exp, comp, valid)) = checksum_ok {
            if !valid {
                diagnostics.push(make_diagnostic(
                core,
                FlashDiagnosticKind::ChecksumMismatch,
                address,
                raw.len(),
                name,
                format!(
                    "Block '{name}' {kind} mismatch: expected 0x{exp:08X}, computed 0x{comp:08X}."
                ),
            ));
            }
            (Some(kind), Some(exp), Some(comp), Some(valid))
        } else {
            (None, None, None, None)
        };
    FlashBlockInspection {
        index: 0,
        name: name.to_owned(),
        address,
        raw_size: raw.len(),
        stored_size: stored.len(),
        compression: comp_name.to_owned(),
        encrypted,
        shannon_entropy: (entropy * 1000.0).round() / 1000.0,
        checksum_kind,
        checksum_expected,
        checksum_computed,
        checksum_valid,
        sha256: Some(sha256_hex(raw)),
    }
}

fn layout_from_blocks(
    format: &'static str,
    group: &str,
    blocks: Vec<(u64, String, Vec<u8>, bool)>,
    raw_override: Option<RawOptions>,
    total_len: usize,
) -> Result<Layout, String> {
    if blocks.is_empty() {
        return Err(format!("{format} container produced no loadable blocks."));
    }
    let addrs: Vec<u64> = blocks.iter().map(|(a, _, _, _)| *a).collect();
    let (arch, endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new(format, arch, endian, arch.bits());
    layout.slice = 0..total_len;
    layout.raw = raw_override;
    for (addr, name, bytes, exec) in blocks {
        let len = bytes.len();
        layout.sections.push(Section {
            group: group.into(),
            name,
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: exec,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = layout
        .sections
        .iter()
        .find(|s| s.executable && s.file_size > 0)
        .map(|s| s.address)
        .or(layout.image_base);
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

// ============================================================================
// 1. VAG .FRF Container (Header + Container-Declared XOR De-obfuscation + ZIP/ODX-F/SGO)
// ============================================================================

pub fn looks_like_frf(data: &[u8]) -> bool {
    data.starts_with(b"FRF\0") || data.starts_with(b"FRF1") || data.starts_with(b"VAGFRF\0\0")
}

fn unpack_zip_entry(method: u16, raw: &[u8]) -> Option<Vec<u8>> {
    match method {
        0 => Some(raw.to_vec()),
        8 => {
            let mut dec =
                flate2::read::DeflateDecoder::new(raw).take((MAX_CONTAINER_EXPANDED + 1) as u64);
            let mut out = Vec::new();
            if dec.read_to_end(&mut out).is_ok() && out.len() <= MAX_CONTAINER_EXPANDED {
                Some(out)
            } else {
                None
            }
        }
        _ => None,
    }
}

fn is_supported_zip_member(name: &str, buf: &[u8]) -> bool {
    name.ends_with(".odx")
        || name.ends_with(".odx-f")
        || name.ends_with(".sgo")
        || name.ends_with(".bin")
        || looks_like_odx_flash(buf)
        || looks_like_sgo(buf)
}

fn extract_zip_first_supported(bytes: &[u8]) -> Option<Vec<u8>> {
    let mut off = 0usize;
    let mut has_data_desc = false;
    while off + 30 <= bytes.len() {
        if bytes[off..off + 4] != [0x50, 0x4B, 0x03, 0x04] {
            break;
        }
        let flags = u16::from_le_bytes([bytes[off + 6], bytes[off + 7]]);
        let method = u16::from_le_bytes([bytes[off + 8], bytes[off + 9]]);
        let comp_sz = u32::from_le_bytes(bytes[off + 18..off + 22].try_into().ok()?) as usize;
        let name_len = u16::from_le_bytes([bytes[off + 26], bytes[off + 27]]) as usize;
        let extra_len = u16::from_le_bytes([bytes[off + 28], bytes[off + 29]]) as usize;
        let name_start = off + 30;
        let data_start = name_start.checked_add(name_len)?.checked_add(extra_len)?;
        if (flags & 0x0008) != 0 && comp_sz == 0 {
            has_data_desc = true;
            break;
        }
        let data_end = data_start.checked_add(comp_sz)?;
        if data_end > bytes.len() {
            break;
        }
        let name =
            String::from_utf8_lossy(&bytes[name_start..name_start + name_len]).to_ascii_lowercase();
        if let Some(buf) = unpack_zip_entry(method, &bytes[data_start..data_end])
            && is_supported_zip_member(&name, &buf)
        {
            return Some(buf);
        }
        off = data_end;
    }

    // Streaming ZIP archives set bit 3 (0x08) and write comp_sz=0 in the local header,
    // recording true compressed size in Central Directory (PK\x01\x02) headers at the end.
    if has_data_desc || bytes.len() >= 46 {
        let mut cd = 0usize;
        while cd + 46 <= bytes.len() {
            let Some(rel) = bytes[cd..]
                .windows(4)
                .position(|w| w == [0x50, 0x4B, 0x01, 0x02])
            else {
                break;
            };
            let pos = cd + rel;
            if pos + 46 > bytes.len() {
                break;
            }
            let method = u16::from_le_bytes([bytes[pos + 10], bytes[pos + 11]]);
            let comp_sz = u32::from_le_bytes(bytes[pos + 20..pos + 24].try_into().ok()?) as usize;
            let name_len = u16::from_le_bytes([bytes[pos + 28], bytes[pos + 29]]) as usize;
            let extra_len = u16::from_le_bytes([bytes[pos + 30], bytes[pos + 31]]) as usize;
            let comment_len = u16::from_le_bytes([bytes[pos + 32], bytes[pos + 33]]) as usize;
            let lfh_off = u32::from_le_bytes(bytes[pos + 42..pos + 46].try_into().ok()?) as usize;
            if pos + 46 + name_len <= bytes.len()
                && lfh_off + 30 <= bytes.len()
                && bytes[lfh_off..lfh_off + 4] == [0x50, 0x4B, 0x03, 0x04]
            {
                let lfh_name_len =
                    u16::from_le_bytes([bytes[lfh_off + 26], bytes[lfh_off + 27]]) as usize;
                let lfh_extra_len =
                    u16::from_le_bytes([bytes[lfh_off + 28], bytes[lfh_off + 29]]) as usize;
                let data_start = lfh_off
                    .saturating_add(30)
                    .saturating_add(lfh_name_len)
                    .saturating_add(lfh_extra_len);
                let data_end = data_start.saturating_add(comp_sz);
                if data_end <= bytes.len() {
                    let name = String::from_utf8_lossy(&bytes[pos + 46..pos + 46 + name_len])
                        .to_ascii_lowercase();
                    if let Some(buf) = unpack_zip_entry(method, &bytes[data_start..data_end])
                        && is_supported_zip_member(&name, &buf)
                    {
                        return Some(buf);
                    }
                }
            }
            cd = pos
                .saturating_add(46)
                .saturating_add(name_len)
                .saturating_add(extra_len)
                .saturating_add(comment_len);
        }
    }
    None
}

fn parse_frf_inner(
    data: &[u8],
    raw_override: Option<RawOptions>,
    verify_crc: bool,
) -> Result<(Layout, FlashInspectionReport), String> {
    if !looks_like_frf(data) {
        return Err("Not a VAG FRF flash container.".into());
    }
    let hdr_base = if data.starts_with(b"VAGFRF\0\0") {
        8
    } else {
        4
    };
    if data.len() < hdr_base + 16 {
        return Err("Truncated VAG FRF header.".into());
    }
    let _version = read_u16(data, hdr_base, Endian::Little).unwrap_or(1);
    let flags = read_u16(data, hdr_base + 2, Endian::Little).unwrap_or(0);
    let xor_key_len = usize::from(read_u16(data, hdr_base + 4, Endian::Little).unwrap_or(0));
    let part_len = usize::from(read_u16(data, hdr_base + 6, Endian::Little).unwrap_or(0));
    let payload_len = read_u32(data, hdr_base + 8, Endian::Little).unwrap_or(0) as usize;
    let expected_crc = read_u32(data, hdr_base + 12, Endian::Little).unwrap_or(0);

    let key_start = hdr_base + 16;
    let part_start = key_start
        .checked_add(xor_key_len)
        .ok_or("FRF key overflow.")?;
    let payload_start = part_start
        .checked_add(part_len)
        .ok_or("FRF part overflow.")?;
    let payload_end = payload_start
        .checked_add(payload_len)
        .filter(|&e| e <= data.len())
        .ok_or("FRF payload out of bounds.")?;
    let xor_key = &data[key_start..part_start];
    let sw_part = String::from_utf8_lossy(&data[part_start..payload_start])
        .trim_end_matches('\0')
        .to_owned();
    let mut payload = data[payload_start..payload_end].to_vec();
    if (flags & 1 != 0 || !xor_key.is_empty()) && !xor_key.is_empty() {
        for (i, b) in payload.iter_mut().enumerate() {
            *b ^= xor_key[i % xor_key.len()];
        }
    }
    let actual_crc = crc32fast::hash(&payload);
    let crc_valid = expected_crc == 0 || actual_crc == expected_crc;
    if verify_crc && !crc_valid {
        return Err(format!(
            "VAG FRF payload CRC-32 mismatch (expected 0x{expected_crc:08X}, computed 0x{actual_crc:08X})."
        ));
    }

    let inner = if payload.starts_with(b"PK\x03\x04") {
        extract_zip_first_supported(&payload).unwrap_or(payload)
    } else {
        payload
    };

    let inner_layout = if looks_like_odx_flash(&inner) {
        parse_odx_flash(&inner, raw_override)
    } else if looks_like_sgo(&inner) {
        parse_sgo(&inner, raw_override)
    } else if looks_like_oem_block_header(&inner) {
        parse_oem_block_container(&inner, raw_override)
    } else {
        Err(String::new())
    };
    let mut layout = match inner_layout {
        Ok(l) => l,
        Err(err) if verify_crc && !err.is_empty() => return Err(err),
        Err(_) => {
            let base = raw_override.map_or(0x8000_0000, |r| r.base);
            layout_from_blocks(
                "VAG FRF",
                "FRF",
                vec![(base, "frf_payload".into(), inner, crc_valid)],
                raw_override,
                data.len(),
            )?
        }
    };
    layout.format = "VAG FRF";

    let mut diagnostics = Vec::new();
    if !crc_valid {
        diagnostics.push(make_diagnostic(
            "frf",
            FlashDiagnosticKind::ChecksumMismatch,
            0,
            payload_len,
            "frf_payload",
            format!("VAG FRF CRC-32 mismatch: expected 0x{expected_crc:08X}, computed 0x{actual_crc:08X}"),
        ));
    }
    let mut report = inspect_layout_bytes_only("VAG FRF", &layout);
    report.sw_part_number = (!sw_part.is_empty()).then_some(sw_part);
    report.global_checksum_expected = (expected_crc != 0).then_some(expected_crc);
    report.global_checksum_computed = Some(actual_crc);
    report.global_checksum_valid = (expected_crc != 0).then_some(crc_valid);
    report.diagnostics.extend(diagnostics);
    Ok((layout, report))
}

pub fn parse_frf(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    parse_frf_inner(data, raw_override, true).map(|(l, _)| l)
}

// ============================================================================
// 2. BMW/MINI .0pa / .0da / .btld / .swfl
// ============================================================================

pub fn looks_like_bmw_flash(data: &[u8]) -> bool {
    if data.starts_with(b"BMWSWE\0\0") || data.starts_with(b"SWE1") {
        return true;
    }
    let head = String::from_utf8_lossy(&data[..data.len().min(512)]);
    (head.contains("$$") || head.contains("$SG_NR") || head.contains("$SW_NR"))
        && (head.contains("\n:")
            || head.contains("\nS1")
            || head.contains("\nS2")
            || head.contains("\nS3"))
}

fn parse_bmw_inner(
    data: &[u8],
    raw_override: Option<RawOptions>,
    verify_crc: bool,
) -> Result<(Layout, FlashInspectionReport), String> {
    if !looks_like_bmw_flash(data) {
        return Err("Not a BMW 0PA/0DA/SWE flash container.".into());
    }
    if data.starts_with(b"BMWSWE\0\0") || data.starts_with(b"SWE1") {
        // Binary SWE (.btld / .swfl)
        let hdr_off = if data.starts_with(b"BMWSWE\0\0") {
            8
        } else {
            4
        };
        if data.len() < hdr_off + 28 {
            return Err("Truncated BMW SWE header.".into());
        }
        let class_raw = String::from_utf8_lossy(&data[hdr_off..hdr_off + 4])
            .trim_end_matches('\0')
            .to_owned();
        let sw_part = String::from_utf8_lossy(&data[hdr_off + 4..hdr_off + 16])
            .trim_end_matches('\0')
            .to_owned();
        let block_count = usize::from(read_u16(data, hdr_off + 16, Endian::Big).unwrap_or(0));
        let sig_len = read_u16(data, hdr_off + 18, Endian::Big).unwrap_or(0) as usize;
        let expected_global = read_u32(data, hdr_off + 20, Endian::Big).unwrap_or(0);
        let table_start = hdr_off + 24;
        let table_end = table_start + block_count * 20;
        if block_count == 0 || data.len() < table_end {
            return Err("Invalid or truncated BMW SWE block table.".into());
        }
        let mut blocks = Vec::new();
        let mut inspected = Vec::new();
        let mut diagnostics = Vec::new();
        let mut global_hasher = crc32fast::Hasher::new();

        for i in 0..block_count {
            let off = table_start + i * 20;
            let addr = u64::from(read_u32(data, off, Endian::Big).unwrap_or(0));
            let stored_len = read_u32(data, off + 4, Endian::Big).unwrap_or(0) as usize;
            let data_off = read_u32(data, off + 8, Endian::Big).unwrap_or(0) as usize;
            let comp = data[off + 12];
            let encrypted = data[off + 13] != 0;
            let csum_kind = data[off + 14];
            let expected_csum = read_u32(data, off + 16, Endian::Big).unwrap_or(0);
            let data_end = data_off
                .checked_add(stored_len)
                .filter(|&e| e <= data.len())
                .ok_or("BMW SWE block out of bounds.")?;
            let stored = &data[data_off..data_end];
            global_hasher.update(stored);
            let (comp_name, decoded) = match comp {
                0 => ("none", stored.to_vec()),
                1 => ("zlib", decompress_zlib_or_deflate(stored)?),
                2 => ("lzss", decompress_automotive_lzss(stored, None)),
                3 => ("lz77", decompress_automotive_lz77(stored, None)),
                4 => ("rle", decompress_automotive_rle(stored, None)),
                _ => ("unknown", stored.to_vec()),
            };
            let csum_res = checksum_compute(csum_kind, stored, Endian::Big).map(|(k, comp_val)| {
                let ok = comp_val == expected_csum
                    || checksum_compute(csum_kind, &decoded, Endian::Big)
                        .is_some_and(|(_, d_val)| d_val == expected_csum);
                (k.to_owned(), expected_csum, comp_val, ok)
            });
            if verify_crc && csum_res.as_ref().is_some_and(|(_, _, _, ok)| !*ok) {
                return Err(format!(
                    "BMW SWE block {i} checksum mismatch at 0x{addr:08X}."
                ));
            }
            let name = format!("swe_{}_{i}", class_raw.to_ascii_lowercase());
            let mut blk = evaluate_block_diagnostics(
                BlockDiagInput {
                    core: "bmw_swe",
                    name: &name,
                    address: addr,
                    stored,
                    raw: &decoded,
                    comp_name,
                    encrypted,
                    checksum_ok: csum_res,
                },
                &mut diagnostics,
            );
            blk.index = i;
            let exec = !encrypted && blk.shannon_entropy < HIGH_ENTROPY_THRESHOLD;
            inspected.push(blk);
            blocks.push((addr, name, decoded, exec));
        }

        let actual_global = global_hasher.finalize();
        let global_ok = expected_global == 0 || actual_global == expected_global;
        if verify_crc && !global_ok {
            return Err("BMW SWE global CRC-32 mismatch.".into());
        }
        if !global_ok {
            diagnostics.push(make_diagnostic(
                "bmw_swe",
                FlashDiagnosticKind::ChecksumMismatch,
                0,
                data.len(),
                "global",
                format!("BMW SWE global CRC-32 mismatch: expected 0x{expected_global:08X}, computed 0x{actual_global:08X}"),
            ));
        }
        let layout = layout_from_blocks("BMW Flash", "BMW SWE", blocks, raw_override, data.len())?;
        let boot_security = scan_layout_boot_headers(&layout);
        let report = FlashInspectionReport {
            container_kind: format!("BMW SWE ({class_raw})"),
            sw_part_number: (!sw_part.is_empty()).then_some(sw_part),
            hw_part_number: None,
            sw_version: Some(class_raw),
            signature_present: Some(sig_len > 0),
            global_checksum_expected: (expected_global != 0).then_some(expected_global),
            global_checksum_computed: Some(actual_global),
            global_checksum_valid: (expected_global != 0).then_some(global_ok),
            sha256: Some(layout_payload_sha256(&layout, data)),
            blocks: inspected,
            oem_headers: Vec::new(),
            diagnostics,
            boot_security,
        };
        return Ok((layout, report));
    }

    // ASCII .0pa / .0da (header comments starting with '$' followed by IHEX or SREC)
    let text = std::str::from_utf8(data).map_err(|_| "BMW ASCII flash is not UTF-8.")?;
    let mut sw_part = None;
    let mut hw_part = None;
    let mut sw_ver = None;
    let mut expected_checksum: Option<u32> = None;
    let mut expected_sha256: Option<String> = None;
    let mut payload_lines = String::new();
    for line in text.lines() {
        let t = line.trim();
        if t.is_empty() {
            continue;
        }
        if let Some(rest) = t.strip_prefix('$') {
            let clean = rest.trim_start_matches('$').trim();
            if let Some(v) = clean
                .strip_prefix("SW_NR")
                .or_else(|| clean.strip_prefix("SG_NR"))
            {
                sw_part = Some(v.trim().trim_start_matches([':', '=']).trim().to_owned());
            } else if let Some(v) = clean.strip_prefix("HW_NR") {
                hw_part = Some(v.trim().trim_start_matches([':', '=']).trim().to_owned());
            } else if let Some(v) = clean.strip_prefix("VERSION") {
                sw_ver = Some(v.trim().trim_start_matches([':', '=']).trim().to_owned());
            } else if let Some(v) = clean.strip_prefix("CHECKSUM") {
                let raw_hex = v
                    .trim()
                    .trim_start_matches([':', '='])
                    .trim()
                    .trim_start_matches("0x")
                    .trim_start_matches("0X");
                expected_checksum = u32::from_str_radix(raw_hex, 16).ok();
            } else if let Some(v) = clean.strip_prefix("SHA256") {
                let digest = v
                    .trim()
                    .trim_start_matches([':', '='])
                    .trim()
                    .to_ascii_lowercase();
                if digest.len() == 64 && digest.chars().all(|c| c.is_ascii_hexdigit()) {
                    expected_sha256 = Some(digest);
                }
            }
            continue;
        }
        payload_lines.push_str(t);
        payload_lines.push('\n');
    }
    let mut layout = if payload_lines.trim_start().starts_with(':') {
        crate::binary::console::parse_ihex(payload_lines.as_bytes(), raw_override)?
    } else {
        crate::binary::console::parse_srec(payload_lines.as_bytes(), raw_override)?
    };
    layout.format = "BMW Flash";
    let mut report = inspect_layout_bytes_only("BMW ASCII 0PA/0DA", &layout);
    report.sw_part_number = sw_part;
    report.hw_part_number = hw_part;
    report.sw_version = sw_ver;
    let payload_sha = layout_payload_sha256(&layout, payload_lines.as_bytes());
    let mut payload_bytes = Vec::new();
    for sec in &layout.sections {
        if !sec.group.contains("Mirror")
            && let Some(bytes) = &sec.data
        {
            payload_bytes.extend_from_slice(bytes.as_ref());
        }
    }
    if let Some(exp_crc) = expected_checksum {
        let crc = crc32fast::hash(&payload_bytes);
        let add_sum = payload_bytes
            .iter()
            .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)));
        let valid = exp_crc == crc || exp_crc == add_sum;
        report.global_checksum_expected = Some(exp_crc);
        report.global_checksum_computed = Some(if exp_crc == add_sum { add_sum } else { crc });
        report.global_checksum_valid = Some(valid);
        if !valid {
            report.diagnostics.push(make_diagnostic(
                "BMW ASCII 0PA/0DA",
                FlashDiagnosticKind::ChecksumMismatch,
                0,
                payload_bytes.len(),
                "$CHECKSUM",
                format!(
                    "BMW ASCII $CHECKSUM mismatch: expected 0x{exp_crc:08X}, computed CRC-32 0x{crc:08X}."
                ),
            ));
        }
    }
    if let Some(exp_sha) = expected_sha256 {
        let raw_sha = sha256_hex(payload_lines.as_bytes());
        if exp_sha != payload_sha && exp_sha != raw_sha {
            report.diagnostics.push(make_diagnostic(
                "BMW ASCII 0PA/0DA",
                FlashDiagnosticKind::ChecksumMismatch,
                0,
                payload_bytes.len(),
                "$SHA256",
                format!("BMW ASCII $SHA256 mismatch: expected {exp_sha}, computed {payload_sha}."),
            ));
        }
    }
    report.sha256 = Some(payload_sha);
    Ok((layout, report))
}

pub fn parse_bmw_flash(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    parse_bmw_inner(data, raw_override, true).map(|(l, _)| l)
}

// ============================================================================
// 3. GM / Stellantis .GBF Multi-Block Container
// ============================================================================

pub fn looks_like_gbf(data: &[u8]) -> bool {
    data.starts_with(b"GBF\0") || data.starts_with(b"GBF1") || data.starts_with(b"STLF")
}

fn parse_gbf_inner(
    data: &[u8],
    raw_override: Option<RawOptions>,
    verify_crc: bool,
) -> Result<(Layout, FlashInspectionReport), String> {
    if !looks_like_gbf(data) {
        return Err("Not a GM/Stellantis GBF container.".into());
    }
    if data.len() < 32 {
        return Err("Truncated GBF header.".into());
    }
    let endian = if data[4] == 1 {
        Endian::Big
    } else {
        Endian::Little
    };
    let block_count = usize::from(read_u16(data, 6, endian).unwrap_or(0));
    let part_number = String::from_utf8_lossy(&data[8..24])
        .trim_end_matches('\0')
        .to_owned();
    let expected_global = read_u32(data, 24, endian).unwrap_or(0);
    let table_start = 32usize;
    let table_end = table_start + block_count * 24;
    if block_count == 0 || data.len() < table_end {
        return Err("Invalid or truncated GBF block table.".into());
    }

    let mut blocks = Vec::new();
    let mut inspected = Vec::new();
    let mut diagnostics = Vec::new();
    let mut global_hasher = crc32fast::Hasher::new();

    for i in 0..block_count {
        let off = table_start + i * 24;
        let addr = u64::from(read_u32(data, off, endian).unwrap_or(0));
        let raw_len = read_u32(data, off + 4, endian).unwrap_or(0) as usize;
        let stored_len = read_u32(data, off + 8, endian).unwrap_or(0) as usize;
        let data_off = read_u32(data, off + 12, endian).unwrap_or(0) as usize;
        let comp = data[off + 16];
        let encrypted = data[off + 17] != 0;
        let csum_kind = data[off + 18];
        let expected_csum = read_u32(data, off + 20, endian).unwrap_or(0);
        let data_end = data_off
            .checked_add(stored_len)
            .filter(|&e| e <= data.len())
            .ok_or("GBF block payload out of bounds.")?;
        let stored = &data[data_off..data_end];
        global_hasher.update(stored);
        let (comp_name, decoded) = if encrypted {
            ("encrypted", stored.to_vec())
        } else {
            match comp {
                0 => ("none", stored.to_vec()),
                1 => ("zlib", decompress_zlib_or_deflate(stored)?),
                2 => ("lzss", decompress_automotive_lzss(stored, Some(raw_len))),
                3 => ("lz77", decompress_automotive_lz77(stored, Some(raw_len))),
                4 => ("rle", decompress_automotive_rle(stored, Some(raw_len))),
                _ => ("unknown", stored.to_vec()),
            }
        };
        let csum_res = checksum_compute(csum_kind, stored, endian).map(|(k, comp_val)| {
            let ok = comp_val == expected_csum
                || checksum_compute(csum_kind, &decoded, endian)
                    .is_some_and(|(_, d_val)| d_val == expected_csum);
            (k.to_owned(), expected_csum, comp_val, ok)
        });
        if verify_crc && csum_res.as_ref().is_some_and(|(_, _, _, ok)| !*ok) {
            return Err(format!("GBF block {i} checksum mismatch at 0x{addr:08X}."));
        }
        let name = format!("gbf_blk_{i}");
        let mut blk = evaluate_block_diagnostics(
            BlockDiagInput {
                core: "gbf",
                name: &name,
                address: addr,
                stored,
                raw: &decoded,
                comp_name,
                encrypted,
                checksum_ok: csum_res,
            },
            &mut diagnostics,
        );
        blk.index = i;
        let exec = !encrypted && blk.shannon_entropy < HIGH_ENTROPY_THRESHOLD;
        inspected.push(blk);
        blocks.push((addr, name, decoded, exec));
    }

    let actual_global = global_hasher.finalize();
    let global_ok = expected_global == 0 || actual_global == expected_global;
    if verify_crc && !global_ok {
        return Err("GBF global CRC-32 mismatch.".into());
    }
    if !global_ok {
        diagnostics.push(make_diagnostic(
            "gbf",
            FlashDiagnosticKind::ChecksumMismatch,
            0,
            data.len(),
            "global",
            format!("GBF global CRC-32 mismatch: expected 0x{expected_global:08X}, computed 0x{actual_global:08X}"),
        ));
    }

    let layout = layout_from_blocks("GM/Stellantis GBF", "GBF", blocks, raw_override, data.len())?;
    let boot_security = scan_layout_boot_headers(&layout);
    let report = FlashInspectionReport {
        container_kind: "GM/Stellantis GBF".into(),
        sw_part_number: (!part_number.is_empty()).then_some(part_number),
        hw_part_number: None,
        sw_version: None,
        signature_present: None,
        global_checksum_expected: (expected_global != 0).then_some(expected_global),
        global_checksum_computed: Some(actual_global),
        global_checksum_valid: (expected_global != 0).then_some(global_ok),
        sha256: Some(layout_payload_sha256(&layout, data)),
        blocks: inspected,
        oem_headers: Vec::new(),
        diagnostics,
        boot_security,
    };
    Ok((layout, report))
}

pub fn parse_gbf(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    parse_gbf_inner(data, raw_override, true).map(|(l, _)| l)
}

// ============================================================================
// 4. Bosch MED17/MG1/MD1 & Continental/Vitesco Block & Checksum Headers
// ============================================================================

pub fn looks_like_oem_block_header(data: &[u8]) -> bool {
    data.starts_with(b"BOSCHBLK")
        || data.starts_with(b"BCH1")
        || data.starts_with(b"CONTIBLK")
        || data.starts_with(b"CNT1")
        || data.starts_with(b"VITESCO\0")
}

fn oem_vendor_name(magic: &[u8]) -> Option<(&'static str, usize)> {
    if magic.starts_with(b"BOSCHBLK") {
        Some(("Bosch MED17/MG1", 8))
    } else if magic.starts_with(b"BCH1") {
        Some(("Bosch Block", 4))
    } else if magic.starts_with(b"CONTIBLK") {
        Some(("Continental/Vitesco", 8))
    } else if magic.starts_with(b"CNT1") {
        Some(("Continental Block", 4))
    } else if magic.starts_with(b"VITESCO\0") {
        Some(("Vitesco", 8))
    } else {
        None
    }
}

fn parse_oem_block_inner(
    data: &[u8],
    raw_override: Option<RawOptions>,
    verify_crc: bool,
) -> Result<(Layout, FlashInspectionReport), String> {
    let (vendor, hdr_off) = oem_vendor_name(data)
        .ok_or_else(|| "Not a Bosch/Continental OEM block flash container.".to_owned())?;
    if data.len() < hdr_off + 24 {
        return Err("Truncated OEM block header.".into());
    }
    let endian = if data[hdr_off] == 1 {
        Endian::Big
    } else {
        Endian::Little
    };
    let block_count = usize::from(read_u16(data, hdr_off + 2, endian).unwrap_or(0));
    let sw_ver = String::from_utf8_lossy(&data[hdr_off + 4..hdr_off + 20])
        .trim_end_matches('\0')
        .to_owned();
    let expected_hdr_crc = read_u32(data, hdr_off + 20, endian).unwrap_or(0);
    let table_start = hdr_off + 24;
    let table_end = table_start + block_count * 24;
    if block_count == 0 || data.len() < table_end {
        return Err("Invalid or truncated OEM block table.".into());
    }

    let mut blocks = Vec::new();
    let mut inspected = Vec::new();
    let mut diagnostics = Vec::new();
    let mut valid_count = 0usize;
    let mut failed_count = 0usize;

    for i in 0..block_count {
        let off = table_start + i * 24;
        let addr = u64::from(read_u32(data, off, endian).unwrap_or(0));
        let raw_len = read_u32(data, off + 4, endian).unwrap_or(0) as usize;
        let stored_len = read_u32(data, off + 8, endian).unwrap_or(0) as usize;
        let data_off = read_u32(data, off + 12, endian).unwrap_or(0) as usize;
        let comp = data[off + 16];
        let encrypted = data[off + 17] != 0;
        let csum_kind = data[off + 18];
        let expected_csum = read_u32(data, off + 20, endian).unwrap_or(0);
        let data_end = data_off
            .checked_add(stored_len)
            .filter(|&e| e <= data.len())
            .ok_or("OEM block payload out of bounds.")?;
        let stored = &data[data_off..data_end];
        let (comp_name, decoded) = if encrypted {
            ("encrypted", stored.to_vec())
        } else {
            match comp {
                0 => ("none", stored.to_vec()),
                1 => ("zlib", decompress_zlib_or_deflate(stored)?),
                2 => ("lzss", decompress_automotive_lzss(stored, Some(raw_len))),
                3 => ("lz77", decompress_automotive_lz77(stored, Some(raw_len))),
                4 => ("rle", decompress_automotive_rle(stored, Some(raw_len))),
                _ => ("unknown", stored.to_vec()),
            }
        };
        let csum_res = checksum_compute(csum_kind, &decoded, endian).map(|(k, comp_val)| {
            let ok = comp_val == expected_csum
                || checksum_compute(csum_kind, stored, endian)
                    .is_some_and(|(_, s_val)| s_val == expected_csum);
            if ok {
                valid_count += 1;
            } else {
                failed_count += 1;
            }
            (k.to_owned(), expected_csum, comp_val, ok)
        });
        if verify_crc && csum_res.as_ref().is_some_and(|(_, _, _, ok)| !*ok) {
            return Err(format!(
                "{vendor} block {i} checksum mismatch at 0x{addr:08X}."
            ));
        }
        let name = format!("oem_blk_{i}");
        let mut blk = evaluate_block_diagnostics(
            BlockDiagInput {
                core: vendor,
                name: &name,
                address: addr,
                stored,
                raw: &decoded,
                comp_name,
                encrypted,
                checksum_ok: csum_res,
            },
            &mut diagnostics,
        );
        blk.index = i;
        let exec = !encrypted && blk.shannon_entropy < HIGH_ENTROPY_THRESHOLD;
        inspected.push(blk);
        blocks.push((addr, name, decoded, exec));
    }

    let hdr_crc_actual = crc32fast::hash(&data[table_start..table_end]);
    let hdr_ok = expected_hdr_crc == 0 || hdr_crc_actual == expected_hdr_crc;
    if !hdr_ok {
        diagnostics.push(make_diagnostic(
            vendor,
            FlashDiagnosticKind::ChecksumMismatch,
            0,
            table_end,
            "header_table",
            format!("{vendor} block table CRC-32 mismatch: expected 0x{expected_hdr_crc:08X}, computed 0x{hdr_crc_actual:08X}"),
        ));
    }
    let layout = layout_from_blocks("OEM Block Flash", vendor, blocks, raw_override, data.len())?;
    let boot_security = scan_layout_boot_headers(&layout);
    let oem_header = OemBlockHeaderInfo {
        vendor: vendor.into(),
        address: layout.image_base.unwrap_or(0),
        offset: 0,
        sw_version: (!sw_ver.is_empty()).then_some(sw_ver.clone()),
        block_count,
        checksums_valid: valid_count,
        checksums_failed: failed_count,
    };
    let report = FlashInspectionReport {
        container_kind: vendor.into(),
        sw_part_number: None,
        hw_part_number: None,
        sw_version: (!sw_ver.is_empty()).then_some(sw_ver),
        signature_present: None,
        global_checksum_expected: (expected_hdr_crc != 0).then_some(expected_hdr_crc),
        global_checksum_computed: Some(hdr_crc_actual),
        global_checksum_valid: (expected_hdr_crc != 0).then_some(hdr_ok),
        sha256: Some(layout_payload_sha256(&layout, data)),
        blocks: inspected,
        oem_headers: vec![oem_header],
        diagnostics,
        boot_security,
    };
    Ok((layout, report))
}

pub fn parse_oem_block_container(
    data: &[u8],
    raw_override: Option<RawOptions>,
) -> Result<Layout, String> {
    parse_oem_block_inner(data, raw_override, true).map(|(l, _)| l)
}

/// Scan raw/section bytes for embedded Bosch (`BOSCHBLK`) or Continental (`CONTIBLK`/`VITESCO\0`)
/// block-checksum headers (`{start_va, end_va_excl_or_len, csum_kind, expected_csum}` relative to `base_addr`).
pub fn scan_embedded_oem_block_headers(
    bytes: &[u8],
    base_addr: u64,
    endian: Endian,
) -> (
    Vec<OemBlockHeaderInfo>,
    Vec<FlashBlockInspection>,
    Vec<FlashDiagnostic>,
) {
    let mut headers = Vec::new();
    let mut inspected = Vec::new();
    let mut diagnostics = Vec::new();

    for (magic, vendor) in [
        (&b"BOSCHBLK"[..], "Bosch MED17/MG1"),
        (&b"CONTIBLK"[..], "Continental/Vitesco"),
        (&b"VITESCO\0"[..], "Vitesco"),
    ] {
        for pos in memchr::memmem::find_iter(bytes, magic) {
            let hdr_off = pos + 8;
            if hdr_off + 24 > bytes.len() {
                continue;
            }
            let tbl_endian = if bytes[hdr_off] == 1 {
                Endian::Big
            } else if bytes[hdr_off] == 0 {
                Endian::Little
            } else {
                endian
            };
            let count = usize::from(read_u16(bytes, hdr_off + 2, tbl_endian).unwrap_or(0));
            if count == 0 || count > 64 {
                continue;
            }
            let sw_ver = String::from_utf8_lossy(&bytes[hdr_off + 4..hdr_off + 20])
                .trim_end_matches('\0')
                .to_owned();
            let table_start = hdr_off + 24;
            let Some(table_end) = table_start.checked_add(count * 16) else {
                continue;
            };
            if table_end > bytes.len() {
                continue;
            }
            let mut valid = 0usize;
            let mut failed = 0usize;
            for idx in 0..count {
                let row = table_start + idx * 16;
                let start_va = u64::from(read_u32(bytes, row, tbl_endian).unwrap_or(0));
                let len = read_u32(bytes, row + 4, tbl_endian).unwrap_or(0) as usize;
                let csum_kind = bytes[row + 8];
                let encrypted = bytes[row + 9] != 0;
                let expected = read_u32(bytes, row + 12, tbl_endian).unwrap_or(0);
                let Some(rel_off) = start_va
                    .checked_sub(base_addr)
                    .and_then(|d| usize::try_from(d).ok())
                else {
                    continue;
                };
                let Some(slice) = bytes.get(rel_off..rel_off.saturating_add(len)) else {
                    continue;
                };
                let csum_res = checksum_compute(csum_kind, slice, tbl_endian).map(|(k, comp)| {
                    let ok = comp == expected;
                    if ok {
                        valid += 1;
                    } else {
                        failed += 1;
                    }
                    (k.to_owned(), expected, comp, ok)
                });
                let name = format!("{vendor}_blk_{idx}");
                let mut blk = evaluate_block_diagnostics(
                    BlockDiagInput {
                        core: vendor,
                        name: &name,
                        address: start_va,
                        stored: slice,
                        raw: slice,
                        comp_name: "none",
                        encrypted,
                        checksum_ok: csum_res,
                    },
                    &mut diagnostics,
                );
                blk.index = inspected.len();
                inspected.push(blk);
            }
            if valid + failed > 0 || !inspected.is_empty() {
                headers.push(OemBlockHeaderInfo {
                    vendor: vendor.into(),
                    address: base_addr.wrapping_add(pos as u64),
                    offset: pos,
                    sw_version: (!sw_ver.is_empty()).then_some(sw_ver),
                    block_count: count,
                    checksums_valid: valid,
                    checksums_failed: failed,
                });
            }
        }
    }

    (headers, inspected, diagnostics)
}

fn scan_layout_boot_headers(layout: &Layout) -> BootSecurityReport {
    let mut combined = BootSecurityReport::default();
    for sec in &layout.sections {
        if sec.group.contains("Mirror") {
            continue;
        }
        if let Some(data) = &sec.data {
            let sub = scan_boot_security_headers(data, sec.address, Some(layout.architecture));
            combined.aurix_ucbs.extend(sub.aurix_ucbs);
            combined.nxp_boot.extend(sub.nxp_boot);
            combined.rh850_opbt.extend(sub.rh850_opbt);
            combined.issues.extend(sub.issues);
        }
    }
    combined
}

fn inspect_layout_bytes_only(container_kind: &str, layout: &Layout) -> FlashInspectionReport {
    let mut blocks = Vec::new();
    let mut diagnostics = Vec::new();
    let mut oem_headers = Vec::new();
    let mut boot_security = BootSecurityReport::default();

    for (idx, sec) in layout
        .sections
        .iter()
        .filter(|s| !s.group.contains("Mirror"))
        .enumerate()
    {
        if let Some(data) = &sec.data {
            let mut blk = evaluate_block_diagnostics(
                BlockDiagInput {
                    core: container_kind,
                    name: &sec.name,
                    address: sec.address,
                    stored: data,
                    raw: data,
                    comp_name: "none",
                    encrypted: false,
                    checksum_ok: None,
                },
                &mut diagnostics,
            );
            blk.index = idx;
            blocks.push(blk);

            let (hdrs, emb_blks, emb_diags) =
                scan_embedded_oem_block_headers(data, sec.address, layout.endian);
            oem_headers.extend(hdrs);
            blocks.extend(emb_blks);
            diagnostics.extend(emb_diags);

            let boot = scan_boot_security_headers(data, sec.address, Some(layout.architecture));
            boot_security.aurix_ucbs.extend(boot.aurix_ucbs);
            boot_security.nxp_boot.extend(boot.nxp_boot);
            boot_security.rh850_opbt.extend(boot.rh850_opbt);
            boot_security.issues.extend(boot.issues);
        }
    }

    FlashInspectionReport {
        container_kind: container_kind.to_owned(),
        sw_part_number: None,
        hw_part_number: None,
        sw_version: None,
        signature_present: None,
        global_checksum_expected: None,
        global_checksum_computed: None,
        global_checksum_valid: None,
        sha256: Some(layout_payload_sha256(layout, &[])),
        blocks,
        oem_headers,
        diagnostics,
        boot_security,
    }
}

/// Inspect an already-loaded `Layout` + backing byte slice (`Analysis`) for OEM block headers,
/// encrypted/high-entropy sections, and AURIX/NXP/RH850 boot-security headers.
pub fn inspect_layout_flash(bytes: &[u8], layout: &Layout) -> FlashInspectionReport {
    let payload = bytes.get(layout.slice.clone()).unwrap_or(bytes);
    let mut blocks = Vec::new();
    let mut diagnostics = Vec::new();
    let mut oem_headers = Vec::new();
    let mut boot_security = BootSecurityReport::default();

    for (idx, sec) in layout
        .sections
        .iter()
        .filter(|s| !s.group.contains("Mirror") && s.backed_size() > 0)
        .enumerate()
    {
        let sec_bytes = sec.bytes(payload);
        let entropy = shannon_entropy(sec_bytes);
        if is_high_entropy_block(sec_bytes, entropy) {
            diagnostics.push(make_diagnostic(
                layout.format,
                FlashDiagnosticKind::HighEntropyBlock,
                sec.address,
                sec_bytes.len(),
                &sec.name,
                format!(
                    "Section '{}' has high Shannon entropy ({entropy:.2} bits/byte).",
                    sec.name
                ),
            ));
        } else if sec_bytes.len() >= 16_384 {
            // Sliding-window entropy scan over 4 KiB blocks so embedded encrypted regions
            // cannot hide behind large 0xFF/zero padding or code segments in raw dumps.
            const WIN: usize = 4096;
            let mut span_start: Option<usize> = None;
            let mut max_win_ent = 0.0f64;
            let flush = |start_off: usize, end_off: usize, peak_e: f64, diags: &mut Vec<_>| {
                if end_off - start_off >= 8192 {
                    diags.push(make_diagnostic(
                        layout.format,
                        FlashDiagnosticKind::HighEntropyBlock,
                        sec.address + start_off as u64,
                        end_off - start_off,
                        &sec.name,
                        format!(
                            "Embedded region in '{}' (0x{:08X}..0x{:08X}) has high Shannon entropy ({peak_e:.2} bits/byte).",
                            sec.name,
                            sec.address + start_off as u64,
                            sec.address + end_off as u64
                        ),
                    ));
                }
            };
            for (c_idx, chunk) in sec_bytes.chunks(WIN).enumerate() {
                if chunk.len() < WIN {
                    break;
                }
                let ce = shannon_entropy(chunk);
                if ce >= 7.75 {
                    if span_start.is_none() {
                        span_start = Some(c_idx * WIN);
                        max_win_ent = ce;
                    } else {
                        max_win_ent = max_win_ent.max(ce);
                    }
                } else if let Some(s) = span_start.take() {
                    flush(s, c_idx * WIN, max_win_ent, &mut diagnostics);
                }
            }
            if let Some(s) = span_start {
                let end = (sec_bytes.len() / WIN) * WIN;
                flush(s, end, max_win_ent, &mut diagnostics);
            }
        }
        blocks.push(FlashBlockInspection {
            index: idx,
            name: sec.name.clone(),
            address: sec.address,
            raw_size: sec_bytes.len(),
            stored_size: sec_bytes.len(),
            compression: "none".into(),
            encrypted: false,
            shannon_entropy: (entropy * 1000.0).round() / 1000.0,
            checksum_kind: None,
            checksum_expected: None,
            checksum_computed: None,
            checksum_valid: None,
            sha256: Some(sha256_hex(sec_bytes)),
        });

        let (hdrs, emb_blks, emb_diags) =
            scan_embedded_oem_block_headers(sec_bytes, sec.address, layout.endian);
        oem_headers.extend(hdrs);
        blocks.extend(emb_blks);
        diagnostics.extend(emb_diags);

        let arch_hint = if matches!(layout.format, "Intel HEX" | "Motorola S-Record") {
            None
        } else {
            Some(layout.architecture)
        };
        let boot = scan_boot_security_headers(sec_bytes, sec.address, arch_hint);
        boot_security.aurix_ucbs.extend(boot.aurix_ucbs);
        boot_security.nxp_boot.extend(boot.nxp_boot);
        boot_security.rh850_opbt.extend(boot.rh850_opbt);
        boot_security.issues.extend(boot.issues);
    }

    FlashInspectionReport {
        container_kind: layout.format.to_owned(),
        sw_part_number: None,
        hw_part_number: None,
        sw_version: None,
        signature_present: None,
        global_checksum_expected: None,
        global_checksum_computed: None,
        global_checksum_valid: None,
        sha256: Some(sha256_hex(payload)),
        blocks,
        oem_headers,
        diagnostics,
        boot_security,
    }
}

/// Inspect raw bytes of any OEM flash container, ELF, or raw UCB/flash dump without failing on
/// corrupted block/file checksums — reporting explicit pass/fail checksum & security posture.
pub fn inspect_flash_container(
    data: &[u8],
    raw_override: Option<RawOptions>,
) -> Result<FlashInspectionReport, String> {
    if data.is_empty() {
        return Err("Empty flash input.".into());
    }
    if looks_like_vbf(data) {
        let (layout, meta) = parse_vbf_with_meta(data, raw_override)?;
        let mut rep = inspect_layout_bytes_only("Ford/Volvo VBF", &layout);
        rep.sw_part_number = meta.sw_part_number;
        rep.sw_version = (!meta.version.is_empty()).then_some(meta.version);
        let payload_sha = layout_payload_sha256(&layout, data);
        let container_sha = sha256_hex(data);
        if let Some(exp_sha) = &meta.file_sha256 {
            let norm = exp_sha.to_ascii_lowercase();
            if norm != payload_sha && norm != container_sha {
                rep.diagnostics.push(make_diagnostic(
                    "vbf",
                    FlashDiagnosticKind::ChecksumMismatch,
                    0,
                    data.len(),
                    "file_sha256",
                    format!(
                        "VBF file_sha256 mismatch: expected {norm}, computed payload {payload_sha}."
                    ),
                ));
            }
        }
        rep.sha256 = Some(payload_sha);
        let global_ok = meta
            .file_checksum_expected
            .map(|exp| exp == meta.file_checksum_actual);
        rep.global_checksum_expected = meta.file_checksum_expected;
        rep.global_checksum_computed = Some(meta.file_checksum_actual);
        rep.global_checksum_valid = global_ok;
        if global_ok == Some(false) {
            rep.diagnostics.push(make_diagnostic(
                "vbf",
                FlashDiagnosticKind::ChecksumMismatch,
                0,
                data.len(),
                "file_checksum",
                format!(
                    "VBF file_checksum mismatch: expected 0x{:08X}, computed 0x{:08X}",
                    meta.file_checksum_expected.unwrap_or(0),
                    meta.file_checksum_actual
                ),
            ));
        }
        if meta.crc16_valid_blocks < meta.block_count {
            rep.diagnostics.push(make_diagnostic(
                "vbf",
                FlashDiagnosticKind::ChecksumMismatch,
                0,
                data.len(),
                "vbf_blocks",
                format!(
                    "{} of {} VBF blocks failed CRC-16 check.",
                    meta.block_count - meta.crc16_valid_blocks,
                    meta.block_count
                ),
            ));
        }
        return Ok(rep);
    }
    if looks_like_frf(data) {
        return parse_frf_inner(data, raw_override, false).map(|(_, rep)| rep);
    }
    if looks_like_bmw_flash(data) {
        return parse_bmw_inner(data, raw_override, false).map(|(_, rep)| rep);
    }
    if looks_like_gbf(data) {
        return parse_gbf_inner(data, raw_override, false).map(|(_, rep)| rep);
    }
    if looks_like_oem_block_header(data) {
        return parse_oem_block_inner(data, raw_override, false).map(|(_, rep)| rep);
    }
    if looks_like_sgo(data) {
        let layout = parse_sgo(data, raw_override)?;
        return Ok(inspect_layout_bytes_only("VAG SGO", &layout));
    }
    if looks_like_odx_flash(data) {
        let layout = parse_odx_flash(data, raw_override)?;
        return Ok(inspect_layout_bytes_only("ASAM ODX-F", &layout));
    }
    if let Ok(layout) = crate::binary::parse(data, None, raw_override) {
        return Ok(inspect_layout_flash(data, &layout));
    }
    let base = raw_override.map_or(0u64, |r| r.base);
    let arch = raw_override.map(|r| r.architecture);
    let endian = raw_override.map_or(Endian::Little, |r| r.resolved_endian());
    let (oem_headers, mut blocks, mut diagnostics) =
        scan_embedded_oem_block_headers(data, base, endian);
    let boot_security = scan_boot_security_headers(data, base, arch);
    let entropy = shannon_entropy(data);
    if data.len() >= 256 && entropy >= HIGH_ENTROPY_THRESHOLD {
        diagnostics.push(make_diagnostic(
            "raw",
            FlashDiagnosticKind::HighEntropyBlock,
            base,
            data.len(),
            "raw_image",
            format!("Raw image has high Shannon entropy ({entropy:.2} bits/byte)."),
        ));
    }
    if blocks.is_empty() {
        blocks.push(FlashBlockInspection {
            index: 0,
            name: "raw_image".into(),
            address: base,
            raw_size: data.len(),
            stored_size: data.len(),
            compression: "none".into(),
            encrypted: false,
            shannon_entropy: (entropy * 1000.0).round() / 1000.0,
            checksum_kind: None,
            checksum_expected: None,
            checksum_computed: None,
            checksum_valid: None,
            sha256: Some(sha256_hex(data)),
        });
    }
    Ok(FlashInspectionReport {
        container_kind: "Raw ECU Flash / UCB Dump".into(),
        sw_part_number: None,
        hw_part_number: None,
        sw_version: None,
        signature_present: None,
        global_checksum_expected: None,
        global_checksum_computed: None,
        global_checksum_valid: None,
        sha256: Some(sha256_hex(data)),
        blocks,
        oem_headers,
        diagnostics,
        boot_security,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_zip_store(name: &str, content: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        out.extend_from_slice(&20u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes()); // store
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&crc32fast::hash(content).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(content.len() as u32).to_le_bytes());
        out.extend_from_slice(&(name.len() as u16).to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(name.as_bytes());
        out.extend_from_slice(content);
        out
    }

    #[test]
    fn parses_vag_frf_xor_zip_odxf_and_detects_crc_mismatch() {
        let odxf = b"<ODX><FLASH><DATABLOCKS><DATABLOCK><SHORT-NAME>CODE</SHORT-NAME><START-ADDRESS>0x80000000</START-ADDRESS><DATA>82720090</DATA></DATABLOCK></DATABLOCKS></FLASH></ODX>";
        let zip = build_zip_store("flash.odx-f", odxf);
        let xor_key = [0xA5u8, 0x5Au8, 0x3Cu8, 0xC3u8];
        let crc = crc32fast::hash(&zip);
        let mut obfuscated = zip.clone();
        for (i, b) in obfuscated.iter_mut().enumerate() {
            *b ^= xor_key[i % xor_key.len()];
        }
        let part = b"06K907425B";
        let mut frf = Vec::new();
        frf.extend_from_slice(b"FRF1");
        frf.extend_from_slice(&1u16.to_le_bytes());
        frf.extend_from_slice(&3u16.to_le_bytes());
        frf.extend_from_slice(&(xor_key.len() as u16).to_le_bytes());
        frf.extend_from_slice(&(part.len() as u16).to_le_bytes());
        frf.extend_from_slice(&(obfuscated.len() as u32).to_le_bytes());
        frf.extend_from_slice(&crc.to_le_bytes());
        frf.extend_from_slice(&xor_key);
        frf.extend_from_slice(part);
        frf.extend_from_slice(&obfuscated);

        let layout = parse_frf(&frf, None).expect("parse frf");
        assert_eq!(layout.format, "VAG FRF");
        assert!(layout.section(0x8000_0000).is_some());
        let rep = inspect_flash_container(&frf, None).expect("inspect frf");
        assert_eq!(rep.sw_part_number.as_deref(), Some("06K907425B"));
        assert_eq!(rep.global_checksum_valid, Some(true));

        // Corrupt payload and verify inspect_flash_container reports ChecksumMismatch without crashing
        let mut bad = frf.clone();
        let last = bad.len() - 1;
        bad[last] ^= 0xFF;
        assert!(parse_frf(&bad, None).is_err());
        let bad_rep = inspect_flash_container(&bad, None).expect("inspect corrupt frf");
        assert_eq!(bad_rep.global_checksum_valid, Some(false));
        assert!(
            bad_rep
                .diagnostics
                .iter()
                .any(|d| d.kind == FlashDiagnosticKind::ChecksumMismatch)
        );
    }

    #[test]
    fn parses_bmw_0pa_swe_gm_gbf_and_bosch_block_headers_with_entropy_and_compression() {
        // 1. BMW 0PA ASCII IHEX
        let opa = b"$$ SW_NR: 8612345\n$$ HW_NR: 8600001\n:040000008272009078\n:00000001FF\n";
        let bmw_ascii = parse_bmw_flash(opa, None).expect("parse 0pa");
        assert_eq!(bmw_ascii.format, "BMW Flash");
        let opa_rep = inspect_flash_container(opa, None).expect("inspect 0pa");
        assert_eq!(opa_rep.sw_part_number.as_deref(), Some("8612345"));

        // 2. GM GBF with RLE + encrypted high-entropy block
        let rle_src = vec![0xAAu8, 0xBB, 0xCC, 0xDD];
        // RLE encoding: ctrl = 0x03 (4 literal bytes)
        let rle_enc = vec![0x03, 0xAA, 0xBB, 0xCC, 0xDD];
        let enc_blk: Vec<u8> = (0..512u32)
            .map(|i| ((i.wrapping_mul(1664525).wrapping_add(1013904223)) >> 16) as u8)
            .collect();
        let mut gbf = Vec::new();
        gbf.extend_from_slice(b"GBF1");
        gbf.push(0); // LE
        gbf.push(1);
        gbf.extend_from_slice(&2u16.to_le_bytes());
        let mut part = [0u8; 16];
        part[..8].copy_from_slice(b"GM126999");
        gbf.extend_from_slice(&part);
        let mut global_hasher = crc32fast::Hasher::new();
        global_hasher.update(&rle_enc);
        global_hasher.update(&enc_blk);
        gbf.extend_from_slice(&global_hasher.finalize().to_le_bytes());
        gbf.extend_from_slice(&0u32.to_le_bytes()); // reserved

        let d0_off = 32 + 2 * 24;
        let d1_off = d0_off + rle_enc.len();
        // Block 0: RLE + CRC32
        gbf.extend_from_slice(&0x0800_0000u32.to_le_bytes());
        gbf.extend_from_slice(&(rle_src.len() as u32).to_le_bytes());
        gbf.extend_from_slice(&(rle_enc.len() as u32).to_le_bytes());
        gbf.extend_from_slice(&(d0_off as u32).to_le_bytes());
        gbf.extend_from_slice(&[4, 0, 1, 0]); // comp=RLE, enc=0, csum=crc32
        gbf.extend_from_slice(&crc32fast::hash(&rle_src).to_le_bytes());
        // Block 1: Encrypted + Additive32
        gbf.extend_from_slice(&0x0801_0000u32.to_le_bytes());
        gbf.extend_from_slice(&(enc_blk.len() as u32).to_le_bytes());
        gbf.extend_from_slice(&(enc_blk.len() as u32).to_le_bytes());
        gbf.extend_from_slice(&(d1_off as u32).to_le_bytes());
        gbf.extend_from_slice(&[0, 1, 3, 0]); // comp=none, enc=1, csum=add32
        gbf.extend_from_slice(&additive_checksum_32(&enc_blk, Endian::Little).to_le_bytes());
        gbf.extend_from_slice(&rle_enc);
        gbf.extend_from_slice(&enc_blk);

        let gbf_layout = parse_gbf(&gbf, None).expect("parse gbf");
        assert!(gbf_layout.section(0x0800_0000).is_some());
        let enc_sec = gbf_layout.section(0x0801_0000).expect("enc section");
        assert!(!enc_sec.executable);
        let gbf_rep = inspect_flash_container(&gbf, None).expect("inspect gbf");
        assert!(
            gbf_rep
                .diagnostics
                .iter()
                .any(|d| d.kind == FlashDiagnosticKind::CompressedBlock)
        );
        assert!(
            gbf_rep
                .diagnostics
                .iter()
                .any(|d| d.kind == FlashDiagnosticKind::EncryptedBlock)
        );

        // 3. Bosch BOSCHBLK container with LZ77 + corrupted CRC check in inspect mode
        let lz_src = b"AAAAABBBBBCCCCCDDDDD".to_vec();
        let lz_enc = vec![
            4, b'A', b'A', b'A', b'A', b'A', 4, b'B', b'B', b'B', b'B', b'B', 9, b'C', b'C', b'C',
            b'C', b'C', b'D', b'D', b'D', b'D', b'D',
        ];
        assert_eq!(
            decompress_automotive_lz77(&lz_enc, Some(lz_src.len())),
            lz_src
        );
        let mut bosch = Vec::new();
        bosch.extend_from_slice(b"BOSCHBLK");
        bosch.extend_from_slice(&[0, 0]); // LE
        bosch.extend_from_slice(&1u16.to_le_bytes());
        let mut ver = [0u8; 16];
        ver[..9].copy_from_slice(b"MED17.5.5");
        bosch.extend_from_slice(&ver);
        bosch.extend_from_slice(&0u32.to_le_bytes()); // skip header crc
        let tbl_off = bosch.len();
        let payload_off = tbl_off + 24;
        bosch.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        bosch.extend_from_slice(&(lz_src.len() as u32).to_le_bytes());
        bosch.extend_from_slice(&(lz_enc.len() as u32).to_le_bytes());
        bosch.extend_from_slice(&(payload_off as u32).to_le_bytes());
        bosch.extend_from_slice(&[3, 0, 1, 0]); // lz77, crc32
        bosch.extend_from_slice(&0xDEAD_BEEFu32.to_le_bytes()); // wrong crc
        bosch.extend_from_slice(&lz_enc);

        let bosch_rep = inspect_flash_container(&bosch, None).expect("inspect bosch");
        assert_eq!(bosch_rep.oem_headers.len(), 1);
        assert_eq!(bosch_rep.oem_headers[0].checksums_failed, 1);
        assert!(
            bosch_rep
                .diagnostics
                .iter()
                .any(|d| d.kind == FlashDiagnosticKind::ChecksumMismatch)
        );

        // 4. Streaming ZIP (data descriptor comp_sz=0) wrapping SGO (zlib + 4-byte XOR) + BMW 0PA $CHECKSUM/$SHA256
        let mut sgo = Vec::new();
        sgo.extend_from_slice(b"SGO1");
        sgo.extend_from_slice(&1u32.to_le_bytes()); // version/flags
        sgo.extend_from_slice(&1u32.to_le_bytes()); // seg_count
        let sgo_raw = b"\x00\x90\x00\x00HelloSGOData!!".to_vec();
        let xor_key = [0xA5u8, 0x5A, 0x3C, 0xA5u8 ^ 0x5A];
        let mut enc_sgo =
            flate2::write::ZlibEncoder::new(Vec::new(), flate2::Compression::default());
        std::io::Write::write_all(&mut enc_sgo, &sgo_raw).unwrap();
        let mut comp_sgo = enc_sgo.finish().unwrap();
        for (idx, b) in comp_sgo.iter_mut().enumerate() {
            *b ^= xor_key[idx & 3];
        }
        // SGO segment descriptor @ 12: [addr:u32][raw_len:u32][comp_len:u32][payload_off:u32][comp_type:u8][k0,k1,k2]
        let sec_off = 12 + 20;
        sgo.extend_from_slice(&0x8000_0000u32.to_le_bytes());
        sgo.extend_from_slice(&(sgo_raw.len() as u32).to_le_bytes());
        sgo.extend_from_slice(&(comp_sgo.len() as u32).to_le_bytes());
        sgo.extend_from_slice(&(sec_off as u32).to_le_bytes());
        sgo.push(0x81); // zlib (1) + 4-byte XOR mask (0x80)
        sgo.push(xor_key[0]);
        sgo.push(xor_key[1]);
        sgo.push(xor_key[2]);
        sgo.extend_from_slice(&comp_sgo);
        let parsed_sgo = parse_sgo(&sgo, None).expect("parse xor+zlib sgo");
        assert_eq!(
            parsed_sgo
                .section(0x8000_0000)
                .and_then(|s| s.data.as_ref())
                .map(|d| d.as_ref()),
            Some(sgo_raw.as_slice())
        );

        // Wrap SGO inside a streaming ZIP (local header comp_sz=0, central directory holds real comp_sz)
        let mut zip = Vec::new();
        let lfh_off = 0u32;
        zip.extend_from_slice(&[0x50, 0x4B, 0x03, 0x04]);
        zip.extend_from_slice(&20u16.to_le_bytes()); // ver
        zip.extend_from_slice(&0x0008u16.to_le_bytes()); // data descriptor bit
        zip.extend_from_slice(&0u16.to_le_bytes()); // stored
        zip.extend_from_slice(&0u32.to_le_bytes()); // time/date
        zip.extend_from_slice(&0u32.to_le_bytes()); // crc
        zip.extend_from_slice(&0u32.to_le_bytes()); // comp_sz=0
        zip.extend_from_slice(&0u32.to_le_bytes()); // uncomp_sz=0
        let fname = b"update.sgo";
        zip.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(fname);
        zip.extend_from_slice(&sgo);
        zip.extend_from_slice(&[0x50, 0x4B, 0x01, 0x02]);
        zip.extend_from_slice(&[0u8; 6]);
        zip.extend_from_slice(&0u16.to_le_bytes()); // method=0
        zip.extend_from_slice(&[0u8; 8]);
        zip.extend_from_slice(&(sgo.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(sgo.len() as u32).to_le_bytes());
        zip.extend_from_slice(&(fname.len() as u16).to_le_bytes());
        zip.extend_from_slice(&[0u8; 12]);
        zip.extend_from_slice(&lfh_off.to_le_bytes());
        zip.extend_from_slice(fname);
        let extracted = extract_zip_first_supported(&zip).expect("extract streaming zip");
        assert_eq!(extracted, sgo);

        // BMW .0pa with $CHECKSUM and bad $SHA256
        let payload = [0x82u8, 0x72, 0x00, 0x90];
        let crc = crc32fast::hash(&payload);
        let opa_bad_sha = format!(
            "$$ SW_NR: 8612345\n$$ CHECKSUM: 0x{crc:08X}\n$$ SHA256: {}\n:040000008272009078\n:00000001FF\n",
            "0".repeat(64)
        );
        let opa_rep2 =
            inspect_flash_container(opa_bad_sha.as_bytes(), None).expect("inspect 0pa sha");
        assert_eq!(opa_rep2.global_checksum_valid, Some(true));
        assert!(opa_rep2.sha256.is_some());
        assert!(opa_rep2.diagnostics.iter().any(|d| {
            d.kind == FlashDiagnosticKind::ChecksumMismatch
                && d.detail.as_deref().is_some_and(|m| m.contains("$SHA256"))
        }));
    }
}
