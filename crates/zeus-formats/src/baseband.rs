#![forbid(unsafe_code)]

//! Pure-Rust cellular baseband container, split-ELF, debug-hash & RTOS table loaders:
//! - Qualcomm `MBN` (`v3` / `v5` / `v6`) boot/modem headers, hash-segment metadata & cert chains
//! - Qualcomm `PIL` split ELF (`modem.mdt` + `.b00..bNN`) streaming loader via `ByteSource`
//! - Qualcomm `QShrink` / `QSR` (`v2` / `v3` / `v4`) hashed debug-string table parser
//! - Samsung `Shannon` (`modem.bin`) `TOC`, `MPU` region tables, `PAL` `TaskInit`, & `DBGS` strings
//! - MediaTek `md1img` (`MKIMG`) & `GFH` (`MMM\x01`) headers, compressed regions, & `KAL` tasks

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256, Sha384};
use std::collections::BTreeMap;
use std::io::Read;
use std::path::Path;
use zeus_core::ByteSource;
use zeus_core::arch::{Architecture, Endian, Layout, Section};

#[inline]
fn u16_le(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_le_bytes([s[0], s[1]]))
}

#[inline]
fn u32_le(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_le_bytes([s[0], s[1], s[2], s[3]]))
}

#[inline]
fn u64_le(b: &[u8], off: usize) -> Option<u64> {
    let s = b.get(off..off + 8)?;
    Some(u64::from_le_bytes([
        s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
    ]))
}

fn read_ascii_z(b: &[u8]) -> String {
    let end = b.iter().position(|&c| c == 0).unwrap_or(b.len());
    String::from_utf8_lossy(&b[..end]).trim().to_string()
}

// ============================================================================
// 1. Qualcomm MBN (v3 / v5 / v6)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbnCertInfo {
    pub offset: usize,
    pub length: usize,
    pub subject_hints: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MbnHeaderInfo {
    pub version: u32,
    pub image_id: u32,
    pub image_src: u32,
    pub image_dest_ptr: u64,
    pub image_size: u32,
    pub code_size: u32,
    pub signature_ptr: u64,
    pub signature_size: u32,
    pub cert_chain_ptr: u64,
    pub cert_chain_size: u32,
    pub qti_sig_size: u32,
    pub qti_cert_chain_size: u32,
    pub hash_algo: String,
    pub hash_digest_count: usize,
    pub certificates: Vec<MbnCertInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub qti_metadata_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub oem_metadata_size: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sw_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hw_id: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub debug_flags: Option<u32>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub anti_rollback_version: Option<u32>,
}

fn extract_der_cert_hints(der: &[u8]) -> Vec<String> {
    let mut hints = Vec::new();
    let mut i = 0usize;
    while i + 2 < der.len() && hints.len() < 8 {
        if matches!(der[i], 0x0C | 0x13 | 0x16) {
            let len = usize::from(der[i + 1]);
            if (3..=64).contains(&len)
                && let Some(slice) = der.get(i + 2..i + 2 + len)
                && slice.iter().all(|&b| (0x20..0x7F).contains(&b))
            {
                hints.push(String::from_utf8_lossy(slice).into_owned());
                i += 2 + len;
                continue;
            }
        }
        i += 1;
    }
    hints
}

fn scan_der_certificates(bytes: &[u8], start: usize, max_len: usize) -> Vec<MbnCertInfo> {
    let mut certs = Vec::new();
    let limit = start.saturating_add(max_len).min(bytes.len());
    let mut pos = start;
    while pos + 4 <= limit && certs.len() < 16 {
        if bytes[pos] == 0x30 && bytes[pos + 1] == 0x82 {
            let body_len = usize::from(u16::from_be_bytes([bytes[pos + 2], bytes[pos + 3]]));
            let total = 4usize.saturating_add(body_len);
            if total >= 64 && pos.saturating_add(total) <= limit {
                let hints = extract_der_cert_hints(&bytes[pos..pos + total]);
                certs.push(MbnCertInfo {
                    offset: pos,
                    length: total,
                    subject_hints: hints,
                });
                pos += total;
                continue;
            }
        }
        pos += 1;
    }
    certs
}

/// Parse a Qualcomm MBN (`v3` 40-byte, `v5` 40-byte, or `v6` 48-byte + QTI/OEM metadata) header.
pub fn parse_mbn_header(bytes: &[u8]) -> Result<MbnHeaderInfo, String> {
    parse_mbn_header_with_len(bytes).map(|(info, _)| info)
}

fn parse_mbn_header_with_len(bytes: &[u8]) -> Result<(MbnHeaderInfo, usize), String> {
    if bytes.len() < 40 {
        return Err("Buffer too small for Qualcomm MBN header (< 40 bytes).".into());
    }
    let w0 = u32_le(bytes, 0).unwrap_or(0);
    let w1 = u32_le(bytes, 4).unwrap_or(0);
    let mut qti_metadata_size = None;
    let mut oem_metadata_size = None;
    let mut sw_id = None;
    let mut hw_id = None;
    let mut debug_flags = None;
    let mut anti_rollback_version = None;

    let (
        version,
        image_id,
        image_src,
        image_dest_ptr,
        image_size,
        code_size,
        sig_ptr,
        sig_size,
        cert_ptr,
        cert_size,
        qti_sig_size,
        qti_cert_size,
        hdr_len,
    ) = if w1 == 5 {
        // MBN v5 uses a 40-byte header (`qti_sig_sz` at +8, `qti_cert_sz` at +12, ..., `cert_sz` at +36).
        let qti_sig = u32_le(bytes, 8).unwrap_or(0);
        let qti_cert = u32_le(bytes, 12).unwrap_or(0);
        let img_sz = u32_le(bytes, 16).unwrap_or(0);
        let code_sz = u32_le(bytes, 20).unwrap_or(0);
        let sig_p = u64::from(u32_le(bytes, 24).unwrap_or(0));
        let sig_s = u32_le(bytes, 28).unwrap_or(0);
        let cert_p = u64::from(u32_le(bytes, 32).unwrap_or(0));
        let cert_s = u32_le(bytes, 36).unwrap_or(0);
        (
            5u32, w0, 0u32, 0u64, img_sz, code_sz, sig_p, sig_s, cert_p, cert_s, qti_sig, qti_cert,
            40usize,
        )
    } else if w1 == 6 && bytes.len() >= 48 {
        // MBN v6: 48-byte common header (+40 = qti_metadata_size, +44 = oem_metadata_size).
        let qti_sig = u32_le(bytes, 8).unwrap_or(0);
        let qti_cert = u32_le(bytes, 12).unwrap_or(0);
        let img_sz = u32_le(bytes, 16).unwrap_or(0);
        let code_sz = u32_le(bytes, 20).unwrap_or(0);
        let sig_p = u64::from(u32_le(bytes, 24).unwrap_or(0));
        let sig_s = u32_le(bytes, 28).unwrap_or(0);
        let cert_p = u64::from(u32_le(bytes, 32).unwrap_or(0));
        let cert_s = u32_le(bytes, 36).unwrap_or(0);
        let qti_meta_sz = u32_le(bytes, 40).unwrap_or(0).min(4096);
        let oem_meta_sz = u32_le(bytes, 44).unwrap_or(0).min(4096);
        qti_metadata_size = Some(qti_meta_sz);
        oem_metadata_size = Some(oem_meta_sz);
        let meta_off = 48usize.saturating_add(qti_meta_sz as usize);
        if oem_meta_sz >= 32 && meta_off + 32 <= bytes.len() {
            sw_id = u32_le(bytes, meta_off + 8).map(u64::from);
            hw_id = u32_le(bytes, meta_off + 12).map(u64::from);
            debug_flags = u32_le(bytes, meta_off + 28);
            if oem_meta_sz >= 36 && meta_off + 36 <= bytes.len() {
                anti_rollback_version = u32_le(bytes, meta_off + 32);
            }
        } else if qti_meta_sz >= 28 && 48 + 28 <= bytes.len() {
            sw_id = u32_le(bytes, 48 + 8).map(u64::from);
            hw_id = u32_le(bytes, 48 + 12).map(u64::from);
            debug_flags = u32_le(bytes, 48 + 24);
        }
        (
            6u32,
            w0,
            0u32,
            0u64,
            img_sz,
            code_sz,
            sig_p,
            sig_s,
            cert_p,
            cert_s,
            qti_sig,
            qti_cert,
            48usize
                .saturating_add(qti_meta_sz as usize)
                .saturating_add(oem_meta_sz as usize),
        )
    } else if matches!(w1, 3) || (w0 <= 64 && w1 == 3) {
        let img_src = u32_le(bytes, 8).unwrap_or(0);
        let img_dest = u64::from(u32_le(bytes, 12).unwrap_or(0));
        let img_sz = u32_le(bytes, 16).unwrap_or(0);
        let code_sz = u32_le(bytes, 20).unwrap_or(0);
        let sig_p = u64::from(u32_le(bytes, 24).unwrap_or(0));
        let sig_s = u32_le(bytes, 28).unwrap_or(0);
        let cert_p = u64::from(u32_le(bytes, 32).unwrap_or(0));
        let cert_s = u32_le(bytes, 36).unwrap_or(0);
        (
            3u32, w0, img_src, img_dest, img_sz, code_sz, sig_p, sig_s, cert_p, cert_s, 0, 0, 40,
        )
    } else {
        return Err(format!(
            "Not a recognized Qualcomm MBN v3/v5/v6 header (w0=0x{w0:x}, w1=0x{w1:x})."
        ));
    };

    if code_size == 0 || usize::from(code_size > 256 * 1024 * 1024) == 1 {
        return Err("Unreasonable MBN code_size.".into());
    }
    let expected_min = (code_size as u64)
        .saturating_add(u64::from(sig_size))
        .saturating_add(u64::from(cert_size));
    if image_size != 0
        && u64::from(image_size) < expected_min
        && u64::from(image_size) < u64::from(code_size)
    {
        return Err("Inconsistent MBN image_size vs code_size.".into());
    }

    let (digest_sz, hash_algo) =
        if version >= 6 && code_size.is_multiple_of(48) && !code_size.is_multiple_of(32) {
            (48usize, "SHA-384".to_string())
        } else if version >= 5 || (code_size > 0 && code_size.is_multiple_of(32)) {
            (32usize, "SHA-256".to_string())
        } else {
            (20usize, "SHA-1".to_string())
        };
    let hash_digest_count = (code_size as usize) / digest_sz;

    let cert_off = hdr_len
        .saturating_add(code_size as usize)
        .saturating_add(sig_size as usize)
        .saturating_add(qti_sig_size as usize)
        .saturating_add(qti_cert_size as usize);
    let certificates = if cert_size > 0 && cert_off < bytes.len() {
        scan_der_certificates(bytes, cert_off, cert_size as usize)
    } else {
        scan_der_certificates(
            bytes,
            hdr_len.min(bytes.len()),
            bytes.len().saturating_sub(hdr_len),
        )
    };

    Ok((
        MbnHeaderInfo {
            version,
            image_id,
            image_src,
            image_dest_ptr,
            image_size,
            code_size,
            signature_ptr: sig_ptr,
            signature_size: sig_size,
            cert_chain_ptr: cert_ptr,
            cert_chain_size: cert_size,
            qti_sig_size,
            qti_cert_chain_size: qti_cert_size,
            hash_algo,
            hash_digest_count,
            certificates,
            qti_metadata_size,
            oem_metadata_size,
            sw_id,
            hw_id,
            debug_flags,
            anti_rollback_version,
        },
        hdr_len,
    ))
}

// ============================================================================
// 2. Qualcomm PIL Split ELF (`modem.mdt` + `.b00..bNN`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PilSegmentInfo {
    pub index: usize,
    pub p_type: u32,
    pub p_flags: u32,
    pub qcom_seg_type: u8,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub blob_file: Option<String>,
    pub blob_present: bool,
    pub blob_size: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hash_verified: Option<bool>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PilImageInfo {
    pub elf_class: u8,
    pub machine: u16,
    pub architecture: String,
    pub entry_va: u64,
    pub phnum: usize,
    pub segments: Vec<PilSegmentInfo>,
    pub hash_segment_index: Option<usize>,
    pub mbn: Option<MbnHeaderInfo>,
    #[serde(default)]
    pub hash_verified_count: usize,
    #[serde(default)]
    pub hash_mismatch_count: usize,
}

/// Inspect a Qualcomm PIL `.mdt` metadata ELF and discover companion `.b00..bNN` blobs
/// via streaming `ByteSource::open` (zero full-modem heap copy).
pub fn inspect_pil_mdt(mdt_path: &Path) -> Result<PilImageInfo, String> {
    let src = ByteSource::open(mdt_path)
        .map_err(|e| format!("open PIL mdt {}: {e}", mdt_path.display()))?;
    let head: &[u8] = &src;
    if head.len() < 52 || &head[0..4] != b"\x7fELF" {
        return Err("Not a valid ELF header for Qualcomm PIL .mdt.".into());
    }
    let elf_class = head[4];
    let is_le = head[5] == 1;
    if !is_le {
        return Err("Only little-endian Qualcomm PIL ELFs are supported.".into());
    }
    let machine = u16_le(head, 18).unwrap_or(0);
    let architecture = match machine {
        164 => "Hexagon",
        40 => "ARM",
        183 => "AArch64",
        _ => "Other",
    }
    .to_string();

    let (entry_va, phoff, phentsize, phnum) = if elf_class == 1 {
        (
            u64::from(u32_le(head, 24).unwrap_or(0)),
            u64::from(u32_le(head, 28).unwrap_or(0)),
            usize::from(u16_le(head, 42).unwrap_or(32)),
            usize::from(u16_le(head, 44).unwrap_or(0)),
        )
    } else if elf_class == 2 && head.len() >= 64 {
        (
            u64_le(head, 24).unwrap_or(0),
            u64_le(head, 32).unwrap_or(0),
            usize::from(u16_le(head, 54).unwrap_or(56)),
            usize::from(u16_le(head, 56).unwrap_or(0)),
        )
    } else {
        return Err(format!("Unsupported ELF class {elf_class} in PIL .mdt."));
    };

    let stem = mdt_path
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("modem");
    let parent = mdt_path.parent().unwrap_or_else(|| Path::new("."));

    let mut segments = Vec::with_capacity(phnum.min(128));
    let mut hash_segment_index = None;
    let mut mbn = None;
    let mut hash_table_bytes: Option<(usize, Vec<u8>)> = None;

    for idx in 0..phnum.min(128) {
        let off = (phoff as usize).saturating_add(idx.saturating_mul(phentsize));
        if off + phentsize > head.len() {
            break;
        }
        let (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz) = if elf_class == 1 {
            (
                u32_le(head, off).unwrap_or(0),
                u32_le(head, off + 24).unwrap_or(0),
                u64::from(u32_le(head, off + 4).unwrap_or(0)),
                u64::from(u32_le(head, off + 8).unwrap_or(0)),
                u64::from(u32_le(head, off + 12).unwrap_or(0)),
                u64::from(u32_le(head, off + 16).unwrap_or(0)),
                u64::from(u32_le(head, off + 20).unwrap_or(0)),
            )
        } else {
            (
                u32_le(head, off).unwrap_or(0),
                u32_le(head, off + 4).unwrap_or(0),
                u64_le(head, off + 8).unwrap_or(0),
                u64_le(head, off + 16).unwrap_or(0),
                u64_le(head, off + 24).unwrap_or(0),
                u64_le(head, off + 32).unwrap_or(0),
                u64_le(head, off + 40).unwrap_or(0),
            )
        };
        let qcom_seg_type = ((p_flags >> 24) & 0x7) as u8;
        let cand_name = format!("{stem}.b{idx:02}");
        let cand_path = parent.join(&cand_name);
        let (blob_present, blob_size) = if cand_path.is_file() {
            (true, std::fs::metadata(&cand_path).ok().map(|m| m.len()))
        } else {
            (false, None)
        };

        // Hash segment (`qcom_seg_type == 2`, or `.b01` with MBN header)
        if qcom_seg_type == 2 && hash_segment_index.is_none() {
            hash_segment_index = Some(idx);
            if blob_present
                && let Ok(bsrc) = ByteSource::open(&cand_path)
                && let Ok((parsed, hdr_len)) = parse_mbn_header_with_len(&bsrc)
            {
                let tbl_end = hdr_len
                    .saturating_add(parsed.code_size as usize)
                    .min(bsrc.len());
                if tbl_end > hdr_len {
                    hash_table_bytes = Some((
                        if parsed.hash_algo == "SHA-384" {
                            48
                        } else if parsed.hash_algo == "SHA-256" {
                            32
                        } else {
                            0
                        },
                        bsrc[hdr_len..tbl_end].to_vec(),
                    ));
                }
                mbn = Some(parsed);
            } else if (p_offset as usize) < head.len()
                && let Ok((parsed, hdr_len)) = parse_mbn_header_with_len(&head[p_offset as usize..])
            {
                let abs_hdr = (p_offset as usize).saturating_add(hdr_len);
                let tbl_end = abs_hdr
                    .saturating_add(parsed.code_size as usize)
                    .min(head.len());
                if tbl_end > abs_hdr {
                    hash_table_bytes = Some((
                        if parsed.hash_algo == "SHA-384" {
                            48
                        } else if parsed.hash_algo == "SHA-256" {
                            32
                        } else {
                            0
                        },
                        head[abs_hdr..tbl_end].to_vec(),
                    ));
                }
                mbn = Some(parsed);
            }
        }

        segments.push(PilSegmentInfo {
            index: idx,
            p_type,
            p_flags,
            qcom_seg_type,
            p_offset,
            p_vaddr,
            p_paddr,
            p_filesz,
            p_memsz,
            blob_file: Some(cand_name),
            blob_present,
            blob_size,
            hash_verified: None,
        });
    }

    let mut hash_verified_count = 0usize;
    let mut hash_mismatch_count = 0usize;
    if let Some((digest_sz, ref table)) = hash_table_bytes
        && matches!(digest_sz, 32 | 48)
    {
        for seg in &mut segments {
            let off = seg.index * digest_sz;
            let Some(expected) = table.get(off..off + digest_sz) else {
                continue;
            };
            if expected.iter().all(|&b| b == 0) || !seg.blob_present || seg.qcom_seg_type == 2 {
                continue;
            }
            if let Some(name) = &seg.blob_file {
                let bpath = parent.join(name);
                if let Ok(bsrc) = ByteSource::open(&bpath) {
                    let data = &bsrc[..bsrc.len().min(seg.p_filesz as usize)];
                    let ok = if digest_sz == 32 {
                        Sha256::digest(data).as_slice() == expected
                    } else {
                        Sha384::digest(data).as_slice() == expected
                    };
                    seg.hash_verified = Some(ok);
                    if ok {
                        hash_verified_count += 1;
                    } else {
                        hash_mismatch_count += 1;
                    }
                }
            }
        }
    }

    Ok(PilImageInfo {
        elf_class,
        machine,
        architecture,
        entry_va,
        phnum,
        segments,
        hash_segment_index,
        mbn,
        hash_verified_count,
        hash_mismatch_count,
    })
}

/// Reassemble a Qualcomm PIL `.mdt` + `.b00..bNN` into a `Layout` + contiguous payload buffer
/// (for analysis of ELF segments without requiring manual `pil-squasher`).
pub fn load_pil_layout(mdt_path: &Path) -> Result<(Layout, Vec<u8>), String> {
    let info = inspect_pil_mdt(mdt_path)?;
    let arch = match info.machine {
        164 => Architecture::Hexagon,
        40 => Architecture::Arm,
        183 => Architecture::Arm64,
        other => Architecture::Other(u32::from(other)),
    };
    let parent = mdt_path.parent().unwrap_or_else(|| Path::new("."));
    let mut payload = Vec::new();
    let mut layout = Layout::new(
        "Qualcomm PIL",
        arch,
        Endian::Little,
        if info.elf_class == 2 { 64 } else { 32 },
    );
    layout.entry = Some(info.entry_va);

    let mdt_src = ByteSource::open(mdt_path).ok();
    for seg in &info.segments {
        if seg.p_type != 1 || seg.qcom_seg_type == 2 {
            continue;
        }
        let executable = (seg.p_flags & 1) != 0;
        let writable = (seg.p_flags & 2) != 0;
        if seg.p_filesz == 0 {
            if seg.p_memsz > 0 {
                layout.sections.push(Section {
                    group: if executable { "Code" } else { "Data" }.into(),
                    name: format!("seg_{}_bss", seg.index),
                    address: seg.p_vaddr,
                    size: seg.p_memsz,
                    offset: payload.len(),
                    file_size: 0,
                    executable,
                    writable,
                    data: None,
                });
            }
            continue;
        }
        let off = payload.len();
        let copy_len = if let Some(name) = &seg.blob_file
            && parent.join(name).is_file()
        {
            let blob_path = parent.join(name);
            let bsrc = ByteSource::open(&blob_path)
                .map_err(|e| format!("open PIL blob {}: {e}", blob_path.display()))?;
            let n = bsrc.len().min(seg.p_filesz as usize);
            payload.extend_from_slice(&bsrc[..n]);
            n
        } else if let Some(ref mdt) = mdt_src
            && let Some(slice) =
                mdt.get(seg.p_offset as usize..(seg.p_offset + seg.p_filesz) as usize)
        {
            payload.extend_from_slice(slice);
            slice.len()
        } else {
            continue;
        };
        layout.sections.push(Section {
            group: if executable { "Code" } else { "Data" }.into(),
            name: format!("seg_{}", seg.index),
            address: seg.p_vaddr,
            size: seg.p_memsz.max(copy_len as u64),
            offset: off,
            file_size: copy_len,
            executable,
            writable,
            data: None,
        });
    }
    layout.slice = 0..payload.len();
    Ok((layout, payload))
}

// ============================================================================
// 3. Qualcomm QShrink / QSR (v2 / v3 / v4)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct QsrEntry {
    pub version: u8,
    pub hash: u32,
    pub line: u16,
    pub filename: String,
    pub format_str: String,
}

/// Parse Qualcomm QShrink / QSR (`v2`/`v3`/`v4`) string/hash entries from a binary buffer.
/// Supports both `QSR_4_0_MSG` structured tables (`[u32 magic, u16 line, u16 ssid, u32 hash, ...]`
/// or `QSR_STRING`/`QSR:` framed records) and `.qsr` / `msg_hash` tables.
pub fn parse_qsr_entries(bytes: &[u8]) -> Vec<QsrEntry> {
    let mut entries = Vec::new();
    // 1. Scan for explicit QSR v4/v3/v2 record magic tags ("QSR4" / "QSR3" / "QSR2")
    let mut pos = 0usize;
    while pos + 16 <= bytes.len() && entries.len() < 4096 {
        let tag = &bytes[pos..pos + 4];
        if tag == b"QSR4" || tag == b"QSR3" || tag == b"QSR2" {
            let ver = tag[3] - b'0';
            let hash = u32_le(bytes, pos + 4).unwrap_or(0);
            let line = u16_le(bytes, pos + 8).unwrap_or(0);
            let fn_len = usize::from(u16_le(bytes, pos + 10).unwrap_or(0));
            let fmt_len = usize::from(u16_le(bytes, pos + 12).unwrap_or(0));
            let rec_end = pos + 14 + fn_len + fmt_len;
            if fn_len <= 128 && fmt_len <= 512 && rec_end <= bytes.len() {
                let filename = read_ascii_z(&bytes[pos + 14..pos + 14 + fn_len]);
                let format_str = read_ascii_z(&bytes[pos + 14 + fn_len..rec_end]);
                if !format_str.is_empty() {
                    entries.push(QsrEntry {
                        version: ver,
                        hash,
                        line,
                        filename,
                        format_str,
                    });
                    pos = rec_end;
                    continue;
                }
            }
        }
        pos += 4;
    }

    // 2. Also support plain text QSR hash dictionaries (`0xXXXXXXXX:file:line:msg`).
    if entries.is_empty()
        && bytes.len() <= 8 * 1024 * 1024
        && let Ok(text) = std::str::from_utf8(bytes)
    {
        for line_txt in text.lines().take(4096) {
            let trimmed = line_txt.trim();
            let mut parts = trimmed.splitn(4, ':');
            if let (Some(h_s), Some(file_s), Some(ln_s), Some(msg_s)) =
                (parts.next(), parts.next(), parts.next(), parts.next())
                && let Some(hex) = h_s.strip_prefix("0x").or_else(|| h_s.strip_prefix("0X"))
                && let Ok(hash) = u32::from_str_radix(hex, 16)
                && let Ok(line) = ln_s.parse::<u16>()
            {
                entries.push(QsrEntry {
                    version: 3,
                    hash,
                    line,
                    filename: file_s.to_string(),
                    format_str: msg_s.to_string(),
                });
            }
        }
    }
    entries
}

pub fn build_qsr_lookup(entries: &[QsrEntry]) -> BTreeMap<u32, &QsrEntry> {
    entries.iter().map(|e| (e.hash, e)).collect()
}

// ============================================================================
// 4. Samsung Shannon (`modem.bin`: TOC, MPU, PAL TaskInit, DBGS)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShannonTocEntry {
    pub name: String,
    pub offset: u32,
    pub load_addr: u32,
    pub size: u32,
    pub crc: u32,
    pub entry_id: u32,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShannonMpuRegion {
    pub region_index: u32,
    pub base_addr: u32,
    pub size_bytes: u64,
    pub access_perms: String,
    pub executable: bool,
    pub cacheable: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BasebandTaskDesc {
    pub name: String,
    pub entry_va: u64,
    pub stack_size: u32,
    pub priority: u32,
    pub rtos: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ShannonModemInfo {
    pub toc_entries: Vec<ShannonTocEntry>,
    pub mpu_regions: Vec<ShannonMpuRegion>,
    pub pal_tasks: Vec<BasebandTaskDesc>,
    pub dbgs_strings: Vec<String>,
}

fn decode_arm_mpu_ap(ap: u32) -> &'static str {
    match ap & 0x7 {
        0 => "NoAccess",
        1 => "PrivRW",
        2 => "PrivRW_UserRO",
        3 => "FullRW",
        5 => "PrivRO",
        6 => "AllRO",
        _ => "Reserved",
    }
}

fn extract_shannon_mpu_regions(bytes: &[u8], scan_start: usize) -> Vec<ShannonMpuRegion> {
    // Shannon MPU table descriptor pattern (FirmWire / Shannon documentation):
    // 16-byte `(idx < 16, base_addr page-aligned, size_pow2 >= 4096, rasr_flags)` entries where
    // `base` is page-aligned (`& 0xFFF == 0`), `size` is power of 2 >= 4096.
    let mut regions = Vec::new();
    let mut off = scan_start;
    while off + 16 <= bytes.len() && regions.len() < 32 {
        let w0 = u32_le(bytes, off).unwrap_or(0);
        let w1 = u32_le(bytes, off + 4).unwrap_or(0);
        let w2 = u32_le(bytes, off + 8).unwrap_or(0);
        let w3 = u32_le(bytes, off + 12).unwrap_or(0);
        // Pattern: `(idx < 16, base_addr page-aligned, size_pow2 >= 4096, rasr_flags)`
        if w0 < 16
            && w1 >= 0x0010_0000
            && (w1 & 0xFFF) == 0
            && w2 >= 4096
            && w2.is_power_of_two()
            && (w3 & 0x1) != 0
            && (w3 & 0xFFFF_0000) == 0
        {
            let xn = ((w3 >> 12) & 1) != 0 || ((w3 >> 2) & 1) == 0;
            let ap = (w3 >> 8) & 0x7;
            let cacheable = ((w3 >> 1) & 1) != 0;
            regions.push(ShannonMpuRegion {
                region_index: w0,
                base_addr: w1,
                size_bytes: u64::from(w2),
                access_perms: decode_arm_mpu_ap(ap).to_string(),
                executable: !xn,
                cacheable,
            });
            off += 16;
            continue;
        }
        off += 4;
    }
    regions
}

fn is_plausible_task_name(s: &str) -> bool {
    (2..=24).contains(&s.len())
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
        && s.bytes().any(|b| b.is_ascii_alphabetic())
}

fn extract_shannon_pal_tasks(
    bytes: &[u8],
    scan_start: usize,
    toc: &[ShannonTocEntry],
) -> Vec<BasebandTaskDesc> {
    let mut tasks = Vec::new();
    let main_entry = toc.iter().find(|e| e.name == "MAIN" || e.name == "BOOT");
    let base_va = main_entry.map_or(0x4000_0000u64, |e| u64::from(e.load_addr));
    let main_end = main_entry.map_or(base_va + 0x1000_0000, |e| {
        u64::from(e.load_addr).saturating_add(u64::from(e.size.max(0x100_0000)))
    });

    // Shannon PAL TaskInit table records (`[char name[16], u32 entry_va, u32 stack_sz, u32 prio]`)
    let mut off = scan_start;
    while off + 28 <= bytes.len() && tasks.len() < 128 {
        if let Some(nul) = bytes[off..off + 16].iter().position(|&b| b == 0)
            && nul >= 2
            && let Ok(name) = std::str::from_utf8(&bytes[off..off + nul])
            && is_plausible_task_name(name)
        {
            let entry = u32_le(bytes, off + 16).unwrap_or(0);
            let stack = u32_le(bytes, off + 20).unwrap_or(0);
            let prio = u32_le(bytes, off + 24).unwrap_or(0);
            let entry64 = u64::from(entry & !1);
            if entry64 >= base_va
                && entry64 < main_end
                && (256..=1024 * 1024).contains(&stack)
                && stack.is_multiple_of(4)
                && prio <= 255
            {
                tasks.push(BasebandTaskDesc {
                    name: name.to_string(),
                    entry_va: entry64,
                    stack_size: stack,
                    priority: prio,
                    rtos: "Shannon PAL".into(),
                });
                off += 28;
                continue;
            }
        }
        off += 4;
    }
    tasks
}

fn extract_shannon_dbgs(bytes: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos + 8 <= bytes.len() {
        if &bytes[pos..pos + 4] == b"DBGS" {
            let mut cur = pos + 4;
            let limit = (pos + 65536).min(bytes.len());
            while cur < limit && out.len() < 256 {
                let end = bytes[cur..limit]
                    .iter()
                    .position(|&b| b == 0)
                    .map_or(limit, |n| cur + n);
                if end > cur + 2 && bytes[cur..end].iter().all(|&b| (0x20..0x7F).contains(&b)) {
                    out.push(String::from_utf8_lossy(&bytes[cur..end]).into_owned());
                }
                cur = end + 1;
            }
            break;
        }
        pos += 4;
    }
    out
}

/// Parse a Samsung Shannon `modem.bin` TOC container + MPU/PAL/DBGS metadata.
pub fn parse_shannon_modem(bytes: &[u8]) -> Result<ShannonModemInfo, String> {
    if bytes.len() < 36 || &bytes[0..4] != b"TOC\0" {
        return Err("Not a Samsung Shannon TOC image (missing 'TOC\\0' magic).".into());
    }
    let mut toc_entries = Vec::new();
    // Shannon TOC entries are 32 bytes each starting at offset 0x20 (or 0x04 in compact images);
    // detect whether entry 0 starts at 0x20 (`BOOT`) or 0x04.
    let start_off =
        if bytes.len() >= 64 && bytes[0x20..0x24].iter().all(|&b| b.is_ascii_uppercase()) {
            0x20usize
        } else {
            0x04usize
        };
    let mut off = start_off;
    while off + 32 <= bytes.len() && toc_entries.len() < 32 {
        let name = read_ascii_z(&bytes[off..off + 12]);
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') {
            break;
        }
        let offset = u32_le(bytes, off + 12).unwrap_or(0);
        let load_addr = u32_le(bytes, off + 16).unwrap_or(0);
        let size = u32_le(bytes, off + 20).unwrap_or(0);
        let crc = u32_le(bytes, off + 24).unwrap_or(0);
        let entry_id = u32_le(bytes, off + 28).unwrap_or(0);
        toc_entries.push(ShannonTocEntry {
            name,
            offset,
            load_addr,
            size,
            crc,
            entry_id,
        });
        off += 32;
    }
    if toc_entries.is_empty() {
        return Err("Shannon TOC header contained zero valid entries.".into());
    }
    let scan_start = off.max(0x100).min(bytes.len());
    let mpu_regions = extract_shannon_mpu_regions(bytes, scan_start);
    let pal_tasks = extract_shannon_pal_tasks(bytes, scan_start, &toc_entries);
    let dbgs_strings = extract_shannon_dbgs(bytes);
    Ok(ShannonModemInfo {
        toc_entries,
        mpu_regions,
        pal_tasks,
        dbgs_strings,
    })
}

// ============================================================================
// 5. MediaTek (`md1img` / `MKIMG` & `GFH` `MMM\x01`, compressed segments, `KAL`)
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediatekGfhBlock {
    pub gfh_type: u16,
    pub gfh_name: String,
    pub size: u16,
    pub offset: usize,
    pub load_addr: Option<u64>,
    pub content_offset: Option<u32>,
    pub file_len: Option<u32>,
    pub compression: Option<String>,
    pub decompressed_len: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediatekPartitionInfo {
    pub name: String,
    pub data_size: u32,
    pub memory_addr: u32,
    pub offset: usize,
    pub compression: Option<String>,
    pub decompressed_len: Option<usize>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MediatekModemInfo {
    pub partitions: Vec<MediatekPartitionInfo>,
    pub gfh_blocks: Vec<MediatekGfhBlock>,
    pub kal_tasks: Vec<BasebandTaskDesc>,
}

fn gfh_type_name(t: u16) -> &'static str {
    match t {
        0x0000 => "GFH_FILE_INFO",
        0x0001 => "GFH_BL_INFO",
        0x0002 => "GFH_ANTI_CLONE",
        0x0003 => "GFH_BL_SEC_KEY",
        0x0004 => "GFH_SCTRL_CERT",
        0x0005 => "GFH_TOOL_AUTH",
        0x0006 => "GFH_MTK_RESERVED1",
        0x0007 => "GFH_BROM_CFG",
        0x0008 => "GFH_BROM_SEC_CFG",
        0x0009 => "GFH_MTK_RESERVED2",
        0x000A => "GFH_ARM_BL_INFO",
        0x000B => "GFH_EMMC_BOOTING_INFO",
        0x000C => "GFH_MAUI_INFO",
        0x0100 => "GFH_FLASH_INFO",
        0x0101 => "GFH_MACR_INFO",
        0x0104 => "GFH_SIGNATURE",
        0x0200 => "GFH_EPP_PARAM",
        0x0204 => "GFH_DA_INFO",
        _ => "GFH_EXT",
    }
}

#[inline]
fn is_gfh_magic(b: &[u8]) -> bool {
    b.len() >= 4 && b[0] == b'M' && b[1] == b'M' && b[2] == b'M' && matches!(b[3], 1..=3)
}

fn find_embedded_gfh_offset(bytes: &[u8]) -> Option<usize> {
    for pos in memchr::memchr_iter(b'M', bytes) {
        if pos + 56 <= bytes.len() && is_gfh_magic(&bytes[pos..pos + 4]) {
            let size = u16_le(bytes, pos + 4).unwrap_or(0);
            let gfh_type = u16_le(bytes, pos + 6).unwrap_or(u16::MAX);
            if size >= 8 && gfh_type <= 0x0400 && pos + usize::from(size) <= bytes.len() {
                return Some(pos);
            }
        }
    }
    None
}

fn parse_gfh_chain_at(
    bytes: &[u8],
    start_off: usize,
    extra_decomp: Option<ExtraDecompFn<'_>>,
    gfh_blocks: &mut Vec<MediatekGfhBlock>,
    scan_bufs: &mut Vec<Vec<u8>>,
) -> usize {
    let mut gfh_off = start_off;
    let mut chain_end = start_off;
    while gfh_off + 8 <= bytes.len() && gfh_blocks.len() < 64 {
        if !is_gfh_magic(&bytes[gfh_off..gfh_off + 4]) {
            break;
        }
        let size = u16_le(bytes, gfh_off + 4).unwrap_or(0);
        let gfh_type = u16_le(bytes, gfh_off + 6).unwrap_or(0);
        if size < 8 || gfh_type > 0x0400 || gfh_off + usize::from(size) > bytes.len() {
            break;
        }
        let (load_addr, content_offset, file_len, compression, decompressed_len) =
            if gfh_type == 0x0000 && size >= 56 {
                // MediaTek GFH_FILE_INFO_v1:
                // +28: load_addr (u32), +32: file_len (u32), +36: max_size (u32),
                // +40: content_offset (u32), +44: sig_len (u32), +48: jump_offset (u32)
                let load = u32_le(bytes, gfh_off + 28).map(u64::from);
                let flen = u32_le(bytes, gfh_off + 32);
                let coff = u32_le(bytes, gfh_off + 40);
                if let Some(f) = flen
                    && (f as usize) > usize::from(size)
                {
                    chain_end =
                        chain_end.max(start_off.saturating_add(f as usize).min(bytes.len()));
                }
                let (comp, dlen) = if let Some(co) = coff {
                    let start = gfh_off.saturating_add(co as usize);
                    let end = flen
                        .map_or(bytes.len(), |f| gfh_off.saturating_add(f as usize))
                        .min(bytes.len());
                    if start < end {
                        if let Some((algo, dl, decomp)) =
                            try_decompress_segment(&bytes[start..end], extra_decomp)
                        {
                            scan_bufs.push(decomp);
                            (Some(algo), Some(dl))
                        } else {
                            (None, None)
                        }
                    } else {
                        (None, None)
                    }
                } else {
                    (None, None)
                };
                (load, coff, flen, comp, dlen)
            } else {
                (None, None, None, None, None)
            };
        gfh_blocks.push(MediatekGfhBlock {
            gfh_type,
            gfh_name: gfh_type_name(gfh_type).to_string(),
            size,
            offset: gfh_off,
            load_addr,
            content_offset,
            file_len,
            compression,
            decompressed_len,
        });
        gfh_off += usize::from(size);
        chain_end = chain_end.max(gfh_off);
    }
    chain_end
}

pub type ExtraDecompFn<'a> = &'a dyn Fn(&[u8]) -> Option<(String, Vec<u8>)>;

fn try_decompress_segment(
    data: &[u8],
    extra_decomp: Option<ExtraDecompFn<'_>>,
) -> Option<(String, usize, Vec<u8>)> {
    if data.len() >= 2 && data[0] == 0x78 && matches!(data[1], 0x01 | 0x5E | 0x9C | 0xDA) {
        let dec = flate2::read::ZlibDecoder::new(data);
        let mut out = Vec::new();
        if dec.take(16 * 1024 * 1024).read_to_end(&mut out).is_ok() && !out.is_empty() {
            let n = out.len();
            return Some(("zlib".into(), n, out));
        }
    }
    if data.starts_with(&[0x1F, 0x8B, 0x08]) {
        let dec = flate2::read::GzDecoder::new(data);
        let mut out = Vec::new();
        if dec.take(16 * 1024 * 1024).read_to_end(&mut out).is_ok() && !out.is_empty() {
            let n = out.len();
            return Some(("gzip".into(), n, out));
        }
    }
    if let Some(f) = extra_decomp
        && let Some((algo, out)) = f(data)
        && !out.is_empty()
    {
        let n = out.len();
        return Some((algo, n, out));
    }
    None
}

fn extract_mediatek_kal_tasks(bytes: &[u8]) -> Vec<BasebandTaskDesc> {
    let mut tasks = Vec::new();
    let mut off = 0usize;
    // KAL `sys_comp_config_tbl` / `kal_create_task` entries: `[char name[12..16], u32 priority, u32 stack_size, u32 entry_va]`
    while off + 28 <= bytes.len() && tasks.len() < 128 {
        if let Some(nul) = bytes[off..off + 16].iter().position(|&b| b == 0)
            && nul >= 2
            && let Ok(name) = std::str::from_utf8(&bytes[off..off + nul])
            && is_plausible_task_name(name)
        {
            let w0 = u32_le(bytes, off + 16).unwrap_or(0);
            let w1 = u32_le(bytes, off + 20).unwrap_or(0);
            let w2 = u32_le(bytes, off + 24).unwrap_or(0);
            // Accept either `(entry, stack, prio)` or `(prio, stack, entry)`
            let cand = if w0 >= 0x0010_0000 && (256..=1024 * 1024).contains(&w1) && w2 <= 255 {
                Some((u64::from(w0 & !1), w1, w2))
            } else if w0 <= 255 && (256..=1024 * 1024).contains(&w1) && w2 >= 0x0010_0000 {
                Some((u64::from(w2 & !1), w1, w0))
            } else {
                None
            };
            if let Some((entry_va, stack_size, priority)) = cand {
                tasks.push(BasebandTaskDesc {
                    name: name.to_string(),
                    entry_va,
                    stack_size,
                    priority,
                    rtos: "MediaTek KAL".into(),
                });
                off += 28;
                continue;
            }
        }
        off += 4;
    }
    tasks
}

/// Parse MediaTek `md1img` (`MKIMG` `0x5888_1688`) and/or `GFH` (`MMM\x01`) headers,
/// decompressing bounded segments to inspect `KAL` RTOS tasks.
pub fn parse_mediatek_modem(bytes: &[u8]) -> Result<MediatekModemInfo, String> {
    parse_mediatek_modem_with(bytes, None)
}

pub fn parse_mediatek_modem_with(
    bytes: &[u8],
    extra_decomp: Option<ExtraDecompFn<'_>>,
) -> Result<MediatekModemInfo, String> {
    let mut partitions = Vec::new();
    let mut gfh_blocks = Vec::new();
    let mut scan_bufs: Vec<Vec<u8>> = Vec::new();

    // 1. Parse MKIMG partition headers (`0x5888_1688`, 512-byte header)
    let mut off = 0usize;
    while off + 512 <= bytes.len() && partitions.len() < 32 {
        if u32_le(bytes, off) == Some(0x5888_1688) {
            let data_size = u32_le(bytes, off + 4).unwrap_or(0);
            let name = read_ascii_z(&bytes[off + 8..off + 40]);
            let memory_addr = u32_le(bytes, off + 40).unwrap_or(0);
            let payload_start = off + 512;
            let payload_end = payload_start
                .saturating_add(data_size as usize)
                .min(bytes.len());
            let payload = &bytes[payload_start..payload_end];
            let (compression, decompressed_len) =
                if let Some((algo, dlen, decomp)) = try_decompress_segment(payload, extra_decomp) {
                    scan_bufs.push(decomp);
                    (Some(algo), Some(dlen))
                } else {
                    (None, None)
                };
            partitions.push(MediatekPartitionInfo {
                name,
                data_size,
                memory_addr,
                offset: off,
                compression,
                decompressed_len,
            });
            let step = 512usize.saturating_add((data_size as usize).next_multiple_of(16));
            if step <= 512 {
                break;
            }
            off = off.saturating_add(step);
            continue;
        }
        break;
    }

    // 2. Parse GFH headers (`MMM\x01`/`MMM\x02`/`MMM\x03`) at offset 0, inside MKIMG partitions,
    //    or embedded inside container formats like `MTK_DOWNLOAD_AGENT` (`MTK_DA_V5.bin`).
    if bytes.len() >= 8 && is_gfh_magic(&bytes[0..4]) {
        parse_gfh_chain_at(bytes, 0, extra_decomp, &mut gfh_blocks, &mut scan_bufs);
    }
    for part in &partitions {
        let pstart = part.offset.saturating_add(512);
        if pstart + 8 <= bytes.len() && is_gfh_magic(&bytes[pstart..pstart + 4]) {
            parse_gfh_chain_at(bytes, pstart, extra_decomp, &mut gfh_blocks, &mut scan_bufs);
        }
    }
    if gfh_blocks.is_empty() || bytes.starts_with(b"MTK_DOWNLOAD_AGENT") {
        let mut cursor = 0usize;
        while cursor + 8 <= bytes.len() && gfh_blocks.len() < 64 {
            let Some(rel) = memchr::memchr(b'M', &bytes[cursor..]) else {
                break;
            };
            let pos = cursor + rel;
            if pos + 56 <= bytes.len() && is_gfh_magic(&bytes[pos..pos + 4]) {
                let size = u16_le(bytes, pos + 4).unwrap_or(0);
                let gfh_type = u16_le(bytes, pos + 6).unwrap_or(u16::MAX);
                if size >= 8 && gfh_type <= 0x0400 && pos + usize::from(size) <= bytes.len() {
                    let already = gfh_blocks.iter().any(|b| b.offset == pos);
                    if !already {
                        let end = parse_gfh_chain_at(
                            bytes,
                            pos,
                            extra_decomp,
                            &mut gfh_blocks,
                            &mut scan_bufs,
                        );
                        cursor = end.max(pos + usize::from(size));
                        continue;
                    }
                }
            }
            cursor = pos + 1;
        }
    }

    if partitions.is_empty() && gfh_blocks.is_empty() {
        return Err("Not a MediaTek md1img/MKIMG or GFH ('MMM\\x01') container.".into());
    }

    let mut kal_tasks = extract_mediatek_kal_tasks(bytes);
    for buf in &scan_bufs {
        kal_tasks.extend(extract_mediatek_kal_tasks(buf));
    }

    Ok(MediatekModemInfo {
        partitions,
        gfh_blocks,
        kal_tasks,
    })
}

// ============================================================================
// 6. Unified Baseband Inspection Report
// ============================================================================

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BasebandInspectReport {
    pub path: String,
    pub format: String,
    pub file_size: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mbn: Option<MbnHeaderInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub pil: Option<PilImageInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub shannon: Option<ShannonModemInfo>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mediatek: Option<MediatekModemInfo>,
    pub qsr_entry_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub qsr_entries: Vec<QsrEntry>,
}

/// Inspect any cellular baseband artifact (`Qualcomm MBN`, `Qualcomm PIL .mdt`,
/// `QShrink/QSR`, `Samsung Shannon TOC`, or `MediaTek md1img/GFH`) using streaming
/// `ByteSource::open`.
pub fn inspect_baseband_path(path: &Path) -> Result<BasebandInspectReport, String> {
    inspect_baseband_path_with(path, None)
}

fn find_embedded_elf_mbn(bytes: &[u8]) -> Option<(&'static str, MbnHeaderInfo)> {
    if bytes.len() < 52 || !bytes.starts_with(b"\x7fELF") || bytes.get(5).copied() != Some(1) {
        return None;
    }
    let elf_class = *bytes.get(4)?;
    let machine = u16_le(bytes, 18).unwrap_or(0);
    let arch = match machine {
        164 => "Hexagon",
        40 => "ARM",
        183 => "AArch64",
        _ => "Other",
    };
    let (phoff, phentsize, phnum) = if elf_class == 1 {
        (
            u64::from(u32_le(bytes, 28)?),
            usize::from(u16_le(bytes, 42)?),
            usize::from(u16_le(bytes, 44)?),
        )
    } else if elf_class == 2 && bytes.len() >= 64 {
        (
            u64_le(bytes, 32)?,
            usize::from(u16_le(bytes, 54)?),
            usize::from(u16_le(bytes, 56)?),
        )
    } else {
        return None;
    };
    for idx in 0..phnum.min(128) {
        let off = (phoff as usize).checked_add(idx.checked_mul(phentsize)?)?;
        if off.checked_add(phentsize)? > bytes.len() {
            break;
        }
        let (p_flags, p_offset) = if elf_class == 1 {
            (
                u32_le(bytes, off + 24).unwrap_or(0),
                u64::from(u32_le(bytes, off + 4).unwrap_or(0)),
            )
        } else {
            (
                u32_le(bytes, off + 4).unwrap_or(0),
                u64_le(bytes, off + 8).unwrap_or(0),
            )
        };
        let qcom_seg_type = ((p_flags >> 24) & 0x7) as u8;
        if qcom_seg_type == 2
            && (p_offset as usize) < bytes.len()
            && let Ok(parsed) = parse_mbn_header(&bytes[p_offset as usize..])
        {
            return Some((arch, parsed));
        }
    }
    None
}

pub fn inspect_baseband_bytes_with(
    bytes: &[u8],
    label: &str,
    extra_decomp: Option<ExtraDecompFn<'_>>,
) -> Result<BasebandInspectReport, String> {
    let mut rep = BasebandInspectReport {
        path: label.to_string(),
        format: "Unknown".into(),
        file_size: bytes.len(),
        ..Default::default()
    };

    if bytes.starts_with(b"TOC\0")
        && let Ok(shannon) = parse_shannon_modem(bytes)
    {
        rep.format = "Samsung Shannon TOC".into();
        rep.shannon = Some(shannon);
    } else if (u32_le(bytes, 0) == Some(0x5888_1688)
        || is_gfh_magic(bytes)
        || bytes.starts_with(b"MTK_DOWNLOAD_AGENT")
        || bytes.starts_with(b"BRLYT")
        || bytes.starts_with(b"EMMC_BOOT")
        || bytes.starts_with(b"SF_BOOT")
        || find_embedded_gfh_offset(bytes).is_some())
        && let Ok(mtk) = parse_mediatek_modem_with(bytes, extra_decomp)
    {
        rep.format = "MediaTek md1img/GFH".into();
        rep.mediatek = Some(mtk);
    } else if bytes.starts_with(b"\x7fELF")
        && let Some((arch, mbn)) = find_embedded_elf_mbn(bytes)
    {
        rep.format = format!("ELF ({arch}) MBN v{}", mbn.version);
        rep.mbn = Some(mbn);
    } else if let Ok(mbn) = parse_mbn_header(bytes) {
        rep.format = format!("Qualcomm MBN v{}", mbn.version);
        rep.mbn = Some(mbn);
    }

    let qsr = parse_qsr_entries(bytes);
    if !qsr.is_empty() {
        if rep.format == "Unknown" {
            rep.format = "Qualcomm QShrink/QSR".into();
        }
        rep.qsr_entry_count = qsr.len();
        rep.qsr_entries = qsr.into_iter().take(64).collect();
    }

    Ok(rep)
}

pub fn inspect_baseband_path_with(
    path: &Path,
    extra_decomp: Option<ExtraDecompFn<'_>>,
) -> Result<BasebandInspectReport, String> {
    let src = ByteSource::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
    let bytes: &[u8] = &src;
    if bytes.starts_with(b"\x7fELF")
        && let Ok(pil) = inspect_pil_mdt(path)
    {
        let has_blobs = pil.segments.iter().any(|s| s.blob_present);
        let format = if has_blobs {
            "Qualcomm PIL Split ELF".into()
        } else if let Some(ref mbn) = pil.mbn {
            format!("ELF ({}) MBN v{}", pil.architecture, mbn.version)
        } else {
            format!("ELF ({})", pil.architecture)
        };
        let mut rep = BasebandInspectReport {
            path: path.display().to_string(),
            format,
            file_size: bytes.len(),
            mbn: pil.mbn.clone(),
            ..Default::default()
        };
        let mut qsr = parse_qsr_entries(bytes);
        if qsr.is_empty() && has_blobs {
            let parent = path.parent().unwrap_or_else(|| Path::new("."));
            for seg in &pil.segments {
                if seg.blob_present
                    && seg.blob_size.unwrap_or(0) <= 16 * 1024 * 1024
                    && let Some(ref name) = seg.blob_file
                    && let Ok(bsrc) = ByteSource::open(&parent.join(name))
                {
                    qsr.extend(parse_qsr_entries(&bsrc));
                    if qsr.len() >= 64 {
                        break;
                    }
                }
            }
        }
        rep.pil = Some(pil);
        if !qsr.is_empty() {
            rep.qsr_entry_count = qsr.len();
            rep.qsr_entries = qsr.into_iter().take(64).collect();
        }
        return Ok(rep);
    }
    inspect_baseband_bytes_with(bytes, &path.display().to_string(), extra_decomp)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_mbn_v5_and_pil_mdt_with_companion_blobs() {
        let dir = std::env::temp_dir().join(format!("hoz_pil_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mdt = dir.join("modem.mdt");
        let b01 = dir.join("modem.b01");

        // Build minimal ELF32 Hexagon .mdt with 2 phdrs (phdr1 = hash segment qcom_seg_type=2)
        let mut elf = vec![0u8; 52 + 64];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1; // ELF32
        elf[5] = 1; // LE
        elf[18..20].copy_from_slice(&164u16.to_le_bytes()); // EM_QDSP6
        elf[24..28].copy_from_slice(&0x8800_0000u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52u32.to_le_bytes()); // phoff
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&2u16.to_le_bytes());
        // phdr 1 at 52 + 32 = 84
        elf[84..88].copy_from_slice(&1u32.to_le_bytes()); // PT_LOAD
        elf[84 + 8..84 + 12].copy_from_slice(&0x8810_0000u32.to_le_bytes());
        elf[84 + 16..84 + 20].copy_from_slice(&128u32.to_le_bytes());
        elf[84 + 24..84 + 28].copy_from_slice(&(2u32 << 24).to_le_bytes());
        std::fs::write(&mdt, &elf).expect("write mdt");

        // MBN v5 header (40B) + 64B hash segment + dummy DER cert
        let mut mbn = vec![0u8; 40 + 64 + 70];
        mbn[0..4].copy_from_slice(&2u32.to_le_bytes()); // image_id=2 (MPSS)
        mbn[4..8].copy_from_slice(&5u32.to_le_bytes()); // version=5
        mbn[16..20].copy_from_slice(&134u32.to_le_bytes()); // image_size
        mbn[20..24].copy_from_slice(&64u32.to_le_bytes()); // code_size (2 SHA-256 digests)
        mbn[36..40].copy_from_slice(&70u32.to_le_bytes()); // cert_chain_size
        let cert_off = 40 + 64;
        mbn[cert_off] = 0x30;
        mbn[cert_off + 1] = 0x82;
        mbn[cert_off + 2..cert_off + 4].copy_from_slice(&66u16.to_be_bytes());
        mbn[cert_off + 4] = 0x0C;
        mbn[cert_off + 5] = 8;
        mbn[cert_off + 6..cert_off + 14].copy_from_slice(b"QCOM-MOD");
        std::fs::write(&b01, &mbn).expect("write b01");

        let rep = inspect_baseband_path(&mdt).expect("inspect PIL");
        assert_eq!(rep.format, "Qualcomm PIL Split ELF");
        let pil = rep.pil.expect("pil info");
        assert_eq!(pil.architecture, "Hexagon");
        assert_eq!(pil.hash_segment_index, Some(1));
        let mbn_info = pil.mbn.expect("mbn info");
        assert_eq!(mbn_info.version, 5);
        assert_eq!(mbn_info.hash_digest_count, 2);
        assert_eq!(mbn_info.certificates.len(), 1);
        assert_eq!(mbn_info.certificates[0].subject_hints, vec!["QCOM-MOD"]);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn parses_shannon_toc_mpu_pal_and_mediatek_gfh_zlib_kal() {
        // Shannon TOC + MPU + PAL TaskInit + DBGS
        let mut sh = vec![0u8; 0x300];
        sh[0..4].copy_from_slice(b"TOC\0");
        sh[0x20..0x24].copy_from_slice(b"BOOT");
        sh[0x2C..0x30].copy_from_slice(&0x100u32.to_le_bytes());
        sh[0x30..0x34].copy_from_slice(&0x4000_0000u32.to_le_bytes());
        sh[0x34..0x38].copy_from_slice(&0x1000u32.to_le_bytes());
        sh[0x40..0x44].copy_from_slice(b"MAIN");
        sh[0x4C..0x50].copy_from_slice(&0x100u32.to_le_bytes());
        sh[0x50..0x54].copy_from_slice(&0x4001_0000u32.to_le_bytes());
        sh[0x54..0x58].copy_from_slice(&0x2000u32.to_le_bytes());
        // MPU region at 0x100
        sh[0x100..0x104].copy_from_slice(&1u32.to_le_bytes());
        sh[0x104..0x108].copy_from_slice(&0x4001_0000u32.to_le_bytes());
        sh[0x108..0x10C].copy_from_slice(&0x0010_0000u32.to_le_bytes());
        sh[0x10C..0x110].copy_from_slice(&0x0303u32.to_le_bytes());
        // PAL TaskInit at 0x140
        sh[0x140..0x148].copy_from_slice(b"RRC_TASK");
        sh[0x150..0x154].copy_from_slice(&0x4001_0801u32.to_le_bytes());
        sh[0x154..0x158].copy_from_slice(&4096u32.to_le_bytes());
        sh[0x158..0x15C].copy_from_slice(&12u32.to_le_bytes());
        // DBGS at 0x180
        sh[0x180..0x18D].copy_from_slice(b"DBGSNAS_INIT\0");
        let parsed_sh = parse_shannon_modem(&sh).expect("shannon");
        assert_eq!(parsed_sh.toc_entries.len(), 2);
        assert_eq!(parsed_sh.mpu_regions.len(), 1);
        assert_eq!(parsed_sh.pal_tasks.len(), 1);
        assert_eq!(parsed_sh.pal_tasks[0].name, "RRC_TASK");
        assert_eq!(parsed_sh.dbgs_strings, vec!["NAS_INIT"]);

        // MediaTek GFH + zlib-compressed KAL task descriptor
        use flate2::{Compression, write::ZlibEncoder};
        use std::io::Write;
        let mut kal_raw = vec![0u8; 64];
        kal_raw[0..8].copy_from_slice(b"KAL_LTE\0");
        kal_raw[16..20].copy_from_slice(&0x9000_1000u32.to_le_bytes());
        kal_raw[20..24].copy_from_slice(&8192u32.to_le_bytes());
        kal_raw[24..28].copy_from_slice(&20u32.to_le_bytes());
        let mut enc = ZlibEncoder::new(Vec::new(), Compression::default());
        enc.write_all(&kal_raw).expect("zlib");
        let zbuf = enc.finish().expect("finish");

        let mut mtk = vec![0u8; 56 + zbuf.len()];
        mtk[0..4].copy_from_slice(b"MMM\x01");
        mtk[4..6].copy_from_slice(&56u16.to_le_bytes());
        mtk[6..8].copy_from_slice(&0u16.to_le_bytes()); // GFH_FILE_INFO
        mtk[28..32].copy_from_slice(&0x9000_0000u32.to_le_bytes()); // load_addr (+28)
        mtk[32..36].copy_from_slice(&((56 + zbuf.len()) as u32).to_le_bytes()); // file_len (+32)
        mtk[40..44].copy_from_slice(&56u32.to_le_bytes()); // content_offset (+40)
        mtk[56..].copy_from_slice(&zbuf);
        let parsed_mtk = parse_mediatek_modem(&mtk).expect("mediatek");
        assert_eq!(parsed_mtk.gfh_blocks[0].load_addr, Some(0x9000_0000));
        assert_eq!(
            parsed_mtk.gfh_blocks[0].file_len,
            Some((56 + zbuf.len()) as u32)
        );
        assert_eq!(parsed_mtk.gfh_blocks[0].content_offset, Some(56));
        assert_eq!(
            parsed_mtk.gfh_blocks[0].compression.as_deref(),
            Some("zlib")
        );
        assert_eq!(parsed_mtk.kal_tasks.len(), 1);
        assert_eq!(parsed_mtk.kal_tasks[0].name, "KAL_LTE");
    }

    #[test]
    fn parses_mbn_v6_metadata_and_verifies_pil_segment_sha256_hashes() {
        let dir = std::env::temp_dir().join(format!("hoz_pil_hash_test_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("mkdir");
        let mdt = dir.join("adsp.mdt");
        let b00 = dir.join("adsp.b00");
        let b01 = dir.join("adsp.b01");
        let b02 = dir.join("adsp.b02");

        let seg2_data = b"\x00\xc0\x00\x7f\x00\xc0\x9f\x52";
        let seg2_hash = Sha256::digest(seg2_data);

        let mut elf = vec![0u8; 52 + 96];
        elf[0..4].copy_from_slice(b"\x7fELF");
        elf[4] = 1;
        elf[5] = 1;
        elf[18..20].copy_from_slice(&164u16.to_le_bytes());
        elf[24..28].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        elf[28..32].copy_from_slice(&52u32.to_le_bytes());
        elf[42..44].copy_from_slice(&32u16.to_le_bytes());
        elf[44..46].copy_from_slice(&3u16.to_le_bytes());
        // phdr 1 = hash segment (qcom_seg_type = 2)
        elf[84..88].copy_from_slice(&1u32.to_le_bytes());
        elf[84 + 16..84 + 20].copy_from_slice(&192u32.to_le_bytes());
        elf[84 + 24..84 + 28].copy_from_slice(&(2u32 << 24).to_le_bytes());
        // phdr 2 = code segment (PT_LOAD, PF_X)
        elf[116..120].copy_from_slice(&1u32.to_le_bytes());
        elf[116 + 8..116 + 12].copy_from_slice(&0x8000_0000u32.to_le_bytes());
        elf[116 + 16..116 + 20].copy_from_slice(&(seg2_data.len() as u32).to_le_bytes());
        elf[116 + 20..116 + 24].copy_from_slice(&4096u32.to_le_bytes()); // BSS/memsz > filesz
        elf[116 + 24..116 + 28].copy_from_slice(&5u32.to_le_bytes()); // PF_R|PF_X
        std::fs::write(&mdt, &elf).unwrap();
        std::fs::write(&b00, &elf[..52]).unwrap();
        std::fs::write(&b02, seg2_data).unwrap();

        // MBN v6 with 0 QTI meta + 36B OEM meta + 3*32B hash table
        let mut mbn6 = vec![0u8; 48 + 36 + 96];
        mbn6[0..4].copy_from_slice(&4u32.to_le_bytes()); // image_id
        mbn6[4..8].copy_from_slice(&6u32.to_le_bytes()); // version=6
        mbn6[16..20].copy_from_slice(&96u32.to_le_bytes());
        mbn6[20..24].copy_from_slice(&96u32.to_le_bytes());
        mbn6[40..44].copy_from_slice(&0u32.to_le_bytes()); // qti_meta_sz
        mbn6[44..48].copy_from_slice(&36u32.to_le_bytes()); // oem_meta_sz
        mbn6[48 + 8..48 + 12].copy_from_slice(&0x12u32.to_le_bytes()); // sw_id
        mbn6[48 + 28..48 + 32].copy_from_slice(&0x0100u32.to_le_bytes()); // debug_flags
        mbn6[48 + 32..48 + 36].copy_from_slice(&3u32.to_le_bytes()); // anti_rollback
        mbn6[48 + 36 + 64..48 + 36 + 96].copy_from_slice(&seg2_hash);
        std::fs::write(&b01, &mbn6).unwrap();

        let pil = inspect_pil_mdt(&mdt).expect("pil");
        assert_eq!(pil.hash_verified_count, 1);
        assert_eq!(pil.hash_mismatch_count, 0);
        assert_eq!(pil.segments[2].hash_verified, Some(true));
        let mbn = pil.mbn.unwrap();
        assert_eq!(mbn.version, 6);
        assert_eq!(mbn.sw_id, Some(0x12));
        assert_eq!(mbn.anti_rollback_version, Some(3));
        let (layout, payload) = load_pil_layout(&mdt).expect("load pil layout");
        assert_eq!(payload, seg2_data);
        assert_eq!(layout.sections[0].size, 4096);
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn auto_scans_embedded_gfh_inside_mtk_download_agent_container() {
        let mut da = vec![0u8; 2048];
        da[..18].copy_from_slice(b"MTK_DOWNLOAD_AGENT");
        // Embed two GFH chains at non-zero offsets 0x200 and 0x500
        for (off, addr) in [(0x200usize, 0x0020_0000u32), (0x500usize, 0x4000_0000u32)] {
            da[off..off + 4].copy_from_slice(b"MMM\x01");
            da[off + 4..off + 6].copy_from_slice(&56u16.to_le_bytes());
            da[off + 6..off + 8].copy_from_slice(&0u16.to_le_bytes()); // GFH_FILE_INFO
            da[off + 28..off + 32].copy_from_slice(&addr.to_le_bytes());
            da[off + 32..off + 36].copy_from_slice(&0x100u32.to_le_bytes());
            da[off + 40..off + 44].copy_from_slice(&56u32.to_le_bytes());
        }
        let rep = inspect_baseband_bytes_with(&da, "MTK_DA_V5.bin", None).expect("inspect DA");
        assert_eq!(rep.format, "MediaTek md1img/GFH");
        let mtk = rep.mediatek.expect("mtk");
        assert_eq!(mtk.gfh_blocks.len(), 2);
        assert_eq!(mtk.gfh_blocks[0].offset, 0x200);
        assert_eq!(mtk.gfh_blocks[0].load_addr, Some(0x0020_0000));
        assert_eq!(mtk.gfh_blocks[1].offset, 0x500);
        assert_eq!(mtk.gfh_blocks[1].load_addr, Some(0x4000_0000));
    }

    #[test]
    fn rejects_invalid_or_truncated_mbn_headers() {
        assert!(parse_mbn_header(&[0u8; 16]).is_err());
        let mut bad = vec![0u8; 48];
        bad[4..8].copy_from_slice(&99u32.to_le_bytes());
        assert!(parse_mbn_header(&bad).is_err());
    }
}
