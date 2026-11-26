//! Patched binary export with Windows PE CheckSum recalculation,
//! Mach-O `LC_CODE_SIGNATURE` ad-hoc page-hash regeneration, and SHA-256 verification.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::Path;
use zeus_core::{ByteSource, patch::PatchLayer, sha256_hex};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchExportReport {
    pub patches_applied: usize,
    pub bytes_changed: usize,
    pub before_sha256: String,
    pub after_sha256: String,
    pub pe_checksum_updated: bool,
    pub macho_signature_updated: bool,
}

/// Apply `patches` onto `original`, update format checksums/signatures (PE CheckSum and
/// Mach-O CodeDirectory SHA-256 code-page hashes), and return the patched bytes + report.
pub fn build_patched_binary(original: &[u8], patches: &PatchLayer) -> (Vec<u8>, PatchExportReport) {
    let mut output = patches.apply_to(original);
    let report = finalize_patch(original, &mut output, patches, sha256_hex(original));
    (output, report)
}

fn finalize_patch(
    original: &[u8],
    output: &mut [u8],
    patches: &PatchLayer,
    before_sha256: String,
) -> PatchExportReport {
    let pe_checksum_updated = update_pe_checksum(output);
    let macho_signature_updated = update_macho_code_signature(output);
    let bytes_changed = original
        .iter()
        .zip(output.iter())
        .filter(|(a, b)| a != b)
        .count();
    PatchExportReport {
        patches_applied: patches.active_count(),
        bytes_changed,
        before_sha256,
        after_sha256: sha256_hex(output),
        pe_checksum_updated,
        macho_signature_updated,
    }
}

pub fn preview_patched_source(
    original: &ByteSource,
    patches: &PatchLayer,
) -> Result<PatchExportReport, String> {
    with_patched_source(original, patches, |_, report| Ok(report))
}

pub fn export_patched_source(
    path: &Path,
    original: &ByteSource,
    patches: &PatchLayer,
) -> Result<PatchExportReport, String> {
    with_patched_source(original, patches, |bytes, report| {
        std::fs::write(path, bytes).map_err(|error| {
            format!(
                "Could not write patched binary to {}: {error}",
                path.display()
            )
        })?;
        Ok(report)
    })
}

fn with_patched_source<T>(
    original: &ByteSource,
    patches: &PatchLayer,
    finish: impl FnOnce(&[u8], PatchExportReport) -> Result<T, String>,
) -> Result<T, String> {
    let before_sha256 = original
        .sha256()
        .map_err(|error| format!("Could not hash the original file. {error}"))?;
    original
        .with_mutable_copy(|output| {
            patches.apply_in_place(output);
            let report = finalize_patch(original, output, patches, before_sha256);
            finish(output, report)
        })
        .map_err(|error| format!("Could not prepare a patched copy. {error}"))?
}

pub fn export_patched_file(
    path: &Path,
    original: &[u8],
    patches: &PatchLayer,
) -> Result<PatchExportReport, String> {
    let (bytes, report) = build_patched_binary(original, patches);
    std::fs::write(path, &bytes)
        .map_err(|e| format!("Could not write patched binary to {}: {e}", path.display()))?;
    Ok(report)
}

/// Standard Microsoft PE CheckSum algorithm (16-bit carry-folded sum skipping CheckSum field + file length).
pub fn update_pe_checksum(bytes: &mut [u8]) -> bool {
    if bytes.len() < 0x40 || !bytes.starts_with(b"MZ") {
        return false;
    }
    let pe_off = u32::from_le_bytes(bytes[0x3c..0x40].try_into().unwrap()) as usize;
    if bytes.get(pe_off..pe_off + 4) != Some(b"PE\0\0") {
        return false;
    }
    let checksum_off = pe_off + 24 + 64;
    if checksum_off + 4 > bytes.len() {
        return false;
    }
    let magic = u16::from_le_bytes(bytes[pe_off + 24..pe_off + 26].try_into().unwrap());
    if magic != 0x10b && magic != 0x20b {
        return false;
    }
    bytes[checksum_off..checksum_off + 4].fill(0);

    let mut sum: u64 = 0;
    let mut idx = 0usize;
    while idx + 2 <= bytes.len() {
        let word = u16::from_le_bytes([bytes[idx], bytes[idx + 1]]);
        sum += u64::from(word);
        sum = (sum & 0xffff) + (sum >> 16);
        idx += 2;
    }
    if idx < bytes.len() {
        sum += u64::from(bytes[idx]);
        sum = (sum & 0xffff) + (sum >> 16);
    }
    sum = (sum & 0xffff) + (sum >> 16);
    let final_checksum = (sum as u32).wrapping_add(bytes.len() as u32);
    bytes[checksum_off..checksum_off + 4].copy_from_slice(&final_checksum.to_le_bytes());
    true
}

fn read_be_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(slice))
}

fn read_be_u64(bytes: &[u8], off: usize) -> Option<u64> {
    let slice: [u8; 8] = bytes.get(off..off.checked_add(8)?)?.try_into().ok()?;
    Some(u64::from_be_bytes(slice))
}

fn read_le_u32(bytes: &[u8], off: usize) -> Option<u32> {
    let slice: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(slice))
}

/// Recompute SHA-256 code-page hashes inside a 64-bit Mach-O's embedded ad-hoc `LC_CODE_SIGNATURE`
/// (`CS_CodeDirectory`). Returns `true` when code slot digests were refreshed.
pub fn update_macho_code_signature(bytes: &mut [u8]) -> bool {
    const MH_MAGIC_64: u32 = 0xfeed_facf;
    const LC_CODE_SIGNATURE: u32 = 0x1d;
    const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xfade_0cc0;
    const CSMAGIC_CODEDIRECTORY: u32 = 0xfade_0c02;
    const CSSLOT_CODEDIRECTORY: u32 = 0;

    if read_le_u32(bytes, 0) != Some(MH_MAGIC_64) || bytes.len() < 32 {
        return false;
    }
    let Some(ncmds) = read_le_u32(bytes, 16) else {
        return false;
    };
    let Some(sizeofcmds) = read_le_u32(bytes, 20) else {
        return false;
    };
    let cmds_end = 32usize.saturating_add(sizeofcmds as usize).min(bytes.len());
    let mut cursor = 32usize;
    let mut sig_range: Option<(usize, usize)> = None;

    for _ in 0..ncmds.min(4096) {
        if cursor + 8 > cmds_end {
            break;
        }
        let Some(cmd) = read_le_u32(bytes, cursor) else {
            break;
        };
        let Some(cmdsize) = read_le_u32(bytes, cursor + 4) else {
            break;
        };
        if cmdsize < 8 || cursor.saturating_add(cmdsize as usize) > cmds_end {
            break;
        }
        if cmd == LC_CODE_SIGNATURE && cmdsize >= 16 {
            let Some(dataoff) = read_le_u32(bytes, cursor + 8) else {
                break;
            };
            let Some(datasize) = read_le_u32(bytes, cursor + 12) else {
                break;
            };
            let start = dataoff as usize;
            let end = start.saturating_add(datasize as usize);
            if end <= bytes.len() && end >= start.saturating_add(12) {
                sig_range = Some((start, end));
            }
            break;
        }
        cursor += cmdsize as usize;
    }

    let Some((sig_start, sig_end)) = sig_range else {
        return false;
    };
    if read_be_u32(bytes, sig_start) != Some(CSMAGIC_EMBEDDED_SIGNATURE) {
        return false;
    }
    let Some(blob_count) = read_be_u32(bytes, sig_start + 8) else {
        return false;
    };

    let mut cd_start = None;
    for i in 0..blob_count.min(32) as usize {
        let entry_off = sig_start + 12 + i * 8;
        if entry_off + 8 > sig_end {
            break;
        }
        if read_be_u32(bytes, entry_off) == Some(CSSLOT_CODEDIRECTORY)
            && let Some(rel) = read_be_u32(bytes, entry_off + 4)
        {
            let abs = sig_start.saturating_add(rel as usize);
            if abs + 44 <= sig_end {
                cd_start = Some(abs);
            }
            break;
        }
    }

    let Some(cd_off) = cd_start else {
        return false;
    };
    if read_be_u32(bytes, cd_off) != Some(CSMAGIC_CODEDIRECTORY) {
        return false;
    }
    let version = read_be_u32(bytes, cd_off + 8).unwrap_or(0);
    let Some(hash_offset) = read_be_u32(bytes, cd_off + 16) else {
        return false;
    };
    let Some(n_code_slots) = read_be_u32(bytes, cd_off + 28) else {
        return false;
    };
    let code_limit_32 = read_be_u32(bytes, cd_off + 32).unwrap_or(0) as u64;
    let hash_size = bytes[cd_off + 36] as usize;
    let hash_type = bytes[cd_off + 37];
    let page_shift = bytes[cd_off + 39];

    // Only rewrite SHA-256 CodeDirectories (`hash_type == 2`, `hash_size == 32`).
    if hash_type != 2 || hash_size != 32 || !(10..=20).contains(&page_shift) {
        return false;
    }
    let page_bytes = 1usize << page_shift;
    let code_limit = if code_limit_32 == 0 && version >= 0x0002_0300 && cd_off + 88 <= sig_end {
        read_be_u64(bytes, cd_off + 80).unwrap_or(sig_start as u64) as usize
    } else {
        code_limit_32 as usize
    }
    .min(sig_start);

    let slots_base = cd_off.saturating_add(hash_offset as usize);
    let slots_total = (n_code_slots as usize).saturating_mul(32);
    if slots_base.saturating_add(slots_total) > sig_end {
        return false;
    }

    let mut digests = Vec::with_capacity(slots_total);
    for slot in 0..n_code_slots as usize {
        let page_start = slot.saturating_mul(page_bytes);
        if page_start >= code_limit {
            digests.extend_from_slice(&[0u8; 32]);
            continue;
        }
        let page_end = page_start.saturating_add(page_bytes).min(code_limit);
        let digest = Sha256::digest(&bytes[page_start..page_end]);
        digests.extend_from_slice(&digest);
    }
    bytes[slots_base..slots_base + slots_total].copy_from_slice(&digests);
    true
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn updates_pe_checksum_and_exports_patched_bytes() {
        let mut pe = vec![0u8; 256];
        pe[0..2].copy_from_slice(b"MZ");
        pe[0x3c..0x40].copy_from_slice(&0x40u32.to_le_bytes());
        pe[0x40..0x44].copy_from_slice(b"PE\0\0");
        pe[0x40 + 24..0x40 + 26].copy_from_slice(&0x20bu16.to_le_bytes());
        pe[0xd0] = 0x74;

        let mut layer = PatchLayer::new();
        layer
            .record(&pe, 0xd0, Some(0x140001000), vec![0x90], "nop branch")
            .unwrap();
        let (patched, report) = build_patched_binary(&pe, &layer);
        assert!(report.pe_checksum_updated);
        assert!(!report.macho_signature_updated);
        assert_eq!(report.patches_applied, 1);
        assert_eq!(patched[0xd0], 0x90);
        assert_ne!(report.before_sha256, report.after_sha256);
    }

    #[test]
    fn refreshes_macho_adhoc_code_directory_hashes() {
        let sample = include_bytes!("../../../demo/signal-survey");
        let mut layer = PatchLayer::new();
        // Patch NOP at _main + 0 (file offset 1280 = 0x500 on page 0)
        layer
            .record(
                sample,
                0x500,
                Some(0x100000500),
                vec![0x1f, 0x20, 0x03, 0xd5],
                "nop main entry",
            )
            .unwrap();
        let (patched, report) = build_patched_binary(sample, &layer);
        assert!(report.macho_signature_updated);
        assert_eq!(&patched[0x500..0x504], &[0x1f, 0x20, 0x03, 0xd5]);
        assert!(report.bytes_changed > 4 && report.bytes_changed <= 36);
        let page0_digest = Sha256::digest(&patched[..0x1000]);
        assert!(
            patched.windows(32).any(|w| w == page0_digest.as_slice()),
            "expected updated page-0 SHA-256 hash inside patched Mach-O CodeDirectory"
        );
    }
}
