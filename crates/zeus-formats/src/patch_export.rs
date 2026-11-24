//! Patched binary export with Windows PE CheckSum recalculation and SHA-256 verification.

use serde::{Deserialize, Serialize};
use std::path::Path;
use zeus_core::{patch::PatchLayer, sha256_hex};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PatchExportReport {
    pub patches_applied: usize,
    pub bytes_changed: usize,
    pub before_sha256: String,
    pub after_sha256: String,
    pub pe_checksum_updated: bool,
}

/// Apply `patches` onto `original`, update format checksums (PE Optional Header CheckSum),
/// and return the patched bytes + structured report.
pub fn build_patched_binary(original: &[u8], patches: &PatchLayer) -> (Vec<u8>, PatchExportReport) {
    let mut output = patches.apply_to(original);
    let pe_checksum_updated = update_pe_checksum(&mut output);
    let bytes_changed = original
        .iter()
        .zip(output.iter())
        .filter(|(a, b)| a != b)
        .count();
    let report = PatchExportReport {
        patches_applied: patches.active_count(),
        bytes_changed,
        before_sha256: sha256_hex(original),
        after_sha256: sha256_hex(&output),
        pe_checksum_updated,
    };
    (output, report)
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
        assert_eq!(report.patches_applied, 1);
        assert_eq!(patched[0xd0], 0x90);
        assert_ne!(report.before_sha256, report.after_sha256);
    }
}
