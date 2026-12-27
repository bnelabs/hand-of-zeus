#![forbid(unsafe_code)]

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use zeus_core::sha256_hex;

const COW_MAGIC: u32 = 0x436F_7743; // "CowC"
const MAX_VAB_OPS: usize = 2_000_000;

pub const COW_OP_COPY: u8 = 1;
pub const COW_OP_REPLACE: u8 = 2;
pub const COW_OP_ZERO: u8 = 3;
pub const COW_OP_LABEL: u8 = 4;
pub const COW_OP_CLUSTER: u8 = 5;
pub const COW_OP_XOR: u8 = 6;
pub const COW_OP_SEQUENCE: u8 = 7;

pub const COW_COMP_NONE: u8 = 0;
pub const COW_COMP_GZ: u8 = 1;
pub const COW_COMP_BROTLI: u8 = 2;
pub const COW_COMP_LZ4: u8 = 3;
pub const COW_COMP_ZSTD: u8 = 4;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CowHeaderInfo {
    pub major_version: u16,
    pub minor_version: u16,
    pub header_size: u16,
    pub footer_size: u16,
    pub op_size: u16,
    pub block_size: u32,
    pub num_ops: u64,
    pub cluster_ops: u32,
    pub num_merge_ops: u64,
    pub compression_algorithm: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CowOpRecord {
    pub op_index: usize,
    pub op_type: u8,
    pub op_name: String,
    pub compression: u8,
    pub compression_name: String,
    pub data_length: u16,
    pub new_block: u64,
    pub source: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VabModifiedByteRange {
    pub start: usize,
    pub end: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VabFileDelta {
    pub path: String,
    pub status: String,
    pub base_sha256: Option<String>,
    pub new_sha256: Option<String>,
    pub base_size: Option<usize>,
    pub new_size: Option<usize>,
    pub selinux_before: Option<String>,
    pub selinux_after: Option<String>,
    pub is_elf: bool,
    pub changed_ranges: Vec<VabModifiedByteRange>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VabDeltaAuditReport {
    pub header: CowHeaderInfo,
    pub total_ops: usize,
    pub copy_ops: usize,
    pub replace_ops: usize,
    pub zero_ops: usize,
    pub xor_ops: usize,
    pub modified_blocks: Vec<u64>,
    pub base_sha256: String,
    pub reconstructed_sha256: String,
    pub filesystem_kind: Option<String>,
    pub file_deltas: Vec<VabFileDelta>,
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes(b.get(off..off + 2)?.try_into().ok()?))
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn le64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_le_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

fn op_type_name(op_type: u8) -> &'static str {
    match op_type {
        COW_OP_COPY => "copy",
        COW_OP_REPLACE => "replace",
        COW_OP_ZERO => "zero",
        COW_OP_LABEL => "label",
        COW_OP_CLUSTER => "cluster",
        COW_OP_XOR => "xor",
        COW_OP_SEQUENCE => "sequence",
        _ => "unknown",
    }
}

fn comp_name(comp: u8) -> &'static str {
    match comp {
        COW_COMP_NONE => "none",
        COW_COMP_GZ => "gz",
        COW_COMP_BROTLI => "brotli",
        COW_COMP_LZ4 => "lz4",
        COW_COMP_ZSTD => "zstd",
        _ => "unknown",
    }
}

fn decompress_cow_block(comp: u8, src: &[u8], block_size: usize) -> Result<Vec<u8>, String> {
    match comp {
        COW_COMP_NONE => {
            if src.len() > block_size {
                return Err("VAB COW uncompressed payload exceeds block_size.".into());
            }
            let mut out = src.to_vec();
            out.resize(block_size, 0);
            Ok(out)
        }
        COW_COMP_LZ4 => lz4_flex::block::decompress(src, block_size)
            .map_err(|e| format!("VAB COW LZ4 block decompression failed: {e}")),
        COW_COMP_GZ => {
            let mut dec = ZlibDecoder::new(src);
            let mut out = Vec::with_capacity(block_size);
            dec.by_ref()
                .take(block_size as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("VAB COW gzip decompression failed: {e}"))?;
            if out.len() > block_size {
                return Err("VAB COW gzip block exceeds block_size.".into());
            }
            out.resize(block_size, 0);
            Ok(out)
        }
        COW_COMP_ZSTD => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(std::io::Cursor::new(src))
                .map_err(|e| format!("VAB COW zstd header error: {e}"))?;
            let mut out = Vec::with_capacity(block_size);
            dec.by_ref()
                .take(block_size as u64 + 1)
                .read_to_end(&mut out)
                .map_err(|e| format!("VAB COW zstd decompression failed: {e}"))?;
            if out.len() > block_size {
                return Err("VAB COW zstd block exceeds block_size.".into());
            }
            out.resize(block_size, 0);
            Ok(out)
        }
        other => Err(format!("Unsupported VAB COW compression id {other}.")),
    }
}

/// Parse an Android Virtual A/B (`snapuserd`) COW v2 or v3 snapshot file.
pub fn parse_vab_cow(cow_bytes: &[u8]) -> Result<(CowHeaderInfo, Vec<CowOpRecord>), String> {
    if cow_bytes.len() < 36 {
        return Err("File too small for Android VAB COW header.".into());
    }
    if le32(cow_bytes, 0) != Some(COW_MAGIC) {
        return Err("Not an Android VAB COW snapshot (missing 0x436f7743 magic).".into());
    }
    let major_version = le16(cow_bytes, 4).unwrap_or(0);
    let minor_version = le16(cow_bytes, 6).unwrap_or(0);
    if !matches!(major_version, 2 | 3) {
        return Err(format!(
            "Unsupported VAB COW major version {major_version}."
        ));
    }
    let header_size = le16(cow_bytes, 8).unwrap_or(0);
    let footer_size = le16(cow_bytes, 10).unwrap_or(0);
    let op_size = le16(cow_bytes, 12).unwrap_or(0);
    let block_size = le32(cow_bytes, 16).unwrap_or(0);
    if !block_size.is_power_of_two() || !(512..=65536).contains(&block_size) {
        return Err(format!("Invalid VAB COW block_size {block_size}."));
    }
    if usize::from(header_size) < 32 || usize::from(header_size) > cow_bytes.len() {
        return Err("Invalid VAB COW header_size.".into());
    }
    if !matches!(op_size, 16 | 20) {
        return Err(format!("Unsupported VAB COW op_size {op_size}."));
    }

    let num_merge_ops = le64(cow_bytes, 20).unwrap_or(0);
    let cluster_ops = le32(cow_bytes, 28).unwrap_or(0);
    let compression_id = le32(cow_bytes, 32).unwrap_or(0);
    let declared_num_ops = if header_size >= 48 {
        le64(cow_bytes, 40).unwrap_or(0)
    } else if footer_size >= 8 && cow_bytes.len() >= usize::from(footer_size) {
        let f_off = cow_bytes.len() - usize::from(footer_size);
        le64(cow_bytes, f_off).unwrap_or(0)
    } else {
        0
    };

    let op_stride = usize::from(op_size);
    let mut ops_start = usize::from(header_size);
    // In v3 (`CowHeaderV3`), optional op count may live at offset 40 and ops immediately after header_size;
    // when declared_num_ops is present, bound strictly to it.
    let footer_limit = cow_bytes.len().saturating_sub(usize::from(footer_size));
    let max_possible = (footer_limit.saturating_sub(ops_start)) / op_stride;
    let count = if declared_num_ops > 0 {
        usize::try_from(declared_num_ops)
            .unwrap_or(MAX_VAB_OPS)
            .min(max_possible)
            .min(MAX_VAB_OPS)
    } else {
        max_possible.min(MAX_VAB_OPS)
    };

    let mut ops = Vec::new();
    for idx in 0..count {
        let off = ops_start + idx * op_stride;
        let rec = &cow_bytes[off..off + op_stride];
        let op_type = rec[0];
        if !(COW_OP_COPY..=COW_OP_SEQUENCE).contains(&op_type) {
            break;
        }
        let compression = rec[1];
        let data_length = le16(rec, 2).unwrap_or(0);
        let (new_block, source) = if op_stride == 20 {
            (le64(rec, 4).unwrap_or(0), le64(rec, 12).unwrap_or(0))
        } else {
            (
                u64::from(le32(rec, 4).unwrap_or(0)),
                le64(rec, 8).unwrap_or(0),
            )
        };
        ops.push(CowOpRecord {
            op_index: idx,
            op_type,
            op_name: op_type_name(op_type).to_owned(),
            compression,
            compression_name: comp_name(compression).to_owned(),
            data_length,
            new_block,
            source,
        });
    }
    let _ = &mut ops_start;

    let info = CowHeaderInfo {
        major_version,
        minor_version,
        header_size,
        footer_size,
        op_size,
        block_size,
        num_ops: ops.len() as u64,
        cluster_ops,
        num_merge_ops,
        compression_algorithm: (compression_id != 0)
            .then(|| comp_name(compression_id as u8).to_owned()),
    };
    Ok((info, ops))
}

fn diff_byte_ranges(old: &[u8], new: &[u8]) -> Vec<VabModifiedByteRange> {
    let min_len = old.len().min(new.len());
    let mut ranges = Vec::new();
    let mut i = 0usize;
    while i < min_len {
        if old[i] != new[i] {
            let start = i;
            while i < min_len && old[i] != new[i] {
                i += 1;
            }
            ranges.push(VabModifiedByteRange { start, end: i });
        } else {
            i += 1;
        }
    }
    if new.len() > min_len {
        ranges.push(VabModifiedByteRange {
            start: min_len,
            end: new.len(),
        });
    }
    ranges
}

/// Apply a Virtual A/B (`VAB`) COW snapshot onto `base_bytes`, reconstructing the post-OTA
/// partition image and emitting a block + filesystem delta audit report.
pub fn reconstruct_vab_partition(
    base_bytes: &[u8],
    cow_bytes: &[u8],
    max_bytes: usize,
) -> Result<(Vec<u8>, VabDeltaAuditReport), String> {
    if base_bytes.len() > max_bytes {
        return Err("Base partition exceeds VAB reconstruction safety budget.".into());
    }
    let (header, ops) = parse_vab_cow(cow_bytes)?;
    let block_size = header.block_size as usize;

    let mut max_target_len = base_bytes.len();
    for op in &ops {
        if matches!(
            op.op_type,
            COW_OP_COPY | COW_OP_REPLACE | COW_OP_ZERO | COW_OP_XOR
        ) {
            let blk_end = usize::try_from(op.new_block)
                .ok()
                .and_then(|b| b.checked_add(1))
                .and_then(|b| b.checked_mul(block_size))
                .ok_or("VAB COW new_block offset overflow.")?;
            max_target_len = max_target_len.max(blk_end);
        }
    }
    if max_target_len > max_bytes {
        return Err("Reconstructed VAB partition exceeds safety budget.".into());
    }

    let mut out = base_bytes.to_vec();
    if out.len() < max_target_len {
        out.resize(max_target_len, 0);
    }

    let mut copy_ops = 0usize;
    let mut replace_ops = 0usize;
    let mut zero_ops = 0usize;
    let mut xor_ops = 0usize;
    let mut modified_blocks = BTreeSet::new();

    for op in &ops {
        let dst_start = (op.new_block as usize) * block_size;
        let dst_end = dst_start + block_size;
        match op.op_type {
            COW_OP_COPY => {
                copy_ops += 1;
                let src_start = usize::try_from(op.source)
                    .ok()
                    .and_then(|b| b.checked_mul(block_size))
                    .ok_or("VAB COW Copy source block overflow.")?;
                let src_end = src_start + block_size;
                if src_end <= base_bytes.len() {
                    let changed = out[dst_start..dst_end] != base_bytes[src_start..src_end];
                    out[dst_start..dst_end].copy_from_slice(&base_bytes[src_start..src_end]);
                    if changed {
                        modified_blocks.insert(op.new_block);
                    }
                }
            }
            COW_OP_REPLACE => {
                replace_ops += 1;
                let data_off = usize::try_from(op.source)
                    .map_err(|_| "VAB COW Replace source offset overflow.".to_string())?;
                let data_len = usize::from(op.data_length);
                let payload = cow_bytes
                    .get(data_off..data_off + data_len)
                    .ok_or("VAB COW Replace payload out of bounds.")?;
                let decompressed = decompress_cow_block(op.compression, payload, block_size)?;
                if out[dst_start..dst_end] != decompressed[..] {
                    modified_blocks.insert(op.new_block);
                }
                out[dst_start..dst_end].copy_from_slice(&decompressed);
            }
            COW_OP_ZERO => {
                zero_ops += 1;
                if out[dst_start..dst_end].iter().any(|&b| b != 0) {
                    modified_blocks.insert(op.new_block);
                }
                out[dst_start..dst_end].fill(0);
            }
            COW_OP_XOR => {
                xor_ops += 1;
                let src_block = op.source >> 16;
                let data_off = (op.source & 0xFFFF_FFFF) as usize;
                let src_start = usize::try_from(src_block)
                    .ok()
                    .and_then(|b| b.checked_mul(block_size))
                    .unwrap_or(dst_start);
                let data_len = usize::from(op.data_length);
                let payload = cow_bytes
                    .get(data_off..data_off + data_len)
                    .ok_or("VAB COW Xor payload out of bounds.")?;
                let xor_mask = decompress_cow_block(op.compression, payload, block_size)?;
                for i in 0..block_size {
                    let base_b = base_bytes.get(src_start + i).copied().unwrap_or(0);
                    out[dst_start + i] = base_b ^ xor_mask[i];
                }
                modified_blocks.insert(op.new_block);
            }
            _ => {}
        }
    }

    // Filesystem-level delta audit (EROFS -> SquashFS -> EXT)
    let mut filesystem_kind = None;
    let mut file_deltas = Vec::new();
    if let (Ok(base_erofs), Ok(new_erofs)) = (
        crate::erofs::parse_erofs(base_bytes, 2048, max_bytes),
        crate::erofs::parse_erofs(&out, 2048, max_bytes),
    ) {
        filesystem_kind = Some("EROFS".into());
        let base_map: BTreeMap<String, _> = base_erofs
            .entries
            .into_iter()
            .filter(|e| !e.is_dir)
            .map(|e| (e.path.clone(), e))
            .collect();
        let new_map: BTreeMap<String, _> = new_erofs
            .entries
            .into_iter()
            .filter(|e| !e.is_dir)
            .map(|e| (e.path.clone(), e))
            .collect();
        for (path, new_e) in &new_map {
            if let Some(old_e) = base_map.get(path) {
                if old_e.sha256 != new_e.sha256 || old_e.selinux_context != new_e.selinux_context {
                    file_deltas.push(VabFileDelta {
                        path: path.clone(),
                        status: "modified".into(),
                        base_sha256: Some(old_e.sha256.clone()),
                        new_sha256: Some(new_e.sha256.clone()),
                        base_size: Some(old_e.size),
                        new_size: Some(new_e.size),
                        selinux_before: old_e.selinux_context.clone(),
                        selinux_after: new_e.selinux_context.clone(),
                        is_elf: new_e.data.starts_with(b"\x7fELF"),
                        changed_ranges: diff_byte_ranges(&old_e.data, &new_e.data),
                    });
                }
            } else {
                file_deltas.push(VabFileDelta {
                    path: path.clone(),
                    status: "added".into(),
                    base_sha256: None,
                    new_sha256: Some(new_e.sha256.clone()),
                    base_size: None,
                    new_size: Some(new_e.size),
                    selinux_before: None,
                    selinux_after: new_e.selinux_context.clone(),
                    is_elf: new_e.data.starts_with(b"\x7fELF"),
                    changed_ranges: vec![VabModifiedByteRange {
                        start: 0,
                        end: new_e.data.len(),
                    }],
                });
            }
        }
        for (path, old_e) in &base_map {
            if !new_map.contains_key(path) {
                file_deltas.push(VabFileDelta {
                    path: path.clone(),
                    status: "removed".into(),
                    base_sha256: Some(old_e.sha256.clone()),
                    new_sha256: None,
                    base_size: Some(old_e.size),
                    new_size: None,
                    selinux_before: old_e.selinux_context.clone(),
                    selinux_after: None,
                    is_elf: old_e.data.starts_with(b"\x7fELF"),
                    changed_ranges: Vec::new(),
                });
            }
        }
    }

    let report = VabDeltaAuditReport {
        header,
        total_ops: ops.len(),
        copy_ops,
        replace_ops,
        zero_ops,
        xor_ops,
        modified_blocks: modified_blocks.into_iter().collect(),
        base_sha256: sha256_hex(base_bytes),
        reconstructed_sha256: sha256_hex(&out),
        filesystem_kind,
        file_deltas,
    };
    Ok((out, report))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reconstructs_vab_cow_v3_lz4_over_erofs_and_reports_exact_file_deltas() {
        // Construct a minimal EROFS image (block_size = 4096) with two uncompressed FLAT_PLAIN files:
        // `bin/vhal` (block 2 = 0x2000) and `bin/decoy` (block 3 = 0x3000)
        let bs = 4096usize;
        let mut base = vec![0u8; bs * 5];
        let sb = 1024usize;
        base[sb..sb + 4].copy_from_slice(&0xE0F5_E1E2_u32.to_le_bytes());
        base[sb + 12] = 12;
        base[sb + 36..sb + 40].copy_from_slice(&5u32.to_le_bytes());
        base[sb + 40..sb + 44].copy_from_slice(&1u32.to_le_bytes()); // meta=block 1 (0x1000)

        let meta = 0x1000usize;
        // nid 0: root dir at block 4 (0x4000)
        let dir_blk = 0x4000usize;
        let mut name_cur = 24usize;
        for (i, &(nid, nm)) in [(2u64, b"vhal".as_slice()), (4u64, b"decoy".as_slice())]
            .iter()
            .enumerate()
        {
            let d = dir_blk + i * 12;
            base[d..d + 8].copy_from_slice(&nid.to_le_bytes());
            base[d + 8..d + 10].copy_from_slice(&(name_cur as u16).to_le_bytes());
            base[d + 10] = 2;
            base[dir_blk + name_cur..dir_blk + name_cur + nm.len()].copy_from_slice(nm);
            name_cur += nm.len();
        }
        base[meta + 4..meta + 6].copy_from_slice(&0o040755u16.to_le_bytes());
        base[meta + 8..meta + 12].copy_from_slice(&(name_cur as u32).to_le_bytes());
        base[meta + 16..meta + 20].copy_from_slice(&4u32.to_le_bytes());

        // nid 2: vhal at block 2 (256 bytes)
        let mut vhal_base = vec![0x11u8; 256];
        vhal_base[0..4].copy_from_slice(b"\x7fELF");
        base[0x2000..0x2000 + 256].copy_from_slice(&vhal_base);
        let n2 = meta + 2 * 32;
        base[n2 + 4..n2 + 6].copy_from_slice(&0o100755u16.to_le_bytes());
        base[n2 + 8..n2 + 12].copy_from_slice(&256u32.to_le_bytes());
        base[n2 + 16..n2 + 20].copy_from_slice(&2u32.to_le_bytes());

        // nid 4: decoy at block 3 (128 bytes)
        let decoy_base = vec![0x22u8; 128];
        base[0x3000..0x3000 + 128].copy_from_slice(&decoy_base);
        let n4 = meta + 4 * 32;
        base[n4 + 4..n4 + 6].copy_from_slice(&0o100755u16.to_le_bytes());
        base[n4 + 8..n4 + 12].copy_from_slice(&128u32.to_le_bytes());
        base[n4 + 16..n4 + 20].copy_from_slice(&3u32.to_le_bytes());

        // Build patched block 2 where bytes 0x40..0x48 of `vhal` are replaced
        let mut blk2_new = base[0x2000..0x3000].to_vec();
        blk2_new[0x40..0x48].copy_from_slice(&[0xAA, 0xBB, 0xCC, 0xDD, 0x1F, 0x20, 0x03, 0xD5]);
        let comp_blk2 = lz4_flex::block::compress(&blk2_new);

        // Build COW v3 image: header (48B) + 2 ops (16B each: Replace block 2 with LZ4, Copy block 3->3) + payload
        let hdr_sz = 48usize;
        let ops_sz = 2 * 16;
        let data_off = hdr_sz + ops_sz;
        let mut cow = vec![0u8; data_off + comp_blk2.len()];
        cow[0..4].copy_from_slice(&COW_MAGIC.to_le_bytes());
        cow[4..6].copy_from_slice(&3u16.to_le_bytes()); // major v3
        cow[6..8].copy_from_slice(&0u16.to_le_bytes());
        cow[8..10].copy_from_slice(&(hdr_sz as u16).to_le_bytes());
        cow[10..12].copy_from_slice(&0u16.to_le_bytes());
        cow[12..14].copy_from_slice(&16u16.to_le_bytes()); // CowOperationV3 = 16B
        cow[16..20].copy_from_slice(&(bs as u32).to_le_bytes());
        cow[32..36].copy_from_slice(&u32::from(COW_COMP_LZ4).to_le_bytes());
        cow[40..48].copy_from_slice(&2u64.to_le_bytes()); // num_ops = 2

        // Op 0: Replace block 2 with LZ4 compressed blk2_new
        cow[hdr_sz] = COW_OP_REPLACE;
        cow[hdr_sz + 1] = COW_COMP_LZ4;
        cow[hdr_sz + 2..hdr_sz + 4].copy_from_slice(&(comp_blk2.len() as u16).to_le_bytes());
        cow[hdr_sz + 4..hdr_sz + 8].copy_from_slice(&2u32.to_le_bytes());
        cow[hdr_sz + 8..hdr_sz + 16].copy_from_slice(&(data_off as u64).to_le_bytes());

        // Op 1: Copy block 3 -> block 3 (no change)
        cow[hdr_sz + 16] = COW_OP_COPY;
        cow[hdr_sz + 16 + 4..hdr_sz + 16 + 8].copy_from_slice(&3u32.to_le_bytes());
        cow[hdr_sz + 16 + 8..hdr_sz + 16 + 16].copy_from_slice(&3u64.to_le_bytes());

        cow[data_off..].copy_from_slice(&comp_blk2);

        let (reconstructed, report) =
            reconstruct_vab_partition(&base, &cow, 16 * 1024 * 1024).unwrap();
        assert_eq!(report.header.major_version, 3);
        assert_eq!(report.replace_ops, 1);
        assert_eq!(report.copy_ops, 1);
        assert_eq!(report.modified_blocks, vec![2]);
        assert_eq!(report.filesystem_kind.as_deref(), Some("EROFS"));
        assert_eq!(report.file_deltas.len(), 1);
        assert_eq!(report.file_deltas[0].path, "vhal");
        assert!(report.file_deltas[0].is_elf);
        assert_eq!(
            report.file_deltas[0].changed_ranges,
            vec![VabModifiedByteRange {
                start: 0x40,
                end: 0x48
            }]
        );
        assert_eq!(&reconstructed[0x2040..0x2048], &blk2_new[0x40..0x48]);
    }
}
