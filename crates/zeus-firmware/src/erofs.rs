#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::sha256_hex;

const EROFS_SUPER_OFFSET: usize = 1024;
const EROFS_SUPER_MAGIC: u32 = 0xE0F5_E1E2;
const EROFS_ISLOT_BITS: usize = 5; // 32 bytes per slot

const EROFS_INODE_FLAT_PLAIN: u16 = 0;
const EROFS_INODE_FLAT_COMPRESSION_LEGACY: u16 = 1;
const EROFS_INODE_FLAT_INLINE: u16 = 2;
const EROFS_INODE_FLAT_COMPRESSION: u16 = 3;
const EROFS_INODE_CHUNK_BASED: u16 = 4;

const S_IFMT: u16 = 0o170000;
const S_IFDIR: u16 = 0o040000;
const S_IFREG: u16 = 0o100000;
const S_IFLNK: u16 = 0o120000;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ErofsSuperblock {
    pub block_size: u32,
    pub root_nid: u16,
    pub inos: u64,
    pub blocks: u32,
    pub meta_blkaddr: u32,
    pub xattr_blkaddr: u32,
    pub volume_name: String,
    pub feature_compat: u32,
    pub feature_incompat: u32,
    pub available_compr_algs: u16,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ErofsEntry {
    pub path: String,
    pub nid: u64,
    pub mode: u16,
    pub uid: u32,
    pub gid: u32,
    pub is_dir: bool,
    pub symlink: Option<String>,
    pub datalayout: String,
    pub size: usize,
    pub sha256: String,
    pub xattrs: BTreeMap<String, String>,
    pub selinux_context: Option<String>,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ErofsReport {
    pub superblock: ErofsSuperblock,
    pub entries: Vec<ErofsEntry>,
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

fn xattr_prefix(idx: u8) -> &'static str {
    match idx {
        1 => "user.",
        2 => "system.posix_acl_access",
        3 => "system.posix_acl_default",
        4 => "trusted.",
        5 => "lustre.",
        6 => "security.",
        _ => "",
    }
}

fn datalayout_name(layout: u16) -> &'static str {
    match layout {
        EROFS_INODE_FLAT_PLAIN => "flat_plain",
        EROFS_INODE_FLAT_COMPRESSION_LEGACY => "flat_compression_legacy",
        EROFS_INODE_FLAT_INLINE => "flat_inline",
        EROFS_INODE_FLAT_COMPRESSION => "flat_compression",
        EROFS_INODE_CHUNK_BASED => "chunk_based",
        _ => "unknown",
    }
}

struct ErofsInode {
    datalayout: u16,
    xattr_icount: u16,
    mode: u16,
    size: usize,
    i_u: u32,
    uid: u32,
    gid: u32,
    inline_off: usize,
    xattr_off: usize,
    xattr_size: usize,
}

fn parse_inode(bytes: &[u8], meta_base: usize, nid: u64) -> Result<ErofsInode, String> {
    let off = meta_base
        .checked_add(usize::try_from(nid).map_err(|_| "EROFS nid overflow.")? << EROFS_ISLOT_BITS)
        .ok_or("EROFS inode offset overflow.")?;
    let i_format = le16(bytes, off).ok_or("Truncated EROFS inode.")?;
    let version = i_format & 1;
    let datalayout = (i_format >> 1) & 0x07;
    let xattr_icount = le16(bytes, off + 2).ok_or("Truncated EROFS inode.")?;
    let mode = le16(bytes, off + 4).ok_or("Truncated EROFS inode.")?;
    let inode_size = if version == 0 { 32 } else { 64 };
    if off + inode_size > bytes.len() {
        return Err("Truncated EROFS inode body.".into());
    }
    let (size, i_u, uid, gid) = if version == 0 {
        (
            le32(bytes, off + 8).unwrap_or(0) as usize,
            le32(bytes, off + 16).unwrap_or(0),
            u32::from(le16(bytes, off + 24).unwrap_or(0)),
            u32::from(le16(bytes, off + 26).unwrap_or(0)),
        )
    } else {
        (
            usize::try_from(le64(bytes, off + 8).unwrap_or(0)).unwrap_or(usize::MAX),
            le32(bytes, off + 16).unwrap_or(0),
            le32(bytes, off + 24).unwrap_or(0),
            le32(bytes, off + 28).unwrap_or(0),
        )
    };
    let xattr_off = off + inode_size;
    let xattr_size = if xattr_icount == 0 {
        0
    } else {
        usize::from(xattr_icount - 1) * 4 + 12
    };
    let inline_off = xattr_off.saturating_add(xattr_size);
    Ok(ErofsInode {
        datalayout,
        xattr_icount,
        mode,
        size,
        i_u,
        uid,
        gid,
        inline_off,
        xattr_off,
        xattr_size,
    })
}

fn parse_xattr_entry(slice: &[u8], out: &mut BTreeMap<String, String>) -> Option<usize> {
    if slice.len() < 4 {
        return None;
    }
    let name_len = usize::from(slice[0]);
    let name_idx = slice[1];
    let val_len = usize::from(le16(slice, 2)?);
    let total = 4usize.checked_add(name_len)?.checked_add(val_len)?;
    if total > slice.len() {
        return None;
    }
    let name_bytes = &slice[4..4 + name_len];
    let val_bytes = &slice[4 + name_len..4 + name_len + val_len];
    let full_name = format!(
        "{}{}",
        xattr_prefix(name_idx),
        String::from_utf8_lossy(name_bytes)
    );
    let val_trimmed = val_bytes.strip_suffix(&[0]).unwrap_or(val_bytes);
    let val_str = String::from_utf8_lossy(val_trimmed).into_owned();
    out.insert(full_name, val_str);
    Some((total + 3) & !3)
}

fn parse_inode_xattrs(
    bytes: &[u8],
    inode: &ErofsInode,
    xattr_base: usize,
) -> (BTreeMap<String, String>, Option<String>) {
    let mut xattrs = BTreeMap::new();
    if inode.xattr_icount == 0 || inode.xattr_off + inode.xattr_size > bytes.len() {
        return (xattrs, None);
    }
    let ibody = &bytes[inode.xattr_off..inode.xattr_off + inode.xattr_size];
    if ibody.len() < 12 {
        return (xattrs, None);
    }
    let shared_count = usize::from(ibody[4]);
    let mut pos = 12usize;
    for _ in 0..shared_count {
        let Some(shared_id) = le32(ibody, pos) else {
            break;
        };
        pos += 4;
        if let Some(shared_off) =
            xattr_base.checked_add(usize::try_from(shared_id).unwrap_or(0) * 4)
            && shared_off < bytes.len()
        {
            let _ = parse_xattr_entry(&bytes[shared_off..], &mut xattrs);
        }
    }
    while pos + 4 <= ibody.len() {
        let Some(step) = parse_xattr_entry(&ibody[pos..], &mut xattrs) else {
            break;
        };
        if step == 0 {
            break;
        }
        pos += step;
    }
    let selinux = xattrs.get("security.selinux").cloned();
    (xattrs, selinux)
}

fn read_compressed_erofs(
    bytes: &[u8],
    inode: &ErofsInode,
    block_size: usize,
    blkszbits: u8,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let want = inode.size.min(cap);
    if want == 0 {
        return Ok(Vec::new());
    }
    let map_off = (inode.inline_off + 7) & !7;
    if map_off + 8 > bytes.len() {
        return Err("Truncated z_erofs_map_header.".into());
    }
    let h_advise = le16(bytes, map_off).unwrap_or(0);
    let h_alg = bytes[map_off + 2] & 0x0F;
    let h_clusterbits = bytes[map_off + 3] & 0x0F;
    let lclusterbits = usize::from(blkszbits) + usize::from(h_clusterbits);
    let lclustersize = 1usize << lclusterbits;
    let total_lclusters = want.div_ceil(lclustersize);
    let idx_off = map_off + 8;

    #[derive(Clone, Copy)]
    struct LclusterIdx {
        kind: u8, // 0 = PLAIN, 1 = HEAD, 2 = NONHEAD
        clusterofs: usize,
        u: u32,
    }

    let compacted = h_advise & 0x01 != 0;
    let mut lclusters = Vec::with_capacity(total_lclusters);
    if !compacted {
        for i in 0..total_lclusters {
            let entry_off = idx_off + i * 8;
            let advise = le16(bytes, entry_off).ok_or("Truncated z_erofs lcluster index.")?;
            let clusterofs =
                usize::from(le16(bytes, entry_off + 2).ok_or("Truncated z_erofs lcluster.")?);
            let u = le32(bytes, entry_off + 4).ok_or("Truncated z_erofs lcluster.")?;
            lclusters.push(LclusterIdx {
                kind: (advise & 0x03) as u8,
                clusterofs,
                u,
            });
        }
    } else {
        // Basic 4B compacted lcluster fallback (pack of 4B entries when compacted_2b is not used)
        for i in 0..total_lclusters {
            let entry_off = idx_off + i * 4;
            let lo = le16(bytes, entry_off).ok_or("Truncated compacted z_erofs index.")?;
            let hi = le16(bytes, entry_off + 2).unwrap_or(0);
            lclusters.push(LclusterIdx {
                kind: (lo & 0x03) as u8,
                clusterofs: usize::from((lo >> 2) & 0x3FFF),
                u: u32::from(hi),
            });
        }
    }

    let mut out = vec![0u8; want];
    let mut i = 0usize;
    while i < lclusters.len() {
        let lc = lclusters[i];
        if lc.kind == 2 {
            i += 1;
            continue;
        }
        let logical_start = i * lclustersize + lc.clusterofs;
        if logical_start >= want {
            break;
        }
        // Find next HEAD/PLAIN cluster to compute uncompressed span of this pcluster
        let mut next_i = i + 1;
        let mut pcluster_blks = 1usize;
        while next_i < lclusters.len() && lclusters[next_i].kind == 2 {
            // NONHEAD may encode compressedblks if big-pcluster bit (0x08/0x10) is set
            if (h_advise & 0x18) != 0 && lclusters[next_i].u > 0 && lclusters[next_i].u < 1024 {
                pcluster_blks = pcluster_blks.max(lclusters[next_i].u as usize);
            }
            next_i += 1;
        }
        let logical_end = if next_i < lclusters.len() {
            (next_i * lclustersize + lclusters[next_i].clusterofs).min(want)
        } else {
            want
        };
        let span = logical_end.saturating_sub(logical_start);
        if span == 0 {
            i = next_i;
            continue;
        }
        let p_off = usize::try_from(lc.u)
            .map_err(|_| "EROFS pcluster block overflow.".to_string())?
            .checked_mul(block_size)
            .ok_or("EROFS pcluster byte offset overflow.")?;
        let p_len = pcluster_blks * block_size;
        let raw_pcluster = bytes
            .get(p_off..p_off + p_len)
            .ok_or("EROFS pcluster out of image bounds.")?;

        if lc.kind == 0 {
            // PLAIN uncompressed pcluster
            let copy_len = span.min(raw_pcluster.len());
            out[logical_start..logical_start + copy_len].copy_from_slice(&raw_pcluster[..copy_len]);
        } else {
            // HEAD compressed pcluster
            if h_alg != 0 {
                return Err(format!(
                    "Unsupported EROFS compression algorithm id {h_alg}."
                ));
            }
            // EROFS pads the front of compressed pclusters with zero bytes; strip leading 0x00.
            let first_nonzero = raw_pcluster
                .iter()
                .position(|&b| b != 0)
                .unwrap_or(raw_pcluster.len());
            let trimmed = &raw_pcluster[first_nonzero..];
            let decompressed = lz4_flex::block::decompress(trimmed, span)
                .or_else(|_| lz4_flex::block::decompress(raw_pcluster, span))
                .map_err(|e| format!("EROFS LZ4 pcluster decompression failed: {e}"))?;
            let copy_len = span.min(decompressed.len());
            out[logical_start..logical_start + copy_len].copy_from_slice(&decompressed[..copy_len]);
        }
        i = next_i;
    }

    Ok(out)
}

fn read_inode_data(
    bytes: &[u8],
    inode: &ErofsInode,
    block_size: usize,
    blkszbits: u8,
    cap: usize,
) -> Result<Vec<u8>, String> {
    let want = inode.size.min(cap);
    if want == 0 {
        return Ok(Vec::new());
    }
    match inode.datalayout {
        EROFS_INODE_FLAT_PLAIN => {
            let start = usize::try_from(inode.i_u)
                .ok()
                .and_then(|b| b.checked_mul(block_size))
                .ok_or("EROFS flat_plain block overflow.")?;
            let end = start
                .checked_add(want)
                .filter(|&e| e <= bytes.len())
                .ok_or("EROFS flat_plain extent exceeds image.")?;
            Ok(bytes[start..end].to_vec())
        }
        EROFS_INODE_FLAT_INLINE => {
            let full_bytes = (want / block_size) * block_size;
            let tail_bytes = want % block_size;
            let mut out = Vec::with_capacity(want);
            if full_bytes > 0 {
                let start = usize::try_from(inode.i_u)
                    .ok()
                    .and_then(|b| b.checked_mul(block_size))
                    .ok_or("EROFS flat_inline block overflow.")?;
                let end = start
                    .checked_add(full_bytes)
                    .filter(|&e| e <= bytes.len())
                    .ok_or("EROFS flat_inline block extent exceeds image.")?;
                out.extend_from_slice(&bytes[start..end]);
            }
            if tail_bytes > 0 {
                let end = inode
                    .inline_off
                    .checked_add(tail_bytes)
                    .filter(|&e| e <= bytes.len())
                    .ok_or("EROFS flat_inline tail exceeds image.")?;
                out.extend_from_slice(&bytes[inode.inline_off..end]);
            }
            Ok(out)
        }
        EROFS_INODE_CHUNK_BASED => {
            let fmt = (inode.i_u & 0xFFFF) as u16;
            let chunkbits = usize::from(blkszbits) + usize::from(fmt & 0x1F);
            let chunk_size = 1usize << chunkbits;
            let indexed = fmt & 0x20 != 0;
            let entry_sz = if indexed { 8 } else { 4 };
            let tbl_off = (inode.inline_off + 3) & !3;
            let num_chunks = want.div_ceil(chunk_size);
            let mut out = Vec::with_capacity(want);
            for idx in 0..num_chunks {
                let row_off = tbl_off + idx * entry_sz;
                let blk = if indexed {
                    le32(bytes, row_off + 4).ok_or("Truncated EROFS chunk index.")?
                } else {
                    le32(bytes, row_off).ok_or("Truncated EROFS chunk address.")?
                };
                let take = (want - out.len()).min(chunk_size);
                if blk == u32::MAX {
                    out.resize(out.len() + take, 0);
                } else {
                    let start = usize::try_from(blk)
                        .ok()
                        .and_then(|b| b.checked_mul(block_size))
                        .ok_or("EROFS chunk block overflow.")?;
                    let end = start
                        .checked_add(take)
                        .filter(|&e| e <= bytes.len())
                        .ok_or("EROFS chunk data exceeds image.")?;
                    out.extend_from_slice(&bytes[start..end]);
                }
            }
            Ok(out)
        }
        EROFS_INODE_FLAT_COMPRESSION_LEGACY | EROFS_INODE_FLAT_COMPRESSION => {
            read_compressed_erofs(bytes, inode, block_size, blkszbits, cap)
        }
        other => Err(format!("Unsupported EROFS datalayout {other}.")),
    }
}

/// Parse an Android/Linux EROFS filesystem image in pure Rust (compact & extended inodes,
/// flat/inline/chunked/LZ4-compressed layouts, symlinks, and `security.selinux` xattrs).
pub fn parse_erofs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<ErofsReport, String> {
    if bytes.len() < EROFS_SUPER_OFFSET + 128 {
        return Err("Image too small for EROFS superblock.".into());
    }
    let sb = &bytes[EROFS_SUPER_OFFSET..];
    if le32(sb, 0) != Some(EROFS_SUPER_MAGIC) {
        return Err("Not an EROFS filesystem (missing 0xE0F5E1E2 magic).".into());
    }
    let feature_compat = le32(sb, 8).unwrap_or(0);
    let blkszbits = sb[12];
    if !(9..=16).contains(&blkszbits) {
        return Err(format!("Invalid EROFS blkszbits {blkszbits}."));
    }
    let block_size = 1usize << blkszbits;
    let root_nid = le16(sb, 14).unwrap_or(0);
    let inos = le64(sb, 16).unwrap_or(0);
    let blocks = le32(sb, 36).unwrap_or(0);
    let meta_blkaddr = le32(sb, 40).unwrap_or(0);
    let xattr_blkaddr = le32(sb, 44).unwrap_or(0);
    let vol_raw = &sb[64..80];
    let vol_end = vol_raw
        .iter()
        .position(|&b| b == 0)
        .unwrap_or(vol_raw.len());
    let volume_name = String::from_utf8_lossy(&vol_raw[..vol_end]).into_owned();
    let feature_incompat = le32(sb, 80).unwrap_or(0);
    let available_compr_algs = le16(sb, 84).unwrap_or(0);

    let meta_base = usize::try_from(meta_blkaddr)
        .ok()
        .and_then(|b| b.checked_mul(block_size))
        .ok_or("EROFS meta_blkaddr overflow.")?;
    let xattr_base = usize::try_from(xattr_blkaddr)
        .ok()
        .and_then(|b| b.checked_mul(block_size))
        .unwrap_or(0);

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = vec![(u64::from(root_nid), String::new())];
    let mut used = 0usize;

    while let Some((dir_nid, prefix)) = queue.pop() {
        if !visited.insert(dir_nid) || entries.len() >= max_files {
            continue;
        }
        let dir_inode = parse_inode(bytes, meta_base, dir_nid)?;
        if dir_inode.mode & S_IFMT != S_IFDIR {
            continue;
        }
        let dir_data = read_inode_data(bytes, &dir_inode, block_size, blkszbits, 8 * 1024 * 1024)?;
        for blk in dir_data.chunks(block_size) {
            if blk.len() < 12 {
                break;
            }
            let first_nameoff = usize::from(le16(blk, 8).unwrap_or(0));
            if first_nameoff < 12 || first_nameoff > blk.len() || !first_nameoff.is_multiple_of(12)
            {
                continue;
            }
            let dirent_count = first_nameoff / 12;
            for i in 0..dirent_count {
                if entries.len() >= max_files {
                    break;
                }
                let d_off = i * 12;
                let child_nid = le64(blk, d_off).unwrap_or(0);
                let nameoff = usize::from(le16(blk, d_off + 8).unwrap_or(0));
                if nameoff >= blk.len() {
                    continue;
                }
                let name_end = if i + 1 < dirent_count {
                    usize::from(le16(blk, (i + 1) * 12 + 8).unwrap_or(blk.len() as u16))
                        .min(blk.len())
                } else {
                    blk.len()
                };
                if name_end <= nameoff {
                    continue;
                }
                let raw_name = &blk[nameoff..name_end];
                let nul_end = raw_name
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_name.len());
                let name = String::from_utf8_lossy(&raw_name[..nul_end]).into_owned();
                if name.is_empty() || name == "." || name == ".." {
                    continue;
                }
                let path = if prefix.is_empty() {
                    name
                } else {
                    format!("{prefix}/{name}")
                };
                let child = parse_inode(bytes, meta_base, child_nid)?;
                let (xattrs, selinux_context) = parse_inode_xattrs(bytes, &child, xattr_base);
                let datalayout = datalayout_name(child.datalayout).to_owned();
                let ftype = child.mode & S_IFMT;
                if ftype == S_IFDIR {
                    entries.push(ErofsEntry {
                        path: path.clone(),
                        nid: child_nid,
                        mode: child.mode,
                        uid: child.uid,
                        gid: child.gid,
                        is_dir: true,
                        symlink: None,
                        datalayout,
                        size: 0,
                        sha256: String::new(),
                        xattrs,
                        selinux_context,
                        data: Vec::new(),
                    });
                    queue.push((child_nid, path));
                } else if ftype == S_IFLNK {
                    let target = read_inode_data(bytes, &child, block_size, blkszbits, 4096)?;
                    entries.push(ErofsEntry {
                        path,
                        nid: child_nid,
                        mode: child.mode,
                        uid: child.uid,
                        gid: child.gid,
                        is_dir: false,
                        symlink: Some(String::from_utf8_lossy(&target).into_owned()),
                        datalayout,
                        size: 0,
                        sha256: String::new(),
                        xattrs,
                        selinux_context,
                        data: Vec::new(),
                    });
                } else if ftype == S_IFREG {
                    let rem = max_bytes.saturating_sub(used);
                    let data = read_inode_data(bytes, &child, block_size, blkszbits, rem)?;
                    used += data.len();
                    let sha256 = sha256_hex(&data);
                    entries.push(ErofsEntry {
                        path,
                        nid: child_nid,
                        mode: child.mode,
                        uid: child.uid,
                        gid: child.gid,
                        is_dir: false,
                        symlink: None,
                        datalayout,
                        size: child.size,
                        sha256,
                        xattrs,
                        selinux_context,
                        data,
                    });
                }
            }
        }
    }

    Ok(ErofsReport {
        superblock: ErofsSuperblock {
            block_size: block_size as u32,
            root_nid,
            inos,
            blocks,
            meta_blkaddr,
            xattr_blkaddr,
            volume_name,
            feature_compat,
            feature_incompat,
            available_compr_algs,
        },
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_erofs_with_lz4_inline_chunked_symlinks_and_selinux_xattrs() {
        let block_size = 4096usize;
        let mut img = vec![0u8; block_size * 8];
        // Superblock at 1024: meta_blkaddr=1 (0x1000), xattr_blkaddr=2 (0x2000), root_nid=0
        let sb = EROFS_SUPER_OFFSET;
        img[sb..sb + 4].copy_from_slice(&EROFS_SUPER_MAGIC.to_le_bytes());
        img[sb + 12] = 12; // 4096
        img[sb + 14..sb + 16].copy_from_slice(&0u16.to_le_bytes());
        img[sb + 36..sb + 40].copy_from_slice(&8u32.to_le_bytes());
        img[sb + 40..sb + 44].copy_from_slice(&1u32.to_le_bytes()); // meta_blkaddr=1 -> 0x1000
        img[sb + 44..sb + 48].copy_from_slice(&2u32.to_le_bytes()); // xattr_blkaddr=2 -> 0x2000
        img[sb + 64..sb + 70].copy_from_slice(b"vendor");

        // Shared xattr 0 at 0x2000: security.selinux = "u:object_r:hal_vehicle_exec:s0\0"
        let xval = b"u:object_r:hal_vehicle_exec:s0\0";
        img[0x2000] = 7; // name_len = len("selinux")
        img[0x2001] = 6; // "security."
        img[0x2002..0x2004].copy_from_slice(&(xval.len() as u16).to_le_bytes());
        img[0x2004..0x2004 + 7].copy_from_slice(b"selinux");
        img[0x200B..0x200B + xval.len()].copy_from_slice(xval);

        // nid 0: root dir (compact 32B, FLAT_PLAIN at block 3 = 0x3000), 3 entries
        let meta = 0x1000usize;
        // 3 dirents (3*12 = 36 bytes): "vhal", "init.rc", "vhal_link"
        let names = [
            (2u64, 2u8, b"vhal".as_slice()),
            (6u64, 2u8, b"init.rc".as_slice()),
            (10u64, 7u8, b"vhal_link".as_slice()),
        ];
        let dir_blk = 0x3000usize;
        let mut name_cur = 36usize;
        for (i, &(nid, ftype, nm)) in names.iter().enumerate() {
            let d = dir_blk + i * 12;
            img[d..d + 8].copy_from_slice(&nid.to_le_bytes());
            img[d + 8..d + 10].copy_from_slice(&(name_cur as u16).to_le_bytes());
            img[d + 10] = ftype;
            img[dir_blk + name_cur..dir_blk + name_cur + nm.len()].copy_from_slice(nm);
            name_cur += nm.len();
        }
        // root inode at nid 0
        img[meta..meta + 2].copy_from_slice(&0u16.to_le_bytes()); // compact FLAT_PLAIN
        img[meta + 4..meta + 6].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        img[meta + 8..meta + 12].copy_from_slice(&(name_cur as u32).to_le_bytes());
        img[meta + 16..meta + 20].copy_from_slice(&3u32.to_le_bytes());

        // nid 2: extended 64B inode (`vhal`), FLAT_COMPRESSION_LEGACY (1), LZ4 pcluster at block 4, shared xattr 0
        let vhal_payload: Vec<u8> = (0..512).map(|i| ((i % 13) + 0x41) as u8).collect();
        let compressed = lz4_flex::block::compress(&vhal_payload);
        // Pad with leading zeros inside block 4 (0x4000) just like mkfs.erofs!
        let pad = block_size - compressed.len();
        img[0x4000 + pad..0x4000 + block_size].copy_from_slice(&compressed);

        let n2 = meta + 2 * 32;
        let fmt2 = 1u16 | (EROFS_INODE_FLAT_COMPRESSION_LEGACY << 1);
        img[n2..n2 + 2].copy_from_slice(&fmt2.to_le_bytes());
        img[n2 + 2..n2 + 4].copy_from_slice(&2u16.to_le_bytes()); // xattr_icount=2 -> 16 bytes (12 + 4 shared id)
        img[n2 + 4..n2 + 6].copy_from_slice(&(S_IFREG | 0o755).to_le_bytes());
        img[n2 + 8..n2 + 16].copy_from_slice(&(vhal_payload.len() as u64).to_le_bytes());
        img[n2 + 24..n2 + 28].copy_from_slice(&1000u32.to_le_bytes());
        // xattr ibody at n2 + 64: h_shared_count=1, shared_id=0
        img[n2 + 64 + 4] = 1;
        img[n2 + 64 + 12..n2 + 64 + 16].copy_from_slice(&0u32.to_le_bytes());
        // z_erofs_map_header at n2 + 64 + 16 = n2 + 80 (8B aligned!)
        // alg=0 (LZ4), clusterbits=0 -> 4096
        img[n2 + 80 + 2] = 0;
        img[n2 + 80 + 3] = 0;
        // 1 lcluster index at n2 + 88: kind=HEAD (1), clusterofs=0, blkaddr=4
        img[n2 + 88..n2 + 90].copy_from_slice(&1u16.to_le_bytes());
        img[n2 + 90..n2 + 92].copy_from_slice(&0u16.to_le_bytes());
        img[n2 + 92..n2 + 96].copy_from_slice(&4u32.to_le_bytes());

        // nid 6: compact 32B inode (`init.rc`), FLAT_INLINE (2) with inline xattr `security.selinux`
        let rc_text = b"service vhal /vendor/bin/vhal\n";
        let n4 = meta + 6 * 32;
        let fmt4 = EROFS_INODE_FLAT_INLINE << 1;
        // Inline xattr: 12B ibody + 4B hdr + 7B "selinux" + 16B "u:r:init:s0\0" = 12 + 28 = 40B -> icount = (40-12)/4 + 1 = 8
        let rc_selinux = b"u:r:init:s0\0";
        img[n4..n4 + 2].copy_from_slice(&fmt4.to_le_bytes());
        img[n4 + 2..n4 + 4].copy_from_slice(&8u16.to_le_bytes());
        img[n4 + 4..n4 + 6].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
        img[n4 + 8..n4 + 12].copy_from_slice(&(rc_text.len() as u32).to_le_bytes());
        let x4 = n4 + 32;
        img[x4 + 12] = 7;
        img[x4 + 13] = 6;
        img[x4 + 14..x4 + 16].copy_from_slice(&(rc_selinux.len() as u16).to_le_bytes());
        img[x4 + 16..x4 + 23].copy_from_slice(b"selinux");
        img[x4 + 23..x4 + 23 + rc_selinux.len()].copy_from_slice(rc_selinux);
        // inline data right after 40B xattr
        let rc_data_off = x4 + 40;
        img[rc_data_off..rc_data_off + rc_text.len()].copy_from_slice(rc_text);

        // nid 10: compact 32B symlink (`vhal_link` -> `vhal`)
        let n6 = meta + 10 * 32;
        img[n6..n6 + 2].copy_from_slice(&fmt4.to_le_bytes());
        img[n6 + 4..n6 + 6].copy_from_slice(&(S_IFLNK | 0o777).to_le_bytes());
        img[n6 + 8..n6 + 12].copy_from_slice(&4u32.to_le_bytes());
        img[n6 + 32..n6 + 36].copy_from_slice(b"vhal");

        let report = parse_erofs(&img, 128, 4 * 1024 * 1024).unwrap();
        assert_eq!(report.superblock.volume_name, "vendor");
        assert_eq!(report.entries.len(), 3);

        let vhal = report.entries.iter().find(|e| e.path == "vhal").unwrap();
        assert_eq!(vhal.data, vhal_payload);
        assert_eq!(vhal.datalayout, "flat_compression_legacy");
        assert_eq!(
            vhal.selinux_context.as_deref(),
            Some("u:object_r:hal_vehicle_exec:s0")
        );

        let rc = report.entries.iter().find(|e| e.path == "init.rc").unwrap();
        assert_eq!(rc.data, rc_text);
        assert_eq!(rc.selinux_context.as_deref(), Some("u:r:init:s0"));

        let link = report
            .entries
            .iter()
            .find(|e| e.path == "vhal_link")
            .unwrap();
        assert_eq!(link.symlink.as_deref(), Some("vhal"));
    }
}
