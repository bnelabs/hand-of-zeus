#![forbid(unsafe_code)]

//! Pure-Rust IoT read-only filesystem readers & streaming unpackers:
//! - UBI / UBIFS volume reconstruction & directory/file extraction
//! - YAFFS2 NAND page+OOB object & file reconstruction
//! - Compressed & concatenated CPIO/initramfs (gzip, lz4, xz, lzma, zstd, bzip2)
//! - RomFS, ext2/ext4, and streaming SquashFS disk extraction (< 120 MiB Peak RSS)

use crate::decompress::{self, Compression};
use crate::fs::{self, FsEntry};
use backhand::{FilesystemReader, InnerNode};
use flate2::read::ZlibDecoder;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fs::{self as std_fs, File};
use std::io::{BufWriter, Cursor, Read, Write};
use std::path::{Component, Path, PathBuf};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UnpackedFileMeta {
    pub path: String,
    pub is_dir: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub symlink: Option<String>,
    pub size: usize,
    pub mode: u32,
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

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn be64(b: &[u8], off: usize) -> Option<u64> {
    Some(u64::from_be_bytes(b.get(off..off + 8)?.try_into().ok()?))
}

/// Sanitize a relative archive path to prevent directory traversal (`..` / absolute paths).
pub fn sanitize_rel_path(raw: &str) -> Option<PathBuf> {
    let mut clean = PathBuf::new();
    for comp in Path::new(raw.trim_start_matches('/')).components() {
        match comp {
            Component::Normal(seg) => clean.push(seg),
            Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => return None,
        }
    }
    if clean.as_os_str().is_empty() {
        None
    } else {
        Some(clean)
    }
}

/// Validate that a symlink target stays within the extraction root when resolved relative to `link_rel_path`.
pub fn sanitize_symlink_target(link_rel_path: &Path, link_target: &str) -> Result<String, String> {
    if link_target.is_empty() {
        return Err("empty symlink target".into());
    }
    if link_target.contains('\0') {
        return Err("symlink target contains NUL byte".into());
    }
    if link_target.starts_with('/')
        || link_target.starts_with('\\')
        || Path::new(link_target).is_absolute()
    {
        return Err("absolute symlink target".into());
    }
    if link_target.len() >= 2
        && link_target.as_bytes()[0].is_ascii_alphabetic()
        && link_target.as_bytes()[1] == b':'
    {
        return Err("drive-prefixed symlink target".into());
    }
    for comp in Path::new(link_target).components() {
        if matches!(comp, Component::RootDir | Component::Prefix(_)) {
            return Err("rooted symlink target".into());
        }
    }
    let mut depth = link_rel_path
        .parent()
        .map(|p| {
            p.components()
                .filter(|c| matches!(c, Component::Normal(_)))
                .count()
        })
        .unwrap_or(0);
    for seg in link_target.split(['/', '\\']) {
        match seg {
            "" | "." => {}
            ".." => {
                if depth == 0 {
                    return Err("escapes extraction root".into());
                }
                depth -= 1;
            }
            _ => depth += 1,
        }
    }
    Ok(link_target.to_owned())
}

/// Stream a SquashFS image directly to `out_dir` without buffering all files in RAM.
pub fn stream_squashfs_to_dir(
    bytes: &[u8],
    out_dir: &Path,
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<UnpackedFileMeta>, String> {
    let mut warnings = Vec::new();
    stream_squashfs_to_dir_with_warnings(bytes, out_dir, max_files, max_bytes, &mut warnings)
}

/// Stream a SquashFS image directly to `out_dir`, rejecting escaping/absolute symlinks
/// and recording sanitization warnings in `warnings`.
pub fn stream_squashfs_to_dir_with_warnings(
    bytes: &[u8],
    out_dir: &Path,
    max_files: usize,
    max_bytes: usize,
    warnings: &mut Vec<String>,
) -> Result<Vec<UnpackedFileMeta>, String> {
    let kind = fs::pure_rust_squashfs_kind(bytes);
    let reader = FilesystemReader::from_reader_with_offset_and_kind(Cursor::new(bytes), 0, kind);
    let Ok(reader) = reader else {
        let entries = fs::parse_squashfs(bytes, max_files, max_bytes)?;
        return write_entries_to_dir_with_warnings(&entries, out_dir, warnings);
    };

    std_fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all: {e}"))?;
    let mut metas = Vec::new();
    let mut total_written = 0usize;
    let mut copy_buf = [0u8; 16 * 1024];

    for node in reader.files() {
        if metas.len() >= max_files {
            break;
        }
        let raw_path = node.fullpath.to_string_lossy().into_owned();
        let Some(rel) = sanitize_rel_path(&raw_path) else {
            continue;
        };
        let target_path = out_dir.join(&rel);
        let mode = u32::from(node.header.permissions);
        let norm_path = format!("/{}", rel.to_string_lossy().replace('\\', "/"));

        match &node.inner {
            InnerNode::Dir(_) => {
                let _ = std_fs::create_dir_all(&target_path);
                metas.push(UnpackedFileMeta {
                    path: norm_path,
                    is_dir: true,
                    symlink: None,
                    size: 0,
                    mode,
                });
            }
            InnerNode::Symlink(sym) => {
                let link_target = sym.link.to_string_lossy().into_owned();
                let safe_target = match sanitize_symlink_target(&rel, &link_target) {
                    Ok(t) => t,
                    Err(reason) => {
                        warnings.push(format!(
                            "Rejected unsafe symlink {norm_path} -> {link_target} ({reason})"
                        ));
                        continue;
                    }
                };
                if let Some(parent) = target_path.parent() {
                    let _ = std_fs::create_dir_all(parent);
                }
                #[cfg(unix)]
                {
                    if target_path.symlink_metadata().is_err() {
                        let _ = std::os::unix::fs::symlink(&safe_target, &target_path);
                    }
                }
                metas.push(UnpackedFileMeta {
                    path: norm_path,
                    is_dir: false,
                    symlink: Some(safe_target),
                    size: 0,
                    mode,
                });
            }
            InnerNode::File(file_handle) => {
                if target_path
                    .symlink_metadata()
                    .is_ok_and(|m| m.file_type().is_symlink())
                {
                    warnings.push(format!(
                        "Refused to overwrite existing symlink at {norm_path}"
                    ));
                    continue;
                }
                if let Some(parent) = target_path.parent() {
                    let _ = std_fs::create_dir_all(parent);
                }
                let mut file_reader = reader.file(file_handle).reader();
                let remaining = max_bytes.saturating_sub(total_written);
                let out_file = File::create(&target_path)
                    .map_err(|e| format!("create {}: {e}", target_path.display()))?;
                let mut writer = BufWriter::new(out_file);
                let mut file_written = 0usize;
                loop {
                    let to_read = copy_buf.len().min(remaining.saturating_sub(file_written));
                    if to_read == 0 {
                        break;
                    }
                    let n = file_reader
                        .read(&mut copy_buf[..to_read])
                        .map_err(|e| format!("decompress {}: {e}", target_path.display()))?;
                    if n == 0 {
                        break;
                    }
                    writer
                        .write_all(&copy_buf[..n])
                        .map_err(|e| format!("write {}: {e}", target_path.display()))?;
                    file_written += n;
                }
                let _ = writer.flush();
                total_written = total_written.saturating_add(file_written);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let _ = std_fs::set_permissions(
                        &target_path,
                        std_fs::Permissions::from_mode(mode & 0o7777),
                    );
                }
                metas.push(UnpackedFileMeta {
                    path: norm_path,
                    is_dir: false,
                    symlink: None,
                    size: file_written,
                    mode,
                });
            }
            _ => {}
        }
    }
    Ok(metas)
}

pub fn write_entries_to_dir(
    entries: &[FsEntry],
    out_dir: &Path,
) -> Result<Vec<UnpackedFileMeta>, String> {
    let mut warnings = Vec::new();
    write_entries_to_dir_with_warnings(entries, out_dir, &mut warnings)
}

pub fn write_entries_to_dir_with_warnings(
    entries: &[FsEntry],
    out_dir: &Path,
    warnings: &mut Vec<String>,
) -> Result<Vec<UnpackedFileMeta>, String> {
    std_fs::create_dir_all(out_dir).map_err(|e| format!("create_dir_all: {e}"))?;
    let mut metas = Vec::with_capacity(entries.len());
    for entry in entries {
        let Some(rel) = sanitize_rel_path(&entry.path) else {
            continue;
        };
        let target = out_dir.join(&rel);
        let norm_path = format!("/{}", rel.to_string_lossy().replace('\\', "/"));
        if entry.is_dir {
            let _ = std_fs::create_dir_all(&target);
            metas.push(UnpackedFileMeta {
                path: norm_path,
                is_dir: true,
                symlink: None,
                size: 0,
                mode: 0o755,
            });
        } else if let Some(link) = &entry.symlink {
            let safe_target = match sanitize_symlink_target(&rel, link) {
                Ok(t) => t,
                Err(reason) => {
                    warnings.push(format!(
                        "Rejected unsafe symlink {norm_path} -> {link} ({reason})"
                    ));
                    continue;
                }
            };
            if let Some(parent) = target.parent() {
                let _ = std_fs::create_dir_all(parent);
            }
            #[cfg(unix)]
            {
                if target.symlink_metadata().is_err() {
                    let _ = std::os::unix::fs::symlink(&safe_target, &target);
                }
            }
            metas.push(UnpackedFileMeta {
                path: norm_path,
                is_dir: false,
                symlink: Some(safe_target),
                size: 0,
                mode: 0o777,
            });
        } else {
            if target
                .symlink_metadata()
                .is_ok_and(|m| m.file_type().is_symlink())
            {
                warnings.push(format!(
                    "Refused to overwrite existing symlink at {norm_path}"
                ));
                continue;
            }
            if let Some(parent) = target.parent() {
                let _ = std_fs::create_dir_all(parent);
            }
            std_fs::write(&target, &entry.data)
                .map_err(|e| format!("write {}: {e}", target.display()))?;
            metas.push(UnpackedFileMeta {
                path: norm_path,
                is_dir: false,
                symlink: None,
                size: entry.data.len(),
                mode: 0o644,
            });
        }
    }
    Ok(metas)
}

/// Reassemble UBI logical eraseblocks (LEBs) from raw UBI EC (`UBI#`) + VID (`UBI!`) flash dumps,
/// or return the input directly if it already contains raw UBIFS nodes (`0x06101831`).
fn extract_ubi_volume_stream(bytes: &[u8]) -> Vec<u8> {
    let mut peb_offsets: Vec<usize> = memmem::find_iter(bytes, b"UBI#").take(16_384).collect();
    if peb_offsets.is_empty() {
        return bytes.to_vec();
    }
    peb_offsets.sort_unstable();
    let peb_size = peb_offsets
        .windows(2)
        .filter_map(|w| {
            let d = w[1] - w[0];
            (d >= 4096 && d.is_power_of_two()).then_some(d)
        })
        .min()
        .unwrap_or(128 * 1024);

    // Map (vol_id, lnum) -> (sqnum, slice)
    let mut leb_map: BTreeMap<(u32, u32), (u64, &[u8])> = BTreeMap::new();
    let mut leb_size_hint = peb_size;
    for ec_off in peb_offsets {
        let Some(ec) = bytes.get(ec_off..ec_off + 64) else {
            continue;
        };
        if ec[4] != 1 {
            continue;
        }
        let vid_hdr_off = be32(ec, 16).unwrap_or(2048) as usize;
        let data_off = be32(ec, 20).unwrap_or(4096) as usize;
        let Some(vid) = bytes.get(ec_off + vid_hdr_off..ec_off + vid_hdr_off + 64) else {
            continue;
        };
        if &vid[..4] != b"UBI!" {
            continue;
        }
        let vol_id = be32(vid, 8).unwrap_or(0);
        let lnum = be32(vid, 12).unwrap_or(0);
        let sqnum = be64(vid, 48).unwrap_or(0);
        let data_start = ec_off + data_off;
        let avail = bytes.len().saturating_sub(data_start);
        let leb_len = peb_size.saturating_sub(data_off).min(avail);
        if leb_len == 0 {
            continue;
        }
        leb_size_hint = leb_len;
        let slice = &bytes[data_start..data_start + leb_len];
        let replace = leb_map
            .get(&(vol_id, lnum))
            .is_none_or(|(prev_sq, _)| sqnum >= *prev_sq);
        if replace {
            leb_map.insert((vol_id, lnum), (sqnum, slice));
        }
    }
    if leb_map.is_empty() {
        return bytes.to_vec();
    }
    // Concatenate LEBs of first volume (or volume with UBIFS superblock)
    let target_vol = leb_map
        .iter()
        .find(|(_, (_, s))| s.get(..4) == Some(&[0x31, 0x18, 0x10, 0x06]))
        .map(|((v, _), _)| *v)
        .unwrap_or_else(|| leb_map.keys().next().map(|(v, _)| *v).unwrap_or(0));
    let max_lnum = leb_map
        .keys()
        .filter(|(v, _)| *v == target_vol)
        .map(|(_, l)| *l)
        .max()
        .unwrap_or(0);
    const MAX_UBI_STREAM_BYTES: usize = 64 * 1024 * 1024;
    let max_lebs = (MAX_UBI_STREAM_BYTES / leb_size_hint.max(1)).clamp(1, 4096);
    let cap_bytes = (max_lnum as usize + 1)
        .min(max_lebs)
        .saturating_mul(leb_size_hint)
        .min(MAX_UBI_STREAM_BYTES);
    let mut out = Vec::with_capacity(cap_bytes);
    for l in 0..=max_lnum.min((max_lebs - 1) as u32) {
        if out.len() >= MAX_UBI_STREAM_BYTES {
            break;
        }
        if let Some((_, slice)) = leb_map.get(&(target_vol, l)) {
            let take = slice.len().min(MAX_UBI_STREAM_BYTES - out.len());
            out.extend_from_slice(&slice[..take]);
        } else {
            let fill = leb_size_hint.min(MAX_UBI_STREAM_BYTES - out.len());
            out.resize(out.len() + fill, 0xFF);
        }
    }
    out
}

const UBIFS_NODE_MAGIC_BYTES: [u8; 4] = [0x31, 0x18, 0x10, 0x06];
const UBIFS_MAX_DATA_BLOCK: usize = 4 * 1024 * 1024;
const UBIFS_MAX_TNC_NODES: usize = 65_536;
const UBIFS_MAX_TNC_DEPTH: usize = 32;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct UbifsExtractResult {
    pub used_tnc_btree: bool,
    pub tnc_index_nodes: usize,
    pub entries: Vec<FsEntry>,
}

struct UbifsSb {
    min_io_size: usize,
    leb_size: usize,
}

struct UbifsMst {
    root_lnum: u32,
    root_offs: u32,
    root_len: u32,
}

#[derive(Default)]
struct UbifsTables {
    inodes: BTreeMap<u64, (u32, u64, u64)>,
    dentries: BTreeMap<(u64, String), (u64, u8, u64)>,
    data_chunks: BTreeMap<(u64, u32), (u64, Vec<u8>)>,
}

fn decompress_ubifs_data(raw: &[u8], orig_size: usize, compr: u16) -> Option<Vec<u8>> {
    match compr {
        0 => Some(raw[..raw.len().min(orig_size.max(raw.len()))].to_vec()),
        1 => crate::lzo::decompress_lzo1x(raw, orig_size, UBIFS_MAX_DATA_BLOCK).ok(),
        2 => {
            let mut dec = ZlibDecoder::new(raw);
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok().map(|_| out)
        }
        3 => {
            let mut dec = ruzstd::decoding::StreamingDecoder::new(Cursor::new(raw)).ok()?;
            let mut out = Vec::new();
            dec.read_to_end(&mut out).ok().map(|_| out)
        }
        _ => None,
    }
}

fn ingest_ubifs_leaf(node: &[u8], tables: &mut UbifsTables) {
    if node.len() < 24 || node[..4] != UBIFS_NODE_MAGIC_BYTES {
        return;
    }
    let sqnum = le64(node, 8).unwrap_or(0);
    let node_type = node[20];
    match node_type {
        0 if node.len() >= 160 => {
            let key0 = le64(node, 24).unwrap_or(0);
            let ino = key0 & 0xFFFF_FFFF;
            let size = le64(node, 80).unwrap_or(0);
            let mode = le32(node, 112).unwrap_or(0);
            if tables
                .inodes
                .get(&ino)
                .is_none_or(|(_, _, prev_sq)| sqnum >= *prev_sq)
            {
                tables.inodes.insert(ino, (mode, size, sqnum));
            }
        }
        2 if node.len() >= 56 => {
            let parent_ino = le64(node, 24).unwrap_or(0) & 0xFFFF_FFFF;
            let child_ino = le64(node, 40).unwrap_or(0);
            let dtype = node[51];
            let nlen = usize::from(le16(node, 52).unwrap_or(0));
            if let Some(name_bytes) = node.get(56..56 + nlen) {
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                if !name.is_empty() && name != "." && name != ".." {
                    let update = tables
                        .dentries
                        .get(&(parent_ino, name.clone()))
                        .is_none_or(|(_, _, prev_sq)| sqnum >= *prev_sq);
                    if update {
                        if child_ino == 0 {
                            tables.dentries.remove(&(parent_ino, name));
                        } else {
                            tables
                                .dentries
                                .insert((parent_ino, name), (child_ino, dtype, sqnum));
                        }
                    }
                }
            }
        }
        1 if node.len() >= 48 => {
            let ino = le64(node, 24).unwrap_or(0) & 0xFFFF_FFFF;
            let key1 = le32(node, 28).unwrap_or(0);
            let blk_no = key1 & 0x1FFF_FFFF;
            let orig_size = le32(node, 40).unwrap_or(0) as usize;
            let compr = le16(node, 44).unwrap_or(0);
            if let Some(buf) = decompress_ubifs_data(&node[48..], orig_size, compr)
                && tables
                    .data_chunks
                    .get(&(ino, blk_no))
                    .is_none_or(|(prev_sq, _)| sqnum >= *prev_sq)
            {
                tables.data_chunks.insert((ino, blk_no), (sqnum, buf));
            }
        }
        _ => {}
    }
}

fn parse_ubifs_superblock(stream: &[u8]) -> Option<UbifsSb> {
    let ch = stream.get(..24)?;
    if ch[..4] != UBIFS_NODE_MAGIC_BYTES || ch[20] != 6 {
        return None;
    }
    let sb_len = le32(ch, 16)? as usize;
    if sb_len < 96 || sb_len > stream.len() {
        return None;
    }
    let min_io_size = le32(stream, 32)? as usize;
    let leb_size = le32(stream, 36)? as usize;
    if leb_size < 4096 || leb_size > stream.len() {
        return None;
    }
    Some(UbifsSb {
        min_io_size: min_io_size.max(8),
        leb_size,
    })
}

fn find_latest_master_node(stream: &[u8], sb: &UbifsSb) -> Option<UbifsMst> {
    let mut best: Option<(u64, UbifsMst)> = None;
    let step = sb.min_io_size.max(8);
    for mst_leb in [1usize, 2usize] {
        let base = mst_leb.checked_mul(sb.leb_size)?;
        if base >= stream.len() {
            continue;
        }
        let end = base.saturating_add(sb.leb_size).min(stream.len());
        let mut off = base;
        while off + 64 <= end {
            if stream[off..off + 4] == UBIFS_NODE_MAGIC_BYTES && stream[off + 20] == 7 {
                let sqnum = le64(stream, off + 8).unwrap_or(0);
                let node_len = le32(stream, off + 16).unwrap_or(0) as usize;
                if node_len >= 60 && off + node_len <= end {
                    let root_lnum = le32(stream, off + 48).unwrap_or(0);
                    let root_offs = le32(stream, off + 52).unwrap_or(0);
                    let root_len = le32(stream, off + 56).unwrap_or(0);
                    if best.as_ref().is_none_or(|(best_sq, _)| sqnum >= *best_sq) {
                        best = Some((
                            sqnum,
                            UbifsMst {
                                root_lnum,
                                root_offs,
                                root_len,
                            },
                        ));
                    }
                    off += (node_len + step - 1) & !(step - 1);
                    continue;
                }
            }
            off += step;
        }
    }
    best.map(|(_, m)| m)
}

fn walk_ubifs_tnc_btree(
    stream: &[u8],
    leb_size: usize,
    mst: &UbifsMst,
    tables: &mut UbifsTables,
) -> Option<usize> {
    let mut worklist = vec![(mst.root_lnum, mst.root_offs, mst.root_len, 0usize)];
    let mut visited = BTreeSet::new();
    let mut index_nodes = 0usize;
    let mut leaf_nodes = 0usize;

    while let Some((lnum, offs, len_hint, depth)) = worklist.pop() {
        if depth > UBIFS_MAX_TNC_DEPTH || visited.len() >= UBIFS_MAX_TNC_NODES {
            break;
        }
        if !visited.insert((lnum, offs)) {
            continue;
        }
        let Some(node_off) = (lnum as usize)
            .checked_mul(leb_size)
            .and_then(|b| b.checked_add(offs as usize))
        else {
            continue;
        };
        let Some(ch) = stream.get(node_off..node_off + 24) else {
            continue;
        };
        if ch[..4] != UBIFS_NODE_MAGIC_BYTES {
            continue;
        }
        let node_len = le32(ch, 16).unwrap_or(0) as usize;
        let eff_len = node_len.max(len_hint as usize);
        if node_len < 24 || node_off + node_len > stream.len() || eff_len > 1024 * 1024 {
            continue;
        }
        let node_type = ch[20];
        if node_type != 9 {
            ingest_ubifs_leaf(&stream[node_off..node_off + node_len], tables);
            leaf_nodes += 1;
            continue;
        }

        // `UBIFS_IDX_NODE` (node_type == 9)
        if node_len < 28 {
            continue;
        }
        let idx_node = &stream[node_off..node_off + node_len];
        let child_cnt = usize::from(le16(idx_node, 24).unwrap_or(0));
        let level = le16(idx_node, 26).unwrap_or(0);
        if child_cnt == 0 || 28 + child_cnt * 20 > idx_node.len() {
            continue;
        }
        index_nodes += 1;
        let stride = (idx_node.len() - 28) / child_cnt;
        let branch_sz = if stride >= 20 { stride } else { 20 };

        for b_i in 0..child_cnt {
            let b_off = 28 + b_i * branch_sz;
            if b_off + 12 > idx_node.len() {
                break;
            }
            let b_lnum = le32(idx_node, b_off).unwrap_or(0);
            let b_offs = le32(idx_node, b_off + 4).unwrap_or(0);
            let b_len = le32(idx_node, b_off + 8).unwrap_or(0);
            let Some(child_byte_off) = (b_lnum as usize)
                .checked_mul(leb_size)
                .and_then(|b| b.checked_add(b_offs as usize))
            else {
                continue;
            };
            if level > 0 {
                worklist.push((b_lnum, b_offs, b_len, depth + 1));
            } else if let Some(lch) = stream.get(child_byte_off..child_byte_off + 24)
                && lch[..4] == UBIFS_NODE_MAGIC_BYTES
            {
                let clen = le32(lch, 16).unwrap_or(b_len) as usize;
                if clen >= 24 && child_byte_off + clen <= stream.len() {
                    ingest_ubifs_leaf(&stream[child_byte_off..child_byte_off + clen], tables);
                    leaf_nodes += 1;
                }
            }
        }
    }

    (index_nodes > 0 && leaf_nodes > 0).then_some(index_nodes)
}

/// Extract files, directories, and symlinks from UBI / UBIFS images in pure Rust,
/// returning metadata about whether live Superblock -> Master Node -> TNC B+tree traversal was used.
pub fn parse_ubifs_detailed(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<UbifsExtractResult, String> {
    let stream = if memmem::find(bytes, b"UBI#").is_some() {
        extract_ubi_volume_stream(bytes)
    } else {
        bytes.to_vec()
    };

    let mut tables = UbifsTables::default();
    let mut used_tnc_btree = false;
    let mut tnc_index_nodes = 0usize;

    if let Some(sb) = parse_ubifs_superblock(&stream)
        && let Some(mst) = find_latest_master_node(&stream, &sb)
        && let Some(idx_cnt) = walk_ubifs_tnc_btree(&stream, sb.leb_size, &mst, &mut tables)
    {
        used_tnc_btree = true;
        tnc_index_nodes = idx_cnt;
    }

    if !used_tnc_btree {
        let mut found_nodes = 0usize;
        let mut search_from = 0usize;
        while let Some(rel) = memmem::find(&stream[search_from..], &UBIFS_NODE_MAGIC_BYTES) {
            let off = search_from + rel;
            search_from = off + 4;
            let Some(ch) = stream.get(off..off + 24) else {
                break;
            };
            let node_len = le32(ch, 16).unwrap_or(0) as usize;
            if node_len < 24 || off + node_len > stream.len() || node_len > 1024 * 1024 {
                continue;
            }
            found_nodes += 1;
            ingest_ubifs_leaf(&stream[off..off + node_len], &mut tables);
            if found_nodes >= 100_000 {
                break;
            }
        }
        if found_nodes == 0 {
            return Err("No UBIFS nodes found.".into());
        }
    }

    let mut children_by_parent: BTreeMap<u64, Vec<(String, u64, u8)>> = BTreeMap::new();
    for ((parent, name), (child, dtype, _)) in tables.dentries {
        children_by_parent
            .entry(parent)
            .or_default()
            .push((name, child, dtype));
    }

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    let mut used_bytes = 0usize;

    #[allow(clippy::too_many_arguments)]
    fn walk_ubifs(
        ino: u64,
        prefix: &str,
        depth: usize,
        children_by_parent: &BTreeMap<u64, Vec<(String, u64, u8)>>,
        inodes: &BTreeMap<u64, (u32, u64, u64)>,
        data_chunks: &BTreeMap<(u64, u32), (u64, Vec<u8>)>,
        entries: &mut Vec<FsEntry>,
        visited: &mut BTreeSet<u64>,
        used_bytes: &mut usize,
        max_files: usize,
        max_bytes: usize,
    ) {
        if depth > 24 || entries.len() >= max_files || !visited.insert(ino) {
            return;
        }
        let Some(children) = children_by_parent.get(&ino) else {
            return;
        };
        for (name, child_ino, dtype) in children {
            if entries.len() >= max_files {
                break;
            }
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            let (mode, size, _) = inodes.get(child_ino).copied().unwrap_or((0, 0, 0));
            let is_dir = *dtype == 1 || (mode & 0xF000) == 0x4000;
            let is_symlink = *dtype == 2 || (mode & 0xF000) == 0xA000;
            if is_dir {
                entries.push(FsEntry {
                    path: path.clone(),
                    is_dir: true,
                    symlink: None,
                    size: 0,
                    data: Vec::new(),
                });
                walk_ubifs(
                    *child_ino,
                    &path,
                    depth + 1,
                    children_by_parent,
                    inodes,
                    data_chunks,
                    entries,
                    visited,
                    used_bytes,
                    max_files,
                    max_bytes,
                );
            } else if is_symlink {
                let target = data_chunks
                    .get(&(*child_ino, 0))
                    .map(|(_, d)| String::from_utf8_lossy(d).into_owned())
                    .unwrap_or_default();
                entries.push(FsEntry {
                    path,
                    is_dir: false,
                    symlink: (!target.is_empty()).then_some(target),
                    size: 0,
                    data: Vec::new(),
                });
            } else {
                let target_size = usize::try_from(size).unwrap_or(usize::MAX);
                let mut file_data = Vec::new();
                for ((c_ino, _), (_, chunk)) in
                    data_chunks.range((*child_ino, 0)..=(*child_ino, u32::MAX))
                {
                    if *c_ino != *child_ino {
                        break;
                    }
                    if used_bytes.saturating_add(file_data.len() + chunk.len()) > max_bytes {
                        break;
                    }
                    file_data.extend_from_slice(chunk);
                }
                if target_size > 0 && file_data.len() > target_size {
                    file_data.truncate(target_size);
                }
                *used_bytes = used_bytes.saturating_add(file_data.len());
                entries.push(FsEntry {
                    path,
                    is_dir: false,
                    symlink: None,
                    size: file_data.len(),
                    data: file_data,
                });
            }
        }
    }

    walk_ubifs(
        1,
        "",
        0,
        &children_by_parent,
        &tables.inodes,
        &tables.data_chunks,
        &mut entries,
        &mut visited,
        &mut used_bytes,
        max_files,
        max_bytes,
    );
    Ok(UbifsExtractResult {
        used_tnc_btree,
        tnc_index_nodes,
        entries,
    })
}

/// Extract files, directories, and symlinks from UBI / UBIFS images in pure Rust.
pub fn parse_ubifs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    parse_ubifs_detailed(bytes, max_files, max_bytes).map(|r| r.entries)
}

/// Parse YAFFS2 NAND flash dump (`2048+64` or `4096+128` page+spare packed-tags2 layout).
pub fn parse_yaffs2(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    // Auto-detect (page_size, spare_size)
    let candidates = [(2048usize, 64usize), (4096usize, 128usize)];
    let (page_size, spare_size) = candidates
        .into_iter()
        .find(|&(p, s)| {
            let stride = p + s;
            bytes.len() >= stride && bytes.len().is_multiple_of(stride) && {
                // Verify at least one page has plausible YAFFS2 packed_tags2 seq_number & obj_id
                (0..(bytes.len() / stride).min(64)).any(|idx| {
                    let oob = &bytes[idx * stride + p..idx * stride + stride];
                    let seq = le32(oob, 0).unwrap_or(u32::MAX);
                    let obj = le32(oob, 4).unwrap_or(0);
                    let hdr_type = le32(&bytes[idx * stride..], 0).unwrap_or(0);
                    seq != u32::MAX && seq >= 0x1000 && obj >= 1 && (1..=5).contains(&hdr_type)
                })
            }
        })
        .ok_or("Not a recognized YAFFS2 NAND image (2048+64 or 4096+128).")?;

    let stride = page_size + spare_size;
    let total_pages = bytes.len() / stride;

    #[derive(Clone)]
    struct YaffsObj {
        parent: u32,
        obj_type: u32,
        name: String,
        alias: String,
        file_size: usize,
        seq: u32,
    }
    let mut objects: BTreeMap<u32, YaffsObj> = BTreeMap::new();
    let mut chunks: BTreeMap<(u32, u32), (u32, usize, &[u8])> = BTreeMap::new();

    for idx in 0..total_pages {
        let base = idx * stride;
        let data = &bytes[base..base + page_size];
        let oob = &bytes[base + page_size..base + stride];
        let seq = le32(oob, 0).unwrap_or(u32::MAX);
        let obj_id = le32(oob, 4).unwrap_or(u32::MAX);
        let chunk_id = le32(oob, 8).unwrap_or(u32::MAX);
        let n_bytes = le32(oob, 12).unwrap_or(0) as usize;
        if seq == u32::MAX || obj_id == 0 || obj_id == u32::MAX {
            continue;
        }
        if chunk_id == 0 {
            let obj_type = le32(data, 0).unwrap_or(0);
            let parent = le32(data, 4).unwrap_or(1);
            let name_end = data[10..266.min(data.len())]
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(0);
            let name = String::from_utf8_lossy(&data[10..10 + name_end]).into_owned();
            // YAFFS2 file_size_low at offset 280; symlink alias at 292..452
            let file_size = le32(data, 280).unwrap_or(0) as usize;
            let alias = if obj_type == 2 && data.len() >= 452 {
                let a_end = data[292..452].iter().position(|&b| b == 0).unwrap_or(0);
                String::from_utf8_lossy(&data[292..292 + a_end]).into_owned()
            } else {
                String::new()
            };
            if !name.is_empty() && objects.get(&obj_id).is_none_or(|o| seq >= o.seq) {
                objects.insert(
                    obj_id,
                    YaffsObj {
                        parent,
                        obj_type,
                        name,
                        alias,
                        file_size,
                        seq,
                    },
                );
            }
        } else {
            let valid_len = n_bytes.min(page_size);
            if chunks
                .get(&(obj_id, chunk_id))
                .is_none_or(|(prev_seq, _, _)| seq >= *prev_seq)
            {
                chunks.insert((obj_id, chunk_id), (seq, valid_len, &data[..valid_len]));
            }
        }
    }

    if objects.is_empty() {
        return Err("No YAFFS2 object headers recovered.".into());
    }

    let mut memo_paths: BTreeMap<u32, String> = BTreeMap::new();
    memo_paths.insert(1, String::new());
    let resolve_path = |obj_id: u32, objects: &BTreeMap<u32, YaffsObj>| -> String {
        let mut parts = Vec::new();
        let mut cur = obj_id;
        let mut seen = BTreeSet::new();
        while cur > 1 && seen.insert(cur) && parts.len() < 32 {
            let Some(obj) = objects.get(&cur) else {
                break;
            };
            parts.push(obj.name.clone());
            cur = obj.parent;
        }
        parts.reverse();
        parts.join("/")
    };

    let mut entries = Vec::new();
    let mut used = 0usize;
    for (&obj_id, obj) in &objects {
        if entries.len() >= max_files {
            break;
        }
        if obj.parent == 4 || obj.parent == 3 || obj.name == "lost+found" {
            // Skip deleted/unlinked pseudo-dirs if empty
            if obj.parent == 4 || obj.parent == 3 {
                continue;
            }
        }
        let path = resolve_path(obj_id, &objects);
        if path.is_empty() {
            continue;
        }
        match obj.obj_type {
            3 => entries.push(FsEntry {
                path,
                is_dir: true,
                symlink: None,
                size: 0,
                data: Vec::new(),
            }),
            2 => entries.push(FsEntry {
                path,
                is_dir: false,
                symlink: (!obj.alias.is_empty()).then_some(obj.alias.clone()),
                size: 0,
                data: Vec::new(),
            }),
            1 => {
                let mut data = Vec::new();
                for ((c_obj, _), (_, _, slice)) in chunks.range((obj_id, 1)..=(obj_id, u32::MAX)) {
                    if *c_obj != obj_id || used.saturating_add(data.len() + slice.len()) > max_bytes
                    {
                        break;
                    }
                    data.extend_from_slice(slice);
                }
                if obj.file_size > 0 && data.len() > obj.file_size {
                    data.truncate(obj.file_size);
                }
                used = used.saturating_add(data.len());
                entries.push(FsEntry {
                    path,
                    is_dir: false,
                    symlink: None,
                    size: data.len(),
                    data,
                });
            }
            _ => {}
        }
    }
    Ok(entries)
}

/// Unwrap compressed / concatenated Linux initramfs CPIO archives (`newc`/`crc`) using existing pure-Rust codecs.
pub fn parse_initramfs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    if bytes.starts_with(b"070701") || bytes.starts_with(b"070702") {
        // Handle concatenated CPIOs (e.g., microcode + main initramfs)
        let mut all = Vec::new();
        let mut cursor = 0usize;
        let mut used = 0usize;
        while cursor + 110 <= bytes.len() && all.len() < max_files {
            while cursor < bytes.len() && bytes[cursor] == 0 {
                cursor += 1;
            }
            if cursor + 110 > bytes.len() {
                break;
            }
            if !bytes[cursor..].starts_with(b"070701") && !bytes[cursor..].starts_with(b"070702") {
                if let Some(codec) = Compression::detect(&bytes[cursor..]) {
                    let expanded = decompress::decompress(
                        codec,
                        &bytes[cursor..],
                        max_bytes.saturating_sub(used),
                    )?;
                    let more = fs::parse_cpio_newc(
                        &expanded,
                        max_files - all.len(),
                        max_bytes.saturating_sub(used),
                    )?;
                    all.extend(more);
                }
                break;
            }
            let chunk = fs::parse_cpio_newc(
                &bytes[cursor..],
                max_files - all.len(),
                max_bytes.saturating_sub(used),
            )?;
            used = used.saturating_add(chunk.iter().map(|e| e.data.len()).sum::<usize>());
            all.extend(chunk);
            if let Some(trailer) = memmem::find(&bytes[cursor..], b"TRAILER!!!") {
                let after = cursor + trailer + 11;
                cursor = (after + 3) & !3;
            } else {
                break;
            }
        }
        if !all.is_empty() {
            return Ok(all);
        }
    }
    let codec = Compression::detect(bytes).ok_or("Not a CPIO or compressed initramfs stream.")?;
    let expanded = decompress::decompress(codec, bytes, max_bytes)?;
    fs::parse_cpio_newc(&expanded, max_files, max_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sanitize_symlink_target_rejects_escape_and_absolute_targets() {
        assert!(sanitize_symlink_target(Path::new("escape_link"), "../../etc/passwd").is_err());
        assert!(sanitize_symlink_target(Path::new("a/b/esc"), "../../../etc/shadow").is_err());
        assert!(sanitize_symlink_target(Path::new("bin/abs"), "/etc/shadow").is_err());
        assert!(sanitize_symlink_target(Path::new("bin/win"), "\\etc\\passwd").is_err());
        assert!(sanitize_symlink_target(Path::new("bin/drv"), "C:\\Windows\\win.ini").is_err());
        assert!(sanitize_symlink_target(Path::new("bin/empty"), "").is_err());
        assert!(sanitize_symlink_target(Path::new("bin/nul"), "foo\0bar").is_err());

        assert_eq!(
            sanitize_symlink_target(Path::new("bin/sh"), "busybox").as_deref(),
            Ok("busybox")
        );
        assert_eq!(
            sanitize_symlink_target(Path::new("lib/foo.so"), "foo.so.1").as_deref(),
            Ok("foo.so.1")
        );
        assert_eq!(
            sanitize_symlink_target(Path::new("usr/bin/sh"), "../../bin/busybox").as_deref(),
            Ok("../../bin/busybox")
        );
    }

    #[test]
    fn write_entries_skips_unsafe_symlinks_and_preserves_safe_ones() {
        let dir = tempfile::tempdir().unwrap();
        let entries = vec![
            FsEntry {
                path: "bin/busybox".into(),
                is_dir: false,
                symlink: None,
                size: 4,
                data: b"busy".to_vec(),
            },
            FsEntry {
                path: "bin/sh".into(),
                is_dir: false,
                symlink: Some("busybox".into()),
                size: 0,
                data: Vec::new(),
            },
            FsEntry {
                path: "escape_link".into(),
                is_dir: false,
                symlink: Some("../../etc/passwd".into()),
                size: 0,
                data: Vec::new(),
            },
            FsEntry {
                path: "pwn".into(),
                is_dir: false,
                symlink: Some("/tmp/pwn".into()),
                size: 0,
                data: Vec::new(),
            },
            FsEntry {
                path: "a/b/nested".into(),
                is_dir: false,
                symlink: Some("../../../etc/shadow".into()),
                size: 0,
                data: Vec::new(),
            },
        ];
        let mut warnings = Vec::new();
        let metas =
            write_entries_to_dir_with_warnings(&entries, dir.path(), &mut warnings).unwrap();
        assert_eq!(warnings.len(), 3, "expected 3 warnings, got {warnings:?}");
        assert!(dir.path().join("escape_link").symlink_metadata().is_err());
        assert!(dir.path().join("pwn").symlink_metadata().is_err());
        assert!(dir.path().join("a/b/nested").symlink_metadata().is_err());
        assert_eq!(
            std_fs::read_link(dir.path().join("bin/sh")).unwrap(),
            Path::new("busybox")
        );
        assert_eq!(metas.iter().filter(|m| m.symlink.is_some()).count(), 1);
    }
}
