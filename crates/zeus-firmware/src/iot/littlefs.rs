//! LittleFS volume detection and read-only extraction.
//!
//! Implements the littlefs v2 on-disk format as specified in the reference
//! SPEC.md: metadata pairs of two blocks, a revision-counted append log per
//! block, and XOR-chained 32-bit tags (`tag = BE32(raw) ^ previous_tag`).
//! The superblock is an ordinary metadata pair entry
//! (`LFS_MKTAG(LFS_TYPE_SUPERBLOCK=0x0ff, 0, 8)` with data `"littlefs"`)
//! followed by an inline struct carrying the geometry. Directories chain via
//! `LFS_TYPE_TAIL` entries; children are `NAME` plus one of `DIRSTRUCT`
//! (subdirectory pair), `CTZSTRUCT` (`{head, size}` block pointer) or
//! `INLINESTRUCT` (small inline files).

use crate::fs::FsEntry;
use memchr::memmem;

/// Magic data stored with the `LFS_TYPE_SUPERBLOCK` tag.
const SB_MAGIC: &[u8; 8] = b"littlefs";

const T_NAME: u16 = 0x000;
const T_STRUCT_DIR: u16 = 0x200;
const T_INLINE: u16 = 0x201;
const T_CTZ: u16 = 0x202;
const T_TAIL: u16 = 0x600;
/// littlefs v2 writes files as `LFS_TYPE_REG` (0x1) and directories as
/// `LFS_TYPE_DIR` (0x2); the bare `LFS_TYPE_NAME` (0x0) is the v1/base form.
const T_REG: u16 = 0x001;
const T_DIR: u16 = 0x002;
const T_SUPERBLOCK: u16 = 0x0ff;

#[derive(Clone, Debug)]
pub struct LittleFsInfo {
    pub offset: usize,
    pub version: u32,
    pub block_size: usize,
    pub block_count: usize,
    pub name_max: u32,
    pub file_max: u32,
    pub attr_max: u32,
}

impl LittleFsInfo {
    pub fn volume_size(&self) -> usize {
        self.block_size.saturating_mul(self.block_count)
    }
}

fn le32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_le_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn be32(b: &[u8], off: usize) -> Option<u32> {
    Some(u32::from_be_bytes(b.get(off..off + 4)?.try_into().ok()?))
}

fn tag_type(tag: u32) -> u16 {
    ((tag >> 20) & 0x7ff) as u16
}

fn tag_id(tag: u32) -> u16 {
    ((tag >> 10) & 0x3ff) as u16
}

fn tag_size(tag: u32) -> usize {
    (tag & 0x3ff) as usize
}

/// One parsed metadata entry (tag already XOR-decoded).
struct MetaEntry {
    tag: u32,
    data: Vec<u8>,
}

/// littlefs's own CRC-32 (reflected, no final inversion) — `zlib`/`crc32fast`
/// differ by the final XOR, which matters because the on-disk `dcrc` is the
/// raw running value.
fn lfs_crc(mut crc: u32, data: &[u8]) -> u32 {
    const RT: [u32; 16] = [
        0x0000_0000,
        0x1db7_1064,
        0x3b6e_20c8,
        0x26d9_30ac,
        0x76dc_4190,
        0x6b6b_51f4,
        0x4db2_6158,
        0x5005_713c,
        0xedb8_8320,
        0xf00f_9344,
        0xd6d6_a3e8,
        0xcb61_b38c,
        0x9b64_c2b0,
        0x86d3_d2d4,
        0xa00a_e278,
        0xbdbd_f21c,
    ];
    for &byte in data {
        crc = (crc >> 4) ^ RT[((crc ^ u32::from(byte)) & 0xf) as usize];
        crc = (crc >> 4) ^ RT[((crc ^ (u32::from(byte) >> 4)) & 0xf) as usize];
    }
    crc
}

/// On-disk size of a tag entry: the 4-byte tag word plus payload padded to a
/// 4-byte boundary. Delete markers store `size - 1`, so they must not be
/// padded the usual way.
fn tag_dsize(tag: u32) -> usize {
    let is_delete = ((tag << 22) as i32 >> 22) == -1;
    4 + (tag.wrapping_add(is_delete as u32) & 0x3ff) as usize
}

/// Parse the append log of one metadata block, mirroring littlefs's
/// `lfs_dir_fetchmatch`: the XOR chain runs over raw big-endian tag words, the
/// commit CRC covers the revision, every raw tag word, and every entry's
/// padded payload, and the chain's parity bit flips at each validated CRC tag.
/// Returns the revision and the entries of the final (latest) valid commit.
fn parse_meta_block(bytes: &[u8], off: usize, block_size: usize) -> Option<(u32, Vec<MetaEntry>)> {
    let rev = le32(bytes, off)?;
    let end = off.checked_add(block_size)?.min(bytes.len());
    let mut ptag: u32 = 0xffff_ffff;
    let mut crc = lfs_crc(0xffff_ffff, &rev.to_le_bytes());
    // A block is an append log of commits; every validated commit's entries
    // are returned in order so callers can fold them (later commits
    // overwrite earlier ones), exactly like `lfs_dir_fetchmatch` merges the
    // best tag per entry.
    let mut entries: Vec<MetaEntry> = Vec::new();
    let mut pos = off + 4;
    loop {
        if pos + 4 > end {
            break;
        }
        let raw = be32(bytes, pos)?;
        crc = lfs_crc(crc, &raw.to_be_bytes());
        let tag = raw ^ ptag;
        // The valid bit must be clear after the XOR chain; erased storage
        // (0xff..) or a torn write trips it.
        if tag & 0x8000_0000 != 0 {
            break;
        }
        let dsize = tag_dsize(tag);
        let data_off = pos + 4;
        if pos + dsize > end {
            break;
        }
        ptag = tag;

        let type2 = ((tag >> 20) & 0x780) as u16;
        if type2 == 0x500 {
            // CRC tag: closes the commit. The CRC covers the revision, every
            // raw tag word, and every preceding entry payload — but not this
            // tag's own payload. The size field encodes the padding up to
            // the next program boundary, so advancing by the tag's full
            // dsize lands on the next commit (or on erased storage).
            let dcrc = le32(bytes, data_off)?;
            if crc != dcrc {
                break;
            }
            ptag ^= ((tag >> 20) & 1) << 31;
            crc = 0xffff_ffff;
        } else {
            let payload = &bytes[data_off..data_off + dsize - 4];
            let data = &payload[..(dsize - 4).min(tag_size(tag))];
            crc = lfs_crc(crc, payload);
            entries.push(MetaEntry {
                tag,
                data: data.to_vec(),
            });
        }
        pos += dsize;
    }
    Some((rev, entries))
}

/// Parse a metadata pair, preferring the copy with the higher revision.
fn parse_meta_pair(
    bytes: &[u8],
    vol: usize,
    block_size: usize,
    pair: [u32; 2],
) -> Option<(u32, Vec<MetaEntry>)> {
    let mut best: Option<(u32, Vec<MetaEntry>)> = None;
    for &blk in &pair {
        let off = vol.checked_add(usize::try_from(blk).ok()?.checked_mul(block_size)?)?;
        if off + block_size > bytes.len() {
            continue;
        }
        if let Some(candidate) = parse_meta_block(bytes, off, block_size) {
            let better = best
                .as_ref()
                .map(|(prev, _)| (*prev as i32).wrapping_sub(candidate.0 as i32) < 0)
                .unwrap_or(true);
            if better && !candidate.1.is_empty() {
                best = Some(candidate);
            }
        }
    }
    best.filter(|(_, entries)| !entries.is_empty())
}

/// Validate an inline-struct superblock payload at `data`.
fn check_superblock(data: &[u8]) -> Option<(u32, u32, u32, u32, u32, u32)> {
    if data.len() < 24 {
        return None;
    }
    let version = le32(data, 0)?;
    let block_size = le32(data, 4)?;
    let block_count = le32(data, 8)?;
    let name_max = le32(data, 12)?;
    let file_max = le32(data, 16)?;
    let attr_max = le32(data, 20)?;
    // Geometry sanity: power-of-two block size in a plausible range and a
    // non-zero block count. This rejects scattered magic-string hits.
    if !(256..=(1 << 20)).contains(&block_size) || !block_size.is_power_of_two() || block_count == 0
    {
        return None;
    }
    if !(16..=255).contains(&name_max) || file_max == 0 || attr_max > (1 << 20) {
        return None;
    }
    Some((
        version,
        block_size,
        block_count,
        name_max,
        file_max,
        attr_max,
    ))
}

/// Locate every LittleFS volume in `bytes`, scanning for the raw
/// superblock-tag pattern `BE32(0xffff_ffff ^ MKTAG(SUPERBLOCK,0,8))`.
pub fn find_littlefs_volumes(bytes: &[u8]) -> Vec<LittleFsInfo> {
    let sb_tag = (T_SUPERBLOCK as u32) << 20 | 8;
    let raw = !(sb_tag & 0x7fff_ffff);
    let pattern = raw.to_be_bytes();
    let mut out = Vec::new();
    for hit in memmem::find_iter(bytes, &pattern) {
        // The tag sits 4 bytes after the revision count.
        let Some(tag_off) = hit.checked_sub(4) else {
            continue;
        };
        let Some(info) = read_superblock_at(bytes, tag_off) else {
            continue;
        };
        if !out.iter().any(|v: &LittleFsInfo| v.offset == info.offset) {
            out.push(info);
        }
        if out.len() >= 8 {
            break;
        }
    }
    out
}

/// Parse the `SUPERBLOCK("littlefs") + INLINESTRUCT(24)` pair at `tag_off`.
fn read_superblock_at(bytes: &[u8], tag_off: usize) -> Option<LittleFsInfo> {
    let entries = parse_meta_block(bytes, tag_off.saturating_sub(4), 4096.min(bytes.len()))?.1;
    let mut magic: Option<&MetaEntry> = None;
    let mut geo: Option<&MetaEntry> = None;
    for e in &entries {
        let t = tag_type(e.tag);
        let id = tag_id(e.tag);
        if t == T_SUPERBLOCK && id == 0 && tag_size(e.tag) == SB_MAGIC.len() {
            magic = Some(e);
        } else if t == T_INLINE && id == 0 && tag_size(e.tag) >= 24 {
            geo = Some(e);
        }
    }
    let magic = magic?;
    if magic.data != SB_MAGIC {
        return None;
    }
    let geo = geo?;
    let (version, block_size, block_count, name_max, file_max, attr_max) =
        check_superblock(&geo.data)?;
    // The volume must fit in the enclosing image.
    let vol_size = (block_size as usize).checked_mul(usize::try_from(block_count).ok()?)?;
    if tag_off + vol_size > bytes.len() {
        return None;
    }
    Some(LittleFsInfo {
        offset: tag_off.saturating_sub(4),
        version,
        block_size: block_size as usize,
        block_count: block_count as usize,
        name_max,
        file_max,
        attr_max,
    })
}

/// Accumulated state of one directory while merging commits/tails.
#[derive(Default)]
struct DirChild {
    name: Option<Vec<u8>>,
    dir_pair: Option<[u32; 2]>,
    inline: Option<Vec<u8>>,
    ctz: Option<(u32, u32)>,
}

/// SPLICE tags (type family 0x4xx) shift the logical ids of later entries:
/// CREATE adds one, DELETE removes one. The reference reader resolves every
/// logical id by scanning the log backwards and adjusting for these tags.
fn is_splice(tag: u32) -> bool {
    tag_type(tag) & 0x700 == 0x400
}

fn splice_delta(tag: u32) -> i64 {
    ((tag >> 20) & 0xff) as i8 as i64
}

fn is_delete_marker(tag: u32) -> bool {
    ((tag << 22) as i32 >> 22) == -1
}

/// Reconstruct the logical directory entries of one metadata block, mirroring
/// `lfs_dir_read_` + `lfs_dir_getinfo`: count the entries by folding the log
/// forward, then resolve each logical id with a backwards scan that adjusts
/// for CREATE/DELETE splice tags. The root pair reserves id 0 for the
/// superblock geometry, so callers pass `skip_id0` for it.
fn resolve_dir_entries(entries: &[MetaEntry], skip_id0: bool) -> Vec<DirChild> {
    let mut count: i64 = 0;
    for e in entries {
        let t = tag_type(e.tag);
        let id = tag_id(e.tag) as i64;
        if t == T_NAME || t == T_REG || t == T_DIR {
            if id >= count {
                count = id + 1;
            }
        } else if is_splice(e.tag) {
            count = (count + splice_delta(e.tag)).max(0);
        }
    }

    let mut out = Vec::new();
    for logical in if skip_id0 { 1 } else { 0 }..count {
        // Name lookup: last non-splice entry whose high type bits are zero
        // (NAME/REG/DIR all match under the reference's 0x780 mask) and whose
        // id equals the logical id adjusted by preceding splices.
        let mut gdiff: i64 = 0;
        let mut name: Option<Vec<u8>> = None;
        for e in entries.iter().rev() {
            if is_splice(e.tag) {
                if tag_id(e.tag) as i64 <= logical - gdiff {
                    gdiff += splice_delta(e.tag);
                }
                continue;
            }
            if (e.tag >> 27) & 0xf != 0 || tag_id(e.tag) as i64 != logical - gdiff {
                continue;
            }
            if is_delete_marker(e.tag) {
                break;
            }
            name = Some(e.data.clone());
            break;
        }
        let Some(name) = name else { continue };

        // Struct lookup: same scan restricted to the STRUCT family
        // (DIRSTRUCT/INLINE/CTZ under the reference's 0x700 mask).
        let mut gdiff: i64 = 0;
        let mut found: Option<(u16, Vec<u8>)> = None;
        for e in entries.iter().rev() {
            if is_splice(e.tag) {
                if tag_id(e.tag) as i64 <= logical - gdiff {
                    gdiff += splice_delta(e.tag);
                }
                continue;
            }
            if (e.tag >> 28) & 7 != 2 || tag_id(e.tag) as i64 != logical - gdiff {
                continue;
            }
            if is_delete_marker(e.tag) {
                break;
            }
            found = Some((tag_type(e.tag), e.data.clone()));
            break;
        }
        let Some((t, data)) = found else { continue };

        let mut child = DirChild {
            name: Some(name),
            ..Default::default()
        };
        match t {
            T_STRUCT_DIR if data.len() >= 8 => {
                child.dir_pair = Some([
                    le32(&data, 0).unwrap_or(u32::MAX),
                    le32(&data, 4).unwrap_or(u32::MAX),
                ]);
            }
            T_INLINE => child.inline = Some(data),
            T_CTZ if data.len() >= 8 => {
                child.ctz = Some((
                    le32(&data, 0).unwrap_or(u32::MAX),
                    le32(&data, 4).unwrap_or(0),
                ));
            }
            _ => {}
        }
        if child.dir_pair.is_none() && child.inline.is_none() && child.ctz.is_none() {
            continue;
        }
        out.push(child);
    }
    out
}

/// Read file contents for a child: inline data or the CTZ block pointer.
fn read_file_data(
    bytes: &[u8],
    vol: &LittleFsInfo,
    child: &DirChild,
    cap: usize,
) -> Option<Vec<u8>> {
    if let Some(inline) = &child.inline {
        return Some(inline.clone());
    }
    let (head, size) = child.ctz?;
    let size = usize::try_from(size).ok()?.min(cap);
    let off = vol
        .offset
        .checked_add(usize::try_from(head).ok()?.checked_mul(vol.block_size)?)?;
    let end = off.checked_add(size)?.min(bytes.len());
    let raw = bytes.get(off..end)?;
    // Decompress when the payload carries a well-known compression magic;
    // plain (uncompressed) is the littlefs default.
    decompress_payload(raw)
}

fn decompress_payload(raw: &[u8]) -> Option<Vec<u8>> {
    use std::io::Read;
    // Magic-based detection is a heuristic: littlefs stores CTZ payloads
    // uncompressed by default, so a coincidental magic (raw data can start
    // with 0x78 0x01) must fall through to the raw bytes instead of failing
    // the whole read.
    if raw.len() >= 2 && raw[0] == 0x1f && raw[1] == 0x8b {
        let mut d = flate2::read::GzDecoder::new(raw);
        let mut out = Vec::new();
        if d.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    if raw.len() >= 2 && raw[0] == 0x78 && matches!(raw[1], 0x01 | 0x5e | 0x9c | 0xda) {
        let mut d = flate2::read::ZlibDecoder::new(raw);
        let mut out = Vec::new();
        if d.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    if raw.len() >= 4
        && raw[..4] == [0x28, 0xb5, 0x2f, 0xfd]
        && let Ok(mut d) = ruzstd::decoding::StreamingDecoder::new(raw)
    {
        let mut out = Vec::new();
        if d.read_to_end(&mut out).is_ok() && !out.is_empty() {
            return Some(out);
        }
    }
    Some(raw.to_vec())
}

fn sanitize_name(raw: &[u8]) -> Option<String> {
    let end = raw.iter().position(|b| *b == 0).unwrap_or(raw.len());
    let name = std::str::from_utf8(&raw[..end]).ok()?;
    if name.is_empty() || name == "." || name == ".." {
        return None;
    }
    Some(name.to_owned())
}

/// Walk the LittleFS volume rooted at the superblock pair and return every
/// file as a [`FsEntry`].
pub fn read_littlefs_entries(
    bytes: &[u8],
    vol: &LittleFsInfo,
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let mut out = Vec::new();
    let mut total = 0usize;
    // The superblock pair anchors the root directory (blocks {0, 1}).
    let mut stack: Vec<([u32; 2], String, usize)> = vec![([0, 1], String::new(), 0)];
    let mut visited_pairs: Vec<[u32; 2]> = Vec::new();
    while let Some((pair, prefix, depth)) = stack.pop() {
        if depth > 8 || visited_pairs.len() > 512 {
            break;
        }
        if visited_pairs.contains(&pair) {
            continue;
        }
        visited_pairs.push(pair);
        let mut tail = pair;
        let mut children: Vec<DirChild> = Vec::new();
        let mut hops = 0;
        while let Some((_rev, entries)) = parse_meta_pair(bytes, vol.offset, vol.block_size, tail) {
            // The root pair reserves entry id 0 for the superblock geometry.
            children.extend(resolve_dir_entries(&entries, hops == 0 && pair == [0, 1]));
            // Follow the directory tail chain — but only a HARDTAIL (type
            // 0x601, split bit set) actually extends the directory. A
            // SOFTTAIL (0x600) is a placeholder recorded when a sibling
            // directory was created (its pair is "stolen" as a prospective
            // tail), and following it would merge unrelated entries in.
            let next = entries
                .iter()
                .rev()
                .find(|e| tag_type(e.tag) == T_TAIL && (e.tag >> 20) & 1 == 1 && e.data.len() >= 8)
                .map(|e| {
                    [
                        le32(&e.data, 0).unwrap_or(u32::MAX),
                        le32(&e.data, 4).unwrap_or(u32::MAX),
                    ]
                });
            match next {
                Some([a, b])
                    if hops < 64
                        && (a != u32::MAX || b != u32::MAX)
                        && usize::try_from(a).is_ok_and(|v| v < vol.block_count)
                        && usize::try_from(b).is_ok_and(|v| v < vol.block_count)
                        && [a, b] != tail =>
                {
                    tail = [a, b];
                    hops += 1;
                }
                _ => break,
            }
        }
        if std::env::var_os("LFS_DEBUG").is_some() {
            println!(
                "walk pair={pair:?} prefix={prefix:?} children={:?}",
                children
                    .iter()
                    .map(|c| format!(
                        "name={:?},dir={:?},inline={:?},ctz={:?}",
                        c.name,
                        c.dir_pair,
                        c.inline.is_some(),
                        c.ctz
                    ))
                    .collect::<Vec<_>>()
            );
        }
        for child in children.iter() {
            let Some(raw_name) = child.name.as_deref() else {
                continue;
            };
            let Some(name) = sanitize_name(raw_name) else {
                continue;
            };
            let path = if prefix.is_empty() {
                name.clone()
            } else {
                format!("{prefix}/{name}")
            };
            if let Some(sub) = child.dir_pair {
                if sub[0] == u32::MAX && sub[1] == u32::MAX {
                    continue;
                }
                out.push(FsEntry {
                    path: path.clone(),
                    is_dir: true,
                    symlink: None,
                    size: 0,
                    data: Vec::new(),
                });
                stack.push((sub, path, depth + 1));
                continue;
            }
            if child.inline.is_none() && child.ctz.is_none() {
                continue;
            }
            if out.len() >= max_files {
                continue;
            }
            let cap = max_bytes.saturating_sub(total);
            let Some(data) = read_file_data(bytes, vol, child, cap) else {
                continue;
            };
            total += data.len();
            out.push(FsEntry {
                path,
                is_dir: false,
                symlink: None,
                size: data.len(),
                data,
            });
        }
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mktag(type1: u16, id: u16, size: usize) -> u32 {
        ((type1 as u32) << 20) | ((id as u32) << 10) | (size as u32)
    }

    /// Build a minimal valid littlefs v2 image: one SB pair {0,1} with an
    /// inline file, in a `block_size`-sized volume of `blocks` blocks.
    fn build_image(block_size: usize, blocks: usize) -> Vec<u8> {
        let mut img = vec![0xffu8; block_size * blocks];
        let write_pair = |img: &mut Vec<u8>, pair: [usize; 2]| {
            // Entries: SB magic, SB geometry, NAME(1), INLINESTRUCT(1).
            let name = b"hi.txt\0";
            let file = b"abc";
            let mut entries: Vec<(u32, Vec<u8>)> = vec![
                (mktag(T_SUPERBLOCK, 0, 8), SB_MAGIC.to_vec()),
                (
                    mktag(T_INLINE, 0, 24),
                    [
                        (0x0002_0000u32).to_le_bytes(), // version 0x00020000
                        (block_size as u32).to_le_bytes(),
                        (blocks as u32).to_le_bytes(),
                        32u32.to_le_bytes(),
                        0xffff_ffffu32.to_le_bytes(),
                        0x3fau32.to_le_bytes(),
                    ]
                    .concat(),
                ),
                (mktag(T_NAME, 1, name.len()), name.to_vec()),
                (mktag(T_INLINE, 1, file.len()), file.to_vec()),
            ];
            // CRC-terminate the single commit exactly the way the reference
            // writer does: littlefs CRC over the revision, every raw tag word,
            // and every entry payload padded to a 4-byte boundary.
            let mut crc = lfs_crc(0xffff_ffff, &1u32.to_le_bytes());
            let mut ptag: u32 = 0xffff_ffff;
            let mut tagged = Vec::new();
            for (tag, data) in entries.drain(..) {
                let raw = (tag & 0x7fff_ffff) ^ ptag;
                crc = lfs_crc(crc, &raw.to_be_bytes());
                crc = lfs_crc(crc, &data);
                tagged.push(raw.to_be_bytes().to_vec());
                tagged.push(data.clone());
                ptag = tag & 0x7fff_ffff;
            }
            let crc_tag = mktag(0x500, 0, 4);
            let crc_raw = (crc_tag & 0x7fff_ffff) ^ ptag;
            crc = lfs_crc(crc, &crc_raw.to_be_bytes());
            tagged.push(crc_raw.to_be_bytes().to_vec());
            tagged.push(crc.to_le_bytes().to_vec());

            for &blk in &pair {
                let base = blk * block_size;
                img[base..base + 4].copy_from_slice(&1u32.to_le_bytes());
                let mut pos = base + 4;
                for chunk in &tagged {
                    img[pos..pos + chunk.len()].copy_from_slice(chunk);
                    pos += chunk.len();
                }
            }
        };
        write_pair(&mut img, [0, 1]);
        img
    }

    #[test]
    fn detects_and_reads_a_minimal_littlefs_volume() {
        let img = build_image(512, 8);
        let vols = find_littlefs_volumes(&img);
        assert_eq!(vols.len(), 1, "{vols:?}");
        let vol = &vols[0];
        assert_eq!(vol.offset, 0);
        assert_eq!(vol.version, 0x0002_0000);
        assert_eq!(vol.block_size, 512);
        assert_eq!(vol.block_count, 8);
        let entries = read_littlefs_entries(&img, vol, 64, 1 << 20).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "hi.txt");
        assert_eq!(entries[0].data, b"abc");
    }

    #[test]
    #[ignore]
    fn debug_corpus() {
        let path = std::env::var("LFS_CORPUS").unwrap();
        let bytes = std::fs::read(path).unwrap();
        let vols = find_littlefs_volumes(&bytes);
        println!("vols: {vols:?}");
        for vol in &vols {
            match read_littlefs_entries(&bytes, vol, 8192, 128 * 1024 * 1024) {
                Ok(entries) => {
                    for e in &entries {
                        println!("{} dir={} size={}", e.path, e.is_dir, e.size);
                    }
                    println!("total {}", entries.len());
                }
                Err(e) => println!("err: {e}"),
            }
        }
    }

    #[test]
    fn garbage_images_have_no_littlefs_volume() {
        // "littlefs" strings in .rodata must not produce a volume without a
        // validated superblock pair.
        let mut img = vec![0u8; 0x3000];
        img[0x100..0x108].copy_from_slice(b"littlefs");
        img[0x2000..0x2008].copy_from_slice(b"littlefs");
        assert!(find_littlefs_volumes(&img).is_empty());
    }
}
