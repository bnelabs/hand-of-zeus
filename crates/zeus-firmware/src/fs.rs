//! Pure-Rust filesystem, archive, and partition-table parsers for firmware extraction:
//! SquashFS (`backhand` + pure-Rust gzip/lz4/xz/lzma/zstd), CPIO (`newc`), POSIX TAR (`ustar`),
//! FAT12/16/32, EXT2/3/4, UEFI PI Firmware File System (`_FVH`), and GPT/MBR.

use backhand::{FilesystemReader, InnerNode};
use flate2::read::ZlibDecoder;
use memchr::memmem;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Cursor, Read};

struct PureRustSquashfsCompressor;

static PURE_RUST_SQUASHFS_COMPRESSOR: PureRustSquashfsCompressor = PureRustSquashfsCompressor;

impl backhand::traits::CompressionAction for PureRustSquashfsCompressor {
    type Error = backhand::BackhandError;
    type Compressor = backhand::v4::compressor::Compressor;
    type FilesystemCompressor = backhand::v4::filesystem::writer::FilesystemCompressor;
    type SuperBlock = backhand::v4::squashfs::SuperBlock;

    fn decompress(
        &self,
        bytes: &[u8],
        out: &mut Vec<u8>,
        compressor: Self::Compressor,
    ) -> Result<(), Self::Error> {
        use backhand::v4::compressor::Compressor;
        match compressor {
            Compressor::Uncompressed => {
                out.extend_from_slice(bytes);
                Ok(())
            }
            Compressor::Gzip => {
                let mut dec = flate2::read::ZlibDecoder::new(bytes);
                dec.read_to_end(out)?;
                Ok(())
            }
            Compressor::Lz4 => {
                out.resize(out.capacity().max(64 * 1024), 0u8);
                let out_size =
                    lz4_flex::decompress_into(bytes, out.as_mut_slice()).map_err(|e| {
                        backhand::BackhandError::StdIo(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("lz4 decompression: {e}"),
                        ))
                    })?;
                out.truncate(out_size);
                Ok(())
            }
            Compressor::Xz => {
                let start = out.len();
                match lzma_rs::xz_decompress(&mut Cursor::new(bytes), out) {
                    Ok(()) => Ok(()),
                    Err(e) => {
                        out.truncate(start);
                        crate::iot::xz_bcj::decompress_xz_with_bcj(bytes, out).map_err(|_| {
                            backhand::BackhandError::StdIo(std::io::Error::new(
                                std::io::ErrorKind::InvalidData,
                                format!("xz decompression: {e}"),
                            ))
                        })
                    }
                }
            }
            Compressor::Lzma => {
                lzma_rs::lzma_decompress(&mut Cursor::new(bytes), out).map_err(|e| {
                    backhand::BackhandError::StdIo(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("lzma decompression: {e}"),
                    ))
                })
            }
            Compressor::Zstd => {
                let mut dec =
                    ruzstd::decoding::StreamingDecoder::new(Cursor::new(bytes)).map_err(|e| {
                        backhand::BackhandError::StdIo(std::io::Error::new(
                            std::io::ErrorKind::InvalidData,
                            format!("zstd header: {e}"),
                        ))
                    })?;
                dec.read_to_end(out)?;
                Ok(())
            }
            Compressor::Lzo => {
                let cap = out.capacity().clamp(64 * 1024, 16 * 1024 * 1024);
                let decoded = crate::lzo::decompress_lzo1x(bytes, 0, cap).map_err(|e| {
                    backhand::BackhandError::StdIo(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        format!("lzo1x decompression: {e}"),
                    ))
                })?;
                out.extend_from_slice(&decoded);
                Ok(())
            }
        }
    }

    fn compress(
        &self,
        _bytes: &[u8],
        _fc: Self::FilesystemCompressor,
        _block_size: u32,
    ) -> Result<Vec<u8>, Self::Error> {
        Err(backhand::BackhandError::UnsupportedCompression(
            "SquashFS re-compression is read-only".into(),
        ))
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FsEntry {
    pub path: String,
    pub is_dir: bool,
    pub symlink: Option<String>,
    pub size: usize,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PartitionEntry {
    pub index: usize,
    pub name: String,
    pub kind: String,
    pub start_offset: u64,
    pub size_bytes: u64,
}

pub(crate) fn pure_rust_squashfs_kind(bytes: &[u8]) -> backhand::kind::Kind {
    if bytes.starts_with(b"sqsh") {
        backhand::kind::Kind::new_v4_with_const(
            &PURE_RUST_SQUASHFS_COMPRESSOR,
            backhand::kind::BE_V4_0,
        )
    } else {
        backhand::kind::Kind::new_v4(&PURE_RUST_SQUASHFS_COMPRESSOR)
    }
}

/// Extract files from a SquashFS 4.0 image in pure Rust via `backhand` with full
/// gzip, lz4, xz, lzma, and zstd codec support.
pub fn parse_squashfs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let kind = pure_rust_squashfs_kind(bytes);
    let reader = FilesystemReader::from_reader_with_offset_and_kind(Cursor::new(bytes), 0, kind)
        .map_err(|e| format!("SquashFS parse error: {e}"))?;
    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    for node in reader.files() {
        if entries.len() >= max_files {
            break;
        }
        let path = node.fullpath.to_string_lossy().into_owned();
        match &node.inner {
            InnerNode::Dir(_) => {
                entries.push(FsEntry {
                    path,
                    is_dir: true,
                    symlink: None,
                    size: 0,
                    data: Vec::new(),
                });
            }
            InnerNode::Symlink(sym) => {
                entries.push(FsEntry {
                    path,
                    is_dir: false,
                    symlink: Some(sym.link.to_string_lossy().into_owned()),
                    size: 0,
                    data: Vec::new(),
                });
            }
            InnerNode::File(file_handle) => {
                let mut file_reader = reader.file(file_handle).reader();
                let mut data = Vec::new();
                let remaining = max_bytes.saturating_sub(total_bytes);
                let _ = file_reader
                    .by_ref()
                    .take(remaining as u64)
                    .read_to_end(&mut data);
                total_bytes = total_bytes.saturating_add(data.len());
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

/// Parse SVR4 `newc` / `crc` CPIO archives (`070701` / `070702`, common in Linux initramfs).
pub fn parse_cpio_newc(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let mut cursor = 0usize;
    let mut entries = Vec::new();
    let mut total_bytes = 0usize;

    while cursor + 110 <= bytes.len() && entries.len() < max_files {
        let magic = &bytes[cursor..cursor + 6];
        if magic != b"070701" && magic != b"070702" {
            if entries.is_empty() {
                return Err("Not a CPIO newc archive.".into());
            }
            break;
        }
        let mode = parse_hex8(&bytes[cursor + 14..cursor + 22])?;
        let filesize = parse_hex8(&bytes[cursor + 54..cursor + 62])? as usize;
        let namesize = parse_hex8(&bytes[cursor + 94..cursor + 102])? as usize;
        let name_start = cursor + 110;
        let name_end = name_start
            .checked_add(namesize)
            .filter(|&e| e <= bytes.len())
            .ok_or("Truncated CPIO filename.")?;
        let raw_name = &bytes[name_start..name_end];
        let name =
            String::from_utf8_lossy(raw_name.strip_suffix(b"\0").unwrap_or(raw_name)).into_owned();
        let data_start = align4(name_end);
        let data_end = data_start
            .checked_add(filesize)
            .filter(|&e| e <= bytes.len())
            .ok_or("Truncated CPIO file payload.")?;
        if name == "TRAILER!!!" {
            break;
        }
        let is_dir = (mode & 0o170000) == 0o040000;
        let is_symlink = (mode & 0o170000) == 0o120000;
        let payload = &bytes[data_start..data_end];
        let (symlink, data) = if is_symlink {
            (
                Some(String::from_utf8_lossy(payload).into_owned()),
                Vec::new(),
            )
        } else if !is_dir && total_bytes.saturating_add(payload.len()) <= max_bytes {
            total_bytes += payload.len();
            (None, payload.to_vec())
        } else {
            (None, Vec::new())
        };
        entries.push(FsEntry {
            path: name,
            is_dir,
            symlink,
            size: filesize,
            data,
        });
        cursor = align4(data_end);
    }

    if entries.is_empty() {
        return Err("No valid CPIO entries found.".into());
    }
    Ok(entries)
}

/// Parse POSIX `ustar` TAR archives in pure Rust.
pub fn parse_tar(bytes: &[u8], max_files: usize, max_bytes: usize) -> Result<Vec<FsEntry>, String> {
    let mut cursor = 0usize;
    let mut entries = Vec::new();
    let mut total_bytes = 0usize;

    while cursor + 512 <= bytes.len() && entries.len() < max_files {
        let header = &bytes[cursor..cursor + 512];
        if header.iter().all(|&b| b == 0) {
            break;
        }
        if &header[257..262] != b"ustar" {
            if entries.is_empty() {
                return Err("Not a POSIX ustar TAR archive.".into());
            }
            break;
        }
        let name = c_str(&header[0..100]);
        let prefix = c_str(&header[345..500]);
        let full_path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let size = parse_octal(&header[124..136])? as usize;
        let typeflag = header[156];
        let data_start = cursor + 512;
        let data_end = data_start
            .checked_add(size)
            .filter(|&e| e <= bytes.len())
            .ok_or("Truncated TAR entry payload.")?;
        let is_dir = typeflag == b'5';
        let symlink = (typeflag == b'2').then(|| c_str(&header[157..257]));
        let data = if !is_dir && symlink.is_none() && total_bytes.saturating_add(size) <= max_bytes
        {
            total_bytes += size;
            bytes[data_start..data_end].to_vec()
        } else {
            Vec::new()
        };
        entries.push(FsEntry {
            path: full_path,
            is_dir,
            symlink,
            size,
            data,
        });
        let blocks = size.div_ceil(512);
        cursor = data_start.saturating_add(blocks * 512);
    }

    if entries.is_empty() {
        return Err("No valid TAR entries found.".into());
    }
    Ok(entries)
}

/// Parse GPT (GUID Partition Table) or legacy MBR partitions from a disk/flash image.
pub fn parse_partitions(bytes: &[u8]) -> Vec<PartitionEntry> {
    // Check GPT header at LBA 1 (offset 512): signature "EFI PART"
    if bytes.len() >= 1024 && &bytes[512..520] == b"EFI PART" {
        let part_lba = u64::from_le_bytes(bytes[512 + 72..512 + 80].try_into().unwrap());
        let count = u32::from_le_bytes(bytes[512 + 80..512 + 84].try_into().unwrap()) as usize;
        let entry_size = u32::from_le_bytes(bytes[512 + 84..512 + 88].try_into().unwrap()) as usize;
        if entry_size >= 128 && count <= 256 {
            let table_offset = (part_lba as usize).saturating_mul(512);
            let mut out = Vec::new();
            for i in 0..count {
                let off = table_offset.saturating_add(i * entry_size);
                let Some(entry) = bytes.get(off..off + 128) else {
                    break;
                };
                if entry[0..16].iter().all(|&b| b == 0) {
                    continue;
                }
                let first_lba = u64::from_le_bytes(entry[32..40].try_into().unwrap());
                let last_lba = u64::from_le_bytes(entry[40..48].try_into().unwrap());
                if last_lba < first_lba {
                    continue;
                }
                let name_u16: Vec<u16> = entry[56..128]
                    .as_chunks::<2>()
                    .0
                    .iter()
                    .map(|c| u16::from_le_bytes(*c))
                    .take_while(|&ch| ch != 0)
                    .collect();
                let name = String::from_utf16_lossy(&name_u16);
                out.push(PartitionEntry {
                    index: i,
                    name: if name.is_empty() {
                        format!("gpt_part_{i}")
                    } else {
                        name
                    },
                    kind: "GPT".into(),
                    start_offset: first_lba.saturating_mul(512),
                    size_bytes: (last_lba - first_lba + 1).saturating_mul(512),
                });
            }
            if !out.is_empty() {
                return out;
            }
        }
    }

    // Fallback: MBR at offset 0x1BE..0x1FE with 0x55AA boot signature
    if bytes.len() >= 512 && bytes[510] == 0x55 && bytes[511] == 0xAA {
        let mut out = Vec::new();
        for i in 0..4 {
            let off = 446 + i * 16;
            let ptype = bytes[off + 4];
            if ptype == 0 {
                continue;
            }
            let start_lba = u32::from_le_bytes(bytes[off + 8..off + 12].try_into().unwrap());
            let sectors = u32::from_le_bytes(bytes[off + 12..off + 16].try_into().unwrap());
            if sectors == 0 {
                continue;
            }
            out.push(PartitionEntry {
                index: i,
                name: format!("mbr_part_{i}"),
                kind: format!("MBR (0x{ptype:02X})"),
                start_offset: u64::from(start_lba) * 512,
                size_bytes: u64::from(sectors) * 512,
            });
        }
        return out;
    }

    Vec::new()
}

/// Extract files and directories from a FAT12/FAT16/FAT32 filesystem image in pure Rust.
pub fn parse_fat(bytes: &[u8], max_files: usize, max_bytes: usize) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 512 || bytes[510] != 0x55 || bytes[511] != 0xAA {
        return Err("Not a FAT volume (missing boot signature).".into());
    }
    let jump_ok = (bytes[0] == 0xEB && bytes[2] == 0x90) || bytes[0] == 0xE9;
    let label_fat16 = bytes.get(54..57) == Some(b"FAT");
    let label_fat32 = bytes.get(82..85) == Some(b"FAT");
    if !jump_ok && !label_fat16 && !label_fat32 {
        return Err("Not a FAT BPB header.".into());
    }

    let bytes_per_sector = usize::from(read_le16(bytes, 11)?);
    let sectors_per_cluster = usize::from(bytes[13]);
    let reserved_sectors = usize::from(read_le16(bytes, 14)?);
    let num_fats = usize::from(bytes[16]);
    let root_entry_count = usize::from(read_le16(bytes, 17)?);
    let total_sectors_16 = u32::from(read_le16(bytes, 19)?);
    let fat_size_16 = u32::from(read_le16(bytes, 22)?);
    let total_sectors_32 = read_le32(bytes, 32)?;

    if !(512..=4096).contains(&bytes_per_sector)
        || !bytes_per_sector.is_power_of_two()
        || sectors_per_cluster == 0
        || !sectors_per_cluster.is_power_of_two()
        || reserved_sectors == 0
        || !(1..=4).contains(&num_fats)
    {
        return Err("Invalid FAT geometry.".into());
    }

    let total_sectors = if total_sectors_16 != 0 {
        total_sectors_16
    } else {
        total_sectors_32
    };
    let fat_size = if fat_size_16 != 0 {
        fat_size_16
    } else {
        read_le32(bytes, 36)?
    };
    if fat_size == 0 || total_sectors as usize <= reserved_sectors {
        return Err("Invalid FAT size or sector count.".into());
    }

    let root_dir_sectors = (root_entry_count * 32).div_ceil(bytes_per_sector);
    let fat_start = reserved_sectors
        .checked_mul(bytes_per_sector)
        .ok_or("FAT offset overflow")?;
    let fat_bytes = (fat_size as usize)
        .checked_mul(bytes_per_sector)
        .ok_or("FAT size overflow")?;
    let root_dir_start = fat_start
        .checked_add(num_fats.saturating_mul(fat_bytes))
        .ok_or("FAT root dir overflow")?;
    let data_start = root_dir_start
        .checked_add(root_dir_sectors.saturating_mul(bytes_per_sector))
        .ok_or("FAT data start overflow")?;
    let cluster_bytes = sectors_per_cluster
        .checked_mul(bytes_per_sector)
        .ok_or("FAT cluster size overflow")?;
    let first_data_sector = reserved_sectors + num_fats * fat_size as usize + root_dir_sectors;
    let count_of_clusters =
        (total_sectors as usize).saturating_sub(first_data_sector) / sectors_per_cluster;

    #[derive(Clone, Copy)]
    enum FatKind {
        Fat12,
        Fat16,
        Fat32,
    }
    let kind = if count_of_clusters < 4085 {
        FatKind::Fat12
    } else if count_of_clusters < 65525 {
        FatKind::Fat16
    } else {
        FatKind::Fat32
    };

    let next_cluster = |cluster: u32| -> Option<u32> {
        let idx = usize::try_from(cluster).ok()?;
        let val = match kind {
            FatKind::Fat12 => {
                let off = fat_start + idx + idx / 2;
                let pair = read_le16(bytes, off).ok()?;
                if idx & 1 != 0 {
                    u32::from(pair >> 4)
                } else {
                    u32::from(pair & 0x0FFF)
                }
            }
            FatKind::Fat16 => {
                let off = fat_start + idx.checked_mul(2)?;
                u32::from(read_le16(bytes, off).ok()?)
            }
            FatKind::Fat32 => {
                let off = fat_start + idx.checked_mul(4)?;
                read_le32(bytes, off).ok()? & 0x0FFF_FFFF
            }
        };
        let eoc = match kind {
            FatKind::Fat12 => 0x0FF8,
            FatKind::Fat16 => 0xFFF8,
            FatKind::Fat32 => 0x0FFF_FFF8,
        };
        if val < 2 || val >= eoc {
            None
        } else {
            Some(val)
        }
    };

    let read_cluster_chain = |start_cluster: u32, size_cap: usize| -> Vec<u8> {
        let mut out = Vec::new();
        let mut visited = BTreeSet::new();
        let mut cur = if start_cluster >= 2 {
            Some(start_cluster)
        } else {
            None
        };
        while let Some(c) = cur {
            if !visited.insert(c) || out.len() >= size_cap || visited.len() > 65_536 {
                break;
            }
            let Some(rel_idx) = usize::try_from(c).ok().and_then(|v| v.checked_sub(2)) else {
                break;
            };
            let Some(off) = rel_idx
                .checked_mul(cluster_bytes)
                .and_then(|v| data_start.checked_add(v))
            else {
                break;
            };
            let end = off.saturating_add(cluster_bytes).min(bytes.len());
            if off >= end {
                break;
            }
            let take = (end - off).min(size_cap - out.len());
            out.extend_from_slice(&bytes[off..off + take]);
            cur = next_cluster(c);
        }
        out
    };

    struct FatWalkCtx<'a> {
        entries: &'a mut Vec<FsEntry>,
        total_bytes: &'a mut usize,
        max_files: usize,
        max_bytes: usize,
    }

    fn walk_fat_dir(
        dir_bytes: &[u8],
        prefix: &str,
        depth: usize,
        ctx: &mut FatWalkCtx<'_>,
        read_chain: &dyn Fn(u32, usize) -> Vec<u8>,
    ) {
        if depth > 16 || ctx.entries.len() >= ctx.max_files {
            return;
        }
        let mut lfn_parts: Vec<(u8, String)> = Vec::new();
        for rec in dir_bytes.as_chunks::<32>().0 {
            if ctx.entries.len() >= ctx.max_files {
                break;
            }
            let first = rec[0];
            if first == 0x00 {
                break;
            }
            if first == 0xE5 {
                lfn_parts.clear();
                continue;
            }
            let attr = rec[11];
            if attr == 0x0F {
                let seq = first & 0x1F;
                let mut u16s = Vec::with_capacity(13);
                for off in (1..11)
                    .step_by(2)
                    .chain((14..26).step_by(2))
                    .chain((28..32).step_by(2))
                {
                    let ch = u16::from_le_bytes([rec[off], rec[off + 1]]);
                    if ch == 0x0000 || ch == 0xFFFF {
                        break;
                    }
                    u16s.push(ch);
                }
                lfn_parts.push((seq, String::from_utf16_lossy(&u16s)));
                continue;
            }
            if (attr & 0x08) != 0 {
                lfn_parts.clear();
                continue;
            }
            let name = if !lfn_parts.is_empty() {
                lfn_parts.sort_by_key(|(seq, _)| *seq);
                let combined: String = lfn_parts.drain(..).map(|(_, part)| part).collect();
                combined
            } else {
                let stem = String::from_utf8_lossy(&rec[0..8]).trim_end().to_owned();
                let ext = String::from_utf8_lossy(&rec[8..11]).trim_end().to_owned();
                if ext.is_empty() {
                    stem
                } else {
                    format!("{stem}.{ext}")
                }
            };
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let hi = u32::from(u16::from_le_bytes([rec[20], rec[21]]));
            let lo = u32::from(u16::from_le_bytes([rec[26], rec[27]]));
            let cluster = (hi << 16) | lo;
            let file_size = u32::from_le_bytes([rec[28], rec[29], rec[30], rec[31]]) as usize;
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };

            if (attr & 0x10) != 0 {
                ctx.entries.push(FsEntry {
                    path: path.clone(),
                    is_dir: true,
                    symlink: None,
                    size: 0,
                    data: Vec::new(),
                });
                let sub = read_chain(cluster, 512 * 1024);
                walk_fat_dir(&sub, &path, depth + 1, ctx, read_chain);
            } else {
                let remaining = ctx.max_bytes.saturating_sub(*ctx.total_bytes);
                let cap = file_size.min(remaining);
                let mut data = if cluster >= 2 && cap > 0 {
                    read_chain(cluster, cap)
                } else {
                    Vec::new()
                };
                data.truncate(cap);
                *ctx.total_bytes = ctx.total_bytes.saturating_add(data.len());
                ctx.entries.push(FsEntry {
                    path,
                    is_dir: false,
                    symlink: None,
                    size: data.len(),
                    data,
                });
            }
        }
    }

    let root_bytes = if matches!(kind, FatKind::Fat32) {
        let root_cluster = read_le32(bytes, 44)?;
        read_cluster_chain(root_cluster, 512 * 1024)
    } else {
        let root_end = root_dir_start
            .saturating_add(root_entry_count.saturating_mul(32))
            .min(bytes.len());
        if root_dir_start >= root_end {
            return Err("Empty FAT root directory.".into());
        }
        bytes[root_dir_start..root_end].to_vec()
    };

    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    let mut ctx = FatWalkCtx {
        entries: &mut entries,
        total_bytes: &mut total_bytes,
        max_files,
        max_bytes,
    };
    walk_fat_dir(&root_bytes, "", 0, &mut ctx, &read_cluster_chain);
    if entries.is_empty() {
        return Err("No valid FAT directory entries found.".into());
    }
    Ok(entries)
}

/// Extract files, directories, and symlinks from an EXT2/EXT3/EXT4 image in pure Rust.
pub fn parse_ext(bytes: &[u8], max_files: usize, max_bytes: usize) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 2048 || read_le16(bytes, 1024 + 56)? != 0xEF53 {
        return Err("Not an EXT2/3/4 filesystem (missing 0xEF53 magic).".into());
    }
    let sb = &bytes[1024..2048];
    let inodes_count = read_le32(sb, 0)?;
    let log_block_size = read_le32(sb, 24)?;
    if log_block_size > 6 {
        return Err("Unsupported EXT block size.".into());
    }
    let block_size = 1024usize << log_block_size;
    let inodes_per_group = read_le32(sb, 40)?;
    if inodes_count == 0 || inodes_per_group == 0 {
        return Err("Invalid EXT inode geometry.".into());
    }
    let rev_level = read_le32(sb, 76)?;
    let inode_size = if rev_level >= 1 {
        let raw = usize::from(read_le16(sb, 88)?);
        if raw >= 128 { raw } else { 128 }
    } else {
        128
    };
    let incompat = read_le32(sb, 96)?;
    let desc_size = if (incompat & 0x80) != 0 {
        let raw = usize::from(read_le16(sb, 254)?);
        raw.max(64)
    } else {
        32
    };
    let bgdt_start = if block_size == 1024 {
        2 * block_size
    } else {
        block_size
    };

    let block_slice = |block_num: u64| -> Option<&[u8]> {
        if block_num == 0 {
            return None;
        }
        let start = usize::try_from(block_num)
            .ok()
            .and_then(|b| b.checked_mul(block_size))?;
        let end = start.checked_add(block_size)?;
        bytes.get(start..end)
    };

    let read_inode = |ino: u32| -> Option<&[u8]> {
        if ino == 0 || ino > inodes_count {
            return None;
        }
        let idx = ino - 1;
        let group = usize::try_from(idx / inodes_per_group).ok()?;
        let in_group = usize::try_from(idx % inodes_per_group).ok()?;
        let desc_off = bgdt_start.checked_add(group.checked_mul(desc_size)?)?;
        let inode_table_lo = u64::from(read_le32(bytes, desc_off + 8).ok()?);
        let inode_table_hi = if desc_size >= 64 {
            u64::from(read_le32(bytes, desc_off + 40).ok()?)
        } else {
            0
        };
        let inode_table_blk = (inode_table_hi << 32) | inode_table_lo;
        let inode_off = usize::try_from(inode_table_blk)
            .ok()
            .and_then(|b| b.checked_mul(block_size))?
            .checked_add(in_group.checked_mul(inode_size)?)?;
        let end = inode_off.checked_add(inode_size)?;
        bytes.get(inode_off..end)
    };

    fn collect_ext4_extents<'a>(
        header: &[u8],
        depth_guard: usize,
        out: &mut Vec<u8>,
        size_cap: usize,
        block_size: usize,
        block_slice: &dyn Fn(u64) -> Option<&'a [u8]>,
    ) {
        if depth_guard > 4 || header.len() < 12 || out.len() >= size_cap {
            return;
        }
        let magic = u16::from_le_bytes([header[0], header[1]]);
        if magic != 0xF30A {
            return;
        }
        let entries = usize::from(u16::from_le_bytes([header[2], header[3]]));
        let depth = u16::from_le_bytes([header[6], header[7]]);
        if depth == 0 {
            for i in 0..entries {
                let off = 12 + i * 12;
                let Some(ext) = header.get(off..off + 12) else {
                    break;
                };
                let len_raw = u16::from_le_bytes([ext[4], ext[5]]);
                let blocks = usize::from(if len_raw > 32768 {
                    len_raw - 32768
                } else {
                    len_raw
                });
                let start_hi = u64::from(u16::from_le_bytes([ext[6], ext[7]]));
                let start_lo = u64::from(u32::from_le_bytes([ext[8], ext[9], ext[10], ext[11]]));
                let pblock = (start_hi << 32) | start_lo;
                for b in 0..blocks.min(4096) {
                    if out.len() >= size_cap {
                        return;
                    }
                    let take = block_size.min(size_cap - out.len());
                    if let Some(blk) = block_slice(pblock + b as u64) {
                        out.extend_from_slice(&blk[..take]);
                    } else {
                        out.resize(out.len() + take, 0);
                    }
                }
            }
        } else {
            for i in 0..entries {
                let off = 12 + i * 12;
                let Some(idx_rec) = header.get(off..off + 12) else {
                    break;
                };
                let leaf_lo = u64::from(u32::from_le_bytes([
                    idx_rec[4], idx_rec[5], idx_rec[6], idx_rec[7],
                ]));
                let leaf_hi = u64::from(u16::from_le_bytes([idx_rec[8], idx_rec[9]]));
                if let Some(child) = block_slice((leaf_hi << 32) | leaf_lo) {
                    collect_ext4_extents(
                        child,
                        depth_guard + 1,
                        out,
                        size_cap,
                        block_size,
                        block_slice,
                    );
                }
            }
        }
    }

    let read_inode_data = |inode: &[u8], cap: usize| -> Vec<u8> {
        let size_lo = u64::from(read_le32(inode, 4).unwrap_or(0));
        let target = usize::try_from(size_lo).unwrap_or(cap).min(cap);
        if target == 0 {
            return Vec::new();
        }
        let flags = read_le32(inode, 32).unwrap_or(0);
        let mut out = Vec::with_capacity(target.min(1024 * 1024));
        if (flags & 0x80000) != 0 {
            collect_ext4_extents(
                &inode[40..100],
                0,
                &mut out,
                target,
                block_size,
                &block_slice,
            );
            out.truncate(target);
            return out;
        }
        for ptr_idx in 0..12 {
            if out.len() >= target {
                break;
            }
            let blk_num = u64::from(read_le32(inode, 40 + ptr_idx * 4).unwrap_or(0));
            let take = block_size.min(target - out.len());
            if let Some(blk) = block_slice(blk_num) {
                out.extend_from_slice(&blk[..take]);
            } else if blk_num == 0 {
                break;
            }
        }
        if out.len() < target
            && let Some(ind_blk) =
                block_slice(u64::from(read_le32(inode, 40 + 12 * 4).unwrap_or(0)))
        {
            for chunk in ind_blk.as_chunks::<4>().0 {
                if out.len() >= target {
                    break;
                }
                let blk_num = u64::from(u32::from_le_bytes(*chunk));
                let take = block_size.min(target - out.len());
                if let Some(blk) = block_slice(blk_num) {
                    out.extend_from_slice(&blk[..take]);
                } else {
                    break;
                }
            }
        }
        out.truncate(target);
        out
    };

    struct ExtWalkCtx<'a> {
        entries: &'a mut Vec<FsEntry>,
        visited: &'a mut BTreeSet<u32>,
        total_bytes: &'a mut usize,
        max_files: usize,
        max_bytes: usize,
    }

    #[allow(clippy::too_many_arguments)]
    fn walk_ext_dir<'a>(
        dir_ino: u32,
        prefix: &str,
        depth: usize,
        ctx: &mut ExtWalkCtx<'_>,
        read_inode: &dyn Fn(u32) -> Option<&'a [u8]>,
        read_data: &dyn Fn(&[u8], usize) -> Vec<u8>,
    ) {
        if depth > 16 || ctx.entries.len() >= ctx.max_files || !ctx.visited.insert(dir_ino) {
            return;
        }
        let Some(dir_inode) = read_inode(dir_ino) else {
            return;
        };
        let dir_bytes = read_data(dir_inode, 512 * 1024);
        let mut pos = 0usize;
        while pos + 8 <= dir_bytes.len() && ctx.entries.len() < ctx.max_files {
            let child_ino = u32::from_le_bytes([
                dir_bytes[pos],
                dir_bytes[pos + 1],
                dir_bytes[pos + 2],
                dir_bytes[pos + 3],
            ]);
            let rec_len = usize::from(u16::from_le_bytes([dir_bytes[pos + 4], dir_bytes[pos + 5]]));
            let name_len = usize::from(dir_bytes[pos + 6]);
            if rec_len < 8 || pos + rec_len > dir_bytes.len() {
                break;
            }
            if child_ino != 0 && name_len > 0 && pos + 8 + name_len <= pos + rec_len {
                let name =
                    String::from_utf8_lossy(&dir_bytes[pos + 8..pos + 8 + name_len]).into_owned();
                if name != "." && name != ".." {
                    let path = if prefix.is_empty() {
                        name
                    } else {
                        format!("{prefix}/{name}")
                    };
                    if let Some(child_inode) = read_inode(child_ino) {
                        let mode = read_le16(child_inode, 0).unwrap_or(0);
                        let kind_bits = mode & 0xF000;
                        if kind_bits == 0x4000 {
                            ctx.entries.push(FsEntry {
                                path: path.clone(),
                                is_dir: true,
                                symlink: None,
                                size: 0,
                                data: Vec::new(),
                            });
                            walk_ext_dir(child_ino, &path, depth + 1, ctx, read_inode, read_data);
                        } else if kind_bits == 0xA000 {
                            let size = read_le32(child_inode, 4).unwrap_or(0) as usize;
                            let target = if size <= 60
                                && read_le32(child_inode, 28).unwrap_or(0) == 0
                            {
                                String::from_utf8_lossy(&child_inode[40..40 + size]).into_owned()
                            } else {
                                let raw = read_data(child_inode, 4096);
                                String::from_utf8_lossy(&raw).into_owned()
                            };
                            ctx.entries.push(FsEntry {
                                path,
                                is_dir: false,
                                symlink: Some(target),
                                size: 0,
                                data: Vec::new(),
                            });
                        } else if kind_bits == 0x8000 {
                            let remaining = ctx.max_bytes.saturating_sub(*ctx.total_bytes);
                            let data = read_data(child_inode, remaining);
                            *ctx.total_bytes = ctx.total_bytes.saturating_add(data.len());
                            ctx.entries.push(FsEntry {
                                path,
                                is_dir: false,
                                symlink: None,
                                size: data.len(),
                                data,
                            });
                        }
                    }
                }
            }
            pos += rec_len;
        }
    }

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    let mut total_bytes = 0usize;
    let mut ctx = ExtWalkCtx {
        entries: &mut entries,
        visited: &mut visited,
        total_bytes: &mut total_bytes,
        max_files,
        max_bytes,
    };
    walk_ext_dir(2, "", 0, &mut ctx, &read_inode, &read_inode_data);
    Ok(entries)
}

/// Extract modules and raw sections from a UEFI PI Firmware Volume (`_FVH`) in pure Rust.
pub fn parse_uefi_ffs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 72 || bytes.get(40..44) != Some(b"_FVH") {
        return Err("Not a UEFI Firmware Volume (missing _FVH signature).".into());
    }
    let fv_length = usize::try_from(u64::from_le_bytes(
        bytes[32..40].try_into().map_err(|_| "Invalid FV length")?,
    ))
    .unwrap_or(bytes.len())
    .min(bytes.len());
    let header_len = usize::from(read_le16(bytes, 48)?);
    if header_len < 56 || header_len > fv_length {
        return Err("Invalid UEFI FV header length.".into());
    }
    let ext_header_off = usize::from(read_le16(bytes, 52)?);
    let mut pos = if ext_header_off >= header_len && ext_header_off + 20 <= fv_length {
        let ext_size = usize::try_from(read_le32(bytes, ext_header_off + 16)?).unwrap_or(0);
        align8(ext_header_off.saturating_add(ext_size).max(header_len))
    } else {
        align8(header_len)
    };

    let mut entries = Vec::new();
    let mut total_bytes = 0usize;
    while pos + 24 <= fv_length && entries.len() < max_files {
        let ffs = &bytes[pos..];
        if ffs[0..16].iter().all(|&b| b == 0xFF) || ffs[18] == 0xFF {
            break;
        }
        let file_type = ffs[18];
        let attrs = ffs[19];
        let raw_size = read_le24(ffs, 20);
        let (hdr_len, total_len) = if (attrs & 0x01) != 0 && ffs.len() >= 32 {
            let large = u64::from_le_bytes(ffs[24..32].try_into().unwrap_or([0; 8]));
            (32usize, usize::try_from(large).unwrap_or(0))
        } else {
            (24usize, raw_size)
        };
        if total_len < hdr_len || pos + total_len > fv_length {
            break;
        }
        let guid = format_guid(&ffs[0..16]);
        let body = &ffs[hdr_len..total_len];
        pos = align8(pos + total_len);

        if file_type == 0xF0 || body.is_empty() {
            continue;
        }
        let (ui_name, payloads) = collect_uefi_sections(body, 0);
        if payloads.is_empty() {
            let remaining = max_bytes.saturating_sub(total_bytes);
            let data = body[..body.len().min(remaining)].to_vec();
            total_bytes = total_bytes.saturating_add(data.len());
            entries.push(FsEntry {
                path: format!("{}.bin", ui_name.as_deref().unwrap_or(&guid)),
                is_dir: false,
                symlink: None,
                size: data.len(),
                data,
            });
            continue;
        }
        for (idx, (ext, data_slice)) in payloads.into_iter().enumerate() {
            if entries.len() >= max_files {
                break;
            }
            let remaining = max_bytes.saturating_sub(total_bytes);
            let data = data_slice[..data_slice.len().min(remaining)].to_vec();
            total_bytes = total_bytes.saturating_add(data.len());
            let base = ui_name.as_deref().unwrap_or(&guid);
            let suffix = if idx == 0 {
                String::new()
            } else {
                format!("_{idx}")
            };
            entries.push(FsEntry {
                path: format!("{base}{suffix}.{ext}"),
                is_dir: false,
                symlink: None,
                size: data.len(),
                data,
            });
        }
    }
    Ok(entries)
}

fn collect_uefi_sections(
    bytes: &[u8],
    depth: usize,
) -> (Option<String>, Vec<(&'static str, Vec<u8>)>) {
    let mut ui_name: Option<String> = None;
    let mut out = Vec::new();
    if depth > 6 {
        return (ui_name, out);
    }
    let mut pos = 0usize;
    while pos + 4 <= bytes.len() {
        let raw_len = read_le24(bytes, pos);
        let sec_type = bytes[pos + 3];
        let (hdr_len, sec_len) = if raw_len == 0x00FF_FFFF && pos + 8 <= bytes.len() {
            let ext = read_le32(bytes, pos + 4).unwrap_or(0) as usize;
            (8usize, ext)
        } else {
            (4usize, raw_len)
        };
        if sec_len < hdr_len || pos + sec_len > bytes.len() {
            break;
        }
        let body = &bytes[pos + hdr_len..pos + sec_len];
        pos = align4(pos + sec_len);

        match sec_type {
            0x10 | 0x11 => out.push(("efi", body.to_vec())), // PE32 / PIC
            0x12 => out.push(("te", body.to_vec())),         // TE image
            0x19 => out.push(("raw", body.to_vec())),        // Raw section
            0x15 => {
                // EFI_SECTION_USER_INTERFACE (UTF-16LE NUL-terminated)
                let mut u16s = Vec::new();
                for ch in body.as_chunks::<2>().0 {
                    let v = u16::from_le_bytes(*ch);
                    if v == 0 {
                        break;
                    }
                    u16s.push(v);
                }
                let s = String::from_utf16_lossy(&u16s).trim().to_owned();
                if !s.is_empty() {
                    ui_name = Some(s);
                }
            }
            0x18 if body.len() > 20 => {
                // EFI_SECTION_GUID_DEFINED
                let data_off = usize::from(u16::from_le_bytes([body[16], body[17]]));
                let inner_off = data_off.saturating_sub(hdr_len).min(body.len());
                let inner = &body[inner_off..];
                let lzma_guid: [u8; 16] = [
                    0x98, 0x58, 0x4E, 0xEE, 0x14, 0x39, 0x59, 0x42, 0x9D, 0x6E, 0xDC, 0x7B, 0xD7,
                    0x94, 0x03, 0xCF,
                ];
                let mut decompressed = Vec::new();
                let nested_slice = if body[0..16] == lzma_guid
                    && lzma_rs::lzma_decompress(&mut Cursor::new(inner), &mut decompressed).is_ok()
                {
                    decompressed.as_slice()
                } else {
                    inner
                };
                let (sub_ui, mut sub_out) = collect_uefi_sections(nested_slice, depth + 1);
                if ui_name.is_none() {
                    ui_name = sub_ui;
                }
                out.append(&mut sub_out);
            }
            _ => {}
        }
    }
    (ui_name, out)
}

fn align4(value: usize) -> usize {
    (value + 3) & !3
}

fn align8(value: usize) -> usize {
    (value + 7) & !7
}

fn read_le16(bytes: &[u8], off: usize) -> Result<u16, String> {
    let slice = bytes
        .get(off..off + 2)
        .ok_or_else(|| format!("Unexpected EOF reading u16 at 0x{off:x}"))?;
    Ok(u16::from_le_bytes([slice[0], slice[1]]))
}

fn read_le24(bytes: &[u8], off: usize) -> usize {
    if off + 3 > bytes.len() {
        return 0;
    }
    usize::from(bytes[off])
        | (usize::from(bytes[off + 1]) << 8)
        | (usize::from(bytes[off + 2]) << 16)
}

fn read_le32(bytes: &[u8], off: usize) -> Result<u32, String> {
    let slice = bytes
        .get(off..off + 4)
        .ok_or_else(|| format!("Unexpected EOF reading u32 at 0x{off:x}"))?;
    Ok(u32::from_le_bytes([slice[0], slice[1], slice[2], slice[3]]))
}

fn format_guid(g: &[u8]) -> String {
    let d1 = u32::from_le_bytes([g[0], g[1], g[2], g[3]]);
    let d2 = u16::from_le_bytes([g[4], g[5]]);
    let d3 = u16::from_le_bytes([g[6], g[7]]);
    format!(
        "{d1:08x}-{d2:04x}-{d3:04x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        g[8], g[9], g[10], g[11], g[12], g[13], g[14], g[15]
    )
}

fn parse_hex8(slice: &[u8]) -> Result<u32, String> {
    let s = std::str::from_utf8(slice).map_err(|_| "Invalid CPIO hex field.")?;
    u32::from_str_radix(s, 16).map_err(|_| format!("Invalid CPIO hex `{s}`."))
}

fn parse_octal(slice: &[u8]) -> Result<u64, String> {
    let s = std::str::from_utf8(slice)
        .map_err(|_| "Invalid TAR octal field.")?
        .trim_matches(|c: char| c == '\0' || c.is_ascii_whitespace());
    if s.is_empty() {
        return Ok(0);
    }
    u64::from_str_radix(s, 8).map_err(|_| format!("Invalid TAR octal `{s}`."))
}

fn c_str(slice: &[u8]) -> String {
    let end = slice.iter().position(|&b| b == 0).unwrap_or(slice.len());
    String::from_utf8_lossy(&slice[..end]).into_owned()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UbifsInfo {
    pub peb_count: usize,
    pub vid_headers: usize,
    pub ubifs_nodes: usize,
    pub ec_version: u8,
    pub vid_hdr_offset: u32,
    pub data_offset: u32,
}

/// Inspect UBI erase-counter/VID headers and UBIFS superblock/node counts in pure Rust.
pub fn parse_ubifs_info(bytes: &[u8]) -> Result<UbifsInfo, String> {
    let mut ec_version = 0_u8;
    let mut vid_hdr_offset = 0_u32;
    let mut data_offset = 0_u32;
    let mut peb_count = 0_usize;
    for off in memmem::find_iter(bytes, b"UBI#") {
        if let Some(hdr) = bytes.get(off..off + 24) {
            if peb_count == 0 {
                ec_version = hdr[4];
                vid_hdr_offset = u32::from_be_bytes([hdr[16], hdr[17], hdr[18], hdr[19]]);
                data_offset = u32::from_be_bytes([hdr[20], hdr[21], hdr[22], hdr[23]]);
            }
            peb_count += 1;
        }
        if peb_count >= 16_384 {
            break;
        }
    }
    let vid_headers = memmem::find_iter(bytes, b"UBI!").take(16_384).count();
    let ubifs_nodes = memmem::find_iter(bytes, &[0x31, 0x18, 0x10, 0x06])
        .take(32_768)
        .count();
    if peb_count == 0 && vid_headers == 0 && ubifs_nodes == 0 {
        return Err("No UBI/UBIFS headers found.".into());
    }
    Ok(UbifsInfo {
        peb_count,
        vid_headers,
        ubifs_nodes,
        ec_version,
        vid_hdr_offset,
        data_offset,
    })
}

/// Parse an Android Sparse (`0xED26FF3A`) image in pure Rust into raw contiguous bytes.
pub fn parse_android_sparse(bytes: &[u8], max_total_bytes: usize) -> Result<Vec<u8>, String> {
    if bytes.len() < 28 || le32_at(bytes, 0) != Some(0xED26_FF3A) {
        return Err("Not an Android sparse image.".into());
    }
    let file_hdr_sz = le16_at(bytes, 8).unwrap_or(0) as usize;
    let chunk_hdr_sz = le16_at(bytes, 10).unwrap_or(0) as usize;
    let blk_sz = le32_at(bytes, 12).unwrap_or(0) as usize;
    let total_chunks = le32_at(bytes, 20).unwrap_or(0) as usize;
    if file_hdr_sz < 28 || chunk_hdr_sz < 12 || blk_sz == 0 {
        return Err("Invalid Android sparse header dimensions.".into());
    }
    let mut pos = file_hdr_sz;
    let mut out = Vec::new();
    for _ in 0..total_chunks.min(100_000) {
        if pos + chunk_hdr_sz > bytes.len() {
            break;
        }
        let chunk_type = le16_at(bytes, pos).unwrap_or(0);
        let chunk_sz = le32_at(bytes, pos + 4).unwrap_or(0) as usize;
        let total_sz = le32_at(bytes, pos + 8).unwrap_or(0) as usize;
        if total_sz < chunk_hdr_sz || pos.saturating_add(total_sz) > bytes.len() {
            return Err("Truncated or corrupt Android sparse chunk.".into());
        }
        let payload = &bytes[pos + chunk_hdr_sz..pos + total_sz];
        let out_bytes = chunk_sz
            .checked_mul(blk_sz)
            .ok_or("Android sparse chunk size overflow.")?;
        if out.len().saturating_add(out_bytes) > max_total_bytes {
            return Err("Android sparse image exceeds extraction byte budget.".into());
        }
        match chunk_type {
            0xCAC1 => {
                if payload.len() < out_bytes {
                    return Err("Truncated Android sparse RAW chunk.".into());
                }
                out.extend_from_slice(&payload[..out_bytes]);
            }
            0xCAC2 => {
                if payload.len() < 4 {
                    return Err("Truncated Android sparse FILL chunk.".into());
                }
                let pat = &payload[..4];
                out.reserve(out_bytes);
                for i in 0..out_bytes {
                    out.push(pat[i % 4]);
                }
            }
            0xCAC3 => {
                out.resize(out.len() + out_bytes, 0);
            }
            0xCAC4 => {}
            _ => {}
        }
        pos += total_sz;
    }
    Ok(out)
}

/// Extract kernel, ramdisk, second bootloader, and DTB from an Android boot image (`ANDROID!`).
pub fn parse_android_bootimg(bytes: &[u8], max_total_bytes: usize) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 64 || !bytes.starts_with(b"ANDROID!") {
        return Err("Not an Android boot image.".into());
    }
    let align_up = |val: usize, page: usize| -> Option<usize> {
        let rem = val % page;
        if rem == 0 {
            Some(val)
        } else {
            val.checked_add(page - rem)
        }
    };
    let mut used = 0_usize;
    let mut entries = Vec::new();
    let mut push_part = |name: &str, off: usize, size: usize| -> Result<(), String> {
        if size == 0 {
            return Ok(());
        }
        let end = off
            .checked_add(size)
            .filter(|&e| e <= bytes.len())
            .ok_or_else(|| format!("Android boot image section `{name}` exceeds file bounds."))?;
        if used.saturating_add(size) > max_total_bytes {
            return Err("Android boot image exceeds byte budget.".into());
        }
        used += size;
        entries.push(FsEntry {
            path: name.to_owned(),
            is_dir: false,
            symlink: None,
            size,
            data: bytes[off..end].to_vec(),
        });
        Ok(())
    };

    let hdr_ver_v3 = le32_at(bytes, 20).unwrap_or(0);
    let page_v0 = le32_at(bytes, 36).unwrap_or(0) as usize;
    if matches!(hdr_ver_v3, 3 | 4)
        && !(page_v0.is_power_of_two() && (2048..=65536).contains(&page_v0))
    {
        let kernel_size = le32_at(bytes, 8).unwrap_or(0) as usize;
        let ramdisk_size = le32_at(bytes, 12).unwrap_or(0) as usize;
        let page = 4096_usize;
        let k_off = page;
        let r_off = k_off + align_up(kernel_size, page).unwrap_or(0);
        push_part("kernel", k_off, kernel_size)?;
        push_part("ramdisk", r_off, ramdisk_size)?;
    } else {
        if !page_v0.is_power_of_two() || !(2048..=65536).contains(&page_v0) {
            return Err("Invalid Android boot image page size.".into());
        }
        let kernel_size = le32_at(bytes, 8).unwrap_or(0) as usize;
        let ramdisk_size = le32_at(bytes, 16).unwrap_or(0) as usize;
        let second_size = le32_at(bytes, 24).unwrap_or(0) as usize;
        let hdr_ver = le32_at(bytes, 40).unwrap_or(0);
        let dtb_size = if hdr_ver >= 2 {
            le32_at(bytes, 1640).unwrap_or(0) as usize
        } else {
            0
        };
        let mut cursor = page_v0;
        push_part("kernel", cursor, kernel_size)?;
        cursor += align_up(kernel_size, page_v0).ok_or("Android kernel size overflow.")?;
        push_part("ramdisk", cursor, ramdisk_size)?;
        cursor += align_up(ramdisk_size, page_v0).ok_or("Android ramdisk size overflow.")?;
        push_part("second", cursor, second_size)?;
        cursor += align_up(second_size, page_v0).ok_or("Android second size overflow.")?;
        push_part("dtb", cursor, dtb_size)?;
    }
    Ok(entries)
}

/// Parse a Linux `-rom1fs-` read-only filesystem image in pure Rust.
pub fn parse_romfs(
    bytes: &[u8],
    max_entries: usize,
    max_total_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 32 || !bytes.starts_with(b"-rom1fs-") {
        return Err("Not a RomFS filesystem.".into());
    }
    let full_size = be32_at(bytes, 8).unwrap_or(0) as usize;
    let bound = full_size.min(bytes.len());
    if bound < 32 {
        return Err("Truncated RomFS image.".into());
    }
    let vol_slice = &bytes[16..bound];
    let vol_nul = vol_slice
        .iter()
        .position(|&b| b == 0)
        .ok_or("Missing RomFS volume name NUL terminator.")?;
    let root_off = (16 + vol_nul + 1 + 15) & !15;
    let mut entries = Vec::new();
    let mut used = 0_usize;
    let mut visited = BTreeSet::new();
    walk_romfs_dir(
        bytes,
        bound,
        root_off,
        "",
        0,
        max_entries,
        max_total_bytes,
        &mut used,
        &mut visited,
        &mut entries,
    )?;
    Ok(entries)
}

#[allow(clippy::too_many_arguments)]
fn walk_romfs_dir(
    bytes: &[u8],
    bound: usize,
    mut pos: usize,
    prefix: &str,
    depth: usize,
    max_entries: usize,
    max_total_bytes: usize,
    used: &mut usize,
    visited: &mut BTreeSet<usize>,
    out: &mut Vec<FsEntry>,
) -> Result<(), String> {
    if depth > 32 {
        return Ok(());
    }
    while pos != 0 && pos + 16 <= bound && out.len() < max_entries {
        if !visited.insert(pos) {
            break;
        }
        let next_flags = be32_at(bytes, pos).unwrap();
        let spec_info = be32_at(bytes, pos + 4).unwrap() as usize;
        let size = be32_at(bytes, pos + 8).unwrap() as usize;
        let next = (next_flags & !0xF) as usize;
        let ftype = next_flags & 0x7;

        let name_region = &bytes[pos + 16..bound];
        let Some(nul) = name_region.iter().take(512).position(|&b| b == 0) else {
            break;
        };
        let fname = String::from_utf8_lossy(&name_region[..nul]).into_owned();
        let data_off = (pos + 16 + nul + 1 + 15) & !15;

        if fname != "." && fname != ".." && !fname.is_empty() {
            let full_path = if prefix.is_empty() {
                fname.clone()
            } else {
                format!("{prefix}/{fname}")
            };
            match ftype {
                1 => {
                    out.push(FsEntry {
                        path: full_path.clone(),
                        is_dir: true,
                        symlink: None,
                        size: 0,
                        data: Vec::new(),
                    });
                    if spec_info >= 16 && spec_info < bound {
                        walk_romfs_dir(
                            bytes,
                            bound,
                            spec_info,
                            &full_path,
                            depth + 1,
                            max_entries,
                            max_total_bytes,
                            used,
                            visited,
                            out,
                        )?;
                    }
                }
                2 => {
                    let end = data_off.saturating_add(size);
                    if end <= bound && used.saturating_add(size) <= max_total_bytes {
                        *used += size;
                        out.push(FsEntry {
                            path: full_path,
                            is_dir: false,
                            symlink: None,
                            size,
                            data: bytes[data_off..end].to_vec(),
                        });
                    }
                }
                3 => {
                    let end = data_off.saturating_add(size);
                    let target = if end <= bound {
                        String::from_utf8_lossy(&bytes[data_off..end]).into_owned()
                    } else {
                        String::new()
                    };
                    out.push(FsEntry {
                        path: full_path,
                        is_dir: false,
                        symlink: (!target.is_empty()).then_some(target),
                        size: 0,
                        data: Vec::new(),
                    });
                }
                _ => {}
            }
        }
        pos = next;
    }
    Ok(())
}

/// Parse a CramFS (`0x28cd3d45`) read-only compressed filesystem in pure Rust.
pub fn parse_cramfs(
    bytes: &[u8],
    max_entries: usize,
    max_total_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 76 {
        return Err("Image too small for CramFS superblock.".into());
    }
    let le = if le32_at(bytes, 0) == Some(0x28CD_3D45) {
        true
    } else if be32_at(bytes, 0) == Some(0x28CD_3D45) {
        false
    } else {
        return Err("Not a CramFS filesystem.".into());
    };
    if bytes.get(16..32) != Some(b"Compressed ROMFS") {
        return Err("Missing CramFS signature string.".into());
    }
    let root = decode_cramfs_inode(&bytes[64..76], le);
    let mut entries = Vec::new();
    let mut used = 0_usize;
    let mut visited = BTreeSet::new();
    walk_cramfs_dir(
        bytes,
        le,
        root.offset,
        root.size,
        "",
        0,
        max_entries,
        max_total_bytes,
        &mut used,
        &mut visited,
        &mut entries,
    )?;
    Ok(entries)
}

struct CramfsInode {
    mode: u16,
    size: usize,
    namelen_bytes: usize,
    offset: usize,
}

fn read_u32_dir(bytes: &[u8], off: usize, le: bool) -> Option<u32> {
    if le {
        le32_at(bytes, off)
    } else {
        be32_at(bytes, off)
    }
}

fn read_u16_dir(bytes: &[u8], off: usize, le: bool) -> Option<u16> {
    if le {
        le16_at(bytes, off)
    } else {
        let b: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(u16::from_be_bytes(b))
    }
}

fn decode_cramfs_inode(raw: &[u8], le: bool) -> CramfsInode {
    let mode = read_u16_dir(raw, 0, le).unwrap_or(0);
    let size_gid = read_u32_dir(raw, 4, le).unwrap_or(0);
    let nl_off = read_u32_dir(raw, 8, le).unwrap_or(0);
    let size = (size_gid & 0x00FF_FFFF) as usize;
    let (namelen, offset) = if le {
        (((nl_off & 0x3f) * 4) as usize, ((nl_off >> 6) * 4) as usize)
    } else {
        (
            ((nl_off >> 26) * 4) as usize,
            ((nl_off & 0x03FF_FFFF) * 4) as usize,
        )
    };
    CramfsInode {
        mode,
        size,
        namelen_bytes: namelen,
        offset,
    }
}

#[allow(clippy::too_many_arguments)]
fn walk_cramfs_dir(
    bytes: &[u8],
    le: bool,
    dir_off: usize,
    dir_size: usize,
    prefix: &str,
    depth: usize,
    max_entries: usize,
    max_total_bytes: usize,
    used: &mut usize,
    visited: &mut BTreeSet<usize>,
    out: &mut Vec<FsEntry>,
) -> Result<(), String> {
    if depth > 32 || dir_off == 0 || dir_size == 0 || !visited.insert(dir_off) {
        return Ok(());
    }
    let dir_end = dir_off.saturating_add(dir_size).min(bytes.len());
    let mut pos = dir_off;
    while pos + 12 <= dir_end && out.len() < max_entries {
        let inode = decode_cramfs_inode(&bytes[pos..pos + 12], le);
        pos += 12;
        if pos + inode.namelen_bytes > dir_end || inode.namelen_bytes == 0 {
            break;
        }
        let raw_name = &bytes[pos..pos + inode.namelen_bytes];
        let trimmed = raw_name
            .iter()
            .position(|&b| b == 0)
            .map_or(raw_name, |n| &raw_name[..n]);
        let name = String::from_utf8_lossy(trimmed).into_owned();
        pos += inode.namelen_bytes;
        if name.is_empty() || name == "." || name == ".." {
            continue;
        }
        let path = if prefix.is_empty() {
            name
        } else {
            format!("{prefix}/{name}")
        };
        let ftype = inode.mode & 0xF000;
        if ftype == 0x4000 {
            out.push(FsEntry {
                path: path.clone(),
                is_dir: true,
                symlink: None,
                size: 0,
                data: Vec::new(),
            });
            walk_cramfs_dir(
                bytes,
                le,
                inode.offset,
                inode.size,
                &path,
                depth + 1,
                max_entries,
                max_total_bytes,
                used,
                visited,
                out,
            )?;
        } else if ftype == 0x8000 {
            let mut data = Vec::new();
            if inode.size > 0
                && inode.offset != 0
                && used.saturating_add(inode.size) <= max_total_bytes
            {
                let nblocks = inode.size.div_ceil(4096);
                let ptr_end = inode.offset.saturating_add(nblocks * 4);
                if ptr_end <= bytes.len() {
                    let mut block_start = ptr_end;
                    for blk in 0..nblocks {
                        let Some(block_end) =
                            read_u32_dir(bytes, inode.offset + blk * 4, le).map(|v| v as usize)
                        else {
                            break;
                        };
                        if block_end < block_start || block_end > bytes.len() {
                            break;
                        }
                        let mut dec = ZlibDecoder::new(&bytes[block_start..block_end]);
                        let mut chunk = Vec::with_capacity(4096);
                        if dec.read_to_end(&mut chunk).is_ok() {
                            data.extend_from_slice(&chunk);
                        }
                        block_start = block_end;
                    }
                    data.truncate(inode.size);
                    *used += data.len();
                }
            }
            out.push(FsEntry {
                path,
                is_dir: false,
                symlink: None,
                size: inode.size,
                data,
            });
        }
    }
    Ok(())
}

/// Parse JFFS2 raw flash nodes (little- or big-endian) into files and directories.
pub fn parse_jffs2(
    bytes: &[u8],
    max_entries: usize,
    max_total_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    if bytes.len() < 12 {
        return Err("Image too small for JFFS2.".into());
    }
    let le = if le16_at(bytes, 0) == Some(0x1985) {
        true
    } else if bytes.get(..2) == Some(&[0x19, 0x85]) {
        false
    } else {
        return Err("Not a JFFS2 filesystem.".into());
    };
    #[derive(Clone)]
    struct DirentRec {
        pino: u32,
        ino: u32,
        version: u32,
        dtype: u8,
        name: String,
    }
    #[derive(Clone)]
    struct InodeFrag {
        offset: usize,
        data: Vec<u8>,
    }

    let mut dirents = BTreeMap::<(u32, String), DirentRec>::new();
    let mut inodes = BTreeMap::<u32, Vec<InodeFrag>>::new();
    let mut pos = 0_usize;
    let mut used = 0_usize;

    while pos + 12 <= bytes.len() {
        let magic = read_u16_dir(bytes, pos, le).unwrap_or(0);
        if magic == 0xFFFF {
            pos += 4;
            continue;
        }
        if magic != 0x1985 {
            break;
        }
        let nodetype = read_u16_dir(bytes, pos + 2, le).unwrap_or(0);
        let totlen = read_u32_dir(bytes, pos + 4, le).unwrap_or(0) as usize;
        if totlen < 12 || pos.saturating_add(totlen) > bytes.len() {
            break;
        }
        let kind = nodetype & 0x0FFF;
        if kind == 0x0001 && totlen >= 40 {
            let pino = read_u32_dir(bytes, pos + 12, le).unwrap_or(0);
            let version = read_u32_dir(bytes, pos + 16, le).unwrap_or(0);
            let ino = read_u32_dir(bytes, pos + 20, le).unwrap_or(0);
            let nsize = bytes[pos + 28] as usize;
            let dtype = bytes[pos + 29];
            if pos + 40 + nsize <= pos + totlen {
                let name = String::from_utf8_lossy(&bytes[pos + 40..pos + 40 + nsize]).into_owned();
                if !name.is_empty() {
                    let key = (pino, name.clone());
                    let replace = dirents.get(&key).is_none_or(|prev| version >= prev.version);
                    if replace {
                        dirents.insert(
                            key,
                            DirentRec {
                                pino,
                                ino,
                                version,
                                dtype,
                                name,
                            },
                        );
                    }
                }
            }
        } else if kind == 0x0002 && totlen >= 68 {
            let ino = read_u32_dir(bytes, pos + 12, le).unwrap_or(0);
            let off = read_u32_dir(bytes, pos + 40, le).unwrap_or(0) as usize;
            let csize = read_u32_dir(bytes, pos + 44, le).unwrap_or(0) as usize;
            let dsize = read_u32_dir(bytes, pos + 48, le).unwrap_or(0) as usize;
            let compr = bytes[pos + 52];
            if pos + 68 + csize <= pos + totlen
                && dsize <= max_total_bytes
                && used.saturating_add(dsize) <= max_total_bytes
            {
                let comp = &bytes[pos + 68..pos + 68 + csize];
                let decompressed = match compr {
                    0 => Some(comp.to_vec()),
                    1 => Some(vec![0u8; dsize]),
                    2 => Some(jffs2_rtime_decompress(comp, dsize)),
                    6 => {
                        let mut dec = ZlibDecoder::new(comp);
                        let mut out = Vec::new();
                        if dec.read_to_end(&mut out).is_ok() {
                            out.truncate(dsize);
                            Some(out)
                        } else {
                            None
                        }
                    }
                    _ => None,
                };
                if let Some(data) = decompressed {
                    used += data.len();
                    inodes
                        .entry(ino)
                        .or_default()
                        .push(InodeFrag { offset: off, data });
                }
            }
        }
        let step = (totlen + 3) & !3;
        pos = pos.saturating_add(step.max(4));
    }

    let mut children_by_parent = BTreeMap::<u32, Vec<DirentRec>>::new();
    for rec in dirents.into_values() {
        if rec.ino != 0 {
            children_by_parent.entry(rec.pino).or_default().push(rec);
        }
    }

    let mut entries = Vec::new();
    let mut visited_inos = BTreeSet::new();
    let mut queue = std::collections::VecDeque::from([(1_u32, String::new(), 0_usize)]);
    while let Some((pino, prefix, depth)) = queue.pop_front() {
        if depth > 32 || entries.len() >= max_entries || !visited_inos.insert(pino) {
            continue;
        }
        let Some(children) = children_by_parent.get(&pino) else {
            continue;
        };
        for child in children {
            if entries.len() >= max_entries {
                break;
            }
            let path = if prefix.is_empty() {
                child.name.clone()
            } else {
                format!("{prefix}/{}", child.name)
            };
            if child.dtype == 4 {
                entries.push(FsEntry {
                    path: path.clone(),
                    is_dir: true,
                    symlink: None,
                    size: 0,
                    data: Vec::new(),
                });
                queue.push_back((child.ino, path, depth + 1));
            } else {
                let mut assembled = Vec::new();
                if let Some(frags) = inodes.get(&child.ino) {
                    let max_end = frags
                        .iter()
                        .map(|f| f.offset.saturating_add(f.data.len()))
                        .max()
                        .unwrap_or(0);
                    if max_end <= max_total_bytes {
                        assembled.resize(max_end, 0);
                        for frag in frags {
                            let end = frag.offset + frag.data.len();
                            assembled[frag.offset..end].copy_from_slice(&frag.data);
                        }
                    }
                }
                entries.push(FsEntry {
                    path,
                    is_dir: false,
                    symlink: None,
                    size: assembled.len(),
                    data: assembled,
                });
            }
        }
    }
    Ok(entries)
}

fn jffs2_rtime_decompress(src: &[u8], outlen: usize) -> Vec<u8> {
    let mut out = vec![0u8; outlen];
    let mut positions = [0usize; 256];
    let mut pos = 0usize;
    let mut outpos = 0usize;
    while outpos < outlen && pos + 2 <= src.len() {
        let value = src[pos];
        pos += 1;
        let mut repeat = src[pos] as usize;
        pos += 1;
        out[outpos] = value;
        outpos += 1;
        let backoffs = positions[usize::from(value)];
        positions[usize::from(value)] = outpos;
        if repeat > 0 {
            let mut src_idx = backoffs;
            while repeat > 0 && outpos < outlen {
                out[outpos] = if src_idx < outpos { out[src_idx] } else { 0 };
                outpos += 1;
                src_idx += 1;
                repeat -= 1;
            }
        }
    }
    out.truncate(outpos);
    out
}

/// Convert parsed EROFS entries into generic `FsEntry` rows.
pub fn parse_erofs_entries(
    bytes: &[u8],
    max_entries: usize,
    max_total_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let report = crate::erofs::parse_erofs(bytes, max_entries, max_total_bytes)?;
    Ok(report
        .entries
        .into_iter()
        .map(|e| FsEntry {
            path: e.path,
            is_dir: e.is_dir,
            symlink: e.symlink,
            size: e.size,
            data: e.data,
        })
        .collect())
}

/// Convert parsed QNX IFS entries into generic `FsEntry` rows.
pub fn parse_qnx_ifs_entries(
    bytes: &[u8],
    max_entries: usize,
    max_total_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let report = crate::qnx::parse_qnx_ifs(bytes, max_entries, max_total_bytes)?;
    Ok(report
        .entries
        .into_iter()
        .map(|e| FsEntry {
            path: e.path,
            is_dir: e.is_dir,
            symlink: e.symlink,
            size: e.size,
            data: e.data,
        })
        .collect())
}

/// Convert parsed QNX6FS entries into generic `FsEntry` rows.
pub fn parse_qnx6fs_entries(
    bytes: &[u8],
    max_entries: usize,
    max_total_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let report = crate::qnx::parse_qnx6fs(bytes, max_entries, max_total_bytes)?;
    Ok(report
        .entries
        .into_iter()
        .map(|e| FsEntry {
            path: e.path,
            is_dir: e.is_dir,
            symlink: e.symlink,
            size: e.size,
            data: e.data,
        })
        .collect())
}

fn le16_at(bytes: &[u8], off: usize) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(off..off.checked_add(2)?)?.try_into().ok()?;
    Some(u16::from_le_bytes(raw))
}

fn le32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_le_bytes(raw))
}

fn be32_at(bytes: &[u8], off: usize) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off.checked_add(4)?)?.try_into().ok()?;
    Some(u32::from_be_bytes(raw))
}

#[cfg(test)]
mod tests {
    use super::*;
    use backhand::traits::CompressionAction;
    use backhand::v4::compressor::Compressor;
    use flate2::Compression;
    use flate2::write::ZlibEncoder;
    use std::io::Write;

    #[test]
    fn squashfs_pure_rust_compressor_supports_all_codecs() {
        let sample = b"hand-of-zeus squashfs pure-rust verification payload!";

        // 1. Uncompressed
        let mut raw_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(sample, &mut raw_out, Compressor::Uncompressed)
            .unwrap();
        assert_eq!(raw_out, sample);

        // 2. Gzip (zlib framing)
        let mut zenc = ZlibEncoder::new(Vec::new(), Compression::default());
        zenc.write_all(sample).unwrap();
        let zbytes = zenc.finish().unwrap();
        let mut gzip_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(&zbytes, &mut gzip_out, Compressor::Gzip)
            .unwrap();
        assert_eq!(gzip_out, sample);

        // 3. LZ4
        let lz4_bytes = lz4_flex::compress(sample);
        let mut lz4_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(&lz4_bytes, &mut lz4_out, Compressor::Lz4)
            .unwrap();
        assert_eq!(lz4_out, sample);

        // 4. XZ
        let mut xz_bytes = Vec::new();
        lzma_rs::xz_compress(&mut Cursor::new(sample), &mut xz_bytes).unwrap();
        let mut xz_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(&xz_bytes, &mut xz_out, Compressor::Xz)
            .unwrap();
        assert_eq!(xz_out, sample);

        // 5. LZMA
        let mut lzma_bytes = Vec::new();
        lzma_rs::lzma_compress(&mut Cursor::new(sample), &mut lzma_bytes).unwrap();
        let mut lzma_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(&lzma_bytes, &mut lzma_out, Compressor::Lzma)
            .unwrap();
        assert_eq!(lzma_out, sample);

        // 6. Zstd (valid raw-block Zstandard frame for b"hello")
        let zstd_hello = [
            0x28u8, 0xb5, 0x2f, 0xfd, 0x20, 0x05, 0x29, 0x00, 0x00, b'h', b'e', b'l', b'l', b'o',
        ];
        let mut zstd_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(&zstd_hello, &mut zstd_out, Compressor::Zstd)
            .unwrap();
        assert_eq!(zstd_out, b"hello");

        // 7. LZO1X (pure-Rust SquashFS LZO decompression)
        let lzo_in = crate::lzo::compress_lzo1x(sample);
        let mut lzo_out = Vec::new();
        PURE_RUST_SQUASHFS_COMPRESSOR
            .decompress(&lzo_in, &mut lzo_out, Compressor::Lzo)
            .unwrap();
        assert_eq!(lzo_out, sample);
    }

    #[test]
    fn parses_cpio_newc_and_tar_ustar_in_pure_rust() {
        // Build minimal CPIO newc with 1 file + TRAILER!!!
        let mut cpio = Vec::new();
        let name = b"etc/passwd\0";
        let body = b"root:x:0:0:root:/root:/bin/sh\n";
        let hdr = format!(
            "07070100000001{:08x}00000000000000000000000100000000{:08x}00000000000000000000000000000000{:08x}00000000",
            0o100644u32,
            body.len(),
            name.len()
        );
        cpio.extend_from_slice(hdr.as_bytes());
        cpio.extend_from_slice(name);
        while !cpio.len().is_multiple_of(4) {
            cpio.push(0);
        }
        cpio.extend_from_slice(body);
        while !cpio.len().is_multiple_of(4) {
            cpio.push(0);
        }
        let trailer = b"TRAILER!!!\0";
        let thdr = format!(
            "0707010000000000000000000000000000000000000000010000000000000000000000000000000000000000000000{:08x}00000000",
            trailer.len()
        );
        assert_eq!(thdr.len(), 110);
        cpio.extend_from_slice(thdr.as_bytes());
        cpio.extend_from_slice(trailer);
        while !cpio.len().is_multiple_of(4) {
            cpio.push(0);
        }

        let entries = parse_cpio_newc(&cpio, 64, 65536).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "etc/passwd");
        assert_eq!(entries[0].data, body);

        // Minimal POSIX ustar TAR test
        let mut tar = vec![0u8; 1536];
        let fname = b"bin/init";
        tar[..fname.len()].copy_from_slice(fname);
        tar[124..135].copy_from_slice(b"00000000005");
        tar[156] = b'0';
        tar[257..262].copy_from_slice(b"ustar");
        tar[512..517].copy_from_slice(b"hello");
        let tar_entries = parse_tar(&tar, 16, 4096).unwrap();
        assert_eq!(tar_entries.len(), 1);
        assert_eq!(tar_entries[0].path, "bin/init");
        assert_eq!(tar_entries[0].data, b"hello");
    }

    #[test]
    fn parses_fat16_image_in_pure_rust() {
        // Minimal FAT16 image: 1 reserved sector, 1 FAT (1 sector), 16 root entries (1 sector), clusters start at sector 3
        let mut img = vec![0u8; 8 * 512];
        img[0..3].copy_from_slice(&[0xEB, 0x3C, 0x90]);
        img[11..13].copy_from_slice(&512u16.to_le_bytes());
        img[13] = 1; // sectors per cluster
        img[14..16].copy_from_slice(&1u16.to_le_bytes()); // reserved
        img[16] = 1; // num FATs
        img[17..19].copy_from_slice(&16u16.to_le_bytes()); // root entries -> 1 sector
        img[19..21].copy_from_slice(&8192u16.to_le_bytes()); // >4085 clusters -> FAT16
        img[22..24].copy_from_slice(&1u16.to_le_bytes()); // fat size 1 sector
        img[54..62].copy_from_slice(b"FAT16   ");
        img[510] = 0x55;
        img[511] = 0xAA;

        // FAT[2] = EOC (0xFFFF)
        let fat_off = 512;
        img[fat_off + 4..fat_off + 6].copy_from_slice(&0xFFFFu16.to_le_bytes());

        // Root directory at sector 2 (offset 1024): CONFIG.TXT at cluster 2
        let root_off = 1024;
        img[root_off..root_off + 11].copy_from_slice(b"CONFIG  TXT");
        img[root_off + 11] = 0x20;
        img[root_off + 26..root_off + 28].copy_from_slice(&2u16.to_le_bytes());
        let body = b"uart=115200\n";
        img[root_off + 28..root_off + 32].copy_from_slice(&(body.len() as u32).to_le_bytes());

        // Cluster 2 data at sector 3 (offset 1536)
        img[1536..1536 + body.len()].copy_from_slice(body);

        let entries = parse_fat(&img, 32, 4096).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "CONFIG.TXT");
        assert_eq!(entries[0].data, body);
    }

    #[test]
    fn parses_ext2_image_in_pure_rust() {
        let mut img = vec![0u8; 8 * 1024];
        // Superblock at 1024 (block_size = 1024 -> block 1)
        let sb = 1024;
        img[sb..sb + 4].copy_from_slice(&16u32.to_le_bytes()); // inodes_count
        img[sb + 4..sb + 8].copy_from_slice(&8u32.to_le_bytes()); // blocks_count
        img[sb + 20..sb + 24].copy_from_slice(&1u32.to_le_bytes()); // first_data_block
        img[sb + 24..sb + 28].copy_from_slice(&0u32.to_le_bytes()); // log_block_size -> 1024
        img[sb + 40..sb + 44].copy_from_slice(&16u32.to_le_bytes()); // inodes_per_group
        img[sb + 56..sb + 58].copy_from_slice(&0xEF53u16.to_le_bytes());

        // BGDT at block 2 (offset 2048): inode table at block 3 (offset 3072)
        img[2048 + 8..2048 + 12].copy_from_slice(&3u32.to_le_bytes());

        // Inode 2 (root dir) at inode_table + 1*128 = 3200 -> data at block 5 (offset 5120)
        let root_ino = 3072 + 128;
        img[root_ino..root_ino + 2].copy_from_slice(&0x41EDu16.to_le_bytes());
        img[root_ino + 4..root_ino + 8].copy_from_slice(&1024u32.to_le_bytes());
        img[root_ino + 40..root_ino + 44].copy_from_slice(&5u32.to_le_bytes());

        // Directory entry inside block 5 (5120): inode 3 named "motd"
        img[5120..5124].copy_from_slice(&3u32.to_le_bytes());
        img[5124..5126].copy_from_slice(&1024u16.to_le_bytes());
        img[5126] = 4;
        img[5127] = 1;
        img[5128..5132].copy_from_slice(b"motd");

        // Inode 3 (regular file) at 3072 + 2*128 = 3328 -> data at block 6 (offset 6144)
        let body = b"ext2 ok\n";
        let file_ino = 3072 + 256;
        img[file_ino..file_ino + 2].copy_from_slice(&0x81A4u16.to_le_bytes());
        img[file_ino + 4..file_ino + 8].copy_from_slice(&(body.len() as u32).to_le_bytes());
        img[file_ino + 40..file_ino + 44].copy_from_slice(&6u32.to_le_bytes());
        img[6144..6144 + body.len()].copy_from_slice(body);

        let entries = parse_ext(&img, 32, 4096).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "motd");
        assert_eq!(entries[0].data, body);
    }

    #[test]
    fn parses_uefi_ffs_firmware_volume_in_pure_rust() {
        let mut fv = vec![0xFFu8; 256];
        fv[0..32].fill(0);
        fv[32..40].copy_from_slice(&256u64.to_le_bytes());
        fv[40..44].copy_from_slice(b"_FVH");
        fv[48..50].copy_from_slice(&72u16.to_le_bytes()); // header len -> FFS starts at 72
        fv[50..52].copy_from_slice(&0u16.to_le_bytes());
        fv[52..54].copy_from_slice(&0u16.to_le_bytes());

        // Build UI section ("DxeCore\0" UTF-16LE = 16 bytes + 4 header = 20) + PE32 section (b"MZ" + 4 hdr = 6)
        let ui_utf16: Vec<u8> = "DxeCore\0"
            .encode_utf16()
            .flat_map(|u| u.to_le_bytes())
            .collect();
        let ui_sec_len = 4 + ui_utf16.len(); // 20 (already 4-byte aligned)
        let pe_data = b"MZ\x90\x00";
        let pe_sec_len = 4 + pe_data.len(); // 8
        let ffs_total = 24 + ui_sec_len + pe_sec_len;

        let p = 72;
        fv[p..p + 16].copy_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16]);
        fv[p + 18] = 0x07; // EFI_FV_FILETYPE_DRIVER
        fv[p + 19] = 0x00;
        fv[p + 20] = (ffs_total & 0xFF) as u8;
        fv[p + 21] = ((ffs_total >> 8) & 0xFF) as u8;
        fv[p + 22] = ((ffs_total >> 16) & 0xFF) as u8;
        fv[p + 23] = 0xF8;

        // UI section
        let s1 = p + 24;
        fv[s1] = ui_sec_len as u8;
        fv[s1 + 1] = 0;
        fv[s1 + 2] = 0;
        fv[s1 + 3] = 0x15; // EFI_SECTION_USER_INTERFACE
        fv[s1 + 4..s1 + 4 + ui_utf16.len()].copy_from_slice(&ui_utf16);

        // PE32 section
        let s2 = s1 + ui_sec_len;
        fv[s2] = pe_sec_len as u8;
        fv[s2 + 1] = 0;
        fv[s2 + 2] = 0;
        fv[s2 + 3] = 0x10; // EFI_SECTION_PE32
        fv[s2 + 4..s2 + 8].copy_from_slice(pe_data);

        let entries = parse_uefi_ffs(&fv, 32, 4096).unwrap();
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].path, "DxeCore.efi");
        assert_eq!(entries[0].data, pe_data);
    }

    #[test]
    fn parses_romfs_cramfs_jffs2_android_boot_sparse_and_ubifs() {
        // 1. RomFS synthetic image containing root file "init"
        let mut rom = Vec::new();
        rom.extend_from_slice(b"-rom1fs-");
        rom.extend_from_slice(&0u32.to_be_bytes()); // full size placeholder
        rom.extend_from_slice(&0u32.to_be_bytes()); // checksum
        rom.extend_from_slice(b"testvol\0\0\0\0\0\0\0\0\0"); // 16-byte volume name -> hdr at 32
        let hdr_off = rom.len();
        rom.extend_from_slice(&2u32.to_be_bytes()); // next=0, type=2 (file)
        rom.extend_from_slice(&0u32.to_be_bytes());
        let body = b"ok!";
        rom.extend_from_slice(&(body.len() as u32).to_be_bytes());
        rom.extend_from_slice(&0u32.to_be_bytes());
        rom.extend_from_slice(b"init\0\0\0\0\0\0\0\0\0\0\0\0");
        rom.extend_from_slice(body);
        while !rom.len().is_multiple_of(16) {
            rom.push(0);
        }
        let sz = rom.len() as u32;
        rom[8..12].copy_from_slice(&sz.to_be_bytes());
        let _ = hdr_off;
        let rom_entries = parse_romfs(&rom, 32, 4096).unwrap();
        assert_eq!(rom_entries.len(), 1);
        assert_eq!(rom_entries[0].path, "init");
        assert_eq!(rom_entries[0].data, body);

        // 2. CramFS synthetic image with "hello.txt" compressed with zlib
        use flate2::{Compression as FComp, write::ZlibEncoder};
        use std::io::Write as _;
        let mut zl = ZlibEncoder::new(Vec::new(), FComp::default());
        zl.write_all(b"cram ok").unwrap();
        let compressed = zl.finish().unwrap();
        let mut cram = vec![0u8; 256];
        cram[0..4].copy_from_slice(&0x28CD_3D45_u32.to_le_bytes());
        cram[16..32].copy_from_slice(b"Compressed ROMFS");
        // root inode at 64: dir mode=0x4000, size=24, namelen=0, offset=24 (96/4)
        cram[64..66].copy_from_slice(&0x4000u16.to_le_bytes());
        cram[68..72].copy_from_slice(&24u32.to_le_bytes());
        cram[72..76].copy_from_slice(&(24u32 << 6).to_le_bytes());
        // child entry at 96: mode=0x8000, size=7, namelen=3*4=12 bytes, data_off = 120 -> 30
        cram[96..98].copy_from_slice(&0x8000u16.to_le_bytes());
        cram[100..104].copy_from_slice(&7u32.to_le_bytes());
        cram[104..108].copy_from_slice(&(((120u32 / 4) << 6) | 3).to_le_bytes());
        cram[108..120].copy_from_slice(b"hello.txt\0\0\0");
        let blk_end = (124 + compressed.len()) as u32;
        cram[120..124].copy_from_slice(&blk_end.to_le_bytes());
        cram[124..124 + compressed.len()].copy_from_slice(&compressed);
        let cram_entries = parse_cramfs(&cram, 32, 4096).unwrap();
        assert_eq!(cram_entries.len(), 1);
        assert_eq!(cram_entries[0].path, "hello.txt");
        assert_eq!(cram_entries[0].data, b"cram ok");

        // 3. JFFS2 LE synthetic dirent + inode
        let mut jffs = Vec::new();
        // dirent: pino=1, version=1, ino=2, nsize=5, dtype=8 (file), name="cfg.t"
        let d_tot = 45u32;
        jffs.extend_from_slice(&0x1985u16.to_le_bytes());
        jffs.extend_from_slice(&0xE001u16.to_le_bytes());
        jffs.extend_from_slice(&d_tot.to_le_bytes());
        jffs.extend_from_slice(&0u32.to_le_bytes());
        jffs.extend_from_slice(&1u32.to_le_bytes()); // pino
        jffs.extend_from_slice(&1u32.to_le_bytes()); // ver
        jffs.extend_from_slice(&2u32.to_le_bytes()); // ino
        jffs.extend_from_slice(&0u32.to_le_bytes()); // mctime
        jffs.push(5); // nsize
        jffs.push(8); // DT_REG
        jffs.extend_from_slice(&[0u8; 10]); // align to 40
        jffs.extend_from_slice(b"cfg.t");
        while !jffs.len().is_multiple_of(4) {
            jffs.push(0);
        }
        // inode: ino=2, off=0, csize=4, dsize=4, compr=0 (none)
        let i_tot = 68u32 + 4;
        let i_start = jffs.len();
        jffs.resize(i_start + i_tot as usize, 0);
        jffs[i_start..i_start + 2].copy_from_slice(&0x1985u16.to_le_bytes());
        jffs[i_start + 2..i_start + 4].copy_from_slice(&0xE002u16.to_le_bytes());
        jffs[i_start + 4..i_start + 8].copy_from_slice(&i_tot.to_le_bytes());
        jffs[i_start + 12..i_start + 16].copy_from_slice(&2u32.to_le_bytes());
        jffs[i_start + 40..i_start + 44].copy_from_slice(&0u32.to_le_bytes());
        jffs[i_start + 44..i_start + 48].copy_from_slice(&4u32.to_le_bytes());
        jffs[i_start + 48..i_start + 52].copy_from_slice(&4u32.to_le_bytes());
        jffs[i_start + 68..i_start + 72].copy_from_slice(b"test");
        let jffs_entries = parse_jffs2(&jffs, 32, 4096).unwrap();
        assert_eq!(jffs_entries.len(), 1);
        assert_eq!(jffs_entries[0].path, "cfg.t");
        assert_eq!(jffs_entries[0].data, b"test");

        // 4. Android boot image v0
        let mut aboot = vec![0u8; 6144];
        aboot[..8].copy_from_slice(b"ANDROID!");
        aboot[8..12].copy_from_slice(&4u32.to_le_bytes()); // kernel=4
        aboot[16..20].copy_from_slice(&3u32.to_le_bytes()); // ramdisk=3
        aboot[36..40].copy_from_slice(&2048u32.to_le_bytes()); // page_size=2048
        aboot[2048..2052].copy_from_slice(b"KERN");
        aboot[4096..4099].copy_from_slice(b"RAM");
        let ab = parse_android_bootimg(&aboot, 65536).unwrap();
        assert_eq!(ab.len(), 2);
        assert_eq!(ab[0].path, "kernel");
        assert_eq!(ab[0].data, b"KERN");
        assert_eq!(ab[1].data, b"RAM");

        // 5. Android sparse image (FILL + DONT_CARE)
        let mut sparse = Vec::new();
        sparse.extend_from_slice(&0xED26_FF3A_u32.to_le_bytes());
        sparse.extend_from_slice(&1u16.to_le_bytes());
        sparse.extend_from_slice(&0u16.to_le_bytes());
        sparse.extend_from_slice(&28u16.to_le_bytes());
        sparse.extend_from_slice(&12u16.to_le_bytes());
        sparse.extend_from_slice(&16u32.to_le_bytes()); // blk_sz = 16
        sparse.extend_from_slice(&2u32.to_le_bytes()); // total_blks = 2
        sparse.extend_from_slice(&2u32.to_le_bytes()); // total_chunks = 2
        sparse.extend_from_slice(&0u32.to_le_bytes());
        // chunk 0: FILL 1 blk of 0xAA
        sparse.extend_from_slice(&0xCAC2u16.to_le_bytes());
        sparse.extend_from_slice(&0u16.to_le_bytes());
        sparse.extend_from_slice(&1u32.to_le_bytes());
        sparse.extend_from_slice(&16u32.to_le_bytes());
        sparse.extend_from_slice(&[0xAA, 0xAA, 0xAA, 0xAA]);
        // chunk 1: DONT_CARE 1 blk
        sparse.extend_from_slice(&0xCAC3u16.to_le_bytes());
        sparse.extend_from_slice(&0u16.to_le_bytes());
        sparse.extend_from_slice(&1u32.to_le_bytes());
        sparse.extend_from_slice(&12u32.to_le_bytes());
        let unsparsed = parse_android_sparse(&sparse, 65536).unwrap();
        assert_eq!(unsparsed.len(), 32);
        assert!(unsparsed[..16].iter().all(|&b| b == 0xAA));
        assert!(unsparsed[16..].iter().all(|&b| b == 0));

        // 6. UBIFS info
        let mut ubi = vec![0u8; 128];
        ubi[0..4].copy_from_slice(b"UBI#");
        ubi[4] = 1;
        ubi[16..20].copy_from_slice(&2048u32.to_be_bytes());
        ubi[20..24].copy_from_slice(&4096u32.to_be_bytes());
        ubi[64..68].copy_from_slice(b"UBI!");
        let uinfo = parse_ubifs_info(&ubi).unwrap();
        assert_eq!(uinfo.peb_count, 1);
        assert_eq!(uinfo.vid_headers, 1);
        assert_eq!(uinfo.vid_hdr_offset, 2048);

        // Truncated rejection checks
        assert!(parse_romfs(b"bad", 8, 1024).is_err());
        assert!(parse_cramfs(b"bad", 8, 1024).is_err());
        assert!(parse_jffs2(b"bad", 8, 1024).is_err());
        assert!(parse_android_bootimg(b"bad", 1024).is_err());
        assert!(parse_android_sparse(b"bad", 1024).is_err());
        assert!(parse_ubifs_info(b"bad").is_err());
    }
}
