#![forbid(unsafe_code)]

use flate2::read::ZlibDecoder;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::io::Read;
use zeus_core::sha256_hex;

const STARTUP_MAGIC_LE: u32 = 0x00FF_7EEB;
const STARTUP_MAGIC_BE: u32 = 0xEB7E_FF00;
const IMAGEFS_SIG: &[u8; 8] = b"imagefs\0";
const QNX6_SUPER_MAGIC: u32 = 0x6819_1122;
const QNX6_SUPERBLOCK_PRIMARY: usize = 0x2000;
const QNX6_DATA_BASE: usize = 0x3000;
const QNX6_INODE_SIZE: usize = 128;
const QNX6_DIR_ENTRY_SIZE: usize = 32;
const QNX6_MAX_LEVELS: u8 = 3;
const QNX6_SPARSE_BLOCK: u32 = u32::MAX;
const MAX_IFS_DECOMPRESSED: usize = 128 * 1024 * 1024;

const S_IFMT: u32 = 0o170000;
const S_IFDIR: u32 = 0o040000;
const S_IFREG: u32 = 0o100000;
const S_IFLNK: u32 = 0o120000;

#[derive(Clone, Copy)]
enum Endian {
    Little,
    Big,
}

impl Endian {
    fn label(self) -> &'static str {
        match self {
            Self::Little => "little",
            Self::Big => "big",
        }
    }

    fn u16(self, bytes: &[u8], off: usize) -> Option<u16> {
        let arr: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(arr),
            Self::Big => u16::from_be_bytes(arr),
        })
    }

    fn u32(self, bytes: &[u8], off: usize) -> Option<u32> {
        let arr: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(arr),
            Self::Big => u32::from_be_bytes(arr),
        })
    }

    fn u64(self, bytes: &[u8], off: usize) -> Option<u64> {
        let arr: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
        Some(match self {
            Self::Little => u64::from_le_bytes(arr),
            Self::Big => u64::from_be_bytes(arr),
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxStartupHeader {
    pub version: u16,
    pub flags1: u8,
    pub flags2: u8,
    pub header_size: u16,
    pub machine: u16,
    pub startup_vaddr: u32,
    pub paddr_bias: u32,
    pub image_paddr: u32,
    pub ram_paddr: u32,
    pub ram_size: u32,
    pub startup_size: u32,
    pub stored_size: u32,
    pub imagefs_paddr: u32,
    pub imagefs_size: u32,
    pub preboot_size: u16,
    pub compression: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxImageHeader {
    pub flags: u32,
    pub image_size: u32,
    pub hdr_dir_size: u32,
    pub dir_offset: u32,
    pub boot_ino: [u32; 4],
    pub script_ino: u32,
    pub chain_paddr: u32,
    pub mountpoint: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxFsEntry {
    pub path: String,
    pub ino: u32,
    pub mode: u32,
    pub uid: u32,
    pub gid: u32,
    pub is_dir: bool,
    pub symlink: Option<String>,
    pub is_script: bool,
    pub is_elf: bool,
    pub size: usize,
    pub sha256: String,
    #[serde(skip)]
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QnxIfsReport {
    pub startup: Option<QnxStartupHeader>,
    pub image_header: QnxImageHeader,
    pub compression: String,
    pub entries: Vec<QnxFsEntry>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Qnx6SuperblockInfo {
    pub endian: String,
    pub block_size: u32,
    pub num_inodes: u32,
    pub num_blocks: u32,
    pub serial: u64,
    pub selected_copy: String,
    pub primary_serial: Option<u64>,
    pub backup_serial: Option<u64>,
    pub crc_valid: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Qnx6FsReport {
    pub superblock: Qnx6SuperblockInfo,
    pub entries: Vec<QnxFsEntry>,
}

fn cstr_lossy(bytes: &[u8]) -> String {
    let end = bytes.iter().position(|&b| b == 0).unwrap_or(bytes.len());
    String::from_utf8_lossy(&bytes[..end]).into_owned()
}

fn compression_name(flags1: u8) -> &'static str {
    match flags1 & 0x1C {
        0x00 => "none",
        0x04 => "zlib",
        0x08 => "ucl",
        0x0C => "lzo",
        0x10 => "lz4",
        _ => "unknown",
    }
}

fn parse_startup_header(bytes: &[u8]) -> Option<(Endian, QnxStartupHeader)> {
    let sig = u32::from_le_bytes(bytes.get(..4)?.try_into().ok()?);
    let endian = if sig == STARTUP_MAGIC_LE {
        Endian::Little
    } else if sig == STARTUP_MAGIC_BE {
        Endian::Big
    } else {
        return None;
    };
    if bytes.len() < 0x34 {
        return None;
    }
    let flags1 = bytes[6];
    let flags2 = bytes[7];
    let header_size = endian.u16(bytes, 8)?;
    if usize::from(header_size) < 0x32 {
        return None;
    }
    Some((
        endian,
        QnxStartupHeader {
            version: endian.u16(bytes, 4)?,
            flags1,
            flags2,
            header_size,
            machine: endian.u16(bytes, 10)?,
            startup_vaddr: endian.u32(bytes, 12)?,
            paddr_bias: endian.u32(bytes, 16)?,
            image_paddr: endian.u32(bytes, 20)?,
            ram_paddr: endian.u32(bytes, 24)?,
            ram_size: endian.u32(bytes, 28)?,
            startup_size: endian.u32(bytes, 32)?,
            stored_size: endian.u32(bytes, 36)?,
            imagefs_paddr: endian.u32(bytes, 40)?,
            imagefs_size: endian.u32(bytes, 44)?,
            preboot_size: endian.u16(bytes, 48)?,
            compression: compression_name(flags1).to_owned(),
        },
    ))
}

fn decompress_zlib_qnx(src: &[u8], expected_size: usize, cap: usize) -> Result<Vec<u8>, String> {
    if expected_size > cap {
        return Err("QNX IFS zlib expanded size exceeds safety budget.".into());
    }
    let mut dec = ZlibDecoder::new(src);
    let mut out = Vec::new();
    dec.by_ref()
        .take(cap as u64 + 1)
        .read_to_end(&mut out)
        .map_err(|e| format!("QNX IFS zlib decode failed: {e}"))?;
    if out.len() <= cap && !out.is_empty() {
        return Ok(out);
    }
    // Fallback: QNX block-framed zlib chunks `[u16/u32 len][zlib_chunk]...`
    let mut pos = 0usize;
    let mut combined = Vec::new();
    while pos + 2 <= src.len() && combined.len() < expected_size {
        let len16 = u16::from_be_bytes([src[pos], src[pos + 1]]) as usize;
        if len16 == 0 {
            break;
        }
        if pos + 2 + len16 <= src.len() {
            let mut d = ZlibDecoder::new(&src[pos + 2..pos + 2 + len16]);
            let mut chunk = Vec::new();
            if d.read_to_end(&mut chunk).is_ok() && !chunk.is_empty() {
                if combined.len().saturating_add(chunk.len()) > cap {
                    return Err("QNX IFS framed zlib exceeds safety budget.".into());
                }
                combined.extend_from_slice(&chunk);
                pos += 2 + len16;
                continue;
            }
        }
        break;
    }
    if !combined.is_empty() {
        Ok(combined)
    } else if !out.is_empty() {
        Ok(out)
    } else {
        Err("QNX IFS zlib stream produced no bytes.".into())
    }
}

fn decompress_lz4_qnx(src: &[u8], expected_size: usize, cap: usize) -> Result<Vec<u8>, String> {
    if expected_size > cap {
        return Err("QNX IFS LZ4 expanded size exceeds safety budget.".into());
    }
    // 1. Standard LZ4 frame magic `0x184D2204`
    if src.starts_with(&[0x04, 0x22, 0x4D, 0x18]) {
        let mut dec = lz4_flex::frame::FrameDecoder::new(src);
        let mut out = Vec::new();
        dec.by_ref()
            .take(cap as u64 + 1)
            .read_to_end(&mut out)
            .map_err(|e| format!("QNX IFS LZ4 frame decode failed: {e}"))?;
        if out.len() > cap {
            return Err("QNX IFS LZ4 frame exceeds safety budget.".into());
        }
        return Ok(out);
    }
    // 2. Single raw LZ4 block when expected_size > 0
    if expected_size > 0
        && let Ok(out) = lz4_flex::block::decompress(src, expected_size)
        && out.starts_with(IMAGEFS_SIG)
    {
        return Ok(out);
    }
    // 3. QNX chunked LZ4 blocks `[u32_le/be compressed_len][raw_lz4_block]`
    for big_endian in [false, true] {
        let mut pos = 0usize;
        let mut out = Vec::new();
        while pos + 4 <= src.len() && out.len() < expected_size.max(cap) {
            let len_arr: [u8; 4] = src[pos..pos + 4].try_into().unwrap();
            let clen = if big_endian {
                u32::from_be_bytes(len_arr)
            } else {
                u32::from_le_bytes(len_arr)
            } as usize;
            if clen == 0 || pos + 4 + clen > src.len() {
                break;
            }
            let block = &src[pos + 4..pos + 4 + clen];
            let max_chunk = (expected_size.saturating_sub(out.len())).clamp(64 * 1024, 1024 * 1024);
            let Ok(chunk) = lz4_flex::block::decompress(block, max_chunk) else {
                out.clear();
                break;
            };
            if out.len().saturating_add(chunk.len()) > cap {
                return Err("QNX IFS chunked LZ4 exceeds safety budget.".into());
            }
            out.extend_from_slice(&chunk);
            pos += 4 + clen;
            if expected_size > 0 && out.len() >= expected_size {
                break;
            }
        }
        if out.starts_with(IMAGEFS_SIG) {
            return Ok(out);
        }
    }
    Err("QNX IFS LZ4 payload could not be decompressed.".into())
}

/// Pure-Rust UCL NRV2B bit-stream decompressor (matches QNX `mkifs` UCL framing).
fn decompress_ucl_nrv2b(src: &[u8], expected_size: usize, cap: usize) -> Result<Vec<u8>, String> {
    if expected_size > cap {
        return Err("QNX IFS UCL expanded size exceeds safety budget.".into());
    }
    struct BitReader<'a> {
        src: &'a [u8],
        pos: usize,
        bb: u32,
        bits_left: u8,
    }
    impl<'a> BitReader<'a> {
        fn bit(&mut self) -> Result<u32, String> {
            if self.bits_left == 0 {
                let chunk: [u8; 4] = self
                    .src
                    .get(self.pos..self.pos + 4)
                    .ok_or("Truncated UCL NRV2B stream.")?
                    .try_into()
                    .map_err(|_| "Truncated UCL NRV2B stream.".to_string())?;
                self.pos += 4;
                self.bb = u32::from_le_bytes(chunk);
                self.bits_left = 32;
            }
            let b = (self.bb >> 31) & 1;
            self.bb <<= 1;
            self.bits_left -= 1;
            Ok(b)
        }
    }

    let mut br = BitReader {
        src,
        pos: 0,
        bb: 0,
        bits_left: 0,
    };
    let mut dst = Vec::with_capacity(expected_size.min(64 * 1024));
    let mut last_m_off = 1usize;

    loop {
        while br.bit()? == 1 {
            let lit = *br.src.get(br.pos).ok_or("Truncated UCL literal.")?;
            br.pos += 1;
            if dst.len() >= cap {
                return Err("QNX IFS UCL output exceeds safety budget.".into());
            }
            dst.push(lit);
        }

        let mut m_off: u32 = 1;
        loop {
            m_off = m_off
                .checked_mul(2)
                .and_then(|v| v.checked_add(br.bit().ok()?))
                .ok_or("UCL offset overflow.")?;
            if br.bit()? == 1 {
                break;
            }
        }

        if m_off == 2 {
            m_off = last_m_off as u32;
        } else {
            let lo = u32::from(*br.src.get(br.pos).ok_or("Truncated UCL offset byte.")?);
            br.pos += 1;
            m_off = ((m_off - 3) << 8) | lo;
            if m_off == u32::MAX {
                break;
            }
            m_off += 1;
            last_m_off = m_off as usize;
        }

        let mut m_len = br.bit()?;
        m_len = (m_len << 1) | br.bit()?;
        if m_len == 0 {
            m_len = 1;
            loop {
                m_len = m_len
                    .checked_mul(2)
                    .and_then(|v| v.checked_add(br.bit().ok()?))
                    .ok_or("UCL match length overflow.")?;
                if br.bit()? == 1 {
                    break;
                }
            }
            m_len += 2;
        }
        if m_off > 0xD00 {
            m_len += 1;
        }
        m_len += 1;

        let off = m_off as usize;
        if off == 0 || off > dst.len() {
            return Err("Invalid UCL back-reference offset.".into());
        }
        if dst.len().saturating_add(m_len as usize) > cap {
            return Err("QNX IFS UCL output exceeds safety budget.".into());
        }
        for _ in 0..m_len {
            let b = dst[dst.len() - off];
            dst.push(b);
        }
    }
    Ok(dst)
}

/// Parse a QNX Neutrino IFS (`Image File System`), handling uncompressed and
/// Zlib / UCL / LZO / LZ4 compressed payloads.
pub fn parse_qnx_ifs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<QnxIfsReport, String> {
    let cap = max_bytes.min(MAX_IFS_DECOMPRESSED);
    let (startup, imagefs_buf, endian, comp_name) =
        if let Some((endian, sh)) = parse_startup_header(bytes) {
            let start = usize::try_from(sh.startup_size)
                .map_err(|_| "QNX IFS startup_size overflow.".to_string())?;
            if start >= bytes.len() {
                return Err("QNX IFS startup_size exceeds image length.".into());
            }
            let stored_end = usize::try_from(sh.stored_size)
                .ok()
                .filter(|&e| e > start && e <= bytes.len())
                .unwrap_or(bytes.len());
            let compressed = &bytes[start..stored_end];
            let expected = usize::try_from(sh.imagefs_size).unwrap_or(0);
            let comp = compression_name(sh.flags1);
            let expanded = match sh.flags1 & 0x1C {
                0x00 => {
                    let take_len = if expected > 0 {
                        expected.min(compressed.len())
                    } else {
                        compressed.len()
                    };
                    if take_len > cap {
                        return Err("QNX IFS uncompressed payload exceeds budget.".into());
                    }
                    compressed[..take_len].to_vec()
                }
                0x04 => decompress_zlib_qnx(compressed, expected, cap)?,
                0x08 => decompress_ucl_nrv2b(compressed, expected, cap)?,
                0x0C => crate::lzo::decompress_lzo1x(compressed, expected, cap)?,
                0x10 => decompress_lz4_qnx(compressed, expected, cap)?,
                other => {
                    return Err(format!(
                        "Unsupported QNX IFS compression code 0x{other:02x}."
                    ));
                }
            };
            let comp_str = comp.to_owned();
            (Some(sh), expanded, endian, comp_str)
        } else if bytes.starts_with(IMAGEFS_SIG) {
            if bytes.len() > cap {
                return Err("QNX imagefs exceeds budget.".into());
            }
            let flags_le = u32::from_le_bytes(bytes[8..12].try_into().unwrap());
            let endian = if flags_le & 1 != 0
                && u32::from_be_bytes(bytes[12..16].try_into().unwrap()) as usize <= bytes.len()
            {
                Endian::Big
            } else {
                Endian::Little
            };
            (None, bytes.to_vec(), endian, "none".to_owned())
        } else {
            return Err("Not a QNX IFS image (missing startup_header / imagefs signature).".into());
        };

    if imagefs_buf.len() < 0x38 || &imagefs_buf[..8] != IMAGEFS_SIG {
        return Err("Decompressed QNX IFS payload lacks imagefs header.".into());
    }
    let flags = endian.u32(&imagefs_buf, 8).unwrap_or(0);
    let image_endian = if flags & 1 != 0 { Endian::Big } else { endian };
    let image_size = image_endian.u32(&imagefs_buf, 12).unwrap_or(0);
    let hdr_dir_size = image_endian.u32(&imagefs_buf, 16).unwrap_or(0);
    let dir_offset = image_endian.u32(&imagefs_buf, 20).unwrap_or(0);
    let boot_ino = [
        image_endian.u32(&imagefs_buf, 24).unwrap_or(0),
        image_endian.u32(&imagefs_buf, 28).unwrap_or(0),
        image_endian.u32(&imagefs_buf, 32).unwrap_or(0),
        image_endian.u32(&imagefs_buf, 36).unwrap_or(0),
    ];
    let script_ino = image_endian.u32(&imagefs_buf, 40).unwrap_or(0);
    let chain_paddr = image_endian.u32(&imagefs_buf, 44).unwrap_or(0);
    let mount_end = (dir_offset as usize).min(imagefs_buf.len());
    let mountpoint = if mount_end > 0x34 {
        cstr_lossy(&imagefs_buf[0x34..mount_end])
    } else if mount_end > 0x30 {
        cstr_lossy(&imagefs_buf[0x30..mount_end])
    } else {
        String::new()
    };

    let image_header = QnxImageHeader {
        flags,
        image_size,
        hdr_dir_size,
        dir_offset,
        boot_ino,
        script_ino,
        chain_paddr,
        mountpoint,
    };

    let dir_end = (hdr_dir_size as usize).min(imagefs_buf.len());
    let mut pos = dir_offset as usize;
    let mut entries = Vec::new();
    let mut used = 0usize;

    while pos + 24 <= dir_end && entries.len() < max_files {
        let rec_size = image_endian.u16(&imagefs_buf, pos).unwrap_or(0) as usize;
        if rec_size == 0 {
            break;
        }
        let next = pos.saturating_add(rec_size);
        if rec_size < 24 || next > dir_end {
            break;
        }
        let ino = image_endian.u32(&imagefs_buf, pos + 4).unwrap_or(0);
        let mode = image_endian.u32(&imagefs_buf, pos + 8).unwrap_or(0);
        let gid = image_endian.u32(&imagefs_buf, pos + 12).unwrap_or(0);
        let uid = image_endian.u32(&imagefs_buf, pos + 16).unwrap_or(0);
        let ftype = mode & S_IFMT;
        let is_script = script_ino != 0 && ino == script_ino;

        if ftype == S_IFDIR {
            let path = cstr_lossy(&imagefs_buf[pos + 24..next]);
            entries.push(QnxFsEntry {
                path,
                ino,
                mode,
                uid,
                gid,
                is_dir: true,
                symlink: None,
                is_script: false,
                is_elf: false,
                size: 0,
                sha256: String::new(),
                data: Vec::new(),
            });
        } else if ftype == S_IFLNK {
            let sym_offset = image_endian.u16(&imagefs_buf, pos + 24).unwrap_or(0) as usize;
            let sym_size = image_endian.u16(&imagefs_buf, pos + 26).unwrap_or(0) as usize;
            let raw_tail = &imagefs_buf[pos + 28..next];
            let name = cstr_lossy(raw_tail);
            let target = if sym_offset > 0 && sym_offset < raw_tail.len() {
                let end = sym_offset.saturating_add(sym_size).min(raw_tail.len());
                cstr_lossy(&raw_tail[sym_offset..end])
            } else {
                let first_nul = raw_tail
                    .iter()
                    .position(|&b| b == 0)
                    .unwrap_or(raw_tail.len());
                if first_nul + 1 < raw_tail.len() {
                    cstr_lossy(&raw_tail[first_nul + 1..])
                } else {
                    String::new()
                }
            };
            entries.push(QnxFsEntry {
                path: name,
                ino,
                mode,
                uid,
                gid,
                is_dir: false,
                symlink: Some(target),
                is_script: false,
                is_elf: false,
                size: 0,
                sha256: String::new(),
                data: Vec::new(),
            });
        } else if (ftype == S_IFREG || is_script) && pos + 32 <= next {
            let file_off = image_endian.u32(&imagefs_buf, pos + 24).unwrap_or(0) as usize;
            let file_len = image_endian.u32(&imagefs_buf, pos + 28).unwrap_or(0) as usize;
            let path = if is_script && cstr_lossy(&imagefs_buf[pos + 32..next]).is_empty() {
                ".script".to_owned()
            } else {
                cstr_lossy(&imagefs_buf[pos + 32..next])
            };
            let data = if file_off < imagefs_buf.len() {
                let avail = (imagefs_buf.len() - file_off).min(file_len);
                let remaining = max_bytes.saturating_sub(used);
                let take = avail.min(remaining);
                used += take;
                imagefs_buf[file_off..file_off + take].to_vec()
            } else {
                Vec::new()
            };
            let is_elf = data.starts_with(b"\x7fELF");
            let sha256 = sha256_hex(&data);
            entries.push(QnxFsEntry {
                path,
                ino,
                mode,
                uid,
                gid,
                is_dir: false,
                symlink: None,
                is_script,
                is_elf,
                size: file_len,
                sha256,
                data,
            });
        }
        pos = (next + 3) & !3;
    }

    Ok(QnxIfsReport {
        startup,
        image_header,
        compression: comp_name,
        entries,
    })
}

#[derive(Clone)]
struct Qnx6ParsedSuper {
    offset: usize,
    endian: Endian,
    serial: u64,
    block_size: u32,
    num_inodes: u32,
    num_blocks: u32,
    crc_valid: bool,
    inodes_size: u64,
    inodes_ptrs: [u32; 16],
    inodes_levels: u8,
    longfile_size: u64,
    longfile_ptrs: [u32; 16],
    longfile_levels: u8,
}

fn parse_qnx6_root_node(bytes: &[u8], off: usize, endian: Endian) -> Option<(u64, [u32; 16], u8)> {
    let size = endian.u64(bytes, off)?;
    let mut ptrs = [0u32; 16];
    for (idx, slot) in ptrs.iter_mut().enumerate() {
        *slot = endian.u32(bytes, off + 8 + idx * 4)?;
    }
    let levels = *bytes.get(off + 72)?;
    if levels > QNX6_MAX_LEVELS {
        return None;
    }
    Some((size, ptrs, levels))
}

fn parse_qnx6_super_at(bytes: &[u8], offset: usize) -> Option<Qnx6ParsedSuper> {
    let sb = bytes.get(offset..offset + 512)?;
    let sig_le = u32::from_le_bytes(sb[0..4].try_into().ok()?);
    let sig_be = u32::from_be_bytes(sb[0..4].try_into().ok()?);
    let endian = if sig_le == QNX6_SUPER_MAGIC {
        Endian::Little
    } else if sig_be == QNX6_SUPER_MAGIC {
        Endian::Big
    } else {
        return None;
    };
    let expected_crc = endian.u32(sb, 4)?;
    let actual_crc = crc32fast::hash(&sb[8..512]);
    let crc_valid = expected_crc == actual_crc;
    let serial = endian.u64(sb, 8)?;
    let block_size = endian.u32(sb, 0x30)?;
    if !block_size.is_power_of_two() || !(512..=65536).contains(&block_size) {
        return None;
    }
    let num_inodes = endian.u32(sb, 0x34)?;
    let num_blocks = endian.u32(sb, 0x38)?;
    let (inodes_size, inodes_ptrs, inodes_levels) = parse_qnx6_root_node(sb, 0x40, endian)?;
    let (longfile_size, longfile_ptrs, longfile_levels) = parse_qnx6_root_node(sb, 0xE0, endian)?;
    Some(Qnx6ParsedSuper {
        offset,
        endian,
        serial,
        block_size,
        num_inodes,
        num_blocks,
        crc_valid,
        inodes_size,
        inodes_ptrs,
        inodes_levels,
        longfile_size,
        longfile_ptrs,
        longfile_levels,
    })
}

#[derive(Clone, Copy)]
struct Qnx6Disk<'a> {
    bytes: &'a [u8],
    data_base: usize,
    block_size: usize,
    endian: Endian,
}

fn read_qnx6_block(
    bytes: &[u8],
    data_base: usize,
    block_size: usize,
    block_num: u32,
) -> Option<&[u8]> {
    if block_num == QNX6_SPARSE_BLOCK {
        return None;
    }
    let start = data_base.checked_add(usize::try_from(block_num).ok()?.checked_mul(block_size)?)?;
    bytes.get(start..start + block_size)
}

fn append_qnx6_tree(
    disk: Qnx6Disk<'_>,
    ptrs: &[u32],
    levels: u8,
    remaining: &mut usize,
    out: &mut Vec<u8>,
) {
    if *remaining == 0 {
        return;
    }
    for &ptr in ptrs {
        if *remaining == 0 {
            break;
        }
        if ptr == QNX6_SPARSE_BLOCK {
            let chunk = (*remaining).min(if levels == 0 {
                disk.block_size
            } else {
                let per = disk.block_size / 4;
                disk.block_size.saturating_mul(per.pow(u32::from(levels)))
            });
            out.resize(out.len() + chunk, 0);
            *remaining -= chunk;
            continue;
        }
        let Some(blk) = read_qnx6_block(disk.bytes, disk.data_base, disk.block_size, ptr) else {
            break;
        };
        if levels == 0 {
            let take = (*remaining).min(disk.block_size);
            out.extend_from_slice(&blk[..take]);
            *remaining -= take;
        } else {
            let child_count = disk.block_size / 4;
            let mut child_ptrs = Vec::with_capacity(child_count);
            for i in 0..child_count {
                if let Some(p) = disk.endian.u32(blk, i * 4) {
                    child_ptrs.push(p);
                }
            }
            append_qnx6_tree(disk, &child_ptrs, levels - 1, remaining, out);
        }
    }
}

fn read_qnx6_data(
    disk: Qnx6Disk<'_>,
    ptrs: &[u32; 16],
    levels: u8,
    size: usize,
    cap: usize,
) -> Vec<u8> {
    let want = size.min(cap);
    let mut remaining = want;
    let mut out = Vec::with_capacity(want.min(64 * 1024));
    append_qnx6_tree(disk, ptrs, levels, &mut remaining, &mut out);
    out.truncate(want);
    out
}

/// Parse a QNX6 Power-Safe filesystem (`QNX6FS`) with dual-superblock generation selection,
/// indirect block trees, long filenames, and symlinks.
pub fn parse_qnx6fs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Qnx6FsReport, String> {
    let primary = parse_qnx6_super_at(bytes, QNX6_SUPERBLOCK_PRIMARY)
        .or_else(|| parse_qnx6_super_at(bytes, 0));
    let mut candidates = Vec::new();
    if let Some(p) = primary {
        let computed_backup = QNX6_DATA_BASE.saturating_add(
            usize::try_from(p.num_blocks)
                .unwrap_or(0)
                .saturating_mul(p.block_size as usize),
        );
        if computed_backup + 512 <= bytes.len()
            && let Some(b) = parse_qnx6_super_at(bytes, computed_backup)
        {
            candidates.push(("backup", b));
        }
        candidates.insert(0, ("primary", p));
    }
    if bytes.len() >= 0x1000 {
        let tail_aligned = (bytes.len() - 0x1000) & !0x0FFF;
        if tail_aligned != QNX6_SUPERBLOCK_PRIMARY
            && tail_aligned != 0
            && !candidates.iter().any(|(_, c)| c.offset == tail_aligned)
            && let Some(b) = parse_qnx6_super_at(bytes, tail_aligned)
        {
            candidates.push(("backup", b));
        }
    }
    if candidates.is_empty() {
        return Err("Not a valid QNX6FS image (missing 0x68191122 superblock).".into());
    }

    let primary_serial = candidates
        .iter()
        .find(|(role, _)| *role == "primary")
        .map(|(_, s)| s.serial);
    let backup_serial = candidates
        .iter()
        .find(|(role, _)| *role == "backup")
        .map(|(_, s)| s.serial);

    let (selected_copy, sb) = candidates
        .into_iter()
        .max_by_key(|(role, s)| (s.crc_valid, s.serial, *role == "backup"))
        .unwrap();

    let block_size = sb.block_size as usize;
    let data_base = if sb.offset == 0 {
        0x1000
    } else {
        QNX6_DATA_BASE
    };

    let disk = Qnx6Disk {
        bytes,
        data_base,
        block_size,
        endian: sb.endian,
    };
    let inode_table = read_qnx6_data(
        disk,
        &sb.inodes_ptrs,
        sb.inodes_levels,
        usize::try_from(sb.inodes_size).unwrap_or(0),
        32 * 1024 * 1024,
    );
    let longfile_table = read_qnx6_data(
        disk,
        &sb.longfile_ptrs,
        sb.longfile_levels,
        usize::try_from(sb.longfile_size).unwrap_or(0),
        8 * 1024 * 1024,
    );

    #[derive(Clone)]
    struct InodeRec {
        size: usize,
        uid: u32,
        gid: u32,
        mode: u16,
        ptrs: [u32; 16],
        levels: u8,
        status: u8,
    }

    let load_inode = |ino: u32| -> Option<InodeRec> {
        if ino == 0 {
            return None;
        }
        let off = usize::try_from(ino - 1)
            .ok()?
            .checked_mul(QNX6_INODE_SIZE)?;
        let raw = inode_table.get(off..off + QNX6_INODE_SIZE)?;
        let size = usize::try_from(sb.endian.u64(raw, 0)?).ok()?;
        let uid = sb.endian.u32(raw, 8)?;
        let gid = sb.endian.u32(raw, 12)?;
        let mode = sb.endian.u16(raw, 0x20)?;
        let mut ptrs = [0u32; 16];
        for (i, slot) in ptrs.iter_mut().enumerate() {
            *slot = sb.endian.u32(raw, 0x24 + i * 4)?;
        }
        let levels = raw[0x64];
        let status = raw[0x65];
        if levels > QNX6_MAX_LEVELS {
            return None;
        }
        Some(InodeRec {
            size,
            uid,
            gid,
            mode,
            ptrs,
            levels,
            status,
        })
    };

    let lookup_longname = |idx: u32| -> Option<String> {
        // Primary QNX6 format: 512-byte slots `[u16 len][utf8]`
        if let Some(slot_off) = usize::try_from(idx).ok()?.checked_mul(512)
            && let Some(rec) = longfile_table.get(slot_off..slot_off + 512)
        {
            let len = usize::from(sb.endian.u16(rec, 0)?).min(510);
            if len > 0 {
                return Some(String::from_utf8_lossy(&rec[2..2 + len]).into_owned());
            }
        }
        // Alternate compact offset into longfile_table
        let off = usize::try_from(idx).ok()?;
        let rec = longfile_table.get(off..)?;
        let len = usize::from(sb.endian.u16(rec, 0)?).min(rec.len().saturating_sub(2));
        (len > 0).then(|| String::from_utf8_lossy(&rec[2..2 + len]).into_owned())
    };

    let mut entries = Vec::new();
    let mut visited = BTreeSet::new();
    let mut queue = vec![(1u32, String::new())];
    let mut used = 0usize;

    while let Some((dir_ino, prefix)) = queue.pop() {
        if !visited.insert(dir_ino) || entries.len() >= max_files {
            continue;
        }
        let Some(dir_rec) = load_inode(dir_ino) else {
            continue;
        };
        if u32::from(dir_rec.mode) & S_IFMT != S_IFDIR {
            continue;
        }
        let dir_bytes = read_qnx6_data(
            disk,
            &dir_rec.ptrs,
            dir_rec.levels,
            dir_rec.size,
            4 * 1024 * 1024,
        );
        for chunk in dir_bytes.as_chunks::<QNX6_DIR_ENTRY_SIZE>().0 {
            if entries.len() >= max_files {
                break;
            }
            let child_ino = sb.endian.u32(chunk, 0).unwrap_or(0);
            if child_ino == 0 {
                continue;
            }
            let name_len = chunk[4];
            let name = if name_len == 0xFF {
                let idx = sb.endian.u32(chunk, 8).unwrap_or(u32::MAX);
                lookup_longname(idx).unwrap_or_default()
            } else {
                let take = usize::from(name_len).min(27);
                String::from_utf8_lossy(&chunk[5..5 + take]).into_owned()
            };
            if name.is_empty() || name == "." || name == ".." {
                continue;
            }
            let path = if prefix.is_empty() {
                name
            } else {
                format!("{prefix}/{name}")
            };
            let Some(child) = load_inode(child_ino) else {
                continue;
            };
            if child.status == 0 && child.mode == 0 {
                continue;
            }
            let mode = u32::from(child.mode);
            let ftype = mode & S_IFMT;
            if ftype == S_IFDIR {
                entries.push(QnxFsEntry {
                    path: path.clone(),
                    ino: child_ino,
                    mode,
                    uid: child.uid,
                    gid: child.gid,
                    is_dir: true,
                    symlink: None,
                    is_script: false,
                    is_elf: false,
                    size: 0,
                    sha256: String::new(),
                    data: Vec::new(),
                });
                queue.push((child_ino, path));
            } else if ftype == S_IFLNK {
                let target_bytes =
                    read_qnx6_data(disk, &child.ptrs, child.levels, child.size, 4096);
                entries.push(QnxFsEntry {
                    path,
                    ino: child_ino,
                    mode,
                    uid: child.uid,
                    gid: child.gid,
                    is_dir: false,
                    symlink: Some(cstr_lossy(&target_bytes)),
                    is_script: false,
                    is_elf: false,
                    size: 0,
                    sha256: String::new(),
                    data: Vec::new(),
                });
            } else if ftype == S_IFREG {
                let remaining = max_bytes.saturating_sub(used);
                let data = read_qnx6_data(disk, &child.ptrs, child.levels, child.size, remaining);
                used += data.len();
                let is_elf = data.starts_with(b"\x7fELF");
                let sha256 = sha256_hex(&data);
                entries.push(QnxFsEntry {
                    path,
                    ino: child_ino,
                    mode,
                    uid: child.uid,
                    gid: child.gid,
                    is_dir: false,
                    symlink: None,
                    is_script: false,
                    is_elf,
                    size: child.size,
                    sha256,
                    data,
                });
            }
        }
    }

    Ok(Qnx6FsReport {
        superblock: Qnx6SuperblockInfo {
            endian: sb.endian.label().to_owned(),
            block_size: sb.block_size,
            num_inodes: sb.num_inodes,
            num_blocks: sb.num_blocks,
            serial: sb.serial,
            selected_copy: selected_copy.to_owned(),
            primary_serial,
            backup_serial,
            crc_valid: sb.crc_valid,
        },
        entries,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::{Compression as FlateLevel, write::ZlibEncoder};
    use std::io::Write;

    fn build_sample_imagefs(elf_payload: &[u8]) -> Vec<u8> {
        // Construct an uncompressed QNX imagefs with: dir `bin`, ELF file `bin/gateway`,
        // symlink `bin/gw -> gateway`, and boot script `.script`.
        let dir_offset = 0x40u32;
        let mut dir_bytes = Vec::new();
        // Entry 1: dir `bin`
        let mut e1 = vec![0u8; 32];
        e1[0..2].copy_from_slice(&32u16.to_le_bytes());
        e1[4..8].copy_from_slice(&2u32.to_le_bytes());
        e1[8..12].copy_from_slice(&(S_IFDIR | 0o755).to_le_bytes());
        e1[24..28].copy_from_slice(b"bin\0");
        dir_bytes.extend_from_slice(&e1);

        // Placeholder for Entry 2 (file `bin/gateway`), Entry 3 (symlink), Entry 4 (script)
        let e2_size = (32 + b"bin/gateway\0".len() + 3) & !3;
        let e3_tail = b"bin/gw\0gateway\0";
        let e3_size = (28 + e3_tail.len() + 3) & !3;
        let script = b"/bin/gateway &\n";
        let e4_size = (32 + b".script\0".len() + 3) & !3;
        let hdr_dir_size = dir_offset as usize + dir_bytes.len() + e2_size + e3_size + e4_size + 4;

        let file_off = (hdr_dir_size + 15) & !15;
        let script_off = (file_off + elf_payload.len() + 15) & !15;
        let total_size = script_off + script.len();

        let mut e2 = vec![0u8; e2_size];
        e2[0..2].copy_from_slice(&(e2_size as u16).to_le_bytes());
        e2[4..8].copy_from_slice(&3u32.to_le_bytes());
        e2[8..12].copy_from_slice(&(S_IFREG | 0o755).to_le_bytes());
        e2[12..16].copy_from_slice(&100u32.to_le_bytes());
        e2[16..20].copy_from_slice(&1000u32.to_le_bytes());
        e2[24..28].copy_from_slice(&(file_off as u32).to_le_bytes());
        e2[28..32].copy_from_slice(&(elf_payload.len() as u32).to_le_bytes());
        e2[32..32 + b"bin/gateway\0".len()].copy_from_slice(b"bin/gateway\0");
        dir_bytes.extend_from_slice(&e2);

        let mut e3 = vec![0u8; e3_size];
        e3[0..2].copy_from_slice(&(e3_size as u16).to_le_bytes());
        e3[4..8].copy_from_slice(&4u32.to_le_bytes());
        e3[8..12].copy_from_slice(&(S_IFLNK | 0o777).to_le_bytes());
        e3[24..26].copy_from_slice(&7u16.to_le_bytes());
        e3[26..28].copy_from_slice(&7u16.to_le_bytes());
        e3[28..28 + e3_tail.len()].copy_from_slice(e3_tail);
        dir_bytes.extend_from_slice(&e3);

        let mut e4 = vec![0u8; e4_size];
        e4[0..2].copy_from_slice(&(e4_size as u16).to_le_bytes());
        e4[4..8].copy_from_slice(&5u32.to_le_bytes());
        e4[8..12].copy_from_slice(&(S_IFREG | 0o644).to_le_bytes());
        e4[24..28].copy_from_slice(&(script_off as u32).to_le_bytes());
        e4[28..32].copy_from_slice(&(script.len() as u32).to_le_bytes());
        e4[32..32 + b".script\0".len()].copy_from_slice(b".script\0");
        dir_bytes.extend_from_slice(&e4);
        dir_bytes.extend_from_slice(&0u32.to_le_bytes());

        let mut img = vec![0u8; total_size];
        img[0..8].copy_from_slice(IMAGEFS_SIG);
        img[12..16].copy_from_slice(&(total_size as u32).to_le_bytes());
        img[16..20].copy_from_slice(&(hdr_dir_size as u32).to_le_bytes());
        img[20..24].copy_from_slice(&dir_offset.to_le_bytes());
        img[40..44].copy_from_slice(&5u32.to_le_bytes());
        img[0x34..0x36].copy_from_slice(b"/\0");
        img[dir_offset as usize..dir_offset as usize + dir_bytes.len()].copy_from_slice(&dir_bytes);
        img[file_off..file_off + elf_payload.len()].copy_from_slice(elf_payload);
        img[script_off..script_off + script.len()].copy_from_slice(script);
        img
    }

    fn wrap_ifs(flags1: u8, imagefs_len: usize, payload: &[u8]) -> Vec<u8> {
        let startup_size = 0x100u32;
        let stored_size = startup_size + payload.len() as u32;
        let mut buf = vec![0u8; stored_size as usize];
        buf[0..4].copy_from_slice(&STARTUP_MAGIC_LE.to_le_bytes());
        buf[4..6].copy_from_slice(&0x0101u16.to_le_bytes());
        buf[6] = flags1;
        buf[8..10].copy_from_slice(&0x100u16.to_le_bytes());
        buf[10..12].copy_from_slice(&183u16.to_le_bytes());
        buf[32..36].copy_from_slice(&startup_size.to_le_bytes());
        buf[36..40].copy_from_slice(&stored_size.to_le_bytes());
        buf[44..48].copy_from_slice(&(imagefs_len as u32).to_le_bytes());
        buf[startup_size as usize..].copy_from_slice(payload);
        buf
    }

    #[test]
    fn parses_qnx_ifs_uncompressed_zlib_and_lz4() {
        let fake_elf = b"\x7fELF\x02\x01\x01\x09\0\0\0\0\0\0\0\0QNX_GATEWAY_ELF";
        let imagefs = build_sample_imagefs(fake_elf);

        // 1. Uncompressed
        let raw_ifs = wrap_ifs(0x00, imagefs.len(), &imagefs);
        let r0 = parse_qnx_ifs(&raw_ifs, 128, 4 * 1024 * 1024).unwrap();
        assert_eq!(r0.compression, "none");
        let gw = r0.entries.iter().find(|e| e.path == "bin/gateway").unwrap();
        assert!(gw.is_elf);
        assert_eq!(gw.uid, 1000);
        assert_eq!(gw.gid, 100);
        assert_eq!(gw.data, fake_elf);
        assert_eq!(
            r0.entries
                .iter()
                .find(|e| e.path == "bin/gw")
                .unwrap()
                .symlink
                .as_deref(),
            Some("gateway")
        );
        assert!(
            r0.entries
                .iter()
                .find(|e| e.is_script)
                .unwrap()
                .data
                .starts_with(b"/bin/gateway")
        );

        // 2. Zlib
        let mut zenc = ZlibEncoder::new(Vec::new(), FlateLevel::default());
        zenc.write_all(&imagefs).unwrap();
        let zbuf = zenc.finish().unwrap();
        let z_ifs = wrap_ifs(0x04, imagefs.len(), &zbuf);
        let r1 = parse_qnx_ifs(&z_ifs, 128, 4 * 1024 * 1024).unwrap();
        assert_eq!(r1.compression, "zlib");
        assert_eq!(
            r1.entries
                .iter()
                .find(|e| e.path == "bin/gateway")
                .unwrap()
                .sha256,
            gw.sha256
        );

        // 3. LZ4 frame
        let mut lenc = lz4_flex::frame::FrameEncoder::new(Vec::new());
        lenc.write_all(&imagefs).unwrap();
        let lbuf = lenc.finish().unwrap();
        let l_ifs = wrap_ifs(0x10, imagefs.len(), &lbuf);
        let r2 = parse_qnx_ifs(&l_ifs, 128, 4 * 1024 * 1024).unwrap();
        assert_eq!(r2.compression, "lz4");
        assert_eq!(
            r2.entries
                .iter()
                .find(|e| e.path == "bin/gateway")
                .unwrap()
                .sha256,
            gw.sha256
        );
    }

    #[test]
    fn parses_qnx6fs_with_dual_superblock_generation_indirect_blocks_and_longnames() {
        let block_size = 1024usize;
        let num_blocks = 32usize;
        let total_size = QNX6_DATA_BASE + num_blocks * block_size + 0x1000;
        let mut img = vec![0u8; total_size];

        let blk_off = |b: usize| QNX6_DATA_BASE + b * block_size;
        // Block 0: inode table (inodes 1..4)
        // Block 1: root directory entries
        // Block 2: indirect pointer block for file inode 2
        // Block 3, 4: two data blocks for file inode 2 (1500 bytes)
        // Block 5: longfile table (slot 0)
        // Block 6: symlink target for inode 3

        let long_name = b"very_long_qnx_resource_manager_gateway_daemon_binary";
        let payload: Vec<u8> = (0..1500).map(|i| ((i * 37 + 11) & 0xff) as u8).collect();
        img[blk_off(3)..blk_off(3) + block_size].copy_from_slice(&payload[..block_size]);
        img[blk_off(4)..blk_off(4) + (payload.len() - block_size)]
            .copy_from_slice(&payload[block_size..]);
        // Indirect block 2 points to data blocks 3 and 4
        img[blk_off(2)..blk_off(2) + 4].copy_from_slice(&3u32.to_le_bytes());
        img[blk_off(2) + 4..blk_off(2) + 8].copy_from_slice(&4u32.to_le_bytes());

        // Longfile slot 0 at block 5
        img[blk_off(5)..blk_off(5) + 2].copy_from_slice(&(long_name.len() as u16).to_le_bytes());
        img[blk_off(5) + 2..blk_off(5) + 2 + long_name.len()].copy_from_slice(long_name);

        // Symlink target at block 6
        img[blk_off(6)..blk_off(6) + 8].copy_from_slice(b"/dev/gw\0");

        // Inode 1 (root dir, 3 entries * 32 = 96 bytes)
        let ino1 = blk_off(0);
        img[ino1..ino1 + 8].copy_from_slice(&96u64.to_le_bytes());
        img[ino1 + 0x20..ino1 + 0x22].copy_from_slice(&((S_IFDIR | 0o755) as u16).to_le_bytes());
        img[ino1 + 0x24..ino1 + 0x28].copy_from_slice(&1u32.to_le_bytes());
        img[ino1 + 0x65] = 1;

        // Inode 2 (file with levels=1 indirect block)
        let ino2 = blk_off(0) + QNX6_INODE_SIZE;
        img[ino2..ino2 + 8].copy_from_slice(&(payload.len() as u64).to_le_bytes());
        img[ino2 + 0x20..ino2 + 0x22].copy_from_slice(&((S_IFREG | 0o755) as u16).to_le_bytes());
        img[ino2 + 0x24..ino2 + 0x28].copy_from_slice(&2u32.to_le_bytes());
        img[ino2 + 0x64] = 1; // levels = 1
        img[ino2 + 0x65] = 1;

        // Inode 3 (symlink)
        let ino3 = blk_off(0) + 2 * QNX6_INODE_SIZE;
        img[ino3..ino3 + 8].copy_from_slice(&7u64.to_le_bytes());
        img[ino3 + 0x20..ino3 + 0x22].copy_from_slice(&((S_IFLNK | 0o777) as u16).to_le_bytes());
        img[ino3 + 0x24..ino3 + 0x28].copy_from_slice(&6u32.to_le_bytes());
        img[ino3 + 0x65] = 1;

        // Root dir entries in block 1
        let d0 = blk_off(1);
        img[d0..d0 + 4].copy_from_slice(&2u32.to_le_bytes());
        img[d0 + 4] = 0xFF; // longname
        img[d0 + 8..d0 + 12].copy_from_slice(&0u32.to_le_bytes());
        let d1 = d0 + 32;
        img[d1..d1 + 4].copy_from_slice(&3u32.to_le_bytes());
        img[d1 + 4] = 7;
        img[d1 + 5..d1 + 12].copy_from_slice(b"gw_link");

        let write_sb = |buf: &mut [u8], off: usize, serial: u64, inode_blk: u32| {
            buf[off..off + 4].copy_from_slice(&QNX6_SUPER_MAGIC.to_le_bytes());
            buf[off + 8..off + 16].copy_from_slice(&serial.to_le_bytes());
            buf[off + 0x30..off + 0x34].copy_from_slice(&(block_size as u32).to_le_bytes());
            buf[off + 0x34..off + 0x38].copy_from_slice(&4u32.to_le_bytes());
            buf[off + 0x38..off + 0x3C].copy_from_slice(&(num_blocks as u32).to_le_bytes());
            // inodes root node @ 0x40
            buf[off + 0x40..off + 0x48].copy_from_slice(&512u64.to_le_bytes());
            buf[off + 0x48..off + 0x4C].copy_from_slice(&inode_blk.to_le_bytes());
            // longfile root node @ 0xE0
            buf[off + 0xE0..off + 0xE8].copy_from_slice(&512u64.to_le_bytes());
            buf[off + 0xE8..off + 0xEC].copy_from_slice(&5u32.to_le_bytes());
            let crc = crc32fast::hash(&buf[off + 8..off + 512]);
            buf[off + 4..off + 8].copy_from_slice(&crc.to_le_bytes());
        };

        // Primary superblock has stale serial=1 and wrong inode block; backup has serial=2!
        write_sb(&mut img, QNX6_SUPERBLOCK_PRIMARY, 1, 9);
        write_sb(&mut img, QNX6_DATA_BASE + num_blocks * block_size, 2, 0);

        let report = parse_qnx6fs(&img, 128, 4 * 1024 * 1024).unwrap();
        assert_eq!(report.superblock.selected_copy, "backup");
        assert_eq!(report.superblock.serial, 2);
        assert_eq!(report.superblock.primary_serial, Some(1));
        assert_eq!(report.superblock.backup_serial, Some(2));
        assert!(report.superblock.crc_valid);
        let long_entry = report
            .entries
            .iter()
            .find(|e| e.path == String::from_utf8_lossy(long_name))
            .unwrap();
        assert_eq!(long_entry.data, payload);
        assert_eq!(
            report
                .entries
                .iter()
                .find(|e| e.path == "gw_link")
                .unwrap()
                .symlink
                .as_deref(),
            Some("/dev/gw")
        );
    }
}
