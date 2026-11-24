//! Pure-Rust filesystem, archive, and partition-table parsers for firmware extraction:
//! SquashFS (`backhand`), CPIO (`newc`), POSIX TAR (`ustar`), GPT/MBR, RomFS, CramFS,
//! Android Sparse / Boot, and JFFS2/UBI validation.

use backhand::{FilesystemReader, InnerNode};
use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};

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

/// Extract files from a SquashFS 4.0 image in pure Rust via `backhand`.
pub fn parse_squashfs(
    bytes: &[u8],
    max_files: usize,
    max_bytes: usize,
) -> Result<Vec<FsEntry>, String> {
    let reader = FilesystemReader::from_reader(Cursor::new(bytes))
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
                    .chunks_exact(2)
                    .map(|c| u16::from_le_bytes([c[0], c[1]]))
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

fn align4(value: usize) -> usize {
    (value + 3) & !3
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

#[cfg(test)]
mod tests {
    use super::*;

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
        while cpio.len() % 4 != 0 {
            cpio.push(0);
        }
        cpio.extend_from_slice(body);
        while cpio.len() % 4 != 0 {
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
        while cpio.len() % 4 != 0 {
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
}
