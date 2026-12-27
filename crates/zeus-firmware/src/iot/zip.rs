#![forbid(unsafe_code)]

//! Pure-Rust ZIP (APPNOTE) reader for IoT/OTA bundles: End-of-Central-Directory
//! (incl. ZIP64) parsing, central-directory walk, and per-member decompression
//! (stored, deflate, bzip2, zstd), with a local-file-header fallback for
//! archives whose central directory is missing or truncated.

use serde::{Deserialize, Serialize};
use std::io::{Cursor, Read};

const CD_SIG: u32 = 0x0201_4b50;
const LFH_SIG: u32 = 0x0403_4b50;
const EOCD64_SIG: u32 = 0x0606_4b50;
const LOC64_SIG: u32 = 0x0706_4b50;

/// Hard cap on members enumerated from a single archive.
pub const MAX_ZIP_MEMBERS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZipMember {
    pub name: String,
    /// Human-readable codec name ("store", "deflate", "bzip2", "zstd", ...).
    pub compression: String,
    pub compression_method: u16,
    pub encrypted: bool,
    pub is_dir: bool,
    /// Offset of the member's local file header inside the archive.
    pub local_header_offset: u64,
    /// Offset inside the archive where the member's stored (compressed) data starts.
    pub data_offset: u64,
    pub compressed_size: u64,
    pub uncompressed_size: u64,
    pub crc32: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ZipArchive {
    /// Number of members declared by the end-of-central-directory record.
    pub entry_count: u64,
    pub members: Vec<ZipMember>,
    /// `true` when the member list came from the authoritative central
    /// directory; `false` for the local-header fallback (which can also fire
    /// on embedded archive headers inside filesystem data of disk images).
    #[serde(default)]
    pub from_central_directory: bool,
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

/// True when `name` looks like a real archive member path rather than a
/// magic collision inside compressed/random data: non-empty, no NUL or
/// control characters, sane length, starting with an ordinary character, and
/// overwhelmingly printable.
fn valid_member_name(name: &str) -> bool {
    !name.is_empty()
        && name.len() <= 1024
        && name.as_bytes()[0].is_ascii_alphanumeric()
        && !name.chars().any(char::is_control)
        && name.chars().filter(|c| !c.is_ascii_graphic()).count() * 10 <= name.chars().count()
}

fn method_name(method: u16) -> &'static str {
    match method {
        0 => "store",
        8 => "deflate",
        12 => "bzip2",
        14 => "LZMA",
        15 => "deflate64",
        20 | 93 => "zstd",
        95 => "xz",
        _ => "other",
    }
}

/// Locate the last End-of-Central-Directory record inside the trailing 64 KiB window.
fn find_eocd(bytes: &[u8]) -> Option<usize> {
    let start = bytes.len().saturating_sub(0x0001_0000 + 22);
    let window = bytes.get(start..)?;
    let mut best = None;
    for off in memchr::memmem::find_iter(window, b"PK\x05\x06") {
        best = Some(start + off);
    }
    best
}

/// Parse a ZIP archive: prefer the central directory (authoritative sizes
/// and CRCs), falling back to a local-file-header scan when the central
/// directory is missing or unreadable.
pub fn parse_zip(bytes: &[u8]) -> Option<ZipArchive> {
    if let Some(archive) = parse_zip_cd(bytes) {
        return Some(archive);
    }
    parse_zip_lfh(bytes)
}

fn parse_zip_cd(bytes: &[u8]) -> Option<ZipArchive> {
    let eocd_off = find_eocd(bytes)?;
    let eocd = bytes.get(eocd_off..eocd_off + 22)?;
    let mut entry_count = u64::from(le32(eocd, 8)? & 0xffff);
    let mut cd_offset = u64::from(le32(eocd, 16)?);
    // ZIP64: upgrade the 32-bit fields via the EOCD64 locator when needed.
    if (entry_count == 0xffff || cd_offset == 0xffff_ffff)
        && let Some(loc) = eocd_off.checked_sub(20)
        && le32(bytes, loc) == Some(LOC64_SIG)
        && let Some(z64_off) = le64(bytes, loc + 8)
        && let Ok(z64_off) = usize::try_from(z64_off)
        && le32(bytes, z64_off) == Some(EOCD64_SIG)
    {
        entry_count = le64(bytes, z64_off + 32).unwrap_or(entry_count);
        cd_offset = le64(bytes, z64_off + 48).unwrap_or(cd_offset);
    }
    if entry_count == 0 {
        return Some(ZipArchive {
            entry_count: 0,
            members: Vec::new(),
            from_central_directory: true,
        });
    }
    let cd_start = usize::try_from(cd_offset).ok()?;
    let mut members = Vec::new();
    let mut pos = cd_start;
    for _ in 0..entry_count.min(u64::try_from(MAX_ZIP_MEMBERS).unwrap_or(u64::MAX)) {
        match parse_cd_record(bytes, pos, &mut members) {
            Some(next) => pos = next,
            None => break,
        }
    }
    if members.is_empty() {
        None
    } else {
        Some(ZipArchive {
            entry_count,
            members,
            from_central_directory: true,
        })
    }
}

/// Parse one central-directory record at `pos`; returns the position of the
/// next record (or `None` on malformed/trailing data).
fn parse_cd_record(bytes: &[u8], pos: usize, out: &mut Vec<ZipMember>) -> Option<usize> {
    let rec = bytes.get(pos..pos + 46)?;
    if le32(rec, 0)? != CD_SIG {
        return None;
    }
    let flags = le16(rec, 8)?;
    let method = le16(rec, 10)?;
    let crc = le32(rec, 16)?;
    let csize32 = le32(rec, 20)?;
    let usize32 = le32(rec, 24)?;
    let name_len = usize::from(le16(rec, 28)?);
    let extra_len = usize::from(le16(rec, 30)?);
    let comment_len = usize::from(le16(rec, 32)?);
    let ext_attr = le32(rec, 38)?;
    let loff32 = le32(rec, 42)?;
    let rest = bytes.get(pos + 46..pos + 46 + name_len + extra_len + comment_len)?;
    let name_bytes = &rest[..name_len];
    let extra = &rest[name_len..name_len + extra_len];
    let mut csize = u64::from(csize32);
    let mut usize_ = u64::from(usize32);
    let mut loff = u64::from(loff32);
    if (loff32 == 0xffff_ffff || csize32 == 0xffff_ffff || usize32 == 0xffff_ffff)
        && let Some((z_usize, z_csize, z_loff)) = zip64_extra(extra, usize32, csize32, loff32)
    {
        usize_ = z_usize;
        csize = z_csize;
        loff = z_loff;
    }
    let is_dir =
        name_bytes.last() == Some(&b'/') || (name_bytes.is_empty() && ext_attr & 0x10 != 0);
    let name = String::from_utf8_lossy(name_bytes).to_string();
    if !valid_member_name(&name) && !is_dir {
        return Some(pos + 46 + name_len + extra_len + comment_len);
    }
    // Resolve the data offset through the local file header so extra-field
    // padding in the header is accounted for.
    let data_offset = local_data_offset(bytes, loff).unwrap_or_else(|| loff.saturating_add(30));
    out.push(ZipMember {
        name,
        compression: method_name(method).to_string(),
        compression_method: method,
        encrypted: flags & 1 != 0,
        is_dir,
        local_header_offset: loff,
        data_offset,
        compressed_size: csize,
        uncompressed_size: usize_,
        crc32: crc,
    });
    Some(pos + 46 + name_len + extra_len + comment_len)
}

/// Decode a ZIP64 extra field (id 0x0001), replacing only the 0xFFFF_FFFF
/// placeholders, in the APPNOTE-mandated order.
fn zip64_extra(extra: &[u8], usize32: u32, csize32: u32, loff32: u32) -> Option<(u64, u64, u64)> {
    let mut i = 0usize;
    while i + 4 <= extra.len() {
        let id = le16(extra, i)?;
        let size = usize::from(le16(extra, i + 2)?);
        let field = extra.get(i + 4..i + 4 + size)?;
        if id == 0x0001 {
            let mut j = 0usize;
            let mut us = u64::from(usize32);
            let mut cs = u64::from(csize32);
            let mut lo = u64::from(loff32);
            if usize32 == 0xffff_ffff && j + 8 <= field.len() {
                us = le64(field, j)?;
                j += 8;
            }
            if csize32 == 0xffff_ffff && j + 8 <= field.len() {
                cs = le64(field, j)?;
                j += 8;
            }
            if loff32 == 0xffff_ffff && j + 8 <= field.len() {
                lo = le64(field, j)?;
            }
            return Some((us, cs, lo));
        }
        i += 4 + size;
    }
    None
}

/// Data offset of the member whose local file header sits at `loff`.
fn local_data_offset(bytes: &[u8], loff: u64) -> Option<u64> {
    let off = usize::try_from(loff).ok()?;
    let rec = bytes.get(off..off + 30)?;
    if le32(rec, 0)? != LFH_SIG {
        return None;
    }
    let name_len = usize::from(le16(rec, 26)?);
    let extra_len = usize::from(le16(rec, 28)?);
    Some(loff + 30 + name_len as u64 + extra_len as u64)
}

/// Fallback for archives without a usable central directory: enumerate local
/// file headers whose sizes are known inline (no data descriptor).
fn parse_zip_lfh(bytes: &[u8]) -> Option<ZipArchive> {
    let mut members = Vec::new();
    for off in memchr::memmem::find_iter(bytes, b"PK\x03\x04").take(MAX_ZIP_MEMBERS) {
        let rec = bytes.get(off..off + 30)?;
        let flags = le16(rec, 6)?;
        let method = le16(rec, 8)?;
        let crc = le32(rec, 14)?;
        let csize = u64::from(le32(rec, 18)?);
        let usize_ = u64::from(le32(rec, 22)?);
        let name_len = usize::from(le16(rec, 26)?);
        let extra_len = usize::from(le16(rec, 28)?);
        // Sizes carried in a trailing data descriptor are not trustworthy here.
        if flags & 0x0008 != 0 || csize == 0 && usize_ == 0 {
            continue;
        }
        if !matches!(method, 0 | 8 | 12 | 14 | 15 | 20 | 93 | 95) {
            continue;
        }
        let name_bytes = bytes.get(off + 30..off + 30 + name_len)?;
        let name = String::from_utf8_lossy(name_bytes).to_string();
        if name.ends_with('/') || !valid_member_name(&name) {
            continue;
        }
        // The claimed payload must fit inside the enclosing image.
        let data_off = off as u64 + 30 + name_len as u64 + extra_len as u64;
        if data_off.saturating_add(csize) > bytes.len() as u64 {
            continue;
        }
        members.push(ZipMember {
            name,
            compression: method_name(method).to_string(),
            compression_method: method,
            encrypted: flags & 1 != 0,
            is_dir: false,
            local_header_offset: off as u64,
            data_offset: off as u64 + 30 + name_len as u64 + extra_len as u64,
            compressed_size: csize,
            uncompressed_size: usize_,
            crc32: crc,
        });
    }
    if members.is_empty() {
        None
    } else {
        Some(ZipArchive {
            entry_count: members.len() as u64,
            members,
            from_central_directory: false,
        })
    }
}

/// Decompress one member under a strict zip-bomb `max_bytes` limit.
/// Returns `None` for encrypted, directory, or unsupported-compression members
/// and for payloads exceeding the limit.
pub fn extract_member(bytes: &[u8], member: &ZipMember, max_bytes: usize) -> Option<Vec<u8>> {
    if member.encrypted || member.is_dir {
        return None;
    }
    let start = usize::try_from(member.data_offset).ok()?;
    let csize = usize::try_from(member.compressed_size).ok()?;
    if member.compressed_size == 0 && member.uncompressed_size == 0 {
        return Some(Vec::new());
    }
    let payload = bytes.get(start..start.checked_add(csize)?)?;
    let out = match member.compression_method {
        0 => Ok(payload.to_vec()),
        8 => read_bounded(flate2::read::DeflateDecoder::new(payload), max_bytes),
        12 => read_bounded(
            bzip2_rs::DecoderReader::new(Cursor::new(payload)),
            max_bytes,
        ),
        20 | 93 => read_bounded(
            ruzstd::decoding::StreamingDecoder::new(Cursor::new(payload)).ok()?,
            max_bytes,
        ),
        _ => return None,
    };
    out.ok()
}

fn read_bounded<R: Read>(mut reader: R, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf)?;
        if n == 0 {
            return Ok(out);
        }
        out.extend_from_slice(&buf[..n]);
        if out.len() > max_bytes {
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "ZIP member exceeded the decompression budget.",
            ));
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use flate2::Compression;
    use flate2::write::DeflateEncoder;
    use std::io::Write;

    /// Build a minimal ZIP archive: each entry is (name, data, method, is_dir).
    fn build_zip(entries: &[(&str, &[u8], u16, bool)]) -> Vec<u8> {
        let mut zip = Vec::new();
        let mut cd = Vec::new();
        for (name, data, method, is_dir) in entries {
            let stored: Vec<u8> = match method {
                0 => data.to_vec(),
                8 => {
                    let mut enc = DeflateEncoder::new(Vec::new(), Compression::default());
                    enc.write_all(data).unwrap();
                    enc.finish().unwrap()
                }
                other => panic!("test method {other}"),
            };
            let crc = crc32fast::hash(data);
            let lfh_off = zip.len() as u32;
            zip.extend_from_slice(b"PK\x03\x04");
            zip.extend_from_slice(&20u16.to_le_bytes()); // version needed
            zip.extend_from_slice(&0u16.to_le_bytes()); // flags
            zip.extend_from_slice(&method.to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes()); // mod time
            zip.extend_from_slice(&0u16.to_le_bytes()); // mod date
            zip.extend_from_slice(&crc.to_le_bytes());
            zip.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(data.len() as u32).to_le_bytes());
            zip.extend_from_slice(&(name.len() as u16).to_le_bytes());
            zip.extend_from_slice(&0u16.to_le_bytes()); // extra len
            zip.extend_from_slice(name.as_bytes());
            zip.extend_from_slice(&stored);

            cd.extend_from_slice(b"PK\x01\x02");
            cd.extend_from_slice(&0x0314u16.to_le_bytes()); // version made by (unix)
            cd.extend_from_slice(&20u16.to_le_bytes()); // version needed
            cd.extend_from_slice(&0u16.to_le_bytes()); // flags
            cd.extend_from_slice(&method.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes());
            cd.extend_from_slice(&crc.to_le_bytes());
            cd.extend_from_slice(&(stored.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(data.len() as u32).to_le_bytes());
            cd.extend_from_slice(&(name.len() as u16).to_le_bytes());
            cd.extend_from_slice(&0u16.to_le_bytes()); // extra
            cd.extend_from_slice(&0u16.to_le_bytes()); // comment
            cd.extend_from_slice(&0u16.to_le_bytes()); // disk
            cd.extend_from_slice(&0u16.to_le_bytes()); // internal attr
            cd.extend_from_slice(&((if *is_dir { 0x10 } else { 0 }) as u32).to_le_bytes());
            cd.extend_from_slice(&lfh_off.to_le_bytes());
            cd.extend_from_slice(name.as_bytes());
        }
        let cd_off = zip.len() as u32;
        zip.extend_from_slice(&cd);
        zip.extend_from_slice(b"PK\x05\x06");
        zip.extend_from_slice(&0u16.to_le_bytes()); // disk
        zip.extend_from_slice(&0u16.to_le_bytes()); // cd disk
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(entries.len() as u16).to_le_bytes());
        zip.extend_from_slice(&(cd.len() as u32).to_le_bytes());
        zip.extend_from_slice(&cd_off.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes()); // comment len
        zip
    }

    #[test]
    fn parses_central_directory_and_extracts_stored_and_deflate_members() {
        let payload_a = b"hello ota world".repeat(4);
        let payload_b: Vec<u8> = (0u32..500).map(|i| (i % 251) as u8).collect();
        let zip = build_zip(&[
            ("manifest.txt", &payload_a, 0, false),
            ("firmware/app.bin", &payload_b, 8, false),
            ("firmware/", b"", 0, true),
        ]);
        let archive = parse_zip(&zip).expect("zip");
        assert_eq!(archive.entry_count, 3);
        assert_eq!(archive.members.len(), 3);
        assert_eq!(archive.members[0].name, "manifest.txt");
        assert_eq!(archive.members[0].compression, "store");
        assert!(!archive.members[0].encrypted);
        assert_eq!(archive.members[1].name, "firmware/app.bin");
        assert_eq!(archive.members[1].compression, "deflate");
        assert!(archive.members[1].compressed_size < archive.members[1].uncompressed_size);
        assert!(archive.members[2].is_dir);

        let data_a = extract_member(&zip, &archive.members[0], 1 << 20).unwrap();
        assert_eq!(data_a, payload_a);
        assert_eq!(crc32fast::hash(&data_a), archive.members[0].crc32);
        let data_b = extract_member(&zip, &archive.members[1], 1 << 20).unwrap();
        assert_eq!(data_b, payload_b);
        assert_eq!(crc32fast::hash(&data_b), archive.members[1].crc32);
        // Directory + zip-bomb budget enforcement.
        assert!(extract_member(&zip, &archive.members[2], 1 << 20).is_none());
        assert!(extract_member(&zip, &archive.members[1], 64).is_none());
    }

    #[test]
    fn falls_back_to_local_headers_when_central_directory_is_lost() {
        let payload = b"truncated tail".repeat(8);
        let zip = build_zip(&[("fw.bin", &payload, 0, false)]);
        // Chop off the central directory and EOCD, keeping the local header.
        let lfh_end = 30 + "fw.bin".len() + payload.len();
        let truncated = zip[..lfh_end].to_vec();
        let archive = parse_zip(&truncated).expect("lfh fallback");
        assert_eq!(archive.members.len(), 1);
        assert_eq!(archive.members[0].name, "fw.bin");
        let data = extract_member(&truncated, &archive.members[0], 1 << 20).unwrap();
        assert_eq!(data, payload);
    }

    #[test]
    fn inspects_zip_members_and_descends_into_esp32_and_manifests() {
        // A minimal but checksum-valid ESP32 application image.
        let code = [0x36, 0x41, 0x00, 0x1d, 0xf0, 0x00, 0x00, 0x00];
        let mut img = vec![0u8; 24];
        img[0] = 0xE9;
        img[1] = 1;
        img[4..8].copy_from_slice(&0x400D_0010_u32.to_le_bytes());
        img[12..14].copy_from_slice(&0x0005u16.to_le_bytes()); // ESP32
        img.extend_from_slice(&0x400D_0000_u32.to_le_bytes());
        img.extend_from_slice(&(code.len() as u32).to_le_bytes());
        img.extend_from_slice(&code);
        let mut xor = 0xEFu8;
        for &b in &code {
            xor ^= b;
        }
        let padded = (img.len() + 16) & !15;
        img.resize(padded, 0);
        img[padded - 1] = xor;

        let manifest = br#"{"name":"chatter2","version":"2.7.26.54e0d8d"}"#;
        let zip = build_zip(&[
            ("firmware-chatter2.mt.json", manifest, 8, false),
            ("firmware-chatter2.bin", &img, 8, false),
        ]);

        let report = super::super::inspect_iot_firmware(&zip);
        assert_eq!(report.zip_members.len(), 2);
        assert!(
            report
                .zip_members
                .iter()
                .all(|m| m.crc32_valid == Some(true))
        );
        let manifest_member = report
            .zip_members
            .iter()
            .find(|m| m.name.ends_with(".json"))
            .expect("manifest member");
        let manifest_name = manifest_member
            .manifest
            .as_ref()
            .and_then(|v| v.get("name"))
            .and_then(|v| v.as_str());
        assert_eq!(manifest_name, Some("chatter2"));
        assert!(!report.esp32_images.is_empty(), "OTA zip app image");
        let image = &report.esp32_images[0];
        assert_eq!(image.member.as_deref(), Some("firmware-chatter2.bin"));
        assert!(image.checksum_valid);
        // Offsets/entries merged from members must be labelled, never raw-scan phantoms.
        assert!(
            report
                .esp32_partitions
                .iter()
                .all(|p| p.member == Some("firmware-chatter2.bin".to_string()))
        );
    }
}
