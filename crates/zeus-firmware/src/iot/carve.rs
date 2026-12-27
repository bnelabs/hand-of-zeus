#![forbid(unsafe_code)]

//! Strictly validated raw stream carving (gzip, PNG, zlib, LZMA) for monolithic
//! ESP32 / RTOS firmware images without filesystem headers.

use flate2::bufread::{GzDecoder, ZlibDecoder};
use memchr::memmem;
use std::io::{Cursor, Read, Write};

const MAX_CARVED_ASSET_BYTES: usize = 16 * 1024 * 1024;
const MAX_PNG_CHUNKS: usize = 4096;

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CarvedAsset {
    pub offset: usize,
    pub compressed_len: usize,
    pub format: &'static str,
    pub ext: &'static str,
    pub suggested_name: Option<String>,
    pub data: Vec<u8>,
}

fn is_covered(covered: &[(usize, usize)], offset: usize) -> bool {
    let idx = covered.partition_point(|&(start, _)| start <= offset);
    idx.checked_sub(1).is_some_and(|i| offset < covered[i].1)
}

fn insert_covered(covered: &mut Vec<(usize, usize)>, start: usize, end: usize) {
    if end <= start {
        return;
    }
    let idx = covered.partition_point(|&(s, _)| s < start);
    covered.insert(idx, (start, end));
    let mut i = 0;
    while i + 1 < covered.len() {
        if covered[i].1 >= covered[i + 1].0 {
            covered[i].1 = covered[i].1.max(covered[i + 1].1);
            covered.remove(i + 1);
        } else {
            i += 1;
        }
    }
}

fn read_bounded_all<R: Read>(mut reader: R, cap: usize) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut buf = [0u8; 8192];
    loop {
        let n = reader.read(&mut buf).ok()?;
        if n == 0 {
            return Some(out);
        }
        if out.len().saturating_add(n) > cap {
            return None;
        }
        out.extend_from_slice(&buf[..n]);
    }
}

struct BoundedSliceWriter<'a> {
    out: &'a mut Vec<u8>,
    cap: usize,
}

impl Write for BoundedSliceWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.out.len().saturating_add(buf.len()) > self.cap {
            return Err(std::io::Error::other("carve limit exceeded"));
        }
        self.out.extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn sanitize_fname_stem(raw: &str) -> Option<(String, Option<String>)> {
    let leaf = raw.rsplit(['/', '\\']).next()?.trim();
    if leaf.is_empty() || leaf.len() > 96 {
        return None;
    }
    let (stem, ext) = match leaf.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() && !e.is_empty() && e.len() <= 8 => (s, Some(e)),
        _ => (leaf, None),
    };
    let clean_stem: String = stem
        .chars()
        .map(|c| {
            if c.is_ascii_alphanumeric() || c == '_' || c == '-' {
                c
            } else {
                '_'
            }
        })
        .collect();
    let clean_ext = ext
        .filter(|e| e.bytes().all(|b| b.is_ascii_alphanumeric()))
        .map(|e| e.to_ascii_lowercase());
    (!clean_stem.is_empty()).then_some((clean_stem, clean_ext))
}

fn parse_gzip_header(rem: &[u8]) -> Option<Option<(String, Option<String>)>> {
    if rem.len() < 18 || rem[0] != 0x1F || rem[1] != 0x8B || rem[2] != 0x08 {
        return None;
    }
    let flg = rem[3];
    if (flg & 0xE0) != 0 {
        return None;
    }
    if !matches!(rem[8], 0 | 2 | 4) {
        return None;
    }
    let mut pos = 10usize;
    if (flg & 0x04) != 0 {
        let xlen = usize::from(u16::from_le_bytes([*rem.get(pos)?, *rem.get(pos + 1)?]));
        pos = pos.checked_add(2 + xlen)?;
        if pos > rem.len() {
            return None;
        }
    }
    let mut fname = None;
    if (flg & 0x08) != 0 {
        let rel_end = rem.get(pos..)?.iter().position(|&b| b == 0)?;
        if let Ok(s) = std::str::from_utf8(&rem[pos..pos + rel_end]) {
            fname = sanitize_fname_stem(s);
        }
        pos = pos.checked_add(rel_end + 1)?;
    }
    if (flg & 0x10) != 0 {
        let rel_end = rem.get(pos..)?.iter().position(|&b| b == 0)?;
        pos = pos.checked_add(rel_end + 1)?;
    }
    if (flg & 0x02) != 0 {
        let stored = u16::from_le_bytes([*rem.get(pos)?, *rem.get(pos + 1)?]);
        let computed = (crc32fast::hash(&rem[..pos]) & 0xFFFF) as u16;
        if stored != computed {
            return None;
        }
        pos += 2;
    }
    (pos + 8 <= rem.len()).then_some(fname)
}

fn sniff_extension(data: &[u8], fname_ext: Option<&str>) -> &'static str {
    if let Some(ext) = fname_ext {
        return match ext {
            "html" | "htm" => "html",
            "js" | "mjs" => "js",
            "css" => "css",
            "svg" => "svg",
            "json" => "json",
            "xml" => "xml",
            "png" => "png",
            "ico" => "ico",
            "txt" => "txt",
            _ => "bin",
        };
    }
    if data.starts_with(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]) {
        return "png";
    }
    if data.len() >= 6 && data[..4] == [0x00, 0x00, 0x01, 0x00] {
        let count = u16::from_le_bytes([data[4], data[5]]);
        if (1..=16).contains(&count) {
            return "ico";
        }
    }
    let trimmed = data
        .strip_prefix(&[0xEF, 0xBB, 0xBF])
        .unwrap_or(data)
        .trim_ascii_start();
    let head_len = trimmed.len().min(256);
    if let Ok(head) = std::str::from_utf8(&trimmed[..head_len]) {
        let lower = head.to_ascii_lowercase();
        if lower.starts_with("<!doctype html") || lower.starts_with("<html") {
            return "html";
        }
        if lower.starts_with("<svg") || (lower.starts_with("<?xml") && lower.contains("<svg")) {
            return "svg";
        }
        if lower.starts_with("<?xml") {
            return "xml";
        }
    }
    if (trimmed.starts_with(b"{") || trimmed.starts_with(b"["))
        && serde_json::from_slice::<serde_json::Value>(trimmed).is_ok()
    {
        return "json";
    }
    if let Ok(text) = std::str::from_utf8(trimmed) {
        let sample = &text[..text.len().min(1024)];
        if sample.contains("function ")
            || sample.contains("function(")
            || sample.contains("\"use strict\"")
            || sample.contains("document.")
            || sample.contains("window.")
            || sample.contains("const ")
            || sample.contains("var ")
        {
            return "js";
        }
        if sample.contains('{')
            && sample.contains('}')
            && sample.contains(':')
            && (sample.contains("color:")
                || sample.contains("display:")
                || sample.contains("margin")
                || sample.contains("padding")
                || sample.contains("@media"))
        {
            return "css";
        }
        let printable = sample
            .bytes()
            .filter(|&b| b.is_ascii_graphic() || b.is_ascii_whitespace())
            .count();
        if !sample.is_empty() && printable * 10 >= sample.len() * 9 {
            return "txt";
        }
    }
    "bin"
}

fn try_carve_gzip(
    rem: &[u8],
    cap: usize,
) -> Option<(usize, Option<String>, &'static str, Vec<u8>)> {
    let fname = parse_gzip_header(rem)?;
    let mut decoder = GzDecoder::new(Cursor::new(rem));
    let out = read_bounded_all(&mut decoder, cap)?;
    let consumed = usize::try_from(decoder.into_inner().position()).ok()?;
    if out.len() < 16 || consumed < 18 || consumed > rem.len() {
        return None;
    }
    let crc_expected = u32::from_le_bytes(rem[consumed - 8..consumed - 4].try_into().ok()?);
    let isize_expected = u32::from_le_bytes(rem[consumed - 4..consumed].try_into().ok()?);
    if crc32fast::hash(&out) != crc_expected || (out.len() as u32) != isize_expected {
        return None;
    }
    let (stem, fname_ext) = match fname {
        Some((s, e)) => (Some(s), e),
        None => (None, None),
    };
    let ext = sniff_extension(&out, fname_ext.as_deref());
    Some((consumed, stem, ext, out))
}

fn try_carve_png(rem: &[u8], cap: usize) -> Option<usize> {
    const PNG_SIG: [u8; 8] = [0x89, 0x50, 0x4E, 0x47, 0x0D, 0x0A, 0x1A, 0x0A];
    if rem.len() < 45 || !rem.starts_with(&PNG_SIG) {
        return None;
    }
    let mut pos = 8usize;
    for chunk_idx in 0..MAX_PNG_CHUNKS {
        let len_bytes: [u8; 4] = rem.get(pos..pos + 4)?.try_into().ok()?;
        let len = usize::try_from(u32::from_be_bytes(len_bytes)).ok()?;
        let ctype: [u8; 4] = rem.get(pos + 4..pos + 8)?.try_into().ok()?;
        if !ctype.iter().all(|b| b.is_ascii_alphabetic()) {
            return None;
        }
        let data_end = pos.checked_add(8)?.checked_add(len)?;
        let crc_end = data_end.checked_add(4)?;
        if crc_end > rem.len() || crc_end > cap {
            return None;
        }
        if chunk_idx == 0 {
            if &ctype != b"IHDR" || len != 13 {
                return None;
            }
            let w = u32::from_be_bytes(rem[pos + 8..pos + 12].try_into().ok()?);
            let h = u32::from_be_bytes(rem[pos + 12..pos + 16].try_into().ok()?);
            if w == 0 || h == 0 || w > 32768 || h > 32768 {
                return None;
            }
        }
        let stored_crc = u32::from_be_bytes(rem[data_end..crc_end].try_into().ok()?);
        if crc32fast::hash(&rem[pos + 4..data_end]) != stored_crc {
            return None;
        }
        pos = crc_end;
        if &ctype == b"IEND" {
            return (len == 0).then_some(pos);
        }
    }
    None
}

fn try_carve_zlib(rem: &[u8], cap: usize) -> Option<(usize, &'static str, Vec<u8>)> {
    if rem.len() < 12
        || rem[0] != 0x78
        || !matches!(rem[1], 0x01 | 0x5E | 0x9C | 0xDA)
        || !u16::from_be_bytes([rem[0], rem[1]]).is_multiple_of(31)
    {
        return None;
    }
    let mut decoder = ZlibDecoder::new(Cursor::new(rem));
    let out = read_bounded_all(&mut decoder, cap)?;
    let consumed = usize::try_from(decoder.into_inner().position()).ok()?;
    if out.len() < 32 || consumed < 12 || consumed > rem.len() {
        return None;
    }
    let ext = sniff_extension(&out, None);
    Some((consumed, ext, out))
}

pub(crate) fn parse_lzma_alone_header(
    rem: &[u8],
    min_uncomp: u64,
    max_uncomp: u64,
    allow_unknown_size: bool,
) -> Option<(u32, Option<usize>)> {
    if rem.len() < 20 || rem[13] != 0x00 {
        return None;
    }
    let props = rem[0];
    if props >= 225 {
        return None;
    }
    let lc = props % 9;
    let lp = (props / 9) % 5;
    let pb = props / 45;
    if lc > 4 || lp > 4 || pb > 4 || lc + lp > 4 {
        return None;
    }
    let dict_size = u32::from_le_bytes(rem[1..5].try_into().ok()?);
    if !dict_size.is_power_of_two() || !(4096..=32 * 1024 * 1024).contains(&dict_size) {
        return None;
    }
    let uncomp_size = u64::from_le_bytes(rem[5..13].try_into().ok()?);
    if uncomp_size == u64::MAX {
        return allow_unknown_size.then_some((dict_size, None));
    }
    if !(min_uncomp..=max_uncomp).contains(&uncomp_size) {
        return None;
    }
    Some((dict_size, Some(usize::try_from(uncomp_size).ok()?)))
}

pub(crate) fn try_decompress_lzma_alone(
    rem: &[u8],
    min_uncomp: u64,
    cap: usize,
    allow_unknown_size: bool,
) -> Option<(usize, Vec<u8>)> {
    let (_, expected_len) =
        parse_lzma_alone_header(rem, min_uncomp, cap as u64, allow_unknown_size)?;
    let mut cursor = Cursor::new(rem);
    let mut out = Vec::new();
    {
        let mut writer = BoundedSliceWriter {
            out: &mut out,
            cap: expected_len.unwrap_or(cap),
        };
        if lzma_rs::lzma_decompress(&mut cursor, &mut writer).is_err() {
            return None;
        }
    }
    let consumed = usize::try_from(cursor.position()).ok()?;
    if consumed < 18 || consumed > rem.len() {
        return None;
    }
    match expected_len {
        Some(exp) if out.len() != exp => return None,
        None if (out.len() as u64) < min_uncomp => return None,
        _ => {}
    }
    Some((consumed, out))
}

pub(crate) fn probe_embedded_uimage_lzma(payload: &[u8]) -> Option<usize> {
    if payload.len() < 4096 {
        return None;
    }
    let opts = lzma_rs::decompress::Options {
        unpacked_size: lzma_rs::decompress::UnpackedSize::ReadHeaderButUseProvided(Some(2048)),
        memlimit: None,
        allow_incomplete: false,
    };
    let scan_end = payload.len().min(64 * 1024).saturating_sub(20);
    for off in 0..=scan_end {
        let rem = &payload[off..];
        if parse_lzma_alone_header(rem, 4096, 64 * 1024 * 1024, true).is_none() {
            continue;
        }
        let mut cursor = Cursor::new(rem);
        let mut out = Vec::with_capacity(2048);
        let matched = match lzma_rs::lzma_decompress_with_options(&mut cursor, &mut out, &opts) {
            Ok(()) => out.len() == 2048,
            // An LZ match may straddle byte 2048, making lzma-rs finish at e.g. 2052.
            Err(lzma_rs::error::Error::LzmaError(msg)) => msg
                .strip_prefix("Expected unpacked size of 2048 but decompressed to ")
                .and_then(|n| n.parse::<usize>().ok())
                .is_some_and(|n| n >= 2048),
            Err(_) => false,
        };
        if matched {
            return Some(off);
        }
    }
    None
}

pub(crate) fn find_embedded_uimage_lzma(payload: &[u8], cap: usize) -> Option<(usize, Vec<u8>)> {
    if payload.len() < 4096 || cap < 4096 {
        return None;
    }
    let scan_end = payload.len().min(64 * 1024).saturating_sub(20);
    for off in 0..=scan_end {
        let rem = &payload[off..];
        if parse_lzma_alone_header(rem, 4096, cap as u64, true).is_none() {
            continue;
        }
        if let Some((consumed, out)) = try_decompress_lzma_alone(rem, 4096, cap, true)
            && consumed >= rem.len() / 2
        {
            return Some((off, out));
        }
    }
    None
}

fn try_carve_lzma(rem: &[u8], cap: usize) -> Option<(usize, &'static str, Vec<u8>)> {
    let (consumed, out) = try_decompress_lzma_alone(rem, 64, cap, false)?;
    let mut seen = [false; 256];
    let mut distinct = 0usize;
    for &b in out.iter().take(4096) {
        if !seen[usize::from(b)] {
            seen[usize::from(b)] = true;
            distinct += 1;
        }
    }
    if distinct < 8 {
        return None;
    }
    let ext = sniff_extension(&out, None);
    Some((consumed, ext, out))
}

/// Scan the specified `(start, end)` byte ranges for strictly validated compressed
/// or media streams (`gzip`, `PNG`, `zlib`, `LZMA`) without false positives.
pub fn carve_validated_streams(
    bytes: &[u8],
    regions: &[(usize, usize)],
    max_files: usize,
    max_bytes: usize,
) -> Vec<CarvedAsset> {
    let mut assets = Vec::new();
    if max_files == 0 || max_bytes == 0 {
        return assets;
    }
    let mut covered: Vec<(usize, usize)> = Vec::new();
    let mut remaining_files = max_files;
    let mut remaining_bytes = max_bytes;

    let clean_regions: Vec<(usize, usize)> = regions
        .iter()
        .filter_map(|&(s, e)| {
            let start = s.min(bytes.len());
            let end = e.min(bytes.len());
            (start < end).then_some((start, end))
        })
        .collect();

    // Pass A: High-confidence self-framing formats (gzip & PNG).
    for &(reg_start, reg_end) in &clean_regions {
        if remaining_files == 0 || remaining_bytes == 0 {
            break;
        }
        let slice = &bytes[reg_start..reg_end];

        // Gzip
        let mut pos = 0usize;
        while remaining_files > 0 && remaining_bytes > 0 && pos < slice.len() {
            let Some(rel) = memmem::find(&slice[pos..], &[0x1F, 0x8B, 0x08]) else {
                break;
            };
            let off = pos + rel;
            let abs = reg_start + off;
            if is_covered(&covered, abs) {
                pos = off + 1;
                continue;
            }
            let cap = remaining_bytes.min(MAX_CARVED_ASSET_BYTES);
            if let Some((consumed, stem, ext, data)) = try_carve_gzip(&slice[off..], cap) {
                remaining_files -= 1;
                remaining_bytes -= data.len();
                insert_covered(&mut covered, abs, abs + consumed);
                assets.push(CarvedAsset {
                    offset: abs,
                    compressed_len: consumed,
                    format: "gzip",
                    ext,
                    suggested_name: stem,
                    data,
                });
                pos = off + consumed;
            } else {
                pos = off + 1;
            }
        }

        // PNG
        pos = 0;
        while remaining_files > 0 && remaining_bytes > 0 && pos < slice.len() {
            let Some(rel) = memmem::find(
                &slice[pos..],
                &[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A],
            ) else {
                break;
            };
            let off = pos + rel;
            let abs = reg_start + off;
            if is_covered(&covered, abs) {
                pos = off + 1;
                continue;
            }
            let cap = remaining_bytes.min(MAX_CARVED_ASSET_BYTES);
            if let Some(png_len) = try_carve_png(&slice[off..], cap) {
                let data = slice[off..off + png_len].to_vec();
                remaining_files -= 1;
                remaining_bytes -= data.len();
                insert_covered(&mut covered, abs, abs + png_len);
                assets.push(CarvedAsset {
                    offset: abs,
                    compressed_len: png_len,
                    format: "PNG",
                    ext: "png",
                    suggested_name: None,
                    data,
                });
                pos = off + png_len;
            } else {
                pos = off + 1;
            }
        }
    }

    // Pass B: Conservative validated zlib and LZMA strictly outside covered regions
    // (avoids double-carving PNG IDAT zlib streams).
    for &(reg_start, reg_end) in &clean_regions {
        if remaining_files == 0 || remaining_bytes == 0 {
            break;
        }
        let slice = &bytes[reg_start..reg_end];

        // Zlib
        let mut pos = 0usize;
        while remaining_files > 0 && remaining_bytes > 0 && pos + 12 <= slice.len() {
            let Some(rel) = memchr::memchr(0x78, &slice[pos..]) else {
                break;
            };
            let off = pos + rel;
            let abs = reg_start + off;
            if is_covered(&covered, abs) {
                pos = off + 1;
                continue;
            }
            let cap = remaining_bytes.min(MAX_CARVED_ASSET_BYTES);
            if let Some((consumed, ext, data)) = try_carve_zlib(&slice[off..], cap) {
                remaining_files -= 1;
                remaining_bytes -= data.len();
                insert_covered(&mut covered, abs, abs + consumed);
                assets.push(CarvedAsset {
                    offset: abs,
                    compressed_len: consumed,
                    format: "zlib",
                    ext,
                    suggested_name: None,
                    data,
                });
                pos = off + consumed;
            } else {
                pos = off + 1;
            }
        }

        // LZMA (any valid props preset with uncomp_size < 2^32 and range-coder byte 0x00 at +13)
        pos = 0;
        while remaining_files > 0 && remaining_bytes > 0 && pos + 20 <= slice.len() {
            let Some(rel) = memmem::find(&slice[pos + 9..], &[0, 0, 0, 0, 0]) else {
                break;
            };
            let off = pos + rel;
            if off + 20 > slice.len() {
                break;
            }
            let abs = reg_start + off;
            if is_covered(&covered, abs) {
                pos = off + 1;
                continue;
            }
            let cap = remaining_bytes.min(MAX_CARVED_ASSET_BYTES);
            if let Some((consumed, ext, data)) = try_carve_lzma(&slice[off..], cap) {
                remaining_files -= 1;
                remaining_bytes -= data.len();
                insert_covered(&mut covered, abs, abs + consumed);
                assets.push(CarvedAsset {
                    offset: abs,
                    compressed_len: consumed,
                    format: "LZMA",
                    ext,
                    suggested_name: None,
                    data,
                });
                pos = off + consumed;
            } else {
                pos = off + 1;
            }
        }
    }

    assets.sort_by_key(|a| a.offset);
    assets
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::iot::unpack_iot_firmware;
    use flate2::{
        Compression,
        write::{GzEncoder, ZlibEncoder},
    };
    use tempfile::tempdir;

    fn make_valid_png_1x1() -> Vec<u8> {
        let mut out = vec![0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A];
        let push_chunk = |buf: &mut Vec<u8>, tag: &[u8; 4], payload: &[u8]| {
            buf.extend_from_slice(&(payload.len() as u32).to_be_bytes());
            buf.extend_from_slice(tag);
            buf.extend_from_slice(payload);
            let mut crc_in = Vec::with_capacity(4 + payload.len());
            crc_in.extend_from_slice(tag);
            crc_in.extend_from_slice(payload);
            buf.extend_from_slice(&crc32fast::hash(&crc_in).to_be_bytes());
        };
        let mut ihdr = Vec::new();
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&1u32.to_be_bytes());
        ihdr.extend_from_slice(&[8, 2, 0, 0, 0]);
        push_chunk(&mut out, b"IHDR", &ihdr);

        let mut z = ZlibEncoder::new(Vec::new(), Compression::default());
        z.write_all(&[0, 255, 0, 0]).unwrap();
        let idat = z.finish().unwrap();
        push_chunk(&mut out, b"IDAT", &idat);
        push_chunk(&mut out, b"IEND", &[]);
        out
    }

    #[test]
    fn carves_valid_gzip_png_and_zlib_without_double_carving_idat() {
        let html = b"<!DOCTYPE html><html><head><title>WLED</title></head><body>ok</body></html>";
        let js = b"\"use strict\";function testApp(){return window.location.href;}";

        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(html).unwrap();
        let gz_bytes = gz.finish().unwrap();

        let mut zl = ZlibEncoder::new(Vec::new(), Compression::default());
        zl.write_all(js).unwrap();
        let zl_bytes = zl.finish().unwrap();

        let png_bytes = make_valid_png_1x1();

        let mut blob = vec![0xAAu8; 64];
        let gz_off = blob.len();
        blob.extend_from_slice(&gz_bytes);
        blob.extend_from_slice(&[0x00; 16]);
        let png_off = blob.len();
        blob.extend_from_slice(&png_bytes);
        blob.extend_from_slice(&[0xFF; 16]);
        let zl_off = blob.len();
        blob.extend_from_slice(&zl_bytes);
        blob.extend_from_slice(&[0x55; 32]);

        let carved = carve_validated_streams(&blob, &[(0, blob.len())], 64, 4 * 1024 * 1024);
        assert_eq!(carved.len(), 3);
        assert_eq!(
            (carved[0].offset, carved[0].format, carved[0].ext),
            (gz_off, "gzip", "html")
        );
        assert_eq!(carved[0].data, html);
        assert_eq!(
            (carved[1].offset, carved[1].format, carved[1].ext),
            (png_off, "PNG", "png")
        );
        assert_eq!(carved[1].data, png_bytes);
        assert_eq!(
            (carved[2].offset, carved[2].format, carved[2].ext),
            (zl_off, "zlib", "js")
        );
        assert_eq!(carved[2].data, js);
    }

    #[test]
    fn rejects_corrupted_crc_truncated_and_random_magic_collisions() {
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(b"<!DOCTYPE html><html><body>badcrc</body></html>")
            .unwrap();
        let mut bad_gz = gz.finish().unwrap();
        let last = bad_gz.len() - 1;
        bad_gz[last] ^= 0x55;

        let mut bad_png = make_valid_png_1x1();
        let png_last = bad_png.len() - 1;
        bad_png[png_last] ^= 0xFF;

        let mut noise = vec![0u8; 512];
        noise[10..15].copy_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0x00]);
        noise[64..72].copy_from_slice(&[0x89, b'P', b'N', b'G', 0x0D, 0x0A, 0x1A, 0x0A]);
        noise[120..124].copy_from_slice(&[0x78, 0x9C, 0x12, 0x34]);
        noise[180..193].copy_from_slice(&[
            0x5D, 0x00, 0x00, 0x80, 0x00, 0x40, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
        ]);
        noise.extend_from_slice(&bad_gz);
        noise.extend_from_slice(&bad_png);
        noise.extend_from_slice(&bad_gz[..bad_gz.len() / 2]);

        let carved = carve_validated_streams(&noise, &[(0, noise.len())], 64, 4 * 1024 * 1024);
        assert!(
            carved.is_empty(),
            "expected 0 false positives, got {carved:?}"
        );
    }

    #[test]
    fn unpack_iot_firmware_carves_synthetic_esp32_rodata_only() {
        let html =
            b"<!DOCTYPE html><html><head><title>Synthetic</title></head><body>hi</body></html>";
        let mut gz = GzEncoder::new(Vec::new(), Compression::default());
        gz.write_all(html).unwrap();
        let gz_bytes = gz.finish().unwrap();
        let png_bytes = make_valid_png_1x1();

        let mut rodata = vec![0u8; 32];
        rodata.extend_from_slice(&gz_bytes);
        rodata.extend_from_slice(&[0x1F, 0x8B, 0x08, 0x00, 0xAA, 0xBB]);
        rodata.extend_from_slice(&png_bytes);
        rodata.resize(rodata.len() + 16, 0);

        let text_seg = vec![0u8; 64];

        let mut img = vec![0u8; 24];
        img[0] = 0xE9;
        img[1] = 2;
        img[4..8].copy_from_slice(&0x400D_0000u32.to_le_bytes());
        img[23] = 0;

        // Segment 0: non-executable DROM (.rodata)
        img.extend_from_slice(&0x3F40_0020u32.to_le_bytes());
        img.extend_from_slice(&(rodata.len() as u32).to_le_bytes());
        img.extend_from_slice(&rodata);
        // Segment 1: executable IROM (.text)
        img.extend_from_slice(&0x400D_0000u32.to_le_bytes());
        img.extend_from_slice(&(text_seg.len() as u32).to_le_bytes());
        img.extend_from_slice(&text_seg);

        let padded_end = (img.len() + 16) & !15;
        img.resize(padded_end, 0);
        let mut xor_sum = 0xEFu8;
        for &b in &rodata {
            xor_sum ^= b;
        }
        for &b in &text_seg {
            xor_sum ^= b;
        }
        img[padded_end - 1] = xor_sum;

        let dir = tempdir().unwrap();
        let report = unpack_iot_firmware(&img, dir.path(), 128, 4 * 1024 * 1024).unwrap();
        assert_eq!(report.extracted_files, 5); // 2 carved + 2 ESP-IDF segments + manifest.json
        assert!(
            report
                .filesystems_unpacked
                .iter()
                .any(|s| s == "CarvedAssets (2 files)"),
            "{:?}",
            report.filesystems_unpacked
        );
        assert!(
            report
                .filesystems_unpacked
                .iter()
                .any(|s| s == "ESP-IDF (2 segments + manifest)"),
            "{:?}",
            report.filesystems_unpacked
        );
        let carved_entries: Vec<_> = std::fs::read_dir(dir.path().join("carved"))
            .unwrap()
            .filter_map(Result::ok)
            .collect();
        assert_eq!(carved_entries.len(), 2);
    }
}
