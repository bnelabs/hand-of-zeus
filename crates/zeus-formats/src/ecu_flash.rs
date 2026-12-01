#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{io::Read, sync::Arc};
use zeus_core::{
    arch::{Architecture, Endian, Layout, RawOptions, Section},
    mapping::{BankController, MemoryBank},
};

const MAX_CONTAINER_EXPANDED: usize = 64 * 1024 * 1024;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VbfMetadata {
    pub version: String,
    pub sw_part_number: Option<String>,
    pub sw_part_type: Option<String>,
    pub data_format_identifier: u8,
    pub ecu_address: Option<u32>,
    pub call_address: Option<u64>,
    pub erase_ranges: Vec<(u64, u64)>,
    pub block_count: usize,
    pub crc16_valid_blocks: usize,
    pub file_checksum_expected: Option<u32>,
    pub file_checksum_actual: u32,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct TriCoreBmhdInfo {
    pub offset: usize,
    pub address: u64,
    pub variant: String,
    pub stad: u64,
    pub bmi: u16,
    pub bmhd_id: u16,
    pub crc_bmhd: u32,
    pub crc_bmhd_n: u32,
    pub crc_complement_valid: bool,
    pub crc32_valid: bool,
    pub debug_lock_state: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FlashContainerInfo {
    pub container_kind: String,
    pub vbf: Option<VbfMetadata>,
    pub bmhd: Vec<TriCoreBmhdInfo>,
    pub segment_count: usize,
}

fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            crc = if crc & 0x8000 != 0 {
                (crc << 1) ^ 0x1021
            } else {
                crc << 1
            };
        }
    }
    crc
}

fn decode_hex_u64(s: &str) -> Option<u64> {
    let t = s.trim().trim_end_matches([',', ';', '}']);
    if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(hex, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn decode_hex_bytes(hex: &str) -> Option<Vec<u8>> {
    let clean: String = hex.chars().filter(|c| !c.is_ascii_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return None;
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).ok()?;
        out.push(u8::from_str_radix(s, 16).ok()?);
    }
    Some(out)
}

/// Pure-Rust LZSS decoder commonly used in automotive flash payloads (4 KiB ring buffer).
pub fn decompress_automotive_lzss(input: &[u8], expected_len: Option<usize>) -> Vec<u8> {
    const N: usize = 4096;
    const F: usize = 18;
    const THRESHOLD: usize = 2;
    let mut ring = [0u8; N];
    let mut r = N - F;
    let mut out = Vec::with_capacity(
        expected_len
            .unwrap_or(input.len() * 2)
            .min(MAX_CONTAINER_EXPANDED),
    );
    let mut idx = 0usize;
    let mut flags = 0u32;
    while idx < input.len() && out.len() < MAX_CONTAINER_EXPANDED {
        if let Some(limit) = expected_len
            && out.len() >= limit
        {
            break;
        }
        flags >>= 1;
        if flags & 0x100 == 0 {
            flags = u32::from(input[idx]) | 0xFF00;
            idx += 1;
            if idx >= input.len() {
                break;
            }
        }
        if flags & 1 != 0 {
            let b = input[idx];
            idx += 1;
            out.push(b);
            ring[r] = b;
            r = (r + 1) & (N - 1);
        } else {
            if idx + 1 >= input.len() {
                break;
            }
            let lo = usize::from(input[idx]);
            let hi = usize::from(input[idx + 1]);
            idx += 2;
            let pos = lo | ((hi & 0xF0) << 4);
            let len = (hi & 0x0F) + THRESHOLD + 1;
            for k in 0..len {
                if let Some(limit) = expected_len
                    && out.len() >= limit
                {
                    break;
                }
                let b = ring[(pos + k) & (N - 1)];
                out.push(b);
                ring[r] = b;
                r = (r + 1) & (N - 1);
            }
        }
    }
    out
}

fn decompress_zlib_or_deflate(input: &[u8]) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let mut z = flate2::read::ZlibDecoder::new(input).take((MAX_CONTAINER_EXPANDED + 1) as u64);
    if z.read_to_end(&mut out).is_ok() && !out.is_empty() {
        if out.len() > MAX_CONTAINER_EXPANDED {
            return Err("Decompressed flash block exceeds 64 MiB limit.".into());
        }
        return Ok(out);
    }
    out.clear();
    let mut d = flate2::read::DeflateDecoder::new(input).take((MAX_CONTAINER_EXPANDED + 1) as u64);
    d.read_to_end(&mut out)
        .map_err(|e| format!("Flash block decompression failed: {e}"))?;
    if out.len() > MAX_CONTAINER_EXPANDED {
        return Err("Decompressed flash block exceeds 64 MiB limit.".into());
    }
    Ok(out)
}

pub fn looks_like_vbf(data: &[u8]) -> bool {
    let mut i = 0usize;
    while i < data.len().min(128) && matches!(data[i], b' ' | b'\t' | b'\r' | b'\n') {
        i += 1;
    }
    data.get(i..)
        .is_some_and(|rest| rest.starts_with(b"vbf_version"))
}

pub fn looks_like_sgo(data: &[u8]) -> bool {
    data.starts_with(b"SGML Obj") || data.starts_with(b"SGO\0") || data.starts_with(b"SGO1")
}

pub fn looks_like_odx_flash(data: &[u8]) -> bool {
    let head = String::from_utf8_lossy(&data[..data.len().min(1024)]);
    head.contains("<ODX") && (head.contains("<FLASH") || head.contains("FLASHDATA"))
}

fn find_vbf_header_end(data: &[u8]) -> Option<usize> {
    let limit = data.len().min(64 * 1024);
    let hdr_pos = data[..limit].windows(6).position(|w| w == b"header")?;
    let brace_start = data[hdr_pos..limit].iter().position(|&b| b == b'{')? + hdr_pos;
    let mut depth = 0usize;
    let mut in_string = false;
    for (rel, &b) in data[brace_start..limit].iter().enumerate() {
        if b == b'"' {
            in_string = !in_string;
            continue;
        }
        if in_string {
            continue;
        }
        if b == b'{' {
            depth += 1;
        } else if b == b'}' {
            depth = depth.saturating_sub(1);
            if depth == 0 {
                return Some(brace_start + rel + 1);
            }
        }
    }
    None
}

fn parse_vbf_header_text(hdr: &str) -> VbfMetadata {
    let mut version = String::new();
    let mut sw_part_number = None;
    let mut sw_part_type = None;
    let mut data_format_identifier = 0u8;
    let mut ecu_address = None;
    let mut call_address = None;
    let mut erase_ranges = Vec::new();
    let mut file_checksum_expected = None;

    let mut in_erase = false;
    for raw_line in hdr.lines() {
        let line = raw_line.split("//").next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        if line.starts_with("vbf_version")
            && let Some((_, rhs)) = line.split_once('=')
        {
            version = rhs.trim().trim_end_matches(';').trim().to_owned();
        } else if line.starts_with("sw_part_number")
            && let Some((_, rhs)) = line.split_once('=')
        {
            sw_part_number = Some(
                rhs.trim()
                    .trim_end_matches(';')
                    .trim()
                    .trim_matches('"')
                    .to_owned(),
            );
        } else if line.starts_with("sw_part_type")
            && let Some((_, rhs)) = line.split_once('=')
        {
            sw_part_type = Some(rhs.trim().trim_end_matches(';').trim().to_owned());
        } else if line.starts_with("data_format_identifier")
            && let Some((_, rhs)) = line.split_once('=')
        {
            if let Some(v) = decode_hex_u64(rhs) {
                data_format_identifier = v as u8;
            }
        } else if line.starts_with("ecu_address")
            && let Some((_, rhs)) = line.split_once('=')
        {
            ecu_address = decode_hex_u64(rhs).map(|v| v as u32);
        } else if line.starts_with("call")
            && let Some((_, rhs)) = line.split_once('=')
        {
            call_address = decode_hex_u64(rhs);
        } else if line.starts_with("file_checksum")
            && let Some((_, rhs)) = line.split_once('=')
        {
            file_checksum_expected = decode_hex_u64(rhs).map(|v| v as u32);
        } else if line.starts_with("erase") {
            in_erase = true;
        }
        if in_erase {
            if let Some(open) = line.find('{')
                && let Some(close) = line[open..].find('}')
            {
                let inner = &line[open + 1..open + close];
                if let Some((a, b)) = inner.split_once(',')
                    && let (Some(start), Some(len)) = (decode_hex_u64(a), decode_hex_u64(b))
                {
                    erase_ranges.push((start, len));
                }
            }
            if line.contains("};") {
                in_erase = false;
            }
        }
    }

    VbfMetadata {
        version,
        sw_part_number,
        sw_part_type,
        data_format_identifier,
        ecu_address,
        call_address,
        erase_ranges,
        block_count: 0,
        crc16_valid_blocks: 0,
        file_checksum_expected,
        file_checksum_actual: 0,
    }
}

fn infer_ecu_arch(addresses: &[u64], raw_override: Option<RawOptions>) -> (Architecture, Endian) {
    if let Some(opts) = raw_override {
        return (opts.architecture, opts.resolved_endian());
    }
    if addresses.iter().any(|&a| {
        (0x8000_0000..=0x8FFF_FFFF).contains(&a) || (0xA000_0000..=0xAFFF_FFFF).contains(&a)
    }) {
        return (Architecture::TriCore, Endian::Little);
    }
    if addresses
        .iter()
        .any(|&a| (0x0000_0000..=0x01FF_FFFF).contains(&a))
    {
        return (Architecture::PowerPcVle, Endian::Big);
    }
    (Architecture::Arm, Endian::Little)
}

/// Parse a Ford/Volvo `.vbf` (Versatile Binary Format) ECU flash container.
pub fn parse_vbf_with_meta(
    data: &[u8],
    raw_override: Option<RawOptions>,
) -> Result<(Layout, VbfMetadata), String> {
    if !looks_like_vbf(data) {
        return Err("Not a Ford/Volvo VBF file.".into());
    }
    let header_end =
        find_vbf_header_end(data).ok_or_else(|| "Malformed VBF ASCII header.".to_string())?;
    let hdr_text = std::str::from_utf8(&data[..header_end])
        .map_err(|_| "VBF header contains non-UTF-8 characters.".to_string())?;
    let mut meta = parse_vbf_header_text(hdr_text);

    let mut pos = header_end;
    while pos < data.len() && matches!(data[pos], b' ' | b'\t' | b'\r' | b'\n') {
        pos += 1;
    }
    if pos >= data.len() {
        return Err("VBF file contains no binary data blocks.".into());
    }

    let mut blocks: Vec<(u64, Vec<u8>)> = Vec::new();
    let mut crc32_hasher = crc32fast::Hasher::new();

    while pos + 10 <= data.len() {
        let addr = u64::from(u32::from_be_bytes(data[pos..pos + 4].try_into().unwrap()));
        let len = usize::try_from(u32::from_be_bytes(
            data[pos + 4..pos + 8].try_into().unwrap(),
        ))
        .map_err(|_| "VBF block length overflow.".to_string())?;
        let payload_start = pos + 8;
        let Some(payload_end) = payload_start.checked_add(len) else {
            return Err("VBF block length overflow.".into());
        };
        if payload_end + 2 > data.len() {
            return Err("Truncated VBF binary block.".into());
        }
        let raw_payload = &data[payload_start..payload_end];
        let expected_crc16 =
            u16::from_be_bytes(data[payload_end..payload_end + 2].try_into().unwrap());
        let actual_crc16 = crc16_ccitt(raw_payload);
        meta.block_count += 1;
        if actual_crc16 == expected_crc16 {
            meta.crc16_valid_blocks += 1;
        }
        crc32_hasher.update(&data[pos..payload_end]);

        let decoded = match meta.data_format_identifier {
            0x00 => raw_payload.to_vec(),
            0x10 => decompress_zlib_or_deflate(raw_payload)?,
            0x11 => decompress_automotive_lzss(raw_payload, None),
            _ => raw_payload.to_vec(),
        };
        blocks.push((addr, decoded));
        pos = payload_end + 2;
    }

    if blocks.is_empty() {
        return Err("No valid binary blocks found in VBF container.".into());
    }
    meta.file_checksum_actual = crc32_hasher.finalize();

    let addrs: Vec<u64> = blocks.iter().map(|(a, _)| *a).collect();
    let (arch, endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new("Ford/Volvo VBF", arch, endian, arch.bits());
    layout.slice = 0..data.len();
    layout.raw = raw_override;

    for (idx, (addr, bytes)) in blocks.into_iter().enumerate() {
        let len = bytes.len();
        layout.sections.push(Section {
            group: "VBF".into(),
            name: format!("vbf_block_{idx}"),
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = meta
        .call_address
        .filter(|&a| layout.section(a).is_some())
        .or(layout.image_base);
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    attach_tricore_flash_mirror(&mut layout);
    Ok((layout, meta))
}

pub fn parse_vbf(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    parse_vbf_with_meta(data, raw_override).map(|(l, _)| l)
}

/// Parse VAG `.sgo` / `.frf`-unwrapped binary flash container or `.odx-f` XML flash container.
pub fn parse_sgo(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    if !looks_like_sgo(data) {
        return Err("Not a VAG SGO container.".into());
    }
    // Header layout: magic (8 bytes "SGML Obj" or 4 bytes "SGO\0"/"SGO1"),
    // version/flags, segment_count (u32 BE/LE), followed by segment descriptors:
    // (target_addr: u32, raw_len: u32, comp_len: u32, payload_off: u32, compression: u8, xor_key: u8, reserved: u16)
    let (hdr_off, endian) = if data.starts_with(b"SGML Obj") {
        (8usize, Endian::Big)
    } else {
        (4usize, Endian::Little)
    };
    if data.len() < hdr_off + 8 {
        return Err("Truncated SGO header.".into());
    }
    let read_u32 = |off: usize| -> Option<u32> {
        let b: [u8; 4] = data.get(off..off + 4)?.try_into().ok()?;
        Some(match endian {
            Endian::Little => u32::from_le_bytes(b),
            Endian::Big => u32::from_be_bytes(b),
        })
    };
    let seg_count = read_u32(hdr_off + 4).unwrap_or(0) as usize;
    if seg_count == 0 || seg_count > 128 {
        return Err("Invalid SGO segment count.".into());
    }
    let table_start = hdr_off + 8;
    let table_end = table_start + seg_count * 20;
    if data.len() < table_end {
        return Err("Truncated SGO segment table.".into());
    }
    let mut blocks = Vec::with_capacity(seg_count);
    for i in 0..seg_count {
        let off = table_start + i * 20;
        let addr = u64::from(read_u32(off).ok_or("Truncated SGO segment address.")?);
        let raw_len = read_u32(off + 4).ok_or("Truncated SGO raw length.")? as usize;
        let comp_len = read_u32(off + 8).ok_or("Truncated SGO compressed length.")? as usize;
        let payload_off = read_u32(off + 12).ok_or("Truncated SGO payload offset.")? as usize;
        let comp_type = data[off + 16];
        let xor_key = data[off + 17];
        let payload_end = payload_off
            .checked_add(comp_len)
            .filter(|&e| e <= data.len())
            .ok_or("SGO segment payload out of bounds.")?;
        let mut raw = data[payload_off..payload_end].to_vec();
        if xor_key != 0 {
            for b in &mut raw {
                *b ^= xor_key;
            }
        }
        let decoded = match comp_type {
            0 => raw,
            1 => decompress_zlib_or_deflate(&raw)?,
            2 => decompress_automotive_lzss(&raw, Some(raw_len)),
            _ => raw,
        };
        blocks.push((addr, decoded));
    }
    let addrs: Vec<u64> = blocks.iter().map(|(a, _)| *a).collect();
    let (arch, arch_endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new("VAG SGO", arch, arch_endian, arch.bits());
    layout.slice = 0..data.len();
    layout.raw = raw_override;
    for (idx, (addr, bytes)) in blocks.into_iter().enumerate() {
        let len = bytes.len();
        layout.sections.push(Section {
            group: "SGO".into(),
            name: format!("sgo_seg_{idx}"),
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = layout.image_base;
    if let Some(entry) = layout.entry {
        layout.function_starts.push(entry);
    }
    attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

fn iter_xml_elements<'a>(xml: &'a str, tag: &str) -> Vec<&'a str> {
    let open_prefix = format!("<{tag}");
    let close_tag = format!("</{tag}>");
    let mut out = Vec::new();
    let mut pos = 0usize;
    while let Some(rel_start) = xml[pos..].find(&open_prefix) {
        let start = pos + rel_start;
        let after_tag = start + open_prefix.len();
        let Some(next_ch) = xml.as_bytes().get(after_tag).copied() else {
            break;
        };
        if !matches!(next_ch, b'>' | b' ' | b'\t' | b'\r' | b'\n') {
            pos = after_tag;
            continue;
        }
        let Some(open_end_rel) = xml[after_tag..].find('>') else {
            break;
        };
        let body_start = after_tag + open_end_rel + 1;
        let Some(close_rel) = xml[body_start..].find(&close_tag) else {
            break;
        };
        out.push(&xml[body_start..body_start + close_rel]);
        pos = body_start + close_rel + close_tag.len();
    }
    out
}

fn first_xml_text<'a>(xml: &'a str, tag: &str) -> Option<&'a str> {
    iter_xml_elements(xml, tag)
        .into_iter()
        .map(str::trim)
        .find(|s| !s.is_empty())
}

/// Parse ASAM `.odx-f` XML flash container (`<FLASHDATA>` / `<DATABLOCK>`).
pub fn parse_odx_flash(data: &[u8], raw_override: Option<RawOptions>) -> Result<Layout, String> {
    let text = std::str::from_utf8(data).map_err(|_| "ODX-F is not UTF-8 XML.")?;
    if !text.contains("<ODX") {
        return Err("Invalid ODX-F XML: missing <ODX root element.".into());
    }
    let mut blocks: Vec<(u64, String, Vec<u8>)> = Vec::new();
    let mut fallback_addr = 0x8000_0000u64;

    for block_xml in iter_xml_elements(text, "DATABLOCK") {
        let name = first_xml_text(block_xml, "SHORT-NAME")
            .unwrap_or("")
            .to_owned();
        let addr = first_xml_text(block_xml, "START-ADDRESS")
            .or_else(|| first_xml_text(block_xml, "LOGICAL-BLOCK-INDEX"))
            .and_then(decode_hex_u64);
        if let Some(hex) = first_xml_text(block_xml, "DATA")
            && let Some(bytes) = decode_hex_bytes(hex)
        {
            let seg_addr = addr.unwrap_or(fallback_addr);
            fallback_addr = seg_addr.saturating_add(bytes.len() as u64);
            let seg_name = if name.is_empty() {
                format!("odxf_{}", blocks.len())
            } else {
                name
            };
            blocks.push((seg_addr, seg_name, bytes));
        }
    }
    if blocks.is_empty() {
        for fd_xml in iter_xml_elements(text, "FLASHDATA") {
            let name = first_xml_text(fd_xml, "SHORT-NAME")
                .unwrap_or("")
                .to_owned();
            let addr = first_xml_text(fd_xml, "START-ADDRESS").and_then(decode_hex_u64);
            if let Some(hex) = first_xml_text(fd_xml, "DATA")
                && let Some(bytes) = decode_hex_bytes(hex)
            {
                let seg_addr = addr.unwrap_or(fallback_addr);
                fallback_addr = seg_addr.saturating_add(bytes.len() as u64);
                let seg_name = if name.is_empty() {
                    format!("odxf_{}", blocks.len())
                } else {
                    name
                };
                blocks.push((seg_addr, seg_name, bytes));
            }
        }
    }
    if blocks.is_empty() {
        return Err("No <DATABLOCK> or <FLASHDATA> hex payloads found in ODX-F.".into());
    }
    let addrs: Vec<u64> = blocks.iter().map(|(a, _, _)| *a).collect();
    let (arch, endian) = infer_ecu_arch(&addrs, raw_override);
    let mut layout = Layout::new("ASAM ODX-F", arch, endian, arch.bits());
    layout.slice = 0..data.len();
    layout.raw = raw_override;
    for (addr, name, bytes) in blocks {
        let len = bytes.len();
        layout.sections.push(Section {
            group: "ODX-F".into(),
            name,
            address: addr,
            size: len as u64,
            offset: 0,
            file_size: len,
            executable: true,
            writable: false,
            data: Some(Arc::from(bytes)),
        });
    }
    layout.sections.sort_by_key(|s| s.address);
    layout.image_base = layout.sections.first().map(|s| s.address);
    layout.entry = layout.image_base;
    attach_tricore_flash_mirror(&mut layout);
    Ok(layout)
}

/// Scan AURIX TriCore PFlash/UCB bytes for Boot Mode Headers (`BMHD` magic `0xB359`) and `UCB_DBG` lock state.
pub fn parse_tricore_bmhd(bytes: &[u8], base_addr: u64) -> Vec<TriCoreBmhdInfo> {
    let mut out = Vec::new();
    let candidate_offsets = [0x0000usize, 0x0020, 0x20000, 0x1FFE0];
    let mut visited = Vec::new();
    for off in candidate_offsets {
        if off + 32 <= bytes.len() {
            visited.push(off);
        }
    }
    // Also scan every 32-byte aligned offset in the first 4 KiB for relocated BMHD headers.
    for off in (0..bytes.len().min(4096)).step_by(32) {
        if off + 32 <= bytes.len() && !visited.contains(&off) {
            visited.push(off);
        }
    }

    for off in visited {
        let slice = &bytes[off..off + 32];
        let w0_lo = u16::from_le_bytes([slice[0], slice[1]]);
        let w0_hi = u16::from_le_bytes([slice[2], slice[3]]);
        // TC3xx BMHD: [0..2]=bmi, [2..4]=bmhdid (0xB359), [4..8]=stad, [8..12]=crcbmhd, [12..16]=crcbmhd_n
        // TC2xx BMHD: [0..4]=stadabm, [4..6]=bmi, [6..8]=bmhdid (0xB359), [8..12]=chkstart, [12..16]=chkend, [16..20]=crcrange, [20..24]=crcrange_n, [24..28]=crcbmhd, [28..32]=crcbmhd_n
        if w0_hi == 0xB359 {
            let bmi = w0_lo;
            let stad = u64::from(u32::from_le_bytes(slice[4..8].try_into().unwrap()));
            let crc_bmhd = u32::from_le_bytes(slice[8..12].try_into().unwrap());
            let crc_bmhd_n = u32::from_le_bytes(slice[12..16].try_into().unwrap());
            let crc_complement_valid = (crc_bmhd ^ crc_bmhd_n) == 0xFFFF_FFFF;
            let crc32_valid = crc32fast::hash(&slice[0..8]) == crc_bmhd;
            let dbg_marker = u32::from_le_bytes(slice[16..20].try_into().unwrap());
            let debug_lock_state = match dbg_marker {
                0x57B5_327F => "CONFIRMED_LOCKED".into(),
                0x4321_1234 => "CONFIRMED_UNLOCKED".into(),
                _ => "UNCONFIRMED".into(),
            };
            out.push(TriCoreBmhdInfo {
                offset: off,
                address: base_addr.wrapping_add(off as u64),
                variant: "AURIX_TC3xx".into(),
                stad,
                bmi,
                bmhd_id: w0_hi,
                crc_bmhd,
                crc_bmhd_n,
                crc_complement_valid,
                crc32_valid,
                debug_lock_state,
            });
        } else if slice.len() >= 32 && u16::from_le_bytes([slice[6], slice[7]]) == 0xB359 {
            let stad = u64::from(u32::from_le_bytes(slice[0..4].try_into().unwrap()));
            let bmi = u16::from_le_bytes([slice[4], slice[5]]);
            let bmhd_id = 0xB359;
            let crc_bmhd = u32::from_le_bytes(slice[24..28].try_into().unwrap());
            let crc_bmhd_n = u32::from_le_bytes(slice[28..32].try_into().unwrap());
            let crc_complement_valid = (crc_bmhd ^ crc_bmhd_n) == 0xFFFF_FFFF;
            let crc32_valid = crc32fast::hash(&slice[0..24]) == crc_bmhd;
            out.push(TriCoreBmhdInfo {
                offset: off,
                address: base_addr.wrapping_add(off as u64),
                variant: "AURIX_TC2xx".into(),
                stad,
                bmi,
                bmhd_id,
                crc_bmhd,
                crc_bmhd_n,
                crc_complement_valid,
                crc32_valid,
                debug_lock_state: "TC2xx_BMHD".into(),
            });
        }
    }
    out
}

/// Mirror Infineon AURIX TriCore cached (`0x8000_0000`) <-> uncached (`0xA000_0000`) PFlash windows
/// so pointer literals and SDA accesses targeting either window resolve to the exact same bytes.
pub fn attach_tricore_flash_mirror(layout: &mut Layout) {
    if layout.architecture != Architecture::TriCore {
        return;
    }
    let existing = layout.sections.clone();
    let mut mirrored_sections = Vec::new();
    let mut next_bank_id = layout.banks.iter().map(|b| b.id).max().unwrap_or(0) + 1;

    for sec in &existing {
        let alias_addr = if (0x8000_0000..=0x8FFF_FFFF).contains(&sec.address) {
            Some(sec.address | 0x2000_0000)
        } else if (0xA000_0000..=0xAFFF_FFFF).contains(&sec.address) {
            Some(sec.address & !0x2000_0000)
        } else {
            None
        };
        let Some(alias) = alias_addr else {
            continue;
        };
        if existing.iter().any(|other| other.contains(alias))
            || mirrored_sections
                .iter()
                .any(|other: &Section| other.contains(alias))
        {
            continue;
        }
        let mut mirror = sec.clone();
        mirror.group = "TriCore Mirror".into();
        mirror.name = format!("{}_mirror", sec.name);
        mirror.address = alias;
        mirror.writable = false;
        mirrored_sections.push(mirror);

        if sec.data.is_none() {
            layout.banks.push(MemoryBank {
                id: next_bank_id,
                name: format!("{} alias", sec.name),
                group: "TriCore Mirror".into(),
                virtual_base: sec.address,
                size: sec.size,
                file_offset: sec.offset,
                file_size: sec.file_size,
                executable: sec.executable,
                writable: false,
                active: false,
                overlay: true,
                linear_base: Some(alias),
                controller: BankController::TriCoreOvc,
            });
            next_bank_id = next_bank_id.saturating_add(1);
        }
    }
    if !mirrored_sections.is_empty() {
        layout.sections.extend(mirrored_sections);
        layout.sections.sort_by_key(|s| s.address);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn build_test_vbf(call_addr: u32, block_addr: u32, payload: &[u8], dfi: u8) -> Vec<u8> {
        let encoded_payload = match dfi {
            0x10 => {
                use flate2::write::ZlibEncoder;
                use std::io::Write;
                let mut enc = ZlibEncoder::new(Vec::new(), flate2::Compression::default());
                enc.write_all(payload).unwrap();
                enc.finish().unwrap()
            }
            _ => payload.to_vec(),
        };
        let mut bin = Vec::new();
        bin.extend_from_slice(&block_addr.to_be_bytes());
        bin.extend_from_slice(&(encoded_payload.len() as u32).to_be_bytes());
        bin.extend_from_slice(&encoded_payload);
        let crc16 = crc16_ccitt(&encoded_payload);
        let file_crc32 = crc32fast::hash(&bin);
        bin.extend_from_slice(&crc16.to_be_bytes());

        let hdr = format!(
            "vbf_version = 2.4;\nheader {{\n    sw_part_number = \"TEST-ECU-001\";\n    sw_part_type = EXE;\n    data_format_identifier = 0x{dfi:02X};\n    ecu_address = 0x7E0;\n    call = 0x{call_addr:08X};\n    file_checksum = 0x{file_crc32:08X};\n}}\n"
        );
        let mut out = hdr.into_bytes();
        out.extend_from_slice(&bin);
        out
    }

    #[test]
    fn vbf_parses_tricore_mirrors_cached_and_uncached_flash() {
        // TriCore: mov d2, #7; ret
        let code = [0x82u8, 0x72, 0x00, 0x90];
        let vbf = build_test_vbf(0x8000_0000, 0x8000_0000, &code, 0x10);
        let (layout, meta) = parse_vbf_with_meta(&vbf, None).expect("parse vbf");
        assert_eq!(layout.architecture, Architecture::TriCore);
        assert_eq!(layout.entry, Some(0x8000_0000));
        assert_eq!(meta.block_count, 1);
        assert_eq!(meta.crc16_valid_blocks, 1);
        assert_eq!(meta.file_checksum_expected, Some(meta.file_checksum_actual));
        assert!(layout.section(0x8000_0000).is_some());
        assert!(layout.section(0xA000_0000).is_some());
    }

    #[test]
    fn bmhd_scanner_detects_valid_tc3xx_header_and_lock_state() {
        let mut flash = vec![0xFFu8; 0x100];
        flash[0..2].copy_from_slice(&0x000Bu16.to_le_bytes());
        flash[2..4].copy_from_slice(&0xB359u16.to_le_bytes());
        flash[4..8].copy_from_slice(&0x8000_1000u32.to_le_bytes());
        let crc = crc32fast::hash(&flash[0..8]);
        flash[8..12].copy_from_slice(&crc.to_le_bytes());
        flash[12..16].copy_from_slice(&(!crc).to_le_bytes());
        flash[16..20].copy_from_slice(&0x57B5_327Fu32.to_le_bytes());
        let found = parse_tricore_bmhd(&flash, 0x8000_0000);
        assert_eq!(found.len(), 1);
        assert!(found[0].crc32_valid);
        assert!(found[0].crc_complement_valid);
        assert_eq!(found[0].stad, 0x8000_1000);
        assert_eq!(found[0].debug_lock_state, "CONFIRMED_LOCKED");
    }
}
