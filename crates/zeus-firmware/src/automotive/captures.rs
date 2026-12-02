#![forbid(unsafe_code)]

use super::{
    BusCapture, CalibrationCaptureOptions, CanFrame, DoIpPacket, SomeIpPacket, UdsTransaction,
    calibration_capture::{EthernetXcp, decode_can},
};
use std::{collections::BTreeMap, io::Read};

const MAX_BLF_DECOMPRESSED: usize = 64 * 1024 * 1024;

pub fn parse_capture_with_options(
    bytes: &[u8],
    hint_name: Option<&str>,
    options: CalibrationCaptureOptions,
) -> Result<BusCapture, String> {
    options.validate()?;
    let mut capture = parse_capture(bytes, hint_name)?;
    if options != CalibrationCaptureOptions::default() && !capture.frames.is_empty() {
        decode_can(&mut capture, options);
    }
    Ok(capture)
}

pub fn parse_capture(bytes: &[u8], hint_name: Option<&str>) -> Result<BusCapture, String> {
    if bytes.starts_with(b"LOGG") {
        return parse_blf(bytes);
    }
    if bytes.starts_with(b"MDF     ") {
        return parse_mf4(bytes);
    }
    if bytes.len() >= 12 {
        let m_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let m_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        if matches!(m_le, 0xA1B2_C3D4 | 0xA1B2_3C4D | 0x0A0D_0D0A)
            || matches!(m_be, 0xA1B2_C3D4 | 0xA1B2_3C4D)
        {
            return parse_pcap_or_pcapng(bytes);
        }
    }
    let text = std::str::from_utf8(bytes)
        .map_err(|_| "Unrecognized binary bus capture format (expected BLF, MF4, PCAP/PCAPNG, or UTF-8 ASC/CSV/LOG/TRC).".to_string())?;
    let ext = hint_name
        .and_then(|n| n.rsplit('.').next())
        .map(str::to_ascii_lowercase);
    match ext.as_deref() {
        Some("asc") => return parse_asc(text),
        Some("csv") => return parse_csv(text),
        Some("log") => return parse_candump_log(text),
        Some("trc") => return parse_trc(text),
        _ => {}
    }
    if let Ok(cap) = parse_asc(text)
        && !cap.frames.is_empty()
    {
        return Ok(cap);
    }
    if let Ok(cap) = parse_candump_log(text)
        && !cap.frames.is_empty()
    {
        return Ok(cap);
    }
    if let Ok(cap) = parse_trc(text)
        && !cap.frames.is_empty()
    {
        return Ok(cap);
    }
    if let Ok(cap) = parse_csv(text)
        && !cap.frames.is_empty()
    {
        return Ok(cap);
    }
    Err(
        "Could not parse bus capture as ASC, BLF, MF4, PCAP/PCAPNG, CSV, candump LOG, or TRC."
            .into(),
    )
}

fn parse_can_id(tok: &str, force_hex: bool) -> Option<(u32, bool)> {
    let mut s = tok.trim();
    let mut extended = false;
    if let Some(stripped) = s.strip_suffix('x').or_else(|| s.strip_suffix('X')) {
        extended = true;
        s = stripped;
    }
    let val = if let Some(h) = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X")) {
        u32::from_str_radix(h, 16).ok()?
    } else if force_hex {
        u32::from_str_radix(s, 16).ok()?
    } else {
        s.parse::<u32>().ok()?
    };
    if val > 0x7FF {
        extended = true;
    }
    Some((val & 0x1FFF_FFFF, extended))
}

fn parse_hex_byte_tokens<'a>(iter: impl Iterator<Item = &'a str>, limit: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(limit.min(64));
    for tok in iter.take(limit) {
        if let Ok(b) = u8::from_str_radix(tok.trim(), 16) {
            out.push(b);
        } else {
            break;
        }
    }
    out
}

pub fn parse_asc(text: &str) -> Result<BusCapture, String> {
    let mut frames = Vec::new();
    let mut is_hex_mode = true;

    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with("//") || line.starts_with("date ") {
            continue;
        }
        if line.starts_with("base ") {
            is_hex_mode = line.contains("hex");
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 6 {
            continue;
        }
        let Ok(ts) = toks[0].parse::<f64>() else {
            continue;
        };
        if toks[1].eq_ignore_ascii_case("CANFD") {
            // <ts> CANFD <ch> <Rx|Tx> <id> [name] <brs> <esi> <dlc> <len> <bytes...>
            let ch = toks[2].parse::<u8>().unwrap_or(1);
            let is_tx = toks[3].eq_ignore_ascii_case("Tx");
            let Some((id, extended)) = parse_can_id(toks[4], is_hex_mode) else {
                continue;
            };
            if let Some(d_pos) = toks.iter().position(|t| *t == "d") {
                let len = toks
                    .get(d_pos + 1)
                    .and_then(|s| s.parse::<usize>().ok())
                    .unwrap_or(8);
                let data = parse_hex_byte_tokens(toks.iter().skip(d_pos + 2).copied(), len);
                frames.push(CanFrame {
                    timestamp_s: ts,
                    channel: ch,
                    id,
                    extended,
                    fd: true,
                    is_tx,
                    data,
                });
            } else if toks.len() >= 10 {
                // Vector CANFD form: ts CANFD ch Rx id brs esi dlc data_len b0..
                let len = toks[9].parse::<usize>().unwrap_or(8).min(64);
                let data = parse_hex_byte_tokens(toks.iter().skip(10).copied(), len);
                if !data.is_empty() {
                    frames.push(CanFrame {
                        timestamp_s: ts,
                        channel: ch,
                        id,
                        extended,
                        fd: true,
                        is_tx,
                        data,
                    });
                }
            }
            continue;
        }
        let Ok(ch) = toks[1].parse::<u8>() else {
            continue;
        };
        let Some((id, extended)) = parse_can_id(toks[2], is_hex_mode) else {
            continue;
        };
        let is_tx = toks[3].eq_ignore_ascii_case("Tx");
        if toks[4] == "d" || toks[4] == "D" {
            let dlc = toks[5].parse::<usize>().unwrap_or(8).min(64);
            let data = parse_hex_byte_tokens(toks.iter().skip(6).copied(), dlc);
            frames.push(CanFrame {
                timestamp_s: ts,
                channel: ch,
                id,
                extended,
                fd: dlc > 8,
                is_tx,
                data,
            });
        }
    }
    if frames.is_empty() {
        return Err("No CAN frames parsed from ASC.".into());
    }
    Ok(finalize_can_capture("ASC", frames))
}

pub fn parse_candump_log(text: &str) -> Result<BusCapture, String> {
    let mut frames = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // (1700000000.123456) can0 7E0#0227010000000000
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 3 {
            continue;
        }
        let ts = toks[0]
            .trim_matches(&['(', ')'][..])
            .parse::<f64>()
            .unwrap_or(0.0);
        let ch = toks[1]
            .trim_start_matches(|c: char| !c.is_ascii_digit())
            .parse::<u8>()
            .unwrap_or(0);
        let Some((id_s, data_s)) = toks[2].split_once('#').or_else(|| toks[2].split_once("##"))
        else {
            continue;
        };
        let fd = toks[2].contains("##");
        let Some((id, extended)) = parse_can_id(id_s, true) else {
            continue;
        };
        let hex_clean = if fd && data_s.len() > 1 {
            &data_s[1..]
        } else {
            data_s
        };
        let mut data = Vec::new();
        for pair in hex_clean.as_bytes().as_chunks::<2>().0 {
            if let Ok(s) = std::str::from_utf8(pair)
                && let Ok(b) = u8::from_str_radix(s, 16)
            {
                data.push(b);
            }
        }
        frames.push(CanFrame {
            timestamp_s: ts,
            channel: ch,
            id,
            extended: extended || id_s.len() > 3,
            fd,
            is_tx: false,
            data,
        });
    }
    if frames.is_empty() {
        return Err("No CAN frames parsed from candump log.".into());
    }
    Ok(finalize_can_capture("LOG", frames))
}

pub fn parse_csv(text: &str) -> Result<BusCapture, String> {
    let mut frames = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.to_ascii_lowercase().starts_with("timestamp")
        {
            continue;
        }
        let cols: Vec<&str> = line.split(',').map(str::trim).collect();
        if cols.len() < 3 {
            continue;
        }
        let Ok(ts) = cols[0].parse::<f64>() else {
            continue;
        };
        let Some((id, extended)) = parse_can_id(cols[1], true) else {
            continue;
        };
        let data = if cols.len() >= 4 && cols[3].contains(' ') {
            parse_hex_byte_tokens(cols[3].split_whitespace(), 64)
        } else if cols.len() == 4 && cols[3].len() >= 2 && cols[3].len().is_multiple_of(2) {
            cols[3]
                .as_bytes()
                .as_chunks::<2>()
                .0
                .iter()
                .filter_map(|p| {
                    std::str::from_utf8(p)
                        .ok()
                        .and_then(|s| u8::from_str_radix(s, 16).ok())
                })
                .collect()
        } else {
            parse_hex_byte_tokens(cols.iter().skip(3).copied(), 64)
        };
        if data.is_empty() {
            continue;
        }
        let fd = data.len() > 8;
        frames.push(CanFrame {
            timestamp_s: ts,
            channel: 1,
            id,
            extended,
            fd,
            is_tx: false,
            data,
        });
    }
    if frames.is_empty() {
        return Err("No CAN frames parsed from CSV.".into());
    }
    Ok(finalize_can_capture("CSV", frames))
}

pub fn parse_trc(text: &str) -> Result<BusCapture, String> {
    let mut frames = Vec::new();
    for raw_line in text.lines() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with(';') {
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 6 {
            continue;
        }
        // PCAN TRC v1.1: "1) 0.123 Rx 07E0 8 02 27 01 ..." or v2.x: "1 0.123 DT 07E0 Rx 8 ..."
        let Ok(ts) = toks[1].parse::<f64>().map(|ms| ms / 1000.0) else {
            continue;
        };
        let (is_tx, id_tok, dlc_idx) = if matches!(toks[2], "Rx" | "Tx") {
            (toks[2] == "Tx", toks[3], 4usize)
        } else if toks.len() >= 7 && matches!(toks[4], "Rx" | "Tx") {
            (toks[4] == "Tx", toks[3], 5usize)
        } else {
            continue;
        };
        let Some((id, extended)) = parse_can_id(id_tok, true) else {
            continue;
        };
        let dlc = toks[dlc_idx].parse::<usize>().unwrap_or(8).min(64);
        let data = parse_hex_byte_tokens(toks.iter().skip(dlc_idx + 1).copied(), dlc);
        frames.push(CanFrame {
            timestamp_s: ts,
            channel: 1,
            id,
            extended,
            fd: dlc > 8,
            is_tx,
            data,
        });
    }
    if frames.is_empty() {
        return Err("No CAN frames parsed from TRC.".into());
    }
    Ok(finalize_can_capture("TRC", frames))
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

fn parse_blf_objects(slice: &[u8], frames: &mut Vec<CanFrame>) {
    let mut pos = 0usize;
    while pos + 16 <= slice.len() {
        if &slice[pos..pos + 4] != b"LOBJ" {
            pos += 1;
            continue;
        }
        let hdr_sz = usize::from(le16(slice, pos + 4).unwrap_or(16)).max(16);
        let obj_sz = le32(slice, pos + 8).unwrap_or(0) as usize;
        let obj_type = le32(slice, pos + 12).unwrap_or(0);
        if obj_sz < hdr_sz || pos + obj_sz > slice.len() {
            break;
        }
        let body = &slice[pos + hdr_sz..pos + obj_sz];
        match obj_type {
            // OBJ_LOG_CONTAINER (10)
            10 if body.len() >= 16 => {
                let comp_method = le16(body, 0).unwrap_or(0);
                let compressed = &body[16..];
                if comp_method == 0 {
                    parse_blf_objects(compressed, frames);
                } else if comp_method == 2 {
                    let mut dec = flate2::read::ZlibDecoder::new(compressed)
                        .take((MAX_BLF_DECOMPRESSED + 1) as u64);
                    let mut out = Vec::new();
                    if dec.read_to_end(&mut out).is_ok() && out.len() <= MAX_BLF_DECOMPRESSED {
                        parse_blf_objects(&out, frames);
                    }
                }
            }
            // CAN_MESSAGE (1) / CAN_MESSAGE2 (86)
            1 | 86 if body.len() >= 16 => {
                let ts_ns = if hdr_sz >= 32 {
                    le64(slice, pos + 24).unwrap_or(0)
                } else {
                    0
                };
                let ch = le16(body, 0).unwrap_or(1) as u8;
                let flags = body[2];
                let dlc = usize::from(body[3]).min(8);
                let raw_id = le32(body, 4).unwrap_or(0);
                let extended = (raw_id & 0x8000_0000) != 0;
                let id = raw_id & 0x1FFF_FFFF;
                let data = body[8..8 + dlc.min(body.len() - 8)].to_vec();
                frames.push(CanFrame {
                    timestamp_s: (ts_ns as f64) * 1e-9,
                    channel: ch,
                    id,
                    extended,
                    fd: false,
                    is_tx: (flags & 1) != 0,
                    data,
                });
            }
            // CAN_FD_MESSAGE (100)
            100 if body.len() >= 16 => {
                let ts_ns = if hdr_sz >= 32 {
                    le64(slice, pos + 24).unwrap_or(0)
                } else {
                    0
                };
                let ch = le16(body, 0).unwrap_or(1) as u8;
                let flags = body[2];
                let dlc_len = usize::from(body[15]).min(64);
                let raw_id = le32(body, 4).unwrap_or(0);
                let extended = (raw_id & 0x8000_0000) != 0;
                let id = raw_id & 0x1FFF_FFFF;
                let data_start = 16usize;
                let avail = body.len().saturating_sub(data_start);
                let data = body[data_start..data_start + dlc_len.min(avail)].to_vec();
                frames.push(CanFrame {
                    timestamp_s: (ts_ns as f64) * 1e-9,
                    channel: ch,
                    id,
                    extended,
                    fd: true,
                    is_tx: (flags & 1) != 0,
                    data,
                });
            }
            _ => {}
        }
        // BLF objects are 4-byte aligned
        let padded = (obj_sz + 3) & !3;
        pos += padded.max(16);
    }
}

/// Pure-Rust Vector `.blf` (Binary Logging Format) parser supporting zlib `OBJ_LOG_CONTAINER` streams.
pub fn parse_blf(bytes: &[u8]) -> Result<BusCapture, String> {
    if !bytes.starts_with(b"LOGG") || bytes.len() < 16 {
        return Err("Not a Vector BLF file.".into());
    }
    let hdr_sz = (le32(bytes, 4).unwrap_or(144) as usize).min(bytes.len());
    let mut frames = Vec::new();
    parse_blf_objects(&bytes[hdr_sz..], &mut frames);
    if frames.is_empty() {
        return Err("No CAN frames extracted from BLF.".into());
    }
    Ok(finalize_can_capture("BLF", frames))
}

/// Pure-Rust ASAM `.mf4` (MDF4) CAN bus recording parser supporting `##DT` and zlib `##DZ` data blocks.
pub fn parse_mf4(bytes: &[u8]) -> Result<BusCapture, String> {
    if !bytes.starts_with(b"MDF     ") || bytes.len() < 64 {
        return Err("Not an ASAM MDF4 file.".into());
    }
    // Find ##DG -> ##CG -> data block (##DT or ##DZ) or scan ##DG blocks in file.
    let mut frames = Vec::new();
    let mut pos = 64usize;
    let mut record_len = 0usize;
    let mut data_buffers: Vec<Vec<u8>> = Vec::new();

    while pos + 24 <= bytes.len() {
        let tag = &bytes[pos..pos + 4];
        if !tag.starts_with(b"##") {
            pos += 8;
            continue;
        }
        let blk_len = le64(bytes, pos + 8).unwrap_or(24) as usize;
        if blk_len < 24 || pos + blk_len > bytes.len() {
            break;
        }
        let link_cnt = le64(bytes, pos + 16).unwrap_or(0) as usize;
        let data_off = pos + 24 + link_cnt * 8;
        if tag == b"##CG" && data_off + 24 <= pos + blk_len {
            // cg_data_bytes at data_off + 16 (u32)
            let data_bytes = le32(bytes, data_off + 16).unwrap_or(0) as usize;
            if data_bytes >= 12 {
                record_len = data_bytes;
            }
        } else if tag == b"##DT" && data_off < pos + blk_len {
            data_buffers.push(bytes[data_off..pos + blk_len].to_vec());
        } else if tag == b"##DZ" && data_off + 24 <= pos + blk_len {
            // ##DZ header: orig_type[2], zip_type(1 byte at +2), reserved, zip_param(u32), orig_len(u64), data_len(u64)
            let zip_type = bytes[data_off + 2];
            let data_len = le64(bytes, data_off + 16).unwrap_or(0) as usize;
            let comp_start = data_off + 24;
            let comp_end = comp_start.saturating_add(data_len).min(pos + blk_len);
            let comp = &bytes[comp_start..comp_end];
            if zip_type == 0 {
                let mut dec =
                    flate2::read::ZlibDecoder::new(comp).take((MAX_BLF_DECOMPRESSED + 1) as u64);
                let mut out = Vec::new();
                if dec.read_to_end(&mut out).is_ok() {
                    data_buffers.push(out);
                }
            }
        }
        pos += ((blk_len + 7) & !7).max(24);
    }

    // Standard MDF4 CAN_DataFrame record layout (little-endian):
    // [0..8] timestamp (f64 seconds), [8..12] CAN ID (u32), [12] bus_ch (u8), [13] dlc/len (u8), [14..] payload
    let stride = if record_len >= 14 { record_len } else { 22 };
    for buf in &data_buffers {
        for rec in buf.chunks_exact(stride) {
            let ts = f64::from_le_bytes(rec[0..8].try_into().unwrap());
            let raw_id = u32::from_le_bytes(rec[8..12].try_into().unwrap());
            let ch = rec[12];
            let len = usize::from(rec[13]).min(rec.len() - 14).min(64);
            let extended = (raw_id & 0x8000_0000) != 0;
            let id = raw_id & 0x1FFF_FFFF;
            frames.push(CanFrame {
                timestamp_s: ts,
                channel: ch,
                id,
                extended,
                fd: len > 8,
                is_tx: false,
                data: rec[14..14 + len].to_vec(),
            });
        }
    }
    if frames.is_empty() {
        return Err("No CAN records extracted from MDF4.".into());
    }
    Ok(finalize_can_capture("MF4", frames))
}

/// Pure-Rust PCAP / PCAPNG parser decoding Automotive Ethernet DoIP (ISO 13400) & SOME/IP packets.
pub fn parse_pcap_or_pcapng(bytes: &[u8]) -> Result<BusCapture, String> {
    let mut cap = BusCapture {
        format: "PCAP".into(),
        ..Default::default()
    };
    let mut raw_packets: Vec<(f64, &[u8])> = Vec::new();
    let magic_le = le32(bytes, 0).unwrap_or(0);
    let magic_be = u32::from_be_bytes(
        bytes
            .get(0..4)
            .unwrap_or(&[0; 4])
            .try_into()
            .unwrap_or([0; 4]),
    );

    if magic_le == 0x0A0D_0D0A {
        cap.format = "PCAPNG".into();
        let mut pos = 0usize;
        while pos + 12 <= bytes.len() {
            let btype = le32(bytes, pos).unwrap_or(0);
            let blen = (le32(bytes, pos + 4).unwrap_or(0) as usize).max(12);
            if pos + blen > bytes.len() {
                break;
            }
            // Enhanced Packet Block (0x00000006)
            if btype == 6 && blen >= 32 {
                let ts_hi = u64::from(le32(bytes, pos + 12).unwrap_or(0));
                let ts_lo = u64::from(le32(bytes, pos + 16).unwrap_or(0));
                let cap_len = le32(bytes, pos + 20).unwrap_or(0) as usize;
                let pkt_start = pos + 28;
                let pkt_end = pkt_start.saturating_add(cap_len).min(pos + blen - 4);
                let ts = ((ts_hi << 32) | ts_lo) as f64 * 1e-6;
                raw_packets.push((ts, &bytes[pkt_start..pkt_end]));
            }
            pos += (blen + 3) & !3;
        }
    } else if matches!(magic_le, 0xA1B2_C3D4 | 0xA1B2_3C4D)
        || matches!(magic_be, 0xA1B2_C3D4 | 0xA1B2_3C4D)
    {
        let big = matches!(magic_be, 0xA1B2_C3D4 | 0xA1B2_3C4D);
        let ns = magic_le == 0xA1B2_3C4D || magic_be == 0xA1B2_3C4D;
        let r32 = |off: usize| -> u32 {
            let arr: [u8; 4] = bytes
                .get(off..off + 4)
                .unwrap_or(&[0; 4])
                .try_into()
                .unwrap_or([0; 4]);
            if big {
                u32::from_be_bytes(arr)
            } else {
                u32::from_le_bytes(arr)
            }
        };
        let mut pos = 24usize;
        while pos + 16 <= bytes.len() {
            let sec = r32(pos) as f64;
            let frac = r32(pos + 4) as f64 * if ns { 1e-9 } else { 1e-6 };
            let cap_len = r32(pos + 8) as usize;
            let start = pos + 16;
            let end = start.saturating_add(cap_len).min(bytes.len());
            raw_packets.push((sec + frac, &bytes[start..end]));
            pos = end;
        }
    } else {
        return Err("Not a valid PCAP or PCAPNG capture.".into());
    }

    let mut uds_msgs: Vec<(f64, u32, u32, Vec<u8>)> = Vec::new();
    let mut xcp = EthernetXcp::default();
    for (ts, pkt) in raw_packets {
        if pkt.len() < 14 {
            continue;
        }
        let mut ethertype = u16::from_be_bytes([pkt[12], pkt[13]]);
        let mut l3_off = 14usize;
        if ethertype == 0x8100 && pkt.len() >= 18 {
            ethertype = u16::from_be_bytes([pkt[16], pkt[17]]);
            l3_off = 18;
        }
        if ethertype != 0x0800 || pkt.len() < l3_off + 20 {
            continue;
        }
        let ip = &pkt[l3_off..];
        xcp.ingest(ts, ip, &mut cap);
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        if ihl < 20 || ip.len() < ihl {
            continue;
        }
        let proto = ip[9];
        let l4 = &ip[ihl..];
        let (src_port, dst_port, app_off) = match proto {
            6 if l4.len() >= 20 => {
                let data_off = usize::from(l4[12] >> 4) * 4;
                if data_off < 20 || l4.len() < data_off {
                    continue;
                }
                (
                    u16::from_be_bytes([l4[0], l4[1]]),
                    u16::from_be_bytes([l4[2], l4[3]]),
                    data_off,
                )
            }
            17 if l4.len() >= 8 => (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
                8usize,
            ),
            _ => continue,
        };
        let app = &l4[app_off..];
        if (src_port == 13400 || dst_port == 13400) && app.len() >= 8 {
            // DoIP (ISO 13400)
            let proto_ver = app[0];
            let inv_ver = app[1];
            if proto_ver ^ inv_ver == 0xFF {
                let payload_type = u16::from_be_bytes([app[2], app[3]]);
                let plen = u32::from_be_bytes([app[4], app[5], app[6], app[7]]) as usize;
                let body = &app[8..8 + plen.min(app.len() - 8)];
                let (source_addr, target_addr, uds_payload) =
                    if payload_type == 0x8001 && body.len() >= 4 {
                        let sa = u16::from_be_bytes([body[0], body[1]]);
                        let ta = u16::from_be_bytes([body[2], body[3]]);
                        let uds = body[4..].to_vec();
                        uds_msgs.push((ts, u32::from(sa), u32::from(ta), uds.clone()));
                        (Some(sa), Some(ta), uds)
                    } else {
                        (None, None, Vec::new())
                    };
                cap.doip_packets.push(DoIpPacket {
                    timestamp_s: ts,
                    proto_ver,
                    payload_type,
                    source_addr,
                    target_addr,
                    uds_payload,
                });
            }
        } else if app.len() >= 16 {
            // SOME/IP header check: length field matches remaining packet bytes
            let someip_len = u32::from_be_bytes([app[4], app[5], app[6], app[7]]) as usize;
            if someip_len >= 8 && 8 + someip_len <= app.len() {
                let service_id = u16::from_be_bytes([app[0], app[1]]);
                let method_id = u16::from_be_bytes([app[2], app[3]]);
                let client_id = u16::from_be_bytes([app[8], app[9]]);
                let session_id = u16::from_be_bytes([app[10], app[11]]);
                let proto_ver = app[12];
                let iface_ver = app[13];
                let msg_type = app[14];
                let return_code = app[15];
                let payload = app[16..8 + someip_len].to_vec();
                cap.someip_packets.push(SomeIpPacket {
                    timestamp_s: ts,
                    service_id,
                    method_id,
                    client_id,
                    session_id,
                    proto_ver,
                    iface_ver,
                    msg_type,
                    return_code,
                    payload,
                });
            }
        }
    }
    cap.uds_transactions = pair_uds_messages(&uds_msgs);
    if cap.doip_packets.is_empty() && cap.someip_packets.is_empty() && cap.xcp_events.is_empty() {
        return Err("No DoIP, SOME/IP, or XCP packets decoded from Ethernet capture.".into());
    }
    Ok(cap)
}

fn finalize_can_capture(format: &str, frames: Vec<CanFrame>) -> BusCapture {
    let isotp = reassemble_isotp(&frames);
    let uds_transactions = pair_uds_messages(&isotp);
    let mut capture = BusCapture {
        format: format.into(),
        frames,
        uds_transactions,
        ..Default::default()
    };
    decode_can(&mut capture, CalibrationCaptureOptions::default());
    capture
}

/// ISO 15765-2 (ISO-TP) reassembler producing `(timestamp_s, src_id, dst_id_hint, pdu)`.
fn reassemble_isotp(frames: &[CanFrame]) -> Vec<(f64, u32, u32, Vec<u8>)> {
    struct Pending {
        ts: f64,
        expected_len: usize,
        next_sn: u8,
        buf: Vec<u8>,
    }
    let mut in_flight: BTreeMap<(u8, u32), Pending> = BTreeMap::new();
    let mut out = Vec::new();

    for f in frames {
        // Heuristic filter: ISO-TP diagnostic CAN IDs or valid PCI frames
        if f.data.is_empty() {
            continue;
        }
        let pci_type = f.data[0] >> 4;
        let key = (f.channel, f.id);
        match pci_type {
            // Single Frame (SF)
            0 => {
                let len = usize::from(f.data[0] & 0x0F);
                let (start, actual_len) = if len == 0 && f.data.len() >= 2 {
                    (2usize, usize::from(f.data[1]))
                } else {
                    (1usize, len)
                };
                if actual_len > 0
                    && start + actual_len <= f.data.len()
                    && looks_like_uds_pdu(&f.data[start..start + actual_len])
                {
                    out.push((
                        f.timestamp_s,
                        f.id,
                        0,
                        f.data[start..start + actual_len].to_vec(),
                    ));
                }
            }
            // First Frame (FF)
            1 if f.data.len() >= 3 => {
                let mut total = ((usize::from(f.data[0] & 0x0F)) << 8) | usize::from(f.data[1]);
                let start = if total == 0 && f.data.len() >= 6 {
                    total = u32::from_be_bytes(f.data[2..6].try_into().unwrap()) as usize;
                    6usize
                } else {
                    2usize
                };
                if (2..=4096).contains(&total) && start < f.data.len() {
                    in_flight.insert(
                        key,
                        Pending {
                            ts: f.timestamp_s,
                            expected_len: total,
                            next_sn: 1,
                            buf: f.data[start..].to_vec(),
                        },
                    );
                }
            }
            // Consecutive Frame (CF)
            2 => {
                let sn = f.data[0] & 0x0F;
                if let Some(p) = in_flight.get_mut(&key)
                    && sn == p.next_sn
                {
                    let rem = p.expected_len.saturating_sub(p.buf.len());
                    let take = rem.min(f.data.len() - 1);
                    p.buf.extend_from_slice(&f.data[1..1 + take]);
                    p.next_sn = (p.next_sn + 1) & 0x0F;
                    if p.buf.len() >= p.expected_len {
                        let done = in_flight.remove(&key).unwrap();
                        if looks_like_uds_pdu(&done.buf) {
                            out.push((done.ts, f.id, 0, done.buf));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    out
}

fn looks_like_uds_pdu(pdu: &[u8]) -> bool {
    if pdu.is_empty() {
        return false;
    }
    let sid = pdu[0];
    if sid == 0x7F {
        return pdu.len() >= 3;
    }
    let base = if (0x50..=0x7E).contains(&sid) {
        sid - 0x40
    } else {
        sid
    };
    matches!(
        base,
        0x10 | 0x11
            | 0x14
            | 0x19
            | 0x22
            | 0x23
            | 0x27
            | 0x28
            | 0x29
            | 0x2E
            | 0x31
            | 0x34
            | 0x36
            | 0x37
            | 0x3E
    )
}

fn uds_service_name(sid: u8) -> &'static str {
    match sid {
        0x10 => "DiagnosticSessionControl",
        0x11 => "ECUReset",
        0x14 => "ClearDiagnosticInformation",
        0x19 => "ReadDTCInformation",
        0x22 => "ReadDataByIdentifier",
        0x23 => "ReadMemoryByAddress",
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x29 => "Authentication",
        0x2E => "WriteDataByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x3E => "TesterPresent",
        _ => "UDS_Service",
    }
}

fn uds_nrc_name(nrc: u8) -> &'static str {
    match nrc {
        0x10 => "generalReject",
        0x11 => "serviceNotSupported",
        0x12 => "subFunctionNotSupported",
        0x13 => "incorrectMessageLengthOrInvalidFormat",
        0x22 => "conditionsNotCorrect",
        0x24 => "requestSequenceError",
        0x31 => "requestOutOfRange",
        0x33 => "securityAccessDenied",
        0x35 => "invalidKey",
        0x36 => "exceededNumberOfAttempts",
        0x37 => "requiredTimeDelayNotExpired",
        0x78 => "requestCorrectlyReceivedResponsePending",
        _ => "negativeResponse",
    }
}

fn bytes_to_hex(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        s.push_str(&format!("{b:02x}"));
    }
    s
}

fn pair_uds_messages(msgs: &[(f64, u32, u32, Vec<u8>)]) -> Vec<UdsTransaction> {
    let mut out: Vec<UdsTransaction> = Vec::new();
    for (ts, src_id, _dst_id, pdu) in msgs {
        if pdu.is_empty() {
            continue;
        }
        let first = pdu[0];
        if first == 0x7F && pdu.len() >= 3 {
            let req_sid = pdu[1];
            let nrc = pdu[2];
            if let Some(prev) = out
                .iter_mut()
                .rev()
                .find(|tx| tx.sid == req_sid && tx.response_payload.is_none())
            {
                prev.resp_id = Some(*src_id);
                prev.nrc = Some(nrc);
                prev.nrc_name = Some(uds_nrc_name(nrc).into());
                prev.positive = false;
                prev.response_payload = Some(pdu.clone());
            }
            continue;
        }
        if (0x50..=0x7E).contains(&first) {
            let req_sid = first - 0x40;
            if let Some(prev) = out
                .iter_mut()
                .rev()
                .find(|tx| tx.sid == req_sid && tx.response_payload.is_none())
            {
                prev.resp_id = Some(*src_id);
                prev.positive = true;
                prev.response_payload = Some(pdu.clone());
                if req_sid == 0x27 && pdu.len() >= 3 && (pdu[1] % 2 == 1) {
                    prev.seed_hex = Some(bytes_to_hex(&pdu[2..]));
                }
                continue;
            }
        }
        // Request PDU
        let sid = first;
        let subfunction = match sid {
            0x10 | 0x11 | 0x19 | 0x27 | 0x29 | 0x31 | 0x3E => pdu.get(1).copied(),
            _ => None,
        };
        let did = if matches!(sid, 0x22 | 0x2E) && pdu.len() >= 3 {
            Some(u16::from_be_bytes([pdu[1], pdu[2]]))
        } else {
            None
        };
        let rid = if sid == 0x31 && pdu.len() >= 4 {
            Some(u16::from_be_bytes([pdu[2], pdu[3]]))
        } else {
            None
        };
        let security_level = if sid == 0x27 { subfunction } else { None };
        let key_hex = if sid == 0x27 && subfunction.is_some_and(|sf| sf % 2 == 0) && pdu.len() >= 3
        {
            Some(bytes_to_hex(&pdu[2..]))
        } else {
            None
        };
        out.push(UdsTransaction {
            timestamp_s: *ts,
            req_id: *src_id,
            resp_id: None,
            sid,
            service_name: uds_service_name(sid).into(),
            subfunction,
            did,
            rid,
            security_level,
            seed_hex: None,
            key_hex,
            nrc: None,
            nrc_name: None,
            positive: false,
            request_payload: pdu.clone(),
            response_payload: None,
        });
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn asc_and_isotp_reassemble_uds_27_and_did() {
        let asc = r#"
date Mon Nov 30 22:00:00 2026
base hex timestamps absolute
0.100000 1 7E0 Rx d 8 02 27 01 00 00 00 00 00
0.105000 1 7E8 Rx d 8 06 67 01 AA BB CC DD 00
0.110000 1 7E0 Rx d 8 06 27 02 11 22 33 44 00
0.115000 1 7E8 Rx d 8 02 67 02 00 00 00 00 00
0.200000 1 7E0 Rx d 8 03 22 F1 90 00 00 00 00
0.205000 1 7E8 Rx d 8 10 14 62 F1 90 57 42 41
0.206000 1 7E8 Rx d 8 21 31 32 33 34 35 36 37
0.207000 1 7E8 Rx d 8 22 38 39 30 41 42 43 44
"#;
        let cap = parse_asc(asc).expect("parse asc");
        assert_eq!(cap.frames.len(), 8);
        assert_eq!(cap.uds_transactions.len(), 3);
        assert_eq!(cap.uds_transactions[0].sid, 0x27);
        assert_eq!(
            cap.uds_transactions[0].seed_hex.as_deref(),
            Some("aabbccdd")
        );
        assert_eq!(cap.uds_transactions[1].key_hex.as_deref(), Some("11223344"));
        assert_eq!(cap.uds_transactions[2].did, Some(0xF190));
        assert!(cap.uds_transactions[2].positive);
        assert_eq!(
            cap.uds_transactions[2]
                .response_payload
                .as_ref()
                .map(|v| v.len()),
            Some(20)
        );
    }
}
