#![forbid(unsafe_code)]

use super::{
    ArxmlSecOcPdu, BusCapture, CalibrationCaptureOptions, CanFrame, CanXlFrame, DoIpPacket,
    DoIpPacketMeta, E2eAuditReport, FibexDatabase, FlexRayChannel, FlexRayFrame,
    FlexRayScheduleReport, FlexRayScheduleTracker, FlexRaySegment, LinChecksumModel, LinFrame,
    Mdf4Report, SecOcAuditReport, SecOcStreamSpec, SecOcStreamVerifier, SocketCanDecoded,
    SomeIpEndpointMeta, SomeIpPacket, SomeIpSdEntry, SomeIpSdReport, SslKeyLog,
    StreamingE2eAuditor, TlsSessionSummary, UdsTransaction, analyze_flexray_frames,
    analyze_someip_sd,
    calibration_capture::{EthernetXcp, decode_can},
    decode_flexray_frame_signals,
    eth_automotive::{EthernetFrame, EthernetTimestamp, EthernetTiming},
    flexray::{flexray_header_crc, parse_asc_flexray_line, parse_flexray_linktype_210},
    lin::{asc_frame, blf_frame, decode_lin_diagnostics, tecmp_lin_frames},
    mdf4::{BusKind, Mdf4File, is_mdf, legacy_can_frames},
    parse_socketcan_packet, parse_someip_sd_message,
    secoc::try_match_candidate_keys,
    tls_decrypt::{TlsStreamCollector, dissect_decrypted_stream_chunks},
    unwrap_canxl_ethernet,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::{BufReader, Read},
    net::{Ipv4Addr, Ipv6Addr},
    path::Path,
};

#[derive(Clone, Debug, Default)]
pub struct BusSecurityOptions {
    pub calibration: CalibrationCaptureOptions,
    pub keylog: Option<SslKeyLog>,
    pub fibex: Option<FibexDatabase>,
    pub secoc_specs: Vec<SecOcStreamSpec>,
    pub candidate_secoc_keys: Vec<([u8; 16], String)>,
    pub arxml_secoc_pdus: Vec<ArxmlSecOcPdu>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FibexSignalAggregate {
    pub slot_id: u16,
    pub frame_name: String,
    pub pdu_name: String,
    pub signal_name: String,
    pub unit: String,
    pub sample_count: usize,
    pub min_physical: f64,
    pub max_physical: f64,
    pub last_physical: f64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub last_text: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct StreamingBusAuditReport {
    pub format: String,
    pub file_size_bytes: u64,
    pub total_frames: usize,
    pub can_frames_count: usize,
    pub canfd_frames_count: usize,
    pub canxl_frames_count: usize,
    pub flexray_frames_count: usize,
    pub lin_frames_count: usize,
    pub ethernet_frames_count: usize,
    pub uds_transactions_count: usize,
    pub doip_packets_count: usize,
    pub someip_packets_count: usize,
    pub someip_sd_entries_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mdf4: Option<Mdf4Report>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flexray_schedule: Option<FlexRayScheduleReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub fibex_signals: Vec<FibexSignalAggregate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub someip_sd_report: Option<SomeIpSdReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_sessions: Vec<TlsSessionSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub secoc_audit: Option<SecOcAuditReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub e2e_audit: Option<E2eAuditReport>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_flexray: Vec<FlexRayFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_canxl: Vec<CanXlFrame>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_uds: Vec<UdsTransaction>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_doip: Vec<DoIpPacket>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub sample_someip: Vec<SomeIpPacket>,
}

const MAX_BLF_DECOMPRESSED: usize = 64 * 1024 * 1024;

pub fn parse_capture_p6(
    bytes: &[u8],
    hint_name: Option<&str>,
    opts: &BusSecurityOptions,
) -> Result<BusCapture, String> {
    opts.calibration.validate()?;
    let mut capture = if bytes.starts_with(b"LOGG") {
        parse_blf_with_opts(bytes, opts)?
    } else if is_mdf(bytes) {
        parse_mf4_with_opts(bytes, opts)?
    } else if bytes.len() >= 12 {
        let m_le = u32::from_le_bytes(bytes[0..4].try_into().unwrap());
        let m_be = u32::from_be_bytes(bytes[0..4].try_into().unwrap());
        if matches!(m_le, 0xA1B2_C3D4 | 0xA1B2_3C4D | 0x0A0D_0D0A)
            || matches!(m_be, 0xA1B2_C3D4 | 0xA1B2_3C4D)
        {
            parse_pcap_or_pcapng_with_opts(bytes, opts)?
        } else {
            parse_capture(bytes, hint_name)?
        }
    } else {
        parse_capture(bytes, hint_name)?
    };
    if opts.calibration != CalibrationCaptureOptions::default() && !capture.frames.is_empty() {
        decode_can(&mut capture, opts.calibration);
    }
    post_process_p6_capture(&mut capture, opts);
    Ok(capture)
}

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
    if is_mdf(bytes) {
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
    if let Ok(cap) = parse_asc(text) {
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
    let mut lin_frames = Vec::new();
    let mut flexray_frames = Vec::new();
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
        if let Some(fr) = parse_asc_flexray_line(line) {
            flexray_frames.push(fr);
            continue;
        }
        let toks: Vec<&str> = line.split_whitespace().collect();
        if toks.len() < 6 {
            continue;
        }
        let Ok(ts) = toks[0].parse::<f64>() else {
            continue;
        };
        if let Some(frame) = asc_frame(ts, &toks[1..], is_hex_mode) {
            lin_frames.push(frame);
            continue;
        }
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
                    message_name: None,
                    decoded_signals: Vec::new(),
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
                        message_name: None,
                        decoded_signals: Vec::new(),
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
                message_name: None,
                decoded_signals: Vec::new(),
            });
        }
    }
    if frames.is_empty() && lin_frames.is_empty() && flexray_frames.is_empty() {
        return Err("No CAN, LIN, or FlexRay frames parsed from ASC.".into());
    }
    let mut cap = finalize_bus_capture("ASC", frames, lin_frames);
    if !flexray_frames.is_empty() {
        cap.flexray_schedule = Some(analyze_flexray_frames(&flexray_frames, None));
        cap.flexray_frames = flexray_frames;
    }
    Ok(cap)
}

pub fn parse_candump_log(text: &str) -> Result<BusCapture, String> {
    let mut frames = Vec::new();
    let mut untimestamped = 0;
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
        if let Some(frame) = candump_console_frame(&toks) {
            frames.push(frame);
            untimestamped += 1;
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
            message_name: None,
            decoded_signals: Vec::new(),
        });
    }
    if frames.is_empty() {
        return Err("No CAN frames parsed from candump log.".into());
    }
    let mut capture = finalize_can_capture("LOG", frames);
    capture.untimestamped_frames = (untimestamped > 0).then_some(untimestamped);
    Ok(capture)
}

fn candump_console_frame(tokens: &[&str]) -> Option<CanFrame> {
    let [interface, id_text, bracket, payload @ ..] = tokens else {
        return None;
    };
    let channel = interface
        .trim_start_matches(|ch: char| ch.is_ascii_alphabetic() || ch == '_')
        .parse::<u8>()
        .ok()?;
    let length = bracket
        .strip_prefix('[')?
        .strip_suffix(']')?
        .parse::<usize>()
        .ok()?;
    if length > 64 || length != payload.len() {
        return None;
    }
    let (id, extended) = parse_can_id(id_text, true)?;
    let data = payload
        .iter()
        .map(|byte| {
            if byte.len() == 2 {
                u8::from_str_radix(byte, 16).ok()
            } else {
                None
            }
        })
        .collect::<Option<Vec<_>>>()?;
    Some(CanFrame {
        timestamp_s: 0.0,
        channel,
        id,
        extended: extended || id_text.len() > 3,
        fd: length > 8,
        is_tx: false,
        data,
        message_name: None,
        decoded_signals: Vec::new(),
    })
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
            message_name: None,
            decoded_signals: Vec::new(),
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
            message_name: None,
            decoded_signals: Vec::new(),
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

// Compressed containers hold fragments of one object stream. The caller retains the
// incomplete suffix, including a partial magic value, until the next fragment arrives.
fn visit_blf_objects(
    mut bytes: &[u8],
    mut visit: impl FnMut(u32, &[u8], &[u8]) -> Result<(), String>,
) -> Result<&[u8], String> {
    while let Some(start) = bytes.windows(4).position(|window| window == b"LOBJ") {
        bytes = &bytes[start..];
        if bytes.len() < 16 {
            return Ok(bytes);
        }
        let header = usize::from(le16(bytes, 4).unwrap());
        let length = le32(bytes, 8).unwrap() as usize;
        if header < 16 || length < header {
            return Err("Invalid BLF object length.".into());
        }
        if bytes.len() < length {
            return Ok(bytes);
        }
        let kind = le32(bytes, 12).unwrap();
        visit(kind, &bytes[..header], &bytes[header..length])?;
        // Writers use differing alignment between compressed containers.
        bytes = &bytes[length..];
    }
    let marker = b"LOBJ";
    let prefix = (1..4)
        .rev()
        .find(|&length| bytes.ends_with(&marker[..length]))
        .unwrap_or(0);
    Ok(&bytes[bytes.len() - prefix..])
}

enum BlfItem {
    Can(CanFrame),
    CanXl(CanXlFrame),
    FlexRay(FlexRayFrame),
    Lin(LinFrame),
}

fn decode_blf_bus_object(
    kind: u32,
    header: &[u8],
    body: &[u8],
    static_slot_limit: Option<u16>,
    mut emit: impl FnMut(BlfItem) -> Result<(), String>,
) -> Result<(), String> {
    let timestamp = le64(header, 24).unwrap_or(0);
    let unit = if le32(header, 16).unwrap_or(0) & 1 != 0 {
        1e-5
    } else {
        1e-9
    };
    let timestamp_s = timestamp as f64 * unit;
    match kind {
        11 | 12 | 57 => {
            let version = le16(header, 22).unwrap_or(0);
            if let Some(lf) = blf_frame(kind, version, timestamp_s, body) {
                emit(BlfItem::Lin(lf))?;
            }
        }
        // CAN_MESSAGE (1) and CAN_MESSAGE2 (86)
        1 | 86 if body.len() >= 16 => {
            let channel = le16(body, 0).unwrap_or(1) as u8;
            let len = usize::from(body[3].min(8));
            let raw_id = le32(body, 4).unwrap();
            emit(BlfItem::Can(CanFrame {
                timestamp_s,
                channel,
                id: raw_id & 0x1fff_ffff,
                extended: raw_id & 0x8000_0000 != 0,
                fd: false,
                is_tx: body[2] & 1 != 0,
                data: body[8..8 + len].to_vec(),
                message_name: None,
                decoded_signals: Vec::new(),
            }))?;
        }
        // CAN_FD_MESSAGE (100)
        100 if body.len() >= 16 => {
            let channel = le16(body, 0).unwrap_or(1) as u8;
            let raw_id = le32(body, 4).unwrap();
            let len = usize::from(body[15].min(64)).min(body.len() - 16);
            emit(BlfItem::Can(CanFrame {
                timestamp_s,
                channel,
                id: raw_id & 0x1fff_ffff,
                extended: raw_id & 0x8000_0000 != 0,
                fd: true,
                is_tx: body[2] & 1 != 0,
                data: body[16..16 + len].to_vec(),
                message_name: None,
                decoded_signals: Vec::new(),
            }))?;
        }
        // CAN_FD_MESSAGE_64 (101)
        101 if body.len() >= 32 => {
            let channel = body[0];
            let is_tx = body[1] & 1 != 0;
            let len = usize::from(body[3].min(64));
            let raw_id = le32(body, 4).unwrap_or(0);
            let data_off = if body.len() >= 40 + len { 40 } else { 32 };
            if body.len() >= data_off + len {
                emit(BlfItem::Can(CanFrame {
                    timestamp_s,
                    channel,
                    id: raw_id & 0x1fff_ffff,
                    extended: raw_id & 0x8000_0000 != 0,
                    fd: true,
                    is_tx,
                    data: body[data_off..data_off + len].to_vec(),
                    message_name: None,
                    decoded_signals: Vec::new(),
                }))?;
            }
        }
        // CAN_XL_MESSAGE (135)
        135 if body.len() >= 16 => {
            let channel = le16(body, 0).unwrap_or(1) as u8;
            let flags = body[2];
            let sdt = body[3];
            let prio_vcid = le32(body, 4).unwrap_or(0);
            let af = le32(body, 8).unwrap_or(0);
            let dlc = le16(body, 12).unwrap_or(0).min(2048);
            let sbs = body[14];
            let len = usize::from(dlc).min(body.len() - 16);
            emit(BlfItem::CanXl(CanXlFrame {
                timestamp_s,
                channel,
                priority_id: (prio_vcid & 0x7FF) as u16,
                sdt,
                sec: (flags & 0x01) != 0,
                rrs: (flags & 0x02) != 0,
                vcid: ((prio_vcid >> 16) & 0xFF) as u8,
                af,
                dlc,
                sbs: (sbs != 0).then_some(sbs),
                crc_ok: None,
                is_tx: (flags & 0x04) != 0,
                data: body[16..16 + len].to_vec(),
            }))?;
        }
        // FLEXRAY_DATA (29) / FLEXRAY_RCVMESSAGE (47)
        29 | 47 if body.len() >= 12 => {
            let ch_raw = le16(body, 0).unwrap_or(1);
            let channel = match ch_raw {
                2 => FlexRayChannel::B,
                3 => FlexRayChannel::Ab,
                _ => FlexRayChannel::A,
            };
            let len = usize::from(body[3].min(254)).min(body.len() - 12);
            let slot_id = le16(body, 4).unwrap_or(0);
            let header_crc = le16(body, 6).unwrap_or(0) & 0x7FF;
            let cycle = body[8] & 0x3F;
            let flags = body[9];
            let payload_preamble = (flags & 0x01) != 0;
            let null_frame = (flags & 0x02) != 0;
            let sync_frame = (flags & 0x04) != 0;
            let startup_frame = (flags & 0x08) != 0;
            let words = (len.div_ceil(2)) as u8;
            let expected = flexray_header_crc(sync_frame, startup_frame, slot_id, words);
            let segment = match static_slot_limit {
                Some(lim) if slot_id > lim => FlexRaySegment::Dynamic,
                _ => FlexRaySegment::Static,
            };
            if slot_id > 0 {
                emit(BlfItem::FlexRay(FlexRayFrame {
                    timestamp_s,
                    slot_id,
                    cycle,
                    channel,
                    segment,
                    payload_preamble,
                    null_frame,
                    sync_frame,
                    startup_frame,
                    payload_length: len as u8,
                    header_crc,
                    header_crc_valid: header_crc == expected,
                    frame_crc: None,
                    frame_crc_valid: None,
                    payload: body[12..12 + len].to_vec(),
                }))?;
            }
        }
        // FLEXRAY_V6_MESSAGE (41)
        41 if body.len() >= 12 => {
            let ch_raw = le16(body, 0).unwrap_or(1);
            let channel = match ch_raw {
                2 => FlexRayChannel::B,
                3 => FlexRayChannel::Ab,
                _ => FlexRayChannel::A,
            };
            let slot_id = le16(body, 2).unwrap_or(0);
            let cycle = body[4] & 0x3F;
            let len = usize::from(body[5].min(254)).min(body.len() - 12);
            let header_crc = le16(body, 6).unwrap_or(0) & 0x7FF;
            let flags = body[8];
            let sync_frame = (flags & 0x04) != 0;
            let startup_frame = (flags & 0x08) != 0;
            let expected =
                flexray_header_crc(sync_frame, startup_frame, slot_id, len.div_ceil(2) as u8);
            let segment = match static_slot_limit {
                Some(lim) if slot_id > lim => FlexRaySegment::Dynamic,
                _ => FlexRaySegment::Static,
            };
            if slot_id > 0 {
                emit(BlfItem::FlexRay(FlexRayFrame {
                    timestamp_s,
                    slot_id,
                    cycle,
                    channel,
                    segment,
                    payload_preamble: (flags & 0x01) != 0,
                    null_frame: (flags & 0x02) != 0,
                    sync_frame,
                    startup_frame,
                    payload_length: len as u8,
                    header_crc,
                    header_crc_valid: header_crc == expected,
                    frame_crc: None,
                    frame_crc_valid: None,
                    payload: body[12..12 + len].to_vec(),
                }))?;
            }
        }
        // FLEXRAY_VFR_RECEIVE_MSG_EX (66)
        66 if body.len() >= 44 => {
            let ch_raw = le16(body, 0).unwrap_or(1);
            let channel = match ch_raw {
                2 => FlexRayChannel::B,
                3 => FlexRayChannel::Ab,
                _ => FlexRayChannel::A,
            };
            let slot_id = le16(body, 16).unwrap_or(0);
            let header_crc = le16(body, 18).unwrap_or(0) & 0x7FF;
            let byte_count = usize::from(le16(body, 22).unwrap_or(0).min(254));
            let cycle = body[26] & 0x3F;
            let fflags = le32(body, 36).unwrap_or(0);
            let null_frame = (fflags & 0x01) != 0;
            let sync_frame = (fflags & 0x02) != 0;
            let startup_frame = (fflags & 0x04) != 0;
            let payload_preamble = (fflags & 0x08) != 0;
            let data_off = if body.len() >= 48 + byte_count {
                48
            } else {
                44
            };
            let len = byte_count.min(body.len().saturating_sub(data_off));
            let expected =
                flexray_header_crc(sync_frame, startup_frame, slot_id, len.div_ceil(2) as u8);
            let segment = match static_slot_limit {
                Some(lim) if slot_id > lim => FlexRaySegment::Dynamic,
                _ => FlexRaySegment::Static,
            };
            if slot_id > 0 {
                emit(BlfItem::FlexRay(FlexRayFrame {
                    timestamp_s,
                    slot_id,
                    cycle,
                    channel,
                    segment,
                    payload_preamble,
                    null_frame,
                    sync_frame,
                    startup_frame,
                    payload_length: len as u8,
                    header_crc,
                    header_crc_valid: header_crc == expected,
                    frame_crc: None,
                    frame_crc_valid: None,
                    payload: body[data_off..data_off + len].to_vec(),
                }))?;
            }
        }
        _ => {}
    }
    Ok(())
}

/// Pure-Rust Vector BLF parser supporting objects split across log containers.
pub fn parse_blf(bytes: &[u8]) -> Result<BusCapture, String> {
    parse_blf_with_opts(bytes, &BusSecurityOptions::default())
}

fn parse_blf_with_opts(bytes: &[u8], opts: &BusSecurityOptions) -> Result<BusCapture, String> {
    if !bytes.starts_with(b"LOGG") || bytes.len() < 16 {
        return Err("Not a Vector BLF file.".into());
    }
    let hdr_sz = le32(bytes, 4).unwrap() as usize;
    let body = bytes
        .get(hdr_sz..)
        .filter(|_| hdr_sz >= 16)
        .ok_or("Invalid BLF file header length.")?;
    let static_limit = opts
        .fibex
        .as_ref()
        .and_then(|f| f.clusters.first().and_then(|c| c.static_slots));
    let mut frames = Vec::new();
    let mut lin_frames = Vec::new();
    let mut flexray_frames = Vec::new();
    let mut canxl_frames = Vec::new();
    let mut stream = Vec::new();
    let mut decoder = EthernetDecoder::default();
    let mut eth_cap = BusCapture::default();
    let mut push_item = |item: BlfItem| -> Result<(), String> {
        match item {
            BlfItem::Can(c) => frames.push(c),
            BlfItem::Lin(l) => lin_frames.push(l),
            BlfItem::FlexRay(fr) => flexray_frames.push(fr),
            BlfItem::CanXl(xl) => {
                if let Some(eth_bytes) = unwrap_canxl_ethernet(&xl)
                    && let Some(ts) = EthernetTimestamp::from_seconds(xl.timestamp_s)
                {
                    decoder.ingest_with_source(
                        ts,
                        u64::from(xl.channel),
                        &eth_bytes,
                        "canxl",
                        &mut eth_cap,
                    )?;
                }
                canxl_frames.push(xl);
            }
        }
        Ok(())
    };
    let remaining = visit_blf_objects(body, |kind, header, body| {
        if kind != 10 {
            if !stream.is_empty() {
                return Err("BLF object interrupted the log container stream.".into());
            }
            return decode_blf_bus_object(kind, header, body, static_limit, &mut push_item);
        }
        let stored = body.get(16..).ok_or("Truncated BLF log container.")?;
        let method = le16(body, 0).unwrap();
        let mut declared = le32(body, 8).unwrap() as usize;
        if declared == 0 {
            // Older capture generators placed the length in the reserved word.
            declared = le32(body, 4).unwrap() as usize;
        }
        let limit = if declared == 0 {
            MAX_BLF_DECOMPRESSED
        } else {
            declared
        };
        if limit > MAX_BLF_DECOMPRESSED || stream.len() > MAX_BLF_DECOMPRESSED {
            return Err("BLF log container or partial object exceeds the size limit.".into());
        }
        let previous = stream.len();
        stream
            .try_reserve_exact(declared + 1)
            .map_err(|err| format!("Cannot allocate BLF log container. {err}"))?;
        match method {
            0 if stored.len() <= limit => stream.extend_from_slice(stored),
            2 => {
                flate2::read::ZlibDecoder::new(stored)
                    .take((limit + 1) as u64)
                    .read_to_end(&mut stream)
                    .map_err(|err| format!("Invalid BLF compressed log container. {err}"))?;
            }
            0 => return Err("BLF uncompressed log container length mismatch.".into()),
            _ => return Err(format!("Unsupported BLF compression method {method}.")),
        }
        let recovered = stream.len() - previous;
        if recovered > limit || (declared != 0 && recovered != declared) {
            return Err("BLF log container decompressed length mismatch.".into());
        }
        let tail = visit_blf_objects(&stream, |kind, header, body| {
            decode_blf_bus_object(kind, header, body, static_limit, &mut push_item)
        })?;
        let tail_len = tail.len();
        let tail_start = stream.len() - tail_len;
        stream.copy_within(tail_start.., 0);
        stream.truncate(tail_len);
        Ok(())
    })?;
    if !remaining.is_empty() || !stream.is_empty() {
        return Err("Truncated BLF object at the end of the capture.".into());
    }
    if frames.is_empty()
        && lin_frames.is_empty()
        && flexray_frames.is_empty()
        && canxl_frames.is_empty()
    {
        return Err("No CAN, CAN XL, FlexRay, or LIN frames extracted from BLF.".into());
    }
    let mut cap = finalize_bus_capture("BLF", frames, lin_frames);
    cap.flexray_frames = flexray_frames;
    cap.canxl_frames = canxl_frames;
    eth_cap.format = "BLF".into();
    decoder.finish(&mut eth_cap, opts);
    cap.doip_packets.extend(eth_cap.doip_packets);
    cap.doip_meta.extend(eth_cap.doip_meta);
    cap.someip_packets.extend(eth_cap.someip_packets);
    cap.someip_endpoints.extend(eth_cap.someip_endpoints);
    cap.someip_sd_entries.extend(eth_cap.someip_sd_entries);
    cap.someip_sd_messages.extend(eth_cap.someip_sd_messages);
    cap.tls_sessions.extend(eth_cap.tls_sessions);
    cap.uds_transactions.extend(eth_cap.uds_transactions);
    Ok(cap)
}

/// Read MDF4 metadata and extract bus-event records. Generic channels are read with Mdf4File.
pub fn parse_mf4(bytes: &[u8]) -> Result<BusCapture, String> {
    parse_mf4_with_opts(bytes, &BusSecurityOptions::default())
}

fn parse_mf4_with_opts(bytes: &[u8], opts: &BusSecurityOptions) -> Result<BusCapture, String> {
    if let Some(frames) = legacy_can_frames(bytes)? {
        return Ok(finalize_can_capture("MF4", frames));
    }
    let static_limit = opts
        .fibex
        .as_ref()
        .and_then(|f| f.clusters.first().and_then(|c| c.static_slots));
    let file = Mdf4File::open(bytes)?;
    let events = file.bus_events()?;
    let mut lin_frames = Vec::new();
    let mut flexray_frames = Vec::new();
    let mut canxl_frames = Vec::new();
    let mut decoder = EthernetDecoder::default();
    let mut ethernet = Vec::new();
    for event in events.other {
        match event.kind {
            BusKind::Lin => {
                let id = event.id as u8;
                lin_frames.push(LinFrame::captured(
                    event.timestamp_s,
                    u16::from(event.channel),
                    (id, event.pid.or((id > 63).then_some(id))),
                    event.is_tx,
                    event.data,
                    event.checksum,
                    match event.checksum_model {
                        Some(0) => Some(LinChecksumModel::Classic),
                        Some(1) => Some(LinChecksumModel::Enhanced),
                        _ => None,
                    },
                ));
            }
            BusKind::Ethernet => ethernet.push(event),
            BusKind::FlexRay => {
                if let Some(fr) = mdf4_event_to_flexray(&event, static_limit) {
                    flexray_frames.push(fr);
                }
            }
            BusKind::CanXl => {
                canxl_frames.push(mdf4_event_to_canxl(&event));
            }
            BusKind::Can => {}
        }
    }
    let mut capture = finalize_can_capture("MF4", events.can);
    capture.lin_frames = lin_frames;
    capture.flexray_frames = flexray_frames;
    for xl in &canxl_frames {
        if let Some(eth_bytes) = unwrap_canxl_ethernet(xl)
            && let Some(ts) = EthernetTimestamp::from_seconds(xl.timestamp_s)
        {
            let _ = decoder.ingest_with_source(
                ts,
                u64::from(xl.channel),
                &eth_bytes,
                "canxl",
                &mut capture,
            );
        }
    }
    capture.canxl_frames = canxl_frames;
    for event in ethernet {
        let frame = if let Some(ether_type) = event.ether_type {
            EthernetFrame::from_payload(ether_type, &event.data)
        } else {
            EthernetFrame::read(&event.data)
        };
        if let (Some(timestamp), Some(frame)) =
            (EthernetTimestamp::from_seconds(event.timestamp_s), frame)
        {
            decoder.frame(
                timestamp,
                u64::from(event.channel),
                &frame,
                "ethernet",
                &mut capture,
            )?;
        }
    }
    decoder.finish(&mut capture, opts);
    capture.mdf4 = Some(file.report());
    Ok(capture)
}

#[derive(Clone, Copy)]
enum ByteOrder {
    Little,
    Big,
}

impl ByteOrder {
    fn u16(self, data: &[u8], offset: usize) -> Option<u16> {
        let bytes = data.get(offset..)?.first_chunk().copied()?;
        Some(match self {
            Self::Little => u16::from_le_bytes(bytes),
            Self::Big => u16::from_be_bytes(bytes),
        })
    }

    fn u32(self, data: &[u8], offset: usize) -> Option<u32> {
        let bytes = data.get(offset..)?.first_chunk().copied()?;
        Some(match self {
            Self::Little => u32::from_le_bytes(bytes),
            Self::Big => u32::from_be_bytes(bytes),
        })
    }

    fn i64(self, data: &[u8], offset: usize) -> Option<i64> {
        let bytes = data.get(offset..)?.first_chunk().copied()?;
        Some(match self {
            Self::Little => i64::from_le_bytes(bytes),
            Self::Big => i64::from_be_bytes(bytes),
        })
    }
}

#[derive(Clone, Copy)]
struct PcapInterface {
    link_type: u16,
    resolution: u8,
    offset: i64,
}

impl PcapInterface {
    const LEGACY_ETHERNET: Self = Self {
        link_type: 1,
        resolution: 6,
        offset: 0,
    };

    fn read(order: ByteOrder, block: &[u8]) -> Result<Self, String> {
        let mut interface = Self {
            link_type: order.u16(block, 0).ok_or("Truncated PCAPNG interface.")?,
            ..Self::LEGACY_ETHERNET
        };
        let mut options = block.get(8..).ok_or("Truncated PCAPNG interface.")?;
        while !options.is_empty() {
            let code = order
                .u16(options, 0)
                .ok_or("Truncated PCAPNG interface option.")?;
            let length = usize::from(
                order
                    .u16(options, 2)
                    .ok_or("Truncated PCAPNG interface option.")?,
            );
            if code == 0 {
                break;
            }
            let padded = (length + 3) & !3;
            let data = options
                .get(4..4 + padded)
                .ok_or("Truncated PCAPNG interface option value.")?;
            match (code, length) {
                (9, 1) => interface.resolution = data[0],
                (14, 8) => interface.offset = order.i64(data, 0).unwrap(),
                (9 | 14, _) => return Err("Invalid PCAPNG timestamp option length.".into()),
                _ => {}
            }
            options = &options[4 + padded..];
        }
        Ok(interface)
    }
}

fn pcapng_packets(
    mut data: &[u8],
    mut ingest: impl FnMut(EthernetTimestamp, u16, u64, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let mut order = ByteOrder::Little;
    let mut interfaces = Vec::new();
    let mut section = 0u64;
    while !data.is_empty() {
        if data.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]) {
            order = match data.get(8..12) {
                Some([0x4d, 0x3c, 0x2b, 0x1a]) => ByteOrder::Little,
                Some([0x1a, 0x2b, 0x3c, 0x4d]) => ByteOrder::Big,
                _ => return Err("Invalid PCAPNG section byte order.".into()),
            };
            interfaces.clear();
            section += 1;
        }
        let field = |offset| order.u32(data, offset).ok_or("Truncated PCAPNG block.");
        let kind = field(0)?;
        let size = field(4)? as usize;
        if size < 12 || size > data.len() || !size.is_multiple_of(4) {
            return Err("Invalid PCAPNG block length.".into());
        }
        if field(size - 4)? as usize != size {
            return Err("PCAPNG block lengths disagree.".into());
        }
        let body = &data[8..size - 4];
        match kind {
            0x0a0d_0d0a if size < 28 => return Err("Truncated PCAPNG section header.".into()),
            1 => {
                if interfaces.len() == 4096 {
                    return Err("PCAPNG interface limit exceeded.".into());
                }
                interfaces.push(PcapInterface::read(order, body)?);
            }
            2 | 6 => {
                let interface_id = if kind == 2 {
                    u32::from(order.u16(body, 0).ok_or("Truncated PCAPNG packet.")?)
                } else {
                    field(8)?
                };
                let interface = match interfaces.get(interface_id as usize) {
                    Some(interface) => *interface,
                    // Legacy HoZ input emitted interface-zero packet blocks with no IDB.
                    None if interfaces.is_empty() && interface_id == 0 => {
                        PcapInterface::LEGACY_ETHERNET
                    }
                    None => return Err("PCAPNG packet references an unknown interface.".into()),
                };
                let ticks = (u64::from(field(12)?) << 32) | u64::from(field(16)?);
                let len = field(20)? as usize;
                let packet = body
                    .get(20..)
                    .and_then(|payload| payload.get(..len))
                    .ok_or("Truncated PCAPNG packet data.")?;
                if matches!(interface.link_type, 1 | 210 | 227) {
                    let timestamp = EthernetTimestamp::from_ticks(
                        ticks,
                        interface.resolution,
                        interface.offset,
                    )
                    .ok_or("PCAPNG timestamp exceeds the supported range.")?;
                    ingest(
                        timestamp,
                        interface.link_type,
                        ((section - 1) << 32) | u64::from(interface_id),
                        packet,
                    )?;
                }
            }
            _ => {}
        }
        data = &data[size..];
    }
    Ok(())
}

fn pcap_packets(
    data: &[u8],
    mut ingest: impl FnMut(EthernetTimestamp, u16, u64, &[u8]) -> Result<(), String>,
) -> Result<(), String> {
    let (order, resolution) = match data.get(..4) {
        Some([0xd4, 0xc3, 0xb2, 0xa1]) => (ByteOrder::Little, 6),
        Some([0xa1, 0xb2, 0xc3, 0xd4]) => (ByteOrder::Big, 6),
        Some([0x4d, 0x3c, 0xb2, 0xa1]) => (ByteOrder::Little, 9),
        Some([0xa1, 0xb2, 0x3c, 0x4d]) => (ByteOrder::Big, 9),
        _ => return Err("Not a valid PCAP or PCAPNG capture.".into()),
    };
    let network = (order.u32(data, 20).ok_or("Truncated PCAP header.")? & 0xffff) as u16;
    if !matches!(network, 1 | 210 | 227) {
        return Err(format!("Unsupported PCAP link type {network}."));
    }
    let mut data = &data[24..];
    while !data.is_empty() {
        let field = |offset| {
            order
                .u32(data, offset)
                .ok_or("Truncated PCAP packet header.")
        };
        let sec = i64::from(field(0)?);
        let fraction = u64::from(field(4)?);
        let len = field(8)? as usize;
        let payload = data.get(16..).ok_or("Truncated PCAP packet header.")?;
        let packet = payload.get(..len).ok_or("Truncated PCAP packet data.")?;
        let timestamp = EthernetTimestamp::from_ticks(fraction, resolution, sec)
            .ok_or("PCAP timestamp exceeds the supported range.")?;
        ingest(timestamp, network, 0, packet)?;
        data = &payload[len..];
    }
    Ok(())
}

#[derive(Default)]
struct EthernetDecoder {
    timing: EthernetTiming,
    xcp: EthernetXcp,
    tls: TlsStreamCollector,
    uds: Vec<(f64, u32, u32, Vec<u8>)>,
}

impl EthernetDecoder {
    fn ingest(
        &mut self,
        timestamp: EthernetTimestamp,
        interface: u64,
        pkt: &[u8],
        cap: &mut BusCapture,
    ) -> Result<(), String> {
        self.ingest_with_source(timestamp, interface, pkt, "ethernet", cap)
    }

    fn ingest_with_source(
        &mut self,
        timestamp: EthernetTimestamp,
        interface: u64,
        pkt: &[u8],
        transport_source: &str,
        cap: &mut BusCapture,
    ) -> Result<(), String> {
        let Some(frame) = EthernetFrame::read(pkt) else {
            return Ok(());
        };
        self.frame(timestamp, interface, &frame, transport_source, cap)
    }

    fn frame(
        &mut self,
        timestamp: EthernetTimestamp,
        interface: u64,
        frame: &EthernetFrame<'_>,
        transport_source: &str,
        cap: &mut BusCapture,
    ) -> Result<(), String> {
        if cap.gptp_packets.len() + cap.avtp_packets.len() >= 65_536 {
            return Err("Automotive Ethernet event count exceeds the capture limit.".into());
        }
        match frame.ethertype {
            0x88f7 => cap
                .gptp_packets
                .extend(self.timing.gptp(frame, timestamp, interface)),
            0x22f0 => cap
                .avtp_packets
                .extend(self.timing.avtp(frame, timestamp, interface)),
            0x99fe => tecmp_lin_frames(frame.payload, timestamp, interface, &mut cap.lin_frames)?,
            0x0800 if frame.payload.len() >= 20 => {
                self.ipv4(timestamp.as_seconds(), frame.payload, transport_source, cap)
            }
            0x86dd if frame.payload.len() >= 40 => {
                self.ipv6(timestamp.as_seconds(), frame.payload, transport_source, cap)
            }
            _ => {}
        }
        Ok(())
    }

    fn finish(mut self, cap: &mut BusCapture, opts: &BusSecurityOptions) {
        if let Some(keylog) = opts.keylog.as_ref().filter(|kl| !kl.is_empty()) {
            let out = self.tls.decrypt_all(keylog);
            for mut sess in out.sessions {
                let (doips, someips) =
                    dissect_decrypted_stream_chunks(&out.chunks, sess.session_id);
                let mut protos = Vec::new();
                if !doips.is_empty() {
                    protos.push("DoIP".into());
                }
                for (pkt, mut meta) in doips {
                    if pkt.payload_type == 0x8001
                        && let (Some(sa), Some(ta)) = (pkt.source_addr, pkt.target_addr)
                        && !pkt.uds_payload.is_empty()
                    {
                        if !protos.iter().any(|p| p == "UDS") {
                            protos.push("UDS".into());
                        }
                        self.uds.push((
                            pkt.timestamp_s,
                            u32::from(sa),
                            u32::from(ta),
                            pkt.uds_payload.clone(),
                        ));
                    }
                    meta.index = cap.doip_packets.len();
                    cap.doip_packets.push(pkt);
                    cap.doip_meta.push(meta);
                }
                if !someips.is_empty() {
                    protos.push("SOME/IP".into());
                }
                for (pkt, sid, src_ip, dst_ip, src_port, dst_port) in someips {
                    if pkt.service_id == 0xFFFF && pkt.method_id == 0x8100 {
                        decode_someip_sd(pkt.timestamp_s, &pkt.payload, &mut cap.someip_sd_entries);
                        if let Some(sd_msg) = parse_someip_sd_message(
                            pkt.timestamp_s,
                            &src_ip,
                            &dst_ip,
                            src_port,
                            dst_port,
                            pkt.session_id,
                            "tls",
                            &pkt.payload,
                        ) {
                            cap.someip_sd_messages.push(sd_msg);
                        }
                    }
                    let idx = cap.someip_packets.len();
                    cap.someip_packets.push(pkt);
                    cap.someip_endpoints.push(SomeIpEndpointMeta {
                        index: idx,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        transport_source: "tls".into(),
                        tls_decrypted: true,
                        tls_session_id: Some(sid),
                    });
                }
                sess.recovered_protocols = protos;
                cap.tls_sessions.push(sess);
            }
        }
        cap.uds_transactions.extend(pair_uds_messages(&self.uds));
        decode_lin_diagnostics(cap);
    }

    fn ipv4(&mut self, ts: f64, ip: &[u8], transport_source: &str, cap: &mut BusCapture) {
        self.xcp.ingest(ts, ip, cap);
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        if ihl < 20 || ip.len() < ihl {
            return;
        }
        let total_len = usize::from(u16::from_be_bytes([ip[2], ip[3]]));
        let ip_end = if total_len >= ihl && total_len <= ip.len() {
            total_len
        } else {
            ip.len()
        };
        let src_ip = Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]).to_string();
        let dst_ip = Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]).to_string();
        let proto = ip[9];
        self.l4(
            ts,
            &src_ip,
            &dst_ip,
            proto,
            &ip[ihl..ip_end],
            transport_source,
            cap,
        );
    }

    fn ipv6(&mut self, ts: f64, ip: &[u8], transport_source: &str, cap: &mut BusCapture) {
        if ip.len() < 40 {
            return;
        }
        let plen = usize::from(u16::from_be_bytes([ip[4], ip[5]]));
        let ip_end = (40 + plen).min(ip.len());
        let src_bytes: [u8; 16] = ip[8..24].try_into().unwrap();
        let dst_bytes: [u8; 16] = ip[24..40].try_into().unwrap();
        let src_ip = Ipv6Addr::from(src_bytes).to_string();
        let dst_ip = Ipv6Addr::from(dst_bytes).to_string();
        let proto = ip[6];
        self.l4(
            ts,
            &src_ip,
            &dst_ip,
            proto,
            &ip[40..ip_end],
            transport_source,
            cap,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn l4(
        &mut self,
        ts: f64,
        src_ip: &str,
        dst_ip: &str,
        proto: u8,
        l4: &[u8],
        transport_source: &str,
        cap: &mut BusCapture,
    ) {
        let (src_port, dst_port, app_off, tcp_seq, tcp_syn) = match proto {
            6 if l4.len() >= 20 => {
                let data_off = usize::from(l4[12] >> 4) * 4;
                if data_off < 20 || l4.len() < data_off {
                    return;
                }
                let seq = u32::from_be_bytes([l4[4], l4[5], l4[6], l4[7]]);
                let syn = (l4[13] & 0x02) != 0;
                (
                    u16::from_be_bytes([l4[0], l4[1]]),
                    u16::from_be_bytes([l4[2], l4[3]]),
                    data_off,
                    Some(seq),
                    syn,
                )
            }
            17 if l4.len() >= 8 => (
                u16::from_be_bytes([l4[0], l4[1]]),
                u16::from_be_bytes([l4[2], l4[3]]),
                8usize,
                None,
                false,
            ),
            _ => return,
        };
        let app = &l4[app_off..];
        if proto == 6 {
            if let Some(seq) = tcp_seq {
                self.tls
                    .ingest_tcp(ts, src_ip, src_port, dst_ip, dst_port, seq, tcp_syn, app);
            }
        } else if proto == 17 {
            self.tls
                .ingest_udp(ts, src_ip, src_port, dst_ip, dst_port, app);
        }

        if (src_port == 13400 || dst_port == 13400) && app.len() >= 8 {
            // Plaintext DoIP (ISO 13400)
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
                        self.uds
                            .push((ts, u32::from(sa), u32::from(ta), uds.clone()));
                        (Some(sa), Some(ta), uds)
                    } else {
                        (None, None, Vec::new())
                    };
                let idx = cap.doip_packets.len();
                cap.doip_packets.push(DoIpPacket {
                    timestamp_s: ts,
                    proto_ver,
                    payload_type,
                    source_addr,
                    target_addr,
                    uds_payload,
                });
                cap.doip_meta.push(DoIpPacketMeta {
                    index: idx,
                    src_ip: src_ip.to_owned(),
                    dst_ip: dst_ip.to_owned(),
                    src_port,
                    dst_port,
                    transport_source: transport_source.to_owned(),
                    tls_decrypted: false,
                    tls_session_id: None,
                });
            }
        } else if app.len() >= 16 {
            // SOME/IP header check (avoid misidentifying TLS records 0x16/0x17 as SOME/IP!)
            let looks_like_tls = matches!(app[0], 0x14..=0x17) && app[1] == 0x03;
            let someip_len = u32::from_be_bytes([app[4], app[5], app[6], app[7]]) as usize;
            if !looks_like_tls && someip_len >= 8 && 8 + someip_len <= app.len() {
                let service_id = u16::from_be_bytes([app[0], app[1]]);
                let method_id = u16::from_be_bytes([app[2], app[3]]);
                let client_id = u16::from_be_bytes([app[8], app[9]]);
                let session_id = u16::from_be_bytes([app[10], app[11]]);
                let proto_ver = app[12];
                let iface_ver = app[13];
                let msg_type = app[14];
                let return_code = app[15];
                let payload = app[16..8 + someip_len].to_vec();
                if service_id == 0xFFFF && method_id == 0x8100 {
                    decode_someip_sd(ts, &payload, &mut cap.someip_sd_entries);
                    if let Some(sd_msg) = parse_someip_sd_message(
                        ts,
                        src_ip,
                        dst_ip,
                        src_port,
                        dst_port,
                        session_id,
                        transport_source,
                        &payload,
                    ) {
                        cap.someip_sd_messages.push(sd_msg);
                    }
                }
                let idx = cap.someip_packets.len();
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
                cap.someip_endpoints.push(SomeIpEndpointMeta {
                    index: idx,
                    src_ip: src_ip.to_owned(),
                    dst_ip: dst_ip.to_owned(),
                    src_port,
                    dst_port,
                    transport_source: transport_source.to_owned(),
                    tls_decrypted: false,
                    tls_session_id: None,
                });
            }
        }
    }
}

fn decode_someip_sd(ts: f64, payload: &[u8], out: &mut Vec<SomeIpSdEntry>) {
    // SD header: flags(1) + reserved(3) + entries_len(4) + entries + options_len(4) + options
    if payload.len() < 12 {
        return;
    }
    let entries_len = u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]) as usize;
    let entries_end = match 8usize.checked_add(entries_len) {
        Some(e) if e <= payload.len() => e,
        _ => return,
    };
    let mut ipv4_eps: Vec<(String, u16, String)> = Vec::new();
    if entries_end + 4 <= payload.len() {
        let opts_len = u32::from_be_bytes([
            payload[entries_end],
            payload[entries_end + 1],
            payload[entries_end + 2],
            payload[entries_end + 3],
        ]) as usize;
        let opts_start = entries_end + 4;
        let opts_end = opts_start.saturating_add(opts_len).min(payload.len());
        let mut p = opts_start;
        while p + 4 <= opts_end {
            let opt_len = u16::from_be_bytes([payload[p], payload[p + 1]]) as usize;
            let opt_type = payload[p + 2];
            let next = p + 3 + opt_len;
            if next > opts_end {
                break;
            }
            if opt_type == 0x04 && opt_len >= 9 && p + 12 <= opts_end {
                let ip = format!(
                    "{}.{}.{}.{}",
                    payload[p + 4],
                    payload[p + 5],
                    payload[p + 6],
                    payload[p + 7]
                );
                let l4 = match payload[p + 9] {
                    0x06 => "tcp",
                    0x11 => "udp",
                    _ => "unknown",
                };
                let port = u16::from_be_bytes([payload[p + 10], payload[p + 11]]);
                ipv4_eps.push((ip, port, l4.to_owned()));
            }
            p = next;
        }
    }
    let entries = &payload[8..entries_end];
    for e in entries.as_chunks::<16>().0 {
        let entry_type = e[0];
        let entry_type_name = match entry_type {
            0x00 => "FindService",
            0x01 => "OfferService",
            0x06 => "SubscribeEventgroup",
            0x07 => "SubscribeEventgroupAck",
            _ => "Other",
        }
        .to_owned();
        let idx1 = usize::from(e[1]);
        let service_id = u16::from_be_bytes([e[4], e[5]]);
        let instance_id = u16::from_be_bytes([e[6], e[7]]);
        let major_version = e[8];
        let ttl = u32::from_be_bytes([0, e[9], e[10], e[11]]);
        let minor_version_or_eventgroup = u32::from_be_bytes([e[12], e[13], e[14], e[15]]);
        let ep = (e[3] & 0xF0 != 0).then(|| ipv4_eps.get(idx1)).flatten();
        out.push(SomeIpSdEntry {
            timestamp_s: ts,
            entry_type,
            entry_type_name,
            service_id,
            instance_id,
            major_version,
            ttl,
            minor_version_or_eventgroup,
            ipv4_endpoint: ep.map(|x| x.0.clone()),
            port: ep.map(|x| x.1),
            l4_proto: ep.map(|x| x.2.clone()),
        });
    }
}

/// Decode automotive Ethernet, FlexRay, and SocketCAN (Classic/FD/XL) from PCAP/PCAPNG.
pub fn parse_pcap_or_pcapng(bytes: &[u8]) -> Result<BusCapture, String> {
    parse_pcap_or_pcapng_with_opts(bytes, &BusSecurityOptions::default())
}

fn parse_pcap_or_pcapng_with_opts(
    bytes: &[u8],
    opts: &BusSecurityOptions,
) -> Result<BusCapture, String> {
    let pcapng = bytes.starts_with(&[0x0a, 0x0d, 0x0d, 0x0a]);
    let mut cap = BusCapture {
        format: if pcapng { "PCAPNG" } else { "PCAP" }.into(),
        ..Default::default()
    };
    let static_limit = opts
        .fibex
        .as_ref()
        .and_then(|f| f.clusters.first().and_then(|c| c.static_slots));
    let mut decoder = EthernetDecoder::default();
    let mut ingest = |timestamp: EthernetTimestamp, link_type: u16, interface: u64, pkt: &[u8]| {
        match link_type {
            1 => decoder.ingest(timestamp, interface, pkt, &mut cap),
            210 => {
                if let Some(fr) =
                    parse_flexray_linktype_210(timestamp.as_seconds(), pkt, static_limit)
                {
                    cap.flexray_frames.push(fr);
                }
                Ok(())
            }
            227 => {
                if let Some(decoded) =
                    parse_socketcan_packet(timestamp.as_seconds(), (interface & 0xFF) as u8, pkt)
                {
                    match decoded {
                        SocketCanDecoded::Can(cf) => cap.frames.push(cf),
                        SocketCanDecoded::CanXl(xl) => {
                            if let Some(eth_bytes) = unwrap_canxl_ethernet(&xl) {
                                decoder.ingest_with_source(
                                    timestamp, interface, &eth_bytes, "canxl", &mut cap,
                                )?;
                            }
                            cap.canxl_frames.push(xl);
                        }
                    }
                }
                Ok(())
            }
            _ => Ok(()),
        }
    };
    if pcapng {
        pcapng_packets(bytes, &mut ingest)?;
    } else {
        pcap_packets(bytes, &mut ingest)?;
    }
    if !cap.frames.is_empty() {
        let isotp = reassemble_isotp(&cap.frames);
        cap.uds_transactions.extend(pair_uds_messages(&isotp));
        decode_can(&mut cap, opts.calibration);
    }
    decoder.finish(&mut cap, opts);
    if cap.doip_packets.is_empty()
        && cap.someip_packets.is_empty()
        && cap.xcp_events.is_empty()
        && cap.gptp_packets.is_empty()
        && cap.avtp_packets.is_empty()
        && cap.lin_frames.is_empty()
        && cap.frames.is_empty()
        && cap.flexray_frames.is_empty()
        && cap.canxl_frames.is_empty()
    {
        return Err("No supported automotive bus packets decoded from capture.".into());
    }
    Ok(cap)
}

fn mdf4_event_to_flexray(
    ev: &super::mdf4::Mdf4BusEvent,
    static_slot_limit: Option<u16>,
) -> Option<FlexRayFrame> {
    let slot_id = u16::try_from(ev.id).ok().filter(|&s| s > 0 && s <= 2047)?;
    let channel = match ev.channel {
        2 => FlexRayChannel::B,
        3 => FlexRayChannel::Ab,
        _ => FlexRayChannel::A,
    };
    let flags = ev.flexray_flags.unwrap_or(0);
    let payload_preamble = (flags & 0x01) != 0;
    let null_frame = (flags & 0x02) != 0;
    let sync_frame = (flags & 0x04) != 0;
    let startup_frame = (flags & 0x08) != 0;
    let words = ev.data.len().div_ceil(2) as u8;
    let expected = flexray_header_crc(sync_frame, startup_frame, slot_id, words);
    let header_crc = ev.header_crc.unwrap_or(expected) & 0x7FF;
    let segment = match static_slot_limit {
        Some(lim) if slot_id > lim => FlexRaySegment::Dynamic,
        _ => FlexRaySegment::Static,
    };
    Some(FlexRayFrame {
        timestamp_s: ev.timestamp_s,
        slot_id,
        cycle: ev.cycle.unwrap_or(0) & 0x3F,
        channel,
        segment,
        payload_preamble,
        null_frame,
        sync_frame,
        startup_frame,
        payload_length: ev.data.len().min(254) as u8,
        header_crc,
        header_crc_valid: header_crc == expected,
        frame_crc: None,
        frame_crc_valid: None,
        payload: ev.data.clone(),
    })
}

fn mdf4_event_to_canxl(ev: &super::mdf4::Mdf4BusEvent) -> CanXlFrame {
    CanXlFrame {
        timestamp_s: ev.timestamp_s,
        channel: ev.channel,
        priority_id: (ev.id & 0x7FF) as u16,
        sdt: ev.sdt.unwrap_or(0x05),
        sec: ev.sec,
        rrs: false,
        vcid: ev.vcid.unwrap_or(0),
        af: ev.af.unwrap_or(0),
        dlc: ev.data.len().min(2048) as u16,
        sbs: None,
        crc_ok: None,
        is_tx: ev.is_tx,
        data: ev.data.clone(),
    }
}

fn build_secoc_verifier(
    frames: &[CanFrame],
    canxl_frames: &[CanXlFrame],
    opts: &BusSecurityOptions,
) -> Option<SecOcStreamVerifier> {
    let mut specs = opts.secoc_specs.clone();
    let covered = |bus: &str, id: u32, list: &[SecOcStreamSpec]| {
        list.iter().any(|s| s.bus == bus && s.id == id)
    };
    let did_hints: Vec<u16> = opts
        .arxml_secoc_pdus
        .iter()
        .filter_map(|p| p.pdu_id)
        .collect();

    if !opts.candidate_secoc_keys.is_empty() {
        let mut by_can: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
        for f in frames {
            if !covered("can", f.id, &specs) && f.data.len() >= 6 {
                let ent = by_can.entry(f.id).or_default();
                if ent.len() < 12 {
                    ent.push(&f.data);
                }
            }
        }
        for (id, sample) in by_can {
            if let Some(spec) =
                try_match_candidate_keys("can", id, &sample, &opts.candidate_secoc_keys, &did_hints)
            {
                specs.push(spec);
            }
        }

        let mut by_xl: BTreeMap<u32, Vec<&[u8]>> = BTreeMap::new();
        for xl in canxl_frames {
            let id = u32::from(xl.priority_id);
            if !covered("canxl", id, &specs) && xl.data.len() >= 6 {
                let ent = by_xl.entry(id).or_default();
                if ent.len() < 12 {
                    ent.push(&xl.data);
                }
            }
        }
        for (id, sample) in by_xl {
            if let Some(spec) = try_match_candidate_keys(
                "canxl",
                id,
                &sample,
                &opts.candidate_secoc_keys,
                &did_hints,
            ) {
                specs.push(spec);
            }
        }
    }

    let has_missing_xl = canxl_frames
        .iter()
        .any(|xl| xl.sdt == 0x06 && !covered("canxl", u32::from(xl.priority_id), &specs));
    if specs.is_empty() && !has_missing_xl {
        return None;
    }
    let mut verifier = SecOcStreamVerifier::new(specs.clone());
    for xl in canxl_frames {
        if xl.sdt == 0x06 {
            verifier.add_missing_key_target("canxl", u32::from(xl.priority_id));
        }
    }
    Some(verifier)
}

fn post_process_p6_capture(cap: &mut BusCapture, opts: &BusSecurityOptions) {
    let static_limit = opts
        .fibex
        .as_ref()
        .and_then(|f| f.clusters.first().and_then(|c| c.static_slots));
    if !cap.flexray_frames.is_empty() && cap.flexray_schedule.is_none() {
        cap.flexray_schedule = Some(analyze_flexray_frames(&cap.flexray_frames, static_limit));
    }
    if !cap.someip_sd_messages.is_empty() || !cap.someip_packets.is_empty() {
        cap.someip_sd_report = Some(analyze_someip_sd(
            &cap.someip_sd_messages,
            &cap.someip_packets,
            &cap.someip_endpoints,
        ));
    }

    if let Some(mut verifier) = build_secoc_verifier(&cap.frames, &cap.canxl_frames, opts) {
        for f in &cap.frames {
            verifier.verify_frame("can", f.id, f.timestamp_s, &f.data);
        }
        for xl in &cap.canxl_frames {
            verifier.verify_frame("canxl", u32::from(xl.priority_id), xl.timestamp_s, &xl.data);
        }
        for fr in &cap.flexray_frames {
            if !fr.null_frame {
                verifier.verify_frame(
                    "flexray",
                    u32::from(fr.slot_id),
                    fr.timestamp_s,
                    &fr.payload,
                );
            }
        }
        for sp in &cap.someip_packets {
            verifier.verify_frame(
                "someip",
                u32::from(sp.service_id),
                sp.timestamp_s,
                &sp.payload,
            );
        }
        cap.secoc_audit = Some(verifier.finish());
    }

    if !cap.frames.is_empty() || !cap.canxl_frames.is_empty() || !cap.flexray_frames.is_empty() {
        let mut e2e = StreamingE2eAuditor::default();
        for f in &cap.frames {
            let bus = if f.fd { "canfd" } else { "can" };
            e2e.ingest(bus, f.id, f.timestamp_s, &f.data);
        }
        for xl in &cap.canxl_frames {
            e2e.ingest("canxl", u32::from(xl.priority_id), xl.timestamp_s, &xl.data);
        }
        for fr in &cap.flexray_frames {
            if !fr.null_frame {
                e2e.ingest(
                    "flexray",
                    u32::from(fr.slot_id),
                    fr.timestamp_s,
                    &fr.payload,
                );
            }
        }
        let report = e2e.finish();
        if report.protected_streams > 0 {
            cap.e2e_audit = Some(report);
        }
    }
}

fn visit_blf_file(
    path: &Path,
    static_slot_limit: Option<u16>,
    mut on_item: impl FnMut(BlfItem) -> Result<(), String>,
) -> Result<(), String> {
    let f = File::open(path).map_err(|e| format!("Cannot open BLF file: {e}"))?;
    let mut reader = BufReader::with_capacity(512 * 1024, f);
    let mut file_hdr = [0u8; 16];
    reader
        .read_exact(&mut file_hdr)
        .map_err(|e| format!("Cannot read BLF header: {e}"))?;
    if !file_hdr.starts_with(b"LOGG") {
        return Err("Not a Vector BLF file.".into());
    }
    let hdr_sz = le32(&file_hdr, 4).unwrap_or(0) as usize;
    if hdr_sz < 16 {
        return Err("Invalid BLF file header length.".into());
    }
    if hdr_sz > 16 {
        let mut skip = vec![0u8; hdr_sz - 16];
        reader
            .read_exact(&mut skip)
            .map_err(|e| format!("Truncated BLF header: {e}"))?;
    }

    let mut raw_buf = Vec::<u8>::with_capacity(1024 * 1024);
    let mut stream = Vec::<u8>::new();
    let mut chunk = [0u8; 256 * 1024];
    loop {
        let n = reader
            .read(&mut chunk)
            .map_err(|e| format!("BLF read error: {e}"))?;
        if n == 0 {
            break;
        }
        raw_buf.extend_from_slice(&chunk[..n]);
        let rem_len = {
            let rem = visit_blf_objects(&raw_buf, |kind, header, body| {
                if kind != 10 {
                    return decode_blf_bus_object(
                        kind,
                        header,
                        body,
                        static_slot_limit,
                        &mut on_item,
                    );
                }
                let stored = body.get(16..).ok_or("Truncated BLF log container.")?;
                let method = le16(body, 0).unwrap();
                let mut declared = le32(body, 8).unwrap_or(0) as usize;
                if declared == 0 {
                    declared = le32(body, 4).unwrap_or(0) as usize;
                }
                let limit = if declared == 0 {
                    MAX_BLF_DECOMPRESSED
                } else {
                    declared
                };
                if limit > MAX_BLF_DECOMPRESSED || stream.len() > MAX_BLF_DECOMPRESSED {
                    return Err("BLF log container exceeds size limit.".into());
                }
                let previous = stream.len();
                match method {
                    0 if stored.len() <= limit => stream.extend_from_slice(stored),
                    2 => {
                        flate2::read::ZlibDecoder::new(stored)
                            .take((limit + 1) as u64)
                            .read_to_end(&mut stream)
                            .map_err(|e| format!("Invalid BLF compressed log container: {e}"))?;
                    }
                    0 => return Err("BLF uncompressed log container length mismatch.".into()),
                    _ => return Err(format!("Unsupported BLF compression method {method}.")),
                }
                let recovered = stream.len() - previous;
                if recovered > limit || (declared != 0 && recovered != declared) {
                    return Err("BLF log container decompressed length mismatch.".into());
                }
                let tail = visit_blf_objects(&stream, |k, h, b| {
                    decode_blf_bus_object(k, h, b, static_slot_limit, &mut on_item)
                })?;
                let tail_len = tail.len();
                let tail_start = stream.len() - tail_len;
                stream.copy_within(tail_start.., 0);
                stream.truncate(tail_len);
                Ok(())
            })?;
            rem.len()
        };
        let start = raw_buf.len() - rem_len;
        raw_buf.copy_within(start.., 0);
        raw_buf.truncate(rem_len);
    }
    if !raw_buf.is_empty() || !stream.is_empty() {
        return Err("Truncated BLF object at the end of the capture.".into());
    }
    Ok(())
}

type ProbeQueueMap = BTreeMap<(String, u32), Vec<(f64, Vec<u8>)>>;

struct StreamingSecOcState {
    verifier: SecOcStreamVerifier,
    candidate_keys: Vec<([u8; 16], String)>,
    did_hints: Vec<u16>,
    probes: ProbeQueueMap,
    probed_done: BTreeSet<(String, u32)>,
}

impl StreamingSecOcState {
    fn new(opts: &BusSecurityOptions) -> Option<Self> {
        if opts.secoc_specs.is_empty() && opts.candidate_secoc_keys.is_empty() {
            return None;
        }
        Some(Self {
            verifier: SecOcStreamVerifier::new(opts.secoc_specs.clone()),
            candidate_keys: opts.candidate_secoc_keys.clone(),
            did_hints: opts
                .arxml_secoc_pdus
                .iter()
                .filter_map(|p| p.pdu_id)
                .collect(),
            probes: BTreeMap::new(),
            probed_done: BTreeSet::new(),
        })
    }

    fn verify(&mut self, bus: &str, id: u32, ts: f64, data: &[u8]) {
        if self.verifier.has_spec(bus, id) {
            self.verifier.verify_frame(bus, id, ts, data);
            return;
        }
        if self.candidate_keys.is_empty() || data.len() < 6 {
            return;
        }
        let key = (bus.to_owned(), id);
        if self.probed_done.contains(&key) {
            return;
        }
        if !self.probes.contains_key(&key) && self.probes.len() >= 64 {
            return;
        }
        let entry = self.probes.entry(key.clone()).or_default();
        entry.push((ts, data.to_vec()));
        if entry.len() >= 2 {
            let refs: Vec<&[u8]> = entry.iter().map(|(_, p)| p.as_slice()).collect();
            if let Some(spec) =
                try_match_candidate_keys(bus, id, &refs, &self.candidate_keys, &self.did_hints)
            {
                self.verifier.add_spec(spec);
                let replay = self.probes.remove(&key).unwrap_or_default();
                self.probed_done.insert(key);
                for (pts, pdata) in replay {
                    self.verifier.verify_frame(bus, id, pts, &pdata);
                }
            } else if entry.len() >= 12 {
                self.probes.remove(&key);
                self.probed_done.insert(key);
            }
        }
    }

    fn finish(mut self) -> SecOcAuditReport {
        let keys: Vec<_> = self.probes.keys().cloned().collect();
        for key in keys {
            if let Some(entry) = self.probes.remove(&key)
                && entry.len() >= 2
            {
                let refs: Vec<&[u8]> = entry.iter().map(|(_, p)| p.as_slice()).collect();
                if let Some(spec) = try_match_candidate_keys(
                    &key.0,
                    key.1,
                    &refs,
                    &self.candidate_keys,
                    &self.did_hints,
                ) {
                    self.verifier.add_spec(spec);
                    for (pts, pdata) in entry {
                        self.verifier.verify_frame(&key.0, key.1, pts, &pdata);
                    }
                }
            }
        }
        self.verifier.finish()
    }
}

/// Stream-audit any bus capture file (`MDF4`, `BLF`, `PCAP`/`PCAPNG`, `ASC`, `LOG`, `CSV`, `TRC`)
/// with bounded RAM (`< 200 MiB` Peak RSS even on `>= 64 MiB` / `500,000+` frame logs).
pub fn audit_capture_file(
    path: &Path,
    opts: &BusSecurityOptions,
) -> Result<StreamingBusAuditReport, String> {
    let meta = path
        .metadata()
        .map_err(|e| format!("Cannot read capture metadata: {e}"))?;
    if !meta.is_file() {
        return Err("Select a regular capture file.".into());
    }
    let file_size_bytes = meta.len();
    let mut head = [0u8; 12];
    {
        let mut f = File::open(path).map_err(|e| format!("Cannot open capture file: {e}"))?;
        let n = f
            .read(&mut head)
            .map_err(|e| format!("Cannot read capture header: {e}"))?;
        if n < 4 {
            return Err("Capture file is too small.".into());
        }
    }

    let static_limit = opts
        .fibex
        .as_ref()
        .and_then(|f| f.clusters.first().and_then(|c| c.static_slots));

    if is_mdf(&head) {
        // Check legacy headerless MDF4 vs standard streaming MDF4
        let is_legacy = {
            let mut buf64 = [0u8; 64];
            let mut f = File::open(path).map_err(|e| format!("Cannot open MDF4: {e}"))?;
            f.read_exact(&mut buf64).is_ok() && buf64[8..64].iter().all(|&b| b == 0)
        };
        if !is_legacy {
            let mdf = Mdf4File::open_file(path)?;
            let mut out = StreamingBusAuditReport {
                format: "MF4".into(),
                file_size_bytes,
                mdf4: Some(mdf.report()),
                ..Default::default()
            };
            let mut fr_tracker = FlexRayScheduleTracker::with_static_slot_limit(static_limit);
            let mut e2e = StreamingE2eAuditor::default();
            let mut secoc = StreamingSecOcState::new(opts);
            let mut fibex_agg: BTreeMap<(u16, String, String), FibexSignalAggregate> =
                BTreeMap::new();
            let mut decoder = EthernetDecoder::default();
            let mut eth_cap = BusCapture::default();

            mdf.visit_bus_events(|ev| {
                out.total_frames += 1;
                match ev.kind {
                    BusKind::Can => {
                        out.can_frames_count += 1;
                        if ev.fd || ev.data.len() > 8 {
                            out.canfd_frames_count += 1;
                        }
                        let bus = if ev.fd || ev.data.len() > 8 {
                            "canfd"
                        } else {
                            "can"
                        };
                        e2e.ingest(bus, ev.id, ev.timestamp_s, &ev.data);
                        if let Some(v) = secoc.as_mut() {
                            v.verify("can", ev.id, ev.timestamp_s, &ev.data);
                        }
                    }
                    BusKind::CanXl => {
                        out.canxl_frames_count += 1;
                        let xl = mdf4_event_to_canxl(&ev);
                        e2e.ingest("canxl", u32::from(xl.priority_id), xl.timestamp_s, &xl.data);
                        if let Some(v) = secoc.as_mut() {
                            v.verify("canxl", u32::from(xl.priority_id), xl.timestamp_s, &xl.data);
                        }
                        if let Some(eth_bytes) = unwrap_canxl_ethernet(&xl)
                            && let Some(ts) = EthernetTimestamp::from_seconds(xl.timestamp_s)
                        {
                            let _ = decoder.ingest_with_source(
                                ts,
                                u64::from(xl.channel),
                                &eth_bytes,
                                "canxl",
                                &mut eth_cap,
                            );
                        }
                        if out.sample_canxl.len() < 128 {
                            out.sample_canxl.push(xl);
                        }
                    }
                    BusKind::FlexRay => {
                        out.flexray_frames_count += 1;
                        if let Some(fr) = mdf4_event_to_flexray(&ev, static_limit) {
                            fr_tracker.ingest(&fr);
                            if !fr.null_frame {
                                e2e.ingest(
                                    "flexray",
                                    u32::from(fr.slot_id),
                                    fr.timestamp_s,
                                    &fr.payload,
                                );
                                if let Some(v) = secoc.as_mut() {
                                    v.verify(
                                        "flexray",
                                        u32::from(fr.slot_id),
                                        fr.timestamp_s,
                                        &fr.payload,
                                    );
                                }
                                if let Some(fdb) = opts.fibex.as_ref() {
                                    for sig in decode_flexray_frame_signals(fdb, &fr) {
                                        let k = (
                                            fr.slot_id,
                                            sig.pdu_name.clone(),
                                            sig.signal_name.clone(),
                                        );
                                        fibex_agg
                                            .entry(k)
                                            .and_modify(|a| {
                                                a.sample_count += 1;
                                                a.min_physical = a.min_physical.min(sig.physical);
                                                a.max_physical = a.max_physical.max(sig.physical);
                                                a.last_physical = sig.physical;
                                                a.last_text = sig.text_value.clone();
                                            })
                                            .or_insert(FibexSignalAggregate {
                                                slot_id: fr.slot_id,
                                                frame_name: sig.frame_name,
                                                pdu_name: sig.pdu_name,
                                                signal_name: sig.signal_name,
                                                unit: sig.unit,
                                                sample_count: 1,
                                                min_physical: sig.physical,
                                                max_physical: sig.physical,
                                                last_physical: sig.physical,
                                                last_text: sig.text_value,
                                            });
                                    }
                                }
                            }
                            if out.sample_flexray.len() < 128 {
                                out.sample_flexray.push(fr);
                            }
                        }
                    }
                    BusKind::Lin => {
                        out.lin_frames_count += 1;
                    }
                    BusKind::Ethernet => {
                        out.ethernet_frames_count += 1;
                        let frame = if let Some(et) = ev.ether_type {
                            EthernetFrame::from_payload(et, &ev.data)
                        } else {
                            EthernetFrame::read(&ev.data)
                        };
                        if let (Some(ts), Some(frame)) =
                            (EthernetTimestamp::from_seconds(ev.timestamp_s), frame)
                        {
                            decoder.frame(
                                ts,
                                u64::from(ev.channel),
                                &frame,
                                "ethernet",
                                &mut eth_cap,
                            )?;
                        }
                    }
                }
                Ok(())
            })?;

            decoder.finish(&mut eth_cap, opts);
            if out.flexray_frames_count > 0 {
                out.flexray_schedule = Some(fr_tracker.finish());
            }
            out.fibex_signals = fibex_agg.into_values().collect();
            let e2e_rep = e2e.finish();
            if e2e_rep.protected_streams > 0 {
                out.e2e_audit = Some(e2e_rep);
            }
            out.secoc_audit = secoc.map(|v| v.finish());
            out.uds_transactions_count = eth_cap.uds_transactions.len();
            out.doip_packets_count = eth_cap.doip_packets.len();
            out.someip_packets_count = eth_cap.someip_packets.len();
            out.someip_sd_entries_count = eth_cap.someip_sd_entries.len();
            out.tls_sessions = eth_cap.tls_sessions;
            if !eth_cap.someip_sd_messages.is_empty() || !eth_cap.someip_packets.is_empty() {
                out.someip_sd_report = Some(analyze_someip_sd(
                    &eth_cap.someip_sd_messages,
                    &eth_cap.someip_packets,
                    &eth_cap.someip_endpoints,
                ));
            }
            eth_cap.uds_transactions.truncate(128);
            eth_cap.doip_packets.truncate(128);
            eth_cap.someip_packets.truncate(128);
            out.sample_uds = eth_cap.uds_transactions;
            out.sample_doip = eth_cap.doip_packets;
            out.sample_someip = eth_cap.someip_packets;
            return Ok(out);
        }
    }

    if head.starts_with(b"LOGG") && file_size_bytes > 4 * 1024 * 1024 {
        let mut out = StreamingBusAuditReport {
            format: "BLF".into(),
            file_size_bytes,
            ..Default::default()
        };
        let mut fr_tracker = FlexRayScheduleTracker::with_static_slot_limit(static_limit);
        let mut e2e = StreamingE2eAuditor::default();
        let mut secoc = StreamingSecOcState::new(opts);
        let mut fibex_agg: BTreeMap<(u16, String, String), FibexSignalAggregate> = BTreeMap::new();
        let mut decoder = EthernetDecoder::default();
        let mut eth_cap = BusCapture::default();

        visit_blf_file(path, static_limit, |item| {
            out.total_frames += 1;
            match item {
                BlfItem::Can(cf) => {
                    out.can_frames_count += 1;
                    if cf.fd {
                        out.canfd_frames_count += 1;
                    }
                    let bus = if cf.fd { "canfd" } else { "can" };
                    e2e.ingest(bus, cf.id, cf.timestamp_s, &cf.data);
                    if let Some(v) = secoc.as_mut() {
                        v.verify("can", cf.id, cf.timestamp_s, &cf.data);
                    }
                }
                BlfItem::CanXl(xl) => {
                    out.canxl_frames_count += 1;
                    e2e.ingest("canxl", u32::from(xl.priority_id), xl.timestamp_s, &xl.data);
                    if let Some(v) = secoc.as_mut() {
                        v.verify("canxl", u32::from(xl.priority_id), xl.timestamp_s, &xl.data);
                    }
                    if let Some(eth_bytes) = unwrap_canxl_ethernet(&xl)
                        && let Some(ts) = EthernetTimestamp::from_seconds(xl.timestamp_s)
                    {
                        let _ = decoder.ingest_with_source(
                            ts,
                            u64::from(xl.channel),
                            &eth_bytes,
                            "canxl",
                            &mut eth_cap,
                        );
                    }
                    if out.sample_canxl.len() < 128 {
                        out.sample_canxl.push(xl);
                    }
                }
                BlfItem::FlexRay(fr) => {
                    out.flexray_frames_count += 1;
                    fr_tracker.ingest(&fr);
                    if !fr.null_frame {
                        e2e.ingest(
                            "flexray",
                            u32::from(fr.slot_id),
                            fr.timestamp_s,
                            &fr.payload,
                        );
                        if let Some(v) = secoc.as_mut() {
                            v.verify(
                                "flexray",
                                u32::from(fr.slot_id),
                                fr.timestamp_s,
                                &fr.payload,
                            );
                        }
                        if let Some(fdb) = opts.fibex.as_ref() {
                            for sig in decode_flexray_frame_signals(fdb, &fr) {
                                let k = (fr.slot_id, sig.pdu_name.clone(), sig.signal_name.clone());
                                fibex_agg
                                    .entry(k)
                                    .and_modify(|a| {
                                        a.sample_count += 1;
                                        a.min_physical = a.min_physical.min(sig.physical);
                                        a.max_physical = a.max_physical.max(sig.physical);
                                        a.last_physical = sig.physical;
                                        a.last_text = sig.text_value.clone();
                                    })
                                    .or_insert(FibexSignalAggregate {
                                        slot_id: fr.slot_id,
                                        frame_name: sig.frame_name,
                                        pdu_name: sig.pdu_name,
                                        signal_name: sig.signal_name,
                                        unit: sig.unit,
                                        sample_count: 1,
                                        min_physical: sig.physical,
                                        max_physical: sig.physical,
                                        last_physical: sig.physical,
                                        last_text: sig.text_value,
                                    });
                            }
                        }
                    }
                    if out.sample_flexray.len() < 128 {
                        out.sample_flexray.push(fr);
                    }
                }
                BlfItem::Lin(_) => {
                    out.lin_frames_count += 1;
                }
            }
            Ok(())
        })?;

        decoder.finish(&mut eth_cap, opts);
        if out.flexray_frames_count > 0 {
            out.flexray_schedule = Some(fr_tracker.finish());
        }
        out.fibex_signals = fibex_agg.into_values().collect();
        let e2e_rep = e2e.finish();
        if e2e_rep.protected_streams > 0 {
            out.e2e_audit = Some(e2e_rep);
        }
        out.secoc_audit = secoc.map(|v| v.finish());
        out.uds_transactions_count = eth_cap.uds_transactions.len();
        out.doip_packets_count = eth_cap.doip_packets.len();
        out.someip_packets_count = eth_cap.someip_packets.len();
        out.someip_sd_entries_count = eth_cap.someip_sd_entries.len();
        out.tls_sessions = eth_cap.tls_sessions;
        if !eth_cap.someip_sd_messages.is_empty() || !eth_cap.someip_packets.is_empty() {
            out.someip_sd_report = Some(analyze_someip_sd(
                &eth_cap.someip_sd_messages,
                &eth_cap.someip_packets,
                &eth_cap.someip_endpoints,
            ));
        }
        eth_cap.uds_transactions.truncate(128);
        eth_cap.doip_packets.truncate(128);
        eth_cap.someip_packets.truncate(128);
        out.sample_uds = eth_cap.uds_transactions;
        out.sample_doip = eth_cap.doip_packets;
        out.sample_someip = eth_cap.someip_packets;
        return Ok(out);
    }

    let bytes = zeus_core::read_bounded_file(path)?;
    let hint = path.file_name().and_then(|s| s.to_str());
    let cap = parse_capture_p6(&bytes, hint, opts)?;
    let mut fibex_agg: BTreeMap<(u16, String, String), FibexSignalAggregate> = BTreeMap::new();
    if let Some(fdb) = opts.fibex.as_ref() {
        for fr in &cap.flexray_frames {
            for sig in decode_flexray_frame_signals(fdb, fr) {
                let k = (fr.slot_id, sig.pdu_name.clone(), sig.signal_name.clone());
                fibex_agg
                    .entry(k)
                    .and_modify(|a| {
                        a.sample_count += 1;
                        a.min_physical = a.min_physical.min(sig.physical);
                        a.max_physical = a.max_physical.max(sig.physical);
                        a.last_physical = sig.physical;
                        a.last_text = sig.text_value.clone();
                    })
                    .or_insert(FibexSignalAggregate {
                        slot_id: fr.slot_id,
                        frame_name: sig.frame_name,
                        pdu_name: sig.pdu_name,
                        signal_name: sig.signal_name,
                        unit: sig.unit,
                        sample_count: 1,
                        min_physical: sig.physical,
                        max_physical: sig.physical,
                        last_physical: sig.physical,
                        last_text: sig.text_value,
                    });
            }
        }
    }
    let canfd_frames_count = cap.frames.iter().filter(|f| f.fd).count();
    Ok(StreamingBusAuditReport {
        format: cap.format,
        file_size_bytes,
        total_frames: cap.frames.len()
            + cap.canxl_frames.len()
            + cap.flexray_frames.len()
            + cap.lin_frames.len(),
        can_frames_count: cap.frames.len(),
        canfd_frames_count,
        canxl_frames_count: cap.canxl_frames.len(),
        flexray_frames_count: cap.flexray_frames.len(),
        lin_frames_count: cap.lin_frames.len(),
        ethernet_frames_count: cap.doip_packets.len()
            + cap.someip_packets.len()
            + cap.gptp_packets.len()
            + cap.avtp_packets.len(),
        uds_transactions_count: cap.uds_transactions.len(),
        doip_packets_count: cap.doip_packets.len(),
        someip_packets_count: cap.someip_packets.len(),
        someip_sd_entries_count: cap.someip_sd_entries.len(),
        mdf4: cap.mdf4,
        flexray_schedule: cap.flexray_schedule,
        fibex_signals: fibex_agg.into_values().collect(),
        someip_sd_report: cap.someip_sd_report,
        tls_sessions: cap.tls_sessions,
        secoc_audit: cap.secoc_audit,
        e2e_audit: cap.e2e_audit,
        sample_flexray: cap.flexray_frames.into_iter().take(128).collect(),
        sample_canxl: cap.canxl_frames.into_iter().take(128).collect(),
        sample_uds: cap.uds_transactions.into_iter().take(128).collect(),
        sample_doip: cap.doip_packets.into_iter().take(128).collect(),
        sample_someip: cap.someip_packets.into_iter().take(128).collect(),
    })
}

fn finalize_can_capture(format: &str, frames: Vec<CanFrame>) -> BusCapture {
    finalize_bus_capture(format, frames, Vec::new())
}

fn finalize_bus_capture(
    format: &str,
    frames: Vec<CanFrame>,
    lin_frames: Vec<LinFrame>,
) -> BusCapture {
    let isotp = reassemble_isotp(&frames);
    let uds_transactions = pair_uds_messages(&isotp);
    let mut capture = BusCapture {
        format: format.into(),
        frames,
        lin_frames,
        uds_transactions,
        ..Default::default()
    };
    decode_can(&mut capture, CalibrationCaptureOptions::default());
    decode_lin_diagnostics(&mut capture);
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

pub(super) fn pair_uds_messages(msgs: &[(f64, u32, u32, Vec<u8>)]) -> Vec<UdsTransaction> {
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
    fn blf_objects_span_compressed_containers() {
        use std::io::Write;

        let mut record = [0u8; 48];
        record[..4].copy_from_slice(b"LOBJ");
        record[4..6].copy_from_slice(&32u16.to_le_bytes());
        record[8..12].copy_from_slice(&48u32.to_le_bytes());
        record[12..16].copy_from_slice(&1u32.to_le_bytes());
        record[16..20].copy_from_slice(&2u32.to_le_bytes());
        record[24..32].copy_from_slice(&8000u64.to_le_bytes());
        record[32] = 1;
        record[35] = 2;
        record[36..40].copy_from_slice(&0x18ff_42a1u32.to_le_bytes());
        record[40..42].copy_from_slice(&[0x11, 0x22]);
        let mut file = vec![0u8; 144];
        file[..4].copy_from_slice(b"LOGG");
        file[4..8].copy_from_slice(&144u32.to_le_bytes());
        for chunk in [&record[..3], &record[3..30], &record[30..]] {
            let mut encoder = flate2::write::ZlibEncoder::new(Vec::new(), Default::default());
            encoder.write_all(chunk).unwrap();
            let compressed = encoder.finish().unwrap();
            file.extend_from_slice(b"LOBJ\x10\0\x01\0");
            file.extend_from_slice(&((32 + compressed.len()) as u32).to_le_bytes());
            file.extend_from_slice(&10u32.to_le_bytes());
            file.extend_from_slice(b"\x02\0\0\0\0\0\0\0");
            file.extend_from_slice(&(chunk.len() as u32).to_le_bytes());
            file.extend_from_slice(&[0; 4]);
            file.extend_from_slice(&compressed);
        }
        let capture = parse_blf(&file).unwrap();
        assert_eq!(capture.frames.len(), 1);
        assert_eq!(capture.frames[0].id, 0x18ff_42a1);
        assert_eq!(capture.frames[0].data, [0x11, 0x22]);
        file.pop();
        assert!(parse_blf(&file).is_err());
    }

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

    #[test]
    fn decodes_someip_sd_offer_service_with_ipv4_endpoint() {
        let mut sd_payload = Vec::new();
        sd_payload.extend_from_slice(&[0x80, 0x00, 0x00, 0x00]); // reboot flag
        sd_payload.extend_from_slice(&16u32.to_be_bytes()); // entries_len = 16
        // Entry: OfferService (0x01), idx1=0, idx2=0, nopts1=1 (0x10), sid=0x1234, iid=1, maj=1, ttl=3, min=0
        sd_payload.extend_from_slice(&[0x01, 0x00, 0x00, 0x10]);
        sd_payload.extend_from_slice(&0x1234u16.to_be_bytes());
        sd_payload.extend_from_slice(&1u16.to_be_bytes());
        sd_payload.extend_from_slice(&[1, 0, 0, 3]);
        sd_payload.extend_from_slice(&0u32.to_be_bytes());
        // Options: len=12, IPv4 endpoint (len=9, type=0x04, res=0, 10.0.0.5, res=0, proto=0x11 UDP, port=30501)
        sd_payload.extend_from_slice(&12u32.to_be_bytes());
        sd_payload.extend_from_slice(&9u16.to_be_bytes());
        sd_payload.extend_from_slice(&[0x04, 0x00, 10, 0, 0, 5, 0x00, 0x11]);
        sd_payload.extend_from_slice(&30501u16.to_be_bytes());

        let mut entries = Vec::new();
        decode_someip_sd(1.25, &sd_payload, &mut entries);
        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].entry_type_name, "OfferService");
        assert_eq!(entries[0].service_id, 0x1234);
        assert_eq!(entries[0].ipv4_endpoint.as_deref(), Some("10.0.0.5"));
        assert_eq!(entries[0].port, Some(30501));
        assert_eq!(entries[0].l4_proto.as_deref(), Some("udp"));
    }
}
