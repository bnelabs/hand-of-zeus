#![forbid(unsafe_code)]

//! `ISO 7816-4 APDU`, `GSMTAP SIM`, `USB CCID`, `BLE-APDU`, `eSIM SGP.22 RSP`
//! (`ASN.1 BER/DER`), and `3GPP TS 03.48 / ETSI TS 102.225` OTA SMS command-packet
//! dissector & auditor.

use crate::iot_proto::capture::{
    CaptureEvent, LINKTYPE_WIRESHARK_UPPER_PDU, stream_capture_file_with_events,
};
use crate::telecom::asn1::{BerClass, BerNode, parse_ber_tlv};
use crate::telecom::{parse_exported_pdu, parse_ip_transport, unwrap_link_to_ip};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;
use zeus_core::ByteSource;

const MAX_SAMPLE_APDUS: usize = 16_384;
const MAX_MALFORMED_SAMPLES: usize = 64;
const MAX_STREAM_FRAME_LEN: usize = 65_536;
const DP_WINDOW_LEN: usize = 262_144;
const DP_COMMIT_STRIDE: usize = 131_072;
const DP_COMMIT_LIMIT: usize = 65_536;

fn is_false(v: &bool) -> bool {
    !*v
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApduRecord {
    pub index: usize,
    pub cla: u8,
    pub ins: u8,
    pub ins_name: String,
    pub p1: u8,
    pub p2: u8,
    pub lc: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub extended_lc: Option<u16>,
    pub sw1: Option<u8>,
    pub sw2: Option<u8>,
    pub has_sgp22_rsp: bool,
    pub sgp22_tag: Option<String>,
    pub has_ota_0348: bool,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApduAuditFinding {
    pub rule_id: String,
    pub severity: String,
    pub index: usize,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct ApduAuditReport {
    pub target_path: String,
    pub format: String,
    pub total_packets: usize,
    pub apdu_count: usize,
    pub ins_counts: BTreeMap<String, usize>,
    pub sgp22_tags: BTreeMap<String, usize>,
    pub ota_0348_packets: usize,
    pub finding_count: usize,
    pub rule_counts: BTreeMap<String, usize>,
    pub findings: Vec<ApduAuditFinding>,
    pub sample_apdus: Vec<ApduRecord>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub sample_apdus_truncated: bool,
    #[serde(default)]
    pub malformed_count: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub malformed_samples: Vec<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct ParsedCommandApdu<'a> {
    cla: u8,
    ins: u8,
    p1: u8,
    p2: u8,
    lc: Option<usize>,
    is_extended: bool,
    cmd_data: &'a [u8],
    le: Option<usize>,
}

fn apdu_ins_name(ins: u8) -> &'static str {
    match ins {
        0x04 => "DEACTIVATE_FILE",
        0x10 => "TERMINAL_PROFILE",
        0x12 => "FETCH",
        0x14 => "TERMINAL_RESPONSE",
        0x20 => "VERIFY_CHV",
        0x24 => "CHANGE_CHV",
        0x26 => "DISABLE_CHV",
        0x28 => "ENABLE_CHV",
        0x2C => "UNBLOCK_CHV",
        0x47 => "GENERATE_ASYMMETRIC_KEY_PAIR",
        0x70 => "MANAGE_CHANNEL",
        0x82 => "EXTERNAL_AUTHENTICATE",
        0x84 => "GET_CHALLENGE",
        0x87 => "GENERAL_AUTHENTICATE",
        0x88 => "INTERNAL_AUTHENTICATE / RUN_GSM_ALGO",
        0xA2 => "SEEK",
        0xA4 => "SELECT",
        0xB0 => "READ_BINARY",
        0xB2 => "READ_RECORD",
        0xC0 => "GET_RESPONSE",
        0xC2 => "ENVELOPE",
        0xCA | 0xCB => "GET_DATA",
        0xD6 => "UPDATE_BINARY",
        0xDA | 0xDB => "PUT_DATA",
        0xDC => "UPDATE_RECORD",
        0xE2 => "STORE_DATA",
        0xF2 => "STATUS",
        _ => "APDU_CMD",
    }
}

#[inline]
fn is_valid_sw1(b: u8) -> bool {
    matches!(b, 0x61..=0x6F | 0x90..=0x9F)
}

#[inline]
fn is_invalid_ins(ins: u8) -> bool {
    matches!(ins, 0x60..=0x6F | 0x90..=0x9F)
}

#[inline]
fn is_case2_only_ins(ins: u8) -> bool {
    matches!(ins, 0x12 | 0x70 | 0x84 | 0xB0 | 0xB2 | 0xC0 | 0xCA | 0xF2)
}

fn is_known_iso_ins(ins: u8) -> bool {
    apdu_ins_name(ins) != "APDU_CMD"
}

fn parse_command_apdu(apdu: &[u8]) -> Option<ParsedCommandApdu<'_>> {
    if apdu.len() < 4 {
        return None;
    }
    let cla = apdu[0];
    let ins = apdu[1];
    let p1 = apdu[2];
    let p2 = apdu[3];
    if is_invalid_ins(ins) {
        return None;
    }
    match apdu.len() {
        4 => Some(ParsedCommandApdu {
            cla,
            ins,
            p1,
            p2,
            lc: None,
            is_extended: false,
            cmd_data: &[],
            le: None,
        }),
        5 => {
            let le = if apdu[4] == 0 {
                256
            } else {
                usize::from(apdu[4])
            };
            Some(ParsedCommandApdu {
                cla,
                ins,
                p1,
                p2,
                lc: None,
                is_extended: false,
                cmd_data: &[],
                le: Some(le),
            })
        }
        len if apdu[4] != 0 => {
            let lc = usize::from(apdu[4]);
            if len == 5 + lc {
                Some(ParsedCommandApdu {
                    cla,
                    ins,
                    p1,
                    p2,
                    lc: Some(lc),
                    is_extended: false,
                    cmd_data: &apdu[5..5 + lc],
                    le: None,
                })
            } else if len == 6 + lc {
                let le_raw = apdu[5 + lc];
                let le = if le_raw == 0 {
                    256
                } else {
                    usize::from(le_raw)
                };
                Some(ParsedCommandApdu {
                    cla,
                    ins,
                    p1,
                    p2,
                    lc: Some(lc),
                    is_extended: false,
                    cmd_data: &apdu[5..5 + lc],
                    le: Some(le),
                })
            } else {
                None
            }
        }
        len if len >= 7 => {
            let ext = usize::from(u16::from_be_bytes([apdu[5], apdu[6]]));
            if len == 7 {
                let le = if ext == 0 { 65_536 } else { ext };
                Some(ParsedCommandApdu {
                    cla,
                    ins,
                    p1,
                    p2,
                    lc: None,
                    is_extended: true,
                    cmd_data: &[],
                    le: Some(le),
                })
            } else {
                if ext == 0 {
                    return None;
                }
                if len == 7 + ext {
                    Some(ParsedCommandApdu {
                        cla,
                        ins,
                        p1,
                        p2,
                        lc: Some(ext),
                        is_extended: true,
                        cmd_data: &apdu[7..7 + ext],
                        le: None,
                    })
                } else if len == 9 + ext {
                    let raw_le = usize::from(u16::from_be_bytes([apdu[7 + ext], apdu[8 + ext]]));
                    let le = if raw_le == 0 { 65_536 } else { raw_le };
                    Some(ParsedCommandApdu {
                        cla,
                        ins,
                        p1,
                        p2,
                        lc: Some(ext),
                        is_extended: true,
                        cmd_data: &apdu[7..7 + ext],
                        le: Some(le),
                    })
                } else {
                    None
                }
            }
        }
        _ => None,
    }
}

fn find_sgp22_tag(node: &BerNode<'_>) -> Option<&'static str> {
    if node.class == BerClass::ContextSpecific {
        let tag_name = match node.tag {
            0x20 => Some("GetEuiccInfo1 (0xBF20)"),
            0x22 => Some("GetEuiccInfo2 (0xBF22)"),
            0x25 => Some("StoreMetadataRequest (0xBF25)"),
            0x28 => Some("ListNotification (0xBF28)"),
            0x2B => Some("RetrieveNotificationsList (0xBF2B)"),
            0x2D => Some("GetProfilesInfo (0xBF2D)"),
            0x2E => Some("AuthenticateServer (0xBF2E)"),
            0x2F => Some("NotificationMetadata (0xBF2F)"),
            0x30 => Some("RemoveNotificationFromList (0xBF30)"),
            0x31 => Some("EnableProfile (0xBF31)"),
            0x32 => Some("DisableProfile (0xBF32)"),
            0x33 => Some("DeleteProfile (0xBF33)"),
            0x36 => Some("BoundProfilePackage (0xBF36)"),
            0x37 => Some("ProfileInstallationResult (0xBF37)"),
            0x38 => Some("PrepareDownload (0xBF38)"),
            0x3E => Some("GetEuiccData (0xBF3E)"),
            _ => None,
        };
        if let Some(t) = tag_name {
            return Some(t);
        }
    }
    for ch in &node.children {
        if let Some(t) = find_sgp22_tag(ch) {
            return Some(t);
        }
    }
    None
}

fn inspect_ota_0348_command(data: &[u8], pkt_idx: usize, rep: &mut ApduAuditReport) -> bool {
    // 3GPP TS 03.48 / ETSI TS 102.225 SMS-PP Command Packet:
    // Accepts either leading IEI/UDHI `[0x70, len]` or raw `CPL[2], CHL[1], SPI[2], KIc[1], KID[1], TAR[3], CNTR[5], PCNTR[1]` (min 16B)
    let packet = if data.first() == Some(&0x70) && data.len() >= 18 {
        &data[2..]
    } else {
        data
    };
    if packet.len() < 16 {
        return false;
    }
    let cpl = usize::from(u16::from_be_bytes([packet[0], packet[1]]));
    let chl = usize::from(packet[2]);
    // CHL in TS 03.48 is typically 0x0D (13) .. 0x15; CPL <= packet.len() - 2
    if !(13..=48).contains(&chl) || cpl < chl + 1 || cpl + 2 > packet.len() {
        return false;
    }
    let spi0 = packet[3];
    let kic = packet[5];
    let _kid = packet[6];
    let tar = [packet[7], packet[8], packet[9]];
    let cntr = &packet[10..15];
    rep.ota_0348_packets += 1;

    let mut add_finding = |rule: &str, sev: &str, detail: String| {
        *rep.rule_counts.entry(rule.to_string()).or_default() += 1;
        rep.findings.push(ApduAuditFinding {
            rule_id: rule.to_string(),
            severity: sev.to_string(),
            index: pkt_idx,
            detail,
        });
    };

    // SPI0 bits: [1:0]=security (00 none, 01 RC, 10 CC, 11 DS), bit2=ciphering, bits[4:3]=counter mode
    let integrity_mode = spi0 & 0x03;
    let cipher_on = (spi0 & 0x04) != 0;
    let counter_mode = (spi0 >> 3) & 0x03;
    if integrity_mode == 0 || !cipher_on {
        add_finding(
            "OTA_0348_NO_INTEGRITY_OR_CIPHER",
            "Critical",
            format!(
                "TS 03.48 OTA TAR={:02x}{:02x}{:02x} uses weak SPI=0x{:02x} (integrity={integrity_mode}, cipher={cipher_on})",
                tar[0], tar[1], tar[2], spi0
            ),
        );
    }
    // KIc bits [1:0]: 1=DES, 2=AES, 3=3DES (in TS 102.225 alg coding 0x01=DES)
    if (kic & 0x03) == 1 && (kic & 0x0C) == 0 {
        add_finding(
            "OTA_0348_WEAK_DES_KIC",
            "High",
            format!(
                "TS 03.48 OTA TAR={:02x}{:02x}{:02x} specifies single-DES KIc=0x{kic:02x}",
                tar[0], tar[1], tar[2]
            ),
        );
    }
    if counter_mode == 0 || cntr.iter().all(|&b| b == 0) {
        add_finding(
            "OTA_0348_NO_REPLAY_COUNTER",
            "High",
            format!(
                "TS 03.48 OTA TAR={:02x}{:02x}{:02x} lacks anti-replay counter protection (counter_mode={counter_mode})",
                tar[0], tar[1], tar[2]
            ),
        );
    }
    true
}

fn record_malformed(rep: &mut ApduAuditReport, detail: String) {
    rep.malformed_count += 1;
    if rep.malformed_samples.len() < MAX_MALFORMED_SAMPLES {
        rep.malformed_samples.push(detail);
    }
}

fn scan_sgp22_ber(data: &[u8]) -> Option<&'static str> {
    if data.is_empty() {
        return None;
    }
    let (node, _) = parse_ber_tlv(data).ok()?;
    find_sgp22_tag(&node)
}

fn record_apdu(
    pkt_idx: usize,
    parsed: &ParsedCommandApdu<'_>,
    resp: Option<&[u8]>,
    rep: &mut ApduAuditReport,
) -> Option<usize> {
    let (resp_data, sw1, sw2) = match resp {
        Some(r) if r.len() >= 2 => (
            &r[..r.len() - 2],
            Some(r[r.len() - 2]),
            Some(r[r.len() - 1]),
        ),
        _ => (&[][..], None, None),
    };

    *rep.ins_counts
        .entry(format!("0x{:02x}", parsed.ins))
        .or_default() += 1;
    rep.apdu_count += 1;

    let mut has_sgp22 = false;
    let mut sgp22_tag = None;
    let mut has_ota = false;
    let data = parsed.cmd_data;
    if !data.is_empty() {
        if (parsed.ins == 0xC2 || parsed.ins == 0xE2 || data.first() == Some(&0xBF))
            && let Some(tag_label) = scan_sgp22_ber(data)
        {
            has_sgp22 = true;
            sgp22_tag = Some(tag_label.to_string());
            *rep.sgp22_tags.entry(tag_label.to_string()).or_default() += 1;
        }
        if parsed.ins == 0xC2 {
            if let Some(pos_70) = data.windows(2).position(|w| w[0] == 0x70) {
                has_ota = inspect_ota_0348_command(&data[pos_70..], pkt_idx, rep);
            } else {
                has_ota = inspect_ota_0348_command(data, pkt_idx, rep);
            }
        }
    }
    if !has_sgp22
        && resp_data.first() == Some(&0xBF)
        && let Some(tag_label) = scan_sgp22_ber(resp_data)
    {
        has_sgp22 = true;
        sgp22_tag = Some(tag_label.to_string());
        *rep.sgp22_tags.entry(tag_label.to_string()).or_default() += 1;
    }

    let lc = parsed.lc.and_then(|v| u8::try_from(v).ok());
    let extended_lc = if parsed.is_extended {
        parsed.lc.and_then(|v| u16::try_from(v).ok())
    } else {
        None
    };

    if rep.sample_apdus.len() < MAX_SAMPLE_APDUS {
        let idx = rep.sample_apdus.len();
        rep.sample_apdus.push(ApduRecord {
            index: pkt_idx,
            cla: parsed.cla,
            ins: parsed.ins,
            ins_name: apdu_ins_name(parsed.ins).to_string(),
            p1: parsed.p1,
            p2: parsed.p2,
            lc,
            extended_lc,
            sw1,
            sw2,
            has_sgp22_rsp: has_sgp22,
            sgp22_tag,
            has_ota_0348: has_ota,
        });
        Some(idx)
    } else {
        rep.sample_apdus_truncated = true;
        None
    }
}

fn attach_response_to_pending(
    pending: &mut Option<Option<usize>>,
    resp: &[u8],
    rep: &mut ApduAuditReport,
) {
    let Some(sample_slot) = pending.take() else {
        return;
    };
    if resp.len() < 2 {
        return;
    }
    let resp_data = &resp[..resp.len() - 2];
    let sw1 = resp[resp.len() - 2];
    let sw2 = resp[resp.len() - 1];
    let sgp_label = if resp_data.first() == Some(&0xBF) {
        scan_sgp22_ber(resp_data)
    } else {
        None
    };

    if let Some(sample_idx) = sample_slot
        && let Some(rec) = rep.sample_apdus.get_mut(sample_idx)
    {
        rec.sw1 = Some(sw1);
        rec.sw2 = Some(sw2);
        if !rec.has_sgp22_rsp
            && let Some(label) = sgp_label
        {
            rec.has_sgp22_rsp = true;
            rec.sgp22_tag = Some(label.to_string());
            *rep.sgp22_tags.entry(label.to_string()).or_default() += 1;
        }
    } else if let Some(label) = sgp_label {
        *rep.sgp22_tags.entry(label.to_string()).or_default() += 1;
    }
}

fn process_gsmtap_sim_apdu(pkt_idx: usize, frame: &[u8], rep: &mut ApduAuditReport) {
    if frame.len() < 4 {
        record_malformed(
            rep,
            format!(
                "packet {pkt_idx}: GSMTAP SIM APDU too short ({}B)",
                frame.len()
            ),
        );
        return;
    }
    if frame.len() >= 6 && is_valid_sw1(frame[frame.len() - 2]) {
        let body = &frame[..frame.len() - 2];
        let sw = &frame[frame.len() - 2..];
        let cla = body[0];
        let ins = body[1];
        let p1 = body[2];
        let p2 = body[3];
        if is_invalid_ins(ins) {
            record_malformed(
                rep,
                format!("packet {pkt_idx}: GSMTAP SIM invalid INS=0x{ins:02x}"),
            );
            return;
        }
        let (lc, is_extended, cmd_data, resp): (Option<usize>, bool, &[u8], Option<&[u8]>) =
            if body.len() <= 5 {
                (None, false, &[], Some(sw))
            } else {
                let p3 = usize::from(body[4]);
                let after_p3 = &body[5..];
                if is_case2_only_ins(ins) {
                    (None, false, &[], Some(&frame[5..]))
                } else if p3 != 0 && after_p3.len() == p3 {
                    (Some(p3), false, after_p3, Some(sw))
                } else if p3 != 0 && after_p3.len() > p3 {
                    (Some(p3), false, &after_p3[..p3], Some(&frame[5 + p3..]))
                } else if p3 == 0 && body.len() >= 7 {
                    let ext_lc = usize::from(u16::from_be_bytes([body[5], body[6]]));
                    if ext_lc > 0 && 7 + ext_lc <= body.len() {
                        (
                            Some(ext_lc),
                            true,
                            &body[7..7 + ext_lc],
                            Some(&frame[7 + ext_lc..]),
                        )
                    } else {
                        (None, false, &[], Some(&frame[5..]))
                    }
                } else {
                    (None, false, &[], Some(sw))
                }
            };
        let parsed = ParsedCommandApdu {
            cla,
            ins,
            p1,
            p2,
            lc,
            is_extended,
            cmd_data,
            le: None,
        };
        record_apdu(pkt_idx, &parsed, resp, rep);
    } else if let Some(parsed) = parse_command_apdu(frame) {
        record_apdu(pkt_idx, &parsed, None, rep);
    } else {
        record_malformed(
            rep,
            format!(
                "packet {pkt_idx}: invalid GSMTAP SIM APDU ({}B)",
                frame.len()
            ),
        );
    }
}

fn is_printable_text(data: &[u8]) -> bool {
    if data.is_empty() || data.contains(&0x00) {
        return false;
    }
    let Ok(s) = std::str::from_utf8(data) else {
        return false;
    };
    s.chars()
        .all(|c| !c.is_control() || matches!(c, '\t' | '\n' | '\r' | '\x0c'))
}

fn decode_hex_str(s: &str) -> Option<Vec<u8>> {
    if s.is_empty() || !s.len().is_multiple_of(2) || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        let hi = hex_nibble(bytes[i])?;
        let lo = hex_nibble(bytes[i + 1])?;
        out.push((hi << 4) | lo);
        i += 2;
    }
    Some(out)
}

#[inline]
fn hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn strip_trailing_comment(s: &str) -> &str {
    let mut end = s.len();
    for marker in ["//", "#", ";"] {
        if let Some(pos) = s.find(marker) {
            end = end.min(pos);
        }
    }
    s[..end].trim()
}

fn parse_hex_payload(raw: &str, require_digit_if_single_word: bool) -> Option<Vec<u8>> {
    let cleaned = strip_trailing_comment(raw);
    if cleaned.is_empty() {
        return None;
    }
    // Trim trailing parenthetical/bracket annotation if separated by whitespace
    let cleaned = if let Some(pos) = cleaned.find(['(', '[']) {
        cleaned[..pos].trim()
    } else {
        cleaned
    };
    if cleaned.is_empty() {
        return None;
    }
    let tokens: Vec<&str> = cleaned
        .split(|c: char| c.is_ascii_whitespace() || matches!(c, ':' | ',' | '-'))
        .filter(|t| !t.is_empty())
        .collect();
    if tokens.is_empty() {
        return None;
    }
    if tokens.len() == 1 {
        let tok = tokens[0]
            .strip_prefix("0x")
            .or_else(|| tokens[0].strip_prefix("0X"))
            .unwrap_or(tokens[0]);
        if require_digit_if_single_word && !tok.bytes().any(|b| b.is_ascii_digit()) {
            return None;
        }
        return decode_hex_str(tok);
    }
    let mut out = Vec::with_capacity(tokens.len() * 2);
    for tok in tokens {
        let t = tok
            .strip_prefix("0x")
            .or_else(|| tok.strip_prefix("0X"))
            .unwrap_or(tok);
        if t.len() == 2 {
            out.extend_from_slice(&decode_hex_str(t)?);
        } else {
            return None;
        }
    }
    Some(out)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Direction {
    Command,
    Response,
}

fn match_directional_marker(line: &str) -> Option<(Direction, &str)> {
    // Check arrow markers anywhere on a log line (e.g., "... APDU -> 00 a4 ...")
    for (marker, dir) in [
        ("->", Direction::Command),
        ("<-", Direction::Response),
        (">>", Direction::Command),
        ("<<", Direction::Response),
    ] {
        if let Some(pos) = line.find(marker) {
            let after = line[pos + marker.len()..].trim();
            if !after.is_empty() {
                return Some((dir, after));
            }
        }
    }

    // Check textual prefixes at start of line (case-insensitive)
    let trimmed = line.trim_start();
    let lower = trimmed.to_ascii_lowercase();
    for (prefix, dir) in [
        ("c-apdu:", Direction::Command),
        ("capdu:", Direction::Command),
        ("tx:", Direction::Command),
        ("cmd:", Direction::Command),
        ("send:", Direction::Command),
        ("c-apdu ", Direction::Command),
        ("tx ", Direction::Command),
        ("r-apdu:", Direction::Response),
        ("rapdu:", Direction::Response),
        ("rx:", Direction::Response),
        ("rsp:", Direction::Response),
        ("resp:", Direction::Response),
        ("recv:", Direction::Response),
        ("r-apdu ", Direction::Response),
        ("rx ", Direction::Response),
    ] {
        if lower.starts_with(prefix) {
            let after = trimmed[prefix.len()..].trim();
            if !after.is_empty() {
                return Some((dir, after));
            }
        }
    }
    None
}

#[inline]
fn is_ccid_cmd_type(b: u8) -> bool {
    matches!(
        b,
        0x61 | 0x62 | 0x63 | 0x65 | 0x6A | 0x6B | 0x6C | 0x6D | 0x6F | 0x73
    )
}

#[inline]
fn is_ccid_rsp_type(b: u8) -> bool {
    matches!(b, 0x80..=0x84)
}

#[inline]
fn is_ble_tlv_type(b: u8) -> bool {
    matches!(b, 0x02 | 0x03 | 0x04 | 0x05 | 0x07)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum TransportFrameKind {
    Ccid,
    BleTlv,
}

struct ExtractedFrame {
    kind: TransportFrameKind,
    frame_type: u8,
    payload: Vec<u8>,
}

fn stream_drains_cleanly(data: &[u8]) -> bool {
    if data.is_empty() {
        return false;
    }
    let mut pos = 0usize;
    let mut frames = 0usize;
    while pos < data.len() {
        let b0 = data[pos];
        if is_ccid_cmd_type(b0) {
            if data.len() - pos < 10 {
                return false;
            }
            let len =
                u32::from_le_bytes([data[pos + 1], data[pos + 2], data[pos + 3], data[pos + 4]])
                    as usize;
            if len > MAX_STREAM_FRAME_LEN || data.len() - pos < 10 + len {
                return false;
            }
            pos += 10 + len;
            frames += 1;
        } else if is_ble_tlv_type(b0) {
            if data.len() - pos < 3 {
                return false;
            }
            let len = usize::from(u16::from_le_bytes([data[pos + 1], data[pos + 2]]));
            if data.len() - pos < 3 + len {
                return false;
            }
            pos += 3 + len;
            frames += 1;
        } else {
            return false;
        }
    }
    frames > 0 && pos == data.len()
}

fn looks_like_transport_header(data: &[u8]) -> bool {
    let Some(&b0) = data.first() else {
        return false;
    };
    if is_ccid_cmd_type(b0) {
        if data.len() < 10 {
            return true;
        }
        let len = u32::from_le_bytes([data[1], data[2], data[3], data[4]]) as usize;
        return len <= MAX_STREAM_FRAME_LEN;
    }
    if is_ble_tlv_type(b0) {
        if data.len() < 3 {
            return true;
        }
        let len = usize::from(u16::from_le_bytes([data[1], data[2]]));
        return len <= MAX_STREAM_FRAME_LEN;
    }
    false
}

fn drain_transport_frames(buf: &mut Vec<u8>) -> Vec<ExtractedFrame> {
    let mut frames = Vec::new();
    let mut pos = 0usize;
    while pos < buf.len() {
        let b0 = buf[pos];
        if is_ccid_cmd_type(b0) {
            if buf.len() - pos < 10 {
                break;
            }
            let dw_len =
                u32::from_le_bytes([buf[pos + 1], buf[pos + 2], buf[pos + 3], buf[pos + 4]])
                    as usize;
            if dw_len > MAX_STREAM_FRAME_LEN {
                pos += 1;
                continue;
            }
            if buf.len() - pos < 10 + dw_len {
                break;
            }
            frames.push(ExtractedFrame {
                kind: TransportFrameKind::Ccid,
                frame_type: b0,
                payload: buf[pos + 10..pos + 10 + dw_len].to_vec(),
            });
            pos += 10 + dw_len;
        } else if is_ble_tlv_type(b0) {
            if buf.len() - pos < 3 {
                break;
            }
            let tlen = usize::from(u16::from_le_bytes([buf[pos + 1], buf[pos + 2]]));
            if buf.len() - pos < 3 + tlen {
                break;
            }
            frames.push(ExtractedFrame {
                kind: TransportFrameKind::BleTlv,
                frame_type: b0,
                payload: buf[pos + 3..pos + 3 + tlen].to_vec(),
            });
            pos += 3 + tlen;
        } else {
            pos += 1;
        }
    }
    buf.drain(..pos);
    frames
}

fn unwrap_transport_responses(raw: &[u8]) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let b0 = raw[pos];
        if is_ccid_rsp_type(b0) && raw.len() - pos >= 10 {
            let rlen = u32::from_le_bytes([raw[pos + 1], raw[pos + 2], raw[pos + 3], raw[pos + 4]])
                as usize;
            if rlen <= MAX_STREAM_FRAME_LEN && raw.len() - pos >= 10 + rlen {
                out.push(raw[pos + 10..pos + 10 + rlen].to_vec());
                pos += 10 + rlen;
                continue;
            }
        }
        if is_ble_tlv_type(b0) && raw.len() - pos >= 3 {
            let rlen = usize::from(u16::from_le_bytes([raw[pos + 1], raw[pos + 2]]));
            if raw.len() - pos >= 3 + rlen {
                out.push(raw[pos + 3..pos + 3 + rlen].to_vec());
                pos += 3 + rlen;
                continue;
            }
        }
        break;
    }
    out
}

fn reassemble_chunked_response(rsp_bytes_list: &[Vec<u8>]) -> Vec<u8> {
    let mut out = Vec::new();
    for tb in rsp_bytes_list {
        if tb.len() >= 2 && tb[0] >= 1 && tb[1] >= 1 && tb[1] <= tb[0] {
            out.extend_from_slice(&tb[2..]);
        } else {
            out.extend_from_slice(tb);
        }
    }
    out
}

fn looks_like_chunked_write(cmd: &[u8], rsp_list: Option<&[Vec<u8>]>, chunk_active: bool) -> bool {
    if chunk_active {
        return true;
    }
    if cmd.len() < 2 {
        return false;
    }
    let tot = cmd[0];
    let seq = cmd[1];
    if tot == 0 || seq == 0 || seq > tot {
        return false;
    }
    if tot >= 2 && seq == 1 && rsp_list.is_none() {
        return !looks_like_transport_header(cmd) && parse_command_apdu(cmd).is_none();
    }
    if tot == 1
        && seq == 1
        && parse_command_apdu(&cmd[2..]).is_some()
        && let Some(chunks) = rsp_list
    {
        return !chunks.is_empty()
            && chunks
                .iter()
                .all(|c| c.len() >= 2 && c[0] >= 1 && c[1] >= 1 && c[1] <= c[0]);
    }
    false
}

fn parse_text_apdu_log(text: &str, rep: &mut ApduAuditReport) -> Result<(), String> {
    let text = text.strip_prefix('\u{FEFF}').unwrap_or(text);
    let mut trace_frames = 0usize;
    let mut pending_dir: Option<Option<usize>> = None;
    let mut w_chunked_mode = false;
    let mut w_stream_buf: Vec<u8> = Vec::new();
    let mut w_chunk_buf: Vec<u8> = Vec::new();
    let mut w_chunk_total: u8 = 0;
    let mut w_chunk_next: u8 = 1;

    let reset_w_state =
        |stream_buf: &mut Vec<u8>, chunk_buf: &mut Vec<u8>, tot: &mut u8, next: &mut u8| {
            stream_buf.clear();
            chunk_buf.clear();
            *tot = 0;
            *next = 1;
        };

    for (line_idx, raw_line) in text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty()
            || line.starts_with('#')
            || line.starts_with("//")
            || line.starts_with(';')
        {
            continue;
        }

        // Control lines separating transport sessions
        let mut parts = line.split_whitespace();
        let first = parts.next().unwrap_or("");
        match first {
            "connect" => {
                w_chunked_mode = parts.next() == Some("1");
                reset_w_state(
                    &mut w_stream_buf,
                    &mut w_chunk_buf,
                    &mut w_chunk_total,
                    &mut w_chunk_next,
                );
                continue;
            }
            "atr" | "mtu" | "disconnect" => {
                reset_w_state(
                    &mut w_stream_buf,
                    &mut w_chunk_buf,
                    &mut w_chunk_total,
                    &mut w_chunk_next,
                );
                continue;
            }
            _ => {}
        }

        // Inline `w <cmd_hex> <resp_hex_tokens_or_->` trace format
        if first == "w" {
            let Some(cmd_hex) = parts.next() else {
                continue;
            };
            let rest: Vec<&str> = parts.collect();
            if rest.is_empty() {
                continue;
            }
            let Some(cmd_bytes) = decode_hex_str(cmd_hex) else {
                continue;
            };
            let rsp_tokens: Option<Vec<Vec<u8>>> = if rest == ["-"] {
                None
            } else {
                let mut decoded = Vec::with_capacity(rest.len());
                let mut ok = true;
                for tok in &rest {
                    if let Some(b) = decode_hex_str(tok) {
                        decoded.push(b);
                    } else {
                        ok = false;
                        break;
                    }
                }
                if !ok {
                    continue;
                }
                Some(decoded)
            };

            let chunk_active = w_chunked_mode || !w_chunk_buf.is_empty();
            if looks_like_chunked_write(&cmd_bytes, rsp_tokens.as_deref(), chunk_active) {
                let line_no = line_idx + 1;
                if cmd_bytes.len() < 2 {
                    record_malformed(
                        rep,
                        format!("line {line_no}: bad chunk header ({}B)", cmd_bytes.len()),
                    );
                    w_chunk_buf.clear();
                    w_chunk_total = 0;
                    w_chunk_next = 1;
                    continue;
                }
                let tot = cmd_bytes[0];
                let seq = cmd_bytes[1];
                if tot == 0 || seq == 0 || seq > tot {
                    record_malformed(
                        rep,
                        format!("line {line_no}: invalid chunk sequence ({tot}/{seq})"),
                    );
                    w_chunk_buf.clear();
                    w_chunk_total = 0;
                    w_chunk_next = 1;
                    continue;
                }
                if seq == 1 {
                    w_chunk_buf.clear();
                    w_chunk_buf.extend_from_slice(&cmd_bytes[2..]);
                    w_chunk_total = tot;
                    w_chunk_next = 2;
                } else if tot == w_chunk_total && seq == w_chunk_next {
                    w_chunk_buf.extend_from_slice(&cmd_bytes[2..]);
                    w_chunk_next = w_chunk_next.saturating_add(1);
                } else {
                    record_malformed(
                        rep,
                        format!("line {line_no}: out-of-order chunk ({tot}/{seq})"),
                    );
                    w_chunk_buf.clear();
                    w_chunk_total = 0;
                    w_chunk_next = 1;
                    continue;
                }
                if w_chunk_next > w_chunk_total {
                    let rsp_joined = rsp_tokens.as_deref().map(reassemble_chunked_response);
                    if let Some(parsed) = parse_command_apdu(&w_chunk_buf) {
                        let resp_opt = rsp_joined.as_deref().filter(|r| r.len() >= 2);
                        record_apdu(line_idx, &parsed, resp_opt, rep);
                        trace_frames += 1;
                    } else {
                        record_malformed(
                            rep,
                            format!(
                                "line {line_no}: invalid chunked APDU ({}B)",
                                w_chunk_buf.len()
                            ),
                        );
                    }
                    w_chunk_buf.clear();
                    w_chunk_total = 0;
                    w_chunk_next = 1;
                }
                continue;
            }

            // Unframed inline `w <raw_apdu_hex> <raw_resp_hex>`
            if w_stream_buf.is_empty()
                && !looks_like_transport_header(&cmd_bytes)
                && let Some(parsed) = parse_command_apdu(&cmd_bytes)
            {
                let rsp_concat: Option<Vec<u8>> = rsp_tokens
                    .as_ref()
                    .map(|list| list.iter().flat_map(|b| b.iter().copied()).collect());
                let resp_opt = rsp_concat.as_deref().filter(|r| r.len() >= 2);
                record_apdu(line_idx, &parsed, resp_opt, rep);
                trace_frames += 1;
                continue;
            }

            // Generic stale-buffer resync when a complete new framed packet arrives with a response
            if !w_stream_buf.is_empty() && rsp_tokens.is_some() && stream_drains_cleanly(&cmd_bytes)
            {
                let mut combined = Vec::with_capacity(w_stream_buf.len() + cmd_bytes.len());
                combined.extend_from_slice(&w_stream_buf);
                combined.extend_from_slice(&cmd_bytes);
                if !stream_drains_cleanly(&combined) {
                    record_malformed(
                        rep,
                        format!(
                            "line {}: abandoned incomplete transport frame ({}B)",
                            line_idx + 1,
                            w_stream_buf.len()
                        ),
                    );
                    w_stream_buf.clear();
                }
            }

            w_stream_buf.extend_from_slice(&cmd_bytes);
            let frames = drain_transport_frames(&mut w_stream_buf);
            if !frames.is_empty() {
                let rsp_frames = rsp_tokens
                    .as_ref()
                    .map(|list| {
                        let joined: Vec<u8> = list.iter().flat_map(|b| b.iter().copied()).collect();
                        unwrap_transport_responses(&joined)
                    })
                    .unwrap_or_default();
                for (i, frame) in frames.iter().enumerate() {
                    let is_apdu_frame = (frame.kind == TransportFrameKind::BleTlv
                        && frame.frame_type == 0x04)
                        || (frame.kind == TransportFrameKind::Ccid && frame.frame_type == 0x6F);
                    if is_apdu_frame {
                        if let Some(parsed) = parse_command_apdu(&frame.payload) {
                            let resp_opt = rsp_frames
                                .get(i)
                                .map(Vec::as_slice)
                                .filter(|r| r.len() >= 2);
                            record_apdu(line_idx, &parsed, resp_opt, rep);
                            trace_frames += 1;
                        } else {
                            let kind_label = match frame.kind {
                                TransportFrameKind::BleTlv => "BLE-APDU",
                                TransportFrameKind::Ccid => "USB-CCID",
                            };
                            record_malformed(
                                rep,
                                format!(
                                    "line {}: invalid {kind_label} APDU ({}B)",
                                    line_idx + 1,
                                    frame.payload.len()
                                ),
                            );
                        }
                    }
                }
            }
            continue;
        }

        // Directional command/response markers
        if let Some((dir, after)) = match_directional_marker(line)
            && let Some(bytes) = parse_hex_payload(after, false)
        {
            match dir {
                Direction::Command => {
                    if let Some(parsed) = parse_command_apdu(&bytes) {
                        let slot = record_apdu(line_idx, &parsed, None, rep);
                        pending_dir = Some(slot);
                        trace_frames += 1;
                    } else {
                        record_malformed(
                            rep,
                            format!(
                                "line {}: invalid command APDU ({}B)",
                                line_idx + 1,
                                bytes.len()
                            ),
                        );
                    }
                }
                Direction::Response => {
                    attach_response_to_pending(&mut pending_dir, &bytes, rep);
                    trace_frames += 1;
                }
            }
            continue;
        }

        // Plain hex lines (standalone APDU commands or paired 2-byte/full responses)
        if let Some(bytes) = parse_hex_payload(line, true) {
            if bytes.len() == 2 && is_valid_sw1(bytes[0]) && pending_dir.is_some() {
                attach_response_to_pending(&mut pending_dir, &bytes, rep);
                trace_frames += 1;
            } else if let Some(parsed) = parse_command_apdu(&bytes) {
                let slot = record_apdu(line_idx, &parsed, None, rep);
                pending_dir = Some(slot);
                trace_frames += 1;
            } else if bytes.len() > 2
                && is_valid_sw1(bytes[bytes.len() - 2])
                && pending_dir.is_some()
            {
                attach_response_to_pending(&mut pending_dir, &bytes, rep);
                trace_frames += 1;
            }
        }
    }

    if rep.apdu_count == 0 && rep.ota_0348_packets == 0 {
        return Err("Input appears to be plain text with no valid APDU hex trace entries.".into());
    }
    rep.format = "Text APDU Log".into();
    rep.total_packets = trace_frames.max(rep.apdu_count);
    rep.finding_count = rep.findings.len();
    Ok(())
}

fn score_apdu_candidate(parsed: &ParsedCommandApdu<'_>, has_sw: bool, sw1: Option<u8>) -> i64 {
    // Negative base cost per command penalizes fragmenting a single long
    // data-bearing APDU into many bogus 4-byte records.
    let mut score: i64 = -40;
    if is_known_iso_ins(parsed.ins) {
        score += 40;
    }
    if parsed.cla == 0x00 || parsed.cla == 0x80 || parsed.cla == 0xA0 || (parsed.cla & 0xFC) == 0x80
    {
        score += 10;
    }
    match (parsed.is_extended, parsed.lc, parsed.le) {
        (true, Some(_), Some(_)) => score += 50,
        (true, Some(_), None) => score += 45,
        (false, Some(_), Some(_)) => score += 30,
        (false, Some(_), None) => score += 25,
        (false, None, Some(_)) => score += 10,
        (false, None, None) => score += 5,
        (true, None, Some(_)) => score -= 10,
        (true, None, None) => score -= 10,
    }
    if is_case2_only_ins(parsed.ins) && parsed.lc.is_some() {
        score -= 120;
    }
    if has_sw {
        if matches!(sw1, Some(0x90 | 0x61)) {
            score += 20;
        } else {
            score += 5;
        }
    }
    score
}

fn collect_step_candidates(src: &[u8], pos: usize) -> Vec<(usize, Option<usize>, i64)> {
    let rem = &src[pos..];
    if rem.len() < 4 || is_invalid_ins(rem[1]) {
        return Vec::new();
    }
    let mut cands = Vec::new();
    let mut lengths = Vec::with_capacity(6);
    lengths.push(4);
    if rem.len() >= 5 {
        lengths.push(5);
        if rem[4] != 0 {
            let lc = usize::from(rem[4]);
            if 5 + lc <= rem.len() {
                lengths.push(5 + lc);
            }
            if 6 + lc <= rem.len() {
                lengths.push(6 + lc);
            }
        } else if rem.len() >= 7 {
            let ext = usize::from(u16::from_be_bytes([rem[5], rem[6]]));
            lengths.push(7);
            if ext > 0 {
                if 7 + ext <= rem.len() {
                    lengths.push(7 + ext);
                }
                if 9 + ext <= rem.len() {
                    lengths.push(9 + ext);
                }
            }
        }
    }
    for cmd_len in lengths {
        if let Some(parsed) = parse_command_apdu(&rem[..cmd_len]) {
            let base = score_apdu_candidate(&parsed, false, None);
            cands.push((cmd_len, None, base));
            if cmd_len + 2 <= rem.len() && is_valid_sw1(rem[cmd_len]) {
                let sw_score = score_apdu_candidate(&parsed, true, Some(rem[cmd_len]));
                cands.push((cmd_len, Some(cmd_len + 2), sw_score));
            }
        }
    }
    cands
}

fn parse_binary_apdu_stream(src: &[u8], rep: &mut ApduAuditReport) {
    if src.len() >= 16 && inspect_ota_0348_command(src, 0, rep) {
        rep.format = "Raw APDU / 03.48 Trace".into();
        rep.total_packets = 1;
        rep.finding_count = rep.findings.len();
        return;
    }

    // Fast path: single standalone valid ISO 7816-4 command APDU, unless it looks
    // like a Case 2S command concatenated with more APDUs whose total matches `5 + Le`.
    let case2_ambiguous = src.len() > 5 && is_case2_only_ins(src[1]);
    if !case2_ambiguous && let Some(parsed) = parse_command_apdu(src) {
        record_apdu(0, &parsed, None, rep);
        rep.format = "Raw APDU / 03.48 Trace".into();
        rep.total_packets = 1;
        rep.finding_count = rep.findings.len();
        return;
    }

    // Sliding-window DP partitions consecutive ISO 7816-4 APDUs across raw
    // binary streams of any size without losing lookahead across boundaries.
    let n = src.len();
    let mut base = 0usize;
    let mut idx = 0usize;
    let mut dp: Vec<Option<(i64, usize, Option<usize>)>> = Vec::new();
    while base < n {
        let w_end = (base + DP_WINDOW_LEN).min(n);
        let win = &src[base..w_end];
        let wlen = win.len();
        let is_final = w_end == n;

        dp.clear();
        dp.resize(wlen + 1, None);
        dp[wlen] = Some((0, 0, None));
        if is_final {
            // Allow 1..=3 trailing unparseable bytes as a penalized terminal so a
            // corrupt tail does not warp valid preceding APDUs into bogus Case 1/2S splits.
            for tail_len in 1..=3usize {
                if wlen >= tail_len {
                    dp[wlen - tail_len] = Some((-15, 0, None));
                }
            }
        }
        for i in (0..wlen).rev() {
            if wlen - i < 4 {
                continue;
            }
            let cands = collect_step_candidates(win, i);
            let mut best: Option<(i64, usize, Option<usize>)> = None;
            for (cmd_len, sw_end, score) in cands {
                let next = i + sw_end.unwrap_or(cmd_len);
                if next <= i || next > wlen {
                    continue;
                }
                if let Some((tail_score, _, _)) = dp[next] {
                    let total = score + tail_score;
                    if best.is_none_or(|(b, _, _)| total > b) {
                        best = Some((total, cmd_len, sw_end));
                    }
                }
            }
            if best.is_none()
                && !is_final
                && i >= DP_COMMIT_STRIDE
                && base + i + 4 <= n
                && !collect_step_candidates(src, base + i).is_empty()
            {
                best = Some((0, 0, None));
            }
            dp[i] = best;
        }

        if dp[0].is_some() {
            let mut rel = 0usize;
            let mut emitted = 0usize;
            while rel < wlen && (is_final || rel < DP_COMMIT_LIMIT || emitted == 0) {
                let Some((_, cmd_len, sw_end)) = dp[rel] else {
                    break;
                };
                if cmd_len == 0 {
                    break;
                }
                if let Some(parsed) = parse_command_apdu(&win[rel..rel + cmd_len]) {
                    let resp = sw_end.map(|end| &win[rel + cmd_len..rel + end]);
                    record_apdu(idx, &parsed, resp, rep);
                    idx += 1;
                    emitted += 1;
                }
                let advance = sw_end.unwrap_or(cmd_len);
                if advance == 0 {
                    break;
                }
                rel += advance;
            }
            if rel == 0 || (is_final && rel < wlen) {
                base += rel;
                record_malformed(
                    rep,
                    format!(
                        "binary offset {base}: {} trailing unparseable bytes",
                        n - base
                    ),
                );
                break;
            }
            base += rel;
            continue;
        }

        // Legacy single-frame 6-byte `CLA INS P1 P2 SW1 SW2` fallback
        if base == 0 && n == 6 && !is_invalid_ins(src[1]) && is_valid_sw1(src[4]) {
            let parsed = ParsedCommandApdu {
                cla: src[0],
                ins: src[1],
                p1: src[2],
                p2: src[3],
                lc: None,
                is_extended: false,
                cmd_data: &[],
                le: None,
            };
            record_apdu(0, &parsed, Some(&src[4..6]), rep);
            base = n;
            break;
        }

        // Try one standalone greedy step before reporting trailing unparseable bytes.
        let mut cands = collect_step_candidates(win, 0);
        cands.sort_by(|a, b| {
            a.1.is_some()
                .cmp(&b.1.is_some())
                .then_with(|| b.2.cmp(&a.2))
        });
        if let Some((cmd_len, sw_end, _)) = cands.into_iter().next()
            && cmd_len > 0
            && let Some(parsed) = parse_command_apdu(&win[..cmd_len])
        {
            let resp = sw_end.map(|end| &win[cmd_len..end]);
            record_apdu(idx, &parsed, resp, rep);
            idx += 1;
            base += sw_end.unwrap_or(cmd_len);
            continue;
        }

        record_malformed(
            rep,
            format!(
                "binary offset {base}: {} trailing unparseable bytes",
                n - base
            ),
        );
        break;
    }
    let _ = base;

    rep.format = "Raw APDU / 03.48 Trace".into();
    rep.total_packets = rep.apdu_count.max(1);
    rep.finding_count = rep.findings.len();
}

/// Dissect and audit a `GSMTAP SIM` / `ISO 7816-4 APDU` / `USB CCID` / `BLE-APDU` /
/// `SGP.22` / `TS 03.48` capture, hex-text trace log, or raw binary stream.
pub fn dissect_and_audit_apdu_path(path: &Path) -> Result<ApduAuditReport, String> {
    let mut rep = ApduAuditReport {
        target_path: path.display().to_string(),
        ..Default::default()
    };

    let mut magic = [0u8; 6];
    let n = {
        use std::io::Read;
        let mut f =
            std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        f.read(&mut magic)
            .map_err(|e| format!("read {}: {e}", path.display()))?
    };
    let head = &magic[..n];
    let is_cap = head.starts_with(&[0x1F, 0x8B])
        || head.starts_with(&[0xD4, 0xC3, 0xB2, 0xA1])
        || head.starts_with(&[0xA1, 0xB2, 0xC3, 0xD4])
        || head.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]);

    if !is_cap {
        let src = ByteSource::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        if src.is_empty() {
            return Err("Input file is empty; no APDU data found.".into());
        }
        if is_printable_text(&src) {
            let text = std::str::from_utf8(&src)
                .map_err(|_| "Input appears to be invalid text with no APDU data.".to_string())?;
            parse_text_apdu_log(text, &mut rep)?;
            return Ok(rep);
        }
        parse_binary_apdu_stream(&src, &mut rep);
        return Ok(rep);
    }

    let mut pending_ccid: Option<Option<usize>> = None;
    let meta = stream_capture_file_with_events(path, |ev| {
        if let CaptureEvent::Packet(pkt) = ev {
            if pkt.link_type == LINKTYPE_WIRESHARK_UPPER_PDU
                && let Some((name, inner)) = parse_exported_pdu(&pkt.data)
            {
                let low = name.to_ascii_lowercase();
                if low.contains("response") || low.contains("bertlv") {
                    if let Some(tag_label) = scan_sgp22_ber(inner) {
                        *rep.sgp22_tags.entry(tag_label.to_string()).or_default() += 1;
                    }
                } else if low.contains("gsm_sim") || low.contains("iso7816") {
                    process_gsmtap_sim_apdu(pkt.index, inner, &mut rep);
                }
                return;
            }
            if let Some((etype, ip)) = unwrap_link_to_ip(pkt.link_type, &pkt.data)
                && let Some((ip_proto, sport, dport, l4)) = parse_ip_transport(etype, ip)
                && ip_proto == 17
                && (sport == 4729 || dport == 4729)
                && l4.len() >= 16
            {
                let hdr_len = usize::from(l4[1]).saturating_mul(4).max(16);
                let gtype = l4[2];
                // GSMTAP SIM sub_type at offset 12: 0 = APDU, 1 = ATR (skip ATR)
                let sim_sub_type = l4[12];
                if gtype == 0x04 && sim_sub_type == 0x00 && hdr_len < l4.len() {
                    process_gsmtap_sim_apdu(pkt.index, &l4[hdr_len..], &mut rep);
                }
            } else if !matches!(pkt.link_type, 1 | 101 | 113 | 228 | 229 | 276)
                && pkt.data.len() >= 10
            {
                // Raw USB CCID bulk frame header = 10 bytes
                let dw_len =
                    u32::from_le_bytes([pkt.data[1], pkt.data[2], pkt.data[3], pkt.data[4]])
                        as usize;
                let end = 10usize.saturating_add(dw_len).min(pkt.data.len());
                let payload = &pkt.data[10..end];
                match pkt.data[0] {
                    0x6F => {
                        if let Some(parsed) = parse_command_apdu(payload) {
                            pending_ccid = Some(record_apdu(pkt.index, &parsed, None, &mut rep));
                        } else {
                            record_malformed(
                                &mut rep,
                                format!(
                                    "packet {}: invalid USB-CCID APDU ({}B)",
                                    pkt.index,
                                    payload.len()
                                ),
                            );
                        }
                    }
                    0x80 => {
                        attach_response_to_pending(&mut pending_ccid, payload, &mut rep);
                    }
                    _ => {}
                }
            }
        }
    })?;
    rep.format = meta.format;
    rep.total_packets = meta.packet_count;
    rep.finding_count = rep.findings.len();
    Ok(rep)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};

    fn temp_file(name: &str, contents: &[u8]) -> PathBuf {
        static SEQ: AtomicU64 = AtomicU64::new(0);
        let id = SEQ.fetch_add(1, Ordering::Relaxed);
        let p = std::env::temp_dir().join(format!(
            "zeus_apdu_test_{}_{}_{}",
            std::process::id(),
            id,
            name
        ));
        fs::write(&p, contents).expect("write temp file");
        p
    }

    #[test]
    fn dissects_apdu_sgp22_and_audits_weak_ota_0348() {
        let mut rep = ApduAuditReport::default();
        // STORE_DATA APDU carrying StoreMetadataRequest (0xBF25) without response
        let sgp22 = [0xBF, 0x25, 0x04, 0x80, 0x02, 0x01, 0x02];
        let apdu_sgp22: Vec<u8> = [0x80, 0xE2, 0x00, 0x00, sgp22.len() as u8]
            .into_iter()
            .chain(sgp22)
            .collect();
        let parsed = parse_command_apdu(&apdu_sgp22).expect("valid Case 3S");
        record_apdu(0, &parsed, None, &mut rep);
        assert_eq!(rep.apdu_count, 1);
        assert_eq!(rep.sample_apdus[0].lc, Some(7));
        assert_eq!(rep.sample_apdus[0].sw1, None);
        assert_eq!(rep.sample_apdus[0].sw2, None);
        assert_eq!(
            rep.sgp22_tags.get("StoreMetadataRequest (0xBF25)"),
            Some(&1)
        );

        // TS 03.48 command packet with SPI=0 (no RC/CC/cipher), KIc=1 (single DES), zero CNTR
        let ota = [
            0x00, 0x10, 0x0D, // CPL=16, CHL=13
            0x00, 0x00, // SPI
            0x01, 0x00, // KIc=1, KID=0
            0xB0, 0x00, 0x01, // TAR
            0x00, 0x00, 0x00, 0x00, 0x00, // CNTR=0
            0x00, 0x01, 0x02, // PCNTR + data
        ];
        assert!(inspect_ota_0348_command(&ota, 1, &mut rep));
        assert!(
            rep.rule_counts
                .contains_key("OTA_0348_NO_INTEGRITY_OR_CIPHER")
        );
        assert!(rep.rule_counts.contains_key("OTA_0348_WEAK_DES_KIC"));
        assert!(rep.rule_counts.contains_key("OTA_0348_NO_REPLAY_COUNTER"));
    }

    #[test]
    fn parses_directional_arrow_apdu_log_cases_and_pairing() {
        let log = "\
Timestamp                       Thread     Type        Activity             PID    TTL
2026-04-08 20:30:20.100000+0200 0x1  Default  0x1  100  0  reader: APDU -> 00 f7 00 9b
2026-04-08 20:30:20.101000+0200 0x1  Default  0x1  100  0  reader: APDU <- 01 01 90 00
2026-04-08 20:30:20.102000+0200 0x1  Default  0x1  100  0  reader: APDU -> 00 ca df 30 05
2026-04-08 20:30:20.103000+0200 0x1  Default  0x1  100  0  reader: APDU <- 6d 00
2026-04-08 20:30:20.104000+0200 0x1  Default  0x1  100  0  reader: APDU -> 00 a4 04 00 05 a0 00 00 03 08
2026-04-08 20:30:20.105000+0200 0x1  Default  0x1  100  0  reader: APDU <- 61 11
2026-04-08 20:30:20.106000+0200 0x1  Default  0x1  100  0  reader: APDU -> 00 c0 00 00 11
2026-04-08 20:30:20.107000+0200 0x1  Default  0x1  100  0  reader: APDU <- 01 02 90 00
2026-04-08 20:30:20.108000+0200 0x1  Default  0x1  100  0  reader: APDU -> 00 a4 04 00 05 a0 00 00 03 08 00
2026-04-08 20:30:20.109000+0200 0x1  Default  0x1  100  0  reader: APDU <- 6a 82
2026-04-08 20:30:20.110000+0200 0x1  Default  0x1  100  0  reader: APDU -> 00 cb 3f ff 00 00 05 5c 03 5f c1 02 00 00
2026-04-08 20:30:20.111000+0200 0x1  Default  0x1  100  0  reader: APDU <- 53 01 aa 90 00
";
        let path = temp_file("arrow.log", log.as_bytes());
        let rep = dissect_and_audit_apdu_path(&path).expect("parse arrow log");
        let _ = fs::remove_file(&path);

        assert_eq!(rep.format, "Text APDU Log");
        assert_eq!(rep.apdu_count, 6);
        // Case 1 proprietary INS 0xF7 stays APDU_CMD
        assert_eq!(rep.sample_apdus[0].ins, 0xF7);
        assert_eq!(rep.sample_apdus[0].ins_name, "APDU_CMD");
        assert_eq!(rep.sample_apdus[0].lc, None);
        assert_eq!(
            (rep.sample_apdus[0].sw1, rep.sample_apdus[0].sw2),
            (Some(0x90), Some(0x00))
        );
        // Case 2S GET_DATA: Le=0x05 must NOT be reported as lc
        assert_eq!(rep.sample_apdus[1].ins_name, "GET_DATA");
        assert_eq!(rep.sample_apdus[1].lc, None);
        assert_eq!(
            (rep.sample_apdus[1].sw1, rep.sample_apdus[1].sw2),
            (Some(0x6D), Some(0x00))
        );
        // Case 3S SELECT -> 61 11
        assert_eq!(rep.sample_apdus[2].lc, Some(5));
        assert_eq!(
            (rep.sample_apdus[2].sw1, rep.sample_apdus[2].sw2),
            (Some(0x61), Some(0x11))
        );
        // Case 2S GET_RESPONSE -> 90 00
        assert_eq!(rep.sample_apdus[3].ins_name, "GET_RESPONSE");
        assert_eq!(rep.sample_apdus[3].lc, None);
        assert_eq!(
            (rep.sample_apdus[3].sw1, rep.sample_apdus[3].sw2),
            (Some(0x90), Some(0x00))
        );
        // Case 4S SELECT -> 6a 82
        assert_eq!(rep.sample_apdus[4].lc, Some(5));
        assert_eq!(
            (rep.sample_apdus[4].sw1, rep.sample_apdus[4].sw2),
            (Some(0x6A), Some(0x82))
        );
        // Case 4E extended GET_DATA
        assert_eq!(rep.sample_apdus[5].ins, 0xCB);
        assert_eq!(rep.sample_apdus[5].ins_name, "GET_DATA");
        assert_eq!(rep.sample_apdus[5].lc, Some(5));
        assert_eq!(rep.sample_apdus[5].extended_lc, Some(5));
        assert_eq!(
            (rep.sample_apdus[5].sw1, rep.sample_apdus[5].sw2),
            (Some(0x90), Some(0x00))
        );
    }

    #[test]
    fn parses_other_directional_markers_and_plain_hex_sw() {
        let log = "\
# Mixed directional markers and plain hex lines
TX: 00 70 00 00 01
RX: 01 90 00
>> 00 A4 04 00 07 A0 00 00 00 03 10 10
<< 61 10
C-APDU: 0084000008
R-APDU: 11223344556677889000
00 B0 00 00 04
90 00
";
        let path = temp_file("mixed.log", log.as_bytes());
        let rep = dissect_and_audit_apdu_path(&path).expect("parse mixed log");
        let _ = fs::remove_file(&path);

        assert_eq!(rep.apdu_count, 4);
        assert_eq!(rep.sample_apdus[0].ins_name, "MANAGE_CHANNEL");
        assert_eq!(rep.sample_apdus[0].lc, None);
        assert_eq!(rep.sample_apdus[0].sw1, Some(0x90));
        assert_eq!(rep.sample_apdus[1].ins_name, "SELECT");
        assert_eq!(rep.sample_apdus[1].lc, Some(7));
        assert_eq!(rep.sample_apdus[1].sw2, Some(0x10));
        assert_eq!(rep.sample_apdus[2].ins_name, "GET_CHALLENGE");
        assert_eq!(rep.sample_apdus[2].lc, None);
        assert_eq!(rep.sample_apdus[2].sw1, Some(0x90));
        assert_eq!(rep.sample_apdus[3].ins_name, "READ_BINARY");
        assert_eq!(rep.sample_apdus[3].lc, None);
        assert_eq!(rep.sample_apdus[3].sw1, Some(0x90));
    }

    #[test]
    fn parses_transport_framed_and_chunked_write_traces() {
        let log = "\
# Transport framing tests
connect 0 182
w 0206004553544B6D65 020000
w 030000 0304003B9A9680
w 0405000070000001 040300019000
w 040B0081E2910006BF3E035C015A 040800BF3E035C015A9000
connect 0 20
w 62000000000001000000 800200000000010000009000
w 65000000000002000000 81000000000002000000
w 63000000000003000000 81000000000003010000
w 6C000000000004000000 820200000000040100001100
w 6F05000000000500000081CA000000 800200000000050000009000
w 6F05000000000600000000A4040000 8000000000000641FE00
connect 1 20
w 020181E29100 -
w 020206BF3E035C015A 0201BF3E03 02025C015A9000
disconnect
";
        let path = temp_file("framed.txt", log.as_bytes());
        let rep = dissect_and_audit_apdu_path(&path).expect("parse framed trace");
        let _ = fs::remove_file(&path);

        assert_eq!(rep.format, "Text APDU Log");
        assert_eq!(rep.apdu_count, 5);
        assert_eq!(rep.sample_apdus[0].ins_name, "MANAGE_CHANNEL");
        assert_eq!(rep.sample_apdus[0].sw1, Some(0x90));
        assert_eq!(rep.sample_apdus[1].ins_name, "STORE_DATA");
        assert_eq!(rep.sample_apdus[1].lc, Some(6));
        assert_eq!(rep.sample_apdus[1].sw1, Some(0x90));
        assert_eq!(rep.sample_apdus[2].ins_name, "GET_DATA");
        assert_eq!(rep.sample_apdus[2].lc, None);
        assert_eq!(rep.sample_apdus[2].sw1, Some(0x90));
        // Empty CCID 0x80 response leaves sw1/sw2 as None
        assert_eq!(rep.sample_apdus[3].ins_name, "SELECT");
        assert_eq!(rep.sample_apdus[3].sw1, None);
        assert_eq!(rep.sample_apdus[3].sw2, None);
        // Chunked reassembly
        assert_eq!(rep.sample_apdus[4].ins_name, "STORE_DATA");
        assert_eq!(rep.sample_apdus[4].lc, Some(6));
        assert_eq!(rep.sample_apdus[4].sw1, Some(0x90));
    }

    #[test]
    fn parses_unframed_inline_write_trace() {
        let log = "w 00A4040007A0000000031010 6112\nw 00C0000012 AABB9000\n";
        let path = temp_file("unframed.txt", log.as_bytes());
        let rep = dissect_and_audit_apdu_path(&path).expect("parse unframed write");
        let _ = fs::remove_file(&path);

        assert_eq!(rep.apdu_count, 2);
        assert_eq!(rep.sample_apdus[0].ins, 0xA4);
        assert_eq!(rep.sample_apdus[0].lc, Some(7));
        assert_eq!(
            (rep.sample_apdus[0].sw1, rep.sample_apdus[0].sw2),
            (Some(0x61), Some(0x12))
        );
        assert_eq!(rep.sample_apdus[1].ins, 0xC0);
        assert_eq!(rep.sample_apdus[1].lc, None);
        assert_eq!(
            (rep.sample_apdus[1].sw1, rep.sample_apdus[1].sw2),
            (Some(0x90), Some(0x00))
        );
    }

    #[test]
    fn parses_multi_apdu_raw_binary_stream_with_extended_sgp22() {
        let mut stream = Vec::new();
        // 1. Case 1: MANAGE_CHANNEL
        stream.extend_from_slice(&[0x00, 0x70, 0x00, 0x00]);
        // 2. Case 2S: GET_CHALLENGE Le=8
        stream.extend_from_slice(&[0x00, 0x84, 0x00, 0x00, 0x08]);
        // 3. Case 3S: SELECT AID
        stream.extend_from_slice(&[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08]);
        // 4. Case 4S: VERIFY_CHV Lc=4 Le=0
        stream.extend_from_slice(&[0x00, 0x20, 0x00, 0x80, 0x04, 0x31, 0x32, 0x33, 0x34, 0x00]);
        // 5. Case 3E: ENVELOPE with Lc=261 (5B BER header + 256B value) carrying SGP.22 GetEuiccInfo2 (0xBF22)
        let mut ext_data = vec![0xBF, 0x22, 0x82, 0x01, 0x00, 0x04, 0x82, 0x00, 0xFC];
        ext_data.resize(261, 0xAA);
        let ext_len = ext_data.len() as u16;
        stream.extend_from_slice(&[
            0x80,
            0xC2,
            0x00,
            0x00,
            0x00,
            (ext_len >> 8) as u8,
            (ext_len & 0xFF) as u8,
        ]);
        stream.extend_from_slice(&ext_data);

        let path = temp_file("multi.bin", &stream);
        let rep = dissect_and_audit_apdu_path(&path).expect("parse binary stream");
        let _ = fs::remove_file(&path);

        assert_eq!(rep.format, "Raw APDU / 03.48 Trace");
        assert_eq!(rep.apdu_count, 5);
        assert_eq!(rep.sample_apdus[0].ins_name, "MANAGE_CHANNEL");
        assert_eq!(rep.sample_apdus[0].lc, None);
        assert_eq!(rep.sample_apdus[1].ins_name, "GET_CHALLENGE");
        assert_eq!(rep.sample_apdus[1].lc, None);
        assert_eq!(rep.sample_apdus[2].ins_name, "SELECT");
        assert_eq!(rep.sample_apdus[2].lc, Some(5));
        assert_eq!(rep.sample_apdus[3].ins_name, "VERIFY_CHV");
        assert_eq!(rep.sample_apdus[3].lc, Some(4));
        assert_eq!(rep.sample_apdus[4].ins_name, "ENVELOPE");
        assert_eq!(rep.sample_apdus[4].lc, None);
        assert_eq!(rep.sample_apdus[4].extended_lc, Some(261));
        assert_eq!(rep.sgp22_tags.get("GetEuiccInfo2 (0xBF22)"), Some(&1));
    }

    #[test]
    fn rejects_plain_text_without_valid_apdus() {
        for (name, body) in [
            (
                "prose.txt",
                "Timestamp Thread Type\nThis is ordinary English prose describing a system log.\n",
            ),
            ("data.csv", "col_a,col_b,col_c\ndeadbeef,cafe,1234\n"),
            ("cfg.json", r#"{"name": "device", "enabled": true}"#),
            (
                "syslog.log",
                "Dec 26 00:01:02 host app[42]: connection -> established successfully\n",
            ),
        ] {
            let path = temp_file(name, body.as_bytes());
            let res = dissect_and_audit_apdu_path(&path);
            let _ = fs::remove_file(&path);
            assert!(res.is_err(), "expected plain text rejection for {name}");
        }
    }

    #[test]
    fn parses_gsmtap_sim_case2_and_case3_frames() {
        let mut rep = ApduAuditReport::default();
        // Case 2 READ_BINARY: p3=0x0A, 10 response bytes + 90 00
        let read_bin = [
            0x00, 0xB0, 0x00, 0x00, 0x0A, 0x98, 0x88, 0x12, 0x01, 0x00, 0x00, 0x40, 0x56, 0x00,
            0xF8, 0x90, 0x00,
        ];
        process_gsmtap_sim_apdu(1, &read_bin, &mut rep);
        // Case 2 GET_RESPONSE: p3=0x02, 2 response bytes + 90 00
        let get_rsp = [0x00, 0xC0, 0x00, 0x00, 0x02, 0xAA, 0xBB, 0x90, 0x00];
        process_gsmtap_sim_apdu(2, &get_rsp, &mut rep);
        // Case 2 MANAGE_CHANNEL: p3=0x01, 1 response byte + 90 00
        let mgmt_ch = [0x00, 0x70, 0x00, 0x00, 0x01, 0x01, 0x90, 0x00];
        process_gsmtap_sim_apdu(3, &mgmt_ch, &mut rep);
        // Case 3 SELECT: p3=0x02, 2 command bytes + 61 2F
        let sel = [0x00, 0xA4, 0x00, 0x04, 0x02, 0x3F, 0x00, 0x61, 0x2F];
        process_gsmtap_sim_apdu(4, &sel, &mut rep);
        // Case 3 TERMINAL_PROFILE: p3=0x04, 4 command bytes + 90 00
        let tp = [
            0x80, 0x10, 0x00, 0x00, 0x04, 0xFF, 0xFF, 0xFF, 0xFF, 0x90, 0x00,
        ];
        process_gsmtap_sim_apdu(5, &tp, &mut rep);

        assert_eq!(rep.apdu_count, 5);
        assert_eq!(rep.sample_apdus[0].lc, None);
        assert_eq!(
            (rep.sample_apdus[0].sw1, rep.sample_apdus[0].sw2),
            (Some(0x90), Some(0x00))
        );
        assert_eq!(rep.sample_apdus[1].lc, None);
        assert_eq!(rep.sample_apdus[2].ins_name, "MANAGE_CHANNEL");
        assert_eq!(rep.sample_apdus[2].lc, None);
        assert_eq!(rep.sample_apdus[3].lc, Some(2));
        assert_eq!(
            (rep.sample_apdus[3].sw1, rep.sample_apdus[3].sw2),
            (Some(0x61), Some(0x2F))
        );
        assert_eq!(rep.sample_apdus[4].ins_name, "TERMINAL_PROFILE");
        assert_eq!(rep.sample_apdus[4].lc, Some(4));
        assert_eq!(
            (rep.sample_apdus[4].sw1, rep.sample_apdus[4].sw2),
            (Some(0x90), Some(0x00))
        );
    }

    #[test]
    fn recognizes_sgp22_es10_tags_including_bf3e() {
        let mut rep = ApduAuditReport::default();
        let payloads: &[(&[u8], &str)] = &[
            (
                &[0xBF, 0x3E, 0x03, 0x5C, 0x01, 0x5A],
                "GetEuiccData (0xBF3E)",
            ),
            (&[0xBF, 0x28, 0x00], "ListNotification (0xBF28)"),
            (&[0xBF, 0x2D, 0x00], "GetProfilesInfo (0xBF2D)"),
            (&[0xBF, 0x31, 0x02, 0x80, 0x00], "EnableProfile (0xBF31)"),
        ];
        for (idx, (tlv, expected)) in payloads.iter().enumerate() {
            let mut apdu = vec![0x81, 0xE2, 0x91, 0x00, tlv.len() as u8];
            apdu.extend_from_slice(tlv);
            let parsed = parse_command_apdu(&apdu).expect("valid STORE_DATA");
            record_apdu(idx, &parsed, Some(&[0x90, 0x00]), &mut rep);
            assert!(rep.sample_apdus[idx].has_sgp22_rsp);
            assert_eq!(rep.sample_apdus[idx].sgp22_tag.as_deref(), Some(*expected));
            assert_eq!(rep.sgp22_tags.get(*expected), Some(&1));
        }
    }

    #[test]
    fn accounts_for_malformed_transport_and_trailing_binary_frames() {
        let log = "\
connect 0 20
w 04030000EE00 0402006F00
w 6F060100000014000000 -
w 6F0200000000150000000001 800200000000150000006F00
w 0405000070000001 040300019000
connect 1 20
w 03020000 -
w 0101A03E 01019000
";
        let path = temp_file("malformed.txt", log.as_bytes());
        let rep = dissect_and_audit_apdu_path(&path).expect("parse trace with malformed frames");
        let _ = fs::remove_file(&path);
        assert_eq!(rep.apdu_count, 1);
        // 1: BLE-APDU 3B, 2: abandoned 6F header, 3: CCID 2B, 4: out-of-order chunk, 5: chunked 2B
        assert_eq!(
            rep.malformed_count, 5,
            "samples: {:?}",
            rep.malformed_samples
        );
        assert_eq!(rep.malformed_samples.len(), 5);

        let mut bin = vec![
            0x00, 0xA4, 0x04, 0x00, 0x02, 0x3F, 0x00, 0x00, // Case 4S SELECT (8B)
            0x80, 0x84, 0x00, 0x00, 0x08, // Case 2S GET_CHALLENGE (5B)
        ];
        bin.extend_from_slice(&[0x60, 0x60, 0x60]); // 3B trailing unparseable bytes (0x60 forbidden as INS)
        let bpath = temp_file("trailing.bin", &bin);
        let brep = dissect_and_audit_apdu_path(&bpath).expect("parse trailing bytes");
        let _ = fs::remove_file(&bpath);
        assert_eq!(brep.apdu_count, 2);
        assert_eq!(brep.sample_apdus[0].ins, 0xA4);
        assert_eq!(brep.sample_apdus[1].ins, 0x84);
        assert_eq!(brep.malformed_count, 1);
        assert!(brep.malformed_samples[0].contains("trailing unparseable bytes"));
    }

    #[test]
    fn retains_all_records_above_64_without_truncation() {
        let mut log = String::new();
        for _ in 0..150 {
            log.push_str("TX: 00 70 00 00 01\nRX: 01 90 00\n");
        }
        let path = temp_file("many.log", log.as_bytes());
        let rep = dissect_and_audit_apdu_path(&path).expect("parse 150 APDUs");
        let _ = fs::remove_file(&path);
        assert_eq!(rep.apdu_count, 150);
        assert_eq!(rep.sample_apdus.len(), 150);
        assert!(!rep.sample_apdus_truncated);
        assert_eq!(rep.malformed_count, 0);
    }

    #[test]
    fn sliding_window_dp_parses_stream_over_1_mib() {
        // Build a ~1.12 MiB stream crossing multiple 256 KiB DP windows.
        let mut stream = Vec::with_capacity(1_200_000);
        let mut expected_count = 0usize;
        let mut ext_payload = vec![0xBF, 0x22, 0x82, 0x01, 0x00, 0x04, 0x82, 0x00, 0xFC];
        ext_payload.resize(261, 0x55);
        while stream.len() < 1_150_000 {
            stream.extend_from_slice(&[0x00, 0x70, 0x00, 0x00]); // Case 1 (4B)
            stream.extend_from_slice(&[0x00, 0x84, 0x00, 0x00, 0x10]); // Case 2S (5B)
            stream.extend_from_slice(&[0x00, 0xA4, 0x04, 0x00, 0x05, 0xA0, 0x00, 0x00, 0x03, 0x08]); // Case 3S (10B)
            stream.extend_from_slice(&[0x00, 0x20, 0x00, 0x80, 0x04, 0x31, 0x32, 0x33, 0x34, 0x00]); // Case 4S (10B)
            stream.extend_from_slice(&[0x80, 0xC2, 0x00, 0x00, 0x00, 0x01, 0x05]); // Case 3E (268B)
            stream.extend_from_slice(&ext_payload);
            expected_count += 5;
        }
        assert!(stream.len() > 1_048_576);
        let path = temp_file("large_stream.bin", &stream);
        let rep = dissect_and_audit_apdu_path(&path).expect("parse >1MiB stream");
        let _ = fs::remove_file(&path);
        assert_eq!(rep.apdu_count, expected_count);
        assert_eq!(rep.malformed_count, 0);
        // 19,365 APDUs exceeds MAX_SAMPLE_APDUS (16,384), so truncation must be flagged honestly.
        assert_eq!(rep.sample_apdus.len(), MAX_SAMPLE_APDUS);
        assert!(rep.sample_apdus_truncated);
        assert_eq!(
            rep.sgp22_tags.get("GetEuiccInfo2 (0xBF22)"),
            Some(&(expected_count / 5))
        );
    }
}
