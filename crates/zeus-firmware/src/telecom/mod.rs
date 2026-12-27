#![forbid(unsafe_code)]

//! Pure-Rust streaming 3GPP cellular (`2G`–`5G NR`), IMS/VoLTE, SS7, `GSMTAP`,
//! and `QCDM`/`DIAG` capture dissector (`< 60 MiB` Peak RSS).

pub mod apdu;
pub mod asn1;
pub mod core_ims;
pub mod lapd;
pub mod nas;

use crate::iot_proto::capture::{
    LINKTYPE_ETHERNET, LINKTYPE_IPV4, LINKTYPE_IPV6, LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2,
    LINKTYPE_RAW, LINKTYPE_WIRESHARK_UPPER_PDU, RawPacket, stream_capture_file_with_events,
};
use asn1::{decode_ngap_pdu, decode_rrc_uper, decode_s1ap_pdu};
use core_ims::{
    parse_diameter_pdus, parse_gtp, parse_m2ua_stack, parse_m3ua_stack, parse_pfcp,
    parse_sccp_into, parse_sctp_data_chunks, parse_sip,
};
use nas::{NasDecodeInfo, decode_gsm_l3, decode_nas_5gs, decode_nas_eps};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use std::path::Path;

const LINKTYPE_MTP2: u32 = 140;
const LINKTYPE_MTP3: u32 = 141;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct TelecomPacketSample {
    pub index: usize,
    pub timestamp_us: u64,
    pub length: usize,
    pub protocol: String,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignalingEvent {
    pub packet_index: usize,
    pub protocol: String,
    pub msg_type: Option<u8>,
    pub cause_code: Option<u8>,
    pub cipher_alg: Option<u8>,
    pub integrity_alg: Option<u8>,
    pub suci_scheme: Option<u8>,
    pub teid_zero: bool,
    pub s_flag: bool,
    pub map_opcode: Option<u64>,
    pub diameter_cmd: Option<u32>,
    pub malformed: bool,
    pub detail: String,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct TelecomDissectReport {
    pub capture_path: String,
    pub format: String,
    pub gzip_compressed: bool,
    pub link_types: Vec<u32>,
    pub total_packets: usize,
    pub protocol_counts: BTreeMap<String, usize>,
    pub ngap_procedure_codes: BTreeMap<u8, usize>,
    pub s1ap_procedure_codes: BTreeMap<u8, usize>,
    pub nas_5gs_mm_types: BTreeMap<String, usize>,
    pub nas_eps_emm_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub nas_5gs_sm_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub nas_eps_esm_types: BTreeMap<String, usize>,
    pub gtpv2_msg_types: BTreeMap<u8, usize>,
    pub pfcp_msg_types: BTreeMap<u8, usize>,
    pub diameter_cmd_codes: BTreeMap<u32, usize>,
    pub sip_methods: BTreeMap<String, usize>,
    pub gsmtap_types: BTreeMap<u8, usize>,
    pub ss7_map_opcodes: BTreeMap<u64, usize>,
    #[serde(default)]
    pub isup_message_types: BTreeMap<u64, usize>,
    #[serde(default)]
    pub ranap_procedure_codes: BTreeMap<u64, usize>,
    #[serde(default)]
    pub dtap_mm_types: BTreeMap<u64, usize>,
    pub rrc_c1_choices: BTreeMap<u8, usize>,
    #[serde(default)]
    pub nr_rrc_c1_choices: BTreeMap<u8, usize>,
    #[serde(default)]
    pub lte_rrc_c1_choices: BTreeMap<u8, usize>,
    #[serde(default)]
    pub lapd_sapi_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub rtp_payload_types: BTreeMap<u8, usize>,
    #[serde(default)]
    pub q931_message_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub rrc_messages: BTreeMap<String, usize>,
    #[serde(default)]
    pub rrc_cipher_algs: BTreeMap<u8, usize>,
    #[serde(default)]
    pub rrc_integrity_algs: BTreeMap<u8, usize>,
    pub qcdm_frames: usize,
    pub malformed_count: usize,
    pub events: Vec<SignalingEvent>,
    pub sample_packets: Vec<TelecomPacketSample>,
}

#[inline]
fn u16_be(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

pub(crate) fn unwrap_link_to_ip(link_type: u32, pkt: &[u8]) -> Option<(u16, &[u8])> {
    match link_type {
        LINKTYPE_ETHERNET => {
            let mut off = 12usize;
            let mut etype = u16_be(pkt, off)?;
            off += 2;
            while matches!(etype, 0x8100 | 0x88A8) && pkt.len() >= off + 4 {
                etype = u16_be(pkt, off + 2)?;
                off += 4;
            }
            Some((etype, &pkt[off..]))
        }
        LINKTYPE_LINUX_SLL => {
            let etype = u16_be(pkt, 14)?;
            Some((etype, pkt.get(16..)?))
        }
        LINKTYPE_LINUX_SLL2 => {
            let etype = u16_be(pkt, 0)?;
            Some((etype, pkt.get(20..)?))
        }
        LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 => {
            let ver = pkt.first()? >> 4;
            let etype = if ver == 6 { 0x86DD } else { 0x0800 };
            Some((etype, pkt))
        }
        0 | 108 => {
            // LINKTYPE_NULL / LOOP: 4-byte family header
            let fam = u32::from_le_bytes([*pkt.first()?, *pkt.get(1)?, *pkt.get(2)?, *pkt.get(3)?]);
            let etype = if fam == 2 { 0x0800 } else { 0x86DD };
            Some((etype, pkt.get(4..)?))
        }
        _ => None,
    }
}

pub(crate) fn parse_ip_transport(etype: u16, ip: &[u8]) -> Option<(u8, u16, u16, &[u8])> {
    let (proto, l4) = if etype == 0x0800 && ip.len() >= 20 && (ip[0] >> 4) == 4 {
        let ihl = usize::from(ip[0] & 0x0F) * 4;
        let tot = usize::from(u16_be(ip, 2).unwrap_or(ip.len() as u16)).min(ip.len());
        if ihl < 20 || ihl > tot {
            return None;
        }
        (ip[9], &ip[ihl..tot])
    } else if etype == 0x86DD && ip.len() >= 40 && (ip[0] >> 4) == 6 {
        (ip[6], &ip[40..])
    } else {
        return None;
    };

    match proto {
        17 if l4.len() >= 8 => {
            let sport = u16_be(l4, 0)?;
            let dport = u16_be(l4, 2)?;
            let ulen = usize::from(u16_be(l4, 4)?).min(l4.len());
            if ulen < 8 {
                return None;
            }
            Some((proto, sport, dport, &l4[8..ulen]))
        }
        6 if l4.len() >= 20 => {
            let sport = u16_be(l4, 0)?;
            let dport = u16_be(l4, 2)?;
            let doff = usize::from((l4[12] >> 4) & 0x0F) * 4;
            if doff < 20 || doff > l4.len() {
                return None;
            }
            Some((proto, sport, dport, &l4[doff..]))
        }
        132 if l4.len() >= 12 => {
            let sport = u16_be(l4, 0)?;
            let dport = u16_be(l4, 2)?;
            Some((proto, sport, dport, l4))
        }
        _ => None,
    }
}

pub(crate) fn parse_exported_pdu(pkt: &[u8]) -> Option<(String, &[u8])> {
    let mut off = 0usize;
    let mut proto = String::new();
    while off + 4 <= pkt.len() {
        let tag = u16_be(pkt, off)?;
        let len = usize::from(u16_be(pkt, off + 2)?);
        off += 4;
        if tag == 0 {
            return Some((proto, &pkt[off..]));
        }
        let end = off.checked_add(len)?;
        if end > pkt.len() {
            return None;
        }
        if tag == 12 {
            proto = String::from_utf8_lossy(&pkt[off..end])
                .trim_end_matches('\0')
                .to_string();
        }
        off = end;
    }
    None
}

fn record_nas(pkt_idx: usize, nas: &NasDecodeInfo, report: &mut TelecomDissectReport) {
    *report
        .protocol_counts
        .entry(nas.generation.to_string())
        .or_default() += 1;
    if let Some(mt) = nas.message_type {
        let key = format!("0x{mt:02x}");
        match (nas.generation, nas.is_session_mgmt) {
            ("5G-NAS", false) => {
                *report.nas_5gs_mm_types.entry(key).or_default() += 1;
            }
            ("5G-NAS", true) => {
                *report.nas_5gs_sm_types.entry(key).or_default() += 1;
            }
            ("LTE-NAS", false) => {
                *report.nas_eps_emm_types.entry(key).or_default() += 1;
            }
            ("LTE-NAS", true) => {
                *report.nas_eps_esm_types.entry(key).or_default() += 1;
            }
            _ => {}
        }
    }
    if nas.cause_code.is_some()
        || nas.cipher_alg == Some(0)
        || nas.integrity_alg == Some(0)
        || nas.suci_protection_scheme == Some(0)
    {
        report.events.push(SignalingEvent {
            packet_index: pkt_idx,
            protocol: nas.generation.to_string(),
            msg_type: nas.message_type,
            cause_code: nas.cause_code,
            cipher_alg: nas.cipher_alg,
            integrity_alg: nas.integrity_alg,
            suci_scheme: nas.suci_protection_scheme,
            teid_zero: false,
            s_flag: false,
            map_opcode: None,
            diameter_cmd: None,
            malformed: false,
            detail: format!(
                "{} msg={:?} cause={:?} cipher={:?} integ={:?} suci={:?}",
                nas.generation,
                nas.message_type.map(|m| format!("0x{m:02x}")),
                nas.cause_code,
                nas.cipher_alg,
                nas.integrity_alg,
                nas.suci_protection_scheme
            ),
        });
    }
    for inner in &nas.nested_nas {
        record_nas(pkt_idx, inner, report);
    }
}

fn record_rrc_pdu(
    pkt_idx: usize,
    rrc: &asn1::RrcPduInfo,
    is_nr: bool,
    report: &mut TelecomDissectReport,
) {
    *report.rrc_c1_choices.entry(rrc.c1_choice).or_default() += 1;
    if is_nr {
        *report.nr_rrc_c1_choices.entry(rrc.c1_choice).or_default() += 1;
    } else {
        *report.lte_rrc_c1_choices.entry(rrc.c1_choice).or_default() += 1;
    }
    *report
        .rrc_messages
        .entry(format!("{}:{}", rrc.protocol, rrc.message_name))
        .or_default() += 1;
    if let Some(ca) = rrc.cipher_algo {
        *report.rrc_cipher_algs.entry(ca).or_default() += 1;
    }
    if let Some(ia) = rrc.integrity_algo {
        *report.rrc_integrity_algs.entry(ia).or_default() += 1;
    }
    for nas_bytes in &rrc.embedded_nas_pdus {
        let nas_opt = if is_nr {
            decode_nas_5gs(nas_bytes)
        } else {
            decode_nas_eps(nas_bytes)
        };
        if let Some(nas) = nas_opt {
            record_nas(pkt_idx, &nas, report);
        }
    }
    if rrc.is_security_mode_cmd && (rrc.cipher_algo == Some(0) || rrc.integrity_algo == Some(0)) {
        report.events.push(SignalingEvent {
            packet_index: pkt_idx,
            protocol: rrc.protocol.into(),
            msg_type: Some(rrc.c1_choice),
            cause_code: None,
            cipher_alg: rrc.cipher_algo,
            integrity_alg: rrc.integrity_algo,
            suci_scheme: None,
            teid_zero: false,
            s_flag: false,
            map_opcode: None,
            diameter_cmd: None,
            malformed: false,
            detail: format!(
                "{} {} cipher={:?} integrity={:?}",
                rrc.protocol, rrc.message_name, rrc.cipher_algo, rrc.integrity_algo
            ),
        });
    }
}

fn record_ss7_info(pkt_idx: usize, ss7: &core_ims::Ss7Info, report: &mut TelecomDissectReport) {
    for &mt in &ss7.isup_msg_types {
        let name = core_ims::isup_message_name(mt).unwrap_or("ISUP");
        let _ = name;
        *report.isup_message_types.entry(mt).or_default() += 1;
        report.events.push(SignalingEvent {
            packet_index: pkt_idx,
            protocol: "ISUP".into(),
            msg_type: u8::try_from(mt).ok(),
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_scheme: None,
            teid_zero: false,
            s_flag: false,
            map_opcode: None,
            diameter_cmd: None,
            malformed: false,
            detail: format!("ISUP {} (code {mt})", name),
        });
    }
    if !ss7.ranap_procedure_codes.is_empty() {
        *report.protocol_counts.entry("RANAP".into()).or_default() += 1;
    }
    for &pc in &ss7.ranap_procedure_codes {
        *report.ranap_procedure_codes.entry(pc).or_default() += 1;
    }
    for &dt in &ss7.dtap_mm_types {
        *report.protocol_counts.entry("DTAP".into()).or_default() += 1;
        *report.dtap_mm_types.entry(dt).or_default() += 1;
    }
    if ss7.sccp_msg_type.is_some() {
        *report.protocol_counts.entry("SCCP".into()).or_default() += 1;
    }
    if ss7.tcap_detected {
        *report.protocol_counts.entry("TCAP".into()).or_default() += 1;
    }
    for &op in &ss7.map_opcodes {
        *report.ss7_map_opcodes.entry(op).or_default() += 1;
        report.events.push(SignalingEvent {
            packet_index: pkt_idx,
            protocol: "SS7-MAP".into(),
            msg_type: None,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_scheme: None,
            teid_zero: false,
            s_flag: false,
            map_opcode: Some(op),
            diameter_cmd: None,
            malformed: ss7.malformed,
            detail: format!("SS7 MAP Invoke opCode={op}"),
        });
    }
    if ss7.malformed {
        report.malformed_count += 1;
    }
}

fn dispatch_named_proto(
    pkt_idx: usize,
    name: &str,
    payload: &[u8],
    report: &mut TelecomDissectReport,
) -> (String, String) {
    let low = name.to_ascii_lowercase();
    if low.contains("nas-5gs") || low.contains("nas_5gs") {
        if let Some(nas) = decode_nas_5gs(payload) {
            record_nas(pkt_idx, &nas, report);
            return (
                "5G-NAS".into(),
                format!(
                    "5G-NAS msg={:?} sec={}",
                    nas.message_type, nas.security_header
                ),
            );
        }
    } else if low.contains("nas-eps") || low.contains("nas_eps") {
        if let Some(nas) = decode_nas_eps(payload) {
            record_nas(pkt_idx, &nas, report);
            return (
                "LTE-NAS".into(),
                format!(
                    "LTE-NAS msg={:?} sec={}",
                    nas.message_type, nas.security_header
                ),
            );
        }
    } else if low.contains("nr-rrc") || low.contains("nr_rrc") {
        if let Ok(rrc) = decode_rrc_uper(payload, true, Some(&low)) {
            record_rrc_pdu(pkt_idx, &rrc, true, report);
            return (
                "NR-RRC".into(),
                format!("NR-RRC {} c1={}", rrc.message_name, rrc.c1_choice),
            );
        }
    } else if low.contains("lte-rrc") || low.contains("lte_rrc") {
        if let Ok(rrc) = decode_rrc_uper(payload, false, Some(&low)) {
            record_rrc_pdu(pkt_idx, &rrc, false, report);
            return (
                "LTE-RRC".into(),
                format!("LTE-RRC {} c1={}", rrc.message_name, rrc.c1_choice),
            );
        }
    } else if low.contains("ngap") {
        return handle_ranap(pkt_idx, payload, true, report);
    } else if low.contains("s1ap") {
        return handle_ranap(pkt_idx, payload, false, report);
    }
    ("UPPER_PDU".into(), format!("{name} len={}", payload.len()))
}

fn handle_ranap(
    pkt_idx: usize,
    payload: &[u8],
    is_ngap: bool,
    report: &mut TelecomDissectReport,
) -> (String, String) {
    let res = if is_ngap {
        decode_ngap_pdu(payload)
    } else {
        decode_s1ap_pdu(payload)
    };
    let proto = if is_ngap { "NGAP" } else { "S1AP" };
    match res {
        Ok(pdu) => {
            if is_ngap {
                *report
                    .ngap_procedure_codes
                    .entry(pdu.procedure_code)
                    .or_default() += 1;
            } else {
                *report
                    .s1ap_procedure_codes
                    .entry(pdu.procedure_code)
                    .or_default() += 1;
            }
            for nas_bytes in &pdu.embedded_nas_pdus {
                if is_ngap {
                    if let Some(nas) = decode_nas_5gs(nas_bytes) {
                        record_nas(pkt_idx, &nas, report);
                    }
                } else if let Some(nas) = decode_nas_eps(nas_bytes) {
                    record_nas(pkt_idx, &nas, report);
                }
            }
            if pdu.malformed {
                report.malformed_count += 1;
                report.events.push(SignalingEvent {
                    packet_index: pkt_idx,
                    protocol: proto.into(),
                    msg_type: Some(pdu.procedure_code),
                    cause_code: None,
                    cipher_alg: None,
                    integrity_alg: None,
                    suci_scheme: None,
                    teid_zero: false,
                    s_flag: false,
                    map_opcode: None,
                    diameter_cmd: None,
                    malformed: true,
                    detail: format!("{proto} APER IE truncation"),
                });
            }
            (
                proto.into(),
                format!(
                    "{proto} proc={} choice={} nas={}",
                    pdu.procedure_code,
                    pdu.pdu_choice,
                    pdu.embedded_nas_pdus.len()
                ),
            )
        }
        Err(e) => {
            report.malformed_count += 1;
            report.events.push(SignalingEvent {
                packet_index: pkt_idx,
                protocol: proto.into(),
                msg_type: None,
                cause_code: None,
                cipher_alg: None,
                integrity_alg: None,
                suci_scheme: None,
                teid_zero: false,
                s_flag: false,
                map_opcode: None,
                diameter_cmd: None,
                malformed: true,
                detail: format!("{proto} ASN.1 APER error: {e}"),
            });
            (proto.into(), format!("{proto} malformed: {e}"))
        }
    }
}

fn handle_gsmtap(
    pkt_idx: usize,
    payload: &[u8],
    report: &mut TelecomDissectReport,
) -> (String, String) {
    if payload.len() < 16 || payload[0] != 2 {
        return ("GSMTAP".into(), "GSMTAP invalid header".into());
    }
    let hdr_words = usize::from(payload[1]);
    let hdr_len = hdr_words * 4;
    if hdr_len < 16 || hdr_len > payload.len() {
        report.malformed_count += 1;
        return ("GSMTAP".into(), "GSMTAP truncated header".into());
    }
    let gtype = payload[2];
    let subtype = payload[12];
    *report.gsmtap_types.entry(gtype).or_default() += 1;
    let inner = &payload[hdr_len..];
    match gtype {
        // GSMTAP_TYPE_UM (1) / UMTS_RRC / LTE_RRC (13) / LTE_NAS (18)
        1 | 2 => {
            // GSM Um L2 LAPDm (3B header) -> L3
            if inner.len() > 3
                && let Some(nas) = decode_gsm_l3(&inner[3..])
            {
                record_nas(pkt_idx, &nas, report);
            }
        }
        13 => {
            let chan = match subtype {
                1 => "lte_rrc.bcch_dl_sch",
                4 => "lte_rrc.dl_ccch",
                5 => "lte_rrc.dl_dcch",
                6 => "lte_rrc.ul_ccch",
                7 => "lte_rrc.ul_dcch",
                _ => "lte_rrc",
            };
            if let Ok(rrc) = decode_rrc_uper(inner, false, Some(chan)) {
                record_rrc_pdu(pkt_idx, &rrc, false, report);
            }
        }
        18 => {
            if let Some(nas) = decode_nas_eps(inner) {
                record_nas(pkt_idx, &nas, report);
            }
        }
        _ => {}
    }
    (
        "GSMTAP".into(),
        format!("GSMTAP type={gtype} sub={subtype}"),
    )
}

/// Unescape `QCDM` / `DIAG` HDLC-framed log streams (`0x7E` delimiter, `0x7D` ^ `0x20`)
/// and dissect embedded `LTE`/`5G` NAS/RRC OTA payloads (`0x10` Diag Log packets).
pub fn dissect_qcdm_stream(raw: &[u8], report: &mut TelecomDissectReport) -> usize {
    let mut frames = 0usize;
    let mut frame = Vec::new();
    let mut esc = false;
    for &b in raw {
        if b == 0x7E {
            if frame.len() >= 4 {
                frames += 1;
                // Strip 2-byte CRC-16 trailer
                let body = &frame[..frame.len() - 2];
                // Diag Log packet (`cmd == 0x10`): `[0x10, more, len16, inner_len16, log_code16, ts64, payload...]`
                if body.first() == Some(&0x10) && body.len() >= 18 {
                    let log_code = u16::from_le_bytes([body[6], body[7]]);
                    let ota = &body[16..];
                    match log_code {
                        // Qualcomm LTE NAS OTA (0xB0EC / 0xB0ED) or 5G NR NAS (0xB800..0xB8FF)
                        0xB0EC | 0xB0ED => {
                            if let Some(nas) = decode_nas_eps(ota) {
                                record_nas(frames, &nas, report);
                            }
                        }
                        0xB800..=0xB81F => {
                            if let Some(nas) = decode_nas_5gs(ota) {
                                record_nas(frames, &nas, report);
                            }
                        }
                        _ => {}
                    }
                }
            }
            frame.clear();
            esc = false;
        } else if b == 0x7D {
            esc = true;
        } else if esc {
            frame.push(b ^ 0x20);
            esc = false;
        } else {
            frame.push(b);
        }
    }
    report.qcdm_frames += frames;
    frames
}

/// Minimal RTP/RTCP header (RFC 3550): version nibble, CC/extension/padding
/// aware header length, marker/PT, SSRC, sequence, timestamp.
struct RtpInfo<'a> {
    pt: u8,
    ssrc: u32,
    seq: u16,
    ts: u32,
    payload: &'a [u8],
}

fn parse_rtp(payload: &[u8]) -> Option<RtpInfo<'_>> {
    if payload.len() < 12 || payload[0] >> 6 != 2 {
        return None;
    }
    let cc = usize::from(payload[0] & 0x0F);
    let has_ext = payload[0] & 0x10 != 0;
    let mut hdr = 12 + cc * 4;
    if has_ext {
        if payload.len() < 18 {
            return None;
        }
        let ext_words = (usize::from(payload[16]) << 8) | usize::from(payload[17]);
        hdr += 4 + ext_words * 4;
        if hdr > payload.len() {
            return None;
        }
    }
    // Reject text-like payloads (DNS/SIP-ish collisions on random UDP).
    let first = payload[0];
    if first.is_ascii_alphanumeric() && payload.get(1..9).is_some_and(|w| w.contains(&b' ')) {
        return None;
    }
    Some(RtpInfo {
        pt: payload[1] & 0x7F,
        ssrc: u32::from_be_bytes([payload[8], payload[9], payload[10], payload[11]]),
        seq: u16::from_be_bytes([payload[2], payload[3]]),
        ts: u32::from_be_bytes([payload[4], payload[5], payload[6], payload[7]]),
        payload: &payload[hdr..],
    })
}

fn handle_rtp_family(
    idx: usize,
    payload: &[u8],
    report: &mut TelecomDissectReport,
) -> (String, String) {
    // ZRTP: literal "ZRTP" framing magic (0x10 0x00 len "ZRTP", seen in
    // Asterisk captures — those never parse as RTP v2).
    if payload.starts_with(b"\x10\x00") && payload.get(4..8) == Some(&b"ZRTP"[..]) {
        return (
            "ZRTP".into(),
            format!(
                "ZRTP len={} payload={}B",
                payload.len(),
                payload.len().saturating_sub(8)
            ),
        );
    }
    let Some(rtp) = parse_rtp(payload) else {
        return ("UDP".into(), format!("UDP len={}", payload.len()));
    };
    // ZRTP can also ride RTP carrying STUN with the 0x2112A442 magic cookie.
    if rtp.payload.starts_with(&[0x21, 0x12, 0xA4, 0x42]) {
        return (
            "ZRTP".into(),
            format!("ZRTP (STUN) seq={} ssrc=0x{:08x}", rtp.seq, rtp.ssrc),
        );
    }
    // RTCP: the second octet is a payload type in 200..=211 (SR/RR/SDES/BYE/
    // APP/FB), which RTP never uses (RTP PTs are 0..=127; bit 0x80 there is
    // the marker). Encrypted RTCP (SRTCP) is indistinguishable statically
    // and is reported as RTCP.
    if (200..=211).contains(&payload[1]) {
        return (
            "RTCP".into(),
            format!(
                "RTCP rc={} seq={} ssrc=0x{:08x}",
                payload[1] & 0x1F,
                rtp.seq,
                rtp.ssrc
            ),
        );
    }
    *report.rtp_payload_types.entry(rtp.pt).or_default() += 1;
    let _ = idx;
    (
        "RTP".into(),
        format!(
            "RTP PT={} seq={} ts={} ssrc=0x{:08x} payload={}B",
            rtp.pt,
            rtp.seq,
            rtp.ts,
            rtp.ssrc,
            rtp.payload.len()
        ),
    )
}

fn handle_lapd(idx: usize, data: &[u8], report: &mut TelecomDissectReport) -> (String, String) {
    let Some((_offset, info)) = lapd::decode_lapd_packet(data) else {
        report.malformed_count += 1;
        return (
            "LAPD".into(),
            format!("LAPD undecodable len={}", data.len()),
        );
    };
    let sapi_label = match info.sapi {
        0 => "SAPI 0 (call control)".to_string(),
        62 => "SAPI 62 (LAPDm)".to_string(),
        63 => "SAPI 63 (LAPDm management)".to_string(),
        other => format!("SAPI {other}"),
    };
    *report
        .lapd_sapi_types
        .entry(sapi_label.clone())
        .or_default() += 1;
    if let Some(q) = &info.q931 {
        let name = q
            .msg_name
            .clone()
            .unwrap_or_else(|| format!("unknown(0x{:02x})", q.msg_type));
        *report.q931_message_types.entry(name.clone()).or_default() += 1;
        let dir = if info.network_side {
            "net->user"
        } else {
            "user->net"
        };
        report.events.push(SignalingEvent {
            packet_index: idx,
            protocol: "Q.931".into(),
            msg_type: Some(q.msg_type),
            cause_code: q.cause.map(|(_, c)| c),
            cipher_alg: None,
            integrity_alg: None,
            suci_scheme: None,
            teid_zero: false,
            s_flag: false,
            map_opcode: None,
            diameter_cmd: None,
            malformed: q.msg_name.is_none(),
            detail: format!(
                "Q.931 {} {}{}{} cause={:?}",
                name,
                dir,
                q.call_ref
                    .map(|c| format!(" callref=0x{c:04x}"))
                    .unwrap_or_default(),
                if q.standard_layout {
                    ""
                } else {
                    " (vendor layout)"
                },
                q.cause,
            ),
        });
        if q.msg_name.is_none() {
            report.malformed_count += 1;
        }
        return (
            "LAPD".into(),
            format!(
                "LAPD UI SAPI0 TEI={} {} {}",
                info.tei.map(|t| t.to_string()).unwrap_or_default(),
                name,
                dir
            ),
        );
    }
    (
        "LAPD".into(),
        format!(
            "LAPD {} {} TEI={}",
            sapi_label,
            info.control,
            info.tei.map(|t| t.to_string()).unwrap_or_default()
        ),
    )
}

fn process_telecom_packet(pkt: &RawPacket, report: &mut TelecomDissectReport) -> (String, String) {
    let idx = pkt.index;
    if pkt.link_type == LINKTYPE_WIRESHARK_UPPER_PDU {
        if let Some((name, inner)) = parse_exported_pdu(&pkt.data) {
            return dispatch_named_proto(idx, &name, inner, report);
        }
        return (
            "UPPER_PDU".into(),
            format!("UPPER_PDU len={}", pkt.data.len()),
        );
    }
    if pkt.link_type == crate::iot_proto::capture::LINKTYPE_LAPB {
        return handle_lapd(idx, &pkt.data, report);
    }
    if pkt.link_type == LINKTYPE_MTP2 {
        // DLT 140: MTP2 frames = 3-octet FISIU + SIF (LI octet) + 2-octet FCS.
        // Descend FISIU -> MTP3 routing label/SIO -> user part.
        if pkt.data.len() >= 7 {
            let li = (usize::from(pkt.data[2]) & 0x3F).max(1);
            let sif_end = (3 + li).min(pkt.data.len() - 2).max(6);
            let mut ss7 = core_ims::Ss7Info {
                has_m3ua: false,
                m3ua_msg_type: None,
                has_m2ua: false,
                m2ua_msg_type: None,
                sccp_msg_type: None,
                tcap_detected: false,
                map_opcodes: Vec::new(),
                isup_msg_types: Vec::new(),
                ranap_procedure_codes: Vec::new(),
                dtap_mm_types: Vec::new(),
                malformed: false,
            };
            core_ims::dissect_mtp3_msu(&pkt.data[3..sif_end], &mut ss7);
            record_ss7_info(idx, &ss7, report);
            let si = pkt.data[3] & 0x3F;
            if si == 5 {
                let mt = ss7.isup_msg_types.first().copied().unwrap_or(0);
                let name = core_ims::isup_message_name(mt).unwrap_or("ISUP");
                return ("ISUP".into(), format!("MTP2/MTP3/ISUP {mt} {name} si={si}"));
            }
            if ss7.sccp_msg_type.is_some() {
                return (
                    "SCCP".into(),
                    format!("MTP2/MTP3/SCCP type={:?}", ss7.sccp_msg_type),
                );
            }
            return ("MTP3".into(), format!("MTP3 si={si}"));
        }
        return ("MTP2".into(), "MTP2 short".into());
    }
    if pkt.link_type == LINKTYPE_MTP3 {
        if pkt.data.len() >= 4 {
            let mut ss7 = core_ims::Ss7Info {
                has_m3ua: false,
                m3ua_msg_type: None,
                has_m2ua: false,
                m2ua_msg_type: None,
                sccp_msg_type: None,
                tcap_detected: false,
                map_opcodes: Vec::new(),
                isup_msg_types: Vec::new(),
                ranap_procedure_codes: Vec::new(),
                dtap_mm_types: Vec::new(),
                malformed: false,
            };
            parse_sccp_into(&pkt.data[4..], &mut ss7);
            record_ss7_info(idx, &ss7, report);
            return (
                "SCCP".into(),
                format!("MTP3/SCCP type={:?}", ss7.sccp_msg_type),
            );
        }
        return ("MTP3".into(), "MTP3 short".into());
    }

    let Some((etype, ip)) = unwrap_link_to_ip(pkt.link_type, &pkt.data) else {
        return (
            "RAW".into(),
            format!("link={} len={}", pkt.link_type, pkt.data.len()),
        );
    };
    let Some((ip_proto, sport, dport, payload)) = parse_ip_transport(etype, ip) else {
        return (
            "L2/IP".into(),
            format!("eth=0x{etype:04x} len={}", pkt.data.len()),
        );
    };

    match ip_proto {
        132 => {
            // SCTP
            let chunks = parse_sctp_data_chunks(payload);
            if chunks.is_empty() {
                return ("SCTP".into(), "SCTP control chunk".into());
            }
            let mut last = ("SCTP".to_string(), format!("SCTP chunks={}", chunks.len()));
            for ch in chunks {
                match ch.ppid {
                    2 => {
                        if let Some(ss7) = parse_m2ua_stack(ch.payload) {
                            record_ss7_info(idx, &ss7, report);
                            last = (
                                "M2UA".into(),
                                format!(
                                    "M2UA sccp={:?} map={:?} ranap={:?}",
                                    ss7.sccp_msg_type, ss7.map_opcodes, ss7.ranap_procedure_codes
                                ),
                            );
                        }
                    }
                    60 => last = handle_ranap(idx, ch.payload, true, report),
                    18 => last = handle_ranap(idx, ch.payload, false, report),
                    3 => {
                        if let Some(ss7) = parse_m3ua_stack(ch.payload) {
                            record_ss7_info(idx, &ss7, report);
                            last = (
                                "M3UA".into(),
                                format!(
                                    "M3UA sccp={:?} map={:?}",
                                    ss7.sccp_msg_type, ss7.map_opcodes
                                ),
                            );
                        }
                    }
                    46 | 47 => {
                        let (pdus, bad) = parse_diameter_pdus(ch.payload);
                        for p in &pdus {
                            *report.diameter_cmd_codes.entry(p.cmd_code).or_default() += 1;
                        }
                        if bad {
                            report.malformed_count += 1;
                        }
                        last = ("DIAMETER".into(), format!("Diameter pdus={}", pdus.len()));
                    }
                    _ => {
                        if sport == 38412 || dport == 38412 {
                            last = handle_ranap(idx, ch.payload, true, report);
                        } else if sport == 36412 || dport == 36412 {
                            last = handle_ranap(idx, ch.payload, false, report);
                        } else if sport == 2905 || dport == 2905 {
                            if let Some(ss7) = parse_m3ua_stack(ch.payload) {
                                record_ss7_info(idx, &ss7, report);
                                last =
                                    ("M3UA".into(), format!("M3UA sccp={:?}", ss7.sccp_msg_type));
                            }
                        } else if sport == 3868 || dport == 3868 {
                            let (pdus, _) = parse_diameter_pdus(ch.payload);
                            for p in &pdus {
                                *report.diameter_cmd_codes.entry(p.cmd_code).or_default() += 1;
                            }
                            last = ("DIAMETER".into(), format!("Diameter pdus={}", pdus.len()));
                        }
                    }
                }
            }
            last
        }
        17 => {
            // UDP
            if sport == 4729 || dport == 4729 {
                handle_gsmtap(idx, payload, report)
            } else if sport == 2123 || dport == 2123 || sport == 2152 || dport == 2152 {
                if let Some(gtp) = parse_gtp(payload) {
                    let pname = if gtp.version == 2 { "GTPv2" } else { "GTPv1" };
                    if gtp.version == 2 {
                        *report.gtpv2_msg_types.entry(gtp.msg_type).or_default() += 1;
                    }
                    if gtp.truncated
                        || (gtp.version == 2
                            && gtp.msg_type == 32
                            && gtp.teid == Some(0)
                            && gtp.has_teid_flag
                            && gtp.length > 1000)
                    {
                        if gtp.truncated {
                            report.malformed_count += 1;
                        }
                        report.events.push(SignalingEvent {
                            packet_index: idx,
                            protocol: pname.into(),
                            msg_type: Some(gtp.msg_type),
                            cause_code: None,
                            cipher_alg: None,
                            integrity_alg: None,
                            suci_scheme: None,
                            teid_zero: gtp.teid == Some(0),
                            s_flag: false,
                            map_opcode: None,
                            diameter_cmd: None,
                            malformed: gtp.truncated,
                            detail: format!(
                                "{pname} msg={} len={} truncated={}",
                                gtp.msg_type, gtp.length, gtp.truncated
                            ),
                        });
                    }
                    (pname.into(), format!("{pname} msg={}", gtp.msg_type))
                } else {
                    ("UDP".into(), format!("UDP {sport}->{dport}"))
                }
            } else if sport == 8805 || dport == 8805 {
                if let Some(pfcp) = parse_pfcp(payload) {
                    *report.pfcp_msg_types.entry(pfcp.msg_type).or_default() += 1;
                    if pfcp.truncated || (pfcp.msg_type == 52 && !pfcp.s_flag) {
                        if pfcp.truncated {
                            report.malformed_count += 1;
                        }
                        report.events.push(SignalingEvent {
                            packet_index: idx,
                            protocol: "PFCP".into(),
                            msg_type: Some(pfcp.msg_type),
                            cause_code: None,
                            cipher_alg: None,
                            integrity_alg: None,
                            suci_scheme: None,
                            teid_zero: false,
                            s_flag: pfcp.s_flag,
                            map_opcode: None,
                            diameter_cmd: None,
                            malformed: pfcp.truncated,
                            detail: format!(
                                "PFCP msg={} s_flag={} truncated={}",
                                pfcp.msg_type, pfcp.s_flag, pfcp.truncated
                            ),
                        });
                    }
                    ("PFCP".into(), format!("PFCP msg={}", pfcp.msg_type))
                } else {
                    ("UDP".into(), format!("UDP {sport}->{dport}"))
                }
            } else if (payload.len() >= 12 && payload[0] >> 6 == 2)
                || (payload.len() >= 8
                    && payload.starts_with(b"\x10\x00")
                    && payload[4..8] == *b"ZRTP")
            {
                handle_rtp_family(idx, payload, report)
            } else if let Some(sip) = parse_sip(payload) {
                if let Some(m) = &sip.method {
                    *report.sip_methods.entry(m.clone()).or_default() += 1;
                }
                if sip.malformed {
                    report.malformed_count += 1;
                    report.events.push(SignalingEvent {
                        packet_index: idx,
                        protocol: "SIP".into(),
                        msg_type: None,
                        cause_code: None,
                        cipher_alg: None,
                        integrity_alg: None,
                        suci_scheme: None,
                        teid_zero: false,
                        s_flag: false,
                        map_opcode: None,
                        diameter_cmd: None,
                        malformed: true,
                        detail: "SIP Content-Length exceeds packet body".into(),
                    });
                }
                (
                    "SIP".into(),
                    format!("SIP method={:?} status={:?}", sip.method, sip.status_code),
                )
            } else {
                ("UDP".into(), format!("UDP {sport}->{dport}"))
            }
        }
        6 => {
            // TCP: Diameter (3868 or heuristic v=1) / SIP
            if sport == 3868 || dport == 3868 {
                let (pdus, bad) = parse_diameter_pdus(payload);
                if !pdus.is_empty() {
                    for p in &pdus {
                        *report.diameter_cmd_codes.entry(p.cmd_code).or_default() += 1;
                    }
                    if bad {
                        report.malformed_count += 1;
                    }
                    return ("DIAMETER".into(), format!("Diameter pdus={}", pdus.len()));
                }
            }
            if let Some(sip) = parse_sip(payload) {
                if let Some(m) = &sip.method {
                    *report.sip_methods.entry(m.clone()).or_default() += 1;
                }
                if sip.malformed {
                    report.malformed_count += 1;
                }
                (
                    "SIP".into(),
                    format!("SIP method={:?} status={:?}", sip.method, sip.status_code),
                )
            } else {
                ("TCP".into(), format!("TCP {sport}->{dport}"))
            }
        }
        _ => ("IP".into(), format!("IP proto={ip_proto}")),
    }
}

/// Stream and dissect a `PCAP`/`PCAPNG`/`.gz` or `QCDM`/`DIAG` HDLC log file (`< 60 MiB` RSS).
pub fn dissect_telecom_capture(path: &Path) -> Result<TelecomDissectReport, String> {
    let mut report = TelecomDissectReport {
        capture_path: path.display().to_string(),
        ..Default::default()
    };

    // Sniff first 6 bytes without reading the entire capture into RAM.
    let mut magic = [0u8; 6];
    let n_read = {
        use std::io::Read;
        let mut f =
            std::fs::File::open(path).map_err(|e| format!("open {}: {e}", path.display()))?;
        f.read(&mut magic)
            .map_err(|e| format!("read {}: {e}", path.display()))?
    };
    let head = &magic[..n_read];
    let is_pcap_or_gz = head.starts_with(&[0x1F, 0x8B])
        || head.starts_with(&[0xD4, 0xC3, 0xB2, 0xA1])
        || head.starts_with(&[0xA1, 0xB2, 0xC3, 0xD4])
        || head.starts_with(&[0x4D, 0x3C, 0xB2, 0xA1])
        || head.starts_with(&[0xA1, 0xB2, 0x3C, 0x4D])
        || head.starts_with(&[0x0A, 0x0D, 0x0D, 0x0A]);
    if !is_pcap_or_gz && !head.starts_with(b"btsnoop\0") {
        let src = zeus_core::ByteSource::open(path)
            .map_err(|e| format!("open {}: {e}", path.display()))?;
        if src.contains(&0x7E) {
            let frames = dissect_qcdm_stream(&src, &mut report);
            if frames > 0 {
                report.format = "QCDM/DIAG-HDLC".into();
                report.total_packets = frames;
                *report.protocol_counts.entry("QCDM".into()).or_default() += frames;
                return Ok(report);
            }
        }
    }

    let meta = stream_capture_file_with_events(path, |ev| {
        if let crate::iot_proto::capture::CaptureEvent::Packet(pkt) = ev {
            let (proto, summary) = process_telecom_packet(&pkt, &mut report);
            *report.protocol_counts.entry(proto.clone()).or_default() += 1;
            if report.sample_packets.len() < 64 {
                report.sample_packets.push(TelecomPacketSample {
                    index: pkt.index,
                    timestamp_us: pkt.timestamp_us,
                    length: pkt.data.len(),
                    protocol: proto,
                    summary,
                });
            }
        }
    })?;

    report.format = meta.format;
    report.gzip_compressed = meta.gzip_compressed;
    report.link_types = meta.link_types;
    report.total_packets = meta.packet_count;
    Ok(report)
}

/// Extract inner application/signaling payloads `(packet_index, protocol, payload)`
/// from a `PCAP`/`PCAPNG`/`.gz` capture for virtual twin replay.
pub fn extract_capture_payloads(
    path: &Path,
    max_packets: usize,
) -> Result<Vec<(usize, String, Vec<u8>)>, String> {
    let cap = max_packets.clamp(1, 4096);
    let mut out = Vec::new();
    let _ = stream_capture_file_with_events(path, |ev| {
        if out.len() >= cap {
            return;
        }
        if let crate::iot_proto::capture::CaptureEvent::Packet(pkt) = ev {
            if pkt.link_type == LINKTYPE_WIRESHARK_UPPER_PDU
                && let Some((name, inner)) = parse_exported_pdu(&pkt.data)
            {
                if !inner.is_empty() {
                    out.push((pkt.index, name, inner.to_vec()));
                }
                return;
            }
            if let Some((etype, ip)) = unwrap_link_to_ip(pkt.link_type, &pkt.data)
                && let Some((ip_proto, sport, dport, l4)) = parse_ip_transport(etype, ip)
            {
                match ip_proto {
                    132 => {
                        for ch in parse_sctp_data_chunks(l4) {
                            if out.len() >= cap {
                                break;
                            }
                            if ch.ppid == 60 || sport == 38412 || dport == 38412 {
                                if let Ok(ran) = decode_ngap_pdu(ch.payload)
                                    && !ran.embedded_nas_pdus.is_empty()
                                {
                                    for nas in ran.embedded_nas_pdus {
                                        out.push((pkt.index, "5G-NAS".into(), nas));
                                    }
                                    continue;
                                }
                                out.push((pkt.index, "NGAP".into(), ch.payload.to_vec()));
                            } else if ch.ppid == 18 || sport == 36412 || dport == 36412 {
                                if let Ok(ran) = decode_s1ap_pdu(ch.payload)
                                    && !ran.embedded_nas_pdus.is_empty()
                                {
                                    for nas in ran.embedded_nas_pdus {
                                        out.push((pkt.index, "LTE-NAS".into(), nas));
                                    }
                                    continue;
                                }
                                out.push((pkt.index, "S1AP".into(), ch.payload.to_vec()));
                            } else if !ch.payload.is_empty() {
                                out.push((pkt.index, "SCTP".into(), ch.payload.to_vec()));
                            }
                        }
                    }
                    17 => {
                        if (sport == 4729 || dport == 4729) && l4.len() >= 16 {
                            let hdr_len = usize::from(l4[1]).saturating_mul(4).max(16);
                            if hdr_len < l4.len() {
                                out.push((pkt.index, "GSMTAP".into(), l4[hdr_len..].to_vec()));
                                return;
                            }
                        }
                        if !l4.is_empty() {
                            out.push((pkt.index, "UDP".into(), l4.to_vec()));
                        }
                    }
                    6 if !l4.is_empty() => {
                        out.push((pkt.index, "TCP".into(), l4.to_vec()));
                    }
                    _ => {}
                }
            } else if !pkt.data.is_empty() {
                out.push((pkt.index, "RAW".into(), pkt.data.clone()));
            }
        }
    })?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn fake_pkt(index: usize, link_type: u32, data: Vec<u8>) -> RawPacket {
        RawPacket {
            index,
            timestamp_us: 0,
            link_type,
            orig_len: data.len() as u32,
            flags: 0,
            data,
        }
    }

    #[test]
    fn dispatches_lte_rrc_null_smc_and_embedded_emm_nas_events() {
        let mut rpt = TelecomDissectReport::default();
        // LTE-RRC DL-DCCH SecurityModeCommand EEA0/EIA0
        let (p, _) = dispatch_named_proto(0, "lte_rrc.dl_dcch", &[0x32, 0x00, 0x00], &mut rpt);
        assert_eq!(p, "LTE-RRC");
        assert_eq!(rpt.lte_rrc_c1_choices.get(&6), Some(&1));
        assert_eq!(rpt.rrc_cipher_algs.get(&0), Some(&1));
        assert_eq!(rpt.rrc_integrity_algs.get(&0), Some(&1));
        assert_eq!(rpt.events.len(), 1);
        assert_eq!(rpt.events[0].protocol, "LTE-RRC");

        // LTE-RRC UL-DCCH ULInformationTransfer carrying EMM Attach Request (0x41)
        let (p2, _) = dispatch_named_proto(
            1,
            "lte_rrc.ul_dcch",
            &[0x48, 0x00, 0xC1, 0xD0, 0x5C, 0x40],
            &mut rpt,
        );
        assert_eq!(p2, "LTE-RRC");
        assert_eq!(rpt.nas_eps_emm_types.get("0x41"), Some(&1));
    }

    #[test]
    fn dispatches_nr_rrc_embedded_5gmm_and_5gsm_and_records_sm_maps() {
        let mut rpt = TelecomDissectReport::default();
        let (p, _) = dispatch_named_proto(
            0,
            "nr-rrc.dl.dcch",
            &[0x2A, 0x80, 0x8F, 0xC0, 0x0B, 0x60, 0x20],
            &mut rpt,
        );
        assert_eq!(p, "NR-RRC");
        assert_eq!(rpt.nas_5gs_mm_types.get("0x5b"), Some(&1));
        assert_eq!(
            rpt.rrc_messages.get("NR-RRC:DLInformationTransfer"),
            Some(&1)
        );

        let (p2, _) = dispatch_named_proto(
            1,
            "nas-5gs",
            &[0x7E, 0x00, 0x68, 0x01, 0x00, 0x04, 0x2E, 0x01, 0x01, 0xC1],
            &mut rpt,
        );
        assert_eq!(p2, "5G-NAS");
        assert_eq!(rpt.nas_5gs_mm_types.get("0x68"), Some(&1));
        assert_eq!(rpt.nas_5gs_sm_types.get("0xc1"), Some(&1));
    }

    #[test]
    fn extracts_m3ua_map_on_sctp_port_2905_when_ppid_is_zero() {
        // Minimal SCTP/IPv4/Eth on dport=2905 with ppid=0 carrying M3UA+SCCP+TCAP+MAP op=71
        let tcap = [
            0x62, 0x0A, 0x6C, 0x08, 0xA1, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x47,
        ];
        let mut sccp = vec![
            0x09,
            0x00,
            0x03,
            0x05,
            0x07,
            0x02,
            0x43,
            0x08,
            0x02,
            0x43,
            0x09,
            tcap.len() as u8,
        ];
        sccp.extend_from_slice(&tcap);
        let mut param = Vec::new();
        param.extend_from_slice(&0x0210u16.to_be_bytes());
        param.extend_from_slice(&((16 + sccp.len()) as u16).to_be_bytes());
        param.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 3, 0, 0, 0]);
        param.extend_from_slice(&sccp);
        while !param.len().is_multiple_of(4) {
            param.push(0);
        }
        let mut m3ua = vec![0x01, 0x00, 0x01, 0x01];
        m3ua.extend_from_slice(&((8 + param.len()) as u32).to_be_bytes());
        m3ua.extend_from_slice(&param);
        let mut sctp = Vec::new();
        sctp.extend_from_slice(&2905u16.to_be_bytes());
        sctp.extend_from_slice(&2905u16.to_be_bytes());
        sctp.extend_from_slice(&[0u8; 8]);
        sctp.extend_from_slice(&[0x00, 0x00]);
        sctp.extend_from_slice(&((16 + m3ua.len()) as u16).to_be_bytes());
        sctp.extend_from_slice(&[0u8; 12]); // ppid=0
        sctp.extend_from_slice(&m3ua);
        while !sctp.len().is_multiple_of(4) {
            sctp.push(0);
        }
        let mut ip = vec![0x45, 0x00];
        ip.extend_from_slice(&((20 + sctp.len()) as u16).to_be_bytes());
        ip.extend_from_slice(&[0, 1, 0, 0, 64, 132, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
        ip.extend_from_slice(&sctp);
        let mut eth = vec![0u8; 12];
        eth.extend_from_slice(&0x0800u16.to_be_bytes());
        eth.extend_from_slice(&ip);

        let mut rpt = TelecomDissectReport::default();
        let (proto, _) = process_telecom_packet(&fake_pkt(0, 1, eth), &mut rpt);
        assert_eq!(proto, "M3UA");
        assert_eq!(rpt.ss7_map_opcodes.get(&71), Some(&1));
        assert_eq!(rpt.protocol_counts.get("TCAP"), Some(&1));
    }

    #[test]
    fn rtp_rtcp_zrtp_media_is_dissected_over_udp() {
        let rtp_payload: Vec<u8> = {
            let mut v = vec![0x80, 0x00]; // V=2, PT=0 (G.711 u-law)
            v.extend_from_slice(&1234u16.to_be_bytes()); // seq
            v.extend_from_slice(&9900u32.to_be_bytes()); // ts
            v.extend_from_slice(&0xB72A7104u32.to_be_bytes()); // ssrc
            v.extend_from_slice(&[0xF1, 0xEE, 0xE8, 0xE7]); // mu-law payload
            v
        };
        let mut rtcp = vec![0x81, 200]; // V=2, RC=1, PT=200 (SR) -> compound RTCP
        rtcp.extend_from_slice(&[0x00, 0x01, 0x00, 0x02]);
        rtcp.extend_from_slice(&0xB72A7104u32.to_be_bytes());
        rtcp.extend_from_slice(&[0u8; 8]); // report-block filler to reach 12+ bytes
        let mut zrtp = vec![0x10, 0x00, 0x00, 0x14];
        zrtp.extend_from_slice(b"ZRTP");
        zrtp.extend_from_slice(&0x11223344u32.to_be_bytes());
        zrtp.extend_from_slice(&[0x50, 0x5A, 0x00, 0x1D, 0x48, 0x65, 0x6C, 0x6C, 0x6F]);

        let wrap = |pay: Vec<u8>| {
            let mut udp = vec![0u8; 8];
            udp[4..6].copy_from_slice(&((8 + pay.len()) as u16).to_be_bytes());
            udp.extend_from_slice(&pay);
            let mut ip = vec![0x45, 0x00];
            ip.extend_from_slice(&((20 + udp.len()) as u16).to_be_bytes());
            ip.extend_from_slice(&[0, 1, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2]);
            ip.extend_from_slice(&udp);
            let mut eth = vec![0u8; 12];
            eth.extend_from_slice(&0x0800u16.to_be_bytes());
            eth.extend_from_slice(&ip);
            eth
        };

        let mut rpt = TelecomDissectReport::default();
        let (p, _) = process_telecom_packet(&fake_pkt(0, 1, wrap(rtp_payload)), &mut rpt);
        assert_eq!(p, "RTP");
        assert_eq!(rpt.rtp_payload_types.get(&0), Some(&1));
        let (p, _) = process_telecom_packet(&fake_pkt(1, 1, wrap(rtcp)), &mut rpt);
        assert_eq!(p, "RTCP");
        let (p, _) = process_telecom_packet(&fake_pkt(2, 1, wrap(zrtp)), &mut rpt);
        assert_eq!(p, "ZRTP");
    }

    #[test]
    fn gsmtap_lte_rrc_forwards_smc_and_embedded_nas_events() {
        let mut pkt = vec![2u8, 4, 13, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]; // type=13 LTE_RRC, sub=5 DL_DCCH
        pkt.extend_from_slice(&[0x32, 0x00, 0x00]); // EEA0/EIA0
        let mut rpt = TelecomDissectReport::default();
        handle_gsmtap(0, &pkt, &mut rpt);
        assert_eq!(rpt.lte_rrc_c1_choices.get(&6), Some(&1));
        assert_eq!(rpt.events.len(), 1);
        assert_eq!(rpt.events[0].cipher_alg, Some(0));
    }
}
