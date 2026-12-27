#![forbid(unsafe_code)]

//! Core cellular, IMS/VoLTE & SS7 protocol dissectors:
//! - `SCTP` multi-chunk parser (`PPID`: `18`=S1AP, `60`=NGAP, `3`=M3UA, `46`/`47`=Diameter)
//! - `GTPv1-C` / `GTP-U` / `GTPv2-C` (UDP `2123` / `2152`)
//! - `PFCP` (UDP `8805`)
//! - `Diameter` (TCP/SCTP `3868`, multi-PDU framing)
//! - `SIP` / `SDP` (UDP/TCP `5060`/`5061` + heuristic, request `sip.Method` + `Content-Length` bounds)
//! - `SS7` (`M3UA` -> `SCCP` -> `TCAP` BER -> `GSM MAP` BER `opCode`)

use crate::telecom::asn1::{BerClass, BerNode, decode_ber_uint, parse_ber_tlv};

#[inline]
fn u16_be(b: &[u8], off: usize) -> Option<u16> {
    let s = b.get(off..off + 2)?;
    Some(u16::from_be_bytes([s[0], s[1]]))
}

#[inline]
fn u32_be(b: &[u8], off: usize) -> Option<u32> {
    let s = b.get(off..off + 4)?;
    Some(u32::from_be_bytes([s[0], s[1], s[2], s[3]]))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SctpDataChunk<'a> {
    pub ppid: u32,
    pub payload: &'a [u8],
}

/// Extract all `SCTP DATA` chunks (`chunk_type == 0`) from an SCTP packet.
pub fn parse_sctp_data_chunks(sctp: &[u8]) -> Vec<SctpDataChunk<'_>> {
    let mut chunks = Vec::new();
    if sctp.len() < 12 {
        return chunks;
    }
    let mut off = 12usize;
    while off + 4 <= sctp.len() {
        let ctype = sctp[off];
        let clen = usize::from(u16_be(sctp, off + 2).unwrap_or(0));
        if clen < 4 || off + clen > sctp.len() {
            break;
        }
        if ctype == 0 && clen >= 16 {
            let ppid = u32_be(sctp, off + 12).unwrap_or(0);
            chunks.push(SctpDataChunk {
                ppid,
                payload: &sctp[off + 16..off + clen],
            });
        }
        let step = clen.next_multiple_of(4);
        if step == 0 {
            break;
        }
        off = off.saturating_add(step);
    }
    chunks
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct GtpInfo {
    pub version: u8,
    pub msg_type: u8,
    pub teid: Option<u32>,
    pub has_teid_flag: bool,
    pub length: u16,
    pub truncated: bool,
}

/// Decode `GTPv1-C` / `GTP-U` / `GTPv2-C` header (`UDP` `2123` / `2152`).
pub fn parse_gtp(data: &[u8]) -> Option<GtpInfo> {
    if data.len() < 8 {
        return None;
    }
    let flags = data[0];
    let version = (flags >> 5) & 0x07;
    if version != 1 && version != 2 {
        return None;
    }
    let msg_type = data[1];
    let length = u16_be(data, 2)?;
    let truncated = usize::from(length) + 4 > data.len();
    if version == 2 {
        let has_t = (flags & 0x08) != 0;
        let teid = if has_t && data.len() >= 12 {
            u32_be(data, 4)
        } else {
            None
        };
        return Some(GtpInfo {
            version: 2,
            msg_type,
            teid,
            has_teid_flag: has_t,
            length,
            truncated,
        });
    }
    let teid = u32_be(data, 4);
    Some(GtpInfo {
        version: 1,
        msg_type,
        teid,
        has_teid_flag: true,
        length,
        truncated,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PfcpInfo {
    pub version: u8,
    pub msg_type: u8,
    pub s_flag: bool,
    pub seid: Option<u64>,
    pub length: u16,
    pub truncated: bool,
}

/// Decode a `PFCP` message header (`UDP` `8805`).
pub fn parse_pfcp(data: &[u8]) -> Option<PfcpInfo> {
    if data.len() < 8 {
        return None;
    }
    let flags = data[0];
    let version = (flags >> 5) & 0x07;
    if version != 1 {
        return None;
    }
    let s_flag = (flags & 0x01) != 0;
    let msg_type = data[1];
    let length = u16_be(data, 2)?;
    let truncated = usize::from(length) + 4 > data.len();
    let seid = if s_flag && data.len() >= 12 {
        let s = &data[4..12];
        Some(u64::from_be_bytes([
            s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
        ]))
    } else {
        None
    };
    Some(PfcpInfo {
        version,
        msg_type,
        s_flag,
        seid,
        length,
        truncated,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DiameterPduInfo {
    pub version: u8,
    pub msg_len: u32,
    pub cmd_flags: u8,
    pub cmd_code: u32,
    pub app_id: u32,
    pub truncated: bool,
}

/// Decode one or more `Diameter` PDUs inside a TCP/SCTP payload (`port 3868`).
pub fn parse_diameter_pdus(data: &[u8]) -> (Vec<DiameterPduInfo>, bool) {
    let mut out = Vec::new();
    let mut off = 0usize;
    let mut any_malformed = false;
    while off + 20 <= data.len() && out.len() < 32 {
        if data[off] != 1 {
            break;
        }
        let msg_len = (u32::from(data[off + 1]) << 16)
            | (u32::from(data[off + 2]) << 8)
            | u32::from(data[off + 3]);
        if msg_len < 20 {
            any_malformed = true;
            break;
        }
        let cmd_flags = data[off + 4];
        let cmd_code = (u32::from(data[off + 5]) << 16)
            | (u32::from(data[off + 6]) << 8)
            | u32::from(data[off + 7]);
        let app_id = u32_be(data, off + 8).unwrap_or(0);
        let truncated = off.saturating_add(msg_len as usize) > data.len();
        if truncated {
            any_malformed = true;
        }
        out.push(DiameterPduInfo {
            version: 1,
            msg_len,
            cmd_flags,
            cmd_code,
            app_id,
            truncated,
        });
        if truncated {
            break;
        }
        off += msg_len as usize;
    }
    (out, any_malformed)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SipInfo {
    pub method: Option<String>,
    pub status_code: Option<u16>,
    pub has_sdp: bool,
    pub malformed: bool,
}

const SIP_METHODS: &[&str] = &[
    "INVITE",
    "ACK",
    "BYE",
    "CANCEL",
    "OPTIONS",
    "REGISTER",
    "PRACK",
    "SUBSCRIBE",
    "NOTIFY",
    "PUBLISH",
    "INFO",
    "REFER",
    "MESSAGE",
    "UPDATE",
];

/// Decode a `SIP`/`SDP` message (`UDP`/`TCP` `5060`/`5061` or heuristic start-line).
pub fn parse_sip(data: &[u8]) -> Option<SipInfo> {
    let text = std::str::from_utf8(data).ok()?;
    let first_line = text.lines().next()?.trim_end_matches('\r');
    let mut method = None;
    let mut status_code = None;
    if let Some(rest) = first_line.strip_prefix("SIP/2.0 ") {
        status_code = rest
            .split_whitespace()
            .next()
            .and_then(|s| s.parse::<u16>().ok());
        status_code?;
    } else {
        let tok = first_line.split_whitespace().next()?;
        if SIP_METHODS.contains(&tok) && first_line.contains("SIP/2.0") {
            method = Some(tok.to_string());
        } else {
            return None;
        }
    }

    let mut malformed = false;
    let mut has_sdp = false;
    let sep = text
        .find("\r\n\r\n")
        .map(|i| (i, 4usize))
        .or_else(|| text.find("\n\n").map(|i| (i, 2usize)));
    let (hdrs, body) = match sep {
        Some((idx, slen)) => (&text[..idx], &text[idx + slen..]),
        None => (text, ""),
    };

    for line in hdrs.lines() {
        let low = line.to_ascii_lowercase();
        if let Some(val) = low
            .strip_prefix("content-length:")
            .or_else(|| low.strip_prefix("l:"))
        {
            if let Ok(clen) = val.trim().parse::<usize>() {
                if clen > body.len() {
                    malformed = true;
                }
            } else {
                malformed = true;
            }
        } else if low.starts_with("content-type:") && low.contains("application/sdp") {
            has_sdp = true;
        }
    }
    if !body.is_empty() && (body.contains("\nv=") || body.starts_with("v=0")) {
        has_sdp = true;
    }

    Some(SipInfo {
        method,
        status_code,
        has_sdp,
        malformed,
    })
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Ss7Info {
    pub has_m3ua: bool,
    pub m3ua_msg_type: Option<u8>,
    pub has_m2ua: bool,
    pub m2ua_msg_type: Option<u8>,
    pub sccp_msg_type: Option<u8>,
    pub tcap_detected: bool,
    pub map_opcodes: Vec<u64>,
    pub isup_msg_types: Vec<u64>,
    pub ranap_procedure_codes: Vec<u64>,
    pub dtap_mm_types: Vec<u64>,
    pub malformed: bool,
}

fn collect_tcap_map_opcodes(node: &BerNode<'_>, out: &mut Vec<u64>) {
    // TCAP ComponentPortion (Application 12 / Context [12]) -> Invoke [1] / ReturnResultLast [2]:
    // `opCode` is Universal INTEGER (tag 2) or localValue INTEGER inside Invoke/Component.
    if node.class == BerClass::ContextSpecific && node.tag == 1 && node.constructed {
        // Invoke: children typically [invokeID INTEGER, linkedID?, opCode INTEGER/OID, parameter...]
        for ch in &node.children {
            if ch.class == BerClass::Universal
                && ch.tag == 2
                && !ch.constructed
                && let Some(val) = decode_ber_uint(ch.value)
            {
                // First INTEGER is invokeID, second INTEGER (if opCode localValue) follows;
                // collect localValue when > 0 or second integer in Invoke.
                let int_count = node
                    .children
                    .iter()
                    .take_while(|c| c.raw.as_ptr() <= ch.raw.as_ptr())
                    .filter(|c| c.class == BerClass::Universal && c.tag == 2)
                    .count();
                if int_count >= 2 && val <= 255 {
                    out.push(val);
                }
            }
        }
    }
    for ch in &node.children {
        collect_tcap_map_opcodes(ch, out);
    }
}

/// Decode `M3UA` (`PPID = 3` or SCTP port `2905`) -> `SCCP` -> `TCAP` BER -> `MAP` opcodes.
pub fn parse_m3ua_stack(m3ua: &[u8]) -> Option<Ss7Info> {
    if m3ua.len() < 8 || m3ua[0] != 1 {
        return None;
    }
    let msg_class = m3ua[2];
    let msg_type = m3ua[3];
    let msg_len = u32_be(m3ua, 4)? as usize;
    if msg_len < 8 {
        return None;
    }
    let malformed_len = msg_len > m3ua.len();
    let mut info = Ss7Info {
        has_m3ua: true,
        m3ua_msg_type: Some(msg_type),
        has_m2ua: false,
        m2ua_msg_type: None,
        sccp_msg_type: None,
        tcap_detected: false,
        map_opcodes: Vec::new(),
        isup_msg_types: Vec::new(),
        ranap_procedure_codes: Vec::new(),
        dtap_mm_types: Vec::new(),
        malformed: malformed_len,
    };

    // M3UA Transfer Messages (class=1, type=1 DATA): search TLVs for Protocol Data tag `0x0210`
    if msg_class == 1 && msg_type == 1 && !malformed_len {
        let mut off = 8usize;
        while off + 4 <= msg_len {
            let ptag = u16_be(m3ua, off).unwrap_or(0);
            let plen = usize::from(u16_be(m3ua, off + 2).unwrap_or(0));
            if plen < 4 || off + plen > msg_len {
                info.malformed = true;
                break;
            }
            if ptag == 0x0210 && plen > 16 {
                // M3UA Protocol Data header is 12B (OPC, DPC, SI, NI, MP, SLS) after 4B TLV header
                let si = m3ua[off + 12];
                let user_data = &m3ua[off + 16..off + plen];
                if si == 3 {
                    // SCCP
                    parse_sccp_into(user_data, &mut info);
                }
            }
            off += plen.next_multiple_of(4);
        }
    }

    Some(info)
}

/// Decode raw `SCCP` (`DLT_MTP3` or inside `M3UA`) -> `TCAP` BER -> `MAP` opcodes.
pub fn parse_sccp_into(sccp: &[u8], info: &mut Ss7Info) {
    if sccp.is_empty() {
        return;
    }
    let msg_type = sccp[0];
    info.sccp_msg_type = Some(msg_type);
    // Connected-mode SCCP (CR/CC/DT1/AK/...): RANAP rides directly behind
    // the fixed part; scan the whole message for RANAP/DTAP signatures.
    if matches!(msg_type, 0x01 | 0x02 | 0x06 | 0x81 | 0x82 | 0x86 | 0x8A) {
        parse_ranap_into(sccp, info);
        return;
    }
    // UDT (0x09) or XUDT (0x11)
    let data_ptr = match msg_type {
        0x09 if sccp.len() >= 5 => {
            // [type(1), proto_class(1), ptr1(1), ptr2(1), ptr3(1)]
            let p3 = usize::from(sccp[4]);
            4usize.checked_add(p3)
        }
        0x11 if sccp.len() >= 7 => {
            let p3 = usize::from(sccp[5]);
            5usize.checked_add(p3)
        }
        _ => None,
    };
    if let Some(len_off) = data_ptr
        && len_off < sccp.len()
    {
        let ulen = usize::from(sccp[len_off]);
        if let Some(user) = sccp.get(len_off + 1..len_off + 1 + ulen)
            && !user.is_empty()
        {
            let mut tcap = false;
            if let Ok((node, _)) = parse_ber_tlv(user)
                && node.class == BerClass::Application
                && node.tag <= 7
            {
                info.tcap_detected = true;
                collect_tcap_map_opcodes(&node, &mut info.map_opcodes);
                tcap = true;
            }
            // Not TCAP: try RANAP (3G RAN, SSN 136/142) with embedded DTAP.
            if !tcap {
                parse_ranap_into(user, info);
            }
        } else {
            info.malformed = true;
        }
    }
}

/// ISUP message type codes seen on the wire (Q.763); unknown codes are
/// reported numerically by the caller.
pub fn isup_message_name(code: u64) -> Option<&'static str> {
    Some(match code {
        1 => "IAM",
        2 => "SAM",
        3 => "INC",
        4 => "STB",
        6 => "ACM",
        9 => "ANM",
        12 => "REL",
        16 => "RLC",
        _ => return None,
    })
}

/// RANAP procedure codes (TS 25.413) for human-readable summaries.
pub fn ranap_procedure_name(code: u64) -> Option<&'static str> {
    Some(match code {
        1 => "IuRelease",
        3 => "IuReleaseCommand",
        10 => "RABAssignmentRequest",
        11 => "RABAssignmentResponse",
        15 => "CommonID",
        18 => "LocationReportingControl",
        19 => "InitialUE-Message",
        20 => "DirectTransfer",
        23 => "Paging",
        _ => return None,
    })
}

/// Decode the ISUP minimum: 12-bit CIC (Q.763: low 6 bits in octet 1,
/// high 6 bits in octet 2) plus the 1-octet message type.
pub fn parse_isup_head(isup: &[u8]) -> Option<(u16, u8)> {
    if isup.len() < 3 {
        return None;
    }
    let cic = (u16::from(isup[0] & 0x3F)) | ((u16::from(isup[1] & 0x3F)) << 6);
    Some((cic, isup[2]))
}

/// Decode an MTP3 MSU payload (routing label octet 1 = SIO, 4 label octets,
/// then the user part). Feeds SCCP/TCAP/MAP or ISUP decoding into `info`.
pub fn dissect_mtp3_msu(msu: &[u8], info: &mut Ss7Info) {
    if msu.len() < 6 {
        return;
    }
    let si = msu[0] & 0x3F;
    let user = &msu[5..];
    match si {
        3 => parse_sccp_into(user, info),
        5 => {
            if let Some((cic, mt)) = parse_isup_head(user) {
                info.isup_msg_types.push(u64::from(mt));
                let _ = cic;
            }
        }
        _ => {}
    }
}

/// Decode `M2UA` (SCTP `PPID = 2`) DATA messages: TLV parameters carry the
/// MTP3 MSU (protocol-data tags >= 0x0300 in point-to-point emulation).
pub fn parse_m2ua_stack(m2ua: &[u8]) -> Option<Ss7Info> {
    if m2ua.len() < 8 || m2ua[0] != 1 {
        return None;
    }
    let msg_type = m2ua[3];
    let msg_len = u32_be(m2ua, 4)? as usize;
    if msg_len < 8 {
        return None;
    }
    let mut info = Ss7Info {
        has_m3ua: false,
        m3ua_msg_type: None,
        has_m2ua: true,
        m2ua_msg_type: Some(msg_type),
        sccp_msg_type: None,
        tcap_detected: false,
        map_opcodes: Vec::new(),
        isup_msg_types: Vec::new(),
        ranap_procedure_codes: Vec::new(),
        dtap_mm_types: Vec::new(),
        malformed: msg_len > m2ua.len(),
    };
    if msg_type != 1 {
        return Some(info);
    }
    let end = msg_len.min(m2ua.len());
    let mut off = 8usize;
    while off + 4 <= end {
        let tag = u16_be(m2ua, off)?;
        let plen = usize::from(u16_be(m2ua, off + 2)?);
        if plen < 4 {
            break;
        }
        // Some stacks overstate the parameter length; clamp to the message.
        let data_end = (off + 4 + plen).min(end);
        if tag >= 0x0300 && off + 4 < data_end {
            dissect_mtp3_msu(&m2ua[off + 4..data_end], &mut info);
        }
        off += 4 + plen.next_multiple_of(4);
    }
    Some(info)
}

/// RANAP-PDU (TS 25.413, PER): `initiatingMessage` and friends are the first
/// PER alternatives (low choice bits in octet 0). Extract procedure codes
/// from `procedureCode` IEs (tag 0x40, length 1) and DTAP payloads
/// (pseudo-length-prefixed `7E 7E` CCITT frames) for BSSAP DirectTransfer.
pub fn parse_ranap_into(pdu: &[u8], info: &mut Ss7Info) {
    // procedureCode shows up as [0x00|0x01|0x40][code] in the observed PER
    // encodings (the named value-list code is carried literally). Take the
    // first well-formed candidate only to limit false positives from address
    // fields; known codes: 1 IuRelease, 3 IuReleaseCommand, 10/11 RAB,
    // 15 CommonID, 18 LocationReporting, 19 InitialUE-Message, 20
    // DirectTransfer, 23 Paging, 26/27 Relocation.
    const KNOWN: &[u64] = &[1, 3, 10, 11, 15, 18, 19, 20, 23, 26, 27];
    let mut cands: Vec<u64> = Vec::new();
    let mut i = 1usize;
    while i < pdu.len() && cands.len() < 8 {
        if matches!(pdu[i - 1], 0x00 | 0x01 | 0x40)
            && KNOWN.contains(&u64::from(pdu[i]))
            && !cands.contains(&u64::from(pdu[i]))
        {
            cands.push(u64::from(pdu[i]));
        }
        i += 1;
    }
    // IuRelease (1) is also produced by SCCP local-reference pairs ();
    // only keep it when no unambiguous code was found.
    if cands.iter().any(|&c| c != 1) {
        cands.retain(|&c| c != 1);
    }
    info.ranap_procedure_codes.extend(cands.into_iter().take(2));
    // DTAP: 7E 7E <discard> <inner ...> 7E pairs; MM/RR message type is the
    // first octet after the discard tag.
    let mut j = 0usize;
    while j + 3 < pdu.len() && info.dtap_mm_types.len() < 4 {
        if pdu[j] == 0x7E && pdu[j + 1] == 0x7E {
            info.dtap_mm_types.push(u64::from(pdu[j + 2]));
            j += 3;
        } else {
            j += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_gtpv2_pfcp_diameter_and_sip_bounds() {
        let gtp = [0x48, 32, 0x00, 0x08, 0x00, 0x00, 0x00, 0x00, 0, 0, 0, 1];
        let g = parse_gtp(&gtp).expect("gtpv2");
        assert_eq!(g.version, 2);
        assert_eq!(g.msg_type, 32);
        assert!(!g.truncated);

        let pfcp = [0x21, 50, 0x00, 0x0C, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0];
        let p = parse_pfcp(&pfcp).expect("pfcp");
        assert_eq!(p.msg_type, 50);
        assert_eq!(p.seid, Some(1));
        assert!(!p.truncated);

        let sip_bad = b"INVITE sip:alice@ims.example SIP/2.0\r\nContent-Length: 500\r\n\r\nv=0\r\n";
        let s = parse_sip(sip_bad).expect("sip");
        assert_eq!(s.method.as_deref(), Some("INVITE"));
        assert!(s.has_sdp);
        assert!(s.malformed);
    }

    #[test]
    fn parses_m3ua_sccp_tcap_map_opcode_stack_and_sctp_chunks() {
        // M3UA DATA (class=1, type=1) -> protocol data param 0x0210 -> SCCP UDT -> TCAP Begin -> MAP Invoke ATI (71)
        let comp = [0xA1u8, 0x06, 0x02, 0x01, 0x01, 0x02, 0x01, 0x47];
        let mut comp_seq = vec![0x6C, comp.len() as u8];
        comp_seq.extend_from_slice(&comp);
        let mut tcap = vec![0x62, comp_seq.len() as u8];
        tcap.extend_from_slice(&comp_seq);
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
        let m3ua_data_len = 16 + sccp.len();
        let mut param = Vec::new();
        param.extend_from_slice(&0x0210u16.to_be_bytes());
        param.extend_from_slice(&(m3ua_data_len as u16).to_be_bytes());
        param.extend_from_slice(&[0, 0, 0, 1, 0, 0, 0, 2, 3, 0, 0, 0]);
        param.extend_from_slice(&sccp);
        while !param.len().is_multiple_of(4) {
            param.push(0);
        }
        let mut m3ua = vec![0x01, 0x00, 0x01, 0x01];
        m3ua.extend_from_slice(&((8 + param.len()) as u32).to_be_bytes());
        m3ua.extend_from_slice(&param);
        let ss7 = parse_m3ua_stack(&m3ua).expect("m3ua");
        assert!(ss7.has_m3ua);
        assert!(ss7.tcap_detected);
        assert_eq!(ss7.map_opcodes, vec![71]);

        let mut sctp = vec![0u8; 12];
        sctp.extend_from_slice(&[0x00, 0x00]);
        sctp.extend_from_slice(&((16 + m3ua.len()) as u16).to_be_bytes());
        sctp.extend_from_slice(&[0u8; 8]);
        sctp.extend_from_slice(&3u32.to_be_bytes());
        sctp.extend_from_slice(&m3ua);
        let chunks = parse_sctp_data_chunks(&sctp);
        assert_eq!(chunks.len(), 1);
        assert_eq!(chunks[0].ppid, 3);
    }

    #[test]
    fn parses_diameter_multiple_pdus_and_rejects_invalid_headers() {
        let pdu = [
            0x01, 0x00, 0x00, 0x14, 0x80, 0x00, 0x01, 0x10, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
        ];
        let mut two = pdu.to_vec();
        two.extend_from_slice(&pdu);
        let (pdus, bad) = parse_diameter_pdus(&two);
        assert!(!bad);
        assert_eq!(pdus.len(), 2);
        assert_eq!(pdus[0].cmd_code, 272);
        let mut trunc = pdu.to_vec();
        trunc[3] = 0x40;
        let (tpdus, tbad) = parse_diameter_pdus(&trunc);
        assert!(tbad);
        assert_eq!(tpdus.len(), 1);
        assert!(tpdus[0].truncated);
    }
}

#[cfg(test)]
mod ss7_wave4_tests {
    use super::*;

    fn empty_info() -> Ss7Info {
        Ss7Info {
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
        }
    }

    #[test]
    fn m2ua_tlv_carries_mtp3_isup_msu() {
        let msu: Vec<u8> = vec![
            0x85, 0x02, 0x40, 0x00, 0x90, 0x0e, 0x00, 0x01, 0x11, 0x00, 0x00, 0x0a, 0x03, 0x02,
            0x09, 0x07, 0x03, 0x90, 0x40, 0x38,
        ];
        let mut m2ua = vec![0x01, 0x06, 0x01, 0x01];
        m2ua.extend_from_slice(&((8 + 4 + msu.len()) as u32).to_be_bytes());
        m2ua.extend_from_slice(&[0x03, 0x00]);
        m2ua.extend_from_slice(&(msu.len() as u16).to_be_bytes());
        m2ua.extend_from_slice(&msu);
        let info = parse_m2ua_stack(&m2ua).expect("m2ua parsed");
        assert!(info.has_m2ua);
        assert_eq!(info.isup_msg_types, vec![1]);
    }

    #[test]
    fn isup_over_dlt140_fisiu_is_mtp3() {
        let msu: Vec<u8> = vec![
            0x85, 0x02, 0x40, 0x00, 0x90, 0x0e, 0x00, 0x01, 0x11, 0x00, 0x00, 0x0a, 0x03, 0x02,
            0x09, 0x07, 0x03, 0x90, 0x40, 0x38,
        ];
        let mut frame = vec![0x1d, 0x1d, msu.len() as u8];
        frame.extend_from_slice(&msu);
        let mut info = empty_info();
        let li = usize::from(frame[2] & 0x3F);
        assert_eq!(li, msu.len());
        dissect_mtp3_msu(&frame[3..3 + li], &mut info);
        assert_eq!(info.isup_msg_types, vec![1]);
    }

    #[test]
    fn ranap_procedure_code_extraction() {
        let mut info = empty_info();
        parse_ranap_into(&[0x00, 0x13, 0x40, 0x43, 0x00], &mut info);
        assert_eq!(info.ranap_procedure_codes, vec![19]);
        let mut info2 = empty_info();
        parse_ranap_into(&[0x00, 0x01, 0x00, 0x14, 0x40], &mut info2);
        assert_eq!(info2.ranap_procedure_codes, vec![20]);
    }
}
