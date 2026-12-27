//! DLT 177 (Linux LAPD / LAPB-with-pseudoheader) decoding for GSM Abis captures.
//!
//! Real Abis captures (BTS<->BSC, e.g. the classic `abis-accept-network.pcap` /
//! `abis-reject-network.pcap` sample pair) carry raw LAPD frames: a 2-byte Q.921
//! address field (SAPI/TEI/C-R), a control field, and either LAPDm data
//! (SAPI 62/63) or Q.931 call control (SAPI 0). Some capture tools prepend a
//! 4-byte big-endian frame-length pseudoheader; both variants are handled.

/// Q.931 message types (ITU-T Q.931 Table 7.3.2.B).
pub fn q931_msg_name(msg_type: u8) -> Option<&'static str> {
    Some(match msg_type {
        0x00 => "ESCAPE",
        0x01 => "ALERTING",
        0x02 => "CALL PROCEEDING",
        0x03 => "PROGRESS",
        0x05 => "SETUP",
        0x06 => "GROUP SERVICE",
        0x07 => "CONNECT",
        0x08 => "RESYNC REQ",
        0x09 => "RESYNC RESP",
        0x0A => "VERSION",
        0x0B => "GROUP SERVICE ACK",
        0x0D => "SETUP ACKNOWLEDGE",
        0x0F => "CONNECT ACKNOWLEDGE",
        0x20 => "USER INFORMATION",
        0x21 => "SUSPEND REJECT",
        0x22 => "RESUME REJECT",
        0x24 => "HOLD",
        0x25 => "SUSPEND",
        0x26 => "RESUME",
        0x28 => "HOLD ACKNOWLEDGE",
        0x2D => "SUSPEND ACKNOWLEDGE",
        0x2E => "RESUME ACKNOWLEDGE",
        0x30 => "HOLD REJECT",
        0x31 => "RETRIEVE",
        0x33 => "RETRIEVE ACKNOWLEDGE",
        0x37 => "RETRIEVE REJECT",
        0x40 => "DETACH",
        0x45 => "DISCONNECT",
        0x46 => "RESTART",
        0x48 => "DETACH ACKNOWLEDGE",
        0x4D => "RELEASE",
        0x4E => "RESTART ACKNOWLEDGE",
        0x5A => "RELEASE COMPLETE",
        0x60 => "SEGMENT",
        0x62 => "FACILITY",
        0x64 => "REGISTER",
        0x6A => "FACILITY ACKNOWLEDGE",
        0x6E => "NOTIFY",
        0x72 => "FACILITY REJECT",
        0x75 => "STATUS ENQUIRY",
        0x79 => "CONGESTION CONTROL",
        0x7B => "INFORMATION",
        0x7D => "STATUS",
        _ => return None,
    })
}

/// A decoded Q.931 message riding a LAPD UI frame (SAPI 0).
#[derive(Clone, Debug)]
pub struct Q931Info {
    pub msg_type: u8,
    pub msg_name: Option<String>,
    pub call_ref: Option<u16>,
    /// `true` when a standards-track Q.921 data-link connection element
    /// (length 6/7 prefix) was present; `false` when the message type was
    /// taken from a bare leading octet (vendor/legacy layouts).
    pub standard_layout: bool,
    /// Cause IE (element 0x7C) when present: (location, cause value).
    pub cause: Option<(u8, u8)>,
}

/// A decoded LAPD frame.
#[derive(Clone, Debug)]
pub struct LapdInfo {
    pub sapi: u8,
    pub tei: Option<u8>,
    /// C/R bit of the address field (network side when set).
    pub network_side: bool,
    /// Control-field summary: `UI`, `I`, `SREJ`, `RR`, `REJ`, `RNR`,
    /// `SABME`, `DM`, `DISC`, `FRMR`, or `U(0x..)` for unrecognised
    /// unnumbered frames.
    pub control: String,
    pub q931: Option<Q931Info>,
}

/// Strip the optional 4-byte big-endian frame-length pseudoheader some
/// capture tools prepend for DLT 177. A prefix is only stripped when it
/// exactly matches the remaining byte count.
pub fn strip_dlt177_prefix(data: &[u8]) -> &[u8] {
    if data.len() >= 5 {
        let declared = u32::from_be_bytes([data[0], data[1], data[2], data[3]]) as usize;
        if declared == data.len() - 4 {
            return &data[4..];
        }
    }
    data
}

fn control_name(c0: u8) -> String {
    // Q.921: control octet low bits 11 = unnumbered, 01 = supervisory,
    // 00/10 = information transfer (2-byte control field).
    match c0 & 0x03 {
        0x03 => match c0 & !0x10 {
            0x03 => "UI".to_string(),
            0x0F => "DM".to_string(),
            0x43 => "DISC".to_string(),
            0x87 => "FRMR".to_string(),
            0x6F => "SABME".to_string(),
            other => format!("U(0x{other:02x})"),
        },
        0x01 => match (c0 >> 2) & 0x03 {
            0x00 => "SREJ".to_string(),
            0x01 => "RR".to_string(),
            0x02 => "REJ".to_string(),
            _ => "RNR".to_string(),
        },
        _ => "I".to_string(),
    }
}

/// Best-effort scan for a Q.931 Cause information element (id 0x7C):
/// `[7C][len>=4][coding+ext][location][cause value ...]`.
fn scan_cause_ie(buf: &[u8]) -> Option<(u8, u8)> {
    let mut o = 0usize;
    while let Some(p) = buf[o..].iter().position(|&b| b == 0x7C) {
        let at = o + p;
        if let Some(&len) = buf.get(at + 1)
            && len >= 4
            && at + 2 + len as usize <= buf.len()
        {
            let location = buf[at + 3] & 0x07;
            let cause = buf[at + 4] & 0x7F;
            return Some((location, cause));
        }
        o = at + 1;
    }
    None
}

fn decode_q931(info: &[u8]) -> Option<Q931Info> {
    if info.is_empty() {
        return None;
    }
    // Standards-track Q.921 data-link connection element: a leading length
    // octet (6 for 2-byte call references, 7 for 3-byte) then
    // [call reference][extension/flags][message type]; the message type
    // sits at index `len - 2` from the start of the frame payload.
    if info.len() >= 6 && matches!(info[0], 6 | 7) {
        let l = usize::from(info[0]);
        let msg_at = l - 2;
        if info.len() > msg_at {
            let call_ref = u16::from_be_bytes([info[1], info[2]]);
            let msg_type = info[msg_at];
            let cause = scan_cause_ie(&info[..(l + 1).min(info.len())]);
            return Some(Q931Info {
                msg_type,
                msg_name: q931_msg_name(msg_type).map(str::to_string),
                call_ref: Some(call_ref),
                standard_layout: true,
                cause,
            });
        }
    }
    // Vendor/legacy layouts seen on real Abis taps: the message type (or an
    // opaque first octet) sits directly after the control field.
    let msg_type = info[0];
    Some(Q931Info {
        msg_type,
        msg_name: q931_msg_name(msg_type).map(str::to_string),
        call_ref: None,
        standard_layout: false,
        cause: scan_cause_ie(info),
    })
}

fn decode_score(info: &LapdInfo) -> u8 {
    let mut score = 1;
    if matches!(info.sapi, 0 | 62 | 63) {
        score += 4;
    }
    if !info.control.starts_with("U(") && info.control != "I" {
        score += 4;
    }
    if info.q931.is_some() {
        score += 2;
    }
    if info.tei.is_some() {
        score += 1;
    }
    score
}

/// Real-world DLT 177 taps disagree on framing: some prepend a 4-byte
/// big-endian frame-length pseudoheader, the classic Abis sample captures
/// prepend a 16-byte Linux capture header. Probe the common candidate
/// offsets and keep the best-scoring LAPD decode.
pub fn decode_lapd_packet(data: &[u8]) -> Option<(usize, LapdInfo)> {
    let mut best: Option<(u8, usize, LapdInfo)> = None;
    for &off in &[0usize, 4, 16, 20] {
        if data.len() <= off + 4 {
            break;
        }
        let frame = if off == 0 {
            strip_dlt177_prefix(data)
        } else {
            &data[off..]
        };
        if let Some(info) = decode_lapd_frame(frame) {
            let score = decode_score(&info);
            if best.as_ref().is_none_or(|(bs, _, _)| score > *bs) {
                best = Some((score, off, info));
            }
        }
    }
    best.map(|(_, off, info)| (off, info))
}

/// Decode one LAPD frame (address + control + information).
pub fn decode_lapd_frame(frame: &[u8]) -> Option<LapdInfo> {
    if frame.len() < 4 {
        return None;
    }
    let b0 = frame[0];
    let b1 = frame[1];
    let (addr_len, sapi, tei, network_side) = if b1 & 0x01 == 1 {
        (2, b0 >> 2, Some((b1 >> 1) & 0x7F), b0 & 0x02 != 0)
    } else if frame.len() >= 6 && frame[3] & 0x01 == 1 {
        // 4-byte address extension.
        (
            4,
            b0 >> 2,
            Some(((b1 >> 1) & 0x7F) | ((frame[2] & 0x7F) << 7)),
            b0 & 0x02 != 0,
        )
    } else {
        (2, b0 >> 2, None, b0 & 0x02 != 0)
    };
    let ctrl_at = addr_len;
    if frame.len() <= ctrl_at {
        return None;
    }
    let c0 = frame[ctrl_at];
    let control = control_name(c0);
    // Unnumbered/supervisory frames carry a 1-byte control field; I frames 2.
    let info_start = ctrl_at + if c0 & 0x01 == 0 { 2 } else { 1 };
    let q931 = if sapi == 0 && control == "UI" && frame.len() > info_start {
        decode_q931(&frame[info_start..])
    } else {
        None
    };
    Some(LapdInfo {
        sapi,
        tei,
        network_side,
        control,
        q931,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_matching_length_pseudoheader_only() {
        let frame = [0x00, 0x03, 0x03, 0x06, 0x01, 0x02, 0x03, 0x05, 0x00];
        let mut with = vec![0u8; 4];
        with.extend_from_slice(&frame);
        with[0..4].copy_from_slice(&((frame.len()) as u32).to_be_bytes());
        assert_eq!(strip_dlt177_prefix(&with), &frame[..]);
        // Non-matching "length" (e.g. a LAPD frame that starts with data) is kept.
        assert_eq!(strip_dlt177_prefix(&frame), &frame[..]);
    }

    #[test]
    fn decodes_standard_q931_setup_with_call_reference() {
        // SAPI 0, TEI 1, network side; UI; [len=6][callref 0102][flags 03][SETUP]
        let frame = [
            0x02, 0x03, 0x03, 0x06, 0x01, 0x02, 0x03, 0x05, 0x04, 0x03, 0xA1,
        ];
        let info = decode_lapd_frame(&frame).expect("lapd");
        assert_eq!(info.sapi, 0);
        assert_eq!(info.tei, Some(1));
        assert!(info.network_side);
        assert_eq!(info.control, "UI");
        let q = info.q931.expect("q931");
        assert!(q.standard_layout);
        assert_eq!(q.msg_name.as_deref(), Some("SETUP"));
        assert_eq!(q.call_ref, Some(0x0102));
    }

    #[test]
    fn extracts_cause_from_release_and_bare_layouts() {
        // Vendor layout: bare RELEASE (0x4D) + cause IE (normal clearing 0x10).
        let frame = [0x00, 0x03, 0x03, 0x4D, 0x7C, 0x04, 0x02, 0x81, 0x10, 0x00];
        let info = decode_lapd_frame(&frame).expect("lapd");
        let q = info.q931.expect("q931");
        assert!(!q.standard_layout);
        assert_eq!(q.msg_name.as_deref(), Some("RELEASE"));
        assert_eq!(q.cause, Some((0x01, 0x10)));

        // SAPI 62 LAPDm frames decode but carry no Q.931.
        let frame = [0xFA, 0x33, 0x03, 0x80, 0x80, 0x00, 0x05, 0x63, 0x00];
        let info = decode_lapd_frame(&frame).expect("lapd");
        assert_eq!(info.sapi, 62);
        assert_eq!(info.tei, Some(25));
        assert!(info.q931.is_none());
    }

    #[test]
    fn names_supervisory_and_unnumbered_controls() {
        assert_eq!(control_name(0x03), "UI");
        assert_eq!(control_name(0x05), "RR");
        assert_eq!(control_name(0x09), "REJ");
        assert_eq!(control_name(0x0D), "RNR");
        assert_eq!(control_name(0x7F), "SABME");
        assert_eq!(control_name(0x10), "I");
    }
}
