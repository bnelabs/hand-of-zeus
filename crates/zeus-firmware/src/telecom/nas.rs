#![forbid(unsafe_code)]

//! Pure-Rust 3GPP NAS Layer-3 decoders:
//! - `5G NR NAS` (`5GMM` / `5GSM`, TS 24.501)
//! - `LTE NAS` (`EMM` / `ESM`, TS 24.301)
//! - `GSM L3` (`RR` / `MM` / `CC`, TS 24.008)

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct NasDecodeInfo {
    pub generation: &'static str, // "5G-NAS", "LTE-NAS", "GSM-NAS"
    pub security_header: u8,
    pub encrypted: bool,
    pub message_type: Option<u8>,
    pub is_session_mgmt: bool,
    pub cause_code: Option<u8>,
    pub cipher_alg: Option<u8>,
    pub integrity_alg: Option<u8>,
    pub suci_protection_scheme: Option<u8>,
    #[serde(default)]
    pub nested_nas: Vec<NasDecodeInfo>,
}

fn decode_nas_5gs_depth(b: &[u8], depth: usize) -> Option<NasDecodeInfo> {
    if b.len() < 3 || depth > 16 {
        return None;
    }
    let epd = b[0];
    if epd == 0x2E && b.len() >= 4 {
        let msg_type = b[3];
        return Some(NasDecodeInfo {
            generation: "5G-NAS",
            security_header: 0,
            encrypted: false,
            message_type: Some(msg_type),
            is_session_mgmt: true,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if epd != 0x7E {
        return None;
    }
    let sec_hdr = b[1] & 0x0F;
    if matches!(sec_hdr, 1 | 3) {
        if b.len() >= 10 {
            return decode_nas_5gs_depth(&b[7..], depth + 1).map(|mut inner| {
                inner.security_header = sec_hdr;
                inner
            });
        }
        return Some(NasDecodeInfo {
            generation: "5G-NAS",
            security_header: sec_hdr,
            encrypted: false,
            message_type: None,
            is_session_mgmt: false,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if matches!(sec_hdr, 2 | 4) {
        return Some(NasDecodeInfo {
            generation: "5G-NAS",
            security_header: sec_hdr,
            encrypted: true,
            message_type: None,
            is_session_mgmt: false,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if sec_hdr != 0 {
        return None;
    }

    let msg_type = b[2];
    let mut cause_code = None;
    let mut cipher_alg = None;
    let mut integrity_alg = None;
    let mut suci_protection_scheme = None;
    let mut nested_nas = Vec::new();

    match msg_type {
        // Registration Request (0x41): 5GS registration type + ngKSI (1B), 5GS mobile identity LV-E (u16 len)
        0x41 if b.len() >= 8 => {
            let id_len = usize::from(u16::from_be_bytes([b[4], b[5]]));
            if id_len >= 8 && b.len() >= 6 + id_len {
                let id_type = b[6] & 0x07;
                let supi_format = (b[6] >> 4) & 0x07;
                // TS 24.501 9.11.3.4 SUCI (`id_type == 1`, `supi_format == 0` IMSI):
                // [6]=hdr, [7..10]=MCC/MNC, [10..12]=Routing Indicator, [12]=Protection Scheme Id
                if id_type == 1 && supi_format == 0 {
                    suci_protection_scheme = Some(b[12] & 0x0F);
                }
            }
        }
        // Registration Reject (0x44) / Deregistration Request / Service Reject (0x4E)
        0x44 | 0x4E if b.len() >= 4 => {
            cause_code = Some(b[3]);
        }
        // Security Mode Command (0x5D): selected NAS security algorithms at `b[3]` (`cipher=hi, integrity=lo`)
        0x5D if b.len() >= 4 => {
            cipher_alg = Some((b[3] >> 4) & 0x0F);
            integrity_alg = Some(b[3] & 0x0F);
        }
        // Security Mode Complete (0x5E): optional NAS message container TLV-E (IEI = 0x71)
        0x5E if b.len() >= 6 && b[3] == 0x71 => {
            let len = usize::from(u16::from_be_bytes([b[4], b[5]]));
            if len >= 3
                && b.len() >= 6 + len
                && let Some(inner) = decode_nas_5gs_depth(&b[6..6 + len], depth + 1)
            {
                nested_nas.push(inner);
            }
        }
        // DL/UL NAS Transport (0x67 / 0x68): payload container type (1 nibble) + LV-E payload container
        0x67 | 0x68 if b.len() >= 6 => {
            let container_type = b[3] & 0x0F;
            let len = usize::from(u16::from_be_bytes([b[4], b[5]]));
            if b.len() >= 6 + len {
                let payload = &b[6..6 + len];
                if container_type == 1
                    && let Some(inner) = decode_nas_5gs_depth(payload, depth + 1)
                {
                    nested_nas.push(inner);
                }
            }
        }
        _ => {}
    }

    Some(NasDecodeInfo {
        generation: "5G-NAS",
        security_header: 0,
        encrypted: false,
        message_type: Some(msg_type),
        is_session_mgmt: false,
        cause_code,
        cipher_alg,
        integrity_alg,
        suci_protection_scheme,
        nested_nas,
    })
}

/// Decode a `5G NR NAS` (`5GMM`/`5GSM`) PDU per 3GPP TS 24.501.
///
/// Follows 3GPP TS 24.301 / TS 24.501 conventions:
/// - `EPD = 0x7E` (5GMM) or `0x2E` (5GSM)
/// - `security_header == 0`: plain 5G NAS (`msg_type` at `b[2]` for 5GMM, `b[3]` for 5GSM)
/// - `security_header == 1 | 3`: integrity-protected unencrypted (`MAC[2..6]`, `SQN[6]`, inner plain NAS at `b[7..]`)
/// - `security_header == 2 | 4`: integrity-protected + ciphered (`encrypted = true`, do not decode ciphertext!)
pub fn decode_nas_5gs(b: &[u8]) -> Option<NasDecodeInfo> {
    decode_nas_5gs_depth(b, 0)
}

/// Decode an `LTE NAS` (`EMM`/`ESM`) PDU per 3GPP TS 24.301.
///
/// - `PD = 0x07` (EMM) or `0x02` (ESM)
/// - `sec_hdr = (b[0] >> 4) & 0x0F`:
///   - `0`: plain NAS (`msg_type` at `b[1]` for EMM, `b[2]` for ESM)
///   - `1 | 3`: integrity-protected unencrypted -> recurse into `&b[6..]`
///   - `2 | 4`: ciphered -> `encrypted = true`
///   - `12`: Service Request (short 2-byte header)
pub fn decode_nas_eps(b: &[u8]) -> Option<NasDecodeInfo> {
    if b.len() < 2 {
        return None;
    }
    let sec_hdr = (b[0] >> 4) & 0x0F;
    let pd = b[0] & 0x0F;

    if sec_hdr == 12 && pd == 0x07 && b.len() >= 4 {
        // EMM Service Request (security header type 12)
        return Some(NasDecodeInfo {
            generation: "LTE-NAS",
            security_header: 12,
            encrypted: false,
            message_type: None,
            is_session_mgmt: false,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if matches!(sec_hdr, 1 | 3) && pd == 0x07 {
        if b.len() >= 8 {
            return decode_nas_eps(&b[6..]).map(|mut inner| {
                inner.security_header = sec_hdr;
                inner
            });
        }
        return Some(NasDecodeInfo {
            generation: "LTE-NAS",
            security_header: sec_hdr,
            encrypted: false,
            message_type: None,
            is_session_mgmt: false,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if matches!(sec_hdr, 2 | 4) && pd == 0x07 {
        return Some(NasDecodeInfo {
            generation: "LTE-NAS",
            security_header: sec_hdr,
            encrypted: true,
            message_type: None,
            is_session_mgmt: false,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if sec_hdr != 0 {
        return None;
    }

    if pd == 0x02 && b.len() >= 3 {
        return Some(NasDecodeInfo {
            generation: "LTE-NAS",
            security_header: 0,
            encrypted: false,
            message_type: Some(b[2]),
            is_session_mgmt: true,
            cause_code: None,
            cipher_alg: None,
            integrity_alg: None,
            suci_protection_scheme: None,
            nested_nas: Vec::new(),
        });
    }
    if pd != 0x07 {
        return None;
    }

    let msg_type = b[1];
    let mut cause_code = None;
    let mut cipher_alg = None;
    let mut integrity_alg = None;
    let mut nested_nas = Vec::new();

    match msg_type {
        // Attach Request (0x41): type/ksi(1B) + EPS mobile id LV + UE net cap LV + ESM msg container LV-E
        0x41 if b.len() >= 6 => {
            let id_len = usize::from(b[3]);
            let cap_off = 4usize.saturating_add(id_len);
            if cap_off < b.len() {
                let cap_len = usize::from(b[cap_off]);
                let esm_off = cap_off.saturating_add(1).saturating_add(cap_len);
                if esm_off + 2 <= b.len() {
                    let esm_len = usize::from(u16::from_be_bytes([b[esm_off], b[esm_off + 1]]));
                    if esm_len >= 3
                        && esm_off + 2 + esm_len <= b.len()
                        && let Some(esm) = decode_nas_eps(&b[esm_off + 2..esm_off + 2 + esm_len])
                    {
                        nested_nas.push(esm);
                    }
                }
            }
        }
        // Attach Accept (0x42): res(1B) + t3412(1B) + TAI list LV + ESM msg container LV-E
        0x42 if b.len() >= 7 => {
            let tai_len = usize::from(b[4]);
            let esm_off = 5usize.saturating_add(tai_len);
            if esm_off + 2 <= b.len() {
                let esm_len = usize::from(u16::from_be_bytes([b[esm_off], b[esm_off + 1]]));
                if esm_len >= 3
                    && esm_off + 2 + esm_len <= b.len()
                    && let Some(esm) = decode_nas_eps(&b[esm_off + 2..esm_off + 2 + esm_len])
                {
                    nested_nas.push(esm);
                }
            }
        }
        // Attach Complete (0x43): ESM msg container LV-E
        0x43 if b.len() >= 7 => {
            let esm_len = usize::from(u16::from_be_bytes([b[2], b[3]]));
            if esm_len >= 3
                && 4 + esm_len <= b.len()
                && let Some(esm) = decode_nas_eps(&b[4..4 + esm_len])
            {
                nested_nas.push(esm);
            }
        }
        // Attach Reject (0x44), TAU Reject (0x4B), Service Reject (0x4E)
        0x44 | 0x4B | 0x4E if b.len() >= 3 => {
            cause_code = Some(b[2]);
        }
        // Security Mode Command (0x5D): selected NAS security algorithms at `b[2]` (`EEA=hi, EIA=lo`)
        0x5D if b.len() >= 3 => {
            cipher_alg = Some((b[2] >> 4) & 0x0F);
            integrity_alg = Some(b[2] & 0x0F);
        }
        _ => {}
    }

    Some(NasDecodeInfo {
        generation: "LTE-NAS",
        security_header: 0,
        encrypted: false,
        message_type: Some(msg_type),
        is_session_mgmt: false,
        cause_code,
        cipher_alg,
        integrity_alg,
        suci_protection_scheme: None,
        nested_nas,
    })
}

/// Decode a `GSM L3` (`RR`=`0x06`, `MM`=`0x05`, `CC`=`0x03`, `GMM`=`0x08`) PDU.
pub fn decode_gsm_l3(b: &[u8]) -> Option<NasDecodeInfo> {
    if b.len() < 2 {
        return None;
    }
    let pd = b[0] & 0x0F;
    if !matches!(pd, 0x03 | 0x05 | 0x06 | 0x08) {
        return None;
    }
    let msg_type = if pd == 0x06 { b[1] } else { b[1] & 0x3F };
    let mut cause_code = None;
    let mut cipher_alg = None;
    // GSM RR Ciphering Mode Command (0x35): byte 2 low nibble (bit 0=start ciphering, bits[3:1]=algorithm A5/x)
    if pd == 0x06 && msg_type == 0x35 && b.len() >= 3 {
        let start_ciph = b[2] & 1;
        cipher_alg = Some(if start_ciph == 0 {
            0
        } else {
            ((b[2] >> 1) & 0x07) + 1
        });
    }
    // MM Location Updating Reject (0x04) / CM Service Reject (0x22)
    if pd == 0x05 && matches!(msg_type, 0x04 | 0x22) && b.len() >= 3 {
        cause_code = Some(b[2]);
    }
    Some(NasDecodeInfo {
        generation: "GSM-NAS",
        security_header: 0,
        encrypted: false,
        message_type: Some(msg_type),
        is_session_mgmt: false,
        cause_code,
        cipher_alg,
        integrity_alg: None,
        suci_protection_scheme: None,
        nested_nas: Vec::new(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_5g_nas_plain_and_integrity_protected_registration() {
        // Integrity-protected (sec_hdr=1) + RegistrationRequest (0x41) with SUCI scheme 0 (Null)
        let pdu = [
            0x7E, 0x01, 0xAA, 0xBB, 0xCC, 0xDD, 0x01, // outer sec header
            0x7E, 0x00, 0x41, 0x79, 0x00, 0x0B, 0x01, 0x00, 0xF1, 0x10, 0x00, 0x00, 0x00, 0x01,
            0x12, 0x34, 0x56,
        ];
        let info = decode_nas_5gs(&pdu).expect("5g nas");
        assert_eq!(info.security_header, 1);
        assert!(!info.encrypted);
        assert_eq!(info.message_type, Some(0x41));
        assert_eq!(info.suci_protection_scheme, Some(0));

        // Ciphered (sec_hdr=2) stops cleanly without decoding ciphertext as message type
        let ciph = [0x7E, 0x02, 0x11, 0x22, 0x33, 0x44, 0x05, 0xFF, 0xEE, 0xDD];
        let cinfo = decode_nas_5gs(&ciph).expect("ciphered 5g nas");
        assert!(cinfo.encrypted);
        assert_eq!(cinfo.message_type, None);
    }

    #[test]
    fn decodes_lte_nas_emm_attach_reject_and_smc() {
        let smc = [0x07, 0x5D, 0x00]; // EEA0 + EIA0
        let sinfo = decode_nas_eps(&smc).expect("lte smc");
        assert_eq!(sinfo.message_type, Some(0x5D));
        assert_eq!(sinfo.cipher_alg, Some(0));
        assert_eq!(sinfo.integrity_alg, Some(0));

        let rej = [0x07, 0x44, 0x0F]; // Attach Reject #15 (No suitable cells)
        let rinfo = decode_nas_eps(&rej).expect("attach reject");
        assert_eq!(rinfo.message_type, Some(0x44));
        assert_eq!(rinfo.cause_code, Some(15));
    }

    #[test]
    fn unwraps_nested_5gmm_security_mode_complete_and_nas_transport_to_5gsm() {
        let nested_5e = [
            0x7E, 0x00, 0x5E, 0x71, 0x00, 0x06, 0x7E, 0x00, 0x5E, 0x71, 0x00, 0x00,
        ];
        let info = decode_nas_5gs(&nested_5e).expect("5e nested");
        assert_eq!(info.message_type, Some(0x5E));
        assert_eq!(info.nested_nas.len(), 1);
        assert_eq!(info.nested_nas[0].message_type, Some(0x5E));

        // 5GMM UL NAS Transport (0x68) carrying 5GSM PDU Session Estab Request (0xC1)
        let ul_tr = [0x7E, 0x00, 0x68, 0x01, 0x00, 0x04, 0x2E, 0x01, 0x01, 0xC1];
        let tinfo = decode_nas_5gs(&ul_tr).expect("68 -> 5gsm");
        assert_eq!(tinfo.message_type, Some(0x68));
        assert_eq!(tinfo.nested_nas.len(), 1);
        assert!(tinfo.nested_nas[0].is_session_mgmt);
        assert_eq!(tinfo.nested_nas[0].message_type, Some(0xC1));
    }

    #[test]
    fn unwraps_emm_attach_containers_into_esm_session_mgmt() {
        // Real nas_eps_coverage frame 1: AttachRequest wrapping ESM PDN Connectivity Request (0xD0)
        let att_req = [
            0x07, 0x41, 0x43, 0x08, 0x33, 0x5A, 0x34, 0x12, 0x90, 0x78, 0x56, 0x34, 0x01, 0x63,
            0x00, 0x04, 0x02, 0x01, 0xD0, 0x11,
        ];
        let ainfo = decode_nas_eps(&att_req).expect("att req");
        assert_eq!(ainfo.message_type, Some(0x41));
        assert_eq!(ainfo.nested_nas.len(), 1);
        assert!(ainfo.nested_nas[0].is_session_mgmt);
        assert_eq!(ainfo.nested_nas[0].message_type, Some(0xD0));

        // Frame 4: AttachAccept wrapping ESM Activate Default EPS Bearer Context Request (0xE8)
        let att_acc = [
            0x07, 0x42, 0x01, 0xF2, 0x06, 0x40, 0x13, 0x00, 0x14, 0x37, 0x49, 0x00, 0x04, 0x02,
            0x01, 0xE8, 0x2B,
        ];
        let cinfo = decode_nas_eps(&att_acc).expect("att acc");
        assert_eq!(cinfo.message_type, Some(0x42));
        assert_eq!(cinfo.nested_nas[0].message_type, Some(0xE8));
    }

    #[test]
    fn decodes_gsm_rr_ciphering_mode_null_and_mm_reject_causes() {
        let rr_null = [0x06, 0x35, 0x00]; // A5/0
        let g1 = decode_gsm_l3(&rr_null).expect("gsm rr");
        assert_eq!(g1.cipher_alg, Some(0));

        let rr_a5_1 = [0x06, 0x35, 0x01];
        let g2 = decode_gsm_l3(&rr_a5_1).expect("gsm rr a5/1");
        assert_eq!(g2.cipher_alg, Some(1));

        let mm_rej = [0x05, 0x04, 0x0B]; // Location Updating Reject #11
        let g3 = decode_gsm_l3(&mm_rej).expect("gsm mm");
        assert_eq!(g3.cause_code, Some(11));
    }
}
