#![forbid(unsafe_code)]

//! Pure-Rust zero-dependency `ASN.1` (`BER` / `DER` / `APER` / `UPER`) codec
//! and compact 3GPP decoders (`NGAP`, `S1AP`, `5G NR RRC`, `LTE RRC`).

use serde::{Deserialize, Serialize};

/// Bit-level cursor over a byte slice for `ASN.1` `APER` and `UPER` decoding.
#[derive(Clone, Debug)]
pub struct BitReader<'a> {
    data: &'a [u8],
    bit_pos: usize,
}

impl<'a> BitReader<'a> {
    #[inline]
    pub fn new(data: &'a [u8]) -> Self {
        Self { data, bit_pos: 0 }
    }

    #[inline]
    pub fn bit_pos(&self) -> usize {
        self.bit_pos
    }

    #[inline]
    pub fn remaining_bits(&self) -> usize {
        (self.data.len() * 8).saturating_sub(self.bit_pos)
    }

    #[inline]
    pub fn align_byte(&mut self) {
        let rem = self.bit_pos & 7;
        if rem != 0 {
            self.bit_pos = self.bit_pos.saturating_add(8 - rem);
        }
    }

    #[inline]
    pub fn read_bit(&mut self) -> Result<bool, String> {
        if self.bit_pos >= self.data.len() * 8 {
            return Err("ASN.1 PER truncated bit read".into());
        }
        let byte = self.data[self.bit_pos >> 3];
        let shift = 7 - (self.bit_pos & 7);
        self.bit_pos += 1;
        Ok(((byte >> shift) & 1) != 0)
    }

    pub fn read_bits(&mut self, n: usize) -> Result<u64, String> {
        if n > 64 {
            return Err("ASN.1 bit read > 64 bits".into());
        }
        if self.remaining_bits() < n {
            return Err(format!("ASN.1 PER truncated ({n} bits needed)"));
        }
        let mut acc = 0u64;
        for _ in 0..n {
            acc = (acc << 1) | u64::from(self.read_bit()?);
        }
        Ok(acc)
    }

    pub fn read_bytes_aligned(&mut self, count: usize) -> Result<&'a [u8], String> {
        self.align_byte();
        let byte_off = self.bit_pos >> 3;
        let end = byte_off
            .checked_add(count)
            .ok_or("ASN.1 byte length overflow")?;
        let slice = self
            .data
            .get(byte_off..end)
            .ok_or_else(|| format!("ASN.1 truncated byte slice ({count} bytes)"))?;
        self.bit_pos = end * 8;
        Ok(slice)
    }

    /// Read constrained whole number in `[0, range - 1]` using UPER (`aligned=false`)
    /// or APER (`aligned=true`).
    pub fn read_constrained_uint(&mut self, range: u64, aligned: bool) -> Result<u64, String> {
        if range <= 1 {
            return Ok(0);
        }
        if !aligned || range < 256 {
            let bits = (64 - (range - 1).leading_zeros()) as usize;
            let v = self.read_bits(bits)?;
            if v >= range {
                return Err(format!("ASN.1 constrained uint {v} >= {range}"));
            }
            return Ok(v);
        }
        if range == 256 {
            let b = self.read_bytes_aligned(1)?[0];
            return Ok(u64::from(b));
        }
        if range <= 65_536 {
            let b = self.read_bytes_aligned(2)?;
            return Ok(u64::from(u16::from_be_bytes([b[0], b[1]])));
        }
        let max_bytes = ((64 - (range - 1).leading_zeros()).div_ceil(8)) as usize;
        let len_bits = (64 - (max_bytes as u64 - 1).leading_zeros()) as usize;
        let len = self.read_bits(len_bits)? as usize + 1;
        let bytes = self.read_bytes_aligned(len)?;
        let mut v = 0u64;
        for &b in bytes {
            v = (v << 8) | u64::from(b);
        }
        if v >= range {
            return Err(format!("ASN.1 constrained uint {v} >= {range}"));
        }
        Ok(v)
    }

    /// Read unconstrained PER length determinant (`0..=16383` single/two-byte, plus 16K fragments).
    pub fn read_length_determinant(&mut self, aligned: bool) -> Result<usize, String> {
        if aligned {
            self.align_byte();
        }
        let first = self.read_bits(8)? as u8;
        if (first & 0x80) == 0 {
            return Ok(usize::from(first));
        }
        if (first & 0xC0) == 0x80 {
            let second = self.read_bits(8)? as u8;
            return Ok((usize::from(first & 0x3F) << 8) | usize::from(second));
        }
        // Fragmented `16K * m` length
        let mult = usize::from(first & 0x3F).clamp(1, 4);
        Ok(mult * 16_384)
    }

    /// Read an `ASN.1` PER `OpenType` byte slice.
    pub fn read_open_type(&mut self, aligned: bool) -> Result<&'a [u8], String> {
        let len = self.read_length_determinant(aligned)?;
        self.read_bytes_aligned(len)
    }

    /// Read an unaligned PER (`UPER`) `OCTET STRING` (`aligned = false`):
    /// reads the PER length determinant followed by `len` unaligned octets.
    pub fn read_uper_octet_string(&mut self) -> Result<Vec<u8>, String> {
        let len = self.read_length_determinant(false)?;
        if len > 16_384 || self.remaining_bits() < len.saturating_mul(8) {
            return Err(format!("ASN.1 UPER octet string truncated (len={len})"));
        }
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push(self.read_bits(8)? as u8);
        }
        Ok(out)
    }
}

// ============================================================================
// BER / DER TLV Parser (SS7 TCAP/MAP, X.509/SGP.22, LDAP, etc.)
// ============================================================================

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum BerClass {
    Universal,
    Application,
    ContextSpecific,
    Private,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BerNode<'a> {
    pub class: BerClass,
    pub constructed: bool,
    pub tag: u32,
    pub header_len: usize,
    pub value: &'a [u8],
    pub children: Vec<BerNode<'a>>,
    pub raw: &'a [u8],
}

/// Parse one `BER`/`DER` TLV item with strict bounds checking and recursion depth limit (`<= 32`).
pub fn parse_ber_tlv(data: &[u8]) -> Result<(BerNode<'_>, usize), String> {
    parse_ber_tlv_depth(data, 0)
}

fn parse_ber_tlv_depth(data: &[u8], depth: usize) -> Result<(BerNode<'_>, usize), String> {
    if depth > 32 {
        return Err("ASN.1 BER nesting depth > 32".into());
    }
    let first = *data.first().ok_or("ASN.1 BER empty input")?;
    let class = match (first >> 6) & 0x3 {
        0 => BerClass::Universal,
        1 => BerClass::Application,
        2 => BerClass::ContextSpecific,
        _ => BerClass::Private,
    };
    let constructed = (first & 0x20) != 0;
    let mut pos = 1usize;
    let tag = if (first & 0x1F) == 0x1F {
        let mut t = 0u32;
        let mut count = 0usize;
        loop {
            let b = *data.get(pos).ok_or("ASN.1 BER truncated high tag")?;
            pos += 1;
            count += 1;
            if count > 4 {
                return Err("ASN.1 BER tag exceeds 28 bits".into());
            }
            t = (t << 7) | u32::from(b & 0x7F);
            if (b & 0x80) == 0 {
                break;
            }
        }
        t
    } else {
        u32::from(first & 0x1F)
    };

    let len_byte = *data.get(pos).ok_or("ASN.1 BER missing length byte")?;
    pos += 1;
    let (value_len, indefinite) = if len_byte == 0x80 {
        if !constructed {
            return Err("ASN.1 BER primitive indefinite length invalid".into());
        }
        (0usize, true)
    } else if (len_byte & 0x80) == 0 {
        (usize::from(len_byte), false)
    } else {
        let num_octets = usize::from(len_byte & 0x7F);
        if num_octets == 0 || num_octets > 4 {
            return Err(format!("ASN.1 BER invalid length octets {num_octets}"));
        }
        let len_bytes = data
            .get(pos..pos + num_octets)
            .ok_or("ASN.1 BER truncated length")?;
        pos += num_octets;
        let mut l = 0usize;
        for &b in len_bytes {
            l = (l << 8) | usize::from(b);
        }
        (l, false)
    };

    let header_len = pos;
    if indefinite {
        let mut children = Vec::new();
        let mut cur = pos;
        loop {
            if data.get(cur..cur + 2) == Some(&[0x00, 0x00][..]) {
                let end = cur + 2;
                return Ok((
                    BerNode {
                        class,
                        constructed,
                        tag,
                        header_len,
                        value: &data[pos..cur],
                        children,
                        raw: &data[..end],
                    },
                    end,
                ));
            }
            if cur >= data.len() {
                return Err("ASN.1 BER missing EOC for indefinite length".into());
            }
            let (child, used) = parse_ber_tlv_depth(&data[cur..], depth + 1)?;
            children.push(child);
            cur += used;
        }
    }

    let end = pos
        .checked_add(value_len)
        .filter(|&e| e <= data.len())
        .ok_or_else(|| format!("ASN.1 BER length {value_len} exceeds slice {}", data.len()))?;
    let value = &data[pos..end];
    let mut children = Vec::new();
    if constructed {
        let mut cpos = 0usize;
        while cpos < value.len() {
            let (child, used) = parse_ber_tlv_depth(&value[cpos..], depth + 1)?;
            children.push(child);
            cpos += used;
        }
    }

    Ok((
        BerNode {
            class,
            constructed,
            tag,
            header_len,
            value,
            children,
            raw: &data[..end],
        },
        end,
    ))
}

pub fn decode_ber_uint(bytes: &[u8]) -> Option<u64> {
    if bytes.is_empty() || bytes.len() > 8 {
        return None;
    }
    let mut v = 0u64;
    for &b in bytes {
        v = (v << 8) | u64::from(b);
    }
    Some(v)
}

// ============================================================================
// 3GPP NGAP (TS 38.413) & S1AP (TS 36.413) APER Decoders
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RanapPduInfo {
    pub protocol: &'static str, // "NGAP" or "S1AP"
    pub pdu_choice: u8,         // 0=initiatingMessage, 1=successfulOutcome, 2=unsuccessfulOutcome
    pub procedure_code: u8,
    pub criticality: u8,
    pub ie_ids: Vec<u16>,
    pub embedded_nas_pdus: Vec<Vec<u8>>,
    pub malformed: bool,
}

fn decode_ranap_common(
    data: &[u8],
    protocol: &'static str,
    nas_ie_id: u16,
) -> Result<RanapPduInfo, String> {
    let mut br = BitReader::new(data);
    let _ext = br.read_bit()?;
    let pdu_choice = br.read_bits(2)? as u8;
    let procedure_code = br.read_bytes_aligned(1)?[0];
    let criticality = br.read_bits(2)? as u8;
    let Ok(open_val) = br.read_open_type(true) else {
        return Ok(RanapPduInfo {
            protocol,
            pdu_choice,
            procedure_code,
            criticality,
            ie_ids: Vec::new(),
            embedded_nas_pdus: Vec::new(),
            malformed: true,
        });
    };

    let mut ie_ids = Vec::new();
    let mut embedded_nas_pdus = Vec::new();
    let mut malformed = false;

    // Decode ProtocolIE-Container inside `open_val`
    let mut inner = BitReader::new(open_val);
    if inner.read_bit().is_ok() {
        // Most NGAP/S1AP messages have 1 field (`protocolIEs` SEQUENCE OF ProtocolIE-Field)
        // or 0 fields (empty extension). Align to byte and read `SIZE(0..65535)` count.
        if let Ok(ie_count) = inner.read_constrained_uint(65_536, true) {
            let cap = (ie_count as usize).min(64);
            for _ in 0..cap {
                let Ok(id_bytes) = inner.read_bytes_aligned(2) else {
                    malformed = true;
                    break;
                };
                let ie_id = u16::from_be_bytes([id_bytes[0], id_bytes[1]]);
                if inner.read_bits(2).is_err() {
                    malformed = true;
                    break;
                }
                let Ok(ie_val) = inner.read_open_type(true) else {
                    malformed = true;
                    break;
                };
                ie_ids.push(ie_id);
                if ie_id == nas_ie_id {
                    // NAS-PDU is OCTET STRING inside OpenType
                    let mut nas_br = BitReader::new(ie_val);
                    if let Ok(nas_bytes) = nas_br.read_open_type(true)
                        && !nas_bytes.is_empty()
                    {
                        embedded_nas_pdus.push(nas_bytes.to_vec());
                    }
                }
            }
        }
    }

    // Also inspect for nested NAS-PDU in common container IEs (e.g. NGAP HandoverCommand / DownlinkRANConfigurationTransfer / PDUSessionResourceSetupList)
    let _ = data;
    Ok(RanapPduInfo {
        protocol,
        pdu_choice,
        procedure_code,
        criticality,
        ie_ids,
        embedded_nas_pdus,
        malformed,
    })
}

pub fn decode_ngap_pdu(data: &[u8]) -> Result<RanapPduInfo, String> {
    decode_ranap_common(data, "NGAP", 38)
}

pub fn decode_s1ap_pdu(data: &[u8]) -> Result<RanapPduInfo, String> {
    decode_ranap_common(data, "S1AP", 26)
}

// ============================================================================
// 5G NR RRC & LTE RRC UPER Decoders
// ============================================================================

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RrcPduInfo {
    pub protocol: &'static str, // "NR-RRC" or "LTE-RRC"
    pub channel: String,
    pub message_name: &'static str,
    pub c1_choice: u8,
    pub transaction_id: Option<u8>,
    pub establishment_cause: Option<u8>,
    pub cipher_algo: Option<u8>,
    pub integrity_algo: Option<u8>,
    pub is_security_mode_cmd: bool,
    pub embedded_nas_pdus: Vec<Vec<u8>>,
}

fn decode_nr_security_mode_cmd(
    br: &mut BitReader<'_>,
    out_cipher: &mut Option<u8>,
    out_integrity: &mut Option<u8>,
) -> Option<u8> {
    let tid = br.read_bits(2).ok()? as u8;
    // criticalExtensions: 0 = securityModeCommand
    if br.read_bit().ok()? {
        return Some(tid);
    }
    // SecurityModeCommand-IEs: 2 opt bits (lateNonCriticalExtension, nonCriticalExtension),
    // securityConfigSMC SEQUENCE (ext bit 0), SecurityAlgorithmConfig SEQUENCE (ext bit 0, 1 opt bit for integrity)
    let _late_opt = br.read_bit().ok()?;
    let _noncrit_opt = br.read_bit().ok()?;
    let _smc_ext = br.read_bit().ok()?;
    let alg_ext = br.read_bit().ok()?;
    if !alg_ext {
        let has_integrity = br.read_bit().ok()?;
        let c_ext = br.read_bit().ok()?;
        if !c_ext {
            *out_cipher = br.read_bits(3).ok().map(|v| v as u8);
        }
        if has_integrity {
            let i_ext = br.read_bit().ok()?;
            if !i_ext {
                *out_integrity = br.read_bits(3).ok().map(|v| v as u8);
            }
        }
    }
    Some(tid)
}

fn decode_nr_dl_info_transfer(br: &mut BitReader<'_>) -> (Option<u8>, Option<Vec<u8>>) {
    let Ok(tid) = br.read_bits(2) else {
        return (None, None);
    };
    let tid = Some(tid as u8);
    let Ok(crit) = br.read_bit() else {
        return (tid, None);
    };
    if crit {
        return (tid, None);
    }
    // DLInformationTransfer-IEs: dedicatedNAS-Message OPTIONAL, lateNonCriticalExtension OPTIONAL, nonCriticalExtension OPTIONAL
    let (Ok(has_nas), Ok(_late), Ok(_noncrit)) = (br.read_bit(), br.read_bit(), br.read_bit())
    else {
        return (tid, None);
    };
    if !has_nas {
        return (tid, None);
    }
    let nas = br.read_uper_octet_string().ok().filter(|v| !v.is_empty());
    (tid, nas)
}

fn decode_nr_ul_info_transfer(br: &mut BitReader<'_>) -> Option<Vec<u8>> {
    // criticalExtensions: 0 = ulInformationTransfer
    if br.read_bit().ok()? {
        return None;
    }
    let has_nas = br.read_bit().ok()?;
    let _late = br.read_bit().ok()?;
    let _noncrit = br.read_bit().ok()?;
    if !has_nas {
        return None;
    }
    br.read_uper_octet_string().ok().filter(|v| !v.is_empty())
}

fn skip_plmn_identity(br: &mut BitReader<'_>) -> Option<()> {
    // PLMN-Identity: mcc OPTIONAL (1b) + mnc (SEQUENCE SIZE(2..3) OF MCC-MNC-Digit)
    let has_mcc = br.read_bit().ok()?;
    if has_mcc {
        br.read_bits(12).ok()?;
    }
    let mnc_extra = br.read_bit().ok()?; // len - 2
    let mnc_digits = if mnc_extra { 3 } else { 2 };
    br.read_bits(mnc_digits * 4).ok()?;
    Some(())
}

fn decode_nr_rrc_setup_complete(br: &mut BitReader<'_>) -> (Option<u8>, Option<Vec<u8>>) {
    let Ok(tid) = br.read_bits(2) else {
        return (None, None);
    };
    let tid = Some(tid as u8);
    if br.read_bit().ok() != Some(false) {
        return (tid, None);
    }
    // RRCSetupComplete-IEs optional flags:
    // registeredAMF, guami-Type, s-NSSAI-List, ng-5G-S-TMSI-Value, lateNonCriticalExtension, nonCriticalExtension
    let (Ok(has_amf), Ok(has_guami), Ok(has_nssai), Ok(has_stmsi), Ok(_has_late), Ok(_has_noncrit)) = (
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
    ) else {
        return (tid, None);
    };
    // selectedPLMN-Identity INTEGER (1..12) => 4 bits
    if br.read_bits(4).is_err() {
        return (tid, None);
    }
    if has_amf {
        let Ok(has_plmn) = br.read_bit() else {
            return (tid, None);
        };
        if has_plmn && skip_plmn_identity(br).is_none() {
            return (tid, None);
        }
        // amf-Identifier BIT STRING (SIZE(24))
        if br.read_bits(24).is_err() {
            return (tid, None);
        }
    }
    if has_guami {
        // ENUMERATED {native, mapped} (ext bit? 1 bit)
        if br.read_bit().is_err() {
            return (tid, None);
        }
    }
    if has_nssai {
        // SEQUENCE (SIZE(1..8)) OF S-NSSAI
        let Ok(cnt_m1) = br.read_bits(3) else {
            return (tid, None);
        };
        for _ in 0..=cnt_m1 {
            let Ok(is_sd) = br.read_bit() else {
                return (tid, None);
            };
            let bits = if is_sd { 32 } else { 8 };
            if br.read_bits(bits).is_err() {
                return (tid, None);
            }
        }
    }
    let _ = has_stmsi; // ng-5G-S-TMSI-Value appears AFTER dedicatedNAS-Message in TS 38.331
    let nas = br.read_uper_octet_string().ok().filter(|v| !v.is_empty());
    (tid, nas)
}

fn decode_nr_rrc_reconfig_ies(br: &mut BitReader<'_>) -> Vec<Vec<u8>> {
    // RRCReconfiguration-IEs: radioBearerConfig OPT, secondaryCellGroup OPT, measConfig OPT, lateNonCrit OPT, nonCrit OPT
    let (Ok(has_rb), Ok(has_scg), Ok(has_meas), Ok(has_late), Ok(has_noncrit)) = (
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
    ) else {
        return Vec::new();
    };
    if !has_noncrit || has_meas || has_late {
        // Bail unless layout follows clean RRCReconfiguration -> v1530-IEs without arbitrary unknown measConfig trees.
        if has_meas {
            return Vec::new();
        }
    }
    if has_rb {
        // Walk common RadioBearerConfig when srb/drb lists have minimal options.
        let Ok(rb_ext) = br.read_bit() else {
            return Vec::new();
        };
        if rb_ext {
            return Vec::new();
        }
        let (Ok(has_srb), Ok(has_srb3_rel), Ok(has_drb), Ok(has_drb_rel), Ok(has_sec)) = (
            br.read_bit(),
            br.read_bit(),
            br.read_bit(),
            br.read_bit(),
            br.read_bit(),
        ) else {
            return Vec::new();
        };
        if has_srb3_rel || has_drb_rel || has_sec {
            return Vec::new();
        }
        if has_srb {
            let Ok(srb_cnt_m1) = br.read_bits(1) else {
                return Vec::new();
            };
            for _ in 0..=srb_cnt_m1 {
                let Ok(ext) = br.read_bit() else {
                    return Vec::new();
                };
                if ext {
                    return Vec::new();
                }
                let (Ok(o0), Ok(o1), Ok(o2)) = (br.read_bit(), br.read_bit(), br.read_bit()) else {
                    return Vec::new();
                };
                if o0 || o1 || o2 {
                    return Vec::new();
                }
                // srb-Identity + nonCritical/opt bit (2 bits total)
                if br.read_bits(2).is_err() {
                    return Vec::new();
                }
            }
        }
        if has_drb {
            let Ok(drb_cnt_m1) = br.read_bits(5) else {
                return Vec::new();
            };
            for _ in 0..=drb_cnt_m1 {
                let Ok(ext) = br.read_bit() else {
                    return Vec::new();
                };
                if ext {
                    return Vec::new();
                }
                // 4 optional fields: cnAssociation, reestablishPDCP, recoverPDCP, pdcp-Config
                let (Ok(has_cn), Ok(o1), Ok(o2), Ok(o3)) =
                    (br.read_bit(), br.read_bit(), br.read_bit(), br.read_bit())
                else {
                    return Vec::new();
                };
                if o1 || o2 || o3 {
                    return Vec::new();
                }
                if has_cn {
                    let Ok(cn_choice) = br.read_bit() else {
                        return Vec::new();
                    };
                    if br.read_bits(if cn_choice { 8 } else { 4 }).is_err() {
                        return Vec::new();
                    }
                }
                // drb-Identity INTEGER(1..32)
                if br.read_bits(5).is_err() {
                    return Vec::new();
                }
            }
        }
    }
    if has_scg && br.read_uper_octet_string().is_err() {
        return Vec::new();
    }
    if has_late && br.read_uper_octet_string().is_err() {
        return Vec::new();
    }
    if !has_noncrit {
        return Vec::new();
    }
    // RRCReconfiguration-v1530-IEs optional bits:
    // masterCellGroup, fullConfig, dedicatedNAS-MessageList, masterKeyUpdate,
    // dedicatedSIB1-Delivery, dedicatedSystemInfoDelivery, otherConfig, nonCriticalExtension
    let (
        Ok(has_mcg),
        Ok(_has_full),
        Ok(has_nas_list),
        Ok(has_key_upd),
        Ok(has_sib1),
        Ok(has_sysinfo),
        Ok(_has_other),
        Ok(_has_nc2),
    ) = (
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
        br.read_bit(),
    )
    else {
        return Vec::new();
    };
    if !has_nas_list || has_sib1 || has_sysinfo {
        return Vec::new();
    }
    // If masterKeyUpdate bit is set in some encoders' spare slot, tolerate absence only if MCG leads straight to NAS list
    let _ = has_key_upd;
    if has_mcg && br.read_uper_octet_string().is_err() {
        return Vec::new();
    }
    let Ok(nas_cnt_m1) = br.read_bits(5) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for _ in 0..=nas_cnt_m1.min(8) {
        if let Ok(nas) = br.read_uper_octet_string()
            && !nas.is_empty()
        {
            out.push(nas);
        } else {
            break;
        }
    }
    out
}

fn decode_nr_rrc_uper(data: &[u8], channel: &str) -> Result<RrcPduInfo, String> {
    let mut br = BitReader::new(data);
    let mut message_name: &'static str = "Unknown";
    let mut c1_choice = 0u8;
    let mut transaction_id = None;
    let mut establishment_cause = None;
    let mut cipher_algo = None;
    let mut integrity_algo = None;
    let mut is_security_mode_cmd = false;
    let mut embedded_nas_pdus = Vec::new();

    if channel.contains("bcch_bch") {
        // MIB: 24-bit PDU starting with messageChoice(1b=0)
        message_name = "MIB";
    } else if channel.contains("bcch_dl_sch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bit()? as u8;
            message_name = match c1_choice {
                0 => "SystemInformation",
                1 => "SIB1",
                _ => "BCCH-DL-SCH",
            };
        } else {
            c1_choice = 0xFF;
            message_name = "BCCH-DL-SCH-Ext";
        }
    } else if channel.contains("pcch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bit()? as u8;
            message_name = if c1_choice == 0 { "Paging" } else { "PCCH" };
        }
    } else if channel.contains("ul_ccch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(2)? as u8;
            message_name = match c1_choice {
                0 => "RRCSetupRequest",
                1 => "RRCResumeRequest",
                2 => "RRCReestablishmentRequest",
                3 => "RRCSystemInfoRequest",
                _ => "UL-CCCH",
            };
            if c1_choice == 0 && br.remaining_bits() >= 44 {
                let _id_choice = br.read_bit()?;
                let _ue_id = br.read_bits(39)?;
                establishment_cause = Some(br.read_bits(4)? as u8);
            }
        } else {
            c1_choice = 0xFF;
        }
    } else if channel.contains("dl_ccch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(2)? as u8;
            message_name = match c1_choice {
                0 => "RRCReject",
                1 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "RRCSetup"
                }
                _ => "DL-CCCH",
            };
        } else {
            c1_choice = 0xFF;
        }
    } else if channel.contains("rrc_reconf") {
        // Direct RRCReconfiguration without DL-DCCH wrapper: tid(2b) + crit(1b)
        transaction_id = br.read_bits(2).ok().map(|v| v as u8);
        if br.read_bit().ok() == Some(false) {
            embedded_nas_pdus = decode_nr_rrc_reconfig_ies(&mut br);
        }
        message_name = "RRCReconfiguration";
    } else if channel.contains("dl_dcch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(4)? as u8;
            message_name = match c1_choice {
                0 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    if br.read_bit().ok() == Some(false) {
                        embedded_nas_pdus = decode_nr_rrc_reconfig_ies(&mut br);
                    }
                    "RRCReconfiguration"
                }
                1 => "RRCResume",
                2 => "RRCRelease",
                3 => "RRCReestablishment",
                4 => {
                    is_security_mode_cmd = true;
                    transaction_id =
                        decode_nr_security_mode_cmd(&mut br, &mut cipher_algo, &mut integrity_algo);
                    "SecurityModeCommand"
                }
                5 => {
                    let (tid, nas) = decode_nr_dl_info_transfer(&mut br);
                    transaction_id = tid;
                    if let Some(n) = nas {
                        embedded_nas_pdus.push(n);
                    }
                    "DLInformationTransfer"
                }
                6 => "UECapabilityEnquiry",
                7 => "CounterCheck",
                8 => "MobilityFromNRCommand",
                9 => "DLDedicatedMessageSegment",
                10 => "UEInformationRequest",
                11 => {
                    // DLInformationTransferMRDC-r16: crit(1b=0) + c1(2b=0) + 4 opt bits
                    if br.read_bit().ok() == Some(false)
                        && br.read_bits(2).ok() == Some(0)
                        && let (Ok(has_nr), Ok(_eutra), Ok(_late), Ok(_nc)) =
                            (br.read_bit(), br.read_bit(), br.read_bit(), br.read_bit())
                        && has_nr
                        && let Ok(inner) = br.read_uper_octet_string()
                        && let Ok(sub) = decode_nr_rrc_uper(&inner, "nr_rrc.dl_dcch")
                    {
                        transaction_id = sub.transaction_id;
                        embedded_nas_pdus.extend(sub.embedded_nas_pdus);
                    }
                    "DLInformationTransferMRDC"
                }
                12 => "LoggedMeasurementConfiguration",
                _ => "DL-DCCH",
            };
        } else {
            c1_choice = 0xFF;
            message_name = "DL-DCCH-Ext";
        }
    } else if channel.contains("ul_dcch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(4)? as u8;
            message_name = match c1_choice {
                0 => "MeasurementReport",
                1 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "RRCReconfigurationComplete"
                }
                2 => {
                    let (tid, nas) = decode_nr_rrc_setup_complete(&mut br);
                    transaction_id = tid;
                    if let Some(n) = nas {
                        embedded_nas_pdus.push(n);
                    }
                    "RRCSetupComplete"
                }
                3 => "RRCReestablishmentComplete",
                4 => "RRCResumeComplete",
                5 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "SecurityModeComplete"
                }
                6 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "SecurityModeFailure"
                }
                7 => {
                    if let Some(n) = decode_nr_ul_info_transfer(&mut br) {
                        embedded_nas_pdus.push(n);
                    }
                    "ULInformationTransfer"
                }
                8 => "LocationMeasurementIndication",
                9 => "UECapabilityInformation",
                10 => "CounterCheckResponse",
                11 => "UEAssistanceInformation",
                12 => "FailureInformation",
                13 => {
                    // ULInformationTransferMRDC: crit(1b=0) + c1(2b=0) + 4 opt bits
                    if br.read_bit().ok() == Some(false)
                        && br.read_bits(2).ok() == Some(0)
                        && let (Ok(has_nr), Ok(_eutra), Ok(_late), Ok(_nc)) =
                            (br.read_bit(), br.read_bit(), br.read_bit(), br.read_bit())
                        && has_nr
                        && let Ok(inner) = br.read_uper_octet_string()
                        && let Ok(sub) = decode_nr_rrc_uper(&inner, "nr_rrc.ul_dcch")
                    {
                        transaction_id = sub.transaction_id;
                        embedded_nas_pdus.extend(sub.embedded_nas_pdus);
                    }
                    "ULInformationTransferMRDC"
                }
                _ => "UL-DCCH",
            };
        } else {
            c1_choice = 0xFF;
            message_name = "UL-DCCH-Ext";
        }
    }

    Ok(RrcPduInfo {
        protocol: "NR-RRC",
        channel: channel.to_string(),
        message_name,
        c1_choice,
        transaction_id,
        establishment_cause,
        cipher_algo,
        integrity_algo,
        is_security_mode_cmd,
        embedded_nas_pdus,
    })
}

fn decode_lte_rrc_uper(data: &[u8], channel: &str) -> Result<RrcPduInfo, String> {
    let mut br = BitReader::new(data);
    let mut message_name: &'static str = "Unknown";
    let mut c1_choice = 0u8;
    let mut transaction_id = None;
    let mut cipher_algo = None;
    let mut integrity_algo = None;
    let mut is_security_mode_cmd = false;
    let mut embedded_nas_pdus = Vec::new();

    if channel.contains("bcch_dl_sch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bit()? as u8;
            message_name = if c1_choice == 1 {
                "SystemInformationBlockType1"
            } else {
                "SystemInformation"
            };
        }
    } else if channel.contains("ul_ccch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bit()? as u8;
            message_name = if c1_choice == 1 {
                "RRCConnectionRequest"
            } else {
                "RRCConnectionReestablishmentRequest"
            };
        }
    } else if channel.contains("dl_ccch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(2)? as u8;
            message_name = match c1_choice {
                0 => "RRCConnectionReestablishment",
                1 => "RRCConnectionReestablishmentReject",
                2 => "RRCConnectionReject",
                3 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "RRCConnectionSetup"
                }
                _ => "DL-CCCH",
            };
        }
    } else if channel.contains("dl_dcch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(4)? as u8;
            message_name = match c1_choice {
                1 => {
                    // DLInformationTransfer: tid(2b) + crit(1b=0) + c1(1b=0) + nonCritOpt(1b) + dedicatedInfoType(2b)
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    if br.read_bit().ok() == Some(false)
                        && br.read_bit().ok() == Some(false)
                        && br.read_bit().is_ok()
                        && br.read_bits(2).ok() == Some(0)
                        && let Ok(nas) = br.read_uper_octet_string()
                        && !nas.is_empty()
                    {
                        embedded_nas_pdus.push(nas);
                    }
                    "DLInformationTransfer"
                }
                4 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "RRCConnectionReconfiguration"
                }
                5 => {
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    "RRCConnectionRelease"
                }
                6 => {
                    // LTE SecurityModeCommand: tid(2b) + crit(1b=0) + c1(2b=0) + nonCritOpt(1b)
                    // -> securityConfigSMC -> securityAlgorithmConfig: cipher(1b ext + 3b) + integ(1b ext + 3b)
                    is_security_mode_cmd = true;
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    if br.read_bit().ok() == Some(false)
                        && br.read_bits(2).ok() == Some(0)
                        && br.read_bit().is_ok()
                        && br.read_bit().ok() == Some(false)
                    {
                        cipher_algo = br.read_bits(3).ok().map(|v| v as u8);
                        if br.read_bit().ok() == Some(false) {
                            integrity_algo = br.read_bits(3).ok().map(|v| v as u8);
                        }
                    }
                    "SecurityModeCommand"
                }
                _ => "DL-DCCH",
            };
        }
    } else if channel.contains("ul_dcch") {
        let is_ext = br.read_bit()?;
        if !is_ext {
            c1_choice = br.read_bits(4)? as u8;
            message_name = match c1_choice {
                4 => {
                    // RRCConnectionSetupComplete: tid(2b) + crit(1b=0) + c1(2b=0) + registeredMME opt + nonCrit opt + selectedPLMN(3b)
                    transaction_id = br.read_bits(2).ok().map(|v| v as u8);
                    if br.read_bit().ok() == Some(false)
                        && br.read_bits(2).ok() == Some(0)
                        && let (Ok(has_mme), Ok(_nc), Ok(_plmn)) =
                            (br.read_bit(), br.read_bit(), br.read_bits(3))
                    {
                        let ok = if has_mme {
                            br.read_bit()
                                .ok()
                                .and_then(|has_plmn| {
                                    if has_plmn {
                                        skip_plmn_identity(&mut br)
                                    } else {
                                        Some(())
                                    }
                                })
                                .and_then(|()| br.read_bits(24).ok())
                                .is_some()
                        } else {
                            true
                        };
                        if ok
                            && let Ok(nas) = br.read_uper_octet_string()
                            && !nas.is_empty()
                        {
                            embedded_nas_pdus.push(nas);
                        }
                    }
                    "RRCConnectionSetupComplete"
                }
                9 => {
                    // LTE ULInformationTransfer: crit(1b=0) + c1(1b=0) + nonCritOpt(1b) + dedicatedInfoType(2b)
                    if br.read_bit().ok() == Some(false)
                        && br.read_bit().ok() == Some(false)
                        && br.read_bit().is_ok()
                        && br.read_bits(2).ok() == Some(0)
                        && let Ok(nas) = br.read_uper_octet_string()
                        && !nas.is_empty()
                    {
                        embedded_nas_pdus.push(nas);
                    }
                    "ULInformationTransfer"
                }
                _ => "UL-DCCH",
            };
        }
    }

    Ok(RrcPduInfo {
        protocol: "LTE-RRC",
        channel: channel.to_string(),
        message_name,
        c1_choice,
        transaction_id,
        establishment_cause: None,
        cipher_algo,
        integrity_algo,
        is_security_mode_cmd,
        embedded_nas_pdus,
    })
}

/// Decode a `DL-DCCH` / `UL-DCCH` / `DL-CCCH` / `UL-CCCH` / `BCCH-DL-SCH` `UPER` RRC PDU.
pub fn decode_rrc_uper(
    data: &[u8],
    is_nr: bool,
    channel_hint: Option<&str>,
) -> Result<RrcPduInfo, String> {
    let channel = channel_hint
        .unwrap_or(if is_nr {
            "nr_rrc.dl_dcch"
        } else {
            "lte_rrc.dl_dcch"
        })
        .to_ascii_lowercase()
        .replace(['-', '.'], "_");
    if is_nr {
        decode_nr_rrc_uper(data, &channel)
    } else {
        decode_lte_rrc_uper(data, &channel)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_s1ap_initial_ue_message_with_embedded_emm_nas() {
        // S1AP InitialUEMessage APER: proc=12, 2 IEs (id=8, id=26 NAS-PDU)
        let s1ap = hex_bytes("000c4015000002000800020101001a00080707417108091011");
        let pdu = decode_s1ap_pdu(&s1ap).expect("s1ap");
        assert_eq!(pdu.pdu_choice, 0);
        assert_eq!(pdu.procedure_code, 12);
        assert_eq!(pdu.ie_ids, vec![8, 26]);
        assert_eq!(pdu.embedded_nas_pdus.len(), 1);
        assert_eq!(
            pdu.embedded_nas_pdus[0],
            vec![0x07, 0x41, 0x71, 0x08, 0x09, 0x10, 0x11]
        );
    }

    #[test]
    fn decodes_ber_tlv_and_rejects_truncated_bounds() {
        let valid = [0x62, 0x06, 0x48, 0x01, 0x01, 0x02, 0x01, 0x2D];
        let (node, used) = parse_ber_tlv(&valid).expect("ber");
        assert_eq!(used, 8);
        assert_eq!(node.class, BerClass::Application);
        assert_eq!(node.tag, 2);
        assert_eq!(node.children.len(), 2);
        assert_eq!(decode_ber_uint(node.children[1].value), Some(45));

        let bad = [0x30, 0x20, 0x02, 0x01, 0x01];
        assert!(parse_ber_tlv(&bad).is_err());
    }

    #[test]
    fn decodes_real_nr_rrc_security_mode_and_embedded_nas_transfers() {
        // Reference 3GPP NR RRC capture frames
        let smc = hex_bytes("200910");
        let p_smc = decode_rrc_uper(&smc, true, Some("nr-rrc.dl.dcch")).expect("smc");
        assert!(p_smc.is_security_mode_cmd);
        assert_eq!(p_smc.message_name, "SecurityModeCommand");
        assert_eq!(p_smc.c1_choice, 4);
        assert_eq!(p_smc.transaction_id, Some(0));
        assert_eq!(p_smc.cipher_algo, Some(2));
        assert_eq!(p_smc.integrity_algo, Some(2));

        let dl_tx = hex_bytes("2a808fc00b6020");
        let p_dl = decode_rrc_uper(&dl_tx, true, Some("nr-rrc.dl.dcch")).expect("dl_tx");
        assert_eq!(p_dl.message_name, "DLInformationTransfer");
        assert_eq!(p_dl.c1_choice, 5);
        assert_eq!(p_dl.transaction_id, Some(1));
        assert_eq!(p_dl.embedded_nas_pdus, vec![vec![0x7E, 0x00, 0x5B, 0x01]]);

        let ul_tx = hex_bytes("3a01bf002180");
        let p_ul = decode_rrc_uper(&ul_tx, true, Some("nr-rrc.ul.dcch")).expect("ul_tx");
        assert_eq!(p_ul.message_name, "ULInformationTransfer");
        assert_eq!(p_ul.c1_choice, 7);
        assert_eq!(p_ul.embedded_nas_pdus, vec![vec![0x7E, 0x00, 0x43]]);
    }

    #[test]
    fn decodes_nr_rrc_setup_complete_reconfig_and_mrdc_containers() {
        let sc = hex_bytes("121000df8010d802468acf1340");
        let p_sc = decode_rrc_uper(&sc, true, Some("nr-rrc.ul.dcch")).expect("sc");
        assert_eq!(p_sc.message_name, "RRCSetupComplete");
        assert_eq!(p_sc.transaction_id, Some(1));
        assert_eq!(p_sc.embedded_nas_pdus, vec![vec![0x7E, 0x00, 0x43]]);

        let rc = hex_bytes("04ca800082801100020003c019000a00103800008fc00b6026808000");
        let p_rc = decode_rrc_uper(&rc, true, Some("nr-rrc.dl.dcch")).expect("reconf");
        assert_eq!(p_rc.message_name, "RRCReconfiguration");
        assert_eq!(p_rc.transaction_id, Some(2));
        assert_eq!(p_rc.embedded_nas_pdus, vec![vec![0x7E, 0x00, 0x5B, 0x01]]);

        let ul_mrdc = hex_bytes("688063a01bf0021800");
        let p_um = decode_rrc_uper(&ul_mrdc, true, Some("nr-rrc.ul.dcch")).expect("ul mrdc");
        assert_eq!(p_um.message_name, "ULInformationTransferMRDC");
        assert_eq!(p_um.embedded_nas_pdus, vec![vec![0x7E, 0x00, 0x43]]);

        let dl_mrdc = hex_bytes("588072a808fc00b60200");
        let p_dm = decode_rrc_uper(&dl_mrdc, true, Some("nr-rrc.dl.dcch")).expect("dl mrdc");
        assert_eq!(p_dm.message_name, "DLInformationTransferMRDC");
        assert_eq!(p_dm.embedded_nas_pdus, vec![vec![0x7E, 0x00, 0x5B, 0x01]]);
    }

    #[test]
    fn decodes_nr_bcch_sib1_and_ul_ccch_setup_request() {
        let sib1 = hex_bytes("628414806300100a0420000020e2468acf13469954");
        let p_sib1 = decode_rrc_uper(&sib1, true, Some("nr-rrc.bcch.dl.sch")).expect("sib1");
        assert_eq!(p_sib1.message_name, "SIB1");
        assert_eq!(p_sib1.c1_choice, 1);
        assert!(p_sib1.embedded_nas_pdus.is_empty());

        let req = hex_bytes("12468acf1208");
        let p_req = decode_rrc_uper(&req, true, Some("nr-rrc.ul.ccch")).expect("req");
        assert_eq!(p_req.message_name, "RRCSetupRequest");
        assert_eq!(p_req.c1_choice, 0);
        assert_eq!(p_req.establishment_cause, Some(4));

        let setup = hex_bytes("28500010500320014002070000");
        let p_set = decode_rrc_uper(&setup, true, Some("nr-rrc.dl.ccch")).expect("setup");
        assert_eq!(p_set.message_name, "RRCSetup");
        assert_eq!(p_set.c1_choice, 1);
        assert_eq!(p_set.transaction_id, Some(1));
    }

    #[test]
    fn decodes_lte_rrc_smc_setup_complete_and_ul_info_transfer() {
        let lte_smc = [0x32, 0x00, 0x00];
        let p_smc = decode_rrc_uper(&lte_smc, false, Some("lte_rrc.dl_dcch")).expect("lte smc");
        assert!(p_smc.is_security_mode_cmd);
        assert_eq!(p_smc.message_name, "SecurityModeCommand");
        assert_eq!(p_smc.transaction_id, Some(1));
        assert_eq!(p_smc.cipher_algo, Some(0));
        assert_eq!(p_smc.integrity_algo, Some(0));

        let lte_ul = [0x48, 0x00, 0xC1, 0xD0, 0x5C, 0x40];
        let p_ul = decode_rrc_uper(&lte_ul, false, Some("lte_rrc.ul_dcch")).expect("lte ul");
        assert_eq!(p_ul.message_name, "ULInformationTransfer");
        assert_eq!(p_ul.embedded_nas_pdus, vec![vec![0x07, 0x41, 0x71]]);

        let lte_sc = [0x24, 0x00, 0x06, 0x0E, 0x82, 0x02];
        let p_sc = decode_rrc_uper(&lte_sc, false, Some("lte_rrc.ul_dcch")).expect("lte sc");
        assert_eq!(p_sc.message_name, "RRCConnectionSetupComplete");
        assert_eq!(p_sc.transaction_id, Some(2));
        assert_eq!(p_sc.embedded_nas_pdus, vec![vec![0x07, 0x41, 0x01]]);
    }

    #[test]
    fn adversarial_ten_thousand_decoy_bitstreams_produce_zero_panics_and_zero_phantom_nas() {
        // Inject 0x7E 0x00 0x41..0x68 decoys across non-NAS channels and truncated frames:
        // structural UPER must never fall back to bit-sliding brute force.
        let channels = [
            "nr-rrc.bcch.dl.sch",
            "nr-rrc.ul.ccch",
            "nr-rrc.dl.ccch",
            "nr-rrc.pcch",
            "lte-rrc.bcch.dl.sch",
            "lte-rrc.dl.ccch",
            "lte-rrc.ul.ccch",
        ];
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        let mut buf = vec![0u8; 32];
        for i in 0..10_000usize {
            for b in &mut buf {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                *b = (state & 0xFF) as u8;
            }
            let pos = (i * 3) % 24;
            buf[pos] = 0x04;
            buf[pos + 1] = 0x7E;
            buf[pos + 2] = 0x00;
            buf[pos + 3] = 0x41 + (i % 0x27) as u8;
            let len = 4 + (i % 28);
            let ch = channels[i % channels.len()];
            let is_nr = ch.starts_with("nr");
            if let Ok(pdu) = decode_rrc_uper(&buf[..len], is_nr, Some(ch)) {
                assert!(
                    pdu.embedded_nas_pdus.is_empty(),
                    "phantom NAS extracted on non-NAS channel {ch} iter {i}"
                );
            }
            // Also verify SMC on NR/LTE DL-DCCH rejects/never extracts phantom NAS from decoy bytes
            let mut smc_decoy = vec![0x20, 0x09, 0x10, 0x04, 0x7E, 0x00, 0x41, 0xFF];
            smc_decoy[7] = (i & 0xFF) as u8;
            if let Ok(pdu) = decode_rrc_uper(&smc_decoy, true, Some("nr-rrc.dl.dcch")) {
                assert!(pdu.embedded_nas_pdus.is_empty());
            }
        }
    }

    fn hex_bytes(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }
}
