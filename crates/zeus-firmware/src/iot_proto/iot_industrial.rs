#![forbid(unsafe_code)]

//! Pure-Rust IoT & Industrial protocol dissectors (`MQTT` v3.1.1/v5, `CoAP` +
//! `DTLS` metadata/`SSLKEYLOGFILE`, `Matter/CHIP`, `Modbus-TCP/RTU`, `DNP3`,
//! `BACnet/IP`, `S7comm`) with defensive cleartext/authentication compliance checks.

use super::ComplianceFinding;
use super::capture::{
    LINKTYPE_ETHERNET, LINKTYPE_IEEE802_15_4_WITHFCS, LINKTYPE_IPV4, LINKTYPE_IPV6,
    LINKTYPE_LINUX_SLL, LINKTYPE_LINUX_SLL2, LINKTYPE_LOOP, LINKTYPE_NULL, LINKTYPE_RAW,
    LINKTYPE_WIRESHARK_UPPER_PDU, RawPacket,
};
use super::zigbee_thread::ZigbeeTracker;
use crate::automotive::SslKeyLog;
use crate::automotive::crypto::{Aes128, TlsHashAlg, aes_gcm_open, constant_time_eq, tls12_prf};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_core::sync_crypto::{hkdf_sha256_expand, hkdf_sha256_extract};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IoTIndustrialSummary {
    pub ethernet_packets: usize,
    pub ipv4_packets: usize,
    pub ipv6_packets: usize,
    pub tcp_packets: usize,
    pub udp_packets: usize,
    pub mqtt_packets: usize,
    pub mqtt_topics: Vec<String>,
    pub mqtt_msg_types: BTreeMap<u8, usize>,
    pub coap_packets: usize,
    pub coap_codes: Vec<u8>,
    pub coap_paths: Vec<String>,
    #[serde(default)]
    pub coap_code_labels: Vec<String>,
    #[serde(default)]
    pub coap_token_samples: Vec<String>,
    #[serde(default)]
    pub coap_cbor_packets: usize,
    #[serde(default)]
    pub coap_cbor_decoded: usize,
    #[serde(default)]
    pub coap_cbor_samples: Vec<String>,
    pub dtls_records: usize,
    pub dtls_keylog_matches: usize,
    pub dtls_decrypted_records: usize,
    pub dtls_decrypted_samples: Vec<String>,
    pub matter_packets: usize,
    #[serde(default)]
    pub matter_sessions: Vec<String>,
    #[serde(default)]
    pub matter_opcodes: BTreeMap<String, usize>,
    #[serde(default)]
    pub matter_encrypted_packets: usize,
    #[serde(default)]
    pub matter_decrypted_packets: usize,
    #[serde(default)]
    pub matter_tlv_decoded: usize,
    #[serde(default)]
    pub matter_decoded_samples: Vec<String>,
    #[serde(default)]
    pub matter_mdns_packets: usize,
    #[serde(default)]
    pub matter_unsupported_sublayers: Vec<String>,
    pub modbus_packets: usize,
    pub modbus_function_codes: Vec<u8>,
    pub dnp3_packets: usize,
    pub dnp3_function_codes: Vec<u8>,
    #[serde(default)]
    pub dnp3_function_names: Vec<String>,
    #[serde(default)]
    pub dnp3_crc_verified: usize,
    #[serde(default)]
    pub dnp3_crc_failed: usize,
    #[serde(default)]
    pub dnp3_objects: Vec<String>,
    pub bacnet_packets: usize,
    pub bacnet_services: Vec<String>,
    #[serde(default)]
    pub bacnet_bvlc_functions: BTreeMap<String, usize>,
    #[serde(default)]
    pub bacnet_apdu_types: BTreeMap<String, usize>,
    #[serde(default)]
    pub bacnet_confirmed_services: BTreeMap<String, usize>,
    #[serde(default)]
    pub bacnet_unconfirmed_services: BTreeMap<String, usize>,
    #[serde(default)]
    pub bacnet_objects: Vec<String>,
    #[serde(default)]
    pub bacnet_properties: Vec<String>,
    #[serde(default)]
    pub bacnet_decoded_values: Vec<String>,
    #[serde(default)]
    pub bacnet_unsupported_sublayers: Vec<String>,
    pub s7comm_packets: usize,
    pub s7comm_tpkt_packets: usize,
    #[serde(default)]
    pub s7comm_cotp_types: Vec<String>,
    #[serde(default)]
    pub s7comm_cotp_fragments: usize,
    #[serde(default)]
    pub s7comm_cotp_reassembled: usize,
    #[serde(default)]
    pub s7comm_userdata_ops: Vec<String>,
    #[serde(default)]
    pub s7comm_szl_ids: Vec<String>,
    #[serde(default)]
    pub s7comm_pdu_sizes: Vec<u16>,
    #[serde(default)]
    pub s7comm_var_items: Vec<String>,
    pub s7comm_functions: Vec<String>,
    pub s7comm_rosctrs: Vec<u8>,
    pub s7comm_param_funcs: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowKey {
    src: [u8; 16],
    dst: [u8; 16],
    sport: u16,
    dport: u16,
}

#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FlowPair {
    a: ([u8; 16], u16),
    b: ([u8; 16], u16),
}

impl FlowPair {
    fn from_endpoints(src: [u8; 16], sport: u16, dst: [u8; 16], dport: u16) -> Self {
        let ep1 = (src, sport);
        let ep2 = (dst, dport);
        if ep1 <= ep2 {
            Self { a: ep1, b: ep2 }
        } else {
            Self { a: ep2, b: ep1 }
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DtlsCipherMode {
    Ccm8,
    Ccm16,
    Gcm128,
    Gcm256,
}

#[derive(Clone, Debug)]
struct DtlsKeys {
    mode: DtlsCipherMode,
    client_key: Vec<u8>,
    server_key: Vec<u8>,
    client_iv: [u8; 4],
    server_iv: [u8; 4],
}

#[derive(Default)]
struct DtlsSession {
    client_port: u16,
    client_random: Option<[u8; 32]>,
    server_random: Option<[u8; 32]>,
    cipher_suite: Option<u16>,
    keys: Option<DtlsKeys>,
    matched_randoms: BTreeSet<[u8; 32]>,
}

#[derive(Default)]
pub struct IoTIndustrialTracker {
    pub summary: IoTIndustrialSummary,
    keylog: Option<SslKeyLog>,
    matter_keys: Vec<[u8; 16]>,
    mqtt_topics: BTreeSet<String>,
    mqtt_msg_types: BTreeMap<u8, usize>,
    mqtt_streams: BTreeMap<FlowKey, Vec<u8>>,
    mqtt_conn_ver: BTreeMap<FlowPair, u8>,
    mqtt_flows: BTreeSet<FlowPair>,
    mqtt_aliases: BTreeMap<(FlowPair, u16), String>,
    coap_codes: BTreeSet<u8>,
    coap_paths: BTreeSet<String>,
    coap_cbor_samples: Vec<String>,
    dtls_sessions: BTreeMap<FlowPair, DtlsSession>,
    dtls_decrypted_samples: Vec<String>,
    modbus_fcs: BTreeSet<u8>,
    dnp3_fcs: BTreeSet<u8>,
    dnp3_fc_names: BTreeSet<String>,
    dnp3_objects: Vec<String>,
    bacnet_svcs: BTreeSet<String>,
    bacnet_bvlc_funcs: BTreeMap<String, usize>,
    bacnet_apdu_types: BTreeMap<String, usize>,
    bacnet_confirmed_svcs: BTreeMap<String, usize>,
    bacnet_unconfirmed_svcs: BTreeMap<String, usize>,
    bacnet_objects: BTreeSet<String>,
    bacnet_properties: BTreeSet<String>,
    bacnet_decoded_values: Vec<String>,
    bacnet_unsupported: BTreeSet<String>,
    matter_sessions: BTreeSet<String>,
    matter_opcodes: BTreeMap<String, usize>,
    matter_decoded_samples: Vec<String>,
    matter_unsupported: BTreeSet<String>,
    s7_funcs: BTreeSet<String>,
    s7_rosctrs: BTreeSet<u8>,
    s7_param_funcs: BTreeSet<u8>,
    s7_cotp_streams: BTreeMap<FlowKey, Vec<u8>>,
    s7_userdata_ops: BTreeSet<String>,
    s7_szl_ids: BTreeSet<String>,
    coap_labels: BTreeSet<String>,
    coap_tokens: Vec<String>,
    s7_cotp_types: BTreeSet<String>,
    s7_pdu_sizes: BTreeSet<u16>,
    s7_var_items: BTreeSet<String>,
    flagged: BTreeSet<(String, String)>,
}

/// Pure-Rust AES-128-CCM authenticated decryption for RFC 6655 DTLS cipher suites
/// (`L = 3` / 12-byte nonce, `M = 8` or `16` tag bytes).
pub fn aes128_ccm_open(
    key: &[u8; 16],
    nonce12: &[u8; 12],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Option<Vec<u8>> {
    if !matches!(tag.len(), 8 | 16) || ciphertext.len() > 0xFF_FFFF {
        return None;
    }
    let aes = Aes128::new(key);
    let m_len = tag.len();
    let mut out = vec![0u8; ciphertext.len()];
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 0x02; // L - 1 = 3 - 1 = 2
    ctr_block[1..13].copy_from_slice(nonce12);

    let mut off = 0usize;
    let mut counter = 1u32;
    while off < ciphertext.len() {
        let cnt_bytes = counter.to_be_bytes();
        ctr_block[13..16].copy_from_slice(&cnt_bytes[1..4]);
        let s = aes.encrypt_block(ctr_block);
        let take = (ciphertext.len() - off).min(16);
        for j in 0..take {
            out[off + j] = ciphertext[off + j] ^ s[j];
        }
        off += take;
        counter += 1;
    }

    let m_enc = (((m_len - 2) / 2) as u8) << 3;
    let aad_flag = if aad.is_empty() { 0u8 } else { 0x40 };
    let mut b0 = [0u8; 16];
    b0[0] = aad_flag | m_enc | 0x02;
    b0[1..13].copy_from_slice(nonce12);
    let plen = (out.len() as u32).to_be_bytes();
    b0[13..16].copy_from_slice(&plen[1..4]);

    let mut x = aes.encrypt_block(b0);
    if !aad.is_empty() {
        let mut auth_buf = Vec::with_capacity(2 + aad.len() + 16);
        auth_buf.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        auth_buf.extend_from_slice(aad);
        while !auth_buf.len().is_multiple_of(16) {
            auth_buf.push(0);
        }
        for blk in auth_buf.as_chunks::<16>().0 {
            for j in 0..16 {
                x[j] ^= blk[j];
            }
            x = aes.encrypt_block(x);
        }
    }
    for chunk in out.chunks(16) {
        for (j, &b) in chunk.iter().enumerate() {
            x[j] ^= b;
        }
        x = aes.encrypt_block(x);
    }

    ctr_block[13..16].copy_from_slice(&[0, 0, 0]);
    let s0 = aes.encrypt_block(ctr_block);
    let mut computed = vec![0u8; m_len];
    for j in 0..m_len {
        computed[j] = x[j] ^ s0[j];
    }
    if !constant_time_eq(&computed, tag) {
        return None;
    }
    Some(out)
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

pub fn modbus_rtu_crc16(buf: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in buf {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xA001
            } else {
                crc >> 1
            };
        }
    }
    crc
}

/// Pure-Rust AES-128-CCM authenticated decryption with a 13-byte nonce (`L = 2`)
/// and `M = 4`, `8`, or `16` MIC bytes (used by Matter/CHIP message framing).
pub fn aes128_ccm_open_nonce13(
    key: &[u8; 16],
    nonce13: &[u8; 13],
    aad: &[u8],
    ciphertext: &[u8],
    tag: &[u8],
) -> Option<Vec<u8>> {
    if !matches!(tag.len(), 4 | 8 | 16) || ciphertext.len() > usize::from(u16::MAX) {
        return None;
    }
    let aes = Aes128::new(key);
    let m_len = tag.len();
    let mut out = vec![0u8; ciphertext.len()];
    let mut ctr_block = [0u8; 16];
    ctr_block[0] = 0x01; // L - 1 = 2 - 1 = 1
    ctr_block[1..14].copy_from_slice(nonce13);

    let mut off = 0usize;
    let mut counter = 1u16;
    while off < ciphertext.len() {
        ctr_block[14..16].copy_from_slice(&counter.to_be_bytes());
        let s = aes.encrypt_block(ctr_block);
        let take = (ciphertext.len() - off).min(16);
        for j in 0..take {
            out[off + j] = ciphertext[off + j] ^ s[j];
        }
        off += take;
        counter = counter.wrapping_add(1);
    }

    let m_enc = (((m_len - 2) / 2) as u8) << 3;
    let aad_flag = if aad.is_empty() { 0u8 } else { 0x40 };
    let mut b0 = [0u8; 16];
    b0[0] = aad_flag | m_enc | 0x01;
    b0[1..14].copy_from_slice(nonce13);
    b0[14..16].copy_from_slice(&(out.len() as u16).to_be_bytes());

    let mut x = aes.encrypt_block(b0);
    if !aad.is_empty() {
        let mut auth_buf = Vec::with_capacity(2 + aad.len() + 16);
        auth_buf.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        auth_buf.extend_from_slice(aad);
        while !auth_buf.len().is_multiple_of(16) {
            auth_buf.push(0);
        }
        for blk in auth_buf.as_chunks::<16>().0 {
            for j in 0..16 {
                x[j] ^= blk[j];
            }
            x = aes.encrypt_block(x);
        }
    }
    for chunk in out.chunks(16) {
        for (j, &b) in chunk.iter().enumerate() {
            x[j] ^= b;
        }
        x = aes.encrypt_block(x);
    }

    ctr_block[14..16].copy_from_slice(&[0, 0]);
    let s0 = aes.encrypt_block(ctr_block);
    let mut computed = vec![0u8; m_len];
    for j in 0..m_len {
        computed[j] = x[j] ^ s0[j];
    }
    if !constant_time_eq(&computed, tag) {
        return None;
    }
    Some(out)
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim().trim_start_matches("0x").trim_start_matches("0X");
    if clean.is_empty() || !clean.len().is_multiple_of(2) {
        return Err("Invalid hex byte string length in Matter key.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for i in (0..clean.len()).step_by(2) {
        let b = u8::from_str_radix(&clean[i..i + 2], 16)
            .map_err(|_| "Invalid hex character in Matter key.")?;
        out.push(b);
    }
    Ok(out)
}

fn derive_matter_session_keys(secret: &[u8], salt: &[u8]) -> Vec<[u8; 16]> {
    let prk = hkdf_sha256_extract(salt, secret);
    let okm = hkdf_sha256_expand(&prk, b"SessionKeys", 48);
    let mut keys = Vec::with_capacity(2);
    if okm.len() >= 32 {
        let mut i2r = [0u8; 16];
        let mut r2i = [0u8; 16];
        i2r.copy_from_slice(&okm[0..16]);
        r2i.copy_from_slice(&okm[16..32]);
        keys.push(i2r);
        keys.push(r2i);
    }
    keys
}

fn derive_matter_group_key(epoch_key: &[u8], salt: &[u8]) -> Option<[u8; 16]> {
    let prk = hkdf_sha256_extract(salt, epoch_key);
    let okm = hkdf_sha256_expand(&prk, b"GroupKey v1.0", 16);
    okm.as_slice().try_into().ok()
}

/// Parse a Matter key specification from CLI/MCP (`<32-hex>`, `I2R <hex>`,
/// `R2I <hex>`, `KEY <hex>`, `GROUP <hex>`, `secret:<hex>[/<salt_hex>]`,
/// `SECRET <hex> [salt_hex]`, `epoch:<hex>[/<fabric_hex>]`, `EPOCH <hex> [fabric_hex]`).
pub fn parse_matter_key_spec(spec: &str) -> Result<Vec<[u8; 16]>, String> {
    let trimmed = spec.trim();
    if trimmed.is_empty() || trimmed.starts_with('#') {
        return Ok(Vec::new());
    }
    let upper = trimmed.to_ascii_uppercase();
    if let Some(rest) = trimmed
        .strip_prefix("secret:")
        .or_else(|| trimmed.strip_prefix("SECRET:"))
    {
        let mut parts = rest.splitn(2, '/');
        let secret = decode_hex_bytes(parts.next().unwrap_or_default())?;
        let salt = match parts.next() {
            Some(s) if !s.trim().is_empty() => decode_hex_bytes(s)?,
            _ => Vec::new(),
        };
        return Ok(derive_matter_session_keys(&secret, &salt));
    }
    if let Some(rest) = trimmed
        .strip_prefix("epoch:")
        .or_else(|| trimmed.strip_prefix("EPOCH:"))
    {
        let mut parts = rest.splitn(2, '/');
        let epoch = decode_hex_bytes(parts.next().unwrap_or_default())?;
        let salt = match parts.next() {
            Some(s) if !s.trim().is_empty() => decode_hex_bytes(s)?,
            _ => Vec::new(),
        };
        return Ok(derive_matter_group_key(&epoch, &salt).into_iter().collect());
    }
    let tokens: Vec<&str> = trimmed.split_whitespace().collect();
    let first_upper = tokens
        .first()
        .map(|s| s.to_ascii_uppercase())
        .unwrap_or_default();
    if matches!(first_upper.as_str(), "SECRET" | "MATTER_SECRET") && tokens.len() >= 2 {
        let secret = decode_hex_bytes(tokens[1])?;
        let salt = if tokens.len() >= 3 {
            decode_hex_bytes(tokens[2])?
        } else {
            Vec::new()
        };
        return Ok(derive_matter_session_keys(&secret, &salt));
    }
    if matches!(first_upper.as_str(), "EPOCH" | "MATTER_EPOCH") && tokens.len() >= 2 {
        let epoch = decode_hex_bytes(tokens[1])?;
        let salt = if tokens.len() >= 3 {
            decode_hex_bytes(tokens[2])?
        } else {
            Vec::new()
        };
        return Ok(derive_matter_group_key(&epoch, &salt).into_iter().collect());
    }
    let hex_tok = if matches!(
        first_upper.as_str(),
        "I2R" | "R2I" | "KEY" | "GROUP" | "MATTER_KEY"
    ) && tokens.len() >= 2
    {
        tokens[1]
    } else if upper.starts_with("0X") || tokens.len() == 1 {
        tokens[0]
    } else {
        return Err(format!("Unrecognized Matter key specification: {trimmed}"));
    };
    let raw = decode_hex_bytes(hex_tok)?;
    let key: [u8; 16] = raw
        .as_slice()
        .try_into()
        .map_err(|_| "Matter AES-128 key must be exactly 16 bytes (32 hex chars).".to_string())?;
    Ok(vec![key])
}

/// Parse Matter key lines from a keyfile or PCAPNG Decryption Secrets Block.
/// Ignores blank lines, comments (`#`), and non-Matter lines (such as TLS keylog entries).
pub fn parse_matter_keyfile_text(text: &str) -> Vec<[u8; 16]> {
    let mut keys = Vec::new();
    for line in text.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let first = trimmed
            .split_whitespace()
            .next()
            .unwrap_or_default()
            .to_ascii_uppercase();
        if first.starts_with("CLIENT_")
            || first.starts_with("SERVER_")
            || first == "EXPORTER_SECRET"
        {
            continue;
        }
        if let Ok(parsed) = parse_matter_key_spec(trimmed) {
            for k in parsed {
                if !keys.contains(&k) {
                    keys.push(k);
                }
            }
        }
    }
    keys
}

impl IoTIndustrialTracker {
    pub fn with_keylog(keylog: Option<SslKeyLog>) -> Self {
        Self {
            keylog,
            ..Default::default()
        }
    }

    pub fn with_keys(keylog: Option<SslKeyLog>, matter_keys: Vec<[u8; 16]>) -> Self {
        Self {
            keylog,
            matter_keys,
            ..Default::default()
        }
    }

    pub fn merge_matter_keys(&mut self, extra: Vec<[u8; 16]>) {
        for k in extra {
            if !self.matter_keys.contains(&k) {
                self.matter_keys.push(k);
            }
        }
    }

    /// Merge secrets (e.g. from a PCAPNG Decryption Secrets Block) into the active keylog.
    pub fn merge_keylog(&mut self, extra: SslKeyLog) {
        if extra.is_empty() {
            return;
        }
        let target = self.keylog.get_or_insert_with(SslKeyLog::default);
        for (cr, new_entry) in extra.entries {
            let slot = target
                .entries
                .entry(cr)
                .or_insert_with(|| new_entry.clone());
            if slot.client_random_secret.is_none() {
                slot.client_random_secret = new_entry.client_random_secret;
            }
            if slot.client_handshake_secret.is_none() {
                slot.client_handshake_secret = new_entry.client_handshake_secret;
            }
            if slot.server_handshake_secret.is_none() {
                slot.server_handshake_secret = new_entry.server_handshake_secret;
            }
            if slot.client_traffic_secret_0.is_none() {
                slot.client_traffic_secret_0 = new_entry.client_traffic_secret_0;
            }
            if slot.server_traffic_secret_0.is_none() {
                slot.server_traffic_secret_0 = new_entry.server_traffic_secret_0;
            }
        }
    }

    fn push_finding(
        &mut self,
        findings: &mut Vec<ComplianceFinding>,
        rule_id: &str,
        proto: &str,
        severity: &str,
        pkt_idx: usize,
        detail: String,
    ) {
        if !self.flagged.insert((rule_id.into(), detail.clone())) {
            return;
        }
        findings.push(ComplianceFinding {
            id: rule_id.into(),
            protocol: proto.into(),
            severity: severity.into(),
            packet_index: pkt_idx,
            detail,
        });
    }

    pub fn process_packet(
        &mut self,
        pkt: &RawPacket,
        zigbee: &mut ZigbeeTracker,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        let d = &pkt.data;
        if pkt.link_type == LINKTYPE_WIRESHARK_UPPER_PDU {
            return self.dissect_exported_pdu(d, pkt.index, findings);
        }
        let (ethertype, l3) = match pkt.link_type {
            LINKTYPE_ETHERNET if d.len() >= 14 => {
                self.summary.ethernet_packets += 1;
                let mut et = be16(d, 12).unwrap_or(0);
                let mut off = 14usize;
                if matches!(et, 0x8100 | 0x88A8) && d.len() >= 18 {
                    et = be16(d, 16).unwrap_or(0);
                    off = 18;
                }
                (et, &d[off..])
            }
            LINKTYPE_LINUX_SLL if d.len() >= 16 => {
                self.summary.ethernet_packets += 1;
                (be16(d, 14).unwrap_or(0), &d[16..])
            }
            LINKTYPE_LINUX_SLL2 if d.len() >= 20 => {
                self.summary.ethernet_packets += 1;
                (be16(d, 0).unwrap_or(0), &d[20..])
            }
            LINKTYPE_NULL | LINKTYPE_LOOP if d.len() >= 4 => {
                let fam = u32::from_ne_bytes([d[0], d[1], d[2], d[3]]);
                let et = if fam == 2 { 0x0800 } else { 0x86DD };
                (et, &d[4..])
            }
            LINKTYPE_RAW | LINKTYPE_IPV4 | LINKTYPE_IPV6 if !d.is_empty() => {
                let ver = d[0] >> 4;
                let et = if ver == 6 { 0x86DD } else { 0x0800 };
                (et, d.as_slice())
            }
            other => {
                return (
                    format!("DLT_{other}"),
                    format!("raw linktype={other} len={}", d.len()),
                );
            }
        };

        let mut src_ip = [0u8; 16];
        let mut dst_ip = [0u8; 16];
        let (proto_num, l4) = match ethertype {
            0x0800 if l3.len() >= 20 && (l3[0] >> 4) == 4 => {
                self.summary.ipv4_packets += 1;
                src_ip[12..16].copy_from_slice(&l3[12..16]);
                dst_ip[12..16].copy_from_slice(&l3[16..20]);
                let ihl = usize::from(l3[0] & 0x0F) * 4;
                let tot = usize::from(be16(l3, 2).unwrap_or(l3.len() as u16)).min(l3.len());
                if ihl < 20 || ihl > tot {
                    return ("IPv4".into(), "malformed IPv4 header".into());
                }
                (l3[9], &l3[ihl..tot])
            }
            0x86DD if l3.len() >= 40 && (l3[0] >> 4) == 6 => {
                self.summary.ipv6_packets += 1;
                src_ip.copy_from_slice(&l3[8..24]);
                dst_ip.copy_from_slice(&l3[24..40]);
                let next_hdr = l3[6];
                let plen = usize::from(be16(l3, 4).unwrap_or(0)).min(l3.len() - 40);
                (next_hdr, &l3[40..40 + plen])
            }
            0x0806 => return ("ARP".into(), "ARP frame".into()),
            0x809A => {
                return zigbee.process_wpan_packet(
                    LINKTYPE_IEEE802_15_4_WITHFCS,
                    l3,
                    pkt.index,
                    findings,
                );
            }
            et if et <= 0x05DC => {
                let len = usize::from(et).min(l3.len());
                let llc = &l3[..len];
                if llc.len() >= 5 && llc[0] == 0x82 && llc[1] == 0x82 && llc[2] == 0x03 {
                    return self.dissect_bacnet_npdu(
                        &llc[3..],
                        "Ethernet-LLC",
                        pkt.index,
                        findings,
                    );
                }
                return (format!("Eth_0x{et:04x}"), format!("eth_len=0x{et:04x}"));
            }
            other => {
                return (
                    format!("Eth_0x{other:04x}"),
                    format!("ethertype=0x{other:04x}"),
                );
            }
        };

        match proto_num {
            6 if l4.len() >= 20 => {
                self.summary.tcp_packets += 1;
                let sport = be16(l4, 0).unwrap_or(0);
                let dport = be16(l4, 2).unwrap_or(0);
                let doff = usize::from((l4[12] >> 4) & 0x0F) * 4;
                if doff < 20 || doff > l4.len() {
                    return ("TCP".into(), format!("TCP {sport}->{dport}"));
                }
                let app = &l4[doff..];
                if app.is_empty() {
                    return ("TCP".into(), format!("TCP control {sport}->{dport}"));
                }
                let flow = FlowKey {
                    src: src_ip,
                    dst: dst_ip,
                    sport,
                    dport,
                };
                self.dissect_tcp_app(flow, app, pkt.index, findings)
            }
            17 if l4.len() >= 8 => {
                self.summary.udp_packets += 1;
                let sport = be16(l4, 0).unwrap_or(0);
                let dport = be16(l4, 2).unwrap_or(0);
                let ulen = usize::from(be16(l4, 4).unwrap_or(l4.len() as u16)).min(l4.len());
                let app = l4.get(8..ulen).unwrap_or_default();
                if (sport == 17754 || dport == 17754)
                    && let Some(res) = zigbee.process_zep(app, pkt.index, findings)
                {
                    let pending = zigbee.take_pending_udp();
                    self.dispatch_reassembled_udp(pending, findings);
                    return res;
                }
                let flow_pair = FlowPair::from_endpoints(src_ip, sport, dst_ip, dport);
                self.dissect_udp_app(flow_pair, sport, dport, app, pkt.index, findings)
            }
            58 => ("ICMPv6".into(), "ICMPv6 packet".into()),
            1 => ("ICMP".into(), "ICMP packet".into()),
            other => (format!("IP_proto_{other}"), format!("IP proto={other}")),
        }
    }

    fn dissect_exported_pdu(
        &mut self,
        d: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        let mut off = 0usize;
        let mut proto_name = String::new();
        while off + 4 <= d.len() {
            let tag = be16(d, off).unwrap_or(0);
            let len = usize::from(be16(d, off + 2).unwrap_or(0));
            off += 4;
            if tag == 0 && len == 0 {
                break;
            }
            if off + len > d.len() {
                return (
                    "DLT_252".into(),
                    format!("truncated exported_pdu len={}", d.len()),
                );
            }
            if matches!(tag, 12 | 13) && proto_name.is_empty() {
                proto_name = String::from_utf8_lossy(&d[off..off + len])
                    .trim_end_matches('\0')
                    .to_ascii_lowercase();
            }
            off += len;
        }
        let pdu = d.get(off..).unwrap_or_default();
        match proto_name.as_str() {
            "mbtcp" | "mbtls" if pdu.len() >= 8 => self
                .dissect_modbus_tcp(pdu, pkt_idx, findings)
                .unwrap_or_else(|| {
                    (
                        "DLT_252".into(),
                        format!("exported_pdu {proto_name} len={}", pdu.len()),
                    )
                }),
            "mbrtu" if pdu.len() >= 5 => {
                self.summary.modbus_packets += 1;
                let uid = pdu[0];
                let fc = pdu[1] & 0x7F;
                self.modbus_fcs.insert(fc);
                self.push_finding(
                    findings,
                    "MODBUS_CLEARTEXT",
                    "ModbusTCP",
                    "medium",
                    pkt_idx,
                    "Modbus-RTU frame lacks link authentication/encryption".into(),
                );
                if matches!(fc, 0x05 | 0x06 | 0x0F | 0x10 | 0x16 | 0x17) {
                    self.push_finding(
                        findings,
                        "MODBUS_UNAUTHENTICATED_WRITE",
                        "ModbusTCP",
                        "high",
                        pkt_idx,
                        format!("Unauthenticated Modbus-RTU write function code 0x{fc:02x} to unit {uid}"),
                    );
                }
                (
                    "ModbusRTU".into(),
                    format!("Modbus-RTU unit={uid} fc=0x{fc:02x}"),
                )
            }
            "matter" => self.dissect_matter(pdu, pkt_idx, findings),
            "coap" if pdu.len() >= 4 => self.dissect_coap(pdu, false, pkt_idx, findings),
            "bacnet" | "bvlc" => self.dissect_bacnet(pdu, pkt_idx, findings),
            _ => (
                "DLT_252".into(),
                format!("exported_pdu '{proto_name}' len={}", pdu.len()),
            ),
        }
    }

    pub fn dispatch_reassembled_udp(
        &mut self,
        items: Vec<super::zigbee_thread::ReassembledUdp>,
        findings: &mut Vec<ComplianceFinding>,
    ) {
        for item in items {
            let fp = FlowPair::from_endpoints(item.src_ip, item.sport, item.dst_ip, item.dport);
            let _ = self.dissect_udp_app(
                fp,
                item.sport,
                item.dport,
                &item.payload,
                item.pkt_idx,
                findings,
            );
        }
    }

    fn dissect_tcp_app(
        &mut self,
        flow: FlowKey,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        let sport = flow.sport;
        let dport = flow.dport;
        let flow_pair = FlowPair::from_endpoints(flow.src, sport, flow.dst, dport);
        // 1. DNP3 (`0x05 0x64`)
        if ((sport == 20000 || dport == 20000)
            || (app.len() >= 10 && app[0] == 0x05 && app[1] == 0x64))
            && let Some(res) = self.dissect_dnp3(app, pkt_idx, findings)
        {
            return res;
        }
        // 2. S7comm (`TPKT 0x03 0x00 ...` over TCP 102)
        if (sport == 102 || dport == 102)
            && app.len() >= 4
            && app[0] == 0x03
            && app[1] == 0x00
            && let Some(res) = self.dissect_s7comm(&flow, app, pkt_idx, findings)
        {
            return res;
        }
        // 3. Modbus-TCP (TCP 502, MBAP pid==0x0000)
        if (sport == 502 || dport == 502)
            && let Some(res) = self.dissect_modbus_tcp(app, pkt_idx, findings)
        {
            return res;
        }
        // 4. MQTT (`1883`/`8883`, known MQTT flow, or recognizable CONNECT/PUBLISH)
        if sport == 1883
            || dport == 1883
            || self.mqtt_flows.contains(&flow_pair)
            || looks_like_mqtt(app)
        {
            self.mqtt_flows.insert(flow_pair.clone());
            return self.dissect_mqtt_stream(
                flow,
                flow_pair,
                app,
                sport == 8883 || dport == 8883,
                pkt_idx,
                findings,
            );
        }
        (
            "TCP".into(),
            format!("TCP {sport}->{dport} len={}", app.len()),
        )
    }

    fn dissect_udp_app(
        &mut self,
        flow_pair: FlowPair,
        sport: u16,
        dport: u16,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        if (sport == 47808 || dport == 47808) && app.first() == Some(&0x81) {
            return self.dissect_bacnet(app, pkt_idx, findings);
        }
        if (sport == 502 || dport == 502)
            && let Some(res) = self.dissect_modbus_tcp(app, pkt_idx, findings)
        {
            return res;
        }
        if (sport == 5684 || dport == 5684) && !app.is_empty() && matches!(app[0], 0x14..=0x17) {
            return self.dissect_dtls(flow_pair, sport, dport, app, pkt_idx, findings);
        }
        if (sport == 5683 || dport == 5683) && app.len() >= 4 && (app[0] >> 6) == 1 {
            return self.dissect_coap(app, false, pkt_idx, findings);
        }
        if (sport == 5353 || dport == 5353)
            && app.windows(7).any(|w| w.eq_ignore_ascii_case(b"_matter"))
        {
            self.summary.matter_mdns_packets += 1;
            return (
                "Matter-mDNS".into(),
                format!("mDNS Matter discovery len={}", app.len()),
            );
        }
        if sport == 5540 || dport == 5540 {
            return self.dissect_matter(app, pkt_idx, findings);
        }
        if (sport == 20000 || dport == 20000)
            && app.len() >= 10
            && app[0] == 0x05
            && app[1] == 0x64
            && let Some(res) = self.dissect_dnp3(app, pkt_idx, findings)
        {
            return res;
        }
        if !app.is_empty() && matches!(app[0], 0x14..=0x17) && app.len() >= 13 && app[1] == 0xFE {
            return self.dissect_dtls(flow_pair, sport, dport, app, pkt_idx, findings);
        }
        (
            "UDP".into(),
            format!("UDP {sport}->{dport} len={}", app.len()),
        )
    }

    fn dissect_mqtt_stream(
        &mut self,
        flow: FlowKey,
        flow_pair: FlowPair,
        app: &[u8],
        tls_port: bool,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        let mut buf = self.mqtt_streams.remove(&flow).unwrap_or_default();
        if buf.len() + app.len() > 256 * 1024 {
            buf.clear();
        }
        buf.extend_from_slice(app);

        let mut pdus_decoded = 0usize;
        let mut last_detail = String::new();
        while !buf.is_empty() {
            let ptype = buf[0] >> 4;
            let flags = buf[0] & 0x0F;
            if ptype == 0 || ptype > 15 {
                buf.clear();
                break;
            }
            let mut off = 1usize;
            let mut rem_len = 0usize;
            let mut mult = 1usize;
            let mut varint_done = false;
            for _ in 0..4 {
                let Some(&b) = buf.get(off) else { break };
                off += 1;
                rem_len = rem_len.saturating_add(usize::from(b & 0x7F) * mult);
                mult *= 128;
                if (b & 0x80) == 0 {
                    varint_done = true;
                    break;
                }
            }
            if !varint_done || off + rem_len > buf.len() {
                break;
            }
            let pdu = &buf[off..off + rem_len];
            last_detail = self.dissect_single_mqtt_pdu(
                &flow_pair, ptype, flags, pdu, tls_port, pkt_idx, findings,
            );
            pdus_decoded += 1;
            buf.drain(..off + rem_len);
        }

        if !buf.is_empty() && self.mqtt_streams.len() < 128 {
            self.mqtt_streams.insert(flow, buf);
        }

        if pdus_decoded > 0 {
            self.summary.mqtt_packets += 1;
            ("MQTT".into(), last_detail)
        } else {
            ("TCP".into(), format!("TCP MQTT segment len={}", app.len()))
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn dissect_single_mqtt_pdu(
        &mut self,
        flow_pair: &FlowPair,
        ptype: u8,
        flags: u8,
        pdu: &[u8],
        tls_port: bool,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> String {
        *self.mqtt_msg_types.entry(ptype).or_default() += 1;
        if !tls_port {
            self.push_finding(
                findings,
                "MQTT_CLEARTEXT_NO_TLS",
                "MQTT",
                "medium",
                pkt_idx,
                "MQTT traffic observed over unencrypted TCP without TLS (port 1883)".into(),
            );
        }
        let pkt_name = match ptype {
            1 => "CONNECT",
            2 => "CONNACK",
            3 => "PUBLISH",
            4 => "PUBACK",
            5 => "PUBREC",
            6 => "PUBREL",
            7 => "PUBCOMP",
            8 => "SUBSCRIBE",
            9 => "SUBACK",
            10 => "UNSUBSCRIBE",
            11 => "UNSUBACK",
            12 => "PINGREQ",
            13 => "PINGRESP",
            14 => "DISCONNECT",
            15 => "AUTH",
            _ => "MQTT_CTRL",
        };
        let mut detail = format!("MQTT {pkt_name}");
        let mut ver = self.mqtt_conn_ver.get(flow_pair).copied().unwrap_or(4);

        if ptype == 1 && pdu.len() >= 4 {
            let pname_len = usize::from(be16(pdu, 0).unwrap_or(0));
            let after_name = 2 + pname_len;
            if after_name + 4 <= pdu.len() {
                ver = pdu[after_name];
                self.mqtt_conn_ver.insert(flow_pair.clone(), ver);
                let cflags = pdu[after_name + 1];
                let has_user = (cflags & 0x80) != 0;
                let has_pass = (cflags & 0x40) != 0;
                if !has_user && !has_pass {
                    self.push_finding(
                        findings,
                        "MQTT_ANONYMOUS_CONNECT",
                        "MQTT",
                        "medium",
                        pkt_idx,
                        format!("MQTT v{ver} CONNECT with username/password flags unset"),
                    );
                } else if !tls_port {
                    self.push_finding(
                        findings,
                        "MQTT_CLEARTEXT_CREDENTIALS",
                        "MQTT",
                        "high",
                        pkt_idx,
                        format!("MQTT v{ver} CONNECT sends credentials over plaintext TCP"),
                    );
                }
                detail = format!("MQTT CONNECT v{ver} user={has_user} pass={has_pass}");
            }
        } else if ptype == 3 && pdu.len() >= 2 {
            let tlen = usize::from(be16(pdu, 0).unwrap_or(0));
            if 2 + tlen <= pdu.len() {
                let mut topic = String::from_utf8_lossy(&pdu[2..2 + tlen]).into_owned();
                let qos = (flags >> 1) & 0x03;
                let mut poff = 2 + tlen + if qos > 0 { 2 } else { 0 };
                if ver == 5
                    && poff < pdu.len()
                    && let Some((props_len, used)) = read_mqtt_varint(&pdu[poff..])
                {
                    poff += used;
                    let props = pdu
                        .get(poff..poff.saturating_add(props_len))
                        .unwrap_or_default();
                    if let Some(alias) = find_mqtt5_topic_alias(props) {
                        if !topic.is_empty() {
                            self.mqtt_aliases
                                .insert((flow_pair.clone(), alias), topic.clone());
                        } else if let Some(mapped) =
                            self.mqtt_aliases.get(&(flow_pair.clone(), alias))
                        {
                            topic = mapped.clone();
                        }
                    }
                }
                if !topic.is_empty() {
                    self.mqtt_topics.insert(topic.clone());
                    detail = format!("MQTT PUBLISH topic='{topic}' qos={qos}");
                }
            }
        } else if matches!(ptype, 8 | 10) && pdu.len() >= 4 {
            let mut soff = 2usize; // packet id
            if ver == 5
                && soff < pdu.len()
                && let Some((props_len, used)) = read_mqtt_varint(&pdu[soff..])
            {
                soff = soff.saturating_add(used + props_len);
            }
            let mut count = 0usize;
            while soff + 2 <= pdu.len() {
                let tlen = usize::from(be16(pdu, soff).unwrap_or(0));
                soff += 2;
                if soff + tlen > pdu.len() {
                    break;
                }
                let topic = String::from_utf8_lossy(&pdu[soff..soff + tlen]).into_owned();
                soff += tlen;
                if ptype == 8 {
                    soff = soff.saturating_add(1); // subscribe options byte
                }
                if !topic.is_empty() {
                    self.mqtt_topics.insert(topic.clone());
                    if count == 0 {
                        detail = format!("MQTT {pkt_name} filter='{topic}'");
                    }
                    count += 1;
                }
            }
        }
        detail
    }

    fn dissect_coap(
        &mut self,
        app: &[u8],
        encrypted: bool,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.coap_packets += 1;
        if !encrypted {
            self.push_finding(
                findings,
                "COAP_UNENCRYPTED_UDP",
                "CoAP",
                "low",
                pkt_idx,
                "CoAP packet transmitted over plaintext UDP (port 5683) without DTLS".into(),
            );
        }
        let tkl = usize::from(app[0] & 0x0F).min(8);
        let ctype = match (app[0] >> 4) & 0x03 {
            0 => "CON",
            1 => "NON",
            2 => "ACK",
            _ => "RST",
        };
        let code = app[1];
        self.coap_codes.insert(code);
        {
            const COAP_CODE_NAMES: &[(u8, &str)] = &[
                (0x01, "0.01 GET"),
                (0x02, "0.02 POST"),
                (0x03, "0.03 PUT"),
                (0x04, "0.04 DELETE"),
                (0x40, "2.00 OK"),
                (0x41, "2.01 Created"),
                (0x44, "2.04 Changed"),
                (0x45, "2.05 Content"),
                (0x80, "4.00 Bad Request"),
                (0x84, "4.04 Not Found"),
                (0x85, "4.05 Method Not Allowed"),
                (0x88, "4.08 Request Entity Incomplete"),
                (0x8C, "4.0C Unauthorized"),
                (0xA0, "5.00 Internal Server Error"),
            ];
            let label = COAP_CODE_NAMES
                .iter()
                .find(|(c, _)| *c == code)
                .map(|(_, n)| n.to_string())
                .unwrap_or_else(|| format!("{}.{:02x}", code >> 5, code & 0x1F));
            self.coap_labels.insert(label);
        }
        if self.coap_tokens.len() < 8 && tkl > 0 && app.len() >= 4 + tkl {
            self.coap_tokens
                .push(app[4..4 + tkl].iter().map(|b| format!("{b:02x}")).collect());
        }
        let mid = be16(app, 2).unwrap_or(0);
        let mut off = 4 + tkl;
        let mut opt_num = 0u16;
        let mut uri_segments = Vec::new();
        let mut is_cbor = false;
        while off < app.len() {
            let b = app[off];
            if b == 0xFF {
                break;
            }
            off += 1;
            let delta = u16::from((b >> 4) & 0x0F);
            let olen = usize::from(b & 0x0F);
            let ext_delta = match delta {
                13 => {
                    let v = u16::from(*app.get(off).unwrap_or(&0)) + 13;
                    off += 1;
                    v
                }
                14 => {
                    let v = be16(app, off).unwrap_or(0).saturating_add(269);
                    off += 2;
                    v
                }
                15 => break,
                x => x,
            };
            let ext_len = match olen {
                13 => {
                    let v = usize::from(*app.get(off).unwrap_or(&0)) + 13;
                    off += 1;
                    v
                }
                14 => {
                    let v = usize::from(be16(app, off).unwrap_or(0)) + 269;
                    off += 2;
                    v
                }
                15 => break,
                x => x,
            };
            opt_num = opt_num.saturating_add(ext_delta);
            let val = app
                .get(off..off.saturating_add(ext_len))
                .unwrap_or_default();
            off = off.saturating_add(ext_len);
            if opt_num == 11 {
                uri_segments.push(String::from_utf8_lossy(val).into_owned());
            } else if opt_num == 12 {
                let mut cf = 0u32;
                for &vb in val.iter().take(4) {
                    cf = (cf << 8) | u32::from(vb);
                }
                if cf == 60 {
                    self.summary.coap_cbor_packets += 1;
                    is_cbor = true;
                }
            }
        }
        let mut cbor_preview = None;
        if is_cbor && app.get(off) == Some(&0xFF) && off + 1 < app.len() {
            let payload = &app[off + 1..];
            if let Some(val) = decode_cbor_payload(payload) {
                self.summary.coap_cbor_decoded += 1;
                let formatted = format_cbor_preview(&val, 160);
                if self.coap_cbor_samples.len() < 128 {
                    self.coap_cbor_samples.push(formatted.clone());
                }
                cbor_preview = Some(formatted);
            }
        }
        let path = if uri_segments.is_empty() {
            String::new()
        } else {
            let p = format!("/{}", uri_segments.join("/"));
            self.coap_paths.insert(p.clone());
            p
        };
        let mut detail = if path.is_empty() {
            format!(
                "CoAP {ctype} code={}.{:02} mid=0x{mid:04x}",
                code >> 5,
                code & 0x1F
            )
        } else {
            format!(
                "CoAP {ctype} code={}.{:02} path='{path}'",
                code >> 5,
                code & 0x1F
            )
        };
        if let Some(prev) = cbor_preview {
            detail.push_str(&format!(" cbor={prev}"));
        }
        ("CoAP".into(), detail)
    }

    fn dissect_dtls(
        &mut self,
        flow_pair: FlowPair,
        sport: u16,
        dport: u16,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        if app.len() < 13 {
            self.summary.dtls_records += 1;
            return ("DTLS".into(), "short DTLS record".into());
        }
        let mut off = 0usize;
        let mut last_ct = app[0];
        let mut last_ver = be16(app, 1).unwrap_or(0);
        let mut recs = 0usize;

        while off + 13 <= app.len() {
            let ct = app[off];
            let ver = be16(app, off + 1).unwrap_or(0);
            let epoch = be16(app, off + 3).unwrap_or(0);
            let seq6 = &app[off + 5..off + 11];
            let frag_len = usize::from(be16(app, off + 11).unwrap_or(0));
            let Some(frag) = app.get(off + 13..off + 13 + frag_len) else {
                break;
            };
            self.summary.dtls_records += 1;
            recs += 1;
            last_ct = ct;
            last_ver = ver;

            if ver == 0xFEFF {
                self.push_finding(
                    findings,
                    "DTLS_LEGACY_VERSION",
                    "DTLS",
                    "medium",
                    pkt_idx,
                    "DTLS 1.0 (0xfeff) record detected; recommend DTLS 1.2/1.3".into(),
                );
            }

            let session = self.dtls_sessions.entry(flow_pair.clone()).or_default();
            if ct == 22 && epoch == 0 && frag.len() >= 12 {
                let hs_type = frag[0];
                if hs_type == 1 && frag.len() >= 46 {
                    let mut cr = [0u8; 32];
                    cr.copy_from_slice(&frag[14..46]);
                    session.client_port = sport;
                    session.client_random = Some(cr);
                    if let Some(kl) = &self.keylog
                        && kl.entries.contains_key(&cr)
                        && session.matched_randoms.insert(cr)
                    {
                        self.summary.dtls_keylog_matches += 1;
                    }
                } else if hs_type == 2 && frag.len() >= 47 {
                    let mut sr = [0u8; 32];
                    sr.copy_from_slice(&frag[14..46]);
                    session.server_random = Some(sr);
                    let sid_len = usize::from(frag[46]);
                    if let Some(cs) = be16(frag, 47 + sid_len) {
                        session.cipher_suite = Some(cs);
                    }
                }
                if session.keys.is_none()
                    && let (Some(cr), Some(sr), Some(cs), Some(kl)) = (
                        session.client_random,
                        session.server_random,
                        session.cipher_suite,
                        &self.keylog,
                    )
                    && let Some(entry) = kl.entries.get(&cr)
                    && let Some(master) = &entry.client_random_secret
                {
                    session.keys = derive_dtls12_keys(cs, master, &cr, &sr);
                }
            } else if epoch >= 1
                && let Some(keys) = &session.keys
            {
                let from_client = sport == session.client_port;
                let (wkey, wiv) = if from_client {
                    (&keys.client_key, keys.client_iv)
                } else {
                    (&keys.server_key, keys.server_iv)
                };
                let tag_len = match keys.mode {
                    DtlsCipherMode::Ccm8 => 8,
                    DtlsCipherMode::Ccm16 | DtlsCipherMode::Gcm128 | DtlsCipherMode::Gcm256 => 16,
                };
                if frag.len() >= 8 + tag_len {
                    let explicit = &frag[..8];
                    let ct_bytes = &frag[8..frag.len() - tag_len];
                    let tag = &frag[frag.len() - tag_len..];
                    let mut nonce = [0u8; 12];
                    nonce[..4].copy_from_slice(&wiv);
                    nonce[4..12].copy_from_slice(explicit);
                    let mut aad = Vec::with_capacity(13);
                    aad.extend_from_slice(&epoch.to_be_bytes());
                    aad.extend_from_slice(seq6);
                    aad.push(ct);
                    aad.extend_from_slice(&ver.to_be_bytes());
                    aad.extend_from_slice(&(ct_bytes.len() as u16).to_be_bytes());

                    let plain = match keys.mode {
                        DtlsCipherMode::Ccm8 | DtlsCipherMode::Ccm16 => {
                            wkey.as_slice().try_into().ok().and_then(|k16: &[u8; 16]| {
                                aes128_ccm_open(k16, &nonce, &aad, ct_bytes, tag)
                            })
                        }
                        DtlsCipherMode::Gcm128 | DtlsCipherMode::Gcm256 => {
                            tag.try_into().ok().and_then(|t16: &[u8; 16]| {
                                aes_gcm_open(wkey, &nonce, &aad, ct_bytes, t16).ok()
                            })
                        }
                    };

                    if let Some(pt) = plain {
                        self.summary.dtls_decrypted_records += 1;
                        if ct == 23 {
                            if self.dtls_decrypted_samples.len() < 16 {
                                let preview: String = String::from_utf8_lossy(&pt)
                                    .trim()
                                    .chars()
                                    .take(64)
                                    .collect();
                                if !preview.is_empty() {
                                    self.dtls_decrypted_samples.push(preview);
                                }
                            }
                            if (sport == 5684 || dport == 5684)
                                && pt.len() >= 4
                                && (pt[0] >> 6) == 1
                            {
                                return self.dissect_coap(&pt, true, pkt_idx, findings);
                            }
                        }
                    }
                }
            }

            off += 13 + frag_len;
        }

        if recs == 0 {
            self.summary.dtls_records += 1;
        }
        (
            "DTLS".into(),
            format!("DTLS ct={last_ct} ver=0x{last_ver:04x}"),
        )
    }

    fn dissect_matter(
        &mut self,
        app: &[u8],
        _pkt_idx: usize,
        _findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.matter_packets += 1;
        if app.len() < 8 {
            return ("Matter".into(), format!("Matter len={}", app.len()));
        }
        let msg_flags = app[0];
        let sess_id = le16(app, 1).unwrap_or(0);
        let sec_flags = app[3];
        let msg_counter = u32::from_le_bytes([app[4], app[5], app[6], app[7]]);
        let mut off = 8usize;
        let mut src_node_id = 0u64;
        if (msg_flags & 0x04) != 0 {
            if let Some(s) = app.get(off..off + 8) {
                src_node_id = u64::from_le_bytes([s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7]]);
            }
            off = off.saturating_add(8);
        }
        off = off.saturating_add(match msg_flags & 0x03 {
            1 => 8, // 64-bit destination node ID
            2 => 2, // 16-bit group ID
            _ => 0,
        });

        if sess_id != 0 {
            self.summary.matter_encrypted_packets += 1;
            if off + 16 <= app.len() && !self.matter_keys.is_empty() {
                let aad = &app[..off];
                let ct_end = app.len() - 16;
                let ct = &app[off..ct_end];
                let tag = &app[ct_end..];
                let mut nonce = [0u8; 13];
                nonce[0] = sec_flags;
                nonce[1..5].copy_from_slice(&msg_counter.to_le_bytes());
                nonce[5..13].copy_from_slice(&src_node_id.to_le_bytes());
                let mut decrypted = None;
                for key in &self.matter_keys {
                    if let Some(pt) = aes128_ccm_open_nonce13(key, &nonce, aad, ct, tag) {
                        decrypted = Some(pt);
                        break;
                    }
                }
                if let Some(pt) = decrypted {
                    self.summary.matter_decrypted_packets += 1;
                    self.matter_sessions
                        .insert(format!("0x{sess_id:04x}(decrypted)"));
                    return self.dissect_matter_protocol_payload(&pt, sess_id, msg_counter, true);
                }
            }
            self.matter_sessions
                .insert(format!("0x{sess_id:04x}(encrypted)"));
            self.matter_unsupported
                .insert("matter_encrypted_session_payload_without_key".into());
            return (
                "Matter".into(),
                format!(
                    "Matter encrypted sid=0x{sess_id:04x} ctr={msg_counter} sec=0x{sec_flags:02x}"
                ),
            );
        }

        self.matter_sessions.insert("0x0000(unsecured)".into());
        if off < app.len() {
            return self.dissect_matter_protocol_payload(&app[off..], sess_id, msg_counter, false);
        }

        (
            "Matter".into(),
            format!(
                "Matter flags=0x{msg_flags:02x} sid=0x{sess_id:04x} sec=0x{sec_flags:02x} ctr={msg_counter}"
            ),
        )
    }

    fn dissect_matter_protocol_payload(
        &mut self,
        body: &[u8],
        sess_id: u16,
        msg_counter: u32,
        decrypted: bool,
    ) -> (String, String) {
        if body.len() < 6 {
            return (
                "Matter".into(),
                format!("Matter sid=0x{sess_id:04x} short_payload={}", body.len()),
            );
        }
        let exch_flags = body[0];
        let opcode = body[1];
        let exch_id = le16(body, 2).unwrap_or(0);
        let has_vendor = (exch_flags & 0x10) != 0;
        let has_ack = (exch_flags & 0x02) != 0;
        let (vendor_id, proto_id, hdr_end) = if has_vendor && body.len() >= 8 {
            (
                le16(body, 4).unwrap_or(0),
                le16(body, 6).unwrap_or(0),
                8usize,
            )
        } else {
            (0u16, le16(body, 4).unwrap_or(0), 6usize)
        };
        let pay_off = hdr_end + if has_ack { 4 } else { 0 };
        let payload = body.get(pay_off..).unwrap_or_default();

        let op_name = if vendor_id == 0 {
            match (proto_id, opcode) {
                (0x0000, 0x00) => "MsgCounterSyncReq",
                (0x0000, 0x01) => "MsgCounterSyncRsp",
                (0x0000, 0x10) => "MRP_StandaloneAck",
                (0x0000, 0x20) => "PBKDFParamRequest",
                (0x0000, 0x21) => "PBKDFParamResponse",
                (0x0000, 0x22) => "PASE_Pake1",
                (0x0000, 0x23) => "PASE_Pake2",
                (0x0000, 0x24) => "PASE_Pake3",
                (0x0000, 0x30) => "CASE_Sigma1",
                (0x0000, 0x31) => "CASE_Sigma2",
                (0x0000, 0x32) => "CASE_Sigma3",
                (0x0000, 0x33) => "CASE_Sigma2Resume",
                (0x0000, 0x40) => "StatusReport",
                (0x0000, _) => "SecureChannel_Op",
                (0x0001, 0x01) => "StatusResponse",
                (0x0001, 0x02) => "ReadRequest",
                (0x0001, 0x03) => "SubscribeRequest",
                (0x0001, 0x04) => "SubscribeResponse",
                (0x0001, 0x05) => "ReportData",
                (0x0001, 0x06) => "WriteRequest",
                (0x0001, 0x07) => "WriteResponse",
                (0x0001, 0x08) => "InvokeRequest",
                (0x0001, 0x09) => "InvokeResponse",
                (0x0001, 0x0A) => "TimedRequest",
                (0x0001, _) => "IM_Op",
                (0x0004, 0x01) => "EchoRequest",
                (0x0004, 0x02) => "EchoResponse",
                (0x0004, _) => "Echo_Op",
                _ => "Protocol_Op",
            }
        } else {
            "Vendor_Op"
        };
        *self
            .matter_opcodes
            .entry(format!("{op_name}(0x{opcode:02x})"))
            .or_default() += 1;

        let mut extra = String::new();
        if !payload.is_empty() && vendor_id == 0 {
            if proto_id == 0x0004 {
                let text = String::from_utf8_lossy(payload);
                let trimmed = text.trim_end_matches(['\0', '\n', '\r']);
                let sample = format!("{op_name}: \"{trimmed}\"");
                extra = format!(" {sample}");
                if self.matter_decoded_samples.len() < 64 {
                    self.matter_decoded_samples.push(sample);
                }
            } else if proto_id == 0x0000 && opcode == 0x40 && payload.len() >= 8 {
                let gen_code = le16(payload, 0).unwrap_or(0);
                let sr_proto = u32::from_le_bytes([payload[2], payload[3], payload[4], payload[5]]);
                let proto_code = le16(payload, 6).unwrap_or(0);
                let sample = format!(
                    "StatusReport general={gen_code} proto=0x{sr_proto:08x} code=0x{proto_code:04x}"
                );
                extra = format!(" {sample}");
                if self.matter_decoded_samples.len() < 64 {
                    self.matter_decoded_samples.push(sample);
                }
            } else if matches!(proto_id, 0x0000 | 0x0001) && opcode != 0x10 {
                if let Some(tlv) = decode_matter_tlv(payload) {
                    self.summary.matter_tlv_decoded += 1;
                    let summary_str = summarize_matter_tlv(proto_id, opcode, op_name, &tlv);
                    extra = format!(" {summary_str}");
                    if self.matter_decoded_samples.len() < 64 {
                        self.matter_decoded_samples.push(summary_str);
                    }
                } else {
                    self.matter_unsupported
                        .insert("matter_tlv_payload_not_decoded".into());
                }
            }
        }
        let enc_tag = if decrypted { " dec" } else { "" };
        (
            "Matter".into(),
            format!(
                "Matter{enc_tag} {op_name} sid=0x{sess_id:04x} exch=0x{exch_id:04x} proto=0x{proto_id:04x} ctr={msg_counter}{extra}"
            ),
        )
    }

    fn dissect_modbus_tcp(
        &mut self,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        if app.len() < 8 || app[2] != 0 || app[3] != 0 {
            return None;
        }
        let first_len = usize::from(be16(app, 4).unwrap_or(0));
        if first_len < 2 || 6 + first_len > app.len() {
            return None;
        }
        self.summary.modbus_packets += 1;
        let first_tid = be16(app, 0).unwrap_or(0);
        let first_uid = app[6];
        let first_fc = app[7] & 0x7F;
        let mut off = 0usize;
        while off + 8 <= app.len() && app[off + 2] == 0 && app[off + 3] == 0 {
            let mbap_len = usize::from(be16(app, off + 4).unwrap_or(0));
            if mbap_len < 2 || off + 6 + mbap_len > app.len() {
                break;
            }
            let uid = app[off + 6];
            let fc = app[off + 7] & 0x7F;
            self.modbus_fcs.insert(fc);
            self.push_finding(
                findings,
                "MODBUS_CLEARTEXT",
                "ModbusTCP",
                "medium",
                pkt_idx,
                "Modbus-TCP traffic lacks transport authentication/encryption (cleartext TCP 502)"
                    .into(),
            );
            if matches!(fc, 0x05 | 0x06 | 0x0F | 0x10 | 0x16 | 0x17) {
                self.push_finding(
                    findings,
                    "MODBUS_UNAUTHENTICATED_WRITE",
                    "ModbusTCP",
                    "high",
                    pkt_idx,
                    format!("Unauthenticated Modbus write function code 0x{fc:02x} to unit {uid}"),
                );
            }
            off += 6 + mbap_len;
        }
        Some((
            "ModbusTCP".into(),
            format!("Modbus-TCP tid=0x{first_tid:04x} unit={first_uid} fc=0x{first_fc:02x}"),
        ))
    }

    /// Parse a raw Modbus-RTU ADU frame (address, function code, data, CRC-16).
    pub fn dissect_modbus_rtu(&mut self, frame: &[u8]) -> Option<(u8, u8)> {
        if frame.len() < 4 {
            return None;
        }
        let calc = modbus_rtu_crc16(&frame[..frame.len() - 2]);
        let wire = le16(frame, frame.len() - 2)?;
        if calc != wire {
            return None;
        }
        self.summary.modbus_packets += 1;
        let fc = frame[1] & 0x7F;
        self.modbus_fcs.insert(fc);
        Some((frame[0], fc))
    }

    fn dissect_dnp3(
        &mut self,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        if app.len() < 10 || app[0] != 0x05 || app[1] != 0x64 {
            return None;
        }
        self.summary.dnp3_packets += 1;
        let link_len = usize::from(app[2]);
        let ctrl = app[3];
        let dst = le16(app, 4).unwrap_or(0);
        let src = le16(app, 6).unwrap_or(0);
        let hdr_crc_wire = le16(app, 8).unwrap_or(0);
        let hdr_crc_calc = dnp3_crc16(&app[0..8]);
        let hdr_ok = hdr_crc_wire == hdr_crc_calc;
        if hdr_ok {
            self.summary.dnp3_crc_verified += 1;
        } else {
            self.summary.dnp3_crc_failed += 1;
        }

        // Strip per-16-byte block CRCs after the 10-byte link header.
        let mut user_rem = link_len.saturating_sub(5);
        let mut off = 10usize;
        let mut reassembled = Vec::with_capacity(user_rem);
        while user_rem > 0 && off < app.len() {
            let take = user_rem.min(16);
            if off + take + 2 > app.len() {
                break;
            }
            let chunk = &app[off..off + take];
            let crc_wire = le16(app, off + take).unwrap_or(0);
            if dnp3_crc16(chunk) == crc_wire {
                self.summary.dnp3_crc_verified += 1;
            } else {
                self.summary.dnp3_crc_failed += 1;
            }
            reassembled.extend_from_slice(chunk);
            off += take + 2;
            user_rem -= take;
        }

        let mut fc_name_opt = None;
        let mut obj_note = String::new();
        // Transport header (1 byte) + Application control (1 byte) + Function code (1 byte)
        if reassembled.len() >= 3 {
            let al = &reassembled[1..];
            let afc = al[1];
            self.dnp3_fcs.insert(afc);
            let name = match afc {
                0x00 => "Confirm",
                0x01 => "Read",
                0x02 => "Write",
                0x03 => "Select",
                0x04 => "Operate",
                0x05 => "DirectOperate",
                0x06 => "DirectOperateNoAck",
                0x0D => "ColdRestart",
                0x0E => "WarmRestart",
                0x14 => "EnableUnsolicited",
                0x15 => "DisableUnsolicited",
                0x81 => "Response",
                0x82 => "UnsolicitedResponse",
                _ => "Other",
            };
            self.dnp3_fc_names.insert(format!("{name}(0x{afc:02x})"));
            fc_name_opt = Some(name);
            let objs = decode_dnp3_objects(&al[2..]);
            if !objs.is_empty() {
                obj_note = format!(" {}", objs.join(", "));
                for o in objs {
                    if self.dnp3_objects.len() < 64 {
                        self.dnp3_objects.push(format!("{name}: {o}"));
                    }
                }
            }
        }
        self.push_finding(
            findings,
            "DNP3_NO_SECURE_AUTH",
            "DNP3",
            "medium",
            pkt_idx,
            format!("DNP3 frame src={src} dst={dst} without TLS/Secure Authentication"),
        );
        let detail = if let Some(name) = fc_name_opt {
            format!("DNP3 {name} ctrl=0x{ctrl:02x} {src}->{dst}{obj_note}")
        } else {
            format!("DNP3 ctrl=0x{ctrl:02x} {src}->{dst}")
        };
        Some(("DNP3".into(), detail))
    }

    fn bacnet_confirmed_service_name(code: u8) -> String {
        match code {
            0 => "acknowledgeAlarm",
            1 => "confirmedCOVNotification",
            2 => "confirmedEventNotification",
            3 => "getAlarmSummary",
            4 => "getEnrollmentSummary",
            5 => "subscribeCOV",
            6 => "atomicReadFile",
            7 => "atomicWriteFile",
            8 => "addListElement",
            9 => "removeListElement",
            10 => "createObject",
            11 => "deleteObject",
            12 => "readProperty",
            13 => "readPropertyConditional",
            14 => "readPropertyMultiple",
            15 => "writeProperty",
            16 => "writePropertyMultiple",
            17 => "deviceCommunicationControl",
            18 => "confirmedPrivateTransfer",
            19 => "confirmedTextMessage",
            20 => "reinitializeDevice",
            21 => "vtOpen",
            22 => "vtClose",
            23 => "vtData",
            24 => "authenticate",
            25 => "requestKey",
            26 => "readRange",
            27 => "lifeSafetyOperation",
            28 => "subscribeCOVProperty",
            29 => "getEventInformation",
            30 => "subscribeCOVPropertyMultiple",
            31 => "confirmedCOVNotificationMultiple",
            other => return format!("service_{other}"),
        }
        .into()
    }

    fn bacnet_unconfirmed_service_name(code: u8) -> String {
        match code {
            0 => "i-Am",
            1 => "i-Have",
            2 => "unconfirmedCOVNotification",
            3 => "unconfirmedEventNotification",
            4 => "unconfirmedPrivateTransfer",
            5 => "unconfirmedTextMessage",
            6 => "timeSynchronization",
            7 => "who-Has",
            8 => "who-Is",
            9 => "utcTimeSynchronization",
            10 => "writeGroup",
            11 => "unconfirmedCOVNotificationMultiple",
            12 => "unconfirmedAuditNotification",
            13 => "who-Am-I",
            14 => "you-Are",
            other => return format!("unconfirmed_{other}"),
        }
        .into()
    }

    fn dissect_bacnet_npdu_body(&mut self, npdu: &[u8]) -> String {
        if npdu.len() < 2 || npdu[0] != 0x01 {
            return format!("short/unknown NPDU len={}", npdu.len());
        }
        let ctrl = npdu[1];
        let mut off = 2usize;
        if (ctrl & 0x20) != 0 {
            if off + 3 > npdu.len() {
                return "truncated NPDU DNET".into();
            }
            let dlen = usize::from(npdu[off + 2]);
            off = off.saturating_add(3 + dlen);
        }
        if (ctrl & 0x08) != 0 {
            if off + 3 > npdu.len() {
                return "truncated NPDU SNET".into();
            }
            let slen = usize::from(npdu[off + 2]);
            off = off.saturating_add(3 + slen);
        }
        if (ctrl & 0x20) != 0 {
            if off >= npdu.len() {
                return "truncated NPDU hop_count".into();
            }
            off += 1;
        }
        if (ctrl & 0x80) != 0 {
            *self
                .bacnet_apdu_types
                .entry("NPDU-Network-Message".into())
                .or_default() += 1;
            let msg_type = npdu.get(off).copied().unwrap_or(0);
            return format!("NPDU network-msg=0x{msg_type:02x}");
        }
        let Some(apdu) = npdu.get(off..) else {
            return "NPDU empty APDU".into();
        };
        let Some(&b0) = apdu.first() else {
            return "NPDU empty APDU".into();
        };
        let pdu_type = (b0 >> 4) & 0x0F;
        let type_name = match pdu_type {
            0 => "Confirmed-REQ",
            1 => "Unconfirmed-REQ",
            2 => "Simple-ACK",
            3 => "Complex-ACK",
            4 => "Segment-ACK",
            5 => "Error",
            6 => "Reject",
            7 => "Abort",
            _ => "APDU-Other",
        };
        *self.bacnet_apdu_types.entry(type_name.into()).or_default() += 1;

        let mut svc_detail = String::new();
        let mut hdr_end = 1usize;
        let mut svc_code: Option<u8> = None;
        match pdu_type {
            0 => {
                let svc_off = if (b0 & 0x08) != 0 { 5 } else { 3 };
                hdr_end = svc_off + 1;
                if let Some(&sc) = apdu.get(svc_off) {
                    svc_code = Some(sc);
                    let name = Self::bacnet_confirmed_service_name(sc);
                    *self.bacnet_confirmed_svcs.entry(name.clone()).or_default() += 1;
                    svc_detail = format!(" {name}");
                }
            }
            1 => {
                hdr_end = 2;
                if let Some(&sc) = apdu.get(1) {
                    svc_code = Some(sc);
                    let name = Self::bacnet_unconfirmed_service_name(sc);
                    *self
                        .bacnet_unconfirmed_svcs
                        .entry(name.clone())
                        .or_default() += 1;
                    svc_detail = format!(" {name}");
                }
            }
            2 | 5 => {
                hdr_end = 3;
                if let Some(&sc) = apdu.get(2) {
                    svc_code = Some(sc);
                    let name = Self::bacnet_confirmed_service_name(sc);
                    *self.bacnet_confirmed_svcs.entry(name.clone()).or_default() += 1;
                    svc_detail = format!(" {name}");
                }
            }
            3 => {
                let svc_off = if (b0 & 0x08) != 0 { 4 } else { 2 };
                hdr_end = svc_off + 1;
                if let Some(&sc) = apdu.get(svc_off) {
                    svc_code = Some(sc);
                    let name = Self::bacnet_confirmed_service_name(sc);
                    *self.bacnet_confirmed_svcs.entry(name.clone()).or_default() += 1;
                    svc_detail = format!(" {name}");
                }
            }
            6 | 7 => {
                hdr_end = 2;
            }
            _ => {}
        }
        if apdu.len() > hdr_end {
            let body = &apdu[hdr_end..];
            if let Some(decoded) = decode_bacnet_apdu_body(
                pdu_type,
                svc_code,
                body,
                &mut self.bacnet_objects,
                &mut self.bacnet_properties,
            ) {
                if !decoded.is_empty() {
                    svc_detail.push_str(&format!(" {decoded}"));
                    if self.bacnet_decoded_values.len() < 64 {
                        self.bacnet_decoded_values.push(decoded);
                    }
                }
            } else {
                self.bacnet_unsupported
                    .insert("bacnet_apdu_malformed_or_truncated".into());
            }
        }
        format!("{type_name}{svc_detail}")
    }

    fn dissect_bacnet_npdu(
        &mut self,
        npdu: &[u8],
        transport: &str,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.bacnet_packets += 1;
        self.bacnet_svcs.insert(transport.into());
        let apdu_desc = self.dissect_bacnet_npdu_body(npdu);
        self.push_finding(
            findings,
            "BACNET_UNAUTHENTICATED_CONTROL",
            "BACnet",
            "low",
            pkt_idx,
            format!("Unencrypted BACnet ({transport}) traffic"),
        );
        ("BACnet".into(), format!("BACnet/{transport} {apdu_desc}"))
    }

    fn dissect_bacnet(
        &mut self,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.bacnet_packets += 1;
        if app.len() < 4 {
            return ("BACnet".into(), "short BVLC".into());
        }
        let bvlc_func = app[1];
        let svc_name = match bvlc_func {
            0x00 => "BVLC-Result",
            0x01 => "Write-BDT",
            0x02 => "Read-BDT",
            0x03 => "Read-BDT-Ack",
            0x04 => "Forwarded-NPDU",
            0x05 => "Register-Foreign-Device",
            0x06 => "Read-FDT",
            0x07 => "Read-FDT-Ack",
            0x08 => "Delete-FDT-Entry",
            0x09 => "Distribute-Broadcast-To-Network",
            0x0A => "Original-Unicast-NPDU",
            0x0B => "Original-Broadcast-NPDU",
            0x0C => "Secure-BVLL",
            _ => "BVLC-Unknown",
        };
        self.bacnet_svcs.insert(svc_name.into());
        *self
            .bacnet_bvlc_funcs
            .entry(format!("{svc_name}(0x{bvlc_func:02x})"))
            .or_default() += 1;
        let npdu_off = match bvlc_func {
            0x04 => Some(10usize),
            0x09..=0x0B => Some(4usize),
            _ => None,
        };
        let apdu_desc = if let Some(off) = npdu_off
            && let Some(npdu) = app.get(off..)
        {
            format!(" {}", self.dissect_bacnet_npdu_body(npdu))
        } else {
            String::new()
        };
        self.push_finding(
            findings,
            "BACNET_UNAUTHENTICATED_CONTROL",
            "BACnet",
            "low",
            pkt_idx,
            format!("Unencrypted BACnet/IP ({svc_name}) traffic on UDP 47808"),
        );
        (
            "BACnet".into(),
            format!("BACnet/IP {svc_name} (0x{bvlc_func:02x}){apdu_desc}"),
        )
    }

    /// Decode Setup-Communication PDU negotiation and Read/Write variable
    /// item syntax (transport size, element count, DB/area byte offsets).
    fn decode_s7_param_details(
        &mut self,
        _rosctr: u8,
        fc: u8,
        s7: &[u8],
        hdr_len: usize,
        _param_len: usize,
    ) {
        let Some(param) = s7.get(hdr_len..) else {
            return;
        };
        if param.is_empty() {
            return;
        }
        if fc == 0xF0 && param.len() >= 8 {
            // Setup Communication: [F0][rsv][unknown 2][pdu ref 2][pdu len 2]...
            let pdu_size = u16::from_be_bytes([param[6], param[7]]);
            if (0x01..0x4000).contains(&pdu_size) {
                self.s7_pdu_sizes.insert(pdu_size);
            }
            return;
        }
        if !matches!(fc, 0x04 | 0x05) {
            return;
        }
        // Read/Write variable: [fc][item count][items...]; each item
        // [12][0A][02][TS][NE 2][area][offset 3][bit] (Write adds data after).
        const TS_NAMES: &[(u8, &str)] = &[
            (0x01, "BIT"),
            (0x02, "BOOL"),
            (0x03, "BYTE"),
            (0x04, "CHAR"),
            (0x05, "WORD"),
            (0x06, "INT"),
            (0x07, "DWORD"),
            (0x08, "DINT"),
            (0x09, "REAL"),
            (0x0F, "OCTETSTRING"),
            (0x10, "DATE"),
            (0x1D, "STRING"),
        ];
        let mut i = 1usize;
        while i + 10 <= param.len() && self.s7_var_items.len() < 16 {
            if param[i] != 0x12 || param[i + 1] < 6 {
                break;
            }
            let item_len = usize::from(param[i + 1]);
            let ts = param[i + 3];
            let ne = u16::from_be_bytes([param[i + 4], param[i + 5]]);
            let ts_name = TS_NAMES
                .iter()
                .find(|(c, _)| *c == ts)
                .map(|(_, n)| n.to_string())
                .unwrap_or_else(|| format!("TS=0x{ts:02x}"));
            let mut detail = format!("{ts_name} ne={ne}");
            if item_len >= 10 {
                let area = param[i + 6];
                let byte_off = ((usize::from(area & 0x3F) << 16)
                    | (usize::from(param[i + 7]) << 8))
                    | usize::from(param[i + 8]);
                let bit = param[i + 9] & 0x1F;
                detail.push_str(&format!(" area=0x{area:02x} byte={byte_off} bit={bit}"));
            }
            self.s7_var_items.insert(detail);
            i += 2 + item_len;
        }
    }

    fn dissect_s7comm_pdu(
        &mut self,
        s7: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        if s7.len() < 10 || s7[0] != 0x32 {
            return None;
        }
        self.summary.s7comm_packets += 1;
        let rosctr = s7[1];
        let pdu_ref = be16(s7, 4).unwrap_or(0);
        let param_len = usize::from(be16(s7, 6).unwrap_or(0));
        let data_len = usize::from(be16(s7, 8).unwrap_or(0));
        let hdr_len = if matches!(rosctr, 2 | 3) { 12 } else { 10 };
        let fc = if param_len > 0 {
            s7.get(hdr_len).copied().unwrap_or(0)
        } else {
            0
        };
        self.s7_rosctrs.insert(rosctr);
        if param_len > 0 {
            self.s7_param_funcs.insert(fc);
            self.decode_s7_param_details(rosctr, fc, s7, hdr_len, param_len);
        }
        let mut extra = String::new();
        if rosctr == 7 {
            let param = s7
                .get(hdr_len..hdr_len.saturating_add(param_len))
                .unwrap_or_default();
            let data_start = hdr_len.saturating_add(param_len);
            let data = s7
                .get(data_start..data_start.saturating_add(data_len))
                .unwrap_or_default();
            if param.len() >= 8 && param[2] == 0x12 {
                let tg = param[5];
                let ud_type = (tg >> 4) & 0x0F;
                let func_group = tg & 0x0F;
                let subfunc = param[6];
                let type_s = match ud_type {
                    4 => "Request",
                    8 => "Response",
                    0 => "Push",
                    _ => "Other",
                };
                let grp_s = match func_group {
                    1 => "Programmer",
                    2 => "Cyclic",
                    3 => "Block",
                    4 => "CPU",
                    5 => "Security",
                    7 => "Time",
                    _ => "Group",
                };
                let sub_s = match (func_group, subfunc) {
                    (4, 1) => "ReadSZL",
                    (4, 2) => "MsgSvc",
                    _ => "Sub",
                };
                let op_label = format!("{type_s}/{grp_s}/{sub_s}({subfunc})");
                if self.s7_userdata_ops.len() < 32 {
                    self.s7_userdata_ops.insert(op_label.clone());
                }
                extra.push_str(&format!(" {op_label}"));
                let is_szl_cont_tail = param.len() >= 10 && param[8] != 0 && param[9] == 0;
                if func_group == 4
                    && subfunc == 1
                    && !is_szl_cont_tail
                    && data.len() >= 8
                    && data[0] == 0xFF
                    && data[1] == 0x09
                {
                    let szl_id = be16(data, 4).unwrap_or(0);
                    let szl_idx = be16(data, 6).unwrap_or(0);
                    let szl_s = format!("0x{szl_id:04x}:0x{szl_idx:04x}");
                    if self.s7_szl_ids.len() < 128 {
                        self.s7_szl_ids.insert(szl_s.clone());
                    }
                    extra.push_str(&format!(" szl={szl_s}"));
                }
            }
        }
        let fc_name = match (rosctr, fc) {
            (1 | 3, 0x04) => "ReadVar",
            (1 | 3, 0x05) => "WriteVar",
            (1 | 3, 0x1A) => "RequestDownload",
            (1 | 3, 0x28) => "PI_Service",
            (1 | 3, 0x29) => "PLCStop",
            (1 | 3, 0xF0) => "SetupCommunication",
            (7, _) => "Userdata",
            _ => "S7_Op",
        };
        self.s7_funcs.insert(fc_name.into());
        self.push_finding(
            findings,
            "S7COMM_CLEARTEXT_CONTROL",
            "S7comm",
            if matches!(fc_name, "WriteVar" | "RequestDownload" | "PLCStop") {
                "high"
            } else {
                "medium"
            },
            pkt_idx,
            format!("Cleartext S7comm {fc_name} (rosctr={rosctr}, fc=0x{fc:02x}) on TCP 102"),
        );
        Some((
            "S7comm".into(),
            format!("S7comm {fc_name} ref=0x{pdu_ref:04x}{extra}"),
        ))
    }

    fn dissect_s7comm(
        &mut self,
        flow: &FlowKey,
        app: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        let mut off = 0usize;
        let mut last_res: Option<(String, String)> = None;
        while off + 6 <= app.len() && app[off] == 0x03 && app[off + 1] == 0x00 {
            let tpkt_len = usize::from(be16(app, off + 2)?);
            if tpkt_len < 6 {
                break;
            }
            let frame_end = off.saturating_add(tpkt_len).min(app.len());
            let frame = &app[off..frame_end];
            let li = frame[4];
            let cotp_type = frame[5];
            let cotp_name = match cotp_type & 0xF0 {
                0xE0 => "CR (connect)",
                0xD0 => "CC (connect confirm)",
                0x80 => "DR (disconnect)",
                0xC0 => "DC (disconnect confirm)",
                0xF0 => "DT (data)",
                _ => "COTP",
            };
            self.summary.s7comm_tpkt_packets += 1;
            self.s7_cotp_types.insert(format!("{cotp_name} li={li}"));

            let s7_off = 5usize.saturating_add(usize::from(li));
            let cotp_payload = frame.get(s7_off..).unwrap_or_default();

            if (cotp_type & 0xF0) == 0xF0 && frame.len() >= 7 {
                let eot = (frame[6] & 0x80) != 0;
                if !eot {
                    self.summary.s7comm_cotp_fragments += 1;
                    if self.s7_cotp_streams.len() < 64 || self.s7_cotp_streams.contains_key(flow) {
                        let buf = self.s7_cotp_streams.entry(flow.clone()).or_default();
                        if buf.len().saturating_add(cotp_payload.len()) <= 65536 {
                            buf.extend_from_slice(cotp_payload);
                        } else {
                            buf.clear();
                        }
                    }
                    if last_res.is_none() {
                        last_res = Some((
                            "COTP".into(),
                            format!("TPKT/COTP DT fragment (EOT=0) li={li}"),
                        ));
                    }
                } else if let Some(mut buf) = self.s7_cotp_streams.remove(flow) {
                    self.summary.s7comm_cotp_reassembled += 1;
                    if buf.len().saturating_add(cotp_payload.len()) <= 65536 {
                        buf.extend_from_slice(cotp_payload);
                    }
                    if let Some(res) = self.dissect_s7comm_pdu(&buf, pkt_idx, findings) {
                        last_res = Some(res);
                    } else if last_res.is_none() {
                        last_res = Some((
                            "COTP".into(),
                            format!("TPKT/COTP reassembled len={}", buf.len()),
                        ));
                    }
                } else if let Some(res) = self.dissect_s7comm_pdu(cotp_payload, pkt_idx, findings) {
                    last_res = Some(res);
                } else if last_res.is_none() {
                    last_res = Some(("COTP".into(), format!("TPKT/COTP {cotp_name} li={li}")));
                }
            } else if let Some(res) = self.dissect_s7comm_pdu(cotp_payload, pkt_idx, findings) {
                last_res = Some(res);
            } else if last_res.is_none() {
                last_res = Some(("COTP".into(), format!("TPKT/COTP {cotp_name} li={li}")));
            }

            if frame_end <= off {
                break;
            }
            off = frame_end;
        }
        last_res
    }

    pub fn finalize(mut self) -> IoTIndustrialSummary {
        self.summary.mqtt_topics = self.mqtt_topics.into_iter().collect();
        self.summary.mqtt_msg_types = self.mqtt_msg_types;
        self.summary.coap_codes = self.coap_codes.into_iter().collect();
        self.summary.coap_paths = self.coap_paths.into_iter().collect();
        self.summary.coap_cbor_samples = self.coap_cbor_samples;
        self.summary.dtls_decrypted_samples = self.dtls_decrypted_samples;
        self.summary.modbus_function_codes = self.modbus_fcs.into_iter().collect();
        self.summary.dnp3_function_codes = self.dnp3_fcs.into_iter().collect();
        self.summary.dnp3_function_names = self.dnp3_fc_names.into_iter().collect();
        self.summary.dnp3_objects = self.dnp3_objects;
        self.summary.bacnet_services = self.bacnet_svcs.into_iter().collect();
        self.summary.bacnet_bvlc_functions = self.bacnet_bvlc_funcs;
        self.summary.bacnet_apdu_types = self.bacnet_apdu_types;
        self.summary.bacnet_confirmed_services = self.bacnet_confirmed_svcs;
        self.summary.bacnet_unconfirmed_services = self.bacnet_unconfirmed_svcs;
        self.summary.bacnet_objects = self.bacnet_objects.into_iter().collect();
        self.summary.bacnet_properties = self.bacnet_properties.into_iter().collect();
        self.summary.bacnet_decoded_values = self.bacnet_decoded_values;
        self.summary.bacnet_unsupported_sublayers = self.bacnet_unsupported.into_iter().collect();
        self.summary.matter_sessions = self.matter_sessions.into_iter().collect();
        self.summary.matter_opcodes = self.matter_opcodes;
        self.summary.matter_decoded_samples = self.matter_decoded_samples;
        self.summary.matter_unsupported_sublayers = self.matter_unsupported.into_iter().collect();
        self.summary.s7comm_functions = self.s7_funcs.into_iter().collect();
        self.summary.s7comm_rosctrs = self.s7_rosctrs.into_iter().collect();
        self.summary.s7comm_param_funcs = self.s7_param_funcs.into_iter().collect();
        self.summary.coap_code_labels = self.coap_labels.into_iter().collect();
        self.summary.coap_token_samples = self.coap_tokens.into_iter().take(8).collect();
        self.summary.s7comm_cotp_types = self.s7_cotp_types.into_iter().collect();
        self.summary.s7comm_userdata_ops = self.s7_userdata_ops.into_iter().collect();
        self.summary.s7comm_szl_ids = self.s7_szl_ids.into_iter().collect();
        self.summary.s7comm_pdu_sizes = self.s7_pdu_sizes.into_iter().collect();
        self.summary.s7comm_var_items = self.s7_var_items.into_iter().collect();
        self.summary
    }
}

fn read_mqtt_varint(b: &[u8]) -> Option<(usize, usize)> {
    let mut val = 0usize;
    let mut mult = 1usize;
    for (idx, &byte) in b.iter().take(4).enumerate() {
        val = val.saturating_add(usize::from(byte & 0x7F) * mult);
        mult *= 128;
        if (byte & 0x80) == 0 {
            return Some((val, idx + 1));
        }
    }
    None
}

fn find_mqtt5_topic_alias(props: &[u8]) -> Option<u16> {
    let mut i = 0usize;
    while i < props.len() {
        let id = props[i];
        i += 1;
        match id {
            0x01 | 0x17 | 0x19 | 0x24 | 0x25 | 0x28 | 0x29 | 0x2A => {
                i = i.saturating_add(1);
            }
            0x23 => {
                return be16(props, i);
            }
            0x13 | 0x21 | 0x22 => {
                i = i.saturating_add(2);
            }
            0x02 | 0x11 => {
                i = i.saturating_add(4);
            }
            0x0B => {
                let (_, used) = read_mqtt_varint(&props[i..])?;
                i = i.saturating_add(used);
            }
            0x03 | 0x08 | 0x09 | 0x12 | 0x15 | 0x16 | 0x1A | 0x1C | 0x1F => {
                let slen = usize::from(be16(props, i)?);
                i = i.saturating_add(2 + slen);
            }
            0x26 => {
                let klen = usize::from(be16(props, i)?);
                i = i.saturating_add(2 + klen);
                let vlen = usize::from(be16(props, i)?);
                i = i.saturating_add(2 + vlen);
            }
            _ => break,
        }
    }
    None
}

fn derive_dtls12_keys(
    cipher_suite: u16,
    master_secret: &[u8],
    client_random: &[u8; 32],
    server_random: &[u8; 32],
) -> Option<DtlsKeys> {
    let (mode, hash, klen) = match cipher_suite {
        // TLS_PSK_WITH_AES_128_CCM_8 / TLS_ECDHE_*_WITH_AES_128_CCM_8
        0xC0A8 | 0xC0AA | 0xC0AC | 0xC0AE | 0xC0A0 => {
            (DtlsCipherMode::Ccm8, TlsHashAlg::Sha256, 16)
        }
        // AES-128-CCM-16
        0xC09C | 0xC09E | 0xC0A4 | 0xC0A6 => (DtlsCipherMode::Ccm16, TlsHashAlg::Sha256, 16),
        // AES-128-GCM-SHA256
        0x009C | 0x009E | 0xC02B | 0xC02F => (DtlsCipherMode::Gcm128, TlsHashAlg::Sha256, 16),
        // AES-256-GCM-SHA384
        0x009D | 0x009F | 0xC02C | 0xC030 => (DtlsCipherMode::Gcm256, TlsHashAlg::Sha384, 32),
        _ => return None,
    };
    let ivlen = 4usize;
    let kb_len = 2 * klen + 2 * ivlen;
    let mut seed = [0u8; 64];
    seed[..32].copy_from_slice(server_random);
    seed[32..64].copy_from_slice(client_random);
    let kb = tls12_prf(hash, master_secret, b"key expansion", &seed, kb_len);
    if kb.len() < kb_len {
        return None;
    }
    let client_key = kb[0..klen].to_vec();
    let server_key = kb[klen..2 * klen].to_vec();
    let mut client_iv = [0u8; 4];
    let mut server_iv = [0u8; 4];
    client_iv.copy_from_slice(&kb[2 * klen..2 * klen + 4]);
    server_iv.copy_from_slice(&kb[2 * klen + 4..2 * klen + 8]);
    Some(DtlsKeys {
        mode,
        client_key,
        server_key,
        client_iv,
        server_iv,
    })
}

fn looks_like_mqtt(app: &[u8]) -> bool {
    if app.len() >= 10 && (app[0] >> 4) == 1 {
        return app.windows(4).any(|w| w == b"MQTT" || w == b"MQIs");
    }
    false
}

// ============================================================================
// Pure-Rust Matter TLV Decoder (Core Specification Appendix A)
// ============================================================================

#[derive(Clone, Debug, PartialEq)]
pub enum MatterTlvTag {
    Anonymous,
    Context(u8),
    CommonProfile(u32),
    ImplicitProfile(u32),
    FullyQualified { vendor: u16, profile: u16, tag: u32 },
}

#[derive(Clone, Debug, PartialEq)]
pub enum MatterTlvValue {
    Signed(i64),
    Unsigned(u64),
    Bool(bool),
    Float32(f32),
    Float64(f64),
    Utf8(String),
    Bytes(Vec<u8>),
    Null,
    Struct(Vec<MatterTlvElement>),
    Array(Vec<MatterTlvElement>),
    List(Vec<MatterTlvElement>),
}

#[derive(Clone, Debug, PartialEq)]
pub struct MatterTlvElement {
    pub tag: MatterTlvTag,
    pub value: MatterTlvValue,
}

impl MatterTlvElement {
    fn ctx_tag(&self) -> Option<u8> {
        match self.tag {
            MatterTlvTag::Context(t) => Some(t),
            _ => None,
        }
    }
}

fn read_le_uint(buf: &[u8], pos: &mut usize, width: usize) -> Option<u64> {
    let slice = buf.get(*pos..pos.checked_add(width)?)?;
    *pos += width;
    let mut val = 0u64;
    for (i, &b) in slice.iter().enumerate() {
        val |= u64::from(b) << (i * 8);
    }
    Some(val)
}

fn read_matter_tlv_elem(
    buf: &[u8],
    pos: &mut usize,
    depth: usize,
    items: &mut usize,
) -> Option<(bool, Option<MatterTlvElement>)> {
    if depth > 16 || *items >= 512 {
        return None;
    }
    let &ctrl = buf.get(*pos)?;
    *pos += 1;
    let tag_ctrl = ctrl >> 5;
    let elem_type = ctrl & 0x1F;
    if elem_type == 0x18 {
        return Some((true, None));
    }
    let tag = match tag_ctrl {
        0 => MatterTlvTag::Anonymous,
        1 => {
            let t = *buf.get(*pos)?;
            *pos += 1;
            MatterTlvTag::Context(t)
        }
        2 => MatterTlvTag::CommonProfile(read_le_uint(buf, pos, 2)? as u32),
        3 => MatterTlvTag::CommonProfile(read_le_uint(buf, pos, 4)? as u32),
        4 => MatterTlvTag::ImplicitProfile(read_le_uint(buf, pos, 2)? as u32),
        5 => MatterTlvTag::ImplicitProfile(read_le_uint(buf, pos, 4)? as u32),
        6 => {
            let vendor = read_le_uint(buf, pos, 2)? as u16;
            let profile = read_le_uint(buf, pos, 2)? as u16;
            let t = read_le_uint(buf, pos, 2)? as u32;
            MatterTlvTag::FullyQualified {
                vendor,
                profile,
                tag: t,
            }
        }
        7 => {
            let vendor = read_le_uint(buf, pos, 2)? as u16;
            let profile = read_le_uint(buf, pos, 2)? as u16;
            let t = read_le_uint(buf, pos, 4)? as u32;
            MatterTlvTag::FullyQualified {
                vendor,
                profile,
                tag: t,
            }
        }
        _ => return None,
    };
    *items += 1;
    let value = match elem_type {
        0x00 => MatterTlvValue::Signed(read_le_uint(buf, pos, 1)? as i8 as i64),
        0x01 => MatterTlvValue::Signed(read_le_uint(buf, pos, 2)? as i16 as i64),
        0x02 => MatterTlvValue::Signed(read_le_uint(buf, pos, 4)? as i32 as i64),
        0x03 => MatterTlvValue::Signed(read_le_uint(buf, pos, 8)? as i64),
        0x04 => MatterTlvValue::Unsigned(read_le_uint(buf, pos, 1)?),
        0x05 => MatterTlvValue::Unsigned(read_le_uint(buf, pos, 2)?),
        0x06 => MatterTlvValue::Unsigned(read_le_uint(buf, pos, 4)?),
        0x07 => MatterTlvValue::Unsigned(read_le_uint(buf, pos, 8)?),
        0x08 => MatterTlvValue::Bool(false),
        0x09 => MatterTlvValue::Bool(true),
        0x0A => {
            let bits = read_le_uint(buf, pos, 4)? as u32;
            MatterTlvValue::Float32(f32::from_bits(bits))
        }
        0x0B => {
            let bits = read_le_uint(buf, pos, 8)?;
            MatterTlvValue::Float64(f64::from_bits(bits))
        }
        0x0C..=0x0F => {
            let lw = 1usize << usize::from(elem_type - 0x0C);
            let slen = usize::try_from(read_le_uint(buf, pos, lw)?).ok()?;
            let slice = buf.get(*pos..pos.checked_add(slen)?)?;
            *pos += slen;
            MatterTlvValue::Utf8(String::from_utf8_lossy(slice).into_owned())
        }
        0x10..=0x13 => {
            let lw = 1usize << usize::from(elem_type - 0x10);
            let blen = usize::try_from(read_le_uint(buf, pos, lw)?).ok()?;
            let slice = buf.get(*pos..pos.checked_add(blen)?)?;
            *pos += blen;
            MatterTlvValue::Bytes(slice.to_vec())
        }
        0x14 => MatterTlvValue::Null,
        0x15..=0x17 => {
            let mut children = Vec::new();
            loop {
                let (is_end, child) = read_matter_tlv_elem(buf, pos, depth + 1, items)?;
                if is_end {
                    break;
                }
                if let Some(el) = child {
                    children.push(el);
                }
            }
            match elem_type {
                0x15 => MatterTlvValue::Struct(children),
                0x16 => MatterTlvValue::Array(children),
                _ => MatterTlvValue::List(children),
            }
        }
        _ => return None,
    };
    Some((false, Some(MatterTlvElement { tag, value })))
}

pub fn decode_matter_tlv(buf: &[u8]) -> Option<MatterTlvElement> {
    let mut pos = 0usize;
    let mut items = 0usize;
    let (is_end, elem) = read_matter_tlv_elem(buf, &mut pos, 0, &mut items)?;
    if is_end {
        return None;
    }
    elem
}

fn matter_cluster_name(id: u32) -> &'static str {
    match id {
        0x0003 => "Identify",
        0x0004 => "Groups",
        0x0006 => "OnOff",
        0x0008 => "LevelControl",
        0x001D => "Descriptor",
        0x001F => "AccessControl",
        0x0028 => "BasicInformation",
        0x002A => "OtaSoftwareUpdateRequestor",
        0x0030 => "GeneralCommissioning",
        0x0031 => "NetworkCommissioning",
        0x0032 => "DiagnosticLogs",
        0x0033 => "GeneralDiagnostics",
        0x003C => "AdministratorCommissioning",
        0x003E => "OperationalCredentials",
        0x003F => "GroupKeyManagement",
        _ => "Cluster",
    }
}

fn matter_command_name(cluster: u32, cmd: u32) -> Option<&'static str> {
    match (cluster, cmd) {
        (0x0006, 0x00) => Some("Off"),
        (0x0006, 0x01) => Some("On"),
        (0x0006, 0x02) => Some("Toggle"),
        (0x0030, 0x00) => Some("ArmFailSafe"),
        (0x0030, 0x01) => Some("ArmFailSafeResponse"),
        (0x0030, 0x02) => Some("SetRegulatoryConfig"),
        (0x0030, 0x03) => Some("SetRegulatoryConfigResponse"),
        (0x0030, 0x04) => Some("CommissioningComplete"),
        (0x0030, 0x05) => Some("CommissioningCompleteResponse"),
        (0x0031, 0x00) => Some("ScanNetworks"),
        (0x0031, 0x02) => Some("AddOrUpdateWiFiNetwork"),
        (0x0031, 0x03) => Some("AddOrUpdateThreadNetwork"),
        (0x0031, 0x06) => Some("ConnectNetwork"),
        (0x003E, 0x00) => Some("AttestationRequest"),
        (0x003E, 0x01) => Some("AttestationResponse"),
        (0x003E, 0x02) => Some("CertificateChainRequest"),
        (0x003E, 0x03) => Some("CertificateChainResponse"),
        (0x003E, 0x04) => Some("CSRRequest"),
        (0x003E, 0x05) => Some("CSRResponse"),
        (0x003E, 0x06) => Some("AddNOC"),
        (0x003E, 0x08) => Some("NOCResponse"),
        (0x003E, 0x0B) => Some("AddTrustedRootCertificate"),
        _ => None,
    }
}

fn find_ctx(elems: &[MatterTlvElement], tag: u8) -> Option<&MatterTlvValue> {
    elems
        .iter()
        .find(|e| e.ctx_tag() == Some(tag))
        .map(|e| &e.value)
}

fn hex_preview(bytes: &[u8], max_bytes: usize) -> String {
    let take = bytes.len().min(max_bytes);
    let mut s: String = bytes[..take].iter().map(|b| format!("{b:02x}")).collect();
    if bytes.len() > take {
        s.push_str("..");
    }
    s
}

fn summarize_matter_tlv(
    proto_id: u16,
    opcode: u8,
    op_name: &str,
    root: &MatterTlvElement,
) -> String {
    if let MatterTlvValue::Struct(fields) = &root.value {
        if proto_id == 0x0000 {
            if matches!(opcode, 0x20 | 0x21) {
                let mut parts = Vec::new();
                if let Some(MatterTlvValue::Bytes(r)) = find_ctx(fields, 1) {
                    parts.push(format!("init_rand={}B", r.len()));
                }
                if let Some(MatterTlvValue::Bytes(r)) = find_ctx(fields, 2)
                    && opcode == 0x21
                {
                    parts.push(format!("resp_rand={}B", r.len()));
                }
                if let Some(MatterTlvValue::Unsigned(sid)) =
                    find_ctx(fields, if opcode == 0x20 { 2 } else { 3 })
                {
                    parts.push(format!("sid={sid}"));
                }
                if let Some(MatterTlvValue::Struct(params)) = find_ctx(fields, 4) {
                    if let Some(MatterTlvValue::Unsigned(iters)) = find_ctx(params, 1) {
                        parts.push(format!("pbkdf_iters={iters}"));
                    }
                    if let Some(MatterTlvValue::Bytes(salt)) = find_ctx(params, 2) {
                        let preview = String::from_utf8(salt.clone())
                            .ok()
                            .filter(|s| s.bytes().all(|b| b.is_ascii_graphic() || b == b' '))
                            .map(|s| format!("\"{s}\""))
                            .unwrap_or_else(|| hex_preview(salt, 8));
                        parts.push(format!("salt={}B({preview})", salt.len()));
                    }
                }
                if !parts.is_empty() {
                    return format!("{op_name} {}", parts.join(" "));
                }
            } else if matches!(opcode, 0x30..=0x32) {
                let mut parts = Vec::new();
                if let Some(MatterTlvValue::Bytes(r)) = find_ctx(fields, 1) {
                    parts.push(format!(
                        "{}={}B",
                        if opcode == 0x32 { "enc_tbe" } else { "rand" },
                        r.len()
                    ));
                }
                if let Some(MatterTlvValue::Unsigned(sid)) = find_ctx(fields, 2) {
                    parts.push(format!("sid={sid}"));
                }
                if let Some(MatterTlvValue::Bytes(eph)) = find_ctx(fields, 3) {
                    parts.push(format!(
                        "{}={}B",
                        if opcode == 0x30 { "dest_id" } else { "eph_pub" },
                        eph.len()
                    ));
                }
                if let Some(MatterTlvValue::Bytes(b)) = find_ctx(fields, 4) {
                    parts.push(format!(
                        "{}={}B",
                        if opcode == 0x30 { "eph_pub" } else { "enc_tbe" },
                        b.len()
                    ));
                }
                if !parts.is_empty() {
                    return format!("{op_name} {}", parts.join(" "));
                }
            }
        } else if proto_id == 0x0001 {
            // InvokeRequest (0x08) / InvokeResponse (0x09)
            if opcode == 0x08
                && let Some(MatterTlvValue::Array(reqs)) = find_ctx(fields, 2)
                && let Some(MatterTlvElement {
                    value: MatterTlvValue::Struct(cd),
                    ..
                }) = reqs.first()
                && let Some(MatterTlvValue::List(path)) = find_ctx(cd, 0)
            {
                let ep = match find_ctx(path, 0) {
                    Some(MatterTlvValue::Unsigned(v)) => Some(*v),
                    _ => None,
                };
                let cl = match find_ctx(path, 1) {
                    Some(MatterTlvValue::Unsigned(v)) => Some(*v as u32),
                    _ => None,
                };
                let cmd = match find_ctx(path, 2) {
                    Some(MatterTlvValue::Unsigned(v)) => Some(*v as u32),
                    _ => None,
                };
                if let (Some(ep), Some(cl), Some(cmd)) = (ep, cl, cmd) {
                    let cname = matter_cluster_name(cl);
                    let cmd_str = matter_command_name(cl, cmd)
                        .map(|n| format!("{n}(0x{cmd:02x})"))
                        .unwrap_or_else(|| format!("cmd_0x{cmd:02x}"));
                    return format!("{op_name} ep={ep} {cname}(0x{cl:04x})::{cmd_str}");
                }
            } else if opcode == 0x09
                && let Some(MatterTlvValue::Array(resps)) = find_ctx(fields, 1)
                && let Some(MatterTlvElement {
                    value: MatterTlvValue::Struct(ib),
                    ..
                }) = resps.first()
                && let Some(MatterTlvValue::Struct(sub)) =
                    find_ctx(ib, 0).or_else(|| find_ctx(ib, 1))
                && let Some(MatterTlvValue::List(path)) = find_ctx(sub, 0)
            {
                let ep = match find_ctx(path, 0) {
                    Some(MatterTlvValue::Unsigned(v)) => Some(*v),
                    _ => None,
                };
                let cl = match find_ctx(path, 1) {
                    Some(MatterTlvValue::Unsigned(v)) => Some(*v as u32),
                    _ => None,
                };
                let cmd = match find_ctx(path, 2) {
                    Some(MatterTlvValue::Unsigned(v)) => Some(*v as u32),
                    _ => None,
                };
                if let (Some(ep), Some(cl), Some(cmd)) = (ep, cl, cmd) {
                    let cname = matter_cluster_name(cl);
                    let cmd_str = matter_command_name(cl, cmd)
                        .map(|n| format!("{n}(0x{cmd:02x})"))
                        .unwrap_or_else(|| format!("cmd_0x{cmd:02x}"));
                    return format!("{op_name} ep={ep} {cname}(0x{cl:04x})::{cmd_str}");
                }
            } else if opcode == 0x02
                && let Some(MatterTlvValue::Array(reqs)) = find_ctx(fields, 0)
                && let Some(MatterTlvElement {
                    value: MatterTlvValue::List(path),
                    ..
                }) = reqs.first()
            {
                let ep = find_ctx(path, 2).and_then(|v| match v {
                    MatterTlvValue::Unsigned(x) => Some(*x),
                    _ => None,
                });
                let cl = find_ctx(path, 3).and_then(|v| match v {
                    MatterTlvValue::Unsigned(x) => Some(*x as u32),
                    _ => None,
                });
                let attr = find_ctx(path, 4).and_then(|v| match v {
                    MatterTlvValue::Unsigned(x) => Some(*x as u32),
                    _ => None,
                });
                if let (Some(cl), Some(attr)) = (cl, attr) {
                    let cname = matter_cluster_name(cl);
                    let ep_s = ep.map(|e| format!("ep={e} ")).unwrap_or_default();
                    return format!("{op_name} {ep_s}{cname}(0x{cl:04x})::attr_0x{attr:04x}");
                }
            }
        }
        return format!("{op_name} tlv_struct({} fields)", fields.len());
    }
    format!("{op_name} tlv_decoded")
}

// ============================================================================
// Pure-Rust RFC 8949 CBOR Decoder (CoAP Content-Format = 60)
// ============================================================================

fn read_cbor_arg(buf: &[u8], pos: &mut usize, ai: u8) -> Option<u64> {
    match ai {
        0..=23 => Some(u64::from(ai)),
        24 => {
            let b = *buf.get(*pos)?;
            *pos += 1;
            Some(u64::from(b))
        }
        25 => {
            let s = buf.get(*pos..pos.checked_add(2)?)?;
            *pos += 2;
            Some(u64::from(u16::from_be_bytes([s[0], s[1]])))
        }
        26 => {
            let s = buf.get(*pos..pos.checked_add(4)?)?;
            *pos += 4;
            Some(u64::from(u32::from_be_bytes([s[0], s[1], s[2], s[3]])))
        }
        27 => {
            let s = buf.get(*pos..pos.checked_add(8)?)?;
            *pos += 8;
            Some(u64::from_be_bytes([
                s[0], s[1], s[2], s[3], s[4], s[5], s[6], s[7],
            ]))
        }
        _ => None,
    }
}

fn f16_bits_to_f64(bits: u16) -> f64 {
    let sign = if (bits & 0x8000) != 0 { -1.0 } else { 1.0 };
    let exp = (bits >> 10) & 0x1F;
    let frac = bits & 0x03FF;
    match exp {
        0 => {
            if frac == 0 {
                sign * 0.0
            } else {
                sign * (f64::from(frac) * 2.0f64.powi(-24))
            }
        }
        31 => {
            if frac == 0 {
                sign * f64::INFINITY
            } else {
                f64::NAN
            }
        }
        _ => sign * (1.0 + f64::from(frac) / 1024.0) * 2.0f64.powi(i32::from(exp) - 15),
    }
}

fn cbor_float_json(v: f64) -> serde_json::Value {
    if v.is_nan() {
        serde_json::Value::String("NaN".into())
    } else if v.is_infinite() {
        serde_json::Value::String(
            if v.is_sign_positive() {
                "Infinity"
            } else {
                "-Infinity"
            }
            .into(),
        )
    } else {
        serde_json::Number::from_f64(v)
            .map(serde_json::Value::Number)
            .unwrap_or_else(|| serde_json::Value::String(v.to_string()))
    }
}

fn decode_cbor_value(
    buf: &[u8],
    pos: &mut usize,
    depth: usize,
    items: &mut usize,
) -> Option<serde_json::Value> {
    if depth > 16 || *items >= 512 {
        return None;
    }
    let &initial = buf.get(*pos)?;
    *pos += 1;
    let major = initial >> 5;
    let ai = initial & 0x1F;
    *items += 1;

    match major {
        0 => {
            let n = read_cbor_arg(buf, pos, ai)?;
            Some(serde_json::json!(n))
        }
        1 => {
            let n = read_cbor_arg(buf, pos, ai)?;
            let neg = -1i128 - i128::from(n);
            if let Ok(i) = i64::try_from(neg) {
                Some(serde_json::json!(i))
            } else {
                Some(serde_json::Value::String(neg.to_string()))
            }
        }
        2 => {
            let mut bytes = Vec::new();
            if ai == 31 {
                loop {
                    let &next = buf.get(*pos)?;
                    if next == 0xFF {
                        *pos += 1;
                        break;
                    }
                    if (next >> 5) != 2 || (next & 0x1F) == 31 {
                        return None;
                    }
                    *pos += 1;
                    let clen = usize::try_from(read_cbor_arg(buf, pos, next & 0x1F)?).ok()?;
                    if bytes.len().saturating_add(clen) > 65536 {
                        return None;
                    }
                    let slice = buf.get(*pos..pos.checked_add(clen)?)?;
                    *pos += clen;
                    bytes.extend_from_slice(slice);
                }
            } else {
                let len = usize::try_from(read_cbor_arg(buf, pos, ai)?).ok()?;
                if len > 65536 {
                    return None;
                }
                let slice = buf.get(*pos..pos.checked_add(len)?)?;
                *pos += len;
                bytes.extend_from_slice(slice);
            }
            Some(serde_json::Value::String(format!(
                "h'{}'",
                hex_preview(&bytes, 32)
            )))
        }
        3 => {
            let mut text = String::new();
            if ai == 31 {
                loop {
                    let &next = buf.get(*pos)?;
                    if next == 0xFF {
                        *pos += 1;
                        break;
                    }
                    if (next >> 5) != 3 || (next & 0x1F) == 31 {
                        return None;
                    }
                    *pos += 1;
                    let clen = usize::try_from(read_cbor_arg(buf, pos, next & 0x1F)?).ok()?;
                    if text.len().saturating_add(clen) > 65536 {
                        return None;
                    }
                    let slice = buf.get(*pos..pos.checked_add(clen)?)?;
                    *pos += clen;
                    text.push_str(std::str::from_utf8(slice).ok()?);
                }
            } else {
                let len = usize::try_from(read_cbor_arg(buf, pos, ai)?).ok()?;
                if len > 65536 {
                    return None;
                }
                let slice = buf.get(*pos..pos.checked_add(len)?)?;
                *pos += len;
                text.push_str(std::str::from_utf8(slice).ok()?);
            }
            Some(serde_json::Value::String(text))
        }
        4 => {
            let mut arr = Vec::new();
            if ai == 31 {
                loop {
                    let &next = buf.get(*pos)?;
                    if next == 0xFF {
                        *pos += 1;
                        break;
                    }
                    arr.push(decode_cbor_value(buf, pos, depth + 1, items)?);
                }
            } else {
                let count = usize::try_from(read_cbor_arg(buf, pos, ai)?).ok()?;
                if count > 512 {
                    return None;
                }
                for _ in 0..count {
                    arr.push(decode_cbor_value(buf, pos, depth + 1, items)?);
                }
            }
            Some(serde_json::Value::Array(arr))
        }
        5 => {
            let mut map = serde_json::Map::new();
            let insert_pair = |m: &mut serde_json::Map<String, serde_json::Value>,
                               k: serde_json::Value,
                               v: serde_json::Value| {
                let ks = match k {
                    serde_json::Value::String(s) => s,
                    other => other.to_string(),
                };
                m.insert(ks, v);
            };
            if ai == 31 {
                loop {
                    let &next = buf.get(*pos)?;
                    if next == 0xFF {
                        *pos += 1;
                        break;
                    }
                    let k = decode_cbor_value(buf, pos, depth + 1, items)?;
                    let v = decode_cbor_value(buf, pos, depth + 1, items)?;
                    insert_pair(&mut map, k, v);
                }
            } else {
                let count = usize::try_from(read_cbor_arg(buf, pos, ai)?).ok()?;
                if count > 512 {
                    return None;
                }
                for _ in 0..count {
                    let k = decode_cbor_value(buf, pos, depth + 1, items)?;
                    let v = decode_cbor_value(buf, pos, depth + 1, items)?;
                    insert_pair(&mut map, k, v);
                }
            }
            Some(serde_json::Value::Object(map))
        }
        6 => {
            let tag = read_cbor_arg(buf, pos, ai)?;
            let inner = decode_cbor_value(buf, pos, depth + 1, items)?;
            Some(serde_json::json!({ "$tag": tag, "value": inner }))
        }
        7 => match ai {
            0..=19 => Some(serde_json::Value::String(format!("simple({ai})"))),
            20 => Some(serde_json::Value::Bool(false)),
            21 => Some(serde_json::Value::Bool(true)),
            22 => Some(serde_json::Value::Null),
            23 => Some(serde_json::Value::String("undefined".into())),
            24 => {
                let b = *buf.get(*pos)?;
                *pos += 1;
                Some(serde_json::Value::String(format!("simple({b})")))
            }
            25 => {
                let bits = read_cbor_arg(buf, pos, 25)? as u16;
                Some(cbor_float_json(f16_bits_to_f64(bits)))
            }
            26 => {
                let bits = read_cbor_arg(buf, pos, 26)? as u32;
                Some(cbor_float_json(f64::from(f32::from_bits(bits))))
            }
            27 => {
                let bits = read_cbor_arg(buf, pos, 27)?;
                Some(cbor_float_json(f64::from_bits(bits)))
            }
            _ => None,
        },
        _ => None,
    }
}

pub fn decode_cbor_payload(buf: &[u8]) -> Option<serde_json::Value> {
    let mut pos = 0usize;
    let mut items = 0usize;
    let val = decode_cbor_value(buf, &mut pos, 0, &mut items)?;
    if pos != buf.len() {
        return None;
    }
    Some(val)
}

fn format_cbor_preview(val: &serde_json::Value, max_chars: usize) -> String {
    let s = val.to_string();
    if s.chars().count() <= max_chars {
        s
    } else {
        let mut out: String = s.chars().take(max_chars).collect();
        out.push_str("..");
        out
    }
}

// ============================================================================
// Pure-Rust DNP3 CRC-16/DNP & Application Object Header Decoder
// ============================================================================

/// IEEE 1815 / DNP3 CRC-16 (reflected polynomial `0xA6BC`, init `0`, xorout `0xFFFF`).
pub fn dnp3_crc16(buf: &[u8]) -> u16 {
    let mut crc = 0u16;
    for &b in buf {
        crc ^= u16::from(b);
        for _ in 0..8 {
            crc = if (crc & 1) != 0 {
                (crc >> 1) ^ 0xA6BC
            } else {
                crc >> 1
            };
        }
    }
    !crc
}

fn decode_dnp3_objects(objs: &[u8]) -> Vec<String> {
    let mut out = Vec::new();
    let mut off = 0usize;
    while off + 3 <= objs.len() && out.len() < 16 {
        let group = objs[off];
        let variation = objs[off + 1];
        let qual = objs[off + 2];
        off += 3;
        let prefix_code = (qual >> 4) & 0x07;
        let range_code = qual & 0x0F;
        let idx_len = match prefix_code {
            1 => 1usize,
            2 => 2,
            3 => 4,
            _ => 0,
        };
        let count: usize = match range_code {
            0 => {
                if off + 2 > objs.len() {
                    break;
                }
                let s = usize::from(objs[off]);
                let e = usize::from(objs[off + 1]);
                off += 2;
                e.saturating_sub(s).saturating_add(1)
            }
            1 => {
                if off + 4 > objs.len() {
                    break;
                }
                let s = usize::from(le16(objs, off).unwrap_or(0));
                let e = usize::from(le16(objs, off + 2).unwrap_or(0));
                off += 4;
                e.saturating_sub(s).saturating_add(1)
            }
            6 => 0,
            7 => {
                if off >= objs.len() {
                    break;
                }
                let c = usize::from(objs[off]);
                off += 1;
                c
            }
            8 => {
                if off + 2 > objs.len() {
                    break;
                }
                let c = usize::from(le16(objs, off).unwrap_or(0));
                off += 2;
                c
            }
            9 => {
                if off + 4 > objs.len() {
                    break;
                }
                let c = u32::from_le_bytes([objs[off], objs[off + 1], objs[off + 2], objs[off + 3]])
                    as usize;
                off += 4;
                c
            }
            _ => {
                out.push(format!("G{group}V{variation} qual=0x{qual:02x}"));
                break;
            }
        };
        if group == 12 && variation == 1 {
            let mut decoded_any = false;
            for _ in 0..count.min(16) {
                if off + idx_len + 11 > objs.len() {
                    break;
                }
                let idx = match idx_len {
                    1 => u32::from(objs[off]),
                    2 => u32::from(le16(objs, off).unwrap_or(0)),
                    4 => {
                        u32::from_le_bytes([objs[off], objs[off + 1], objs[off + 2], objs[off + 3]])
                    }
                    _ => 0,
                };
                off += idx_len;
                let code = objs[off];
                let cnt = objs[off + 1];
                let on_ms = u32::from_le_bytes([
                    objs[off + 2],
                    objs[off + 3],
                    objs[off + 4],
                    objs[off + 5],
                ]);
                let off_ms = u32::from_le_bytes([
                    objs[off + 6],
                    objs[off + 7],
                    objs[off + 8],
                    objs[off + 9],
                ]);
                let status = objs[off + 10];
                off += 11;
                let op = match code & 0x0F {
                    0 => "NUL",
                    1 => "PulseOn",
                    2 => "PulseOff",
                    3 => "LatchOn",
                    4 => "LatchOff",
                    _ => "Op",
                };
                out.push(format!(
                    "G12V1 CROB idx={idx} {op} count={cnt} on={on_ms} off={off_ms} status={status}"
                ));
                decoded_any = true;
            }
            if !decoded_any {
                out.push("G12V1 CROB".into());
                break;
            }
        } else {
            out.push(format!("G{group}V{variation} count={count}"));
            break;
        }
    }
    out
}

// ============================================================================
// Pure-Rust BACnet ASN.1 Tag & Property/Value Decoder
// ============================================================================

#[derive(Clone, Debug)]
enum BacnetTag {
    Opening,
    Closing,
    App { tag: u8, data: Vec<u8>, lvt: usize },
    Context { tag: u8, data: Vec<u8> },
}

fn read_bacnet_tag(buf: &[u8], pos: &mut usize) -> Option<BacnetTag> {
    let &b0 = buf.get(*pos)?;
    *pos += 1;
    let is_ctx = (b0 & 0x08) != 0;
    let mut tag = b0 >> 4;
    if tag == 15 {
        tag = *buf.get(*pos)?;
        *pos += 1;
    }
    let lvt_raw = b0 & 0x07;
    if is_ctx && lvt_raw == 6 {
        return Some(BacnetTag::Opening);
    }
    if is_ctx && lvt_raw == 7 {
        return Some(BacnetTag::Closing);
    }
    let lvt = match lvt_raw {
        5 => {
            let l1 = *buf.get(*pos)?;
            *pos += 1;
            if l1 == 254 {
                let s = buf.get(*pos..pos.checked_add(2)?)?;
                *pos += 2;
                usize::from(u16::from_be_bytes([s[0], s[1]]))
            } else if l1 == 255 {
                let s = buf.get(*pos..pos.checked_add(4)?)?;
                *pos += 4;
                u32::from_be_bytes([s[0], s[1], s[2], s[3]]) as usize
            } else {
                usize::from(l1)
            }
        }
        x => usize::from(x),
    };
    // Boolean application tag stores value in lvt with 0 content bytes.
    let byte_len = if !is_ctx && tag == 1 { 0 } else { lvt };
    let data = buf.get(*pos..pos.checked_add(byte_len)?)?.to_vec();
    *pos += byte_len;
    if is_ctx {
        Some(BacnetTag::Context { tag, data })
    } else {
        Some(BacnetTag::App { tag, data, lvt })
    }
}

fn bacnet_be_uint(data: &[u8]) -> u64 {
    let mut v = 0u64;
    for &b in data.iter().take(8) {
        v = (v << 8) | u64::from(b);
    }
    v
}

fn bacnet_be_sint(data: &[u8]) -> i64 {
    if data.is_empty() {
        return 0;
    }
    let mut v = if (data[0] & 0x80) != 0 { -1i64 } else { 0i64 };
    for &b in data.iter().take(8) {
        v = (v << 8) | i64::from(b);
    }
    v
}

fn bacnet_obj_type_name(t: u16) -> String {
    match t {
        0 => "analog-input",
        1 => "analog-output",
        2 => "analog-value",
        3 => "binary-input",
        4 => "binary-output",
        5 => "binary-value",
        6 => "calendar",
        7 => "command",
        8 => "device",
        9 => "event-enrollment",
        10 => "file",
        11 => "group",
        12 => "loop",
        13 => "multi-state-input",
        14 => "multi-state-output",
        15 => "notification-class",
        16 => "program",
        17 => "schedule",
        19 => "multi-state-value",
        other => return format!("obj-{other}"),
    }
    .into()
}

fn bacnet_format_obj_id(data: &[u8]) -> Option<String> {
    if data.len() != 4 {
        return None;
    }
    let raw = u32::from_be_bytes([data[0], data[1], data[2], data[3]]);
    let otype = (raw >> 22) as u16;
    let inst = raw & 0x003F_FFFF;
    Some(format!("{},{inst}", bacnet_obj_type_name(otype)))
}

fn bacnet_prop_name(id: u64) -> String {
    match id {
        12 => "application-software-version",
        13 => "archive",
        28 => "description",
        36 => "event-state",
        41 => "file-access-method",
        42 => "file-size",
        43 => "file-type",
        44 => "firmware-revision",
        58 => "max-apdu-length-accepted",
        70 => "model-name",
        71 => "modification-date",
        75 => "object-identifier",
        77 => "object-name",
        79 => "object-type",
        81 => "out-of-service",
        85 => "present-value",
        99 => "read-only",
        103 => "reliability",
        104 => "relinquish-default",
        111 => "status-flags",
        117 => "units",
        other => return format!("prop_{other}"),
    }
    .into()
}

fn bacnet_format_app_value(tag: u8, data: &[u8], lvt: usize) -> String {
    match tag {
        0 => "Null".into(),
        1 => format!("Bool({})", lvt != 0),
        2 => format!("{}", bacnet_be_uint(data)),
        3 => format!("{}", bacnet_be_sint(data)),
        4 if data.len() == 4 => {
            let f = f32::from_be_bytes([data[0], data[1], data[2], data[3]]);
            format!("{f}")
        }
        5 if data.len() == 8 => {
            let d = f64::from_be_bytes([
                data[0], data[1], data[2], data[3], data[4], data[5], data[6], data[7],
            ]);
            format!("{d}")
        }
        6 => format!("octets({})", hex_preview(data, 12)),
        7 if !data.is_empty() => {
            let s = String::from_utf8_lossy(&data[1..]);
            format!("\"{s}\"")
        }
        8 if !data.is_empty() => {
            let unused = data[0];
            format!("bits(unused={unused},{})", hex_preview(&data[1..], 4))
        }
        9 => format!("enum({})", bacnet_be_uint(data)),
        12 => bacnet_format_obj_id(data).unwrap_or_else(|| "obj-id".into()),
        _ => format!("app{tag}({}B)", data.len()),
    }
}

fn bacnet_error_class(c: u64) -> &'static str {
    match c {
        0 => "device",
        1 => "object",
        2 => "property",
        3 => "resources",
        4 => "security",
        5 => "services",
        6 => "vt",
        7 => "communication",
        _ => "unknown",
    }
}

fn bacnet_error_code(c: u64) -> String {
    match c {
        0 => "other",
        26 => "password-failure",
        31 => "unknown-object",
        32 => "unknown-property",
        37 => "unsupported-object-type",
        40 => "write-access-denied",
        42 => "invalid-data-type",
        other => return format!("code_{other}"),
    }
    .into()
}

fn bacnet_reject_reason(r: u8) -> String {
    match r {
        0 => "other",
        1 => "buffer-overflow",
        2 => "inconsistent-parameters",
        3 => "invalid-parameter-data-type",
        4 => "invalid-tag",
        5 => "missing-required-parameter",
        6 => "parameter-out-of-range",
        7 => "too-many-arguments",
        8 => "undefined-enumeration",
        9 => "unrecognized-service",
        other => return format!("reject_{other}"),
    }
    .into()
}

fn bacnet_abort_reason(r: u8) -> String {
    match r {
        0 => "other",
        1 => "buffer-overflow",
        2 => "invalid-apdu-in-this-state",
        3 => "preempted-by-higher-priority-task",
        4 => "segmentation-not-supported",
        other => return format!("abort_{other}"),
    }
    .into()
}

fn decode_bacnet_apdu_body(
    pdu_type: u8,
    svc_code: Option<u8>,
    body: &[u8],
    objects: &mut BTreeSet<String>,
    properties: &mut BTreeSet<String>,
) -> Option<String> {
    if pdu_type == 6 {
        let r = *body.first()?;
        return Some(format!("Reject({})", bacnet_reject_reason(r)));
    }
    if pdu_type == 7 {
        let r = *body.first()?;
        return Some(format!("Abort({})", bacnet_abort_reason(r)));
    }
    if pdu_type == 5 {
        let mut pos = 0usize;
        let t1 = read_bacnet_tag(body, &mut pos)?;
        let t2 = read_bacnet_tag(body, &mut pos)?;
        if let (BacnetTag::App { data: d1, .. }, BacnetTag::App { data: d2, .. }) = (t1, t2) {
            return Some(format!(
                "Error({}:{})",
                bacnet_error_class(bacnet_be_uint(&d1)),
                bacnet_error_code(bacnet_be_uint(&d2))
            ));
        }
        return Some("Error".into());
    }
    if pdu_type == 1 {
        let mut pos = 0usize;
        match svc_code {
            Some(8) => {
                // who-Is: optional context 0 low limit, context 1 high limit
                let mut low = None;
                let mut high = None;
                while pos < body.len() {
                    match read_bacnet_tag(body, &mut pos)? {
                        BacnetTag::Context { tag: 0, data } => low = Some(bacnet_be_uint(&data)),
                        BacnetTag::Context { tag: 1, data } => high = Some(bacnet_be_uint(&data)),
                        _ => {}
                    }
                }
                if let (Some(l), Some(h)) = (low, high) {
                    return Some(format!("limits={l}..{h}"));
                }
                return Some(String::new());
            }
            Some(0) => {
                // i-Am: obj-id, max-apdu, segmentation, vendor-id
                let mut parts = Vec::new();
                if let Some(BacnetTag::App { tag: 12, data, .. }) = read_bacnet_tag(body, &mut pos)
                    && let Some(obj) = bacnet_format_obj_id(&data)
                {
                    if objects.len() < 64 {
                        objects.insert(obj.clone());
                    }
                    parts.push(obj);
                }
                if pos < body.len()
                    && let Some(BacnetTag::App { tag: 2, data, .. }) =
                        read_bacnet_tag(body, &mut pos)
                {
                    parts.push(format!("max_apdu={}", bacnet_be_uint(&data)));
                }
                if pos < body.len() {
                    let _ = read_bacnet_tag(body, &mut pos); // segmentation
                }
                if pos < body.len()
                    && let Some(BacnetTag::App { tag: 2, data, .. }) =
                        read_bacnet_tag(body, &mut pos)
                {
                    parts.push(format!("vendor={}", bacnet_be_uint(&data)));
                }
                return Some(parts.join(" "));
            }
            _ => return Some(String::new()),
        }
    }

    // Confirmed-REQ (0) & Complex-ACK (3)
    let mut pos = 0usize;
    let mut cur_obj = None;
    let mut cur_prop = None;
    let mut vals = Vec::new();
    let mut in_value_depth = 0usize;
    let mut steps = 0usize;
    while pos < body.len() && steps < 128 {
        steps += 1;
        let t = read_bacnet_tag(body, &mut pos)?;
        match t {
            BacnetTag::Opening => in_value_depth += 1,
            BacnetTag::Closing => in_value_depth = in_value_depth.saturating_sub(1),
            BacnetTag::Context { tag: 0, data } if in_value_depth == 0 => {
                if let Some(obj) = bacnet_format_obj_id(&data) {
                    if objects.len() < 64 {
                        objects.insert(obj.clone());
                    }
                    cur_obj = Some(obj);
                }
            }
            BacnetTag::Context { tag, data }
                if in_value_depth == 0
                    && matches!(tag, 1 | 0)
                    && matches!(svc_code, Some(12 | 15))
                    && data.len() <= 4 =>
            {
                let pid = bacnet_be_uint(&data);
                let pname = bacnet_prop_name(pid);
                if properties.len() < 64 {
                    properties.insert(format!("{pname}({pid})"));
                }
                cur_prop = Some(pname);
            }
            BacnetTag::Context { tag: 2, data }
                if in_value_depth == 1 && svc_code == Some(14) && data.len() <= 4 =>
            {
                let pid = bacnet_be_uint(&data);
                let pname = bacnet_prop_name(pid);
                if properties.len() < 64 {
                    properties.insert(format!("{pname}({pid})"));
                }
                cur_prop = Some(pname);
            }
            BacnetTag::App { tag, data, lvt } if in_value_depth > 0 && vals.len() < 4 => {
                vals.push(bacnet_format_app_value(tag, &data, lvt));
            }
            _ => {}
        }
    }
    let mut s = String::new();
    if let Some(o) = cur_obj {
        s.push_str(&o);
    }
    if let Some(p) = cur_prop {
        if !s.is_empty() {
            s.push('.');
        }
        s.push_str(&p);
    }
    if !vals.is_empty() {
        if !s.is_empty() {
            s.push('=');
        }
        s.push_str(&vals.join(","));
    }
    Some(s)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn wrap_eth_ipv4(proto: u8, l4: &[u8]) -> Vec<u8> {
        let mut out = vec![0u8; 14 + 20 + l4.len()];
        out[12..14].copy_from_slice(&0x0800u16.to_be_bytes());
        let ip_len = (20 + l4.len()) as u16;
        out[14] = 0x45;
        out[16..18].copy_from_slice(&ip_len.to_be_bytes());
        out[23] = proto;
        out[34..].copy_from_slice(l4);
        out
    }

    fn wrap_tcp(sport: u16, dport: u16, app: &[u8]) -> Vec<u8> {
        let mut l4 = vec![0u8; 20 + app.len()];
        l4[0..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        l4[12] = 0x50;
        l4[20..].copy_from_slice(app);
        wrap_eth_ipv4(6, &l4)
    }

    fn wrap_udp(sport: u16, dport: u16, app: &[u8]) -> Vec<u8> {
        let mut l4 = vec![0u8; 8 + app.len()];
        l4[0..2].copy_from_slice(&sport.to_be_bytes());
        l4[2..4].copy_from_slice(&dport.to_be_bytes());
        l4[4..6].copy_from_slice(&((8 + app.len()) as u16).to_be_bytes());
        l4[8..].copy_from_slice(app);
        wrap_eth_ipv4(17, &l4)
    }

    #[test]
    fn dissects_mqtt_coap_modbus_s7_bacnet_dnp3_and_compliance() {
        let mut tr = IoTIndustrialTracker::default();
        let mut z = ZigbeeTracker::default();
        let mut findings = Vec::new();

        // MQTT PUBLISH "sensors/temp" (rem_len = 2 + 12 + 2 = 16 = 0x10)
        let mqtt_pub = wrap_tcp(54321, 1883, b"\x30\x10\x00\x0csensors/temp\x32\x35");
        let (pm, _) = tr.process_packet(
            &RawPacket {
                index: 0,
                timestamp_us: 0,
                link_type: LINKTYPE_ETHERNET,
                orig_len: mqtt_pub.len() as u32,
                flags: 0,
                data: mqtt_pub,
            },
            &mut z,
            &mut findings,
        );
        assert_eq!(pm, "MQTT");

        // CoAP CON GET /sensors/light
        let coap = wrap_udp(50000, 5683, b"\x40\x01\x12\x34\xb7sensors\x05light");
        let (pc, _) = tr.process_packet(
            &RawPacket {
                index: 1,
                timestamp_us: 1,
                link_type: LINKTYPE_ETHERNET,
                orig_len: coap.len() as u32,
                flags: 0,
                data: coap,
            },
            &mut z,
            &mut findings,
        );
        assert_eq!(pc, "CoAP");

        // Modbus-TCP Write Single Register (fc=0x06)
        let mb = wrap_tcp(44444, 502, &[0, 1, 0, 0, 0, 6, 1, 6, 0, 1, 0, 2]);
        let (pmb, _) = tr.process_packet(
            &RawPacket {
                index: 2,
                timestamp_us: 2,
                link_type: LINKTYPE_ETHERNET,
                orig_len: mb.len() as u32,
                flags: 0,
                data: mb,
            },
            &mut z,
            &mut findings,
        );
        assert_eq!(pmb, "ModbusTCP");

        // S7comm WriteVar (fc=0x05)
        let s7 = wrap_tcp(
            33333,
            102,
            &[
                0x03, 0x00, 0x00, 0x18, 0x02, 0xF0, 0x80, 0x32, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00,
                0x02, 0x00, 0x00, 0x05, 0x00,
            ],
        );
        let (ps7, _) = tr.process_packet(
            &RawPacket {
                index: 3,
                timestamp_us: 3,
                link_type: LINKTYPE_ETHERNET,
                orig_len: s7.len() as u32,
                flags: 0,
                data: s7,
            },
            &mut z,
            &mut findings,
        );
        assert_eq!(ps7, "S7comm");

        let s = tr.finalize();
        assert_eq!(s.mqtt_topics, vec!["sensors/temp"]);
        assert_eq!(s.coap_paths, vec!["/sensors/light"]);
        assert_eq!(s.modbus_function_codes, vec![6]);
        assert_eq!(s.s7comm_functions, vec!["WriteVar"]);
        assert!(
            findings
                .iter()
                .any(|f| f.id == "MODBUS_UNAUTHENTICATED_WRITE")
        );
        assert!(findings.iter().any(|f| f.id == "S7COMM_CLEARTEXT_CONTROL"));

        // Verify RFC 6655 AES-128-CCM-8 roundtrip via Aes128
        let key = [0x42u8; 16];
        let nonce = [0x11u8; 12];
        let aad = b"\x00\x01\x00\x00\x00\x00\x00\x01\x17\xfe\xfd\x00\x0e";
        let plain = b"Works for me!\n";
        let aes = Aes128::new(&key);
        let mut b0 = [0u8; 16];
        b0[0] = 0x5A;
        b0[1..13].copy_from_slice(&nonce);
        b0[13..16].copy_from_slice(&(plain.len() as u32).to_be_bytes()[1..4]);
        let mut x = aes.encrypt_block(b0);
        let mut abuf = Vec::new();
        abuf.extend_from_slice(&(aad.len() as u16).to_be_bytes());
        abuf.extend_from_slice(aad);
        abuf.resize(16, 0);
        for j in 0..16 {
            x[j] ^= abuf[j];
        }
        x = aes.encrypt_block(x);
        for (j, &b) in plain.iter().enumerate() {
            x[j] ^= b;
        }
        x = aes.encrypt_block(x);
        let mut ctr = [0u8; 16];
        ctr[0] = 0x02;
        ctr[1..13].copy_from_slice(&nonce);
        let s0 = aes.encrypt_block(ctr);
        let tag: Vec<u8> = (0..8).map(|i| x[i] ^ s0[i]).collect();
        ctr[15] = 1;
        let s1 = aes.encrypt_block(ctr);
        let ct: Vec<u8> = plain.iter().enumerate().map(|(i, &b)| b ^ s1[i]).collect();
        assert_eq!(
            aes128_ccm_open(&key, &nonce, aad, &ct, &tag).unwrap(),
            plain
        );
    }

    #[test]
    fn dissects_bacnet_matter_cotp_dnp3_and_coap_cbor() {
        let mut tr = IoTIndustrialTracker::default();
        let mut z = ZigbeeTracker::default();
        let mut findings = Vec::new();
        let mk_pkt = |idx: usize, data: Vec<u8>| RawPacket {
            index: idx,
            timestamp_us: idx as u64,
            link_type: LINKTYPE_ETHERNET,
            orig_len: data.len() as u32,
            flags: 0,
            data,
        };

        // BACnet/IP Original-Unicast Confirmed-REQ readProperty (service=12)
        let b_req = wrap_udp(
            47808,
            47808,
            &[
                0x81, 0x0A, 0x00, 0x0A, 0x01, 0x04, 0x00, 0x05, 0x01, 0x0C, 0x0C,
            ],
        );
        let (pb1, db1) = tr.process_packet(&mk_pkt(0, b_req), &mut z, &mut findings);
        assert_eq!(pb1, "BACnet");
        assert!(db1.contains("Confirmed-REQ readProperty"), "got {db1}");

        // BACnet/IP Original-Broadcast Unconfirmed-REQ who-Is (service=8)
        let b_who = wrap_udp(
            47808,
            47808,
            &[0x81, 0x0B, 0x00, 0x08, 0x01, 0x00, 0x10, 0x08],
        );
        let (pb2, db2) = tr.process_packet(&mk_pkt(1, b_who), &mut z, &mut findings);
        assert_eq!(pb2, "BACnet");
        assert!(db2.contains("Unconfirmed-REQ who-Is"), "got {db2}");

        // BACnet/IP Distribute-Broadcast-To-Network (0x09) + Reject APDU (type 6)
        let b_rej = wrap_udp(
            47808,
            47808,
            &[0x81, 0x09, 0x00, 0x09, 0x01, 0x00, 0x60, 0x01, 0x02],
        );
        let (_, db3) = tr.process_packet(&mk_pkt(2, b_rej), &mut z, &mut findings);
        assert!(
            db3.contains("Distribute-Broadcast-To-Network") && db3.contains("Reject"),
            "got {db3}"
        );

        // BACnet over Ethernet 802.3/LLC (DSAP=0x82, SSAP=0x82, Ctrl=0x03) NPDU I-Am-Router (0x80)
        let llc_payload = [0x82u8, 0x82, 0x03, 0x01, 0x80, 0x01];
        let mut eth_llc = vec![0u8; 14 + llc_payload.len()];
        eth_llc[12..14].copy_from_slice(&(llc_payload.len() as u16).to_be_bytes());
        eth_llc[14..].copy_from_slice(&llc_payload);
        let (pb4, db4) = tr.process_packet(&mk_pkt(3, eth_llc), &mut z, &mut findings);
        assert_eq!(pb4, "BACnet");
        assert!(db4.contains("NPDU network-msg=0x01"), "got {db4}");

        // Matter unsecured PBKDFParamRequest (sid=0, proto=0x0000, opcode=0x20) + payload byte
        let mut m_unsec = vec![0x00, 0x00, 0x00, 0x00, 0x0F, 0x31, 0xF8, 0x38];
        m_unsec.extend_from_slice(&[0x05, 0x20, 0x76, 0xBF, 0x00, 0x00, 0x15]);
        let (pm1, dm1) = tr.process_packet(
            &mk_pkt(4, wrap_udp(5542, 5540, &m_unsec)),
            &mut z,
            &mut findings,
        );
        assert_eq!(pm1, "Matter");
        assert!(dm1.contains("PBKDFParamRequest"), "got {dm1}");

        // Matter encrypted operational session (sid=0x0001)
        let m_enc = vec![0x00, 0x01, 0x00, 0x00, 0x11, 0x2E, 0x23, 0x00, 0xAA, 0xBB];
        let (pm2, dm2) = tr.process_packet(
            &mk_pkt(5, wrap_udp(5542, 5540, &m_enc)),
            &mut z,
            &mut findings,
        );
        assert_eq!(pm2, "Matter");
        assert!(dm2.contains("encrypted sid=0x0001"), "got {dm2}");

        // Matter mDNS discovery
        let (pm3, _) = tr.process_packet(
            &mk_pkt(6, wrap_udp(5353, 5353, b"\x00\x00\x84\x00_matterc._udp")),
            &mut z,
            &mut findings,
        );
        assert_eq!(pm3, "Matter-mDNS");

        // Standalone TPKT/COTP CR (0xE0), CC (0xD0), DT fragment (0xF0) on TCP 102
        let cotp_cr = wrap_tcp(
            40000,
            102,
            &[
                0x03, 0x00, 0x00, 0x0B, 0x06, 0xE0, 0x00, 0x00, 0x00, 0x01, 0x00,
            ],
        );
        let (pc1, dc1) = tr.process_packet(&mk_pkt(7, cotp_cr), &mut z, &mut findings);
        assert_eq!(pc1, "COTP");
        assert!(dc1.contains("CR (connect)"), "got {dc1}");

        let cotp_cc = wrap_tcp(
            102,
            40000,
            &[
                0x03, 0x00, 0x00, 0x0B, 0x06, 0xD0, 0x00, 0x01, 0x00, 0x02, 0x00,
            ],
        );
        let (pc2, dc2) = tr.process_packet(&mk_pkt(8, cotp_cc), &mut z, &mut findings);
        assert_eq!(pc2, "COTP");
        assert!(dc2.contains("CC (connect confirm)"), "got {dc2}");

        let cotp_dt = wrap_tcp(40000, 102, &[0x03, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x00]);
        let (pc3, _) = tr.process_packet(&mk_pkt(9, cotp_dt), &mut z, &mut findings);
        assert_eq!(pc3, "COTP");

        // DNP3 Select (0x03) with valid IEEE 1815 CRCs
        let mut dnp3_raw = vec![0x05, 0x64, 0x08, 0xC4, 0x03, 0x00, 0x04, 0x00];
        let hcrc = dnp3_crc16(&dnp3_raw);
        dnp3_raw.extend_from_slice(&hcrc.to_le_bytes());
        let dnp3_chunk = [0xC0u8, 0xC0, 0x03];
        let ccrc = dnp3_crc16(&dnp3_chunk);
        dnp3_raw.extend_from_slice(&dnp3_chunk);
        dnp3_raw.extend_from_slice(&ccrc.to_le_bytes());
        let dnp3_sel = wrap_tcp(50000, 20000, &dnp3_raw);
        let (pd, dd) = tr.process_packet(&mk_pkt(10, dnp3_sel), &mut z, &mut findings);
        assert_eq!(pd, "DNP3");
        assert!(dd.contains("Select"), "got {dd}");

        // CoAP CON POST with Content-Format=60 (application/cbor)
        let coap_cbor = wrap_udp(50000, 5683, &[0x40, 0x02, 0x00, 0x01, 0xC1, 60, 0xFF, 0xA0]);
        let (pco, _) = tr.process_packet(&mk_pkt(11, coap_cbor), &mut z, &mut findings);
        assert_eq!(pco, "CoAP");

        let s = tr.finalize();
        assert_eq!(s.bacnet_packets, 4);
        assert_eq!(s.bacnet_confirmed_services.get("readProperty"), Some(&1));
        assert_eq!(s.bacnet_unconfirmed_services.get("who-Is"), Some(&1));
        assert_eq!(s.bacnet_apdu_types.get("Reject"), Some(&1));
        assert_eq!(s.bacnet_apdu_types.get("NPDU-Network-Message"), Some(&1));
        assert_eq!(s.matter_packets, 2);
        assert_eq!(s.matter_encrypted_packets, 1);
        assert_eq!(s.matter_mdns_packets, 1);
        assert_eq!(s.matter_opcodes.get("PBKDFParamRequest(0x20)"), Some(&1));
        assert_eq!(s.s7comm_tpkt_packets, 3);
        assert_eq!(s.s7comm_packets, 0);
        assert_eq!(s.dnp3_function_names, vec!["Select(0x03)"]);
        assert_eq!(s.dnp3_crc_failed, 0);
        assert!(s.dnp3_crc_verified >= 2);
        assert_eq!(s.coap_cbor_packets, 1);
        assert_eq!(s.coap_cbor_decoded, 1);
    }

    #[test]
    fn decrypts_matter_ccm_hkdf_and_decodes_tlv() {
        fn encrypt_matter_ccm(
            key: &[u8; 16],
            nonce13: &[u8; 13],
            aad: &[u8],
            plain: &[u8],
        ) -> (Vec<u8>, [u8; 16]) {
            let aes = Aes128::new(key);
            let mut b0 = [0u8; 16];
            // M=16 -> ((16-2)/2)<<3 = 0x38, L=2 -> 0x01
            b0[0] = (if aad.is_empty() { 0 } else { 0x40 }) | 0x38 | 0x01;
            b0[1..14].copy_from_slice(nonce13);
            b0[14..16].copy_from_slice(&(plain.len() as u16).to_be_bytes());
            let mut x = aes.encrypt_block(b0);
            if !aad.is_empty() {
                let mut abuf = Vec::new();
                abuf.extend_from_slice(&(aad.len() as u16).to_be_bytes());
                abuf.extend_from_slice(aad);
                while !abuf.len().is_multiple_of(16) {
                    abuf.push(0);
                }
                for blk in abuf.as_chunks::<16>().0 {
                    for j in 0..16 {
                        x[j] ^= blk[j];
                    }
                    x = aes.encrypt_block(x);
                }
            }
            for chunk in plain.chunks(16) {
                for (j, &b) in chunk.iter().enumerate() {
                    x[j] ^= b;
                }
                x = aes.encrypt_block(x);
            }
            let mut ctr = [0u8; 16];
            ctr[0] = 0x01;
            ctr[1..14].copy_from_slice(nonce13);
            let s0 = aes.encrypt_block(ctr);
            let mut tag = [0u8; 16];
            for j in 0..16 {
                tag[j] = x[j] ^ s0[j];
            }
            let mut ct = vec![0u8; plain.len()];
            let mut off = 0usize;
            let mut c = 1u16;
            while off < plain.len() {
                ctr[14..16].copy_from_slice(&c.to_be_bytes());
                let s = aes.encrypt_block(ctr);
                let take = (plain.len() - off).min(16);
                for j in 0..take {
                    ct[off + j] = plain[off + j] ^ s[j];
                }
                off += take;
                c = c.wrapping_add(1);
            }
            (ct, tag)
        }

        // HKDF-SHA256 SessionKeys derivation & parse_matter_key_spec
        let secret_hex = "0102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20";
        let derived = parse_matter_key_spec(&format!("secret:{secret_hex}")).unwrap();
        assert_eq!(derived.len(), 2);
        let group_keys =
            parse_matter_key_spec("epoch:00112233445566778899aabbccddeeff/aabbccdd").unwrap();
        assert_eq!(group_keys.len(), 1);
        assert_ne!(group_keys[0], [0u8; 16]);

        // Build InvokeRequest (proto 0x0001, opcode 0x08): ep=1, OnOff(0x0006)::On(0x01)
        let mut pt = vec![0x05, 0x08, 0x34, 0x12, 0x01, 0x00];
        pt.extend_from_slice(&[
            0x15, // Struct
            0x28, 0x00, // ctx 0: suppress_response = false
            0x28, 0x01, // ctx 1: timed_request = false
            0x36, 0x02, // ctx 2: Array invoke_requests
            0x15, // Struct CommandDataIB
            0x37, 0x00, // ctx 0: List CommandPathIB
            0x24, 0x00, 0x01, // ctx 0: endpoint = 1
            0x24, 0x01, 0x06, // ctx 1: cluster = 0x0006 (OnOff)
            0x24, 0x02, 0x01, // ctx 2: command = 0x01 (On)
            0x18, // End List
            0x35, 0x01, 0x18, // ctx 1: empty CommandFields Struct
            0x18, // End CommandDataIB
            0x18, // End Array
            0x18, // End Struct
        ]);
        let mut hdr = vec![0x04, 0x02, 0x00, 0x00, 0x10, 0x00, 0x00, 0x00];
        let src_nid: u64 = 0x0102_0304_0506_0708;
        hdr.extend_from_slice(&src_nid.to_le_bytes());
        let mut nonce = [0u8; 13];
        nonce[0] = hdr[3];
        nonce[1..5].copy_from_slice(&hdr[4..8]);
        nonce[5..13].copy_from_slice(&src_nid.to_le_bytes());
        let (ct, tag) = encrypt_matter_ccm(&derived[0], &nonce, &hdr, &pt);
        let mut frame = hdr.clone();
        frame.extend_from_slice(&ct);
        frame.extend_from_slice(&tag);

        // Wrong key must reject (MIC failure)
        let wrong_key = [0xFFu8; 16];
        assert!(aes128_ccm_open_nonce13(&wrong_key, &nonce, &hdr, &ct, &tag).is_none());

        let mut tr_ok = IoTIndustrialTracker::with_keys(None, derived);
        let mut z = ZigbeeTracker::default();
        let mut findings = Vec::new();
        let pkt = RawPacket {
            index: 0,
            timestamp_us: 0,
            link_type: LINKTYPE_ETHERNET,
            orig_len: 0,
            flags: 0,
            data: wrap_udp(5542, 5540, &frame),
        };
        let (p, detail) = tr_ok.process_packet(&pkt, &mut z, &mut findings);
        assert_eq!(p, "Matter");
        assert!(
            detail.contains("OnOff(0x0006)::On(0x01)"),
            "got detail={detail}"
        );
        let s = tr_ok.finalize();
        assert_eq!(s.matter_decrypted_packets, 1);
        assert_eq!(s.matter_tlv_decoded, 1);
        assert!(s.matter_unsupported_sublayers.is_empty());

        // Without keys, must report honest unsupported reason
        let mut tr_nokey = IoTIndustrialTracker::default();
        let (_, _) = tr_nokey.process_packet(&pkt, &mut z, &mut findings);
        let sn = tr_nokey.finalize();
        assert_eq!(sn.matter_decrypted_packets, 0);
        assert!(
            sn.matter_unsupported_sublayers
                .contains(&"matter_encrypted_session_payload_without_key".to_string())
        );

        // Verify TLV scalar/string/tag coverage
        let mut tlv_buf = vec![0x15];
        tlv_buf.extend_from_slice(&[0x20, 0x00, 0xFE]); // ctx 0 i8 = -2
        tlv_buf.extend_from_slice(&[0x25, 0x01, 0xE8, 0x03]); // ctx 1 u16 = 1000
        tlv_buf.extend_from_slice(&[0x29, 0x02]); // ctx 2 bool true
        tlv_buf.extend_from_slice(&[0x2C, 0x03, 0x02, b'h', b'i']); // ctx 3 utf8 "hi"
        tlv_buf.extend_from_slice(&[0x34, 0x04]); // ctx 4 null
        tlv_buf.extend_from_slice(&[
            0xCA, 0x01, 0x00, 0x02, 0x00, 0x03, 0x00, 0x00, 0x00, 0x80, 0x3F,
        ]); // fq6 f32 1.0
        tlv_buf.push(0x18);
        let elem = decode_matter_tlv(&tlv_buf).unwrap();
        match elem.value {
            MatterTlvValue::Struct(fields) => {
                assert_eq!(fields.len(), 6);
                assert_eq!(fields[0].value, MatterTlvValue::Signed(-2));
                assert_eq!(fields[1].value, MatterTlvValue::Unsigned(1000));
                assert_eq!(fields[2].value, MatterTlvValue::Bool(true));
                assert_eq!(fields[3].value, MatterTlvValue::Utf8("hi".into()));
                assert_eq!(fields[4].value, MatterTlvValue::Null);
                assert_eq!(fields[5].value, MatterTlvValue::Float32(1.0));
            }
            _ => panic!("expected struct"),
        }
    }

    #[test]
    fn decodes_cbor_major_types_indefinite_and_floats() {
        // Unsigned, negative, bytes, utf8, definite array
        assert_eq!(decode_cbor_payload(&[0x00]), Some(serde_json::json!(0)));
        assert_eq!(
            decode_cbor_payload(&[0x19, 0x03, 0xE8]),
            Some(serde_json::json!(1000))
        );
        assert_eq!(decode_cbor_payload(&[0x20]), Some(serde_json::json!(-1)));
        assert_eq!(
            decode_cbor_payload(&[0x42, 0xDE, 0xAD]),
            Some(serde_json::json!("h'dead'"))
        );
        // Indefinite map {"Fun": true, "Amt": -2}
        let indep_map = [
            0xBF, 0x63, b'F', b'u', b'n', 0xF5, 0x63, b'A', b'm', b't', 0x21, 0xFF,
        ];
        assert_eq!(
            decode_cbor_payload(&indep_map),
            Some(serde_json::json!({"Fun": true, "Amt": -2}))
        );
        // Indefinite array [1, 2, 3]
        assert_eq!(
            decode_cbor_payload(&[0x9F, 0x01, 0x02, 0x03, 0xFF]),
            Some(serde_json::json!([1, 2, 3]))
        );
        // Indefinite text string "strea" + "ming"
        assert_eq!(
            decode_cbor_payload(&[
                0x7F, 0x65, b's', b't', b'r', b'e', b'a', 0x64, b'm', b'i', b'n', b'g', 0xFF
            ]),
            Some(serde_json::json!("streaming"))
        );
        // Tag 0 wrapping string
        assert_eq!(
            decode_cbor_payload(&[0xC0, 0x62, b'o', b'k']),
            Some(serde_json::json!({"$tag": 0, "value": "ok"}))
        );
        // IEEE-754 f16: 1.5 (0x3E00), +Inf (0x7C00), NaN (0x7E00)
        assert_eq!(
            decode_cbor_payload(&[0xF9, 0x3E, 0x00]),
            Some(serde_json::json!(1.5))
        );
        assert_eq!(
            decode_cbor_payload(&[0xF9, 0x7C, 0x00]),
            Some(serde_json::json!("Infinity"))
        );
        assert_eq!(
            decode_cbor_payload(&[0xF9, 0x7E, 0x00]),
            Some(serde_json::json!("NaN"))
        );
        // Truncated/trailing bytes rejected
        assert!(decode_cbor_payload(&[0x9F, 0x01]).is_none());
        assert!(decode_cbor_payload(&[0x00, 0x01]).is_none());
    }

    #[test]
    fn decodes_dnp3_crc_crob_s7_cotp_szl_and_bacnet_asn1() {
        // 1. Verify IEEE 1815 / DNP3 CRC-16 vectors matching real Select frame
        assert_eq!(
            dnp3_crc16(&[0x05, 0x64, 0x1A, 0xC4, 0x03, 0x00, 0x04, 0x00]),
            0xB7C9
        );
        let chunk0 = [
            0xC1, 0xC1, 0x03, 0x0C, 0x01, 0x28, 0x01, 0x00, 0x01, 0x00, 0x03, 0x01, 0x64, 0x00,
            0x00, 0x00,
        ];
        assert_eq!(dnp3_crc16(&chunk0), 0x5E7B);
        let chunk1 = [0x64, 0x00, 0x00, 0x00, 0x00];
        assert_eq!(dnp3_crc16(&chunk1), 0x5B00);

        let mut tr = IoTIndustrialTracker::default();
        let mut z = ZigbeeTracker::default();
        let mut findings = Vec::new();
        let mk_pkt = |idx: usize, data: Vec<u8>| RawPacket {
            index: idx,
            timestamp_us: idx as u64,
            link_type: LINKTYPE_ETHERNET,
            orig_len: data.len() as u32,
            flags: 0,
            data,
        };

        // Real DNP3 Select CROB frame (header + 2 chunks)
        let mut dnp = vec![0x05, 0x64, 0x1A, 0xC4, 0x03, 0x00, 0x04, 0x00, 0xC9, 0xB7];
        dnp.extend_from_slice(&chunk0);
        dnp.extend_from_slice(&[0x7B, 0x5E]);
        dnp.extend_from_slice(&chunk1);
        dnp.extend_from_slice(&[0x00, 0x5B]);
        let (pd, dd) = tr.process_packet(
            &mk_pkt(0, wrap_tcp(64825, 20000, &dnp)),
            &mut z,
            &mut findings,
        );
        assert_eq!(pd, "DNP3");
        assert!(
            dd.contains("G12V1 CROB idx=1 LatchOn count=1 on=100 off=100 status=0"),
            "got {dd}"
        );

        // Corrupt CRC must increment dnp3_crc_failed
        let mut bad_dnp = dnp.clone();
        bad_dnp[8] ^= 0xFF;
        let _ = tr.process_packet(
            &mk_pkt(1, wrap_tcp(64825, 20000, &bad_dnp)),
            &mut z,
            &mut findings,
        );

        // 2. S7comm COTP DT multi-segment reassembly (EOT=0 then EOT=1) -> Userdata Read SZL
        let cotp_f1 = [0x03u8, 0x00, 0x00, 0x07, 0x02, 0xF0, 0x00];
        let (pc1, _) = tr.process_packet(
            &mk_pkt(2, wrap_tcp(4305, 102, &cotp_f1)),
            &mut z,
            &mut findings,
        );
        assert_eq!(pc1, "COTP");
        let s7_ud = [
            0x32u8, 0x07, 0x00, 0x00, 0x03, 0x00, 0x00, 0x08, 0x00,
            0x08, // header (param=8, data=8)
            0x00, 0x01, 0x12, 0x04, 0x11, 0x44, 0x01, 0x00, // param: Request/CPU/ReadSZL
            0xFF, 0x09, 0x00, 0x04, 0x01, 0x32, 0x00, 0x04, // data: SZL 0x0132 idx 0x0004
        ];
        let mut cotp_f2 = vec![0x03, 0x00, 0x00, (7 + s7_ud.len()) as u8, 0x02, 0xF0, 0x80];
        cotp_f2.extend_from_slice(&s7_ud);
        let (pc2, dc2) = tr.process_packet(
            &mk_pkt(3, wrap_tcp(4305, 102, &cotp_f2)),
            &mut z,
            &mut findings,
        );
        assert_eq!(pc2, "S7comm");
        assert!(
            dc2.contains("Request/CPU/ReadSZL(1) szl=0x0132:0x0004"),
            "got {dc2}"
        );

        // 3. BACnet writeProperty analog-output,101 present-value = Real(42.5)
        let f_bits = 42.5f32.to_be_bytes();
        let b_wp = wrap_udp(
            47808,
            47808,
            &[
                0x81, 0x0A, 0x00, 0x18, 0x01, 0x04, 0x00, 0x03, 0x02, 0x0F, // writeProperty
                0x0C, 0x00, 0x40, 0x00, 0x65, // ctx 0: analog-output,101
                0x19, 0x55, // ctx 1: present-value (85)
                0x3E, // open [3]
                0x44, f_bits[0], f_bits[1], f_bits[2], f_bits[3], // app Real 42.5
                0x3F,      // close [3]
            ],
        );
        let (_, db_wp) = tr.process_packet(&mk_pkt(4, b_wp), &mut z, &mut findings);
        assert!(
            db_wp.contains("analog-output,101.present-value=42.5"),
            "got {db_wp}"
        );

        // BACnet Complex-ACK CharacterString
        let mut b_ack = vec![0x81, 0x0A, 0x00, 0x18, 0x01, 0x00, 0x30, 0x01, 0x0C];
        b_ack.extend_from_slice(&[0x0C, 0x00, 0x00, 0x00, 0x01]); // analog-input,1
        b_ack.extend_from_slice(&[0x19, 0x4D]); // object-name (77)
        b_ack.extend_from_slice(&[0x3E, 0x75, 0x06, 0x00, b'S', b'e', b'n', b's', b'1', 0x3F]);
        b_ack[3] = (b_ack.len()) as u8;
        let (_, db_ack) = tr.process_packet(
            &mk_pkt(5, wrap_udp(47808, 47808, &b_ack)),
            &mut z,
            &mut findings,
        );
        assert!(
            db_ack.contains("analog-input,1.object-name=\"Sens1\""),
            "got {db_ack}"
        );

        // BACnet Error, Reject, Abort
        let b_err = wrap_udp(
            47808,
            47808,
            &[
                0x81, 0x0A, 0x00, 0x0D, 0x01, 0x00, 0x50, 0x34, 0x14, 0x91, 0x05, 0x91, 0x1A,
            ],
        );
        let (_, db_err) = tr.process_packet(&mk_pkt(6, b_err), &mut z, &mut findings);
        assert!(
            db_err.contains("Error(services:password-failure)"),
            "got {db_err}"
        );

        let b_rej = wrap_udp(
            47808,
            47808,
            &[0x81, 0x0A, 0x00, 0x09, 0x01, 0x00, 0x60, 0x3A, 0x09],
        );
        let (_, db_rej) = tr.process_packet(&mk_pkt(7, b_rej), &mut z, &mut findings);
        assert!(
            db_rej.contains("Reject(unrecognized-service)"),
            "got {db_rej}"
        );

        let b_abt = wrap_udp(
            47808,
            47808,
            &[0x81, 0x0A, 0x00, 0x09, 0x01, 0x00, 0x71, 0x01, 0x00],
        );
        let (_, db_abt) = tr.process_packet(&mk_pkt(8, b_abt), &mut z, &mut findings);
        assert!(db_abt.contains("Abort(other)"), "got {db_abt}");

        // 4. End-to-end dispatch_reassembled_udp -> CoAP POST /sensor/temp
        tr.dispatch_reassembled_udp(
            vec![super::super::zigbee_thread::ReassembledUdp {
                src_ip: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
                dst_ip: [0xFE, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
                sport: 50000,
                dport: 5683,
                payload: b"\x40\x02\x00\x09\xb6sensor\x04temp".to_vec(),
                pkt_idx: 9,
            }],
            &mut findings,
        );

        let s = tr.finalize();
        assert_eq!(s.dnp3_crc_verified, 5); // 3 good + 2 good chunks after bad header
        assert_eq!(s.dnp3_crc_failed, 1);
        assert_eq!(s.s7comm_cotp_fragments, 1);
        assert_eq!(s.s7comm_cotp_reassembled, 1);
        assert_eq!(s.s7comm_szl_ids, vec!["0x0132:0x0004"]);
        assert_eq!(s.coap_packets, 1);
        assert_eq!(s.coap_paths, vec!["/sensor/temp"]);
        assert!(s.bacnet_unsupported_sublayers.is_empty());
    }
}
