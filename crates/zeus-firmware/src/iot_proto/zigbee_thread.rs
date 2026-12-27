#![forbid(unsafe_code)]

//! Pure-Rust IEEE 802.15.4, Zigbee (`NWK`/`APS`, pure-Rust AES-128-CCM*
//! capture inspection with user-supplied or standard `ZigBeeAlliance09` test link
//! keys), and Thread (`6LoWPAN` `IPHC`/`NHC`) dissector & defensive compliance auditor.

use super::ComplianceFinding;
use super::capture::{
    LINKTYPE_IEEE802_15_4_NOFCS, LINKTYPE_IEEE802_15_4_NONASK_PHY, LINKTYPE_IEEE802_15_4_TAP,
    LINKTYPE_IEEE802_15_4_WITHFCS,
};
use crate::automotive::crypto::{Aes128, constant_time_eq};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

/// Well-known public Zigbee Alliance TC link key ("ZigBeeAlliance09") from specification docs.
pub const ZIGBEE_ALLIANCE_09_KEY: [u8; 16] = *b"ZigBeeAlliance09";

/// Pure-Rust Zigbee AES-MMO-128 Matyas-Meyer-Oseas cryptographic hash function.
pub fn aes_mmo_128(data: &[u8]) -> [u8; 16] {
    let mut padded = Vec::with_capacity(data.len() + 32);
    padded.extend_from_slice(data);
    padded.push(0x80);
    while (padded.len() % 16) != 14 {
        padded.push(0);
    }
    let bit_len = (data.len() as u64).saturating_mul(8);
    if bit_len <= u64::from(u16::MAX) {
        padded.extend_from_slice(&(bit_len as u16).to_be_bytes());
    } else {
        // Long message fallback per Zigbee Annex B.6
        while (padded.len() % 16) != 12 {
            padded.push(0);
        }
        padded.extend_from_slice(&(bit_len as u32).to_be_bytes());
    }
    let mut h = [0u8; 16];
    for &m in padded.as_chunks::<16>().0 {
        let enc = Aes128::new(&h).encrypt_block(m);
        for j in 0..16 {
            h[j] = enc[j] ^ m[j];
        }
    }
    h
}

/// Pure-Rust Zigbee HMAC-MMO-128 keyed hash used to derive Transport (`0x00`) and Load (`0x02`) keys.
pub fn hmac_mmo_128(key: &[u8; 16], data: &[u8]) -> [u8; 16] {
    let mut inner = Vec::with_capacity(16 + data.len());
    for &k in key {
        inner.push(k ^ 0x36);
    }
    inner.extend_from_slice(data);
    let inner_hash = aes_mmo_128(&inner);

    let mut outer = [0u8; 32];
    for i in 0..16 {
        outer[i] = key[i] ^ 0x5C;
    }
    outer[16..32].copy_from_slice(&inner_hash);
    aes_mmo_128(&outer)
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ZigbeeSummary {
    pub ieee802154_packets: usize,
    pub zigbee_nwk_packets: usize,
    pub zigbee_aps_packets: usize,
    pub sixlowpan_packets: usize,
    pub decrypted_packets: usize,
    pub cluster_ids: Vec<String>,
    pub profile_ids: Vec<String>,
    pub pan_ids: Vec<String>,
    #[serde(default)]
    pub zigbee_nwk_frame_types: Vec<String>,
    #[serde(default)]
    pub sixlowpan_dispatches: BTreeMap<String, usize>,
    #[serde(default)]
    pub sixlowpan_frag_tags: Vec<String>,
    #[serde(default)]
    pub sixlowpan_reassembled_datagrams: usize,
    #[serde(default)]
    pub sixlowpan_ipv6_flows: Vec<String>,
    #[serde(default)]
    pub sixlowpan_unsupported_sublayers: Vec<String>,
}

/// Completed IPv6/UDP payload extracted from 6LoWPAN (unfragmented or reassembled)
/// for upper-layer protocol dispatch (e.g., CoAP, DTLS, Matter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReassembledUdp {
    pub src_ip: [u8; 16],
    pub dst_ip: [u8; 16],
    pub sport: u16,
    pub dport: u16,
    pub payload: Vec<u8>,
    pub pkt_idx: usize,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum MacAddr {
    None,
    Short(u16),
    Ext([u8; 8]),
}

impl MacAddr {
    /// Derive RFC 4944 / RFC 6282 8-byte IPv6 Interface Identifier (IID).
    /// IEEE 802.15.4 extended 64-bit addresses are transmitted little-endian on wire;
    /// reverse to big-endian EUI-64 and toggle the Universal/Local bit (bit 1 of byte 0).
    fn to_ipv6_iid(self) -> Option<[u8; 8]> {
        match self {
            MacAddr::Ext(le_bytes) => {
                let mut iid = [
                    le_bytes[7],
                    le_bytes[6],
                    le_bytes[5],
                    le_bytes[4],
                    le_bytes[3],
                    le_bytes[2],
                    le_bytes[1],
                    le_bytes[0],
                ];
                iid[0] ^= 0x02;
                Some(iid)
            }
            MacAddr::Short(s) => {
                let be = s.to_be_bytes();
                Some([0x00, 0x00, 0x00, 0xFF, 0xFE, 0x00, be[0], be[1]])
            }
            MacAddr::None => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
struct FragKey {
    src: MacAddr,
    dst: MacAddr,
    tag: u16,
    size: u16,
}

#[derive(Clone, Debug)]
struct FragBuf {
    buf: Vec<u8>,
    received: Vec<bool>,
    received_count: usize,
    seq: u64,
}

const MAX_SIXLO_DGRAM_SIZE: usize = 2048;
const MAX_SIXLO_FRAG_ENTRIES: usize = 128;

#[derive(Default)]
pub struct ZigbeeTracker {
    pub summary: ZigbeeSummary,
    keys: Vec<([u8; 16], String)>,
    nwk_keys: Vec<([u8; 16], String)>,
    short_to_ext: BTreeMap<u16, [u8; 8]>,
    clusters: BTreeSet<String>,
    profiles: BTreeSet<String>,
    pans: BTreeSet<String>,
    nwk_frame_types: BTreeSet<String>,
    sixlowpan_dispatches: BTreeMap<String, usize>,
    sixlowpan_frag_tags: BTreeSet<String>,
    sixlowpan_ipv6_flows: BTreeSet<String>,
    sixlowpan_unsupported: BTreeSet<String>,
    frag_table: BTreeMap<FragKey, FragBuf>,
    frag_seq: u64,
    pending_udp: Vec<ReassembledUdp>,
    flagged: BTreeSet<(String, String)>,
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

pub fn is_wpan_link_type(lt: u32) -> bool {
    matches!(
        lt,
        LINKTYPE_IEEE802_15_4_WITHFCS
            | LINKTYPE_IEEE802_15_4_NONASK_PHY
            | LINKTYPE_IEEE802_15_4_NOFCS
            | LINKTYPE_IEEE802_15_4_TAP
    )
}

/// Pure-Rust AES-128-CCM* decryption with `M = 4` (32-bit MIC), `L = 2` (13-byte nonce),
/// as specified in IEEE 802.15.4 / Zigbee security suites.
pub fn aes128_ccm_star_decrypt(
    key: &[u8; 16],
    nonce: &[u8; 13],
    aad: &[u8],
    ciphertext: &[u8],
    tag4: Option<&[u8; 4]>,
) -> Option<Vec<u8>> {
    let aes = Aes128::new(key);
    let mut out = vec![0u8; ciphertext.len()];
    let mut ctr_block = [0u8; 16];
    // Flag byte for Ctr mode with L=2: 0x01
    ctr_block[0] = 0x01;
    ctr_block[1..14].copy_from_slice(nonce);

    // Decrypt S_i blocks (i = 1..)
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

    if let Some(expected_tag) = tag4 {
        // Compute CBC-MAC Tag T with L=2, M=4 -> B0[0] = 0x09 | (if aad non-empty { 0x40 } else { 0 })
        let mut b0 = [0u8; 16];
        b0[0] = if aad.is_empty() { 0x09 } else { 0x49 };
        b0[1..14].copy_from_slice(nonce);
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
        ctr_block[14..16].copy_from_slice(&0u16.to_be_bytes());
        let s0 = aes.encrypt_block(ctr_block);
        let computed = [x[0] ^ s0[0], x[1] ^ s0[1], x[2] ^ s0[2], x[3] ^ s0[3]];
        if !constant_time_eq(&computed, expected_tag) {
            return None;
        }
    }

    Some(out)
}

impl ZigbeeTracker {
    pub fn with_keys(user_keys: Vec<([u8; 16], String)>) -> Self {
        let mut keys = user_keys.clone();
        keys.push((ZIGBEE_ALLIANCE_09_KEY, "ZigBeeAlliance09".into()));
        Self {
            keys,
            nwk_keys: user_keys,
            ..Default::default()
        }
    }

    fn candidate_keys_for_id(&self, key_id: u8) -> Vec<([u8; 16], String)> {
        let mut out = Vec::new();
        if key_id == 1 {
            out.extend(self.nwk_keys.iter().cloned());
        }
        for (k, label) in &self.keys {
            let derived = match key_id {
                2 => hmac_mmo_128(k, &[0x00]),
                3 => hmac_mmo_128(k, &[0x02]),
                _ => *k,
            };
            if !out.iter().any(|(existing, _)| existing == &derived) {
                out.push((derived, label.clone()));
            }
        }
        if key_id != 1 {
            for (k, label) in &self.nwk_keys {
                if !out.iter().any(|(existing, _)| existing == k) {
                    out.push((*k, label.clone()));
                }
            }
        }
        out
    }

    fn record_transport_key(&mut self, cmd_payload: &[u8]) {
        // Transport Key payload: cmd_id(0)=0x05, key_type(1), key(2..18)
        if cmd_payload.len() >= 18 && cmd_payload[0] == 0x05 && cmd_payload[1] == 0x01 {
            let mut key = [0u8; 16];
            key.copy_from_slice(&cmd_payload[2..18]);
            if !self.nwk_keys.iter().any(|(k, _)| k == &key) {
                self.nwk_keys.push((key, "TransportKey".into()));
            }
        }
    }

    fn push_finding(
        &mut self,
        findings: &mut Vec<ComplianceFinding>,
        rule_id: &str,
        severity: &str,
        pkt_idx: usize,
        detail: String,
    ) {
        if !self.flagged.insert((rule_id.into(), detail.clone())) {
            return;
        }
        findings.push(ComplianceFinding {
            id: rule_id.into(),
            protocol: "Zigbee".into(),
            severity: severity.into(),
            packet_index: pkt_idx,
            detail,
        });
    }

    pub fn process_wpan_packet(
        &mut self,
        lt: u32,
        data: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        let payload_raw = match lt {
            LINKTYPE_IEEE802_15_4_TAP if data.len() >= 4 => {
                let hlen = usize::from(le16(data, 2).unwrap_or(4));
                data.get(hlen..).unwrap_or_default()
            }
            LINKTYPE_IEEE802_15_4_WITHFCS if data.len() >= 2 => &data[..data.len() - 2],
            _ => data,
        };
        self.dissect_mac(payload_raw, pkt_idx, findings)
    }

    /// Unwrap ZEP (ZigBee Encapsulation Protocol, UDP 17754) packet into IEEE 802.15.4 + 6LoWPAN/Zigbee.
    pub fn process_zep(
        &mut self,
        udp_payload: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        if udp_payload.len() < 16 || &udp_payload[0..2] != b"EX" {
            return None;
        }
        let ver = udp_payload[2];
        let ptype = udp_payload[3];
        if ver == 2 && ptype == 1 && udp_payload.len() >= 32 {
            let ieee_len = usize::from(udp_payload[31]);
            let frame = udp_payload
                .get(32..32usize.saturating_add(ieee_len).min(udp_payload.len()))
                .unwrap_or_default();
            if frame.len() >= 2 {
                // ZEP carries FCS by default
                return Some(self.dissect_mac(
                    &frame[..frame.len().saturating_sub(2)],
                    pkt_idx,
                    findings,
                ));
            }
        } else if ver == 1 && udp_payload.len() >= 16 {
            let ieee_len = usize::from(udp_payload[15]);
            let frame = udp_payload
                .get(16..16usize.saturating_add(ieee_len).min(udp_payload.len()))
                .unwrap_or_default();
            if frame.len() >= 2 {
                return Some(self.dissect_mac(
                    &frame[..frame.len().saturating_sub(2)],
                    pkt_idx,
                    findings,
                ));
            }
        }
        None
    }

    fn dissect_mac(
        &mut self,
        f: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.ieee802154_packets += 1;
        if f.len() < 3 {
            return ("IEEE802.15.4".into(), "short 802.15.4 frame".into());
        }
        let fcf = le16(f, 0).unwrap_or(0);
        let ftype = fcf & 0x07;
        let sec = (fcf & 0x08) != 0;
        let pan_comp = (fcf & 0x40) != 0;
        let dst_mode = (fcf >> 10) & 0x03;
        let src_mode = (fcf >> 14) & 0x03;

        let mut off = 3usize;
        let mut mac_dst = MacAddr::None;
        if dst_mode != 0 {
            if let Some(pan) = le16(f, off) {
                self.pans.insert(format!("0x{pan:04x}"));
            }
            off += 2;
            if dst_mode == 2 {
                if let Some(s) = le16(f, off) {
                    mac_dst = MacAddr::Short(s);
                }
                off += 2;
            } else if dst_mode == 3 {
                if let Some(slice) = f.get(off..off + 8) {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(slice);
                    mac_dst = MacAddr::Ext(ext);
                }
                off += 8;
            }
        }
        let mut mac_src = MacAddr::None;
        let mut mac_src_ext: Option<[u8; 8]> = None;
        if src_mode != 0 {
            if !pan_comp || dst_mode == 0 {
                if let Some(pan) = le16(f, off) {
                    self.pans.insert(format!("0x{pan:04x}"));
                }
                off += 2;
            }
            if src_mode == 2 {
                if let Some(s) = le16(f, off) {
                    mac_src = MacAddr::Short(s);
                }
                off += 2;
            } else if src_mode == 3 {
                if let Some(slice) = f.get(off..off + 8) {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(slice);
                    mac_src_ext = Some(ext);
                    mac_src = MacAddr::Ext(ext);
                }
                off += 8;
            }
        }
        if sec && off < f.len() {
            let sec_ctrl = f[off];
            let key_mode = (sec_ctrl >> 3) & 0x03;
            off += 5 + match key_mode {
                1 => 1,
                2 => 5,
                3 => 9,
                _ => 0,
            };
        }

        if off >= f.len() || ftype != 1 {
            return (
                "IEEE802.15.4".into(),
                format!("802.15.4 type={ftype} sec={sec} len={}", f.len()),
            );
        }

        let pay = &f[off..];
        if pay.is_empty() {
            return ("IEEE802.15.4".into(), "empty payload".into());
        }

        // Check RFC 4944 / RFC 6282 6LoWPAN dispatch patterns before Zigbee NWK.
        if let Some(res) = self.try_dissect_sixlowpan(pay, mac_src, mac_dst, pkt_idx) {
            return res;
        }

        // Otherwise Zigbee NWK Data/Command frame
        self.dissect_zigbee_nwk(pay, mac_src_ext, pkt_idx, findings)
    }

    /// Drain reassembled / decompressed IPv6/UDP payloads ready for upper-layer dispatch.
    pub fn take_pending_udp(&mut self) -> Vec<ReassembledUdp> {
        std::mem::take(&mut self.pending_udp)
    }

    fn is_sixlowpan_inner_dispatch(b: u8) -> bool {
        matches!(b, 0x41 | 0x42 | 0x50)
            || (b & 0xE0) == 0x60
            || (b & 0xF8) == 0xC0
            || (b & 0xF8) == 0xE0
    }

    fn record_ipv6_packet(&mut self, ipv6: &[u8], pkt_idx: usize) -> Option<String> {
        if ipv6.len() < 40 || (ipv6[0] >> 4) != 6 {
            return None;
        }
        let next_hdr = ipv6[6];
        let mut src = [0u8; 16];
        let mut dst = [0u8; 16];
        src.copy_from_slice(&ipv6[8..24]);
        dst.copy_from_slice(&ipv6[24..40]);
        let src_s = format_ipv6(&src);
        let dst_s = format_ipv6(&dst);
        if next_hdr == 17 && ipv6.len() >= 48 {
            let sport = be16(ipv6, 40).unwrap_or(0);
            let dport = be16(ipv6, 42).unwrap_or(0);
            let udp_len = usize::from(be16(ipv6, 44).unwrap_or(0));
            let pay_end = if udp_len >= 8 {
                (40 + udp_len).min(ipv6.len())
            } else {
                ipv6.len()
            };
            let payload = ipv6.get(48..pay_end).unwrap_or_default().to_vec();
            let flow = format!("{src_s}:{sport}->{dst_s}:{dport}");
            if self.sixlowpan_ipv6_flows.len() < 64 {
                self.sixlowpan_ipv6_flows.insert(flow.clone());
            }
            self.pending_udp.push(ReassembledUdp {
                src_ip: src,
                dst_ip: dst,
                sport,
                dport,
                payload,
                pkt_idx,
            });
            Some(format!("{src_s} -> {dst_s} UDP {sport}->{dport}"))
        } else {
            let flow = format!("{src_s}->{dst_s}(nh={next_hdr})");
            if self.sixlowpan_ipv6_flows.len() < 64 {
                self.sixlowpan_ipv6_flows.insert(flow);
            }
            Some(format!("{src_s} -> {dst_s} next_hdr={next_hdr}"))
        }
    }

    fn decompress_inner(
        &mut self,
        cur: &[u8],
        src_mac: MacAddr,
        dst_mac: MacAddr,
        dgram_size_hint: Option<usize>,
    ) -> (Option<Vec<u8>>, &'static str) {
        let Some(&ib) = cur.first() else {
            return (None, "none");
        };
        if ib == 0x41 {
            *self
                .sixlowpan_dispatches
                .entry("IPv6(0x41)".into())
                .or_default() += 1;
            return (Some(cur[1..].to_vec()), "IPv6(0x41)");
        }
        if ib == 0x42 {
            *self
                .sixlowpan_dispatches
                .entry("HC1(0x42)".into())
                .or_default() += 1;
            let dec = decompress_hc1(cur, src_mac, dst_mac, dgram_size_hint);
            return (dec, "HC1(0x42)");
        }
        if (ib & 0xE0) == 0x60 {
            *self.sixlowpan_dispatches.entry("IPHC".into()).or_default() += 1;
            let dec = decompress_iphc(cur, src_mac, dst_mac, dgram_size_hint);
            if dec.is_none() {
                self.sixlowpan_unsupported
                    .insert("iphc_stateful_or_unsupported_nhc".into());
            }
            return (dec, "IPHC");
        }
        (None, "other")
    }

    fn insert_frag_bytes(entry: &mut FragBuf, offset: usize, bytes: &[u8]) {
        let max_len = entry.buf.len();
        if offset >= max_len {
            return;
        }
        let end = offset.saturating_add(bytes.len()).min(max_len);
        let n = end - offset;
        entry.buf[offset..end].copy_from_slice(&bytes[..n]);
        for flag in &mut entry.received[offset..end] {
            if !*flag {
                *flag = true;
                entry.received_count += 1;
            }
        }
    }

    fn evict_oldest_frag_if_full(&mut self) {
        if self.frag_table.len() < MAX_SIXLO_FRAG_ENTRIES {
            return;
        }
        if let Some(oldest_key) = self
            .frag_table
            .iter()
            .min_by_key(|(_, v)| v.seq)
            .map(|(k, _)| *k)
        {
            self.frag_table.remove(&oldest_key);
        }
    }

    fn try_dissect_sixlowpan(
        &mut self,
        pay: &[u8],
        src_mac: MacAddr,
        dst_mac: MacAddr,
        pkt_idx: usize,
    ) -> Option<(String, String)> {
        let mut off = 0usize;
        let mut prefix_notes: Vec<&'static str> = Vec::new();

        // Optional Mesh Addressing header (10xxxxxx), only when it does not collide
        // with Zigbee NWK frame control protocol version 2 bits (`(b & 0x3C) == 0x08`).
        if let Some(&b0) = pay.get(off)
            && (b0 & 0xC0) == 0x80
            && (b0 & 0x3C) != 0x08
        {
            let v_short = (b0 & 0x20) != 0;
            let f_short = (b0 & 0x10) != 0;
            let hops = b0 & 0x0F;
            let mut mlen = 1usize;
            if hops == 0x0F {
                mlen += 1;
            }
            mlen += if v_short { 2 } else { 8 };
            mlen += if f_short { 2 } else { 8 };
            if let Some(&inner) = pay.get(off + mlen)
                && Self::is_sixlowpan_inner_dispatch(inner)
            {
                *self.sixlowpan_dispatches.entry("Mesh".into()).or_default() += 1;
                prefix_notes.push("Mesh");
                off += mlen;
            }
        }

        // Optional Broadcast header (0x50 + sequence byte).
        if pay.get(off) == Some(&0x50) && pay.len() > off + 2 {
            *self
                .sixlowpan_dispatches
                .entry("Broadcast".into())
                .or_default() += 1;
            prefix_notes.push("Broadcast");
            off += 2;
        }

        let cur = pay.get(off..)?;
        let &b = cur.first()?;

        // FRAG1 (11000xxx): 4-byte header (11-bit datagram size + 16-bit tag)
        if (b & 0xF8) == 0xC0 && cur.len() >= 4 {
            let dgram_size = (usize::from(b & 0x07) << 8) | usize::from(cur[1]);
            let dgram_tag = be16(cur, 2)?;
            self.summary.sixlowpan_packets += 1;
            *self.sixlowpan_dispatches.entry("FRAG1".into()).or_default() += 1;
            if self.sixlowpan_frag_tags.len() < 32 {
                self.sixlowpan_frag_tags
                    .insert(format!("0x{dgram_tag:04x}"));
            }
            let (decompressed, inner_label) =
                self.decompress_inner(&cur[4..], src_mac, dst_mac, Some(dgram_size));
            let mut note = String::new();
            if dgram_size > 0 && dgram_size <= MAX_SIXLO_DGRAM_SIZE {
                let key = FragKey {
                    src: src_mac,
                    dst: dst_mac,
                    tag: dgram_tag,
                    size: dgram_size as u16,
                };
                if !self.frag_table.contains_key(&key) {
                    self.evict_oldest_frag_if_full();
                    self.frag_seq = self.frag_seq.wrapping_add(1);
                    self.frag_table.insert(
                        key,
                        FragBuf {
                            buf: vec![0u8; dgram_size],
                            received: vec![false; dgram_size],
                            received_count: 0,
                            seq: self.frag_seq,
                        },
                    );
                }
                if let Some(bytes) = decompressed
                    && let Some(entry) = self.frag_table.get_mut(&key)
                {
                    Self::insert_frag_bytes(entry, 0, &bytes);
                    if entry.received_count >= dgram_size {
                        let full = entry.buf.clone();
                        self.frag_table.remove(&key);
                        self.summary.sixlowpan_reassembled_datagrams += 1;
                        if let Some(info) = self.record_ipv6_packet(&full, pkt_idx) {
                            note = format!(" reassembled[{info}]");
                        }
                    }
                }
            }
            return Some((
                "6LoWPAN".into(),
                format!(
                    "6LoWPAN-FRAG1 size={dgram_size} tag=0x{dgram_tag:04x} inner={inner_label} len={}{note}",
                    cur.len()
                ),
            ));
        }

        // FRAGN (11100xxx): 5-byte header (11-bit datagram size + 16-bit tag + 8-bit offset*8)
        if (b & 0xF8) == 0xE0 && cur.len() >= 5 {
            let dgram_size = (usize::from(b & 0x07) << 8) | usize::from(cur[1]);
            let dgram_tag = be16(cur, 2)?;
            let dgram_offset = usize::from(cur[4]) * 8;
            self.summary.sixlowpan_packets += 1;
            *self.sixlowpan_dispatches.entry("FRAGN".into()).or_default() += 1;
            if self.sixlowpan_frag_tags.len() < 32 {
                self.sixlowpan_frag_tags
                    .insert(format!("0x{dgram_tag:04x}"));
            }
            let mut note = String::new();
            if dgram_size > 0 && dgram_size <= MAX_SIXLO_DGRAM_SIZE {
                let key = FragKey {
                    src: src_mac,
                    dst: dst_mac,
                    tag: dgram_tag,
                    size: dgram_size as u16,
                };
                if !self.frag_table.contains_key(&key) {
                    self.evict_oldest_frag_if_full();
                    self.frag_seq = self.frag_seq.wrapping_add(1);
                    self.frag_table.insert(
                        key,
                        FragBuf {
                            buf: vec![0u8; dgram_size],
                            received: vec![false; dgram_size],
                            received_count: 0,
                            seq: self.frag_seq,
                        },
                    );
                }
                if let Some(entry) = self.frag_table.get_mut(&key) {
                    Self::insert_frag_bytes(entry, dgram_offset, &cur[5..]);
                    if entry.received_count >= dgram_size {
                        let full = entry.buf.clone();
                        self.frag_table.remove(&key);
                        self.summary.sixlowpan_reassembled_datagrams += 1;
                        if let Some(info) = self.record_ipv6_packet(&full, pkt_idx) {
                            note = format!(" reassembled[{info}]");
                        }
                    }
                }
            }
            return Some((
                "6LoWPAN".into(),
                format!(
                    "6LoWPAN-FRAGN size={dgram_size} tag=0x{dgram_tag:04x} off={dgram_offset} len={}{note}",
                    cur.len()
                ),
            ));
        }

        // Uncompressed IPv6 (0x41)
        if b == 0x41 {
            self.summary.sixlowpan_packets += 1;
            *self
                .sixlowpan_dispatches
                .entry("IPv6(0x41)".into())
                .or_default() += 1;
            let mut detail = if let Some(info) = self.record_ipv6_packet(&cur[1..], pkt_idx) {
                format!("6LoWPAN-IPv6 {info} len={}", cur.len())
            } else {
                format!("6LoWPAN-IPv6 len={}", cur.len())
            };
            if !prefix_notes.is_empty() {
                detail = format!("{} {detail}", prefix_notes.join("+"));
            }
            return Some(("6LoWPAN".into(), detail));
        }

        // LOWPAN_HC1 (0x42)
        if b == 0x42 {
            self.summary.sixlowpan_packets += 1;
            *self
                .sixlowpan_dispatches
                .entry("HC1(0x42)".into())
                .or_default() += 1;
            let enc = cur.get(1).copied().unwrap_or(0);
            let mut detail = if let Some(ipv6) = decompress_hc1(cur, src_mac, dst_mac, None) {
                if let Some(info) = self.record_ipv6_packet(&ipv6, pkt_idx) {
                    format!("6LoWPAN-HC1 {info} len={}", cur.len())
                } else {
                    format!("6LoWPAN-HC1 enc=0x{enc:02x} len={}", cur.len())
                }
            } else {
                format!("6LoWPAN-HC1 enc=0x{enc:02x} len={}", cur.len())
            };
            if !prefix_notes.is_empty() {
                detail = format!("{} {detail}", prefix_notes.join("+"));
            }
            return Some(("6LoWPAN".into(), detail));
        }

        // LOWPAN_IPHC (011xxxxx)
        if (b & 0xE0) == 0x60 {
            self.summary.sixlowpan_packets += 1;
            *self.sixlowpan_dispatches.entry("IPHC".into()).or_default() += 1;
            let mut detail = if let Some(ipv6) = decompress_iphc(cur, src_mac, dst_mac, None) {
                if let Some(info) = self.record_ipv6_packet(&ipv6, pkt_idx) {
                    format!("6LoWPAN-IPHC {info} len={}", cur.len())
                } else {
                    format!("6LoWPAN-IPHC len={}", cur.len())
                }
            } else {
                self.sixlowpan_unsupported
                    .insert("iphc_stateful_or_unsupported_nhc".into());
                format!("6LoWPAN-IPHC len={}", cur.len())
            };
            if !prefix_notes.is_empty() {
                detail = format!("{} {detail}", prefix_notes.join("+"));
            }
            return Some(("6LoWPAN".into(), detail));
        }

        None
    }

    fn dissect_zigbee_nwk(
        &mut self,
        nwk: &[u8],
        mac_src_ext: Option<[u8; 8]>,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        if nwk.len() < 8 {
            return ("IEEE802.15.4".into(), "short payload".into());
        }
        self.summary.zigbee_nwk_packets += 1;
        let fcf = le16(nwk, 0).unwrap_or(0);
        let nwk_type = fcf & 0x03;
        let sec = (fcf & 0x0200) != 0;
        let dst = le16(nwk, 2).unwrap_or(0);
        let src = le16(nwk, 4).unwrap_or(0);
        if self.nwk_frame_types.len() < 32 {
            let broadcast_label = match dst {
                0xFFFC => "all-devices",
                0xFFFD => "sleepies",
                0xFFFE => "all-routers",
                0xFFFF => "highest-address",
                _ => "unicast",
            };
            let frame_kind = if nwk_type == 0 { "data" } else { "command" };
            self.nwk_frame_types.insert(format!(
                "{frame_kind} type={nwk_type} sec={sec} dst=0x{dst:04x}({broadcast_label}) src=0x{src:04x}"
            ));
        }
        let mut off = 8usize;
        if (fcf & 0x0800) != 0 {
            off += 8; // destination IEEE address
        }
        if (fcf & 0x1000) != 0 {
            if let Some(slice) = nwk.get(off..off + 8) {
                let mut ext = [0u8; 8];
                ext.copy_from_slice(slice);
                self.short_to_ext.insert(src, ext);
            }
            off += 8; // source IEEE address
        }
        if (fcf & 0x0100) != 0 {
            off += 1; // multicast ctrl
        }
        if (fcf & 0x0400) != 0 && off + 2 <= nwk.len() {
            let cnt = usize::from(nwk[off]);
            off += 2 + cnt * 2;
        }
        if sec {
            if off + 5 <= nwk.len() {
                let sec_hdr_off = off;
                let sec_ctrl = nwk[sec_hdr_off];
                let fc_val = &nwk[sec_hdr_off + 1..sec_hdr_off + 5];
                let key_id = (sec_ctrl >> 3) & 0x03;
                let ext_nonce = (sec_ctrl & 0x20) != 0;
                let mut aux_len = 5usize;
                let src_ext = if ext_nonce {
                    if sec_hdr_off + aux_len + 8 <= nwk.len() {
                        let mut ext = [0u8; 8];
                        ext.copy_from_slice(&nwk[sec_hdr_off + aux_len..sec_hdr_off + aux_len + 8]);
                        self.short_to_ext.insert(src, ext);
                        aux_len += 8;
                        Some(ext)
                    } else {
                        None
                    }
                } else {
                    self.short_to_ext.get(&src).copied().or(mac_src_ext)
                };
                if key_id == 1 {
                    aux_len += 1; // key sequence number
                }
                let cipher_end = nwk.len().saturating_sub(4);
                if let Some(src64) = src_ext
                    && sec_hdr_off + aux_len <= cipher_end
                {
                    let ct = &nwk[sec_hdr_off + aux_len..cipher_end];
                    let tag: [u8; 4] = [
                        nwk[cipher_end],
                        nwk[cipher_end + 1],
                        nwk[cipher_end + 2],
                        nwk[cipher_end + 3],
                    ];
                    let mut nonce = [0u8; 13];
                    nonce[0..8].copy_from_slice(&src64);
                    nonce[8..12].copy_from_slice(fc_val);
                    nonce[12] = sec_ctrl | 0x05;
                    let mut aad = nwk[..sec_hdr_off + aux_len].to_vec();
                    aad[sec_hdr_off] |= 0x05;
                    let cands = self.candidate_keys_for_id(key_id);
                    for (k, label) in &cands {
                        if let Some(pt) = aes128_ccm_star_decrypt(k, &nonce, &aad, ct, Some(&tag)) {
                            self.summary.decrypted_packets += 1;
                            if nwk_type == 0 {
                                return self.dissect_zigbee_aps(&pt, src, pkt_idx, findings);
                            }
                            let cmd_id = pt.first().copied().unwrap_or(0);
                            return (
                                "Zigbee_NWK".into(),
                                format!(
                                    "NWK Cmd decrypted({label}) cmd=0x{cmd_id:02x} dst=0x{dst:04x} src=0x{src:04x}"
                                ),
                            );
                        }
                    }
                }
            }
            return (
                "Zigbee_NWK".into(),
                format!("NWK encrypted dst=0x{dst:04x} src=0x{src:04x}"),
            );
        }
        if nwk_type != 0 || off >= nwk.len() {
            return (
                "Zigbee_NWK".into(),
                format!("NWK cmd dst=0x{dst:04x} src=0x{src:04x}"),
            );
        }

        self.dissect_zigbee_aps(&nwk[off..], src, pkt_idx, findings)
    }

    fn dissect_zigbee_aps(
        &mut self,
        aps: &[u8],
        nwk_src: u16,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        if aps.len() < 2 {
            return ("Zigbee_NWK".into(), "short APS".into());
        }
        self.summary.zigbee_aps_packets += 1;
        let fc = aps[0];
        let aps_type = fc & 0x03;
        let delivery = (fc >> 2) & 0x03;
        let sec = (fc & 0x20) != 0;

        let mut off = 1usize;
        if aps_type == 0 {
            // Data frame: dst_ep(1)?, group(2)?, cluster(2), profile(2), src_ep(1)?, counter(1)
            if delivery == 3 {
                off += 2; // group addr
            } else {
                off += 1; // dst endpoint
            }
            if off + 4 <= aps.len() {
                let cluster = le16(aps, off).unwrap_or(0);
                let profile = le16(aps, off + 2).unwrap_or(0);
                self.clusters.insert(format!("0x{cluster:04x}"));
                self.profiles.insert(format!("0x{profile:04x}"));
                let app_off = off + 4 + if delivery == 3 { 1 } else { 2 };
                // Learn short<->IEEE address from ZDP Device Announcement (profile=0x0000, cluster=0x0013)
                if profile == 0x0000
                    && cluster == 0x0013
                    && aps.len() >= app_off + 11
                    && let Some(sa) = le16(aps, app_off + 1)
                {
                    let mut ext = [0u8; 8];
                    ext.copy_from_slice(&aps[app_off + 3..app_off + 11]);
                    self.short_to_ext.insert(sa, ext);
                }
                return (
                    "Zigbee_APS".into(),
                    format!("APS Data cluster=0x{cluster:04x} profile=0x{profile:04x} sec={sec}"),
                );
            }
        } else if aps_type == 1 {
            // Command frame
            off += 1; // counter
            if sec && off + 5 <= aps.len() {
                let sec_hdr_off = off;
                let sec_ctrl = aps[sec_hdr_off];
                let fc_val = &aps[sec_hdr_off + 1..sec_hdr_off + 5];
                let mut aux_len = 5usize;
                let key_id = (sec_ctrl >> 3) & 0x03;
                let ext_nonce = (sec_ctrl & 0x20) != 0;
                let src_ext = if ext_nonce {
                    if sec_hdr_off + aux_len + 8 <= aps.len() {
                        let mut ext = [0u8; 8];
                        ext.copy_from_slice(&aps[sec_hdr_off + aux_len..sec_hdr_off + aux_len + 8]);
                        self.short_to_ext.insert(nwk_src, ext);
                        aux_len += 8;
                        Some(ext)
                    } else {
                        None
                    }
                } else {
                    self.short_to_ext.get(&nwk_src).copied()
                };
                if key_id == 1 {
                    aux_len += 1; // key seq (Network Key only)
                }
                let cipher_end = aps.len().saturating_sub(4);
                if let Some(src64) = src_ext
                    && sec_hdr_off + aux_len <= cipher_end
                {
                    let ct = &aps[sec_hdr_off + aux_len..cipher_end];
                    let tag: [u8; 4] = [
                        aps[cipher_end],
                        aps[cipher_end + 1],
                        aps[cipher_end + 2],
                        aps[cipher_end + 3],
                    ];
                    let mut nonce = [0u8; 13];
                    nonce[0..8].copy_from_slice(&src64);
                    nonce[8..12].copy_from_slice(fc_val);
                    nonce[12] = sec_ctrl | 0x05;
                    let mut aad = aps[..sec_hdr_off + aux_len].to_vec();
                    aad[sec_hdr_off] |= 0x05;
                    let cands = self.candidate_keys_for_id(key_id);
                    let mut decrypted = None;
                    for (k, label) in &cands {
                        if let Some(pt) = aes128_ccm_star_decrypt(k, &nonce, &aad, ct, Some(&tag)) {
                            decrypted = Some((label.clone(), pt));
                            break;
                        }
                    }
                    if let Some((label, pt)) = decrypted {
                        self.summary.decrypted_packets += 1;
                        let cmd_id = pt.first().copied().unwrap_or(0);
                        self.record_transport_key(&pt);
                        if cmd_id == 0x05 {
                            self.push_finding(
                                findings,
                                "ZIGBEE_CLEARTEXT_KEY_TRANSPORT",
                                "high",
                                pkt_idx,
                                format!("Zigbee APS Transport Key encrypted under default/known link key '{label}'"),
                            );
                        }
                        return (
                            "Zigbee_APS".into(),
                            format!("APS Cmd decrypted({label}) cmd=0x{cmd_id:02x}"),
                        );
                    }
                }
            } else if off < aps.len() {
                let cmd_id = aps[off];
                self.record_transport_key(&aps[off..]);
                if cmd_id == 0x05 {
                    self.push_finding(
                        findings,
                        "ZIGBEE_CLEARTEXT_KEY_TRANSPORT",
                        "high",
                        pkt_idx,
                        "Unencrypted Zigbee APS Transport Key (cmd 0x05) frame".into(),
                    );
                }
                return ("Zigbee_APS".into(), format!("APS Cmd id=0x{cmd_id:02x}"));
            }
        }
        (
            "Zigbee_APS".into(),
            format!("APS type={aps_type} sec={sec}"),
        )
    }

    pub fn finalize(mut self) -> ZigbeeSummary {
        self.summary.cluster_ids = self.clusters.into_iter().collect();
        self.summary.profile_ids = self.profiles.into_iter().collect();
        self.summary.pan_ids = self.pans.into_iter().collect();
        self.summary.zigbee_nwk_frame_types = self.nwk_frame_types.into_iter().collect();
        self.summary.sixlowpan_dispatches = self.sixlowpan_dispatches;
        self.summary.sixlowpan_frag_tags = self.sixlowpan_frag_tags.into_iter().collect();
        self.summary.sixlowpan_ipv6_flows = self.sixlowpan_ipv6_flows.into_iter().collect();
        self.summary.sixlowpan_unsupported_sublayers =
            self.sixlowpan_unsupported.into_iter().collect();
        self.summary
    }
}

fn format_ipv6(addr: &[u8; 16]) -> String {
    std::net::Ipv6Addr::from(*addr).to_string()
}

/// RFC 4944 Section 10: Decompress LOWPAN_HC1 (`0x42`) + optional HC_UDP (`HC2`).
fn decompress_hc1(
    cur: &[u8],
    src_mac: MacAddr,
    dst_mac: MacAddr,
    dgram_size_hint: Option<usize>,
) -> Option<Vec<u8>> {
    if cur.len() < 3 || cur[0] != 0x42 {
        return None;
    }
    let hc1_enc = cur[1];
    let mut off = 2usize;
    let hc_udp = if (hc1_enc & 0x01) != 0 {
        let b = *cur.get(off)?;
        off += 1;
        Some(b)
    } else {
        None
    };
    let hop_limit = *cur.get(off)?;
    off += 1;

    let mut tc_fl = [0u8; 4];
    tc_fl[0] = 0x60;
    if (hc1_enc & 0x08) == 0 {
        let s = cur.get(off..off + 4)?;
        tc_fl[0] = 0x60 | (s[0] >> 4);
        tc_fl[1] = (s[0] << 4) | (s[1] >> 4);
        tc_fl[2] = (s[1] << 4) | (s[2] >> 4);
        tc_fl[3] = (s[2] << 4) | (s[3] >> 4);
        off += 4;
    }
    let next_hdr = match (hc1_enc >> 1) & 0x03 {
        1 => 17u8, // UDP
        2 => 58u8, // ICMPv6
        3 => 6u8,  // TCP
        _ => {
            let nh = *cur.get(off)?;
            off += 1;
            nh
        }
    };

    let mut src_ip = [0u8; 16];
    if (hc1_enc & 0x80) != 0 {
        src_ip[0] = 0xFE;
        src_ip[1] = 0x80;
    } else {
        src_ip[0..8].copy_from_slice(cur.get(off..off + 8)?);
        off += 8;
    }
    if (hc1_enc & 0x40) != 0 {
        src_ip[8..16].copy_from_slice(&src_mac.to_ipv6_iid()?);
    } else {
        src_ip[8..16].copy_from_slice(cur.get(off..off + 8)?);
        off += 8;
    }

    let mut dst_ip = [0u8; 16];
    if (hc1_enc & 0x20) != 0 {
        dst_ip[0] = 0xFE;
        dst_ip[1] = 0x80;
    } else {
        dst_ip[0..8].copy_from_slice(cur.get(off..off + 8)?);
        off += 8;
    }
    if (hc1_enc & 0x10) != 0 {
        dst_ip[8..16].copy_from_slice(&dst_mac.to_ipv6_iid()?);
    } else {
        dst_ip[8..16].copy_from_slice(cur.get(off..off + 8)?);
        off += 8;
    }

    let l4_bytes = if next_hdr == 17
        && let Some(hc2) = hc_udp
    {
        let sp_comp = (hc2 & 0x80) != 0;
        let dp_comp = (hc2 & 0x40) != 0;
        let len_comp = (hc2 & 0x20) != 0;
        let sport: u16;
        let dport: u16;
        let checksum: u16;
        let mut udp_len_inline = None;
        if sp_comp && dp_comp {
            let pbyte = *cur.get(off)?;
            off += 1;
            sport = 0xF0B0 | u16::from(pbyte >> 4);
            dport = 0xF0B0 | u16::from(pbyte & 0x0F);
            if !len_comp {
                udp_len_inline = Some(be16(cur, off)?);
                off += 2;
            }
            checksum = be16(cur, off)?;
            off += 2;
        } else if !sp_comp && dp_comp {
            sport = be16(cur, off)?;
            off += 2;
            if !len_comp {
                udp_len_inline = Some(be16(cur, off)?);
                off += 2;
            }
            // RFC 4944 bit-packed 4-bit compressed dst port + 16-bit checksum (+ 4-bit pad)
            let b3 = cur.get(off..off + 3)?;
            off += 3;
            dport = 0xF0B0 | u16::from(b3[0] >> 4);
            checksum = u16::from_be_bytes([
                ((b3[0] & 0x0F) << 4) | (b3[1] >> 4),
                ((b3[1] & 0x0F) << 4) | (b3[2] >> 4),
            ]);
        } else if sp_comp && !dp_comp {
            let b3 = cur.get(off..off + 3)?;
            off += 3;
            sport = 0xF0B0 | u16::from(b3[0] >> 4);
            dport = u16::from_be_bytes([
                ((b3[0] & 0x0F) << 4) | (b3[1] >> 4),
                ((b3[1] & 0x0F) << 4) | (b3[2] >> 4),
            ]);
            if !len_comp {
                udp_len_inline = Some(be16(cur, off)?);
                off += 2;
            }
            checksum = be16(cur, off)?;
            off += 2;
        } else {
            sport = be16(cur, off)?;
            dport = be16(cur, off + 2)?;
            off += 4;
            if !len_comp {
                udp_len_inline = Some(be16(cur, off)?);
                off += 2;
            }
            checksum = be16(cur, off)?;
            off += 2;
        }
        let payload = cur.get(off..).unwrap_or_default();
        let ulen = udp_len_inline.unwrap_or_else(|| {
            dgram_size_hint
                .and_then(|d| d.checked_sub(40))
                .unwrap_or(8 + payload.len()) as u16
        });
        let mut l4 = Vec::with_capacity(8 + payload.len());
        l4.extend_from_slice(&sport.to_be_bytes());
        l4.extend_from_slice(&dport.to_be_bytes());
        l4.extend_from_slice(&ulen.to_be_bytes());
        l4.extend_from_slice(&checksum.to_be_bytes());
        l4.extend_from_slice(payload);
        l4
    } else {
        cur.get(off..).unwrap_or_default().to_vec()
    };

    let plen = dgram_size_hint
        .and_then(|d| d.checked_sub(40))
        .unwrap_or(l4_bytes.len()) as u16;
    let mut out = Vec::with_capacity(40 + l4_bytes.len());
    out.extend_from_slice(&tc_fl);
    out.extend_from_slice(&plen.to_be_bytes());
    out.push(next_hdr);
    out.push(hop_limit);
    out.extend_from_slice(&src_ip);
    out.extend_from_slice(&dst_ip);
    out.extend_from_slice(&l4_bytes);
    Some(out)
}

/// RFC 6282: Decompress LOWPAN_IPHC (`011xxxxx`) + LOWPAN_NHC UDP (`11110xxx`).
fn decompress_iphc(
    cur: &[u8],
    src_mac: MacAddr,
    dst_mac: MacAddr,
    dgram_size_hint: Option<usize>,
) -> Option<Vec<u8>> {
    if cur.len() < 2 || (cur[0] & 0xE0) != 0x60 {
        return None;
    }
    let b0 = cur[0];
    let b1 = cur[1];
    let tf = (b0 >> 3) & 0x03;
    let nh_comp = (b0 & 0x04) != 0;
    let hlim_mode = b0 & 0x03;
    let cid = (b1 & 0x80) != 0;
    let sac = (b1 & 0x40) != 0;
    let sam = (b1 >> 4) & 0x03;
    let mcast = (b1 & 0x08) != 0;
    let dac = (b1 & 0x04) != 0;
    let dam = b1 & 0x03;

    // Stateful context IDs require external context tables not carried in packet.
    if cid || sac || dac {
        return None;
    }

    let mut off = 2usize;
    let mut tc_fl = [0u8; 4];
    tc_fl[0] = 0x60;
    match tf {
        0 => {
            let s = cur.get(off..off + 4)?;
            tc_fl[0] = 0x60 | (s[0] >> 4);
            tc_fl[1] = (s[0] << 4) | (s[1] >> 4);
            tc_fl[2] = (s[1] << 4) | (s[2] >> 4);
            tc_fl[3] = (s[2] << 4) | (s[3] >> 4);
            off += 4;
        }
        1 => {
            let s = cur.get(off..off + 3)?;
            let ecn = s[0] >> 6;
            let fl0 = s[0] & 0x0F;
            tc_fl[0] = 0x60;
            tc_fl[1] = (ecn << 4) | fl0;
            tc_fl[2] = s[1];
            tc_fl[3] = s[2];
            off += 3;
        }
        2 => {
            let d = *cur.get(off)?;
            tc_fl[0] = 0x60 | (d >> 4);
            tc_fl[1] = d << 4;
            off += 1;
        }
        _ => {}
    }

    let mut next_hdr = if !nh_comp {
        let nh = *cur.get(off)?;
        off += 1;
        nh
    } else {
        0u8
    };

    let hop_limit = match hlim_mode {
        0 => {
            let h = *cur.get(off)?;
            off += 1;
            h
        }
        1 => 1,
        2 => 64,
        _ => 255,
    };

    let mut src_ip = [0u8; 16];
    match sam {
        0 => {
            src_ip.copy_from_slice(cur.get(off..off + 16)?);
            off += 16;
        }
        1 => {
            src_ip[0] = 0xFE;
            src_ip[1] = 0x80;
            src_ip[8..16].copy_from_slice(cur.get(off..off + 8)?);
            off += 8;
        }
        2 => {
            src_ip[0] = 0xFE;
            src_ip[1] = 0x80;
            src_ip[11] = 0xFF;
            src_ip[12] = 0xFE;
            src_ip[14..16].copy_from_slice(cur.get(off..off + 2)?);
            off += 2;
        }
        _ => {
            src_ip[0] = 0xFE;
            src_ip[1] = 0x80;
            src_ip[8..16].copy_from_slice(&src_mac.to_ipv6_iid()?);
        }
    }

    let mut dst_ip = [0u8; 16];
    if mcast {
        match dam {
            0 => {
                dst_ip.copy_from_slice(cur.get(off..off + 16)?);
                off += 16;
            }
            1 => {
                let s = cur.get(off..off + 6)?;
                dst_ip[0] = 0xFF;
                dst_ip[1] = s[0];
                dst_ip[11..16].copy_from_slice(&s[1..6]);
                off += 6;
            }
            2 => {
                let s = cur.get(off..off + 4)?;
                dst_ip[0] = 0xFF;
                dst_ip[1] = s[0];
                dst_ip[13..16].copy_from_slice(&s[1..4]);
                off += 4;
            }
            _ => {
                let g = *cur.get(off)?;
                dst_ip[0] = 0xFF;
                dst_ip[1] = 0x02;
                dst_ip[15] = g;
                off += 1;
            }
        }
    } else {
        match dam {
            0 => {
                dst_ip.copy_from_slice(cur.get(off..off + 16)?);
                off += 16;
            }
            1 => {
                dst_ip[0] = 0xFE;
                dst_ip[1] = 0x80;
                dst_ip[8..16].copy_from_slice(cur.get(off..off + 8)?);
                off += 8;
            }
            2 => {
                dst_ip[0] = 0xFE;
                dst_ip[1] = 0x80;
                dst_ip[11] = 0xFF;
                dst_ip[12] = 0xFE;
                dst_ip[14..16].copy_from_slice(cur.get(off..off + 2)?);
                off += 2;
            }
            _ => {
                dst_ip[0] = 0xFE;
                dst_ip[1] = 0x80;
                dst_ip[8..16].copy_from_slice(&dst_mac.to_ipv6_iid()?);
            }
        }
    }

    let l4_bytes = if nh_comp {
        let &nhc = cur.get(off)?;
        if (nhc & 0xF8) == 0xF0 {
            next_hdr = 17;
            off += 1;
            let cksum_elided = (nhc & 0x04) != 0;
            let p_mode = nhc & 0x03;
            let (sport, dport) = match p_mode {
                0 => {
                    let s = be16(cur, off)?;
                    let d = be16(cur, off + 2)?;
                    off += 4;
                    (s, d)
                }
                1 => {
                    let s = be16(cur, off)?;
                    let d = 0xF000 | u16::from(*cur.get(off + 2)?);
                    off += 3;
                    (s, d)
                }
                2 => {
                    let s = 0xF000 | u16::from(*cur.get(off)?);
                    let d = be16(cur, off + 1)?;
                    off += 3;
                    (s, d)
                }
                _ => {
                    let p = *cur.get(off)?;
                    off += 1;
                    (0xF0B0 | u16::from(p >> 4), 0xF0B0 | u16::from(p & 0x0F))
                }
            };
            let checksum = if cksum_elided {
                0u16
            } else {
                let c = be16(cur, off)?;
                off += 2;
                c
            };
            let payload = cur.get(off..).unwrap_or_default();
            let ulen = dgram_size_hint
                .and_then(|d| d.checked_sub(40))
                .unwrap_or(8 + payload.len()) as u16;
            let mut l4 = Vec::with_capacity(8 + payload.len());
            l4.extend_from_slice(&sport.to_be_bytes());
            l4.extend_from_slice(&dport.to_be_bytes());
            l4.extend_from_slice(&ulen.to_be_bytes());
            l4.extend_from_slice(&checksum.to_be_bytes());
            l4.extend_from_slice(payload);
            l4
        } else {
            return None;
        }
    } else {
        cur.get(off..).unwrap_or_default().to_vec()
    };

    let plen = dgram_size_hint
        .and_then(|d| d.checked_sub(40))
        .unwrap_or(l4_bytes.len()) as u16;
    let mut out = Vec::with_capacity(40 + l4_bytes.len());
    out.extend_from_slice(&tc_fl);
    out.extend_from_slice(&plen.to_be_bytes());
    out.push(next_hdr);
    out.push(hop_limit);
    out.extend_from_slice(&src_ip);
    out.extend_from_slice(&dst_ip);
    out.extend_from_slice(&l4_bytes);
    Some(out)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_802154_6lowpan_and_ccm_star_roundtrip() {
        let mut tr = ZigbeeTracker::with_keys(Vec::new());
        let mut findings = Vec::new();
        // 802.15.4 data frame wrapping 6LoWPAN IPHC (0x7A ...)
        let wpan = [
            0x41, 0x88, 0x01, 0xCD, 0xAB, 0xFF, 0xFF, 0x01, 0x00, // MAC header
            0x7A, 0x33, 0x01, 0x02, // 6LoWPAN IPHC
        ];
        let (p, _) = tr.process_wpan_packet(LINKTYPE_IEEE802_15_4_NOFCS, &wpan, 0, &mut findings);
        assert_eq!(p, "6LoWPAN");

        // Unencrypted APS Transport Key (0x05) -> flags ZIGBEE_CLEARTEXT_KEY_TRANSPORT
        let zbee_unenc = [
            0x41, 0x88, 0x02, 0xCD, 0xAB, 0xFF, 0xFF, 0x01, 0x00, // MAC
            0x08, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x1E, 0x01, // NWK data (fcf=0x0008 LE)
            0x01, 0x01, 0x05, 0x01, // APS Cmd Transport Key (0x05)
        ];
        let (pz, _) =
            tr.process_wpan_packet(LINKTYPE_IEEE802_15_4_NOFCS, &zbee_unenc, 1, &mut findings);
        assert_eq!(pz, "Zigbee_APS");
        assert!(
            findings
                .iter()
                .any(|f| f.id == "ZIGBEE_CLEARTEXT_KEY_TRANSPORT")
        );

        // Verify AES-128-CCM* decrypt matches ZigBeeAlliance09 self-encrypted payload
        let aes = Aes128::new(&ZIGBEE_ALLIANCE_09_KEY);
        let nonce = [1u8; 13];
        let plain = b"\x05\x01ZigbeeTest";
        let mut ctr = [0u8; 16];
        ctr[0] = 0x01;
        ctr[1..14].copy_from_slice(&nonce);
        ctr[14..16].copy_from_slice(&1u16.to_be_bytes());
        let s1 = aes.encrypt_block(ctr);
        let ct: Vec<u8> = plain.iter().enumerate().map(|(i, &b)| b ^ s1[i]).collect();
        let dec = aes128_ccm_star_decrypt(&ZIGBEE_ALLIANCE_09_KEY, &nonce, &[], &ct, None).unwrap();
        assert_eq!(dec, plain);

        // Verify Zigbee HMAC-MMO-128 Key-Transport derivation vector for "ZigBeeAlliance09"
        let tk_key = hmac_mmo_128(&ZIGBEE_ALLIANCE_09_KEY, &[0x00]);
        assert_eq!(
            tk_key,
            [
                0x4b, 0xab, 0x0f, 0x17, 0x3e, 0x14, 0x34, 0xa2, 0xd5, 0x72, 0xe1, 0xc1, 0xef, 0x47,
                0x87, 0x82
            ]
        );

        // Helper to encrypt+tag CCM* frame for end-to-end APS TransportKey -> NWK decrypt test
        let encrypt_ccm_star = |k: &[u8; 16], nonce: &[u8; 13], aad: &[u8], pt: &[u8]| -> Vec<u8> {
            let aes = Aes128::new(k);
            let mut b0 = [0u8; 16];
            b0[0] = 0x49;
            b0[1..14].copy_from_slice(nonce);
            b0[14..16].copy_from_slice(&(pt.len() as u16).to_be_bytes());
            let mut x = aes.encrypt_block(b0);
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
            for chunk in pt.chunks(16) {
                for (j, &b) in chunk.iter().enumerate() {
                    x[j] ^= b;
                }
                x = aes.encrypt_block(x);
            }
            let mut ctr = [0u8; 16];
            ctr[0] = 0x01;
            ctr[1..14].copy_from_slice(nonce);
            let s0 = aes.encrypt_block(ctr);
            let tag = [x[0] ^ s0[0], x[1] ^ s0[1], x[2] ^ s0[2], x[3] ^ s0[3]];
            let mut out = Vec::new();
            let mut off = 0usize;
            let mut c = 1u16;
            while off < pt.len() {
                ctr[14..16].copy_from_slice(&c.to_be_bytes());
                let s = aes.encrypt_block(ctr);
                let take = (pt.len() - off).min(16);
                for j in 0..take {
                    out.push(pt[off + j] ^ s[j]);
                }
                off += take;
                c += 1;
            }
            out.extend_from_slice(&tag);
            out
        };

        let mut z2 = ZigbeeTracker::with_keys(Vec::new());
        let mut f2 = Vec::new();
        let fresh_nwk_key = [0x99u8; 16];
        let src_ext = [0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08];
        // Frame 1: APS TransportKey encrypted with ZigBeeAlliance09 Key-Transport (key_id=2)
        let mut aps_hdr = vec![0x21, 0x01, 0x30, 1, 0, 0, 0];
        aps_hdr.extend_from_slice(&src_ext);
        let mut aps_aad = aps_hdr.clone();
        aps_aad[2] |= 0x05;
        let mut aps_nonce = [0u8; 13];
        aps_nonce[0..8].copy_from_slice(&src_ext);
        aps_nonce[8..12].copy_from_slice(&[1, 0, 0, 0]);
        aps_nonce[12] = 0x35;
        let mut tk_pt = vec![0x05, 0x01];
        tk_pt.extend_from_slice(&fresh_nwk_key);
        let aps_body = encrypt_ccm_star(&tk_key, &aps_nonce, &aps_aad, &tk_pt);
        let mut frame1 = vec![
            0x41, 0x88, 0x01, 0x34, 0x12, 0x02, 0x00, 0x00, 0x00, // MAC
            0x08, 0x00, 0x02, 0x00, 0x00, 0x00, 0x1E, 0x01, // NWK unencrypted data
        ];
        frame1.extend_from_slice(&aps_hdr);
        frame1.extend_from_slice(&aps_body);
        let (p1, _) = z2.process_wpan_packet(LINKTYPE_IEEE802_15_4_NOFCS, &frame1, 0, &mut f2);
        assert_eq!(p1, "Zigbee_APS");

        // Frame 2: NWK-encrypted Data wrapping APS Data (cluster=0x0006, profile=0x0104) under fresh_nwk_key
        let mut nwk_hdr = vec![
            0x08, 0x02, 0xFF, 0xFF, 0x02, 0x00, 0x1E, 0x02, 0x28, 2, 0, 0, 0,
        ];
        nwk_hdr.extend_from_slice(&src_ext);
        nwk_hdr.push(0x00); // key_seq
        let mut nwk_aad = nwk_hdr.clone();
        nwk_aad[8] |= 0x05;
        let mut nwk_nonce = [0u8; 13];
        nwk_nonce[0..8].copy_from_slice(&src_ext);
        nwk_nonce[8..12].copy_from_slice(&[2, 0, 0, 0]);
        nwk_nonce[12] = 0x2D;
        let aps_data_pt = [0x00, 0x01, 0x06, 0x00, 0x04, 0x01, 0x01, 0x01];
        let nwk_body = encrypt_ccm_star(&fresh_nwk_key, &nwk_nonce, &nwk_aad, &aps_data_pt);
        let mut frame2 = vec![0x41, 0x88, 0x02, 0x34, 0x12, 0xFF, 0xFF, 0x02, 0x00];
        frame2.extend_from_slice(&nwk_hdr);
        frame2.extend_from_slice(&nwk_body);
        let (p2, _) = z2.process_wpan_packet(LINKTYPE_IEEE802_15_4_NOFCS, &frame2, 1, &mut f2);
        assert_eq!(p2, "Zigbee_APS");
        let summary2 = z2.finalize();
        assert_eq!(summary2.decrypted_packets, 2);
        assert_eq!(summary2.cluster_ids, vec!["0x0006"]);
        assert_eq!(summary2.profile_ids, vec!["0x0104"]);
        assert!(f2.iter().any(|f| f.id == "ZIGBEE_CLEARTEXT_KEY_TRANSPORT"));
    }

    #[test]
    fn parses_zep_and_6lowpan_fragments_without_zigbee_collision() {
        let mut z = ZigbeeTracker::with_keys(Vec::new());
        let mut findings = Vec::new();

        // Build a minimal 802.15.4 data frame wrapping a payload, inside ZEP v2 header.
        let wrap_zep_v2 = |pay: &[u8]| -> Vec<u8> {
            let mut mac = vec![0x41, 0x88, 0x05, 0xCD, 0xAB, 0xFF, 0xFF, 0x01, 0x00];
            mac.extend_from_slice(pay);
            mac.extend_from_slice(&[0x00, 0x00]); // FCS
            let mut zep = vec![0u8; 32];
            zep[0..2].copy_from_slice(b"EX");
            zep[2] = 2; // version 2
            zep[3] = 1; // data packet
            zep[31] = mac.len() as u8;
            zep.extend_from_slice(&mac);
            zep
        };

        // Uncompressed IPv6 (0x41) carrying UDP 1025->61617
        let mut ipv6 = vec![0x41, 0x60, 0x00, 0x00, 0x00, 0x00, 0x08, 17, 64];
        ipv6.resize(41, 0);
        ipv6.extend_from_slice(&1025u16.to_be_bytes());
        ipv6.extend_from_slice(&61617u16.to_be_bytes());
        ipv6.extend_from_slice(&[0, 8, 0, 0]);
        let (p1, d1) = z
            .process_zep(&wrap_zep_v2(&ipv6), 0, &mut findings)
            .unwrap();
        assert_eq!(p1, "6LoWPAN");
        assert!(d1.contains("UDP 1025->61617"), "got {d1}");

        // HC1 (0x42)
        let (p2, _) = z
            .process_zep(&wrap_zep_v2(&[0x42, 0xFA, 0x10]), 1, &mut findings)
            .unwrap();
        assert_eq!(p2, "6LoWPAN");

        // FRAG1 (0xC1 0x09 = size 265, tag 0x0002, inner HC1 0x42)
        let (p3, d3) = z
            .process_zep(
                &wrap_zep_v2(&[0xC1, 0x09, 0x00, 0x02, 0x42, 0xFA]),
                2,
                &mut findings,
            )
            .unwrap();
        assert_eq!(p3, "6LoWPAN");
        assert!(
            d3.contains("FRAG1 size=265 tag=0x0002 inner=HC1(0x42)"),
            "got {d3}"
        );

        // FRAGN (0xE1 0x09 = size 265, tag 0x0002, offset 12*8=96)
        let (p4, d4) = z
            .process_zep(
                &wrap_zep_v2(&[0xE1, 0x09, 0x00, 0x02, 12, 0xAA, 0xBB]),
                3,
                &mut findings,
            )
            .unwrap();
        assert_eq!(p4, "6LoWPAN");
        assert!(d4.contains("FRAGN size=265 tag=0x0002 off=96"), "got {d4}");

        // Ensure Zigbee NWK frame starting with 0x08 does NOT trigger 6LoWPAN
        let (p5, _) = z
            .process_zep(
                &wrap_zep_v2(&[0x08, 0x00, 0xFF, 0xFF, 0x00, 0x00, 0x1E, 0x01]),
                4,
                &mut findings,
            )
            .unwrap();
        assert_eq!(p5, "Zigbee_NWK");

        let s = z.finalize();
        assert_eq!(s.sixlowpan_packets, 4);
        assert_eq!(s.zigbee_nwk_packets, 1);
        assert_eq!(s.sixlowpan_dispatches.get("IPv6(0x41)"), Some(&1));
        assert_eq!(s.sixlowpan_dispatches.get("HC1(0x42)"), Some(&2));
        assert_eq!(s.sixlowpan_dispatches.get("FRAG1"), Some(&1));
        assert_eq!(s.sixlowpan_dispatches.get("FRAGN"), Some(&1));
        assert_eq!(s.sixlowpan_frag_tags, vec!["0x0002"]);
        assert!(s.sixlowpan_unsupported_sublayers.is_empty());
    }

    #[test]
    fn reassembles_6lowpan_hc1_and_iphc_nhc_udp_fragments() {
        let mut z = ZigbeeTracker::with_keys(Vec::new());
        let mut findings = Vec::new();
        let make_frame = |pay: &[u8]| -> Vec<u8> {
            let mut mac = vec![
                0x41, 0xCC, 0x01, 0xFF, 0xFF, // FCF + seq + dst pan
                0x8A, 0x18, 0x00, 0xFF, 0xFF, 0xDA, 0x1C, 0x00, // dst ext (LE)
                0x88, 0x18, 0x00, 0xFF, 0xFF, 0xDA, 0x1C, 0x00, // src ext (LE)
            ];
            mac.extend_from_slice(pay);
            mac
        };

        // 1. Unfragmented HC1+HC_UDP with RFC 4944 bit-packed dst port (0xF0B1) + checksum (0xF88C)
        let hc1 = [
            0x42, 0xFB, 0x60, 0x40, 0x04, 0x01, 0x1F, 0x88, 0xC0, b'H', b'i',
        ];
        let (_, d_hc1) = z.process_wpan_packet(
            LINKTYPE_IEEE802_15_4_NOFCS,
            &make_frame(&hc1),
            0,
            &mut findings,
        );
        assert!(
            d_hc1.contains("fe80::21c:daff:ff00:1888 -> fe80::21c:daff:ff00:188a UDP 1025->61617"),
            "got {d_hc1}"
        );
        let u1 = z.take_pending_udp();
        assert_eq!(u1.len(), 1);
        assert_eq!(u1[0].sport, 1025);
        assert_eq!(u1[0].dport, 61617);
        assert_eq!(u1[0].payload, b"Hi");

        // 2. Fragmented IPHC + NHC UDP carrying CoAP POST /sensor/temp (dgram_size = 40 + 8 + 16 = 64)
        let coap = b"\x40\x02\x00\x09\xb6sensor\x04temp"; // 16 bytes
        let mut frag1 = vec![0xC0, 64, 0x00, 0x42, 0x7E, 0x33, 0xF0]; // IPHC(TF=3,NH=1,HL=64,SAM=3,DAM=3) + NHC UDP(C=0,P=0)
        frag1.extend_from_slice(&50000u16.to_be_bytes());
        frag1.extend_from_slice(&5683u16.to_be_bytes());
        frag1.extend_from_slice(&[0x00, 0x00]); // checksum
        frag1.extend_from_slice(&coap[..8]); // first 8 bytes -> total uncompressed 56 bytes (0..56)
        let (_, _) = z.process_wpan_packet(
            LINKTYPE_IEEE802_15_4_NOFCS,
            &make_frame(&frag1),
            1,
            &mut findings,
        );
        assert!(z.take_pending_udp().is_empty());

        let mut fragn = vec![0xE0, 64, 0x00, 0x42, 7]; // offset = 7*8 = 56
        fragn.extend_from_slice(&coap[8..]); // remaining 8 bytes (56..64)
        let (_, dn) = z.process_wpan_packet(
            LINKTYPE_IEEE802_15_4_NOFCS,
            &make_frame(&fragn),
            2,
            &mut findings,
        );
        assert!(dn.contains("reassembled["), "got {dn}");
        let u2 = z.take_pending_udp();
        assert_eq!(u2.len(), 1);
        assert_eq!(u2[0].dport, 5683);
        assert_eq!(u2[0].payload, coap);

        let s = z.finalize();
        assert_eq!(s.sixlowpan_reassembled_datagrams, 1);
        assert!(s.sixlowpan_unsupported_sublayers.is_empty());
    }
}
