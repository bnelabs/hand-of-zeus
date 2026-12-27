#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` Windows KDNet (AES-256-GCM UDP kernel debug transport)
//! & EXDI (Extended Debugging Interface) adapter.

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;
use std::net::{SocketAddr, UdpSocket};
use std::time::Duration;
pub use zeus_core::aes::{
    aes256_cbc_decrypt, aes256_cbc_encrypt, aes256_gcm_decrypt, aes256_gcm_encrypt,
};

/// Pure-Rust RFC 2104 HMAC-SHA256 across one or more message slices.
pub fn hmac_sha256_parts(key: &[u8], parts: &[&[u8]]) -> [u8; 32] {
    let mut k0 = [0u8; 64];
    if key.len() > 64 {
        let digest = Sha256::digest(key);
        k0[..32].copy_from_slice(&digest);
    } else {
        k0[..key.len()].copy_from_slice(key);
    }
    let mut ipad = [0x36u8; 64];
    let mut opad = [0x5Cu8; 64];
    for i in 0..64 {
        ipad[i] ^= k0[i];
        opad[i] ^= k0[i];
    }
    let mut inner = Sha256::new();
    inner.update(ipad);
    for p in parts {
        inner.update(p);
    }
    let inner_digest = inner.finalize();

    let mut outer = Sha256::new();
    outer.update(opad);
    outer.update(inner_digest);
    let mut out = [0u8; 32];
    out.copy_from_slice(&outer.finalize());
    out
}

/// Pure-Rust RFC 2104 HMAC-SHA256.
pub fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    hmac_sha256_parts(key, &[data])
}

/// KDNet key parsed from WinDbg's 4-part base-36 `w.x.y.z` string.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct KdNetKey {
    pub raw: [u8; 32],
}

impl KdNetKey {
    pub fn from_dotted_base36(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.trim().split('.').collect();
        if parts.len() != 4 {
            return Err("KDNet key must have 4 dot-separated base-36 segments (w.x.y.z).".into());
        }
        let mut h = Sha256::new();
        for p in parts {
            let val = u64::from_str_radix(p, 36)
                .map_err(|e| format!("Invalid base-36 KDNet key segment '{p}': {e}"))?;
            h.update(val.to_le_bytes());
        }
        let digest = h.finalize();
        let mut raw = [0u8; 32];
        raw.copy_from_slice(&digest);
        Ok(Self { raw })
    }

    /// Parse Microsoft's native WinDbg `-k net:...,key=w.x.y.z` 256-bit key directly
    /// from four base-36 `u64` segments stored little-endian across bytes `0..32`.
    pub fn from_microsoft_base36(spec: &str) -> Result<Self, String> {
        let parts: Vec<&str> = spec.trim().split('.').collect();
        if parts.len() != 4 {
            return Err("KDNet key must have 4 dot-separated base-36 segments (w.x.y.z).".into());
        }
        let mut raw = [0u8; 32];
        for (idx, p) in parts.into_iter().enumerate() {
            let val = u64::from_str_radix(p, 36)
                .map_err(|e| format!("Invalid base-36 KDNet key segment '{p}': {e}"))?;
            raw[idx * 8..(idx + 1) * 8].copy_from_slice(&val.to_le_bytes());
        }
        Ok(Self { raw })
    }
    /// Derive independent 256-bit encryption, HMAC-SHA256, and resend keys from the KDNet shared key
    /// using SHA-256 domain separation (`KDNET-V2-ENC`, `KDNET-V2-MAC`, `KDNET-V2-RESEND`).
    pub fn derive_v2_keys(&self) -> ([u8; 32], [u8; 32]) {
        let enc_h = hmac_sha256_parts(&self.raw, &[b"KDNET-V2-ENC\x00"]);
        let mac_h = hmac_sha256_parts(&self.raw, &[b"KDNET-V2-MAC\x00"]);
        (enc_h, mac_h)
    }

    /// Derive the 256-bit `ResendKey` used to authenticate control/resend KDNet frames.
    pub fn derive_resend_key(&self) -> [u8; 32] {
        hmac_sha256_parts(&self.raw, &[b"KDNET-V2-RESEND\x00"])
    }
}

/// HoZ synthetic mock UDP transport magic (`"2KDT"` AES-256-GCM; distinct from real Windows `"BD"` wire).
pub const KDNET_MAGIC: u32 = 0x5444_4B32; // "2KDT"
/// Alternate synthetic transport magic (`"KNDT"` MS-CBC). Distinct from real Windows `"BD"` wire.
pub const KDNET_V2_MAGIC: u32 = 0x5444_4E4B; // "KNDT"
pub const KDNET_VERSION: u16 = 2;
pub const KDNET_V2_HEADER_LEN: usize = 11;
pub const KDNET_V2_MANIPULATE_LEN: usize = 56;
pub const KDNET_PACKET_TYPE_DATA: u8 = 0;
pub const KDNET_PACKET_TYPE_CONTROL: u8 = 1;

// Real Microsoft Windows KDNet v2 `"BD"` wire header & WDK `KD_PACKET` constants
pub const KDNET_WIRE_MAGIC: [u8; 2] = *b"BD";
pub const KDNET_WIRE_VERSION: u8 = 2;
pub const KDNET_WIRE_HEADER_LEN: usize = 11;
pub const KDNET_WIRE_PAYLOAD_HDR_LEN: usize = 8;

pub const KD_PACKET_LEADER_DATA: u32 = 0x3030_3030;
pub const KD_PACKET_LEADER_CONTROL: u32 = 0x6969_6969;
pub const KD_PACKET_TRAILING_BYTE: u8 = 0xAA;
pub const KD_INITIAL_PACKET_ID: u32 = 0x8080_0000;
pub const KD_SYNC_PACKET_ID: u32 = 0x8000_0000;

pub const AMD64_CONTEXT_SIZE: usize = 0x4D0; // 1232 bytes
pub const ARM64_CONTEXT_SIZE: usize = 0x390; // 912 bytes
pub const CONTEXT_AMD64_FULL: u32 = 0x0010_000B;
pub const CONTEXT_ARM64_FULL: u32 = 0x0040_0007;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u16)]
pub enum KdPacketType {
    StateChange32 = 1,
    StateManipulate = 2,
    DebugIo = 3,
    Acknowledge = 4,
    Resend = 5,
    Reset = 6,
    StateChange64 = 7,
    PollBreakIn = 8,
    TraceIo = 11,
    ControlRequest = 12,
    FileIo = 13,
}

impl KdPacketType {
    pub fn from_u16(v: u16) -> Result<Self, String> {
        match v {
            1 => Ok(Self::StateChange32),
            2 => Ok(Self::StateManipulate),
            3 => Ok(Self::DebugIo),
            4 => Ok(Self::Acknowledge),
            5 => Ok(Self::Resend),
            6 => Ok(Self::Reset),
            7 => Ok(Self::StateChange64),
            8 => Ok(Self::PollBreakIn),
            11 => Ok(Self::TraceIo),
            12 => Ok(Self::ControlRequest),
            13 => Ok(Self::FileIo),
            other => Err(format!("Unknown Windows KD_PACKET type {other}")),
        }
    }
}

/// Exact Windows WDK `KD_PACKET` checksum: wrapping unsigned sum of payload bytes.
pub fn kd_checksum(data: &[u8]) -> u32 {
    data.iter()
        .fold(0u32, |acc, &b| acc.wrapping_add(u32::from(b)))
}

/// WDK `KD_PACKET` (16-byte header + optional payload + `0xAA` trailing byte).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KdPacket {
    pub leader: u32,
    pub packet_type: KdPacketType,
    pub byte_count: u16,
    pub packet_id: u32,
    pub checksum: u32,
    pub payload: Vec<u8>,
}

impl KdPacket {
    pub fn new_data(packet_type: KdPacketType, packet_id: u32, payload: Vec<u8>) -> Self {
        let byte_count = payload.len().min(usize::from(u16::MAX)) as u16;
        let trimmed = payload[..usize::from(byte_count)].to_vec();
        let checksum = kd_checksum(&trimmed);
        Self {
            leader: KD_PACKET_LEADER_DATA,
            packet_type,
            byte_count,
            packet_id,
            checksum,
            payload: trimmed,
        }
    }

    pub fn new_control(packet_type: KdPacketType, packet_id: u32) -> Self {
        Self {
            leader: KD_PACKET_LEADER_CONTROL,
            packet_type,
            byte_count: 0,
            packet_id,
            checksum: 0,
            payload: Vec::new(),
        }
    }

    pub fn encode(&self) -> Vec<u8> {
        let extra = usize::from(self.leader == KD_PACKET_LEADER_DATA && self.byte_count > 0);
        let mut out = Vec::with_capacity(16 + self.payload.len() + extra);
        out.extend_from_slice(&self.leader.to_le_bytes());
        out.extend_from_slice(&(self.packet_type as u16).to_le_bytes());
        out.extend_from_slice(&self.byte_count.to_le_bytes());
        out.extend_from_slice(&self.packet_id.to_le_bytes());
        out.extend_from_slice(&self.checksum.to_le_bytes());
        out.extend_from_slice(&self.payload);
        if extra == 1 {
            out.push(KD_PACKET_TRAILING_BYTE);
        }
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 16 {
            return Err("KD_PACKET truncated (< 16 bytes)".into());
        }
        let leader = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        if leader != KD_PACKET_LEADER_DATA && leader != KD_PACKET_LEADER_CONTROL {
            return Err(format!("Invalid KD_PACKET leader 0x{leader:08X}"));
        }
        let packet_type =
            KdPacketType::from_u16(u16::from_le_bytes(raw[4..6].try_into().unwrap()))?;
        let byte_count = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let packet_id = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let checksum = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let plen = usize::from(byte_count);
        let payload = raw
            .get(16..16 + plen)
            .ok_or("KD_PACKET payload truncated")?
            .to_vec();
        if leader == KD_PACKET_LEADER_DATA && plen > 0 {
            let trailer = *raw
                .get(16 + plen)
                .ok_or("Missing KD_PACKET 0xAA trailing byte")?;
            if trailer != KD_PACKET_TRAILING_BYTE {
                return Err(format!(
                    "Invalid KD_PACKET trailing byte 0x{trailer:02X} (expected 0xAA)"
                ));
            }
        }
        let expected_sum = kd_checksum(&payload);
        if expected_sum != checksum {
            return Err(format!(
                "KD_PACKET checksum mismatch: got 0x{checksum:08X}, expected 0x{expected_sum:08X}"
            ));
        }
        Ok(Self {
            leader,
            packet_type,
            byte_count,
            packet_id,
            checksum,
            payload,
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum KdRecvAction {
    DataAccepted { packet: KdPacket, ack: KdPacket },
    AckReceived(u32),
    ResendRequested(Option<KdPacket>),
    ResetAck(KdPacket),
    CorruptRequestResend(KdPacket),
}

/// Windows KD serial/network packet ID synchronization, ACK, and RESEND state machine.
#[derive(Clone, Debug)]
pub struct KdPacketStateMachine {
    pub next_send_id: u32,
    pub expected_recv_id: u32,
    pub last_sent: Option<KdPacket>,
}

impl Default for KdPacketStateMachine {
    fn default() -> Self {
        Self::new()
    }
}

impl KdPacketStateMachine {
    pub fn new() -> Self {
        Self {
            next_send_id: KD_INITIAL_PACKET_ID,
            expected_recv_id: KD_INITIAL_PACKET_ID,
            last_sent: None,
        }
    }

    pub fn prepare_send(&mut self, packet_type: KdPacketType, payload: Vec<u8>) -> KdPacket {
        let pkt = KdPacket::new_data(packet_type, self.next_send_id, payload);
        self.next_send_id ^= 1;
        self.last_sent = Some(pkt.clone());
        pkt
    }

    pub fn handle_incoming(&mut self, raw: &[u8]) -> KdRecvAction {
        let Ok(pkt) = KdPacket::decode(raw) else {
            return KdRecvAction::CorruptRequestResend(KdPacket::new_control(
                KdPacketType::Resend,
                self.expected_recv_id,
            ));
        };
        match pkt.packet_type {
            KdPacketType::Acknowledge => KdRecvAction::AckReceived(pkt.packet_id),
            KdPacketType::Resend => KdRecvAction::ResendRequested(self.last_sent.clone()),
            KdPacketType::Reset => {
                self.next_send_id = KD_INITIAL_PACKET_ID;
                self.expected_recv_id = KD_INITIAL_PACKET_ID;
                self.last_sent = None;
                KdRecvAction::ResetAck(KdPacket::new_control(
                    KdPacketType::Reset,
                    KD_INITIAL_PACKET_ID,
                ))
            }
            _ => {
                let ack = KdPacket::new_control(KdPacketType::Acknowledge, pkt.packet_id);
                self.expected_recv_id = pkt.packet_id ^ 1;
                KdRecvAction::DataAccepted { packet: pkt, ack }
            }
        }
    }
}

/// Real Windows `KDNET_PACKET_HEADER` (`"BD"`, version 2, type, 55-bit sequence + direction bit).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KdNetWireHeader {
    pub magic: [u8; 2],
    pub protocol_version: u8,
    pub packet_type: u8,
    pub seq_no: u32,
    pub direction: u8,
    pub pad_len: u8,
}

impl KdNetWireHeader {
    pub fn to_bytes(self) -> [u8; KDNET_WIRE_HEADER_LEN] {
        let mut h = [0u8; KDNET_WIRE_HEADER_LEN];
        h[0..2].copy_from_slice(&self.magic);
        h[2] = self.protocol_version;
        h[3] = self.packet_type;
        // Real Microsoft KDNet `"BD"` packs big-endian sequence + direction bit across bytes 4..11,
        // with `pad_len` in the high nibble of byte 4.
        let mut seq_word = (u64::from(self.seq_no) << 1) | u64::from(self.direction & 1);
        seq_word |= u64::from(self.pad_len & 0x0F) << 52;
        let be = seq_word.to_be_bytes();
        h[4..11].copy_from_slice(&be[1..8]);
        h
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < KDNET_WIRE_HEADER_LEN {
            return Err("KDNet wire header truncated (< 11 bytes)".into());
        }
        if raw[0..2] != KDNET_WIRE_MAGIC {
            return Err(format!(
                "Invalid KDNet wire magic {:?} (expected BD)",
                &raw[0..2]
            ));
        }
        let mut seq_bytes = [0u8; 8];
        seq_bytes[1..8].copy_from_slice(&raw[4..11]);
        let seq_word = u64::from_be_bytes(seq_bytes);
        Ok(Self {
            magic: [raw[0], raw[1]],
            protocol_version: raw[2],
            packet_type: raw[3],
            seq_no: ((seq_word >> 1) & 0xFFFF_FFFF) as u32,
            direction: (seq_word & 1) as u8,
            pad_len: (raw[4] >> 4) & 0x0F,
        })
    }
}

/// Encode & encrypt a real Windows KDNet v2 `"BD"` wire frame:
/// `KDNET_PACKET_HEADER` ("BD", 11B BE) || AES-256-CBC(8B ext_hdr + `KD_PACKET`, IV = hmac[..16]) || HMAC-SHA256[..16].
///
/// Distinct from the HoZ synthetic `"2KDT"` mock transport (`encode_kdnet_packet`).
pub fn encode_kdnet_wire_v2(
    key: &KdNetKey,
    seq_no: u32,
    packet_type: u8,
    direction: u8,
    kd_packet: &KdPacket,
) -> Vec<u8> {
    let kd_bytes = kd_packet.encode();
    let mut plain = Vec::with_capacity(KDNET_WIRE_PAYLOAD_HDR_LEN + kd_bytes.len());
    plain.extend_from_slice(&2u16.to_le_bytes()); // KdNet extended version
    plain.extend_from_slice(&0u16.to_le_bytes()); // Data flags
    plain.extend_from_slice(&(kd_bytes.len() as u32).to_le_bytes());
    plain.extend_from_slice(&kd_bytes);
    let pad_len = (16 - (plain.len() % 16)) % 16;
    let pad_byte = if pad_len == 0 { 0u8 } else { pad_len as u8 };

    let hdr = KdNetWireHeader {
        magic: KDNET_WIRE_MAGIC,
        protocol_version: KDNET_WIRE_VERSION,
        packet_type,
        seq_no,
        direction,
        pad_len: pad_byte,
    }
    .to_bytes();

    let (enc_key, mac_key) = key.derive_v2_keys();
    let mac = hmac_sha256_parts(&mac_key, &[&hdr, &plain]);
    let iv: [u8; 16] = mac[..16].try_into().unwrap();
    let ct = aes256_cbc_encrypt(&enc_key, &iv, &plain);

    let mut pkt = Vec::with_capacity(KDNET_WIRE_HEADER_LEN + ct.len() + 16);
    pkt.extend_from_slice(&hdr);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&iv);
    pkt
}

/// Authenticate via trailing 16-byte HMAC-SHA256 (used as AES-256-CBC IV), decrypt, and parse
/// the inner `KD_PACKET` from a real Windows KDNet v2 `"BD"` wire datagram.
pub fn decode_kdnet_wire_v2(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(KdNetWireHeader, KdPacket), String> {
    if raw.len() < KDNET_WIRE_HEADER_LEN + 16 + 16 {
        return Err("KDNet v2 wire datagram too short".into());
    }
    let hdr = KdNetWireHeader::from_bytes(raw)?;
    if hdr.protocol_version != KDNET_WIRE_VERSION {
        return Err(format!(
            "Unsupported KDNet wire protocol version {}",
            hdr.protocol_version
        ));
    }
    let mac_off = raw.len() - 16;
    let iv: [u8; 16] = raw[mac_off..].try_into().unwrap();
    let (enc_key, mac_key) = key.derive_v2_keys();
    let plain = aes256_cbc_decrypt(&enc_key, &iv, &raw[KDNET_WIRE_HEADER_LEN..mac_off])?;
    let expected_mac = hmac_sha256_parts(&mac_key, &[&raw[..KDNET_WIRE_HEADER_LEN], &plain]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected_mac[i] ^ iv[i];
    }
    if diff != 0 {
        return Err("KDNet v2 wire HMAC-SHA256 authentication failed".into());
    }
    if plain.len() < KDNET_WIRE_PAYLOAD_HDR_LEN {
        return Err("Truncated KDNet v2 inner header".into());
    }
    let kd_len = u32::from_le_bytes(plain[4..8].try_into().unwrap()) as usize;
    let kd_slice = plain
        .get(KDNET_WIRE_PAYLOAD_HDR_LEN..KDNET_WIRE_PAYLOAD_HDR_LEN.saturating_add(kd_len))
        .ok_or("KDNet v2 inner KD_PACKET truncated")?;
    let kd = KdPacket::decode(kd_slice)?;
    Ok((hdr, kd))
}

/// Fixed-layout Windows `AMD64_CONTEXT` (1232 bytes / `0x4D0`, exact `winnt.h` offsets).
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct Amd64Context {
    pub context_flags: u32,
    pub mx_csr: u32,
    pub seg_cs: u16,
    pub seg_ds: u16,
    pub seg_es: u16,
    pub seg_fs: u16,
    pub seg_gs: u16,
    pub seg_ss: u16,
    pub eflags: u32,
    pub dr0: u64,
    pub dr1: u64,
    pub dr2: u64,
    pub dr3: u64,
    pub dr6: u64,
    pub dr7: u64,
    pub rax: u64,
    pub rcx: u64,
    pub rdx: u64,
    pub rbx: u64,
    pub rsp: u64,
    pub rbp: u64,
    pub rsi: u64,
    pub rdi: u64,
    pub r8: u64,
    pub r9: u64,
    pub r10: u64,
    pub r11: u64,
    pub r12: u64,
    pub r13: u64,
    pub r14: u64,
    pub r15: u64,
    pub rip: u64,
}

impl Amd64Context {
    pub fn to_bytes(&self) -> [u8; AMD64_CONTEXT_SIZE] {
        let mut buf = [0u8; AMD64_CONTEXT_SIZE];
        let flags = if self.context_flags == 0 {
            CONTEXT_AMD64_FULL
        } else {
            self.context_flags
        };
        buf[0x30..0x34].copy_from_slice(&flags.to_le_bytes());
        buf[0x34..0x38].copy_from_slice(&self.mx_csr.to_le_bytes());
        buf[0x38..0x3A].copy_from_slice(&self.seg_cs.to_le_bytes());
        buf[0x3A..0x3C].copy_from_slice(&self.seg_ds.to_le_bytes());
        buf[0x3C..0x3E].copy_from_slice(&self.seg_es.to_le_bytes());
        buf[0x3E..0x40].copy_from_slice(&self.seg_fs.to_le_bytes());
        buf[0x40..0x42].copy_from_slice(&self.seg_gs.to_le_bytes());
        buf[0x42..0x44].copy_from_slice(&self.seg_ss.to_le_bytes());
        buf[0x44..0x48].copy_from_slice(&self.eflags.to_le_bytes());
        buf[0x48..0x50].copy_from_slice(&self.dr0.to_le_bytes());
        buf[0x50..0x58].copy_from_slice(&self.dr1.to_le_bytes());
        buf[0x58..0x60].copy_from_slice(&self.dr2.to_le_bytes());
        buf[0x60..0x68].copy_from_slice(&self.dr3.to_le_bytes());
        buf[0x68..0x70].copy_from_slice(&self.dr6.to_le_bytes());
        buf[0x70..0x78].copy_from_slice(&self.dr7.to_le_bytes());
        buf[0x78..0x80].copy_from_slice(&self.rax.to_le_bytes());
        buf[0x80..0x88].copy_from_slice(&self.rcx.to_le_bytes());
        buf[0x88..0x90].copy_from_slice(&self.rdx.to_le_bytes());
        buf[0x90..0x98].copy_from_slice(&self.rbx.to_le_bytes());
        buf[0x98..0xA0].copy_from_slice(&self.rsp.to_le_bytes());
        buf[0xA0..0xA8].copy_from_slice(&self.rbp.to_le_bytes());
        buf[0xA8..0xB0].copy_from_slice(&self.rsi.to_le_bytes());
        buf[0xB0..0xB8].copy_from_slice(&self.rdi.to_le_bytes());
        buf[0xB8..0xC0].copy_from_slice(&self.r8.to_le_bytes());
        buf[0xC0..0xC8].copy_from_slice(&self.r9.to_le_bytes());
        buf[0xC8..0xD0].copy_from_slice(&self.r10.to_le_bytes());
        buf[0xD0..0xD8].copy_from_slice(&self.r11.to_le_bytes());
        buf[0xD8..0xE0].copy_from_slice(&self.r12.to_le_bytes());
        buf[0xE0..0xE8].copy_from_slice(&self.r13.to_le_bytes());
        buf[0xE8..0xF0].copy_from_slice(&self.r14.to_le_bytes());
        buf[0xF0..0xF8].copy_from_slice(&self.r15.to_le_bytes());
        buf[0xF8..0x100].copy_from_slice(&self.rip.to_le_bytes());
        buf
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 0x100 {
            return Err("AMD64_CONTEXT truncated (< 0x100 bytes)".into());
        }
        let r16 = |off: usize| u16::from_le_bytes(raw[off..off + 2].try_into().unwrap());
        let r32 = |off: usize| u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let r64 = |off: usize| u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        Ok(Self {
            context_flags: r32(0x30),
            mx_csr: r32(0x34),
            seg_cs: r16(0x38),
            seg_ds: r16(0x3A),
            seg_es: r16(0x3C),
            seg_fs: r16(0x3E),
            seg_gs: r16(0x40),
            seg_ss: r16(0x42),
            eflags: r32(0x44),
            dr0: r64(0x48),
            dr1: r64(0x50),
            dr2: r64(0x58),
            dr3: r64(0x60),
            dr6: r64(0x68),
            dr7: r64(0x70),
            rax: r64(0x78),
            rcx: r64(0x80),
            rdx: r64(0x88),
            rbx: r64(0x90),
            rsp: r64(0x98),
            rbp: r64(0xA0),
            rsi: r64(0xA8),
            rdi: r64(0xB0),
            r8: r64(0xB8),
            r9: r64(0xC0),
            r10: r64(0xC8),
            r11: r64(0xD0),
            r12: r64(0xD8),
            r13: r64(0xE0),
            r14: r64(0xE8),
            r15: r64(0xF0),
            rip: r64(0xF8),
        })
    }

    pub fn to_reg_map(&self) -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for (name, val) in [
            ("rax", self.rax),
            ("rcx", self.rcx),
            ("rdx", self.rdx),
            ("rbx", self.rbx),
            ("rsp", self.rsp),
            ("rbp", self.rbp),
            ("rsi", self.rsi),
            ("rdi", self.rdi),
            ("r8", self.r8),
            ("r9", self.r9),
            ("r10", self.r10),
            ("r11", self.r11),
            ("r12", self.r12),
            ("r13", self.r13),
            ("r14", self.r14),
            ("r15", self.r15),
            ("rip", self.rip),
            ("eflags", u64::from(self.eflags)),
            ("cs", u64::from(self.seg_cs)),
            ("ds", u64::from(self.seg_ds)),
            ("es", u64::from(self.seg_es)),
            ("fs", u64::from(self.seg_fs)),
            ("gs", u64::from(self.seg_gs)),
            ("ss", u64::from(self.seg_ss)),
        ] {
            m.insert(name.into(), val);
        }
        m
    }
}

/// Fixed-layout Windows `ARM64_CONTEXT` (912 bytes / `0x390`, exact `winnt.h` offsets).
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct Arm64Context {
    pub context_flags: u32,
    pub cpsr: u32,
    pub x: [u64; 29],
    pub fp: u64,
    pub lr: u64,
    pub sp: u64,
    pub pc: u64,
    pub fpcr: u32,
    pub fpsr: u32,
}

impl Default for Arm64Context {
    fn default() -> Self {
        Self {
            context_flags: CONTEXT_ARM64_FULL,
            cpsr: 0,
            x: [0u64; 29],
            fp: 0,
            lr: 0,
            sp: 0,
            pc: 0,
            fpcr: 0,
            fpsr: 0,
        }
    }
}

impl Arm64Context {
    pub fn to_bytes(&self) -> [u8; ARM64_CONTEXT_SIZE] {
        let mut buf = [0u8; ARM64_CONTEXT_SIZE];
        let flags = if self.context_flags == 0 {
            CONTEXT_ARM64_FULL
        } else {
            self.context_flags
        };
        buf[0x00..0x04].copy_from_slice(&flags.to_le_bytes());
        buf[0x04..0x08].copy_from_slice(&self.cpsr.to_le_bytes());
        for (i, val) in self.x.iter().enumerate() {
            let off = 0x08 + i * 8;
            buf[off..off + 8].copy_from_slice(&val.to_le_bytes());
        }
        buf[0xF0..0xF8].copy_from_slice(&self.fp.to_le_bytes());
        buf[0xF8..0x100].copy_from_slice(&self.lr.to_le_bytes());
        buf[0x100..0x108].copy_from_slice(&self.sp.to_le_bytes());
        buf[0x108..0x110].copy_from_slice(&self.pc.to_le_bytes());
        buf[0x310..0x314].copy_from_slice(&self.fpcr.to_le_bytes());
        buf[0x314..0x318].copy_from_slice(&self.fpsr.to_le_bytes());
        buf
    }

    pub fn from_bytes(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 0x110 {
            return Err("ARM64_CONTEXT truncated (< 0x110 bytes)".into());
        }
        let r32 = |off: usize| u32::from_le_bytes(raw[off..off + 4].try_into().unwrap());
        let r64 = |off: usize| u64::from_le_bytes(raw[off..off + 8].try_into().unwrap());
        let mut x = [0u64; 29];
        for (i, slot) in x.iter_mut().enumerate() {
            *slot = r64(0x08 + i * 8);
        }
        let fpcr = if raw.len() >= 0x314 { r32(0x310) } else { 0 };
        let fpsr = if raw.len() >= 0x318 { r32(0x314) } else { 0 };
        Ok(Self {
            context_flags: r32(0x00),
            cpsr: r32(0x04),
            x,
            fp: r64(0xF0),
            lr: r64(0xF8),
            sp: r64(0x100),
            pc: r64(0x108),
            fpcr,
            fpsr,
        })
    }

    pub fn to_reg_map(&self) -> BTreeMap<String, u64> {
        let mut m = BTreeMap::new();
        for (i, &val) in self.x.iter().enumerate() {
            m.insert(format!("x{i}"), val);
        }
        m.insert("fp".into(), self.fp);
        m.insert("lr".into(), self.lr);
        m.insert("sp".into(), self.sp);
        m.insert("pc".into(), self.pc);
        m.insert("cpsr".into(), u64::from(self.cpsr));
        m
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[repr(u16)]
pub enum KdApiNumber {
    GetVersion = 0x3146,
    ReadVirtualMemory = 0x3130,
    WriteVirtualMemory = 0x3131,
    GetContext = 0x3132,
    SetContext = 0x3133,
    Continue2 = 0x313C,
    ReadPhysicalMemory = 0x313D,
    ExceptionStateChange = 0x3030,
}

impl KdApiNumber {
    pub fn from_u16(v: u16) -> Result<Self, String> {
        match v {
            0x3146 => Ok(Self::GetVersion),
            0x3130 => Ok(Self::ReadVirtualMemory),
            0x3131 => Ok(Self::WriteVirtualMemory),
            0x3132 => Ok(Self::GetContext),
            0x3133 => Ok(Self::SetContext),
            0x313C => Ok(Self::Continue2),
            0x313D => Ok(Self::ReadPhysicalMemory),
            0x3030 => Ok(Self::ExceptionStateChange),
            other => Err(format!("Unknown KD API number 0x{other:04X}")),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct KdManipulateState {
    pub api: KdApiNumber,
    pub processor: u16,
    pub target_address: u64,
    pub byte_count: u32,
    pub status: u32,
    pub data: Vec<u8>,
}

impl KdManipulateState {
    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(24 + self.data.len());
        out.extend_from_slice(&(self.api as u16).to_le_bytes());
        out.extend_from_slice(&self.processor.to_le_bytes());
        out.extend_from_slice(&self.target_address.to_le_bytes());
        out.extend_from_slice(&self.byte_count.to_le_bytes());
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&self.data);
        out
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < 24 {
            return Err("KD manipulate packet truncated".into());
        }
        let api = KdApiNumber::from_u16(u16::from_le_bytes(raw[0..2].try_into().unwrap()))?;
        let processor = u16::from_le_bytes(raw[2..4].try_into().unwrap());
        let target_address = u64::from_le_bytes(raw[4..12].try_into().unwrap());
        let byte_count = u32::from_le_bytes(raw[12..16].try_into().unwrap());
        let status = u32::from_le_bytes(raw[16..20].try_into().unwrap());
        let data_len = u32::from_le_bytes(raw[20..24].try_into().unwrap()) as usize;
        let data = raw
            .get(24..24 + data_len)
            .ok_or("KD manipulate payload truncated")?
            .to_vec();
        Ok(Self {
            api,
            processor,
            target_address,
            byte_count,
            status,
            data,
        })
    }

    /// Encode using the 56-byte WDK `DBGKD_MANIPULATE_STATE64` wire layout.
    pub fn encode_v2(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(KDNET_V2_MANIPULATE_LEN + self.data.len());
        out.extend_from_slice(&u32::from(self.api as u16).to_le_bytes());
        out.extend_from_slice(&6u16.to_le_bytes()); // ProcessorLevel (x64)
        out.extend_from_slice(&self.processor.to_le_bytes());
        out.extend_from_slice(&self.status.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes()); // ReturnStatus padding / WaitStateChange pad
        out.extend_from_slice(&self.target_address.to_le_bytes());
        out.extend_from_slice(&self.byte_count.to_le_bytes());
        out.extend_from_slice(&(self.data.len() as u32).to_le_bytes());
        out.extend_from_slice(&[0u8; 24]); // Remainder of 56-byte union
        out.extend_from_slice(&self.data);
        out
    }

    /// Decode a 56-byte WDK `DBGKD_MANIPULATE_STATE64` payload.
    pub fn decode_v2(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < KDNET_V2_MANIPULATE_LEN {
            return Err("KDNet v2 DbgKdManipulateState64 shorter than 56 bytes".into());
        }
        let api_u32 = u32::from_le_bytes(raw[0..4].try_into().unwrap());
        let api = KdApiNumber::from_u16((api_u32 & 0xFFFF) as u16)?;
        let processor = u16::from_le_bytes(raw[6..8].try_into().unwrap());
        let status = u32::from_le_bytes(raw[8..12].try_into().unwrap());
        let target_address = u64::from_le_bytes(raw[16..24].try_into().unwrap());
        let byte_count = u32::from_le_bytes(raw[24..28].try_into().unwrap());
        let data_len = u32::from_le_bytes(raw[28..32].try_into().unwrap()) as usize;
        let data = raw
            .get(KDNET_V2_MANIPULATE_LEN..KDNET_V2_MANIPULATE_LEN.saturating_add(data_len))
            .ok_or("KDNet v2 manipulate payload truncated")?
            .to_vec();
        Ok(Self {
            api,
            processor,
            target_address,
            byte_count,
            status,
            data,
        })
    }
}

/// Encode & AES-256-GCM encrypt a Microsoft KDNet v2 (`KNDT` 11-byte header + 56-byte body) packet.
pub fn encode_kdnet_v2_packet(
    key: &KdNetKey,
    seq_no: u32,
    packet_type: u8,
    direction: u8,
    body: &KdManipulateState,
) -> Vec<u8> {
    let mut header = [0u8; KDNET_V2_HEADER_LEN];
    header[0..4].copy_from_slice(&KDNET_V2_MAGIC.to_le_bytes());
    header[4] = KDNET_VERSION as u8;
    header[5] = packet_type;
    header[6] = direction;
    header[7..11].copy_from_slice(&seq_no.to_le_bytes());

    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&seq_no.to_le_bytes());
    nonce[4] = direction;
    nonce[5] = packet_type;
    nonce[6] = header[4];

    let pt = body.encode_v2();
    let (ct, tag) = aes256_gcm_encrypt(&key.raw, &nonce, &header, &pt);
    let mut pkt = Vec::with_capacity(KDNET_V2_HEADER_LEN + ct.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&tag);
    pkt
}

/// Verify AES-256-GCM tag and decode a Microsoft KDNet v2 (`KNDT` 11-byte header) packet.
pub fn decode_kdnet_v2_packet(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(u32, u8, u8, KdManipulateState), String> {
    if raw.len() < KDNET_V2_HEADER_LEN + KDNET_V2_MANIPULATE_LEN + 16 {
        return Err("KDNet v2 packet shorter than minimum 83 bytes".into());
    }
    if u32::from_le_bytes(raw[0..4].try_into().unwrap()) != KDNET_V2_MAGIC {
        return Err("Invalid KDNet v2 KNDT magic".into());
    }
    let version = raw[4];
    let packet_type = raw[5];
    let direction = raw[6];
    let seq_no = u32::from_le_bytes(raw[7..11].try_into().unwrap());

    let mut nonce = [0u8; 12];
    nonce[0..4].copy_from_slice(&seq_no.to_le_bytes());
    nonce[4] = direction;
    nonce[5] = packet_type;
    nonce[6] = version;

    let ct_end = raw.len() - 16;
    let tag: [u8; 16] = raw[ct_end..].try_into().unwrap();
    let pt = aes256_gcm_decrypt(
        &key.raw,
        &nonce,
        &raw[..KDNET_V2_HEADER_LEN],
        &raw[KDNET_V2_HEADER_LEN..ct_end],
        &tag,
    )?;
    let body = KdManipulateState::decode_v2(&pt)?;
    Ok((seq_no, packet_type, direction, body))
}

/// Encode, AES-256-CBC encrypt, and HMAC-SHA256 authenticate a Microsoft KDNet (`KNDT` 11-byte header +
/// 16-byte IV + 8-byte extended header + 56-byte `DbgKdManipulateState64` + 16-byte HMAC-SHA256) packet.
pub fn encode_kdnet_ms_cbc_packet(
    key: &KdNetKey,
    seq_no: u32,
    packet_type: u8,
    direction: u8,
    iv: &[u8; 16],
    body: &KdManipulateState,
) -> Vec<u8> {
    let mut header = [0u8; KDNET_V2_HEADER_LEN];
    header[0..4].copy_from_slice(&KDNET_V2_MAGIC.to_le_bytes());
    header[4] = KDNET_VERSION as u8;
    header[5] = packet_type;
    header[6] = direction;
    header[7..11].copy_from_slice(&seq_no.to_le_bytes());

    let body_bytes = body.encode_v2();
    let mut plain = Vec::with_capacity(8 + body_bytes.len());
    plain.extend_from_slice(&2u16.to_le_bytes()); // extended version
    plain.extend_from_slice(&0u16.to_le_bytes()); // flags
    plain.extend_from_slice(&(body_bytes.len() as u32).to_le_bytes());
    plain.extend_from_slice(&body_bytes);

    let ct = aes256_cbc_encrypt(&key.raw, iv, &plain);
    let mac = hmac_sha256_parts(&key.raw, &[&header, iv, &ct]);

    let mut pkt = Vec::with_capacity(KDNET_V2_HEADER_LEN + 16 + ct.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(iv);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&mac[..16]);
    pkt
}

/// Verify HMAC-SHA256 tag (constant-time) and decrypt a Microsoft KDNet AES-256-CBC packet.
pub fn decode_kdnet_ms_cbc_packet(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(u32, u8, u8, KdManipulateState), String> {
    if raw.len() < KDNET_V2_HEADER_LEN + 16 + 16 + 16 {
        return Err("KDNet MS-CBC packet shorter than minimum 59 bytes".into());
    }
    if u32::from_le_bytes(raw[0..4].try_into().unwrap()) != KDNET_V2_MAGIC {
        return Err("Invalid KDNet KNDT magic".into());
    }
    let mac_off = raw.len() - 16;
    let expected_mac = hmac_sha256_parts(&key.raw, &[&raw[..mac_off]]);
    let mut diff = 0u8;
    for i in 0..16 {
        diff |= expected_mac[i] ^ raw[mac_off + i];
    }
    if diff != 0 {
        return Err("KDNet MS-CBC HMAC-SHA256 authentication failed".into());
    }
    let packet_type = raw[5];
    let direction = raw[6];
    let seq_no = u32::from_le_bytes(raw[7..11].try_into().unwrap());
    let iv: [u8; 16] = raw[11..27].try_into().unwrap();
    let plain = aes256_cbc_decrypt(&key.raw, &iv, &raw[27..mac_off])?;
    if plain.len() < 8 {
        return Err("Truncated KDNet MS-CBC extended header".into());
    }
    let body_len = u32::from_le_bytes(plain[4..8].try_into().unwrap()) as usize;
    let body_slice = plain
        .get(8..8 + body_len)
        .ok_or("Corrupt KDNet MS-CBC extended body length")?;
    let body = KdManipulateState::decode_v2(body_slice)?;
    Ok((seq_no, packet_type, direction, body))
}

/// Encode & AES-256-GCM encrypt a KDNet UDP packet.
pub fn encode_kdnet_packet(
    key: &KdNetKey,
    seq_no: u32,
    direction: u8,
    body: &KdManipulateState,
) -> Vec<u8> {
    let mut header = [0u8; 24];
    header[0..4].copy_from_slice(&KDNET_MAGIC.to_le_bytes());
    header[4..6].copy_from_slice(&KDNET_VERSION.to_le_bytes());
    header[6] = direction;
    header[7] = 1; // encrypted flag
    header[8..12].copy_from_slice(&seq_no.to_le_bytes());
    // 12-byte deterministic nonce in header[12..24]
    header[12..16].copy_from_slice(&seq_no.to_le_bytes());
    header[16] = direction;
    let nonce: [u8; 12] = header[12..24].try_into().unwrap();
    let pt = body.encode();
    let (ct, tag) = aes256_gcm_encrypt(&key.raw, &nonce, &header, &pt);
    let mut pkt = Vec::with_capacity(24 + ct.len() + 16);
    pkt.extend_from_slice(&header);
    pkt.extend_from_slice(&ct);
    pkt.extend_from_slice(&tag);
    pkt
}

/// Verify AES-256-GCM tag and decode a KDNet UDP packet.
pub fn decode_kdnet_packet(
    key: &KdNetKey,
    raw: &[u8],
) -> Result<(u32, u8, KdManipulateState), String> {
    if raw.len() < 40 {
        return Err("KDNet packet shorter than 40 bytes".into());
    }
    if u32::from_le_bytes(raw[0..4].try_into().unwrap()) != KDNET_MAGIC {
        return Err("Invalid KDNet magic".into());
    }
    let direction = raw[6];
    let seq_no = u32::from_le_bytes(raw[8..12].try_into().unwrap());
    let nonce: [u8; 12] = raw[12..24].try_into().unwrap();
    let ct_end = raw.len() - 16;
    let tag: [u8; 16] = raw[ct_end..].try_into().unwrap();
    let pt = aes256_gcm_decrypt(&key.raw, &nonce, &raw[..24], &raw[24..ct_end], &tag)?;
    let body = KdManipulateState::decode(&pt)?;
    Ok((seq_no, direction, body))
}

/// Pure-Rust UDP KDNet client communicating with a Windows kernel target or KDNet responder.
pub struct KdNetClient {
    socket: UdpSocket,
    remote: SocketAddr,
    key: KdNetKey,
    next_seq: u32,
    protocol_v2: bool,
    protocol_ms_cbc: bool,
}

impl KdNetClient {
    pub fn connect(remote: SocketAddr, key: KdNetKey, timeout: Duration) -> Result<Self, String> {
        let socket = UdpSocket::bind("127.0.0.1:0")
            .or_else(|_| UdpSocket::bind("0.0.0.0:0"))
            .map_err(|e| format!("KDNet UDP bind failed: {e}"))?;
        let _ = socket.set_read_timeout(Some(timeout));
        let _ = socket.set_write_timeout(Some(timeout));
        Ok(Self {
            socket,
            remote,
            key,
            next_seq: 1,
            protocol_v2: false,
            protocol_ms_cbc: false,
        })
    }

    /// Connect using Microsoft KDNet v2 (`KNDT` 11-byte header + 56-byte `DbgKdManipulateState64`).
    pub fn connect_v2(
        remote: SocketAddr,
        key: KdNetKey,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut client = Self::connect(remote, key, timeout)?;
        client.protocol_v2 = true;
        Ok(client)
    }

    /// Connect using Microsoft KDNet AES-256-CBC + HMAC-SHA256 framing and complete control resync handshake.
    pub fn connect_ms_cbc(
        remote: SocketAddr,
        key: KdNetKey,
        timeout: Duration,
    ) -> Result<Self, String> {
        let mut client = Self::connect(remote, key, timeout)?;
        client.protocol_ms_cbc = true;
        let resync = KdManipulateState {
            api: KdApiNumber::GetVersion,
            processor: 0,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: b"KDNET_RESYNC".to_vec(),
        };
        let iv = [0xA5u8; 16];
        let pkt =
            encode_kdnet_ms_cbc_packet(&client.key, 0, KDNET_PACKET_TYPE_CONTROL, 0, &iv, &resync);
        client
            .socket
            .send_to(&pkt, client.remote)
            .map_err(|e| format!("KDNet MS-CBC resync send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = client
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet MS-CBC resync recv_from failed: {e}"))?;
        let (_, pkt_type, _, _) = decode_kdnet_ms_cbc_packet(&client.key, &buf[..n])?;
        if pkt_type != KDNET_PACKET_TYPE_CONTROL {
            return Err(format!(
                "Expected KDNet control resync ACK, got packet_type={pkt_type}"
            ));
        }
        client.next_seq = 1;
        Ok(client)
    }

    pub fn exchange(&mut self, req: &KdManipulateState) -> Result<KdManipulateState, String> {
        if self.protocol_ms_cbc {
            return self.exchange_ms_cbc(req);
        }
        if self.protocol_v2 {
            return self.exchange_v2(req);
        }
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let pkt = encode_kdnet_packet(&self.key, seq, 0, req);
        self.socket
            .send_to(&pkt, self.remote)
            .map_err(|e| format!("KDNet send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet recv_from failed: {e}"))?;
        let (_, _, body) = decode_kdnet_packet(&self.key, &buf[..n])?;
        Ok(body)
    }

    pub fn exchange_ms_cbc(
        &mut self,
        req: &KdManipulateState,
    ) -> Result<KdManipulateState, String> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let mut iv = [0u8; 16];
        iv[0..4].copy_from_slice(&seq.to_le_bytes());
        iv[4..8].copy_from_slice(&0x4B44_4E54u32.to_le_bytes());
        let pkt = encode_kdnet_ms_cbc_packet(&self.key, seq, KDNET_PACKET_TYPE_DATA, 0, &iv, req);
        self.socket
            .send_to(&pkt, self.remote)
            .map_err(|e| format!("KDNet MS-CBC send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet MS-CBC recv_from failed: {e}"))?;
        let (_, _, _, body) = decode_kdnet_ms_cbc_packet(&self.key, &buf[..n])?;
        Ok(body)
    }

    pub fn exchange_v2(&mut self, req: &KdManipulateState) -> Result<KdManipulateState, String> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.wrapping_add(1);
        let pkt = encode_kdnet_v2_packet(&self.key, seq, 0, 0, req);
        self.socket
            .send_to(&pkt, self.remote)
            .map_err(|e| format!("KDNet v2 send_to failed: {e}"))?;
        let mut buf = vec![0u8; 16_384];
        let (n, _) = self
            .socket
            .recv_from(&mut buf)
            .map_err(|e| format!("KDNet v2 recv_from failed: {e}"))?;
        let (_, _, _, body) = decode_kdnet_v2_packet(&self.key, &buf[..n])?;
        Ok(body)
    }
}

/// EXDI (Extended Debugging Interface) abstraction over KDNet or hypervisor backends.
pub trait ExdiTarget {
    fn get_version(&mut self) -> Result<(u32, u32), String>;
    fn read_virtual(&mut self, va: u64, len: u32) -> Result<Vec<u8>, String>;
    fn read_physical(&mut self, phys: u64, len: u32) -> Result<Vec<u8>, String>;
    fn read_context(&mut self, cpu: u16) -> Result<BTreeMap<String, u64>, String>;
    fn continue_execution(&mut self) -> Result<(), String>;
}

pub struct ExdiKdNetAdapter {
    pub client: KdNetClient,
}

impl ExdiTarget for ExdiKdNetAdapter {
    fn get_version(&mut self) -> Result<(u32, u32), String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::GetVersion,
            processor: 0,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: Vec::new(),
        })?;
        let major = resp
            .data
            .get(0..4)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
            .unwrap_or(10);
        let minor = resp
            .data
            .get(4..8)
            .and_then(|s| s.try_into().ok())
            .map(u32::from_le_bytes)
            .unwrap_or(22631);
        Ok((major, minor))
    }

    fn read_virtual(&mut self, va: u64, len: u32) -> Result<Vec<u8>, String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::ReadVirtualMemory,
            processor: 0,
            target_address: va,
            byte_count: len,
            status: 0,
            data: Vec::new(),
        })?;
        Ok(resp.data)
    }

    fn read_physical(&mut self, phys: u64, len: u32) -> Result<Vec<u8>, String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::ReadPhysicalMemory,
            processor: 0,
            target_address: phys,
            byte_count: len,
            status: 0,
            data: Vec::new(),
        })?;
        Ok(resp.data)
    }

    fn read_context(&mut self, cpu: u16) -> Result<BTreeMap<String, u64>, String> {
        let resp = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::GetContext,
            processor: cpu,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: Vec::new(),
        })?;
        if resp.data.len() == AMD64_CONTEXT_SIZE {
            return Ok(Amd64Context::from_bytes(&resp.data)?.to_reg_map());
        }
        if resp.data.len() == ARM64_CONTEXT_SIZE {
            return Ok(Arm64Context::from_bytes(&resp.data)?.to_reg_map());
        }
        let mut regs = BTreeMap::new();
        for (idx, &chunk) in resp.data.as_chunks::<8>().0.iter().enumerate() {
            regs.insert(format!("r{idx}"), u64::from_le_bytes(chunk));
        }
        Ok(regs)
    }

    fn continue_execution(&mut self) -> Result<(), String> {
        let _ = self.client.exchange(&KdManipulateState {
            api: KdApiNumber::Continue2,
            processor: 0,
            target_address: 0,
            byte_count: 0,
            status: 0,
            data: Vec::new(),
        })?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn nist_aes256_gcm_test_vectors_and_kdnet_packet_codec() {
        // NIST SP 800-38D Test Case 15 & 16
        let key = [0u8; 32];
        let nonce = [0u8; 12];
        let (ct0, tag0) = aes256_gcm_encrypt(&key, &nonce, &[], &[]);
        assert!(ct0.is_empty());
        assert_eq!(
            tag0,
            [
                0x53, 0x0f, 0x8a, 0xfb, 0xc7, 0x45, 0x36, 0xb9, 0xa9, 0x63, 0xb4, 0xf1, 0xc4, 0xcb,
                0x73, 0x8b
            ]
        );

        let pt16 = [0u8; 16];
        let (ct16, tag16) = aes256_gcm_encrypt(&key, &nonce, &[], &pt16);
        assert_eq!(
            ct16,
            vec![
                0xce, 0xa7, 0x40, 0x3d, 0x4d, 0x60, 0x6b, 0x6e, 0x07, 0x4e, 0xc5, 0xd3, 0xba, 0xf3,
                0x9d, 0x18
            ]
        );
        assert_eq!(
            tag16,
            [
                0xd0, 0xd1, 0xc8, 0xa7, 0x99, 0x99, 0x6b, 0xf0, 0x26, 0x5b, 0x98, 0xb5, 0xd4, 0x8a,
                0xb9, 0x19
            ]
        );
        assert_eq!(
            aes256_gcm_decrypt(&key, &nonce, &[], &ct16, &tag16).unwrap(),
            pt16
        );
        let mut bad_tag = tag16;
        bad_tag[0] ^= 1;
        assert!(aes256_gcm_decrypt(&key, &nonce, &[], &ct16, &bad_tag).is_err());

        // KDNet packet round-trip + tamper detection
        let kd_key = KdNetKey::from_dotted_base36("1a2b.3c4d.5e6f.7g8h").unwrap();
        let req = KdManipulateState {
            api: KdApiNumber::ReadVirtualMemory,
            processor: 0,
            target_address: 0xFFFF_F800_0010_0000,
            byte_count: 64,
            status: 0,
            data: vec![0x90, 0xC3],
        };
        let mut wire = encode_kdnet_packet(&kd_key, 7, 0, &req);
        let (seq, dir, dec) = decode_kdnet_packet(&kd_key, &wire).unwrap();
        assert_eq!(seq, 7);
        assert_eq!(dir, 0);
        assert_eq!(dec, req);
        wire[30] ^= 0xFF;
        assert!(decode_kdnet_packet(&kd_key, &wire).is_err());

        // Microsoft KDNet v2 (11-byte header + 56-byte DbgKdManipulateState64)
        let ms_key = KdNetKey::from_microsoft_base36("1a2b.3c4d.5e6f.7g8h").unwrap();
        assert_eq!(
            &ms_key.raw[0..8],
            &u64::from_str_radix("1a2b", 36).unwrap().to_le_bytes()
        );
        let mut v2_wire = encode_kdnet_v2_packet(&ms_key, 42, 0, 1, &req);
        assert_eq!(&v2_wire[0..4], b"KNDT");
        let (v2_seq, v2_type, v2_dir, v2_dec) = decode_kdnet_v2_packet(&ms_key, &v2_wire).unwrap();
        assert_eq!((v2_seq, v2_type, v2_dir), (42, 0, 1));
        assert_eq!(v2_dec, req);
        v2_wire[KDNET_V2_HEADER_LEN + 4] ^= 0x40;
        assert!(decode_kdnet_v2_packet(&ms_key, &v2_wire).is_err());

        // NIST SP 800-38A F.2.5/F.2.6 AES-256-CBC (first block) + HMAC-SHA256 RFC 4231 Test Case 2
        let cbc_key: [u8; 32] = [
            0x60, 0x3d, 0xeb, 0x10, 0x15, 0xca, 0x71, 0xbe, 0x2b, 0x73, 0xae, 0xf0, 0x85, 0x7d,
            0x77, 0x81, 0x1f, 0x35, 0x2c, 0x07, 0x3b, 0x61, 0x08, 0xd7, 0x2d, 0x98, 0x10, 0xa3,
            0x09, 0x14, 0xdf, 0xf4,
        ];
        let cbc_iv: [u8; 16] = [
            0x00, 0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08, 0x09, 0x0a, 0x0b, 0x0c, 0x0d,
            0x0e, 0x0f,
        ];
        let cbc_pt: [u8; 16] = [
            0x6b, 0xc1, 0xbe, 0xe2, 0x2e, 0x40, 0x9f, 0x96, 0xe9, 0x3d, 0x7e, 0x11, 0x73, 0x93,
            0x17, 0x2a,
        ];
        let cbc_ct = aes256_cbc_encrypt(&cbc_key, &cbc_iv, &cbc_pt);
        assert_eq!(
            &cbc_ct[..16],
            &[
                0xf5, 0x8c, 0x4c, 0x04, 0xd6, 0xe5, 0xf1, 0xba, 0x77, 0x9e, 0xab, 0xfb, 0x5f, 0x7b,
                0xfb, 0xd6
            ]
        );
        assert_eq!(
            aes256_cbc_decrypt(&cbc_key, &cbc_iv, &cbc_ct).unwrap(),
            cbc_pt
        );

        assert_eq!(
            hmac_sha256(b"Jefe", b"what do ya want for nothing?"),
            [
                0x5b, 0xdc, 0xc1, 0x46, 0xbf, 0x60, 0x75, 0x4e, 0x6a, 0x04, 0x24, 0x26, 0x08, 0x95,
                0x75, 0xc7, 0x5a, 0x00, 0x3f, 0x08, 0x9d, 0x27, 0x39, 0x83, 0x9d, 0xec, 0x58, 0xb9,
                0x64, 0xec, 0x38, 0x43
            ]
        );

        let mut ms_cbc =
            encode_kdnet_ms_cbc_packet(&ms_key, 12, KDNET_PACKET_TYPE_DATA, 0, &cbc_iv, &req);
        let (s_no, p_type, d, dec_ms) = decode_kdnet_ms_cbc_packet(&ms_key, &ms_cbc).unwrap();
        assert_eq!((s_no, p_type, d), (12, KDNET_PACKET_TYPE_DATA, 0));
        assert_eq!(dec_ms, req);
        ms_cbc[20] ^= 0x01;
        assert!(decode_kdnet_ms_cbc_packet(&ms_key, &ms_cbc).is_err());
    }
}
