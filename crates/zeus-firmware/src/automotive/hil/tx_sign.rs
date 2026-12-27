#![forbid(unsafe_code)]

use super::{HilBusKind, HilFrame, SafetyAuditEvent, SafetyInterlock};
use crate::automotive::crypto::aes128_cmac;
use crate::automotive::frame_re::{
    E2eProfileKind, crc8_h2f, crc8_sae_j1850, crc32_p4_compute, crc64_ecma_compute,
};
use crate::automotive::{
    CanFrame, FibexPduDef, FlexRayChannel, MessageDef, SecOcStreamSpec, flexray_frame_crc,
    flexray_header_crc,
};
use std::collections::BTreeMap;

fn crc16_ccitt(data: &[u8]) -> u16 {
    let mut crc = 0xFFFFu16;
    for &b in data {
        crc ^= u16::from(b) << 8;
        for _ in 0..8 {
            if (crc & 0x8000) != 0 {
                crc = (crc << 1) ^ 0x1021;
            } else {
                crc <<= 1;
            }
        }
    }
    crc
}

fn insert_raw_bits_dbc(
    payload: &mut [u8],
    start_bit: u16,
    len: u16,
    little_endian: bool,
    raw: u64,
) -> Result<(), String> {
    if len == 0 || len > 64 {
        return Err(format!("Unsupported signal bit length {len}."));
    }
    if little_endian {
        for i in 0..len {
            let bit_idx = usize::from(start_bit) + usize::from(i);
            let byte_idx = bit_idx / 8;
            let bit_in_byte = bit_idx % 8;
            let slot = payload
                .get_mut(byte_idx)
                .ok_or_else(|| format!("Signal bit {bit_idx} exceeds payload length"))?;
            let bit = ((raw >> i) & 1) as u8;
            if bit != 0 {
                *slot |= 1 << bit_in_byte;
            } else {
                *slot &= !(1 << bit_in_byte);
            }
        }
    } else {
        let mut cur_bit = start_bit as isize;
        for idx in 0..len {
            if cur_bit < 0 {
                return Err("Negative Motorola bit position while packing DBC signal.".into());
            }
            let byte_idx = (cur_bit as usize) / 8;
            let bit_in_byte = (cur_bit as usize) % 8;
            let slot = payload
                .get_mut(byte_idx)
                .ok_or_else(|| format!("Motorola byte {byte_idx} exceeds payload length"))?;
            let src_shift = len - 1 - idx;
            let bit = ((raw >> src_shift) & 1) as u8;
            if bit != 0 {
                *slot |= 1 << bit_in_byte;
            } else {
                *slot &= !(1 << bit_in_byte);
            }
            if bit_in_byte == 0 {
                cur_bit += 15;
            } else {
                cur_bit -= 1;
            }
        }
    }
    Ok(())
}

fn insert_raw_bits_fibex(
    payload: &mut [u8],
    start_bit: u16,
    len_bits: u16,
    is_big_endian: bool,
    raw: u64,
) -> Result<(), String> {
    let len = usize::from(len_bits.min(64));
    if len == 0 {
        return Err("Unsupported zero-bit FIBEX signal.".into());
    }
    if is_big_endian {
        for (bit_pos, i) in (usize::from(start_bit)..).zip(0..len) {
            let byte_idx = bit_pos / 8;
            let bit_in_byte = 7 - (bit_pos % 8);
            let slot = payload
                .get_mut(byte_idx)
                .ok_or_else(|| format!("FIBEX bit {bit_pos} exceeds PDU length"))?;
            let bit = ((raw >> (len - 1 - i)) & 1) as u8;
            if bit != 0 {
                *slot |= 1 << bit_in_byte;
            } else {
                *slot &= !(1 << bit_in_byte);
            }
        }
    } else {
        for i in 0..len {
            let bit_pos = usize::from(start_bit) + i;
            let byte_idx = bit_pos / 8;
            let bit_in_byte = bit_pos % 8;
            let slot = payload
                .get_mut(byte_idx)
                .ok_or_else(|| format!("FIBEX bit {bit_pos} exceeds PDU length"))?;
            let bit = ((raw >> i) & 1) as u8;
            if bit != 0 {
                *slot |= 1 << bit_in_byte;
            } else {
                *slot &= !(1 << bit_in_byte);
            }
        }
    }
    Ok(())
}

fn physical_to_raw(phys: f64, scale: f64, offset: f64, len_bits: u16, is_signed: bool) -> u64 {
    let denom = if scale.abs() < 1e-18 { 1.0 } else { scale };
    let scaled = ((phys - offset) / denom).round();
    if len_bits >= 64 {
        return if is_signed {
            (scaled as i64) as u64
        } else {
            scaled.max(0.0) as u64
        };
    }
    let mask = (1u64 << len_bits) - 1;
    if is_signed {
        let min_s = -(1i64 << (len_bits - 1));
        let max_s = (1i64 << (len_bits - 1)) - 1;
        let clamped = (scaled as i64).clamp(min_s, max_s);
        (clamped as u64) & mask
    } else {
        let clamped = scaled.clamp(0.0, mask as f64) as u64;
        clamped & mask
    }
}

/// Encode named physical signal values into a CAN/CAN-FD payload defined by `MessageDef`.
pub fn encode_dbc_signals(
    msg: &MessageDef,
    values: &BTreeMap<String, f64>,
    now_us: u64,
    interlock: Option<&mut SafetyInterlock>,
) -> Result<(Vec<u8>, Vec<SafetyAuditEvent>), String> {
    let min_bytes = usize::from(msg.dlc).max(
        msg.signals
            .iter()
            .map(|s| usize::from(s.start_bit) / 8 + usize::from(s.length_bits.div_ceil(8)) + 1)
            .max()
            .unwrap_or(0),
    );
    let len = usize::from(msg.dlc).max(min_bytes.min(64)).max(8);
    let mut payload = vec![
        0u8;
        if msg.dlc > 0 {
            usize::from(msg.dlc)
        } else {
            len
        }
    ];
    let events = patch_dbc_signals_in_place(msg, &mut payload, values, now_us, interlock)?;
    Ok((payload, events))
}

/// Update specified physical signal values in an existing CAN/CAN-FD payload buffer.
pub fn patch_dbc_signals_in_place(
    msg: &MessageDef,
    payload: &mut [u8],
    values: &BTreeMap<String, f64>,
    now_us: u64,
    mut interlock: Option<&mut SafetyInterlock>,
) -> Result<Vec<SafetyAuditEvent>, String> {
    let before_events = interlock.as_ref().map_or(0, |i| i.events.len());
    for sig in &msg.signals {
        let Some(&phys_in) = values.get(&sig.name) else {
            continue;
        };
        let phys = if let Some(il) = interlock.as_deref_mut() {
            il.clamp_signal(now_us, &sig.name, phys_in)
        } else {
            phys_in
        };
        let raw = physical_to_raw(phys, sig.scale, sig.offset, sig.length_bits, sig.is_signed);
        insert_raw_bits_dbc(
            payload,
            sig.start_bit,
            sig.length_bits,
            sig.is_little_endian,
            raw,
        )?;
    }
    Ok(interlock
        .map(|i| i.events[before_events..].to_vec())
        .unwrap_or_default())
}

/// Encode named physical signal values into a FlexRay FIBEX PDU buffer.
pub fn encode_fibex_signals(
    pdu: &FibexPduDef,
    values: &BTreeMap<String, f64>,
    now_us: u64,
    mut interlock: Option<&mut SafetyInterlock>,
) -> Result<(Vec<u8>, Vec<SafetyAuditEvent>), String> {
    let mut payload = vec![0u8; usize::from(pdu.byte_length).max(2)];
    let before_events = interlock.as_ref().map_or(0, |i| i.events.len());
    for sig in &pdu.signals {
        let Some(&phys_in) = values.get(&sig.name) else {
            continue;
        };
        let phys = if let Some(il) = interlock.as_deref_mut() {
            il.clamp_signal(now_us, &sig.name, phys_in)
        } else {
            phys_in
        };
        let raw = physical_to_raw(phys, sig.scale, sig.offset, sig.length_bits, sig.is_signed);
        insert_raw_bits_fibex(
            &mut payload,
            sig.start_bit,
            sig.length_bits,
            sig.is_big_endian,
            raw,
        )?;
    }
    let new_events = interlock
        .map(|i| i.events[before_events..].to_vec())
        .unwrap_or_default();
    Ok((payload, new_events))
}

#[derive(Clone, Debug)]
pub struct E2eTxSigner {
    pub profile: E2eProfileKind,
    pub data_id: u32,
    pub counter: u64,
}

impl E2eTxSigner {
    pub fn new(profile: E2eProfileKind, data_id: u32) -> Self {
        Self {
            profile,
            data_id,
            counter: 0,
        }
    }

    pub fn sign_in_place(&mut self, payload: &mut Vec<u8>) -> u64 {
        let ctr = self.counter;
        match self.profile {
            E2eProfileKind::Profile1 => {
                if payload.len() < 2 {
                    payload.resize(8, 0);
                }
                let c = (ctr % 15) as u8;
                payload[1] = (payload[1] & 0xF0) | (c & 0x0F);
                let mut input = Vec::with_capacity(payload.len() + 1);
                input.extend_from_slice(&payload[1..]);
                input.extend_from_slice(&(self.data_id as u16).to_le_bytes());
                payload[0] = crc8_sae_j1850(&input);
                self.counter = (ctr + 1) % 15;
            }
            E2eProfileKind::Profile2 => {
                if payload.len() < 2 {
                    payload.resize(8, 0);
                }
                let c = (ctr & 0x0F) as u8;
                payload[1] = (payload[1] & 0xF0) | c;
                let mut input = Vec::with_capacity(payload.len());
                input.extend_from_slice(&payload[1..]);
                input.push(self.data_id as u8);
                payload[0] = crc8_h2f(&input);
                self.counter = (ctr + 1) & 0x0F;
            }
            E2eProfileKind::Profile4 => {
                if payload.len() < 12 {
                    payload.resize(12, 0);
                }
                let plen = payload.len() as u16;
                payload[0..2].copy_from_slice(&plen.to_be_bytes());
                payload[2..4].copy_from_slice(&(ctr as u16).to_be_bytes());
                payload[4..8].copy_from_slice(&self.data_id.to_be_bytes());
                let mut input = Vec::with_capacity(payload.len() - 4);
                input.extend_from_slice(&payload[0..8]);
                input.extend_from_slice(&payload[12..]);
                let crc = crc32_p4_compute(&input);
                payload[8..12].copy_from_slice(&crc.to_be_bytes());
                self.counter = (ctr + 1) & 0xFFFF;
            }
            E2eProfileKind::Profile5 => {
                if payload.len() < 3 {
                    payload.resize(8, 0);
                }
                payload[2] = (ctr & 0xFF) as u8;
                let mut input = Vec::with_capacity(payload.len());
                input.extend_from_slice(&payload[2..]);
                input.extend_from_slice(&(self.data_id as u16).to_le_bytes());
                let crc = crc16_ccitt(&input);
                payload[0..2].copy_from_slice(&crc.to_le_bytes());
                self.counter = (ctr + 1) & 0xFF;
            }
            E2eProfileKind::Profile6 => {
                if payload.len() < 5 {
                    payload.resize(8, 0);
                }
                let plen = payload.len() as u16;
                payload[2..4].copy_from_slice(&plen.to_be_bytes());
                payload[4] = (ctr & 0xFF) as u8;
                let mut input = Vec::with_capacity(payload.len());
                input.extend_from_slice(&payload[2..]);
                input.extend_from_slice(&(self.data_id as u16).to_be_bytes());
                let crc = crc16_ccitt(&input);
                payload[0..2].copy_from_slice(&crc.to_be_bytes());
                self.counter = (ctr + 1) & 0xFF;
            }
            E2eProfileKind::Profile7 => {
                if payload.len() < 20 {
                    payload.resize(20, 0);
                }
                let plen = payload.len() as u32;
                payload[8..12].copy_from_slice(&plen.to_be_bytes());
                payload[12..16].copy_from_slice(&(ctr as u32).to_be_bytes());
                payload[16..20].copy_from_slice(&self.data_id.to_be_bytes());
                let crc = crc64_ecma_compute(&payload[8..]);
                payload[0..8].copy_from_slice(&crc.to_be_bytes());
                self.counter = (ctr + 1) & 0xFFFF_FFFF;
            }
        }
        ctr
    }
}

#[derive(Clone, Debug)]
pub struct SecOcTxSigner {
    pub spec: SecOcStreamSpec,
    pub freshness: u64,
}

impl SecOcTxSigner {
    pub fn new(spec: SecOcStreamSpec) -> Self {
        let initial = spec.initial_freshness_hint.unwrap_or(1);
        Self {
            spec,
            freshness: initial,
        }
    }

    pub fn sign_authentic(&mut self, authentic_payload: &[u8]) -> (Vec<u8>, u64) {
        let fv = self.freshness;
        let out = self.sign_with_freshness(authentic_payload, fv);
        self.freshness = self.freshness.wrapping_add(1);
        (out, fv)
    }

    pub fn sign_with_freshness(&self, authentic_payload: &[u8], full_freshness: u64) -> Vec<u8> {
        let fv_tx_bytes = usize::from(self.spec.freshness_tx_bits.div_ceil(8)).clamp(1, 8);
        let mac_tx_bytes = usize::from(self.spec.auth_info_tx_bits.div_ceil(8)).clamp(1, 16);
        let fv_total_bytes = usize::from(self.spec.freshness_total_bits.div_ceil(8)).clamp(1, 8);

        let mut msg = Vec::with_capacity(2 + authentic_payload.len() + fv_total_bytes);
        msg.extend_from_slice(&self.spec.data_id.to_be_bytes());
        msg.extend_from_slice(authentic_payload);
        let fv_be = full_freshness.to_be_bytes();
        msg.extend_from_slice(&fv_be[8 - fv_total_bytes..]);
        let full_mac = aes128_cmac(&self.spec.key, &msg);

        let mut out = Vec::with_capacity(authentic_payload.len() + fv_tx_bytes + mac_tx_bytes);
        out.extend_from_slice(authentic_payload);
        if self.spec.little_endian_fv {
            let fv_le = full_freshness.to_le_bytes();
            out.extend_from_slice(&fv_le[..fv_tx_bytes]);
        } else {
            out.extend_from_slice(&fv_be[8 - fv_tx_bytes..]);
        }
        out.extend_from_slice(&full_mac[..mac_tx_bytes]);
        out
    }
}

pub fn encode_socketcan_can_or_fd(frame: &HilFrame) -> Vec<u8> {
    let raw_id = if frame.extended {
        (frame.id & 0x1FFF_FFFF) | 0x8000_0000
    } else {
        frame.id & 0x7FF
    };
    let is_fd = frame.fd || matches!(frame.bus, HilBusKind::CanFd) || frame.payload.len() > 8;
    let total = if is_fd { 72 } else { 16 };
    let max_pay = if is_fd { 64 } else { 8 };
    let dlen = frame.payload.len().min(max_pay);
    let mut pkt = vec![0u8; total];
    pkt[0..4].copy_from_slice(&raw_id.to_be_bytes());
    pkt[4] = dlen as u8;
    if is_fd {
        pkt[5] = 0x04 | if frame.brs { 0x01 } else { 0x00 };
    }
    pkt[8..8 + dlen].copy_from_slice(&frame.payload[..dlen]);
    pkt
}

pub fn encode_socketcan_canxl(frame: &HilFrame) -> Vec<u8> {
    let mut pkt = Vec::with_capacity(12 + frame.payload.len());
    let prio_vcid = (u32::from(frame.vcid) << 16) | (frame.id & 0x7FF);
    pkt.extend_from_slice(&prio_vcid.to_be_bytes());
    pkt.push(0x80); // XLF
    pkt.push(frame.sdt);
    let dlen = frame.payload.len().min(2048) as u16;
    pkt.extend_from_slice(&dlen.to_le_bytes());
    pkt.extend_from_slice(&0xCAFE_BABEu32.to_le_bytes());
    pkt.extend_from_slice(&frame.payload[..usize::from(dlen)]);
    pkt
}

pub fn encode_flexray_linktype_210(frame: &HilFrame) -> Vec<u8> {
    let slot_id = (frame.id as u16) & 0x07FF;
    let words = ((frame.payload.len().div_ceil(2)).min(127)) as u8;
    let payload_len_even = usize::from(words) * 2;
    let is_ch_b = frame.channel == 2;
    let meas_hdr = 0x01u8 | if is_ch_b { 0x80 } else { 0x00 };
    let fr_channel = if is_ch_b {
        FlexRayChannel::B
    } else {
        FlexRayChannel::A
    };
    let hcrc = flexray_header_crc(false, false, slot_id, words);
    // Byte 0 of 5B FlexRay header: bit5 = NFI (1 = non-null data frame), bits 2..0 = slot_id[10:8]
    let hdr = [
        0x20u8 | (((slot_id >> 8) & 0x07) as u8),
        (slot_id & 0xFF) as u8,
        ((words & 0x7F) << 1) | (((hcrc >> 10) & 1) as u8),
        ((hcrc >> 2) & 0xFF) as u8,
        (((hcrc & 0x03) as u8) << 6) | (frame.cycle & 0x3F),
    ];
    let mut padded = frame.payload.clone();
    padded.resize(payload_len_even, 0);
    let fcrc = flexray_frame_crc(fr_channel, &hdr, &padded);

    let mut raw_fr = Vec::with_capacity(2 + 5 + payload_len_even + 3);
    raw_fr.push(meas_hdr);
    raw_fr.push(0x00); // err_flags
    raw_fr.extend_from_slice(&hdr);
    raw_fr.extend_from_slice(&padded);
    raw_fr.extend_from_slice(&fcrc.to_be_bytes()[1..4]);
    raw_fr
}

pub fn encode_doip_diag(sa: u16, ta: u16, uds_payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(12 + uds_payload.len());
    out.extend_from_slice(&[0x02, 0xFD, 0x80, 0x01]);
    out.extend_from_slice(&((4 + uds_payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(&sa.to_be_bytes());
    out.extend_from_slice(&ta.to_be_bytes());
    out.extend_from_slice(uds_payload);
    out
}

pub fn encode_someip(
    service_id: u16,
    method_id: u16,
    client_id: u16,
    session_id: u16,
    msg_type: u8,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(16 + payload.len());
    out.extend_from_slice(&service_id.to_be_bytes());
    out.extend_from_slice(&method_id.to_be_bytes());
    out.extend_from_slice(&((8 + payload.len()) as u32).to_be_bytes());
    out.extend_from_slice(&client_id.to_be_bytes());
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&[0x01, 0x01, msg_type, 0x00]);
    out.extend_from_slice(payload);
    out
}

#[allow(clippy::too_many_arguments)]
pub fn encode_someip_sd_offer(
    flags: u8,
    session_id: u16,
    service_id: u16,
    instance_id: u16,
    major_version: u8,
    ttl: u32,
    minor_version: u32,
    ip: [u8; 4],
    l4_proto: u8,
    port: u16,
) -> Vec<u8> {
    let mut entry = Vec::with_capacity(16);
    entry.extend_from_slice(&[0x01, 0x00, 0x00, 0x10]); // OfferService, idx1=0, num1=1
    entry.extend_from_slice(&service_id.to_be_bytes());
    entry.extend_from_slice(&instance_id.to_be_bytes());
    entry.push(major_version);
    entry.extend_from_slice(&ttl.to_be_bytes()[1..4]);
    entry.extend_from_slice(&minor_version.to_be_bytes());

    let mut opt = Vec::with_capacity(12);
    opt.extend_from_slice(&9u16.to_be_bytes());
    opt.extend_from_slice(&[0x04, 0x00]);
    opt.extend_from_slice(&ip);
    opt.extend_from_slice(&[0x00, l4_proto]);
    opt.extend_from_slice(&port.to_be_bytes());

    let mut sd = Vec::with_capacity(12 + entry.len() + opt.len());
    sd.push(flags);
    sd.extend_from_slice(&[0, 0, 0]);
    sd.extend_from_slice(&(entry.len() as u32).to_be_bytes());
    sd.extend_from_slice(&entry);
    sd.extend_from_slice(&(opt.len() as u32).to_be_bytes());
    sd.extend_from_slice(&opt);
    encode_someip(0xFFFF, 0x8100, 0x0000, session_id, 0x02, &sd)
}

pub fn encode_eth_ipv4_udp(
    src_ip: [u8; 4],
    dst_ip: [u8; 4],
    src_port: u16,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let udp_len = (8 + payload.len()) as u16;
    let ip_len = (20 + usize::from(udp_len)) as u16;
    let mut pkt = Vec::with_capacity(14 + usize::from(ip_len));
    // Ethernet header
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    pkt.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    pkt.extend_from_slice(&0x0800u16.to_be_bytes());
    // IPv4 header
    let ip_start = pkt.len();
    pkt.extend_from_slice(&[0x45, 0x00]);
    pkt.extend_from_slice(&ip_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x01, 0x40, 0x00, 64, 17, 0x00, 0x00]);
    pkt.extend_from_slice(&src_ip);
    pkt.extend_from_slice(&dst_ip);
    let mut csum = 0u32;
    let (chunks, _) = pkt[ip_start..ip_start + 20].as_chunks::<2>();
    for chunk in chunks {
        csum += u32::from(u16::from_be_bytes(*chunk));
    }
    while (csum >> 16) != 0 {
        csum = (csum & 0xFFFF) + (csum >> 16);
    }
    let ip_csum = !(csum as u16);
    pkt[ip_start + 10..ip_start + 12].copy_from_slice(&ip_csum.to_be_bytes());
    // UDP header
    pkt.extend_from_slice(&src_port.to_be_bytes());
    pkt.extend_from_slice(&dst_port.to_be_bytes());
    pkt.extend_from_slice(&udp_len.to_be_bytes());
    pkt.extend_from_slice(&[0x00, 0x00]);
    pkt.extend_from_slice(payload);
    pkt
}

pub fn encode_slcan_line(frame: &CanFrame) -> String {
    let mut hex = String::with_capacity(frame.data.len() * 2);
    for b in &frame.data {
        hex.push_str(&format!("{b:02X}"));
    }
    let prefix = match (frame.fd, frame.extended) {
        (true, false) => format!(
            "d{:03X}{:X}",
            frame.id & 0x7FF,
            dlc_to_fd_nibble(frame.data.len())
        ),
        (true, true) => format!(
            "D{:08X}{:X}",
            frame.id & 0x1FFF_FFFF,
            dlc_to_fd_nibble(frame.data.len())
        ),
        (false, false) => format!("t{:03X}{:X}", frame.id & 0x7FF, frame.data.len().min(8)),
        (false, true) => format!(
            "T{:08X}{:X}",
            frame.id & 0x1FFF_FFFF,
            frame.data.len().min(8)
        ),
    };
    format!("{prefix}{hex}\r")
}

fn dlc_to_fd_nibble(len: usize) -> u8 {
    match len {
        0..=8 => len as u8,
        9..=12 => 9,
        13..=16 => 10,
        17..=20 => 11,
        21..=24 => 12,
        25..=32 => 13,
        33..=48 => 14,
        _ => 15,
    }
}

pub fn parse_slcan_line(line: &str) -> Option<CanFrame> {
    let s = line.trim();
    let tag = s.as_bytes().first().copied()?;
    let (fd, extended, id_len) = match tag {
        b't' => (false, false, 3),
        b'T' => (false, true, 8),
        b'd' => (true, false, 3),
        b'D' => (true, true, 8),
        _ => return None,
    };
    if s.len() < 1 + id_len + 1 {
        return None;
    }
    let id = u32::from_str_radix(&s[1..1 + id_len], 16).ok()?;
    let hex_data = &s[1 + id_len + 1..];
    if !hex_data.len().is_multiple_of(2) {
        return None;
    }
    let mut data = Vec::with_capacity(hex_data.len() / 2);
    for i in (0..hex_data.len()).step_by(2) {
        data.push(u8::from_str_radix(&hex_data[i..i + 2], 16).ok()?);
    }
    Some(CanFrame {
        timestamp_s: 0.0,
        channel: 0,
        id,
        extended,
        fd,
        is_tx: false,
        data,
        message_name: None,
        decoded_signals: Vec::new(),
    })
}

pub fn encode_socketcand_send(frame: &CanFrame) -> String {
    let hex: Vec<String> = frame.data.iter().map(|b| format!("{b:02X}")).collect();
    if hex.is_empty() {
        format!("< send {:X} {} >", frame.id, frame.data.len())
    } else {
        format!(
            "< send {:X} {} {} >",
            frame.id,
            frame.data.len(),
            hex.join(" ")
        )
    }
}

pub fn parse_socketcand_frame(line: &str) -> Option<CanFrame> {
    let trimmed = line.trim().strip_prefix('<')?.strip_suffix('>')?.trim();
    let mut parts = trimmed.split_whitespace();
    let cmd = parts.next()?;
    if cmd != "frame" && cmd != "send" {
        return None;
    }
    let id_str = parts.next()?;
    let id = u32::from_str_radix(id_str.trim_start_matches("0x"), 16).ok()?;
    let second = parts.next()?;
    let data: Vec<u8> = if cmd == "frame" && second.contains('.') {
        // `< frame ID TIMESTAMP HEXDATA >`
        parts
            .filter_map(|p| {
                if p.len() == 2 {
                    u8::from_str_radix(p, 16).ok()
                } else {
                    None
                }
            })
            .collect()
    } else {
        parts
            .filter_map(|p| u8::from_str_radix(p, 16).ok())
            .collect()
    };
    Some(CanFrame {
        timestamp_s: 0.0,
        channel: 0,
        id,
        extended: id_str.len() > 3 || id > 0x7FF,
        fd: data.len() > 8,
        is_tx: false,
        data,
        message_name: None,
        decoded_signals: Vec::new(),
    })
}

const ZPRB_MAGIC: &[u8; 4] = b"ZPRB";

/// Encode a `HilFrame` into HoZ's compact binary UDP probe wire format (`ZPRB` v1).
pub fn encode_zeus_probe_packet(frame: &HilFrame) -> Vec<u8> {
    let mut out = Vec::with_capacity(38 + frame.payload.len());
    out.extend_from_slice(ZPRB_MAGIC);
    out.push(1); // version
    out.push(frame.bus.to_wire_u8());
    out.push(frame.channel);
    let flags = (u8::from(frame.extended)) | (u8::from(frame.fd) << 1) | (u8::from(frame.brs) << 2);
    out.push(flags);
    out.extend_from_slice(&frame.timestamp_us.to_le_bytes());
    out.extend_from_slice(&frame.id.to_le_bytes());
    out.push(frame.vcid);
    out.push(frame.sdt);
    out.push(frame.cycle);
    out.push(0);
    out.extend_from_slice(&frame.src_ip.unwrap_or([127, 0, 0, 1]));
    out.extend_from_slice(&frame.dst_ip.unwrap_or([127, 0, 0, 1]));
    out.extend_from_slice(&frame.src_port.to_le_bytes());
    out.extend_from_slice(&frame.dst_port.to_le_bytes());
    let plen = frame.payload.len().min(u16::MAX as usize) as u16;
    out.extend_from_slice(&plen.to_le_bytes());
    out.extend_from_slice(&frame.payload[..usize::from(plen)]);
    out
}

/// Decode a binary `ZPRB` v1 packet back into `HilFrame`.
pub fn decode_zeus_probe_packet(pkt: &[u8]) -> Result<HilFrame, String> {
    if pkt.len() < 36 || &pkt[0..4] != ZPRB_MAGIC {
        return Err("Invalid ZPRB packet header.".into());
    }
    if pkt[4] != 1 {
        return Err(format!("Unsupported ZPRB version {}.", pkt[4]));
    }
    let bus = HilBusKind::from_wire_u8(pkt[5])
        .ok_or_else(|| format!("Unknown ZPRB bus kind {}.", pkt[5]))?;
    let channel = pkt[6];
    let flags = pkt[7];
    let timestamp_us = u64::from_le_bytes(pkt[8..16].try_into().unwrap());
    let id = u32::from_le_bytes(pkt[16..20].try_into().unwrap());
    let vcid = pkt[20];
    let sdt = pkt[21];
    let cycle = pkt[22];
    let src_ip = [pkt[24], pkt[25], pkt[26], pkt[27]];
    let dst_ip = [pkt[28], pkt[29], pkt[30], pkt[31]];
    let src_port = u16::from_le_bytes([pkt[32], pkt[33]]);
    let dst_port = u16::from_le_bytes([pkt[34], pkt[35]]);
    let plen = usize::from(u16::from_le_bytes([pkt[36], pkt[37]]));
    if pkt.len() < 38 + plen {
        return Err("Truncated ZPRB payload.".into());
    }
    Ok(HilFrame {
        timestamp_us,
        bus,
        channel,
        id,
        extended: (flags & 1) != 0,
        fd: (flags & 2) != 0,
        brs: (flags & 4) != 0,
        vcid,
        sdt,
        cycle,
        src_ip: Some(src_ip),
        dst_ip: Some(dst_ip),
        src_port,
        dst_port,
        payload: pkt[38..38 + plen].to_vec(),
        tags: Vec::new(),
    })
}
