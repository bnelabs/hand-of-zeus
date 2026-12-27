#![forbid(unsafe_code)]

//! Structure-aware cellular (`5G-NAS`, `LTE-NAS`, `RRC UPER`, `GTP`, `Diameter`, `SIP/SDP`)
//! and IoT (`BLE ATT`, `Zigbee`, `MQTT`, `CoAP`) seed generators & mutators.

use crate::ecu_fuzz::{FuzzProtocol, SplitMix64};

/// Protocol numeric IDs shared with compiled C11 `fast_rehost` (`bare_metal.rs`).
pub fn protocol_id(p: FuzzProtocol) -> u8 {
    match p {
        FuzzProtocol::Raw => 0,
        FuzzProtocol::Can => 1,
        FuzzProtocol::IsoTp => 2,
        FuzzProtocol::Uds => 3,
        FuzzProtocol::SomeIp => 4,
        FuzzProtocol::Nas5g => 5,
        FuzzProtocol::NasLte => 6,
        FuzzProtocol::RrcUper => 7,
        FuzzProtocol::SipSdp => 8,
        FuzzProtocol::Gtp => 9,
        FuzzProtocol::Diameter => 10,
        FuzzProtocol::BleAtt => 11,
        FuzzProtocol::Zigbee => 12,
        FuzzProtocol::Mqtt => 13,
        FuzzProtocol::Coap => 14,
    }
}

/// Spec-valid initial seed corpus for telecom and IoT protocols.
pub(crate) fn telecom_protocol_seeds(protocol: FuzzProtocol) -> Vec<Vec<u8>> {
    match protocol {
        FuzzProtocol::Nas5g => vec![
            // Plain 5GMM RegistrationRequest (0x41) with SUCI IE (len 13)
            vec![
                0x7E, 0x00, 0x41, 0x79, 0x00, 0x0D, 0x01, 0x00, 0xF1, 0x10, 0x00, 0x00, 0x00, 0x00,
                0x12, 0x34, 0x56, 0x78, 0x90, 0x2E, 0x02, 0xF0, 0xF0,
            ],
            // 5GMM AuthenticationRequest (0x56)
            vec![0x7E, 0x00, 0x56, 0x01, 0x02, 0x21, 0x10, 0xAA, 0xBB, 0xCC],
            // 5GMM SecurityModeCommand (0x5D, NEA2/NIA2)
            vec![0x7E, 0x00, 0x5D, 0x22, 0x01, 0x04, 0xF0, 0xF0, 0xF0, 0xF0],
            // 5GMM IdentityResponse (0x5C) & Deregistration (0x45)
            vec![0x7E, 0x00, 0x5C, 0x00, 0x08, 0x01, 0x00, 0xF1, 0x10, 0, 0, 0, 1],
            // 5GSM PDUSessionEstablishmentRequest (EPD 0x2E)
            vec![0x2E, 0x01, 0x01, 0xC1, 0xFF, 0xFF, 0x91, 0x01],
        ],
        FuzzProtocol::NasLte => vec![
            // EMM AttachRequest (0x41)
            vec![
                0x07, 0x41, 0x72, 0x05, 0xF4, 0x11, 0x22, 0x33, 0x44, 0x02, 0x80, 0x20,
            ],
            // EMM IdentityResponse (0x56)
            vec![0x07, 0x56, 0x08, 0x09, 0x10, 0x10, 0x10, 0x32, 0x54, 0x76],
            // EMM SecurityModeCommand (0x5D)
            vec![0x07, 0x5D, 0x22, 0x01, 0x02, 0xE0, 0xE0],
            // ESM PDNConnectivityRequest (0xD0)
            vec![0x02, 0x01, 0xD0, 0x11, 0x01, 0x28, 0x04, 0x69, 0x6D, 0x73],
        ],
        FuzzProtocol::RrcUper => vec![
            // NR UL-DCCH RRCSetupComplete (c1=2) with dedicatedNAS-Message 7e0043
            vec![0x12, 0x10, 0x00, 0xDF, 0x80, 0x10, 0xD8, 0x02, 0x46, 0x8A],
            // NR DL-DCCH DLInformationTransfer (c1=5) with 7e005b01
            vec![0x2A, 0x80, 0x8F, 0xC0, 0x0B, 0x60, 0x20],
            // NR DL-DCCH SecurityModeCommand (c1=9)
            vec![0x48, 0x04, 0x40, 0x00],
            // NR UL-CCCH RRCSetupRequest
            vec![0x01, 0x12, 0x34, 0x56, 0x78, 0x90],
        ],
        FuzzProtocol::SipSdp => vec![
            b"INVITE sip:1001@ims.mnc001.mcc001.3gppnetwork.org SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\nContent-Type: application/sdp\r\nContent-Length: 14\r\n\r\nv=0\r\no=- 0 0\r\n".to_vec(),
            b"REGISTER sip:ims.local SIP/2.0\r\nVia: SIP/2.0/TCP 10.0.0.2:5060\r\nCSeq: 1 REGISTER\r\nContent-Length: 0\r\n\r\n".to_vec(),
            b"BYE sip:1001@ims.local SIP/2.0\r\nCSeq: 2 BYE\r\nContent-Length: 0\r\n\r\n".to_vec(),
        ],
        FuzzProtocol::Gtp => vec![
            // GTPv2-C CreateSessionRequest (msg=32, len=16, TEID=0, seq=1)
            vec![
                0x48, 0x20, 0x00, 0x10, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01, 0x00, 0x01, 0x00,
                0x04, 0x00, 0x00, 0x00, 0x00, 0x01,
            ],
            // GTPv2-C ModifyBearerRequest (msg=34)
            vec![
                0x48, 0x22, 0x00, 0x0C, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x02, 0x00, 0x4C, 0x00,
                0x01, 0x00, 0x00,
            ],
            // GTPv1-U GPDU (msg=255)
            vec![0x30, 0xFF, 0x00, 0x08, 0x00, 0x00, 0x00, 0x01, 0x45, 0x00, 0, 4, 0, 0, 0, 0],
        ],
        FuzzProtocol::Diameter => vec![
            // Capabilities-Exchange-Request (cmd=257, R flag, AuthAppId=0)
            vec![
                0x01, 0x00, 0x00, 0x24, 0x80, 0x00, 0x01, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                0x00, 0x01, 0x00, 0x00, 0x00, 0x02, 0x00, 0x00, 0x01, 0x08, 0x40, 0x00, 0x00, 0x0C,
                b'h', b's', b's', 0x00,
            ],
            // Authentication-Information-Request (cmd=318, S6a app=16777251)
            vec![
                0x01, 0x00, 0x00, 0x1C, 0xC0, 0x00, 0x01, 0x3E, 0x01, 0x00, 0x00, 0x23, 0x00, 0x00,
                0x00, 0x02, 0x00, 0x00, 0x00, 0x03, 0x00, 0x00, 0x01, 0x07, 0x40, 0x00, 0x00, 0x08,
            ],
        ],
        FuzzProtocol::BleAtt => vec![
            vec![0x02, 0x00, 0xF7],                   // Exchange MTU Request
            vec![0x10, 0x01, 0x00, 0xFF, 0xFF, 0x00, 0x28], // Read By Group Type
            vec![0x0A, 0x03, 0x00],                   // Read Request
            vec![0x12, 0x05, 0x00, 0xAA, 0xBB, 0xCC], // Write Request
        ],
        FuzzProtocol::Zigbee => vec![
            vec![0x41, 0x88, 0x01, 0xCA, 0xFE, 0xFF, 0xFF, 0x00, 0x01, 0x08, 0x00, 0x01, 0x02],
            vec![0x61, 0x88, 0x02, 0x12, 0x34, 0x00, 0x00, 0x00, 0x02, 0x18, 0x01, 0x0A, 0x00],
        ],
        FuzzProtocol::Mqtt => vec![
            // CONNECT v4 + "MQTT" + clientId "zeus"
            vec![
                0x10, 0x10, 0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04, 0x02, 0x00, 0x3C, 0x00, 0x04,
                b'z', b'e', b'u', b's',
            ],
            // PUBLISH topic="a/b" payload="hi"
            vec![0x30, 0x07, 0x00, 0x03, b'a', b'/', b'b', b'h', b'i'],
            // SUBSCRIBE
            vec![0x82, 0x07, 0x00, 0x01, 0x00, 0x02, b'#', 0x00, 0x00],
        ],
        FuzzProtocol::Coap => vec![
            // CON GET uri-path="core"
            vec![0x40, 0x01, 0x12, 0x34, 0xB4, b'c', b'o', b'r', b'e'],
            // CON POST token+option+payload
            vec![
                0x42, 0x02, 0x56, 0x78, 0xAA, 0xBB, 0xB3, b'a', b'p', b'i', 0xFF, b'o', b'k',
            ],
        ],
        _ => Vec::new(),
    }
}

/// Structure-aware mutation that preserves framing invariants (headers, lengths, TLV tags).
pub(crate) fn mutate_telecom_packet(
    base: &[u8],
    protocol: FuzzProtocol,
    rng: &mut SplitMix64,
) -> Vec<u8> {
    let mut out = if base.is_empty() {
        telecom_protocol_seeds(protocol)
            .into_iter()
            .next()
            .unwrap_or_else(|| vec![0; 12])
    } else {
        base.to_vec()
    };

    match protocol {
        FuzzProtocol::Nas5g => {
            if out.len() < 6 {
                out.resize(12, 0);
            }
            out[0] = if rng.next_usize(5) == 0 { 0x2E } else { 0x7E };
            out[1] = [0x00, 0x01, 0x03][rng.next_usize(3)];
            const MM_TYPES: &[u8] = &[
                0x41, 0x42, 0x43, 0x44, 0x45, 0x4E, 0x56, 0x57, 0x5C, 0x5D, 0x64,
            ];
            if out[0] == 0x7E && out[1] == 0x00 {
                out[2] = MM_TYPES[rng.next_usize(MM_TYPES.len())];
                if out.len() >= 7 {
                    let payload_len = (out.len() - 6).min(192) as u16;
                    let be = payload_len.to_be_bytes();
                    out[4] = be[0];
                    out[5] = be[1];
                }
            }
            if rng.next_usize(3) == 0 && out.len() < 128 {
                let extra = 4 + rng.next_usize(32);
                out.resize((out.len() + extra).min(192), (rng.next_u64() as u8) | 1);
                if out[0] == 0x7E && out[1] == 0x00 && out.len() >= 7 {
                    let payload_len = (out.len() - 6) as u16;
                    let be = payload_len.to_be_bytes();
                    out[4] = be[0];
                    out[5] = be[1];
                }
            } else if out.len() > 4 {
                let pos = 3 + rng.next_usize(out.len() - 3);
                out[pos] ^= 1u8 << rng.next_usize(8);
            }
        }
        FuzzProtocol::NasLte => {
            if out.len() < 4 {
                out.resize(8, 0);
            }
            out[0] = if rng.next_usize(5) == 0 { 0x02 } else { 0x07 };
            const EMM_TYPES: &[u8] = &[0x41, 0x42, 0x44, 0x48, 0x4B, 0x4E, 0x55, 0x56, 0x5C, 0x5D];
            out[1] = EMM_TYPES[rng.next_usize(EMM_TYPES.len())];
            if rng.next_usize(3) == 0 {
                let target = 6 + rng.next_usize(72);
                out.resize(target, (rng.next_u64() as u8).max(1));
            } else if out.len() > 3 {
                let pos = 2 + rng.next_usize(out.len() - 2);
                out[pos] = rng.next_u64() as u8;
            }
        }
        FuzzProtocol::RrcUper => {
            if out.len() < 4 {
                out.resize(8, 0);
            }
            let c1 = (rng.next_usize(16) as u8) << 3;
            out[0] = (out[0] & 0x87) | c1;
            let pos = 1 + rng.next_usize(out.len() - 1);
            out[pos] ^= 1u8 << rng.next_usize(8);
            if rng.next_usize(4) == 0 && out.len() < 96 {
                out.extend_from_slice(&[0x7E, 0x00, 0x43, 0x00]);
            }
        }
        FuzzProtocol::SipSdp => {
            const METHODS: &[&[u8]] = &[
                b"INVITE",
                b"REGISTER",
                b"ACK",
                b"BYE",
                b"OPTIONS",
                b"UPDATE",
            ];
            let m = METHODS[rng.next_usize(METHODS.len())];
            let body_len = 8 + rng.next_usize(64);
            let mut body = b"v=0\r\ns=".to_vec();
            while body.len() < body_len {
                body.push(b'A' + (rng.next_usize(26) as u8));
            }
            let mut msg = Vec::new();
            msg.extend_from_slice(m);
            msg.extend_from_slice(
                b" sip:1001@ims.local SIP/2.0\r\nVia: SIP/2.0/UDP 10.0.0.1:5060\r\n",
            );
            msg.extend_from_slice(format!("Content-Length: {}\r\n\r\n", body.len()).as_bytes());
            msg.extend_from_slice(&body);
            out = msg;
        }
        FuzzProtocol::Gtp => {
            if out.len() < 12 {
                out.resize(16, 0);
            }
            out[0] = if rng.next_usize(4) == 0 { 0x30 } else { 0x48 };
            const GTP_MSGS: &[u8] = &[1, 2, 16, 32, 33, 34, 35, 36, 170, 255];
            out[1] = GTP_MSGS[rng.next_usize(GTP_MSGS.len())];
            if rng.next_usize(3) == 0 {
                let target = 12 + rng.next_usize(96);
                out.resize(target, (rng.next_u64() as u8) | 1);
            } else if out.len() > 8 {
                let pos = 4 + rng.next_usize(out.len() - 4);
                out[pos] = rng.next_u64() as u8;
            }
            let body_len = (out.len().saturating_sub(if out[0] == 0x30 { 8 } else { 4 })) as u16;
            let be = body_len.to_be_bytes();
            out[2] = be[0];
            out[3] = be[1];
        }
        FuzzProtocol::Diameter => {
            if out.len() < 20 {
                out.resize(28, 0);
            }
            if rng.next_usize(3) == 0 {
                let target = (20 + rng.next_usize(80)) & !3;
                out.resize(target.max(20), rng.next_u64() as u8);
            }
            let dlen = (out.len().min(0x00FF_FFFF) as u32).to_be_bytes();
            out[0] = 0x01;
            out[1] = dlen[1];
            out[2] = dlen[2];
            out[3] = dlen[3];
            out[4] = if rng.next_usize(2) == 0 { 0x80 } else { 0xC0 };
            const CMDS: &[u32] = &[257, 258, 272, 274, 275, 280, 300, 301, 302, 303, 316, 318];
            let cmd = CMDS[rng.next_usize(CMDS.len())].to_be_bytes();
            out[5] = cmd[1];
            out[6] = cmd[2];
            out[7] = cmd[3];
            if out.len() >= 28 {
                let avp_len = ((out.len() - 20) as u32).to_be_bytes();
                out[25] = avp_len[1];
                out[26] = avp_len[2];
                out[27] = avp_len[3];
            }
        }
        FuzzProtocol::BleAtt => {
            if out.len() < 3 {
                out.resize(6, 0);
            }
            const OPS: &[u8] = &[0x02, 0x04, 0x08, 0x0A, 0x10, 0x12, 0x16, 0x18, 0x52];
            out[0] = OPS[rng.next_usize(OPS.len())];
            if rng.next_usize(3) == 0 {
                let target = 3 + rng.next_usize(60);
                out.resize(target, rng.next_u64() as u8);
            } else {
                let pos = 1 + rng.next_usize(out.len() - 1);
                out[pos] = rng.next_u64() as u8;
            }
        }
        FuzzProtocol::Zigbee => {
            if out.len() < 10 {
                out.resize(14, 0);
            }
            out[0] = [0x41, 0x61, 0x03][rng.next_usize(3)];
            out[1] = 0x88;
            if rng.next_usize(3) == 0 {
                let target = 10 + rng.next_usize(64);
                out.resize(target, rng.next_u64() as u8);
            } else {
                let pos = 2 + rng.next_usize(out.len() - 2);
                out[pos] ^= 1u8 << rng.next_usize(8);
            }
        }
        FuzzProtocol::Mqtt => {
            const PKTS: &[u8] = &[0x10, 0x20, 0x30, 0x32, 0x82, 0xC0, 0xE0];
            let ptype = PKTS[rng.next_usize(PKTS.len())];
            let mut body = Vec::new();
            match ptype {
                0x10 => {
                    body.extend_from_slice(&[0x00, 0x04, b'M', b'Q', b'T', b'T', 0x04]);
                    body.push((rng.next_u64() & 0xFE) as u8);
                    body.extend_from_slice(&[0x00, 0x3C]);
                    let clen = 2 + rng.next_usize(16);
                    body.extend_from_slice(&(clen as u16).to_be_bytes());
                    for _ in 0..clen {
                        body.push(b'a' + (rng.next_usize(26) as u8));
                    }
                }
                0x30 | 0x32 => {
                    let tlen = 2 + rng.next_usize(14);
                    body.extend_from_slice(&(tlen as u16).to_be_bytes());
                    for i in 0..tlen {
                        body.push(if i == 2 {
                            b'/'
                        } else {
                            b'a' + (rng.next_usize(26) as u8)
                        });
                    }
                    if (ptype & 0x06) != 0 {
                        body.extend_from_slice(&[0x00, 0x01 + (rng.next_usize(64) as u8)]);
                    }
                    let plen = 4 + rng.next_usize(150);
                    for _ in 0..plen {
                        body.push(b'0' + (rng.next_usize(10) as u8));
                    }
                }
                0x82 => {
                    body.extend_from_slice(&[
                        0x00, 0x0A, 0x00, 0x05, b't', b'/', b'1', b'/', b'#', 0x01,
                    ]);
                }
                0x20 => body.extend_from_slice(&[0x00, 0x00]),
                _ => {}
            }
            let mut pkt = vec![ptype];
            let mut x = body.len();
            loop {
                let mut enc = (x & 0x7F) as u8;
                x >>= 7;
                if x > 0 {
                    enc |= 0x80;
                }
                pkt.push(enc);
                if x == 0 {
                    break;
                }
            }
            pkt.extend_from_slice(&body);
            out = pkt;
        }
        FuzzProtocol::Coap => {
            let tkl = (rng.next_usize(4)) as u8;
            let ctype = (rng.next_usize(4) as u8) << 4;
            let code = [0x01, 0x02, 0x03, 0x04, 0x45][rng.next_usize(5)];
            let mut pkt = vec![
                0x40 | ctype | tkl,
                code,
                0x12,
                (rng.next_u64() & 0xFF) as u8,
            ];
            for i in 0..tkl {
                pkt.push(0x10 + i);
            }
            let ulen = 2 + rng.next_usize(8);
            pkt.push((11u8 << 4) | (ulen as u8));
            for _ in 0..ulen {
                pkt.push(b'a' + (rng.next_usize(26) as u8));
            }
            if rng.next_usize(2) == 0 {
                pkt.push(0xFF);
                pkt.extend(std::iter::repeat_n(b'x', 2 + rng.next_usize(16)));
            }
            out = pkt;
        }
        _ => {}
    }

    out.truncate(256);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn telecom_mutator_maintains_framing_invariants() {
        let mut rng = SplitMix64::new(0x1234_5678);
        for &proto in &[
            FuzzProtocol::Nas5g,
            FuzzProtocol::NasLte,
            FuzzProtocol::RrcUper,
            FuzzProtocol::SipSdp,
            FuzzProtocol::Gtp,
            FuzzProtocol::Diameter,
            FuzzProtocol::BleAtt,
            FuzzProtocol::Zigbee,
            FuzzProtocol::Mqtt,
            FuzzProtocol::Coap,
        ] {
            let seeds = telecom_protocol_seeds(proto);
            assert!(!seeds.is_empty(), "{proto:?} seeds missing");
            let mutated = mutate_telecom_packet(&seeds[0], proto, &mut rng);
            assert!(!mutated.is_empty());
            match proto {
                FuzzProtocol::Nas5g => assert!(matches!(mutated[0], 0x7E | 0x2E)),
                FuzzProtocol::Diameter => {
                    assert_eq!(mutated[0], 0x01);
                    let len = u32::from_be_bytes([0, mutated[1], mutated[2], mutated[3]]) as usize;
                    assert_eq!(len, mutated.len());
                }
                FuzzProtocol::Mqtt => {
                    let mut rem_len = 0usize;
                    let mut shift = 0u32;
                    let mut hdr_len = 1usize;
                    for &b in &mutated[1..] {
                        hdr_len += 1;
                        rem_len |= usize::from(b & 0x7f) << shift;
                        if (b & 0x80) == 0 || shift >= 21 {
                            break;
                        }
                        shift += 7;
                    }
                    assert_eq!(rem_len, mutated.len() - hdr_len);
                }
                FuzzProtocol::SipSdp => {
                    let s = std::str::from_utf8(&mutated).expect("valid sip ascii");
                    assert!(s.contains("Content-Length: "));
                }
                _ => {}
            }
        }
    }

    #[test]
    fn mqtt_mutator_encodes_varint_and_control_packets() {
        let mut rng = SplitMix64::new(0xABCD_EF01);
        let long_seed = vec![0x30u8; 200];
        let short_seed = vec![0x10, 0x0A, 0x00, 0x04, b'M', b'Q', b'T', b'T', 4, 2, 0, 60];
        let mut saw_two_byte_varint = false;
        let mut seen_types = std::collections::BTreeSet::new();
        for i in 0..32u64 {
            let base = if i % 2 == 0 { &long_seed } else { &short_seed };
            let mutated = mutate_telecom_packet(base, FuzzProtocol::Mqtt, &mut rng);
            assert!(mutated.len() >= 2);
            seen_types.insert(mutated[0] & 0xF0);
            let mut rem_len = 0usize;
            let mut shift = 0u32;
            let mut hdr_len = 1usize;
            for &b in &mutated[1..] {
                hdr_len += 1;
                rem_len |= usize::from(b & 0x7f) << shift;
                if (b & 0x80) == 0 || shift >= 21 {
                    break;
                }
                shift += 7;
            }
            if hdr_len > 2 {
                saw_two_byte_varint = true;
            }
            assert_eq!(rem_len, mutated.len() - hdr_len);
        }
        assert!(saw_two_byte_varint);
        assert!(seen_types.len() >= 2);
    }

    #[test]
    fn coap_mutator_preserves_version_token_and_payload_marker() {
        let mut rng = SplitMix64::new(0xCAFE_BEEF);
        let seeds = telecom_protocol_seeds(FuzzProtocol::Coap);
        for _ in 0..32 {
            let mutated = mutate_telecom_packet(&seeds[0], FuzzProtocol::Coap, &mut rng);
            assert!(mutated.len() >= 4);
            let ver = (mutated[0] >> 6) & 0x03;
            let tkl = usize::from(mutated[0] & 0x0F);
            assert_eq!(ver, 1);
            assert!(tkl <= 8);
            assert!(mutated.len() >= 4 + tkl);
        }
    }

    #[test]
    fn sip_sdp_and_nas_mutators_produce_valid_headers() {
        let mut rng = SplitMix64::new(0x9988_7766);
        let sip_seeds = telecom_protocol_seeds(FuzzProtocol::SipSdp);
        for _ in 0..16 {
            let m = mutate_telecom_packet(&sip_seeds[0], FuzzProtocol::SipSdp, &mut rng);
            let s = std::str::from_utf8(&m).expect("sip utf8");
            assert!(s.contains("\r\n\r\n"));
            assert!(s.contains("Content-Length: "));
        }
        for proto in [
            FuzzProtocol::Nas5g,
            FuzzProtocol::NasLte,
            FuzzProtocol::RrcUper,
        ] {
            let seeds = telecom_protocol_seeds(proto);
            let m = mutate_telecom_packet(&seeds[0], proto, &mut rng);
            assert!(!m.is_empty() && m.len() <= 256);
        }
    }

    #[test]
    fn telecom_protocol_seeds_cover_all_variants_non_empty() {
        for proto in [
            FuzzProtocol::Nas5g,
            FuzzProtocol::NasLte,
            FuzzProtocol::RrcUper,
            FuzzProtocol::SipSdp,
            FuzzProtocol::Gtp,
            FuzzProtocol::Diameter,
            FuzzProtocol::BleAtt,
            FuzzProtocol::Zigbee,
            FuzzProtocol::Mqtt,
            FuzzProtocol::Coap,
        ] {
            let seeds = telecom_protocol_seeds(proto);
            assert!(!seeds.is_empty(), "missing seeds for {proto:?}");
            let mut rng1 = SplitMix64::new(0x1122_3344);
            let mut rng2 = SplitMix64::new(0x1122_3344);
            let a = mutate_telecom_packet(&seeds[0], proto, &mut rng1);
            let b = mutate_telecom_packet(&seeds[0], proto, &mut rng2);
            assert_eq!(a, b);
        }
    }
}
