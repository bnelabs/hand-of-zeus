#![forbid(unsafe_code)]

use super::CanFrame;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanXlFrame {
    pub timestamp_s: f64,
    pub channel: u8,
    pub priority_id: u16,
    pub sdt: u8,
    pub sec: bool,
    #[serde(default)]
    pub rrs: bool,
    pub vcid: u8,
    pub af: u32,
    pub dlc: u16,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sbs: Option<u8>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub crc_ok: Option<bool>,
    #[serde(default)]
    pub is_tx: bool,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum SocketCanDecoded {
    Can(CanFrame),
    CanXl(CanXlFrame),
}

pub fn canxl_sdt_name(sdt: u8) -> &'static str {
    match sdt {
        0x00 => "content_based",
        0x01 => "legacy_can_cc",
        0x03 => "can_fd_mapped",
        0x04 => "tunneled_ip_or_eth_l3",
        0x05 => "tunneled_ethernet_mac",
        0x06 => "secoc_protected",
        _ => "vendor_or_reserved",
    }
}

/// Parse Linux SocketCAN PCAPNG (`LINKTYPE_CAN_SOCKETCAN = 227`) Classic CAN, CAN-FD, and CAN XL frames.
pub fn parse_socketcan_packet(
    timestamp_s: f64,
    channel: u8,
    pkt: &[u8],
) -> Option<SocketCanDecoded> {
    if pkt.len() < 8 {
        return None;
    }
    // Check CAN XL flag (`CANXL_XLF = 0x80` in byte 4)
    if pkt.len() >= 12 && (pkt[4] & 0x80) != 0 {
        let prio_vcid = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
        let priority_id = (prio_vcid & 0x7FF) as u16;
        let vcid = ((prio_vcid >> 16) & 0xFF) as u8;
        let flags = pkt[4];
        let sec = (flags & 0x01) != 0;
        let rrs = (flags & 0x02) != 0;
        let sdt = pkt[5];
        let len_le = u16::from_le_bytes([pkt[6], pkt[7]]);
        let len_be = u16::from_be_bytes([pkt[6], pkt[7]]);
        let avail = pkt.len() - 12;
        let dlc = if (1..=2048).contains(&len_le) && usize::from(len_le) <= avail {
            len_le
        } else if (1..=2048).contains(&len_be) && usize::from(len_be) <= avail {
            len_be
        } else {
            avail.min(2048) as u16
        };
        let af = u32::from_le_bytes([pkt[8], pkt[9], pkt[10], pkt[11]]);
        let data = pkt[12..12 + usize::from(dlc).min(avail)].to_vec();
        return Some(SocketCanDecoded::CanXl(CanXlFrame {
            timestamp_s,
            channel,
            priority_id,
            sdt,
            sec,
            rrs,
            vcid,
            af,
            dlc,
            sbs: None,
            crc_ok: None,
            is_tx: false,
            data,
        }));
    }

    let raw_id = u32::from_be_bytes([pkt[0], pkt[1], pkt[2], pkt[3]]);
    let extended = (raw_id & 0x8000_0000) != 0;
    let id = raw_id & 0x1FFF_FFFF;
    let is_fd = pkt.len() == 72 || (pkt[5] & 0x04) != 0 || pkt[4] > 8;
    let max_len = if is_fd { 64 } else { 8 };
    let len = usize::from(pkt[4]).min(max_len).min(pkt.len() - 8);
    Some(SocketCanDecoded::Can(CanFrame {
        timestamp_s,
        channel,
        id,
        extended,
        fd: is_fd,
        is_tx: false,
        data: pkt[8..8 + len].to_vec(),
        message_name: None,
        decoded_signals: Vec::new(),
    }))
}

fn known_ethertype(et: u16) -> bool {
    matches!(et, 0x0800 | 0x86DD | 0x8100 | 0x88F7 | 0x22F0 | 0x99FE)
}

fn wrap_eth(ethertype: u16, payload: &[u8]) -> Vec<u8> {
    let mut eth = Vec::with_capacity(14 + payload.len());
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x01]);
    eth.extend_from_slice(&[0x02, 0x00, 0x00, 0x00, 0x00, 0x02]);
    eth.extend_from_slice(&ethertype.to_be_bytes());
    eth.extend_from_slice(payload);
    eth
}

/// Unwrap tunneled Ethernet / IPv4 / IPv6 payload carried inside a CAN XL frame (`SDT = 0x04` or `0x05`).
pub fn unwrap_canxl_ethernet(frame: &CanXlFrame) -> Option<Vec<u8>> {
    if !matches!(frame.sdt, 0x04 | 0x05) || frame.data.is_empty() {
        return None;
    }
    let data = &frame.data;
    if data.len() >= 14 {
        let et = u16::from_be_bytes([data[12], data[13]]);
        if known_ethertype(et) {
            return Some(data.clone());
        }
    }
    if frame.sdt == 0x05 && data.len() >= 4 {
        let et = u16::from_be_bytes([data[0], data[1]]);
        if known_ethertype(et) {
            return Some(wrap_eth(et, &data[2..]));
        }
    }
    if data.len() >= 20 {
        match data[0] >> 4 {
            4 => return Some(wrap_eth(0x0800, data)),
            6 => return Some(wrap_eth(0x86DD, data)),
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn decodes_socketcan_canxl_and_unwraps_tunneled_ethernet() {
        // Ethernet + IPv4 dummy payload
        let mut eth = wrap_eth(
            0x0800,
            &[
                0x45, 0x00, 0x00, 0x14, 0, 0, 0, 0, 64, 17, 0, 0, 10, 0, 0, 1, 10, 0, 0, 2,
            ],
        );
        eth.resize(220, 0xAB);
        let mut pkt = Vec::new();
        pkt.extend_from_slice(&0x0003_0123u32.to_be_bytes()); // vcid=3, prio=0x123
        pkt.push(0x81); // XLF | SEC
        pkt.push(0x05); // SDT = Ethernet
        pkt.extend_from_slice(&(eth.len() as u16).to_le_bytes());
        pkt.extend_from_slice(&0x1122_3344u32.to_le_bytes());
        pkt.extend_from_slice(&eth);

        let decoded = parse_socketcan_packet(1.5, 1, &pkt).unwrap();
        let SocketCanDecoded::CanXl(xl) = decoded else {
            panic!("expected CanXl");
        };
        assert_eq!(xl.priority_id, 0x123);
        assert_eq!(xl.vcid, 3);
        assert!(xl.sec);
        assert_eq!(xl.sdt, 0x05);
        assert_eq!(xl.af, 0x1122_3344);
        assert_eq!(xl.dlc, 220);
        let unwrapped = unwrap_canxl_ethernet(&xl).unwrap();
        assert_eq!(unwrapped.len(), 220);
        assert_eq!(&unwrapped[12..14], &[0x08, 0x00]);
    }
}
