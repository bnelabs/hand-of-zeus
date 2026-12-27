#![forbid(unsafe_code)]

//! Pure-Rust BLE / Bluetooth (`HCI`, `btmon`, `L2CAP`, `ATT`/`GATT`, `SMP`) capture
//! dissector, GATT table reconstructor, and defensive compliance auditor.

use super::ComplianceFinding;
use super::capture::{
    LINKTYPE_BLUETOOTH_HCI_H4, LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR, LINKTYPE_BLUETOOTH_LE_LL,
    LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR, LINKTYPE_BLUETOOTH_LINUX_MONITOR, LINKTYPE_BTSNOOP_BTMON,
    LINKTYPE_BTSNOOP_H1, LINKTYPE_BTSNOOP_H4, RawPacket,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct GattAttribute {
    pub handle: String,
    pub end_group_handle: Option<String>,
    pub uuid: String,
    pub kind: String,
    pub properties: Option<u8>,
}

#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct BleSummary {
    pub hci_packets: usize,
    pub btmon_packets: usize,
    pub l2cap_packets: usize,
    pub att_packets: usize,
    pub smp_packets: usize,
    /// BR/EDR classic L2CAP channel labels seen on this link
    /// (e.g. `RFCOMM`, `SDP`, `AVDTP`, `AVCTP`, `HID`).
    #[serde(default)]
    pub classic_channels: BTreeMap<String, usize>,
    pub att_uuids: Vec<String>,
    pub gatt_attributes: Vec<GattAttribute>,
    pub smp_pairings_seen: usize,
    pub unencrypted_att_writes: usize,
    pub encrypted_links: usize,
}

#[derive(Default)]
pub struct BleTracker {
    pub summary: BleSummary,
    uuids: BTreeSet<String>,
    attrs: BTreeMap<u16, GattAttribute>,
    encrypted_handles: BTreeSet<u16>,
    flagged: BTreeSet<(String, String)>,
    /// L2CAP cid -> classic protocol label, learned from signaling.
    l2cap_cid_proto: BTreeMap<u16, String>,
    /// Pending L2CAP connection-request identifiers -> PSM.
    l2cap_pending: BTreeMap<u8, u16>,
}

fn le16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_le_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

fn be16(b: &[u8], off: usize) -> Option<u16> {
    Some(u16::from_be_bytes([*b.get(off)?, *b.get(off + 1)?]))
}

/// Map an L2CAP PSM to its classic profile transport.
fn psm_to_proto(psm: u16) -> String {
    match psm {
        0x0001 => "SDP".into(),
        0x0003 | 0x0015 => "RFCOMM".into(),
        0x0011 | 0x0013 => "HID".into(),
        0x0017 | 0x001B => "AVCTP".into(),
        0x0019 | 0x001D | 0x001E | 0x001F => "AVDTP".into(),
        other => format!("PSM-0x{other:04x}"),
    }
}

/// Content heuristic for RFCOMM multiplexer frames (UIH/UI/UA/DM control
/// octets in the second byte) used when L2CAP signaling was not captured.
fn rfcomm_heuristic(p: &[u8]) -> bool {
    matches!(
        p.get(1),
        Some(&0x73 | &0xF3 | &0x63 | &0x2F | &0x3F | &0xEF | &0xFF | &0x6F)
    )
}

fn format_uuid128(b: &[u8]) -> String {
    // ATT transmits 128-bit UUIDs in little-endian wire order
    format!(
        "{:02x}{:02x}{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}-{:02x}{:02x}{:02x}{:02x}{:02x}{:02x}",
        b[15],
        b[14],
        b[13],
        b[12],
        b[11],
        b[10],
        b[9],
        b[8],
        b[7],
        b[6],
        b[5],
        b[4],
        b[3],
        b[2],
        b[1],
        b[0]
    )
}

pub fn is_ble_link_type(lt: u32) -> bool {
    matches!(
        lt,
        LINKTYPE_BLUETOOTH_HCI_H4
            | LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR
            | LINKTYPE_BLUETOOTH_LINUX_MONITOR
            | LINKTYPE_BLUETOOTH_LE_LL
            | LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR
            | LINKTYPE_BTSNOOP_H1
            | LINKTYPE_BTSNOOP_H4
            | LINKTYPE_BTSNOOP_BTMON
    )
}

impl BleTracker {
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
            protocol: "BLE".into(),
            severity: severity.into(),
            packet_index: pkt_idx,
            detail,
        });
    }

    /// Process a BLE/Bluetooth packet and return `(protocol_label, short_summary)` if recognized.
    pub fn process_packet(
        &mut self,
        pkt: &RawPacket,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        let d = &pkt.data;
        match pkt.link_type {
            LINKTYPE_BLUETOOTH_HCI_H4 | LINKTYPE_BTSNOOP_H4 => {
                if d.is_empty() {
                    self.summary.hci_packets += 1;
                    return Some(("HCI_H4".into(), "empty HCI H4 record".into()));
                }
                self.dissect_hci(d[0], &d[1..], pkt.index, findings)
            }
            LINKTYPE_BLUETOOTH_HCI_H4_WITH_PHDR => {
                if d.len() < 5 {
                    return None;
                }
                self.dissect_hci(d[4], &d[5..], pkt.index, findings)
            }
            LINKTYPE_BTSNOOP_H1 => {
                // H1 unencapsulated: btsnoop flags bit 1 = Command/Event (1) vs ACL/SCO (0)
                let hci_type = if (pkt.flags & 0x02) != 0 {
                    if (pkt.flags & 0x01) != 0 { 0x04 } else { 0x01 }
                } else {
                    0x02
                };
                self.dissect_hci(hci_type, d, pkt.index, findings)
            }
            LINKTYPE_BLUETOOTH_LINUX_MONITOR | LINKTYPE_BTSNOOP_BTMON => {
                self.summary.btmon_packets += 1;
                if d.len() < 4 {
                    return Some(("btmon".into(), "short btmon frame".into()));
                }
                let _adapter = be16(d, 0).unwrap_or(0);
                let opcode = be16(d, 2).unwrap_or(0);
                let payload = &d[4..];
                match opcode {
                    0x0002 => self
                        .dissect_hci(0x01, payload, pkt.index, findings)
                        .or_else(|| {
                            Some(("btmon".into(), format!("btmon cmd len={}", payload.len())))
                        }),
                    0x0003 => self
                        .dissect_hci(0x04, payload, pkt.index, findings)
                        .or_else(|| {
                            Some(("btmon".into(), format!("btmon evt len={}", payload.len())))
                        }),
                    0x0004 | 0x0005 => self
                        .dissect_hci(0x02, payload, pkt.index, findings)
                        .or_else(|| {
                            Some(("btmon".into(), format!("btmon acl len={}", payload.len())))
                        }),
                    _ => Some(("btmon".into(), format!("btmon opcode=0x{opcode:04x}"))),
                }
            }
            LINKTYPE_BLUETOOTH_LE_LL => {
                self.summary.hci_packets += 1;
                Some(("BLE_LL".into(), format!("LE LL len={}", d.len())))
            }
            LINKTYPE_BLUETOOTH_LE_LL_WITH_PHDR => {
                self.summary.hci_packets += 1;
                Some((
                    "BLE_LL".into(),
                    format!("LE LL RF+len={}", d.len().saturating_sub(10)),
                ))
            }
            _ => None,
        }
    }

    fn dissect_hci(
        &mut self,
        pkt_type: u8,
        payload: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> Option<(String, String)> {
        self.summary.hci_packets += 1;
        match pkt_type {
            0x01 if payload.len() >= 3 => {
                let opcode = le16(payload, 0).unwrap_or(0);
                Some(("HCI_CMD".into(), format!("HCI CMD opcode=0x{opcode:04x}")))
            }
            0x04 if payload.len() >= 2 => {
                let evt = payload[0];
                // Encryption Change event (0x08): status, conn_handle(2), enc_enabled(1)
                if evt == 0x08 && payload.len() >= 6 && payload[2] == 0 {
                    let handle = le16(payload, 3).unwrap_or(0) & 0x0FFF;
                    if payload[5] != 0 {
                        self.encrypted_handles.insert(handle);
                        self.summary.encrypted_links += 1;
                    } else {
                        self.encrypted_handles.remove(&handle);
                    }
                }
                Some(("HCI_EVT".into(), format!("HCI EVT code=0x{evt:02x}")))
            }
            0x02 if payload.len() >= 4 => {
                let h_raw = le16(payload, 0).unwrap_or(0);
                let conn_handle = h_raw & 0x0FFF;
                let pb = (h_raw >> 12) & 0x03;
                let acl_len = le16(payload, 2).unwrap_or(0) as usize;
                let acl_body = payload
                    .get(4..4 + acl_len.min(payload.len() - 4))
                    .unwrap_or_default();
                if pb == 0x01 {
                    return Some(("HCI_ACL".into(), "L2CAP continuation fragment".into()));
                }
                if acl_body.len() >= 4 {
                    self.summary.l2cap_packets += 1;
                    let _l2len = le16(acl_body, 0).unwrap_or(0);
                    let cid = le16(acl_body, 2).unwrap_or(0);
                    let l2cap_payload = &acl_body[4..];
                    match cid {
                        0x0004 => {
                            return Some(self.dissect_att(
                                l2cap_payload,
                                conn_handle,
                                pkt_idx,
                                findings,
                            ));
                        }
                        0x0006 | 0x0007 => {
                            return Some(self.dissect_smp(l2cap_payload, pkt_idx, findings));
                        }
                        0x0001 => {
                            return Some(self.dissect_l2cap_sig(l2cap_payload, conn_handle));
                        }
                        _ => {
                            // BR/EDR classic channels: label from the
                            // signaling-learned PSM map, else sniff the
                            // RFCOMM multiplexer, else stay generic.
                            let label = self
                                .l2cap_cid_proto
                                .get(&cid)
                                .cloned()
                                .filter(|l| l != "L2CAP")
                                .or_else(|| {
                                    rfcomm_heuristic(l2cap_payload).then(|| "RFCOMM".to_string())
                                })
                                .unwrap_or_else(|| "L2CAP".into());
                            *self
                                .summary
                                .classic_channels
                                .entry(label.clone())
                                .or_default() += 1;
                            return Some((
                                label,
                                format!("L2CAP cid=0x{cid:04x} handle=0x{conn_handle:04x}"),
                            ));
                        }
                    }
                }
                Some(("HCI_ACL".into(), format!("ACL handle=0x{conn_handle:04x}")))
            }
            _ => Some(("HCI".into(), format!("HCI type=0x{pkt_type:02x}"))),
        }
    }

    fn dissect_att(
        &mut self,
        p: &[u8],
        conn_handle: u16,
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.att_packets += 1;
        if p.is_empty() {
            return ("ATT".into(), "empty ATT PDU".into());
        }
        let op = p[0];
        let encrypted = self.encrypted_handles.contains(&conn_handle);
        match op {
            0x10 if p.len() >= 7 => {
                // Read By Group Type Req: start(2), end(2), uuid(2 or 16)
                let uuid = if p.len() >= 21 {
                    format_uuid128(&p[5..21])
                } else {
                    format!("0x{:04x}", le16(p, 5).unwrap_or(0))
                };
                self.uuids.insert(uuid.clone());
                ("ATT".into(), format!("ReadByGroupTypeReq uuid={uuid}"))
            }
            0x11 if p.len() >= 6 => {
                // Read By Group Type Rsp: elem_len(1), pairs
                let elem_len = p[1] as usize;
                if elem_len >= 6 {
                    let mut off = 2usize;
                    while off + elem_len <= p.len() {
                        let start = le16(p, off).unwrap_or(0);
                        let end = le16(p, off + 2).unwrap_or(0);
                        let uuid = if elem_len == 20 {
                            format_uuid128(&p[off + 4..off + 20])
                        } else {
                            format!("0x{:04x}", le16(p, off + 4).unwrap_or(0))
                        };
                        self.uuids.insert(uuid.clone());
                        self.attrs.entry(start).or_insert(GattAttribute {
                            handle: format!("0x{start:04x}"),
                            end_group_handle: Some(format!("0x{end:04x}")),
                            uuid,
                            kind: "PrimaryService".into(),
                            properties: None,
                        });
                        off += elem_len;
                    }
                }
                ("ATT".into(), "ReadByGroupTypeRsp (GATT Service)".into())
            }
            0x08 if p.len() >= 7 => {
                let uuid = if p.len() >= 21 {
                    format_uuid128(&p[5..21])
                } else {
                    format!("0x{:04x}", le16(p, 5).unwrap_or(0))
                };
                self.uuids.insert(uuid.clone());
                ("ATT".into(), format!("ReadByTypeReq uuid={uuid}"))
            }
            0x09 if p.len() >= 7 => {
                // Read By Type Rsp: Characteristic declaration (len=7: decl_handle(2), props(1), val_handle(2), uuid16(2) OR len=21 with uuid128)
                let elem_len = p[1] as usize;
                let mut off = 2usize;
                while elem_len >= 5 && off + elem_len <= p.len() {
                    let decl_h = le16(p, off).unwrap_or(0);
                    if elem_len == 7 {
                        let props = p[off + 2];
                        let val_h = le16(p, off + 3).unwrap_or(0);
                        let uuid = format!("0x{:04x}", le16(p, off + 5).unwrap_or(0));
                        self.uuids.insert(uuid.clone());
                        self.attrs.entry(val_h).or_insert(GattAttribute {
                            handle: format!("0x{val_h:04x}"),
                            end_group_handle: None,
                            uuid,
                            kind: format!("Characteristic(decl=0x{decl_h:04x})"),
                            properties: Some(props),
                        });
                    } else if elem_len == 21 {
                        let props = p[off + 2];
                        let val_h = le16(p, off + 3).unwrap_or(0);
                        let uuid = format_uuid128(&p[off + 5..off + 21]);
                        self.uuids.insert(uuid.clone());
                        self.attrs.entry(val_h).or_insert(GattAttribute {
                            handle: format!("0x{val_h:04x}"),
                            end_group_handle: None,
                            uuid,
                            kind: format!("Characteristic(decl=0x{decl_h:04x})"),
                            properties: Some(props),
                        });
                    }
                    off += elem_len;
                }
                ("ATT".into(), "ReadByTypeRsp".into())
            }
            0x05 if p.len() >= 6 => {
                // Find Information Rsp: fmt(1) (1=16-bit UUID, 2=128-bit UUID)
                let fmt = p[1];
                let mut off = 2usize;
                if fmt == 1 {
                    while off + 4 <= p.len() {
                        let h = le16(p, off).unwrap_or(0);
                        let u = format!("0x{:04x}", le16(p, off + 2).unwrap_or(0));
                        self.uuids.insert(u.clone());
                        self.attrs.entry(h).or_insert(GattAttribute {
                            handle: format!("0x{h:04x}"),
                            end_group_handle: None,
                            uuid: u,
                            kind: "Attribute".into(),
                            properties: None,
                        });
                        off += 4;
                    }
                } else if fmt == 2 {
                    while off + 18 <= p.len() {
                        let h = le16(p, off).unwrap_or(0);
                        let u = format_uuid128(&p[off + 2..off + 18]);
                        self.uuids.insert(u.clone());
                        self.attrs.entry(h).or_insert(GattAttribute {
                            handle: format!("0x{h:04x}"),
                            end_group_handle: None,
                            uuid: u,
                            kind: "Attribute128".into(),
                            properties: None,
                        });
                        off += 18;
                    }
                }
                ("ATT".into(), "FindInformationRsp".into())
            }
            0x12 | 0x52 if p.len() >= 3 => {
                // Write Request (0x12) or Write Command (0x52)
                let handle = le16(p, 1).unwrap_or(0);
                if !encrypted {
                    self.summary.unencrypted_att_writes += 1;
                    self.push_finding(
                        findings,
                        "BLE_UNENCRYPTED_ATT_WRITE",
                        "medium",
                        pkt_idx,
                        format!("ATT write op=0x{op:02x} to handle 0x{handle:04x} without HCI Encryption Change"),
                    );
                }
                (
                    "ATT".into(),
                    format!("Write op=0x{op:02x} handle=0x{handle:04x}"),
                )
            }
            0x0A | 0x1B | 0x1D if p.len() >= 3 => {
                let handle = le16(p, 1).unwrap_or(0);
                (
                    "ATT".into(),
                    format!("ATT op=0x{op:02x} handle=0x{handle:04x}"),
                )
            }
            _ => ("ATT".into(), format!("ATT opcode=0x{op:02x}")),
        }
    }

    fn dissect_l2cap_sig(&mut self, p: &[u8], conn_handle: u16) -> (String, String) {
        if p.len() >= 6 {
            match p[0] {
                // Connection Request: [code][id][flags 2][psm 2]
                0x02 => {
                    let psm = le16(p, 4).unwrap_or(0);
                    self.l2cap_pending.insert(p[1], psm);
                }
                // Connection Response: [code][id][flags 2][result 2][status 2][dcid 2][scid 2].
                // Some stacks (Android/BlueZ) zero the trailing DCID/SCID and
                // pack the channel ids earlier, so scan every 16-bit field for
                // plausible cid values instead of trusting fixed offsets.
                0x03 if p.len() >= 12 => {
                    if let Some(psm) = self.l2cap_pending.remove(&p[1]) {
                        let name = psm_to_proto(psm);
                        for off in (4..p.len().saturating_sub(1)).step_by(2) {
                            if let Some(cid) = le16(p, off)
                                && cid >= 0x0040
                            {
                                self.l2cap_cid_proto.insert(cid, name.clone());
                            }
                        }
                    }
                }
                // Disconnect Request: cids are reused aggressively by real
                // stacks, so the mapping is deliberately kept and simply
                // overwritten by the next Connection Response for that cid.
                0x05 => {}
                _ => {}
            }
        }
        (
            "L2CAP-SIG".into(),
            format!(
                "L2CAP signaling cmd=0x{:02x} handle=0x{conn_handle:04x}",
                p.first().copied().unwrap_or(0)
            ),
        )
    }

    fn dissect_smp(
        &mut self,
        p: &[u8],
        pkt_idx: usize,
        findings: &mut Vec<ComplianceFinding>,
    ) -> (String, String) {
        self.summary.smp_packets += 1;
        if p.is_empty() {
            return ("SMP".into(), "empty SMP PDU".into());
        }
        let code = p[0];
        if matches!(code, 0x01 | 0x02) && p.len() >= 4 {
            // Pairing Request (0x01) / Pairing Response (0x02): io_cap(1), oob(2), auth_req(3)
            self.summary.smp_pairings_seen += 1;
            let io_cap = p[1];
            let oob = p[2];
            let auth_req = p[3];
            let mitm = (auth_req & 0x04) != 0;
            let sc = (auth_req & 0x08) != 0;

            if !sc {
                self.push_finding(
                    findings,
                    "BLE_LEGACY_PAIRING",
                    "high",
                    pkt_idx,
                    format!("SMP code=0x{code:02x} disables LE Secure Connections (auth_req=0x{auth_req:02x})"),
                );
            }
            if io_cap == 0x03 && oob == 0 {
                self.push_finding(
                    findings,
                    "BLE_JUST_WORKS_IO_CAP",
                    "medium",
                    pkt_idx,
                    "SMP IO Capability is NoInputNoOutput (0x03) without OOB -> Just Works pairing"
                        .into(),
                );
            }
            if !mitm {
                self.push_finding(
                    findings,
                    "BLE_MISSING_MITM",
                    "medium",
                    pkt_idx,
                    format!("SMP MITM protection bit unset (auth_req=0x{auth_req:02x})"),
                );
            }
            (
                "SMP".into(),
                format!(
                    "SMP {} io=0x{io_cap:02x} oob={oob} sc={sc} mitm={mitm}",
                    if code == 0x01 {
                        "PairingReq"
                    } else {
                        "PairingRsp"
                    }
                ),
            )
        } else {
            ("SMP".into(), format!("SMP code=0x{code:02x}"))
        }
    }

    pub fn finalize(mut self) -> BleSummary {
        self.summary.att_uuids = self.uuids.into_iter().collect();
        self.summary.gatt_attributes = self.attrs.into_values().collect();
        self.summary
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn labels_classic_l2cap_channels_from_signaling_and_heuristics() {
        let mut tr = BleTracker::default();
        let mut findings = Vec::new();
        let h4 = |index: usize, body: Vec<u8>| RawPacket {
            index,
            timestamp_us: 0,
            link_type: LINKTYPE_BLUETOOTH_HCI_H4,
            orig_len: body.len() as u32,
            flags: 0,
            data: body,
        };
        // Connection Request (id 1, PSM 0x0003 RFCOMM) inside an L2CAP header
        let req = vec![0x02, 0x01, 0x00, 0x00, 0x03, 0x00];
        let mut acl = vec![0x02, 0x0b, 0x00, (req.len() + 4) as u8, 0];
        acl.push(req.len() as u8);
        acl.push(0);
        acl.extend_from_slice(&0x0001u16.to_le_bytes());
        acl.extend_from_slice(&req);
        let (proto, _) = tr.process_packet(&h4(0, acl), &mut findings).unwrap();
        assert_eq!(proto, "L2CAP-SIG");
        // Connection Response (id 1, dcid 0x0040, scid 0x0050)
        let mut rsp = vec![0x03, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00];
        rsp.extend_from_slice(&0x0040u16.to_le_bytes());
        rsp.extend_from_slice(&0x0050u16.to_le_bytes());
        let mut acl = vec![0x02, 0x0b, 0x00, (rsp.len() + 4) as u8, 0];
        acl.push(rsp.len() as u8);
        acl.push(0);
        acl.extend_from_slice(&0x0001u16.to_le_bytes());
        acl.extend_from_slice(&rsp);
        tr.process_packet(&h4(1, acl), &mut findings).unwrap();
        // RFCOMM data on the negotiated cid (HFP AGI payload shape)
        let mut data = vec![0x02, 0x0b, 0x00, 8, 0];
        data.extend_from_slice(&[0x04, 0x00, 0x50, 0x00, 0x03, 0x73, 0x01, 0xD7]);
        let (proto, _) = tr.process_packet(&h4(2, data), &mut findings).unwrap();
        assert_eq!(proto, "RFCOMM");
        // Untracked cid with an RFCOMM UIH control byte still gets labelled
        let mut data = vec![0x02, 0x0b, 0x00, 8, 0];
        data.extend_from_slice(&[0x04, 0x00, 0xA0, 0x1D, 0x03, 0x3F, 0x01, 0x1C]);
        let (proto, _) = tr.process_packet(&h4(3, data), &mut findings).unwrap();
        assert_eq!(proto, "RFCOMM");
        let summary = tr.finalize();
        assert_eq!(summary.classic_channels.get("RFCOMM"), Some(&2));
    }

    #[test]
    fn ble_dissector_reconstructs_gatt_and_flags_weak_smp() {
        let mut tr = BleTracker::default();
        let mut findings = Vec::new();
        // SMP Pairing Request (HCI H4 ACL -> L2CAP cid=0x0006): io=0x03 (NoInputNoOutput), oob=0, auth_req=0x01 (no SC, no MITM)
        let smp = RawPacket {
            index: 0,
            timestamp_us: 0,
            link_type: LINKTYPE_BLUETOOTH_HCI_H4,
            orig_len: 16,
            flags: 0,
            data: vec![
                0x02, 0x40, 0x00, 11, 0x00, 7, 0x00, 0x06, 0x00, // L2CAP CID=0x0006
                0x01, 0x03, 0x00, 0x01, 0x10, 0x07, 0x07,
            ],
        };
        let (proto, _) = tr.process_packet(&smp, &mut findings).unwrap();
        assert_eq!(proto, "SMP");
        // Unencrypted ATT Write Request (op=0x12, handle=0x0025)
        let att_wr = RawPacket {
            index: 1,
            timestamp_us: 1,
            link_type: LINKTYPE_BLUETOOTH_HCI_H4,
            orig_len: 15,
            flags: 0,
            data: vec![
                0x02, 0x40, 0x00, 10, 0x00, 6, 0x00, 0x04, 0x00, // ATT
                0x12, 0x25, 0x00, 0xAA, 0xBB,
            ],
        };
        tr.process_packet(&att_wr, &mut findings).unwrap();
        // Read By Group Type Rsp (GATT Primary Service 0x180F Battery Service at 0x0010..0x0015)
        let gatt = RawPacket {
            index: 2,
            timestamp_us: 2,
            link_type: LINKTYPE_BLUETOOTH_HCI_H4,
            orig_len: 17,
            flags: 0,
            data: vec![
                0x02, 0x40, 0x00, 12, 0x00, 8, 0x00, 0x04, 0x00, // ATT
                0x11, 6, 0x10, 0x00, 0x15, 0x00, 0x0F, 0x18,
            ],
        };
        tr.process_packet(&gatt, &mut findings).unwrap();
        let summary = tr.finalize();
        assert_eq!(summary.att_uuids, vec!["0x180f"]);
        assert_eq!(summary.gatt_attributes.len(), 1);
        let ids: Vec<&str> = findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains(&"BLE_LEGACY_PAIRING"));
        assert!(ids.contains(&"BLE_JUST_WORKS_IO_CAP"));
        assert!(ids.contains(&"BLE_UNENCRYPTED_ATT_WRITE"));
    }
}
