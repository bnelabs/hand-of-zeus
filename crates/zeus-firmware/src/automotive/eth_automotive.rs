#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

const NS_PER_SECOND: i128 = 1_000_000_000;
const MAX_PENDING: usize = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EthernetTimestamp {
    pub seconds: i64,
    pub nanoseconds: u32,
}

impl EthernetTimestamp {
    pub(crate) fn from_ticks(ticks: u64, resolution: u8, offset: i64) -> Option<Self> {
        let divisor = if resolution & 0x80 != 0 {
            2u128.checked_pow(u32::from(resolution & 0x7f))
        } else {
            10u128.checked_pow(u32::from(resolution))
        };
        // Values finer than a nanosecond are truncated towards the start of the second.
        let ticks = u128::from(ticks) * NS_PER_SECOND as u128;
        let relative_ns = divisor.map_or(0, |divisor| (ticks / divisor) as i128);
        Self::from_ns(i128::from(offset) * NS_PER_SECOND + relative_ns)
    }

    pub(crate) fn from_seconds(seconds: f64) -> Option<Self> {
        seconds
            .is_finite()
            .then(|| (seconds * NS_PER_SECOND as f64).round() as i128)
            .and_then(Self::from_ns)
    }

    fn from_ns(value: i128) -> Option<Self> {
        Some(Self {
            seconds: i64::try_from(value.div_euclid(NS_PER_SECOND)).ok()?,
            nanoseconds: value.rem_euclid(NS_PER_SECOND) as u32,
        })
    }

    pub(crate) fn as_seconds(self) -> f64 {
        self.seconds as f64 + f64::from(self.nanoseconds) * 1e-9
    }

    fn as_ns(self) -> i128 {
        i128::from(self.seconds) * NS_PER_SECOND + i128::from(self.nanoseconds)
    }

    fn difference(self, earlier: Self) -> f64 {
        (self.as_ns() - earlier.as_ns()) as f64
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
pub struct PtpPortIdentity {
    pub clock_identity: u64,
    pub port_number: u16,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum GptpMessage {
    Sync,
    PdelayReq,
    PdelayResp,
    FollowUp,
    PdelayRespFollowUp,
    Announce,
    Signaling,
    Other,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SequenceStatus {
    First,
    Contiguous,
    Gap,
    Duplicate,
    Reordered,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SequenceCheck {
    pub status: SequenceStatus,
    pub missing: u32,
}

fn sequence(current: u32, previous: Option<u32>, mask: u32) -> SequenceCheck {
    let (status, missing) = match previous.map(|prior| current.wrapping_sub(prior) & mask) {
        None => (SequenceStatus::First, 0),
        Some(0) => (SequenceStatus::Duplicate, 0),
        Some(1) => (SequenceStatus::Contiguous, 0),
        Some(delta) if delta <= mask / 2 => (SequenceStatus::Gap, delta - 1),
        _ => (SequenceStatus::Reordered, 0),
    };
    SequenceCheck { status, missing }
}

impl SequenceCheck {
    fn advances(self) -> bool {
        matches!(
            self.status,
            SequenceStatus::First | SequenceStatus::Contiguous | SequenceStatus::Gap
        )
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct GptpPacket {
    pub timestamp_s: f64,
    pub timestamp: EthernetTimestamp,
    pub interface: u64,
    pub vlan_ids: Vec<u16>,
    pub transport_specific: u8,
    pub version: u8,
    pub message_type: u8,
    pub message: GptpMessage,
    pub message_length: u16,
    pub domain_number: u8,
    pub two_step: bool,
    pub correction_scaled_ns: i64,
    pub correction_ns: f64,
    pub source_port_identity: PtpPortIdentity,
    pub requesting_port_identity: Option<PtpPortIdentity>,
    pub sequence_id: u16,
    pub log_message_interval: i8,
    pub precise_origin_timestamp: Option<EthernetTimestamp>,
    pub request_receipt_timestamp: Option<EthernetTimestamp>,
    pub response_origin_timestamp: Option<EthernetTimestamp>,
    pub paired_sync_timestamp: Option<EthernetTimestamp>,
    pub combined_sync_correction_ns: Option<f64>,
    pub sync_interval_ns: Option<f64>,
    pub sync_jitter_ns: Option<f64>,
    pub jitter_spike: bool,
    pub sequence: Option<SequenceCheck>,
    pub estimated_path_delay_ns: Option<f64>,
    pub path_delay_anomaly: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct AvtpPacket {
    pub timestamp_s: f64,
    pub timestamp: EthernetTimestamp,
    pub interface: u64,
    pub vlan_ids: Vec<u16>,
    pub subtype: u8,
    pub subtype_name: String,
    pub sv: bool,
    pub version: u8,
    pub stream_id: Option<u64>,
    pub sequence_num: Option<u32>,
    pub avtp_timestamp: Option<u32>,
    pub timestamp_valid: bool,
    pub stream_data_length: Option<u16>,
    pub captured_data_length: usize,
    pub length_mismatch: Option<bool>,
    pub sequence: Option<SequenceCheck>,
}

pub(crate) struct EthernetFrame<'a> {
    pub ethertype: u16,
    pub payload: &'a [u8],
    vlan_ids: Vec<u16>,
    minimum_payload: usize,
}

impl<'a> EthernetFrame<'a> {
    pub(crate) fn read(data: &'a [u8]) -> Option<Self> {
        Self::from_payload(be_u16(data, 12)?, data.get(14..)?)
    }

    pub(crate) fn from_payload(mut ethertype: u16, data: &'a [u8]) -> Option<Self> {
        let mut offset = 0;
        let mut vlan_ids = Vec::new();
        while matches!(ethertype, 0x8100 | 0x88a8 | 0x9100) {
            if vlan_ids.len() == 8 {
                return None;
            }
            vlan_ids.push(be_u16(data, offset)? & 0x0fff);
            ethertype = be_u16(data, offset + 2)?;
            offset += 4;
        }
        Some(Self {
            ethertype,
            payload: &data[offset..],
            vlan_ids,
            minimum_payload: 46usize.saturating_sub(offset),
        })
    }
}

fn u8s<const N: usize>(data: &[u8], offset: usize) -> Option<[u8; N]> {
    data.get(offset..)?.first_chunk().copied()
}

fn be_u16(data: &[u8], offset: usize) -> Option<u16> {
    Some(u16::from_be_bytes(u8s(data, offset)?))
}

fn be_u32(data: &[u8], offset: usize) -> Option<u32> {
    Some(u32::from_be_bytes(u8s(data, offset)?))
}

fn be_u64(data: &[u8], offset: usize) -> Option<u64> {
    Some(u64::from_be_bytes(u8s(data, offset)?))
}

fn port(data: &[u8], offset: usize) -> Option<PtpPortIdentity> {
    Some(PtpPortIdentity {
        clock_identity: be_u64(data, offset)?,
        port_number: be_u16(data, offset + 8)?,
    })
}

fn ptp_timestamp(data: &[u8]) -> Option<EthernetTimestamp> {
    let mut seconds = [0; 8];
    seconds[2..].copy_from_slice(data.get(34..40)?);
    let nanoseconds = be_u32(data, 40)?;
    (nanoseconds < NS_PER_SECOND as u32).then_some(EthernetTimestamp {
        seconds: i64::from_be_bytes(seconds),
        nanoseconds,
    })
}

impl GptpPacket {
    fn read(
        frame: &EthernetFrame<'_>,
        timestamp: EthernetTimestamp,
        interface: u64,
    ) -> Option<Self> {
        let bytes = frame.payload;
        if bytes.len() < 34 || bytes[0] >> 4 != 1 || bytes[1] & 0xf != 2 {
            return None;
        }
        let message_length = be_u16(bytes, 2)?;
        let data = bytes.get(..usize::from(message_length))?;
        if data.len() < 34 {
            return None;
        }
        let message_type = data[0] & 0xf;
        let message = match message_type {
            0 => GptpMessage::Sync,
            2 => GptpMessage::PdelayReq,
            3 => GptpMessage::PdelayResp,
            8 => GptpMessage::FollowUp,
            10 => GptpMessage::PdelayRespFollowUp,
            11 => GptpMessage::Announce,
            12 => GptpMessage::Signaling,
            _ => GptpMessage::Other,
        };
        let two_step = be_u16(data, 6)? & 0x0200 != 0;
        let correction_scaled_ns = i64::from_be_bytes(u8s(data, 8)?);
        let has_requester = matches!(
            message,
            GptpMessage::PdelayResp | GptpMessage::PdelayRespFollowUp
        );
        let requesting_port_identity = if has_requester {
            Some(port(data, 44)?)
        } else {
            None
        };
        let origin = if matches!(
            message,
            GptpMessage::Sync | GptpMessage::FollowUp | GptpMessage::PdelayReq
        ) || has_requester
        {
            Some(ptp_timestamp(data)?)
        } else {
            None
        };
        Some(Self {
            timestamp_s: timestamp.as_seconds(),
            timestamp,
            interface,
            vlan_ids: frame.vlan_ids.clone(),
            transport_specific: 1,
            version: 2,
            message_type,
            message,
            message_length,
            domain_number: data[4],
            two_step,
            correction_scaled_ns,
            correction_ns: correction_scaled_ns as f64 / 65_536.0,
            source_port_identity: port(data, 20)?,
            requesting_port_identity,
            sequence_id: be_u16(data, 30)?,
            log_message_interval: data[33] as i8,
            precise_origin_timestamp: if message == GptpMessage::FollowUp
                || (message == GptpMessage::Sync && !two_step)
            {
                origin
            } else {
                None
            },
            request_receipt_timestamp: if message == GptpMessage::PdelayResp {
                origin
            } else {
                None
            },
            response_origin_timestamp: if message == GptpMessage::PdelayRespFollowUp {
                origin
            } else {
                None
            },
            paired_sync_timestamp: None,
            combined_sync_correction_ns: None,
            sync_interval_ns: None,
            sync_jitter_ns: None,
            jitter_spike: false,
            sequence: None,
            estimated_path_delay_ns: None,
            path_delay_anomaly: false,
        })
    }
}

impl AvtpPacket {
    fn read(
        frame: &EthernetFrame<'_>,
        timestamp: EthernetTimestamp,
        interface: u64,
    ) -> Option<(Self, u32)> {
        let data = frame.payload;
        let [subtype, flags, ..] = data else {
            return None;
        };
        let subtype = *subtype;
        let version = (flags >> 4) & 7;
        let sv = flags & 0x80 != 0;
        let (name, header, length_offset, stream_offset, seq, mask) = match (subtype, version) {
            (0x00, 0) => ("IEC 61883", 24, 20, 4, u32::from(*data.get(2)?), 0xff),
            (0x02, 0) => ("AAF", 24, 20, 4, u32::from(*data.get(2)?), 0xff),
            (0x03, 0) => ("CVF", 24, 20, 4, u32::from(*data.get(2)?), 0xff),
            (0x04, 0) => ("CRF", 20, 16, 4, u32::from(*data.get(2)?), 0xff),
            (0x82, 0) => ("NTSCF", 12, 1, 4, u32::from(*data.get(3)?), 0xff),
            (0x82, 1) => ("NTSCF", 28, 17, 20, be_u32(data, 4)?, u32::MAX),
            _ => {
                return Some((
                    Self {
                        timestamp_s: timestamp.as_seconds(),
                        timestamp,
                        interface,
                        vlan_ids: frame.vlan_ids.clone(),
                        subtype,
                        subtype_name: match (subtype, version) {
                            (0xfa, 0) => "AVDECC ADP",
                            (0xfb, 0) => "AVDECC AECP",
                            (0xfc, 0) => "AVDECC ACMP",
                            _ => "unknown",
                        }
                        .into(),
                        sv,
                        version,
                        stream_id: None,
                        sequence_num: None,
                        avtp_timestamp: None,
                        timestamp_valid: false,
                        stream_data_length: None,
                        captured_data_length: data.len(),
                        length_mismatch: None,
                        sequence: None,
                    },
                    0xff,
                ));
            }
        };
        let length = be_u16(data, length_offset)? & if subtype == 0x82 { 0x07ff } else { 0xffff };
        let captured_data_length = data.len().saturating_sub(header);
        let expected = header + usize::from(length);
        let padding = data.len() == frame.minimum_payload && expected < data.len();
        let valid_length = data.len() == expected || padding;
        let carries_timestamp = matches!(subtype, 0x00 | 0x02 | 0x03);
        let stream_id = be_u64(data, stream_offset)?;
        Some((
            Self {
                timestamp_s: timestamp.as_seconds(),
                timestamp,
                interface,
                vlan_ids: frame.vlan_ids.clone(),
                subtype,
                subtype_name: name.into(),
                sv,
                version,
                stream_id: sv.then_some(stream_id),
                sequence_num: Some(seq),
                avtp_timestamp: if carries_timestamp {
                    be_u32(data, 12)
                } else {
                    None
                },
                timestamp_valid: carries_timestamp && flags & 1 != 0,
                stream_data_length: Some(length),
                captured_data_length: if padding {
                    usize::from(length)
                } else {
                    captured_data_length
                },
                length_mismatch: Some(!valid_length),
                sequence: None,
            },
            mask,
        ))
    }
}

type PortStream = (u64, u8, PtpPortIdentity);
type PtpKey = (PortStream, u16);

struct Delay {
    request: EthernetTimestamp,
    response: Option<(PtpPortIdentity, EthernetTimestamp, EthernetTimestamp, f64)>,
}

#[derive(Default)]
pub(crate) struct EthernetTiming {
    syncs: BTreeMap<PtpKey, (EthernetTimestamp, f64)>,
    sync_sequence: BTreeMap<PortStream, (u16, EthernetTimestamp)>,
    delays: BTreeMap<PtpKey, Delay>,
    avtp_sequence: BTreeMap<(u64, u64, u8, u8), u32>,
}

impl EthernetTiming {
    pub(crate) fn gptp(
        &mut self,
        frame: &EthernetFrame<'_>,
        timestamp: EthernetTimestamp,
        interface: u64,
    ) -> Option<GptpPacket> {
        let mut row = GptpPacket::read(frame, timestamp, interface)?;
        let stream = (interface, row.domain_number, row.source_port_identity);
        let key = (stream, row.sequence_id);
        match row.message {
            GptpMessage::Sync => {
                let previous = self.sync_sequence.get(&stream);
                let check = sequence(
                    u32::from(row.sequence_id),
                    previous.map(|(seq, _)| u32::from(*seq)),
                    0xffff,
                );
                if let Some((_, time)) = previous
                    && check.advances()
                {
                    let interval = timestamp.difference(*time);
                    row.sync_interval_ns = Some(interval);
                    if (-30..=30).contains(&row.log_message_interval) {
                        let expected = 1e9
                            * 2f64.powi(i32::from(row.log_message_interval))
                            * f64::from(check.missing + 1);
                        let jitter = interval - expected;
                        row.sync_jitter_ns = Some(jitter);
                        row.jitter_spike = jitter.abs() > (expected * 0.25).max(1_000.0);
                    }
                }
                row.sequence = Some(check);
                if check.advances()
                    && (self.sync_sequence.len() < MAX_PENDING || previous.is_some())
                {
                    self.sync_sequence
                        .insert(stream, (row.sequence_id, timestamp));
                }
                if row.two_step && self.syncs.len() < MAX_PENDING {
                    self.syncs.insert(key, (timestamp, row.correction_ns));
                }
            }
            GptpMessage::FollowUp => {
                if let Some((sync, correction)) = self.syncs.remove(&key) {
                    row.paired_sync_timestamp = Some(sync);
                    row.combined_sync_correction_ns = Some(correction + row.correction_ns);
                }
            }
            GptpMessage::PdelayReq => {
                if self.delays.len() < MAX_PENDING {
                    self.delays.insert(
                        key,
                        Delay {
                            request: timestamp,
                            response: None,
                        },
                    );
                }
            }
            GptpMessage::PdelayResp | GptpMessage::PdelayRespFollowUp => {
                let requester = row.requesting_port_identity?;
                let key = ((interface, row.domain_number, requester), row.sequence_id);
                if let Some(delay) = self.delays.get_mut(&key) {
                    if row.message == GptpMessage::PdelayResp {
                        delay.response = Some((
                            row.source_port_identity,
                            timestamp,
                            row.request_receipt_timestamp?,
                            row.correction_ns,
                        ));
                    } else if let Some((source, arrival, receipt, correction)) = delay.response
                        && source == row.source_port_identity
                    {
                        let elapsed = arrival.difference(delay.request);
                        let turnaround = row.response_origin_timestamp?.difference(receipt);
                        // Capture-time approximation. The monitor is not necessarily at the requester.
                        let estimated =
                            (elapsed - turnaround - correction - row.correction_ns) / 2.0;
                        row.estimated_path_delay_ns = Some(estimated);
                        row.path_delay_anomaly =
                            elapsed < 0.0 || turnaround < 0.0 || estimated < 0.0;
                        self.delays.remove(&key);
                    }
                }
            }
            _ => {}
        }
        Some(row)
    }

    pub(crate) fn avtp(
        &mut self,
        frame: &EthernetFrame<'_>,
        timestamp: EthernetTimestamp,
        interface: u64,
    ) -> Option<AvtpPacket> {
        let (mut row, mask) = AvtpPacket::read(frame, timestamp, interface)?;
        if let (Some(stream), Some(seq)) = (row.stream_id, row.sequence_num) {
            let key = (interface, stream, row.subtype, row.version);
            let previous = self.avtp_sequence.get(&key).copied();
            let check = sequence(seq, previous, mask);
            if check.advances() && (self.avtp_sequence.len() < MAX_PENDING || previous.is_some()) {
                self.avtp_sequence.insert(key, seq);
            }
            row.sequence = Some(check);
        }
        Some(row)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn exact_timestamp_and_wrapping_sequence() {
        assert_eq!(
            EthernetTimestamp::from_ticks(1_700_000_000_123_456_789, 9, 0),
            Some(EthernetTimestamp {
                seconds: 1_700_000_000,
                nanoseconds: 123_456_789
            })
        );
        assert_eq!(
            EthernetTimestamp::from_ticks(1, 0x81, -1),
            Some(EthernetTimestamp {
                seconds: -1,
                nanoseconds: 500_000_000
            })
        );
        assert_eq!(
            sequence(0, Some(255), 0xff).status,
            SequenceStatus::Contiguous
        );
        assert_eq!(
            sequence(255, Some(1), 0xff).status,
            SequenceStatus::Reordered
        );
    }
}
