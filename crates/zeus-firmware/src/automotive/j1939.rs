#![forbid(unsafe_code)]

use super::{
    BusDatabase, CanFrame, MessageDef,
    databases::{decode_frame_signals, extract_raw_bits},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, btree_map::Entry};

const TP_CM: u32 = 0xec00;
const TP_DT: u32 = 0xeb00;
const DM1: u32 = 65_226;
const GLOBAL_ADDRESS: u8 = 0xff;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct J1939Id {
    pub priority: u8,
    pub edp: bool,
    pub dp: bool,
    pub pf: u8,
    pub ps: u8,
    pub sa: u8,
    pub da: Option<u8>,
    pub pgn: u32,
}

impl J1939Id {
    pub fn from_extended_id(id: u32) -> Option<Self> {
        if id > 0x1fff_ffff {
            return None;
        }
        let pf = (id >> 16) as u8;
        let ps = (id >> 8) as u8;
        let pdu1 = pf < 240;
        Some(Self {
            priority: (id >> 26) as u8,
            edp: id & (1 << 25) != 0,
            dp: id & (1 << 24) != 0,
            pf,
            ps,
            sa: id as u8,
            da: pdu1.then_some(ps),
            pgn: (id >> 8) & if pdu1 { 0x3ff00 } else { 0x3ffff },
        })
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct J1939Dtc {
    pub spn: Option<u32>,
    pub fmi: u8,
    pub occurrence_count: u8,
    pub legacy_spn_conversion: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct J1939Lamp {
    pub status: u8,
    pub flash: u8,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct J1939Dm1 {
    pub malfunction_indicator: J1939Lamp,
    pub red_stop: J1939Lamp,
    pub amber_warning: J1939Lamp,
    pub protect: J1939Lamp,
    pub dtcs: Vec<J1939Dtc>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct J1939Message {
    pub timestamp_s: f64,
    pub channel: u8,
    pub can_id: u32,
    #[serde(flatten)]
    pub identifier: J1939Id,
    pub data: Vec<u8>,
    pub name: Option<String>,
    pub signals: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_signals: Vec<String>,
    pub dm1: Option<J1939Dm1>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum J1939TransportMode {
    Bam,
    RtsCts,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum J1939TransferStatus {
    Complete,
    Incomplete,
    MissingSequence,
    OutOfOrder,
    MissingCts,
    InvalidControl,
    Aborted,
    Orphan,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct J1939Transfer {
    pub timestamp_s: f64,
    pub channel: u8,
    pub sa: u8,
    pub da: u8,
    pub pgn: Option<u32>,
    pub mode: Option<J1939TransportMode>,
    pub status: J1939TransferStatus,
    pub total_size: usize,
    pub packet_count: u8,
    pub expected_sequence: Option<u8>,
    pub observed_sequence: Option<u8>,
    pub abort_reason: Option<u8>,
    pub data: Vec<u8>,
    pub name: Option<String>,
    pub signals: BTreeMap<String, f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub unavailable_signals: Vec<String>,
    pub dm1: Option<J1939Dm1>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum J1939Event {
    Frame(J1939Message),
    Transfer(J1939Transfer),
}

fn dm1(data: &[u8]) -> Option<J1939Dm1> {
    let [status, flash, rest @ ..] = data else {
        return None;
    };
    let lamp = |shift: u8| J1939Lamp {
        status: (*status >> shift) & 3,
        flash: (*flash >> shift) & 3,
    };
    let dtcs = rest
        .as_chunks::<4>()
        .0
        .iter()
        .filter_map(|bytes| {
            if *bytes == [0; 4] || *bytes == [0xff; 4] {
                return None;
            }
            let legacy = bytes[3] & 0x80 != 0;
            Some(J1939Dtc {
                spn: (!legacy).then_some(
                    u32::from(bytes[0])
                        | (u32::from(bytes[1]) << 8)
                        | (u32::from(bytes[2] & 0xe0) << 11),
                ),
                fmi: bytes[2] & 0x1f,
                occurrence_count: bytes[3] & 0x7f,
                legacy_spn_conversion: legacy,
            })
        })
        .collect();
    Some(J1939Dm1 {
        malfunction_indicator: lamp(6),
        red_stop: lamp(4),
        amber_warning: lamp(2),
        protect: lamp(0),
        dtcs,
    })
}

struct Definitions<'a> {
    exact: BTreeMap<u32, &'a MessageDef>,
    by_pgn: BTreeMap<u32, Option<&'a MessageDef>>,
}

#[derive(Default)]
struct DecodedSignals {
    name: Option<String>,
    values: BTreeMap<String, f64>,
    unavailable: Vec<String>,
}

impl<'a> Definitions<'a> {
    fn new(db: Option<&'a BusDatabase>) -> Self {
        let mut exact = BTreeMap::new();
        let mut by_pgn = BTreeMap::new();
        for message in db
            .into_iter()
            .flat_map(|db| &db.messages)
            .filter(|msg| msg.extended)
        {
            exact.entry(message.id).or_insert(message);
            if message.j1939
                && let Some(id) = J1939Id::from_extended_id(message.id)
            {
                match by_pgn.entry(id.pgn) {
                    Entry::Vacant(entry) => {
                        entry.insert(Some(message));
                    }
                    Entry::Occupied(mut entry) => {
                        entry.insert(None);
                    }
                }
            }
        }
        Self { exact, by_pgn }
    }

    fn decode(&self, can_id: Option<u32>, pgn: u32, data: &[u8]) -> DecodedSignals {
        let definition = can_id
            .and_then(|id| self.exact.get(&id).copied())
            .or_else(|| self.by_pgn.get(&pgn).copied().flatten());
        let Some(message) = definition else {
            return DecodedSignals {
                name: (pgn == DM1).then(|| "DM1".into()),
                ..Default::default()
            };
        };
        let values = decode_frame_signals(message, data);
        let mut unavailable = Vec::new();
        if message.j1939 {
            for signal in &message.signals {
                // Keep the raw DBC arithmetic and identify all-ones numerical SPNs outside
                // their published range. Explicit value tables can assign other meanings.
                if !signal.is_signed
                    && !signal.is_multiplexor
                    && signal.values.is_empty()
                    && (8..=64).contains(&signal.length_bits)
                    && signal.min < signal.max
                    && values
                        .get(&signal.name)
                        .is_some_and(|&value| value < signal.min || value > signal.max)
                    && extract_raw_bits(
                        data,
                        signal.start_bit,
                        signal.length_bits,
                        signal.is_little_endian,
                    ) == Some(u64::MAX >> (64 - signal.length_bits))
                {
                    unavailable.push(signal.name.clone());
                }
            }
        }
        DecodedSignals {
            name: Some(message.name.clone()),
            values,
            unavailable,
        }
    }
}

type Connection = (u8, u8, u8);

struct Session {
    transfer: J1939Transfer,
    next: u16,
    window_end: u16,
    max_window: u8,
}

impl Session {
    fn finish(mut self, status: J1939TransferStatus, definitions: &Definitions<'_>) -> J1939Event {
        self.transfer.status = status;
        if status == J1939TransferStatus::Complete
            && let Some(pgn) = self.transfer.pgn
        {
            let decoded = definitions.decode(None, pgn, &self.transfer.data);
            self.transfer.name = decoded.name;
            self.transfer.signals = decoded.values;
            self.transfer.unavailable_signals = decoded.unavailable;
            self.transfer.dm1 = if pgn == DM1 {
                dm1(&self.transfer.data)
            } else {
                None
            };
        }
        J1939Event::Transfer(self.transfer)
    }
}

fn transfer(frame: &CanFrame, sa: u8, da: u8, pgn: Option<u32>) -> J1939Transfer {
    J1939Transfer {
        timestamp_s: frame.timestamp_s,
        channel: frame.channel,
        sa,
        da,
        pgn,
        mode: None,
        status: J1939TransferStatus::Orphan,
        total_size: 0,
        packet_count: 0,
        expected_sequence: None,
        observed_sequence: None,
        abort_reason: None,
        data: Vec::new(),
        name: None,
        signals: BTreeMap::new(),
        unavailable_signals: Vec::new(),
        dm1: None,
    }
}

fn normalized_pgn(pgn: u32) -> bool {
    pgn <= 0x3ffff && (((pgn >> 8) as u8) >= 240 || pgn & 0xff == 0)
}

struct Transport<'a> {
    definitions: Definitions<'a>,
    sessions: BTreeMap<Connection, Session>,
    events: Vec<J1939Event>,
}

impl Transport<'_> {
    fn end(&mut self, key: Connection, status: J1939TransferStatus) {
        if let Some(session) = self.sessions.remove(&key) {
            self.events.push(session.finish(status, &self.definitions));
        }
    }

    fn control(&mut self, frame: &CanFrame, sa: u8, da: u8, bytes: &[u8; 8]) {
        let key = (frame.channel, sa, da);
        let reverse = (frame.channel, da, sa);
        let pgn = u32::from_le_bytes([bytes[5], bytes[6], bytes[7], 0]);
        let total = usize::from(u16::from_le_bytes([bytes[1], bytes[2]]));
        match bytes[0] {
            0x10 | 0x20 => {
                let bam = bytes[0] == 0x20;
                let mut transfer = transfer(frame, sa, da, Some(pgn));
                transfer.mode = Some(if bam {
                    J1939TransportMode::Bam
                } else {
                    J1939TransportMode::RtsCts
                });
                transfer.total_size = total;
                transfer.packet_count = bytes[3];
                let valid = (9..=1785).contains(&total)
                    && total.div_ceil(7) == usize::from(bytes[3])
                    && normalized_pgn(pgn)
                    && bam == (da == GLOBAL_ADDRESS)
                    && (bam || bytes[4] > 0)
                    && self.sessions.len() < 4096;
                if !valid {
                    transfer.status = J1939TransferStatus::InvalidControl;
                    self.events.push(J1939Event::Transfer(transfer));
                    return;
                }
                self.end(key, J1939TransferStatus::Incomplete);
                self.sessions.insert(
                    key,
                    Session {
                        transfer,
                        next: 1,
                        window_end: if bam { u16::from(bytes[3]) } else { 0 },
                        max_window: bytes[4],
                    },
                );
            }
            0x11 if self.sessions.get(&reverse).is_some_and(|s| {
                s.transfer.pgn == Some(pgn) && s.transfer.mode == Some(J1939TransportMode::RtsCts)
            }) =>
            {
                let state = self.sessions.get_mut(&reverse).unwrap();
                let next = u16::from(bytes[2]);
                let count = u16::from(bytes[1]);
                if count == 0 {
                    state.window_end = 0;
                } else if next == 0
                    || next > state.next
                    || count > u16::from(state.max_window)
                    || next + count - 1 > u16::from(state.transfer.packet_count)
                {
                    self.end(reverse, J1939TransferStatus::InvalidControl);
                } else {
                    state.next = next;
                    state.window_end = next + count - 1;
                    state.transfer.data.truncate(usize::from(next - 1) * 7);
                }
            }
            0x13 if self.sessions.get(&reverse).is_some_and(|s| {
                s.transfer.pgn == Some(pgn) && s.transfer.mode == Some(J1939TransportMode::RtsCts)
            }) =>
            {
                let state = &self.sessions[&reverse].transfer;
                let status = if total != state.total_size || bytes[3] != state.packet_count {
                    J1939TransferStatus::InvalidControl
                } else if state.data.len() == total {
                    J1939TransferStatus::Complete
                } else {
                    J1939TransferStatus::MissingSequence
                };
                self.end(reverse, status);
            }
            0xff => {
                let active = [key, reverse].into_iter().find(|key| {
                    self.sessions
                        .get(key)
                        .is_some_and(|s| s.transfer.pgn == Some(pgn))
                });
                if let Some(active) = active {
                    self.sessions
                        .get_mut(&active)
                        .unwrap()
                        .transfer
                        .abort_reason = Some(bytes[1]);
                    self.end(active, J1939TransferStatus::Aborted);
                } else {
                    let mut report = transfer(frame, sa, da, Some(pgn));
                    report.status = J1939TransferStatus::Aborted;
                    report.abort_reason = Some(bytes[1]);
                    self.events.push(J1939Event::Transfer(report));
                }
            }
            _ => {
                self.events
                    .push(J1939Event::Transfer(transfer(frame, sa, da, Some(pgn))));
            }
        }
    }

    fn data(&mut self, frame: &CanFrame, sa: u8, da: u8, bytes: &[u8; 8]) {
        let key = (frame.channel, sa, da);
        let sequence = u16::from(bytes[0]);
        let Some(state) = self.sessions.get_mut(&key) else {
            let mut report = transfer(frame, sa, da, None);
            report.observed_sequence = Some(bytes[0]);
            self.events.push(J1939Event::Transfer(report));
            return;
        };
        let error = if sequence < state.next {
            Some(J1939TransferStatus::OutOfOrder)
        } else if sequence > state.next {
            Some(J1939TransferStatus::MissingSequence)
        } else if sequence > state.window_end {
            Some(J1939TransferStatus::MissingCts)
        } else {
            None
        };
        if let Some(status) = error {
            state.transfer.expected_sequence = u8::try_from(state.next).ok();
            state.transfer.observed_sequence = Some(bytes[0]);
            self.end(key, status);
            return;
        }
        let length = (state.transfer.total_size - state.transfer.data.len()).min(7);
        state.transfer.data.extend_from_slice(&bytes[1..1 + length]);
        state.next += 1;
        if state.transfer.data.len() == state.transfer.total_size
            && state.transfer.mode == Some(J1939TransportMode::Bam)
        {
            self.end(key, J1939TransferStatus::Complete);
        }
    }
}

pub fn decode_j1939(frames: &[CanFrame], db: Option<&BusDatabase>) -> Vec<J1939Event> {
    let mut state = Transport {
        definitions: Definitions::new(db),
        sessions: BTreeMap::new(),
        events: Vec::new(),
    };
    for frame in frames.iter().filter(|frame| frame.extended && !frame.fd) {
        let Some(id) = J1939Id::from_extended_id(frame.id) else {
            continue;
        };
        match id.pgn {
            TP_CM | TP_DT => {
                let da = id.da.unwrap_or(GLOBAL_ADDRESS);
                if let Ok(bytes) = frame.data.as_slice().try_into() {
                    if id.pgn == TP_CM {
                        state.control(frame, id.sa, da, bytes);
                    } else {
                        state.data(frame, id.sa, da, bytes);
                    }
                } else {
                    let mut broken = transfer(frame, id.sa, da, None);
                    broken.status = J1939TransferStatus::InvalidControl;
                    state.events.push(J1939Event::Transfer(broken));
                }
            }
            pgn => {
                let decoded = state.definitions.decode(Some(frame.id), pgn, &frame.data);
                state.events.push(J1939Event::Frame(J1939Message {
                    timestamp_s: frame.timestamp_s,
                    channel: frame.channel,
                    can_id: frame.id,
                    identifier: id,
                    data: frame.data.clone(),
                    name: decoded.name,
                    signals: decoded.values,
                    unavailable_signals: decoded.unavailable,
                    dm1: if pgn == DM1 { dm1(&frame.data) } else { None },
                }));
            }
        }
    }
    state
        .events
        .extend(state.sessions.into_values().map(|session| {
            let status = if session.transfer.data.len() < session.transfer.total_size {
                J1939TransferStatus::MissingSequence
            } else {
                J1939TransferStatus::Incomplete
            };
            session.finish(status, &state.definitions)
        }));
    state.events.sort_by(|a, b| {
        fn time(event: &J1939Event) -> f64 {
            match event {
                J1939Event::Frame(row) => row.timestamp_s,
                J1939Event::Transfer(row) => row.timestamp_s,
            }
        }
        time(a).total_cmp(&time(b))
    });
    state.events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pdu1_masks_destination_and_pdu2_preserves_group_extension() {
        let pdu1 = J1939Id::from_extended_id(0x1cef_302a).unwrap();
        assert_eq!((pdu1.pgn, pdu1.sa, pdu1.da), (0xef00, 0x2a, Some(0x30)));
        let pdu2 = J1939Id::from_extended_id(0x0df0_1234).unwrap();
        assert_eq!((pdu2.pgn, pdu2.sa, pdu2.da), (0x1_f012, 0x34, None));
    }
}
