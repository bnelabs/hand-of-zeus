#![forbid(unsafe_code)]

use super::CanFrame;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};

const MAX_SDO_DATA: usize = 64 * 1024;
const MAX_SDO_REPORT_DATA: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct CanopenDictionary {
    pub device_info: BTreeMap<String, String>,
    pub mandatory_objects: Vec<u16>,
    pub optional_objects: Vec<u16>,
    pub manufacturer_objects: Vec<u16>,
    pub objects: Vec<CanopenObject>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CanopenObject {
    pub index: u16,
    pub subindex: Option<u8>,
    pub parameter_name: Option<String>,
    pub object_type: Option<u16>,
    pub data_type: Option<u16>,
    pub access_type: Option<String>,
    pub default_value: Option<String>,
    pub parameter_value: Option<String>,
}

fn numeric(text: &str) -> Option<u16> {
    u16::try_from(super::databases::parse_num_u64(text)?).ok()
}

fn object_address(section: &str) -> Option<(u16, Option<u8>)> {
    let (index, sub) = section
        .split_once("sub")
        .map_or((section, None), |(index, sub)| (index, Some(sub)));
    if index.len() != 4 {
        return None;
    }
    let sub = match sub {
        Some(sub) => Some(u8::from_str_radix(sub, 16).ok()?),
        None => None,
    };
    Some((u16::from_str_radix(index, 16).ok()?, sub))
}

pub fn parse_eds(text: &str) -> Result<CanopenDictionary, String> {
    let mut sections = BTreeMap::<String, BTreeMap<String, String>>::new();
    let mut section = None;
    for line in text.trim_start_matches('\u{feff}').lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with([';', '#']) {
            continue;
        }
        if let Some(name) = line
            .strip_prefix('[')
            .and_then(|s| s.split_once(']'))
            .map(|(name, _)| name)
        {
            let name = name.trim().to_ascii_lowercase();
            section = Some(name.clone());
            sections.entry(name).or_default();
        } else if let Some((key, value)) = line.split_once('=')
            && let Some(fields) = section.as_ref().and_then(|name| sections.get_mut(name))
        {
            let value = value.trim().trim_matches('"').to_owned();
            fields.insert(key.trim().to_ascii_lowercase(), value);
        }
    }
    let mut db = CanopenDictionary::default();
    for (section, mut fields) in sections {
        let objects = || -> Result<Vec<u16>, String> {
            let list: BTreeMap<usize, u16> = fields
                .iter()
                .filter(|(key, _)| key.as_str() != "supportedobjects")
                .map(|(key, value)| {
                    let index = key
                        .parse::<usize>()
                        .map_err(|_| format!("Invalid EDS object-list slot '{key}'."))?;
                    let value = numeric(value)
                        .ok_or_else(|| format!("Invalid EDS object-list index '{value}'."))?;
                    Ok((index, value))
                })
                .collect::<Result<_, String>>()?;
            Ok(list.into_values().collect())
        };
        match section.as_str() {
            "deviceinfo" => db.device_info = fields,
            "mandatoryobjects" => db.mandatory_objects = objects()?,
            "optionalobjects" => db.optional_objects = objects()?,
            "manufacturerobjects" => db.manufacturer_objects = objects()?,
            _ => {
                if let Some((index, subindex)) = object_address(&section) {
                    db.objects.push(CanopenObject {
                        index,
                        subindex,
                        parameter_name: fields.remove("parametername"),
                        object_type: fields.get("objecttype").and_then(|value| numeric(value)),
                        data_type: fields.get("datatype").and_then(|value| numeric(value)),
                        access_type: fields.remove("accesstype"),
                        default_value: fields.remove("defaultvalue"),
                        parameter_value: fields.remove("parametervalue"),
                    });
                }
            }
        }
    }
    if db.device_info.is_empty() && db.objects.is_empty() {
        return Err("No CANopen EDS/DCF device information or object sections found.".into());
    }
    db.objects.sort_by_key(|obj| (obj.index, obj.subindex));
    Ok(db)
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanopenFrame {
    pub timestamp_s: f64,
    pub channel: u8,
    pub cob_id: u16,
    pub node_id: Option<u8>,
    pub data: Vec<u8>,
    #[serde(flatten)]
    pub message: CanopenMessage,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
#[serde(tag = "message", rename_all = "snake_case")]
pub enum CanopenMessage {
    Nmt { command: u8 },
    Sync { counter: Option<u8> },
    Emergency { error_code: u16, error_register: u8 },
    Pdo { number: u16, transmit: bool },
    AmbiguousPdo,
    Sdo { from_server: bool, command: u8 },
    Heartbeat { state: u8, toggle: bool },
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdoDirection {
    Upload,
    Download,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SdoStatus {
    Complete,
    Incomplete,
    Aborted,
    ToggleMismatch,
    SizeMismatch,
    ProtocolError,
    Orphan,
    Limit,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanopenSdo {
    pub timestamp_s: f64,
    pub channel: u8,
    pub node_id: u8,
    pub index: u16,
    pub subindex: u8,
    pub parameter_name: Option<String>,
    pub documented: Option<bool>,
    pub direction: Option<SdoDirection>,
    pub expedited: Option<bool>,
    pub status: SdoStatus,
    pub abort_code: Option<u32>,
    pub abort_reason: Option<&'static str>,
    pub declared_size: Option<usize>,
    pub data: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum CanopenEvent {
    Frame(CanopenFrame),
    Transfer(CanopenSdo),
}

fn abort_reason(code: u32) -> &'static str {
    match code {
        0x0503_0000 => "Toggle bit not alternated",
        0x0504_0000 => "SDO protocol timed out",
        0x0504_0001 => "Invalid or unknown command specifier",
        0x0504_0002 => "Invalid block size",
        0x0504_0003 => "Invalid sequence number",
        0x0504_0004 => "CRC error",
        0x0504_0005 => "Out of memory",
        0x0601_0000 => "Unsupported access to an object",
        0x0601_0001 => "Attempt to read a write-only object",
        0x0601_0002 => "Attempt to write a read-only object",
        0x0602_0000 => "Object does not exist in the object dictionary",
        0x0604_0041 => "Object cannot be mapped to the PDO",
        0x0604_0042 => "PDO mapping length exceeded",
        0x0604_0043 => "General parameter incompatibility",
        0x0604_0047 => "General internal incompatibility",
        0x0606_0000 => "Access failed due to a hardware error",
        0x0607_0010 => "Data type or length mismatch",
        0x0607_0012 => "Data length is too high",
        0x0607_0013 => "Data length is too low",
        0x0609_0011 => "Subindex does not exist",
        0x0609_0030 => "Parameter value range exceeded",
        0x0609_0031 => "Parameter value is too high",
        0x0609_0032 => "Parameter value is too low",
        0x0609_0036 => "Maximum value is less than minimum value",
        0x060a_0023 => "Resource unavailable",
        0x0800_0000 => "General error",
        0x0800_0020 => "Data cannot be transferred or stored",
        0x0800_0021 => "Transfer prevented by local control",
        0x0800_0022 => "Transfer prevented by current device state",
        0x0800_0023 => "No object dictionary is available",
        _ => "Unknown abort code",
    }
}

#[derive(Clone, Copy)]
enum Phase {
    Init,
    UploadRequest,
    UploadResponse,
    DownloadSegment,
    DownloadAck { last: bool },
}

struct Session {
    report: CanopenSdo,
    phase: Phase,
    toggle: u8,
}

impl Session {
    fn init_payload(&mut self, command: u8, bytes: &[u8; 8]) -> Result<(), SdoStatus> {
        let expedited = command & 2 != 0;
        let size_indicated = command & 1 != 0;
        let unused = usize::from((command >> 2) & 3);
        self.report.expedited = Some(expedited);
        if unused > 0 && !(size_indicated && expedited) {
            return Err(SdoStatus::ProtocolError);
        }
        if expedited {
            let len = if size_indicated { 4 - unused } else { 4 };
            self.report.declared_size = size_indicated.then_some(len);
            self.report.data.extend_from_slice(&bytes[4..4 + len]);
        } else if size_indicated {
            let size = u32::from_le_bytes(bytes[4..8].try_into().unwrap()) as usize;
            if size > MAX_SDO_DATA {
                return Err(SdoStatus::Limit);
            }
            self.report.declared_size = Some(size);
        }
        Ok(())
    }

    fn segment(&mut self, bytes: &[u8; 8]) -> Result<bool, SdoStatus> {
        self.check_toggle(bytes[0])?;
        let unused = usize::from((bytes[0] >> 1) & 7);
        let last = bytes[0] & 1 != 0;
        if unused > 0 && !last {
            return Err(SdoStatus::ProtocolError);
        }
        let length = self.report.data.len() + (7 - unused);
        if length > MAX_SDO_DATA {
            return Err(SdoStatus::Limit);
        }
        if self
            .report
            .declared_size
            .is_some_and(|size| length > size || (last && size != length))
        {
            return Err(SdoStatus::SizeMismatch);
        }
        self.report.data.extend_from_slice(&bytes[1..8 - unused]);
        Ok(last)
    }

    fn check_toggle(&self, command: u8) -> Result<(), SdoStatus> {
        if command & 0x10 != self.toggle {
            Err(SdoStatus::ToggleMismatch)
        } else {
            Ok(())
        }
    }

    fn address_matches(&self, bytes: &[u8; 8]) -> bool {
        self.report.index == u16::from_le_bytes([bytes[1], bytes[2]])
            && self.report.subindex == bytes[3]
    }

    fn expects(&self, from_server: bool, bytes: &[u8; 8]) -> bool {
        let command = bytes[0];
        match (self.phase, self.report.direction, from_server, command >> 5) {
            (Phase::Init, Some(SdoDirection::Upload), true, 2) => {
                self.address_matches(bytes) && command & 0x10 == 0
            }
            (Phase::Init, Some(SdoDirection::Download), true, 3) => {
                self.address_matches(bytes) && command == 0x60
            }
            (Phase::UploadRequest, _, false, 3) | (Phase::DownloadAck { .. }, _, true, 1) => {
                command & 0x0f == 0
            }
            (Phase::UploadResponse, _, true, 0) | (Phase::DownloadSegment, _, false, 0) => true,
            _ => false,
        }
    }

    fn receive(&mut self, from_server: bool, bytes: &[u8; 8]) -> Result<bool, SdoStatus> {
        if !self.expects(from_server, bytes) {
            return Err(SdoStatus::ProtocolError);
        }
        let command = bytes[0];
        match self.phase {
            Phase::Init => {
                if self.report.direction == Some(SdoDirection::Upload) {
                    self.init_payload(command, bytes)?;
                    self.phase = Phase::UploadRequest;
                } else {
                    self.phase = Phase::DownloadSegment;
                }
                Ok(self.report.expedited == Some(true))
            }
            Phase::UploadRequest => {
                self.check_toggle(command)?;
                self.phase = Phase::UploadResponse;
                Ok(false)
            }
            Phase::UploadResponse => {
                let last = self.segment(bytes)?;
                self.toggle ^= 0x10;
                self.phase = Phase::UploadRequest;
                Ok(last)
            }
            Phase::DownloadSegment => {
                self.phase = Phase::DownloadAck {
                    last: self.segment(bytes)?,
                };
                Ok(false)
            }
            Phase::DownloadAck { last } => {
                self.check_toggle(command)?;
                self.toggle ^= 0x10;
                self.phase = Phase::DownloadSegment;
                Ok(last)
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct PdoSlot {
    channel: u8,
    node: u8,
    number: u16,
    transmit: bool,
}

#[derive(Default)]
struct PdoAssignments {
    by_slot: BTreeMap<PdoSlot, Option<u16>>,
    by_id: BTreeMap<(u8, u16), BTreeSet<PdoSlot>>,
}

impl PdoAssignments {
    fn remove(&mut self, slot: PdoSlot) {
        if let Some(Some(old_id)) = self.by_slot.remove(&slot) {
            let key = (slot.channel, old_id);
            if let Some(slots) = self.by_id.get_mut(&key) {
                slots.remove(&slot);
                if slots.is_empty() {
                    self.by_id.remove(&key);
                }
            }
        }
    }

    fn observe(&mut self, sdo: &CanopenSdo) {
        // CiA 301 PDO communication parameter subindex 1 holds the COB-ID.
        let (base, transmit) = match sdo.index {
            0x1400..=0x15ff => (0x1400, false),
            0x1800..=0x19ff => (0x1800, true),
            _ => return,
        };
        let (1, Ok(bytes)) = (sdo.subindex, <[u8; 4]>::try_from(sdo.data.as_slice())) else {
            return;
        };
        let slot = PdoSlot {
            channel: sdo.channel,
            node: sdo.node_id,
            number: sdo.index - base + 1,
            transmit,
        };
        let value = u32::from_le_bytes(bytes);
        let id = (value & 0x7ff) as u16;
        // Bit 31 disables the PDO. This decoder handles standard CAN identifiers.
        let enabled = value & !0x4000_07ff == 0 && id != 0;
        self.remove(slot);
        self.by_slot.insert(slot, enabled.then_some(id));
        if enabled {
            self.by_id
                .entry((slot.channel, id))
                .or_default()
                .insert(slot);
        }
    }

    fn resolve(&self, channel: u8, id: u16) -> Option<(CanopenMessage, Option<u8>)> {
        let slots = self.by_id.get(&(channel, id))?;
        let mut transmitters = slots.iter().filter(|slot| slot.transmit);
        let transmitter = transmitters.next();
        let slot = if slots.len() == 1 {
            slots.first()
        } else if transmitters.next().is_none() {
            transmitter
        } else {
            None
        };
        Some(slot.map_or((CanopenMessage::AmbiguousPdo, None), |slot| {
            (
                CanopenMessage::Pdo {
                    number: slot.number,
                    transmit: slot.transmit,
                },
                Some(slot.node),
            )
        }))
    }

    fn reset(&mut self, channel: u8, node: u8) {
        let slots: Vec<_> = self
            .by_slot
            .keys()
            .copied()
            .filter(|slot| slot.channel == channel && (node == 0 || node == slot.node))
            .collect();
        for slot in slots {
            self.remove(slot);
        }
    }
}

struct SdoDecoder<'a> {
    dictionary: Option<&'a CanopenDictionary>,
    pending: BTreeMap<(u8, u8), Session>,
    pdo: PdoAssignments,
    events: Vec<CanopenEvent>,
    payload_bytes: usize,
}

impl SdoDecoder<'_> {
    fn report(&self, frame: &CanFrame, node_id: u8, address: (u16, u8)) -> CanopenSdo {
        let (index, subindex) = address;
        let object = self.dictionary.and_then(|db| {
            let lookup = |sub| {
                db.objects
                    .binary_search_by_key(&(index, sub), |obj| (obj.index, obj.subindex))
                    .ok()
                    .map(|i| &db.objects[i])
            };
            lookup(Some(subindex)).or_else(|| {
                (subindex == 0)
                    .then(|| lookup(None))
                    .flatten()
                    .filter(|obj| !matches!(obj.object_type, Some(8 | 9)))
            })
        });
        CanopenSdo {
            timestamp_s: frame.timestamp_s,
            channel: frame.channel,
            node_id,
            index,
            subindex,
            parameter_name: object.and_then(|obj| obj.parameter_name.clone()),
            documented: self.dictionary.map(|_| object.is_some()),
            direction: None,
            expedited: None,
            status: SdoStatus::Orphan,
            abort_code: None,
            abort_reason: None,
            declared_size: None,
            data: Vec::new(),
        }
    }

    fn emit(&mut self, mut report: CanopenSdo, status: SdoStatus) {
        if status == SdoStatus::Complete {
            self.pdo.observe(&report);
        }
        if self.payload_bytes + report.data.len() > MAX_SDO_REPORT_DATA {
            report.data = Vec::new();
            report.status = SdoStatus::Limit;
        } else {
            self.payload_bytes += report.data.len();
            report.status = status;
        }
        self.events.push(CanopenEvent::Transfer(report));
    }

    fn matches_active_sdo(&self, frame: &CanFrame, node: u8, code: u32) -> bool {
        let (11 | 12, Ok(bytes)) = (code, <&[u8; 8]>::try_from(frame.data.as_slice())) else {
            return false;
        };
        self.pending
            .get(&(frame.channel, node))
            .is_some_and(|session| {
                if bytes[0] == 0x80 {
                    session.address_matches(bytes)
                } else {
                    session.expects(code == 11, bytes)
                        && (matches!(session.phase, Phase::Init)
                            || session.check_toggle(bytes[0]).is_ok())
                }
            })
    }

    fn reset(&mut self, channel: u8, node: u8) {
        self.pdo.reset(channel, node);
        let pending: Vec<_> = self
            .pending
            .keys()
            .copied()
            .filter(|&(bus, owner)| bus == channel && (node == 0 || node == owner))
            .collect();
        for key in pending {
            if let Some(session) = self.pending.remove(&key) {
                self.emit(session.report, SdoStatus::Incomplete);
            }
        }
    }

    fn ingest(&mut self, frame: &CanFrame, node: u8, from_server: bool, bytes: &[u8; 8]) {
        let key = (frame.channel, node);
        let command = bytes[0];
        let address = (u16::from_le_bytes([bytes[1], bytes[2]]), bytes[3]);
        if command == 0x80 {
            let mut report =
                if self.pending.get(&key).is_some_and(|session| {
                    (session.report.index, session.report.subindex) == address
                }) {
                    self.pending.remove(&key).unwrap().report
                } else {
                    self.report(frame, node, address)
                };
            let code = u32::from_le_bytes(bytes[4..8].try_into().unwrap());
            report.abort_code = Some(code);
            report.abort_reason = Some(abort_reason(code));
            self.emit(report, SdoStatus::Aborted);
            return;
        }
        if !from_server && (command == 0x40 || command >> 5 == 1) {
            if let Some(previous) = self.pending.remove(&key) {
                self.emit(previous.report, SdoStatus::Incomplete);
            }
            let mut state = Session {
                report: self.report(frame, node, address),
                phase: Phase::Init,
                toggle: 0,
            };
            let direction = if command == 0x40 {
                SdoDirection::Upload
            } else {
                SdoDirection::Download
            };
            state.report.direction = Some(direction);
            if direction == SdoDirection::Download
                && let Err(status) = state.init_payload(command, bytes)
            {
                self.emit(state.report, status);
                return;
            }
            if self.pending.len() >= 128 {
                self.emit(state.report, SdoStatus::Limit);
            } else {
                self.pending.insert(key, state);
            }
            return;
        }
        if let Some(mut state) = self.pending.remove(&key) {
            match state.receive(from_server, bytes) {
                Ok(false) => {
                    self.pending.insert(key, state);
                }
                Ok(true) => self.emit(state.report, SdoStatus::Complete),
                Err(error) => self.emit(state.report, error),
            }
        } else if from_server && matches!(command >> 5, 2 | 3) {
            self.emit(self.report(frame, node, address), SdoStatus::Orphan);
        }
    }
}

pub fn decode_canopen(
    frames: &[CanFrame],
    dictionary: Option<&CanopenDictionary>,
) -> Vec<CanopenEvent> {
    let mut decoder = SdoDecoder {
        dictionary,
        pending: BTreeMap::new(),
        pdo: PdoAssignments::default(),
        events: Vec::new(),
        payload_bytes: 0,
    };
    for frame in frames
        .iter()
        .filter(|frame| !frame.extended && !frame.fd && frame.id <= 0x7ff)
    {
        let node = (frame.id & 0x7f) as u8;
        let code = frame.id >> 7;
        let cob_id = frame.id as u16;
        let data = frame.data.as_slice();
        let mut node_id = (node != 0).then_some(node);
        let message = if data.len() <= 8
            && let Some((message, owner)) = decoder.pdo.resolve(frame.channel, cob_id)
            && !decoder.matches_active_sdo(frame, node, code)
        {
            node_id = owner;
            message
        } else {
            match (frame.id, code, node, data) {
                (0, _, _, [command, target]) => {
                    node_id = Some(*target);
                    if matches!(command, 0x81 | 0x82) {
                        decoder.reset(frame.channel, *target);
                    }
                    CanopenMessage::Nmt { command: *command }
                }
                (0x80, _, _, [] | [_]) => CanopenMessage::Sync {
                    counter: data.first().copied(),
                },
                (_, 1, 1.., [lo, hi, register, _, _, _, _, _]) => CanopenMessage::Emergency {
                    error_code: u16::from_le_bytes([*lo, *hi]),
                    error_register: *register,
                },
                (_, 3..=10, 1.., _) if data.len() <= 8 => {
                    let slot = PdoSlot {
                        channel: frame.channel,
                        node,
                        number: ((code - 1) / 2) as u16,
                        transmit: code % 2 == 1,
                    };
                    if decoder.pdo.by_slot.contains_key(&slot) {
                        continue; // The observed configuration moved or disabled this PDO.
                    }
                    CanopenMessage::Pdo {
                        number: slot.number,
                        transmit: slot.transmit,
                    }
                }
                (_, 11 | 12, 1.., _) if data.len() == 8 => {
                    let from_server = code == 11;
                    decoder.ingest(frame, node, from_server, data.try_into().unwrap());
                    CanopenMessage::Sdo {
                        from_server,
                        command: data[0],
                    }
                }
                (_, 14, 1.., [state]) => {
                    if *state == 0 {
                        decoder.reset(frame.channel, node);
                    }
                    CanopenMessage::Heartbeat {
                        state: *state & 0x7f,
                        toggle: *state & 0x80 != 0,
                    }
                }
                _ => continue,
            }
        };
        decoder.events.push(CanopenEvent::Frame(CanopenFrame {
            timestamp_s: frame.timestamp_s,
            channel: frame.channel,
            cob_id,
            node_id,
            data: frame.data.clone(),
            message,
        }));
    }
    let pending = std::mem::take(&mut decoder.pending);
    for state in pending.into_values() {
        decoder.emit(state.report, SdoStatus::Incomplete);
    }
    decoder.events.sort_by(|a, b| {
        fn time(event: &CanopenEvent) -> f64 {
            match event {
                CanopenEvent::Frame(row) => row.timestamp_s,
                CanopenEvent::Transfer(row) => row.timestamp_s,
            }
        }
        time(a).total_cmp(&time(b))
    });
    decoder.events
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn configured_pdo_only_yields_to_a_matching_sdo_response() {
        let mut frames = Vec::new();
        let mut frame = |id, bytes: [u8; 8]| {
            frames.push(CanFrame {
                timestamp_s: frames.len() as f64,
                channel: 2,
                id,
                extended: false,
                fd: false,
                is_tx: false,
                data: bytes.to_vec(),
                message_name: None,
                decoded_signals: Vec::new(),
            });
        };
        frame(0x601, [0x23, 3, 0x14, 1, 0x81, 5, 0, 0]);
        frame(0x581, [0x60, 3, 0x14, 1, 0, 0, 0, 0]);
        frame(0x581, [0x80, 0, 0, 0, 2, 0, 0, 0]);
        frame(0x601, [0x40, 0x40, 0x60, 0, 0, 0, 0, 0]);
        frame(0x581, [0x43, 0x41, 0x60, 0, 0x0f, 0, 0, 0]);
        frame(0x581, [0x4b, 0x40, 0x60, 0, 0x07, 0, 0, 0]);
        let events = decode_canopen(&frames, None);
        let pdo_times: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                CanopenEvent::Frame(frame)
                    if frame.message
                        == (CanopenMessage::Pdo {
                            number: 4,
                            transmit: false,
                        })
                        && frame.node_id == Some(1) =>
                {
                    Some(frame.timestamp_s)
                }
                _ => None,
            })
            .collect();
        assert_eq!(pdo_times, [2.0, 4.0]);
        let transfers: Vec<_> = events
            .iter()
            .filter_map(|event| match event {
                CanopenEvent::Transfer(row) => Some((row.index, row.status)),
                _ => None,
            })
            .collect();
        assert_eq!(
            transfers,
            [(0x1403, SdoStatus::Complete), (0x6040, SdoStatus::Complete)]
        );
    }

    #[test]
    fn reads_hex_subindexes_and_configuration_literals() {
        let db = parse_eds(
            "[2000subA]\nParameterName=Sensor\nDefaultValue=$NODEID+0x180\nParameterValue=391\n",
        )
        .unwrap();
        assert_eq!(db.objects[0].subindex, Some(10));
        assert_eq!(
            db.objects[0].default_value.as_deref(),
            Some("$NODEID+0x180")
        );
        assert_eq!(db.objects[0].parameter_value.as_deref(), Some("391"));
    }
}
