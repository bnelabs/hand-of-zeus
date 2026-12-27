#![forbid(unsafe_code)]

mod ccp;
mod ethernet;
mod xcp;

pub(super) use ethernet::EthernetXcp;

use super::{BusCapture, CanFrame};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;
use zeus_core::arch::Endian;

const MAX_SESSIONS: usize = 128;
const CONNECT_WINDOW_S: f64 = 2.0;
const CAN_MAX_ID: u32 = 0x1fff_ffff;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CalibrationCanIds {
    pub master: u32,
    pub slave: u32,
    pub channel: Option<u8>,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct CalibrationCaptureOptions {
    pub xcp_can: Option<CalibrationCanIds>,
    pub ccp_can: Option<CalibrationCanIds>,
    /// CCP does not negotiate the byte order of its 32-bit parameters.
    pub ccp_byte_order: Option<Endian>,
}

impl CalibrationCaptureOptions {
    pub(super) fn validate(self) -> Result<(), String> {
        for pair in [self.xcp_can, self.ccp_can].into_iter().flatten() {
            if pair.master == pair.slave || pair.master > CAN_MAX_ID || pair.slave > CAN_MAX_ID {
                return Err(
                    "Supply distinct master and slave CAN IDs in the 29-bit ID range.".into(),
                );
            }
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationTransport {
    XcpCan,
    XcpUdp,
    XcpTcp,
    CcpCan,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CalibrationLink {
    pub transport: CalibrationTransport,
    pub channel: Option<u8>,
    pub master_can_id: Option<u32>,
    pub slave_can_id: Option<u32>,
    pub master_endpoint: Option<String>,
    pub slave_endpoint: Option<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationStatus {
    Unanswered,
    Acknowledged,
    Error,
    Malformed,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationEvent {
    pub timestamp_s: f64,
    pub response_timestamp_s: Option<f64>,
    pub link: CalibrationLink,
    pub command: u8,
    pub command_name: String,
    pub counter: Option<u16>,
    pub response_counter: Option<u16>,
    pub status: CalibrationStatus,
    pub error_code: Option<u8>,
    pub error_name: Option<String>,
    pub byte_order: Endian,
    pub address_granularity: u8,
    pub max_cto: Option<u8>,
    pub max_dto: Option<u16>,
    pub address: Option<u32>,
    pub address_extension: Option<u8>,
    pub size: Option<usize>,
    pub raw_bytes: Vec<u8>,
    pub daq_list: Option<u16>,
    pub odt: Option<u8>,
    pub odt_entry: Option<u8>,
    pub bit_offset: Option<u8>,
    pub mta_index: Option<u8>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub download_fragments: Vec<XcpDownloadFragment>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct XcpDownloadFragment {
    pub timestamp_s: f64,
    pub counter: Option<u16>,
    pub byte_offset: usize,
    pub byte_count: usize,
}

pub type XcpEvent = CalibrationEvent;
pub type CcpEvent = CalibrationEvent;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CalibrationDaqSample {
    pub timestamp_s: f64,
    pub link: CalibrationLink,
    pub counter: Option<u16>,
    pub pid: u8,
    pub daq_list: u16,
    pub odt: u8,
    pub odt_entry: u8,
    pub address: u32,
    pub address_extension: u8,
    pub address_granularity: u8,
    pub byte_order: Endian,
    pub bit_offset: Option<u8>,
    pub device_timestamp: Option<u32>,
    pub size: usize,
    pub raw_bytes: Vec<u8>,
}

pub type XcpDaqSample = CalibrationDaqSample;
pub type CcpDaqSample = CalibrationDaqSample;

#[derive(Clone, Copy)]
struct Packet<'a> {
    timestamp_s: f64,
    counter: Option<u16>,
    data: &'a [u8],
}

impl<'a> Packet<'a> {
    fn can(frame: &'a CanFrame) -> Self {
        Self {
            timestamp_s: frame.timestamp_s,
            counter: None,
            data: &frame.data,
        }
    }
}

#[derive(Clone, Copy, Debug)]
struct MemoryAddress {
    address: u32,
    extension: u8,
}

impl MemoryAddress {
    fn read(data: &[u8], extension_index: usize, endian: Endian) -> Option<Self> {
        Some(Self {
            address: read_dword(data, extension_index + 1, endian)?,
            extension: *data.get(extension_index)?,
        })
    }

    fn advance(self, elements: u32) -> Option<Self> {
        Some(Self {
            address: self.address.checked_add(elements)?,
            ..self
        })
    }
}

fn read_word(data: &[u8], offset: usize, endian: Endian) -> Option<u16> {
    let word = data.get(offset..offset + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(word),
        Endian::Big => u16::from_be_bytes(word),
    })
}

fn read_dword(data: &[u8], offset: usize, endian: Endian) -> Option<u32> {
    let word = data.get(offset..offset + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(word),
        Endian::Big => u32::from_be_bytes(word),
    })
}

impl CalibrationEvent {
    fn request(
        link: &CalibrationLink,
        packet: Packet<'_>,
        command: u8,
        name: &str,
        byte_order: Endian,
        ag: u8,
    ) -> Self {
        Self {
            timestamp_s: packet.timestamp_s,
            response_timestamp_s: None,
            link: link.clone(),
            command,
            command_name: name.into(),
            counter: packet.counter,
            response_counter: None,
            status: CalibrationStatus::Unanswered,
            error_code: None,
            error_name: None,
            byte_order,
            address_granularity: ag,
            max_cto: None,
            max_dto: None,
            address: None,
            address_extension: None,
            size: None,
            raw_bytes: Vec::new(),
            daq_list: None,
            odt: None,
            odt_entry: None,
            bit_offset: None,
            mta_index: None,
            download_fragments: Vec::new(),
        }
    }

    fn set_address(&mut self, address: Option<MemoryAddress>) {
        self.address = address.map(|m| m.address);
        self.address_extension = address.map(|m| m.extension);
    }

    fn memory_address(&self) -> Option<MemoryAddress> {
        Some(MemoryAddress {
            address: self.address?,
            extension: self.address_extension?,
        })
    }

    fn set_daq_pointer(&mut self, pointer: Option<DaqPointer>) {
        self.daq_list = pointer.map(|p| p.list);
        self.odt = pointer.map(|p| p.odt);
        self.odt_entry = pointer.map(|p| p.entry);
    }

    fn response(&mut self, packet: Packet<'_>, error: Option<(u8, &str)>) {
        self.response_timestamp_s = Some(packet.timestamp_s);
        if packet.counter.is_some() {
            self.response_counter = packet.counter;
        }
        if let Some((code, name)) = error {
            self.status = CalibrationStatus::Error;
            self.error_code = Some(code);
            self.error_name = Some(name.into());
        }
    }
}

#[derive(Clone, Copy)]
struct DaqPointer {
    list: u16,
    odt: u8,
    entry: u8,
}

#[derive(Clone, Copy)]
struct DaqEntry {
    address: MemoryAddress,
    size: usize,
    bit_offset: Option<u8>,
}

#[derive(Default)]
struct Odt {
    capacity: Option<u8>,
    entries: BTreeMap<u8, DaqEntry>,
}

#[derive(Default)]
struct DaqList {
    odts: BTreeMap<u8, Odt>,
    capacity: Option<u8>,
    first_pid: Option<u8>,
    running: bool,
    selected: bool,
    mode: u8,
    last_odt: Option<u8>,
    dto_id: Option<u32>,
}

#[derive(Default)]
struct Daq {
    lists: BTreeMap<u16, DaqList>,
    capacity: Option<u16>,
    pointer: Option<DaqPointer>,
}

impl Daq {
    fn list(&mut self, list: u16) -> Option<&mut DaqList> {
        // The wire index is 16-bit, but a bounded number of simultaneously
        // configured lists is enough to reconstruct normal captures.
        if self.capacity.is_some_and(|max| list >= max)
            || (self.lists.len() >= 4096 && !self.lists.contains_key(&list))
        {
            return None;
        }
        Some(self.lists.entry(list).or_default())
    }

    fn odt(&mut self, list: u16, odt: u8) -> Option<&mut Odt> {
        let list = self.list(list)?;
        if list.capacity.is_some_and(|capacity| odt >= capacity) {
            return None;
        }
        Some(list.odts.entry(odt).or_default())
    }

    fn write(&mut self, entry: DaqEntry) -> Option<()> {
        let pointer = self.pointer?;
        let odt = self.odt(pointer.list, pointer.odt)?;
        if odt.capacity.is_some_and(|n| pointer.entry >= n) {
            return None;
        }
        if entry.size == 0 {
            odt.entries.remove(&pointer.entry);
        } else {
            odt.entries.insert(pointer.entry, entry);
        }
        self.pointer = pointer
            .entry
            .checked_add(1)
            .filter(|&index| odt.capacity.is_none_or(|n| index < n))
            .map(|entry| DaqPointer { entry, ..pointer });
        Some(())
    }

    fn absolute(&self, pid: u8, can_id: Option<u32>) -> Option<(u16, u8, &DaqList)> {
        let mut entries = self.lists.iter().filter_map(|(&number, list)| {
            let odt = pid.checked_sub(list.first_pid?)?;
            (list.running
                && list.dto_id.is_none_or(|id| Some(id) == can_id)
                && list.last_odt.is_none_or(|n| odt <= n)
                && list.odts.contains_key(&odt))
            .then_some((number, odt, list))
        });
        let first = entries.next()?;
        entries.next().is_none().then_some(first)
    }
}

struct SamplePacket<'a> {
    packet: Packet<'a>,
    link: &'a CalibrationLink,
    pid: u8,
    list: u16,
    odt: u8,
    ag: u8,
    endian: Endian,
    device_timestamp: Option<u32>,
}

fn emit_samples(
    odt: &Odt,
    body: &[u8],
    source: SamplePacket<'_>,
    out: &mut Vec<CalibrationDaqSample>,
) {
    // A hole makes the offsets of any following entries unknowable.
    if odt
        .entries
        .keys()
        .copied()
        .zip(0u8..)
        .any(|(entry, index)| entry != index)
    {
        return;
    }
    let size: usize = odt.entries.values().map(|entry| entry.size).sum();
    if size > body.len() {
        return;
    }
    let mut pos = 0;
    for (&index, entry) in &odt.entries {
        let end = pos + entry.size;
        out.push(CalibrationDaqSample {
            timestamp_s: source.packet.timestamp_s,
            link: source.link.clone(),
            counter: source.packet.counter,
            pid: source.pid,
            daq_list: source.list,
            odt: source.odt,
            odt_entry: index,
            address: entry.address.address,
            address_extension: entry.address.extension,
            address_granularity: source.ag,
            byte_order: source.endian,
            bit_offset: entry.bit_offset,
            device_timestamp: source.device_timestamp,
            size: entry.size,
            raw_bytes: body[pos..end].to_vec(),
        });
        pos = end;
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
struct CanEndpoint {
    channel: u8,
    id: u32,
    extended: bool,
}

impl From<&CanFrame> for CanEndpoint {
    fn from(frame: &CanFrame) -> Self {
        Self {
            channel: frame.channel,
            id: frame.id,
            extended: frame.extended,
        }
    }
}

#[derive(Clone, Copy)]
struct CanMatch {
    master: CanEndpoint,
    slave: CanEndpoint,
}

impl CanMatch {
    fn role(self, endpoint: CanEndpoint) -> Option<bool> {
        if endpoint == self.master {
            Some(true)
        } else if endpoint == self.slave {
            Some(false)
        } else {
            None
        }
    }

    fn link(self, transport: CalibrationTransport) -> CalibrationLink {
        CalibrationLink {
            transport,
            channel: Some(self.master.channel),
            master_can_id: Some(self.master.id),
            slave_can_id: Some(self.slave.id),
            master_endpoint: None,
            slave_endpoint: None,
        }
    }
}

fn explicit_pair(setting: CalibrationCanIds, endpoint: CanEndpoint) -> Option<CanMatch> {
    if setting
        .channel
        .is_some_and(|channel| channel != endpoint.channel)
        || (setting.master != endpoint.id && setting.slave != endpoint.id)
    {
        return None;
    }
    let other = |id| CanEndpoint {
        channel: endpoint.channel,
        id,
        extended: id > 0x7ff,
    };
    let pair = if endpoint.id == setting.master {
        CanMatch {
            master: endpoint,
            slave: other(setting.slave),
        }
    } else {
        CanMatch {
            master: other(setting.master),
            slave: endpoint,
        }
    };
    Some(pair)
}

fn handshake<'a>(
    candidates: &mut BTreeMap<CanEndpoint, Packet<'a>>,
    slave: CanEndpoint,
    response: Packet<'_>,
    compatible: impl Fn(Packet<'a>) -> bool,
) -> Option<(CanMatch, Packet<'a>)> {
    candidates.retain(|_, packet| response.timestamp_s - packet.timestamp_s <= CONNECT_WINDOW_S);
    let mut matching = candidates.iter().filter(|&(endpoint, req)| {
        endpoint.channel == slave.channel
            && *endpoint != slave
            && req.timestamp_s <= response.timestamp_s
            && compatible(*req)
    });
    let (&master, &request) = matching.next()?;
    if matching.next().is_some() {
        return None;
    }
    candidates.remove(&master);
    Some((CanMatch { master, slave }, request))
}

fn can_xcp(
    frames: &[CanFrame],
    setting: Option<CalibrationCanIds>,
) -> (Vec<XcpEvent>, Vec<XcpDaqSample>) {
    let mut sessions: Vec<(CanMatch, xcp::Xcp)> = Vec::new();
    let mut candidates = BTreeMap::new();
    let mut events = Vec::new();
    let mut samples = Vec::new();
    for frame in frames {
        let endpoint = CanEndpoint::from(frame);
        let packet = Packet::can(frame);
        let mut index = sessions
            .iter()
            .position(|(pair, _)| pair.role(endpoint).is_some());
        if index.is_none() && sessions.len() < MAX_SESSIONS {
            if let Some(pair) = setting.and_then(|setting| explicit_pair(setting, endpoint)) {
                index = Some(sessions.len());
                sessions.push((
                    pair,
                    xcp::Xcp::new(pair.link(CalibrationTransport::XcpCan), true),
                ));
            } else if setting.is_none() {
                if xcp::ConnectInfo::read(packet.data).is_some()
                    && let Some((pair, request)) =
                        handshake(&mut candidates, endpoint, packet, |_| true)
                {
                    let mut state = xcp::Xcp::new(pair.link(CalibrationTransport::XcpCan), false);
                    state.master(request, &mut events);
                    index = Some(sessions.len());
                    sessions.push((pair, state));
                } else if xcp::connect_request(packet.data) && candidates.len() < MAX_SESSIONS {
                    candidates.insert(endpoint, packet);
                }
            }
        }
        if let Some(i) = index {
            let (pair, state) = &mut sessions[i];
            if pair.master == endpoint {
                state.master(packet, &mut events);
            } else {
                state.slave(packet, &mut events, &mut samples);
            }
        }
    }
    (events, samples)
}

fn can_ccp(
    frames: &[CanFrame],
    setting: Option<CalibrationCanIds>,
    endian: Endian,
) -> (Vec<CcpEvent>, Vec<CcpDaqSample>) {
    let mut sessions: Vec<(CanMatch, ccp::Ccp)> = Vec::new();
    let mut candidates = BTreeMap::new();
    let mut events = Vec::new();
    let mut samples = Vec::new();
    for frame in frames {
        let endpoint = CanEndpoint::from(frame);
        let packet = Packet::can(frame);
        let mut index = sessions
            .iter()
            .position(|(pair, _)| pair.role(endpoint).is_some());
        if index.is_none() && sessions.len() < MAX_SESSIONS {
            if let Some(pair) = setting.and_then(|setting| explicit_pair(setting, endpoint)) {
                index = Some(sessions.len());
                sessions.push((
                    pair,
                    ccp::Ccp::new(pair.link(CalibrationTransport::CcpCan), endian, true),
                ));
            } else if setting.is_none() {
                if let [0xff, 0, counter, ..] = packet.data
                    && let Some((pair, request)) =
                        handshake(&mut candidates, endpoint, packet, |req| {
                            req.data.get(1) == Some(counter)
                        })
                {
                    let mut state =
                        ccp::Ccp::new(pair.link(CalibrationTransport::CcpCan), endian, false);
                    state.master(request, &mut events);
                    index = Some(sessions.len());
                    sessions.push((pair, state));
                } else if ccp::connect_request(packet.data) && candidates.len() < MAX_SESSIONS {
                    candidates.insert(endpoint, packet);
                }
            }
        }
        if let Some(i) = index {
            let (pair, state) = &mut sessions[i];
            if pair.master == endpoint {
                state.master(packet, &mut events);
            } else if packet.data.first() == Some(&0xff) {
                state.slave(packet, &mut events);
            }
        }
        if let Some(&pid) = packet.data.first()
            && pid < 0xfe
        {
            let mut sources = sessions.iter().filter(|(pair, state)| {
                pair.master.channel == frame.channel && state.has_dto(pid, frame.id)
            });
            if let Some((_, state)) = sources.next()
                && sources.next().is_none()
            {
                state.dto(packet, frame.id, &mut samples);
            }
        }
    }
    (events, samples)
}

pub(super) fn decode_can(capture: &mut BusCapture, options: CalibrationCaptureOptions) {
    (capture.xcp_events, capture.xcp_daq_samples) = can_xcp(&capture.frames, options.xcp_can);
    (capture.ccp_events, capture.ccp_daq_samples) = can_ccp(
        &capture.frames,
        options.ccp_can,
        options.ccp_byte_order.unwrap_or(Endian::Big),
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    fn packets(data: &[&[u8]], pair: [u32; 2]) -> Vec<CanFrame> {
        data.iter()
            .enumerate()
            .map(|(i, bytes)| CanFrame {
                timestamp_s: i as f64 * 0.001,
                channel: 1,
                id: pair[i % 2],
                extended: false,
                fd: false,
                is_tx: i % 2 == 0,
                data: bytes.to_vec(),
                message_name: None,
                decoded_signals: Vec::new(),
            })
            .collect()
    }

    #[test]
    fn xcp_block_upload_granularity_and_rejected_download_keep_mta_in_element_units() {
        let frames = packets(
            &[
                &[0xff, 0],
                &[0xff, 5, 0x44, 8, 8, 0, 1, 1],
                &[0xf6, 0, 0, 0, 0x20, 0, 0, 0],
                &[0xff],
                &[0xf0, 1, 0, 0, 1, 2, 3, 4],
                &[0xfe, 0x22],
                &[0xf5, 2],
                &[0xff, 0, 0, 0, 5, 6, 7, 8],
                &[],
                &[0xff, 0, 0, 0, 9, 10, 11, 12],
                &[0xf5, 1],
                &[0xff, 0, 0, 0, 13, 14, 15, 16],
            ],
            [0x510, 0x511],
        );
        let (events, _) = can_xcp(&frames, None);
        assert_eq!(events.len(), 5);
        assert_eq!(events[0].address_granularity, 4);
        assert_eq!(events[2].status, CalibrationStatus::Error);
        assert_eq!(events[3].status, CalibrationStatus::Acknowledged);
        assert_eq!(events[3].address, Some(0x20));
        assert_eq!(events[3].raw_bytes, [5, 6, 7, 8, 9, 10, 11, 12]);
        assert_eq!(events[4].address, Some(0x22));
    }

    #[test]
    fn xcp_static_relative_odt_with_device_timestamp() {
        let frames = packets(
            &[
                &[0xff, 0],
                &[0xff, 5, 0, 8, 8, 0, 1, 1],
                &[0xda],
                &[0xff, 0, 1, 0, 1, 0, 0, 0x40],
                &[0xd9],
                &[0xff, 1, 4, 1, 4, 2, 1, 0],
                &[0xe2, 0, 0, 0, 0, 0],
                &[0xff],
                &[0xe1, 0xff, 2, 0, 0x42, 0, 0, 0],
                &[0xff],
                &[0xe0, 0x10, 0, 0, 0, 0, 1, 0],
                &[0xff],
                &[0xde, 1, 0, 0],
                &[0xff, 0],
                &[],
                &[0, 0, 0xcd, 0xab, 0x34, 0x12],
            ],
            [0x510, 0x511],
        );
        let (events, samples) = can_xcp(&frames, None);
        assert!(
            events
                .iter()
                .all(|event| event.status == CalibrationStatus::Acknowledged)
        );
        assert_eq!(samples.len(), 1);
        assert_eq!(samples[0].device_timestamp, Some(0xabcd));
        assert_eq!(samples[0].address, 0x42);
        assert_eq!(samples[0].raw_bytes, [0x34, 0x12]);
    }
}
