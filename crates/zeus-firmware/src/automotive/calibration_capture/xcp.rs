#![forbid(unsafe_code)]

use super::*;

const CONNECT: u8 = 0xff;
const DISCONNECT: u8 = 0xfe;
const GET_ID: u8 = 0xfa;
const SET_MTA: u8 = 0xf6;
const UPLOAD: u8 = 0xf5;
const SHORT_UPLOAD: u8 = 0xf4;
const DOWNLOAD: u8 = 0xf0;
const DOWNLOAD_NEXT: u8 = 0xef;
const SHORT_DOWNLOAD: u8 = 0xed;
const CLEAR_DAQ_LIST: u8 = 0xe3;
const SET_DAQ_PTR: u8 = 0xe2;
const WRITE_DAQ: u8 = 0xe1;
const SET_DAQ_LIST_MODE: u8 = 0xe0;
const START_STOP_DAQ_LIST: u8 = 0xde;
const START_STOP_SYNCH: u8 = 0xdd;
const READ_DAQ: u8 = 0xdb;
const GET_DAQ_PROCESSOR_INFO: u8 = 0xda;
const GET_DAQ_RESOLUTION_INFO: u8 = 0xd9;
const FREE_DAQ: u8 = 0xd6;
const ALLOC_DAQ: u8 = 0xd5;
const ALLOC_ODT: u8 = 0xd4;
const ALLOC_ODT_ENTRY: u8 = 0xd3;

pub(super) fn connect_request(data: &[u8]) -> bool {
    matches!(data, [CONNECT, 0 | 1, padding @ ..] if padding.iter().all(|b| matches!(b, 0 | 0xff | 0xcc)))
}

#[derive(Clone, Copy)]
pub(super) struct ConnectInfo {
    endian: Endian,
    ag: u8,
    max_cto: u8,
    max_dto: u16,
    block_upload: bool,
}

impl ConnectInfo {
    pub(super) fn read(data: &[u8]) -> Option<Self> {
        let &[0xff, resource, mode, max_cto, _, _, protocol, transport, ..] = data else {
            return None;
        };
        let ag = match (mode >> 1) & 3 {
            0 => 1,
            1 => 2,
            2 => 4,
            _ => return None,
        };
        let endian = if mode & 1 == 0 {
            Endian::Little
        } else {
            Endian::Big
        };
        let max_dto = read_word(data, 4, endian)?;
        (mode & 0x38 == 0
            && resource & !0x3d == 0
            && protocol == 1
            && transport == 1
            && max_cto >= 8
            && max_dto >= 2)
            .then_some(Self {
                endian,
                ag,
                max_cto,
                max_dto,
                block_upload: mode & 0x40 != 0,
            })
    }
}

struct Pending {
    event: usize,
    request: Vec<u8>,
}

pub(super) struct Xcp {
    link: CalibrationLink,
    connected: bool,
    info: ConnectInfo,
    pending: Option<Pending>,
    mta: Option<MemoryAddress>,
    daq: Daq,
    daq_key: u8,
    min_daq: u16,
    timestamp_mode: Option<u8>,
}

impl Xcp {
    pub(super) fn new(link: CalibrationLink, explicit: bool) -> Self {
        Self {
            link,
            connected: explicit,
            info: ConnectInfo {
                endian: Endian::Little,
                ag: 1,
                max_cto: 8,
                max_dto: 64,
                block_upload: false,
            },
            pending: None,
            mta: None,
            daq: Daq::default(),
            daq_key: 0,
            min_daq: 0,
            timestamp_mode: None,
        }
    }

    pub(super) fn master(&mut self, packet: Packet<'_>, events: &mut Vec<XcpEvent>) {
        let Some(&opcode) = packet.data.first() else {
            return;
        };
        if opcode < 0xc0 || (!self.connected && opcode != CONNECT) {
            return;
        }
        if opcode == DOWNLOAD_NEXT && self.continue_download(packet, events) {
            return;
        }
        if let Some(old) = self.pending.take() {
            if matches!(
                events[old.event].command,
                SET_MTA | UPLOAD | SHORT_UPLOAD | DOWNLOAD | SHORT_DOWNLOAD
            ) {
                // A missing response leaves the slave's pointer uncertain.
                self.mta = None;
            }
            if matches!(
                events[old.event].command,
                SET_DAQ_PTR | WRITE_DAQ | READ_DAQ
            ) {
                self.daq.pointer = None;
            }
        }
        let mut event = CalibrationEvent::request(
            &self.link,
            packet,
            opcode,
            command_name(opcode),
            self.info.endian,
            self.info.ag,
        );
        event.max_cto = Some(self.info.max_cto);
        event.max_dto = Some(self.info.max_dto);
        let data = packet.data;
        if (opcode != CONNECT
            && data.len() > usize::from(self.info.max_cto)
            && self.link.transport != CalibrationTransport::XcpCan)
            || self.describe(data, &mut event).is_none()
        {
            event.status = CalibrationStatus::Malformed;
        }
        if opcode == DOWNLOAD
            && event.status == CalibrationStatus::Unanswered
            && event.size.is_some_and(|size| event.raw_bytes.len() < size)
        {
            event.download_fragments.push(XcpDownloadFragment {
                timestamp_s: packet.timestamp_s,
                counter: packet.counter,
                byte_offset: 0,
                byte_count: event.raw_bytes.len(),
            });
        }
        self.pending = Some(Pending {
            event: events.len(),
            request: data.to_vec(),
        });
        events.push(event);
    }

    fn download_part<'a>(&self, data: &'a [u8], remaining: usize) -> Option<&'a [u8]> {
        let ag = usize::from(self.info.ag);
        let pos = ag.max(2);
        let capacity = (usize::from(self.info.max_cto).checked_sub(pos)? / ag) * ag;
        let size = remaining.min(capacity);
        (size != 0).then_some(())?;
        data.get(pos..pos + size)
    }

    fn continue_download(&mut self, packet: Packet<'_>, events: &mut [XcpEvent]) -> bool {
        let Some(event) = self
            .pending
            .as_ref()
            .map(|pending| &mut events[pending.event])
        else {
            return false;
        };
        let Some(previous) = event.download_fragments.last() else {
            return false;
        };
        if event.status == CalibrationStatus::Malformed {
            return true;
        }
        let remaining = event
            .size
            .unwrap_or_default()
            .saturating_sub(event.raw_bytes.len());
        let expected_elements = remaining / usize::from(self.info.ag);
        let counters_match = previous
            .counter
            .zip(packet.counter)
            .is_none_or(|(last, next)| last.wrapping_add(1) == next);
        if packet.timestamp_s >= previous.timestamp_s
            && counters_match
            && packet
                .data
                .get(1)
                .is_some_and(|&n| usize::from(n) == expected_elements)
            && (packet.data.len() <= usize::from(self.info.max_cto)
                || self.link.transport == CalibrationTransport::XcpCan)
            && let Some(bytes) = self.download_part(packet.data, remaining)
        {
            event.download_fragments.push(XcpDownloadFragment {
                timestamp_s: packet.timestamp_s,
                counter: packet.counter,
                byte_offset: event.raw_bytes.len(),
                byte_count: bytes.len(),
            });
            event.raw_bytes.extend_from_slice(bytes);
        } else {
            event.status = CalibrationStatus::Malformed;
            self.mta = None;
        }
        true
    }

    fn describe(&self, data: &[u8], event: &mut CalibrationEvent) -> Option<()> {
        let endian = self.info.endian;
        let ag = usize::from(self.info.ag);
        match event.command {
            CONNECT => {
                (*data.get(1)? <= 1).then_some(())?;
            }
            SET_MTA => event.set_address(Some(MemoryAddress::read(data, 3, endian)?)),
            DOWNLOAD | SHORT_DOWNLOAD | UPLOAD | SHORT_UPLOAD => {
                let count = usize::from(*data.get(1)?);
                if count == 0 {
                    return None;
                }
                let short = matches!(event.command, SHORT_UPLOAD | SHORT_DOWNLOAD);
                let address = if short {
                    Some(MemoryAddress::read(data, 3, endian)?)
                } else {
                    self.mta
                };
                let size = count * ag;
                event.set_address(address);
                event.size = Some(size);
                if event.command == DOWNLOAD {
                    event.raw_bytes = self.download_part(data, size)?.to_vec();
                } else if event.command == SHORT_DOWNLOAD {
                    if 8 + size > usize::from(self.info.max_cto) {
                        return None;
                    }
                    event.raw_bytes = data.get(8..8 + size)?.to_vec();
                } else if size > usize::from(self.info.max_cto).saturating_sub(ag)
                    && (short || !self.info.block_upload)
                {
                    return None;
                }
            }
            DOWNLOAD_NEXT => return None,
            SET_DAQ_PTR => event.set_daq_pointer(Some(DaqPointer {
                list: read_word(data, 2, endian)?,
                odt: *data.get(4)?,
                entry: *data.get(5)?,
            })),
            WRITE_DAQ => {
                let bit_offset = *data.get(1)?;
                if bit_offset != 0xff && bit_offset > 31 {
                    return None;
                }
                event.bit_offset = (bit_offset != 0xff).then_some(bit_offset);
                event.size = Some(usize::from(*data.get(2)?) * ag);
                event.set_address(Some(MemoryAddress::read(data, 3, endian)?));
                event.set_daq_pointer(self.daq.pointer);
            }
            READ_DAQ => event.set_daq_pointer(self.daq.pointer),
            CLEAR_DAQ_LIST | SET_DAQ_LIST_MODE | START_STOP_DAQ_LIST | ALLOC_ODT
            | ALLOC_ODT_ENTRY => {
                event.daq_list = Some(read_word(data, 2, endian)?);
                match event.command {
                    ALLOC_ODT => {
                        data.get(4)?;
                    }
                    ALLOC_ODT_ENTRY => {
                        event.odt = Some(*data.get(4)?);
                        data.get(5)?;
                    }
                    SET_DAQ_LIST_MODE => {
                        data.get(7)?;
                    }
                    _ => {}
                }
            }
            START_STOP_SYNCH => {
                (*data.get(1)? <= 2).then_some(())?;
            }
            ALLOC_DAQ => {
                read_word(data, 2, endian)?;
            }
            _ => {}
        }
        Some(())
    }

    pub(super) fn slave(
        &mut self,
        packet: Packet<'_>,
        events: &mut [XcpEvent],
        samples: &mut Vec<XcpDaqSample>,
    ) {
        match packet.data {
            [0xff | 0xfe, ..] => self.response(packet, events),
            [pid, ..] if self.connected && *pid < 0xfc => self.dto(packet, samples),
            _ => {}
        }
    }

    fn response(&mut self, packet: Packet<'_>, events: &mut [XcpEvent]) {
        let Some(pending) = self.pending.take() else {
            return;
        };
        let event = &mut events[pending.event];
        let last_request = event
            .download_fragments
            .last()
            .map_or(event.timestamp_s, |fragment| fragment.timestamp_s);
        if packet.timestamp_s < last_request {
            self.pending = Some(pending);
            return;
        }
        if !event.download_fragments.is_empty() {
            // The slave can have received some fragments even when the
            // transfer failed. Only a complete positive reply fixes the MTA.
            self.mta = None;
        }
        let error = match packet.data {
            [0xfe, code, ..] => Some((*code, error_name(*code))),
            [0xfe] => {
                event.status = CalibrationStatus::Malformed;
                event.response(packet, None);
                return;
            }
            _ => None,
        };
        event.response(packet, error);
        if error.is_some() || event.status == CalibrationStatus::Malformed {
            return;
        }
        match self.positive(&pending.request, packet.data, event) {
            Some(true) => event.status = CalibrationStatus::Acknowledged,
            Some(false) => self.pending = Some(pending),
            None => event.status = CalibrationStatus::Malformed,
        }
    }

    fn positive(
        &mut self,
        request: &[u8],
        response: &[u8],
        event: &mut CalibrationEvent,
    ) -> Option<bool> {
        let ag = usize::from(self.info.ag);
        match event.command {
            CONNECT => {
                let info = ConnectInfo::read(response)?;
                self.mta = None;
                self.daq = Daq::default();
                self.timestamp_mode = None;
                self.daq_key = 0;
                self.min_daq = 0;
                self.connected = true;
                self.info = info;
                event.byte_order = info.endian;
                event.address_granularity = info.ag;
                event.max_cto = Some(info.max_cto);
                event.max_dto = Some(info.max_dto);
            }
            DISCONNECT => {
                self.connected = false;
                self.mta = None;
                self.daq = Daq::default();
                self.timestamp_mode = None;
                self.daq_key = 0;
                self.min_daq = 0;
            }
            GET_ID => {
                // Identifiers transferred by UPLOAD have a target-managed
                // transfer address that is absent from the protocol reply.
                if response.get(1)? & 1 == 0 {
                    self.mta = None;
                }
            }
            SET_MTA => self.mta = event.memory_address(),
            UPLOAD | SHORT_UPLOAD => {
                let requested = event.size?;
                let per_cto = (usize::from(self.info.max_cto).checked_sub(ag)? / ag) * ag;
                let remaining = requested.checked_sub(event.raw_bytes.len())?;
                let size = remaining.min(per_cto);
                let Some(bytes) = response.get(ag..ag + size) else {
                    self.mta = None;
                    return None;
                };
                event.raw_bytes.extend_from_slice(bytes);
                if size < remaining {
                    return Some(false);
                }
                self.mta = event
                    .memory_address()
                    .and_then(|a| a.advance((requested / ag) as u32));
            }
            DOWNLOAD | SHORT_DOWNLOAD => {
                let size = event.size?;
                if event.raw_bytes.len() != size {
                    return None;
                }
                self.mta = event
                    .memory_address()
                    .and_then(|a| a.advance((size / ag) as u32));
            }
            SET_DAQ_PTR => {
                let pointer = DaqPointer {
                    list: event.daq_list?,
                    odt: event.odt?,
                    entry: event.odt_entry?,
                };
                let odt = self.daq.odt(pointer.list, pointer.odt)?;
                if odt.capacity.is_some_and(|n| pointer.entry >= n) {
                    return None;
                }
                self.daq.pointer = Some(pointer);
            }
            WRITE_DAQ | READ_DAQ => {
                if event.command == READ_DAQ {
                    let bit = *response.get(1)?;
                    if bit != 0xff && bit > 31 {
                        return None;
                    }
                    event.bit_offset = (bit != 0xff).then_some(bit);
                    event.size = Some(usize::from(*response.get(2)?) * ag);
                    event.set_address(Some(MemoryAddress::read(response, 3, self.info.endian)?));
                }
                self.daq.write(DaqEntry {
                    address: event.memory_address()?,
                    size: event.size?,
                    bit_offset: event.bit_offset,
                })?;
            }
            SET_DAQ_LIST_MODE => self.daq.list(event.daq_list?)?.mode = request[1],
            START_STOP_DAQ_LIST => {
                let list = self.daq.list(event.daq_list?)?;
                let pid = *response.get(1)?;
                list.first_pid = (pid < 0xfc).then_some(pid);
                match request[1] {
                    0 => {
                        list.running = false;
                        list.selected = false;
                    }
                    1 => {
                        list.running = true;
                        list.selected = false;
                    }
                    2 => list.selected = true,
                    _ => return None,
                }
            }
            START_STOP_SYNCH => {
                let mode = request[1];
                for list in self.daq.lists.values_mut() {
                    if mode == 0 || list.selected {
                        list.running = mode == 1;
                        list.selected = false;
                    }
                }
            }
            GET_DAQ_PROCESSOR_INFO => {
                self.daq_key = *response.get(7)?;
                self.min_daq = u16::from(response[6]);
            }
            GET_DAQ_RESOLUTION_INFO => self.timestamp_mode = Some(*response.get(5)?),
            CLEAR_DAQ_LIST => {
                self.daq.list(event.daq_list?)?.odts.clear();
                self.daq.pointer = None;
            }
            FREE_DAQ => self.daq = Daq::default(),
            ALLOC_DAQ => {
                let n = read_word(request, 2, self.info.endian)?.checked_add(self.min_daq)?;
                self.daq.lists.retain(|&list, _| list < self.min_daq);
                self.daq.capacity = Some(n);
                self.daq.pointer = None;
            }
            ALLOC_ODT => {
                let list = self.daq.list(event.daq_list?)?;
                list.odts.clear();
                list.capacity = Some(request[4]);
            }
            ALLOC_ODT_ENTRY => {
                let odt = self.daq.odt(event.daq_list?, event.odt?)?;
                odt.entries.clear();
                odt.capacity = Some(request[5]);
            }
            // Commands which may repurpose or move the pointer without an
            // address in this decoder invalidate it for future observations.
            0xf3 | 0xee | 0xd7 | 0xc8..=0xd2 => self.mta = None,
            _ => {}
        }
        Some(true)
    }

    fn dto(&self, packet: Packet<'_>, out: &mut Vec<XcpDaqSample>) {
        let pid = packet.data[0];
        if packet.data.len() > usize::from(self.info.max_dto)
            && self.link.transport != CalibrationTransport::XcpCan
        {
            return;
        }
        let mode = self.daq_key >> 6;
        let (index, odt_number, list, header) = if mode == 0 {
            let Some((index, odt, list)) = self.daq.absolute(pid, None) else {
                return;
            };
            (index, odt, list, 1)
        } else {
            let (index, header) = match mode {
                1 => (packet.data.get(1).copied().map(u16::from), 2),
                2 => (read_word(packet.data, 1, self.info.endian), 3),
                _ => (read_word(packet.data, 2, self.info.endian), 4),
            };
            let Some(index) = index else { return };
            let Some(list) = self.daq.lists.get(&index).filter(|list| list.running) else {
                return;
            };
            (index, pid, list, header)
        };
        // STIM and PID-off modes need a different transport identification.
        if list.mode & 0x22 != 0 {
            return;
        }
        let Some(odt) = list.odts.get(&odt_number) else {
            return;
        };
        let Some(mut body) = packet.data.get(header..) else {
            return;
        };
        let mut device_timestamp = None;
        if odt_number == 0
            && (list.mode & 0x10 != 0 || self.timestamp_mode.is_some_and(|mode| mode & 8 != 0))
        {
            let stamp = match self.timestamp_mode.map(|mode| mode & 7) {
                Some(1) => body.first().copied().map(u32::from).map(|v| (v, 1)),
                Some(2) => read_word(body, 0, self.info.endian)
                    .map(u32::from)
                    .map(|v| (v, 2)),
                Some(4) => read_dword(body, 0, self.info.endian).map(|v| (v, 4)),
                _ => None,
            };
            let Some((value, size)) = stamp else { return };
            device_timestamp = Some(value);
            body = &body[size..];
        }
        emit_samples(
            odt,
            body,
            SamplePacket {
                packet,
                link: &self.link,
                pid,
                list: index,
                odt: odt_number,
                ag: self.info.ag,
                endian: self.info.endian,
                device_timestamp,
            },
            out,
        );
    }
}

fn command_name(command: u8) -> &'static str {
    match command {
        CONNECT => "CONNECT",
        DISCONNECT => "DISCONNECT",
        GET_ID => "GET_ID",
        SET_MTA => "SET_MTA",
        UPLOAD => "UPLOAD",
        SHORT_UPLOAD => "SHORT_UPLOAD",
        DOWNLOAD => "DOWNLOAD",
        DOWNLOAD_NEXT => "DOWNLOAD_NEXT",
        SHORT_DOWNLOAD => "SHORT_DOWNLOAD",
        CLEAR_DAQ_LIST => "CLEAR_DAQ_LIST",
        SET_DAQ_PTR => "SET_DAQ_PTR",
        WRITE_DAQ => "WRITE_DAQ",
        SET_DAQ_LIST_MODE => "SET_DAQ_LIST_MODE",
        START_STOP_DAQ_LIST => "START_STOP_DAQ_LIST",
        START_STOP_SYNCH => "START_STOP_SYNCH",
        READ_DAQ => "READ_DAQ",
        GET_DAQ_PROCESSOR_INFO => "GET_DAQ_PROCESSOR_INFO",
        GET_DAQ_RESOLUTION_INFO => "GET_DAQ_RESOLUTION_INFO",
        FREE_DAQ => "FREE_DAQ",
        ALLOC_DAQ => "ALLOC_DAQ",
        ALLOC_ODT => "ALLOC_ODT",
        ALLOC_ODT_ENTRY => "ALLOC_ODT_ENTRY",
        _ => "CTO",
    }
}

fn error_name(code: u8) -> &'static str {
    match code {
        0x00 => "ERR_CMD_SYNCH",
        0x10 => "ERR_CMD_BUSY",
        0x11 => "ERR_DAQ_ACTIVE",
        0x12 => "ERR_PGM_ACTIVE",
        0x20 => "ERR_CMD_UNKNOWN",
        0x21 => "ERR_CMD_SYNTAX",
        0x22 => "ERR_OUT_OF_RANGE",
        0x23 => "ERR_WRITE_PROTECTED",
        0x24 => "ERR_ACCESS_DENIED",
        0x25 => "ERR_ACCESS_LOCKED",
        0x26 => "ERR_PAGE_NOT_VALID",
        0x27 => "ERR_MODE_NOT_VALID",
        0x28 => "ERR_SEGMENT_NOT_VALID",
        0x29 => "ERR_SEQUENCE",
        0x2a => "ERR_DAQ_CONFIG",
        0x30 => "ERR_MEMORY_OVERFLOW",
        0x31 => "ERR_GENERIC",
        0x32 => "ERR_VERIFY",
        0x33 => "ERR_RESOURCE_TEMPORARY_NOT_ACCESSIBLE",
        _ => "ERR_UNKNOWN",
    }
}
