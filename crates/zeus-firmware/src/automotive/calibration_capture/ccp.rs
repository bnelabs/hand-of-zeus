#![forbid(unsafe_code)]

use super::*;

const CONNECT: u8 = 0x01;
const SET_MTA: u8 = 0x02;
const DNLOAD: u8 = 0x03;
const UPLOAD: u8 = 0x04;
const START_STOP: u8 = 0x06;
const DISCONNECT: u8 = 0x07;
const START_STOP_ALL: u8 = 0x08;
const SHORT_UP: u8 = 0x0f;
const GET_DAQ_SIZE: u8 = 0x14;
const SET_DAQ_PTR: u8 = 0x15;
const WRITE_DAQ: u8 = 0x16;
const DNLOAD_6: u8 = 0x23;

pub(super) fn connect_request(data: &[u8]) -> bool {
    matches!(data, [CONNECT, _, _, _, padding @ ..] if padding.len() == 4
        && padding.iter().all(|&byte| matches!(byte, 0 | 0xff)))
}

struct Pending {
    event: usize,
    request: Vec<u8>,
}

pub(super) struct Ccp {
    link: CalibrationLink,
    endian: Endian,
    connected: bool,
    pending: Option<Pending>,
    mta: [Option<MemoryAddress>; 2],
    daq: Daq,
}

impl Ccp {
    pub(super) fn new(link: CalibrationLink, endian: Endian, explicit: bool) -> Self {
        Self {
            link,
            endian,
            connected: explicit,
            pending: None,
            mta: [None; 2],
            daq: Daq::default(),
        }
    }

    pub(super) fn master(&mut self, mut packet: Packet<'_>, events: &mut Vec<CcpEvent>) {
        let [command, counter, ..] = packet.data else {
            return;
        };
        if !self.connected && *command != CONNECT {
            return;
        }
        if let Some(old) = self.pending.take() {
            let event = &events[old.event];
            if let Some(index) = event.mta_index {
                self.mta[usize::from(index)] = None;
            }
            if matches!(event.command, SET_DAQ_PTR | WRITE_DAQ) {
                self.daq.pointer = None;
            }
        }
        packet.counter = Some(u16::from(*counter));
        let mut event = CalibrationEvent::request(
            &self.link,
            packet,
            *command,
            command_name(*command),
            self.endian,
            1,
        );
        event.max_cto = Some(8);
        event.max_dto = Some(8);
        if packet.data.len() > 8 || self.describe(packet.data, &mut event).is_none() {
            event.status = CalibrationStatus::Malformed;
        }
        self.pending = Some(Pending {
            event: events.len(),
            request: packet.data.to_vec(),
        });
        events.push(event);
    }

    fn describe(&self, request: &[u8], event: &mut CalibrationEvent) -> Option<()> {
        match event.command {
            CONNECT => {
                read_word(request, 2, Endian::Little)?;
            }
            SET_MTA => {
                let index = *request.get(2)?;
                if index >= 2 {
                    return None;
                }
                event.mta_index = Some(index);
                event.set_address(Some(MemoryAddress::read(request, 3, self.endian)?));
            }
            DNLOAD | UPLOAD | SHORT_UP | DNLOAD_6 => {
                let count = if event.command == DNLOAD_6 {
                    6
                } else {
                    usize::from(*request.get(2)?)
                };
                if count == 0 || count > 5 && event.command != DNLOAD_6 {
                    return None;
                }
                event.size = Some(count);
                if event.command == SHORT_UP {
                    event.set_address(Some(MemoryAddress::read(request, 3, self.endian)?));
                } else {
                    event.mta_index = Some(0);
                    event.set_address(self.mta[0]);
                }
                if matches!(event.command, DNLOAD | DNLOAD_6) {
                    let start = if event.command == DNLOAD_6 { 2 } else { 3 };
                    event.raw_bytes = request.get(start..start + count)?.to_vec();
                }
            }
            GET_DAQ_SIZE | START_STOP => {
                if event.command == START_STOP {
                    event.daq_list = Some(u16::from(*request.get(3)?));
                    event.odt = Some(*request.get(4)?);
                } else {
                    event.daq_list = Some(u16::from(*request.get(2)?));
                    read_dword(request, 4, self.endian)?;
                }
            }
            START_STOP_ALL => {
                (*request.get(2)? <= 1).then_some(())?;
            }
            SET_DAQ_PTR => event.set_daq_pointer(Some(DaqPointer {
                list: u16::from(*request.get(2)?),
                odt: *request.get(3)?,
                entry: *request.get(4)?,
            })),
            WRITE_DAQ => {
                let size = usize::from(*request.get(2)?);
                if !matches!(size, 1 | 2 | 4) {
                    return None;
                }
                event.size = Some(size);
                event.set_daq_pointer(self.daq.pointer);
                event.set_address(Some(MemoryAddress::read(request, 3, self.endian)?));
            }
            _ => {}
        }
        Some(())
    }

    pub(super) fn slave(&mut self, mut packet: Packet<'_>, events: &mut [CcpEvent]) {
        let [0xff, code, counter, ..] = packet.data else {
            return;
        };
        let Some(pending) = self.pending.as_ref() else {
            return;
        };
        let event = &mut events[pending.event];
        if event.counter != Some(u16::from(*counter)) || packet.timestamp_s < event.timestamp_s {
            return;
        }
        let pending = self.pending.take().expect("matched command");
        packet.counter = Some(u16::from(*counter));
        event.response(packet, (*code != 0).then(|| (*code, error_name(*code))));
        if *code == 0 && event.status != CalibrationStatus::Malformed {
            event.status = if self
                .positive(&pending.request, packet.data, event)
                .is_some()
            {
                CalibrationStatus::Acknowledged
            } else {
                CalibrationStatus::Malformed
            };
        }
    }

    fn positive(
        &mut self,
        request: &[u8],
        response: &[u8],
        event: &mut CalibrationEvent,
    ) -> Option<()> {
        match event.command {
            CONNECT => {
                if !self.connected {
                    self.mta = [None; 2];
                    self.daq = Daq::default();
                }
                self.connected = true;
            }
            DISCONNECT => {
                self.connected = false;
                self.mta = [None; 2];
                self.daq = Daq::default();
            }
            SET_MTA => self.mta[usize::from(event.mta_index?)] = event.memory_address(),
            UPLOAD | SHORT_UP => {
                let count = event.size?;
                let Some(data) = response.get(3..3 + count) else {
                    if event.command == UPLOAD {
                        self.mta[0] = None;
                    }
                    return None;
                };
                event.raw_bytes = data.to_vec();
                if event.command == UPLOAD {
                    self.mta[0] = event
                        .memory_address()
                        .and_then(|addr| addr.advance(count as u32));
                }
            }
            DNLOAD | DNLOAD_6 => {
                self.mta[0] = event
                    .memory_address()
                    .and_then(|addr| addr.advance(event.size? as u32));
            }
            GET_DAQ_SIZE => {
                let list = self.daq.list(event.daq_list?)?;
                let dto = read_dword(request, 4, self.endian)?;
                let (capacity, pid) = (*response.get(3)?, *response.get(4)?);
                if dto & 0x6000_0000 != 0 || pid >= 0xfe {
                    return None;
                }
                *list = DaqList {
                    capacity: Some(capacity),
                    first_pid: Some(pid),
                    dto_id: Some(dto & CAN_MAX_ID),
                    ..DaqList::default()
                };
            }
            SET_DAQ_PTR => {
                let pointer = DaqPointer {
                    list: event.daq_list?,
                    odt: event.odt?,
                    entry: event.odt_entry?,
                };
                self.daq.odt(pointer.list, pointer.odt)?;
                self.daq.pointer = Some(pointer);
            }
            WRITE_DAQ => {
                self.daq.write(DaqEntry {
                    address: event.memory_address()?,
                    size: event.size?,
                    bit_offset: None,
                })?;
            }
            START_STOP => {
                let list = self.daq.list(event.daq_list?)?;
                match request[2] {
                    0 => {
                        list.running = false;
                        list.selected = false;
                    }
                    1 | 2 => {
                        list.running = request[2] == 1;
                        list.selected = request[2] == 2;
                        list.last_odt = event.odt;
                    }
                    _ => return None,
                }
            }
            START_STOP_ALL => {
                let start = request[2] != 0;
                for list in self.daq.lists.values_mut() {
                    if !start || list.selected {
                        list.running = start;
                        list.selected = false;
                    }
                }
            }
            0x0e | 0x10 | 0x18 | 0x19 | 0x22 => self.mta[0] = None,
            _ => {}
        }
        Some(())
    }

    pub(super) fn has_dto(&self, pid: u8, id: u32) -> bool {
        self.connected && self.daq.absolute(pid, Some(id)).is_some()
    }

    pub(super) fn dto(&self, packet: Packet<'_>, id: u32, out: &mut Vec<CcpDaqSample>) {
        let Some((&pid, body)) = packet.data.split_first() else {
            return;
        };
        let Some((number, odt, list)) = self.daq.absolute(pid, Some(id)) else {
            return;
        };
        emit_samples(
            &list.odts[&odt],
            body,
            SamplePacket {
                packet,
                link: &self.link,
                pid,
                list: number,
                odt,
                ag: 1,
                endian: self.endian,
                device_timestamp: None,
            },
            out,
        );
    }
}

fn command_name(command: u8) -> &'static str {
    match command {
        CONNECT => "CONNECT",
        SET_MTA => "SET_MTA",
        DNLOAD => "DNLOAD",
        DNLOAD_6 => "DNLOAD_6",
        UPLOAD => "UPLOAD",
        SHORT_UP => "SHORT_UP",
        START_STOP => "START_STOP",
        START_STOP_ALL => "START_STOP_ALL",
        DISCONNECT => "DISCONNECT",
        GET_DAQ_SIZE => "GET_DAQ_SIZE",
        SET_DAQ_PTR => "SET_DAQ_PTR",
        WRITE_DAQ => "WRITE_DAQ",
        _ => "CRO",
    }
}

fn error_name(code: u8) -> &'static str {
    match code {
        0x01 => "DAQ_PROCESSOR_OVERLOAD",
        0x10 => "COMMAND_PROCESSOR_BUSY",
        0x11 => "DAQ_PROCESSOR_BUSY",
        0x12 => "INTERNAL_TIMEOUT",
        0x30 => "UNKNOWN_COMMAND",
        0x31 => "COMMAND_SYNTAX",
        0x32 => "OUT_OF_RANGE",
        0x33 => "ACCESS_DENIED",
        0x34 => "OVERLOAD",
        0x35 => "ACCESS_LOCKED",
        0x36 => "RESOURCE_NOT_AVAILABLE",
        _ => "CCP_ERROR",
    }
}
