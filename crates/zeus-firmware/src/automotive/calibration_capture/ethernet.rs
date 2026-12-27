#![forbid(unsafe_code)]

use super::*;
use std::net::{Ipv4Addr, SocketAddrV4};

const MAX_STREAM_BYTES: usize = 2 * (u16::MAX as usize + 4);

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct FlowKey {
    sides: [SocketAddrV4; 2],
    tcp: bool,
}

struct OwnedPacket {
    timestamp_s: f64,
    counter: Option<u16>,
    data: Vec<u8>,
}

impl OwnedPacket {
    fn as_packet(&self) -> Packet<'_> {
        Packet {
            timestamp_s: self.timestamp_s,
            counter: self.counter,
            data: &self.data,
        }
    }
}

fn message(bytes: &[u8], ts: f64) -> Option<(Packet<'_>, usize)> {
    let len = usize::from(read_word(bytes, 0, Endian::Little)?);
    if len == 0 {
        return None;
    }
    let counter = Some(read_word(bytes, 2, Endian::Little)?);
    Some((
        Packet {
            timestamp_s: ts,
            counter,
            data: bytes.get(4..4 + len)?,
        },
        4 + len,
    ))
}

#[derive(Default)]
struct TcpStream {
    next: Option<u32>,
    assembled: Vec<u8>,
    reordered: BTreeMap<u32, Vec<u8>>,
    unusable: bool,
}

impl TcpStream {
    fn extend(&mut self, sequence: u32, data: &[u8]) {
        let next = *self.next.get_or_insert(sequence);
        let delta = sequence.wrapping_sub(next) as i32;
        if delta > 0 {
            let queued: usize = self.reordered.values().map(Vec::len).sum();
            if self.reordered.len() >= 64
                || queued + self.assembled.len() + data.len() > MAX_STREAM_BYTES
            {
                self.unusable = true;
                self.reordered.clear();
                self.assembled.clear();
            } else {
                self.reordered
                    .entry(sequence)
                    .or_insert_with(|| data.to_vec());
            }
            return;
        }
        if let Some(new) = data.get(delta.unsigned_abs() as usize..) {
            self.assembled.extend_from_slice(new);
            self.next = Some(next.wrapping_add(new.len() as u32));
        }
    }

    fn ingest(&mut self, sequence: u32, bytes: &[u8], ts: f64) -> Vec<OwnedPacket> {
        if self.unusable {
            return Vec::new();
        }
        self.extend(sequence, bytes);
        while let Some(next) = self.next {
            let ready = self
                .reordered
                .keys()
                .find(|&&seq| (seq.wrapping_sub(next) as i32) <= 0)
                .copied();
            let Some(seq) = ready else { break };
            let data = self.reordered.remove(&seq).expect("queued TCP segment");
            self.extend(seq, &data);
        }
        let mut offset = 0;
        let mut packets = Vec::new();
        while let Some((packet, consumed)) = message(&self.assembled[offset..], ts) {
            packets.push(OwnedPacket {
                timestamp_s: ts,
                counter: packet.counter,
                data: packet.data.to_vec(),
            });
            offset += consumed;
        }
        self.assembled.drain(..offset);
        if self.assembled.len() >= MAX_STREAM_BYTES || self.assembled.starts_with(&[0, 0]) {
            self.assembled.clear();
            self.reordered.clear();
            self.unusable = true;
        }
        packets
    }
}

#[derive(Default)]
struct Flow {
    directions: [TcpStream; 2],
    pending: [Option<OwnedPacket>; 2],
    session: Option<(usize, xcp::Xcp)>,
    last_ts: f64,
}

impl Flow {
    fn packet(&mut self, key: FlowKey, side: usize, packet: Packet<'_>, cap: &mut BusCapture) {
        let other = 1 - side;
        if self.session.is_none() {
            if xcp::ConnectInfo::read(packet.data).is_some()
                && self.pending[other].as_ref().is_some_and(|req| {
                    (0.0..=CONNECT_WINDOW_S).contains(&(packet.timestamp_s - req.timestamp_s))
                })
            {
                let request = self.pending[other].take().expect("pending connect");
                let transport = if key.tcp {
                    CalibrationTransport::XcpTcp
                } else {
                    CalibrationTransport::XcpUdp
                };
                let link = CalibrationLink {
                    transport,
                    channel: None,
                    master_can_id: None,
                    slave_can_id: None,
                    master_endpoint: Some(key.sides[other].to_string()),
                    slave_endpoint: Some(key.sides[side].to_string()),
                };
                let mut state = xcp::Xcp::new(link, false);
                state.master(request.as_packet(), &mut cap.xcp_events);
                self.session = Some((other, state));
            } else if packet.data.len() == 2 && xcp::connect_request(packet.data) {
                self.pending[side] = Some(OwnedPacket {
                    timestamp_s: packet.timestamp_s,
                    counter: packet.counter,
                    data: packet.data.to_vec(),
                });
            }
        }
        if let Some((master, session)) = &mut self.session {
            if side == *master {
                session.master(packet, &mut cap.xcp_events);
            } else {
                session.slave(packet, &mut cap.xcp_events, &mut cap.xcp_daq_samples);
            }
        }
    }
}

#[derive(Default)]
pub(in crate::automotive) struct EthernetXcp {
    flows: BTreeMap<FlowKey, Flow>,
}

impl EthernetXcp {
    pub(in crate::automotive) fn ingest(&mut self, ts: f64, packet: &[u8], cap: &mut BusCapture) {
        let Some(ip) = packet.get(..20) else { return };
        if ip[0] >> 4 != 4 || read_word(ip, 6, Endian::Big).is_some_and(|value| value & 0x3fff != 0)
        {
            return;
        }
        let Some(length) = read_word(ip, 2, Endian::Big).map(usize::from) else {
            return;
        };
        let header = usize::from(ip[0] & 15) * 4;
        if header < 20 {
            return;
        }
        let Some(l4) = packet.get(header..length) else {
            return;
        };
        let (Some(source_port), Some(dest_port)) =
            (read_word(l4, 0, Endian::Big), read_word(l4, 2, Endian::Big))
        else {
            return;
        };
        let source = SocketAddrV4::new(Ipv4Addr::new(ip[12], ip[13], ip[14], ip[15]), source_port);
        let dest = SocketAddrV4::new(Ipv4Addr::new(ip[16], ip[17], ip[18], ip[19]), dest_port);
        let (sides, side) = if source <= dest {
            ([source, dest], 0)
        } else {
            ([dest, source], 1)
        };
        let tcp = match ip[9] {
            6 => true,
            17 => false,
            _ => return,
        };
        let key = FlowKey { sides, tcp };
        if !self.flows.contains_key(&key) && self.flows.len() >= MAX_SESSIONS {
            let oldest = self
                .flows
                .iter()
                .filter(|(_, flow)| flow.session.is_none())
                .min_by(|(_, a), (_, b)| a.last_ts.total_cmp(&b.last_ts))
                .map(|(key, _)| *key);
            let Some(oldest) = oldest else { return };
            self.flows.remove(&oldest);
        }
        let flow = self.flows.entry(key).or_default();
        flow.last_ts = ts;
        if tcp {
            let Some(tcp) = l4.get(..20) else { return };
            let tcp_header = usize::from(tcp[12] >> 4) * 4;
            if tcp_header < 20 {
                return;
            }
            let flags = tcp[13];
            let mut sequence = read_dword(tcp, 4, Endian::Big).expect("TCP sequence field");
            if flags & 2 != 0 {
                sequence = sequence.wrapping_add(1);
                if flags & 0x10 == 0 {
                    *flow = Flow {
                        last_ts: ts,
                        ..Flow::default()
                    };
                }
                flow.directions[side].next = Some(sequence);
            }
            if let Some(body) = l4.get(tcp_header..).filter(|body| !body.is_empty()) {
                let packets = flow.directions[side].ingest(sequence, body, ts);
                for packet in &packets {
                    flow.packet(key, side, packet.as_packet(), cap);
                }
            }
            if flags & 4 != 0 {
                self.flows.remove(&key);
            }
        } else {
            let Some(end) = read_word(l4, 4, Endian::Big).map(usize::from) else {
                return;
            };
            let Some(mut body) = l4.get(8..end) else {
                return;
            };
            let mut packets = Vec::new();
            while !body.is_empty() {
                let Some((packet, consumed)) = message(body, ts) else {
                    return;
                };
                packets.push(packet);
                body = &body[consumed..];
            }
            for packet in packets {
                flow.packet(key, side, packet, cap);
            }
        }
    }
}
