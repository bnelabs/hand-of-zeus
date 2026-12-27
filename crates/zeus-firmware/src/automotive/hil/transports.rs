#![forbid(unsafe_code)]

use super::tx_sign::{
    decode_zeus_probe_packet, encode_doip_diag, encode_eth_ipv4_udp, encode_flexray_linktype_210,
    encode_slcan_line, encode_socketcan_can_or_fd, encode_socketcan_canxl, encode_socketcand_send,
    encode_zeus_probe_packet, parse_slcan_line, parse_socketcand_frame,
};
use super::{HilBusKind, HilFrame};
use crate::automotive::CanFrame;
use std::fs::File;
use std::io::{BufRead, BufReader, BufWriter, Read, Write};
use std::net::{SocketAddr, TcpStream, UdpSocket};
use std::path::Path;
use std::sync::mpsc::{Receiver, Sender, channel};
use std::sync::{Arc, Mutex};
use std::time::Duration;

pub trait BusTransport: Send {
    fn name(&self) -> &str;
    fn is_external_tx(&self) -> bool {
        false
    }
    fn send(&mut self, frame: &HilFrame) -> Result<(), String>;
    fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<HilFrame>, String>;
}

type HubPeers = Arc<Mutex<Vec<(usize, Sender<HilFrame>)>>>;

/// Multi-port in-process virtual bus hub broadcasting TX frames to all other attached ports.
#[derive(Clone, Default)]
pub struct VirtualBusHub {
    peers: HubPeers,
    next_id: Arc<Mutex<usize>>,
}

impl VirtualBusHub {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn attach(&self, name: impl Into<String>) -> VirtualBusPort {
        let mut id_guard = self.next_id.lock().unwrap();
        let port_id = *id_guard;
        *id_guard += 1;
        drop(id_guard);

        let (tx, rx) = channel();
        self.peers.lock().unwrap().push((port_id, tx));
        VirtualBusPort {
            name: name.into(),
            port_id,
            rx,
            peers: Arc::clone(&self.peers),
        }
    }
}

pub struct VirtualBusPort {
    name: String,
    port_id: usize,
    rx: Receiver<HilFrame>,
    peers: HubPeers,
}

impl BusTransport for VirtualBusPort {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_external_tx(&self) -> bool {
        false
    }

    fn send(&mut self, frame: &HilFrame) -> Result<(), String> {
        let mut guard = self.peers.lock().unwrap();
        guard.retain(|(id, tx)| {
            if *id == self.port_id {
                return true;
            }
            tx.send(frame.clone()).is_ok()
        });
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<HilFrame>, String> {
        match self.rx.recv_timeout(timeout) {
            Ok(f) => Ok(Some(f)),
            Err(std::sync::mpsc::RecvTimeoutError::Timeout) => Ok(None),
            Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                Err("VirtualBusPort disconnected.".into())
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum UdpWireMode {
    ZeusProbe,
    RawSomeIpOrXcp,
}

/// Real `std::net::UdpSocket` automotive transport (`ZeusProbe` encapsulated multibus or raw UDP SOME/IP / XCP).
pub struct UdpEthBusTransport {
    name: String,
    socket: UdpSocket,
    peer_addr: Option<String>,
    last_peer: Option<SocketAddr>,
    mode: UdpWireMode,
}

impl UdpEthBusTransport {
    pub fn bind(
        name: impl Into<String>,
        bind_addr: &str,
        peer_addr: Option<String>,
        mode: UdpWireMode,
    ) -> Result<Self, String> {
        let socket =
            UdpSocket::bind(bind_addr).map_err(|e| format!("UDP bind {bind_addr} failed: {e}"))?;
        if let Some(peer) = peer_addr.as_deref() {
            socket
                .connect(peer)
                .map_err(|e| format!("UDP connect {peer} failed: {e}"))?;
        }
        Ok(Self {
            name: name.into(),
            socket,
            peer_addr,
            last_peer: None,
            mode,
        })
    }

    pub fn local_addr(&self) -> Result<String, String> {
        self.socket
            .local_addr()
            .map(|a| a.to_string())
            .map_err(|e| format!("local_addr error: {e}"))
    }
}

impl BusTransport for UdpEthBusTransport {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_external_tx(&self) -> bool {
        true
    }

    fn send(&mut self, frame: &HilFrame) -> Result<(), String> {
        let bytes = match self.mode {
            UdpWireMode::ZeusProbe => encode_zeus_probe_packet(frame),
            UdpWireMode::RawSomeIpOrXcp => frame.payload.clone(),
        };
        if let Some(peer) = self.peer_addr.as_deref() {
            if let Err(err) = self.socket.send(&bytes) {
                return Err(format!("UDP send to {peer} failed: {err}"));
            }
        } else if let Some(src) = self.last_peer {
            self.socket
                .send_to(&bytes, src)
                .map_err(|e| format!("UDP reply send_to {src} failed: {e}"))?;
        }
        Ok(())
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<HilFrame>, String> {
        self.socket
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .map_err(|e| format!("UDP timeout error: {e}"))?;
        let mut buf = vec![0u8; 4096];
        match self.socket.recv_from(&mut buf) {
            Ok((n, src)) => {
                if self.peer_addr.is_none() {
                    self.last_peer = Some(src);
                }
                buf.truncate(n);
                match self.mode {
                    UdpWireMode::ZeusProbe => decode_zeus_probe_packet(&buf).map(Some),
                    UdpWireMode::RawSomeIpOrXcp => {
                        let ip = match src.ip() {
                            std::net::IpAddr::V4(v4) => v4.octets(),
                            std::net::IpAddr::V6(_) => [127, 0, 0, 1],
                        };
                        let id = if buf.len() >= 4 {
                            u32::from_be_bytes([buf[0], buf[1], buf[2], buf[3]])
                        } else {
                            0
                        };
                        Ok(Some(HilFrame {
                            timestamp_us: 0,
                            bus: HilBusKind::EthernetSomeIp,
                            channel: 0,
                            id,
                            extended: false,
                            fd: false,
                            brs: false,
                            vcid: 0,
                            sdt: 0,
                            cycle: 0,
                            src_ip: Some(ip),
                            dst_ip: Some([127, 0, 0, 1]),
                            src_port: src.port(),
                            dst_port: self
                                .socket
                                .local_addr()
                                .map(|a| a.port())
                                .unwrap_or_default(),
                            payload: buf,
                            tags: Vec::new(),
                        }))
                    }
                }
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("UDP recv_from error: {e}")),
        }
    }
}

/// Real `std::net::TcpStream` `DoIP` diagnostic transport (ISO 13400 `0x02 0xFD` framing).
pub struct TcpDoIpTransport {
    name: String,
    stream: TcpStream,
    source_addr: u16,
    target_addr: u16,
}

impl TcpDoIpTransport {
    pub fn connect(
        name: impl Into<String>,
        addr: &str,
        source_addr: u16,
        target_addr: u16,
    ) -> Result<Self, String> {
        let stream =
            TcpStream::connect(addr).map_err(|e| format!("DoIP TCP connect {addr}: {e}"))?;
        Ok(Self {
            name: name.into(),
            stream,
            source_addr,
            target_addr,
        })
    }
}

impl BusTransport for TcpDoIpTransport {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_external_tx(&self) -> bool {
        true
    }

    fn send(&mut self, frame: &HilFrame) -> Result<(), String> {
        let ta = if frame.id != 0 {
            frame.id as u16
        } else {
            self.target_addr
        };
        let pkt = encode_doip_diag(self.source_addr, ta, &frame.payload);
        self.stream
            .write_all(&pkt)
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("DoIP TCP write error: {e}"))
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<HilFrame>, String> {
        self.stream
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .map_err(|e| format!("DoIP TCP timeout error: {e}"))?;
        let mut hdr = [0u8; 8];
        match self.stream.read_exact(&mut hdr) {
            Ok(()) => {
                let len = u32::from_be_bytes([hdr[4], hdr[5], hdr[6], hdr[7]]) as usize;
                if len > 1_048_576 {
                    return Err("DoIP frame exceeds 1 MiB limit.".into());
                }
                let mut body = vec![0u8; len];
                self.stream
                    .read_exact(&mut body)
                    .map_err(|e| format!("DoIP body read error: {e}"))?;
                let uds = if hdr[2] == 0x80 && hdr[3] == 0x01 && body.len() >= 4 {
                    body[4..].to_vec()
                } else {
                    body
                };
                Ok(Some(HilFrame {
                    timestamp_us: 0,
                    bus: HilBusKind::EthernetDoIp,
                    channel: 0,
                    id: u32::from(self.target_addr),
                    extended: false,
                    fd: false,
                    brs: false,
                    vcid: 0,
                    sdt: 0,
                    cycle: 0,
                    src_ip: None,
                    dst_ip: None,
                    src_port: 13400,
                    dst_port: 13400,
                    payload: uds,
                    tags: Vec::new(),
                }))
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("DoIP TCP read error: {e}")),
        }
    }
}

/// TCP SLCAN adapter bridge (`t` / `T` / `d` / `D` ASCII CAN frames over serial-TCP bridge).
pub struct SlcanTcpTransport {
    name: String,
    stream: TcpStream,
}

impl SlcanTcpTransport {
    pub fn connect(name: impl Into<String>, addr: &str) -> Result<Self, String> {
        let stream =
            TcpStream::connect(addr).map_err(|e| format!("SLCAN TCP connect {addr}: {e}"))?;
        Ok(Self {
            name: name.into(),
            stream,
        })
    }
}

impl BusTransport for SlcanTcpTransport {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_external_tx(&self) -> bool {
        true
    }

    fn send(&mut self, frame: &HilFrame) -> Result<(), String> {
        let cf = CanFrame {
            timestamp_s: 0.0,
            channel: frame.channel,
            id: frame.id,
            extended: frame.extended,
            fd: frame.fd,
            is_tx: true,
            data: frame.payload.clone(),
            message_name: None,
            decoded_signals: Vec::new(),
        };
        let line = encode_slcan_line(&cf);
        self.stream
            .write_all(line.as_bytes())
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("SLCAN write error: {e}"))
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<HilFrame>, String> {
        self.stream
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .map_err(|e| format!("SLCAN timeout error: {e}"))?;
        let mut reader = BufReader::new(&self.stream);
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => Ok(None),
            Ok(_) => Ok(parse_slcan_line(&line).map(|cf| HilFrame::can(0, cf.id, cf.data, cf.fd))),
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("SLCAN read error: {e}")),
        }
    }
}

/// TCP `socketcand` protocol transport (`< send ... >` / `< frame ... >`).
pub struct SocketCanDTransport {
    name: String,
    stream: TcpStream,
}

impl SocketCanDTransport {
    pub fn connect(name: impl Into<String>, addr: &str) -> Result<Self, String> {
        let stream =
            TcpStream::connect(addr).map_err(|e| format!("socketcand connect {addr}: {e}"))?;
        Ok(Self {
            name: name.into(),
            stream,
        })
    }
}

impl BusTransport for SocketCanDTransport {
    fn name(&self) -> &str {
        &self.name
    }

    fn is_external_tx(&self) -> bool {
        true
    }

    fn send(&mut self, frame: &HilFrame) -> Result<(), String> {
        let cf = CanFrame {
            timestamp_s: 0.0,
            channel: frame.channel,
            id: frame.id,
            extended: frame.extended,
            fd: frame.fd,
            is_tx: true,
            data: frame.payload.clone(),
            message_name: None,
            decoded_signals: Vec::new(),
        };
        let cmd = encode_socketcand_send(&cf);
        self.stream
            .write_all(cmd.as_bytes())
            .and_then(|()| self.stream.flush())
            .map_err(|e| format!("socketcand write error: {e}"))
    }

    fn recv_timeout(&mut self, timeout: Duration) -> Result<Option<HilFrame>, String> {
        self.stream
            .set_read_timeout(Some(timeout.max(Duration::from_millis(1))))
            .map_err(|e| format!("socketcand timeout error: {e}"))?;
        let mut reader = BufReader::new(&self.stream);
        let mut line = String::new();
        match reader.read_line(&mut line) {
            Ok(0) => Ok(None),
            Ok(_) => {
                Ok(parse_socketcand_frame(&line).map(|cf| HilFrame::can(0, cf.id, cf.data, cf.fd)))
            }
            Err(e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                Ok(None)
            }
            Err(e) => Err(format!("socketcand read error: {e}")),
        }
    }
}

/// Streaming PCAPNG recorder supporting Ethernet (`1`), SocketCAN/CAN XL (`227`), and FlexRay (`210`).
pub struct LivePcapngRecorder {
    writer: BufWriter<File>,
    frames_written: usize,
}

impl LivePcapngRecorder {
    pub fn create(path: impl AsRef<Path>) -> Result<Self, String> {
        let file = File::create(path.as_ref())
            .map_err(|e| format!("Failed to create PCAPNG {}: {e}", path.as_ref().display()))?;
        let mut writer = BufWriter::new(file);
        write_shb(&mut writer)?;
        // iface 0 = LINKTYPE_ETHERNET (1)
        write_idb(&mut writer, 1, 9)?;
        // iface 1 = LINKTYPE_CAN_SOCKETCAN (227)
        write_idb(&mut writer, 227, 9)?;
        // iface 2 = LINKTYPE_FLEXRAY (210)
        write_idb(&mut writer, 210, 9)?;
        Ok(Self {
            writer,
            frames_written: 0,
        })
    }

    pub fn record(&mut self, frame: &HilFrame) -> Result<(), String> {
        let (iface, raw_pkt) = match frame.bus {
            HilBusKind::Can | HilBusKind::CanFd => (1u32, encode_socketcan_can_or_fd(frame)),
            HilBusKind::CanXl => (1u32, encode_socketcan_canxl(frame)),
            HilBusKind::FlexRay => (2u32, encode_flexray_linktype_210(frame)),
            HilBusKind::Lin => {
                // Record LIN frames on SocketCAN virtual channel with LIN marker ID
                let mut f = frame.clone();
                f.id |= 0x2000_0000;
                (1u32, encode_socketcan_can_or_fd(&f))
            }
            HilBusKind::EthernetSomeIp | HilBusKind::EthernetDoIp | HilBusKind::EthernetXcp => {
                let src_ip = frame.src_ip.unwrap_or([10, 0, 1, 10]);
                let dst_ip = frame.dst_ip.unwrap_or([10, 0, 1, 20]);
                let (sp, dp) = match frame.bus {
                    HilBusKind::EthernetDoIp => (
                        if frame.src_port != 0 {
                            frame.src_port
                        } else {
                            13400
                        },
                        if frame.dst_port != 0 {
                            frame.dst_port
                        } else {
                            13400
                        },
                    ),
                    HilBusKind::EthernetXcp => (
                        if frame.src_port != 0 {
                            frame.src_port
                        } else {
                            5555
                        },
                        if frame.dst_port != 0 {
                            frame.dst_port
                        } else {
                            5555
                        },
                    ),
                    _ => (
                        if frame.src_port != 0 {
                            frame.src_port
                        } else {
                            30501
                        },
                        if frame.dst_port != 0 {
                            frame.dst_port
                        } else {
                            30490
                        },
                    ),
                };
                if frame.payload.len() >= 14
                    && u16::from_be_bytes([frame.payload[12], frame.payload[13]]) == 0x0800
                {
                    (0u32, frame.payload.clone())
                } else {
                    (
                        0u32,
                        encode_eth_ipv4_udp(src_ip, dst_ip, sp, dp, &frame.payload),
                    )
                }
            }
        };
        let ts_ns = frame.timestamp_us.saturating_mul(1000);
        write_epb(&mut self.writer, iface, ts_ns, &raw_pkt)?;
        self.frames_written += 1;
        Ok(())
    }

    pub fn flush(&mut self) -> Result<usize, String> {
        self.writer
            .flush()
            .map_err(|e| format!("PCAPNG flush failed: {e}"))?;
        Ok(self.frames_written)
    }

    pub fn frames_written(&self) -> usize {
        self.frames_written
    }
}

fn write_pcapng_block(w: &mut BufWriter<File>, block_type: u32, body: &[u8]) -> Result<(), String> {
    let pad = (4 - (body.len() % 4)) % 4;
    let total_len = (12 + body.len() + pad) as u32;
    w.write_all(&block_type.to_le_bytes())
        .and_then(|()| w.write_all(&total_len.to_le_bytes()))
        .and_then(|()| w.write_all(body))
        .and_then(|()| {
            let zeros = [0u8; 4];
            w.write_all(&zeros[..pad])
        })
        .and_then(|()| w.write_all(&total_len.to_le_bytes()))
        .map_err(|e| format!("PCAPNG block write error: {e}"))
}

fn write_shb(w: &mut BufWriter<File>) -> Result<(), String> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&0x1A2B_3C4Du32.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&0xFFFF_FFFF_FFFF_FFFFu64.to_le_bytes());
    write_pcapng_block(w, 0x0A0D_0D0A, &body)
}

fn write_idb(w: &mut BufWriter<File>, link_type: u16, tsresol: u8) -> Result<(), String> {
    let mut body = Vec::with_capacity(16);
    body.extend_from_slice(&link_type.to_le_bytes());
    body.extend_from_slice(&0u16.to_le_bytes());
    body.extend_from_slice(&65535u32.to_le_bytes());
    // if_tsresol (option 9, len 1, value tsresol + 3B pad)
    body.extend_from_slice(&9u16.to_le_bytes());
    body.extend_from_slice(&1u16.to_le_bytes());
    body.extend_from_slice(&[tsresol, 0, 0, 0]);
    // opt_endofopt
    body.extend_from_slice(&0u32.to_le_bytes());
    write_pcapng_block(w, 1, &body)
}

fn write_epb(w: &mut BufWriter<File>, iface: u32, ts_ns: u64, packet: &[u8]) -> Result<(), String> {
    let hi = (ts_ns >> 32) as u32;
    let lo = (ts_ns & 0xFFFF_FFFF) as u32;
    let plen = packet.len() as u32;
    let mut body = Vec::with_capacity(20 + packet.len());
    body.extend_from_slice(&iface.to_le_bytes());
    body.extend_from_slice(&hi.to_le_bytes());
    body.extend_from_slice(&lo.to_le_bytes());
    body.extend_from_slice(&plen.to_le_bytes());
    body.extend_from_slice(&plen.to_le_bytes());
    body.extend_from_slice(packet);
    write_pcapng_block(w, 6, &body)
}
