#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` remote debugging daemon (`zeus-stub`) and mobile transport codecs
//! (Android `adb` smart-socket port forwarding & Apple `usbmuxd` USB framing).

use crate::gdb_rsp::{checksum, decode_packet, encode_packet, hex_decode, hex_encode};
use crate::native::{NativeModuleInfo, NativeProcessHandle};
use crate::probe_ring::decode_probe_ring;
use crate::types::{BreakpointKind, StubTtdStepEvent, StubTtdTrace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, VecDeque};
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

/// Encode an Android `adb` smart-socket command (`4-hex-len + payload`, e.g. `"000chost:version"`).
pub fn encode_adb_packet(cmd: &str) -> Vec<u8> {
    let payload = cmd.as_bytes();
    let header = format!("{:04x}", payload.len());
    let mut out = Vec::with_capacity(4 + payload.len());
    out.extend_from_slice(header.as_bytes());
    out.extend_from_slice(payload);
    out
}

/// Format an `adb forward` host command for non-root `localabstract:` or `tcp:` device stubs.
pub fn adb_forward_command(serial: Option<&str>, local_port: u16, remote_spec: &str) -> String {
    let prefix = match serial {
        Some(s) if !s.trim().is_empty() => format!("host-serial:{}:", s.trim()),
        _ => "host:".to_owned(),
    };
    format!("{prefix}forward:tcp:{local_port};{remote_spec}")
}

/// Read an `adb` server response (`OKAY` or `FAIL<4-hex-len><msg>`).
pub fn read_adb_response(stream: &mut impl Read) -> Result<Option<String>, String> {
    let mut status = [0u8; 4];
    stream
        .read_exact(&mut status)
        .map_err(|e| format!("ADB status read failed: {e}"))?;
    match &status {
        b"OKAY" => Ok(None),
        b"FAIL" => {
            let mut len_buf = [0u8; 4];
            stream
                .read_exact(&mut len_buf)
                .map_err(|e| format!("ADB FAIL length read failed: {e}"))?;
            let len_str = std::str::from_utf8(&len_buf).map_err(|_| "Invalid ADB length hex")?;
            let msg_len = usize::from_str_radix(len_str, 16)
                .map_err(|_| format!("Invalid ADB FAIL length '{len_str}'"))?
                .min(8192);
            let mut msg = vec![0u8; msg_len];
            stream
                .read_exact(&mut msg)
                .map_err(|e| format!("ADB FAIL message read failed: {e}"))?;
            Err(format!("ADB error: {}", String::from_utf8_lossy(&msg)))
        }
        other => Err(format!(
            "Unexpected ADB response status: {}",
            String::from_utf8_lossy(other)
        )),
    }
}

/// Send an `adb` command over TCP (default `127.0.0.1:5037`) and read an optional length-prefixed payload.
pub fn adb_send_command(
    adb_addr: impl ToSocketAddrs,
    cmd: &str,
    read_length_prefixed_payload: bool,
) -> Result<String, String> {
    let mut stream =
        TcpStream::connect(adb_addr).map_err(|e| format!("ADB server connect failed: {e}"))?;
    let _ = stream.set_read_timeout(Some(Duration::from_secs(3)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(3)));
    stream
        .write_all(&encode_adb_packet(cmd))
        .map_err(|e| format!("ADB write failed: {e}"))?;
    read_adb_response(&mut stream)?;
    if !read_length_prefixed_payload {
        return Ok("OKAY".into());
    }
    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("ADB payload length read failed: {e}"))?;
    let len_str = std::str::from_utf8(&len_buf).map_err(|_| "Invalid ADB payload length")?;
    let len = usize::from_str_radix(len_str, 16)
        .map_err(|_| format!("Invalid ADB payload hex '{len_str}'"))?
        .min(65536);
    let mut payload = vec![0u8; len];
    stream
        .read_exact(&mut payload)
        .map_err(|e| format!("ADB payload read failed: {e}"))?;
    Ok(String::from_utf8_lossy(&payload).into_owned())
}

/// Apple `usbmuxd` 16-byte binary header (`length`, `version=1`, `message=8` plist, `tag`).
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UsbmuxHeader {
    pub length: u32,
    pub version: u32,
    pub message: u32,
    pub tag: u32,
}

impl UsbmuxHeader {
    pub const SIZE: usize = 16;
    pub const VERSION_PLIST: u32 = 1;
    pub const MSG_PLIST: u32 = 8;

    pub fn encode(self) -> [u8; Self::SIZE] {
        let mut buf = [0u8; Self::SIZE];
        buf[0..4].copy_from_slice(&self.length.to_le_bytes());
        buf[4..8].copy_from_slice(&self.version.to_le_bytes());
        buf[8..12].copy_from_slice(&self.message.to_le_bytes());
        buf[12..16].copy_from_slice(&self.tag.to_le_bytes());
        buf
    }

    pub fn decode(raw: &[u8]) -> Result<Self, String> {
        if raw.len() < Self::SIZE {
            return Err("usbmuxd header truncated".into());
        }
        Ok(Self {
            length: u32::from_le_bytes(raw[0..4].try_into().unwrap()),
            version: u32::from_le_bytes(raw[4..8].try_into().unwrap()),
            message: u32::from_le_bytes(raw[8..12].try_into().unwrap()),
            tag: u32::from_le_bytes(raw[12..16].try_into().unwrap()),
        })
    }
}

/// Build a `usbmuxd` XML-plist packet (`ListDevices`, `Connect`, etc.).
pub fn encode_usbmuxd_plist_packet(
    tag: u32,
    message_type: &str,
    device_id: Option<u32>,
    port: Option<u16>,
) -> Vec<u8> {
    let mut dict = format!(
        "<key>MessageType</key><string>{message_type}</string><key>ClientVersionString</key><string>zeus-stub</string><key>ProgName</key><string>HandOfZeus</string>"
    );
    if let Some(id) = device_id {
        dict.push_str(&format!("<key>DeviceID</key><integer>{id}</integer>"));
    }
    if let Some(p) = port {
        let be_port = u32::from(p.to_be());
        dict.push_str(&format!(
            "<key>PortNumber</key><integer>{be_port}</integer>"
        ));
    }
    let plist = format!(
        "<?xml version=\"1.0\" encoding=\"UTF-8\"?><!DOCTYPE plist PUBLIC \"-//Apple//DTD PLIST 1.0//EN\" \"http://www.apple.com/DTDs/PropertyList-1.0.dtd\"><plist version=\"1.0\"><dict>{dict}</dict></plist>"
    );
    let total_len = (UsbmuxHeader::SIZE + plist.len()) as u32;
    let hdr = UsbmuxHeader {
        length: total_len,
        version: UsbmuxHeader::VERSION_PLIST,
        message: UsbmuxHeader::MSG_PLIST,
        tag,
    };
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&hdr.encode());
    out.extend_from_slice(plist.as_bytes());
    out
}

/// Decode a `usbmuxd` framed packet into `(header, payload_xml)`.
pub fn decode_usbmuxd_packet(raw: &[u8]) -> Result<(UsbmuxHeader, String), String> {
    let hdr = UsbmuxHeader::decode(raw)?;
    let total = hdr.length as usize;
    if total < UsbmuxHeader::SIZE || total > raw.len() || total > 4 * 1024 * 1024 {
        return Err(format!("Invalid usbmuxd packet length {total}"));
    }
    let body = String::from_utf8_lossy(&raw[UsbmuxHeader::SIZE..total]).into_owned();
    Ok((hdr, body))
}

/// Parse `<key>Number</key><integer>N</integer>` from a `usbmuxd` Result plist response.
pub fn parse_usbmuxd_result_code(plist_xml: &str) -> Result<i64, String> {
    let doc = roxmltree::Document::parse(plist_xml)
        .map_err(|e| format!("Invalid usbmuxd plist XML: {e}"))?;
    let mut expecting_number = false;
    for node in doc.descendants() {
        if node.has_tag_name("key") && node.text() == Some("Number") {
            expecting_number = true;
        } else if expecting_number && node.has_tag_name("integer") {
            let txt = node.text().unwrap_or("").trim();
            return txt
                .parse::<i64>()
                .map_err(|e| format!("Invalid usbmuxd Result Number '{txt}': {e}"));
        }
    }
    Err("Missing Result Number in usbmuxd plist".into())
}

/// Probe descriptor & event queued inside `zeus-stub` for remote retrieval via `qZeus.ProbeDrain`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StubProbeInstall {
    pub hook_id: u32,
    pub address: u64,
    pub symbol: String,
    pub mode: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StubProbeEvent {
    pub hook_id: u32,
    pub pc: u64,
    pub indirect_target: Option<u64>,
    pub args: Vec<u64>,
    pub ret_val: Option<u64>,
    pub note: String,
}

/// In-memory or bridged debuggee state exposed by [`ZeusStubServer`].
#[derive(Clone, Debug)]
pub struct StubTargetState {
    pub arch: String,
    pub target_xml: String,
    pub threads: Vec<u64>,
    pub selected_thread: u64,
    pub registers: Vec<u8>,
    pub memory: BTreeMap<u64, Vec<u8>>,
    pub breakpoints: Vec<(u8, u64, u8)>,
    pub installed_probes: Vec<StubProbeInstall>,
    pub probe_events: VecDeque<StubProbeEvent>,
    pub modules: Vec<NativeModuleInfo>,
    pub step_stride: u64,
    pub pc_offset: usize,
    pub last_stop_reply: String,
}

impl StubTargetState {
    /// Construct a default 64-bit ARM64 or x86_64 loopback target state with synthetic registers & code page.
    pub fn demo(arch: &str, entry_pc: u64, code: Vec<u8>) -> Self {
        let (target_xml, reg_size, pc_offset) = if arch.eq_ignore_ascii_case("arm64") {
            (
                "<target version=\"1.0\"><architecture>aarch64</architecture><feature name=\"org.gnu.gdb.aarch64.core\"><reg name=\"x0\" bitsize=\"64\"/><reg name=\"x1\" bitsize=\"64\"/><reg name=\"sp\" bitsize=\"64\"/><reg name=\"pc\" bitsize=\"64\"/></feature></target>".to_owned(),
                32usize,
                24usize,
            )
        } else {
            (
                "<target version=\"1.0\"><architecture>i386:x86-64</architecture><feature name=\"org.gnu.gdb.i386.core\"><reg name=\"rax\" bitsize=\"64\"/><reg name=\"rbx\" bitsize=\"64\"/><reg name=\"rsp\" bitsize=\"64\"/><reg name=\"rip\" bitsize=\"64\"/></feature></target>".to_owned(),
                32usize,
                24usize,
            )
        };
        let mut registers = vec![0u8; reg_size];
        registers[pc_offset..pc_offset + 8].copy_from_slice(&entry_pc.to_le_bytes());
        let mut memory = BTreeMap::new();
        memory.insert(entry_pc, code);
        Self {
            arch: arch.to_owned(),
            target_xml,
            threads: vec![1, 2],
            selected_thread: 1,
            registers,
            memory,
            breakpoints: Vec::new(),
            installed_probes: Vec::new(),
            probe_events: VecDeque::new(),
            modules: Vec::new(),
            step_stride: 4,
            pc_offset,
            last_stop_reply: "S05".to_owned(),
        }
    }

    fn read_mem(&self, addr: u64, len: usize) -> Option<Vec<u8>> {
        let mut out = Vec::with_capacity(len);
        for off in 0..len {
            let va = addr.wrapping_add(off as u64);
            let byte = self
                .memory
                .iter()
                .find(|&(&base, buf)| va >= base && (va - base) < buf.len() as u64)
                .map(|(&base, buf)| buf[(va - base) as usize])?;
            out.push(byte);
        }
        Some(out)
    }

    fn write_mem(&mut self, addr: u64, data: &[u8]) -> bool {
        for (i, &b) in data.iter().enumerate() {
            let va = addr.wrapping_add(i as u64);
            if let Some((&base, buf)) = self
                .memory
                .iter_mut()
                .find(|(base, buf)| va >= **base && (va - **base) < buf.len() as u64)
            {
                buf[(va - base) as usize] = b;
            } else {
                self.memory.entry(addr).or_default().push(b);
            }
        }
        true
    }

    fn current_pc(&self) -> u64 {
        self.registers
            .get(self.pc_offset..self.pc_offset + 8)
            .and_then(|s| s.try_into().ok())
            .map(u64::from_le_bytes)
            .unwrap_or(0)
    }

    fn set_pc(&mut self, pc: u64) {
        if let Some(slot) = self.registers.get_mut(self.pc_offset..self.pc_offset + 8) {
            slot.copy_from_slice(&pc.to_le_bytes());
        }
    }
}

/// Handle a single GDB RSP / `qZeus.*` payload against [`StubTargetState`].
pub fn handle_stub_packet(state: &mut StubTargetState, payload: &str) -> (String, bool) {
    if payload.starts_with("qSupported") {
        return (
            "PacketSize=20000;QStartNoAckMode+;qXfer:features:read+;swbreak+;hwbreak+;vContSupported+;zeus-probe+"
                .into(),
            false,
        );
    }
    if payload == "QStartNoAckMode" {
        return ("OK".into(), false);
    }
    if payload == "?" {
        return ("S05".into(), false);
    }
    if payload == "g" {
        return (hex_encode(&state.registers), false);
    }
    if let Some(hex) = payload.strip_prefix('G') {
        return match hex_decode(hex) {
            Ok(bytes) => {
                let take = bytes.len().min(state.registers.len());
                state.registers[..take].copy_from_slice(&bytes[..take]);
                ("OK".into(), false)
            }
            Err(_) => ("E01".into(), false),
        };
    }
    if let Some(rest) = payload.strip_prefix('m') {
        if let Some((a, l)) = rest.split_once(',')
            && let (Ok(addr), Ok(len)) = (u64::from_str_radix(a, 16), usize::from_str_radix(l, 16))
        {
            if let Some(bytes) = state.read_mem(addr, len.min(0x4000)) {
                return (hex_encode(&bytes), false);
            }
            return ("E0E".into(), false);
        }
        return ("E01".into(), false);
    }
    if let Some(rest) = payload.strip_prefix('M') {
        if let Some((head, hex)) = rest.split_once(':')
            && let Some((a, _)) = head.split_once(',')
            && let (Ok(addr), Ok(bytes)) = (u64::from_str_radix(a, 16), hex_decode(hex))
        {
            state.write_mem(addr, &bytes);
            return ("OK".into(), false);
        }
        return ("E01".into(), false);
    }
    if let Some(rest) = payload.strip_prefix('Z') {
        let parts: Vec<&str> = rest.split(',').collect();
        if parts.len() == 3
            && let (Ok(kind), Ok(addr), Ok(sz)) = (
                parts[0].parse::<u8>(),
                u64::from_str_radix(parts[1], 16),
                u8::from_str_radix(parts[2], 16),
            )
        {
            if !state.breakpoints.contains(&(kind, addr, sz)) {
                state.breakpoints.push((kind, addr, sz));
            }
            return ("OK".into(), false);
        }
        return ("E01".into(), false);
    }
    if let Some(rest) = payload.strip_prefix('z') {
        let parts: Vec<&str> = rest.split(',').collect();
        if parts.len() == 3
            && let (Ok(kind), Ok(addr), Ok(sz)) = (
                parts[0].parse::<u8>(),
                u64::from_str_radix(parts[1], 16),
                u8::from_str_radix(parts[2], 16),
            )
        {
            state.breakpoints.retain(|&bp| bp != (kind, addr, sz));
            return ("OK".into(), false);
        }
        return ("E01".into(), false);
    }
    if payload == "s" {
        let next = state.current_pc().wrapping_add(state.step_stride);
        state.set_pc(next);
        return ("T05thread:1;".into(), false);
    }
    if payload == "c" {
        let pc = state.current_pc();
        if let Some(&(_, bp_addr, _)) = state.breakpoints.iter().find(|&&(_, addr, _)| addr > pc) {
            state.set_pc(bp_addr);
        } else {
            state.set_pc(pc.wrapping_add(state.step_stride));
        }
        return ("T05thread:1;".into(), false);
    }
    if payload == "qfThreadInfo" {
        let list: Vec<String> = state.threads.iter().map(|t| format!("{t:x}")).collect();
        return (format!("m{}", list.join(",")), false);
    }
    if payload == "qsThreadInfo" {
        return ("l".into(), false);
    }
    if payload == "qOffsets" {
        return ("Text=0;Data=0;Bss=0".into(), false);
    }
    if payload == "qC" {
        return (format!("QC{:x}", state.selected_thread), false);
    }
    if let Some(tid_hex) = payload.strip_prefix('T') {
        if let Ok(t) = u64::from_str_radix(tid_hex, 16)
            && state.threads.contains(&t)
        {
            return ("OK".into(), false);
        }
        return ("E01".into(), false);
    }
    if let Some(tid) = payload
        .strip_prefix("Hg")
        .or_else(|| payload.strip_prefix("Hc"))
    {
        if let Ok(t) = u64::from_str_radix(tid, 16)
            && state.threads.contains(&t)
        {
            state.selected_thread = t;
            return ("OK".into(), false);
        }
        return ("E01".into(), false);
    }
    if let Some(rest) = payload.strip_prefix("qXfer:features:read:target.xml:") {
        if let Some((off_s, len_s)) = rest.split_once(',')
            && let (Ok(off), Ok(len)) = (
                usize::from_str_radix(off_s, 16),
                usize::from_str_radix(len_s, 16),
            )
        {
            let bytes = state.target_xml.as_bytes();
            if off >= bytes.len() {
                return ("l".into(), false);
            }
            let end = (off + len).min(bytes.len());
            let prefix = if end == bytes.len() { 'l' } else { 'm' };
            return (
                format!("{prefix}{}", String::from_utf8_lossy(&bytes[off..end])),
                false,
            );
        }
        return ("E01".into(), false);
    }
    if payload == "qZeus.Info" {
        let info = serde_json::json!({
            "stub": "zeus-stub",
            "version": env!("CARGO_PKG_VERSION"),
            "arch": state.arch,
            "mode": "emulated",
            "threads": state.threads.len(),
            "modules": state.modules.len(),
            "installed_probes": state.installed_probes.len(),
            "queued_events": state.probe_events.len(),
        });
        return (info.to_string(), false);
    }
    if payload == "qZeus.Modules" {
        let json = serde_json::to_string(&state.modules).unwrap_or_else(|_| "[]".into());
        return (json, false);
    }
    if let Some(shm_path) = payload.strip_prefix("qZeus.ProbeIngest:") {
        let raw = match std::fs::read(shm_path.trim()) {
            Ok(b) => b,
            Err(e) => return (format!("E_IO:{e}"), false),
        };
        let snap = match decode_probe_ring(&raw) {
            Ok(s) => s,
            Err(e) => return (format!("E_RING:{e}"), false),
        };
        let mut count = 0usize;
        for ev in snap.events {
            state.probe_events.push_back(StubProbeEvent {
                hook_id: ev.hook_id,
                pc: ev.pc,
                indirect_target: (ev.indirect_target != 0).then_some(ev.indirect_target),
                args: ev.args.to_vec(),
                ret_val: (ev.ret_val != 0).then_some(ev.ret_val),
                note: String::from_utf8_lossy(&ev.payload).into_owned(),
            });
            count += 1;
        }
        return (format!("OK:{count}"), false);
    }
    if let Some(json_str) = payload.strip_prefix("qZeus.ProbeInstall:") {
        return match serde_json::from_str::<StubProbeInstall>(json_str) {
            Ok(inst) => {
                let pc = inst.address;
                let hook_id = inst.hook_id;
                let sym = inst.symbol.clone();
                state.installed_probes.push(inst);
                state.probe_events.push_back(StubProbeEvent {
                    hook_id,
                    pc,
                    indirect_target: None,
                    args: vec![1, 2],
                    ret_val: Some(0),
                    note: format!("armed {sym}"),
                });
                ("OK".into(), false)
            }
            Err(e) => (format!("E_JSON:{e}"), false),
        };
    }
    if payload == "qZeus.ProbeDrain" {
        let drained: Vec<StubProbeEvent> = state.probe_events.drain(..).collect();
        let json = serde_json::to_string(&drained).unwrap_or_else(|_| "[]".into());
        return (json, false);
    }
    if payload == "qZeus.RecordTtd" || payload.starts_with("qZeus.RecordTtd:") {
        let steps = payload
            .split_once(':')
            .and_then(|(_, s)| s.trim().parse::<usize>().ok())
            .unwrap_or(8)
            .clamp(1, 512);
        let mut events = Vec::with_capacity(steps);
        let mut pc = state.current_pc();
        let is_arm64 = state.arch.contains("arm64") || state.arch.contains("aarch64");
        let pc_reg = if is_arm64 { "pc" } else { "rip" };
        let stride = state.step_stride.max(1);
        for seq in 0..steps as u64 {
            let next_pc = pc.wrapping_add(stride);
            let mut reg_deltas = BTreeMap::new();
            reg_deltas.insert(pc_reg.to_owned(), (pc, next_pc));
            events.push(StubTtdStepEvent {
                seq,
                tid: state.selected_thread,
                pc,
                reg_deltas,
                mem_writes: Vec::new(),
                mem_reads: Vec::new(),
                indirect_target: None,
                note: Some("emulated-stub-ttd".to_owned()),
            });
            pc = next_pc;
        }
        state.set_pc(pc);
        let trace = StubTtdTrace {
            trace_id: "stub-ttd".to_owned(),
            architecture: if is_arm64 {
                "Arm64".to_owned()
            } else {
                "X86_64".to_owned()
            },
            initial_regs: BTreeMap::new(),
            initial_memory: BTreeMap::new(),
            events,
        };
        return match serde_json::to_string(&trace) {
            Ok(j) => (j, false),
            Err(_) => ("E05".into(), false),
        };
    }
    if payload == "D" {
        return ("OK".into(), true);
    }
    (String::new(), false)
}

/// Pure-Rust TCP `zeus-stub` debug + probe server (for local loopback, ADB forward, or `usbmuxd`).
pub struct ZeusStubServer {
    pub addr: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<std::thread::JoinHandle<()>>,
}

impl ZeusStubServer {
    pub fn spawn(bind_addr: &str, state: StubTargetState) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("zeus-stub bind {bind_addr} failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;
        let _ = listener.set_nonblocking(true);
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let shared_state = Arc::new(Mutex::new(state));

        let handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let st = Arc::clone(&shared_state);
                        let stop_conn = Arc::clone(&stop_bg);
                        std::thread::spawn(move || serve_stub_client(stream, st, stop_conn));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    /// Spawn a live-process RSP + `zeus-probe` bridge attached to a consent-gated [`NativeProcessHandle`].
    pub fn spawn_live(bind_addr: &str, handle: NativeProcessHandle) -> Result<Self, String> {
        let listener = TcpListener::bind(bind_addr)
            .map_err(|e| format!("zeus-stub live bind {bind_addr} failed: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("local_addr failed: {e}"))?;
        let _ = listener.set_nonblocking(true);

        let arch = if cfg!(target_arch = "aarch64") {
            "arm64"
        } else {
            "x86_64"
        };
        let mut state = StubTargetState::demo(arch, 0, Vec::new());
        state.last_stop_reply = handle.last_stop_status().to_rsp_packet();
        let (full_xml, pc_off) = live_target_xml(arch);
        state.target_xml = full_xml;
        state.pc_offset = pc_off;
        if let Ok(tids) = handle.threads() {
            state.threads = tids.into_iter().map(u64::from).collect();
            if let Some(&first) = state.threads.first() {
                state.selected_thread = first;
            }
        }
        if let Ok(mods) = handle.enumerate_modules() {
            state.modules = mods;
        }
        if let Ok(regs) = handle.read_registers() {
            state.registers = pack_live_stub_registers(arch, &regs.registers, regs.pc);
        }

        let live = Arc::new(Mutex::new((handle, state)));
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        let thread_handle = std::thread::spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let ctx = Arc::clone(&live);
                        let stop_conn = Arc::clone(&stop_bg);
                        std::thread::spawn(move || serve_live_stub_client(stream, ctx, stop_conn));
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(5));
                    }
                    Err(_) => break,
                }
            }
        });

        Ok(Self {
            addr,
            stop,
            handle: Some(thread_handle),
        })
    }

    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

impl Drop for ZeusStubServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(h) = self.handle.take() {
            let _ = h.join();
        }
    }
}

fn serve_stub_client(
    mut stream: TcpStream,
    state: Arc<Mutex<StubTargetState>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut no_ack = false;
    while !stop.load(Ordering::Relaxed) {
        let mut b = [0u8; 1];
        match stream.read_exact(&mut b) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
        if b[0] == 0x03 {
            let pkt = encode_packet("S02");
            let _ = stream.write_all(&pkt);
            let _ = stream.flush();
            continue;
        }
        if b[0] != b'$' {
            continue;
        }
        let mut raw = vec![b'$'];
        loop {
            if stream.read_exact(&mut b).is_err() {
                return;
            }
            raw.push(b[0]);
            if b[0] == b'#' {
                break;
            }
            if raw.len() > 2 * 1024 * 1024 {
                return;
            }
        }
        let mut csum = [0u8; 2];
        if stream.read_exact(&mut csum).is_err() {
            return;
        }
        raw.extend_from_slice(&csum);
        let Ok(payload) = decode_packet(&raw) else {
            if !no_ack {
                let _ = stream.write_all(b"-");
            }
            continue;
        };
        if !no_ack {
            let _ = stream.write_all(b"+");
        }
        let (reply, should_close) = {
            let mut guard = state.lock().unwrap_or_else(|e| e.into_inner());
            handle_stub_packet(&mut guard, &payload)
        };
        if payload == "QStartNoAckMode" && reply == "OK" {
            no_ack = true;
        }
        let pkt = encode_packet(&reply);
        if stream.write_all(&pkt).is_err() {
            break;
        }
        let _ = stream.flush();
        if should_close {
            break;
        }
    }
    let _ = checksum(b"");
}

fn live_reg_names(arch: &str) -> Vec<String> {
    if arch.eq_ignore_ascii_case("arm64") {
        let mut names: Vec<String> = (0..=30).map(|i| format!("x{i}")).collect();
        names.push("sp".into());
        names.push("pc".into());
        names.push("cpsr".into());
        names
    } else {
        vec![
            "rax", "rbx", "rcx", "rdx", "rsi", "rdi", "rbp", "rsp", "r8", "r9", "r10", "r11",
            "r12", "r13", "r14", "r15", "rip", "eflags",
        ]
        .into_iter()
        .map(str::to_owned)
        .collect()
    }
}

fn live_target_xml(arch: &str) -> (String, usize) {
    let names = live_reg_names(arch);
    let (xml_arch, feature, pc_name) = if arch.eq_ignore_ascii_case("arm64") {
        ("aarch64", "org.gnu.gdb.aarch64.core", "pc")
    } else {
        ("i386:x86-64", "org.gnu.gdb.i386.core", "rip")
    };
    let pc_idx = names.iter().position(|n| n == pc_name).unwrap_or(0);
    let regs_xml: String = names
        .iter()
        .map(|n| format!("<reg name=\"{n}\" bitsize=\"64\"/>"))
        .collect();
    (
        format!(
            "<target version=\"1.0\"><architecture>{xml_arch}</architecture><feature name=\"{feature}\">{regs_xml}</feature></target>"
        ),
        pc_idx * 8,
    )
}

fn pack_live_stub_registers(arch: &str, regs: &BTreeMap<String, u64>, pc: u64) -> Vec<u8> {
    let names = live_reg_names(arch);
    let pc_name = if arch.eq_ignore_ascii_case("arm64") {
        "pc"
    } else {
        "rip"
    };
    let mut out = Vec::with_capacity(names.len() * 8);
    for name in &names {
        let val = if name == pc_name {
            regs.get(name).copied().unwrap_or(pc)
        } else {
            regs.get(name).copied().unwrap_or(0)
        };
        out.extend_from_slice(&val.to_le_bytes());
    }
    out
}

fn handle_live_stub_packet(
    proc_handle: &mut NativeProcessHandle,
    state: &mut StubTargetState,
    payload: &str,
) -> (String, bool) {
    let log_err = |op: &str, e: &str| {
        eprintln!("zeus-stub live RSP error ({op}): {e}");
    };
    if payload == "?" {
        return (state.last_stop_reply.clone(), false);
    }
    if payload == "k" {
        return match proc_handle.kill() {
            Ok(stop) => {
                state.last_stop_reply = stop.to_rsp_packet();
                ("OK".into(), true)
            }
            Err(e) => {
                log_err("k", &e);
                ("E05".into(), true)
            }
        };
    }
    if payload == "D" {
        if let Err(e) = proc_handle.detach_in_place() {
            log_err("D", &e);
            return ("E05".into(), true);
        }
        return ("OK".into(), true);
    }
    if let Some(tid_hex) = payload
        .strip_prefix("Hg")
        .or_else(|| payload.strip_prefix("Hc"))
    {
        if let Ok(tid) = i64::from_str_radix(tid_hex, 16)
            && tid > 0
        {
            state.selected_thread = tid as u64;
            if let Ok(regs) = proc_handle.read_registers_for_thread(u32::try_from(tid).ok()) {
                state.registers = pack_live_stub_registers(&state.arch, &regs.registers, regs.pc);
            }
        }
        return ("OK".into(), false);
    }
    if payload == "g" {
        let tid = u32::try_from(state.selected_thread)
            .ok()
            .filter(|&t| t != 0);
        if let Ok(regs) = proc_handle.read_registers_for_thread(tid) {
            state.registers = pack_live_stub_registers(&state.arch, &regs.registers, regs.pc);
        }
        return (hex_encode(&state.registers), false);
    }
    if payload == "qfThreadInfo" {
        if let Ok(tids) = proc_handle.threads() {
            state.threads = tids.into_iter().map(u64::from).collect();
        }
        let ids: Vec<String> = state.threads.iter().map(|t| format!("{t:x}")).collect();
        return (format!("m{}", ids.join(",")), false);
    }
    if payload == "qOffsets" {
        return ("Text=0;Data=0;Bss=0".into(), false);
    }
    if payload == "qC" {
        let tid = proc_handle.stopped_thread_id();
        state.selected_thread = u64::from(tid);
        return (format!("QC{:x}", state.selected_thread), false);
    }
    if let Some(tid_hex) = payload.strip_prefix('T') {
        if let Ok(tids) = proc_handle.threads() {
            state.threads = tids.into_iter().map(u64::from).collect();
        }
        if let Ok(t) = u64::from_str_radix(tid_hex, 16)
            && state.threads.contains(&t)
        {
            return ("OK".into(), false);
        }
        return ("E01".into(), false);
    }
    if let Some(rest) = payload.strip_prefix('m')
        && let Some((addr_s, len_s)) = rest.split_once(',')
        && let (Ok(addr), Ok(len)) = (
            u64::from_str_radix(addr_s, 16),
            usize::from_str_radix(len_s, 16),
        )
    {
        return match proc_handle.read_memory(addr, len.min(65536)) {
            Ok(bytes) => (hex_encode(&bytes), false),
            Err(e) => {
                log_err(payload, &e);
                ("E05".into(), false)
            }
        };
    }
    if let Some(rest) = payload.strip_prefix('M')
        && let Some((hdr, data_hex)) = rest.split_once(':')
        && let Some((addr_s, _)) = hdr.split_once(',')
        && let (Ok(addr), Ok(bytes)) = (u64::from_str_radix(addr_s, 16), hex_decode(data_hex))
    {
        return match proc_handle.write_memory(addr, &bytes) {
            Ok(()) => ("OK".into(), false),
            Err(e) => {
                log_err(payload, &e);
                ("E05".into(), false)
            }
        };
    }
    if let Some(rest) = payload.strip_prefix('Z') {
        let parts: Vec<&str> = rest.split(',').collect();
        if parts.len() >= 2
            && let (Ok(tp), Ok(addr)) = (parts[0].parse::<u8>(), u64::from_str_radix(parts[1], 16))
        {
            if tp == 0 {
                return match proc_handle.set_software_breakpoint(addr) {
                    Ok(()) => ("OK".into(), false),
                    Err(e) => {
                        log_err(payload, &e);
                        ("E05".into(), false)
                    }
                };
            }
            if (1..=4).contains(&tp) {
                let kind = match tp {
                    2 => BreakpointKind::WatchWrite,
                    3 | 4 => BreakpointKind::WatchRead,
                    _ => BreakpointKind::HardwareExec,
                };
                let sz = parts
                    .get(2)
                    .and_then(|s| u8::from_str_radix(s, 16).ok())
                    .unwrap_or(4)
                    .max(1);
                let used: Vec<u8> = state
                    .breakpoints
                    .iter()
                    .filter(|(bt, _, _)| (1..=4).contains(bt))
                    .map(|(_, _, sl)| *sl)
                    .collect();
                let Some(slot) = (0u8..4).find(|s| !used.contains(s)) else {
                    return ("E0E".into(), false);
                };
                return match proc_handle.set_hardware_breakpoint(slot, addr, kind, sz) {
                    Ok(()) => {
                        state.breakpoints.push((tp, addr, slot));
                        ("OK".into(), false)
                    }
                    Err(e) => {
                        log_err(payload, &e);
                        ("E05".into(), false)
                    }
                };
            }
        }
        return ("E01".into(), false);
    }
    if let Some(rest) = payload.strip_prefix('z') {
        let parts: Vec<&str> = rest.split(',').collect();
        if parts.len() >= 2
            && let (Ok(tp), Ok(addr)) = (parts[0].parse::<u8>(), u64::from_str_radix(parts[1], 16))
        {
            if tp == 0 {
                return match proc_handle.remove_software_breakpoint(addr) {
                    Ok(()) => ("OK".into(), false),
                    Err(e) => {
                        log_err(payload, &e);
                        ("E05".into(), false)
                    }
                };
            }
            if (1..=4).contains(&tp) {
                if let Some(pos) = state
                    .breakpoints
                    .iter()
                    .position(|&(bt, a, _)| bt == tp && a == addr)
                {
                    let slot = state.breakpoints[pos].2;
                    return match proc_handle.remove_hardware_breakpoint(slot) {
                        Ok(()) => {
                            state.breakpoints.remove(pos);
                            ("OK".into(), false)
                        }
                        Err(e) => {
                            log_err(payload, &e);
                            ("E05".into(), false)
                        }
                    };
                }
                return ("OK".into(), false);
            }
        }
        return ("E01".into(), false);
    }
    if payload == "vCont?" {
        return ("vCont;c;C;s;S".into(), false);
    }
    if payload == "s" || payload.starts_with("vCont;s") {
        return match proc_handle.single_step_with_status() {
            Ok((regs_opt, stop)) => {
                state.selected_thread = u64::from(proc_handle.stopped_thread_id());
                if let Ok(tids) = proc_handle.threads() {
                    state.threads = tids.into_iter().map(u64::from).collect();
                }
                if let Some(regs) = regs_opt {
                    state.registers =
                        pack_live_stub_registers(&state.arch, &regs.registers, regs.pc);
                }
                let pkt = stop.to_rsp_packet();
                state.last_stop_reply = pkt.clone();
                (pkt, false)
            }
            Err(e) => {
                log_err(payload, &e);
                ("E05".into(), false)
            }
        };
    }
    if payload == "c" || payload.starts_with("vCont;c") {
        return match proc_handle.continue_and_wait() {
            Ok((regs_opt, stop)) => {
                state.selected_thread = u64::from(proc_handle.stopped_thread_id());
                if let Ok(tids) = proc_handle.threads() {
                    state.threads = tids.into_iter().map(u64::from).collect();
                }
                if let Some(regs) = regs_opt {
                    state.registers =
                        pack_live_stub_registers(&state.arch, &regs.registers, regs.pc);
                }
                let pkt = stop.to_rsp_packet();
                state.last_stop_reply = pkt.clone();
                (pkt, false)
            }
            Err(e) => {
                log_err(payload, &e);
                ("E05".into(), false)
            }
        };
    }
    if payload == "qZeus.RecordTtd" || payload.starts_with("qZeus.RecordTtd:") {
        let steps = payload
            .split_once(':')
            .and_then(|(_, s)| s.trim().parse::<usize>().ok())
            .unwrap_or(8)
            .clamp(1, 512);
        return match proc_handle.record_ttd_steps_raw(steps, &[], "live-stub-ttd") {
            Ok(trace) => {
                if let Some(last) = trace.events.last() {
                    let mut regs_map = trace.initial_regs.clone();
                    for ev in &trace.events {
                        for (k, &(_, new_v)) in &ev.reg_deltas {
                            regs_map.insert(k.clone(), new_v);
                        }
                    }
                    state.registers = pack_live_stub_registers(&state.arch, &regs_map, last.pc);
                }
                match serde_json::to_string(&trace) {
                    Ok(j) => (j, false),
                    Err(_) => ("E05".into(), false),
                }
            }
            Err(e) => {
                log_err(payload, &e);
                ("E05".into(), false)
            }
        };
    }
    if payload == "qZeus.Info" {
        let info = serde_json::json!({
            "stub": "zeus-stub",
            "version": env!("CARGO_PKG_VERSION"),
            "arch": state.arch,
            "mode": "native",
            "pid": proc_handle.pid(),
            "threads": state.threads.len(),
            "modules": state.modules.len(),
            "installed_probes": state.installed_probes.len(),
            "queued_events": state.probe_events.len(),
        });
        return (info.to_string(), false);
    }
    if payload == "qZeus.Modules"
        && let Ok(mods) = proc_handle.enumerate_modules()
    {
        state.modules = mods;
    }
    handle_stub_packet(state, payload)
}

fn serve_live_stub_client(
    mut stream: TcpStream,
    live: Arc<Mutex<(NativeProcessHandle, StubTargetState)>>,
    stop: Arc<AtomicBool>,
) {
    let _ = stream.set_read_timeout(Some(Duration::from_millis(500)));
    let mut no_ack = false;
    while !stop.load(Ordering::Relaxed) {
        let mut b = [0u8; 1];
        match stream.read_exact(&mut b) {
            Ok(()) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                continue;
            }
            Err(_) => break,
        }
        if b[0] == 0x03 {
            let pkt = encode_packet("S02");
            let _ = stream.write_all(&pkt);
            let _ = stream.flush();
            continue;
        }
        if b[0] != b'$' {
            continue;
        }
        let mut raw = vec![b'$'];
        loop {
            if stream.read_exact(&mut b).is_err() {
                return;
            }
            raw.push(b[0]);
            if b[0] == b'#' || raw.len() > 2 * 1024 * 1024 {
                break;
            }
        }
        if raw.last().copied() != Some(b'#') {
            return;
        }
        let mut csum = [0u8; 2];
        if stream.read_exact(&mut csum).is_err() {
            return;
        }
        raw.extend_from_slice(&csum);
        let Ok(payload) = decode_packet(&raw) else {
            if !no_ack {
                let _ = stream.write_all(b"-");
            }
            continue;
        };
        if !no_ack {
            let _ = stream.write_all(b"+");
        }
        let (reply, should_close) = {
            let mut guard = live.lock().unwrap_or_else(|e| e.into_inner());
            let (ref mut proc_handle, ref mut state) = *guard;
            handle_live_stub_packet(proc_handle, state, &payload)
        };
        if payload == "QStartNoAckMode" && reply == "OK" {
            no_ack = true;
        }
        let pkt = encode_packet(&reply);
        if stream.write_all(&pkt).is_err() {
            break;
        }
        let _ = stream.flush();
        if should_close {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gdb_rsp::{GdbRspClient, decode_g_packet_endian, parse_target_xml_registers};

    #[test]
    fn adb_and_usbmuxd_codecs_round_trip() {
        let pkt = encode_adb_packet("host:version");
        assert_eq!(&pkt, b"000chost:version");
        assert_eq!(
            adb_forward_command(Some("emulator-5554"), 23456, "localabstract:zeus_stub"),
            "host-serial:emulator-5554:forward:tcp:23456;localabstract:zeus_stub"
        );

        let mux = encode_usbmuxd_plist_packet(7, "Connect", Some(3), Some(23456));
        let (hdr, xml) = decode_usbmuxd_packet(&mux).unwrap();
        assert_eq!(hdr.tag, 7);
        assert_eq!(hdr.message, UsbmuxHeader::MSG_PLIST);
        assert!(xml.contains("<key>MessageType</key><string>Connect</string>"));
        assert!(xml.contains("<key>DeviceID</key><integer>3</integer>"));

        let res_plist = "<?xml version=\"1.0\"?><plist version=\"1.0\"><dict><key>MessageType</key><string>Result</string><key>Number</key><integer>0</integer></dict></plist>";
        assert_eq!(parse_usbmuxd_result_code(res_plist).unwrap(), 0);
    }

    #[test]
    fn zeus_stub_server_handles_rsp_and_probe_extensions_in_memory_and_loopback() {
        let mut st = StubTargetState::demo(
            "arm64",
            0x40_1000,
            vec![0x00, 0x00, 0x80, 0xD2, 0xC0, 0x03, 0x5F, 0xD6],
        );
        let (sup, _) = handle_stub_packet(&mut st, "qSupported");
        assert!(sup.contains("zeus-probe+"));
        let (info_s, _) = handle_stub_packet(&mut st, "qZeus.Info");
        let info: serde_json::Value = serde_json::from_str(&info_s).unwrap();
        assert_eq!(info["stub"], "zeus-stub");
        assert_eq!(
            handle_stub_packet(
                &mut st,
                r#"qZeus.ProbeInstall:{"hook_id":1,"address":4198400,"symbol":"decrypt","mode":"hwbp"}"#
            ).0,
            "OK"
        );
        let (drained, _) = handle_stub_packet(&mut st, "qZeus.ProbeDrain");
        let evs: Vec<StubProbeEvent> = serde_json::from_str(&drained).unwrap();
        assert_eq!(evs.len(), 1);
        assert_eq!(evs[0].hook_id, 1);

        // Live loopback TCP server test (gracefully skipped if sandbox forbids bind)
        if let Ok(srv) = ZeusStubServer::spawn("127.0.0.1:0", st) {
            let mut client = GdbRspClient::connect(srv.addr, Duration::from_secs(2)).unwrap();
            assert!(client.query_supported().unwrap().contains("zeus-probe+"));
            let xml = client.read_target_xml().unwrap();
            let layout = parse_target_xml_registers(&xml).unwrap();
            let regs = decode_g_packet_endian(&client.read_registers().unwrap(), &layout, false);
            assert_eq!(regs.pc, 0x40_1000);
            client.single_step().unwrap();
            let regs2 = decode_g_packet_endian(&client.read_registers().unwrap(), &layout, false);
            assert_eq!(regs2.pc, 0x40_1004);
            let qinfo = client.command("qZeus.Info").unwrap();
            assert!(qinfo.contains("\"zeus-stub\""));
            client.detach().unwrap();
            srv.stop();
        }
    }

    #[cfg(all(target_os = "linux", target_arch = "x86_64"))]
    #[test]
    fn linux_live_rsp_ptrace_runs_on_dedicated_tracer_thread() {
        let handle = match NativeProcessHandle::spawn_traced("/bin/true", &[], true) {
            Ok(h) => h,
            Err(_) => return,
        };
        let pid = handle.pid();
        let Ok(srv) = ZeusStubServer::spawn_live("127.0.0.1:0", handle) else {
            return;
        };
        let mut client = GdbRspClient::connect(srv.addr, Duration::from_secs(3)).unwrap();
        let stop0 = client.command("?").unwrap();
        assert_eq!(stop0, "S05", "expected initial SIGTRAP stop, got {stop0}");

        let reg_bytes = client.read_registers().unwrap();
        assert!(reg_bytes.len() >= 17 * 8);
        let rip0 = u64::from_le_bytes(reg_bytes[16 * 8..17 * 8].try_into().unwrap());
        assert_ne!(rip0, 0);

        let mem = client.read_memory(rip0, 16).unwrap();
        assert_eq!(mem.len(), 16);

        let step_stop = client.command("s").unwrap();
        assert_eq!(
            step_stop, "S05",
            "expected SIGTRAP after step, got {step_stop}"
        );
        let reg_bytes2 = client.read_registers().unwrap();
        let rip1 = u64::from_le_bytes(reg_bytes2[16 * 8..17 * 8].try_into().unwrap());
        assert_ne!(rip1, rip0, "single_step should advance rip");

        // Set and remove software breakpoint at rip1 on a second connection.
        drop(client);
        let mut client2 = GdbRspClient::connect(srv.addr, Duration::from_secs(3)).unwrap();
        assert_eq!(client2.command(&format!("Z0,{rip1:x},1")).unwrap(), "OK");
        assert_eq!(client2.command(&format!("z0,{rip1:x},1")).unwrap(), "OK");
        assert_eq!(client2.command("k").unwrap(), "OK");
        drop(client2);
        srv.stop();

        // Confirm child is reaped (no zombie in /proc/<pid>/stat).
        let stat_path = format!("/proc/{pid}/stat");
        if let Ok(stat) = std::fs::read_to_string(&stat_path) {
            assert!(
                !stat.contains(") Z "),
                "tracee PID {pid} left as zombie: {stat}"
            );
        }
    }

    #[test]
    fn multithread_rsp_queries_report_threads_alive_and_offsets() {
        let mut state = StubTargetState::demo("x86_64", 0x40_1000, vec![0x90, 0xC3]);
        state.threads = vec![100, 101, 102];
        assert_eq!(
            handle_stub_packet(&mut state, "qfThreadInfo").0,
            "m64,65,66"
        );
        assert_eq!(handle_stub_packet(&mut state, "qsThreadInfo").0, "l");
        assert_eq!(handle_stub_packet(&mut state, "T65").0, "OK");
        assert_eq!(handle_stub_packet(&mut state, "T999").0, "E01");
        assert_eq!(
            handle_stub_packet(&mut state, "qOffsets").0,
            "Text=0;Data=0;Bss=0"
        );
        assert_eq!(handle_stub_packet(&mut state, "Hg66").0, "OK");
        assert_eq!(handle_stub_packet(&mut state, "qC").0, "QC66");
    }
}
