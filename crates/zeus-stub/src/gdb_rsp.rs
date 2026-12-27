#![forbid(unsafe_code)]
//! 100% Pure-Rust GDB Remote Serial Protocol (RSP) Client.
//!
//! Connects directly to QEMU (`-s -S`), OpenOCD JTAG/SWD hardware probes, `gdbserver`,
//! and kernel debug stubs over TCP without shelling out to external `gdb` or `lldb`.

use crate::types::{BreakpointKind, CpuState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum StopReply {
    Signal { signal: u8, detail: String },
    Exited(u8),
    Terminated(u8),
    Raw(String),
}

/// Compute GDB RSP 8-bit modulo-256 packet checksum.
pub fn checksum(payload: &[u8]) -> u8 {
    payload.iter().fold(0u8, |acc, &b| acc.wrapping_add(b))
}

/// Frame a payload as `$payload#cc` with binary escaping where required.
pub fn encode_packet(payload: &str) -> Vec<u8> {
    let mut escaped = Vec::with_capacity(payload.len() + 4);
    for &b in payload.as_bytes() {
        if matches!(b, b'$' | b'#' | b'}' | b'*') {
            escaped.push(b'}');
            escaped.push(b ^ 0x20);
        } else {
            escaped.push(b);
        }
    }
    let csum = checksum(&escaped);
    let mut frame = Vec::with_capacity(escaped.len() + 4);
    frame.push(b'$');
    frame.extend_from_slice(&escaped);
    frame.push(b'#');
    frame.extend_from_slice(format!("{csum:02x}").as_bytes());
    frame
}

/// Decode a raw framed `$...#cc` packet, validating checksum and expanding RSP RLE (`*`).
pub fn decode_packet(raw: &[u8]) -> Result<String, String> {
    let start = raw
        .iter()
        .position(|&b| b == b'$')
        .ok_or("Missing '$' start marker in RSP packet")?;
    let hash_rel = raw[start + 1..]
        .iter()
        .position(|&b| b == b'#')
        .ok_or("Missing '#' checksum marker in RSP packet")?;
    let hash_pos = start + 1 + hash_rel;
    if hash_pos + 2 >= raw.len() {
        return Err("Truncated RSP checksum".into());
    }
    let body = &raw[start + 1..hash_pos];
    let csum_hex = std::str::from_utf8(&raw[hash_pos + 1..hash_pos + 3])
        .map_err(|_| "Non-ASCII RSP checksum")?;
    let expected = u8::from_str_radix(csum_hex, 16).map_err(|_| "Invalid hex RSP checksum")?;
    let actual = checksum(body);
    if actual != expected {
        return Err(format!(
            "RSP checksum mismatch: expected 0x{expected:02x}, got 0x{actual:02x}"
        ));
    }
    Ok(expand_rle_and_unescape(body))
}

fn expand_rle_and_unescape(body: &[u8]) -> String {
    let mut out = Vec::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        match body[i] {
            b'}' if i + 1 < body.len() => {
                out.push(body[i + 1] ^ 0x20);
                i += 2;
            }
            b'*' if i + 1 < body.len() && !out.is_empty() => {
                let repeat = body[i + 1].saturating_sub(29) as usize;
                let prev = *out.last().unwrap();
                for _ in 0..repeat {
                    out.push(prev);
                }
                i += 2;
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

pub fn hex_encode(bytes: &[u8]) -> String {
    let mut s = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        use std::fmt::Write as _;
        let _ = write!(s, "{b:02x}");
    }
    s
}

pub fn hex_decode(hex: &str) -> Result<Vec<u8>, String> {
    let clean = hex.trim();
    if !clean.len().is_multiple_of(2) {
        return Err("Odd-length hex string".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "Invalid UTF-8 in hex")?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'"))?;
        out.push(b);
    }
    Ok(out)
}

pub fn parse_stop_reply(reply: &str) -> StopReply {
    let bytes = reply.as_bytes();
    if bytes.len() >= 3 {
        let code = u8::from_str_radix(&reply[1..3], 16).unwrap_or(0);
        match bytes[0] {
            b'S' | b'T' => {
                return StopReply::Signal {
                    signal: code,
                    detail: reply[3..].to_owned(),
                };
            }
            b'W' => return StopReply::Exited(code),
            b'X' => return StopReply::Terminated(code),
            _ => {}
        }
    }
    StopReply::Raw(reply.to_owned())
}

pub struct GdbRspClient {
    stream: TcpStream,
    no_ack_mode: bool,
}

impl GdbRspClient {
    pub fn connect(addr: impl ToSocketAddrs, timeout: Duration) -> Result<Self, String> {
        let stream =
            TcpStream::connect(addr).map_err(|e| format!("GDB RSP connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
        Ok(Self {
            stream,
            no_ack_mode: false,
        })
    }

    pub fn command(&mut self, payload: &str) -> Result<String, String> {
        let frame = encode_packet(payload);
        for _attempt in 0..3 {
            self.stream
                .write_all(&frame)
                .map_err(|e| format!("RSP write failed: {e}"))?;
            self.stream
                .flush()
                .map_err(|e| format!("RSP flush failed: {e}"))?;

            if !self.no_ack_mode {
                let mut ack = [0u8; 1];
                self.stream
                    .read_exact(&mut ack)
                    .map_err(|e| format!("RSP ACK read failed: {e}"))?;
                if ack[0] == b'-' {
                    continue;
                }
            }
            return self.read_packet();
        }
        Err("RSP stub rejected packet after 3 retries".into())
    }

    fn read_packet(&mut self) -> Result<String, String> {
        let mut raw = Vec::with_capacity(256);
        let mut byte = [0u8; 1];
        // Synchronize on '$'
        loop {
            self.stream
                .read_exact(&mut byte)
                .map_err(|e| format!("RSP read failed: {e}"))?;
            if byte[0] == b'$' {
                raw.push(b'$');
                break;
            }
        }
        // Read until '#'
        loop {
            self.stream
                .read_exact(&mut byte)
                .map_err(|e| format!("RSP read body failed: {e}"))?;
            raw.push(byte[0]);
            if byte[0] == b'#' {
                break;
            }
            if raw.len() > 2 * 1024 * 1024 {
                return Err("RSP packet exceeded 2 MiB safety cap".into());
            }
        }
        // Read 2 checksum bytes
        let mut csum = [0u8; 2];
        self.stream
            .read_exact(&mut csum)
            .map_err(|e| format!("RSP read checksum failed: {e}"))?;
        raw.extend_from_slice(&csum);

        let decoded = decode_packet(&raw)?;
        if !self.no_ack_mode {
            let _ = self.stream.write_all(b"+");
        }
        Ok(decoded)
    }

    pub fn query_supported(&mut self) -> Result<String, String> {
        let reply = self.command("qSupported:swbreak+;hwbreak+")?;
        if reply.contains("QStartNoAckMode+")
            && self.command("QStartNoAckMode").as_deref() == Ok("OK")
        {
            self.no_ack_mode = true;
        }
        Ok(reply)
    }

    pub fn read_registers(&mut self) -> Result<Vec<u8>, String> {
        let reply = self.command("g")?;
        if reply.starts_with('E') {
            return Err(format!("Stub register read error: {reply}"));
        }
        hex_decode(&reply)
    }

    pub fn write_registers(&mut self, reg_bytes: &[u8]) -> Result<(), String> {
        let cmd = format!("G{}", hex_encode(reg_bytes));
        let reply = self.command(&cmd)?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("Stub register write failed: {reply}"))
        }
    }

    pub fn read_memory(&mut self, address: u64, length: usize) -> Result<Vec<u8>, String> {
        let cmd = format!("m{address:x},{length:x}");
        let reply = self.command(&cmd)?;
        if reply.starts_with('E') {
            return Err(format!("Stub memory read error at 0x{address:X}: {reply}"));
        }
        hex_decode(&reply)
    }

    pub fn write_memory(&mut self, address: u64, data: &[u8]) -> Result<(), String> {
        let cmd = format!("M{address:x},{:x}:{}", data.len(), hex_encode(data));
        let reply = self.command(&cmd)?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("Stub memory write error at 0x{address:X}: {reply}"))
        }
    }

    pub fn insert_breakpoint(
        &mut self,
        kind: BreakpointKind,
        address: u64,
        size_bytes: u8,
    ) -> Result<(), String> {
        let z_type = match kind {
            BreakpointKind::Software => 0,
            BreakpointKind::HardwareExec => 1,
            BreakpointKind::WatchWrite => 2,
            BreakpointKind::WatchRead => 3,
        };
        let cmd = format!("Z{z_type},{address:x},{size_bytes:x}");
        let reply = self.command(&cmd)?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("Stub rejected breakpoint: {reply}"))
        }
    }

    pub fn remove_breakpoint(
        &mut self,
        kind: BreakpointKind,
        address: u64,
        size_bytes: u8,
    ) -> Result<(), String> {
        let z_type = match kind {
            BreakpointKind::Software => 0,
            BreakpointKind::HardwareExec => 1,
            BreakpointKind::WatchWrite => 2,
            BreakpointKind::WatchRead => 3,
        };
        let cmd = format!("z{z_type},{address:x},{size_bytes:x}");
        let reply = self.command(&cmd)?;
        if reply == "OK" {
            Ok(())
        } else {
            Err(format!("Stub rejected breakpoint removal: {reply}"))
        }
    }

    pub fn single_step(&mut self) -> Result<StopReply, String> {
        Ok(parse_stop_reply(&self.command("s")?))
    }

    pub fn continue_exec(&mut self) -> Result<StopReply, String> {
        Ok(parse_stop_reply(&self.command("c")?))
    }

    pub fn detach(&mut self) -> Result<(), String> {
        let _ = self.command("D")?;
        Ok(())
    }

    /// Send an asynchronous RSP break (`0x03`) to halt the remote target and read its stop reply.
    pub fn interrupt(&mut self) -> Result<StopReply, String> {
        self.stream
            .write_all(&[0x03])
            .map_err(|e| format!("RSP interrupt failed: {e}"))?;
        let _ = self.stream.flush();
        Ok(parse_stop_reply(&self.read_packet()?))
    }

    /// Clone a write-only socket handle so a UI thread can inject `0x03` interrupts while
    /// a background worker thread blocks on `continue_exec()`.
    pub fn clone_interrupt_stream(&self) -> Result<TcpStream, String> {
        self.stream
            .try_clone()
            .map_err(|e| format!("Failed to clone RSP socket: {e}"))
    }

    /// Inject a raw `0x03` interrupt byte onto a previously cloned RSP stream without reading the reply.
    pub fn send_interrupt_on(stream: &mut TcpStream) -> Result<(), String> {
        stream
            .write_all(&[0x03])
            .map_err(|e| format!("RSP interrupt failed: {e}"))?;
        let _ = stream.flush();
        Ok(())
    }

    pub fn set_read_timeout(&self, timeout: Option<Duration>) {
        let _ = self.stream.set_read_timeout(timeout);
    }

    /// Query active thread IDs via `qfThreadInfo` / `qsThreadInfo`.
    pub fn list_threads(&mut self) -> Result<Vec<u64>, String> {
        let mut threads = Vec::new();
        let mut seen = BTreeSet::new();
        let mut reply = self.command("qfThreadInfo")?;
        for _ in 0..64 {
            if reply.is_empty() || reply == "l" || reply.starts_with('E') {
                break;
            }
            if let Some(rest) = reply.strip_prefix('m') {
                for tok in rest.split(',') {
                    let clean = tok.trim().strip_prefix('p').unwrap_or(tok.trim());
                    let tid_str = clean.split('.').next_back().unwrap_or(clean);
                    if let Ok(tid) = u64::from_str_radix(tid_str, 16)
                        && seen.insert(tid)
                    {
                        threads.push(tid);
                    }
                }
            } else {
                break;
            }
            reply = self.command("qsThreadInfo")?;
        }
        Ok(threads)
    }

    /// Select the active thread (`Hg<tid>` / `Hc<tid>`) for register & step commands.
    pub fn select_thread(&mut self, tid: u64) -> Result<(), String> {
        let reply_g = self.command(&format!("Hg{tid:x}"))?;
        if reply_g.starts_with('E') {
            return Err(format!("Stub rejected Hg{tid:x}: {reply_g}"));
        }
        let reply_c = self.command(&format!("Hc{tid:x}"))?;
        if reply_c.starts_with('E') {
            return Err(format!("Stub rejected Hc{tid:x}: {reply_c}"));
        }
        Ok(())
    }

    /// Fetch the GDB target description XML via paginated `qXfer:features:read:target.xml`.
    pub fn read_target_xml(&mut self) -> Result<String, String> {
        let mut xml = String::new();
        let mut offset = 0usize;
        let chunk_size = 0x800usize;
        let max_bytes = 2 * 1024 * 1024usize;
        while offset < max_bytes {
            let cmd = format!("qXfer:features:read:target.xml:{offset:x},{chunk_size:x}");
            let reply = self.command(&cmd)?;
            if reply.is_empty() || reply.starts_with('E') {
                return Err("Target stub does not expose target.xml".into());
            }
            if let Some(rest) = reply.strip_prefix('m') {
                if rest.is_empty() {
                    break;
                }
                xml.push_str(rest);
                offset = offset.saturating_add(rest.len());
            } else if let Some(rest) = reply.strip_prefix('l') {
                xml.push_str(rest);
                break;
            } else {
                return Err(format!("Unexpected qXfer target.xml reply `{reply}`"));
            }
        }
        if xml.is_empty() {
            return Err("Empty target.xml response from GDB stub".into());
        }
        Ok(xml)
    }
}

/// Register descriptor extracted from GDB RSP `target.xml`.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegisterDesc {
    pub name: String,
    pub bitsize: u32,
    pub regnum: u32,
    pub group: Option<String>,
}

/// Parse `<reg .../>` definitions from a GDB RSP `target.xml` document in target order.
pub fn parse_target_xml_registers(xml: &str) -> Result<Vec<RegisterDesc>, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("Invalid target.xml: {e}"))?;
    let mut regs = Vec::new();
    let mut next_regnum = 0u32;
    for node in doc.descendants().filter(|n| n.has_tag_name("reg")) {
        let Some(name) = node
            .attribute("name")
            .map(str::trim)
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let bitsize: u32 = node
            .attribute("bitsize")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(64);
        let regnum: u32 = node
            .attribute("regnum")
            .and_then(|v| v.trim().parse().ok())
            .unwrap_or(next_regnum);
        next_regnum = regnum.saturating_add(1);
        let group = node
            .attribute("group")
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_owned);
        regs.push(RegisterDesc {
            name: name.to_owned(),
            bitsize,
            regnum,
            group,
        });
    }
    Ok(regs)
}

/// Decode raw binary `g`-packet register bytes into a structured [`CpuState`] using `target.xml` order.
pub fn decode_g_packet_endian(
    g_bytes: &[u8],
    layout: &[RegisterDesc],
    big_endian: bool,
) -> CpuState {
    let mut registers = BTreeMap::new();
    let mut pc = 0u64;
    let mut offset = 0usize;
    for reg in layout {
        let byte_width = (reg.bitsize as usize).max(8).div_ceil(8);
        let Some(slice) = g_bytes.get(offset..offset + byte_width) else {
            break;
        };
        let mut buf = [0u8; 8];
        let val = if byte_width <= 8 {
            if big_endian {
                buf[8 - byte_width..].copy_from_slice(slice);
                u64::from_be_bytes(buf)
            } else {
                buf[..byte_width].copy_from_slice(slice);
                u64::from_le_bytes(buf)
            }
        } else {
            if big_endian {
                buf.copy_from_slice(&slice[byte_width - 8..]);
                u64::from_be_bytes(buf)
            } else {
                buf.copy_from_slice(&slice[..8]);
                u64::from_le_bytes(buf)
            }
        };
        if matches!(reg.name.as_str(), "rip" | "eip" | "pc") {
            pc = val;
        }
        registers.insert(reg.name.clone(), val);
        offset += byte_width;
    }
    CpuState { pc, registers }
}
