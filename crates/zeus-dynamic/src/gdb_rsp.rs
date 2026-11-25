//! 100% Pure-Rust GDB Remote Serial Protocol (RSP) Client.
//!
//! Connects directly to QEMU (`-s -S`), OpenOCD JTAG/SWD hardware probes, `gdbserver`,
//! and kernel debug stubs over TCP without shelling out to external `gdb` or `lldb`.

use crate::{BreakpointKind, CpuState};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian};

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
pub fn decode_g_packet(g_bytes: &[u8], layout: &[RegisterDesc], endian: Endian) -> CpuState {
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
            match endian {
                Endian::Little => {
                    buf[..byte_width].copy_from_slice(slice);
                    u64::from_le_bytes(buf)
                }
                Endian::Big => {
                    buf[8 - byte_width..].copy_from_slice(slice);
                    u64::from_be_bytes(buf)
                }
            }
        } else {
            match endian {
                Endian::Little => {
                    buf.copy_from_slice(&slice[..8]);
                    u64::from_le_bytes(buf)
                }
                Endian::Big => {
                    buf.copy_from_slice(&slice[byte_width - 8..]);
                    u64::from_be_bytes(buf)
                }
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

/// One frame in a reconstructed call stack backtrace.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StackFrame {
    pub index: usize,
    pub pc: u64,
    pub fp: u64,
    pub symbol: Option<String>,
}

fn read_word_from_bytes(bytes: &[u8], endian: Endian) -> u64 {
    let mut buf = [0u8; 8];
    let len = bytes.len().min(8);
    match endian {
        Endian::Little => {
            buf[..len].copy_from_slice(&bytes[..len]);
            u64::from_le_bytes(buf)
        }
        Endian::Big => {
            buf[8 - len..].copy_from_slice(&bytes[..len]);
            u64::from_be_bytes(buf)
        }
    }
}

fn resolve_frame_symbol(pc: u64, analysis: Option<&Analysis>) -> Option<String> {
    let analysis = analysis?;
    if let Some(name) = analysis.display_name(pc) {
        return Some(name.to_owned());
    }
    let clean = pc & 0x0000_FFFF_FFFF_FFFF;
    let addr = if analysis.function(pc).is_some() {
        pc
    } else if clean != pc && analysis.function(clean).is_some() {
        clean
    } else {
        return None;
    };
    analysis.function(addr).map(|f| {
        let delta = addr.saturating_sub(f.start);
        if delta == 0 {
            f.name.clone()
        } else {
            format!("{}+0x{delta:X}", f.name)
        }
    })
}

/// Unwind a live callstack by walking frame pointers (`fp`/`x29`, `rbp`, `ebp`, `s0`) using a caller memory reader.
pub fn unwind_backtrace<F>(
    mut read_mem: F,
    regs: &BTreeMap<String, u64>,
    pc: u64,
    arch: Architecture,
    endian: Endian,
    analysis: Option<&Analysis>,
    max_frames: usize,
) -> Vec<StackFrame>
where
    F: FnMut(u64, usize) -> Result<Vec<u8>, String>,
{
    let ptr_size: usize = if arch.bits() <= 32 { 4 } else { 8 };
    let mut fp = match arch {
        Architecture::Arm64 => regs.get("fp").or_else(|| regs.get("x29")).copied(),
        Architecture::X86_64 => regs.get("rbp").copied(),
        Architecture::X86 => regs.get("ebp").copied(),
        Architecture::RiscV32 | Architecture::RiscV64 => {
            regs.get("fp").or_else(|| regs.get("s0")).copied()
        }
        _ => regs
            .get("fp")
            .or_else(|| regs.get("rbp"))
            .or_else(|| regs.get("r11"))
            .copied(),
    }
    .unwrap_or(0);

    let mut frames = Vec::new();
    let cur_pc = if pc != 0 {
        pc
    } else {
        regs.get("pc")
            .or_else(|| regs.get("rip"))
            .or_else(|| regs.get("eip"))
            .copied()
            .unwrap_or(0)
    };
    if cur_pc != 0 {
        frames.push(StackFrame {
            index: 0,
            pc: cur_pc,
            fp,
            symbol: resolve_frame_symbol(cur_pc, analysis),
        });
    }

    let limit = max_frames.clamp(1, 64);
    for idx in 1..limit {
        if fp == 0 || !fp.is_multiple_of(ptr_size as u64) {
            break;
        }
        let read_at = if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) {
            fp.saturating_sub((ptr_size * 2) as u64)
        } else {
            fp
        };
        let Ok(bytes) = read_mem(read_at, ptr_size * 2) else {
            break;
        };
        if bytes.len() < ptr_size * 2 {
            break;
        }
        let next_fp = read_word_from_bytes(&bytes[..ptr_size], endian);
        let ret_addr = read_word_from_bytes(&bytes[ptr_size..ptr_size * 2], endian);
        if ret_addr == 0 || next_fp <= fp || next_fp.saturating_sub(fp) > 1024 * 1024 {
            // Still record frame 1 if leaf LR is valid even when caller FP terminates
            if ret_addr != 0 && next_fp == 0 {
                frames.push(StackFrame {
                    index: idx,
                    pc: ret_addr,
                    fp: next_fp,
                    symbol: resolve_frame_symbol(ret_addr, analysis),
                });
            }
            break;
        }
        frames.push(StackFrame {
            index: idx,
            pc: ret_addr,
            fp: next_fp,
            symbol: resolve_frame_symbol(ret_addr, analysis),
        });
        fp = next_fp;
    }
    frames
}

/// Evaluate a debugger watch expression (`x0`, `fp - 0x10`, `*x0`, `*(uint32_t *)(rbp - 8)`) against live registers & memory.
pub fn eval_watch_expr<F>(
    expr: &str,
    regs: &BTreeMap<String, u64>,
    pc: u64,
    mut read_mem: F,
    endian: Endian,
) -> Result<u64, String>
where
    F: FnMut(u64, usize) -> Result<Vec<u8>, String>,
{
    eval_watch_inner(expr.trim(), regs, pc, &mut read_mem, endian, 0)
}

fn eval_watch_inner<F>(
    expr: &str,
    regs: &BTreeMap<String, u64>,
    pc: u64,
    read_mem: &mut F,
    endian: Endian,
    depth: u8,
) -> Result<u64, String>
where
    F: FnMut(u64, usize) -> Result<Vec<u8>, String>,
{
    if depth >= 4 {
        return Err("Watch dereference depth exceeded.".into());
    }
    let mut s = expr.trim();
    if s.is_empty() {
        return Err("Empty watch expression.".into());
    }
    while s.starts_with('(') && s.ends_with(')') && is_outer_balanced(s) {
        s = s[1..s.len() - 1].trim();
    }

    if let Some(after_star) = s.strip_prefix('*') {
        let rest = after_star.trim();
        let (width, inner) = if let Some(after_cast) = rest.strip_prefix('(')
            && let Some((cast, tail)) = after_cast.split_once(')')
            && cast.contains('*')
        {
            let c = cast.to_ascii_lowercase();
            let w = if c.contains("uint8")
                || c.contains("u8")
                || c.contains("int8")
                || c.contains("char")
            {
                1usize
            } else if c.contains("uint16") || c.contains("u16") || c.contains("int16") {
                2usize
            } else if c.contains("uint32") || c.contains("u32") || c.contains("int32") {
                4usize
            } else {
                8usize
            };
            (w, tail.trim())
        } else {
            (8usize, rest)
        };
        let addr = eval_watch_inner(inner, regs, pc, read_mem, endian, depth + 1)?;
        let bytes = read_mem(addr, width)?;
        return Ok(read_word_from_bytes(&bytes, endian));
    }

    let norm = s.replace('+', " + ").replace('-', " - ");
    let mut acc: u64 = 0;
    let mut sign: i64 = 1;
    let mut saw_term = false;
    for tok in norm.split_whitespace() {
        match tok {
            "+" => sign = 1,
            "-" => sign = -1,
            atom => {
                let val = eval_watch_atom(atom, regs, pc)?;
                acc = if sign >= 0 {
                    acc.wrapping_add(val)
                } else {
                    acc.wrapping_sub(val)
                };
                sign = 1;
                saw_term = true;
            }
        }
    }
    if saw_term {
        Ok(acc)
    } else {
        Err(format!("Could not parse expression `{expr}`"))
    }
}

fn eval_watch_atom(tok: &str, regs: &BTreeMap<String, u64>, pc: u64) -> Result<u64, String> {
    let clean = tok.trim();
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex literal `{clean}`"));
    }
    if clean.chars().all(|c| c.is_ascii_digit()) {
        return clean
            .parse::<u64>()
            .map_err(|_| format!("Invalid integer `{clean}`"));
    }
    let lower = clean.to_ascii_lowercase();
    if let Some(&v) = regs.get(&lower) {
        return Ok(v);
    }
    if matches!(lower.as_str(), "pc" | "rip" | "eip") && pc != 0 {
        return Ok(pc);
    }
    if lower == "x29"
        && let Some(&v) = regs.get("fp")
    {
        return Ok(v);
    }
    if lower == "x30"
        && let Some(&v) = regs.get("lr")
    {
        return Ok(v);
    }
    for (k, &v) in regs {
        if k.eq_ignore_ascii_case(clean) {
            return Ok(v);
        }
    }
    Err(format!("Unknown register `{clean}`"))
}

fn is_outer_balanced(s: &str) -> bool {
    let mut depth = 0usize;
    for (i, ch) in s.char_indices() {
        match ch {
            '(' => depth += 1,
            ')' => {
                depth = depth.saturating_sub(1);
                if depth == 0 && i + 1 < s.len() {
                    return false;
                }
            }
            _ => {}
        }
    }
    true
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn rsp_codec_validates_checksum_and_rle() {
        let framed = encode_packet("qSupported");
        assert_eq!(decode_packet(&framed).unwrap(), "qSupported");
        // RLE test: "0* " repeats '0' (32 - 29 = 3) extra times -> "0000"
        let rle_body = b"0* ";
        let csum = checksum(rle_body);
        let pkt = format!("$0* #{csum:02x}");
        assert_eq!(decode_packet(pkt.as_bytes()).unwrap(), "0000");
    }

    #[test]
    fn gdb_rsp_client_communicates_over_loopback_stub() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 512];
            loop {
                let n = sock.read(&mut buf).unwrap_or(0);
                if n == 0 {
                    break;
                }
                let slice = &buf[..n];
                let Some(pos) = slice.iter().position(|&b| b == b'$') else {
                    continue;
                };
                let cmd = decode_packet(&slice[pos..]).unwrap();
                let reply = if cmd.starts_with("qSupported") {
                    "PacketSize=4000;swbreak+;qXfer:features:read+"
                } else if cmd.starts_with("qXfer:features:read:target.xml:0,") {
                    "m<target><feature name=\"org.gnu.gdb.i386.core\">"
                } else if cmd.starts_with("qXfer:features:read:target.xml:") {
                    "l<reg name=\"rax\" bitsize=\"64\" regnum=\"0\"/><reg name=\"rip\" bitsize=\"64\" regnum=\"16\"/></feature></target>"
                } else if cmd == "g" {
                    "0102030405060708"
                } else if cmd.starts_with("m1000,4") {
                    "deadbeef"
                } else if cmd.starts_with("Z0,") || cmd.starts_with("z0,") || cmd.starts_with("M") {
                    "OK"
                } else if cmd == "s" {
                    "T05thread:01;"
                } else if cmd == "c" {
                    "W00"
                } else if cmd == "qfThreadInfo" {
                    "m1,2"
                } else if cmd == "qsThreadInfo" {
                    "l"
                } else if cmd == "Hg2" || cmd == "Hc2" || cmd == "D" {
                    "OK"
                } else {
                    ""
                };
                let mut out = vec![b'+'];
                out.extend_from_slice(&encode_packet(reply));
                sock.write_all(&out).unwrap();
                if cmd == "D" {
                    break;
                }
            }
        });

        let mut client = GdbRspClient::connect(addr, Duration::from_secs(2)).unwrap();
        let supported = client.query_supported().unwrap();
        assert!(supported.contains("swbreak+"));
        let xml = client.read_target_xml().unwrap();
        let layout = parse_target_xml_registers(&xml).unwrap();
        assert_eq!(layout.len(), 2);
        assert_eq!(layout[0].name, "rax");
        assert_eq!(layout[1].regnum, 16);

        let reg_bytes = client.read_registers().unwrap();
        assert_eq!(reg_bytes, vec![1, 2, 3, 4, 5, 6, 7, 8]);
        let cpu = decode_g_packet(&reg_bytes, &layout[..1], Endian::Little);
        assert_eq!(
            cpu.registers.get("rax").copied(),
            Some(0x0807_0605_0403_0201)
        );
        assert_eq!(
            client.read_memory(0x1000, 4).unwrap(),
            vec![0xDE, 0xAD, 0xBE, 0xEF]
        );
        client
            .insert_breakpoint(BreakpointKind::Software, 0x1000, 1)
            .unwrap();
        assert_eq!(
            client.single_step().unwrap(),
            StopReply::Signal {
                signal: 5,
                detail: "thread:01;".into()
            }
        );
        client
            .remove_breakpoint(BreakpointKind::Software, 0x1000, 1)
            .unwrap();
        assert!(client.list_threads().unwrap() == vec![1, 2]);
        client.select_thread(2).unwrap();
        client.write_memory(0x1000, &[0x90, 0x90]).unwrap();
        assert_eq!(client.continue_exec().unwrap(), StopReply::Exited(0));
        client.detach().unwrap();
        server.join().unwrap();
    }

    #[test]
    fn unwind_backtrace_and_eval_watch_expr_work() {
        let mut regs = BTreeMap::new();
        regs.insert("fp".into(), 0x2000);
        regs.insert("x0".into(), 0x3000);
        let mut mem: BTreeMap<u64, Vec<u8>> = BTreeMap::new();
        // Frame #1 at fp=0x2000: next_fp=0x2020, lr=0x10040
        let mut f0 = Vec::new();
        f0.extend_from_slice(&0x2020u64.to_le_bytes());
        f0.extend_from_slice(&0x10040u64.to_le_bytes());
        mem.insert(0x2000, f0);
        // Frame #2 at fp=0x2020: next_fp=0 (end), lr=0x10000
        let mut f1 = Vec::new();
        f1.extend_from_slice(&0u64.to_le_bytes());
        f1.extend_from_slice(&0x10000u64.to_le_bytes());
        mem.insert(0x2020, f1);
        mem.insert(0x3004, 0x1234_5678u32.to_le_bytes().to_vec());

        let reader = |addr: u64, len: usize| -> Result<Vec<u8>, String> {
            mem.get(&addr)
                .map(|b| b[..len.min(b.len())].to_vec())
                .ok_or_else(|| format!("unmapped 0x{addr:x}"))
        };
        let frames = unwind_backtrace(
            reader,
            &regs,
            0x10088,
            Architecture::Arm64,
            Endian::Little,
            None,
            16,
        );
        assert_eq!(frames.len(), 3);
        assert_eq!(frames[0].pc, 0x10088);
        assert_eq!(frames[1].pc, 0x10040);
        assert_eq!(frames[2].pc, 0x10000);

        let val = eval_watch_expr(
            "*(uint32_t *)(x0 + 4)",
            &regs,
            0x10088,
            reader,
            Endian::Little,
        )
        .unwrap();
        assert_eq!(val, 0x1234_5678);
        assert_eq!(
            eval_watch_expr("fp - 0x10", &regs, 0x10088, reader, Endian::Little).unwrap(),
            0x1FF0
        );
    }

    #[test]
    fn parses_target_xml_and_decodes_g_packet() {
        let xml = r#"<target version="1.0"><feature name="org.gnu.gdb.aarch64.core">
            <reg name="x0" bitsize="64" group="general"/>
            <reg name="pc" bitsize="64"/>
            <reg name="cpsr" bitsize="32"/>
        </feature></target>"#;
        let regs = parse_target_xml_registers(xml).unwrap();
        assert_eq!(regs.len(), 3);
        assert_eq!(regs[0].regnum, 0);
        assert_eq!(regs[0].group.as_deref(), Some("general"));
        assert_eq!(regs[1].regnum, 1);
        assert_eq!(regs[2].bitsize, 32);

        let mut g = Vec::new();
        g.extend_from_slice(&0x1122_3344_5566_7788u64.to_le_bytes());
        g.extend_from_slice(&0x0000_0001_0000_4000u64.to_le_bytes());
        g.extend_from_slice(&0x6000_0000u32.to_le_bytes());
        let state = decode_g_packet(&g, &regs, Endian::Little);
        assert_eq!(state.pc, 0x0000_0001_0000_4000);
        assert_eq!(state.registers["x0"], 0x1122_3344_5566_7788);
        assert_eq!(state.registers["cpsr"], 0x6000_0000);
    }

    #[test]
    fn gdb_rsp_async_interrupt_breaks_blocking_continue() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let (running_tx, running_rx) = std::sync::mpsc::channel::<()>();

        let server = thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 64];
            let mut acc = Vec::new();
            loop {
                let n = sock.read(&mut buf).unwrap();
                assert!(n > 0);
                acc.extend_from_slice(&buf[..n]);
                if let Some(pos) = acc.iter().position(|&b| b == b'$')
                    && let Ok(cmd) = decode_packet(&acc[pos..])
                    && cmd == "c"
                {
                    sock.write_all(b"+").unwrap();
                    let _ = sock.flush();
                    let _ = running_tx.send(());
                    break;
                }
            }
            loop {
                let n = sock.read(&mut buf).unwrap();
                if n == 0 {
                    break;
                }
                if buf[..n].contains(&0x03) {
                    let mut reply = vec![b'+'];
                    reply.extend_from_slice(&encode_packet("S02"));
                    sock.write_all(&reply).unwrap();
                    let _ = sock.flush();
                    break;
                }
            }
        });

        let mut client = GdbRspClient::connect(addr, Duration::from_secs(2)).unwrap();
        let mut intr_stream = client.clone_interrupt_stream().unwrap();
        let worker = thread::spawn(move || client.continue_exec());
        running_rx.recv().unwrap();
        GdbRspClient::send_interrupt_on(&mut intr_stream).unwrap();
        let stop = worker.join().unwrap().unwrap();
        assert_eq!(
            stop,
            StopReply::Signal {
                signal: 2,
                detail: String::new(),
            }
        );
        server.join().unwrap();
    }
}
