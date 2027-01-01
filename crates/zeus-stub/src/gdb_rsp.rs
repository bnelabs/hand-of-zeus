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
        let reply = self.command(
            "qSupported:swbreak+;hwbreak+;xmlRegisters=i386,arm,mips;qXfer:features:read+",
        )?;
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

    /// Fetch a named GDB target-description annex via paginated `qXfer:features:read:<annex>`.
    pub fn read_target_xml_annex(&mut self, annex: &str) -> Result<String, String> {
        let mut xml = String::new();
        let mut offset = 0usize;
        let chunk_size = 0x800usize;
        let max_bytes = 2 * 1024 * 1024usize;
        while offset < max_bytes {
            let cmd = format!("qXfer:features:read:{annex}:{offset:x},{chunk_size:x}");
            let reply = self.command(&cmd)?;
            if reply.is_empty() || reply.starts_with('E') {
                return Err(format!("Target stub does not expose `{annex}`"));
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
                return Err(format!("Unexpected qXfer `{annex}` reply `{reply}`"));
            }
        }
        if xml.is_empty() {
            return Err(format!("Empty `{annex}` response from GDB stub"));
        }
        Ok(xml)
    }

    /// Fetch the GDB target description XML via paginated `qXfer:features:read:target.xml`
    /// and resolve any `<xi:include href="..."/>` annexes in place.
    pub fn read_target_xml(&mut self) -> Result<String, String> {
        let mut visited = BTreeSet::new();
        visited.insert("target.xml".to_owned());
        let root = self.read_target_xml_annex("target.xml")?;
        self.expand_xi_includes(&root, &mut visited)
    }

    fn expand_xi_includes(
        &mut self,
        xml: &str,
        visited: &mut BTreeSet<String>,
    ) -> Result<String, String> {
        const MAX_ANNEXES: usize = 32;
        let mut out = String::with_capacity(xml.len());
        let mut cursor = 0usize;
        while cursor < xml.len() {
            let rest = &xml[cursor..];
            let next_xi = rest.find("<xi:include");
            let next_inc = rest.find("<include");
            let rel = match (next_xi, next_inc) {
                (Some(a), Some(b)) => a.min(b),
                (Some(a), None) => a,
                (None, Some(b)) => b,
                (None, None) => {
                    out.push_str(rest);
                    break;
                }
            };
            out.push_str(&rest[..rel]);
            let tag_start = &rest[rel..];
            let is_xi = tag_start.starts_with("<xi:include");
            let after_name = if is_xi {
                tag_start["<xi:include".len()..].chars().next()
            } else {
                tag_start["<include".len()..].chars().next()
            };
            if !after_name.is_some_and(|c| c.is_ascii_whitespace() || c == '/' || c == '>') {
                out.push('<');
                cursor += rel + 1;
                continue;
            }
            let Some(gt_rel) = tag_start.find('>') else {
                out.push_str(tag_start);
                break;
            };
            let mut end_rel = gt_rel + 1;
            let tag = &tag_start[..end_rel];
            if !tag.ends_with("/>") {
                let close_pat = if is_xi { "</xi:include>" } else { "</include>" };
                if let Some(close_rel) = tag_start[end_rel..].find(close_pat) {
                    end_rel += close_rel + close_pat.len();
                }
            }
            if let Some(href) = extract_xml_attr(tag, "href")
                && visited.len() < MAX_ANNEXES
                && visited.insert(href.clone())
                && let Ok(annex_xml) = self.read_target_xml_annex(&href)
            {
                let stripped = strip_xml_prolog(&annex_xml);
                let expanded = self.expand_xi_includes(stripped, visited)?;
                out.push_str(&expanded);
            }
            cursor += rel + end_rel;
        }
        Ok(out)
    }
}

fn extract_xml_attr(tag: &str, name: &str) -> Option<String> {
    let needle = format!("{name}=");
    let pos = tag.find(&needle)?;
    let val = tag[pos + needle.len()..].trim_start();
    let quote = val.chars().next()?;
    if quote != '"' && quote != '\'' {
        return None;
    }
    let rest = &val[1..];
    let end = rest.find(quote)?;
    let value = rest[..end].trim();
    (!value.is_empty()).then(|| value.to_owned())
}

fn strip_xml_prolog(xml: &str) -> &str {
    let mut s = xml.trim_start();
    loop {
        if s.starts_with("<?")
            && let Some(end) = s.find("?>")
        {
            s = s[end + 2..].trim_start();
            continue;
        }
        if s.starts_with("<!--")
            && let Some(end) = s.find("-->")
        {
            s = s[end + 3..].trim_start();
            continue;
        }
        if s.starts_with("<!DOCTYPE")
            && let Some(end) = s.find('>')
        {
            s = s[end + 1..].trim_start();
            continue;
        }
        break;
    }
    s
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
    let owned_cleaned;
    let to_parse = if xml.contains("<xi:include") && !xml.contains("xmlns:xi=") {
        owned_cleaned = xml
            .replace("<xi:include", "<xi_include")
            .replace("</xi:include>", "</xi_include>");
        owned_cleaned.as_str()
    } else {
        xml
    };
    let doc = roxmltree::Document::parse_with_options(
        to_parse,
        roxmltree::ParsingOptions {
            allow_dtd: true,
            ..roxmltree::ParsingOptions::default()
        },
    )
    .map_err(|e| format!("Invalid target.xml: {e}"))?;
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
        } else if big_endian {
            buf.copy_from_slice(&slice[byte_width - 8..]);
            u64::from_be_bytes(buf)
        } else {
            buf.copy_from_slice(&slice[..8]);
            u64::from_le_bytes(buf)
        };
        if matches!(
            reg.name.to_ascii_lowercase().as_str(),
            "rip" | "eip" | "pc" | "r15"
        ) {
            pc = val;
        }
        registers.insert(reg.name.clone(), val);
        offset += byte_width;
    }
    CpuState { pc, registers }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn parses_arm_aarch64_and_riscv64_target_xml_with_dtd() {
        let arm_xml = r#"<?xml version="1.0"?><!DOCTYPE target SYSTEM "gdb-target.dtd"><target><architecture>arm</architecture><feature name="org.gnu.gdb.arm.core"><reg name="r0" bitsize="32"/><reg name="r1" bitsize="32"/><reg name="r2" bitsize="32"/><reg name="r3" bitsize="32"/><reg name="r4" bitsize="32"/><reg name="r5" bitsize="32"/><reg name="r6" bitsize="32"/><reg name="r7" bitsize="32"/><reg name="r8" bitsize="32"/><reg name="r9" bitsize="32"/><reg name="r10" bitsize="32"/><reg name="r11" bitsize="32"/><reg name="r12" bitsize="32"/><reg name="sp" bitsize="32"/><reg name="lr" bitsize="32"/><reg name="pc" bitsize="32"/><reg name="cpsr" bitsize="32" regnum="25"/></feature></target>"#;
        let arm_regs = parse_target_xml_registers(arm_xml).unwrap();
        assert_eq!(arm_regs.len(), 17);
        assert_eq!(arm_regs[15].name, "pc");
        assert_eq!(arm_regs[15].bitsize, 32);
        let mut g = vec![0u8; 17 * 4];
        g[13 * 4..14 * 4].copy_from_slice(&0x407f_e470u32.to_le_bytes());
        g[15 * 4..16 * 4].copy_from_slice(&0x0001_0254u32.to_le_bytes());
        g[16 * 4..17 * 4].copy_from_slice(&0x0000_0030u32.to_le_bytes());
        let st = decode_g_packet_endian(&g, &arm_regs, false);
        assert_eq!(st.pc, 0x0001_0254);
        assert_eq!(st.registers.get("sp"), Some(&0x407f_e470));
        assert_eq!(st.registers.get("cpsr"), Some(&0x30));

        let rv_xml = r#"<?xml version="1.0"?><!DOCTYPE target SYSTEM "gdb-target.dtd"><target><architecture>riscv:rv64</architecture><feature name="org.gnu.gdb.riscv.cpu"><reg name="zero" bitsize="64"/><reg name="ra" bitsize="64"/><reg name="pc" bitsize="64"/></feature></target>"#;
        let rv_regs = parse_target_xml_registers(rv_xml).unwrap();
        assert_eq!(rv_regs.len(), 3);
        let mut g_rv = vec![0u8; 24];
        g_rv[16..24].copy_from_slice(&0x103d8u64.to_le_bytes());
        let st_rv = decode_g_packet_endian(&g_rv, &rv_regs, false);
        assert_eq!(st_rv.pc, 0x103d8);
    }

    #[test]
    fn read_target_xml_resolves_xi_include_annexes() {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let srv = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let mut buf = [0u8; 4096];
            loop {
                let n = match sock.read(&mut buf) {
                    Ok(0) | Err(_) => break,
                    Ok(n) => n,
                };
                let s = String::from_utf8_lossy(&buf[..n]);
                if !s.contains('$') {
                    continue;
                }
                let start = s.find('$').unwrap();
                let end = s[start..].find('#').unwrap() + start;
                let payload = &s[start + 1..end];
                let _ = sock.write_all(b"+");
                let reply = if payload.starts_with("qXfer:features:read:target.xml:") {
                    "l<?xml version=\"1.0\"?><!DOCTYPE target SYSTEM \"gdb-target.dtd\"><target><architecture>aarch64</architecture><xi:include href=\"aarch64-core.xml\"/></target>"
                } else if payload.starts_with("qXfer:features:read:aarch64-core.xml:") {
                    "l<?xml version=\"1.0\"?><!DOCTYPE feature SYSTEM \"gdb-target.dtd\"><feature name=\"org.gnu.gdb.aarch64.core\"><reg name=\"x0\" bitsize=\"64\"/><reg name=\"sp\" bitsize=\"64\"/><reg name=\"pc\" bitsize=\"64\"/></feature>"
                } else {
                    ""
                };
                let pkt = encode_packet(reply);
                let _ = sock.write_all(&pkt);
                let _ = sock.flush();
            }
        });
        let mut client = GdbRspClient::connect(addr, Duration::from_secs(2)).unwrap();
        let xml = client.read_target_xml().unwrap();
        let regs = parse_target_xml_registers(&xml).unwrap();
        assert_eq!(regs.len(), 3);
        assert_eq!(regs[0].name, "x0");
        assert_eq!(regs[2].name, "pc");
        drop(client);
        let _ = srv.join();
    }
}
