//! 100% Pure-Rust GDB Remote Serial Protocol (RSP) Client.
//!
//! Connects directly to QEMU (`-s -S`), OpenOCD JTAG/SWD hardware probes, `gdbserver`,
//! and kernel debug stubs over TCP without shelling out to external `gdb` or `lldb`.

use crate::BreakpointKind;
use serde::{Deserialize, Serialize};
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
    for pair in clean.as_bytes().chunks_exact(2) {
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
                    "PacketSize=4000;swbreak+"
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
                } else if cmd == "D" {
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
        assert_eq!(
            client.read_registers().unwrap(),
            vec![1, 2, 3, 4, 5, 6, 7, 8]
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
        assert_eq!(client.continue_exec().unwrap(), StopReply::Exited(0));
        client.detach().unwrap();
        server.join().unwrap();
    }
}
