#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` QEMU Machine Protocol (QMP JSON) & Hypervisor (QEMU/KVM/VMware)
//! unified debug client for ring-0 & stealth research.

use crate::gdb_rsp::GdbRspClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{self, BufRead, BufReader, Read, Write};
use std::net::{TcpStream, ToSocketAddrs};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
#[cfg(unix)]
use std::path::Path;
use std::time::Duration;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QmpVmStatus {
    pub running: bool,
    pub status: String,
    pub singlestep: bool,
}

enum QmpTransport {
    Tcp(TcpStream),
    #[cfg(unix)]
    Unix(UnixStream),
}

impl QmpTransport {
    fn try_clone(&self) -> io::Result<Self> {
        match self {
            Self::Tcp(s) => s.try_clone().map(Self::Tcp),
            #[cfg(unix)]
            Self::Unix(s) => s.try_clone().map(Self::Unix),
        }
    }

    fn set_timeouts(&self, timeout: Duration) {
        match self {
            Self::Tcp(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
            }
            #[cfg(unix)]
            Self::Unix(s) => {
                let _ = s.set_read_timeout(Some(timeout));
                let _ = s.set_write_timeout(Some(timeout));
            }
        }
    }
}

impl Read for QmpTransport {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.read(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.read(buf),
        }
    }
}

impl Write for QmpTransport {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        match self {
            Self::Tcp(s) => s.write(buf),
            #[cfg(unix)]
            Self::Unix(s) => s.write(buf),
        }
    }

    fn flush(&mut self) -> io::Result<()> {
        match self {
            Self::Tcp(s) => s.flush(),
            #[cfg(unix)]
            Self::Unix(s) => s.flush(),
        }
    }
}

/// Pure-Rust QMP JSON client over TCP or AF_UNIX socket.
pub struct QmpClient {
    reader: BufReader<QmpTransport>,
    writer: QmpTransport,
    pub greeting: Value,
    pub events: Vec<Value>,
}

impl QmpClient {
    fn from_transport(stream: QmpTransport, timeout: Duration) -> Result<Self, String> {
        stream.set_timeouts(timeout);
        let writer = stream
            .try_clone()
            .map_err(|e| format!("QMP socket clone failed: {e}"))?;
        let mut reader = BufReader::new(stream);
        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("QMP greeting read failed: {e}"))?;
        let greeting: Value = serde_json::from_str(line.trim())
            .map_err(|e| format!("Invalid QMP greeting JSON: {e}"))?;
        let mut client = Self {
            reader,
            writer,
            greeting,
            events: Vec::new(),
        };
        let _ = client.execute("qmp_capabilities", None)?;
        Ok(client)
    }

    pub fn connect(addr: impl ToSocketAddrs, timeout: Duration) -> Result<Self, String> {
        let stream =
            TcpStream::connect(addr).map_err(|e| format!("QMP TCP connect failed: {e}"))?;
        Self::from_transport(QmpTransport::Tcp(stream), timeout)
    }

    #[cfg(unix)]
    pub fn connect_unix(path: impl AsRef<Path>, timeout: Duration) -> Result<Self, String> {
        let stream = UnixStream::connect(path.as_ref())
            .map_err(|e| format!("QMP AF_UNIX connect failed: {e}"))?;
        Self::from_transport(QmpTransport::Unix(stream), timeout)
    }

    pub fn connect_endpoint(endpoint: &str, timeout: Duration) -> Result<Self, String> {
        let trimmed = endpoint.trim();
        if let Some(path) = trimmed
            .strip_prefix("unix://")
            .or_else(|| trimmed.strip_prefix("unix:"))
        {
            #[cfg(unix)]
            {
                return Self::connect_unix(path, timeout);
            }
            #[cfg(not(unix))]
            {
                let _ = path;
                return Err("QMP AF_UNIX sockets require a Unix host".into());
            }
        }
        Self::connect(trimmed, timeout)
    }

    pub fn execute(&mut self, command: &str, arguments: Option<Value>) -> Result<Value, String> {
        let mut req = json!({ "execute": command });
        if let Some(args) = arguments {
            req["arguments"] = args;
        }
        let mut payload = serde_json::to_string(&req).map_err(|e| e.to_string())?;
        payload.push('\n');
        self.writer
            .write_all(payload.as_bytes())
            .map_err(|e| format!("QMP write failed: {e}"))?;
        self.writer
            .flush()
            .map_err(|e| format!("QMP flush failed: {e}"))?;

        for _ in 0..64 {
            let mut line = String::new();
            self.reader
                .read_line(&mut line)
                .map_err(|e| format!("QMP response read failed: {e}"))?;
            if line.trim().is_empty() {
                return Err("QMP connection closed by peer".into());
            }
            let msg: Value = serde_json::from_str(line.trim())
                .map_err(|e| format!("Invalid QMP response JSON: {e}"))?;
            if msg.get("event").is_some() {
                self.events.push(msg);
                continue;
            }
            if let Some(err) = msg.get("error") {
                return Err(format!("QMP error on `{command}`: {err}"));
            }
            return Ok(msg.get("return").cloned().unwrap_or(Value::Null));
        }
        Err(format!(
            "Too many QMP async events before reply to `{command}`"
        ))
    }

    pub fn query_status(&mut self) -> Result<QmpVmStatus, String> {
        let ret = self.execute("query-status", None)?;
        Ok(QmpVmStatus {
            running: ret.get("running").and_then(Value::as_bool).unwrap_or(false),
            status: ret
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown")
                .to_owned(),
            singlestep: ret
                .get("singlestep")
                .and_then(Value::as_bool)
                .unwrap_or(false),
        })
    }

    pub fn stop(&mut self) -> Result<Value, String> {
        self.execute("stop", None)
    }

    pub fn cont(&mut self) -> Result<Value, String> {
        self.execute("cont", None)
    }

    pub fn query_cpus_fast(&mut self) -> Result<Value, String> {
        self.execute("query-cpus-fast", None)
    }

    pub fn human_monitor_command(&mut self, cmd: &str) -> Result<String, String> {
        let ret = self.execute(
            "human-monitor-command",
            Some(json!({ "command-line": cmd })),
        )?;
        Ok(ret.as_str().unwrap_or_default().to_owned())
    }

    pub fn save_snapshot(&mut self, tag: &str) -> Result<String, String> {
        self.human_monitor_command(&format!("savevm {tag}"))
    }

    pub fn load_snapshot(&mut self, tag: &str) -> Result<String, String> {
        self.human_monitor_command(&format!("loadvm {tag}"))
    }

    pub fn pmemsave(&mut self, phys_addr: u64, size: u64, filename: &str) -> Result<Value, String> {
        self.execute(
            "pmemsave",
            Some(json!({
                "val": phys_addr,
                "size": size,
                "filename": filename,
            })),
        )
    }

    pub fn dump_guest_memory(
        &mut self,
        paging: bool,
        protocol: &str,
        begin: Option<u64>,
        length: Option<u64>,
    ) -> Result<Value, String> {
        let mut args = json!({
            "paging": paging,
            "protocol": protocol,
        });
        if let Some(b) = begin {
            args["begin"] = json!(b);
        }
        if let Some(l) = length {
            args["length"] = json!(l);
        }
        self.execute("dump-guest-memory", Some(args))
    }
}

/// Unified Hypervisor session pairing QMP control with an optional QEMU/VMware GDB RSP stub.
pub struct HypervisorDebugSession {
    pub qmp: QmpClient,
    pub gdb: Option<GdbRspClient>,
}

impl HypervisorDebugSession {
    pub fn connect(
        qmp_addr: impl ToSocketAddrs,
        gdb_addr: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let qmp = QmpClient::connect(qmp_addr, timeout)?;
        Self::finish_connect(qmp, gdb_addr, timeout)
    }

    pub fn connect_endpoint(
        qmp_endpoint: &str,
        gdb_addr: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let qmp = QmpClient::connect_endpoint(qmp_endpoint, timeout)?;
        Self::finish_connect(qmp, gdb_addr, timeout)
    }

    fn finish_connect(
        qmp: QmpClient,
        gdb_addr: Option<&str>,
        timeout: Duration,
    ) -> Result<Self, String> {
        let gdb = match gdb_addr {
            Some(addr) if !addr.trim().is_empty() => {
                let mut g = GdbRspClient::connect(addr.trim(), timeout)?;
                let _ = g.query_supported();
                Some(g)
            }
            _ => None,
        };
        Ok(Self { qmp, gdb })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn qmp_client_handles_greeting_events_and_commands_over_loopback() {
        let Ok(listener) = TcpListener::bind("127.0.0.1:0") else {
            return; // Sandbox may block socket bind; benchmark tests unsandboxed.
        };
        let addr = listener.local_addr().unwrap();
        let thr = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}}}}\n");
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            let mut running = true;
            for _ in 0..8 {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                let cmd = req["execute"].as_str().unwrap_or("");
                let reply = match cmd {
                    "qmp_capabilities" => json!({"return": {}}),
                    "stop" => {
                        running = false;
                        let _ = sock.write_all(b"{\"event\":\"STOP\"}\n");
                        json!({"return": {}})
                    }
                    "cont" => {
                        running = true;
                        json!({"return": {}})
                    }
                    "query-status" => json!({
                        "return": {
                            "running": running,
                            "status": if running { "running" } else { "paused" },
                            "singlestep": false
                        }
                    }),
                    "human-monitor-command" => {
                        let cl = req["arguments"]["command-line"].as_str().unwrap_or("");
                        json!({"return": format!("ok:{cl}")})
                    }
                    _ => json!({"return": {}}),
                };
                let mut s = reply.to_string();
                s.push('\n');
                let _ = sock.write_all(s.as_bytes());
            }
        });

        let mut client = QmpClient::connect(addr, Duration::from_secs(2)).unwrap();
        assert!(client.query_status().unwrap().running);
        client.stop().unwrap();
        let st = client.query_status().unwrap();
        assert!(!st.running);
        assert_eq!(st.status, "paused");
        assert!(!client.events.is_empty());
        assert_eq!(client.save_snapshot("snap1").unwrap(), "ok:savevm snap1");
        client.cont().unwrap();
        assert!(client.query_status().unwrap().running);
        drop(client);
        let _ = thr.join();
    }

    #[cfg(unix)]
    #[test]
    fn qmp_client_connects_over_af_unix_and_executes_pmemsave() {
        use std::os::unix::net::UnixListener;

        let sock_path = std::env::temp_dir().join(format!(
            "zeus_qmp_unix_test_{}_{}.sock",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_nanos()
        ));
        let _ = std::fs::remove_file(&sock_path);
        let Ok(listener) = UnixListener::bind(&sock_path) else {
            return;
        };
        let thr = std::thread::spawn(move || {
            let (mut sock, _) = listener.accept().unwrap();
            let _ = sock.write_all(b"{\"QMP\":{\"version\":{\"qemu\":{\"major\":9}}}}\n");
            let mut reader = BufReader::new(sock.try_clone().unwrap());
            for _ in 0..4 {
                let mut line = String::new();
                if reader.read_line(&mut line).unwrap_or(0) == 0 {
                    break;
                }
                let req: Value = serde_json::from_str(line.trim()).unwrap();
                let cmd = req["execute"].as_str().unwrap_or("");
                let reply = match cmd {
                    "pmemsave" => {
                        let out_file = req["arguments"]["filename"].as_str().unwrap_or("");
                        if !out_file.is_empty() {
                            let _ = std::fs::write(out_file, b"PMEM_OK");
                        }
                        json!({"return": {}})
                    }
                    _ => json!({"return": {}}),
                };
                let mut s = reply.to_string();
                s.push('\n');
                let _ = sock.write_all(s.as_bytes());
            }
        });

        let endpoint = format!("unix://{}", sock_path.display());
        let mut client = QmpClient::connect_endpoint(&endpoint, Duration::from_secs(2)).unwrap();
        let dump_file = sock_path.with_extension("bin");
        client
            .pmemsave(0x1000, 4096, &dump_file.display().to_string())
            .unwrap();
        assert_eq!(std::fs::read(&dump_file).unwrap(), b"PMEM_OK");
        let _ = std::fs::remove_file(&dump_file);
        let _ = std::fs::remove_file(&sock_path);
        drop(client);
        let _ = thr.join();
    }
}
