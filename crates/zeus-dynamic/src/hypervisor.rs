#![forbid(unsafe_code)]
//! Pure-Rust, zero-`unsafe` QEMU Machine Protocol (QMP JSON) & Hypervisor (QEMU/KVM/VMware)
//! unified debug client for ring-0 & stealth research.

use crate::gdb_rsp::GdbRspClient;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::io::{BufRead, BufReader, Write};
use std::net::{TcpStream, ToSocketAddrs};
use std::time::Duration;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct QmpVmStatus {
    pub running: bool,
    pub status: String,
    pub singlestep: bool,
}

/// Pure-Rust QMP JSON client over TCP (connects to QEMU `-qmp tcp:127.0.0.1:4444,server,nowait`).
pub struct QmpClient {
    reader: BufReader<TcpStream>,
    writer: TcpStream,
    pub greeting: Value,
    pub events: Vec<Value>,
}

impl QmpClient {
    pub fn connect(addr: impl ToSocketAddrs, timeout: Duration) -> Result<Self, String> {
        let stream =
            TcpStream::connect(addr).map_err(|e| format!("QMP TCP connect failed: {e}"))?;
        let _ = stream.set_read_timeout(Some(timeout));
        let _ = stream.set_write_timeout(Some(timeout));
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
}
