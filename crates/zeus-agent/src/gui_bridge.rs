#![forbid(unsafe_code)]

use serde::{Deserialize, Serialize};
use std::{
    collections::VecDeque,
    fs,
    io::{BufRead, BufReader, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Condvar, Mutex,
        atomic::{AtomicBool, Ordering},
        mpsc,
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiSnapshot {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary_path: Option<String>,
    pub address: u64,
    pub address_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub function_name: Option<String>,
    pub view: String,
    #[serde(default)]
    pub hex_offset: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selected_token: Option<String>,
    #[serde(default)]
    pub annotation_count: usize,
    #[serde(default)]
    pub revision: u64,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq, Eq)]
pub struct GuiAnnotation {
    pub address: u64,
    #[serde(default)]
    pub label: String,
    #[serde(default)]
    pub note: String,
    #[serde(default)]
    pub bookmarked: bool,
    #[serde(default)]
    pub author: String,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum GuiMessage {
    Hello {
        client: String,
        pid: u32,
        snapshot: GuiSnapshot,
    },
    Snapshot(GuiSnapshot),
    AnnotationChanged(GuiAnnotation),
    ShowInGui {
        address: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        view: Option<String>,
    },
    SyncAnnotation(GuiAnnotation),
    RequestSnapshot,
    Ack {
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        detail: Option<String>,
    },
}

#[cfg(unix)]
type StreamWriter = std::os::unix::net::UnixStream;
#[cfg(not(unix))]
type StreamWriter = std::net::TcpStream;

struct BridgeInner {
    snapshot: Option<GuiSnapshot>,
    incoming_annotations: VecDeque<GuiAnnotation>,
    clients: Vec<StreamWriter>,
    snapshot_seq: u64,
    client_info: Option<(String, u32)>,
}

pub struct GuiBridgeHub {
    socket_path: PathBuf,
    stop: Arc<AtomicBool>,
    state: Arc<(Mutex<BridgeInner>, Condvar)>,
    accept_thread: Option<JoinHandle<()>>,
}

impl GuiBridgeHub {
    pub fn bind(path: &Path) -> Result<Self, String> {
        if let Some(parent) = path.parent()
            && !parent.as_os_str().is_empty()
        {
            fs::create_dir_all(parent).map_err(|e| format!("GUI socket dir error: {e}"))?;
        }
        let _ = fs::remove_file(path);
        let stop = Arc::new(AtomicBool::new(false));
        let state = Arc::new((
            Mutex::new(BridgeInner {
                snapshot: None,
                incoming_annotations: VecDeque::new(),
                clients: Vec::new(),
                snapshot_seq: 0,
                client_info: None,
            }),
            Condvar::new(),
        ));

        #[cfg(unix)]
        let listener = {
            use std::os::unix::fs::PermissionsExt;
            use std::os::unix::net::UnixListener;
            let listener = UnixListener::bind(path).map_err(|e| {
                format!(
                    "Failed to bind GUI bridge Unix socket '{}': {e}",
                    path.display()
                )
            })?;
            let _ = fs::set_permissions(path, fs::Permissions::from_mode(0o600));
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("Failed to configure GUI socket: {e}"))?;
            listener
        };

        #[cfg(not(unix))]
        let listener = {
            use std::net::TcpListener;
            let listener = TcpListener::bind("127.0.0.1:0")
                .map_err(|e| format!("Failed to bind GUI loopback bridge: {e}"))?;
            let addr = listener
                .local_addr()
                .map_err(|e| format!("Failed to read bridge address: {e}"))?;
            fs::write(path, addr.to_string())
                .map_err(|e| format!("Failed to write GUI bridge endpoint file: {e}"))?;
            listener
                .set_nonblocking(true)
                .map_err(|e| format!("Failed to configure GUI bridge: {e}"))?;
            listener
        };

        let stop_bg = Arc::clone(&stop);
        let state_bg = Arc::clone(&state);
        let accept_thread = thread::Builder::new()
            .name("zeus-gui-bridge".into())
            .spawn(move || {
                while !stop_bg.load(Ordering::Relaxed) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            let _ = stream.set_nonblocking(false);
                            if let Ok(writer) = stream.try_clone() {
                                let (lock, cv) = &*state_bg;
                                let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
                                guard.clients.push(writer);
                                cv.notify_all();
                            }
                            let state_reader = Arc::clone(&state_bg);
                            let stop_reader = Arc::clone(&stop_bg);
                            let _ = thread::Builder::new().name("zeus-gui-client".into()).spawn(
                                move || {
                                    let _ =
                                        stream.set_read_timeout(Some(Duration::from_millis(200)));
                                    let mut reader = BufReader::new(stream);
                                    let mut line = String::new();
                                    while !stop_reader.load(Ordering::Relaxed) {
                                        line.clear();
                                        match reader.read_line(&mut line) {
                                            Ok(0) => break,
                                            Ok(_) => {
                                                let trimmed = line.trim();
                                                if trimmed.is_empty() {
                                                    continue;
                                                }
                                                if let Ok(msg) =
                                                    serde_json::from_str::<GuiMessage>(trimmed)
                                                {
                                                    Self::handle_incoming(&state_reader, msg);
                                                }
                                            }
                                            Err(err)
                                                if matches!(
                                                    err.kind(),
                                                    std::io::ErrorKind::WouldBlock
                                                        | std::io::ErrorKind::TimedOut
                                                ) =>
                                            {
                                                continue;
                                            }
                                            Err(_) => break,
                                        }
                                    }
                                },
                            );
                        }
                        Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                        }
                        Err(_) => {
                            thread::sleep(Duration::from_millis(50));
                        }
                    }
                }
            })
            .map_err(|e| format!("Failed to start GUI bridge thread: {e}"))?;

        Ok(Self {
            socket_path: path.to_path_buf(),
            stop,
            state,
            accept_thread: Some(accept_thread),
        })
    }

    fn handle_incoming(state: &Arc<(Mutex<BridgeInner>, Condvar)>, msg: GuiMessage) {
        let (lock, cv) = &**state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        match msg {
            GuiMessage::Hello {
                client,
                pid,
                snapshot,
            } => {
                guard.client_info = Some((client, pid));
                guard.snapshot = Some(snapshot);
                guard.snapshot_seq = guard.snapshot_seq.wrapping_add(1);
                cv.notify_all();
            }
            GuiMessage::Snapshot(snapshot) => {
                guard.snapshot = Some(snapshot);
                guard.snapshot_seq = guard.snapshot_seq.wrapping_add(1);
                cv.notify_all();
            }
            GuiMessage::AnnotationChanged(ann) => {
                if guard.incoming_annotations.len() >= 1024 {
                    guard.incoming_annotations.pop_front();
                }
                guard.incoming_annotations.push_back(ann);
                cv.notify_all();
            }
            GuiMessage::Ack { .. }
            | GuiMessage::ShowInGui { .. }
            | GuiMessage::SyncAnnotation(_)
            | GuiMessage::RequestSnapshot => {}
        }
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn is_connected(&self) -> bool {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        !guard.clients.is_empty()
    }

    pub fn client_info(&self) -> Option<(String, u32)> {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.client_info.clone()
    }

    pub fn latest_snapshot(&self) -> Option<GuiSnapshot> {
        let (lock, _) = &*self.state;
        let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.snapshot.clone()
    }

    pub fn drain_incoming_annotations(&self) -> Vec<GuiAnnotation> {
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        guard.incoming_annotations.drain(..).collect()
    }

    fn broadcast(&self, msg: &GuiMessage) -> usize {
        let Ok(mut payload) = serde_json::to_vec(msg) else {
            return 0;
        };
        payload.push(b'\n');
        let (lock, _) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        let mut delivered = 0usize;
        guard.clients.retain_mut(|client| {
            let ok = client.write_all(&payload).is_ok() && client.flush().is_ok();
            if ok {
                delivered += 1;
            }
            ok
        });
        delivered
    }

    pub fn send_show_in_gui(&self, address: u64, view: Option<String>) -> usize {
        self.broadcast(&GuiMessage::ShowInGui { address, view })
    }

    pub fn send_sync_annotation(&self, annotation: GuiAnnotation) -> usize {
        self.broadcast(&GuiMessage::SyncAnnotation(annotation))
    }

    pub fn request_snapshot_sync(&self, timeout: Duration) -> Option<GuiSnapshot> {
        let seq_before = {
            let (lock, _) = &*self.state;
            let guard = lock.lock().unwrap_or_else(|e| e.into_inner());
            guard.snapshot_seq
        };
        if self.broadcast(&GuiMessage::RequestSnapshot) == 0 {
            return self.latest_snapshot();
        }
        let deadline = Instant::now() + timeout;
        let (lock, cv) = &*self.state;
        let mut guard = lock.lock().unwrap_or_else(|e| e.into_inner());
        while guard.snapshot_seq == seq_before {
            let now = Instant::now();
            if now >= deadline {
                break;
            }
            let (next_guard, _) = cv
                .wait_timeout(guard, deadline - now)
                .unwrap_or_else(|e| e.into_inner());
            guard = next_guard;
        }
        guard.snapshot.clone()
    }
}

impl Drop for GuiBridgeHub {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(handle) = self.accept_thread.take() {
            let _ = handle.join();
        }
        let _ = fs::remove_file(&self.socket_path);
    }
}

pub struct GuiBridgeClient {
    socket_path: PathBuf,
    writer: Mutex<StreamWriter>,
    rx: mpsc::Receiver<GuiMessage>,
    stop: Arc<AtomicBool>,
}

impl GuiBridgeClient {
    pub fn connect(path: &Path, hello_snapshot: GuiSnapshot) -> Result<Self, String> {
        #[cfg(unix)]
        let stream = {
            use std::os::unix::net::UnixStream;
            UnixStream::connect(path).map_err(|e| {
                format!(
                    "Failed to connect to GUI bridge socket '{}': {e}",
                    path.display()
                )
            })?
        };
        #[cfg(not(unix))]
        let stream = {
            use std::net::TcpStream;
            let addr = fs::read_to_string(path).map_err(|e| {
                format!(
                    "Failed to read GUI bridge endpoint '{}': {e}",
                    path.display()
                )
            })?;
            TcpStream::connect(addr.trim()).map_err(|e| {
                format!(
                    "Failed to connect to GUI loopback bridge '{}': {e}",
                    addr.trim()
                )
            })?
        };

        let _ = stream.set_read_timeout(Some(Duration::from_millis(150)));
        let writer = stream
            .try_clone()
            .map_err(|e| format!("Failed to clone GUI bridge stream: {e}"))?;
        let (tx, rx) = mpsc::channel();
        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);

        thread::Builder::new()
            .name("zeus-ui-bridge-client".into())
            .spawn(move || {
                let mut reader = BufReader::new(stream);
                let mut line = String::new();
                while !stop_bg.load(Ordering::Relaxed) {
                    line.clear();
                    match reader.read_line(&mut line) {
                        Ok(0) => break,
                        Ok(_) => {
                            let trimmed = line.trim();
                            if trimmed.is_empty() {
                                continue;
                            }
                            if let Ok(msg) = serde_json::from_str::<GuiMessage>(trimmed)
                                && tx.send(msg).is_err()
                            {
                                break;
                            }
                        }
                        Err(err)
                            if matches!(
                                err.kind(),
                                std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                            ) =>
                        {
                            continue;
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|e| format!("Failed to spawn GUI bridge reader: {e}"))?;

        let client = Self {
            socket_path: path.to_path_buf(),
            writer: Mutex::new(writer),
            rx,
            stop,
        };
        client.send(&GuiMessage::Hello {
            client: "zeus-ui".into(),
            pid: std::process::id(),
            snapshot: hello_snapshot,
        })?;
        Ok(client)
    }

    pub fn socket_path(&self) -> &Path {
        &self.socket_path
    }

    pub fn try_recv(&self) -> Option<GuiMessage> {
        self.rx.try_recv().ok()
    }

    fn send(&self, msg: &GuiMessage) -> Result<(), String> {
        let mut payload = serde_json::to_vec(msg).map_err(|e| e.to_string())?;
        payload.push(b'\n');
        let mut writer = self.writer.lock().unwrap_or_else(|e| e.into_inner());
        writer
            .write_all(&payload)
            .and_then(|_| writer.flush())
            .map_err(|e| format!("GUI bridge send failed: {e}"))
    }

    pub fn send_snapshot(&self, snapshot: GuiSnapshot) -> Result<(), String> {
        self.send(&GuiMessage::Snapshot(snapshot))
    }

    pub fn send_annotation(&self, annotation: GuiAnnotation) -> Result<(), String> {
        self.send(&GuiMessage::AnnotationChanged(annotation))
    }
}

impl Drop for GuiBridgeClient {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn gui_bridge_hub_client_roundtrip() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("zeus_gui.sock");
        let hub = GuiBridgeHub::bind(&sock).expect("bind hub");

        let client = GuiBridgeClient::connect(
            &sock,
            GuiSnapshot {
                binary_path: Some("/bin/ls".into()),
                address: 0x401000,
                address_hex: "0x401000".into(),
                function_name: Some("main".into()),
                view: "pseudocode".into(),
                hex_offset: 0,
                selected_token: None,
                annotation_count: 0,
                revision: 1,
            },
        )
        .expect("connect client");

        let mut connected = false;
        for _ in 0..40 {
            if hub.is_connected() && hub.latest_snapshot().is_some() {
                connected = true;
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(connected, "hub should observe connected client Hello");

        assert_eq!(
            hub.send_show_in_gui(0x402000, Some("disassembly".into())),
            1
        );
        hub.send_sync_annotation(GuiAnnotation {
            address: 0x402000,
            label: "parse_hdr".into(),
            note: "agent comment".into(),
            bookmarked: true,
            author: "agent".into(),
        });

        let mut received = Vec::new();
        for _ in 0..40 {
            while let Some(msg) = client.try_recv() {
                received.push(msg);
            }
            if received.len() >= 2 {
                break;
            }
            thread::sleep(Duration::from_millis(10));
        }
        assert!(matches!(
            received.first(),
            Some(GuiMessage::ShowInGui {
                address: 0x402000,
                ..
            })
        ));
        assert!(matches!(
            received.get(1),
            Some(GuiMessage::SyncAnnotation(GuiAnnotation {
                address: 0x402000,
                ..
            }))
        ));

        client
            .send_snapshot(GuiSnapshot {
                binary_path: Some("/bin/ls".into()),
                address: 0x402000,
                address_hex: "0x402000".into(),
                function_name: Some("parse_hdr".into()),
                view: "disassembly".into(),
                hex_offset: 0x200,
                selected_token: Some("v1".into()),
                annotation_count: 1,
                revision: 2,
            })
            .expect("send snapshot");
        client
            .send_annotation(GuiAnnotation {
                address: 0x403000,
                label: "gui_fn".into(),
                note: "user note".into(),
                bookmarked: false,
                author: "user".into(),
            })
            .expect("send annotation");

        let mut got_ann = false;
        let mut got_snap = false;
        for _ in 0..40 {
            if hub
                .latest_snapshot()
                .is_some_and(|s| s.address == 0x402000 && s.selected_token.as_deref() == Some("v1"))
            {
                got_snap = true;
            }
            if !hub.drain_incoming_annotations().is_empty() {
                got_ann = true;
            }
            if got_snap && got_ann {
                break;
            }
            thread::sleep(Duration::from_millis(15));
        }
        assert!(got_snap, "hub should observe updated snapshot");
        assert!(got_ann, "hub should receive GUI annotation");
    }
}
