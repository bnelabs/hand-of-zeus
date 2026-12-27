#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unwrap_used))]
//! Loopback Streamable HTTP MCP transport (`--mcp-http 127.0.0.1:<port>`).
//! Allows multiple AI agents to query a single loaded workspace/DSC index concurrently via
//! shared `RwLock<Session>` read access while serializing mutating tools with revision guards.

use crate::{
    InputKind, Launch, TOOLS,
    dispatch::is_read_only_tool,
    mcp::compact_structured_summary,
    parse_tools_list_detail,
    session::{Session, SessionReply},
    tools_list_for_profiles,
};
use serde::Serialize;
use serde_json::{Value, json, value::RawValue};
use std::collections::{BTreeMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, TcpListener, TcpStream};
use std::path::Path;
use std::sync::{
    Arc, Condvar, Mutex, RwLock,
    atomic::{AtomicBool, AtomicU64, Ordering},
};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_HTTP_BODY_BYTES: usize = 8 * 1024 * 1024;
const MAX_HTTP_HEADERS: usize = 64;
const MAX_HEADER_LINE_BYTES: usize = 8 * 1024;
const MAX_HTTP_CLIENTS: usize = 1024;
const CLIENT_TTL: Duration = Duration::from_secs(3600);

#[derive(Serialize)]
struct ToolReply<'a> {
    jsonrpc: &'static str,
    id: &'a Value,
    result: ToolContent<'a>,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ToolContent<'a> {
    content: [TextContent<'a>; 1],
    is_error: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    structured_content: Option<&'a RawValue>,
}

#[derive(Serialize)]
struct TextContent<'a> {
    #[serde(rename = "type")]
    kind: &'static str,
    text: &'a str,
}

#[derive(Clone, Copy)]
struct ClientSession {
    protocol: &'static str,
    last_seen: Instant,
}

struct ServerState {
    session: RwLock<Session>,
    clients: Mutex<BTreeMap<String, ClientSession>>,
    inflight: Mutex<BTreeMap<(String, String), Arc<AtomicBool>>>,
    next_client_id: AtomicU64,
    allow_non_loopback: bool,
}

struct InflightGuard<'a> {
    state: &'a ServerState,
    key: (String, String),
}

impl Drop for InflightGuard<'_> {
    fn drop(&mut self) {
        if let Ok(mut map) = self.state.inflight.lock() {
            map.remove(&self.key);
        }
    }
}

struct WorkQueue {
    streams: VecDeque<TcpStream>,
    closed: bool,
}

struct WorkPool {
    state: Mutex<WorkQueue>,
    has_work: Condvar,
    has_space: Condvar,
    capacity: usize,
}

impl WorkPool {
    fn new(capacity: usize) -> Self {
        Self {
            state: Mutex::new(WorkQueue {
                streams: VecDeque::with_capacity(capacity),
                closed: false,
            }),
            has_work: Condvar::new(),
            has_space: Condvar::new(),
            capacity: capacity.max(1),
        }
    }

    fn push(&self, stream: TcpStream) -> bool {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        while guard.streams.len() >= self.capacity && !guard.closed {
            guard = self
                .has_space
                .wait(guard)
                .unwrap_or_else(|e| e.into_inner());
        }
        if guard.closed {
            return false;
        }
        guard.streams.push_back(stream);
        self.has_work.notify_one();
        true
    }

    fn pop(&self) -> Option<TcpStream> {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        loop {
            if let Some(stream) = guard.streams.pop_front() {
                self.has_space.notify_one();
                return Some(stream);
            }
            if guard.closed {
                return None;
            }
            guard = self.has_work.wait(guard).unwrap_or_else(|e| e.into_inner());
        }
    }

    fn close(&self) {
        let mut guard = self.state.lock().unwrap_or_else(|e| e.into_inner());
        guard.closed = true;
        self.has_work.notify_all();
        self.has_space.notify_all();
    }
}

pub struct McpHttpServer {
    pub addr: SocketAddr,
    stop: Arc<AtomicBool>,
    handle: Option<JoinHandle<()>>,
}

impl McpHttpServer {
    pub fn spawn(
        bind_addr: &str,
        allow_non_loopback: bool,
        launch: Launch,
    ) -> Result<Self, String> {
        let sock_addr: SocketAddr = bind_addr
            .parse()
            .map_err(|e| format!("Invalid --mcp-http bind address '{bind_addr}': {e}"))?;
        if !sock_addr.ip().is_loopback() && !allow_non_loopback {
            return Err(format!(
                "Refusing non-loopback --mcp-http bind address '{}'. Bind to 127.0.0.1:<port> or [::1]:<port> (or pass --allow-non-loopback explicitly).",
                sock_addr
            ));
        }

        let mut session = Session::new(launch);
        session.ensure_loaded_lazy()?;
        let state = Arc::new(ServerState {
            session: RwLock::new(session),
            clients: Mutex::new(BTreeMap::new()),
            inflight: Mutex::new(BTreeMap::new()),
            next_client_id: AtomicU64::new(1),
            allow_non_loopback,
        });

        let listener = TcpListener::bind(sock_addr)
            .map_err(|e| format!("Failed to bind MCP HTTP server on {sock_addr}: {e}"))?;
        let addr = listener
            .local_addr()
            .map_err(|e| format!("Failed reading MCP HTTP local_addr: {e}"))?;

        let worker_count = zeus_core::HostComputeProfile::detect().http_worker_threads;
        let pool = Arc::new(WorkPool::new(worker_count.saturating_mul(4)));
        let mut workers = Vec::with_capacity(worker_count);
        for idx in 0..worker_count {
            let worker_pool = Arc::clone(&pool);
            let worker_state = Arc::clone(&state);
            let join = thread::Builder::new()
                .name(format!("zeus-mcp-worker-{idx}"))
                .spawn(move || {
                    while let Some(stream) = worker_pool.pop() {
                        let _ = handle_connection(stream, &worker_state);
                    }
                })
                .map_err(|e| format!("Failed spawning MCP HTTP worker thread: {e}"))?;
            workers.push(join);
        }

        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let handle = thread::Builder::new()
            .name("zeus-mcp-http".into())
            .spawn(move || {
                while !stop_flag.load(Ordering::SeqCst) {
                    match listener.accept() {
                        Ok((stream, _peer)) => {
                            if stop_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            if !pool.push(stream) {
                                break;
                            }
                        }
                        Err(_) => {
                            if stop_flag.load(Ordering::SeqCst) {
                                break;
                            }
                            thread::sleep(Duration::from_millis(5));
                        }
                    }
                }
                pool.close();
                for worker in workers {
                    let _ = worker.join();
                }
            })
            .map_err(|e| format!("Failed spawning MCP HTTP accept thread: {e}"))?;

        Ok(Self {
            addr,
            stop,
            handle: Some(handle),
        })
    }

    pub fn url(&self) -> String {
        format!("http://{}/mcp", self.addr)
    }

    fn stop_and_join(&mut self) {
        self.stop.store(true, Ordering::SeqCst);
        if let Some(handle) = self.handle.take() {
            let wake_addr = match self.addr.ip() {
                IpAddr::V4(ip) if ip.is_unspecified() => {
                    SocketAddr::from((Ipv4Addr::LOCALHOST, self.addr.port()))
                }
                IpAddr::V6(ip) if ip.is_unspecified() => {
                    SocketAddr::from((Ipv6Addr::LOCALHOST, self.addr.port()))
                }
                _ => self.addr,
            };
            let _ = TcpStream::connect_timeout(&wake_addr, Duration::from_millis(200));
            let _ = handle.join();
        }
    }

    pub fn shutdown(mut self) {
        self.stop_and_join();
    }
}

impl Drop for McpHttpServer {
    fn drop(&mut self) {
        self.stop_and_join();
    }
}

pub fn spawn_for_path(
    bind_addr: &str,
    allow_non_loopback: bool,
    input: Option<&Path>,
    kind: InputKind,
    output_dir: Option<&Path>,
) -> Result<McpHttpServer, String> {
    let launch = Launch {
        input: input.map(Path::to_path_buf),
        kind,
        raw: None,
        output_dir: output_dir.map(Path::to_path_buf),
        ..Launch::default()
    };
    McpHttpServer::spawn(bind_addr, allow_non_loopback, launch)
}

pub(crate) fn serve_blocking(
    bind_addr: &str,
    allow_non_loopback: bool,
    launch: Launch,
) -> Result<(), String> {
    let server = McpHttpServer::spawn(bind_addr, allow_non_loopback, launch)?;
    eprintln!(
        "{}",
        json!({
            "event": "mcp_http_listening",
            "url": server.url(),
            "addr": server.addr.to_string(),
        })
    );
    let sig = zeus_core::signal::wait_for_shutdown_signal();
    eprintln!(
        "{}",
        json!({
            "event": "mcp_http_shutdown",
            "signal": sig,
        })
    );
    server.shutdown();
    Ok(())
}

fn read_line_bounded(reader: &mut impl BufRead, max_bytes: usize) -> Result<Option<String>, ()> {
    let mut buf = Vec::new();
    let n = reader
        .by_ref()
        .take(max_bytes as u64 + 1)
        .read_until(b'\n', &mut buf)
        .map_err(|_| ())?;
    if n == 0 {
        return Ok(None);
    }
    if n > max_bytes {
        return Err(());
    }
    String::from_utf8(buf).map(Some).map_err(|_| ())
}

fn is_loopback_host(host: &str) -> bool {
    let trimmed = host.trim();
    if trimmed.is_empty() {
        return false;
    }
    let host_only = if trimmed.starts_with('[') {
        let Some(end) = trimmed.find(']') else {
            return false;
        };
        let rest = &trimmed[end + 1..];
        if !rest.is_empty() && (!rest.starts_with(':') || rest[1..].parse::<u16>().is_err()) {
            return false;
        }
        &trimmed[1..end]
    } else if let Some((h, p)) = trimmed.rsplit_once(':') {
        if p.parse::<u16>().is_err() {
            return false;
        }
        h
    } else {
        trimmed
    };
    if host_only.eq_ignore_ascii_case("localhost") {
        return true;
    }
    host_only.parse::<IpAddr>().is_ok_and(|ip| ip.is_loopback())
}

fn is_loopback_origin(origin: &str) -> bool {
    let trimmed = origin.trim();
    let Some(rest) = trimmed
        .strip_prefix("http://")
        .or_else(|| trimmed.strip_prefix("https://"))
    else {
        return false;
    };
    let authority = rest.split('/').next().unwrap_or("");
    if authority.contains('@') {
        return false;
    }
    is_loopback_host(authority)
}

enum ChunkedReadError {
    BadRequest(&'static str),
    TooLarge,
}

fn read_chunked_body(
    reader: &mut impl BufRead,
    max_bytes: usize,
) -> Result<Vec<u8>, ChunkedReadError> {
    let mut body = Vec::new();
    loop {
        let Some(size_line) = read_line_bounded(reader, 4096)
            .map_err(|()| ChunkedReadError::BadRequest("Invalid chunk header."))?
        else {
            return Err(ChunkedReadError::BadRequest(
                "Unexpected EOF in chunked body.",
            ));
        };
        let hex_part = size_line
            .trim_end_matches(['\r', '\n'])
            .split(';')
            .next()
            .unwrap_or("")
            .trim();
        let chunk_len = usize::from_str_radix(hex_part, 16)
            .map_err(|_| ChunkedReadError::BadRequest("Malformed chunk size."))?;
        if chunk_len == 0 {
            for _ in 0..=MAX_HTTP_HEADERS {
                let Some(trailer) = read_line_bounded(reader, MAX_HEADER_LINE_BYTES)
                    .map_err(|()| ChunkedReadError::BadRequest("Invalid chunk trailer."))?
                else {
                    break;
                };
                if trailer.trim_end_matches(['\r', '\n']).is_empty() {
                    return Ok(body);
                }
            }
            return Err(ChunkedReadError::BadRequest("Unterminated chunk trailers."));
        }
        if body.len().saturating_add(chunk_len) > max_bytes {
            return Err(ChunkedReadError::TooLarge);
        }
        let start = body.len();
        body.resize(start + chunk_len, 0);
        reader
            .read_exact(&mut body[start..])
            .map_err(|_| ChunkedReadError::BadRequest("Truncated HTTP chunk."))?;
        let mut crlf = [0u8; 2];
        reader
            .read_exact(&mut crlf)
            .map_err(|_| ChunkedReadError::BadRequest("Missing CRLF after HTTP chunk."))?;
        if crlf != *b"\r\n" {
            return Err(ChunkedReadError::BadRequest(
                "Invalid CRLF after HTTP chunk.",
            ));
        }
    }
}

fn handle_connection(mut stream: TcpStream, state: &ServerState) -> Result<(), String> {
    let _ = stream.set_read_timeout(Some(Duration::from_secs(30)));
    let _ = stream.set_write_timeout(Some(Duration::from_secs(30)));

    let mut reader = BufReader::new(
        stream
            .try_clone()
            .map_err(|e| format!("Failed cloning TCP stream: {e}"))?,
    );
    let request_line = match read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES) {
        Ok(Some(line)) => line,
        Ok(None) => return Ok(()),
        Err(()) => {
            return write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "application/json",
                None,
                br#"{"error":"HTTP request line exceeds limit"}"#,
            );
        }
    };
    let mut req_parts = request_line.split_whitespace();
    let method = req_parts.next().unwrap_or("");
    let raw_target = req_parts.next().unwrap_or("/");
    let path = raw_target.split('?').next().unwrap_or("/");

    let mut headers: BTreeMap<String, String> = BTreeMap::new();
    let mut content_length: Option<usize> = None;
    let mut bad_content_length = false;
    let mut headers_terminated = false;
    for _ in 0..=MAX_HTTP_HEADERS {
        let Ok(line_opt) = read_line_bounded(&mut reader, MAX_HEADER_LINE_BYTES) else {
            return write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "application/json",
                None,
                br#"{"error":"HTTP header line exceeds 8 KiB limit"}"#,
            );
        };
        let Some(line) = line_opt else {
            headers_terminated = true;
            break;
        };
        let trimmed = line.trim_end_matches(['\r', '\n']);
        if trimmed.is_empty() {
            headers_terminated = true;
            break;
        }
        if headers.len() >= MAX_HTTP_HEADERS {
            return write_http_response(
                &mut stream,
                431,
                "Request Header Fields Too Large",
                "application/json",
                None,
                br#"{"error":"Too many HTTP headers"}"#,
            );
        }
        if let Some((k, v)) = trimmed.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-length" {
                match val.parse::<usize>() {
                    Ok(len) => content_length = Some(len),
                    Err(_) => bad_content_length = true,
                }
            }
            headers.insert(key, val);
        }
    }
    if !headers_terminated {
        return write_http_response(
            &mut stream,
            431,
            "Request Header Fields Too Large",
            "application/json",
            None,
            br#"{"error":"HTTP headers exceed maximum count"}"#,
        );
    }

    if !state.allow_non_loopback {
        if let Some(origin) = headers.get("origin")
            && !is_loopback_origin(origin)
        {
            return write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                None,
                br#"{"error":"Forbidden non-loopback Origin header"}"#,
            );
        }
        if let Some(host) = headers.get("host")
            && !is_loopback_host(host)
        {
            return write_http_response(
                &mut stream,
                403,
                "Forbidden",
                "application/json",
                None,
                br#"{"error":"Forbidden non-loopback Host header"}"#,
            );
        }
    }

    let is_chunked = headers
        .get("transfer-encoding")
        .is_some_and(|te| te.to_ascii_lowercase().contains("chunked"));

    let body = if is_chunked {
        match read_chunked_body(&mut reader, MAX_HTTP_BODY_BYTES) {
            Ok(bytes) => bytes,
            Err(ChunkedReadError::TooLarge) => {
                return write_http_response(
                    &mut stream,
                    413,
                    "Payload Too Large",
                    "application/json",
                    None,
                    br#"{"error":"MCP HTTP body exceeds 8 MiB limit"}"#,
                );
            }
            Err(ChunkedReadError::BadRequest(msg)) => {
                let err_json = json!({"error": msg}).to_string();
                return write_http_response(
                    &mut stream,
                    400,
                    "Bad Request",
                    "application/json",
                    None,
                    err_json.as_bytes(),
                );
            }
        }
    } else if bad_content_length {
        return write_http_response(
            &mut stream,
            400,
            "Bad Request",
            "application/json",
            None,
            br#"{"error":"Invalid Content-Length header"}"#,
        );
    } else {
        let len = content_length.unwrap_or(0);
        if len > MAX_HTTP_BODY_BYTES {
            return write_http_response(
                &mut stream,
                413,
                "Payload Too Large",
                "application/json",
                None,
                br#"{"error":"MCP HTTP body exceeds 8 MiB limit"}"#,
            );
        }
        let mut buf = vec![0u8; len];
        if len > 0 {
            reader
                .read_exact(&mut buf)
                .map_err(|e| format!("HTTP body read failed: {e}"))?;
        }
        buf
    };

    match (method, path) {
        ("GET", "/health") => {
            let guard = state
                .session
                .read()
                .map_err(|_| "Session RwLock poisoned".to_string())?;
            let payload = json!({
                "status": "ok",
                "transport": "mcp-http",
                "loaded": guard.identity().is_some(),
                "artifact": guard.identity(),
                "mapping_revision": guard.mapping_revision(),
            });
            let bytes = serde_json::to_vec(&payload).map_err(|e| e.to_string())?;
            write_http_response(&mut stream, 200, "OK", "application/json", None, &bytes)
        }
        ("DELETE", "/mcp" | "/") => {
            if let Some(sid) = headers.get("mcp-session-id") {
                if let Ok(mut clients) = state.clients.lock() {
                    clients.remove(sid);
                }
                if let Ok(inflight) = state.inflight.lock() {
                    for ((session_id, _), flag) in inflight.iter() {
                        if session_id == sid {
                            flag.store(true, Ordering::Relaxed);
                        }
                    }
                }
            }
            write_http_response(&mut stream, 200, "OK", "application/json", None, b"{}")
        }
        ("POST", "/mcp" | "/") => {
            let wants_sse = headers
                .get("accept")
                .is_some_and(|a| a.to_ascii_lowercase().contains("text/event-stream"));
            let req_session_id = headers.get("mcp-session-id").cloned();
            handle_jsonrpc_post(
                &mut stream,
                state,
                &body,
                req_session_id.as_deref(),
                wants_sse,
            )
        }
        _ => write_http_response(
            &mut stream,
            404,
            "Not Found",
            "application/json",
            None,
            br#"{"error":"Unknown endpoint; use POST /mcp or GET /health"}"#,
        ),
    }
}

fn cancel_inflight_request(state: &ServerState, sid: Option<&str>, req_id: &Value) {
    let Some(sid) = sid else {
        return;
    };
    let key = (sid.to_owned(), req_id.to_string());
    if let Ok(inflight) = state.inflight.lock()
        && let Some(flag) = inflight.get(&key)
    {
        flag.store(true, Ordering::Relaxed);
    }
}

fn handle_jsonrpc_post(
    stream: &mut TcpStream,
    state: &ServerState,
    body: &[u8],
    req_session_id: Option<&str>,
    wants_sse: bool,
) -> Result<(), String> {
    let request: Value = match serde_json::from_slice(body) {
        Ok(v) => v,
        Err(_) => {
            let err_bytes = serde_json::to_vec(&rpc_error(&Value::Null, -32700, "Invalid JSON."))
                .map_err(|e| e.to_string())?;
            return write_http_response(
                stream,
                400,
                "Bad Request",
                "application/json",
                None,
                &err_bytes,
            );
        }
    };

    let id = request.get("id");
    let method = request.get("method").and_then(Value::as_str);
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || method.is_none()
        || id.is_some_and(|v| !(v.is_string() || v.is_i64() || v.is_u64()))
    {
        let err_bytes = serde_json::to_vec(&rpc_error(
            &Value::Null,
            -32600,
            "Invalid JSON-RPC request.",
        ))
        .map_err(|e| e.to_string())?;
        return write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            None,
            &err_bytes,
        );
    }

    let Some(method) = method else {
        let err_bytes = serde_json::to_vec(&rpc_error(
            &Value::Null,
            -32600,
            "Invalid JSON-RPC request.",
        ))
        .map_err(|e| e.to_string())?;
        return write_http_response(
            stream,
            400,
            "Bad Request",
            "application/json",
            None,
            &err_bytes,
        );
    };
    let params = &request["params"];
    if method == "notifications/cancelled" {
        if let Some(req_id) = params.get("requestId") {
            cancel_inflight_request(state, req_session_id, req_id);
        }
        return write_http_response(stream, 202, "Accepted", "application/json", None, b"");
    }

    let Some(id) = id else {
        return write_http_response(stream, 202, "Accepted", "application/json", None, b"");
    };

    let mut out_session_id = req_session_id.map(str::to_string);
    let reply_bytes: Vec<u8> = match method {
        "ping" => serde_json::to_vec(&rpc_success(id, json!({}))).map_err(|e| e.to_string())?,
        "initialize" => {
            let Some(requested) = params.get("protocolVersion").and_then(Value::as_str) else {
                let err = rpc_error(id, -32602, "Initialize with a protocolVersion.");
                return write_rpc_payload(
                    stream,
                    200,
                    out_session_id.as_deref(),
                    wants_sse,
                    &serde_json::to_vec(&err).map_err(|e| e.to_string())?,
                );
            };
            let supported = PROTOCOLS
                .iter()
                .copied()
                .find(|&v| v == requested)
                .unwrap_or(PROTOCOLS[0]);
            let sid = format!(
                "zeus-mcp-{}",
                state.next_client_id.fetch_add(1, Ordering::Relaxed)
            );
            let now = Instant::now();
            let mut clients = state
                .clients
                .lock()
                .map_err(|_| "Client table lock poisoned".to_string())?;
            clients.retain(|_, c| now.duration_since(c.last_seen) <= CLIENT_TTL);
            while clients.len() >= MAX_HTTP_CLIENTS {
                if let Some(oldest_key) = clients
                    .iter()
                    .min_by_key(|(_, c)| c.last_seen)
                    .map(|(k, _)| k.clone())
                {
                    clients.remove(&oldest_key);
                } else {
                    break;
                }
            }
            clients.insert(
                sid.clone(),
                ClientSession {
                    protocol: supported,
                    last_seen: now,
                },
            );
            out_session_id = Some(sid);
            serde_json::to_vec(&rpc_success(
                id,
                json!({
                    "protocolVersion": supported,
                    "serverInfo": {
                        "name": "zeus",
                        "title": zeus_core::APP_NAME,
                        "version": env!("CARGO_PKG_VERSION")
                    },
                    "capabilities": {"tools": {"listChanged": false}},
                    "instructions": "Concurrent Streamable HTTP MCP session. Start with zeus_overview. Check `origin` tags, `epistemic`, `provenance.summary` Fates, and follow `next_call` pagination hints."
                }),
            ))
            .map_err(|e| e.to_string())?
        }
        "tools/list" => {
            let ver = resolve_client_version(state, req_session_id)?;
            if ver.is_none() {
                if req_session_id.is_some() {
                    return write_http_response(
                        stream,
                        404,
                        "Not Found",
                        "application/json",
                        None,
                        br#"{"error":"Unknown or expired MCP session"}"#,
                    );
                }
                serde_json::to_vec(&rpc_error(id, -32002, "Initialize the session first."))
                    .map_err(|e| e.to_string())?
            } else if params.get("cursor").is_some() {
                serde_json::to_vec(&rpc_error(
                    id,
                    -32602,
                    "The tool list is returned without a cursor.",
                ))
                .map_err(|e| e.to_string())?
            } else {
                match parse_tools_list_detail(params) {
                    Ok(_detail) => {
                        let session_guard = state
                            .session
                            .read()
                            .map_err(|_| "Session RwLock poisoned".to_string())?;
                        serde_json::to_vec(&rpc_success(
                            id,
                            json!({ "tools": tools_list_for_profiles(session_guard.profiles(), session_guard.can_save()) }),
                        ))
                        .map_err(|e| e.to_string())?
                    }
                    Err(msg) => serde_json::to_vec(&rpc_error(id, -32602, msg))
                        .map_err(|e| e.to_string())?,
                }
            }
        }
        "tools/call" => {
            let ver = resolve_client_version(state, req_session_id)?;
            let Some(ver) = ver else {
                if req_session_id.is_some() {
                    return write_http_response(
                        stream,
                        404,
                        "Not Found",
                        "application/json",
                        None,
                        br#"{"error":"Unknown or expired MCP session"}"#,
                    );
                }
                let bytes =
                    serde_json::to_vec(&rpc_error(id, -32002, "Initialize the session first."))
                        .map_err(|e| e.to_string())?;
                return write_rpc_payload(
                    stream,
                    200,
                    out_session_id.as_deref(),
                    wants_sse,
                    &bytes,
                );
            };
            let Some(name) = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| TOOLS.contains(name))
            else {
                let bytes =
                    serde_json::to_vec(&rpc_error(id, -32602, "Unknown or missing tool name."))
                        .map_err(|e| e.to_string())?;
                return write_rpc_payload(
                    stream,
                    200,
                    out_session_id.as_deref(),
                    wants_sse,
                    &bytes,
                );
            };
            {
                let session_guard = state
                    .session
                    .read()
                    .map_err(|_| "Session RwLock poisoned".to_string())?;
                if !session_guard.is_tool_enabled(name) {
                    let msg = format!(
                        "Tool '{name}' is not enabled in profile '{}'. Restart with --tools all or --tools core,<profile>.",
                        session_guard.profiles().label()
                    );
                    let bytes = serde_json::to_vec(&rpc_error(id, -32602, &msg))
                        .map_err(|e| e.to_string())?;
                    return write_rpc_payload(
                        stream,
                        200,
                        out_session_id.as_deref(),
                        wants_sse,
                        &bytes,
                    );
                }
            }
            if params.get("arguments").is_some_and(|a| !a.is_object()) {
                let bytes =
                    serde_json::to_vec(&rpc_error(id, -32602, "Tool arguments must be an object."))
                        .map_err(|e| e.to_string())?;
                return write_rpc_payload(
                    stream,
                    200,
                    out_session_id.as_deref(),
                    wants_sse,
                    &bytes,
                );
            }
            let args = params
                .get("arguments")
                .cloned()
                .unwrap_or_else(|| json!({}));
            let structured = matches!(ver, "2025-06-18" | "2025-11-25");

            let cancel = Arc::new(AtomicBool::new(false));
            let _inflight_guard = if let Some(sid) = req_session_id {
                let key = (sid.to_owned(), id.to_string());
                if let Ok(mut map) = state.inflight.lock() {
                    map.insert(key.clone(), Arc::clone(&cancel));
                }
                Some(InflightGuard { state, key })
            } else {
                None
            };

            // Fast concurrent read path for pure read-only queries under RwLock::read.
            let mut reply_opt: Option<Result<SessionReply, String>> = None;
            if is_read_only_tool(name, &args) {
                let read_guard = state
                    .session
                    .read()
                    .map_err(|_| "Session RwLock poisoned".to_string())?;
                reply_opt = read_guard.call_read_only_with_cancel(
                    name,
                    args.clone(),
                    Some(Arc::clone(&cancel)),
                );
            }
            let result = match reply_opt {
                Some(res) => res,
                None => {
                    let mut write_guard = state
                        .session
                        .write()
                        .map_err(|_| "Session RwLock poisoned".to_string())?;
                    write_guard.call_with_cancel(name, args, Some(Arc::clone(&cancel)), &mut |_| {})
                }
            };
            if cancel.load(Ordering::Relaxed)
                || result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e == "Request cancelled.")
            {
                serde_json::to_vec(&rpc_error(id, -32800, "Request cancelled."))
                    .map_err(|e| e.to_string())?
            } else {
                encode_tool_reply(id, result, structured)?
            }
        }
        _ => serde_json::to_vec(&rpc_error(id, -32601, "Method not supported."))
            .map_err(|e| e.to_string())?,
    };

    write_rpc_payload(
        stream,
        200,
        out_session_id.as_deref(),
        wants_sse,
        &reply_bytes,
    )
}

fn resolve_client_version(
    state: &ServerState,
    req_session_id: Option<&str>,
) -> Result<Option<&'static str>, String> {
    let Some(sid) = req_session_id else {
        return Ok(None);
    };
    let mut clients = state
        .clients
        .lock()
        .map_err(|_| "Client table lock poisoned".to_string())?;
    let now = Instant::now();
    let Some(entry) = clients.get_mut(sid) else {
        return Ok(None);
    };
    if now.duration_since(entry.last_seen) > CLIENT_TTL {
        clients.remove(sid);
        return Ok(None);
    }
    entry.last_seen = now;
    Ok(Some(entry.protocol))
}

fn rpc_success(id: &Value, result: Value) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "result": result,
    })
}

fn rpc_error(id: &Value, code: i32, message: &str) -> Value {
    json!({
        "jsonrpc": "2.0",
        "id": id,
        "error": { "code": code, "message": message },
    })
}

fn encode_tool_reply(
    id: &Value,
    result: Result<impl Serialize, String>,
    structured: bool,
) -> Result<Vec<u8>, String> {
    let serialized = result
        .as_ref()
        .ok()
        .map(serde_json::value::to_raw_value)
        .transpose()
        .map_err(|e| e.to_string())?;
    let summary = serialized
        .as_deref()
        .filter(|_| structured)
        .map(|raw| compact_structured_summary(raw.get()));
    let text = summary
        .as_deref()
        .or_else(|| serialized.as_deref().map(RawValue::get))
        .or_else(|| result.as_ref().err().map(String::as_str))
        .expect("tool returned value or error");
    serde_json::to_vec(&ToolReply {
        jsonrpc: "2.0",
        id,
        result: ToolContent {
            content: [TextContent { kind: "text", text }],
            is_error: result.is_err(),
            structured_content: serialized.as_deref().filter(|_| structured),
        },
    })
    .map_err(|e| e.to_string())
}

fn write_rpc_payload(
    stream: &mut TcpStream,
    status: u16,
    session_id: Option<&str>,
    wants_sse: bool,
    json_bytes: &[u8],
) -> Result<(), String> {
    if wants_sse {
        let line = std::str::from_utf8(json_bytes).map_err(|e| e.to_string())?;
        let sse = format!("event: message\ndata: {line}\n\n");
        write_http_response(
            stream,
            status,
            "OK",
            "text/event-stream; charset=utf-8",
            session_id,
            sse.as_bytes(),
        )
    } else {
        write_http_response(
            stream,
            status,
            "OK",
            "application/json",
            session_id,
            json_bytes,
        )
    }
}

fn write_http_response(
    stream: &mut TcpStream,
    status: u16,
    reason: &str,
    content_type: &str,
    session_id: Option<&str>,
    body: &[u8],
) -> Result<(), String> {
    let session_hdr = session_id
        .map(|sid| format!("Mcp-Session-Id: {sid}\r\n"))
        .unwrap_or_default();
    let header = format!(
        "HTTP/1.1 {status} {reason}\r\n\
         Content-Type: {content_type}\r\n\
         Content-Length: {}\r\n\
         Cache-Control: no-store\r\n\
         Connection: close\r\n\
         {session_hdr}\r\n",
        body.len()
    );
    stream
        .write_all(header.as_bytes())
        .and_then(|_| stream.write_all(body))
        .and_then(|_| stream.flush())
        .map_err(|e| format!("Failed writing HTTP response: {e}"))
}
