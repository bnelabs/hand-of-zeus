#![cfg_attr(not(test), deny(clippy::unwrap_used))]
use super::{Launch, TOOLS, parse_tools_list_detail, session::Session, tools_list_for_profiles};
use serde::Serialize;
use serde_json::{Value, json, value::RawValue};
use std::collections::BTreeMap;
use std::io::{self, BufRead, BufWriter, Read, Write};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, Ordering},
    mpsc,
};

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const DEFAULT_MAX_MESSAGE_BYTES: usize = 16 * 1024 * 1024;
const MIN_MESSAGE_BYTES: usize = 4096;

enum Inbound {
    Message(Value),
    InvalidJson,
    TooLarge(usize),
    ReadError(io::Error),
}

fn effective_max_message_bytes(launch: &Launch) -> usize {
    launch
        .max_message_bytes
        .or_else(|| {
            std::env::var("ZEUS_MCP_MAX_MESSAGE_BYTES")
                .ok()
                .and_then(|s| s.parse::<usize>().ok())
        })
        .unwrap_or(DEFAULT_MAX_MESSAGE_BYTES)
        .max(MIN_MESSAGE_BYTES)
}

fn request_id_key(id: &Value) -> String {
    id.to_string()
}

pub fn serve(mut input: impl BufRead + Send, output: impl Write, launch: Launch) -> io::Result<()> {
    let max_message_bytes = effective_max_message_bytes(&launch);
    let mut output = BufWriter::new(output);
    let mut session = Session::new(launch);
    let mut version = None;
    let inflight: Arc<Mutex<BTreeMap<String, Arc<AtomicBool>>>> =
        Arc::new(Mutex::new(BTreeMap::new()));
    let (tx, rx) = mpsc::channel::<Inbound>();

    std::thread::scope(|scope| {
        let reader_inflight = Arc::clone(&inflight);
        let reader_tx = tx.clone();
        drop(tx);
        scope.spawn(move || {
            let mut line = Vec::new();
            loop {
                line.clear();
                let read = match input
                    .by_ref()
                    .take(max_message_bytes as u64 + 1)
                    .read_until(b'\n', &mut line)
                {
                    Ok(n) => n,
                    Err(e) => {
                        let _ = reader_tx.send(Inbound::ReadError(e));
                        break;
                    }
                };
                if read == 0 {
                    break;
                }
                if read > max_message_bytes {
                    if line.last() != Some(&b'\n')
                        && let Err(e) = input.skip_until(b'\n')
                    {
                        let _ = reader_tx.send(Inbound::ReadError(e));
                        break;
                    }
                    if reader_tx
                        .send(Inbound::TooLarge(max_message_bytes))
                        .is_err()
                    {
                        break;
                    }
                    continue;
                }
                match serde_json::from_slice::<Value>(&line) {
                    Ok(request) => {
                        if request.get("method").and_then(Value::as_str)
                            == Some("notifications/cancelled")
                            && let Some(req_id) = request.pointer("/params/requestId")
                            && token(req_id)
                        {
                            let key = request_id_key(req_id);
                            if let Some(flag) = reader_inflight
                                .lock()
                                .unwrap_or_else(|e| e.into_inner())
                                .get(&key)
                            {
                                flag.store(true, Ordering::Relaxed);
                            }
                            if request.get("id").is_none() {
                                continue;
                            }
                        }
                        if reader_tx.send(Inbound::Message(request)).is_err() {
                            break;
                        }
                    }
                    Err(_) => {
                        if reader_tx.send(Inbound::InvalidJson).is_err() {
                            break;
                        }
                    }
                }
            }
        });

        while let Ok(msg) = rx.recv() {
            let response = match msg {
                Inbound::ReadError(e) => return Err(e),
                Inbound::TooLarge(limit) => Some(error(
                    &Value::Null,
                    -32600,
                    &format!("The MCP message exceeds {limit} bytes."),
                )),
                Inbound::InvalidJson => Some(error(&Value::Null, -32700, "Invalid JSON.")),
                Inbound::Message(request) => {
                    request_result(&request, &mut version, &mut session, &inflight, &mut output)?
                }
            };
            if let Some(response) = response {
                send(&mut output, &response)?;
            }
        }
        Ok(())
    })
}

fn request_result(
    request: &Value,
    version: &mut Option<&'static str>,
    session: &mut Session,
    inflight: &Mutex<BTreeMap<String, Arc<AtomicBool>>>,
    output: &mut impl Write,
) -> io::Result<Option<Value>> {
    let id = request.get("id");
    let method = request.get("method").and_then(Value::as_str);
    let Some(method) = method else {
        return Ok(Some(error(
            &Value::Null,
            -32600,
            "Invalid JSON-RPC request.",
        )));
    };
    if id.is_some_and(|id| !token(id)) {
        return Ok(Some(error(
            &Value::Null,
            -32600,
            "Invalid JSON-RPC request.",
        )));
    }
    let Some(id) = id else {
        return Ok(None);
    };
    let params = &request["params"];
    let reply = match method {
        "ping" => success(id, json!({})),
        "initialize" => match params.get("protocolVersion").and_then(Value::as_str) {
            Some(requested) if version.is_none() => {
                let supported = PROTOCOLS
                    .iter()
                    .copied()
                    .find(|&version| version == requested)
                    .unwrap_or(PROTOCOLS[0]);
                *version = Some(supported);
                success(
                    id,
                    json!({
                        "protocolVersion": supported,
                        "serverInfo": {"name": "zeus", "title": zeus_core::APP_NAME, "version": env!("CARGO_PKG_VERSION")},
                        "capabilities": {"tools": {"listChanged": false}},
                        "instructions": "Start with zeus_overview. Refer to the file SHA-256, mapping revision and file offsets when comparing findings. Check epistemic blind_spots and provenance before trusting decompiled code. Use zeus_open to manage multiple binaries and zeus_gui_session for live GUI sync."
                    }),
                )
            }
            Some(_) => error(id, -32600, "The server is already initialized."),
            None => error(id, -32602, "Initialize with a protocolVersion."),
        },
        _ if version.is_none() => error(id, -32002, "Initialize the server first."),
        "tools/list" => {
            if params.get("cursor").is_some() {
                error(id, -32602, "The tool list is returned without a cursor.")
            } else {
                match parse_tools_list_detail(params) {
                    Ok(_detail) => success(
                        id,
                        json!({"tools": tools_list_for_profiles(session.profiles(), session.can_save())}),
                    ),
                    Err(msg) => error(id, -32602, msg),
                }
            }
        }
        "tools/call" => {
            let Some(name) = params
                .get("name")
                .and_then(Value::as_str)
                .filter(|name| TOOLS.contains(name))
            else {
                return Ok(Some(error(id, -32602, "Unknown or missing tool name.")));
            };
            if !session.is_tool_enabled(name) {
                return Ok(Some(error(
                    id,
                    -32602,
                    &format!(
                        "Tool '{name}' is not enabled in profile '{}'. Restart with --tools all or --tools core,<profile>.",
                        session.profiles().label()
                    ),
                )));
            }
            if params
                .get("arguments")
                .is_some_and(|args| !args.is_object())
            {
                return Ok(Some(error(id, -32602, "Tool arguments must be an object.")));
            }
            let progress_token = params
                .pointer("/_meta/progressToken")
                .filter(|value| token(value));
            let mut progress = 0;
            let mut write_result = Ok(());
            let cancel = Arc::new(AtomicBool::new(false));
            let id_key = request_id_key(id);
            inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .insert(id_key.clone(), Arc::clone(&cancel));
            let result = session.call_with_cancel(
                name,
                params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
                Some(Arc::clone(&cancel)),
                &mut |stage| {
                    if let Some(progress_token) = progress_token
                        && write_result.is_ok()
                    {
                        progress += 1;
                        write_result = send(
                            output,
                            &json!({
                                "jsonrpc": "2.0",
                                "method": "notifications/progress",
                                "params": {
                                    "progressToken": progress_token,
                                    "progress": progress,
                                    "message": stage.replace('_', " ")
                                }
                            }),
                        );
                    }
                },
            );
            inflight
                .lock()
                .unwrap_or_else(|e| e.into_inner())
                .remove(&id_key);
            write_result?;
            if cancel.load(Ordering::Relaxed)
                || result
                    .as_ref()
                    .err()
                    .is_some_and(|e| e == "Request cancelled.")
            {
                return Ok(Some(error(id, -32800, "Request cancelled.")));
            }
            send_tool_result(
                output,
                id,
                result,
                matches!(*version, Some("2025-06-18" | "2025-11-25")),
            )?;
            return Ok(None);
        }
        _ => error(id, -32601, "Method not supported."),
    };
    Ok(Some(reply))
}

fn token(value: &Value) -> bool {
    value.is_string() || value.is_i64() || value.is_u64()
}

fn success(id: &Value, result: Value) -> Value {
    let mut response = json!({"jsonrpc": "2.0", "id": id});
    response["result"] = result;
    response
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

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

pub(crate) fn compact_structured_summary(raw_json: &str) -> String {
    let summary = if let Ok(val) = serde_json::from_str::<Value>(raw_json) {
        if let (Some(sig), Some(line_count)) = (
            val.get("signature").and_then(Value::as_str),
            val.get("lines")
                .and_then(Value::as_array)
                .map(Vec::len)
                .or_else(|| {
                    val.get("code")
                        .and_then(Value::as_str)
                        .map(|code| code.lines().count())
                }),
        ) {
            let status = val
                .get("status")
                .and_then(Value::as_str)
                .unwrap_or("unknown");
            let total = val
                .pointer("/provenance/summary/total_instructions")
                .and_then(Value::as_u64);
            let unacc = val
                .pointer("/provenance/summary/unaccounted")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            let fn_name = val
                .get("function")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty())
                .unwrap_or_else(|| {
                    sig.lines()
                        .last()
                        .unwrap_or(sig)
                        .trim_end_matches('{')
                        .trim()
                });
            let cov = match total {
                Some(t) => format!(", {}/{} insns", t.saturating_sub(unacc), t),
                None => String::new(),
            };
            format!("{fn_name} [{status}{cov}, {line_count}L]")
        } else if let (Some(fmt), Some(arch)) = (
            val.get("format").and_then(Value::as_str),
            val.get("architecture").and_then(Value::as_str),
        ) {
            let bits = val.get("bits").and_then(Value::as_u64).unwrap_or(0);
            let fns = val
                .pointer("/coverage/functions")
                .and_then(Value::as_u64)
                .unwrap_or(0);
            format!("{fmt} {arch} ({bits}-bit, {fns} functions)")
        } else if let Some(items) = val.get("items").and_then(Value::as_array) {
            if let Some(off) = val.get("offset").and_then(Value::as_u64) {
                let next = val
                    .get("next_offset")
                    .and_then(Value::as_u64)
                    .map_or_else(|| "end".into(), |n| n.to_string());
                format!("{} items (offset={off}, next={next})", items.len())
            } else {
                let ok_count = items.iter().filter(|it| it.get("error").is_none()).count();
                format!("batch: {ok_count}/{} items", items.len())
            }
        } else {
            format!("ok ({} bytes in structuredContent)", raw_json.len())
        }
    } else {
        format!("ok ({} bytes in structuredContent)", raw_json.len())
    };
    let max_len = raw_json.len().saturating_sub(1).min(76);
    if summary.len() <= max_len {
        summary
    } else {
        let mut s = summary[..summary.floor_char_boundary(max_len.saturating_sub(3))].to_owned();
        if max_len >= 3 {
            s.push_str("...");
        }
        s
    }
}

fn send_tool_result(
    output: &mut impl Write,
    id: &Value,
    result: Result<impl Serialize, String>,
    structured: bool,
) -> io::Result<()> {
    // Legacy clients (<=2025-03-26) read JSON in content[0].text; structured clients
    // (>=2025-06-18) read structuredContent directly with a compact summary in text.
    let serialized = result
        .as_ref()
        .ok()
        .map(serde_json::value::to_raw_value)
        .transpose()?;
    let summary = serialized
        .as_deref()
        .filter(|_| structured)
        .map(|raw| compact_structured_summary(raw.get()));
    let text = summary
        .as_deref()
        .or_else(|| serialized.as_deref().map(RawValue::get))
        .or_else(|| result.as_ref().err().map(String::as_str))
        .expect("tool returned a value or a message");
    send(
        output,
        &ToolReply {
            jsonrpc: "2.0",
            id,
            result: ToolContent {
                content: [TextContent { kind: "text", text }],
                is_error: result.is_err(),
                structured_content: serialized.as_deref().filter(|_| structured),
            },
        },
    )
}

fn send(output: &mut impl Write, message: &impl Serialize) -> io::Result<()> {
    serde_json::to_writer(&mut *output, message)?;
    output.write_all(b"\n")?;
    output.flush()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tool_reply_keeps_structured_and_legacy_text_equivalent() {
        let payload = json!({
            "items": [{"address": "0x20", "text": "Σ = \"\\\"\n", "padding": "aaaaabbbbbcccccdddddeeeeefffff"}]
        });
        let raw_len = serde_json::to_string(&payload).unwrap().len();
        let mut structured_wire_len = 0usize;
        let mut legacy_wire_len = 0usize;
        for structured in [true, false] {
            let mut output = Vec::new();
            send_tool_result(&mut output, &json!(7), Ok(payload.clone()), structured).unwrap();
            assert_eq!(output.iter().filter(|&&byte| byte == b'\n').count(), 1);
            if structured {
                structured_wire_len = output.len();
            } else {
                legacy_wire_len = output.len();
            }
            let reply: Value = serde_json::from_slice(&output).unwrap();
            assert_eq!(reply["id"], 7);
            let result = &reply["result"];
            assert_eq!(result["isError"], false);
            let text = result["content"][0]["text"].as_str().unwrap();
            if structured {
                assert!(!text.is_empty());
                assert!(text.len() < raw_len);
                assert_eq!(result.get("structuredContent"), Some(&payload));
            } else {
                assert_eq!(serde_json::from_str::<Value>(text).unwrap(), payload);
                assert_eq!(result.get("structuredContent"), None);
            }
        }
        assert!(structured_wire_len > legacy_wire_len);
        // Structured reply avoids duplicating the full JSON payload inside content[0].text.
        assert!(structured_wire_len < legacy_wire_len + 80);

        let mut output = Vec::new();
        send_tool_result(
            &mut output,
            &json!("call"),
            Err::<Value, _>("invalid input".into()),
            true,
        )
        .unwrap();
        let reply: Value = serde_json::from_slice(&output).unwrap();
        let result = &reply["result"];
        assert_eq!(reply["id"], "call");
        assert_eq!(result["isError"], true);
        assert_eq!(result["content"][0]["text"], "invalid input");
        assert!(result.get("structuredContent").is_none());
    }
}
