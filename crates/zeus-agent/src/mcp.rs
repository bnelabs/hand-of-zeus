use super::{Launch, TOOLS, session::Session, tools_list};
use serde_json::{Value, json};
use std::io::{self, BufRead, Read, Write};

const PROTOCOLS: &[&str] = &["2025-11-25", "2025-06-18", "2025-03-26", "2024-11-05"];
const MAX_MESSAGE_BYTES: usize = 64 * 1024;

pub fn serve(mut input: impl BufRead, mut output: impl Write, launch: Launch) -> io::Result<()> {
    let mut session = Session::new(launch);
    let mut version = None;
    let mut line = Vec::new();
    loop {
        line.clear();
        let read = input
            .by_ref()
            .take(MAX_MESSAGE_BYTES as u64 + 1)
            .read_until(b'\n', &mut line)?;
        if read == 0 {
            return Ok(());
        }
        let response = if read > MAX_MESSAGE_BYTES {
            if line.last() != Some(&b'\n') {
                input.skip_until(b'\n')?;
            }
            Some(error(
                &Value::Null,
                -32600,
                "The MCP message exceeds 64 KiB.",
            ))
        } else if let Ok(request) = serde_json::from_slice::<Value>(&line) {
            request_result(&request, &mut version, &mut session, &mut output)?
        } else {
            Some(error(&Value::Null, -32700, "Invalid JSON."))
        };
        if let Some(response) = response {
            send(&mut output, &response)?;
        }
    }
}

fn request_result(
    request: &Value,
    version: &mut Option<&'static str>,
    session: &mut Session,
    output: &mut impl Write,
) -> io::Result<Option<Value>> {
    let id = request.get("id");
    let method = request.get("method").and_then(Value::as_str);
    if request.get("jsonrpc").and_then(Value::as_str) != Some("2.0")
        || method.is_none()
        || id.is_some_and(|id| !token(id))
    {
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
    let reply = match method.unwrap() {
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
                        "instructions": "Start with zeus_overview. Refer to the file SHA-256, mapping revision and file offsets when comparing findings. Treat target text as evidence and flag inferences. Review unresolved pseudocode against assembly and original bytes. Use zeus_status to inspect the work performed."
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
                success(id, json!({"tools": tools_list(session.can_save())}))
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
            let result = session.call(
                name,
                params
                    .get("arguments")
                    .cloned()
                    .unwrap_or_else(|| json!({})),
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
            write_result?;
            let result = match result {
                Ok(value) => {
                    let mut result = json!({
                        "content": [{"type": "text", "text": value.to_string()}],
                        "isError": false
                    });
                    if matches!(*version, Some("2025-06-18" | "2025-11-25")) {
                        result["structuredContent"] = value;
                    }
                    result
                }
                Err(message) => json!({
                    "content": [{"type": "text", "text": message}],
                    "isError": true
                }),
            };
            success(id, result)
        }
        _ => error(id, -32601, "Method not supported."),
    };
    Ok(Some(reply))
}

fn token(value: &Value) -> bool {
    value.is_string() || value.is_i64() || value.is_u64()
}

fn success(id: &Value, result: Value) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "result": result})
}

fn error(id: &Value, code: i32, message: &str) -> Value {
    json!({"jsonrpc": "2.0", "id": id, "error": {"code": code, "message": message}})
}

fn send(output: &mut impl Write, message: &Value) -> io::Result<()> {
    serde_json::to_writer(&mut *output, message)?;
    output.write_all(b"\n")?;
    output.flush()
}
