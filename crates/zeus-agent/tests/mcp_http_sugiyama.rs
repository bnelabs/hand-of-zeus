#![forbid(unsafe_code)]

use serde_json::{Value, json};
use std::io::{BufReader, Cursor, Read, Write};
use std::net::TcpStream;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::thread;
use std::time::Duration;
use zeus_agent::{InputKind, Launch, mcp, mcp_http};

struct HttpReply {
    status: u16,
    content_type: String,
    session_id: Option<String>,
    body: String,
}

fn http_request(
    addr: std::net::SocketAddr,
    method: &str,
    path: &str,
    accept: &str,
    session_id: Option<&str>,
    body: &[u8],
) -> HttpReply {
    let mut stream = TcpStream::connect(addr).expect("connect loopback mcp-http");
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let sid_hdr = session_id
        .map(|s| format!("Mcp-Session-Id: {s}\r\n"))
        .unwrap_or_default();
    let req = format!(
        "{method} {path} HTTP/1.1\r\n\
         Host: {addr}\r\n\
         Accept: {accept}\r\n\
         Content-Type: application/json\r\n\
         Content-Length: {}\r\n\
         Connection: close\r\n\
         {sid_hdr}\r\n",
        body.len()
    );
    stream.write_all(req.as_bytes()).unwrap();
    stream.write_all(body).unwrap();
    stream.flush().unwrap();

    let mut raw = Vec::new();
    stream.read_to_end(&mut raw).unwrap();
    let text = String::from_utf8(raw).expect("utf8 http response");
    let (hdr_block, resp_body) = text.split_once("\r\n\r\n").expect("http header split");
    let mut lines = hdr_block.lines();
    let status_line = lines.next().expect("status line");
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .expect("http status code");
    let mut content_type = String::new();
    let mut out_sid = None;
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            let key = k.trim().to_ascii_lowercase();
            let val = v.trim().to_string();
            if key == "content-type" {
                content_type = val;
            } else if key == "mcp-session-id" {
                out_sid = Some(val);
            }
        }
    }
    HttpReply {
        status,
        content_type,
        session_id: out_sid,
        body: resp_body.to_string(),
    }
}

fn rpc_post(
    addr: std::net::SocketAddr,
    session_id: Option<&str>,
    payload: Value,
) -> (HttpReply, Value) {
    let bytes = serde_json::to_vec(&payload).unwrap();
    let reply = http_request(addr, "POST", "/mcp", "application/json", session_id, &bytes);
    assert_eq!(reply.status, 200, "unexpected status: {}", reply.body);
    let parsed: Value = serde_json::from_str(&reply.body).expect("json-rpc response");
    (reply, parsed)
}

fn parse_tool_payload(rpc: &Value) -> Value {
    let result = &rpc["result"];
    if let Some(sc) = result.get("structuredContent") {
        sc.clone()
    } else {
        let text = result["content"][0]["text"].as_str().unwrap();
        serde_json::from_str(text).unwrap()
    }
}

fn valid_origin(val: &Value) -> bool {
    matches!(
        val.as_str(),
        Some(
            "direct_bytes"
                | "symbol_table"
                | "dwarf"
                | "warp"
                | "flirt"
                | "inferred"
                | "user_annotation"
        )
    )
}

#[test]
fn mcp_http_concurrent_clients_real_tar_and_stdio() {
    let tar_path = Path::new("/usr/bin/tar");
    if !tar_path.exists() {
        return;
    }

    // Strict loopback enforcement: non-loopback must fail unless explicitly opted in.
    let err = mcp_http::spawn_for_path("0.0.0.0:0", false, Some(tar_path), InputKind::File, None)
        .err()
        .expect("non-loopback bind must be rejected by default");
    assert!(err.contains("loopback"));

    let server =
        mcp_http::spawn_for_path("127.0.0.1:0", false, Some(tar_path), InputKind::File, None)
            .expect("spawn loopback mcp http on /usr/bin/tar");
    let addr = server.addr;

    // 6 concurrent HTTP MCP agents sharing the loaded /usr/bin/tar workspace
    let mut handles = Vec::new();
    let sample_fn_loc = Arc::new(std::sync::Mutex::new(Option::<String>::None));
    for cid in 0..6usize {
        let fn_loc_slot = Arc::clone(&sample_fn_loc);
        handles.push(thread::spawn(move || {
            let (init_reply, init_rpc) = rpc_post(
                addr,
                None,
                json!({
                    "jsonrpc": "2.0",
                    "id": 1,
                    "method": "initialize",
                    "params": {
                        "protocolVersion": "2025-11-25",
                        "clientInfo": {"name": format!("agent-{cid}")}
                    }
                }),
            );
            let sid = init_reply
                .session_id
                .expect("Mcp-Session-Id header returned");
            assert_eq!(init_rpc["result"]["protocolVersion"], "2025-11-25");

            let (_, list_rpc) = rpc_post(
                addr,
                Some(&sid),
                json!({
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "tools/list",
                    "params": {}
                }),
            );
            assert_eq!(list_rpc["result"]["tools"].as_array().unwrap().len(), 18);

            // Page 1 functions with small limit to force pagination + next_call
            let (_, fn_p1_rpc) = rpc_post(
                addr,
                Some(&sid),
                json!({
                    "jsonrpc": "2.0",
                    "id": 3,
                    "method": "tools/call",
                    "params": {
                        "name": "zeus_list",
                        "arguments": {"kind": "functions", "page": {"offset": 0, "limit": 5}}
                    }
                }),
            );
            let fn_p1 = parse_tool_payload(&fn_p1_rpc);
            let items = fn_p1["items"].as_array().unwrap();
            assert!(!items.is_empty());
            for item in items {
                assert!(valid_origin(&item["origin"]), "missing origin on {item}");
            }
            let next_call = fn_p1["next_call"].clone();
            assert_eq!(next_call["tool"], "zeus_list");
            assert_eq!(next_call["arguments"]["page"]["offset"], 5);

            // Follow next_call mechanically
            let (_, fn_p2_rpc) = rpc_post(
                addr,
                Some(&sid),
                json!({
                    "jsonrpc": "2.0",
                    "id": 4,
                    "method": "tools/call",
                    "params": {
                        "name": next_call["tool"],
                        "arguments": next_call["arguments"]
                    }
                }),
            );
            let fn_p2 = parse_tool_payload(&fn_p2_rpc);
            assert!(!fn_p2["items"].as_array().unwrap().is_empty());

            // Pick a medium non-PLT function from page 1/2 to inspect refs + decompile_ssa + provenance
            let target_addr = items
                .iter()
                .find_map(|item| item["start"]["address"].as_str().map(str::to_string))
                .expect("function start address");
            {
                let mut g = fn_loc_slot.lock().unwrap();
                if g.is_none() {
                    *g = Some(target_addr.clone());
                }
            }

            let (_, refs_rpc) = rpc_post(
                addr,
                Some(&sid),
                json!({
                    "jsonrpc": "2.0",
                    "id": 5,
                    "method": "tools/call",
                    "params": {
                        "name": "zeus_references",
                        "arguments": {"location": target_addr, "direction": "incoming", "page": {"offset": 0, "limit": 4}}
                    }
                }),
            );
            let refs = parse_tool_payload(&refs_rpc);
            for item in refs["items"].as_array().unwrap() {
                assert!(valid_origin(&item["origin"]));
            }

            let (_, dec_rpc) = rpc_post(
                addr,
                Some(&sid),
                json!({
                    "jsonrpc": "2.0",
                    "id": 6,
                    "method": "tools/call",
                    "params": {
                        "name": "zeus_decompile_ssa",
                        "arguments": {
                            "location": target_addr,
                            "provenance_page": {"offset": 0, "limit": 4},
                            "hir_page": {"offset": 0, "limit": 4}
                        }
                    }
                }),
            );
            let dec = parse_tool_payload(&dec_rpc);
            assert_eq!(dec["origin"], "inferred");
            assert!(valid_origin(&dec["function_origin"]));
            assert_eq!(dec["provenance"]["origin"], "inferred");
            assert!(dec["provenance"]["summary"]["total_instructions"].as_u64().unwrap() > 0);
            if let Some(prov_items) = dec["provenance"]["instructions"]["items"].as_array() {
                for pi in prov_items {
                    assert_eq!(pi["origin"], "direct_bytes");
                    assert!(pi["fate"].get("fate").is_some());
                }
            }
        }));
    }
    for h in handles {
        h.join().expect("client thread finished cleanly");
    }

    // Batch + optimistic revision conflict verification
    let target_loc = sample_fn_loc
        .lock()
        .unwrap()
        .clone()
        .expect("target location captured");
    let (init_a, _) = rpc_post(
        addr,
        None,
        json!({"jsonrpc":"2.0","id":10,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
    );
    let sid_a = init_a.session_id.unwrap();
    let (init_b, _) = rpc_post(
        addr,
        None,
        json!({"jsonrpc":"2.0","id":11,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
    );
    let sid_b = init_b.session_id.unwrap();

    let (_, batch_rpc) = rpc_post(
        addr,
        Some(&sid_a),
        json!({
            "jsonrpc": "2.0",
            "id": 12,
            "method": "tools/call",
            "params": {
                "name": "zeus_decompile_ssa_batch",
                "arguments": { "locations": [target_loc] }
            }
        }),
    );
    let batch = parse_tool_payload(&batch_rpc);
    assert_eq!(batch["items"][0]["provenance"]["origin"], "inferred");
    assert!(
        batch["items"][0]["provenance"]["summary"]["total_instructions"]
            .as_u64()
            .unwrap()
            > 0
    );

    let (_, ov_rpc) = rpc_post(
        addr,
        Some(&sid_a),
        json!({"jsonrpc":"2.0","id":13,"method":"tools/call","params":{"name":"zeus_overview","arguments":{}}}),
    );
    let ov = parse_tool_payload(&ov_rpc);
    let rev = ov["artifact"]["mapping_revision"].as_u64().unwrap();

    // Client A performs valid note at `rev`, then remaps to advance mapping_revision -> rev + 1
    let (_, note_ok) = rpc_post(
        addr,
        Some(&sid_a),
        json!({
            "jsonrpc": "2.0",
            "id": 14,
            "method": "tools/call",
            "params": {
                "name": "zeus_note",
                "arguments": {
                    "location": target_loc,
                    "revision": rev,
                    "label": "x9_verified_fn"
                }
            }
        }),
    );
    assert_eq!(note_ok["result"]["isError"], false);

    let (_, remap_ok) = rpc_post(
        addr,
        Some(&sid_a),
        json!({
            "jsonrpc": "2.0",
            "id": 15,
            "method": "tools/call",
            "params": {
                "name": "zeus_remap",
                "arguments": {
                    "revision": rev,
                    "mapping": {
                        "mode": "raw",
                        "file_offset": 0,
                        "length": 4096,
                        "architecture": "X86_64",
                        "base": "0x400000"
                    }
                }
            }
        }),
    );
    assert_eq!(remap_ok["result"]["isError"], false, "remap_ok={remap_ok}");
    let remap_payload = parse_tool_payload(&remap_ok);
    assert_eq!(remap_payload["changed"], true);

    // Concurrent peer B still holding stale revision `rev` must be rejected
    let (_, note_stale) = rpc_post(
        addr,
        Some(&sid_b),
        json!({
            "jsonrpc": "2.0",
            "id": 16,
            "method": "tools/call",
            "params": {
                "name": "zeus_note",
                "arguments": {
                    "location": target_loc,
                    "revision": rev,
                    "label": "stale_overwrite"
                }
            }
        }),
    );
    assert_eq!(note_stale["result"]["isError"], true);
    assert!(
        note_stale["result"]["content"][0]["text"]
            .as_str()
            .unwrap()
            .contains("revision is stale")
    );

    server.shutdown();

    // Verify stdio MCP on /usr/bin/gzip produces identical next_call, origin, and provenance fields
    let gzip_path = PathBuf::from("/usr/bin/gzip");
    if gzip_path.exists() {
        let reqs = format!(
            "{}\n{}\n",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"zeus_list","arguments":{"kind":"functions","page":{"offset":0,"limit":3}}}})
        );
        let mut out = Vec::new();
        mcp::serve(
            BufReader::new(Cursor::new(reqs.into_bytes())),
            &mut out,
            Launch {
                input: Some(gzip_path),
                kind: InputKind::File,
                raw: None,
                output_dir: None,
                ..Launch::default()
            },
        )
        .expect("stdio mcp serve on /usr/bin/gzip");
        let resp_text = String::from_utf8(out).unwrap();
        let lines: Vec<&str> = resp_text.lines().collect();
        assert_eq!(lines.len(), 2);
        let list_rpc: Value = serde_json::from_str(lines[1]).unwrap();
        let list_payload = parse_tool_payload(&list_rpc);
        assert!(valid_origin(&list_payload["items"][0]["origin"]));
        assert_eq!(list_payload["next_call"]["tool"], "zeus_list");
    }
}

#[test]
fn mcp_http_real_libz_sse_response() {
    let candidate = [
        "/lib/x86_64-linux-gnu/libz.so.1",
        "/usr/lib/x86_64-linux-gnu/libz.so.1",
        "/usr/bin/grep",
        r"C:\Windows\System32\cmd.exe",
    ]
    .into_iter()
    .map(Path::new)
    .find(|p| p.exists());
    let Some(candidate) = candidate else {
        return;
    };

    let server =
        mcp_http::spawn_for_path("127.0.0.1:0", false, Some(candidate), InputKind::File, None)
            .expect("spawn mcp http on libz");
    let addr = server.addr;

    let health = http_request(addr, "GET", "/health", "application/json", None, b"");
    assert_eq!(health.status, 200);
    let hjson: Value = serde_json::from_str(&health.body).unwrap();
    assert_eq!(hjson["status"], "ok");
    assert_eq!(hjson["transport"], "mcp-http");
    assert_eq!(hjson["loaded"], true);

    // Initialize + invoke overview expecting text/event-stream SSE framing
    let (init_r, _) = rpc_post(
        addr,
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
    );
    let sid = init_r.session_id.unwrap();
    let sse_req = serde_json::to_vec(&json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {"name": "zeus_overview", "arguments": {}}
    }))
    .unwrap();
    let sse_reply = http_request(
        addr,
        "POST",
        "/mcp",
        "text/event-stream, application/json",
        Some(&sid),
        &sse_req,
    );
    assert_eq!(sse_reply.status, 200);
    assert!(sse_reply.content_type.contains("text/event-stream"));
    let data_line = sse_reply
        .body
        .lines()
        .find_map(|l| l.strip_prefix("data: "))
        .expect("SSE data line");
    let sse_rpc: Value = serde_json::from_str(data_line).unwrap();
    assert_eq!(sse_rpc["id"], 2);
    assert_eq!(sse_rpc["result"]["isError"], false);

    let del_reply = http_request(addr, "DELETE", "/mcp", "application/json", Some(&sid), b"");
    assert_eq!(del_reply.status, 200);

    server.shutdown();
}

#[test]
fn mcp_http_brief_tools_no_double_json_and_16_client_concurrency() {
    let tar_path = Path::new("/usr/bin/tar");
    if !tar_path.exists() {
        return;
    }

    let server =
        mcp_http::spawn_for_path("127.0.0.1:0", false, Some(tar_path), InputKind::File, None)
            .expect("spawn mcp http on /usr/bin/tar");
    let addr = server.addr;

    // 1. Initialize modern (2025-11-25) and legacy (2024-11-05) sessions.
    let (init_mod, _) = rpc_post(
        addr,
        None,
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
    );
    let sid_mod = init_mod.session_id.expect("modern sid");
    let (init_leg, _) = rpc_post(
        addr,
        None,
        json!({"jsonrpc":"2.0","id":2,"method":"initialize","params":{"protocolVersion":"2024-11-05"}}),
    );
    let sid_leg = init_leg.session_id.expect("legacy sid");

    // 2. Verify tools/list default brief (<50% of 63.8 KiB) vs detail='full' vs invalid detail.
    let (brief_reply, brief_rpc) = rpc_post(
        addr,
        Some(&sid_mod),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/list","params":{}}),
    );
    let (full_reply, full_rpc) = rpc_post(
        addr,
        Some(&sid_mod),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/list","params":{"detail":"full"}}),
    );
    let (_, bad_detail_rpc) = rpc_post(
        addr,
        Some(&sid_mod),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/list","params":{"detail":"verbose"}}),
    );
    assert!(
        brief_reply.body.len() < 14_000,
        "expected default core tools/list < 14,000 B, got {}",
        brief_reply.body.len()
    );
    assert_eq!(
        brief_reply.body.len(),
        full_reply.body.len(),
        "default core tools/list returns unstripped schemas"
    );
    assert_eq!(brief_rpc["result"]["tools"].as_array().unwrap().len(), 18);
    assert_eq!(
        brief_rpc["result"]["tools"].as_array().unwrap().len(),
        full_rpc["result"]["tools"].as_array().unwrap().len()
    );
    assert_eq!(bad_detail_rpc["error"]["code"], -32602);

    // 3. Collect up to 32 distinct function VAs via zeus_list (also exercises lazy->full upgrade).
    let (_, list_rpc) = rpc_post(
        addr,
        Some(&sid_mod),
        json!({
            "jsonrpc": "2.0",
            "id": 6,
            "method": "tools/call",
            "params": {"name": "zeus_list", "arguments": {"kind": "functions", "page": {"offset": 0, "limit": 32}}}
        }),
    );
    let list_payload = parse_tool_payload(&list_rpc);
    let addrs: Vec<String> = list_payload["items"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|item| item["start"]["address"].as_str().map(str::to_string))
        .collect();
    assert!(addrs.len() >= 16, "expected >=16 functions on /usr/bin/tar");

    // 4. Verify non-duplicated content[0].text on 2025-11-25 vs legacy JSON text on 2024-11-05.
    let first_addr = addrs[0].clone();
    let (_, mod_dec_rpc) = rpc_post(
        addr,
        Some(&sid_mod),
        json!({
            "jsonrpc": "2.0",
            "id": 7,
            "method": "tools/call",
            "params": {"name": "zeus_decompile_ssa", "arguments": {"location": &first_addr}}
        }),
    );
    let (_, leg_dec_rpc) = rpc_post(
        addr,
        Some(&sid_leg),
        json!({
            "jsonrpc": "2.0",
            "id": 8,
            "method": "tools/call",
            "params": {"name": "zeus_decompile_ssa", "arguments": {"location": &first_addr}}
        }),
    );
    let mod_text = mod_dec_rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let mod_sc = &mod_dec_rpc["result"]["structuredContent"];
    assert!(!mod_text.is_empty() && mod_text.len() < 80, "{mod_text}");
    assert_eq!(mod_sc["address"], first_addr);
    assert!(leg_dec_rpc["result"].get("structuredContent").is_none());
    let leg_text = leg_dec_rpc["result"]["content"][0]["text"]
        .as_str()
        .unwrap();
    let leg_parsed: Value = serde_json::from_str(leg_text).unwrap();
    assert_eq!(leg_parsed["address"], first_addr);

    // 5. 16 concurrent clients decompiling distinct functions under RwLock::read with 0 errors.
    let addrs = Arc::new(addrs);
    let handles: Vec<_> = (0..16usize)
        .map(|cid| {
            let addrs = Arc::clone(&addrs);
            thread::spawn(move || {
                let (ir, _) = rpc_post(
                    addr,
                    None,
                    json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}),
                );
                let sid = ir.session_id.expect("cid sid");
                let target = &addrs[cid % addrs.len()];
                let (_, dec_rpc) = rpc_post(
                    addr,
                    Some(&sid),
                    json!({
                        "jsonrpc": "2.0",
                        "id": 2,
                        "method": "tools/call",
                        "params": {"name": "zeus_decompile_ssa", "arguments": {"location": target}}
                    }),
                );
                assert_eq!(dec_rpc["result"]["isError"], false, "{dec_rpc}");
                let sc = parse_tool_payload(&dec_rpc);
                if let Some(parent) = sc.get("cold_fragment_of") {
                    assert_eq!(sc["queried_address"], *target);
                    assert_eq!(sc["address"], *parent);
                } else {
                    assert_eq!(sc["address"], *target);
                }

                let (_, fn_rpc) = rpc_post(
                    addr,
                    Some(&sid),
                    json!({
                        "jsonrpc": "2.0",
                        "id": 3,
                        "method": "tools/call",
                        "params": {"name": "zeus_function", "arguments": {"location": target, "view": "pseudocode"}}
                    }),
                );
                assert_eq!(fn_rpc["result"]["isError"], false, "{fn_rpc}");
            })
        })
        .collect();
    for h in handles {
        h.join().expect("16-client worker finished cleanly");
    }

    server.shutdown();
}
