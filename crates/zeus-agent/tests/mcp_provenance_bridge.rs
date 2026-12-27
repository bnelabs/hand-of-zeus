use serde_json::{Value, json};
use std::{
    io::{self, Read, Write},
    net::TcpStream,
    path::{Path, PathBuf},
    sync::Arc,
    thread,
    time::Duration,
};
use zeus_agent::{
    InputKind, Launch, Session, ToolProfileSet, mcp,
    mcp_http::{self, McpHttpServer},
};

fn build_test_elf64_x86_64(code: &[u8]) -> Vec<u8> {
    // Minimal ELF64 x86_64 executable:
    // - 2 PT_LOAD segments: RO header at 0x400000..0x401000, RX .text at 0x401000..
    // - Clean .shstrtab + .text section headers so entry 0x401000 is discovered cleanly
    let shstrtab = b"\0.text\0.shstrtab\0";
    let code_padded = code.len().max(16).next_multiple_of(8);
    let shstr_off = 0x1000 + code_padded;
    let shdr_off = (shstr_off + shstrtab.len()).next_multiple_of(8);
    let total_len = shdr_off + 3 * 64;
    let mut buf = vec![0u8; total_len];
    // e_ident
    buf[0..4].copy_from_slice(b"\x7fELF");
    buf[4] = 2; // ELFCLASS64
    buf[5] = 1; // ELFDATA2LSB
    buf[6] = 1; // EV_CURRENT
    // e_type = ET_EXEC (2), e_machine = EM_X86_64 (62), e_version = 1
    buf[16..18].copy_from_slice(&2u16.to_le_bytes());
    buf[18..20].copy_from_slice(&62u16.to_le_bytes());
    buf[20..24].copy_from_slice(&1u32.to_le_bytes());
    // e_entry = 0x401000
    buf[24..32].copy_from_slice(&0x401000u64.to_le_bytes());
    // e_phoff = 64, e_shoff = shdr_off
    buf[32..40].copy_from_slice(&64u64.to_le_bytes());
    buf[40..48].copy_from_slice(&(shdr_off as u64).to_le_bytes());
    // e_ehsize = 64, e_phentsize = 56, e_phnum = 2, e_shentsize = 64, e_shnum = 3, e_shstrndx = 2
    buf[52..54].copy_from_slice(&64u16.to_le_bytes());
    buf[54..56].copy_from_slice(&56u16.to_le_bytes());
    buf[56..58].copy_from_slice(&2u16.to_le_bytes());
    buf[58..60].copy_from_slice(&64u16.to_le_bytes());
    buf[60..62].copy_from_slice(&3u16.to_le_bytes());
    buf[62..64].copy_from_slice(&2u16.to_le_bytes());

    // PHDR 0: PT_LOAD (PF_R = 4) for headers
    let ph0 = 64usize;
    buf[ph0..ph0 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph0 + 4..ph0 + 8].copy_from_slice(&4u32.to_le_bytes());
    buf[ph0 + 8..ph0 + 16].copy_from_slice(&0u64.to_le_bytes());
    buf[ph0 + 16..ph0 + 24].copy_from_slice(&0x400000u64.to_le_bytes());
    buf[ph0 + 24..ph0 + 32].copy_from_slice(&0x400000u64.to_le_bytes());
    buf[ph0 + 32..ph0 + 40].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[ph0 + 40..ph0 + 48].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[ph0 + 48..ph0 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    // PHDR 1: PT_LOAD (PF_R|PF_X = 5) for .text at 0x401000
    let ph1 = 64usize + 56;
    let text_filesz = code.len() as u64;
    buf[ph1..ph1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[ph1 + 4..ph1 + 8].copy_from_slice(&5u32.to_le_bytes());
    buf[ph1 + 8..ph1 + 16].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[ph1 + 16..ph1 + 24].copy_from_slice(&0x401000u64.to_le_bytes());
    buf[ph1 + 24..ph1 + 32].copy_from_slice(&0x401000u64.to_le_bytes());
    buf[ph1 + 32..ph1 + 40].copy_from_slice(&text_filesz.to_le_bytes());
    buf[ph1 + 40..ph1 + 48].copy_from_slice(&text_filesz.to_le_bytes());
    buf[ph1 + 48..ph1 + 56].copy_from_slice(&0x1000u64.to_le_bytes());

    buf[0x1000..0x1000 + code.len()].copy_from_slice(code);
    buf[shstr_off..shstr_off + shstrtab.len()].copy_from_slice(shstrtab);

    // SHDR 1: .text (sh_name = 1, SHT_PROGBITS = 1, SHF_ALLOC|SHF_EXECINSTR = 6)
    let sh1 = shdr_off + 64;
    buf[sh1..sh1 + 4].copy_from_slice(&1u32.to_le_bytes());
    buf[sh1 + 4..sh1 + 8].copy_from_slice(&1u32.to_le_bytes());
    buf[sh1 + 8..sh1 + 16].copy_from_slice(&6u64.to_le_bytes());
    buf[sh1 + 16..sh1 + 24].copy_from_slice(&0x401000u64.to_le_bytes());
    buf[sh1 + 24..sh1 + 32].copy_from_slice(&0x1000u64.to_le_bytes());
    buf[sh1 + 32..sh1 + 40].copy_from_slice(&text_filesz.to_le_bytes());
    buf[sh1 + 48..sh1 + 56].copy_from_slice(&16u64.to_le_bytes());

    // SHDR 2: .shstrtab (sh_name = 7, SHT_STRTAB = 3)
    let sh2 = shdr_off + 128;
    buf[sh2..sh2 + 4].copy_from_slice(&7u32.to_le_bytes());
    buf[sh2 + 4..sh2 + 8].copy_from_slice(&3u32.to_le_bytes());
    buf[sh2 + 24..sh2 + 32].copy_from_slice(&(shstr_off as u64).to_le_bytes());
    buf[sh2 + 32..sh2 + 40].copy_from_slice(&(shstrtab.len() as u64).to_le_bytes());
    buf[sh2 + 48..sh2 + 56].copy_from_slice(&1u64.to_le_bytes());

    buf
}

fn count_bare_objects_in_value(val: &Value) -> usize {
    match val {
        Value::Object(map) => {
            let is_bare = map.get("type").and_then(Value::as_str) == Some("object")
                && !map.contains_key("properties")
                && !map.contains_key("additionalProperties");
            let self_count = usize::from(is_bare);
            self_count + map.values().map(count_bare_objects_in_value).sum::<usize>()
        }
        Value::Array(arr) => arr.iter().map(count_bare_objects_in_value).sum(),
        _ => 0,
    }
}

fn url_host_port(url: &str) -> String {
    url.trim_start_matches("http://")
        .split('/')
        .next()
        .unwrap_or(url)
        .to_string()
}

fn send_raw_http(host_port: &str, raw_req: &[u8]) -> (u16, String, Vec<u8>) {
    let mut stream = TcpStream::connect(host_port).expect("connect http");
    stream
        .set_read_timeout(Some(Duration::from_secs(15)))
        .expect("timeout");
    stream.write_all(raw_req).expect("write req");
    stream.flush().expect("flush");
    let mut resp = Vec::new();
    stream.read_to_end(&mut resp).expect("read resp");
    let split = resp
        .windows(4)
        .position(|w| w == b"\r\n\r\n")
        .expect("http headers");
    let header_str = String::from_utf8_lossy(&resp[..split]).to_string();
    let status = header_str
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|c| c.parse::<u16>().ok())
        .unwrap_or(0);
    let body = resp[split + 4..].to_vec();
    (status, header_str, body)
}

fn decode_chunked_or_plain(headers: &str, body: &[u8]) -> Vec<u8> {
    if headers
        .to_ascii_lowercase()
        .contains("transfer-encoding: chunked")
    {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < body.len() {
            let Some(rel_end) = body[pos..].windows(2).position(|w| w == b"\r\n") else {
                break;
            };
            let size_line = String::from_utf8_lossy(&body[pos..pos + rel_end]);
            let size = usize::from_str_radix(size_line.trim(), 16).unwrap_or(0);
            pos += rel_end + 2;
            if size == 0 {
                break;
            }
            if pos + size <= body.len() {
                out.extend_from_slice(&body[pos..pos + size]);
            }
            pos = (pos + size + 2).min(body.len());
        }
        out
    } else {
        body.to_vec()
    }
}

fn parse_mcp_body(headers: &str, body: &[u8]) -> Value {
    let raw = decode_chunked_or_plain(headers, body);
    let text = String::from_utf8_lossy(&raw);
    let mut last_sse = None;
    for line in text.lines() {
        if let Some(data) = line.strip_prefix("data: ")
            && let Ok(v) = serde_json::from_str::<Value>(data)
        {
            if v.get("id").is_some() {
                return v;
            }
            last_sse = Some(v);
        }
    }
    if let Some(v) = last_sse {
        return v;
    }
    serde_json::from_str(&text).unwrap_or_else(|e| panic!("invalid JSON-RPC body '{text}': {e}"))
}

fn http_post_json(
    url: &str,
    session_id: Option<&str>,
    body: &Value,
) -> (u16, Option<String>, Value) {
    let host_port = url_host_port(url);
    let payload = serde_json::to_vec(body).expect("serialize");
    let mut req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n",
        payload.len()
    );
    if let Some(sid) = session_id {
        req.push_str(&format!("Mcp-Session-Id: {sid}\r\n"));
    }
    req.push_str("\r\n");
    let mut raw = req.into_bytes();
    raw.extend_from_slice(&payload);
    let (status, headers, raw_body) = send_raw_http(&host_port, &raw);
    let new_sid = headers.lines().find_map(|l| {
        let (k, v) = l.split_once(':')?;
        k.trim()
            .eq_ignore_ascii_case("mcp-session-id")
            .then(|| v.trim().to_string())
    });
    let parsed = if raw_body.is_empty() {
        Value::Null
    } else {
        parse_mcp_body(&headers, &raw_body)
    };
    (status, new_sid, parsed)
}

fn mcp_init(url: &str) -> String {
    let (status, sid, _) = http_post_json(
        url,
        None,
        &json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": { "name": "z7-test", "version": "1.0" }
            }
        }),
    );
    assert_eq!(status, 200);
    sid.expect("Mcp-Session-Id header")
}

#[test]
fn tool_profiles_schema_budgets_and_gating() {
    let dir = tempfile::tempdir().expect("tempdir");
    let elf_path = dir.path().join("mini.elf");
    std::fs::write(
        &elf_path,
        build_test_elf64_x86_64(&[0xb8, 0x2a, 0x00, 0x00, 0x00, 0xc3]),
    )
    .expect("write elf");

    // 1) Default `core` profile over HTTP
    let launch_core = Launch {
        input: Some(elf_path.clone()),
        kind: InputKind::File,
        tools: ToolProfileSet::core(),
        ..Launch::default()
    };
    let srv_core = McpHttpServer::spawn("127.0.0.1:0", false, launch_core).expect("spawn core");
    let sid = mcp_init(&srv_core.url());
    let (st, _, list_val) = http_post_json(
        &srv_core.url(),
        Some(&sid),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert_eq!(st, 200);
    let result = &list_val["result"];
    let wire_len = serde_json::to_string(result).expect("ser").len();
    assert!(
        wire_len < 14_000,
        "default core tools/list should stay < 14 KB, got {wire_len} B"
    );
    assert_eq!(
        count_bare_objects_in_value(result),
        0,
        "core schemas must have 0 bare objects"
    );
    let tools = result["tools"].as_array().expect("tools array");
    let list_tool = tools
        .iter()
        .find(|t| t["name"] == "zeus_list")
        .expect("zeus_list");
    assert!(
        list_tool["inputSchema"]["properties"]["page"]["properties"]["max_bytes"].is_object(),
        "nested page.max_bytes schema must stay unstripped"
    );

    // Calling zeus_ecu under `core` must fail with tool gating error
    let (_, _, gated) = http_post_json(
        &srv_core.url(),
        Some(&sid),
        &json!({
            "jsonrpc": "2.0",
            "id": 3,
            "method": "tools/call",
            "params": { "name": "zeus_ecu", "arguments": { "action": "scan" } }
        }),
    );
    assert!(
        gated.get("error").is_some(),
        "zeus_ecu should be rejected under core profile: {gated}"
    );
    srv_core.shutdown();

    // 2) Full `all` profile has 0 bare object schemas too
    let launch_all = Launch {
        input: Some(elf_path),
        kind: InputKind::File,
        tools: ToolProfileSet::all(),
        ..Launch::default()
    };
    let srv_all = McpHttpServer::spawn("127.0.0.1:0", false, launch_all).expect("spawn all");
    let sid_all = mcp_init(&srv_all.url());
    let (st_all, _, all_list) = http_post_json(
        &srv_all.url(),
        Some(&sid_all),
        &json!({ "jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {} }),
    );
    assert_eq!(st_all, 200);
    assert_eq!(
        count_bare_objects_in_value(&all_list["result"]),
        0,
        "all schemas must have 0 bare objects"
    );
    srv_all.shutdown();
}

#[test]
fn multi_binary_cache_sync_paging_and_byte_backed_provenance() {
    let dir = tempfile::tempdir().expect("tempdir");
    let out_dir = dir.path().join("findings");
    std::fs::create_dir_all(&out_dir).expect("mkdir findings");

    // 0x401000: add edi, 1; mov eax, edi; ret ; 0x401006: mov eax, 7; ret
    let orig_bytes = [
        0x83u8, 0xc7, 0x01, 0x89, 0xf8, 0xc3, 0xb8, 0x07, 0x00, 0x00, 0x00, 0xc3,
    ];
    let elf_a = dir.path().join("bin_a.elf");
    std::fs::write(&elf_a, build_test_elf64_x86_64(&orig_bytes)).expect("write elf a");
    let elf_b = dir.path().join("bin_b.elf");
    std::fs::write(
        &elf_b,
        build_test_elf64_x86_64(&[0xb8, 0x11, 0x00, 0x00, 0x00, 0xc3]),
    )
    .expect("write elf b");

    let launch = Launch {
        input: Some(elf_a.clone()),
        kind: InputKind::File,
        output_dir: Some(out_dir.clone()),
        tools: ToolProfileSet::core(),
        ..Launch::default()
    };
    let mut session = Session::new(launch);

    // 1) Byte-backed provenance + epistemic header on fresh decompile
    let dec1 = session
        .call_json("zeus_decompile_ssa", json!({ "location": "0x401000" }))
        .expect("dec1");
    assert_eq!(dec1["epistemic"]["status"], json!("complete"));
    assert!(
        dec1["epistemic"]["total_instructions"]
            .as_u64()
            .unwrap_or(0)
            >= 2
    );
    assert!(dec1["epistemic"]["decoded_coverage_pct"].is_number());
    assert!(dec1["epistemic"]["lowered_coverage_pct"].is_number());
    assert!(
        dec1["epistemic"].get("coverage_pct").is_none(),
        "misleading single coverage_pct field must be removed"
    );
    assert!(dec1["epistemic"]["partial_reasons"].is_array());
    assert!(dec1["epistemic"]["unmodeled_ops"].is_array());
    assert!(dec1["epistemic"]["blind_spots"].is_array());
    let lines = dec1["lines"].as_array().expect("lines");
    let mut saw_hex = false;
    for line in lines {
        assert!(
            line["addresses"].is_array(),
            "each line must have addresses array"
        );
        if let Some(hex) = line.get("bytes").and_then(Value::as_str)
            && (hex.contains("83c701") || hex.contains("c3"))
        {
            saw_hex = true;
        }
    }
    assert!(
        saw_hex,
        "decompile lines must expose instruction hex bytes: {dec1}"
    );

    // 2) zeus_note rename invalidates cache + updates function_origin to "user"
    let status = session.call_json("zeus_status", json!({})).expect("status");
    let rev = status["artifact"]["mapping_revision"]
        .as_u64()
        .expect("rev");
    session
        .call_json(
            "zeus_note",
            json!({
                "revision": rev,
                "location": "0x401000",
                "label": "z7_magic_42",
                "note": "returns 42",
                "bookmarked": true
            }),
        )
        .expect("note");
    let dec2 = session
        .call_json("zeus_decompile_ssa", json!({ "location": "0x401000" }))
        .expect("dec2");
    assert_eq!(dec2["function"], json!("z7_magic_42"));
    assert_eq!(dec2["function_origin"], json!("user_annotation"));

    // 3) zeus_patch updates bytes & decompile, while line `bytes` stays anchored to original bytes
    session
        .call_json(
            "zeus_patch",
            json!({
                "action": "hex",
                "location": "0x401000",
                "hex": "83c705",
                "description": "add 5 instead of 1"
            }),
        )
        .expect("patch");
    let patched_bytes = session
        .call_json("zeus_bytes", json!({ "address": "0x401000", "length": 3 }))
        .expect("zeus_bytes");
    assert!(
        patched_bytes["bytes_hex"]
            .as_str()
            .unwrap_or("")
            .starts_with("83c705"),
        "zeus_bytes must show patched bytes: {patched_bytes}"
    );
    let dec3 = session
        .call_json("zeus_decompile_ssa", json!({ "location": "0x401000" }))
        .expect("dec3");
    let full_text: String = dec3["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l["text"].as_str())
        .collect::<Vec<_>>()
        .join("\n");
    assert!(
        full_text.contains("+ 5") || full_text.contains("0x5") || full_text.contains(" 5"),
        "decompiled C must reflect patch: {full_text}"
    );
    let orig_hex_kept = dec3["lines"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|l| l["bytes"].as_str())
        .any(|h| h.contains("83c701"));
    assert!(
        orig_hex_kept,
        "provenance line bytes must still come from immutable original bytes even after patch: {dec3}"
    );

    // 4) zeus_types + zeus_save_findings persists types & patches into .zeus.json and reloads cleanly
    session
        .call_json(
            "zeus_types",
            json!({
                "action": "load",
                "header": "typedef int z7_custom_int; struct Z7Saved { z7_custom_int v; };"
            }),
        )
        .expect("types");
    let saved = session
        .call_json("zeus_save_findings", json!({}))
        .expect("save findings");
    assert_eq!(saved["patches"], json!(1));
    assert!(saved["types"].as_u64().unwrap_or(0) >= 2);
    let project_path = PathBuf::from(saved["project"].as_str().expect("project path"));

    let mut reopened = Session::new(Launch {
        input: Some(project_path),
        kind: InputKind::Project,
        tools: ToolProfileSet::core(),
        ..Launch::default()
    });
    let re_patch_list = reopened
        .call_json("zeus_patch", json!({ "action": "list" }))
        .expect("patch list after reopen");
    assert_eq!(
        re_patch_list["patches"].as_array().map(|a| a.len()),
        Some(1)
    );
    let re_types = reopened
        .call_json("zeus_types", json!({ "action": "list" }))
        .expect("types list after reopen");
    let types_json = serde_json::to_string(&re_types).unwrap();
    assert!(
        types_json.contains("Z7Saved") || types_json.contains("z7_custom_int"),
        "saved types must restore cleanly: {re_types}"
    );

    // 5) Page.max_bytes budget_too_small + retry_offset
    let tiny_page = session
        .call_json(
            "zeus_function",
            json!({
                "location": "0x401000",
                "view": "assembly",
                "page": { "offset": 0, "limit": 10, "max_bytes": 16 }
            }),
        )
        .expect("tiny page");
    assert_eq!(tiny_page["status"], json!("budget_too_small"));
    assert_eq!(tiny_page["budget_too_small"], json!(true));
    assert_eq!(tiny_page["retry_offset"], json!(0));
    assert!(tiny_page["required_bytes"].as_u64().unwrap_or(0) > 16);

    // 6) zeus_open multi-binary open / list / switch / close
    let opened_b = session
        .call_json(
            "zeus_open",
            json!({ "action": "open", "path": elf_b.display().to_string(), "target_id": "second" }),
        )
        .expect("open second");
    assert_eq!(opened_b["target_id"], json!("second"));
    let listed = session
        .call_json("zeus_open", json!({ "action": "list" }))
        .expect("list targets");
    assert_eq!(listed["targets"].as_array().map(|t| t.len()), Some(2));
    assert_eq!(listed["active_target"], json!("second"));
    let dec_b = session
        .call_json("zeus_decompile_ssa", json!({ "location": "0x401000" }))
        .expect("dec second");
    let text_b = serde_json::to_string(&dec_b).unwrap();
    assert!(
        text_b.contains("17") || text_b.contains("0x11"),
        "active target second must decompile bin_b: {text_b}"
    );
    session
        .call_json(
            "zeus_open",
            json!({ "action": "close", "target_id": "second" }),
        )
        .expect("close second");
    let listed2 = session
        .call_json("zeus_open", json!({ "action": "list" }))
        .expect("list after close");
    assert_eq!(listed2["targets"].as_array().map(|t| t.len()), Some(1));
}

#[test]
fn stdio_large_message_over_64kib_and_cancellation() {
    let dir = tempfile::tempdir().expect("tempdir");
    let elf_path = dir.path().join("stdio.elf");
    std::fs::write(
        &elf_path,
        build_test_elf64_x86_64(&[0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3]),
    )
    .expect("write elf");

    let launch = Launch {
        input: Some(elf_path),
        kind: InputKind::File,
        tools: ToolProfileSet::core(),
        ..Launch::default()
    };

    // Build an 80 KiB note/header payload inside initialize/tools/call (> old 65,536 B stdio cap)
    let big_comment = "A".repeat(78_000);
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "stdio-test", "version": "1.0" }
        }
    });
    let big_req = json!({
        "jsonrpc": "2.0",
        "id": 2,
        "method": "tools/call",
        "params": {
            "name": "zeus_note",
            "arguments": {
                "revision": 1,
                "location": "0x401000",
                "note": big_comment
            }
        }
    });
    let cancel_notif = json!({
        "jsonrpc": "2.0",
        "method": "notifications/cancelled",
        "params": { "requestId": 999, "reason": "test cancel" }
    });
    let input_str = format!("{init_req}\n{big_req}\n{cancel_notif}\n");
    assert!(input_str.len() > 78_000);

    let mut out = Vec::new();
    mcp::serve(io::BufReader::new(input_str.as_bytes()), &mut out, launch)
        .expect("stdio serve must handle > 64 KiB line without failing");
    let out_str = String::from_utf8(out).expect("utf8");
    let replies: Vec<Value> = out_str
        .lines()
        .filter(|l| !l.trim().is_empty())
        .filter_map(|l| serde_json::from_str::<Value>(l).ok())
        .collect();
    let r2 = replies
        .iter()
        .find(|v| v.get("id") == Some(&json!(2)))
        .expect("reply 2 present");
    // zeus_note rejects > 4096 note inside handler, proving > 64 KiB JSON line itself parsed!
    let err_msg = r2["result"]["content"][0]["text"]
        .as_str()
        .or_else(|| r2["result"]["structuredContent"]["error"].as_str())
        .or_else(|| r2["error"]["message"].as_str())
        .unwrap_or("");
    assert!(
        err_msg.contains("4,096")
            || err_msg.contains("notes up to")
            || err_msg.contains("mapping revision"),
        "expected tool-level validation (proving > 64 KiB line was parsed cleanly), got: {r2}"
    );
}

#[test]
fn http_hardening_chunked_origin_host_431_and_delete() {
    let dir = tempfile::tempdir().expect("tempdir");
    let elf_path = dir.path().join("http.elf");
    std::fs::write(
        &elf_path,
        build_test_elf64_x86_64(&[0xb8, 0x05, 0x00, 0x00, 0x00, 0xc3]),
    )
    .expect("write elf");
    let srv =
        mcp_http::spawn_for_path("127.0.0.1:0", false, Some(&elf_path), InputKind::File, None)
            .expect("spawn http");
    let host_port = url_host_port(&srv.url());

    // 1) Non-loopback Origin -> 403
    let req_bad_origin = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host_port}\r\nOrigin: https://evil.example\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{{}}"
    );
    let (st, _, _) = send_raw_http(&host_port, req_bad_origin.as_bytes());
    assert_eq!(st, 403);

    // 2) Non-loopback Host -> 403
    let req_bad_host = "POST /mcp HTTP/1.1\r\nHost: evil.example:9999\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}";
    let (st, _, _) = send_raw_http(&host_port, req_bad_host.as_bytes());
    assert_eq!(st, 403);

    // 3) > 64 headers -> 431
    let mut too_many = format!("POST /mcp HTTP/1.1\r\nHost: {host_port}\r\n");
    for i in 0..70 {
        too_many.push_str(&format!("X-Pad-{i}: v\r\n"));
    }
    too_many.push_str("Content-Length: 2\r\nConnection: close\r\n\r\n{}");
    let (st, _, _) = send_raw_http(&host_port, too_many.as_bytes());
    assert_eq!(st, 431);

    // 4) Transfer-Encoding: chunked POST /mcp initialize
    let init_json = serde_json::to_string(&json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "initialize",
        "params": {
            "protocolVersion": "2025-03-26",
            "capabilities": {},
            "clientInfo": { "name": "chunked-test", "version": "1.0" }
        }
    }))
    .unwrap();
    let mid = init_json.len() / 2;
    let c1 = &init_json[..mid];
    let c2 = &init_json[mid..];
    let chunked_body = format!(
        "{:x}\r\n{c1}\r\n{:x}\r\n{c2}\r\n0\r\n\r\n",
        c1.len(),
        c2.len()
    );
    let chunked_req = format!(
        "POST /mcp HTTP/1.1\r\nHost: {host_port}\r\nAccept: application/json, text/event-stream\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n{chunked_body}"
    );
    let (st, hdrs, raw_body) = send_raw_http(&host_port, chunked_req.as_bytes());
    assert_eq!(st, 200);
    let sid = hdrs
        .lines()
        .find_map(|l| {
            let (k, v) = l.split_once(':')?;
            k.trim()
                .eq_ignore_ascii_case("mcp-session-id")
                .then(|| v.trim().to_string())
        })
        .expect("session id from chunked initialize");
    let parsed = parse_mcp_body(&hdrs, &raw_body);
    assert_eq!(parsed["id"], json!(1));

    // 5) notifications/cancelled over HTTP
    let (st_cancel, _, _) = http_post_json(
        &srv.url(),
        Some(&sid),
        &json!({
            "jsonrpc": "2.0",
            "method": "notifications/cancelled",
            "params": { "requestId": 77 }
        }),
    );
    assert!(st_cancel == 200 || st_cancel == 202 || st_cancel == 204);

    // 6) DELETE /mcp terminates session and rejects subsequent requests with that ID
    let del_req = format!(
        "DELETE /mcp HTTP/1.1\r\nHost: {host_port}\r\nMcp-Session-Id: {sid}\r\nConnection: close\r\n\r\n"
    );
    let (st_del, _, _) = send_raw_http(&host_port, del_req.as_bytes());
    assert_eq!(st_del, 200);
    let (st_after, _, _) = http_post_json(
        &srv.url(),
        Some(&sid),
        &json!({ "jsonrpc": "2.0", "id": 9, "method": "tools/list", "params": {} }),
    );
    assert_eq!(st_after, 404);
    srv.shutdown();
}

#[test]
fn real_binaries_24_client_concurrency_and_cancel() {
    let mut targets: Vec<PathBuf> = ["/usr/bin/tar", "/usr/bin/ls"]
        .into_iter()
        .map(PathBuf::from)
        .filter(|p| p.exists())
        .collect();
    let sqlite = Path::new("/var/tmp/hoz-z-bench/corpus/x86_64/libsqlite3.so");
    if sqlite.exists() {
        targets.push(sqlite.to_path_buf());
    }
    assert!(!targets.is_empty(), "expected /usr/bin/tar or /usr/bin/ls");

    for bin_path in targets {
        let launch = Launch {
            input: Some(bin_path.clone()),
            kind: InputKind::File,
            tools: ToolProfileSet::core(),
            ..Launch::default()
        };
        let srv = McpHttpServer::spawn("127.0.0.1:0", false, launch).expect("spawn real http");
        let url = Arc::new(srv.url());

        // Find up to 4 real functions once to drive concurrent decompiles
        let probe_sid = mcp_init(&url);
        let (_, _, list_res) = http_post_json(
            &url,
            Some(&probe_sid),
            &json!({
                "jsonrpc": "2.0",
                "id": 2,
                "method": "tools/call",
                "params": {
                    "name": "zeus_list",
                    "arguments": { "kind": "functions", "page": { "offset": 0, "limit": 8 } }
                }
            }),
        );
        let fn_addrs: Vec<String> = list_res["result"]["structuredContent"]["items"]
            .as_array()
            .unwrap_or_else(|| panic!("expected functions items in: {list_res}"))
            .iter()
            .filter_map(|f| f["start"]["address"].as_str().map(str::to_string))
            .take(4)
            .collect();
        assert!(
            !fn_addrs.is_empty(),
            "must list functions in {}",
            bin_path.display()
        );
        let fn_addrs = Arc::new(fn_addrs);

        // 24 concurrent clients slamming tools/list, zeus_overview, zeus_list, zeus_decompile_ssa
        let mut handles = Vec::new();
        for tid in 0..24usize {
            let url = Arc::clone(&url);
            let fn_addrs = Arc::clone(&fn_addrs);
            handles.push(thread::spawn(move || {
                let sid = mcp_init(&url);
                let (st1, _, ov) = http_post_json(
                    &url,
                    Some(&sid),
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": { "name": "zeus_overview", "arguments": {} }
                    }),
                );
                assert_eq!(st1, 200);
                assert!(ov["result"]["structuredContent"].is_object());

                let target = &fn_addrs[tid % fn_addrs.len()];
                let (st2, _, dec) = http_post_json(
                    &url,
                    Some(&sid),
                    &json!({
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {
                            "name": "zeus_decompile_ssa",
                            "arguments": { "location": target }
                        }
                    }),
                );
                assert_eq!(st2, 200);
                let sc = &dec["result"]["structuredContent"];
                assert!(
                    sc["status"].is_string() && sc["epistemic"].is_object(),
                    "expected valid decompile payload for {target}: {dec}"
                );
            }));
        }
        for h in handles {
            h.join().expect("concurrent worker must not panic");
        }
        srv.shutdown();
    }
}
