use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    io::{BufRead, BufReader, Seek, SeekFrom, Write},
    path::Path,
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
};
mod support;

struct Client {
    child: Child,
    stdin: ChildStdin,
    stdout: BufReader<ChildStdout>,
    id: u64,
}

impl Client {
    fn start(args: &[&OsStr]) -> Self {
        let mut child = Command::new(support::ZEUS_CLI)
            .arg("--mcp")
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let stdin = child.stdin.take().unwrap();
        let stdout = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            stdin,
            stdout,
            id: 0,
        }
    }

    fn send(&mut self, message: Value) {
        writeln!(self.stdin, "{message}").unwrap();
        self.stdin.flush().unwrap();
    }

    fn request(&mut self, method: &str, params: Value) -> (Value, Vec<Value>) {
        self.id += 1;
        self.send(json!({"jsonrpc":"2.0", "id": self.id, "method":method, "params":params}));
        let mut notifications = Vec::new();
        loop {
            let mut line = String::new();
            assert_ne!(
                self.stdout.read_line(&mut line).unwrap(),
                0,
                "Zeus exited before a reply"
            );
            let message: Value = serde_json::from_str(&line).expect("only MCP messages on stdout");
            if message["id"] == self.id {
                return (message, notifications);
            }
            assert!(message.get("id").is_none());
            notifications.push(message);
        }
    }

    fn initialize(&mut self, version: &str) {
        let (message, _) = self.request(
            "initialize",
            json!({
                "protocolVersion": version, "capabilities": {},
                "clientInfo": { "name": "test", "version": "1" }
            }),
        );
        assert_eq!(message["result"]["protocolVersion"], version);
        assert_eq!(message["result"]["serverInfo"]["name"], "zeus");
        self.send(json!({"jsonrpc":"2.0", "method":"notifications/initialized"}));
    }

    fn tool(&mut self, name: &str, args: Value) -> Value {
        self.request("tools/call", json!({"name": name, "arguments": args}))
            .0["result"]
            .clone()
    }

    fn data(&mut self, name: &str, args: Value) -> Value {
        let result = self.tool(name, args);
        assert_eq!(result["isError"], false, "{result}");
        if let Some(value) = result.get("structuredContent") {
            value.clone()
        } else {
            serde_json::from_str(result["content"][0]["text"].as_str().unwrap()).unwrap()
        }
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[test]
fn opens_large_pe_and_materializes_a_late_unwind_function() {
    const TEXT_OFFSET: usize = 256 * 1024 * 1024 + 0x1000;
    const TEXT_RVA: u32 = 0x1000;
    const PDATA_OFFSET: usize = 0x400;
    const PDATA_RVA: u32 = 0x2000;
    const FUNCTIONS: u32 = 24;
    const IMAGE_BASE: u64 = 0x140000000;
    let mut headers = [0u8; 0x600];
    headers[..2].copy_from_slice(b"MZ");
    headers[0x3c..0x40].copy_from_slice(&0x80_u32.to_le_bytes());
    headers[0x80..0x84].copy_from_slice(b"PE\0\0");
    headers[0x84..0x86].copy_from_slice(&0x8664_u16.to_le_bytes());
    headers[0x86..0x88].copy_from_slice(&2_u16.to_le_bytes());
    headers[0x94..0x96].copy_from_slice(&0xf0_u16.to_le_bytes());
    headers[0x98..0x9a].copy_from_slice(&0x20b_u16.to_le_bytes());
    headers[0xa8..0xac].copy_from_slice(&TEXT_RVA.to_le_bytes());
    headers[0xb0..0xb8].copy_from_slice(&IMAGE_BASE.to_le_bytes());
    headers[0x104..0x108].copy_from_slice(&4_u32.to_le_bytes());
    headers[0x120..0x124].copy_from_slice(&PDATA_RVA.to_le_bytes());
    headers[0x124..0x128].copy_from_slice(&(FUNCTIONS * 12).to_le_bytes());

    let mut section =
        |index: usize, name: &[u8; 8], rva: u32, offset: usize, length: u32, flags: u32| {
            let at = 0x188 + index * 40;
            headers[at..at + 8].copy_from_slice(name);
            headers[at + 8..at + 12].copy_from_slice(&length.to_le_bytes());
            headers[at + 12..at + 16].copy_from_slice(&rva.to_le_bytes());
            headers[at + 16..at + 20].copy_from_slice(&length.to_le_bytes());
            headers[at + 20..at + 24].copy_from_slice(&(offset as u32).to_le_bytes());
            headers[at + 36..at + 40].copy_from_slice(&flags.to_le_bytes());
        };
    section(
        0,
        b".text\0\0\0",
        TEXT_RVA,
        TEXT_OFFSET,
        FUNCTIONS * 16,
        0x6000_0020,
    );
    section(
        1,
        b".pdata\0\0",
        PDATA_RVA,
        PDATA_OFFSET,
        FUNCTIONS * 12,
        0x4000_0040,
    );

    let mut text = Vec::new();
    for index in 0..FUNCTIONS {
        let at = PDATA_OFFSET + index as usize * 12;
        let rva = TEXT_RVA + index * 16;
        headers[at..at + 4].copy_from_slice(&rva.to_le_bytes());
        headers[at + 4..at + 8].copy_from_slice(&(rva + 6).to_le_bytes());
        if index == FUNCTIONS - 2 {
            text.extend([0xe8, 11, 0, 0, 0, 0xc3]);
        } else if index == FUNCTIONS - 1 {
            // lea rax, [rcx + rdx + 0x7f]; ret. Reads two Win64 arguments.
            text.extend([0x48, 0x8d, 0x44, 0x11, 0x7f, 0xc3]);
        } else {
            text.extend([0xb8, index as u8, 0, 0, 0, 0xc3]);
        }
        text.extend([0xcc; 10]);
    }

    let mut file = tempfile::NamedTempFile::new().unwrap();
    file.write_all(&headers).unwrap();
    file.seek(SeekFrom::Start(TEXT_OFFSET as u64)).unwrap();
    file.write_all(&text).unwrap();
    let mut client = Client::start(&[file.path().as_os_str()]);
    client.initialize("2025-11-25");

    let initial = client.data("zeus_overview", json!({}));
    assert_eq!(initial["format"], "PE");
    assert_eq!(initial["file_bytes"], TEXT_OFFSET + text.len());
    assert_eq!(initial["coverage"]["code_mode"], "on_demand");
    assert_eq!(initial["coverage"]["functions"], FUNCTIONS);
    assert!(initial["coverage"]["instructions"].as_u64().unwrap() < u64::from(FUNCTIONS * 2));

    let offset = TEXT_OFFSET + (FUNCTIONS as usize - 1) * 16;
    let location = format!(
        "0x{:X}",
        IMAGE_BASE + u64::from(TEXT_RVA + (FUNCTIONS - 1) * 16)
    );
    let assembly = client.data(
        "zeus_function",
        json!({"location": location, "view": "assembly"}),
    );
    assert_eq!(assembly["function"]["start"]["file_offset"], offset);
    assert_eq!(assembly["items"].as_array().unwrap().len(), 2);
    let original = client.data("zeus_bytes", json!({"file_offset": offset, "length": 6}));
    assert_eq!(original["bytes_hex"], "488d44117fc3");
    assert_eq!(original["address"], location);
    drop(client);

    let directory = tempfile::tempdir().unwrap();
    let project = directory.path().join("large.zeusdb");
    let indexed = Command::new(support::ZEUS_CLI)
        .args([
            OsStr::new("index"),
            OsStr::new("--output"),
            project.as_os_str(),
            file.path().as_os_str(),
        ])
        .output()
        .unwrap();
    assert!(
        indexed.status.success(),
        "{}",
        String::from_utf8_lossy(&indexed.stderr)
    );
    let indexed: Value = serde_json::from_slice(&indexed.stdout).unwrap();
    assert_eq!(indexed["coverage"]["functions"], FUNCTIONS);
    assert_eq!(indexed["coverage"]["instructions"], FUNCTIONS * 2);
    let mut client = Client::start(&[
        OsStr::new("--tools"),
        OsStr::new("core,dynamic"),
        OsStr::new("--project"),
        project.as_os_str(),
    ]);
    client.initialize("2025-11-25");
    let reopened = client.data("zeus_overview", json!({}));
    assert_eq!(reopened["coverage"]["instructions"], 0);
    assert_eq!(reopened["coverage"]["project_index"], indexed["coverage"]);
    let caller = format!(
        "0x{:X}",
        IMAGE_BASE + u64::from(TEXT_RVA + (FUNCTIONS - 2) * 16)
    );
    let pseudocode = client.data("zeus_decompile_ssa", json!({"location": caller}));
    let lines = pseudocode["lines"].as_array().unwrap();
    assert!(
        lines.iter().any(|line| {
            line["text"]
                .as_str()
                .is_some_and(|text| text.contains("(arg0, arg1)"))
        }),
        "{lines:?}"
    );
    let coverage = client.data("zeus_overview", json!({}));
    assert_eq!(coverage["coverage"]["instructions"], 2);
    let executed = client.data(
        "zeus_emulate",
        json!({"location": caller, "registers": {"rcx": 11, "rdx": 17}}),
    );
    assert_eq!(executed["stop_reason"], json!({"Returned": 155}));
    assert_eq!(executed["unlifted_steps"], 0);
    let coverage = client.data("zeus_overview", json!({}));
    assert_eq!(coverage["coverage"]["instructions"], 2);
    let structured = client.data(
        "zeus_decompile_ssa",
        json!({"location": caller, "hir_page": {"limit": 1}, "expression_page": {"limit": 1}}),
    );
    assert_eq!(structured["lines"], pseudocode["lines"]);
    assert_eq!(
        structured["hir"]["statements"]["items"][0]["parent"],
        Value::Null
    );
    assert_eq!(structured["hir"]["statements"]["next_offset"], 1);
    assert_eq!(structured["hir"]["expressions"]["items"][0]["id"], 0);
    assert_eq!(structured["hir"]["expressions"]["next_offset"], 1);
    let refs = client.data("zeus_references", json!({"location": location}));
    assert_eq!(refs["total"], 1);
    assert_eq!(refs["items"][0]["from"]["file_offset"], offset - 16);
    let blocks = client.data(
        "zeus_function",
        json!({"location": location, "view": "blocks"}),
    );
    assert_eq!(blocks["scope"], "project_index");
    assert_eq!(blocks["items"][0]["start"]["file_offset"], offset);
}

#[test]
fn stdio_delivers_progress_and_pageable_evidence_with_absolute_file_offsets() {
    let mut client = Client::start(&[]);
    let (message, _) = client.request("tools/list", json!({}));
    assert_eq!(message["error"]["code"], -32002);
    client.initialize("2025-11-25");
    let (catalog, _) = client.request("tools/list", json!({}));
    let tools = catalog["result"]["tools"].as_array().unwrap();
    assert!(tools.iter().any(|tool| tool["name"] == "zeus_function"));
    assert!(
        !tools
            .iter()
            .any(|tool| tool["name"] == "zeus_save_findings")
    );
    assert_eq!(client.data("zeus_status", json!({}))["loaded"], false);

    let (message, progress) = client.request(
        "tools/call",
        json!({
            "name": "zeus_overview",
            "_meta": {"progressToken": "test-load"}
        }),
    );
    let overview = &message["result"]["structuredContent"];
    assert_eq!(overview["format"], "Mach-O");
    assert_eq!(overview["artifact"]["sha256"].as_str().unwrap().len(), 64);
    assert!(
        progress
            .iter()
            .any(|item| item["params"]["message"] == "decode instructions")
    );
    for (index, item) in progress.iter().enumerate() {
        assert_eq!(item["method"], "notifications/progress");
        assert_eq!(item["params"]["progressToken"], "test-load");
        assert_eq!(item["params"]["progress"], index + 1);
    }
    let location = "_summarize_readings";
    let first = client.data(
        "zeus_function",
        json!({"location": location, "page": {"limit": 1}}),
    );
    let second = client.data(
        "zeus_function",
        json!({
            "location": location, "page": {"offset": first["next_offset"], "limit": 1}
        }),
    );
    assert_ne!(first["items"][0], second["items"][0]);
    let assembly = client.data(
        "zeus_function",
        json!({
            "location": location, "view": "assembly", "page": {"limit": 1}
        }),
    );
    let row = &assembly["items"][0];
    let bytes = client.data(
        "zeus_bytes",
        json!({
            "address": first["items"][0]["location"]["address"], "length": row["size"]
        }),
    );
    assert_eq!(row["location"]["file_offset"], bytes["file_offset"]);
    assert_eq!(row["bytes_hex"], bytes["bytes_hex"]);
    let path = client.data(
        "zeus_call_path",
        json!({"from": "_main", "to": "_normalize_sample"}),
    );
    assert_eq!(path["found"], true);
    assert!(path["hops"].as_u64().unwrap() >= 1);
    assert_eq!(
        client.tool("zeus_overview", json!({"path": "/other"}))["isError"],
        true
    );
    let status = client.data("zeus_status", json!({}));
    let generated = status["recent_calls"]
        .as_array()
        .unwrap()
        .iter()
        .flat_map(|call| call["stages"].as_array().unwrap())
        .filter(|stage| stage["name"] == "generate_pseudocode")
        .count();
    assert_eq!(generated, 1, "paging should reuse the current pseudocode");
    assert!(status["recent_calls"].as_array().unwrap().last().unwrap()["error"].is_string());
}

#[test]
fn firmware_alternatives_preserve_drafts_and_export_a_reopenable_project() {
    let temp = tempfile::tempdir().unwrap();
    let mut client = Client::start(&[
        OsStr::new("--firmware"),
        OsStr::new("--output-dir"),
        temp.path().as_os_str(),
    ]);
    client.initialize("2025-11-25");
    let overview = client.data("zeus_overview", json!({}));
    let hash = &overview["artifact"]["sha256"];
    assert_eq!(overview["artifact"]["mapping"]["mode"], "image");
    let hints = client.data("zeus_list", json!({"kind": "regions", "query": "cortex-m"}));
    let region = hints["items"][0]["index"].as_u64().unwrap();
    let failed = client.tool(
        "zeus_remap",
        json!({
            "revision": 1, "mapping": {
                "mode": "raw", "file_offset": overview["file_bytes"], "length": 1,
                "architecture": "Thumb", "base": "0x8000000"
            }
        }),
    );
    assert_eq!(failed["isError"], true);
    let mapped = client.data(
        "zeus_remap",
        json!({"revision": 1, "mapping": {"mode": "region", "region": region}}),
    );
    assert_eq!(mapped["artifact"]["sha256"], *hash);
    assert_eq!(mapped["artifact"]["mapping_revision"], 2);
    assert_eq!(mapped["previous"]["coverage"]["instructions"], 0);
    let entry = &mapped["current"]["entry"];
    assert_eq!(entry["address"], "0x8000080");
    assert_eq!(entry["file_offset"], 0x2080);
    assert_eq!(
        client.tool(
            "zeus_note",
            json!({
                "revision": 1, "location": entry["address"], "label": "stale"
            })
        )["isError"],
        true
    );
    client.data("zeus_note", json!({
        "revision": 2, "location": entry["address"], "label": "reset_handler", "bookmarked": true
    }));
    let code = client.data(
        "zeus_function",
        json!({"location": "reset_handler", "view": "assembly"}),
    );
    assert_eq!(code["items"][0]["mnemonic"], "movs");
    assert_eq!(code["items"][0]["location"]["file_offset"], 0x2080);

    client.data(
        "zeus_remap",
        json!({"revision": 2, "mapping": {"mode": "reset"}}),
    );
    let other = client.data("zeus_list", json!({"kind": "notes"}));
    assert_eq!(other["items"], json!([]));
    client.data(
        "zeus_remap",
        json!({"revision": 3, "mapping": {"mode": "region", "region": region}}),
    );
    let saved = client.data("zeus_save_findings", json!({}));
    let filename = Path::new(saved["project"].as_str().unwrap());
    assert_eq!(
        filename.parent(),
        Some(temp.path().canonicalize().unwrap().as_path())
    );
    assert_eq!(saved["notes"], 1);
    let mut reopened = Client::start(&[OsStr::new("--project"), filename.as_os_str()]);
    reopened.initialize("2024-11-05");
    let notes = reopened.data("zeus_list", json!({"kind": "notes"}));
    assert_eq!(notes["artifact"]["sha256"], *hash);
    assert_eq!(notes["items"][0]["label"], "reset_handler");
    assert_eq!(notes["items"][0]["location"], *entry);
    assert_eq!(notes["items"][0]["bookmarked"], true);
}

#[test]
fn damaged_native_header_can_be_examined_without_reopening_the_file() {
    let temp = tempfile::tempdir().unwrap();
    let filename = temp.path().join("damaged sample.elf");
    std::fs::write(&filename, b"\x7fELF\x00\xbf\x70\x47").unwrap();
    let mut client = Client::start(&[filename.as_os_str()]);
    client.initialize("2025-11-25");
    let overview = client.data("zeus_overview", json!({}));
    assert_eq!(overview["artifact"]["mapping"]["mode"], "image");
    assert!(
        overview["coverage"]["warnings"][0]
            .as_str()
            .unwrap()
            .contains("native mapping failed")
    );
    let mapped = client.data(
        "zeus_remap",
        json!({
            "revision": 1, "mapping": {
                "mode": "raw", "file_offset": 4, "length": 4,
                "architecture": "Thumb", "base": "0x8000000"
            }
        }),
    );
    assert_eq!(mapped["current"]["entry"]["file_offset"], 4);
    let bytes = client.data("zeus_bytes", json!({"address": "0x8000000", "length": 8}));
    assert_eq!(bytes["bytes_hex"], "00bf7047");
    assert_eq!(bytes["truncated_at_boundary"], true);
    assert_eq!(bytes["next_address"], Value::Null);
}
