use serde_json::{Value, json};
use std::{
    ffi::OsStr,
    fs,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};
mod support;

fn run_raw(args: &[&OsStr]) -> (String, String) {
    let mut cmd = Command::new(support::ZEUS_CLI);
    cmd.env_clear();
    #[cfg(windows)]
    for key in ["SYSTEMROOT", "SystemRoot", "WINDIR", "TEMP", "TMP"] {
        if let Some(val) = std::env::var_os(key) {
            cmd.env(key, val);
        }
    }
    let result = cmd.args(args).output().unwrap();
    let stdout = String::from_utf8_lossy(&result.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&result.stderr).into_owned();
    assert!(
        result.status.success(),
        "zeus exited with {:?}: stderr={stderr}",
        result.status
    );
    (stdout, stderr)
}

fn run_json(args: &[&OsStr]) -> Value {
    let (stdout, _) = run_raw(args);
    serde_json::from_str(&stdout).unwrap_or_else(|e| panic!("Invalid JSON: {e}\n{stdout}"))
}

#[test]
fn cli_tools_exposes_all_suite_tools() {
    let catalog = run_json(&[OsStr::new("tools")]);
    let tools = catalog["tools"].as_array().unwrap();
    let names: Vec<&str> = tools.iter().filter_map(|t| t["name"].as_str()).collect();
    let expected_tools = [
        "zeus_open",
        "zeus_overview",
        "zeus_status",
        "zeus_list",
        "zeus_artifact",
        "zeus_function",
        "zeus_bytes",
        "zeus_references",
        "zeus_call_path",
        "zeus_remap",
        "zeus_note",
        "zeus_yara",
        "zeus_signatures",
        "zeus_types",
        "zeus_decompile_ssa",
        "zeus_decompile_ssa_batch",
        "zeus_diff",
        "zeus_firmware_extract",
        "zeus_emulate",
        "zeus_taint",
        "zeus_patch",
        "zeus_script",
        "zeus_metadata",
        "zeus_banks",
        "zeus_map_bank",
        "zeus_sleigh_compile",
        "zeus_debug_info",
        "zeus_debug_gdb",
        "zeus_debug_dump",
        "zeus_probe",
        "zeus_ttd",
        "zeus_workspace",
        "zeus_dsc",
        "zeus_managed",
        "zeus_deobf",
        "zeus_collab",
        "zeus_plugin",
        "zeus_verify",
        "zeus_export_c",
        "zeus_ecu",
        "zeus_triage",
        "zeus_certify",
        "zeus_gui_session",
    ];
    for expected in expected_tools {
        assert!(names.contains(&expected), "missing tool {expected}");
    }
    assert!(!names.contains(&"zeus_save_findings"));
    assert_eq!(names.len(), expected_tools.len());
}

#[test]
fn cli_suite_tools_work_end_to_end() {
    let ssa = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_decompile_ssa"),
        OsStr::new("--args"),
        OsStr::new(r#"{"location":"_main"}"#),
    ]);
    assert!(ssa["signature"].as_str().unwrap().contains("_main"));
    assert!(!ssa["lines"].as_array().unwrap().is_empty());

    let sigs = run_json(&[OsStr::new("tool"), OsStr::new("zeus_signatures")]);
    assert!(sigs["fingerprint"]["mitigations"].is_array());

    let yara_builtin = run_json(&[OsStr::new("tool"), OsStr::new("zeus_yara")]);
    assert_eq!(yara_builtin["mode"], "builtin");
    assert!(yara_builtin["hits"].is_array());

    #[cfg(feature = "yara")]
    {
        let yara = run_json(&[
            OsStr::new("tool"),
            OsStr::new("zeus_yara"),
            OsStr::new("--args"),
            OsStr::new(
                r#"{"rule":"rule has_macho { strings: $m = { CF FA ED FE } condition: $m }"}"#,
            ),
        ]);
        assert_eq!(yara["mode"], "custom");
        assert_eq!(yara["hit_count"], 1);
    }

    let taint = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_taint"),
        OsStr::new("--args"),
        OsStr::new(r#"{"location":"_main","sources":[{"location":"x0","label":"sensor_ptr"}]}"#),
    ]);
    assert!(taint["taint"]["tainted_locations"].is_object());

    let emu = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_emulate"),
        OsStr::new("--args"),
        OsStr::new(r#"{"location":"_main","registers":{"x0":"0x1000"},"max_steps":250}"#),
    ]);
    assert!(emu["steps_executed"].as_u64().unwrap() > 0);

    let patch = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_patch"),
        OsStr::new("--args"),
        OsStr::new(r#"{"action":"nop","location":"_main"}"#),
    ]);
    assert_eq!(patch["action"], "nop");
    assert_eq!(patch["bytes"].as_array().unwrap().len(), 4);

    let script = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_script"),
        OsStr::new("--args"),
        OsStr::new(r#"{"source":"arch() + \":\" + functions().len()"}"#),
    ]);
    assert_eq!(script["language"], "rhai");
    assert!(
        script["return_value"]
            .as_str()
            .unwrap()
            .starts_with("ARM64:")
    );

    let fw = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_firmware_extract"),
        OsStr::new("--args"),
        OsStr::new(r#"{"max_depth":2}"#),
        OsStr::new("--firmware"),
    ]);
    assert!(fw["extraction_tree"]["total_nodes"].as_u64().unwrap() >= 1);
    assert!(fw["chi_square"].as_f64().is_some());

    // Diff the built-in sample against a copy on disk
    let dir = tempfile::tempdir().unwrap();
    let other_bin = dir.path().join("other-signal-survey");
    fs::write(&other_bin, include_bytes!("../../../demo/signal-survey")).unwrap();
    let diff_args = serde_json::json!({ "other_path": other_bin }).to_string();
    let diff = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_diff"),
        OsStr::new("--args"),
        OsStr::new(&diff_args),
    ]);
    assert!(diff["identical"].as_u64().unwrap() >= 1);
    assert_eq!(diff["modified"], 0);
}

#[test]
fn cli_run_executes_rhai_and_wat_scripts() {
    let dir = tempfile::tempdir().unwrap();
    let rhai_path = dir.path().join("inspect.rhai");
    fs::write(
        &rhai_path,
        r#"
        let f = functions();
        print(`count=${f.len()}`);
        hex(find("_main"))
        "#,
    )
    .unwrap();
    let rhai_out = run_json(&[OsStr::new("run"), rhai_path.as_os_str()]);
    assert_eq!(rhai_out["language"], "rhai");
    assert!(rhai_out["stdout"].as_str().unwrap().contains("count="));
    assert!(rhai_out["return_value"].as_str().unwrap().starts_with("0x"));

    let wat_path = dir.path().join("plugin.wat");
    fs::write(
        &wat_path,
        r#"(module
          (import "env" "zeus_log" (func $log (param i32 i32)))
          (memory (export "memory") 4)
          (global $heap (mut i32) (i32.const 1024))
          (data (i32.const 0) "ok")
          (func (export "alloc") (param $n i32) (result i32)
            global.get $heap)
          (func (export "count_len") (param $p i32) (param $len i32) (result i32)
            i32.const 0 i32.const 2 call $log
            local.get $len))
        "#,
    )
    .unwrap();
    let wat_out = run_json(&[
        OsStr::new("run"),
        wat_path.as_os_str(),
        OsStr::new("--func"),
        OsStr::new("count_len"),
    ]);
    assert_eq!(wat_out["language"], "wasm");
    assert!(wat_out["result"].as_i64().unwrap() > 1000);
    assert_eq!(wat_out["logs"], serde_json::json!(["ok"]));
}

#[test]
fn cli_report_generates_sarif_and_markdown() {
    let sarif = run_json(&[
        OsStr::new("report"),
        OsStr::new("--format"),
        OsStr::new("sarif"),
    ]);
    assert_eq!(sarif["version"], "2.1.0");
    assert_eq!(
        sarif["runs"][0]["artifacts"][0]["hashes"]["sha-256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );

    let (md, _) = run_raw(&[
        OsStr::new("report"),
        OsStr::new("--format"),
        OsStr::new("markdown"),
        OsStr::new("--firmware"),
    ]);
    assert!(md.contains("# Hand of Zeus (HoZ) Triage Report"));
    assert!(md.contains("## Binary Summary"));
}

#[test]
fn mcp_session_persists_types_into_ssa_decompiler_and_manages_patches() {
    let mut child = Command::new(env!("CARGO_BIN_EXE_zeus-headless"))
        .arg("--mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut id = 0u64;

    let mut send_msg = |msg: Value| {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    };
    let mut read_reply = |target_id: u64| -> Value {
        loop {
            let mut line = String::new();
            assert_ne!(stdout.read_line(&mut line).unwrap(), 0);
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == target_id {
                return msg;
            }
        }
    };

    id += 1;
    send_msg(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "suite", "version": "1"}}
    }));
    let init = read_reply(id);
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    send_msg(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let mut rpc = |method: &str, params: Value| -> Value {
        id += 1;
        send_msg(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        read_reply(id)
    };

    let batch_request = |locations: Value| json!({"name": "zeus_decompile_ssa_batch", "arguments": {"locations": locations}});
    let before = rpc(
        "tools/call",
        batch_request(json!(["_normalize_sample", "_main"])),
    );
    let before_batch = &before["result"]["structuredContent"];
    assert!(
        !before_batch["items"][0]["signature"]
            .as_str()
            .unwrap()
            .contains("sensor_reading")
    );

    let load = rpc(
        "tools/call",
        json!({
            "name": "zeus_types",
            "arguments": {
                "action": "load",
                "header": "struct sample_pkt { uint32_t tag; uint64_t payload; }; int normalize_sample(int sensor_reading);"
            }
        }),
    );
    let load_val = &load["result"]["structuredContent"];
    assert_eq!(load_val["loaded_count"], 2);

    let layout = rpc(
        "tools/call",
        json!({
            "name": "zeus_types",
            "arguments": {"action": "layout", "type_name": "sample_pkt"}
        }),
    );
    assert_eq!(layout["result"]["structuredContent"]["layout"]["size"], 16);

    let ssa = rpc(
        "tools/call",
        json!({
            "name": "zeus_decompile_ssa",
            "arguments": {"location": "_normalize_sample"}
        }),
    );
    let ssa_val = &ssa["result"]["structuredContent"];
    assert!(
        ssa_val["signature"]
            .as_str()
            .unwrap()
            .contains("sensor_reading"),
        "{ssa_val}"
    );
    let after = rpc(
        "tools/call",
        batch_request(json!(["_normalize_sample", "_main"])),
    );
    let after_result = &after["result"];
    let after_batch = &after_result["structuredContent"];
    let text = after_result["content"][0]["text"].as_str().unwrap();
    assert!(!text.is_empty());
    assert!(text.len() < serde_json::to_string(after_batch).unwrap().len());
    let mut standalone = ssa_val.clone();
    standalone.as_object_mut().unwrap().remove("artifact");
    standalone.as_object_mut().unwrap().remove("call");
    assert_eq!(after_batch["items"][0], standalone);
    let reordered = rpc(
        "tools/call",
        batch_request(json!([
            "_main",
            "unrecognized_name",
            "_normalize_sample",
            "_main"
        ])),
    );
    let reordered_batch = &reordered["result"]["structuredContent"];
    assert_ne!(after_batch["call"], reordered_batch["call"]);
    assert_eq!(after_batch["artifact"], reordered_batch["artifact"]);
    assert_eq!(after_batch["items"][1], reordered_batch["items"][0]);
    assert_eq!(after_batch["items"][1], reordered_batch["items"][3]);
    assert_eq!(after_batch["items"][0], reordered_batch["items"][2]);
    assert_eq!(reordered_batch["items"][1]["location"], "unrecognized_name");
    assert!(reordered_batch["items"][1]["error"].is_string());

    let nop = rpc(
        "tools/call",
        json!({
            "name": "zeus_patch",
            "arguments": {"action": "nop", "location": "_main"}
        }),
    );
    let patch_id = nop["result"]["structuredContent"]["id"].as_u64().unwrap();

    let preview = rpc(
        "tools/call",
        json!({"name": "zeus_patch", "arguments": {"action": "preview"}}),
    );
    assert_eq!(
        preview["result"]["structuredContent"]["report"]["patches_applied"],
        1
    );

    let toggle = rpc(
        "tools/call",
        json!({"name": "zeus_patch", "arguments": {"action": "toggle", "id": patch_id, "enabled": false}}),
    );
    assert_eq!(toggle["result"]["structuredContent"]["updated"], true);

    let remove = rpc(
        "tools/call",
        json!({"name": "zeus_patch", "arguments": {"action": "remove", "id": patch_id}}),
    );
    assert_eq!(remove["result"]["structuredContent"]["removed"], true);

    drop(rpc);
    drop(send_msg);
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn mcp_zeus_script_applies_mutations_statefully_into_decompiler() {
    let mut child = Command::new(support::ZEUS_CLI)
        .arg("--mcp")
        .arg("--tools")
        .arg("core,dynamic")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut id = 0u64;

    let mut send_msg = |msg: Value| {
        writeln!(stdin, "{msg}").unwrap();
        stdin.flush().unwrap();
    };
    let mut read_reply = |target_id: u64| -> Value {
        loop {
            let mut line = String::new();
            assert_ne!(stdout.read_line(&mut line).unwrap(), 0);
            let msg: Value = serde_json::from_str(&line).unwrap();
            if msg["id"] == target_id {
                return msg;
            }
        }
    };

    id += 1;
    send_msg(json!({
        "jsonrpc": "2.0",
        "id": id,
        "method": "initialize",
        "params": {"protocolVersion": "2025-11-25", "capabilities": {}, "clientInfo": {"name": "suite", "version": "1"}}
    }));
    let init = read_reply(id);
    assert_eq!(init["result"]["protocolVersion"], "2025-11-25");
    send_msg(json!({"jsonrpc": "2.0", "method": "notifications/initialized"}));

    let mut rpc = |method: &str, params: Value| -> Value {
        id += 1;
        send_msg(json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params}));
        read_reply(id)
    };

    let original = rpc(
        "tools/call",
        json!({
            "name": "zeus_decompile_ssa_batch",
            "arguments": {"locations": ["_normalize_sample"]}
        }),
    );
    let original_batch = &original["result"]["structuredContent"];
    let address = original_batch["items"][0]["address"].as_str().unwrap();
    let script = rpc(
        "tools/call",
        json!({
            "name": "zeus_script",
            "arguments": {
                "language": "rhai",
                "source": r#"
                    let target = find("_normalize_sample");
                    rename(target, "scripted_entry");
                    define_types("int scripted_entry(int count);");
                    "ok"
                "#
            }
        }),
    );
    let sc = &script["result"]["structuredContent"];
    assert_eq!(sc["applied_mutations"], 2, "{sc}");
    assert_eq!(sc["return_value"], "ok");

    let decomp = rpc(
        "tools/call",
        json!({
            "name": "zeus_decompile_ssa",
            "arguments": {"location": "scripted_entry"}
        }),
    );
    let dsc = &decomp["result"]["structuredContent"];
    let sig = dsc["signature"].as_str().unwrap_or("");
    assert!(sig.contains("scripted_entry"), "{dsc}");
    assert!(sig.contains("count"), "{dsc}");
    let renamed = rpc(
        "tools/call",
        json!({
            "name": "zeus_decompile_ssa_batch",
            "arguments": {"locations": [address]}
        }),
    );
    let renamed_batch = &renamed["result"]["structuredContent"];
    assert_eq!(renamed_batch["items"][0]["signature"], dsc["signature"]);
    assert_ne!(
        renamed_batch["artifact"]["mapping_revision"],
        original_batch["artifact"]["mapping_revision"]
    );

    drop(rpc);
    drop(send_msg);
    drop(stdin);
    let status = child.wait().unwrap();
    assert!(status.success());
}

#[test]
fn cli_debug_info_and_loopback_gdb_rsp_work_end_to_end() {
    use std::io::Read as _;
    use std::net::TcpListener;
    use std::thread;

    let info = run_json(&[OsStr::new("debug"), OsStr::new("info")]);
    assert_eq!(info["external_cli_required"], false);
    assert_eq!(info["requires_explicit_consent"], true);

    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let addr = listener.local_addr().unwrap();

    let server = thread::spawn(move || {
        let (mut sock, _) = listener.accept().unwrap();
        let frame = |body: &str| -> Vec<u8> {
            let sum = body.bytes().fold(0u8, |a, b| a.wrapping_add(b));
            format!("${body}#{sum:02x}").into_bytes()
        };
        let mut buf = [0u8; 512];
        loop {
            let n = sock.read(&mut buf).unwrap_or(0);
            if n == 0 {
                break;
            }
            let text = String::from_utf8_lossy(&buf[..n]).into_owned();
            if text.contains("qSupported") {
                sock.write_all(b"+").unwrap();
                sock.write_all(&frame("PacketSize=4000;qXfer:features:read+"))
                    .unwrap();
            } else if text.contains("qXfer:features:read:target.xml") {
                sock.write_all(b"+").unwrap();
                let xml = "<target><architecture>i386:x86-64</architecture><reg name=\"rax\" bitsize=\"64\"/><reg name=\"rip\" bitsize=\"64\"/></target>";
                sock.write_all(&frame(&format!("l{xml}"))).unwrap();
            } else if text.contains("$g#") {
                sock.write_all(b"+").unwrap();
                // rax = 0x42, rip = 0x1000 (little endian u64 hex)
                let g = format!("{}{}", "4200000000000000", "0010000000000000");
                sock.write_all(&frame(&g)).unwrap();
            } else if text.contains("$m1000,4#") {
                sock.write_all(b"+").unwrap();
                sock.write_all(&frame("909090c3")).unwrap();
            } else if text.contains("$D#") {
                sock.write_all(b"+").unwrap();
                sock.write_all(&frame("OK")).unwrap();
                break;
            }
        }
    });

    let addr_str = addr.to_string();
    let res = run_json(&[
        OsStr::new("tool"),
        OsStr::new("zeus_debug_gdb"),
        OsStr::new("--args"),
        OsStr::new(&format!(
            "{{\"host_port\":\"{addr_str}\",\"memory_address\":\"0x1000\",\"memory_length\":4}}"
        )),
    ]);
    assert_eq!(res["target_xml_registers"], 2);
    assert_eq!(res["pc"], "0x1000");
    assert_eq!(res["registers"]["rax"], 0x42);
    assert_eq!(res["memory"]["hex"], "909090c3");
    server.join().unwrap();

    let meta = run_json(&[OsStr::new("metadata")]);
    assert_eq!(meta["format"], "Mach-O");
    assert!(meta["objc_classes_count"].is_u64());
}
