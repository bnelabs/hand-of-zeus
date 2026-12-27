#![forbid(unsafe_code)]
//! Out-of-process JSON-RPC stdio plugin bridge (Python / Z3 / external analyzers).
//!
//! Spawns a third-party plugin subprocess with piped stdio, sends a `zeus/run`
//! JSON-RPC 2.0 request, services capability-checked host callbacks on stdin/stdout,
//! and enforces strict wall-clock timeouts, IPC request budgets, and output-byte caps
//! with guaranteed process termination on error or timeout.

use crate::ScriptMutation;
use crate::plugin_api::{
    CustomLoaderImage, PluginCapability, PluginEvidenceItem, PluginManifest, PluginRunResult,
    PluginUiPanel, push_bounded_output, query_disasm_json, query_functions_json, query_ssa_json,
};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    io::{BufRead, BufReader, Write},
    process::{Child, Command, Stdio},
    sync::mpsc,
    thread,
    time::{Duration, Instant},
};
use zeus_analysis::document::Document;
use zeus_core::{collab::DeobfRule, project::Annotation};
use zeus_ir::deobf::ZirTransform;
use zeus_types::TypeLibrary;

const MAX_IPC_LINE_BYTES: usize = 2 * 1024 * 1024;

pub fn run_ipc_plugin(
    command: &[String],
    manifest: &PluginManifest,
    document: &Document,
    types: &TypeLibrary,
    plugin_args: &Value,
) -> Result<PluginRunResult, String> {
    run_ipc_plugin_with_env(command, manifest, document, types, plugin_args, &[])
}

pub fn run_ipc_plugin_with_env(
    command: &[String],
    manifest: &PluginManifest,
    document: &Document,
    types: &TypeLibrary,
    plugin_args: &Value,
    extra_env: &[(&str, &str)],
) -> Result<PluginRunResult, String> {
    let empty = BTreeMap::new();
    run_ipc_plugin_with_context(
        command,
        manifest,
        document,
        types,
        &empty,
        plugin_args,
        extra_env,
    )
}

pub fn run_ipc_plugin_with_context(
    command: &[String],
    manifest: &PluginManifest,
    document: &Document,
    types: &TypeLibrary,
    existing_notes: &BTreeMap<u64, Annotation>,
    plugin_args: &Value,
    extra_env: &[(&str, &str)],
) -> Result<PluginRunResult, String> {
    manifest.validate()?;
    let program = command
        .first()
        .ok_or("Supply a non-empty command for out-of-process plugin execution.")?;

    let mut cmd = Command::new(program);
    cmd.args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    for &(k, v) in extra_env {
        cmd.env(k, v);
    }
    let mut child = cmd
        .spawn()
        .map_err(|e| format!("Failed to spawn plugin '{program}': {e}"))?;

    let outcome = drive_ipc_child(
        &mut child,
        manifest,
        document,
        types,
        existing_notes,
        plugin_args,
    );
    if outcome.is_err() {
        let _ = child.kill();
    }
    let _ = child.wait();
    outcome
}

fn drive_ipc_child(
    child: &mut Child,
    manifest: &PluginManifest,
    document: &Document,
    types: &TypeLibrary,
    existing_notes: &BTreeMap<u64, Annotation>,
    plugin_args: &Value,
) -> Result<PluginRunResult, String> {
    let mut stdin = child
        .stdin
        .take()
        .ok_or("Plugin child process missing stdin.")?;
    let stdout = child
        .stdout
        .take()
        .ok_or("Plugin child process missing stdout.")?;
    let stderr = child.stderr.take();

    let stderr_handle = stderr.map(|err_pipe| {
        thread::spawn(move || {
            let mut reader = BufReader::new(err_pipe);
            let mut buf = String::new();
            let _ = std::io::Read::read_to_string(
                &mut std::io::Read::take(&mut reader, 64 * 1024),
                &mut buf,
            );
            buf
        })
    });

    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        loop {
            let mut line = String::new();
            match std::io::Read::take(&mut reader, (MAX_IPC_LINE_BYTES + 1) as u64)
                .read_line(&mut line)
            {
                Ok(0) => {
                    let _ = tx.send(Err("EOF".into()));
                    break;
                }
                Ok(n) if n > MAX_IPC_LINE_BYTES => {
                    let _ = tx.send(Err("Plugin IPC line exceeds 2 MiB limit.".into()));
                    break;
                }
                Ok(_) => {
                    if tx.send(Ok(line)).is_err() {
                        break;
                    }
                }
                Err(e) => {
                    let _ = tx.send(Err(format!("Plugin stdout read error: {e}")));
                    break;
                }
            }
        }
    });

    let cap_names: Vec<&'static str> = manifest.capabilities.iter().map(|c| c.label()).collect();
    let init_req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "zeus/run",
        "params": {
            "abi_version": manifest.abi_version,
            "plugin_name": manifest.name,
            "sample_sha256": document.analysis.hash,
            "title": document.title,
            "architecture": document.analysis.layout.architecture.label(),
            "bits": document.analysis.layout.bits,
            "entry": document.analysis.layout.entry,
            "capabilities": cap_names,
            "args": plugin_args,
        }
    });
    send_json_line(&mut stdin, &init_req)?;

    let mut res = PluginRunResult {
        plugin_name: manifest.name.clone(),
        abi_version: manifest.abi_version,
        role: manifest.role,
        ..PluginRunResult::default()
    };

    let deadline = Instant::now() + Duration::from_millis(manifest.limits.timeout_ms);
    let mut ipc_requests = 0usize;

    loop {
        let now = Instant::now();
        if now >= deadline {
            return Err(format!(
                "Plugin '{}' exceeded wall-clock timeout ({} ms).",
                manifest.name, manifest.limits.timeout_ms
            ));
        }
        let rem = deadline - now;
        let line = match rx.recv_timeout(rem) {
            Ok(Ok(l)) => l,
            Ok(Err(reason)) if reason == "EOF" => {
                let err_tail = stderr_handle
                    .and_then(|h| h.join().ok())
                    .unwrap_or_default();
                let suffix = if err_tail.trim().is_empty() {
                    String::new()
                } else {
                    format!(" stderr: {}", err_tail.trim())
                };
                return Err(format!(
                    "Plugin '{}' exited before replying to zeus/run.{suffix}",
                    manifest.name
                ));
            }
            Ok(Err(err)) => return Err(err),
            Err(mpsc::RecvTimeoutError::Timeout) => {
                return Err(format!(
                    "Plugin '{}' timed out after {} ms.",
                    manifest.name, manifest.limits.timeout_ms
                ));
            }
            Err(mpsc::RecvTimeoutError::Disconnected) => {
                return Err(format!(
                    "Plugin '{}' IPC channel disconnected.",
                    manifest.name
                ));
            }
        };

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let msg: Value = serde_json::from_str(trimmed)
            .map_err(|e| format!("Plugin '{}' emitted invalid JSON-RPC: {e}", manifest.name))?;

        // Final response to our id=1 request?
        if msg.get("id") == Some(&json!(1)) && msg.get("method").is_none() {
            if let Some(err_obj) = msg.get("error") {
                return Err(format!("Plugin '{}' failed: {err_obj}", manifest.name));
            }
            if let Some(ret) = msg.pointer("/result/return_value").and_then(Value::as_i64) {
                res.return_value = Some(ret);
            }
            if let Some(panel_val) = msg.pointer("/result/ui_panel")
                && !panel_val.is_null()
            {
                let mut panel: PluginUiPanel = serde_json::from_value(panel_val.clone())
                    .map_err(|e| format!("Invalid ui_panel in plugin result: {e}"))?;
                if panel.plugin.is_empty() {
                    panel.plugin = manifest.name.clone();
                }
                res.ui_panels.push(panel);
            }
            break;
        }

        // Callback request from the plugin subprocess
        ipc_requests += 1;
        if ipc_requests > manifest.limits.max_ipc_requests {
            return Err(format!(
                "Plugin '{}' exceeded max_ipc_requests ({}).",
                manifest.name, manifest.limits.max_ipc_requests
            ));
        }
        let cb_id = msg.get("id").cloned().unwrap_or(Value::Null);
        let method = msg
            .get("method")
            .and_then(Value::as_str)
            .ok_or("Plugin callback missing method.")?;
        let params = msg.get("params").cloned().unwrap_or_else(|| json!({}));

        let reply = handle_ipc_callback(
            method,
            &params,
            manifest,
            document,
            types,
            existing_notes,
            &mut res,
        );
        if !cb_id.is_null() {
            let payload = match reply {
                Ok(val) => json!({ "jsonrpc": "2.0", "id": cb_id, "result": val }),
                Err((code, message)) => json!({
                    "jsonrpc": "2.0",
                    "id": cb_id,
                    "error": { "code": code, "message": message }
                }),
            };
            send_json_line(&mut stdin, &payload)?;
        }
    }

    drop(stdin);
    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting on plugin '{}': {e}", manifest.name))?;
    if !status.success() {
        let err_tail = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        return Err(format!(
            "Plugin '{}' exited with status {status}: {}",
            manifest.name,
            err_tail.trim()
        ));
    }
    Ok(res)
}

fn send_json_line(stdin: &mut impl Write, val: &Value) -> Result<(), String> {
    let mut line = serde_json::to_vec(val).map_err(|e| e.to_string())?;
    line.push(b'\n');
    stdin
        .write_all(&line)
        .and_then(|_| stdin.flush())
        .map_err(|e| format!("Failed sending JSON-RPC to plugin stdin: {e}"))
}

fn require_cap(
    manifest: &PluginManifest,
    cap: PluginCapability,
    res: &mut PluginRunResult,
) -> Result<(), (i32, String)> {
    if manifest.allows(cap) {
        Ok(())
    } else {
        let label = cap.label().to_owned();
        if !res.denied_capabilities.contains(&label) {
            res.denied_capabilities.push(label.clone());
        }
        Err((-32003, format!("Capability '{label}' is not granted.")))
    }
}

fn parse_va_param(params: &Value, key: &str) -> Result<u64, (i32, String)> {
    let Some(val) = params.get(key) else {
        return Err((-32602, format!("Missing '{key}' parameter.")));
    };
    if let Some(n) = val.as_u64() {
        return Ok(n);
    }
    if let Some(s) = val.as_str() {
        let t = s.trim();
        if let Some(hex) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
            return u64::from_str_radix(hex, 16)
                .map_err(|_| (-32602, format!("Invalid hex address '{s}'.")));
        }
        return t
            .parse::<u64>()
            .map_err(|_| (-32602, format!("Invalid integer address '{s}'.")));
    }
    Err((-32602, format!("Invalid '{key}' value.")))
}

fn handle_ipc_callback(
    method: &str,
    params: &Value,
    manifest: &PluginManifest,
    document: &Document,
    types: &TypeLibrary,
    existing_notes: &BTreeMap<u64, Annotation>,
    res: &mut PluginRunResult,
) -> Result<Value, (i32, String)> {
    match method {
        "zeus/log" => {
            let msg = params
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("")
                .to_owned();
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                msg.len(),
            )
            .map_err(|e| (-32004, e))?;
            if res.logs.len() < manifest.limits.max_log_lines {
                res.logs.push(msg);
            }
            Ok(json!({ "ok": true }))
        }
        "zeus/read_bytes" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let va = parse_va_param(params, "address")?;
            let len = params
                .get("length")
                .or_else(|| params.get("size"))
                .and_then(Value::as_u64)
                .unwrap_or(64)
                .min(64 * 1024) as usize;
            let bytes = document.analysis.bytes_at(va, len);
            let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
            Ok(json!({ "address": format!("0x{va:X}"), "hex": hex, "len": bytes.len() }))
        }
        "zeus/read_file_bytes" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let len = params
                .get("length")
                .and_then(Value::as_u64)
                .unwrap_or(64)
                .min(256 * 1024) as usize;
            let bytes = &document.analysis.bytes;
            let end = offset.saturating_add(len).min(bytes.len());
            let slice = bytes.get(offset..end).unwrap_or_default();
            let hex: String = slice.iter().map(|b| format!("{b:02x}")).collect();
            Ok(json!({ "offset": offset, "hex": hex, "len": slice.len() }))
        }
        "zeus/get_symbol" | "zeus/lookup_symbol" => {
            require_cap(manifest, PluginCapability::ReadDisasm, res)?;
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or((-32602, "Missing 'name'".to_owned()))?;
            let addr = document.analysis.by_name(name);
            Ok(json!({ "name": name, "address": addr.map(|a| format!("0x{a:X}")), "u64": addr }))
        }
        "zeus/get_binary_info" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let layout = &document.analysis.layout;
            Ok(json!({
                "title": document.title,
                "format": layout.format,
                "architecture": layout.architecture.label(),
                "bits": layout.architecture.bits(),
                "endian": match layout.endian {
                    zeus_core::arch::Endian::Little => "little",
                    zeus_core::arch::Endian::Big => "big",
                },
                "entry": layout.entry.map(|a| format!("0x{a:X}")),
                "entry_u64": layout.entry,
                "image_base": layout.image_base.map(|a| format!("0x{a:X}")),
                "image_base_u64": layout.image_base,
                "file_size": document.analysis.bytes.len(),
                "segments_count": layout.sections.len(),
                "functions_count": document.analysis.functions.len(),
                "strings_count": document.analysis.strings.len(),
                "symbols_count": layout.symbols.len(),
            }))
        }
        "zeus/list_segments" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let segs: Vec<Value> = document
                .analysis
                .layout
                .sections
                .iter()
                .map(|s| {
                    json!({
                        "name": s.name,
                        "group": s.group,
                        "vaddr": format!("0x{:X}", s.address),
                        "u64": s.address,
                        "size": s.size,
                        "file_offset": s.offset,
                        "file_size": s.file_size,
                        "readable": true,
                        "writable": s.writable,
                        "executable": s.executable,
                    })
                })
                .collect();
            Ok(json!({ "segments": segs }))
        }
        "zeus/list_strings" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = params
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(128)
                .clamp(1, 256) as usize;
            let total = document.analysis.strings.len();
            let items: Vec<Value> = document
                .analysis
                .strings
                .iter()
                .skip(offset)
                .take(limit)
                .map(|st| {
                    json!({
                        "address": format!("0x{:X}", st.address),
                        "u64": st.address,
                        "value": st.text,
                        "length": st.length,
                        "encoding": st.encoding,
                    })
                })
                .collect();
            let next_offset = (offset + items.len() < total).then_some(offset + items.len());
            Ok(json!({
                "strings": items,
                "total": total,
                "offset": offset,
                "next_offset": next_offset,
            }))
        }
        "zeus/list_symbols" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let offset = params.get("offset").and_then(Value::as_u64).unwrap_or(0) as usize;
            let limit = params
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(128)
                .clamp(1, 256) as usize;
            let total = document.analysis.layout.symbols.len();
            let items: Vec<Value> = document
                .analysis
                .layout
                .symbols
                .iter()
                .skip(offset)
                .take(limit)
                .map(|sym| {
                    json!({
                        "name": sym.name,
                        "address": sym.address.map(|a| format!("0x{a:X}")),
                        "u64": sym.address,
                        "size": sym.size,
                        "kind": format!("{:?}", sym.kind).to_ascii_lowercase(),
                    })
                })
                .collect();
            let next_offset = (offset + items.len() < total).then_some(offset + items.len());
            Ok(json!({
                "symbols": items,
                "total": total,
                "offset": offset,
                "next_offset": next_offset,
            }))
        }
        "zeus/list_xrefs" => {
            require_cap(manifest, PluginCapability::ReadDisasm, res)?;
            let va = parse_va_param(params, "address")?;
            let in_refs = document
                .analysis
                .query_references(true, va..=va)
                .map_err(|e| (-32000, e))?;
            let to: Vec<Value> = in_refs
                .iter()
                .take(256)
                .map(|r| {
                    json!({
                        "from": format!("0x{:X}", r.from),
                        "from_u64": r.from,
                        "to": format!("0x{:X}", r.to),
                        "to_u64": r.to,
                        "kind": r.kind.label(),
                    })
                })
                .collect();
            let out_range = if let Some(f) = document
                .analysis
                .functions
                .iter()
                .find(|f| f.start == va || (va >= f.start && va < f.end))
            {
                va..=f.end.saturating_sub(1).max(va)
            } else {
                va..=va
            };
            let out_refs = document
                .analysis
                .query_references(false, out_range)
                .map_err(|e| (-32000, e))?;
            let from: Vec<Value> = out_refs
                .iter()
                .filter(|r| {
                    r.from == va
                        || document
                            .analysis
                            .functions
                            .iter()
                            .any(|f| f.start == va && r.from >= f.start && r.from < f.end)
                })
                .take(256)
                .map(|r| {
                    json!({
                        "from": format!("0x{:X}", r.from),
                        "from_u64": r.from,
                        "to": format!("0x{:X}", r.to),
                        "to_u64": r.to,
                        "kind": r.kind.label(),
                    })
                })
                .collect();
            Ok(json!({ "address": format!("0x{va:X}"), "to": to, "from": from }))
        }
        "zeus/vaddr_to_offset" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let va = parse_va_param(params, "address")?;
            let file_offset = document.analysis.layout.file_offset(va);
            Ok(json!({ "address": format!("0x{va:X}"), "u64": va, "file_offset": file_offset }))
        }
        "zeus/get_comment" => {
            require_cap(manifest, PluginCapability::ReadMemory, res)?;
            let va = parse_va_param(params, "address")?;
            let live_note = res.mutations.iter().rev().find_map(|m| match m {
                ScriptMutation::SetComment { address, note } if *address == va => {
                    Some(note.clone())
                }
                _ => None,
            });
            let persisted = existing_notes.get(&va);
            let note = live_note
                .or_else(|| persisted.and_then(|a| (!a.note.is_empty()).then(|| a.note.clone())));
            let label = persisted.and_then(|a| (!a.label.is_empty()).then(|| a.label.clone()));
            Ok(
                json!({ "address": format!("0x{va:X}"), "u64": va, "comment": note, "label": label }),
            )
        }
        "zeus/emit_evidence" => {
            require_cap(manifest, PluginCapability::WriteAnnotations, res)?;
            let title = params
                .get("title")
                .and_then(Value::as_str)
                .ok_or((-32602, "Missing 'title'".to_owned()))?;
            let category = params
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("plugin");
            let details = params.get("details").and_then(Value::as_str).unwrap_or("");
            let va = if params.get("address").is_some() {
                parse_va_param(params, "address")?
            } else {
                document.analysis.layout.entry.unwrap_or(0)
            };
            let formatted = if details.is_empty() {
                format!("[evidence:{category}] {title}")
            } else {
                format!("[evidence:{category}] {title}: {details}")
            };
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                formatted.len(),
            )
            .map_err(|e| (-32004, e))?;
            if res.mutations.len() >= manifest.limits.max_mutations {
                return Err((-32004, "Mutation budget exceeded.".into()));
            }
            res.mutations.push(ScriptMutation::SetComment {
                address: va,
                note: formatted.clone(),
            });
            res.evidence_items.push(PluginEvidenceItem {
                title: title.to_owned(),
                category: category.to_owned(),
                address: va,
                details: details.to_owned(),
            });
            if res.logs.len() < manifest.limits.max_log_lines {
                res.logs.push(formatted);
            }
            Ok(json!({ "ok": true, "address": format!("0x{va:X}"), "u64": va }))
        }
        "zeus/emulate_snippet" => {
            require_cap(manifest, PluginCapability::ReadDisasm, res)?;
            let va = parse_va_param(params, "address")?;
            let max_steps = params
                .get("max_steps")
                .and_then(Value::as_u64)
                .unwrap_or(64)
                .clamp(1, 256);
            let mut init_regs = std::collections::BTreeMap::new();
            if let Some(obj) = params.get("regs").and_then(Value::as_object) {
                for (k, v) in obj {
                    if let Some(n) = v.as_u64() {
                        init_regs.insert(k.clone(), n);
                    } else if let Some(s) = v.as_str()
                        && let Some(parsed) = s
                            .strip_prefix("0x")
                            .or_else(|| s.strip_prefix("0X"))
                            .and_then(|h| u64::from_str_radix(h, 16).ok())
                            .or_else(|| s.parse::<u64>().ok())
                    {
                        init_regs.insert(k.clone(), parsed);
                    }
                }
            }
            let emu = zeus_dynamic::emulate_analysis_function(
                &document.analysis,
                va,
                &init_regs,
                &[],
                max_steps,
            )
            .map_err(|e| (-32000, e))?;
            let regs_out: std::collections::BTreeMap<String, u64> = emu
                .final_state
                .registers
                .iter()
                .map(|(k, v)| (k.clone(), *v))
                .collect();
            Ok(json!({
                "address": format!("0x{va:X}"),
                "pc": emu.final_state.pc,
                "stop_reason": format!("{:?}", emu.stop_reason),
                "return_value": emu.return_value,
                "steps_executed": emu.steps_executed,
                "unlifted_steps": emu.unlifted_steps,
                "registers": regs_out,
            }))
        }
        "zeus/list_functions" => {
            require_cap(manifest, PluginCapability::ReadDisasm, res)?;
            let limit = params
                .get("limit")
                .and_then(Value::as_u64)
                .unwrap_or(128)
                .clamp(1, 512) as usize;
            let bytes = query_functions_json(document, limit);
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!([]));
            Ok(json!({ "functions": val }))
        }
        "zeus/read_disasm" => {
            require_cap(manifest, PluginCapability::ReadDisasm, res)?;
            let va = parse_va_param(params, "address")?;
            let max_insns = params
                .get("max_insns")
                .and_then(Value::as_u64)
                .unwrap_or(64)
                .clamp(1, 256) as usize;
            let bytes = query_disasm_json(document, va, max_insns);
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!([]));
            Ok(json!({ "instructions": val }))
        }
        "zeus/read_ssa" => {
            require_cap(manifest, PluginCapability::ReadSsa, res)?;
            let va = parse_va_param(params, "address")?;
            let bytes = query_ssa_json(document, types, va).map_err(|e| (-32000, e))?;
            let val: Value = serde_json::from_slice(&bytes).unwrap_or(json!({}));
            Ok(val)
        }
        "zeus/add_comment" => {
            require_cap(manifest, PluginCapability::WriteAnnotations, res)?;
            let va = parse_va_param(params, "address")?;
            let note = params
                .get("comment")
                .or_else(|| params.get("note"))
                .and_then(Value::as_str)
                .ok_or((-32602, "Missing 'comment'".to_owned()))?
                .to_owned();
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                note.len(),
            )
            .map_err(|e| (-32004, e))?;
            if res.mutations.len() >= manifest.limits.max_mutations {
                return Err((-32004, "Mutation budget exceeded.".into()));
            }
            res.mutations
                .push(ScriptMutation::SetComment { address: va, note });
            Ok(json!({ "ok": true }))
        }
        "zeus/rename_symbol" => {
            require_cap(manifest, PluginCapability::WriteAnnotations, res)?;
            let va = parse_va_param(params, "address")?;
            let name = params
                .get("name")
                .and_then(Value::as_str)
                .ok_or((-32602, "Missing 'name'".to_owned()))?
                .to_owned();
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                name.len(),
            )
            .map_err(|e| (-32004, e))?;
            if res.mutations.len() >= manifest.limits.max_mutations {
                return Err((-32004, "Mutation budget exceeded.".into()));
            }
            res.mutations
                .push(ScriptMutation::Rename { address: va, name });
            Ok(json!({ "ok": true }))
        }
        "zeus/define_types" => {
            require_cap(manifest, PluginCapability::WriteAnnotations, res)?;
            let c_header = params
                .get("c_header")
                .and_then(Value::as_str)
                .ok_or((-32602, "Missing 'c_header'".to_owned()))?
                .to_owned();
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                c_header.len(),
            )
            .map_err(|e| (-32004, e))?;
            res.mutations.push(ScriptMutation::DefineTypes { c_header });
            Ok(json!({ "ok": true }))
        }
        "zeus/apply_patch" => {
            require_cap(manifest, PluginCapability::WritePatches, res)?;
            let file_offset = params
                .get("file_offset")
                .and_then(Value::as_u64)
                .ok_or((-32602, "Missing 'file_offset'".to_owned()))?
                as usize;
            let hex = params
                .get("hex")
                .and_then(Value::as_str)
                .ok_or((-32602, "Missing 'hex'".to_owned()))?;
            let bytes = crate::plugin_api::decode_hex_bytes(hex).map_err(|e| (-32602, e))?;
            let description = params
                .get("description")
                .and_then(Value::as_str)
                .unwrap_or("ipc plugin patch")
                .to_owned();
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                bytes.len() + description.len(),
            )
            .map_err(|e| (-32004, e))?;
            res.mutations.push(ScriptMutation::PatchBytes {
                file_offset,
                address: None,
                bytes,
                description,
            });
            Ok(json!({ "ok": true }))
        }
        "zeus/register_loader" => {
            require_cap(manifest, PluginCapability::RegisterLoader, res)?;
            let img: CustomLoaderImage = serde_json::from_value(params.clone())
                .map_err(|e| (-32602, format!("Invalid loader image: {e}")))?;
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                params.to_string().len(),
            )
            .map_err(|e| (-32004, e))?;
            res.loader_images.push(img);
            Ok(json!({ "ok": true }))
        }
        "zeus/emit_deobf_rule" => {
            require_cap(manifest, PluginCapability::DeobfuscateIr, res)?;
            let va = parse_va_param(params, "address")?;
            let rule: DeobfRule = serde_json::from_value(
                params
                    .get("rule")
                    .cloned()
                    .unwrap_or_else(|| params.clone()),
            )
            .map_err(|e| (-32602, format!("Invalid deobf rule: {e}")))?;
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                rule.summary.len(),
            )
            .map_err(|e| (-32004, e))?;
            res.deobf_rules.push((va, rule));
            Ok(json!({ "ok": true }))
        }
        "zeus/emit_ir_transform" => {
            require_cap(manifest, PluginCapability::DeobfuscateIr, res)?;
            if res.ir_transforms.len() >= 128 {
                return Err((-32004, "Plugin exceeded IR transform limit (128).".into()));
            }
            let raw_val = params
                .get("transform")
                .cloned()
                .unwrap_or_else(|| params.clone());
            let xform: ZirTransform = serde_json::from_value(raw_val)
                .map_err(|e| (-32602, format!("Invalid IR transform: {e}")))?;
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                params.to_string().len(),
            )
            .map_err(|e| (-32004, e))?;
            res.ir_transforms.push(xform);
            Ok(json!({ "ok": true }))
        }
        "zeus/emit_ui_panel" => {
            require_cap(manifest, PluginCapability::RenderUiPanel, res)?;
            let mut panel: PluginUiPanel = serde_json::from_value(params.clone())
                .map_err(|e| (-32602, format!("Invalid ui_panel: {e}")))?;
            if panel.plugin.is_empty() {
                panel.plugin = manifest.name.clone();
            }
            push_bounded_output(
                &mut res.output_bytes_used,
                manifest.limits.max_output_bytes,
                params.to_string().len(),
            )
            .map_err(|e| (-32004, e))?;
            res.ui_panels.push(panel);
            Ok(json!({ "ok": true }))
        }
        other => Err((-32601, format!("Unknown plugin host method '{other}'."))),
    }
}

/// Spawn an out-of-process JSON-RPC 2.0 decryptor plugin (`zeus/decrypt_metadata`),
/// passing `data_hex` and `args`, enforcing wall-clock `timeout_ms` and guaranteed process cleanup.
pub fn run_ipc_decryptor(
    command: &[String],
    input: &[u8],
    args: &Value,
    timeout_ms: u64,
) -> Result<Vec<u8>, String> {
    if input.len() > 16 * 1024 * 1024 {
        return Err("Encrypted metadata payload exceeds 16 MiB IPC decryptor cap.".into());
    }
    let program = command
        .first()
        .ok_or("Supply a non-empty command for IPC metadata decryptor.")?;
    let mut child = Command::new(program)
        .args(&command[1..])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn IPC decryptor '{program}': {e}"))?;

    let mut stdin = child.stdin.take().ok_or("IPC decryptor missing stdin.")?;
    let stdout = child.stdout.take().ok_or("IPC decryptor missing stdout.")?;
    let stderr = child.stderr.take();
    let stderr_handle = stderr.map(|err_pipe| {
        thread::spawn(move || {
            let mut reader = BufReader::new(err_pipe);
            let mut buf = String::new();
            let _ = std::io::Read::read_to_string(
                &mut std::io::Read::take(&mut reader, 64 * 1024),
                &mut buf,
            );
            buf
        })
    });

    let (tx, rx) = mpsc::channel::<Result<String, String>>();
    thread::spawn(move || {
        let mut reader = BufReader::new(stdout);
        let mut line = String::new();
        let max_line = 32 * 1024 * 1024 + 4096;
        match std::io::Read::take(&mut reader, (max_line + 1) as u64).read_line(&mut line) {
            Ok(0) => {
                let _ = tx.send(Err("EOF".into()));
            }
            Ok(n) if n > max_line => {
                let _ = tx.send(Err("IPC decryptor response exceeds 32 MiB limit.".into()));
            }
            Ok(_) => {
                let _ = tx.send(Ok(line));
            }
            Err(e) => {
                let _ = tx.send(Err(format!("IPC decryptor stdout read error: {e}")));
            }
        }
    });

    let mut data_hex = String::with_capacity(input.len() * 2);
    for &b in input {
        use std::fmt::Write;
        let _ = write!(data_hex, "{b:02x}");
    }
    let req = json!({
        "jsonrpc": "2.0",
        "id": 1,
        "method": "zeus/decrypt_metadata",
        "params": {
            "data_hex": data_hex,
            "args": args,
        }
    });
    if let Err(e) = send_json_line(&mut stdin, &req) {
        let _ = child.kill();
        let _ = child.wait();
        return Err(e);
    }
    drop(stdin);

    let bounded_timeout = timeout_ms.clamp(50, 30_000);
    let line = match rx.recv_timeout(Duration::from_millis(bounded_timeout)) {
        Ok(Ok(l)) => l,
        Ok(Err(reason)) => {
            let _ = child.kill();
            let _ = child.wait();
            let err_tail = stderr_handle
                .and_then(|h| h.join().ok())
                .unwrap_or_default();
            return Err(format!(
                "IPC decryptor failed ({reason}): {}",
                err_tail.trim()
            ));
        }
        Err(_) => {
            let _ = child.kill();
            let _ = child.wait();
            return Err(format!(
                "IPC decryptor timed out after {bounded_timeout} ms."
            ));
        }
    };
    let status = child
        .wait()
        .map_err(|e| format!("Failed waiting on IPC decryptor: {e}"))?;
    if !status.success() {
        let err_tail = stderr_handle
            .and_then(|h| h.join().ok())
            .unwrap_or_default();
        return Err(format!(
            "IPC decryptor exited with status {status}: {}",
            err_tail.trim()
        ));
    }

    let msg: Value = serde_json::from_str(line.trim())
        .map_err(|e| format!("IPC decryptor emitted invalid JSON-RPC: {e}"))?;
    if let Some(err_obj) = msg.get("error") {
        return Err(format!("IPC decryptor error: {err_obj}"));
    }
    let out_hex = msg
        .pointer("/result/data_hex")
        .and_then(Value::as_str)
        .ok_or("IPC decryptor result missing `data_hex`.")?;
    decode_hex_string(out_hex)
}

fn decode_hex_string(s: &str) -> Result<Vec<u8>, String> {
    let trimmed = s.trim();
    if !trimmed.len().is_multiple_of(2) {
        return Err("IPC decryptor `data_hex` has odd length.".into());
    }
    let mut out = Vec::with_capacity(trimmed.len() / 2);
    for chunk in trimmed.as_bytes().as_chunks::<2>().0 {
        let pair = std::str::from_utf8(chunk).map_err(|_| "Invalid UTF-8 in data_hex.")?;
        let b = u8::from_str_radix(pair, 16).map_err(|_| "Invalid hex byte in data_hex.")?;
        out.push(b);
    }
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin_api::{PluginResourceLimits, PluginRole, ZEUS_PLUGIN_ABI_VERSION};
    use std::collections::BTreeSet;

    fn python_bin() -> Option<String> {
        for cand in ["/opt/homebrew/bin/python3", "python3", "python"] {
            if Command::new(cand)
                .arg("--version")
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                return Some(cand.into());
            }
        }
        None
    }

    #[test]
    fn ipc_plugin_runs_python_enforces_capabilities_timeout_and_crash_isolation() {
        let Some(py) = python_bin() else {
            return;
        };
        let doc = Document::sample().unwrap();
        let types = TypeLibrary::default();

        let script = r#"
import json, sys
req = json.loads(sys.stdin.readline())
def call(method, params):
    sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":99,"method":method,"params":params}) + "\n")
    sys.stdout.flush()
    return json.loads(sys.stdin.readline())

fns = call("zeus/list_functions", {"limit": 8})["result"]["functions"]
addr = fns[0]["start"] if fns else 4096
call("zeus/add_comment", {"address": addr, "comment": "py ipc verified"})
denied = call("zeus/apply_patch", {"file_offset": 0, "hex": "90"})
assert denied["error"]["code"] == -32003
call("zeus/emit_ir_transform", {"kind": "fold_const", "address": addr, "value": 42})
call("zeus/emit_ui_panel", {
    "title": "PyPanel",
    "widgets": [
        {"kind": "metric", "label": "Fns", "value": str(len(fns))},
        {"kind": "address_link", "label": "Jump Entry", "address": addr},
        {"kind": "action_button", "label": "Re-Decompile", "action_id": "redecompile", "payload": {"address": addr}}
    ]
})
sys.stdout.write(json.dumps({"jsonrpc":"2.0","id":1,"result":{"return_value": len(fns)}}) + "\n")
sys.stdout.flush()
"#;

        let manifest = PluginManifest {
            abi_version: ZEUS_PLUGIN_ABI_VERSION,
            name: "py-test".into(),
            version: "1.0.0".into(),
            role: PluginRole::Composite,
            capabilities: BTreeSet::from([
                PluginCapability::ReadDisasm,
                PluginCapability::WriteAnnotations,
                PluginCapability::DeobfuscateIr,
                PluginCapability::RenderUiPanel,
            ]),
            limits: PluginResourceLimits::default(),
        };
        let res = run_ipc_plugin(
            &[py.clone(), "-B".into(), "-c".into(), script.into()],
            &manifest,
            &doc,
            &types,
            &json!({}),
        )
        .unwrap();
        assert!(res.return_value.unwrap_or(0) >= 1);
        assert_eq!(res.denied_capabilities, vec!["write_patches"]);
        assert_eq!(res.mutations.len(), 1);
        assert_eq!(res.ir_transforms.len(), 1);
        assert_eq!(res.ui_panels.len(), 1);
        assert_eq!(res.ui_panels[0].widgets.len(), 3);

        // Timeout isolation
        let mut short = manifest.clone();
        short.limits.timeout_ms = 120;
        let timeout_err = run_ipc_plugin(
            &[
                py.clone(),
                "-B".into(),
                "-c".into(),
                "import time; time.sleep(5)".into(),
            ],
            &short,
            &doc,
            &types,
            &json!({}),
        )
        .unwrap_err();
        assert!(
            timeout_err.contains("timed out") || timeout_err.contains("timeout"),
            "{timeout_err}"
        );

        // Crash isolation
        let crash_err = run_ipc_plugin(
            &[
                py,
                "-B".into(),
                "-c".into(),
                "import sys; sys.stderr.write('boom'); sys.exit(42)".into(),
            ],
            &manifest,
            &doc,
            &types,
            &json!({}),
        )
        .unwrap_err();
        assert!(
            crash_err.contains("exited") || crash_err.contains("boom"),
            "{crash_err}"
        );
    }
}
