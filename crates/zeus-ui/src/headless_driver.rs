#![forbid(unsafe_code)]
//! Deterministic headless `egui::Context::run` workstation script driver for testing & benchmarks.

use super::*;
use crate::dialogs::{ExportFormat, WorkspaceDialog, format_exported_bytes};
use crate::dock::{LayoutPreset, PaneKind, SplitAxis};
use crate::struct_editor::{EditableField, EditorKind, build_offset_ruler};
use crate::tokens::count_highlighted_occurrences;
use eframe::egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, vec2};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::path::Path;
use zeus_core::collab::{CrdtLog, MutationKind};
use zeus_decompiler::TokenKind;

#[derive(Clone, Debug, Deserialize)]
pub struct UiScript {
    pub steps: Vec<UiStep>,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum UiStep {
    Frame {
        #[serde(default = "default_one")]
        count: usize,
    },
    WaitDecompile {
        #[serde(default = "default_wait_frames")]
        max_frames: usize,
    },
    Key {
        key: String,
        #[serde(default)]
        ctrl: bool,
        #[serde(default)]
        cmd: bool,
        #[serde(default)]
        shift: bool,
        #[serde(default)]
        alt: bool,
    },
    Text {
        value: String,
    },
    ClickToken {
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        var_id: Option<String>,
        #[serde(default)]
        symbol_id: Option<String>,
        #[serde(default)]
        double_click: bool,
    },
    SetLayoutPreset {
        preset: String,
    },
    DockSplit {
        axis: String,
        pane: String,
    },
    DockResize {
        ratio: f32,
    },
    StructEditor {
        name: String,
        #[serde(default)]
        packed: bool,
        fields: Vec<StructFieldSpec>,
        #[serde(default)]
        split_index: Option<usize>,
        #[serde(default = "default_true")]
        apply: bool,
    },
    CrdtConflictDemo {
        #[serde(default)]
        target_addr: Option<u64>,
        base_name: String,
        local_name: String,
        remote_name: String,
        #[serde(default)]
        strategy: Option<String>,
        #[serde(default)]
        merged_text: Option<String>,
    },
    BinDiff {
        other_binary: String,
        #[serde(default)]
        select_function: Option<String>,
    },
    ExportBytes {
        #[serde(default)]
        format: Option<String>,
        #[serde(default)]
        xor_key: Option<String>,
        #[serde(default)]
        aes_key: Option<String>,
        #[serde(default)]
        length: Option<usize>,
    },
    SaveProject {
        path: String,
    },
    ReopenProject {
        path: String,
    },
    Snapshot {
        label: String,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub struct StructFieldSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default = "default_one")]
    pub array_len: usize,
}

fn default_one() -> usize {
    1
}

fn default_wait_frames() -> usize {
    120
}

fn default_true() -> bool {
    true
}

#[derive(Default, Serialize)]
struct DriverReport {
    ok: bool,
    frames_executed: usize,
    snapshots: Vec<Value>,
}

pub fn run_script_file(script_path: &Path, input_path: Option<&Path>) -> Result<Value, String> {
    let raw = std::fs::read_to_string(script_path)
        .map_err(|e| format!("Failed reading UI script '{}': {e}", script_path.display()))?;
    let script: UiScript =
        serde_json::from_str(&raw).map_err(|e| format!("Invalid UI script JSON: {e}"))?;
    let opened = match input_path {
        Some(path) if is_project(path) => open_project(path.to_path_buf(), &mut |_| {})?,
        Some(path) => Opened {
            document: Document::open(path.to_path_buf(), None, None, None)?,
            project: None,
        },
        None => Opened {
            document: Document::sample()?,
            project: None,
        },
    };
    run_script(&script, opened)
}

pub fn run_script(script: &UiScript, opened: Opened) -> Result<Value, String> {
    let ctx = Context::default();
    let mut app = Zeus::new(&ctx, opened, None);
    let mut time_sec = 0.0_f64;
    let mut frames_executed = 0usize;
    let mut snapshots = Vec::new();

    let step_frame =
        |app: &mut Zeus, events: Vec<Event>, time_sec: &mut f64, frames: &mut usize| {
            *time_sec += 0.016;
            *frames += 1;
            app.poll_jobs();
            let input = RawInput {
                screen_rect: Some(Rect::from_min_size(Pos2::ZERO, vec2(1350.0, 820.0))),
                time: Some(*time_sec),
                events,
                ..Default::default()
            };
            let _ = ctx.run(input, |c| {
                app.keyboard(c);
                app.draw_desktop(c);
            });
            if let Some((offset, bytes)) = app.workstation.pending_hex_patch.take() {
                app.apply_hex_patch_at(offset, bytes);
            }
        };

    // Initial warmup frame
    step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);

    for step in &script.steps {
        match step {
            UiStep::Frame { count } => {
                for _ in 0..(*count).max(1) {
                    step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
                }
            }
            UiStep::WaitDecompile { max_frames } => {
                for _ in 0..(*max_frames).max(1) {
                    step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
                    let ready = app.decompile_job.is_none()
                        && app
                            .document
                            .analysis
                            .function(app.address)
                            .is_none_or(|f| app.decompile_result.contains_key(&f.start));
                    if ready {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            UiStep::Key {
                key,
                ctrl,
                cmd,
                shift,
                alt,
            } => {
                let k = parse_key(key)?;
                let mods = Modifiers {
                    alt: *alt,
                    ctrl: *ctrl,
                    shift: *shift,
                    mac_cmd: *cmd && cfg!(target_os = "macos"),
                    command: *cmd,
                };
                step_frame(
                    &mut app,
                    vec![Event::Key {
                        key: k,
                        physical_key: Some(k),
                        pressed: true,
                        repeat: false,
                        modifiers: mods,
                    }],
                    &mut time_sec,
                    &mut frames_executed,
                );
            }
            UiStep::Text { value } => {
                step_frame(
                    &mut app,
                    vec![Event::Text(value.clone())],
                    &mut time_sec,
                    &mut frames_executed,
                );
            }
            UiStep::ClickToken {
                kind,
                text,
                var_id,
                symbol_id,
                double_click,
            } => {
                for _ in 0..30 {
                    if !app.last_token_rects.is_empty() && app.decompile_job.is_none() {
                        break;
                    }
                    step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
                    std::thread::sleep(Duration::from_millis(5));
                }
                let wanted_kind = kind.as_deref().and_then(parse_token_kind);
                let target_rect = app
                    .last_token_rects
                    .iter()
                    .find(|tr| {
                        wanted_kind.is_none_or(|wk| tr.token.kind == wk)
                            && text.as_deref().is_none_or(|t| tr.token.text == t)
                            && var_id
                                .as_deref()
                                .is_none_or(|v| tr.token.var_id.as_deref() == Some(v))
                            && symbol_id
                                .is_deref_match(&tr.token.symbol_id)
                    })
                    .cloned()
                    .ok_or_else(|| {
                        format!(
                            "ClickToken could not find matching token (kind={kind:?}, text={text:?}, var_id={var_id:?}, rects={})",
                            app.last_token_rects.len()
                        )
                    })?;
                let pos = target_rect.rect.center();
                let clicks = if *double_click { 2 } else { 1 };
                for _ in 0..clicks {
                    step_frame(
                        &mut app,
                        vec![
                            Event::PointerMoved(pos),
                            Event::PointerButton {
                                pos,
                                button: PointerButton::Primary,
                                pressed: true,
                                modifiers: Modifiers::NONE,
                            },
                        ],
                        &mut time_sec,
                        &mut frames_executed,
                    );
                    step_frame(
                        &mut app,
                        vec![
                            Event::PointerMoved(pos),
                            Event::PointerButton {
                                pos,
                                button: PointerButton::Primary,
                                pressed: false,
                                modifiers: Modifiers::NONE,
                            },
                        ],
                        &mut time_sec,
                        &mut frames_executed,
                    );
                }
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::SetLayoutPreset { preset } => {
                let p = LayoutPreset::parse(preset)
                    .ok_or_else(|| format!("Unknown layout preset '{preset}'"))?;
                app.workstation.dock.apply_preset(p);
                app.dirty = true;
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::DockSplit { axis, pane } => {
                let ax = match axis.trim().to_ascii_lowercase().as_str() {
                    "horizontal" | "h" => SplitAxis::Horizontal,
                    "vertical" | "v" => SplitAxis::Vertical,
                    other => return Err(format!("Unknown split axis '{other}'")),
                };
                let pk =
                    PaneKind::parse(pane).ok_or_else(|| format!("Unknown pane kind '{pane}'"))?;
                let leaf = app.workstation.dock.focused_leaf;
                app.workstation.dock.split_leaf(leaf, ax, pk);
                app.workstation.dock.enabled = true;
                app.dirty = true;
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::DockResize { ratio } => {
                app.workstation.dock.resize_first_split(*ratio);
                app.dirty = true;
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::StructEditor {
                name,
                packed,
                fields,
                split_index,
                apply,
            } => {
                let ed = &mut app.workstation.struct_editor;
                ed.kind = EditorKind::Struct;
                ed.type_name = name.clone();
                ed.packed = *packed;
                ed.fields = fields
                    .iter()
                    .map(|f| EditableField {
                        name: f.name.clone(),
                        type_str: f.ty.clone(),
                        array_len: f.array_len.max(1),
                    })
                    .collect();
                if let Some(idx) = split_index {
                    ed.split_field(*idx)?;
                }
                if *apply {
                    let msg = app.apply_struct_editor()?;
                    app.workstation.struct_editor.feedback = Some(msg);
                }
                if app.workstation.dock.enabled {
                    app.workstation
                        .dock
                        .focus_or_open_pane(PaneKind::StructEditor);
                } else {
                    app.workstation.struct_editor.show_window = true;
                }
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::CrdtConflictDemo {
                target_addr,
                base_name,
                local_name,
                remote_name,
                strategy,
                merged_text,
            } => {
                let addr = target_addr.unwrap_or(app.address);
                let sha = app.document.analysis.hash.clone();
                let mut base = CrdtLog::new(&sha, "base");
                base.record_local(
                    1,
                    MutationKind::SetSymbolName {
                        address: addr,
                        name: base_name.clone(),
                    },
                );
                let mut ours = CrdtLog::import_jsonl(&sha, "local", &base.export_jsonl())?;
                ours.record_local(
                    1,
                    MutationKind::SetSymbolName {
                        address: addr,
                        name: local_name.clone(),
                    },
                );
                let mut theirs = CrdtLog::import_jsonl(&sha, "remote", &base.export_jsonl())?;
                theirs.record_local(
                    1,
                    MutationKind::SetSymbolName {
                        address: addr,
                        name: remote_name.clone(),
                    },
                );
                app.run_crdt_merge3(
                    &base.export_jsonl(),
                    &ours.export_jsonl(),
                    &theirs.export_jsonl(),
                )?;
                if app.workstation.dock.enabled {
                    app.workstation.dock.focus_or_open_pane(PaneKind::CrdtDiff);
                } else {
                    app.workstation.diff_view.show_crdt_window = true;
                }
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
                if let Some(strat) = strategy {
                    app.resolve_crdt_card(0, strat, merged_text.as_deref())?;
                    step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
                }
            }
            UiStep::BinDiff {
                other_binary,
                select_function,
            } => {
                app.run_bindiff_against_path(Path::new(other_binary))?;
                if let Some(target_fn) = select_function
                    && let Some(Ok(diff)) = &app.workstation.bindiff_result
                    && let Some(idx) = diff.functions.iter().position(|f| {
                        f.before_name
                            .as_deref()
                            .is_some_and(|n| n.contains(target_fn))
                            || f.after_name
                                .as_deref()
                                .is_some_and(|n| n.contains(target_fn))
                    })
                {
                    app.select_bindiff_function(idx);
                }
                if app.workstation.dock.enabled {
                    app.workstation.dock.focus_or_open_pane(PaneKind::BinDiff);
                } else {
                    app.workstation.show_bindiff_panel = true;
                }
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::ExportBytes {
                format,
                xor_key,
                aes_key,
                length,
            } => {
                let fmt = match format
                    .as_deref()
                    .unwrap_or("c_array")
                    .to_ascii_lowercase()
                    .as_str()
                {
                    "c_array" => ExportFormat::CArray,
                    "python" | "python_bytes" => ExportFormat::PythonBytes,
                    "hex" => ExportFormat::Hex,
                    "base64" => ExportFormat::Base64,
                    "xor" | "xor_preview" => ExportFormat::XorPreview,
                    "aes" | "aes128" | "aes128_preview" => ExportFormat::Aes128Preview,
                    other => return Err(format!("Unknown export format '{other}'")),
                };
                let len = length.unwrap_or(16).clamp(1, 4096);
                let offset = app
                    .document
                    .analysis
                    .layout
                    .file_offset(app.address)
                    .unwrap_or(app.hex_offset);
                let end = offset
                    .saturating_add(len)
                    .min(app.document.analysis.bytes.len());
                let slice = if offset < app.document.analysis.bytes.len() {
                    &app.document.analysis.bytes[offset..end]
                } else {
                    &[]
                };
                let preview = format_exported_bytes(
                    slice,
                    fmt,
                    xor_key.as_deref().unwrap_or("5A"),
                    aes_key
                        .as_deref()
                        .unwrap_or("000102030405060708090a0b0c0d0e0f"),
                )?;
                app.workstation.last_export_preview = Some(preview);
                app.workspace_dialog = Some(WorkspaceDialog::ExportBytes {
                    address: app.address,
                    file_offset: offset,
                    length_text: len.to_string(),
                    format: fmt,
                    xor_key_hex: xor_key.clone().unwrap_or_else(|| "5A".into()),
                    aes_key_hex: aes_key
                        .clone()
                        .unwrap_or_else(|| "000102030405060708090a0b0c0d0e0f".into()),
                    status: None,
                });
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::SaveProject { path } => {
                app.project_path = Some(PathBuf::from(path));
                if !app.save_project(false) {
                    return Err(format!("Failed saving project to '{path}'"));
                }
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::ReopenProject { path } => {
                let opened = open_project(PathBuf::from(path), &mut |_| {})?;
                app = Zeus::new(&ctx, opened, None);
                step_frame(&mut app, Vec::new(), &mut time_sec, &mut frames_executed);
            }
            UiStep::Snapshot { label } => {
                snapshots.push(capture_snapshot(label, &app));
            }
        }
    }

    serde_json::to_value(DriverReport {
        ok: true,
        frames_executed,
        snapshots,
    })
    .map_err(|e| e.to_string())
}

trait OptStrExt {
    fn is_deref_match(&self, other: &Option<String>) -> bool;
}

impl OptStrExt for Option<String> {
    fn is_deref_match(&self, other: &Option<String>) -> bool {
        match self {
            Some(a) => other.as_deref() == Some(a.as_str()),
            None => true,
        }
    }
}

fn capture_snapshot(label: &str, app: &Zeus) -> Value {
    let fn_addr = app.document.analysis.function(app.address).map(|f| f.start);
    let code = fn_addr
        .and_then(|a| app.decompile_result.get(&a))
        .and_then(|r| r.as_ref().ok());

    let highlighted_occurrences = match (code, &app.active_token) {
        (Some(c), Some(sel)) => count_highlighted_occurrences(c, sel),
        _ => 0,
    };

    let token_kinds_present: Vec<String> = code
        .map(|c| {
            let mut set = std::collections::BTreeSet::new();
            for line in &c.lines {
                for t in &line.tokens {
                    set.insert(format!("{:?}", t.kind).to_ascii_lowercase());
                }
            }
            set.into_iter().collect()
        })
        .unwrap_or_default();

    let pseudocode_lines: Vec<String> = code
        .map(|c| c.lines.iter().map(|l| l.text.clone()).collect())
        .unwrap_or_default();

    let ptr_bytes = u64::from(app.document.analysis.layout.bits / 8).max(4);
    let struct_ruler = build_offset_ruler(
        &app.workstation.struct_editor.fields,
        app.workstation.struct_editor.packed,
        &app.workstation.type_library,
        ptr_bytes,
    )
    .ok()
    .map(|(layout, entries)| {
        json!({
            "size": layout.size,
            "align": layout.align,
            "entries": entries.iter().map(|e| match e {
                crate::struct_editor::RulerEntry::Field { name, type_str, offset, size, .. } => json!({
                    "kind": "field",
                    "name": name,
                    "type": type_str,
                    "offset": offset,
                    "size": size,
                }),
                crate::struct_editor::RulerEntry::Padding { offset, size } => json!({
                    "kind": "padding",
                    "offset": offset,
                    "size": size,
                }),
            }).collect::<Vec<_>>(),
        })
    });

    let bindiff_summary = app
        .workstation
        .bindiff_result
        .as_ref()
        .and_then(|r| r.as_ref().ok())
        .map(|d| {
            json!({
                "identical": d.identical,
                "modified": d.modified,
                "added": d.added,
                "removed": d.removed,
                "block_diff_count": app.workstation.diff_view.cached_block_diff.len(),
                "block_statuses": app.workstation.diff_view.cached_block_diff.iter().map(|b| format!("{:?}", b.status)).collect::<Vec<_>>(),
                "pseudocode_diff": app.workstation.diff_view.cached_pseudocode_diff.iter().map(|p| json!({
                    "op": p.op.to_string(),
                    "left": p.left,
                    "right": p.right,
                })).collect::<Vec<_>>(),
            })
        });

    let crdt_summary = app.workstation.collab_log.as_ref().map(|log| {
        let proj = log.project();
        json!({
            "ops": log.ops.len(),
            "conflicts": proj.conflicts.len(),
            "resolved_conflicts": proj.resolved_conflicts.len(),
            "symbols": proj.symbols.iter().map(|(a, n)| (format!("0x{a:X}"), n)).collect::<std::collections::BTreeMap<_, _>>(),
            "comments": proj.comments.iter().map(|(a, n)| (format!("0x{a:X}"), n)).collect::<std::collections::BTreeMap<_, _>>(),
            "local_vars": proj.local_vars.len(),
        })
    });

    let annotations_map: std::collections::BTreeMap<String, Value> = app
        .annotations
        .iter()
        .map(|(a, ann)| {
            (
                format!("0x{a:X}"),
                json!({
                    "label": ann.label,
                    "note": ann.note,
                    "bookmarked": ann.bookmarked,
                }),
            )
        })
        .collect();

    json!({
        "label": label,
        "view": format!("{:?}", app.view),
        "address": format!("0x{:X}", app.address),
        "address_u64": app.address,
        "hex_offset": app.hex_offset,
        "graph_mode": app.graph_mode,
        "dock_enabled": app.workstation.dock.enabled,
        "dock_preset": format!("{:?}", app.workstation.dock.preset),
        "dock_active_panes": app.workstation.dock.active_panes().iter().map(|p| p.label()).collect::<Vec<_>>(),
        "dock_json": app.workstation.dock.to_json().ok(),
        "active_token": app.active_token,
        "highlighted_occurrences": highlighted_occurrences,
        "token_kinds_present": token_kinds_present,
        "rendered_token_count": app.last_token_rects.len(),
        "pseudocode_lines": pseudocode_lines,
        "annotations": annotations_map,
        "type_names": app.workstation.type_library.definitions.keys().cloned().collect::<Vec<_>>(),
        "struct_ruler": struct_ruler,
        "crdt": crdt_summary,
        "bindiff": bindiff_summary,
        "export_preview": app.workstation.last_export_preview,
        "can_undo": app.undo_stack.can_undo(),
        "can_redo": app.undo_stack.can_redo(),
        "dirty": app.dirty,
        "dialog_open": app.workspace_dialog.is_some(),
        "palette_open": app.search.is_some(),
    })
}

fn parse_token_kind(raw: &str) -> Option<TokenKind> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "keyword" => Some(TokenKind::Keyword),
        "type" => Some(TokenKind::Type),
        "var" => Some(TokenKind::Var),
        "func" => Some(TokenKind::Func),
        "field" => Some(TokenKind::Field),
        "const" => Some(TokenKind::Const),
        "addr" => Some(TokenKind::Addr),
        "punct" => Some(TokenKind::Punct),
        "comment" => Some(TokenKind::Comment),
        _ => None,
    }
}

fn parse_key(raw: &str) -> Result<Key, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "a" => Ok(Key::A),
        "b" => Ok(Key::B),
        "c" => Ok(Key::C),
        "d" => Ok(Key::D),
        "e" => Ok(Key::E),
        "f" => Ok(Key::F),
        "g" => Ok(Key::G),
        "h" => Ok(Key::H),
        "i" => Ok(Key::I),
        "j" => Ok(Key::J),
        "k" => Ok(Key::K),
        "l" => Ok(Key::L),
        "m" => Ok(Key::M),
        "n" => Ok(Key::N),
        "o" => Ok(Key::O),
        "p" => Ok(Key::P),
        "q" => Ok(Key::Q),
        "r" => Ok(Key::R),
        "s" => Ok(Key::S),
        "t" => Ok(Key::T),
        "u" => Ok(Key::U),
        "v" => Ok(Key::V),
        "w" => Ok(Key::W),
        "x" => Ok(Key::X),
        "y" => Ok(Key::Y),
        "z" => Ok(Key::Z),
        "enter" | "return" => Ok(Key::Enter),
        "escape" | "esc" => Ok(Key::Escape),
        "tab" => Ok(Key::Tab),
        "space" => Ok(Key::Space),
        ";" | "semicolon" => Ok(Key::Semicolon),
        ":" | "colon" => Ok(Key::Colon),
        "up" | "arrowup" => Ok(Key::ArrowUp),
        "down" | "arrowdown" => Ok(Key::ArrowDown),
        "left" | "arrowleft" => Ok(Key::ArrowLeft),
        "right" | "arrowright" => Ok(Key::ArrowRight),
        "f5" => Ok(Key::F5),
        other => Err(format!("Unsupported UI script key '{other}'")),
    }
}
