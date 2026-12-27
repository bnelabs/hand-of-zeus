#![forbid(unsafe_code)]
//! Deterministic headless `egui::Context::run` workstation script driver for testing & benchmarks.

use super::*;
use crate::dialogs::{ExportFormat, WorkspaceDialog, format_exported_bytes};
use crate::dock::{DropZone, LayoutPreset, PaneKind, SplitAxis, SyncGroup};
use crate::ecu_panel::{
    CalibrationDiffMode, CellEditOp, EcuBusView, EcuExportRequest, EcuPanelTab, MapHunterConfig,
    SliceAxis, SurfacePlotMode,
};
use crate::palette::{IndexedItem, PaletteIndex};
use crate::struct_editor::{EditableField, EditorKind, build_offset_ruler};
use crate::tokens::count_highlighted_occurrences;
use crate::workstation::CodeIlLevel;
use eframe::egui::{Event, Key, Modifiers, PointerButton, Pos2, RawInput, Rect, pos2, vec2};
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
    HoverToken {
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        var_id: Option<String>,
        #[serde(default)]
        symbol_id: Option<String>,
    },
    RightClickToken {
        #[serde(default)]
        kind: Option<String>,
        #[serde(default)]
        text: Option<String>,
        #[serde(default)]
        var_id: Option<String>,
        #[serde(default)]
        symbol_id: Option<String>,
    },
    ClickWidget {
        id: String,
    },
    DragSplitter {
        id: String,
        dx: f32,
        dy: f32,
    },
    DragTab {
        pane: String,
        target_pane: String,
        zone: String,
    },
    SetSyncGroup {
        pane: String,
        group: String,
    },
    SelectIlLevel {
        level: String,
    },
    LoadCHeader {
        source: String,
        #[serde(default)]
        open_type: Option<String>,
    },
    AsyncSymbolFetch {
        #[serde(default)]
        url: Option<String>,
        #[serde(default)]
        dir: Option<String>,
        #[serde(default = "default_wait_frames")]
        max_frames: usize,
    },
    AsyncSync {
        server_url: String,
        #[serde(default = "default_wait_frames")]
        max_frames: usize,
    },
    StressPalette {
        synthetic_functions: usize,
        queries: Vec<String>,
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
    EcuOpen,
    EcuAnalyze {
        #[serde(flatten)]
        paths: zeus_agent::EcuForensicsPaths,
    },
    EcuSelectTab {
        tab: EcuPanelTab,
    },
    EcuSelectMap {
        address: u64,
        #[serde(default)]
        slice: usize,
    },
    EcuTogglePhysicalUnits {
        #[serde(default)]
        enabled: Option<bool>,
    },
    EcuToggleOvcOverlay {
        #[serde(default)]
        block: Option<u16>,
        #[serde(default)]
        enabled: Option<bool>,
    },
    EcuJumpToRow {
        index: usize,
    },
    EcuFilterAutosar {
        value: String,
    },
    EcuSelectBus {
        view: EcuBusView,
        #[serde(default)]
        offset: usize,
    },
    EcuMdfSamples {
        group: usize,
        channel: usize,
        #[serde(default)]
        offset: usize,
    },
    EcuExport {
        request: EcuExportRequest,
    },
    EcuLoadSdvProject {
        path: String,
    },
    EcuLoadVehicleProject {
        path: String,
    },
    EcuSelectVehiclePath {
        index: usize,
    },
    EcuLoadHilReport {
        path: String,
    },
    EcuRehost {
        #[serde(default)]
        entry_va: Option<u64>,
        #[serde(default)]
        max_steps: Option<u64>,
    },
    EcuFuzz {
        #[serde(default)]
        protocol: Option<String>,
        #[serde(default)]
        iterations: Option<usize>,
        #[serde(default)]
        handler_va: Option<u64>,
    },
    EcuLoadFuzzReport {
        path: String,
    },
    Undo,
    Redo,
    EcuSetSurfaceView {
        #[serde(default)]
        mode: Option<SurfacePlotMode>,
        #[serde(default)]
        diff_mode: Option<CalibrationDiffMode>,
        #[serde(default)]
        slice_axis: Option<SliceAxis>,
        #[serde(default)]
        yaw_deg: Option<f32>,
        #[serde(default)]
        pitch_deg: Option<f32>,
        #[serde(default)]
        shaded: Option<bool>,
        #[serde(default)]
        wireframe: Option<bool>,
    },
    EcuSelectCell {
        x: usize,
        y: usize,
    },
    EcuMapHunterConfigure {
        config: MapHunterConfig,
    },
    EcuMapHunterPromote {
        #[serde(default)]
        name: Option<String>,
    },
    EcuEditCells {
        cells: Vec<[usize; 2]>,
        #[serde(default)]
        z: Option<usize>,
        #[serde(default)]
        physical: bool,
        edit_op: CellEditOp,
        value: f64,
    },
    EcuExportPatched {
        format: String,
        path: String,
    },
    EcuExportA2l {
        path: String,
        #[serde(default)]
        project_name: Option<String>,
    },
    EcuMigrateA2l {
        a2l_path: String,
        target_binary_path: String,
        #[serde(default)]
        export_a2l_path: Option<String>,
    },
    EcuSnapshot {
        label: String,
    },
    AttachGuiSocket {
        path: String,
    },
    PollBridge {
        #[serde(default)]
        wait_ms: Option<u64>,
    },
    RenameAt {
        address: String,
        #[serde(default)]
        label: Option<String>,
        #[serde(default)]
        note: Option<String>,
        #[serde(default)]
        bookmarked: Option<bool>,
    },
}

#[derive(Clone, Debug, Deserialize)]
pub struct StructFieldSpec {
    pub name: String,
    #[serde(rename = "type")]
    pub ty: String,
    #[serde(default = "default_one")]
    pub array_len: usize,
    #[serde(default)]
    pub offset: Option<u64>,
    #[serde(default)]
    pub bit_width: Option<u16>,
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
    avg_frame_ms: f64,
    max_frame_ms: f64,
    stress_results: Vec<Value>,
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
    let mut total_frame_ms = 0.0_f64;
    let mut max_frame_ms = 0.0_f64;
    let mut snapshots = Vec::new();
    let mut stress_results = Vec::new();

    let step_frame = |app: &mut Zeus,
                      events: Vec<Event>,
                      time_sec: &mut f64,
                      frames: &mut usize,
                      total_ms: &mut f64,
                      max_ms: &mut f64| {
        let t0 = std::time::Instant::now();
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
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        *total_ms += elapsed_ms;
        if elapsed_ms > *max_ms {
            *max_ms = elapsed_ms;
        }
    };

    let find_token_center = |app: &Zeus,
                             kind: &Option<String>,
                             text: &Option<String>,
                             var_id: &Option<String>,
                             symbol_id: &Option<String>|
     -> Result<Pos2, String> {
        let wanted_kind = kind.as_deref().and_then(parse_token_kind);
        let tr = app
            .last_token_rects
            .iter()
            .find(|tr| {
                wanted_kind.is_none_or(|wk| tr.token.kind == wk)
                    && text.as_deref().is_none_or(|t| tr.token.text == t)
                    && var_id
                        .as_deref()
                        .is_none_or(|v| tr.token.var_id.as_deref() == Some(v))
                    && symbol_id.is_deref_match(&tr.token.symbol_id)
            })
            .ok_or_else(|| {
                format!(
                    "Token lookup failed (kind={kind:?}, text={text:?}, var_id={var_id:?}, rects={})",
                    app.last_token_rects.len()
                )
            })?;
        Ok(tr.rect.center())
    };

    // Initial warmup frame
    step_frame(
        &mut app,
        Vec::new(),
        &mut time_sec,
        &mut frames_executed,
        &mut total_frame_ms,
        &mut max_frame_ms,
    );

    for step in &script.steps {
        match step {
            UiStep::Frame { count } => {
                for _ in 0..(*count).max(1) {
                    step_frame(
                        &mut app,
                        Vec::new(),
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
                }
            }
            UiStep::WaitDecompile { max_frames } => {
                for _ in 0..(*max_frames).max(1) {
                    step_frame(
                        &mut app,
                        Vec::new(),
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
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
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::Text { value } => {
                step_frame(
                    &mut app,
                    vec![Event::Text(value.clone())],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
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
                    step_frame(
                        &mut app,
                        Vec::new(),
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
                    std::thread::sleep(Duration::from_millis(5));
                }
                let pos = find_token_center(&app, kind, text, var_id, symbol_id)?;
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
                        &mut total_frame_ms,
                        &mut max_frame_ms,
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
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
                }
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::HoverToken {
                kind,
                text,
                var_id,
                symbol_id,
            } => {
                let pos = find_token_center(&app, kind, text, var_id, symbol_id)?;
                step_frame(
                    &mut app,
                    vec![Event::PointerMoved(pos)],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                step_frame(
                    &mut app,
                    vec![Event::PointerMoved(pos)],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::RightClickToken {
                kind,
                text,
                var_id,
                symbol_id,
            } => {
                let pos = find_token_center(&app, kind, text, var_id, symbol_id)?;
                step_frame(
                    &mut app,
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            button: PointerButton::Secondary,
                            pressed: true,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                step_frame(
                    &mut app,
                    vec![
                        Event::PointerMoved(pos),
                        Event::PointerButton {
                            pos,
                            button: PointerButton::Secondary,
                            pressed: false,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::ClickWidget { id } => {
                let rect = app
                    .widget_rects
                    .get(id)
                    .copied()
                    .ok_or_else(|| format!("Widget rect '{id}' not registered"))?;
                let pos = rect.center();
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
                    &mut total_frame_ms,
                    &mut max_frame_ms,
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
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::DragSplitter { id, dx, dy } => {
                let rect = app
                    .widget_rects
                    .get(id)
                    .copied()
                    .ok_or_else(|| format!("Splitter rect '{id}' not registered"))?;
                let start = rect.center();
                let mid = pos2(start.x + dx * 0.5, start.y + dy * 0.5);
                let end = pos2(start.x + dx, start.y + dy);
                for events in [
                    vec![
                        Event::PointerMoved(start),
                        Event::PointerButton {
                            pos: start,
                            button: PointerButton::Primary,
                            pressed: true,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    vec![Event::PointerMoved(mid)],
                    vec![Event::PointerMoved(end)],
                    vec![
                        Event::PointerMoved(end),
                        Event::PointerButton {
                            pos: end,
                            button: PointerButton::Primary,
                            pressed: false,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                ] {
                    step_frame(
                        &mut app,
                        events,
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
                }
            }
            UiStep::DragTab {
                pane,
                target_pane,
                zone,
            } => {
                let src_key = format!(
                    "dock:tab:{}",
                    PaneKind::parse(pane).ok_or("bad pane")?.key()
                );
                let tgt_pk = PaneKind::parse(target_pane).ok_or("bad target pane")?;
                let dz = DropZone::parse(zone).ok_or("bad drop zone")?;
                let tgt_key = format!("dock:pane:{}:zone:{}", tgt_pk.key(), dz.key());
                let src_pos = app
                    .widget_rects
                    .get(&src_key)
                    .copied()
                    .ok_or_else(|| format!("Tab rect '{src_key}' not found"))?
                    .center();
                // Start drag so drop zone rects register on active drag
                step_frame(
                    &mut app,
                    vec![
                        Event::PointerMoved(src_pos),
                        Event::PointerButton {
                            pos: src_pos,
                            button: PointerButton::Primary,
                            pressed: true,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                let drag_start = pos2(src_pos.x + 12.0, src_pos.y + 8.0);
                step_frame(
                    &mut app,
                    vec![Event::PointerMoved(drag_start)],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                let dst_pos = app
                    .widget_rects
                    .get(&tgt_key)
                    .copied()
                    .ok_or_else(|| format!("Drop zone rect '{tgt_key}' not found"))?
                    .center();
                step_frame(
                    &mut app,
                    vec![Event::PointerMoved(dst_pos)],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                step_frame(
                    &mut app,
                    vec![
                        Event::PointerMoved(dst_pos),
                        Event::PointerButton {
                            pos: dst_pos,
                            button: PointerButton::Primary,
                            pressed: false,
                            modifiers: Modifiers::NONE,
                        },
                    ],
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::SetSyncGroup { pane, group } => {
                let pk = PaneKind::parse(pane).ok_or("Unknown pane")?;
                let grp = SyncGroup::parse(group).ok_or("Unknown sync group")?;
                let leaf_id = app
                    .workstation
                    .dock
                    .find_leaf_for_pane(pk)
                    .ok_or_else(|| format!("Pane '{}' not in dock tree", pk.label()))?;
                app.workstation.dock.set_leaf_sync_group(leaf_id, grp);
                app.workstation
                    .dock
                    .group_locations
                    .entry(grp)
                    .or_insert((app.address, app.hex_offset));
                app.workstation.dock.focused_leaf = leaf_id;
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::SelectIlLevel { level } => {
                app.workstation.code_il_level =
                    CodeIlLevel::parse(level).ok_or("Unknown IL level")?;
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::LoadCHeader { source, open_type } => {
                app.workstation
                    .type_library
                    .load_c_header(source)
                    .map_err(|e| format!("C header error: {e}"))?;
                if let Some(tname) = open_type
                    && let Some(ty) = app.workstation.type_library.definitions.get(tname).cloned()
                {
                    app.workstation.struct_editor.load_from_library(tname, &ty);
                }
                app.dirty = true;
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::AsyncSymbolFetch {
                url,
                dir,
                max_frames,
            } => {
                if let Some(u) = url {
                    app.workstation.symbol_server_urls.push(u.clone());
                }
                if let Some(d) = dir {
                    app.workstation.symbol_server_dirs.push(d.clone());
                }
                app.begin_async_symbol_fetch(&ctx);
                for _ in 0..(*max_frames).max(1) {
                    step_frame(
                        &mut app,
                        Vec::new(),
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
                    if app.workstation.symbol_scan_job.is_none() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            UiStep::AsyncSync {
                server_url,
                max_frames,
            } => {
                app.workstation.collab_server_url = server_url.clone();
                app.begin_async_sync(&ctx);
                for _ in 0..(*max_frames).max(1) {
                    step_frame(
                        &mut app,
                        Vec::new(),
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
                    if app.workstation.sync_job.is_none() {
                        break;
                    }
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            UiStep::StressPalette {
                synthetic_functions,
                queries,
            } => {
                let mut entries = Vec::with_capacity(*synthetic_functions);
                for i in 0..*synthetic_functions {
                    let label = if i == synthetic_functions / 2 {
                        "_target_calc_dispatch_handler".to_owned()
                    } else {
                        format!("sub_{:06x}_handler", 0x10_0000 + i * 16)
                    };
                    entries.push(IndexedItem {
                        lower: label.to_ascii_lowercase(),
                        label,
                        detail: "synthetic",
                        kind: "Function",
                        address: 0x10_0000 + (i as u64) * 16,
                        view: None,
                        base_bonus: 400,
                    });
                }
                let t_build = std::time::Instant::now();
                let index = PaletteIndex::build_from_items("stress", entries);
                let build_ms = t_build.elapsed().as_secs_f64() * 1000.0;
                app.palette_index = index;
                for q in queries {
                    let t_q = std::time::Instant::now();
                    let hits = app.palette_index.query_top(q, 12);
                    let q_ms = t_q.elapsed().as_secs_f64() * 1000.0;
                    stress_results.push(json!({
                        "query": q,
                        "build_ms": build_ms,
                        "query_ms": q_ms,
                        "hits": hits.iter().map(|(it, s)| json!({"label": it.label, "score": s})).collect::<Vec<_>>(),
                    }));
                }
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::SetLayoutPreset { preset } => {
                let p = LayoutPreset::parse(preset)
                    .ok_or_else(|| format!("Unknown layout preset '{preset}'"))?;
                app.workstation.dock.apply_preset(p);
                app.dirty = true;
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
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
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::DockResize { ratio } => {
                app.workstation.dock.resize_first_split(*ratio);
                app.dirty = true;
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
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
                        explicit_offset: f.offset,
                        bit_width: f.bit_width,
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
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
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
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
                if let Some(strat) = strategy {
                    app.resolve_crdt_card(0, strat, merged_text.as_deref())?;
                    step_frame(
                        &mut app,
                        Vec::new(),
                        &mut time_sec,
                        &mut frames_executed,
                        &mut total_frame_ms,
                        &mut max_frame_ms,
                    );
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
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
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
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::SaveProject { path } => {
                app.project_path = Some(PathBuf::from(path));
                if !app.save_project(false) {
                    return Err(format!("Failed saving project to '{path}'"));
                }
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::ReopenProject { path } => {
                let opened = open_project(PathBuf::from(path), &mut |_| {})?;
                app = Zeus::new(&ctx, opened, None);
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
            UiStep::Snapshot { label } => {
                snapshots.push(capture_snapshot(label, &app));
            }
            UiStep::EcuSnapshot { label } => {
                let mut snapshot = capture_snapshot(label, &app);
                snapshot["ecu"] = app.workstation.ecu_panel.snapshot();
                snapshots.push(snapshot);
            }
            ecu => {
                match ecu {
                    UiStep::EcuOpen => app.open_ecu_panel(),
                    UiStep::EcuAnalyze { paths } => app.analyze_ecu(paths.clone())?,
                    UiStep::EcuSelectTab { tab } => app.workstation.ecu_panel.tab = *tab,
                    UiStep::EcuSelectMap { address, slice } => {
                        app.ecu_select_map(*address, *slice)?
                    }
                    UiStep::EcuTogglePhysicalUnits { enabled } => {
                        app.ecu_set_physical(
                            enabled.unwrap_or(!app.workstation.ecu_panel.physical),
                        )?;
                    }
                    UiStep::EcuToggleOvcOverlay { block, enabled } => {
                        if let (Some(block), Some(enabled)) = (block, enabled) {
                            app.ecu_set_overlay(*block, *enabled)?;
                        } else if block.is_none() && enabled.is_none() {
                            app.ecu_toggle_current_overlay()?;
                        } else {
                            return Err("Supply both block and enabled, or neither to toggle the current OVC block.".into());
                        }
                    }
                    UiStep::EcuJumpToRow { index } => app.ecu_jump_index(*index)?,
                    UiStep::EcuFilterAutosar { value } => {
                        app.workstation.ecu_panel.filter = value.clone()
                    }
                    UiStep::EcuSelectBus { view, offset } => app.ecu_select_bus(*view, *offset),
                    UiStep::EcuMdfSamples {
                        group,
                        channel,
                        offset,
                    } => app.ecu_mdf_samples(*group, *channel, *offset)?,
                    UiStep::EcuExport { request } => app.ecu_export(request.clone())?,
                    UiStep::EcuLoadSdvProject { path } => {
                        app.workstation
                            .ecu_panel
                            .load_sdv_project(Path::new(path))?;
                    }
                    UiStep::EcuLoadVehicleProject { path } => {
                        app.workstation
                            .ecu_panel
                            .load_vehicle_project(Path::new(path))?;
                    }
                    UiStep::EcuSelectVehiclePath { index } => {
                        app.workstation.ecu_panel.selected_vehicle_path = *index;
                    }
                    UiStep::EcuLoadHilReport { path } => {
                        app.ecu_load_hil_report(Path::new(path))?
                    }
                    UiStep::EcuRehost {
                        entry_va,
                        max_steps,
                    } => app.ecu_run_rehost(*entry_va, *max_steps)?,
                    UiStep::EcuFuzz {
                        protocol,
                        iterations,
                        handler_va,
                    } => app.ecu_run_fuzz(
                        protocol.as_deref().unwrap_or("uds"),
                        iterations.unwrap_or(64),
                        *handler_va,
                    )?,
                    UiStep::EcuLoadFuzzReport { path } => {
                        app.ecu_load_fuzz_report(Path::new(path))?
                    }
                    UiStep::Undo => app.undo(),
                    UiStep::Redo => app.redo(),
                    UiStep::EcuSetSurfaceView {
                        mode,
                        diff_mode,
                        slice_axis,
                        yaw_deg,
                        pitch_deg,
                        shaded,
                        wireframe,
                    } => {
                        let s = &mut app.workstation.ecu_panel.surface;
                        if let Some(m) = mode {
                            s.mode = *m;
                        }
                        if let Some(dm) = diff_mode {
                            s.diff_mode = *dm;
                        }
                        if let Some(ax) = slice_axis {
                            s.slice_axis = *ax;
                        }
                        if let Some(y) = yaw_deg {
                            s.yaw_deg = *y;
                        }
                        if let Some(p) = pitch_deg {
                            s.pitch_deg = *p;
                        }
                        if let Some(sh) = shaded {
                            s.shaded = *sh;
                        }
                        if let Some(w) = wireframe {
                            s.wireframe = *w;
                        }
                        app.refresh_ecu_grid()?;
                    }
                    UiStep::EcuSelectCell { x, y } => {
                        app.workstation.ecu_panel.surface.selected_cell = Some((*x, *y));
                    }
                    UiStep::EcuMapHunterConfigure { config } => {
                        app.ecu_map_hunter_configure(config.clone())?;
                    }
                    UiStep::EcuMapHunterPromote { name } => {
                        app.ecu_map_hunter_promote(name.clone())?;
                    }
                    UiStep::EcuEditCells {
                        cells,
                        z,
                        physical,
                        edit_op,
                        value,
                    } => {
                        let coords: Vec<(usize, usize)> =
                            cells.iter().map(|[x, y]| (*x, *y)).collect();
                        app.ecu_edit_cells(&coords, *z, *physical, *edit_op, *value)?;
                    }
                    UiStep::EcuExportPatched { format, path } => {
                        app.ecu_export_patched(format, path)?;
                    }
                    UiStep::EcuExportA2l { path, project_name } => {
                        app.ecu_export_a2l(path, project_name.as_deref())?;
                    }
                    UiStep::EcuMigrateA2l {
                        a2l_path,
                        target_binary_path,
                        export_a2l_path,
                    } => {
                        app.ecu_migrate_a2l(
                            a2l_path,
                            target_binary_path,
                            export_a2l_path.as_deref(),
                        )?;
                    }
                    UiStep::AttachGuiSocket { path } => {
                        app.attach_gui_bridge(std::path::Path::new(path))?;
                    }
                    UiStep::PollBridge { wait_ms } => {
                        if let Some(ms) = wait_ms {
                            std::thread::sleep(std::time::Duration::from_millis(*ms));
                        }
                        app.poll_gui_bridge();
                    }
                    UiStep::RenameAt {
                        address,
                        label,
                        note,
                        bookmarked,
                    } => {
                        let trimmed = address.trim();
                        let addr = if let Some(hex) = trimmed
                            .strip_prefix("0x")
                            .or_else(|| trimmed.strip_prefix("0X"))
                        {
                            u64::from_str_radix(hex, 16)
                        } else {
                            trimmed.parse::<u64>()
                        }
                        .map_err(|_| format!("Invalid address '{address}'"))?;
                        let entry = app.annotations.entry(addr).or_default();
                        if let Some(l) = label {
                            entry.label = l.clone();
                        }
                        if let Some(n) = note {
                            entry.note = n.clone();
                        }
                        if let Some(b) = bookmarked {
                            entry.bookmarked = *b;
                        }
                        let is_empty = entry.is_empty();
                        if is_empty {
                            app.annotations.remove(&addr);
                        }
                        if let Some(l) = label
                            && !l.is_empty()
                        {
                            Arc::make_mut(&mut app.document)
                                .analysis
                                .rename_symbol(addr, l.clone());
                        }
                        app.decompile_result.clear();
                        app.dirty = true;
                        app.push_gui_annotation(addr, "user");
                    }
                    _ => unreachable!("handled workstation step"),
                }
                step_frame(
                    &mut app,
                    Vec::new(),
                    &mut time_sec,
                    &mut frames_executed,
                    &mut total_frame_ms,
                    &mut max_frame_ms,
                );
            }
        }
    }

    let avg_frame_ms = if frames_executed > 0 {
        total_frame_ms / frames_executed as f64
    } else {
        0.0
    };
    serde_json::to_value(DriverReport {
        ok: true,
        frames_executed,
        avg_frame_ms,
        max_frame_ms,
        stress_results,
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
                crate::struct_editor::RulerEntry::Field { name, type_str, offset, size, bit_offset, bit_width, nested_summary, .. } => json!({
                    "kind": "field",
                    "name": name,
                    "type": type_str,
                    "offset": offset,
                    "size": size,
                    "bit_offset": bit_offset,
                    "bit_width": bit_width,
                    "nested_summary": nested_summary,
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
            let matched_blocks = app
                .workstation
                .diff_view
                .cached_block_diff
                .iter()
                .filter(|b| b.status == crate::diff_view::BlockDiffStatus::Matched)
                .count();
            json!({
                "identical": d.identical,
                "modified": d.modified,
                "added": d.added,
                "removed": d.removed,
                "block_diff_count": app.workstation.diff_view.cached_block_diff.len(),
                "matched_blocks": matched_blocks,
                "block_statuses": app.workstation.diff_view.cached_block_diff.iter().map(|b| format!("{:?}", b.status)).collect::<Vec<_>>(),
                "graph_diff_pairs": app.workstation.diff_view.cached_graph_diff.before_to_after.len(),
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

    let il_line_counts = fn_addr
        .and_then(|a| app.workstation.il_stage_cache.get(&a))
        .map(|s| {
            json!({
                "zir": s.zir.len(),
                "ssa": s.ssa.len(),
                "hir": s.hir.len(),
            })
        });

    let hide_casts = fn_addr
        .and_then(|a| app.workstation.display_overrides.get(&a))
        .is_some_and(|o| o.hide_casts);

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

    let sync_groups: std::collections::BTreeMap<String, Value> = app
        .workstation
        .dock
        .group_locations
        .iter()
        .map(|(grp, (a, off))| {
            (
                format!("{grp:?}"),
                json!({"address": format!("0x{a:X}"), "hex_offset": off}),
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
        "dock_floating_panes": app.workstation.dock.floating_panes.iter().map(|p| p.label()).collect::<Vec<_>>(),
        "dock_json": app.workstation.dock.to_json().ok(),
        "sync_groups": sync_groups,
        "active_token": app.active_token,
        "hover_tooltip": app.last_hover_tooltip,
        "context_menu_open": app.workstation.token_context_menu.is_some(),
        "il_level": app.workstation.code_il_level.label(),
        "il_line_counts": il_line_counts,
        "hide_casts": hide_casts,
        "highlighted_occurrences": highlighted_occurrences,
        "token_kinds_present": token_kinds_present,
        "rendered_token_count": app.last_token_rects.len(),
        "pseudocode_lines": pseudocode_lines,
        "annotations": annotations_map,
        "type_names": app.workstation.type_library.definitions.keys().cloned().collect::<Vec<_>>(),
        "struct_ruler": struct_ruler,
        "crdt": crdt_summary,
        "bindiff": bindiff_summary,
        "symbol_server_status": app.workstation.symbol_server_status,
        "collab_status": app.workstation.collab_status,
        "widget_keys": app.widget_rects.keys().cloned().collect::<Vec<_>>(),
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
        "\\" | "backslash" => Ok(Key::Backslash),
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    };
    use std::time::{Duration, Instant};

    #[test]
    fn headless_ui_attaches_to_mcp_session_and_syncs_bidirectionally() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sock = dir.path().join("live_bridge.sock");

        let launch = zeus_agent::Launch {
            gui_socket: Some(sock.clone()),
            ..Default::default()
        };
        let mut session = zeus_agent::Session::new(launch);

        let context = egui::Context::default();
        let opened = Opened {
            document: Document::sample().expect("sample document"),
            project: None,
        };
        let mut app = Zeus::new(&context, opened, None);
        let funcs: Vec<(u64, String)> = app
            .document
            .analysis
            .functions
            .iter()
            .take(2)
            .map(|f| (f.start, f.name.clone()))
            .collect();
        assert!(!funcs.is_empty(), "sample document must have functions");
        let target_addr = funcs.last().expect("target func").0;
        let target_hex = format!("0x{target_addr:X}");

        let tick_app = |ctx: &egui::Context, app: &mut Zeus| {
            let _ = ctx.run(
                egui::RawInput {
                    screen_rect: Some(egui::Rect::from_min_size(
                        egui::Pos2::ZERO,
                        egui::vec2(1400.0, 900.0),
                    )),
                    ..Default::default()
                },
                |ctx| app.draw_desktop(ctx),
            );
            app.poll_jobs();
        };

        app.attach_gui_bridge(&sock).expect("attach bridge");
        let deadline = Instant::now() + Duration::from_secs(3);

        loop {
            tick_app(&context, &mut app);
            let info = session
                .call_json(
                    "zeus_gui_session",
                    serde_json::json!({ "action": "session_info" }),
                )
                .expect("session_info");
            if info["connected"] == serde_json::json!(true) && info["snapshot"].is_object() {
                break;
            }
            assert!(Instant::now() < deadline, "bridge did not connect in time");
            std::thread::sleep(Duration::from_millis(15));
        }

        // 1) MCP -> GUI navigation & rename
        let show = session
            .call_json(
                "zeus_gui_session",
                serde_json::json!({
                    "action": "show_in_gui",
                    "location": target_hex,
                    "view": "disassembly"
                }),
            )
            .expect("show_in_gui");
        assert_eq!(show["delivered"], serde_json::json!(1));

        let rename = session
            .call_json(
                "zeus_gui_session",
                serde_json::json!({
                    "action": "rename",
                    "location": format!("0x{target_addr:X}"),
                    "label": "mcp_synced_fn",
                    "note": "set from MCP",
                    "author": "claude"
                }),
            )
            .expect("rename");
        assert_eq!(rename["delivered"], serde_json::json!(1));

        let stop = Arc::new(AtomicBool::new(false));
        let stop_bg = Arc::clone(&stop);
        // Poll UI frames while also reading selection via MCP
        for _ in 0..30 {
            tick_app(&context, &mut app);
            if app.address == target_addr
                && app
                    .annotations
                    .get(&target_addr)
                    .is_some_and(|a| a.label == "mcp_synced_fn")
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert_eq!(app.address, target_addr, "GUI jumped to MCP target");
        let ann = app
            .annotations
            .get(&target_addr)
            .expect("GUI received annotation");
        assert_eq!(ann.label, "mcp_synced_fn");
        assert_eq!(ann.note, "set from MCP");
        assert!(
            app.output
                .iter()
                .any(|(msg, _)| msg.contains("[claude] updated")),
            "GUI notification should be agent-attributed"
        );

        // 2) GUI -> MCP selection & local annotation change
        let user_addr = funcs[0].0;
        app.annotations.insert(
            user_addr,
            zeus_core::project::Annotation {
                label: "gui_renamed_entry".into(),
                note: "user edit in GUI".into(),
                bookmarked: true,
            },
        );
        app.push_gui_annotation(user_addr, "user");
        app.jump(user_addr, Some(View::Hex));
        tick_app(&context, &mut app);
        std::thread::sleep(Duration::from_millis(20));

        let sel_json = session
            .call_json(
                "zeus_gui_session",
                serde_json::json!({ "action": "get_selection" }),
            )
            .expect("get_selection");
        assert_eq!(
            sel_json["snapshot"]["address"],
            serde_json::json!(user_addr)
        );
        assert_eq!(sel_json["snapshot"]["view"], serde_json::json!("hex"));

        // Verify AttachGuiSocket / PollBridge / RenameAt script steps also execute cleanly
        let script_json = serde_json::json!({
            "steps": [
                { "op": "attach_gui_socket", "path": sock.display().to_string() },
                { "op": "rename_at", "address": format!("0x{target_addr:X}"), "label": "script_fn", "note": "via script", "bookmarked": true },
                { "op": "poll_bridge", "wait_ms": 20 },
                { "op": "ecu_snapshot", "label": "bridge_end" }
            ]
        });
        let script: UiScript = serde_json::from_value(script_json).expect("valid script");
        let report = run_script(
            &script,
            Opened {
                document: Document::sample().expect("sample"),
                project: None,
            },
        )
        .expect("run_script");
        assert_eq!(report["ok"], serde_json::json!(true));
        stop_bg.store(true, Ordering::Relaxed);
    }
}
