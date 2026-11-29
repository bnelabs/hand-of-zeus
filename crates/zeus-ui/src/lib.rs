mod assistant;
mod call_paths;
mod contents;
mod debugger_panel;
mod desktop;
mod dialogs;
mod firmware_view;
mod icon;
mod inspector;
mod keymap;
mod m16_panel;
mod nav_bar;
mod overview;
mod panels;
mod pseudocode;
mod search;
mod theme;
mod views;
mod workstation;

use self::assistant::AssistantSetup;
use self::call_paths::CallPathDialog;
use self::contents::ComparisonState;
use self::dialogs::{AnnotationField, WorkspaceDialog};
use self::firmware_view::FirmwareUi;
use self::keymap::KeymapPreset;
use self::search::WorkspaceSearch;
use self::theme::*;
use self::workstation::WorkstationState;
use eframe::egui::{self, Align, Context, Id, Key, Layout, Modifiers, Ui};
use std::{
    collections::{BTreeMap, VecDeque},
    env,
    path::PathBuf,
    process::ExitCode,
    sync::{Arc, Mutex, mpsc},
    time::{Duration, Instant},
};
use zeus_analysis::{
    analysis::{Analysis, Graph},
    document::{Document, Selection, file_title, is_project},
};
use zeus_core::{
    APP_NAME, ByteSource,
    arch::{Architecture, RawOptions},
    db::ZeusDb,
    patch::PatchLayer,
    project::{self, Annotation, Project},
    undo::{UndoAction, UndoStack},
};
use zeus_decompiler as decompiler;
use zeus_firmware::{self as firmware, Mapping as FirmwareMapping};

const HEX_ROW_BYTES: usize = 16;
const FUNCTION_FILTER: &str = "function-filter";
const SUBVIEW_FILTER: &str = "subview-filter";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum View {
    Overview,
    Firmware,
    Contents,
    Disassembly,
    Flow,
    Pseudocode,
    Hex,
    Names,
    Strings,
    Notes,
    File,
}

impl View {
    const TABS: [Self; 10] = [
        Self::Overview,
        Self::Firmware,
        Self::Contents,
        Self::Disassembly,
        Self::Pseudocode,
        Self::Hex,
        Self::Names,
        Self::Strings,
        Self::Notes,
        Self::File,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::Overview => "Overview",
            Self::Firmware => "Firmware",
            Self::Contents => "Contents",
            Self::Disassembly | Self::Flow => "Assembly",
            Self::Pseudocode => "Pseudocode",
            Self::Hex => "Bytes",
            Self::Names => "Symbols",
            Self::Strings => "Strings",
            Self::File => "Segments",
            Self::Notes => "Notes",
        }
    }

    fn is_code(self) -> bool {
        matches!(self, Self::Disassembly | Self::Flow)
    }

    fn available(self, document: &Document) -> bool {
        match self {
            Self::Firmware => document.firmware.is_some(),
            Self::Contents => document.artifact.is_some(),
            Self::Overview | Self::Hex | Self::Strings | Self::Notes => true,
            _ => !document.image_only(),
        }
    }

    fn has_inspector(self) -> bool {
        self.is_code() || matches!(self, Self::Pseudocode | Self::Hex)
    }

    fn has_filter(self) -> bool {
        matches!(
            self,
            Self::Firmware | Self::Contents | Self::Names | Self::Strings | Self::Notes
        )
    }
}

struct Opened {
    document: Document,
    project: Option<(PathBuf, Project)>,
}

type OpenResult = Result<Opened, String>;
type DecompileResult = Result<decompiler::Pseudocode, &'static str>;
type ScreenshotResult = Arc<Mutex<Option<Result<(), String>>>>;

enum OpenUpdate {
    Stage(&'static str),
    Complete(Box<OpenResult>),
}

struct PendingOpen {
    title: String,
    stage: &'static str,
    updates: mpsc::Receiver<OpenUpdate>,
}

struct Capture {
    path: PathBuf,
    outcome: ScreenshotResult,
    frames: usize,
    requested: Option<Instant>,
}

struct RawDialog {
    path: PathBuf,
    base: String,
    architecture: Architecture,
    error: Option<String>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
struct Location {
    address: u64,
    view: View,
    hex_offset: usize,
}

struct Zeus {
    icon: egui::TextureHandle,
    document: Arc<Document>,
    address: u64,
    history: Vec<Location>,
    history_position: usize,
    view: View,
    graph_mode: bool,
    function_filter: String,
    subview_filter: String,
    indexed_strings: Option<views::IndexedStrings>,
    bookmarks_only: bool,
    focus_search: bool,
    scroll_code: bool,
    scroll_graph: bool,
    scroll_hex: bool,
    hex_offset: usize,
    show_bytes: bool,
    show_utf16: bool,
    annotations: BTreeMap<u64, Annotation>,
    dirty: bool,
    project_path: Option<PathBuf>,
    saved_types: Option<String>,
    output: VecDeque<(String, bool)>,
    show_output: bool,
    show_inspector: Option<bool>,
    search: Option<WorkspaceSearch>,
    pending: Option<PendingOpen>,
    raw_dialog: Option<RawDialog>,
    firmware_ui: FirmwareUi,
    workspace_dialog: Option<WorkspaceDialog>,
    call_path_dialog: Option<CallPathDialog>,
    comparison: Option<ComparisonState>,
    show_capabilities: bool,
    assistant_setup: Option<AssistantSetup>,
    graph: Option<(u64, Result<Graph, &'static str>)>,
    decompile_result: BTreeMap<u64, DecompileResult>,
    decompile_job: Option<(u64, mpsc::Receiver<DecompileResult>)>,
    original_bytes: ByteSource,
    live_patched_ranges: Vec<std::ops::Range<usize>>,
    patches: PatchLayer,
    undo_stack: UndoStack,
    keymap: KeymapPreset,
    workstation: WorkstationState,
    capture: Option<Capture>,
}

impl Zeus {
    fn new(ctx: &Context, opened: Opened, capture: Option<Capture>) -> Self {
        configure(ctx);
        let original_bytes = opened.document.analysis.bytes.clone();
        let mut zeus = Self {
            icon: icon::toolbar(ctx),
            address: 0,
            history: Vec::new(),
            history_position: 0,
            view: View::Disassembly,
            graph_mode: true,
            function_filter: String::new(),
            subview_filter: String::new(),
            indexed_strings: None,
            bookmarks_only: false,
            focus_search: false,
            scroll_code: true,
            scroll_graph: true,
            scroll_hex: true,
            hex_offset: 0,
            show_bytes: false,
            show_utf16: false,
            annotations: BTreeMap::new(),
            dirty: false,
            project_path: None,
            saved_types: None,
            output: VecDeque::new(),
            show_output: false,
            show_inspector: None,
            search: None,
            pending: None,
            raw_dialog: None,
            firmware_ui: FirmwareUi::default(),
            workspace_dialog: None,
            call_path_dialog: None,
            comparison: None,
            show_capabilities: false,
            assistant_setup: None,
            graph: None,
            decompile_result: BTreeMap::new(),
            decompile_job: None,
            original_bytes,
            live_patched_ranges: Vec::new(),
            patches: PatchLayer::new(),
            undo_stack: UndoStack::default(),
            keymap: KeymapPreset::default(),
            workstation: WorkstationState::default(),
            document: Arc::new(opened.document),
            capture,
        };
        zeus.restore(opened.project);
        zeus
    }

    fn restore(&mut self, project: Option<(PathBuf, Project)>) {
        let fallback = self.document.start_address();
        let fresh_sample =
            project.is_none() && self.document.path.is_none() && self.document.firmware.is_none();
        let mut address = fallback;
        self.project_path = None;
        self.annotations.clear();
        if let Some((path, project)) = project {
            self.project_path = Some(path);
            self.annotations = project.annotations;
            if self
                .document
                .analysis
                .layout
                .section(project.address)
                .is_some()
            {
                address = project.address;
            }
        }
        if self.document.analysis.is_on_demand() {
            Arc::make_mut(&mut self.document)
                .analysis
                .ensure_decoded_at(address, 4_096);
        }
        self.address = address;
        self.hex_offset = self
            .document
            .analysis
            .layout
            .file_offset(address)
            .unwrap_or_default();
        self.view = if self.document.firmware.is_none()
            && self.document.artifact.is_some()
            && self.document.analysis.instructions.is_empty()
        {
            View::Contents
        } else if self.document.image_only() {
            View::Firmware
        } else if fresh_sample && self.document.analysis.function(address).is_some() {
            View::Pseudocode
        } else if self.document.analysis.instruction_index(address).is_some() {
            self.preferred_code(address)
        } else {
            View::File
        };
        self.history = vec![self.location()];
        self.history_position = 0;
        self.function_filter.clear();
        self.subview_filter.clear();
        self.indexed_strings = None;
        self.focus_search = false;
        self.bookmarks_only = false;
        self.scroll_code = true;
        self.scroll_graph = true;
        self.scroll_hex = true;
        self.dirty = false;
        self.graph = None;
        self.raw_dialog = None;
        self.workspace_dialog = None;
        self.call_path_dialog = None;
        self.comparison = None;
        self.assistant_setup = None;
        self.search = None;
        self.firmware_ui.reset(&self.document);
        let loaded_path = self.project_path.clone();
        self.original_bytes = self.document.analysis.bytes.clone();
        self.live_patched_ranges.clear();
        self.patches = PatchLayer::default();
        self.workstation.type_library = zeus_types::TypeLibrary::default();
        self.saved_types = None;
        self.workstation.local_vars.clear();
        if let Some(path) = loaded_path.as_deref().filter(|p| project::is_zeusdb(p))
            && let Ok(db) = ZeusDb::open(path)
        {
            if let Ok(patches) = db.load_patches() {
                self.patches = patches;
            }
            if let Ok(Some(raw_types)) = db.get_kv(project::TYPE_LIBRARY_KEY)
                && let Ok(lib) = serde_json::from_str(&raw_types)
            {
                self.workstation.type_library = lib;
                self.saved_types = Some(raw_types);
            }
            if let Ok(Some(raw_lvars)) = db.get_kv("local_vars")
                && let Ok(lvars) = serde_json::from_str(&raw_lvars)
            {
                self.workstation.local_vars = lvars;
            }
            if let Ok(Some(raw_overrides)) = db.get_kv("data_overrides")
                && let Ok(overrides) = serde_json::from_str::<BTreeMap<u64, u8>>(&raw_overrides)
                && !overrides.is_empty()
            {
                let doc = Arc::make_mut(&mut self.document);
                for (addr, width) in overrides {
                    let _ = doc.analysis.define_data(addr, width);
                }
            }
            if let Ok(Some(raw_structs)) = db.get_kv("struct_overlays")
                && let Ok(structs) = serde_json::from_str::<
                    BTreeMap<u64, zeus_analysis::StructOverlay>,
                >(&raw_structs)
                && !structs.is_empty()
            {
                let doc = Arc::make_mut(&mut self.document);
                for (addr, ov) in structs {
                    let _ = doc.analysis.define_struct_overlay(
                        addr,
                        &ov.type_name,
                        ov.count,
                        &self.workstation.type_library,
                    );
                }
            }
        }
        if self.patches.active_count() > 0 {
            self.sync_live_patches();
        }
        self.undo_stack.clear();
        self.workstation.reset_document_caches();
        self.decompile_result.clear();
        self.decompile_job = None;
        self.output.clear();
        let document = Arc::clone(&self.document);
        let analysis = &document.analysis;
        self.notify(format!("Opened {}", document.title), false);
        if let Some(artifact) = &document.artifact {
            self.notify(
                format!(
                    "Indexed {} entries in {}",
                    artifact.entries.len(),
                    artifact.format
                ),
                false,
            );
        } else if let Some(firmware) = &document.firmware {
            self.notify(
                format!("Found {} firmware regions", firmware.report.regions.len()),
                false,
            );
        }
        if !document.image_only() {
            self.notify(
                format!(
                    "{} functions  ·  {} instructions  ·  {} strings",
                    analysis.functions.len(),
                    analysis.instructions.len(),
                    analysis.strings.len()
                ),
                false,
            );
        }
        for warning in &analysis.warnings {
            self.notify(warning, true);
        }
    }

    fn name_at<'a>(&'a self, analysis: &'a Analysis, address: u64) -> Option<&'a str> {
        self.annotations
            .get(&address)
            .map(|note| note.label.as_str())
            .filter(|label| !label.is_empty())
            .or_else(|| analysis.symbol(address))
    }

    fn notify(&mut self, text: impl Into<String>, error: bool) {
        if self.output.len() == 100 {
            self.output.pop_front();
        }
        self.output.push_back((text.into(), error));
        self.show_output |= error;
    }

    fn preferred_code(&self, address: u64) -> View {
        if self.graph_mode && self.document.analysis.function(address).is_some() {
            View::Flow
        } else {
            View::Disassembly
        }
    }

    fn set_view(&mut self, view: View) {
        if self.view == view {
            return;
        }
        if view.has_filter() {
            self.subview_filter.clear();
        }
        self.view = view;
        self.scroll_code = true;
        self.scroll_graph = true;
        self.scroll_hex = true;
    }

    fn open_view(&mut self, ctx: &Context, view: View) {
        if !view.available(&self.document) {
            return;
        }
        match view {
            View::Disassembly => self.set_view(self.preferred_code(self.address)),
            View::Pseudocode => self.show_pseudocode(ctx, false),
            _ => self.set_view(view),
        }
    }

    fn selected_address(&self) -> Option<u64> {
        let layout = &self.document.analysis.layout;
        if self.view == View::Hex {
            layout.address_at(self.hex_offset)
        } else {
            layout.section(self.address).map(|_| self.address)
        }
    }

    fn set_graph_mode(&mut self, graph: bool) {
        self.graph_mode = graph;
        self.set_view(self.preferred_code(self.address));
    }

    fn operand_target(&self, address: u64) -> Option<u64> {
        let analysis = &self.document.analysis;
        let instruction = &analysis.instructions[analysis.instruction_index(address)?];
        instruction
            .target
            .filter(|&target| analysis.layout.section(target).is_some())
            .or_else(|| {
                analysis
                    .outgoing(instruction.address, instruction.address.saturating_add(1))
                    .first()
                    .map(|reference| reference.to)
            })
    }

    fn follow_operand(&mut self) {
        if let Some(target) = self.operand_target(self.address) {
            self.jump(target, None);
        }
    }

    fn toggle_bookmark(&mut self, address: u64) {
        if self.pending.is_some() || self.document.analysis.layout.section(address).is_none() {
            return;
        }
        let before = self
            .annotations
            .get(&address)
            .filter(|entry| !entry.is_empty())
            .cloned();
        let annotation = self.annotations.entry(address).or_default();
        annotation.bookmarked = !annotation.bookmarked;
        let bookmarked = annotation.bookmarked;
        if annotation.is_empty() {
            self.annotations.remove(&address);
        }
        let after = self.annotations.get(&address).cloned();
        self.undo_stack.push(UndoAction::SetAnnotation {
            address,
            before,
            after,
        });
        let action = if bookmarked {
            "Bookmarked"
        } else {
            "Removed bookmark at"
        };
        self.dirty = true;
        self.notify(format!("{action} {}", address_text(address)), false);
    }

    fn undo(&mut self) {
        if let Some(action) = self.undo_stack.undo() {
            self.apply_undo(action, false);
        }
    }

    fn redo(&mut self) {
        if let Some(action) = self.undo_stack.redo() {
            self.apply_undo(action, true);
        }
    }

    fn apply_undo(&mut self, action: UndoAction, redo: bool) {
        match action {
            UndoAction::SetAnnotation {
                address,
                before,
                after,
            } => {
                match if redo { after } else { before } {
                    Some(entry) if !entry.is_empty() => {
                        self.annotations.insert(address, entry);
                    }
                    _ => {
                        self.annotations.remove(&address);
                    }
                }
                self.dirty = true;
            }
            UndoAction::AddPatch { patch } => {
                if redo {
                    self.patches.insert_existing(patch);
                } else {
                    self.patches.remove(patch.id);
                }
                self.dirty = true;
                self.sync_live_patches();
            }
            UndoAction::RemovePatch { patch } => {
                if redo {
                    self.patches.remove(patch.id);
                } else {
                    self.patches.insert_existing(patch);
                }
                self.dirty = true;
                self.sync_live_patches();
            }
            UndoAction::TogglePatch { id, before, after } => {
                self.patches
                    .set_enabled(id, if redo { after } else { before });
                self.dirty = true;
                self.sync_live_patches();
            }
            UndoAction::SetType {
                name,
                before,
                after,
            } => {
                match if redo { after } else { before } {
                    Some(header) => {
                        let _ = self.workstation.type_library.load_c_header(&header);
                    }
                    None => {
                        self.workstation.type_library.definitions.remove(&name);
                        self.workstation.type_library.functions.remove(&name);
                    }
                }
                self.decompile_result.clear();
                self.dirty = true;
            }
        }
        self.notify(
            if redo {
                "Redid action."
            } else {
                "Undid action."
            },
            false,
        );
    }

    pub(crate) fn sync_live_patches(&mut self) {
        let new_ranges = self.patches.active_ranges();
        let mut changed_ranges = self.live_patched_ranges.clone();
        changed_ranges.extend(new_ranges.iter().cloned());
        if changed_ranges.is_empty() && self.document.analysis.bytes.ptr_eq(&self.original_bytes) {
            return;
        }
        let patched_bytes = match self.original_bytes.with_patches(&self.patches) {
            Ok(bytes) => bytes,
            Err(error) => {
                self.notify(format!("Could not update patch preview. {error}"), true);
                return;
            }
        };
        let document = Arc::make_mut(&mut self.document);
        document
            .analysis
            .redecode_patched(patched_bytes, &changed_ranges);
        if !document.analysis.struct_overlays.is_empty() {
            document
                .analysis
                .reapply_struct_overlays(&self.workstation.type_library);
        }
        self.live_patched_ranges = new_ranges;
        self.graph = None;
        self.decompile_result.clear();
        self.decompile_job = None;
    }

    pub(crate) fn apply_hex_patch_at(&mut self, offset: usize, bytes: Vec<u8>) {
        let addr = self.document.analysis.layout.address_at(offset);
        let desc = format!(
            "hex: {}",
            bytes
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ")
        );
        match self
            .patches
            .record(&self.original_bytes, offset, addr, bytes, desc)
        {
            Ok(id) => {
                if let Some(patch) = self.patches.patches().last().cloned() {
                    self.undo_stack.push(UndoAction::AddPatch { patch });
                }
                self.dirty = true;
                self.sync_live_patches();
                self.workstation.patch_feedback =
                    Some(format!("Applied hex patch #{id} at 0x{offset:X}."));
                self.notify(format!("Applied hex patch #{id} at 0x{offset:X}."), false);
            }
            Err(err) => {
                self.workstation.patch_feedback = Some(err.clone());
                self.notify(err, true);
            }
        }
    }

    pub(crate) fn load_pdb_dialog(&mut self) {
        let Some(pdb_path) = rfd::FileDialog::new()
            .set_title("Load Windows PDB Symbols")
            .add_filter("Program Database (.pdb)", &["pdb"])
            .pick_file()
        else {
            return;
        };
        let doc = Arc::make_mut(&mut self.document);
        match zeus_formats::debuginfo::apply_pdb_file(&mut doc.analysis.layout, &pdb_path, true) {
            Ok(info) => {
                doc.analysis.sync_symbols_from_layout();
                let types_added =
                    zeus_types::import_debug_info(&info, &mut self.workstation.type_library);
                self.graph = None;
                self.decompile_result.clear();
                self.decompile_job = None;
                self.dirty = true;
                self.notify(
                    format!(
                        "Loaded {} symbols and {} types from {}.",
                        info.functions.len(),
                        types_added,
                        pdb_path
                            .file_name()
                            .and_then(|n| n.to_str())
                            .unwrap_or("PDB"),
                    ),
                    false,
                );
            }
            Err(err) => self.notify(err, true),
        }
    }

    fn jump(&mut self, address: u64, view: Option<View>) {
        if self.document.analysis.layout.section(address).is_none() {
            self.notify(
                format!("Address 0x{address:X} is outside the mapped file."),
                true,
            );
            return;
        }
        if (self.document.analysis.is_on_demand()
            || self.document.analysis.instruction_index(address).is_none())
            && self
                .document
                .analysis
                .layout
                .section(address)
                .is_some_and(|s| s.executable)
            && Arc::make_mut(&mut self.document)
                .analysis
                .ensure_decoded_at(address, 4_096)
        {
            self.graph = None;
            self.decompile_result.clear();
            self.decompile_job = None;
        }
        let analysis = &self.document.analysis;
        let view = view.unwrap_or_else(|| {
            if analysis.instruction_index(address).is_some() {
                match self.view {
                    View::Pseudocode if analysis.function(address).is_some() => View::Pseudocode,
                    View::Flow if analysis.function(address).is_some() => View::Flow,
                    View::Disassembly | View::Flow => View::Disassembly,
                    _ => self.preferred_code(address),
                }
            } else {
                View::Hex
            }
        });
        let hex_offset = analysis
            .layout
            .file_offset(address)
            .unwrap_or(self.hex_offset);
        self.navigate(Location {
            address,
            view,
            hex_offset,
        });
    }

    fn view_file_offset(&mut self, hex_offset: usize) {
        let address = self
            .document
            .analysis
            .layout
            .address_at(hex_offset)
            .unwrap_or(self.address);
        self.navigate(Location {
            address,
            view: View::Hex,
            hex_offset,
        });
    }

    fn location(&self) -> Location {
        Location {
            address: self.address,
            view: self.view,
            hex_offset: self.hex_offset,
        }
    }

    fn navigate(&mut self, target: Location) {
        let current = self.location();
        if current != target {
            self.history[self.history_position] = current;
            self.history.truncate(self.history_position + 1);
            self.history.push(target);
            self.history_position += 1;
        }
        self.show_location(target);
    }

    fn show_location(&mut self, location: Location) {
        self.address = location.address;
        self.set_view(location.view);
        self.hex_offset = location.hex_offset;
        self.scroll_code = true;
        self.scroll_graph = true;
        self.scroll_hex = true;
    }

    fn browse_history(&mut self, forward: bool) {
        let next = if forward {
            (self.history_position + 1 < self.history.len()).then_some(self.history_position + 1)
        } else {
            self.history_position.checked_sub(1)
        };
        if let Some(next) = next {
            self.history[self.history_position] = self.location();
            self.history_position = next;
            self.show_location(self.history[next]);
        }
    }

    fn resolve_address(&self, text: &str) -> Option<u64> {
        let text = text.trim();
        if text.is_empty() {
            return None;
        }
        self.annotations
            .iter()
            .find(|(_, annotation)| annotation.label == text)
            .map(|(&addr, _)| addr)
            .or_else(|| self.document.analysis.by_name(text))
            .or_else(|| {
                self.document
                    .analysis
                    .layout
                    .sections
                    .iter()
                    .find(|section| section.name == text)
                    .map(|section| section.address)
            })
            .or_else(|| {
                let text = text
                    .strip_prefix("0x")
                    .or_else(|| text.strip_prefix("0X"))
                    .unwrap_or(text);
                u64::from_str_radix(text, 16).ok()
            })
    }

    fn select_row(&mut self, address: u64) {
        if self.address != address {
            self.address = address;
            if let Some(offset) = self.document.analysis.layout.file_offset(address) {
                self.hex_offset = offset;
                self.scroll_hex = true;
            }
        }
    }

    fn begin_open(
        &mut self,
        ctx: &Context,
        title: String,
        task: impl FnOnce(&mut dyn FnMut(&'static str)) -> OpenResult + Send + 'static,
    ) {
        let (tx, rx) = mpsc::channel();
        let ctx = ctx.clone();
        std::thread::spawn(move || {
            let result = task(&mut |stage| {
                let _ = tx.send(OpenUpdate::Stage(stage));
                ctx.request_repaint();
            });
            let _ = tx.send(OpenUpdate::Complete(Box::new(result)));
            ctx.request_repaint();
        });
        self.pending = Some(PendingOpen {
            title,
            stage: "read_file",
            updates: rx,
        });
    }

    fn open_path(
        &mut self,
        ctx: &Context,
        path: PathBuf,
        raw: Option<RawOptions>,
        firmware: Option<FirmwareMapping>,
    ) {
        self.begin_open(ctx, file_title(&path), move |stage| {
            let document = Document::read(
                &path,
                Selection {
                    slice: None,
                    raw,
                    firmware,
                },
                false,
                stage,
            )?;
            Ok(Opened {
                document,
                project: None,
            })
        });
    }

    fn choose_binary(&mut self, ctx: &Context, raw: bool) {
        if self.pending.is_some() {
            return;
        }
        let title = if raw {
            "Open raw machine code"
        } else {
            "Open file"
        };
        if let Some(path) = rfd::FileDialog::new().set_title(title).pick_file() {
            if raw {
                let architecture = if cfg!(target_arch = "aarch64") {
                    Architecture::Arm64
                } else {
                    Architecture::X86_64
                };
                self.raw_dialog = Some(RawDialog {
                    path,
                    base: "0x0".into(),
                    architecture,
                    error: None,
                });
            } else {
                self.open_document(ctx, path);
            }
        }
    }

    fn choose_firmware(&mut self, ctx: &Context) {
        if self.pending.is_none()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Open firmware image")
                .pick_file()
            && self.allow_change()
        {
            self.open_path(ctx, path, None, Some(FirmwareMapping::Image));
        }
    }

    fn choose_project(&mut self, ctx: &Context) {
        if self.pending.is_none()
            && let Some(path) = rfd::FileDialog::new()
                .set_title("Open Hand of Zeus project")
                .add_filter("Hand of Zeus Project", &["zeusdb", "json"])
                .pick_file()
            && self.allow_change()
        {
            self.begin_open(ctx, file_title(&path), move |stage| {
                open_project(path, stage)
            });
        }
    }

    fn open_document(&mut self, ctx: &Context, path: PathBuf) {
        if self.pending.is_some() || !self.allow_change() {
            return;
        }
        if is_project(&path) {
            self.begin_open(ctx, file_title(&path), move |stage| {
                open_project(path, stage)
            });
        } else {
            self.open_path(ctx, path, None, None);
        }
    }

    fn open_sample(&mut self, ctx: &Context, firmware: bool) {
        if self.pending.is_some() || !self.allow_change() {
            return;
        }
        let (title, firmware) = if firmware {
            ("sensor-controller.img", Some(FirmwareMapping::Image))
        } else {
            ("signal-survey", None)
        };
        self.begin_open(ctx, title.into(), move |stage| {
            Ok(Opened {
                document: Document::builtin(
                    Selection {
                        firmware,
                        ..Selection::default()
                    },
                    stage,
                )?,
                project: None,
            })
        });
    }

    fn allow_change(&mut self) -> bool {
        self.confirm_departure("Save the current project before switching files or mappings?")
    }

    fn confirm_departure(&mut self, description: &str) -> bool {
        if !self.dirty {
            return true;
        }
        use rfd::{MessageButtons, MessageDialogResult};
        match rfd::MessageDialog::new()
            .set_title("Unsaved project changes")
            .set_description(description)
            .set_buttons(MessageButtons::YesNoCancelCustom(
                "Save".into(),
                "Discard Changes".into(),
                "Cancel".into(),
            ))
            .show()
        {
            MessageDialogResult::Custom(action) if action == "Save" => self.save_project(false),
            MessageDialogResult::Custom(action) if action == "Discard Changes" => true,
            _ => false,
        }
    }

    fn save_project(&mut self, choose_path: bool) -> bool {
        if self.pending.is_some() {
            return false;
        }
        let path = if !choose_path && self.project_path.is_some() {
            self.project_path.clone()
        } else {
            rfd::FileDialog::new()
                .set_title("Save Hand of Zeus project")
                .add_filter("Hand of Zeus Database (.zeusdb)", &["zeusdb"])
                .add_filter("Portable JSON Project (.zeus.json)", &["json"])
                .set_file_name(format!("{}.zeusdb", self.document.title))
                .save_file()
        };
        let Some(path) = path else { return false };
        if self.project_path.as_deref() == Some(&path)
            && path.is_file()
            && let Err(error) = self.refresh_saved_types()
        {
            self.notify(error, true);
            return false;
        }
        let binary = self.document.path.as_ref();
        if binary.is_some_and(|binary| {
            *binary == path
                || std::fs::canonicalize(&path).is_ok_and(|existing| &existing == binary)
        }) {
            self.notify("Choose a different location to save the project.", true);
            return false;
        }
        let binary = binary.map(|binary| {
            path.parent()
                .and_then(|dir| binary.strip_prefix(dir).ok())
                .unwrap_or(binary)
                .to_path_buf()
        });
        let mut project = self.document.project(
            self.address,
            self.annotations
                .iter()
                .filter(|(_, annotation)| !annotation.is_empty())
                .map(|(&addr, annotation)| (addr, annotation.clone()))
                .collect(),
        );
        project.binary = binary;
        match project::save(&path, &project) {
            Ok(()) => {
                if project::is_zeusdb(&path)
                    && let Ok(db) = ZeusDb::open_or_create(&path)
                {
                    if let Err(err) = self.save_project_types(&db, &path) {
                        self.notify(err, true);
                        return false;
                    }
                    if let Err(err) = db.save_patches(&self.patches) {
                        self.notify(err, true);
                        return false;
                    }
                    for (name, ty) in &self.workstation.type_library.definitions {
                        if let Ok(def_json) = serde_json::to_string(ty) {
                            let _ = db.set_type_def(name, Some(&def_json));
                        }
                    }
                    if let Ok(encoded_overrides) =
                        serde_json::to_string(&self.document.analysis.data_overrides)
                        && let Err(err) = db.set_kv("data_overrides", Some(&encoded_overrides))
                    {
                        self.notify(err, true);
                        return false;
                    }
                    if let Ok(encoded_structs) =
                        serde_json::to_string(&self.document.analysis.struct_overlays)
                        && let Err(err) = db.set_kv("struct_overlays", Some(&encoded_structs))
                    {
                        self.notify(err, true);
                        return false;
                    }
                    if let Ok(encoded_lvars) = serde_json::to_string(&self.workstation.local_vars)
                        && let Err(err) = db.set_kv("local_vars", Some(&encoded_lvars))
                    {
                        self.notify(err, true);
                        return false;
                    }
                }
                self.dirty = false;
                self.project_path = Some(path);
                self.notify("Project saved.", false);
                true
            }
            Err(error) => {
                self.notify(error, true);
                false
            }
        }
    }

    fn save_project_types(&mut self, db: &ZeusDb, path: &std::path::Path) -> Result<(), String> {
        let current = if self.project_path.as_deref() == Some(path) {
            self.saved_types.clone()
        } else {
            db.get_kv(project::TYPE_LIBRARY_KEY)?
        };
        let encoded = serde_json::to_string(&self.workstation.type_library)
            .map_err(|error| error.to_string())?;
        if !db.compare_exchange_kv(project::TYPE_LIBRARY_KEY, current.as_deref(), &encoded)? {
            return Err("The saved types changed in another session. Reopen the project to see those edits, or use Save As to keep your edits in a separate project.".into());
        }
        self.saved_types = Some(encoded);
        Ok(())
    }

    fn refresh_saved_types(&mut self) -> Result<(), String> {
        let Some(path) = self
            .project_path
            .as_deref()
            .filter(|path| project::is_zeusdb(path))
        else {
            return Ok(());
        };
        let stored = ZeusDb::read_saved_kv(path, project::TYPE_LIBRARY_KEY)?;
        if stored == self.saved_types {
            return Ok(());
        }
        let decode = |value: Option<&str>| {
            value
                .map(serde_json::from_str::<zeus_types::TypeLibrary>)
                .transpose()
                .map(Option::unwrap_or_default)
                .map_err(|error| format!("Invalid saved project types. {error}"))
        };
        if self.workstation.type_library != decode(self.saved_types.as_deref())? {
            return Err("Saved types changed while you were editing local types. Use Save As to preserve your local edits.".into());
        }
        self.workstation.type_library = decode(stored.as_deref())?;
        self.saved_types = stored;
        if !self.document.analysis.struct_overlays.is_empty() {
            Arc::make_mut(&mut self.document)
                .analysis
                .reapply_struct_overlays(&self.workstation.type_library);
        }
        self.decompile_result.clear();
        self.decompile_job = None;
        self.workstation.reset_document_caches();
        Ok(())
    }

    fn switch_slice(&mut self, ctx: &Context, index: usize) {
        if self.pending.is_some()
            || self.document.analysis.layout.slice_index == index
            || !self.allow_change()
        {
            return;
        }
        let doc = Arc::clone(&self.document);
        self.begin_open(ctx, doc.title.clone(), move |stage| {
            let document = doc.rebuild(
                Selection {
                    slice: Some(index),
                    ..doc.selection()
                },
                stage,
            )?;
            Ok(Opened {
                document,
                project: None,
            })
        });
    }

    fn poll_jobs(&mut self) {
        self.poll_firmware_export();
        let result = self.pending.as_mut().and_then(|pending| {
            loop {
                match pending.updates.try_recv() {
                    Ok(OpenUpdate::Stage(stage)) => pending.stage = stage,
                    Ok(OpenUpdate::Complete(result)) => break Some(*result),
                    Err(mpsc::TryRecvError::Disconnected) => {
                        break Some(Err("The analysis did not finish.".into()));
                    }
                    Err(mpsc::TryRecvError::Empty) => break None,
                }
            }
        });
        if let Some(result) = result {
            self.pending = None;
            match result {
                Ok(opened) => {
                    self.document = Arc::new(opened.document);
                    self.restore(opened.project);
                }
                Err(error) => self.notify(error, true),
            }
        }
        if let Some((address, pending)) = &self.decompile_job {
            match pending.try_recv() {
                Ok(result) => {
                    if self.decompile_result.len() >= 16
                        && !self.decompile_result.contains_key(address)
                    {
                        self.decompile_result.pop_first();
                    }
                    self.decompile_result.insert(*address, result);
                    self.decompile_job = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.decompile_result.insert(
                        *address,
                        Err("Pseudocode generation ended early. Press F5 to retry."),
                    );
                    self.decompile_job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        if let Some((address, pending_vars)) = &self.workstation.decompile_vars_job {
            match pending_vars.try_recv() {
                Ok(vars) => {
                    self.workstation.decompile_vars.insert(*address, vars);
                    self.workstation.decompile_vars_job = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.workstation.decompile_vars_job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
    }

    fn begin_decompile(&mut self, ctx: &Context, address: u64) {
        if let Err(error) = self.refresh_saved_types() {
            self.notify(error, true);
        }
        if self.document.analysis.is_on_demand() {
            Arc::make_mut(&mut self.document)
                .analysis
                .ensure_function_decoded(address);
        }
        let (tx, rx) = mpsc::channel();
        let (vtx, vrx) = mpsc::channel();
        let doc = Arc::clone(&self.document);
        let ctx = ctx.clone();
        let use_ssa = self.workstation.use_ssa_decompiler;
        let types = self.workstation.type_library.clone();
        let overrides = self.workstation.local_vars.get(&address).cloned();
        std::thread::spawn(move || {
            let output = if use_ssa {
                match decompiler::decompile_ssa_with_overrides(
                    &doc.analysis,
                    address,
                    Some(&types),
                    overrides.as_ref(),
                ) {
                    Ok(res) => {
                        let _ = vtx.send(res.local_vars);
                        Ok(res.pseudocode)
                    }
                    Err(_) => Err("SSA decompilation could not lift this function."),
                }
            } else {
                decompiler::decompile(&doc.analysis, address)
            };
            let _ = tx.send(output);
            ctx.request_repaint();
        });
        self.decompile_job = Some((address, rx));
        self.workstation.decompile_vars_job = Some((address, vrx));
    }

    fn show_pseudocode(&mut self, ctx: &Context, retry: bool) {
        self.set_view(View::Pseudocode);
        self.prepare_pseudocode(ctx, retry);
    }

    fn prepare_pseudocode(&mut self, ctx: &Context, retry: bool) {
        if (self.view != View::Pseudocode && !self.workstation.split_view)
            || self.decompile_job.is_some()
        {
            return;
        }
        if retry && let Err(error) = self.refresh_saved_types() {
            self.notify(error, true);
        }
        let analysis = &self.document.analysis;
        if let Some(function) = analysis.function(self.address)
            && self
                .decompile_result
                .get(&function.start)
                .is_none_or(|result| retry && result.is_err())
        {
            self.begin_decompile(ctx, function.start);
        }
    }

    fn raw_window(&mut self, ctx: &Context) {
        let Some(mut dialog) = self.raw_dialog.take() else {
            return;
        };
        let mut open = true;
        let mut start = None;
        egui::Window::new("Open raw binary")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(egui::Align2::CENTER_CENTER, egui::Vec2::ZERO)
            .show(ctx, |ui| {
                ui.label("Choose the processor and first address for this file.");
                ui.add_space(8.0);
                egui::ComboBox::from_label("Processor")
                    .selected_text(dialog.architecture.label())
                    .show_ui(ui, |ui| {
                        for architecture in Architecture::RAW {
                            ui.selectable_value(
                                &mut dialog.architecture,
                                architecture,
                                architecture.label(),
                            );
                        }
                    });
                ui.horizontal(|ui| {
                    ui.label("First address");
                    ui.add(
                        egui::TextEdit::singleline(&mut dialog.base)
                            .font(egui::TextStyle::Monospace)
                            .desired_width(130.0),
                    );
                });
                if let Some(error) = &dialog.error {
                    ui.colored_label(palette().warm, error);
                }
                ui.add_space(8.0);
                if primary(ui, "Analyze file").clicked() {
                    let base = dialog
                        .base
                        .trim()
                        .trim_start_matches("0x")
                        .trim_start_matches("0X");
                    match u64::from_str_radix(base, 16) {
                        Ok(base) => {
                            start = Some(RawOptions {
                                architecture: dialog.architecture,
                                base,
                                endian: None,
                            })
                        }
                        Err(_) => {
                            dialog.error = Some("Enter a hexadecimal starting address.".into())
                        }
                    }
                }
            });
        if let Some(options) = start
            && self.pending.is_none()
            && self.allow_change()
        {
            self.open_path(ctx, dialog.path, Some(options), None);
        } else if open {
            self.raw_dialog = Some(dialog);
        }
    }

    fn keyboard(&mut self, ctx: &Context) {
        if self.workspace_dialog.is_some() || egui::Popup::is_any_open(ctx) {
            return;
        }
        let plain = |key| shortcut(ctx, Modifiers::NONE, key);
        let command = |key| shortcut(ctx, Modifiers::COMMAND, key);
        let control = |key| shortcut(ctx, Modifiers::CTRL, key);
        let alt = |key| shortcut(ctx, Modifiers::ALT, key);
        let shift = |key| shortcut(ctx, Modifiers::SHIFT, key);
        if self.raw_dialog.is_some()
            || self.firmware_ui.mapping_open()
            || self.call_path_dialog.is_some()
            || self.comparison.is_some()
            || self.show_capabilities
            || self.assistant_setup.is_some()
        {
            if plain(Key::Escape) {
                self.raw_dialog = None;
                self.firmware_ui.close_mapping();
                self.call_path_dialog = None;
                self.comparison = None;
                self.show_capabilities = false;
                self.assistant_setup = None;
            }
            return;
        }
        if command(Key::K) {
            if self.search.is_some() {
                self.search = None;
            } else {
                self.open_search();
            }
            return;
        }
        if self.search.is_some() {
            return;
        }
        self.file_drop(ctx);
        if shortcut(ctx, Modifiers::COMMAND | Modifiers::SHIFT, Key::O) {
            self.choose_firmware(ctx);
        } else if command(Key::O) {
            self.choose_binary(ctx, false);
        }
        if !ctx.wants_keyboard_input() {
            if shortcut(ctx, Modifiers::COMMAND | Modifiers::SHIFT, Key::Z) {
                self.redo();
                return;
            } else if command(Key::Z) {
                self.undo();
                return;
            }
        }
        if command(Key::S) {
            self.save_project(false);
        }
        if command(Key::F) {
            if self.document.image_only() && !self.view.has_filter() {
                self.set_view(View::Firmware);
            }
            self.focus_search = true;
        }
        let filter_focus = ctx.memory(|memory| {
            [FUNCTION_FILTER, SUBVIEW_FILTER]
                .map(Id::new)
                .into_iter()
                .find(|&id| memory.has_focus(id))
        });
        if let Some(id) = filter_focus {
            if plain(Key::Escape) {
                ctx.memory_mut(|memory| memory.surrender_focus(id));
            }
            return;
        }
        let code = !self.document.image_only();
        if plain(self.keymap.jump_key()) {
            self.open_jump();
        } else if code && plain(self.keymap.xref_key()) {
            if let Some(address) = self.selected_address() {
                self.open_references(address);
            }
        } else if plain(self.keymap.rename_key()) {
            if let Some(address) = self.selected_address() {
                self.open_annotation(address, AnnotationField::Name);
            }
        } else if plain(self.keymap.comment_key())
            || plain(Key::Colon)
            || shift(Key::Colon)
            || shift(Key::Semicolon)
        {
            if let Some(address) = self.selected_address() {
                self.open_annotation(address, AnnotationField::Comment);
            }
        } else if code && plain(Key::Y) {
            if let Some(func) = self.document.analysis.function(self.address) {
                let name = func.name.clone();
                self.open_prototype_editor(name);
            }
        } else if self.view == View::Pseudocode && plain(Key::L) {
            if let Some(func) = self.document.analysis.function(self.address) {
                let start = func.start;
                let name = self
                    .name_at(&self.document.analysis, start)
                    .unwrap_or(&func.name)
                    .to_owned();
                self.open_local_vars_editor(start, name);
            }
        } else if self.view.is_code() && code && plain(Key::C) {
            let addr = self.address;
            if Arc::make_mut(&mut self.document)
                .analysis
                .define_code(addr, 512, None)
            {
                self.graph = None;
                self.decompile_result.clear();
                self.decompile_job = None;
                self.dirty = true;
                self.notify(format!("Defined code at {}", address_text(addr)), false);
            }
        } else if self.view.is_code() && code && shift(Key::D) {
            let addr = self.address;
            self.open_struct_overlay(addr);
        } else if self.view.is_code() && code && plain(Key::D) {
            let addr = self.address;
            let next_width = match self.document.analysis.data_overrides.get(&addr).copied() {
                Some(1) => 2,
                Some(2) => 4,
                Some(4) => 8,
                _ => 1,
            };
            if Arc::make_mut(&mut self.document)
                .analysis
                .define_data(addr, next_width)
            {
                self.graph = None;
                self.decompile_result.clear();
                self.decompile_job = None;
                self.dirty = true;
                self.notify(
                    format!("Defined {next_width}-byte data at {}", address_text(addr)),
                    false,
                );
            }
        } else if self.view.is_code() && code && plain(Key::U) {
            let addr = self.address;
            if Arc::make_mut(&mut self.document).analysis.undefine_at(addr) {
                self.graph = None;
                self.decompile_result.clear();
                self.decompile_job = None;
                self.dirty = true;
                self.notify(format!("Undefined item at {}", address_text(addr)), false);
            }
        } else if alt(Key::M) {
            if let Some(address) = self.selected_address() {
                self.toggle_bookmark(address);
            }
        } else if code && shift(Key::F9) {
            self.open_call_paths();
        } else if code && shift(Key::F4) {
            self.set_view(View::Names);
        } else if shift(Key::F7) {
            self.set_view(if code { View::File } else { View::Firmware });
        } else if shift(Key::F12) {
            self.set_view(View::Strings);
        } else if plain(Key::Escape) || alt(Key::ArrowLeft) {
            self.browse_history(false);
        } else if control(Key::Enter) || command(Key::Enter) || alt(Key::ArrowRight) {
            self.browse_history(true);
        } else if code && plain(Key::F5) {
            self.show_pseudocode(ctx, true);
        } else if self.view.is_code() && plain(Key::Space) {
            self.set_graph_mode(self.view != View::Flow);
        } else if self.view == View::Pseudocode && plain(Key::Tab) {
            self.set_view(self.preferred_code(self.address));
        } else if self.view.is_code() && plain(Key::Tab) {
            self.show_pseudocode(ctx, false);
        } else if self.view.is_code() && plain(Key::Enter) {
            self.follow_operand();
        }
    }

    fn file_drop(&mut self, ctx: &Context) {
        let dropped = ctx.input(|input| {
            input
                .raw
                .dropped_files
                .iter()
                .find_map(|file| file.path.clone())
        });
        if let Some(path) = dropped {
            self.open_document(ctx, path);
        }
    }

    fn tick_capture(&mut self, ctx: &Context) {
        let Some(capture) = &mut self.capture else {
            return;
        };
        let pixels = ctx.input(|input| {
            input.events.iter().find_map(|event| match event {
                egui::Event::Screenshot { image, .. } => Some(Arc::clone(image)),
                _ => None,
            })
        });
        let result = if let Some(image) = pixels {
            let [width, height] = image.size;
            let pixels: Vec<u8> = image
                .pixels
                .iter()
                .flat_map(|pixel| pixel.to_array())
                .collect();
            Some(
                image::save_buffer_with_format(
                    &capture.path,
                    &pixels,
                    width as u32,
                    height as u32,
                    image::ColorType::Rgba8,
                    image::ImageFormat::Png,
                )
                .map_err(|error| format!("Could not save {}. {error}", capture.path.display())),
            )
        } else if capture
            .requested
            .is_some_and(|instant| instant.elapsed() > Duration::from_secs(10))
        {
            Some(Err("The renderer did not return a screenshot.".into()))
        } else {
            None
        };
        if let Some(result) = result {
            *capture.outcome.lock().expect("screenshot result lock") = Some(result);
            ctx.send_viewport_cmd(egui::ViewportCommand::Close);
        } else {
            capture.frames += 1;
            if capture.frames >= 120 && capture.requested.is_none() {
                ctx.send_viewport_cmd(egui::ViewportCommand::Screenshot(Default::default()));
                capture.requested = Some(Instant::now());
            }
            ctx.request_repaint_after(Duration::from_millis(12));
        }
    }

    fn draw_desktop(&mut self, ctx: &Context) {
        let document = Arc::clone(&self.document);
        self.command_bar(ctx, &document);
        self.navigation_band(ctx, &document);
        self.status_bar(ctx, &document.analysis);
        self.output_pane(ctx);
        if !document.image_only() && !matches!(self.view, View::Firmware | View::Contents) {
            egui::SidePanel::left("functions")
                .default_width(235.0)
                .width_range(205.0..=340.0)
                .frame(surface(palette().nav))
                .show(ctx, |ui| self.functions(ui, &document.analysis));
        }
        if self.view.has_inspector() && self.inspector_visible(ctx) {
            egui::SidePanel::right("inspector")
                .default_width(254.0)
                .width_range(220.0..=350.0)
                .frame(surface(palette().header))
                .show(ctx, |ui| self.inspector(ui, &document.analysis));
        }
        egui::CentralPanel::default()
            .frame(egui::Frame::NONE.fill(palette().canvas))
            .show(ctx, |ui| {
                if self.workstation.split_view
                    && !document.image_only()
                    && (self.view.is_code() || self.view == View::Pseudocode)
                {
                    let half = (ui.available_width() * 0.5).max(240.0);
                    egui::SidePanel::left("split-assembly")
                        .resizable(true)
                        .default_width(half)
                        .show_inside(ui, |ui| {
                            if self.graph_mode {
                                self.control_flow(ui, &document.analysis);
                            } else {
                                self.disassembly(ui, &document.analysis);
                            }
                        });
                    egui::CentralPanel::default().show_inside(ui, |ui| {
                        self.prepare_pseudocode(ctx, false);
                        self.pseudocode(ui, &document.analysis);
                    });
                } else {
                    self.workspace(ui, &document);
                }
            });

        self.raw_window(ctx);
        self.firmware_mapping_window(ctx);
        self.call_paths_window(ctx);
        self.comparison_window(ctx);
        self.capabilities_window(ctx);
        self.assistant_window(ctx);
        self.patch_manager_window(ctx);
        self.security_forensics_window(ctx);
        self.types_editor_window(ctx);
        self.emulation_taint_window(ctx);
        self.script_console_window(ctx);
        self.bindiff_window(ctx);
        self.firmware_forensics_window(ctx);
        self.live_debugger_window(ctx);
        self.m16_panel_window(ctx);
        self.search_window(ctx);
        self.workspace_dialog(ctx);
    }
}

impl eframe::App for Zeus {
    fn clear_color(&self, _: &egui::Visuals) -> [f32; 4] {
        palette().canvas.to_normalized_gamma_f32()
    }

    fn update(&mut self, ctx: &Context, _frame: &mut eframe::Frame) {
        self.poll_jobs();
        self.keyboard(ctx);
        if self.capture.is_none()
            && self.dirty
            && ctx.input(|input| input.viewport().close_requested())
        {
            ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
            if self.confirm_departure("Save the current project before closing Hand of Zeus?") {
                self.dirty = false;
                ctx.send_viewport_cmd(egui::ViewportCommand::Close);
            }
        }

        self.draw_desktop(ctx);
        if let Some((offset, bytes)) = self.workstation.pending_hex_patch.take() {
            self.apply_hex_patch_at(offset, bytes);
            ctx.request_repaint();
        }
        self.tick_capture(ctx);
    }
}

fn open_project(path: PathBuf, stage: &mut dyn FnMut(&'static str)) -> OpenResult {
    let (document, project) = Document::open_project(&path, stage)?;
    Ok(Opened {
        document,
        project: Some((path, project)),
    })
}

fn initial() -> Result<(Opened, Option<PathBuf>), String> {
    let mut args = env::args_os().skip(1);
    let mut screenshot = None;
    let mut input = None;
    let mut firmware = None;
    while let Some(arg) = args.next() {
        if arg == "--screenshot" && screenshot.is_none() {
            screenshot = Some(PathBuf::from(
                args.next().ok_or("Give --screenshot a PNG path.")?,
            ));
        } else if arg == "--firmware" && firmware.is_none() {
            firmware = Some(FirmwareMapping::Image);
        } else if arg.to_string_lossy().starts_with('-') || input.is_some() {
            return Err(
                "Usage: zeus [--screenshot FILE.png] [--firmware] [FILE | PROJECT.zeus.json]"
                    .into(),
            );
        } else {
            input = Some(PathBuf::from(arg));
        }
    }
    let opened = match input {
        Some(path) if firmware.is_none() && is_project(&path) => open_project(path, &mut |_| {})?,
        Some(path) => Opened {
            document: Document::open(path, None, None, firmware)?,
            project: None,
        },
        None => Opened {
            document: if firmware.is_some() {
                Document::firmware_sample(FirmwareMapping::Image)?
            } else {
                Document::sample()?
            },
            project: None,
        },
    };
    Ok((opened, screenshot))
}

pub fn run() -> ExitCode {
    let (opened, screenshot) = match initial() {
        Ok(value) => value,
        Err(error) => {
            eprintln!("{error}");
            return ExitCode::FAILURE;
        }
    };
    let capture_mode = screenshot.is_some();
    let outcome = ScreenshotResult::default();
    let capture = screenshot.map(|path| Capture {
        path,
        outcome: Arc::clone(&outcome),
        frames: 0,
        requested: None,
    });
    let mut viewport = egui::ViewportBuilder::default()
        .with_inner_size([1350.0, 820.0])
        .with_min_inner_size([930.0, 590.0])
        .with_active(!capture_mode)
        .with_icon(icon::window())
        .with_app_id("zeus.binary.workspace");
    if cfg!(target_os = "windows") && capture_mode {
        viewport = viewport.with_window_level(egui::WindowLevel::AlwaysOnBottom);
    }
    let mut options = eframe::NativeOptions {
        viewport,
        ..Default::default()
    };
    #[cfg(target_os = "macos")]
    if capture_mode {
        use winit::platform::macos::EventLoopBuilderExtMacOS;
        options.event_loop_builder = Some(Box::new(|builder| {
            builder.with_activate_ignoring_other_apps(false);
        }));
    }
    if let Err(error) = eframe::run_native(
        APP_NAME,
        options,
        Box::new(move |cc| {
            #[cfg(target_os = "macos")]
            icon::set_dock_icon();
            Ok(Box::new(Zeus::new(&cc.egui_ctx, opened, capture)))
        }),
    ) {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    if capture_mode {
        let capture_result = outcome.lock().expect("screenshot result lock").take();
        match capture_result {
            Some(Ok(())) => {}
            Some(Err(error)) => {
                eprintln!("{error}");
                return ExitCode::FAILURE;
            }
            None => {
                eprintln!("{APP_NAME} closed before the screenshot was saved.");
                return ExitCode::FAILURE;
            }
        }
    }
    ExitCode::SUCCESS
}

fn address_text(address: u64) -> String {
    if address >= 0x1_0000_0000 {
        format!("0x{address:010X}")
    } else {
        format!("0x{address:08X}")
    }
}

fn shortcut(ctx: &Context, modifiers: Modifiers, key: Key) -> bool {
    ctx.input_mut(|input| {
        let before = input.events.len();
        input.events.retain(|event| {
            !matches!(
                event,
                egui::Event::Key { key: pressed, pressed: true, modifiers: held, .. }
                    if *pressed == key && held.matches_exact(modifiers)
            )
        });
        input.events.len() < before
    })
}

fn body_size(size: u64) -> String {
    if size < 1024 {
        format!("{size} B")
    } else if size < 1024 * 1024 {
        format!("{:.1} KiB", size as f64 / 1024.0)
    } else {
        format!("{:.1} MiB", size as f64 / (1024.0 * 1024.0))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn desktop_frame(context: &Context, app: &mut Zeus, events: Vec<egui::Event>) {
        let input = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::Pos2::ZERO,
                egui::vec2(1350.0, 820.0),
            )),
            events,
            ..Default::default()
        };
        let _ = context.run(input, |ctx| {
            app.keyboard(ctx);
            app.draw_desktop(ctx);
        });
    }

    fn key_event(key: Key, modifiers: Modifiers) -> egui::Event {
        egui::Event::Key {
            key,
            physical_key: Some(key),
            pressed: true,
            repeat: false,
            modifiers,
        }
    }

    #[test]
    fn desktop_opens_supported_bytecode_in_contents_and_jumps_to_file_bytes() {
        let folder = tempfile::tempdir().unwrap();
        let path = folder.path().join("sample.wasm");
        std::fs::write(&path, b"\0asm\x01\0\0\0\0\x05\x04name").unwrap();
        let document = Document::open(path, None, None, None).unwrap();
        let offset = document.artifact.as_ref().unwrap().entries[0]
            .file_offset
            .unwrap();
        let context = Context::default();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        assert_eq!(app.view, View::Contents);
        assert!(!View::Firmware.available(&app.document));
        desktop_frame(&context, &mut app, vec![]);
        app.view_file_offset(offset);
        assert_eq!(app.view, View::Hex);
        assert_eq!(app.hex_offset, 8);
        desktop_frame(&context, &mut app, vec![]);
    }

    #[test]
    fn desktop_shortcuts_follow_operands_and_restore_locations() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let destination = document.analysis.by_name("_normalize_sample").unwrap();
        let initial_address = document.start_address();
        let caller = document.analysis.incoming(destination)[0].from;
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.set_graph_mode(true);
        assert_eq!(app.view, View::Flow);
        desktop_frame(&context, &mut app, vec![]);

        let pressed = |key| vec![key_event(key, Modifiers::NONE)];
        desktop_frame(&context, &mut app, pressed(Key::Space));
        assert_eq!(app.view, View::Disassembly);
        assert_eq!(app.address, initial_address);

        desktop_frame(&context, &mut app, pressed(Key::G));
        assert!(matches!(
            app.workspace_dialog,
            Some(WorkspaceDialog::Jump { .. })
        ));
        desktop_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("normalize".into())],
        );
        desktop_frame(&context, &mut app, pressed(Key::Enter));
        assert!(app.workspace_dialog.is_none());
        assert_eq!(app.address, destination);

        desktop_frame(&context, &mut app, pressed(Key::Escape));
        assert_eq!(app.address, initial_address);
        desktop_frame(
            &context,
            &mut app,
            vec![key_event(Key::Enter, Modifiers::CTRL)],
        );
        assert_eq!(app.address, destination);

        app.jump(caller, Some(View::Disassembly));
        desktop_frame(&context, &mut app, pressed(Key::X));
        assert!(matches!(
            app.workspace_dialog,
            Some(WorkspaceDialog::References { address, .. }) if address == destination
        ));
        desktop_frame(&context, &mut app, pressed(Key::Enter));
        assert_eq!(app.address, caller);
        desktop_frame(&context, &mut app, pressed(Key::Enter));
        assert_eq!(app.address, destination);

        desktop_frame(&context, &mut app, pressed(Key::N));
        assert!(matches!(
            app.workspace_dialog,
            Some(WorkspaceDialog::Annotate { address, field: AnnotationField::Name, .. })
                if address == destination
        ));
        desktop_frame(
            &context,
            &mut app,
            vec![egui::Event::Text("normalize_reading".into())],
        );
        desktop_frame(&context, &mut app, pressed(Key::Enter));
        assert!(app.workspace_dialog.is_none());
        assert!(app.dirty);
        assert_eq!(app.resolve_address("normalize_reading"), Some(destination));
    }

    #[test]
    fn filter_focus_keeps_typing_separate_from_location_shortcuts() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.set_graph_mode(true);
        desktop_frame(
            &context,
            &mut app,
            vec![key_event(Key::F, Modifiers::COMMAND)],
        );
        desktop_frame(
            &context,
            &mut app,
            vec![
                key_event(Key::G, Modifiers::NONE),
                egui::Event::Text("g".into()),
                key_event(Key::Space, Modifiers::NONE),
                egui::Event::Text(" ".into()),
            ],
        );
        assert!(app.workspace_dialog.is_none());
        assert_eq!(app.view, View::Flow);
        assert_eq!(app.function_filter, "g ");
        desktop_frame(
            &context,
            &mut app,
            vec![key_event(Key::Escape, Modifiers::NONE)],
        );
        desktop_frame(&context, &mut app, vec![key_event(Key::G, Modifiers::NONE)]);
        assert!(matches!(
            app.workspace_dialog,
            Some(WorkspaceDialog::Jump { .. })
        ));
    }

    #[test]
    fn workspace_search_follows_notes_and_original_file_offsets() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let address = document.analysis.by_name("_normalize_sample").unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.annotations.entry(address).or_default().note = "Calibration reference".into();
        let search = |app: &mut Zeus, query: &str| {
            desktop_frame(&context, app, vec![key_event(Key::K, Modifiers::COMMAND)]);
            assert!(app.search.is_some());
            desktop_frame(&context, app, vec![egui::Event::Text(query.into())]);
            desktop_frame(&context, app, vec![key_event(Key::Enter, Modifiers::NONE)]);
            assert!(app.search.is_none());
        };
        search(&mut app, "CALIBRATION REFERENCE");
        assert_eq!(app.address, address);
        assert_eq!(app.view, View::Pseudocode);

        let offset = 0x18;
        assert!(app.document.analysis.layout.address_at(offset).is_none());
        search(&mut app, "offset 0x18");
        assert_eq!(app.view, View::Hex);
        assert_eq!(app.hex_offset, offset);
        assert_eq!(app.selected_address(), None);
    }

    #[test]
    fn failed_file_change_keeps_the_open_project_and_notes() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.toggle_bookmark(app.address);
        let original = Arc::clone(&app.document);
        let (tx, updates) = mpsc::channel();
        app.pending = Some(PendingOpen {
            title: "Another file".into(),
            stage: "read_file",
            updates,
        });
        tx.send(OpenUpdate::Stage("map_file")).unwrap();
        app.poll_jobs();
        assert_eq!(app.pending.as_ref().unwrap().stage, "map_file");

        tx.send(OpenUpdate::Complete(Box::new(Err(
            "Could not map file".into()
        ))))
        .unwrap();
        app.poll_jobs();
        assert!(app.pending.is_none());
        assert!(Arc::ptr_eq(&app.document, &original));
        assert!(app.dirty);
        assert!(app.annotations[&app.address].bookmarked);
        assert!(app.show_output);
    }

    #[test]
    fn pseudocode_shortcut_generates_locally_and_follows_function_selection() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let entry = document.start_address();
        let next = document.analysis.by_name("_normalize_sample").unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        assert_eq!(app.view, View::Pseudocode);
        app.set_graph_mode(true);
        desktop_frame(
            &context,
            &mut app,
            vec![key_event(Key::F5, Modifiers::NONE)],
        );
        assert_eq!(app.view, View::Pseudocode);

        let (address, result) = app.decompile_job.take().expect("decompiler started");
        assert_eq!(address, entry);
        let code = result
            .recv_timeout(Duration::from_secs(2))
            .unwrap()
            .unwrap();
        assert!(code.text("summarize").contains("_normalize_sample("));

        app.jump(next, None);
        desktop_frame(&context, &mut app, vec![]);
        assert_eq!(app.view, View::Pseudocode);
        assert_eq!(
            app.decompile_job.as_ref().map(|(address, _)| *address),
            Some(next)
        );
    }

    #[test]
    fn opens_a_saved_project_with_sample_annotations() {
        let sample = Document::sample().unwrap();
        let address = sample.start_address();
        let annotation = Annotation {
            label: "readings".into(),
            note: "Averages the samples".into(),
            bookmarked: true,
        };
        let file = tempfile::tempdir().unwrap();
        let path = file.path().join("sample.zeus.json");
        let mut project = Project {
            version: 1,
            binary: None,
            sample: None,
            sha256: sample.analysis.hash,
            slice: 0,
            raw: None,
            firmware: None,
            banks: Vec::new(),
            address,
            annotations: BTreeMap::from([(address, annotation.clone())]),
        };
        project::save(&path, &project).unwrap();
        let loaded = open_project(path.clone(), &mut |_| {})
            .unwrap()
            .project
            .unwrap()
            .1;
        assert_eq!(loaded.address, address);
        assert_eq!(loaded.annotations[&address], annotation);
        project.sha256 = "changed".into();
        project::save(&path, &project).unwrap();
        assert!(open_project(path, &mut |_| {}).is_err());
    }

    #[test]
    fn desktop_restores_assistant_findings_for_a_remapped_sample() {
        let sample = Document::sample().unwrap();
        let image = sample
            .remap(FirmwareMapping::Image, None, &mut |_| {})
            .unwrap();
        let notes = BTreeMap::from([(
            16,
            Annotation {
                label: "Header bytes".into(),
                note: "Checked against the original file.".into(),
                bookmarked: true,
            },
        )]);
        let temp = tempfile::tempdir().unwrap();
        let path = temp.path().join("findings.zeus.json");
        project::save_new(&path, &image.project(16, notes.clone())).unwrap();

        let context = Context::default();
        let opened = open_project(path, &mut |_| {}).unwrap();
        let mut app = Zeus::new(&context, opened, None);
        desktop_frame(&context, &mut app, vec![]);
        assert_eq!(app.view, View::Firmware);
        assert_eq!(app.address, 16);
        assert_eq!(app.document.analysis.hash, sample.analysis.hash);
        assert_eq!(app.annotations, notes);
    }

    #[test]
    fn desktop_jump_decodes_a_late_window_in_a_large_raw_mapping() {
        use std::io::{Seek, SeekFrom, Write};

        let mut file = tempfile::NamedTempFile::new().unwrap();
        let offset = 17 * 1024 * 1024;
        file.write_all(&[0xc3]).unwrap();
        file.seek(SeekFrom::Start(offset)).unwrap();
        file.write_all(&[0x31, 0xc0, 0xc3]).unwrap();
        let base = 0x1000;
        let document = Document::open(
            file.path().to_owned(),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base,
                endian: None,
            }),
            None,
        )
        .unwrap();
        let late = base + offset;
        assert!(document.analysis.is_on_demand());
        assert!(document.analysis.instruction_index(late).is_none());

        let context = Context::default();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.jump(late, None);
        desktop_frame(&context, &mut app, vec![]);
        let analysis = &app.document.analysis;
        let row = &analysis.instructions[analysis.instruction_index(late).unwrap()];
        assert_eq!(row.mnemonic, "xor");
        assert_eq!(
            analysis.layout.file_offset(row.address),
            Some(offset as usize)
        );
        assert_eq!(app.view, View::Disassembly);
    }

    #[test]
    fn firmware_open_map_navigation_and_projects_preserve_original_offsets() {
        let temp = tempfile::tempdir().unwrap();
        let image = temp.path().join("sensor.img");
        let sample = firmware::sample(zeus_analysis::document::DEMO).unwrap();
        std::fs::write(&image, &sample).unwrap();
        let document = Document::open(image, None, None, None).unwrap();
        let firmware = document.firmware.as_ref().unwrap();
        let fingerprint = document.analysis.hash.clone();
        let executable = firmware
            .report
            .regions
            .last()
            .unwrap()
            .sized_range()
            .unwrap();
        let native = document
            .remap(
                FirmwareMapping::Native {
                    offset: executable.start,
                    length: executable.len(),
                },
                None,
                &mut |_| {},
            )
            .unwrap();
        let address = native.analysis.by_name("_summarize_readings").unwrap();
        let offset = native.analysis.layout.file_offset(address).unwrap();
        assert!(executable.contains(&offset));
        assert_eq!(native.analysis.layout.address_at(offset), Some(address));
        assert_eq!(native.analysis.hash, fingerprint);
        let code = decompiler::decompile(&native.analysis, address).unwrap();
        assert_eq!(
            native.analysis.layout.file_offset(code.lines[0].address),
            Some(offset)
        );

        let hint = &firmware.report.regions[1];
        let firmware::Kind::CortexM(cortex) = hint.kind else {
            panic!("Expected a Cortex-M hint")
        };
        let range = hint.range().unwrap();
        let raw = FirmwareMapping::Raw {
            offset: range.start,
            length: range.len(),
            options: RawOptions {
                architecture: Architecture::Thumb,
                base: cortex.base,
                endian: None,
            },
            code_start: cortex.code_start,
            entry: cortex.reset,
        };
        let mapped = document.remap(raw, None, &mut |_| {}).unwrap();
        let reset = mapped.start_address();
        assert_eq!(reset, 0x0800_0080);
        assert_eq!(mapped.analysis.layout.file_offset(reset), Some(0x2080));
        assert_eq!(mapped.analysis.instructions[0].mnemonic, "movs");
        assert_eq!(mapped.analysis.instructions[0].address, reset);
        assert_eq!(
            decompiler::decompile(&mapped.analysis, reset)
                .unwrap()
                .lines[0]
                .address,
            reset
        );

        let path = temp.path().join("sensor.zeus.json");
        let project = Project {
            version: 1,
            binary: Some(PathBuf::from("sensor.img")),
            sample: None,
            sha256: fingerprint,
            slice: 0,
            raw: None,
            firmware: Some(raw),
            banks: Vec::new(),
            address: reset,
            annotations: BTreeMap::new(),
        };
        project::save(&path, &project).unwrap();
        let reopened = open_project(path, &mut |_| {}).unwrap();
        assert_eq!(
            reopened.document.analysis.layout.file_offset(reset),
            Some(0x2080)
        );

        let ctx = Context::default();
        let mut app = Zeus::new(&ctx, reopened, None);
        assert!(app.view.is_code());
        app.set_view(View::Firmware);
        desktop_frame(&ctx, &mut app, vec![]);
        app.view_file_offset(0x8000);
        desktop_frame(&ctx, &mut app, vec![]);
        assert_eq!(app.hex_offset, 0x8000);
        assert_eq!(app.view, View::Hex);
        app.browse_history(false);
        assert_eq!(app.view, View::Firmware);
        app.browse_history(true);
        assert_eq!(app.hex_offset, 0x8000);
    }

    #[test]
    fn zeusdb_persists_patches_and_types_across_reopen() {
        let temp = tempfile::tempdir().unwrap();
        let db_path = temp.path().join("workspace.zeusdb");
        let context = Context::default();
        let document = Document::sample().unwrap();
        let main_addr = document.analysis.by_name("_main").unwrap();
        let main_off = document.analysis.layout.file_offset(main_addr).unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.patches
            .record(
                &app.document.analysis.bytes,
                main_off,
                Some(main_addr),
                vec![0x1f, 0x20, 0x03, 0xd5],
                "nop main",
            )
            .unwrap();
        app.workstation
            .type_library
            .load_c_header("struct Frame { uint32_t tag; uint64_t val; };")
            .unwrap();
        app.project_path = Some(db_path.clone());
        assert!(app.save_project(false));
        assert!(!app.dirty);

        let reopened = open_project(db_path.clone(), &mut |_| {}).unwrap();
        let mut restored = Zeus::new(&context, reopened, None);
        assert_eq!(restored.patches.active_count(), 1);
        assert_eq!(restored.patches.patches()[0].description, "nop main");
        assert!(restored.workstation.type_library.get("Frame").is_some());
        let db = ZeusDb::open(&db_path).unwrap();
        let initial = db.get_kv(project::TYPE_LIBRARY_KEY).unwrap().unwrap();
        let mut remote = restored.workstation.type_library.clone();
        remote
            .load_c_header("int external_type_edit(int value);")
            .unwrap();
        let updated = serde_json::to_string(&remote).unwrap();
        assert!(
            db.compare_exchange_kv(project::TYPE_LIBRARY_KEY, Some(&initial), &updated)
                .unwrap()
        );
        restored.refresh_saved_types().unwrap();
        assert_eq!(restored.workstation.type_library, remote);

        restored
            .workstation
            .type_library
            .load_c_header("int local_type_edit(int value);")
            .unwrap();
        remote
            .load_c_header("int another_edit(int value);")
            .unwrap();
        let later = serde_json::to_string(&remote).unwrap();
        assert!(
            db.compare_exchange_kv(project::TYPE_LIBRARY_KEY, Some(&updated), &later)
                .unwrap()
        );
        assert!(restored.refresh_saved_types().is_err());
        assert!(restored.save_project_types(&db, &db_path).is_err());
        assert_eq!(db.get_kv(project::TYPE_LIBRARY_KEY).unwrap(), Some(later));
    }

    #[test]
    fn undo_redo_restores_annotations_and_patches() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let main_addr = document.analysis.by_name("_main").unwrap();
        let main_off = document.analysis.layout.file_offset(main_addr).unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.toggle_bookmark(main_addr);
        assert!(app.annotations[&main_addr].bookmarked);
        app.undo();
        assert!(!app.annotations.contains_key(&main_addr));
        app.redo();
        assert!(app.annotations[&main_addr].bookmarked);

        app.patches
            .record(
                &app.document.analysis.bytes,
                main_off,
                Some(main_addr),
                vec![0x1f, 0x20, 0x03, 0xd5],
                "nop",
            )
            .unwrap();
        let patch = app.patches.patches()[0].clone();
        app.undo_stack.push(UndoAction::AddPatch { patch });
        assert_eq!(app.patches.active_count(), 1);
        app.undo();
        assert_eq!(app.patches.active_count(), 0);
        app.redo();
        assert_eq!(app.patches.active_count(), 1);
    }

    #[test]
    fn dark_theme_switches_palette_colors() {
        let context = Context::default();
        configure_theme(&context, false);
        assert_eq!(palette().canvas, LIGHT.canvas);
        configure_theme(&context, true);
        assert_eq!(palette().canvas, DARK.canvas);
        assert_ne!(DARK.canvas, LIGHT.canvas);
        configure_theme(&context, false);
    }

    #[test]
    fn workstation_panels_cfg_zoom_and_trace_overlay_render_cleanly() {
        let context = Context::default();
        let document = Document::sample().unwrap();
        let main_addr = document.analysis.by_name("_main").unwrap();
        let mut app = Zeus::new(
            &context,
            Opened {
                document,
                project: None,
            },
            None,
        );
        app.set_graph_mode(true);
        app.workstation.graph_zoom = 1.25;
        app.workstation.trace_overlay = Some(zeus_dynamic::TraceOverlay::from_trace(
            &app.document.analysis,
            &[zeus_dynamic::TraceStep {
                step: 1,
                address: main_addr,
            }],
            &[],
        ));
        app.workstation.show_emulation_panel = true;
        app.workstation.show_script_panel = true;
        app.workstation.show_bindiff_panel = true;
        app.workstation.show_firmware_forensics_panel = true;
        desktop_frame(&context, &mut app, vec![]);
        assert_eq!(app.workstation.graph_zoom, 1.25);
        assert!(app.workstation.trace_overlay.is_some());
    }
}
