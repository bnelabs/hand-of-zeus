//! Power-user Workstation UI panels:
//! - Patch Manager & In-Place Pure-Rust Assembler
//! - Security, YARA-X, `.zsig` Signatures & 2D Hilbert Forensics Window
//! - C Header / Type Library Editor

use super::*;
use eframe::egui::{Align2, Color32, Rect, RichText, ScrollArea, TextEdit, pos2, vec2};
use zeus_analysis::{BinaryDiff, FlirtMatch, SignatureHit, YaraHit};
use zeus_dynamic::{EmuResult, EmulatedDebugSession, IntervalReport, TaintReport, TraceOverlay};
use zeus_firmware::{
    ByteClass, ExtractionTree, HilbertMap, SvdMap, TriageFinding, hilbert_map, triage_bytes,
};
use zeus_formats::patch_export;
use zeus_types::{TypeLibrary, compute_layout};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(super) enum CodeIlLevel {
    Disasm,
    Zir,
    Ssa,
    Hir,
    #[default]
    PseudoC,
}

impl CodeIlLevel {
    pub const ALL: [Self; 5] = [Self::Disasm, Self::Zir, Self::Ssa, Self::Hir, Self::PseudoC];

    pub fn label(self) -> &'static str {
        match self {
            Self::Disasm => "Disasm",
            Self::Zir => "ZIR",
            Self::Ssa => "SSA",
            Self::Hir => "HIR",
            Self::PseudoC => "Pseudo-C",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "disasm" | "asm" => Some(Self::Disasm),
            "zir" => Some(Self::Zir),
            "ssa" => Some(Self::Ssa),
            "hir" => Some(Self::Hir),
            "pseudo" | "pseudo_c" | "pseudoc" | "c" => Some(Self::PseudoC),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, Default)]
pub(super) struct IlStageLines {
    pub zir: Vec<(u64, String)>,
    pub ssa: Vec<(u64, String)>,
    pub hir: Vec<(u64, String)>,
}

#[derive(Clone, Debug)]
pub(super) struct TokenContextMenuState {
    pub fn_addr: u64,
    pub line_address: u64,
    pub token: decompiler::Token,
    pub pos: egui::Pos2,
}

pub(super) enum SyncJobOutcome {
    Synced {
        log: zeus_core::collab::CrdtLog,
        pushed: usize,
        pulled: usize,
    },
    Presence(Vec<zeus_core::collab::PeerPresence>),
    Error(String),
}

#[derive(Clone, Debug, serde::Deserialize)]
pub(super) struct HttpJsonSymbolEntry {
    pub name: String,
    pub address: String,
    #[serde(default)]
    pub comment: Option<String>,
}

pub(super) struct SymbolFetchOutcome {
    pub pdbs: Vec<PathBuf>,
    pub dwarfs: Vec<PathBuf>,
    pub json_symbols: Vec<HttpJsonSymbolEntry>,
    pub downloaded: usize,
    pub errors: Vec<String>,
}

pub(super) type IlStageReceiver = mpsc::Receiver<(Vec<decompiler::LocalVarInfo>, IlStageLines)>;

pub(super) struct WorkstationState {
    pub dark_theme: bool,
    pub split_view: bool,
    pub use_ssa_decompiler: bool,
    pub graph_zoom: f32,
    pub show_patch_manager: bool,
    pub show_security_panel: bool,
    pub show_types_panel: bool,
    pub show_emulation_panel: bool,
    pub show_script_panel: bool,
    pub show_bindiff_panel: bool,
    pub show_firmware_forensics_panel: bool,
    pub asm_input: String,
    pub patch_feedback: Option<String>,
    pub hex_patch_input: String,
    pub pending_hex_patch: Option<(usize, Vec<u8>)>,
    pub yara_custom_rule: String,
    pub yara_hits: Option<Result<Vec<YaraHit>, String>>,
    pub sig_hits: Option<Vec<SignatureHit>>,
    pub flirt_hits: Option<Result<Vec<FlirtMatch>, String>>,
    pub triage_hits: Option<Vec<TriageFinding>>,
    pub hilbert: Option<HilbertMap>,
    pub c_header_input: String,
    pub type_feedback: Option<String>,
    pub type_library: TypeLibrary,
    pub local_vars: BTreeMap<u64, BTreeMap<String, decompiler::LocalVarOverride>>,
    pub decompile_vars: BTreeMap<u64, Vec<decompiler::LocalVarInfo>>,
    pub decompile_vars_job: Option<(u64, IlStageReceiver)>,
    // Emulator, Taint & Trace Overlay
    pub emu_regs_input: String,
    pub emu_mem_input: String,
    pub emu_max_steps_input: String,
    pub emu_status: Option<String>,
    pub emu_result: Option<Result<EmuResult, String>>,
    pub emu_session: Option<EmulatedDebugSession>,
    pub taint_sources_input: String,
    pub taint_report: Option<Result<TaintReport, String>>,
    pub interval_report: Option<IntervalReport>,
    pub trace_overlay: Option<TraceOverlay>,
    pub overlay_trace_on_cfg: bool,
    // Rhai / Wasm Script Console
    pub script_source: String,
    pub script_output: Option<Result<String, String>>,
    pub wasm_output: Option<Result<String, String>>,
    // Structural BinDiff Viewer
    pub bindiff_other_title: Option<String>,
    pub bindiff_result: Option<Result<BinaryDiff, String>>,
    pub bindiff_job: Option<mpsc::Receiver<Result<BinaryDiff, String>>>,
    pub bindiff_filter: String,
    pub bindiff_selected: Option<usize>,
    // Firmware Extraction Tree, DTB->DTS & CMSIS-SVD
    pub extraction_tree: Option<ExtractionTree>,
    pub extraction_job: Option<mpsc::Receiver<ExtractionTree>>,
    pub dtb_offset_input: String,
    pub dts_output: Option<Result<String, String>>,
    pub svd_map: Option<Result<SvdMap, String>>,
    // M2: Live GDB RSP + Native OS Debugger
    pub live_debugger: debugger_panel::LiveDebuggerState,
    // Collaboration, Plugin UI Panels & Evidence Chains
    pub show_collab_plugins_panel: bool,
    pub collab_server_url: String,
    pub collab_token: String,
    pub collab_peer_id: String,
    pub collab_status: Option<String>,
    pub collab_log: Option<zeus_core::collab::CrdtLog>,
    pub collab_peers: Vec<zeus_core::collab::PeerPresence>,
    pub plugin_panels: Vec<zeus_script::PluginUiPanel>,
    pub evidence_chain: Option<zeus_core::evidence_chain::EvidenceChain>,
    // Signed Plugin Registry Inspector
    pub plugin_registry_dir: String,
    pub plugin_trusted_keys_path: String,
    pub plugin_install_path: String,
    pub plugin_registry_entries: Vec<zeus_script::InstalledPluginInfo>,
    pub plugin_registry_status: Option<String>,
    // Workstation (Dock, Struct Editor, Diff Views, Symbol Servers, TLS/OIDC)
    pub dock: dock::DockState,
    pub ecu_panel: ecu_panel::EcuPanelState,
    pub struct_editor: struct_editor::StructEditorState,
    pub diff_view: diff_view::DiffViewState,
    pub bindiff_other_analysis: Option<Arc<Analysis>>,
    pub sync_security: zeus_core::collab::SyncSecurityConfig,
    pub symbol_server_dirs: Vec<String>,
    pub new_symbol_dir_input: String,
    pub symbol_server_status: Option<String>,
    pub last_export_preview: Option<String>,
    // AST Provenance Overrides, Multi-IL, Async Sync & HTTP Symbol Server
    pub display_overrides: BTreeMap<u64, decompiler::DisplayOverrides>,
    pub code_il_level: CodeIlLevel,
    pub il_stage_cache: BTreeMap<u64, IlStageLines>,
    pub token_context_menu: Option<TokenContextMenuState>,
    pub sync_job: Option<mpsc::Receiver<SyncJobOutcome>>,
    pub symbol_scan_job: Option<mpsc::Receiver<SymbolFetchOutcome>>,
    pub symbol_server_urls: Vec<String>,
    pub new_symbol_url_input: String,
    pub symbol_cache_dir: String,
}

impl Default for WorkstationState {
    fn default() -> Self {
        Self {
            dark_theme: false,
            split_view: false,
            use_ssa_decompiler: true,
            graph_zoom: 1.0,
            show_patch_manager: false,
            show_security_panel: false,
            show_types_panel: false,
            show_emulation_panel: false,
            show_script_panel: false,
            show_bindiff_panel: false,
            show_firmware_forensics_panel: false,
            asm_input: String::new(),
            patch_feedback: None,
            hex_patch_input: String::new(),
            pending_hex_patch: None,
            yara_custom_rule: String::new(),
            yara_hits: None,
            sig_hits: None,
            flirt_hits: None,
            triage_hits: None,
            hilbert: None,
            c_header_input: String::new(),
            type_feedback: None,
            type_library: TypeLibrary::default(),
            local_vars: BTreeMap::new(),
            decompile_vars: BTreeMap::new(),
            decompile_vars_job: None,
            emu_regs_input: "x0=0x1000, x1=4".into(),
            emu_mem_input: String::new(),
            emu_max_steps_input: "20000".into(),
            emu_status: None,
            emu_result: None,
            emu_session: None,
            taint_sources_input: "x0=input, rdi=input".into(),
            taint_report: None,
            interval_report: None,
            trace_overlay: None,
            overlay_trace_on_cfg: true,
            script_source:
                "let fns = functions();\nprint(`Binary ${title()} (${arch()}): ${fns.len()} functions`);\nfns.len()"
                    .into(),
            script_output: None,
            wasm_output: None,
            bindiff_other_title: None,
            bindiff_result: None,
            bindiff_job: None,
            bindiff_filter: String::new(),
            bindiff_selected: None,
            extraction_tree: None,
            extraction_job: None,
            dtb_offset_input: "0".into(),
            dts_output: None,
            svd_map: None,
            live_debugger: debugger_panel::LiveDebuggerState::default(),
            show_collab_plugins_panel: false,
            collab_server_url: "http://127.0.0.1:23457".into(),
            collab_token: String::new(),
            collab_peer_id: "desktop".into(),
            collab_status: None,
            collab_log: None,
            collab_peers: Vec::new(),
            plugin_panels: Vec::new(),
            evidence_chain: None,
            plugin_registry_dir: "plugins".into(),
            plugin_trusted_keys_path: "plugins/TRUSTED_KEYS.toml".into(),
            plugin_install_path: String::new(),
            plugin_registry_entries: Vec::new(),
            plugin_registry_status: None,
            dock: dock::DockState::default(),
            ecu_panel: ecu_panel::EcuPanelState::default(),
            struct_editor: struct_editor::StructEditorState::default(),
            diff_view: diff_view::DiffViewState::default(),
            bindiff_other_analysis: None,
            sync_security: zeus_core::collab::SyncSecurityConfig::default(),
            symbol_server_dirs: Vec::new(),
            new_symbol_dir_input: String::new(),
            symbol_server_status: None,
            last_export_preview: None,
            display_overrides: BTreeMap::new(),
            code_il_level: CodeIlLevel::PseudoC,
            il_stage_cache: BTreeMap::new(),
            token_context_menu: None,
            sync_job: None,
            symbol_scan_job: None,
            symbol_server_urls: Vec::new(),
            new_symbol_url_input: String::new(),
            symbol_cache_dir: std::env::temp_dir()
                .join("hoz-symbol-cache")
                .to_string_lossy()
                .into_owned(),
        }
    }
}

impl WorkstationState {
    pub(super) fn reset_document_caches(&mut self) {
        self.patch_feedback = None;
        self.hex_patch_input.clear();
        self.pending_hex_patch = None;
        self.yara_hits = None;
        self.sig_hits = None;
        self.flirt_hits = None;
        self.triage_hits = None;
        self.hilbert = None;
        self.emu_status = None;
        self.emu_result = None;
        self.emu_session = None;
        self.taint_report = None;
        self.interval_report = None;
        self.trace_overlay = None;
        self.decompile_vars.clear();
        self.decompile_vars_job = None;
        self.script_output = None;
        self.wasm_output = None;
        self.bindiff_other_title = None;
        self.bindiff_other_analysis = None;
        self.bindiff_result = None;
        self.bindiff_job = None;
        self.bindiff_selected = None;
        self.diff_view.conflict_cards.clear();
        self.diff_view.crdt_feedback = None;
        self.diff_view.cached_bindiff_index = None;
        self.diff_view.cached_block_diff.clear();
        self.diff_view.cached_graph_diff = diff_view::GraphDiffData::default();
        self.diff_view.cached_pseudocode_diff.clear();
        self.last_export_preview = None;
        self.display_overrides.clear();
        self.il_stage_cache.clear();
        self.token_context_menu = None;
        self.sync_job = None;
        self.symbol_scan_job = None;
        self.extraction_tree = None;
        self.extraction_job = None;
        self.dts_output = None;
        self.live_debugger.gdb_pc = None;
        self.live_debugger.gdb_mem_dump = None;
        self.live_debugger.native_mem_dump = None;
        self.collab_status = None;
        self.collab_log = None;
        self.collab_peers.clear();
        self.plugin_panels.clear();
        self.evidence_chain = None;
    }
}

impl Zeus {
    pub(super) fn patch_manager_window(&mut self, ctx: &Context) {
        if !self.workstation.show_patch_manager {
            return;
        }
        let mut open = self.workstation.show_patch_manager;
        let arch = self.document.analysis.layout.architecture;
        let selected_addr = self.address;
        let file_off = self.document.analysis.layout.file_offset(selected_addr);

        egui::Window::new("Patch Manager & Assembler")
            .open(&mut open)
            .default_width(540.0)
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Target:").strong());
                    mono(ui, address_text(selected_addr), palette().accent);
                    small(ui, arch.label());
                    if let Some(off) = file_off {
                        small(ui, format!("file offset 0x{off:X}"));
                    }
                });
                ui.add_space(4.0);
                ui.horizontal(|ui| {
                    ui.add(
                        TextEdit::singleline(&mut self.workstation.asm_input)
                            .hint_text("e.g. nop, ret, xor eax, eax, bl 0x1000004EC")
                            .desired_width(300.0),
                    );
                    if primary(ui, "Assemble & Patch").clicked() {
                        match zeus_arch::assemble_line(
                            arch,
                            selected_addr,
                            &self.workstation.asm_input,
                        ) {
                            Ok(bytes) => {
                                if let Some(off) = file_off {
                                    let desc =
                                        format!("asm: {}", self.workstation.asm_input.trim());
                                    match self.patches.record(
                                        &self.original_bytes,
                                        off,
                                        Some(selected_addr),
                                        bytes,
                                        desc,
                                    ) {
                                        Ok(id) => {
                                            if let Some(patch) =
                                                self.patches.patches().last().cloned()
                                            {
                                                self.undo_stack.push(
                                                    zeus_core::undo::UndoAction::AddPatch { patch },
                                                );
                                            }
                                            self.dirty = true;
                                            self.sync_live_patches();
                                            self.workstation.patch_feedback = Some(format!(
                                                "Recorded patch #{id} at {}.",
                                                address_text(selected_addr)
                                            ));
                                        }
                                        Err(e) => self.workstation.patch_feedback = Some(e),
                                    }
                                } else {
                                    self.workstation.patch_feedback =
                                        Some("Selected address is not file-backed.".into());
                                }
                            }
                            Err(e) => self.workstation.patch_feedback = Some(e),
                        }
                    }
                    if ui.button("NOP").clicked()
                        && let Some(off) = file_off
                        && let Some(nop) = zeus_arch::encode::nop_bytes(arch)
                        && let Ok(id) = self.patches.record(
                            &self.original_bytes,
                            off,
                            Some(selected_addr),
                            nop.to_vec(),
                            "nop",
                        )
                    {
                        if let Some(patch) = self.patches.patches().last().cloned() {
                            self.undo_stack
                                .push(zeus_core::undo::UndoAction::AddPatch { patch });
                        }
                        self.dirty = true;
                        self.sync_live_patches();
                        self.workstation.patch_feedback = Some(format!("Added NOP patch #{id}."));
                    }
                });
                if let Some(msg) = &self.workstation.patch_feedback {
                    small(ui, msg);
                }
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(format!("Active patches: {}", self.patches.active_count()))
                            .strong(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .add_enabled(
                                self.patches.active_count() > 0,
                                egui::Button::new("Export patched binary…"),
                            )
                            .clicked()
                            && let Some(dest) = rfd::FileDialog::new()
                                .set_title("Export patched binary")
                                .set_file_name(format!("{}.patched", self.document.title))
                                .save_file()
                        {
                            match patch_export::export_patched_source(
                                &dest,
                                &self.original_bytes,
                                &self.patches,
                            ) {
                                Ok(report) => {
                                    self.workstation.patch_feedback = Some(format!(
                                        "Exported {} bytes changed (SHA-256 {}…).",
                                        report.bytes_changed,
                                        &report.after_sha256[..12]
                                    ));
                                }
                                Err(e) => self.workstation.patch_feedback = Some(e),
                            }
                        }
                    });
                });
                ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    let mut toggle_id = None;
                    let mut remove_id = None;
                    for patch in self.patches.patches() {
                        ui.horizontal(|ui| {
                            let mut enabled = patch.enabled;
                            if ui.checkbox(&mut enabled, "").changed() {
                                toggle_id = Some((patch.id, enabled));
                            }
                            mono(
                                ui,
                                patch
                                    .address
                                    .map(address_text)
                                    .unwrap_or_else(|| format!("0x{:X}", patch.file_offset)),
                                palette().accent,
                            );
                            ui.label(&patch.description);
                            small(ui, format!("{} B", patch.len()));
                            if ui.small_button("Remove").clicked() {
                                remove_id = Some(patch.id);
                            }
                        });
                    }
                    if let Some((id, en)) = toggle_id {
                        self.patches.set_enabled(id, en);
                        self.undo_stack
                            .push(zeus_core::undo::UndoAction::TogglePatch {
                                id,
                                before: !en,
                                after: en,
                            });
                        self.dirty = true;
                        self.sync_live_patches();
                    }
                    if let Some(id) = remove_id
                        && let Some(patch) = self.patches.remove(id)
                    {
                        self.undo_stack
                            .push(zeus_core::undo::UndoAction::RemovePatch { patch });
                        self.dirty = true;
                        self.sync_live_patches();
                    }
                });
            });
        self.workstation.show_patch_manager = open;
    }

    pub(super) fn security_forensics_window(&mut self, ctx: &Context) {
        if !self.workstation.show_security_panel {
            return;
        }
        let mut open = self.workstation.show_security_panel;
        let mut jump_to: Option<u64> = None;
        let mut apply_flirt = false;
        let analysis = &self.document.analysis;

        egui::Window::new("Security, YARA-X, FLIRT & 2D Hilbert Forensics")
            .open(&mut open)
            .default_width(640.0)
            .show(ctx, |ui| {
                // Binary Fingerprint Summary
                let fp = &analysis.fingerprint;
                ui.horizontal_wrapped(|ui| {
                    ui.label(RichText::new("Languages:").strong());
                    ui.label(if fp.languages.is_empty() {
                        "Unknown".into()
                    } else {
                        fp.languages.join(", ")
                    });
                    ui.separator();
                    ui.label(RichText::new("Mitigations:").strong());
                    ui.label(if fp.mitigations.is_empty() {
                        "None detected".into()
                    } else {
                        fp.mitigations.join(", ")
                    });
                });
                ui.separator();

                ui.horizontal_wrapped(|ui| {
                    if primary(ui, "Run Built-in YARA-X").clicked() {
                        self.workstation.yara_hits = Some(analysis.scan_yara_builtin());
                    }
                    if ui.button("Scan .zsig Signatures").clicked() {
                        self.workstation.sig_hits = Some(analysis.scan_signatures_builtin());
                    }
                    if ui.button("Match FLIRT").clicked() {
                        let pats = zeus_analysis::builtin_flirt_patterns();
                        self.workstation.flirt_hits =
                            Some(Ok(zeus_analysis::match_flirt_patterns(analysis, &pats, 256)));
                    }
                    if ui.button("Load .pat…").clicked()
                        && let Some(path) = rfd::FileDialog::new()
                            .set_title("Open FLIRT .pat signature file")
                            .add_filter("FLIRT Pattern File", &["pat", "txt"])
                            .pick_file()
                    {
                        let res = std::fs::read_to_string(&path)
                            .map_err(|e| e.to_string())
                            .and_then(|src| zeus_analysis::parse_pat_file(&src))
                            .map(|pats| zeus_analysis::match_flirt_patterns(analysis, &pats, 512));
                        self.workstation.flirt_hits = Some(res);
                    }
                    if let Some(Ok(hits)) = &self.workstation.flirt_hits
                        && !hits.is_empty()
                        && ui.button("Apply Matched Names").clicked()
                    {
                        apply_flirt = true;
                    }
                    if ui.button("Firmware Secret Triage").clicked() {
                        self.workstation.triage_hits = Some(triage_bytes(&analysis.bytes, 128));
                    }
                    if ui.button("Render 2D Hilbert Map").clicked() {
                        self.workstation.hilbert = Some(hilbert_map(&analysis.bytes, 6));
                    }
                });
                ui.collapsing("Custom YARA-X rule", |ui| {
                    ui.add(
                        TextEdit::multiline(&mut self.workstation.yara_custom_rule)
                            .code_editor()
                            .desired_rows(3)
                            .desired_width(f32::INFINITY)
                            .hint_text("rule custom { strings: $a = \"secret\" condition: $a }"),
                    );
                    if ui.button("Run custom YARA-X rule").clicked() {
                        let rule = self.workstation.yara_custom_rule.trim();
                        if !rule.is_empty() {
                            self.workstation.yara_hits = Some(zeus_analysis::yara::scan_custom(
                                &analysis.bytes,
                                Some(&analysis.layout),
                                rule,
                            ));
                        }
                    }
                });

                if let Some(ref map) = self.workstation.hilbert {
                    ui.add_space(6.0);
                    ui.label(RichText::new("2D Hilbert Binary Map (Blue=Code/Data, Teal=ASCII, Orange=High Entropy, White=0xFF, Dark=0x00)").small());
                    let side_px = 192.0;
                    let (rect, _) = ui.allocate_exact_size(vec2(side_px, side_px), egui::Sense::hover());
                    let painter = ui.painter_at(rect);
                    let cell_px = side_px / map.side as f32;
                    for y in 0..map.side {
                        for x in 0..map.side {
                            let color = match map.cells[y * map.side + x] {
                                ByteClass::Zero => Color32::from_rgb(20, 22, 34),
                                ByteClass::AsciiText => palette().teal,
                                ByteClass::LowBinary => palette().blue,
                                ByteClass::HighEntropyOrBinary => palette().warm,
                                ByteClass::PaddingFF => Color32::from_rgb(235, 235, 242),
                            };
                            let min = pos2(rect.left() + x as f32 * cell_px, rect.top() + y as f32 * cell_px);
                            let max = pos2(min.x + cell_px + 0.5, min.y + cell_px + 0.5);
                            painter.rect_filled(Rect::from_min_max(min, max), 0, color);
                        }
                    }
                }

                ui.add_space(6.0);
                ScrollArea::vertical().max_height(220.0).show(ui, |ui| {
                    if let Some(Ok(hits)) = &self.workstation.yara_hits {
                        ui.label(RichText::new(format!("YARA-X Matches ({})", hits.len())).strong());
                        for hit in hits {
                            ui.label(format!(
                                "• {} [{}] ({} hits)",
                                hit.rule,
                                hit.tags.join(", "),
                                hit.occurrences.len()
                            ));
                        }
                    } else if let Some(Err(e)) = &self.workstation.yara_hits {
                        ui.label(RichText::new(e).color(palette().warm));
                    }

                    if let Some(sigs) = &self.workstation.sig_hits {
                        ui.separator();
                        ui.label(RichText::new(format!(".zsig Matches ({})", sigs.len())).strong());
                        for s in sigs.iter().take(32) {
                            ui.label(format!("• {} ({}) @ offset 0x{:X}", s.name, s.category, s.file_offset));
                        }
                    }

                    if let Some(flirt_res) = &self.workstation.flirt_hits {
                        ui.separator();
                        match flirt_res {
                            Ok(hits) => {
                                ui.label(
                                    RichText::new(format!("FLIRT Matches ({})", hits.len()))
                                        .strong(),
                                );
                                for hit in hits.iter().take(64) {
                                    ui.horizontal(|ui| {
                                        if ui
                                            .small_button(format!("0x{:X}", hit.address))
                                            .clicked()
                                        {
                                            jump_to = Some(hit.address);
                                        }
                                        let crc_tag =
                                            if hit.crc_verified { " [CRC16]" } else { "" };
                                        mono(
                                            ui,
                                            format!(
                                                "{} -> {}{crc_tag}",
                                                hit.function_name, hit.matched_symbol
                                            ),
                                            palette().teal,
                                        );
                                    });
                                }
                            }
                            Err(e) => {
                                ui.label(RichText::new(e).color(palette().warm));
                            }
                        }
                    }

                    if let Some(findings) = &self.workstation.triage_hits {
                        ui.separator();
                        ui.label(RichText::new(format!("Triage Findings ({})", findings.len())).strong());
                        for f in findings.iter().take(32) {
                            ui.label(format!(
                                "• [{}] {} @ 0x{:X}: {}",
                                f.severity, f.category, f.offset, f.excerpt
                            ));
                        }
                    }
                });
            });
        self.workstation.show_security_panel = open;
        if apply_flirt && let Some(Ok(hits)) = self.workstation.flirt_hits.clone() {
            let renamed = Arc::make_mut(&mut self.document)
                .analysis
                .apply_flirt_names(&hits);
            if renamed > 0 {
                self.dirty = true;
                self.decompile_result.clear();
                self.decompile_job = None;
                self.notify(format!("Applied {renamed} FLIRT symbol names."), false);
            }
        }
        if let Some(addr) = jump_to {
            self.jump(addr, None);
        }
    }

    pub(super) fn types_editor_window(&mut self, ctx: &Context) {
        if !self.workstation.show_types_panel {
            return;
        }
        let mut open = self.workstation.show_types_panel;
        let ptr_bytes = u64::from(self.document.analysis.layout.bits / 8).max(4);

        egui::Window::new("Types & C Header Library")
            .open(&mut open)
            .default_width(540.0)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.label("Paste C structs, enums, typedefs, or function prototypes:");
                ui.add(
                    TextEdit::multiline(&mut self.workstation.c_header_input)
                        .code_editor()
                        .desired_rows(6)
                        .desired_width(f32::INFINITY)
                        .hint_text("struct Packet { uint32_t id; const char *data; };"),
                );
                ui.horizontal(|ui| {
                    if primary(ui, "Parse & Load C Header").clicked() {
                        match self
                            .workstation
                            .type_library
                            .load_c_header(&self.workstation.c_header_input)
                        {
                            Ok(n) => {
                                self.workstation.type_feedback =
                                    Some(format!("Loaded {n} type/function definitions."));
                                self.dirty = true;
                                self.decompile_result.clear();
                            }
                            Err(e) => self.workstation.type_feedback = Some(e),
                        }
                    }
                    if let Some(msg) = &self.workstation.type_feedback {
                        small(ui, msg);
                    }
                });
                ui.separator();
                ScrollArea::vertical().max_height(200.0).show(ui, |ui| {
                    for (name, ty) in &self.workstation.type_library.definitions {
                        let size_info =
                            compute_layout(ty, &self.workstation.type_library, ptr_bytes)
                                .map(|l| {
                                    format!(
                                        "size {} B, align {} B ({} fields)",
                                        l.size,
                                        l.align,
                                        l.fields.len()
                                    )
                                })
                                .unwrap_or_else(|e| e);
                        ui.label(format!("• {name} — {size_info}"));
                    }
                    for (fname, sig) in &self.workstation.type_library.functions {
                        ui.label(format!("• fn {fname}({} params)", sig.params.len()));
                    }
                });
            });
        self.workstation.show_types_panel = open;
    }
}
