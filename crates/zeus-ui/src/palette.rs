#![forbid(unsafe_code)]
//! Scored fuzzy Command, Function, Symbol, String, Plugin & Layout Palette (`Ctrl+K` / `Cmd+K`).

use super::*;
use crate::dialogs::choose_row;
use crate::dock::{LayoutPreset, PaneKind};
use eframe::egui::{
    Align2, Button, FontId, Modal, RichText, ScrollArea, Stroke, TextEdit, pos2, vec2,
};
use std::collections::HashMap;

#[derive(Clone, Debug)]
pub struct IndexedItem {
    pub label: String,
    pub lower: String,
    pub detail: &'static str,
    pub kind: &'static str,
    pub address: u64,
    pub view: Option<View>,
    pub base_bonus: i32,
}

#[derive(Clone, Debug, Default)]
pub struct PaletteIndex {
    pub doc_hash: String,
    pub fn_count: usize,
    pub ann_count: usize,
    pub entries: Vec<IndexedItem>,
    pub trigrams: HashMap<[u8; 3], Vec<u32>>,
}

impl PaletteIndex {
    pub fn build_from_items(doc_hash: &str, entries: Vec<IndexedItem>) -> Self {
        let mut trigrams: HashMap<[u8; 3], Vec<u32>> = HashMap::new();
        for (idx, item) in entries.iter().enumerate() {
            let bytes = item.lower.as_bytes();
            if bytes.len() < 3 {
                continue;
            }
            let id = idx as u32;
            for w in bytes.windows(3) {
                let key = [w[0], w[1], w[2]];
                let list = trigrams.entry(key).or_default();
                if list.last().copied() != Some(id) {
                    list.push(id);
                }
            }
        }
        Self {
            doc_hash: doc_hash.to_owned(),
            fn_count: entries.len(),
            ann_count: 0,
            entries,
            trigrams,
        }
    }

    pub fn ensure_for_document(
        &mut self,
        analysis: &Analysis,
        annotations: &BTreeMap<u64, Annotation>,
    ) {
        if self.doc_hash == analysis.hash
            && self.fn_count == analysis.functions.len()
            && self.ann_count == annotations.len()
        {
            return;
        }
        let mut entries = Vec::with_capacity(
            analysis.functions.len() + analysis.strings.len() + annotations.len() + 64,
        );
        for f in &analysis.functions {
            let label = annotations
                .get(&f.start)
                .map(|a| a.label.as_str())
                .filter(|s| !s.is_empty())
                .or_else(|| analysis.display_name(f.start))
                .unwrap_or(&f.name);
            entries.push(IndexedItem {
                label: label.to_owned(),
                lower: label.to_ascii_lowercase(),
                detail: f.source,
                kind: "Function",
                address: f.start,
                view: None,
                base_bonus: 400,
            });
        }
        for (address, original) in analysis.named_addresses() {
            if analysis.layout.section(address).is_some()
                && analysis
                    .function(address)
                    .is_none_or(|function| function.start != address)
            {
                let label = annotations
                    .get(&address)
                    .map(|a| a.label.as_str())
                    .filter(|s| !s.is_empty())
                    .or_else(|| analysis.display_name(address))
                    .unwrap_or(original);
                entries.push(IndexedItem {
                    label: label.to_owned(),
                    lower: label.to_ascii_lowercase(),
                    detail: "",
                    kind: "Symbol",
                    address,
                    view: None,
                    base_bonus: 250,
                });
            }
        }
        for s in &analysis.strings {
            entries.push(IndexedItem {
                label: s.text.clone(),
                lower: s.text.to_ascii_lowercase(),
                detail: s.encoding,
                kind: "String",
                address: s.address,
                view: Some(View::Hex),
                base_bonus: 100,
            });
        }
        *self = Self::build_from_items(&analysis.hash, entries);
        self.fn_count = analysis.functions.len();
        self.ann_count = annotations.len();
    }

    pub fn query_top(&self, query: &str, per_kind: usize) -> Vec<(&IndexedItem, i32)> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return Vec::new();
        }
        let q_bytes = q.as_bytes();
        let candidates: Vec<u32> = if q_bytes.len() >= 3 {
            let mut lists: Vec<&[u32]> = q_bytes
                .windows(3)
                .filter_map(|w| self.trigrams.get(&[w[0], w[1], w[2]]).map(Vec::as_slice))
                .collect();
            lists.sort_by_key(|l| l.len());
            if lists.len() == q_bytes.len() - 2 && !lists.is_empty() {
                let mut acc: Vec<u32> = lists[0].to_vec();
                for list in &lists[1..] {
                    acc.retain(|id| list.binary_search(id).is_ok());
                    if acc.is_empty() {
                        break;
                    }
                }
                acc
            } else {
                Vec::new()
            }
        } else {
            Vec::new()
        };

        let mut per_kind_counts: HashMap<&'static str, usize> = HashMap::new();
        let mut scored: Vec<(&IndexedItem, i32)> = Vec::new();
        if !candidates.is_empty() {
            for id in candidates {
                let item = &self.entries[id as usize];
                if let Some(s) = fuzzy_score(&q, &item.label) {
                    scored.push((item, s + item.base_bonus));
                }
            }
        } else {
            let cap = if q_bytes.len() >= 3 { 8_000 } else { 4_000 };
            for item in self.entries.iter().take(cap) {
                if let Some(s) = fuzzy_score(&q, &item.label) {
                    scored.push((item, s + item.base_bonus));
                }
            }
        }
        scored.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.label.cmp(&b.0.label)));
        let mut out = Vec::new();
        for (item, score) in scored {
            let c = per_kind_counts.entry(item.kind).or_default();
            if *c < per_kind {
                *c += 1;
                out.push((item, score));
            }
        }
        out
    }
}

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Scope {
    #[default]
    All,
    Locations,
    Commands,
    Plugins,
}

#[derive(Clone)]
enum Action {
    OpenFile,
    OpenProject,
    OpenFirmware,
    OpenRaw,
    SaveProject,
    Compare,
    Sample(bool),
    Jump,
    References,
    CallPaths,
    EditNote,
    Bookmark,
    CheckUpdates,
    Assistant,
    View(View),
    Address(u64, Option<View>),
    Offset(usize),
    SetLayoutPreset(LayoutPreset),
    ToggleDockMode,
    OpenStructEditor,
    OpenCrdtDiff,
    OpenBinDiff,
    OpenExportBytes,
    OpenEcu,
    EcuSource(crate::ecu_panel::EcuSource),
    EcuUnits,
    EcuOverlay,
    EcuJump,
    ToggleTheme,
    Undo,
    Redo,
    RunSignedPlugin(String),
}

struct Match {
    title: String,
    detail: String,
    kind: &'static str,
    score: i32,
    action: Action,
}

#[derive(Default)]
pub(super) struct CommandPalette {
    pub(crate) query: String,
    scope: Scope,
    matches: Vec<Match>,
    selected: usize,
    focused: bool,
}

/// Scored fuzzy matcher supporting exact, prefix, substring, and subsequence + word-boundary bonus.
pub fn fuzzy_score(query: &str, candidate: &str) -> Option<i32> {
    let q = query.trim().to_ascii_lowercase();
    if q.is_empty() {
        return Some(0);
    }
    let c = candidate.to_ascii_lowercase();
    if c == q {
        return Some(10_000);
    }
    if let Some(pos) = c.find(&q) {
        let prefix_bonus = if pos == 0 { 1_000 } else { 0 };
        return Some(5_000 + prefix_bonus - (pos as i32 * 4) - (c.len() as i32 / 8));
    }

    let q_bytes = q.as_bytes();
    let c_bytes = c.as_bytes();
    let orig_bytes = candidate.as_bytes();
    let mut qi = 0usize;
    let mut score = 100i32;
    let mut prev_match: Option<usize> = None;

    for (ci, &cb) in c_bytes.iter().enumerate() {
        if qi < q_bytes.len() && cb == q_bytes[qi] {
            score += 30;
            if let Some(prev) = prev_match
                && prev + 1 == ci
            {
                score += 45;
            }
            if ci == 0
                || matches!(c_bytes[ci - 1], b'_' | b'-' | b' ' | b'/' | b':')
                || (orig_bytes[ci].is_ascii_uppercase() && !orig_bytes[ci - 1].is_ascii_uppercase())
            {
                score += 35;
            }
            prev_match = Some(ci);
            qi += 1;
        } else {
            score -= 1;
        }
    }
    (qi == q_bytes.len()).then_some(score)
}

impl Zeus {
    pub(super) fn open_search(&mut self) {
        self.palette_index
            .ensure_for_document(&self.document.analysis, &self.annotations);
        self.search = Some(CommandPalette::default());
    }

    pub(super) fn search_window(&mut self, ctx: &Context) {
        let Some(mut search) = self.search.take() else {
            return;
        };
        self.palette_index
            .ensure_for_document(&self.document.analysis, &self.annotations);
        let up = shortcut(ctx, Modifiers::NONE, Key::ArrowUp);
        let down = shortcut(ctx, Modifiers::NONE, Key::ArrowDown);
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let id = Id::new("workspace-search");
        let modal = Modal::new(id)
            .area(Modal::default_area(id).anchor(Align2::CENTER_TOP, vec2(0.0, 79.0)))
            .frame(card_frame(palette().card, 16))
            .show(ctx, |ui| {
                ui.set_width(620.0);
                ui.label(
                    RichText::new("Command & Symbol Palette")
                        .size(20.0)
                        .strong()
                        .color(palette().fg),
                );
                let input = ui.add(
                    TextEdit::singleline(&mut search.query)
                        .hint_text("Fuzzy search functions, symbols, strings, layouts, actions, plugins…")
                        .char_limit(300)
                        .min_size(vec2(0.0, 33.0))
                        .desired_width(f32::INFINITY),
                );
                let mut refresh = input.changed() || !search.focused;
                if !search.focused {
                    input.request_focus();
                    search.focused = true;
                }
                ui.horizontal(|ui| {
                    for (scope, label) in [
                        (Scope::All, "All"),
                        (Scope::Locations, "Locations"),
                        (Scope::Commands, "Commands"),
                        (Scope::Plugins, "Plugins"),
                    ] {
                        if tab(ui, label, search.scope == scope).clicked() && search.scope != scope
                        {
                            search.scope = scope;
                            refresh = true;
                            input.request_focus();
                        }
                    }
                });
                ui.separator();
                if refresh {
                    search.matches = self.search_matches(&search.query, search.scope);
                    search.selected = 0;
                }
                choose_row(&mut search.selected, search.matches.len(), up, down);
                let mut chosen = enter
                    .then(|| search.matches.get(search.selected).map(|item| item.action.clone()))
                    .flatten();
                if search.matches.is_empty() {
                    ui.add_space(8.0);
                    small(
                        ui,
                        if search.query.trim().is_empty() {
                            "Type a function, symbol, string, layout preset, plugin, or offset 0x40."
                        } else {
                            "No matches in this scope."
                        },
                    );
                    ui.add_space(8.0);
                } else {
                    let max_rows =
                        (((ctx.content_rect().height() - 280.0) / 45.0).floor() as usize)
                            .clamp(4, 8);
                    let height = (max_rows as f32) * 45.0;
                    ScrollArea::vertical()
                        .max_height(height)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (index, item) in search.matches.iter().enumerate() {
                                let selected = search.selected == index;
                                let row = result_row(ui, item, selected);
                                if selected && (up || down || refresh) {
                                    row.scroll_to_me(None);
                                }
                                if row.clicked() {
                                    chosen = Some(item.action.clone());
                                }
                            }
                        });
                }
                ui.separator();
                small(
                    ui,
                    "Up / Down  Move      Enter  Execute / Jump      Esc  Close",
                );
                chosen
            });
        if let Some(action) = modal.inner {
            ctx.memory_mut(|m| {
                if let Some(id) = m.focused() {
                    m.surrender_focus(id);
                }
            });
            self.activate_result(ctx, action);
        } else if !modal.should_close() {
            self.search = Some(search);
        } else {
            ctx.memory_mut(|m| {
                if let Some(id) = m.focused() {
                    m.surrender_focus(id);
                }
            });
        }
    }

    fn search_matches(&self, query: &str, scope: Scope) -> Vec<Match> {
        let trimmed = query.trim();
        let lower = trimmed.to_ascii_lowercase();
        let mut results = Vec::new();
        if !matches!(scope, Scope::Commands | Scope::Plugins) && !lower.is_empty() {
            self.content_matches(&lower, &mut results);
        }
        if !matches!(scope, Scope::Locations | Scope::Plugins) {
            let limit = if scope == Scope::All && lower.is_empty() {
                10
            } else {
                usize::MAX
            };
            results.extend(self.command_matches(&lower).into_iter().take(limit));
        }
        if matches!(scope, Scope::All | Scope::Plugins) {
            results.extend(self.plugin_matches(&lower));
        }
        if !lower.is_empty() {
            results.sort_by(|a, b| b.score.cmp(&a.score).then_with(|| a.title.cmp(&b.title)));
        }
        results.truncate(40);
        results
    }

    fn content_matches(&self, query: &str, results: &mut Vec<Match>) {
        const PER_KIND: usize = 12;
        let analysis = &self.document.analysis;
        if let Some(text) = query.strip_prefix("offset ") {
            if let Some(offset) = hexadecimal(text.trim())
                .and_then(|value| usize::try_from(value).ok())
                .filter(|&offset| offset < analysis.bytes.len())
            {
                results.push(Match {
                    title: format!("Open file offset 0x{offset:X}"),
                    detail: "View the original file bytes".into(),
                    kind: "Offset",
                    score: 20_000,
                    action: Action::Offset(offset),
                });
            }
        } else if let Some(address) = hexadecimal(query)
            && analysis.layout.section(address).is_some()
        {
            let mut m = location_match(
                &if self.document.image_only() {
                    format!("File offset 0x{address:X}")
                } else {
                    address_text(address)
                },
                "",
                if self.document.image_only() {
                    "Offset"
                } else {
                    "Address"
                },
                address,
                None,
                19_500,
            );
            m.score = 19_500;
            results.push(m);
        }

        for (item, score) in self.palette_index.query_top(query, PER_KIND) {
            results.push(location_match(
                &item.label,
                item.detail,
                item.kind,
                item.address,
                item.view,
                score,
            ));
        }

        let mut note_matches: Vec<Match> = self
            .annotations
            .iter()
            .filter_map(|(&address, annotation)| {
                let name = self
                    .name_at(analysis, address)
                    .unwrap_or(if annotation.bookmarked {
                        "Bookmarked location"
                    } else {
                        "Location note"
                    });
                let best = fuzzy_score(query, name)
                    .into_iter()
                    .chain(fuzzy_score(query, &annotation.note))
                    .max()?;
                (!annotation.is_empty() && analysis.layout.section(address).is_some()).then(|| {
                    location_match(name, &annotation.note, "Note", address, None, best + 350)
                })
            })
            .collect();
        note_matches.sort_by_key(|a| std::cmp::Reverse(a.score));
        results.extend(note_matches.into_iter().take(PER_KIND));
    }

    fn plugin_matches(&self, query: &str) -> Vec<Match> {
        let mut out = Vec::new();
        for entry in &self.workstation.plugin_registry_entries {
            if !entry.enabled || !entry.verified {
                continue;
            }
            let title = format!("Run plugin: {}", entry.name);
            let score = fuzzy_score(query, &title)
                .into_iter()
                .chain(fuzzy_score(query, &entry.name))
                .max();
            if let Some(s) = score {
                out.push(Match {
                    title,
                    detail: format!("v{} · signer={}", entry.version, entry.signer_id),
                    kind: "Plugin",
                    score: s + 200,
                    action: Action::RunSignedPlugin(entry.name.clone()),
                });
            }
        }
        out
    }

    fn command_matches(&self, query: &str) -> Vec<Match> {
        let code = !self.document.image_only();
        let idle = self.pending.is_none();
        let located = self.selected_address().is_some();
        let mut targets: Vec<(&str, &str, Action, bool)> = vec![
            (
                if code {
                    "Jump to address or name"
                } else {
                    "Go to file offset"
                },
                "G",
                Action::Jump,
                true,
            ),
            ("Save project", "Ctrl/⌘+S", Action::SaveProject, idle),
            (
                "Open Inline Struct & Enum Editor",
                "",
                Action::OpenStructEditor,
                true,
            ),
            (
                "Open Visual CRDT Conflict Diff",
                "",
                Action::OpenCrdtDiff,
                true,
            ),
            (
                "Open Structural Binary Diff (BinDiff)",
                "",
                Action::OpenBinDiff,
                true,
            ),
            (
                "Export / Decode Selected Bytes",
                "Shift+E",
                Action::OpenExportBytes,
                true,
            ),
            (
                "Toggle Dockable Split-Tree Workspace",
                "",
                Action::ToggleDockMode,
                code,
            ),
            (
                "Layout: Static Triage",
                "",
                Action::SetLayoutPreset(LayoutPreset::StaticTriage),
                code,
            ),
            (
                "Layout: Decompiler Focus",
                "",
                Action::SetLayoutPreset(LayoutPreset::DecompilerFocus),
                code,
            ),
            (
                "Layout: Live Debug + TTD",
                "",
                Action::SetLayoutPreset(LayoutPreset::LiveDebugTtd),
                code,
            ),
            (
                "Layout: Multiplayer Review",
                "",
                Action::SetLayoutPreset(LayoutPreset::MultiplayerReview),
                code,
            ),
            (
                "Layout: Automotive ECU",
                "",
                Action::SetLayoutPreset(LayoutPreset::AutomotiveEcu),
                code,
            ),
            ("Open ECU & Bus", "", Action::OpenEcu, code),
            (
                "Load ECU A2L",
                "",
                Action::EcuSource(crate::ecu_panel::EcuSource::A2l),
                code,
            ),
            (
                "Load ECU DBC",
                "",
                Action::EcuSource(crate::ecu_panel::EcuSource::Dbc),
                code,
            ),
            (
                "Load ECU LDF",
                "",
                Action::EcuSource(crate::ecu_panel::EcuSource::Ldf),
                code,
            ),
            (
                "Load ECU EDS",
                "",
                Action::EcuSource(crate::ecu_panel::EcuSource::Eds),
                code,
            ),
            (
                "Load ECU bus capture",
                "",
                Action::EcuSource(crate::ecu_panel::EcuSource::Capture),
                code,
            ),
            (
                "Toggle ECU raw / physical units",
                "",
                Action::EcuUnits,
                code,
            ),
            ("Toggle ECU OVC overlay", "", Action::EcuOverlay, code),
            (
                "Jump to ECU map reference or handler",
                "",
                Action::EcuJump,
                code,
            ),
            ("Toggle Dark / Light Theme", "", Action::ToggleTheme, true),
            ("Undo", "Ctrl/⌘+Z", Action::Undo, self.undo_stack.can_undo()),
            (
                "Redo",
                "Ctrl/⌘+Shift+Z",
                Action::Redo,
                self.undo_stack.can_redo(),
            ),
            (
                "Browse cross-references",
                "X",
                Action::References,
                code && located,
            ),
            (
                "Find direct call paths",
                "Shift+F9",
                Action::CallPaths,
                code,
            ),
            (
                "Edit a location note",
                ";",
                Action::EditNote,
                idle && located,
            ),
            (
                "Toggle bookmark",
                "Alt+M",
                Action::Bookmark,
                idle && located,
            ),
            ("Open file", "Ctrl/⌘+O", Action::OpenFile, idle),
            ("Open a saved project", "", Action::OpenProject, idle),
            (
                "Inspect a firmware image",
                "Ctrl/⌘+Shift+O",
                Action::OpenFirmware,
                idle,
            ),
            ("Check for Updates", "", Action::CheckUpdates, true),
            ("AI access settings", "", Action::Assistant, idle),
            ("Compare files", "", Action::Compare, idle),
            ("Open raw machine code", "", Action::OpenRaw, idle),
            ("Try the executable sample", "", Action::Sample(false), idle),
            ("Try the firmware sample", "", Action::Sample(true), idle),
        ];

        let mut commands: Vec<Match> = targets
            .drain(..)
            .filter_map(|(title, keys, action, enabled)| {
                if !enabled {
                    return None;
                }
                let score = fuzzy_score(query, title)?;
                Some(command(title.to_owned(), keys, action, score))
            })
            .collect();

        commands.extend(
            View::TABS
                .into_iter()
                .filter(|view| view.available(&self.document))
                .filter_map(|view| {
                    let title = format!("Show {}", view.label());
                    let score = fuzzy_score(query, &title)?;
                    let keys = match view {
                        View::Pseudocode => "F5",
                        View::Names => "Shift+F4",
                        View::File => "Shift+F7",
                        View::Strings => "Shift+F12",
                        _ => "",
                    };
                    Some(command(title, keys, Action::View(view), score))
                }),
        );
        commands
    }

    fn activate_result(&mut self, ctx: &Context, action: Action) {
        match action {
            Action::OpenFile => self.choose_binary(ctx, false),
            Action::OpenProject => self.choose_project(ctx),
            Action::OpenFirmware => self.choose_firmware(ctx),
            Action::OpenRaw => self.choose_binary(ctx, true),
            Action::SaveProject => {
                self.save_project(false);
            }
            Action::Compare => self.choose_comparison(ctx),
            Action::Sample(firmware) => self.open_sample(ctx, firmware),
            Action::Jump => self.open_jump(),
            Action::CallPaths => self.open_call_paths(),
            Action::CheckUpdates => self.open_update_dialog(ctx),
            Action::Assistant => {
                self.assistant_setup.get_or_insert_with(Default::default);
            }
            Action::View(view) => self.open_view(ctx, view),
            Action::Address(address, view) => self.jump(address, view),
            Action::Offset(offset) => self.view_file_offset(offset),
            Action::OpenEcu => self.open_ecu_panel(),
            Action::EcuSource(source) => {
                if let Err(error) = self.pick_ecu_source(source) {
                    self.notify(error, true);
                }
            }
            Action::EcuUnits => {
                self.open_ecu_panel();
                if let Err(error) = self.ecu_set_physical(!self.workstation.ecu_panel.physical) {
                    self.notify(error, true);
                }
            }
            Action::EcuOverlay => {
                self.open_ecu_panel();
                if let Err(error) = self.ecu_toggle_current_overlay() {
                    self.notify(error, true);
                }
            }
            Action::EcuJump => {
                if let Err(error) = self.ecu_jump_index(0) {
                    self.notify(error, true);
                }
            }
            Action::SetLayoutPreset(preset) => {
                self.workstation.dock.apply_preset(preset);
                self.dirty = true;
            }
            Action::ToggleDockMode => {
                self.workstation.dock.enabled = !self.workstation.dock.enabled;
                self.dirty = true;
            }
            Action::OpenStructEditor => {
                if self.workstation.dock.enabled {
                    self.workstation
                        .dock
                        .focus_or_open_pane(PaneKind::StructEditor);
                } else {
                    self.workstation.struct_editor.show_window = true;
                }
            }
            Action::OpenCrdtDiff => {
                if self.workstation.dock.enabled {
                    self.workstation.dock.focus_or_open_pane(PaneKind::CrdtDiff);
                } else {
                    self.workstation.diff_view.show_crdt_window = true;
                }
            }
            Action::OpenBinDiff => {
                if self.workstation.dock.enabled {
                    self.workstation.dock.focus_or_open_pane(PaneKind::BinDiff);
                } else {
                    self.workstation.show_bindiff_panel = true;
                }
            }
            Action::OpenExportBytes => self.open_export_bytes(),
            Action::ToggleTheme => {
                self.workstation.dark_theme = !self.workstation.dark_theme;
                configure_theme(ctx, self.workstation.dark_theme);
            }
            Action::Undo => self.undo(),
            Action::Redo => self.redo(),
            Action::RunSignedPlugin(name) => {
                self.run_registered_plugin_on_document(&name);
            }
            Action::References | Action::EditNote | Action::Bookmark => {
                if let Some(address) = self.selected_address() {
                    match action {
                        Action::References => self.open_references(address),
                        Action::EditNote => self.open_annotation(address, AnnotationField::Comment),
                        Action::Bookmark => self.toggle_bookmark(address),
                        _ => unreachable!("location command"),
                    }
                }
            }
        }
    }
}

fn hexadecimal(value: &str) -> Option<u64> {
    u64::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16).ok()
}

fn command(title: String, keys: &str, action: Action, score: i32) -> Match {
    Match {
        title,
        detail: keys.into(),
        kind: "Command",
        score,
        action,
    }
}

fn location_match(
    title: &str,
    detail: &str,
    kind: &'static str,
    address: u64,
    view: Option<View>,
    score: i32,
) -> Match {
    let detail = if detail.is_empty() {
        address_text(address)
    } else {
        format!("{}  ·  {}", address_text(address), preview(detail))
    };
    Match {
        title: preview(title),
        detail,
        kind,
        score,
        action: Action::Address(address, view),
    }
}

fn preview(value: &str) -> String {
    value
        .chars()
        .take(170)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn result_row(ui: &mut Ui, item: &Match, selected: bool) -> egui::Response {
    let response = ui.add(
        Button::new("")
            .min_size(vec2(ui.available_width(), 43.0))
            .selected(selected)
            .frame_when_inactive(selected)
            .stroke(Stroke::NONE),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            selected,
            format!("{} · {} · {}", item.title, item.kind, item.detail),
        )
    });
    let rect = response.rect;
    let clip = egui::Rect::from_min_max(rect.min, pos2(rect.right() - 83.0, rect.bottom()));
    let painter = ui.painter_at(rect);
    let text = painter.with_clip_rect(clip);
    let left = rect.left() + 10.0;
    text.text(
        pos2(
            left,
            if item.detail.is_empty() {
                rect.center().y
            } else {
                rect.top() + 13.0
            },
        ),
        Align2::LEFT_CENTER,
        &item.title,
        FontId::proportional(14.0),
        if selected {
            palette().accent
        } else {
            palette().fg
        },
    );
    if !item.detail.is_empty() {
        text.text(
            pos2(left, rect.bottom() - 11.0),
            Align2::LEFT_CENTER,
            &item.detail,
            code_font(10.5),
            palette().muted,
        );
    }
    painter.text(
        pos2(rect.right() - 10.0, rect.center().y),
        Align2::RIGHT_CENTER,
        item.kind,
        FontId::proportional(11.0),
        if selected {
            palette().accent
        } else {
            palette().muted
        },
    );
    if item.title.len() > 48 || item.detail.len() > 56 {
        response.on_hover_text(format!("{}\n{}", item.title, item.detail))
    } else {
        response
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn fuzzy_score_ranks_exact_prefix_substring_and_subsequence_properly() {
        let exact = fuzzy_score("parse_packet", "parse_packet").unwrap();
        let prefix = fuzzy_score("parse", "parse_packet").unwrap();
        let substr = fuzzy_score("packet", "parse_packet").unwrap();
        let subseq = fuzzy_score("ppkt", "parse_packet").unwrap();
        assert!(exact > prefix);
        assert!(prefix > substr);
        assert!(substr > subseq);
        assert!(fuzzy_score("zzz", "parse_packet").is_none());
    }

    #[test]
    fn palette_index_queries_100k_functions_rapidly() {
        let mut entries = Vec::with_capacity(100_000);
        for i in 0..100_000usize {
            let label = if i == 77_777 {
                "_calc_precedence_eval_token".to_owned()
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
        let index = PaletteIndex::build_from_items("bench100k", entries);
        let t0 = Instant::now();
        let hits = index.query_top("precedence_eval", 12);
        let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
        assert!(!hits.is_empty());
        assert_eq!(hits[0].0.label, "_calc_precedence_eval_token");
        assert!(
            elapsed_ms < 25.0,
            "100k palette trigram query took {elapsed_ms:.2} ms"
        );
    }
}
