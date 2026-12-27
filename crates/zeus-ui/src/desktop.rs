use super::*;
use eframe::egui::{
    Align2, Color32, Frame, Label, Margin, Rect, RichText, ScrollArea, Sense, Shape, Stroke, pos2,
    vec2,
};

impl Zeus {
    pub(super) fn command_bar(&mut self, ctx: &Context, document: &Document) {
        egui::TopBottomPanel::top("menu")
            .exact_height(42.0)
            .frame(bar_frame(palette().bar, 6))
            .show(ctx, |ui| self.main_menu(ui, ctx));
        let document_height = if !document.image_only() && document.analysis.layout.slices.len() > 1
        {
            76.0
        } else {
            64.0
        };
        egui::TopBottomPanel::top("document")
            .exact_height(document_height)
            .frame(bar_frame(palette().header, 8))
            .show(ctx, |ui| self.document_bar(ui, ctx, document));
        egui::TopBottomPanel::top("workspace-tabs")
            .exact_height(36.0)
            .frame(bar_frame(palette().bar, 5))
            .show(ctx, |ui| self.workspace_tabs(ui, ctx, document));
    }

    fn main_menu(&mut self, ui: &mut Ui, ctx: &Context) {
        ui.horizontal_centered(|ui| {
            wordmark(ui, &self.icon);
            ui.add_space(11.0);
            ui.separator();
            let toolbar_style = ui.style().clone();
            egui::MenuBar::new().ui(ui, |ui| {
                ui.menu_button("File", |ui| self.file_menu(ui, ctx));
                ui.menu_button("Edit", |ui| {
                    if menu_action(ui, "Undo", "Ctrl/⌘+Z", self.undo_stack.can_undo()) {
                        self.undo();
                    }
                    if menu_action(ui, "Redo", "Ctrl/⌘+Shift+Z", self.undo_stack.can_redo()) {
                        self.redo();
                    }
                    ui.separator();
                    if let Some(address) = self.selected_address() {
                        self.location_actions(ui, address);
                    } else {
                        small(ui, "Select a mapped address to add a note.");
                    }
                });
                ui.menu_button("Jump", |ui| self.jump_menu(ui));
                ui.menu_button("View", |ui| self.view_menu(ui, ctx));
                ui.menu_button("Analysis", |ui| {
                    if menu_action(
                        ui,
                        "Inspect file contents",
                        "",
                        self.document.artifact.is_some(),
                    ) {
                        self.set_view(View::Contents);
                    }
                    if menu_action(ui, "Compare files…", "", self.pending.is_none()) {
                        self.choose_comparison(ctx);
                    }
                    ui.separator();
                    if menu_action(ui, "Patch manager & assembler…", "", true) {
                        self.workstation.show_patch_manager = true;
                    }
                    if menu_action(ui, "Security, YARA-X & Hilbert forensics…", "", true) {
                        self.workstation.show_security_panel = true;
                    }
                    if menu_action(ui, "Types & C headers…", "", true) {
                        self.workstation.show_types_panel = true;
                    }
                    if menu_action(ui, "Inline Struct & Enum Editor…", "", true) {
                        if self.workstation.dock.enabled {
                            self.workstation
                                .dock
                                .focus_or_open_pane(dock::PaneKind::StructEditor);
                        } else {
                            self.workstation.struct_editor.show_window = true;
                        }
                    }
                    if menu_action(ui, "Export / Decode Bytes…", "Shift+E", true) {
                        self.open_export_bytes();
                    }
                    ui.separator();
                    if menu_action(
                        ui,
                        "Emulator, debug & taint…",
                        "",
                        !self.document.image_only(),
                    ) {
                        self.workstation.show_emulation_panel = true;
                    }
                    if menu_action(ui, "Live Debugger (GDB RSP & OS)…", "", true) {
                        self.workstation.live_debugger.open = true;
                    }
                    if menu_action(ui, "Script console (Rhai / Wasm)…", "", true) {
                        self.workstation.show_script_panel = true;
                    }
                    if menu_action(ui, "Structural binary diff (BinDiff)…", "", true) {
                        if self.workstation.dock.enabled {
                            self.workstation
                                .dock
                                .focus_or_open_pane(dock::PaneKind::BinDiff);
                        } else {
                            self.workstation.show_bindiff_panel = true;
                        }
                    }
                    if menu_action(ui, "Visual CRDT 3-Way Conflict Diff…", "", true) {
                        if self.workstation.dock.enabled {
                            self.workstation
                                .dock
                                .focus_or_open_pane(dock::PaneKind::CrdtDiff);
                        } else {
                            self.workstation.diff_view.show_crdt_window = true;
                        }
                    }
                    if menu_action(ui, "Firmware tree, DTB & SVD…", "", true) {
                        self.workstation.show_firmware_forensics_panel = true;
                    }
                    if menu_action(ui, "Collaboration, Plugins & Evidence…", "", true) {
                        self.workstation.show_collab_plugins_panel = true;
                    }
                });
                ui.menu_button("Help", |ui| {
                    if menu_action(ui, "Check for Updates…", "", true) {
                        self.open_update_dialog(ctx);
                    }
                    ui.separator();
                    if menu_action(ui, "AI access settings…", "", true) {
                        self.assistant_setup.get_or_insert_with(Default::default);
                    }
                    if menu_action(ui, "Capabilities", "", true) {
                        self.show_capabilities = true;
                    }
                });
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    ui.set_style(toolbar_style);
                    let available = self.pending.is_none();
                    if ui
                        .add_enabled_ui(available, |ui| primary(ui, "Open file…"))
                        .inner
                        .on_hover_text("Open an executable, macOS .app bundle, firmware image, or project (or drag & drop)")
                        .clicked()
                    {
                        self.choose_binary(ctx, false);
                    }
                    if ui
                        .add_enabled(
                            available,
                            egui::Button::new("Save project")
                                .selected(self.dirty)
                                .min_size(vec2(0.0, 33.0)),
                        )
                        .on_hover_text("Save names, notes, bookmarks, and the active mapping")
                        .clicked()
                    {
                        self.save_project(false);
                    }
                });
            });
        });
    }

    fn document_bar(&mut self, ui: &mut Ui, ctx: &Context, document: &Document) {
        ui.horizontal_centered(|ui| {
            document_badge(ui);
            let search_width = 274.0;
            let title_width = (ui.available_width() - search_width - 12.0).max(100.0);
            ui.allocate_ui_with_layout(
                vec2(title_width, 46.0),
                Layout::top_down(Align::Min),
                |ui| {
                    ui.set_width(title_width);
                    ui.spacing_mut().item_spacing.y = 3.0;
                    let title = if self.dirty {
                        format!("{} •", document.title)
                    } else {
                        document.title.clone()
                    };
                    ui.add(
                        Label::new(RichText::new(title).size(25.0).strong().color(palette().fg))
                            .truncate(),
                    )
                    .on_hover_text(document.path.as_deref().map_or_else(
                        || "Built-in sample".into(),
                        |path| path.display().to_string(),
                    ));
                    let layout = &document.analysis.layout;
                    let size = body_size(document.analysis.bytes.len() as u64);
                    let prefix = if document.path.is_none() {
                        "Built-in sample  ·  "
                    } else {
                        ""
                    };
                    if layout.slices.len() > 1 && !document.image_only() {
                        ui.horizontal(|ui| {
                            small(ui, format!("{prefix}{}  ·  {size}", layout.format));
                            self.slice_picker(ui, ctx, document);
                        });
                    } else if document.image_only() {
                        let format = document
                            .artifact
                            .as_ref()
                            .map_or(layout.format, |artifact| artifact.format);
                        small(ui, format!("{prefix}{format}  ·  {size}"));
                    } else {
                        let arch_sub = layout
                            .subtype
                            .as_deref()
                            .map(|s| format!(" ({s})"))
                            .unwrap_or_default();
                        small(
                            ui,
                            format!(
                                "{prefix}{}  ·  {}{arch_sub}  ·  {size}",
                                layout.format,
                                layout.architecture.label(),
                            ),
                        );
                    }
                },
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if search_button(ui, search_width).clicked() {
                    self.open_search();
                }
            });
        });
    }

    fn workspace_tabs(&mut self, ui: &mut Ui, ctx: &Context, document: &Document) {
        ui.horizontal_centered(|ui| {
            ui.spacing_mut().item_spacing.x = 5.0;
            if history_button(ui, false, self.history_position > 0).clicked() {
                self.browse_history(false);
            }
            if history_button(ui, true, self.history_position + 1 < self.history.len()).clicked() {
                self.browse_history(true);
            }
            ui.separator();
            for view in View::TABS
                .into_iter()
                .filter(|view| view.available(document))
            {
                let active = self.view == view || (view.is_code() && self.view.is_code());
                if tab(ui, view.label(), active).clicked() {
                    self.open_view(ctx, view);
                }
            }
            if !document.image_only() {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if self.view.has_inspector() {
                        let visible = self.inspector_visible(ctx);
                        if ui
                            .add(egui::Button::new("Inspector").selected(visible))
                            .on_hover_text(if visible {
                                "Hide inspector"
                            } else {
                                "Show inspector"
                            })
                            .clicked()
                        {
                            self.show_inspector = Some(!visible);
                        }
                    }
                    let dock_label = if self.workstation.dock.enabled {
                        format!("Dock: {}", self.workstation.dock.preset.label())
                    } else {
                        "Dock Presets".to_owned()
                    };
                    ui.menu_button(dock_label, |ui| {
                        for preset in dock::LayoutPreset::ALL {
                            if ui
                                .selectable_label(
                                    self.workstation.dock.enabled
                                        && self.workstation.dock.preset == preset,
                                    preset.label(),
                                )
                                .clicked()
                            {
                                self.workstation.dock.apply_preset(preset);
                                self.dirty = true;
                                ui.close();
                            }
                        }
                        ui.separator();
                        if ui
                            .button(if self.workstation.dock.enabled {
                                "Exit Docked Mode"
                            } else {
                                "Enable Docked Mode"
                            })
                            .clicked()
                        {
                            self.workstation.dock.enabled = !self.workstation.dock.enabled;
                            self.dirty = true;
                            ui.close();
                        }
                    });
                });
            }
        });
    }

    fn slice_picker(&mut self, ui: &mut Ui, ctx: &Context, document: &Document) {
        let layout = &document.analysis.layout;
        let selected_label = match layout.subtype.as_deref() {
            Some(sub) => format!("{} ({sub})", layout.architecture.label()),
            None => layout.architecture.label().to_owned(),
        };
        ui.add_enabled_ui(self.pending.is_none(), |ui| {
            egui::ComboBox::from_id_salt("architecture-slice")
                .selected_text(selected_label)
                .show_ui(ui, |ui| {
                    for (index, slice) in layout.slices.iter().enumerate() {
                        let arch_text = match slice.subtype.as_deref() {
                            Some(sub) => format!("{} ({sub})", slice.architecture.label()),
                            None => slice.architecture.label().to_owned(),
                        };
                        let label =
                            format!("{arch_text} · {}", body_size(slice.range.len() as u64));
                        if ui
                            .selectable_label(index == layout.slice_index, label)
                            .clicked()
                        {
                            self.switch_slice(ctx, index);
                        }
                    }
                });
        });
    }

    fn file_menu(&mut self, ui: &mut Ui, ctx: &Context) {
        let available = self.pending.is_none();
        if menu_action(ui, "Open file…", "Ctrl/⌘+O", available) {
            self.choose_binary(ctx, false);
        }
        if menu_action(ui, "Inspect firmware…", "Ctrl/⌘+Shift+O", available) {
            self.choose_firmware(ctx);
        }
        if menu_action(ui, "Open raw machine code…", "", available) {
            self.choose_binary(ctx, true);
        }
        if menu_action(ui, "Open project…", "", available) {
            self.choose_project(ctx);
        }
        if menu_action(
            ui,
            "Load PDB Symbols…",
            "",
            available && !self.document.image_only(),
        ) {
            self.load_pdb_dialog();
        }
        ui.separator();
        if menu_action(ui, "Save project", "Ctrl/⌘+S", available) {
            self.save_project(false);
        }
        if menu_action(ui, "Save project as…", "", available) {
            self.save_project(true);
        }
        ui.separator();
        if menu_action(ui, "Try binary sample", "", available) {
            self.open_sample(ctx, false);
        }
        if menu_action(ui, "Try firmware sample", "", available) {
            self.open_sample(ctx, true);
        }
    }

    fn jump_menu(&mut self, ui: &mut Ui) {
        let code = !self.document.image_only();
        if menu_action(
            ui,
            if code {
                "Jump to address or name…"
            } else {
                "Go to file offset…"
            },
            "G",
            true,
        ) {
            self.open_jump();
        }
        if menu_action(
            ui,
            "Follow operand",
            "Enter",
            self.selected_address()
                .and_then(|address| self.operand_target(address))
                .is_some(),
        ) {
            self.follow_operand();
        }
        if menu_action(
            ui,
            "Cross-references…",
            "X",
            code && self.selected_address().is_some(),
        ) && let Some(address) = self.selected_address()
        {
            self.open_references(address);
        }
        if menu_action(ui, "Direct call paths…", "Shift+F9", code) {
            self.open_call_paths();
        }
        ui.separator();
        if menu_action(ui, "Previous location", "Esc", self.history_position > 0) {
            self.browse_history(false);
        }
        if menu_action(
            ui,
            "Next location",
            "Ctrl+Enter",
            self.history_position + 1 < self.history.len(),
        ) {
            self.browse_history(true);
        }
    }

    fn view_menu(&mut self, ui: &mut Ui, ctx: &Context) {
        for view in View::TABS {
            if !view.available(&self.document) {
                continue;
            }
            let keys = match view {
                View::Pseudocode => "F5",
                View::Names => "Shift+F4",
                View::Strings => "Shift+F12",
                View::File => "Shift+F7",
                _ => "",
            };
            if menu_action(ui, view.label(), keys, true) {
                self.open_view(ctx, view);
            }
        }
        ui.separator();
        if menu_action(ui, "Toggle graph / linear", "Space", self.view.is_code()) {
            self.set_graph_mode(self.view != View::Flow);
        }
        if menu_action(
            ui,
            if self.workstation.split_view {
                "Single-pane view"
            } else {
                "Split Assembly + Pseudocode"
            },
            "",
            !self.document.image_only(),
        ) {
            self.workstation.split_view = !self.workstation.split_view;
        }
        if menu_action(
            ui,
            if self.workstation.use_ssa_decompiler {
                "Decompiler: Classic lifter"
            } else {
                "Decompiler: SSA structured (ZIR)"
            },
            "",
            !self.document.image_only(),
        ) {
            self.workstation.use_ssa_decompiler = !self.workstation.use_ssa_decompiler;
            self.decompile_result.clear();
        }
        ui.separator();
        if menu_action(
            ui,
            if self.workstation.dark_theme {
                "Light theme"
            } else {
                "Dark theme"
            },
            "",
            true,
        ) {
            self.workstation.dark_theme = !self.workstation.dark_theme;
            configure_theme(ctx, self.workstation.dark_theme);
        }
        ui.menu_button("Keymap preset", |ui| {
            for preset in KeymapPreset::ALL {
                if ui
                    .selectable_label(self.keymap == preset, preset.label())
                    .clicked()
                {
                    self.keymap = preset;
                    ui.close();
                }
            }
        });
        ui.separator();
        if self.view.has_inspector() {
            let visible = self.inspector_visible(ctx);
            if menu_action(
                ui,
                if visible {
                    "Hide inspector"
                } else {
                    "Show inspector"
                },
                "",
                true,
            ) {
                self.show_inspector = Some(!visible);
            }
        }
        let output = if self.show_output {
            "Hide activity"
        } else {
            "Show activity"
        };
        if menu_action(ui, output, "", true) {
            self.show_output = !self.show_output;
        }
    }

    pub(super) fn location_actions(&mut self, ui: &mut Ui, address: u64) {
        let mapped = self.document.analysis.layout.section(address).is_some();
        let editable = mapped && self.pending.is_none();
        if menu_action(ui, "Rename…", "N", editable) {
            self.open_annotation(address, AnnotationField::Name);
        }
        if menu_action(ui, "Edit note…", ":", editable) {
            self.open_annotation(address, AnnotationField::Comment);
        }
        if menu_action(ui, "Apply struct/type…", "Shift+D", editable) {
            self.open_struct_overlay(address);
        }
        let bookmarked = self
            .annotations
            .get(&address)
            .is_some_and(|entry| entry.bookmarked);
        if menu_action(
            ui,
            if bookmarked {
                "Remove bookmark"
            } else {
                "Bookmark"
            },
            "Alt+M",
            editable,
        ) {
            self.toggle_bookmark(address);
        }
        if menu_action(ui, "Copy address", "", mapped) {
            ui.ctx().copy_text(address_text(address));
        }
    }

    pub(super) fn status_bar(&mut self, ctx: &Context, analysis: &Analysis) {
        egui::TopBottomPanel::bottom("status")
            .exact_height(32.0)
            .frame(bar_frame(palette().bar, 3))
            .show(ctx, |ui| {
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    if ui
                        .add(egui::Button::new("Activity").selected(self.show_output))
                        .on_hover_text("Show or hide the analysis log")
                        .clicked()
                    {
                        self.show_output = !self.show_output;
                    }
                    if self.view == View::Hex {
                        mono(
                            ui,
                            format!("File offset 0x{:X}", self.hex_offset),
                            palette().accent,
                        );
                    } else if self.view != View::Overview
                        && self.view != View::Firmware
                        && self.document.image_only()
                    {
                        mono(
                            ui,
                            format!("File offset 0x{:X}", self.address),
                            palette().accent,
                        );
                    } else if self.view != View::Overview && self.view != View::Firmware {
                        mono(ui, address_text(self.address), palette().accent);
                        if let Some(section) = analysis.layout.section(self.address) {
                            small(ui, &section.name);
                        }
                        if let Some(offset) = analysis.layout.file_offset(self.address) {
                            small(ui, format!("Offset 0x{offset:X}"));
                        }
                    }
                    ui.with_layout(Layout::left_to_right(Align::Center), |ui| {
                        if let Some(pending) = &self.pending {
                            ui.spinner();
                            ui.add(
                                Label::new(
                                    RichText::new(format!(
                                        "{} · {}",
                                        stage_name(pending.stage),
                                        pending.title
                                    ))
                                    .color(palette().muted)
                                    .size(12.0),
                                )
                                .truncate(),
                            );
                        } else if self.firmware_ui.exporting() {
                            ui.spinner();
                            small(ui, "Saving region…");
                        } else if self.dirty {
                            status_indicator(ui, "Unsaved changes", palette().warm);
                        } else if let Some((message, true)) = self.output.back() {
                            ui.add(
                                Label::new(RichText::new(message).size(12.0).color(palette().warm))
                                    .truncate(),
                            )
                            .on_hover_text(message);
                        } else {
                            status_indicator(ui, "Ready", palette().teal);
                            if let Some((message, false)) = self.output.back() {
                                ui.separator();
                                ui.add(
                                    Label::new(
                                        RichText::new(message).size(12.0).color(palette().muted),
                                    )
                                    .truncate(),
                                )
                                .on_hover_text(message);
                            }
                        }
                    });
                });
            });
    }

    pub(super) fn output_pane(&mut self, ctx: &Context) {
        if !self.show_output {
            return;
        }
        egui::TopBottomPanel::bottom("output")
            .resizable(true)
            .default_height(105.0)
            .height_range(70.0..=300.0)
            .frame(surface(palette().nav))
            .show(ctx, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("Activity").strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .small_button("Hide")
                            .on_hover_text("Restore from the View menu")
                            .clicked()
                        {
                            self.show_output = false;
                        }
                        if ui.small_button("Clear").clicked() {
                            self.output.clear();
                        }
                    });
                });
                ui.separator();
                ScrollArea::vertical()
                    .stick_to_bottom(true)
                    .auto_shrink([false, false])
                    .show(ui, |ui| {
                        for (line, error) in &self.output {
                            mono(
                                ui,
                                line,
                                if *error {
                                    palette().warm
                                } else {
                                    palette().soft
                                },
                            );
                        }
                    });
            });
    }
}

fn wordmark(ui: &mut Ui, icon: &egui::TextureHandle) {
    ui.image((icon.id(), vec2(33.0, 33.0)));
    ui.label(
        RichText::new(APP_NAME)
            .size(18.0)
            .strong()
            .color(palette().fg),
    );
}

pub(super) fn menu_action(ui: &mut Ui, label: &str, keys: &str, enabled: bool) -> bool {
    if ui
        .add_enabled(enabled, egui::Button::new(label).shortcut_text(keys))
        .clicked()
    {
        ui.close();
        true
    } else {
        false
    }
}

fn bar_frame(fill: Color32, vertical: i8) -> Frame {
    Frame::NONE
        .fill(fill)
        .inner_margin(Margin::symmetric(18, vertical))
}

fn document_badge(ui: &mut Ui) {
    let (rect, _) = ui.allocate_exact_size(vec2(45.0, 45.0), Sense::hover());
    let p = ui.painter_at(rect);
    p.rect_filled(rect, 10, palette().selected);
    let point = |x, y| rect.min + vec2(x, y);
    let stroke = Stroke::new(1.5_f32, palette().accent);
    p.add(Shape::closed_line(
        vec![
            point(14.0, 11.0),
            point(25.0, 11.0),
            point(31.0, 17.0),
            point(31.0, 34.0),
            point(14.0, 34.0),
        ],
        stroke,
    ));
    p.add(Shape::line(
        vec![point(25.0, 11.0), point(25.0, 17.0), point(31.0, 17.0)],
        stroke,
    ));
    p.line_segment([point(18.0, 23.0), point(27.0, 23.0)], stroke);
    p.line_segment([point(18.0, 28.0), point(25.0, 28.0)], stroke);
}

fn history_button(ui: &mut Ui, forward: bool, enabled: bool) -> egui::Response {
    let text = if forward {
        "Next location (Alt+Right)"
    } else {
        "Previous location (Alt+Left)"
    };
    let response = ui.add_enabled(enabled, egui::Button::new("").min_size(vec2(30.0, 29.0)));
    response.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, enabled, text));
    let center = response.rect.center();
    let direction = if forward { 1.0 } else { -1.0 };
    let tip = center + vec2(direction * 4.0, 0.0);
    let p = ui.painter();
    let stroke = Stroke::new(
        1.4_f32,
        if enabled {
            palette().fg
        } else {
            palette().muted.gamma_multiply(0.48)
        },
    );
    p.line_segment([center - vec2(direction * 5.0, 0.0), tip], stroke);
    p.add(Shape::line(
        vec![center + vec2(0.0, -4.0), tip, center + vec2(0.0, 4.0)],
        stroke,
    ));
    response.on_hover_text(text)
}

fn search_button(ui: &mut Ui, width: f32) -> egui::Response {
    let response = ui.add(egui::Button::new("").min_size(vec2(width, 36.0)));
    response.widget_info(|| {
        egui::WidgetInfo::labeled(egui::WidgetType::Button, true, "Search workspace")
    });
    let rect = response.rect;
    let p = ui.painter_at(rect);
    let lens = pos2(rect.left() + 18.0, rect.center().y - 1.0);
    let stroke = Stroke::new(1.4_f32, palette().accent);
    p.circle_stroke(lens, 4.5, stroke);
    p.line_segment([lens + vec2(3.4, 3.4), lens + vec2(6.9, 6.9)], stroke);
    p.text(
        pos2(rect.left() + 34.0, rect.center().y),
        Align2::LEFT_CENTER,
        "Search workspace",
        egui::FontId::proportional(13.0),
        palette().soft,
    );
    let keys = Rect::from_center_size(pos2(rect.right() - 31.0, rect.center().y), vec2(44.0, 21.0));
    p.rect_filled(keys, 5, palette().nav);
    p.text(
        keys.center(),
        Align2::CENTER_CENTER,
        if cfg!(target_os = "macos") {
            "⌘ K"
        } else {
            "Ctrl K"
        },
        code_font(10.5),
        palette().muted,
    );
    response
}

fn status_indicator(ui: &mut Ui, text: &str, color: Color32) {
    let (dot, _) = ui.allocate_exact_size(vec2(7.0, 7.0), Sense::hover());
    ui.painter().circle_filled(dot.center(), 3.0, color);
    ui.label(RichText::new(text).size(12.0).color(color));
}

fn stage_name(stage: &str) -> &'static str {
    match stage {
        "read_project" => "Reading project",
        "load_sample" => "Loading sample",
        "read_file" => "Reading file",
        "map_file" => "Mapping file",
        "scan_firmware" => "Scanning regions",
        "index_contents" => "Indexing file contents",
        "decode_instructions" => "Decoding instructions",
        "index_code" => "Indexing code",
        "collect_strings" => "Finding strings",
        "fingerprint_file" => "Computing fingerprint",
        _ => "Analyzing file",
    }
}
