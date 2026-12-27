use super::views::filter_match;
use super::*;
use eframe::egui::{Label, Modal, RichText, ScrollArea, TextEdit, TextStyle};
use std::collections::BTreeSet;
use zeus_analysis::{Reference, ReferenceKind};
use zeus_core::collab::MutationKind;
use zeus_core::undo::UndoAction;

#[derive(Clone, Copy)]
pub(super) enum AnnotationField {
    Name,
    Comment,
}

impl AnnotationField {
    fn title(self) -> &'static str {
        match self {
            Self::Name => "Rename address",
            Self::Comment => "Edit location note",
        }
    }

    fn value(self, annotation: &mut Annotation) -> &mut String {
        match self {
            Self::Name => &mut annotation.label,
            Self::Comment => &mut annotation.note,
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(super) enum XrefFilter {
    All,
    Calls,
    Branches,
    Data,
}

impl XrefFilter {
    fn label(self) -> &'static str {
        match self {
            Self::All => "All",
            Self::Calls => "Calls",
            Self::Branches => "Branches",
            Self::Data => "Data",
        }
    }

    fn matches(self, kind: ReferenceKind) -> bool {
        match self {
            Self::All => true,
            Self::Calls => matches!(kind, ReferenceKind::Call),
            Self::Branches => matches!(kind, ReferenceKind::Branch),
            Self::Data => matches!(kind, ReferenceKind::Data),
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ExportFormat {
    CArray,
    PythonBytes,
    Hex,
    Base64,
    XorPreview,
    Aes128Preview,
}

impl ExportFormat {
    const ALL: [Self; 6] = [
        Self::CArray,
        Self::PythonBytes,
        Self::Hex,
        Self::Base64,
        Self::XorPreview,
        Self::Aes128Preview,
    ];

    fn label(self) -> &'static str {
        match self {
            Self::CArray => "C Array",
            Self::PythonBytes => "Python Bytes",
            Self::Hex => "Hex",
            Self::Base64 => "Base64",
            Self::XorPreview => "XOR Preview",
            Self::Aes128Preview => "AES-128 ECB Preview",
        }
    }
}

pub(super) enum WorkspaceDialog {
    Jump {
        query: String,
        selected: usize,
        focus: bool,
    },
    References {
        address: u64,
        incoming: bool,
        filter: XrefFilter,
        selected: usize,
    },
    Annotate {
        address: u64,
        field: AnnotationField,
        text: String,
        focus: bool,
    },
    InlineRenameVar {
        func_addr: u64,
        var_id: String,
        current_name: String,
        text: String,
        focus: bool,
    },
    InlineRetypeVar {
        func_addr: u64,
        var_id: String,
        var_name: String,
        c_type: String,
        focus: bool,
        error: Option<String>,
    },
    ExportBytes {
        address: u64,
        file_offset: usize,
        length_text: String,
        format: ExportFormat,
        xor_key_hex: String,
        aes_key_hex: String,
        status: Option<String>,
    },
    EditPrototype {
        func_name: String,
        header: String,
        focus: bool,
        error: Option<String>,
    },
    LocalVars {
        func_addr: u64,
        func_name: String,
        rows: Vec<(String, String, String)>,
    },
    StructOverlay {
        address: u64,
        type_name: String,
        count: String,
        error: Option<String>,
        focus: bool,
    },
}

impl Zeus {
    pub(super) fn open_jump(&mut self) {
        self.workspace_dialog = Some(WorkspaceDialog::Jump {
            query: String::new(),
            selected: 0,
            focus: true,
        });
    }

    pub(super) fn open_references(&mut self, address: u64) {
        let target = self
            .view
            .is_code()
            .then(|| self.operand_target(address))
            .flatten()
            .unwrap_or(address);
        self.open_references_at(target, true);
    }

    pub(super) fn open_references_at(&mut self, address: u64, incoming: bool) {
        self.workspace_dialog = Some(WorkspaceDialog::References {
            address,
            incoming,
            filter: XrefFilter::All,
            selected: 0,
        });
    }

    pub(super) fn open_annotation(&mut self, address: u64, field: AnnotationField) {
        if self.pending.is_some() || self.document.analysis.layout.section(address).is_none() {
            return;
        }
        let text = self
            .annotations
            .get(&address)
            .map_or_else(String::new, |entry| match field {
                AnnotationField::Name => entry.label.clone(),
                AnnotationField::Comment => entry.note.clone(),
            });
        self.workspace_dialog = Some(WorkspaceDialog::Annotate {
            address,
            field,
            text,
            focus: true,
        });
    }

    pub(super) fn open_inline_rename_var(
        &mut self,
        func_addr: u64,
        var_id: String,
        current_name: String,
    ) {
        if self.pending.is_some() {
            return;
        }
        let prefill = self
            .workstation
            .local_vars
            .get(&func_addr)
            .and_then(|m| m.get(&var_id))
            .and_then(|ov| ov.name.clone())
            .unwrap_or_else(|| current_name.clone());
        self.workspace_dialog = Some(WorkspaceDialog::InlineRenameVar {
            func_addr,
            var_id,
            current_name,
            text: prefill,
            focus: true,
        });
    }

    pub(super) fn open_inline_retype_var(
        &mut self,
        func_addr: u64,
        var_id: String,
        var_name: String,
    ) {
        if self.pending.is_some() {
            return;
        }
        let prefill = self
            .workstation
            .local_vars
            .get(&func_addr)
            .and_then(|m| m.get(&var_id))
            .and_then(|ov| ov.c_type.clone())
            .or_else(|| {
                self.workstation
                    .decompile_vars
                    .get(&func_addr)
                    .and_then(|vars| vars.iter().find(|v| v.key == var_id))
                    .map(|v| v.c_type.clone())
            })
            .unwrap_or_else(|| "uint64_t".into());
        self.workspace_dialog = Some(WorkspaceDialog::InlineRetypeVar {
            func_addr,
            var_id,
            var_name,
            c_type: prefill,
            focus: true,
            error: None,
        });
    }

    pub(super) fn open_export_bytes(&mut self) {
        let addr = self.selected_address().unwrap_or(self.address);
        let file_offset = self
            .document
            .analysis
            .layout
            .file_offset(addr)
            .unwrap_or(self.hex_offset);
        self.workspace_dialog = Some(WorkspaceDialog::ExportBytes {
            address: addr,
            file_offset,
            length_text: "32".into(),
            format: ExportFormat::CArray,
            xor_key_hex: "5A".into(),
            aes_key_hex: "000102030405060708090a0b0c0d0e0f".into(),
            status: None,
        });
    }

    pub(super) fn open_prototype_editor(&mut self, func_name: String) {
        if self.pending.is_some() {
            return;
        }
        let header = format!("int {func_name}(void);");
        self.workspace_dialog = Some(WorkspaceDialog::EditPrototype {
            func_name,
            header,
            focus: true,
            error: None,
        });
    }

    pub(super) fn open_local_vars_editor(&mut self, func_addr: u64, func_name: String) {
        if self.pending.is_some() {
            return;
        }
        let ov_map = self.workstation.local_vars.get(&func_addr);
        let mut rows: Vec<(String, String, String)> = self
            .workstation
            .decompile_vars
            .get(&func_addr)
            .cloned()
            .unwrap_or_default()
            .into_iter()
            .map(|info| {
                let ov = ov_map.and_then(|m| m.get(&info.key));
                let name = ov
                    .and_then(|o| o.name.clone())
                    .unwrap_or_else(|| info.display_name.clone());
                let c_type = ov
                    .and_then(|o| o.c_type.clone())
                    .unwrap_or_else(|| info.c_type.clone());
                (info.key, name, c_type)
            })
            .collect();
        if rows.is_empty()
            && let Some(ov) = ov_map
        {
            for (k, v) in ov {
                rows.push((
                    k.clone(),
                    v.name.clone().unwrap_or_else(|| k.clone()),
                    v.c_type.clone().unwrap_or_else(|| "int64_t".into()),
                ));
            }
        }
        self.workspace_dialog = Some(WorkspaceDialog::LocalVars {
            func_addr,
            func_name,
            rows,
        });
    }

    pub(super) fn open_struct_overlay(&mut self, address: u64) {
        if self.pending.is_some() || self.document.analysis.layout.section(address).is_none() {
            return;
        }
        let (type_name, count) = self
            .document
            .analysis
            .struct_overlays
            .get(&address)
            .map(|ov| (ov.type_name.clone(), ov.count.to_string()))
            .unwrap_or_else(|| {
                let first = self
                    .workstation
                    .type_library
                    .definitions
                    .keys()
                    .next()
                    .cloned()
                    .unwrap_or_default();
                (first, "1".into())
            });
        self.workspace_dialog = Some(WorkspaceDialog::StructOverlay {
            address,
            type_name,
            count,
            error: None,
            focus: true,
        });
    }

    pub(super) fn workspace_dialog(&mut self, ctx: &Context) {
        let Some(mut dialog) = self.workspace_dialog.take() else {
            return;
        };
        let close = match &mut dialog {
            WorkspaceDialog::Jump {
                query,
                selected,
                focus,
            } => self.jump_dialog(ctx, query, selected, focus),
            WorkspaceDialog::References {
                address,
                incoming,
                filter,
                selected,
            } => self.references_dialog(ctx, *address, incoming, filter, selected),
            WorkspaceDialog::Annotate {
                address,
                field,
                text,
                focus,
            } => self.annotation_dialog(ctx, *address, *field, text, focus),
            WorkspaceDialog::InlineRenameVar {
                func_addr,
                var_id,
                current_name,
                text,
                focus,
            } => self.inline_rename_var_dialog(ctx, *func_addr, var_id, current_name, text, focus),
            WorkspaceDialog::InlineRetypeVar {
                func_addr,
                var_id,
                var_name,
                c_type,
                focus,
                error,
            } => self
                .inline_retype_var_dialog(ctx, *func_addr, var_id, var_name, c_type, focus, error),
            WorkspaceDialog::ExportBytes {
                address,
                file_offset,
                length_text,
                format,
                xor_key_hex,
                aes_key_hex,
                status,
            } => self.export_bytes_dialog(
                ctx,
                *address,
                *file_offset,
                length_text,
                format,
                xor_key_hex,
                aes_key_hex,
                status,
            ),
            WorkspaceDialog::EditPrototype {
                func_name,
                header,
                focus,
                error,
            } => self.prototype_dialog(ctx, func_name, header, focus, error),
            WorkspaceDialog::LocalVars {
                func_addr,
                func_name,
                rows,
            } => self.local_vars_dialog(ctx, *func_addr, func_name, rows),
            WorkspaceDialog::StructOverlay {
                address,
                type_name,
                count,
                error,
                focus,
            } => self.struct_overlay_dialog(ctx, *address, type_name, count, error, focus),
        };
        if !close {
            self.workspace_dialog = Some(dialog);
        } else {
            ctx.memory_mut(|m| {
                if let Some(id) = m.focused() {
                    m.surrender_focus(id);
                }
            });
        }
    }

    fn jump_dialog(
        &mut self,
        ctx: &Context,
        query: &mut String,
        selected: &mut usize,
        focus: &mut bool,
    ) -> bool {
        let up = shortcut(ctx, Modifiers::NONE, Key::ArrowUp);
        let down = shortcut(ctx, Modifiers::NONE, Key::ArrowDown);
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let analysis = &self.document.analysis;
        let image_only = self.document.image_only();
        let modal = Modal::new(Id::new("jump-dialog")).show(ctx, |ui| {
            ui.set_width(475.0);
            ui.heading(if image_only {
                "Go to file offset"
            } else {
                "Jump to address or name"
            });
            let input = ui.add(
                TextEdit::singleline(query)
                    .hint_text(if image_only {
                        "Hexadecimal offset or label"
                    } else {
                        "Hexadecimal address, function, or section"
                    })
                    .desired_width(f32::INFINITY),
            );
            if *focus {
                input.request_focus();
                *focus = false;
            }
            let matches = self.jump_matches(query);
            if input.changed() {
                *selected = 0;
            }
            choose_row(selected, matches.len(), up, down);
            if matches.is_empty() {
                small(
                    ui,
                    if image_only {
                        "No matching offset or label."
                    } else {
                        "No matching mapped address or name."
                    },
                );
            }
            let mut target = None;
            for (index, &address) in matches.iter().enumerate() {
                let label = self
                    .name_at(analysis, address)
                    .or_else(|| {
                        analysis
                            .layout
                            .section(address)
                            .map(|section| section.name.as_str())
                    })
                    .unwrap_or("Address");
                if dialog_row(ui, address, label, index == *selected).clicked() {
                    target = Some(address);
                }
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                if ui
                    .add_enabled(
                        !matches.is_empty(),
                        egui::Button::new("Jump").shortcut_text("Enter"),
                    )
                    .clicked()
                    || enter
                {
                    target = matches.get(*selected).copied();
                }
            });
            target
        });
        if let Some(address) = modal.inner {
            self.jump(address, None);
            true
        } else {
            modal.should_close()
        }
    }

    fn jump_matches(&self, query: &str) -> Vec<u64> {
        let analysis = &self.document.analysis;
        let filter = query.trim().to_ascii_lowercase();
        let annotations = self
            .annotations
            .iter()
            .filter(|(_, entry)| !entry.label.is_empty())
            .map(|(&address, entry)| (address, entry.label.as_str()));
        let functions = analysis
            .functions
            .iter()
            .map(|function| (function.start, function.name.as_str()));
        let sections = analysis
            .layout
            .sections
            .iter()
            .map(|section| (section.address, section.name.as_str()));
        let mut seen = BTreeSet::new();
        self.resolve_address(query)
            .into_iter()
            .chain(
                annotations
                    .chain(functions)
                    .chain(analysis.named_addresses())
                    .chain(sections)
                    .filter(|&(address, name)| filter_match(&filter, name, address))
                    .map(|(address, _)| address),
            )
            .filter(|&address| analysis.layout.section(address).is_some() && seen.insert(address))
            .take(9)
            .collect()
    }

    fn references_dialog(
        &mut self,
        ctx: &Context,
        address: u64,
        incoming: &mut bool,
        filter: &mut XrefFilter,
        selected: &mut usize,
    ) -> bool {
        let up = shortcut(ctx, Modifiers::NONE, Key::ArrowUp);
        let down = shortcut(ctx, Modifiers::NONE, Key::ArrowDown);
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let analysis = &self.document.analysis;
        let label = self.name_at(analysis, address);
        let to = analysis.query_references(true, address..=address);
        let function = analysis.function(address);
        let range = function.map_or(address..=address, |function| {
            function.start..=function.end - 1
        });
        let from = analysis.query_references(false, range);
        let modal = Modal::new(Id::new("xref-dialog")).show(ctx, |ui| {
            ui.set_width(535.0);
            ui.heading("Cross-references");
            if let Err(error) = to.as_ref().and(from.as_ref()) {
                small(ui, error);
                return None;
            }
            let to = to.as_deref().unwrap_or_default();
            let from = from.as_deref().unwrap_or_default();
            ui.horizontal(|ui| {
                mono(ui, address_text(address), palette().accent);
                if let Some(label) = label {
                    ui.add(Label::new(RichText::new(label).strong()).truncate());
                }
            });
            ui.horizontal(|ui| {
                if tab(ui, &format!("Incoming ({})", to.len()), *incoming).clicked() {
                    *incoming = true;
                    *selected = 0;
                }
                let title = if function.is_some() {
                    "From this function"
                } else {
                    "Outgoing"
                };
                if tab(ui, &format!("{title} ({})", from.len()), !*incoming).clicked() {
                    *incoming = false;
                    *selected = 0;
                }
            });
            let raw_refs = if *incoming { to } else { from };
            ui.horizontal(|ui| {
                for kind in [
                    XrefFilter::All,
                    XrefFilter::Calls,
                    XrefFilter::Branches,
                    XrefFilter::Data,
                ] {
                    let count = raw_refs.iter().filter(|r| kind.matches(r.kind)).count();
                    if ui
                        .selectable_label(*filter == kind, format!("{} ({count})", kind.label()))
                        .clicked()
                    {
                        *filter = kind;
                        *selected = 0;
                    }
                }
            });
            let refs: Vec<Reference> = raw_refs
                .iter()
                .copied()
                .filter(|r| filter.matches(r.kind))
                .collect();
            choose_row(selected, refs.len(), up, down);
            let destination = |index: usize| {
                refs.get(index).map(|reference| {
                    if *incoming {
                        reference.from
                    } else {
                        reference.to
                    }
                })
            };
            let mut target = None;
            if refs.is_empty() {
                small(ui, "No direct references found.");
            } else {
                let mut scroll = ScrollArea::vertical()
                    .id_salt(("xref-list", *incoming, *filter as u8))
                    .max_height(275.0);
                if up || down {
                    let row = *selected;
                    let row_height = 24.0 + ui.spacing().item_spacing.y;
                    scroll =
                        scroll.vertical_scroll_offset(row.saturating_sub(5) as f32 * row_height);
                }
                scroll.show_rows(ui, 24.0, refs.len(), |ui, rows| {
                    for index in rows {
                        let reference = &refs[index];
                        let addr = if *incoming {
                            reference.from
                        } else {
                            reference.to
                        };
                        let name = self.name_at(analysis, addr).map(str::to_owned).or_else(|| {
                            let function = analysis.function(addr)?;
                            let name = self
                                .name_at(analysis, function.start)
                                .unwrap_or(&function.name);
                            Some(format!("{name} + 0x{:X}", addr - function.start))
                        });
                        let kind = reference.kind.label();
                        let disasm_preview = analysis
                            .instruction_index(addr)
                            .and_then(|idx| analysis.decode_instruction_at_index(idx))
                            .map(|insn| {
                                if insn.operands.is_empty() {
                                    insn.mnemonic
                                } else {
                                    format!("{} {}", insn.mnemonic, insn.operands)
                                }
                            })
                            .unwrap_or_default();
                        let pseudo_preview = analysis
                            .function(addr)
                            .and_then(|f| self.decompile_result.get(&f.start))
                            .and_then(|r| r.as_ref().ok())
                            .and_then(|code| code.lines.iter().find(|l| l.address == addr))
                            .map(|l| l.text.as_str());
                        let base_title =
                            name.map_or_else(|| kind.to_owned(), |name| format!("{kind}   {name}"));
                        let title = match (disasm_preview.is_empty(), pseudo_preview) {
                            (false, Some(p)) => {
                                format!("{base_title}  │  {disasm_preview}  │  {p}")
                            }
                            (false, None) => format!("{base_title}  │  {disasm_preview}"),
                            (true, Some(p)) => format!("{base_title}  │  {p}"),
                            (true, None) => base_title,
                        };
                        if dialog_row(ui, addr, &title, index == *selected).clicked() {
                            target = Some(addr);
                        }
                    }
                });
            }
            ui.separator();
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    ui.close();
                }
                if ui
                    .add_enabled(
                        !refs.is_empty(),
                        egui::Button::new("Jump").shortcut_text("Enter"),
                    )
                    .clicked()
                    || enter
                {
                    target = destination(*selected);
                }
            });
            target
        });
        if let Some(target) = modal.inner {
            self.jump(target, None);
            true
        } else {
            modal.should_close()
        }
    }

    fn annotation_dialog(
        &mut self,
        ctx: &Context,
        address: u64,
        field: AnnotationField,
        text: &mut String,
        focus: &mut bool,
    ) -> bool {
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter)
            || shortcut(ctx, Modifiers::COMMAND, Key::Enter);
        let modal = Modal::new(Id::new("annotation-dialog")).show(ctx, |ui| {
            ui.set_width(460.0);
            ui.heading(field.title());
            mono(ui, address_text(address), palette().accent);
            let edit = match field {
                AnnotationField::Name => TextEdit::singleline(text)
                    .font(TextStyle::Monospace)
                    .hint_text("Name"),
                AnnotationField::Comment => TextEdit::singleline(text)
                    .font(TextStyle::Monospace)
                    .hint_text("Comment / Note"),
            };
            let input = ui.add(edit.desired_width(f32::INFINITY));
            if *focus {
                input.request_focus();
                *focus = false;
            }
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                primary(ui, "Apply").clicked() || enter
            })
            .inner
        });
        if modal.inner {
            let before = self
                .annotations
                .get(&address)
                .filter(|entry| !entry.is_empty())
                .cloned();
            let entry = self.annotations.entry(address).or_default();
            let new_text = match field {
                AnnotationField::Name => text.trim().to_owned(),
                AnnotationField::Comment => text.clone(),
            };
            let current = field.value(entry);
            if *current != new_text {
                *current = new_text.clone();
                if entry.is_empty() {
                    self.annotations.remove(&address);
                }
                let after = self.annotations.get(&address).cloned();
                self.undo_stack.push(UndoAction::SetAnnotation {
                    address,
                    before,
                    after,
                });
                let sample_sha = self.document.analysis.hash.clone();
                let peer = self.workstation.collab_peer_id.trim().to_owned();
                let log = self
                    .workstation
                    .collab_log
                    .get_or_insert_with(|| zeus_core::collab::CrdtLog::new(&sample_sha, &peer));
                let mutation = match field {
                    AnnotationField::Name => MutationKind::SetSymbolName {
                        address,
                        name: new_text,
                    },
                    AnnotationField::Comment => MutationKind::SetComment {
                        address,
                        comment: new_text,
                    },
                };
                log.record_local(1, mutation);
                if matches!(field, AnnotationField::Name) {
                    self.decompile_result.clear();
                    self.decompile_job = None;
                    if let Some(func) = self.document.analysis.function(self.address) {
                        let fn_addr = func.start;
                        self.redecompile_function_now(fn_addr);
                    }
                }
                self.dirty = true;
            }
            true
        } else {
            modal.should_close()
        }
    }

    fn inline_rename_var_dialog(
        &mut self,
        ctx: &Context,
        func_addr: u64,
        var_id: &str,
        current_name: &str,
        text: &mut String,
        focus: &mut bool,
    ) -> bool {
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let modal = Modal::new(Id::new("inline-rename-var-dialog")).show(ctx, |ui| {
            ui.set_width(440.0);
            ui.heading("Rename local variable");
            mono(
                ui,
                format!("{var_id} (currently `{current_name}`)"),
                palette().accent,
            );
            let input = ui.add(
                TextEdit::singleline(text)
                    .font(TextStyle::Monospace)
                    .hint_text("New C identifier")
                    .desired_width(f32::INFINITY),
            );
            if *focus {
                input.request_focus();
                *focus = false;
            }
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                primary(ui, "Apply & Re-decompile").clicked() || enter
            })
            .inner
        });
        if modal.inner {
            let clean = text.trim().to_owned();
            if !clean.is_empty() {
                let fn_map = self.workstation.local_vars.entry(func_addr).or_default();
                let before = fn_map.get(var_id).cloned().unwrap_or_default();
                let after_entry = fn_map.entry(var_id.to_owned()).or_default();
                after_entry.name = Some(clean.clone());
                let after_type = after_entry.c_type.clone();
                self.undo_stack.push(UndoAction::SetLocalVar {
                    func_addr,
                    slot: var_id.to_owned(),
                    before_name: before.name,
                    before_type: before.c_type,
                    after_name: Some(clean.clone()),
                    after_type,
                });
                let sample_sha = self.document.analysis.hash.clone();
                let peer = self.workstation.collab_peer_id.trim().to_owned();
                let log = self
                    .workstation
                    .collab_log
                    .get_or_insert_with(|| zeus_core::collab::CrdtLog::new(&sample_sha, &peer));
                log.record_local(
                    1,
                    MutationKind::RenameLocalVar {
                        function_addr: func_addr,
                        slot: var_id.to_owned(),
                        name: clean.clone(),
                    },
                );
                if let Some(sel) = &mut self.active_token
                    && sel.var_id.as_deref() == Some(var_id)
                {
                    sel.text = clean.clone();
                }
                self.dirty = true;
                self.redecompile_function_now(func_addr);
                self.notify(format!("Renamed {var_id} -> {clean}"), false);
            }
            true
        } else {
            modal.should_close()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn inline_retype_var_dialog(
        &mut self,
        ctx: &Context,
        func_addr: u64,
        var_id: &str,
        var_name: &str,
        c_type: &mut String,
        focus: &mut bool,
        error: &mut Option<String>,
    ) -> bool {
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let modal = Modal::new(Id::new("inline-retype-var-dialog")).show(ctx, |ui| {
            ui.set_width(480.0);
            ui.heading("Retype local variable");
            mono(ui, format!("{var_name} ({var_id})"), palette().accent);
            small(
                ui,
                "Examples: uint32_t, const char *, struct Packet *, int64_t",
            );
            let input = ui.add(
                TextEdit::singleline(c_type)
                    .font(TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
            if *focus {
                input.request_focus();
                *focus = false;
            }
            if let Some(err) = error {
                ui.colored_label(palette().warm, err.as_str());
            }
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                primary(ui, "Apply & Re-decompile").clicked() || enter
            })
            .inner
        });
        if modal.inner {
            let clean = c_type.trim().to_owned();
            if let Err(err) = validate_c_var_type(&clean, &self.workstation.type_library) {
                *error = Some(err);
                return false;
            }
            let fn_map = self.workstation.local_vars.entry(func_addr).or_default();
            let before = fn_map.get(var_id).cloned().unwrap_or_default();
            let after_entry = fn_map.entry(var_id.to_owned()).or_default();
            after_entry.c_type = Some(clean.clone());
            let after_name = after_entry.name.clone();
            self.undo_stack.push(UndoAction::SetLocalVar {
                func_addr,
                slot: var_id.to_owned(),
                before_name: before.name,
                before_type: before.c_type,
                after_name,
                after_type: Some(clean.clone()),
            });
            let sample_sha = self.document.analysis.hash.clone();
            let peer = self.workstation.collab_peer_id.trim().to_owned();
            let log = self
                .workstation
                .collab_log
                .get_or_insert_with(|| zeus_core::collab::CrdtLog::new(&sample_sha, &peer));
            log.record_local(
                1,
                MutationKind::SetVarType {
                    function_addr: func_addr,
                    slot: var_id.to_owned(),
                    ty: clean.clone(),
                },
            );
            if let Some(sel) = &mut self.active_token
                && sel.var_id.as_deref() == Some(var_id)
            {
                sel.type_name = Some(clean.clone());
            }
            self.dirty = true;
            self.redecompile_function_now(func_addr);
            self.notify(format!("Retyped {var_name} as `{clean}`"), false);
            true
        } else {
            modal.should_close()
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn export_bytes_dialog(
        &mut self,
        ctx: &Context,
        address: u64,
        file_offset: usize,
        length_text: &mut String,
        format: &mut ExportFormat,
        xor_key_hex: &mut String,
        aes_key_hex: &mut String,
        status: &mut Option<String>,
    ) -> bool {
        let total = self.document.analysis.bytes.len();
        let len = length_text
            .trim()
            .parse::<usize>()
            .unwrap_or(32)
            .clamp(1, 4096);
        let end = file_offset.saturating_add(len).min(total);
        let slice = if file_offset < total {
            &self.document.analysis.bytes[file_offset..end]
        } else {
            &[]
        };
        let preview_res = format_exported_bytes(slice, *format, xor_key_hex, aes_key_hex);
        if let Ok(ref text) = preview_res {
            self.workstation.last_export_preview = Some(text.clone());
        }

        let modal = Modal::new(Id::new("export-bytes-dialog")).show(ctx, |ui| {
            ui.set_width(580.0);
            ui.heading("Export / Decode Selected Bytes");
            ui.horizontal(|ui| {
                mono(
                    ui,
                    format!("{} (offset 0x{file_offset:X})", address_text(address)),
                    palette().accent,
                );
                ui.label("Length:");
                ui.add(
                    TextEdit::singleline(length_text)
                        .font(TextStyle::Monospace)
                        .desired_width(60.0),
                );
            });
            ui.horizontal_wrapped(|ui| {
                for fmt in ExportFormat::ALL {
                    ui.selectable_value(format, fmt, fmt.label());
                }
            });
            if *format == ExportFormat::XorPreview {
                ui.horizontal(|ui| {
                    ui.label("XOR key (hex):");
                    ui.add(
                        TextEdit::singleline(xor_key_hex)
                            .font(TextStyle::Monospace)
                            .desired_width(180.0),
                    );
                });
            } else if *format == ExportFormat::Aes128Preview {
                ui.horizontal(|ui| {
                    ui.label("AES-128 key (32 hex chars):");
                    ui.add(
                        TextEdit::singleline(aes_key_hex)
                            .font(TextStyle::Monospace)
                            .desired_width(260.0),
                    );
                });
            }
            ui.separator();
            ScrollArea::vertical()
                .max_height(200.0)
                .show(ui, |ui| match &preview_res {
                    Ok(text) => {
                        let mut display = text.clone();
                        ui.add(
                            TextEdit::multiline(&mut display)
                                .code_editor()
                                .desired_rows(7)
                                .desired_width(f32::INFINITY),
                        );
                    }
                    Err(err) => {
                        ui.colored_label(palette().warm, err.as_str());
                    }
                });
            if let Some(msg) = status {
                small(ui, msg.as_str());
            }
            ui.horizontal(|ui| {
                if ui.button("Close").clicked() {
                    ui.close();
                }
                if let Ok(ref text) = preview_res {
                    if ui.button("Copy").clicked() {
                        ui.ctx().copy_text(text.clone());
                        *status = Some(format!(
                            "Copied {} bytes ({}).",
                            slice.len(),
                            format.label()
                        ));
                    }
                    if primary(ui, "Save to File…").clicked()
                        && let Some(dest) = rfd::FileDialog::new()
                            .set_title("Save exported bytes")
                            .set_file_name("export.txt")
                            .save_file()
                    {
                        match std::fs::write(&dest, text.as_bytes()) {
                            Ok(()) => *status = Some(format!("Saved to {}", dest.display())),
                            Err(e) => *status = Some(format!("Save error: {e}")),
                        }
                    }
                }
            });
        });
        modal.should_close()
    }

    fn prototype_dialog(
        &mut self,
        ctx: &Context,
        func_name: &str,
        header: &mut String,
        focus: &mut bool,
        error: &mut Option<String>,
    ) -> bool {
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let modal = Modal::new(Id::new("prototype-dialog")).show(ctx, |ui| {
            ui.set_width(500.0);
            ui.heading("Edit function C prototype");
            mono(ui, func_name, palette().accent);
            small(
                ui,
                "Example: int parse_packet(struct Packet *pkt, size_t len);",
            );
            let input = ui.add(
                TextEdit::singleline(header)
                    .font(TextStyle::Monospace)
                    .desired_width(f32::INFINITY),
            );
            if *focus {
                input.request_focus();
                *focus = false;
            }
            if let Some(err) = error {
                ui.colored_label(palette().warm, err.as_str());
            }
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                primary(ui, "Apply & Re-decompile").clicked() || enter
            })
            .inner
        });
        if modal.inner {
            let trimmed = header.trim();
            let normalized = if trimmed.ends_with(';') {
                trimmed.to_owned()
            } else {
                format!("{trimmed};")
            };
            match self.workstation.type_library.load_c_header(&normalized) {
                Ok(_) => {
                    self.undo_stack.push(UndoAction::SetType {
                        name: func_name.to_owned(),
                        before: None,
                        after: Some(normalized.clone()),
                    });
                    let sample_sha = self.document.analysis.hash.clone();
                    let peer = self.workstation.collab_peer_id.trim().to_owned();
                    let log = self
                        .workstation
                        .collab_log
                        .get_or_insert_with(|| zeus_core::collab::CrdtLog::new(&sample_sha, &peer));
                    let fn_addr = self
                        .document
                        .analysis
                        .by_name(func_name)
                        .unwrap_or(self.address);
                    log.record_local(
                        1,
                        MutationKind::SetPrototype {
                            address: fn_addr,
                            symbol: func_name.to_owned(),
                            prototype: normalized,
                        },
                    );
                    self.decompile_result.clear();
                    self.decompile_job = None;
                    if let Some(func) = self.document.analysis.function(self.address) {
                        let start = func.start;
                        self.redecompile_function_now(start);
                    }
                    self.dirty = true;
                    self.notify(format!("Updated prototype for {func_name}."), false);
                    true
                }
                Err(err) => {
                    *error = Some(err);
                    false
                }
            }
        } else {
            modal.should_close()
        }
    }

    fn local_vars_dialog(
        &mut self,
        ctx: &Context,
        func_addr: u64,
        func_name: &str,
        rows: &mut [(String, String, String)],
    ) -> bool {
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let modal = Modal::new(Id::new("local-vars-dialog")).show(ctx, |ui| {
            ui.set_width(540.0);
            ui.heading("Rename & retype local variables");
            mono(ui, func_name, palette().accent);
            small(
                ui,
                "Example C types: struct packet *, const char *, uint32_t, double",
            );
            ui.add_space(6.0);
            if rows.is_empty() {
                small(ui, "No local SSA variables in this function.");
            } else {
                ScrollArea::vertical().max_height(260.0).show(ui, |ui| {
                    for (key, name, c_type) in rows.iter_mut() {
                        ui.horizontal(|ui| {
                            ui.add_sized(
                                [72.0, 20.0],
                                Label::new(RichText::new(key.as_str()).monospace()),
                            );
                            ui.add_sized(
                                [160.0, 22.0],
                                TextEdit::singleline(name).font(TextStyle::Monospace),
                            );
                            ui.add(
                                TextEdit::singleline(c_type)
                                    .font(TextStyle::Monospace)
                                    .desired_width(f32::INFINITY),
                            );
                        });
                    }
                });
            }
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                primary(ui, "Apply & Re-decompile").clicked() || enter
            })
            .inner
        });
        if modal.inner {
            let entry = self.workstation.local_vars.entry(func_addr).or_default();
            for (key, name, c_type) in rows {
                let n = name.trim();
                let t = c_type.trim();
                let custom_name = (!n.is_empty() && n != key).then(|| n.to_owned());
                let custom_type = (!t.is_empty()).then(|| t.to_owned());
                if custom_name.is_some() || custom_type.is_some() {
                    entry.insert(
                        key.clone(),
                        decompiler::LocalVarOverride {
                            name: custom_name,
                            c_type: custom_type,
                        },
                    );
                } else {
                    entry.remove(key);
                }
            }
            if entry.is_empty() {
                self.workstation.local_vars.remove(&func_addr);
            }
            self.decompile_result.remove(&func_addr);
            self.decompile_job = None;
            self.workstation.decompile_vars_job = None;
            self.dirty = true;
            self.notify(format!("Updated local variables for {func_name}."), false);
            true
        } else {
            modal.should_close()
        }
    }

    fn struct_overlay_dialog(
        &mut self,
        ctx: &Context,
        address: u64,
        type_name: &mut String,
        count: &mut String,
        error: &mut Option<String>,
        focus: &mut bool,
    ) -> bool {
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let type_names: Vec<String> = self
            .workstation
            .type_library
            .definitions
            .keys()
            .cloned()
            .collect();
        let has_existing = self
            .document
            .analysis
            .struct_overlays
            .contains_key(&address);
        let ptr_bytes = u64::from(self.document.analysis.layout.architecture.bits() / 8).max(4);
        enum Outcome {
            None,
            Apply,
            Clear,
        }
        let modal = Modal::new(Id::new("struct-overlay-dialog")).show(ctx, |ui| {
            ui.set_width(500.0);
            ui.heading("Apply Struct / Type Overlay");
            mono(ui, address_text(address), palette().accent);
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                ui.label("Type:");
                let input = ui.add(
                    TextEdit::singleline(type_name)
                        .font(TextStyle::Monospace)
                        .hint_text("packet_hdr")
                        .desired_width(220.0),
                );
                if *focus {
                    input.request_focus();
                    *focus = false;
                }
                ui.label("Count:");
                ui.add(
                    TextEdit::singleline(count)
                        .font(TextStyle::Monospace)
                        .desired_width(64.0),
                );
            });
            let clean_name = type_name.trim().to_owned();
            let cnt = count.trim().parse::<usize>().ok().filter(|&c| c >= 1);
            if let Some(ty) = self.workstation.type_library.get(&clean_name)
                && let Ok(layout) =
                    zeus_types::compute_layout(ty, &self.workstation.type_library, ptr_bytes)
            {
                let total = layout.size.saturating_mul(cnt.unwrap_or(1) as u64);
                small(
                    ui,
                    format!(
                        "Layout: {} B × {} = {} B ({} fields)",
                        layout.size,
                        cnt.unwrap_or(1),
                        total,
                        layout.fields.len().max(1)
                    ),
                );
            } else if type_names.is_empty() {
                small(
                    ui,
                    "No structs/typedefs loaded yet — add definitions in Types & C Headers.",
                );
            }
            if !type_names.is_empty() {
                ui.add_space(4.0);
                small(ui, "Loaded types (click to select):");
                ScrollArea::vertical().max_height(140.0).show(ui, |ui| {
                    ui.horizontal_wrapped(|ui| {
                        for candidate in type_names.iter().take(48) {
                            let selected = *candidate == clean_name;
                            if ui.selectable_label(selected, candidate.as_str()).clicked() {
                                *type_name = candidate.clone();
                                *error = None;
                            }
                        }
                    });
                });
            }
            if let Some(err) = error {
                ui.colored_label(palette().warm, err.as_str());
            }
            ui.add_space(6.0);
            let mut outcome = Outcome::None;
            ui.horizontal(|ui| {
                if ui.button("Cancel").clicked() {
                    ui.close();
                }
                if has_existing && ui.button("Clear overlay").clicked() {
                    outcome = Outcome::Clear;
                }
                if primary(ui, "Apply").clicked() || enter {
                    outcome = Outcome::Apply;
                }
            });
            outcome
        });
        match modal.inner {
            Outcome::Clear => {
                if Arc::make_mut(&mut self.document)
                    .analysis
                    .clear_struct_overlay(address)
                {
                    self.graph = None;
                    self.decompile_result.clear();
                    self.decompile_job = None;
                    self.dirty = true;
                    self.notify(
                        format!("Cleared struct overlay at {}", address_text(address)),
                        false,
                    );
                }
                true
            }
            Outcome::Apply => {
                let clean = type_name.trim().to_owned();
                match count.trim().parse::<usize>() {
                    Ok(cnt) if (1..=256).contains(&cnt) => {
                        let lib = self.workstation.type_library.clone();
                        match Arc::make_mut(&mut self.document)
                            .analysis
                            .define_struct_overlay(address, &clean, cnt, &lib)
                        {
                            Ok(rows) => {
                                self.graph = None;
                                self.decompile_result.clear();
                                self.decompile_job = None;
                                self.dirty = true;
                                self.notify(
                                    format!(
                                        "Applied `{clean}` ({rows} rows) at {}",
                                        address_text(address)
                                    ),
                                    false,
                                );
                                true
                            }
                            Err(e) => {
                                *error = Some(e);
                                false
                            }
                        }
                    }
                    _ => {
                        *error = Some("Count must be an integer between 1 and 256.".into());
                        false
                    }
                }
            }
            Outcome::None => modal.should_close(),
        }
    }
}

pub(super) fn choose_row(selected: &mut usize, count: usize, up: bool, down: bool) {
    let last = count.saturating_sub(1);
    *selected = if up {
        selected.saturating_sub(1)
    } else if down {
        (*selected + 1).min(last)
    } else {
        (*selected).min(last)
    };
}

pub(crate) fn validate_c_var_type(raw: &str, lib: &zeus_types::TypeLibrary) -> Result<(), String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return Err("Type cannot be empty.".into());
    }
    if crate::struct_editor::parse_field_type(trimmed, 1).is_ok() {
        let stripped = trimmed
            .trim_end_matches('*')
            .trim()
            .trim_start_matches("const ")
            .trim_start_matches("struct ")
            .trim_start_matches("union ")
            .trim_start_matches("enum ")
            .trim();
        let builtin = matches!(
            stripped,
            "void"
                | "bool"
                | "_Bool"
                | "char"
                | "unsigned char"
                | "short"
                | "unsigned short"
                | "int"
                | "unsigned int"
                | "unsigned"
                | "long"
                | "unsigned long"
                | "float"
                | "double"
                | "size_t"
                | "ssize_t"
                | "intptr_t"
                | "uintptr_t"
                | "int8_t"
                | "uint8_t"
                | "int16_t"
                | "uint16_t"
                | "int32_t"
                | "uint32_t"
                | "int64_t"
                | "uint64_t"
        );
        if builtin || lib.definitions.contains_key(stripped) || trimmed.contains('*') {
            return Ok(());
        }
    }
    let test_decl = format!("typedef {trimmed} __hoz_tmp;");
    zeus_types::parse_c_declarations(&test_decl).map(|_| ())
}

pub(crate) fn format_exported_bytes(
    bytes: &[u8],
    format: ExportFormat,
    xor_key_hex: &str,
    aes_key_hex: &str,
) -> Result<String, String> {
    match format {
        ExportFormat::CArray => {
            let items: Vec<String> = bytes.iter().map(|b| format!("0x{b:02X}")).collect();
            Ok(format!(
                "static const uint8_t data[{}] = {{\n  {}\n}};",
                bytes.len(),
                items.join(", ")
            ))
        }
        ExportFormat::PythonBytes => {
            let esc: String = bytes.iter().map(|b| format!("\\x{b:02x}")).collect();
            Ok(format!("data = b\"{esc}\""))
        }
        ExportFormat::Hex => Ok(bytes
            .iter()
            .map(|b| format!("{b:02X}"))
            .collect::<Vec<_>>()
            .join(" ")),
        ExportFormat::Base64 => Ok(encode_base64(bytes)),
        ExportFormat::XorPreview => {
            let key = decode_hex_bytes(xor_key_hex)?;
            if key.is_empty() {
                return Err("Enter a non-empty XOR key in hex (e.g. 5A or DE AD BE EF).".into());
            }
            let xored: Vec<u8> = bytes
                .iter()
                .enumerate()
                .map(|(i, &b)| b ^ key[i % key.len()])
                .collect();
            let hex = xored
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii: String = xored
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            Ok(format!("XOR Hex:   {hex}\nXOR ASCII: {ascii}"))
        }
        ExportFormat::Aes128Preview => {
            let key_bytes = decode_hex_bytes(aes_key_hex)?;
            if key_bytes.len() != 16 {
                return Err(format!(
                    "AES-128 key must be 16 bytes (32 hex chars), got {} bytes.",
                    key_bytes.len()
                ));
            }
            let mut key = [0u8; 16];
            key.copy_from_slice(&key_bytes);
            let blocks = bytes.len() / 16;
            if blocks == 0 {
                return Err("Need at least 16 bytes for AES-128 ECB block preview.".into());
            }
            let cipher = zeus_core::aes::Aes128::new(&key);
            let mut dec = Vec::with_capacity(blocks * 16);
            for chunk in bytes.as_chunks::<16>().0 {
                dec.extend_from_slice(&cipher.decrypt_block(*chunk));
            }
            let hex = dec
                .iter()
                .map(|b| format!("{b:02X}"))
                .collect::<Vec<_>>()
                .join(" ");
            let ascii: String = dec
                .iter()
                .map(|&b| {
                    if b.is_ascii_graphic() || b == b' ' {
                        b as char
                    } else {
                        '.'
                    }
                })
                .collect();
            Ok(format!(
                "AES-128 ECB ({blocks} block(s))\nHex:   {hex}\nASCII: {ascii}"
            ))
        }
    }
}

fn decode_hex_bytes(raw: &str) -> Result<Vec<u8>, String> {
    let clean: String = raw
        .trim()
        .strip_prefix("0x")
        .or_else(|| raw.trim().strip_prefix("0X"))
        .unwrap_or(raw.trim())
        .chars()
        .filter(|c| !c.is_ascii_whitespace())
        .collect();
    if !clean.len().is_multiple_of(2) {
        return Err("Hex key must have an even number of hex digits.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    for pair in clean.as_bytes().as_chunks::<2>().0 {
        let s = std::str::from_utf8(pair).map_err(|_| "Invalid UTF-8")?;
        let byte = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'"))?;
        out.push(byte);
    }
    Ok(out)
}

fn encode_base64(input: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(input.len().div_ceil(3) * 4);
    for chunk in input.chunks(3) {
        let b0 = u32::from(chunk[0]);
        let b1 = if chunk.len() > 1 {
            u32::from(chunk[1])
        } else {
            0
        };
        let b2 = if chunk.len() > 2 {
            u32::from(chunk[2])
        } else {
            0
        };
        let triple = (b0 << 16) | (b1 << 8) | b2;
        out.push(TABLE[((triple >> 18) & 0x3F) as usize] as char);
        out.push(TABLE[((triple >> 12) & 0x3F) as usize] as char);
        out.push(if chunk.len() > 1 {
            TABLE[((triple >> 6) & 0x3F) as usize] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[(triple & 0x3F) as usize] as char
        } else {
            '='
        });
    }
    out
}

fn dialog_row(ui: &mut Ui, address: u64, name: &str, selected: bool) -> egui::Response {
    ui.add(
        egui::Button::selectable(
            selected,
            RichText::new(format!("{}   {name}", address_text(address))).monospace(),
        )
        .truncate()
        .min_size(egui::vec2(ui.available_width(), 24.0)),
    )
    .on_hover_text(name)
}
