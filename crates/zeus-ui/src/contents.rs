use super::*;
use eframe::egui::{Align2, Frame, Grid, Label, Margin, RichText, ScrollArea, TextEdit, vec2};
use zeus_formats::artifact::{Comparison, Entry};

pub(super) enum ComparisonState {
    Reading(mpsc::Receiver<Result<Comparison, String>>),
    Ready(Box<Result<Comparison, String>>),
}

impl Zeus {
    pub(super) fn contents(&mut self, ui: &mut Ui, document: &Document) {
        let Some(report) = &document.artifact else {
            self.set_view(View::Overview);
            return;
        };
        Frame::NONE
            .inner_margin(Margin::symmetric(24, 20))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(
                        RichText::new(report.format)
                            .size(25.0)
                            .strong()
                            .color(palette().fg),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Copy report").clicked() {
                            copy_json(
                                ui.ctx(),
                                &serde_json::json!({
                                    "file": document.title,
                                    "sha256": document.analysis.hash,
                                    "contents": report.as_ref(),
                                }),
                            );
                        }
                    });
                });
                let filter = ui.add(
                    TextEdit::singleline(&mut self.subview_filter)
                        .id(Id::new(SUBVIEW_FILTER))
                        .desired_width(ui.available_width())
                        .hint_text("Filter by name or type"),
                );
                if self.focus_search {
                    filter.request_focus();
                    self.focus_search = false;
                }
                let entries: Vec<_> = report.matching(&self.subview_filter).collect();
                small(
                    ui,
                    format!(
                        "{} of {} indexed entries",
                        entries.len(),
                        report.entries.len()
                    ),
                );
                if report.truncated {
                    small(
                        ui,
                        "The index reached its size limit. Counts cover indexed entries.",
                    );
                }
                for warning in report.warnings.iter().take(3) {
                    small(ui, warning);
                }
                ui.add_space(5.0);
                let mut offset = None;
                let mut member = None;
                ScrollArea::vertical()
                    .id_salt("artifact-contents")
                    .auto_shrink([false, false])
                    .show_rows(ui, 43.0, entries.len(), |ui, rows| {
                        for entry in &entries[rows] {
                            ui.allocate_ui_with_layout(
                                vec2(ui.available_width(), 43.0),
                                Layout::right_to_left(Align::Center),
                                |ui| {
                                    if entry.can_save() && ui.button("Save member…").clicked() {
                                        member = Some(*entry);
                                    }
                                    if let Some(file_offset) = entry
                                        .file_offset
                                        .filter(|&offset| offset < document.analysis.bytes.len())
                                        && ui.button("View bytes").clicked()
                                    {
                                        offset = Some(file_offset);
                                    }
                                    ui.allocate_ui_with_layout(
                                        vec2(ui.available_width(), 34.0),
                                        Layout::top_down(Align::Min),
                                        |ui| entry_label(ui, entry),
                                    );
                                },
                            );
                        }
                    });
                if let Some(offset) = offset {
                    self.view_file_offset(offset);
                }
                if let Some(member) = member {
                    self.save_member(member, &document.analysis.bytes);
                }
            });
    }

    fn save_member(&mut self, entry: &Entry, source: &[u8]) {
        let leaf = entry
            .name
            .rsplit(['/', '\\'])
            .next()
            .filter(|part| {
                !part.is_empty() && *part != "." && *part != ".." && !part.contains('\0')
            })
            .unwrap_or("member.bin");
        let Some(path) = rfd::FileDialog::new()
            .set_title("Save package member")
            .set_file_name(leaf)
            .save_file()
        else {
            return;
        };
        match entry
            .contents(source)
            .and_then(|data| firmware::export(&path, &data, false))
        {
            Ok(size) => self.notify(
                format!("Saved {} to {}", body_size(size), path.display()),
                false,
            ),
            Err(error) => self.notify(error, true),
        }
    }

    pub(super) fn choose_comparison(&mut self, ctx: &Context) {
        if self.pending.is_some() {
            return;
        }
        let Some(path) = rfd::FileDialog::new()
            .set_title("Choose the second file")
            .pick_file()
        else {
            return;
        };
        let document = Arc::clone(&self.document);
        let context = ctx.clone();
        let (sender, receiver) = mpsc::channel();
        std::thread::spawn(move || {
            let result = Comparison::against(
                document.title.clone(),
                &document.analysis.bytes,
                Some(&document.analysis.hash),
                &path,
            );
            let _ = sender.send(result);
            context.request_repaint();
        });
        self.comparison = Some(ComparisonState::Reading(receiver));
    }

    pub(super) fn comparison_window(&mut self, ctx: &Context) {
        let Some(mut comparison) = self.comparison.take() else {
            return;
        };
        if let ComparisonState::Reading(receiver) = &comparison {
            match receiver.try_recv() {
                Ok(value) => comparison = ComparisonState::Ready(Box::new(value)),
                Err(mpsc::TryRecvError::Disconnected) => {
                    comparison = ComparisonState::Ready(Box::new(Err(
                        "The file comparison was interrupted.".into(),
                    )));
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let mut open = true;
        let mut offset = None;
        egui::Window::new("Compare files")
            .open(&mut open)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .collapsible(false)
            .default_width(600.0)
            .show(ctx, |ui| match &comparison {
                ComparisonState::Reading(_) => {
                    ui.horizontal(|ui| {
                        ui.spinner();
                        ui.label("Comparing file bytes…");
                    });
                }
                ComparisonState::Ready(result) => match result.as_ref() {
                    Ok(result) => offset = comparison_results(ui, result),
                    Err(error) => {
                        ui.label(error);
                    }
                },
            });
        if let Some(offset) = offset {
            self.view_file_offset(offset);
        } else if open {
            self.comparison = Some(comparison);
        }
    }
}

fn entry_label(ui: &mut Ui, entry: &Entry) {
    ui.add(Label::new(RichText::new(&entry.name).strong().color(palette().fg)).truncate())
        .on_hover_text(&entry.name);
    let mut detail = entry.kind.to_owned();
    if let Some(size) = entry.size {
        detail.push_str(&format!(" · {}", body_size(size)));
    }
    if !entry.detail.is_empty() {
        detail.push_str(&format!(" · {}", entry.detail));
    }
    ui.add(Label::new(RichText::new(&detail).size(12.0).color(palette().soft)).truncate())
        .on_hover_text(detail);
}

fn comparison_results(ui: &mut Ui, result: &Comparison) -> Option<usize> {
    ui.strong(if result.identical {
        "The file bytes match.".into()
    } else {
        format!("{} byte positions differ", result.changed_positions)
    });
    Grid::new("compared-files").striped(true).show(ui, |ui| {
        for (label, identity) in [
            ("Open file", &result.before),
            ("Second file", &result.after),
        ] {
            ui.label(label);
            ui.add(Label::new(&identity.name).truncate())
                .on_hover_text(&identity.sha256);
            ui.label(body_size(identity.size as u64));
            ui.end_row();
        }
    });
    if ui.button("Copy comparison").clicked() {
        copy_json(ui.ctx(), result);
    }
    if result.identical {
        return None;
    }
    ui.separator();
    small(ui, "Changed ranges at matching file offsets");
    let mut offset = None;
    ScrollArea::vertical().max_height(300.0).show(ui, |ui| {
        Grid::new("changed-ranges").striped(true).show(ui, |ui| {
            ui.strong("Offset");
            ui.strong("Open file");
            ui.strong("Second file");
            ui.end_row();
            for change in &result.ranges {
                let label = address_text(change.offset as u64);
                if change.before_size == 0 {
                    ui.monospace(label);
                } else if ui.link(label).clicked() {
                    offset = Some(change.offset);
                }
                ui.label(body_size(change.before_size as u64));
                ui.label(body_size(change.after_size as u64));
                ui.end_row();
            }
        });
    });
    if let Some(omitted) = result.first_omitted_offset {
        small(
            ui,
            format!("Further differences from {}", address_text(omitted as u64)),
        );
    }
    offset
}

fn copy_json(ctx: &Context, result: &impl serde::Serialize) {
    if let Ok(json) = serde_json::to_string_pretty(result) {
        ctx.copy_text(json);
    }
}
