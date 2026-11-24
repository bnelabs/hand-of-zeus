use super::*;
use eframe::egui::{RichText, ScrollArea, TextEdit, TextStyle};
use zeus_analysis::analysis::Reference;

pub(super) struct CallPathDialog {
    from: String,
    to: String,
    result: Option<Result<CallPath, &'static str>>,
}

struct CallPath {
    start: u64,
    calls: Vec<Reference>,
}

impl Zeus {
    pub(super) fn open_call_paths(&mut self) {
        if self.call_path_dialog.is_none() {
            self.call_path_dialog = Some(CallPathDialog {
                from: self
                    .document
                    .analysis
                    .function(self.address)
                    .map(|function| address_text(function.start))
                    .unwrap_or_default(),
                to: String::new(),
                result: None,
            });
        }
    }

    pub(super) fn call_paths_window(&mut self, ctx: &Context) {
        let Some(mut dialog) = self.call_path_dialog.take() else {
            return;
        };
        let document = Arc::clone(&self.document);
        let analysis = &document.analysis;
        let selected = analysis.function(self.address);
        let mut open = true;
        egui::Window::new("Call paths")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(485.0)
            .show(ctx, |ui| {
                ui.label(
                    "Find the shortest path through direct calls between recognized functions.",
                );
                let mut edited = false;
                let mut submitted = false;
                egui::Grid::new("call-path-endpoints").show(ui, |ui| {
                    for (label, text) in [("From", &mut dialog.from), ("To", &mut dialog.to)] {
                        ui.label(label);
                        let input = ui.add(
                            TextEdit::singleline(text)
                                .font(TextStyle::Monospace)
                                .hint_text("Function name or address")
                                .desired_width(240.0),
                        );
                        edited |= input.changed();
                        submitted |=
                            input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                        if ui
                            .add_enabled(selected.is_some(), egui::Button::new("Use selected"))
                            .on_hover_text("Use the function at the current address")
                            .clicked()
                            && let Some(function) = selected
                        {
                            *text = address_text(function.start);
                            edited = true;
                        }
                        ui.end_row();
                    }
                });
                if edited {
                    dialog.result = None;
                }
                let ready = !dialog.from.trim().is_empty() && !dialog.to.trim().is_empty();
                if ui
                    .add_enabled(ready, egui::Button::new("Find path"))
                    .clicked()
                    || (ready && submitted)
                {
                    dialog.result = Some(self.find_call_path(analysis, &dialog.from, &dialog.to));
                }
                match &dialog.result {
                    Some(Ok(path)) => self.show_call_path(ui, analysis, path),
                    Some(Err(message)) => {
                        ui.colored_label(palette().warm, *message);
                    }
                    None => {}
                }
            });
        if open {
            self.call_path_dialog = Some(dialog);
        }
    }

    fn find_call_path(
        &self,
        analysis: &Analysis,
        from: &str,
        to: &str,
    ) -> Result<CallPath, &'static str> {
        let function = |text| {
            self.resolve_address(text)
                .and_then(|address| analysis.function(address))
        };
        let from = function(from).ok_or("Choose a recognized starting function.")?;
        let to = function(to).ok_or("Choose a recognized destination function.")?;
        let calls = analysis
            .shortest_call_path(from, to)
            .ok_or("No direct call path was found in the current analysis.")?;
        Ok(CallPath {
            start: from.start,
            calls,
        })
    }

    fn show_call_path(&mut self, ui: &mut Ui, analysis: &Analysis, path: &CallPath) {
        ui.separator();
        let count = path.calls.len();
        let summary = match count {
            0 => "Both addresses are in the same function.".into(),
            1 => "1 direct call".into(),
            _ => format!("{count} direct calls"),
        };
        ui.label(RichText::new(summary).strong());
        self.call_path_function(ui, analysis, path.start);
        ScrollArea::vertical().max_height(225.0).show_rows(
            ui,
            ui.spacing().interact_size.y,
            count,
            |ui, rows| {
                for call in &path.calls[rows] {
                    ui.horizontal(|ui| {
                        if ui
                            .button(format!("Call at {}", address_text(call.from)))
                            .clicked()
                        {
                            self.jump(call.from, Some(View::Disassembly));
                        }
                        self.call_path_function(ui, analysis, call.to);
                    });
                }
            },
        );
    }

    fn call_path_function(&mut self, ui: &mut Ui, analysis: &Analysis, address: u64) {
        let location = address_text(address);
        let label = self.name_at(analysis, address).unwrap_or(&location);
        if ui
            .add(
                egui::Button::new(RichText::new(label).monospace().color(palette().accent))
                    .truncate()
                    .frame(false),
            )
            .on_hover_text(format!("Open {label} at {location}"))
            .clicked()
        {
            self.jump(address, Some(View::Disassembly));
        }
    }
}
