use super::*;
use zeus_agent::{self as agent, InputKind};

#[derive(Default)]
pub(super) struct AssistantSetup {
    output_dir: Option<PathBuf>,
    feedback: Option<String>,
}

impl Zeus {
    pub(super) fn assistant_window(&mut self, ctx: &Context) {
        let Some(mut setup) = self.assistant_setup.take() else {
            return;
        };
        let mut open = true;
        egui::Window::new("AI access settings")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .default_width(480.0)
            .show(ctx, |ui| {
                let project = self.project_path.as_deref().filter(|_| !self.dirty);
                let input = project.or(self.document.path.as_deref());
                let kind = if project.is_some() {
                    InputKind::Project
                } else if self.document.firmware.is_some() {
                    InputKind::Firmware
                } else if input.is_some() {
                    InputKind::File
                } else {
                    InputKind::Auto
                };

                ui.label("You can give an AI assistant access to the same local analysis tools by copying these settings into its MCP configuration.");
                ui.separator();
                ui.horizontal(|ui| {
                    ui.label(if project.is_some() { "Saved project" } else { "Input" });
                    ui.strong(input.map(file_title).unwrap_or_else(|| self.document.title.clone()));
                });
                if project.is_none() {
                    ui.label("Save a project to include your current mapping, names, and notes.");
                }
                ui.horizontal(|ui| {
                    if ui.button("Choose findings folder…").clicked()
                        && let Some(folder) = rfd::FileDialog::new()
                            .set_title("Save assistant findings in this folder")
                            .pick_folder()
                    {
                        setup.output_dir = Some(folder);
                        setup.feedback = None;
                    }
                    if let Some(folder) = &setup.output_dir {
                        ui.label(file_title(folder)).on_hover_text(folder.display().to_string());
                        if ui.button("Clear").clicked() {
                            setup.output_dir = None;
                            setup.feedback = None;
                        }
                    }
                });
                ui.label("A findings folder lets your assistant save projects you can open in the app.");
                ui.separator();
                if primary(ui, "Copy MCP settings").clicked() {
                    match agent::configuration(input, kind, setup.output_dir.as_deref()) {
                        Ok(settings) => {
                            ctx.copy_text(settings);
                            setup.feedback = Some("Settings copied.".into());
                        }
                        Err(error) => setup.feedback = Some(error),
                    }
                }
                if let Some(message) = &setup.feedback {
                    ui.label(message);
                }
            });
        if open {
            self.assistant_setup = Some(setup);
        }
    }
}
