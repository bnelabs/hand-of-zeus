#![forbid(unsafe_code)]
//! Opt-in Software Update dialog (`Help → Check for Updates…`).

use super::*;
use eframe::egui::{Align2, Margin, RichText, ScrollArea, vec2};
use zeus_core::updater::{self, ApplyOutcome, InstallKind, UpdateCheck, UpdateSource};

enum UpdateJobResult {
    Checked(Result<UpdateCheck, String>),
    Applied(Result<ApplyOutcome, String>),
}

enum UpdateUiState {
    Checking,
    Checked(UpdateCheck),
    Downloading(UpdateCheck),
    Applied(ApplyOutcome),
    Error(String),
}

pub(super) struct UpdateDialog {
    source: UpdateSource,
    state: UpdateUiState,
    job: Option<mpsc::Receiver<UpdateJobResult>>,
    feedback: Option<String>,
}

impl UpdateDialog {
    pub(super) fn start_check(source: UpdateSource, ctx: &Context) -> Self {
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        std::thread::spawn(move || {
            let result = updater::check_for_updates(source);
            let _ = tx.send(UpdateJobResult::Checked(result));
            repaint.request_repaint();
        });
        Self {
            source,
            state: UpdateUiState::Checking,
            job: Some(rx),
            feedback: None,
        }
    }

    fn restart_check(&mut self, ctx: &Context) {
        *self = Self::start_check(self.source, ctx);
    }

    fn start_apply(&mut self, info: UpdateCheck, ctx: &Context) {
        let (tx, rx) = mpsc::channel();
        let repaint = ctx.clone();
        let info_for_worker = info.clone();
        std::thread::spawn(move || {
            let result = updater::apply_update(&info_for_worker, None);
            let _ = tx.send(UpdateJobResult::Applied(result));
            repaint.request_repaint();
        });
        self.state = UpdateUiState::Downloading(info);
        self.job = Some(rx);
        self.feedback = None;
    }

    fn poll(&mut self, ctx: &Context) {
        if let Some(rx) = &self.job {
            match rx.try_recv() {
                Ok(UpdateJobResult::Checked(Ok(info))) => {
                    self.state = UpdateUiState::Checked(info);
                    self.job = None;
                }
                Ok(UpdateJobResult::Checked(Err(err))) => {
                    self.state = UpdateUiState::Error(err);
                    self.job = None;
                }
                Ok(UpdateJobResult::Applied(Ok(outcome))) => {
                    self.state = UpdateUiState::Applied(outcome);
                    self.job = None;
                }
                Ok(UpdateJobResult::Applied(Err(err))) => {
                    self.state = UpdateUiState::Error(err);
                    self.job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint_after(Duration::from_millis(100));
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.state = UpdateUiState::Error("Update worker stopped unexpectedly.".into());
                    self.job = None;
                }
            }
        }
    }
}

fn action_button_label(kind: InstallKind) -> &'static str {
    match kind {
        InstallKind::MacOsAppBundle => "Download & Open .dmg",
        InstallKind::WindowsInstaller => "Download & Run Installer",
        InstallKind::PortableTarGz | InstallKind::PortableTarXz | InstallKind::PortableZip => {
            "Download & Install"
        }
        InstallKind::LinuxDeb
        | InstallKind::LinuxRpm
        | InstallKind::LinuxArchPkg
        | InstallKind::FreeBsdPkg => "Download Package",
    }
}

impl Zeus {
    pub(super) fn open_update_dialog(&mut self, ctx: &Context) {
        self.update_dialog = Some(UpdateDialog::start_check(UpdateSource::Auto, ctx));
    }

    pub(super) fn update_dialog_window(&mut self, ctx: &Context) {
        let Some(mut dialog) = self.update_dialog.take() else {
            return;
        };
        dialog.poll(ctx);

        let mut open = true;
        let current = updater::current_version().display_dotted();
        egui::Window::new("Software Update")
            .open(&mut open)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .default_width(480.0)
            .frame(egui::Frame::window(&ctx.style()).inner_margin(Margin::same(16)))
            .show(ctx, |ui| {
                ui.set_width(480.0);
                ui.spacing_mut().item_spacing = vec2(8.0, 8.0);
                ui.horizontal(|ui| {
                    ui.label(RichText::new(format!("Installed: v{current}")).strong());
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        let busy = dialog.job.is_some();
                        if ui
                            .add_enabled(!busy, egui::Button::new("Recheck"))
                            .clicked()
                        {
                            dialog.restart_check(ctx);
                        }
                        egui::ComboBox::from_id_salt("update-source")
                            .selected_text(match dialog.source {
                                UpdateSource::Auto => "Auto",
                                UpdateSource::GitHub => "GitHub",
                                UpdateSource::GitLab => "GitLab",
                            })
                            .show_ui(ui, |ui| {
                                ui.selectable_value(&mut dialog.source, UpdateSource::Auto, "Auto");
                                ui.selectable_value(
                                    &mut dialog.source,
                                    UpdateSource::GitHub,
                                    "GitHub",
                                );
                                ui.selectable_value(
                                    &mut dialog.source,
                                    UpdateSource::GitLab,
                                    "GitLab",
                                );
                            });
                    });
                });
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);

                let mut trigger_apply: Option<UpdateCheck> = None;
                let mut trigger_retry = false;
                let mut open_url: Option<String> = None;

                match &dialog.state {
                    UpdateUiState::Checking => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label("Checking GitHub / GitLab releases…");
                        });
                    }
                    UpdateUiState::Checked(info) => {
                        if !info.update_available {
                            ui.horizontal(|ui| {
                                ui.label(
                                    RichText::new("Up to date")
                                        .strong()
                                        .color(palette().success),
                                );
                                ui.label(format!(
                                    "v{} is the latest release on {}.",
                                    info.latest_version, info.source
                                ));
                            });
                            ui.add_space(6.0);
                            if ui.button("Open Release Page").clicked() {
                                open_url = Some(info.release_url.clone());
                            }
                            ui.add_space(4.0);
                        } else {
                            ui.label(
                                RichText::new(format!(
                                    "Update available: v{} → {}",
                                    info.current_version, info.latest_tag
                                ))
                                .strong()
                                .color(palette().accent),
                            );
                            small(
                                ui,
                                format!(
                                    "Source: {}  ·  {}",
                                    info.source,
                                    info.install_kind.label()
                                ),
                            );
                            if let Some(asset) = &info.selected_asset {
                                small(ui, format!("Package: {}", asset.name));
                            } else {
                                small(ui, "No prebuilt package matched this platform.");
                            }
                            if !info.notes.trim().is_empty() {
                                ui.add_space(6.0);
                                section_label(ui, "Release notes");
                                ScrollArea::vertical()
                                    .max_height(180.0)
                                    .id_salt("update-release-notes")
                                    .show(ui, |ui| {
                                        ui.label(info.notes.trim());
                                    });
                            }
                            ui.add_space(8.0);
                            ui.horizontal(|ui| {
                                let can_apply =
                                    info.selected_asset.is_some() && info.checksum_asset.is_some();
                                if ui
                                    .add_enabled_ui(can_apply, |ui| {
                                        primary(ui, action_button_label(info.install_kind))
                                    })
                                    .inner
                                    .clicked()
                                {
                                    trigger_apply = Some(info.clone());
                                }
                                if ui.button("Open Release Page").clicked() {
                                    open_url = Some(info.release_url.clone());
                                }
                            });
                        }
                    }
                    UpdateUiState::Downloading(info) => {
                        ui.horizontal(|ui| {
                            ui.spinner();
                            ui.label(format!(
                                "Downloading {} and verifying SHA-256…",
                                info.latest_tag
                            ));
                        });
                    }
                    UpdateUiState::Applied(outcome) => match outcome {
                        ApplyOutcome::ReplacedInPlace {
                            updated_binaries,
                            target_dir,
                            sha256,
                            ..
                        } => {
                            ui.label(
                                RichText::new("Update installed")
                                    .strong()
                                    .color(palette().teal),
                            );
                            ui.label(format!(
                                "Updated {} in {}.",
                                updated_binaries.join(", "),
                                target_dir.display()
                            ));
                            small(
                                ui,
                                format!("SHA-256 verified: {}", &sha256[..16.min(sha256.len())]),
                            );
                            ui.add_space(4.0);
                            ui.label("Restart Hand of Zeus to use the updated version.");
                        }
                        ApplyOutcome::LaunchedInstaller {
                            sha256, message, ..
                        }
                        | ApplyOutcome::OpenedInstaller {
                            sha256, message, ..
                        } => {
                            ui.label(
                                RichText::new("Installer ready")
                                    .strong()
                                    .color(palette().teal),
                            );
                            ui.label(message);
                            small(
                                ui,
                                format!("SHA-256 verified: {}", &sha256[..16.min(sha256.len())]),
                            );
                        }
                        ApplyOutcome::DownloadedPackage {
                            path,
                            sha256,
                            install_command,
                        } => {
                            ui.label(
                                RichText::new("Package downloaded & verified")
                                    .strong()
                                    .color(palette().teal),
                            );
                            ui.label(format!("Saved to {}", path.display()));
                            small(
                                ui,
                                format!("SHA-256 verified: {}", &sha256[..16.min(sha256.len())]),
                            );
                            ui.add_space(6.0);
                            ui.monospace(install_command);
                            if ui.button("Copy install command").clicked() {
                                ctx.copy_text(install_command.clone());
                                dialog.feedback = Some("Install command copied.".into());
                            }
                        }
                    },
                    UpdateUiState::Error(err) => {
                        ui.label(
                            RichText::new("Update failed")
                                .strong()
                                .color(palette().warm),
                        );
                        ui.label(err);
                        ui.add_space(6.0);
                        ui.horizontal(|ui| {
                            if ui.button("Retry").clicked() {
                                trigger_retry = true;
                            }
                            if ui.button("Open Releases Page").clicked() {
                                let fallback = match dialog.source {
                                    UpdateSource::GitLab => updater::GITLAB_RELEASES_PAGE,
                                    _ => updater::GITHUB_RELEASES_PAGE,
                                };
                                open_url = Some(fallback.to_owned());
                            }
                        });
                    }
                }

                if let Some(msg) = &dialog.feedback {
                    ui.add_space(4.0);
                    small(ui, msg);
                }

                if let Some(info) = trigger_apply {
                    dialog.start_apply(info, ctx);
                } else if trigger_retry {
                    dialog.restart_check(ctx);
                }
                if let Some(url) = open_url
                    && let Err(err) = updater::open_url_in_browser(&url)
                {
                    dialog.feedback = Some(err);
                }
            });

        if open {
            self.update_dialog = Some(dialog);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::updater::ReleaseAsset;

    fn render_once(ctx: &Context, app: &mut Zeus) {
        let raw = egui::RawInput {
            screen_rect: Some(egui::Rect::from_min_size(
                egui::pos2(0.0, 0.0),
                vec2(1024.0, 720.0),
            )),
            ..Default::default()
        };
        let _ = ctx.run(raw, |ctx| {
            app.update_dialog_window(ctx);
        });
    }

    #[test]
    fn update_dialog_renders_all_states() {
        let ctx = Context::default();
        let document = Document::sample().unwrap();
        let mut app = Zeus::new(
            &ctx,
            Opened {
                document,
                project: None,
            },
            None,
        );

        let sample_check = UpdateCheck {
            current_version: "0.5.4.1".into(),
            latest_version: "0.5.5".into(),
            latest_tag: "v0.5.5".into(),
            update_available: true,
            source: "github".into(),
            release_url: updater::GITHUB_RELEASES_PAGE.into(),
            notes: "Added opt-in self-updater.".into(),
            install_kind: InstallKind::PortableTarGz,
            selected_asset: Some(ReleaseAsset {
                name: "hand-of-zeus-0.5.5-linux-x86_64.tar.gz".into(),
                url: "https://github.com/bnelabs/hand-of-zeus/releases/download/v0.5.5/hand-of-zeus-0.5.5-linux-x86_64.tar.gz".into(),
                size: Some(12345),
            }),
            checksum_asset: Some(ReleaseAsset {
                name: "SHA256SUMS.txt".into(),
                url: "https://github.com/bnelabs/hand-of-zeus/releases/download/v0.5.5/SHA256SUMS.txt".into(),
                size: Some(512),
            }),
        };

        let mut up_to_date = sample_check.clone();
        up_to_date.update_available = false;
        up_to_date.latest_version = "0.5.4.1".into();

        let states = [
            UpdateUiState::Checking,
            UpdateUiState::Checked(up_to_date),
            UpdateUiState::Checked(sample_check.clone()),
            UpdateUiState::Downloading(sample_check),
            UpdateUiState::Applied(ApplyOutcome::ReplacedInPlace {
                updated_binaries: vec!["zeus".into(), "zeus-headless".into()],
                target_dir: PathBuf::from("/tmp/bin"),
                sha256: "a".repeat(64),
                restart_required: true,
            }),
            UpdateUiState::Applied(ApplyOutcome::DownloadedPackage {
                path: PathBuf::from("/tmp/hand-of-zeus_0.5.5_amd64.deb"),
                sha256: "b".repeat(64),
                install_command: "sudo apt install '/tmp/hand-of-zeus_0.5.5_amd64.deb'".into(),
            }),
            UpdateUiState::Error("Network unreachable".into()),
        ];

        for state in states {
            app.update_dialog = Some(UpdateDialog {
                source: UpdateSource::Auto,
                state,
                job: None,
                feedback: None,
            });
            render_once(&ctx, &mut app);
            assert!(app.update_dialog.is_some());
        }
    }
}
