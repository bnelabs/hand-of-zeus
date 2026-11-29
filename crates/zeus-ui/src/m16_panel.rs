#![forbid(unsafe_code)]
//! Collaboration (CRDT / `zeus-sync`), Declarative Plugin UI Panels,
//! and Cryptographic Autonomous Verification Evidence Viewer.

use super::*;
use eframe::egui::{RichText, ScrollArea, TextEdit};
use zeus_core::collab::{CrdtLog, MutationKind, SyncClient};
use zeus_core::evidence_chain::{EvidenceChain, VerificationStatus};
use zeus_script::{PluginUiPanel, UiTreeNode, UiWidget};

impl Zeus {
    pub(super) fn m16_panel_window(&mut self, ctx: &Context) {
        if !self.workstation.show_m16_panel {
            return;
        }
        let mut open = self.workstation.show_m16_panel;
        let sample_sha = self.document.analysis.hash.clone();

        egui::Window::new("Collaboration, Plugins & Evidence")
            .open(&mut open)
            .default_width(680.0)
            .default_height(520.0)
            .show(ctx, |ui| {
                ScrollArea::vertical().show(ui, |ui| {
                    ui.heading("1. Multiplayer CRDT Sync");
                    ui.horizontal(|ui| {
                        small(ui, "Peer:");
                        ui.add(
                            TextEdit::singleline(&mut self.workstation.collab_peer_id)
                                .desired_width(90.0),
                        );
                        small(ui, "Server:");
                        ui.add(
                            TextEdit::singleline(&mut self.workstation.collab_server_url)
                                .desired_width(180.0),
                        );
                        small(ui, "Token:");
                        ui.add(
                            TextEdit::singleline(&mut self.workstation.collab_token)
                                .password(true)
                                .desired_width(100.0),
                        );
                    });
                    ui.horizontal(|ui| {
                        if ui.button("Snapshot Local Notes -> CRDT").clicked() {
                            let peer = self.workstation.collab_peer_id.trim().to_owned();
                            let log = self
                                .workstation
                                .collab_log
                                .get_or_insert_with(|| CrdtLog::new(&sample_sha, &peer));
                            let mut count = 0usize;
                            for (&addr, ann) in &self.annotations {
                                if !ann.label.is_empty() {
                                    log.record_local(
                                        1,
                                        MutationKind::SetSymbolName {
                                            address: addr,
                                            name: ann.label.clone(),
                                        },
                                    );
                                    count += 1;
                                }
                                if !ann.note.is_empty() {
                                    log.record_local(
                                        1,
                                        MutationKind::SetComment {
                                            address: addr,
                                            comment: ann.note.clone(),
                                        },
                                    );
                                    count += 1;
                                }
                            }
                            self.workstation.collab_status = Some(format!(
                                "Recorded {count} mutation(s); total ops={}.",
                                log.ops.len()
                            ));
                        }
                        if primary(ui, "Sync Bidirectional").clicked() {
                            let peer = self.workstation.collab_peer_id.trim().to_owned();
                            let log = self
                                .workstation
                                .collab_log
                                .get_or_insert_with(|| CrdtLog::new(&sample_sha, &peer));
                            let tok = (!self.workstation.collab_token.trim().is_empty())
                                .then(|| self.workstation.collab_token.trim().to_owned());
                            let client = SyncClient::new(&self.workstation.collab_server_url, tok);
                            match client.sync_bidirectional(log) {
                                Ok((push, pull)) => {
                                    let proj = log.project();
                                    let mut applied = 0usize;
                                    for (addr, label) in &proj.symbols {
                                        self.annotations.entry(*addr).or_default().label =
                                            label.clone();
                                        applied += 1;
                                    }
                                    for (addr, note) in &proj.comments {
                                        self.annotations.entry(*addr).or_default().note =
                                            note.clone();
                                        applied += 1;
                                    }
                                    if applied > 0 {
                                        self.dirty = true;
                                    }
                                    self.workstation.collab_status = Some(format!(
                                        "Pushed {}, pulled {} (total ops={}, conflicts={}).",
                                        push.accepted,
                                        pull.accepted,
                                        proj.conflicts.len() + log.ops.len() - proj.conflicts.len(),
                                        proj.conflicts.len()
                                    ));
                                }
                                Err(err) => {
                                    self.workstation.collab_status =
                                        Some(format!("Sync error: {err}"));
                                }
                            }
                        }
                    });
                    if let Some(status) = &self.workstation.collab_status {
                        small(ui, status);
                    }
                    if let Some(log) = &self.workstation.collab_log {
                        let proj = log.project();
                        small(
                            ui,
                            format!(
                                "CRDT ops={} | conflicts={} | symbols={} | comments={}",
                                log.ops.len(),
                                proj.conflicts.len(),
                                proj.symbols.len(),
                                proj.comments.len()
                            ),
                        );
                        if !proj.conflicts.is_empty() {
                            for c in &proj.conflicts {
                                mono(
                                    ui,
                                    format!(
                                        "CONFLICT {} winner={} loser={} ({})",
                                        c.target_key,
                                        c.winner.key_string(),
                                        c.loser.key_string(),
                                        c.reason
                                    ),
                                    palette().warm,
                                );
                            }
                        }
                    }

                    ui.separator();
                    ui.heading(format!(
                        "2. Plugin UI Panels ({})",
                        self.workstation.plugin_panels.len()
                    ));
                    if self.workstation.plugin_panels.is_empty() {
                        small(ui, "No plugin UI panels registered yet.");
                    } else {
                        for panel in &self.workstation.plugin_panels {
                            render_plugin_panel(ui, panel);
                        }
                    }

                    ui.separator();
                    ui.heading("3. Autonomous Cryptographic Evidence Chain");
                    let chain = self
                        .workstation
                        .evidence_chain
                        .as_ref()
                        .cloned()
                        .unwrap_or_else(|| EvidenceChain::new(&sample_sha));
                    let rep = chain.verify_chain(&sample_sha, None);
                    let badge = if rep.valid {
                        format!(
                            "VALID ({} entries, head {}…)",
                            rep.entry_count,
                            &rep.head_hash[..rep.head_hash.len().min(12)]
                        )
                    } else {
                        format!("INVALID ({} error(s))", rep.errors.len())
                    };
                    mono(
                        ui,
                        badge,
                        if rep.valid {
                            palette().teal
                        } else {
                            palette().warm
                        },
                    );
                    for entry in &chain.entries {
                        let status_tag = match entry.status {
                            VerificationStatus::Verified => "VERIFIED",
                            VerificationStatus::Refuted => "REFUTED",
                            VerificationStatus::Inconclusive => "INCONCLUSIVE",
                        };
                        mono(
                            ui,
                            format!(
                                "#{} [{}] {} @ {} ({}) rev={} hash={}…",
                                entry.seq,
                                status_tag,
                                entry.hypothesis_kind,
                                entry.location.as_deref().unwrap_or("-"),
                                entry.engine,
                                entry.mapping_revision,
                                &entry.entry_hash[..entry.entry_hash.len().min(10)]
                            ),
                            palette().fg,
                        );
                    }
                });
            });
        self.workstation.show_m16_panel = open;
    }
}

fn render_plugin_panel(ui: &mut Ui, panel: &PluginUiPanel) {
    ui.group(|ui| {
        ui.label(RichText::new(format_panel_summary(panel)).strong());
        for widget in &panel.widgets {
            match widget {
                UiWidget::Metric { label, value } => {
                    ui.horizontal(|ui| {
                        small(ui, format!("{label}:"));
                        mono(ui, value, palette().accent);
                    });
                }
                UiWidget::Badge { label, tone } => {
                    let color = if tone == "warn" {
                        palette().warm
                    } else {
                        palette().teal
                    };
                    mono(ui, format!("[{label}]"), color);
                }
                UiWidget::Markdown { text } => {
                    ui.label(text);
                }
                UiWidget::Table { columns, rows } => {
                    mono(ui, columns.join(" | "), palette().soft);
                    for row in rows.iter().take(12) {
                        mono(ui, row.join(" | "), palette().fg);
                    }
                }
                UiWidget::Tree { nodes } => {
                    for node in nodes {
                        render_tree_node(ui, node);
                    }
                }
            }
        }
    });
}

fn render_tree_node(ui: &mut Ui, node: &UiTreeNode) {
    if node.children.is_empty() {
        mono(ui, &node.label, palette().soft);
    } else {
        ui.collapsing(&node.label, |ui| {
            for child in &node.children {
                render_tree_node(ui, child);
            }
        });
    }
}

pub(crate) fn format_panel_summary(panel: &PluginUiPanel) -> String {
    format!(
        "{} ({}): {} widget(s)",
        panel.title,
        panel.plugin,
        panel.widgets.len()
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::evidence_chain::{ExperimentBounds, NewEvidenceRecord};

    #[test]
    fn m16_panel_formats_widgets_and_verifies_evidence_summary() {
        let panel = PluginUiPanel {
            plugin: "z3-solver".into(),
            title: "Recovered Keys".into(),
            widgets: vec![
                UiWidget::Metric {
                    label: "Keys".into(),
                    value: "1".into(),
                },
                UiWidget::Table {
                    columns: vec!["Addr".into(), "Key".into()],
                    rows: vec![vec!["0x1000".into(), "0x5A".into()]],
                },
            ],
        };
        assert_eq!(
            format_panel_summary(&panel),
            "Recovered Keys (z3-solver): 2 widget(s)"
        );

        let mut chain = EvidenceChain::new("sample_sha");
        chain.append(NewEvidenceRecord {
            mapping_revision: 1,
            hypothesis_kind: "decrypt_buffer".into(),
            location: Some("0x1000".into()),
            claim: "XOR key 0x5A".into(),
            engine: "zir_emulator".into(),
            status: VerificationStatus::Verified,
            bounds: ExperimentBounds {
                max_steps: 1000,
                timeout_ms: 1000,
                steps_used: 12,
                elapsed_ms: 1,
            },
            inputs: serde_json::json!({}),
            outputs: serde_json::json!({}),
            witness: Some("SECRET".into()),
            committed: true,
            committed_op_ids: vec![],
        });
        assert!(chain.verify_chain("sample_sha", Some(1)).valid);
    }
}
