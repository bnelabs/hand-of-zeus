#![forbid(unsafe_code)]
//! Collaboration (CRDT / `zeus-sync`), Declarative Plugin UI Panels,
//! and Cryptographic Autonomous Verification Evidence Viewer.

use super::*;
use eframe::egui::{RichText, ScrollArea, TextEdit};
use zeus_core::collab::{CrdtLog, MutationKind, SyncClient};
use zeus_core::evidence_chain::{EvidenceChain, VerificationStatus};
use zeus_script::{
    InstalledPluginInfo, PluginRegistry, PluginUiPanel, TrustedKeyRing, UiTreeNode, UiWidget,
};

impl Zeus {
    pub(super) fn m16_panel_window(&mut self, ctx: &Context) {
        if !self.workstation.show_m16_panel {
            return;
        }
        let mut open = self.workstation.show_m16_panel;
        egui::Window::new("Collaboration, Plugins, Symbols & Evidence")
            .open(&mut open)
            .default_width(720.0)
            .default_height(560.0)
            .show(ctx, |ui| {
                self.draw_m16_panel_contents(ui);
            });
        self.workstation.show_m16_panel = open;
    }

    pub(crate) fn run_registered_plugin_on_document(&mut self, name: &str) {
        let reg = match PluginRegistry::open(&self.workstation.plugin_registry_dir) {
            Ok(r) => r,
            Err(e) => {
                self.workstation.plugin_registry_status = Some(format!("Registry error: {e}"));
                return;
            }
        };
        let trimmed_ring = self.workstation.plugin_trusted_keys_path.trim();
        let ring = if trimmed_ring.is_empty() || !std::path::Path::new(trimmed_ring).exists() {
            None
        } else {
            TrustedKeyRing::load_toml(std::path::Path::new(trimmed_ring)).ok()
        };
        let types = Arc::new(self.workstation.type_library.clone());
        let sdk_dir = std::path::Path::new("crates/zeus-script/sdk");
        let sdk_opt = sdk_dir.exists().then_some(sdk_dir);
        match reg.run_registered_with_notes(
            name,
            Arc::clone(&self.document),
            types,
            &self.annotations,
            &serde_json::json!({}),
            ring.as_ref(),
            None,
            sdk_opt,
        ) {
            Ok((res, report)) => {
                let applied = self.apply_script_mutations(res.mutations);
                for panel in res.ui_panels {
                    self.workstation.plugin_panels.push(panel);
                }
                self.workstation.plugin_registry_status = Some(format!(
                    "Ran '{}' (trusted={}, applied {} mutation(s))",
                    report.manifest.name, report.trusted_signer, applied
                ));
            }
            Err(e) => {
                self.workstation.plugin_registry_status =
                    Some(format!("Plugin '{}' failed: {e}", name));
            }
        }
    }

    pub(crate) fn scan_symbol_server_dirs(&mut self) -> Result<usize, String> {
        let mut applied_total = 0usize;
        let dirs = self.workstation.symbol_server_dirs.clone();
        for dir in dirs {
            let root = std::path::Path::new(dir.trim());
            if !root.exists() {
                continue;
            }
            let mut stack = vec![root.to_path_buf()];
            while let Some(cur) = stack.pop() {
                let Ok(entries) = std::fs::read_dir(&cur) else {
                    continue;
                };
                for entry in entries.flatten() {
                    let p = entry.path();
                    if p.is_dir() {
                        stack.push(p);
                        continue;
                    }
                    let is_pdb = p
                        .extension()
                        .and_then(|e| e.to_str())
                        .is_some_and(|e| e.eq_ignore_ascii_case("pdb"));
                    let is_dsym_dwarf = p
                        .components()
                        .any(|c| c.as_os_str().to_string_lossy().ends_with(".dSYM"))
                        && p.parent()
                            .and_then(|par| par.file_name())
                            .is_some_and(|n| n == "DWARF");
                    if is_pdb {
                        let doc = Arc::make_mut(&mut self.document);
                        if let Ok(info) = zeus_formats::debuginfo::apply_pdb_file(
                            &mut doc.analysis.layout,
                            &p,
                            true,
                        ) {
                            doc.analysis.sync_symbols_from_layout();
                            let _ = zeus_types::import_debug_info(
                                &info,
                                &mut self.workstation.type_library,
                            );
                            applied_total += info.functions.len().max(1);
                        }
                    } else if is_dsym_dwarf && let Ok(payload) = std::fs::read(&p) {
                        let doc = Arc::make_mut(&mut self.document);
                        if let Some(info) = zeus_formats::debuginfo::parse_dwarf_from_payload(
                            &payload,
                            &doc.analysis.layout,
                        ) {
                            let added = zeus_types::import_debug_info(
                                &info,
                                &mut self.workstation.type_library,
                            );
                            applied_total += added.max(info.functions.len());
                        }
                    }
                }
            }
        }
        if applied_total > 0 {
            self.decompile_result.clear();
            self.decompile_job = None;
            self.dirty = true;
        }
        Ok(applied_total)
    }

    pub(super) fn draw_m16_panel_contents(&mut self, ui: &mut Ui) {
        let sample_sha = self.document.analysis.hash.clone();
        let mut jump_target: Option<u64> = None;
        let mut action_feedback: Option<String> = None;
        ScrollArea::vertical().show(ui, |ui| {
            ui.heading("1. Multiplayer CRDT Sync & Security (TLS / OIDC)");
            ui.horizontal(|ui| {
                small(ui, "Peer:");
                ui.add(
                    TextEdit::singleline(&mut self.workstation.collab_peer_id).desired_width(90.0),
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
                small(ui, "CA Cert:");
                let mut ca = self
                    .workstation
                    .sync_security
                    .ca_cert_path
                    .clone()
                    .unwrap_or_default();
                if ui
                    .add(
                        TextEdit::singleline(&mut ca)
                            .hint_text("/path/to/ca.pem")
                            .desired_width(150.0),
                    )
                    .changed()
                {
                    self.workstation.sync_security.ca_cert_path =
                        (!ca.trim().is_empty()).then_some(ca);
                    self.dirty = true;
                }
                if ui
                    .checkbox(&mut self.workstation.sync_security.verify_tls, "Verify TLS")
                    .changed()
                {
                    self.dirty = true;
                }
                small(ui, "OIDC:");
                let mut oidc = self
                    .workstation
                    .sync_security
                    .oidc_issuer
                    .clone()
                    .unwrap_or_default();
                if ui
                    .add(
                        TextEdit::singleline(&mut oidc)
                            .hint_text("https://idp.example.com")
                            .desired_width(150.0),
                    )
                    .changed()
                {
                    self.workstation.sync_security.oidc_issuer =
                        (!oidc.trim().is_empty()).then_some(oidc);
                    self.dirty = true;
                }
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
                    let client = SyncClient::new(&self.workstation.collab_server_url, tok)
                        .with_security(self.workstation.sync_security.clone());
                    match client.sync_bidirectional(log) {
                        Ok((push, pull)) => {
                            let proj = log.project();
                            let mut applied = 0usize;
                            for (addr, label) in &proj.symbols {
                                self.annotations.entry(*addr).or_default().label = label.clone();
                                applied += 1;
                            }
                            for (addr, note) in &proj.comments {
                                self.annotations.entry(*addr).or_default().note = note.clone();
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
                            self.workstation.collab_status = Some(format!("Sync error: {err}"));
                        }
                    }
                }
                if ui.button("Refresh Peers").clicked() {
                    let tok = (!self.workstation.collab_token.trim().is_empty())
                        .then(|| self.workstation.collab_token.trim().to_owned());
                    let client = SyncClient::new(&self.workstation.collab_server_url, tok)
                        .with_security(self.workstation.sync_security.clone());
                    let peer = self.workstation.collab_peer_id.trim().to_owned();
                    let _ = client.update_presence(
                        &sample_sha,
                        &peer,
                        self.address,
                        self.document
                            .analysis
                            .function(self.address)
                            .map_or("entry", |f| f.name.as_str()),
                        "active",
                    );
                    match client.get_presence(&sample_sha) {
                        Ok(peers) => {
                            self.workstation.collab_peers = peers;
                        }
                        Err(err) => {
                            self.workstation.collab_status = Some(format!("Presence error: {err}"));
                        }
                    }
                }
                if ui.button("Open Visual Conflict Diff").clicked() {
                    if self.workstation.dock.enabled {
                        self.workstation
                            .dock
                            .focus_or_open_pane(dock::PaneKind::CrdtDiff);
                    } else {
                        self.workstation.diff_view.show_crdt_window = true;
                    }
                }
            });
            if !self.workstation.collab_peers.is_empty() {
                small(
                    ui,
                    format!("Active peers ({}):", self.workstation.collab_peers.len()),
                );
                for p in &self.workstation.collab_peers {
                    mono(
                        ui,
                        format!(
                            "  {} @ 0x{:X} ({}) [{}]",
                            p.peer_id, p.address, p.function_name, p.status
                        ),
                        palette().teal,
                    );
                }
            }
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
                    let mut chosen_resolution: Option<(String, String)> = None;
                    for c in &proj.conflicts {
                        ui.horizontal(|ui| {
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
                            if ui.small_button("Keep Winner").clicked() {
                                chosen_resolution =
                                    Some((c.target_key.clone(), c.winner_hash.clone()));
                            }
                            if ui.small_button("Pick Loser").clicked() {
                                chosen_resolution =
                                    Some((c.target_key.clone(), c.loser_hash.clone()));
                            }
                        });
                    }
                    if let Some((target_key, chosen_hash)) = chosen_resolution
                        && let Some(log_mut) = self.workstation.collab_log.as_mut()
                    {
                        let _ = log_mut.resolve_conflict(&target_key, &chosen_hash, 1);
                        self.dirty = true;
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
                    render_plugin_panel(ui, panel, &mut jump_target, &mut action_feedback);
                }
            }
            if let Some(addr) = jump_target {
                self.jump(addr, None);
            }
            if let Some(msg) = action_feedback {
                self.workstation.collab_status = Some(msg);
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
                let sig_badge = match (&entry.signer_pubkey_hex, &entry.signature_hex) {
                    (Some(pk), Some(_)) => {
                        format!(" [SIGNED P-256:{}…]", &pk[..pk.len().min(8)])
                    }
                    _ => String::new(),
                };
                mono(
                    ui,
                    format!(
                        "#{} [{}]{} {} @ {} ({}) rev={} hash={}…",
                        entry.seq,
                        status_tag,
                        sig_badge,
                        entry.hypothesis_kind,
                        entry.location.as_deref().unwrap_or("-"),
                        entry.engine,
                        entry.mapping_revision,
                        &entry.entry_hash[..entry.entry_hash.len().min(10)]
                    ),
                    palette().fg,
                );
            }

            ui.separator();
            ui.heading("4. Signed Plugin Registry (P-256)");
            ui.horizontal(|ui| {
                small(ui, "Registry:");
                ui.add(
                    TextEdit::singleline(&mut self.workstation.plugin_registry_dir)
                        .desired_width(150.0),
                );
                small(ui, "Trusted Keys:");
                ui.add(
                    TextEdit::singleline(&mut self.workstation.plugin_trusted_keys_path)
                        .desired_width(190.0),
                );
                if ui.button("Refresh & Verify").clicked() {
                    match load_and_verify_registry(
                        &self.workstation.plugin_registry_dir,
                        &self.workstation.plugin_trusted_keys_path,
                    ) {
                        Ok(list) => {
                            let verified = list.iter().filter(|p| p.verified).count();
                            let trusted = list.iter().filter(|p| p.trusted_signer).count();
                            self.workstation.plugin_registry_status = Some(format!(
                                "{} plugin(s), {} verified, {} trusted-key",
                                list.len(),
                                verified,
                                trusted
                            ));
                            self.workstation.plugin_registry_entries = list;
                        }
                        Err(e) => {
                            self.workstation.plugin_registry_status =
                                Some(format!("Registry error: {e}"));
                        }
                    }
                }
            });
            ui.horizontal(|ui| {
                small(ui, "Install dir:");
                ui.add(
                    TextEdit::singleline(&mut self.workstation.plugin_install_path)
                        .hint_text("/path/to/signed-plugin-dir")
                        .desired_width(240.0),
                );
                if ui.button("Install Plugin").clicked() {
                    let src = self.workstation.plugin_install_path.trim().to_owned();
                    if !src.is_empty() {
                        let trimmed = self.workstation.plugin_trusted_keys_path.trim();
                        let ring = if trimmed.is_empty() || !std::path::Path::new(trimmed).exists()
                        {
                            None
                        } else {
                            TrustedKeyRing::load_toml(std::path::Path::new(trimmed)).ok()
                        };
                        match PluginRegistry::open(&self.workstation.plugin_registry_dir).and_then(
                            |mut reg| reg.install(std::path::Path::new(&src), ring.as_ref(), true),
                        ) {
                            Ok(rep) => {
                                self.workstation.plugin_registry_status = Some(format!(
                                    "Installed '{}' (verified={})",
                                    rep.manifest.name, rep.verified
                                ));
                                if let Ok(list) = load_and_verify_registry(
                                    &self.workstation.plugin_registry_dir,
                                    &self.workstation.plugin_trusted_keys_path,
                                ) {
                                    self.workstation.plugin_registry_entries = list;
                                }
                            }
                            Err(e) => {
                                self.workstation.plugin_registry_status =
                                    Some(format!("Install error: {e}"));
                            }
                        }
                    }
                }
            });
            if let Some(status) = &self.workstation.plugin_registry_status {
                small(ui, status);
            }
            let mut toggle_action: Option<(String, bool)> = None;
            let mut run_plugin_name: Option<String> = None;
            for info in &self.workstation.plugin_registry_entries {
                ui.horizontal(|ui| {
                    let badge = format_registry_plugin_badge(info);
                    let color = if info.verified && info.trusted_signer {
                        palette().teal
                    } else if info.verified {
                        palette().fg
                    } else {
                        palette().warm
                    };
                    mono(ui, badge, color);
                    small(
                        ui,
                        format!(
                            "role={:?} caps=[{}]",
                            info.role,
                            info.capabilities.join(", ")
                        ),
                    );
                    let label = if info.enabled { "Disable" } else { "Enable" };
                    if ui.button(label).clicked() {
                        toggle_action = Some((info.name.clone(), !info.enabled));
                    }
                    if info.enabled
                        && info.verified
                        && ui.small_button("Run on Current Binary").clicked()
                    {
                        run_plugin_name = Some(info.name.clone());
                    }
                });
            }
            if let Some(name) = run_plugin_name {
                self.run_registered_plugin_on_document(&name);
            }
            if let Some((name, enable)) = toggle_action {
                match PluginRegistry::open(&self.workstation.plugin_registry_dir)
                    .and_then(|mut reg| reg.set_enabled(&name, enable))
                {
                    Ok(()) => {
                        self.workstation.plugin_registry_status = Some(format!(
                            "{} plugin '{}'",
                            if enable { "Enabled" } else { "Disabled" },
                            name
                        ));
                        if let Ok(list) = load_and_verify_registry(
                            &self.workstation.plugin_registry_dir,
                            &self.workstation.plugin_trusted_keys_path,
                        ) {
                            self.workstation.plugin_registry_entries = list;
                        }
                    }
                    Err(e) => {
                        self.workstation.plugin_registry_status =
                            Some(format!("Toggle error: {e}"));
                    }
                }
            }

            ui.separator();
            ui.heading("5. Symbol Server / Local .dSYM & debuginfod");
            ui.horizontal(|ui| {
                ui.add(
                    TextEdit::singleline(&mut self.workstation.new_symbol_dir_input)
                        .hint_text("/path/to/symbols-or-dsym-cache")
                        .desired_width(240.0),
                );
                if ui.button("Add Dir").clicked() {
                    let dir = self.workstation.new_symbol_dir_input.trim().to_owned();
                    if !dir.is_empty() && !self.workstation.symbol_server_dirs.contains(&dir) {
                        self.workstation.symbol_server_dirs.push(dir);
                        self.workstation.new_symbol_dir_input.clear();
                        self.dirty = true;
                    }
                }
                if ui.button("Scan & Apply Symbols").clicked() {
                    match self.scan_symbol_server_dirs() {
                        Ok(n) => {
                            self.workstation.symbol_server_status =
                                Some(format!("Applied {n} debug symbol(s)/type(s)."));
                        }
                        Err(e) => {
                            self.workstation.symbol_server_status = Some(e);
                        }
                    }
                }
            });
            let mut remove_sym_dir: Option<usize> = None;
            for (idx, dir) in self.workstation.symbol_server_dirs.iter().enumerate() {
                ui.horizontal(|ui| {
                    mono(ui, dir, palette().soft);
                    if ui.small_button("Remove").clicked() {
                        remove_sym_dir = Some(idx);
                    }
                });
            }
            if let Some(idx) = remove_sym_dir {
                self.workstation.symbol_server_dirs.remove(idx);
                self.dirty = true;
            }
            if let Some(status) = &self.workstation.symbol_server_status {
                small(ui, status);
            }
        });
    }
}

fn render_plugin_panel(
    ui: &mut Ui,
    panel: &PluginUiPanel,
    jump_target: &mut Option<u64>,
    action_feedback: &mut Option<String>,
) {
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
                UiWidget::AddressLink { label, address } => {
                    if ui.link(format!("{label} (0x{address:X})")).clicked() {
                        *jump_target = Some(*address);
                    }
                }
                UiWidget::ActionButton {
                    label,
                    action_id,
                    payload,
                } => {
                    if ui.button(label).clicked() {
                        *action_feedback = Some(format!(
                            "Triggered plugin action '{}' ({})",
                            action_id, payload
                        ));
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

pub(crate) fn load_and_verify_registry(
    registry_dir: &str,
    trusted_keys_path: &str,
) -> Result<Vec<InstalledPluginInfo>, String> {
    let reg = PluginRegistry::open(registry_dir)?;
    let trimmed = trusted_keys_path.trim();
    let ring = if trimmed.is_empty() || !std::path::Path::new(trimmed).exists() {
        None
    } else {
        Some(TrustedKeyRing::load_toml(std::path::Path::new(trimmed))?)
    };
    reg.list(None, ring.as_ref())
}

pub(crate) fn format_registry_plugin_badge(info: &InstalledPluginInfo) -> String {
    let trust = if info.verified && info.trusted_signer {
        "TRUSTED"
    } else if info.verified {
        "SIGNED"
    } else {
        "UNVERIFIED"
    };
    let state = if info.enabled { "enabled" } else { "disabled" };
    format!(
        "[{} | {}] {} v{} signer={} sha={}…",
        trust,
        state,
        info.name,
        info.version,
        info.signer_id,
        &info.sha256[..info.sha256.len().min(10)]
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
                UiWidget::AddressLink {
                    label: "Decrypt Loop".into(),
                    address: 0x1000,
                },
                UiWidget::ActionButton {
                    label: "Verify Key".into(),
                    action_id: "verify_key".into(),
                    payload: serde_json::json!({"addr": 4096}),
                },
            ],
        };
        assert_eq!(
            format_panel_summary(&panel),
            "Recovered Keys (z3-solver): 4 widget(s)"
        );

        let signer =
            zeus_core::evidence_chain::EvidenceSigner::from_passphrase("ui-test", "ui-secret")
                .unwrap();
        let mut chain = EvidenceChain::new("sample_sha");
        chain.append_signed(
            NewEvidenceRecord {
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
            },
            Some(&signer),
        );
        let rep =
            chain.verify_chain_with_policy("sample_sha", Some(1), Some(&signer.pubkey_hex()), true);
        assert!(rep.valid);
        assert_eq!(rep.verified_signatures, 1);
    }

    #[test]
    fn m16_panel_lists_signed_registry_plugins() {
        let dir = std::env::temp_dir().join(format!(
            "zeus_ui_reg_test_{}_{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let pdir = dir.join("demo-plugin");
        std::fs::create_dir_all(&pdir).unwrap();
        std::fs::write(pdir.join("plugin.py"), "def run():\n    return 0\n").unwrap();
        std::fs::write(
            pdir.join("zeus-plugin.toml"),
            "name = \"demo-plugin\"\nversion = \"0.1.0\"\nkind = \"ipc\"\nentry = \"plugin.py\"\nrole = \"analyzer\"\ncapabilities = [\"read_disasm\"]\n",
        )
        .unwrap();
        let signer = zeus_script::default_official_signer().unwrap();
        zeus_script::sign_plugin_dir(&pdir, &signer).unwrap();
        let ring_path = dir.join("TRUSTED_KEYS.toml");
        let mut ring = TrustedKeyRing::default();
        ring.insert("official", signer.pubkey_hex());
        std::fs::write(&ring_path, ring.render_toml()).unwrap();

        let entries =
            load_and_verify_registry(dir.to_str().unwrap(), ring_path.to_str().unwrap()).unwrap();
        assert_eq!(entries.len(), 1);
        assert!(entries[0].verified);
        assert!(entries[0].trusted_signer);
        assert!(entries[0].enabled);
        let badge = format_registry_plugin_badge(&entries[0]);
        assert!(badge.contains("TRUSTED | enabled"));
        assert!(badge.contains("demo-plugin"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
