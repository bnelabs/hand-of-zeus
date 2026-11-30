#![forbid(unsafe_code)]
//! Visual CRDT 3-Way Conflict Diff Viewer and Structural BinDiff + Pseudocode Diff Viewer.

use super::*;
use crate::theme::{mono, palette, primary, small};
use eframe::egui::{self, RichText, ScrollArea, TextEdit};
use zeus_analysis::{Analysis, Graph, MatchStatus, diff_analyses, document::file_title};
use zeus_core::collab::{CrdtLog, CrdtOp, MutationKind, git_merge3};
use zeus_decompiler as decompiler;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConflictCard {
    pub target_key: String,
    pub base_value: String,
    pub local_value: String,
    pub remote_value: String,
    pub winner_hash: String,
    pub loser_hash: String,
    pub reason: String,
    pub edit_buffer: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BlockDiffStatus {
    Matched,
    Modified,
    Added,
    Removed,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockDiffRow {
    pub status: BlockDiffStatus,
    pub before_addr: Option<u64>,
    pub after_addr: Option<u64>,
    pub before_insns: usize,
    pub after_insns: usize,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PseudocodeDiffLine {
    pub op: char, // '=', '-', '+', '~'
    pub left: String,
    pub right: String,
}

#[derive(Clone, Debug, Default)]
pub struct DiffViewState {
    pub show_crdt_window: bool,
    pub conflict_cards: Vec<ConflictCard>,
    pub crdt_feedback: Option<String>,
    pub cached_bindiff_index: Option<usize>,
    pub cached_block_diff: Vec<BlockDiffRow>,
    pub cached_pseudocode_diff: Vec<PseudocodeDiffLine>,
}

pub fn format_mutation_value(mutation: &MutationKind) -> String {
    match mutation {
        MutationKind::SetSymbolName { address, name } => format!("name@0x{address:X} = {name}"),
        MutationKind::SetComment { address, comment } => {
            format!("note@0x{address:X} = {comment}")
        }
        MutationKind::SetBookmark {
            address,
            bookmarked,
        } => format!("bookmark@0x{address:X} = {bookmarked}"),
        MutationKind::AddTag { address, tag } => format!("+tag@0x{address:X} = {tag}"),
        MutationKind::RemoveTag { address, tag } => format!("-tag@0x{address:X} = {tag}"),
        MutationKind::DefineType { name, c_decl } => format!("type {name}: {c_decl}"),
        MutationKind::SetPrototype {
            address, prototype, ..
        } => format!("proto@0x{address:X} = {prototype}"),
        MutationKind::ApplyBytePatch {
            file_offset,
            description,
            ..
        } => format!("patch@0x{file_offset:X}: {description}"),
        MutationKind::SetPatchEnabled { patch_key, enabled } => {
            format!("patch_toggle {patch_key} = {enabled}")
        }
        MutationKind::SetDeobfRule { address, rule } => {
            format!("deobf@0x{address:X}: {}", rule.kind)
        }
        MutationKind::RenameLocalVar {
            function_addr,
            slot,
            name,
        } => format!("lvar@0x{function_addr:X}:{slot} = {name}"),
        MutationKind::SetVarType {
            function_addr,
            slot,
            ty,
        } => format!("lvartype@0x{function_addr:X}:{slot} = {ty}"),
        MutationKind::ResolveConflict {
            target_key,
            chosen_op_hash,
        } => format!(
            "resolve {target_key} -> {}",
            &chosen_op_hash[..chosen_op_hash.len().min(10)]
        ),
    }
}

fn raw_editable_value(mutation: &MutationKind) -> String {
    match mutation {
        MutationKind::SetSymbolName { name, .. } => name.clone(),
        MutationKind::SetComment { comment, .. } => comment.clone(),
        MutationKind::DefineType { c_decl, .. } => c_decl.clone(),
        MutationKind::SetPrototype { prototype, .. } => prototype.clone(),
        MutationKind::RenameLocalVar { name, .. } => name.clone(),
        MutationKind::SetVarType { ty, .. } => ty.clone(),
        other => format_mutation_value(other),
    }
}

pub fn build_conflict_cards(log: &CrdtLog) -> Vec<ConflictCard> {
    let proj = log.project();
    let by_hash: std::collections::BTreeMap<&str, &CrdtOp> = log
        .ops
        .values()
        .map(|op| (op.op_hash.as_str(), op))
        .collect();

    proj.conflicts
        .iter()
        .map(|c| {
            let winner_op = by_hash.get(c.winner_hash.as_str()).copied();
            let loser_op = by_hash.get(c.loser_hash.as_str()).copied();
            let base_op = winner_op.and_then(|w| {
                w.parents
                    .iter()
                    .filter_map(|ph| by_hash.get(ph.as_str()).copied())
                    .find(|p| p.mutation.target_key() == c.target_key)
            });

            let local_value = winner_op
                .map(|o| format_mutation_value(&o.mutation))
                .unwrap_or_else(|| c.winner.key_string());
            let remote_value = loser_op
                .map(|o| format_mutation_value(&o.mutation))
                .unwrap_or_else(|| c.loser.key_string());
            let base_value = base_op
                .map(|o| format_mutation_value(&o.mutation))
                .unwrap_or_else(|| "<none (fresh key)>".into());
            let edit_buffer = winner_op
                .map(|o| raw_editable_value(&o.mutation))
                .unwrap_or_default();

            ConflictCard {
                target_key: c.target_key.clone(),
                base_value,
                local_value,
                remote_value,
                winner_hash: c.winner_hash.clone(),
                loser_hash: c.loser_hash.clone(),
                reason: c.reason.clone(),
                edit_buffer,
            }
        })
        .collect()
}

pub fn compute_basic_block_diff(
    before: &Analysis,
    before_addr: Option<u64>,
    after: &Analysis,
    after_addr: Option<u64>,
) -> Vec<BlockDiffRow> {
    let left_nodes = before_addr
        .and_then(|a| before.function(a))
        .and_then(|f| Graph::build(before, f).ok())
        .map(|g| {
            g.nodes
                .iter()
                .map(|n| {
                    let insns: Vec<String> = before.instructions[n.instructions.clone()]
                        .iter()
                        .map(|i| format!("{} {}", i.mnemonic, i.operands))
                        .collect();
                    (n.address, insns.len(), insns.join("; "))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let right_nodes = after_addr
        .and_then(|a| after.function(a))
        .and_then(|f| Graph::build(after, f).ok())
        .map(|g| {
            g.nodes
                .iter()
                .map(|n| {
                    let insns: Vec<String> = after.instructions[n.instructions.clone()]
                        .iter()
                        .map(|i| format!("{} {}", i.mnemonic, i.operands))
                        .collect();
                    (n.address, insns.len(), insns.join("; "))
                })
                .collect::<Vec<_>>()
        })
        .unwrap_or_default();

    let mut rows = Vec::new();
    let max_len = left_nodes.len().max(right_nodes.len());
    for i in 0..max_len {
        match (left_nodes.get(i), right_nodes.get(i)) {
            (Some((la, lc, lm)), Some((ra, rc, rm))) => {
                let status = if lm == rm {
                    BlockDiffStatus::Matched
                } else {
                    BlockDiffStatus::Modified
                };
                rows.push(BlockDiffRow {
                    status,
                    before_addr: Some(*la),
                    after_addr: Some(*ra),
                    before_insns: *lc,
                    after_insns: *rc,
                    summary: if status == BlockDiffStatus::Matched {
                        format!("BB#{i}: {lc} insns identical")
                    } else {
                        format!("BB#{i}: {lc} -> {rc} insns modified")
                    },
                });
            }
            (Some((la, lc, _)), None) => rows.push(BlockDiffRow {
                status: BlockDiffStatus::Removed,
                before_addr: Some(*la),
                after_addr: None,
                before_insns: *lc,
                after_insns: 0,
                summary: format!("BB#{i}: removed ({lc} insns)"),
            }),
            (None, Some((ra, rc, _))) => rows.push(BlockDiffRow {
                status: BlockDiffStatus::Added,
                before_addr: None,
                after_addr: Some(*ra),
                before_insns: 0,
                after_insns: *rc,
                summary: format!("BB#{i}: added ({rc} insns)"),
            }),
            (None, None) => break,
        }
    }
    rows
}

pub fn compute_pseudocode_diff(left: &[String], right: &[String]) -> Vec<PseudocodeDiffLine> {
    let n = left.len();
    let m = right.len();
    let mut dp = vec![vec![0usize; m + 1]; n + 1];
    for i in (0..n).rev() {
        for j in (0..m).rev() {
            dp[i][j] = if left[i] == right[j] {
                1 + dp[i + 1][j + 1]
            } else {
                dp[i + 1][j].max(dp[i][j + 1])
            };
        }
    }

    let mut raw = Vec::new();
    let (mut i, mut j) = (0usize, 0usize);
    while i < n && j < m {
        if left[i] == right[j] {
            raw.push(('=', left[i].clone(), right[j].clone()));
            i += 1;
            j += 1;
        } else if dp[i + 1][j] >= dp[i][j + 1] {
            raw.push(('-', left[i].clone(), String::new()));
            i += 1;
        } else {
            raw.push(('+', String::new(), right[j].clone()));
            j += 1;
        }
    }
    while i < n {
        raw.push(('-', left[i].clone(), String::new()));
        i += 1;
    }
    while j < m {
        raw.push(('+', String::new(), right[j].clone()));
        j += 1;
    }

    // Pair adjacent '-' + '+' into '~' side-by-side modifications for clarity
    let mut out = Vec::with_capacity(raw.len());
    let mut idx = 0usize;
    while idx < raw.len() {
        if idx + 1 < raw.len() && raw[idx].0 == '-' && raw[idx + 1].0 == '+' {
            out.push(PseudocodeDiffLine {
                op: '~',
                left: raw[idx].1.clone(),
                right: raw[idx + 1].2.clone(),
            });
            idx += 2;
        } else {
            let (op, l, r) = raw[idx].clone();
            out.push(PseudocodeDiffLine {
                op,
                left: l,
                right: r,
            });
            idx += 1;
        }
    }
    out
}

fn decompile_lines_for_diff(analysis: &Analysis, addr: Option<u64>) -> Vec<String> {
    let Some(a) = addr else {
        return Vec::new();
    };
    if let Ok(res) = decompiler::decompile_ssa(analysis, a, None) {
        let mut out = vec![res.signature];
        out.extend(
            res.pseudocode
                .lines
                .into_iter()
                .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text)),
        );
        out.push("}".into());
        return out;
    }
    if let Ok(code) = decompiler::decompile(analysis, a) {
        return code
            .lines
            .into_iter()
            .map(|l| format!("{}{}", "  ".repeat(l.indent), l.text))
            .collect();
    }
    Vec::new()
}

impl Zeus {
    pub(crate) fn run_crdt_merge3(
        &mut self,
        base_jsonl: &str,
        ours_jsonl: &str,
        theirs_jsonl: &str,
    ) -> Result<usize, String> {
        let sample_sha = self.document.analysis.hash.clone();
        let peer = self.workstation.collab_peer_id.trim().to_owned();
        let res = git_merge3(&sample_sha, base_jsonl, ours_jsonl, theirs_jsonl)?;
        let merged_log = CrdtLog::import_jsonl(&sample_sha, &peer, &res.merged_jsonl)?;
        let cards = build_conflict_cards(&merged_log);
        let count = cards.len();
        self.workstation.diff_view.conflict_cards = cards;
        self.workstation.collab_log = Some(merged_log);
        self.apply_crdt_projection();
        self.workstation.diff_view.crdt_feedback = Some(format!(
            "3-way CRDT merge complete: {} ops, {} conflict(s).",
            res.total_ops, count
        ));
        Ok(count)
    }

    pub(crate) fn apply_crdt_projection(&mut self) {
        let Some(log) = &self.workstation.collab_log else {
            return;
        };
        let proj = log.project();
        for (&addr, name) in &proj.symbols {
            self.annotations.entry(addr).or_default().label = name.clone();
        }
        for (&addr, comment) in &proj.comments {
            self.annotations.entry(addr).or_default().note = comment.clone();
        }
        for (&addr, &bm) in &proj.bookmarks {
            self.annotations.entry(addr).or_default().bookmarked = bm;
        }
        for ((fn_addr, slot), lv) in &proj.local_vars {
            let slot_entry = self
                .workstation
                .local_vars
                .entry(*fn_addr)
                .or_default()
                .entry(slot.clone())
                .or_default();
            if let Some(n) = &lv.name {
                slot_entry.name = Some(n.clone());
            }
            if let Some(t) = &lv.ty {
                slot_entry.c_type = Some(t.clone());
            }
        }
        for c_decl in proj.types.values() {
            let _ = self.workstation.type_library.load_c_header(c_decl);
        }
        self.decompile_result.clear();
        self.decompile_job = None;
        self.dirty = true;
    }

    pub(crate) fn resolve_crdt_card(
        &mut self,
        card_index: usize,
        strategy: &str,
        edited_value: Option<&str>,
    ) -> Result<(), String> {
        let card = self
            .workstation
            .diff_view
            .conflict_cards
            .get(card_index)
            .cloned()
            .ok_or_else(|| "Conflict card index out of range".to_owned())?;
        let sample_sha = self.document.analysis.hash.clone();
        let peer = self.workstation.collab_peer_id.trim().to_owned();
        let log = self
            .workstation
            .collab_log
            .get_or_insert_with(|| CrdtLog::new(&sample_sha, &peer));

        match strategy {
            "keep_local" | "winner" => {
                log.resolve_conflict(&card.target_key, &card.winner_hash, 1)?;
            }
            "keep_remote" | "loser" => {
                log.resolve_conflict(&card.target_key, &card.loser_hash, 1)?;
            }
            "edit_merged" => {
                let merged_val = edited_value
                    .unwrap_or(card.edit_buffer.as_str())
                    .trim()
                    .to_owned();
                if merged_val.is_empty() {
                    return Err("Merged value cannot be empty.".into());
                }
                let winner_op = log
                    .ops
                    .values()
                    .find(|op| op.op_hash == card.winner_hash)
                    .cloned()
                    .ok_or_else(|| "Winner operation not found in CRDT log".to_owned())?;
                let mut new_mut = winner_op.mutation;
                match &mut new_mut {
                    MutationKind::SetSymbolName { name, .. } => *name = merged_val,
                    MutationKind::SetComment { comment, .. } => *comment = merged_val,
                    MutationKind::DefineType { c_decl, .. } => *c_decl = merged_val,
                    MutationKind::SetPrototype { prototype, .. } => *prototype = merged_val,
                    MutationKind::RenameLocalVar { name, .. } => *name = merged_val,
                    MutationKind::SetVarType { ty, .. } => *ty = merged_val,
                    _ => {}
                }
                let op = log.record_local(1, new_mut);
                log.resolve_conflict(&card.target_key, &op.op_hash, 1)?;
            }
            other => return Err(format!("Unknown conflict resolution strategy '{other}'")),
        }

        self.workstation.diff_view.conflict_cards = build_conflict_cards(log);
        self.apply_crdt_projection();
        self.workstation.diff_view.crdt_feedback = Some(format!(
            "Resolved conflict '{}' via {strategy}.",
            card.target_key
        ));
        Ok(())
    }

    pub(crate) fn run_bindiff_against_path(
        &mut self,
        path: &std::path::Path,
    ) -> Result<(), String> {
        let other = zeus_analysis::document::Document::read(
            path,
            zeus_analysis::document::Selection::default(),
            true,
            &mut |_| {},
        )?;
        let other_analysis = Arc::new(other.analysis);
        let diff = diff_analyses(&self.document.analysis, &other_analysis);
        self.workstation.bindiff_other_title = Some(file_title(path));
        self.workstation.bindiff_other_analysis = Some(other_analysis);
        self.workstation.bindiff_result = Some(Ok(diff));
        self.workstation.bindiff_selected = None;
        self.workstation.diff_view.cached_bindiff_index = None;
        self.workstation.diff_view.cached_block_diff.clear();
        self.workstation.diff_view.cached_pseudocode_diff.clear();
        Ok(())
    }

    pub(crate) fn select_bindiff_function(&mut self, idx: usize) {
        self.workstation.bindiff_selected = Some(idx);
        let Some(Ok(diff)) = &self.workstation.bindiff_result else {
            return;
        };
        let Some(func) = diff.functions.get(idx) else {
            return;
        };
        if let Some(other) = &self.workstation.bindiff_other_analysis {
            self.workstation.diff_view.cached_block_diff = compute_basic_block_diff(
                &self.document.analysis,
                func.before_address,
                other,
                func.after_address,
            );
            let left_lines = decompile_lines_for_diff(&self.document.analysis, func.before_address);
            let right_lines = decompile_lines_for_diff(other, func.after_address);
            self.workstation.diff_view.cached_pseudocode_diff =
                compute_pseudocode_diff(&left_lines, &right_lines);
        } else {
            self.workstation.diff_view.cached_block_diff.clear();
            self.workstation.diff_view.cached_pseudocode_diff.clear();
        }
        self.workstation.diff_view.cached_bindiff_index = Some(idx);
    }

    pub(super) fn crdt_diff_window(&mut self, ctx: &Context) {
        if !self.workstation.diff_view.show_crdt_window {
            return;
        }
        let mut open = self.workstation.diff_view.show_crdt_window;
        egui::Window::new("Visual CRDT 3-Way Conflict Diff")
            .open(&mut open)
            .default_width(680.0)
            .default_height(480.0)
            .show(ctx, |ui| {
                self.draw_crdt_diff_ui(ui);
            });
        self.workstation.diff_view.show_crdt_window = open;
    }

    pub(super) fn draw_crdt_diff_ui(&mut self, ui: &mut egui::Ui) {
        if let Some(log) = &self.workstation.collab_log {
            let cards = build_conflict_cards(log);
            if cards.len() != self.workstation.diff_view.conflict_cards.len() {
                self.workstation.diff_view.conflict_cards = cards;
            }
        }
        ui.horizontal(|ui| {
            ui.heading(format!(
                "CRDT Conflicts ({})",
                self.workstation.diff_view.conflict_cards.len()
            ));
            if let Some(msg) = &self.workstation.diff_view.crdt_feedback {
                small(ui, msg);
            }
        });
        ui.separator();

        if self.workstation.diff_view.conflict_cards.is_empty() {
            small(
                ui,
                "No unresolved CRDT conflicts. All peer edits merged cleanly.",
            );
            return;
        }

        let mut action: Option<(usize, &'static str)> = None;
        ScrollArea::vertical()
            .id_salt("crdt-conflict-cards")
            .show(ui, |ui| {
                for (idx, card) in self
                    .workstation
                    .diff_view
                    .conflict_cards
                    .iter_mut()
                    .enumerate()
                {
                    card_frame(palette().card, 10).show(ui, |ui| {
                        ui.horizontal(|ui| {
                            mono(ui, &card.target_key, palette().accent);
                            small(ui, format!("({})", card.reason));
                        });
                        ui.columns(3, |cols| {
                            cols[0].label(RichText::new("Base").strong());
                            mono(&mut cols[0], &card.base_value, palette().muted);
                            cols[1].label(RichText::new("Local (Winner)").strong());
                            mono(&mut cols[1], &card.local_value, palette().teal);
                            cols[2].label(RichText::new("Remote (Loser)").strong());
                            mono(&mut cols[2], &card.remote_value, palette().warm);
                        });
                        ui.add_space(4.0);
                        ui.horizontal(|ui| {
                            ui.label("Merged:");
                            ui.add(
                                TextEdit::singleline(&mut card.edit_buffer)
                                    .font(egui::TextStyle::Monospace)
                                    .desired_width(200.0),
                            );
                            if ui.button("Keep Local").clicked() {
                                action = Some((idx, "keep_local"));
                            }
                            if ui.button("Keep Remote").clicked() {
                                action = Some((idx, "keep_remote"));
                            }
                            if primary(ui, "Edit Merged").clicked() {
                                action = Some((idx, "edit_merged"));
                            }
                        });
                    });
                    ui.add_space(6.0);
                }
            });

        if let Some((idx, strat)) = action
            && let Err(e) = self.resolve_crdt_card(idx, strat, None)
        {
            self.workstation.diff_view.crdt_feedback = Some(e);
        }
    }

    pub(super) fn draw_bindiff_ui(&mut self, ui: &mut egui::Ui, ctx: &Context) {
        if let Some(rx) = &self.workstation.bindiff_job {
            match rx.try_recv() {
                Ok(res) => {
                    self.workstation.bindiff_result = Some(res);
                    self.workstation.bindiff_job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {
                    ctx.request_repaint();
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    self.workstation.bindiff_job = None;
                }
            }
        }

        ui.horizontal(|ui| {
            let idle = self.workstation.bindiff_job.is_none();
            if ui
                .add_enabled_ui(idle, |ui| primary(ui, "Compare with Second Binary…"))
                .inner
                .clicked()
                && let Some(path) = rfd::FileDialog::new()
                    .set_title("Choose binary revision to diff against")
                    .pick_file()
            {
                let _ = self.run_bindiff_against_path(&path);
            }
            if let Some(name) = &self.workstation.bindiff_other_title {
                small(ui, format!("{} vs {name}", self.document.title));
            }
            if self.workstation.bindiff_job.is_some() {
                ui.spinner();
                small(ui, "Comparing binaries…");
            }
        });

        let mut newly_selected: Option<usize> = None;
        if let Some(Ok(diff)) = &self.workstation.bindiff_result {
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                mono(ui, format!("Identical: {}", diff.identical), palette().teal);
                ui.separator();
                mono(ui, format!("Modified: {}", diff.modified), palette().warm);
                ui.separator();
                mono(ui, format!("Added: {}", diff.added), palette().blue);
                ui.separator();
                mono(ui, format!("Removed: {}", diff.removed), palette().muted);
                ui.separator();
                ui.add(
                    TextEdit::singleline(&mut self.workstation.bindiff_filter)
                        .hint_text("Filter function…")
                        .desired_width(160.0),
                );
            });
            ui.separator();
            let query = self.workstation.bindiff_filter.trim().to_ascii_lowercase();
            ScrollArea::vertical()
                .id_salt("bindiff-funcs")
                .max_height(150.0)
                .show(ui, |ui| {
                    for (i, f) in diff.functions.iter().enumerate() {
                        let name = f
                            .before_name
                            .as_deref()
                            .or(f.after_name.as_deref())
                            .unwrap_or("?");
                        if !query.is_empty() && !name.to_ascii_lowercase().contains(&query) {
                            continue;
                        }
                        let (badge, color) = match f.status {
                            MatchStatus::Identical => ("MATCHED", palette().teal),
                            MatchStatus::Modified => ("MODIFIED", palette().warm),
                            MatchStatus::Added => ("ADDED", palette().blue),
                            MatchStatus::Removed => ("REMOVED", palette().muted),
                        };
                        let selected = self.workstation.bindiff_selected == Some(i);
                        if ui
                            .selectable_label(
                                selected,
                                RichText::new(format!(
                                    "[{badge}] {name}  ({:.0}% sim)",
                                    f.similarity * 100.0
                                ))
                                .color(color),
                            )
                            .clicked()
                        {
                            newly_selected = Some(i);
                        }
                    }
                });
        } else if let Some(Err(e)) = &self.workstation.bindiff_result {
            ui.label(RichText::new(e).color(palette().warm));
        }

        if let Some(idx) = newly_selected {
            self.select_bindiff_function(idx);
        }

        if let Some(idx) = self.workstation.bindiff_selected
            && let Some(Ok(diff)) = &self.workstation.bindiff_result
            && let Some(func) = diff.functions.get(idx)
        {
            if !self.workstation.diff_view.cached_block_diff.is_empty() {
                ui.separator();
                ui.label(RichText::new("Basic Block Diff").strong());
                ui.horizontal_wrapped(|ui| {
                    for b in &self.workstation.diff_view.cached_block_diff {
                        let color = match b.status {
                            BlockDiffStatus::Matched => palette().teal,
                            BlockDiffStatus::Modified => palette().warm,
                            BlockDiffStatus::Added => palette().blue,
                            BlockDiffStatus::Removed => palette().muted,
                        };
                        mono(ui, &b.summary, color);
                    }
                });
            }
            if !self.workstation.diff_view.cached_pseudocode_diff.is_empty() {
                ui.separator();
                ui.label(RichText::new("Side-by-Side Pseudocode Diff").strong());
                ScrollArea::vertical()
                    .id_salt("bindiff-pseudo")
                    .max_height(150.0)
                    .show(ui, |ui| {
                        for row in &self.workstation.diff_view.cached_pseudocode_diff {
                            let color = match row.op {
                                '+' => palette().teal,
                                '-' => palette().warm,
                                '~' => palette().blue,
                                _ => palette().muted,
                            };
                            mono(
                                ui,
                                format!("{} {}  |  {}", row.op, row.left, row.right),
                                color,
                            );
                        }
                    });
            }
            if !func.instruction_diff.is_empty() {
                ui.separator();
                ui.label(RichText::new("Instruction Diff").strong());
                ScrollArea::vertical()
                    .id_salt("bindiff-insns")
                    .max_height(130.0)
                    .show(ui, |ui| {
                        for d in &func.instruction_diff {
                            let color = match d.op.as_str() {
                                "+" => palette().teal,
                                "-" => palette().warm,
                                _ => palette().muted,
                            };
                            mono(
                                ui,
                                format!("{} {}  {}", d.op, address_text(d.address), d.text),
                                color,
                            );
                        }
                    });
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn crdt_conflict_cards_build_and_pseudocode_diff_tracks_changes() {
        let sha = "test_sha";
        let mut base = CrdtLog::new(sha, "base");
        let base_op = base.record_local(
            1,
            MutationKind::SetSymbolName {
                address: 0x1000,
                name: "base_fn".into(),
            },
        );
        let mut alice = CrdtLog::import_jsonl(sha, "alice", &base.export_jsonl()).unwrap();
        let mut bob = CrdtLog::import_jsonl(sha, "bob", &base.export_jsonl()).unwrap();
        let _ = base_op;
        alice.record_local(
            1,
            MutationKind::SetSymbolName {
                address: 0x1000,
                name: "alice_fn".into(),
            },
        );
        bob.record_local(
            1,
            MutationKind::SetSymbolName {
                address: 0x1000,
                name: "bob_fn".into(),
            },
        );
        let merged = git_merge3(
            sha,
            &base.export_jsonl(),
            &alice.export_jsonl(),
            &bob.export_jsonl(),
        )
        .unwrap();
        assert_eq!(merged.conflicts.len(), 1);
        let log = CrdtLog::import_jsonl(sha, "viewer", &merged.merged_jsonl).unwrap();
        let cards = build_conflict_cards(&log);
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].target_key, "sym:0x1000");

        let pdiff = compute_pseudocode_diff(
            &["int a = 1;".into(), "return a;".into()],
            &["int a = 2;".into(), "return a;".into()],
        );
        assert!(pdiff.iter().any(|l| l.op == '~'));
        assert!(pdiff.iter().any(|l| l.op == '='));

        let v1 = Analysis::analyze(
            Arc::from([0xb8, 1, 0, 0, 0, 0x83, 0xc0, 5, 0xc3].as_slice()),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let v2 = Analysis::analyze(
            Arc::from([0xb8, 2, 0, 0, 0, 0x83, 0xc0, 5, 0xc3].as_slice()),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let bblocks = compute_basic_block_diff(&v1, Some(0x4000), &v2, Some(0x4000));
        assert_eq!(bblocks.len(), 1);
        assert_eq!(bblocks[0].status, BlockDiffStatus::Modified);
    }
}
