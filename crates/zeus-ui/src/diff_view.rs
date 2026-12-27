#![forbid(unsafe_code)]
//! Visual CRDT 3-Way Conflict Diff Viewer and Structural BinDiff (CFG + Block + Pseudocode Diff).

use super::*;
use crate::theme::{mono, palette, primary, small};
use eframe::egui::{
    self, CornerRadius, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind, TextEdit, pos2, vec2,
};
use std::collections::{BTreeMap, BTreeSet};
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
    pub before_block_idx: Option<usize>,
    pub after_block_idx: Option<usize>,
    pub before_addr: Option<u64>,
    pub after_addr: Option<u64>,
    pub before_insns: usize,
    pub after_insns: usize,
    pub similarity_pct: u8,
    pub summary: String,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PseudocodeDiffLine {
    pub op: char, // '=', '-', '+', '~'
    pub left: String,
    pub right: String,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum BinDiffSubTab {
    #[default]
    CfgGraphDiff,
    BlockTable,
    PseudocodeDiff,
    InstructionDiff,
}

#[derive(Clone, Default)]
pub struct GraphDiffData {
    pub before_graph: Option<Arc<Graph>>,
    pub after_graph: Option<Arc<Graph>>,
    pub before_status: Vec<BlockDiffStatus>,
    pub after_status: Vec<BlockDiffStatus>,
    pub before_to_after: BTreeMap<usize, usize>,
    pub after_to_before: BTreeMap<usize, usize>,
    pub selected_before: Option<usize>,
    pub selected_after: Option<usize>,
}

#[derive(Clone, Default)]
pub struct DiffViewState {
    pub show_crdt_window: bool,
    pub conflict_cards: Vec<ConflictCard>,
    pub crdt_feedback: Option<String>,
    pub sub_tab: BinDiffSubTab,
    pub cached_bindiff_index: Option<usize>,
    pub cached_block_diff: Vec<BlockDiffRow>,
    pub cached_graph_diff: GraphDiffData,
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

#[derive(Clone)]
struct NormalizedBlock {
    idx: usize,
    address: u64,
    insns_count: usize,
    strict_insns: Vec<String>,
    relaxed_insns: Vec<String>,
    mnemonics: Vec<String>,
    in_degree: usize,
    out_degree: usize,
    is_entry: bool,
    strict_hash: u64,
}

fn is_reg_token(tok: &str) -> bool {
    let t = tok.trim_matches(|c: char| !c.is_ascii_alphanumeric());
    if t.is_empty() {
        return false;
    }
    let lower = t.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "sp" | "fp"
            | "lr"
            | "xzr"
            | "wzr"
            | "pc"
            | "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "rip"
            | "eip"
    ) {
        return true;
    }
    if let Some(rest) = lower.strip_prefix('x').or_else(|| lower.strip_prefix('w'))
        && !rest.is_empty()
        && rest.bytes().all(|b| b.is_ascii_digit())
    {
        return true;
    }
    if let Some(rest) = lower.strip_prefix('r') {
        let core = rest.trim_end_matches(['d', 'w', 'b']);
        if !core.is_empty() && core.bytes().all(|b| b.is_ascii_digit()) {
            return true;
        }
    }
    false
}

fn normalize_insn_tokens(mnemonic: &str, operands: &str, relax_regs: bool) -> String {
    let mut out = mnemonic.to_ascii_lowercase();
    let mut i = 0usize;
    let bytes = operands.as_bytes();
    while i < bytes.len() {
        let start = i;
        let b = bytes[i];
        if b.is_ascii_alphanumeric() || b == b'_' {
            while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                i += 1;
            }
            let tok = &operands[start..i];
            if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
                && !hex.is_empty()
                && hex.bytes().all(|c| c.is_ascii_hexdigit())
            {
                let val = u64::from_str_radix(hex, 16).unwrap_or(0);
                if val >= 0x1000 {
                    out.push_str(" <ADDR>");
                } else {
                    out.push(' ');
                    out.push_str(tok);
                }
            } else if relax_regs && is_reg_token(tok) {
                out.push_str(" <REG>");
            } else {
                out.push(' ');
                out.push_str(&tok.to_ascii_lowercase());
            }
        } else {
            if !b.is_ascii_whitespace() {
                out.push(b as char);
            }
            i += 1;
        }
    }
    out
}

fn fnv1a_strings(items: &[String]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for item in items {
        for &b in item.as_bytes() {
            h ^= u64::from(b);
            h = h.wrapping_mul(0x0100_0000_01b3);
        }
        h ^= 0xff;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn extract_normalized_blocks(
    analysis: &Analysis,
    addr: Option<u64>,
) -> (Option<Graph>, Vec<NormalizedBlock>) {
    let Some(graph) = addr
        .and_then(|a| analysis.function(a))
        .and_then(|f| Graph::build(analysis, f).ok())
    else {
        return (None, Vec::new());
    };
    let n = graph.nodes.len();
    let mut in_deg = vec![0usize; n];
    let mut out_deg = vec![0usize; n];
    for e in &graph.edges {
        if e.from < n {
            out_deg[e.from] += 1;
        }
        if e.to < n {
            in_deg[e.to] += 1;
        }
    }
    let blocks = graph
        .nodes
        .iter()
        .enumerate()
        .map(|(idx, node)| {
            let slice = analysis.decode_index_range(node.instructions.clone());
            let mut strict_insns = Vec::with_capacity(slice.len());
            let mut relaxed_insns = Vec::with_capacity(slice.len());
            let mut mnemonics = Vec::with_capacity(slice.len());
            for ins in slice.as_ref() {
                strict_insns.push(normalize_insn_tokens(&ins.mnemonic, &ins.operands, false));
                relaxed_insns.push(normalize_insn_tokens(&ins.mnemonic, &ins.operands, true));
                mnemonics.push(ins.mnemonic.to_ascii_lowercase());
            }
            let strict_hash = fnv1a_strings(&strict_insns);
            NormalizedBlock {
                idx,
                address: node.address,
                insns_count: slice.len(),
                strict_insns,
                relaxed_insns,
                mnemonics,
                in_degree: in_deg[idx],
                out_degree: out_deg[idx],
                is_entry: idx == 0,
                strict_hash,
            }
        })
        .collect();
    (Some(graph), blocks)
}

fn multiset_jaccard(a: &[String], b: &[String]) -> f32 {
    if a.is_empty() && b.is_empty() {
        return 1.0;
    }
    let mut ca: BTreeMap<&str, usize> = BTreeMap::new();
    let mut cb: BTreeMap<&str, usize> = BTreeMap::new();
    for s in a {
        *ca.entry(s.as_str()).or_default() += 1;
    }
    for s in b {
        *cb.entry(s.as_str()).or_default() += 1;
    }
    let mut inter = 0usize;
    let mut union = 0usize;
    let keys: BTreeSet<&str> = ca.keys().chain(cb.keys()).copied().collect();
    for k in keys {
        let va = ca.get(k).copied().unwrap_or(0);
        let vb = cb.get(k).copied().unwrap_or(0);
        inter += va.min(vb);
        union += va.max(vb);
    }
    if union == 0 {
        1.0
    } else {
        inter as f32 / union as f32
    }
}

fn block_similarity(l: &NormalizedBlock, r: &NormalizedBlock) -> f32 {
    if l.strict_insns == r.strict_insns {
        return 1.0;
    }
    let relaxed = multiset_jaccard(&l.relaxed_insns, &r.relaxed_insns);
    let mnem = multiset_jaccard(&l.mnemonics, &r.mnemonics);
    let in_sim = if l.in_degree == r.in_degree {
        1.0
    } else {
        1.0 / (1.0 + l.in_degree.abs_diff(r.in_degree) as f32)
    };
    let out_sim = if l.out_degree == r.out_degree {
        1.0
    } else {
        1.0 / (1.0 + l.out_degree.abs_diff(r.out_degree) as f32)
    };
    let entry_sim = if l.is_entry == r.is_entry { 1.0 } else { 0.0 };
    let topo = 0.4 * in_sim + 0.4 * out_sim + 0.2 * entry_sim;
    0.55 * relaxed + 0.25 * mnem + 0.20 * topo
}

pub fn build_graph_and_block_diff(
    before: &Analysis,
    before_addr: Option<u64>,
    after: &Analysis,
    after_addr: Option<u64>,
) -> (Vec<BlockDiffRow>, GraphDiffData) {
    let (before_graph, left) = extract_normalized_blocks(before, before_addr);
    let (after_graph, right) = extract_normalized_blocks(after, after_addr);

    let mut matched_left = vec![None::<usize>; left.len()];
    let mut matched_right = vec![None::<usize>; right.len()];
    let mut pair_sim = vec![0.0_f32; left.len()];

    // Pass 1: Exact normalized instruction hash match (preferring same CFG topology)
    let mut right_by_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for rb in &right {
        right_by_hash
            .entry(rb.strict_hash)
            .or_default()
            .push(rb.idx);
    }
    for lb in &left {
        if let Some(cands) = right_by_hash.get(&lb.strict_hash) {
            let best_r = cands
                .iter()
                .copied()
                .filter(|&ri| matched_right[ri].is_none())
                .min_by_key(|&ri| {
                    let rb = &right[ri];
                    let topo_diff =
                        lb.in_degree.abs_diff(rb.in_degree) + lb.out_degree.abs_diff(rb.out_degree);
                    (topo_diff, lb.idx.abs_diff(ri))
                });
            if let Some(ri) = best_r {
                matched_left[lb.idx] = Some(ri);
                matched_right[ri] = Some(lb.idx);
                pair_sim[lb.idx] = 1.0;
            }
        }
    }

    // Pass 2: Greedy structural CFG + normalized instruction similarity match
    let mut candidates = Vec::new();
    for lb in &left {
        if matched_left[lb.idx].is_some() {
            continue;
        }
        for rb in &right {
            if matched_right[rb.idx].is_some() {
                continue;
            }
            let sim = block_similarity(lb, rb);
            if sim >= 0.45 {
                candidates.push((sim, lb.idx, rb.idx));
            }
        }
    }
    candidates.sort_by(|a, b| b.0.total_cmp(&a.0).then_with(|| a.1.cmp(&b.1)));
    for (sim, li, ri) in candidates {
        if matched_left[li].is_none() && matched_right[ri].is_none() {
            matched_left[li] = Some(ri);
            matched_right[ri] = Some(li);
            pair_sim[li] = sim;
        }
    }

    let mut rows = Vec::new();
    let mut before_status = vec![BlockDiffStatus::Removed; left.len()];
    let mut after_status = vec![BlockDiffStatus::Added; right.len()];
    let mut before_to_after = BTreeMap::new();
    let mut after_to_before = BTreeMap::new();

    for lb in &left {
        if let Some(ri) = matched_left[lb.idx] {
            let rb = &right[ri];
            let identical = lb.strict_insns == rb.strict_insns;
            let status = if identical {
                BlockDiffStatus::Matched
            } else {
                BlockDiffStatus::Modified
            };
            before_status[lb.idx] = status;
            after_status[ri] = status;
            before_to_after.insert(lb.idx, ri);
            after_to_before.insert(ri, lb.idx);
            let sim_pct = (pair_sim[lb.idx] * 100.0).round().clamp(0.0, 100.0) as u8;
            rows.push(BlockDiffRow {
                status,
                before_block_idx: Some(lb.idx),
                after_block_idx: Some(ri),
                before_addr: Some(lb.address),
                after_addr: Some(rb.address),
                before_insns: lb.insns_count,
                after_insns: rb.insns_count,
                similarity_pct: sim_pct,
                summary: if identical {
                    format!(
                        "BB#{}<->BB#{}: {} insns identical (100%)",
                        lb.idx, ri, lb.insns_count
                    )
                } else {
                    format!(
                        "BB#{}<->BB#{}: {}->{} insns modified ({sim_pct}%)",
                        lb.idx, ri, lb.insns_count, rb.insns_count
                    )
                },
            });
        } else {
            rows.push(BlockDiffRow {
                status: BlockDiffStatus::Removed,
                before_block_idx: Some(lb.idx),
                after_block_idx: None,
                before_addr: Some(lb.address),
                after_addr: None,
                before_insns: lb.insns_count,
                after_insns: 0,
                similarity_pct: 0,
                summary: format!("BB#{}: removed ({} insns)", lb.idx, lb.insns_count),
            });
        }
    }

    for rb in &right {
        if matched_right[rb.idx].is_none() {
            rows.push(BlockDiffRow {
                status: BlockDiffStatus::Added,
                before_block_idx: None,
                after_block_idx: Some(rb.idx),
                before_addr: None,
                after_addr: Some(rb.address),
                before_insns: 0,
                after_insns: rb.insns_count,
                similarity_pct: 0,
                summary: format!("+BB#{}: added ({} insns)", rb.idx, rb.insns_count),
            });
        }
    }

    let graph_diff = GraphDiffData {
        before_graph: before_graph.map(Arc::new),
        after_graph: after_graph.map(Arc::new),
        before_status,
        after_status,
        before_to_after,
        after_to_before,
        selected_before: None,
        selected_after: None,
    };
    (rows, graph_diff)
}

#[cfg(test)]
pub fn compute_basic_block_diff(
    before: &Analysis,
    before_addr: Option<u64>,
    after: &Analysis,
    after_addr: Option<u64>,
) -> Vec<BlockDiffRow> {
    build_graph_and_block_diff(before, before_addr, after, after_addr).0
}

fn lcs_two_row_backtrack(left: &[String], right: &[String], raw: &mut Vec<(char, String, String)>) {
    let n = left.len();
    let m = right.len();
    if n == 0 {
        for s in right {
            raw.push(('+', String::new(), s.clone()));
        }
        return;
    }
    if m == 0 {
        for s in left {
            raw.push(('-', s.clone(), String::new()));
        }
        return;
    }
    if n * m <= 65_536 {
        let cols = m + 1;
        let mut dp = vec![0usize; (n + 1) * cols];
        for i in (0..n).rev() {
            for j in (0..m).rev() {
                dp[i * cols + j] = if left[i] == right[j] {
                    1 + dp[(i + 1) * cols + (j + 1)]
                } else {
                    dp[(i + 1) * cols + j].max(dp[i * cols + (j + 1)])
                };
            }
        }
        let (mut i, mut j) = (0usize, 0usize);
        while i < n && j < m {
            if left[i] == right[j] {
                raw.push(('=', left[i].clone(), right[j].clone()));
                i += 1;
                j += 1;
            } else if dp[(i + 1) * cols + j] >= dp[i * cols + (j + 1)] {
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
        return;
    }

    // Linear-space divide-and-conquer (Hirschberg) when gap is large
    let mid = n / 2;
    let fwd = lcs_row(&left[..mid], right);
    let rev_left: Vec<String> = left[mid..].iter().rev().cloned().collect();
    let rev_right: Vec<String> = right.iter().rev().cloned().collect();
    let bwd = lcs_row(&rev_left, &rev_right);
    let mut best_k = 0usize;
    let mut best_score = 0usize;
    for k in 0..=m {
        let s = fwd[k] + bwd[m - k];
        if s >= best_score {
            best_score = s;
            best_k = k;
        }
    }
    lcs_two_row_backtrack(&left[..mid], &right[..best_k], raw);
    lcs_two_row_backtrack(&left[mid..], &right[best_k..], raw);
}

fn lcs_row(left: &[String], right: &[String]) -> Vec<usize> {
    let m = right.len();
    let mut prev = vec![0usize; m + 1];
    let mut cur = vec![0usize; m + 1];
    for a in left {
        for (j, b) in right.iter().enumerate() {
            cur[j + 1] = if a == b {
                prev[j] + 1
            } else {
                prev[j + 1].max(cur[j])
            };
        }
        std::mem::swap(&mut prev, &mut cur);
        cur.fill(0);
    }
    prev
}

/// Anchor-partitioned Patience + linear-space LCS diff with modification pairing (`~`).
pub fn compute_pseudocode_diff(left: &[String], right: &[String]) -> Vec<PseudocodeDiffLine> {
    // 1. Trim identical prefix & suffix in O(min(n, m))
    let mut prefix = 0usize;
    while prefix < left.len() && prefix < right.len() && left[prefix] == right[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < left.len()
        && suffix + prefix < right.len()
        && left[left.len() - 1 - suffix] == right[right.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut raw: Vec<(char, String, String)> = Vec::new();
    for s in &left[..prefix] {
        raw.push(('=', s.clone(), s.clone()));
    }

    let l_mid = &left[prefix..left.len() - suffix];
    let r_mid = &right[prefix..right.len() - suffix];

    // 2. Find unique anchors via Patience LIS in O(k log k)
    let mut l_counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (idx, s) in l_mid.iter().enumerate() {
        let e = l_counts.entry(s.as_str()).or_insert((0, idx));
        e.0 += 1;
    }
    let mut r_counts: BTreeMap<&str, (usize, usize)> = BTreeMap::new();
    for (idx, s) in r_mid.iter().enumerate() {
        let e = r_counts.entry(s.as_str()).or_insert((0, idx));
        e.0 += 1;
    }
    let mut anchors: Vec<(usize, usize)> = Vec::new();
    for (idx, s) in l_mid.iter().enumerate() {
        if let (Some((lc, _)), Some((rc, r_idx))) =
            (l_counts.get(s.as_str()), r_counts.get(s.as_str()))
            && *lc == 1
            && *rc == 1
        {
            anchors.push((idx, *r_idx));
        }
    }

    // Patience LIS on r_idx
    let mut chosen: Vec<(usize, usize)> = Vec::new();
    if !anchors.is_empty() {
        let mut piles_r: Vec<usize> = Vec::new();
        let mut piles_idx: Vec<usize> = Vec::new();
        let mut parent: Vec<Option<usize>> = vec![None; anchors.len()];
        for (i, &(_, ri)) in anchors.iter().enumerate() {
            let pos = piles_r.partition_point(|&x| x < ri);
            if pos > 0 {
                parent[i] = Some(piles_idx[pos - 1]);
            }
            if pos == piles_r.len() {
                piles_r.push(ri);
                piles_idx.push(i);
            } else {
                piles_r[pos] = ri;
                piles_idx[pos] = i;
            }
        }
        let mut cur = piles_idx.last().copied();
        while let Some(i) = cur {
            chosen.push(anchors[i]);
            cur = parent[i];
        }
        chosen.reverse();
    }

    let mut li = 0usize;
    let mut ri = 0usize;
    for (al, ar) in chosen {
        lcs_two_row_backtrack(&l_mid[li..al], &r_mid[ri..ar], &mut raw);
        raw.push(('=', l_mid[al].clone(), r_mid[ar].clone()));
        li = al + 1;
        ri = ar + 1;
    }
    lcs_two_row_backtrack(&l_mid[li..], &r_mid[ri..], &mut raw);

    for s in &left[left.len() - suffix..] {
        raw.push(('=', s.clone(), s.clone()));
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
    #[allow(deprecated)]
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
        let other_analysis = Arc::clone(other.analysis.as_arc());
        let diff = diff_analyses(&self.document.analysis, &other_analysis);
        self.workstation.bindiff_other_title = Some(file_title(path));
        self.workstation.bindiff_other_analysis = Some(other_analysis);
        self.workstation.bindiff_result = Some(Ok(diff));
        self.workstation.bindiff_selected = None;
        self.workstation.diff_view.cached_bindiff_index = None;
        self.workstation.diff_view.cached_block_diff.clear();
        self.workstation.diff_view.cached_graph_diff = GraphDiffData::default();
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
            let (rows, gdiff) = build_graph_and_block_diff(
                &self.document.analysis,
                func.before_address,
                other,
                func.after_address,
            );
            self.workstation.diff_view.cached_block_diff = rows;
            self.workstation.diff_view.cached_graph_diff = gdiff;
            let left_lines = decompile_lines_for_diff(&self.document.analysis, func.before_address);
            let right_lines = decompile_lines_for_diff(other, func.after_address);
            self.workstation.diff_view.cached_pseudocode_diff =
                compute_pseudocode_diff(&left_lines, &right_lines);
        } else {
            self.workstation.diff_view.cached_block_diff.clear();
            self.workstation.diff_view.cached_graph_diff = GraphDiffData::default();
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
            ui.separator();
            ui.horizontal(|ui| {
                for (tab_kind, label) in [
                    (BinDiffSubTab::CfgGraphDiff, "CFG Graph Diff"),
                    (BinDiffSubTab::BlockTable, "Block Table"),
                    (BinDiffSubTab::PseudocodeDiff, "Pseudocode Diff"),
                    (BinDiffSubTab::InstructionDiff, "Instruction Diff"),
                ] {
                    if ui
                        .selectable_label(self.workstation.diff_view.sub_tab == tab_kind, label)
                        .clicked()
                    {
                        self.workstation.diff_view.sub_tab = tab_kind;
                    }
                }
            });

            match self.workstation.diff_view.sub_tab {
                BinDiffSubTab::CfgGraphDiff => {
                    let mut jump_left: Option<u64> = None;
                    let gdiff = &mut self.workstation.diff_view.cached_graph_diff;
                    ui.columns(2, |cols| {
                        cols[0].label(RichText::new("Before CFG").strong());
                        if let Some(addr) = draw_cfg_diff_side(
                            &mut cols[0],
                            "bindiff-cfg-before",
                            gdiff.before_graph.as_deref(),
                            &gdiff.before_status,
                            &mut gdiff.selected_before,
                            &mut gdiff.selected_after,
                            &gdiff.before_to_after,
                        ) {
                            jump_left = Some(addr);
                        }
                        cols[1].label(RichText::new("After CFG").strong());
                        draw_cfg_diff_side(
                            &mut cols[1],
                            "bindiff-cfg-after",
                            gdiff.after_graph.as_deref(),
                            &gdiff.after_status,
                            &mut gdiff.selected_after,
                            &mut gdiff.selected_before,
                            &gdiff.after_to_before,
                        );
                    });
                    if let Some(addr) = jump_left {
                        self.address = addr;
                        self.scroll_code = true;
                        self.scroll_graph = true;
                    }
                }
                BinDiffSubTab::BlockTable => {
                    if !self.workstation.diff_view.cached_block_diff.is_empty() {
                        ScrollArea::vertical()
                            .id_salt("bindiff-blocks-table")
                            .max_height(180.0)
                            .show(ui, |ui| {
                                for b in &self.workstation.diff_view.cached_block_diff {
                                    let color = status_color(b.status);
                                    mono(ui, &b.summary, color);
                                }
                            });
                    }
                }
                BinDiffSubTab::PseudocodeDiff => {
                    if !self.workstation.diff_view.cached_pseudocode_diff.is_empty() {
                        ScrollArea::vertical()
                            .id_salt("bindiff-pseudo")
                            .max_height(190.0)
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
                }
                BinDiffSubTab::InstructionDiff => {
                    if !func.instruction_diff.is_empty() {
                        ScrollArea::vertical()
                            .id_salt("bindiff-insns")
                            .max_height(190.0)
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
    }
}

fn status_color(status: BlockDiffStatus) -> egui::Color32 {
    match status {
        BlockDiffStatus::Matched => palette().teal,
        BlockDiffStatus::Modified => palette().warm,
        BlockDiffStatus::Added => palette().blue,
        BlockDiffStatus::Removed => palette().muted,
    }
}

fn draw_cfg_diff_side(
    ui: &mut egui::Ui,
    id_salt: &str,
    graph_opt: Option<&Graph>,
    statuses: &[BlockDiffStatus],
    selected_self: &mut Option<usize>,
    selected_partner: &mut Option<usize>,
    self_to_partner: &BTreeMap<usize, usize>,
) -> Option<u64> {
    let Some(graph) = graph_opt else {
        small(ui, "No CFG available.");
        return None;
    };
    if graph.nodes.is_empty() {
        small(ui, "Empty CFG.");
        return None;
    }

    // BFS topological layer layout
    let n = graph.nodes.len();
    let mut depth = vec![usize::MAX; n];
    depth[0] = 0;
    let mut queue = std::collections::VecDeque::from([0usize]);
    while let Some(u) = queue.pop_front() {
        for e in &graph.edges {
            if e.from == u && e.to < n && depth[e.to] == usize::MAX {
                depth[e.to] = depth[u] + 1;
                queue.push_back(e.to);
            }
        }
    }
    for d in &mut depth {
        if *d == usize::MAX {
            *d = 0;
        }
    }
    let mut layers: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for (idx, &d) in depth.iter().enumerate() {
        layers.entry(d).or_default().push(idx);
    }

    let node_w = 112.0_f32;
    let node_h = 34.0_f32;
    let gap_x = 14.0_f32;
    let gap_y = 22.0_f32;
    let max_cols = layers.values().map(Vec::len).max().unwrap_or(1).max(1);
    let canvas_w = (max_cols as f32 * (node_w + gap_x) + 16.0).max(ui.available_width());
    let canvas_h = (layers.len().max(1) as f32 * (node_h + gap_y) + 16.0).max(160.0);

    let mut jumped = None;
    ScrollArea::both()
        .id_salt(id_salt)
        .max_height(190.0)
        .show(ui, |ui| {
            let (rect, _) = ui.allocate_exact_size(vec2(canvas_w, canvas_h), Sense::hover());
            let painter = ui.painter_at(rect);
            let mut node_rects = vec![Rect::NOTHING; n];
            for (&layer, indices) in &layers {
                for (col, &ni) in indices.iter().enumerate() {
                    let x = rect.left() + 8.0 + col as f32 * (node_w + gap_x);
                    let y = rect.top() + 8.0 + layer as f32 * (node_h + gap_y);
                    node_rects[ni] = Rect::from_min_size(pos2(x, y), vec2(node_w, node_h));
                }
            }
            for e in &graph.edges {
                if e.from < n && e.to < n {
                    let from_pt = pos2(node_rects[e.from].center().x, node_rects[e.from].bottom());
                    let to_pt = pos2(node_rects[e.to].center().x, node_rects[e.to].top());
                    painter.line_segment([from_pt, to_pt], Stroke::new(1.2_f32, palette().rule));
                }
            }
            for (ni, node) in graph.nodes.iter().enumerate() {
                let nrect = node_rects[ni];
                let st = statuses
                    .get(ni)
                    .copied()
                    .unwrap_or(BlockDiffStatus::Modified);
                let is_sel = *selected_self == Some(ni);
                let fill = if is_sel {
                    palette().selected
                } else {
                    palette().card
                };
                let stroke_w = if is_sel { 2.0_f32 } else { 1.0_f32 };
                painter.rect(
                    nrect,
                    CornerRadius::same(4),
                    fill,
                    Stroke::new(stroke_w, status_color(st)),
                    StrokeKind::Inside,
                );
                let label = format!(
                    "BB#{ni} 0x{:X}\n{} insn",
                    node.address,
                    node.instructions.len()
                );
                painter.text(
                    nrect.center(),
                    egui::Align2::CENTER_CENTER,
                    label,
                    crate::theme::code_font(10.5),
                    palette().fg,
                );
                let resp = ui.interact(nrect, ui.id().with((id_salt, ni)), Sense::click());
                if resp.clicked() {
                    *selected_self = Some(ni);
                    *selected_partner = self_to_partner.get(&ni).copied();
                    jumped = Some(node.address);
                }
            }
        });
    jumped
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

    #[test]
    fn structural_cfg_matcher_preserves_downstream_matches_when_guard_block_inserted() {
        // v1: cbz w0, +0xc (to 0x400c); add w0, w0, #7; ret; mov w0, #9; ret
        let v1_bytes: Vec<u32> = vec![
            0x3400_0060, // cbz w0, 0x400c
            0x1100_1c00, // add w0, w0, #7
            0xd65f_03c0, // ret
            0x5280_0120, // mov w0, #9
            0xd65f_03c0, // ret
        ];
        // v2: guard block at top: cbnz w1, +0xc (to 0x400c); mov w0, #-1; ret; then exact shifted v1 body
        let v2_bytes: Vec<u32> = vec![
            0x3500_0061, // cbnz w1, 0x400c
            0x1280_0000, // mov w0, #-1
            0xd65f_03c0, // ret
            0x3400_0060, // cbz w0, 0x4018
            0x1100_1c00, // add w0, w0, #7
            0xd65f_03c0, // ret
            0x5280_0120, // mov w0, #9
            0xd65f_03c0, // ret
        ];
        let to_bytes = |words: Vec<u32>| -> Arc<[u8]> {
            Arc::from(
                words
                    .into_iter()
                    .flat_map(u32::to_le_bytes)
                    .collect::<Vec<u8>>(),
            )
        };
        let v1 = Analysis::analyze(
            to_bytes(v1_bytes),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();
        let v2 = Analysis::analyze(
            to_bytes(v2_bytes),
            None,
            Some(RawOptions {
                architecture: Architecture::Arm64,
                base: 0x4000,
                endian: None,
            }),
        )
        .unwrap();

        let (rows, gdiff) = build_graph_and_block_diff(&v1, Some(0x4000), &v2, Some(0x4000));
        let matched_count = rows
            .iter()
            .filter(|r| r.status == BlockDiffStatus::Matched)
            .count();
        assert_eq!(
            matched_count, 3,
            "All 3 shifted downstream blocks must remain Matched, got: {rows:?}"
        );
        assert!(rows.iter().any(|r| r.status == BlockDiffStatus::Added));
        assert_eq!(gdiff.before_to_after.len(), 3);
    }
}
