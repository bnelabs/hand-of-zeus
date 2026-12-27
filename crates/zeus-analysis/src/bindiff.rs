#![forbid(unsafe_code)]
//! Structural Binary Diffing (BinDiff-class engine).
//!
//! Uses CFG topological MD-Index signatures, commutative mnemonic prime-product
//! hashes, iterative call-graph neighbor propagation, and Myers O(ND) edit
//! alignment for both stripped and unstripped binaries.

use crate::analysis::{Analysis, Function, ReferenceKind};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use zeus_arch::decode::Flow;

const MAX_BINDIFF_INSNS: usize = 16_384;
const MYERS_MAX_D: usize = 2_048;

const PRIMES: [u64; 32] = [
    2, 3, 5, 7, 11, 13, 17, 19, 23, 29, 31, 37, 41, 43, 47, 53, 59, 61, 67, 71, 73, 79, 83, 89, 97,
    101, 103, 107, 109, 113, 127, 131,
];

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum MatchStatus {
    Identical,
    Modified,
    Added,
    Removed,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DiffInstruction {
    pub op: String, // "=", "-", "+"
    pub address: u64,
    pub text: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct FunctionDiff {
    pub status: MatchStatus,
    pub similarity: f32,
    pub before_name: Option<String>,
    pub before_address: Option<u64>,
    pub after_name: Option<String>,
    pub after_address: Option<u64>,
    pub before_insns: usize,
    pub after_insns: usize,
    pub instruction_diff: Vec<DiffInstruction>,
    #[serde(default)]
    pub match_strategy: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md_index_before: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub md_index_after: Option<f64>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct BinaryDiff {
    pub before_sha256: String,
    pub after_sha256: String,
    pub partial: bool,
    pub identical: usize,
    pub modified: usize,
    pub added: usize,
    pub removed: usize,
    pub functions: Vec<FunctionDiff>,
}

#[derive(Clone)]
struct FuncFeatures {
    index: usize,
    name: String,
    address: u64,
    mnemonics: Vec<String>,
    mnemonic_counts: BTreeMap<String, usize>,
    mnemonic_hash: u64,
    prime_product: u64,
    block_count: usize,
    edge_count: usize,
    md_index: f64,
    md_key: u64,
    calls: usize,
    branches: usize,
    returns: usize,
    callees: BTreeSet<String>,
    block_hashes: Vec<u64>,
    string_hashes: Vec<u64>,
    imm_consts: Vec<u64>,
    insns: Vec<(u64, String)>,
    norm_insns: Vec<String>,
}

/// Perform structural multi-pass function diffing between two analyzed binaries.
pub fn diff_analyses(before: &Analysis, after: &Analysis) -> BinaryDiff {
    let has_code = |analysis: &Analysis, function: &Function| {
        !analysis.is_on_demand() || analysis.has_loaded_body(function.start)
    };
    let build_str_map = |analysis: &Analysis| -> HashMap<u64, u64> {
        let mut m = HashMap::with_capacity(analysis.strings.len());
        for s in &analysis.strings {
            if s.text.len() >= 3 {
                m.insert(s.address, fnv1a_bytes(s.text.as_bytes()));
            }
        }
        m
    };
    let before_strs = build_str_map(before);
    let after_strs = build_str_map(after);

    let left_raw: Vec<&Function> = before
        .functions
        .iter()
        .filter(|function| has_code(before, function))
        .collect();
    let right_raw: Vec<&Function> = after
        .functions
        .iter()
        .filter(|function| has_code(after, function))
        .collect();

    let left: Vec<FuncFeatures> = left_raw
        .par_iter()
        .enumerate()
        .map(|(i, f)| extract_features(before, i, f, &before_strs))
        .collect();
    let right: Vec<FuncFeatures> = right_raw
        .par_iter()
        .enumerate()
        .map(|(i, f)| extract_features(after, i, f, &after_strs))
        .collect();

    let (left_callers, left_callees) = build_call_adjacency(before, &left);
    let (right_callers, right_callees) = build_call_adjacency(after, &right);

    struct MatchCtx<'a> {
        left: &'a [FuncFeatures],
        right: &'a [FuncFeatures],
        left_match: Vec<Option<usize>>,
        right_match: Vec<Option<usize>>,
        results: Vec<FunctionDiff>,
    }

    impl<'a> MatchCtx<'a> {
        fn accept(&mut self, li: usize, ri: usize, strategy: &str) {
            self.left_match[li] = Some(ri);
            self.right_match[ri] = Some(li);
            self.results
                .push(compare_pair(&self.left[li], &self.right[ri], strategy));
        }
    }

    let mut mctx = MatchCtx {
        left: &left,
        right: &right,
        left_match: vec![None; left.len()],
        right_match: vec![None; right.len()],
        results: Vec::new(),
    };

    // Pass 1: Match by explicit non-synthetic symbol name (unique 1-to-1)
    let mut right_by_name: BTreeMap<&str, Vec<usize>> = BTreeMap::new();
    for f in &right {
        if !is_synthetic_name(&f.name) {
            right_by_name
                .entry(f.name.as_str())
                .or_default()
                .push(f.index);
        }
    }
    for lf in &left {
        if is_synthetic_name(&lf.name) {
            continue;
        }
        if let Some(cands) = right_by_name.get(lf.name.as_str())
            && let Some(&ri) = cands.iter().find(|&&ri| mctx.right_match[ri].is_none())
        {
            mctx.accept(lf.index, ri, "exact_name");
        }
    }

    // Pass 2: Exact normalized mnemonic hash matches (unique 1-to-1)
    let mut left_by_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for lf in &left {
        if mctx.left_match[lf.index].is_none() {
            left_by_hash
                .entry(lf.mnemonic_hash)
                .or_default()
                .push(lf.index);
        }
    }
    let mut right_by_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for rf in &right {
        if mctx.right_match[rf.index].is_none() {
            right_by_hash
                .entry(rf.mnemonic_hash)
                .or_default()
                .push(rf.index);
        }
    }
    for (hash, l_cands) in &left_by_hash {
        if let Some(r_cands) = right_by_hash.get(hash)
            && l_cands.len() == 1
            && r_cands.len() == 1
        {
            let li = l_cands[0];
            let ri = r_cands[0];
            if mctx.left_match[li].is_none() && mctx.right_match[ri].is_none() {
                mctx.accept(li, ri, "exact_hash");
            }
        }
    }

    // Pass 3: Exact MD-Index + CFG shape unique 1-to-1 matching (recovers stripped/renamed CFGs)
    let mut left_by_md: BTreeMap<(u64, usize, usize), Vec<usize>> = BTreeMap::new();
    for lf in &left {
        if mctx.left_match[lf.index].is_none() && lf.block_count >= 2 && lf.md_key > 0 {
            left_by_md
                .entry((lf.md_key, lf.block_count, lf.edge_count))
                .or_default()
                .push(lf.index);
        }
    }
    let mut right_by_md: BTreeMap<(u64, usize, usize), Vec<usize>> = BTreeMap::new();
    for rf in &right {
        if mctx.right_match[rf.index].is_none() && rf.block_count >= 2 && rf.md_key > 0 {
            right_by_md
                .entry((rf.md_key, rf.block_count, rf.edge_count))
                .or_default()
                .push(rf.index);
        }
    }
    for (key, l_cands) in &left_by_md {
        if let Some(r_cands) = right_by_md.get(key)
            && l_cands.len() == 1
            && r_cands.len() == 1
        {
            let li = l_cands[0];
            let ri = r_cands[0];
            if mctx.left_match[li].is_none()
                && mctx.right_match[ri].is_none()
                && similarity_score(&left[li], &right[ri]) >= 0.45
            {
                mctx.accept(li, ri, "md_index");
            }
        }
    }

    // Pass 3.5: Unique string-reference & multi-block CFG hash anchors (strips reloc noise)
    let mut left_by_str: HashMap<u64, Vec<usize>> = HashMap::new();
    for lf in &left {
        if mctx.left_match[lf.index].is_none() && !lf.string_hashes.is_empty() {
            let sig = fnv1a_u64s(&lf.string_hashes);
            left_by_str.entry(sig).or_default().push(lf.index);
        }
    }
    let mut right_by_str: HashMap<u64, Vec<usize>> = HashMap::new();
    for rf in &right {
        if mctx.right_match[rf.index].is_none() && !rf.string_hashes.is_empty() {
            let sig = fnv1a_u64s(&rf.string_hashes);
            right_by_str.entry(sig).or_default().push(rf.index);
        }
    }
    for (sig, l_cands) in &left_by_str {
        if let Some(r_cands) = right_by_str.get(sig)
            && l_cands.len() == 1
            && r_cands.len() == 1
        {
            let li = l_cands[0];
            let ri = r_cands[0];
            if mctx.left_match[li].is_none()
                && mctx.right_match[ri].is_none()
                && similarity_score(&left[li], &right[ri]) >= 0.40
            {
                mctx.accept(li, ri, "string_anchor");
            }
        }
    }

    let mut left_by_blk: HashMap<u64, Vec<usize>> = HashMap::new();
    for lf in &left {
        if mctx.left_match[lf.index].is_none() && lf.block_hashes.len() >= 2 {
            let sig = fnv1a_u64s(&lf.block_hashes);
            left_by_blk.entry(sig).or_default().push(lf.index);
        }
    }
    let mut right_by_blk: HashMap<u64, Vec<usize>> = HashMap::new();
    for rf in &right {
        if mctx.right_match[rf.index].is_none() && rf.block_hashes.len() >= 2 {
            let sig = fnv1a_u64s(&rf.block_hashes);
            right_by_blk.entry(sig).or_default().push(rf.index);
        }
    }
    for (sig, l_cands) in &left_by_blk {
        if let Some(r_cands) = right_by_blk.get(sig)
            && l_cands.len() == 1
            && r_cands.len() == 1
        {
            let li = l_cands[0];
            let ri = r_cands[0];
            if mctx.left_match[li].is_none()
                && mctx.right_match[ri].is_none()
                && similarity_score(&left[li], &right[ri]) >= 0.45
            {
                mctx.accept(li, ri, "block_hash");
            }
        }
    }

    // Pass 4: Iterative call-graph & CFG-neighbor propagation (up to 8 fixed-point rounds)
    for _round in 0..8 {
        let mut best_for_left: BTreeMap<usize, (usize, f32)> = BTreeMap::new();
        let mut best_for_right: BTreeMap<usize, (usize, f32)> = BTreeMap::new();

        for li in 0..left.len() {
            let Some(ri) = mctx.left_match[li] else {
                continue;
            };
            let neighbor_pairs = [
                (&left_callees[li], &right_callees[ri]),
                (&left_callers[li], &right_callers[ri]),
            ];
            for (l_nbrs, r_nbrs) in neighbor_pairs {
                for &ul in l_nbrs {
                    if mctx.left_match[ul].is_some() {
                        continue;
                    }
                    for &ur in r_nbrs {
                        if mctx.right_match[ur].is_some() {
                            continue;
                        }
                        let shared = count_shared_neighbors(
                            ul,
                            ur,
                            &left_callers,
                            &left_callees,
                            &right_callers,
                            &right_callees,
                            &mctx.left_match,
                        );
                        let bonus = ((shared as f32) * 0.12).min(0.28);
                        let score = (similarity_score(&left[ul], &right[ur]) + bonus).min(0.99);
                        if score >= 0.56 {
                            if best_for_left.get(&ul).is_none_or(|&(_, prev)| score > prev) {
                                best_for_left.insert(ul, (ur, score));
                            }
                            if best_for_right
                                .get(&ur)
                                .is_none_or(|&(_, prev)| score > prev)
                            {
                                best_for_right.insert(ur, (ul, score));
                            }
                        }
                    }
                }
            }
        }

        let mut progressed = false;
        for (li, (ri, _)) in best_for_left {
            if mctx.left_match[li].is_none()
                && mctx.right_match[ri].is_none()
                && best_for_right
                    .get(&ri)
                    .is_some_and(|&(best_l, _)| best_l == li)
            {
                mctx.accept(li, ri, "callgraph_propagation");
                progressed = true;
            }
        }
        if !progressed {
            break;
        }
    }

    // Pass 5: O(N log N) bucketed candidate generation + sorted greedy bipartite matching
    type FineBucket = (usize, usize, usize);
    type CoarseBucket = (usize, usize);
    let fine_key = |f: &FuncFeatures| -> FineBucket {
        (
            f.block_count.min(32),
            (f.mnemonics.len() / 8).min(64),
            f.calls.min(16),
        )
    };
    let coarse_key = |f: &FuncFeatures| -> CoarseBucket {
        (
            (f.block_count / 4).min(16),
            (f.mnemonics.len() / 16).min(32),
        )
    };

    let unmatched_l: Vec<usize> = left
        .iter()
        .filter(|lf| mctx.left_match[lf.index].is_none())
        .map(|lf| lf.index)
        .collect();
    let mut right_unmatched_by_len: Vec<usize> = right
        .iter()
        .filter(|rf| mctx.right_match[rf.index].is_none())
        .map(|rf| rf.index)
        .collect();
    right_unmatched_by_len.sort_unstable_by_key(|&ri| right[ri].mnemonics.len());

    let mut right_fine: HashMap<FineBucket, Vec<usize>> = HashMap::new();
    let mut right_coarse: HashMap<CoarseBucket, Vec<usize>> = HashMap::new();
    let mut right_by_str_tok: HashMap<u64, Vec<usize>> = HashMap::new();
    let small_exact_fallback = unmatched_l
        .len()
        .saturating_mul(right_unmatched_by_len.len())
        <= 20_000;
    if !small_exact_fallback {
        for &ri in &right_unmatched_by_len {
            let rf = &right[ri];
            right_fine.entry(fine_key(rf)).or_default().push(ri);
            right_coarse.entry(coarse_key(rf)).or_default().push(ri);
            for &sh in &rf.string_hashes {
                right_by_str_tok.entry(sh).or_default().push(ri);
            }
        }
    }

    let mut scored_pairs: Vec<(f32, usize, usize)> = unmatched_l
        .par_iter()
        .flat_map_iter(|&li| {
            let lf = &left[li];
            let cands: Vec<usize> = if small_exact_fallback {
                right_unmatched_by_len.clone()
            } else {
                let fk = fine_key(lf);
                let ck = coarse_key(lf);
                let mut seen: HashSet<usize> = HashSet::with_capacity(64);
                let mut out: Vec<usize> = Vec::with_capacity(64);

                for &sh in lf.string_hashes.iter().take(4) {
                    if let Some(list) = right_by_str_tok.get(&sh) {
                        for &ri in list.iter().take(16) {
                            if seen.insert(ri) {
                                out.push(ri);
                            }
                        }
                    }
                }
                for &lc in left_callees[li].iter().chain(left_callers[li].iter()) {
                    if let Some(rc) = mctx.left_match[lc] {
                        for &ri in right_callers[rc].iter().chain(right_callees[rc].iter()) {
                            if mctx.right_match[ri].is_none() && seen.insert(ri) {
                                out.push(ri);
                                if out.len() >= 48 {
                                    break;
                                }
                            }
                        }
                    }
                    if out.len() >= 48 {
                        break;
                    }
                }
                for len_b in [fk.1, fk.1.saturating_sub(1), (fk.1 + 1).min(64)] {
                    if let Some(list) = right_fine.get(&(fk.0, len_b, fk.2)) {
                        for &ri in list {
                            if seen.insert(ri) {
                                out.push(ri);
                                if out.len() >= 64 {
                                    break;
                                }
                            }
                        }
                    }
                    if out.len() >= 64 {
                        break;
                    }
                }
                if out.len() < 32 {
                    for bb_b in [ck.0, ck.0.saturating_sub(1), (ck.0 + 1).min(16)] {
                        for len_b in [ck.1, ck.1.saturating_sub(1), (ck.1 + 1).min(32)] {
                            if let Some(list) = right_coarse.get(&(bb_b, len_b)) {
                                for &ri in list.iter().take(16) {
                                    if seen.insert(ri) {
                                        out.push(ri);
                                        if out.len() >= 64 {
                                            break;
                                        }
                                    }
                                }
                            }
                            if out.len() >= 64 {
                                break;
                            }
                        }
                        if out.len() >= 64 {
                            break;
                        }
                    }
                }
                if out.len() < 64 && !right_unmatched_by_len.is_empty() {
                    let pos = right_unmatched_by_len
                        .partition_point(|&ri| right[ri].mnemonics.len() < lf.mnemonics.len());
                    let lo = pos.saturating_sub(16);
                    let hi = (pos + 16).min(right_unmatched_by_len.len());
                    for &ri in &right_unmatched_by_len[lo..hi] {
                        if seen.insert(ri) {
                            out.push(ri);
                            if out.len() >= 64 {
                                break;
                            }
                        }
                    }
                }
                out
            };

            cands
                .into_iter()
                .filter_map(|ri| {
                    let rf = &right[ri];
                    let shared = count_shared_neighbors(
                        lf.index,
                        rf.index,
                        &left_callers,
                        &left_callees,
                        &right_callers,
                        &right_callees,
                        &mctx.left_match,
                    );
                    let bonus = ((shared as f32) * 0.08).min(0.20);
                    let score = (similarity_score(lf, rf) + bonus).min(0.99);
                    (score >= 0.55).then_some((score, lf.index, ri))
                })
                .collect::<Vec<_>>()
        })
        .collect();

    scored_pairs.sort_unstable_by(|a, b| {
        b.0.total_cmp(&a.0)
            .then_with(|| a.1.cmp(&b.1))
            .then_with(|| a.2.cmp(&b.2))
    });
    for (_, li, ri) in scored_pairs {
        if mctx.left_match[li].is_none() && mctx.right_match[ri].is_none() {
            mctx.accept(li, ri, "structural");
        }
    }

    let left_match = mctx.left_match;
    let right_match = mctx.right_match;
    let mut results = mctx.results;

    // Remaining unmatched -> Removed / Added
    for lf in &left {
        if left_match[lf.index].is_none() {
            results.push(FunctionDiff {
                status: MatchStatus::Removed,
                similarity: 0.0,
                before_name: Some(lf.name.clone()),
                before_address: Some(lf.address),
                after_name: None,
                after_address: None,
                before_insns: lf.mnemonics.len(),
                after_insns: 0,
                instruction_diff: Vec::new(),
                match_strategy: "unmatched".into(),
                md_index_before: Some(lf.md_index),
                md_index_after: None,
            });
        }
    }
    for rf in &right {
        if right_match[rf.index].is_none() {
            results.push(FunctionDiff {
                status: MatchStatus::Added,
                similarity: 0.0,
                before_name: None,
                before_address: None,
                after_name: Some(rf.name.clone()),
                after_address: Some(rf.address),
                before_insns: 0,
                after_insns: rf.mnemonics.len(),
                instruction_diff: Vec::new(),
                match_strategy: "unmatched".into(),
                md_index_before: None,
                md_index_after: Some(rf.md_index),
            });
        }
    }

    results.sort_by_key(|d| {
        let rank = match d.status {
            MatchStatus::Modified => 0,
            MatchStatus::Added => 1,
            MatchStatus::Removed => 2,
            MatchStatus::Identical => 3,
        };
        (rank, d.before_address.or(d.after_address).unwrap_or(0))
    });

    let identical = results
        .iter()
        .filter(|f| f.status == MatchStatus::Identical)
        .count();
    let modified = results
        .iter()
        .filter(|f| f.status == MatchStatus::Modified)
        .count();
    let added = results
        .iter()
        .filter(|f| f.status == MatchStatus::Added)
        .count();
    let removed = results
        .iter()
        .filter(|f| f.status == MatchStatus::Removed)
        .count();

    BinaryDiff {
        before_sha256: before.hash.clone(),
        after_sha256: after.hash.clone(),
        partial: before.is_on_demand() || after.is_on_demand(),
        identical,
        modified,
        added,
        removed,
        functions: results,
    }
}

fn is_synthetic_name(name: &str) -> bool {
    name.starts_with("sub_") || name.starts_with("fn_") || name == "entry"
}

fn build_call_adjacency(
    analysis: &Analysis,
    funcs: &[FuncFeatures],
) -> (Vec<Vec<usize>>, Vec<Vec<usize>>) {
    let mut callers = vec![Vec::new(); funcs.len()];
    let mut callees = vec![Vec::new(); funcs.len()];
    let mut addr_to_idx = HashMap::with_capacity(funcs.len());
    for f in funcs {
        addr_to_idx.insert(f.address, f.index);
    }
    for f in funcs {
        let end_va = analysis
            .function(f.address)
            .map_or(f.address.saturating_add(1), |fn_obj| fn_obj.end);
        let mut seen = HashSet::new();
        for r in analysis.outgoing(f.address, end_va) {
            if r.kind == ReferenceKind::Call
                && let Some(&callee_idx) = addr_to_idx.get(&r.to)
                && callee_idx != f.index
                && seen.insert(callee_idx)
            {
                callees[f.index].push(callee_idx);
                callers[callee_idx].push(f.index);
            }
        }
    }
    for v in &mut callers {
        v.sort_unstable();
    }
    for v in &mut callees {
        v.sort_unstable();
    }
    (callers, callees)
}

fn count_sorted_matches(l_nbrs: &[usize], r_nbrs: &[usize], left_match: &[Option<usize>]) -> usize {
    if l_nbrs.is_empty() || r_nbrs.is_empty() {
        return 0;
    }
    let mut shared = 0usize;
    for &lc in l_nbrs {
        if let Some(rc) = left_match[lc]
            && r_nbrs.binary_search(&rc).is_ok()
        {
            shared += 1;
        }
    }
    shared
}

fn count_shared_neighbors(
    li: usize,
    ri: usize,
    left_callers: &[Vec<usize>],
    left_callees: &[Vec<usize>],
    right_callers: &[Vec<usize>],
    right_callees: &[Vec<usize>],
    left_match: &[Option<usize>],
) -> usize {
    count_sorted_matches(&left_callers[li], &right_callers[ri], left_match)
        + count_sorted_matches(&left_callees[li], &right_callees[ri], left_match)
}

fn fnv1a_bytes(data: &[u8]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &b in data {
        h ^= u64::from(b);
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn fnv1a_u64s(vals: &[u64]) -> u64 {
    let mut h = 0xcbf2_9ce4_8422_2325_u64;
    for &v in vals {
        h ^= v;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn normalize_insn_for_myers(
    func: &Function,
    mnemonic: &str,
    operands: &str,
    flow: Flow,
    target: Option<u64>,
) -> String {
    if matches!(flow, Flow::Jump | Flow::Conditional) {
        if let Some(t) = target
            && t >= func.start
            && t < func.end
        {
            return format!("{mnemonic} @LOCAL");
        }
        if target.is_some() {
            return format!("{mnemonic} @EXT");
        }
    } else if flow == Flow::Call && target.is_some() {
        return format!("{mnemonic} @CALL");
    }
    if operands.is_empty() {
        return mnemonic.to_owned();
    }
    // Mask RIP/PC-relative & ARM64 adrp/adr page addresses so section relocations don't break anchors.
    if (mnemonic == "adrp" || mnemonic == "adr")
        && let Some((reg, _)) = operands.split_once(',')
    {
        return format!("{mnemonic} {}, @PAGE", reg.trim());
    }
    for pat in ["[rip", "[pc"] {
        if let Some(rel_pos) = operands.find(pat)
            && let Some(end_rel) = operands[rel_pos..].find(']')
        {
            let mut out = String::with_capacity(mnemonic.len() + operands.len() + 1);
            out.push_str(mnemonic);
            out.push(' ');
            out.push_str(&operands[..rel_pos]);
            out.push_str(pat);
            out.push_str("+@REL]");
            out.push_str(&operands[rel_pos + end_rel + 1..]);
            return out;
        }
    }
    format!("{mnemonic} {operands}")
}

fn extract_features(
    analysis: &Analysis,
    index: usize,
    func: &Function,
    str_map: &HashMap<u64, u64>,
) -> FuncFeatures {
    let slice_cow = analysis.decode_range(func.start, func.end);
    let slice = slice_cow.as_ref();

    let mut mnemonics = Vec::with_capacity(slice.len());
    let mut mnemonic_counts: BTreeMap<String, usize> = BTreeMap::new();
    let mut insns = Vec::with_capacity(slice.len());
    let mut norm_insns = Vec::with_capacity(slice.len());
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut prime_product = 1u64;
    let mut calls = 0;
    let mut branches = 0;
    let mut returns = 0;
    let mut imm_set = BTreeSet::new();

    for row in slice {
        mnemonics.push(row.mnemonic.clone());
        *mnemonic_counts.entry(row.mnemonic.clone()).or_insert(0) += 1;
        let mut m_h = 0usize;
        for &b in row.mnemonic.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
            m_h = m_h.wrapping_mul(31).wrapping_add(usize::from(b));
        }
        hash ^= 0xff;
        prime_product = prime_product.wrapping_mul(PRIMES[m_h % PRIMES.len()]);
        match row.flow {
            Flow::Call => calls += 1,
            Flow::Conditional | Flow::Jump => branches += 1,
            Flow::Return => returns += 1,
            Flow::Linear => {}
        }
        if !matches!(row.flow, Flow::Call | Flow::Jump | Flow::Conditional) {
            for tok in row.operands.split(|c: char| !c.is_ascii_alphanumeric()) {
                if let Some(hex) = tok.strip_prefix("0x").or_else(|| tok.strip_prefix("0X"))
                    && (2..=16).contains(&hex.len())
                    && let Ok(v) = u64::from_str_radix(hex, 16)
                    && !(0x1000..0x1000_0000).contains(&v)
                {
                    imm_set.insert(v);
                }
            }
        }
        let text = if row.operands.is_empty() {
            row.mnemonic.clone()
        } else {
            format!("{} {}", row.mnemonic, row.operands)
        };
        insns.push((row.address, text));
        norm_insns.push(normalize_insn_for_myers(
            func,
            &row.mnemonic,
            &row.operands,
            row.flow,
            row.target,
        ));
    }

    // Build intra-procedural CFG, compute topological MD-Index, and per-basic-block hashes.
    let (block_count, edge_count, md_index, block_hashes) =
        if let Ok(body) = analysis.function_body(func, MAX_BINDIFF_INSNS) {
            let n = body.graph.nodes.len().max(1);
            let edges = &body.graph.edges;
            let mut in_deg = vec![0usize; n];
            let mut out_deg = vec![0usize; n];
            let mut adj = vec![Vec::new(); n];
            for e in edges {
                if e.from < n && e.to < n {
                    out_deg[e.from] += 1;
                    in_deg[e.to] += 1;
                    adj[e.from].push(e.to);
                }
            }
            let mut visited = vec![false; n];
            let mut post = Vec::with_capacity(n);
            fn dfs_rpo(u: usize, adj: &[Vec<usize>], vis: &mut [bool], post: &mut Vec<usize>) {
                if vis[u] {
                    return;
                }
                vis[u] = true;
                for &v in &adj[u] {
                    dfs_rpo(v, adj, vis, post);
                }
                post.push(u);
            }
            dfs_rpo(0, &adj, &mut visited, &mut post);
            for u in 0..n {
                if !visited[u] {
                    dfs_rpo(u, &adj, &mut visited, &mut post);
                }
            }
            post.reverse();
            let mut topo = vec![1usize; n];
            for (rank, &u) in post.iter().enumerate() {
                topo[u] = rank + 1;
            }
            let mut md = 0.0f64;
            for e in edges {
                if e.from < n && e.to < n {
                    let denom = (2.0 * (topo[e.from] as f64)
                        + 3.0 * (in_deg[e.from] as f64)
                        + 5.0 * (out_deg[e.from] as f64)
                        + 7.0 * (topo[e.to] as f64)
                        + 11.0 * (in_deg[e.to] as f64)
                        + 13.0 * (out_deg[e.to] as f64))
                        .max(1.0);
                    md += 1.0 / denom.sqrt();
                }
            }
            let mut bhashes = Vec::with_capacity(body.graph.nodes.len());
            for node in &body.graph.nodes {
                let mut bh = 0xcbf2_9ce4_8422_2325_u64;
                if let Some(bb_slice) = body.instructions.get(node.instructions.clone()) {
                    for insn in bb_slice {
                        for &b in insn.mnemonic.as_bytes() {
                            bh ^= u64::from(b);
                            bh = bh.wrapping_mul(0x0100_0000_01b3);
                        }
                        bh ^= u64::from(insn.flow as u8);
                        bh = bh.wrapping_mul(0x0100_0000_01b3);
                    }
                }
                bhashes.push(bh);
            }
            (n, edges.len(), md, bhashes)
        } else {
            (1, 0, 0.0, Vec::new())
        };
    let md_key = (md_index * 1_000_000.0).round() as u64;

    let mut callees = BTreeSet::new();
    let mut str_set = BTreeSet::new();
    for r in analysis.outgoing(func.start, func.end) {
        if r.kind == ReferenceKind::Call
            && let Some(name) = analysis.display_name(r.to)
            && !is_synthetic_name(name)
        {
            callees.insert(name.to_owned());
        } else if let Some(&sh) = str_map.get(&r.to) {
            str_set.insert(sh);
        }
    }

    FuncFeatures {
        index,
        name: analysis
            .display_name(func.start)
            .unwrap_or(&func.name)
            .to_owned(),
        address: func.start,
        mnemonics,
        mnemonic_counts,
        mnemonic_hash: hash,
        prime_product,
        block_count,
        edge_count,
        md_index,
        md_key,
        calls,
        branches,
        returns,
        callees,
        block_hashes,
        string_hashes: str_set.into_iter().collect(),
        imm_consts: imm_set.into_iter().collect(),
        insns,
        norm_insns,
    }
}

fn similarity_score(a: &FuncFeatures, b: &FuncFeatures) -> f32 {
    if a.mnemonic_hash == b.mnemonic_hash && a.mnemonics == b.mnemonics {
        return 1.0;
    }

    // Multiset Dice coefficient across mnemonics (accounts for frequencies, not just set presence)
    let mut inter_cnt = 0usize;
    for (k, &ca) in &a.mnemonic_counts {
        if let Some(&cb) = b.mnemonic_counts.get(k) {
            inter_cnt += ca.min(cb);
        }
    }
    let total_cnt = a.mnemonics.len() + b.mnemonics.len();
    let dice = if total_cnt == 0 {
        1.0
    } else {
        (2.0 * (inter_cnt as f32)) / (total_cnt as f32)
    };

    let len_ratio = (a.mnemonics.len().min(b.mnemonics.len()) as f32)
        / (a.mnemonics.len().max(b.mnemonics.len()).max(1) as f32);

    let cfg_diff = (a.block_count.abs_diff(b.block_count)
        + a.edge_count.abs_diff(b.edge_count)
        + a.calls.abs_diff(b.calls)
        + a.branches.abs_diff(b.branches)
        + a.returns.abs_diff(b.returns)) as f32;
    let md_diff = (a.md_index - b.md_index).abs() as f32;
    let md_sim = (-md_diff).exp();
    let cfg_sim = 0.5 * (1.0 / (1.0 + cfg_diff * 0.20)) + 0.5 * md_sim;

    let prime_bonus = if a.prime_product == b.prime_product {
        0.05
    } else {
        0.0
    };

    let callee_bonus = if !a.callees.is_empty() || !b.callees.is_empty() {
        let ci = a.callees.intersection(&b.callees).count() as f32;
        let cu = a.callees.union(&b.callees).count().max(1) as f32;
        ci / cu
    } else {
        dice
    };

    let const_bonus = if !a.imm_consts.is_empty() && !b.imm_consts.is_empty() {
        let mut inter = 0usize;
        let (mut ia, mut ib) = (0usize, 0usize);
        while ia < a.imm_consts.len() && ib < b.imm_consts.len() {
            match a.imm_consts[ia].cmp(&b.imm_consts[ib]) {
                std::cmp::Ordering::Equal => {
                    inter += 1;
                    ia += 1;
                    ib += 1;
                }
                std::cmp::Ordering::Less => ia += 1,
                std::cmp::Ordering::Greater => ib += 1,
            }
        }
        let uni = (a.imm_consts.len() + b.imm_consts.len() - inter).max(1);
        0.06 * (inter as f32) / (uni as f32)
    } else {
        0.0
    };

    (0.35 * dice
        + 0.20 * len_ratio
        + 0.30 * cfg_sim
        + 0.15 * callee_bonus
        + prime_bonus
        + const_bonus)
        .min(0.99)
}

fn compare_pair(a: &FuncFeatures, b: &FuncFeatures, strategy: &str) -> FunctionDiff {
    let identical = a.mnemonic_hash == b.mnemonic_hash
        && a.norm_insns.len() == b.norm_insns.len()
        && a.norm_insns == b.norm_insns;
    let sim = if identical {
        1.0
    } else {
        similarity_score(a, b).min(0.99)
    };
    let instruction_diff = if identical {
        Vec::new()
    } else {
        build_instruction_diff(&a.insns, &a.norm_insns, &b.insns, &b.norm_insns)
    };
    FunctionDiff {
        status: if identical {
            MatchStatus::Identical
        } else {
            MatchStatus::Modified
        },
        similarity: sim,
        before_name: Some(a.name.clone()),
        before_address: Some(a.address),
        after_name: Some(b.name.clone()),
        after_address: Some(b.address),
        before_insns: a.insns.len(),
        after_insns: b.insns.len(),
        instruction_diff,
        match_strategy: strategy.to_owned(),
        md_index_before: Some((a.md_index * 10000.0).round() / 10000.0),
        md_index_after: Some((b.md_index * 10000.0).round() / 10000.0),
    }
}

/// Myers O(ND) shortest edit script over slices of strings (with prefix/suffix trimming and bounded fallback).
/// Returns `(op, before_idx, after_idx)` where `op` is `'='`, `'-'`, or `'+'`.
pub fn myers_diff_lines(
    before: &[String],
    after: &[String],
) -> Vec<(char, Option<usize>, Option<usize>)> {
    let mut prefix = 0usize;
    while prefix < before.len() && prefix < after.len() && before[prefix] == after[prefix] {
        prefix += 1;
    }
    let mut suffix = 0usize;
    while suffix + prefix < before.len()
        && suffix + prefix < after.len()
        && before[before.len() - 1 - suffix] == after[after.len() - 1 - suffix]
    {
        suffix += 1;
    }

    let mut out = Vec::with_capacity(before.len().max(after.len()));
    for i in 0..prefix {
        out.push(('=', Some(i), Some(i)));
    }

    let mid_a = &before[prefix..before.len() - suffix];
    let mid_b = &after[prefix..after.len() - suffix];
    let n = mid_a.len();
    let m = mid_b.len();

    if n == 0 {
        for j in 0..m {
            out.push(('+', None, Some(prefix + j)));
        }
    } else if m == 0 {
        for i in 0..n {
            out.push(('-', Some(prefix + i), None));
        }
    } else {
        let max_d = (n + m).min(MYERS_MAX_D);
        let offset = max_d as isize;
        let v_len = 2 * max_d + 1;
        let mut v = vec![0isize; v_len];
        let mut trace: Vec<Vec<isize>> = Vec::new();
        let mut solved_d = None;

        for d in 0..=max_d {
            trace.push(v.clone());
            let d_i = d as isize;
            for k in (-d_i..=d_i).step_by(2) {
                let k_idx = (k + offset) as usize;
                let mut x = if k == -d_i || (k != d_i && v[k_idx - 1] < v[k_idx + 1]) {
                    v[k_idx + 1]
                } else {
                    v[k_idx - 1] + 1
                };
                let mut y = x - k;
                while (x as usize) < n && (y as usize) < m && mid_a[x as usize] == mid_b[y as usize]
                {
                    x += 1;
                    y += 1;
                }
                v[k_idx] = x;
                if (x as usize) >= n && (y as usize) >= m {
                    solved_d = Some(d);
                    break;
                }
            }
            if solved_d.is_some() {
                break;
            }
        }

        if let Some(d_final) = solved_d {
            let mut mid_ops = Vec::new();
            let mut x = n as isize;
            let mut y = m as isize;
            for d in (0..=d_final).rev() {
                let v_prev = &trace[d];
                let d_i = d as isize;
                let k = x - y;
                let k_idx = (k + offset) as usize;
                let prev_k = if k == -d_i || (k != d_i && v_prev[k_idx - 1] < v_prev[k_idx + 1]) {
                    k + 1
                } else {
                    k - 1
                };
                let prev_x = v_prev[(prev_k + offset) as usize];
                let prev_y = prev_x - prev_k;

                while x > prev_x && y > prev_y {
                    x -= 1;
                    y -= 1;
                    mid_ops.push(('=', Some(prefix + x as usize), Some(prefix + y as usize)));
                }
                if d > 0 {
                    if prev_x < x {
                        x -= 1;
                        mid_ops.push(('-', Some(prefix + x as usize), None));
                    } else if prev_y < y {
                        y -= 1;
                        mid_ops.push(('+', None, Some(prefix + y as usize)));
                    }
                }
            }
            mid_ops.reverse();
            out.extend(mid_ops);
        } else {
            // Bounded fallback for massive functions exceeding MYERS_MAX_D
            for i in 0..n {
                out.push(('-', Some(prefix + i), None));
            }
            for j in 0..m {
                out.push(('+', None, Some(prefix + j)));
            }
        }
    }

    for s in 0..suffix {
        let bi = before.len() - suffix + s;
        let ai = after.len() - suffix + s;
        out.push(('=', Some(bi), Some(ai)));
    }
    out
}

fn build_instruction_diff(
    a: &[(u64, String)],
    norm_a: &[String],
    b: &[(u64, String)],
    norm_b: &[String],
) -> Vec<DiffInstruction> {
    let script = myers_diff_lines(norm_a, norm_b);
    let mut out = Vec::with_capacity(script.len());
    for (op, ia, ib) in script {
        match op {
            '=' => {
                if let Some(idx) = ia {
                    out.push(DiffInstruction {
                        op: "=".into(),
                        address: a[idx].0,
                        text: a[idx].1.clone(),
                    });
                }
            }
            '-' => {
                if let Some(idx) = ia {
                    out.push(DiffInstruction {
                        op: "-".into(),
                        address: a[idx].0,
                        text: a[idx].1.clone(),
                    });
                }
            }
            '+' => {
                if let Some(idx) = ib {
                    out.push(DiffInstruction {
                        op: "+".into(),
                        address: b[idx].0,
                        text: b[idx].1.clone(),
                    });
                }
            }
            _ => {}
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, RawOptions};

    #[test]
    fn bindiff_identifies_modified_and_identical_functions() {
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

        let same = diff_analyses(&v1, &v1);
        assert_eq!(same.identical, 1);
        assert_eq!(same.modified, 0);

        let diff = diff_analyses(&v1, &v2);
        assert_eq!(diff.modified, 1);
        assert!(!diff.functions[0].instruction_diff.is_empty());
        assert_eq!(
            diff.functions[0]
                .instruction_diff
                .iter()
                .filter(|d| d.op == "=")
                .count(),
            2
        );
    }

    #[test]
    fn bindiff_handles_stripped_libsqlite3_within_5s_budget() {
        let path = std::path::Path::new("/var/tmp/hoz-y-bench/corpus/x86_64/libsqlite3.so");
        if !path.exists() {
            return;
        }
        let bytes: Arc<[u8]> = Arc::from(std::fs::read(path).unwrap());
        let a1 = Analysis::analyze(Arc::clone(&bytes), None, None).unwrap();
        let mut a2 = Analysis::analyze(bytes, None, None).unwrap();
        // Force unmatched path too by removing a few functions / scrambling synthetic names in a2
        if a2.functions.len() > 20 {
            for f in a2.functions.iter_mut().step_by(5) {
                f.name = format!("mutated_{:x}", f.start);
            }
        }
        let t0 = std::time::Instant::now();
        let diff = diff_analyses(&a1, &a2);
        let elapsed = t0.elapsed();
        assert!(diff.identical + diff.modified > 2000);
        assert!(
            elapsed.as_secs_f64() <= 5.0,
            "diff_analyses took {:.2}s (> 5.0s limit)",
            elapsed.as_secs_f64()
        );
    }

    #[test]
    fn myers_diff_preserves_alignment_after_large_insertion_beyond_256_insns() {
        let mut a: Vec<String> = (0..300).map(|i| format!("add eax, {i}")).collect();
        let mut b = a[..10].to_vec();
        b.push("cmp edi, 0".into());
        b.push("jl err_exit".into());
        b.extend_from_slice(&a[10..]);
        let script = myers_diff_lines(&a, &b);
        let eq_count = script.iter().filter(|(op, _, _)| *op == '=').count();
        let add_count = script.iter().filter(|(op, _, _)| *op == '+').count();
        let del_count = script.iter().filter(|(op, _, _)| *op == '-').count();
        assert_eq!(eq_count, 300);
        assert_eq!(add_count, 2);
        assert_eq!(del_count, 0);
        let _ = &mut a;
    }
}
