//! Structural Binary Diffing (BinDiff-class function & instruction matcher).

use crate::analysis::{Analysis, Function, ReferenceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::Flow;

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
    mnemonic_hash: u64,
    calls: usize,
    branches: usize,
    returns: usize,
    callees: BTreeSet<String>,
    insns: Vec<(u64, String)>,
}

/// Perform structural multi-pass function diffing between two analyzed binaries.
pub fn diff_analyses(before: &Analysis, after: &Analysis) -> BinaryDiff {
    let has_code = |analysis: &Analysis, function: &Function| {
        !analysis.is_on_demand() || analysis.has_loaded_body(function.start)
    };
    let left: Vec<FuncFeatures> = before
        .functions
        .iter()
        .filter(|function| has_code(before, function))
        .enumerate()
        .map(|(i, f)| extract_features(before, i, f))
        .collect();
    let right: Vec<FuncFeatures> = after
        .functions
        .iter()
        .filter(|function| has_code(after, function))
        .enumerate()
        .map(|(i, f)| extract_features(after, i, f))
        .collect();

    let mut matched_left = vec![false; left.len()];
    let mut matched_right = vec![false; right.len()];
    let mut results = Vec::new();

    // Pass 1: Match by explicit non-synthetic symbol name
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
            && let Some(&ri) = cands.iter().find(|&&ri| !matched_right[ri])
        {
            matched_left[lf.index] = true;
            matched_right[ri] = true;
            results.push(compare_pair(lf, &right[ri]));
        }
    }

    // Pass 2: Exact normalized mnemonic hash matches among remaining functions (stripped / renamed)
    let mut right_by_hash: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for rf in &right {
        if !matched_right[rf.index] {
            right_by_hash
                .entry(rf.mnemonic_hash)
                .or_default()
                .push(rf.index);
        }
    }
    for lf in &left {
        if matched_left[lf.index] {
            continue;
        }
        if let Some(cands) = right_by_hash.get(&lf.mnemonic_hash)
            && let Some(&ri) = cands.iter().find(|&&ri| !matched_right[ri])
        {
            matched_left[lf.index] = true;
            matched_right[ri] = true;
            results.push(compare_pair(lf, &right[ri]));
        }
    }

    // Pass 3: Fuzzy structural CFG + mnemonic Jaccard matching for modified stripped functions
    for lf in &left {
        if matched_left[lf.index] {
            continue;
        }
        let mut best: Option<(usize, f32)> = None;
        for rf in &right {
            if matched_right[rf.index] {
                continue;
            }
            let score = similarity_score(lf, rf);
            if score >= 0.55 && best.is_none_or(|(_, s)| score > s) {
                best = Some((rf.index, score));
            }
        }
        if let Some((ri, _)) = best {
            matched_left[lf.index] = true;
            matched_right[ri] = true;
            results.push(compare_pair(lf, &right[ri]));
        }
    }

    // Remaining unmatched -> Removed / Added
    for lf in &left {
        if !matched_left[lf.index] {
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
            });
        }
    }
    for rf in &right {
        if !matched_right[rf.index] {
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
    name.starts_with("sub_") || name == "entry"
}

fn extract_features(analysis: &Analysis, index: usize, func: &Function) -> FuncFeatures {
    let start_idx = analysis
        .instructions
        .partition_point(|row| row.address < func.start);
    let end_idx = analysis
        .instructions
        .partition_point(|row| row.address < func.end);
    let slice = &analysis.instructions[start_idx..end_idx];

    let mut mnemonics = Vec::with_capacity(slice.len());
    let mut insns = Vec::with_capacity(slice.len());
    let mut hash = 0xcbf2_9ce4_8422_2325_u64;
    let mut calls = 0;
    let mut branches = 0;
    let mut returns = 0;

    for row in slice {
        mnemonics.push(row.mnemonic.clone());
        for &b in row.mnemonic.as_bytes() {
            hash ^= u64::from(b);
            hash = hash.wrapping_mul(0x0100_0000_01b3);
        }
        hash ^= 0xff;
        match row.flow {
            Flow::Call => calls += 1,
            Flow::Conditional | Flow::Jump => branches += 1,
            Flow::Return => returns += 1,
            Flow::Linear => {}
        }
        let text = if row.operands.is_empty() {
            row.mnemonic.clone()
        } else {
            format!("{} {}", row.mnemonic, row.operands)
        };
        insns.push((row.address, text));
    }

    let mut callees = BTreeSet::new();
    for r in analysis.outgoing(func.start, func.end) {
        if r.kind == ReferenceKind::Call
            && let Some(name) = analysis.display_name(r.to)
        {
            callees.insert(name.to_owned());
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
        mnemonic_hash: hash,
        calls,
        branches,
        returns,
        callees,
        insns,
    }
}

fn similarity_score(a: &FuncFeatures, b: &FuncFeatures) -> f32 {
    if a.mnemonic_hash == b.mnemonic_hash && a.mnemonics == b.mnemonics {
        return 1.0;
    }
    let set_a: BTreeSet<&str> = a.mnemonics.iter().map(String::as_str).collect();
    let set_b: BTreeSet<&str> = b.mnemonics.iter().map(String::as_str).collect();
    let inter = set_a.intersection(&set_b).count() as f32;
    let union = set_a.union(&set_b).count().max(1) as f32;
    let mnem_jaccard = inter / union;

    let len_ratio = (a.mnemonics.len().min(b.mnemonics.len()) as f32)
        / (a.mnemonics.len().max(b.mnemonics.len()).max(1) as f32);

    let cfg_diff = (a.calls.abs_diff(b.calls)
        + a.branches.abs_diff(b.branches)
        + a.returns.abs_diff(b.returns)) as f32;
    let cfg_sim = 1.0 / (1.0 + cfg_diff * 0.25);

    let callee_bonus = if !a.callees.is_empty() || !b.callees.is_empty() {
        let ci = a.callees.intersection(&b.callees).count() as f32;
        let cu = a.callees.union(&b.callees).count().max(1) as f32;
        ci / cu
    } else {
        mnem_jaccard
    };

    0.45 * mnem_jaccard + 0.25 * len_ratio + 0.15 * cfg_sim + 0.15 * callee_bonus
}

fn compare_pair(a: &FuncFeatures, b: &FuncFeatures) -> FunctionDiff {
    let identical = a.mnemonic_hash == b.mnemonic_hash
        && a.insns.len() == b.insns.len()
        && a.insns.iter().zip(&b.insns).all(|((_, l), (_, r))| l == r);
    let sim = if identical {
        1.0
    } else {
        similarity_score(a, b).min(0.99)
    };
    let instruction_diff = if identical {
        Vec::new()
    } else {
        build_instruction_diff(&a.insns, &b.insns)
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
    }
}

fn build_instruction_diff(a: &[(u64, String)], b: &[(u64, String)]) -> Vec<DiffInstruction> {
    let mut out = Vec::new();
    let max_len = a.len().max(b.len()).min(256);
    for i in 0..max_len {
        match (a.get(i), b.get(i)) {
            (Some((aa, at)), Some((_, bt))) if at == bt => out.push(DiffInstruction {
                op: "=".to_string(),
                address: *aa,
                text: at.clone(),
            }),
            (Some((aa, at)), Some((ba, bt))) => {
                out.push(DiffInstruction {
                    op: "-".to_string(),
                    address: *aa,
                    text: at.clone(),
                });
                out.push(DiffInstruction {
                    op: "+".to_string(),
                    address: *ba,
                    text: bt.clone(),
                });
            }
            (Some((aa, at)), None) => out.push(DiffInstruction {
                op: "-".to_string(),
                address: *aa,
                text: at.clone(),
            }),
            (None, Some((ba, bt))) => out.push(DiffInstruction {
                op: "+".to_string(),
                address: *ba,
                text: bt.clone(),
            }),
            (None, None) => break,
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
        // Two raw x86-64 binaries where the entry function changed `mov eax, 1` -> `mov eax, 2`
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
    }
}
