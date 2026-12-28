#![forbid(unsafe_code)]
//! SAILR-inspired compiler-aware structuring and de-optimization passes.

use crate::hir::cleanup::EventIndex;
use crate::hir::{
    Comparison, Event, EventKind, ExprId, ExpressionKind, HirExpression, Instruction, Predicate,
    PredicateTree, Region, StatementKind,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction, ZirInsn};

const MAX_CLONED_INSNS_PER_FUNCTION: usize = 640;
const MAX_REVERTS_PER_FUNCTION: usize = 160;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct SailrStats {
    pub cross_jump_reverted: usize,
    pub eager_returns_folded: usize,
    pub shared_tails_merged: usize,
    pub gotos_before: usize,
    pub gotos_after: usize,
}

type SsaKey = (Space, u64, u32);

fn remap_var(var: &VarNode, remap: &BTreeMap<SsaKey, VarNode>) -> VarNode {
    if var.is_ssa_trackable()
        && var.version > 0
        && let Some(repl) = remap.get(&(var.space, var.offset, var.version))
    {
        let mut out = repl.clone();
        out.size = var.size;
        if out.space == Space::Constant && var.size < 8 {
            let mask = (1u64 << (var.size * 8)) - 1;
            out.offset &= mask;
        }
        return out;
    }
    var.clone()
}

/// Duplicate small tail-merged ZIR blocks (`cross-jumping`) back into unconditional `Branch`
/// predecessors when doing so eliminates shared tail jumps without inflating loops or breaking SSA.
pub fn cross_jump_revert(
    zir: &mut ZirFunction,
    switch_targets: &BTreeSet<usize>,
    max_tail_insns: usize,
) -> usize {
    let mut total_cloned = 0usize;
    let mut total_reverted = 0usize;
    cross_jump_revert_with_budget(
        zir,
        switch_targets,
        max_tail_insns,
        &mut total_cloned,
        &mut total_reverted,
    )
}

fn cross_jump_revert_with_budget(
    zir: &mut ZirFunction,
    switch_targets: &BTreeSet<usize>,
    max_tail_insns: usize,
    total_cloned: &mut usize,
    total_reverted: &mut usize,
) -> usize {
    if !zir.is_ssa || zir.blocks.len() < 3 || max_tail_insns == 0 {
        return 0;
    }

    let dom = DomTree::compute(zir);
    let num_blocks = zir.blocks.len();
    let mut loop_headers = BTreeSet::new();
    for (bid, block) in zir.blocks.iter().enumerate() {
        if block
            .predecessors
            .iter()
            .any(|&pred| dom.dominates(bid, pred))
        {
            loop_headers.insert(bid);
        }
    }

    // Track highest version per (space, offset) so duplicated defs get fresh SSA versions.
    let mut max_ver: BTreeMap<(Space, u64), u32> = BTreeMap::new();
    // Map each SSA key to every (block_id, is_phi) non-local use.
    let mut ssa_uses: BTreeMap<SsaKey, Vec<(usize, usize, bool)>> = BTreeMap::new();
    for (bid, block) in zir.blocks.iter().enumerate() {
        for (i_idx, insn) in block.insns.iter().enumerate() {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
            {
                let entry = max_ver.entry((out.space, out.offset)).or_insert(0);
                *entry = (*entry).max(out.version);
            }
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    let entry = max_ver.entry((inp.space, inp.offset)).or_insert(0);
                    *entry = (*entry).max(inp.version);
                    ssa_uses
                        .entry((inp.space, inp.offset, inp.version))
                        .or_default()
                        .push((bid, i_idx, insn.op == Op::Phi));
                }
            }
        }
    }

    let mut reverted = 0usize;

    let candidates: Vec<usize> = (0..num_blocks)
        .filter(|&bid| {
            bid != zir.entry
                && !switch_targets.contains(&bid)
                && !loop_headers.contains(&bid)
                && dom.idom.get(bid).is_some_and(Option::is_some)
        })
        .collect();

    let max_cloned = if num_blocks > 100 {
        520
    } else {
        MAX_CLONED_INSNS_PER_FUNCTION
    };
    let max_reverts = if num_blocks > 100 {
        130
    } else {
        MAX_REVERTS_PER_FUNCTION
    };
    for tid in candidates {
        if *total_reverted >= max_reverts || *total_cloned >= max_cloned {
            break;
        }
        let pred_count = zir.blocks[tid].predecessors.len();
        if !(2..=12).contains(&pred_count) {
            continue;
        }

        let tail_insns_len = zir.blocks[tid]
            .insns
            .iter()
            .filter(|i| !matches!(i.op, Op::Nop | Op::Phi))
            .count();
        if tail_insns_len == 0 || tail_insns_len > max_tail_insns {
            continue;
        }
        let call_count = zir.blocks[tid]
            .insns
            .iter()
            .filter(|i| matches!(i.op, Op::Call | Op::CallInd | Op::CallOther))
            .count();
        if call_count > 1 {
            continue;
        }
        if zir.blocks[tid].insns.iter().any(|i| i.op == Op::BranchInd) {
            continue;
        }

        let ends_in_return = zir.blocks[tid]
            .insns
            .last()
            .is_some_and(|i| i.op == Op::Return);
        let (sole_succ, per_cand_cap): (Option<usize>, Option<usize>) = if ends_in_return
            && zir.blocks[tid].successors.is_empty()
        {
            (None, None)
        } else if zir.blocks[tid].successors.len() == 1
            && zir.blocks[tid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::Branch)
            && zir.blocks[tid].successors[0] != tid
        {
            let sid = zir.blocks[tid].successors[0];
            let is_loop_continue_tail = dom.dominates(sid, tid);
            let succ_ends_in_return = zir.blocks[sid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::Return);
            if is_loop_continue_tail && pred_count <= 8 && tail_insns_len <= 6 && call_count == 0 {
                (Some(sid), Some(32))
            } else if !is_loop_continue_tail
                && pred_count <= 4
                && tail_insns_len <= 6
                && (call_count == 0 || succ_ends_in_return)
            {
                (Some(sid), None)
            } else if !is_loop_continue_tail
                && pred_count <= 6
                && tail_insns_len <= 8
                && call_count == 0
            {
                (Some(sid), Some(48))
            } else if !is_loop_continue_tail
                && pred_count <= 3
                && tail_insns_len <= 8
                && call_count == 1
            {
                (Some(sid), Some(20))
            } else {
                continue;
            }
        } else {
            continue;
        };

        // Ensure no SSA def inside `tid` leaks out to a non-Phi instruction outside `tid`
        // (or to any Phi other than `sole_succ` where `tid` is the incoming predecessor).
        let mut ssa_safe = true;
        for insn in &zir.blocks[tid].insns {
            let Some(out) = &insn.output else {
                continue;
            };
            if !out.is_ssa_trackable() || out.version == 0 {
                continue;
            }
            if let Some(uses) = ssa_uses.get(&(out.space, out.offset, out.version)) {
                for &(use_bid, _, is_phi) in uses {
                    if use_bid == tid {
                        continue;
                    }
                    if is_phi && Some(use_bid) == sole_succ {
                        continue;
                    }
                    ssa_safe = false;
                    break;
                }
            }
            if !ssa_safe {
                break;
            }
        }
        if !ssa_safe {
            continue;
        }

        // Find unconditional `Branch(T)` predecessors suitable for tail inlining.
        let eligible_preds: Vec<usize> = zir.blocks[tid]
            .predecessors
            .iter()
            .copied()
            .filter(|&pid| {
                pid < num_blocks
                    && pid != tid
                    && Some(pid) != sole_succ
                    && (pid == zir.entry || !zir.blocks[pid].predecessors.is_empty())
                    && dom.idom.get(pid).is_some_and(Option::is_some)
                    && zir.blocks[pid].successors == [tid]
                    && zir.blocks[pid]
                        .insns
                        .last()
                        .is_some_and(|i| i.op == Op::Branch)
            })
            .collect();

        if eligible_preds.len() < 2 && !(eligible_preds.len() == 1 && pred_count == 2) {
            continue;
        }

        let needed_clone_cost = eligible_preds.len() * tail_insns_len;
        if per_cand_cap.is_some_and(|cap| needed_clone_cost > cap)
            || *total_cloned + needed_clone_cost > max_cloned
        {
            continue;
        }

        let template = zir.blocks[tid].clone();
        let mut removed_preds: Vec<usize> = Vec::new();

        for pid in eligible_preds {
            if *total_cloned + tail_insns_len > max_cloned || *total_reverted >= max_reverts {
                break;
            }
            let Some(pred_pos_in_t) = zir.blocks[tid].predecessors.iter().position(|&p| p == pid)
            else {
                continue;
            };

            let mut remap: BTreeMap<SsaKey, VarNode> = BTreeMap::new();
            let mut inlined: Vec<ZirInsn> = Vec::with_capacity(template.insns.len());
            for insn in &template.insns {
                if insn.op == Op::Nop {
                    continue;
                }
                if insn.op == Op::Phi {
                    if let (Some(out), Some(chosen)) =
                        (&insn.output, insn.inputs.get(pred_pos_in_t))
                    {
                        let mapped_in = remap_var(chosen, &remap);
                        let new_out = if out.is_ssa_trackable() && out.version > 0 {
                            let next = max_ver.entry((out.space, out.offset)).or_insert(0);
                            *next += 1;
                            let v = out.with_version(*next);
                            remap.insert((out.space, out.offset, out.version), v.clone());
                            Some(v)
                        } else {
                            Some(out.clone())
                        };
                        inlined.push(ZirInsn {
                            address: insn.address,
                            op: Op::Copy,
                            output: new_out,
                            inputs: vec![mapped_in],
                            note: insn.note.clone(),
                        });
                    }
                    continue;
                }

                let mapped_inputs: Vec<VarNode> =
                    insn.inputs.iter().map(|v| remap_var(v, &remap)).collect();
                let new_out = if let Some(out) = &insn.output {
                    if out.is_ssa_trackable() && out.version > 0 {
                        let next = max_ver.entry((out.space, out.offset)).or_insert(0);
                        *next += 1;
                        let v = out.with_version(*next);
                        remap.insert((out.space, out.offset, out.version), v.clone());
                        Some(v)
                    } else {
                        Some(out.clone())
                    }
                } else {
                    None
                };
                inlined.push(ZirInsn {
                    address: insn.address,
                    op: insn.op,
                    output: new_out,
                    inputs: mapped_inputs,
                    note: insn.note.clone(),
                });
            }

            // Replace `P`'s trailing unconditional `Branch(T)` with the specialized tail.
            if matches!(zir.blocks[pid].insns.last().map(|i| i.op), Some(Op::Branch)) {
                zir.blocks[pid].insns.pop();
            }
            zir.blocks[pid].insns.extend(inlined);
            zir.blocks[pid].successors = template.successors.clone();

            // If `T` ends in `Branch(S)`, wire `P` as a predecessor of `S` and update `S`'s Phis.
            if let Some(sid) = sole_succ {
                let t_pos_in_s = zir.blocks[sid].predecessors.iter().position(|&p| p == tid);
                zir.blocks[sid].predecessors.push(pid);
                for insn in &mut zir.blocks[sid].insns {
                    if insn.op != Op::Phi {
                        break;
                    }
                    if let Some(t_arm) = t_pos_in_s.and_then(|pos| insn.inputs.get(pos)).cloned() {
                        let mapped = remap_var(&t_arm, &remap);
                        insn.inputs.push(mapped);
                    }
                }
            }

            removed_preds.push(pid);
            *total_cloned += tail_insns_len;
            *total_reverted += 1;
            reverted += 1;
        }

        if removed_preds.is_empty() {
            continue;
        }

        // Prune removed predecessors from `T` and update `T`'s Phis.
        let remove_set: BTreeSet<usize> = removed_preds.into_iter().collect();
        let keep_mask: Vec<bool> = zir.blocks[tid]
            .predecessors
            .iter()
            .map(|p| !remove_set.contains(p))
            .collect();
        let old_preds = std::mem::take(&mut zir.blocks[tid].predecessors);
        zir.blocks[tid].predecessors = old_preds
            .into_iter()
            .zip(keep_mask.iter().copied())
            .filter_map(|(p, keep)| keep.then_some(p))
            .collect();

        for insn in &mut zir.blocks[tid].insns {
            if insn.op != Op::Phi {
                break;
            }
            let old_inputs = std::mem::take(&mut insn.inputs);
            insn.inputs = old_inputs
                .into_iter()
                .zip(keep_mask.iter().copied())
                .filter_map(|(inp, keep)| keep.then_some(inp))
                .collect();
            if insn.inputs.len() == 1 {
                insn.op = Op::Copy;
            }
        }

        // If `T` has zero remaining predecessors, disconnect it cleanly from `sole_succ`.
        if zir.blocks[tid].predecessors.is_empty() {
            if let Some(sid) = sole_succ
                && let Some(pos) = zir.blocks[sid].predecessors.iter().position(|&p| p == tid)
            {
                zir.blocks[sid].predecessors.remove(pos);
                for insn in &mut zir.blocks[sid].insns {
                    if insn.op != Op::Phi {
                        break;
                    }
                    if pos < insn.inputs.len() {
                        insn.inputs.remove(pos);
                    }
                    if insn.inputs.len() == 1 {
                        insn.op = Op::Copy;
                    }
                }
            }
            zir.blocks[tid].successors.clear();
            zir.blocks[tid].insns.clear();
        }
    }

    reverted
}

/// Graph-level SAILR pre-structuring on SSA ZIR before Phi elimination:
/// 1) Revert cross-jumped shared return/branch tails into unconditional predecessors.
/// 2) Split small irreducible multi-entry loop headers along external Branch edges so
///    natural single-header loop detection succeeds without emitting gotos.
pub fn pre_structure_cfg(zir: &mut ZirFunction, switch_targets: &BTreeSet<usize>) -> usize {
    let mut total_cloned = 0usize;
    let mut total_reverted = 0usize;
    for _ in 0..3 {
        let pass_reverted = cross_jump_revert_with_budget(
            zir,
            switch_targets,
            14,
            &mut total_cloned,
            &mut total_reverted,
        );
        if pass_reverted == 0 {
            break;
        }
    }
    let split = split_irreducible_loop_entries(zir, switch_targets);
    if split > 0 {
        cross_jump_revert_with_budget(
            zir,
            switch_targets,
            14,
            &mut total_cloned,
            &mut total_reverted,
        );
    }
    total_reverted + split
}

fn split_irreducible_loop_entries(
    zir: &mut ZirFunction,
    switch_targets: &BTreeSet<usize>,
) -> usize {
    if !zir.is_ssa || zir.blocks.len() < 4 {
        return 0;
    }
    let dom = DomTree::compute(zir);
    let num_blocks = zir.blocks.len();

    // Track highest version per (space, offset) & SSA uses so duplicated defs stay valid SSA.
    let mut max_ver: BTreeMap<(Space, u64), u32> = BTreeMap::new();
    let mut ssa_uses: BTreeMap<SsaKey, Vec<(usize, bool)>> = BTreeMap::new();
    for (bid, block) in zir.blocks.iter().enumerate() {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
            {
                let entry = max_ver.entry((out.space, out.offset)).or_insert(0);
                *entry = (*entry).max(out.version);
            }
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 {
                    let entry = max_ver.entry((inp.space, inp.offset)).or_insert(0);
                    *entry = (*entry).max(inp.version);
                    ssa_uses
                        .entry((inp.space, inp.offset, inp.version))
                        .or_default()
                        .push((bid, insn.op == Op::Phi));
                }
            }
        }
    }

    let mut total_cloned = 0usize;
    let mut split_count = 0usize;

    // Look for blocks `h` reachable by a non-dominating edge `back -> h` where `h` has
    // a small body and one unconditional `Branch` external entry `ext -> h`.
    for hid in 0..num_blocks {
        if total_cloned >= 256 || split_count >= 16 {
            break;
        }
        if hid == zir.entry
            || switch_targets.contains(&hid)
            || dom.idom.get(hid).is_none_or(Option::is_none)
        {
            continue;
        }
        let preds = &zir.blocks[hid].predecessors;
        if !(2..=4).contains(&preds.len()) {
            continue;
        }
        // Only target headers reached via an irreducible cycle (one pred is not dominated by `hid`
        // yet can reach `hid`, or `hid` can reach `pred` without dominating it).
        let Some(sole_succ) = (zir.blocks[hid].successors.len() == 1
            && zir.blocks[hid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::Branch))
        .then(|| zir.blocks[hid].successors[0]) else {
            continue;
        };
        if sole_succ == hid || sole_succ >= num_blocks {
            continue;
        }
        let tail_insns_len = zir.blocks[hid]
            .insns
            .iter()
            .filter(|i| !matches!(i.op, Op::Nop | Op::Phi))
            .count();
        if tail_insns_len == 0 || tail_insns_len > 10 {
            continue;
        }
        let has_ind = zir.blocks[hid].insns.iter().any(|i| i.op == Op::BranchInd);
        if has_ind {
            continue;
        }

        // Check SSA safety: defs inside `hid` may only be used inside `hid` or in Phis of `sole_succ`.
        let ssa_safe = zir.blocks[hid].insns.iter().all(|insn| {
            let Some(out) = &insn.output else {
                return true;
            };
            if !out.is_ssa_trackable() || out.version == 0 {
                return true;
            }
            ssa_uses
                .get(&(out.space, out.offset, out.version))
                .is_none_or(|uses| {
                    uses.iter()
                        .all(|&(ub, is_phi)| ub == hid || (is_phi && ub == sole_succ))
                })
        });
        if !ssa_safe {
            continue;
        }

        // Check if at least one pred is dominated by `sole_succ` (back-edge of an irreducible
        // loop) and 1..=2 preds are unconditional `Branch` entries outside `sole_succ`'s dominance.
        let mut has_back_pred = false;
        let mut ext_preds: Vec<usize> = Vec::new();
        for &p in preds {
            if dom.dominates(sole_succ, p) {
                has_back_pred = true;
            } else {
                ext_preds.push(p);
            }
        }
        if !has_back_pred || ext_preds.len() != 1 {
            continue;
        }
        if total_cloned + tail_insns_len > 256 {
            continue;
        }
        let all_ext_ok = ext_preds.iter().all(|&ext_pred| {
            ext_pred < num_blocks
                && ext_pred != hid
                && ext_pred != sole_succ
                && zir.blocks[ext_pred].successors == [hid]
                && zir.blocks[ext_pred]
                    .insns
                    .last()
                    .is_some_and(|i| i.op == Op::Branch)
        });
        if !all_ext_ok {
            continue;
        }

        let template = zir.blocks[hid].clone();
        let h_pos_in_s = zir.blocks[sole_succ]
            .predecessors
            .iter()
            .position(|&p| p == hid);
        let mut removed_ext_preds: Vec<usize> = Vec::new();

        for &ext_pred in &ext_preds {
            let Some(ext_pos_in_h) = zir.blocks[hid]
                .predecessors
                .iter()
                .position(|&p| p == ext_pred)
            else {
                continue;
            };

            let mut remap: BTreeMap<SsaKey, VarNode> = BTreeMap::new();
            let mut inlined = Vec::with_capacity(template.insns.len());
            for insn in &template.insns {
                if insn.op == Op::Nop {
                    continue;
                }
                if insn.op == Op::Phi {
                    if let (Some(out), Some(chosen)) = (&insn.output, insn.inputs.get(ext_pos_in_h))
                    {
                        let mapped_in = remap_var(chosen, &remap);
                        let new_out = if out.is_ssa_trackable() && out.version > 0 {
                            let next = max_ver.entry((out.space, out.offset)).or_insert(0);
                            *next += 1;
                            let v = out.with_version(*next);
                            remap.insert((out.space, out.offset, out.version), v.clone());
                            Some(v)
                        } else {
                            Some(out.clone())
                        };
                        inlined.push(ZirInsn {
                            address: insn.address,
                            op: Op::Copy,
                            output: new_out,
                            inputs: vec![mapped_in],
                            note: insn.note.clone(),
                        });
                    }
                    continue;
                }
                let mapped_inputs: Vec<VarNode> =
                    insn.inputs.iter().map(|v| remap_var(v, &remap)).collect();
                let new_out = if let Some(out) = &insn.output {
                    if out.is_ssa_trackable() && out.version > 0 {
                        let next = max_ver.entry((out.space, out.offset)).or_insert(0);
                        *next += 1;
                        let v = out.with_version(*next);
                        remap.insert((out.space, out.offset, out.version), v.clone());
                        Some(v)
                    } else {
                        Some(out.clone())
                    }
                } else {
                    None
                };
                inlined.push(ZirInsn {
                    address: insn.address,
                    op: insn.op,
                    output: new_out,
                    inputs: mapped_inputs,
                    note: insn.note.clone(),
                });
            }

            if matches!(
                zir.blocks[ext_pred].insns.last().map(|i| i.op),
                Some(Op::Branch)
            ) {
                zir.blocks[ext_pred].insns.pop();
            }
            zir.blocks[ext_pred].insns.extend(inlined);
            zir.blocks[ext_pred].successors = vec![sole_succ];

            zir.blocks[sole_succ].predecessors.push(ext_pred);
            for insn in &mut zir.blocks[sole_succ].insns {
                if insn.op != Op::Phi {
                    break;
                }
                if let Some(h_arm) = h_pos_in_s.and_then(|pos| insn.inputs.get(pos)).cloned() {
                    insn.inputs.push(remap_var(&h_arm, &remap));
                }
            }

            removed_ext_preds.push(ext_pred);
            total_cloned += tail_insns_len;
            split_count += 1;
        }

        if !removed_ext_preds.is_empty() {
            let remove_set: BTreeSet<usize> = removed_ext_preds.into_iter().collect();
            let keep_mask: Vec<bool> = zir.blocks[hid]
                .predecessors
                .iter()
                .map(|p| !remove_set.contains(p))
                .collect();
            let old_preds = std::mem::take(&mut zir.blocks[hid].predecessors);
            zir.blocks[hid].predecessors = old_preds
                .into_iter()
                .zip(keep_mask.iter().copied())
                .filter_map(|(p, keep)| keep.then_some(p))
                .collect();
            for insn in &mut zir.blocks[hid].insns {
                if insn.op != Op::Phi {
                    break;
                }
                let old_inputs = std::mem::take(&mut insn.inputs);
                insn.inputs = old_inputs
                    .into_iter()
                    .zip(keep_mask.iter().copied())
                    .filter_map(|(inp, keep)| keep.then_some(inp))
                    .collect();
                if insn.inputs.len() == 1 {
                    insn.op = Op::Copy;
                }
            }
        }
    }

    split_count
}

pub(crate) fn count_block_gotos(events: &[Event]) -> usize {
    events
        .iter()
        .filter(|ev| {
            matches!(
                ev.kind,
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: crate::hir::Jump::Block(_)
                    } | StatementKind::ConditionalJump {
                        jump: crate::hir::Jump::Block(_),
                        ..
                    }
                )
            )
        })
        .count()
}

pub(crate) fn is_const_one(expressions: &[HirExpression], mut expr_id: ExprId) -> bool {
    for _ in 0..8 {
        let Some(expr) = expressions.get(expr_id) else {
            return false;
        };
        match &expr.kind {
            ExpressionKind::Constant { value } => return *value == 1,
            ExpressionKind::Operation {
                op: Op::Copy,
                operands,
                ..
            } if operands.len() == 1 => expr_id = operands[0],
            _ => return false,
        }
    }
    false
}

fn find_matching_close(events: &[Event], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ev) in events.iter().enumerate().skip(open_idx) {
        match ev.kind {
            EventKind::Open(_) => depth += 1,
            EventKind::Close(_) => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

fn find_top_level_else(events: &[Event], open_idx: usize, close_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (k, ev) in events.iter().enumerate().take(close_idx).skip(open_idx + 1) {
        match ev.kind {
            EventKind::Open(_) => depth += 1,
            EventKind::Close(_) => depth = depth.saturating_sub(1),
            EventKind::Else if depth == 0 => return Some(k),
            _ => {}
        }
    }
    None
}

fn expr_structurally_equal(
    expressions: &[HirExpression],
    a: ExprId,
    b: ExprId,
    depth: usize,
) -> bool {
    if a == b {
        return true;
    }
    if depth >= 32 {
        return false;
    }
    let (Some(ea), Some(eb)) = (expressions.get(a), expressions.get(b)) else {
        return false;
    };
    match (&ea.kind, &eb.kind) {
        (ExpressionKind::Constant { value: va }, ExpressionKind::Constant { value: vb }) => {
            va == vb
        }
        (
            ExpressionKind::Variable {
                name: na,
                space: sa,
                offset: oa,
                version: va,
                bits: ba,
            },
            ExpressionKind::Variable {
                name: nb,
                space: sb,
                offset: ob,
                version: vb,
                bits: bb,
            },
        ) => na == nb && sa == sb && oa == ob && va == vb && ba == bb,
        (
            ExpressionKind::Symbol {
                name: na,
                address: aa,
            },
            ExpressionKind::Symbol {
                name: nb,
                address: ab,
            },
        ) => na == nb && aa == ab,
        (
            ExpressionKind::StringLiteral { value: va },
            ExpressionKind::StringLiteral { value: vb },
        ) => va == vb,
        (
            ExpressionKind::Cast {
                target_type: ta,
                operand: oa,
            },
            ExpressionKind::Cast {
                target_type: tb,
                operand: ob,
            },
        ) => ta == tb && expr_structurally_equal(expressions, *oa, *ob, depth + 1),
        (
            ExpressionKind::FieldAccess {
                base: ba,
                field: fa,
                deref: da,
            },
            ExpressionKind::FieldAccess {
                base: bb,
                field: fb,
                deref: db,
            },
        ) => fa == fb && da == db && expr_structurally_equal(expressions, *ba, *bb, depth + 1),
        (
            ExpressionKind::ArrayIndex {
                base: ba,
                index: ia,
            },
            ExpressionKind::ArrayIndex {
                base: bb,
                index: ib,
            },
        ) => {
            expr_structurally_equal(expressions, *ba, *bb, depth + 1)
                && expr_structurally_equal(expressions, *ia, *ib, depth + 1)
        }
        (ExpressionKind::AddrOf { operand: oa }, ExpressionKind::AddrOf { operand: ob })
        | (
            ExpressionKind::LogicalNot { operand: oa },
            ExpressionKind::LogicalNot { operand: ob },
        ) => expr_structurally_equal(expressions, *oa, *ob, depth + 1),
        (
            ExpressionKind::LogicalAnd {
                left: la,
                right: ra,
            },
            ExpressionKind::LogicalAnd {
                left: lb,
                right: rb,
            },
        )
        | (
            ExpressionKind::LogicalOr {
                left: la,
                right: ra,
            },
            ExpressionKind::LogicalOr {
                left: lb,
                right: rb,
            },
        ) => {
            expr_structurally_equal(expressions, *la, *lb, depth + 1)
                && expr_structurally_equal(expressions, *ra, *rb, depth + 1)
        }
        (
            ExpressionKind::Ternary {
                cond: ca,
                then_val: ta,
                else_val: ela,
            },
            ExpressionKind::Ternary {
                cond: cb,
                then_val: tb,
                else_val: elb,
            },
        ) => {
            expr_structurally_equal(expressions, *ca, *cb, depth + 1)
                && expr_structurally_equal(expressions, *ta, *tb, depth + 1)
                && expr_structurally_equal(expressions, *ela, *elb, depth + 1)
        }
        (
            ExpressionKind::Call {
                target: ta,
                args: aa,
            },
            ExpressionKind::Call {
                target: tb,
                args: ab,
            },
        ) => {
            ta == tb
                && aa.len() == ab.len()
                && aa
                    .iter()
                    .zip(ab)
                    .all(|(&x, &y)| expr_structurally_equal(expressions, x, y, depth + 1))
        }
        (
            ExpressionKind::Operation {
                op: oa,
                operands: opa,
                note: na,
            },
            ExpressionKind::Operation {
                op: ob,
                operands: opb,
                note: nb,
            },
        ) => {
            oa == ob
                && na == nb
                && opa.len() == opb.len()
                && opa
                    .iter()
                    .zip(opb)
                    .all(|(&x, &y)| expr_structurally_equal(expressions, x, y, depth + 1))
        }
        (
            ExpressionKind::WindowsAbnormalTermination,
            ExpressionKind::WindowsAbnormalTermination,
        )
        | (ExpressionKind::Unknown, ExpressionKind::Unknown) => true,
        _ => false,
    }
}

fn comparison_structurally_equal(
    expressions: &[HirExpression],
    a: &Comparison,
    b: &Comparison,
) -> bool {
    a.symbol == b.symbol
        && a.signed == b.signed
        && a.width == b.width
        && expr_structurally_equal(expressions, a.left, b.left, 0)
        && expr_structurally_equal(expressions, a.right, b.right, 0)
}

fn predicate_structurally_equal(
    expressions: &[HirExpression],
    a: &Predicate,
    b: &Predicate,
) -> bool {
    if !expr_structurally_equal(expressions, a.expression, b.expression, 0) {
        return false;
    }
    match (&a.comparison, &b.comparison) {
        (Some(ca), Some(cb)) => comparison_structurally_equal(expressions, ca, cb),
        (None, None) => match (&a.tree, &b.tree) {
            (Some(PredicateTree::And(ia)), Some(PredicateTree::And(ib)))
            | (Some(PredicateTree::Or(ia)), Some(PredicateTree::Or(ib))) => {
                ia.len() == ib.len()
                    && ia
                        .iter()
                        .zip(ib)
                        .all(|(x, y)| predicate_structurally_equal(expressions, x, y))
            }
            (None, None) => true,
            _ => false,
        },
        _ => false,
    }
}

fn insn_structurally_equal(
    expressions: &[HirExpression],
    a: &Instruction,
    b: &Instruction,
) -> bool {
    a.op == b.op
        && a.note == b.note
        && a.format_override == b.format_override
        && match (a.result, b.result) {
            (Some(ra), Some(rb)) => expr_structurally_equal(expressions, ra, rb, 0),
            (None, None) => true,
            _ => false,
        }
        && a.operands.len() == b.operands.len()
        && a.operands
            .iter()
            .zip(&b.operands)
            .all(|(&oa, &ob)| expr_structurally_equal(expressions, oa, ob, 0))
}

fn flat_events_structurally_equal(expressions: &[HirExpression], a: &Event, b: &Event) -> bool {
    match (&a.kind, &b.kind) {
        (
            EventKind::Statement(StatementKind::Declaration {
                name: na,
                c_type: ca,
            }),
            EventKind::Statement(StatementKind::Declaration {
                name: nb,
                c_type: cb,
            }),
        ) => na == nb && ca == cb,
        (
            EventKind::Statement(StatementKind::Instruction { instruction: ia }),
            EventKind::Statement(StatementKind::Instruction { instruction: ib }),
        ) => insn_structurally_equal(expressions, ia, ib),
        (
            EventKind::Statement(StatementKind::Jump { jump: ja }),
            EventKind::Statement(StatementKind::Jump { jump: jb }),
        ) => ja == jb,
        (
            EventKind::Statement(StatementKind::ConditionalJump { test: ta, jump: ja }),
            EventKind::Statement(StatementKind::ConditionalJump { test: tb, jump: jb }),
        ) => ja == jb && predicate_structurally_equal(expressions, ta, tb),
        _ => false,
    }
}

fn arm_terminates(events: &[Event], start: usize, end: usize) -> bool {
    if end <= start {
        return false;
    }
    if events[end - 1].terminates() {
        return true;
    }
    if matches!(events[end - 1].kind, EventKind::Close(None))
        && let Some(inner_open) = (start..end - 1).rev().find(|&k| {
            matches!(events[k].kind, EventKind::Open(Region::If { .. }))
                && find_matching_close(events, k) == Some(end - 1)
        })
        && let Some(inner_else) = find_top_level_else(events, inner_open, end - 1)
    {
        return arm_terminates(events, inner_open + 1, inner_else)
            && arm_terminates(events, inner_else + 1, end - 1);
    }
    false
}

fn contains_label(events: &[Event]) -> bool {
    events
        .iter()
        .any(|e| matches!(e.kind, EventKind::Statement(StatementKind::Label { .. })))
}

pub(crate) fn combine_or_predicates(
    expressions: &mut Vec<HirExpression>,
    address: u64,
    left: Predicate,
    right: Predicate,
) -> Predicate {
    let expr = expressions.len();
    expressions.push(HirExpression {
        address,
        ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool),
        kind: ExpressionKind::LogicalOr {
            left: left.expression,
            right: right.expression,
        },
        format_override: None,
    });
    let mut items = Vec::new();
    for child in [left, right] {
        match child.tree {
            Some(PredicateTree::Or(sub)) => items.extend(sub),
            _ => items.push(child),
        }
    }
    Predicate {
        expression: expr,
        comparison: None,
        tree: Some(PredicateTree::Or(items)),
    }
}

fn combine_and_predicates(
    expressions: &mut Vec<HirExpression>,
    address: u64,
    left: Predicate,
    right: Predicate,
) -> Predicate {
    let expr = expressions.len();
    expressions.push(HirExpression {
        address,
        ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool),
        kind: ExpressionKind::LogicalAnd {
            left: left.expression,
            right: right.expression,
        },
        format_override: None,
    });
    let mut items = Vec::new();
    for child in [left, right] {
        match child.tree {
            Some(PredicateTree::And(sub)) => items.extend(sub),
            _ => items.push(child),
        }
    }
    Predicate {
        expression: expr,
        comparison: None,
        tree: Some(PredicateTree::And(items)),
    }
}

/// Normalize early-return guard diamonds, consecutive identical guards, nested single-arm `if`s,
/// and `while (1) { if (exit) break; ... }` headers without deeply nested `else` ladders.
pub(crate) fn eager_return_fold(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> usize {
    let mut folded = 0usize;
    let eidx = EventIndex::build(events);

    // Pass A: Invert `if (c) { <longer non-terminating body> } else { <short <=3 guard> }` ->
    // `if (!c) { <guard> } <longer body>`.
    // Also handle `else` drop when `then` ends in a terminating `if/else` diamond.
    for i in 0..events.len() {
        let EventKind::Open(Region::If { test }) = &events[i].kind else {
            continue;
        };
        let Some(close_idx) = eidx.open_to_close[i] else {
            continue;
        };
        let Some(else_idx) = eidx.else_of_open[i] else {
            continue;
        };
        let then_len = else_idx.saturating_sub(i + 1);
        let else_len = close_idx.saturating_sub(else_idx + 1);
        if then_len == 0 || else_len == 0 {
            continue;
        }
        let base_indent = events[i].indent;
        let if_addr = events[i].address;

        // Generalized terminating `then` -> drop `else` and dedent its body.
        if arm_terminates(events, i + 1, else_idx) {
            events[else_idx] = Event::new(
                events[else_idx].address,
                base_indent,
                EventKind::Close(None),
            );
            for ev in &mut events[else_idx + 1..close_idx] {
                ev.indent = ev.indent.saturating_sub(1);
            }
            events.remove(close_idx);
            folded += 1;
            return folded;
        }

        // Inverted guard clause in `else` arm.
        if else_len <= 6
            && then_len > else_len
            && events[close_idx - 1].terminates()
            && !contains_label(&events[i + 1..close_idx])
        {
            let inv_test = invert(expressions, if_addr, test.clone());
            let then_body: Vec<Event> = events[i + 1..else_idx]
                .iter()
                .cloned()
                .map(|mut ev| {
                    ev.indent = ev.indent.saturating_sub(1);
                    ev
                })
                .collect();
            let else_body: Vec<Event> = events[else_idx + 1..close_idx].to_vec();
            let mut replacement = Vec::with_capacity(2 + else_body.len() + then_body.len());
            replacement.push(Event::new(
                if_addr,
                base_indent,
                EventKind::Open(Region::If { test: inv_test }),
            ));
            replacement.extend(else_body);
            replacement.push(Event::new(
                events[close_idx].address,
                base_indent,
                EventKind::Close(None),
            ));
            replacement.extend(then_body);
            events.splice(i..=close_idx, replacement);
            folded += 1;
            return folded;
        }
    }

    // Pass B: Merge consecutive identical single-arm terminating guards:
    // `if (c1) { return R; } if (c2) { return R; }` -> `if ((c1) || (c2)) { return R; }`.
    let mut i = 0;
    while i < events.len() {
        if let EventKind::Open(Region::If { test: t1 }) = &events[i].kind
            && let Some(c1) = eidx.open_to_close[i]
            && eidx.else_of_open[i].is_none()
            && (1..=3).contains(&(c1 - i - 1))
            && events[c1 - 1].terminates()
            && !contains_label(&events[i + 1..c1])
            && let Some(next_open) = events.get(c1 + 1)
            && next_open.indent == events[i].indent
            && let EventKind::Open(Region::If { test: t2 }) = &next_open.kind
            && let Some(c2) = eidx.open_to_close[c1 + 1]
            && eidx.else_of_open[c1 + 1].is_none()
            && (c1 - i - 1) == (c2 - (c1 + 1) - 1)
            && !contains_label(&events[c1 + 2..c2])
            && events[i + 1..c1]
                .iter()
                .zip(&events[c1 + 2..c2])
                .all(|(a, b)| flat_events_structurally_equal(expressions, a, b))
        {
            let combined =
                combine_or_predicates(expressions, events[i].address, t1.clone(), t2.clone());
            events[i].kind = EventKind::Open(Region::If { test: combined });
            events.drain(c1 + 1..=c2);
            folded += 1;
            return folded;
        }
        i += 1;
    }

    // Pass C: Collapse nested single-arm `if (c1) { if (c2) { body; } }` -> `if ((c1) && (c2)) { body; }`.
    for i in 0..events.len() {
        let EventKind::Open(Region::If { test: outer_test }) = &events[i].kind else {
            continue;
        };
        let Some(outer_close) = eidx.open_to_close[i] else {
            continue;
        };
        if eidx.else_of_open[i].is_some()
            || outer_close <= i + 3
            || !matches!(events[i + 1].kind, EventKind::Open(Region::If { .. }))
        {
            continue;
        }
        let Some(inner_close) = eidx.open_to_close[i + 1] else {
            continue;
        };
        if inner_close + 1 != outer_close
            || eidx.else_of_open[i + 1].is_some()
            || contains_label(&events[i + 1..outer_close])
        {
            continue;
        }
        let EventKind::Open(Region::If { test: inner_test }) = &events[i + 1].kind else {
            continue;
        };
        let combined = combine_and_predicates(
            expressions,
            events[i].address,
            outer_test.clone(),
            inner_test.clone(),
        );
        events[i].kind = EventKind::Open(Region::If { test: combined });
        for ev in &mut events[i + 2..inner_close] {
            ev.indent = ev.indent.saturating_sub(1);
        }
        events.remove(inner_close);
        events.remove(i + 1);
        folded += 1;
        return folded;
    }

    // Pass D: Normalize top-tested `while (1) { if (exit) break; body... }` -> `while (!exit) { body... }`.
    for i in 0..events.len() {
        let EventKind::Open(Region::While { test }) = &events[i].kind else {
            continue;
        };
        if !is_const_one(expressions, test.expression) {
            continue;
        }
        let Some(loop_close) = eidx.open_to_close[i] else {
            continue;
        };
        if loop_close <= i + 2 {
            continue;
        }
        if matches!(
            &events[i + 1].kind,
            EventKind::Statement(StatementKind::ConditionalJump {
                jump: crate::hir::Jump::Break,
                ..
            })
        ) && !contains_label(&events[i + 1..loop_close])
        {
            let EventKind::Statement(StatementKind::ConditionalJump {
                test: exit_test, ..
            }) = &events[i + 1].kind
            else {
                unreachable!()
            };
            let cont = invert(expressions, events[i + 1].address, exit_test.clone());
            events[i].kind = EventKind::Open(Region::While { test: cont });
            events.remove(i + 1);
            folded += 1;
            return folded;
        }
        if let EventKind::Open(Region::If { test: exit_test }) = &events[i + 1].kind
            && let Some(if_close) = eidx.open_to_close[i + 1]
            && if_close == i + 3
            && if_close < loop_close
            && matches!(
                events[i + 2].kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Break
                })
            )
            && !contains_label(&events[i + 1..loop_close])
        {
            let cont = invert(expressions, events[i + 1].address, exit_test.clone());
            events[i].kind = EventKind::Open(Region::While { test: cont });
            events.drain(i + 1..=if_close);
            folded += 1;
            return folded;
        }
    }

    folded
}

/// Hoist structurally identical trailing statement suffixes out of `if/else` diamonds so shared
/// exit tails are deduplicated cleanly instead of repeated in every branch arm.
pub(crate) fn shared_exit_tail_merge(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> usize {
    let eidx = EventIndex::build(events);
    for i in 0..events.len() {
        if !matches!(events[i].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(close_idx) = eidx.open_to_close[i] else {
            continue;
        };
        let Some(else_idx) = eidx.else_of_open[i] else {
            continue;
        };
        let then_slice = &events[i + 1..else_idx];
        let else_slice = &events[else_idx + 1..close_idx];
        if then_slice.is_empty() || else_slice.is_empty() {
            continue;
        }
        let base_indent = events[i].indent;
        let max_k = then_slice.len().min(else_slice.len()).min(8);
        let mut suffix_k = 0usize;
        while suffix_k < max_k {
            let a = &then_slice[then_slice.len() - 1 - suffix_k];
            let b = &else_slice[else_slice.len() - 1 - suffix_k];
            if a.indent != base_indent + 1 || b.indent != base_indent + 1 {
                break;
            }
            if !flat_events_structurally_equal(expressions, a, b) {
                break;
            }
            suffix_k += 1;
        }
        if suffix_k == 0 {
            continue;
        }

        // Only hoist if the common tail either leaves >=1 statement in at least one arm,
        // or the condition is pure; never drop side-effecting calls in condition blindly.
        let mut hoisted: Vec<Event> = then_slice[then_slice.len() - suffix_k..]
            .iter()
            .cloned()
            .map(|mut ev| {
                ev.indent = ev.indent.saturating_sub(1);
                ev
            })
            .collect();

        // Remove suffix from else arm first (higher indices), then insert after close_idx,
        // then remove suffix from then arm.
        let else_remove_start = close_idx - suffix_k;
        let then_remove_start = else_idx - suffix_k;

        let then_empty = then_remove_start == i + 1;
        let else_empty = else_remove_start == else_idx + 1;

        // Avoid hoisting out of both arms if both become empty and condition is complex/unknown.
        if then_empty && else_empty {
            continue;
        }

        events.splice(close_idx + 1..close_idx + 1, hoisted.drain(..));
        events.drain(else_remove_start..close_idx);
        events.drain(then_remove_start..else_idx);
        // If `else` arm became empty, drop the now-empty `EventKind::Else`.
        let new_else_idx = else_idx - suffix_k;
        if matches!(
            events.get(new_else_idx).map(|e| &e.kind),
            Some(EventKind::Else)
        ) && matches!(
            events.get(new_else_idx + 1).map(|e| &e.kind),
            Some(EventKind::Close(None))
        ) {
            events.remove(new_else_idx);
        }
        return 1;
    }
    0
}

fn if_fallthrough_reaches_label_idx(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    start: usize,
    target: usize,
) -> bool {
    let mut k = start;
    while k < events.len() {
        match &events[k].kind {
            EventKind::Else => {
                let Some(cidx) = eidx.else_to_close[k] else {
                    return false;
                };
                k = cidx + 1;
            }
            EventKind::Close(Some(pt)) => {
                let Some(open_idx) = eidx.close_to_open[k] else {
                    return false;
                };
                if !matches!(events[open_idx].kind, EventKind::Open(Region::DoWhile))
                    || !crate::hir::cleanup::is_const_zero_pred(expressions, pt)
                {
                    return false;
                }
                k += 1;
            }
            EventKind::Close(None) => {
                let Some(open_idx) = eidx.close_to_open[k] else {
                    return false;
                };
                if !matches!(events[open_idx].kind, EventKind::Open(Region::If { .. })) {
                    return false;
                }
                k += 1;
            }
            EventKind::Statement(StatementKind::Label { block }) => {
                if *block == target {
                    return true;
                }
                k += 1;
            }
            _ => return false,
        }
    }
    false
}

#[allow(clippy::too_many_lines)]
pub(crate) fn eliminate_trailing_region_fallthrough_goto(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> usize {
    let eidx = EventIndex::build(events);
    let mut remove_mask = vec![false; events.len()];
    let mut removed = 0usize;
    for i in 0..events.len() {
        let EventKind::Statement(StatementKind::Jump {
            jump: crate::hir::Jump::Block(target),
        }) = events[i].kind
        else {
            continue;
        };
        if if_fallthrough_reaches_label_idx(events, expressions, &eidx, i + 1, target) {
            remove_mask[i] = true;
            removed += 1;
        }
    }
    if removed > 0 {
        let mut idx = 0usize;
        events.retain(|_| {
            let keep = !remove_mask[idx];
            idx += 1;
            keep
        });
    }
    removed
}

pub(crate) fn structure_if_goto_else(events: &mut Vec<Event>) -> usize {
    let eidx = EventIndex::build(events);

    for i in 0..events.len() {
        if !matches!(events[i].kind, EventKind::Open(Region::If { .. })) {
            continue;
        }
        let Some(close_idx) = eidx.open_to_close[i] else {
            continue;
        };
        if eidx.else_of_open[i].is_some() || close_idx <= i + 1 {
            continue;
        }
        let base_indent = events[i].indent;
        let EventKind::Statement(StatementKind::Jump {
            jump: crate::hir::Jump::Block(target),
        }) = events[close_idx - 1].kind
        else {
            continue;
        };
        if events[close_idx - 1].indent != base_indent + 1 {
            continue;
        }

        // Scan forward after `close_idx` at depth 0 for matching `Label(target)` or enclosing If-close fallthrough.
        let mut depth = 0i32;
        let mut wrap_end: Option<(usize, bool)> = None;
        for (k, ev) in events.iter().enumerate().skip(close_idx + 1) {
            if depth == 0
                && matches!(
                    ev.kind,
                    EventKind::Statement(StatementKind::Label { block }) if block == target
                )
            {
                wrap_end = Some((k, true));
                break;
            }
            match ev.kind {
                EventKind::Open(_) => depth += 1,
                EventKind::Close(_) => {
                    if depth == 0 {
                        if k > close_idx + 1
                            && if_fallthrough_reaches_label_idx(events, &[], &eidx, k, target)
                        {
                            wrap_end = Some((k, false));
                        }
                        break;
                    }
                    depth -= 1;
                }
                EventKind::Else if depth == 0 => break,
                _ => {}
            }
        }
        let Some((lidx, at_label)) = wrap_end else {
            continue;
        };
        if lidx <= close_idx + 1 {
            continue;
        }

        if eidx.has_external_entry(close_idx + 1..lidx, events) {
            continue;
        }

        let refs = eidx.goto_count(target);
        let else_addr = events[close_idx + 1].address;
        let close_addr = events[lidx].address;

        for ev in &mut events[close_idx + 1..lidx] {
            if !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. })) {
                ev.indent += 1;
            }
        }
        if at_label && refs <= 1 {
            events[lidx] = Event::new(close_addr, base_indent, EventKind::Close(None));
        } else {
            events.insert(
                lidx,
                Event::new(close_addr, base_indent, EventKind::Close(None)),
            );
        }
        events[close_idx] = Event::new(else_addr, base_indent, EventKind::Else);
        events.remove(close_idx - 1);
        return 1;
    }
    0
}

struct BackwardLoopForwardPlan {
    outer_break_rewrites: Vec<usize>,
    outer_break_lbl: usize,
    outer_cont_rewrites: Vec<usize>,
    outer_cont_lbl: usize,
    label_inserts: Vec<(usize, Event)>,
}

#[allow(clippy::too_many_arguments)]
fn prepare_backward_loop_forwarding(
    events: &[Event],
    eidx: &EventIndex,
    scopes: &[(Option<usize>, Option<usize>)],
    i: usize,
    label: usize,
    body_end: usize,
    rewrites_nested_back: bool,
    extra_top_back: usize,
) -> Option<BackwardLoopForwardPlan> {
    let mut region_is_breakable: Vec<bool> = Vec::new();
    let mut region_is_loop: Vec<bool> = Vec::new();
    let mut unnested_breaks: Vec<usize> = Vec::new();
    let mut unnested_continues: Vec<usize> = Vec::new();
    let mut back_count: usize = extra_top_back;

    for (rel, ev) in events[i + 1..body_end].iter().enumerate() {
        let abs = i + 1 + rel;
        match &ev.kind {
            EventKind::Open(h) => {
                let is_loop = matches!(
                    h,
                    Region::While { .. } | Region::For { .. } | Region::DoWhile
                );
                region_is_breakable.push(is_loop || matches!(h, Region::Switch { .. }));
                region_is_loop.push(is_loop);
            }
            EventKind::Close(_) => {
                region_is_breakable.pop();
                region_is_loop.pop();
            }
            EventKind::Statement(
                StatementKind::Jump {
                    jump: crate::hir::Jump::Break,
                }
                | StatementKind::ConditionalJump {
                    jump: crate::hir::Jump::Break,
                    ..
                },
            ) if !region_is_breakable.iter().any(|&b| b) => {
                unnested_breaks.push(abs);
            }
            EventKind::Statement(
                StatementKind::Jump {
                    jump: crate::hir::Jump::Continue,
                }
                | StatementKind::ConditionalJump {
                    jump: crate::hir::Jump::Continue,
                    ..
                },
            ) if !region_is_loop.iter().any(|&b| b) => {
                unnested_continues.push(abs);
            }
            EventKind::Statement(
                StatementKind::Jump {
                    jump: crate::hir::Jump::Block(t),
                }
                | StatementKind::ConditionalJump {
                    jump: crate::hir::Jump::Block(t),
                    ..
                },
            ) if rewrites_nested_back && *t == label && !region_is_loop.iter().any(|&b| b) => {
                back_count += 1;
            }
            _ => {}
        }
    }

    if unnested_breaks.is_empty() && unnested_continues.is_empty() {
        return Some(BackwardLoopForwardPlan {
            outer_break_rewrites: Vec::new(),
            outer_break_lbl: 0,
            outer_cont_rewrites: Vec::new(),
            outer_cont_lbl: 0,
            label_inserts: Vec::new(),
        });
    }

    if back_count < unnested_breaks.len() + unnested_continues.len() + 1 {
        return None;
    }

    let mut next_lbl = crate::hir::cleanup::max_event_label(events) + 1;
    let mut label_inserts: Vec<(usize, Event)> = Vec::new();

    let outer_break_lbl = if unnested_breaks.is_empty() {
        0
    } else {
        let ob = scopes[i].1?;
        let oc = eidx.open_to_close[ob]?;
        if body_end > oc {
            return None;
        }
        if let Some(existing) = events.get(oc + 1).and_then(Event::label) {
            existing
        } else {
            let lbl = next_lbl;
            next_lbl += 1;
            label_inserts.push((
                oc + 1,
                Event::new(
                    events[oc].address,
                    events[ob].indent,
                    EventKind::Statement(StatementKind::Label { block: lbl }),
                ),
            ));
            lbl
        }
    };

    let outer_cont_lbl = if unnested_continues.is_empty() {
        0
    } else {
        let ol = scopes[i].0?;
        if !matches!(
            events[ol].kind,
            EventKind::Open(Region::While { .. } | Region::For { .. })
        ) {
            return None;
        }
        let olc = eidx.open_to_close[ol]?;
        if body_end > olc {
            return None;
        }
        if let Some(existing) = olc
            .checked_sub(1)
            .filter(|&p| p != body_end)
            .and_then(|p| events.get(p))
            .and_then(Event::label)
        {
            existing
        } else {
            let lbl = next_lbl;
            label_inserts.push((
                olc,
                Event::new(
                    events[olc].address,
                    events[ol].indent + 1,
                    EventKind::Statement(StatementKind::Label { block: lbl }),
                ),
            ));
            lbl
        }
    };

    Some(BackwardLoopForwardPlan {
        outer_break_rewrites: unnested_breaks,
        outer_break_lbl,
        outer_cont_rewrites: unnested_continues,
        outer_cont_lbl,
        label_inserts,
    })
}

fn apply_backward_loop_forwarding(events: &mut Vec<Event>, mut plan: BackwardLoopForwardPlan) {
    for b in plan.outer_break_rewrites {
        match &mut events[b].kind {
            EventKind::Statement(StatementKind::Jump { jump })
            | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                *jump = crate::hir::Jump::Block(plan.outer_break_lbl);
            }
            _ => {}
        }
    }
    for c in plan.outer_cont_rewrites {
        match &mut events[c].kind {
            EventKind::Statement(StatementKind::Jump { jump })
            | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                *jump = crate::hir::Jump::Block(plan.outer_cont_lbl);
            }
            _ => {}
        }
    }
    plan.label_inserts.sort_by_key(|a| std::cmp::Reverse(a.0));
    for (pos, ev) in plan.label_inserts {
        events.insert(pos, ev);
    }
}

#[cfg(test)]
pub(crate) fn structure_backward_goto_loop(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> usize {
    let eidx = EventIndex::build(events);
    structure_backward_goto_loop_cached(events, expressions, &eidx)
}

pub(crate) fn structure_backward_goto_loop_cached(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    eidx: &EventIndex,
) -> usize {
    let scopes = crate::hir::cleanup::breakable_scopes_at(events);

    for &(i, label) in &eidx.labels_in_order {
        let Some(sites) = eidx.goto_sites.get(&label) else {
            continue;
        };
        let Some(&max_site) = sites.iter().filter(|&&s| s > i).max() else {
            continue;
        };
        let Some(first_body) = events.get(i + 1) else {
            continue;
        };
        if matches!(first_body.kind, EventKind::Close(_) | EventKind::Else)
            || matches!(
                &first_body.kind,
                EventKind::Open(Region::While { test }) if is_const_one(expressions, test.expression)
            )
        {
            continue;
        }
        let base_indent = first_body.indent;
        if base_indent == 0 {
            continue;
        }

        let mut depth = 0i32;
        let mut back_idx = None;
        let mut is_unconditional = false;
        let mut loop_depth_stack: Vec<bool> = Vec::new();
        let mut last_nested_back: Option<(usize, usize)> = None;
        for (k, ev) in events.iter().enumerate().skip(i + 1) {
            if k > max_site {
                break;
            }
            if ev.indent < base_indent
                && !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. }))
            {
                break;
            }
            if depth == 0 && ev.indent == base_indent {
                match ev.kind {
                    EventKind::Statement(StatementKind::ConditionalJump {
                        jump: crate::hir::Jump::Block(t),
                        ..
                    }) if t == label => {
                        if back_idx.is_none() {
                            back_idx = Some(k);
                            is_unconditional = false;
                            break;
                        }
                    }
                    EventKind::Statement(StatementKind::Jump {
                        jump: crate::hir::Jump::Block(t),
                    }) if t == label => {
                        back_idx = Some(k);
                        is_unconditional = true;
                    }
                    _ => {}
                }
            } else if depth > 0
                && !loop_depth_stack.iter().any(|&b| b)
                && matches!(
                    ev.kind,
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: crate::hir::Jump::Block(t)
                        } | StatementKind::ConditionalJump {
                            jump: crate::hir::Jump::Block(t),
                            ..
                        }
                    ) if t == label
                )
            {
                last_nested_back = Some((k, depth as usize));
            }
            match &ev.kind {
                EventKind::Open(r) => {
                    depth += 1;
                    let is_loop = matches!(
                        r,
                        Region::While { .. } | Region::For { .. } | Region::DoWhile
                    );
                    loop_depth_stack.push(is_loop);
                }
                EventKind::Close(_) => {
                    depth -= 1;
                    loop_depth_stack.pop();
                    if depth < 0 {
                        break;
                    }
                }
                EventKind::Else if depth == 0 => break,
                _ => {}
            }
        }
        if back_idx.is_none()
            && let Some((lnb, lnb_depth)) = last_nested_back
        {
            let mut d = lnb_depth;
            let mut wrap_end = None;
            for (k2, ev) in events.iter().enumerate().skip(lnb + 1) {
                match ev.kind {
                    EventKind::Open(_) => d += 1,
                    EventKind::Close(_) => {
                        if d == 0 {
                            break;
                        }
                        d -= 1;
                        if d == 0 {
                            wrap_end = Some(k2 + 1);
                            break;
                        }
                    }
                    EventKind::Else if d == 0 => break,
                    _ => {}
                }
            }
            if let Some(wend) = wrap_end
                && wend > i + 1
                && let Some(fwd_plan) = prepare_backward_loop_forwarding(
                    events, eidx, &scopes, i, label, wend, true, 0,
                )
            {
                apply_backward_loop_forwarding(events, fwd_plan);
                let open_addr = events[i + 1].address;
                let close_addr = events[wend - 1].address;
                let mut inner_loops: Vec<bool> = Vec::new();
                let mut rewritten = 0usize;
                for ev in &mut events[i + 1..wend] {
                    match &mut ev.kind {
                        EventKind::Open(h) => {
                            inner_loops.push(matches!(
                                h,
                                Region::While { .. } | Region::For { .. } | Region::DoWhile
                            ));
                        }
                        EventKind::Close(_) => {
                            inner_loops.pop();
                        }
                        EventKind::Statement(
                            StatementKind::Jump { jump }
                            | StatementKind::ConditionalJump { jump, .. },
                        ) if !inner_loops.iter().any(|&b| b)
                            && *jump == crate::hir::Jump::Block(label) =>
                        {
                            *jump = crate::hir::Jump::Continue;
                            rewritten += 1;
                        }
                        _ => {}
                    }
                    if !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. })) {
                        ev.indent += 1;
                    }
                }
                let one_id = expressions.len();
                expressions.push(HirExpression {
                    address: open_addr,
                    ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool),
                    kind: ExpressionKind::Constant { value: 1 },
                    format_override: None,
                });
                let test = crate::hir::Predicate {
                    expression: one_id,
                    comparison: None,
                    tree: None,
                };
                let needs_break = !crate::hir::cleanup::prev_event_terminates(events, wend);
                events.insert(
                    wend,
                    Event::new(close_addr, base_indent, EventKind::Close(None)),
                );
                if needs_break {
                    events.insert(
                        wend,
                        Event::new(
                            close_addr,
                            base_indent + 1,
                            EventKind::Statement(StatementKind::Jump {
                                jump: crate::hir::Jump::Break,
                            }),
                        ),
                    );
                }
                let open_ev = Event::new(
                    open_addr,
                    base_indent,
                    EventKind::Open(Region::While { test }),
                );
                let refs = eidx.goto_count(label);
                if refs <= rewritten {
                    events[i] = open_ev;
                } else {
                    events.insert(i + 1, open_ev);
                }
                return 1;
            }
        }
        let Some(bidx) = back_idx else {
            continue;
        };
        if bidx <= i + 1 {
            continue;
        }

        let Some(fwd_plan) = prepare_backward_loop_forwarding(
            events,
            eidx,
            &scopes,
            i,
            label,
            bidx,
            is_unconditional,
            1,
        ) else {
            continue;
        };
        apply_backward_loop_forwarding(events, fwd_plan);

        let open_addr = events[i + 1].address;
        let close_addr = events[bidx].address;

        if is_unconditional {
            let mut inner_loops: Vec<bool> = Vec::new();
            let mut rewritten = 1usize;
            for ev in &mut events[i + 1..bidx] {
                match &mut ev.kind {
                    EventKind::Open(h) => {
                        inner_loops.push(matches!(
                            h,
                            Region::While { .. } | Region::For { .. } | Region::DoWhile
                        ));
                    }
                    EventKind::Close(_) => {
                        inner_loops.pop();
                    }
                    EventKind::Statement(
                        StatementKind::Jump { jump } | StatementKind::ConditionalJump { jump, .. },
                    ) if !inner_loops.iter().any(|&b| b)
                        && *jump == crate::hir::Jump::Block(label) =>
                    {
                        *jump = crate::hir::Jump::Continue;
                        rewritten += 1;
                    }
                    _ => {}
                }
                if !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. })) {
                    ev.indent += 1;
                }
            }
            let one_id = expressions.len();
            expressions.push(HirExpression {
                address: open_addr,
                ty: zeus_types::TypeFact::Concrete(zeus_types::TypeKind::Bool),
                kind: ExpressionKind::Constant { value: 1 },
                format_override: None,
            });
            let test = crate::hir::Predicate {
                expression: one_id,
                comparison: None,
                tree: None,
            };
            events[bidx] = Event::new(close_addr, base_indent, EventKind::Close(None));
            let open_ev = Event::new(
                open_addr,
                base_indent,
                EventKind::Open(Region::While { test }),
            );
            let refs = eidx.goto_count(label);
            if refs <= rewritten {
                events[i] = open_ev;
            } else {
                events.insert(i + 1, open_ev);
            }
            return 1;
        }

        let EventKind::Statement(StatementKind::ConditionalJump { test, .. }) =
            events[bidx].kind.clone()
        else {
            unreachable!()
        };
        let refs = eidx.goto_count(label);

        for ev in &mut events[i + 1..bidx] {
            if !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. })) {
                ev.indent += 1;
            }
        }
        events[bidx] = Event::new(close_addr, base_indent, EventKind::Close(Some(test)));
        let open_ev = Event::new(open_addr, base_indent, EventKind::Open(Region::DoWhile));
        if refs <= 1 {
            events[i] = open_ev;
        } else {
            events.insert(i + 1, open_ev);
        }
        return 1;
    }
    0
}

enum FallthroughContinuation {
    Return(Box<Event>),
    Break {
        addr: u64,
        break_scope: Option<usize>,
    },
    Continue {
        addr: u64,
        cont_scope: Option<usize>,
    },
    LoopContinue {
        addr: u64,
        loop_open: usize,
    },
    LoopContinueStep {
        step_evs: Vec<Event>,
        addr: u64,
        loop_open: usize,
    },
    BlockJump {
        addr: u64,
        dst: usize,
    },
}

fn resolve_fallthrough_continuation(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    scopes: &[(Option<usize>, Option<usize>)],
    start_walk: usize,
    allow_loop_close_continue: bool,
    origin_label: usize,
) -> Option<FallthroughContinuation> {
    let mut walk = start_walk;
    let mut hops = 0usize;
    let mut last_break_exit: Option<(u64, usize)> = None;
    while walk < events.len() && hops < 16 {
        hops += 1;
        match &events[walk].kind {
            EventKind::Open(Region::DoWhile) => {
                let next_w = crate::hir::cleanup::transparent_dowhile_zero_skip_end(
                    events,
                    expressions,
                    Some(&eidx.open_to_close),
                    walk,
                )?;
                walk = next_w;
            }
            EventKind::Else => {
                let c_idx = eidx.else_to_close[walk]?;
                if c_idx <= walk {
                    return None;
                }
                walk = c_idx + 1;
            }
            EventKind::Close(Some(pt)) => {
                let o_idx = eidx.close_to_open[walk]?;
                if matches!(events[o_idx].kind, EventKind::Open(Region::DoWhile))
                    && crate::hir::cleanup::is_const_zero_pred(expressions, pt)
                {
                    last_break_exit.get_or_insert((events[walk].address, o_idx));
                    walk += 1;
                } else {
                    return None;
                }
            }
            EventKind::Close(None) => {
                let o_idx = eidx.close_to_open[walk]?;
                match &events[o_idx].kind {
                    EventKind::Open(Region::If { .. } | Region::Switch { .. }) => {
                        walk += 1;
                    }
                    EventKind::Open(Region::Case { .. }) => {
                        let next_close = walk + 1;
                        let Some(Event {
                            kind: EventKind::Close(None),
                            ..
                        }) = events.get(next_close)
                        else {
                            return None;
                        };
                        let sw_open = eidx.close_to_open[next_close]?;
                        if !matches!(events[sw_open].kind, EventKind::Open(Region::Switch { .. })) {
                            return None;
                        }
                        last_break_exit.get_or_insert((events[next_close].address, sw_open));
                        walk += 2;
                    }
                    EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                        if allow_loop_close_continue {
                            return Some(FallthroughContinuation::LoopContinue {
                                addr: events[walk].address,
                                loop_open: o_idx,
                            });
                        }
                        return None;
                    }
                    _ => return None,
                }
            }
            _ => break,
        }
    }
    let Some(ev) = events.get(walk) else {
        return last_break_exit.map(|(addr, bs)| FallthroughContinuation::Break {
            addr,
            break_scope: Some(bs),
        });
    };
    match &ev.kind {
        EventKind::Statement(StatementKind::Instruction { instruction })
            if instruction.op == Op::Return =>
        {
            Some(FallthroughContinuation::Return(Box::new(ev.clone())))
        }
        _ if crate::hir::cleanup::is_noreturn_hir_call(expressions, ev) => {
            Some(FallthroughContinuation::Return(Box::new(ev.clone())))
        }
        EventKind::Statement(StatementKind::Jump {
            jump: crate::hir::Jump::Break,
        }) => Some(FallthroughContinuation::Break {
            addr: ev.address,
            break_scope: scopes[walk].1,
        }),
        EventKind::Statement(StatementKind::Jump {
            jump: crate::hir::Jump::Continue,
        }) => Some(FallthroughContinuation::Continue {
            addr: ev.address,
            cont_scope: scopes[walk].0,
        }),
        EventKind::Statement(StatementKind::Jump {
            jump: crate::hir::Jump::Block(dst),
        }) if *dst != origin_label => Some(FallthroughContinuation::BlockJump {
            addr: ev.address,
            dst: *dst,
        }),
        EventKind::Statement(StatementKind::Label { block: dst }) if *dst != origin_label => {
            if let Some((addr, bs)) = last_break_exit {
                Some(FallthroughContinuation::Break {
                    addr,
                    break_scope: Some(bs),
                })
            } else {
                Some(FallthroughContinuation::BlockJump {
                    addr: ev.address,
                    dst: *dst,
                })
            }
        }
        _ if allow_loop_close_continue
            && crate::hir::cleanup::stmt_is_simple_cast_free(ev, expressions) =>
        {
            let resolve_step_at = |after: usize, step_evs: Vec<Event>| {
                let mut k = after;
                while matches!(
                    events.get(k).map(|e| &e.kind),
                    Some(EventKind::Statement(StatementKind::Label { .. }))
                ) {
                    k += 1;
                }
                match events.get(k).map(|e| &e.kind) {
                    Some(EventKind::Close(None))
                        if let Some(lo) = eidx.close_to_open[k]
                            && matches!(
                                events[lo].kind,
                                EventKind::Open(Region::While { .. } | Region::For { .. })
                            ) =>
                    {
                        Some(FallthroughContinuation::LoopContinueStep {
                            step_evs,
                            addr: events[k].address,
                            loop_open: lo,
                        })
                    }
                    Some(EventKind::Statement(StatementKind::Jump {
                        jump: crate::hir::Jump::Continue,
                    })) if let Some(lo) = scopes[k].0 => {
                        Some(FallthroughContinuation::LoopContinueStep {
                            step_evs,
                            addr: events[k].address,
                            loop_open: lo,
                        })
                    }
                    _ => None,
                }
            };
            resolve_step_at(walk + 1, vec![ev.clone()])
                .or_else(|| {
                    let ev2 = events.get(walk + 1)?;
                    crate::hir::cleanup::stmt_is_simple_cast_free(ev2, expressions)
                        .then(|| resolve_step_at(walk + 2, vec![ev.clone(), ev2.clone()]))
                        .flatten()
                })
                .or_else(|| {
                    last_break_exit.map(|(addr, bs)| FallthroughContinuation::Break {
                        addr,
                        break_scope: Some(bs),
                    })
                })
        }
        _ => last_break_exit.map(|(addr, bs)| FallthroughContinuation::Break {
            addr,
            break_scope: Some(bs),
        }),
    }
}

#[cfg(test)]
pub(crate) fn duplicate_sailr_tails(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
    allow_loop_close_continue: bool,
) -> usize {
    if events.len() > 48_000 {
        return 0;
    }
    let eidx = EventIndex::build(events);
    duplicate_sailr_tails_cached(events, expressions, allow_loop_close_continue, &eidx)
}

pub(crate) fn duplicate_sailr_tails_cached(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
    allow_loop_close_continue: bool,
    eidx: &EventIndex,
) -> usize {
    if events.len() > 48_000 {
        return 0;
    }
    let scopes = crate::hir::cleanup::breakable_scopes_at(events);
    for &(start, label) in &eidx.labels_in_order {
        let count = eidx.goto_count(label);
        if count == 0 || count > 128 {
            continue;
        }
        let Some(first_body) = events.get(start + 1) else {
            continue;
        };
        let starts_close_zero = matches!(
            &first_body.kind,
            EventKind::Close(Some(pt)) if crate::hir::cleanup::is_const_zero_pred(expressions, pt)
        );
        if starts_close_zero
            || matches!(
                first_body.kind,
                EventKind::Close(None)
                    | EventKind::Else
                    | EventKind::Statement(StatementKind::Label { .. })
            )
        {
            if let Some(cont) = resolve_fallthrough_continuation(
                events,
                expressions,
                eidx,
                &scopes,
                start + 1,
                allow_loop_close_continue,
                label,
            ) {
                let mut sites: Vec<usize> = eidx
                    .goto_sites
                    .get(&label)
                    .map(|v| v.iter().copied().filter(|&idx| idx != start).collect())
                    .unwrap_or_default();
                sites.sort_unstable();
                match cont {
                    FallthroughContinuation::Break {
                        break_scope: Some(bs),
                        ..
                    } => {
                        let mut rewritten = 0usize;
                        for &idx in &sites {
                            if scopes[idx].1.is_some_and(|ib| {
                                crate::hir::cleanup::break_scopes_equiv(
                                    events,
                                    expressions,
                                    eidx,
                                    &scopes,
                                    ib,
                                    bs,
                                )
                            }) && let EventKind::Statement(
                                StatementKind::Jump { jump }
                                | StatementKind::ConditionalJump { jump, .. },
                            ) = &mut events[idx].kind
                            {
                                *jump = crate::hir::Jump::Break;
                                rewritten += 1;
                            }
                        }
                        if rewritten > 0 {
                            if rewritten == count {
                                events.remove(start);
                            }
                            return 1;
                        }
                    }
                    FallthroughContinuation::Continue {
                        cont_scope: Some(cs),
                        ..
                    } => {
                        let mut rewritten = 0usize;
                        for &idx in &sites {
                            if scopes[idx].0.is_some_and(|ic| {
                                crate::hir::cleanup::cont_scopes_equiv(
                                    events,
                                    expressions,
                                    eidx,
                                    &scopes,
                                    ic,
                                    cs,
                                )
                            }) && let EventKind::Statement(
                                StatementKind::Jump { jump }
                                | StatementKind::ConditionalJump { jump, .. },
                            ) = &mut events[idx].kind
                            {
                                *jump = crate::hir::Jump::Continue;
                                rewritten += 1;
                            }
                        }
                        if rewritten > 0 {
                            if rewritten == count {
                                events.remove(start);
                            }
                            return 1;
                        }
                    }
                    FallthroughContinuation::LoopContinue { loop_open, .. } => {
                        let mut rewritten = 0usize;
                        for &idx in &sites {
                            if scopes[idx].0.is_some_and(|ic| {
                                crate::hir::cleanup::cont_scopes_equiv(
                                    events,
                                    expressions,
                                    eidx,
                                    &scopes,
                                    ic,
                                    loop_open,
                                )
                            }) && let EventKind::Statement(
                                StatementKind::Jump { jump }
                                | StatementKind::ConditionalJump { jump, .. },
                            ) = &mut events[idx].kind
                            {
                                *jump = crate::hir::Jump::Continue;
                                rewritten += 1;
                            }
                        }
                        if rewritten > 0 {
                            if rewritten == count {
                                events.remove(start);
                            }
                            return 1;
                        }
                        if loop_open > 0
                            && let EventKind::Statement(StatementKind::Label { block: hdr_lbl }) =
                                events[loop_open - 1].kind
                            && hdr_lbl != label
                        {
                            for &idx in &sites {
                                if let EventKind::Statement(
                                    StatementKind::Jump { jump }
                                    | StatementKind::ConditionalJump { jump, .. },
                                ) = &mut events[idx].kind
                                {
                                    *jump = crate::hir::Jump::Block(hdr_lbl);
                                }
                            }
                            if sites.len() == count {
                                events.remove(start);
                            }
                            return 1;
                        }
                    }
                    FallthroughContinuation::BlockJump { dst, .. } => {
                        for &idx in &sites {
                            if let EventKind::Statement(
                                StatementKind::Jump { jump }
                                | StatementKind::ConditionalJump { jump, .. },
                            ) = &mut events[idx].kind
                            {
                                *jump = crate::hir::Jump::Block(dst);
                            }
                        }
                        if sites.len() == count {
                            events.remove(start);
                        }
                        return 1;
                    }
                    FallthroughContinuation::Return(ret_ev) if sites.len() == count => {
                        events.remove(start);
                        for idx in sites.into_iter().rev() {
                            let site = if idx > start { idx - 1 } else { idx };
                            let site_indent = events[site].indent;
                            let site_addr = events[site].address;
                            match &events[site].kind {
                                EventKind::Statement(StatementKind::Jump {
                                    jump: crate::hir::Jump::Block(_),
                                }) => {
                                    let mut r = (*ret_ev).clone();
                                    r.indent = site_indent;
                                    events[site] = r;
                                }
                                EventKind::Statement(StatementKind::ConditionalJump {
                                    test,
                                    ..
                                }) => {
                                    let test = test.clone();
                                    let mut r = (*ret_ev).clone();
                                    r.indent = site_indent + 1;
                                    events.splice(
                                        site..=site,
                                        [
                                            Event::new(
                                                site_addr,
                                                site_indent,
                                                EventKind::Open(Region::If { test }),
                                            ),
                                            r,
                                            Event::new(
                                                site_addr,
                                                site_indent,
                                                EventKind::Close(None),
                                            ),
                                        ],
                                    );
                                }
                                _ => {}
                            }
                        }
                        return 1;
                    }
                    _ => {}
                }
            }
            if starts_close_zero
                && let Some(do_open) = eidx.close_to_open[start + 1]
                && matches!(events[do_open].kind, EventKind::Open(Region::DoWhile))
            {
                let mut sites: Vec<usize> = eidx
                    .goto_sites
                    .get(&label)
                    .map(|v| v.iter().copied().filter(|&idx| idx != start).collect())
                    .unwrap_or_default();
                sites.sort_unstable();
                let mut rewritten = 0usize;
                for &idx in &sites {
                    if scopes[idx].1.is_some_and(|ib| {
                        crate::hir::cleanup::break_scopes_equiv(
                            events,
                            expressions,
                            eidx,
                            &scopes,
                            ib,
                            do_open,
                        )
                    }) && let EventKind::Statement(
                        StatementKind::Jump { jump } | StatementKind::ConditionalJump { jump, .. },
                    ) = &mut events[idx].kind
                    {
                        *jump = crate::hir::Jump::Break;
                        rewritten += 1;
                    }
                }
                if rewritten > 0 {
                    if rewritten == count {
                        events.remove(start);
                    }
                    return 1;
                }
            }
            continue;
        }
        if matches!(first_body.kind, EventKind::Close(_)) {
            continue;
        }
        let body_indent = first_body.indent;
        let is_noft_start =
            crate::hir::cleanup::prev_event_terminates_ex(events, Some(expressions), start);
        let mut tail_end = None;
        let mut block_jump_dst: Option<usize> = None;
        let mut append_events: Vec<Event> = Vec::new();
        let mut append_is_block_fallthrough = false;
        let mut append_is_nonloop_term_fallthrough = false;
        let mut append_is_ws4i_widened_ft = false;
        let mut append_is_ws4j_zero_cast_ft = false;
        let mut required_cont_scope: Option<usize> = None;
        let mut required_break_scope: Option<usize> = None;
        let mut depth = 0usize;
        let mut inner_loop_depth = 0usize;
        let mut is_structured = false;
        let mut has_any_break = false;
        let mut has_any_continue = false;
        let scan_cap = if is_noft_start && count <= 3 { 48 } else { 32 };
        for (offset, ev) in events[start + 1..].iter().enumerate().take(scan_cap) {
            if depth == 0
                && let EventKind::Statement(StatementKind::Label { block: dst }) = ev.kind
            {
                if dst != label
                    && ((!is_structured
                        && ((offset == 1 && count <= 64)
                            || (offset == 2 && count <= 40)
                            || (offset == 3 && count <= 16)
                            || (offset <= 5 && count <= 8)))
                        || (is_structured && inner_loop_depth == 0 && offset <= 7 && count <= 4))
                    && offset >= 1
                {
                    block_jump_dst = Some(dst);
                    append_events.push(Event::new(
                        events[start + offset].address,
                        body_indent,
                        EventKind::Statement(StatementKind::Jump {
                            jump: crate::hir::Jump::Block(dst),
                        }),
                    ));
                    tail_end = Some(start + offset);
                }
                break;
            }
            match &ev.kind {
                EventKind::Open(Region::If { .. }) => {
                    depth += 1;
                    is_structured = true;
                }
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile)
                    if is_noft_start && count <= 3 && offset < 20 =>
                {
                    depth += 1;
                    inner_loop_depth += 1;
                    is_structured = true;
                }
                EventKind::Open(_) => break,
                EventKind::Close(None) | EventKind::Else if depth == 0 => {
                    if offset >= 1
                        && ((!is_structured && offset <= 10)
                            || (is_structured && offset <= 14)
                            || (is_noft_start && count == 2 && offset <= 28)
                            || (is_noft_start && count == 3 && offset <= 16)
                            || (is_noft_start && count == 4 && offset <= 10))
                        && let Some(cont) = resolve_fallthrough_continuation(
                            events,
                            expressions,
                            eidx,
                            &scopes,
                            start + 1 + offset,
                            allow_loop_close_continue,
                            label,
                        )
                    {
                        match cont {
                            FallthroughContinuation::LoopContinueStep {
                                step_evs,
                                addr,
                                loop_open,
                            } if !is_structured
                                && !has_any_break
                                && ((step_evs.len() == 1
                                    && ((offset == 1 && count <= 56)
                                        || (offset == 2 && count <= 24)))
                                    || (step_evs.len() == 2 && offset == 1 && count <= 24)) =>
                            {
                                required_cont_scope = Some(loop_open);
                                for mut st in step_evs {
                                    st.indent = body_indent;
                                    append_events.push(st);
                                }
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Continue,
                                    }),
                                ));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::LoopContinue { addr, loop_open }
                                if !has_any_break =>
                            {
                                let any_in_loop = eidx.goto_sites.get(&label).is_some_and(|v| {
                                    v.iter().any(|&idx| {
                                        !(start..=start + offset).contains(&idx)
                                            && scopes[idx].0 == Some(loop_open)
                                    })
                                });
                                if any_in_loop
                                    && ((offset == 1 && count <= 80)
                                        || (offset == 2 && count <= 48)
                                        || (offset == 3 && count <= 16)
                                        || (!is_structured && offset <= 6 && count <= 8)
                                        || (is_structured && offset <= 10 && count <= 6)
                                        || (!is_structured && offset <= 10 && count <= 6)
                                        || (is_structured && offset <= 14 && count <= 4)
                                        || (is_noft_start && count == 2 && offset <= 28)
                                        || (is_noft_start && count == 3 && offset <= 16)
                                        || (is_noft_start && count == 4 && offset <= 10))
                                {
                                    required_cont_scope = Some(loop_open);
                                    append_events.push(Event::new(
                                        addr,
                                        body_indent,
                                        EventKind::Statement(StatementKind::Jump {
                                            jump: crate::hir::Jump::Continue,
                                        }),
                                    ));
                                    append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                        || (is_structured && offset > 10);
                                    append_is_ws4j_zero_cast_ft = count == 2
                                        && ((!is_structured && offset > 10)
                                            || (is_structured && offset > 14));
                                    tail_end = Some(start + offset);
                                } else if !is_structured
                                    && !any_in_loop
                                    && offset == 1
                                    && count <= 24
                                    && loop_open > 0
                                    && let EventKind::Statement(StatementKind::Label {
                                        block: hdr_lbl,
                                    }) = events[loop_open - 1].kind
                                    && hdr_lbl != label
                                {
                                    block_jump_dst = Some(hdr_lbl);
                                    append_events.push(Event::new(
                                        addr,
                                        body_indent,
                                        EventKind::Statement(StatementKind::Jump {
                                            jump: crate::hir::Jump::Block(hdr_lbl),
                                        }),
                                    ));
                                    append_is_block_fallthrough = true;
                                    tail_end = Some(start + offset);
                                }
                            }
                            FallthroughContinuation::Return(mut ret_ev)
                                if (offset == 1 && count <= 48)
                                    || (offset == 2 && count <= 24)
                                    || (offset == 3 && count <= 12)
                                    || (!is_structured && offset <= 6 && count <= 8)
                                    || (is_structured && offset <= 10 && count <= 6)
                                    || (!is_structured && offset <= 10 && count <= 6)
                                    || (is_structured && offset <= 14 && count <= 4)
                                    || (is_noft_start && count == 2 && offset <= 28)
                                    || (is_noft_start && count == 3 && offset <= 16)
                                    || (is_noft_start && count == 4 && offset <= 10) =>
                            {
                                ret_ev.indent = body_indent;
                                append_events.push(*ret_ev);
                                append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                                append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                    || (is_structured && offset > 10);
                                append_is_ws4j_zero_cast_ft = count == 2
                                    && ((!is_structured && offset > 10)
                                        || (is_structured && offset > 14));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::Break { addr, break_scope }
                                if break_scope.is_some()
                                    && ((offset == 1 && count <= 48)
                                        || (offset == 2 && count <= 24)
                                        || (offset == 3 && count <= 12)
                                        || (!is_structured && offset <= 6 && count <= 8)
                                        || (is_structured && offset <= 10 && count <= 6)
                                        || (!is_structured && offset <= 10 && count <= 6)
                                        || (is_structured && offset <= 14 && count <= 4)
                                        || (is_noft_start && count == 2 && offset <= 28)
                                        || (is_noft_start && count == 3 && offset <= 16)
                                        || (is_noft_start && count == 4 && offset <= 10)) =>
                            {
                                required_break_scope = break_scope;
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Break,
                                    }),
                                ));
                                append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                                append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                    || (is_structured && offset > 10);
                                append_is_ws4j_zero_cast_ft = count == 2
                                    && ((!is_structured && offset > 10)
                                        || (is_structured && offset > 14));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::Continue { addr, cont_scope }
                                if cont_scope.is_some()
                                    && ((offset == 1 && count <= 48)
                                        || (offset == 2 && count <= 24)
                                        || (offset == 3 && count <= 12)
                                        || (!is_structured && offset <= 6 && count <= 8)
                                        || (is_structured && offset <= 10 && count <= 6)
                                        || (!is_structured && offset <= 10 && count <= 6)
                                        || (is_structured && offset <= 14 && count <= 4)
                                        || (is_noft_start && count == 2 && offset <= 28)
                                        || (is_noft_start && count == 3 && offset <= 16)
                                        || (is_noft_start && count == 4 && offset <= 10)) =>
                            {
                                required_cont_scope = cont_scope;
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Continue,
                                    }),
                                ));
                                append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                                append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                    || (is_structured && offset > 10);
                                append_is_ws4j_zero_cast_ft = count == 2
                                    && ((!is_structured && offset > 10)
                                        || (is_structured && offset > 14));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::BlockJump { addr, dst }
                                if !is_structured
                                    && ((offset == 1 && count <= 24)
                                        || (offset == 2 && count <= 14)
                                        || (offset <= 4 && count <= 6)) =>
                            {
                                block_jump_dst = Some(dst);
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Block(dst),
                                    }),
                                ));
                                append_is_block_fallthrough = true;
                                tail_end = Some(start + offset);
                            }
                            _ => {}
                        }
                    }
                    break;
                }
                EventKind::Close(Some(pt))
                    if depth == 0 && crate::hir::cleanup::is_const_zero_pred(expressions, pt) =>
                {
                    if offset >= 1
                        && ((!is_structured && offset <= 10)
                            || (is_structured && offset <= 14)
                            || (is_noft_start && count == 2 && offset <= 28)
                            || (is_noft_start && count == 3 && offset <= 16)
                            || (is_noft_start && count == 4 && offset <= 10))
                        && let Some(cont) = resolve_fallthrough_continuation(
                            events,
                            expressions,
                            eidx,
                            &scopes,
                            start + 1 + offset,
                            allow_loop_close_continue,
                            label,
                        )
                    {
                        match cont {
                            FallthroughContinuation::LoopContinueStep {
                                step_evs,
                                addr,
                                loop_open,
                            } if !is_structured
                                && !has_any_break
                                && ((step_evs.len() == 1
                                    && ((offset == 1 && count <= 56)
                                        || (offset == 2 && count <= 24)))
                                    || (step_evs.len() == 2 && offset == 1 && count <= 24)) =>
                            {
                                required_cont_scope = Some(loop_open);
                                for mut st in step_evs {
                                    st.indent = body_indent;
                                    append_events.push(st);
                                }
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Continue,
                                    }),
                                ));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::Return(mut ret_ev)
                                if (offset == 1 && count <= 48)
                                    || (offset == 2 && count <= 24)
                                    || (offset == 3 && count <= 12)
                                    || (!is_structured && offset <= 6 && count <= 8)
                                    || (is_structured && offset <= 10 && count <= 6)
                                    || (!is_structured && offset <= 10 && count <= 6)
                                    || (is_structured && offset <= 14 && count <= 4)
                                    || (is_noft_start && count == 2 && offset <= 28)
                                    || (is_noft_start && count == 3 && offset <= 16)
                                    || (is_noft_start && count == 4 && offset <= 10) =>
                            {
                                ret_ev.indent = body_indent;
                                append_events.push(*ret_ev);
                                append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                                append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                    || (is_structured && offset > 10);
                                append_is_ws4j_zero_cast_ft = count == 2
                                    && ((!is_structured && offset > 10)
                                        || (is_structured && offset > 14));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::Break { addr, break_scope }
                                if break_scope.is_some()
                                    && ((offset == 1 && count <= 48)
                                        || (offset == 2 && count <= 24)
                                        || (offset == 3 && count <= 12)
                                        || (!is_structured && offset <= 6 && count <= 8)
                                        || (is_structured && offset <= 10 && count <= 6)
                                        || (!is_structured && offset <= 10 && count <= 6)
                                        || (is_structured && offset <= 14 && count <= 4)
                                        || (is_noft_start && count == 2 && offset <= 28)
                                        || (is_noft_start && count == 3 && offset <= 16)
                                        || (is_noft_start && count == 4 && offset <= 10)) =>
                            {
                                required_break_scope = break_scope;
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Break,
                                    }),
                                ));
                                append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                                append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                    || (is_structured && offset > 10);
                                append_is_ws4j_zero_cast_ft = count == 2
                                    && ((!is_structured && offset > 10)
                                        || (is_structured && offset > 14));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::Continue { addr, cont_scope }
                                if cont_scope.is_some()
                                    && ((offset == 1 && count <= 48)
                                        || (offset == 2 && count <= 24)
                                        || (offset == 3 && count <= 12)
                                        || (!is_structured && offset <= 6 && count <= 8)
                                        || (is_structured && offset <= 10 && count <= 6)
                                        || (!is_structured && offset <= 10 && count <= 6)
                                        || (is_structured && offset <= 14 && count <= 4)
                                        || (is_noft_start && count == 2 && offset <= 28)
                                        || (is_noft_start && count == 3 && offset <= 16)
                                        || (is_noft_start && count == 4 && offset <= 10)) =>
                            {
                                required_cont_scope = cont_scope;
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Continue,
                                    }),
                                ));
                                append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                                append_is_ws4i_widened_ft = (!is_structured && offset > 6)
                                    || (is_structured && offset > 10);
                                append_is_ws4j_zero_cast_ft = count == 2
                                    && ((!is_structured && offset > 10)
                                        || (is_structured && offset > 14));
                                tail_end = Some(start + offset);
                            }
                            FallthroughContinuation::BlockJump { addr, dst }
                                if !is_structured
                                    && ((offset == 1 && count <= 24)
                                        || (offset == 2 && count <= 14)
                                        || (offset <= 4 && count <= 6)) =>
                            {
                                block_jump_dst = Some(dst);
                                append_events.push(Event::new(
                                    addr,
                                    body_indent,
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Block(dst),
                                    }),
                                ));
                                append_is_block_fallthrough = true;
                                tail_end = Some(start + offset);
                            }
                            _ => {}
                        }
                    }
                    if tail_end.is_none()
                        && offset >= 1
                        && ((!is_structured && offset <= 8 && count <= 16)
                            || (is_structured && offset <= 12 && count <= 8)
                            || (is_noft_start && count == 2 && offset <= 20))
                        && let Some(do_open) = eidx.close_to_open[start + 1 + offset]
                        && matches!(events[do_open].kind, EventKind::Open(Region::DoWhile))
                    {
                        required_break_scope = Some(do_open);
                        append_events.push(Event::new(
                            events[start + 1 + offset].address,
                            body_indent,
                            EventKind::Statement(StatementKind::Jump {
                                jump: crate::hir::Jump::Break,
                            }),
                        ));
                        append_is_nonloop_term_fallthrough = offset >= 2 || is_structured;
                        tail_end = Some(start + offset);
                    }
                    break;
                }
                EventKind::Close(_) if depth == 0 => break,
                EventKind::Close(_) => {
                    if let Some(o_idx) = eidx.close_to_open[start + 1 + offset]
                        && matches!(
                            events[o_idx].kind,
                            EventKind::Open(
                                Region::While { .. } | Region::For { .. } | Region::DoWhile
                            )
                        )
                    {
                        inner_loop_depth = inner_loop_depth.saturating_sub(1);
                    }
                    depth -= 1;
                    if depth == 0
                        && crate::hir::cleanup::prev_event_terminates_ex(
                            events,
                            Some(expressions),
                            start + 1 + offset + 1,
                        )
                        && ((offset <= 12 && count <= 8)
                            || (offset <= 22 && count <= 6)
                            || (is_noft_start
                                && inner_loop_depth == 0
                                && count == 2
                                && offset <= 44)
                            || (is_noft_start
                                && inner_loop_depth == 0
                                && count == 3
                                && offset <= 24))
                    {
                        tail_end = Some(start + 1 + offset);
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Break,
                })
                | EventKind::Statement(StatementKind::ConditionalJump {
                    jump: crate::hir::Jump::Break,
                    ..
                }) => {
                    if inner_loop_depth == 0 {
                        has_any_break = true;
                    }
                    if depth == 0
                        && matches!(ev.kind, EventKind::Statement(StatementKind::Jump { .. }))
                        && ((!is_structured
                            && ((offset == 0 && count <= 128)
                                || (offset <= 7 && count <= 64)
                                || (offset <= 11 && count <= 24)
                                || (offset <= 17 && count <= 6)
                                || (offset <= 24 && count <= 8)))
                            || (is_structured && offset <= 22 && count <= 24)
                            || (is_noft_start
                                && inner_loop_depth == 0
                                && count == 2
                                && offset <= 44)
                            || (is_noft_start
                                && inner_loop_depth == 0
                                && count == 3
                                && offset <= 24))
                    {
                        tail_end = Some(start + 1 + offset);
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Continue,
                })
                | EventKind::Statement(StatementKind::ConditionalJump {
                    jump: crate::hir::Jump::Continue,
                    ..
                }) => {
                    if inner_loop_depth == 0 {
                        has_any_continue = true;
                    }
                    if depth == 0
                        && matches!(ev.kind, EventKind::Statement(StatementKind::Jump { .. }))
                        && ((!is_structured
                            && ((offset == 0 && count <= 128)
                                || (offset <= 7 && count <= 64)
                                || (offset <= 11 && count <= 24)
                                || (offset <= 17 && count <= 6)
                                || (offset <= 24 && count <= 8)))
                            || (is_structured && offset <= 22 && count <= 24)
                            || (is_noft_start
                                && inner_loop_depth == 0
                                && count == 2
                                && offset <= 44)
                            || (is_noft_start
                                && inner_loop_depth == 0
                                && count == 3
                                && offset <= 24))
                    {
                        tail_end = Some(start + 1 + offset);
                        break;
                    }
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Block(dst),
                }) if depth == 0 => {
                    let is_noft = crate::hir::cleanup::prev_event_terminates_ex(
                        events,
                        Some(expressions),
                        start,
                    );
                    let allow_block = *dst != label
                        && ((!is_structured
                            && ((offset == 0 && count <= 128) || (offset <= 3 && count <= 64)))
                            || (!is_structured && offset <= 6 && count <= 24)
                            || (offset <= 13 && count <= 8)
                            || (is_noft && count == 2 && offset <= 28)
                            || (is_noft && count == 3 && offset <= 16)
                            || (is_noft && count == 4 && offset <= 10));
                    if allow_block {
                        block_jump_dst = Some(*dst);
                        tail_end = Some(start + 1 + offset);
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Address(_),
                }) if depth == 0 => {
                    if (!is_structured
                        && ((offset == 0 && count <= 128) || (offset <= 7 && count <= 64)))
                        || (!is_structured && offset <= 11 && count <= 24)
                        || (!is_structured && offset <= 17 && count <= 6)
                        || (!is_structured && offset <= 24 && count <= 8)
                        || (is_structured && offset <= 22 && count <= 24)
                        || (is_noft_start && inner_loop_depth == 0 && count == 2 && offset <= 44)
                        || (is_noft_start && inner_loop_depth == 0 && count == 3 && offset <= 24)
                    {
                        tail_end = Some(start + 1 + offset);
                    }
                    break;
                }
                EventKind::Statement(StatementKind::Instruction { instruction })
                    if depth == 0 && instruction.op == Op::Return =>
                {
                    if (!is_structured
                        && ((offset == 0 && count <= 128) || (offset <= 7 && count <= 64)))
                        || (!is_structured && offset <= 11 && count <= 24)
                        || (!is_structured && offset <= 17 && count <= 6)
                        || (!is_structured && offset <= 24 && count <= 8)
                        || (is_structured && offset <= 22 && count <= 24)
                        || (is_noft_start && inner_loop_depth == 0 && count == 2 && offset <= 44)
                        || (is_noft_start && inner_loop_depth == 0 && count == 3 && offset <= 24)
                    {
                        tail_end = Some(start + 1 + offset);
                    }
                    break;
                }
                _ if depth == 0
                    && offset <= 6
                    && crate::hir::cleanup::is_noreturn_hir_call(expressions, ev) =>
                {
                    let tail_casts = crate::hir::cleanup::count_events_casts(
                        &events[start + 1..=start + 1 + offset],
                        expressions,
                    );
                    let allow_nr = !is_structured
                        && ((offset == 0 && count <= 16)
                            || (offset == 1 && count <= 8 && tail_casts <= 1)
                            || (is_noft_start && count <= 4 && offset <= 6 && tail_casts <= 1));
                    if allow_nr {
                        tail_end = Some(start + 1 + offset);
                    }
                    break;
                }
                _ if depth == 0
                    && offset == 0
                    && count <= 8
                    && !is_structured
                    && crate::hir::cleanup::is_infinite_noreturn_loop_at(
                        events,
                        expressions,
                        start + 1,
                    ) =>
                {
                    tail_end = Some(start + 3);
                    break;
                }
                EventKind::Statement(StatementKind::ConditionalJump { jump: cj, .. })
                    if depth == 0 =>
                {
                    let next_is_term = !is_structured
                        && ((offset <= 1 && count <= 48) || (offset <= 4 && count <= 32))
                        && matches!(cj, crate::hir::Jump::Break | crate::hir::Jump::Continue)
                        && {
                            let mut found_term = false;
                            for look in 1..=3usize {
                                let Some(nx) = events.get(start + 1 + offset + look) else {
                                    break;
                                };
                                match &nx.kind {
                                    EventKind::Statement(StatementKind::Jump {
                                        jump: crate::hir::Jump::Break | crate::hir::Jump::Continue,
                                    }) => {
                                        found_term = true;
                                        break;
                                    }
                                    EventKind::Statement(StatementKind::Instruction {
                                        instruction,
                                    }) if instruction.op == Op::Return => {
                                        found_term = true;
                                        break;
                                    }
                                    EventKind::Close(None)
                                        if eidx.close_to_open[start + 1 + offset + look]
                                            .is_some_and(|o| {
                                                matches!(
                                                    events[o].kind,
                                                    EventKind::Open(
                                                        Region::While { .. } | Region::For { .. }
                                                    )
                                                )
                                            }) =>
                                    {
                                        found_term = true;
                                        break;
                                    }
                                    EventKind::Statement(StatementKind::Instruction { .. })
                                        if look < 3 =>
                                    {
                                        continue;
                                    }
                                    _ => break,
                                }
                            }
                            found_term
                        };
                    if next_is_term {
                        match cj {
                            crate::hir::Jump::Break => has_any_break = true,
                            crate::hir::Jump::Continue => has_any_continue = true,
                            _ => {}
                        }
                    } else if !is_structured
                        && offset == 0
                        && count <= 12
                        && matches!(cj, crate::hir::Jump::Block(cj_dst) if *cj_dst != label)
                        && matches!(
                            events.get(start + 2).map(|nx| &nx.kind),
                            Some(EventKind::Statement(StatementKind::Label { block: next_lbl }))
                                if *next_lbl != label
                        )
                    {
                        // Let the next iteration hit `Label(next_lbl)` at `offset == 1`.
                    } else {
                        break;
                    }
                }
                _ => {}
            }
        }
        let Some(end) = tail_end else {
            continue;
        };
        if eidx.has_external_entry(start + 1..end + 1, events) {
            continue;
        }
        let had_append_event = !append_events.is_empty();
        let mut tail_template: Vec<Event> = events[start + 1..=end].to_vec();
        tail_template.extend(append_events);
        if tail_template.iter().any(|ev| {
            matches!(
                ev.kind,
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: crate::hir::Jump::Block(t),
                    } | StatementKind::ConditionalJump {
                        jump: crate::hir::Jump::Block(t),
                        ..
                    }
                ) if t == label
            )
        }) {
            continue;
        }
        let sites: Vec<usize> = eidx
            .goto_sites
            .get(&label)
            .map(|v| {
                v.iter()
                    .copied()
                    .filter(|idx| !(start..=end).contains(idx))
                    .collect()
            })
            .unwrap_or_default();
        let all_sites_same = sites.len() == count;
        let mut eligible_sites: Vec<usize> = sites
            .iter()
            .copied()
            .filter(|&idx| {
                (!has_any_continue
                    || (scopes[start].0.is_some()
                        && scopes[idx].0.is_some_and(|ic| {
                            crate::hir::cleanup::cont_scopes_equiv(
                                events,
                                expressions,
                                eidx,
                                &scopes,
                                ic,
                                scopes[start].0.unwrap(),
                            )
                        })))
                    && (!has_any_break
                        || (scopes[start].1.is_some()
                            && scopes[idx].1.is_some_and(|ib| {
                                crate::hir::cleanup::break_scopes_equiv(
                                    events,
                                    expressions,
                                    eidx,
                                    &scopes,
                                    ib,
                                    scopes[start].1.unwrap(),
                                )
                            })))
                    && required_cont_scope.is_none_or(|cs| {
                        scopes[idx].0.is_some_and(|ic| {
                            crate::hir::cleanup::cont_scopes_equiv(
                                events,
                                expressions,
                                eidx,
                                &scopes,
                                ic,
                                cs,
                            )
                        })
                    })
                    && required_break_scope.is_none_or(|bs| {
                        scopes[idx].1.is_some_and(|ib| {
                            crate::hir::cleanup::break_scopes_equiv(
                                events,
                                expressions,
                                eidx,
                                &scopes,
                                ib,
                                bs,
                            )
                        })
                    })
            })
            .collect();
        let prefix_has_bc = tail_template[..tail_template.len().saturating_sub(1)]
            .iter()
            .any(|ev| {
                matches!(
                    ev.kind,
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: crate::hir::Jump::Break | crate::hir::Jump::Continue
                        } | StatementKind::ConditionalJump {
                            jump: crate::hir::Jump::Break | crate::hir::Jump::Continue,
                            ..
                        }
                    )
                )
            });
        if !had_append_event && !is_structured && end - start <= 3 && !prefix_has_bc {
            if has_any_continue
                && !has_any_break
                && count <= 24
                && eligible_sites.is_empty()
                && sites.len() == count
                && sites.len().saturating_mul(tail_template.len()) <= 40
                && let Some(loop_open) = scopes[start].0
                && loop_open > 0
                && let EventKind::Statement(StatementKind::Label { block: hdr_lbl }) =
                    events[loop_open - 1].kind
                && hdr_lbl != label
                && let Some(Event {
                    kind:
                        EventKind::Statement(StatementKind::Jump {
                            jump: last_jump @ crate::hir::Jump::Continue,
                        }),
                    ..
                }) = tail_template.last_mut()
            {
                *last_jump = crate::hir::Jump::Block(hdr_lbl);
                block_jump_dst = Some(hdr_lbl);
                eligible_sites = sites.clone();
            } else if has_any_break
                && !has_any_continue
                && end == start + 1
                && eligible_sites.is_empty()
                && sites.len() == count
                && matches!(
                    tail_template.last().map(|e| &e.kind),
                    Some(EventKind::Statement(StatementKind::Jump {
                        jump: crate::hir::Jump::Break
                    }))
                )
                && let Some(brk_open) = scopes[start].1
                && let Some(brk_close) = eidx.open_to_close[brk_open]
                && let Some(FallthroughContinuation::BlockJump { dst, .. }) =
                    resolve_fallthrough_continuation(
                        events,
                        expressions,
                        eidx,
                        &scopes,
                        brk_close + 1,
                        allow_loop_close_continue,
                        label,
                    )
                && dst != label
            {
                for &idx in &sites {
                    if let EventKind::Statement(
                        StatementKind::Jump { jump } | StatementKind::ConditionalJump { jump, .. },
                    ) = &mut events[idx].kind
                    {
                        *jump = crate::hir::Jump::Block(dst);
                    }
                }
                if crate::hir::cleanup::prev_event_terminates(events, start) {
                    events.drain(start..=end);
                } else {
                    events.remove(start);
                }
                return 1;
            }
        }
        if !had_append_event
            && !prefix_has_bc
            && end - start <= 13
            && ((end - start <= 3
                && count <= 32
                && sites.len().saturating_mul(tail_template.len()) <= 64)
                || (count <= 14 && sites.len().saturating_mul(tail_template.len()) <= 140))
            && has_any_break
            && !has_any_continue
            && eligible_sites.len() < sites.len()
            && matches!(
                tail_template.last().map(|e| &e.kind),
                Some(EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Break
                }))
            )
            && let Some(brk_open) = scopes[start].1
            && let Some(brk_close) = eidx.open_to_close[brk_open]
            && let Some(FallthroughContinuation::Return(mut ret_ev)) =
                resolve_fallthrough_continuation(
                    events,
                    expressions,
                    eidx,
                    &scopes,
                    brk_close + 1,
                    allow_loop_close_continue,
                    label,
                )
        {
            ret_ev.indent = body_indent;
            if let Some(last_ev) = tail_template.last_mut() {
                *last_ev = *ret_ev;
            }
            eligible_sites = sites.clone();
        }
        if eligible_sites.is_empty() {
            continue;
        }
        let is_noft =
            crate::hir::cleanup::prev_event_terminates_ex(events, Some(expressions), start);
        let all_replaced = all_sites_same && eligible_sites.len() == sites.len();
        let tail_casts = crate::hir::cleanup::count_events_casts(&tail_template, expressions);
        let internal_gotos = tail_template[..tail_template.len().saturating_sub(1)]
            .iter()
            .filter(|ev| {
                matches!(
                    ev.kind,
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: crate::hir::Jump::Block(_)
                        } | StatementKind::ConditionalJump {
                            jump: crate::hir::Jump::Block(_),
                            ..
                        }
                    )
                )
            })
            .count();
        if eligible_sites.len() > 1 && internal_gotos > 0 {
            let allow_single_internal = internal_gotos == 1
                && is_noft
                && all_replaced
                && count <= 3
                && tail_template.len() <= 10
                && tail_casts <= 2;
            if !allow_single_internal {
                continue;
            }
        }
        let instr_count = tail_template
            .iter()
            .filter(|e| {
                matches!(
                    e.kind,
                    EventKind::Statement(StatementKind::Instruction { .. })
                )
            })
            .count();
        let extra_copies = eligible_sites
            .len()
            .saturating_sub(usize::from(all_replaced && is_noft));
        let added_casts = tail_casts.saturating_mul(extra_copies);
        if append_is_ws4j_zero_cast_ft && tail_casts > 0 {
            continue;
        }
        if append_is_ws4i_widened_ft && added_casts > 1 {
            continue;
        }
        if had_append_event && is_structured && added_casts > 4 {
            continue;
        }
        let allow_two_use_noft_structured = is_noft
            && !had_append_event
            && ((count == 2
                && (((end - start) <= 16 && tail_casts <= 4)
                    || ((end - start) <= 32 && tail_casts <= 2)
                    || ((end - start) <= 44 && tail_casts == 0)))
                || (count == 3
                    && (((end - start) <= 16 && tail_casts <= 3)
                        || ((end - start) <= 24 && tail_casts <= 1)))
                || (count == 4 && (end - start) <= 10 && tail_casts <= 2));
        let is_ws4e_widened = !allow_two_use_noft_structured
            && ((!is_structured && (end - start) > 18)
                || (is_structured && ((end - start) > 15 || count > 16))
                || (!all_replaced && tail_template.len() > 6));
        if is_ws4e_widened && added_casts > 2 {
            continue;
        }
        let is_newly_widened = !allow_two_use_noft_structured
            && ((!is_structured && (end - start) > 12) || (is_structured && (end - start) > 14));
        if is_newly_widened
            && eligible_sites.len() > 4
            && instr_count.saturating_mul(eligible_sites.len().saturating_sub(1)) > 48
        {
            continue;
        }
        if !all_replaced
            && (block_jump_dst.is_some()
                || !(tail_template.len() <= 3
                    || (tail_template.len() <= 6
                        && eligible_sites.len().saturating_mul(tail_template.len()) <= 48)
                    || (tail_template.len() <= 10
                        && eligible_sites.len().saturating_mul(tail_template.len()) <= 80
                        && added_casts <= 2)))
        {
            continue;
        }
        if append_is_block_fallthrough
            && eligible_sites.len().saturating_mul(tail_template.len()) > 40
        {
            continue;
        }
        if append_is_nonloop_term_fallthrough
            && eligible_sites.len().saturating_mul(tail_template.len()) > 96
        {
            continue;
        }
        let max_clone_events = if added_casts <= 2 { 320 } else { 256 };
        if tail_template.len() > 1
            && eligible_sites.len().saturating_mul(tail_template.len()) > max_clone_events
        {
            continue;
        }
        if let Some(dst) = block_jump_dst
            && eligible_sites.iter().any(|&idx| {
                matches!(
                    events.get(idx + 1).map(|e| &e.kind),
                    Some(EventKind::Statement(StatementKind::Label { block })) if *block == dst
                )
            })
        {
            continue;
        }
        let drop_original = all_replaced
            && crate::hir::cleanup::prev_event_terminates_ex(events, Some(expressions), start);
        let removed_count = if drop_original {
            events.drain(start..=end);
            end - start + 1
        } else if all_replaced {
            events.remove(start);
            1
        } else {
            0
        };
        let mut adjusted_sites: Vec<usize> = eligible_sites
            .into_iter()
            .map(|idx| {
                if removed_count > 0 && idx > start {
                    idx - removed_count
                } else {
                    idx
                }
            })
            .collect();
        adjusted_sites.sort_unstable();
        for site in adjusted_sites.into_iter().rev() {
            let site_indent = events[site].indent;
            let site_addr = events[site].address;
            match &events[site].kind {
                EventKind::Statement(StatementKind::Jump {
                    jump: crate::hir::Jump::Block(_),
                }) => {
                    let delta = site_indent as isize - body_indent as isize;
                    let expanded = tail_template.iter().cloned().map(|mut ev| {
                        if !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. })) {
                            ev.indent = (ev.indent as isize + delta).max(1) as usize;
                        }
                        ev
                    });
                    events.splice(site..=site, expanded);
                }
                EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                    let test = test.clone();
                    let delta = (site_indent + 1) as isize - body_indent as isize;
                    let body = tail_template.iter().cloned().map(|mut ev| {
                        if !matches!(ev.kind, EventKind::Statement(StatementKind::Label { .. })) {
                            ev.indent = (ev.indent as isize + delta).max(1) as usize;
                        }
                        ev
                    });
                    let replacement = std::iter::once(Event::new(
                        site_addr,
                        site_indent,
                        EventKind::Open(Region::If { test }),
                    ))
                    .chain(body)
                    .chain(std::iter::once(Event::new(
                        site_addr,
                        site_indent,
                        EventKind::Close(None),
                    )));
                    events.splice(site..=site, replacement);
                }
                _ => {}
            }
        }
        return 1;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::hir::{HirExpression, Jump};
    use zeus_core::arch::Architecture;
    use zeus_ir::ZirBlock;
    use zeus_types::TypeFact;

    #[test]
    fn cross_jump_revert_inlines_shared_return_tail_into_branches_safely() {
        let r0 = VarNode::reg("eax", 4);
        let r0_1 = r0.with_version(1);
        let r0_2 = r0.with_version(2);
        let r0_3 = r0.with_version(3);
        let t1 = VarNode::temp(1, 4).with_version(1);
        let cond = VarNode::temp(2, 1).with_version(1);

        let mut func = ZirFunction {
            name: "cross_jump".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1, 2],
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![cond, VarNode::constant(0x1020, 8)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Copy,
                            output: Some(r0_1.clone()),
                            inputs: vec![VarNode::constant(10, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1020,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1020,
                            op: Op::Copy,
                            output: Some(r0_2.clone()),
                            inputs: vec![VarNode::constant(20, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1024,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x1030,
                    predecessors: vec![1, 2],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1030,
                            op: Op::Phi,
                            output: Some(r0_3.clone()),
                            inputs: vec![r0_1, r0_2],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1034,
                            op: Op::Add,
                            output: Some(t1.clone()),
                            inputs: vec![r0_3, VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1038,
                            op: Op::Return,
                            output: None,
                            inputs: vec![t1],
                            note: None,
                        },
                    ],
                },
            ],
        };

        let reverted = cross_jump_revert(&mut func, &BTreeSet::new(), 12);
        assert_eq!(reverted, 2);
        assert!(
            func.blocks[1]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::Return)
        );
        assert!(
            func.blocks[2]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::Return)
        );
        assert!(func.blocks[3].insns.is_empty());
        // Cloned `t1` in block 1 and block 2 must have distinct SSA versions.
        let ret1 = func.blocks[1].insns.last().unwrap().inputs[0].version;
        let ret2 = func.blocks[2].insns.last().unwrap().inputs[0].version;
        assert_ne!(ret1, ret2);
    }

    #[test]
    fn shared_exit_tail_merge_hoists_common_suffix_out_of_if_else() {
        let exprs = vec![
            HirExpression {
                address: 0x10,
                ty: TypeFact::Bits(1),
                kind: ExpressionKind::Variable {
                    name: "cond".into(),
                    space: Space::Temp,
                    offset: 1,
                    version: 1,
                    bits: 8,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x12,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Variable {
                    name: "x".into(),
                    space: Space::Register,
                    offset: 0,
                    version: 1,
                    bits: 32,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x14,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Constant { value: 7 },
                format_override: None,
            },
        ];
        let pred = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let unique_ret = Event::new(
            0x12,
            2,
            EventKind::Statement(StatementKind::Instruction {
                instruction: Instruction {
                    op: Op::Copy,
                    note: None,
                    result: Some(1),
                    operands: vec![2],
                    format_override: None,
                    needs_review: false,
                    line_kind: crate::LineKind::Statement,
                },
            }),
        );
        let shared = Event::new(
            0x18,
            2,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(9),
            }),
        );
        let mut events = vec![
            Event::new(0x10, 1, EventKind::Open(Region::If { test: pred })),
            unique_ret,
            shared.clone(),
            Event::new(0x14, 1, EventKind::Else),
            shared,
            Event::new(0x20, 1, EventKind::Close(None)),
        ];
        let merged = shared_exit_tail_merge(&mut events, &exprs);
        assert_eq!(merged, 1);
        assert!(matches!(
            events.last().map(|e| (&e.kind, e.indent)),
            Some((
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(9)
                }),
                1
            ))
        ));
    }

    #[test]
    fn structures_if_goto_else_and_backward_goto_loops() {
        let mut exprs = vec![
            HirExpression {
                address: 0x10,
                ty: TypeFact::Bits(1),
                kind: ExpressionKind::Variable {
                    name: "cond".into(),
                    space: Space::Temp,
                    offset: 1,
                    version: 1,
                    bits: 8,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x14,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Variable {
                    name: "x".into(),
                    space: Space::Register,
                    offset: 0,
                    version: 1,
                    bits: 32,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x14,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Constant { value: 1 },
                format_override: None,
            },
        ];
        let pred = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let assign_x = |val_idx: usize| {
            Event::new(
                0x14,
                2,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Copy,
                        note: None,
                        result: Some(1),
                        operands: vec![val_idx],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            )
        };
        let mut if_goto = vec![
            Event::new(0x10, 1, EventKind::Open(Region::If { test: pred.clone() })),
            assign_x(2),
            Event::new(
                0x16,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(5),
                }),
            ),
            Event::new(0x18, 1, EventKind::Close(None)),
            Event::new(
                0x1a,
                1,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Copy,
                        note: None,
                        result: Some(1),
                        operands: vec![0],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            ),
            Event::new(
                0x20,
                0,
                EventKind::Statement(StatementKind::Label { block: 5 }),
            ),
        ];
        assert_eq!(structure_if_goto_else(&mut if_goto), 1);
        assert!(if_goto.iter().any(|e| matches!(e.kind, EventKind::Else)));
        assert_eq!(count_block_gotos(&if_goto), 0);

        let pred_ws4c = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let mut back_loop = vec![
            Event::new(
                0x30,
                0,
                EventKind::Statement(StatementKind::Label { block: 2 }),
            ),
            Event::new(
                0x32,
                1,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Add,
                        note: None,
                        result: Some(1),
                        operands: vec![1, 2],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            ),
            Event::new(
                0x34,
                1,
                EventKind::Statement(StatementKind::ConditionalJump {
                    test: pred,
                    jump: Jump::Block(2),
                }),
            ),
        ];
        assert_eq!(structure_backward_goto_loop(&mut back_loop, &mut exprs), 1);
        assert!(matches!(
            back_loop[0].kind,
            EventKind::Open(Region::DoWhile)
        ));
        assert!(matches!(
            back_loop.last().unwrap().kind,
            EventKind::Close(Some(_))
        ));
        assert_eq!(count_block_gotos(&back_loop), 0);

        // Backward loop inside an outer `while (1)` with 1 outer `break` and 3 back edges
        // forwards the outer `break` to an after-loop label and eliminates all 3 back gotos (`3 -> 1`).
        let pred_one = Predicate {
            expression: 2,
            comparison: None,
            tree: None,
        };
        let mut back_fwd = vec![
            Event::new(0x40, 1, EventKind::Open(Region::While { test: pred_one })),
            Event::new(
                0x42,
                2,
                EventKind::Statement(StatementKind::Label { block: 10 }),
            ),
            Event::new(
                0x44,
                2,
                EventKind::Statement(StatementKind::ConditionalJump {
                    test: pred_ws4c.clone(),
                    jump: Jump::Break,
                }),
            ),
            Event::new(
                0x46,
                2,
                EventKind::Open(Region::If {
                    test: pred_ws4c.clone(),
                }),
            ),
            Event::new(
                0x46,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(10),
                }),
            ),
            Event::new(0x46, 2, EventKind::Close(None)),
            Event::new(0x48, 2, EventKind::Open(Region::If { test: pred_ws4c })),
            Event::new(
                0x48,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(10),
                }),
            ),
            Event::new(0x48, 2, EventKind::Close(None)),
            assign_x(2),
            Event::new(
                0x4a,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(10),
                }),
            ),
            Event::new(0x4c, 1, EventKind::Close(None)),
        ];
        assert_eq!(structure_backward_goto_loop(&mut back_fwd, &mut exprs), 1);
        assert_eq!(count_block_gotos(&back_fwd), 1);
    }

    #[test]
    fn cross_jump_revert_reverts_shared_loop_continue_tail() {
        let r0 = VarNode::reg("eax", 4);
        let r0_0 = r0.with_version(1);
        let r0_1 = r0.with_version(2);
        let r0_2 = r0.with_version(3);
        let r0_3 = r0.with_version(4);
        let r0_4 = r0.with_version(5);
        let c1 = VarNode::temp(1, 1).with_version(1);
        let c2 = VarNode::temp(2, 1).with_version(1);

        let mut func = ZirFunction {
            name: "loop_cont_tail".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                // 0: entry -> loop header 1
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Copy,
                            output: Some(r0_0.clone()),
                            inputs: vec![VarNode::constant(0, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                },
                // 1: loop_header -> [2, 3]
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    predecessors: vec![0, 6],
                    successors: vec![2, 3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Phi,
                            output: Some(r0_1.clone()),
                            inputs: vec![r0_0, r0_4.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![c1, VarNode::constant(0x1030, 8)],
                            note: None,
                        },
                    ],
                },
                // 2: exit -> Return
                ZirBlock {
                    id: 2,
                    start_address: 0x1020,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x1020,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r0_1],
                        note: None,
                    }],
                },
                // 3: dispatch -> [4, 5]
                ZirBlock {
                    id: 3,
                    start_address: 0x1030,
                    predecessors: vec![1],
                    successors: vec![4, 5],
                    insns: vec![ZirInsn {
                        address: 0x1030,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![c2, VarNode::constant(0x1050, 8)],
                        note: None,
                    }],
                },
                // 4: arm A -> 6
                ZirBlock {
                    id: 4,
                    start_address: 0x1040,
                    predecessors: vec![3],
                    successors: vec![6],
                    insns: vec![
                        ZirInsn {
                            address: 0x1040,
                            op: Op::Copy,
                            output: Some(r0_2.clone()),
                            inputs: vec![VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1044,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1060, 8)],
                            note: None,
                        },
                    ],
                },
                // 5: arm B -> 6
                ZirBlock {
                    id: 5,
                    start_address: 0x1050,
                    predecessors: vec![3],
                    successors: vec![6],
                    insns: vec![
                        ZirInsn {
                            address: 0x1050,
                            op: Op::Copy,
                            output: Some(r0_3.clone()),
                            inputs: vec![VarNode::constant(2, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1054,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1060, 8)],
                            note: None,
                        },
                    ],
                },
                // 6: shared continue tail -> loop_header 1
                ZirBlock {
                    id: 6,
                    start_address: 0x1060,
                    predecessors: vec![4, 5],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x1060,
                            op: Op::Phi,
                            output: Some(r0_4),
                            inputs: vec![r0_2, r0_3],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1064,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                },
            ],
        };

        let reverted = cross_jump_revert(&mut func, &BTreeSet::new(), 14);
        assert_eq!(reverted, 2);
        assert!(func.blocks[6].insns.is_empty());
        assert_eq!(func.blocks[4].successors, vec![1]);
        assert_eq!(func.blocks[5].successors, vec![1]);
        assert_eq!(func.blocks[1].predecessors, vec![0, 4, 5]);
        assert_eq!(func.blocks[1].insns[0].inputs.len(), 3);
    }

    #[test]
    fn pre_structure_cfg_unwinds_chained_cross_jump_and_3pred_irreducible_loop() {
        let r0 = VarNode::reg("eax", 4);
        let r0_1 = r0.with_version(1);
        let r0_2 = r0.with_version(2);
        let r0_3 = r0.with_version(3);
        let r0_4 = r0.with_version(4);
        let r0_5 = r0.with_version(5);
        let r0_6 = r0.with_version(6);
        let t1 = VarNode::temp(1, 4).with_version(1);
        let c1 = VarNode::temp(2, 1).with_version(1);
        let c2 = VarNode::temp(3, 1).with_version(1);
        let c3 = VarNode::temp(4, 1).with_version(1);

        // 1) Two-hop chained cross-jump: 1,6 -> 3 -> 4 (and 5 -> 4) where 4 returns.
        // Pass 1 reverts 3 into 1 & 6 (wiring 1,6 -> 4); Pass 2 reverts 4 into 1, 6 & 5.
        let mut chained = ZirFunction {
            name: "chained_tail".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1, 2],
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![c1.clone(), VarNode::constant(0x1020, 8)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Copy,
                            output: Some(r0_1.clone()),
                            inputs: vec![VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1020,
                    predecessors: vec![0],
                    successors: vec![6, 5],
                    insns: vec![ZirInsn {
                        address: 0x1024,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![c3.clone(), VarNode::constant(0x1050, 8)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x1030,
                    predecessors: vec![1, 6],
                    successors: vec![4],
                    insns: vec![
                        ZirInsn {
                            address: 0x1030,
                            op: Op::Phi,
                            output: Some(r0_3.clone()),
                            inputs: vec![r0_1.clone(), r0_2.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1034,
                            op: Op::Add,
                            output: Some(r0_4.clone()),
                            inputs: vec![r0_3.clone(), VarNode::constant(5, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1038,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x1040,
                    predecessors: vec![3, 5],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1040,
                            op: Op::Phi,
                            output: Some(r0_6.clone()),
                            inputs: vec![r0_4, r0_5.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1044,
                            op: Op::Add,
                            output: Some(t1.clone()),
                            inputs: vec![r0_6, VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1048,
                            op: Op::Return,
                            output: None,
                            inputs: vec![t1],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 5,
                    start_address: 0x1050,
                    predecessors: vec![2],
                    successors: vec![4],
                    insns: vec![
                        ZirInsn {
                            address: 0x1050,
                            op: Op::Copy,
                            output: Some(r0_5),
                            inputs: vec![VarNode::constant(9, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1054,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 6,
                    start_address: 0x1060,
                    predecessors: vec![2],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1060,
                            op: Op::Copy,
                            output: Some(r0_2.clone()),
                            inputs: vec![VarNode::constant(2, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1064,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1030, 8)],
                            note: None,
                        },
                    ],
                },
            ],
        };
        let reverted = pre_structure_cfg(&mut chained, &BTreeSet::new());
        assert_eq!(reverted, 5);
        assert!(chained.blocks[3].insns.is_empty());
        assert!(chained.blocks[4].insns.is_empty());
        assert_eq!(
            chained.blocks[1].insns.last().map(|i| i.op),
            Some(Op::Return)
        );
        assert_eq!(
            chained.blocks[5].insns.last().map(|i| i.op),
            Some(Op::Return)
        );
        assert_eq!(
            chained.blocks[6].insns.last().map(|i| i.op),
            Some(Op::Return)
        );

        // 2) 3-predecessor irreducible loop header: ext 6 -> 2 -> 3, with back-edges 4 -> 2, 5 -> 2.
        let mut irred = ZirFunction {
            name: "irred_3pred".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                // 0: [1, 6]
                ZirBlock {
                    id: 0,
                    start_address: 0x2000,
                    predecessors: vec![],
                    successors: vec![1, 6],
                    insns: vec![ZirInsn {
                        address: 0x2000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![c1, VarNode::constant(0x2060, 8)],
                        note: None,
                    }],
                },
                // 1 -> 3
                ZirBlock {
                    id: 1,
                    start_address: 0x2010,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![ZirInsn {
                        address: 0x2010,
                        op: Op::Branch,
                        output: None,
                        inputs: vec![VarNode::constant(0x2030, 8)],
                        note: None,
                    }],
                },
                // 2 (irreducible header): preds [6, 4, 5], sole_succ 3
                ZirBlock {
                    id: 2,
                    start_address: 0x2020,
                    predecessors: vec![6, 4, 5],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x2020,
                            op: Op::Phi,
                            output: Some(r0_2.clone()),
                            inputs: vec![r0_1.clone(), r0_1.clone(), r0_1.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2024,
                            op: Op::Add,
                            output: Some(r0_3.clone()),
                            inputs: vec![r0_2, VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2028,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x2030, 8)],
                            note: None,
                        },
                    ],
                },
                // 3 -> [4, 5]
                ZirBlock {
                    id: 3,
                    start_address: 0x2030,
                    predecessors: vec![1, 2],
                    successors: vec![4, 5],
                    insns: vec![ZirInsn {
                        address: 0x2030,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![c2, VarNode::constant(0x2050, 8)],
                        note: None,
                    }],
                },
                // 4 -> [2, 7]
                ZirBlock {
                    id: 4,
                    start_address: 0x2040,
                    predecessors: vec![3],
                    successors: vec![2, 7],
                    insns: vec![ZirInsn {
                        address: 0x2040,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![c3, VarNode::constant(0x2070, 8)],
                        note: None,
                    }],
                },
                // 5 -> Branch(2)
                ZirBlock {
                    id: 5,
                    start_address: 0x2050,
                    predecessors: vec![3],
                    successors: vec![2],
                    insns: vec![ZirInsn {
                        address: 0x2050,
                        op: Op::Branch,
                        output: None,
                        inputs: vec![VarNode::constant(0x2020, 8)],
                        note: None,
                    }],
                },
                // 6 -> Branch(2) (single external Branch entry)
                ZirBlock {
                    id: 6,
                    start_address: 0x2060,
                    predecessors: vec![0],
                    successors: vec![2],
                    insns: vec![
                        ZirInsn {
                            address: 0x2060,
                            op: Op::Copy,
                            output: Some(r0_1),
                            inputs: vec![VarNode::constant(9, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2064,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x2020, 8)],
                            note: None,
                        },
                    ],
                },
                // 7 -> Return
                ZirBlock {
                    id: 7,
                    start_address: 0x2070,
                    predecessors: vec![4],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x2070,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(0, 4)],
                        note: None,
                    }],
                },
            ],
        };
        let split = split_irreducible_loop_entries(&mut irred, &BTreeSet::new());
        assert_eq!(split, 1);
        assert_eq!(irred.blocks[6].successors, vec![3]);
        assert_eq!(irred.blocks[2].predecessors, vec![4, 5]);
        assert_eq!(irred.blocks[2].insns[0].op, Op::Phi);
        assert_eq!(irred.blocks[2].insns[0].inputs.len(), 2);
    }

    #[test]
    fn duplicate_sailr_tails_resolves_else_and_if_fallthrough_continuations() {
        let exprs = vec![
            HirExpression {
                address: 0x10,
                ty: TypeFact::Bits(1),
                kind: ExpressionKind::Variable {
                    name: "cond".into(),
                    space: Space::Temp,
                    offset: 1,
                    version: 1,
                    bits: 8,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x14,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Variable {
                    name: "ret".into(),
                    space: Space::Register,
                    offset: 0,
                    version: 1,
                    bits: 32,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x18,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Constant { value: 27 },
                format_override: None,
            },
        ];
        let pred = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let assign_ret = |indent| {
            Event::new(
                0x20,
                indent,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Copy,
                        note: None,
                        result: Some(1),
                        operands: vec![2],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            )
        };
        let ret_ev = |indent| {
            Event::new(
                0x30,
                indent,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: vec![1],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            )
        };

        // Case A: label inside `if` branch right before `Else`, post-if/else is `return ret;`
        let mut ev_ret = vec![
            Event::new(0x10, 1, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x12,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(10),
                }),
            ),
            Event::new(0x14, 1, EventKind::Close(None)),
            Event::new(0x18, 1, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x1a,
                2,
                EventKind::Statement(StatementKind::Label { block: 10 }),
            ),
            assign_ret(2),
            Event::new(0x22, 1, EventKind::Else),
            assign_ret(2),
            Event::new(0x28, 1, EventKind::Close(None)),
            ret_ev(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_ret, &exprs, true), 1);
        assert_eq!(count_block_gotos(&ev_ret), 0);
        assert!(!ev_ret.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(StatementKind::Label { block: 10 })
        )));
        assert!(matches!(
            ev_ret[2].kind,
            EventKind::Statement(StatementKind::Instruction { ref instruction }) if instruction.op == Op::Return
        ));
        let _ = &exprs;

        // Case B: label inside `if` branch right before `Else` inside loop, post-if/else is `break;`
        let mut ev_brk = vec![
            Event::new(
                0x40,
                1,
                EventKind::Open(Region::While { test: pred.clone() }),
            ),
            Event::new(0x42, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x44,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(11),
                }),
            ),
            Event::new(0x46, 2, EventKind::Close(None)),
            Event::new(0x48, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x4a,
                3,
                EventKind::Statement(StatementKind::Label { block: 11 }),
            ),
            assign_ret(3),
            Event::new(0x4c, 2, EventKind::Else),
            assign_ret(3),
            Event::new(0x4e, 2, EventKind::Close(None)),
            Event::new(
                0x50,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(0x52, 1, EventKind::Close(None)),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_brk, &exprs, true), 1);
        assert_eq!(count_block_gotos(&ev_brk), 0);
        assert!(!ev_brk.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(StatementKind::Label { block: 11 })
        )));
        assert!(matches!(
            ev_brk[3].kind,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
        ));

        // Case C: Empty-label forwarding (`L20: }` before `return`, `L21: L22:`)
        let mut ev_empty_ret = vec![
            Event::new(0x60, 1, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x62,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(20),
                }),
            ),
            Event::new(0x64, 1, EventKind::Close(None)),
            Event::new(0x66, 1, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x68,
                2,
                EventKind::Statement(StatementKind::Label { block: 20 }),
            ),
            Event::new(0x6a, 1, EventKind::Close(None)),
            ret_ev(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_empty_ret, &exprs, true), 1);
        assert_eq!(count_block_gotos(&ev_empty_ret), 0);
        assert!(!ev_empty_ret.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(StatementKind::Label { block: 20 })
        )));

        let mut ev_empty_lbl = vec![
            Event::new(0x70, 1, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x72,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(21),
                }),
            ),
            Event::new(0x74, 1, EventKind::Close(None)),
            Event::new(
                0x76,
                0,
                EventKind::Statement(StatementKind::Label { block: 21 }),
            ),
            Event::new(
                0x78,
                0,
                EventKind::Statement(StatementKind::Label { block: 22 }),
            ),
            assign_ret(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_empty_lbl, &exprs, true), 1);
        assert!(
            matches!(
                ev_empty_lbl[1].kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(22)
                })
            ),
            "empty label 21 must forward directly to 22"
        );
        assert!(!ev_empty_lbl.iter().any(|e| matches!(
            e.kind,
            EventKind::Statement(StatementKind::Label { block: 21 })
        )));

        // Case D: Two top-level `goto L30;` back-edges wrap in ONE `while (1)` without stacking.
        let mut exprs_mut = exprs.clone();
        let mut ev_two_back = vec![
            Event::new(
                0x80,
                0,
                EventKind::Statement(StatementKind::Label { block: 30 }),
            ),
            assign_ret(1),
            Event::new(0x84, 1, EventKind::Open(Region::If { test: pred })),
            assign_ret(2),
            Event::new(0x88, 1, EventKind::Close(None)),
            Event::new(
                0x8a,
                1,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(30),
                }),
            ),
            assign_ret(1),
            Event::new(
                0x8e,
                1,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(30),
                }),
            ),
        ];
        assert_eq!(
            structure_backward_goto_loop(&mut ev_two_back, &mut exprs_mut),
            1
        );
        assert_eq!(count_block_gotos(&ev_two_back), 0);
        assert_eq!(
            structure_backward_goto_loop(&mut ev_two_back, &mut exprs_mut),
            0,
            "second pass must not stack another while (1)"
        );

        // Case E: Explicit Continue outer-site header forwarding (L70: ret = 27; continue; inside L48: while)
        let pred_e = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let mut ev_outer_cont = vec![
            Event::new(
                0x90,
                1,
                EventKind::Open(Region::If {
                    test: pred_e.clone(),
                }),
            ),
            Event::new(
                0x92,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(70),
                }),
            ),
            Event::new(0x94, 1, EventKind::Close(None)),
            Event::new(
                0x96,
                0,
                EventKind::Statement(StatementKind::Label { block: 48 }),
            ),
            Event::new(
                0x98,
                1,
                EventKind::Open(Region::While {
                    test: pred_e.clone(),
                }),
            ),
            Event::new(
                0x9a,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(
                0x9c,
                2,
                EventKind::Statement(StatementKind::Label { block: 70 }),
            ),
            assign_ret(2),
            Event::new(
                0x9e,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }),
            ),
            Event::new(0xa0, 1, EventKind::Close(None)),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_outer_cont, &exprs, true), 1);
        assert!(ev_outer_cont.iter().all(|e| {
            !matches!(
                e.kind,
                EventKind::Statement(StatementKind::Label { block: 70 })
            )
        }));
        assert!(matches!(
            ev_outer_cont[2].kind,
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(48)
            })
        ));

        // Case F: Explicit Break cross-scope return forwarding (L71: ret = 27; break; followed by `return ret;`)
        let mut ev_outer_brk = vec![
            Event::new(
                0xb0,
                1,
                EventKind::Open(Region::If {
                    test: pred_e.clone(),
                }),
            ),
            Event::new(
                0xb2,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(71),
                }),
            ),
            Event::new(0xb4, 1, EventKind::Close(None)),
            Event::new(0xb6, 1, EventKind::Open(Region::While { test: pred_e })),
            Event::new(
                0xb8,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(
                0xba,
                2,
                EventKind::Statement(StatementKind::Label { block: 71 }),
            ),
            assign_ret(2),
            Event::new(
                0xbc,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(0xbe, 1, EventKind::Close(None)),
            ret_ev(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_outer_brk, &exprs, true), 1);
        assert_eq!(count_block_gotos(&ev_outer_brk), 0);
        assert!(ev_outer_brk.iter().all(|e| {
            !matches!(
                e.kind,
                EventKind::Statement(StatementKind::Label { block: 71 })
            )
        }));
        assert!(matches!(
            ev_outer_brk[2].kind,
            EventKind::Statement(StatementKind::Instruction { ref instruction }) if instruction.op == Op::Return
        ));

        // Reject duplicating a multi-site tail that contains an internal `Jump::Block`,
        // while duplicating a clean 5-statement return tail (`offset == 4`).
        let pred_ws4 = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let cond_if = |jump| {
            vec![
                Event::new(
                    0x40,
                    1,
                    EventKind::Open(Region::If {
                        test: pred_ws4.clone(),
                    }),
                ),
                Event::new(0x42, 2, EventKind::Statement(StatementKind::Jump { jump })),
                Event::new(0x44, 1, EventKind::Close(None)),
            ]
        };
        let mut ev_internal_goto = vec![
            Event::new(
                0x10,
                1,
                EventKind::Open(Region::If {
                    test: pred_ws4.clone(),
                }),
            ),
            Event::new(
                0x12,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(80),
                }),
            ),
            Event::new(0x14, 1, EventKind::Close(None)),
            Event::new(
                0x16,
                1,
                EventKind::Open(Region::If {
                    test: pred_ws4.clone(),
                }),
            ),
            Event::new(
                0x18,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(80),
                }),
            ),
            Event::new(0x1a, 1, EventKind::Close(None)),
            ret_ev(1),
            Event::new(
                0x50,
                1,
                EventKind::Statement(StatementKind::Label { block: 80 }),
            ),
        ];
        ev_internal_goto.extend(cond_if(Jump::Block(99)));
        ev_internal_goto.push(ret_ev(1));
        assert_eq!(
            duplicate_sailr_tails(&mut ev_internal_goto, &exprs, false),
            1
        );
        assert_eq!(count_block_gotos(&ev_internal_goto), 2);

        let mut ev_long_ret = vec![
            Event::new(
                0x10,
                1,
                EventKind::Open(Region::If {
                    test: pred_ws4.clone(),
                }),
            ),
            Event::new(
                0x12,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(81),
                }),
            ),
            Event::new(0x14, 1, EventKind::Close(None)),
            Event::new(
                0x16,
                1,
                EventKind::Open(Region::If {
                    test: pred_ws4.clone(),
                }),
            ),
            Event::new(
                0x18,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(81),
                }),
            ),
            Event::new(0x1a, 1, EventKind::Close(None)),
            ret_ev(1),
            Event::new(
                0x50,
                1,
                EventKind::Statement(StatementKind::Label { block: 81 }),
            ),
            assign_ret(1),
            assign_ret(1),
            assign_ret(1),
            assign_ret(1),
            ret_ev(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_long_ret, &exprs, false), 1);
        assert_eq!(count_block_gotos(&ev_long_ret), 0);

        // Duplicate a structured terminating `if/else` return tail (`Label(82)`) across 2 callers.
        let mut ev_if_else_ret = vec![
            Event::new(
                0x10,
                1,
                EventKind::Open(Region::If {
                    test: pred_ws4.clone(),
                }),
            ),
            Event::new(
                0x12,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(82),
                }),
            ),
            Event::new(0x14, 1, EventKind::Close(None)),
            Event::new(
                0x16,
                1,
                EventKind::Open(Region::If {
                    test: pred_ws4.clone(),
                }),
            ),
            Event::new(
                0x18,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(82),
                }),
            ),
            Event::new(0x1a, 1, EventKind::Close(None)),
            ret_ev(1),
            Event::new(
                0x50,
                1,
                EventKind::Statement(StatementKind::Label { block: 82 }),
            ),
            Event::new(0x52, 1, EventKind::Open(Region::If { test: pred_ws4 })),
            assign_ret(2),
            ret_ev(2),
            Event::new(0x54, 1, EventKind::Else),
            ret_ev(2),
            Event::new(0x56, 1, EventKind::Close(None)),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_if_else_ret, &exprs, false), 1);
        assert_eq!(count_block_gotos(&ev_if_else_ret), 0);

        // Walk through `} while (0);` (`Close(Some(0))`) to resolve `return ret;` after a 4-stmt tail.
        let mut exprs_dw = exprs.clone();
        let zero_idx = exprs_dw.len();
        exprs_dw.push(HirExpression {
            address: 0x60,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        });
        let zero_pred = Predicate {
            expression: zero_idx,
            comparison: None,
            tree: None,
        };
        let pred_d = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let mut ev_dw_walk = vec![
            Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
            Event::new(
                0x12,
                2,
                EventKind::Open(Region::If {
                    test: pred_d.clone(),
                }),
            ),
            Event::new(
                0x14,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(83),
                }),
            ),
            Event::new(0x16, 2, EventKind::Close(None)),
            Event::new(0x18, 2, EventKind::Open(Region::If { test: pred_d })),
            Event::new(
                0x1a,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(83),
                }),
            ),
            Event::new(0x1c, 2, EventKind::Close(None)),
            ret_ev(2),
            Event::new(
                0x20,
                2,
                EventKind::Statement(StatementKind::Label { block: 83 }),
            ),
            assign_ret(2),
            assign_ret(2),
            assign_ret(2),
            assign_ret(2),
            Event::new(0x28, 1, EventKind::Close(Some(zero_pred))),
            ret_ev(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_dw_walk, &exprs_dw, false), 1);
        assert_eq!(count_block_gotos(&ev_dw_walk), 0);
    }

    #[test]
    fn remap_var_preserves_byte_store_width() {
        let mut remap = BTreeMap::new();
        let phi_out = VarNode::reg("rax", 4).with_version(3);
        let repl_val = VarNode::reg("rcx", 8).with_version(5);
        remap.insert((phi_out.space, phi_out.offset, phi_out.version), repl_val);

        let store_val = VarNode::reg("rax", 1).with_version(3);
        let mapped = remap_var(&store_val, &remap);
        assert_eq!(mapped.size, 1);
        assert_eq!(mapped.version, 5);
        assert_eq!(mapped.offset, VarNode::reg("rcx", 8).offset);

        let mut const_remap = BTreeMap::new();
        const_remap.insert(
            (phi_out.space, phi_out.offset, phi_out.version),
            VarNode::constant(0x1234_5678_9abc_def0, 8),
        );
        let mapped_const = remap_var(&store_val, &const_remap);
        assert_eq!(mapped_const.size, 1);
        assert_eq!(mapped_const.offset, 0xf0);
    }

    #[test]
    fn duplicate_sailr_tails_break_at_do_while_zero_and_cast_budget() {
        let mut exprs = vec![
            HirExpression {
                address: 0x10,
                ty: TypeFact::Bits(1),
                kind: ExpressionKind::Variable {
                    name: "cond".into(),
                    space: Space::Register,
                    offset: 0,
                    version: 1,
                    bits: 1,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x14,
                ty: TypeFact::Bits(64),
                kind: ExpressionKind::Variable {
                    name: "v1".into(),
                    space: Space::Register,
                    offset: 8,
                    version: 1,
                    bits: 64,
                },
                format_override: None,
            },
            HirExpression {
                address: 0x14,
                ty: TypeFact::Bits(64),
                kind: ExpressionKind::Constant { value: 7 },
                format_override: None,
            },
            HirExpression {
                address: 0x18,
                ty: TypeFact::Bits(1),
                kind: ExpressionKind::Constant { value: 0 },
                format_override: None,
            },
            HirExpression {
                address: 0x1c,
                ty: TypeFact::Bits(32),
                kind: ExpressionKind::Cast {
                    target_type: "uint32_t".into(),
                    operand: 2,
                },
                format_override: None,
            },
        ];
        let pred = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let zero_pred = Predicate {
            expression: 3,
            comparison: None,
            tree: None,
        };
        let assign_plain = |indent| {
            Event::new(
                0x20,
                indent,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Copy,
                        note: None,
                        result: Some(1),
                        operands: vec![2],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            )
        };
        let assign_cast = |indent| {
            Event::new(
                0x22,
                indent,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: Instruction {
                        op: Op::Copy,
                        note: None,
                        result: Some(1),
                        operands: vec![4],
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Statement,
                    },
                }),
            )
        };

        // 1) Empty label before `} while (0);` followed by non-forwardable statement rewrites to `break;`.
        let mut ev_empty_dw = vec![
            Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
            Event::new(0x12, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x14,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(90),
                }),
            ),
            Event::new(0x16, 2, EventKind::Close(None)),
            assign_plain(2),
            Event::new(
                0x18,
                2,
                EventKind::Statement(StatementKind::Label { block: 90 }),
            ),
            Event::new(0x1a, 1, EventKind::Close(Some(zero_pred.clone()))),
            assign_plain(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_empty_dw, &exprs, false), 1);
        assert_eq!(count_block_gotos(&ev_empty_dw), 0);
        assert!(matches!(
            ev_empty_dw[2].kind,
            EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
        ));

        // 2) Short tail immediately before `} while (0);` followed by non-forwardable statement appends `break;`.
        let mut ev_tail_dw = vec![
            Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
            Event::new(0x12, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x14,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(91),
                }),
            ),
            Event::new(0x16, 2, EventKind::Close(None)),
            Event::new(
                0x18,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(
                0x1a,
                2,
                EventKind::Statement(StatementKind::Label { block: 91 }),
            ),
            assign_plain(2),
            Event::new(0x1c, 1, EventKind::Close(Some(zero_pred.clone()))),
            assign_plain(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_tail_dw, &exprs, false), 1);
        assert_eq!(count_block_gotos(&ev_tail_dw), 0);

        // 3) Structured append-tail with excessive casts is rejected by the cast-budget guard.
        let mut ev_high_cast = vec![
            Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
            Event::new(0x12, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x14,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(92),
                }),
            ),
            Event::new(0x16, 2, EventKind::Close(None)),
            Event::new(0x18, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x1a,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(92),
                }),
            ),
            Event::new(0x1c, 2, EventKind::Close(None)),
            Event::new(0x1e, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x20,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(92),
                }),
            ),
            Event::new(0x22, 2, EventKind::Close(None)),
            Event::new(
                0x24,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(
                0x26,
                2,
                EventKind::Statement(StatementKind::Label { block: 92 }),
            ),
            Event::new(0x28, 2, EventKind::Open(Region::If { test: pred.clone() })),
            assign_cast(3),
            assign_cast(3),
            assign_cast(3),
            Event::new(0x2a, 2, EventKind::Close(None)),
            assign_cast(2),
            assign_cast(2),
            assign_cast(2),
            Event::new(0x2c, 1, EventKind::Close(Some(zero_pred.clone()))),
            assign_plain(1),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_high_cast, &exprs, false), 0);

        // 4) Cast-free structured if/continue tail inside loop succeeds even when unnested break has different scope.
        let one_idx = exprs.len();
        exprs.push(HirExpression {
            address: 0x30,
            ty: TypeFact::Bits(1),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        });
        let while_pred = Predicate {
            expression: one_idx,
            comparison: None,
            tree: None,
        };
        let mut ev_clean_struct = vec![
            Event::new(0x30, 1, EventKind::Open(Region::While { test: while_pred })),
            Event::new(0x32, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x34,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(93),
                }),
            ),
            Event::new(0x36, 2, EventKind::Close(None)),
            Event::new(0x38, 2, EventKind::Open(Region::If { test: pred.clone() })),
            Event::new(
                0x3a,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(93),
                }),
            ),
            Event::new(0x3c, 2, EventKind::Close(None)),
            Event::new(
                0x3e,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }),
            ),
            Event::new(
                0x40,
                2,
                EventKind::Statement(StatementKind::Label { block: 93 }),
            ),
            Event::new(0x42, 2, EventKind::Open(Region::If { test: pred })),
            assign_plain(3),
            Event::new(
                0x44,
                3,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }),
            ),
            Event::new(0x46, 2, EventKind::Close(None)),
            Event::new(
                0x48,
                2,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
            ),
            Event::new(0x4a, 1, EventKind::Close(None)),
        ];
        assert_eq!(duplicate_sailr_tails(&mut ev_clean_struct, &exprs, true), 1);
        assert_eq!(count_block_gotos(&ev_clean_struct), 0);
    }

    #[test]
    fn resolve_fallthrough_prefers_break_over_block_jump_after_dw0() {
        let exprs = vec![HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(zeus_types::TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        }];
        let zero_pred = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let events = vec![
            Event::new(0x10, 1, EventKind::Open(Region::DoWhile)),
            Event::new(0x12, 2, EventKind::Close(Some(zero_pred))),
            Event::new(
                0x14,
                1,
                EventKind::Statement(StatementKind::Label { block: 42 }),
            ),
        ];
        let eidx = EventIndex::build(&events);
        let scopes = crate::hir::cleanup::breakable_scopes_at(&events);
        let cont = resolve_fallthrough_continuation(&events, &exprs, &eidx, &scopes, 1, true, 99);
        assert!(matches!(
            cont,
            Some(FallthroughContinuation::Break {
                break_scope: Some(0),
                ..
            })
        ));
    }

    #[test]
    fn duplicate_sailr_tails_skips_self_recursive_label_body() {
        let exprs = vec![HirExpression {
            address: 0x10,
            ty: TypeFact::Concrete(zeus_types::TypeKind::Bool),
            kind: ExpressionKind::Constant { value: 1 },
            format_override: None,
        }];
        let cond = Predicate {
            expression: 0,
            comparison: None,
            tree: None,
        };
        let mut events = vec![
            Event::new(
                0x10,
                1,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(6),
                }),
            ),
            Event::new(
                0x20,
                1,
                EventKind::Statement(StatementKind::Label { block: 6 }),
            ),
            Event::new(0x22, 1, EventKind::Open(Region::If { test: cond })),
            Event::new(
                0x24,
                2,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(6),
                }),
            ),
            Event::new(0x26, 1, EventKind::Close(None)),
            Event::new(
                0x28,
                1,
                EventKind::Statement(StatementKind::Instruction {
                    instruction: crate::hir::Instruction {
                        op: Op::Return,
                        note: None,
                        result: None,
                        operands: Vec::new(),
                        format_override: None,
                        needs_review: false,
                        line_kind: crate::LineKind::Control,
                    },
                }),
            ),
        ];
        let orig_len = events.len();
        assert_eq!(duplicate_sailr_tails(&mut events, &exprs, true), 0);
        assert_eq!(events.len(), orig_len);
    }
}
