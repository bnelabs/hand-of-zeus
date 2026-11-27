#![forbid(unsafe_code)]
//! Automated MLIR/SSA OLLVM & Tigress Deobfuscation Passes.
//!
//! Passes:
//! 1. Width-aware MBA simplification (`mba::simplify_mba_in_function`)
//! 2. Proof-checked opaque predicate pruning / Bogus Control Flow (BCF) removal (`smt::prove_predicate`)
//! 3. Control-Flow Unflattening (CFF) for both SSA-register and stack-slot state dispatchers
//! 4. Constant / read-only table indirect branch target resolution
//!
//! Soundness guarantee: any inconclusive proof or unresolved state transition
//! preserves the original CFG/IR verbatim.

use crate::arm64::{Condition as Arm64Cond, FlagOperation as Arm64FlagOp};
use crate::ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use crate::mba::{MbaConfig, simplify_mba_in_function};
use crate::opt::optimize;
use crate::smt::{BvExpr, BvPred, ProofResult, SolverConfig, bv_mask, prove_predicate};
use crate::ssa::{DomTree, eliminate_phis, to_ssa};
use crate::x86::{Condition as X86Cond, FlagOperation as X86FlagOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeobfConfig {
    pub enable_mba: bool,
    pub enable_opaque: bool,
    pub enable_unflatten: bool,
    pub enable_indirect: bool,
    pub max_rounds: usize,
    pub mba: MbaConfig,
    pub solver: SolverConfig,
}

impl Default for DeobfConfig {
    fn default() -> Self {
        Self {
            enable_mba: true,
            enable_opaque: true,
            enable_unflatten: true,
            enable_indirect: true,
            max_rounds: 4,
            mba: MbaConfig::default(),
            solver: SolverConfig::default(),
        }
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeobfReport {
    pub mba_rewrites: usize,
    pub opaque_branches_pruned: usize,
    pub unreachable_blocks_removed: usize,
    pub cff_dispatchers_removed: usize,
    pub cff_edges_recovered: usize,
    pub indirect_targets_resolved: usize,
    pub proofs_inconclusive_preserved: usize,
    pub passes_run: usize,
    pub insns_before: usize,
    pub insns_after: usize,
    pub blocks_before: usize,
    pub blocks_after: usize,
    pub notes: Vec<String>,
}

type SsaKey = (Space, u64, u32);

fn ssa_key(v: &VarNode) -> SsaKey {
    (v.space, v.offset, v.version)
}

/// Run the full fixed-point deobfuscation pipeline on `func`.
pub fn deobfuscate_function(
    func: &mut ZirFunction,
    cfg: &DeobfConfig,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> DeobfReport {
    let mut report = DeobfReport {
        insns_before: func.instruction_count(),
        blocks_before: func.blocks.len(),
        ..Default::default()
    };

    if func.blocks.is_empty() {
        return report;
    }

    if !func.is_ssa {
        to_ssa(func);
    }
    optimize(func);

    let rounds = cfg.max_rounds.max(1);
    for _ in 0..rounds {
        report.passes_run += 1;
        let mut changed = false;

        if cfg.enable_mba {
            let mba_stats = simplify_mba_in_function(func, &cfg.mba);
            if mba_stats.expressions_simplified > 0 {
                report.mba_rewrites += mba_stats.expressions_simplified;
                changed = true;
            }
        }

        if cfg.enable_indirect && resolve_indirect_branches(func, read_ro_mem, &mut report) {
            changed = true;
        }

        if cfg.enable_opaque {
            report.proofs_inconclusive_preserved = 0;
            if prune_opaque_branches(func, &cfg.solver, &mut report) {
                changed = true;
            }
        }

        if cfg.enable_unflatten && unflatten_control_flow(func, read_ro_mem, &mut report) {
            changed = true;
        }

        if changed {
            optimize(func);
        } else {
            break;
        }
    }

    let removed = compact_unreachable_blocks(func);
    report.unreachable_blocks_removed += removed;
    if removed > 0 {
        optimize(func);
    }

    report.insns_after = func.instruction_count();
    report.blocks_after = func.blocks.len();
    report
}

// ============================================================================
// SSA Reconstruction & CFG Compaction Helpers
// ============================================================================

fn remove_phi_predecessor(func: &mut ZirFunction, succ_id: usize, removed_pred: usize) {
    let Some(block) = func.blocks.get_mut(succ_id) else {
        return;
    };
    let positions: Vec<usize> = block
        .predecessors
        .iter()
        .enumerate()
        .filter_map(|(idx, &p)| (p == removed_pred).then_some(idx))
        .collect();
    if positions.is_empty() {
        return;
    }
    let old_pred_len = block.predecessors.len();
    for insn in &mut block.insns {
        if insn.op == Op::Phi && insn.inputs.len() == old_pred_len {
            let mut next_inputs = Vec::with_capacity(old_pred_len);
            for (idx, inp) in insn.inputs.iter().enumerate() {
                if !positions.contains(&idx) {
                    next_inputs.push(inp.clone());
                }
            }
            if next_inputs.len() == 1 {
                insn.op = Op::Copy;
                insn.inputs = next_inputs;
            } else {
                insn.inputs = next_inputs;
            }
        }
    }
    let mut new_preds = Vec::with_capacity(old_pred_len);
    for (idx, &p) in block.predecessors.iter().enumerate() {
        if !positions.contains(&idx) {
            new_preds.push(p);
        }
    }
    block.predecessors = new_preds;
}

fn rebuild_predecessors(func: &mut ZirFunction) {
    for block in &mut func.blocks {
        block.predecessors.clear();
    }
    let edges: Vec<(usize, usize)> = func
        .blocks
        .iter()
        .flat_map(|b| b.successors.iter().map(move |&s| (b.id, s)))
        .collect();
    for (from, to) in edges {
        if let Some(target) = func.blocks.get_mut(to)
            && !target.predecessors.contains(&from)
        {
            target.predecessors.push(from);
        }
    }
}

fn compact_unreachable_blocks(func: &mut ZirFunction) -> usize {
    if func.blocks.is_empty() || func.entry >= func.blocks.len() {
        return 0;
    }
    let mut visited = vec![false; func.blocks.len()];
    let mut queue = VecDeque::new();
    visited[func.entry] = true;
    queue.push_back(func.entry);
    while let Some(u) = queue.pop_front() {
        for &v in &func.blocks[u].successors {
            if v < func.blocks.len() && !visited[v] {
                visited[v] = true;
                queue.push_back(v);
            }
        }
    }

    let removed = visited.iter().filter(|&&v| !v).count();
    if removed == 0 {
        return 0;
    }

    // Map old block id -> new block id
    let mut remap = vec![None; func.blocks.len()];
    let mut next_id = 0usize;
    for (old_id, &keep) in visited.iter().enumerate() {
        if keep {
            remap[old_id] = Some(next_id);
            next_id += 1;
        }
    }

    let mut new_blocks = Vec::with_capacity(next_id);
    for (old_id, mut block) in std::mem::take(&mut func.blocks).into_iter().enumerate() {
        let Some(new_id) = remap[old_id] else {
            continue;
        };
        let old_preds = block.predecessors.clone();
        // Filter Phi inputs to match surviving predecessors in original positional order
        let mut surviving_pred_positions = Vec::new();
        let mut new_preds = Vec::new();
        for (idx, &p) in old_preds.iter().enumerate() {
            if let Some(np) = remap.get(p).copied().flatten() {
                surviving_pred_positions.push(idx);
                new_preds.push(np);
            }
        }
        for insn in &mut block.insns {
            if insn.op == Op::Phi && insn.inputs.len() == old_preds.len() {
                let filtered: Vec<VarNode> = surviving_pred_positions
                    .iter()
                    .map(|&idx| insn.inputs[idx].clone())
                    .collect();
                if filtered.len() == 1 {
                    insn.op = Op::Copy;
                    insn.inputs = filtered;
                } else {
                    insn.inputs = filtered;
                }
            }
        }
        block.id = new_id;
        block.predecessors = new_preds;
        block.successors = block
            .successors
            .into_iter()
            .filter_map(|s| remap.get(s).copied().flatten())
            .collect();
        new_blocks.push(block);
    }

    func.entry = remap[func.entry].unwrap_or(0);
    func.blocks = new_blocks;
    rebuild_predecessors(func);
    removed
}

fn rebuild_clean_ssa(func: &mut ZirFunction) {
    if func.is_ssa {
        eliminate_phis(func);
    }
    compact_unreachable_blocks(func);

    // Ensure every defined Temp has a globally unique Temp ID before resetting SSA versions
    let mut next_temp = 0x5000_0000_u64;
    let mut temp_remap: BTreeMap<SsaKey, u64> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.space == Space::Temp
            {
                let key = ssa_key(out);
                temp_remap.entry(key).or_insert_with(|| {
                    let id = next_temp;
                    next_temp += 1;
                    id
                });
            }
        }
    }
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            for node in insn.inputs.iter_mut().chain(insn.output.iter_mut()) {
                if node.space == Space::Temp
                    && let Some(&mapped) = temp_remap.get(&ssa_key(node))
                {
                    node.offset = mapped;
                    node.name = Some(format!("t{mapped}"));
                }
                if node.is_ssa_trackable() {
                    node.version = 0;
                }
            }
        }
    }

    rebuild_predecessors(func);
    func.is_ssa = false;
    to_ssa(func);
}

// ============================================================================
// Pass 1: Proof-Checked Opaque Predicate Pruning (BCF)
// ============================================================================

struct DagLifter<'a> {
    defs: &'a BTreeMap<SsaKey, &'a ZirInsn>,
    vars: BTreeMap<SsaKey, usize>,
    next_var_id: usize,
}

impl<'a> DagLifter<'a> {
    fn new(defs: &'a BTreeMap<SsaKey, &'a ZirInsn>) -> Self {
        Self {
            defs,
            vars: BTreeMap::new(),
            next_var_id: 0,
        }
    }

    fn var_for(&mut self, node: &VarNode, width: u8) -> BvExpr {
        let key = ssa_key(node);
        let id = if let Some(&id) = self.vars.get(&key) {
            id
        } else {
            let id = self.next_var_id;
            self.next_var_id += 1;
            self.vars.insert(key, id);
            id
        };
        BvExpr::v(id, width)
    }

    fn lift_expr(&mut self, node: &VarNode, width_hint: u8, depth: usize) -> BvExpr {
        let w = (node.size.clamp(1, 8) as u8) * 8;
        if node.space == Space::Constant {
            return BvExpr::c(node.offset, w);
        }
        if depth >= 20 || node.version == 0 {
            return self.var_for(node, w.max(width_hint.min(64)));
        }
        let Some(&insn) = self.defs.get(&ssa_key(node)) else {
            return self.var_for(node, w);
        };
        match (insn.op, insn.inputs.as_slice()) {
            (Op::Copy, [a]) => self.lift_expr(a, w, depth + 1),
            (Op::ZExt, [a]) => {
                let inner = self.lift_expr(a, w, depth + 1);
                if inner.width() >= w {
                    inner
                } else {
                    BvExpr::ZExt {
                        expr: Box::new(inner),
                        to_width: w,
                    }
                }
            }
            (Op::SExt, [a]) => {
                let inner = self.lift_expr(a, w, depth + 1);
                if inner.width() >= w {
                    inner
                } else {
                    BvExpr::SExt {
                        expr: Box::new(inner),
                        to_width: w,
                    }
                }
            }
            (Op::Trunc, [a]) => {
                let inner = self.lift_expr(a, w, depth + 1);
                if inner.width() <= w {
                    inner
                } else {
                    BvExpr::Trunc {
                        expr: Box::new(inner),
                        to_width: w,
                    }
                }
            }
            (Op::Neg, [a]) => BvExpr::Neg(Box::new(self.lift_expr(a, w, depth + 1))),
            (Op::Not, [a]) => BvExpr::Not(Box::new(self.lift_expr(a, w, depth + 1))),
            (
                op @ (Op::Add
                | Op::Sub
                | Op::Mul
                | Op::UDiv
                | Op::URem
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Shl
                | Op::LShr
                | Op::AShr),
                [a, b],
            ) => {
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                match op {
                    Op::Add => BvExpr::Add(Box::new(la), Box::new(lb)),
                    Op::Sub => BvExpr::Sub(Box::new(la), Box::new(lb)),
                    Op::Mul => BvExpr::Mul(Box::new(la), Box::new(lb)),
                    Op::UDiv => BvExpr::UDiv(Box::new(la), Box::new(lb)),
                    Op::URem => BvExpr::URem(Box::new(la), Box::new(lb)),
                    Op::And => BvExpr::And(Box::new(la), Box::new(lb)),
                    Op::Or => BvExpr::Or(Box::new(la), Box::new(lb)),
                    Op::Xor => BvExpr::Xor(Box::new(la), Box::new(lb)),
                    Op::Shl => BvExpr::Shl(Box::new(la), Box::new(lb)),
                    Op::LShr => BvExpr::LShr(Box::new(la), Box::new(lb)),
                    Op::AShr => BvExpr::AShr(Box::new(la), Box::new(lb)),
                    _ => unreachable!(),
                }
            }
            (Op::Select, [c, t, e]) => {
                if let Some(cond) = self.lift_pred(c, depth + 1) {
                    let (lt, le) = self.lift_bin_aligned(t, e, w, depth + 1);
                    BvExpr::Ite {
                        cond: Box::new(cond),
                        then_e: Box::new(lt),
                        else_e: Box::new(le),
                    }
                } else {
                    self.var_for(node, w)
                }
            }
            _ => self.var_for(node, w),
        }
    }

    fn lift_bin_aligned(
        &mut self,
        a: &VarNode,
        b: &VarNode,
        target_w: u8,
        depth: usize,
    ) -> (BvExpr, BvExpr) {
        let la = if a.space == Space::Constant {
            BvExpr::c(a.offset, target_w)
        } else {
            self.lift_expr(a, target_w, depth)
        };
        let lb = if b.space == Space::Constant {
            BvExpr::c(b.offset, target_w)
        } else {
            self.lift_expr(b, target_w, depth)
        };
        align_widths(la, lb, target_w)
    }

    fn lift_pred(&mut self, cond: &VarNode, depth: usize) -> Option<BvPred> {
        if depth >= 20 {
            return None;
        }
        if cond.space == Space::Constant {
            return Some(BvPred::Bool(cond.offset != 0));
        }
        let insn = self.defs.get(&ssa_key(cond)).copied()?;
        match (insn.op, insn.inputs.as_slice()) {
            (Op::Copy, [a]) => self.lift_pred(a, depth + 1),
            (Op::Not, [a]) => Some(BvPred::Not(Box::new(self.lift_pred(a, depth + 1)?))),
            (Op::Xor, [a, b])
                if b.space == Space::Constant && (b.offset & 1) == 1 && a.size == 1 =>
            {
                Some(BvPred::Not(Box::new(self.lift_pred(a, depth + 1)?)))
            }
            (Op::Eq, [a, b]) if b.space == Space::Constant && b.offset == 0 && a.size == 1 => {
                if let Some(inner) = self.lift_pred(a, depth + 1) {
                    return Some(BvPred::Not(Box::new(inner)));
                }
                let w = ((a.size.clamp(1, 8)) as u8) * 8;
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                Some(BvPred::Eq(la, lb))
            }
            (Op::Ne, [a, b]) if b.space == Space::Constant && b.offset == 0 && a.size == 1 => {
                if let Some(inner) = self.lift_pred(a, depth + 1) {
                    return Some(inner);
                }
                let w = ((a.size.clamp(1, 8)) as u8) * 8;
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                Some(BvPred::Ne(la, lb))
            }
            (op @ (Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe), [a, b]) => {
                let w = (a.size.max(b.size).clamp(1, 8) as u8) * 8;
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                Some(match op {
                    Op::Eq => BvPred::Eq(la, lb),
                    Op::Ne => BvPred::Ne(la, lb),
                    Op::ULt => BvPred::ULt(la, lb),
                    Op::ULe => BvPred::ULe(la, lb),
                    Op::SLt => BvPred::SLt(la, lb),
                    Op::SLe => BvPred::SLe(la, lb),
                    _ => unreachable!(),
                })
            }
            (Op::Arm64Condition(c), [flags]) => self.lift_arm64_cond(c, flags, depth + 1),
            (Op::X86Condition(c), [flags]) => self.lift_x86_cond(c, flags, depth + 1),
            _ => {
                let expr = self.lift_expr(cond, 64, depth);
                let w = expr.width();
                Some(BvPred::Ne(expr, BvExpr::c(0, w)))
            }
        }
    }

    fn lift_arm64_cond(
        &mut self,
        cond: Arm64Cond,
        flags: &VarNode,
        depth: usize,
    ) -> Option<BvPred> {
        if cond == Arm64Cond::Always {
            return Some(BvPred::Bool(true));
        }
        let writer = self.defs.get(&ssa_key(flags)).copied()?;
        let Op::Arm64Flags(kind) = writer.op else {
            return None;
        };
        let [lhs, rhs] = writer.inputs.as_slice() else {
            return None;
        };
        let w = (lhs.size.clamp(1, 8) as u8) * 8;
        let (la, lb) = self.lift_bin_aligned(lhs, rhs, w, depth + 1);
        match (kind, cond) {
            (Arm64FlagOp::And, Arm64Cond::Eq) => Some(BvPred::Eq(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (Arm64FlagOp::And, Arm64Cond::Ne) => Some(BvPred::Ne(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (Arm64FlagOp::Subtract, Arm64Cond::Eq) => Some(BvPred::Eq(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Ne) => Some(BvPred::Ne(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Lo) => Some(BvPred::ULt(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Hs) => Some(BvPred::ULe(lb, la)),
            (Arm64FlagOp::Subtract, Arm64Cond::Ls) => Some(BvPred::ULe(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Hi) => Some(BvPred::ULt(lb, la)),
            (Arm64FlagOp::Subtract, Arm64Cond::Lt) => Some(BvPred::SLt(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Ge) => Some(BvPred::SLe(lb, la)),
            (Arm64FlagOp::Subtract, Arm64Cond::Le) => Some(BvPred::SLe(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Gt) => Some(BvPred::SLt(lb, la)),
            _ => None,
        }
    }

    fn lift_x86_cond(&mut self, cond: X86Cond, flags: &VarNode, depth: usize) -> Option<BvPred> {
        let writer = self.defs.get(&ssa_key(flags)).copied()?;
        let Op::X86Flags(kind) = writer.op else {
            return None;
        };
        let [lhs, rhs, ..] = writer.inputs.as_slice() else {
            return None;
        };
        let w = (lhs.size.clamp(1, 8) as u8) * 8;
        let (la, lb) = self.lift_bin_aligned(lhs, rhs, w, depth + 1);
        match (kind, cond) {
            (X86FlagOp::And, X86Cond::Equal) => Some(BvPred::Eq(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (X86FlagOp::And, X86Cond::NotEqual) => Some(BvPred::Ne(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (X86FlagOp::Subtract, c) => {
                let (op, swap) = c.subtraction_comparison()?;
                let (a, b) = if swap { (lb, la) } else { (la, lb) };
                match op {
                    Op::Eq => Some(BvPred::Eq(a, b)),
                    Op::Ne => Some(BvPred::Ne(a, b)),
                    Op::ULt => Some(BvPred::ULt(a, b)),
                    Op::ULe => Some(BvPred::ULe(a, b)),
                    Op::SLt => Some(BvPred::SLt(a, b)),
                    Op::SLe => Some(BvPred::SLe(a, b)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

fn align_widths(a: BvExpr, b: BvExpr, target_w: u8) -> (BvExpr, BvExpr) {
    let w = a.width().max(b.width()).max(target_w);
    let fit = |e: BvExpr| {
        if e.width() == w {
            e
        } else if e.width() < w {
            if let BvExpr::Const { value, .. } = e {
                BvExpr::c(value, w)
            } else {
                BvExpr::ZExt {
                    expr: Box::new(e),
                    to_width: w,
                }
            }
        } else {
            BvExpr::Trunc {
                expr: Box::new(e),
                to_width: w,
            }
        }
    };
    (fit(a), fit(b))
}

fn prune_opaque_branches(
    func: &mut ZirFunction,
    solver_cfg: &SolverConfig,
    report: &mut DeobfReport,
) -> bool {
    if !func.is_ssa || func.blocks.is_empty() {
        return false;
    }
    let dom = DomTree::compute(func);
    let defs: BTreeMap<SsaKey, &ZirInsn> = func
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter_map(|i| {
            let out = i.output.as_ref()?;
            (out.version != 0).then_some((ssa_key(out), i))
        })
        .collect();

    let mut rewrites: Vec<(usize, usize)> = Vec::new(); // (block_id, surviving_succ_id)
    for bid in 0..func.blocks.len() {
        if dom.idom.get(bid).copied().flatten().is_none() {
            continue;
        }
        let block = &func.blocks[bid];
        if block.successors.len() != 2 || block.successors[0] == block.successors[1] {
            continue;
        }
        let Some(last) = block.insns.last() else {
            continue;
        };
        if last.op != Op::CBranch || last.inputs.len() < 2 {
            continue;
        }
        let fallthrough = block.successors[0];
        let taken = block.successors[1];
        let mut lifter = DagLifter::new(&defs);
        let Some(pred) = lifter.lift_pred(&last.inputs[0], 0) else {
            report.proofs_inconclusive_preserved += 1;
            continue;
        };

        // Gather dominating path assumptions
        let mut assumptions = Vec::new();
        let mut cur = bid;
        let mut depth_guard = 0usize;
        while let Some(idom) = dom.idom[cur] {
            if idom == cur || depth_guard > 8 {
                break;
            }
            depth_guard += 1;
            let dblock = &func.blocks[idom];
            if dblock.successors.len() == 2
                && let Some(dlast) = dblock.insns.last()
                && dlast.op == Op::CBranch
            {
                let d_fall = dblock.successors[0];
                let d_take = dblock.successors[1];
                let take_dom = dom.dominates(d_take, bid) && !dom.dominates(d_fall, bid);
                let fall_dom = dom.dominates(d_fall, bid) && !dom.dominates(d_take, bid);
                if (take_dom || fall_dom)
                    && let Some(dp) = lifter.lift_pred(&dlast.inputs[0], 0)
                {
                    assumptions.push(if take_dom {
                        dp
                    } else {
                        BvPred::Not(Box::new(dp))
                    });
                }
            }
            cur = idom;
        }

        let outcome = prove_predicate(&pred, &assumptions, solver_cfg);
        match outcome.result {
            ProofResult::ProvenTrue => rewrites.push((bid, taken)),
            ProofResult::ProvenFalse => rewrites.push((bid, fallthrough)),
            ProofResult::Unknown => {
                report.proofs_inconclusive_preserved += 1;
            }
        }
    }

    if rewrites.is_empty() {
        return false;
    }

    for (bid, chosen_succ) in rewrites {
        let old_succs = func.blocks[bid].successors.clone();
        let target_addr = func.blocks[chosen_succ].start_address;
        if let Some(last) = func.blocks[bid].insns.last_mut() {
            last.op = Op::Branch;
            last.inputs = vec![VarNode::constant(target_addr, 8)];
            last.note = Some("opaque_pruned".into());
        }
        func.blocks[bid].successors = vec![chosen_succ];
        for old_succ in old_succs {
            if old_succ != chosen_succ {
                remove_phi_predecessor(func, old_succ, bid);
            }
        }
        report.opaque_branches_pruned += 1;
    }
    rebuild_predecessors(func);
    report.unreachable_blocks_removed += compact_unreachable_blocks(func);
    true
}

// ============================================================================
// Pass 2: Control-Flow Unflattening (CFF)
// ============================================================================

#[derive(Clone, Debug)]
enum StateVarKind {
    PhiVar { key: (Space, u64), phi_out: VarNode },
    StackSlot { offset: u64 },
}

#[derive(Clone)]
enum StateExitTransition {
    Direct(u64),
    CondSelect {
        cond: VarNode,
        true_state: u64,
        false_state: u64,
    },
}

fn unflatten_control_flow(
    func: &mut ZirFunction,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
    report: &mut DeobfReport,
) -> bool {
    if !func.is_ssa || func.blocks.len() < 3 {
        return false;
    }
    let dom = DomTree::compute(func);
    let defs: BTreeMap<SsaKey, &ZirInsn> = func
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter_map(|i| {
            let out = i.output.as_ref()?;
            (out.version != 0).then_some((ssa_key(out), i))
        })
        .collect();

    // Candidate dispatcher headers: blocks with >= 2 predecessors where at least one predecessor
    // is dominated by the candidate (loop header). Prefer register Phi state variables, then stack slots.
    let mut candidates: Vec<usize> = (0..func.blocks.len())
        .filter(|&bid| {
            let b = &func.blocks[bid];
            b.predecessors.len() >= 2 && b.predecessors.iter().any(|&p| dom.dominates(bid, p))
        })
        .collect();
    // Deterministic order: non-entry first, larger fan-in first
    candidates.sort_by(|&a, &b| {
        let a_entry = usize::from(a == func.entry);
        let b_entry = usize::from(b == func.entry);
        a_entry
            .cmp(&b_entry)
            .then_with(|| {
                func.blocks[b]
                    .predecessors
                    .len()
                    .cmp(&func.blocks[a].predecessors.len())
                    .reverse()
            })
            .then_with(|| a.cmp(&b))
    });

    for disp_id in candidates {
        if let Some(plan) = try_build_unflatten_plan(func, &dom, &defs, disp_id, read_ro_mem) {
            apply_unflatten_plan(func, plan, report);
            return true;
        }
    }
    false
}

#[allow(dead_code)]
struct UnflattenPlan {
    dispatcher_id: usize,
    rejoin_block: Option<usize>,
    backbone_blocks: BTreeSet<usize>,
    state_var: StateVarKind,
    rewires: Vec<(usize, bool, StateExitTransition, BTreeMap<u64, usize>)>,
    resolved_targets: BTreeMap<u64, usize>,
}

fn try_build_unflatten_plan(
    func: &ZirFunction,
    dom: &DomTree,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    disp_id: usize,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<UnflattenPlan> {
    let disp = &func.blocks[disp_id];
    // Collect candidate state variables at `disp_id`:
    // 1. Any Phi node at `disp_id` (4 or 8 bytes) whose inputs come from constants or simple joins.
    // 2. Any Space::Stack Load in `disp_id`.
    let mut state_candidates: Vec<StateVarKind> = Vec::new();
    for insn in &disp.insns {
        if insn.op == Op::Phi
            && let Some(out) = &insn.output
            && matches!(out.size, 4 | 8)
            && out.space != Space::Temp
        {
            state_candidates.push(StateVarKind::PhiVar {
                key: out.base_key(),
                phi_out: out.clone(),
            });
        }
    }
    for insn in &disp.insns {
        if insn.op == Op::Load
            && let Some(addr) = insn.inputs.first()
            && addr.space == Space::Stack
        {
            state_candidates.push(StateVarKind::StackSlot {
                offset: addr.offset,
            });
        }
    }

    for state_var in state_candidates {
        if let Some(plan) = attempt_with_state_var(func, dom, defs, disp_id, state_var, read_ro_mem)
        {
            return Some(plan);
        }
    }
    None
}

fn attempt_with_state_var(
    func: &ZirFunction,
    dom: &DomTree,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    disp_id: usize,
    state_var: StateVarKind,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<UnflattenPlan> {
    // Identify incoming edges to `disp_id` (flattening across a single rejoin or rotated latch
    // exit-guard block `R` if present).
    let mut feeder_blocks: Vec<(usize, bool)> = Vec::new(); // (fid, enters_via_rejoin)
    let mut rejoin_block: Option<usize> = None;
    let mut rejoin_is_latch = false;

    for &pred in &func.blocks[disp_id].predecessors {
        let pblock = &func.blocks[pred];
        // A rejoin block has >= 2 predecessors, jumps unconditionally to `disp_id`, and contains
        // only Phis/Nops/Copies/Branch (Clang -O2 often copies next-state reg into switch reg here).
        let is_pure_rejoin = pred != disp_id
            && pblock.predecessors.len() >= 2
            && pblock.successors == [disp_id]
            && pblock.insns.iter().all(|i| {
                matches!(
                    i.op,
                    Op::Phi | Op::Nop | Op::Copy | Op::ZExt | Op::Trunc | Op::Branch
                )
            });
        // A loop-rotated exit-guard latch sits on the back-edge to `disp_id`, checks the sentinel
        // exit condition on `state_var`, and branches to either `disp_id` or an exit block.
        let is_rotated_latch = pred != disp_id
            && dom.dominates(disp_id, pred)
            && pblock.predecessors.len() >= 2
            && pblock.successors.len() == 2
            && pblock.successors.contains(&disp_id)
            && !pblock.insns.is_empty()
            && pblock.insns.iter().all(|i| {
                matches!(
                    i.op,
                    Op::Phi
                        | Op::Nop
                        | Op::Branch
                        | Op::CBranch
                        | Op::Copy
                        | Op::ZExt
                        | Op::Trunc
                        | Op::Eq
                        | Op::Ne
                        | Op::Arm64Flags(_)
                        | Op::X86Flags(_)
                        | Op::Arm64Condition(_)
                        | Op::X86Condition(_)
                )
            });
        if (is_pure_rejoin || is_rotated_latch) && rejoin_block.is_none() {
            rejoin_block = Some(pred);
            rejoin_is_latch = is_rotated_latch;
            for &rpred in &pblock.predecessors {
                feeder_blocks.push((rpred, true));
            }
        } else {
            feeder_blocks.push((pred, false));
        }
    }

    if feeder_blocks.len() < 2 {
        return None;
    }

    // Fast path: all feeders yield literal constant or CondSelect(const, const) next states
    let mut transitions: Vec<(usize, bool, Option<StateExitTransition>)> = Vec::new();
    let mut states_via_disp = BTreeSet::new();
    let mut states_via_rejoin = BTreeSet::new();
    let mut all_static = true;

    for &(fid, via_rejoin) in &feeder_blocks {
        if let Some(trans) =
            extract_state_transition(func, defs, disp_id, rejoin_block, fid, &state_var)
        {
            let target_set = if via_rejoin && rejoin_is_latch {
                &mut states_via_rejoin
            } else {
                &mut states_via_disp
            };
            match &trans {
                StateExitTransition::Direct(v) => {
                    target_set.insert(*v);
                }
                StateExitTransition::CondSelect {
                    true_state,
                    false_state,
                    ..
                } => {
                    target_set.insert(*true_state);
                    target_set.insert(*false_state);
                }
            }
            transitions.push((fid, via_rejoin, Some(trans)));
        } else if via_rejoin
            && func.blocks[fid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::CBranch)
        {
            // Dispatcher default-cascade block ending in CBranch jumping into rejoin on dead default path
            transitions.push((fid, true, None));
        } else {
            all_static = false;
            break;
        }
    }

    if !all_static {
        if rejoin_is_latch {
            return None;
        }
        let plain_feeders: Vec<usize> = feeder_blocks.iter().map(|&(f, _)| f).collect();
        return attempt_relative_encoded_cff(
            func,
            dom,
            defs,
            disp_id,
            rejoin_block,
            &plain_feeders,
            &state_var,
            read_ro_mem,
        );
    }

    // Also identify dispatcher backbone blocks by evaluating each observed state value
    let mut backbone_blocks = BTreeSet::new();
    backbone_blocks.insert(disp_id);
    if let Some(r) = rejoin_block {
        backbone_blocks.insert(r);
    }

    let mut resolved_disp = BTreeMap::new();
    for &sv in &states_via_disp {
        let (target, visited_backbone) = evaluate_dispatcher(
            func,
            dom,
            defs,
            disp_id,
            disp_id,
            rejoin_block,
            &state_var,
            sv,
            read_ro_mem,
        )?;
        if target == disp_id || Some(target) == rejoin_block {
            return None;
        }
        backbone_blocks.extend(visited_backbone);
        resolved_disp.insert(sv, target);
    }

    let mut resolved_rejoin = BTreeMap::new();
    if let Some(latch_id) = rejoin_block.filter(|_| rejoin_is_latch) {
        for &sv in &states_via_rejoin {
            let (target, visited_backbone) = evaluate_dispatcher(
                func,
                dom,
                defs,
                disp_id,
                latch_id,
                rejoin_block,
                &state_var,
                sv,
                read_ro_mem,
            )?;
            if target == disp_id || Some(target) == rejoin_block {
                return None;
            }
            backbone_blocks.extend(visited_backbone);
            resolved_rejoin.insert(sv, target);
        }
    }

    if resolved_disp.is_empty() && resolved_rejoin.is_empty() {
        return None;
    }
    let mut rewires = Vec::new();
    for (fid, via_rejoin, trans_opt) in transitions {
        if backbone_blocks.contains(&fid) {
            if func.blocks[fid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::CBranch)
            {
                continue;
            }
            return None;
        }
        let trans = trans_opt?;
        let map = if via_rejoin && rejoin_is_latch {
            resolved_rejoin.clone()
        } else {
            resolved_disp.clone()
        };
        rewires.push((fid, via_rejoin, trans, map));
    }
    if rewires.is_empty() {
        return None;
    }

    let mut resolved_targets = resolved_disp;
    resolved_targets.extend(resolved_rejoin);

    Some(UnflattenPlan {
        dispatcher_id: disp_id,
        rejoin_block,
        backbone_blocks,
        state_var,
        rewires,
        resolved_targets,
    })
}

fn extract_state_transition(
    func: &ZirFunction,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    disp_id: usize,
    rejoin_id: Option<usize>,
    feeder_id: usize,
    state_var: &StateVarKind,
) -> Option<StateExitTransition> {
    match state_var {
        StateVarKind::PhiVar { key, .. } => {
            // Find the Phi in `disp_id` (or `rejoin_id`) for `key`
            let mut target_block = disp_id;
            let mut from_pred = feeder_id;
            if let Some(r) = rejoin_id
                && func.blocks[feeder_id].successors == [r]
            {
                target_block = r;
                from_pred = feeder_id;
            }
            let phi_input =
                find_phi_input(&func.blocks[target_block], *key, from_pred).or_else(|| {
                    if target_block == rejoin_id.unwrap_or(usize::MAX) {
                        let r = rejoin_id?;
                        // Check if `disp_id`'s Phi input from `r` was forwarded through a Copy in `r`
                        // (e.g. `v3 = v6; goto disp_id`). Trace back to `v6`'s Phi in `r`.
                        if let Some(disp_in) = find_phi_input(&func.blocks[disp_id], *key, r) {
                            if let Some(via_phi) =
                                find_phi_input(&func.blocks[r], disp_in.base_key(), from_pred)
                            {
                                return Some(via_phi);
                            }
                            if let Some(def_insn) = defs.get(&ssa_key(disp_in)).copied()
                                && matches!(def_insn.op, Op::Copy | Op::ZExt | Op::Trunc)
                                && let Some(src) = def_insn.inputs.first()
                                && let Some(via_copy) =
                                    find_phi_input(&func.blocks[r], src.base_key(), from_pred)
                            {
                                return Some(via_copy);
                            }
                            if disp_in.base_key() == *key {
                                return Some(disp_in);
                            }
                        }
                        None
                    } else {
                        None
                    }
                })?;
            resolve_varnode_to_state(phi_input, defs)
        }
        StateVarKind::StackSlot { offset } => {
            // Scan backwards in `feeder_id` for the last Store to `Space::Stack` at `*offset`
            for insn in func.blocks[feeder_id].insns.iter().rev() {
                if insn.op == Op::Store
                    && insn.inputs.len() >= 2
                    && insn.inputs[0].space == Space::Stack
                    && insn.inputs[0].offset == *offset
                {
                    return resolve_varnode_to_state(&insn.inputs[1], defs);
                }
            }
            None
        }
    }
}

fn find_phi_input(block: &ZirBlock, key: (Space, u64), pred_id: usize) -> Option<&VarNode> {
    let pred_idx = block.predecessors.iter().position(|&p| p == pred_id)?;
    for insn in &block.insns {
        if insn.op == Op::Phi
            && let Some(out) = &insn.output
            && out.base_key() == key
        {
            return insn.inputs.get(pred_idx);
        }
    }
    None
}

fn resolve_varnode_to_state(
    node: &VarNode,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
) -> Option<StateExitTransition> {
    if let Some(c) = resolve_disp_const_ssa(node, defs, 0) {
        return Some(StateExitTransition::Direct(c));
    }
    let insn = defs.get(&ssa_key(node)).copied()?;
    match (insn.op, insn.inputs.as_slice()) {
        (Op::Copy | Op::ZExt | Op::Trunc, [a]) => resolve_varnode_to_state(a, defs),
        (Op::Select, [c, t, e]) => {
            let tv = resolve_disp_const_ssa(t, defs, 0)?;
            let fv = resolve_disp_const_ssa(e, defs, 0)?;
            Some(StateExitTransition::CondSelect {
                cond: c.clone(),
                true_state: tv,
                false_state: fv,
            })
        }
        _ => None,
    }
}

/// Evaluate dispatcher backbone starting at `eval_start` (`disp_id` or rotated latch) with
/// concrete `state_val` until reaching a non-dispatcher block (real case block or exit).
#[allow(clippy::too_many_arguments)]
fn evaluate_dispatcher(
    func: &ZirFunction,
    dom: &DomTree,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    disp_id: usize,
    eval_start: usize,
    rejoin_block: Option<usize>,
    state_var: &StateVarKind,
    state_val: u64,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<(usize, BTreeSet<usize>)> {
    let mut env: BTreeMap<SsaKey, u64> = BTreeMap::new();
    let mut stack_slots: BTreeMap<u64, u64> = BTreeMap::new();
    match state_var {
        StateVarKind::PhiVar { key, phi_out } => {
            env.insert(ssa_key(phi_out), state_val);
            for bid in [disp_id].into_iter().chain(rejoin_block) {
                for insn in &func.blocks[bid].insns {
                    if insn.op == Op::Phi
                        && let Some(out) = &insn.output
                        && out.base_key() == *key
                    {
                        env.insert(ssa_key(out), state_val);
                    }
                }
            }
        }
        StateVarKind::StackSlot { offset } => {
            stack_slots.insert(*offset, state_val);
        }
    }

    let mut cur = eval_start;
    let mut visited_backbone = BTreeSet::new();
    for _step in 0..48 {
        if !visited_backbone.insert(cur) {
            return None; // Cycle inside dispatcher!
        }
        let block = &func.blocks[cur];
        // A non-start block is a dispatcher-routing block only if it has no side effects,
        // does not jump back to `disp_id` / `rejoin_block`, does not define architectural
        // non-temp/non-flag registers, and all its inputs evaluate from `env` + hoisted constants.
        if !dom.dominates(disp_id, cur)
            || !is_pure_dispatcher_block(
                block,
                disp_id,
                rejoin_block,
                state_var,
                cur == eval_start,
                &env,
            )
        {
            visited_backbone.remove(&cur);
            return Some((cur, visited_backbone));
        }

        let mut next_block: Option<usize> = None;
        let mut step_env = env.clone();
        let mut ok = true;
        for insn in &block.insns {
            match insn.op {
                Op::Phi | Op::Nop => {}
                Op::Branch => {
                    next_block = block.successors.first().copied();
                    break;
                }
                Op::CBranch => {
                    if block.successors.len() != 2 || insn.inputs.is_empty() {
                        ok = false;
                        break;
                    }
                    let Some(cond) = eval_disp_node(&insn.inputs[0], &step_env, defs) else {
                        ok = false;
                        break;
                    };
                    next_block = Some(if cond != 0 {
                        block.successors[1]
                    } else {
                        block.successors[0]
                    });
                    break;
                }
                Op::BranchInd => {
                    let Some(target_var) = insn.inputs.first() else {
                        ok = false;
                        break;
                    };
                    let Some(target_addr) = eval_disp_node(target_var, &step_env, defs) else {
                        ok = false;
                        break;
                    };
                    next_block = func
                        .blocks
                        .iter()
                        .find(|b| b.start_address == target_addr)
                        .map(|b| b.id);
                    break;
                }
                Op::Load => {
                    let Some(addr_node) = insn.inputs.first() else {
                        ok = false;
                        break;
                    };
                    let Some(out) = insn.output.as_ref() else {
                        ok = false;
                        break;
                    };
                    let val = if addr_node.space == Space::Stack {
                        let Some(&v) = stack_slots.get(&addr_node.offset) else {
                            ok = false;
                            break;
                        };
                        v
                    } else {
                        let Some(addr) = eval_disp_node(addr_node, &step_env, defs) else {
                            ok = false;
                            break;
                        };
                        let Some(reader) = read_ro_mem else {
                            ok = false;
                            break;
                        };
                        let Some(bytes) = reader(addr, usize::from(out.size.clamp(1, 8))) else {
                            ok = false;
                            break;
                        };
                        read_le_uint(&bytes)
                    };
                    step_env.insert(
                        ssa_key(out),
                        val & bv_mask((out.size.clamp(1, 8) as u8) * 8),
                    );
                }
                _ => {
                    let Some(val) = eval_disp_insn(insn, &step_env, defs) else {
                        ok = false;
                        break;
                    };
                    if let Some(out) = &insn.output {
                        step_env.insert(ssa_key(out), val);
                    }
                }
            }
        }
        if !ok {
            if cur == eval_start {
                return None;
            }
            visited_backbone.remove(&cur);
            return Some((cur, visited_backbone));
        }
        env = step_env;
        if next_block.is_none() && block.successors.len() == 1 {
            next_block = Some(block.successors[0]);
        }
        cur = next_block?;
    }
    None
}

fn is_pure_dispatcher_block(
    block: &ZirBlock,
    disp_id: usize,
    rejoin_block: Option<usize>,
    state_var: &StateVarKind,
    is_start: bool,
    env: &BTreeMap<SsaKey, u64>,
) -> bool {
    if !is_start
        && block.successors.len() <= 1
        && (block.successors.contains(&disp_id)
            || rejoin_block.is_some_and(|r| block.successors.contains(&r)))
    {
        return false;
    }
    let has_side_effect = block.insns.iter().any(|i| match i.op {
        Op::Call | Op::CallInd | Op::Return | Op::Unimplemented => true,
        Op::Store => match state_var {
            StateVarKind::StackSlot { offset } => {
                !is_start
                    && i.inputs
                        .first()
                        .is_none_or(|a| a.space != Space::Stack || a.offset != *offset)
            }
            _ => true,
        },
        _ => false,
    });
    if has_side_effect {
        return false;
    }
    if is_start {
        return true;
    }
    // Check that it ends in a branch and doesn't assign non-dispatcher architectural registers
    let writes_non_disp_reg = block.insns.iter().any(|i| {
        if matches!(
            i.op,
            Op::Phi | Op::Nop | Op::Arm64Flags(_) | Op::X86Flags(_)
        ) {
            return false;
        }
        if let Some(out) = &i.output
            && out.space == Space::Register
        {
            let is_state_reg = match state_var {
                StateVarKind::PhiVar { key, .. } => out.base_key() == *key,
                _ => false,
            };
            let is_flag_reg = out
                .name
                .as_deref()
                .is_some_and(|n| matches!(n, "nzcv" | "eflags" | "rflags" | "flags"));
            return !is_state_reg && !is_flag_reg && !env.contains_key(&ssa_key(out));
        }
        false
    });
    !writes_non_disp_reg
        && block
            .insns
            .last()
            .is_some_and(|i| matches!(i.op, Op::CBranch | Op::Branch | Op::BranchInd))
}

fn resolve_disp_const_ssa(
    node: &VarNode,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    depth: usize,
) -> Option<u64> {
    if node.space == Space::Constant {
        return Some(node.offset & bv_mask((node.size.clamp(1, 8) as u8) * 8));
    }
    if depth >= 6 {
        return None;
    }
    let insn = defs.get(&ssa_key(node)).copied()?;
    let m = bv_mask((node.size.clamp(1, 8) as u8) * 8);
    let val = match (insn.op, insn.inputs.as_slice()) {
        (Op::Copy | Op::ZExt | Op::Trunc, [a]) => resolve_disp_const_ssa(a, defs, depth + 1)?,
        (Op::SExt, [a]) => {
            let v = resolve_disp_const_ssa(a, defs, depth + 1)?;
            let src_bits = (a.size.clamp(1, 8) as u8) * 8;
            crate::smt::sign_extend_u64(v, src_bits)
        }
        (Op::Neg, [a]) => resolve_disp_const_ssa(a, defs, depth + 1)?.wrapping_neg(),
        (Op::Not, [a]) => !resolve_disp_const_ssa(a, defs, depth + 1)?,
        (Op::Add, [a, b]) => resolve_disp_const_ssa(a, defs, depth + 1)?
            .wrapping_add(resolve_disp_const_ssa(b, defs, depth + 1)?),
        (Op::Sub, [a, b]) => resolve_disp_const_ssa(a, defs, depth + 1)?
            .wrapping_sub(resolve_disp_const_ssa(b, defs, depth + 1)?),
        (Op::Or, [a, b]) => {
            resolve_disp_const_ssa(a, defs, depth + 1)?
                | resolve_disp_const_ssa(b, defs, depth + 1)?
        }
        (Op::Xor, [a, b]) => {
            resolve_disp_const_ssa(a, defs, depth + 1)?
                ^ resolve_disp_const_ssa(b, defs, depth + 1)?
        }
        (Op::And, [a, b]) => {
            resolve_disp_const_ssa(a, defs, depth + 1)?
                & resolve_disp_const_ssa(b, defs, depth + 1)?
        }
        (Op::Shl, [a, b]) => {
            let sh = resolve_disp_const_ssa(b, defs, depth + 1)?;
            if sh >= 64 {
                0
            } else {
                resolve_disp_const_ssa(a, defs, depth + 1)? << sh
            }
        }
        _ => return None,
    };
    Some(val & m)
}

fn eval_disp_node(
    node: &VarNode,
    env: &BTreeMap<SsaKey, u64>,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
) -> Option<u64> {
    if node.space == Space::Constant {
        return Some(node.offset & bv_mask((node.size.clamp(1, 8) as u8) * 8));
    }
    env.get(&ssa_key(node))
        .copied()
        .or_else(|| resolve_disp_const_ssa(node, defs, 0))
}

fn eval_disp_insn(
    insn: &ZirInsn,
    env: &BTreeMap<SsaKey, u64>,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
) -> Option<u64> {
    let out_bytes = insn.output.as_ref().map_or(8, |o| o.size).clamp(1, 8);
    let m = bv_mask((out_bytes as u8) * 8);
    let in_at = |i: usize| {
        insn.inputs
            .get(i)
            .and_then(|n| eval_disp_node(n, env, defs))
    };
    let val = match insn.op {
        Op::Copy | Op::ZExt | Op::Trunc => in_at(0)?,
        Op::SExt => {
            let v = in_at(0)?;
            let src_bits = (insn.inputs.first()?.size.clamp(1, 8) as u8) * 8;
            crate::smt::sign_extend_u64(v, src_bits)
        }
        Op::Neg => in_at(0)?.wrapping_neg(),
        Op::Not => !in_at(0)?,
        Op::Add => in_at(0)?.wrapping_add(in_at(1)?),
        Op::Sub => in_at(0)?.wrapping_sub(in_at(1)?),
        Op::Mul => in_at(0)?.wrapping_mul(in_at(1)?),
        Op::And => in_at(0)? & in_at(1)?,
        Op::Or => in_at(0)? | in_at(1)?,
        Op::Xor => in_at(0)? ^ in_at(1)?,
        Op::Shl => {
            let sh = in_at(1)?;
            if sh >= 64 { 0 } else { in_at(0)? << sh }
        }
        Op::LShr => {
            let sh = in_at(1)?;
            if sh >= 64 { 0 } else { in_at(0)? >> sh }
        }
        Op::Eq => u64::from(in_at(0)? == in_at(1)?),
        Op::Ne => u64::from(in_at(0)? != in_at(1)?),
        Op::ULt => u64::from(in_at(0)? < in_at(1)?),
        Op::ULe => u64::from(in_at(0)? <= in_at(1)?),
        Op::SLt => {
            let bits = (insn.inputs.first()?.size.clamp(1, 8) as u8) * 8;
            let a = crate::smt::sign_extend_u64(in_at(0)?, bits) as i64;
            let b = crate::smt::sign_extend_u64(in_at(1)?, bits) as i64;
            u64::from(a < b)
        }
        Op::SLe => {
            let bits = (insn.inputs.first()?.size.clamp(1, 8) as u8) * 8;
            let a = crate::smt::sign_extend_u64(in_at(0)?, bits) as i64;
            let b = crate::smt::sign_extend_u64(in_at(1)?, bits) as i64;
            u64::from(a <= b)
        }
        Op::Select => {
            if in_at(0)? != 0 {
                in_at(1)?
            } else {
                in_at(2)?
            }
        }
        Op::Arm64Flags(kind) => {
            let a = in_at(0)?;
            let b = in_at(1)?;
            kind.evaluate(a, b, insn.inputs.first()?.size)?
        }
        Op::Arm64Condition(cond) => u64::from(cond.evaluate(in_at(0)?)?),
        Op::X86Flags(kind) => {
            let a = in_at(0)?;
            let b = in_at(1)?;
            let extra = insn
                .inputs
                .get(2)
                .and_then(|n| eval_disp_node(n, env, defs))
                .unwrap_or(0);
            kind.evaluate(a, b, insn.inputs.first()?.size, extra)
        }
        Op::X86Condition(cond) => u64::from(cond.evaluate(in_at(0)?)?),
        _ => return None,
    };
    Some(val & m)
}

fn read_le_uint(bytes: &[u8]) -> u64 {
    let mut acc = 0u64;
    for (i, &b) in bytes.iter().take(8).enumerate() {
        acc |= u64::from(b) << (i * 8);
    }
    acc
}

fn apply_unflatten_plan(func: &mut ZirFunction, plan: UnflattenPlan, report: &mut DeobfReport) {
    // Capture `rejoin_block -> dispatcher_id` Phi edge copies BEFORE eliminating Phis or modifying edges,
    // so feeders routed through `rejoin_block` (e.g. loop-rotated latches) receive BOTH `rejoin_block`'s
    // live-out Phis AND `dispatcher_id`'s Phi values directly before jumping to their resolved targets.
    let mut disp_rejoin_copies: Vec<(VarNode, VarNode)> = Vec::new();
    if let Some(rejoin_id) = plan.rejoin_block
        && let Some(disp) = func.blocks.get(plan.dispatcher_id)
        && let Some(rejoin_idx) = disp.predecessors.iter().position(|&p| p == rejoin_id)
    {
        for insn in &disp.insns {
            if insn.op == Op::Phi
                && let Some(dst) = &insn.output
                && let Some(src) = insn.inputs.get(rejoin_idx)
                && src != dst
            {
                disp_rejoin_copies.push((dst.clone(), src.clone()));
            }
        }
    }

    let mut rejoin_prep_insns: Vec<ZirInsn> = Vec::new();
    if let Some(rejoin_id) = plan.rejoin_block
        && let Some(rblock) = func.blocks.get(rejoin_id)
        && rblock.successors == [plan.dispatcher_id]
    {
        for insn in &rblock.insns {
            if matches!(insn.op, Op::Copy | Op::ZExt | Op::Trunc) {
                rejoin_prep_insns.push(insn.clone());
            }
        }
    }

    if func.is_ssa {
        eliminate_phis(func);
        func.is_ssa = false;
    }

    let mut edges_recovered = 0usize;
    for (fid, via_rejoin, trans, map) in plan.rewires {
        if via_rejoin && (!rejoin_prep_insns.is_empty() || !disp_rejoin_copies.is_empty()) {
            let block = &mut func.blocks[fid];
            let insert_pos = block
                .insns
                .iter()
                .rposition(|i| {
                    matches!(i.op, Op::Branch | Op::CBranch | Op::BranchInd | Op::Return)
                })
                .unwrap_or(block.insns.len());
            let copy_addr = block
                .insns
                .get(insert_pos)
                .map_or(block.start_address, |i| i.address);
            let mut tmp_pairs: Vec<(VarNode, VarNode)> =
                Vec::with_capacity(disp_rejoin_copies.len());
            let mut stage1 = Vec::with_capacity(disp_rejoin_copies.len());
            let mut stage2 = Vec::with_capacity(disp_rejoin_copies.len());
            for (idx, (dst, src)) in disp_rejoin_copies.iter().enumerate() {
                let tmp = VarNode::temp(0x4F00_0000_u64 + idx as u64, dst.size.max(src.size));
                stage1.push(ZirInsn {
                    address: copy_addr,
                    op: Op::Copy,
                    output: Some(tmp.clone()),
                    inputs: vec![src.clone()],
                    note: Some("cff_rejoin_phi".into()),
                });
                tmp_pairs.push((dst.clone(), tmp));
            }
            for (dst, tmp) in tmp_pairs {
                stage2.push(ZirInsn {
                    address: copy_addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![tmp],
                    note: Some("cff_rejoin_phi".into()),
                });
            }
            let tail = block.insns.split_off(insert_pos);
            block.insns.extend(rejoin_prep_insns.iter().cloned());
            block.insns.extend(stage1);
            block.insns.extend(stage2);
            block.insns.extend(tail);
        }

        match trans {
            StateExitTransition::Direct(sv) => {
                if let Some(&target_id) = map.get(&sv) {
                    let target_addr = func.blocks[target_id].start_address;
                    let block = &mut func.blocks[fid];
                    let has_branch_term = block
                        .insns
                        .last()
                        .is_some_and(|i| matches!(i.op, Op::Branch | Op::CBranch | Op::BranchInd));
                    if has_branch_term {
                        let last = block.insns.last_mut().expect("terminator");
                        last.op = Op::Branch;
                        last.inputs = vec![VarNode::constant(target_addr, 8)];
                        last.note = Some("cff_unflattened".into());
                    } else {
                        let addr = block
                            .insns
                            .last()
                            .map_or(block.start_address, |i| i.address);
                        block.insns.push(ZirInsn {
                            address: addr,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(target_addr, 8)],
                            note: Some("cff_unflattened".into()),
                        });
                    }
                    block.successors = vec![target_id];
                    edges_recovered += 1;
                }
            }
            StateExitTransition::CondSelect {
                cond,
                true_state,
                false_state,
            } => {
                if let (Some(&t_id), Some(&f_id)) = (map.get(&true_state), map.get(&false_state)) {
                    let t_addr = func.blocks[t_id].start_address;
                    let block = &mut func.blocks[fid];
                    let has_branch_term = block
                        .insns
                        .last()
                        .is_some_and(|i| matches!(i.op, Op::Branch | Op::CBranch | Op::BranchInd));
                    if has_branch_term {
                        let last = block.insns.last_mut().expect("terminator");
                        last.op = Op::CBranch;
                        last.inputs = vec![cond, VarNode::constant(t_addr, 8)];
                        last.note = Some("cff_unflattened".into());
                    } else {
                        let addr = block
                            .insns
                            .last()
                            .map_or(block.start_address, |i| i.address);
                        block.insns.push(ZirInsn {
                            address: addr,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cond, VarNode::constant(t_addr, 8)],
                            note: Some("cff_unflattened".into()),
                        });
                    }
                    block.successors = vec![f_id, t_id];
                    edges_recovered += 2;
                }
            }
        }
    }

    // If state_var was a stack slot, remove dead stores to that slot in feeder blocks
    if let StateVarKind::StackSlot { offset } = plan.state_var {
        for block in &mut func.blocks {
            if !plan.backbone_blocks.contains(&block.id) {
                block.insns.retain(|i| {
                    !(i.op == Op::Store
                        && i.inputs
                            .first()
                            .is_some_and(|a| a.space == Space::Stack && a.offset == offset))
                });
            }
        }
    }

    // Remove dead dispatcher backbone blocks cleanly via SSA rebuild + compaction
    let _ = plan.dispatcher_id;
    let _ = plan.resolved_targets;
    report.cff_dispatchers_removed += 1;
    report.cff_edges_recovered += edges_recovered;
    rebuild_clean_ssa(func);
}

// ============================================================================
// Pass 3: Constant & Read-Only Jump Table Indirect Branch Resolution
// ============================================================================

fn resolve_indirect_branches(
    func: &mut ZirFunction,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
    report: &mut DeobfReport,
) -> bool {
    let addr_to_block: BTreeMap<u64, usize> = func
        .blocks
        .iter()
        .map(|b| (b.start_address, b.id))
        .collect();
    let defs: BTreeMap<SsaKey, &ZirInsn> = func
        .blocks
        .iter()
        .flat_map(|b| &b.insns)
        .filter_map(|i| {
            let out = i.output.as_ref()?;
            (out.version != 0).then_some((ssa_key(out), i))
        })
        .collect();

    let mut updates: Vec<(usize, u64, usize)> = Vec::new();
    for block in &func.blocks {
        let Some(last) = block.insns.last() else {
            continue;
        };
        if last.op != Op::BranchInd {
            continue;
        }
        let Some(target_var) = last.inputs.first() else {
            continue;
        };
        if let Some(target_addr) = eval_const_addr_expr(target_var, &defs, read_ro_mem, 0)
            && let Some(&dst_id) = addr_to_block.get(&target_addr)
        {
            updates.push((block.id, target_addr, dst_id));
        }
    }

    if updates.is_empty() {
        return false;
    }

    for (bid, target_addr, dst_id) in updates {
        let old_succs = func.blocks[bid].successors.clone();
        if let Some(last) = func.blocks[bid].insns.last_mut() {
            last.op = Op::Branch;
            last.inputs = vec![VarNode::constant(target_addr, 8)];
            last.note = Some("indirect_resolved".into());
        }
        func.blocks[bid].successors = vec![dst_id];
        for old_succ in old_succs {
            if old_succ != dst_id {
                remove_phi_predecessor(func, old_succ, bid);
            }
        }
        report.indirect_targets_resolved += 1;
    }
    rebuild_predecessors(func);
    true
}

fn eval_const_addr_expr(
    node: &VarNode,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
    depth: usize,
) -> Option<u64> {
    if depth >= 16 {
        return None;
    }
    if node.space == Space::Constant {
        return Some(node.offset);
    }
    let insn = defs.get(&ssa_key(node)).copied()?;
    match (insn.op, insn.inputs.as_slice()) {
        (Op::Copy | Op::ZExt | Op::Trunc, [a]) => {
            eval_const_addr_expr(a, defs, read_ro_mem, depth + 1)
        }
        (Op::Add, [a, b]) => Some(
            eval_const_addr_expr(a, defs, read_ro_mem, depth + 1)?
                .wrapping_add(eval_const_addr_expr(b, defs, read_ro_mem, depth + 1)?),
        ),
        (Op::Sub, [a, b]) => Some(
            eval_const_addr_expr(a, defs, read_ro_mem, depth + 1)?
                .wrapping_sub(eval_const_addr_expr(b, defs, read_ro_mem, depth + 1)?),
        ),
        (Op::Xor, [a, b]) => Some(
            eval_const_addr_expr(a, defs, read_ro_mem, depth + 1)?
                ^ eval_const_addr_expr(b, defs, read_ro_mem, depth + 1)?,
        ),
        (Op::Load, [addr_node]) => {
            let addr = eval_const_addr_expr(addr_node, defs, read_ro_mem, depth + 1)?;
            let bytes = read_ro_mem?(addr, usize::from(node.size.clamp(1, 8)))?;
            Some(read_le_uint(&bytes))
        }
        _ => None,
    }
}

/// M14.5 Worklist BFS CFF unflatten solver for XOR-, additive-, and MBA-encoded relative state variables
/// (e.g. `state = state ^ 0x1234`, `state = Select(cond, state ^ K1, state ^ K2)`).
#[allow(clippy::too_many_arguments)]
fn attempt_relative_encoded_cff(
    func: &ZirFunction,
    dom: &DomTree,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    disp_id: usize,
    rejoin_block: Option<usize>,
    feeder_blocks: &[usize],
    state_var: &StateVarKind,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<UnflattenPlan> {
    let mut backbone_blocks = BTreeSet::new();
    backbone_blocks.insert(disp_id);
    if let Some(r) = rejoin_block {
        backbone_blocks.insert(r);
    }

    // Identify entry (non-loop) feeders that initialize state to a concrete constant
    let mut worklist: VecDeque<(usize, u64)> = VecDeque::new();
    let mut resolved_targets: BTreeMap<u64, usize> = BTreeMap::new();
    let mut feeder_transitions: BTreeMap<usize, Vec<(u64, StateExitTransition)>> = BTreeMap::new();

    for &fid in feeder_blocks {
        if dom.dominates(disp_id, fid) {
            continue;
        }
        if let Some(trans) =
            extract_state_transition(func, defs, disp_id, rejoin_block, fid, state_var)
        {
            feeder_transitions
                .entry(fid)
                .or_default()
                .push((0, trans.clone()));
            match trans {
                StateExitTransition::Direct(sv) => worklist.push_back((fid, sv)),
                StateExitTransition::CondSelect {
                    true_state,
                    false_state,
                    ..
                } => {
                    worklist.push_back((fid, true_state));
                    worklist.push_back((fid, false_state));
                }
            }
        }
    }
    if worklist.is_empty() {
        return None;
    }

    let mut visited_states = BTreeSet::new();
    let mut target_to_incoming: BTreeMap<usize, BTreeSet<u64>> = BTreeMap::new();
    let mut steps = 0usize;

    while let Some((_, sv)) = worklist.pop_front() {
        if !visited_states.insert(sv) {
            continue;
        }
        steps += 1;
        if steps > 64 {
            return None;
        }
        let (target_id, visited_bb) = evaluate_dispatcher(
            func,
            dom,
            defs,
            disp_id,
            disp_id,
            rejoin_block,
            state_var,
            sv,
            read_ro_mem,
        )?;
        if target_id == disp_id || Some(target_id) == rejoin_block {
            return None;
        }
        backbone_blocks.extend(visited_bb);
        resolved_targets.insert(sv, target_id);
        target_to_incoming.entry(target_id).or_default().insert(sv);

        // If `target_id` (or its local post-case block returning to `disp_id`) is a feeder, compute next state!
        let candidate_feeders: Vec<usize> = feeder_blocks
            .iter()
            .copied()
            .filter(|&fid| {
                dom.dominates(disp_id, fid)
                    && (fid == target_id
                        || (dom.dominates(target_id, fid) && func.blocks[fid].start_address != 0))
            })
            .collect();

        for fid in candidate_feeders {
            if !dom.dominates(target_id, fid) && fid != target_id {
                continue;
            }
            let Some(raw_node) =
                find_raw_state_update_node(func, disp_id, rejoin_block, fid, state_var)
            else {
                continue;
            };
            let Some(trans) = evaluate_relative_state_node(
                raw_node,
                target_id,
                fid,
                func,
                defs,
                state_var,
                sv,
                read_ro_mem,
            ) else {
                continue;
            };
            feeder_transitions
                .entry(fid)
                .or_default()
                .push((sv, trans.clone()));
            match trans {
                StateExitTransition::Direct(nsv) => worklist.push_back((fid, nsv)),
                StateExitTransition::CondSelect {
                    true_state,
                    false_state,
                    ..
                } => {
                    worklist.push_back((fid, true_state));
                    worklist.push_back((fid, false_state));
                }
            }
        }
    }

    if resolved_targets.is_empty() || feeder_transitions.is_empty() {
        return None;
    }
    // Every returning/entry feeder that has transitions must yield identical resolved successor targets
    let mut rewires = Vec::new();
    for &fid in feeder_blocks {
        if backbone_blocks.contains(&fid) {
            return None;
        }
        let list = feeder_transitions.get(&fid)?;
        let (_, first_trans) = &list[0];
        let same_targets = list.iter().all(|(_, tr)| match (first_trans, tr) {
            (StateExitTransition::Direct(a), StateExitTransition::Direct(b)) => {
                resolved_targets.get(a) == resolved_targets.get(b)
            }
            (
                StateExitTransition::CondSelect {
                    cond: ca,
                    true_state: ta,
                    false_state: fa,
                },
                StateExitTransition::CondSelect {
                    cond: cb,
                    true_state: tb,
                    false_state: fb,
                },
            ) => {
                ca == cb
                    && resolved_targets.get(ta) == resolved_targets.get(tb)
                    && resolved_targets.get(fa) == resolved_targets.get(fb)
            }
            _ => false,
        });
        if !same_targets {
            return None;
        }
        rewires.push((
            fid,
            rejoin_block.is_some(),
            first_trans.clone(),
            resolved_targets.clone(),
        ));
    }

    Some(UnflattenPlan {
        dispatcher_id: disp_id,
        rejoin_block,
        backbone_blocks,
        state_var: state_var.clone(),
        rewires,
        resolved_targets,
    })
}

fn find_raw_state_update_node<'a>(
    func: &'a ZirFunction,
    disp_id: usize,
    rejoin_id: Option<usize>,
    feeder_id: usize,
    state_var: &StateVarKind,
) -> Option<&'a VarNode> {
    match state_var {
        StateVarKind::PhiVar { key, .. } => {
            let mut target_block = disp_id;
            if let Some(r) = rejoin_id
                && func.blocks[feeder_id].successors == [r]
            {
                target_block = r;
            }
            find_phi_input(&func.blocks[target_block], *key, feeder_id).or_else(|| {
                let r = rejoin_id?;
                find_phi_input(&func.blocks[disp_id], *key, r)
            })
        }
        StateVarKind::StackSlot { offset } => {
            for insn in func.blocks[feeder_id].insns.iter().rev() {
                if insn.op == Op::Store
                    && insn.inputs.len() >= 2
                    && insn.inputs[0].space == Space::Stack
                    && insn.inputs[0].offset == *offset
                {
                    return Some(&insn.inputs[1]);
                }
            }
            None
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn evaluate_relative_state_node(
    raw_node: &VarNode,
    case_block_id: usize,
    feeder_block_id: usize,
    func: &ZirFunction,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    state_var: &StateVarKind,
    incoming_state: u64,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<StateExitTransition> {
    let mut env: BTreeMap<SsaKey, u64> = BTreeMap::new();
    match state_var {
        StateVarKind::PhiVar { phi_out, .. } => {
            env.insert(ssa_key(phi_out), incoming_state);
        }
        StateVarKind::StackSlot { offset } => {
            for b_id in [case_block_id, feeder_block_id] {
                for insn in &func.blocks[b_id].insns {
                    if insn.op == Op::Load
                        && let Some(addr) = insn.inputs.first()
                        && addr.space == Space::Stack
                        && addr.offset == *offset
                        && let Some(out) = &insn.output
                    {
                        let m = bv_mask((out.size.clamp(1, 8) as u8) * 8);
                        env.insert(ssa_key(out), incoming_state & m);
                    }
                }
            }
        }
    }

    // Forward-evaluate deterministic instructions in `case_block_id` (and `feeder_block_id` if distinct)
    let mut eval_block = |bid: usize| {
        for insn in &func.blocks[bid].insns {
            if matches!(
                insn.op,
                Op::Phi | Op::Nop | Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
            ) {
                continue;
            }
            if insn.op == Op::Load
                && let (Some(addr_node), Some(out)) = (insn.inputs.first(), &insn.output)
                && let Some(addr) = eval_disp_node(addr_node, &env, defs)
                && let Some(reader) = read_ro_mem
                && let Some(bytes) = reader(addr, usize::from(out.size.clamp(1, 8)))
            {
                let v = read_le_uint(&bytes) & bv_mask((out.size.clamp(1, 8) as u8) * 8);
                env.insert(ssa_key(out), v);
                continue;
            }
            if let (Some(val), Some(out)) = (eval_disp_insn(insn, &env, defs), &insn.output) {
                env.insert(ssa_key(out), val);
            }
        }
    };
    eval_block(case_block_id);
    if feeder_block_id != case_block_id {
        eval_block(feeder_block_id);
    }

    if let Some(sv) = eval_disp_node(raw_node, &env, defs) {
        return Some(StateExitTransition::Direct(sv));
    }
    let insn = defs.get(&ssa_key(raw_node)).copied()?;
    if insn.op == Op::Select && insn.inputs.len() >= 3 {
        let t_sv = eval_disp_node(&insn.inputs[1], &env, defs)?;
        let f_sv = eval_disp_node(&insn.inputs[2], &env, defs)?;
        return Some(StateExitTransition::CondSelect {
            cond: insn.inputs[0].clone(),
            true_state: t_sv,
            false_state: f_sv,
        });
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;

    #[test]
    fn unflattens_loop_rotated_xor_cff_with_latch_and_hoisted_consts() {
        // Simulates Clang -O2 LoopRotate on `while (state != 0x9999) { switch (state) { ... } }`
        // with hoisted constants (>12-bit):
        //   0 (entry): state = 0x1357; sent_reg = 0x9999; k_reg = 0x246 -> 1 (switch_disp)
        //   1 (disp):  if state == k_reg (0x246) -> 2 (case_246) else -> 3 (case_1357)
        //   2 (case_246): state = 0x9999; acc = acc + 10 -> 4 (latch)
        //   3 (case_1357): state = 0x246; acc = x0 + 5 -> 4 (latch)
        //   4 (latch): if state != sent_reg (0x9999) -> 1 (disp) else -> 5 (exit)
        //   5 (exit): return acc
        let st = VarNode::reg("x8", 4);
        let acc = VarNode::reg("x9", 8);
        let x0 = VarNode::reg("x0", 8);
        let sent_reg = VarNode::reg("x10", 4);
        let k_reg = VarNode::reg("x11", 4);
        let cond1 = VarNode::temp(1, 1);
        let cond_latch = VarNode::temp(2, 1);

        let b0 = ZirBlock {
            id: 0,
            start_address: 0x1000,
            insns: vec![
                ZirInsn {
                    address: 0x1000,
                    op: Op::Copy,
                    output: Some(sent_reg.clone()),
                    inputs: vec![VarNode::constant(0x9999, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1004,
                    op: Op::Copy,
                    output: Some(k_reg.clone()),
                    inputs: vec![VarNode::constant(0x246, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1008,
                    op: Op::Copy,
                    output: Some(st.clone()),
                    inputs: vec![VarNode::constant(0x1357, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x100c,
                    op: Op::Copy,
                    output: Some(acc.clone()),
                    inputs: vec![VarNode::constant(0, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1010,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(0x1020, 8)],
                    note: None,
                },
            ],
            predecessors: vec![],
            successors: vec![1],
        };
        let b1 = ZirBlock {
            id: 1,
            start_address: 0x1020,
            insns: vec![
                ZirInsn {
                    address: 0x1020,
                    op: Op::Eq,
                    output: Some(cond1.clone()),
                    inputs: vec![st.clone(), k_reg.clone()],
                    note: None,
                },
                ZirInsn {
                    address: 0x1024,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![cond1, VarNode::constant(0x1030, 8)],
                    note: None,
                },
            ],
            predecessors: vec![0, 4],
            successors: vec![3, 2],
        };
        let b2 = ZirBlock {
            id: 2,
            start_address: 0x1030,
            insns: vec![
                ZirInsn {
                    address: 0x1030,
                    op: Op::Add,
                    output: Some(acc.clone()),
                    inputs: vec![acc.clone(), VarNode::constant(10, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1034,
                    op: Op::Copy,
                    output: Some(st.clone()),
                    inputs: vec![VarNode::constant(0x9999, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1038,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(0x1050, 8)],
                    note: None,
                },
            ],
            predecessors: vec![1],
            successors: vec![4],
        };
        let b3 = ZirBlock {
            id: 3,
            start_address: 0x1040,
            insns: vec![
                ZirInsn {
                    address: 0x1040,
                    op: Op::Add,
                    output: Some(acc.clone()),
                    inputs: vec![x0, VarNode::constant(5, 8)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1044,
                    op: Op::Copy,
                    output: Some(st.clone()),
                    inputs: vec![VarNode::constant(0x246, 4)],
                    note: None,
                },
                ZirInsn {
                    address: 0x1048,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(0x1050, 8)],
                    note: None,
                },
            ],
            predecessors: vec![1],
            successors: vec![4],
        };
        let b4 = ZirBlock {
            id: 4,
            start_address: 0x1050,
            insns: vec![
                ZirInsn {
                    address: 0x1050,
                    op: Op::Ne,
                    output: Some(cond_latch.clone()),
                    inputs: vec![st, sent_reg],
                    note: None,
                },
                ZirInsn {
                    address: 0x1054,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![cond_latch, VarNode::constant(0x1020, 8)],
                    note: None,
                },
            ],
            predecessors: vec![2, 3],
            successors: vec![5, 1],
        };
        let b5 = ZirBlock {
            id: 5,
            start_address: 0x1060,
            insns: vec![ZirInsn {
                address: 0x1060,
                op: Op::Return,
                output: None,
                inputs: vec![acc],
                note: None,
            }],
            predecessors: vec![4],
            successors: vec![],
        };

        let mut func = ZirFunction {
            name: "rot_cff".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            blocks: vec![b0, b1, b2, b3, b4, b5],
            is_ssa: false,
        };
        to_ssa(&mut func);
        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert!(report.cff_dispatchers_removed >= 1, "{report:?}");
        optimize(&mut func);
        // Verify entry (0x1000) -> 0x1040 (x0+5) -> 0x1030 (+10) -> 0x1060 (return)
        // and no bogus constant 0 leaked into +10!
        let s1 = func.blocks[func.entry].successors[0];
        assert_eq!(func.blocks[s1].start_address, 0x1040);
        let s2 = func.blocks[s1].successors[0];
        assert_eq!(func.blocks[s2].start_address, 0x1030);
        let add10 = func.blocks[s2]
            .insns
            .iter()
            .find(|i| i.op == Op::Add)
            .expect("add 10 insn");
        assert_ne!(add10.inputs[0], VarNode::constant(0, 8), "{func:#?}");
    }

    #[test]
    fn prunes_opaque_bcf_and_preserves_inconclusive_branch() {
        // Block 0: if (7*y*y - 1 != x*x) -> Block 1 (real) else Block 2 (dead bogus)
        // Block 1: if (x < 10) -> Block 3 else Block 4  (genuine, MUST be preserved!)
        let x = VarNode::reg("x0", 8);
        let y = VarNode::reg("x1", 8);
        let yy = VarNode::temp(1, 8);
        let lhs = VarNode::temp(2, 8);
        let lhs_m1 = VarNode::temp(3, 8);
        let xx = VarNode::temp(4, 8);
        let cond_opaque = VarNode::temp(5, 1);
        let cond_real = VarNode::temp(6, 1);
        let ret_reg = VarNode::reg("x0", 8);

        let mut func = ZirFunction {
            name: "bcf_test".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![2, 1], // [fallthrough=2, taken=1]
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Mul,
                            output: Some(yy.clone()),
                            inputs: vec![y.clone(), y],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Mul,
                            output: Some(lhs.clone()),
                            inputs: vec![VarNode::constant(7, 8), yy],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Sub,
                            output: Some(lhs_m1.clone()),
                            inputs: vec![lhs, VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x100c,
                            op: Op::Mul,
                            output: Some(xx.clone()),
                            inputs: vec![x.clone(), x.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Ne,
                            output: Some(cond_opaque.clone()),
                            inputs: vec![lhs_m1, xx],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cond_opaque, VarNode::constant(0x1020, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1020,
                    predecessors: vec![0],
                    successors: vec![4, 3],
                    insns: vec![
                        ZirInsn {
                            address: 0x1020,
                            op: Op::ULt,
                            output: Some(cond_real.clone()),
                            inputs: vec![x, VarNode::constant(10, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1024,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cond_real, VarNode::constant(0x1040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1030,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1030,
                            op: Op::Copy,
                            output: Some(ret_reg.clone()),
                            inputs: vec![VarNode::constant(0xBAD, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1034,
                            op: Op::Return,
                            output: None,
                            inputs: vec![ret_reg.clone()],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x1040,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1040,
                            op: Op::Copy,
                            output: Some(ret_reg.clone()),
                            inputs: vec![VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1044,
                            op: Op::Return,
                            output: None,
                            inputs: vec![ret_reg.clone()],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x1050,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1050,
                            op: Op::Copy,
                            output: Some(ret_reg.clone()),
                            inputs: vec![VarNode::constant(2, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1054,
                            op: Op::Return,
                            output: None,
                            inputs: vec![ret_reg],
                            note: None,
                        },
                    ],
                },
            ],
        };

        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert_eq!(report.opaque_branches_pruned, 1);
        assert_eq!(report.unreachable_blocks_removed, 1);
        assert_eq!(report.proofs_inconclusive_preserved, 1);
        assert_eq!(func.blocks.len(), 4);
        assert!(func.blocks.iter().all(|b| b.start_address != 0x1030));
    }

    #[test]
    fn unflattens_cff_dispatcher_with_conditional_state_transition() {
        // Entry (0): state = 1 -> Dispatcher (1)
        // Dispatcher (1): if state == 1 -> CaseA (2) else Disp2 (3)
        // Disp2 (3): if state == 2 -> CaseB (4) else Exit (5)
        // CaseA (2): acc = x0 + 1; state = Select(x0 > 5, 2, 3) -> Dispatcher (1)
        // CaseB (4): acc = acc * 3; state = 3 -> Dispatcher (1)
        // Exit (5): return acc
        let state = VarNode::reg("w8", 4);
        let acc = VarNode::reg("x9", 8);
        let x0 = VarNode::reg("x0", 8);
        let cmp1 = VarNode::temp(1, 1);
        let cmp2 = VarNode::temp(2, 1);
        let cmp_gt = VarNode::temp(3, 1);

        let mut func = ZirFunction {
            name: "cff_test".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x2000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x2000,
                            op: Op::Copy,
                            output: Some(state.clone()),
                            inputs: vec![VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2004,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x2010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x2010,
                    predecessors: vec![0, 2, 4],
                    successors: vec![3, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x2010,
                            op: Op::Eq,
                            output: Some(cmp1.clone()),
                            inputs: vec![state.clone(), VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2014,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp1, VarNode::constant(0x2020, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x2020,
                    predecessors: vec![1],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x2020,
                            op: Op::Add,
                            output: Some(acc.clone()),
                            inputs: vec![x0.clone(), VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2024,
                            op: Op::ULt,
                            output: Some(cmp_gt.clone()),
                            inputs: vec![VarNode::constant(5, 8), x0],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2028,
                            op: Op::Select,
                            output: Some(state.clone()),
                            inputs: vec![cmp_gt, VarNode::constant(2, 4), VarNode::constant(3, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x202c,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x2010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x2030,
                    predecessors: vec![1],
                    successors: vec![5, 4],
                    insns: vec![
                        ZirInsn {
                            address: 0x2030,
                            op: Op::Eq,
                            output: Some(cmp2.clone()),
                            inputs: vec![state.clone(), VarNode::constant(2, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2034,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp2, VarNode::constant(0x2040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x2040,
                    predecessors: vec![3],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x2040,
                            op: Op::Mul,
                            output: Some(acc.clone()),
                            inputs: vec![acc.clone(), VarNode::constant(3, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2044,
                            op: Op::Copy,
                            output: Some(state),
                            inputs: vec![VarNode::constant(3, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2048,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x2010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 5,
                    start_address: 0x2050,
                    predecessors: vec![3],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x2050,
                        op: Op::Return,
                        output: None,
                        inputs: vec![acc],
                        note: None,
                    }],
                },
            ],
        };

        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert_eq!(report.cff_dispatchers_removed, 1, "{report:?}");
        assert!(report.cff_edges_recovered >= 3, "{report:?}");
        // Dispatcher blocks (0x2010, 0x2030) must be completely gone!
        assert!(
            func.blocks
                .iter()
                .all(|b| b.start_address != 0x2010 && b.start_address != 0x2030)
        );
        // Entry (0x2000) now goes directly to CaseA (0x2020)
        assert_eq!(func.blocks[func.entry].successors.len(), 1);
        let case_a = func.blocks[func.entry].successors[0];
        assert_eq!(func.blocks[case_a].start_address, 0x2020);
        // CaseA now branches conditionally to Exit (0x2050) or CaseB (0x2040)
        assert_eq!(func.blocks[case_a].successors.len(), 2);
    }

    #[test]
    fn pruning_opaque_edge_updates_surviving_merge_phis_cleanly() {
        // Entry (0): x0 = 0; state = 0; if state != 4 goto Arm (1) else Exit (2)
        // Arm (1): acc = 42; goto Exit (2)
        // Exit (2): ret_phi = Phi(0: 0, 1: 42); return ret_phi
        let state = VarNode::reg("w8", 4);
        let acc = VarNode::reg("x0", 8);
        let cmp = VarNode::temp(1, 1);
        let mut func = ZirFunction {
            name: "phi_prune".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x3000,
                    predecessors: vec![],
                    successors: vec![2, 1],
                    insns: vec![
                        ZirInsn {
                            address: 0x3000,
                            op: Op::Copy,
                            output: Some(acc.clone()),
                            inputs: vec![VarNode::constant(0, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3004,
                            op: Op::Copy,
                            output: Some(state.clone()),
                            inputs: vec![VarNode::constant(0, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3008,
                            op: Op::Ne,
                            output: Some(cmp.clone()),
                            inputs: vec![state, VarNode::constant(4, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x300c,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp, VarNode::constant(0x3010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x3010,
                    predecessors: vec![0],
                    successors: vec![2],
                    insns: vec![
                        ZirInsn {
                            address: 0x3010,
                            op: Op::Copy,
                            output: Some(acc.clone()),
                            inputs: vec![VarNode::constant(42, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3014,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x3020, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x3020,
                    predecessors: vec![0, 1],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x3020,
                        op: Op::Return,
                        output: None,
                        inputs: vec![acc],
                        note: None,
                    }],
                },
            ],
        };
        to_ssa(&mut func);
        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert_eq!(report.opaque_branches_pruned, 1);
        let ret_block = func
            .blocks
            .iter()
            .find(|b| b.start_address == 0x3020)
            .expect("exit block");
        // No Phi in exit block should still carry Const(0) from pruned edge 0 -> 2
        for insn in &ret_block.insns {
            assert_ne!(
                insn.op,
                Op::Phi,
                "Stale Phi remained after predecessor edge removal: {insn:?}"
            );
        }
        // Check surviving return value resolves to 42, not 0!
        let ret_insn = ret_block.insns.last().expect("ret");
        assert_eq!(ret_insn.op, Op::Return);
        assert_eq!(
            ret_insn.inputs[0],
            VarNode::constant(42, 8),
            "Expected pruned merge to keep live value 42, got {func:#?}"
        );
    }

    #[test]
    fn unflattens_xor_encoded_cff_dispatcher() {
        // Entry (0): state = 0x1000 -> Disp1 (1)
        // Disp1 (1): if state == 0x1000 -> CaseA (2) else Disp2 (3)
        // Disp2 (3): if state == 0x0234 -> CaseB (4) else Exit (5)
        // CaseA (2): acc = x0 + 5; state = state ^ 0x1234 (= 0x0234) -> Disp1 (1)
        // CaseB (4): acc = acc * 2; state = state ^ 0x7777 (= 0x7543 -> Exit) -> Disp1 (1)
        // Exit (5): return acc
        let state = VarNode::reg("w8", 4);
        let acc = VarNode::reg("x9", 8);
        let x0 = VarNode::reg("x0", 8);
        let cmp1 = VarNode::temp(1, 1);
        let cmp2 = VarNode::temp(2, 1);

        let mut func = ZirFunction {
            name: "xor_cff_test".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x4000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x4000,
                            op: Op::Copy,
                            output: Some(state.clone()),
                            inputs: vec![VarNode::constant(0x1000, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4004,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x4010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x4010,
                    predecessors: vec![0, 2, 4],
                    successors: vec![3, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x4010,
                            op: Op::Eq,
                            output: Some(cmp1.clone()),
                            inputs: vec![state.clone(), VarNode::constant(0x1000, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4014,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp1, VarNode::constant(0x4020, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x4020,
                    predecessors: vec![1],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x4020,
                            op: Op::Add,
                            output: Some(acc.clone()),
                            inputs: vec![x0, VarNode::constant(5, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4024,
                            op: Op::Xor,
                            output: Some(state.clone()),
                            inputs: vec![state.clone(), VarNode::constant(0x1234, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4028,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x4010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x4030,
                    predecessors: vec![1],
                    successors: vec![5, 4],
                    insns: vec![
                        ZirInsn {
                            address: 0x4030,
                            op: Op::Eq,
                            output: Some(cmp2.clone()),
                            inputs: vec![state.clone(), VarNode::constant(0x0234, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4034,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp2, VarNode::constant(0x4040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x4040,
                    predecessors: vec![3],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x4040,
                            op: Op::Mul,
                            output: Some(acc.clone()),
                            inputs: vec![acc.clone(), VarNode::constant(2, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4044,
                            op: Op::Xor,
                            output: Some(state.clone()),
                            inputs: vec![state, VarNode::constant(0x7777, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x4048,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x4010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 5,
                    start_address: 0x4050,
                    predecessors: vec![3],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x4050,
                        op: Op::Return,
                        output: None,
                        inputs: vec![acc],
                        note: None,
                    }],
                },
            ],
        };

        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert_eq!(report.cff_dispatchers_removed, 1, "{report:?}");
        assert!(
            func.blocks
                .iter()
                .all(|b| b.start_address != 0x4010 && b.start_address != 0x4030)
        );
        let entry_s = func.blocks[func.entry].successors[0];
        assert_eq!(func.blocks[entry_s].start_address, 0x4020);
        let after_a = func.blocks[entry_s].successors[0];
        assert_eq!(func.blocks[after_a].start_address, 0x4040);
        let after_b = func.blocks[after_a].successors[0];
        assert_eq!(func.blocks[after_b].start_address, 0x4050);
    }
}
