#![forbid(unsafe_code)]
//! Automated SSA Deobfuscation Passes (MBA, opaque predicates, CFF, and indirect tables).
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
use crate::mba::{MbaConfig, simplify_mba_in_function_with_mem};
use crate::opt::optimize;
use crate::smt::{BvExpr, BvPred, ProofResult, SolverConfig, bv_mask, prove_predicate};
use crate::ssa::{DomTree, eliminate_phis, to_ssa};
use crate::x86::{Condition as X86Cond, FlagOperation as X86FlagOp};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::time::Instant;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DeobfConfig {
    pub enable_mba: bool,
    pub enable_opaque: bool,
    pub enable_unflatten: bool,
    pub enable_indirect: bool,
    pub max_rounds: usize,
    pub mba: MbaConfig,
    pub solver: SolverConfig,
    #[serde(skip)]
    pub deadline: Option<Instant>,
}

impl Default for DeobfConfig {
    fn default() -> Self {
        Self {
            enable_mba: true,
            enable_opaque: true,
            enable_unflatten: true,
            enable_indirect: true,
            max_rounds: 6,
            mba: MbaConfig::default(),
            solver: SolverConfig::default(),
            deadline: None,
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
    #[serde(default)]
    pub dead_junk_ops_eliminated: usize,
    #[serde(default)]
    pub auto_sboxes_extracted: usize,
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

    if promote_local_stack_slots(func) {
        report.notes.push("promoted_local_stack_slots".into());
    }
    if forward_intra_block_stack_slots(func) {
        report
            .notes
            .push("forwarded_intra_block_stack_slots".into());
    }

    if !func.is_ssa {
        to_ssa(func);
    }
    let init_stats = optimize(func);
    if cfg.enable_opaque {
        report.opaque_branches_pruned += init_stats.sccp_folded_branches;
    }
    report.unreachable_blocks_removed += init_stats.sccp_pruned_blocks;

    let effective_deadline = match (cfg.deadline, cfg.mba.deadline) {
        (Some(a), Some(b)) => Some(a.min(b)),
        (a, b) => a.or(b),
    };
    let deadline_hit = || effective_deadline.is_some_and(|d| Instant::now() >= d);

    let rounds = cfg.max_rounds.max(1);
    for _ in 0..rounds {
        if deadline_hit() {
            report.notes.push("deobf_deadline_reached".into());
            break;
        }
        report.passes_run += 1;
        let mut changed = false;

        if cfg.enable_mba {
            let mut mba_cfg = cfg.mba.clone();
            mba_cfg.deadline = effective_deadline;
            let mba_stats = simplify_mba_in_function_with_mem(func, &mba_cfg, read_ro_mem);
            report.auto_sboxes_extracted += mba_stats.auto_sboxes_extracted;
            if mba_stats.expressions_simplified > 0 {
                report.mba_rewrites += mba_stats.expressions_simplified;
                changed = true;
            }
        }

        if deadline_hit() {
            report.notes.push("deobf_deadline_reached".into());
            break;
        }
        if cfg.enable_indirect && resolve_indirect_branches(func, read_ro_mem, &mut report) {
            changed = true;
        }

        if deadline_hit() {
            report.notes.push("deobf_deadline_reached".into());
            break;
        }
        if cfg.enable_opaque {
            report.proofs_inconclusive_preserved = 0;
            if prune_opaque_branches(func, &cfg.solver, effective_deadline, &mut report) {
                changed = true;
            }
        }

        if deadline_hit() {
            report.notes.push("deobf_deadline_reached".into());
            break;
        }
        if cfg.enable_unflatten && unflatten_control_flow(func, read_ro_mem, &mut report) {
            changed = true;
        }

        let junk_removed = eliminate_mutated_handler_junk(func);
        if junk_removed > 0 {
            report.dead_junk_ops_eliminated += junk_removed;
            changed = true;
        }

        if changed {
            let opt_stats = optimize(func);
            if cfg.enable_opaque {
                report.opaque_branches_pruned += opt_stats.sccp_folded_branches;
            }
            report.unreachable_blocks_removed += opt_stats.sccp_pruned_blocks;
        } else {
            break;
        }
    }

    let removed = compact_unreachable_blocks(func);
    report.unreachable_blocks_removed += removed;
    if removed > 0 {
        let opt_stats = optimize(func);
        if cfg.enable_opaque {
            report.opaque_branches_pruned += opt_stats.sccp_folded_branches;
        }
        report.unreachable_blocks_removed += opt_stats.sccp_pruned_blocks;
    }

    report.insns_after = func.instruction_count();
    report.blocks_after = func.blocks.len();
    report
}

/// Deterministic, bounded IR-level transform emitted by verified analysis or sandboxed plugins.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ZirTransform {
    /// Force a conditional branch (`CBranch`) at `address` to unconditionally take `taken` or fallthrough.
    PruneBranch { address: u64, taken: bool },
    /// Replace the value produced by instruction at `address` with a constant `Op::Copy`.
    FoldConst {
        address: u64,
        value: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        size_bytes: Option<u16>,
    },
    /// Neutralize a non-terminator instruction at `address` into `Op::Nop`.
    NopInsn { address: u64 },
}

/// Apply up to 256 deterministic [`ZirTransform`] rewrites in-pass on `func` and prune dead CFG/phis.
pub fn apply_zir_transforms(func: &mut ZirFunction, transforms: &[ZirTransform]) -> usize {
    const MAX_TRANSFORMS: usize = 256;
    if func.blocks.is_empty() || transforms.is_empty() {
        return 0;
    }

    let mut applied = 0usize;
    let mut cfg_changed = false;

    for transform in transforms.iter().take(MAX_TRANSFORMS) {
        match *transform {
            ZirTransform::PruneBranch { address, taken } => {
                let mut target_bid: Option<usize> = None;
                for (bid, block) in func.blocks.iter().enumerate() {
                    if block.successors.len() == 2
                        && block.successors[0] != block.successors[1]
                        && let Some(last) = block.insns.last()
                        && last.op == Op::CBranch
                        && (last.address == address
                            || block.insns.iter().any(|ins| ins.address == address)
                            || block.start_address == address)
                    {
                        target_bid = Some(bid);
                        break;
                    }
                }
                if let Some(bid) = target_bid {
                    let old_succs = func.blocks[bid].successors.clone();
                    let chosen_succ = if taken { old_succs[1] } else { old_succs[0] };
                    let target_addr = func
                        .blocks
                        .get(chosen_succ)
                        .map_or(address, |b| b.start_address);
                    if let Some(last) = func.blocks[bid].insns.last_mut() {
                        last.op = Op::Branch;
                        last.inputs = vec![VarNode::constant(target_addr, 8)];
                        last.note = Some(format!(
                            "zir_prune_branch_{}",
                            if taken { "taken" } else { "fallthrough" }
                        ));
                    }
                    func.blocks[bid].successors = vec![chosen_succ];
                    for old_succ in old_succs {
                        if old_succ != chosen_succ {
                            remove_phi_predecessor(func, old_succ, bid);
                        }
                    }
                    cfg_changed = true;
                    applied += 1;
                }
            }
            ZirTransform::FoldConst {
                address,
                value,
                size_bytes,
            } => {
                for block in &mut func.blocks {
                    for insn in &mut block.insns {
                        if insn.address == address
                            && let Some(out) = insn.output.as_ref()
                        {
                            let width = size_bytes.unwrap_or_else(|| out.size.max(1));
                            insn.op = Op::Copy;
                            insn.inputs = vec![VarNode::constant(value, width)];
                            insn.note = Some(format!("zir_fold_const_0x{value:X}"));
                            applied += 1;
                        }
                    }
                }
            }
            ZirTransform::NopInsn { address } => {
                for block in &mut func.blocks {
                    for insn in &mut block.insns {
                        if insn.address == address
                            && !matches!(
                                insn.op,
                                Op::Branch | Op::CBranch | Op::BranchInd | Op::Return
                            )
                        {
                            insn.op = Op::Nop;
                            insn.output = None;
                            insn.inputs.clear();
                            insn.note = Some("zir_nop_insn".into());
                            applied += 1;
                        }
                    }
                }
            }
        }
    }

    if cfg_changed {
        rebuild_predecessors(func);
        compact_unreachable_blocks(func);
    }

    applied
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

/// Materialize SSA values in `Space::Register` / `Space::Stack` that would otherwise be
/// clobbered by another version of the same storage location when `version = 0` is stripped
/// during SSA deconstruction (`eliminate_phis` lost-copy / overlapping live ranges).
fn preserve_clobbered_ssa_versions(func: &mut ZirFunction) {
    let mut next_synth_reg = 0u64;
    for block in &func.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Register
                    && let Some(n) = node
                        .name
                        .as_deref()
                        .and_then(|s| s.strip_prefix("__ssa_tmp_"))
                        .and_then(|s| s.parse::<u64>().ok())
                {
                    next_synth_reg = next_synth_reg.max(n.saturating_add(1));
                }
            }
        }
    }
    let mut alloc_synth_reg = |sz: u16| -> VarNode {
        let id = next_synth_reg;
        next_synth_reg += 1;
        VarNode::reg(format!("__ssa_tmp_{id}"), sz)
    };

    let is_special_reg = |node: &VarNode| {
        node.space == Space::Register
            && node.name.as_deref().is_some_and(|n| {
                matches!(
                    n.to_ascii_lowercase().as_str(),
                    "sp" | "rsp" | "esp" | "xzr" | "wzr" | "pc" | "rip" | "eip"
                )
            })
    };

    let is_stack_addr_operand = |insn: &ZirInsn, idx: usize, inp: &VarNode| {
        idx == 0 && matches!(insn.op, Op::Load | Op::Store) && inp.space == Space::Stack
    };

    let mut base_versions: BTreeMap<(Space, u64), BTreeSet<u32>> = BTreeMap::new();
    let mut def_locs: BTreeMap<SsaKey, Vec<(usize, usize)>> = BTreeMap::new();
    let mut def_sizes: BTreeMap<SsaKey, u16> = BTreeMap::new();
    let mut read_locs: BTreeMap<SsaKey, Vec<(usize, usize)>> = BTreeMap::new();
    let mut livein_reads: BTreeMap<(Space, u64), VarNode> = BTreeMap::new();

    for (bid, block) in func.blocks.iter().enumerate() {
        for (iidx, insn) in block.insns.iter().enumerate() {
            if insn.op == Op::Phi {
                continue;
            }
            for (idx, inp) in insn.inputs.iter().enumerate() {
                if inp.is_ssa_trackable()
                    && inp.space != Space::Temp
                    && !is_stack_addr_operand(insn, idx, inp)
                    && !is_special_reg(inp)
                {
                    base_versions
                        .entry(inp.base_key())
                        .or_default()
                        .insert(inp.version);
                    if inp.version > 0 {
                        read_locs.entry(ssa_key(inp)).or_default().push((bid, iidx));
                    } else if inp.space == Space::Register {
                        livein_reads
                            .entry(inp.base_key())
                            .and_modify(|cur| {
                                if inp.size > cur.size {
                                    cur.size = inp.size;
                                }
                            })
                            .or_insert_with(|| inp.clone());
                    }
                }
            }
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.space != Space::Temp
                && !is_special_reg(out)
            {
                base_versions
                    .entry(out.base_key())
                    .or_default()
                    .insert(out.version);
                if out.version > 0 {
                    let k = ssa_key(out);
                    def_locs.entry(k).or_default().push((bid, iidx));
                    def_sizes
                        .entry(k)
                        .and_modify(|sz| *sz = (*sz).max(out.size))
                        .or_insert(out.size);
                }
            }
        }
    }

    let mut preserve_defs: BTreeMap<SsaKey, VarNode> = BTreeMap::new();
    for (&k, reads) in &read_locs {
        let (space, offset, version) = k;
        let Some(versions) = base_versions.get(&(space, offset)) else {
            continue;
        };
        if versions.len() < 2 {
            continue;
        }
        let Some(defs_for_k) = def_locs.get(&k) else {
            continue;
        };
        let needs_save = if defs_for_k.len() != 1 {
            true
        } else {
            let (def_bid, def_idx) = defs_for_k[0];
            reads.iter().any(|&(r_bid, r_idx)| {
                if r_bid != def_bid || r_idx <= def_idx {
                    return true;
                }
                func.blocks[def_bid].insns[def_idx + 1..r_idx]
                    .iter()
                    .any(|mid| {
                        mid.output.as_ref().is_some_and(|mo| {
                            mo.space == space && mo.offset == offset && mo.version != version
                        })
                    })
            })
        };
        if needs_save {
            let sz = def_sizes.get(&k).copied().unwrap_or(8);
            preserve_defs.insert(k, alloc_synth_reg(sz));
        }
    }

    let mut preserve_liveins: BTreeMap<(Space, u64), (VarNode, VarNode)> = BTreeMap::new();
    for (base_key, reg_node) in livein_reads {
        if base_versions
            .get(&base_key)
            .is_some_and(|vers| vers.iter().any(|&v| v > 0))
        {
            preserve_liveins.insert(base_key, (alloc_synth_reg(reg_node.size), reg_node));
        }
    }

    if preserve_defs.is_empty() && preserve_liveins.is_empty() {
        return;
    }

    // Rewrite inputs on existing instructions first.
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            if insn.op == Op::Phi {
                continue;
            }
            for idx in 0..insn.inputs.len() {
                if is_stack_addr_operand(insn, idx, &insn.inputs[idx]) {
                    continue;
                }
                let inp = &mut insn.inputs[idx];
                if !inp.is_ssa_trackable() || inp.space == Space::Temp || is_special_reg(inp) {
                    continue;
                }
                if inp.version > 0 {
                    if let Some(tmp) = preserve_defs.get(&ssa_key(inp)) {
                        let sz = inp.size;
                        *inp = tmp.clone();
                        inp.size = sz;
                    }
                } else if inp.space == Space::Register
                    && let Some((tmp, _)) = preserve_liveins.get(&inp.base_key())
                {
                    let sz = inp.size;
                    *inp = tmp.clone();
                    inp.size = sz;
                }
            }
        }
    }

    // Materialize saves right after clobbered definitions.
    if !preserve_defs.is_empty() {
        for block in &mut func.blocks {
            let old = std::mem::take(&mut block.insns);
            let mut new_insns = Vec::with_capacity(old.len());
            for insn in old {
                let save_insn = if let Some(out) = &insn.output
                    && out.version > 0
                    && let Some(tmp) = preserve_defs.get(&ssa_key(out))
                {
                    Some(ZirInsn {
                        address: insn.address,
                        op: Op::Copy,
                        output: Some(tmp.clone()),
                        inputs: vec![out.clone()],
                        note: Some("ssa_deconstruct_save".into()),
                    })
                } else {
                    None
                };
                new_insns.push(insn);
                if let Some(s) = save_insn {
                    new_insns.push(s);
                }
            }
            block.insns = new_insns;
        }
    }

    // Snapshot clobbered live-in architectural registers at function entry.
    if !preserve_liveins.is_empty()
        && let Some(entry_blk) = func.blocks.get_mut(func.entry)
    {
        let entry_addr = entry_blk.start_address;
        let insert_at = entry_blk
            .insns
            .iter()
            .position(|i| i.op != Op::Phi)
            .unwrap_or(entry_blk.insns.len());
        let copies: Vec<ZirInsn> = preserve_liveins
            .into_values()
            .map(|(tmp, reg)| ZirInsn {
                address: entry_addr,
                op: Op::Copy,
                output: Some(tmp),
                inputs: vec![reg],
                note: Some("ssa_deconstruct_livein".into()),
            })
            .collect();
        entry_blk.insns.splice(insert_at..insert_at, copies);
    }
}

fn rebuild_clean_ssa(func: &mut ZirFunction) {
    if func.is_ssa {
        eliminate_phis(func);
    }
    compact_unreachable_blocks(func);

    // Ensure every defined Temp has a globally unique Temp ID before resetting SSA versions
    let mut next_temp = 0x5000_0000_u64;
    for block in &func.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Temp {
                    next_temp = next_temp.max(node.offset.saturating_add(1));
                }
            }
        }
    }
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
    preserve_clobbered_ssa_versions(func);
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

/// Sound intra-function Mem2Reg for non-escaping callee local stack slots (`Space::Stack`, `off < 0` signed).
/// Promotes stack-spilled `-O0` CFF state variables and opaque-predicate temporaries into SSA registers.
/// Safely forward same-block stack-spilled values (`Store(Stack(off), v)` -> `Load(Stack(off))`)
/// when no intervening `Call`/`CallInd` or non-`Stack` `Store` could alias the slot.
/// Helps expose compiler-spilled MBA expressions even when another slot escapes via `addr_of`.
fn forward_intra_block_stack_slots(func: &mut ZirFunction) -> bool {
    let mut changed = false;
    for block in &mut func.blocks {
        let mut live: BTreeMap<u64, (VarNode, u16)> = BTreeMap::new();
        for insn in &mut block.insns {
            match insn.op {
                Op::Call | Op::CallInd => {
                    live.clear();
                }
                Op::Store => {
                    if let (Some(addr), Some(val)) = (insn.inputs.first(), insn.inputs.get(1)) {
                        if addr.space == Space::Stack {
                            let off = addr.offset;
                            let sz = val.size;
                            // Invalidate any overlapping slot.
                            live.retain(|&k, &mut (_, ksz)| {
                                let k_end = k.wrapping_add(u64::from(ksz));
                                let end = off.wrapping_add(u64::from(sz));
                                k_end <= off || end <= k
                            });
                            live.insert(off, (val.clone(), sz));
                        } else {
                            // Unknown pointer store may alias any stack slot.
                            live.clear();
                        }
                    }
                }
                Op::Load => {
                    if let (Some(addr), Some(out)) = (insn.inputs.first(), insn.output.as_ref())
                        && addr.space == Space::Stack
                        && let Some((val, sz)) = live.get(&addr.offset)
                        && *sz == out.size
                    {
                        insn.op = Op::Copy;
                        insn.inputs = vec![val.clone()];
                        insn.note = Some("stack_slot_fwd".into());
                        changed = true;
                    }
                }
                _ => {}
            }
        }
    }
    changed
}

fn promote_local_stack_slots(func: &mut ZirFunction) -> bool {
    let mut stack_accesses: BTreeMap<u64, BTreeSet<u16>> = BTreeMap::new();
    let mut escaped_slots: BTreeSet<u64> = BTreeSet::new();
    let mut has_escaping_stack_addr = false;
    let mut has_any_stack_load_or_store = false;

    for block in &func.blocks {
        for insn in &block.insns {
            if insn.note.as_deref() == Some("addr_of")
                && insn.inputs.iter().any(|n| n.space == Space::Stack)
            {
                has_escaping_stack_addr = true;
            }
            match insn.op {
                Op::Load => {
                    if let Some(addr) = insn.inputs.first()
                        && addr.space == Space::Stack
                    {
                        has_any_stack_load_or_store = true;
                        if let Some(out) = &insn.output {
                            stack_accesses
                                .entry(addr.offset)
                                .or_default()
                                .insert(out.size);
                        }
                    }
                    for inp in insn.inputs.iter().skip(1) {
                        if inp.space == Space::Stack {
                            escaped_slots.insert(inp.offset);
                            has_escaping_stack_addr = true;
                        }
                    }
                    if let Some(out) = &insn.output
                        && out.space == Space::Stack
                    {
                        escaped_slots.insert(out.offset);
                    }
                }
                Op::Store => {
                    if let (Some(addr), Some(val)) = (insn.inputs.first(), insn.inputs.get(1)) {
                        if addr.space == Space::Stack {
                            has_any_stack_load_or_store = true;
                            stack_accesses
                                .entry(addr.offset)
                                .or_default()
                                .insert(val.size);
                        }
                        if val.space == Space::Stack {
                            escaped_slots.insert(val.offset);
                            has_escaping_stack_addr = true;
                        }
                    }
                    if let Some(out) = &insn.output
                        && out.space == Space::Stack
                    {
                        escaped_slots.insert(out.offset);
                    }
                }
                _ => {
                    for node in insn.inputs.iter().chain(insn.output.iter()) {
                        if node.space == Space::Stack {
                            escaped_slots.insert(node.offset);
                            has_escaping_stack_addr = true;
                        }
                    }
                }
            }
        }
    }

    if !has_any_stack_load_or_store || has_escaping_stack_addr || stack_accesses.is_empty() {
        return false;
    }

    // Collect intervals for all stack slots to guard against partial sub-slot overlap aliasing.
    let all_intervals: Vec<(i64, i64, u64)> = stack_accesses
        .iter()
        .filter_map(|(&off, sizes)| {
            let max_sz = sizes.iter().copied().max().unwrap_or(0) as i64;
            let start = off as i64;
            Some((start, start.checked_add(max_sz)?, off))
        })
        .collect();

    let mut promotable: BTreeMap<u64, u16> = BTreeMap::new();
    for (&off, sizes) in &stack_accesses {
        let off_signed = off as i64;
        // Strictly local callee stack frame slots (< 0 relative to entry SP) and uniform single access width
        if off_signed >= 0 || escaped_slots.contains(&off) || sizes.len() != 1 {
            continue;
        }
        let sz = *sizes.iter().next().expect("size");
        if !matches!(sz, 1 | 2 | 4 | 8) {
            continue;
        }
        let Some(end_signed) = off_signed.checked_add(i64::from(sz)) else {
            continue;
        };
        let overlaps_other = all_intervals
            .iter()
            .any(|&(s, e, other_off)| other_off != off && s < end_signed && off_signed < e);
        if overlaps_other {
            continue;
        }
        promotable.insert(off, sz);
    }

    if promotable.is_empty() {
        return false;
    }

    if func.is_ssa {
        eliminate_phis(func);
        func.is_ssa = false;
    }

    // Rename existing Space::Temp occurrences unambiguously and map each promoted slot to ONE shared Temp ID.
    let mut next_temp = 0x6000_0000_u64;
    let mut temp_remap: BTreeMap<SsaKey, u64> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Temp {
                    next_temp = next_temp.max(node.offset.saturating_add(1));
                }
            }
        }
    }
    for block in &func.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.space == Space::Temp
                && out.version != 0
            {
                temp_remap.entry(ssa_key(out)).or_insert_with(|| {
                    let id = next_temp;
                    next_temp += 1;
                    id
                });
            }
        }
    }

    let mut slot_to_temp: BTreeMap<u64, VarNode> = BTreeMap::new();
    for (&off, &sz) in &promotable {
        slot_to_temp.insert(off, VarNode::stack(off as i64, sz));
    }

    preserve_clobbered_ssa_versions(func);

    let mut changed = false;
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
            match insn.op {
                Op::Store if insn.inputs.len() >= 2 && insn.inputs[0].space == Space::Stack => {
                    if let Some(slot_var) = slot_to_temp.get(&insn.inputs[0].offset) {
                        let val = insn.inputs[1].clone();
                        insn.op = Op::Copy;
                        insn.output = Some(slot_var.clone());
                        insn.inputs = vec![val];
                        changed = true;
                    }
                }
                Op::Load if !insn.inputs.is_empty() && insn.inputs[0].space == Space::Stack => {
                    if let Some(slot_var) = slot_to_temp.get(&insn.inputs[0].offset) {
                        insn.op = Op::Copy;
                        insn.inputs = vec![slot_var.clone()];
                        changed = true;
                    }
                }
                _ => {}
            }
        }
    }

    if changed {
        rebuild_predecessors(func);
        func.is_ssa = false;
        to_ssa(func);
        optimize(func);
    }
    changed
}

// ============================================================================
// Pass 1: Proof-Checked Opaque Predicate Pruning (BCF)
// ============================================================================

struct DagLifter<'a> {
    defs: &'a BTreeMap<SsaKey, &'a ZirInsn>,
    stack_vars: BTreeMap<u64, BvExpr>,
    vars: BTreeMap<SsaKey, usize>,
    next_var_id: usize,
}

impl<'a> DagLifter<'a> {
    fn new(defs: &'a BTreeMap<SsaKey, &'a ZirInsn>) -> Self {
        Self {
            defs,
            stack_vars: BTreeMap::new(),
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
            (Op::Load, [addr]) if addr.space == Space::Stack => {
                if let Some(expr) = self.stack_vars.get(&addr.offset) {
                    if expr.width() == w {
                        expr.clone()
                    } else if expr.width() < w {
                        BvExpr::ZExt {
                            expr: Box::new(expr.clone()),
                            to_width: w,
                        }
                    } else {
                        BvExpr::Trunc {
                            expr: Box::new(expr.clone()),
                            to_width: w,
                        }
                    }
                } else {
                    self.var_for(node, w)
                }
            }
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
    deadline: Option<Instant>,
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
    let mut select_rewrites: Vec<(usize, usize, VarNode)> = Vec::new(); // (block_id, insn_idx, surviving_val)
    for bid in 0..func.blocks.len() {
        if deadline.is_some_and(|d| Instant::now() >= d) {
            break;
        }
        if dom.idom.get(bid).copied().flatten().is_none() {
            continue;
        }
        let block = &func.blocks[bid];

        let mut lifter = DagLifter::new(&defs);
        for insn in &block.insns {
            match insn.op {
                Op::Store if insn.inputs.len() >= 2 && insn.inputs[0].space == Space::Stack => {
                    let w = (insn.inputs[1].size.clamp(1, 8) as u8) * 8;
                    let val_expr = lifter.lift_expr(&insn.inputs[1], w, 0);
                    lifter.stack_vars.insert(insn.inputs[0].offset, val_expr);
                }
                Op::Store | Op::Call | Op::CallInd => {
                    lifter.stack_vars.clear();
                }
                _ => {}
            }
        }

        // Gather dominating path assumptions once per block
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

        // Also fold opaque Op::Select (arm64 csel / x86 cmov) used by `-O2` BCF passes
        for (iidx, insn) in block.insns.iter().enumerate() {
            if insn.op == Op::Select
                && insn.inputs.len() >= 3
                && let Some(sel_pred) = lifter.lift_pred(&insn.inputs[0], 0)
            {
                let outcome = prove_predicate(&sel_pred, &assumptions, solver_cfg);
                match outcome.result {
                    ProofResult::ProvenTrue => {
                        select_rewrites.push((bid, iidx, insn.inputs[1].clone()));
                    }
                    ProofResult::ProvenFalse => {
                        select_rewrites.push((bid, iidx, insn.inputs[2].clone()));
                    }
                    ProofResult::Unknown => {}
                }
            }
        }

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
        let Some(pred) = lifter.lift_pred(&last.inputs[0], 0) else {
            report.proofs_inconclusive_preserved += 1;
            continue;
        };

        let outcome = prove_predicate(&pred, &assumptions, solver_cfg);
        match outcome.result {
            ProofResult::ProvenTrue => rewrites.push((bid, taken)),
            ProofResult::ProvenFalse => rewrites.push((bid, fallthrough)),
            ProofResult::Unknown => {
                report.proofs_inconclusive_preserved += 1;
            }
        }
    }

    if rewrites.is_empty() && select_rewrites.is_empty() {
        return false;
    }

    let select_changed = !select_rewrites.is_empty();
    for (bid, iidx, chosen_val) in select_rewrites {
        if let Some(insn) = func.blocks[bid].insns.get_mut(iidx) {
            insn.op = Op::Copy;
            insn.inputs = vec![chosen_val];
            insn.note = Some("opaque_select_pruned".into());
            report.opaque_branches_pruned += 1;
        }
    }

    let had_branch_rewrites = !rewrites.is_empty();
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
    if had_branch_rewrites {
        rebuild_predecessors(func);
        report.unreachable_blocks_removed += compact_unreachable_blocks(func);
    }
    had_branch_rewrites || select_changed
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
    let mut use_blocks: BTreeMap<SsaKey, BTreeSet<usize>> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.version != 0 && inp.is_ssa_trackable() {
                    use_blocks.entry(ssa_key(inp)).or_default().insert(block.id);
                }
            }
        }
    }

    // Candidate dispatcher headers: blocks with >= 2 predecessors where at least one predecessor
    // is dominated by the candidate (loop header). Skip pure loop-latch/rejoin blocks whose
    // single successor strictly dominates them (those feed into the real dispatcher header).
    let mut candidates: Vec<usize> = (0..func.blocks.len())
        .filter(|&bid| {
            let b = &func.blocks[bid];
            let is_latch_to_dominating_header = b.successors.len() == 1
                && b.successors[0] != bid
                && dom.dominates(b.successors[0], bid)
                && b.insns.iter().all(|i| {
                    matches!(
                        i.op,
                        Op::Phi | Op::Nop | Op::Copy | Op::ZExt | Op::Trunc | Op::Branch
                    )
                });
            !is_latch_to_dominating_header
                && b.predecessors.len() >= 2
                && b.predecessors.iter().any(|&p| dom.dominates(bid, p))
        })
        .collect();
    // Deterministic order: non-entry first, largest fan-in first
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
            })
            .then_with(|| a.cmp(&b))
    });

    for disp_id in candidates {
        if let Some(plan) =
            try_build_unflatten_plan(func, &dom, &defs, &use_blocks, disp_id, read_ro_mem)
        {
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
    use_blocks: &BTreeMap<SsaKey, BTreeSet<usize>>,
    disp_id: usize,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<UnflattenPlan> {
    let disp = &func.blocks[disp_id];
    // Collect candidate state variables at `disp_id`:
    // 1. Any Phi node at `disp_id` (4 or 8 bytes) whose inputs come from constants or simple joins.
    // 2. Any Space::Stack Load in `disp_id`.
    let mut state_candidates: Vec<StateVarKind> = Vec::new();
    for want_reg in [true, false] {
        for insn in &disp.insns {
            if insn.op == Op::Phi
                && let Some(out) = &insn.output
                && matches!(out.size, 4 | 8)
                && (out.space != Space::Temp) == want_reg
            {
                state_candidates.push(StateVarKind::PhiVar {
                    key: out.base_key(),
                    phi_out: out.clone(),
                });
            }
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
        if let Some(plan) =
            attempt_with_state_var(func, dom, defs, use_blocks, disp_id, state_var, read_ro_mem)
        {
            return Some(plan);
        }
    }
    None
}

fn backbone_has_live_out(
    func: &ZirFunction,
    backbone_blocks: &BTreeSet<usize>,
    rejoin_block: Option<usize>,
    disp_id: usize,
    use_blocks: &BTreeMap<SsaKey, BTreeSet<usize>>,
) -> bool {
    for &bid in backbone_blocks {
        let Some(block) = func.blocks.get(bid) else {
            continue;
        };
        let is_rejoin_copy_bridge = Some(bid) == rejoin_block && block.successors == [disp_id];
        for insn in &block.insns {
            if insn.op == Op::Phi {
                continue;
            }
            if is_rejoin_copy_bridge && matches!(insn.op, Op::Copy | Op::ZExt | Op::Trunc) {
                continue;
            }
            let Some(out) = insn.output.as_ref() else {
                continue;
            };
            if out.version == 0 || !out.is_ssa_trackable() {
                continue;
            }
            let is_flag = out.space == Space::Register
                && out
                    .name
                    .as_deref()
                    .is_some_and(|n| matches!(n, "nzcv" | "eflags" | "rflags" | "flags"));
            if is_flag {
                continue;
            }
            if let Some(users) = use_blocks.get(&ssa_key(out))
                && users.iter().any(|u| !backbone_blocks.contains(u))
            {
                return true;
            }
        }
    }
    false
}

fn attempt_with_state_var(
    func: &ZirFunction,
    dom: &DomTree,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    use_blocks: &BTreeMap<SsaKey, BTreeSet<usize>>,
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
        // Guard: do not misclassify a case-merge block whose edge into `disp_id` already sets a direct state.
        let pred_already_has_direct_state = match &state_var {
            StateVarKind::PhiVar { key, .. } => find_phi_input(&func.blocks[disp_id], *key, pred)
                .is_some_and(|inp| resolve_varnode_to_state(inp, defs).is_some()),
            StateVarKind::StackSlot { .. } => false,
        };
        let is_pure_rejoin = pred != disp_id
            && !pred_already_has_direct_state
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
        } else if (via_rejoin || dom.dominates(disp_id, fid))
            && func.blocks[fid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::CBranch)
        {
            // Dispatcher default-cascade block ending in CBranch jumping into rejoin/disp on dead default path
            transitions.push((fid, via_rejoin, None));
        } else if dom.dominates(disp_id, fid)
            && func.blocks[fid]
                .insns
                .iter()
                .all(|i| matches!(i.op, Op::Nop | Op::Branch))
            && func.blocks[fid]
                .predecessors
                .iter()
                .all(|&p| dom.dominates(disp_id, p))
        {
            // Dead sw.default trampoline block forwarding back to rejoin_block or disp_id
            transitions.push((fid, via_rejoin, None));
        } else {
            all_static = false;
            break;
        }
    }

    if !all_static {
        return attempt_relative_encoded_cff(
            func,
            dom,
            defs,
            use_blocks,
            disp_id,
            rejoin_block,
            rejoin_is_latch,
            &feeder_blocks,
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
            use_blocks,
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
                use_blocks,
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

    if (resolved_disp.is_empty() && resolved_rejoin.is_empty())
        || backbone_has_live_out(func, &backbone_blocks, rejoin_block, disp_id, use_blocks)
    {
        return None;
    }
    let mut rewires = Vec::new();
    for (fid, via_rejoin, trans_opt) in transitions {
        let is_dead_default_trampoline = trans_opt.is_none()
            && dom.dominates(disp_id, fid)
            && func.blocks[fid]
                .insns
                .iter()
                .all(|i| matches!(i.op, Op::Nop | Op::Branch))
            && func.blocks[fid]
                .predecessors
                .iter()
                .all(|&p| dom.dominates(disp_id, p));
        if backbone_blocks.contains(&fid) || is_dead_default_trampoline {
            if is_dead_default_trampoline
                || func.blocks[fid]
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
    use_blocks: &BTreeMap<SsaKey, BTreeSet<usize>>,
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
        // does not jump back to `disp_id` / `rejoin_block`, does not assign architectural
        // non-scratch registers or non-state stack slots, and all its inputs evaluate.
        if !dom.dominates(disp_id, cur)
            || !is_pure_dispatcher_block(
                func,
                dom,
                use_blocks,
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

#[allow(clippy::too_many_arguments)]
fn is_pure_dispatcher_block(
    func: &ZirFunction,
    dom: &DomTree,
    use_blocks: &BTreeMap<SsaKey, BTreeSet<usize>>,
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
        Op::Call | Op::CallInd | Op::Return | Op::Unimplemented | Op::Opaque => true,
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
    let is_cascade_cond_block = block
        .insns
        .last()
        .is_some_and(|i| matches!(i.op, Op::CBranch | Op::BranchInd));
    // Check that it ends in a branch and doesn't assign non-dispatcher architectural registers or local stack slots
    let writes_non_disp_reg = block.insns.iter().any(|i| {
        if matches!(
            i.op,
            Op::Phi | Op::Nop | Op::Arm64Flags(_) | Op::X86Flags(_)
        ) {
            return false;
        }
        if let Some(out) = &i.output
            && matches!(out.space, Space::Register | Space::Stack)
        {
            let is_state_reg = match state_var {
                StateVarKind::PhiVar { key, .. } => out.base_key() == *key,
                _ => false,
            };
            let is_flag_reg = out.space == Space::Register
                && out
                    .name
                    .as_deref()
                    .is_some_and(|n| matches!(n, "nzcv" | "eflags" | "rflags" | "flags"));
            if is_state_reg || is_flag_reg || env.contains_key(&ssa_key(out)) {
                return false;
            }
            // Reject any Space::Stack write outside state_var (real case body writing a local slot).
            if out.space == Space::Stack {
                return true;
            }
            // In `-O0` switch cascades, each compare block reloads/compares in scratch registers
            // (`w8`, `w9`, ...). Allow Register writes on CBranch/BranchInd blocks ONLY when all
            // SSA uses stay inside `block.id` or side-effect-free dispatch cascade blocks dominated by `disp_id`.
            if is_cascade_cond_block && out.version != 0 {
                let scratch_only = use_blocks.get(&ssa_key(out)).is_none_or(|users| {
                    users.iter().all(|&u| {
                        u == block.id
                            || (u != disp_id
                                && dom.dominates(disp_id, u)
                                && func.blocks.get(u).is_some_and(|ub| {
                                    ub.insns.last().is_some_and(|l| {
                                        matches!(l.op, Op::CBranch | Op::BranchInd)
                                    }) && !ub.insns.iter().any(|ins| {
                                        matches!(
                                            ins.op,
                                            Op::Call
                                                | Op::CallInd
                                                | Op::Return
                                                | Op::Store
                                                | Op::Unimplemented
                                                | Op::Opaque
                                        )
                                    })
                                }))
                    })
                });
                if scratch_only {
                    return false;
                }
            }
            return true;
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
    if depth >= 16 {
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
        (Op::Mul, [a, b]) => resolve_disp_const_ssa(a, defs, depth + 1)?
            .wrapping_mul(resolve_disp_const_ssa(b, defs, depth + 1)?),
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
        (Op::LShr, [a, b]) => {
            let sh = resolve_disp_const_ssa(b, defs, depth + 1)?;
            if sh >= 64 {
                0
            } else {
                resolve_disp_const_ssa(a, defs, depth + 1)? >> sh
            }
        }
        (Op::AShr, [a, b]) => {
            let sh = resolve_disp_const_ssa(b, defs, depth + 1)?;
            let src_bits = (a.size.clamp(1, 8) as u8) * 8;
            let av =
                crate::smt::sign_extend_u64(resolve_disp_const_ssa(a, defs, depth + 1)?, src_bits)
                    as i64;
            if sh >= 64 {
                (av >> 63) as u64
            } else {
                (av >> sh) as u64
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

    // Capture `backbone_block -> target_id` Phi edge copies BEFORE eliminating Phis,
    // so feeders rewired directly to `target_id` (bypassing dispatcher cascade blocks such as
    // `B_cmp -> exit`) still materialize the target block's incoming Phi values (e.g. return reg).
    let mut target_bb_copies: BTreeMap<usize, Vec<(VarNode, VarNode)>> = BTreeMap::new();
    let mut all_targets: BTreeSet<usize> = BTreeSet::new();
    for (_, _, _, map) in &plan.rewires {
        for &tid in map.values() {
            if !plan.backbone_blocks.contains(&tid) {
                all_targets.insert(tid);
            }
        }
    }
    for tid in all_targets {
        if let Some(tblock) = func.blocks.get(tid) {
            let mut copies: Vec<(VarNode, VarNode)> = Vec::new();
            for (pred_idx, &pred_id) in tblock.predecessors.iter().enumerate() {
                if !plan.backbone_blocks.contains(&pred_id) {
                    continue;
                }
                for insn in &tblock.insns {
                    if insn.op == Op::Phi
                        && let Some(dst) = &insn.output
                        && let Some(src) = insn.inputs.get(pred_idx)
                        && src != dst
                        && !copies.iter().any(|(d, _)| d.base_key() == dst.base_key())
                    {
                        copies.push((dst.clone(), src.clone()));
                    }
                }
            }
            if !copies.is_empty() {
                target_bb_copies.insert(tid, copies);
            }
        }
    }

    if func.is_ssa {
        eliminate_phis(func);
        func.is_ssa = false;
    }

    let emit_parallel_copies = |block: &mut ZirBlock,
                                copies: &[(VarNode, VarNode)],
                                base_temp: u64| {
        if copies.is_empty() {
            return;
        }
        let insert_pos = block
            .insns
            .iter()
            .rposition(|i| matches!(i.op, Op::Branch | Op::CBranch | Op::BranchInd | Op::Return))
            .unwrap_or(block.insns.len());
        let copy_addr = block
            .insns
            .get(insert_pos)
            .map_or(block.start_address, |i| i.address);
        let mut tmp_pairs: Vec<(VarNode, VarNode)> = Vec::with_capacity(copies.len());
        let mut stage1 = Vec::with_capacity(copies.len());
        let mut stage2 = Vec::with_capacity(copies.len());
        for (idx, (dst, src)) in copies.iter().enumerate() {
            let tmp = VarNode::temp(base_temp + idx as u64, dst.size.max(src.size));
            stage1.push(ZirInsn {
                address: copy_addr,
                op: Op::Copy,
                output: Some(tmp.clone()),
                inputs: vec![src.clone()],
                note: Some("cff_target_phi".into()),
            });
            tmp_pairs.push((dst.clone(), tmp));
        }
        for (dst, tmp) in tmp_pairs {
            stage2.push(ZirInsn {
                address: copy_addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![tmp],
                note: Some("cff_target_phi".into()),
            });
        }
        let tail = block.insns.split_off(insert_pos);
        block.insns.extend(stage1);
        block.insns.extend(stage2);
        block.insns.extend(tail);
    };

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
                    if let Some(copies) = target_bb_copies.get(&target_id) {
                        emit_parallel_copies(&mut func.blocks[fid], copies, 0x4E00_0000_u64);
                    }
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
                    if t_id == f_id {
                        if let Some(copies) = target_bb_copies.get(&t_id) {
                            emit_parallel_copies(block, copies, 0x4E00_0000_u64);
                        }
                        if has_branch_term {
                            let last = block.insns.last_mut().expect("terminator");
                            last.op = Op::Branch;
                            last.inputs = vec![VarNode::constant(t_addr, 8)];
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
                                inputs: vec![VarNode::constant(t_addr, 8)],
                                note: Some("cff_unflattened".into()),
                            });
                        }
                        block.successors = vec![t_id];
                        edges_recovered += 1;
                    } else {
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
    let mut table_updates: Vec<(usize, Vec<usize>, Option<u64>)> = Vec::new();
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
            continue;
        }
        if let Some(table_addrs) =
            resolve_indexed_jump_table(func, block.id, target_var, &defs, read_ro_mem)
        {
            let mut dsts: Vec<usize> = Vec::new();
            let mut valid = !table_addrs.is_empty();
            for taddr in &table_addrs {
                if let Some(&did) = addr_to_block.get(taddr) {
                    if !dsts.contains(&did) {
                        dsts.push(did);
                    }
                } else {
                    valid = false;
                    break;
                }
            }
            if valid && !dsts.is_empty() {
                let single_addr = (dsts.len() == 1).then_some(table_addrs[0]);
                table_updates.push((block.id, dsts, single_addr));
            }
        }
    }

    if updates.is_empty() && table_updates.is_empty() {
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
    for (bid, dsts, single_addr) in table_updates {
        if let Some(single) = single_addr {
            let old_succs = func.blocks[bid].successors.clone();
            if let Some(last) = func.blocks[bid].insns.last_mut() {
                last.op = Op::Branch;
                last.inputs = vec![VarNode::constant(single, 8)];
                last.note = Some("indirect_table_resolved".into());
            }
            func.blocks[bid].successors = dsts.clone();
            for old_succ in old_succs {
                if old_succ != dsts[0] {
                    remove_phi_predecessor(func, old_succ, bid);
                }
            }
            report.indirect_targets_resolved += 1;
        } else if dsts != func.blocks[bid].successors {
            report.indirect_targets_resolved += dsts.len();
            func.blocks[bid].successors = dsts;
        }
    }
    rebuild_predecessors(func);
    true
}

fn find_index_upper_bound(func: &ZirFunction, bid: usize, idx_key: SsaKey) -> Option<usize> {
    let mut blocks_to_check = vec![bid];
    blocks_to_check.extend(func.blocks[bid].predecessors.iter().copied());
    for check_id in blocks_to_check {
        let Some(blk) = func.blocks.get(check_id) else {
            continue;
        };
        for insn in &blk.insns {
            match (insn.op, insn.inputs.as_slice()) {
                (Op::ULt, [lhs, rhs])
                    if ssa_key(lhs) == idx_key && rhs.space == Space::Constant =>
                {
                    let n = rhs.offset as usize;
                    if (1..=32).contains(&n) {
                        return Some(n);
                    }
                }
                (Op::ULe, [lhs, rhs])
                    if ssa_key(lhs) == idx_key && rhs.space == Space::Constant =>
                {
                    let n = (rhs.offset as usize).saturating_add(1);
                    if (1..=32).contains(&n) {
                        return Some(n);
                    }
                }
                _ => {}
            }
        }
    }
    None
}

fn extract_table_load_pattern(
    node: &VarNode,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
    depth: usize,
) -> Option<(u64, u64, SsaKey, usize, bool)> {
    // Returns (add_base, table_base, idx_key, stride_bytes, signed_entry)
    if depth >= 12 {
        return None;
    }
    let insn = defs.get(&ssa_key(node)).copied()?;
    match (insn.op, insn.inputs.as_slice()) {
        (Op::Add, [a, b]) => {
            if let Some(c) = eval_const_addr_expr(a, defs, read_ro_mem, 0) {
                let (ab, tb, ik, st, se) =
                    extract_table_load_pattern(b, defs, read_ro_mem, depth + 1)?;
                return Some((ab.wrapping_add(c), tb, ik, st, se));
            }
            if let Some(c) = eval_const_addr_expr(b, defs, read_ro_mem, 0) {
                let (ab, tb, ik, st, se) =
                    extract_table_load_pattern(a, defs, read_ro_mem, depth + 1)?;
                return Some((ab.wrapping_add(c), tb, ik, st, se));
            }
            None
        }
        (Op::Copy | Op::ZExt | Op::Trunc, [a]) => {
            extract_table_load_pattern(a, defs, read_ro_mem, depth + 1)
        }
        (Op::SExt, [a]) => {
            let (ab, tb, ik, st, _) = extract_table_load_pattern(a, defs, read_ro_mem, depth + 1)?;
            Some((ab, tb, ik, st, true))
        }
        (Op::Load, [addr_node]) => {
            let addr_insn = defs.get(&ssa_key(addr_node)).copied()?;
            let (lhs, rhs) = match (addr_insn.op, addr_insn.inputs.as_slice()) {
                (Op::Add, [a, b]) => (a, b),
                _ => return None,
            };
            let (tb, scaled) = if let Some(c) = eval_const_addr_expr(lhs, defs, read_ro_mem, 0) {
                (c, rhs)
            } else {
                let c = eval_const_addr_expr(rhs, defs, read_ro_mem, 0)?;
                (c, lhs)
            };
            let (idx_node, stride) = if let Some(s_insn) = defs.get(&ssa_key(scaled)).copied() {
                match (s_insn.op, s_insn.inputs.as_slice()) {
                    (Op::Shl, [i, sh]) if sh.space == Space::Constant && sh.offset <= 3 => {
                        (i, 1usize << sh.offset)
                    }
                    (Op::Mul, [i, st]) if st.space == Space::Constant => {
                        (i, st.offset.clamp(1, 8) as usize)
                    }
                    (Op::Copy | Op::ZExt | Op::SExt, [i]) => {
                        (i, usize::from(node.size.clamp(1, 8)))
                    }
                    _ => (scaled, usize::from(node.size.clamp(1, 8))),
                }
            } else {
                (scaled, usize::from(node.size.clamp(1, 8)))
            };
            let entry_bytes = usize::from(node.size.clamp(1, 8));
            if stride != entry_bytes || !matches!(entry_bytes, 1 | 2 | 4 | 8) {
                return None;
            }
            Some((0, tb, ssa_key(idx_node), entry_bytes, false))
        }
        _ => None,
    }
}

fn resolve_indexed_jump_table(
    func: &ZirFunction,
    bid: usize,
    target_var: &VarNode,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<Vec<u64>> {
    let reader = read_ro_mem?;
    let (add_base, table_base, idx_key, stride, signed_entry) =
        extract_table_load_pattern(target_var, defs, read_ro_mem, 0)?;
    let bound = find_index_upper_bound(func, bid, idx_key)?;
    let mut out = Vec::with_capacity(bound);
    for i in 0..bound {
        let addr = table_base.wrapping_add((i * stride) as u64);
        let bytes = reader(addr, stride)?;
        let raw = read_le_uint(&bytes);
        let val = if signed_entry {
            crate::smt::sign_extend_u64(raw, (stride * 8) as u8)
        } else {
            raw
        };
        out.push(add_base.wrapping_add(val));
    }
    Some(out)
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

/// Unified Worklist BFS CFF unflatten solver for XOR-, additive-, and MBA-encoded relative
/// state variables — supports both regular dispatchers AND loop-rotated latch dispatchers (`rejoin_is_latch`).
#[allow(clippy::too_many_arguments)]
fn attempt_relative_encoded_cff(
    func: &ZirFunction,
    dom: &DomTree,
    defs: &BTreeMap<SsaKey, &ZirInsn>,
    use_blocks: &BTreeMap<SsaKey, BTreeSet<usize>>,
    disp_id: usize,
    rejoin_block: Option<usize>,
    rejoin_is_latch: bool,
    feeder_blocks: &[(usize, bool)],
    state_var: &StateVarKind,
    read_ro_mem: Option<&dyn Fn(u64, usize) -> Option<Vec<u8>>>,
) -> Option<UnflattenPlan> {
    let mut backbone_blocks = BTreeSet::new();
    backbone_blocks.insert(disp_id);
    if let Some(r) = rejoin_block {
        backbone_blocks.insert(r);
    }

    // Separate entry (non-loop) feeders and evaluate their initial outgoing states
    // Worklist entries: (eval_via_latch, state_value)
    let mut worklist: VecDeque<(bool, u64)> = VecDeque::new();
    let mut resolved_disp: BTreeMap<u64, usize> = BTreeMap::new();
    let mut resolved_rejoin: BTreeMap<u64, usize> = BTreeMap::new();
    let mut feeder_transitions: BTreeMap<usize, Vec<(u64, StateExitTransition)>> = BTreeMap::new();
    let mut skipped_cascade_feeders: BTreeSet<usize> = BTreeSet::new();

    for &(fid, via_rejoin) in feeder_blocks {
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
            let via_latch = via_rejoin && rejoin_is_latch;
            match trans {
                StateExitTransition::Direct(sv) => worklist.push_back((via_latch, sv)),
                StateExitTransition::CondSelect {
                    true_state,
                    false_state,
                    ..
                } => {
                    worklist.push_back((via_latch, true_state));
                    worklist.push_back((via_latch, false_state));
                }
            }
        } else if via_rejoin
            && func.blocks[fid]
                .insns
                .last()
                .is_some_and(|i| i.op == Op::CBranch)
        {
            skipped_cascade_feeders.insert(fid);
        }
    }
    if worklist.is_empty() {
        return None;
    }

    let mut visited_states: BTreeSet<(bool, u64)> = BTreeSet::new();
    let mut steps = 0usize;

    while let Some((via_latch, sv)) = worklist.pop_front() {
        if !visited_states.insert((via_latch, sv)) {
            continue;
        }
        steps += 1;
        if steps > 96 {
            return None;
        }
        let eval_start = if via_latch {
            rejoin_block.unwrap_or(disp_id)
        } else {
            disp_id
        };
        let (target_id, visited_bb) = evaluate_dispatcher(
            func,
            dom,
            defs,
            use_blocks,
            disp_id,
            eval_start,
            rejoin_block,
            state_var,
            sv,
            read_ro_mem,
        )?;
        if target_id == disp_id || Some(target_id) == rejoin_block {
            return None;
        }
        backbone_blocks.extend(visited_bb);
        if via_latch {
            resolved_rejoin.insert(sv, target_id);
        } else {
            resolved_disp.insert(sv, target_id);
        }

        // Locate returning feeder blocks dominated by `target_id`
        let candidate_feeders: Vec<(usize, bool)> = feeder_blocks
            .iter()
            .copied()
            .filter(|&(fid, _)| {
                !skipped_cascade_feeders.contains(&fid)
                    && dom.dominates(disp_id, fid)
                    && (fid == target_id
                        || (dom.dominates(target_id, fid) && func.blocks[fid].start_address != 0))
            })
            .collect();

        for (fid, f_via_rejoin) in candidate_feeders {
            if !dom.dominates(target_id, fid) && fid != target_id {
                continue;
            }
            let Some(raw_node) =
                find_raw_state_update_node(func, disp_id, rejoin_block, fid, defs, state_var)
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
            let next_via_latch = f_via_rejoin && rejoin_is_latch;
            match trans {
                StateExitTransition::Direct(nsv) => worklist.push_back((next_via_latch, nsv)),
                StateExitTransition::CondSelect {
                    true_state,
                    false_state,
                    ..
                } => {
                    worklist.push_back((next_via_latch, true_state));
                    worklist.push_back((next_via_latch, false_state));
                }
            }
        }
    }

    if (resolved_disp.is_empty() && resolved_rejoin.is_empty())
        || feeder_transitions.is_empty()
        || backbone_has_live_out(func, &backbone_blocks, rejoin_block, disp_id, use_blocks)
    {
        return None;
    }

    let mut rewires = Vec::new();
    for &(fid, via_rejoin) in feeder_blocks {
        if skipped_cascade_feeders.contains(&fid) {
            continue;
        }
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
        let via_latch = via_rejoin && rejoin_is_latch;
        let map = if via_latch {
            &resolved_rejoin
        } else {
            &resolved_disp
        };
        let list = feeder_transitions.get(&fid)?;
        let (_, first_trans) = &list[0];
        let same_targets = list.iter().all(|(_, tr)| match (first_trans, tr) {
            (StateExitTransition::Direct(a), StateExitTransition::Direct(b)) => {
                map.get(a).is_some() && map.get(a) == map.get(b)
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
                    && map.get(ta).is_some()
                    && map.get(fa).is_some()
                    && map.get(ta) == map.get(tb)
                    && map.get(fa) == map.get(fb)
            }
            _ => false,
        });
        if !same_targets {
            return None;
        }
        rewires.push((fid, via_rejoin, first_trans.clone(), map.clone()));
    }

    let mut resolved_targets = resolved_disp;
    resolved_targets.extend(resolved_rejoin);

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
    defs: &BTreeMap<SsaKey, &'a ZirInsn>,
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
                if target_block != r {
                    return None;
                }
                let disp_in = find_phi_input(&func.blocks[disp_id], *key, r)?;
                if let Some(via_phi) =
                    find_phi_input(&func.blocks[r], disp_in.base_key(), feeder_id)
                {
                    return Some(via_phi);
                }
                if let Some(def_insn) = defs.get(&ssa_key(disp_in)).copied()
                    && matches!(def_insn.op, Op::Copy | Op::ZExt | Op::Trunc)
                    && let Some(src) = def_insn.inputs.first()
                    && let Some(via_copy) =
                        find_phi_input(&func.blocks[r], src.base_key(), feeder_id)
                {
                    return Some(via_copy);
                }
                (disp_in.base_key() == *key).then_some(disp_in)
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
        StateVarKind::PhiVar { key, phi_out } => {
            env.insert(ssa_key(phi_out), incoming_state);
            for insn in &func.blocks[case_block_id].insns {
                if insn.op == Op::Phi
                    && let Some(out) = &insn.output
                    && out.base_key() == *key
                {
                    env.insert(ssa_key(out), incoming_state);
                }
            }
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

    // Walk short linear path from case_block_id to feeder_block_id (or evaluate case then feeder)
    let mut path_blocks = vec![case_block_id];
    let mut cur = case_block_id;
    for _ in 0..4 {
        if cur == feeder_block_id {
            break;
        }
        if func.blocks[cur].successors.len() == 1 {
            let next = func.blocks[cur].successors[0];
            if !path_blocks.contains(&next) {
                path_blocks.push(next);
                cur = next;
                continue;
            }
        }
        break;
    }
    if cur != feeder_block_id && !path_blocks.contains(&feeder_block_id) {
        path_blocks.push(feeder_block_id);
    }

    for bid in path_blocks {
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

/// Lower an SSA `ZirFunction` cleanly back to non-SSA form for interprocedural fusion/inlining.
pub fn lower_ssa_for_fusion(func: &mut ZirFunction) {
    if func.blocks.is_empty() {
        func.is_ssa = false;
        return;
    }
    if func.is_ssa {
        crate::ssa::eliminate_phis(func);
    }
    let mut next_temp = 1u64;
    for block in &func.blocks {
        for insn in &block.insns {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Temp {
                    next_temp = next_temp.max(node.offset.saturating_add(1));
                }
            }
        }
    }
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
    preserve_clobbered_ssa_versions(func);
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
}

fn is_sp_reg_name(name: &str) -> bool {
    matches!(name.to_ascii_lowercase().as_str(), "sp" | "rsp" | "esp")
}

fn arch_ret_reg_name(arch: zeus_core::arch::Architecture) -> &'static str {
    match arch {
        zeus_core::arch::Architecture::Arm64 => "x0",
        zeus_core::arch::Architecture::X86_64 => "rax",
        zeus_core::arch::Architecture::X86 => "eax",
        zeus_core::arch::Architecture::RiscV32 | zeus_core::arch::Architecture::RiscV64 => "a0",
        _ => "r0",
    }
}

/// Eliminate mutated VM handler junk: self-canceling arithmetic/bitwise pairs,
/// no-op stack-pointer push/pop/adjustments, dead local stack-slot stores, and
/// unreachable pure computations via backward slicing from observable side effects.
pub fn eliminate_mutated_handler_junk(func: &mut ZirFunction) -> usize {
    if func.blocks.is_empty() {
        return 0;
    }
    let mut eliminated = 0usize;

    // 1. Cancel inverse unary/binary SSA chains: `(x ^ k) ^ k`, `(x + c) - c`, `(x - c) + c`, `~~x`, `--x`
    if func.is_ssa {
        let mut ssa_defs: BTreeMap<SsaKey, ZirInsn> = BTreeMap::new();
        for block in &func.blocks {
            for insn in &block.insns {
                if let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                {
                    ssa_defs.insert(ssa_key(out), insn.clone());
                }
            }
        }
        for block in &mut func.blocks {
            for insn in &mut block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                match (insn.op, insn.inputs.as_slice()) {
                    (Op::Xor | Op::Add | Op::Sub | Op::Or, [a, b])
                        if b.space == Space::Constant && b.offset == 0 && a.size == out.size =>
                    {
                        insn.op = Op::Copy;
                        insn.inputs = vec![a.clone()];
                        eliminated += 1;
                    }
                    (Op::Xor, [a, b]) if b.space == Space::Constant => {
                        if let Some(prev) = ssa_defs.get(&ssa_key(a))
                            && prev.op == Op::Xor
                            && prev.inputs.len() == 2
                            && prev.inputs[1].space == Space::Constant
                            && prev.inputs[1].offset == b.offset
                            && prev.inputs[0].size == out.size
                        {
                            insn.op = Op::Copy;
                            insn.inputs = vec![prev.inputs[0].clone()];
                            eliminated += 1;
                        }
                    }
                    (Op::Sub, [a, b]) if b.space == Space::Constant => {
                        if let Some(prev) = ssa_defs.get(&ssa_key(a))
                            && prev.op == Op::Add
                            && prev.inputs.len() == 2
                            && prev.inputs[1].space == Space::Constant
                            && prev.inputs[1].offset == b.offset
                            && prev.inputs[0].size == out.size
                        {
                            insn.op = Op::Copy;
                            insn.inputs = vec![prev.inputs[0].clone()];
                            eliminated += 1;
                        }
                    }
                    (Op::Add, [a, b]) if b.space == Space::Constant => {
                        if let Some(prev) = ssa_defs.get(&ssa_key(a))
                            && prev.op == Op::Sub
                            && prev.inputs.len() == 2
                            && prev.inputs[1].space == Space::Constant
                            && prev.inputs[1].offset == b.offset
                            && prev.inputs[0].size == out.size
                        {
                            insn.op = Op::Copy;
                            insn.inputs = vec![prev.inputs[0].clone()];
                            eliminated += 1;
                        }
                    }
                    (Op::Not, [a]) => {
                        if let Some(prev) = ssa_defs.get(&ssa_key(a))
                            && prev.op == Op::Not
                            && prev.inputs.len() == 1
                            && prev.inputs[0].size == out.size
                        {
                            insn.op = Op::Copy;
                            insn.inputs = vec![prev.inputs[0].clone()];
                            eliminated += 1;
                        }
                    }
                    (Op::Neg, [a]) => {
                        if let Some(prev) = ssa_defs.get(&ssa_key(a))
                            && prev.op == Op::Neg
                            && prev.inputs.len() == 1
                            && prev.inputs[0].size == out.size
                        {
                            insn.op = Op::Copy;
                            insn.inputs = vec![prev.inputs[0].clone()];
                            eliminated += 1;
                        }
                    }
                    _ => {}
                }
            }
        }
    }

    // 2. Eliminate paired no-op SP adjustments (`sp = sp - K; ...; sp = sp + K`) with no intervening memory/call uses
    for block in &mut func.blocks {
        let len = block.insns.len();
        let mut nop_mask = vec![false; len];
        for i in 0..len {
            if nop_mask[i] {
                continue;
            }
            let insn = &block.insns[i];
            let is_sp_out = insn.output.as_ref().is_some_and(|o| {
                o.space == Space::Register && o.name.as_deref().is_some_and(is_sp_reg_name)
            });
            if !is_sp_out || !matches!(insn.op, Op::Add | Op::Sub) || insn.inputs.len() != 2 {
                continue;
            }
            if insn.inputs[1].space != Space::Constant {
                continue;
            }
            let delta_i = if insn.op == Op::Add {
                insn.inputs[1].offset as i64
            } else {
                -(insn.inputs[1].offset as i64)
            };
            let Some(out_i) = insn.output.clone() else {
                continue;
            };
            for j in (i + 1)..len {
                let mid = &block.insns[j];
                let mid_is_sp_out = mid.output.as_ref().is_some_and(|o| {
                    o.space == Space::Register && o.name.as_deref().is_some_and(is_sp_reg_name)
                });
                if mid_is_sp_out
                    && matches!(mid.op, Op::Add | Op::Sub)
                    && mid.inputs.len() == 2
                    && mid.inputs[0].base_key() == out_i.base_key()
                    && mid.inputs[1].space == Space::Constant
                {
                    let delta_j = if mid.op == Op::Add {
                        mid.inputs[1].offset as i64
                    } else {
                        -(mid.inputs[1].offset as i64)
                    };
                    if delta_i.wrapping_add(delta_j) == 0 {
                        nop_mask[i] = true;
                        nop_mask[j] = true;
                    }
                    break;
                }
                if matches!(mid.op, Op::Load | Op::Store | Op::Call | Op::CallInd)
                    || mid.inputs.iter().any(|v| {
                        v.space == Space::Stack
                            || (v.space == Space::Register
                                && v.name.as_deref().is_some_and(is_sp_reg_name))
                    })
                {
                    break;
                }
            }
        }
        for (idx, &rm) in nop_mask.iter().enumerate() {
            if rm && block.insns[idx].op != Op::Nop {
                block.insns[idx].op = Op::Nop;
                block.insns[idx].output = None;
                block.insns[idx].inputs.clear();
                eliminated += 1;
            }
        }
    }

    // 3. Dead local stack-slot store elimination (when no `addr_of` escapes stack pointers)
    let stack_escaped = func.blocks.iter().flat_map(|b| &b.insns).any(|i| {
        i.note.as_deref() == Some("addr_of") && i.inputs.iter().any(|n| n.space == Space::Stack)
    });
    if !stack_escaped {
        let mut read_stack_offsets: BTreeSet<u64> = BTreeSet::new();
        for block in &func.blocks {
            for insn in &block.insns {
                for (idx, inp) in insn.inputs.iter().enumerate() {
                    if inp.space == Space::Stack && !(idx == 0 && insn.op == Op::Store) {
                        read_stack_offsets.insert(inp.offset);
                    }
                }
            }
        }
        for block in &mut func.blocks {
            for insn in &mut block.insns {
                let is_dead_local_store = match insn.op {
                    Op::Store => insn.inputs.first().is_some_and(|addr| {
                        addr.space == Space::Stack
                            && (addr.offset as i64) < 0
                            && !read_stack_offsets.contains(&addr.offset)
                    }),
                    _ => insn.output.as_ref().is_some_and(|out| {
                        out.space == Space::Stack
                            && (out.offset as i64) < 0
                            && !read_stack_offsets.contains(&out.offset)
                    }),
                };
                if is_dead_local_store {
                    insn.op = Op::Nop;
                    insn.output = None;
                    insn.inputs.clear();
                    eliminated += 1;
                }
            }
        }
    }

    // 4. Backward slice from observable side effects when in SSA
    if func.is_ssa {
        let ret_reg = arch_ret_reg_name(func.architecture);
        let mut defs: BTreeMap<SsaKey, Vec<VarNode>> = BTreeMap::new();
        let mut live: BTreeSet<SsaKey> = BTreeSet::new();
        let mut work: VecDeque<SsaKey> = VecDeque::new();
        let mut has_empty_ret = false;

        for block in &func.blocks {
            for insn in &block.insns {
                if let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                {
                    defs.insert(ssa_key(out), insn.inputs.clone());
                }
                let is_root = matches!(
                    insn.op,
                    Op::Return
                        | Op::CBranch
                        | Op::BranchInd
                        | Op::Branch
                        | Op::Call
                        | Op::CallInd
                        | Op::Store
                        | Op::X86InvalidOpcode
                        | Op::X86Breakpoint
                );
                if insn.op == Op::Return && insn.inputs.is_empty() {
                    has_empty_ret = true;
                }
                if is_root {
                    for inp in &insn.inputs {
                        if inp.is_ssa_trackable() && live.insert(ssa_key(inp)) {
                            work.push_back(ssa_key(inp));
                        }
                    }
                    if let Some(out) = &insn.output
                        && out.is_ssa_trackable()
                        && live.insert(ssa_key(out))
                    {
                        work.push_back(ssa_key(out));
                    }
                }
            }
        }

        if has_empty_ret {
            for block in &func.blocks {
                for insn in &block.insns {
                    if let Some(out) = &insn.output
                        && out.space == Space::Register
                        && out
                            .name
                            .as_deref()
                            .is_some_and(|n| n.eq_ignore_ascii_case(ret_reg))
                        && live.insert(ssa_key(out))
                    {
                        work.push_back(ssa_key(out));
                    }
                }
            }
        }

        while let Some(k) = work.pop_front() {
            if let Some(inputs) = defs.get(&k) {
                for inp in inputs {
                    if inp.is_ssa_trackable() && live.insert(ssa_key(inp)) {
                        work.push_back(ssa_key(inp));
                    }
                }
            }
        }

        for block in &mut func.blocks {
            let mut kept = Vec::with_capacity(block.insns.len());
            for insn in std::mem::take(&mut block.insns) {
                if insn.op == Op::Nop {
                    continue;
                }
                let pure_removable = !matches!(
                    insn.op,
                    Op::Return
                        | Op::CBranch
                        | Op::BranchInd
                        | Op::Branch
                        | Op::Call
                        | Op::CallInd
                        | Op::Store
                        | Op::X86InvalidOpcode
                        | Op::X86Breakpoint
                );
                if pure_removable
                    && let Some(out) = &insn.output
                    && out.is_ssa_trackable()
                    && !(out.space == Space::Register
                        && out.name.as_deref().is_some_and(is_sp_reg_name))
                    && !live.contains(&ssa_key(out))
                {
                    eliminated += 1;
                    continue;
                }
                kept.push(insn);
            }
            block.insns = kept;
        }
    } else {
        for block in &mut func.blocks {
            block.insns.retain(|i| i.op != Op::Nop);
        }
    }

    eliminated
}

// ============================================================================
// Exception-Driven CFG Lifting (SEH / VEH / POSIX Signals -> Explicit ZIR CFG)
// ============================================================================

#[derive(Clone, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum ExceptionRegMutation {
    SetConst { reg: String, value: u64 },
    AddConst { reg: String, delta: u64 },
    XorConst { reg: String, mask: u64 },
    LinearMulAdd { reg: String, mul: u64, add: u64 },
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExceptionCfgEdge {
    pub fault_pc: u64,
    pub resume_pc: u64,
    pub handler_pc: u64,
    pub fault_kind: String,
    pub signal_or_code: u32,
    pub reg_mutations: Vec<(String, u64, u64)>,
    pub inferred_reg_ops: Vec<ExceptionRegMutation>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub pre_regs_sample: BTreeMap<String, u64>,
}

fn split_block_at_pc(func: &mut ZirFunction, target_pc: u64) -> Option<usize> {
    if let Some(b) = func.blocks.iter().find(|b| b.start_address == target_pc) {
        return Some(b.id);
    }
    let mut split_loc: Option<(usize, usize)> = None;
    for (bid, block) in func.blocks.iter().enumerate() {
        for (iidx, insn) in block.insns.iter().enumerate() {
            if insn.address == target_pc && iidx > 0 {
                split_loc = Some((bid, iidx));
                break;
            }
        }
        if split_loc.is_some() {
            break;
        }
    }
    let (bid, split_idx) = split_loc?;
    let new_bid = func.blocks.len();
    let tail_insns = func.blocks[bid].insns.split_off(split_idx);
    let old_succs = std::mem::take(&mut func.blocks[bid].successors);
    let last_addr = func.blocks[bid]
        .insns
        .last()
        .map_or(target_pc, |i| i.address);
    func.blocks[bid].insns.push(ZirInsn {
        address: last_addr,
        op: Op::Branch,
        output: None,
        inputs: vec![VarNode::constant(target_pc, 8)],
        note: Some("exc_split_fallthrough".into()),
    });
    func.blocks[bid].successors = vec![new_bid];
    func.blocks.push(ZirBlock {
        id: new_bid,
        start_address: target_pc,
        insns: tail_insns,
        predecessors: vec![bid],
        successors: old_succs,
    });
    rebuild_predecessors(func);
    Some(new_bid)
}

fn emit_reg_mutations(
    insns: &mut Vec<ZirInsn>,
    addr: u64,
    ops: &[ExceptionRegMutation],
    next_temp: &mut u64,
) {
    for m in ops {
        match m {
            ExceptionRegMutation::SetConst { reg, value } => {
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg(reg.clone(), 8)),
                    inputs: vec![VarNode::constant(*value, 8)],
                    note: Some("exc_ctx_set".into()),
                });
            }
            ExceptionRegMutation::AddConst { reg, delta } => {
                *next_temp += 1;
                let tmp = VarNode::temp(*next_temp, 8);
                let rnode = VarNode::reg(reg.clone(), 8);
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(tmp.clone()),
                    inputs: vec![rnode.clone(), VarNode::constant(*delta, 8)],
                    note: Some("exc_ctx_add".into()),
                });
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(rnode),
                    inputs: vec![tmp],
                    note: None,
                });
            }
            ExceptionRegMutation::XorConst { reg, mask } => {
                *next_temp += 1;
                let tmp = VarNode::temp(*next_temp, 8);
                let rnode = VarNode::reg(reg.clone(), 8);
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Xor,
                    output: Some(tmp.clone()),
                    inputs: vec![rnode.clone(), VarNode::constant(*mask, 8)],
                    note: Some("exc_ctx_xor".into()),
                });
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(rnode),
                    inputs: vec![tmp],
                    note: None,
                });
            }
            ExceptionRegMutation::LinearMulAdd { reg, mul, add } => {
                *next_temp += 1;
                let tmp1 = VarNode::temp(*next_temp, 8);
                *next_temp += 1;
                let tmp2 = VarNode::temp(*next_temp, 8);
                let rnode = VarNode::reg(reg.clone(), 8);
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(tmp1.clone()),
                    inputs: vec![rnode.clone(), VarNode::constant(*mul, 8)],
                    note: Some("exc_ctx_mul".into()),
                });
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(tmp2.clone()),
                    inputs: vec![tmp1, VarNode::constant(*add, 8)],
                    note: Some("exc_ctx_add".into()),
                });
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(rnode),
                    inputs: vec![tmp2],
                    note: None,
                });
            }
        }
    }
}

/// Lift runtime-observed hardware/OS exception edges (`ud2`, `int3`, `brk`, `udf`, null-deref, div-by-zero)
/// into explicit ZIR CFG edges + register context mutations, and neutralize handler registration calls.
pub fn lift_exception_edges_into_zir(
    func: &mut ZirFunction,
    edges: &[ExceptionCfgEdge],
    arch: zeus_core::arch::Architecture,
    handler_setup_returns: &BTreeMap<u64, u64>,
) -> (usize, usize) {
    if func.blocks.is_empty() {
        return (0, 0);
    }
    if func.is_ssa {
        lower_ssa_for_fusion(func);
    }

    // 1. Neutralize handler registration calls (e.g. sigaction/signal/AddVectoredExceptionHandler)
    let ret_reg = arch_ret_reg_name(arch);
    if !handler_setup_returns.is_empty() {
        let mut const_loads: BTreeMap<SsaKey, u64> = BTreeMap::new();
        for block in &func.blocks {
            for insn in &block.insns {
                if insn.op == Op::Load
                    && let (Some(out), Some(addr)) = (&insn.output, insn.inputs.first())
                    && addr.space == Space::Constant
                {
                    const_loads.insert(ssa_key(out), addr.offset);
                } else if insn.op == Op::Copy
                    && let (Some(out), Some(src)) = (&insn.output, insn.inputs.first())
                {
                    if src.space == Space::Constant {
                        const_loads.insert(ssa_key(out), src.offset);
                    } else if let Some(&v) = const_loads.get(&ssa_key(src)) {
                        const_loads.insert(ssa_key(out), v);
                    }
                }
            }
        }
        for block in &mut func.blocks {
            for insn in &mut block.insns {
                if matches!(insn.op, Op::Call | Op::CallInd)
                    && let Some(tgt) = insn.inputs.first()
                {
                    let resolved = if tgt.space == Space::Constant {
                        Some(tgt.offset)
                    } else {
                        const_loads.get(&ssa_key(tgt)).copied()
                    };
                    if let Some(addr) = resolved
                        && let Some(&ret_val) = handler_setup_returns.get(&addr)
                    {
                        let out = insn
                            .output
                            .clone()
                            .unwrap_or_else(|| VarNode::reg(ret_reg, 8));
                        insn.op = Op::Copy;
                        insn.output = Some(out);
                        insn.inputs = vec![VarNode::constant(ret_val, 8)];
                        insn.note = Some("exc_setup_neutralized".into());
                    }
                }
            }
        }
    }

    // 1b. Neutralize direct syscall rt_sigaction registrations (`rax=13` on x86_64, `x8=134`/`x16=46` on Arm64)
    for block in &mut func.blocks {
        let mut last_x86_rax: Option<u64> = None;
        let mut last_arm_x8: Option<u64> = None;
        let mut last_arm_x16: Option<u64> = None;
        for insn in &mut block.insns {
            if let Some(out) = &insn.output
                && out.space == Space::Register
                && let Some(rn) = out.name.as_deref()
            {
                let cval = match (insn.op, insn.inputs.as_slice()) {
                    (Op::Copy, [a]) if a.space == Space::Constant => Some(a.offset),
                    _ => None,
                };
                match rn.to_ascii_lowercase().as_str() {
                    "rax" | "eax" => last_x86_rax = cval,
                    "x8" | "w8" => last_arm_x8 = cval,
                    "x16" | "w16" => last_arm_x16 = cval,
                    _ => {}
                }
            }
            if insn.op == Op::CallOther {
                let is_sig_sys = match insn.note.as_deref() {
                    Some("pcodeop:x86_syscall") => last_x86_rax == Some(13),
                    Some("pcodeop:arm64_svc") => {
                        last_arm_x8 == Some(134) || last_arm_x16 == Some(46)
                    }
                    _ => false,
                };
                if is_sig_sys {
                    insn.op = Op::Copy;
                    insn.output = Some(VarNode::reg(ret_reg, 8));
                    insn.inputs = vec![VarNode::constant(0, 8)];
                    insn.note = Some("exc_syscall_setup_neutralized".into());
                }
            }
        }
    }

    if edges.is_empty() {
        return (0, 0);
    }

    let mut next_temp = 0x50_0000_u64;
    for b in &func.blocks {
        for i in &b.insns {
            for n in i.inputs.iter().chain(i.output.iter()) {
                if n.space == Space::Temp {
                    next_temp = next_temp.max(n.offset.saturating_add(1));
                }
            }
        }
    }

    // 2. Ensure every `resume_pc` has a dedicated block start_address
    let mut addr_to_bid: BTreeMap<u64, usize> = BTreeMap::new();
    for edge in edges {
        if let Some(bid) = split_block_at_pc(func, edge.resume_pc) {
            addr_to_bid.insert(edge.resume_pc, bid);
        }
    }
    for b in &func.blocks {
        addr_to_bid.entry(b.start_address).or_insert(b.id);
    }

    // 3. Group edges by `fault_pc`
    let mut by_fault: BTreeMap<u64, Vec<&ExceptionCfgEdge>> = BTreeMap::new();
    for edge in edges {
        by_fault.entry(edge.fault_pc).or_default().push(edge);
    }

    let mut edges_lifted = 0usize;
    let mut mutations_lifted = 0usize;

    for (fault_pc, group) in by_fault {
        // Deduplicate distinct `(resume_pc, inferred_reg_ops)` outcomes
        let mut unique_outcomes: Vec<&ExceptionCfgEdge> = Vec::new();
        for e in group {
            if !unique_outcomes
                .iter()
                .any(|u| u.resume_pc == e.resume_pc && u.inferred_reg_ops == e.inferred_reg_ops)
            {
                unique_outcomes.push(e);
            }
        }

        // Find the faulting instruction at `fault_pc`
        let mut found_loc: Option<(usize, usize)> = None;
        for (bid, block) in func.blocks.iter().enumerate() {
            // Prefer explicit trap/faulting memory/div ops at `fault_pc`
            if let Some(pos) = block.insns.iter().position(|i| {
                i.address == fault_pc
                    && matches!(
                        i.op,
                        Op::X86InvalidOpcode
                            | Op::X86Breakpoint
                            | Op::Load
                            | Op::Store
                            | Op::UDiv
                            | Op::SDiv
                    )
            }) {
                found_loc = Some((bid, pos));
                break;
            }
            if let Some(pos) = block.insns.iter().position(|i| i.address == fault_pc) {
                found_loc = Some((bid, pos));
            }
        }
        let Some((bid, f_idx)) = found_loc else {
            continue;
        };

        // Ensure all resume targets exist
        if !unique_outcomes
            .iter()
            .all(|e| addr_to_bid.contains_key(&e.resume_pc))
        {
            continue;
        }

        func.blocks[bid].insns.truncate(f_idx);
        if unique_outcomes.len() == 1 {
            let edge = unique_outcomes[0];
            let target_bid = addr_to_bid[&edge.resume_pc];
            emit_reg_mutations(
                &mut func.blocks[bid].insns,
                fault_pc,
                &edge.inferred_reg_ops,
                &mut next_temp,
            );
            mutations_lifted += edge.inferred_reg_ops.len();
            func.blocks[bid].insns.push(ZirInsn {
                address: fault_pc,
                op: Op::Branch,
                output: None,
                inputs: vec![VarNode::constant(edge.resume_pc, 8)],
                note: Some(format!("exc_cfg_{}", edge.fault_kind)),
            });
            func.blocks[bid].successors = vec![target_bid];
            edges_lifted += 1;
        } else {
            // Multi-target exception dispatch: find a discriminating pre-fault register
            let disc_reg = unique_outcomes[0]
                .pre_regs_sample
                .keys()
                .find(|r| {
                    let vals: BTreeSet<u64> = unique_outcomes
                        .iter()
                        .filter_map(|e| e.pre_regs_sample.get(*r).copied())
                        .collect();
                    vals.len() == unique_outcomes.len()
                })
                .cloned();

            if let Some(dreg) = disc_reg {
                let mut cur_bid = bid;
                let n = unique_outcomes.len();
                for (idx, edge) in unique_outcomes.iter().enumerate() {
                    let target_bid = addr_to_bid[&edge.resume_pc];
                    if idx + 1 == n {
                        emit_reg_mutations(
                            &mut func.blocks[cur_bid].insns,
                            fault_pc,
                            &edge.inferred_reg_ops,
                            &mut next_temp,
                        );
                        mutations_lifted += edge.inferred_reg_ops.len();
                        func.blocks[cur_bid].insns.push(ZirInsn {
                            address: fault_pc,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(edge.resume_pc, 8)],
                            note: Some(format!("exc_cfg_default_{}", edge.fault_kind)),
                        });
                        func.blocks[cur_bid].successors = vec![target_bid];
                        edges_lifted += 1;
                    } else {
                        let sample_val = edge.pre_regs_sample.get(&dreg).copied().unwrap_or(0);
                        let arm_bid = func.blocks.len();
                        let arm_addr = 0x7000_0000_u64 + (arm_bid as u64) * 0x10;
                        let mut arm_insns = Vec::new();
                        emit_reg_mutations(
                            &mut arm_insns,
                            fault_pc,
                            &edge.inferred_reg_ops,
                            &mut next_temp,
                        );
                        mutations_lifted += edge.inferred_reg_ops.len();
                        arm_insns.push(ZirInsn {
                            address: fault_pc,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(edge.resume_pc, 8)],
                            note: Some(format!("exc_cfg_arm_{}", edge.fault_kind)),
                        });
                        func.blocks.push(ZirBlock {
                            id: arm_bid,
                            start_address: arm_addr,
                            insns: arm_insns,
                            predecessors: vec![cur_bid],
                            successors: vec![target_bid],
                        });

                        let next_chk_bid = func.blocks.len();
                        let next_chk_addr = 0x7000_0000_u64 + (next_chk_bid as u64) * 0x10;
                        func.blocks.push(ZirBlock {
                            id: next_chk_bid,
                            start_address: next_chk_addr,
                            insns: Vec::new(),
                            predecessors: vec![cur_bid],
                            successors: Vec::new(),
                        });

                        next_temp += 1;
                        let cmp_t = VarNode::temp(next_temp, 1);
                        func.blocks[cur_bid].insns.push(ZirInsn {
                            address: fault_pc,
                            op: Op::Eq,
                            output: Some(cmp_t.clone()),
                            inputs: vec![
                                VarNode::reg(dreg.clone(), 8),
                                VarNode::constant(sample_val, 8),
                            ],
                            note: None,
                        });
                        func.blocks[cur_bid].insns.push(ZirInsn {
                            address: fault_pc,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_t, VarNode::constant(arm_addr, 8)],
                            note: Some("exc_cfg_dispatch".into()),
                        });
                        func.blocks[cur_bid].successors = vec![next_chk_bid, arm_bid];
                        edges_lifted += 1;
                        cur_bid = next_chk_bid;
                    }
                }
            } else {
                let edge = unique_outcomes[0];
                let target_bid = addr_to_bid[&edge.resume_pc];
                emit_reg_mutations(
                    &mut func.blocks[bid].insns,
                    fault_pc,
                    &edge.inferred_reg_ops,
                    &mut next_temp,
                );
                mutations_lifted += edge.inferred_reg_ops.len();
                func.blocks[bid].insns.push(ZirInsn {
                    address: fault_pc,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(edge.resume_pc, 8)],
                    note: Some(format!("exc_cfg_{}", edge.fault_kind)),
                });
                func.blocks[bid].successors = vec![target_bid];
                edges_lifted += 1;
            }
        }
    }

    rebuild_predecessors(func);
    compact_unreachable_blocks(func);
    (edges_lifted, mutations_lifted)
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

    #[test]
    fn promotes_stack_spilled_opaque_and_cff() {
        // -O0 style: local stack slots (-16, -24, -32) hold x, y, and CFF state!
        let x0 = VarNode::reg("x0", 8);
        let x1 = VarNode::reg("x1", 8);
        let st_slot = VarNode::stack(-16, 4);
        let x_slot = VarNode::stack(-24, 8);
        let y_slot = VarNode::stack(-32, 8);

        let rx = VarNode::temp(1, 8);
        let ry = VarNode::temp(2, 8);
        let yy = VarNode::temp(3, 8);
        let l1 = VarNode::temp(4, 8);
        let l2 = VarNode::temp(5, 8);
        let xx = VarNode::temp(6, 8);
        let cmp_opq = VarNode::temp(7, 1);

        let rs1 = VarNode::temp(8, 4);
        let rs2 = VarNode::temp(9, 4);
        let cmp1 = VarNode::temp(10, 1);
        let cmp2 = VarNode::temp(11, 1);
        let ret = VarNode::reg("x0", 8);

        // 0: stack spill x0/x1 + state=0x10; if 7*y*y-1 == x*x (always false) -> dead(6) else disp(1)
        // 1: rs1 = load(st_slot); if rs1 == 0x10 -> caseA(2) else disp2(3)
        // 2: acc = 100; store(st_slot, 0x20) -> 1
        // 3: rs2 = load(st_slot); if rs2 == 0x20 -> caseB(4) else exit(5)
        // 4: acc = 200; store(st_slot, 0x30) -> 1
        // 5: return 200
        // 6: dead bogus block
        let mut func = ZirFunction {
            name: "o0_stack_cff_bcf".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x5000,
                    predecessors: vec![],
                    successors: vec![1, 6],
                    insns: vec![
                        ZirInsn {
                            address: 0x5000,
                            op: Op::Store,
                            output: None,
                            inputs: vec![x_slot.clone(), x0.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5004,
                            op: Op::Store,
                            output: None,
                            inputs: vec![y_slot.clone(), x1],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5006,
                            op: Op::ULt,
                            output: Some(VarNode::temp(90, 1)),
                            inputs: vec![VarNode::constant(1, 8), x0.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5007,
                            op: Op::Select,
                            output: Some(VarNode::temp(91, 4)),
                            inputs: vec![
                                VarNode::temp(90, 1),
                                VarNode::constant(0x10, 4),
                                VarNode::constant(0x20, 4),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5008,
                            op: Op::Store,
                            output: None,
                            inputs: vec![st_slot.clone(), VarNode::temp(91, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x500c,
                            op: Op::Load,
                            output: Some(rx.clone()),
                            inputs: vec![x_slot],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5010,
                            op: Op::Load,
                            output: Some(ry.clone()),
                            inputs: vec![y_slot],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5014,
                            op: Op::Mul,
                            output: Some(yy.clone()),
                            inputs: vec![ry.clone(), ry],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5018,
                            op: Op::Mul,
                            output: Some(l1.clone()),
                            inputs: vec![VarNode::constant(7, 8), yy],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x501c,
                            op: Op::Sub,
                            output: Some(l2.clone()),
                            inputs: vec![l1, VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5020,
                            op: Op::Mul,
                            output: Some(xx.clone()),
                            inputs: vec![rx.clone(), rx],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5024,
                            op: Op::Eq,
                            output: Some(cmp_opq.clone()),
                            inputs: vec![l2, xx],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5028,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_opq, VarNode::constant(0x5070, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x5030,
                    predecessors: vec![0, 2, 4],
                    successors: vec![3, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x5030,
                            op: Op::Load,
                            output: Some(rs1.clone()),
                            inputs: vec![st_slot.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5034,
                            op: Op::Eq,
                            output: Some(cmp1.clone()),
                            inputs: vec![rs1, VarNode::constant(0x10, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5038,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp1, VarNode::constant(0x5040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x5040,
                    predecessors: vec![1],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x5040,
                            op: Op::ULt,
                            output: Some(VarNode::temp(99, 1)),
                            inputs: vec![VarNode::constant(5, 8), x0],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5042,
                            op: Op::Select,
                            output: Some(VarNode::temp(100, 4)),
                            inputs: vec![
                                VarNode::temp(99, 1),
                                VarNode::constant(0x20, 4),
                                VarNode::constant(0x30, 4),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5043,
                            op: Op::Store,
                            output: None,
                            inputs: vec![st_slot.clone(), VarNode::temp(100, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5044,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x5030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x5050,
                    predecessors: vec![1],
                    successors: vec![5, 4],
                    insns: vec![
                        ZirInsn {
                            address: 0x5050,
                            op: Op::Load,
                            output: Some(rs2.clone()),
                            inputs: vec![st_slot.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5054,
                            op: Op::Eq,
                            output: Some(cmp2.clone()),
                            inputs: vec![rs2.clone(), VarNode::constant(0x20, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5058,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp2, VarNode::constant(0x5060, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x5060,
                    predecessors: vec![3],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x5060,
                            op: Op::Store,
                            output: None,
                            inputs: vec![st_slot, VarNode::constant(0x30, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x5064,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x5030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 5,
                    start_address: 0x5068,
                    predecessors: vec![3],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x5068,
                        op: Op::Return,
                        output: None,
                        inputs: vec![rs2],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 6,
                    start_address: 0x5070,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x5070,
                        op: Op::Return,
                        output: None,
                        inputs: vec![ret],
                        note: None,
                    }],
                },
            ],
        };

        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert!(
            report
                .notes
                .iter()
                .any(|n| n == "promoted_local_stack_slots"),
            "{report:?}"
        );
        assert!(report.opaque_branches_pruned >= 1, "{report:?}");
        assert!(report.cff_dispatchers_removed >= 1, "{report:?}");
        assert!(func.blocks.iter().all(|b| b.start_address != 0x5070));
        assert!(func.blocks.iter().all(|b| b.start_address != 0x5030));
    }

    #[test]
    fn unflattens_rotated_latch_relative_xor_cff() {
        // Entry (0): state = 0x1357 -> Disp (1)
        // Disp (1): if state == 0x246 -> Case2 (2) else Case1 (3)
        // Case2 (2): acc = acc + 10; state = state ^ 0x9BD0 (-> 0x9999 exit) -> Latch (4)
        // Case1 (3): acc = x0 + 5; state = Select(x0 > 5, state ^ 0x1111 (=0x0246), state ^ 0x8ACE (=0x9999)) -> Latch (4)
        // Latch (4): if state != 0x9999 -> Disp (1) else Exit (5)
        let st = VarNode::reg("w8", 4);
        let acc = VarNode::reg("x9", 8);
        let x0 = VarNode::reg("x0", 8);
        let cmp1 = VarNode::temp(1, 1);
        let cmp_gt = VarNode::temp(2, 1);
        let cmp_latch = VarNode::temp(3, 1);

        let mut func = ZirFunction {
            name: "rot_rel_xor_cff".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x6000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x6000,
                            op: Op::Copy,
                            output: Some(st.clone()),
                            inputs: vec![VarNode::constant(0x1357, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6004,
                            op: Op::Copy,
                            output: Some(acc.clone()),
                            inputs: vec![VarNode::constant(0, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6008,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x6010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x6010,
                    predecessors: vec![0, 4],
                    successors: vec![3, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x6010,
                            op: Op::Eq,
                            output: Some(cmp1.clone()),
                            inputs: vec![st.clone(), VarNode::constant(0x0246, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6014,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp1, VarNode::constant(0x6020, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x6020,
                    predecessors: vec![1],
                    successors: vec![4],
                    insns: vec![
                        ZirInsn {
                            address: 0x6020,
                            op: Op::Add,
                            output: Some(acc.clone()),
                            inputs: vec![acc.clone(), VarNode::constant(10, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6024,
                            op: Op::Xor,
                            output: Some(st.clone()),
                            inputs: vec![st.clone(), VarNode::constant(0x9BDF, 4)], // 0x0246 ^ 0x9BDF = 0x9999
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6028,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x6040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x6030,
                    predecessors: vec![1],
                    successors: vec![4],
                    insns: vec![
                        ZirInsn {
                            address: 0x6030,
                            op: Op::Add,
                            output: Some(acc.clone()),
                            inputs: vec![x0.clone(), VarNode::constant(5, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6032,
                            op: Op::ULt,
                            output: Some(cmp_gt.clone()),
                            inputs: vec![VarNode::constant(5, 8), x0],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6034,
                            op: Op::Xor,
                            output: Some(VarNode::temp(10, 4)),
                            inputs: vec![st.clone(), VarNode::constant(0x1111, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6036,
                            op: Op::Xor,
                            output: Some(VarNode::temp(11, 4)),
                            inputs: vec![st.clone(), VarNode::constant(0x8ACE, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6038,
                            op: Op::Select,
                            output: Some(st.clone()),
                            inputs: vec![cmp_gt, VarNode::temp(10, 4), VarNode::temp(11, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x603c,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x6040, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x6040,
                    predecessors: vec![2, 3],
                    successors: vec![5, 1],
                    insns: vec![
                        ZirInsn {
                            address: 0x6040,
                            op: Op::Ne,
                            output: Some(cmp_latch.clone()),
                            inputs: vec![st, VarNode::constant(0x9999, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x6044,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_latch, VarNode::constant(0x6010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 5,
                    start_address: 0x6050,
                    predecessors: vec![4],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x6050,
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
        assert!(report.cff_dispatchers_removed >= 1, "{report:?}");
        assert!(func.blocks.iter().all(|b| b.start_address != 0x6010));
        assert!(func.blocks.iter().all(|b| b.start_address != 0x6040));
    }

    #[test]
    fn o0_cascaded_dispatcher_with_scratch_reloads_and_cond_select_unflattens_cleanly() {
        // Simulates Clang `-O0` ARM64 OLLVM CFF output:
        // - entry promotes `local_4` = 0x10 and enters `disp` (0x7010)
        // - `disp` copies `local_4` into `local_54`, checks `(v4 - 0x40) == 0` -> `case_40` (ret)
        // - `disp_b` (0x7020) reloads `local_54` into scratch register `w8`, sets `w9 = 0x10`, checks
        //   `w8 == w9` -> `case_10` (CondSelect(x0 > 0 ? 0x20 : 0x30) -> disp)
        // - `disp_c` (0x7030) reloads `local_54` into `w8`, checks `== 0x20` -> `case_20` (acc + 5; state=0x40 -> disp),
        //   else `case_30` (acc + 9; state=0x40 -> disp)
        let local4 = VarNode::stack(-4, 4);
        let local54 = VarNode::stack(-0x54, 4);
        let arg0 = VarNode::reg("x0", 8);
        let acc = VarNode::reg("x1", 8);
        let w8 = VarNode::reg("w8", 4);
        let w9 = VarNode::reg("w9", 4);
        let cond10 = VarNode::temp(1, 1);
        let cmp_a = VarNode::temp(2, 1);
        let cmp_b = VarNode::temp(3, 1);
        let cmp_c = VarNode::temp(4, 1);
        let sel = VarNode::temp(5, 4);

        let mut func = ZirFunction {
            name: "o0_cascaded_cff".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                // 0: entry -> disp
                ZirBlock {
                    id: 0,
                    start_address: 0x7000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x7000,
                            op: Op::Copy,
                            output: Some(acc.clone()),
                            inputs: vec![VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7004,
                            op: Op::Copy,
                            output: Some(local4.clone()),
                            inputs: vec![VarNode::constant(0x10, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7008,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x7010, 8)],
                            note: None,
                        },
                    ],
                },
                // 1: disp (check == 0x40 -> block 7 exit, else -> block 2 disp_b)
                ZirBlock {
                    id: 1,
                    start_address: 0x7010,
                    predecessors: vec![0, 4, 5, 6],
                    successors: vec![2, 7],
                    insns: vec![
                        ZirInsn {
                            address: 0x7010,
                            op: Op::Copy,
                            output: Some(local54.clone()),
                            inputs: vec![local4.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7014,
                            op: Op::Eq,
                            output: Some(cmp_a.clone()),
                            inputs: vec![local4.clone(), VarNode::constant(0x40, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7018,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_a, VarNode::constant(0x7080, 8)],
                            note: None,
                        },
                    ],
                },
                // 2: disp_b (reloads local54 into scratch reg w8, w9=0x10; == 0x10 -> block 4, else -> block 3)
                ZirBlock {
                    id: 2,
                    start_address: 0x7020,
                    predecessors: vec![1],
                    successors: vec![3, 4],
                    insns: vec![
                        ZirInsn {
                            address: 0x7020,
                            op: Op::Copy,
                            output: Some(w8.clone()),
                            inputs: vec![local54.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7022,
                            op: Op::Copy,
                            output: Some(w9.clone()),
                            inputs: vec![VarNode::constant(0x10, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7024,
                            op: Op::Sub,
                            output: Some(w8.clone()),
                            inputs: vec![w8.clone(), w9],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7026,
                            op: Op::Eq,
                            output: Some(cmp_b.clone()),
                            inputs: vec![w8.clone(), VarNode::constant(0, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7028,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_b, VarNode::constant(0x7050, 8)],
                            note: None,
                        },
                    ],
                },
                // 3: disp_c (reloads local54 into w8, checks == 0x20 -> block 5, else block 6)
                ZirBlock {
                    id: 3,
                    start_address: 0x7030,
                    predecessors: vec![2],
                    successors: vec![6, 5],
                    insns: vec![
                        ZirInsn {
                            address: 0x7030,
                            op: Op::Copy,
                            output: Some(w8.clone()),
                            inputs: vec![local54],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7034,
                            op: Op::Eq,
                            output: Some(cmp_c.clone()),
                            inputs: vec![w8, VarNode::constant(0x20, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7038,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_c, VarNode::constant(0x7060, 8)],
                            note: None,
                        },
                    ],
                },
                // 4: case_10 (CondSelect only -> disp)
                ZirBlock {
                    id: 4,
                    start_address: 0x7050,
                    predecessors: vec![2],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x7050,
                            op: Op::ULt,
                            output: Some(cond10.clone()),
                            inputs: vec![VarNode::constant(0, 8), arg0],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7054,
                            op: Op::Select,
                            output: Some(sel.clone()),
                            inputs: vec![
                                cond10,
                                VarNode::constant(0x20, 4),
                                VarNode::constant(0x30, 4),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7058,
                            op: Op::Copy,
                            output: Some(local4.clone()),
                            inputs: vec![sel],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x705c,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x7010, 8)],
                            note: None,
                        },
                    ],
                },
                // 5: case_20
                ZirBlock {
                    id: 5,
                    start_address: 0x7060,
                    predecessors: vec![3],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x7060,
                            op: Op::Add,
                            output: Some(acc.clone()),
                            inputs: vec![acc.clone(), VarNode::constant(5, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7064,
                            op: Op::Copy,
                            output: Some(local4.clone()),
                            inputs: vec![VarNode::constant(0x40, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7068,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x7010, 8)],
                            note: None,
                        },
                    ],
                },
                // 6: case_30
                ZirBlock {
                    id: 6,
                    start_address: 0x7070,
                    predecessors: vec![3],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x7070,
                            op: Op::Add,
                            output: Some(acc.clone()),
                            inputs: vec![acc.clone(), VarNode::constant(9, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7074,
                            op: Op::Copy,
                            output: Some(local4),
                            inputs: vec![VarNode::constant(0x40, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x7078,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x7010, 8)],
                            note: None,
                        },
                    ],
                },
                // 7: exit
                ZirBlock {
                    id: 7,
                    start_address: 0x7080,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x7080,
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
        assert_eq!(report.cff_dispatchers_removed, 1, "{report:?}");
        assert!(func.blocks.iter().all(|b| b.start_address != 0x7010));
        assert!(func.blocks.iter().all(|b| b.start_address != 0x7020));
        assert!(func.blocks.iter().all(|b| b.start_address != 0x7030));
    }

    #[test]
    fn preserve_clobbered_ssa_versions_stops_lost_copy_in_cff_rejoin() {
        // Reproduces `-O0` CFF where `case 0x1111` computes `x8 = x0 + 7; local_18 = x8`,
        // then overwrites `w8 = Select(x0 & 1, 0x2222, 0x3333); local_1c = w8` before jumping to
        // rejoin (`v0 = local_1c; v1 = local_18; local_1c = v0; local_18 = v1`) -> while dispatcher.
        // Without `preserve_clobbered_ssa_versions`, copy-prop + `eliminate_phis` causes `local_18`
        // to inherit `w8` (`0x2222`/`0x3333`) instead of `x0 + 7`.
        let x0 = VarNode::reg("x0", 8);
        let x8 = VarNode::reg("x8", 8);
        let w8 = VarNode::reg("w8", 4);
        let w9 = VarNode::reg("w9", 4);
        let local18 = VarNode::stack(-0x18, 8);
        let local1c = VarNode::stack(-0x1c, 4);
        let cmp_loop = VarNode::temp(1, 1);
        let cmp_1111 = VarNode::temp(2, 1);
        let cmp_2222 = VarNode::temp(3, 1);
        let cmp_and = VarNode::temp(4, 8);
        let cond_nz = VarNode::temp(5, 1);
        let sel = VarNode::temp(6, 4);

        let mut func = ZirFunction {
            name: "cff_lost_copy".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                // 0: entry
                ZirBlock {
                    id: 0,
                    start_address: 0x8000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x8000,
                            op: Op::Copy,
                            output: Some(local18.clone()),
                            inputs: vec![VarNode::constant(0, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8004,
                            op: Op::Copy,
                            output: Some(local1c.clone()),
                            inputs: vec![VarNode::constant(0x1111, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8008,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x8010, 8)],
                            note: None,
                        },
                    ],
                },
                // 1: while (local_1c != 0x9999)
                ZirBlock {
                    id: 1,
                    start_address: 0x8010,
                    predecessors: vec![0, 7],
                    successors: vec![2, 8],
                    insns: vec![
                        ZirInsn {
                            address: 0x8010,
                            op: Op::Eq,
                            output: Some(cmp_loop.clone()),
                            inputs: vec![local1c.clone(), VarNode::constant(0x9999, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8014,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_loop, VarNode::constant(0x8080, 8)],
                            note: None,
                        },
                    ],
                },
                // 2: if (local_1c == 0x1111) -> 4 else 3
                ZirBlock {
                    id: 2,
                    start_address: 0x8020,
                    predecessors: vec![1],
                    successors: vec![3, 4],
                    insns: vec![
                        ZirInsn {
                            address: 0x8020,
                            op: Op::Copy,
                            output: Some(w8.clone()),
                            inputs: vec![local1c.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8024,
                            op: Op::Eq,
                            output: Some(cmp_1111.clone()),
                            inputs: vec![w8.clone(), VarNode::constant(0x1111, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8028,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_1111, VarNode::constant(0x8040, 8)],
                            note: None,
                        },
                    ],
                },
                // 3: if (local_1c == 0x2222) -> 5 else 6
                ZirBlock {
                    id: 3,
                    start_address: 0x8030,
                    predecessors: vec![2],
                    successors: vec![6, 5],
                    insns: vec![
                        ZirInsn {
                            address: 0x8030,
                            op: Op::Eq,
                            output: Some(cmp_2222.clone()),
                            inputs: vec![w8.clone(), VarNode::constant(0x2222, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8034,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cmp_2222, VarNode::constant(0x8050, 8)],
                            note: None,
                        },
                    ],
                },
                // 4: case 0x1111 (`x8 = x0 + 7`, store, then clobber `w8` with `Select(..., 0x2222, 0x3333)`)
                ZirBlock {
                    id: 4,
                    start_address: 0x8040,
                    predecessors: vec![2],
                    successors: vec![7],
                    insns: vec![
                        ZirInsn {
                            address: 0x8040,
                            op: Op::Add,
                            output: Some(x8.clone()),
                            inputs: vec![x0.clone(), VarNode::constant(7, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8044,
                            op: Op::Copy,
                            output: Some(local18.clone()),
                            inputs: vec![x8.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8048,
                            op: Op::And,
                            output: Some(cmp_and.clone()),
                            inputs: vec![x0, VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x804c,
                            op: Op::Ne,
                            output: Some(cond_nz.clone()),
                            inputs: vec![cmp_and, VarNode::constant(0, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8050,
                            op: Op::Select,
                            output: Some(sel.clone()),
                            inputs: vec![
                                cond_nz,
                                VarNode::constant(0x2222, 4),
                                VarNode::constant(0x3333, 4),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8054,
                            op: Op::Copy,
                            output: Some(w8.clone()),
                            inputs: vec![sel],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8058,
                            op: Op::Copy,
                            output: Some(local1c.clone()),
                            inputs: vec![w8],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x805c,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x8070, 8)],
                            note: None,
                        },
                    ],
                },
                // 5: case 0x2222 (`acc = acc * 3`, state = 0x9999)
                ZirBlock {
                    id: 5,
                    start_address: 0x8050,
                    predecessors: vec![3],
                    successors: vec![7],
                    insns: vec![
                        ZirInsn {
                            address: 0x8050,
                            op: Op::Mul,
                            output: Some(x8.clone()),
                            inputs: vec![local18.clone(), VarNode::constant(3, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8054,
                            op: Op::Copy,
                            output: Some(local18.clone()),
                            inputs: vec![x8.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8058,
                            op: Op::Copy,
                            output: Some(local1c.clone()),
                            inputs: vec![VarNode::constant(0x9999, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x805c,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x8070, 8)],
                            note: None,
                        },
                    ],
                },
                // 6: case 0x3333 (`acc = acc + 11`, state = 0x9999)
                ZirBlock {
                    id: 6,
                    start_address: 0x8060,
                    predecessors: vec![3],
                    successors: vec![7],
                    insns: vec![
                        ZirInsn {
                            address: 0x8060,
                            op: Op::Add,
                            output: Some(x8.clone()),
                            inputs: vec![local18.clone(), VarNode::constant(11, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8064,
                            op: Op::Copy,
                            output: Some(local18.clone()),
                            inputs: vec![x8.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8068,
                            op: Op::Copy,
                            output: Some(local1c.clone()),
                            inputs: vec![VarNode::constant(0x9999, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x806c,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x8070, 8)],
                            note: None,
                        },
                    ],
                },
                // 7: rejoin block (`w9 = local_1c; x8 = local_18; local_1c = w9; local_18 = x8` -> while)
                ZirBlock {
                    id: 7,
                    start_address: 0x8070,
                    predecessors: vec![4, 5, 6],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x8070,
                            op: Op::Copy,
                            output: Some(w9.clone()),
                            inputs: vec![local1c.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8074,
                            op: Op::Copy,
                            output: Some(x8),
                            inputs: vec![local18.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x8078,
                            op: Op::Copy,
                            output: Some(local1c),
                            inputs: vec![w9],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x807c,
                            op: Op::Copy,
                            output: Some(local18.clone()),
                            inputs: vec![VarNode::reg("x8", 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x807e,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x8010, 8)],
                            note: None,
                        },
                    ],
                },
                // 8: exit
                ZirBlock {
                    id: 8,
                    start_address: 0x8080,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x8080,
                        op: Op::Return,
                        output: None,
                        inputs: vec![local18],
                        note: None,
                    }],
                },
            ],
        };
        to_ssa(&mut func);
        optimize(&mut func);
        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert_eq!(report.cff_dispatchers_removed, 1, "{report:?}");
        // Verify that the `Add(..., 7)` from case 0x1111 survived (was NOT dead-code eliminated)!
        let has_add_7 = func.blocks.iter().flat_map(|b| &b.insns).any(|i| {
            i.op == Op::Add
                && i.inputs
                    .iter()
                    .any(|n| n.space == Space::Constant && n.offset == 7)
        });
        assert!(has_add_7, "case 0x1111 `x0 + 7` was lost: {func:?}");
    }

    #[test]
    fn apply_zir_transforms_prunes_dead_branch_folds_const_and_nops_insn() {
        let mut func = ZirFunction {
            name: "plugin_xform_test".into(),
            architecture: zeus_core::arch::Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Xor,
                            output: Some(VarNode::reg("x0", 8)),
                            inputs: vec![VarNode::reg("x1", 8), VarNode::reg("x2", 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Add,
                            output: Some(VarNode::reg("x3", 8)),
                            inputs: vec![VarNode::reg("x0", 8), VarNode::constant(5, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1008,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![VarNode::reg("x0", 1), VarNode::constant(0x2000, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x100c,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(42, 8)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x2000,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x2000,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(0xdead, 8)],
                        note: None,
                    }],
                },
            ],
        };

        let applied = apply_zir_transforms(
            &mut func,
            &[
                ZirTransform::FoldConst {
                    address: 0x1000,
                    value: 99,
                    size_bytes: Some(8),
                },
                ZirTransform::NopInsn { address: 0x1004 },
                ZirTransform::PruneBranch {
                    address: 0x1008,
                    taken: false,
                },
            ],
        );
        assert_eq!(applied, 3);
        assert_eq!(
            func.blocks.len(),
            2,
            "dead taken block 0x2000 must be pruned"
        );
        assert_eq!(func.blocks[0].insns[0].op, Op::Copy);
        assert_eq!(func.blocks[0].insns[0].inputs[0].offset, 99);
        assert_eq!(func.blocks[0].insns[1].op, Op::Nop);
        assert_eq!(func.blocks[0].insns[2].op, Op::Branch);
    }

    #[test]
    fn eliminates_mutated_handler_junk_and_dead_stack_stores() {
        let x0 = VarNode::reg("x0", 8);
        let sp = VarNode::reg("sp", 8);
        let t1 = VarNode::temp(1, 8);
        let t2 = VarNode::temp(2, 8);
        let t3 = VarNode::temp(3, 8);
        let dead_slot = VarNode::stack(-0x20, 8);
        let mut func = ZirFunction {
            name: "mutated_handler".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Sub,
                        output: Some(sp.clone()),
                        inputs: vec![sp.clone(), VarNode::constant(16, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(sp.clone()),
                        inputs: vec![sp, VarNode::constant(16, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Store,
                        output: None,
                        inputs: vec![dead_slot, VarNode::constant(0xdead, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Xor,
                        output: Some(t1.clone()),
                        inputs: vec![x0.clone(), VarNode::constant(0x5A, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Xor,
                        output: Some(t2.clone()),
                        inputs: vec![t1, VarNode::constant(0x5A, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Add,
                        output: Some(t3.clone()),
                        inputs: vec![t2, VarNode::constant(7, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::Return,
                        output: None,
                        inputs: vec![t3],
                        note: None,
                    },
                ],
            }],
        };
        to_ssa(&mut func);
        let mut direct = func.clone();
        let direct_elim = eliminate_mutated_handler_junk(&mut direct);
        assert!(
            direct_elim >= 3,
            "direct_elim={direct_elim}, direct={direct:?}"
        );
        let report = deobfuscate_function(&mut func, &DeobfConfig::default(), None);
        assert_eq!(report.insns_after, 2, "{report:?}");
        assert!(
            func.blocks[0]
                .insns
                .iter()
                .all(|i| i.op != Op::Store && i.op != Op::Xor),
            "expected dead store and self-canceling XORs eliminated: {func:?}"
        );
    }
}
