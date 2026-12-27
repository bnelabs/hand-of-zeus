#![forbid(unsafe_code)]
//! Wegman–Zadeck Sparse Conditional Constant Propagation (SCCP) over pruned SSA `ZirFunction`.

use crate::arm64::FlagOperation as ArmFlagOp;
use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
use crate::x86::FlagOperation as X86FlagOp;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_SCCP_STEPS: usize = 250_000;

type SsaKey = (Space, u64, u32);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Lattice {
    Unseen,
    Constant(u128),
    Overdefined,
}

impl Lattice {
    fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Unseen, x) | (x, Self::Unseen) => x,
            (Self::Overdefined, _) | (_, Self::Overdefined) => Self::Overdefined,
            (Self::Constant(a), Self::Constant(b)) if a == b => Self::Constant(a),
            (Self::Constant(_), Self::Constant(_)) => Self::Overdefined,
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct SccpStats {
    pub constants_propagated: usize,
    pub phis_folded: usize,
    pub branches_folded: usize,
    pub blocks_pruned: usize,
}

fn ssa_key(v: &VarNode) -> SsaKey {
    (v.space, v.offset, v.version)
}

fn mask_u64(val: u64, bytes: u16) -> u64 {
    match bytes {
        0 => 0,
        1 => val & 0xff,
        2 => val & 0xffff,
        3 => val & 0xff_ffff,
        4 => val & 0xffff_ffff,
        5..=7 => {
            let bits = u32::from(bytes) * 8;
            val & ((1u64 << bits) - 1)
        }
        _ => val,
    }
}

fn all_ones_u128(bytes: u16) -> Option<u128> {
    if bytes == 0 || bytes > 16 {
        return None;
    }
    if bytes == 16 {
        Some(u128::MAX)
    } else {
        Some((1u128 << (u32::from(bytes) * 8)) - 1)
    }
}

/// Run full Wegman–Zadeck SCCP on an SSA `ZirFunction`, substituting constants, folding
/// constant branches/switches/phis, and pruning unreachable basic blocks.
pub fn run_sccp(func: &mut ZirFunction) -> SccpStats {
    if !func.is_ssa || func.blocks.is_empty() || func.entry >= func.blocks.len() {
        return SccpStats::default();
    }

    let num_blocks = func.blocks.len();
    let mut def_sizes: BTreeMap<SsaKey, u16> = BTreeMap::new();
    let mut users: BTreeMap<SsaKey, Vec<(usize, usize)>> = BTreeMap::new();

    for (bid, block) in func.blocks.iter().enumerate() {
        for (idx, insn) in block.insns.iter().enumerate() {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                def_sizes.insert(ssa_key(out), out.size);
            }
            let mut seen_in_insn = BTreeSet::new();
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() && inp.version > 0 && seen_in_insn.insert(ssa_key(inp)) {
                    users.entry(ssa_key(inp)).or_default().push((bid, idx));
                }
            }
        }
    }

    let mut values: BTreeMap<SsaKey, Lattice> = BTreeMap::new();
    let mut exec_edges: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut exec_blocks = vec![false; num_blocks];
    let mut cfg_worklist: VecDeque<(Option<usize>, usize)> = VecDeque::from([(None, func.entry)]);
    let mut ssa_worklist: VecDeque<(usize, usize)> = VecDeque::new();
    let mut steps = 0usize;

    let eval_node = |values: &BTreeMap<SsaKey, Lattice>, node: &VarNode| -> Lattice {
        match node.space {
            Space::Constant => Lattice::Constant(u128::from(mask_u64(node.offset, node.size))),
            Space::Stack | Space::Ram => Lattice::Overdefined,
            Space::Register | Space::Temp => {
                if node.version == 0 || node.size > 8 {
                    return Lattice::Overdefined;
                }
                let key = ssa_key(node);
                if def_sizes.get(&key).is_some_and(|&ds| node.size > ds) {
                    return Lattice::Overdefined;
                }
                match values.get(&key).copied().unwrap_or(Lattice::Unseen) {
                    Lattice::Unseen => Lattice::Unseen,
                    Lattice::Overdefined => Lattice::Overdefined,
                    Lattice::Constant(v) => {
                        Lattice::Constant(u128::from(mask_u64(v as u64, node.size)))
                    }
                }
            }
        }
    };

    let eval_insn = |bid: usize,
                     insn: &ZirInsn,
                     values: &BTreeMap<SsaKey, Lattice>,
                     exec_edges: &BTreeSet<(usize, usize)>|
     -> Lattice {
        let Some(out) = &insn.output else {
            return Lattice::Overdefined;
        };
        if !out.is_ssa_trackable() || out.version == 0 || out.size == 0 || out.size > 8 {
            return Lattice::Overdefined;
        }
        if insn.op == Op::Phi {
            let preds = &func.blocks[bid].predecessors;
            if insn.inputs.len() != preds.len() {
                return Lattice::Overdefined;
            }
            let mut acc = Lattice::Unseen;
            for (idx, inp) in insn.inputs.iter().enumerate() {
                let pred = preds[idx];
                if exec_edges.contains(&(pred, bid)) {
                    acc = acc.meet(eval_node(values, inp));
                    if acc == Lattice::Overdefined {
                        return Lattice::Overdefined;
                    }
                }
            }
            return acc;
        }
        if insn.op == Op::Select && insn.inputs.len() >= 3 {
            return match eval_node(values, &insn.inputs[0]) {
                Lattice::Unseen => Lattice::Unseen,
                Lattice::Constant(c) => eval_node(
                    values,
                    if c != 0 {
                        &insn.inputs[1]
                    } else {
                        &insn.inputs[2]
                    },
                ),
                Lattice::Overdefined => {
                    eval_node(values, &insn.inputs[1]).meet(eval_node(values, &insn.inputs[2]))
                }
            };
        }
        if insn.inputs.len() == 2 {
            let a = eval_node(values, &insn.inputs[0]);
            let b = eval_node(values, &insn.inputs[1]);
            match insn.op {
                Op::And | Op::Mul => {
                    if a == Lattice::Constant(0) || b == Lattice::Constant(0) {
                        return Lattice::Constant(0);
                    }
                }
                Op::Or => {
                    if let Some(ones) = all_ones_u128(out.size)
                        && (a == Lattice::Constant(ones) || b == Lattice::Constant(ones))
                    {
                        return Lattice::Constant(ones);
                    }
                }
                _ => {}
            }
        }
        match insn.op {
            Op::X86Flags(kind) => {
                if kind == X86FlagOp::Unknown || insn.inputs.len() < 2 {
                    return Lattice::Overdefined;
                }
                let lhs = match eval_node(values, &insn.inputs[0]) {
                    Lattice::Unseen => return Lattice::Unseen,
                    Lattice::Overdefined => return Lattice::Overdefined,
                    Lattice::Constant(v) => v as u64,
                };
                let rhs = match eval_node(values, &insn.inputs[1]) {
                    Lattice::Unseen => return Lattice::Unseen,
                    Lattice::Overdefined => return Lattice::Overdefined,
                    Lattice::Constant(v) => v as u64,
                };
                let extra = if let Some(ext_node) = insn.inputs.get(2) {
                    match eval_node(values, ext_node) {
                        Lattice::Unseen => return Lattice::Unseen,
                        Lattice::Overdefined => return Lattice::Overdefined,
                        Lattice::Constant(v) => v as u64,
                    }
                } else {
                    0
                };
                let sz = insn.inputs[0].size.max(1);
                return Lattice::Constant(u128::from(mask_u64(
                    kind.evaluate(lhs, rhs, sz, extra),
                    out.size,
                )));
            }
            Op::Arm64Flags(kind) => {
                if kind == ArmFlagOp::Unknown || insn.inputs.len() < 2 {
                    return Lattice::Overdefined;
                }
                let lhs = match eval_node(values, &insn.inputs[0]) {
                    Lattice::Unseen => return Lattice::Unseen,
                    Lattice::Overdefined => return Lattice::Overdefined,
                    Lattice::Constant(v) => v as u64,
                };
                let rhs = match eval_node(values, &insn.inputs[1]) {
                    Lattice::Unseen => return Lattice::Unseen,
                    Lattice::Overdefined => return Lattice::Overdefined,
                    Lattice::Constant(v) => v as u64,
                };
                let sz = insn.inputs[0].size.max(1);
                return match kind.evaluate(lhs, rhs, sz) {
                    Some(v) => Lattice::Constant(u128::from(mask_u64(v, out.size))),
                    None => Lattice::Overdefined,
                };
            }
            Op::InsertBits if insn.inputs.len() >= 3 => {
                let mut vals = [0u64; 3];
                for (i, inp) in insn.inputs[..3].iter().enumerate() {
                    match eval_node(values, inp) {
                        Lattice::Unseen => return Lattice::Unseen,
                        Lattice::Overdefined => return Lattice::Overdefined,
                        Lattice::Constant(v) => vals[i] = v as u64,
                    }
                }
                let shift = vals[2] as u32;
                if shift >= 64 {
                    return Lattice::Overdefined;
                }
                let mask = mask_u64(u64::MAX, insn.inputs[1].size).wrapping_shl(shift);
                let res = (vals[0] & !mask) | (vals[1].wrapping_shl(shift) & mask);
                return Lattice::Constant(u128::from(mask_u64(res, out.size)));
            }
            Op::UAddCarry if insn.inputs.len() >= 2 => {
                let a = match eval_node(values, &insn.inputs[0]) {
                    Lattice::Unseen => return Lattice::Unseen,
                    Lattice::Overdefined => return Lattice::Overdefined,
                    Lattice::Constant(v) => v,
                };
                let b = match eval_node(values, &insn.inputs[1]) {
                    Lattice::Unseen => return Lattice::Unseen,
                    Lattice::Overdefined => return Lattice::Overdefined,
                    Lattice::Constant(v) => v,
                };
                let limit = u128::from(mask_u64(u64::MAX, insn.inputs[0].size));
                return Lattice::Constant(u128::from(a + b > limit));
            }
            _ => {}
        }

        if insn.op.has_side_effects()
            || matches!(
                insn.op,
                Op::Load
                    | Op::Store
                    | Op::Call
                    | Op::CallInd
                    | Op::CallOther
                    | Op::Vector(_)
                    | Op::Opaque
                    | Op::Unimplemented
                    | Op::Clobber
                    | Op::X86Divide { .. }
                    | Op::Atomic(_)
            )
            || insn.note.as_deref() == Some("addr_of")
        {
            return Lattice::Overdefined;
        }

        let mut arg_vals = Vec::with_capacity(insn.inputs.len());
        let mut saw_unseen = false;
        for inp in &insn.inputs {
            match eval_node(values, inp) {
                Lattice::Overdefined => return Lattice::Overdefined,
                Lattice::Unseen => saw_unseen = true,
                Lattice::Constant(v) => arg_vals.push(v as u64),
            }
        }
        if saw_unseen {
            return Lattice::Unseen;
        }
        match crate::opt::evaluate_scalar(insn, &arg_vals) {
            Some(v) => Lattice::Constant(u128::from(mask_u64(v, out.size))),
            None => Lattice::Overdefined,
        }
    };

    let visit_terminator =
        |bid: usize,
         values: &BTreeMap<SsaKey, Lattice>,
         exec_edges: &BTreeSet<(usize, usize)>,
         cfg_worklist: &mut VecDeque<(Option<usize>, usize)>| {
            let block = &func.blocks[bid];
            let Some(last) = block.insns.last() else {
                for &succ in &block.successors {
                    if succ < num_blocks && !exec_edges.contains(&(bid, succ)) {
                        cfg_worklist.push_back((Some(bid), succ));
                    }
                }
                return;
            };
            match last.op {
                Op::CBranch => {
                    if let (Some(cond_node), Some(target_node)) =
                        (last.inputs.first(), last.inputs.get(1))
                        && block.successors.len() == 2
                    {
                        let s0 = block.successors[0];
                        let s1 = block.successors[1];
                        let taken = if s0 < num_blocks
                            && func.blocks[s0].start_address == target_node.offset
                        {
                            Some((s0, s1))
                        } else if s1 < num_blocks
                            && func.blocks[s1].start_address == target_node.offset
                        {
                            Some((s1, s0))
                        } else {
                            None
                        };
                        match eval_node(values, cond_node) {
                            Lattice::Unseen => return,
                            Lattice::Constant(c) if taken.is_some() => {
                                let (t_blk, f_blk) = taken.expect("checked Some");
                                let chosen = if c != 0 { t_blk } else { f_blk };
                                if chosen < num_blocks && !exec_edges.contains(&(bid, chosen)) {
                                    cfg_worklist.push_back((Some(bid), chosen));
                                }
                                return;
                            }
                            _ => {}
                        }
                    }
                    for &succ in &block.successors {
                        if succ < num_blocks && !exec_edges.contains(&(bid, succ)) {
                            cfg_worklist.push_back((Some(bid), succ));
                        }
                    }
                }
                Op::BranchInd => {
                    if let Some(target_node) = last.inputs.first() {
                        match eval_node(values, target_node) {
                            Lattice::Unseen => return,
                            Lattice::Constant(addr) => {
                                let matches: Vec<usize> = block
                                    .successors
                                    .iter()
                                    .copied()
                                    .filter(|&s| {
                                        s < num_blocks
                                            && func.blocks[s].start_address == addr as u64
                                    })
                                    .collect();
                                if matches.len() == 1 {
                                    let chosen = matches[0];
                                    if !exec_edges.contains(&(bid, chosen)) {
                                        cfg_worklist.push_back((Some(bid), chosen));
                                    }
                                    return;
                                }
                            }
                            Lattice::Overdefined => {}
                        }
                    }
                    for &succ in &block.successors {
                        if succ < num_blocks && !exec_edges.contains(&(bid, succ)) {
                            cfg_worklist.push_back((Some(bid), succ));
                        }
                    }
                }
                Op::Return | Op::X86InvalidOpcode | Op::X86Breakpoint => {}
                _ => {
                    for &succ in &block.successors {
                        if succ < num_blocks && !exec_edges.contains(&(bid, succ)) {
                            cfg_worklist.push_back((Some(bid), succ));
                        }
                    }
                }
            }
        };

    let visit_insn = |bid: usize,
                      idx: usize,
                      values: &mut BTreeMap<SsaKey, Lattice>,
                      exec_edges: &BTreeSet<(usize, usize)>,
                      ssa_worklist: &mut VecDeque<(usize, usize)>| {
        let insn = &func.blocks[bid].insns[idx];
        let Some(out) = &insn.output else {
            return;
        };
        if !out.is_ssa_trackable() || out.version == 0 {
            return;
        }
        let key = ssa_key(out);
        let old_lat = values.get(&key).copied().unwrap_or(Lattice::Unseen);
        if old_lat == Lattice::Overdefined {
            return;
        }
        let new_lat = old_lat.meet(eval_insn(bid, insn, values, exec_edges));
        if new_lat != old_lat {
            values.insert(key, new_lat);
            if let Some(dep_list) = users.get(&key) {
                for &loc in dep_list {
                    ssa_worklist.push_back(loc);
                }
            }
        }
    };

    while !cfg_worklist.is_empty() || !ssa_worklist.is_empty() {
        while let Some((from, to)) = cfg_worklist.pop_front() {
            steps += 1;
            if steps > MAX_SCCP_STEPS {
                return SccpStats::default();
            }
            if to >= num_blocks {
                continue;
            }
            if let Some(pred) = from
                && !exec_edges.insert((pred, to))
            {
                continue;
            }
            let first_visit = !exec_blocks[to];
            exec_blocks[to] = true;
            for (idx, insn) in func.blocks[to].insns.iter().enumerate() {
                if first_visit || insn.op == Op::Phi {
                    visit_insn(to, idx, &mut values, &exec_edges, &mut ssa_worklist);
                }
            }
            if first_visit {
                visit_terminator(to, &values, &exec_edges, &mut cfg_worklist);
            }
        }

        if let Some((bid, idx)) = ssa_worklist.pop_front() {
            steps += 1;
            if steps > MAX_SCCP_STEPS {
                return SccpStats::default();
            }
            if !exec_blocks.get(bid).copied().unwrap_or(false) {
                continue;
            }
            visit_insn(bid, idx, &mut values, &exec_edges, &mut ssa_worklist);
            let is_last = idx + 1 == func.blocks[bid].insns.len();
            if is_last {
                visit_terminator(bid, &values, &exec_edges, &mut cfg_worklist);
            }
        }
    }

    // Rewrite phase
    let mut stats = SccpStats::default();
    let ptr_bytes = match func.architecture.bits() {
        16 => 2,
        32 => 4,
        _ => 8,
    };

    // 1. Substitute constant SSA uses in executable blocks.
    for (bid, block) in func.blocks.iter_mut().enumerate() {
        if !exec_blocks[bid] {
            continue;
        }
        for insn in &mut block.insns {
            for inp in &mut insn.inputs {
                if let Lattice::Constant(c) = eval_node(&values, inp)
                    && inp.space != Space::Constant
                    && inp.size <= 8
                {
                    *inp = VarNode::constant(mask_u64(c as u64, inp.size), inp.size);
                    stats.constants_propagated += 1;
                }
            }
        }
    }

    // 2. Fold constant CBranch / BranchInd terminators.
    let mut dropped_edges: Vec<(usize, usize)> = Vec::new();
    for (bid, &is_exec) in exec_blocks.iter().enumerate().take(num_blocks) {
        if !is_exec {
            continue;
        }
        let Some(last) = func.blocks[bid].insns.last() else {
            continue;
        };
        if last.op == Op::CBranch
            && func.blocks[bid].successors.len() == 2
            && let (Some(cond_node), Some(target_node)) = (last.inputs.first(), last.inputs.get(1))
            && cond_node.space == Space::Constant
        {
            let s0 = func.blocks[bid].successors[0];
            let s1 = func.blocks[bid].successors[1];
            let target_addr = target_node.offset;
            let split = if s0 < num_blocks && func.blocks[s0].start_address == target_addr {
                Some((s0, s1))
            } else if s1 < num_blocks && func.blocks[s1].start_address == target_addr {
                Some((s1, s0))
            } else {
                None
            };
            if let Some((taken, fallthrough)) = split
                && taken != fallthrough
            {
                let (chosen, dropped) = if cond_node.offset != 0 {
                    (taken, fallthrough)
                } else {
                    (fallthrough, taken)
                };
                let chosen_addr = func.blocks[chosen].start_address;
                if let Some(term) = func.blocks[bid].insns.last_mut() {
                    term.op = Op::Branch;
                    term.inputs = vec![VarNode::constant(chosen_addr, ptr_bytes)];
                    term.note = None;
                }
                func.blocks[bid].successors = vec![chosen];
                dropped_edges.push((bid, dropped));
                stats.branches_folded += 1;
            }
        } else if last.op == Op::BranchInd
            && func.blocks[bid].successors.len() > 1
            && let Some(target_node) = last.inputs.first()
            && target_node.space == Space::Constant
        {
            let target_addr = target_node.offset;
            let matches: Vec<usize> = func.blocks[bid]
                .successors
                .iter()
                .copied()
                .filter(|&s| s < num_blocks && func.blocks[s].start_address == target_addr)
                .collect();
            if matches.len() == 1 {
                let chosen = matches[0];
                let old_succs = std::mem::take(&mut func.blocks[bid].successors);
                for s in old_succs {
                    if s != chosen {
                        dropped_edges.push((bid, s));
                    }
                }
                if let Some(term) = func.blocks[bid].insns.last_mut() {
                    term.op = Op::Branch;
                    term.inputs = vec![VarNode::constant(target_addr, ptr_bytes)];
                    term.note = None;
                }
                func.blocks[bid].successors = vec![chosen];
                stats.branches_folded += 1;
            }
        }
    }

    for (from, to) in dropped_edges {
        if to >= num_blocks {
            continue;
        }
        if let Some(pos) = func.blocks[to].predecessors.iter().position(|&p| p == from) {
            func.blocks[to].predecessors.remove(pos);
            for insn in &mut func.blocks[to].insns {
                if insn.op != Op::Phi {
                    break;
                }
                if pos < insn.inputs.len() {
                    insn.inputs.remove(pos);
                }
            }
        }
    }

    // 3. Recompute reachability from entry after branch folding.
    let mut reachable = vec![false; num_blocks];
    let mut q = VecDeque::from([func.entry]);
    reachable[func.entry] = true;
    while let Some(bid) = q.pop_front() {
        for &succ in &func.blocks[bid].successors {
            if succ < num_blocks && !reachable[succ] {
                reachable[succ] = true;
                q.push_back(succ);
            }
        }
    }

    // 4. Trim unreachable predecessors in surviving blocks and simplify folded Phis.
    for bid in 0..num_blocks {
        if !reachable[bid] {
            continue;
        }
        let mut keep_mask = Vec::with_capacity(func.blocks[bid].predecessors.len());
        let mut remaining_preds = Vec::new();
        for &p in &func.blocks[bid].predecessors {
            let keep = p < num_blocks && reachable[p] && func.blocks[p].successors.contains(&bid);
            keep_mask.push(keep);
            if keep {
                remaining_preds.push(p);
            }
        }
        if remaining_preds.len() != func.blocks[bid].predecessors.len() {
            func.blocks[bid].predecessors = remaining_preds;
            for insn in &mut func.blocks[bid].insns {
                if insn.op != Op::Phi {
                    break;
                }
                let old_inputs = std::mem::take(&mut insn.inputs);
                insn.inputs = old_inputs
                    .into_iter()
                    .enumerate()
                    .filter_map(|(i, v)| keep_mask.get(i).copied().unwrap_or(false).then_some(v))
                    .collect();
            }
        }

        let mut kept_phis = Vec::new();
        let mut converted_copies = Vec::new();
        let mut rest = Vec::new();
        for mut insn in std::mem::take(&mut func.blocks[bid].insns) {
            if insn.op == Op::Phi {
                let const_folded = insn.output.as_ref().is_some_and(|out| {
                    matches!(values.get(&ssa_key(out)), Some(Lattice::Constant(_)))
                });
                if const_folded || insn.inputs.is_empty() {
                    stats.phis_folded += 1;
                    continue;
                }
                if insn.inputs.len() == 1 {
                    insn.op = Op::Copy;
                    converted_copies.push(insn);
                    stats.phis_folded += 1;
                    continue;
                }
                kept_phis.push(insn);
            } else {
                rest.push(insn);
            }
        }
        let mut rebuilt = Vec::with_capacity(kept_phis.len() + converted_copies.len() + rest.len());
        rebuilt.extend(kept_phis);
        rebuilt.extend(converted_copies);
        rebuilt.extend(rest);
        func.blocks[bid].insns = rebuilt;
    }

    // 5. Compact unreachable blocks if any were pruned.
    let unreachable_count = reachable.iter().filter(|&&r| !r).count();
    if unreachable_count > 0 {
        stats.blocks_pruned = unreachable_count;
        let mut old_to_new = vec![None; num_blocks];
        let mut compacted = Vec::with_capacity(num_blocks - unreachable_count);
        for (old_id, mut block) in std::mem::take(&mut func.blocks).into_iter().enumerate() {
            if !reachable[old_id] {
                continue;
            }
            let new_id = compacted.len();
            old_to_new[old_id] = Some(new_id);
            block.id = new_id;
            compacted.push(block);
        }
        for block in &mut compacted {
            block.predecessors = block
                .predecessors
                .iter()
                .filter_map(|&p| old_to_new.get(p).copied().flatten())
                .collect();
            block.successors = block
                .successors
                .iter()
                .filter_map(|&s| old_to_new.get(s).copied().flatten())
                .collect();
        }
        func.entry = old_to_new[func.entry].unwrap_or(0);
        func.blocks = compacted;
    }

    stats
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ZirBlock;
    use crate::ssa::to_ssa;
    use zeus_core::arch::Architecture;

    #[test]
    fn sccp_folds_constant_branch_prunes_dead_block_and_propagates_across_phi() {
        let mut x = VarNode::reg("rax", 8);
        x.version = 0;
        let c = VarNode::reg("rcx", 1);
        let cond_src = VarNode::constant(5, 8);
        let mut func = ZirFunction {
            name: "sccp_branch_prune".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Eq,
                            output: Some(c.clone()),
                            inputs: vec![cond_src, VarNode::constant(5, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![c, VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    insns: vec![ZirInsn {
                        address: 0x1010,
                        op: Op::Copy,
                        output: Some(x.clone()),
                        inputs: vec![VarNode::constant(42, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1020,
                    insns: vec![ZirInsn {
                        address: 0x1020,
                        op: Op::Copy,
                        output: Some(x.clone()),
                        inputs: vec![VarNode::constant(999, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x1030,
                    insns: vec![ZirInsn {
                        address: 0x1030,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x],
                        note: None,
                    }],
                    predecessors: vec![1, 2],
                    successors: vec![],
                },
            ],
        };

        to_ssa(&mut func);
        let stats = run_sccp(&mut func);
        assert_eq!(stats.branches_folded, 1);
        assert_eq!(stats.blocks_pruned, 1);
        assert_eq!(func.blocks.len(), 3);
        let ret = func.blocks.last().unwrap().insns.last().unwrap();
        assert_eq!(ret.op, Op::Return);
        assert_eq!(ret.inputs[0], VarNode::constant(42, 8));
    }

    #[test]
    fn sccp_propagates_constant_through_loop_backedge_phi() {
        let k = VarNode::reg("rax", 8);
        let cond = VarNode::reg("rdi", 1);
        let mut func = ZirFunction {
            name: "sccp_loop_phi".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x2000,
                    insns: vec![ZirInsn {
                        address: 0x2000,
                        op: Op::Copy,
                        output: Some(k.clone()),
                        inputs: vec![VarNode::constant(7, 8)],
                        note: None,
                    }],
                    predecessors: vec![],
                    successors: vec![1],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x2004,
                    insns: vec![
                        ZirInsn {
                            address: 0x2004,
                            op: Op::Add,
                            output: Some(k.clone()),
                            inputs: vec![k.clone(), VarNode::constant(0, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2006,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cond, VarNode::constant(0x2004, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0, 1],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x2008,
                    insns: vec![ZirInsn {
                        address: 0x2008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![k],
                        note: None,
                    }],
                    predecessors: vec![1],
                    successors: vec![],
                },
            ],
        };

        to_ssa(&mut func);
        let stats = run_sccp(&mut func);
        assert!(stats.constants_propagated >= 1);
        assert!(stats.phis_folded >= 1);
        let ret = func.blocks[2].insns.last().unwrap();
        assert_eq!(ret.inputs[0], VarNode::constant(7, 8));
    }

    #[test]
    fn sccp_short_circuits_select_with_overdefined_untaken_arm() {
        let sel = VarNode::reg("rax", 8);
        let unknown = VarNode::reg("rsi", 8);
        let mut func = ZirFunction {
            name: "sccp_select".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x3000,
                insns: vec![
                    ZirInsn {
                        address: 0x3000,
                        op: Op::Select,
                        output: Some(sel.clone()),
                        inputs: vec![VarNode::constant(0, 1), unknown, VarNode::constant(123, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3004,
                        op: Op::Return,
                        output: None,
                        inputs: vec![sel],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };

        to_ssa(&mut func);
        let stats = run_sccp(&mut func);
        assert!(stats.constants_propagated >= 1);
        assert_eq!(func.blocks[0].insns[1].inputs[0], VarNode::constant(123, 8));
    }
}
