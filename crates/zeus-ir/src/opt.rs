//! Iterative SSA optimization passes: constant folding, algebraic simplification,
//! copy propagation, and dead code elimination (DCE).

use crate::arm64::{Condition, FlagOperation};
use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
use crate::ssa::DomTree;
use std::collections::{BTreeMap, HashMap};

type SsaKey = (Space, u64, u32);

fn ssa_key(value: &VarNode) -> SsaKey {
    (value.space, value.offset, value.version)
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub struct OptStats {
    pub folded: usize,
    pub propagated: usize,
    pub eliminated: usize,
    pub passes: usize,
    pub sccp_folded_branches: usize,
    pub sccp_pruned_blocks: usize,
    pub forwarded_loads: usize,
    pub dead_stores_removed: usize,
    pub cse_eliminated: usize,
}

/// Run fixed-point optimization passes over an SSA `ZirFunction`.
pub fn optimize(func: &mut ZirFunction) -> OptStats {
    let mut stats = OptStats::default();
    let mut dom: Option<DomTree> = None;
    let mut mem_dirty = true;
    for _ in 0..8 {
        stats.passes += 1;
        let sccp = crate::sccp::run_sccp(func);
        if sccp.branches_folded > 0 || sccp.blocks_pruned > 0 {
            dom = None;
        }
        if sccp.branches_folded > 0
            || sccp.blocks_pruned > 0
            || sccp.phis_folded > 0
            || sccp.constants_propagated > 0
        {
            mem_dirty = true;
        }
        let dom_ref = dom.get_or_insert_with(|| DomTree::compute(func));
        let (forwarded, dead_stores) = if mem_dirty {
            mem_dirty = false;
            crate::middle::forward_non_escaping_stack_loads_with_dom(func, dom_ref)
        } else {
            (0, 0)
        };
        let cse = gvn_cse_with_dom(func, dom_ref);
        let folded = lower_joined_flag_conditions(func)
            + simplify_arm64_conditions(func)
            + simplify_x86_conditions(func)
            + fold_x86_divides(func)
            + simplify_inserted_views(func)
            + simplify_boolean_selects(func)
            + fold_add_sub_constant_chains(func)
            + constant_fold_and_simplify(func)
            + crate::magic_div::recover_magic_divisions(func)
            + crate::magic_div::recover_magic_modulos(func);
        let (propagated, prop_touched_mem) = copy_and_const_propagate(func);
        if prop_touched_mem || cse > 0 || folded > 0 {
            mem_dirty = true;
        }
        let eliminated = dead_code_eliminate(func);
        stats.sccp_folded_branches += sccp.branches_folded;
        stats.sccp_pruned_blocks += sccp.blocks_pruned;
        stats.forwarded_loads += forwarded;
        stats.dead_stores_removed += dead_stores;
        stats.cse_eliminated += cse;
        stats.folded += folded + sccp.phis_folded + sccp.branches_folded + forwarded + cse;
        stats.propagated += propagated + sccp.constants_propagated;
        stats.eliminated += eliminated + sccp.blocks_pruned + dead_stores;
        if folded == 0
            && cse == 0
            && propagated == 0
            && eliminated == 0
            && forwarded == 0
            && dead_stores == 0
            && sccp.constants_propagated == 0
            && sccp.phis_folded == 0
            && sccp.branches_folded == 0
            && sccp.blocks_pruned == 0
        {
            break;
        }
    }
    stats
}

fn alloc_fresh_temp_id(func: &ZirFunction, used: &mut std::collections::BTreeSet<u64>) -> u64 {
    if used.is_empty() {
        for block in &func.blocks {
            for insn in &block.insns {
                for node in insn.inputs.iter().chain(insn.output.iter()) {
                    if node.space == Space::Temp {
                        used.insert(node.offset);
                    }
                }
            }
        }
    }
    let mut cand = 0x7000_0000_0000_0000_u64;
    while !used.insert(cand) {
        cand = cand.wrapping_add(1);
    }
    cand
}

fn simplify_x86_conditions(func: &mut ZirFunction) -> usize {
    if !func.is_ssa
        || !matches!(
            func.architecture,
            zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
        )
    {
        return 0;
    }
    use crate::x86::{Condition as C, FlagOperation as F};
    if !func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .any(|insn| matches!(insn.op, Op::X86Condition(_)))
    {
        return 0;
    }
    // Store owned flag inputs rather than instruction indices because later inserts shift indices.
    let producers: BTreeMap<_, _> = func
        .blocks
        .iter()
        .flat_map(|row| {
            row.insns.iter().filter_map(|insn| {
                let output = insn.output.as_ref()?;
                let Op::X86Flags(kind) = insn.op else {
                    return None;
                };
                if output.version == 0 || insn.inputs.len() < 2 {
                    return None;
                }
                Some((
                    ssa_key(output),
                    (
                        kind,
                        insn.inputs[0].clone(),
                        insn.inputs[1].clone(),
                        insn.inputs.get(2).cloned(),
                    ),
                ))
            })
        })
        .collect();
    let mut used_temps = std::collections::BTreeSet::new();
    let mut changed = 0;
    for block in 0..func.blocks.len() {
        let mut index = 0;
        while index < func.blocks[block].insns.len() {
            let insn = &func.blocks[block].insns[index];
            let (Op::X86Condition(condition), [flags]) = (insn.op, insn.inputs.as_slice()) else {
                index += 1;
                continue;
            };
            if flags.space == Space::Constant
                && let Some(val) = condition.evaluate(flags.offset)
            {
                let insn = &mut func.blocks[block].insns[index];
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(u64::from(val), 1)];
                insn.note = None;
                changed += 1;
                index += 1;
                continue;
            }
            let Some((kind, lhs, rhs, tail_first)) = producers.get(&ssa_key(flags)).cloned() else {
                index += 1;
                continue;
            };
            let (operation, swap, note) = match (kind, condition) {
                (F::Subtract, C::Sign | C::NotSign) => {
                    let is_sign = condition == C::Sign;
                    let (cmp_op, swap_zero) = if is_sign {
                        (Op::SLt, false)
                    } else {
                        (Op::SLe, true)
                    };
                    let tested = if rhs.space == Space::Constant && rhs.offset == 0 {
                        lhs.clone()
                    } else {
                        let addr = func.blocks[block].insns[index].address;
                        let tid = alloc_fresh_temp_id(func, &mut used_temps);
                        let t = VarNode::temp(tid, lhs.size).with_version(1);
                        func.blocks[block].insns.insert(
                            index,
                            ZirInsn {
                                address: addr,
                                op: Op::Sub,
                                output: Some(t.clone()),
                                inputs: vec![lhs, rhs],
                                note: None,
                            },
                        );
                        index += 1;
                        t
                    };
                    let zero = VarNode::constant(0, tested.size);
                    let inputs = if swap_zero {
                        vec![zero, tested]
                    } else {
                        vec![tested, zero]
                    };
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = cmp_op;
                    insn.inputs = inputs;
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (
                    F::And | F::Or | F::Xor,
                    C::Overflow | C::NotOverflow | C::Below | C::AboveOrEqual,
                ) => {
                    let val = u64::from(matches!(condition, C::NotOverflow | C::AboveOrEqual));
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = Op::Copy;
                    insn.inputs = vec![VarNode::constant(val, 1)];
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (F::Add | F::Subtract, C::Overflow | C::NotOverflow) => {
                    let is_ov = condition == C::Overflow;
                    if rhs.space == Space::Constant && rhs.offset == 0 {
                        let insn = &mut func.blocks[block].insns[index];
                        insn.op = Op::Copy;
                        insn.inputs = vec![VarNode::constant(u64::from(!is_ov), 1)];
                        insn.note = None;
                        changed += 1;
                        index += 1;
                        continue;
                    }
                    let addr = func.blocks[block].insns[index].address;
                    let width = lhs.size;
                    let res_op = if kind == F::Add { Op::Add } else { Op::Sub };
                    let mut fresh = |op: Op, inputs: Vec<VarNode>, idx: &mut usize| -> VarNode {
                        let tid = alloc_fresh_temp_id(func, &mut used_temps);
                        let t = VarNode::temp(tid, width).with_version(1);
                        func.blocks[block].insns.insert(
                            *idx,
                            ZirInsn {
                                address: addr,
                                op,
                                output: Some(t.clone()),
                                inputs,
                                note: None,
                            },
                        );
                        *idx += 1;
                        t
                    };
                    let res = fresh(res_op, vec![lhs.clone(), rhs.clone()], &mut index);
                    let t1 = if kind == F::Add {
                        fresh(Op::Xor, vec![lhs.clone(), res.clone()], &mut index)
                    } else {
                        fresh(Op::Xor, vec![lhs.clone(), rhs.clone()], &mut index)
                    };
                    let t2 = if kind == F::Add {
                        fresh(Op::Xor, vec![rhs, res], &mut index)
                    } else {
                        fresh(Op::Xor, vec![lhs, res], &mut index)
                    };
                    let both = fresh(Op::And, vec![t1, t2], &mut index);
                    let zero = VarNode::constant(0, width);
                    let insn = &mut func.blocks[block].insns[index];
                    if is_ov {
                        insn.op = Op::SLt;
                        insn.inputs = vec![both, zero];
                    } else {
                        insn.op = Op::SLe;
                        insn.inputs = vec![zero, both];
                    }
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (F::Subtract, condition) => {
                    let Some((operation, swap)) = condition.subtraction_comparison() else {
                        index += 1;
                        continue;
                    };
                    (operation, swap, None)
                }
                (F::Add, C::Below) => (Op::UAddCarry, false, None),
                (F::Add, C::Equal | C::NotEqual)
                    if rhs.space == Space::Constant && rhs.offset == 0 =>
                {
                    let op = if condition == C::Equal {
                        Op::Eq
                    } else {
                        Op::Ne
                    };
                    (op, false, None)
                }
                (F::Increment | F::Decrement, C::Below | C::AboveOrEqual)
                    if tail_first.is_some() =>
                {
                    func.blocks[block].insns[index].inputs = vec![tail_first.unwrap()];
                    changed += 1;
                    index += 1;
                    continue;
                }
                (F::FloatCompare, C::Below | C::BelowOrEqual | C::Equal | C::NotEqual) => {
                    let addr = func.blocks[block].insns[index].address;
                    let mut emit_fcmp = |cmp_note: &str, idx: &mut usize| -> VarNode {
                        let tid = alloc_fresh_temp_id(func, &mut used_temps);
                        let t = VarNode::temp(tid, 1).with_version(1);
                        func.blocks[block].insns.insert(
                            *idx,
                            ZirInsn {
                                address: addr,
                                op: Op::FCmp,
                                output: Some(t.clone()),
                                inputs: vec![lhs.clone(), rhs.clone()],
                                note: Some(cmp_note.to_owned()),
                            },
                        );
                        *idx += 1;
                        t
                    };
                    match condition {
                        C::Below | C::BelowOrEqual => {
                            let cmp_note = if condition == C::Below { ">=" } else { ">" };
                            let t = emit_fcmp(cmp_note, &mut index);
                            let insn = &mut func.blocks[block].insns[index];
                            insn.op = Op::Eq;
                            insn.inputs = vec![t, VarNode::constant(0, 1)];
                            insn.note = None;
                        }
                        C::Equal | C::NotEqual => {
                            let (n1, n2, comb) = if condition == C::Equal {
                                ("==", "unordered", Op::Or)
                            } else {
                                ("!=", "ordered", Op::And)
                            };
                            let t1 = emit_fcmp(n1, &mut index);
                            let t2 = emit_fcmp(n2, &mut index);
                            let insn = &mut func.blocks[block].insns[index];
                            insn.op = comb;
                            insn.inputs = vec![t1, t2];
                            insn.note = None;
                        }
                        _ => unreachable!(),
                    }
                    changed += 1;
                    index += 1;
                    continue;
                }
                (F::FloatCompare, C::Parity) => (Op::FCmp, false, Some("unordered")),
                (F::FloatCompare, C::NotParity) => (Op::FCmp, false, Some("ordered")),
                (F::FloatCompare, C::Above) => (Op::FCmp, false, Some(">")),
                (F::FloatCompare, C::AboveOrEqual) => (Op::FCmp, false, Some(">=")),
                (
                    F::And | F::Or | F::Xor,
                    C::Equal
                    | C::NotEqual
                    | C::Sign
                    | C::NotSign
                    | C::Less
                    | C::LessOrEqual
                    | C::Greater
                    | C::GreaterOrEqual,
                ) => {
                    let (cmp_op, swap_zero) = match condition {
                        C::Equal => (Op::Eq, false),
                        C::NotEqual => (Op::Ne, false),
                        C::Sign | C::Less => (Op::SLt, false),
                        C::NotSign | C::GreaterOrEqual => (Op::SLe, true),
                        C::LessOrEqual => (Op::SLe, false),
                        C::Greater => (Op::SLt, true),
                        _ => unreachable!(),
                    };
                    let tested = if lhs == rhs && matches!(kind, F::And | F::Or) {
                        lhs.clone()
                    } else {
                        let bit_op = match kind {
                            F::And => Op::And,
                            F::Or => Op::Or,
                            F::Xor => Op::Xor,
                            _ => unreachable!(),
                        };
                        let addr = func.blocks[block].insns[index].address;
                        let tid = alloc_fresh_temp_id(func, &mut used_temps);
                        let t = VarNode::temp(tid, lhs.size).with_version(1);
                        func.blocks[block].insns.insert(
                            index,
                            ZirInsn {
                                address: addr,
                                op: bit_op,
                                output: Some(t.clone()),
                                inputs: vec![lhs, rhs],
                                note: None,
                            },
                        );
                        index += 1;
                        t
                    };
                    let zero = VarNode::constant(0, tested.size);
                    let inputs = if swap_zero {
                        vec![zero, tested]
                    } else {
                        vec![tested, zero]
                    };
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = cmp_op;
                    insn.inputs = inputs;
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (
                    F::ShiftLeft | F::ShiftRight | F::ShiftArithmetic | F::Add,
                    C::Equal | C::NotEqual | C::Sign | C::NotSign,
                ) if !(matches!(kind, F::ShiftLeft | F::ShiftRight | F::ShiftArithmetic)
                    && rhs.space == Space::Constant
                    && rhs.offset == 0) =>
                {
                    let (cmp_op, swap_zero) = match condition {
                        C::Equal => (Op::Eq, false),
                        C::NotEqual => (Op::Ne, false),
                        C::Sign => (Op::SLt, false),
                        C::NotSign => (Op::SLe, true),
                        _ => unreachable!(),
                    };
                    let alu_op = match kind {
                        F::ShiftLeft => Op::Shl,
                        F::ShiftRight => Op::LShr,
                        F::ShiftArithmetic => Op::AShr,
                        F::Add => Op::Add,
                        _ => unreachable!(),
                    };
                    let addr = func.blocks[block].insns[index].address;
                    let tid = alloc_fresh_temp_id(func, &mut used_temps);
                    let t = VarNode::temp(tid, lhs.size).with_version(1);
                    func.blocks[block].insns.insert(
                        index,
                        ZirInsn {
                            address: addr,
                            op: alu_op,
                            output: Some(t.clone()),
                            inputs: vec![lhs, rhs],
                            note: None,
                        },
                    );
                    index += 1;
                    let zero = VarNode::constant(0, t.size);
                    let inputs = if swap_zero {
                        vec![zero, t]
                    } else {
                        vec![t, zero]
                    };
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = cmp_op;
                    insn.inputs = inputs;
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (
                    F::Decrement,
                    C::Equal
                    | C::NotEqual
                    | C::Less
                    | C::LessOrEqual
                    | C::Greater
                    | C::GreaterOrEqual,
                ) if rhs.space == Space::Constant => {
                    let Some((operation, swap)) = condition.subtraction_comparison() else {
                        index += 1;
                        continue;
                    };
                    (operation, swap, None)
                }
                (
                    F::Increment,
                    C::Equal
                    | C::NotEqual
                    | C::Less
                    | C::LessOrEqual
                    | C::Greater
                    | C::GreaterOrEqual,
                ) if rhs.space == Space::Constant && rhs.offset == 1 => {
                    let Some((operation, swap)) = condition.subtraction_comparison() else {
                        index += 1;
                        continue;
                    };
                    let bits = u32::from(lhs.size.clamp(1, 8)) * 8;
                    let neg1 = VarNode::constant(u64::MAX >> (64 - bits), lhs.size);
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = operation;
                    insn.inputs = if swap {
                        vec![neg1, lhs]
                    } else {
                        vec![lhs, neg1]
                    };
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (F::Increment | F::Decrement, C::Equal | C::NotEqual | C::Sign | C::NotSign) => {
                    let (cmp_op, swap_zero) = match condition {
                        C::Equal => (Op::Eq, false),
                        C::NotEqual => (Op::Ne, false),
                        C::Sign => (Op::SLt, false),
                        C::NotSign => (Op::SLe, true),
                        _ => unreachable!(),
                    };
                    let alu_op = if kind == F::Increment {
                        Op::Add
                    } else {
                        Op::Sub
                    };
                    let addr = func.blocks[block].insns[index].address;
                    let tid = alloc_fresh_temp_id(func, &mut used_temps);
                    let t = VarNode::temp(tid, lhs.size).with_version(1);
                    let one = VarNode::constant(1, lhs.size);
                    func.blocks[block].insns.insert(
                        index,
                        ZirInsn {
                            address: addr,
                            op: alu_op,
                            output: Some(t.clone()),
                            inputs: vec![lhs, one],
                            note: None,
                        },
                    );
                    index += 1;
                    let zero = VarNode::constant(0, t.size);
                    let inputs = if swap_zero {
                        vec![zero, t]
                    } else {
                        vec![t, zero]
                    };
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = cmp_op;
                    insn.inputs = inputs;
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                (F::BitTest, C::Below | C::AboveOrEqual) => {
                    let addr = func.blocks[block].insns[index].address;
                    let bits = u64::from(lhs.size.max(1)) * 8;
                    let mask_val = bits.saturating_sub(1);
                    let idx_node = if rhs.space == Space::Constant {
                        VarNode::constant(rhs.offset & mask_val, lhs.size)
                    } else {
                        let tid = alloc_fresh_temp_id(func, &mut used_temps);
                        let masked = VarNode::temp(tid, lhs.size).with_version(1);
                        func.blocks[block].insns.insert(
                            index,
                            ZirInsn {
                                address: addr,
                                op: Op::And,
                                output: Some(masked.clone()),
                                inputs: vec![rhs, VarNode::constant(mask_val, lhs.size)],
                                note: None,
                            },
                        );
                        index += 1;
                        masked
                    };
                    let sh_id = alloc_fresh_temp_id(func, &mut used_temps);
                    let shifted = VarNode::temp(sh_id, lhs.size).with_version(1);
                    func.blocks[block].insns.insert(
                        index,
                        ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(shifted.clone()),
                            inputs: vec![lhs, idx_node],
                            note: None,
                        },
                    );
                    index += 1;
                    let bit_id = alloc_fresh_temp_id(func, &mut used_temps);
                    let bit = VarNode::temp(bit_id, shifted.size).with_version(1);
                    func.blocks[block].insns.insert(
                        index,
                        ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(bit.clone()),
                            inputs: vec![shifted, VarNode::constant(1, 1)],
                            note: None,
                        },
                    );
                    index += 1;
                    let cmp_op = if condition == C::Below {
                        Op::Ne
                    } else {
                        Op::Eq
                    };
                    let zero = VarNode::constant(0, bit.size);
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = cmp_op;
                    insn.inputs = vec![bit, zero];
                    insn.note = None;
                    changed += 1;
                    index += 1;
                    continue;
                }
                _ => {
                    index += 1;
                    continue;
                }
            };
            let inputs = if swap { vec![rhs, lhs] } else { vec![lhs, rhs] };
            let insn = &mut func.blocks[block].insns[index];
            insn.op = operation;
            insn.inputs = inputs;
            insn.note = note.map(str::to_owned);
            changed += 1;
            index += 1;
        }
    }
    changed
}

fn fold_x86_divides(func: &mut ZirFunction) -> usize {
    if !func.is_ssa
        || !matches!(
            func.architecture,
            zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
        )
    {
        return 0;
    }
    let mut divides: BTreeMap<SsaKey, (VarNode, VarNode, VarNode, bool)> = BTreeMap::new();
    let mut ashrs: BTreeMap<SsaKey, (VarNode, u64)> = BTreeMap::new();
    let mut copies: BTreeMap<SsaKey, VarNode> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            let Some(out) = &insn.output else {
                continue;
            };
            if out.version == 0 {
                continue;
            }
            match (insn.op, insn.inputs.as_slice()) {
                (Op::X86Divide { signed }, [low, high, divisor]) => {
                    divides.insert(
                        ssa_key(out),
                        (low.clone(), high.clone(), divisor.clone(), signed),
                    );
                }
                (Op::AShr, [src, shift]) if shift.space == Space::Constant => {
                    ashrs.insert(ssa_key(out), (src.clone(), shift.offset));
                }
                (Op::Copy, [src]) => {
                    copies.insert(ssa_key(out), src.clone());
                }
                _ => {}
            }
        }
    }
    if divides.is_empty() {
        return 0;
    }
    let resolve_copy = |mut v: VarNode| -> VarNode {
        for _ in 0..8 {
            if let Some(next) = copies.get(&ssa_key(&v)) {
                v = next.clone();
            } else {
                break;
            }
        }
        v
    };
    let mut folded_pairs = std::collections::HashSet::new();
    let mut changed = 0usize;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            let (Op::Vector(crate::simd::VectorOp::Extract { lane, bytes }), [pair]) =
                (insn.op, insn.inputs.as_slice())
            else {
                continue;
            };
            if !matches!(lane, 0 | 1) {
                continue;
            }
            let pair_key = ssa_key(pair);
            let Some((low, high, divisor, signed)) = divides.get(&pair_key) else {
                continue;
            };
            let high_res = resolve_copy(high.clone());
            let low_res = resolve_copy(low.clone());
            let expected_shift = u64::from(bytes).saturating_mul(8).saturating_sub(1);
            let eligible = if !signed {
                high_res.space == Space::Constant && high_res.offset == 0
            } else {
                (high_res.space == Space::Constant && high_res.offset == 0)
                    || ashrs.get(&ssa_key(&high_res)).is_some_and(|(src, sh)| {
                        *sh == expected_shift
                            && ssa_key(&resolve_copy(src.clone())) == ssa_key(&low_res)
                    })
            };
            if !eligible {
                continue;
            }
            insn.op = match (signed, lane) {
                (false, 0) => Op::UDiv,
                (false, 1) => Op::URem,
                (true, 0) => Op::SDiv,
                (true, 1) => Op::SRem,
                _ => unreachable!(),
            };
            insn.inputs = vec![low.clone(), divisor.clone()];
            folded_pairs.insert(pair_key);
            changed += 1;
        }
    }
    if !folded_pairs.is_empty() {
        let mut live_pairs = std::collections::HashSet::new();
        for block in &func.blocks {
            for insn in &block.insns {
                for input in &insn.inputs {
                    let k = ssa_key(input);
                    if folded_pairs.contains(&k) {
                        live_pairs.insert(k);
                    }
                }
            }
        }
        for block in &mut func.blocks {
            for insn in &mut block.insns {
                if matches!(insn.op, Op::X86Divide { .. })
                    && let Some(out) = &insn.output
                    && folded_pairs.contains(&ssa_key(out))
                    && !live_pairs.contains(&ssa_key(out))
                {
                    insn.op = Op::Nop;
                    insn.output = None;
                    insn.inputs.clear();
                    changed += 1;
                }
            }
        }
    }
    changed
}

fn lower_joined_flag_conditions(func: &mut ZirFunction) -> usize {
    use crate::arm64::{Condition as AC, FlagOperation as AF};
    use crate::x86::{Condition as XC, FlagOperation as XF};

    let is_arm64 = func.architecture == zeus_core::arch::Architecture::Arm64;
    let is_x86 = matches!(
        func.architecture,
        zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
    );
    if !func.is_ssa || (!is_arm64 && !is_x86) {
        return 0;
    }
    let mut phis = BTreeMap::new();
    for (block, entry) in func.blocks.iter().enumerate() {
        for (index, insn) in entry.insns.iter().enumerate() {
            if insn.op == Op::Phi
                && insn.inputs.len() >= 2
                && insn.inputs.len() == entry.predecessors.len()
                && let Some(out) = &insn.output
            {
                phis.insert(ssa_key(out), (block, index));
            }
        }
    }
    if phis.is_empty() {
        return 0;
    }
    #[derive(Clone, Copy)]
    enum CondKind {
        X86(XC),
        Arm64(AC),
    }
    struct FlagPhiConsumer {
        pos: (usize, usize),
        key: SsaKey,
        phi_loc: (usize, usize),
        cond_kind: CondKind,
    }
    let mut consumers: Vec<FlagPhiConsumer> = Vec::new();
    let mut uses: BTreeMap<SsaKey, usize> = BTreeMap::new();
    let mut x86_defs: BTreeMap<SsaKey, &ZirInsn> = BTreeMap::new();
    let mut arm64_defs: BTreeMap<SsaKey, &ZirInsn> = BTreeMap::new();
    let mut temp_id = 0u64;
    for (block, entry) in func.blocks.iter().enumerate() {
        for (index, insn) in entry.insns.iter().enumerate() {
            for node in insn.inputs.iter().chain(insn.output.iter()) {
                if node.space == Space::Temp {
                    temp_id = temp_id.max(node.offset);
                }
            }
            for input in &insn.inputs {
                let key = ssa_key(input);
                if phis.contains_key(&key) {
                    *uses.entry(key).or_insert(0) += 1;
                }
            }
            if is_x86
                && let (Op::X86Condition(cond), [flags]) = (insn.op, insn.inputs.as_slice())
                && let Some(&loc) = phis.get(&ssa_key(flags))
            {
                consumers.push(FlagPhiConsumer {
                    pos: (block, index),
                    key: ssa_key(flags),
                    phi_loc: loc,
                    cond_kind: CondKind::X86(cond),
                });
            } else if is_arm64
                && let (Op::Arm64Condition(cond), [flags]) = (insn.op, insn.inputs.as_slice())
                && let Some(&loc) = phis.get(&ssa_key(flags))
            {
                consumers.push(FlagPhiConsumer {
                    pos: (block, index),
                    key: ssa_key(flags),
                    phi_loc: loc,
                    cond_kind: CondKind::Arm64(cond),
                });
            }
            if let Some(out) = &insn.output
                && out.version != 0
            {
                match insn.op {
                    Op::X86Flags(_) if insn.inputs.len() >= 2 => {
                        x86_defs.insert(ssa_key(out), insn);
                    }
                    Op::Arm64Flags(_) if insn.inputs.len() >= 2 => {
                        arm64_defs.insert(ssa_key(out), insn);
                    }
                    _ => {}
                }
            }
        }
    }
    if consumers.is_empty() {
        return 0;
    }
    let can_fold_x86 = |cond: XC, flags: &VarNode| -> Option<u64> {
        if flags.space == Space::Constant {
            return cond.evaluate(flags.offset).map(|_| 0);
        }
        let prod = x86_defs.get(&ssa_key(flags))?;
        let Op::X86Flags(kind) = prod.op else {
            return None;
        };
        let (lhs, rhs) = (&prod.inputs[0], &prod.inputs[1]);
        let ok = match kind {
            XF::Subtract => {
                cond.subtraction_comparison().is_some()
                    || matches!(
                        cond,
                        XC::Sign | XC::NotSign | XC::Overflow | XC::NotOverflow
                    )
            }
            XF::Add => {
                matches!(cond, XC::Below | XC::Overflow | XC::NotOverflow)
                    || (matches!(cond, XC::Equal | XC::NotEqual)
                        && rhs.space == Space::Constant
                        && rhs.offset == 0)
            }
            XF::And | XF::Or | XF::Xor => matches!(
                cond,
                XC::Overflow
                    | XC::NotOverflow
                    | XC::Below
                    | XC::AboveOrEqual
                    | XC::Equal
                    | XC::NotEqual
                    | XC::Sign
                    | XC::NotSign
                    | XC::Less
                    | XC::LessOrEqual
                    | XC::Greater
                    | XC::GreaterOrEqual
            ),
            XF::FloatCompare => matches!(
                cond,
                XC::Parity
                    | XC::NotParity
                    | XC::Above
                    | XC::AboveOrEqual
                    | XC::Below
                    | XC::BelowOrEqual
                    | XC::Equal
                    | XC::NotEqual
            ),
            _ => false,
        };
        let _ = lhs;
        ok.then_some(prod.address)
    };
    let can_fold_arm64 = |cond: AC, flags: &VarNode| -> Option<u64> {
        if flags.space == Space::Constant && flags.offset <= 0xf {
            return cond.evaluate(flags.offset).map(|_| 0);
        }
        let prod = arm64_defs.get(&ssa_key(flags))?;
        let Op::Arm64Flags(kind) = prod.op else {
            return None;
        };
        let (lhs, rhs) = (&prod.inputs[0], &prod.inputs[1]);
        let ok = match kind {
            AF::Subtract => {
                matches!(
                    cond,
                    AC::Eq
                        | AC::Ne
                        | AC::Hs
                        | AC::Lo
                        | AC::Hi
                        | AC::Ls
                        | AC::Ge
                        | AC::Lt
                        | AC::Gt
                        | AC::Le
                        | AC::Vs
                        | AC::Vc
                ) || (matches!(cond, AC::Pl | AC::Mi)
                    && rhs.space == Space::Constant
                    && rhs.offset == 0)
            }
            AF::Add => {
                matches!(cond, AC::Eq | AC::Ne | AC::Mi | AC::Pl | AC::Vs | AC::Vc)
                    || add_immediate_condition(cond, lhs, rhs).is_some()
            }
            AF::And | AF::AndNot => matches!(cond, AC::Eq | AC::Ne | AC::Mi | AC::Pl),
            AF::FloatCompare => matches!(
                cond,
                AC::Eq | AC::Ne | AC::Lo | AC::Mi | AC::Ls | AC::Ge | AC::Gt | AC::Vs | AC::Vc
            ),
            AF::Unknown => false,
        };
        ok.then_some(prod.address)
    };

    let mut rewrites = Vec::new();
    for c in consumers {
        let FlagPhiConsumer {
            pos: consumer,
            key,
            phi_loc: (phi_block, phi_index),
            cond_kind,
        } = c;
        if uses.get(&key).copied().unwrap_or(0) > 4 {
            continue;
        }
        let phi = &func.blocks[phi_block].insns[phi_index];
        let edges = &func.blocks[phi_block].predecessors;
        let arms: Option<Vec<_>> = edges
            .iter()
            .zip(&phi.inputs)
            .map(|(&edge, flags)| {
                if ssa_key(flags) == key {
                    return None;
                }
                let addr = match cond_kind {
                    CondKind::X86(c) => can_fold_x86(c, flags)?,
                    CondKind::Arm64(c) => can_fold_arm64(c, flags)?,
                };
                Some((edge, addr, flags.clone()))
            })
            .collect();
        if let Some(arms) = arms {
            rewrites.push((consumer, phi_block, phi.address, cond_kind, arms));
        }
    }
    let changes = rewrites.len();
    let mut insertions: BTreeMap<usize, Vec<ZirInsn>> = BTreeMap::new();
    let mut phi_insertions: BTreeMap<usize, Vec<ZirInsn>> = BTreeMap::new();
    for ((c_block, c_index), phi_block, phi_addr, cond_kind, arms) in rewrites {
        temp_id = temp_id.wrapping_add(1);
        let phi_out = VarNode::temp(temp_id, 1).with_version(1);
        let mut new_inputs = Vec::with_capacity(arms.len());
        for (edge, prod_addr, flags) in arms {
            temp_id = temp_id.wrapping_add(1);
            let arm_out = VarNode::temp(temp_id, 1).with_version(1);
            let (cond_op, arm_addr) = match cond_kind {
                CondKind::X86(c) => (
                    Op::X86Condition(c),
                    if prod_addr != 0 { prod_addr } else { phi_addr },
                ),
                CondKind::Arm64(c) => (
                    Op::Arm64Condition(c),
                    if prod_addr != 0 { prod_addr } else { phi_addr },
                ),
            };
            insertions.entry(edge).or_default().push(ZirInsn {
                address: arm_addr,
                op: cond_op,
                output: Some(arm_out.clone()),
                inputs: vec![flags],
                note: None,
            });
            new_inputs.push(arm_out);
        }
        phi_insertions.entry(phi_block).or_default().push(ZirInsn {
            address: phi_addr,
            op: Op::Phi,
            output: Some(phi_out.clone()),
            inputs: new_inputs,
            note: None,
        });
        let consumer_insn = &mut func.blocks[c_block].insns[c_index];
        consumer_insn.op = Op::Copy;
        consumer_insn.inputs = vec![phi_out];
        consumer_insn.note = None;
    }
    for (block, new_phis) in phi_insertions {
        func.blocks[block].insns.splice(0..0, new_phis);
    }
    for (block, instructions) in insertions {
        let list = &mut func.blocks[block].insns;
        let at = list.len()
            - usize::from(list.last().is_some_and(|insn| {
                matches!(
                    insn.op,
                    Op::Branch | Op::BranchInd | Op::CBranch | Op::Return
                )
            }));
        list.splice(at..at, instructions);
    }
    changes
}

fn simplify_inserted_views(func: &mut ZirFunction) -> usize {
    if !func.is_ssa
        || !matches!(
            func.architecture,
            zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
        )
    {
        return 0;
    }
    let key = |value: &VarNode| (value.space, value.offset, value.version);
    let inserts: BTreeMap<_, _> = func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(
            |insn| match (insn.op, insn.output.as_ref(), insn.inputs.as_slice()) {
                (Op::InsertBits, Some(out), [_, value, position])
                    if out.version != 0
                        && position.space == Space::Constant
                        && position.offset == 0 =>
                {
                    Some((key(out), value.clone()))
                }
                _ => None,
            },
        )
        .collect();
    if inserts.is_empty() {
        return 0;
    }
    let mut changed = 0;
    for input in func
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.insns)
        .flat_map(|insn| &mut insn.inputs)
    {
        if let Some(value) = inserts.get(&key(input))
            && input.size == value.size
        {
            *input = value.clone();
            changed += 1;
        }
    }
    changed
}

fn invert_comparison_op(op: Op) -> Option<(Op, bool)> {
    Some(match op {
        Op::Eq => (Op::Ne, false),
        Op::Ne => (Op::Eq, false),
        Op::ULt => (Op::ULe, true),
        Op::ULe => (Op::ULt, true),
        Op::SLt => (Op::SLe, true),
        Op::SLe => (Op::SLt, true),
        _ => return None,
    })
}

fn is_bool01_var(
    defs: &BTreeMap<SsaKey, (Op, Vec<VarNode>, u16)>,
    node: &VarNode,
    depth: u8,
) -> bool {
    if depth == 0 {
        return false;
    }
    if node.space == Space::Constant {
        return node.size == 1 && node.offset <= 1;
    }
    if !node.is_ssa_trackable() || node.version == 0 || node.size != 1 {
        return false;
    }
    let Some((op, inputs, _)) = defs.get(&ssa_key(node)) else {
        return false;
    };
    match op {
        Op::Eq
        | Op::Ne
        | Op::ULt
        | Op::ULe
        | Op::SLt
        | Op::SLe
        | Op::FCmp
        | Op::Arm64Condition(_)
        | Op::X86Condition(_)
        | Op::UAddCarry => true,
        Op::Copy => inputs
            .first()
            .is_some_and(|v| is_bool01_var(defs, v, depth - 1)),
        Op::And | Op::Or | Op::Xor => {
            inputs.len() == 2 && inputs.iter().all(|v| is_bool01_var(defs, v, depth - 1))
        }
        Op::Select => inputs.len() == 3 && inputs.iter().all(|v| is_bool01_var(defs, v, depth - 1)),
        _ => false,
    }
}

fn unwrap_bool_negation(
    defs: &BTreeMap<SsaKey, (Op, Vec<VarNode>, u16)>,
    node: &VarNode,
) -> Option<VarNode> {
    if !node.is_ssa_trackable() || node.version == 0 || node.size != 1 {
        return None;
    }
    let (op, inputs, _) = defs.get(&ssa_key(node))?;
    match op {
        Op::Eq if inputs.len() == 2 => {
            if inputs[1].space == Space::Constant
                && inputs[1].offset == 0
                && is_bool01_var(defs, &inputs[0], 8)
            {
                Some(inputs[0].clone())
            } else if inputs[0].space == Space::Constant
                && inputs[0].offset == 0
                && is_bool01_var(defs, &inputs[1], 8)
            {
                Some(inputs[1].clone())
            } else {
                None
            }
        }
        Op::Xor if inputs.len() == 2 => {
            if inputs[1].space == Space::Constant
                && inputs[1].offset == 1
                && is_bool01_var(defs, &inputs[0], 8)
            {
                Some(inputs[0].clone())
            } else if inputs[0].space == Space::Constant
                && inputs[0].offset == 1
                && is_bool01_var(defs, &inputs[1], 8)
            {
                Some(inputs[1].clone())
            } else {
                None
            }
        }
        _ => None,
    }
}

fn same_bool_expr(
    defs: &BTreeMap<SsaKey, (Op, Vec<VarNode>, u16)>,
    a: &VarNode,
    b: &VarNode,
    depth: u8,
) -> bool {
    if a == b {
        return true;
    }
    if depth == 0
        || !a.is_ssa_trackable()
        || !b.is_ssa_trackable()
        || a.version == 0
        || b.version == 0
    {
        return false;
    }
    let (Some((op_a, in_a, _)), Some((op_b, in_b, _))) =
        (defs.get(&ssa_key(a)), defs.get(&ssa_key(b)))
    else {
        return false;
    };
    if op_a != op_b || in_a.len() != in_b.len() {
        return false;
    }
    match op_a {
        Op::Eq | Op::Ne | Op::And | Op::Or | Op::Xor if in_a.len() == 2 => {
            (same_bool_expr(defs, &in_a[0], &in_b[0], depth - 1)
                && same_bool_expr(defs, &in_a[1], &in_b[1], depth - 1))
                || (same_bool_expr(defs, &in_a[0], &in_b[1], depth - 1)
                    && same_bool_expr(defs, &in_a[1], &in_b[0], depth - 1))
        }
        Op::ULt | Op::ULe | Op::SLt | Op::SLe | Op::FCmp | Op::Copy => in_a
            .iter()
            .zip(in_b)
            .all(|(x, y)| same_bool_expr(defs, x, y, depth - 1)),
        _ => false,
    }
}

fn are_logical_negations(
    defs: &BTreeMap<SsaKey, (Op, Vec<VarNode>, u16)>,
    a: &VarNode,
    b: &VarNode,
) -> bool {
    if unwrap_bool_negation(defs, a).as_ref() == Some(b)
        || unwrap_bool_negation(defs, b).as_ref() == Some(a)
    {
        return true;
    }
    if a.space == Space::Constant && b.space == Space::Constant && a.size == 1 && b.size == 1 {
        return (a.offset == 0 && b.offset == 1) || (a.offset == 1 && b.offset == 0);
    }
    if !a.is_ssa_trackable() || !b.is_ssa_trackable() || a.version == 0 || b.version == 0 {
        return false;
    }
    let (Some((op_a, in_a, _)), Some((op_b, in_b, _))) =
        (defs.get(&ssa_key(a)), defs.get(&ssa_key(b)))
    else {
        return false;
    };
    if in_a.len() != 2 || in_b.len() != 2 {
        return false;
    }
    match (op_a, op_b) {
        (Op::Eq, Op::Ne) | (Op::Ne, Op::Eq) => {
            (in_a[0] == in_b[0] && in_a[1] == in_b[1]) || (in_a[0] == in_b[1] && in_a[1] == in_b[0])
        }
        (Op::ULt, Op::ULe) | (Op::ULe, Op::ULt) | (Op::SLt, Op::SLe) | (Op::SLe, Op::SLt) => {
            in_a[0] == in_b[1] && in_a[1] == in_b[0]
        }
        _ => false,
    }
}

fn simplify_boolean_selects(func: &mut ZirFunction) -> usize {
    if !func.is_ssa {
        return 0;
    }
    let defs: BTreeMap<SsaKey, (Op, Vec<VarNode>, u16)> = func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let out = insn
                .output
                .as_ref()
                .filter(|o| o.is_ssa_trackable() && o.version > 0)?;
            Some((ssa_key(out), (insn.op, insn.inputs.clone(), out.size)))
        })
        .collect();
    let mut used_temps = std::collections::BTreeSet::new();
    let mut changed = 0usize;

    for block_idx in 0..func.blocks.len() {
        let mut idx = 0usize;
        while idx < func.blocks[block_idx].insns.len() {
            let insn = &func.blocks[block_idx].insns[idx];
            let Some(out_size) = insn.output.as_ref().map(|o| o.size) else {
                idx += 1;
                continue;
            };
            if out_size != 1 {
                idx += 1;
                continue;
            }
            match insn.op {
                Op::Eq if insn.inputs.len() == 2 => {
                    let (a, b) = (&insn.inputs[0], &insn.inputs[1]);
                    let other = if b.space == Space::Constant && b.offset == 0 {
                        Some((a, 0u64))
                    } else if a.space == Space::Constant && a.offset == 0 {
                        Some((b, 0u64))
                    } else if b.space == Space::Constant && b.offset == 1 {
                        Some((a, 1u64))
                    } else if a.space == Space::Constant && a.offset == 1 {
                        Some((b, 1u64))
                    } else {
                        None
                    };
                    if let Some((target, 1)) = other
                        && is_bool01_var(&defs, target, 8)
                    {
                        let t = target.clone();
                        let insn_m = &mut func.blocks[block_idx].insns[idx];
                        insn_m.op = Op::Copy;
                        insn_m.inputs = vec![t];
                        changed += 1;
                        idx += 1;
                        continue;
                    }
                    if let Some((target, 0)) = other {
                        if let Some(unwrapped) = unwrap_bool_negation(&defs, target) {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Copy;
                            insn_m.inputs = vec![unwrapped];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if target.is_ssa_trackable()
                            && target.version > 0
                            && let Some((cmp_op, cmp_in, _)) = defs.get(&ssa_key(target))
                            && cmp_in.len() == 2
                            && let Some((inv_op, swap)) = invert_comparison_op(*cmp_op)
                        {
                            let new_in = if swap {
                                vec![cmp_in[1].clone(), cmp_in[0].clone()]
                            } else {
                                cmp_in.clone()
                            };
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = inv_op;
                            insn_m.inputs = new_in;
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                    }
                }
                Op::Ne if insn.inputs.len() == 2 => {
                    let (a, b) = (&insn.inputs[0], &insn.inputs[1]);
                    let zero_other = if b.space == Space::Constant && b.offset == 0 {
                        Some(a)
                    } else if a.space == Space::Constant && a.offset == 0 {
                        Some(b)
                    } else {
                        None
                    };
                    if let Some(target) = zero_other
                        && is_bool01_var(&defs, target, 8)
                    {
                        let t = target.clone();
                        let insn_m = &mut func.blocks[block_idx].insns[idx];
                        insn_m.op = Op::Copy;
                        insn_m.inputs = vec![t];
                        changed += 1;
                        idx += 1;
                        continue;
                    }
                }
                Op::And if insn.inputs.len() == 2 => {
                    let (a, b) = (&insn.inputs[0], &insn.inputs[1]);
                    if is_bool01_var(&defs, a, 8) && is_bool01_var(&defs, b, 8) {
                        if same_bool_expr(&defs, a, b, 4)
                            || (b.space == Space::Constant && b.offset == 1)
                        {
                            let repl = a.clone();
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Copy;
                            insn_m.inputs = vec![repl];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if a.space == Space::Constant && a.offset == 1 {
                            let repl = b.clone();
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Copy;
                            insn_m.inputs = vec![repl];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if are_logical_negations(&defs, a, b) {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Copy;
                            insn_m.inputs = vec![VarNode::constant(0, 1)];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                    }
                }
                Op::Or if insn.inputs.len() == 2 => {
                    let (a, b) = (&insn.inputs[0], &insn.inputs[1]);
                    if is_bool01_var(&defs, a, 8) && is_bool01_var(&defs, b, 8) {
                        if same_bool_expr(&defs, a, b, 4) {
                            let repl = a.clone();
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Copy;
                            insn_m.inputs = vec![repl];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if (a.space == Space::Constant && a.offset == 1)
                            || (b.space == Space::Constant && b.offset == 1)
                            || are_logical_negations(&defs, a, b)
                        {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Copy;
                            insn_m.inputs = vec![VarNode::constant(1, 1)];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                    }
                }
                Op::Select if insn.inputs.len() == 3 => {
                    let c = insn.inputs[0].clone();
                    let t = insn.inputs[1].clone();
                    let f = insn.inputs[2].clone();
                    if is_bool01_var(&defs, &c, 8)
                        && is_bool01_var(&defs, &t, 8)
                        && is_bool01_var(&defs, &f, 8)
                    {
                        if f.space == Space::Constant && f.offset == 0 {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::And;
                            insn_m.inputs = vec![c, t];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if t.space == Space::Constant && t.offset == 1 {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Or;
                            insn_m.inputs = vec![c, f];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if same_bool_expr(&defs, &c, &t, 4) {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Or;
                            insn_m.inputs = vec![c, f];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if same_bool_expr(&defs, &c, &f, 4) {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::And;
                            insn_m.inputs = vec![c, t];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if are_logical_negations(&defs, &c, &f) {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Or;
                            insn_m.inputs = vec![f, t];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if are_logical_negations(&defs, &c, &t) {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::And;
                            insn_m.inputs = vec![t, f];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if t.space == Space::Constant && t.offset == 0 {
                            let addr = func.blocks[block_idx].insns[idx].address;
                            let not_c = if let Some(unwrapped) = unwrap_bool_negation(&defs, &c) {
                                unwrapped
                            } else if c.is_ssa_trackable()
                                && c.version > 0
                                && let Some((cmp_op, cmp_in, _)) = defs.get(&ssa_key(&c))
                                && cmp_in.len() == 2
                                && let Some((inv_op, swap)) = invert_comparison_op(*cmp_op)
                            {
                                let tid = alloc_fresh_temp_id(func, &mut used_temps);
                                let nv = VarNode::temp(tid, 1).with_version(1);
                                let new_in = if swap {
                                    vec![cmp_in[1].clone(), cmp_in[0].clone()]
                                } else {
                                    cmp_in.clone()
                                };
                                func.blocks[block_idx].insns.insert(
                                    idx,
                                    ZirInsn {
                                        address: addr,
                                        op: inv_op,
                                        output: Some(nv.clone()),
                                        inputs: new_in,
                                        note: None,
                                    },
                                );
                                idx += 1;
                                nv
                            } else {
                                let tid = alloc_fresh_temp_id(func, &mut used_temps);
                                let nv = VarNode::temp(tid, 1).with_version(1);
                                func.blocks[block_idx].insns.insert(
                                    idx,
                                    ZirInsn {
                                        address: addr,
                                        op: Op::Eq,
                                        output: Some(nv.clone()),
                                        inputs: vec![c, VarNode::constant(0, 1)],
                                        note: None,
                                    },
                                );
                                idx += 1;
                                nv
                            };
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::And;
                            insn_m.inputs = vec![not_c, f];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                        if f.space == Space::Constant
                            && f.offset == 1
                            && let Some(unwrapped) = unwrap_bool_negation(&defs, &c)
                        {
                            let insn_m = &mut func.blocks[block_idx].insns[idx];
                            insn_m.op = Op::Or;
                            insn_m.inputs = vec![unwrapped, t];
                            changed += 1;
                            idx += 1;
                            continue;
                        }
                    }
                }
                _ => {}
            }
            idx += 1;
        }
    }
    changed
}

fn fold_x86_flags(insn: &ZirInsn) -> Option<u64> {
    let Op::X86Flags(kind) = insn.op else {
        return None;
    };
    if kind == crate::x86::FlagOperation::Unknown {
        return Some(0);
    }
    let [a, b, ..] = insn.inputs.as_slice() else {
        return None;
    };
    if let Some(extra) = insn.inputs.get(2)
        && extra.space != Space::Constant
    {
        return None;
    }
    let extra = insn.inputs.get(2).map_or(0, |value| value.offset);
    if a == b
        && matches!(
            kind,
            crate::x86::FlagOperation::Xor | crate::x86::FlagOperation::Subtract
        )
    {
        return Some(kind.evaluate(0, 0, a.size, extra));
    }
    (a.space == Space::Constant && b.space == Space::Constant)
        .then(|| kind.evaluate(a.offset, b.offset, a.size, extra))
}

fn simplify_arm64_conditions(func: &mut ZirFunction) -> usize {
    if !func.is_ssa
        || !func
            .blocks
            .iter()
            .flat_map(|block| &block.insns)
            .any(|insn| matches!(insn.op, Op::Arm64Condition(_)))
    {
        return 0;
    }
    let producers: BTreeMap<_, _> = func
        .blocks
        .iter()
        .flat_map(|block| {
            block.insns.iter().enumerate().map(move |(index, insn)| {
                (
                    insn,
                    index.checked_sub(1).and_then(|p| block.insns.get(p)),
                    block.insns.get(index + 1),
                )
            })
        })
        .filter_map(|(insn, prev, next)| {
            let Op::Arm64Flags(kind) = insn.op else {
                return None;
            };
            let [lhs, rhs] = insn.inputs.as_slice() else {
                return None;
            };
            let out = insn.output.as_ref().filter(|out| out.version != 0)?;
            let match_op = |cand: &ZirInsn| {
                cand.address == insn.address
                    && cand.inputs == insn.inputs
                    && matches!(
                        (kind, cand.op),
                        (FlagOperation::Subtract, Op::Sub)
                            | (FlagOperation::Add, Op::Add)
                            | (FlagOperation::And, Op::And)
                    )
            };
            let result = next
                .filter(|c| match_op(c))
                .or_else(|| prev.filter(|c| match_op(c)))
                .and_then(|matched| matched.output.as_ref())
                .filter(|result| result.size == lhs.size)
                .cloned();
            Some((
                (out.space, out.offset, out.version),
                (kind, lhs.clone(), rhs.clone(), result),
            ))
        })
        .collect();
    let keep_cv_keys: std::collections::BTreeSet<SsaKey> = func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let (Op::And, [_, mask], Some(out)) = (insn.op, insn.inputs.as_slice(), &insn.output)
            else {
                return None;
            };
            (out.version != 0 && out.size == 1 && mask.space == Space::Constant && mask.offset == 3)
                .then_some(ssa_key(out))
        })
        .collect();
    let nz_or_producers: BTreeMap<SsaKey, VarNode> = func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let (Op::Or, [a, b], Some(out)) = (insn.op, insn.inputs.as_slice(), &insn.output)
            else {
                return None;
            };
            if out.version == 0 || out.size != 1 {
                return None;
            }
            if keep_cv_keys.contains(&ssa_key(b)) && producers.contains_key(&ssa_key(a)) {
                Some((ssa_key(out), a.clone()))
            } else if keep_cv_keys.contains(&ssa_key(a)) && producers.contains_key(&ssa_key(b)) {
                Some((ssa_key(out), b.clone()))
            } else {
                None
            }
        })
        .collect();
    let select_producers: BTreeMap<_, _> = func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let Op::Select = insn.op else {
                return None;
            };
            let [cond_outer, calc_flags, fallback] = insn.inputs.as_slice() else {
                return None;
            };
            let out = insn.output.as_ref().filter(|out| out.version != 0)?;
            (fallback.space == Space::Constant && fallback.offset <= 0xf).then(|| {
                (
                    (out.space, out.offset, out.version),
                    (cond_outer.clone(), calc_flags.clone(), fallback.offset),
                )
            })
        })
        .collect();
    let all_flag_selects: BTreeMap<SsaKey, (VarNode, VarNode, VarNode)> = func
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let Op::Select = insn.op else {
                return None;
            };
            let [cond_outer, t_flags, f_flags] = insn.inputs.as_slice() else {
                return None;
            };
            let out = insn
                .output
                .as_ref()
                .filter(|out| out.version != 0 && out.size == 1)?;
            Some((
                ssa_key(out),
                (cond_outer.clone(), t_flags.clone(), f_flags.clone()),
            ))
        })
        .collect();
    fn can_resolve_flags(
        v: &VarNode,
        producers: &BTreeMap<SsaKey, (FlagOperation, VarNode, VarNode, Option<VarNode>)>,
        nz_or: &BTreeMap<SsaKey, VarNode>,
        selects: &BTreeMap<SsaKey, (VarNode, VarNode, VarNode)>,
        depth: u8,
    ) -> bool {
        if depth == 0 {
            return false;
        }
        if v.space == Space::Constant && v.offset <= 0xf {
            return true;
        }
        if v.version == 0 {
            return false;
        }
        let k = ssa_key(v);
        if producers.contains_key(&k) || nz_or.contains_key(&k) {
            return true;
        }
        if let Some((_, a, b)) = selects.get(&k) {
            return can_resolve_flags(a, producers, nz_or, selects, depth - 1)
                && can_resolve_flags(b, producers, nz_or, selects, depth - 1);
        }
        false
    }
    let mut used_temps = std::collections::BTreeSet::new();
    let mut changed = 0;
    for block_idx in 0..func.blocks.len() {
        let mut idx = 0;
        while idx < func.blocks[block_idx].insns.len() {
            let (cond, flags) = {
                let insn = &func.blocks[block_idx].insns[idx];
                let (Op::Arm64Condition(cond), [flags]) = (insn.op, insn.inputs.as_slice()) else {
                    idx += 1;
                    continue;
                };
                (cond, flags.clone())
            };
            if cond == Condition::Always {
                let insn = &mut func.blocks[block_idx].insns[idx];
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(1, 1)];
                changed += 1;
                idx += 1;
                continue;
            }
            if matches!(
                cond,
                Condition::Eq | Condition::Ne | Condition::Mi | Condition::Pl
            ) && let Some(nz_flags) = nz_or_producers.get(&ssa_key(&flags))
                && ssa_key(nz_flags) != ssa_key(&flags)
                && !nz_or_producers.contains_key(&ssa_key(nz_flags))
            {
                func.blocks[block_idx].insns[idx].inputs[0] = nz_flags.clone();
                changed += 1;
                continue;
            }
            if let Some((cond_outer, calc_flags, fallback_imm)) =
                select_producers.get(&(flags.space, flags.offset, flags.version))
                && let Some(fallback_holds) = cond.evaluate(*fallback_imm)
            {
                let addr = func.blocks[block_idx].insns[idx].address;
                let tid = alloc_fresh_temp_id(func, &mut used_temps);
                let inner = VarNode::temp(tid, 1).with_version(1);
                func.blocks[block_idx].insns.insert(
                    idx,
                    ZirInsn {
                        address: addr,
                        op: Op::Arm64Condition(cond),
                        output: Some(inner.clone()),
                        inputs: vec![calc_flags.clone()],
                        note: None,
                    },
                );
                idx += 1;
                let insn = &mut func.blocks[block_idx].insns[idx];
                if !fallback_holds {
                    insn.op = Op::And;
                    insn.inputs = vec![cond_outer.clone(), inner];
                } else {
                    insn.op = Op::Select;
                    insn.inputs = vec![cond_outer.clone(), inner, VarNode::constant(1, 1)];
                }
                insn.note = None;
                changed += 1;
                idx += 1;
                continue;
            }
            if let Some((cond_outer, t_flags, f_flags)) = all_flag_selects.get(&ssa_key(&flags))
                && can_resolve_flags(t_flags, &producers, &nz_or_producers, &all_flag_selects, 4)
                && can_resolve_flags(f_flags, &producers, &nz_or_producers, &all_flag_selects, 4)
                && (t_flags.space != Space::Constant || cond.evaluate(t_flags.offset).is_some())
                && (f_flags.space != Space::Constant || cond.evaluate(f_flags.offset).is_some())
            {
                let addr = func.blocks[block_idx].insns[idx].address;
                let mut materialize = |arm: &VarNode, insert_at: &mut usize| -> Option<VarNode> {
                    if arm.space == Space::Constant {
                        return Some(VarNode::constant(u64::from(cond.evaluate(arm.offset)?), 1));
                    }
                    let tid = alloc_fresh_temp_id(func, &mut used_temps);
                    let inner = VarNode::temp(tid, 1).with_version(1);
                    func.blocks[block_idx].insns.insert(
                        *insert_at,
                        ZirInsn {
                            address: addr,
                            op: Op::Arm64Condition(cond),
                            output: Some(inner.clone()),
                            inputs: vec![arm.clone()],
                            note: None,
                        },
                    );
                    *insert_at += 1;
                    Some(inner)
                };
                let orig_idx = idx;
                if let Some(t_var) = materialize(t_flags, &mut idx)
                    && let Some(f_var) = materialize(f_flags, &mut idx)
                {
                    let insn = &mut func.blocks[block_idx].insns[idx];
                    insn.op = Op::Select;
                    insn.inputs = vec![cond_outer.clone(), t_var, f_var];
                    insn.note = None;
                    changed += 1;
                    idx += 1;
                    continue;
                }
                idx = orig_idx + 1;
            }
            let Some((kind, lhs, rhs, result)) =
                producers.get(&(flags.space, flags.offset, flags.version))
            else {
                idx += 1;
                continue;
            };
            if matches!(cond, Condition::Eq | Condition::Ne)
                && let Some(result) = result
            {
                let insn = &mut func.blocks[block_idx].insns[idx];
                insn.op = if cond == Condition::Eq {
                    Op::Eq
                } else {
                    Op::Ne
                };
                insn.inputs = vec![result.clone(), VarNode::constant(0, result.size)];
                insn.note = None;
                changed += 1;
                idx += 1;
                continue;
            }
            if matches!(cond, Condition::Eq | Condition::Ne)
                && *kind == FlagOperation::Add
                && rhs.space != Space::Constant
                && lhs.size == rhs.size
                && result.is_none()
            {
                let addr = func.blocks[block_idx].insns[idx].address;
                let tid = alloc_fresh_temp_id(func, &mut used_temps);
                let sum = VarNode::temp(tid, lhs.size).with_version(1);
                let sum_size = sum.size;
                func.blocks[block_idx].insns.insert(
                    idx,
                    ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(sum.clone()),
                        inputs: vec![lhs.clone(), rhs.clone()],
                        note: None,
                    },
                );
                idx += 1;
                let insn = &mut func.blocks[block_idx].insns[idx];
                insn.op = if cond == Condition::Eq {
                    Op::Eq
                } else {
                    Op::Ne
                };
                insn.inputs = vec![sum, VarNode::constant(0, sum_size)];
                insn.note = None;
                changed += 1;
                idx += 1;
                continue;
            }
            if matches!(cond, Condition::Mi | Condition::Pl) {
                let tested = if let Some(result) = result {
                    Some(result.clone())
                } else if matches!(kind, FlagOperation::Subtract | FlagOperation::Add) {
                    let addr = func.blocks[block_idx].insns[idx].address;
                    let tid = alloc_fresh_temp_id(func, &mut used_temps);
                    let t = VarNode::temp(tid, lhs.size).with_version(1);
                    let alu_op = if *kind == FlagOperation::Add {
                        Op::Add
                    } else {
                        Op::Sub
                    };
                    func.blocks[block_idx].insns.insert(
                        idx,
                        ZirInsn {
                            address: addr,
                            op: alu_op,
                            output: Some(t.clone()),
                            inputs: vec![lhs.clone(), rhs.clone()],
                            note: None,
                        },
                    );
                    idx += 1;
                    Some(t)
                } else {
                    None
                };
                if let Some(tested) = tested {
                    let insn = &mut func.blocks[block_idx].insns[idx];
                    let zero = VarNode::constant(0, tested.size);
                    if cond == Condition::Mi {
                        insn.op = Op::SLt;
                        insn.inputs = vec![tested, zero];
                    } else {
                        insn.op = Op::SLe;
                        insn.inputs = vec![zero, tested];
                    }
                    insn.note = None;
                    changed += 1;
                    idx += 1;
                    continue;
                }
            }
            if matches!(cond, Condition::Vs | Condition::Vc)
                && matches!(kind, FlagOperation::Add | FlagOperation::Subtract)
            {
                let is_vs = cond == Condition::Vs;
                if rhs.space == Space::Constant && rhs.offset == 0 {
                    let insn = &mut func.blocks[block_idx].insns[idx];
                    insn.op = Op::Copy;
                    insn.inputs = vec![VarNode::constant(u64::from(!is_vs), 1)];
                    insn.note = None;
                    changed += 1;
                    idx += 1;
                    continue;
                }
                let addr = func.blocks[block_idx].insns[idx].address;
                let width = lhs.size;
                let mut fresh = |op: Op, inputs: Vec<VarNode>, cur: &mut usize| -> VarNode {
                    let tid = alloc_fresh_temp_id(func, &mut used_temps);
                    let t = VarNode::temp(tid, width).with_version(1);
                    func.blocks[block_idx].insns.insert(
                        *cur,
                        ZirInsn {
                            address: addr,
                            op,
                            output: Some(t.clone()),
                            inputs,
                            note: None,
                        },
                    );
                    *cur += 1;
                    t
                };
                let res = if let Some(r) = result {
                    r.clone()
                } else {
                    let res_op = if *kind == FlagOperation::Add {
                        Op::Add
                    } else {
                        Op::Sub
                    };
                    fresh(res_op, vec![lhs.clone(), rhs.clone()], &mut idx)
                };
                let t1 = if *kind == FlagOperation::Add {
                    fresh(Op::Xor, vec![lhs.clone(), res.clone()], &mut idx)
                } else {
                    fresh(Op::Xor, vec![lhs.clone(), rhs.clone()], &mut idx)
                };
                let t2 = if *kind == FlagOperation::Add {
                    fresh(Op::Xor, vec![rhs.clone(), res], &mut idx)
                } else {
                    fresh(Op::Xor, vec![lhs.clone(), res], &mut idx)
                };
                let both = fresh(Op::And, vec![t1, t2], &mut idx);
                let zero = VarNode::constant(0, width);
                let insn = &mut func.blocks[block_idx].insns[idx];
                if is_vs {
                    insn.op = Op::SLt;
                    insn.inputs = vec![both, zero];
                } else {
                    insn.op = Op::SLe;
                    insn.inputs = vec![zero, both];
                }
                insn.note = None;
                changed += 1;
                idx += 1;
                continue;
            }
            if *kind == FlagOperation::Add
                && let Some((op, inputs)) = add_immediate_condition(cond, lhs, rhs)
            {
                let insn = &mut func.blocks[block_idx].insns[idx];
                insn.op = op;
                insn.inputs = inputs;
                insn.note = None;
                changed += 1;
                idx += 1;
                continue;
            }
            if matches!(kind, FlagOperation::And | FlagOperation::AndNot)
                && matches!(
                    cond,
                    Condition::Eq | Condition::Ne | Condition::Mi | Condition::Pl
                )
            {
                let (cmp_op, swap_zero) = match cond {
                    Condition::Eq => (Op::Eq, false),
                    Condition::Ne => (Op::Ne, false),
                    Condition::Mi => (Op::SLt, false),
                    Condition::Pl => (Op::SLe, true),
                    _ => unreachable!(),
                };
                let tested = if *kind == FlagOperation::And && lhs == rhs {
                    lhs.clone()
                } else {
                    let addr = func.blocks[block_idx].insns[idx].address;
                    let lhs_v = lhs.clone();
                    let rhs_v = rhs.clone();
                    let rhs_eff = if *kind == FlagOperation::AndNot {
                        let not_id = alloc_fresh_temp_id(func, &mut used_temps);
                        let not_v = VarNode::temp(not_id, rhs_v.size).with_version(1);
                        func.blocks[block_idx].insns.insert(
                            idx,
                            ZirInsn {
                                address: addr,
                                op: Op::Not,
                                output: Some(not_v.clone()),
                                inputs: vec![rhs_v],
                                note: None,
                            },
                        );
                        idx += 1;
                        not_v
                    } else {
                        rhs_v
                    };
                    let tid = alloc_fresh_temp_id(func, &mut used_temps);
                    let t = VarNode::temp(tid, lhs_v.size).with_version(1);
                    func.blocks[block_idx].insns.insert(
                        idx,
                        ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(t.clone()),
                            inputs: vec![lhs_v, rhs_eff],
                            note: None,
                        },
                    );
                    idx += 1;
                    t
                };
                let zero = VarNode::constant(0, tested.size);
                let insn = &mut func.blocks[block_idx].insns[idx];
                insn.op = cmp_op;
                insn.inputs = if swap_zero {
                    vec![zero, tested]
                } else {
                    vec![tested, zero]
                };
                insn.note = None;
                changed += 1;
                idx += 1;
                continue;
            }
            let (op, swap, note) = match (kind, cond) {
                (FlagOperation::Subtract, Condition::Eq) => (Op::Eq, false, None),
                (FlagOperation::Subtract, Condition::Ne) => (Op::Ne, false, None),
                (FlagOperation::Subtract, Condition::Hs) => (Op::ULe, true, None),
                (FlagOperation::Subtract, Condition::Lo) => (Op::ULt, false, None),
                (FlagOperation::Subtract, Condition::Hi) => (Op::ULt, true, None),
                (FlagOperation::Subtract, Condition::Ls) => (Op::ULe, false, None),
                (FlagOperation::Subtract, Condition::Ge) => (Op::SLe, true, None),
                (FlagOperation::Subtract, Condition::Lt) => (Op::SLt, false, None),
                (FlagOperation::Subtract, Condition::Gt) => (Op::SLt, true, None),
                (FlagOperation::Subtract, Condition::Le) => (Op::SLe, false, None),
                (FlagOperation::Subtract, Condition::Pl)
                    if rhs.space == Space::Constant && rhs.offset == 0 =>
                {
                    (Op::SLe, true, None)
                }
                (FlagOperation::Subtract, Condition::Mi)
                    if rhs.space == Space::Constant && rhs.offset == 0 =>
                {
                    (Op::SLt, false, None)
                }
                (FlagOperation::FloatCompare, Condition::Eq) => (Op::FCmp, false, Some("==")),
                (FlagOperation::FloatCompare, Condition::Ne) => (Op::FCmp, false, Some("!=")),
                (FlagOperation::FloatCompare, Condition::Lo | Condition::Mi) => {
                    (Op::FCmp, false, Some("<"))
                }
                (FlagOperation::FloatCompare, Condition::Lt) => (Op::FCmp, false, Some("<")),
                (FlagOperation::FloatCompare, Condition::Ls | Condition::Le) => {
                    (Op::FCmp, false, Some("<="))
                }
                (FlagOperation::FloatCompare, Condition::Ge | Condition::Pl) => {
                    (Op::FCmp, false, Some(">="))
                }
                (FlagOperation::FloatCompare, Condition::Gt | Condition::Hi) => {
                    (Op::FCmp, false, Some(">"))
                }
                (FlagOperation::FloatCompare, Condition::Vs) => {
                    (Op::FCmp, false, Some("unordered"))
                }
                (FlagOperation::FloatCompare, Condition::Vc) => (Op::FCmp, false, Some("ordered")),
                _ => {
                    idx += 1;
                    continue;
                }
            };
            let lhs_v = lhs.clone();
            let rhs_v = rhs.clone();
            let insn = &mut func.blocks[block_idx].insns[idx];
            insn.op = op;
            insn.inputs = if swap {
                vec![rhs_v, lhs_v]
            } else {
                vec![lhs_v, rhs_v]
            };
            insn.note = note.map(str::to_owned);
            changed += 1;
            idx += 1;
        }
    }
    changed
}

fn add_immediate_condition(
    condition: Condition,
    lhs: &VarNode,
    rhs: &VarNode,
) -> Option<(Op, Vec<VarNode>)> {
    if rhs.space != Space::Constant || rhs.size != lhs.size || !matches!(lhs.size, 4 | 8) {
        return None;
    }
    let threshold = mask_width(rhs.offset.wrapping_neg(), lhs.size);
    let comparison = match condition {
        Condition::Eq => (Op::Eq, false),
        Condition::Ne => (Op::Ne, false),
        Condition::Hi | Condition::Lo | Condition::Hs | Condition::Ls if threshold == 0 => {
            let holds = matches!(condition, Condition::Lo | Condition::Ls);
            return Some((Op::Copy, vec![VarNode::constant(u64::from(holds), 1)]));
        }
        Condition::Hi => (Op::ULt, true),
        Condition::Lo => (Op::ULt, false),
        Condition::Hs => (Op::ULe, true),
        Condition::Ls => (Op::ULe, false),
        Condition::Lt | Condition::Ge | Condition::Gt | Condition::Le => {
            let sign_bit = 1u64 << (lhs.size * 8 - 1);
            if threshold == sign_bit {
                return None;
            }
            match condition {
                Condition::Lt => (Op::SLt, false),
                Condition::Ge => (Op::SLe, true),
                Condition::Le => (Op::SLe, false),
                Condition::Gt => (Op::SLt, true),
                _ => unreachable!(),
            }
        }
        _ => return None,
    };
    let constant = VarNode::constant(threshold, lhs.size);
    let inputs = if comparison.1 {
        vec![constant, lhs.clone()]
    } else {
        vec![lhs.clone(), constant]
    };
    Some((comparison.0, inputs))
}

fn match_add_sub_const(insn: &ZirInsn) -> Option<(VarNode, u64, u16)> {
    if !matches!(insn.op, Op::Add | Op::Sub) || insn.inputs.len() != 2 {
        return None;
    }
    if insn.note.is_some() && insn.note.as_deref() != Some("call_ret_pop") {
        return None;
    }
    let out = insn.output.as_ref()?;
    if out.version == 0 || !matches!(out.size, 1 | 2 | 4 | 8) {
        return None;
    }
    let sz = out.size;
    let (a, b) = (&insn.inputs[0], &insn.inputs[1]);
    match insn.op {
        Op::Add => {
            if b.space == Space::Constant && a.space != Space::Constant && a.size == sz {
                Some((a.clone(), b.offset, sz))
            } else if a.space == Space::Constant && b.space != Space::Constant && b.size == sz {
                Some((b.clone(), a.offset, sz))
            } else {
                None
            }
        }
        Op::Sub => {
            // Never match `Sub(Const(c), base)` — the sign of `base` flips.
            if b.space == Space::Constant && a.space != Space::Constant && a.size == sz {
                Some((a.clone(), 0u64.wrapping_sub(b.offset), sz))
            } else {
                None
            }
        }
        _ => None,
    }
}

/// Fold consecutive `(x ± c1) ± c2` chains into a single `x + net`, `x - |net|`, or `Copy(x)`.
fn fold_add_sub_constant_chains(func: &mut ZirFunction) -> usize {
    if !func.is_ssa || func.architecture != zeus_core::arch::Architecture::X86 {
        return 0;
    }
    let mut defs: HashMap<SsaKey, (VarNode, u64, u16)> = HashMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if let Some(info) = match_add_sub_const(insn)
                && let Some(out) = insn.output.as_ref()
            {
                defs.insert(ssa_key(out), info);
            }
        }
    }
    if defs.is_empty() {
        return 0;
    }
    let mut changes = 0usize;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            let Some((mut base, mut total_delta, sz)) = match_add_sub_const(insn) else {
                continue;
            };
            let mut hops = 0usize;
            let mut visited = std::collections::BTreeSet::new();
            if let Some(out) = insn.output.as_ref() {
                visited.insert(ssa_key(out));
            }
            while hops < 32 {
                let key = ssa_key(&base);
                if !visited.insert(key) {
                    break;
                }
                let Some((next_base, next_delta, next_sz)) = defs.get(&key) else {
                    break;
                };
                if *next_sz != sz {
                    break;
                }
                total_delta = total_delta.wrapping_add(*next_delta);
                base = next_base.clone();
                hops += 1;
            }
            if hops == 0 {
                continue;
            }
            let net_u = mask_width(total_delta, sz);
            if net_u == 0 {
                insn.op = Op::Copy;
                insn.inputs = vec![base];
                insn.note = None;
            } else {
                let neg_u = mask_width(0u64.wrapping_sub(net_u), sz);
                if neg_u < net_u {
                    insn.op = Op::Sub;
                    insn.inputs = vec![base, VarNode::constant(neg_u, sz)];
                } else {
                    insn.op = Op::Add;
                    insn.inputs = vec![base, VarNode::constant(net_u, sz)];
                }
                insn.note = None;
            }
            changes += 1;
        }
    }
    changes
}

fn constant_fold_and_simplify(func: &mut ZirFunction) -> usize {
    let mut changes = 0;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            if insn.op == Op::Vector(crate::simd::VectorOp::Xor)
                && let [lhs, rhs] = insn.inputs.as_slice()
                && lhs == rhs
            {
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(0, lhs.size)];
                changes += 1;
                continue;
            }
            if matches!(insn.op, Op::Vector(crate::simd::VectorOp::Splat(_)))
                && let [src] = insn.inputs.as_slice()
                && src.space == Space::Constant
                && src.offset == 0
            {
                let out_size = insn.output.as_ref().map_or(16, |o| o.size);
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(0, out_size)];
                changes += 1;
                continue;
            }
            if let Some(bits) = fold_x86_flags(insn) {
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(bits, 2)];
                changes += 1;
                continue;
            }
            // Trivial Phi simplification: ignore self-references `p = phi(v, p, v)` -> `Copy(v)`
            if insn.op == Op::Phi && !insn.inputs.is_empty() {
                let mut unique: Option<&VarNode> = None;
                let mut trivial = true;
                for inp in &insn.inputs {
                    if insn.output.as_ref().is_some_and(|out| out == inp) {
                        continue;
                    }
                    match unique {
                        None => unique = Some(inp),
                        Some(first) if first == inp => {}
                        Some(_) => {
                            trivial = false;
                            break;
                        }
                    }
                }
                if trivial && let Some(single) = unique.cloned() {
                    insn.op = Op::Copy;
                    insn.inputs = vec![single];
                    changes += 1;
                    continue;
                }
            }
            if insn.op == Op::Select && insn.inputs.len() == 3 {
                if insn.inputs[0].space == Space::Constant {
                    let chosen = if insn.inputs[0].offset != 0 {
                        insn.inputs[1].clone()
                    } else {
                        insn.inputs[2].clone()
                    };
                    insn.op = Op::Copy;
                    insn.inputs = vec![chosen];
                    changes += 1;
                    continue;
                }
                if insn.inputs[1] == insn.inputs[2] {
                    let single = insn.inputs[1].clone();
                    insn.op = Op::Copy;
                    insn.inputs = vec![single];
                    changes += 1;
                    continue;
                }
            }
            if insn.op == Op::InsertBits
                && let [dst_prev, val, pos] = insn.inputs.as_slice()
                && dst_prev.space == Space::Constant
                && dst_prev.offset == 0
                && pos.space == Space::Constant
                && pos.offset == 0
            {
                let out_size = insn.output.as_ref().map_or(val.size, |o| o.size);
                let val_clone = val.clone();
                insn.op = match out_size.cmp(&val_clone.size) {
                    std::cmp::Ordering::Greater => Op::ZExt,
                    std::cmp::Ordering::Equal => Op::Copy,
                    std::cmp::Ordering::Less => Op::Trunc,
                };
                insn.inputs = vec![val_clone];
                changes += 1;
                continue;
            }
            if insn.inputs.len() == 1
                && insn.inputs[0].space == Space::Constant
                && let Some(res) = eval_const_unop(
                    insn.op,
                    insn.inputs[0].offset,
                    insn.inputs[0].size,
                    insn.output.as_ref().map_or(insn.inputs[0].size, |o| o.size),
                    insn.note.as_deref(),
                )
            {
                let size = insn.output.as_ref().map_or(insn.inputs[0].size, |o| o.size);
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(mask_width(res, size), size)];
                changes += 1;
                continue;
            }
            if insn.inputs.len() == 2 {
                let a = &insn.inputs[0];
                let b = &insn.inputs[1];
                // Constant folding
                if a.space == Space::Constant
                    && b.space == Space::Constant
                    && let Some(res) = eval_const_binop(
                        insn.op,
                        a.offset,
                        b.offset,
                        insn.output.as_ref().map_or(a.size, |o| o.size),
                        a.size,
                        b.size,
                        insn.note.as_deref(),
                    )
                {
                    let size = insn.output.as_ref().map_or(a.size, |o| o.size);
                    insn.op = Op::Copy;
                    insn.inputs = vec![VarNode::constant(mask_width(res, size), size)];
                    changes += 1;
                    continue;
                }
                // Algebraic identities
                if let Some(simplified) = simplify_identity(insn.op, a, b) {
                    insn.op = Op::Copy;
                    insn.inputs = vec![simplified];
                    changes += 1;
                }
            }
        }
    }
    changes
}

/// Evaluate a pure, scalar ZIR operation with concrete operands. Memory and
/// control flow remain the caller's responsibility.
pub fn evaluate_scalar(insn: &ZirInsn, inputs: &[u64]) -> Option<u64> {
    let output = insn.output.as_ref()?.size;
    if !(1..=8).contains(&output) || inputs.len() != insn.inputs.len() {
        return None;
    }
    let note = insn.note.as_deref();
    let operand = insn.inputs.first()?.size;
    let value = match (insn.op, inputs) {
        (Op::Copy, &[a]) if note != Some("addr_of") => a,
        (Op::Select, &[condition, yes, no]) => {
            if condition != 0 {
                yes
            } else {
                no
            }
        }
        (Op::Vector(op), [_, ..]) if inputs.len() <= 3 => {
            let wide = |index| {
                let mut result = [0; 8];
                result[0] = inputs.get(index).copied().unwrap_or_default();
                result
            };
            op.evaluate_wide(&wide(0), &wide(1), &wide(2), output)?[0]
        }
        (Op::CallOther, &[a]) if matches!(operand, 4 | 8) => {
            let float = if operand == 4 {
                f64::from(f32::from_bits(a as u32))
            } else {
                f64::from_bits(a)
            };
            let result = match note? {
                "pcodeop:round_away" => float.round(),
                "pcodeop:round" => float.round_ties_even(),
                "pcodeop:ceil" => float.ceil(),
                "pcodeop:floor" => float.floor(),
                "pcodeop:float2float" => float,
                _ => return None,
            };
            if output == 4 {
                u64::from((result as f32).to_bits())
            } else {
                result.to_bits()
            }
        }
        (op, &[a]) => eval_const_unop(op, a, operand, output, note)?,
        (op, &[a, b]) => {
            eval_const_binop(op, a, b, output, operand, insn.inputs.get(1)?.size, note)?
        }
        _ => return None,
    };
    Some(mask_width(value, output))
}

fn eval_const_unop(
    op: Op,
    a: u64,
    src_size: u16,
    dst_size: u16,
    note: Option<&str>,
) -> Option<u64> {
    Some(match op {
        Op::Arm64Condition(condition) => u64::from(condition.evaluate(a)?),
        Op::X86Condition(condition) => u64::from(condition.evaluate(a)?),
        Op::ZExt | Op::Trunc => mask_width(a, src_size),
        Op::SExt => match src_size {
            1 => (a as i8 as i64) as u64,
            2 => (a as i16 as i64) as u64,
            4 => (a as i32 as i64) as u64,
            _ => a,
        },
        Op::Not => !a,
        Op::Neg => a.wrapping_neg(),
        Op::IntToFloat => {
            let signed = note != Some("unsigned");
            let val = if signed {
                match src_size {
                    1 => f64::from(a as i8),
                    2 => f64::from(a as i16),
                    4 => f64::from(a as i32),
                    _ => a as i64 as f64,
                }
            } else {
                mask_width(a, src_size) as f64
            };
            if !val.is_finite() {
                return None;
            }
            if dst_size == 4 {
                u64::from((val as f32).to_bits())
            } else {
                val.to_bits()
            }
        }
        Op::FloatToInt => {
            let signed = note != Some("unsigned");
            let fval = if src_size == 4 {
                f64::from(f32::from_bits(a as u32))
            } else {
                f64::from_bits(a)
            };
            if !fval.is_finite() {
                return None;
            }
            if signed {
                (fval as i64) as u64
            } else {
                fval.max(0.0) as u64
            }
        }
        _ => return None,
    })
}

fn eval_const_binop(
    op: Op,
    a: u64,
    b: u64,
    dst_size: u16,
    operand_size: u16,
    rhs_size: u16,
    note: Option<&str>,
) -> Option<u64> {
    Some(match op {
        Op::Arm64Flags(kind) => kind.evaluate(a, b, operand_size)?,
        Op::UAddCarry => {
            let lhs = u128::from(mask_width(a, operand_size));
            let rhs = u128::from(mask_width(b, operand_size));
            u64::from(lhs + rhs > u128::from(mask_width(u64::MAX, operand_size)))
        }
        Op::Add => a.wrapping_add(b),
        Op::Sub => a.wrapping_sub(b),
        Op::Mul => a.wrapping_mul(b),
        Op::UMulH => {
            let bits = u32::from(operand_size).clamp(1, 8) * 8;
            let mask = if bits == 64 {
                u64::MAX
            } else {
                (1u64 << bits) - 1
            };
            ((u128::from(a & mask) * u128::from(b & mask)) >> bits) as u64
        }
        Op::SMulH => {
            let bits = u32::from(operand_size).clamp(1, 8) * 8;
            let sa = sign_extend(a, operand_size);
            let sb = sign_extend(b, operand_size);
            ((i128::from(sa) * i128::from(sb)) >> bits) as u64
        }
        Op::UDiv if b != 0 => a / b,
        Op::URem if b != 0 => a % b,
        Op::SDiv if b != 0 => ((a as i64).wrapping_div(b as i64)) as u64,
        Op::SRem if b != 0 => ((a as i64).wrapping_rem(b as i64)) as u64,
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv => {
            let (fa, fb) = if dst_size == 4 {
                (
                    f64::from(f32::from_bits(a as u32)),
                    f64::from(f32::from_bits(b as u32)),
                )
            } else {
                (f64::from_bits(a), f64::from_bits(b))
            };
            let res = match op {
                Op::FAdd => fa + fb,
                Op::FSub => fa - fb,
                Op::FMul => fa * fb,
                Op::FDiv => fa / fb,
                _ => unreachable!(),
            };
            if !res.is_finite() {
                return None;
            }
            if dst_size == 4 {
                u64::from((res as f32).to_bits())
            } else {
                res.to_bits()
            }
        }
        Op::FCmp => {
            let (fa, fb) = if operand_size == 4 {
                (
                    f64::from(f32::from_bits(a as u32)),
                    f64::from(f32::from_bits(b as u32)),
                )
            } else {
                (f64::from_bits(a), f64::from_bits(b))
            };
            u64::from(match note {
                Some("==") => fa == fb,
                Some("!=") => fa != fb,
                Some("<") => fa < fb,
                Some("<=") => fa <= fb,
                Some(">") => fa > fb,
                Some(">=") => fa >= fb,
                Some("unordered") => fa.is_nan() || fb.is_nan(),
                Some("ordered") => !fa.is_nan() && !fb.is_nan(),
                _ => fa == fb,
            })
        }
        Op::And => a & b,
        Op::Or => a | b,
        Op::Xor => a ^ b,
        Op::Shl => a.wrapping_shl(b as u32),
        Op::LShr => a.wrapping_shr(b as u32),
        Op::AShr => sign_extend(a, operand_size).wrapping_shr(b as u32) as u64,
        Op::Eq => u64::from(mask_width(a, operand_size) == mask_width(b, rhs_size)),
        Op::Ne => u64::from(mask_width(a, operand_size) != mask_width(b, rhs_size)),
        Op::ULt => u64::from(mask_width(a, operand_size) < mask_width(b, rhs_size)),
        Op::ULe => u64::from(mask_width(a, operand_size) <= mask_width(b, rhs_size)),
        Op::SLt => u64::from(sign_extend(a, operand_size) < sign_extend(b, rhs_size)),
        Op::SLe => u64::from(sign_extend(a, operand_size) <= sign_extend(b, rhs_size)),
        _ => return None,
    })
}

fn simplify_identity(op: Op, a: &VarNode, b: &VarNode) -> Option<VarNode> {
    match op {
        Op::Xor | Op::Sub if a == b => Some(VarNode::constant(0, a.size)),
        Op::Add | Op::Or | Op::Xor if b.space == Space::Constant && b.offset == 0 => {
            Some(a.clone())
        }
        Op::Add | Op::Or | Op::Xor if a.space == Space::Constant && a.offset == 0 => {
            Some(b.clone())
        }
        Op::Sub if b.space == Space::Constant && b.offset == 0 => Some(a.clone()),
        Op::Mul if b.space == Space::Constant && b.offset == 1 => Some(a.clone()),
        Op::Mul if a.space == Space::Constant && a.offset == 1 => Some(b.clone()),
        Op::Mul | Op::And
            if (b.space == Space::Constant && b.offset == 0)
                || (a.space == Space::Constant && a.offset == 0) =>
        {
            Some(VarNode::constant(0, a.size))
        }
        _ => None,
    }
}

fn mask_width(value: u64, size_bytes: u16) -> u64 {
    match size_bytes {
        1 => value & 0xff,
        2 => value & 0xffff,
        4 => value & 0xffff_ffff,
        _ => value,
    }
}

fn sign_extend(value: u64, size: u16) -> i64 {
    match size {
        1 => i64::from(value as i8),
        2 => i64::from(value as i16),
        4 => i64::from(value as i32),
        _ => value as i64,
    }
}

fn pure_cse_op_tag(op: &Op) -> Option<(u8, bool)> {
    match op {
        Op::Add => Some((1, true)),
        Op::Sub => Some((2, false)),
        Op::Mul => Some((3, true)),
        Op::UDiv => Some((4, false)),
        Op::SDiv => Some((5, false)),
        Op::URem => Some((6, false)),
        Op::SRem => Some((7, false)),
        Op::And => Some((8, true)),
        Op::Or => Some((9, true)),
        Op::Xor => Some((10, true)),
        Op::Shl => Some((11, false)),
        Op::LShr => Some((12, false)),
        Op::AShr => Some((13, false)),
        Op::Neg => Some((14, false)),
        Op::Not => Some((15, false)),
        Op::ZExt => Some((16, false)),
        Op::SExt => Some((17, false)),
        Op::Trunc => Some((18, false)),
        Op::Eq => Some((19, true)),
        Op::Ne => Some((20, true)),
        Op::ULt => Some((21, false)),
        Op::SLt => Some((22, false)),
        Op::ULe => Some((23, false)),
        Op::SLe => Some((24, false)),
        Op::FAdd => Some((25, true)),
        Op::FSub => Some((26, false)),
        Op::FMul => Some((27, true)),
        Op::FDiv => Some((28, false)),
        _ => None,
    }
}

#[derive(Clone, Eq, PartialEq, Hash)]
struct CseExprKey {
    op_tag: u8,
    out_size: u16,
    inputs: Vec<(Space, u64, u16, u32)>,
}

/// Dominator-scoped Global Value Numbering / Common Subexpression Elimination over pure SSA
/// instructions. Iterative DFS over `dom.children` avoids recursion overflow on large CFGs.
pub fn gvn_cse_with_dom(func: &mut ZirFunction, dom: &DomTree) -> usize {
    if !func.is_ssa || func.blocks.is_empty() || dom.children.len() != func.blocks.len() {
        return 0;
    }

    enum Action {
        Enter(usize),
        Exit(usize, usize),
    }

    let mut expr_table: HashMap<CseExprKey, VarNode> = HashMap::new();
    let mut expr_undo: Vec<(CseExprKey, Option<VarNode>)> = Vec::new();
    let mut alias_table: HashMap<SsaKey, VarNode> = HashMap::new();
    let mut alias_undo: Vec<(SsaKey, Option<VarNode>)> = Vec::new();
    let mut stack = vec![Action::Enter(dom.entry)];
    let mut eliminated = 0usize;

    while let Some(action) = stack.pop() {
        match action {
            Action::Exit(expr_mark, alias_mark) => {
                while expr_undo.len() > expr_mark {
                    let (key, prev) = expr_undo.pop().unwrap();
                    match prev {
                        Some(v) => {
                            expr_table.insert(key, v);
                        }
                        None => {
                            expr_table.remove(&key);
                        }
                    }
                }
                while alias_undo.len() > alias_mark {
                    let (key, prev) = alias_undo.pop().unwrap();
                    match prev {
                        Some(v) => {
                            alias_table.insert(key, v);
                        }
                        None => {
                            alias_table.remove(&key);
                        }
                    }
                }
            }
            Action::Enter(bid) => {
                let expr_mark = expr_undo.len();
                let alias_mark = alias_undo.len();
                stack.push(Action::Exit(expr_mark, alias_mark));
                if let Some(children) = dom.children.get(bid) {
                    for &child in children.iter().rev() {
                        stack.push(Action::Enter(child));
                    }
                }
                let Some(block) = func.blocks.get_mut(bid) else {
                    continue;
                };
                for insn in &mut block.insns {
                    if let Some(out) = &insn.output
                        && out.version > 0
                        && out.is_ssa_trackable()
                        && insn.op == Op::Copy
                        && insn.inputs.len() == 1
                        && insn.note.is_none()
                    {
                        let src = &insn.inputs[0];
                        let resolved = if src.is_ssa_trackable() {
                            alias_table.get(&ssa_key(src)).unwrap_or(src).clone()
                        } else {
                            src.clone()
                        };
                        if resolved.size == out.size
                            && ((resolved.is_ssa_trackable()
                                && (resolved.version > 0 || resolved.space == Space::Register))
                                || resolved.space == Space::Constant)
                        {
                            let ok = ssa_key(out);
                            let prev = alias_table.insert(ok, resolved);
                            alias_undo.push((ok, prev));
                        }
                        continue;
                    }

                    let Some((op_tag, commutative)) = pure_cse_op_tag(&insn.op) else {
                        continue;
                    };
                    if insn.note.is_some() || insn.inputs.is_empty() {
                        continue;
                    }
                    let Some(out) = &insn.output else {
                        continue;
                    };
                    if out.version == 0 || !out.is_ssa_trackable() || out.size == 0 {
                        continue;
                    }
                    let mut valid = true;
                    let mut norm_inputs = Vec::with_capacity(insn.inputs.len());
                    for inp in &insn.inputs {
                        let cur = if inp.is_ssa_trackable() {
                            if let Some(alias) = alias_table.get(&ssa_key(inp))
                                && alias.size == inp.size
                            {
                                alias
                            } else {
                                inp
                            }
                        } else {
                            inp
                        };
                        let safe = cur.space == Space::Constant
                            || cur.space == Space::Stack
                            || (cur.is_ssa_trackable()
                                && (cur.version > 0 || cur.space == Space::Register));
                        if !safe {
                            valid = false;
                            break;
                        }
                        norm_inputs.push((cur.space, cur.offset, cur.size, cur.version));
                    }
                    if !valid {
                        continue;
                    }
                    if commutative && norm_inputs.len() == 2 && norm_inputs[0] > norm_inputs[1] {
                        norm_inputs.swap(0, 1);
                    }
                    let key = CseExprKey {
                        op_tag,
                        out_size: out.size,
                        inputs: norm_inputs,
                    };
                    if let Some(leader) = expr_table.get(&key)
                        && leader.size == out.size
                    {
                        let leader_clone = leader.clone();
                        let ok = ssa_key(out);
                        let prev = alias_table.insert(ok, leader_clone.clone());
                        alias_undo.push((ok, prev));
                        insn.op = Op::Copy;
                        insn.inputs = vec![leader_clone];
                        insn.note = None;
                        eliminated += 1;
                    } else {
                        let prev = expr_table.insert(key.clone(), out.clone());
                        expr_undo.push((key, prev));
                    }
                }
            }
        }
    }

    eliminated
}

fn copy_and_const_propagate(func: &mut ZirFunction) -> (usize, bool) {
    if !func.is_ssa {
        return (0, false);
    }
    let mut copies = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if matches!(insn.op, Op::Copy | Op::ZExt)
                && insn.inputs.len() == 1
                && let Some(out) = &insn.output
                && out.version > 0
                && out.is_ssa_trackable()
            {
                let rhs = &insn.inputs[0];
                if rhs.space == Space::Constant || rhs.space == Space::Register || rhs.version > 0 {
                    copies.insert(
                        (out.space, out.offset, out.version),
                        (out.size, rhs.clone()),
                    );
                }
            }
        }
    }
    if copies.is_empty() {
        return (0, false);
    }
    let mut changes = 0;
    let mut touched_mem_or_addr = false;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
            let mut insn_changed = false;
            for input in &mut insn.inputs {
                if input.is_ssa_trackable()
                    && let Some((defined_size, repl)) =
                        copies.get(&(input.space, input.offset, input.version))
                {
                    if input.size > *defined_size
                        || (repl.space != Space::Constant && input.size > repl.size)
                    {
                        continue;
                    }
                    let mut replacement = repl.clone();
                    replacement.size = input.size;
                    if replacement.space == Space::Constant {
                        replacement.offset =
                            mask_width(replacement.offset, input.size.min(repl.size));
                    }
                    if replacement != *input {
                        *input = replacement;
                        changes += 1;
                        insn_changed = true;
                    }
                }
            }
            if insn_changed
                && matches!(
                    insn.op,
                    Op::Load
                        | Op::Store
                        | Op::Atomic(_)
                        | Op::Call
                        | Op::CallInd
                        | Op::Add
                        | Op::Sub
                        | Op::Copy
                        | Op::Phi
                )
            {
                touched_mem_or_addr = true;
            }
        }
    }
    (changes, touched_mem_or_addr)
}

fn dead_code_eliminate(func: &mut ZirFunction) -> usize {
    if !func.is_ssa {
        return 0;
    }
    let mut defs = BTreeMap::new();
    // Root-liveness mark-and-sweep so self-referential dead loop-carried Phis are eliminated too.
    let mut live = Vec::with_capacity(func.instruction_count());
    let mut work = Vec::new();
    for insn in func.blocks.iter().flat_map(|block| &block.insns) {
        let index = live.len();
        if insn.op != Op::Nop
            && let Some(out) = &insn.output
            && out.is_ssa_trackable()
            && out.version > 0
        {
            defs.insert(ssa_key(out), (index, insn));
        }
        let root = insn.op.has_side_effects()
            || (insn.op != Op::Nop
                && insn
                    .output
                    .as_ref()
                    .is_none_or(|o| !o.is_ssa_trackable() || o.version == 0));
        live.push(root);
        if root {
            work.push(insn);
        }
    }
    while let Some(insn) = work.pop() {
        for input in &insn.inputs {
            if input.is_ssa_trackable()
                && input.version > 0
                && let Some(&(index, definition)) = defs.get(&ssa_key(input))
                && !std::mem::replace(&mut live[index], true)
            {
                work.push(definition);
            }
        }
    }

    let mut eliminated = 0;
    let mut live = live.into_iter();
    for block in &mut func.blocks {
        let before = block.insns.len();
        block
            .insns
            .retain(|_| live.next().expect("one liveness entry per instruction"));
        eliminated += before - block.insns.len();
    }
    eliminated
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        ir::{ZirBlock, ZirInsn},
        ssa::to_ssa,
    };
    use zeus_core::arch::Architecture;

    #[test]
    fn arm64_add_immediates_reduce_to_the_same_carry_and_zero_tests() {
        let conditions = [
            Condition::Eq,
            Condition::Ne,
            Condition::Lo,
            Condition::Hs,
            Condition::Hi,
            Condition::Ls,
        ];
        for width in [4, 8] {
            let register = VarNode::reg("x0", width);
            let maximum = mask_width(u64::MAX, width);
            for addend in [0, 1, 120, maximum] {
                let immediate = VarNode::constant(addend, width);
                let threshold = mask_width(addend.wrapping_neg(), width);
                for input in [0, 1, maximum, threshold, threshold.saturating_sub(1)] {
                    let flags = FlagOperation::Add.evaluate(input, addend, width).unwrap();
                    for condition in conditions {
                        let (op, values) =
                            add_immediate_condition(condition, &register, &immediate).unwrap();
                        let value = |i: usize| match values[i].space {
                            Space::Constant => values[i].offset,
                            _ => input,
                        };
                        let result = if op == Op::Copy {
                            value(0)
                        } else {
                            eval_const_binop(op, value(0), value(1), 1, width, width, None).unwrap()
                        };
                        assert_eq!(result != 0, condition.evaluate(flags).unwrap());
                    }
                }
            }
        }
    }

    #[test]
    fn ssa_optimizer_folds_constants_propagates_and_eliminates_dead_code() {
        let r0 = VarNode::reg("x0", 8);
        let r1 = VarNode::reg("x1", 8);
        let dead = VarNode::reg("x9", 8);
        let mut func = ZirFunction {
            name: "fold_demo".into(),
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
                        op: Op::Copy,
                        output: Some(r1.clone()),
                        inputs: vec![VarNode::constant(40, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Copy,
                        output: Some(dead.clone()),
                        inputs: vec![VarNode::constant(999, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Add,
                        output: Some(r0.clone()),
                        inputs: vec![r1.clone(), VarNode::constant(2, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r0.clone()],
                        note: None,
                    },
                ],
            }],
        };

        to_ssa(&mut func);
        let stats = optimize(&mut func);
        assert!(stats.folded >= 1);
        assert!(stats.eliminated >= 2);
        // After constant propagation + folding + DCE, only `return 42` remains!
        assert_eq!(func.blocks[0].insns.len(), 1);
        assert_eq!(func.blocks[0].insns[0].op, Op::Return);
        assert_eq!(func.blocks[0].insns[0].inputs[0].offset, 42);
    }

    #[test]
    fn ssa_optimizer_folds_ieee754_float_ops() {
        let f1 = VarNode::reg("v0", 8);
        let f2 = VarNode::reg("v1", 8);
        let res = VarNode::reg("v2", 8);
        let cmp = VarNode::temp(7, 1);
        let mut func = ZirFunction {
            name: "fp_fold".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::IntToFloat,
                        output: Some(f1.clone()),
                        inputs: vec![VarNode::constant(3, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2004,
                        op: Op::Copy,
                        output: Some(f2.clone()),
                        inputs: vec![VarNode::constant(2.5f64.to_bits(), 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2008,
                        op: Op::FMul,
                        output: Some(res.clone()),
                        inputs: vec![f1.clone(), f2.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200c,
                        op: Op::FCmp,
                        output: Some(cmp.clone()),
                        inputs: vec![res.clone(), VarNode::constant(7.5f64.to_bits(), 8)],
                        note: Some("==".into()),
                    },
                    ZirInsn {
                        address: 0x2010,
                        op: Op::Return,
                        output: None,
                        inputs: vec![cmp],
                        note: None,
                    },
                ],
            }],
        };
        to_ssa(&mut func);
        optimize(&mut func);
        assert_eq!(func.blocks[0].insns.len(), 1);
        assert_eq!(func.blocks[0].insns[0].op, Op::Return);
        assert_eq!(func.blocks[0].insns[0].inputs[0].offset, 1);
    }

    #[test]
    fn arm64_pl_mi_tst_ccmp_and_zero_splat_fold_cleanly() {
        let x0 = VarNode::reg("x0", 8);
        let nzcv = VarNode::reg("nzcv", 1);
        let c1 = VarNode::temp(1, 1);
        let c2 = VarNode::temp(2, 1);
        let c3 = VarNode::temp(3, 1);
        let c4 = VarNode::temp(4, 1);
        let calc = VarNode::temp(5, 1);
        let v0 = VarNode::reg("v0", 16);

        let mut func = ZirFunction {
            name: "arm64_flags_fold".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x3000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    // cmp x0, #0 -> pl / mi
                    ZirInsn {
                        address: 0x3000,
                        op: Op::Arm64Flags(FlagOperation::Subtract),
                        output: Some(nzcv.clone()),
                        inputs: vec![x0.clone(), VarNode::constant(0, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3004,
                        op: Op::Arm64Condition(Condition::Pl),
                        output: Some(c1.clone()),
                        inputs: vec![nzcv.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3008,
                        op: Op::Arm64Condition(Condition::Mi),
                        output: Some(c2.clone()),
                        inputs: vec![nzcv.clone()],
                        note: None,
                    },
                    // tst x0, #0x3 -> ne
                    ZirInsn {
                        address: 0x300c,
                        op: Op::Arm64Flags(FlagOperation::And),
                        output: Some(nzcv.clone()),
                        inputs: vec![x0.clone(), VarNode::constant(3, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3010,
                        op: Op::Arm64Condition(Condition::Ne),
                        output: Some(c3.clone()),
                        inputs: vec![nzcv.clone()],
                        note: None,
                    },
                    // cmp w0, #0x20; ccmp w0, #9, #4, ne; b.eq
                    ZirInsn {
                        address: 0x3014,
                        op: Op::Arm64Flags(FlagOperation::Subtract),
                        output: Some(nzcv.clone()),
                        inputs: vec![VarNode::reg("x0", 4), VarNode::constant(0x20, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3018,
                        op: Op::Arm64Condition(Condition::Ne),
                        output: Some(c4.clone()),
                        inputs: vec![nzcv.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3018,
                        op: Op::Arm64Flags(FlagOperation::Subtract),
                        output: Some(calc.clone()),
                        inputs: vec![VarNode::reg("x0", 4), VarNode::constant(9, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3018,
                        op: Op::Select,
                        output: Some(nzcv.clone()),
                        inputs: vec![c4, calc, VarNode::constant(4, 1)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x301c,
                        op: Op::Arm64Condition(Condition::Eq),
                        output: Some(VarNode::temp(6, 1)),
                        inputs: vec![nzcv],
                        note: None,
                    },
                    // vector_splat_u64(0)
                    ZirInsn {
                        address: 0x3020,
                        op: Op::Vector(crate::simd::VectorOp::Splat(8)),
                        output: Some(v0.clone()),
                        inputs: vec![VarNode::constant(0, 8)],
                        note: None,
                    },
                    // Keep results live
                    ZirInsn {
                        address: 0x3024,
                        op: Op::Return,
                        output: None,
                        inputs: vec![c1, c2, c3, VarNode::temp(6, 1), v0],
                        note: None,
                    },
                ],
            }],
        };

        to_ssa(&mut func);
        optimize(&mut func);

        let insns = &func.blocks[0].insns;
        assert!(
            insns.iter().all(|i| !matches!(
                i.op,
                Op::Arm64Flags(_) | Op::Arm64Condition(_) | Op::Vector(_)
            )),
            "unexpected residual flag/vector ops: {insns:?}"
        );
        assert!(
            insns
                .iter()
                .any(|i| i.op == Op::SLe && i.inputs[0].space == Space::Constant)
        );
        assert!(
            insns
                .iter()
                .any(|i| i.op == Op::SLt && i.inputs[1].space == Space::Constant)
        );
        assert!(
            insns
                .iter()
                .any(|i| i.op == Op::And && i.inputs[1].offset == 3)
        );
        assert!(
            insns
                .iter()
                .any(|i| i.op == Op::Select && i.inputs[2].offset == 1)
        );
        let ret = insns.last().unwrap();
        assert_eq!(ret.op, Op::Return);
        assert_eq!(ret.inputs[4].space, Space::Constant);
        assert_eq!(ret.inputs[4].offset, 0);
    }

    #[test]
    fn thumb_it_predicated_cmp_and_boolean_selects_simplify_cleanly() {
        let r1 = VarNode::reg("r1", 4);
        let r2 = VarNode::reg("r2", 4);
        let nzcv = VarNode::reg("nzcv", 1);
        let c_ne = VarNode::temp(1, 1);
        let f_inner = VarNode::temp(2, 1);
        let cond_out = VarNode::temp(3, 1);

        let mut func = ZirFunction {
            name: "thumb_it_cmp".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    // cmp r1, #0
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Arm64Flags(FlagOperation::Subtract),
                        output: Some(nzcv.clone()),
                        inputs: vec![r1.clone(), VarNode::constant(0, 4)],
                        note: None,
                    },
                    // it ne
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Arm64Condition(Condition::Ne),
                        output: Some(c_ne.clone()),
                        inputs: vec![nzcv.clone()],
                        note: None,
                    },
                    // cmpne r2, #0
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Arm64Flags(FlagOperation::Subtract),
                        output: Some(f_inner.clone()),
                        inputs: vec![r2.clone(), VarNode::constant(0, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Select,
                        output: Some(nzcv.clone()),
                        inputs: vec![c_ne, f_inner, nzcv.clone()],
                        note: None,
                    },
                    // bne target -> reads Condition::Ne(nzcv)
                    ZirInsn {
                        address: 0x1006,
                        op: Op::Arm64Condition(Condition::Ne),
                        output: Some(cond_out.clone()),
                        inputs: vec![nzcv],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1006,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![cond_out, VarNode::constant(0x1010, 4)],
                        note: None,
                    },
                ],
            }],
        };

        to_ssa(&mut func);
        optimize(&mut func);

        let insns = &func.blocks[0].insns;
        assert!(
            insns
                .iter()
                .all(|i| !matches!(i.op, Op::Arm64Flags(_) | Op::Arm64Condition(_) | Op::Select)),
            "expected all flags/selects to fold into Op::And: {insns:?}"
        );
        assert!(
            insns.iter().any(|i| i.op == Op::And),
            "expected Op::And((r1 != 0), (r2 != 0)): {insns:?}"
        );
    }

    #[test]
    fn boolean_select_identities_reduce_to_and_and_or() {
        let a = VarNode::reg("r0", 4);
        let b = VarNode::reg("r1", 4);
        let x = VarNode::temp(1, 1);
        let not_x = VarNode::temp(2, 1);
        let y = VarNode::temp(3, 1);
        let s1 = VarNode::temp(4, 1);
        let s2 = VarNode::temp(5, 1);
        let s3 = VarNode::temp(6, 1);
        let s4 = VarNode::temp(7, 1);

        let mut func = ZirFunction {
            name: "bool_selects".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Ne,
                        output: Some(x.clone()),
                        inputs: vec![a.clone(), VarNode::constant(0, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2002,
                        op: Op::Eq,
                        output: Some(not_x.clone()),
                        inputs: vec![x.clone(), VarNode::constant(0, 1)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2004,
                        op: Op::Ne,
                        output: Some(y.clone()),
                        inputs: vec![b, VarNode::constant(0, 4)],
                        note: None,
                    },
                    // Select(!x, y, x) -> Or(x, y)
                    ZirInsn {
                        address: 0x2006,
                        op: Op::Select,
                        output: Some(s1.clone()),
                        inputs: vec![not_x.clone(), y.clone(), x.clone()],
                        note: None,
                    },
                    // Select(x, 0, y) -> And(!x, y)
                    ZirInsn {
                        address: 0x2008,
                        op: Op::Select,
                        output: Some(s2.clone()),
                        inputs: vec![x.clone(), VarNode::constant(0, 1), y.clone()],
                        note: None,
                    },
                    // Select(!x, 0, y) -> And(x, y)
                    ZirInsn {
                        address: 0x200a,
                        op: Op::Select,
                        output: Some(s3.clone()),
                        inputs: vec![not_x, VarNode::constant(0, 1), y.clone()],
                        note: None,
                    },
                    // Select(x, 1, y) -> Or(x, y)
                    ZirInsn {
                        address: 0x200c,
                        op: Op::Select,
                        output: Some(s4.clone()),
                        inputs: vec![x, VarNode::constant(1, 1), y],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200e,
                        op: Op::Return,
                        output: None,
                        inputs: vec![s1, s2, s3, s4],
                        note: None,
                    },
                ],
            }],
        };

        to_ssa(&mut func);
        optimize(&mut func);
        let insns = &func.blocks[0].insns;
        assert!(
            insns.iter().all(|i| i.op != Op::Select),
            "all boolean selects should simplify: {insns:?}"
        );
        assert!(insns.iter().filter(|i| i.op == Op::Or).count() >= 1);
        assert_eq!(insns.iter().filter(|i| i.op == Op::And).count(), 2);
        let ret = insns.iter().find(|i| i.op == Op::Return).unwrap();
        assert_eq!(ret.inputs[0], ret.inputs[3]);
    }

    #[test]
    fn gvn_cse_eliminates_dominated_address_computations() {
        let mut func = ZirFunction {
            name: "gvn_cse".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Add,
                            output: Some(VarNode::temp(1, 8)),
                            inputs: vec![VarNode::reg("rdi", 8), VarNode::constant(0x18, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Load,
                            output: Some(VarNode::reg("rax", 8)),
                            inputs: vec![VarNode::temp(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Add,
                            output: Some(VarNode::temp(2, 8)),
                            inputs: vec![VarNode::constant(0x18, 8), VarNode::reg("rdi", 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Load,
                            output: Some(VarNode::reg("rcx", 8)),
                            inputs: vec![VarNode::temp(2, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1018,
                            op: Op::Add,
                            output: Some(VarNode::reg("rax", 8)),
                            inputs: vec![VarNode::reg("rax", 8), VarNode::reg("rcx", 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x101c,
                            op: Op::Return,
                            output: None,
                            inputs: vec![VarNode::reg("rax", 8)],
                            note: None,
                        },
                    ],
                },
            ],
        };

        crate::ssa::to_ssa(&mut func);
        let stats = optimize(&mut func);
        assert!(
            stats.cse_eliminated >= 1,
            "expected CSE elimination: {stats:?}"
        );
        let add_count = func
            .blocks
            .iter()
            .flat_map(|b| &b.insns)
            .filter(|i| i.op == Op::Add)
            .count();
        assert_eq!(add_count, 2, "duplicate rdi+0x18 Add should be folded out");
    }

    #[test]
    fn insert_bits_zero_folds_and_x86_overflow_flag_expands_cleanly() {
        let mut func = ZirFunction {
            name: "ins_and_of".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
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
                        op: Op::InsertBits,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![
                            VarNode::constant(0, 8),
                            VarNode::reg("rdi", 4),
                            VarNode::constant(0, 1),
                        ],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::X86Flags(crate::x86::FlagOperation::Add),
                        output: Some(VarNode::reg("rflags", 1)),
                        inputs: vec![VarNode::reg("rax", 8), VarNode::reg("rsi", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::X86Condition(crate::x86::Condition::Overflow),
                        output: Some(VarNode::reg("rcx", 1)),
                        inputs: vec![VarNode::reg("rflags", 1)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("rcx", 1)],
                        note: None,
                    },
                ],
            }],
        };

        crate::ssa::to_ssa(&mut func);
        optimize(&mut func);
        let ops: Vec<Op> = func.blocks[0].insns.iter().map(|i| i.op).collect();
        assert!(
            !ops.contains(&Op::InsertBits),
            "InsertBits(0, val32, 0) should fold into ZExt/Copy: {ops:?}"
        );
        assert!(
            !ops.iter().any(|op| matches!(op, Op::X86Condition(_))),
            "X86Condition::Overflow on Add should lower out of ZIR: {ops:?}"
        );
    }

    #[test]
    fn constant_x86_overflow_condition_folds_to_copy() {
        let mut func = ZirFunction {
            name: "const_of".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::X86Condition(crate::x86::Condition::Overflow),
                        output: Some(VarNode::reg("rcx", 1).with_version(1)),
                        inputs: vec![VarNode::constant(0x3F00, 2)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::reg("rcx", 1).with_version(1)],
                        note: None,
                    },
                ],
            }],
        };

        optimize(&mut func);
        let ops: Vec<Op> = func.blocks[0].insns.iter().map(|i| i.op).collect();
        assert!(
            !ops.iter().any(|op| matches!(op, Op::X86Condition(_))),
            "Constant X86Condition::Overflow should fold out of ZIR: {ops:?}"
        );
        let ret_in = &func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Return)
            .unwrap()
            .inputs[0];
        assert_eq!(ret_in.space, Space::Constant);
        assert_eq!(ret_in.offset, 0);
    }

    #[test]
    fn arm64_cmn_x86_fcmp_and_flag_phi_fold_cleanly() {
        use crate::arm64::{Condition as AC, FlagOperation as AF};
        use crate::x86::{Condition as XC, FlagOperation as XF};

        // 1. ARM64 cmn (non-const Eq/Ne + const signed Lt/Ge, with INT_MIN kept un-folded).
        let x0 = VarNode::reg("x0", 8).with_version(1);
        let x1 = VarNode::reg("x1", 8).with_version(1);
        let f_nonconst = VarNode::reg("nzcv", 1).with_version(1);
        let f_signed = VarNode::reg("nzcv", 1).with_version(2);
        let f_min = VarNode::reg("nzcv", 1).with_version(3);
        let t_eq = VarNode::temp(1, 1).with_version(1);
        let t_lt = VarNode::temp(2, 1).with_version(1);
        let t_min = VarNode::temp(3, 1).with_version(1);
        let mut arm_fn = ZirFunction {
            name: "arm_cmn".into(),
            architecture: zeus_core::arch::Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Arm64Flags(AF::Add),
                        output: Some(f_nonconst.clone()),
                        inputs: vec![x0.clone(), x1],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Arm64Condition(AC::Eq),
                        output: Some(t_eq.clone()),
                        inputs: vec![f_nonconst],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Arm64Flags(AF::Add),
                        output: Some(f_signed.clone()),
                        inputs: vec![x0.clone(), VarNode::constant(5, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Arm64Condition(AC::Lt),
                        output: Some(t_lt.clone()),
                        inputs: vec![f_signed],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Arm64Flags(AF::Add),
                        output: Some(f_min.clone()),
                        inputs: vec![x0, VarNode::constant(0x8000_0000_0000_0000, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Arm64Condition(AC::Lt),
                        output: Some(t_min.clone()),
                        inputs: vec![f_min],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::Return,
                        output: None,
                        inputs: vec![t_eq, t_lt, t_min],
                        note: None,
                    },
                ],
            }],
        };
        optimize(&mut arm_fn);
        let folded_cmn = arm_fn.blocks[0]
            .insns
            .iter()
            .filter(|i| matches!(i.op, Op::Arm64Condition(_)))
            .count();
        assert_eq!(
            folded_cmn, 1,
            "Eq non-const & Lt const should fold while INT_MIN stays un-folded: {:?}",
            arm_fn.blocks[0].insns
        );

        // 2. x86 FloatCompare BelowOrEqual/Equal/NotEqual
        let xmm0 = VarNode::reg("xmm0", 8).with_version(1);
        let xmm1 = VarNode::reg("xmm1", 8).with_version(1);
        let xf = VarNode::reg("rflags", 2).with_version(1);
        let xb = VarNode::temp(10, 1).with_version(1);
        let xe = VarNode::temp(11, 1).with_version(1);
        let xn = VarNode::temp(12, 1).with_version(1);
        let mut fp_fn = ZirFunction {
            name: "x86_fcmp".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::X86Flags(XF::FloatCompare),
                        output: Some(xf.clone()),
                        inputs: vec![xmm0, xmm1],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2004,
                        op: Op::X86Condition(XC::BelowOrEqual),
                        output: Some(xb.clone()),
                        inputs: vec![xf.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2008,
                        op: Op::X86Condition(XC::Equal),
                        output: Some(xe.clone()),
                        inputs: vec![xf.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200c,
                        op: Op::X86Condition(XC::NotEqual),
                        output: Some(xn.clone()),
                        inputs: vec![xf],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2010,
                        op: Op::Return,
                        output: None,
                        inputs: vec![xb, xe, xn],
                        note: None,
                    },
                ],
            }],
        };
        optimize(&mut fp_fn);
        assert!(
            !fp_fn.blocks[0]
                .insns
                .iter()
                .any(|i| matches!(i.op, Op::X86Condition(_))),
            "All x86 FloatCompare conditions should fold to FCmp + bool ops: {:?}",
            fp_fn.blocks[0].insns
        );

        // 3. Cross-block Phi of mixed X86Flags(And + Subtract) feeding X86Condition(Equal)
        let rbx = VarNode::reg("rbx", 8).with_version(1);
        let rcx = VarNode::reg("rcx", 8).with_version(1);
        let f_and = VarNode::reg("rflags", 2).with_version(1);
        let f_sub = VarNode::reg("rflags", 2).with_version(2);
        let f_phi = VarNode::reg("rflags", 2).with_version(3);
        let c_out = VarNode::temp(20, 1).with_version(1);
        let mut phi_fn = ZirFunction {
            name: "x86_phi_flags".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x3000,
                    predecessors: vec![],
                    successors: vec![1, 2],
                    insns: vec![ZirInsn {
                        address: 0x3000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![
                            VarNode::reg("rdi", 1).with_version(1),
                            VarNode::constant(0x3010, 8),
                        ],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x3010,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x3010,
                            op: Op::X86Flags(XF::And),
                            output: Some(f_and.clone()),
                            inputs: vec![rbx.clone(), rbx],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3014,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x3030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x3020,
                    predecessors: vec![0],
                    successors: vec![3],
                    insns: vec![
                        ZirInsn {
                            address: 0x3020,
                            op: Op::X86Flags(XF::Subtract),
                            output: Some(f_sub.clone()),
                            inputs: vec![rcx, VarNode::constant(0x4000, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3024,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x3030, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x3030,
                    predecessors: vec![1, 2],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x3030,
                            op: Op::Phi,
                            output: Some(f_phi.clone()),
                            inputs: vec![f_and, f_sub],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3034,
                            op: Op::X86Condition(XC::Equal),
                            output: Some(c_out.clone()),
                            inputs: vec![f_phi],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3038,
                            op: Op::Return,
                            output: None,
                            inputs: vec![c_out],
                            note: None,
                        },
                    ],
                },
            ],
        };
        optimize(&mut phi_fn);
        assert!(
            !phi_fn
                .blocks
                .iter()
                .flat_map(|b| &b.insns)
                .any(|i| matches!(i.op, Op::X86Flags(_) | Op::X86Condition(_))),
            "Mixed X86Flags And/Subtract Phi should fold cleanly: {:?}",
            phi_fn.blocks
        );
    }

    #[test]
    fn arm64_float_compare_vs_vc_fold_to_unordered_and_ordered() {
        use crate::arm64::{Condition, FlagOperation};
        let d0 = VarNode::reg("d0", 8).with_version(1);
        let d1 = VarNode::reg("d1", 8).with_version(1);
        let nzcv = VarNode::reg("nzcv", 1).with_version(1);
        let vs = VarNode::temp(1, 1).with_version(1);
        let vc = VarNode::temp(2, 1).with_version(1);
        let mut func = ZirFunction {
            name: "a64_fcmp_vs_vc".into(),
            architecture: zeus_core::arch::Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Arm64Flags(FlagOperation::FloatCompare),
                        output: Some(nzcv.clone()),
                        inputs: vec![d0, d1],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Arm64Condition(Condition::Vs),
                        output: Some(vs.clone()),
                        inputs: vec![nzcv.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Arm64Condition(Condition::Vc),
                        output: Some(vc.clone()),
                        inputs: vec![nzcv],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![vs, vc],
                        note: None,
                    },
                ],
            }],
        };
        optimize(&mut func);
        let notes: Vec<_> = func.blocks[0]
            .insns
            .iter()
            .filter(|i| i.op == Op::FCmp)
            .filter_map(|i| i.note.as_deref())
            .collect();
        assert_eq!(notes, vec!["unordered", "ordered"]);
    }

    #[test]
    fn folds_add_sub_constant_chains_and_loop_phi_esp() {
        let esp0 = VarNode::reg("esp", 4).with_version(1);
        let t1 = VarNode::temp(1, 4).with_version(1);
        let t2 = VarNode::temp(2, 4).with_version(1);
        let t3 = VarNode::temp(3, 4).with_version(1);
        let t4 = VarNode::temp(4, 4).with_version(1);
        let t5 = VarNode::temp(5, 4).with_version(1);
        let mut func = ZirFunction {
            name: "esp_chain".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Sub,
                        output: Some(t1.clone()),
                        inputs: vec![esp0.clone(), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1001,
                        op: Op::Sub,
                        output: Some(t2.clone()),
                        inputs: vec![t1, VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1002,
                        op: Op::Sub,
                        output: Some(t3.clone()),
                        inputs: vec![t2, VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1003,
                        op: Op::Sub,
                        output: Some(t4.clone()),
                        inputs: vec![t3, VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(t5.clone()),
                        inputs: vec![t4, VarNode::constant(16, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1005,
                        op: Op::Return,
                        output: None,
                        inputs: vec![t5],
                        note: None,
                    },
                ],
            }],
        };
        optimize(&mut func);
        let ret = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Return)
            .unwrap();
        assert_eq!(ret.inputs[0], esp0);

        // Net negative chain: ((esp - 4) - 0xbc) - 4 -> Sub(esp, 0xc4)
        let s1 = VarNode::temp(10, 4).with_version(1);
        let s2 = VarNode::temp(11, 4).with_version(1);
        let s3 = VarNode::temp(12, 4).with_version(1);
        let mut neg_func = ZirFunction {
            name: "esp_neg_chain".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Sub,
                        output: Some(s1.clone()),
                        inputs: vec![esp0.clone(), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2001,
                        op: Op::Sub,
                        output: Some(s2.clone()),
                        inputs: vec![s1, VarNode::constant(0xbc, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2002,
                        op: Op::Sub,
                        output: Some(s3.clone()),
                        inputs: vec![s2, VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2003,
                        op: Op::Return,
                        output: None,
                        inputs: vec![s3],
                        note: None,
                    },
                ],
            }],
        };
        optimize(&mut neg_func);
        let sub = neg_func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Sub)
            .unwrap();
        assert_eq!(sub.inputs[0], esp0);
        assert_eq!(sub.inputs[1], VarNode::constant(0xc4, 4));

        // Loop PHI: p1 = phi(p0, p3); p2 = p1 - 16; p3 = p2 + 16 -> p0
        let p0 = VarNode::reg("esp", 4).with_version(1);
        let p1 = VarNode::reg("esp", 4).with_version(2);
        let p2 = VarNode::reg("esp", 4).with_version(3);
        let p3 = VarNode::reg("esp", 4).with_version(4);
        let mut loop_func = ZirFunction {
            name: "esp_loop_phi".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x3000,
                    predecessors: vec![],
                    successors: vec![1],
                    insns: vec![ZirInsn {
                        address: 0x3000,
                        op: Op::Copy,
                        output: Some(p0.clone()),
                        inputs: vec![VarNode::reg("esp", 4).with_version(0)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x3004,
                    predecessors: vec![0, 1],
                    successors: vec![1, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x3004,
                            op: Op::Phi,
                            output: Some(p1.clone()),
                            inputs: vec![p0.clone(), p3.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3005,
                            op: Op::Sub,
                            output: Some(p2.clone()),
                            inputs: vec![p1.clone(), VarNode::constant(16, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x3006,
                            op: Op::Add,
                            output: Some(p3),
                            inputs: vec![p2, VarNode::constant(16, 4)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x3010,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x3010,
                        op: Op::Return,
                        output: None,
                        inputs: vec![p1],
                        note: None,
                    }],
                },
            ],
        };
        optimize(&mut loop_func);
        let loop_ret = loop_func.blocks[2]
            .insns
            .iter()
            .find(|i| i.op == Op::Return)
            .unwrap();
        assert_eq!(loop_ret.inputs[0], VarNode::reg("esp", 4).with_version(0));

        // Do NOT mis-fold Sub(Const(10), Sub(x, Const(4)))
        let x = VarNode::reg("eax", 4).with_version(1);
        let inner = VarNode::temp(20, 4).with_version(1);
        let outer = VarNode::temp(21, 4).with_version(1);
        let mut guard_func = ZirFunction {
            name: "sub_const_lhs_guard".into(),
            architecture: zeus_core::arch::Architecture::X86,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x4000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x4000,
                        op: Op::Sub,
                        output: Some(inner.clone()),
                        inputs: vec![x.clone(), VarNode::constant(4, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4004,
                        op: Op::Sub,
                        output: Some(outer.clone()),
                        inputs: vec![VarNode::constant(10, 4), inner],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![outer],
                        note: None,
                    },
                ],
            }],
        };
        optimize(&mut guard_func);
        let subs: Vec<_> = guard_func.blocks[0]
            .insns
            .iter()
            .filter(|i| i.op == Op::Sub)
            .collect();
        assert_eq!(subs.len(), 2);
        assert_eq!(subs[1].inputs[0], VarNode::constant(10, 4));
    }

    #[test]
    fn dec_and_inc_flags_fold_signed_and_equality_conditions() {
        use crate::x86::{Condition as C, FlagOperation as F};

        for (cond, expected_op, expected_swap) in [
            (C::Equal, Op::Eq, false),
            (C::NotEqual, Op::Ne, false),
            (C::Less, Op::SLt, false),
            (C::LessOrEqual, Op::SLe, false),
            (C::Greater, Op::SLt, true),
            (C::GreaterOrEqual, Op::SLe, true),
        ] {
            let v = VarNode::temp(1, 4).with_version(1);
            let flags = VarNode::reg("rflags", 8).with_version(1);
            let out = VarNode::temp(2, 1).with_version(1);
            let mut dec_fn = ZirFunction {
                name: "dec_cmp".into(),
                architecture: zeus_core::arch::Architecture::X86_64,
                entry: 0,
                is_ssa: true,
                blocks: vec![ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::X86Flags(F::Decrement),
                            output: Some(flags.clone()),
                            inputs: vec![
                                v.clone(),
                                VarNode::constant(1, 4),
                                VarNode::constant(0, 8),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1002,
                            op: Op::X86Condition(cond),
                            output: Some(out.clone()),
                            inputs: vec![flags.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Return,
                            output: None,
                            inputs: vec![out.clone()],
                            note: None,
                        },
                    ],
                }],
            };
            optimize(&mut dec_fn);
            let cmp = dec_fn.blocks[0]
                .insns
                .iter()
                .find(|i| i.output.as_ref() == Some(&out))
                .expect("comparison insn");
            assert_eq!(cmp.op, expected_op, "dec cond={cond:?}");
            let expected_inputs = if expected_swap {
                vec![VarNode::constant(1, 4), v.clone()]
            } else {
                vec![v.clone(), VarNode::constant(1, 4)]
            };
            assert_eq!(cmp.inputs, expected_inputs, "dec cond={cond:?}");

            let mut inc_fn = ZirFunction {
                name: "inc_cmp".into(),
                architecture: zeus_core::arch::Architecture::X86_64,
                entry: 0,
                is_ssa: true,
                blocks: vec![ZirBlock {
                    id: 0,
                    start_address: 0x2000,
                    predecessors: vec![],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x2000,
                            op: Op::X86Flags(F::Increment),
                            output: Some(flags.clone()),
                            inputs: vec![
                                v.clone(),
                                VarNode::constant(1, 4),
                                VarNode::constant(0, 8),
                            ],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2002,
                            op: Op::X86Condition(cond),
                            output: Some(out.clone()),
                            inputs: vec![flags],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x2004,
                            op: Op::Return,
                            output: None,
                            inputs: vec![out.clone()],
                            note: None,
                        },
                    ],
                }],
            };
            optimize(&mut inc_fn);
            let inc_cmp = inc_fn.blocks[0]
                .insns
                .iter()
                .find(|i| i.output.as_ref() == Some(&out))
                .expect("inc comparison insn");
            assert_eq!(inc_cmp.op, expected_op, "inc cond={cond:?}");
            let neg1 = VarNode::constant(u32::MAX as u64, 4);
            let expected_inc_inputs = if expected_swap {
                vec![neg1, v]
            } else {
                vec![v, neg1]
            };
            assert_eq!(inc_cmp.inputs, expected_inc_inputs, "inc cond={cond:?}");
        }
    }

    #[test]
    fn float_compare_folds_le_lt_pl_hi_conditions() {
        use crate::arm64::{Condition, FlagOperation};
        for (cond, expected_note) in [
            (Condition::Le, "<="),
            (Condition::Lt, "<"),
            (Condition::Pl, ">="),
            (Condition::Hi, ">"),
        ] {
            let s0 = VarNode::reg("s0", 4).with_version(0);
            let s1 = VarNode::reg("s1", 4).with_version(0);
            let flags = VarNode::reg("nzcv", 1).with_version(1);
            let out = VarNode::temp(1, 1).with_version(1);
            let mut func = ZirFunction {
                name: "fcmp_fold".into(),
                architecture: Architecture::Thumb,
                is_ssa: true,
                entry: 0,
                blocks: vec![ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: vec![],
                    successors: vec![],
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Arm64Flags(FlagOperation::FloatCompare),
                            output: Some(flags.clone()),
                            inputs: vec![s0, s1],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Arm64Condition(cond),
                            output: Some(out.clone()),
                            inputs: vec![flags],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Return,
                            output: None,
                            inputs: vec![out.clone()],
                            note: None,
                        },
                    ],
                }],
            };
            optimize(&mut func);
            let cmp = func.blocks[0]
                .insns
                .iter()
                .find(|i| i.output.as_ref() == Some(&out))
                .expect("folded fcmp");
            assert_eq!(cmp.op, Op::FCmp, "cond={cond:?}");
            assert_eq!(cmp.note.as_deref(), Some(expected_note), "cond={cond:?}");
        }
    }
}
