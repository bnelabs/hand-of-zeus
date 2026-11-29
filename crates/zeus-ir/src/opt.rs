//! Iterative SSA optimization passes: constant folding, algebraic simplification,
//! copy propagation, and dead code elimination (DCE).

use crate::arm64::{Condition, FlagOperation};
use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
use std::collections::BTreeMap;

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
}

/// Run fixed-point optimization passes over an SSA `ZirFunction`.
pub fn optimize(func: &mut ZirFunction) -> OptStats {
    let mut stats = OptStats::default();
    for _ in 0..8 {
        stats.passes += 1;
        let folded = simplify_arm64_conditions(func)
            + lower_joined_x86_conditions(func)
            + simplify_x86_conditions(func)
            + simplify_inserted_views(func)
            + constant_fold_and_simplify(func)
            + crate::magic_div::recover_magic_divisions(func)
            + crate::magic_div::recover_magic_modulos(func);
        let propagated = copy_and_const_propagate(func);
        let eliminated = dead_code_eliminate(func);
        stats.folded += folded;
        stats.propagated += propagated;
        stats.eliminated += eliminated;
        if folded == 0 && propagated == 0 && eliminated == 0 {
            break;
        }
    }
    stats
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
    // Keep positions instead of copying operands from every flag writer.
    let producers: BTreeMap<_, _> = func
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(block, row)| {
            row.insns
                .iter()
                .enumerate()
                .filter_map(move |(index, insn)| {
                    let output = insn.output.as_ref()?;
                    (matches!(insn.op, Op::X86Flags(_))
                        && output.version != 0
                        && insn.inputs.len() >= 2)
                        .then_some((ssa_key(output), (block, index)))
                })
        })
        .collect();
    let mut changed = 0;
    for block in 0..func.blocks.len() {
        for index in 0..func.blocks[block].insns.len() {
            let insn = &func.blocks[block].insns[index];
            let (Op::X86Condition(condition), [flags]) = (insn.op, insn.inputs.as_slice()) else {
                continue;
            };
            let Some(&(producer_block, producer_index)) = producers.get(&ssa_key(flags)) else {
                continue;
            };
            let producer = &func.blocks[producer_block].insns[producer_index];
            let (Op::X86Flags(kind), [lhs, rhs, tail @ ..]) =
                (producer.op, producer.inputs.as_slice())
            else {
                continue;
            };
            let (operation, swap, note) = match (kind, condition) {
                (F::Subtract, condition) => {
                    let Some((operation, swap)) = condition.subtraction_comparison() else {
                        continue;
                    };
                    (operation, swap, None)
                }
                (F::Add, C::Below) => (Op::UAddCarry, false, None),
                (F::Increment | F::Decrement, C::Below | C::AboveOrEqual) if !tail.is_empty() => {
                    let previous = tail[0].clone();
                    func.blocks[block].insns[index].inputs = vec![previous];
                    changed += 1;
                    continue;
                }
                (F::FloatCompare, C::Parity) => (Op::FCmp, false, Some("unordered")),
                (F::FloatCompare, C::NotParity) => (Op::FCmp, false, Some("ordered")),
                (F::FloatCompare, C::Above) => (Op::FCmp, false, Some(">")),
                (F::FloatCompare, C::AboveOrEqual) => (Op::FCmp, false, Some(">=")),
                (F::And | F::Or, C::Equal | C::NotEqual) if lhs == rhs => {
                    let op = if condition == C::Equal {
                        Op::Eq
                    } else {
                        Op::Ne
                    };
                    let inputs = vec![lhs.clone(), VarNode::constant(0, lhs.size)];
                    let insn = &mut func.blocks[block].insns[index];
                    insn.op = op;
                    insn.inputs = inputs;
                    changed += 1;
                    continue;
                }
                _ => continue,
            };
            let inputs = if swap {
                vec![rhs.clone(), lhs.clone()]
            } else {
                vec![lhs.clone(), rhs.clone()]
            };
            let insn = &mut func.blocks[block].insns[index];
            insn.op = operation;
            insn.inputs = inputs;
            insn.note = note.map(str::to_owned);
            changed += 1;
        }
    }
    changed
}

fn lower_joined_x86_conditions(func: &mut ZirFunction) -> usize {
    if !func.is_ssa
        || !matches!(
            func.architecture,
            zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
        )
    {
        return 0;
    }
    // Most functions have no merged flags that feed an integer comparison.
    // Find those joins before building use and definition indexes.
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
    let phis = &phis;
    let comparisons: Vec<_> = func
        .blocks
        .iter()
        .enumerate()
        .flat_map(|(block, entry)| {
            entry
                .insns
                .iter()
                .enumerate()
                .filter_map(move |(index, insn)| {
                    let (Op::X86Condition(condition), [flags]) = (insn.op, insn.inputs.as_slice())
                    else {
                        return None;
                    };
                    let (comparison, swap) = condition.subtraction_comparison()?;
                    let key = ssa_key(flags);
                    let &location = phis.get(&key)?;
                    Some(((block, index), key, location, comparison, swap))
                })
        })
        .collect();
    if comparisons.is_empty() {
        return 0;
    }
    let mut definitions = BTreeMap::new();
    let mut uses: BTreeMap<_, usize> = comparisons
        .iter()
        .map(|&(_, key, _, _, _)| (key, 0))
        .collect();
    let mut temp_id = 0;
    for insn in func.blocks.iter().flat_map(|entry| &entry.insns) {
        for node in insn.inputs.iter().chain(insn.output.iter()) {
            if node.space == Space::Temp {
                temp_id = temp_id.max(node.offset);
            }
        }
        for input in &insn.inputs {
            if let Some(count) = uses.get_mut(&ssa_key(input)) {
                *count += 1;
            }
        }
        if let Op::X86Flags(crate::x86::FlagOperation::Subtract) = insn.op
            && let Some(out) = &insn.output
        {
            definitions.insert(ssa_key(out), insn);
        }
    }
    let mut rewrites = Vec::new();
    for (consumer, key, (phi_block, phi_index), comparison, swap) in comparisons {
        let phi = &func.blocks[phi_block].insns[phi_index];
        let edges = &func.blocks[phi_block].predecessors;
        if uses[&key] != 1 {
            continue;
        }
        let arms: Option<Vec<_>> = edges
            .iter()
            .zip(&phi.inputs)
            .map(|(&edge, flags)| {
                let producer = definitions.get(&ssa_key(flags))?;
                let [left, right] = producer.inputs.as_slice() else {
                    return None;
                };
                let (left, right) = if swap { (right, left) } else { (left, right) };
                Some((edge, producer.address, left.clone(), right.clone()))
            })
            .collect();
        if let Some(arms) = arms {
            rewrites.push((consumer, (phi_block, phi_index), comparison, arms));
        }
    }
    let mut insertions = BTreeMap::<usize, Vec<ZirInsn>>::new();
    let changes = rewrites.len();
    for ((block, index), (phi_block, phi_index), comparison, arms) in rewrites {
        let phi = &mut func.blocks[phi_block].insns[phi_index];
        let dest = phi.output.as_mut().expect("SSA phi has a result");
        dest.size = 1;
        let dest = dest.clone();
        let mut new_inputs = Vec::with_capacity(arms.len());
        for (edge, address, left, right) in arms {
            temp_id = temp_id.wrapping_add(1);
            let result = VarNode::temp(temp_id, 1).with_version(1);
            insertions.entry(edge).or_default().push(ZirInsn {
                address,
                op: comparison,
                output: Some(result.clone()),
                inputs: vec![left, right],
                note: None,
            });
            new_inputs.push(result);
        }
        phi.inputs = new_inputs;
        let old = &mut func.blocks[block].insns[index];
        old.op = Op::Copy;
        old.inputs = vec![dest];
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
    if !func.is_ssa || func.architecture != zeus_core::arch::Architecture::Arm64 {
        return 0;
    }
    let producers: BTreeMap<_, _> = func
        .blocks
        .iter()
        .flat_map(|block| {
            block
                .insns
                .iter()
                .enumerate()
                .map(move |(index, insn)| (insn, block.insns.get(index + 1)))
        })
        .filter_map(|(insn, next)| {
            let Op::Arm64Flags(kind) = insn.op else {
                return None;
            };
            let [lhs, rhs] = insn.inputs.as_slice() else {
                return None;
            };
            let out = insn.output.as_ref().filter(|out| out.version != 0)?;
            let result = next
                .filter(|next| {
                    next.address == insn.address
                        && next.inputs == insn.inputs
                        && matches!(
                            (kind, next.op),
                            (FlagOperation::Subtract, Op::Sub)
                                | (FlagOperation::Add, Op::Add)
                                | (FlagOperation::And, Op::And)
                        )
                })
                .and_then(|next| next.output.as_ref())
                .filter(|result| result.size == lhs.size)
                .cloned();
            Some((
                (out.space, out.offset, out.version),
                (kind, lhs.clone(), rhs.clone(), result),
            ))
        })
        .collect();
    let mut changed = 0;
    for insn in func.blocks.iter_mut().flat_map(|block| &mut block.insns) {
        let (Op::Arm64Condition(cond), [flags]) = (insn.op, insn.inputs.as_slice()) else {
            continue;
        };
        if cond == Condition::Always {
            insn.op = Op::Copy;
            insn.inputs = vec![VarNode::constant(1, 1)];
        } else if let Some((kind, lhs, rhs, result)) =
            producers.get(&(flags.space, flags.offset, flags.version))
        {
            if matches!(cond, Condition::Eq | Condition::Ne)
                && let Some(result) = result
            {
                insn.op = if cond == Condition::Eq {
                    Op::Eq
                } else {
                    Op::Ne
                };
                insn.inputs = vec![result.clone(), VarNode::constant(0, result.size)];
                insn.note = None;
                changed += 1;
                continue;
            }
            if *kind == FlagOperation::Add
                && let Some((op, inputs)) = add_immediate_condition(cond, lhs, rhs)
            {
                insn.op = op;
                insn.inputs = inputs;
                insn.note = None;
                changed += 1;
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
                (FlagOperation::FloatCompare, Condition::Eq) => (Op::FCmp, false, Some("==")),
                (FlagOperation::FloatCompare, Condition::Ne) => (Op::FCmp, false, Some("!=")),
                (FlagOperation::FloatCompare, Condition::Lo | Condition::Mi) => {
                    (Op::FCmp, false, Some("<"))
                }
                (FlagOperation::FloatCompare, Condition::Ls) => (Op::FCmp, false, Some("<=")),
                (FlagOperation::FloatCompare, Condition::Ge) => (Op::FCmp, false, Some(">=")),
                (FlagOperation::FloatCompare, Condition::Gt) => (Op::FCmp, false, Some(">")),
                _ => continue,
            };
            insn.op = op;
            insn.inputs = if swap {
                vec![rhs.clone(), lhs.clone()]
            } else {
                vec![lhs.clone(), rhs.clone()]
            };
            insn.note = note.map(str::to_owned);
        } else {
            continue;
        }
        changed += 1;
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
            if let Some(bits) = fold_x86_flags(insn) {
                insn.op = Op::Copy;
                insn.inputs = vec![VarNode::constant(bits, 2)];
                changes += 1;
                continue;
            }
            // Trivial Phi simplification: `phi(v, v)` -> `Copy(v)`
            if insn.op == Op::Phi
                && !insn.inputs.is_empty()
                && insn.inputs.iter().all(|v| v == &insn.inputs[0])
            {
                let single = insn.inputs[0].clone();
                insn.op = Op::Copy;
                insn.inputs = vec![single];
                changes += 1;
                continue;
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

fn copy_and_const_propagate(func: &mut ZirFunction) -> usize {
    if !func.is_ssa {
        return 0;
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
        return 0;
    }
    let mut changes = 0;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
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
                    }
                }
            }
        }
    }
    changes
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
}
