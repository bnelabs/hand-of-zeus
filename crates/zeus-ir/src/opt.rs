//! Iterative SSA optimization passes: constant folding, algebraic simplification,
//! copy propagation, and dead code elimination (DCE).

use crate::ir::{Op, Space, VarNode, ZirFunction};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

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
        let folded = constant_fold_and_simplify(func);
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

fn constant_fold_and_simplify(func: &mut ZirFunction) -> usize {
    let mut changes = 0;
    for block in &mut func.blocks {
        for insn in &mut block.insns {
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
    note: Option<&str>,
) -> Option<u64> {
    Some(match op {
        Op::Add => a.wrapping_add(b),
        Op::Sub => a.wrapping_sub(b),
        Op::Mul => a.wrapping_mul(b),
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
                _ => fa == fb,
            })
        }
        Op::And => a & b,
        Op::Or => a | b,
        Op::Xor => a ^ b,
        Op::Shl => a.wrapping_shl(b as u32),
        Op::LShr => a.wrapping_shr(b as u32),
        Op::AShr => ((a as i64).wrapping_shr(b as u32)) as u64,
        Op::Eq => u64::from(a == b),
        Op::Ne => u64::from(a != b),
        Op::ULt => u64::from(a < b),
        Op::ULe => u64::from(a <= b),
        Op::SLt => u64::from((a as i64) < (b as i64)),
        Op::SLe => u64::from((a as i64) <= (b as i64)),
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

fn copy_and_const_propagate(func: &mut ZirFunction) -> usize {
    if !func.is_ssa {
        return 0;
    }
    let mut copies: BTreeMap<(Space, u64, u32), VarNode> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if insn.op == Op::Copy
                && insn.inputs.len() == 1
                && let Some(out) = &insn.output
                && out.version > 0
                && out.is_ssa_trackable()
            {
                let rhs = &insn.inputs[0];
                if rhs.space == Space::Constant || rhs.space == Space::Register || rhs.version > 0 {
                    copies.insert((out.space, out.offset, out.version), rhs.clone());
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
            for (slot_idx, input) in insn.inputs.iter_mut().enumerate() {
                if input.is_ssa_trackable()
                    && let Some(repl) = copies.get(&(input.space, input.offset, input.version))
                    && repl != input
                {
                    let orig_size = input.size;
                    *input = repl.clone();
                    // Preserve narrow operand widths (e.g., 8/16/32-bit Store values or SExt sources)
                    if input.space == Space::Constant
                        && (insn.op == Op::SExt || (insn.op == Op::Store && slot_idx == 1))
                    {
                        input.size = orig_size;
                        input.offset = mask_width(input.offset, orig_size);
                    }
                    changes += 1;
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
    type SsaKey = (Space, u64, u32);
    let mut defs: BTreeMap<SsaKey, (usize, usize)> = BTreeMap::new();
    for (bid, block) in func.blocks.iter().enumerate() {
        for (idx, insn) in block.insns.iter().enumerate() {
            if insn.op != Op::Nop
                && let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                defs.insert((out.space, out.offset, out.version), (bid, idx));
            }
        }
    }

    // Root-liveness mark-and-sweep so self-referential dead loop-carried Phis are eliminated too.
    let mut live: BTreeSet<(usize, usize)> = BTreeSet::new();
    let mut work: VecDeque<(usize, usize)> = VecDeque::new();
    for (bid, block) in func.blocks.iter().enumerate() {
        for (idx, insn) in block.insns.iter().enumerate() {
            let root = insn.op.has_side_effects()
                || (insn.op != Op::Nop
                    && insn
                        .output
                        .as_ref()
                        .is_none_or(|o| !o.is_ssa_trackable() || o.version == 0));
            if root && live.insert((bid, idx)) {
                work.push_back((bid, idx));
            }
        }
    }
    while let Some((bid, idx)) = work.pop_front() {
        for input in &func.blocks[bid].insns[idx].inputs {
            if input.is_ssa_trackable()
                && input.version > 0
                && let Some(&def_loc) = defs.get(&(input.space, input.offset, input.version))
                && live.insert(def_loc)
            {
                work.push_back(def_loc);
            }
        }
    }

    let mut eliminated = 0;
    for (bid, block) in func.blocks.iter_mut().enumerate() {
        let mut kept = Vec::with_capacity(block.insns.len());
        for (idx, insn) in block.insns.drain(..).enumerate() {
            if insn.op != Op::Nop && live.contains(&(bid, idx)) {
                kept.push(insn);
            } else {
                eliminated += 1;
            }
        }
        block.insns = kept;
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
