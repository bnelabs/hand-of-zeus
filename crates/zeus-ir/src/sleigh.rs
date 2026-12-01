use crate::ir::{Op, Space, VarNode, ZirInsn};
use crate::lift::{canonical_reg_name, return_reg, word_bytes};
use std::collections::BTreeMap;
use zeus_arch::decode::Instruction;
use zeus_core::arch::Architecture;
use zeus_sleigh::{SleighEngine, SleighPcodeOp, SleighSpace, SleighVar};

pub fn lift_sleigh_instruction(
    arch: Architecture,
    insn: &Instruction,
    engine: Option<&SleighEngine>,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let Some(payload) = insn.sleigh.as_deref() else {
        return false;
    };
    let Some(eng) = engine.or_else(|| zeus_arch::sleigh_registry::engine_for(arch)) else {
        return false;
    };
    let Some(lifted) = eng.lift(
        &payload.bytes,
        insn.address,
        Some(payload.endian),
        payload.context,
    ) else {
        return false;
    };
    let mut seq = 0u64;
    let mut temps = BTreeMap::new();
    if lifted.ops.is_empty() {
        out.push(ZirInsn {
            address: insn.address,
            op: Op::Nop,
            output: None,
            inputs: Vec::new(),
            note: None,
        });
        return true;
    }
    lower_sleigh_ops(arch, insn.address, &lifted.ops, &mut seq, &mut temps, out);
    true
}

pub fn lift_sleigh_with_delay_slot(
    arch: Architecture,
    branch_insn: &Instruction,
    slot_insn: &Instruction,
    engine: Option<&SleighEngine>,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let Some(branch_payload) = branch_insn.sleigh.as_deref() else {
        return false;
    };
    let Some(eng) = engine.or_else(|| zeus_arch::sleigh_registry::engine_for(arch)) else {
        return false;
    };
    let Some(branch_lifted) = eng.lift(
        &branch_payload.bytes,
        branch_insn.address,
        Some(branch_payload.endian),
        branch_payload.context,
    ) else {
        return false;
    };

    let split_idx = branch_lifted
        .ops
        .iter()
        .position(|op| matches!(op, SleighPcodeOp::DelaySlot(_)));
    let Some(idx) = split_idx else {
        let mut seq = 0u64;
        let mut temps = BTreeMap::new();
        lower_sleigh_ops(
            arch,
            branch_insn.address,
            &branch_lifted.ops,
            &mut seq,
            &mut temps,
            out,
        );
        return lift_sleigh_instruction(arch, slot_insn, Some(eng), out);
    };

    let mut branch_seq = 0u64;
    let mut branch_temps = BTreeMap::new();
    // 1. Pre-delay-slot ops (compute condition / target before delay slot runs)
    lower_sleigh_ops(
        arch,
        branch_insn.address,
        &branch_lifted.ops[..idx],
        &mut branch_seq,
        &mut branch_temps,
        out,
    );

    // 2. Delay-slot instruction executes before the branch takes effect
    if !lift_sleigh_instruction(arch, slot_insn, Some(eng), out) {
        out.push(ZirInsn {
            address: slot_insn.address,
            op: Op::Nop,
            output: None,
            inputs: Vec::new(),
            note: Some("unhandled delay slot".into()),
        });
    }

    // 3. Post-delay-slot control transfer
    lower_sleigh_ops(
        arch,
        branch_insn.address,
        &branch_lifted.ops[idx + 1..],
        &mut branch_seq,
        &mut branch_temps,
        out,
    );
    true
}

pub fn lower_sleigh_ops(
    arch: Architecture,
    addr: u64,
    ops: &[SleighPcodeOp],
    seq: &mut u64,
    temps: &mut BTreeMap<u64, VarNode>,
    out: &mut Vec<ZirInsn>,
) {
    // Near registers are 16 bits, while these two ISAs can transfer control
    // to a far address in their 24-bit code space.
    let w = if matches!(arch, Architecture::Hcs12 | Architecture::C166) {
        4
    } else {
        word_bytes(arch)
    };
    let mut emit =
        |op: Op, output: Option<VarNode>, mut inputs: Vec<VarNode>, note: Option<String>| {
            let is_zero = |v: &VarNode| {
                arch == Architecture::Rh850
                    && v.space == Space::Register
                    && v.name.as_deref() == Some("r0")
            };
            for input in &mut inputs {
                if is_zero(input) {
                    *input = VarNode::constant(0, input.size);
                }
            }
            out.push(ZirInsn {
                address: addr,
                op,
                output: output.filter(|v| !is_zero(v)),
                inputs,
                note,
            });
        };

    for pcode in ops {
        match pcode {
            SleighPcodeOp::Copy { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::Copy, Some(dst), vec![src], None);
            }
            SleighPcodeOp::Load {
                output,
                addr: paddr,
            } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src_addr = map_var(arch, addr, paddr, seq, temps);
                emit(Op::Load, Some(dst), vec![src_addr], None);
            }
            SleighPcodeOp::Store { addr: paddr, value } => {
                let dst_addr = map_var(arch, addr, paddr, seq, temps);
                let val = map_var(arch, addr, value, seq, temps);
                emit(Op::Store, None, vec![dst_addr, val], None);
            }
            SleighPcodeOp::Add { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Add, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Sub { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Sub, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Mul { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Mul, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::UDiv { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::UDiv, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::SDiv { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::SDiv, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::URem { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::URem, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::SRem { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::SRem, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::And { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::And, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Or { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Or, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Xor { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Xor, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Not { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::Not, Some(dst), vec![src], None);
            }
            SleighPcodeOp::Neg { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::Neg, Some(dst), vec![src], None);
            }
            SleighPcodeOp::Shl { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Shl, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::LShr { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::LShr, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::AShr { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::AShr, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::ZExt { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::ZExt, Some(dst), vec![src], None);
            }
            SleighPcodeOp::SExt { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::SExt, Some(dst), vec![src], None);
            }
            SleighPcodeOp::Trunc { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::Trunc, Some(dst), vec![src], None);
            }
            SleighPcodeOp::ExtractBits {
                output,
                input,
                bit_offset,
                bit_len,
            } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                let src_sz = src.size;
                let shifted = if *bit_offset == 0 {
                    src
                } else {
                    let t = alloc_zir_temp(addr, seq, src_sz);
                    emit(
                        Op::LShr,
                        Some(t.clone()),
                        vec![src, VarNode::constant(u64::from(*bit_offset), src_sz)],
                        None,
                    );
                    t
                };
                let mask = if *bit_len >= 64 {
                    u64::MAX
                } else {
                    (1u64 << *bit_len) - 1
                };
                if *bit_len == dst.size * 8 && shifted.size != dst.size {
                    emit(Op::Trunc, Some(dst), vec![shifted], None);
                } else {
                    let sh_sz = shifted.size;
                    let masked = alloc_zir_temp(addr, seq, sh_sz);
                    emit(
                        Op::And,
                        Some(masked.clone()),
                        vec![shifted, VarNode::constant(mask, sh_sz)],
                        None,
                    );
                    if masked.size == dst.size {
                        emit(Op::Copy, Some(dst), vec![masked], None);
                    } else {
                        emit(Op::Trunc, Some(dst), vec![masked], None);
                    }
                }
            }
            SleighPcodeOp::InsertBits {
                output,
                prev,
                value,
                bit_offset,
                bit_len,
            } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let p = map_var(arch, addr, prev, seq, temps);
                let v = map_var(arch, addr, value, seq, temps);
                if *bit_len == v.size * 8 && (*bit_len).is_multiple_of(8) {
                    emit(
                        Op::InsertBits,
                        Some(dst),
                        vec![p, v, VarNode::constant(u64::from(*bit_offset), 1)],
                        None,
                    );
                } else {
                    let field_mask = if *bit_len >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << *bit_len) - 1
                    };
                    let shifted_mask = field_mask.wrapping_shl(u32::from(*bit_offset));
                    let vz = if v.size == dst.size {
                        v
                    } else {
                        let t = alloc_zir_temp(addr, seq, dst.size);
                        emit(Op::ZExt, Some(t.clone()), vec![v], None);
                        t
                    };
                    let vm = alloc_zir_temp(addr, seq, dst.size);
                    emit(
                        Op::And,
                        Some(vm.clone()),
                        vec![vz, VarNode::constant(field_mask, dst.size)],
                        None,
                    );
                    let vs = if *bit_offset == 0 {
                        vm
                    } else {
                        let t = alloc_zir_temp(addr, seq, dst.size);
                        emit(
                            Op::Shl,
                            Some(t.clone()),
                            vec![vm, VarNode::constant(u64::from(*bit_offset), dst.size)],
                            None,
                        );
                        t
                    };
                    let cleared = alloc_zir_temp(addr, seq, dst.size);
                    emit(
                        Op::And,
                        Some(cleared.clone()),
                        vec![p, VarNode::constant(!shifted_mask, dst.size)],
                        None,
                    );
                    emit(Op::Or, Some(dst), vec![cleared, vs], None);
                }
            }
            SleighPcodeOp::Eq { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Eq, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Ne { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::Ne, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::ULt { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::ULt, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::ULe { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::ULe, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::SLt { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::SLt, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::SLe { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::SLe, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::Carry { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::UAddCarry, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::SCarry { output, lhs, rhs } => {
                // Signed overflow on lhs + rhs: sign(lhs) == sign(rhs) && sign(lhs + rhs) != sign(lhs)
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                let sz = l.size;
                let sum = alloc_zir_temp(addr, seq, sz);
                emit(Op::Add, Some(sum.clone()), vec![l.clone(), r.clone()], None);
                let x_lr = alloc_zir_temp(addr, seq, sz);
                emit(Op::Xor, Some(x_lr.clone()), vec![l.clone(), r], None);
                let x_ls = alloc_zir_temp(addr, seq, sz);
                emit(Op::Xor, Some(x_ls.clone()), vec![l, sum], None);
                let not_lr = alloc_zir_temp(addr, seq, sz);
                emit(Op::Not, Some(not_lr.clone()), vec![x_lr], None);
                let both = alloc_zir_temp(addr, seq, sz);
                emit(Op::And, Some(both.clone()), vec![not_lr, x_ls], None);
                let sign_bit =
                    VarNode::constant(u64::from(sz.saturating_mul(8).saturating_sub(1)), sz);
                let shifted = alloc_zir_temp(addr, seq, sz);
                emit(Op::LShr, Some(shifted.clone()), vec![both, sign_bit], None);
                let bit = alloc_zir_temp(addr, seq, sz);
                emit(
                    Op::And,
                    Some(bit.clone()),
                    vec![shifted, VarNode::constant(1, sz)],
                    None,
                );
                if bit.size == dst.size {
                    emit(Op::Copy, Some(dst), vec![bit], None);
                } else {
                    emit(Op::Trunc, Some(dst), vec![bit], None);
                }
            }
            SleighPcodeOp::SBorrow { output, lhs, rhs } => {
                // Signed overflow on lhs - rhs: sign(lhs) != sign(rhs) && sign(lhs - rhs) != sign(lhs)
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                let sz = l.size;
                let diff = alloc_zir_temp(addr, seq, sz);
                emit(
                    Op::Sub,
                    Some(diff.clone()),
                    vec![l.clone(), r.clone()],
                    None,
                );
                let x_lr = alloc_zir_temp(addr, seq, sz);
                emit(Op::Xor, Some(x_lr.clone()), vec![l.clone(), r], None);
                let x_ld = alloc_zir_temp(addr, seq, sz);
                emit(Op::Xor, Some(x_ld.clone()), vec![l, diff], None);
                let both = alloc_zir_temp(addr, seq, sz);
                emit(Op::And, Some(both.clone()), vec![x_lr, x_ld], None);
                let sign_bit =
                    VarNode::constant(u64::from(sz.saturating_mul(8).saturating_sub(1)), sz);
                let shifted = alloc_zir_temp(addr, seq, sz);
                emit(Op::LShr, Some(shifted.clone()), vec![both, sign_bit], None);
                let bit = alloc_zir_temp(addr, seq, sz);
                emit(
                    Op::And,
                    Some(bit.clone()),
                    vec![shifted, VarNode::constant(1, sz)],
                    None,
                );
                if bit.size == dst.size {
                    emit(Op::Copy, Some(dst), vec![bit], None);
                } else {
                    emit(Op::Trunc, Some(dst), vec![bit], None);
                }
            }
            SleighPcodeOp::BoolNot { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                let zero = VarNode::constant(0, src.size);
                emit(Op::Eq, Some(dst), vec![src, zero], None);
            }
            SleighPcodeOp::BoolAnd { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = nz_bool(addr, map_var(arch, addr, lhs, seq, temps), seq, &mut emit);
                let r = nz_bool(addr, map_var(arch, addr, rhs, seq, temps), seq, &mut emit);
                emit(Op::And, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::BoolOr { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = nz_bool(addr, map_var(arch, addr, lhs, seq, temps), seq, &mut emit);
                let r = nz_bool(addr, map_var(arch, addr, rhs, seq, temps), seq, &mut emit);
                emit(Op::Or, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::BoolXor { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = nz_bool(addr, map_var(arch, addr, lhs, seq, temps), seq, &mut emit);
                let r = nz_bool(addr, map_var(arch, addr, rhs, seq, temps), seq, &mut emit);
                emit(Op::Xor, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::FAdd { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FAdd, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::FSub { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FSub, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::FMul { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FMul, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::FDiv { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FDiv, Some(dst), vec![l, r], None);
            }
            SleighPcodeOp::FCmpEq { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FCmp, Some(dst), vec![l, r], Some("==".into()));
            }
            SleighPcodeOp::FCmpLt { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FCmp, Some(dst), vec![l, r], Some("<".into()));
            }
            SleighPcodeOp::FCmpLe { output, lhs, rhs } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let l = map_var(arch, addr, lhs, seq, temps);
                let r = map_var(arch, addr, rhs, seq, temps);
                emit(Op::FCmp, Some(dst), vec![l, r], Some("<=".into()));
            }
            SleighPcodeOp::IntToFloat { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::IntToFloat, Some(dst), vec![src], None);
            }
            SleighPcodeOp::FloatToInt { output, input } => {
                let dst = map_var(arch, addr, output, seq, temps);
                let src = map_var(arch, addr, input, seq, temps);
                emit(Op::FloatToInt, Some(dst), vec![src], None);
            }
            SleighPcodeOp::Branch { target } => {
                emit(Op::Branch, None, vec![VarNode::constant(*target, w)], None);
            }
            SleighPcodeOp::CBranch { cond, target } => {
                let c = map_var(arch, addr, cond, seq, temps);
                emit(
                    Op::CBranch,
                    None,
                    vec![c, VarNode::constant(*target, w)],
                    None,
                );
            }
            SleighPcodeOp::BranchInd { target } => {
                let t = map_var(arch, addr, target, seq, temps);
                emit(Op::BranchInd, None, vec![t], None);
            }
            SleighPcodeOp::Call { .. } | SleighPcodeOp::CallInd { .. } => {
                let (op, target) = match pcode {
                    SleighPcodeOp::Call { target } => (Op::Call, VarNode::constant(*target, w)),
                    SleighPcodeOp::CallInd { target } => {
                        (Op::CallInd, map_var(arch, addr, target, seq, temps))
                    }
                    _ => unreachable!(),
                };
                let result = return_reg(arch);
                emit(op, Some(result.clone()), vec![target], None);
                if arch == Architecture::Hcs12 {
                    let high = alloc_zir_temp(addr, seq, 2);
                    emit(
                        Op::LShr,
                        Some(high.clone()),
                        vec![result.clone(), VarNode::constant(8, 2)],
                        None,
                    );
                    emit(Op::Trunc, Some(VarNode::reg("a", 1)), vec![high], None);
                    emit(Op::Trunc, Some(VarNode::reg("b", 1)), vec![result], None);
                }
            }
            SleighPcodeOp::Return => {
                let result = if arch == Architecture::Hcs12 {
                    let high = alloc_zir_temp(addr, seq, 2);
                    let low = alloc_zir_temp(addr, seq, 2);
                    let shifted = alloc_zir_temp(addr, seq, 2);
                    let result = alloc_zir_temp(addr, seq, 2);
                    emit(
                        Op::ZExt,
                        Some(high.clone()),
                        vec![VarNode::reg("a", 1)],
                        None,
                    );
                    emit(
                        Op::ZExt,
                        Some(low.clone()),
                        vec![VarNode::reg("b", 1)],
                        None,
                    );
                    emit(
                        Op::Shl,
                        Some(shifted.clone()),
                        vec![high, VarNode::constant(8, 2)],
                        None,
                    );
                    emit(Op::Or, Some(result.clone()), vec![shifted, low], None);
                    result
                } else {
                    return_reg(arch)
                };
                emit(Op::Return, None, vec![result], None);
            }
            SleighPcodeOp::DelaySlot(_) | SleighPcodeOp::Nop => {
                emit(Op::Nop, None, Vec::new(), None);
            }
            SleighPcodeOp::LocalLabel(id) => {
                let key = (addr.wrapping_shl(16)) ^ u64::from(*id);
                emit(
                    Op::Nop,
                    None,
                    Vec::new(),
                    Some(format!("__sleigh_label:{key}")),
                );
            }
            SleighPcodeOp::LocalBranch(id) => {
                let key = (addr.wrapping_shl(16)) ^ u64::from(*id);
                emit(
                    Op::Branch,
                    None,
                    vec![VarNode::constant(key, 8)],
                    Some(format!("__sleigh_lbr:{key}")),
                );
            }
            SleighPcodeOp::LocalCBranch { cond, label } => {
                let c = map_var(arch, addr, cond, seq, temps);
                let key = (addr.wrapping_shl(16)) ^ u64::from(*label);
                emit(
                    Op::CBranch,
                    None,
                    vec![c, VarNode::constant(key, 8)],
                    Some(format!("__sleigh_lcbr:{key}")),
                );
            }
            SleighPcodeOp::UserOp {
                name,
                output,
                inputs,
            } => {
                let dst = output.as_ref().map(|v| map_var(arch, addr, v, seq, temps));
                let args: Vec<VarNode> = inputs
                    .iter()
                    .map(|v| map_var(arch, addr, v, seq, temps))
                    .collect();
                emit(Op::CallOther, dst, args, Some(format!("pcodeop:{name}")));
            }
        }
    }
}

fn nz_bool(
    addr: u64,
    var: VarNode,
    seq: &mut u64,
    emit: &mut impl FnMut(Op, Option<VarNode>, Vec<VarNode>, Option<String>),
) -> VarNode {
    if var.size == 1 {
        return var;
    }
    let out = alloc_zir_temp(addr, seq, 1);
    let zero = VarNode::constant(0, var.size);
    emit(Op::Ne, Some(out.clone()), vec![var, zero], None);
    out
}

fn alloc_zir_temp(addr: u64, seq: &mut u64, size: u16) -> VarNode {
    let id = (addr << 10).wrapping_add(*seq).wrapping_add(512);
    *seq += 1;
    VarNode::temp(id, size)
}

fn map_var(
    arch: Architecture,
    addr: u64,
    var: &SleighVar,
    seq: &mut u64,
    temps: &mut BTreeMap<u64, VarNode>,
) -> VarNode {
    match var.space {
        SleighSpace::Constant => VarNode::constant(var.offset, var.size),
        SleighSpace::Ram => VarNode::constant(var.offset, var.size),
        SleighSpace::Register => {
            let name = var.name.as_deref().unwrap_or("r0");
            VarNode::reg(canonical_reg_name(arch, name), var.size)
        }
        SleighSpace::Temp => temps
            .entry(var.offset)
            .or_insert_with(|| {
                let id = (addr << 10).wrapping_add(*seq);
                *seq += 1;
                VarNode::temp(id, var.size)
            })
            .clone(),
    }
}
