use super::*;

mod alu;
mod bitfield_cond;
mod moves_mem;
mod sys_cmp;

pub(super) fn lift_instruction(
    arch: Architecture,
    insn: &Instruction,
    last_cmp: &mut Option<CmpState>,
    thumb_flags: bool,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    if arch == Architecture::Hexagon {
        crate::hexagon_lift::lift_instruction(insn, out);
        return;
    }
    if matches!(
        arch,
        Architecture::X86
            | Architecture::X86_64
            | Architecture::Arm64
            | Architecture::Arm
            | Architecture::Thumb
    ) && let Some(s) = insn.structured.as_ref()
    {
        structured::lift_structured_instruction(arch, insn, s, last_cmp, thumb_flags, frame, out);
        return;
    }
    let mnem = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        insn.mnemonic.trim_end_matches(".w")
    } else {
        insn.mnemonic.as_str()
    };
    let ops = split_operands(&insn.operands);
    let addr = insn.address;
    let w = word_bytes(arch);
    let mut seq = 0u64;

    match insn.flow {
        Flow::Return
            if matches!(mnem, "pop" | "ldr")
                && matches!(arch, Architecture::Arm | Architecture::Thumb) =>
        {
            // Lower the register restores before the return.
        }
        Flow::Return => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Return,
                output: None,
                inputs: vec![return_reg(arch)],
                note: None,
            });
            return;
        }
        Flow::Call => {
            if mnem == "syscall" && matches!(arch, Architecture::X86 | Architecture::X86_64) {
                *last_cmp = None;
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![],
                    note: Some("pcodeop:x86_syscall".into()),
                });
                return;
            }
            if mnem == "svc" && arch == Architecture::Arm64 {
                *last_cmp = None;
                let imm = ops
                    .first()
                    .and_then(|o| zeus_arch::decode::immediate(o))
                    .unwrap_or(0);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![VarNode::constant(imm, 4)],
                    note: Some("pcodeop:arm64_svc".into()),
                });
                return;
            }
            if let Some(target) = insn.target {
                let note = match arch {
                    Architecture::X86_64 => frame
                        .relative_offset(arch, "rsp", 0)
                        .map(|offset| format!("call_sp:{offset}")),
                    Architecture::X86 => frame
                        .relative_offset(arch, "esp", 0)
                        .map(|offset| format!("call_sp:{offset}")),
                    _ => None,
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: Some(return_reg(arch)),
                    inputs: vec![VarNode::constant(target, w)],
                    note,
                });
            } else if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64)
                && matches!(mnem, "jalr" | "c.jalr")
            {
                let target_var = lift_riscv_jalr_target(arch, addr, &mut seq, &ops, w, out);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            } else {
                let target_var = ops
                    .first()
                    .map(|op| {
                        eval_operand(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
            return;
        }
        Flow::Jump
            if arch == Architecture::Thumb
                && matches!(mnem, "tbb" | "tbh")
                && ext::try_lift_arch_ext(arch, insn, mnem, &ops, &mut seq, frame, out) =>
        {
            return;
        }
        Flow::Jump => {
            if let Some(target) = insn.target {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                });
            } else {
                let target_var = match (mnem, ops.as_slice()) {
                    ("ldr", ["pc", memory, post @ ..])
                        if matches!(arch, Architecture::Arm | Architecture::Thumb) =>
                    {
                        let (mem, pre) =
                            mem_expr_ir(arch, addr, &mut seq, memory, insn.data_target, frame, out);
                        if let Some((base, delta)) = pre {
                            emit_writeback(addr, base, delta, w, out);
                        }
                        let target = next_temp(addr, &mut seq, w);
                        emit_load(addr, &mut seq, mem, target.clone(), w, false, out);
                        emit_post_index(arch, addr, memory, post.first().copied(), out);
                        target
                    }
                    ("jalr" | "jr" | "c.jr", _)
                        if matches!(arch, Architecture::RiscV32 | Architecture::RiscV64) =>
                    {
                        lift_riscv_jalr_target(arch, addr, &mut seq, &ops, w, out)
                    }
                    (_, [op, ..]) => {
                        eval_operand(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    }
                    _ => VarNode::reg("target", w),
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::BranchInd,
                    output: None,
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
            return;
        }
        Flow::Conditional => {
            let from_flags = if arch == Architecture::Arm64 || thumb_flags {
                let cond_suffix = mnem.strip_prefix("b.").or_else(|| {
                    (matches!(arch, Architecture::Thumb | Architecture::Arm) && ops.len() == 1)
                        .then(|| mnem.strip_prefix('b'))
                        .flatten()
                });
                cond_suffix.and_then(|suffix| arm64_flags::condition(suffix, addr, &mut seq, out))
            } else if matches!(arch, Architecture::X86 | Architecture::X86_64) {
                mnem.strip_prefix('j')
                    .and_then(crate::x86::Condition::from_suffix)
                    .map(|cond| x86_flags::emit_condition(cond, addr, &mut seq, out))
            } else if last_cmp.is_none() && is_cross_block_flag_arch(arch) {
                cross_block_branch_suffix(mnem)
                    .and_then(|suf| arm64_flags::condition(suf, addr, &mut seq, out))
            } else {
                None
            };
            let cond_var = if let Some(condition) = from_flags {
                condition
            } else {
                let cond_var = next_temp(addr, &mut seq, 1);
                let (cmp_op, lhs, rhs, cmp_note) =
                    if matches!(mnem, "tbz" | "tbnz") && ops.len() >= 2 {
                        let reg = parse_atom(arch, ops[0]);
                        let bit = immediate(ops[1]).unwrap_or(0).min(63);
                        let masked = next_temp(addr, &mut seq, reg.size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(masked.clone()),
                            inputs: vec![reg, VarNode::constant(1u64 << bit, w)],
                            note: None,
                        });
                        (
                            if mnem == "tbz" { Op::Eq } else { Op::Ne },
                            masked,
                            VarNode::constant(0, w),
                            None,
                        )
                    } else {
                        derive_branch_condition(arch, mnem, &ops, last_cmp.as_ref())
                    };
                out.push(ZirInsn {
                    address: addr,
                    op: cmp_op,
                    output: Some(cond_var.clone()),
                    inputs: vec![lhs, rhs],
                    note: cmp_note,
                });
                cond_var
            };
            let target_node = VarNode::constant(insn.target.unwrap_or(addr), w);
            out.push(ZirInsn {
                address: addr,
                op: Op::CBranch,
                output: None,
                inputs: vec![cond_var, target_node],
                note: None,
            });
            return;
        }
        Flow::Linear => {}
    }

    if arch == Architecture::Arm64 && arm64_flags::lift_writer(mnem, &ops, addr, &mut seq, out) {
        return;
    }
    if matches!(arch, Architecture::Thumb | Architecture::Arm)
        && thumb_vfp::lift(insn, &ops, &mut seq, out)
    {
        return;
    }
    if matches!(arch, Architecture::Thumb | Architecture::Arm)
        && ext::arm_multiple_transfer(arch, insn, mnem, &ops, &mut seq, out).is_some()
    {
        return;
    }
    if thumb_flags {
        thumb_vfp::core_flags(insn, mnem, &ops, &mut seq, out);
    }
    if arch == Architecture::Arm64
        && let Some(supported) = vector::arm(insn, &ops, frame, &mut seq, out)
    {
        if !supported {
            out.push(unimplemented(insn));
        }
        return;
    }
    if matches!(arch, Architecture::X86 | Architecture::X86_64)
        && (x86_flags::lift_writer(arch, insn, &ops, frame, &mut seq, out)
            || vector::x86(arch, insn, &ops, frame, &mut seq, out))
    {
        return;
    }

    if sys_cmp::try_lift(
        arch,
        insn,
        mnem,
        &ops,
        addr,
        w,
        &mut seq,
        last_cmp,
        thumb_flags,
        frame,
        out,
    ) {
        return;
    }
    if moves_mem::try_lift(
        arch, insn, mnem, &ops, addr, w, &mut seq, last_cmp, frame, out,
    ) {
        return;
    }
    if bitfield_cond::try_lift(
        arch, insn, mnem, &ops, addr, w, &mut seq, last_cmp, frame, out,
    ) {
        return;
    }
    alu::lift(
        arch,
        insn,
        mnem,
        &ops,
        addr,
        w,
        &mut seq,
        last_cmp,
        thumb_flags,
        frame,
        out,
    );
}

fn lift_riscv_jalr_target(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    ops: &[&str],
    w: u16,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    if let [_, mem_op] = ops
        && let Some((imm_str, rest)) = mem_op.split_once('(')
    {
        let rs1_name = rest.trim_end_matches(')').trim();
        let base = parse_atom(arch, rs1_name);
        let imm = zeus_arch::decode::signed_immediate(imm_str.trim()).unwrap_or(0);
        if imm == 0 {
            return base;
        }
        let tmp = next_temp(addr, seq, w);
        out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(tmp.clone()),
            inputs: vec![base, VarNode::constant(imm as u64, w)],
            note: None,
        });
        return tmp;
    }
    if let Some(op0) = ops.first() {
        parse_atom(arch, op0)
    } else {
        VarNode::reg("target", w)
    }
}
