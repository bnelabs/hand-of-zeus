use super::super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn try_lift(
    arch: Architecture,
    insn: &Instruction,
    mnem: &str,
    ops: &[&str],
    addr: u64,
    w: u16,
    seq: &mut u64,
    _last_cmp: &mut Option<CmpState>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> bool {
    match mnem {
        "mov" | "movs" | "movz" | "movzx" | "movsx" | "movsxd" | "movw" | "movn" | "fmov"
        | "movaps" | "movups" | "movapd" | "movupd" | "movss" | "movsd" | "movd" | "movq"
        | "adr" | "adrp" | "lui"
            if ops.len() >= 2 =>
        {
            let dst = ops[0];
            let src = ops[1];
            if dst.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, seq, dst, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let sp_arg_note = parse_sp_arg_offset(dst).map(|off| format!("sp_arg:{off}"));
                let mut value = parse_atom(arch, src);
                value.size = mem_operand_bytes(dst, value.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![addr_node, value],
                    note: sp_arg_note,
                });
            } else if src.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, seq, src, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let dst = parse_atom(arch, dst);
                let bytes = mem_operand_bytes(src, dst.size);
                let signed = matches!(mnem, "movsx" | "movsxd");
                emit_load(addr, seq, addr_node, dst, bytes, signed, out);
            } else {
                let dst_node = parse_atom(arch, dst);
                let mut rhs = if let Some(target) = insn.data_target {
                    VarNode::constant(target, w)
                } else {
                    parse_atom(arch, src)
                };
                if matches!(mnem, "movz" | "movn" | "lui")
                    && rhs.space == crate::ir::Space::Constant
                {
                    let shift = if mnem == "lui" {
                        if matches!(arch, Architecture::Mips32 | Architecture::Mips64) {
                            16
                        } else {
                            12
                        }
                    } else {
                        parse_lsl_shift(&ops[2..]).unwrap_or(0)
                    };
                    let shifted = rhs.offset.wrapping_shl(shift);
                    let raw = if mnem == "movn" { !shifted } else { shifted };
                    let masked = match dst_node.size {
                        1 => raw & 0xff,
                        2 => raw & 0xffff,
                        4 => raw & 0xffff_ffff,
                        8 if mnem == "lui"
                            && matches!(arch, Architecture::Mips64 | Architecture::RiscV64) =>
                        {
                            i64::from(raw as i32) as u64
                        }
                        _ => raw,
                    };
                    rhs = VarNode::constant(masked, dst_node.size);
                } else {
                    if matches!(arch, Architecture::Arm | Architecture::Thumb)
                        && ops.len() >= 3
                        && is_arm_shift_token(ops[2])
                    {
                        let modifier = ops[2..].join(" ").to_ascii_lowercase();
                        let Some(shifted) = arm64_flags::modified(
                            rhs,
                            dst_node.size,
                            Some(&modifier),
                            addr,
                            seq,
                            out,
                        ) else {
                            out.push(unimplemented(insn));
                            return true;
                        };
                        rhs = shifted;
                    } else if mnem == "mov" && rhs.space == Space::Constant {
                        rhs.size = dst_node.size;
                    }
                }
                let op = if matches!(mnem, "movsx" | "movsxd") {
                    Op::SExt
                } else if mnem == "movzx" {
                    Op::ZExt
                } else {
                    Op::Copy
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst_node),
                    inputs: vec![rhs],
                    note: None,
                });
            }
        }
        "movk" | "movt" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let imm = immediate(ops[1]).unwrap_or(0);
            let shift = if mnem == "movt" {
                16
            } else {
                parse_lsl_shift(&ops[2..]).unwrap_or(0)
            };
            let clear_mask = !(0xffff_u64 << shift);
            let masked = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(masked.clone()),
                inputs: vec![dst.clone(), VarNode::constant(clear_mask, dst.size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![masked, VarNode::constant((imm & 0xffff) << shift, w)],
                note: None,
            });
        }
        "bx" | "bxj" => {
            if ops
                .first()
                .is_some_and(|op| op.trim().eq_ignore_ascii_case("lr"))
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![return_reg(arch)],
                    note: None,
                });
            } else {
                let target_var = ops
                    .first()
                    .map(|op| eval_operand(arch, addr, seq, op, insn.data_target, w, frame, out))
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::BranchInd,
                    output: None,
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
        }
        "blx" => {
            if let Some(target) = insn.target {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: Some(return_reg(arch)),
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                });
            } else {
                let target_var = ops
                    .first()
                    .map(|op| eval_operand(arch, addr, seq, op, insn.data_target, w, frame, out))
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
        }
        "lea" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let source = ops[1].find('[').map_or(ops[1], |start| &ops[1][start..]);
            let (addr_node, _) = mem_expr_ir(arch, addr, seq, source, insn.data_target, frame, out);
            let note = (addr_node.space == Space::Stack).then(|| "addr_of".to_owned());
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![addr_node],
                note,
            });
        }
        "ldr" | "ldrb" | "ldrh" | "ldur" | "ldurb" | "ldurh" | "ldrsw" | "ldursw" | "ldrsb"
        | "ldursb" | "ldrsh" | "ldursh" | "ldar" | "ldarb" | "ldarh" | "ldxr" | "ldaxr"
        | "ldapr" | "ldaprb" | "ldaprh" | "ldapur" | "ldapurb" | "ldapurh" | "ldapursb"
        | "ldapursh" | "ldapursw" | "lw" | "ld" | "lwu" | "lh" | "lb" | "lbu" | "lhu" | "c.lw"
        | "c.ld"
            if ops.len() >= 2 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let (bytes, signed) = match mnem {
                "ldrb" | "ldurb" | "ldarb" | "ldaprb" | "ldapurb" | "lbu" => (1, false),
                "ldrsb" | "ldursb" | "ldapursb" | "lb" => (1, true),
                "ldrh" | "ldurh" | "ldarh" | "ldaprh" | "ldapurh" | "lhu" => (2, false),
                "ldrsh" | "ldursh" | "ldapursh" | "lh" => (2, true),
                "ldrsw" | "ldursw" | "ldapursw" | "lw" | "c.lw" => (4, true),
                "lwu" => (4, false),
                "c.ld" => (8, false),
                _ => (dst.size, false),
            };
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            emit_load(addr, seq, addr_node, dst, bytes, signed, out);
            emit_post_index(arch, addr, ops[1], ops.get(2).copied(), out);
            if insn.flow == Flow::Return {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![return_reg(arch)],
                    note: None,
                });
            }
        }
        "lwc1" | "ldc1" if ops.len() >= 2 => {
            let bytes = if mnem == "ldc1" { 8 } else { 4 };
            let dst = parse_fp_atom(arch, ops[0], bytes);
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            emit_load(addr, seq, addr_node, dst, bytes, false, out);
        }
        "swc1" | "sdc1" if ops.len() >= 2 => {
            let bytes = if mnem == "sdc1" { 8 } else { 4 };
            let val = parse_fp_atom(arch, ops[0], bytes);
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![addr_node, val],
                note: None,
            });
        }
        "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stlr" | "stlrb" | "stlrh"
        | "stlur" | "stlurb" | "stlurh" | "sw" | "sd" | "sh" | "sb" | "c.sw" | "c.sd"
            if ops.len() >= 2 =>
        {
            let mut val = parse_atom(arch, ops[0]);
            if matches!(mnem, "strb" | "sturb" | "stlrb" | "stlurb" | "sb") {
                val.size = 1;
            } else if matches!(mnem, "strh" | "sturh" | "stlrh" | "stlurh" | "sh") {
                val.size = 2;
            } else if matches!(mnem, "sw" | "c.sw") {
                val.size = 4;
            } else if mnem == "c.sd" {
                val.size = 8;
            }
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let sp_arg_note =
                (ops.len() == 2 && !ops[1].trim().ends_with('!') && ops[0].trim() != "$gp")
                    .then(|| parse_sp_arg_offset(ops[1]))
                    .flatten()
                    .map(|off| format!("sp_arg:{off}"));
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![addr_node, val],
                note: sp_arg_note,
            });
            emit_post_index(arch, addr, ops[1], ops.get(2).copied(), out);
        }
        "stp" | "stnp" | "strd" if ops.len() >= 3 => {
            let v0 = parse_atom(arch, ops[0]);
            let v1 = parse_atom(arch, ops[1]);
            let stride = i64::from(v0.size);
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, seq, mem_op, None, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let slot1 = mem_slot_with_offset(arch, addr, seq, &slot0, stride, out);
            let sp_off0 = (ops.len() == 3 && !mem_op.trim().ends_with('!'))
                .then(|| parse_sp_arg_offset(mem_op))
                .flatten();
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot0, v0],
                note: sp_off0.map(|off| format!("sp_arg:{off}")),
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot1, v1],
                note: sp_off0
                    .and_then(|off| off.checked_add(stride))
                    .filter(|&off| (0..64).contains(&off) && off % 8 == 0)
                    .map(|off| format!("sp_arg:{off}")),
            });
            emit_post_index(arch, addr, mem_op, ops.get(3).copied(), out);
        }
        "ldp" | "ldnp" | "ldpsw" | "ldrd" if ops.len() >= 3 => {
            let d0 = parse_atom(arch, ops[0]);
            let d1 = parse_atom(arch, ops[1]);
            let signed = mnem == "ldpsw";
            let bytes = if signed { 4 } else { d0.size };
            let stride = i64::from(bytes);
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, seq, mem_op, insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let slot1 = mem_slot_with_offset(arch, addr, seq, &slot0, stride, out);
            emit_load(addr, seq, slot0, d0, bytes, signed, out);
            emit_load(addr, seq, slot1, d1, bytes, signed, out);
            emit_post_index(arch, addr, mem_op, ops.get(3).copied(), out);
        }
        "push" if !ops.is_empty() => {
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let bytes = mem_operand_bytes(ops[0], w);
            let operands: Vec<_> = ops
                .iter()
                .flat_map(|op| op.trim_matches(['{', '}']).split(','))
                .map(str::trim)
                .collect();
            for (index, operand) in operands.into_iter().rev().enumerate() {
                let mut value = eval_operand(
                    arch,
                    addr,
                    seq,
                    operand,
                    insn.data_target,
                    bytes,
                    frame,
                    out,
                );
                value.size = bytes;
                if value.base_key() == sp.base_key() {
                    let tmp = next_temp(addr, seq, bytes);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(tmp.clone()),
                        inputs: vec![value],
                        note: None,
                    });
                    value = tmp;
                }
                emit_writeback(addr, sp.clone(), -i64::from(bytes), w, out);
                let offset = -((index as i64 + 1) * i64::from(bytes));
                let slot = frame
                    .relative_offset(arch, sp_name, offset)
                    .map_or_else(|| sp.clone(), |offset| VarNode::stack(offset, w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![slot, value],
                    note: None,
                });
            }
        }
        "pop" if !ops.is_empty() => {
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let bytes = mem_operand_bytes(ops[0], w);
            let operands = ops
                .iter()
                .flat_map(|op| op.trim_matches(['{', '}']).split(','))
                .map(str::trim);
            for (index, operand) in operands.enumerate() {
                let offset = index as i64 * i64::from(bytes);
                let slot = frame
                    .relative_offset(arch, sp_name, offset)
                    .map_or_else(|| sp.clone(), |offset| VarNode::stack(offset, w));
                let output = if operand.contains('[') {
                    next_temp(addr, seq, bytes)
                } else {
                    parse_atom(arch, operand)
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(output.clone()),
                    inputs: vec![slot],
                    note: None,
                });
                if output.base_key() != sp.base_key() {
                    emit_writeback(addr, sp.clone(), i64::from(bytes), w, out);
                }
                if operand.contains('[') {
                    // Intel pop calculates a memory destination after incrementing SP.
                    let (target, _) = mem_expr_ir(
                        arch,
                        addr,
                        seq,
                        operand,
                        insn.data_target,
                        frame.after(arch, insn),
                        out,
                    );
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Store,
                        output: None,
                        inputs: vec![target, output],
                        note: None,
                    });
                }
            }
            if insn.flow == Flow::Return {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![return_reg(arch)],
                    note: None,
                });
            }
        }
        _ => return false,
    }
    true
}
