use super::super::*;

#[allow(clippy::too_many_arguments)]
pub(super) fn lift(
    arch: Architecture,
    insn: &Instruction,
    mnem: &str,
    ops: &[&str],
    addr: u64,
    w: u16,
    seq: &mut u64,
    last_cmp: &mut Option<CmpState>,
    thumb_flags: bool,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    match mnem {
        "madd" | "msub" | "mla" | "mls" | "smaddl" | "umaddl" | "smsubl" | "umsubl"
            if ops.len() >= 4 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let mut rn = parse_atom(arch, ops[1]);
            let mut rm = parse_atom(arch, ops[2]);
            if mnem.ends_with('l') {
                let extension = if mnem.starts_with('s') {
                    "sxtw"
                } else {
                    "uxtw"
                };
                rn = arm64_flags::modified(rn, dst.size, Some(extension), addr, seq, out)
                    .expect("register extension");
                rm = arm64_flags::modified(rm, dst.size, Some(extension), addr, seq, out)
                    .expect("register extension");
            }
            let ra = parse_atom(arch, ops[3]);
            let prod = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod.clone()),
                inputs: vec![rn, rm],
                note: None,
            });
            let (op, first, second) = if matches!(mnem, "msub" | "mls" | "smsubl" | "umsubl") {
                (Op::Sub, ra, prod)
            } else {
                (Op::Add, prod, ra)
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![first, second],
                note: None,
            });
        }
        m if matches!(m, "smull" | "umull" | "smnegl" | "umnegl")
            && arch == Architecture::Arm64
            && ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let extension = if m.starts_with('s') { "sxtw" } else { "uxtw" };
            let args = ops[1..=2]
                .iter()
                .map(|operand| {
                    let value = parse_atom(arch, operand);
                    arm64_flags::modified(value, dst.size, Some(extension), addr, seq, out)
                        .expect("register extension")
                })
                .collect();
            let negate = m.ends_with("negl");
            let product = if negate {
                next_temp(addr, seq, dst.size)
            } else {
                dst.clone()
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(product.clone()),
                inputs: args,
                note: None,
            });
            if negate {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Neg,
                    output: Some(dst),
                    inputs: vec![product],
                    note: None,
                });
            }
        }
        "smull" | "umull"
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && ops.len() >= 4 =>
        {
            let rdlo = parse_atom(arch, ops[0]);
            let rdhi = parse_atom(arch, ops[1]);
            let rn = parse_atom(arch, ops[2]);
            let rm = parse_atom(arch, ops[3]);
            let ext_op = if mnem == "smull" { Op::SExt } else { Op::ZExt };
            let rn64 = next_temp(addr, seq, 8);
            let rm64 = next_temp(addr, seq, 8);
            let prod64 = next_temp(addr, seq, 8);
            let hi64 = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: ext_op,
                output: Some(rn64.clone()),
                inputs: vec![rn],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: ext_op,
                output: Some(rm64.clone()),
                inputs: vec![rm],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod64.clone()),
                inputs: vec![rn64, rm64],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(rdlo),
                inputs: vec![prod64.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(hi64.clone()),
                inputs: vec![prod64, VarNode::constant(32, 8)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(rdhi),
                inputs: vec![hi64],
                note: None,
            });
        }
        "smull" | "umull" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(dst),
                inputs: vec![parse_atom(arch, ops[1]), parse_atom(arch, ops[2])],
                note: None,
            });
        }
        "umulh" | "smulh" if arch == Architecture::Arm64 && ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let op = if mnem == "smulh" {
                Op::SMulH
            } else {
                Op::UMulH
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![parse_atom(arch, ops[1]), parse_atom(arch, ops[2])],
                note: None,
            });
        }
        "smmul" | "smmulr"
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            out.push(ZirInsn {
                address: addr,
                op: Op::SMulH,
                output: Some(dst),
                inputs: vec![parse_atom(arch, ops[1]), parse_atom(arch, ops[2])],
                note: None,
            });
        }
        "mul" | "imul"
            if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops.len() == 1 =>
        {
            let rhs = eval_operand(arch, addr, seq, ops[0], insn.data_target, w, frame, out);
            let bytes = rhs.size;
            if bytes == 1 {
                let ext = if mnem == "imul" { Op::SExt } else { Op::ZExt };
                let l16 = next_temp(addr, seq, 2);
                let r16 = next_temp(addr, seq, 2);
                out.push(ZirInsn {
                    address: addr,
                    op: ext,
                    output: Some(l16.clone()),
                    inputs: vec![parse_atom(arch, "al")],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: ext,
                    output: Some(r16.clone()),
                    inputs: vec![rhs],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(parse_atom(arch, "ax")),
                    inputs: vec![l16, r16],
                    note: None,
                });
            } else if matches!(bytes, 2 | 4 | 8) {
                let (lo, hi) = match bytes {
                    2 => ("ax", "dx"),
                    4 => ("eax", "edx"),
                    _ => ("rax", "rdx"),
                };
                let lo_reg = parse_atom(arch, lo);
                let hi_reg = parse_atom(arch, hi);
                let lhs_tmp = next_temp(addr, seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(lhs_tmp.clone()),
                    inputs: vec![lo_reg.clone()],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(lo_reg),
                    inputs: vec![lhs_tmp.clone(), rhs.clone()],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem == "imul" { Op::SMulH } else { Op::UMulH },
                    output: Some(hi_reg),
                    inputs: vec![lhs_tmp, rhs],
                    note: None,
                });
            } else {
                out.push(unimplemented(insn));
                return;
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Unknown),
                output: Some(crate::x86::flags()),
                inputs: vec![],
                note: None,
            });
        }
        "rsb" | "rsbs" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (rn, op2) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            let modifier = ops.get(3).map(|s| s.to_ascii_lowercase());
            let Some(op2) =
                arm64_flags::modified(op2, dst.size, modifier.as_deref(), addr, seq, out)
            else {
                out.push(unimplemented(insn));
                return;
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(dst.clone()),
                inputs: vec![op2, rn],
                note: None,
            });
            if mnem == "rsbs" {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "adc" | "adcs" | "sbc" | "sbcs"
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && ops.len() >= 2 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let (rn, op2) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            let modifier = ops.get(3).map(|s| s.to_ascii_lowercase());
            let Some(op2) =
                arm64_flags::modified(op2, dst.size, modifier.as_deref(), addr, seq, out)
            else {
                out.push(unimplemented(insn));
                return;
            };
            let c_masked = next_temp(addr, seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(c_masked.clone()),
                inputs: vec![crate::arm64::nzcv(), VarNode::constant(2, 1)],
                note: None,
            });
            let c_bit = next_temp(addr, seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(c_bit.clone()),
                inputs: vec![c_masked, VarNode::constant(1, 1)],
                note: None,
            });
            let c_ext = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::ZExt,
                output: Some(c_ext.clone()),
                inputs: vec![c_bit],
                note: None,
            });
            if matches!(mnem, "adc" | "adcs") {
                let sum1 = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(sum1.clone()),
                    inputs: vec![rn, op2],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(dst.clone()),
                    inputs: vec![sum1, c_ext],
                    note: None,
                });
            } else {
                let borrow = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Xor,
                    output: Some(borrow.clone()),
                    inputs: vec![c_ext, VarNode::constant(1, dst.size)],
                    note: None,
                });
                let diff1 = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Sub,
                    output: Some(diff1.clone()),
                    inputs: vec![rn, op2],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Sub,
                    output: Some(dst.clone()),
                    inputs: vec![diff1, borrow],
                    note: None,
                });
            }
            if matches!(mnem, "adcs" | "sbcs") {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "bic" | "bics" | "orn" | "orns" | "eon" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (lhs, mut rhs) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            if matches!(
                arch,
                Architecture::Arm64 | Architecture::Arm | Architecture::Thumb
            ) {
                let modifier = ops.get(3).map(|s| s.to_ascii_lowercase());
                let Some(modified) =
                    arm64_flags::modified(rhs, dst.size, modifier.as_deref(), addr, seq, out)
                else {
                    out.push(unimplemented(insn));
                    return;
                };
                rhs = modified;
            }
            let inv = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(inv.clone()),
                inputs: vec![rhs],
                note: None,
            });
            let op = match mnem {
                "orn" | "orns" => Op::Or,
                "eon" => Op::Xor,
                _ => Op::And,
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![lhs, inv],
                note: None,
            });
            if matches!(mnem, "bics" | "orns") {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "slt" | "slti" | "sltu" | "sltiu" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = parse_atom(arch, ops[1]);
            let rhs = parse_atom(arch, ops[2]);
            let op = if mnem.ends_with('u') {
                Op::ULt
            } else {
                Op::SLt
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![lhs, rhs],
                note: None,
            });
        }
        "xchg" if ops.len() >= 2 => {
            let a = parse_atom(arch, ops[0]);
            let b = parse_atom(arch, ops[1]);
            let t = next_temp(addr, seq, a.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(t.clone()),
                inputs: vec![a.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(a),
                inputs: vec![b.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(b),
                inputs: vec![t],
                note: None,
            });
        }
        "lsl" | "lslv" | "lsr" | "lsrv" | "asr" | "asrv" | "ror" | "rorv"
            if arch == Architecture::Arm64 && ops.len() == 3 =>
        {
            arm64_flags::lift_shift(mnem, ops, addr, seq, out);
        }
        "ror" | "rors"
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && ops.len() >= 2 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let (lhs, shift_raw) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            let mask = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(mask.clone()),
                inputs: vec![shift_raw, VarNode::constant(31, dst.size)],
                note: None,
            });
            let right = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(right.clone()),
                inputs: vec![lhs.clone(), mask.clone()],
                note: None,
            });
            let neg = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(neg.clone()),
                inputs: vec![VarNode::constant(0, dst.size), mask],
                note: None,
            });
            let lshift = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(lshift.clone()),
                inputs: vec![neg, VarNode::constant(31, dst.size)],
                note: None,
            });
            let left = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(left.clone()),
                inputs: vec![lhs, lshift],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![right, left],
                note: None,
            });
        }
        "add" | "adds" | "addi" | "addiu" | "addu" | "daddiu" | "daddu" | "c.addi" | "c.add"
        | "sub" | "subs" | "subu" | "dsubu" | "c.sub" | "mul" | "muls" | "imul" | "sdiv"
        | "udiv" | "rem" | "remu" | "and" | "ands" | "andi" | "c.and" | "c.andi" | "or" | "orr"
        | "orrs" | "ori" | "c.or" | "xor" | "eor" | "eors" | "xori" | "c.xor" | "xorps"
        | "xorpd" | "pxor" | "shl" | "lsl" | "lsls" | "sll" | "slli" | "c.slli" | "shr" | "lsr"
        | "lsrs" | "srl" | "srli" | "c.srli" | "sar" | "asr" | "asrs" | "sra" | "srai"
        | "c.srai" | "fadd" | "fsub" | "fmul" | "fdiv" | "addss" | "addsd" | "subss" | "subsd"
        | "mulss" | "mulsd" | "divss" | "divsd"
            if ops.len() >= 2 =>
        {
            let op = match mnem {
                "add" | "adds" | "addi" | "addiu" | "addu" | "daddiu" | "daddu" | "c.addi"
                | "c.add" => Op::Add,
                "sub" | "subs" | "subu" | "dsubu" | "c.sub" => Op::Sub,
                "mul" | "muls" | "imul" => Op::Mul,
                "sdiv" => Op::SDiv,
                "udiv" => Op::UDiv,
                "fadd" | "addss" | "addsd" => Op::FAdd,
                "fsub" | "subss" | "subsd" => Op::FSub,
                "fmul" | "mulss" | "mulsd" => Op::FMul,
                "fdiv" | "divss" | "divsd" => Op::FDiv,
                "rem" => Op::SRem,
                "remu" => Op::URem,
                "and" | "ands" | "andi" | "c.and" | "c.andi" => Op::And,
                "or" | "orr" | "orrs" | "ori" | "c.or" => Op::Or,
                "xor" | "eor" | "eors" | "xori" | "c.xor" | "xorps" | "xorpd" | "pxor" => Op::Xor,
                "shl" | "lsl" | "lsls" | "sll" | "slli" | "c.slli" => Op::Shl,
                "shr" | "lsr" | "lsrs" | "srl" | "srli" | "c.srli" => Op::LShr,
                _ => Op::AShr,
            };
            let mut dst = parse_atom(arch, ops[0]);
            if matches!(op, Op::Add | Op::Sub)
                && matches!(arch, Architecture::Arm | Architecture::Thumb)
                && ops.len() == 3
                && ops[1].trim().eq_ignore_ascii_case("pc")
                && let Some(target) = insn.data_target
                && immediate(ops[2]).is_some()
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                });
                return;
            }
            if matches!(op, Op::Add)
                && matches!(arch, Architecture::Mips32 | Architecture::Mips64)
                && ops.len() == 3
                && ops[1].trim() == "$sp"
                && ops[0].trim() != "$sp"
                && let Some(imm) = signed_imm(ops[2])
                && let Some(rel) = frame.relative_offset(arch, "$sp", imm)
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::stack(rel, w)],
                    note: Some("addr_of".into()),
                });
                return;
            }
            if matches!(mnem, "addss" | "subss" | "mulss" | "divss") {
                dst.size = 4;
            } else if matches!(mnem, "addsd" | "subsd" | "mulsd" | "divsd") {
                dst.size = 8;
            }
            if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops[0].contains('[') {
                let size = mem_operand_bytes(ops[0], w);
                let (address, _) =
                    mem_expr_ir(arch, addr, seq, ops[0], insn.data_target, frame, out);
                let before = next_temp(addr, seq, size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(before.clone()),
                    inputs: vec![address.clone()],
                    note: None,
                });
                let after = next_temp(addr, seq, size);
                let mut rhs = parse_atom(arch, ops[1]);
                if rhs.space == Space::Constant {
                    rhs.size = size;
                }
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(after.clone()),
                    inputs: vec![before, rhs],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![address, after.clone()],
                    note: None,
                });
                if matches!(mnem, "add" | "sub" | "and" | "or" | "xor") {
                    *last_cmp = Some(CmpState::int(after, VarNode::constant(0, size)));
                }
                return;
            }
            let (mut lhs, mut rhs) = if matches!(
                arch,
                Architecture::Arm64 | Architecture::Arm | Architecture::Thumb
            ) && (ops.len() >= 4
                || (ops.len() == 3 && !is_arm_shift_token(ops[2])))
            {
                let lhs = eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out);
                let rhs = eval_operand(arch, addr, seq, ops[2], insn.data_target, w, frame, out);
                let modifier = ops.get(3).map(|s| s.to_ascii_lowercase());
                let Some(rhs) =
                    arm64_flags::modified(rhs, dst.size, modifier.as_deref(), addr, seq, out)
                else {
                    out.push(unimplemented(insn));
                    return;
                };
                (lhs, rhs)
            } else if ops.len() >= 4 {
                let lhs = eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out);
                let mut rhs =
                    eval_operand(arch, addr, seq, ops[2], insn.data_target, w, frame, out);
                if let Some(sh) = parse_lsl_shift(&ops[3..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (lhs, rhs)
            } else if ops.len() == 3 && parse_lsl_shift(&ops[2..]).is_none() {
                (
                    eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out),
                    eval_operand(arch, addr, seq, ops[2], insn.data_target, w, frame, out),
                )
            } else if ops.len() == 3 {
                let mut rhs =
                    eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out);
                if let Some(sh) = parse_lsl_shift(&ops[2..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (dst.clone(), rhs)
            } else {
                (
                    dst.clone(),
                    eval_operand(
                        arch,
                        addr,
                        seq,
                        ops[1],
                        insn.data_target,
                        dst.size,
                        frame,
                        out,
                    ),
                )
            };
            if matches!(mnem, "addss" | "subss" | "mulss" | "divss") {
                if lhs.space == Space::Register {
                    lhs.size = 4;
                }
                if rhs.space == Space::Register {
                    rhs.size = 4;
                }
            } else if matches!(mnem, "addsd" | "subsd" | "mulsd" | "divsd") {
                if lhs.space == Space::Register {
                    lhs.size = 8;
                }
                if rhs.space == Space::Register {
                    rhs.size = 8;
                }
            }

            if matches!(mnem, "xorps" | "xorpd" | "pxor") && lhs == rhs {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::constant(0, w)],
                    note: None,
                });
                return;
            }

            let (sp, fp) = registers(arch);
            if matches!(mnem, "add" | "sub" | "addi" | "c.addi")
                && dst.name.as_deref() != Some(sp)
                && dst.name.as_deref() != fp
                && dst.size == w
                && lhs.size == w
                && rhs.space == Space::Constant
            {
                let delta = match op {
                    Op::Add => Some(rhs.offset as i64),
                    Op::Sub => (rhs.offset as i64).checked_neg(),
                    _ => None,
                };
                if let Some(eff_off) =
                    delta.and_then(|delta| frame.relative_offset(arch, lhs.name.as_deref()?, delta))
                {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![VarNode::stack(eff_off, w)],
                        note: Some("addr_of".into()),
                    });
                    return;
                }
            }

            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            let x86_flag_update = matches!(arch, Architecture::X86 | Architecture::X86_64)
                && matches!(mnem, "add" | "sub" | "and" | "or" | "xor");
            if matches!(
                mnem,
                "adds" | "subs" | "ands" | "orrs" | "eors" | "lsls" | "lsrs" | "asrs" | "muls"
            ) || x86_flag_update
            {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "bswap" | "bsf" | "bsr" | "tzcnt" | "lzcnt" | "cbw" | "fneg" | "fabs" | "scvtf"
        | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvt" | "cvtsi2ss" | "cvtsi2sd" | "cvttss2si"
        | "cvttsd2si" | "cvtss2si" | "cvtsd2si"
            if !ops.is_empty() =>
        {
            let mut dst = parse_atom(arch, ops[0]);
            let mut src = ops.get(1).map_or_else(
                || dst.clone(),
                |source| {
                    let bytes = match mnem {
                        "cvttss2si" | "cvtss2si" => 4,
                        "cvttsd2si" | "cvtsd2si" => 8,
                        _ => dst.size,
                    };
                    eval_operand(arch, addr, seq, source, insn.data_target, bytes, frame, out)
                },
            );
            if matches!(mnem, "cvtsi2ss" | "cvttss2si" | "cvtss2si") {
                if mnem == "cvtsi2ss" {
                    dst.size = 4;
                } else if src.space == Space::Register {
                    src.size = 4;
                }
            } else if matches!(mnem, "cvtsi2sd" | "cvttsd2si" | "cvtsd2si") {
                if mnem == "cvtsi2sd" {
                    dst.size = 8;
                } else if src.space == Space::Register {
                    src.size = 8;
                }
            }
            let (op, note) = match mnem {
                "fneg" => (Op::Neg, None),
                "scvtf" | "cvtsi2ss" | "cvtsi2sd" => (Op::IntToFloat, None),
                "ucvtf" => (Op::IntToFloat, Some("unsigned".to_owned())),
                "fcvtzs" | "cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si" => {
                    (Op::FloatToInt, None)
                }
                "fcvtzu" => (Op::FloatToInt, Some("unsigned".to_owned())),
                _ => (Op::Copy, None),
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note,
            });
        }
        "inc" | "dec" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let op = if mnem == "inc" { Op::Add } else { Op::Sub };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![dst.clone(), VarNode::constant(1, dst.size)],
                note: None,
            });
            *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
        }
        "neg" | "negs" | "not" | "mvn" | "mvns" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let mut src = ops
                .get(1)
                .map_or_else(|| dst.clone(), |s| parse_atom(arch, s));
            if matches!(arch, Architecture::Arm | Architecture::Thumb)
                && ops.len() >= 3
                && is_arm_shift_token(ops[2])
            {
                let modifier = ops[2..].join(" ").to_ascii_lowercase();
                let Some(shifted) =
                    arm64_flags::modified(src, dst.size, Some(&modifier), addr, seq, out)
                else {
                    out.push(unimplemented(insn));
                    return;
                };
                src = shifted;
            }
            let op = if mnem.starts_with("neg") {
                Op::Neg
            } else {
                Op::Not
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![src],
                note: None,
            });
            if matches!(mnem, "negs" | "mvns") {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        _ => {
            if ext::try_lift_arch_ext(arch, insn, mnem, ops, seq, frame, out) {
                return;
            }
            if matches!(arch, Architecture::Thumb | Architecture::Arm)
                && let Some((base_mnem, cond_suf)) = ext::parse_arm_cond_mnemonic(mnem)
            {
                let mut inner_insn = insn.clone();
                inner_insn.mnemonic = base_mnem;
                let mut inner_cmp = last_cmp.clone();
                let mut inner_ops = Vec::new();
                lift_instruction(
                    arch,
                    &inner_insn,
                    &mut inner_cmp,
                    thumb_flags,
                    frame,
                    &mut inner_ops,
                );
                *seq = NATIVE_CONTROL_SLOT;
                let cond_var = if thumb_flags
                    && let Some(cond) = arm64_flags::condition(cond_suf, addr, seq, out)
                {
                    cond
                } else {
                    let cond_var = next_temp(addr, seq, 1);
                    let (cmp_op, lhs, rhs, cmp_note) =
                        condition_from_suffix(cond_suf, last_cmp.as_ref());
                    out.push(ZirInsn {
                        address: addr,
                        op: cmp_op,
                        output: Some(cond_var.clone()),
                        inputs: vec![lhs, rhs],
                        note: cmp_note,
                    });
                    cond_var
                };
                ext::emit_thumb_predicated(addr, cond_var, inner_ops, seq, out);
                return;
            }
            out.push(unimplemented(insn));
        }
    }
}
