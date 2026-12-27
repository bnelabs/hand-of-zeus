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
    last_cmp: &mut Option<CmpState>,
    _thumb_flags: bool,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> bool {
    match mnem {
        "ud2" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86InvalidOpcode,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "udf" if arch == Architecture::Arm64 => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86InvalidOpcode,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "int3" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "brk" if arch == Architecture::Arm64 => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "int"
            if matches!(arch, Architecture::X86 | Architecture::X86_64)
                && matches!(ops, ["3"] | ["0x3"]) =>
        {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "rdtsc" | "rdtscp" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            let tsc = next_temp(addr, seq, 8);
            let note = if mnem == "rdtscp" {
                "pcodeop:x86_rdtscp"
            } else {
                "pcodeop:x86_rdtsc"
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(tsc.clone()),
                inputs: vec![],
                note: Some(note.into()),
            });
            let lo = next_temp(addr, seq, 4);
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(lo.clone()),
                inputs: vec![tsc.clone()],
                note: None,
            });
            let hi_s = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(hi_s.clone()),
                inputs: vec![tsc, VarNode::constant(32, 8)],
                note: None,
            });
            let hi = next_temp(addr, seq, 4);
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(hi.clone()),
                inputs: vec![hi_s],
                note: None,
            });
            if arch == Architecture::X86_64 {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(VarNode::reg("rax", 8)),
                    inputs: vec![lo],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(VarNode::reg("rdx", 8)),
                    inputs: vec![hi],
                    note: None,
                });
                if mnem == "rdtscp" {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rcx", 8)),
                        inputs: vec![VarNode::constant(0, 8)],
                        note: None,
                    });
                }
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg("eax", 4)),
                    inputs: vec![lo],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg("edx", 4)),
                    inputs: vec![hi],
                    note: None,
                });
                if mnem == "rdtscp" {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(VarNode::reg("ecx", 4)),
                        inputs: vec![VarNode::constant(0, 4)],
                        note: None,
                    });
                }
            }
        }
        "in" if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops.len() == 2 => {
            let dst = parse_atom(arch, ops[0]);
            if matches!(dst.size, 1 | 2 | 4) {
                let port = parse_atom(arch, ops[1]);
                let note = match dst.size {
                    1 => "pcodeop:x86_inbyte",
                    2 => "pcodeop:x86_inword",
                    _ => "pcodeop:x86_indword",
                };
                let res = next_temp(addr, seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(res.clone()),
                    inputs: vec![port],
                    note: Some(note.into()),
                });
                if arch == Architecture::X86_64 && dst.size == 4 {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::ZExt,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![res],
                        note: None,
                    });
                } else {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![res],
                        note: None,
                    });
                }
            } else {
                return false;
            }
        }
        "out" if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops.len() == 2 => {
            let port = parse_atom(arch, ops[0]);
            let val = parse_atom(arch, ops[1]);
            if matches!(val.size, 1 | 2 | 4) {
                let note = match val.size {
                    1 => "pcodeop:x86_outbyte",
                    2 => "pcodeop:x86_outword",
                    _ => "pcodeop:x86_outdword",
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![port, val],
                    note: Some(note.into()),
                });
            } else {
                return false;
            }
        }
        "cpuid" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some("pcodeop:x86_cpuid".into()),
            });
        }
        "pushfq" | "pushfd" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            let sz = if mnem == "pushfq" { 8 } else { 4 };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![VarNode::constant(sz, 4)],
                note: Some("pcodeop:x86_pushf".into()),
            });
        }
        "popfq" | "popfd" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            let sz = if mnem == "popfq" { 8 } else { 4 };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![VarNode::constant(sz, 4)],
                note: Some("pcodeop:x86_popf".into()),
            });
        }
        "syscall" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some("pcodeop:x86_syscall".into()),
            });
        }
        "svc" if arch == Architecture::Arm64 => {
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
        }
        "mrs" if arch == Architecture::Arm64 && ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let sys = ops[1].trim().to_ascii_lowercase();
            if matches!(
                sys.as_str(),
                "cntvct_el0" | "cntpct_el0" | "s3_3_c14_c0_2" | "s3_3_c14_c0_1"
            ) {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(dst),
                    inputs: vec![],
                    note: Some("pcodeop:arm64_cntvct".into()),
                });
            } else if matches!(sys.as_str(), "cntfrq_el0" | "s3_3_c14_c0_0") {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(dst),
                    inputs: vec![],
                    note: Some("pcodeop:arm64_cntfrq".into()),
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::reg(format!("sysreg_{sys}"), 8)],
                    note: None,
                });
            }
        }
        "nop" | "nopw" | "nopl" | "nopq" | "endbr64" | "endbr32" | "bti" | "hint" | "pacibsp"
        | "paciasp" | "paciza" | "pacizb" | "paciaz" | "pacibz" | "pacia" | "pacib"
        | "pacia1716" | "pacib1716" | "pacda" | "pacdb" | "autibsp" | "autiasp" | "autiza"
        | "autizb" | "autiaz" | "autibz" | "autia" | "autib" | "autia1716" | "autib1716"
        | "autda" | "autdb" | "xpaci" | "xpacd" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "cmp" | "cmn" | "fcmp" | "fcmpe" | "ucomiss" | "ucomisd" | "comiss" | "comisd" | "ccmp"
        | "ccmn"
            if ops.len() >= 2 =>
        {
            if matches!(
                mnem,
                "fcmp" | "fcmpe" | "fcmpu" | "fcmpo" | "ucomiss" | "ucomisd" | "comiss" | "comisd"
            ) {
                let first_atom = parse_atom(arch, ops[0]);
                let fp_bytes = if matches!(mnem, "ucomiss" | "comiss") {
                    4
                } else if matches!(mnem, "ucomisd" | "comisd") {
                    8
                } else {
                    first_atom.size.max(4)
                };
                let l = parse_fp_atom(arch, ops[0], fp_bytes);
                let r = parse_fp_atom(arch, ops[1], fp_bytes);
                if is_cross_block_flag_arch(arch) {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Arm64Flags(crate::arm64::FlagOperation::FloatCompare),
                        output: Some(crate::arm64::nzcv()),
                        inputs: vec![l.clone(), r.clone()],
                        note: None,
                    });
                }
                *last_cmp = Some(CmpState::fp(l, r));
            } else {
                let (l, r) = if matches!(mnem, "cmn" | "ccmn") {
                    let neg = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(neg.clone()),
                        inputs: vec![parse_atom(arch, ops[1])],
                        note: None,
                    });
                    (parse_atom(arch, ops[0]), neg)
                } else {
                    (
                        eval_operand(arch, addr, seq, ops[0], insn.data_target, w, frame, out),
                        eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out),
                    )
                };
                if is_cross_block_flag_arch(arch) {
                    let kind = if matches!(mnem, "cmn" | "ccmn") {
                        crate::arm64::FlagOperation::Add
                    } else {
                        crate::arm64::FlagOperation::Subtract
                    };
                    let flag_rhs = if matches!(mnem, "cmn" | "ccmn") {
                        parse_atom(arch, ops[1])
                    } else {
                        r.clone()
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Arm64Flags(kind),
                        output: Some(crate::arm64::nzcv()),
                        inputs: vec![l.clone(), flag_rhs],
                        note: None,
                    });
                }
                *last_cmp = Some(CmpState::int(l, r));
            }
        }
        "test" | "tst" if ops.len() >= 2 => {
            let l = eval_operand(arch, addr, seq, ops[0], insn.data_target, w, frame, out);
            let r = eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out);
            if is_cross_block_flag_arch(arch) {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Arm64Flags(crate::arm64::FlagOperation::And),
                    output: Some(crate::arm64::nzcv()),
                    inputs: vec![l.clone(), r.clone()],
                    note: None,
                });
            }
            if l == r {
                *last_cmp = Some(CmpState::int(l, VarNode::constant(0, w)));
            } else {
                let tmp = next_temp(addr, seq, l.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(tmp.clone()),
                    inputs: vec![l, r],
                    note: None,
                });
                *last_cmp = Some(CmpState::int(tmp, VarNode::constant(0, w)));
            }
        }
        "cmpw" | "cmplw" | "cmpwi" | "cmplwi" | "cmpd" | "cmpdi" | "cp" | "cpi" | "cpc" | "cr"
        | "chi" | "cgr"
            if ops.len() >= 2 && is_cross_block_flag_arch(arch) =>
        {
            let cmp_ops = if ops.len() >= 3 && ops[0].starts_with("cr") {
                &ops[1..=2]
            } else {
                &ops[..2]
            };
            let l = eval_operand(arch, addr, seq, cmp_ops[0], insn.data_target, w, frame, out);
            let r = eval_operand(arch, addr, seq, cmp_ops[1], insn.data_target, w, frame, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Arm64Flags(crate::arm64::FlagOperation::Subtract),
                output: Some(crate::arm64::nzcv()),
                inputs: vec![l.clone(), r.clone()],
                note: None,
            });
            *last_cmp = Some(CmpState::int(l, r));
        }
        "fmov" if arch == Architecture::Arm64 && ops.len() == 2 && ops[1].starts_with('#') => {
            let dst = parse_atom(arch, ops[0]);
            let value = ops[1]
                .trim_start_matches('#')
                .parse::<f64>()
                .ok()
                .and_then(|value| match dst.size {
                    4 => Some(u64::from((value as f32).to_bits())),
                    8 => Some(value.to_bits()),
                    _ => None,
                });
            if let Some(value) = value {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    inputs: vec![VarNode::constant(value, dst.size)],
                    output: Some(dst),
                    note: None,
                });
            } else {
                out.push(unimplemented(insn));
            }
        }
        "cld" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Direction(false),
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "std" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Direction(true),
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "rep" | "repe" | "repz" | "repne" | "repnz"
            if matches!(arch, Architecture::X86 | Architecture::X86_64)
                && parse_x86_string_op(
                    insn.operands
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                )
                .is_some() =>
        {
            let inner = insn
                .operands
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let (op, elem_bytes) = parse_x86_string_op(&inner).expect("checked is_some");
            let repeat = match mnem {
                "rep" => crate::X86Repeat::Rep,
                "repe" | "repz" => crate::X86Repeat::Repe,
                "repne" | "repnz" => crate::X86Repeat::Repne,
                _ => unreachable!(),
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::X86String {
                    op,
                    repeat,
                    elem_bytes,
                },
                output: None,
                inputs: x86_string_inputs(arch, op, repeat),
                note: None,
            });
        }
        _ if matches!(arch, Architecture::X86 | Architecture::X86_64)
            && parse_x86_string_op(mnem).is_some()
            && (mnem != "movsd" || !insn.operands.to_ascii_lowercase().contains("xmm")) =>
        {
            let (op, elem_bytes) = parse_x86_string_op(mnem).expect("checked is_some");
            out.push(ZirInsn {
                address: addr,
                op: Op::X86String {
                    op,
                    repeat: crate::X86Repeat::None,
                    elem_bytes,
                },
                output: None,
                inputs: x86_string_inputs(arch, op, crate::X86Repeat::None),
                note: None,
            });
        }
        "movz" | "movn"
            if matches!(arch, Architecture::Mips32 | Architecture::Mips64) && ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let flag = parse_atom(arch, ops[2]);
            let cond = next_temp(addr, seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: if mnem == "movz" { Op::Eq } else { Op::Ne },
                output: Some(cond.clone()),
                inputs: vec![flag, VarNode::constant(0, w)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst.clone()),
                inputs: vec![cond, src, dst],
                note: None,
            });
        }
        "mult" | "multu" | "dmult" | "dmultu" if ops.len() >= 2 => {
            let lhs = eval_operand(arch, addr, seq, ops[0], insn.data_target, 4, frame, out);
            let rhs = eval_operand(arch, addr, seq, ops[1], insn.data_target, 4, frame, out);
            let ext_op = if mnem.ends_with('u') {
                Op::ZExt
            } else {
                Op::SExt
            };
            let l64 = next_temp(addr, seq, 8);
            let r64 = next_temp(addr, seq, 8);
            let prod = next_temp(addr, seq, 8);
            let hi64 = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: ext_op,
                output: Some(l64.clone()),
                inputs: vec![lhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: ext_op,
                output: Some(r64.clone()),
                inputs: vec![rhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod.clone()),
                inputs: vec![l64, r64],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(VarNode::reg("lo", w)),
                inputs: vec![prod.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(hi64.clone()),
                inputs: vec![prod, VarNode::constant(32, 8)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(VarNode::reg("hi", w)),
                inputs: vec![hi64],
                note: None,
            });
        }
        "div" | "divu" | "ddiv" | "ddivu"
            if matches!(arch, Architecture::Mips32 | Architecture::Mips64) && ops.len() >= 2 =>
        {
            let lhs = eval_operand(arch, addr, seq, ops[0], insn.data_target, w, frame, out);
            let rhs = eval_operand(arch, addr, seq, ops[1], insn.data_target, w, frame, out);
            let (qop, rop) = if mnem.ends_with('u') {
                (Op::UDiv, Op::URem)
            } else {
                (Op::SDiv, Op::SRem)
            };
            out.push(ZirInsn {
                address: addr,
                op: qop,
                output: Some(VarNode::reg("lo", w)),
                inputs: vec![lhs.clone(), rhs.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: rop,
                output: Some(VarNode::reg("hi", w)),
                inputs: vec![lhs, rhs],
                note: None,
            });
        }
        "mfhi" | "mflo" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let src = VarNode::reg(if mnem == "mfhi" { "hi" } else { "lo" }, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "mthi" | "mtlo" if !ops.is_empty() => {
            let src = eval_operand(arch, addr, seq, ops[0], insn.data_target, w, frame, out);
            let dst = VarNode::reg(if mnem == "mthi" { "hi" } else { "lo" }, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "rotr" | "rotrv" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let src = eval_operand(arch, addr, seq, ops[1], insn.data_target, 4, frame, out);
            let amt = eval_operand(arch, addr, seq, ops[2], insn.data_target, 4, frame, out);
            let m_amt = next_temp(addr, seq, 4);
            let neg_amt = next_temp(addr, seq, 4);
            let r_amt = next_temp(addr, seq, 4);
            let lo = next_temp(addr, seq, 4);
            let hi = next_temp(addr, seq, 4);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(m_amt.clone()),
                inputs: vec![amt, VarNode::constant(31, 4)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(neg_amt.clone()),
                inputs: vec![VarNode::constant(32, 4), m_amt.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(r_amt.clone()),
                inputs: vec![neg_amt, VarNode::constant(31, 4)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(lo.clone()),
                inputs: vec![src.clone(), m_amt],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(hi.clone()),
                inputs: vec![src, r_amt],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![lo, hi],
                note: None,
            });
        }
        "nor" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = eval_operand(
                arch,
                addr,
                seq,
                ops[1],
                insn.data_target,
                dst.size,
                frame,
                out,
            );
            let rhs = eval_operand(
                arch,
                addr,
                seq,
                ops[2],
                insn.data_target,
                dst.size,
                frame,
                out,
            );
            let or_t = next_temp(addr, seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(or_t.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(dst),
                inputs: vec![or_t],
                note: None,
            });
        }
        "auipc" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let val = signed_imm(ops[1]).map_or(addr, |imm| {
                let off = i64::from(((imm as u32) << 12) as i32);
                addr.wrapping_add_signed(off)
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![VarNode::constant(val, w)],
                note: None,
            });
        }
        _ => return false,
    }
    true
}
