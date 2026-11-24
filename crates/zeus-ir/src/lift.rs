use crate::ir::{Op, VarNode, ZirBlock, ZirFunction, ZirInsn};
use zeus_arch::decode::{Flow, Instruction, immediate};
use zeus_core::arch::Architecture;

/// Lift a CFG of decoded basic blocks `(start_address, instructions, successors)` into ZIR.
pub fn lift_blocks(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[(u64, &[Instruction], Vec<usize>)],
) -> ZirFunction {
    let mut blocks: Vec<ZirBlock> = raw_blocks
        .iter()
        .enumerate()
        .map(|(id, (start_address, insns, successors))| {
            let mut lifted = Vec::with_capacity(insns.len());
            let mut last_cmp: Option<(VarNode, VarNode)> = None;
            for insn in *insns {
                lift_instruction(architecture, insn, &mut last_cmp, &mut lifted);
            }
            ZirBlock {
                id,
                start_address: *start_address,
                insns: lifted,
                predecessors: Vec::new(),
                successors: successors.clone(),
            }
        })
        .collect();

    // Populate predecessor lists from successor edges
    let edges: Vec<(usize, usize)> = blocks
        .iter()
        .flat_map(|b| b.successors.iter().map(move |&succ| (b.id, succ)))
        .collect();
    for (from, to) in edges {
        if let Some(target) = blocks.get_mut(to)
            && !target.predecessors.contains(&from)
        {
            target.predecessors.push(from);
        }
    }

    ZirFunction {
        name: name.into(),
        architecture,
        entry: 0,
        blocks,
        is_ssa: false,
    }
}

fn word_bytes(arch: Architecture) -> u16 {
    u16::from(arch.bits() / 8).max(2)
}

fn return_reg(arch: Architecture) -> VarNode {
    let w = word_bytes(arch);
    match arch {
        Architecture::Arm64 => VarNode::reg("x0", 8),
        Architecture::Arm | Architecture::Thumb => VarNode::reg("r0", 4),
        Architecture::X86 => VarNode::reg("eax", 4),
        Architecture::X86_64 => VarNode::reg("rax", 8),
        Architecture::RiscV32 | Architecture::RiscV64 => VarNode::reg("a0", w),
        Architecture::Mips32 | Architecture::Mips64 => VarNode::reg("$v0", w),
        Architecture::Avr => VarNode::reg("r24", 2),
        Architecture::Other(_) => VarNode::reg("ret", w),
    }
}

fn sp_reg(arch: Architecture) -> VarNode {
    let w = word_bytes(arch);
    match arch {
        Architecture::X86 => VarNode::reg("esp", 4),
        Architecture::X86_64 => VarNode::reg("rsp", 8),
        Architecture::Mips32 | Architecture::Mips64 => VarNode::reg("$sp", w),
        _ => VarNode::reg("sp", w),
    }
}

fn split_operands(text: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0;
    let mut depth = 0usize;
    for (i, ch) in text.char_indices() {
        match ch {
            '[' | '{' | '(' => depth += 1,
            ']' | '}' | ')' => depth = depth.saturating_sub(1),
            ',' if depth == 0 => {
                parts.push(text[start..i].trim());
                start = i + 1;
            }
            _ => {}
        }
    }
    if !text.trim().is_empty() {
        parts.push(text[start..].trim());
    }
    parts
}

fn parse_atom(arch: Architecture, text: &str) -> VarNode {
    let trimmed = text.trim();
    let w = word_bytes(arch);
    if matches!(trimmed, "xzr" | "wzr" | "zero") {
        return VarNode::constant(0, w);
    }
    if let Some(neg) = trimmed.trim_start_matches('#').strip_prefix('-')
        && let Some(val) = immediate(neg)
    {
        return VarNode::constant((-(val as i64)) as u64, w);
    }
    if let Some(val) = immediate(trimmed) {
        return VarNode::constant(val, w);
    }
    let reg_size = guess_reg_bytes(trimmed).unwrap_or(w);
    let canonical = canonical_reg_name(arch, trimmed);
    VarNode::reg(canonical, reg_size)
}

fn canonical_reg_name(arch: Architecture, reg: &str) -> String {
    match arch {
        Architecture::X86_64 => match reg {
            "eax" | "ax" | "al" | "ah" => "rax".into(),
            "ebx" | "bx" | "bl" | "bh" => "rbx".into(),
            "ecx" | "cx" | "cl" | "ch" => "rcx".into(),
            "edx" | "dx" | "dl" | "dh" => "rdx".into(),
            "esi" | "si" | "sil" => "rsi".into(),
            "edi" | "di" | "dil" => "rdi".into(),
            "ebp" | "bp" | "bpl" => "rbp".into(),
            "esp" | "sp" | "spl" => "rsp".into(),
            other
                if other.starts_with('r')
                    && matches!(other.as_bytes().last(), Some(b'd' | b'w' | b'b')) =>
            {
                let prefix = &other[..other.len() - 1];
                if prefix[1..]
                    .parse::<u8>()
                    .is_ok_and(|n| (8..=15).contains(&n))
                {
                    prefix.to_owned()
                } else {
                    other.to_owned()
                }
            }
            other => other.to_owned(),
        },
        Architecture::Arm64 => {
            if let Some(num) = reg.strip_prefix('w')
                && num.parse::<u8>().is_ok_and(|n| n <= 30)
            {
                return format!("x{num}");
            }
            reg.to_owned()
        }
        _ => reg.to_owned(),
    }
}

fn guess_reg_bytes(reg: &str) -> Option<u16> {
    if reg.starts_with('x') && reg[1..].chars().all(|c| c.is_ascii_digit()) {
        return Some(8);
    }
    if reg.starts_with('w') && reg[1..].chars().all(|c| c.is_ascii_digit()) {
        return Some(4);
    }
    match reg {
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "r8" | "r9" | "r10"
        | "r11" | "r12" | "r13" | "r14" | "r15" => Some(8),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => Some(4),
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some(2),
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" => Some(1),
        _ => None,
    }
}

fn lift_instruction(
    arch: Architecture,
    insn: &Instruction,
    last_cmp: &mut Option<(VarNode, VarNode)>,
    out: &mut Vec<ZirInsn>,
) {
    let mnem = insn.mnemonic.trim_end_matches(".w");
    let ops = split_operands(&insn.operands);
    let addr = insn.address;
    let w = word_bytes(arch);

    match insn.flow {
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
                    .map(|op| parse_atom(arch, op))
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
                let target_var = ops
                    .first()
                    .map(|op| parse_atom(arch, op))
                    .unwrap_or_else(|| VarNode::reg("target", w));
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
            let cond_var = VarNode::temp(addr, 1);
            let (cmp_op, lhs, rhs) = derive_branch_condition(arch, mnem, &ops, last_cmp.as_ref());
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond_var.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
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

    // Linear data-processing, memory, and stack instructions
    match mnem {
        "nop" | "endbr64" | "endbr32" | "bti" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "cmp" | "subs" if ops.len() >= 2 => {
            let (l, r) = if mnem == "subs" && ops.len() >= 3 {
                let dst = parse_atom(arch, ops[0]);
                let a = parse_atom(arch, ops[1]);
                let b = parse_atom(arch, ops[2]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Sub,
                    output: Some(dst.clone()),
                    inputs: vec![a.clone(), b.clone()],
                    note: None,
                });
                (dst, VarNode::constant(0, w))
            } else {
                (parse_atom(arch, ops[0]), parse_atom(arch, ops[1]))
            };
            *last_cmp = Some((l, r));
        }
        "test" | "tst" if ops.len() >= 2 => {
            let l = parse_atom(arch, ops[0]);
            let r = parse_atom(arch, ops[1]);
            if l == r {
                *last_cmp = Some((l, VarNode::constant(0, w)));
            } else {
                let tmp = VarNode::temp(addr, l.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(tmp.clone()),
                    inputs: vec![l, r],
                    note: None,
                });
                *last_cmp = Some((tmp, VarNode::constant(0, w)));
            }
        }
        "mov" | "movs" | "movz" | "movzx" | "movsx" | "movsxd" | "adr" | "adrp"
            if ops.len() >= 2 =>
        {
            let dst = ops[0];
            let src = ops[1];
            if dst.contains('[') {
                let addr_node = mem_expr(arch, dst, insn.data_target);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![addr_node, parse_atom(arch, src)],
                    note: None,
                });
            } else if src.contains('[') {
                let addr_node = mem_expr(arch, src, insn.data_target);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(parse_atom(arch, dst)),
                    inputs: vec![addr_node],
                    note: None,
                });
            } else {
                let rhs = if let Some(target) = insn.data_target {
                    VarNode::constant(target, w)
                } else {
                    parse_atom(arch, src)
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(parse_atom(arch, dst)),
                    inputs: vec![rhs],
                    note: None,
                });
            }
        }
        "lea" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let addr_node = mem_expr(arch, ops[1], insn.data_target);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![addr_node],
                note: None,
            });
        }
        "ldr" | "ldrb" | "ldrh" | "ldur" | "lw" | "ld" | "lwu" | "lh" | "lb" if ops.len() >= 2 => {
            let mut dst = parse_atom(arch, ops[0]);
            if matches!(mnem, "ldrb" | "lb") {
                dst.size = 1;
            } else if matches!(mnem, "ldrh" | "lh") {
                dst.size = 2;
            }
            let addr_node = mem_expr(arch, ops[1], insn.data_target);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(dst),
                inputs: vec![addr_node],
                note: None,
            });
        }
        "str" | "strb" | "strh" | "stur" | "sw" | "sd" | "sh" | "sb" if ops.len() >= 2 => {
            let mut val = parse_atom(arch, ops[0]);
            if matches!(mnem, "strb" | "sb") {
                val.size = 1;
            } else if matches!(mnem, "strh" | "sh") {
                val.size = 2;
            }
            let addr_node = mem_expr(arch, ops[1], insn.data_target);
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![addr_node, val],
                note: None,
            });
        }
        "push" if ops.len() == 1 => {
            let sp = sp_reg(arch);
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(sp.clone()),
                inputs: vec![sp.clone(), VarNode::constant(u64::from(w), w)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![sp, parse_atom(arch, ops[0])],
                note: None,
            });
        }
        "pop" if ops.len() == 1 => {
            let sp = sp_reg(arch);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(parse_atom(arch, ops[0])),
                inputs: vec![sp.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(sp.clone()),
                inputs: vec![sp, VarNode::constant(u64::from(w), w)],
                note: None,
            });
        }
        "add" | "adds" | "addi" | "addw" | "addiw" | "c.addi" | "c.add" | "sub" | "subw"
        | "c.sub" | "mul" | "imul" | "sdiv" | "udiv" | "and" | "ands" | "andi" | "or" | "orr"
        | "orrs" | "ori" | "xor" | "eor" | "eors" | "xori" | "shl" | "lsl" | "sll" | "slli"
        | "shr" | "lsr" | "srl" | "srli" | "sar" | "asr" | "sra" | "srai"
            if ops.len() >= 2 =>
        {
            let op = match mnem {
                "add" | "adds" | "addi" | "addw" | "addiw" | "c.addi" | "c.add" => Op::Add,
                "sub" | "subw" | "c.sub" => Op::Sub,
                "mul" | "imul" => Op::Mul,
                "sdiv" => Op::SDiv,
                "udiv" => Op::UDiv,
                "and" | "ands" | "andi" => Op::And,
                "or" | "orr" | "orrs" | "ori" => Op::Or,
                "xor" | "eor" | "eors" | "xori" => Op::Xor,
                "shl" | "lsl" | "sll" | "slli" => Op::Shl,
                "shr" | "lsr" | "srl" | "srli" => Op::LShr,
                _ => Op::AShr,
            };
            let dst = parse_atom(arch, ops[0]);
            let (lhs, rhs) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            if matches!(mnem, "adds" | "ands" | "orrs" | "eors" | "sub" | "xor") {
                *last_cmp = Some((dst, VarNode::constant(0, w)));
            }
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
            *last_cmp = Some((dst, VarNode::constant(0, w)));
        }
        "neg" | "negs" | "not" | "mvn" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let src = ops
                .get(1)
                .map_or_else(|| dst.clone(), |s| parse_atom(arch, s));
            let op = if mnem.starts_with("neg") {
                Op::Neg
            } else {
                Op::Not
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        _ => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Unimplemented,
                output: None,
                inputs: vec![],
                note: Some(if insn.operands.is_empty() {
                    insn.mnemonic.clone()
                } else {
                    format!("{} {}", insn.mnemonic, insn.operands)
                }),
            });
        }
    }
}

fn mem_expr(arch: Architecture, operand: &str, data_target: Option<u64>) -> VarNode {
    let w = word_bytes(arch);
    if let Some(addr) = data_target {
        return VarNode::constant(addr, w);
    }
    if let Some(start) = operand.find('[')
        && let Some(end) = operand[start + 1..].find(']')
    {
        let inner = operand[start + 1..start + 1 + end].trim();
        // Recognize simple stack-relative slots: `[rbp - 4]`, `[rsp + 0x10]`, `[sp, #0x20]`
        if let Some(slot) = parse_stack_slot(inner, w) {
            return slot;
        }
        return VarNode::reg(inner, w);
    }
    parse_atom(arch, operand)
}

fn parse_stack_slot(inner: &str, w: u16) -> Option<VarNode> {
    let normalized = inner.replace(',', " ");
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    if let Some(&base) = tokens.first()
        && matches!(base, "rsp" | "esp" | "sp" | "rbp" | "ebp" | "x29")
    {
        if tokens.len() == 1 {
            return Some(VarNode::stack(0, w));
        }
        if tokens.len() == 3 && matches!(tokens[1], "+" | "-") {
            let mag = immediate(tokens[2])? as i64;
            let signed = if tokens[1] == "-" { -mag } else { mag };
            return Some(VarNode::stack(signed, w));
        }
        if tokens.len() == 2 {
            let cleaned = tokens[1].trim_start_matches('#');
            if let Some(neg) = cleaned.strip_prefix('-') {
                let mag = immediate(neg)? as i64;
                return Some(VarNode::stack(-mag, w));
            }
            let mag = immediate(cleaned)? as i64;
            return Some(VarNode::stack(mag, w));
        }
    }
    None
}

fn derive_branch_condition(
    arch: Architecture,
    mnem: &str,
    ops: &[&str],
    last_cmp: Option<&(VarNode, VarNode)>,
) -> (Op, VarNode, VarNode) {
    let w = word_bytes(arch);
    match mnem {
        "cbz" | "c.beqz" if !ops.is_empty() => {
            (Op::Eq, parse_atom(arch, ops[0]), VarNode::constant(0, w))
        }
        "cbnz" | "c.bnez" if !ops.is_empty() => {
            (Op::Ne, parse_atom(arch, ops[0]), VarNode::constant(0, w))
        }
        "beq" if ops.len() >= 2 => (Op::Eq, parse_atom(arch, ops[0]), parse_atom(arch, ops[1])),
        "bne" if ops.len() >= 2 => (Op::Ne, parse_atom(arch, ops[0]), parse_atom(arch, ops[1])),
        "blt" if ops.len() >= 2 => (Op::SLt, parse_atom(arch, ops[0]), parse_atom(arch, ops[1])),
        "bltu" if ops.len() >= 2 => (Op::ULt, parse_atom(arch, ops[0]), parse_atom(arch, ops[1])),
        "bge" if ops.len() >= 2 => (Op::SLe, parse_atom(arch, ops[1]), parse_atom(arch, ops[0])),
        "bgeu" if ops.len() >= 2 => (Op::ULe, parse_atom(arch, ops[1]), parse_atom(arch, ops[0])),
        _ => {
            let (l, r) = last_cmp
                .cloned()
                .unwrap_or_else(|| (VarNode::reg("flags", 1), VarNode::constant(0, 1)));
            let suffix = mnem
                .strip_prefix("b.")
                .or_else(|| mnem.strip_prefix('j'))
                .unwrap_or(mnem);
            match suffix {
                "eq" | "e" | "z" => (Op::Eq, l, r),
                "ne" | "nz" => (Op::Ne, l, r),
                "lt" | "l" | "nge" => (Op::SLt, l, r),
                "le" | "ng" => (Op::SLe, l, r),
                "gt" | "g" | "nle" => (Op::SLt, r, l),
                "ge" | "nl" => (Op::SLe, r, l),
                "lo" | "cc" | "b" | "c" | "nae" => (Op::ULt, l, r),
                "ls" | "be" | "na" => (Op::ULe, l, r),
                "hi" | "a" | "nbe" => (Op::ULt, r, l),
                "hs" | "cs" | "ae" | "nb" | "nc" => (Op::ULe, r, l),
                _ => (Op::Ne, l, r),
            }
        }
    }
}
