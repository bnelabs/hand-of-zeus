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

fn next_temp(addr: u64, seq: &mut u64, size: u16) -> VarNode {
    let id = (addr << 4).wrapping_add(*seq);
    *seq += 1;
    VarNode::temp(id, size)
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

fn signed_imm(text: &str) -> Option<i64> {
    let trimmed = text.trim().trim_start_matches(['#', '$']);
    if let Some(neg) = trimmed.strip_prefix('-') {
        let mag = immediate(neg)?;
        i64::try_from(mag).ok()?.checked_neg()
    } else {
        i64::try_from(immediate(trimmed)?).ok()
    }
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
    let lower = reg.trim().to_ascii_lowercase();
    match arch {
        Architecture::X86_64 => match lower.as_str() {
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
            _ => lower,
        },
        Architecture::Arm64 => {
            if let Some(num) = lower.strip_prefix('w')
                && num.parse::<u8>().is_ok_and(|n| n <= 30)
            {
                return format!("x{num}");
            }
            if let Some((prefix, num)) = lower.split_at_checked(1)
                && matches!(prefix, "s" | "d" | "q" | "v")
                && num.parse::<u8>().is_ok_and(|n| n <= 31)
            {
                return format!("v{num}");
            }
            lower
        }
        _ => lower,
    }
}

fn guess_reg_bytes(reg: &str) -> Option<u16> {
    let lower = reg.trim().to_ascii_lowercase();
    if let Some(num) = lower.strip_prefix('x')
        && num.chars().all(|c| c.is_ascii_digit())
        && !num.is_empty()
    {
        return Some(8);
    }
    if let Some(num) = lower.strip_prefix('w')
        && num.chars().all(|c| c.is_ascii_digit())
        && !num.is_empty()
    {
        return Some(4);
    }
    if let Some(num) = lower.strip_prefix('d')
        && num.parse::<u8>().is_ok_and(|n| n <= 31)
    {
        return Some(8);
    }
    if let Some(num) = lower.strip_prefix('s')
        && num.parse::<u8>().is_ok_and(|n| n <= 31)
    {
        return Some(4);
    }
    if let Some(num) = lower.strip_prefix('q')
        && num.parse::<u8>().is_ok_and(|n| n <= 31)
    {
        return Some(8);
    }
    match lower.as_str() {
        "rax" | "rbx" | "rcx" | "rdx" | "rsi" | "rdi" | "rbp" | "rsp" | "r8" | "r9" | "r10"
        | "r11" | "r12" | "r13" | "r14" | "r15" => Some(8),
        "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp" | "esp" => Some(4),
        "ax" | "bx" | "cx" | "dx" | "si" | "di" | "bp" | "sp" => Some(2),
        "al" | "ah" | "bl" | "bh" | "cl" | "ch" | "dl" | "dh" => Some(1),
        _ => None,
    }
}

fn parse_lsl_shift(tokens: &[&str]) -> Option<u32> {
    for tok in tokens {
        let lower = tok.trim().to_ascii_lowercase();
        if let Some(rest) = lower.strip_prefix("lsl")
            && let Some(amt) = immediate(rest.trim())
        {
            return Some(amt as u32);
        }
    }
    None
}

fn emit_address_calc(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    base_str: &str,
    delta: i64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let w = word_bytes(arch);
    if matches!(
        base_str.trim(),
        "sp" | "rsp" | "esp" | "rbp" | "ebp" | "x29"
    ) {
        return VarNode::stack(delta, w);
    }
    let base = parse_atom(arch, base_str);
    if delta == 0 {
        return base;
    }
    let t = next_temp(addr, seq, w);
    let (op, mag) = if delta >= 0 {
        (Op::Add, delta as u64)
    } else {
        (Op::Sub, delta.unsigned_abs())
    };
    out.push(ZirInsn {
        address: addr,
        op,
        output: Some(t.clone()),
        inputs: vec![base, VarNode::constant(mag, w)],
        note: None,
    });
    t
}

/// Lower a memory operand `[base, #off]` or `[rdi + rcx*4 + 8]` into ZIR `VarNode` + helper arithmetic ops.
/// Also returns `(base_reg_name, pre_index_offset)` if `[base, #off]!` is pre-indexed.
fn mem_expr_ir(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    operand: &str,
    data_target: Option<u64>,
    out: &mut Vec<ZirInsn>,
) -> (VarNode, Option<(VarNode, i64)>) {
    let w = word_bytes(arch);
    if let Some(target) = data_target {
        return (VarNode::constant(target, w), None);
    }
    let trimmed = operand.trim();
    let pre_index = trimmed.ends_with('!');
    if let Some(start) = trimmed.find('[')
        && let Some(end) = trimmed[start + 1..].find(']')
    {
        let inner = trimmed[start + 1..start + 1 + end].trim();
        let stack_node = parse_stack_slot(inner, w);
        let pre_update = if pre_index {
            let parts = split_operands(inner);
            if parts.len() == 2
                && let Some(off) = signed_imm(parts[1])
            {
                let base_var = parse_atom(arch, parts[0]);
                Some((base_var, off))
            } else {
                None
            }
        } else {
            None
        };

        if let Some(slot) = stack_node {
            return (slot, pre_update);
        }

        // Check ARM/ARM64 comma form `[x8, #0x8]` or `[x8, x9]`
        if inner.contains(',') {
            let parts = split_operands(inner);
            if let Some(&base_s) = parts.first() {
                let base_var = parse_atom(arch, base_s);
                if parts.len() == 1 {
                    return (base_var, pre_update);
                }
                if let Some(imm) = signed_imm(parts[1]) {
                    let node = emit_address_calc(arch, addr, seq, base_s, imm, out);
                    return (node, pre_update);
                }
                let mut acc = base_var;
                let idx_var = parse_atom(arch, parts[1]);
                let shifted_idx = if let Some(shift) =
                    parts.get(2).and_then(|s| parse_lsl_shift(&[s]))
                    && shift > 0
                {
                    let t = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(t.clone()),
                        inputs: vec![idx_var, VarNode::constant(u64::from(shift), w)],
                        note: None,
                    });
                    t
                } else {
                    idx_var
                };
                let t = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(t.clone()),
                    inputs: vec![acc, shifted_idx],
                    note: None,
                });
                acc = t;
                return (acc, pre_update);
            }
        }

        // Check Intel `[base + idx*scale + disp]` or `[rax - 8]`
        if inner.contains(['+', '-', '*']) {
            let norm = inner.replace('+', " + ").replace('-', " - ");
            let toks: Vec<&str> = norm.split_whitespace().collect();
            let mut acc: Option<VarNode> = None;
            let mut sign = 1i64;
            for tok in toks {
                match tok {
                    "+" => sign = 1,
                    "-" => sign = -1,
                    _ => {
                        let term = if let Some((lhs, rhs)) = tok.split_once('*') {
                            let l = parse_atom(arch, lhs.trim());
                            let r = parse_atom(arch, rhs.trim());
                            let t = next_temp(addr, seq, w);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Mul,
                                output: Some(t.clone()),
                                inputs: vec![l, r],
                                note: None,
                            });
                            t
                        } else {
                            parse_atom(arch, tok)
                        };
                        acc = Some(match acc {
                            None => term,
                            Some(prev) => {
                                let t = next_temp(addr, seq, w);
                                out.push(ZirInsn {
                                    address: addr,
                                    op: if sign >= 0 { Op::Add } else { Op::Sub },
                                    output: Some(t.clone()),
                                    inputs: vec![prev, term],
                                    note: None,
                                });
                                t
                            }
                        });
                        sign = 1;
                    }
                }
            }
            if let Some(expr) = acc {
                return (expr, pre_update);
            }
        }

        // Single-register indirect `[x8]` or `[rdi]`
        return (parse_atom(arch, inner), pre_update);
    }
    (parse_atom(arch, operand), None)
}

fn emit_writeback(addr: u64, base: VarNode, delta: i64, w: u16, out: &mut Vec<ZirInsn>) {
    if delta == 0 {
        return;
    }
    let (op, mag) = if delta >= 0 {
        (Op::Add, delta as u64)
    } else {
        (Op::Sub, delta.unsigned_abs())
    };
    out.push(ZirInsn {
        address: addr,
        op,
        output: Some(base.clone()),
        inputs: vec![base, VarNode::constant(mag, w)],
        note: None,
    });
}

fn mem_slot_with_offset(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    mem_op: &str,
    extra_offset: i64,
    out: &mut Vec<ZirInsn>,
) -> (VarNode, Option<(VarNode, i64)>) {
    let w = word_bytes(arch);
    let (base_node, pre_update) = mem_expr_ir(arch, addr, seq, mem_op, None, out);
    if extra_offset == 0 {
        return (base_node, pre_update);
    }
    match base_node.space {
        crate::ir::Space::Stack => (
            VarNode::stack((base_node.offset as i64).saturating_add(extra_offset), w),
            pre_update,
        ),
        _ => {
            let t = next_temp(addr, seq, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(t.clone()),
                inputs: vec![base_node, VarNode::constant(extra_offset as u64, w)],
                note: None,
            });
            (t, pre_update)
        }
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
    let mut seq = 0u64;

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
            let cond_var = next_temp(addr, &mut seq, 1);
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

    match mnem {
        "nop" | "endbr64" | "endbr32" | "bti" | "hint" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "cmp" | "cmn" | "subs" | "fcmp" | "ucomiss" | "ucomisd" if ops.len() >= 2 => {
            let (l, r) = if mnem == "subs" && ops.len() >= 3 {
                let dst = parse_atom(arch, ops[0]);
                let a = parse_atom(arch, ops[1]);
                let b = parse_atom(arch, ops[2]);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Sub,
                    output: Some(dst.clone()),
                    inputs: vec![a, b],
                    note: None,
                });
                (dst, VarNode::constant(0, w))
            } else if mnem == "cmn" {
                let neg = next_temp(addr, &mut seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Neg,
                    output: Some(neg.clone()),
                    inputs: vec![parse_atom(arch, ops[1])],
                    note: None,
                });
                (parse_atom(arch, ops[0]), neg)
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
                let tmp = next_temp(addr, &mut seq, l.size);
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
        "mov" | "movs" | "movz" | "movzx" | "movsx" | "movsxd" | "movw" | "movn" | "fmov"
        | "movaps" | "movups" | "movss" | "movsd" | "movd" | "movq" | "adr" | "adrp" | "auipc"
        | "lui"
            if ops.len() >= 2 =>
        {
            let dst = ops[0];
            let src = ops[1];
            if dst.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, &mut seq, dst, insn.data_target, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![addr_node, parse_atom(arch, src)],
                    note: None,
                });
            } else if src.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, &mut seq, src, insn.data_target, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let op = if matches!(mnem, "movsx" | "movsxd") {
                    Op::Load
                } else {
                    Op::Load
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(parse_atom(arch, dst)),
                    inputs: vec![addr_node],
                    note: None,
                });
            } else {
                let mut rhs = if let Some(target) = insn.data_target {
                    VarNode::constant(target, w)
                } else {
                    parse_atom(arch, src)
                };
                if matches!(mnem, "movz" | "movn" | "lui")
                    && rhs.space == crate::ir::Space::Constant
                {
                    let shift = if mnem == "lui" {
                        12
                    } else {
                        parse_lsl_shift(&ops[2..]).unwrap_or(0)
                    };
                    let shifted = rhs.offset.wrapping_shl(shift);
                    rhs = VarNode::constant(if mnem == "movn" { !shifted } else { shifted }, w);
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
                    output: Some(parse_atom(arch, dst)),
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
            let masked = next_temp(addr, &mut seq, dst.size);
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
        "lea" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (addr_node, _) = mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![addr_node],
                note: None,
            });
        }
        "ldr" | "ldrb" | "ldrh" | "ldur" | "ldrsw" | "ldursw" | "ldrsb" | "ldrsh" | "lw" | "ld"
        | "lwu" | "lh" | "lb" | "lbu" | "lhu"
            if ops.len() >= 2 =>
        {
            let mut dst = parse_atom(arch, ops[0]);
            let orig_size = dst.size;
            if matches!(mnem, "ldrb" | "lb" | "lbu" | "ldrsb") {
                dst.size = 1;
            } else if matches!(mnem, "ldrh" | "lh" | "lhu" | "ldrsh") {
                dst.size = 2;
            } else if matches!(mnem, "ldrsw" | "ldursw") {
                dst.size = 4;
            }
            let (addr_node, pre) = mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            if matches!(mnem, "ldrsw" | "ldursw" | "ldrsb" | "ldrsh") {
                let raw = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(raw.clone()),
                    inputs: vec![addr_node],
                    note: None,
                });
                let mut final_dst = dst;
                final_dst.size = orig_size;
                out.push(ZirInsn {
                    address: addr,
                    op: Op::SExt,
                    output: Some(final_dst),
                    inputs: vec![raw],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(dst),
                    inputs: vec![addr_node],
                    note: None,
                });
            }
            // Post-index writeback: `ldr w0, [x20], #4`
            if ops.len() >= 3
                && let Some(post_off) = signed_imm(ops[2])
                && let Some(base_str) = ops[1]
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
            {
                let base_var = parse_atom(arch, base_str);
                emit_writeback(addr, base_var, post_off, w, out);
            }
        }
        "str" | "strb" | "strh" | "stur" | "sw" | "sd" | "sh" | "sb" if ops.len() >= 2 => {
            let mut val = parse_atom(arch, ops[0]);
            if matches!(mnem, "strb" | "sb") {
                val.size = 1;
            } else if matches!(mnem, "strh" | "sh") {
                val.size = 2;
            }
            let (addr_node, pre) = mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, out);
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
            if ops.len() >= 3
                && let Some(post_off) = signed_imm(ops[2])
                && let Some(base_str) = ops[1]
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
            {
                let base_var = parse_atom(arch, base_str);
                emit_writeback(addr, base_var, post_off, w, out);
            }
        }
        "stp" | "stnp" if ops.len() >= 3 => {
            let v0 = parse_atom(arch, ops[0]);
            let v1 = parse_atom(arch, ops[1]);
            let stride = i64::from(v0.size.max(4));
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, &mut seq, mem_op, None, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let (slot1, _) = mem_slot_with_offset(arch, addr, &mut seq, mem_op, stride, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot0, v0],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot1, v1],
                note: None,
            });
        }
        "ldp" | "ldnp" | "ldpsw" if ops.len() >= 3 => {
            let d0 = parse_atom(arch, ops[0]);
            let d1 = parse_atom(arch, ops[1]);
            let stride = i64::from(d0.size.max(4));
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, &mut seq, mem_op, None, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let (slot1, _) = mem_slot_with_offset(arch, addr, &mut seq, mem_op, stride, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(d0),
                inputs: vec![slot0],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(d1),
                inputs: vec![slot1],
                note: None,
            });
            if ops.len() >= 4
                && let Some(post_off) = signed_imm(ops[3])
                && let Some(base_str) = mem_op
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
            {
                let base_var = parse_atom(arch, base_str);
                emit_writeback(addr, base_var, post_off, w, out);
            }
        }
        "push" if !ops.is_empty() => {
            let sp = sp_reg(arch);
            let regs: Vec<VarNode> = ops
                .iter()
                .flat_map(|op| op.trim_matches(['{', '}']).split(','))
                .map(|r| parse_atom(arch, r))
                .collect();
            for r in regs {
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
                    inputs: vec![sp.clone(), r],
                    note: None,
                });
            }
        }
        "pop" if !ops.is_empty() => {
            let sp = sp_reg(arch);
            let regs: Vec<VarNode> = ops
                .iter()
                .flat_map(|op| op.trim_matches(['{', '}']).split(','))
                .map(|r| parse_atom(arch, r))
                .collect();
            for r in regs {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(r),
                    inputs: vec![sp.clone()],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(sp.clone()),
                    inputs: vec![sp.clone(), VarNode::constant(u64::from(w), w)],
                    note: None,
                });
            }
        }
        "sbfm" | "ubfm" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let mut src = parse_atom(arch, ops[1]);
            let immr = immediate(ops[2]).unwrap_or(0);
            let imms = immediate(ops[3]).unwrap_or(0);
            let signed = mnem == "sbfm";
            if immr == 0 && matches!(imms, 7 | 15 | 31) {
                src.size = match imms {
                    7 => 1,
                    15 => 2,
                    _ => 4,
                };
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::SExt } else { Op::ZExt },
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
            } else if imms == 63 || imms == 31 {
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::AShr } else { Op::LShr },
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(immr, w)],
                    note: None,
                });
            } else if !signed && imms < immr {
                let bits = u64::from(dst.size * 8);
                let shift = bits.saturating_sub(immr);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(shift, w)],
                    note: None,
                });
            } else {
                let mask = if imms >= immr && imms - immr < 63 {
                    (1u64 << (imms - immr + 1)) - 1
                } else {
                    u64::MAX
                };
                let shifted = if immr > 0 {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: if signed { Op::AShr } else { Op::LShr },
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(immr, w)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst),
                    inputs: vec![shifted, VarNode::constant(mask, w)],
                    note: None,
                });
            }
        }
        "sxtw" | "sxth" | "sxtb" | "sext.w" | "uxtw" | "uxth" | "uxtb" | "cdqe" | "cwde" => {
            let (dst, mut src) = if ops.len() >= 2 {
                (parse_atom(arch, ops[0]), parse_atom(arch, ops[1]))
            } else {
                let reg = if mnem == "cdqe" {
                    VarNode::reg("rax", 8)
                } else {
                    VarNode::reg("eax", 4)
                };
                (reg.clone(), reg)
            };
            src.size = match mnem {
                "sxtb" | "uxtb" => 1,
                "sxth" | "uxth" | "cwde" => 2,
                _ => 4,
            };
            let op = if mnem.starts_with('u') {
                Op::ZExt
            } else {
                Op::SExt
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "cdq" | "cqo" => {
            let (dst, src, shift) = if mnem == "cqo" {
                (VarNode::reg("rdx", 8), VarNode::reg("rax", 8), 63)
            } else {
                (VarNode::reg("edx", 4), VarNode::reg("eax", 4), 31)
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::AShr,
                output: Some(dst),
                inputs: vec![src, VarNode::constant(shift, 4)],
                note: None,
            });
        }
        "cset" | "csetm" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let suffix = ops[1].to_ascii_lowercase();
            let (cmp_op, l, r) = condition_from_suffix(&suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: None,
            });
            let true_val = if mnem == "csetm" { u64::MAX } else { 1 };
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![
                    cond,
                    VarNode::constant(true_val, w),
                    VarNode::constant(0, w),
                ],
                note: None,
            });
        }
        "csel" | "csinc" | "csinv" | "csneg" | "fcsel" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rn = parse_atom(arch, ops[1]);
            let rm = parse_atom(arch, ops[2]);
            let alt = match mnem {
                "csinc" => {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(t.clone()),
                        inputs: vec![rm, VarNode::constant(1, dst.size)],
                        note: None,
                    });
                    t
                }
                "csinv" => {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Not,
                        output: Some(t.clone()),
                        inputs: vec![rm],
                        note: None,
                    });
                    t
                }
                "csneg" => {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(t.clone()),
                        inputs: vec![rm],
                        note: None,
                    });
                    t
                }
                _ => rm,
            };
            let suffix = ops[3].to_ascii_lowercase();
            let (cmp_op, l, r) = condition_from_suffix(&suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![cond, rn, alt],
                note: None,
            });
        }
        m if m.starts_with("cmov") && ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let src = if ops[1].contains('[') {
                let (addr_n, _) = mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, out);
                let tmp = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(tmp.clone()),
                    inputs: vec![addr_n],
                    note: None,
                });
                tmp
            } else {
                parse_atom(arch, ops[1])
            };
            let suffix = m.strip_prefix("cmov").unwrap_or("");
            let (cmp_op, l, r) = condition_from_suffix(suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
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
        m if m.starts_with("set") && ops.len() == 1 && !matches!(m, "setend") => {
            let dst = parse_atom(arch, ops[0]);
            let suffix = m.strip_prefix("set").unwrap_or("");
            let (cmp_op, l, r) = condition_from_suffix(suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![cond, VarNode::constant(1, 1), VarNode::constant(0, 1)],
                note: None,
            });
        }
        "madd" | "msub" | "mla" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rn = parse_atom(arch, ops[1]);
            let rm = parse_atom(arch, ops[2]);
            let ra = parse_atom(arch, ops[3]);
            let prod = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod.clone()),
                inputs: vec![rn, rm],
                note: None,
            });
            let (op, first, second) = if mnem == "msub" {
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
        "rsb" | "rsbs" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (rn, op2) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(dst.clone()),
                inputs: vec![op2, rn],
                note: None,
            });
            if mnem == "rsbs" {
                *last_cmp = Some((dst, VarNode::constant(0, w)));
            }
        }
        "bic" | "bics" | "orn" | "eon" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (lhs, rhs) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            let inv = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(inv.clone()),
                inputs: vec![rhs],
                note: None,
            });
            let op = match mnem {
                "orn" => Op::Or,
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
            if mnem == "bics" {
                *last_cmp = Some((dst, VarNode::constant(0, w)));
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
            let t = next_temp(addr, &mut seq, a.size);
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
        "add" | "adds" | "addi" | "addw" | "addiw" | "c.addi" | "c.add" | "sub" | "subw"
        | "c.sub" | "mul" | "imul" | "sdiv" | "udiv" | "rem" | "remu" | "and" | "ands" | "andi"
        | "or" | "orr" | "orrs" | "ori" | "xor" | "eor" | "eors" | "xori" | "xorps" | "pxor"
        | "shl" | "lsl" | "sll" | "slli" | "shr" | "lsr" | "srl" | "srli" | "sar" | "asr"
        | "sra" | "srai" | "fadd" | "fsub" | "fmul" | "fdiv" | "addss" | "addsd" | "subss"
        | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
            if ops.len() >= 2 =>
        {
            let op = match mnem {
                "add" | "adds" | "addi" | "addw" | "addiw" | "c.addi" | "c.add" | "fadd"
                | "addss" | "addsd" => Op::Add,
                "sub" | "subw" | "c.sub" | "fsub" | "subss" | "subsd" => Op::Sub,
                "mul" | "imul" | "fmul" | "mulss" | "mulsd" => Op::Mul,
                "sdiv" | "fdiv" | "divss" | "divsd" => Op::SDiv,
                "udiv" => Op::UDiv,
                "rem" => Op::SRem,
                "remu" => Op::URem,
                "and" | "ands" | "andi" => Op::And,
                "or" | "orr" | "orrs" | "ori" => Op::Or,
                "xor" | "eor" | "eors" | "xori" | "xorps" | "pxor" => Op::Xor,
                "shl" | "lsl" | "sll" | "slli" => Op::Shl,
                "shr" | "lsr" | "srl" | "srli" => Op::LShr,
                _ => Op::AShr,
            };
            let dst = parse_atom(arch, ops[0]);
            let (lhs, rhs) = if ops.len() >= 4 {
                let lhs = parse_atom(arch, ops[1]);
                let mut rhs = parse_atom(arch, ops[2]);
                if let Some(sh) = parse_lsl_shift(&ops[3..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (lhs, rhs)
            } else if ops.len() == 3 && parse_lsl_shift(&ops[2..]).is_none() {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else if ops.len() == 3 {
                let mut rhs = parse_atom(arch, ops[1]);
                if let Some(sh) = parse_lsl_shift(&ops[2..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (dst.clone(), rhs)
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
                output: Some(dst.clone()),
                inputs: vec![src],
                note: None,
            });
            if mnem == "negs" {
                *last_cmp = Some((dst, VarNode::constant(0, w)));
            }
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

fn condition_from_suffix(
    suffix: &str,
    last_cmp: Option<&(VarNode, VarNode)>,
) -> (Op, VarNode, VarNode) {
    let (l, r) = last_cmp
        .cloned()
        .unwrap_or_else(|| (VarNode::reg("flags", 1), VarNode::constant(0, 1)));
    match suffix {
        "eq" | "e" | "z" => (Op::Eq, l, r),
        "ne" | "nz" => (Op::Ne, l, r),
        "lt" | "l" | "nge" | "mi" => (Op::SLt, l, r),
        "le" | "ng" => (Op::SLe, l, r),
        "gt" | "g" | "nle" => (Op::SLt, r, l),
        "ge" | "nl" | "pl" => (Op::SLe, r, l),
        "lo" | "cc" | "b" | "c" | "nae" => (Op::ULt, l, r),
        "ls" | "be" | "na" => (Op::ULe, l, r),
        "hi" | "a" | "nbe" => (Op::ULt, r, l),
        "hs" | "cs" | "ae" | "nb" | "nc" => (Op::ULe, r, l),
        _ => (Op::Ne, l, r),
    }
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
            let suffix = mnem
                .strip_prefix("b.")
                .or_else(|| mnem.strip_prefix('j'))
                .unwrap_or(mnem);
            condition_from_suffix(suffix, last_cmp)
        }
    }
}
