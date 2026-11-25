use crate::ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, immediate};
use zeus_core::arch::Architecture;

#[derive(Clone, Copy, Default)]
struct FrameOffsets {
    sp_delta: i64,
    fp_delta: Option<i64>,
    min_sp_delta: i64,
}

#[derive(Clone)]
struct CmpState {
    lhs: VarNode,
    rhs: VarNode,
    is_fp: bool,
}

impl CmpState {
    fn int(lhs: VarNode, rhs: VarNode) -> Self {
        Self {
            lhs,
            rhs,
            is_fp: false,
        }
    }

    fn fp(lhs: VarNode, rhs: VarNode) -> Self {
        Self {
            lhs,
            rhs,
            is_fp: true,
        }
    }
}

/// Lift a CFG of decoded basic blocks `(start_address, instructions, successors)` into ZIR.
pub fn lift_blocks(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[(u64, &[Instruction], Vec<usize>)],
) -> ZirFunction {
    let mut entry_seed = FrameOffsets::default();
    let mut blocks: Vec<ZirBlock> = Vec::with_capacity(raw_blocks.len());

    for (id, (start_address, insns, successors)) in raw_blocks.iter().enumerate() {
        let mut frame = if id == 0 {
            FrameOffsets::default()
        } else {
            FrameOffsets {
                sp_delta: entry_seed.min_sp_delta,
                fp_delta: entry_seed.fp_delta,
                min_sp_delta: entry_seed.min_sp_delta,
            }
        };
        let mut lifted = Vec::with_capacity(insns.len());
        let mut last_cmp: Option<CmpState> = None;
        for insn in *insns {
            lift_instruction(architecture, insn, &mut last_cmp, &mut frame, &mut lifted);
        }
        if id == 0 {
            entry_seed = frame;
        }
        blocks.push(ZirBlock {
            id,
            start_address: *start_address,
            insns: lifted,
            predecessors: Vec::new(),
            successors: successors.clone(),
        });
    }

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

/// Attach ABI call-argument registers onto `Op::Call` / `Op::CallInd` instructions before SSA/DCE
/// so dead-code elimination preserves argument preparation and decompilation renders accurate arguments.
pub fn attach_call_arguments(
    func: &mut ZirFunction,
    abi_regs: &[&str],
    callee_arities: &BTreeMap<u64, usize>,
) {
    attach_call_arguments_with_varargs(func, abi_regs, callee_arities, &BTreeSet::new());
}

/// Like `attach_call_arguments`, also folding preceding `[sp + 0/8/16/...]` stack-passed variadic
/// stores on `vararg_targets` directly into the `Op::Call` argument list.
pub fn attach_call_arguments_with_varargs(
    func: &mut ZirFunction,
    abi_regs: &[&str],
    callee_arities: &BTreeMap<u64, usize>,
    vararg_targets: &BTreeSet<u64>,
) {
    if abi_regs.is_empty() || func.blocks.is_empty() {
        return;
    }
    let w = word_bytes(func.architecture);
    let max_tracked = abi_regs.len().min(8);
    let canon_abi: Vec<String> = abi_regs[..max_tracked]
        .iter()
        .map(|&r| canonical_reg_name(func.architecture, r))
        .collect();
    let reg_slot = |node: &VarNode| -> Option<usize> {
        if node.space != Space::Register {
            return None;
        }
        let name = node.name.as_deref()?;
        let canon = canonical_reg_name(func.architecture, name);
        canon_abi.iter().position(|r| r == &canon)
    };

    // RPO forward dataflow tracking locally-written ABI argument registers (bitmask `u16`).
    let n = func.blocks.len();
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    fn dfs(func: &ZirFunction, u: usize, visited: &mut [bool], postorder: &mut Vec<usize>) {
        if visited[u] {
            return;
        }
        visited[u] = true;
        for &v in &func.blocks[u].successors {
            if v < func.blocks.len() {
                dfs(func, v, visited, postorder);
            }
        }
        postorder.push(u);
    }
    dfs(func, func.entry, &mut visited, &mut postorder);
    postorder.reverse();

    let mut mask_in: Vec<Option<u16>> = vec![None; n];
    let mut mask_out: Vec<Option<u16>> = vec![None; n];
    mask_in[func.entry] = Some(0);

    for _ in 0..8 {
        let mut changed = false;
        for &bid in &postorder {
            let incoming = if bid == func.entry {
                Some(0)
            } else {
                let mut acc: Option<u16> = None;
                for &p in &func.blocks[bid].predecessors {
                    if let Some(m) = mask_out.get(p).copied().flatten() {
                        acc = Some(match acc {
                            None => m,
                            Some(cur) => cur & m,
                        });
                    }
                }
                acc
            };
            if incoming != mask_in[bid] {
                mask_in[bid] = incoming;
                changed = true;
            }
            let mut cur = incoming.unwrap_or(0);
            for insn in &func.blocks[bid].insns {
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    // Calls clobber caller-saved argument registers.
                    cur = 0;
                } else if let Some(out) = &insn.output
                    && let Some(slot) = reg_slot(out)
                {
                    cur |= 1u16 << slot;
                }
            }
            if mask_out[bid] != Some(cur) {
                mask_out[bid] = Some(cur);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    for (bid, block) in func.blocks.iter_mut().enumerate() {
        let mut cur = mask_in[bid].unwrap_or(0);
        let insn_len = block.insns.len();
        let mut to_nop: Vec<usize> = Vec::new();
        for idx in 0..insn_len {
            let op = block.insns[idx].op;
            match op {
                Op::Call => {
                    let target_addr = block.insns[idx]
                        .inputs
                        .first()
                        .filter(|v| v.space == Space::Constant)
                        .map(|v| v.offset);
                    let arity = target_addr
                        .and_then(|addr| callee_arities.get(&addr).copied())
                        .map(|n| n.min(max_tracked));
                    let arg_count = match arity {
                        Some(known) => known,
                        None => (0..max_tracked.min(6))
                            .take_while(|&i| (cur & (1u16 << i)) != 0)
                            .count(),
                    };
                    if block.insns[idx].inputs.len() == 1 && arg_count > 0 {
                        for reg in &canon_abi[..arg_count] {
                            block.insns[idx].inputs.push(VarNode::reg(reg.clone(), w));
                        }
                    }
                    if let Some(addr) = target_addr
                        && vararg_targets.contains(&addr)
                    {
                        // Collect immediate preceding `sp_arg:{off}` stores belonging to this call
                        let mut stack_args: Vec<(i64, usize, VarNode)> = Vec::new();
                        let min_j = idx.saturating_sub(16);
                        for j in (min_j..idx).rev() {
                            let prev = &block.insns[j];
                            if matches!(
                                prev.op,
                                Op::Call
                                    | Op::CallInd
                                    | Op::Branch
                                    | Op::CBranch
                                    | Op::BranchInd
                                    | Op::Return
                            ) {
                                break;
                            }
                            if prev.op == Op::Store
                                && prev.inputs.len() >= 2
                                && let Some(off) = prev
                                    .note
                                    .as_deref()
                                    .and_then(|n| n.strip_prefix("sp_arg:"))
                                    .and_then(|s| s.parse::<i64>().ok())
                                && !stack_args.iter().any(|(o, _, _)| *o == off)
                            {
                                stack_args.push((off, j, prev.inputs[1].clone()));
                            }
                        }
                        stack_args.sort_by_key(|a| a.0);
                        // Require contiguous 8-byte slots starting at sp+0 so unrelated stack spills aren't swallowed
                        let mut expected = 0i64;
                        for (off, store_idx, val_var) in stack_args {
                            if off != expected {
                                break;
                            }
                            block.insns[idx].inputs.push(val_var);
                            to_nop.push(store_idx);
                            expected += 8;
                        }
                    }
                    cur = 0;
                }
                Op::CallInd => {
                    let arg_count = (0..max_tracked.min(4))
                        .take_while(|&i| (cur & (1u16 << i)) != 0)
                        .count();
                    if block.insns[idx].inputs.len() == 1 && arg_count > 0 {
                        for reg in &canon_abi[..arg_count] {
                            block.insns[idx].inputs.push(VarNode::reg(reg.clone(), w));
                        }
                    }
                    cur = 0;
                }
                _ => {
                    if let Some(out) = &block.insns[idx].output
                        && let Some(slot) = reg_slot(out)
                    {
                        cur |= 1u16 << slot;
                    }
                }
            }
        }
        for store_idx in to_nop {
            block.insns[store_idx].op = Op::Nop;
            block.insns[store_idx].inputs.clear();
            block.insns[store_idx].note = None;
        }
    }
}

/// Infer an internal callee's parameter count (`0..=6`) by lifting its entry block
/// (up to 32 instructions) and tracking which ABI parameter registers are read before overwritten.
pub fn infer_entry_arity(arch: Architecture, insns: &[Instruction], abi_regs: &[&str]) -> usize {
    if abi_regs.is_empty() || insns.is_empty() {
        return 0;
    }
    let cap = abi_regs.len().min(6);
    let canon_abi: Vec<String> = abi_regs[..cap]
        .iter()
        .map(|&r| canonical_reg_name(arch, r))
        .collect();
    let sample = &insns[..insns.len().min(32)];
    let func = lift_blocks("callee", arch, &[(sample[0].address, sample, vec![])]);
    let mut overwritten = vec![false; cap];
    let mut live_in = vec![false; cap];
    if let Some(block) = func.blocks.first() {
        for z in &block.insns {
            for inp in &z.inputs {
                if inp.space == Space::Register
                    && let Some(name) = inp.name.as_deref()
                {
                    let canon = canonical_reg_name(arch, name);
                    if let Some(slot) = canon_abi.iter().position(|r| r == &canon)
                        && !overwritten[slot]
                    {
                        live_in[slot] = true;
                    }
                }
            }
            if let Some(out) = &z.output
                && out.space == Space::Register
                && let Some(name) = out.name.as_deref()
            {
                let canon = canonical_reg_name(arch, name);
                if let Some(slot) = canon_abi.iter().position(|r| r == &canon) {
                    overwritten[slot] = true;
                }
            }
        }
    }
    live_in
        .iter()
        .rposition(|&used| used)
        .map_or(0, |idx| idx + 1)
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
    if trimmed == "wzr" {
        return VarNode::constant(0, 4);
    }
    if matches!(trimmed, "xzr" | "zero") {
        return VarNode::constant(0, w);
    }
    let no_hash = trimmed.trim_start_matches('#');
    if let Some(neg) = no_hash.strip_prefix('-')
        && let Some(val) = immediate(neg)
    {
        return VarNode::constant((-(val as i64)) as u64, w);
    }
    if let Some(val) = immediate(trimmed) {
        return VarNode::constant(val, w);
    }
    if no_hash.contains('.')
        && let Ok(fval) = no_hash.parse::<f64>()
    {
        return VarNode::constant(fval.to_bits(), 8);
    }
    let reg_size = guess_reg_bytes(trimmed).unwrap_or(w);
    let canonical = canonical_reg_name(arch, trimmed);
    VarNode::reg(canonical, reg_size)
}

fn parse_fp_atom(arch: Architecture, text: &str, fp_bytes: u16) -> VarNode {
    let trimmed = text.trim();
    let no_hash = trimmed.trim_start_matches('#');
    if no_hash.contains('.')
        && let Ok(fval) = no_hash.parse::<f64>()
    {
        let bits = if fp_bytes == 4 {
            u64::from((fval as f32).to_bits())
        } else {
            fval.to_bits()
        };
        return VarNode::constant(bits, fp_bytes);
    }
    let mut node = parse_atom(arch, text);
    if node.space == Space::Register {
        node.size = fp_bytes;
    }
    node
}

fn canonical_reg_name(arch: Architecture, reg: &str) -> String {
    let lower = reg.trim().to_ascii_lowercase();
    match arch {
        Architecture::X86 | Architecture::X86_64 => match lower.as_str() {
            "eax" | "ax" | "al" | "ah" if arch == Architecture::X86_64 => "rax".into(),
            "ebx" | "bx" | "bl" | "bh" if arch == Architecture::X86_64 => "rbx".into(),
            "ecx" | "cx" | "cl" | "ch" if arch == Architecture::X86_64 => "rcx".into(),
            "edx" | "dx" | "dl" | "dh" if arch == Architecture::X86_64 => "rdx".into(),
            "esi" | "si" | "sil" if arch == Architecture::X86_64 => "rsi".into(),
            "edi" | "di" | "dil" if arch == Architecture::X86_64 => "rdi".into(),
            "ebp" | "bp" | "bpl" if arch == Architecture::X86_64 => "rbp".into(),
            "esp" | "sp" | "spl" if arch == Architecture::X86_64 => "rsp".into(),
            other
                if arch == Architecture::X86_64
                    && other.starts_with('r')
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
            other
                if (other.starts_with("ymm") || other.starts_with("zmm"))
                    && other[3..].parse::<u8>().is_ok() =>
            {
                format!("xmm{}", &other[3..])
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
    if let Some(num) = lower
        .strip_prefix("xmm")
        .or_else(|| lower.strip_prefix("ymm"))
        .or_else(|| lower.strip_prefix("zmm"))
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
    frame: &mut FrameOffsets,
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

        // Pre-indexed `[sp, #-96]!` adjusts `sp` BEFORE computing the effective slot address.
        let slot_before_or_after = if pre_index
            && let Some((ref base_var, off)) = pre_update
            && is_stack_pointer(base_var)
        {
            frame.sp_delta = frame.sp_delta.saturating_add(off);
            frame.min_sp_delta = frame.min_sp_delta.min(frame.sp_delta);
            Some(VarNode::stack(frame.sp_delta, w))
        } else {
            parse_stack_slot(inner, w, *frame)
        };

        if let Some(slot) = slot_before_or_after {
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

fn mem_operand_bytes(op: &str, default_w: u16) -> u16 {
    let lower = op.to_ascii_lowercase();
    if lower.contains("byte ptr") {
        1
    } else if lower.contains("word ptr") && !lower.contains("dword") && !lower.contains("qword") {
        2
    } else if lower.contains("dword ptr") {
        4
    } else if lower.contains("qword ptr") {
        8
    } else {
        default_w
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_operand(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    op_str: &str,
    data_target: Option<u64>,
    default_size: u16,
    frame: &mut FrameOffsets,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    if !op_str.contains('[') {
        return parse_atom(arch, op_str);
    }
    let width = mem_operand_bytes(op_str, default_size);
    let (addr_node, _) = mem_expr_ir(arch, addr, seq, op_str, data_target, frame, out);
    let tmp = next_temp(addr, seq, width);
    out.push(ZirInsn {
        address: addr,
        op: Op::Load,
        output: Some(tmp.clone()),
        inputs: vec![addr_node],
        note: None,
    });
    tmp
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
    base_node: &VarNode,
    extra_offset: i64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let w = word_bytes(arch);
    if extra_offset == 0 {
        return base_node.clone();
    }
    match base_node.space {
        crate::ir::Space::Stack => {
            VarNode::stack((base_node.offset as i64).saturating_add(extra_offset), w)
        }
        _ => {
            let t = next_temp(addr, seq, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(t.clone()),
                inputs: vec![base_node.clone(), VarNode::constant(extra_offset as u64, w)],
                note: None,
            });
            t
        }
    }
}

fn is_stack_pointer(var: &VarNode) -> bool {
    var.space == Space::Register
        && matches!(var.name.as_deref(), Some("sp" | "rsp" | "esp" | "$sp"))
}

fn is_frame_pointer(var: &VarNode) -> bool {
    var.space == Space::Register
        && matches!(var.name.as_deref(), Some("x29" | "rbp" | "ebp" | "fp"))
}

fn adjust_sp_frame(frame: &mut FrameOffsets, delta: i64) {
    frame.sp_delta = frame.sp_delta.saturating_add(delta);
    frame.min_sp_delta = frame.min_sp_delta.min(frame.sp_delta);
}

fn lift_instruction(
    arch: Architecture,
    insn: &Instruction,
    last_cmp: &mut Option<CmpState>,
    frame: &mut FrameOffsets,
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
            let (cmp_op, lhs, rhs, cmp_note) = if matches!(mnem, "tbz" | "tbnz") && ops.len() >= 2 {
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
        "nop" | "endbr64" | "endbr32" | "bti" | "hint" | "pacibsp" | "paciasp" | "paciza"
        | "pacizb" | "pacda" | "pacdb" | "autibsp" | "autiasp" | "autiza" | "autizb" | "autda"
        | "autdb" | "xpaci" | "xpacd" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "cmp" | "cmn" | "subs" | "fcmp" | "fcmpe" | "ucomiss" | "ucomisd" | "comiss" | "comisd"
        | "ccmp" | "ccmn"
            if ops.len() >= 2 =>
        {
            if matches!(
                mnem,
                "fcmp" | "fcmpe" | "ucomiss" | "ucomisd" | "comiss" | "comisd"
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
                *last_cmp = Some(CmpState::fp(l, r));
            } else {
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
                } else if matches!(mnem, "cmn" | "ccmn") {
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
                    (
                        eval_operand(
                            arch,
                            addr,
                            &mut seq,
                            ops[0],
                            insn.data_target,
                            w,
                            frame,
                            out,
                        ),
                        eval_operand(
                            arch,
                            addr,
                            &mut seq,
                            ops[1],
                            insn.data_target,
                            w,
                            frame,
                            out,
                        ),
                    )
                };
                *last_cmp = Some(CmpState::int(l, r));
            }
        }
        "test" | "tst" if ops.len() >= 2 => {
            let l = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[0],
                insn.data_target,
                w,
                frame,
                out,
            );
            let r = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[1],
                insn.data_target,
                w,
                frame,
                out,
            );
            if l == r {
                *last_cmp = Some(CmpState::int(l, VarNode::constant(0, w)));
            } else {
                let tmp = next_temp(addr, &mut seq, l.size);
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
        "mov" | "movs" | "movz" | "movzx" | "movsx" | "movsxd" | "movw" | "movn" | "fmov"
        | "movaps" | "movups" | "movapd" | "movupd" | "movss" | "movsd" | "movd" | "movq"
        | "adr" | "adrp" | "auipc" | "lui"
            if ops.len() >= 2 =>
        {
            let dst = ops[0];
            let src = ops[1];
            if dst.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, &mut seq, dst, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let sp_arg_note = parse_sp_arg_offset(dst).map(|off| format!("sp_arg:{off}"));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![addr_node, parse_atom(arch, src)],
                    note: sp_arg_note,
                });
            } else if src.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, &mut seq, src, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(parse_atom(arch, dst)),
                    inputs: vec![addr_node],
                    note: None,
                });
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
                        12
                    } else {
                        parse_lsl_shift(&ops[2..]).unwrap_or(0)
                    };
                    let shifted = rhs.offset.wrapping_shl(shift);
                    let raw = if mnem == "movn" { !shifted } else { shifted };
                    let masked = match dst_node.size {
                        1 => raw & 0xff,
                        2 => raw & 0xffff,
                        4 => raw & 0xffff_ffff,
                        _ => raw,
                    };
                    rhs = VarNode::constant(masked, dst_node.size);
                } else if mnem == "mov" && rhs.space == Space::Constant {
                    rhs.size = dst_node.size;
                }
                let op = if matches!(mnem, "movsx" | "movsxd") {
                    Op::SExt
                } else if mnem == "movzx" {
                    Op::ZExt
                } else {
                    Op::Copy
                };
                if is_frame_pointer(&dst_node) && is_stack_pointer(&rhs) {
                    frame.fp_delta = Some(frame.sp_delta);
                }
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
            let (addr_node, _) =
                mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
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
        | "ldursb" | "ldrsh" | "ldursh" | "ldar" | "ldarb" | "ldarh" | "ldxr" | "ldaxr" | "lw"
        | "ld" | "lwu" | "lh" | "lb" | "lbu" | "lhu"
            if ops.len() >= 2 =>
        {
            let mut dst = parse_atom(arch, ops[0]);
            let orig_size = dst.size;
            if matches!(
                mnem,
                "ldrb" | "ldurb" | "ldarb" | "lb" | "lbu" | "ldrsb" | "ldursb"
            ) {
                dst.size = 1;
            } else if matches!(
                mnem,
                "ldrh" | "ldurh" | "ldarh" | "lh" | "lhu" | "ldrsh" | "ldursh"
            ) {
                dst.size = 2;
            } else if matches!(mnem, "ldrsw" | "ldursw") {
                dst.size = 4;
            }
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            if matches!(
                mnem,
                "ldrsw" | "ldursw" | "ldrsb" | "ldursb" | "ldrsh" | "ldursh"
            ) {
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
                if is_stack_pointer(&base_var) {
                    adjust_sp_frame(frame, post_off);
                }
                emit_writeback(addr, base_var, post_off, w, out);
            }
        }
        "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stlr" | "stlrb" | "stlrh"
        | "stxr" | "stlxr" | "sw" | "sd" | "sh" | "sb"
            if ops.len() >= 2 =>
        {
            let mut val = parse_atom(arch, ops[0]);
            if matches!(mnem, "strb" | "sturb" | "stlrb" | "sb") {
                val.size = 1;
            } else if matches!(mnem, "strh" | "sturh" | "stlrh" | "sh") {
                val.size = 2;
            }
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let sp_arg_note = (!ops[1].trim().ends_with('!'))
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
            if ops.len() >= 3
                && let Some(post_off) = signed_imm(ops[2])
                && let Some(base_str) = ops[1]
                    .trim()
                    .strip_prefix('[')
                    .and_then(|s| s.strip_suffix(']'))
            {
                let base_var = parse_atom(arch, base_str);
                if is_stack_pointer(&base_var) {
                    adjust_sp_frame(frame, post_off);
                }
                emit_writeback(addr, base_var, post_off, w, out);
            }
        }
        "stp" | "stnp" if ops.len() >= 3 => {
            let v0 = parse_atom(arch, ops[0]);
            let v1 = parse_atom(arch, ops[1]);
            let stride = i64::from(v0.size.max(4));
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, &mut seq, mem_op, None, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let slot1 = mem_slot_with_offset(arch, addr, &mut seq, &slot0, stride, out);
            let sp_off0 = (!mem_op.trim().ends_with('!'))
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
        }
        "ldp" | "ldnp" | "ldpsw" if ops.len() >= 3 => {
            let d0 = parse_atom(arch, ops[0]);
            let d1 = parse_atom(arch, ops[1]);
            let stride = i64::from(d0.size.max(4));
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, &mut seq, mem_op, None, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let slot1 = mem_slot_with_offset(arch, addr, &mut seq, &slot0, stride, out);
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
                if is_stack_pointer(&base_var) {
                    adjust_sp_frame(frame, post_off);
                }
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
                adjust_sp_frame(frame, -i64::from(w));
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
                    inputs: vec![VarNode::stack(frame.sp_delta, w), r],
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
                    inputs: vec![VarNode::stack(frame.sp_delta, w)],
                    note: None,
                });
                adjust_sp_frame(frame, i64::from(w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(sp.clone()),
                    inputs: vec![sp.clone(), VarNode::constant(u64::from(w), w)],
                    note: None,
                });
            }
        }
        "ubfx" | "sbfx" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let lsb = immediate(ops[2]).unwrap_or(0);
            let width = immediate(ops[3]).unwrap_or(1).clamp(1, 64);
            let mask = if width >= 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let shifted = if lsb > 0 {
                let t = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem == "sbfx" { Op::AShr } else { Op::LShr },
                    output: Some(t.clone()),
                    inputs: vec![src, VarNode::constant(lsb, w)],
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
        "bfi" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let lsb = immediate(ops[2]).unwrap_or(0);
            let width = immediate(ops[3]).unwrap_or(1).clamp(1, 64);
            let field_mask = if width >= 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let cleared = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(cleared.clone()),
                inputs: vec![
                    dst.clone(),
                    VarNode::constant(!(field_mask.wrapping_shl(lsb as u32)), dst.size),
                ],
                note: None,
            });
            let masked_src = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(masked_src.clone()),
                inputs: vec![src, VarNode::constant(field_mask, dst.size)],
                note: None,
            });
            let positioned = if lsb > 0 {
                let t = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(t.clone()),
                    inputs: vec![masked_src, VarNode::constant(lsb, w)],
                    note: None,
                });
                t
            } else {
                masked_src
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![cleared, positioned],
                note: None,
            });
        }
        "extr" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rm = parse_atom(arch, ops[2]);
            let lsb = immediate(ops[3]).unwrap_or(0);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(dst),
                inputs: vec![rm, VarNode::constant(lsb, w)],
                note: None,
            });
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
            let (cmp_op, l, r, cmp_note) = condition_from_suffix(&suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: cmp_note,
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
            let (cmp_op, l, r, cmp_note) = condition_from_suffix(&suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: cmp_note,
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
                let (addr_n, _) =
                    mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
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
            let (cmp_op, l, r, cmp_note) = condition_from_suffix(suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: cmp_note,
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
            let (cmp_op, l, r, cmp_note) = condition_from_suffix(suffix, last_cmp.as_ref());
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond.clone()),
                inputs: vec![l, r],
                note: cmp_note,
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
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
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
        | "or" | "orr" | "orrs" | "ori" | "xor" | "eor" | "eors" | "xori" | "xorps" | "xorpd"
        | "pxor" | "shl" | "lsl" | "sll" | "slli" | "shr" | "lsr" | "srl" | "srli" | "sar"
        | "asr" | "sra" | "srai" | "fadd" | "fsub" | "fmul" | "fdiv" | "addss" | "addsd"
        | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
            if ops.len() >= 2 =>
        {
            let op = match mnem {
                "add" | "adds" | "addi" | "addw" | "addiw" | "c.addi" | "c.add" => Op::Add,
                "sub" | "subw" | "c.sub" => Op::Sub,
                "mul" | "imul" => Op::Mul,
                "sdiv" => Op::SDiv,
                "udiv" => Op::UDiv,
                "fadd" | "addss" | "addsd" => Op::FAdd,
                "fsub" | "subss" | "subsd" => Op::FSub,
                "fmul" | "mulss" | "mulsd" => Op::FMul,
                "fdiv" | "divss" | "divsd" => Op::FDiv,
                "rem" => Op::SRem,
                "remu" => Op::URem,
                "and" | "ands" | "andi" => Op::And,
                "or" | "orr" | "orrs" | "ori" => Op::Or,
                "xor" | "eor" | "eors" | "xori" | "xorps" | "xorpd" | "pxor" => Op::Xor,
                "shl" | "lsl" | "sll" | "slli" => Op::Shl,
                "shr" | "lsr" | "srl" | "srli" => Op::LShr,
                _ => Op::AShr,
            };
            let mut dst = parse_atom(arch, ops[0]);
            if matches!(mnem, "addss" | "subss" | "mulss" | "divss") {
                dst.size = 4;
            } else if matches!(mnem, "addsd" | "subsd" | "mulsd" | "divsd") {
                dst.size = 8;
            }
            let (mut lhs, mut rhs) = if ops.len() >= 4 {
                let lhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[1],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                let mut rhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[2],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                if let Some(sh) = parse_lsl_shift(&ops[3..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (lhs, rhs)
            } else if ops.len() == 3 && parse_lsl_shift(&ops[2..]).is_none() {
                (
                    eval_operand(
                        arch,
                        addr,
                        &mut seq,
                        ops[1],
                        insn.data_target,
                        w,
                        frame,
                        out,
                    ),
                    eval_operand(
                        arch,
                        addr,
                        &mut seq,
                        ops[2],
                        insn.data_target,
                        w,
                        frame,
                        out,
                    ),
                )
            } else if ops.len() == 3 {
                let mut rhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[1],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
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
                        &mut seq,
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

            // Track stack-pointer / frame-pointer frame offsets cleanly across basic blocks
            if is_stack_pointer(&dst) && is_stack_pointer(&lhs) && rhs.space == Space::Constant {
                let delta = match op {
                    Op::Add => rhs.offset as i64,
                    Op::Sub => -(rhs.offset as i64),
                    _ => 0,
                };
                if delta != 0 {
                    adjust_sp_frame(frame, delta);
                }
            } else if is_frame_pointer(&dst)
                && is_stack_pointer(&lhs)
                && rhs.space == Space::Constant
            {
                let delta = match op {
                    Op::Add => rhs.offset as i64,
                    Op::Sub => -(rhs.offset as i64),
                    _ => 0,
                };
                frame.fp_delta = Some(frame.sp_delta.saturating_add(delta));
            } else if matches!(mnem, "add" | "sub" | "addi" | "c.addi")
                && !is_stack_pointer(&dst)
                && !is_frame_pointer(&dst)
                && rhs.space == Space::Constant
            {
                let delta = match op {
                    Op::Add => rhs.offset as i64,
                    Op::Sub => -(rhs.offset as i64),
                    _ => 0,
                };
                let eff = if is_stack_pointer(&lhs) {
                    Some(frame.sp_delta.saturating_add(delta))
                } else if is_frame_pointer(&lhs) {
                    frame.fp_delta.map(|fp| fp.saturating_add(delta))
                } else {
                    None
                };
                if let Some(eff_off) = eff {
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
            if matches!(mnem, "adds" | "ands" | "orrs" | "eors") || x86_flag_update {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "bswap" | "bsf" | "bsr" | "tzcnt" | "lzcnt" | "cbw" | "fneg" | "fabs" | "scvtf"
        | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvt" | "cvtsi2ss" | "cvtsi2sd" | "cvttss2si"
        | "cvttsd2si" | "cvtss2si" | "cvtsd2si"
            if !ops.is_empty() =>
        {
            let mut dst = parse_atom(arch, ops[0]);
            let mut src = ops
                .get(1)
                .map_or_else(|| dst.clone(), |s| parse_atom(arch, s));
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
        "bt" | "bts" | "btr" if ops.len() >= 2 => {
            let l = parse_atom(arch, ops[0]);
            let bit = immediate(ops[1]).unwrap_or(0).min(63);
            let mask = 1u64 << bit;
            let t = next_temp(addr, &mut seq, l.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(t.clone()),
                inputs: vec![l.clone(), VarNode::constant(mask, l.size)],
                note: None,
            });
            *last_cmp = Some(CmpState::int(t, VarNode::constant(0, w)));
            if mnem == "bts" {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(l.clone()),
                    inputs: vec![l, VarNode::constant(mask, w)],
                    note: None,
                });
            } else if mnem == "btr" {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(l.clone()),
                    inputs: vec![l, VarNode::constant(!mask, w)],
                    note: None,
                });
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
            *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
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
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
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

fn parse_sp_arg_offset(operand: &str) -> Option<i64> {
    let trimmed = operand.trim();
    let start = trimmed.find('[')?;
    let end = trimmed[start + 1..].find(']')?;
    let inner = trimmed[start + 1..start + 1 + end].trim();
    let normalized = inner.replace(',', " ");
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    let &base = tokens.first()?;
    if !matches!(base, "rsp" | "esp" | "sp" | "$sp") {
        return None;
    }
    let off = if tokens.len() == 1 {
        0
    } else if tokens.len() == 3 && matches!(tokens[1], "+" | "-") {
        let mag = immediate(tokens[2])? as i64;
        if tokens[1] == "-" { -mag } else { mag }
    } else if tokens.len() == 2 {
        let cleaned = tokens[1].trim_start_matches('#');
        if let Some(neg) = cleaned.strip_prefix('-') {
            -(immediate(neg)? as i64)
        } else {
            immediate(cleaned)? as i64
        }
    } else {
        return None;
    };
    ((0..64).contains(&off) && off % 8 == 0).then_some(off)
}

fn parse_stack_slot(inner: &str, w: u16, frame: FrameOffsets) -> Option<VarNode> {
    let normalized = inner.replace(',', " ");
    let tokens: Vec<&str> = normalized.split_whitespace().collect();
    if let Some(&base) = tokens.first()
        && matches!(
            base,
            "rsp" | "esp" | "sp" | "$sp" | "rbp" | "ebp" | "x29" | "fp"
        )
    {
        let raw_off = if tokens.len() == 1 {
            0
        } else if tokens.len() == 3 && matches!(tokens[1], "+" | "-") {
            let mag = immediate(tokens[2])? as i64;
            if tokens[1] == "-" { -mag } else { mag }
        } else if tokens.len() == 2 {
            let cleaned = tokens[1].trim_start_matches('#');
            if let Some(neg) = cleaned.strip_prefix('-') {
                -(immediate(neg)? as i64)
            } else {
                immediate(cleaned)? as i64
            }
        } else {
            return None;
        };
        let adjusted = if matches!(base, "rsp" | "esp" | "sp" | "$sp") {
            frame.sp_delta.saturating_add(raw_off)
        } else {
            frame
                .fp_delta
                .map_or(raw_off, |fp| fp.saturating_add(raw_off))
        };
        return Some(VarNode::stack(adjusted, w));
    }
    None
}

fn condition_from_suffix(
    suffix: &str,
    last_cmp: Option<&CmpState>,
) -> (Op, VarNode, VarNode, Option<String>) {
    let cmp = last_cmp
        .cloned()
        .unwrap_or_else(|| CmpState::int(VarNode::reg("flags", 1), VarNode::constant(0, 1)));
    let l = cmp.lhs;
    let r = cmp.rhs;
    if cmp.is_fp {
        let sym = match suffix {
            "eq" | "e" | "z" => "==",
            "ne" | "nz" => "!=",
            "lt" | "l" | "nge" | "mi" | "lo" | "cc" | "b" | "c" | "nae" => "<",
            "le" | "ng" | "ls" | "be" | "na" => "<=",
            "gt" | "g" | "nle" | "hi" | "a" | "nbe" => ">",
            "ge" | "nl" | "pl" | "hs" | "cs" | "ae" | "nb" | "nc" => ">=",
            _ => "!=",
        };
        return (Op::FCmp, l, r, Some(sym.to_owned()));
    }
    let (op, a, b) = match suffix {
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
    };
    (op, a, b, None)
}

fn derive_branch_condition(
    arch: Architecture,
    mnem: &str,
    ops: &[&str],
    last_cmp: Option<&CmpState>,
) -> (Op, VarNode, VarNode, Option<String>) {
    let w = word_bytes(arch);
    match mnem {
        "cbz" | "c.beqz" if !ops.is_empty() => (
            Op::Eq,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "cbnz" | "c.bnez" if !ops.is_empty() => (
            Op::Ne,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "beq" if ops.len() >= 2 => (
            Op::Eq,
            parse_atom(arch, ops[0]),
            parse_atom(arch, ops[1]),
            None,
        ),
        "bne" if ops.len() >= 2 => (
            Op::Ne,
            parse_atom(arch, ops[0]),
            parse_atom(arch, ops[1]),
            None,
        ),
        "blt" if ops.len() >= 2 => (
            Op::SLt,
            parse_atom(arch, ops[0]),
            parse_atom(arch, ops[1]),
            None,
        ),
        "bltu" if ops.len() >= 2 => (
            Op::ULt,
            parse_atom(arch, ops[0]),
            parse_atom(arch, ops[1]),
            None,
        ),
        "bge" if ops.len() >= 2 => (
            Op::SLe,
            parse_atom(arch, ops[1]),
            parse_atom(arch, ops[0]),
            None,
        ),
        "bgeu" if ops.len() >= 2 => (
            Op::ULe,
            parse_atom(arch, ops[1]),
            parse_atom(arch, ops[0]),
            None,
        ),
        _ => {
            let suffix = mnem
                .strip_prefix("b.")
                .or_else(|| mnem.strip_prefix('j'))
                .unwrap_or(mnem);
            condition_from_suffix(suffix, last_cmp)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_insn(address: u64, mnemonic: &str, operands: &str, flow: Flow) -> Instruction {
        Instruction {
            address,
            size: 4,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow,
            target: None,
            data_target: None,
        }
    }

    #[test]
    fn infer_entry_arity_detects_live_in_abi_parameters() {
        let insns = vec![
            mk_insn(0x1000, "add", "w0, w0, w1", Flow::Linear),
            mk_insn(0x1004, "mov", "x2, #0", Flow::Linear),
            mk_insn(0x1008, "ret", "", Flow::Return),
        ];
        assert_eq!(
            infer_entry_arity(Architecture::Arm64, &insns, &["x0", "x1", "x2", "x3"]),
            2
        );
    }

    #[test]
    fn arm64_frame_pointer_offset_and_vararg_sp_store_lift_cleanly() {
        let mut call = mk_insn(0x1010, "bl", "0x2000", Flow::Call);
        call.target = Some(0x2000);
        let insns = vec![
            mk_insn(0x1000, "sub", "sp, sp, #0x40", Flow::Linear),
            mk_insn(0x1004, "add", "x29, sp, #0x30", Flow::Linear),
            mk_insn(0x1008, "sub", "x8, x29, #0x20", Flow::Linear),
            mk_insn(0x100c, "str", "x8, [sp]", Flow::Linear),
            call,
        ];
        let mut zir = lift_blocks("caller", Architecture::Arm64, &[(0x1000, &insns, vec![])]);
        assert!(
            zir.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::Copy && i.note.as_deref() == Some("addr_of"))
        );
        let arities = BTreeMap::from([(0x2000u64, 1usize)]);
        let varargs = BTreeSet::from([0x2000u64]);
        attach_call_arguments_with_varargs(&mut zir, &["x0", "x1", "x2", "x3"], &arities, &varargs);
        let call_insn = zir.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(call_insn.inputs.len(), 3); // target + x0 + vararg sp+0
        assert!(
            zir.blocks[0]
                .insns
                .iter()
                .all(|i| i.op != Op::Store || i.note.as_deref() != Some("sp_arg:0"))
        );
    }
}
