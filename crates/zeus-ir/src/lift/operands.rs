use super::*;
use crate::frame::intel_base;
use zeus_arch::x86::operand_width;

pub(crate) fn word_bytes(arch: Architecture) -> u16 {
    u16::from(arch.bits() / 8).max(2)
}

pub fn return_reg(arch: Architecture) -> VarNode {
    let w = word_bytes(arch);
    match arch {
        Architecture::Arm64 => VarNode::reg("x0", 8),
        Architecture::Arm | Architecture::Thumb => VarNode::reg("r0", 4),
        Architecture::X86 => VarNode::reg("eax", 4),
        Architecture::X86_64 => VarNode::reg("rax", 8),
        Architecture::RiscV32 | Architecture::RiscV64 => VarNode::reg("a0", w),
        Architecture::Mips32 | Architecture::Mips64 => VarNode::reg("v0", w),
        Architecture::Avr => VarNode::reg("r24", 2),
        Architecture::Mos6502 | Architecture::Z80 | Architecture::Sm83 | Architecture::Mcs51 => {
            VarNode::reg("a", 1)
        }
        Architecture::Wdc65816 => VarNode::reg("c", 2),
        Architecture::M68k => VarNode::reg("d0", 4),
        Architecture::PowerPc32
        | Architecture::PowerPc64
        | Architecture::PowerPcVle
        | Architecture::CellSpu => VarNode::reg("r3", w),
        Architecture::SuperH => VarNode::reg("r0", 4),
        Architecture::Xtensa => VarNode::reg("a2", 4),
        Architecture::TriCore => VarNode::reg("d2", 4),
        Architecture::Rh850 => VarNode::reg("r10", 4),
        Architecture::Hcs12 => VarNode::reg("d", 2),
        Architecture::C166 => VarNode::reg("r4", 2),
        Architecture::Rx => VarNode::reg("r1", 4),
        Architecture::TiC28x => VarNode::reg("acc", 4),
        Architecture::GtmMcs => VarNode::reg("r0", 4),
        Architecture::Rl78 => VarNode::reg("ax", 2),
        Architecture::Sparc32 | Architecture::Sparc64 => VarNode::reg("o0", w),
        Architecture::S390x => VarNode::reg("r2", 8),
        Architecture::Hexagon => VarNode::reg("r0", 4),
        Architecture::Ebpf => VarNode::reg("r0", 8),
        Architecture::Wasm => VarNode::reg("r0", 4),
        Architecture::Other(_) => VarNode::reg("ret", w),
    }
}

pub(super) fn sp_reg(arch: Architecture) -> VarNode {
    let w = word_bytes(arch);
    match arch {
        Architecture::X86 => VarNode::reg("esp", 4),
        Architecture::X86_64 => VarNode::reg("rsp", 8),
        Architecture::Mips32 | Architecture::Mips64 => VarNode::reg("sp", w),
        Architecture::Mos6502 | Architecture::Wdc65816 => VarNode::reg("s", w),
        Architecture::M68k => VarNode::reg("a7", 4),
        Architecture::PowerPc32
        | Architecture::PowerPc64
        | Architecture::PowerPcVle
        | Architecture::CellSpu => VarNode::reg("r1", w),
        Architecture::SuperH | Architecture::S390x => VarNode::reg("r15", w),
        Architecture::Xtensa => VarNode::reg("a1", 4),
        Architecture::TriCore => VarNode::reg("a10", 4),
        Architecture::Rh850 => VarNode::reg("r3", 4),
        Architecture::Rx => VarNode::reg("r0", 4),
        Architecture::TiC28x | Architecture::Rl78 => VarNode::reg("sp", 2),
        Architecture::GtmMcs => VarNode::reg("sp", 4),
        Architecture::Sparc32 | Architecture::Sparc64 => VarNode::reg("o6", w),
        Architecture::Hexagon => VarNode::reg("r29", 4),
        Architecture::Ebpf => VarNode::reg("r10", 8),
        _ => VarNode::reg("sp", w),
    }
}

pub(super) fn next_temp(addr: u64, seq: &mut u64, size: u16) -> VarNode {
    debug_assert!(*seq < SLEIGH_TEMP_SLOT);
    let value = instruction_temp(addr, *seq, size);
    *seq += 1;
    value
}

pub(super) fn parse_atom(arch: Architecture, text: &str) -> VarNode {
    let trimmed = text.trim();
    let w = word_bytes(arch);
    if trimmed == "wzr" {
        return VarNode::constant(0, 4);
    }
    if matches!(trimmed, "xzr" | "zero" | "$zero")
        || (matches!(arch, Architecture::Mips32 | Architecture::Mips64) && trimmed == "$r0")
    {
        return VarNode::constant(0, w);
    }
    let no_hash = trimmed.trim_start_matches('#');
    if let Some(neg) = no_hash.strip_prefix('-')
        && let Some(val) = immediate(neg)
    {
        return VarNode::constant(val.wrapping_neg(), w);
    }
    if let Some(val) = immediate(trimmed) {
        return VarNode::constant(val, w);
    }
    if no_hash.contains('.')
        && let Ok(fval) = no_hash.parse::<f64>()
    {
        return VarNode::constant(fval.to_bits(), 8);
    }
    let reg_size = match arch {
        Architecture::X86 | Architecture::X86_64 => {
            operand_width(trimmed).map(|bits| bits / 8).or_else(|| {
                if trimmed
                    .strip_prefix('k')
                    .is_some_and(|n| n.parse::<u8>().is_ok_and(|k| k < 8))
                {
                    return Some(8);
                }
                ["xmm", "ymm", "zmm"]
                    .into_iter()
                    .zip([16, 32, 64])
                    .find_map(|(prefix, bytes)| {
                        trimmed
                            .strip_prefix(prefix)?
                            .parse::<u8>()
                            .ok()
                            .map(|_| bytes)
                    })
            })
        }
        Architecture::Arm64 => arm64_register_bytes(trimmed),
        Architecture::RiscV32 | Architecture::RiscV64 => {
            ext::riscv_reg_bytes(&trimmed.to_ascii_lowercase())
        }
        _ => None,
    }
    .unwrap_or(w);
    let canonical = canonical_reg_name(arch, trimmed);
    VarNode::reg(canonical, reg_size)
}

pub(super) fn parse_fp_atom(arch: Architecture, text: &str, fp_bytes: u16) -> VarNode {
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

pub(crate) fn canonical_reg_name(arch: Architecture, reg: &str) -> String {
    let lower = reg.trim().to_ascii_lowercase();
    match arch {
        Architecture::RiscV32 | Architecture::RiscV64 => {
            if let Some(canon) = ext::canonical_riscv_reg(&lower) {
                return canon.into();
            }
            lower
        }
        Architecture::X86 | Architecture::X86_64 => match lower.as_str() {
            "eax" | "ax" | "al" if arch == Architecture::X86_64 => "rax".into(),
            "ebx" | "bx" | "bl" if arch == Architecture::X86_64 => "rbx".into(),
            "ecx" | "cx" | "cl" if arch == Architecture::X86_64 => "rcx".into(),
            "edx" | "dx" | "dl" if arch == Architecture::X86_64 => "rdx".into(),
            "ax" | "al" if arch == Architecture::X86 => "eax".into(),
            "bx" | "bl" if arch == Architecture::X86 => "ebx".into(),
            "cx" | "cl" if arch == Architecture::X86 => "ecx".into(),
            "dx" | "dl" if arch == Architecture::X86 => "edx".into(),
            "si" if arch == Architecture::X86 => "esi".into(),
            "di" if arch == Architecture::X86 => "edi".into(),
            "bp" if arch == Architecture::X86 => "ebp".into(),
            "sp" if arch == Architecture::X86 => "esp".into(),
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
        Architecture::Arm64 => crate::arm64::canonical_register(&lower),
        Architecture::Arm | Architecture::Thumb => zeus_core::arch::arm32_register(&lower),
        Architecture::Mips32 | Architecture::Mips64 => {
            let stripped = lower.strip_prefix('$').unwrap_or(&lower);
            match stripped {
                "s8" => "fp".into(),
                other => other.to_owned(),
            }
        }
        _ => lower,
    }
}

pub(super) fn arm64_register_bytes(reg: &str) -> Option<u16> {
    if reg == "wsp" {
        return Some(4);
    }
    let (prefix, index) = reg.split_at_checked(1)?;
    if index.parse::<u8>().ok()? > 31 {
        return None;
    }
    match prefix {
        "b" => Some(1),
        "h" => Some(2),
        "s" | "w" => Some(4),
        "d" | "x" => Some(8),
        "q" | "v" => Some(16),
        "z" => Some(64),
        "p" => Some(8),
        _ => None,
    }
}

pub(super) fn parse_lsl_shift(tokens: &[&str]) -> Option<u32> {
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

pub(super) fn is_arm_shift_token(tok: &str) -> bool {
    let lower = tok.trim().to_ascii_lowercase();
    let head = lower
        .split_once(char::is_whitespace)
        .map_or(lower.as_str(), |(k, _)| k);
    matches!(
        head,
        "lsl"
            | "lsr"
            | "asr"
            | "ror"
            | "rrx"
            | "sxtb"
            | "sxth"
            | "sxtw"
            | "sxtx"
            | "uxtb"
            | "uxth"
            | "uxtw"
            | "uxtx"
    )
}

pub(super) fn emit_address_calc(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    base_str: &str,
    delta: i64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let w = word_bytes(arch);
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
pub(super) fn mem_expr_ir(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    operand: &str,
    data_target: Option<u64>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> (VarNode, Option<(VarNode, i64)>) {
    let w = word_bytes(arch);
    let trimmed = operand.trim();
    if matches!(arch, Architecture::X86 | Architecture::X86_64)
        && let Some(start) = trimmed.find('[')
        && let Some(segment) = trimmed[..start].trim().strip_suffix(':')
        && let Some(segment) = segment.split_whitespace().last()
    {
        let (address, _) = mem_expr_ir(
            arch,
            addr,
            seq,
            &trimmed[start..],
            data_target,
            Frame::default(),
            out,
        );
        let effective = next_temp(addr, seq, w);
        out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(effective.clone()),
            inputs: vec![VarNode::reg(format!("{segment}_base"), w), address],
            note: None,
        });
        return (effective, None);
    }
    if let Some(target) = data_target {
        return (VarNode::constant(target, w), None);
    }
    if matches!(
        arch,
        Architecture::RiscV32 | Architecture::RiscV64 | Architecture::Mips32 | Architecture::Mips64
    ) && let Some((offset, base)) = trimmed.strip_suffix(')').and_then(|v| v.split_once('('))
        && let Some(offset) = if offset.is_empty() {
            Some(0)
        } else {
            signed_imm(offset)
        }
    {
        let base = base.trim();
        let address = frame.relative_offset(arch, base, offset).map_or_else(
            || emit_address_calc(arch, addr, seq, base, offset, out),
            |offset| VarNode::stack(offset, w),
        );
        return (address, None);
    }
    let pre_index = trimmed.ends_with('!');
    if let Some(start) = trimmed.find('[')
        && let Some(end) = trimmed[start + 1..].find(']')
    {
        let inner = trimmed[start + 1..start + 1 + end].trim();
        let parts = split_operands(inner);
        let simple = if let [base, offset] = parts.as_slice() {
            signed_imm(offset).map(|offset| (*base, offset))
        } else {
            (parts.len() == 1)
                .then(|| intel_base(&trimmed[start..=start + 1 + end]))
                .flatten()
        };
        if let Some((base, offset)) = simple {
            let pre_update = pre_index.then(|| (parse_atom(arch, base), offset));
            let address = frame.relative_offset(arch, base, offset).map_or_else(
                || emit_address_calc(arch, addr, seq, base, offset, out),
                |offset| VarNode::stack(offset, w),
            );
            return (address, pre_update);
        }

        // Check ARM/ARM64 comma form `[x8, #0x8]`, `[x8, x9, lsl #3]`, or `[x11, w12, sxtw #3]`
        if let [base_s, index, rest @ ..] = parts.as_slice() {
            let base_var = parse_atom(arch, base_s);
            let idx_var = parse_atom(arch, index);
            let shifted_idx = if matches!(
                arch,
                Architecture::Arm64 | Architecture::Arm | Architecture::Thumb
            ) && !rest.is_empty()
            {
                let modifier = rest.join(" ").to_ascii_lowercase();
                if let Some(modified) =
                    arm64_flags::modified(idx_var.clone(), w, Some(&modifier), addr, seq, out)
                {
                    modified
                } else if let Some(shift) = parse_lsl_shift(rest)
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
                }
            } else if let Some(shift) = parse_lsl_shift(rest)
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
                inputs: vec![base_var, shifted_idx],
                note: None,
            });
            return (t, None);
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
                return (expr, None);
            }
        }

        // Single-register indirect `[x8]` or `[rdi]`
        return (parse_atom(arch, inner), None);
    }
    (parse_atom(arch, operand), None)
}

pub(super) fn mem_operand_bytes(op: &str, default_w: u16) -> u16 {
    operand_width(op).map_or(default_w, |bits| bits / 8)
}

#[allow(clippy::too_many_arguments)]
pub(super) fn eval_operand(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    op_str: &str,
    data_target: Option<u64>,
    default_size: u16,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let trimmed = op_str.trim();
    if matches!(arch, Architecture::Arm | Architecture::Thumb) && trimmed.eq_ignore_ascii_case("pc")
    {
        let pc_val = if arch == Architecture::Arm {
            addr.wrapping_add(8)
        } else {
            addr.wrapping_add(4)
        };
        return VarNode::constant(pc_val, default_size);
    }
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

pub(super) fn emit_writeback(addr: u64, base: VarNode, delta: i64, w: u16, out: &mut Vec<ZirInsn>) {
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

pub(super) fn emit_post_index(
    arch: Architecture,
    addr: u64,
    memory: &str,
    offset: Option<&str>,
    out: &mut Vec<ZirInsn>,
) {
    if let Some(delta) = offset.and_then(signed_imm)
        && let Some(base) = memory
            .trim()
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        && !base.contains(',')
    {
        emit_writeback(addr, parse_atom(arch, base), delta, word_bytes(arch), out);
    }
}

pub(super) fn emit_load(
    addr: u64,
    seq: &mut u64,
    slot: VarNode,
    dst: VarNode,
    bytes: u16,
    signed: bool,
    out: &mut Vec<ZirInsn>,
) {
    let value = if dst.size == bytes {
        dst.clone()
    } else {
        next_temp(addr, seq, bytes)
    };
    out.push(ZirInsn {
        address: addr,
        op: Op::Load,
        output: Some(value.clone()),
        inputs: vec![slot],
        note: None,
    });
    if value != dst {
        let op = match (bytes > dst.size, signed) {
            (true, _) => Op::Trunc,
            (false, true) => Op::SExt,
            (false, false) => Op::ZExt,
        };
        out.push(ZirInsn {
            address: addr,
            op,
            output: Some(dst),
            inputs: vec![value],
            note: None,
        });
    }
}

pub(super) fn mem_slot_with_offset(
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

pub(super) fn unimplemented(insn: &Instruction) -> ZirInsn {
    ZirInsn {
        address: insn.address,
        op: Op::Unimplemented,
        output: None,
        inputs: vec![],
        note: Some(if insn.operands.is_empty() {
            insn.mnemonic.clone()
        } else {
            format!("{} {}", insn.mnemonic, insn.operands)
        }),
    }
}

pub(super) fn parse_sp_arg_offset(operand: &str) -> Option<i64> {
    let trimmed = operand.trim();
    if let Some((off_s, base_s)) = trimmed.strip_suffix(')').and_then(|v| v.split_once('(')) {
        let base = base_s.trim();
        let offset = if off_s.trim().is_empty() {
            0
        } else {
            signed_imm(off_s.trim())?
        };
        if base == "$sp" && (16..64).contains(&offset) && offset % 4 == 0 {
            return Some(offset);
        }
    }
    let start = trimmed.find('[')?;
    if trimmed[..start].trim().ends_with(':') {
        return None;
    }
    let address = trimmed[start..].trim();
    let (base, offset) = if let Some((base, offset)) = address.split_once(',') {
        (
            base.strip_prefix('[')?.trim(),
            signed_imm(offset.strip_suffix(']')?)?,
        )
    } else {
        intel_base(address)?
    };
    (matches!(base, "rsp" | "esp" | "sp" | "$sp") && (0..64).contains(&offset) && offset % 8 == 0)
        .then_some(offset)
}

pub(super) fn is_cross_block_flag_arch(arch: Architecture) -> bool {
    matches!(
        arch,
        Architecture::PowerPc32
            | Architecture::PowerPc64
            | Architecture::PowerPcVle
            | Architecture::Sparc32
            | Architecture::Sparc64
            | Architecture::M68k
            | Architecture::Avr
            | Architecture::SuperH
            | Architecture::S390x
            | Architecture::Hcs12
            | Architecture::C166
            | Architecture::Rx
            | Architecture::Rl78
    )
}

pub(super) fn cross_block_branch_suffix(mnem: &str) -> Option<&'static str> {
    let raw = mnem
        .strip_prefix("br")
        .or_else(|| mnem.strip_prefix("b."))
        .or_else(|| mnem.strip_prefix('b'))
        .or_else(|| mnem.strip_prefix('j'))?;
    let raw = raw.trim_end_matches('l');
    Some(match raw {
        "eq" | "e" | "z" => "eq",
        "ne" | "nz" => "ne",
        "lt" | "l" => "lt",
        "le" => "le",
        "gt" | "g" => "gt",
        "ge" => "ge",
        "lo" | "lu" | "cs" | "c" => "lo",
        "ls" | "eu" => "ls",
        "hi" | "gu" => "hi",
        "hs" | "geu" | "cc" | "sh" => "hs",
        "mi" => "mi",
        "pl" => "pl",
        "vs" => "vs",
        "vc" => "vc",
        _ => return None,
    })
}

pub(super) fn condition_from_suffix(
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

pub(super) fn derive_branch_condition(
    arch: Architecture,
    mnem: &str,
    ops: &[&str],
    last_cmp: Option<&CmpState>,
) -> (Op, VarNode, VarNode, Option<String>) {
    let w = word_bytes(arch);
    match mnem {
        "cbz" | "c.beqz" | "beqz" if !ops.is_empty() => (
            Op::Eq,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "cbnz" | "c.bnez" | "bnez" if !ops.is_empty() => (
            Op::Ne,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "bteqz" if matches!(arch, Architecture::Mips32 | Architecture::Mips64) => {
            (Op::Eq, VarNode::reg("t8", w), VarNode::constant(0, w), None)
        }
        "btnez" if matches!(arch, Architecture::Mips32 | Architecture::Mips64) => {
            (Op::Ne, VarNode::reg("t8", w), VarNode::constant(0, w), None)
        }
        "bltz" | "bltzl" if !ops.is_empty() => (
            Op::SLt,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "bgez" | "bgezl" if !ops.is_empty() => (
            Op::SLe,
            VarNode::constant(0, w),
            parse_atom(arch, ops[0]),
            None,
        ),
        "blez" | "blezl" if !ops.is_empty() => (
            Op::SLe,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "bgtz" | "bgtzl" if !ops.is_empty() => (
            Op::SLt,
            VarNode::constant(0, w),
            parse_atom(arch, ops[0]),
            None,
        ),
        "beq" | "beql" if ops.len() >= 2 => (
            Op::Eq,
            parse_atom(arch, ops[0]),
            parse_atom(arch, ops[1]),
            None,
        ),
        "bne" | "bnel" if ops.len() >= 2 => (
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

pub(super) fn parse_x86_string_op(mnem: &str) -> Option<(crate::X86StringOp, u8)> {
    use crate::X86StringOp::*;
    match mnem {
        "movsb" => Some((Movs, 1)),
        "movsw" => Some((Movs, 2)),
        "movsd" => Some((Movs, 4)),
        "movsq" => Some((Movs, 8)),
        "stosb" => Some((Stos, 1)),
        "stosw" => Some((Stos, 2)),
        "stosd" => Some((Stos, 4)),
        "stosq" => Some((Stos, 8)),
        "lodsb" => Some((Lods, 1)),
        "lodsw" => Some((Lods, 2)),
        "lodsd" => Some((Lods, 4)),
        "lodsq" => Some((Lods, 8)),
        "scasb" => Some((Scas, 1)),
        "scasw" => Some((Scas, 2)),
        "scasd" => Some((Scas, 4)),
        "scasq" => Some((Scas, 8)),
        "cmpsb" => Some((Cmps, 1)),
        "cmpsw" => Some((Cmps, 2)),
        "cmpsd" => Some((Cmps, 4)),
        "cmpsq" => Some((Cmps, 8)),
        _ => None,
    }
}

pub(super) fn x86_string_inputs(
    arch: Architecture,
    op: crate::X86StringOp,
    repeat: crate::X86Repeat,
) -> Vec<VarNode> {
    use crate::X86StringOp::*;
    let (dst, src, acc, cnt, width) = match arch {
        Architecture::X86_64 => ("rdi", "rsi", "rax", "rcx", 8),
        _ => ("edi", "esi", "eax", "ecx", 4),
    };
    let mut inputs = match op {
        Stos | Scas => vec![VarNode::reg(dst, width), VarNode::reg(acc, width)],
        Movs | Cmps => vec![VarNode::reg(dst, width), VarNode::reg(src, width)],
        Lods => vec![VarNode::reg(src, width)],
    };
    if repeat != crate::X86Repeat::None {
        inputs.push(VarNode::reg(cnt, width));
    }
    inputs
}
