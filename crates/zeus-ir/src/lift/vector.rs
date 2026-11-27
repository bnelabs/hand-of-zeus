use super::{mem_expr_ir, next_temp, parse_atom};
use crate::frame::Frame;
use crate::simd::VectorOp;
use crate::{Op, VarNode, ZirInsn};
use zeus_arch::decode::{Instruction, immediate, signed_immediate};
use zeus_core::arch::Architecture;

fn lane_width(token: &str) -> Option<u8> {
    match token {
        "b" => Some(1),
        "h" => Some(2),
        "s" => Some(4),
        "d" => Some(8),
        _ => None,
    }
}

fn arrangement(token: &str) -> Option<(u16, u8)> {
    let (count, lane) = token.split_at_checked(token.len().checked_sub(1)?)?;
    let count = count.parse::<u16>().ok()?;
    let bytes = lane_width(lane)?;
    let width = count.checked_mul(u16::from(bytes))?;
    matches!(width, 8 | 16).then_some((width, bytes))
}

fn vector_register(register: &str, width: u16) -> Option<VarNode> {
    let unqualified = register.split_once('.').map_or(register, |(name, _)| name);
    let index = unqualified.strip_prefix('v')?.parse::<u8>().ok()?;
    (index < 32).then(|| VarNode::reg(unqualified, width))
}

fn lane_operand(reg: &str) -> Option<(VarNode, u8, u8)> {
    let (_, shape) = reg.split_once('.')?;
    let (lane, index) = shape.split_once('[')?;
    let width = lane_width(lane)?;
    let index = index.strip_suffix(']')?.parse::<u8>().ok()?;
    (index < 16 / width).then_some((vector_register(reg, 16)?, index, width))
}

pub(super) fn arm(
    instruction: &Instruction,
    operands: &[&str],
    out: &mut Vec<ZirInsn>,
) -> Option<bool> {
    let mnemonic = &instruction.mnemonic;
    let (name, shape) = mnemonic
        .split_once('.')
        .map_or((mnemonic.as_str(), None), |(n, s)| (n, Some(s)));
    let first = *operands.first()?;
    let second = *operands.get(1)?;
    let operand_shape = first
        .split_once('.')
        .and_then(|(_, shape)| arrangement(shape));
    let shape = operand_shape.or_else(|| shape.and_then(arrangement));
    let address = instruction.address;
    let mut emit = |op, destination, inputs| {
        out.push(ZirInsn {
            address,
            op,
            output: Some(destination),
            inputs,
            note: None,
        });
        Some(true)
    };

    if let Some((destination, lane, bytes)) = lane_operand(first)
        && matches!(name, "ins" | "mov")
    {
        if lane_operand(second).is_some() {
            return Some(false);
        }
        let mut value = parse_atom(Architecture::Arm64, second);
        value.size = u16::from(bytes);
        return emit(
            Op::Vector(VectorOp::Insert { lane, bytes }),
            destination.clone(),
            vec![destination, value],
        );
    }
    if let Some((source, lane, bytes)) = lane_operand(second) {
        if matches!(name, "umov" | "mov") && (first.starts_with('w') || first.starts_with('x')) {
            return emit(
                Op::Vector(VectorOp::Extract { lane, bytes }),
                parse_atom(Architecture::Arm64, first),
                vec![source],
            );
        }
        return Some(false);
    }
    let Some((width, bytes)) = shape else {
        return matches!(name, "movi" | "mvni" | "dup" | "ins" | "umov" | "smov").then_some(false);
    };
    let Some(destination) = vector_register(first, width) else {
        return Some(false);
    };
    if matches!(name, "movi" | "mvni") {
        let Some(mut value) =
            immediate(second).or_else(|| signed_immediate(second).map(|n| n as u64))
        else {
            return Some(false);
        };
        if let Some(modifier) = operands.get(2) {
            let Some((shift, amount)) = modifier.split_once(char::is_whitespace) else {
                return Some(false);
            };
            let Some(amount) = immediate(amount).filter(|&n| n < u64::from(bytes) * 8) else {
                return Some(false);
            };
            value <<= amount;
            match shift {
                "lsl" => {}
                "msl" => value |= (1 << amount) - 1,
                _ => return Some(false),
            }
        }
        if name == "mvni" {
            value = !value;
        }
        return emit(
            Op::Vector(VectorOp::Splat(bytes)),
            destination,
            vec![VarNode::constant(value, u16::from(bytes))],
        );
    }
    if name == "dup" {
        let mut source = parse_atom(Architecture::Arm64, second);
        source.size = u16::from(bytes);
        return emit(
            Op::Vector(VectorOp::Splat(bytes)),
            destination,
            vec![source],
        );
    }
    let operation = match name {
        "add" => VectorOp::Add(bytes),
        "sub" => VectorOp::Subtract(bytes),
        "mul" => VectorOp::Multiply(bytes),
        "and" => VectorOp::And,
        "orr" => VectorOp::Or,
        "eor" => VectorOp::Xor,
        _ => return Some(false),
    };
    let lhs = vector_register(second, width);
    let rhs = operands.get(2).and_then(|reg| vector_register(reg, width));
    if let (Some(lhs), Some(rhs)) = (lhs, rhs) {
        if width == 16 && operation == VectorOp::Or && lhs == rhs {
            emit(Op::Copy, destination, vec![lhs])
        } else {
            emit(Op::Vector(operation), destination, vec![lhs, rhs])
        }
    } else {
        Some(false)
    }
}

pub(super) fn x86(
    arch: Architecture,
    instruction: &Instruction,
    operands: &[&str],
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let mnemonic = instruction.mnemonic.as_str();
    let address = instruction.address;
    if mnemonic == "vzeroupper" && operands.is_empty() {
        let count = if arch == Architecture::X86_64 { 16 } else { 8 };
        for index in 0..count {
            let register = format!("xmm{index}");
            out.push(ZirInsn {
                address,
                op: Op::ZExt,
                output: Some(VarNode::reg(&register, 32)),
                inputs: vec![VarNode::reg(&register, 16)],
                note: None,
            });
        }
        return true;
    }
    let vex = mnemonic.starts_with('v');
    let name = mnemonic.strip_prefix('v').unwrap_or(mnemonic);
    let moves = matches!(
        name,
        "movdqa" | "movdqu" | "movaps" | "movups" | "movapd" | "movupd"
    );
    let scalar_move_bytes = match name {
        "movd" => Some(4u16),
        "movq" => Some(8u16),
        _ => None,
    };
    let register = |operand: &str| {
        let (bytes, index) = operand
            .strip_prefix("xmm")
            .map(|index| (16, index))
            .or_else(|| operand.strip_prefix("ymm").map(|index| (32, index)))?;
        let limit = if arch == Architecture::X86_64 { 16 } else { 8 };
        (index.parse::<u8>().ok()? < limit)
            .then(|| parse_atom(arch, operand))
            .filter(|node| node.size == bytes)
    };
    if let (Some(elem_bytes), [dst_op, src_op]) = (scalar_move_bytes, operands)
        && (register(dst_op).is_some() || register(src_op).is_some())
    {
        if dst_op.contains('[') {
            let Some(src_vec) = register(src_op) else {
                return false;
            };
            let (pointer, _) = mem_expr_ir(
                arch,
                address,
                seq,
                dst_op,
                instruction.data_target,
                frame,
                out,
            );
            let trunc = next_temp(address, seq, elem_bytes);
            out.push(ZirInsn {
                address,
                op: Op::Trunc,
                output: Some(trunc.clone()),
                inputs: vec![src_vec],
                note: None,
            });
            out.push(ZirInsn {
                address,
                op: Op::Store,
                output: None,
                inputs: vec![pointer, trunc],
                note: None,
            });
            return true;
        }
        if let Some(mut dst_vec) = register(dst_op) {
            let right = if src_op.contains('[') {
                let (pointer, _) = mem_expr_ir(
                    arch,
                    address,
                    seq,
                    src_op,
                    instruction.data_target,
                    frame,
                    out,
                );
                let loaded = next_temp(address, seq, elem_bytes);
                out.push(ZirInsn {
                    address,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![pointer],
                    note: None,
                });
                loaded
            } else if let Some(src_vec) = register(src_op) {
                let trunc = next_temp(address, seq, elem_bytes);
                out.push(ZirInsn {
                    address,
                    op: Op::Trunc,
                    output: Some(trunc.clone()),
                    inputs: vec![src_vec],
                    note: None,
                });
                trunc
            } else {
                let mut gpr = parse_atom(arch, src_op);
                gpr.size = elem_bytes;
                gpr
            };
            if vex {
                dst_vec.size = 32;
            }
            out.push(ZirInsn {
                address,
                op: Op::ZExt,
                output: Some(dst_vec),
                inputs: vec![right],
                note: None,
            });
            return true;
        }
        if let Some(src_vec) = register(src_op) {
            let mut gpr = parse_atom(arch, dst_op);
            gpr.size = elem_bytes;
            out.push(ZirInsn {
                address,
                op: Op::Trunc,
                output: Some(gpr),
                inputs: vec![src_vec],
                note: None,
            });
            return true;
        }
    }
    let (destination, lhs, rhs, shuffle) = match operands {
        [destination, source, selectors] if matches!(name, "pshufd" | "pshuflw" | "pshufhw") => {
            let Some(selectors) = immediate(selectors).and_then(|value| u8::try_from(value).ok())
            else {
                return false;
            };
            let op = match name {
                "pshufd" => VectorOp::Shuffle32(selectors),
                "pshuflw" => VectorOp::ShuffleLow16(selectors),
                "pshufhw" => VectorOp::ShuffleHigh16(selectors),
                _ => unreachable!(),
            };
            (*destination, None, *source, Some(op))
        }
        [destination, source] if !vex || moves => (*destination, Some(*destination), *source, None),
        [destination, lhs, rhs] if vex && !moves => (*destination, Some(*lhs), *rhs, None),
        _ => return false,
    };
    let Some(width) = register(destination)
        .or_else(|| register(rhs))
        .map(|node| node.size)
    else {
        return false;
    };
    if !vex && width != 16 {
        return false;
    }
    let aligned = (vex && matches!(name, "movdqa" | "movaps" | "movapd"))
        .then(|| "aligned_vector".to_owned());
    if moves && destination.contains('[') {
        let Some(source) = register(rhs).filter(|node| node.size == width) else {
            return false;
        };
        let (pointer, _) = mem_expr_ir(
            arch,
            address,
            seq,
            destination,
            instruction.data_target,
            frame,
            out,
        );
        out.push(ZirInsn {
            address,
            op: Op::Store,
            output: None,
            inputs: vec![pointer, source],
            note: aligned,
        });
        return true;
    }
    let packed_op = |name| {
        Some(match name {
            "paddb" => VectorOp::Add(1),
            "paddw" => VectorOp::Add(2),
            "paddd" => VectorOp::Add(4),
            "paddq" => VectorOp::Add(8),
            "psubb" => VectorOp::Subtract(1),
            "psubw" => VectorOp::Subtract(2),
            "psubd" => VectorOp::Subtract(4),
            "psubq" => VectorOp::Subtract(8),
            "pmullw" => VectorOp::Multiply(2),
            "pmulld" => VectorOp::Multiply(4),
            "pcmpeqb" => VectorOp::Equal(1),
            "pcmpeqw" => VectorOp::Equal(2),
            "pcmpeqd" => VectorOp::Equal(4),
            "pcmpeqq" => VectorOp::Equal(8),
            "pcmpgtb" => VectorOp::SignedGreater(1),
            "pcmpgtw" => VectorOp::SignedGreater(2),
            "pcmpgtd" => VectorOp::SignedGreater(4),
            "pcmpgtq" => VectorOp::SignedGreater(8),
            "punpcklbw" => VectorOp::UnpackLow(1),
            "punpcklwd" => VectorOp::UnpackLow(2),
            "punpckldq" => VectorOp::UnpackLow(4),
            "punpcklqdq" => VectorOp::UnpackLow(8),
            "pand" | "andps" | "andpd" => VectorOp::And,
            "por" | "orps" | "orpd" => VectorOp::Or,
            "pxor" | "xorps" | "xorpd" => VectorOp::Xor,
            _ => return None,
        })
    };
    let operation = if moves {
        None
    } else if let Some(operation) = shuffle.or_else(|| packed_op(name)) {
        Some(operation)
    } else {
        return false;
    };
    let Some(mut dst) = register(destination).filter(|node| node.size == width) else {
        return false;
    };
    let left = lhs.and_then(register).filter(|node| node.size == width);
    if !moves && shuffle.is_none() && left.is_none() {
        return false;
    }
    let right = if rhs.contains('[') {
        let (pointer, _) =
            mem_expr_ir(arch, address, seq, rhs, instruction.data_target, frame, out);
        let loaded = next_temp(address, seq, width);
        out.push(ZirInsn {
            address,
            op: Op::Load,
            output: Some(loaded.clone()),
            inputs: vec![pointer],
            note: aligned,
        });
        loaded
    } else {
        let Some(right) = register(rhs).filter(|node| node.size == width) else {
            return false;
        };
        right
    };
    // A VEX-encoded 128-bit write clears the upper half of the aliased YMM register.
    if vex {
        dst.size = 32;
    }
    let (op, inputs) = if let Some(operation) = operation {
        (
            Op::Vector(operation),
            left.into_iter().chain([right]).collect(),
        )
    } else {
        let op = if dst.size == right.size {
            Op::Copy
        } else {
            Op::ZExt
        };
        (op, vec![right])
    };
    out.push(ZirInsn {
        address,
        op,
        output: Some(dst),
        inputs,
        note: None,
    });
    true
}
