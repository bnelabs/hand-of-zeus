use super::{next_temp, parse_atom, parse_fp_atom};
use crate::arm64::{Condition, FlagOperation, nzcv};
use crate::ir::{Op, Space, VarNode, ZirInsn};
use zeus_arch::decode::immediate;
use zeus_core::arch::Architecture::Arm64;

pub(super) fn lift_shift(
    mnemonic: &str,
    operands: &[&str],
    address: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    let destination = parse_atom(Arm64, operands[0]);
    let source = parse_atom(Arm64, operands[1]);
    let amount = parse_atom(Arm64, operands[2]);
    let width = destination.size;
    let mask = VarNode::constant(u64::from(width) * 8 - 1, width);
    let count = if amount.space == Space::Constant {
        VarNode::constant(amount.offset & mask.offset, width)
    } else {
        let count = next_temp(address, seq, width);
        emit(out, address, Op::And, &count, vec![amount, mask.clone()]);
        count
    };
    let op = match mnemonic {
        "lsl" | "lslv" => Op::Shl,
        "lsr" | "lsrv" => Op::LShr,
        "asr" | "asrv" => Op::AShr,
        _ => {
            let low = next_temp(address, seq, width);
            emit(
                out,
                address,
                Op::LShr,
                &low,
                vec![source.clone(), count.clone()],
            );
            let negated = next_temp(address, seq, width);
            emit(out, address, Op::Neg, &negated, vec![count]);
            let reverse_count = next_temp(address, seq, width);
            emit(out, address, Op::And, &reverse_count, vec![negated, mask]);
            let high = next_temp(address, seq, width);
            emit(out, address, Op::Shl, &high, vec![source, reverse_count]);
            emit(out, address, Op::Or, &destination, vec![low, high]);
            return;
        }
    };
    emit(out, address, op, &destination, vec![source, count]);
}

pub(super) fn condition(
    suffix: &str,
    addr: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> Option<VarNode> {
    let kind = Condition::from_suffix(suffix)?;
    let result = next_temp(addr, seq, 1);
    emit(out, addr, Op::Arm64Condition(kind), &result, vec![nzcv()]);
    Some(result)
}

pub(super) fn lift_writer(
    mnemonic: &str,
    ops: &[&str],
    addr: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let flags = match mnemonic {
        "adds" | "cmn" | "ccmn" => FlagOperation::Add,
        "subs" | "cmp" | "ccmp" | "negs" => FlagOperation::Subtract,
        "ands" | "tst" => FlagOperation::And,
        "bics" => FlagOperation::AndNot,
        "fcmp" | "fcmpe" | "fccmp" | "fccmpe" => FlagOperation::FloatCompare,
        "adcs" | "sbcs" | "ngcs" | "rmif" | "setf8" | "setf16" | "cfinv" | "axflag" | "xaflag" => {
            FlagOperation::Unknown
        }
        "msr"
            if ops
                .first()
                .is_some_and(|arg| arg.eq_ignore_ascii_case("nzcv")) =>
        {
            FlagOperation::Unknown
        }
        _ => return false,
    };
    if lower_writer(flags, mnemonic, ops, addr, seq, out).is_none() {
        out.push(ZirInsn {
            address: addr,
            op: Op::Unimplemented,
            output: None,
            inputs: vec![],
            note: Some(format!("{mnemonic} {}", ops.join(", "))),
        });
        emit(
            out,
            addr,
            Op::Arm64Flags(FlagOperation::Unknown),
            &nzcv(),
            vec![],
        );
    }
    true
}

fn lower_writer(
    flags: FlagOperation,
    mnemonic: &str,
    ops: &[&str],
    addr: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> Option<()> {
    if flags == FlagOperation::Unknown {
        return None;
    }
    let result_op = match mnemonic {
        "adds" => Some(Op::Add),
        "subs" | "negs" => Some(Op::Sub),
        "ands" | "bics" => Some(Op::And),
        _ => None,
    };
    let conditional = matches!(mnemonic, "ccmp" | "ccmn" | "fccmp" | "fccmpe");
    let operands = &ops[usize::from(result_op.is_some()).min(ops.len())..];
    let lhs = parse_atom(Arm64, operands.first()?);
    let size = lhs.size;
    if !matches!(size, 4 | 8) {
        return None;
    }
    let (lhs, rhs) = if flags == FlagOperation::FloatCompare {
        (
            parse_fp_atom(Arm64, operands[0], size),
            parse_fp_atom(Arm64, operands.get(1)?, size),
        )
    } else if mnemonic == "negs" {
        (
            VarNode::constant(0, size),
            modified(lhs, size, operands.get(1).copied(), addr, seq, out)?,
        )
    } else {
        let modifier = if conditional {
            None
        } else {
            operands.get(2).copied()
        };
        (
            lhs,
            modified(
                parse_atom(Arm64, operands.get(1)?),
                size,
                modifier,
                addr,
                seq,
                out,
            )?,
        )
    };

    if conditional {
        let fallback = immediate(operands.get(2)?)?;
        let cond = condition(operands.get(3)?, addr, seq, out)?;
        let calculated = next_temp(addr, seq, 1);
        emit(
            out,
            addr,
            Op::Arm64Flags(flags),
            &calculated,
            vec![lhs, rhs],
        );
        emit(
            out,
            addr,
            Op::Select,
            &nzcv(),
            vec![cond, calculated, VarNode::constant(fallback & 0xf, 1)],
        );
    } else {
        // Read both arithmetic inputs before writing the destination, which may alias either one.
        emit(
            out,
            addr,
            Op::Arm64Flags(flags),
            &nzcv(),
            vec![lhs.clone(), rhs.clone()],
        );
        if let Some(result_op) = result_op {
            let dst = parse_atom(Arm64, ops[0]);
            if dst.space == Space::Register {
                let rhs = if flags == FlagOperation::AndNot {
                    let complement = next_temp(addr, seq, size);
                    emit(out, addr, Op::Not, &complement, vec![rhs]);
                    complement
                } else {
                    rhs
                };
                emit(out, addr, result_op, &dst, vec![lhs, rhs]);
            }
        }
    }
    Some(())
}

pub(super) fn modified(
    mut rhs: VarNode,
    size: u16,
    modifier: Option<&str>,
    addr: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> Option<VarNode> {
    if rhs.space == Space::Constant {
        rhs.size = size;
    }
    let Some(modifier) = modifier else {
        return Some(rhs);
    };
    let (kind, shift) = modifier
        .split_once(char::is_whitespace)
        .unwrap_or((modifier, ""));
    let shift = if shift.is_empty() {
        0
    } else {
        immediate(shift.trim())?
    };
    let bits = u64::from(size) * 8;
    if shift >= bits && !(size == 4 && shift == 32 && matches!(kind, "asr" | "lsr")) {
        return None;
    }
    let op = match kind {
        "lsl" => Op::Shl,
        "lsr" => Op::LShr,
        "asr" => Op::AShr,
        "ror" if shift != 0 => {
            let low = next_temp(addr, seq, size);
            let high = next_temp(addr, seq, size);
            let result = next_temp(addr, seq, size);
            emit(
                out,
                addr,
                Op::LShr,
                &low,
                vec![rhs.clone(), VarNode::constant(shift, size)],
            );
            emit(
                out,
                addr,
                Op::Shl,
                &high,
                vec![rhs, VarNode::constant(bits - shift, size)],
            );
            emit(out, addr, Op::Or, &result, vec![low, high]);
            return Some(result);
        }
        "ror" => return Some(rhs),
        "sxtb" | "sxth" | "sxtw" | "sxtx" | "uxtb" | "uxth" | "uxtw" | "uxtx" => {
            rhs.size = match kind.as_bytes()[3] {
                b'b' => 1,
                b'h' => 2,
                b'w' => 4,
                _ => 8,
            };
            let extended = next_temp(addr, seq, size);
            let op = if kind.starts_with('s') {
                Op::SExt
            } else {
                Op::ZExt
            };
            emit(out, addr, op, &extended, vec![rhs]);
            rhs = extended;
            Op::Shl
        }
        _ => return None,
    };
    if shift == 0 {
        return Some(rhs);
    }
    let result = next_temp(addr, seq, size);
    emit(
        out,
        addr,
        op,
        &result,
        vec![rhs, VarNode::constant(shift, size)],
    );
    Some(result)
}

fn emit(out: &mut Vec<ZirInsn>, address: u64, op: Op, output: &VarNode, inputs: Vec<VarNode>) {
    out.push(ZirInsn {
        address,
        op,
        output: Some(output.clone()),
        inputs,
        note: None,
    });
}
