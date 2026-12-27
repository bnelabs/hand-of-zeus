#![forbid(unsafe_code)]

use super::{next_temp, parse_atom};
use crate::arm64::{FlagOperation, nzcv};
use crate::ir::{Op, VarNode, ZirInsn};
use crate::simd::VectorOp;
use zeus_arch::decode::{Instruction, signed_immediate};
use zeus_core::arch::Architecture::Thumb;

#[derive(Clone, Copy)]
struct FpReg {
    index: u8,
    bytes: u16,
}

impl FpReg {
    fn parse(text: &str) -> Option<Self> {
        let bytes = match text.as_bytes().first()? {
            b's' => 4,
            b'd' => 8,
            _ => return None,
        };
        let index = text.get(1..)?.parse().ok()?;
        (index < 32).then_some(Self { index, bytes })
    }

    fn node(self) -> VarNode {
        let prefix = if self.bytes == 4 { 's' } else { 'd' };
        VarNode::reg(format!("{prefix}{}", self.index), self.bytes)
    }

    fn halves(self) -> Option<(VarNode, VarNode)> {
        (self.bytes == 8 && self.index < 16).then(|| {
            let low = self.index * 2;
            (
                VarNode::reg(format!("s{low}"), 4),
                VarNode::reg(format!("s{}", low + 1), 4),
            )
        })
    }
}

struct Lower<'a> {
    address: u64,
    seq: &'a mut u64,
    out: &'a mut Vec<ZirInsn>,
}

impl Lower<'_> {
    fn emit(&mut self, op: Op, output: Option<VarNode>, inputs: Vec<VarNode>) {
        self.out.push(ZirInsn {
            address: self.address,
            op,
            output,
            inputs,
            note: None,
        });
    }

    fn temp(&mut self, op: Op, size: u16, inputs: Vec<VarNode>) -> VarNode {
        let destination = next_temp(self.address, self.seq, size);
        self.emit(op, Some(destination.clone()), inputs);
        destination
    }

    fn read(&mut self, reg: FpReg) -> VarNode {
        let Some((low, high)) = reg.halves() else {
            return reg.node();
        };
        let low = self.temp(Op::ZExt, 8, vec![low]);
        let high = self.temp(Op::ZExt, 8, vec![high]);
        let high = self.temp(Op::Shl, 8, vec![high, VarNode::constant(32, 8)]);
        let value = self.temp(Op::Or, 8, vec![low, high]);
        self.out.last_mut().expect("VFP pair").note = Some(format!("vfp_pair:d{}", reg.index));
        value
    }

    fn write(&mut self, reg: FpReg, op: Op, inputs: Vec<VarNode>) {
        if let Some((low, high)) = reg.halves() {
            let value = self.temp(op, 8, inputs);
            let shifted = self.temp(Op::LShr, 8, vec![value.clone(), VarNode::constant(32, 8)]);
            self.emit(Op::Trunc, Some(low), vec![value]);
            self.out.last_mut().expect("VFP low lane").note = Some("vfp_pair_low".into());
            self.emit(Op::Trunc, Some(high), vec![shifted]);
            self.out.last_mut().expect("VFP high lane").note = Some("vfp_pair_high".into());
        } else {
            self.emit(op, Some(reg.node()), inputs);
        }
    }

    fn offset(&mut self, base: VarNode, offset: i64) -> VarNode {
        if offset == 0 {
            base
        } else {
            let op = if offset < 0 { Op::Sub } else { Op::Add };
            self.temp(
                op,
                4,
                vec![base, VarNode::constant(offset.unsigned_abs(), 4)],
            )
        }
    }

    fn transfer(&mut self, load: bool, reg: FpReg, address: VarNode) {
        if load {
            self.write(reg, Op::Load, vec![address]);
        } else {
            let bits = self.read(reg);
            self.emit(Op::Store, None, vec![address, bits]);
        }
    }
}

fn core(text: &str) -> Option<VarNode> {
    (matches!(text, "sp" | "lr")
        || text
            .strip_prefix('r')
            .is_some_and(|n| n.parse::<u8>().is_ok_and(|n| n < 13)))
    .then(|| parse_atom(Thumb, text))
}

pub(super) fn lift(
    insn: &Instruction,
    ops: &[&str],
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    lift_mnem(&insn.mnemonic, insn, ops, seq, out)
}

pub(super) fn lift_mnem(
    mnem: &str,
    insn: &Instruction,
    ops: &[&str],
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    if !mnem.starts_with('v') {
        return false;
    }
    let mut lower = Lower {
        address: insn.address,
        seq,
        out,
    };
    lower_vfp(mnem, insn, ops, &mut lower).is_some()
}

fn lower_vfp(
    full_mnem: &str,
    insn: &Instruction,
    ops: &[&str],
    lower: &mut Lower<'_>,
) -> Option<()> {
    let (mnemonic, ty) = full_mnem.split_once('.').unwrap_or((full_mnem, ""));
    if full_mnem == "vmrs" && insn.operands.eq_ignore_ascii_case("apsr_nzcv, fpscr") {
        let fpscr = VarNode::reg("fpscr_nzcv", 1);
        lower.emit(Op::Copy, Some(nzcv()), vec![fpscr]);
        return Some(());
    }
    if matches!(
        mnemonic,
        "vpush" | "vpop" | "vldmia" | "vldmdb" | "vstmia" | "vstmdb"
    ) {
        return multiple(mnemonic, ops, lower);
    }
    if matches!(mnemonic, "vldr" | "vstr") {
        let [reg, memory] = *ops else {
            return None;
        };
        let reg = FpReg::parse(reg)?;
        let memory = memory.strip_prefix('[')?.strip_suffix(']')?;
        let (base, displacement) = memory
            .split_once(',')
            .map_or(Some((memory, 0)), |(base, disp)| {
                Some((base, signed_immediate(disp)?))
            })?;
        let address = if base == "pc" {
            VarNode::constant(insn.data_target?, 4)
        } else {
            lower.offset(core(base.trim())?, displacement)
        };
        lower.transfer(mnemonic == "vldr", reg, address);
        return Some(());
    }
    if mnemonic == "vmov" && ty.is_empty() {
        let [dst, src] = *ops else {
            return None;
        };
        if let (Some(reg), Some(source)) = (FpReg::parse(dst), core(src)) {
            if reg.bytes != 4 {
                return None;
            }
            lower.write(reg, Op::Copy, vec![source]);
        } else {
            let result = core(dst)?;
            let source = FpReg::parse(src)?;
            if source.bytes != 4 {
                return None;
            }
            lower.emit(Op::Copy, Some(result), vec![source.node()]);
        }
        return Some(());
    }
    if mnemonic == "vcvt" {
        return conversion(ty, ops, lower);
    }

    let bytes = match ty {
        "f32" => 4,
        "f64" => 8,
        _ => return None,
    };
    let dest = FpReg::parse(ops.first()?).filter(|reg| reg.bytes == bytes)?;
    if let Some(condition) = mnemonic.strip_prefix("vsel") {
        let [_, lhs, rhs] = *ops else { return None };
        let lhs = FpReg::parse(lhs).filter(|reg| reg.bytes == bytes)?;
        let rhs = FpReg::parse(rhs).filter(|reg| reg.bytes == bytes)?;
        let condition =
            super::arm64_flags::condition(condition, lower.address, lower.seq, lower.out)?;
        let lhs = lower.read(lhs);
        let rhs = lower.read(rhs);
        lower.write(dest, Op::Select, vec![condition, lhs, rhs]);
        return Some(());
    }
    let arity = match mnemonic {
        "vmov" | "vcmp" | "vcmpe" | "vabs" | "vneg" | "vsqrt" | "vrinta" | "vrintn" | "vrintp"
        | "vrintm" => 2,
        "vadd" | "vsub" | "vmul" | "vnmul" | "vdiv" | "vfma" | "vfms" | "vfnma" | "vfnms"
        | "vmla" | "vmls" | "vnmla" | "vnmls" => 3,
        _ => return None,
    };
    if ops.len() != arity {
        return None;
    }
    let regs: Vec<_> = ops[1..]
        .iter()
        .map(|operand| FpReg::parse(operand).filter(|reg| reg.bytes == bytes))
        .collect();
    // Validate the whole instruction before emitting any IR.
    let literal = match (regs[0], mnemonic) {
        (None, "vmov" | "vcmp" | "vcmpe") => Some(ops[1].strip_prefix('#')?.parse::<f64>().ok()?),
        (None, _) => return None,
        _ => None,
    };
    if arity == 3 && regs[1].is_none() {
        return None;
    }
    let source = if let Some(value) = literal {
        let bits = if bytes == 4 {
            u64::from((value as f32).to_bits())
        } else {
            value.to_bits()
        };
        VarNode::constant(bits, bytes)
    } else {
        lower.read(regs[0].unwrap())
    };
    if arity == 2 {
        if let Some(operation) = match mnemonic {
            "vrinta" => Some("pcodeop:round_away"),
            "vrintn" => Some("pcodeop:round"),
            "vrintp" => Some("pcodeop:ceil"),
            "vrintm" => Some("pcodeop:floor"),
            _ => None,
        } {
            let position = lower.out.len();
            lower.write(dest, Op::CallOther, vec![source]);
            lower.out[position].note = Some(operation.into());
            return Some(());
        }
        let (op, inputs) = match mnemonic {
            "vmov" => (Op::Copy, vec![source]),
            "vsqrt" => (Op::Vector(VectorOp::FSqrt(bytes as u8)), vec![source]),
            "vneg" => (Op::Xor, vec![source, sign_bit(bytes)]),
            "vabs" => (
                Op::And,
                vec![source, VarNode::constant(sign_bit(bytes).offset - 1, bytes)],
            ),
            "vcmp" | "vcmpe" => {
                let lhs = lower.read(dest);
                lower.emit(
                    Op::Arm64Flags(FlagOperation::FloatCompare),
                    Some(VarNode::reg("fpscr_nzcv", 1)),
                    vec![lhs, source],
                );
                return Some(());
            }
            _ => unreachable!(),
        };
        let position = lower.out.len();
        lower.write(dest, op, inputs);
        lower.out[position].note = Some("vfp_float".into());
    } else {
        let rhs = lower.read(regs[1].unwrap());
        arithmetic(lower, mnemonic, dest, source, rhs);
    }
    Some(())
}

fn conversion(ty: &str, ops: &[&str], lower: &mut Lower<'_>) -> Option<()> {
    let (dst_type, src_type) = ty.split_once('.')?;
    let [dst, src, rest @ ..] = ops else {
        return None;
    };
    let dst = FpReg::parse(dst)?;
    let src = FpReg::parse(src)?;
    let fraction = match rest {
        [] => 0,
        [value] => value.strip_prefix('#')?.parse::<i32>().ok()?,
        _ => return None,
    };
    // Model the 32-bit forms. Fixed-point i16/u16 require different
    // register extension and saturation rules.
    let integer = |value| matches!(value, "s32" | "u32");
    let float = |value| matches!(value, "f32" | "f64");
    if !(integer(dst_type) && float(src_type)
        || float(dst_type) && (integer(src_type) || float(src_type)))
        || !(0..=32).contains(&fraction)
    {
        return None;
    }
    let input = lower.read(src);
    if float(dst_type) && float(src_type) {
        let pos = lower.out.len();
        lower.write(dst, Op::CallOther, vec![input]);
        lower.out[pos].note = Some("pcodeop:float2float".into());
        return Some(());
    }
    let constant = |power, width| {
        let value = 2.0_f64.powi(power);
        let repr = if width == 4 {
            u64::from((value as f32).to_bits())
        } else {
            value.to_bits()
        };
        VarNode::constant(repr, width)
    };
    if integer(src_type) {
        let input = if input.size != 4 {
            lower.temp(Op::Trunc, 4, vec![input])
        } else {
            input
        };
        let result = lower.temp(Op::IntToFloat, dst.bytes, vec![input]);
        if src_type == "u32" {
            lower.out.last_mut()?.note = Some("unsigned".into());
        }
        if fraction == 0 {
            lower.write(dst, Op::Copy, vec![result]);
        } else {
            lower.write(dst, Op::FMul, vec![result, constant(-fraction, dst.bytes)]);
        }
    } else {
        let value = if fraction == 0 {
            input
        } else {
            lower.temp(
                Op::FMul,
                src.bytes,
                vec![input, constant(fraction, src.bytes)],
            )
        };
        let result = lower.temp(Op::FloatToInt, 4, vec![value]);
        if dst_type == "u32" {
            lower.out.last_mut()?.note = Some("unsigned".into());
        }
        let result = if dst.bytes == 8 {
            let extension = if dst_type == "u32" {
                Op::ZExt
            } else {
                Op::SExt
            };
            lower.temp(extension, 8, vec![result])
        } else {
            result
        };
        lower.write(dst, Op::Copy, vec![result]);
    }
    Some(())
}

fn sign_bit(bytes: u16) -> VarNode {
    VarNode::constant(1u64 << (bytes * 8 - 1), bytes)
}

fn arithmetic(lower: &mut Lower<'_>, mnemonic: &str, dest: FpReg, lhs: VarNode, rhs: VarNode) {
    let bytes = dest.bytes;
    let (op, inputs) = match mnemonic {
        "vadd" => (Op::FAdd, vec![lhs, rhs]),
        "vsub" => (Op::FSub, vec![lhs, rhs]),
        "vmul" => (Op::FMul, vec![lhs, rhs]),
        "vdiv" => (Op::FDiv, vec![lhs, rhs]),
        "vnmul" => {
            let product = lower.temp(Op::FMul, bytes, vec![lhs, rhs]);
            (Op::Xor, vec![product, sign_bit(bytes)])
        }
        "vfma" | "vfms" | "vfnma" | "vfnms" => {
            let mut acc = lower.read(dest);
            if matches!(mnemonic, "vfnma" | "vfnms") {
                acc = lower.temp(Op::Xor, bytes, vec![acc, sign_bit(bytes)]);
            }
            let intrinsic = if matches!(mnemonic, "vfms" | "vfnma") {
                // The accumulator is added to the negated product, with one rounding.
                VectorOp::FNMAdd(bytes as u8)
            } else {
                VectorOp::FMAdd(bytes as u8)
            };
            (Op::Vector(intrinsic), vec![lhs, rhs, acc])
        }
        "vmla" | "vmls" | "vnmla" | "vnmls" => {
            let product = lower.temp(Op::FMul, bytes, vec![lhs, rhs]);
            let acc = lower.read(dest);
            match mnemonic {
                "vmla" => (Op::FAdd, vec![acc, product]),
                "vmls" => (Op::FSub, vec![acc, product]),
                "vnmls" => (Op::FSub, vec![product, acc]),
                _ => {
                    let sum = lower.temp(Op::FAdd, bytes, vec![acc, product]);
                    (Op::Xor, vec![sum, sign_bit(bytes)])
                }
            }
        }
        _ => unreachable!(),
    };
    lower.write(dest, op, inputs);
}

fn multiple(mnemonic: &str, ops: &[&str], lower: &mut Lower<'_>) -> Option<()> {
    let (base, list) = match (mnemonic, ops) {
        ("vpush" | "vpop", [list]) => ("sp!", *list),
        (_, [base, list]) => (*base, *list),
        _ => return None,
    };
    let writeback = base.ends_with('!');
    let base = core(base.trim_end_matches('!'))?;
    let list = list.strip_prefix('{')?.strip_suffix('}')?;
    let regs: Vec<_> = list
        .split(',')
        .map(|name| FpReg::parse(name.trim()))
        .collect::<Option<_>>()?;
    let bytes: i64 = regs.iter().map(|reg| i64::from(reg.bytes)).sum();
    let descending = mnemonic == "vpush" || mnemonic.ends_with("db");
    let load = mnemonic == "vpop" || mnemonic.starts_with("vld");
    let mut displacement = if descending { -bytes } else { 0 };
    for reg in regs {
        let address = lower.offset(base.clone(), displacement);
        lower.transfer(load, reg, address);
        displacement += i64::from(reg.bytes);
    }
    if writeback {
        let op = if descending { Op::Sub } else { Op::Add };
        lower.emit(
            op,
            Some(base.clone()),
            vec![base, VarNode::constant(bytes as u64, 4)],
        );
    }
    Some(())
}

/// When FPSCR is transferred to APSR, later branches can see either integer or floating flags.
/// Keep unmodeled flag writers explicit instead of reusing the last floating comparison.
pub(super) fn core_flags(
    insn: &Instruction,
    mnemonic: &str,
    ops: &[&str],
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    let mut lower = Lower {
        address: insn.address,
        seq,
        out,
    };
    if let [_, lhs, rhs, modifier] = ops
        && matches!(mnemonic, "ands" | "bics")
        && shifted_logic_flags(mnemonic, lhs, rhs, modifier, &mut lower).is_some()
    {
        return;
    }
    let data_pair = if ops.len() == 2 {
        ops
    } else if ops.len() == 3 {
        &ops[1..]
    } else {
        &[]
    };
    let (kind, operands) = match mnemonic {
        "cmp" if ops.len() == 2 => (FlagOperation::Subtract, ops),
        "cmn" if ops.len() == 2 => (FlagOperation::Add, ops),
        "teq" if ops.len() == 2 => {
            let xored = lower.temp(
                Op::Xor,
                4,
                vec![parse_atom(Thumb, ops[0]), parse_atom(Thumb, ops[1])],
            );
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![xored.clone(), xored],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "adds" if data_pair.len() == 2 => (FlagOperation::Add, data_pair),
        "subs" if data_pair.len() == 2 => (FlagOperation::Subtract, data_pair),
        "adds" | "subs" if ops.len() == 4 => {
            if let Some(shifted) = super::arm64_flags::modified(
                parse_atom(Thumb, ops[2]),
                4,
                Some(ops[3]),
                lower.address,
                lower.seq,
                lower.out,
            ) {
                let kind = if mnemonic == "adds" {
                    FlagOperation::Add
                } else {
                    FlagOperation::Subtract
                };
                lower.emit(
                    Op::Arm64Flags(kind),
                    Some(nzcv()),
                    vec![parse_atom(Thumb, ops[1]), shifted],
                );
                return;
            }
            (FlagOperation::Unknown, &[][..])
        }
        "rsbs" | "negs"
            if ops.len() >= 2
                && ops
                    .get(2)
                    .is_none_or(|value| signed_immediate(value) == Some(0)) =>
        {
            let rhs = parse_atom(Thumb, ops[1]);
            lower.emit(
                Op::Arm64Flags(FlagOperation::Subtract),
                Some(nzcv()),
                vec![VarNode::constant(0, 4), rhs],
            );
            return;
        }
        "rsbs" if ops.len() == 3 => {
            lower.emit(
                Op::Arm64Flags(FlagOperation::Subtract),
                Some(nzcv()),
                vec![parse_atom(Thumb, ops[2]), parse_atom(Thumb, ops[1])],
            );
            return;
        }
        "rsbs" if ops.len() == 4 => {
            if let Some(shifted) = super::arm64_flags::modified(
                parse_atom(Thumb, ops[2]),
                4,
                Some(ops[3]),
                lower.address,
                lower.seq,
                lower.out,
            ) {
                lower.emit(
                    Op::Arm64Flags(FlagOperation::Subtract),
                    Some(nzcv()),
                    vec![shifted, parse_atom(Thumb, ops[1])],
                );
                return;
            }
            (FlagOperation::Unknown, &[][..])
        }
        "movs" | "tst" | "ands" | "bics" if data_pair.len() == 2 => {
            let mut lhs = parse_atom(Thumb, data_pair[0]);
            let mut rhs = parse_atom(Thumb, data_pair[1]);
            if mnemonic == "movs" {
                lhs = rhs.clone();
            } else if mnemonic == "bics" {
                rhs = lower.temp(Op::Not, 4, vec![rhs]);
            }
            let flags = lower.temp(Op::Arm64Flags(FlagOperation::And), 1, vec![lhs, rhs]);
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "cmp" | "cmn" | "tst" | "teq" if ops.len() == 3 => {
            if let Some(shifted) = super::arm64_flags::modified(
                parse_atom(Thumb, ops[1]),
                4,
                Some(ops[2]),
                lower.address,
                lower.seq,
                lower.out,
            ) {
                let kind = match mnemonic {
                    "cmp" => FlagOperation::Subtract,
                    "cmn" => FlagOperation::Add,
                    _ => FlagOperation::And,
                };
                if mnemonic == "teq" {
                    let xored = lower.temp(Op::Xor, 4, vec![parse_atom(Thumb, ops[0]), shifted]);
                    lower.emit(
                        Op::Arm64Flags(FlagOperation::And),
                        Some(nzcv()),
                        vec![xored.clone(), xored],
                    );
                } else {
                    lower.emit(
                        Op::Arm64Flags(kind),
                        Some(nzcv()),
                        vec![parse_atom(Thumb, ops[0]), shifted],
                    );
                }
                return;
            }
            (FlagOperation::Unknown, &[][..])
        }
        "orrs" | "eors" if data_pair.len() == 2 => {
            let lhs = parse_atom(Thumb, data_pair[0]);
            let rhs = parse_atom(Thumb, data_pair[1]);
            let bitop = if mnemonic == "orrs" { Op::Or } else { Op::Xor };
            let combined = lower.temp(bitop, 4, vec![lhs, rhs]);
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![combined.clone(), combined],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "mvns" if ops.len() >= 2 => {
            let rhs = parse_atom(Thumb, ops[1]);
            let inv = lower.temp(Op::Not, 4, vec![rhs]);
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![inv.clone(), inv],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "muls" if data_pair.len() == 2 => {
            let lhs = parse_atom(Thumb, data_pair[0]);
            let rhs = parse_atom(Thumb, data_pair[1]);
            let prod = lower.temp(Op::Mul, 4, vec![lhs, rhs]);
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![prod.clone(), prod],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "lsls" | "lsrs" | "asrs" if data_pair.len() == 2 => {
            let lhs = parse_atom(Thumb, data_pair[0]);
            let rhs = parse_atom(Thumb, data_pair[1]);
            let shift_op = match mnemonic {
                "lsls" => Op::Shl,
                "lsrs" => Op::LShr,
                _ => Op::AShr,
            };
            let shifted = lower.temp(shift_op, 4, vec![lhs, rhs]);
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![shifted.clone(), shifted],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "rors" if data_pair.len() == 2 => {
            let lhs = parse_atom(Thumb, data_pair[0]);
            let rhs = parse_atom(Thumb, data_pair[1]);
            let mask = lower.temp(Op::And, 4, vec![rhs, VarNode::constant(31, 4)]);
            let right = lower.temp(Op::LShr, 4, vec![lhs.clone(), mask.clone()]);
            let neg = lower.temp(Op::Sub, 4, vec![VarNode::constant(0, 4), mask]);
            let lshift = lower.temp(Op::And, 4, vec![neg, VarNode::constant(31, 4)]);
            let left = lower.temp(Op::Shl, 4, vec![lhs, lshift]);
            let rot = lower.temp(Op::Or, 4, vec![right, left]);
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![rot.clone(), rot],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "adcs" | "sbcs" if data_pair.len() == 2 => {
            let lhs = parse_atom(Thumb, data_pair[0]);
            let rhs = parse_atom(Thumb, data_pair[1]);
            let c_masked = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(2, 1)]);
            let c_bit = lower.temp(Op::LShr, 1, vec![c_masked, VarNode::constant(1, 1)]);
            let c_ext = lower.temp(Op::ZExt, 4, vec![c_bit]);
            let res = if mnemonic == "adcs" {
                let sum1 = lower.temp(Op::Add, 4, vec![lhs, rhs]);
                lower.temp(Op::Add, 4, vec![sum1, c_ext])
            } else {
                let borrow = lower.temp(Op::Xor, 4, vec![c_ext, VarNode::constant(1, 4)]);
                let diff1 = lower.temp(Op::Sub, 4, vec![lhs, rhs]);
                lower.temp(Op::Sub, 4, vec![diff1, borrow])
            };
            let flags = lower.temp(
                Op::Arm64Flags(FlagOperation::And),
                1,
                vec![res.clone(), res],
            );
            let keep = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(3, 1)]);
            lower.emit(Op::Or, Some(nzcv()), vec![flags, keep]);
            return;
        }
        "cmp" | "cmn" | "tst" | "teq" | "adds" | "subs" | "adcs" | "sbcs" | "lsls" | "lsrs"
        | "asrs" | "rors" | "ands" | "eors" | "orrs" | "bics" | "muls" | "mvns" | "movs"
        | "rsbs" | "negs" => (FlagOperation::Unknown, &[][..]),
        _ => return,
    };
    lower.emit(
        Op::Arm64Flags(kind),
        Some(nzcv()),
        operands.iter().map(|arg| parse_atom(Thumb, arg)).collect(),
    );
}

fn shifted_logic_flags(
    mnemonic: &str,
    lhs: &str,
    rhs: &str,
    modifier: &str,
    lower: &mut Lower<'_>,
) -> Option<()> {
    let (shift, amount) = modifier.split_once(char::is_whitespace)?;
    let amount = signed_immediate(amount)?;
    let carry_bit = match (shift, amount) {
        ("lsl", 1..=31) => 32 - amount,
        ("lsr" | "asr", 1..=32) | ("ror", 1..=31) => amount - 1,
        _ => return None,
    };
    let rhs = parse_atom(Thumb, rhs);
    let shifted = super::arm64_flags::modified(
        rhs.clone(),
        4,
        Some(modifier),
        lower.address,
        lower.seq,
        lower.out,
    )?;
    let kind = if mnemonic == "bics" {
        FlagOperation::AndNot
    } else {
        FlagOperation::And
    };
    let nz = lower.temp(
        Op::Arm64Flags(kind),
        1,
        vec![parse_atom(Thumb, lhs), shifted],
    );
    let bit = lower.temp(
        Op::LShr,
        4,
        vec![rhs, VarNode::constant(carry_bit as u64, 4)],
    );
    let carry = lower.temp(Op::And, 4, vec![bit, VarNode::constant(1, 4)]);
    let carry = lower.temp(Op::Shl, 1, vec![carry, VarNode::constant(1, 1)]);
    let v = lower.temp(Op::And, 1, vec![nzcv(), VarNode::constant(1, 1)]);
    let nzc = lower.temp(Op::Or, 1, vec![nz, carry]);
    lower.emit(Op::Or, Some(nzcv()), vec![nzc, v]);
    Some(())
}
