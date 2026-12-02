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
        self.temp(Op::Or, 8, vec![low, high])
    }

    fn write(&mut self, reg: FpReg, op: Op, inputs: Vec<VarNode>) {
        if let Some((low, high)) = reg.halves() {
            let value = self.temp(op, 8, inputs);
            let shifted = self.temp(Op::LShr, 8, vec![value.clone(), VarNode::constant(32, 8)]);
            self.emit(Op::Trunc, Some(low), vec![value]);
            self.emit(Op::Trunc, Some(high), vec![shifted]);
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

pub(super) fn writes_apsr(insn: &Instruction) -> bool {
    insn.mnemonic == "vmrs" && insn.operands.eq_ignore_ascii_case("apsr_nzcv, fpscr")
}

pub(super) fn lift(
    insn: &Instruction,
    ops: &[&str],
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    if !insn.mnemonic.starts_with('v') {
        return false;
    }
    let mut lower = Lower {
        address: insn.address,
        seq,
        out,
    };
    lower_vfp(insn, ops, &mut lower).is_some()
}

fn lower_vfp(insn: &Instruction, ops: &[&str], lower: &mut Lower<'_>) -> Option<()> {
    let (mnemonic, ty) = insn
        .mnemonic
        .split_once('.')
        .unwrap_or((&insn.mnemonic, ""));
    if writes_apsr(insn) {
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

    let bytes = match ty {
        "f32" => 4,
        "f64" => 8,
        _ => return None,
    };
    let dest = FpReg::parse(ops.first()?).filter(|reg| reg.bytes == bytes)?;
    let arity = match mnemonic {
        "vmov" | "vcmp" | "vcmpe" | "vabs" | "vneg" | "vsqrt" => 2,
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
        lower.write(dest, op, inputs);
    } else {
        let rhs = lower.read(regs[1].unwrap());
        arithmetic(lower, mnemonic, dest, source, rhs);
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
        "adds" if data_pair.len() == 2 => (FlagOperation::Add, data_pair),
        "subs" if data_pair.len() == 2 => (FlagOperation::Subtract, data_pair),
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
        "movs" | "tst" | "ands" | "bics" if insn.size == 2 && ops.len() == 2 => {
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
