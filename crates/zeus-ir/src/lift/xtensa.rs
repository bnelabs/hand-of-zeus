#![forbid(unsafe_code)]

//! Pure-Rust ZIR lifter for Xtensa LX6/LX7 instructions decoded by
//! `zeus_arch::xtensa::decode_fallback`.

use super::instruction_temp;
use crate::ir::{Op, VarNode, ZirInsn};
use zeus_arch::decode::{Instruction, immediate, signed_immediate, split_operands};

fn is_xtensa_reg(op: &str) -> bool {
    op.strip_prefix('a')
        .and_then(|s| s.parse::<u8>().ok())
        .is_some_and(|n| n < 16)
}

fn reg_var(op: &str) -> Option<VarNode> {
    let name = op.trim();
    is_xtensa_reg(name).then(|| VarNode::reg(name, 4))
}

fn parse_imm_u64(op: &str) -> Option<u64> {
    immediate(op.trim())
}

fn parse_imm_i64(op: &str) -> Option<i64> {
    signed_immediate(op.trim())
}

fn parse_sr_index(op: &str) -> Option<u64> {
    let s = op.trim();
    s.strip_prefix("sr")
        .or_else(|| s.strip_prefix("ur"))
        .and_then(|n| n.parse::<u64>().ok())
        .or_else(|| parse_imm_u64(s))
}

fn push(
    out: &mut Vec<ZirInsn>,
    address: u64,
    op: Op,
    output: Option<VarNode>,
    inputs: Vec<VarNode>,
    note: Option<&str>,
) {
    out.push(ZirInsn {
        address,
        op,
        output,
        inputs,
        note: note.map(str::to_owned),
    });
}

fn emit_cbranch(
    out: &mut Vec<ZirInsn>,
    address: u64,
    slot: u64,
    cmp_op: Op,
    lhs: VarNode,
    rhs: VarNode,
    target: u64,
) {
    let cond = instruction_temp(address, slot, 1);
    push(
        out,
        address,
        cmp_op,
        Some(cond.clone()),
        vec![lhs, rhs],
        None,
    );
    push(
        out,
        address,
        Op::CBranch,
        None,
        vec![cond, VarNode::constant(target, 4)],
        None,
    );
}

fn invert_cmp(op: Op) -> Op {
    match op {
        Op::SLt => Op::SLe,
        _ => op,
    }
}

/// Lift an Xtensa `decode_fallback` instruction into ZIR.
/// Returns `true` when the instruction was lowered cleanly (including explicit
/// sync/no-op instructions and typed system intrinsics), or `false` to leave
/// it as `Op::Unimplemented`.
pub(super) fn try_lift_xtensa(insn: &Instruction, out: &mut Vec<ZirInsn>) -> bool {
    let addr = insn.address;
    let mnem = insn.mnemonic.as_str();
    let ops = split_operands(&insn.operands);

    match mnem {
        // Sync / memory barriers / NOPs
        "memw" | "isync" | "dsync" | "esync" | "rsync" | "extw" | "excw" | "nop" | "nop.n" => {
            push(out, addr, Op::Nop, None, Vec::new(), None);
            true
        }
        // Returns
        "ret.n" | "retw.n" => {
            push(
                out,
                addr,
                Op::Return,
                None,
                vec![VarNode::reg("a2", 4)],
                None,
            );
            true
        }
        "rfe" | "rfwo" | "rfwu" => {
            push(out, addr, Op::Return, None, Vec::new(), None);
            true
        }
        "rfi" => {
            let level = ops.first().and_then(|o| parse_imm_u64(o)).unwrap_or(0);
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(level, 4)],
                Some("pcodeop:xtensa_rfi"),
            );
            push(out, addr, Op::Return, None, Vec::new(), None);
            true
        }
        // Traps & illegal instructions
        "ill" | "ill.n" => {
            push(
                out,
                addr,
                Op::CallOther,
                None,
                Vec::new(),
                Some("pcodeop:xtensa_ill"),
            );
            true
        }
        "syscall" => {
            push(
                out,
                addr,
                Op::CallOther,
                None,
                Vec::new(),
                Some("pcodeop:xtensa_syscall"),
            );
            true
        }
        "break" => {
            let s = ops.first().and_then(|o| parse_imm_u64(o)).unwrap_or(0);
            let t = ops.get(1).and_then(|o| parse_imm_u64(o)).unwrap_or(0);
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(s, 4), VarNode::constant(t, 4)],
                Some("pcodeop:xtensa_break"),
            );
            true
        }
        "break.n" => {
            let s = ops.first().and_then(|o| parse_imm_u64(o)).unwrap_or(0);
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(s, 4)],
                Some("pcodeop:xtensa_break"),
            );
            true
        }
        // Special / User registers & window/interrupt control
        "rsr" if ops.len() == 2 => {
            let (Some(rt), Some(sr)) = (reg_var(ops[0]), parse_sr_index(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rt),
                vec![VarNode::constant(sr, 4)],
                Some("pcodeop:xtensa_rsr"),
            );
            true
        }
        "wsr" if ops.len() == 2 => {
            let (Some(rt), Some(sr)) = (reg_var(ops[0]), parse_sr_index(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(sr, 4), rt],
                Some("pcodeop:xtensa_wsr"),
            );
            true
        }
        "xsr" if ops.len() == 2 => {
            let (Some(rt), Some(sr)) = (reg_var(ops[0]), parse_sr_index(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rt.clone()),
                vec![VarNode::constant(sr, 4), rt],
                Some("pcodeop:xtensa_xsr"),
            );
            true
        }
        "rur" if ops.len() == 2 => {
            let (Some(rr), Some(ur)) = (reg_var(ops[0]), parse_sr_index(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rr),
                vec![VarNode::constant(ur, 4)],
                Some("pcodeop:xtensa_rur"),
            );
            true
        }
        "wur" if ops.len() == 2 => {
            let (Some(rt), Some(ur)) = (reg_var(ops[0]), parse_sr_index(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(ur, 4), rt],
                Some("pcodeop:xtensa_wur"),
            );
            true
        }
        "rsil" if ops.len() == 2 => {
            let (Some(rt), Some(imm)) = (reg_var(ops[0]), parse_imm_u64(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rt),
                vec![VarNode::constant(imm, 4)],
                Some("pcodeop:xtensa_rsil"),
            );
            true
        }
        "waiti" if ops.len() == 1 => {
            let Some(imm) = parse_imm_u64(ops[0]) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(imm, 4)],
                Some("pcodeop:xtensa_waiti"),
            );
            true
        }
        "rotw" if ops.len() == 1 => {
            let Some(imm) = parse_imm_i64(ops[0]) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                None,
                vec![VarNode::constant(imm as u64, 4)],
                Some("pcodeop:xtensa_rotw"),
            );
            true
        }
        "movsp" if ops.len() == 2 => {
            let (Some(rt), Some(rs)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            push(out, addr, Op::Copy, Some(rt), vec![rs], None);
            true
        }
        // Conditional immediate branches (B4CONST / B4CONSTU)
        "beqi" | "bnei" | "blti" | "bgei" | "bltui" | "bgeui" if ops.len() == 3 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            let target = insn.target.or_else(|| parse_imm_u64(ops[2]));
            let Some(target) = target else {
                return false;
            };
            let imm_val = if matches!(mnem, "bltui" | "bgeui") {
                parse_imm_u64(ops[1])
            } else {
                parse_imm_i64(ops[1]).map(|v| v as u32 as u64)
            };
            let Some(imm_val) = imm_val else {
                return false;
            };
            match mnem {
                "beqi" => emit_cbranch(
                    out,
                    addr,
                    0,
                    Op::Eq,
                    rs,
                    VarNode::constant(imm_val, 4),
                    target,
                ),
                "bnei" => emit_cbranch(
                    out,
                    addr,
                    0,
                    Op::Ne,
                    rs,
                    VarNode::constant(imm_val, 4),
                    target,
                ),
                "blti" => emit_cbranch(
                    out,
                    addr,
                    0,
                    Op::SLt,
                    rs,
                    VarNode::constant(imm_val, 4),
                    target,
                ),
                "bltui" => emit_cbranch(
                    out,
                    addr,
                    0,
                    Op::ULt,
                    rs,
                    VarNode::constant(imm_val, 4),
                    target,
                ),
                "bgei" => {
                    // rs >=s imm  <=>  !(rs <s imm)
                    let lt = instruction_temp(addr, 0, 1);
                    let cond = instruction_temp(addr, 1, 1);
                    push(
                        out,
                        addr,
                        Op::SLt,
                        Some(lt.clone()),
                        vec![rs, VarNode::constant(imm_val, 4)],
                        None,
                    );
                    push(
                        out,
                        addr,
                        Op::Eq,
                        Some(cond.clone()),
                        vec![lt, VarNode::constant(0, 1)],
                        None,
                    );
                    push(
                        out,
                        addr,
                        Op::CBranch,
                        None,
                        vec![cond, VarNode::constant(target, 4)],
                        None,
                    );
                }
                "bgeui" => {
                    // rs >=u imm  <=>  !(rs <u imm)
                    let lt = instruction_temp(addr, 0, 1);
                    let cond = instruction_temp(addr, 1, 1);
                    push(
                        out,
                        addr,
                        Op::ULt,
                        Some(lt.clone()),
                        vec![rs, VarNode::constant(imm_val, 4)],
                        None,
                    );
                    push(
                        out,
                        addr,
                        Op::Eq,
                        Some(cond.clone()),
                        vec![lt, VarNode::constant(0, 1)],
                        None,
                    );
                    push(
                        out,
                        addr,
                        Op::CBranch,
                        None,
                        vec![cond, VarNode::constant(target, 4)],
                        None,
                    );
                }
                _ => return false,
            }
            true
        }
        // Bitmask & bit-test branches
        "bnone" | "bany" | "ball" | "bnall" if ops.len() == 3 => {
            let (Some(rs), Some(rt)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            let Some(target) = insn.target.or_else(|| parse_imm_u64(ops[2])) else {
                return false;
            };
            let masked = instruction_temp(addr, 0, 4);
            push(
                out,
                addr,
                Op::And,
                Some(masked.clone()),
                vec![rs, rt.clone()],
                None,
            );
            let (cmp, rhs) = match mnem {
                "bnone" => (Op::Eq, VarNode::constant(0, 4)),
                "bany" => (Op::Ne, VarNode::constant(0, 4)),
                "ball" => (Op::Eq, rt),
                "bnall" => (Op::Ne, rt),
                _ => return false,
            };
            emit_cbranch(out, addr, 1, cmp, masked, rhs, target);
            true
        }
        "bbc" | "bbs" if ops.len() == 3 => {
            let (Some(rs), Some(rt)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            let Some(target) = insn.target.or_else(|| parse_imm_u64(ops[2])) else {
                return false;
            };
            let sh = instruction_temp(addr, 0, 4);
            let bit = instruction_temp(addr, 1, 4);
            push(
                out,
                addr,
                Op::And,
                Some(sh.clone()),
                vec![rt, VarNode::constant(31, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Shl,
                Some(bit.clone()),
                vec![VarNode::constant(1, 4), sh],
                None,
            );
            let masked = instruction_temp(addr, 2, 4);
            push(
                out,
                addr,
                Op::And,
                Some(masked.clone()),
                vec![rs, bit],
                None,
            );
            let cmp = if mnem == "bbc" { Op::Eq } else { Op::Ne };
            emit_cbranch(out, addr, 3, cmp, masked, VarNode::constant(0, 4), target);
            true
        }
        "bbci" | "bbsi" if ops.len() == 3 => {
            let (Some(rs), Some(bit_idx)) = (reg_var(ops[0]), parse_imm_u64(ops[1])) else {
                return false;
            };
            let Some(target) = insn.target.or_else(|| parse_imm_u64(ops[2])) else {
                return false;
            };
            let mask = 1u64 << (bit_idx & 31);
            let masked = instruction_temp(addr, 0, 4);
            push(
                out,
                addr,
                Op::And,
                Some(masked.clone()),
                vec![rs, VarNode::constant(mask, 4)],
                None,
            );
            let cmp = if mnem == "bbci" { Op::Eq } else { Op::Ne };
            emit_cbranch(out, addr, 1, cmp, masked, VarNode::constant(0, 4), target);
            true
        }
        // Conditional moves
        "moveqz" | "movnez" | "movltz" | "movgez" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(rt)) =
                (reg_var(ops[0]), reg_var(ops[1]), reg_var(ops[2]))
            else {
                return false;
            };
            let cond = match mnem {
                "moveqz" => {
                    let c = instruction_temp(addr, 0, 1);
                    push(
                        out,
                        addr,
                        Op::Eq,
                        Some(c.clone()),
                        vec![rt, VarNode::constant(0, 4)],
                        None,
                    );
                    c
                }
                "movnez" => {
                    let c = instruction_temp(addr, 0, 1);
                    push(
                        out,
                        addr,
                        Op::Ne,
                        Some(c.clone()),
                        vec![rt, VarNode::constant(0, 4)],
                        None,
                    );
                    c
                }
                "movltz" => {
                    let c = instruction_temp(addr, 0, 1);
                    push(
                        out,
                        addr,
                        Op::SLt,
                        Some(c.clone()),
                        vec![rt, VarNode::constant(0, 4)],
                        None,
                    );
                    c
                }
                "movgez" => {
                    let lt = instruction_temp(addr, 0, 1);
                    let c = instruction_temp(addr, 1, 1);
                    push(
                        out,
                        addr,
                        Op::SLt,
                        Some(lt.clone()),
                        vec![rt, VarNode::constant(0, 4)],
                        None,
                    );
                    push(
                        out,
                        addr,
                        Op::Eq,
                        Some(c.clone()),
                        vec![lt, VarNode::constant(0, 1)],
                        None,
                    );
                    c
                }
                _ => return false,
            };
            push(
                out,
                addr,
                Op::Select,
                Some(rr.clone()),
                vec![cond, rs, rr],
                None,
            );
            true
        }
        // Bit extraction & shifts
        "extui" if ops.len() == 4 => {
            let (Some(rr), Some(rt), Some(shift), Some(mask_bits)) = (
                reg_var(ops[0]),
                reg_var(ops[1]),
                parse_imm_u64(ops[2]),
                parse_imm_u64(ops[3]),
            ) else {
                return false;
            };
            let mask = if mask_bits >= 32 {
                0xFFFF_FFFFu64
            } else {
                (1u64 << mask_bits) - 1
            };
            if shift == 0 {
                push(
                    out,
                    addr,
                    Op::And,
                    Some(rr),
                    vec![rt, VarNode::constant(mask, 4)],
                    None,
                );
            } else {
                let shifted = instruction_temp(addr, 0, 4);
                push(
                    out,
                    addr,
                    Op::LShr,
                    Some(shifted.clone()),
                    vec![rt, VarNode::constant(shift, 4)],
                    None,
                );
                push(
                    out,
                    addr,
                    Op::And,
                    Some(rr),
                    vec![shifted, VarNode::constant(mask, 4)],
                    None,
                );
            }
            true
        }
        "ssl" if ops.len() == 1 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            let low = instruction_temp(addr, 0, 4);
            push(
                out,
                addr,
                Op::And,
                Some(low.clone()),
                vec![rs, VarNode::constant(31, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Sub,
                Some(VarNode::reg("sar", 4)),
                vec![VarNode::constant(32, 4), low],
                None,
            );
            true
        }
        "ssr" if ops.len() == 1 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            push(
                out,
                addr,
                Op::And,
                Some(VarNode::reg("sar", 4)),
                vec![rs, VarNode::constant(31, 4)],
                None,
            );
            true
        }
        "ssa8l" if ops.len() == 1 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            let low = instruction_temp(addr, 0, 4);
            push(
                out,
                addr,
                Op::And,
                Some(low.clone()),
                vec![rs, VarNode::constant(3, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Shl,
                Some(VarNode::reg("sar", 4)),
                vec![low, VarNode::constant(3, 4)],
                None,
            );
            true
        }
        "ssa8b" if ops.len() == 1 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            let low = instruction_temp(addr, 0, 4);
            let sh = instruction_temp(addr, 1, 4);
            push(
                out,
                addr,
                Op::And,
                Some(low.clone()),
                vec![rs, VarNode::constant(3, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Shl,
                Some(sh.clone()),
                vec![low, VarNode::constant(3, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Sub,
                Some(VarNode::reg("sar", 4)),
                vec![VarNode::constant(32, 4), sh],
                None,
            );
            true
        }
        "ssai" if ops.len() == 1 => {
            let Some(imm) = parse_imm_u64(ops[0]) else {
                return false;
            };
            push(
                out,
                addr,
                Op::Copy,
                Some(VarNode::reg("sar", 4)),
                vec![VarNode::constant(imm & 31, 4)],
                None,
            );
            true
        }
        "sll" if ops.len() == 2 => {
            let (Some(rr), Some(rs)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            let sh = instruction_temp(addr, 0, 4);
            push(
                out,
                addr,
                Op::Sub,
                Some(sh.clone()),
                vec![VarNode::constant(32, 4), VarNode::reg("sar", 4)],
                None,
            );
            push(out, addr, Op::Shl, Some(rr), vec![rs, sh], None);
            true
        }
        "srl" if ops.len() == 2 => {
            let (Some(rr), Some(rt)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::LShr,
                Some(rr),
                vec![rt, VarNode::reg("sar", 4)],
                None,
            );
            true
        }
        "sra" if ops.len() == 2 => {
            let (Some(rr), Some(rt)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::AShr,
                Some(rr),
                vec![rt, VarNode::reg("sar", 4)],
                None,
            );
            true
        }
        "src" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(rt)) =
                (reg_var(ops[0]), reg_var(ops[1]), reg_var(ops[2]))
            else {
                return false;
            };
            let sa = instruction_temp(addr, 0, 4);
            let inv = instruction_temp(addr, 1, 4);
            let lo = instruction_temp(addr, 2, 4);
            let hi = instruction_temp(addr, 3, 4);
            push(
                out,
                addr,
                Op::And,
                Some(sa.clone()),
                vec![VarNode::reg("sar", 4), VarNode::constant(31, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Sub,
                Some(inv.clone()),
                vec![VarNode::constant(32, 4), sa.clone()],
                None,
            );
            push(out, addr, Op::LShr, Some(lo.clone()), vec![rt, sa], None);
            push(out, addr, Op::Shl, Some(hi.clone()), vec![rs, inv], None);
            push(out, addr, Op::Or, Some(rr), vec![hi, lo], None);
            true
        }
        // Min / Max / Abs / Sext / Clamps / Nsau
        "abs" if ops.len() == 2 => {
            let (Some(rr), Some(rt)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            let cond = instruction_temp(addr, 0, 1);
            let neg = instruction_temp(addr, 1, 4);
            push(
                out,
                addr,
                Op::SLt,
                Some(cond.clone()),
                vec![rt.clone(), VarNode::constant(0, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Neg,
                Some(neg.clone()),
                vec![rt.clone()],
                None,
            );
            push(out, addr, Op::Select, Some(rr), vec![cond, neg, rt], None);
            true
        }
        "min" | "max" | "minu" | "maxu" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(rt)) =
                (reg_var(ops[0]), reg_var(ops[1]), reg_var(ops[2]))
            else {
                return false;
            };
            let cond = instruction_temp(addr, 0, 1);
            let (cmp, yes, no) = match mnem {
                "min" => (Op::SLt, rs.clone(), rt.clone()),
                "max" => (Op::SLt, rt.clone(), rs.clone()),
                "minu" => (Op::ULt, rs.clone(), rt.clone()),
                "maxu" => (Op::ULt, rt.clone(), rs.clone()),
                _ => return false,
            };
            push(out, addr, cmp, Some(cond.clone()), vec![rs, rt], None);
            push(out, addr, Op::Select, Some(rr), vec![cond, yes, no], None);
            true
        }
        "sext" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(b)) =
                (reg_var(ops[0]), reg_var(ops[1]), parse_imm_u64(ops[2]))
            else {
                return false;
            };
            let sh = 31u64.saturating_sub(b);
            let tmp = instruction_temp(addr, 0, 4);
            push(
                out,
                addr,
                Op::Shl,
                Some(tmp.clone()),
                vec![rs, VarNode::constant(sh, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::AShr,
                Some(rr),
                vec![tmp, VarNode::constant(sh, 4)],
                None,
            );
            true
        }
        "clamps" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(b)) =
                (reg_var(ops[0]), reg_var(ops[1]), parse_imm_u64(ops[2]))
            else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rr),
                vec![rs, VarNode::constant(b, 4)],
                Some("pcodeop:xtensa_clamps"),
            );
            true
        }
        "nsa" | "nsau" if ops.len() == 2 => {
            let (Some(rt), Some(rs)) = (reg_var(ops[0]), reg_var(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rt),
                vec![rs],
                Some("pcodeop:xtensa_nsau"),
            );
            true
        }
        // Mul / Div / Rem
        "mul16u" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(rt)) =
                (reg_var(ops[0]), reg_var(ops[1]), reg_var(ops[2]))
            else {
                return false;
            };
            let ls = instruction_temp(addr, 0, 4);
            let lt = instruction_temp(addr, 1, 4);
            push(
                out,
                addr,
                Op::And,
                Some(ls.clone()),
                vec![rs, VarNode::constant(0xFFFF, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::And,
                Some(lt.clone()),
                vec![rt, VarNode::constant(0xFFFF, 4)],
                None,
            );
            push(out, addr, Op::Mul, Some(rr), vec![ls, lt], None);
            true
        }
        "mul16s" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(rt)) =
                (reg_var(ops[0]), reg_var(ops[1]), reg_var(ops[2]))
            else {
                return false;
            };
            let s1 = instruction_temp(addr, 0, 4);
            let s2 = instruction_temp(addr, 1, 4);
            let t1 = instruction_temp(addr, 2, 4);
            let t2 = instruction_temp(addr, 3, 4);
            push(
                out,
                addr,
                Op::Shl,
                Some(s1.clone()),
                vec![rs, VarNode::constant(16, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::AShr,
                Some(s2.clone()),
                vec![s1, VarNode::constant(16, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::Shl,
                Some(t1.clone()),
                vec![rt, VarNode::constant(16, 4)],
                None,
            );
            push(
                out,
                addr,
                Op::AShr,
                Some(t2.clone()),
                vec![t1, VarNode::constant(16, 4)],
                None,
            );
            push(out, addr, Op::Mul, Some(rr), vec![s2, t2], None);
            true
        }
        "muluh" | "mulsh" | "quou" | "quos" | "remu" | "rems" if ops.len() == 3 => {
            let (Some(rr), Some(rs), Some(rt)) =
                (reg_var(ops[0]), reg_var(ops[1]), reg_var(ops[2]))
            else {
                return false;
            };
            let op = match mnem {
                "muluh" => Op::UMulH,
                "mulsh" => Op::SMulH,
                "quou" => Op::UDiv,
                "quos" => Op::SDiv,
                "remu" => Op::URem,
                "rems" => Op::SRem,
                _ => return false,
            };
            push(out, addr, op, Some(rr), vec![rs, rt], None);
            true
        }
        // Acquire/release/windowed memory & atomics
        "l32ai" | "l32e" if ops.len() == 3 => {
            let (Some(rt), Some(rs), Some(off)) =
                (reg_var(ops[0]), reg_var(ops[1]), parse_imm_i64(ops[2]))
            else {
                return false;
            };
            if off == 0 {
                push(out, addr, Op::Load, Some(rt), vec![rs], None);
            } else {
                let ptr = instruction_temp(addr, 0, 4);
                push(
                    out,
                    addr,
                    Op::Add,
                    Some(ptr.clone()),
                    vec![rs, VarNode::constant(off as u32 as u64, 4)],
                    None,
                );
                push(out, addr, Op::Load, Some(rt), vec![ptr], None);
            }
            true
        }
        "s32ri" | "s32e" if ops.len() == 3 => {
            let (Some(rt), Some(rs), Some(off)) =
                (reg_var(ops[0]), reg_var(ops[1]), parse_imm_i64(ops[2]))
            else {
                return false;
            };
            if off == 0 {
                push(out, addr, Op::Store, None, vec![rs, rt], None);
            } else {
                let ptr = instruction_temp(addr, 0, 4);
                push(
                    out,
                    addr,
                    Op::Add,
                    Some(ptr.clone()),
                    vec![rs, VarNode::constant(off as u32 as u64, 4)],
                    None,
                );
                push(out, addr, Op::Store, None, vec![ptr, rt], None);
            }
            true
        }
        "s32c1i" if ops.len() == 3 => {
            let (Some(rt), Some(rs), Some(off)) =
                (reg_var(ops[0]), reg_var(ops[1]), parse_imm_i64(ops[2]))
            else {
                return false;
            };
            let ptr = if off == 0 {
                rs
            } else {
                let p = instruction_temp(addr, 0, 4);
                push(
                    out,
                    addr,
                    Op::Add,
                    Some(p.clone()),
                    vec![rs, VarNode::constant(off as u32 as u64, 4)],
                    None,
                );
                p
            };
            push(
                out,
                addr,
                Op::CallOther,
                Some(rt.clone()),
                vec![ptr, rt],
                Some("pcodeop:xtensa_s32c1i"),
            );
            true
        }
        // Zero-overhead loops
        "loop" if ops.len() == 2 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            push(
                out,
                addr,
                Op::Sub,
                Some(VarNode::reg("lcount", 4)),
                vec![rs, VarNode::constant(1, 4)],
                None,
            );
            true
        }
        "loopnez" | "loopgtz" if ops.len() == 2 => {
            let Some(rs) = reg_var(ops[0]) else {
                return false;
            };
            let Some(target) = insn.target.or_else(|| parse_imm_u64(ops[1])) else {
                return false;
            };
            push(
                out,
                addr,
                Op::Sub,
                Some(VarNode::reg("lcount", 4)),
                vec![rs.clone(), VarNode::constant(1, 4)],
                None,
            );
            let cmp = if mnem == "loopnez" {
                Op::Eq
            } else {
                invert_cmp(Op::SLt)
            };
            emit_cbranch(out, addr, 0, cmp, rs, VarNode::constant(0, 4), target);
            true
        }
        _ => false,
    }
}
