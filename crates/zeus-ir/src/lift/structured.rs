#![forbid(unsafe_code)]

use super::{
    CmpState, NATIVE_CONTROL_SLOT, arm64_flags, derive_branch_condition, emit_address_calc,
    emit_load, emit_post_index, emit_writeback, ext, mem_slot_with_offset, next_temp, parse_atom,
    return_reg, sp_reg, thumb_vfp, vector, word_bytes, x86_flags,
};
use crate::frame::{Frame, registers};
use crate::ir::{AtomicOp, Op, Space, VarNode, ZirInsn};
use zeus_arch::decode::{Flow, Instruction, split_operands};
use zeus_arch::structured::{CondCode, MemOp, OpKind, RegOp, ShiftExtend, StructuredInsn};
use zeus_core::arch::Architecture;

fn is_x86_gpr_name(name: &str) -> bool {
    matches!(
        name,
        "rax"
            | "rbx"
            | "rcx"
            | "rdx"
            | "rsi"
            | "rdi"
            | "rbp"
            | "rsp"
            | "eax"
            | "ebx"
            | "ecx"
            | "edx"
            | "esi"
            | "edi"
            | "ebp"
            | "esp"
            | "r8"
            | "r9"
            | "r10"
            | "r11"
            | "r12"
            | "r13"
            | "r14"
            | "r15"
    )
}

pub(super) fn reg_varnode(arch: Architecture, reg: &RegOp) -> VarNode {
    if reg.is_zero() {
        return VarNode::constant(0, reg.bytes());
    }
    let w = word_bytes(arch);
    if matches!(arch, Architecture::X86 | Architecture::X86_64) && reg.subreg_offset > 0 {
        return VarNode::reg(&reg.name, w);
    }
    VarNode::reg(&reg.name, reg.bytes())
}

pub(super) fn read_reg_op(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    reg: &RegOp,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    if reg.is_zero() {
        return VarNode::constant(0, reg.bytes());
    }
    if reg.subreg_offset > 0 {
        let w = word_bytes(arch);
        let parent = VarNode::reg(&reg.name, w);
        let shifted = next_temp(addr, seq, w);
        out.push(ZirInsn {
            address: addr,
            op: Op::LShr,
            output: Some(shifted.clone()),
            inputs: vec![parent, VarNode::constant(u64::from(reg.subreg_offset), 1)],
            note: None,
        });
        let trunc = next_temp(addr, seq, reg.bytes());
        out.push(ZirInsn {
            address: addr,
            op: Op::Trunc,
            output: Some(trunc.clone()),
            inputs: vec![shifted],
            note: None,
        });
        return trunc;
    }
    VarNode::reg(&reg.name, reg.bytes())
}

pub(super) fn write_reg_op(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    reg: &RegOp,
    val: VarNode,
    out: &mut Vec<ZirInsn>,
) {
    if reg.is_zero() {
        return;
    }
    let w = word_bytes(arch);
    if matches!(arch, Architecture::X86 | Architecture::X86_64)
        && (reg.subreg_offset > 0 || (reg.bits <= 16 && is_x86_gpr_name(&reg.name)))
    {
        let parent = VarNode::reg(&reg.name, w);
        let fitted = if val.size != reg.bytes() {
            let t = next_temp(addr, seq, reg.bytes());
            out.push(ZirInsn {
                address: addr,
                op: if val.size > reg.bytes() {
                    Op::Trunc
                } else {
                    Op::ZExt
                },
                output: Some(t.clone()),
                inputs: vec![val],
                note: None,
            });
            t
        } else {
            val
        };
        out.push(ZirInsn {
            address: addr,
            op: Op::InsertBits,
            output: Some(parent.clone()),
            inputs: vec![
                parent,
                fitted,
                VarNode::constant(u64::from(reg.subreg_offset), 1),
            ],
            note: None,
        });
        return;
    }
    let dst = VarNode::reg(&reg.name, reg.bytes());
    let op = if val.size == dst.size {
        Op::Copy
    } else if val.size < dst.size {
        Op::ZExt
    } else {
        Op::Trunc
    };
    out.push(ZirInsn {
        address: addr,
        op,
        output: Some(dst),
        inputs: vec![val],
        note: None,
    });
}

fn fit_width(
    addr: u64,
    seq: &mut u64,
    val: VarNode,
    target_bytes: u16,
    signed: bool,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    if val.size == target_bytes {
        return val;
    }
    if val.space == Space::Constant {
        let mask = match target_bytes {
            1 => 0xff,
            2 => 0xffff,
            4 => 0xffff_ffff,
            _ => u64::MAX,
        };
        return VarNode::constant(val.offset & mask, target_bytes);
    }
    let t = next_temp(addr, seq, target_bytes);
    let op = if val.size < target_bytes {
        if signed { Op::SExt } else { Op::ZExt }
    } else {
        Op::Trunc
    };
    out.push(ZirInsn {
        address: addr,
        op,
        output: Some(t.clone()),
        inputs: vec![val],
        note: None,
    });
    t
}

pub(super) fn apply_shift_extend(
    mut rhs: VarNode,
    size: u16,
    shift: ShiftExtend,
    addr: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let bits = u64::from(size.max(1)) * 8;
    match shift {
        ShiftExtend::Lsl(0) | ShiftExtend::Lsr(0) | ShiftExtend::Asr(0) | ShiftExtend::Ror(0) => {
            fit_width(addr, seq, rhs, size, false, out)
        }
        ShiftExtend::Lsl(amt) => {
            rhs = fit_width(addr, seq, rhs, size, false, out);
            let t = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(t.clone()),
                inputs: vec![rhs, VarNode::constant(u64::from(amt), size)],
                note: None,
            });
            t
        }
        ShiftExtend::Lsr(amt) => {
            rhs = fit_width(addr, seq, rhs, size, false, out);
            let t = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(t.clone()),
                inputs: vec![rhs, VarNode::constant(u64::from(amt), size)],
                note: None,
            });
            t
        }
        ShiftExtend::Asr(amt) => {
            rhs = fit_width(addr, seq, rhs, size, true, out);
            let t = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::AShr,
                output: Some(t.clone()),
                inputs: vec![rhs, VarNode::constant(u64::from(amt), size)],
                note: None,
            });
            t
        }
        ShiftExtend::Ror(amt) => {
            let amt_val = u64::from(amt) % bits;
            if amt_val == 0 {
                return fit_width(addr, seq, rhs, size, false, out);
            }
            rhs = fit_width(addr, seq, rhs, size, false, out);
            let lo = next_temp(addr, seq, size);
            let hi = next_temp(addr, seq, size);
            let res = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(lo.clone()),
                inputs: vec![rhs.clone(), VarNode::constant(amt_val, size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(hi.clone()),
                inputs: vec![rhs, VarNode::constant(bits - amt_val, size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(res.clone()),
                inputs: vec![lo, hi],
                note: None,
            });
            res
        }
        ShiftExtend::Rrx => {
            rhs = fit_width(addr, seq, rhs, size, false, out);
            let lo = next_temp(addr, seq, size);
            let hi = next_temp(addr, seq, size);
            let res = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(lo.clone()),
                inputs: vec![rhs.clone(), VarNode::constant(1, size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(hi.clone()),
                inputs: vec![rhs, VarNode::constant(bits - 1, size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(res.clone()),
                inputs: vec![lo, hi],
                note: None,
            });
            res
        }
        ShiftExtend::Uxtb(sh)
        | ShiftExtend::Uxth(sh)
        | ShiftExtend::Uxtw(sh)
        | ShiftExtend::Uxtx(sh)
        | ShiftExtend::Sxtb(sh)
        | ShiftExtend::Sxth(sh)
        | ShiftExtend::Sxtw(sh)
        | ShiftExtend::Sxtx(sh) => {
            let (narrow, signed) = match shift {
                ShiftExtend::Uxtb(_) => (1, false),
                ShiftExtend::Uxth(_) => (2, false),
                ShiftExtend::Uxtw(_) => (4, false),
                ShiftExtend::Uxtx(_) => (8, false),
                ShiftExtend::Sxtb(_) => (1, true),
                ShiftExtend::Sxth(_) => (2, true),
                ShiftExtend::Sxtw(_) => (4, true),
                ShiftExtend::Sxtx(_) => (8, true),
                _ => unreachable!(),
            };
            let truncated = fit_width(addr, seq, rhs, narrow, false, out);
            let extended = fit_width(addr, seq, truncated, size, signed, out);
            if sh == 0 {
                extended
            } else {
                let shifted = next_temp(addr, seq, size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(shifted.clone()),
                    inputs: vec![extended, VarNode::constant(u64::from(sh), size)],
                    note: None,
                });
                shifted
            }
        }
    }
}

pub(super) fn mem_op_addr(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    mem: &MemOp,
    data_target: Option<u64>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> (VarNode, Option<(VarNode, i64)>) {
    let w = word_bytes(arch);
    if let Some(seg) = &mem.seg {
        let mut inner = mem.clone();
        inner.seg = None;
        if !matches!(seg.as_str(), "fs" | "gs") {
            return mem_op_addr(arch, addr, seq, &inner, data_target, frame, out);
        }
        let (addr_node, pre) =
            mem_op_addr(arch, addr, seq, &inner, data_target, Frame::default(), out);
        let eff = next_temp(addr, seq, w);
        out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(eff.clone()),
            inputs: vec![VarNode::reg(format!("{seg}_base"), w), addr_node],
            note: None,
        });
        return (eff, pre);
    }

    if mem.is_pc_relative
        && let Some(target) = data_target
    {
        return (VarNode::constant(target, w), None);
    }

    if let Some(base) = &mem.base
        && mem.index.is_none()
    {
        let pre_update = (!mem.is_post_index)
            .then_some(mem.writeback_disp)
            .flatten()
            .filter(|&d| d != 0)
            .map(|d| (reg_varnode(arch, base), d));
        if matches!(arch, Architecture::Arm | Architecture::Thumb) && base.name == "pc" {
            let pc_val = if arch == Architecture::Arm {
                addr.wrapping_add(8)
            } else {
                (addr.wrapping_add(4)) & !3
            };
            let eff = pc_val.wrapping_add_signed(mem.disp);
            return (VarNode::constant(eff, w), pre_update);
        }
        if let Some(stack_off) = frame.relative_offset(arch, &base.name, mem.disp) {
            return (VarNode::stack(stack_off, w), pre_update);
        }
        let calc = emit_address_calc(arch, addr, seq, &base.name, mem.disp, out);
        return (calc, pre_update);
    }

    let mut disp_applied_to_base = false;
    let mut acc: Option<VarNode> = mem.base.as_ref().map(|b| {
        if matches!(arch, Architecture::Arm | Architecture::Thumb) && b.name == "pc" {
            let pc_val = if arch == Architecture::Arm {
                addr.wrapping_add(8)
            } else {
                (addr.wrapping_add(4)) & !3
            };
            VarNode::constant(pc_val, w)
        } else if let Some(stack_off) = frame.relative_offset(arch, &b.name, mem.disp) {
            disp_applied_to_base = true;
            let t = next_temp(addr, seq, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(t.clone()),
                inputs: vec![VarNode::stack(stack_off, w)],
                note: Some("addr_of".into()),
            });
            t
        } else {
            read_reg_op(arch, addr, seq, b, out)
        }
    });

    if let Some(idx) = &mem.index {
        let mut idx_node = read_reg_op(arch, addr, seq, idx, out);
        if let Some(sh) = mem.index_shift {
            idx_node = apply_shift_extend(idx_node, w, sh, addr, seq, out);
        } else {
            idx_node = fit_width(addr, seq, idx_node, w, false, out);
            if mem.scale > 1 {
                let scaled = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(scaled.clone()),
                    inputs: vec![idx_node, VarNode::constant(u64::from(mem.scale), w)],
                    note: None,
                });
                idx_node = scaled;
            }
        }
        acc = Some(match acc {
            None => idx_node,
            Some(base_v) => {
                let t = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(t.clone()),
                    inputs: vec![base_v, idx_node],
                    note: None,
                });
                t
            }
        });
    }

    let final_addr = match acc {
        None => VarNode::constant(mem.disp as u64, w),
        Some(base_v) if mem.disp == 0 || disp_applied_to_base => base_v,
        Some(base_v) => {
            let t = next_temp(addr, seq, w);
            let (op, mag) = if mem.disp >= 0 {
                (Op::Add, mem.disp as u64)
            } else {
                (Op::Sub, mem.disp.unsigned_abs())
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(t.clone()),
                inputs: vec![base_v, VarNode::constant(mag, w)],
                note: None,
            });
            t
        }
    };

    let pre_update = (!mem.is_post_index)
        .then_some(mem.writeback_disp)
        .flatten()
        .filter(|&d| d != 0)
        .and_then(|d| mem.base.as_ref().map(|b| (reg_varnode(arch, b), d)));
    (final_addr, pre_update)
}

pub(super) fn emit_mem_post_wb(arch: Architecture, addr: u64, mem: &MemOp, out: &mut Vec<ZirInsn>) {
    if mem.is_post_index
        && let Some(delta) = mem.writeback_disp
        && delta != 0
        && let Some(base) = &mem.base
    {
        emit_writeback(addr, reg_varnode(arch, base), delta, word_bytes(arch), out);
    }
}

#[allow(clippy::too_many_arguments)]
fn eval_op_kind(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    op: &OpKind,
    data_target: Option<u64>,
    default_bytes: u16,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    match op {
        OpKind::Reg(r) => {
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && r.name == "pc" {
                let pc_val = if arch == Architecture::Arm {
                    addr.wrapping_add(8)
                } else {
                    addr.wrapping_add(4)
                };
                return VarNode::constant(pc_val, default_bytes);
            }
            read_reg_op(arch, addr, seq, r, out)
        }
        OpKind::Imm { value, bits, .. } => {
            let bytes = if *bits == 0 {
                default_bytes
            } else {
                ((*bits).div_ceil(8)).min(8)
            };
            let bytes = if bytes == 3 { 4 } else { bytes }.max(1);
            VarNode::constant(*value as u64, bytes)
        }
        OpKind::ShiftedReg { reg, shift } => {
            let v = read_reg_op(arch, addr, seq, reg, out);
            apply_shift_extend(v, default_bytes, *shift, addr, seq, out)
        }
        OpKind::Mem(mem) => {
            let width = if mem.bits > 0 {
                (mem.bits / 8).max(1)
            } else {
                default_bytes
            };
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, word_bytes(arch), out);
            }
            let tmp = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(tmp.clone()),
                inputs: vec![ptr],
                note: None,
            });
            emit_mem_post_wb(arch, addr, mem, out);
            tmp
        }
        OpKind::BranchTarget(target) => VarNode::constant(*target, word_bytes(arch)),
        OpKind::Special(text) => parse_atom(arch, text),
        OpKind::RegList(_) | OpKind::Shift(_) => VarNode::constant(0, default_bytes),
    }
}

pub(super) fn mem_op_bytes(op: &OpKind, default_bytes: u16) -> u16 {
    match op {
        OpKind::Mem(m) if m.bits > 0 => (m.bits / 8).max(1),
        OpKind::Reg(r) => r.bytes(),
        _ => default_bytes,
    }
}

pub(super) fn opaque_insn(arch: Architecture, insn: &Instruction, s: &StructuredInsn) -> ZirInsn {
    let mut output: Option<VarNode> = None;
    let mut inputs: Vec<VarNode> = Vec::new();
    let mnem = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        s.opcode
            .strip_suffix(".w")
            .or_else(|| s.opcode.strip_suffix(".n"))
            .unwrap_or(s.opcode.as_str())
    } else {
        s.opcode.as_str()
    };
    let first_is_readonly = mnem.starts_with("st")
        || matches!(
            mnem,
            "cmp" | "cmn" | "tst" | "teq" | "test" | "nop" | "hint" | "prfm" | "msr"
        );
    for (idx, op) in s.operands.iter().enumerate() {
        match op {
            OpKind::Reg(r) if idx == 0 && !first_is_readonly && !r.is_zero() => {
                output = Some(reg_varnode(arch, r));
            }
            OpKind::Reg(r) if !r.is_zero() => inputs.push(reg_varnode(arch, r)),
            OpKind::ShiftedReg { reg, .. } if !reg.is_zero() => {
                inputs.push(reg_varnode(arch, reg));
            }
            OpKind::Mem(m) => {
                if let Some(b) = &m.base {
                    inputs.push(reg_varnode(arch, b));
                }
                if let Some(i) = &m.index {
                    inputs.push(reg_varnode(arch, i));
                }
            }
            OpKind::Imm { value, .. } => {
                inputs.push(VarNode::constant(*value as u64, word_bytes(arch)));
            }
            OpKind::RegList(list) => {
                for r in list {
                    if !r.is_zero() {
                        inputs.push(reg_varnode(arch, r));
                    }
                }
            }
            _ => {}
        }
    }
    let note = if insn.operands.is_empty() {
        insn.mnemonic.clone()
    } else {
        format!("{} {}", insn.mnemonic, insn.operands)
    };
    ZirInsn {
        address: insn.address,
        op: Op::Opaque,
        output,
        inputs,
        note: Some(note),
    }
}

pub(super) fn lift_structured_instruction(
    arch: Architecture,
    insn: &Instruction,
    s: &StructuredInsn,
    last_cmp: &mut Option<CmpState>,
    thumb_flags: bool,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    // Handle ARM/Thumb conditional execution on linear instructions (non-IT-block, since IT blocks
    // are already wrapped by `lift_blocks_internal` via `it_queue`).
    if matches!(arch, Architecture::Arm | Architecture::Thumb)
        && insn.flow == Flow::Linear
        && let Some(cond) = s.prefixes.cond
        && cond != CondCode::Al
        && !s.prefixes.it_predicated
        && !s.opcode.starts_with("it")
        && !s.opcode.starts_with("vsel")
    {
        let mut inner_s = s.clone();
        inner_s.prefixes.cond = None;
        let mut inner_cmp = last_cmp.clone();
        let mut inner_ops = Vec::new();
        lift_structured_core(
            arch,
            insn,
            &inner_s,
            &mut inner_cmp,
            thumb_flags,
            frame,
            &mut inner_ops,
        );
        let mut seq = NATIVE_CONTROL_SLOT;
        let suffix = cond.suffix();
        let cond_var = if thumb_flags
            && let Some(c) = arm64_flags::condition(suffix, insn.address, &mut seq, out)
        {
            c
        } else {
            let cond_var = next_temp(insn.address, &mut seq, 1);
            let (cmp_op, lhs, rhs, cmp_note) =
                super::condition_from_suffix(suffix, last_cmp.as_ref());
            out.push(ZirInsn {
                address: insn.address,
                op: cmp_op,
                output: Some(cond_var.clone()),
                inputs: vec![lhs, rhs],
                note: cmp_note,
            });
            cond_var
        };
        ext::emit_thumb_predicated(insn.address, cond_var, inner_ops, &mut seq, out);
        return;
    }

    lift_structured_core(arch, insn, s, last_cmp, thumb_flags, frame, out);
}

fn lift_structured_core(
    arch: Architecture,
    insn: &Instruction,
    s: &StructuredInsn,
    last_cmp: &mut Option<CmpState>,
    thumb_flags: bool,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    let mnem = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        s.opcode
            .strip_suffix(".w")
            .or_else(|| s.opcode.strip_suffix(".n"))
            .unwrap_or(s.opcode.as_str())
    } else {
        s.opcode.as_str()
    };
    let addr = insn.address;
    let w = word_bytes(arch);
    let mut seq = 0u64;

    match insn.flow {
        Flow::Return
            if matches!(mnem, "pop" | "ldr")
                && matches!(arch, Architecture::Arm | Architecture::Thumb) => {}
        Flow::Return => {
            let note = if arch == Architecture::X86
                && let Some(OpKind::Imm { value, .. }) = s.operands.first()
                && *value > 0
            {
                Some(format!("ret_pop:{value}"))
            } else {
                None
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Return,
                output: None,
                inputs: vec![return_reg(arch)],
                note,
            });
            return;
        }
        Flow::Call => {
            if mnem == "syscall" && matches!(arch, Architecture::X86 | Architecture::X86_64) {
                *last_cmp = None;
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![],
                    note: Some("pcodeop:x86_syscall".into()),
                });
                return;
            }
            if mnem == "svc" && arch == Architecture::Arm64 {
                *last_cmp = None;
                let imm = match s.operands.first() {
                    Some(OpKind::Imm { value, .. }) => *value as u64,
                    _ => 0,
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: None,
                    inputs: vec![VarNode::constant(imm, 4)],
                    note: Some("pcodeop:arm64_svc".into()),
                });
                return;
            }
            if let Some(target) = insn.target {
                let note = match arch {
                    Architecture::X86_64 => frame
                        .relative_offset(arch, "rsp", 0)
                        .map(|offset| format!("call_sp:{offset}")),
                    Architecture::X86 => frame
                        .relative_offset(arch, "esp", 0)
                        .map(|offset| format!("call_sp:{offset}")),
                    _ => None,
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: Some(return_reg(arch)),
                    inputs: vec![VarNode::constant(target, w)],
                    note,
                });
            } else {
                let target_var = s
                    .operands
                    .first()
                    .map(|op| {
                        eval_op_kind(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
                let note = if arch == Architecture::X86
                    && let Some(offset) = frame.relative_offset(arch, "esp", 0)
                {
                    Some(format!("call_sp:{offset}"))
                } else {
                    Some(insn.operands.clone())
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note,
                });
            }
            return;
        }
        Flow::Jump if arch == Architecture::Thumb && matches!(mnem, "tbb" | "tbh") => {
            let ops = split_operands(&insn.operands);
            if ext::try_lift_arch_ext(arch, insn, mnem, &ops, &mut seq, frame, out) {
                return;
            }
            out.push(opaque_insn(arch, insn, s));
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
                let target_var = if mnem == "ldr"
                    && matches!(arch, Architecture::Arm | Architecture::Thumb)
                    && let [OpKind::Reg(dst), OpKind::Mem(mem)] = s.operands.as_slice()
                    && dst.name == "pc"
                {
                    let (ptr, pre) =
                        mem_op_addr(arch, addr, &mut seq, mem, insn.data_target, frame, out);
                    if let Some((base, delta)) = pre {
                        emit_writeback(addr, base, delta, w, out);
                    }
                    let target = next_temp(addr, &mut seq, w);
                    emit_load(addr, &mut seq, ptr, target.clone(), w, false, out);
                    emit_mem_post_wb(arch, addr, mem, out);
                    target
                } else {
                    s.operands
                        .first()
                        .map(|op| {
                            eval_op_kind(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                        })
                        .unwrap_or_else(|| VarNode::reg("target", w))
                };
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
            let from_flags = if arch == Architecture::Arm64 || thumb_flags {
                s.prefixes
                    .cond
                    .filter(|&c| c != CondCode::Al)
                    .and_then(|c| arm64_flags::condition(c.suffix(), addr, &mut seq, out))
                    .or_else(|| {
                        mnem.strip_prefix("b.")
                            .and_then(|suf| arm64_flags::condition(suf, addr, &mut seq, out))
                    })
            } else if matches!(arch, Architecture::X86 | Architecture::X86_64) {
                mnem.strip_prefix('j')
                    .and_then(crate::x86::Condition::from_suffix)
                    .map(|cond| x86_flags::emit_condition(cond, addr, &mut seq, out))
            } else {
                None
            };
            let cond_var = if let Some(condition) = from_flags {
                condition
            } else {
                let cond_var = next_temp(addr, &mut seq, 1);
                let (cmp_op, lhs, rhs, cmp_note) =
                    if matches!(mnem, "tbz" | "tbnz") && s.operands.len() >= 2 {
                        let reg =
                            eval_op_kind(arch, addr, &mut seq, &s.operands[0], None, w, frame, out);
                        let bit = match s.operands[1] {
                            OpKind::Imm { value, .. } => (value as u64).min(63),
                            _ => 0,
                        };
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
                    } else if matches!(mnem, "cbz" | "cbnz") && !s.operands.is_empty() {
                        let reg =
                            eval_op_kind(arch, addr, &mut seq, &s.operands[0], None, w, frame, out);
                        let sz = reg.size;
                        (
                            if mnem == "cbz" { Op::Eq } else { Op::Ne },
                            reg,
                            VarNode::constant(0, sz),
                            None,
                        )
                    } else {
                        let ops = split_operands(&insn.operands);
                        derive_branch_condition(arch, mnem, &ops, last_cmp.as_ref())
                    };
                out.push(ZirInsn {
                    address: addr,
                    op: cmp_op,
                    output: Some(cond_var.clone()),
                    inputs: vec![lhs, rhs],
                    note: cmp_note,
                });
                cond_var
            };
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

    if matches!(arch, Architecture::X86 | Architecture::X86_64) {
        if lift_x86_structured(arch, insn, s, last_cmp, frame, &mut seq, out) {
            return;
        }
    } else if arch == Architecture::Arm64 {
        if lift_arm64_structured(insn, s, frame, &mut seq, out) {
            return;
        }
    } else if matches!(arch, Architecture::Arm | Architecture::Thumb)
        && lift_armv7_structured(arch, insn, s, last_cmp, thumb_flags, frame, &mut seq, out)
    {
        return;
    }

    *last_cmp = None;
    let opaque = opaque_insn(arch, insn, s);
    let clobbers_nzcv = matches!(
        arch,
        Architecture::Arm64 | Architecture::Arm | Architecture::Thumb
    ) && !matches!(
        mnem,
        "nop" | "hint" | "yield" | "wfe" | "wfi" | "sev" | "dmb" | "dsb" | "isb" | "prfm"
    );
    out.push(opaque);
    if clobbers_nzcv {
        out.push(ZirInsn {
            address: addr,
            op: Op::Arm64Flags(crate::arm64::FlagOperation::Unknown),
            output: Some(crate::arm64::nzcv()),
            inputs: Vec::new(),
            note: None,
        });
    }
}

fn lift_x86_structured(
    arch: Architecture,
    insn: &Instruction,
    s: &StructuredInsn,
    last_cmp: &mut Option<CmpState>,
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let mnem = s.opcode.as_str();
    let addr = insn.address;
    let w = word_bytes(arch);

    // 1. String instructions (`rep`/`repe`/`repne` handled directly from prefixes + opcode)
    if let Some((str_op, elem_bytes)) = super::parse_x86_string_op(mnem)
        && !(mnem == "movsd"
            && s.operands
                .iter()
                .any(|op| matches!(op, OpKind::Reg(r) if r.name.starts_with("xmm"))))
    {
        let repeat = if s.prefixes.rep {
            crate::X86Repeat::Rep
        } else if s.prefixes.repe {
            crate::X86Repeat::Repe
        } else if s.prefixes.repne {
            crate::X86Repeat::Repne
        } else {
            crate::X86Repeat::None
        };
        out.push(ZirInsn {
            address: addr,
            op: Op::X86String {
                op: str_op,
                repeat,
                elem_bytes,
            },
            output: None,
            inputs: super::x86_string_inputs(arch, str_op, repeat),
            note: None,
        });
        return true;
    }

    // 2. Atomic LOCK / exchange primitives (`lock xadd`, `lock cmpxchg`, `xchg`)
    if mnem == "xadd" && s.operands.len() >= 2 {
        let lock_note = s.prefixes.lock.then(|| "atomic_lock".to_owned());
        let width = mem_op_bytes(&s.operands[0], w);
        if let OpKind::Mem(mem) = &s.operands[0] {
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let src = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[1],
                insn.data_target,
                width,
                frame,
                out,
            );
            let old = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::FetchAdd),
                output: Some(old.clone()),
                inputs: vec![ptr, src.clone()],
                note: lock_note.clone(),
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Add),
                output: Some(crate::x86::flags()),
                inputs: vec![old.clone(), src],
                note: None,
            });
            write_op_kind(
                arch,
                addr,
                seq,
                &s.operands[1],
                insn.data_target,
                frame,
                old,
                lock_note,
                out,
            );
            emit_mem_post_wb(arch, addr, mem, out);
            return true;
        }
        let old = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            width,
            frame,
            out,
        );
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let sum = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Flags(crate::x86::FlagOperation::Add),
            output: Some(crate::x86::flags()),
            inputs: vec![old.clone(), src.clone()],
            note: None,
        });
        out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(sum.clone()),
            inputs: vec![old.clone(), src],
            note: lock_note.clone(),
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            sum,
            lock_note.clone(),
            out,
        );
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            frame,
            old,
            lock_note,
            out,
        );
        return true;
    }
    if mnem == "cmpxchg" && s.operands.len() >= 2 {
        let lock_note = s.prefixes.lock.then(|| "atomic_lock".to_owned());
        let width = mem_op_bytes(&s.operands[0], w);
        let acc_reg = RegOp::new(
            if arch == Architecture::X86_64 {
                "rax"
            } else {
                "eax"
            },
            0,
            width * 8,
        );
        let acc = read_reg_op(arch, addr, seq, &acc_reg, out);
        if let OpKind::Mem(mem) = &s.operands[0] {
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let src = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[1],
                insn.data_target,
                width,
                frame,
                out,
            );
            let old = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::CompareExchange),
                output: Some(old.clone()),
                inputs: vec![ptr, acc.clone(), src],
                note: lock_note,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Subtract),
                output: Some(crate::x86::flags()),
                inputs: vec![acc.clone(), old.clone()],
                note: None,
            });
            let eq = next_temp(addr, seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: Op::Eq,
                output: Some(eq.clone()),
                inputs: vec![acc.clone(), old.clone()],
                note: None,
            });
            let new_acc = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(new_acc.clone()),
                inputs: vec![eq, acc, old],
                note: None,
            });
            write_reg_op(arch, addr, seq, &acc_reg, new_acc, out);
            emit_mem_post_wb(arch, addr, mem, out);
            return true;
        }
        let old = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            width,
            frame,
            out,
        );
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Flags(crate::x86::FlagOperation::Subtract),
            output: Some(crate::x86::flags()),
            inputs: vec![acc.clone(), old.clone()],
            note: None,
        });
        let eq = next_temp(addr, seq, 1);
        out.push(ZirInsn {
            address: addr,
            op: Op::Eq,
            output: Some(eq.clone()),
            inputs: vec![acc.clone(), old.clone()],
            note: None,
        });
        let new_dst = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Select,
            output: Some(new_dst.clone()),
            inputs: vec![eq.clone(), src, old.clone()],
            note: lock_note.clone(),
        });
        let new_acc = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Select,
            output: Some(new_acc.clone()),
            inputs: vec![eq, acc, old],
            note: None,
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            new_dst,
            lock_note,
            out,
        );
        write_reg_op(arch, addr, seq, &acc_reg, new_acc, out);
        return true;
    }
    if mnem == "xchg" && s.operands.len() >= 2 {
        let lock_note = s.prefixes.lock.then(|| "atomic_lock".to_owned());
        let width = mem_op_bytes(&s.operands[0], w);
        let mem_reg_pair = match (&s.operands[0], &s.operands[1]) {
            (OpKind::Mem(m), OpKind::Reg(_)) => Some((m, &s.operands[1])),
            (OpKind::Reg(_), OpKind::Mem(m)) => Some((m, &s.operands[0])),
            _ => None,
        };
        if let Some((mem, reg_op)) = mem_reg_pair {
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let src = eval_op_kind(arch, addr, seq, reg_op, insn.data_target, width, frame, out);
            let old = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::Exchange),
                output: Some(old.clone()),
                inputs: vec![ptr, src],
                note: lock_note.or_else(|| Some("xchg_mem".to_owned())),
            });
            write_op_kind(
                arch,
                addr,
                seq,
                reg_op,
                insn.data_target,
                frame,
                old,
                None,
                out,
            );
            emit_mem_post_wb(arch, addr, mem, out);
            return true;
        }
        let a = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            width,
            frame,
            out,
        );
        let b = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let tmp = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Copy,
            output: Some(tmp.clone()),
            inputs: vec![a],
            note: lock_note.clone(),
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            b,
            lock_note.clone(),
            out,
        );
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            frame,
            tmp,
            lock_note,
            out,
        );
        return true;
    }
    if s.prefixes.lock
        && let Some(OpKind::Mem(mem)) = s.operands.first()
        && let Some((atomic_op, flag_kind, is_inc_dec)) = match mnem {
            "add" => Some((AtomicOp::FetchAdd, crate::x86::FlagOperation::Add, false)),
            "sub" => Some((
                AtomicOp::FetchSub,
                crate::x86::FlagOperation::Subtract,
                false,
            )),
            "and" => Some((AtomicOp::FetchAnd, crate::x86::FlagOperation::And, false)),
            "or" => Some((AtomicOp::FetchOr, crate::x86::FlagOperation::Or, false)),
            "xor" => Some((AtomicOp::FetchXor, crate::x86::FlagOperation::Xor, false)),
            "inc" => Some((
                AtomicOp::FetchAdd,
                crate::x86::FlagOperation::Increment,
                true,
            )),
            "dec" => Some((
                AtomicOp::FetchSub,
                crate::x86::FlagOperation::Decrement,
                true,
            )),
            _ => None,
        }
    {
        let width = mem_op_bytes(&s.operands[0], w);
        let rhs = if is_inc_dec {
            VarNode::constant(1, width)
        } else if let Some(src_op) = s.operands.get(1) {
            let mut r = eval_op_kind(arch, addr, seq, src_op, insn.data_target, width, frame, out);
            if r.space == Space::Constant {
                r.size = width;
            } else {
                r = fit_width(addr, seq, r, width, false, out);
            }
            r
        } else {
            return false;
        };
        let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
        if let Some((base, delta)) = pre {
            emit_writeback(addr, base, delta, w, out);
        }
        let old = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Atomic(atomic_op),
            output: Some(old.clone()),
            inputs: vec![ptr, rhs.clone()],
            note: Some("atomic_lock".to_owned()),
        });
        let mut flag_inputs = vec![old, rhs];
        if is_inc_dec {
            flag_inputs.push(crate::x86::flags());
        }
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Flags(flag_kind),
            output: Some(crate::x86::flags()),
            inputs: flag_inputs,
            note: None,
        });
        emit_mem_post_wb(arch, addr, mem, out);
        return true;
    }

    // 3. Common benign / system x86 instructions
    match mnem {
        "nop" | "nopw" | "nopl" | "nopq" | "endbr64" | "endbr32" | "fnop" | "pause"
        | "prefetch" | "prefetchnta" | "prefetcht0" | "prefetcht1" | "prefetcht2" | "prefetchw" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: (mnem != "nop").then(|| mnem.to_owned()),
            });
            return true;
        }
        "mfence" | "lfence" | "sfence" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::Fence),
                output: None,
                inputs: vec![],
                note: Some(mnem.to_owned()),
            });
            return true;
        }
        "rdtsc" | "rdtscp" => {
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
            let lo = fit_width(addr, seq, tsc.clone(), 4, false, out);
            let hi_shift = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(hi_shift.clone()),
                inputs: vec![tsc, VarNode::constant(32, 8)],
                note: None,
            });
            let hi = fit_width(addr, seq, hi_shift, 4, false, out);
            let (ax_name, dx_name, cx_name) = if arch == Architecture::X86_64 {
                ("rax", "rdx", "rcx")
            } else {
                ("eax", "edx", "ecx")
            };
            let eax_reg = zeus_arch::RegOp::new(ax_name, 0, 32);
            let edx_reg = zeus_arch::RegOp::new(dx_name, 0, 32);
            write_reg_op(arch, addr, seq, &eax_reg, lo, out);
            write_reg_op(arch, addr, seq, &edx_reg, hi, out);
            if mnem == "rdtscp" {
                let ecx_reg = zeus_arch::RegOp::new(cx_name, 0, 32);
                write_reg_op(arch, addr, seq, &ecx_reg, VarNode::constant(0, 4), out);
            }
            return true;
        }
        "xgetbv" | "cpuid" => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some(format!("pcodeop:x86_{mnem}")),
            });
            return true;
        }
        "in" if s.operands.len() == 2 => {
            if let OpKind::Reg(dst_reg) = &s.operands[0] {
                let sz = dst_reg.bytes();
                if matches!(sz, 1 | 2 | 4) {
                    let port_raw = eval_op_kind(
                        arch,
                        addr,
                        seq,
                        &s.operands[1],
                        insn.data_target,
                        2,
                        frame,
                        out,
                    );
                    let port = fit_width(addr, seq, port_raw, 2, false, out);
                    let note = match sz {
                        1 => "pcodeop:x86_inbyte",
                        2 => "pcodeop:x86_inword",
                        _ => "pcodeop:x86_indword",
                    };
                    let res = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CallOther,
                        output: Some(res.clone()),
                        inputs: vec![port],
                        note: Some(note.into()),
                    });
                    write_reg_op(arch, addr, seq, dst_reg, res, out);
                    return true;
                }
            }
        }
        "out" if s.operands.len() == 2 => {
            let val_sz = mem_op_bytes(&s.operands[1], w);
            if matches!(val_sz, 1 | 2 | 4) {
                let port_raw = eval_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[0],
                    insn.data_target,
                    2,
                    frame,
                    out,
                );
                let port = fit_width(addr, seq, port_raw, 2, false, out);
                let val_raw = eval_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[1],
                    insn.data_target,
                    val_sz,
                    frame,
                    out,
                );
                let val = fit_width(addr, seq, val_raw, val_sz, false, out);
                let note = match val_sz {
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
                return true;
            }
        }
        "ud2" => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86InvalidOpcode,
                output: None,
                inputs: vec![],
                note: None,
            });
            return true;
        }
        "int3" => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
            return true;
        }
        "int" if matches!(s.operands.first(), Some(OpKind::Imm { value: 3, .. })) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
            return true;
        }
        "cld" | "std" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Direction(mnem == "std"),
                output: None,
                inputs: vec![],
                note: None,
            });
            return true;
        }
        "clc" | "stc" | "cmc" => {
            let kind = match mnem {
                "clc" => crate::x86::FlagOperation::ClearCarry,
                "stc" => crate::x86::FlagOperation::SetCarry,
                _ => crate::x86::FlagOperation::ComplementCarry,
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(kind),
                output: Some(crate::x86::flags()),
                inputs: vec![crate::x86::flags(), VarNode::constant(0, 2)],
                note: None,
            });
            return true;
        }
        "pushfq" | "pushfd" => {
            let sz = if mnem == "pushfq" { 8 } else { 4 };
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let flags_val = next_temp(addr, seq, sz);
            out.push(ZirInsn {
                address: addr,
                op: Op::ZExt,
                output: Some(flags_val.clone()),
                inputs: vec![crate::x86::flags()],
                note: Some("pushfq".into()),
            });
            emit_writeback(addr, sp.clone(), -i64::from(sz), w, out);
            let slot = frame
                .relative_offset(arch, sp_name, -i64::from(sz))
                .map_or(sp, |offset| VarNode::stack(offset, w));
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot, flags_val],
                note: None,
            });
            return true;
        }
        "popfq" | "popfd" => {
            let sz = if mnem == "popfq" { 8 } else { 4 };
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let slot = frame
                .relative_offset(arch, sp_name, 0)
                .map_or_else(|| sp.clone(), |offset| VarNode::stack(offset, w));
            let loaded = next_temp(addr, seq, sz);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![slot],
                note: None,
            });
            emit_writeback(addr, sp, i64::from(sz), w, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(crate::x86::flags()),
                inputs: vec![loaded],
                note: Some("popfq".into()),
            });
            return true;
        }
        "leave" => {
            let bp_name = if arch == Architecture::X86_64 {
                "rbp"
            } else {
                "ebp"
            };
            let sp_name = if arch == Architecture::X86_64 {
                "rsp"
            } else {
                "esp"
            };
            let bp = VarNode::reg(bp_name, w);
            let sp = VarNode::reg(sp_name, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(sp.clone()),
                inputs: vec![bp.clone()],
                note: None,
            });
            let slot = frame
                .relative_offset(arch, bp_name, 0)
                .map_or_else(|| sp.clone(), |off| VarNode::stack(off, w));
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(bp),
                inputs: vec![slot],
                note: None,
            });
            emit_writeback(addr, sp, i64::from(w), w, out);
            return true;
        }
        "cbw" | "cwde" | "cdqe" => {
            let (dst_bits, src_bits) = match mnem {
                "cbw" => (16, 8),
                "cwde" => (32, 16),
                _ => (64, 32),
            };
            let parent = if arch == Architecture::X86_64 {
                "rax"
            } else {
                "eax"
            };
            let src_reg = RegOp::new(parent, 0, src_bits);
            let dst_reg = RegOp::new(parent, 0, dst_bits);
            let src_val = read_reg_op(arch, addr, seq, &src_reg, out);
            let ext = next_temp(addr, seq, dst_bits / 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::SExt,
                output: Some(ext.clone()),
                inputs: vec![src_val],
                note: None,
            });
            write_reg_op(arch, addr, seq, &dst_reg, ext, out);
            return true;
        }
        "cwd" | "cdq" | "cqo" => {
            let (bits, shift) = match mnem {
                "cwd" => (16, 15u64),
                "cdq" => (32, 31u64),
                _ => (64, 63u64),
            };
            let ax = RegOp::new(
                if arch == Architecture::X86_64 {
                    "rax"
                } else {
                    "eax"
                },
                0,
                bits,
            );
            let dx = RegOp::new(
                if arch == Architecture::X86_64 {
                    "rdx"
                } else {
                    "edx"
                },
                2,
                bits,
            );
            let src_v = read_reg_op(arch, addr, seq, &ax, out);
            let res = next_temp(addr, seq, bits / 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::AShr,
                output: Some(res.clone()),
                inputs: vec![src_v, VarNode::constant(shift, 4)],
                note: None,
            });
            write_reg_op(arch, addr, seq, &dx, res, out);
            return true;
        }
        "bswap" if s.operands.len() == 1 => {
            let dst = eval_op_kind(arch, addr, seq, &s.operands[0], None, w, frame, out);
            let sz = dst.size;
            if matches!(sz, 4 | 8) {
                let note = if sz == 8 {
                    "pcodeop:bswap64"
                } else {
                    "pcodeop:bswap32"
                };
                let res = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(res.clone()),
                    inputs: vec![dst],
                    note: Some(note.into()),
                });
                write_op_kind(arch, addr, seq, &s.operands[0], None, frame, res, None, out);
                return true;
            }
        }
        "not" if s.operands.len() == 1 => {
            let width = mem_op_bytes(&s.operands[0], w);
            let val = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                width,
                frame,
                out,
            );
            let res = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(res.clone()),
                inputs: vec![val],
                note: s.prefixes.lock.then(|| "atomic_lock".into()),
            });
            write_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                frame,
                res,
                None,
                out,
            );
            return true;
        }
        _ => {}
    }

    // 4. Flags-updating ALU / Compare / Shift / Bit-test / Rotate
    if let Some((kind, op, writes)) = match mnem {
        "cmp" => Some((crate::x86::FlagOperation::Subtract, Op::Sub, false)),
        "test" => Some((crate::x86::FlagOperation::And, Op::And, false)),
        "add" => Some((crate::x86::FlagOperation::Add, Op::Add, true)),
        "sub" | "neg" => Some((crate::x86::FlagOperation::Subtract, Op::Sub, true)),
        "and" => Some((crate::x86::FlagOperation::And, Op::And, true)),
        "or" => Some((crate::x86::FlagOperation::Or, Op::Or, true)),
        "xor" => Some((crate::x86::FlagOperation::Xor, Op::Xor, true)),
        "inc" => Some((crate::x86::FlagOperation::Increment, Op::Add, true)),
        "dec" => Some((crate::x86::FlagOperation::Decrement, Op::Sub, true)),
        "adc" => Some((crate::x86::FlagOperation::AddCarry, Op::Add, true)),
        "sbb" => Some((crate::x86::FlagOperation::SubtractBorrow, Op::Sub, true)),
        "shl" | "sal" => Some((crate::x86::FlagOperation::ShiftLeft, Op::Shl, true)),
        "shr" => Some((crate::x86::FlagOperation::ShiftRight, Op::LShr, true)),
        "sar" => Some((crate::x86::FlagOperation::ShiftArithmetic, Op::AShr, true)),
        "comiss" | "comisd" | "ucomiss" | "ucomisd" | "vcomiss" | "vcomisd" | "vucomiss"
        | "vucomisd" => Some((crate::x86::FlagOperation::FloatCompare, Op::FCmp, false)),
        _ => None,
    } && !s.operands.is_empty()
    {
        use crate::x86::FlagOperation as Flag;
        let fp_width =
            (kind == Flag::FloatCompare).then_some(if mnem.ends_with("ss") { 4 } else { 8 });
        let width = fp_width.unwrap_or_else(|| mem_op_bytes(&s.operands[0], w));
        let lhs = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            width,
            frame,
            out,
        );
        let lhs = if let Some(fw) = fp_width {
            fit_width(addr, seq, lhs, fw, false, out)
        } else {
            lhs
        };
        let (mut left, mut right) = if let Some(src_op) = s.operands.get(1) {
            let r = eval_op_kind(arch, addr, seq, src_op, insn.data_target, width, frame, out);
            let r = if let Some(fw) = fp_width {
                fit_width(addr, seq, r, fw, false, out)
            } else {
                r
            };
            (lhs.clone(), r)
        } else if matches!(kind, Flag::Increment | Flag::Decrement) {
            (lhs.clone(), VarNode::constant(1, width))
        } else if mnem == "neg" {
            (VarNode::constant(0, width), lhs.clone())
        } else {
            return false;
        };
        if writes
            && matches!(op, Op::Xor | Op::Sub)
            && matches!(&s.operands[0], OpKind::Reg(_))
            && matches!(s.operands.get(1), Some(OpKind::Reg(_)))
            && left == right
        {
            left = VarNode::constant(0, width);
            right = left.clone();
        }
        let is_shift = matches!(
            kind,
            Flag::ShiftLeft | Flag::ShiftRight | Flag::ShiftArithmetic
        );
        if right.space == Space::Constant {
            right.size = width;
            if is_shift {
                right.offset &= if width == 8 { 63 } else { 31 };
                if right.offset == 0 {
                    return true;
                }
            } else if width < 8 {
                right.offset &= (1u64 << (u32::from(width) * 8)) - 1;
            }
        } else if is_shift {
            let count = next_temp(addr, seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(count.clone()),
                inputs: vec![
                    right,
                    VarNode::constant(if width == 8 { 63 } else { 31 }, 1),
                ],
                note: None,
            });
            right = count;
        }
        let carry = matches!(kind, Flag::AddCarry | Flag::SubtractBorrow)
            .then(|| x86_flags::emit_condition(crate::x86::Condition::Below, addr, seq, out));
        let mut flag_inputs = vec![left.clone(), right.clone()];
        if let Some(c) = &carry {
            flag_inputs.push(c.clone());
        } else if is_shift || matches!(kind, Flag::Increment | Flag::Decrement) {
            flag_inputs.push(crate::x86::flags());
        }
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Flags(kind),
            output: Some(crate::x86::flags()),
            inputs: flag_inputs,
            note: None,
        });
        if writes {
            let lock_note = s.prefixes.lock.then(|| "atomic_lock".to_owned());
            let direct_dst = match &s.operands[0] {
                OpKind::Reg(r)
                    if !(r.subreg_offset > 0 || (r.bits <= 16 && is_x86_gpr_name(&r.name))) =>
                {
                    Some(VarNode::reg(&r.name, r.bytes()))
                }
                _ => None,
            };
            if let Some(c) = carry {
                let first = next_temp(addr, seq, width);
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(first.clone()),
                    inputs: vec![left, right],
                    note: lock_note.clone(),
                });
                let c_ext = fit_width(addr, seq, c, width, false, out);
                if let Some(dst_reg) = direct_dst {
                    out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(dst_reg),
                        inputs: vec![first, c_ext],
                        note: lock_note,
                    });
                } else {
                    let combined = next_temp(addr, seq, width);
                    out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(combined.clone()),
                        inputs: vec![first, c_ext],
                        note: lock_note.clone(),
                    });
                    write_op_kind(
                        arch,
                        addr,
                        seq,
                        &s.operands[0],
                        insn.data_target,
                        frame,
                        combined,
                        lock_note,
                        out,
                    );
                }
            } else if let Some(dst_reg) = direct_dst {
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst_reg),
                    inputs: vec![left, right],
                    note: lock_note,
                });
            } else {
                let result = next_temp(addr, seq, width);
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(result.clone()),
                    inputs: vec![left, right],
                    note: lock_note.clone(),
                });
                write_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[0],
                    insn.data_target,
                    frame,
                    result,
                    lock_note,
                    out,
                );
            }
        }
        return true;
    }

    // 5. Data movement: mov, movabs, movzx, movsx, movsxd, lea, push, pop
    match mnem {
        "mov" | "movabs" | "movzx" | "movsx" | "movsxd" if s.operands.len() >= 2 => {
            let dst_bytes = mem_op_bytes(&s.operands[0], w);
            let src_bytes = mem_op_bytes(&s.operands[1], dst_bytes);
            let signed = matches!(mnem, "movsx" | "movsxd");
            let val = if let OpKind::Mem(mem) = &s.operands[1] {
                let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let loaded = next_temp(addr, seq, src_bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(loaded.clone()),
                    inputs: vec![ptr],
                    note: None,
                });
                fit_width(addr, seq, loaded, dst_bytes, signed, out)
            } else {
                let raw = eval_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[1],
                    insn.data_target,
                    src_bytes,
                    frame,
                    out,
                );
                fit_width(addr, seq, raw, dst_bytes, signed, out)
            };
            write_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                frame,
                val,
                None,
                out,
            );
            return true;
        }
        "lea" if s.operands.len() >= 2 => {
            if let OpKind::Mem(mem) = &s.operands[1] {
                let (addr_node, _) =
                    mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                let dst_bytes = mem_op_bytes(&s.operands[0], w);
                let val = if addr_node.space == Space::Stack {
                    let t = next_temp(addr, seq, dst_bytes);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(t.clone()),
                        inputs: vec![addr_node],
                        note: Some("addr_of".into()),
                    });
                    t
                } else {
                    fit_width(addr, seq, addr_node, dst_bytes, false, out)
                };
                write_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[0],
                    insn.data_target,
                    frame,
                    val,
                    None,
                    out,
                );
                return true;
            }
        }
        "push" if s.operands.len() == 1 => {
            let bytes = mem_op_bytes(&s.operands[0], w);
            let mut val = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                bytes,
                frame,
                out,
            );
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            if val.base_key() == sp.base_key() {
                let tmp = next_temp(addr, seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(tmp.clone()),
                    inputs: vec![val],
                    note: None,
                });
                val = tmp;
            }
            emit_writeback(addr, sp.clone(), -i64::from(bytes), w, out);
            let slot = frame
                .relative_offset(arch, sp_name, -i64::from(bytes))
                .map_or(sp, |offset| VarNode::stack(offset, w));
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot, val],
                note: None,
            });
            return true;
        }
        "pop" if s.operands.len() == 1 => {
            let bytes = mem_op_bytes(&s.operands[0], w);
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let slot = frame
                .relative_offset(arch, sp_name, 0)
                .map_or_else(|| sp.clone(), |offset| VarNode::stack(offset, w));
            let tmp = next_temp(addr, seq, bytes);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(tmp.clone()),
                inputs: vec![slot],
                note: None,
            });
            let is_sp = matches!(&s.operands[0], OpKind::Reg(r) if r.name == sp_name);
            if !is_sp {
                emit_writeback(addr, sp, i64::from(bytes), w, out);
            }
            let post_frame = frame.after(arch, insn);
            write_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                post_frame,
                tmp,
                None,
                out,
            );
            return true;
        }
        _ if mnem.starts_with("cmov") && s.operands.len() >= 2 => {
            let suffix = mnem.strip_prefix("cmov").unwrap_or("");
            if let Some(kind) = crate::x86::Condition::from_suffix(suffix) {
                let width = mem_op_bytes(&s.operands[0], w);
                let old_dst =
                    eval_op_kind(arch, addr, seq, &s.operands[0], None, width, frame, out);
                let src = eval_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[1],
                    insn.data_target,
                    width,
                    frame,
                    out,
                );
                let cond = x86_flags::emit_condition(kind, addr, seq, out);
                let sel = next_temp(addr, seq, width);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Select,
                    output: Some(sel.clone()),
                    inputs: vec![cond, src, old_dst],
                    note: None,
                });
                write_op_kind(arch, addr, seq, &s.operands[0], None, frame, sel, None, out);
                return true;
            }
        }
        _ if mnem.starts_with("set") && s.operands.len() == 1 => {
            let suffix = mnem.strip_prefix("set").unwrap_or("");
            if let Some(kind) = crate::x86::Condition::from_suffix(suffix) {
                let cond = x86_flags::emit_condition(kind, addr, seq, out);
                write_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[0],
                    insn.data_target,
                    frame,
                    cond,
                    None,
                    out,
                );
                return true;
            }
        }
        "imul" if s.operands.len() >= 2 => {
            let width = mem_op_bytes(&s.operands[0], w);
            let (lhs, rhs) = if s.operands.len() == 3 {
                (
                    eval_op_kind(
                        arch,
                        addr,
                        seq,
                        &s.operands[1],
                        insn.data_target,
                        width,
                        frame,
                        out,
                    ),
                    eval_op_kind(
                        arch,
                        addr,
                        seq,
                        &s.operands[2],
                        insn.data_target,
                        width,
                        frame,
                        out,
                    ),
                )
            } else {
                (
                    eval_op_kind(
                        arch,
                        addr,
                        seq,
                        &s.operands[0],
                        insn.data_target,
                        width,
                        frame,
                        out,
                    ),
                    eval_op_kind(
                        arch,
                        addr,
                        seq,
                        &s.operands[1],
                        insn.data_target,
                        width,
                        frame,
                        out,
                    ),
                )
            };
            let prod = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            write_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                frame,
                prod,
                None,
                out,
            );
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Unknown),
                output: Some(crate::x86::flags()),
                inputs: vec![],
                note: None,
            });
            return true;
        }
        "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
        | "vaddss" | "vaddsd" | "vsubss" | "vsubsd" | "vmulss" | "vmulsd" | "vdivss" | "vdivsd"
        | "minss" | "minsd" | "vminss" | "vminsd" | "maxss" | "maxsd" | "vmaxss" | "vmaxsd"
            if s.operands.len() >= 2 =>
        {
            let base = mnem.strip_prefix('v').unwrap_or(mnem);
            let is_vex3 = mnem.starts_with('v') && s.operands.len() >= 3;
            let fp_bytes = if base.ends_with("ss") { 4 } else { 8 };
            let fop = if base.starts_with("add") {
                Op::FAdd
            } else if base.starts_with("sub") {
                Op::FSub
            } else if base.starts_with("mul") {
                Op::FMul
            } else {
                Op::FDiv
            };
            let eval_fp = |op_kind: &OpKind, out: &mut Vec<ZirInsn>, seq: &mut u64| match op_kind {
                OpKind::Reg(r) if r.bytes() > fp_bytes => VarNode::reg(&r.name, fp_bytes),
                _ => {
                    let v = eval_op_kind(
                        arch,
                        addr,
                        seq,
                        op_kind,
                        insn.data_target,
                        fp_bytes,
                        frame,
                        out,
                    );
                    fit_width(addr, seq, v, fp_bytes, false, out)
                }
            };
            let (lhs_op, rhs_op) = if is_vex3 {
                (&s.operands[1], &s.operands[2])
            } else {
                (&s.operands[0], &s.operands[1])
            };
            let lhs = eval_fp(lhs_op, out, seq);
            let rhs = eval_fp(rhs_op, out, seq);
            if let OpKind::Reg(r) = &s.operands[0] {
                if base.starts_with("min") || base.starts_with("max") {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CallOther,
                        output: Some(VarNode::reg(&r.name, fp_bytes)),
                        inputs: vec![lhs, rhs],
                        note: Some(format!("pcodeop:x86_{base}")),
                    });
                } else {
                    out.push(ZirInsn {
                        address: addr,
                        op: fop,
                        output: Some(VarNode::reg(&r.name, fp_bytes)),
                        inputs: vec![lhs, rhs],
                        note: None,
                    });
                }
                return true;
            }
        }
        "sqrtss" | "sqrtsd" | "vsqrtss" | "vsqrtsd" if s.operands.len() >= 2 => {
            let base = mnem.strip_prefix('v').unwrap_or(mnem);
            let fp_bytes = if base.ends_with("ss") { 4 } else { 8 };
            let src_op = if mnem.starts_with('v') && s.operands.len() >= 3 {
                &s.operands[2]
            } else {
                &s.operands[1]
            };
            let src = match src_op {
                OpKind::Reg(r) if r.bytes() > fp_bytes => VarNode::reg(&r.name, fp_bytes),
                other => {
                    let v = eval_op_kind(
                        arch,
                        addr,
                        seq,
                        other,
                        insn.data_target,
                        fp_bytes,
                        frame,
                        out,
                    );
                    fit_width(addr, seq, v, fp_bytes, false, out)
                }
            };
            if let OpKind::Reg(r) = &s.operands[0] {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(VarNode::reg(&r.name, fp_bytes)),
                    inputs: vec![src],
                    note: Some("pcodeop:fsqrt".into()),
                });
                return true;
            }
        }
        "movss" | "movsd" | "vmovss" | "vmovsd" if s.operands.len() >= 2 => {
            let base = mnem.strip_prefix('v').unwrap_or(mnem);
            let fp_bytes = if base == "movss" { 4 } else { 8 };
            if mnem.starts_with('v')
                && s.operands.len() >= 3
                && let OpKind::Reg(dst) = &s.operands[0]
            {
                let sv = match &s.operands[2] {
                    OpKind::Reg(src) if src.bytes() > fp_bytes => VarNode::reg(&src.name, fp_bytes),
                    other => {
                        let v = eval_op_kind(
                            arch,
                            addr,
                            seq,
                            other,
                            insn.data_target,
                            fp_bytes,
                            frame,
                            out,
                        );
                        fit_width(addr, seq, v, fp_bytes, false, out)
                    }
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg(&dst.name, fp_bytes)),
                    inputs: vec![sv],
                    note: None,
                });
                return true;
            }
            if matches!(s.operands[0], OpKind::Mem(_)) {
                let val = match &s.operands[1] {
                    OpKind::Reg(r) if r.bytes() > fp_bytes => VarNode::reg(&r.name, fp_bytes),
                    other => {
                        let v = eval_op_kind(
                            arch,
                            addr,
                            seq,
                            other,
                            insn.data_target,
                            fp_bytes,
                            frame,
                            out,
                        );
                        fit_width(addr, seq, v, fp_bytes, false, out)
                    }
                };
                write_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[0],
                    insn.data_target,
                    frame,
                    val,
                    None,
                    out,
                );
                return true;
            }
            if matches!(s.operands[1], OpKind::Mem(_))
                && let OpKind::Reg(dst) = &s.operands[0]
            {
                let (ptr, pre) = match &s.operands[1] {
                    OpKind::Mem(m) => mem_op_addr(arch, addr, seq, m, insn.data_target, frame, out),
                    _ => unreachable!(),
                };
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                emit_load(
                    addr,
                    seq,
                    ptr,
                    VarNode::reg(&dst.name, fp_bytes),
                    fp_bytes,
                    false,
                    out,
                );
                if let OpKind::Mem(m) = &s.operands[1] {
                    emit_mem_post_wb(arch, addr, m, out);
                }
                return true;
            }
            if let (OpKind::Reg(dst), OpKind::Reg(src)) = (&s.operands[0], &s.operands[1]) {
                let sv = if src.bytes() > fp_bytes {
                    VarNode::reg(&src.name, fp_bytes)
                } else {
                    read_reg_op(arch, addr, seq, src, out)
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(VarNode::reg(&dst.name, fp_bytes)),
                    inputs: vec![sv],
                    note: None,
                });
                return true;
            }
        }
        "cvtsi2ss" | "cvtsi2sd" | "cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si"
        | "vcvtsi2ss" | "vcvtsi2sd" | "vcvttss2si" | "vcvttsd2si" | "vcvtss2si" | "vcvtsd2si"
        | "cvtss2sd" | "cvtsd2ss" | "vcvtss2sd" | "vcvtsd2ss"
            if s.operands.len() >= 2 =>
        {
            let base = mnem.strip_prefix('v').unwrap_or(mnem);
            let is_f2f = matches!(base, "cvtss2sd" | "cvtsd2ss");
            let to_float = base.starts_with("cvtsi2");
            let src_op = if mnem.starts_with('v') && s.operands.len() >= 3 {
                &s.operands[2]
            } else {
                &s.operands[1]
            };
            if is_f2f {
                let (src_bytes, dst_bytes) = if base == "cvtss2sd" {
                    (4u16, 8u16)
                } else {
                    (8u16, 4u16)
                };
                let src = match src_op {
                    OpKind::Reg(r) if r.bytes() > src_bytes => VarNode::reg(&r.name, src_bytes),
                    other => {
                        let v = eval_op_kind(
                            arch,
                            addr,
                            seq,
                            other,
                            insn.data_target,
                            src_bytes,
                            frame,
                            out,
                        );
                        fit_width(addr, seq, v, src_bytes, false, out)
                    }
                };
                if let OpKind::Reg(r) = &s.operands[0] {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::CallOther,
                        output: Some(VarNode::reg(&r.name, dst_bytes)),
                        inputs: vec![src],
                        note: Some("pcodeop:float2float".into()),
                    });
                    return true;
                }
            }
            let fp_bytes = if base.ends_with("ss") || base.contains("ss2") {
                4
            } else {
                8
            };
            let src_bytes = if to_float {
                mem_op_bytes(src_op, w)
            } else {
                fp_bytes
            };
            let src = match src_op {
                OpKind::Reg(r) if !to_float && r.bytes() > fp_bytes => {
                    VarNode::reg(&r.name, fp_bytes)
                }
                other => {
                    let v = eval_op_kind(
                        arch,
                        addr,
                        seq,
                        other,
                        insn.data_target,
                        src_bytes,
                        frame,
                        out,
                    );
                    fit_width(addr, seq, v, src_bytes, false, out)
                }
            };
            let dst_bytes = if to_float {
                fp_bytes
            } else {
                mem_op_bytes(&s.operands[0], w)
            };
            if to_float && let OpKind::Reg(r) = &s.operands[0] {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::IntToFloat,
                    output: Some(VarNode::reg(&r.name, fp_bytes)),
                    inputs: vec![src],
                    note: None,
                });
            } else {
                let conv = next_temp(addr, seq, dst_bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: if to_float {
                        Op::IntToFloat
                    } else {
                        Op::FloatToInt
                    },
                    output: Some(conv.clone()),
                    inputs: vec![src],
                    note: None,
                });
                write_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[0],
                    insn.data_target,
                    frame,
                    conv,
                    None,
                    out,
                );
            }
            return true;
        }
        _ => {}
    }

    // 6. Structured x86 bit-test, rotate, vector/AVX, div/idiv (zero clone/fallback!)
    if matches!(mnem, "bt" | "bts" | "btr" | "btc") && s.operands.len() >= 2 {
        let mut index = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            mem_op_bytes(&s.operands[1], w),
            frame,
            out,
        );
        let (value, mem_ptr, mem_wb) = if let OpKind::Mem(mem) = &s.operands[0] {
            let size = mem_op_bytes(&s.operands[0], index.size);
            if !matches!(size, 2 | 4 | 8)
                || !(index.space == Space::Constant
                    || (index.space == Space::Register && index.size == size))
            {
                return false;
            }
            let (base, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
            if let Some((b, d)) = pre {
                emit_writeback(addr, b, d, w, out);
            }
            let ptr = if index.space == Space::Constant {
                base
            } else {
                let bnode = if base.space == Space::Stack {
                    let t = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(t.clone()),
                        inputs: vec![base],
                        note: Some("addr_of".into()),
                    });
                    t
                } else {
                    base
                };
                let wshift = u64::from(index.size.trailing_zeros());
                let widx = next_temp(addr, seq, index.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::AShr,
                    output: Some(widx.clone()),
                    inputs: vec![index.clone(), VarNode::constant(wshift + 3, 1)],
                    note: None,
                });
                let widx = if index.size < w {
                    let ext = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::SExt,
                        output: Some(ext.clone()),
                        inputs: vec![widx],
                        note: None,
                    });
                    ext
                } else {
                    widx
                };
                let disp = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(disp.clone()),
                    inputs: vec![widx, VarNode::constant(wshift, 1)],
                    note: None,
                });
                let eff = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(eff.clone()),
                    inputs: vec![bnode, disp],
                    note: None,
                });
                eff
            };
            let loaded = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![ptr.clone()],
                note: None,
            });
            (loaded, Some(ptr), Some(mem))
        } else {
            let v = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                mem_op_bytes(&s.operands[0], w),
                frame,
                out,
            );
            (v, None, None)
        };
        let size = value.size;
        if index.space == Space::Constant {
            index.size = size;
        }
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Flags(crate::x86::FlagOperation::BitTest),
            output: Some(crate::x86::flags()),
            inputs: vec![value.clone(), index.clone(), crate::x86::flags()],
            note: None,
        });
        if mnem != "bt" {
            let shift = next_temp(addr, seq, size);
            let mask = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(shift.clone()),
                inputs: vec![index, VarNode::constant(u64::from(size) * 8 - 1, size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(mask.clone()),
                inputs: vec![VarNode::constant(1, size), shift],
                note: None,
            });
            let (bop, mask) = match mnem {
                "bts" => (Op::Or, mask),
                "btc" => (Op::Xor, mask),
                _ => {
                    let inv = next_temp(addr, seq, size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Not,
                        output: Some(inv.clone()),
                        inputs: vec![mask],
                        note: None,
                    });
                    (Op::And, inv)
                }
            };
            let res = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: bop,
                output: Some(res.clone()),
                inputs: vec![value, mask],
                note: None,
            });
            if let Some(ptr) = mem_ptr {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![ptr, res],
                    note: None,
                });
            } else {
                write_op_kind(arch, addr, seq, &s.operands[0], None, frame, res, None, out);
            }
        }
        if let Some(mem) = mem_wb {
            emit_mem_post_wb(arch, addr, mem, out);
        }
        return true;
    }
    if matches!(mnem, "rol" | "ror") && !s.operands.is_empty() && s.operands.len() <= 2 {
        let size = mem_op_bytes(&s.operands[0], w);
        if !matches!(size, 1 | 2 | 4 | 8) {
            return false;
        }
        let bits = u64::from(size) * 8;
        let raw_count = s
            .operands
            .get(1)
            .map(|op| eval_op_kind(arch, addr, seq, op, insn.data_target, 1, frame, out))
            .unwrap_or_else(|| VarNode::constant(1, 1));
        if raw_count.space == Space::Constant && (raw_count.offset & (bits - 1)) == 0 {
            return true;
        }
        let (lhs, mem_ptr) = if let OpKind::Mem(mem) = &s.operands[0] {
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
            if let Some((b, d)) = pre {
                emit_writeback(addr, b, d, w, out);
            }
            let loaded = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(loaded.clone()),
                inputs: vec![ptr.clone()],
                note: None,
            });
            (loaded, Some((ptr, mem)))
        } else {
            (
                eval_op_kind(arch, addr, seq, &s.operands[0], None, size, frame, out),
                None,
            )
        };
        let (sh_left, sh_right) = if raw_count.space == Space::Constant {
            let c = raw_count.offset & (bits - 1);
            let inv = (bits - c) & (bits - 1);
            let (l, r) = if mnem == "rol" { (c, inv) } else { (inv, c) };
            (VarNode::constant(l, size), VarNode::constant(r, size))
        } else {
            let rc = fit_width(addr, seq, raw_count, size, false, out);
            let c = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(c.clone()),
                inputs: vec![rc, VarNode::constant(bits - 1, size)],
                note: None,
            });
            let inv = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(inv.clone()),
                inputs: vec![VarNode::constant(bits, size), c.clone()],
                note: None,
            });
            let inv_masked = next_temp(addr, seq, size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(inv_masked.clone()),
                inputs: vec![inv, VarNode::constant(bits - 1, size)],
                note: None,
            });
            if mnem == "rol" {
                (c, inv_masked)
            } else {
                (inv_masked, c)
            }
        };
        let hi = next_temp(addr, seq, size);
        out.push(ZirInsn {
            address: addr,
            op: Op::Shl,
            output: Some(hi.clone()),
            inputs: vec![lhs.clone(), sh_left],
            note: None,
        });
        let lo = next_temp(addr, seq, size);
        out.push(ZirInsn {
            address: addr,
            op: Op::LShr,
            output: Some(lo.clone()),
            inputs: vec![lhs, sh_right],
            note: None,
        });
        let res = next_temp(addr, seq, size);
        out.push(ZirInsn {
            address: addr,
            op: Op::Or,
            output: Some(res.clone()),
            inputs: vec![hi, lo],
            note: None,
        });
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Flags(crate::x86::FlagOperation::Unknown),
            output: Some(crate::x86::flags()),
            inputs: vec![],
            note: None,
        });
        if let Some((ptr, mem)) = mem_ptr {
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, res],
                note: None,
            });
            emit_mem_post_wb(arch, addr, mem, out);
        } else {
            write_op_kind(arch, addr, seq, &s.operands[0], None, frame, res, None, out);
        }
        return true;
    }
    let ops = split_operands(&insn.operands);
    if vector::x86_mnem(arch, mnem, insn, &ops, frame, seq, out) {
        return true;
    }

    // Also handle single-operand mul/imul/div/idiv and bit-scan/popcnt via legacy mnemonics if needed
    if matches!(mnem, "mul" | "imul") && s.operands.len() == 1 {
        let rhs = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            w,
            frame,
            out,
        );
        let bytes = rhs.size;
        if bytes == 1 {
            let ext = if mnem == "imul" { Op::SExt } else { Op::ZExt };
            let l16 = next_temp(addr, seq, 2);
            let r16 = next_temp(addr, seq, 2);
            let al = read_reg_op(
                arch,
                addr,
                seq,
                &RegOp::new(
                    if arch == Architecture::X86_64 {
                        "rax"
                    } else {
                        "eax"
                    },
                    0,
                    8,
                ),
                out,
            );
            out.push(ZirInsn {
                address: addr,
                op: ext,
                output: Some(l16.clone()),
                inputs: vec![al],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: ext,
                output: Some(r16.clone()),
                inputs: vec![rhs],
                note: None,
            });
            let prod = next_temp(addr, seq, 2);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod.clone()),
                inputs: vec![l16, r16],
                note: None,
            });
            write_reg_op(
                arch,
                addr,
                seq,
                &RegOp::new(
                    if arch == Architecture::X86_64 {
                        "rax"
                    } else {
                        "eax"
                    },
                    0,
                    16,
                ),
                prod,
                out,
            );
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Unknown),
                output: Some(crate::x86::flags()),
                inputs: vec![],
                note: None,
            });
            return true;
        } else if matches!(bytes, 2 | 4 | 8) {
            let bits = bytes * 8;
            let ax = RegOp::new(
                if arch == Architecture::X86_64 {
                    "rax"
                } else {
                    "eax"
                },
                0,
                bits,
            );
            let dx = RegOp::new(
                if arch == Architecture::X86_64 {
                    "rdx"
                } else {
                    "edx"
                },
                2,
                bits,
            );
            let lo_in = read_reg_op(arch, addr, seq, &ax, out);
            let lo_res = next_temp(addr, seq, bytes);
            let hi_res = next_temp(addr, seq, bytes);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(lo_res.clone()),
                inputs: vec![lo_in.clone(), rhs.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: if mnem == "imul" { Op::SMulH } else { Op::UMulH },
                output: Some(hi_res.clone()),
                inputs: vec![lo_in, rhs],
                note: None,
            });
            write_reg_op(arch, addr, seq, &ax, lo_res, out);
            write_reg_op(arch, addr, seq, &dx, hi_res, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Unknown),
                output: Some(crate::x86::flags()),
                inputs: vec![],
                note: None,
            });
            return true;
        }
    }
    if matches!(mnem, "div" | "idiv") && ops.len() == 1 {
        x86_flags::lift_divide_mnem(arch, addr, insn.data_target, mnem, ops[0], frame, seq, out);
        return true;
    }
    if matches!(mnem, "bsf" | "bsr" | "tzcnt" | "lzcnt" | "popcnt") && s.operands.len() >= 2 {
        let width = mem_op_bytes(&s.operands[0], w);
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let tmp = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::CallOther,
            output: Some(tmp.clone()),
            inputs: vec![src],
            note: Some(format!("pcodeop:x86_{mnem}")),
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            tmp,
            None,
            out,
        );
        return true;
    }

    // BMI1 / BMI2 instructions: bzhi, blsi, blsr, blsmsk, shlx, shrx, sarx, rorx, bextr, pext, pdep, mulx
    if mnem == "bzhi" && s.operands.len() >= 3 {
        let width = mem_op_bytes(&s.operands[0], w);
        let bits = u64::from(width) * 8;
        let all_ones = if width >= 8 {
            u64::MAX
        } else {
            (1u64 << bits) - 1
        };
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let raw_idx = eval_op_kind(arch, addr, seq, &s.operands[2], None, width, frame, out);
        let idx8 = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::And,
            output: Some(idx8.clone()),
            inputs: vec![raw_idx, VarNode::constant(0xff, width)],
            note: None,
        });
        let in_range = next_temp(addr, seq, 1);
        out.push(ZirInsn {
            address: addr,
            op: Op::ULt,
            output: Some(in_range.clone()),
            inputs: vec![idx8.clone(), VarNode::constant(bits, width)],
            note: None,
        });
        let shifted = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Shl,
            output: Some(shifted.clone()),
            inputs: vec![VarNode::constant(1, width), idx8],
            note: None,
        });
        let low_mask = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Sub,
            output: Some(low_mask.clone()),
            inputs: vec![shifted, VarNode::constant(1, width)],
            note: None,
        });
        let mask = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::Select,
            output: Some(mask.clone()),
            inputs: vec![in_range, low_mask, VarNode::constant(all_ones, width)],
            note: None,
        });
        let res = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::And,
            output: Some(res.clone()),
            inputs: vec![src, mask],
            note: None,
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            res,
            None,
            out,
        );
        return true;
    }
    if matches!(mnem, "blsi" | "blsr" | "blsmsk") && s.operands.len() >= 2 {
        let width = mem_op_bytes(&s.operands[0], w);
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let rhs = next_temp(addr, seq, width);
        if mnem == "blsi" {
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(rhs.clone()),
                inputs: vec![VarNode::constant(0, width), src.clone()],
                note: None,
            });
        } else {
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(rhs.clone()),
                inputs: vec![src.clone(), VarNode::constant(1, width)],
                note: None,
            });
        }
        let res = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: if mnem == "blsmsk" { Op::Xor } else { Op::And },
            output: Some(res.clone()),
            inputs: vec![src, rhs],
            note: None,
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            res,
            None,
            out,
        );
        return true;
    }
    if matches!(mnem, "shlx" | "shrx" | "sarx" | "rorx") && s.operands.len() >= 3 {
        let width = mem_op_bytes(&s.operands[0], w);
        let cnt_mask = if width >= 8 { 63u64 } else { 31u64 };
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let raw_cnt = eval_op_kind(arch, addr, seq, &s.operands[2], None, width, frame, out);
        let cnt = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::And,
            output: Some(cnt.clone()),
            inputs: vec![raw_cnt, VarNode::constant(cnt_mask, width)],
            note: None,
        });
        let res = next_temp(addr, seq, width);
        if mnem == "rorx" {
            let bits = u64::from(width) * 8;
            let inv = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(inv.clone()),
                inputs: vec![VarNode::constant(bits, width), cnt.clone()],
                note: None,
            });
            let lo = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(lo.clone()),
                inputs: vec![src.clone(), cnt],
                note: None,
            });
            let hi = next_temp(addr, seq, width);
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(hi.clone()),
                inputs: vec![src, inv],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(res.clone()),
                inputs: vec![lo, hi],
                note: None,
            });
        } else {
            let op = match mnem {
                "shlx" => Op::Shl,
                "shrx" => Op::LShr,
                _ => Op::AShr,
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(res.clone()),
                inputs: vec![src, cnt],
                note: None,
            });
        }
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            res,
            None,
            out,
        );
        return true;
    }
    if matches!(mnem, "bextr" | "pext" | "pdep") && s.operands.len() >= 3 {
        let width = mem_op_bytes(&s.operands[0], w);
        let src = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[1],
            insn.data_target,
            width,
            frame,
            out,
        );
        let ctrl = eval_op_kind(
            arch,
            addr,
            seq,
            &s.operands[2],
            insn.data_target,
            width,
            frame,
            out,
        );
        let res = next_temp(addr, seq, width);
        out.push(ZirInsn {
            address: addr,
            op: Op::CallOther,
            output: Some(res.clone()),
            inputs: vec![src, ctrl],
            note: Some(format!("pcodeop:x86_{mnem}")),
        });
        write_op_kind(
            arch,
            addr,
            seq,
            &s.operands[0],
            insn.data_target,
            frame,
            res,
            None,
            out,
        );
        return true;
    }

    // Double-precision shifts: `shld dst, src, count` / `shrd dst, src, count`
    if matches!(mnem, "shld" | "shrd") && s.operands.len() >= 3 {
        let is_left = mnem == "shld";
        let width = mem_op_bytes(&s.operands[0], w);
        if matches!(width, 2 | 4 | 8) {
            let bits = u64::from(width) * 8;
            let count_mask = if width == 8 { 63u64 } else { 31u64 };
            let dst = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                width,
                frame,
                out,
            );
            let src = eval_op_kind(
                arch,
                addr,
                seq,
                &s.operands[1],
                insn.data_target,
                width,
                frame,
                out,
            );
            let raw_cnt = eval_op_kind(arch, addr, seq, &s.operands[2], None, 1, frame, out);
            let res = if raw_cnt.space == Space::Constant {
                let mut c = raw_cnt.offset & count_mask;
                if width == 2 {
                    c %= 16;
                }
                if c == 0 {
                    return true;
                }
                let (op1, op2) = if is_left {
                    (Op::Shl, Op::LShr)
                } else {
                    (Op::LShr, Op::Shl)
                };
                let p1 = next_temp(addr, seq, width);
                let p2 = next_temp(addr, seq, width);
                let combined = next_temp(addr, seq, width);
                out.push(ZirInsn {
                    address: addr,
                    op: op1,
                    output: Some(p1.clone()),
                    inputs: vec![dst, VarNode::constant(c, 1)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: op2,
                    output: Some(p2.clone()),
                    inputs: vec![src, VarNode::constant(bits - c, 1)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(combined.clone()),
                    inputs: vec![p1, p2],
                    note: None,
                });
                combined
            } else {
                let c = next_temp(addr, seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(c.clone()),
                    inputs: vec![
                        raw_cnt,
                        VarNode::constant(if width == 2 { 15 } else { count_mask }, 1),
                    ],
                    note: None,
                });
                let is_zero = next_temp(addr, seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Eq,
                    output: Some(is_zero.clone()),
                    inputs: vec![c.clone(), VarNode::constant(0, 1)],
                    note: None,
                });
                let inv_c = next_temp(addr, seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Sub,
                    output: Some(inv_c.clone()),
                    inputs: vec![VarNode::constant(bits, 1), c.clone()],
                    note: None,
                });
                let (op1, op2) = if is_left {
                    (Op::Shl, Op::LShr)
                } else {
                    (Op::LShr, Op::Shl)
                };
                let p1 = next_temp(addr, seq, width);
                let p2 = next_temp(addr, seq, width);
                let combined = next_temp(addr, seq, width);
                let guarded = next_temp(addr, seq, width);
                out.push(ZirInsn {
                    address: addr,
                    op: op1,
                    output: Some(p1.clone()),
                    inputs: vec![dst.clone(), c],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: op2,
                    output: Some(p2.clone()),
                    inputs: vec![src, inv_c],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(combined.clone()),
                    inputs: vec![p1, p2],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Select,
                    output: Some(guarded.clone()),
                    inputs: vec![is_zero, dst, combined],
                    note: None,
                });
                guarded
            };
            write_op_kind(
                arch,
                addr,
                seq,
                &s.operands[0],
                insn.data_target,
                frame,
                res,
                None,
                out,
            );
            return true;
        }
    }

    false
}

pub(super) fn mem_sp_arg_note_pub(mem: &MemOp) -> Option<String> {
    mem_sp_arg_note(mem)
}

fn mem_sp_arg_note(mem: &MemOp) -> Option<String> {
    let base = mem.base.as_ref()?;
    let align = if base.name == "esp" { 4 } else { 8 };
    (mem.index.is_none()
        && mem.seg.is_none()
        && mem.writeback_disp.is_none()
        && matches!(base.name.as_str(), "rsp" | "esp" | "sp" | "$sp")
        && (0..64).contains(&mem.disp)
        && mem.disp % align == 0)
        .then(|| format!("sp_arg:{}", mem.disp))
}

#[allow(clippy::too_many_arguments)]
fn write_op_kind(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    dst: &OpKind,
    data_target: Option<u64>,
    frame: Frame,
    val: VarNode,
    note: Option<String>,
    out: &mut Vec<ZirInsn>,
) {
    match dst {
        OpKind::Reg(r) => write_reg_op(arch, addr, seq, r, val, out),
        OpKind::Mem(mem) => {
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, word_bytes(arch), out);
            }
            let sp_arg_note = note.or_else(|| mem_sp_arg_note(mem));
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, val],
                note: sp_arg_note,
            });
            emit_mem_post_wb(arch, addr, mem, out);
        }
        _ => {}
    }
}

fn lift_arm64_structured(
    insn: &Instruction,
    s: &StructuredInsn,
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let mnem = s.opcode.as_str();
    let addr = insn.address;
    let w = 8u16;

    // 1. Benign hints, PAC, barriers
    if matches!(mnem, "dmb" | "dsb") {
        out.push(ZirInsn {
            address: addr,
            op: Op::Atomic(AtomicOp::Fence),
            output: None,
            inputs: vec![],
            note: Some(mnem.to_owned()),
        });
        return true;
    }
    if matches!(
        mnem,
        "nop"
            | "yield"
            | "wfe"
            | "wfi"
            | "sev"
            | "sevl"
            | "bti"
            | "isb"
            | "paciasp"
            | "pacibsp"
            | "paciaz"
            | "pacibz"
            | "autiasp"
            | "autibsp"
            | "autiaz"
            | "autibz"
            | "pacia1716"
            | "pacib1716"
            | "autia1716"
            | "autib1716"
            | "xpaclri"
            | "clrex"
            | "prfm"
            | "prfum"
    ) {
        out.push(ZirInsn {
            address: addr,
            op: Op::Nop,
            output: None,
            inputs: vec![],
            note: (mnem != "nop").then(|| mnem.to_owned()),
        });
        return true;
    }
    if mnem == "mrs" && s.operands.len() >= 2 {
        let sys = match &s.operands[1] {
            OpKind::Special(name) => name.to_ascii_lowercase(),
            _ => insn
                .operands
                .split(',')
                .nth(1)
                .map(|t| t.trim().to_ascii_lowercase())
                .unwrap_or_default(),
        };
        let dst = match &s.operands[0] {
            OpKind::Reg(r) if !r.is_zero() => reg_varnode(Architecture::Arm64, r),
            _ => return true,
        };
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
        } else if matches!(
            sys.as_str(),
            "tpidr_el0" | "tpidrro_el0" | "s3_3_c13_c0_2" | "s3_3_c13_c0_3"
        ) {
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![VarNode::reg("tpidr_el0", 8)],
                note: None,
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
        return true;
    }
    if mnem == "udf" {
        out.push(ZirInsn {
            address: addr,
            op: Op::X86InvalidOpcode,
            output: None,
            inputs: vec![],
            note: None,
        });
        return true;
    }
    if mnem == "brk" {
        out.push(ZirInsn {
            address: addr,
            op: Op::X86Breakpoint,
            output: None,
            inputs: vec![],
            note: None,
        });
        return true;
    }

    // 2. Flag writers via structured operands (or fallback to arm64_flags for complex ccmp/fcmp)
    if let Some(flags_kind) = match mnem {
        "adds" | "cmn" => Some(crate::arm64::FlagOperation::Add),
        "subs" | "cmp" | "negs" => Some(crate::arm64::FlagOperation::Subtract),
        "ands" | "tst" => Some(crate::arm64::FlagOperation::And),
        "bics" => Some(crate::arm64::FlagOperation::AndNot),
        _ => None,
    } {
        let has_dst = matches!(mnem, "adds" | "subs" | "ands" | "bics" | "negs");
        let args = if has_dst {
            s.operands.get(1..).unwrap_or(&[])
        } else {
            s.operands.as_slice()
        };
        if let Some(first) = args.first() {
            let size = mem_op_bytes(first, 8);
            if matches!(size, 4 | 8) {
                let (lhs, rhs) = if mnem == "negs" {
                    let r = eval_op_kind(
                        Architecture::Arm64,
                        addr,
                        seq,
                        first,
                        None,
                        size,
                        frame,
                        out,
                    );
                    let r = match args.get(1) {
                        Some(OpKind::Shift(sh)) => apply_shift_extend(r, size, *sh, addr, seq, out),
                        _ => fit_width(addr, seq, r, size, false, out),
                    };
                    (VarNode::constant(0, size), r)
                } else if let Some(second) = args.get(1) {
                    let l = eval_op_kind(
                        Architecture::Arm64,
                        addr,
                        seq,
                        first,
                        None,
                        size,
                        frame,
                        out,
                    );
                    let r = eval_op_kind(
                        Architecture::Arm64,
                        addr,
                        seq,
                        second,
                        None,
                        size,
                        frame,
                        out,
                    );
                    let r = match args.get(2) {
                        Some(OpKind::Shift(sh)) => apply_shift_extend(r, size, *sh, addr, seq, out),
                        _ => fit_width(addr, seq, r, size, false, out),
                    };
                    (l, r)
                } else {
                    return false;
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Arm64Flags(flags_kind),
                    output: Some(crate::arm64::nzcv()),
                    inputs: vec![lhs.clone(), rhs.clone()],
                    note: None,
                });
                if has_dst
                    && let Some(OpKind::Reg(dst)) = s.operands.first()
                    && !dst.is_zero()
                {
                    let res_op = match mnem {
                        "adds" => Op::Add,
                        "subs" | "negs" => Op::Sub,
                        _ => Op::And,
                    };
                    let final_rhs = if flags_kind == crate::arm64::FlagOperation::AndNot {
                        let inv = next_temp(addr, seq, size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Not,
                            output: Some(inv.clone()),
                            inputs: vec![rhs],
                            note: None,
                        });
                        inv
                    } else {
                        rhs
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: res_op,
                        output: Some(reg_varnode(Architecture::Arm64, dst)),
                        inputs: vec![lhs, final_rhs],
                        note: None,
                    });
                }
                return true;
            }
        }
    }

    // 3. Vector / SIMD / SVE
    let ops = split_operands(&insn.operands);
    if let Some(supported) = vector::arm(insn, &ops, frame, seq, out) {
        return supported;
    }
    if arm64_flags::lift_writer(mnem, &ops, addr, seq, out) {
        return true;
    }

    // 4. Atomics (LDAR/LDXR/STLR/STXR/LSE) and Loads/Stores (LDR/STR/LDP/STP) directly from structured MemOp
    fn eval_atomic_ptr<'a>(
        op_kind: &'a OpKind,
        addr: u64,
        data_target: Option<u64>,
        frame: Frame,
        seq: &mut u64,
        out: &mut Vec<ZirInsn>,
    ) -> Option<(VarNode, Option<&'a MemOp>)> {
        match op_kind {
            OpKind::Mem(mem) => {
                let (ptr, pre) =
                    mem_op_addr(Architecture::Arm64, addr, seq, mem, data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, 8, out);
                }
                Some((ptr, Some(mem)))
            }
            OpKind::Reg(base) => {
                Some((read_reg_op(Architecture::Arm64, addr, seq, base, out), None))
            }
            _ => None,
        }
    }
    if matches!(
        mnem,
        "ldar"
            | "ldarb"
            | "ldarh"
            | "ldxr"
            | "ldxrb"
            | "ldxrh"
            | "ldaxr"
            | "ldaxrb"
            | "ldaxrh"
            | "ldapr"
            | "ldaprb"
            | "ldaprh"
            | "ldapur"
            | "ldapurb"
            | "ldapurh"
            | "ldapursb"
            | "ldapursh"
            | "ldapursw"
    ) && s.operands.len() >= 2
        && let OpKind::Reg(dst) = &s.operands[0]
        && let Some((ptr, mem_opt)) =
            eval_atomic_ptr(&s.operands[1], addr, insn.data_target, frame, seq, out)
    {
        let bytes = match mnem {
            "ldarb" | "ldxrb" | "ldaxrb" | "ldaprb" | "ldapurb" | "ldapursb" => 1,
            "ldarh" | "ldxrh" | "ldaxrh" | "ldaprh" | "ldapurh" | "ldapursh" => 2,
            "ldapursw" => 4,
            _ => dst.bytes(),
        };
        let signed = matches!(mnem, "ldapursb" | "ldapursh" | "ldapursw");
        let aop = if mnem.starts_with("ldar") || mnem.starts_with("ldap") {
            AtomicOp::LoadAcquire
        } else {
            AtomicOp::LoadExclusive
        };
        if !dst.is_zero() {
            let dst_var = reg_varnode(Architecture::Arm64, dst);
            if bytes < dst_var.size {
                let tmp = next_temp(addr, seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Atomic(aop),
                    output: Some(tmp.clone()),
                    inputs: vec![ptr],
                    note: Some(mnem.to_owned()),
                });
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::SExt } else { Op::ZExt },
                    output: Some(dst_var),
                    inputs: vec![tmp],
                    note: None,
                });
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Atomic(aop),
                    output: Some(dst_var),
                    inputs: vec![ptr],
                    note: Some(mnem.to_owned()),
                });
            }
        }
        if let Some(mem) = mem_opt {
            emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
        }
        return true;
    }
    if matches!(
        mnem,
        "stlr" | "stlrb" | "stlrh" | "stlur" | "stlurb" | "stlurh"
    ) && s.operands.len() >= 2
        && let OpKind::Reg(src) = &s.operands[0]
        && let Some((ptr, mem_opt)) =
            eval_atomic_ptr(&s.operands[1], addr, insn.data_target, frame, seq, out)
    {
        let bytes = match mnem {
            "stlrb" | "stlurb" => 1,
            "stlrh" | "stlurh" => 2,
            _ => src.bytes(),
        };
        let mut val = read_reg_op(Architecture::Arm64, addr, seq, src, out);
        val.size = bytes;
        out.push(ZirInsn {
            address: addr,
            op: Op::Atomic(AtomicOp::StoreRelease),
            output: None,
            inputs: vec![ptr, val],
            note: Some(mnem.to_owned()),
        });
        if let Some(mem) = mem_opt {
            emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
        }
        return true;
    }
    if matches!(
        mnem,
        "stxr" | "stxrb" | "stxrh" | "stlxr" | "stlxrb" | "stlxrh"
    ) && s.operands.len() >= 3
        && let (OpKind::Reg(status), OpKind::Reg(src)) = (&s.operands[0], &s.operands[1])
        && let Some((ptr, mem_opt)) =
            eval_atomic_ptr(&s.operands[2], addr, insn.data_target, frame, seq, out)
    {
        let bytes = match mnem {
            "stxrb" | "stlxrb" => 1,
            "stxrh" | "stlxrh" => 2,
            _ => src.bytes(),
        };
        let mut val = read_reg_op(Architecture::Arm64, addr, seq, src, out);
        val.size = bytes;
        out.push(ZirInsn {
            address: addr,
            op: Op::Atomic(AtomicOp::StoreExclusive),
            output: (!status.is_zero()).then(|| reg_varnode(Architecture::Arm64, status)),
            inputs: vec![ptr, val],
            note: Some(mnem.to_owned()),
        });
        if let Some(mem) = mem_opt {
            emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
        }
        return true;
    }
    if let Some((lse_op, width_suffix)) = {
        let stripped = mnem
            .strip_suffix("al")
            .or_else(|| mnem.strip_suffix('a'))
            .or_else(|| mnem.strip_suffix('l'))
            .unwrap_or(mnem);
        let (stem, suf) = if let Some(s) = stripped.strip_suffix('b') {
            (s, 1u16)
        } else if let Some(s) = stripped.strip_suffix('h') {
            (s, 2u16)
        } else {
            (stripped, 0u16)
        };
        let op = match stem {
            "ldadd" | "stadd" => Some(AtomicOp::FetchAdd),
            "ldclr" | "stclr" => Some(AtomicOp::FetchAnd),
            "ldeor" | "steor" => Some(AtomicOp::FetchXor),
            "ldset" | "stset" => Some(AtomicOp::FetchOr),
            "ldsmin" | "stsmin" => Some(AtomicOp::FetchMin),
            "ldsmax" | "stsmax" => Some(AtomicOp::FetchMax),
            "ldumin" | "stumin" => Some(AtomicOp::FetchUMin),
            "ldumax" | "stumax" => Some(AtomicOp::FetchUMax),
            "swp" => Some(AtomicOp::Exchange),
            "cas" => Some(AtomicOp::CompareExchange),
            _ => None,
        };
        op.map(|o| (o, suf))
    } {
        if lse_op == AtomicOp::CompareExchange
            && s.operands.len() >= 3
            && let (OpKind::Reg(rs), OpKind::Reg(rt), OpKind::Mem(mem)) =
                (&s.operands[0], &s.operands[1], &s.operands[2])
        {
            let bytes = if width_suffix > 0 {
                width_suffix
            } else {
                rs.bytes()
            };
            let mut exp = read_reg_op(Architecture::Arm64, addr, seq, rs, out);
            let mut des = read_reg_op(Architecture::Arm64, addr, seq, rt, out);
            exp.size = bytes;
            des.size = bytes;
            let (ptr, _) = mem_op_addr(
                Architecture::Arm64,
                addr,
                seq,
                mem,
                insn.data_target,
                frame,
                out,
            );
            let old = if rs.is_zero() {
                None
            } else if bytes < rs.bytes() {
                Some(next_temp(addr, seq, bytes))
            } else {
                Some(reg_varnode(Architecture::Arm64, rs))
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::CompareExchange),
                output: old.clone(),
                inputs: vec![ptr, exp, des],
                note: Some(mnem.to_owned()),
            });
            if let Some(old_v) = old
                && bytes < rs.bytes()
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(reg_varnode(Architecture::Arm64, rs)),
                    inputs: vec![old_v],
                    note: None,
                });
            }
            return true;
        }
        if mnem.starts_with("st")
            && s.operands.len() >= 2
            && let (OpKind::Reg(rs), OpKind::Mem(mem)) = (&s.operands[0], &s.operands[1])
        {
            let bytes = if width_suffix > 0 {
                width_suffix
            } else {
                rs.bytes()
            };
            let mut val = read_reg_op(Architecture::Arm64, addr, seq, rs, out);
            val.size = bytes;
            if mnem.contains("clr") {
                let inv = next_temp(addr, seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Not,
                    output: Some(inv.clone()),
                    inputs: vec![val],
                    note: None,
                });
                val = inv;
            }
            let (ptr, _) = mem_op_addr(
                Architecture::Arm64,
                addr,
                seq,
                mem,
                insn.data_target,
                frame,
                out,
            );
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(lse_op),
                output: None,
                inputs: vec![ptr, val],
                note: Some(mnem.to_owned()),
            });
            return true;
        }
        if s.operands.len() >= 3
            && let (OpKind::Reg(rs), OpKind::Reg(rt), OpKind::Mem(mem)) =
                (&s.operands[0], &s.operands[1], &s.operands[2])
        {
            let bytes = if width_suffix > 0 {
                width_suffix
            } else {
                rs.bytes()
            };
            let mut val = read_reg_op(Architecture::Arm64, addr, seq, rs, out);
            val.size = bytes;
            if mnem.contains("clr") {
                let inv = next_temp(addr, seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Not,
                    output: Some(inv.clone()),
                    inputs: vec![val],
                    note: None,
                });
                val = inv;
            }
            let (ptr, _) = mem_op_addr(
                Architecture::Arm64,
                addr,
                seq,
                mem,
                insn.data_target,
                frame,
                out,
            );
            let dst_var = if rt.is_zero() {
                None
            } else if bytes < rt.bytes() {
                Some(next_temp(addr, seq, bytes))
            } else {
                Some(reg_varnode(Architecture::Arm64, rt))
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(lse_op),
                output: dst_var.clone(),
                inputs: vec![ptr, val],
                note: Some(mnem.to_owned()),
            });
            if let Some(dv) = dst_var
                && bytes < rt.bytes()
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(reg_varnode(Architecture::Arm64, rt)),
                    inputs: vec![dv],
                    note: None,
                });
            }
            return true;
        }
    }

    match mnem {
        "ldr" | "ldrb" | "ldrh" | "ldur" | "ldurb" | "ldurh" | "ldrsw" | "ldursw" | "ldrsb"
        | "ldursb" | "ldrsh" | "ldursh"
            if s.operands.len() >= 2 =>
        {
            if let (OpKind::Reg(dst), OpKind::Mem(mem)) = (&s.operands[0], &s.operands[1]) {
                let signed = matches!(
                    mnem,
                    "ldrsw" | "ldursw" | "ldrsb" | "ldursb" | "ldrsh" | "ldursh"
                );
                let bytes = match mnem {
                    "ldrb" | "ldurb" | "ldrsb" | "ldursb" => 1,
                    "ldrh" | "ldurh" | "ldrsh" | "ldursh" => 2,
                    "ldrsw" | "ldursw" => 4,
                    _ => dst.bytes(),
                };
                let (ptr, pre) = mem_op_addr(
                    Architecture::Arm64,
                    addr,
                    seq,
                    mem,
                    insn.data_target,
                    frame,
                    out,
                );
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let dst_var = reg_varnode(Architecture::Arm64, dst);
                if !dst.is_zero() {
                    emit_load(addr, seq, ptr, dst_var, bytes, signed, out);
                }
                emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
                return true;
            }
        }
        "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" if s.operands.len() >= 2 => {
            if let (OpKind::Reg(src), OpKind::Mem(mem)) = (&s.operands[0], &s.operands[1]) {
                let bytes = match mnem {
                    "strb" | "sturb" => 1,
                    "strh" | "sturh" => 2,
                    _ => src.bytes(),
                };
                let mut val = read_reg_op(Architecture::Arm64, addr, seq, src, out);
                val.size = bytes;
                let (ptr, pre) = mem_op_addr(
                    Architecture::Arm64,
                    addr,
                    seq,
                    mem,
                    insn.data_target,
                    frame,
                    out,
                );
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let sp_arg_note = (!s.prefixes.writeback)
                    .then(|| mem_sp_arg_note(mem))
                    .flatten();
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![ptr, val],
                    note: sp_arg_note,
                });
                emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
                return true;
            }
        }
        "stp" | "stnp" if s.operands.len() >= 3 => {
            if let (OpKind::Reg(r0), OpKind::Reg(r1), OpKind::Mem(mem)) =
                (&s.operands[0], &s.operands[1], &s.operands[2])
            {
                let stride = i64::from(r0.bytes());
                let (slot0, pre) =
                    mem_op_addr(Architecture::Arm64, addr, seq, mem, None, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let slot1 =
                    mem_slot_with_offset(Architecture::Arm64, addr, seq, &slot0, stride, out);
                let v0 = read_reg_op(Architecture::Arm64, addr, seq, r0, out);
                let v1 = read_reg_op(Architecture::Arm64, addr, seq, r1, out);
                let note0 = (!s.prefixes.writeback)
                    .then(|| mem_sp_arg_note(mem))
                    .flatten();
                let note1 = (note0.is_some() && stride == 8 && mem.disp + 8 < 64)
                    .then(|| format!("sp_arg:{}", mem.disp + 8));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![slot0, v0],
                    note: note0,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![slot1, v1],
                    note: note1,
                });
                emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
                return true;
            }
        }
        "ldp" | "ldnp" | "ldpsw" if s.operands.len() >= 3 => {
            if let (OpKind::Reg(r0), OpKind::Reg(r1), OpKind::Mem(mem)) =
                (&s.operands[0], &s.operands[1], &s.operands[2])
            {
                let signed = mnem == "ldpsw";
                let bytes = if signed { 4 } else { r0.bytes() };
                let stride = i64::from(bytes);
                let (slot0, pre) = mem_op_addr(
                    Architecture::Arm64,
                    addr,
                    seq,
                    mem,
                    insn.data_target,
                    frame,
                    out,
                );
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let slot1 =
                    mem_slot_with_offset(Architecture::Arm64, addr, seq, &slot0, stride, out);
                if !r0.is_zero() {
                    emit_load(
                        addr,
                        seq,
                        slot0,
                        reg_varnode(Architecture::Arm64, r0),
                        bytes,
                        signed,
                        out,
                    );
                }
                if !r1.is_zero() {
                    emit_load(
                        addr,
                        seq,
                        slot1,
                        reg_varnode(Architecture::Arm64, r1),
                        bytes,
                        signed,
                        out,
                    );
                }
                emit_mem_post_wb(Architecture::Arm64, addr, mem, out);
                return true;
            }
        }
        "adr" | "adrp" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0]
                && !dst.is_zero()
            {
                let target = insn.data_target.unwrap_or_else(|| match s.operands[1] {
                    OpKind::BranchTarget(t) => t,
                    _ => addr,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                });
                return true;
            }
        }
        "mov" | "movz" | "movn" | "fmov" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let mut rhs = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    insn.data_target,
                    dst.bytes(),
                    frame,
                    out,
                );
                if matches!(mnem, "movz" | "movn") && rhs.space == Space::Constant {
                    let shift = match s.operands.get(2) {
                        Some(OpKind::Shift(ShiftExtend::Lsl(sh))) => u32::from(*sh),
                        _ => 0,
                    };
                    let shifted = rhs.offset.wrapping_shl(shift);
                    let raw = if mnem == "movn" { !shifted } else { shifted };
                    let masked = if dst.bytes() == 4 {
                        raw & 0xffff_ffff
                    } else {
                        raw
                    };
                    rhs = VarNode::constant(masked, dst.bytes());
                } else {
                    rhs = fit_width(addr, seq, rhs, dst.bytes(), false, out);
                }
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst_v),
                    inputs: vec![rhs],
                    note: None,
                });
                return true;
            }
        }
        "movk" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0]
                && !dst.is_zero()
            {
                let imm = match s.operands[1] {
                    OpKind::Imm { value, .. } => (value as u64) & 0xffff,
                    _ => 0,
                };
                let shift = match s.operands.get(2) {
                    Some(OpKind::Shift(ShiftExtend::Lsl(sh))) => u32::from(*sh),
                    _ => 0,
                };
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let clear_mask = !(0xffff_u64 << shift);
                let masked = next_temp(addr, seq, dst.bytes());
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked.clone()),
                    inputs: vec![dst_v.clone(), VarNode::constant(clear_mask, dst.bytes())],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst_v),
                    inputs: vec![masked, VarNode::constant(imm << shift, dst.bytes())],
                    note: None,
                });
                return true;
            }
        }
        "add" | "sub" | "mul" | "sdiv" | "udiv" | "and" | "orr" | "eor" | "bic" | "orn" | "eon"
        | "lsl" | "lslv" | "lsr" | "lsrv" | "asr" | "asrv" | "ror" | "rorv" | "fadd" | "fsub"
        | "fmul" | "fdiv"
            if s.operands.len() >= 3 =>
        {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let lhs = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let mut rhs = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    sz,
                    frame,
                    out,
                );
                if let Some(OpKind::Shift(sh)) = s.operands.get(3) {
                    rhs = apply_shift_extend(rhs, sz, *sh, addr, seq, out);
                } else {
                    rhs = fit_width(addr, seq, rhs, sz, false, out);
                }
                let (sp, fp) = registers(Architecture::Arm64);
                if matches!(mnem, "add" | "sub")
                    && dst_v.name.as_deref() != Some(sp)
                    && dst_v.name.as_deref() != fp
                    && dst_v.size == w
                    && lhs.size == w
                    && rhs.space == Space::Constant
                {
                    let delta = if mnem == "add" {
                        Some(rhs.offset as i64)
                    } else {
                        (rhs.offset as i64).checked_neg()
                    };
                    if let Some(eff_off) = delta.and_then(|d| {
                        frame.relative_offset(Architecture::Arm64, lhs.name.as_deref()?, d)
                    }) {
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Copy,
                            output: Some(dst_v),
                            inputs: vec![VarNode::stack(eff_off, w)],
                            note: Some("addr_of".into()),
                        });
                        return true;
                    }
                }
                if matches!(mnem, "ror" | "rorv") {
                    let bits = u64::from(sz) * 8;
                    let mask = VarNode::constant(bits - 1, sz);
                    let cnt = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(cnt.clone()),
                        inputs: vec![rhs, mask.clone()],
                        note: None,
                    });
                    let lo = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(lo.clone()),
                        inputs: vec![lhs.clone(), cnt.clone()],
                        note: None,
                    });
                    let neg = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(neg.clone()),
                        inputs: vec![cnt],
                        note: None,
                    });
                    let rcnt = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(rcnt.clone()),
                        inputs: vec![neg, mask],
                        note: None,
                    });
                    let hi = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(hi.clone()),
                        inputs: vec![lhs, rcnt],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(dst_v),
                        inputs: vec![lo, hi],
                        note: None,
                    });
                    return true;
                }
                if matches!(mnem, "bic" | "orn" | "eon") {
                    let inv = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Not,
                        output: Some(inv.clone()),
                        inputs: vec![rhs],
                        note: None,
                    });
                    rhs = inv;
                }
                let op = match mnem {
                    "add" => Op::Add,
                    "sub" => Op::Sub,
                    "mul" => Op::Mul,
                    "sdiv" => Op::SDiv,
                    "udiv" => Op::UDiv,
                    "and" | "bic" => Op::And,
                    "orr" | "orn" => Op::Or,
                    "eor" | "eon" => Op::Xor,
                    "lsl" | "lslv" => Op::Shl,
                    "lsr" | "lsrv" => Op::LShr,
                    "asr" | "asrv" => Op::AShr,
                    "fadd" => Op::FAdd,
                    "fsub" => Op::FSub,
                    "fmul" => Op::FMul,
                    _ => Op::FDiv,
                };
                if matches!(op, Op::Shl | Op::LShr | Op::AShr) {
                    let bits = u64::from(sz) * 8;
                    let cnt = if rhs.space == Space::Constant {
                        VarNode::constant(rhs.offset & (bits - 1), sz)
                    } else {
                        let t = next_temp(addr, seq, sz);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(t.clone()),
                            inputs: vec![rhs, VarNode::constant(bits - 1, sz)],
                            note: None,
                        });
                        t
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(dst_v),
                        inputs: vec![lhs, cnt],
                        note: None,
                    });
                } else {
                    out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(dst_v),
                        inputs: vec![lhs, rhs],
                        note: None,
                    });
                }
                return true;
            }
        }
        "rbit" | "rev" | "rev16" | "rev32" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let sz = dst.bytes();
                let src = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallOther,
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![src],
                    note: Some(format!("pcodeop:arm_{mnem}")),
                });
                return true;
            }
        }
        "cset" | "csetm" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0]
                && let Some(c) = s.prefixes.cond
                && let Some(cond) = arm64_flags::condition(c.suffix(), addr, seq, out)
            {
                let tval = if mnem == "csetm" { u64::MAX } else { 1 };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Select,
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![
                        cond,
                        VarNode::constant(tval, dst.bytes()),
                        VarNode::constant(0, dst.bytes()),
                    ],
                    note: None,
                });
                return true;
            }
        }
        "csel" | "csinc" | "csinv" | "csneg" | "fcsel" if s.operands.len() >= 4 => {
            if let OpKind::Reg(dst) = &s.operands[0]
                && let Some(c) = s.prefixes.cond
            {
                let sz = dst.bytes();
                let rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let rm = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    sz,
                    frame,
                    out,
                );
                let alt = match mnem {
                    "csinc" => {
                        let t = next_temp(addr, seq, sz);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Add,
                            output: Some(t.clone()),
                            inputs: vec![rm, VarNode::constant(1, sz)],
                            note: None,
                        });
                        t
                    }
                    "csinv" => {
                        let t = next_temp(addr, seq, sz);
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
                        let t = next_temp(addr, seq, sz);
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
                if let Some(cond) = arm64_flags::condition(c.suffix(), addr, seq, out) {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Select,
                        output: Some(reg_varnode(Architecture::Arm64, dst)),
                        inputs: vec![cond, rn, alt],
                        note: None,
                    });
                    return true;
                }
            }
        }
        "clz" | "cls" | "fabs" | "fneg" | "fcvt" | "frintm" | "frintp" | "frintz" | "frinta"
        | "frintn" | "frinti" | "frintx" | "scvtf" | "ucvtf" | "fcvtzs" | "fcvtzu"
            if s.operands.len() >= 2 =>
        {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let src_bytes = match &s.operands[1] {
                    OpKind::Reg(r) => r.bytes(),
                    _ => sz,
                };
                let src = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    src_bytes,
                    frame,
                    out,
                );
                let (op, note) = match mnem {
                    "clz" => (Op::CallOther, Some("pcodeop:arm64_clz".to_owned())),
                    "cls" => (Op::CallOther, Some("pcodeop:arm64_cls".to_owned())),
                    "fabs" => (Op::CallOther, Some("pcodeop:fabs".to_owned())),
                    "frintm" => (Op::CallOther, Some("pcodeop:floor".to_owned())),
                    "frintp" => (Op::CallOther, Some("pcodeop:ceil".to_owned())),
                    "frintz" => (Op::CallOther, Some("pcodeop:trunc".to_owned())),
                    "frinta" | "frintn" | "frinti" | "frintx" => {
                        (Op::CallOther, Some("pcodeop:round".to_owned()))
                    }
                    "fneg" => (Op::Neg, None),
                    "fcvt" => (Op::CallOther, Some("pcodeop:float2float".to_owned())),
                    "scvtf" => (Op::IntToFloat, None),
                    "ucvtf" => (Op::IntToFloat, Some("unsigned".to_owned())),
                    "fcvtzs" => (Op::FloatToInt, None),
                    _ => (Op::FloatToInt, Some("unsigned".to_owned())),
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst_v),
                    inputs: vec![src],
                    note,
                });
                return true;
            }
        }
        "madd" | "msub" | "smaddl" | "smsubl" | "umaddl" | "umsubl" if s.operands.len() >= 4 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let is_long = mnem.ends_with('l');
                let mul_src_sz = if is_long { 4 } else { sz };
                let mut rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    mul_src_sz,
                    frame,
                    out,
                );
                let mut rm = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    mul_src_sz,
                    frame,
                    out,
                );
                if is_long {
                    let ext_op = if mnem.starts_with('s') {
                        Op::SExt
                    } else {
                        Op::ZExt
                    };
                    let rn64 = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: ext_op,
                        output: Some(rn64.clone()),
                        inputs: vec![rn],
                        note: None,
                    });
                    let rm64 = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: ext_op,
                        output: Some(rm64.clone()),
                        inputs: vec![rm],
                        note: None,
                    });
                    rn = rn64;
                    rm = rm64;
                }
                let ra = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[3],
                    None,
                    sz,
                    frame,
                    out,
                );
                let prod = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(prod.clone()),
                    inputs: vec![rn, rm],
                    note: None,
                });
                let (op, first, second) = if matches!(mnem, "msub" | "smsubl" | "umsubl") {
                    (Op::Sub, ra, prod)
                } else {
                    (Op::Add, prod, ra)
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst_v),
                    inputs: vec![first, second],
                    note: None,
                });
                return true;
            }
        }
        "smull" | "umull" | "smnegl" | "umnegl" if s.operands.len() >= 3 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let ext_op = if mnem.starts_with('s') {
                    Op::SExt
                } else {
                    Op::ZExt
                };
                let rn_in = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    4,
                    frame,
                    out,
                );
                let rm_in = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    4,
                    frame,
                    out,
                );
                let rn64 = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: ext_op,
                    output: Some(rn64.clone()),
                    inputs: vec![rn_in],
                    note: None,
                });
                let rm64 = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: ext_op,
                    output: Some(rm64.clone()),
                    inputs: vec![rm_in],
                    note: None,
                });
                let negate = mnem.ends_with("negl");
                let prod = if negate {
                    next_temp(addr, seq, sz)
                } else {
                    dst_v.clone()
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(prod.clone()),
                    inputs: vec![rn64, rm64],
                    note: None,
                });
                if negate {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(dst_v),
                        inputs: vec![prod],
                        note: None,
                    });
                }
                return true;
            }
        }
        "smulh" | "umulh" if s.operands.len() >= 3 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let rm = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    sz,
                    frame,
                    out,
                );
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem == "smulh" {
                        Op::SMulH
                    } else {
                        Op::UMulH
                    },
                    output: Some(dst_v),
                    inputs: vec![rn, rm],
                    note: None,
                });
                return true;
            }
        }
        "fmadd" | "fmsub" | "fnmadd" | "fnmsub" if s.operands.len() >= 4 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let rm = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    sz,
                    frame,
                    out,
                );
                let ra = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[3],
                    None,
                    sz,
                    frame,
                    out,
                );
                let prod = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::FMul,
                    output: Some(prod.clone()),
                    inputs: vec![rn, rm],
                    note: None,
                });
                match mnem {
                    "fmadd" => out.push(ZirInsn {
                        address: addr,
                        op: Op::FAdd,
                        output: Some(dst_v),
                        inputs: vec![prod, ra],
                        note: None,
                    }),
                    "fmsub" => out.push(ZirInsn {
                        address: addr,
                        op: Op::FSub,
                        output: Some(dst_v),
                        inputs: vec![ra, prod],
                        note: None,
                    }),
                    "fnmsub" => out.push(ZirInsn {
                        address: addr,
                        op: Op::FSub,
                        output: Some(dst_v),
                        inputs: vec![prod, ra],
                        note: None,
                    }),
                    _ => {
                        let sum = next_temp(addr, seq, sz);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::FAdd,
                            output: Some(sum.clone()),
                            inputs: vec![prod, ra],
                            note: None,
                        });
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Neg,
                            output: Some(dst_v),
                            inputs: vec![sum],
                            note: None,
                        });
                    }
                }
                return true;
            }
        }
        "extr" if s.operands.len() >= 4 => {
            if let (OpKind::Reg(dst), OpKind::Imm { value: lsb, .. }) =
                (&s.operands[0], &s.operands[3])
            {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let sz = dst.bytes();
                let bits = u64::from(sz) * 8;
                let rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let rm = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    sz,
                    frame,
                    out,
                );
                let lsb = (*lsb as u64) & (bits - 1);
                if lsb == 0 {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst_v),
                        inputs: vec![rm],
                        note: None,
                    });
                } else {
                    let lo = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(lo.clone()),
                        inputs: vec![rm, VarNode::constant(lsb, sz)],
                        note: None,
                    });
                    let hi = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(hi.clone()),
                        inputs: vec![rn, VarNode::constant(bits - lsb, sz)],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(dst_v),
                        inputs: vec![hi, lo],
                        note: None,
                    });
                }
                return true;
            }
        }
        "ubfm" | "sbfm" | "ubfx" | "sbfx" | "bfi" | "bfxil" if s.operands.len() >= 4 => {
            if let (OpKind::Reg(dst), OpKind::Imm { value: a, .. }, OpKind::Imm { value: b, .. }) =
                (&s.operands[0], &s.operands[2], &s.operands[3])
            {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let dst_size = dst.bytes();
                let bits = u64::from(dst_size) * 8;
                let src = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    dst_size,
                    frame,
                    out,
                );
                if matches!(mnem, "bfi" | "bfxil") {
                    let lsb = (*a as u64) & (bits - 1);
                    let width = (*b as u64).clamp(1, bits);
                    let width_mask = if width >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << width) - 1
                    };
                    let field_mask = width_mask.wrapping_shl(lsb as u32);
                    let cleared = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(cleared.clone()),
                        inputs: vec![dst_v.clone(), VarNode::constant(!field_mask, dst_size)],
                        note: None,
                    });
                    let masked_src = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(masked_src.clone()),
                        inputs: vec![src, VarNode::constant(width_mask, dst_size)],
                        note: None,
                    });
                    let shifted_src = if lsb == 0 {
                        masked_src
                    } else {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![masked_src, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                        t
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(dst_v),
                        inputs: vec![cleared, shifted_src],
                        note: None,
                    });
                    return true;
                }

                let signed = matches!(mnem, "sbfm" | "sbfx");
                let (immr, imms) = if matches!(mnem, "ubfx" | "sbfx") {
                    let lsb = (*a as u64) & (bits - 1);
                    let width = (*b as u64).clamp(1, bits - lsb);
                    (lsb, lsb + width - 1)
                } else {
                    (*a as u64, *b as u64)
                };
                if imms < immr {
                    let lsb = bits.saturating_sub(immr) & (bits - 1);
                    let width = imms + 1;
                    if signed && matches!(width, 8 | 16 | 32) && width < bits {
                        let narrow_bytes = (width / 8) as u16;
                        let narrow = next_temp(addr, seq, narrow_bytes);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Trunc,
                            output: Some(narrow.clone()),
                            inputs: vec![src],
                            note: None,
                        });
                        if lsb == 0 {
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::SExt,
                                output: Some(dst_v),
                                inputs: vec![narrow],
                                note: None,
                            });
                        } else {
                            let ext = next_temp(addr, seq, dst_size);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::SExt,
                                output: Some(ext.clone()),
                                inputs: vec![narrow],
                                note: None,
                            });
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Shl,
                                output: Some(dst_v),
                                inputs: vec![ext, VarNode::constant(lsb, dst_size)],
                                note: None,
                            });
                        }
                    } else if !signed && lsb + width >= bits {
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(dst_v),
                            inputs: vec![src, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                    } else if !signed {
                        let mask = (1u64 << width) - 1;
                        let masked = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(masked.clone()),
                            inputs: vec![src, VarNode::constant(mask, dst_size)],
                            note: None,
                        });
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(dst_v),
                            inputs: vec![masked, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                    } else {
                        let ext_shift = bits - width;
                        let shl_t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(shl_t.clone()),
                            inputs: vec![src, VarNode::constant(ext_shift, dst_size)],
                            note: None,
                        });
                        if lsb == 0 {
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::AShr,
                                output: Some(dst_v),
                                inputs: vec![shl_t, VarNode::constant(ext_shift, dst_size)],
                                note: None,
                            });
                        } else {
                            let ext = next_temp(addr, seq, dst_size);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::AShr,
                                output: Some(ext.clone()),
                                inputs: vec![shl_t, VarNode::constant(ext_shift, dst_size)],
                                note: None,
                            });
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Shl,
                                output: Some(dst_v),
                                inputs: vec![ext, VarNode::constant(lsb, dst_size)],
                                note: None,
                            });
                        }
                    }
                } else if immr == 0 && matches!(imms, 7 | 15 | 31) && imms + 1 < bits {
                    let narrow_bytes = match imms {
                        7 => 1,
                        15 => 2,
                        _ => 4,
                    };
                    let narrow = next_temp(addr, seq, narrow_bytes);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Trunc,
                        output: Some(narrow.clone()),
                        inputs: vec![src],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: if signed { Op::SExt } else { Op::ZExt },
                        output: Some(dst_v),
                        inputs: vec![narrow],
                        note: None,
                    });
                } else if imms == bits - 1 {
                    out.push(ZirInsn {
                        address: addr,
                        op: if signed { Op::AShr } else { Op::LShr },
                        output: Some(dst_v),
                        inputs: vec![src, VarNode::constant(immr, dst_size)],
                        note: None,
                    });
                } else if signed {
                    let width = imms - immr + 1;
                    let left_shift = bits - 1 - imms;
                    let right_shift = bits - width;
                    let shifted = if left_shift > 0 {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![src, VarNode::constant(left_shift, dst_size)],
                            note: None,
                        });
                        t
                    } else {
                        src
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::AShr,
                        output: Some(dst_v),
                        inputs: vec![shifted, VarNode::constant(right_shift, dst_size)],
                        note: None,
                    });
                } else {
                    let width = imms - immr + 1;
                    let mask = if width < 64 {
                        (1u64 << width) - 1
                    } else {
                        u64::MAX
                    };
                    let shifted = if immr > 0 {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(t.clone()),
                            inputs: vec![src, VarNode::constant(immr, dst_size)],
                            note: None,
                        });
                        t
                    } else {
                        src
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(dst_v),
                        inputs: vec![shifted, VarNode::constant(mask, dst_size)],
                        note: None,
                    });
                }
                return true;
            }
        }
        "bfm" if s.operands.len() >= 4 => {
            if let (
                OpKind::Reg(dst),
                OpKind::Imm { value: immr_v, .. },
                OpKind::Imm { value: imms_v, .. },
            ) = (&s.operands[0], &s.operands[2], &s.operands[3])
            {
                if dst.is_zero() {
                    return true;
                }
                let dst_v = reg_varnode(Architecture::Arm64, dst);
                let dst_size = dst.bytes();
                let reg_bits = u64::from(dst_size.max(1)) * 8;
                let src = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    dst_size,
                    frame,
                    out,
                );
                let immr = *immr_v as u64;
                let imms = *imms_v as u64;
                let (is_bfi, lsb, width) = if imms >= immr {
                    (false, immr, (imms + 1 - immr).clamp(1, 64))
                } else {
                    (
                        true,
                        (reg_bits - (immr % reg_bits)) % reg_bits,
                        (imms + 1).clamp(1, 64),
                    )
                };
                let field_mask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let clear_mask = if is_bfi {
                    !(field_mask.wrapping_shl(lsb as u32))
                } else {
                    !field_mask
                };
                let cleared = next_temp(addr, seq, dst_size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(cleared.clone()),
                    inputs: vec![dst_v.clone(), VarNode::constant(clear_mask, dst_size)],
                    note: None,
                });
                let positioned = if is_bfi {
                    let masked_src = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(masked_src.clone()),
                        inputs: vec![src, VarNode::constant(field_mask, dst_size)],
                        note: None,
                    });
                    if lsb > 0 {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![masked_src, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                        t
                    } else {
                        masked_src
                    }
                } else {
                    let shifted = if lsb > 0 {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(t.clone()),
                            inputs: vec![src, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                        t
                    } else {
                        src
                    };
                    let t = next_temp(addr, seq, dst_size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(t.clone()),
                        inputs: vec![shifted, VarNode::constant(field_mask, dst_size)],
                        note: None,
                    });
                    t
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst_v),
                    inputs: vec![cleared, positioned],
                    note: None,
                });
                return true;
            }
        }
        "sxtb" | "sxth" | "sxtw" | "uxtb" | "uxth" | "uxtw" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let narrow = match mnem {
                    "sxtb" | "uxtb" => 1,
                    "sxth" | "uxth" => 2,
                    _ => 4,
                };
                let mut src = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    narrow,
                    frame,
                    out,
                );
                src.size = narrow;
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem.starts_with('u') {
                        Op::ZExt
                    } else {
                        Op::SExt
                    },
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
        }
        "neg" | "mvn" | "fsqrt" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let sz = dst.bytes();
                let mut src = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                if let Some(OpKind::Shift(sh)) = s.operands.get(2) {
                    src = apply_shift_extend(src, sz, *sh, addr, seq, out);
                } else {
                    src = fit_width(addr, seq, src, sz, false, out);
                }
                let (op, note) = match mnem {
                    "neg" => (Op::Neg, None),
                    "mvn" => (Op::Not, None),
                    _ => (Op::CallOther, Some("pcodeop:fsqrt".to_owned())),
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![src],
                    note,
                });
                return true;
            }
        }
        "cinc" | "cinv" | "cneg" if s.operands.len() >= 3 => {
            if let OpKind::Reg(dst) = &s.operands[0]
                && let Some(c) = s.prefixes.cond
                && let Some(cond) = arm64_flags::condition(c.suffix(), addr, seq, out)
            {
                if dst.is_zero() {
                    return true;
                }
                let sz = dst.bytes();
                let rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let mod_op = match mnem {
                    "cinc" => {
                        let t = next_temp(addr, seq, sz);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Add,
                            output: Some(t.clone()),
                            inputs: vec![rn.clone(), VarNode::constant(1, sz)],
                            note: None,
                        });
                        t
                    }
                    "cinv" => {
                        let t = next_temp(addr, seq, sz);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Not,
                            output: Some(t.clone()),
                            inputs: vec![rn.clone()],
                            note: None,
                        });
                        t
                    }
                    _ => {
                        let t = next_temp(addr, seq, sz);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Neg,
                            output: Some(t.clone()),
                            inputs: vec![rn.clone()],
                            note: None,
                        });
                        t
                    }
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Select,
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![cond, mod_op, rn],
                    note: None,
                });
                return true;
            }
        }
        "mneg" if s.operands.len() >= 3 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                if dst.is_zero() {
                    return true;
                }
                let sz = dst.bytes();
                let rn = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[1],
                    None,
                    sz,
                    frame,
                    out,
                );
                let rm = eval_op_kind(
                    Architecture::Arm64,
                    addr,
                    seq,
                    &s.operands[2],
                    None,
                    sz,
                    frame,
                    out,
                );
                let prod = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(prod.clone()),
                    inputs: vec![rn, rm],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Neg,
                    output: Some(reg_varnode(Architecture::Arm64, dst)),
                    inputs: vec![prod],
                    note: None,
                });
                return true;
            }
        }
        "adc" | "adcs" | "sbc" | "sbcs" | "ngc" | "ngcs" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                let sz = dst.bytes();
                let (rn, rm) = if matches!(mnem, "ngc" | "ngcs") {
                    (
                        VarNode::constant(0, sz),
                        eval_op_kind(
                            Architecture::Arm64,
                            addr,
                            seq,
                            &s.operands[1],
                            None,
                            sz,
                            frame,
                            out,
                        ),
                    )
                } else if s.operands.len() >= 3 {
                    (
                        eval_op_kind(
                            Architecture::Arm64,
                            addr,
                            seq,
                            &s.operands[1],
                            None,
                            sz,
                            frame,
                            out,
                        ),
                        eval_op_kind(
                            Architecture::Arm64,
                            addr,
                            seq,
                            &s.operands[2],
                            None,
                            sz,
                            frame,
                            out,
                        ),
                    )
                } else {
                    return false;
                };
                let c_masked = next_temp(addr, seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(c_masked.clone()),
                    inputs: vec![crate::arm64::nzcv(), VarNode::constant(2, 1)],
                    note: None,
                });
                let c_bit = next_temp(addr, seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::LShr,
                    output: Some(c_bit.clone()),
                    inputs: vec![c_masked, VarNode::constant(1, 1)],
                    note: None,
                });
                let c_ext = next_temp(addr, seq, sz);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::ZExt,
                    output: Some(c_ext.clone()),
                    inputs: vec![c_bit],
                    note: None,
                });
                let res_t = if dst.is_zero() {
                    next_temp(addr, seq, sz)
                } else {
                    reg_varnode(Architecture::Arm64, dst)
                };
                if matches!(mnem, "adc" | "adcs") {
                    let sum1 = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(sum1.clone()),
                        inputs: vec![rn, rm],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(res_t),
                        inputs: vec![sum1, c_ext],
                        note: None,
                    });
                } else {
                    let borrow = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Xor,
                        output: Some(borrow.clone()),
                        inputs: vec![c_ext, VarNode::constant(1, sz)],
                        note: None,
                    });
                    let diff1 = next_temp(addr, seq, sz);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Sub,
                        output: Some(diff1.clone()),
                        inputs: vec![rn, rm],
                        note: None,
                    });
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Sub,
                        output: Some(res_t),
                        inputs: vec![diff1, borrow],
                        note: None,
                    });
                }
                if mnem.ends_with('s') {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Arm64Flags(crate::arm64::FlagOperation::Unknown),
                        output: Some(crate::arm64::nzcv()),
                        inputs: vec![],
                        note: None,
                    });
                }
                return true;
            }
        }
        _ => {}
    }

    false
}

#[allow(clippy::too_many_arguments)]
fn lift_armv7_structured(
    arch: Architecture,
    insn: &Instruction,
    s: &StructuredInsn,
    last_cmp: &mut Option<CmpState>,
    thumb_flags: bool,
    frame: Frame,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let mnem = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        s.opcode
            .strip_suffix(".w")
            .or_else(|| s.opcode.strip_suffix(".n"))
            .unwrap_or(s.opcode.as_str())
    } else {
        s.opcode.as_str()
    };
    let addr = insn.address;
    let w = 4u16;

    // 1. Hints / barriers
    if matches!(mnem, "dmb" | "dsb") {
        out.push(ZirInsn {
            address: addr,
            op: Op::Atomic(AtomicOp::Fence),
            output: None,
            inputs: vec![],
            note: Some(mnem.to_owned()),
        });
        return true;
    }
    if matches!(mnem, "nop" | "yield" | "wfe" | "wfi" | "sev" | "isb") {
        out.push(ZirInsn {
            address: addr,
            op: Op::Nop,
            output: None,
            inputs: vec![],
            note: (mnem != "nop").then(|| mnem.to_owned()),
        });
        return true;
    }

    // 2. Structured PUSH / POP / LDM / STM using `OpKind::RegList`
    if mnem == "push"
        && let Some(OpKind::RegList(regs)) = s.operands.first()
    {
        let sp = sp_reg(arch);
        let (sp_name, _) = registers(arch);
        for (idx, reg) in regs.iter().rev().enumerate() {
            let mut val = read_reg_op(arch, addr, seq, reg, out);
            if val.base_key() == sp.base_key() {
                let tmp = next_temp(addr, seq, 4);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(tmp.clone()),
                    inputs: vec![val],
                    note: None,
                });
                val = tmp;
            }
            emit_writeback(addr, sp.clone(), -4, w, out);
            let off = -((idx as i64 + 1) * 4);
            let slot = frame
                .relative_offset(arch, sp_name, off)
                .map_or_else(|| sp.clone(), |o| VarNode::stack(o, w));
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot, val],
                note: None,
            });
        }
        return true;
    }
    if mnem == "pop"
        && let Some(first_op) = s.operands.first()
        && matches!(first_op, OpKind::RegList(_) | OpKind::Reg(_))
    {
        let single_slice;
        let regs: &[RegOp] = match first_op {
            OpKind::RegList(list) => list.as_slice(),
            OpKind::Reg(reg) => {
                single_slice = std::slice::from_ref(reg);
                single_slice
            }
            _ => unreachable!(),
        };
        let pops_pc = regs.iter().any(|r| r.name == "pc");
        let sp = sp_reg(arch);
        let (sp_name, _) = registers(arch);
        for (idx, reg) in regs.iter().enumerate() {
            let off = idx as i64 * 4;
            let slot = frame
                .relative_offset(arch, sp_name, off)
                .map_or_else(|| sp.clone(), |o| VarNode::stack(o, w));
            let dst = reg_varnode(arch, reg);
            out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(dst.clone()),
                inputs: vec![slot],
                note: None,
            });
            if dst.base_key() != sp.base_key() {
                emit_writeback(addr, sp.clone(), 4, w, out);
            }
        }
        if insn.flow == Flow::Return || pops_pc {
            out.push(ZirInsn {
                address: addr,
                op: Op::Return,
                output: None,
                inputs: vec![return_reg(arch)],
                note: None,
            });
        }
        return true;
    }

    // 3. Structured VFP & ARM multiple transfers (zero clone!)
    let ops = split_operands(&insn.operands);
    if thumb_vfp::lift_mnem(mnem, insn, &ops, seq, out) {
        return true;
    }
    if ext::arm_multiple_transfer(arch, insn, mnem, &ops, seq, out).is_some() {
        return true;
    }
    if thumb_flags {
        thumb_vfp::core_flags(insn, mnem, &ops, seq, out);
    }

    // 4. Structured Atomics (LDREX/STREX) and LDR / STR / LDRD / STRD
    if matches!(
        mnem,
        "ldrex" | "ldrexb" | "ldrexh" | "ldaex" | "ldaexb" | "ldaexh"
    ) && s.operands.len() >= 2
        && let (OpKind::Reg(dst), OpKind::Mem(mem)) = (&s.operands[0], &s.operands[1])
    {
        let bytes = if mnem.ends_with('b') {
            1
        } else if mnem.ends_with('h') {
            2
        } else {
            4
        };
        let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
        if let Some((base, delta)) = pre {
            emit_writeback(addr, base, delta, w, out);
        }
        let dst_v = reg_varnode(arch, dst);
        if bytes < 4 {
            let tmp = next_temp(addr, seq, bytes);
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::LoadExclusive),
                output: Some(tmp.clone()),
                inputs: vec![ptr],
                note: Some(mnem.to_owned()),
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::ZExt,
                output: Some(dst_v),
                inputs: vec![tmp],
                note: None,
            });
        } else {
            out.push(ZirInsn {
                address: addr,
                op: Op::Atomic(AtomicOp::LoadExclusive),
                output: Some(dst_v),
                inputs: vec![ptr],
                note: Some(mnem.to_owned()),
            });
        }
        emit_mem_post_wb(arch, addr, mem, out);
        return true;
    }
    if matches!(
        mnem,
        "strex" | "strexb" | "strexh" | "stlex" | "stlexb" | "stlexh"
    ) && s.operands.len() >= 3
        && let (OpKind::Reg(status), OpKind::Reg(src), OpKind::Mem(mem)) =
            (&s.operands[0], &s.operands[1], &s.operands[2])
    {
        let bytes = if mnem.ends_with('b') {
            1
        } else if mnem.ends_with('h') {
            2
        } else {
            4
        };
        let mut val = read_reg_op(arch, addr, seq, src, out);
        val.size = bytes;
        let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
        if let Some((base, delta)) = pre {
            emit_writeback(addr, base, delta, w, out);
        }
        out.push(ZirInsn {
            address: addr,
            op: Op::Atomic(AtomicOp::StoreExclusive),
            output: Some(reg_varnode(arch, status)),
            inputs: vec![ptr, val],
            note: Some(mnem.to_owned()),
        });
        emit_mem_post_wb(arch, addr, mem, out);
        return true;
    }
    match mnem {
        "ldr" | "ldrb" | "ldrh" | "ldrsb" | "ldrsh" if s.operands.len() >= 2 => {
            if let (OpKind::Reg(dst), OpKind::Mem(mem)) = (&s.operands[0], &s.operands[1]) {
                let signed = matches!(mnem, "ldrsb" | "ldrsh");
                let bytes = match mnem {
                    "ldrb" | "ldrsb" => 1,
                    "ldrh" | "ldrsh" => 2,
                    _ => 4,
                };
                let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                emit_load(addr, seq, ptr, reg_varnode(arch, dst), bytes, signed, out);
                emit_mem_post_wb(arch, addr, mem, out);
                if insn.flow == Flow::Return {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Return,
                        output: None,
                        inputs: vec![return_reg(arch)],
                        note: None,
                    });
                }
                return true;
            }
        }
        "str" | "strb" | "strh" if s.operands.len() >= 2 => {
            if let (OpKind::Reg(src), OpKind::Mem(mem)) = (&s.operands[0], &s.operands[1]) {
                let bytes = match mnem {
                    "strb" => 1,
                    "strh" => 2,
                    _ => 4,
                };
                let mut val = read_reg_op(arch, addr, seq, src, out);
                val.size = bytes;
                let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![ptr, val],
                    note: None,
                });
                emit_mem_post_wb(arch, addr, mem, out);
                return true;
            }
        }
        "ldrd" if s.operands.len() >= 3 => {
            if let (OpKind::Reg(r0), OpKind::Reg(r1), OpKind::Mem(mem)) =
                (&s.operands[0], &s.operands[1], &s.operands[2])
            {
                let (slot0, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let slot1 = mem_slot_with_offset(arch, addr, seq, &slot0, 4, out);
                emit_load(addr, seq, slot0, reg_varnode(arch, r0), 4, false, out);
                emit_load(addr, seq, slot1, reg_varnode(arch, r1), 4, false, out);
                emit_mem_post_wb(arch, addr, mem, out);
                return true;
            }
        }
        "strd" if s.operands.len() >= 3 => {
            if let (OpKind::Reg(r0), OpKind::Reg(r1), OpKind::Mem(mem)) =
                (&s.operands[0], &s.operands[1], &s.operands[2])
            {
                let (slot0, pre) = mem_op_addr(arch, addr, seq, mem, None, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let slot1 = mem_slot_with_offset(arch, addr, seq, &slot0, 4, out);
                let v0 = read_reg_op(arch, addr, seq, r0, out);
                let v1 = read_reg_op(arch, addr, seq, r1, out);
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
                emit_mem_post_wb(arch, addr, mem, out);
                return true;
            }
        }
        _ => {}
    }

    // 5. Core ARM32/Thumb ALU, Compare, Move, Multiply, Divide, Bitfield, Branch & Extensions (zero fallback!)
    match mnem {
        "bx" | "bxj" => {
            if let Some(OpKind::Reg(r)) = s.operands.first()
                && r.name.eq_ignore_ascii_case("lr")
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![return_reg(arch)],
                    note: None,
                });
            } else {
                let target_var = s
                    .operands
                    .first()
                    .map(|op| eval_op_kind(arch, addr, seq, op, insn.data_target, w, frame, out))
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::BranchInd,
                    output: None,
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
            return true;
        }
        "cmp" | "cmn" | "tst" | "teq" if s.operands.len() >= 2 => {
            let lhs = eval_op_kind(arch, addr, seq, &s.operands[0], None, w, frame, out);
            let mut rhs = eval_op_kind(arch, addr, seq, &s.operands[1], None, w, frame, out);
            if let Some(OpKind::Shift(sh)) = s.operands.get(2) {
                rhs = apply_shift_extend(rhs, w, *sh, addr, seq, out);
            }
            if !thumb_flags {
                if mnem == "cmn" {
                    let neg = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(neg.clone()),
                        inputs: vec![rhs],
                        note: None,
                    });
                    *last_cmp = Some(CmpState::int(lhs, neg));
                } else if mnem == "tst" {
                    let t = next_temp(addr, seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(t.clone()),
                        inputs: vec![lhs, rhs],
                        note: None,
                    });
                    *last_cmp = Some(CmpState::int(t, VarNode::constant(0, w)));
                } else {
                    *last_cmp = Some(CmpState::int(lhs, rhs));
                }
            }
            return true;
        }
        "adr" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                let target = insn.data_target.unwrap_or_else(|| match s.operands[1] {
                    OpKind::BranchTarget(t) => t,
                    OpKind::Imm { value, .. } => value as u64,
                    _ => addr,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(reg_varnode(arch, dst)),
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                });
                return true;
            }
        }
        "mov" | "movs" | "movw" | "mvn" | "mvns" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                let dst_v = reg_varnode(arch, dst);
                let mut rhs = eval_op_kind(
                    arch,
                    addr,
                    seq,
                    &s.operands[1],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                if let Some(OpKind::Shift(sh)) = s.operands.get(2) {
                    rhs = apply_shift_extend(rhs, w, *sh, addr, seq, out);
                } else {
                    rhs = fit_width(addr, seq, rhs, w, false, out);
                }
                let op = if matches!(mnem, "mvn" | "mvns") {
                    Op::Not
                } else {
                    Op::Copy
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst_v.clone()),
                    inputs: vec![rhs],
                    note: None,
                });
                if !thumb_flags && matches!(mnem, "movs" | "mvns") {
                    *last_cmp = Some(CmpState::int(dst_v, VarNode::constant(0, w)));
                }
                return true;
            }
        }
        "movt" if s.operands.len() >= 2 => {
            if let (OpKind::Reg(dst), OpKind::Imm { value, .. }) = (&s.operands[0], &s.operands[1])
            {
                let dst_v = reg_varnode(arch, dst);
                let masked = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked.clone()),
                    inputs: vec![dst_v.clone(), VarNode::constant(0xffff, w)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst_v),
                    inputs: vec![
                        masked,
                        VarNode::constant(((*value as u64) & 0xffff) << 16, w),
                    ],
                    note: None,
                });
                return true;
            }
        }
        "add" | "adds" | "addw" | "sub" | "subs" | "subw" | "rsb" | "rsbs" | "adc" | "adcs"
        | "sbc" | "sbcs" | "and" | "ands" | "orr" | "orrs" | "eor" | "eors" | "bic" | "bics"
        | "orn" | "orns" | "lsl" | "lsls" | "lsr" | "lsrs" | "asr" | "asrs" | "ror" | "rors"
        | "mul" | "muls" | "sdiv" | "udiv" | "smmul" | "smmulr"
            if s.operands.len() >= 2 =>
        {
            if let OpKind::Reg(dst) = &s.operands[0] {
                let dst_v = reg_varnode(arch, dst);
                let (op2_kind, op3_opt) =
                    if s.operands.len() >= 3 && !matches!(s.operands[2], OpKind::Shift(_)) {
                        (
                            eval_op_kind(arch, addr, seq, &s.operands[1], None, w, frame, out),
                            Some((&s.operands[2], s.operands.get(3))),
                        )
                    } else {
                        (dst_v.clone(), Some((&s.operands[1], s.operands.get(2))))
                    };
                if let Some((rhs_op, shift_op)) = op3_opt {
                    let mut rhs = eval_op_kind(arch, addr, seq, rhs_op, None, w, frame, out);
                    if let Some(OpKind::Shift(sh)) = shift_op {
                        rhs = apply_shift_extend(rhs, w, *sh, addr, seq, out);
                    } else {
                        rhs = fit_width(addr, seq, rhs, w, false, out);
                    }
                    let (sp, fp) = registers(arch);
                    if matches!(mnem, "add" | "sub" | "addw" | "subw")
                        && dst_v.name.as_deref() != Some(sp)
                        && dst_v.name.as_deref() != fp
                        && op2_kind.space == Space::Register
                        && rhs.space == Space::Constant
                    {
                        let delta = if mnem.starts_with("add") {
                            Some(rhs.offset as i64)
                        } else {
                            (rhs.offset as i64).checked_neg()
                        };
                        if let Some(eff_off) = delta
                            .and_then(|d| frame.relative_offset(arch, op2_kind.name.as_deref()?, d))
                        {
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Copy,
                                output: Some(dst_v),
                                inputs: vec![VarNode::stack(eff_off, w)],
                                note: Some("addr_of".into()),
                            });
                            return true;
                        }
                    }
                    if matches!(mnem, "adc" | "adcs" | "sbc" | "sbcs") {
                        let c_masked = next_temp(addr, seq, 1);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(c_masked.clone()),
                            inputs: vec![crate::arm64::nzcv(), VarNode::constant(2, 1)],
                            note: None,
                        });
                        let c_bit = next_temp(addr, seq, 1);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(c_bit.clone()),
                            inputs: vec![c_masked, VarNode::constant(1, 1)],
                            note: None,
                        });
                        let c_ext = next_temp(addr, seq, w);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::ZExt,
                            output: Some(c_ext.clone()),
                            inputs: vec![c_bit],
                            note: None,
                        });
                        if matches!(mnem, "adc" | "adcs") {
                            let sum1 = next_temp(addr, seq, w);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Add,
                                output: Some(sum1.clone()),
                                inputs: vec![op2_kind, rhs],
                                note: None,
                            });
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Add,
                                output: Some(dst_v.clone()),
                                inputs: vec![sum1, c_ext],
                                note: None,
                            });
                        } else {
                            let borrow = next_temp(addr, seq, w);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Xor,
                                output: Some(borrow.clone()),
                                inputs: vec![c_ext, VarNode::constant(1, w)],
                                note: None,
                            });
                            let diff1 = next_temp(addr, seq, w);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Sub,
                                output: Some(diff1.clone()),
                                inputs: vec![op2_kind, rhs],
                                note: None,
                            });
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Sub,
                                output: Some(dst_v.clone()),
                                inputs: vec![diff1, borrow],
                                note: None,
                            });
                        }
                        if !thumb_flags && mnem.ends_with('s') {
                            *last_cmp = Some(CmpState::int(dst_v, VarNode::constant(0, w)));
                        }
                        return true;
                    }
                    if matches!(mnem, "ror" | "rors") {
                        let mask = next_temp(addr, seq, w);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(mask.clone()),
                            inputs: vec![rhs, VarNode::constant(31, w)],
                            note: None,
                        });
                        let right = next_temp(addr, seq, w);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(right.clone()),
                            inputs: vec![op2_kind.clone(), mask.clone()],
                            note: None,
                        });
                        let neg = next_temp(addr, seq, w);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Sub,
                            output: Some(neg.clone()),
                            inputs: vec![VarNode::constant(0, w), mask],
                            note: None,
                        });
                        let lshift = next_temp(addr, seq, w);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(lshift.clone()),
                            inputs: vec![neg, VarNode::constant(31, w)],
                            note: None,
                        });
                        let left = next_temp(addr, seq, w);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(left.clone()),
                            inputs: vec![op2_kind, lshift],
                            note: None,
                        });
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Or,
                            output: Some(dst_v.clone()),
                            inputs: vec![right, left],
                            note: None,
                        });
                        if !thumb_flags && mnem == "rors" {
                            *last_cmp = Some(CmpState::int(dst_v, VarNode::constant(0, w)));
                        }
                        return true;
                    }
                    let (final_op, final_lhs, final_rhs) = match mnem {
                        "rsb" | "rsbs" => (Op::Sub, rhs, op2_kind),
                        "bic" | "bics" | "orn" | "orns" => {
                            let inv = next_temp(addr, seq, w);
                            out.push(ZirInsn {
                                address: addr,
                                op: Op::Not,
                                output: Some(inv.clone()),
                                inputs: vec![rhs],
                                note: None,
                            });
                            let logic_op = if mnem.starts_with("orn") {
                                Op::Or
                            } else {
                                Op::And
                            };
                            (logic_op, op2_kind, inv)
                        }
                        "add" | "adds" | "addw" => (Op::Add, op2_kind, rhs),
                        "sub" | "subs" | "subw" => (Op::Sub, op2_kind, rhs),
                        "and" | "ands" => (Op::And, op2_kind, rhs),
                        "orr" | "orrs" => (Op::Or, op2_kind, rhs),
                        "eor" | "eors" => (Op::Xor, op2_kind, rhs),
                        "lsl" | "lsls" => (Op::Shl, op2_kind, rhs),
                        "lsr" | "lsrs" => (Op::LShr, op2_kind, rhs),
                        "asr" | "asrs" => (Op::AShr, op2_kind, rhs),
                        "mul" | "muls" => (Op::Mul, op2_kind, rhs),
                        "sdiv" => (Op::SDiv, op2_kind, rhs),
                        "udiv" => (Op::UDiv, op2_kind, rhs),
                        "smmul" | "smmulr" => (Op::SMulH, op2_kind, rhs),
                        _ => return false,
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: final_op,
                        output: Some(dst_v.clone()),
                        inputs: vec![final_lhs, final_rhs],
                        note: None,
                    });
                    if !thumb_flags && mnem.ends_with('s') {
                        *last_cmp = Some(CmpState::int(dst_v, VarNode::constant(0, w)));
                    }
                    return true;
                }
            }
        }
        "mla" | "mls" if s.operands.len() >= 4 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                let rn = eval_op_kind(arch, addr, seq, &s.operands[1], None, w, frame, out);
                let rm = eval_op_kind(arch, addr, seq, &s.operands[2], None, w, frame, out);
                let ra = eval_op_kind(arch, addr, seq, &s.operands[3], None, w, frame, out);
                let prod = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(prod.clone()),
                    inputs: vec![rn, rm],
                    note: None,
                });
                let (op, first, second) = if mnem == "mls" {
                    (Op::Sub, ra, prod)
                } else {
                    (Op::Add, prod, ra)
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(reg_varnode(arch, dst)),
                    inputs: vec![first, second],
                    note: None,
                });
                return true;
            }
        }
        "smull" | "umull" if s.operands.len() >= 4 => {
            if let (OpKind::Reg(rdlo), OpKind::Reg(rdhi)) = (&s.operands[0], &s.operands[1]) {
                let rn = eval_op_kind(arch, addr, seq, &s.operands[2], None, w, frame, out);
                let rm = eval_op_kind(arch, addr, seq, &s.operands[3], None, w, frame, out);
                let ext_op = if mnem == "smull" { Op::SExt } else { Op::ZExt };
                let rn64 = next_temp(addr, seq, 8);
                let rm64 = next_temp(addr, seq, 8);
                let prod64 = next_temp(addr, seq, 8);
                let hi64 = next_temp(addr, seq, 8);
                out.push(ZirInsn {
                    address: addr,
                    op: ext_op,
                    output: Some(rn64.clone()),
                    inputs: vec![rn],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: ext_op,
                    output: Some(rm64.clone()),
                    inputs: vec![rm],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(prod64.clone()),
                    inputs: vec![rn64, rm64],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Trunc,
                    output: Some(reg_varnode(arch, rdlo)),
                    inputs: vec![prod64.clone()],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::LShr,
                    output: Some(hi64.clone()),
                    inputs: vec![prod64, VarNode::constant(32, 8)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Trunc,
                    output: Some(reg_varnode(arch, rdhi)),
                    inputs: vec![hi64],
                    note: None,
                });
                return true;
            }
        }
        "sxtb" | "sxth" | "uxtb" | "uxth" if s.operands.len() >= 2 => {
            if let OpKind::Reg(dst) = &s.operands[0] {
                let narrow = if mnem.ends_with('b') { 1 } else { 2 };
                let mut src = eval_op_kind(arch, addr, seq, &s.operands[1], None, w, frame, out);
                if let Some(OpKind::Shift(sh)) = s.operands.get(2) {
                    let rotated = apply_shift_extend(src, w, *sh, addr, seq, out);
                    let trunc = next_temp(addr, seq, narrow);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Trunc,
                        output: Some(trunc.clone()),
                        inputs: vec![rotated],
                        note: None,
                    });
                    src = trunc;
                } else {
                    src.size = narrow;
                }
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem.starts_with('u') {
                        Op::ZExt
                    } else {
                        Op::SExt
                    },
                    output: Some(reg_varnode(arch, dst)),
                    inputs: vec![src],
                    note: None,
                });
                return true;
            }
        }
        "ubfx" | "sbfx" if s.operands.len() >= 4 => {
            if let (
                OpKind::Reg(dst),
                OpKind::Imm { value: lsb, .. },
                OpKind::Imm { value: bw, .. },
            ) = (&s.operands[0], &s.operands[2], &s.operands[3])
            {
                let dst_v = reg_varnode(arch, dst);
                let dst_size = dst_v.size.max(1);
                let reg_bits = u64::from(dst_size) * 8;
                let src = eval_op_kind(arch, addr, seq, &s.operands[1], None, dst_size, frame, out);
                let lsb = (*lsb as u64).min(reg_bits - 1);
                let width = (*bw as u64).clamp(1, reg_bits - lsb);
                if mnem == "sbfx" {
                    let shl_amt = reg_bits - (lsb + width);
                    let ashr_amt = reg_bits - width;
                    let left = if shl_amt > 0 {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![src, VarNode::constant(shl_amt, dst_size)],
                            note: None,
                        });
                        t
                    } else {
                        src
                    };
                    if ashr_amt > 0 {
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::AShr,
                            output: Some(dst_v),
                            inputs: vec![left, VarNode::constant(ashr_amt, dst_size)],
                            note: None,
                        });
                    } else {
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Copy,
                            output: Some(dst_v),
                            inputs: vec![left],
                            note: None,
                        });
                    }
                } else {
                    let mask = if width >= 64 {
                        u64::MAX
                    } else {
                        (1u64 << width) - 1
                    };
                    let shifted = if lsb > 0 {
                        let t = next_temp(addr, seq, dst_size);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(t.clone()),
                            inputs: vec![src, VarNode::constant(lsb, dst_size)],
                            note: None,
                        });
                        t
                    } else {
                        src
                    };
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(dst_v),
                        inputs: vec![shifted, VarNode::constant(mask, dst_size)],
                        note: None,
                    });
                }
                return true;
            }
        }
        "bfi" if s.operands.len() >= 4 => {
            if let (
                OpKind::Reg(dst),
                OpKind::Imm { value: lsb, .. },
                OpKind::Imm { value: bw, .. },
            ) = (&s.operands[0], &s.operands[2], &s.operands[3])
            {
                let dst_v = reg_varnode(arch, dst);
                let src = eval_op_kind(arch, addr, seq, &s.operands[1], None, w, frame, out);
                let lsb = (*lsb as u64) & 31;
                let width = (*bw as u64).clamp(1, 32);
                let field_mask = if width >= 64 {
                    u64::MAX
                } else {
                    (1u64 << width) - 1
                };
                let clear_mask = !(field_mask.wrapping_shl(lsb as u32));
                let cleared = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(cleared.clone()),
                    inputs: vec![dst_v.clone(), VarNode::constant(clear_mask, w)],
                    note: None,
                });
                let masked_src = next_temp(addr, seq, w);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked_src.clone()),
                    inputs: vec![src, VarNode::constant(field_mask, w)],
                    note: None,
                });
                let positioned = if lsb > 0 {
                    let t = next_temp(addr, seq, w);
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
                    output: Some(dst_v),
                    inputs: vec![cleared, positioned],
                    note: None,
                });
                return true;
            }
        }
        _ => {}
    }

    if ext::try_lift_arch_ext(arch, insn, mnem, &ops, seq, frame, out) {
        return true;
    }

    let _ = emit_post_index;
    false
}
