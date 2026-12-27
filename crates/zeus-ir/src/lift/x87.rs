#![forbid(unsafe_code)]

use crate::frame::{Frame, NativeBlock};
use crate::ir::{Op, VarNode, ZirInsn};
use std::collections::VecDeque;
use zeus_arch::decode::Instruction;
use zeus_arch::structured::{OpKind, StructuredInsn};
use zeus_core::arch::Architecture;

use super::operands::{emit_load, emit_writeback, next_temp, word_bytes};
use super::structured::{emit_mem_post_wb, mem_op_addr, mem_op_bytes};

const MAX_ST_DEPTH: u8 = 8;

#[inline]
pub(super) fn st_name(idx: u8) -> &'static str {
    match idx {
        0 => "st0",
        1 => "st1",
        2 => "st2",
        3 => "st3",
        4 => "st4",
        5 => "st5",
        6 => "st6",
        7 => "st7",
        _ => "st0",
    }
}

#[inline]
fn st_reg(idx: u8) -> VarNode {
    VarNode::reg(st_name(idx), 8)
}

fn parse_st_index(op: &OpKind) -> Option<u8> {
    if let OpKind::Reg(r) = op
        && let Some(rest) = r.name.strip_prefix("st")
    {
        if rest.is_empty() {
            return Some(0);
        }
        return rest.parse::<u8>().ok().filter(|&i| i < MAX_ST_DEPTH);
    }
    None
}

pub(super) fn is_x87_mnemonic(mnem: &str) -> bool {
    matches!(
        mnem,
        "fld"
            | "fild"
            | "fldz"
            | "fld1"
            | "fldpi"
            | "fldl2e"
            | "fldl2t"
            | "fldlg2"
            | "fldln2"
            | "fst"
            | "fstp"
            | "fist"
            | "fistp"
            | "fisttp"
            | "fadd"
            | "faddp"
            | "fiadd"
            | "fsub"
            | "fsubp"
            | "fsubr"
            | "fsubrp"
            | "fisub"
            | "fisubr"
            | "fmul"
            | "fmulp"
            | "fimul"
            | "fdiv"
            | "fdivp"
            | "fdivr"
            | "fdivrp"
            | "fidiv"
            | "fidivr"
            | "fchs"
            | "fabs"
            | "fsqrt"
            | "frndint"
            | "fcmovb"
            | "fcmove"
            | "fcmovbe"
            | "fcmovu"
            | "fcmovnb"
            | "fcmovne"
            | "fcmovnbe"
            | "fcmovnu"
            | "fxch"
            | "ffree"
            | "ffreep"
            | "fincstp"
            | "fdecstp"
            | "fcomi"
            | "fcomip"
            | "fucomi"
            | "fucomip"
            | "fcom"
            | "fcomp"
            | "fcompp"
            | "fucom"
            | "fucomp"
            | "fucompp"
            | "ftst"
            | "fnstsw"
            | "fstsw"
            | "sahf"
            | "fnstcw"
            | "fstcw"
            | "fldcw"
            | "fnclex"
            | "fclex"
            | "fninit"
            | "finit"
            | "fwait"
            | "wait"
            | "fnop"
    )
}

#[derive(Clone, Copy, Debug, Default)]
pub(super) struct FpuDepth {
    pub depth: u8,
    pub saw_call_since_x87: bool,
}

impl FpuDepth {
    fn step_insn(mut self, insn: &Instruction) -> Self {
        if insn.flow == zeus_arch::decode::Flow::Call {
            self.saw_call_since_x87 = true;
            return self;
        }
        let mnem = if insn.sleigh.is_none() {
            insn.mnemonic.as_str()
        } else {
            ""
        };
        let (delta, needs_top) = x87_depth_effect(mnem, insn.operands.as_str());
        if needs_top && self.depth == 0 && self.saw_call_since_x87 {
            self.depth = 1;
            self.saw_call_since_x87 = false;
        }
        if delta > 0 {
            if self.depth == 0 && self.saw_call_since_x87 {
                self.depth = 1;
            }
            self.depth = self.depth.saturating_add(delta as u8).min(MAX_ST_DEPTH);
            self.saw_call_since_x87 = false;
        } else if delta < 0 {
            self.depth = self.depth.saturating_sub((-delta) as u8);
            self.saw_call_since_x87 = false;
        }
        self
    }

    pub(super) fn ensure_nonempty(&mut self) {
        if self.depth == 0 {
            self.depth = 1;
        }
        self.saw_call_since_x87 = false;
    }
}

fn x87_depth_effect(mnem: &str, operands: &str) -> (i8, bool) {
    match mnem {
        "fld" => (1, operands.trim().starts_with("st")),
        "fild" | "fldz" | "fld1" | "fldpi" | "fldl2e" | "fldl2t" | "fldlg2" | "fldln2" => {
            (1, false)
        }
        "fstp" | "fistp" | "fisttp" | "faddp" | "fsubp" | "fsubrp" | "fmulp" | "fdivp"
        | "fdivrp" | "fcomip" | "fucomip" | "fcomp" | "fucomp" | "ffreep" => (-1, true),
        "fcompp" | "fucompp" => (-2, true),
        "fst" | "fist" | "fadd" | "fiadd" | "fsub" | "fsubr" | "fisub" | "fisubr" | "fmul"
        | "fimul" | "fdiv" | "fdivr" | "fidiv" | "fidivr" | "fchs" | "fabs" | "fsqrt"
        | "frndint" | "fxch" | "fcomi" | "fucomi" | "fcom" | "fucom" | "ftst" | "fcmovb"
        | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe" | "fcmovnu" => {
            (0, true)
        }
        _ => (0, false),
    }
}

/// Propagate approximate x87 stack depth across CFG blocks (entry = 0).
pub(super) fn compute_block_depths(raw_blocks: &[NativeBlock<'_>]) -> Vec<FpuDepth> {
    let n = raw_blocks.len();
    if n == 0 {
        return Vec::new();
    }
    let mut incoming: Vec<Option<FpuDepth>> = vec![None; n];
    incoming[0] = Some(FpuDepth::default());
    let mut queue = VecDeque::from([0usize]);
    while let Some(bid) = queue.pop_front() {
        let mut st = incoming[bid].unwrap_or_default();
        let (_, insns, succs) = &raw_blocks[bid];
        for insn in *insns {
            st = st.step_insn(insn);
        }
        for &s in succs {
            if s >= n {
                continue;
            }
            match incoming[s] {
                None => {
                    incoming[s] = Some(st);
                    queue.push_back(s);
                }
                Some(old) => {
                    let merged = FpuDepth {
                        depth: old.depth.max(st.depth),
                        saw_call_since_x87: old.saw_call_since_x87 || st.saw_call_since_x87,
                    };
                    if merged.depth != old.depth
                        || merged.saw_call_since_x87 != old.saw_call_since_x87
                    {
                        incoming[s] = Some(merged);
                        queue.push_back(s);
                    }
                }
            }
        }
    }
    incoming
        .into_iter()
        .map(Option::unwrap_or_default)
        .collect()
}

fn fpu_push(addr: u64, val: VarNode, state: &mut FpuDepth, out: &mut Vec<ZirInsn>) {
    if state.saw_call_since_x87 && state.depth == 0 {
        state.depth = 1;
    }
    let top = state.depth.min(MAX_ST_DEPTH - 1);
    for i in (1..=top).rev() {
        out.push(ZirInsn {
            address: addr,
            op: Op::Copy,
            output: Some(st_reg(i)),
            inputs: vec![st_reg(i - 1)],
            note: None,
        });
    }
    out.push(ZirInsn {
        address: addr,
        op: Op::Copy,
        output: Some(st_reg(0)),
        inputs: vec![val],
        note: None,
    });
    state.depth = state.depth.saturating_add(1).min(MAX_ST_DEPTH);
    state.saw_call_since_x87 = false;
}

fn fpu_pop(addr: u64, state: &mut FpuDepth, out: &mut Vec<ZirInsn>) {
    if state.depth == 0 {
        return;
    }
    let keep = state.depth.saturating_sub(1);
    for i in 0..keep {
        out.push(ZirInsn {
            address: addr,
            op: Op::Copy,
            output: Some(st_reg(i)),
            inputs: vec![st_reg(i + 1)],
            note: None,
        });
    }
    state.depth = keep;
    state.saw_call_since_x87 = false;
}

fn load_mem_as_f64(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    mem: &zeus_arch::structured::MemOp,
    data_target: Option<u64>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let raw_bytes = mem.bits / 8;
    let load_bytes = if raw_bytes == 10 { 8 } else { raw_bytes.max(4) };
    let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, data_target, frame, out);
    if let Some((base, delta)) = pre {
        emit_writeback(addr, base, delta, word_bytes(arch), out);
    }
    let loaded = next_temp(addr, seq, load_bytes);
    emit_load(addr, seq, ptr, loaded.clone(), load_bytes, false, out);
    emit_mem_post_wb(arch, addr, mem, out);
    if load_bytes == 4 {
        let wide = next_temp(addr, seq, 8);
        out.push(ZirInsn {
            address: addr,
            op: Op::CallOther,
            output: Some(wide.clone()),
            inputs: vec![loaded],
            note: Some("pcodeop:float2float".into()),
        });
        wide
    } else {
        loaded
    }
}

fn load_mem_int_as_f64(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    mem: &zeus_arch::structured::MemOp,
    data_target: Option<u64>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
    let int_bytes = (mem.bits / 8).clamp(2, 8);
    let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, data_target, frame, out);
    if let Some((base, delta)) = pre {
        emit_writeback(addr, base, delta, word_bytes(arch), out);
    }
    let loaded = next_temp(addr, seq, int_bytes);
    emit_load(addr, seq, ptr, loaded.clone(), int_bytes, false, out);
    emit_mem_post_wb(arch, addr, mem, out);
    let src = if int_bytes < 4 {
        let ext = next_temp(addr, seq, 4);
        out.push(ZirInsn {
            address: addr,
            op: Op::SExt,
            output: Some(ext.clone()),
            inputs: vec![loaded],
            note: None,
        });
        ext
    } else {
        loaded
    };
    let flt = next_temp(addr, seq, 8);
    out.push(ZirInsn {
        address: addr,
        op: Op::IntToFloat,
        output: Some(flt.clone()),
        inputs: vec![src],
        note: None,
    });
    flt
}

#[allow(clippy::too_many_arguments)]
pub(super) fn try_lift_x87(
    arch: Architecture,
    insn: &Instruction,
    s: &StructuredInsn,
    frame: Frame,
    state: &mut FpuDepth,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) -> bool {
    let mnem = s.opcode.as_str();
    let addr = insn.address;
    let w = word_bytes(arch);

    match mnem {
        "fld" if s.operands.len() == 1 => {
            let val = match &s.operands[0] {
                OpKind::Reg(_) => {
                    let Some(idx) = parse_st_index(&s.operands[0]) else {
                        return false;
                    };
                    state.ensure_nonempty();
                    let tmp = next_temp(addr, seq, 8);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(tmp.clone()),
                        inputs: vec![st_reg(idx)],
                        note: None,
                    });
                    tmp
                }
                OpKind::Mem(mem) => {
                    load_mem_as_f64(arch, addr, seq, mem, insn.data_target, frame, out)
                }
                _ => return false,
            };
            fpu_push(addr, val, state, out);
            true
        }
        "fild" if s.operands.len() == 1 => {
            let OpKind::Mem(mem) = &s.operands[0] else {
                return false;
            };
            let val = load_mem_int_as_f64(arch, addr, seq, mem, insn.data_target, frame, out);
            fpu_push(addr, val, state, out);
            true
        }
        "fldz" | "fld1" | "fldpi" | "fldl2e" | "fldl2t" | "fldlg2" | "fldln2" => {
            let val: f64 = match mnem {
                "fldz" => 0.0,
                "fld1" => 1.0,
                "fldpi" => std::f64::consts::PI,
                "fldl2e" => std::f64::consts::LOG2_E,
                "fldl2t" => std::f64::consts::LOG2_10,
                "fldlg2" => std::f64::consts::LOG10_2,
                "fldln2" => std::f64::consts::LN_2,
                _ => 0.0,
            };
            fpu_push(addr, VarNode::constant(val.to_bits(), 8), state, out);
            true
        }
        "fst" | "fstp" if s.operands.len() == 1 => {
            let pop = mnem == "fstp";
            state.ensure_nonempty();
            match &s.operands[0] {
                OpKind::Reg(_) => {
                    let Some(idx) = parse_st_index(&s.operands[0]) else {
                        return false;
                    };
                    if idx > 0 {
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::Copy,
                            output: Some(st_reg(idx)),
                            inputs: vec![st_reg(0)],
                            note: None,
                        });
                    }
                    if pop {
                        fpu_pop(addr, state, out);
                    }
                    true
                }
                OpKind::Mem(mem) => {
                    let raw_bytes = mem.bits / 8;
                    let store_bytes = if raw_bytes == 10 { 8 } else { raw_bytes.max(4) };
                    let to_store = if store_bytes == 4 {
                        let narrowed = next_temp(addr, seq, 4);
                        out.push(ZirInsn {
                            address: addr,
                            op: Op::CallOther,
                            output: Some(narrowed.clone()),
                            inputs: vec![st_reg(0)],
                            note: Some("pcodeop:float2float".into()),
                        });
                        narrowed
                    } else {
                        st_reg(0)
                    };
                    let (ptr, pre) =
                        mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                    if let Some((base, delta)) = pre {
                        emit_writeback(addr, base, delta, w, out);
                    }
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Store,
                        output: None,
                        inputs: vec![ptr, to_store],
                        note: super::structured::mem_sp_arg_note_pub(mem),
                    });
                    emit_mem_post_wb(arch, addr, mem, out);
                    if pop {
                        fpu_pop(addr, state, out);
                    }
                    true
                }
                _ => false,
            }
        }
        "fist" | "fistp" | "fisttp" if s.operands.len() == 1 => {
            let pop = matches!(mnem, "fistp" | "fisttp");
            let OpKind::Mem(mem) = &s.operands[0] else {
                return false;
            };
            state.ensure_nonempty();
            let int_bytes = (mem.bits / 8).clamp(2, 8);
            let conv = next_temp(addr, seq, int_bytes);
            out.push(ZirInsn {
                address: addr,
                op: Op::FloatToInt,
                output: Some(conv.clone()),
                inputs: vec![st_reg(0)],
                note: None,
            });
            let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![ptr, conv],
                note: super::structured::mem_sp_arg_note_pub(mem),
            });
            emit_mem_post_wb(arch, addr, mem, out);
            if pop {
                fpu_pop(addr, state, out);
            }
            true
        }
        "fadd" | "faddp" | "fiadd" | "fsub" | "fsubp" | "fsubr" | "fsubrp" | "fisub" | "fisubr"
        | "fmul" | "fmulp" | "fimul" | "fdiv" | "fdivp" | "fdivr" | "fdivrp" | "fidiv"
        | "fidivr" => {
            state.ensure_nonempty();
            let (op, reversed, is_int, pop) = match mnem {
                "fadd" => (Op::FAdd, false, false, false),
                "faddp" => (Op::FAdd, false, false, true),
                "fiadd" => (Op::FAdd, false, true, false),
                "fsub" => (Op::FSub, false, false, false),
                "fsubp" => (Op::FSub, false, false, true),
                "fsubr" => (Op::FSub, true, false, false),
                "fsubrp" => (Op::FSub, true, false, true),
                "fisub" => (Op::FSub, false, true, false),
                "fisubr" => (Op::FSub, true, true, false),
                "fmul" => (Op::FMul, false, false, false),
                "fmulp" => (Op::FMul, false, false, true),
                "fimul" => (Op::FMul, false, true, false),
                "fdiv" => (Op::FDiv, false, false, false),
                "fdivp" => (Op::FDiv, false, false, true),
                "fdivr" => (Op::FDiv, true, false, false),
                "fdivrp" => (Op::FDiv, true, false, true),
                "fidiv" => (Op::FDiv, false, true, false),
                "fidivr" => (Op::FDiv, true, true, false),
                _ => return false,
            };
            let (dst_idx, lhs, rhs) = match s.operands.as_slice() {
                [] => {
                    // Implicit pop-form: st(1) = st(1) op st(0) (or reversed: st(0) op st(1)).
                    let d = st_reg(1);
                    let src = st_reg(0);
                    if reversed { (1, src, d) } else { (1, d, src) }
                }
                [OpKind::Mem(mem)] => {
                    let src = if is_int {
                        load_mem_int_as_f64(arch, addr, seq, mem, insn.data_target, frame, out)
                    } else {
                        load_mem_as_f64(arch, addr, seq, mem, insn.data_target, frame, out)
                    };
                    let d = st_reg(0);
                    if reversed { (0, src, d) } else { (0, d, src) }
                }
                [dst_op, src_op] => {
                    let Some(d_idx) = parse_st_index(dst_op) else {
                        return false;
                    };
                    let Some(s_idx) = parse_st_index(src_op) else {
                        return false;
                    };
                    let d = st_reg(d_idx);
                    let src = st_reg(s_idx);
                    if reversed {
                        (d_idx, src, d)
                    } else {
                        (d_idx, d, src)
                    }
                }
                [dst_op] if pop => {
                    let Some(d_idx) = parse_st_index(dst_op) else {
                        return false;
                    };
                    let d = st_reg(d_idx);
                    let src = st_reg(0);
                    if reversed {
                        (d_idx, src, d)
                    } else {
                        (d_idx, d, src)
                    }
                }
                _ => return false,
            };
            let res = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(res.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(st_reg(dst_idx)),
                inputs: vec![res],
                note: None,
            });
            if pop {
                fpu_pop(addr, state, out);
            }
            true
        }
        "fchs" => {
            state.ensure_nonempty();
            let res = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::FSub,
                output: Some(res.clone()),
                inputs: vec![VarNode::constant(0.0f64.to_bits(), 8), st_reg(0)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(st_reg(0)),
                inputs: vec![res],
                note: None,
            });
            true
        }
        "fabs" => {
            state.ensure_nonempty();
            let res = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(res.clone()),
                inputs: vec![st_reg(0)],
                note: Some("pcodeop:fabs".into()),
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(st_reg(0)),
                inputs: vec![res],
                note: None,
            });
            true
        }
        "fsqrt" => {
            state.ensure_nonempty();
            let res = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::Vector(crate::simd::VectorOp::FSqrt(8)),
                output: Some(res.clone()),
                inputs: vec![st_reg(0)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(st_reg(0)),
                inputs: vec![res],
                note: None,
            });
            true
        }
        "frndint" => {
            state.ensure_nonempty();
            let res = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: Some(res.clone()),
                inputs: vec![st_reg(0)],
                note: Some("pcodeop:rint".into()),
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(st_reg(0)),
                inputs: vec![res],
                note: None,
            });
            true
        }
        "fcmovb" | "fcmove" | "fcmovbe" | "fcmovu" | "fcmovnb" | "fcmovne" | "fcmovnbe"
        | "fcmovnu" => {
            state.ensure_nonempty();
            let src_idx = s.operands.get(1).and_then(parse_st_index).unwrap_or(0);
            let cond = match mnem {
                "fcmovb" => crate::x86::Condition::Below,
                "fcmove" => crate::x86::Condition::Equal,
                "fcmovbe" => crate::x86::Condition::BelowOrEqual,
                "fcmovu" => crate::x86::Condition::Parity,
                "fcmovnb" => crate::x86::Condition::AboveOrEqual,
                "fcmovne" => crate::x86::Condition::NotEqual,
                "fcmovnbe" => crate::x86::Condition::Above,
                _ => crate::x86::Condition::NotParity,
            };
            let flag = super::x86_flags::emit_condition(cond, addr, seq, out);
            let sel = next_temp(addr, seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(sel.clone()),
                inputs: vec![flag, st_reg(src_idx), st_reg(0)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(st_reg(0)),
                inputs: vec![sel],
                note: None,
            });
            true
        }
        "fxch" => {
            state.ensure_nonempty();
            let idx = match s.operands.as_slice() {
                [] => 1,
                [op] => parse_st_index(op).unwrap_or(1),
                [_, op] | [_, op, ..] => parse_st_index(op).unwrap_or(1),
            };
            if idx != 0 {
                let tmp = next_temp(addr, seq, 8);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(tmp.clone()),
                    inputs: vec![st_reg(0)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(st_reg(0)),
                    inputs: vec![st_reg(idx)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(st_reg(idx)),
                    inputs: vec![tmp],
                    note: None,
                });
            }
            true
        }
        "ffree" | "ffreep" => {
            if mnem == "ffreep" {
                state.ensure_nonempty();
                fpu_pop(addr, state, out);
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: vec![],
                    note: None,
                });
            }
            true
        }
        "fincstp" => {
            fpu_pop(addr, state, out);
            true
        }
        "fdecstp" => {
            state.depth = state.depth.saturating_add(1).min(MAX_ST_DEPTH);
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
            true
        }
        "fcomi" | "fcomip" | "fucomi" | "fucomip" => {
            state.ensure_nonempty();
            let pop = matches!(mnem, "fcomip" | "fucomip");
            let rhs_idx = match s.operands.as_slice() {
                [_, src] => parse_st_index(src).unwrap_or(1),
                [src] => parse_st_index(src).unwrap_or(1),
                _ => 1,
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::FloatCompare),
                output: Some(crate::x86::flags()),
                inputs: vec![st_reg(0), st_reg(rhs_idx)],
                note: None,
            });
            if pop {
                fpu_pop(addr, state, out);
            }
            true
        }
        "fcom" | "fcomp" | "fcompp" | "fucom" | "fucomp" | "fucompp" | "ftst" => {
            state.ensure_nonempty();
            let pops = match mnem {
                "fcompp" | "fucompp" => 2,
                "fcomp" | "fucomp" => 1,
                _ => 0,
            };
            let rhs = if mnem == "ftst" {
                VarNode::constant(0.0f64.to_bits(), 8)
            } else {
                match s.operands.as_slice() {
                    [OpKind::Mem(mem)] => {
                        load_mem_as_f64(arch, addr, seq, mem, insn.data_target, frame, out)
                    }
                    [src] => st_reg(parse_st_index(src).unwrap_or(1)),
                    [_, src] => st_reg(parse_st_index(src).unwrap_or(1)),
                    _ => st_reg(1),
                }
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::FloatCompare),
                output: Some(crate::x86::flags()),
                inputs: vec![st_reg(0), rhs],
                note: Some("x87_fpsw".into()),
            });
            for _ in 0..pops {
                fpu_pop(addr, state, out);
            }
            true
        }
        "fnstcw" | "fstcw" if s.operands.len() == 1 => {
            if let OpKind::Mem(mem) = &s.operands[0] {
                let (ptr, pre) = mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let _ = mem_op_bytes(&s.operands[0], 2);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![ptr, VarNode::constant(0x037f, 2)],
                    note: Some("x87_fcw".into()),
                });
                emit_mem_post_wb(arch, addr, mem, out);
                return true;
            }
            false
        }
        "fnstsw" | "fstsw" if s.operands.len() == 1 => {
            let status = VarNode::constant(0, 2);
            match &s.operands[0] {
                OpKind::Reg(r) => {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(VarNode::reg(&r.name, 2)),
                        inputs: vec![status],
                        note: Some("x87_fpsw".into()),
                    });
                    true
                }
                OpKind::Mem(mem) => {
                    let (ptr, pre) =
                        mem_op_addr(arch, addr, seq, mem, insn.data_target, frame, out);
                    if let Some((base, delta)) = pre {
                        emit_writeback(addr, base, delta, w, out);
                    }
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Store,
                        output: None,
                        inputs: vec![ptr, status],
                        note: Some("x87_fpsw".into()),
                    });
                    emit_mem_post_wb(arch, addr, mem, out);
                    true
                }
                _ => false,
            }
        }
        "sahf" | "fldcw" | "fnclex" | "fclex" | "fninit" | "finit" | "fwait" | "wait" | "fnop" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
            true
        }
        _ => false,
    }
}
