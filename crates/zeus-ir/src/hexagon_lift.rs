#![forbid(unsafe_code)]

//! Pure-Rust Qualcomm Hexagon (`QDSP6`) VLIW parallel-commit ZIR lifter.
//!
//! Lifts decoded VLIW packets (`PKT_START..=PKT_END`), duplex pairs, constant-extended
//! immediates, `.new` intra-packet forwarding, hardware loops (`loop0`/`loop1` +
//! `:endloop0`/`:endloop1`), compound compare-and-jump packets, predicates (`p0..p3`),
//! 64-bit register pairs, and Clang `-O2` scalar/ALU/bitfield/multiply/memory ops
//! with silicon-accurate parallel read-before-write commit semantics.

use crate::ir::{Op, VarNode, ZirInsn};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};

#[inline]
fn reg4(name: &str) -> VarNode {
    VarNode::reg(name.trim().to_ascii_lowercase(), 4)
}

#[inline]
fn is_pred_name(name: &str) -> bool {
    matches!(
        name.trim().to_ascii_lowercase().as_str(),
        "p0" | "p1" | "p2" | "p3"
    )
}

#[inline]
fn next_temp(seq: &mut u64, size: u16) -> VarNode {
    let t = VarNode::temp(*seq, size);
    *seq += 1;
    t
}

#[inline]
fn unique_label(addr: u64, seq: &mut u64) -> u64 {
    let id = *seq;
    *seq += 1;
    ((addr & 0xFFFF_FFFF) << 16) ^ (id + 1)
}

#[inline]
fn parse_imm_u64(text: &str) -> Option<u64> {
    signed_immediate(text).map(|v| v as u32 as u64)
}

fn parse_pair_regs(pair: &str) -> Option<(&'static str, &'static str)> {
    Some(match pair.trim() {
        "r1:0" => ("r1", "r0"),
        "r3:2" => ("r3", "r2"),
        "r5:4" => ("r5", "r4"),
        "r7:6" => ("r7", "r6"),
        "r9:8" => ("r9", "r8"),
        "r11:10" => ("r11", "r10"),
        "r13:12" => ("r13", "r12"),
        "r15:14" => ("r15", "r14"),
        "r17:16" => ("r17", "r16"),
        "r19:18" => ("r19", "r18"),
        "r21:20" => ("r21", "r20"),
        "r23:22" => ("r23", "r22"),
        "r25:24" => ("r25", "r24"),
        "r27:26" => ("r27", "r26"),
        "r29:28" => ("r29", "r28"),
        "r31:30" => ("r31", "r30"),
        _ => return None,
    })
}

fn parse_mem_expr(expr: &str) -> Option<(&str, i64)> {
    let l = expr.find('(')?;
    let r = expr.rfind(')')?;
    let inner = expr[l + 1..r].trim();
    if let Some((base, off_s)) = inner.split_once("+#") {
        let off = signed_immediate(off_s)?;
        Some((base.trim(), off))
    } else if let Some((base, off_s)) = inner.split_once('+') {
        let off = signed_immediate(off_s)?;
        Some((base.trim(), off))
    } else {
        Some((inner, 0))
    }
}

struct PacketCtx<'a> {
    multi_slot: bool,
    snaps: BTreeMap<String, VarNode>,
    new_vals: BTreeMap<String, VarNode>,
    staged_regs: Vec<(String, VarNode, Option<VarNode>)>,
    staged_stores: Vec<StagedStore>,
    post_incs: Vec<(String, i64, u64)>,
    out: &'a mut Vec<ZirInsn>,
    seq: &'a mut u64,
}

struct StagedStore {
    addr_insn: u64,
    ea: VarNode,
    val: VarNode,
    guard: Option<VarNode>,
}

impl<'a> PacketCtx<'a> {
    fn snapshot_reg(&mut self, addr: u64, reg: &str) -> VarNode {
        let key = reg.trim().to_ascii_lowercase();
        if let Some(v) = self.snaps.get(&key) {
            return v.clone();
        }
        let sz = if is_pred_name(&key) { 1 } else { 4 };
        let arch_var = VarNode::reg(key.clone(), sz);
        if !self.multi_slot {
            return arch_var;
        }
        let snap = next_temp(self.seq, sz);
        self.out.push(ZirInsn {
            address: addr,
            op: Op::Copy,
            output: Some(snap.clone()),
            inputs: vec![arch_var],
            note: None,
        });
        self.snaps.insert(key, snap.clone());
        snap
    }

    fn read_reg(&mut self, addr: u64, raw: &str) -> VarNode {
        let trimmed = raw.trim().to_ascii_lowercase();
        if let Some(base) = trimmed.strip_suffix(".new") {
            if let Some(v) = self.new_vals.get(base) {
                return v.clone();
            }
            return self.snapshot_reg(addr, base);
        }
        self.snapshot_reg(addr, &trimmed)
    }

    fn read_atom(&mut self, addr: u64, raw: &str) -> VarNode {
        let t = raw.trim();
        if let Some(v) = parse_imm_u64(t) {
            VarNode::constant(v, 4)
        } else {
            self.read_reg(addr, t)
        }
    }

    fn read_pair(&mut self, addr: u64, pair: &str) -> Option<VarNode> {
        let (hi_n, lo_n) = parse_pair_regs(pair)?;
        let lo = self.read_reg(addr, lo_n);
        let hi = self.read_reg(addr, hi_n);
        let lo8 = next_temp(self.seq, 8);
        self.out.push(ZirInsn {
            address: addr,
            op: Op::ZExt,
            output: Some(lo8.clone()),
            inputs: vec![lo],
            note: None,
        });
        let hi8 = next_temp(self.seq, 8);
        self.out.push(ZirInsn {
            address: addr,
            op: Op::ZExt,
            output: Some(hi8.clone()),
            inputs: vec![hi],
            note: None,
        });
        let hi_sh = next_temp(self.seq, 8);
        self.out.push(ZirInsn {
            address: addr,
            op: Op::Shl,
            output: Some(hi_sh.clone()),
            inputs: vec![hi8, VarNode::constant(32, 8)],
            note: None,
        });
        let combined = next_temp(self.seq, 8);
        self.out.push(ZirInsn {
            address: addr,
            op: Op::Or,
            output: Some(combined.clone()),
            inputs: vec![lo8, hi_sh],
            note: None,
        });
        Some(combined)
    }

    fn stage_reg(&mut self, reg: &str, val: VarNode, guard: Option<VarNode>) {
        let key = reg.trim().to_ascii_lowercase();
        if guard.is_none() {
            self.new_vals.insert(key.clone(), val.clone());
        }
        self.staged_regs.push((key, val, guard));
    }

    fn stage_pair(&mut self, addr: u64, pair: &str, val8: VarNode, guard: Option<VarNode>) {
        if let Some((hi_n, lo_n)) = parse_pair_regs(pair) {
            let lo = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(lo.clone()),
                inputs: vec![val8.clone()],
                note: None,
            });
            let hi_sh = next_temp(self.seq, 8);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(hi_sh.clone()),
                inputs: vec![val8, VarNode::constant(32, 8)],
                note: None,
            });
            let hi = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(hi.clone()),
                inputs: vec![hi_sh],
                note: None,
            });
            self.stage_reg(lo_n, lo, guard.clone());
            self.stage_reg(hi_n, hi, guard);
        }
    }

    fn eval_pred_expr(&mut self, addr: u64, cond_raw: &str) -> VarNode {
        let cond_trim = cond_raw.trim();
        let negated = cond_trim.starts_with('!');
        let p_tok = cond_trim.trim_start_matches('!').trim();
        let p_val = self.read_reg(addr, p_tok);
        if negated {
            let inv = next_temp(self.seq, 1);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Eq,
                output: Some(inv.clone()),
                inputs: vec![p_val, VarNode::constant(0, 1)],
                note: None,
            });
            inv
        } else {
            p_val
        }
    }

    fn emit_load(
        &mut self,
        addr: u64,
        rd: &str,
        ea: VarNode,
        width: (u16, bool),
        guard: Option<VarNode>,
    ) {
        let (bytes, signed) = width;
        if bytes == 8
            && let Some((hi_n, lo_n)) = parse_pair_regs(rd)
        {
            let lo = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(lo.clone()),
                inputs: vec![ea.clone()],
                note: None,
            });
            let ea_hi = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(ea_hi.clone()),
                inputs: vec![ea, VarNode::constant(4, 4)],
                note: None,
            });
            let hi = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(hi.clone()),
                inputs: vec![ea_hi],
                note: None,
            });
            self.stage_reg(lo_n, lo, guard.clone());
            self.stage_reg(hi_n, hi, guard);
            return;
        }
        if bytes == 4 {
            let val = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(val.clone()),
                inputs: vec![ea],
                note: None,
            });
            self.stage_reg(rd, val, guard);
        } else {
            let raw = next_temp(self.seq, bytes);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Load,
                output: Some(raw.clone()),
                inputs: vec![ea],
                note: None,
            });
            let ext_val = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: if signed { Op::SExt } else { Op::ZExt },
                output: Some(ext_val.clone()),
                inputs: vec![raw],
                note: None,
            });
            self.stage_reg(rd, ext_val, guard);
        }
    }

    fn stage_store(
        &mut self,
        addr: u64,
        ea: VarNode,
        src_val_or_reg: StoreSrc<'_>,
        bytes: u16,
        guard: Option<VarNode>,
    ) {
        if bytes == 8
            && let StoreSrc::Reg(src_name) = src_val_or_reg
            && let Some((hi_n, lo_n)) = parse_pair_regs(src_name)
        {
            let lo = self.read_reg(addr, lo_n);
            let hi = self.read_reg(addr, hi_n);
            self.staged_stores.push(StagedStore {
                addr_insn: addr,
                ea: ea.clone(),
                val: lo,
                guard: guard.clone(),
            });
            let ea_hi = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(ea_hi.clone()),
                inputs: vec![ea, VarNode::constant(4, 4)],
                note: None,
            });
            self.staged_stores.push(StagedStore {
                addr_insn: addr,
                ea: ea_hi,
                val: hi,
                guard,
            });
            return;
        }
        let full = match src_val_or_reg {
            StoreSrc::Reg(s) => self.read_atom(addr, s),
            StoreSrc::Val(v) => v,
        };
        let val = if bytes == 4 {
            full
        } else {
            let trunc = next_temp(self.seq, bytes);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(trunc.clone()),
                inputs: vec![full],
                note: None,
            });
            trunc
        };
        self.staged_stores.push(StagedStore {
            addr_insn: addr,
            ea,
            val,
            guard,
        });
    }

    fn commit(&mut self) {
        // 1. Commit memory stores first (using snapshot EAs & values before register overwrites).
        for st in std::mem::take(&mut self.staged_stores) {
            if let Some(cond) = st.guard {
                let skip_lbl = unique_label(st.addr_insn, self.seq);
                let inv = next_temp(self.seq, 1);
                self.out.push(ZirInsn {
                    address: st.addr_insn,
                    op: Op::Eq,
                    output: Some(inv.clone()),
                    inputs: vec![cond, VarNode::constant(0, 1)],
                    note: None,
                });
                self.out.push(ZirInsn {
                    address: st.addr_insn,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![inv, VarNode::constant(skip_lbl, 4)],
                    note: Some(format!("__sleigh_lcbr:{skip_lbl}")),
                });
                self.out.push(ZirInsn {
                    address: st.addr_insn,
                    op: Op::Store,
                    output: None,
                    inputs: vec![st.ea, st.val],
                    note: None,
                });
                self.out.push(ZirInsn {
                    address: st.addr_insn,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("__sleigh_label:{skip_lbl}")),
                });
            } else {
                self.out.push(ZirInsn {
                    address: st.addr_insn,
                    op: Op::Store,
                    output: None,
                    inputs: vec![st.ea, st.val],
                    note: None,
                });
            }
        }

        // 2. Commit post-increment base updates (unless explicit register write overrides).
        let explicit_regs: BTreeSet<String> = self
            .staged_regs
            .iter()
            .filter(|(_, _, g)| g.is_none())
            .map(|(r, _, _)| r.clone())
            .collect();
        for (rx, delta, addr) in std::mem::take(&mut self.post_incs) {
            if explicit_regs.contains(&rx) {
                continue;
            }
            let base = self.snapshot_reg(addr, &rx);
            let updated = next_temp(self.seq, 4);
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(updated.clone()),
                inputs: vec![base, VarNode::constant(delta as u32 as u64, 4)],
                note: None,
            });
            self.out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(reg4(&rx)),
                inputs: vec![updated],
                note: None,
            });
        }

        // 3. Commit staged register & predicate writes.
        let addr_commit = self.out.last().map_or(0, |i| i.address);
        for (reg_name, val, guard) in std::mem::take(&mut self.staged_regs) {
            let sz = if is_pred_name(&reg_name) { 1 } else { 4 };
            let dst = VarNode::reg(reg_name.clone(), sz);
            if let Some(cond) = guard {
                let prev = self
                    .snaps
                    .get(&reg_name)
                    .cloned()
                    .unwrap_or_else(|| dst.clone());
                self.out.push(ZirInsn {
                    address: addr_commit,
                    op: Op::Select,
                    output: Some(dst),
                    inputs: vec![cond, val, prev],
                    note: None,
                });
            } else {
                self.out.push(ZirInsn {
                    address: addr_commit,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![val],
                    note: None,
                });
            }
        }
    }
}

enum StoreSrc<'a> {
    Reg(&'a str),
    Val(VarNode),
}

fn emit_allocframe(ctx: &mut PacketCtx<'_>, addr: u64, size_bytes: u64) {
    let r29 = ctx.read_reg(addr, "r29");
    let r30 = ctx.read_reg(addr, "r30");
    let r31 = ctx.read_reg(addr, "r31");

    let addr_fp = next_temp(ctx.seq, 4);
    ctx.out.push(ZirInsn {
        address: addr,
        op: Op::Sub,
        output: Some(addr_fp.clone()),
        inputs: vec![r29.clone(), VarNode::constant(8, 4)],
        note: None,
    });
    ctx.staged_stores.push(StagedStore {
        addr_insn: addr,
        ea: addr_fp.clone(),
        val: r30,
        guard: None,
    });

    let addr_lr = next_temp(ctx.seq, 4);
    ctx.out.push(ZirInsn {
        address: addr,
        op: Op::Sub,
        output: Some(addr_lr.clone()),
        inputs: vec![r29, VarNode::constant(4, 4)],
        note: None,
    });
    ctx.staged_stores.push(StagedStore {
        addr_insn: addr,
        ea: addr_lr,
        val: r31,
        guard: None,
    });

    ctx.stage_reg("r30", addr_fp.clone(), None);
    let new_sp = next_temp(ctx.seq, 4);
    ctx.out.push(ZirInsn {
        address: addr,
        op: Op::Sub,
        output: Some(new_sp.clone()),
        inputs: vec![addr_fp, VarNode::constant(size_bytes, 4)],
        note: None,
    });
    ctx.stage_reg("r29", new_sp, None);
}

fn emit_deallocframe_direct(addr: u64, seq: &mut u64, out: &mut Vec<ZirInsn>) {
    let r29 = reg4("r29");
    let r30 = reg4("r30");
    let r31 = reg4("r31");

    let lr_addr = next_temp(seq, 4);
    out.push(ZirInsn {
        address: addr,
        op: Op::Add,
        output: Some(lr_addr.clone()),
        inputs: vec![r30.clone(), VarNode::constant(4, 4)],
        note: None,
    });
    out.push(ZirInsn {
        address: addr,
        op: Op::Load,
        output: Some(r31),
        inputs: vec![lr_addr],
        note: None,
    });

    let new_sp = next_temp(seq, 4);
    out.push(ZirInsn {
        address: addr,
        op: Op::Add,
        output: Some(new_sp.clone()),
        inputs: vec![r30.clone(), VarNode::constant(8, 4)],
        note: None,
    });
    out.push(ZirInsn {
        address: addr,
        op: Op::Copy,
        output: Some(r29),
        inputs: vec![new_sp],
        note: None,
    });
    out.push(ZirInsn {
        address: addr,
        op: Op::Load,
        output: Some(r30.clone()),
        inputs: vec![r30],
        note: None,
    });
}

enum ControlOp<'a> {
    Return,
    DeallocReturn,
    CondReturn {
        addr: u64,
        cond_raw: String,
        dealloc: bool,
    },
    Jump(u64),
    JumpR(String),
    IfJump {
        addr: u64,
        cond_raw: String,
        neg: bool,
        tgt: u64,
    },
    IfJumpR {
        addr: u64,
        cond_raw: String,
        neg: bool,
        reg: String,
    },
    Call {
        addr: u64,
        tgt: u64,
    },
    CallR {
        addr: u64,
        reg: String,
    },
    IfCall {
        addr: u64,
        cond_raw: String,
        neg: bool,
        tgt: u64,
    },
    IfCallR {
        addr: u64,
        cond_raw: String,
        neg: bool,
        reg: String,
    },
    IfCmpJump {
        addr: u64,
        lhs_expr: String,
        rhs_expr: String,
        cmp_kind: &'a str,
        neg: bool,
        tgt: u64,
    },
}

fn extract_duplex_sub(
    ctx: &mut PacketCtx<'_>,
    addr: u64,
    sub: &str,
    ctrl_out: &mut Vec<ControlOp<'static>>,
) {
    let s = sub.trim();
    if s == "jumpr r31" {
        ctrl_out.push(ControlOp::Return);
        return;
    }
    if s == "deallocframe" {
        // Compute deallocframe using snapshot r30
        let r30 = ctx.read_reg(addr, "r30");
        let lr_addr = next_temp(ctx.seq, 4);
        ctx.out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(lr_addr.clone()),
            inputs: vec![r30.clone(), VarNode::constant(4, 4)],
            note: None,
        });
        let new_lr = next_temp(ctx.seq, 4);
        ctx.out.push(ZirInsn {
            address: addr,
            op: Op::Load,
            output: Some(new_lr.clone()),
            inputs: vec![lr_addr],
            note: None,
        });
        let new_sp = next_temp(ctx.seq, 4);
        ctx.out.push(ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(new_sp.clone()),
            inputs: vec![r30.clone(), VarNode::constant(8, 4)],
            note: None,
        });
        let new_fp = next_temp(ctx.seq, 4);
        ctx.out.push(ZirInsn {
            address: addr,
            op: Op::Load,
            output: Some(new_fp.clone()),
            inputs: vec![r30],
            note: None,
        });
        ctx.stage_reg("r31", new_lr, None);
        ctx.stage_reg("r29", new_sp, None);
        ctx.stage_reg("r30", new_fp, None);
        return;
    }
    if s == "dealloc_return" {
        ctrl_out.push(ControlOp::DeallocReturn);
        return;
    }
    if let Some(rest) = s
        .strip_prefix("allocframe(")
        .and_then(|v| v.strip_suffix(')'))
    {
        let imm = parse_imm_u64(rest).unwrap_or(0);
        emit_allocframe(ctx, addr, imm);
        return;
    }
    if let Some(rest) = s.strip_prefix("if (")
        && let Some((cond_s, action)) = rest.split_once(')')
    {
        let act = action.trim();
        if act.contains("dealloc_return") || act.starts_with("jumpr") {
            ctrl_out.push(ControlOp::CondReturn {
                addr,
                cond_raw: cond_s.trim().to_string(),
                dealloc: act.contains("dealloc_return"),
            });
            return;
        }
        if let Some((lhs, rhs)) = act.split_once('=') {
            let guard = ctx.eval_pred_expr(addr, cond_s);
            let val = ctx.read_atom(addr, rhs);
            ctx.stage_reg(lhs, val, Some(guard));
            return;
        }
    }

    if let Some((lhs, rhs)) = s.split_once('=') {
        let lhs = lhs.trim();
        let rhs = rhs.trim();
        if lhs.starts_with("mem")
            && let Some((base, off)) = parse_mem_expr(lhs)
        {
            let bytes = if lhs.starts_with("memd") {
                8
            } else if lhs.starts_with("memh") {
                2
            } else if lhs.starts_with("memb") {
                1
            } else {
                4
            };
            let base_v = ctx.read_reg(addr, base);
            let ea = next_temp(ctx.seq, 4);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(ea.clone()),
                inputs: vec![base_v, VarNode::constant(off as u32 as u64, 4)],
                note: None,
            });
            ctx.stage_store(addr, ea, StoreSrc::Reg(rhs), bytes, None);
            return;
        }
        if rhs.starts_with("mem")
            && let Some((base, off)) = parse_mem_expr(rhs)
        {
            let width = if rhs.starts_with("memd") {
                (8, false)
            } else if rhs.starts_with("memub") {
                (1, false)
            } else if rhs.starts_with("memb") {
                (1, true)
            } else if rhs.starts_with("memuh") {
                (2, false)
            } else if rhs.starts_with("memh") {
                (2, true)
            } else {
                (4, false)
            };
            let base_v = ctx.read_reg(addr, base);
            let ea = next_temp(ctx.seq, 4);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(ea.clone()),
                inputs: vec![base_v, VarNode::constant(off as u32 as u64, 4)],
                note: None,
            });
            ctx.emit_load(addr, lhs, ea, width, None);
            return;
        }
        if let Some(inner) = rhs.strip_prefix("add(").and_then(|v| v.strip_suffix(')'))
            && let Some((a, b)) = inner.split_once(',')
        {
            let va = ctx.read_atom(addr, a);
            let vb = ctx.read_atom(addr, b);
            let dst_v = next_temp(ctx.seq, 4);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::Add,
                output: Some(dst_v.clone()),
                inputs: vec![va, vb],
                note: None,
            });
            ctx.stage_reg(lhs, dst_v, None);
            return;
        }
        if let Some(inner) = rhs.strip_prefix("sub(").and_then(|v| v.strip_suffix(')'))
            && let Some((a, b)) = inner.split_once(',')
        {
            let va = ctx.read_atom(addr, a);
            let vb = ctx.read_atom(addr, b);
            let dst_v = next_temp(ctx.seq, 4);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(dst_v.clone()),
                inputs: vec![va, vb],
                note: None,
            });
            ctx.stage_reg(lhs, dst_v, None);
            return;
        }
        if let Some(inner) = rhs.strip_prefix("and(").and_then(|v| v.strip_suffix(')'))
            && let Some((a, b)) = inner.split_once(',')
        {
            let va = ctx.read_atom(addr, a);
            let vb = ctx.read_atom(addr, b);
            let dst_v = next_temp(ctx.seq, 4);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(dst_v.clone()),
                inputs: vec![va, vb],
                note: None,
            });
            ctx.stage_reg(lhs, dst_v, None);
            return;
        }
        if let Some(inner) = rhs
            .strip_prefix("cmp.eq(")
            .and_then(|v| v.strip_suffix(')'))
            && let Some((a, b)) = inner.split_once(',')
        {
            let va = ctx.read_atom(addr, a);
            let vb = ctx.read_atom(addr, b);
            let dst_v = next_temp(ctx.seq, 1);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::Eq,
                output: Some(dst_v.clone()),
                inputs: vec![va, vb],
                note: None,
            });
            ctx.stage_reg(lhs, dst_v, None);
            return;
        }
        if let Some(inner) = rhs
            .strip_prefix("combine(")
            .and_then(|v| v.strip_suffix(')'))
            && let Some((hi_s, lo_s)) = inner.split_once(',')
        {
            let v_hi = ctx.read_atom(addr, hi_s);
            let v_lo = ctx.read_atom(addr, lo_s);
            if let Some((hi_n, lo_n)) = parse_pair_regs(lhs) {
                ctx.stage_reg(lo_n, v_lo, None);
                ctx.stage_reg(hi_n, v_hi, None);
            }
            return;
        }
        if let Some(inner) = rhs.strip_suffix(')').and_then(|v| v.split_once('('))
            && matches!(inner.0.trim(), "sxth" | "sxtb" | "zxth")
        {
            let op_name = inner.0.trim();
            let va = ctx.read_atom(addr, inner.1);
            let trunc_sz = if op_name == "sxtb" { 1 } else { 2 };
            let tr = next_temp(ctx.seq, trunc_sz);
            ctx.out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(tr.clone()),
                inputs: vec![va],
                note: None,
            });
            let dst_v = next_temp(ctx.seq, 4);
            ctx.out.push(ZirInsn {
                address: addr,
                op: if op_name == "zxth" {
                    Op::ZExt
                } else {
                    Op::SExt
                },
                output: Some(dst_v.clone()),
                inputs: vec![tr],
                note: None,
            });
            ctx.stage_reg(lhs, dst_v, None);
            return;
        }
        let val = ctx.read_atom(addr, rhs);
        ctx.stage_reg(lhs, val, None);
    }
}

fn emit_endloop_if_tagged(
    addr: u64,
    operands: &str,
    packet_flags: u8,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    let tags = [
        (
            operands.contains(":endloop0") || (packet_flags & zeus_arch::decode::PKT_ENDLOOP0) != 0,
            ":endloop0",
            "lc0",
            "sa0",
        ),
        (
            operands.contains(":endloop1") || (packet_flags & zeus_arch::decode::PKT_ENDLOOP1) != 0,
            ":endloop1",
            "lc1",
            "sa1",
        ),
    ];
    for (active, tag, lc_name, sa_name) in tags {
        if !active {
            continue;
        }
        let lc = reg4(lc_name);
        let sa = reg4(sa_name);
        // QDSP6 silicon: if lc > 1, decrement lc and branch to sa; if lc <= 1, fall through.
        let cont = next_temp(seq, 1);
        out.push(ZirInsn {
            address: addr,
            op: Op::ULt,
            output: Some(cont.clone()),
            inputs: vec![VarNode::constant(1, 4), lc.clone()],
            note: None,
        });
        let next_lc = next_temp(seq, 4);
        out.push(ZirInsn {
            address: addr,
            op: Op::Sub,
            output: Some(next_lc.clone()),
            inputs: vec![lc.clone(), VarNode::constant(1, 4)],
            note: None,
        });
        out.push(ZirInsn {
            address: addr,
            op: Op::Select,
            output: Some(lc),
            inputs: vec![cont.clone(), next_lc, reg4(lc_name)],
            note: None,
        });
        out.push(ZirInsn {
            address: addr,
            op: Op::CBranch,
            output: None,
            inputs: vec![cont, sa],
            note: Some(tag.into()),
        });
    }
}

fn strip_endloop_tags(s: &str) -> String {
    s.replace(":endloop0", "")
        .replace(":endloop1", "")
        .trim()
        .to_string()
}

/// Lift an entire VLIW Hexagon packet with true parallel read-before-write commit semantics.
pub fn lift_packet(
    pkt: &[Instruction],
    next_packet_va: u64,
    seq: &mut u64,
    out: &mut Vec<ZirInsn>,
) {
    if pkt.is_empty() {
        return;
    }

    // Count non-nop/non-immext logical slots to decide whether snapshotting is needed.
    let mut sub_count = 0usize;
    for insn in pkt {
        if matches!(insn.mnemonic.as_str(), "nop" | "immext" | ".word") {
            continue;
        }
        let clean = strip_endloop_tags(&insn.operands);
        if (insn.mnemonic == "duplex" || clean.contains(';')) && insn.mnemonic != "cmp_jump" {
            sub_count += clean.split(';').filter(|s| !s.trim().is_empty()).count();
        } else {
            sub_count += 1;
        }
    }

    // Always snapshot reads when >= 2 slots (or if any post-increment instruction exists)
    // so WAR dependencies, register swaps, and allocframe+memd packets behave identically to silicon.
    let has_post_inc = pkt.iter().any(|i| i.mnemonic.ends_with("_pi"));
    let multi_slot = sub_count > 1 || has_post_inc;

    // Pre-snapshot all read architectural registers across the packet when multi_slot.
    let mut ctx = PacketCtx {
        multi_slot,
        snaps: BTreeMap::new(),
        new_vals: BTreeMap::new(),
        staged_regs: Vec::new(),
        staged_stores: Vec::new(),
        post_incs: Vec::new(),
        out,
        seq,
    };

    let mut ctrl_ops: Vec<ControlOp<'static>> = Vec::new();
    let last_insn = pkt.last().expect("non-empty packet");
    let end_addr = last_insn.address;

    for insn in pkt {
        let addr = insn.address;
        let mnem = insn.mnemonic.as_str();
        let clean_ops = strip_endloop_tags(&insn.operands);
        let ops = split_operands(&clean_ops);

        if (mnem == "duplex" || clean_ops.contains(';')) && !matches!(mnem, "cmp_jump" | "tfr_jump")
        {
            for sub in clean_ops.split(';') {
                let trimmed = sub.trim();
                if !trimmed.is_empty() {
                    extract_duplex_sub(&mut ctx, addr, trimmed, &mut ctrl_ops);
                }
            }
            continue;
        }

        match mnem {
            "nop" | "immext" | ".word" => {
                if pkt.len() == 1 {
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Nop,
                        output: None,
                        inputs: Vec::new(),
                        note: None,
                    });
                }
            }
            "allocframe" => {
                let size = ops.first().and_then(|s| parse_imm_u64(s)).unwrap_or(0);
                emit_allocframe(&mut ctx, addr, size);
            }
            "deallocframe" => {
                extract_duplex_sub(&mut ctx, addr, "deallocframe", &mut ctrl_ops);
            }
            "dealloc_return" => {
                ctrl_ops.push(ControlOp::DeallocReturn);
            }
            "if_dealloc_return" => {
                let p = ops.first().copied().unwrap_or("p0").to_string();
                ctrl_ops.push(ControlOp::CondReturn {
                    addr,
                    cond_raw: p,
                    dealloc: true,
                });
            }
            "imm_mov" | "tfr" => {
                if let [dst, src] = ops.as_slice() {
                    let v = ctx.read_atom(addr, src);
                    ctx.stage_reg(dst, v, None);
                }
            }
            "if_imm_mov" => {
                if let [ps, dst, src] = ops.as_slice() {
                    let g = ctx.eval_pred_expr(addr, ps);
                    let v = ctx.read_atom(addr, src);
                    ctx.stage_reg(dst, v, Some(g));
                }
            }
            "tfril" | "tfrih" => {
                if let [rx, imm_s] = ops.as_slice()
                    && let Some(imm) = parse_imm_u64(imm_s)
                {
                    let old_v = ctx.read_reg(addr, rx);
                    let (mask, val_shifted) = if mnem == "tfril" {
                        (0xFFFF_0000u64, imm & 0xFFFF)
                    } else {
                        (0x0000_FFFFu64, (imm & 0xFFFF) << 16)
                    };
                    let masked = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(masked.clone()),
                        inputs: vec![old_v, VarNode::constant(mask, 4)],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(res.clone()),
                        inputs: vec![masked, VarNode::constant(val_shifted, 4)],
                        note: None,
                    });
                    ctx.stage_reg(rx, res, None);
                }
            }
            "tfr_cr_w" => {
                if let [cx, rs] = ops.as_slice() {
                    let v = ctx.read_atom(addr, rs);
                    ctx.stage_reg(cx, v, None);
                }
            }
            "tfr_cr_r" => {
                if let [rd, cx] = ops.as_slice() {
                    let v = ctx.read_reg(addr, cx);
                    ctx.stage_reg(rd, v, None);
                }
            }
            "aslh" | "asrh" | "sxtb" | "zxth" | "sxth" => {
                if let [dst, src] = ops.as_slice() {
                    let va = ctx.read_atom(addr, src);
                    let res = next_temp(ctx.seq, 4);
                    match mnem {
                        "aslh" => ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(res.clone()),
                            inputs: vec![va, VarNode::constant(16, 4)],
                            note: None,
                        }),
                        "asrh" => ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::AShr,
                            output: Some(res.clone()),
                            inputs: vec![va, VarNode::constant(16, 4)],
                            note: None,
                        }),
                        _ => {
                            let sz = if mnem == "sxtb" { 1 } else { 2 };
                            let tr = next_temp(ctx.seq, sz);
                            ctx.out.push(ZirInsn {
                                address: addr,
                                op: Op::Trunc,
                                output: Some(tr.clone()),
                                inputs: vec![va],
                                note: None,
                            });
                            ctx.out.push(ZirInsn {
                                address: addr,
                                op: if mnem == "zxth" { Op::ZExt } else { Op::SExt },
                                output: Some(res.clone()),
                                inputs: vec![tr],
                                note: None,
                            });
                        }
                    }
                    ctx.stage_reg(dst, res, None);
                }
            }
            "add" | "sub" | "and" | "or" | "xor" | "mpyi" | "lsr" | "asr" | "asl" => {
                if let [dst, a, b] = ops.as_slice() {
                    let op = match mnem {
                        "add" => Op::Add,
                        "sub" => Op::Sub,
                        "and" => Op::And,
                        "or" => Op::Or,
                        "xor" => Op::Xor,
                        "mpyi" => Op::Mul,
                        "lsr" => Op::LShr,
                        "asr" => Op::AShr,
                        "asl" => Op::Shl,
                        _ => Op::Add,
                    };
                    let va = ctx.read_atom(addr, a);
                    let vb = ctx.read_atom(addr, b);
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(res.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "sub_imm_lhs" => {
                if let [dst, imm_s, rs] = ops.as_slice() {
                    let va = ctx.read_atom(addr, imm_s);
                    let vb = ctx.read_atom(addr, rs);
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Sub,
                        output: Some(res.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "andn" | "orn" => {
                if let [dst, rs, rt] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, rt);
                    let not_b = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Not,
                        output: Some(not_b.clone()),
                        inputs: vec![vb],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: if mnem == "andn" { Op::And } else { Op::Or },
                        output: Some(res.clone()),
                        inputs: vec![va, not_b],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "mpyu" => {
                if let [dst, rs, rt] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, rt);
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::UMulH,
                        output: Some(res.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "mpyu_p" => {
                if let [rdd, rs, rt] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, rt);
                    let va8 = next_temp(ctx.seq, 8);
                    let vb8 = next_temp(ctx.seq, 8);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::ZExt,
                        output: Some(va8.clone()),
                        inputs: vec![va],
                        note: None,
                    });
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::ZExt,
                        output: Some(vb8.clone()),
                        inputs: vec![vb],
                        note: None,
                    });
                    let prod = next_temp(ctx.seq, 8);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Mul,
                        output: Some(prod.clone()),
                        inputs: vec![va8, vb8],
                        note: None,
                    });
                    ctx.stage_pair(addr, rdd, prod, None);
                }
            }
            "mpyi_add_imm" | "mpyi_sub_imm" => {
                if let [dst, rs, imm_s] = ops.as_slice() {
                    let cur = ctx.read_reg(addr, dst);
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, imm_s);
                    let prod = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Mul,
                        output: Some(prod.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: if mnem == "mpyi_sub_imm" {
                            Op::Sub
                        } else {
                            Op::Add
                        },
                        output: Some(res.clone()),
                        inputs: vec![cur, prod],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "add_acc" | "sub_add_acc" | "and_and_acc" | "and_or_acc" | "or_and_acc"
            | "or_or_acc" | "xor_acc" | "xor_and_acc" | "xor_or_acc" => {
                if let [dst, a, b] = ops.as_slice() {
                    let cur = ctx.read_reg(addr, dst);
                    let va = ctx.read_atom(addr, a);
                    let vb = ctx.read_atom(addr, b);
                    let (inner_op, outer_op) = match mnem {
                        "sub_add_acc" => (Op::Add, Op::Sub),
                        "and_and_acc" => (Op::And, Op::And),
                        "and_or_acc" => (Op::Or, Op::And),
                        "or_and_acc" => (Op::And, Op::Or),
                        "or_or_acc" => (Op::Or, Op::Or),
                        "xor_acc" => (Op::Xor, Op::Xor),
                        "xor_and_acc" => (Op::And, Op::Xor),
                        "xor_or_acc" => (Op::Or, Op::Xor),
                        _ => (Op::Add, Op::Add),
                    };
                    let inner = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: inner_op,
                        output: Some(inner.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: outer_op,
                        output: Some(res.clone()),
                        inputs: vec![cur, inner],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "addaddi" => {
                if let [r_dst, r_src, r_base, imm_s] = ops.as_slice() {
                    let va = ctx.read_reg(addr, r_src);
                    let vb = ctx.read_reg(addr, r_base);
                    let vc = ctx.read_atom(addr, imm_s);
                    let inner = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(inner.clone()),
                        inputs: vec![vb, vc],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(res.clone()),
                        inputs: vec![va, inner],
                        note: None,
                    });
                    ctx.stage_reg(r_dst, res, None);
                } else if let [r_acc, r_base, imm_s] = ops.as_slice() {
                    let va = ctx.read_reg(addr, r_acc);
                    let vb = ctx.read_reg(addr, r_base);
                    let vc = ctx.read_atom(addr, imm_s);
                    let inner = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(inner.clone()),
                        inputs: vec![vb, vc],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(res.clone()),
                        inputs: vec![va, inner],
                        note: None,
                    });
                    ctx.stage_reg(r_acc, res, None);
                }
            }
            "addi_asl" | "addi_lsr" | "subi_asl" | "subi_lsr" | "andi_asl" | "andi_lsr"
            | "ori_asl" | "ori_lsr" => {
                if let [rx, imm_s, sh_s] = ops.as_slice() {
                    let vx = ctx.read_reg(addr, rx);
                    let vi = ctx.read_atom(addr, imm_s);
                    let vs = ctx.read_atom(addr, sh_s);
                    let sh = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: if mnem.ends_with("_lsr") {
                            Op::LShr
                        } else {
                            Op::Shl
                        },
                        output: Some(sh.clone()),
                        inputs: vec![vx, vs],
                        note: None,
                    });
                    let outer_op = match mnem {
                        "subi_asl" | "subi_lsr" => Op::Sub,
                        "andi_asl" | "andi_lsr" => Op::And,
                        "ori_asl" | "ori_lsr" => Op::Or,
                        _ => Op::Add,
                    };
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: outer_op,
                        output: Some(res.clone()),
                        inputs: vec![vi, sh],
                        note: None,
                    });
                    ctx.stage_reg(rx, res, None);
                }
            }
            "add_hl16" => {
                if let [dst, rs, rt] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, rt);
                    let sum = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(sum.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(res.clone()),
                        inputs: vec![sum, VarNode::constant(16, 4)],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "min" | "minu" | "max" | "maxu" => {
                if let [dst, a, b] = ops.as_slice() {
                    let va = ctx.read_atom(addr, a);
                    let vb = ctx.read_atom(addr, b);
                    let cond = next_temp(ctx.seq, 1);
                    let (op, lhs, rhs) = match mnem {
                        "min" => (Op::SLt, va.clone(), vb.clone()),
                        "minu" => (Op::ULt, va.clone(), vb.clone()),
                        "max" => (Op::SLt, vb.clone(), va.clone()),
                        _ => (Op::ULt, vb.clone(), va.clone()),
                    };
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(cond.clone()),
                        inputs: vec![lhs, rhs],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Select,
                        output: Some(res.clone()),
                        inputs: vec![cond, va, vb],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "mux" => {
                if let [dst, pu, t_s, f_s] = ops.as_slice() {
                    let cond = ctx.read_reg(addr, pu);
                    let vt = ctx.read_atom(addr, t_s);
                    let vf = ctx.read_atom(addr, f_s);
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Select,
                        output: Some(res.clone()),
                        inputs: vec![cond, vt, vf],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "if_add" if ops.len() == 4 => {
                let [ps, dst, rs, imm_s] = [ops[0], ops[1], ops[2], ops[3]];
                let g = ctx.eval_pred_expr(addr, ps);
                let va = ctx.read_atom(addr, rs);
                let vb = ctx.read_atom(addr, imm_s);
                let res = next_temp(ctx.seq, 4);
                ctx.out.push(ZirInsn {
                    address: addr,
                    op: Op::Add,
                    output: Some(res.clone()),
                    inputs: vec![va, vb],
                    note: None,
                });
                ctx.stage_reg(dst, res, Some(g));
            }
            "if_sub" | "if_and" | "if_or" | "if_xor" if ops.len() == 4 => {
                let [ps, dst, rs, rt] = [ops[0], ops[1], ops[2], ops[3]];
                let g = ctx.eval_pred_expr(addr, ps);
                let va = ctx.read_atom(addr, rs);
                let vb = ctx.read_atom(addr, rt);
                let op = match mnem {
                    "if_sub" => Op::Sub,
                    "if_and" => Op::And,
                    "if_or" => Op::Or,
                    "if_xor" => Op::Xor,
                    _ => Op::Add,
                };
                let res = next_temp(ctx.seq, 4);
                ctx.out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(res.clone()),
                    inputs: vec![va, vb],
                    note: None,
                });
                ctx.stage_reg(dst, res, Some(g));
            }
            "combine" => {
                if let [rdd, hi_s, lo_s] = ops.as_slice() {
                    let v_hi = ctx.read_atom(addr, hi_s);
                    let v_lo = ctx.read_atom(addr, lo_s);
                    if let Some((hi_n, lo_n)) = parse_pair_regs(rdd) {
                        ctx.stage_reg(lo_n, v_lo, None);
                        ctx.stage_reg(hi_n, v_hi, None);
                    }
                }
            }
            "bitsplit" => {
                if let [rdd, rs_s, sh_s] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs_s);
                    let u5 = parse_imm_u64(sh_s).unwrap_or(0) & 31;
                    let mask = if u5 == 0 { 0 } else { (1u64 << u5) - 1 };
                    let lo = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(lo.clone()),
                        inputs: vec![va.clone(), VarNode::constant(mask, 4)],
                        note: None,
                    });
                    let hi = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(hi.clone()),
                        inputs: vec![va, VarNode::constant(u5, 4)],
                        note: None,
                    });
                    if let Some((hi_n, lo_n)) = parse_pair_regs(rdd) {
                        ctx.stage_reg(lo_n, lo, None);
                        ctx.stage_reg(hi_n, hi, None);
                    }
                }
            }
            "add_p" | "sub_p" | "and_p" | "or_p" | "xor_p" => {
                if let [rdd, rss, rtt] = ops.as_slice()
                    && let (Some(va), Some(vb)) =
                        (ctx.read_pair(addr, rss), ctx.read_pair(addr, rtt))
                {
                    let op = match mnem {
                        "add_p" => Op::Add,
                        "sub_p" => Op::Sub,
                        "and_p" => Op::And,
                        "or_p" => Op::Or,
                        _ => Op::Xor,
                    };
                    let res = next_temp(ctx.seq, 8);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(res.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    ctx.stage_pair(addr, rdd, res, None);
                }
            }
            "asr_p" | "lsr_p" | "asl_p" => {
                if let [rdd, rss, sh_s] = ops.as_slice()
                    && let Some(va) = ctx.read_pair(addr, rss)
                {
                    let sh = parse_imm_u64(sh_s).unwrap_or(0) & 63;
                    let op = match mnem {
                        "asr_p" => Op::AShr,
                        "lsr_p" => Op::LShr,
                        _ => Op::Shl,
                    };
                    let res = next_temp(ctx.seq, 8);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(res.clone()),
                        inputs: vec![va, VarNode::constant(sh, 8)],
                        note: None,
                    });
                    ctx.stage_pair(addr, rdd, res, None);
                }
            }
            "cmp.eq_p" | "cmp.gt_p" | "cmp.gtu_p" => {
                if let [pd, rss, rtt] = ops.as_slice()
                    && let (Some(va), Some(vb)) =
                        (ctx.read_pair(addr, rss), ctx.read_pair(addr, rtt))
                {
                    let (op, lhs, rhs) = match mnem {
                        "cmp.gt_p" => (Op::SLt, vb, va),
                        "cmp.gtu_p" => (Op::ULt, vb, va),
                        _ => (Op::Eq, va, vb),
                    };
                    let res = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(res.clone()),
                        inputs: vec![lhs, rhs],
                        note: None,
                    });
                    ctx.stage_reg(pd, res, None);
                }
            }
            "sh_add" | "sh_sub" | "sh_or" | "sh_xor" | "sh_and" => {
                if let [dst, dir, rs, sh_s] = ops.as_slice() {
                    let cur = ctx.read_reg(addr, dst);
                    let va = ctx.read_atom(addr, rs);
                    let shifted = if *dir == "rol" {
                        let k = parse_imm_u64(sh_s).unwrap_or(0) & 31;
                        emit_rol32(ctx.out, ctx.seq, addr, va, k)
                    } else {
                        let sh_v = ctx.read_atom(addr, sh_s);
                        let sh_op = match *dir {
                            "asr" => Op::AShr,
                            "asl" => Op::Shl,
                            _ => Op::LShr,
                        };
                        let t = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: sh_op,
                            output: Some(t.clone()),
                            inputs: vec![va, sh_v],
                            note: None,
                        });
                        t
                    };
                    let acc_op = match mnem {
                        "sh_sub" => Op::Sub,
                        "sh_or" => Op::Or,
                        "sh_xor" => Op::Xor,
                        "sh_and" => Op::And,
                        _ => Op::Add,
                    };
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: acc_op,
                        output: Some(res.clone()),
                        inputs: vec![cur, shifted],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "rol" => {
                if let [dst, rs, sh_s] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let k = parse_imm_u64(sh_s).unwrap_or(0) & 31;
                    let res = emit_rol32(ctx.out, ctx.seq, addr, va, k);
                    ctx.stage_reg(dst, res, None);
                }
            }
            "swiz" => {
                if let [dst, rs] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    // bswap32(x) = ((x & 0xff)<<24) | ((x & 0xff00)<<8) | ((x>>8)&0xff00) | ((x>>24)&0xff)
                    let b0 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(b0.clone()),
                        inputs: vec![va.clone(), VarNode::constant(24, 4)],
                        note: None,
                    });
                    let t1 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(t1.clone()),
                        inputs: vec![va.clone(), VarNode::constant(0xFF00, 4)],
                        note: None,
                    });
                    let b1 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(b1.clone()),
                        inputs: vec![t1, VarNode::constant(8, 4)],
                        note: None,
                    });
                    let t2 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(t2.clone()),
                        inputs: vec![va.clone(), VarNode::constant(8, 4)],
                        note: None,
                    });
                    let b2 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(b2.clone()),
                        inputs: vec![t2, VarNode::constant(0xFF00, 4)],
                        note: None,
                    });
                    let b3 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(b3.clone()),
                        inputs: vec![va, VarNode::constant(24, 4)],
                        note: None,
                    });
                    let o01 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(o01.clone()),
                        inputs: vec![b0, b1],
                        note: None,
                    });
                    let o23 = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(o23.clone()),
                        inputs: vec![b2, b3],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(res.clone()),
                        inputs: vec![o01, o23],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "clrbit" | "setbit" | "togglebit" => {
                if let [dst, rs, bit_s] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, bit_s);
                    let bit = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(bit.clone()),
                        inputs: vec![VarNode::constant(1, 4), vb],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    if mnem == "clrbit" {
                        let inv = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Not,
                            output: Some(inv.clone()),
                            inputs: vec![bit],
                            note: None,
                        });
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(res.clone()),
                            inputs: vec![va, inv],
                            note: None,
                        });
                    } else {
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: if mnem == "setbit" { Op::Or } else { Op::Xor },
                            output: Some(res.clone()),
                            inputs: vec![va, bit],
                            note: None,
                        });
                    }
                    ctx.stage_reg(dst, res, None);
                }
            }
            "extractu" | "extract" => {
                if let [dst, rs, w_s, o_s] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let width = parse_imm_u64(w_s).unwrap_or(32).min(32);
                    let offset = parse_imm_u64(o_s).unwrap_or(0) & 31;
                    if mnem == "extractu" {
                        let sh = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::LShr,
                            output: Some(sh.clone()),
                            inputs: vec![va, VarNode::constant(offset, 4)],
                            note: None,
                        });
                        let mask = if width >= 32 {
                            0xFFFF_FFFFu64
                        } else {
                            (1u64 << width) - 1
                        };
                        let res = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(res.clone()),
                            inputs: vec![sh, VarNode::constant(mask, 4)],
                            note: None,
                        });
                        ctx.stage_reg(dst, res, None);
                    } else {
                        let lsh = 32u64.saturating_sub(offset + width);
                        let rsh = 32u64.saturating_sub(width);
                        let t = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![va, VarNode::constant(lsh, 4)],
                            note: None,
                        });
                        let res = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::AShr,
                            output: Some(res.clone()),
                            inputs: vec![t, VarNode::constant(rsh, 4)],
                            note: None,
                        });
                        ctx.stage_reg(dst, res, None);
                    }
                }
            }
            "insert" => {
                if let [dst, rs, w_s, o_s] = ops.as_slice() {
                    let cur = ctx.read_reg(addr, dst);
                    let src = ctx.read_atom(addr, rs);
                    let width = parse_imm_u64(w_s).unwrap_or(0).min(32);
                    let offset = parse_imm_u64(o_s).unwrap_or(0) & 31;
                    let raw_mask = if width >= 32 {
                        0xFFFF_FFFFu64
                    } else {
                        (1u64 << width) - 1
                    };
                    let mask_shifted = (raw_mask << offset) & 0xFFFF_FFFF;
                    let cleared = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(cleared.clone()),
                        inputs: vec![cur, VarNode::constant(!mask_shifted & 0xFFFF_FFFF, 4)],
                        note: None,
                    });
                    let src_masked = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::And,
                        output: Some(src_masked.clone()),
                        inputs: vec![src, VarNode::constant(raw_mask, 4)],
                        note: None,
                    });
                    let src_sh = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Shl,
                        output: Some(src_sh.clone()),
                        inputs: vec![src_masked, VarNode::constant(offset, 4)],
                        note: None,
                    });
                    let res = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Or,
                        output: Some(res.clone()),
                        inputs: vec![cleared, src_sh],
                        note: None,
                    });
                    ctx.stage_reg(dst, res, None);
                }
            }
            "add_pc" => {
                if let [dst, ..] = ops.as_slice()
                    && let Some(dt) = insn.data_target
                {
                    ctx.stage_reg(dst, VarNode::constant(dt, 4), None);
                }
            }
            "cmp.eq" | "cmp.ne" | "cmp.gt" | "cmp.le" | "cmp.gtu" | "cmp.leu" => {
                if let [pd, rs, rt] = ops.as_slice() {
                    let a = ctx.read_atom(addr, rs);
                    let b = ctx.read_atom(addr, rt);
                    let (op, inputs) = match mnem {
                        "cmp.ne" => (Op::Ne, vec![a, b]),
                        "cmp.gt" => (Op::SLt, vec![b, a]),
                        "cmp.le" => (Op::SLe, vec![a, b]),
                        "cmp.gtu" => (Op::ULt, vec![b, a]),
                        "cmp.leu" => (Op::ULe, vec![a, b]),
                        _ => (Op::Eq, vec![a, b]),
                    };
                    let res = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(res.clone()),
                        inputs,
                        note: None,
                    });
                    ctx.stage_reg(pd, res, None);
                }
            }
            "tstbit" | "not_tstbit" | "bitsclr" | "not_bitsclr" | "bitsset" => {
                if let [pd, rs, mask_or_bit] = ops.as_slice() {
                    let va = ctx.read_atom(addr, rs);
                    let vb = ctx.read_atom(addr, mask_or_bit);
                    let masked = next_temp(ctx.seq, 4);
                    if mnem == "tstbit" || mnem == "not_tstbit" {
                        let bit = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(bit.clone()),
                            inputs: vec![VarNode::constant(1, 4), vb],
                            note: None,
                        });
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(masked.clone()),
                            inputs: vec![va, bit],
                            note: None,
                        });
                        let res = next_temp(ctx.seq, 1);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: if mnem == "not_tstbit" { Op::Eq } else { Op::Ne },
                            output: Some(res.clone()),
                            inputs: vec![masked, VarNode::constant(0, 4)],
                            note: None,
                        });
                        ctx.stage_reg(pd, res, None);
                    } else if mnem == "bitsset" {
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(masked.clone()),
                            inputs: vec![va, vb.clone()],
                            note: None,
                        });
                        let res = next_temp(ctx.seq, 1);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Eq,
                            output: Some(res.clone()),
                            inputs: vec![masked, vb],
                            note: None,
                        });
                        ctx.stage_reg(pd, res, None);
                    } else {
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::And,
                            output: Some(masked.clone()),
                            inputs: vec![va, vb],
                            note: None,
                        });
                        let res = next_temp(ctx.seq, 1);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: if mnem == "not_bitsclr" {
                                Op::Ne
                            } else {
                                Op::Eq
                            },
                            output: Some(res.clone()),
                            inputs: vec![masked, VarNode::constant(0, 4)],
                            note: None,
                        });
                        ctx.stage_reg(pd, res, None);
                    }
                }
            }
            "pred_and" | "pred_or" | "pred_xor" | "pred_andn" | "pred_orn" | "pred_not" => {
                if mnem == "pred_not"
                    && let [pd, ps] = ops.as_slice()
                {
                    let va = ctx.read_reg(addr, ps);
                    let res = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(res.clone()),
                        inputs: vec![va, VarNode::constant(0, 1)],
                        note: None,
                    });
                    ctx.stage_reg(pd, res, None);
                } else if let [pd, ps, pt] = ops.as_slice() {
                    let va = ctx.read_reg(addr, ps);
                    let mut vb = ctx.read_reg(addr, pt);
                    if mnem == "pred_andn" || mnem == "pred_orn" {
                        let inv = next_temp(ctx.seq, 1);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Eq,
                            output: Some(inv.clone()),
                            inputs: vec![vb, VarNode::constant(0, 1)],
                            note: None,
                        });
                        vb = inv;
                    }
                    let op = match mnem {
                        "pred_and" | "pred_andn" => Op::And,
                        "pred_xor" => Op::Xor,
                        _ => Op::Or,
                    };
                    let res = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(res.clone()),
                        inputs: vec![va, vb],
                        note: None,
                    });
                    ctx.stage_reg(pd, res, None);
                }
            }
            "memw_ld" | "memh_ld" | "memuh_ld" | "memb_ld" | "memub_ld" | "memd_ld" => {
                if let [rd, rs, off_s] = ops.as_slice() {
                    let off = signed_immediate(off_s).unwrap_or(0);
                    let width = match mnem {
                        "memd_ld" => (8, false),
                        "memh_ld" => (2, true),
                        "memuh_ld" => (2, false),
                        "memb_ld" => (1, true),
                        "memub_ld" => (1, false),
                        _ => (4, false),
                    };
                    let base = ctx.read_reg(addr, rs);
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, VarNode::constant(off as u32 as u64, 4)],
                        note: None,
                    });
                    ctx.emit_load(addr, rd, ea, width, None);
                }
            }
            "memw_ld_pi" | "memh_ld_pi" | "memuh_ld_pi" | "memb_ld_pi" | "memub_ld_pi"
            | "memd_ld_pi" => {
                if let [rd, rx, delta_s] = ops.as_slice() {
                    let delta = signed_immediate(delta_s).unwrap_or(0);
                    let width = match mnem {
                        "memd_ld_pi" => (8, false),
                        "memh_ld_pi" => (2, true),
                        "memuh_ld_pi" => (2, false),
                        "memb_ld_pi" => (1, true),
                        "memub_ld_pi" => (1, false),
                        _ => (4, false),
                    };
                    let ea = ctx.read_reg(addr, rx);
                    ctx.emit_load(addr, rd, ea, width, None);
                    ctx.post_incs
                        .push((rx.trim().to_ascii_lowercase(), delta, addr));
                }
            }
            "memw_ld_idx" | "memh_ld_idx" | "memuh_ld_idx" | "memb_ld_idx" | "memub_ld_idx"
            | "memd_ld_idx" => {
                if let [rd, rs, rt, sh_s] = ops.as_slice() {
                    let sh = parse_imm_u64(sh_s).unwrap_or(0) & 3;
                    let width = match mnem {
                        "memd_ld_idx" => (8, false),
                        "memh_ld_idx" => (2, true),
                        "memuh_ld_idx" => (2, false),
                        "memb_ld_idx" => (1, true),
                        "memub_ld_idx" => (1, false),
                        _ => (4, false),
                    };
                    let base = ctx.read_reg(addr, rs);
                    let idx = ctx.read_reg(addr, rt);
                    let scaled = if sh == 0 {
                        idx
                    } else {
                        let t = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![idx, VarNode::constant(sh, 4)],
                            note: None,
                        });
                        t
                    };
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, scaled],
                        note: None,
                    });
                    ctx.emit_load(addr, rd, ea, width, None);
                }
            }
            "if_memw_ld" | "if_memh_ld" | "if_memuh_ld" | "if_memb_ld" | "if_memub_ld"
            | "if_memd_ld" => {
                if let [ps, rd, rs, off_s] = ops.as_slice() {
                    let guard = ctx.eval_pred_expr(addr, ps);
                    let off = signed_immediate(off_s).unwrap_or(0);
                    let width = match mnem {
                        "if_memd_ld" => (8, false),
                        "if_memh_ld" => (2, true),
                        "if_memuh_ld" => (2, false),
                        "if_memb_ld" => (1, true),
                        "if_memub_ld" => (1, false),
                        _ => (4, false),
                    };
                    let base = ctx.read_reg(addr, rs);
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, VarNode::constant(off as u32 as u64, 4)],
                        note: None,
                    });
                    ctx.emit_load(addr, rd, ea, width, Some(guard));
                }
            }
            "memw_st" | "memh_st" | "memb_st" | "memd_st" | "memw_st_imm" | "memh_st_imm"
            | "memb_st_imm" => {
                if let [rs, off_s, rt] = ops.as_slice() {
                    let off = signed_immediate(off_s).unwrap_or(0);
                    let bytes = if mnem.starts_with("memd") {
                        8
                    } else if mnem.starts_with("memh") {
                        2
                    } else if mnem.starts_with("memb") {
                        1
                    } else {
                        4
                    };
                    let base = ctx.read_reg(addr, rs);
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, VarNode::constant(off as u32 as u64, 4)],
                        note: None,
                    });
                    ctx.stage_store(addr, ea, StoreSrc::Reg(rt), bytes, None);
                } else if let [cond_part, rs, off_s, rt] = ops.as_slice()
                    && let Some(ps) = cond_part
                        .strip_prefix("if (")
                        .and_then(|s| s.strip_suffix(')'))
                {
                    let guard = ctx.eval_pred_expr(addr, ps);
                    let off = signed_immediate(off_s).unwrap_or(0);
                    let bytes = if mnem.starts_with("memh") {
                        2
                    } else if mnem.starts_with("memb") {
                        1
                    } else {
                        4
                    };
                    let base = ctx.read_reg(addr, rs);
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, VarNode::constant(off as u32 as u64, 4)],
                        note: None,
                    });
                    ctx.stage_store(addr, ea, StoreSrc::Reg(rt), bytes, Some(guard));
                }
            }
            "memw_st_pi" | "memh_st_pi" | "memb_st_pi" | "memd_st_pi" => {
                if let [rx, delta_s, rt] = ops.as_slice() {
                    let delta = signed_immediate(delta_s).unwrap_or(0);
                    let bytes = match mnem {
                        "memd_st_pi" => 8,
                        "memh_st_pi" => 2,
                        "memb_st_pi" => 1,
                        _ => 4,
                    };
                    let ea = ctx.read_reg(addr, rx);
                    ctx.stage_store(addr, ea, StoreSrc::Reg(rt), bytes, None);
                    ctx.post_incs
                        .push((rx.trim().to_ascii_lowercase(), delta, addr));
                }
            }
            "memw_st_idx" | "memh_st_idx" | "memb_st_idx" | "memd_st_idx" => {
                if let [rs, rt, sh_s, ru] = ops.as_slice() {
                    let sh = parse_imm_u64(sh_s).unwrap_or(0) & 3;
                    let bytes = match mnem {
                        "memd_st_idx" => 8,
                        "memh_st_idx" => 2,
                        "memb_st_idx" => 1,
                        _ => 4,
                    };
                    let base = ctx.read_reg(addr, rs);
                    let idx = ctx.read_reg(addr, rt);
                    let scaled = if sh == 0 {
                        idx
                    } else {
                        let t = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::Shl,
                            output: Some(t.clone()),
                            inputs: vec![idx, VarNode::constant(sh, 4)],
                            note: None,
                        });
                        t
                    };
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, scaled],
                        note: None,
                    });
                    ctx.stage_store(addr, ea, StoreSrc::Reg(ru), bytes, None);
                }
            }
            "if_memw_st" | "if_memh_st" | "if_memb_st" | "if_memd_st" => {
                if let [ps, rs, off_s, rt] = ops.as_slice() {
                    let guard = ctx.eval_pred_expr(addr, ps);
                    let off = signed_immediate(off_s).unwrap_or(0);
                    let bytes = match mnem {
                        "if_memd_st" => 8,
                        "if_memh_st" => 2,
                        "if_memb_st" => 1,
                        _ => 4,
                    };
                    let base = ctx.read_reg(addr, rs);
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, VarNode::constant(off as u32 as u64, 4)],
                        note: None,
                    });
                    ctx.stage_store(addr, ea, StoreSrc::Reg(rt), bytes, Some(guard));
                }
            }
            "memw_op" | "memh_op" | "memb_op" => {
                if let [rs, off_s, op_sym, rhs] = ops.as_slice() {
                    let off = signed_immediate(off_s).unwrap_or(0);
                    let bytes: u16 = match mnem {
                        "memb_op" => 1,
                        "memh_op" => 2,
                        _ => 4,
                    };
                    let base = ctx.read_reg(addr, rs);
                    let ea = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(ea.clone()),
                        inputs: vec![base, VarNode::constant(off as u32 as u64, 4)],
                        note: None,
                    });
                    let cur = next_temp(ctx.seq, bytes);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Load,
                        output: Some(cur.clone()),
                        inputs: vec![ea.clone()],
                        note: None,
                    });
                    let cur4 = if bytes < 4 {
                        let z = next_temp(ctx.seq, 4);
                        ctx.out.push(ZirInsn {
                            address: addr,
                            op: Op::ZExt,
                            output: Some(z.clone()),
                            inputs: vec![cur],
                            note: None,
                        });
                        z
                    } else {
                        cur
                    };
                    let r_val = ctx.read_atom(addr, rhs);
                    let op = match *op_sym {
                        "-=" => Op::Sub,
                        "&=" => Op::And,
                        "|=" => Op::Or,
                        _ => Op::Add,
                    };
                    let updated = next_temp(ctx.seq, 4);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op,
                        output: Some(updated.clone()),
                        inputs: vec![cur4, r_val],
                        note: None,
                    });
                    ctx.stage_store(addr, ea, StoreSrc::Val(updated), bytes, None);
                }
            }
            "loop0" | "loop1" => {
                if let [_, count_s] = ops.as_slice()
                    && let Some(sa_val) = insn.data_target
                {
                    let is_l1 = mnem == "loop1";
                    let cnt = ctx.read_atom(addr, count_s);
                    ctx.stage_reg(
                        if is_l1 { "sa1" } else { "sa0" },
                        VarNode::constant(sa_val, 4),
                        None,
                    );
                    ctx.stage_reg(if is_l1 { "lc1" } else { "lc0" }, cnt, None);
                }
            }
            "jump" => {
                if let Some(tgt) = insn.target {
                    ctrl_ops.push(ControlOp::Jump(tgt));
                }
            }
            "jumpr" => {
                let rs = ops.first().copied().unwrap_or("r31").trim();
                if insn.flow == Flow::Return || rs == "r31" {
                    ctrl_ops.push(ControlOp::Return);
                } else {
                    ctrl_ops.push(ControlOp::JumpR(rs.to_string()));
                }
            }
            "call" => {
                if let Some(tgt) = insn.target {
                    ctrl_ops.push(ControlOp::Call { addr, tgt });
                }
            }
            "callr" => {
                let rs = ops.first().copied().unwrap_or("r0").trim().to_string();
                ctrl_ops.push(ControlOp::CallR { addr, reg: rs });
            }
            "if_jump" | "if_not_jump" => {
                if let [p_str, ..] = ops.as_slice()
                    && let Some(tgt) = insn.target
                {
                    ctrl_ops.push(ControlOp::IfJump {
                        addr,
                        cond_raw: p_str.trim().to_string(),
                        neg: mnem == "if_not_jump",
                        tgt,
                    });
                }
            }
            "if_jumpr" | "if_not_jumpr" => {
                if let [p_str, rs] = ops.as_slice() {
                    ctrl_ops.push(ControlOp::IfJumpR {
                        addr,
                        cond_raw: p_str.trim().to_string(),
                        neg: mnem == "if_not_jumpr",
                        reg: rs.trim().to_string(),
                    });
                }
            }
            "if_call" | "if_not_call" => {
                if let [p_str, ..] = ops.as_slice()
                    && let Some(tgt) = insn.target
                {
                    ctrl_ops.push(ControlOp::IfCall {
                        addr,
                        cond_raw: p_str.trim().to_string(),
                        neg: mnem == "if_not_call",
                        tgt,
                    });
                }
            }
            "if_callr" | "if_not_callr" => {
                if let [p_str, rs] = ops.as_slice() {
                    ctrl_ops.push(ControlOp::IfCallR {
                        addr,
                        cond_raw: p_str.trim().to_string(),
                        neg: mnem == "if_not_callr",
                        reg: rs.trim().to_string(),
                    });
                }
            }
            "tfr_jump" => {
                if let Some((assign, _)) = clean_ops.split_once(';')
                    && let Some((rd, rhs)) = assign.split_once('=')
                {
                    let v = ctx.read_atom(addr, rhs);
                    ctx.stage_reg(rd, v, None);
                }
                if let Some(tgt) = insn.target {
                    ctrl_ops.push(ControlOp::Jump(tgt));
                }
            }
            "cmp_jump" => {
                if let Some((cmp_part, br_part)) = clean_ops.split_once(';')
                    && let Some(tgt) = insn.target
                {
                    if let Some((pd_s, rhs)) = cmp_part.split_once('=') {
                        let rhs = rhs.trim();
                        if let Some(open) = rhs.find('(')
                            && let Some(close) = rhs.rfind(')')
                        {
                            let op_name = rhs[..open].trim();
                            let args = split_operands(&rhs[open + 1..close]);
                            if let [a, b] = args.as_slice() {
                                let va = ctx.read_atom(addr, a);
                                let vb = ctx.read_atom(addr, b);
                                let res = next_temp(ctx.seq, 1);
                                match op_name {
                                    "tstbit" => {
                                        let bit = next_temp(ctx.seq, 4);
                                        ctx.out.push(ZirInsn {
                                            address: addr,
                                            op: Op::Shl,
                                            output: Some(bit.clone()),
                                            inputs: vec![VarNode::constant(1, 4), vb],
                                            note: None,
                                        });
                                        let masked = next_temp(ctx.seq, 4);
                                        ctx.out.push(ZirInsn {
                                            address: addr,
                                            op: Op::And,
                                            output: Some(masked.clone()),
                                            inputs: vec![va, bit],
                                            note: None,
                                        });
                                        ctx.out.push(ZirInsn {
                                            address: addr,
                                            op: Op::Ne,
                                            output: Some(res.clone()),
                                            inputs: vec![masked, VarNode::constant(0, 4)],
                                            note: None,
                                        });
                                    }
                                    "cmp.gt" => ctx.out.push(ZirInsn {
                                        address: addr,
                                        op: Op::SLt,
                                        output: Some(res.clone()),
                                        inputs: vec![vb, va],
                                        note: None,
                                    }),
                                    "cmp.gtu" => ctx.out.push(ZirInsn {
                                        address: addr,
                                        op: Op::ULt,
                                        output: Some(res.clone()),
                                        inputs: vec![vb, va],
                                        note: None,
                                    }),
                                    _ => ctx.out.push(ZirInsn {
                                        address: addr,
                                        op: Op::Eq,
                                        output: Some(res.clone()),
                                        inputs: vec![va, vb],
                                        note: None,
                                    }),
                                }
                                ctx.stage_reg(pd_s, res, None);
                            }
                        }
                    }
                    let neg = br_part.contains("!p0");
                    let cond_raw = if br_part.contains(".new") {
                        "p0.new"
                    } else {
                        "p0"
                    };
                    ctrl_ops.push(ControlOp::IfJump {
                        addr,
                        cond_raw: cond_raw.to_string(),
                        neg,
                        tgt,
                    });
                }
            }
            "if_cmp_jump" => {
                if let Some(tgt) = insn.target
                    && let Some(open) = clean_ops.find("cmp.")
                    && let Some(paren_l) = clean_ops[open..].find('(')
                    && let Some(paren_r) = clean_ops[open..].find(')')
                {
                    let neg = clean_ops[..open].contains('!');
                    let cmp_kind = match clean_ops[open..open + paren_l].trim() {
                        "cmp.gtu" => "cmp.gtu",
                        "cmp.gt" => "cmp.gt",
                        _ => "cmp.eq",
                    };
                    let inner = &clean_ops[open + paren_l + 1..open + paren_r];
                    if let Some((a, b)) = inner.split_once(',') {
                        ctrl_ops.push(ControlOp::IfCmpJump {
                            addr,
                            lhs_expr: a.trim().to_string(),
                            rhs_expr: b.trim().to_string(),
                            cmp_kind,
                            neg,
                            tgt,
                        });
                    }
                }
            }
            _ => {
                ctx.out.push(ZirInsn {
                    address: addr,
                    op: Op::Unimplemented,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("{mnem} {clean_ops}")),
                });
            }
        }
    }

    // Resolve any `.new` conditions before commit wipes snaps, then commit!
    enum PreparedCtrl {
        Return,
        DeallocReturn,
        CondReturn {
            addr: u64,
            cond: VarNode,
            dealloc: bool,
        },
        Jump(u64),
        JumpR(VarNode),
        IfJump {
            addr: u64,
            cond: VarNode,
            tgt: u64,
        },
        IfJumpR {
            addr: u64,
            cond: VarNode,
            target_reg: VarNode,
            is_ret: bool,
        },
        Call {
            addr: u64,
            tgt: u64,
        },
        CallR {
            addr: u64,
            reg: VarNode,
        },
        IfCall {
            addr: u64,
            cond: VarNode,
            tgt: u64,
        },
        IfCallR {
            addr: u64,
            cond: VarNode,
            reg: VarNode,
        },
    }

    let mut prepared = Vec::with_capacity(ctrl_ops.len());
    for op in ctrl_ops {
        match op {
            ControlOp::Return => prepared.push(PreparedCtrl::Return),
            ControlOp::DeallocReturn => prepared.push(PreparedCtrl::DeallocReturn),
            ControlOp::CondReturn {
                addr,
                cond_raw,
                dealloc,
            } => {
                let cond = ctx.eval_pred_expr(addr, &cond_raw);
                prepared.push(PreparedCtrl::CondReturn {
                    addr,
                    cond,
                    dealloc,
                });
            }
            ControlOp::Jump(t) => prepared.push(PreparedCtrl::Jump(t)),
            ControlOp::JumpR(r) => {
                let v = ctx.read_reg(end_addr, &r);
                prepared.push(PreparedCtrl::JumpR(v));
            }
            ControlOp::IfJump {
                addr,
                cond_raw,
                neg,
                tgt,
            } => {
                let mut c = ctx.read_reg(addr, &cond_raw);
                if neg {
                    let inv = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(inv.clone()),
                        inputs: vec![c, VarNode::constant(0, 1)],
                        note: None,
                    });
                    c = inv;
                }
                prepared.push(PreparedCtrl::IfJump { addr, cond: c, tgt });
            }
            ControlOp::IfJumpR {
                addr,
                cond_raw,
                neg,
                reg,
            } => {
                let mut c = ctx.read_reg(addr, &cond_raw);
                if neg {
                    let inv = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(inv.clone()),
                        inputs: vec![c, VarNode::constant(0, 1)],
                        note: None,
                    });
                    c = inv;
                }
                let is_ret = reg.trim() == "r31";
                let target_reg = ctx.read_reg(addr, &reg);
                prepared.push(PreparedCtrl::IfJumpR {
                    addr,
                    cond: c,
                    target_reg,
                    is_ret,
                });
            }
            ControlOp::Call { addr, tgt } => prepared.push(PreparedCtrl::Call { addr, tgt }),
            ControlOp::CallR { addr, reg } => {
                let v = ctx.read_reg(addr, &reg);
                prepared.push(PreparedCtrl::CallR { addr, reg: v });
            }
            ControlOp::IfCall {
                addr,
                cond_raw,
                neg,
                tgt,
            } => {
                let mut c = ctx.read_reg(addr, &cond_raw);
                if neg {
                    let inv = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(inv.clone()),
                        inputs: vec![c, VarNode::constant(0, 1)],
                        note: None,
                    });
                    c = inv;
                }
                prepared.push(PreparedCtrl::IfCall { addr, cond: c, tgt });
            }
            ControlOp::IfCallR {
                addr,
                cond_raw,
                neg,
                reg,
            } => {
                let mut c = ctx.read_reg(addr, &cond_raw);
                if neg {
                    let inv = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(inv.clone()),
                        inputs: vec![c, VarNode::constant(0, 1)],
                        note: None,
                    });
                    c = inv;
                }
                let rv = ctx.read_reg(addr, &reg);
                prepared.push(PreparedCtrl::IfCallR {
                    addr,
                    cond: c,
                    reg: rv,
                });
            }
            ControlOp::IfCmpJump {
                addr,
                lhs_expr,
                rhs_expr,
                cmp_kind,
                neg,
                tgt,
            } => {
                let va = ctx.read_atom(addr, &lhs_expr);
                let vb = ctx.read_atom(addr, &rhs_expr);
                let (op, inputs) = match cmp_kind {
                    "cmp.gtu" => (Op::ULt, vec![vb, va]),
                    "cmp.gt" => (Op::SLt, vec![vb, va]),
                    _ => (Op::Eq, vec![va, vb]),
                };
                let mut cond = next_temp(ctx.seq, 1);
                ctx.out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(cond.clone()),
                    inputs,
                    note: None,
                });
                if neg {
                    let inv = next_temp(ctx.seq, 1);
                    ctx.out.push(ZirInsn {
                        address: addr,
                        op: Op::Eq,
                        output: Some(inv.clone()),
                        inputs: vec![cond, VarNode::constant(0, 1)],
                        note: None,
                    });
                    cond = inv;
                }
                prepared.push(PreparedCtrl::IfJump { addr, cond, tgt });
            }
        }
    }

    // Phase 3: Atomic commit of memory stores, post-inc bases, and staged registers.
    ctx.commit();
    let seq = ctx.seq;
    let out = ctx.out;

    // Phase 4: Emit end-of-packet control flow.
    for ctrl in prepared {
        match ctrl {
            PreparedCtrl::Return => {
                out.push(ZirInsn {
                    address: end_addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![reg4("r0")],
                    note: None,
                });
            }
            PreparedCtrl::DeallocReturn => {
                emit_deallocframe_direct(end_addr, seq, out);
                out.push(ZirInsn {
                    address: end_addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![reg4("r0")],
                    note: None,
                });
            }
            PreparedCtrl::CondReturn {
                addr,
                cond,
                dealloc,
            } => {
                let skip_lbl = unique_label(addr, seq);
                let inv = next_temp(seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Eq,
                    output: Some(inv.clone()),
                    inputs: vec![cond, VarNode::constant(0, 1)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![inv, VarNode::constant(skip_lbl, 4)],
                    note: Some(format!("__sleigh_lcbr:{skip_lbl}")),
                });
                if dealloc {
                    emit_deallocframe_direct(addr, seq, out);
                }
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![reg4("r0")],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("__sleigh_label:{skip_lbl}")),
                });
            }
            PreparedCtrl::Jump(tgt) => {
                out.push(ZirInsn {
                    address: end_addr,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(tgt, 4)],
                    note: None,
                });
            }
            PreparedCtrl::JumpR(v) => {
                out.push(ZirInsn {
                    address: end_addr,
                    op: Op::BranchInd,
                    output: None,
                    inputs: vec![v],
                    note: None,
                });
            }
            PreparedCtrl::IfJump { addr, cond, tgt } => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![cond, VarNode::constant(tgt, 4)],
                    note: None,
                });
            }
            PreparedCtrl::IfJumpR {
                addr,
                cond,
                target_reg,
                is_ret,
            } => {
                let skip_lbl = unique_label(addr, seq);
                let inv = next_temp(seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Eq,
                    output: Some(inv.clone()),
                    inputs: vec![cond, VarNode::constant(0, 1)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![inv, VarNode::constant(skip_lbl, 4)],
                    note: Some(format!("__sleigh_lcbr:{skip_lbl}")),
                });
                if is_ret {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Return,
                        output: None,
                        inputs: vec![reg4("r0")],
                        note: None,
                    });
                } else {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::BranchInd,
                        output: None,
                        inputs: vec![target_reg],
                        note: None,
                    });
                }
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("__sleigh_label:{skip_lbl}")),
                });
            }
            PreparedCtrl::Call { addr, tgt } => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(reg4("r31")),
                    inputs: vec![VarNode::constant(next_packet_va, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: None,
                    inputs: vec![VarNode::constant(tgt, 4)],
                    note: None,
                });
            }
            PreparedCtrl::CallR { addr, reg } => {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(reg4("r31")),
                    inputs: vec![VarNode::constant(next_packet_va, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: None,
                    inputs: vec![reg],
                    note: None,
                });
            }
            PreparedCtrl::IfCall { addr, cond, tgt } => {
                let skip_lbl = unique_label(addr, seq);
                let inv = next_temp(seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Eq,
                    output: Some(inv.clone()),
                    inputs: vec![cond, VarNode::constant(0, 1)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![inv, VarNode::constant(skip_lbl, 4)],
                    note: Some(format!("__sleigh_lcbr:{skip_lbl}")),
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(reg4("r31")),
                    inputs: vec![VarNode::constant(next_packet_va, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: None,
                    inputs: vec![VarNode::constant(tgt, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("__sleigh_label:{skip_lbl}")),
                });
            }
            PreparedCtrl::IfCallR { addr, cond, reg } => {
                let skip_lbl = unique_label(addr, seq);
                let inv = next_temp(seq, 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Eq,
                    output: Some(inv.clone()),
                    inputs: vec![cond, VarNode::constant(0, 1)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![inv, VarNode::constant(skip_lbl, 4)],
                    note: Some(format!("__sleigh_lcbr:{skip_lbl}")),
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(reg4("r31")),
                    inputs: vec![VarNode::constant(next_packet_va, 4)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: None,
                    inputs: vec![reg],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("__sleigh_label:{skip_lbl}")),
                });
            }
        }
    }

    emit_endloop_if_tagged(
        end_addr,
        &last_insn.operands,
        last_insn.packet_flags,
        seq,
        out,
    );
}

/// Lift a single decoded Hexagon instruction into ZIR instructions.
pub fn lift_instruction(insn: &Instruction, out: &mut Vec<ZirInsn>) {
    let mut seq = 0u64;
    let next_pc = insn.address.saturating_add(u64::from(insn.size));
    lift_packet(std::slice::from_ref(insn), next_pc, &mut seq, out);
}

fn emit_rol32(out: &mut Vec<ZirInsn>, seq: &mut u64, addr: u64, va: VarNode, k: u64) -> VarNode {
    if k == 0 {
        return va;
    }
    let left = next_temp(seq, 4);
    out.push(ZirInsn {
        address: addr,
        op: Op::Shl,
        output: Some(left.clone()),
        inputs: vec![va.clone(), VarNode::constant(k, 4)],
        note: None,
    });
    let right = next_temp(seq, 4);
    out.push(ZirInsn {
        address: addr,
        op: Op::LShr,
        output: Some(right.clone()),
        inputs: vec![va, VarNode::constant(32 - k, 4)],
        note: None,
    });
    let res = next_temp(seq, 4);
    out.push(ZirInsn {
        address: addr,
        op: Op::Or,
        output: Some(res.clone()),
        inputs: vec![left, right],
        note: None,
    });
    res
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_arch::decode::{Decoder, PKT_END, PKT_START};
    use zeus_core::arch::{Architecture, Endian};

    fn decode_words(words: &[u32], base: u64) -> Vec<Instruction> {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut dec = Decoder::new(Architecture::Hexagon, Endian::Little).unwrap();
        let mut out = Vec::new();
        dec.section(&bytes, base, 1024, &mut out);
        out
    }

    #[test]
    fn vliw_packet_snapshots_war_dependencies_for_parallel_swap() {
        // { r0 = r1; r1 = r0 } -> 0x70614000 (pp=01), 0x7060c001 (pp=11)
        let pkt = decode_words(&[0x7061_4000, 0x7060_C001], 0x1000);
        assert_eq!(pkt.len(), 2);
        assert_eq!(pkt[0].packet_flags, PKT_START);
        assert_eq!(pkt[1].packet_flags, PKT_END);
        let mut seq = 0u64;
        let mut zir = Vec::new();
        lift_packet(&pkt, 0x1008, &mut seq, &mut zir);
        // Must copy into temps before overwriting r0 and r1
        let snap_copies = zir
            .iter()
            .filter(|z| {
                z.op == Op::Copy
                    && z.output
                        .as_ref()
                        .is_some_and(|o| o.space == crate::ir::Space::Temp)
            })
            .count();
        assert!(snap_copies >= 2, "expected snapshot temps: {zir:?}");
        let commit_r0 = zir
            .iter()
            .position(|z| z.output.as_ref().and_then(|o| o.name.as_deref()) == Some("r0"))
            .unwrap();
        let last_snap = zir
            .iter()
            .rposition(|z| {
                z.op == Op::Copy
                    && z.output
                        .as_ref()
                        .is_some_and(|o| o.space == crate::ir::Space::Temp)
            })
            .unwrap();
        assert!(
            last_snap < commit_r0,
            "reads must precede architectural commits"
        );
    }

    #[test]
    fn vliw_packet_new_forwarding_uses_staged_value_instead_of_old_snapshot() {
        // { r1 = memw(r29+#0x4); memw(r16+#0x2c) = r1.new }
        let pkt = decode_words(&[0x919D_4021, 0xA1B0_D20B], 0x2000);
        let mut seq = 0u64;
        let mut zir = Vec::new();
        lift_packet(&pkt, 0x2008, &mut seq, &mut zir);
        let load = zir.iter().find(|z| z.op == Op::Load).expect("load present");
        let store = zir
            .iter()
            .find(|z| z.op == Op::Store)
            .expect("store present");
        assert_eq!(
            load.output,
            store.inputs.get(1).cloned(),
            ".new store must forward the newly loaded temp directly"
        );
    }

    #[test]
    fn mid_packet_call_sets_r31_to_next_packet_pc() {
        // { call 0x1040; r0 = #1 } -> 0x5a004010 (pp=01), 0x7800c020 (pp=11)
        let pkt = decode_words(&[0x5A00_4010, 0x7800_C020], 0x1000);
        let mut seq = 0u64;
        let mut zir = Vec::new();
        lift_packet(&pkt, 0x1008, &mut seq, &mut zir);
        let lr_write = zir
            .iter()
            .find(|z| z.output.as_ref().and_then(|o| o.name.as_deref()) == Some("r31"))
            .expect("r31 link write");
        assert_eq!(lr_write.inputs[0].offset, 0x1008);
    }

    #[test]
    fn conditional_dealloc_return_uses_sleigh_lcbr_marker_not_sleigh_local() {
        // if (p0) dealloc_return -> 0x961ed01e
        let pkt = decode_words(&[0x961E_D01E], 0x3000);
        let ir = crate::lift_blocks("cond_ret", Architecture::Hexagon, &[(0x3000, &pkt, vec![])]);
        let has_bogus_0x64 = ir.blocks.iter().any(|b| {
            b.insns
                .iter()
                .any(|i| i.op == Op::CBranch && i.inputs.get(1).is_some_and(|v| v.offset == 100))
        });
        assert!(
            !has_bogus_0x64,
            "must rewrite __sleigh_lcbr instead of branching to literal 100"
        );
        assert!(
            ir.blocks.len() >= 2,
            "must split local block for conditional return"
        );
    }

    #[test]
    fn endloop0_preserves_lc0_eq_1_semantics_via_ult_check() {
        // nop :endloop0 (single-word packet with pp=0b11? Wait pp=0b10 on word 0 then pp=0b11 on word 1)
        let pkt = decode_words(&[0x7F00_8000, 0x7F00_C000], 0x4000);
        let mut seq = 0u64;
        let mut zir = Vec::new();
        lift_packet(&pkt, 0x4008, &mut seq, &mut zir);
        let ult = zir.iter().find(|z| z.op == Op::ULt).expect("lc0 > 1 check");
        assert_eq!(ult.inputs[0].offset, 1);
        let cbr = zir
            .iter()
            .find(|z| z.op == Op::CBranch)
            .expect("endloop0 branch");
        assert_eq!(cbr.note.as_deref(), Some(":endloop0"));
    }
}
