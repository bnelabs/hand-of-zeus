mod arm64_flags;
mod ext;
mod insns;
mod operands;
mod sleigh_bridge;
mod structured;
#[cfg(test)]
mod tests;
mod thumb_vfp;
mod vector;
mod x86_flags;
mod x87;
mod xtensa;

use crate::frame::{Frame, NativeBlock, registers};
use crate::ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use crate::ssa::compute_rpo;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::decode::{
    Flow, Instruction, immediate, signed_immediate as signed_imm, split_operands,
};
use zeus_core::arch::Architecture;

// Keep wide native transfers, their enclosing control flow, and SLEIGH
// lowering in separate temporary slots for each instruction address.
const NATIVE_CONTROL_SLOT: u64 = 256;
pub(crate) const SLEIGH_TEMP_SLOT: u64 = 1024;

pub(crate) fn instruction_temp(addr: u64, slot: u64, size: u16) -> VarNode {
    VarNode::temp((addr << 12).wrapping_add(slot), size)
}

#[derive(Clone)]
pub(super) struct CmpState {
    lhs: VarNode,
    rhs: VarNode,
    is_fp: bool,
}

impl CmpState {
    pub(super) fn int(lhs: VarNode, rhs: VarNode) -> Self {
        Self {
            lhs,
            rhs,
            is_fp: false,
        }
    }

    pub(super) fn fp(lhs: VarNode, rhs: VarNode) -> Self {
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
    raw_blocks: &[NativeBlock<'_>],
) -> ZirFunction {
    lift_blocks_with_frame_transfers(name, architecture, raw_blocks, &[])
}

/// Lower one Thumb instruction using explicit SP and APSR registers. This is
/// for bounded evaluators that track those registers across instruction edges.
pub fn lift_thumb_instruction(insn: &Instruction) -> Vec<ZirInsn> {
    if ext::is_thumb_it_mnemonic(&insn.mnemonic) {
        return vec![unimplemented(insn)];
    }
    let mut lifted = Vec::new();
    lift_instruction(
        Architecture::Thumb,
        insn,
        &mut None,
        true,
        Frame::default(),
        &mut lifted,
    );
    lifted
}

/// Carry the frame at a protected instruction into an exceptional entry.
/// The normal CFG is unchanged here. The lifter's caller adds typed edges.
pub fn lift_blocks_with_frame_transfers(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    frame_transfers: &[(u64, u64)],
) -> ZirFunction {
    let empty_deltas = BTreeMap::new();
    let empty_noreturn = BTreeSet::new();
    lift_blocks_internal(
        name,
        architecture,
        raw_blocks,
        frame_transfers,
        None,
        &empty_deltas,
        &empty_noreturn,
    )
}

/// Lift blocks using per-callee x86 `ret $N` stack deltas and noreturn call targets
/// so frame tracking stays intact across `sret`/`stdcall` calls and noreturn fallthroughs.
pub fn lift_blocks_with_call_deltas(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    frame_transfers: &[(u64, u64)],
    call_deltas: &BTreeMap<u64, i64>,
    noreturn_targets: &BTreeSet<u64>,
) -> ZirFunction {
    lift_blocks_internal(
        name,
        architecture,
        raw_blocks,
        frame_transfers,
        None,
        call_deltas,
        noreturn_targets,
    )
}

/// Lift blocks using a custom compiled `SleighEngine` (for declarative ISA tests and plugins).
pub fn lift_blocks_with_sleigh(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    engine: &zeus_sleigh::SleighEngine,
) -> ZirFunction {
    let empty_deltas = BTreeMap::new();
    let empty_noreturn = BTreeSet::new();
    lift_blocks_internal(
        name,
        architecture,
        raw_blocks,
        &[],
        Some(engine),
        &empty_deltas,
        &empty_noreturn,
    )
}

fn lift_blocks_internal(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    frame_transfers: &[(u64, u64)],
    sleigh_engine: Option<&zeus_sleigh::SleighEngine>,
    call_deltas: &BTreeMap<u64, i64>,
    noreturn_targets: &BTreeSet<u64>,
) -> ZirFunction {
    let frames = Frame::with_call_deltas(
        architecture,
        raw_blocks,
        frame_transfers,
        call_deltas,
        noreturn_targets,
    );
    let x86 = matches!(architecture, Architecture::X86 | Architecture::X86_64);
    let fpu_depths = if x86 {
        x87::compute_block_depths(raw_blocks)
    } else {
        Vec::new()
    };
    let mut blocks: Vec<ZirBlock> = Vec::with_capacity(raw_blocks.len());
    let norm_thumb_reg = |op: &str| -> String {
        let low = op.trim().to_ascii_lowercase();
        match low.as_str() {
            "ip" => "r12".into(),
            "sp" => "r13".into(),
            "lr" => "r14".into(),
            "pc" => "r15".into(),
            _ => low,
        }
    };
    let thumb_flags = matches!(architecture, Architecture::Thumb | Architecture::Arm);
    let _ = norm_thumb_reg;
    let mut native_ops = Vec::new();
    for (id, ((start_address, insns, successors), mut frame)) in
        raw_blocks.iter().zip(frames).enumerate()
    {
        let mut lifted = Vec::with_capacity(insns.len());
        let mut last_cmp: Option<CmpState> = None;
        let mut fpu_state = fpu_depths.get(id).copied().unwrap_or_default();
        let mut it_queue: VecDeque<VarNode> = VecDeque::new();
        let mut hex_seq = 0u64;
        let mut x86_pre_sub = 0i64;
        let mut index = 0;
        while index < insns.len() {
            let insn = &insns[index];
            if architecture == Architecture::Hexagon && insn.sleigh.is_none() {
                let pkt_start = index;
                let mut pkt_end = index;
                if insn.packet_flags != 0 {
                    while pkt_end + 1 < insns.len()
                        && (insns[pkt_end].packet_flags & zeus_arch::decode::PKT_END) == 0
                        && insns[pkt_end]
                            .address
                            .saturating_add(u64::from(insns[pkt_end].size))
                            == insns[pkt_end + 1].address
                    {
                        pkt_end += 1;
                    }
                }
                let last = &insns[pkt_end];
                let next_pkt_va = last.address.saturating_add(u64::from(last.size));
                crate::hexagon_lift::lift_packet(
                    &insns[pkt_start..=pkt_end],
                    next_pkt_va,
                    &mut hex_seq,
                    &mut lifted,
                );
                index = pkt_end + 1;
                continue;
            }
            if insn.sleigh.is_some() {
                if insn.delay_slots() == 1 && index + 1 < insns.len() {
                    let slot = &insns[index + 1];
                    if !crate::sleigh::lift_sleigh_with_delay_slot(
                        architecture,
                        insn,
                        slot,
                        sleigh_engine,
                        &mut lifted,
                    ) {
                        lifted.push(ZirInsn {
                            address: insn.address,
                            op: Op::Unimplemented,
                            output: None,
                            inputs: Vec::new(),
                            note: Some(format!("{} {}", insn.mnemonic, insn.operands)),
                        });
                    }
                    frame = frame.after(architecture, insn);
                    frame = frame.after(architecture, slot);
                    index += 2;
                    continue;
                }
                if !crate::sleigh::lift_sleigh_instruction(
                    architecture,
                    insn,
                    sleigh_engine,
                    &mut lifted,
                ) {
                    lifted.push(ZirInsn {
                        address: insn.address,
                        op: Op::Unimplemented,
                        output: None,
                        inputs: Vec::new(),
                        note: Some(format!("{} {}", insn.mnemonic, insn.operands)),
                    });
                }
                frame = frame.after(architecture, insn);
                index += 1;
                continue;
            }
            if architecture == Architecture::Xtensa
                && insn.sleigh.is_none()
                && xtensa::try_lift_xtensa(insn, &mut lifted)
            {
                frame = frame.after(architecture, insn);
                index += 1;
                continue;
            }
            if !x86 && insn.delay_slots() == 1 && index + 1 < insns.len() {
                let slot = &insns[index + 1];
                lift_native_with_delay_slot(
                    architecture,
                    insn,
                    slot,
                    &mut last_cmp,
                    frame,
                    &mut lifted,
                );
                frame = frame.after(architecture, insn);
                frame = frame.after(architecture, slot);
                index += 2;
                continue;
            }
            if architecture == Architecture::Thumb {
                let mnem_low = insn.mnemonic.trim_end_matches(".w");
                if ext::is_thumb_it_mnemonic(mnem_low) {
                    let base_cond = insn.operands.trim().to_ascii_lowercase();
                    let mut seq = NATIVE_CONTROL_SLOT;
                    let true_var = thumb_flags
                        .then(|| {
                            arm64_flags::condition(&base_cond, insn.address, &mut seq, &mut lifted)
                        })
                        .flatten()
                        .unwrap_or_else(|| {
                            let result = next_temp(insn.address, &mut seq, 1);
                            let (op, lhs, rhs, note) =
                                condition_from_suffix(&base_cond, last_cmp.as_ref());
                            lifted.push(ZirInsn {
                                address: insn.address,
                                op,
                                output: Some(result.clone()),
                                inputs: vec![lhs, rhs],
                                note,
                            });
                            result
                        });
                    let inv_var = next_temp(insn.address, &mut seq, 1);
                    lifted.push(ZirInsn {
                        address: insn.address,
                        op: Op::Eq,
                        output: Some(inv_var.clone()),
                        inputs: vec![true_var.clone(), VarNode::constant(0, 1)],
                        note: None,
                    });
                    it_queue.push_back(true_var.clone());
                    for &b in &mnem_low.as_bytes()[2..] {
                        if b == b't' {
                            it_queue.push_back(true_var.clone());
                        } else {
                            it_queue.push_back(inv_var.clone());
                        }
                    }
                    lifted.push(ZirInsn {
                        address: insn.address,
                        op: Op::Nop,
                        output: None,
                        inputs: Vec::new(),
                        note: Some("it_block".into()),
                    });
                    frame = frame.after(architecture, insn);
                    index += 1;
                    continue;
                }
                if let Some(it_cond) = it_queue.pop_front() {
                    let mut it_cmp = last_cmp.clone();
                    let mut inner = Vec::new();
                    let mut effective_insn = insn.clone();
                    let stripped = effective_insn.mnemonic.trim_end_matches(".w").to_owned();
                    if let Some((base, _)) = ext::parse_arm_cond_mnemonic(&stripped) {
                        effective_insn.mnemonic = base;
                    }
                    lift_instruction(
                        architecture,
                        &effective_insn,
                        &mut it_cmp,
                        thumb_flags
                            && (insn.size > 2
                                || matches!(
                                    effective_insn.mnemonic.as_str(),
                                    "cmp" | "cmn" | "tst" | "teq"
                                )),
                        frame,
                        &mut inner,
                    );
                    let mut seq = NATIVE_CONTROL_SLOT;
                    ext::emit_thumb_predicated(insn.address, it_cond, inner, &mut seq, &mut lifted);
                    frame = frame.after(architecture, insn);
                    index += 1;
                    continue;
                }
            }
            if architecture == Architecture::X86
                && insn.flow == Flow::Call
                && insn.target == Some(insn.address.wrapping_add(u64::from(insn.size)))
                && let Some(next_insn) = insns.get(index + 1)
                && next_insn.mnemonic == "pop"
                && matches!(
                    next_insn.operands.trim(),
                    "eax" | "ebx" | "ecx" | "edx" | "esi" | "edi" | "ebp"
                )
            {
                let next_pc = insn.address.wrapping_add(u64::from(insn.size));
                let reg_name = next_insn.operands.trim();
                lifted.push(ZirInsn {
                    address: insn.address,
                    op: Op::Copy,
                    output: Some(VarNode::reg(reg_name, 4)),
                    inputs: vec![VarNode::constant(next_pc, 4)],
                    note: Some("x86_pic_thunk".into()),
                });
                // SP is net unchanged across `call next; pop r32`.
                index += 2;
                continue;
            }
            if x86
                && let Some(structured_insn) = insn
                    .sleigh
                    .is_none()
                    .then_some(insn.structured.as_ref())
                    .flatten()
                && x87::is_x87_mnemonic(structured_insn.opcode.as_str())
            {
                let mut seq = 0u64;
                let handled = x87::try_lift_x87(
                    architecture,
                    insn,
                    structured_insn,
                    frame,
                    &mut fpu_state,
                    &mut seq,
                    &mut native_ops,
                );
                if handled {
                    x86_flags::lower_subregisters(architecture, &mut native_ops, &mut lifted);
                    frame = frame.after(architecture, insn);
                    index += 1;
                    continue;
                }
            }
            if x86 && insn.flow == Flow::Call {
                fpu_state.saw_call_since_x87 = true;
            }
            let output = if x86 { &mut native_ops } else { &mut lifted };
            lift_instruction(
                architecture,
                insn,
                &mut last_cmp,
                thumb_flags,
                frame,
                output,
            );
            if x86 {
                x86_flags::lower_subregisters(architecture, &mut native_ops, &mut lifted);
            }
            if architecture == Architecture::X86
                && insn.flow == Flow::Call
                && let Some(target) = insn.target
                && let Some(&delta) = call_deltas.get(&target)
                && delta > 0
            {
                lifted.push(ZirInsn {
                    address: insn.address,
                    op: Op::Add,
                    output: Some(VarNode::reg("esp", 4)),
                    inputs: vec![VarNode::reg("esp", 4), VarNode::constant(delta as u64, 4)],
                    note: Some("call_ret_pop".into()),
                });
                x86_pre_sub = 0;
            } else if architecture == Architecture::X86
                && insn.flow == Flow::Call
                && insn.target.is_none()
            {
                let ind_pop =
                    crate::frame::infer_x86_indirect_call_sret_pop(insns, index, x86_pre_sub);
                x86_pre_sub = 0;
                if ind_pop > 0 {
                    lifted.push(ZirInsn {
                        address: insn.address,
                        op: Op::Add,
                        output: Some(VarNode::reg("esp", 4)),
                        inputs: vec![VarNode::reg("esp", 4), VarNode::constant(ind_pop as u64, 4)],
                        note: Some("call_ret_pop".into()),
                    });
                    let mut next_frame =
                        frame.after_with_call_deltas(architecture, insn, call_deltas);
                    // Apply the inferred indirect sret pop to the tracked frame offset.
                    let pop_row = Instruction {
                        address: insn.address,
                        size: 0,
                        mnemonic: "add".into(),
                        operands: format!("esp, {ind_pop}"),
                        flow: Flow::Linear,
                        target: None,
                        data_target: None,
                        structured: None,
                        sleigh: None,
                        delay_slots: 0,
                        packet_flags: 0,
                    };
                    next_frame = next_frame.after(architecture, &pop_row);
                    frame = next_frame;
                    index += 1;
                    continue;
                }
            } else if architecture == Architecture::X86 {
                if insn.flow == Flow::Call {
                    x86_pre_sub = 0;
                } else if let Some(d) = crate::frame::x86_sp_delta_insn(insn) {
                    if d < 0 {
                        x86_pre_sub = x86_pre_sub.saturating_add(-d);
                    } else {
                        x86_pre_sub = 0;
                    }
                }
            }
            frame = frame.after_with_call_deltas(architecture, insn, call_deltas);
            index += 1;
        }
        blocks.push(ZirBlock {
            id,
            start_address: *start_address,
            insns: lifted,
            predecessors: Vec::new(),
            successors: successors.clone(),
        });
    }

    if blocks.iter().any(|b| {
        b.insns.iter().any(|i| {
            i.note
                .as_deref()
                .is_some_and(|n| n.starts_with("__sleigh_l"))
        })
    }) {
        split_sleigh_local_blocks(&mut blocks);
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

    sanitize_constant_outputs(&mut blocks);

    ZirFunction {
        name: name.into(),
        architecture,
        entry: 0,
        blocks,
        is_ssa: false,
    }
}

fn sanitize_constant_outputs(blocks: &mut [ZirBlock]) {
    for block in blocks {
        block.insns.retain_mut(|insn| {
            let Some(out) = &insn.output else {
                return true;
            };
            if out.space != Space::Constant {
                return true;
            }
            if matches!(
                insn.op,
                Op::Call
                    | Op::CallInd
                    | Op::Load
                    | Op::Store
                    | Op::Atomic(_)
                    | Op::X86String { .. }
                    | Op::X86Direction(_)
                    | Op::X86InvalidOpcode
                    | Op::X86Breakpoint
                    | Op::CallOther
                    | Op::Opaque
                    | Op::Unimplemented
                    | Op::Branch
                    | Op::CBranch
                    | Op::BranchInd
                    | Op::Return
            ) {
                insn.output = None;
                true
            } else {
                false
            }
        });
    }
}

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
    attach_call_arguments_impl(func, abi_regs, callee_arities, vararg_targets, false);
}

/// Like `attach_call_arguments_with_varargs`, but only attaches argument registers
/// that were locally written in the caller before the call (e.g. Go ABIInternal).
pub fn attach_call_arguments_written_only(
    func: &mut ZirFunction,
    abi_regs: &[&str],
    callee_arities: &BTreeMap<u64, usize>,
    vararg_targets: &BTreeSet<u64>,
) {
    attach_call_arguments_impl(func, abi_regs, callee_arities, vararg_targets, true);
}

fn attach_call_arguments_impl(
    func: &mut ZirFunction,
    abi_regs: &[&str],
    callee_arities: &BTreeMap<u64, usize>,
    vararg_targets: &BTreeSet<u64>,
    written_only: bool,
) {
    if func.architecture == Architecture::Wasm
        || abi_regs.is_empty()
        || !func
            .blocks
            .iter()
            .flat_map(|block| &block.insns)
            .any(|insn| matches!(insn.op, Op::Call | Op::CallInd))
    {
        return;
    }
    let w = word_bytes(func.architecture);
    let max_tracked = abi_regs.len().min(15);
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

    // Compute backward liveness of explicit non-call reads of ABI argument registers
    // so values carried into a sibling branch aren't leaked as extra arguments on calls.
    let n = func.blocks.len();
    let order = compute_rpo(func);
    let mut use_before_def: Vec<u16> = vec![0; n];
    let mut def_or_call: Vec<u16> = vec![0; n];
    for (bid, block) in func.blocks.iter().enumerate() {
        let mut killed: u16 = 0;
        let mut used: u16 = 0;
        for insn in &block.insns {
            if matches!(insn.op, Op::Call | Op::CallInd) {
                killed = u16::MAX;
                continue;
            }
            for inp in &insn.inputs {
                if let Some(slot) = reg_slot(inp)
                    && (killed & (1u16 << slot)) == 0
                {
                    used |= 1u16 << slot;
                }
            }
            if let Some(out) = &insn.output
                && let Some(slot) = reg_slot(out)
            {
                killed |= 1u16 << slot;
            }
        }
        use_before_def[bid] = used;
        def_or_call[bid] = killed;
    }
    let mut live_in: Vec<u16> = use_before_def.clone();
    for _ in 0..8 {
        let mut changed = false;
        for &bid in order.iter().rev() {
            let mut live_out: u16 = 0;
            for &succ in &func.blocks[bid].successors {
                if let Some(&li) = live_in.get(succ) {
                    live_out |= li;
                }
            }
            let new_li = use_before_def[bid] | (live_out & !def_or_call[bid]);
            if new_li != live_in[bid] {
                live_in[bid] = new_li;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    // Track whether a prior call ran, whether slot 0 was overwritten, and whether slot 0 was tested.
    let mut had_prior_call_in: Vec<bool> = vec![false; n];
    let mut had_prior_call_out: Vec<bool> = vec![false; n];
    let mut slot0_overwritten_in: Vec<bool> = vec![false; n];
    let mut slot0_overwritten_out: Vec<bool> = vec![false; n];
    let mut slot0_tested_in: Vec<bool> = vec![false; n];
    let mut slot0_tested_out: Vec<bool> = vec![false; n];
    let is_slot0_test = |insn: &ZirInsn| -> bool {
        matches!(
            insn.op,
            Op::Eq
                | Op::Ne
                | Op::SLt
                | Op::SLe
                | Op::ULt
                | Op::ULe
                | Op::And
                | Op::CBranch
                | Op::X86Flags(_)
                | Op::Arm64Flags(_)
        ) && insn.inputs.iter().any(|v| reg_slot(v) == Some(0))
    };

    // RPO forward dataflow tracking locally-written ABI argument registers (bitmask `u16`).
    let mut mask_in: Vec<Option<u16>> = vec![None; n];
    let mut mask_out: Vec<Option<u16>> = vec![None; n];
    mask_in[func.entry] = Some(0);

    for _ in 0..8 {
        let mut changed = false;
        for &bid in &order {
            let incoming = if bid == func.entry {
                Some(0)
            } else {
                let mut acc: Option<u16> = None;
                for &p in &func.blocks[bid].predecessors {
                    if let Some(m) = mask_out.get(p).copied().flatten() {
                        let edge_mask = if func.blocks[p].successors.len() >= 2 {
                            let mut sibling_live: u16 = 0;
                            for &other in &func.blocks[p].successors {
                                if other != bid
                                    && let Some(&li) = live_in.get(other)
                                {
                                    sibling_live |= li;
                                }
                            }
                            m & !sibling_live
                        } else {
                            m
                        };
                        acc = Some(match acc {
                            None => edge_mask,
                            Some(cur) => cur & edge_mask,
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
            let mut local_written: u16 = 0;
            let mut prior_call = if bid == func.entry {
                false
            } else {
                func.blocks[bid]
                    .predecessors
                    .iter()
                    .any(|&p| had_prior_call_out.get(p).copied().unwrap_or(false))
            };
            let mut s0_over = if bid == func.entry {
                false
            } else {
                func.blocks[bid]
                    .predecessors
                    .iter()
                    .any(|&p| slot0_overwritten_out.get(p).copied().unwrap_or(false))
            };
            let mut s0_test = if bid == func.entry {
                false
            } else {
                func.blocks[bid]
                    .predecessors
                    .iter()
                    .any(|&p| slot0_tested_out.get(p).copied().unwrap_or(false))
            };
            if prior_call != had_prior_call_in[bid] {
                had_prior_call_in[bid] = prior_call;
                changed = true;
            }
            if s0_over != slot0_overwritten_in[bid] {
                slot0_overwritten_in[bid] = s0_over;
                changed = true;
            }
            if s0_test != slot0_tested_in[bid] {
                slot0_tested_in[bid] = s0_test;
                changed = true;
            }
            for insn in &func.blocks[bid].insns {
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    // Calls clobber caller-saved argument registers.
                    cur = 0;
                    local_written = 0;
                    prior_call = true;
                    s0_over = true;
                } else {
                    if !s0_over && is_slot0_test(insn) {
                        s0_test = true;
                    }
                    if let Some(out) = &insn.output
                        && let Some(slot_dst) = reg_slot(out)
                    {
                        if matches!(insn.op, Op::Copy | Op::ZExt | Op::SExt | Op::Trunc)
                            && let [src] = insn.inputs.as_slice()
                            && let Some(slot_src) = reg_slot(src)
                            && slot_src > slot_dst
                            && (local_written & (1u16 << slot_src)) == 0
                        {
                            cur &= !(1u16 << slot_src);
                        }
                        cur |= 1u16 << slot_dst;
                        local_written |= 1u16 << slot_dst;
                        if slot_dst == 0 {
                            s0_over = true;
                        }
                    }
                }
            }
            if mask_out[bid] != Some(cur) {
                mask_out[bid] = Some(cur);
                changed = true;
            }
            if prior_call != had_prior_call_out[bid] {
                had_prior_call_out[bid] = prior_call;
                changed = true;
            }
            if s0_over != slot0_overwritten_out[bid] {
                slot0_overwritten_out[bid] = s0_over;
                changed = true;
            }
            if s0_test != slot0_tested_out[bid] {
                slot0_tested_out[bid] = s0_test;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    let mut vtable_slot_max_arity: BTreeMap<u64, usize> = BTreeMap::new();
    let resolve_vtable_slot = |block: &ZirBlock, call_idx: usize| -> Option<u64> {
        let mut target = block.insns[call_idx].inputs.first()?.clone();
        let mut steps = 0usize;
        for prev in block.insns[..call_idx].iter().rev() {
            if steps >= 12 {
                break;
            }
            if let Some(out) = &prev.output
                && out.space == target.space
                && out.offset == target.offset
                && (out.space != Space::Register || out.name == target.name)
            {
                steps += 1;
                match prev.op {
                    Op::Copy | Op::ZExt | Op::SExt => {
                        target = prev.inputs.first()?.clone();
                    }
                    Op::Load => {
                        let ptr = prev.inputs.first()?;
                        if ptr.space == Space::Constant {
                            return None;
                        }
                        target = ptr.clone();
                        for p2 in block.insns[..call_idx].iter().rev() {
                            if let Some(o2) = &p2.output
                                && o2.space == target.space
                                && o2.offset == target.offset
                                && (o2.space != Space::Register || o2.name == target.name)
                            {
                                return match p2.op {
                                    Op::Add if p2.inputs.len() >= 2 => {
                                        if p2.inputs[1].space == Space::Constant {
                                            Some(p2.inputs[1].offset)
                                        } else if p2.inputs[0].space == Space::Constant {
                                            Some(p2.inputs[0].offset)
                                        } else {
                                            None
                                        }
                                    }
                                    Op::Sub
                                        if p2.inputs.len() >= 2
                                            && p2.inputs[1].space == Space::Constant =>
                                    {
                                        Some(0u64.wrapping_sub(p2.inputs[1].offset))
                                    }
                                    Op::Copy | Op::ZExt | Op::SExt => {
                                        if p2.inputs.first()?.space == Space::Register {
                                            Some(0)
                                        } else {
                                            None
                                        }
                                    }
                                    _ => None,
                                };
                            }
                        }
                        return Some(0);
                    }
                    _ => return None,
                }
            }
        }
        None
    };
    let mut vtable_slots_by_call: BTreeMap<(usize, usize), u64> = BTreeMap::new();
    for (bid, block) in func.blocks.iter().enumerate() {
        let mut cur = mask_in[bid].unwrap_or(0);
        for (idx, insn) in block.insns.iter().enumerate() {
            if insn.op == Op::CallInd {
                if let Some(slot_off) = resolve_vtable_slot(block, idx) {
                    vtable_slots_by_call.insert((bid, idx), slot_off);
                    let written_count = (0..max_tracked.min(4))
                        .take_while(|&i| (cur & (1u16 << i)) != 0)
                        .count();
                    if written_count > 0 {
                        let entry = vtable_slot_max_arity.entry(slot_off).or_insert(0);
                        if written_count > *entry {
                            *entry = written_count;
                        }
                    }
                }
                cur = 0;
            } else if insn.op == Op::Call {
                cur = 0;
            } else if let Some(out) = &insn.output
                && let Some(slot_dst) = reg_slot(out)
            {
                cur |= 1u16 << slot_dst;
            }
        }
    }

    let mut temporary_ids = if vararg_targets.is_empty() {
        BTreeSet::new()
    } else {
        func.blocks
            .iter()
            .flat_map(|block| &block.insns)
            .flat_map(|insn| insn.inputs.iter().chain(insn.output.iter()))
            .filter(|value| value.space == Space::Temp)
            .map(|value| value.offset)
            .collect()
    };
    let mut next_capture = u64::MAX;
    for (bid, block) in func.blocks.iter_mut().enumerate() {
        let mut cur = mask_in[bid].unwrap_or(0);
        let mut local_written: u16 = 0;
        let mut local_read_non_call: u16 = 0;
        let mut prior_call = had_prior_call_in[bid];
        let mut s0_over = slot0_overwritten_in[bid];
        let mut s0_test = slot0_tested_in[bid];
        let mut s0_saved_stack: Vec<u64> = Vec::new();
        let mut s0_saved_regs: Vec<String> = Vec::new();
        let insn_len = block.insns.len();
        for idx in 0..insn_len {
            let op = block.insns[idx].op;
            if !matches!(op, Op::Call | Op::CallInd) {
                for inp in &block.insns[idx].inputs {
                    if let Some(slot) = reg_slot(inp)
                        && (local_written & (1u16 << slot)) == 0
                    {
                        local_read_non_call |= 1u16 << slot;
                    }
                }
            }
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
                    let is_vararg_callee =
                        target_addr.is_some_and(|addr| vararg_targets.contains(&addr));
                    let mut arg_count = match arity {
                        Some(known) if written_only => (0..known.min(max_tracked))
                            .take_while(|&i| (cur & (1u16 << i)) != 0)
                            .count(),
                        Some(known) if !is_vararg_callee => known,
                        Some(known) => {
                            let trailing = (known..max_tracked.min(8))
                                .take_while(|&i| (cur & (1u16 << i)) != 0)
                                .count();
                            known + trailing
                        }
                        None => (0..max_tracked.min(6))
                            .take_while(|&i| (cur & (1u16 << i)) != 0)
                            .count(),
                    };
                    if arity.is_none() && !written_only && arg_count == 0 && !prior_call && !s0_over
                    {
                        let reloaded_after = (!s0_saved_stack.is_empty()
                            || !s0_saved_regs.is_empty())
                            && block.insns[idx + 1..]
                                .iter()
                                .take(12)
                                .take_while(|p| {
                                    !matches!(
                                        p.op,
                                        Op::Call
                                            | Op::CallInd
                                            | Op::Branch
                                            | Op::CBranch
                                            | Op::Return
                                    )
                                })
                                .any(|p| {
                                    p.output.as_ref().is_some_and(|o| reg_slot(o) == Some(0))
                                        && match (p.op, p.inputs.as_slice()) {
                                            (Op::Load, [ptr]) if ptr.space == Space::Stack => {
                                                s0_saved_stack.contains(&ptr.offset)
                                            }
                                            (Op::Copy, [src]) if src.space == Space::Register => {
                                                src.name.as_deref().is_some_and(|n| {
                                                    let c =
                                                        canonical_reg_name(func.architecture, n);
                                                    s0_saved_regs.iter().any(|r| r == &c)
                                                })
                                            }
                                            _ => false,
                                        }
                                });
                        if s0_test || reloaded_after {
                            arg_count = 1;
                        }
                    }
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
                        // Require contiguous stack slots so unrelated stack spills aren't swallowed
                        let (expected_start, stride) = if func.architecture == Architecture::Mips32
                        {
                            (16i64, 4i64)
                        } else {
                            (0i64, 8i64)
                        };
                        let mut expected = expected_start;
                        for (off, store_idx, val_var) in stack_args {
                            if off != expected {
                                break;
                            }
                            // Snapshot the stored value before later assignments overwrite its register.
                            while !temporary_ids.insert(next_capture) {
                                next_capture -= 1;
                            }
                            let captured = VarNode::temp(next_capture, val_var.size);
                            next_capture -= 1;
                            let store = &mut block.insns[store_idx];
                            store.op = Op::Copy;
                            store.output = Some(captured.clone());
                            store.inputs = vec![val_var];
                            store.note = None;
                            block.insns[idx].inputs.push(captured);
                            expected += stride;
                        }
                    }
                    cur = 0;
                    local_written = 0;
                    prior_call = true;
                    s0_over = true;
                }
                Op::CallInd => {
                    let mut arg_count = (0..max_tracked.min(4))
                        .take_while(|&i| (cur & (1u16 << i)) != 0)
                        .count();
                    if !prior_call
                        && arg_count > 0
                        && let Some(&voff) = vtable_slots_by_call.get(&(bid, idx))
                        && let Some(&sib_arity) = vtable_slot_max_arity.get(&voff)
                    {
                        let cap = sib_arity.min(max_tracked.min(4));
                        while arg_count < cap
                            && (local_written & (1u16 << arg_count)) == 0
                            && (local_read_non_call & (1u16 << arg_count)) == 0
                        {
                            arg_count += 1;
                        }
                    }
                    if block.insns[idx].inputs.len() == 1 && arg_count > 0 {
                        for reg in &canon_abi[..arg_count] {
                            block.insns[idx].inputs.push(VarNode::reg(reg.clone(), w));
                        }
                    }
                    cur = 0;
                    local_written = 0;
                    prior_call = true;
                    s0_over = true;
                }
                _ => {
                    let insn = &block.insns[idx];
                    if !s0_over && is_slot0_test(insn) {
                        s0_test = true;
                    }
                    if !s0_over && !prior_call {
                        if insn.op == Op::Store
                            && let [ptr, val] = insn.inputs.as_slice()
                            && ptr.space == Space::Stack
                            && reg_slot(val) == Some(0)
                            && !s0_saved_stack.contains(&ptr.offset)
                        {
                            s0_saved_stack.push(ptr.offset);
                        } else if insn.op == Op::Copy
                            && let [src] = insn.inputs.as_slice()
                            && reg_slot(src) == Some(0)
                            && let Some(out) = &insn.output
                            && out.space == Space::Register
                            && let Some(on) = out.name.as_deref()
                        {
                            let c = canonical_reg_name(func.architecture, on);
                            if !s0_saved_regs.iter().any(|r| r == &c) {
                                s0_saved_regs.push(c);
                            }
                        }
                    }
                    if let Some(out) = &insn.output
                        && let Some(slot_dst) = reg_slot(out)
                    {
                        if matches!(insn.op, Op::Copy | Op::ZExt | Op::SExt | Op::Trunc)
                            && let [src] = insn.inputs.as_slice()
                            && let Some(slot_src) = reg_slot(src)
                            && slot_src > slot_dst
                            && (local_written & (1u16 << slot_src)) == 0
                        {
                            cur &= !(1u16 << slot_src);
                        }
                        cur |= 1u16 << slot_dst;
                        local_written |= 1u16 << slot_dst;
                        if slot_dst == 0 {
                            s0_over = true;
                        }
                    }
                }
            }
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

use insns::lift_instruction;
pub use operands::return_reg;
use operands::*;
pub(crate) use operands::{canonical_reg_name, word_bytes};
use sleigh_bridge::*;
