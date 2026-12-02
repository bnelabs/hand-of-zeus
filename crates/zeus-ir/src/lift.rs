mod arm64_flags;
mod ext;
mod thumb_vfp;
mod vector;
mod x86_flags;

use crate::frame::{Frame, NativeBlock, intel_base, registers};
use crate::ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use crate::ssa::compute_rpo;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::decode::{
    Flow, Instruction, immediate, signed_immediate as signed_imm, split_operands,
};
use zeus_arch::x86::operand_width;
use zeus_core::arch::Architecture;

#[derive(Clone)]
struct CmpState {
    lhs: VarNode,
    rhs: VarNode,
    is_fp: bool,
}

impl CmpState {
    fn int(lhs: VarNode, rhs: VarNode) -> Self {
        Self {
            lhs,
            rhs,
            is_fp: false,
        }
    }

    fn fp(lhs: VarNode, rhs: VarNode) -> Self {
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

/// Carry the frame at a protected instruction into an exceptional entry.
/// The normal CFG is unchanged here. The lifter's caller adds typed edges.
pub fn lift_blocks_with_frame_transfers(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    frame_transfers: &[(u64, u64)],
) -> ZirFunction {
    lift_blocks_internal(name, architecture, raw_blocks, frame_transfers, None)
}

/// Lift blocks using a custom compiled `SleighEngine` (for declarative ISA tests and plugins).
pub fn lift_blocks_with_sleigh(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    engine: &zeus_sleigh::SleighEngine,
) -> ZirFunction {
    lift_blocks_internal(name, architecture, raw_blocks, &[], Some(engine))
}

fn lift_blocks_internal(
    name: impl Into<String>,
    architecture: Architecture,
    raw_blocks: &[NativeBlock<'_>],
    frame_transfers: &[(u64, u64)],
    sleigh_engine: Option<&zeus_sleigh::SleighEngine>,
) -> ZirFunction {
    let frames = Frame::with_transfers(architecture, raw_blocks, frame_transfers);
    let mut blocks: Vec<ZirBlock> = Vec::with_capacity(raw_blocks.len());
    let x86 = matches!(architecture, Architecture::X86 | Architecture::X86_64);
    let thumb_flags = architecture == Architecture::Thumb
        && raw_blocks
            .iter()
            .any(|(_, rows, _)| rows.iter().any(thumb_vfp::writes_apsr));
    let mut native_ops = Vec::new();
    for (id, ((start_address, insns, successors), mut frame)) in
        raw_blocks.iter().zip(frames).enumerate()
    {
        let mut lifted = Vec::with_capacity(insns.len());
        let mut last_cmp: Option<CmpState> = None;
        let mut it_queue: VecDeque<VarNode> = VecDeque::new();
        let mut index = 0;
        while index < insns.len() {
            let insn = &insns[index];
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
                    let mut seq = 48u64;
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
                    if let Some((base, _)) = ext::parse_arm_cond_suffix(&stripped) {
                        effective_insn.mnemonic = base.to_string();
                    }
                    lift_instruction(
                        architecture,
                        &effective_insn,
                        &mut it_cmp,
                        thumb_flags
                            && (insn.size > 2
                                || matches!(
                                    effective_insn.mnemonic.as_str(),
                                    "cmp" | "cmn" | "tst"
                                )),
                        frame,
                        &mut inner,
                    );
                    let mut seq = 48u64;
                    ext::emit_thumb_predicated(insn.address, it_cond, inner, &mut seq, &mut lifted);
                    frame = frame.after(architecture, insn);
                    index += 1;
                    continue;
                }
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
            frame = frame.after(architecture, insn);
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

    ZirFunction {
        name: name.into(),
        architecture,
        entry: 0,
        blocks,
        is_ssa: false,
    }
}

fn parse_sleigh_marker(note: Option<&str>, prefix: &str) -> Option<u64> {
    note?.strip_prefix(prefix)?.parse::<u64>().ok()
}

fn split_sleigh_local_blocks(blocks: &mut Vec<ZirBlock>) {
    let orig_len = blocks.len();
    let mut orig_succs = Vec::with_capacity(orig_len);
    let mut block_chunks: Vec<Vec<usize>> = vec![Vec::new(); orig_len];
    let mut label_map: BTreeMap<u64, (usize, u64)> = BTreeMap::new();
    let mut synth_idx = 1u64;

    for orig_id in 0..orig_len {
        let succs = std::mem::take(&mut blocks[orig_id].successors);
        orig_succs.push(succs);
        let insns = std::mem::take(&mut blocks[orig_id].insns);
        let orig_start = blocks[orig_id].start_address;

        let mut chunks: Vec<(Option<u64>, Vec<ZirInsn>)> = vec![(None, Vec::new())];
        for insn in insns {
            let note = insn.note.as_deref();
            if let Some(key) = parse_sleigh_marker(note, "__sleigh_label:") {
                let cur = chunks.last_mut().expect("non-empty chunks");
                if cur.0.is_none() && cur.1.is_empty() {
                    cur.0 = Some(key);
                } else {
                    chunks.push((Some(key), Vec::new()));
                }
            } else if parse_sleigh_marker(note, "__sleigh_lbr:").is_some()
                || parse_sleigh_marker(note, "__sleigh_lcbr:").is_some()
            {
                chunks.last_mut().expect("non-empty chunks").1.push(insn);
                chunks.push((None, Vec::new()));
            } else {
                chunks.last_mut().expect("non-empty chunks").1.push(insn);
            }
        }
        if chunks.len() > 1
            && chunks
                .last()
                .is_some_and(|(lbl, v)| lbl.is_none() && v.is_empty())
        {
            chunks.pop();
        }

        for (pos, (lbl, mut chunk_insns)) in chunks.into_iter().enumerate() {
            let (bid, start_addr) = if pos == 0 {
                blocks[orig_id].insns = chunk_insns;
                (orig_id, orig_start)
            } else {
                let start_addr = 0xFFFF_8000_0000_0000u64 | synth_idx;
                synth_idx += 1;
                if chunk_insns.is_empty() {
                    chunk_insns.push(ZirInsn {
                        address: orig_start,
                        op: Op::Nop,
                        output: None,
                        inputs: Vec::new(),
                        note: None,
                    });
                }
                let new_id = blocks.len();
                blocks.push(ZirBlock {
                    id: new_id,
                    start_address: start_addr,
                    insns: chunk_insns,
                    predecessors: Vec::new(),
                    successors: Vec::new(),
                });
                (new_id, start_addr)
            };
            if let Some(key) = lbl {
                label_map.insert(key, (bid, start_addr));
            }
            block_chunks[orig_id].push(bid);
        }
    }

    for (orig_id, chunk_ids) in block_chunks.iter().enumerate() {
        let mut consumed_targets = Vec::new();
        for (pos, &bid) in chunk_ids.iter().enumerate() {
            let next_bid = chunk_ids.get(pos + 1).copied();
            let mut new_succs = Vec::new();
            let remaining_orig = || -> Vec<usize> {
                let filtered: Vec<usize> = orig_succs[orig_id]
                    .iter()
                    .copied()
                    .filter(|s| !consumed_targets.contains(s))
                    .collect();
                if filtered.is_empty() {
                    orig_succs[orig_id].clone()
                } else {
                    filtered
                }
            };
            if let Some(last) = blocks[bid].insns.last_mut() {
                if let Some(key) = parse_sleigh_marker(last.note.as_deref(), "__sleigh_lbr:") {
                    last.note = None;
                    if let Some(&(t_bid, t_addr)) = label_map.get(&key) {
                        last.inputs = vec![VarNode::constant(t_addr, 8)];
                        new_succs.push(t_bid);
                    }
                } else if let Some(key) =
                    parse_sleigh_marker(last.note.as_deref(), "__sleigh_lcbr:")
                {
                    last.note = None;
                    if let Some(nb) = next_bid {
                        new_succs.push(nb);
                    } else {
                        new_succs.extend(remaining_orig());
                    }
                    if let Some(&(t_bid, t_addr)) = label_map.get(&key) {
                        if last.inputs.len() >= 2 {
                            last.inputs[1] = VarNode::constant(t_addr, 8);
                        }
                        if !new_succs.contains(&t_bid) {
                            new_succs.push(t_bid);
                        }
                    }
                } else if last.op == Op::Branch && last.note.is_none() {
                    let target_addr = last.inputs.first().map(|v| v.offset);
                    if let Some(addr) = target_addr
                        && let Some(&t_bid) = orig_succs[orig_id]
                            .iter()
                            .find(|&&s| blocks[s].start_address == addr)
                    {
                        consumed_targets.push(t_bid);
                        new_succs.push(t_bid);
                    } else if let Some(addr) = target_addr
                        && let Some(t_bid) = blocks.iter().position(|b| b.start_address == addr)
                    {
                        consumed_targets.push(t_bid);
                        new_succs.push(t_bid);
                    } else {
                        new_succs.extend(orig_succs[orig_id].iter().copied());
                    }
                } else if let Some(nb) = next_bid {
                    new_succs.push(nb);
                } else {
                    new_succs.extend(remaining_orig());
                }
            } else if let Some(nb) = next_bid {
                new_succs.push(nb);
            } else {
                new_succs.extend(remaining_orig());
            }
            blocks[bid].successors = new_succs;
        }
    }
}

/// Attach ABI call-argument registers onto `Op::Call` / `Op::CallInd` instructions before SSA/DCE
/// so dead-code elimination preserves argument preparation and decompilation renders accurate arguments.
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
    let max_tracked = abi_regs.len().min(8);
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

    // RPO forward dataflow tracking locally-written ABI argument registers (bitmask `u16`).
    let n = func.blocks.len();
    let order = compute_rpo(func);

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
                        acc = Some(match acc {
                            None => m,
                            Some(cur) => cur & m,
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
            for insn in &func.blocks[bid].insns {
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    // Calls clobber caller-saved argument registers.
                    cur = 0;
                } else if let Some(out) = &insn.output
                    && let Some(slot) = reg_slot(out)
                {
                    cur |= 1u16 << slot;
                }
            }
            if mask_out[bid] != Some(cur) {
                mask_out[bid] = Some(cur);
                changed = true;
            }
        }
        if !changed {
            break;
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
        let insn_len = block.insns.len();
        for idx in 0..insn_len {
            let op = block.insns[idx].op;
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
                    let arg_count = match arity {
                        Some(known) => known,
                        None => (0..max_tracked.min(6))
                            .take_while(|&i| (cur & (1u16 << i)) != 0)
                            .count(),
                    };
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
                        // Require contiguous 8-byte slots starting at sp+0 so unrelated stack spills aren't swallowed
                        let mut expected = 0i64;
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
                            expected += 8;
                        }
                    }
                    cur = 0;
                }
                Op::CallInd => {
                    let arg_count = (0..max_tracked.min(4))
                        .take_while(|&i| (cur & (1u16 << i)) != 0)
                        .count();
                    if block.insns[idx].inputs.len() == 1 && arg_count > 0 {
                        for reg in &canon_abi[..arg_count] {
                            block.insns[idx].inputs.push(VarNode::reg(reg.clone(), w));
                        }
                    }
                    cur = 0;
                }
                _ => {
                    if let Some(out) = &block.insns[idx].output
                        && let Some(slot) = reg_slot(out)
                    {
                        cur |= 1u16 << slot;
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
        Architecture::Mips32 | Architecture::Mips64 => VarNode::reg("$v0", w),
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
        Architecture::Sparc32 | Architecture::Sparc64 => VarNode::reg("o0", w),
        Architecture::S390x => VarNode::reg("r2", 8),
        Architecture::Hexagon => VarNode::reg("r0", 4),
        Architecture::Ebpf => VarNode::reg("r0", 8),
        Architecture::Wasm => VarNode::reg("r0", 4),
        Architecture::Other(_) => VarNode::reg("ret", w),
    }
}

fn sp_reg(arch: Architecture) -> VarNode {
    let w = word_bytes(arch);
    match arch {
        Architecture::X86 => VarNode::reg("esp", 4),
        Architecture::X86_64 => VarNode::reg("rsp", 8),
        Architecture::Mips32 | Architecture::Mips64 => VarNode::reg("$sp", w),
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
        Architecture::Sparc32 | Architecture::Sparc64 => VarNode::reg("o6", w),
        Architecture::Hexagon => VarNode::reg("r29", 4),
        Architecture::Ebpf => VarNode::reg("r10", 8),
        _ => VarNode::reg("sp", w),
    }
}

fn next_temp(addr: u64, seq: &mut u64, size: u16) -> VarNode {
    debug_assert!(*seq < 64);
    let id = (addr << 6).wrapping_add(*seq);
    *seq += 1;
    VarNode::temp(id, size)
}

fn parse_atom(arch: Architecture, text: &str) -> VarNode {
    let trimmed = text.trim();
    let w = word_bytes(arch);
    if trimmed == "wzr" {
        return VarNode::constant(0, 4);
    }
    if matches!(trimmed, "xzr" | "zero" | "$zero") {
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

fn parse_fp_atom(arch: Architecture, text: &str, fp_bytes: u16) -> VarNode {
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
        _ => lower,
    }
}

fn arm64_register_bytes(reg: &str) -> Option<u16> {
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

fn parse_lsl_shift(tokens: &[&str]) -> Option<u32> {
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

fn is_arm_shift_token(tok: &str) -> bool {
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

fn emit_address_calc(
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
fn mem_expr_ir(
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

fn mem_operand_bytes(op: &str, default_w: u16) -> u16 {
    operand_width(op).map_or(default_w, |bits| bits / 8)
}

#[allow(clippy::too_many_arguments)]
fn eval_operand(
    arch: Architecture,
    addr: u64,
    seq: &mut u64,
    op_str: &str,
    data_target: Option<u64>,
    default_size: u16,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) -> VarNode {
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

fn emit_writeback(addr: u64, base: VarNode, delta: i64, w: u16, out: &mut Vec<ZirInsn>) {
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

fn emit_post_index(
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

fn emit_load(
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

fn mem_slot_with_offset(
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

fn lift_native_with_delay_slot(
    arch: Architecture,
    insn: &Instruction,
    slot: &Instruction,
    last_cmp: &mut Option<CmpState>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    let mnem = insn.mnemonic.trim_end_matches(".w");
    let ops = split_operands(&insn.operands);
    let addr = insn.address;
    let w = word_bytes(arch);
    match insn.flow {
        Flow::Conditional => {
            let cond_var = VarNode::temp((addr << 6).wrapping_add(63), 1);
            let (cmp_op, lhs, rhs, cmp_note) =
                derive_branch_condition(arch, mnem, &ops, last_cmp.as_ref());
            out.push(ZirInsn {
                address: addr,
                op: cmp_op,
                output: Some(cond_var.clone()),
                inputs: vec![lhs, rhs],
                note: cmp_note,
            });
            let is_mips_likely = matches!(arch, Architecture::Mips32 | Architecture::Mips64)
                && matches!(
                    mnem,
                    "beql" | "bnel" | "blezl" | "bgtzl" | "bltzl" | "bgezl"
                );
            let target_node = VarNode::constant(insn.target.unwrap_or(addr), w);
            if is_mips_likely {
                let not_cond = VarNode::temp((addr << 6).wrapping_add(62), 1);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Eq,
                    output: Some(not_cond.clone()),
                    inputs: vec![cond_var, VarNode::constant(0, 1)],
                    note: None,
                });
                let key = (addr << 16) ^ 0x4D11;
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![not_cond, VarNode::constant(key, 8)],
                    note: Some(format!("__sleigh_lcbr:{key}")),
                });
                lift_instruction(arch, slot, last_cmp, false, frame, out);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![target_node],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Nop,
                    output: None,
                    inputs: Vec::new(),
                    note: Some(format!("__sleigh_label:{key}")),
                });
            } else {
                lift_instruction(arch, slot, last_cmp, false, frame, out);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CBranch,
                    output: None,
                    inputs: vec![cond_var, target_node],
                    note: None,
                });
            }
        }
        Flow::Call | Flow::Jump => {
            let mut pre_seq = 60u64;
            let saved_indirect = if insn.target.is_none() {
                let target_op = if insn.flow == Flow::Call && ops.len() >= 2 {
                    ops.last().copied()
                } else {
                    ops.first().copied()
                };
                let raw_target = target_op
                    .map(|op| {
                        eval_operand(
                            arch,
                            addr,
                            &mut pre_seq,
                            op,
                            insn.data_target,
                            w,
                            frame,
                            out,
                        )
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
                if raw_target.space == Space::Register {
                    let saved = next_temp(addr, &mut pre_seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(saved.clone()),
                        inputs: vec![raw_target],
                        note: Some("delay_slot_target".into()),
                    });
                    Some(saved)
                } else {
                    Some(raw_target)
                }
            } else {
                None
            };
            if insn.flow == Flow::Call
                && matches!(arch, Architecture::Mips32 | Architecture::Mips64)
            {
                let link_reg = if mnem == "jalr" && ops.len() >= 2 {
                    parse_atom(arch, ops[0])
                } else {
                    VarNode::reg("$ra", w)
                };
                let ret_pc = addr
                    .wrapping_add(u64::from(insn.size))
                    .wrapping_add(u64::from(slot.size));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(link_reg),
                    inputs: vec![VarNode::constant(ret_pc, w)],
                    note: None,
                });
            }
            lift_instruction(arch, slot, last_cmp, false, frame, out);
            match (insn.flow, insn.target, saved_indirect) {
                (Flow::Call, Some(target), _) => out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: Some(return_reg(arch)),
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                }),
                (Flow::Call, None, Some(target_var)) => out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                }),
                (Flow::Jump, Some(target), _) => out.push(ZirInsn {
                    address: addr,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                }),
                (Flow::Jump, None, Some(target_var)) => out.push(ZirInsn {
                    address: addr,
                    op: Op::BranchInd,
                    output: None,
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                }),
                _ => {}
            }
        }
        Flow::Return => {
            lift_instruction(arch, slot, last_cmp, false, frame, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Return,
                output: None,
                inputs: vec![return_reg(arch)],
                note: None,
            });
        }
        Flow::Linear => {
            lift_instruction(arch, insn, last_cmp, false, frame, out);
            lift_instruction(arch, slot, last_cmp, false, frame.after(arch, insn), out);
        }
    }
}

fn lift_instruction(
    arch: Architecture,
    insn: &Instruction,
    last_cmp: &mut Option<CmpState>,
    thumb_flags: bool,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    let mnem = insn.mnemonic.trim_end_matches(".w");
    let ops = split_operands(&insn.operands);
    let addr = insn.address;
    let w = word_bytes(arch);
    let mut seq = 0u64;

    match insn.flow {
        Flow::Return => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Return,
                output: None,
                inputs: vec![return_reg(arch)],
                note: None,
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
                let imm = ops
                    .first()
                    .and_then(|o| zeus_arch::decode::immediate(o))
                    .unwrap_or(0);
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
                let note = if arch == Architecture::X86_64 {
                    frame
                        .relative_offset(arch, "rsp", 0)
                        .map(|offset| format!("call_sp:{offset}"))
                } else {
                    None
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: Some(return_reg(arch)),
                    inputs: vec![VarNode::constant(target, w)],
                    note,
                });
            } else {
                let target_var = ops
                    .first()
                    .map(|op| {
                        eval_operand(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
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
                let target_var = ops
                    .first()
                    .map(|op| {
                        eval_operand(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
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
                mnem.strip_prefix("b.")
                    .and_then(|suffix| arm64_flags::condition(suffix, addr, &mut seq, out))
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
                    if matches!(mnem, "tbz" | "tbnz") && ops.len() >= 2 {
                        let reg = parse_atom(arch, ops[0]);
                        let bit = immediate(ops[1]).unwrap_or(0).min(63);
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
                    } else {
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

    if arch == Architecture::Arm64 && arm64_flags::lift_writer(mnem, &ops, addr, &mut seq, out) {
        return;
    }
    if arch == Architecture::Thumb && thumb_vfp::lift(insn, &ops, &mut seq, out) {
        return;
    }
    if thumb_flags {
        thumb_vfp::core_flags(insn, mnem, &ops, &mut seq, out);
    }
    if arch == Architecture::Arm64
        && let Some(supported) = vector::arm(insn, &ops, frame, &mut seq, out)
    {
        if !supported {
            out.push(unimplemented(insn));
        }
        return;
    }
    if matches!(arch, Architecture::X86 | Architecture::X86_64)
        && (x86_flags::lift_writer(arch, insn, &ops, frame, &mut seq, out)
            || vector::x86(arch, insn, &ops, frame, &mut seq, out))
    {
        return;
    }

    match mnem {
        "ud2" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86InvalidOpcode,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "udf" if arch == Architecture::Arm64 => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86InvalidOpcode,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "int3" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "brk" if arch == Architecture::Arm64 => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "int"
            if matches!(arch, Architecture::X86 | Architecture::X86_64)
                && matches!(ops.as_slice(), ["3"] | ["0x3"]) =>
        {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Breakpoint,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "rdtsc" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some("pcodeop:x86_rdtsc".into()),
            });
        }
        "rdtscp" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some("pcodeop:x86_rdtscp".into()),
            });
        }
        "cpuid" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some("pcodeop:x86_cpuid".into()),
            });
        }
        "pushfq" | "pushfd" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            let sz = if mnem == "pushfq" { 8 } else { 4 };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![VarNode::constant(sz, 4)],
                note: Some("pcodeop:x86_pushf".into()),
            });
        }
        "popfq" | "popfd" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            let sz = if mnem == "popfq" { 8 } else { 4 };
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![VarNode::constant(sz, 4)],
                note: Some("pcodeop:x86_popf".into()),
            });
        }
        "syscall" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            *last_cmp = None;
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![],
                note: Some("pcodeop:x86_syscall".into()),
            });
        }
        "svc" if arch == Architecture::Arm64 => {
            *last_cmp = None;
            let imm = ops
                .first()
                .and_then(|o| zeus_arch::decode::immediate(o))
                .unwrap_or(0);
            out.push(ZirInsn {
                address: addr,
                op: Op::CallOther,
                output: None,
                inputs: vec![VarNode::constant(imm, 4)],
                note: Some("pcodeop:arm64_svc".into()),
            });
        }
        "mrs" if arch == Architecture::Arm64 && ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let sys = ops[1].trim().to_ascii_lowercase();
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
            } else {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::reg(format!("sysreg_{sys}"), 8)],
                    note: None,
                });
            }
        }
        "nop" | "nopw" | "nopl" | "nopq" | "endbr64" | "endbr32" | "bti" | "hint" | "pacibsp"
        | "paciasp" | "paciza" | "pacizb" | "paciaz" | "pacibz" | "pacia" | "pacib"
        | "pacia1716" | "pacib1716" | "pacda" | "pacdb" | "autibsp" | "autiasp" | "autiza"
        | "autizb" | "autiaz" | "autibz" | "autia" | "autib" | "autia1716" | "autib1716"
        | "autda" | "autdb" | "xpaci" | "xpacd" => {
            out.push(ZirInsn {
                address: addr,
                op: Op::Nop,
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "cmp" | "cmn" | "fcmp" | "fcmpe" | "ucomiss" | "ucomisd" | "comiss" | "comisd" | "ccmp"
        | "ccmn"
            if ops.len() >= 2 =>
        {
            if matches!(
                mnem,
                "fcmp" | "fcmpe" | "ucomiss" | "ucomisd" | "comiss" | "comisd"
            ) {
                let first_atom = parse_atom(arch, ops[0]);
                let fp_bytes = if matches!(mnem, "ucomiss" | "comiss") {
                    4
                } else if matches!(mnem, "ucomisd" | "comisd") {
                    8
                } else {
                    first_atom.size.max(4)
                };
                let l = parse_fp_atom(arch, ops[0], fp_bytes);
                let r = parse_fp_atom(arch, ops[1], fp_bytes);
                *last_cmp = Some(CmpState::fp(l, r));
            } else {
                let (l, r) = if matches!(mnem, "cmn" | "ccmn") {
                    let neg = next_temp(addr, &mut seq, w);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Neg,
                        output: Some(neg.clone()),
                        inputs: vec![parse_atom(arch, ops[1])],
                        note: None,
                    });
                    (parse_atom(arch, ops[0]), neg)
                } else {
                    (
                        eval_operand(
                            arch,
                            addr,
                            &mut seq,
                            ops[0],
                            insn.data_target,
                            w,
                            frame,
                            out,
                        ),
                        eval_operand(
                            arch,
                            addr,
                            &mut seq,
                            ops[1],
                            insn.data_target,
                            w,
                            frame,
                            out,
                        ),
                    )
                };
                *last_cmp = Some(CmpState::int(l, r));
            }
        }
        "test" | "tst" if ops.len() >= 2 => {
            let l = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[0],
                insn.data_target,
                w,
                frame,
                out,
            );
            let r = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[1],
                insn.data_target,
                w,
                frame,
                out,
            );
            if l == r {
                *last_cmp = Some(CmpState::int(l, VarNode::constant(0, w)));
            } else {
                let tmp = next_temp(addr, &mut seq, l.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(tmp.clone()),
                    inputs: vec![l, r],
                    note: None,
                });
                *last_cmp = Some(CmpState::int(tmp, VarNode::constant(0, w)));
            }
        }
        "fmov" if arch == Architecture::Arm64 && ops.len() == 2 && ops[1].starts_with('#') => {
            let dst = parse_atom(arch, ops[0]);
            let value = ops[1]
                .trim_start_matches('#')
                .parse::<f64>()
                .ok()
                .and_then(|value| match dst.size {
                    4 => Some(u64::from((value as f32).to_bits())),
                    8 => Some(value.to_bits()),
                    _ => None,
                });
            if let Some(value) = value {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    inputs: vec![VarNode::constant(value, dst.size)],
                    output: Some(dst),
                    note: None,
                });
            } else {
                out.push(unimplemented(insn));
            }
        }
        "cld" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Direction(false),
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "std" if matches!(arch, Architecture::X86 | Architecture::X86_64) => {
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Direction(true),
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "rep" | "repe" | "repz" | "repne" | "repnz"
            if matches!(arch, Architecture::X86 | Architecture::X86_64)
                && parse_x86_string_op(
                    insn.operands
                        .split_whitespace()
                        .next()
                        .unwrap_or("")
                        .to_ascii_lowercase()
                        .as_str(),
                )
                .is_some() =>
        {
            let inner = insn
                .operands
                .split_whitespace()
                .next()
                .unwrap_or("")
                .to_ascii_lowercase();
            let (op, elem_bytes) = parse_x86_string_op(&inner).expect("checked is_some");
            let repeat = match mnem {
                "rep" => crate::X86Repeat::Rep,
                "repe" | "repz" => crate::X86Repeat::Repe,
                "repne" | "repnz" => crate::X86Repeat::Repne,
                _ => unreachable!(),
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::X86String {
                    op,
                    repeat,
                    elem_bytes,
                },
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        _ if matches!(arch, Architecture::X86 | Architecture::X86_64)
            && parse_x86_string_op(mnem).is_some()
            && (mnem != "movsd" || !insn.operands.to_ascii_lowercase().contains("xmm")) =>
        {
            let (op, elem_bytes) = parse_x86_string_op(mnem).expect("checked is_some");
            out.push(ZirInsn {
                address: addr,
                op: Op::X86String {
                    op,
                    repeat: crate::X86Repeat::None,
                    elem_bytes,
                },
                output: None,
                inputs: vec![],
                note: None,
            });
        }
        "movz" | "movn"
            if matches!(arch, Architecture::Mips32 | Architecture::Mips64) && ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let flag = parse_atom(arch, ops[2]);
            let cond = next_temp(addr, &mut seq, 1);
            out.push(ZirInsn {
                address: addr,
                op: if mnem == "movz" { Op::Eq } else { Op::Ne },
                output: Some(cond.clone()),
                inputs: vec![flag, VarNode::constant(0, w)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst.clone()),
                inputs: vec![cond, src, dst],
                note: None,
            });
        }
        "mult" | "multu" | "dmult" | "dmultu" if ops.len() >= 2 => {
            let lhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[0],
                insn.data_target,
                4,
                frame,
                out,
            );
            let rhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[1],
                insn.data_target,
                4,
                frame,
                out,
            );
            let ext_op = if mnem.ends_with('u') {
                Op::ZExt
            } else {
                Op::SExt
            };
            let l64 = next_temp(addr, &mut seq, 8);
            let r64 = next_temp(addr, &mut seq, 8);
            let prod = next_temp(addr, &mut seq, 8);
            let hi64 = next_temp(addr, &mut seq, 8);
            out.push(ZirInsn {
                address: addr,
                op: ext_op,
                output: Some(l64.clone()),
                inputs: vec![lhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: ext_op,
                output: Some(r64.clone()),
                inputs: vec![rhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(prod.clone()),
                inputs: vec![l64, r64],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(VarNode::reg("$lo", w)),
                inputs: vec![prod.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(hi64.clone()),
                inputs: vec![prod, VarNode::constant(32, 8)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Trunc,
                output: Some(VarNode::reg("$hi", w)),
                inputs: vec![hi64],
                note: None,
            });
        }
        "div" | "divu" | "ddiv" | "ddivu"
            if matches!(arch, Architecture::Mips32 | Architecture::Mips64) && ops.len() >= 2 =>
        {
            let lhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[0],
                insn.data_target,
                w,
                frame,
                out,
            );
            let rhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[1],
                insn.data_target,
                w,
                frame,
                out,
            );
            let (qop, rop) = if mnem.ends_with('u') {
                (Op::UDiv, Op::URem)
            } else {
                (Op::SDiv, Op::SRem)
            };
            out.push(ZirInsn {
                address: addr,
                op: qop,
                output: Some(VarNode::reg("$lo", w)),
                inputs: vec![lhs.clone(), rhs.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: rop,
                output: Some(VarNode::reg("$hi", w)),
                inputs: vec![lhs, rhs],
                note: None,
            });
        }
        "mfhi" | "mflo" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let src = VarNode::reg(if mnem == "mfhi" { "$hi" } else { "$lo" }, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "mthi" | "mtlo" if !ops.is_empty() => {
            let src = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[0],
                insn.data_target,
                w,
                frame,
                out,
            );
            let dst = VarNode::reg(if mnem == "mthi" { "$hi" } else { "$lo" }, w);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "rotr" | "rotrv" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let src = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[1],
                insn.data_target,
                4,
                frame,
                out,
            );
            let amt = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[2],
                insn.data_target,
                4,
                frame,
                out,
            );
            let m_amt = next_temp(addr, &mut seq, 4);
            let neg_amt = next_temp(addr, &mut seq, 4);
            let r_amt = next_temp(addr, &mut seq, 4);
            let lo = next_temp(addr, &mut seq, 4);
            let hi = next_temp(addr, &mut seq, 4);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(m_amt.clone()),
                inputs: vec![amt, VarNode::constant(31, 4)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(neg_amt.clone()),
                inputs: vec![VarNode::constant(32, 4), m_amt.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(r_amt.clone()),
                inputs: vec![neg_amt, VarNode::constant(31, 4)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::LShr,
                output: Some(lo.clone()),
                inputs: vec![src.clone(), m_amt],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Shl,
                output: Some(hi.clone()),
                inputs: vec![src, r_amt],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![lo, hi],
                note: None,
            });
        }
        "nor" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[1],
                insn.data_target,
                dst.size,
                frame,
                out,
            );
            let rhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[2],
                insn.data_target,
                dst.size,
                frame,
                out,
            );
            let or_t = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(or_t.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(dst),
                inputs: vec![or_t],
                note: None,
            });
        }
        "mov" | "movs" | "movz" | "movzx" | "movsx" | "movsxd" | "movw" | "movn" | "fmov"
        | "movaps" | "movups" | "movapd" | "movupd" | "movss" | "movsd" | "movd" | "movq"
        | "adr" | "adrp" | "auipc" | "lui"
            if ops.len() >= 2 =>
        {
            let dst = ops[0];
            let src = ops[1];
            if dst.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, &mut seq, dst, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let sp_arg_note = parse_sp_arg_offset(dst).map(|off| format!("sp_arg:{off}"));
                let mut value = parse_atom(arch, src);
                value.size = mem_operand_bytes(dst, value.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![addr_node, value],
                    note: sp_arg_note,
                });
            } else if src.contains('[') {
                let (addr_node, pre) =
                    mem_expr_ir(arch, addr, &mut seq, src, insn.data_target, frame, out);
                if let Some((base, delta)) = pre {
                    emit_writeback(addr, base, delta, w, out);
                }
                let dst = parse_atom(arch, dst);
                let bytes = mem_operand_bytes(src, dst.size);
                let signed = matches!(mnem, "movsx" | "movsxd");
                emit_load(addr, &mut seq, addr_node, dst, bytes, signed, out);
            } else {
                let dst_node = parse_atom(arch, dst);
                let mut rhs = if let Some(target) = insn.data_target {
                    VarNode::constant(target, w)
                } else {
                    parse_atom(arch, src)
                };
                if matches!(mnem, "movz" | "movn" | "lui")
                    && rhs.space == crate::ir::Space::Constant
                {
                    let shift = if mnem == "lui" {
                        if matches!(arch, Architecture::Mips32 | Architecture::Mips64) {
                            16
                        } else {
                            12
                        }
                    } else {
                        parse_lsl_shift(&ops[2..]).unwrap_or(0)
                    };
                    let shifted = rhs.offset.wrapping_shl(shift);
                    let raw = if mnem == "movn" { !shifted } else { shifted };
                    let masked = match dst_node.size {
                        1 => raw & 0xff,
                        2 => raw & 0xffff,
                        4 => raw & 0xffff_ffff,
                        8 if mnem == "lui" && arch == Architecture::Mips64 => {
                            i64::from(raw as i32) as u64
                        }
                        _ => raw,
                    };
                    rhs = VarNode::constant(masked, dst_node.size);
                } else if mnem == "mov" && rhs.space == Space::Constant {
                    rhs.size = dst_node.size;
                }
                let op = if matches!(mnem, "movsx" | "movsxd") {
                    Op::SExt
                } else if mnem == "movzx" {
                    Op::ZExt
                } else {
                    Op::Copy
                };
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(dst_node),
                    inputs: vec![rhs],
                    note: None,
                });
            }
        }
        "movk" | "movt" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let imm = immediate(ops[1]).unwrap_or(0);
            let shift = if mnem == "movt" {
                16
            } else {
                parse_lsl_shift(&ops[2..]).unwrap_or(0)
            };
            let clear_mask = !(0xffff_u64 << shift);
            let masked = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(masked.clone()),
                inputs: vec![dst.clone(), VarNode::constant(clear_mask, dst.size)],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![masked, VarNode::constant((imm & 0xffff) << shift, w)],
                note: None,
            });
        }
        "bx" | "bxj" => {
            if ops
                .first()
                .is_some_and(|op| op.trim().eq_ignore_ascii_case("lr"))
            {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Return,
                    output: None,
                    inputs: vec![return_reg(arch)],
                    note: None,
                });
            } else {
                let target_var = ops
                    .first()
                    .map(|op| {
                        eval_operand(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::BranchInd,
                    output: None,
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
        }
        "blx" => {
            if let Some(target) = insn.target {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Call,
                    output: Some(return_reg(arch)),
                    inputs: vec![VarNode::constant(target, w)],
                    note: None,
                });
            } else {
                let target_var = ops
                    .first()
                    .map(|op| {
                        eval_operand(arch, addr, &mut seq, op, insn.data_target, w, frame, out)
                    })
                    .unwrap_or_else(|| VarNode::reg("target", w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::CallInd,
                    output: Some(return_reg(arch)),
                    inputs: vec![target_var],
                    note: Some(insn.operands.clone()),
                });
            }
        }
        "lea" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let source = ops[1].find('[').map_or(ops[1], |start| &ops[1][start..]);
            let (addr_node, _) =
                mem_expr_ir(arch, addr, &mut seq, source, insn.data_target, frame, out);
            let note = (addr_node.space == Space::Stack).then(|| "addr_of".to_owned());
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(dst),
                inputs: vec![addr_node],
                note,
            });
        }
        "ldr" | "ldrb" | "ldrh" | "ldur" | "ldurb" | "ldurh" | "ldrsw" | "ldursw" | "ldrsb"
        | "ldursb" | "ldrsh" | "ldursh" | "ldar" | "ldarb" | "ldarh" | "ldxr" | "ldaxr" | "lw"
        | "ld" | "lwu" | "lh" | "lb" | "lbu" | "lhu" | "c.lw" | "c.ld"
            if ops.len() >= 2 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let (bytes, signed) = match mnem {
                "ldrb" | "ldurb" | "ldarb" | "lbu" => (1, false),
                "ldrsb" | "ldursb" | "lb" => (1, true),
                "ldrh" | "ldurh" | "ldarh" | "lhu" => (2, false),
                "ldrsh" | "ldursh" | "lh" => (2, true),
                "ldrsw" | "ldursw" | "lw" | "c.lw" => (4, true),
                "lwu" => (4, false),
                "c.ld" => (8, false),
                _ => (dst.size, false),
            };
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            emit_load(addr, &mut seq, addr_node, dst, bytes, signed, out);
            emit_post_index(arch, addr, ops[1], ops.get(2).copied(), out);
        }
        "str" | "strb" | "strh" | "stur" | "sturb" | "sturh" | "stlr" | "stlrb" | "stlrh"
        | "sw" | "sd" | "sh" | "sb" | "c.sw" | "c.sd"
            if ops.len() >= 2 =>
        {
            let mut val = parse_atom(arch, ops[0]);
            if matches!(mnem, "strb" | "sturb" | "stlrb" | "sb") {
                val.size = 1;
            } else if matches!(mnem, "strh" | "sturh" | "stlrh" | "sh") {
                val.size = 2;
            } else if matches!(mnem, "sw" | "c.sw") {
                val.size = 4;
            } else if mnem == "c.sd" {
                val.size = 8;
            }
            let (addr_node, pre) =
                mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let sp_arg_note = (ops.len() == 2 && !ops[1].trim().ends_with('!'))
                .then(|| parse_sp_arg_offset(ops[1]))
                .flatten()
                .map(|off| format!("sp_arg:{off}"));
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![addr_node, val],
                note: sp_arg_note,
            });
            emit_post_index(arch, addr, ops[1], ops.get(2).copied(), out);
        }
        "stp" | "stnp" | "strd" if ops.len() >= 3 => {
            let v0 = parse_atom(arch, ops[0]);
            let v1 = parse_atom(arch, ops[1]);
            let stride = i64::from(v0.size);
            let mem_op = ops[2];
            let (slot0, pre) = mem_expr_ir(arch, addr, &mut seq, mem_op, None, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let slot1 = mem_slot_with_offset(arch, addr, &mut seq, &slot0, stride, out);
            let sp_off0 = (ops.len() == 3 && !mem_op.trim().ends_with('!'))
                .then(|| parse_sp_arg_offset(mem_op))
                .flatten();
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot0, v0],
                note: sp_off0.map(|off| format!("sp_arg:{off}")),
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Store,
                output: None,
                inputs: vec![slot1, v1],
                note: sp_off0
                    .and_then(|off| off.checked_add(stride))
                    .filter(|&off| (0..64).contains(&off) && off % 8 == 0)
                    .map(|off| format!("sp_arg:{off}")),
            });
            emit_post_index(arch, addr, mem_op, ops.get(3).copied(), out);
        }
        "ldp" | "ldnp" | "ldpsw" | "ldrd" if ops.len() >= 3 => {
            let d0 = parse_atom(arch, ops[0]);
            let d1 = parse_atom(arch, ops[1]);
            let signed = mnem == "ldpsw";
            let bytes = if signed { 4 } else { d0.size };
            let stride = i64::from(bytes);
            let mem_op = ops[2];
            let (slot0, pre) =
                mem_expr_ir(arch, addr, &mut seq, mem_op, insn.data_target, frame, out);
            if let Some((base, delta)) = pre {
                emit_writeback(addr, base, delta, w, out);
            }
            let slot1 = mem_slot_with_offset(arch, addr, &mut seq, &slot0, stride, out);
            emit_load(addr, &mut seq, slot0, d0, bytes, signed, out);
            emit_load(addr, &mut seq, slot1, d1, bytes, signed, out);
            emit_post_index(arch, addr, mem_op, ops.get(3).copied(), out);
        }
        "push" if !ops.is_empty() => {
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let bytes = mem_operand_bytes(ops[0], w);
            let operands: Vec<_> = ops
                .iter()
                .flat_map(|op| op.trim_matches(['{', '}']).split(','))
                .map(str::trim)
                .collect();
            for (index, operand) in operands.into_iter().rev().enumerate() {
                let mut value = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    operand,
                    insn.data_target,
                    bytes,
                    frame,
                    out,
                );
                value.size = bytes;
                if value.base_key() == sp.base_key() {
                    let tmp = next_temp(addr, &mut seq, bytes);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(tmp.clone()),
                        inputs: vec![value],
                        note: None,
                    });
                    value = tmp;
                }
                emit_writeback(addr, sp.clone(), -i64::from(bytes), w, out);
                let offset = -((index as i64 + 1) * i64::from(bytes));
                let slot = frame
                    .relative_offset(arch, sp_name, offset)
                    .map_or_else(|| sp.clone(), |offset| VarNode::stack(offset, w));
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![slot, value],
                    note: None,
                });
            }
        }
        "pop" if !ops.is_empty() => {
            let sp = sp_reg(arch);
            let (sp_name, _) = registers(arch);
            let bytes = mem_operand_bytes(ops[0], w);
            let operands = ops
                .iter()
                .flat_map(|op| op.trim_matches(['{', '}']).split(','))
                .map(str::trim);
            for (index, operand) in operands.enumerate() {
                let offset = index as i64 * i64::from(bytes);
                let slot = frame
                    .relative_offset(arch, sp_name, offset)
                    .map_or_else(|| sp.clone(), |offset| VarNode::stack(offset, w));
                let output = if operand.contains('[') {
                    next_temp(addr, &mut seq, bytes)
                } else {
                    parse_atom(arch, operand)
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(output.clone()),
                    inputs: vec![slot],
                    note: None,
                });
                if output.base_key() != sp.base_key() {
                    emit_writeback(addr, sp.clone(), i64::from(bytes), w, out);
                }
                if operand.contains('[') {
                    // Intel pop calculates a memory destination after incrementing SP.
                    let (target, _) = mem_expr_ir(
                        arch,
                        addr,
                        &mut seq,
                        operand,
                        insn.data_target,
                        frame.after(arch, insn),
                        out,
                    );
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Store,
                        output: None,
                        inputs: vec![target, output],
                        note: None,
                    });
                }
            }
        }
        "ubfx" | "sbfx" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let lsb = immediate(ops[2]).unwrap_or(0);
            let width = immediate(ops[3]).unwrap_or(1).clamp(1, 64);
            let mask = if width >= 64 {
                u64::MAX
            } else {
                (1u64 << width) - 1
            };
            let shifted = if lsb > 0 {
                let t = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem == "sbfx" { Op::AShr } else { Op::LShr },
                    output: Some(t.clone()),
                    inputs: vec![src, VarNode::constant(lsb, w)],
                    note: None,
                });
                t
            } else {
                src
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(dst),
                inputs: vec![shifted, VarNode::constant(mask, w)],
                note: None,
            });
        }
        "bfi" | "bfxil" | "bfm" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let src = parse_atom(arch, ops[1]);
            let arg2 = immediate(ops[2]).unwrap_or(0);
            let arg3 = immediate(ops[3]).unwrap_or(1);
            let reg_bits = u64::from(dst.size.max(1)) * 8;
            let (is_bfi, lsb, width) = if mnem == "bfm" {
                if arg3 >= arg2 {
                    (false, arg2, (arg3 + 1 - arg2).clamp(1, 64))
                } else {
                    (
                        true,
                        (reg_bits - (arg2 % reg_bits)) % reg_bits,
                        (arg3 + 1).clamp(1, 64),
                    )
                }
            } else {
                (mnem == "bfi", arg2, arg3.clamp(1, 64))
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
            let cleared = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::And,
                output: Some(cleared.clone()),
                inputs: vec![dst.clone(), VarNode::constant(clear_mask, dst.size)],
                note: None,
            });
            let positioned = if is_bfi {
                let masked_src = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(masked_src.clone()),
                    inputs: vec![src, VarNode::constant(field_mask, dst.size)],
                    note: None,
                });
                if lsb > 0 {
                    let t = next_temp(addr, &mut seq, dst.size);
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
                }
            } else {
                let shifted = if lsb > 0 {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(lsb, w)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                let t = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(t.clone()),
                    inputs: vec![shifted, VarNode::constant(field_mask, dst.size)],
                    note: None,
                });
                t
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Or,
                output: Some(dst),
                inputs: vec![cleared, positioned],
                note: None,
            });
        }
        "extr" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rn = parse_atom(arch, ops[1]);
            let rm = parse_atom(arch, ops[2]);
            let bits = u64::from(dst.size) * 8;
            let lsb = immediate(ops[3]).unwrap_or(0) & (bits - 1);
            if lsb == 0 {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![rm],
                    note: None,
                });
            } else {
                let low = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::LShr,
                    output: Some(low.clone()),
                    inputs: vec![rm, VarNode::constant(lsb, dst.size)],
                    note: None,
                });
                let high = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(high.clone()),
                    inputs: vec![rn, VarNode::constant(bits - lsb, dst.size)],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Or,
                    output: Some(dst),
                    inputs: vec![low, high],
                    note: None,
                });
            }
        }
        "sbfm" | "ubfm" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let mut src = parse_atom(arch, ops[1]);
            let immr = immediate(ops[2]).unwrap_or(0);
            let imms = immediate(ops[3]).unwrap_or(0);
            let signed = mnem == "sbfm";
            if immr == 0 && matches!(imms, 7 | 15 | 31) {
                src.size = match imms {
                    7 => 1,
                    15 => 2,
                    _ => 4,
                };
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::SExt } else { Op::ZExt },
                    output: Some(dst),
                    inputs: vec![src],
                    note: None,
                });
            } else if imms == 63 || imms == 31 {
                out.push(ZirInsn {
                    address: addr,
                    op: if signed { Op::AShr } else { Op::LShr },
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(immr, w)],
                    note: None,
                });
            } else if !signed && imms < immr {
                let bits = u64::from(dst.size * 8);
                let shift = bits.saturating_sub(immr);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Shl,
                    output: Some(dst),
                    inputs: vec![src, VarNode::constant(shift, w)],
                    note: None,
                });
            } else {
                let mask = if imms >= immr && imms - immr < 63 {
                    (1u64 << (imms - immr + 1)) - 1
                } else {
                    u64::MAX
                };
                let shifted = if immr > 0 {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: if signed { Op::AShr } else { Op::LShr },
                        output: Some(t.clone()),
                        inputs: vec![src, VarNode::constant(immr, w)],
                        note: None,
                    });
                    t
                } else {
                    src
                };
                out.push(ZirInsn {
                    address: addr,
                    op: Op::And,
                    output: Some(dst),
                    inputs: vec![shifted, VarNode::constant(mask, w)],
                    note: None,
                });
            }
        }
        "sxtw" | "sxth" | "sxtb" | "sext.w" | "uxtw" | "uxth" | "uxtb" | "cdqe" | "cwde" => {
            let (dst, mut src) = if ops.len() >= 2 {
                (parse_atom(arch, ops[0]), parse_atom(arch, ops[1]))
            } else {
                let reg = if mnem == "cdqe" {
                    VarNode::reg("rax", 8)
                } else {
                    VarNode::reg("eax", 4)
                };
                (reg.clone(), reg)
            };
            src.size = match mnem {
                "sxtb" | "uxtb" => 1,
                "sxth" | "uxth" | "cwde" => 2,
                _ => 4,
            };
            let op = if mnem.starts_with('u') {
                Op::ZExt
            } else {
                Op::SExt
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note: None,
            });
        }
        "div" | "idiv"
            if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops.len() == 1 =>
        {
            x86_flags::lift_divide(arch, insn, ops[0], frame, &mut seq, out);
        }
        "cwd" | "cdq" | "cqo" => {
            let (dst, src, shift) = match mnem {
                "cqo" => ("rdx", "rax", 63),
                "cdq" => ("edx", "eax", 31),
                _ => ("dx", "ax", 15),
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::AShr,
                output: Some(parse_atom(arch, dst)),
                inputs: vec![parse_atom(arch, src), VarNode::constant(shift, 4)],
                note: None,
            });
        }
        "cset" | "csetm" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let suffix = ops[1].to_ascii_lowercase();
            let Some(cond) = arm64_flags::condition(&suffix, addr, &mut seq, out) else {
                return;
            };
            let true_val = if mnem == "csetm" { u64::MAX } else { 1 };
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![
                    cond,
                    VarNode::constant(true_val, w),
                    VarNode::constant(0, w),
                ],
                note: None,
            });
        }
        "csel" | "csinc" | "csinv" | "csneg" | "fcsel" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let rn = parse_atom(arch, ops[1]);
            let rm = parse_atom(arch, ops[2]);
            let alt = match mnem {
                "csinc" => {
                    let t = next_temp(addr, &mut seq, dst.size);
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Add,
                        output: Some(t.clone()),
                        inputs: vec![rm, VarNode::constant(1, dst.size)],
                        note: None,
                    });
                    t
                }
                "csinv" => {
                    let t = next_temp(addr, &mut seq, dst.size);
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
                    let t = next_temp(addr, &mut seq, dst.size);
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
            let suffix = ops[3].to_ascii_lowercase();
            let Some(cond) = arm64_flags::condition(&suffix, addr, &mut seq, out) else {
                return;
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst),
                inputs: vec![cond, rn, alt],
                note: None,
            });
        }
        m if m.starts_with("cmov") && ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let src = if ops[1].contains('[') {
                let (addr_n, _) =
                    mem_expr_ir(arch, addr, &mut seq, ops[1], insn.data_target, frame, out);
                let tmp = next_temp(addr, &mut seq, dst.size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(tmp.clone()),
                    inputs: vec![addr_n],
                    note: None,
                });
                tmp
            } else {
                parse_atom(arch, ops[1])
            };
            let suffix = m.strip_prefix("cmov").unwrap_or("");
            let Some(kind) = crate::x86::Condition::from_suffix(suffix) else {
                out.push(unimplemented(insn));
                return;
            };
            let cond = x86_flags::emit_condition(kind, addr, &mut seq, out);
            out.push(ZirInsn {
                address: addr,
                op: Op::Select,
                output: Some(dst.clone()),
                inputs: vec![cond, src, dst],
                note: None,
            });
        }
        m if m.starts_with("set") && ops.len() == 1 && !matches!(m, "setend") => {
            let suffix = m.strip_prefix("set").unwrap_or("");
            let Some(kind) = crate::x86::Condition::from_suffix(suffix) else {
                out.push(unimplemented(insn));
                return;
            };
            let cond = x86_flags::emit_condition(kind, addr, &mut seq, out);
            if ops[0].contains('[') {
                let (dst, _) =
                    mem_expr_ir(arch, addr, &mut seq, ops[0], insn.data_target, frame, out);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![dst, cond],
                    note: None,
                });
                return;
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(parse_atom(arch, ops[0])),
                inputs: vec![cond],
                note: None,
            });
        }
        "madd" | "msub" | "mla" | "smaddl" | "umaddl" | "smsubl" | "umsubl" if ops.len() >= 4 => {
            let dst = parse_atom(arch, ops[0]);
            let mut rn = parse_atom(arch, ops[1]);
            let mut rm = parse_atom(arch, ops[2]);
            if mnem.ends_with('l') {
                let extension = if mnem.starts_with('s') {
                    "sxtw"
                } else {
                    "uxtw"
                };
                rn = arm64_flags::modified(rn, dst.size, Some(extension), addr, &mut seq, out)
                    .expect("register extension");
                rm = arm64_flags::modified(rm, dst.size, Some(extension), addr, &mut seq, out)
                    .expect("register extension");
            }
            let ra = parse_atom(arch, ops[3]);
            let prod = next_temp(addr, &mut seq, dst.size);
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
                output: Some(dst),
                inputs: vec![first, second],
                note: None,
            });
        }
        m if matches!(m, "smull" | "umull" | "smnegl" | "umnegl")
            && arch == Architecture::Arm64
            && ops.len() >= 3 =>
        {
            let dst = parse_atom(arch, ops[0]);
            let extension = if m.starts_with('s') { "sxtw" } else { "uxtw" };
            let args = ops[1..=2]
                .iter()
                .map(|operand| {
                    let value = parse_atom(arch, operand);
                    arm64_flags::modified(value, dst.size, Some(extension), addr, &mut seq, out)
                        .expect("register extension")
                })
                .collect();
            let negate = m.ends_with("negl");
            let product = if negate {
                next_temp(addr, &mut seq, dst.size)
            } else {
                dst.clone()
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(product.clone()),
                inputs: args,
                note: None,
            });
            if negate {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Neg,
                    output: Some(dst),
                    inputs: vec![product],
                    note: None,
                });
            }
        }
        "smull" | "umull"
            if matches!(arch, Architecture::Arm | Architecture::Thumb) && ops.len() >= 4 =>
        {
            let rdlo = parse_atom(arch, ops[0]);
            let rdhi = parse_atom(arch, ops[1]);
            let rn = parse_atom(arch, ops[2]);
            let rm = parse_atom(arch, ops[3]);
            let ext_op = if mnem == "smull" { Op::SExt } else { Op::ZExt };
            let rn64 = next_temp(addr, &mut seq, 8);
            let rm64 = next_temp(addr, &mut seq, 8);
            let prod64 = next_temp(addr, &mut seq, 8);
            let hi64 = next_temp(addr, &mut seq, 8);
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
                output: Some(rdlo),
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
                output: Some(rdhi),
                inputs: vec![hi64],
                note: None,
            });
        }
        "smull" | "umull" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            out.push(ZirInsn {
                address: addr,
                op: Op::Mul,
                output: Some(dst),
                inputs: vec![parse_atom(arch, ops[1]), parse_atom(arch, ops[2])],
                note: None,
            });
        }
        "umulh" | "smulh" if arch == Architecture::Arm64 && ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let op = if mnem == "smulh" {
                Op::SMulH
            } else {
                Op::UMulH
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![parse_atom(arch, ops[1]), parse_atom(arch, ops[2])],
                note: None,
            });
        }
        "mul" | "imul"
            if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops.len() == 1 =>
        {
            let rhs = eval_operand(
                arch,
                addr,
                &mut seq,
                ops[0],
                insn.data_target,
                w,
                frame,
                out,
            );
            let bytes = rhs.size;
            if bytes == 1 {
                let ext = if mnem == "imul" { Op::SExt } else { Op::ZExt };
                let l16 = next_temp(addr, &mut seq, 2);
                let r16 = next_temp(addr, &mut seq, 2);
                out.push(ZirInsn {
                    address: addr,
                    op: ext,
                    output: Some(l16.clone()),
                    inputs: vec![parse_atom(arch, "al")],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: ext,
                    output: Some(r16.clone()),
                    inputs: vec![rhs],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(parse_atom(arch, "ax")),
                    inputs: vec![l16, r16],
                    note: None,
                });
            } else if matches!(bytes, 2 | 4 | 8) {
                let (lo, hi) = match bytes {
                    2 => ("ax", "dx"),
                    4 => ("eax", "edx"),
                    _ => ("rax", "rdx"),
                };
                let lo_reg = parse_atom(arch, lo);
                let hi_reg = parse_atom(arch, hi);
                let lhs_tmp = next_temp(addr, &mut seq, bytes);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(lhs_tmp.clone()),
                    inputs: vec![lo_reg.clone()],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Mul,
                    output: Some(lo_reg),
                    inputs: vec![lhs_tmp.clone(), rhs.clone()],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: if mnem == "imul" { Op::SMulH } else { Op::UMulH },
                    output: Some(hi_reg),
                    inputs: vec![lhs_tmp, rhs],
                    note: None,
                });
            } else {
                out.push(unimplemented(insn));
                return;
            }
            out.push(ZirInsn {
                address: addr,
                op: Op::X86Flags(crate::x86::FlagOperation::Unknown),
                output: Some(crate::x86::flags()),
                inputs: vec![],
                note: None,
            });
        }
        "rsb" | "rsbs" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (rn, op2) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            out.push(ZirInsn {
                address: addr,
                op: Op::Sub,
                output: Some(dst.clone()),
                inputs: vec![op2, rn],
                note: None,
            });
            if mnem == "rsbs" {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "bic" | "bics" | "orn" | "orns" | "eon" if ops.len() >= 2 => {
            let dst = parse_atom(arch, ops[0]);
            let (lhs, mut rhs) = if ops.len() >= 3 {
                (parse_atom(arch, ops[1]), parse_atom(arch, ops[2]))
            } else {
                (dst.clone(), parse_atom(arch, ops[1]))
            };
            if matches!(
                arch,
                Architecture::Arm64 | Architecture::Arm | Architecture::Thumb
            ) {
                let modifier = ops.get(3).map(|s| s.to_ascii_lowercase());
                let Some(modified) =
                    arm64_flags::modified(rhs, dst.size, modifier.as_deref(), addr, &mut seq, out)
                else {
                    out.push(unimplemented(insn));
                    return;
                };
                rhs = modified;
            }
            let inv = next_temp(addr, &mut seq, dst.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Not,
                output: Some(inv.clone()),
                inputs: vec![rhs],
                note: None,
            });
            let op = match mnem {
                "orn" | "orns" => Op::Or,
                "eon" => Op::Xor,
                _ => Op::And,
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![lhs, inv],
                note: None,
            });
            if matches!(mnem, "bics" | "orns") {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "slt" | "slti" | "sltu" | "sltiu" if ops.len() >= 3 => {
            let dst = parse_atom(arch, ops[0]);
            let lhs = parse_atom(arch, ops[1]);
            let rhs = parse_atom(arch, ops[2]);
            let op = if mnem.ends_with('u') {
                Op::ULt
            } else {
                Op::SLt
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![lhs, rhs],
                note: None,
            });
        }
        "xchg" if ops.len() >= 2 => {
            let a = parse_atom(arch, ops[0]);
            let b = parse_atom(arch, ops[1]);
            let t = next_temp(addr, &mut seq, a.size);
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(t.clone()),
                inputs: vec![a.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(a),
                inputs: vec![b.clone()],
                note: None,
            });
            out.push(ZirInsn {
                address: addr,
                op: Op::Copy,
                output: Some(b),
                inputs: vec![t],
                note: None,
            });
        }
        "lsl" | "lslv" | "lsr" | "lsrv" | "asr" | "asrv" | "ror" | "rorv"
            if arch == Architecture::Arm64 && ops.len() == 3 =>
        {
            arm64_flags::lift_shift(mnem, &ops, addr, &mut seq, out);
        }
        "add" | "adds" | "addi" | "addiu" | "addu" | "daddiu" | "daddu" | "addw" | "addiw"
        | "c.addi" | "c.add" | "sub" | "subs" | "subu" | "dsubu" | "subw" | "c.sub" | "mul"
        | "muls" | "imul" | "sdiv" | "udiv" | "rem" | "remu" | "and" | "ands" | "andi"
        | "c.and" | "c.andi" | "or" | "orr" | "orrs" | "ori" | "c.or" | "xor" | "eor" | "eors"
        | "xori" | "c.xor" | "xorps" | "xorpd" | "pxor" | "shl" | "lsl" | "lsls" | "sll"
        | "slli" | "c.slli" | "shr" | "lsr" | "lsrs" | "srl" | "srli" | "c.srli" | "sar"
        | "asr" | "asrs" | "sra" | "srai" | "c.srai" | "fadd" | "fsub" | "fmul" | "fdiv"
        | "addss" | "addsd" | "subss" | "subsd" | "mulss" | "mulsd" | "divss" | "divsd"
            if ops.len() >= 2 =>
        {
            let op = match mnem {
                "add" | "adds" | "addi" | "addiu" | "addu" | "daddiu" | "daddu" | "addw"
                | "addiw" | "c.addi" | "c.add" => Op::Add,
                "sub" | "subs" | "subu" | "dsubu" | "subw" | "c.sub" => Op::Sub,
                "mul" | "muls" | "imul" => Op::Mul,
                "sdiv" => Op::SDiv,
                "udiv" => Op::UDiv,
                "fadd" | "addss" | "addsd" => Op::FAdd,
                "fsub" | "subss" | "subsd" => Op::FSub,
                "fmul" | "mulss" | "mulsd" => Op::FMul,
                "fdiv" | "divss" | "divsd" => Op::FDiv,
                "rem" => Op::SRem,
                "remu" => Op::URem,
                "and" | "ands" | "andi" | "c.and" | "c.andi" => Op::And,
                "or" | "orr" | "orrs" | "ori" | "c.or" => Op::Or,
                "xor" | "eor" | "eors" | "xori" | "c.xor" | "xorps" | "xorpd" | "pxor" => Op::Xor,
                "shl" | "lsl" | "lsls" | "sll" | "slli" | "c.slli" => Op::Shl,
                "shr" | "lsr" | "lsrs" | "srl" | "srli" | "c.srli" => Op::LShr,
                _ => Op::AShr,
            };
            let mut dst = parse_atom(arch, ops[0]);
            if matches!(mnem, "addss" | "subss" | "mulss" | "divss") {
                dst.size = 4;
            } else if matches!(mnem, "addsd" | "subsd" | "mulsd" | "divsd") {
                dst.size = 8;
            }
            if matches!(arch, Architecture::X86 | Architecture::X86_64) && ops[0].contains('[') {
                let size = mem_operand_bytes(ops[0], w);
                let (address, _) =
                    mem_expr_ir(arch, addr, &mut seq, ops[0], insn.data_target, frame, out);
                let before = next_temp(addr, &mut seq, size);
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Load,
                    output: Some(before.clone()),
                    inputs: vec![address.clone()],
                    note: None,
                });
                let after = next_temp(addr, &mut seq, size);
                let mut rhs = parse_atom(arch, ops[1]);
                if rhs.space == Space::Constant {
                    rhs.size = size;
                }
                out.push(ZirInsn {
                    address: addr,
                    op,
                    output: Some(after.clone()),
                    inputs: vec![before, rhs],
                    note: None,
                });
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Store,
                    output: None,
                    inputs: vec![address, after.clone()],
                    note: None,
                });
                if matches!(mnem, "add" | "sub" | "and" | "or" | "xor") {
                    *last_cmp = Some(CmpState::int(after, VarNode::constant(0, size)));
                }
                return;
            }
            let (mut lhs, mut rhs) = if matches!(
                arch,
                Architecture::Arm64 | Architecture::Arm | Architecture::Thumb
            ) && (ops.len() >= 4
                || (ops.len() == 3 && !is_arm_shift_token(ops[2])))
            {
                let lhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[1],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                let rhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[2],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                let modifier = ops.get(3).map(|s| s.to_ascii_lowercase());
                let Some(rhs) =
                    arm64_flags::modified(rhs, dst.size, modifier.as_deref(), addr, &mut seq, out)
                else {
                    out.push(unimplemented(insn));
                    return;
                };
                (lhs, rhs)
            } else if ops.len() >= 4 {
                let lhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[1],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                let mut rhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[2],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                if let Some(sh) = parse_lsl_shift(&ops[3..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (lhs, rhs)
            } else if ops.len() == 3 && parse_lsl_shift(&ops[2..]).is_none() {
                (
                    eval_operand(
                        arch,
                        addr,
                        &mut seq,
                        ops[1],
                        insn.data_target,
                        w,
                        frame,
                        out,
                    ),
                    eval_operand(
                        arch,
                        addr,
                        &mut seq,
                        ops[2],
                        insn.data_target,
                        w,
                        frame,
                        out,
                    ),
                )
            } else if ops.len() == 3 {
                let mut rhs = eval_operand(
                    arch,
                    addr,
                    &mut seq,
                    ops[1],
                    insn.data_target,
                    w,
                    frame,
                    out,
                );
                if let Some(sh) = parse_lsl_shift(&ops[2..])
                    && sh > 0
                    && rhs.space == crate::ir::Space::Constant
                {
                    rhs = VarNode::constant(rhs.offset.wrapping_shl(sh), w);
                }
                (dst.clone(), rhs)
            } else {
                (
                    dst.clone(),
                    eval_operand(
                        arch,
                        addr,
                        &mut seq,
                        ops[1],
                        insn.data_target,
                        dst.size,
                        frame,
                        out,
                    ),
                )
            };
            if matches!(mnem, "addss" | "subss" | "mulss" | "divss") {
                if lhs.space == Space::Register {
                    lhs.size = 4;
                }
                if rhs.space == Space::Register {
                    rhs.size = 4;
                }
            } else if matches!(mnem, "addsd" | "subsd" | "mulsd" | "divsd") {
                if lhs.space == Space::Register {
                    lhs.size = 8;
                }
                if rhs.space == Space::Register {
                    rhs.size = 8;
                }
            }

            if matches!(mnem, "xorps" | "xorpd" | "pxor") && lhs == rhs {
                out.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(dst),
                    inputs: vec![VarNode::constant(0, w)],
                    note: None,
                });
                return;
            }

            let (sp, fp) = registers(arch);
            if matches!(mnem, "add" | "sub" | "addi" | "c.addi")
                && dst.name.as_deref() != Some(sp)
                && dst.name.as_deref() != fp
                && dst.size == w
                && lhs.size == w
                && rhs.space == Space::Constant
            {
                let delta = match op {
                    Op::Add => Some(rhs.offset as i64),
                    Op::Sub => (rhs.offset as i64).checked_neg(),
                    _ => None,
                };
                if let Some(eff_off) =
                    delta.and_then(|delta| frame.relative_offset(arch, lhs.name.as_deref()?, delta))
                {
                    out.push(ZirInsn {
                        address: addr,
                        op: Op::Copy,
                        output: Some(dst),
                        inputs: vec![VarNode::stack(eff_off, w)],
                        note: Some("addr_of".into()),
                    });
                    return;
                }
            }

            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![lhs, rhs],
                note: None,
            });
            let x86_flag_update = matches!(arch, Architecture::X86 | Architecture::X86_64)
                && matches!(mnem, "add" | "sub" | "and" | "or" | "xor");
            if matches!(
                mnem,
                "adds" | "subs" | "ands" | "orrs" | "eors" | "lsls" | "lsrs" | "asrs" | "muls"
            ) || x86_flag_update
            {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        "bswap" | "bsf" | "bsr" | "tzcnt" | "lzcnt" | "cbw" | "fneg" | "fabs" | "scvtf"
        | "ucvtf" | "fcvtzs" | "fcvtzu" | "fcvt" | "cvtsi2ss" | "cvtsi2sd" | "cvttss2si"
        | "cvttsd2si" | "cvtss2si" | "cvtsd2si"
            if !ops.is_empty() =>
        {
            let mut dst = parse_atom(arch, ops[0]);
            let mut src = ops.get(1).map_or_else(
                || dst.clone(),
                |source| {
                    let bytes = match mnem {
                        "cvttss2si" | "cvtss2si" => 4,
                        "cvttsd2si" | "cvtsd2si" => 8,
                        _ => dst.size,
                    };
                    eval_operand(
                        arch,
                        addr,
                        &mut seq,
                        source,
                        insn.data_target,
                        bytes,
                        frame,
                        out,
                    )
                },
            );
            if matches!(mnem, "cvtsi2ss" | "cvttss2si" | "cvtss2si") {
                if mnem == "cvtsi2ss" {
                    dst.size = 4;
                } else if src.space == Space::Register {
                    src.size = 4;
                }
            } else if matches!(mnem, "cvtsi2sd" | "cvttsd2si" | "cvtsd2si") {
                if mnem == "cvtsi2sd" {
                    dst.size = 8;
                } else if src.space == Space::Register {
                    src.size = 8;
                }
            }
            let (op, note) = match mnem {
                "fneg" => (Op::Neg, None),
                "scvtf" | "cvtsi2ss" | "cvtsi2sd" => (Op::IntToFloat, None),
                "ucvtf" => (Op::IntToFloat, Some("unsigned".to_owned())),
                "fcvtzs" | "cvttss2si" | "cvttsd2si" | "cvtss2si" | "cvtsd2si" => {
                    (Op::FloatToInt, None)
                }
                "fcvtzu" => (Op::FloatToInt, Some("unsigned".to_owned())),
                _ => (Op::Copy, None),
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst),
                inputs: vec![src],
                note,
            });
        }
        "inc" | "dec" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let op = if mnem == "inc" { Op::Add } else { Op::Sub };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![dst.clone(), VarNode::constant(1, dst.size)],
                note: None,
            });
            *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
        }
        "neg" | "negs" | "not" | "mvn" | "mvns" if !ops.is_empty() => {
            let dst = parse_atom(arch, ops[0]);
            let src = ops
                .get(1)
                .map_or_else(|| dst.clone(), |s| parse_atom(arch, s));
            let op = if mnem.starts_with("neg") {
                Op::Neg
            } else {
                Op::Not
            };
            out.push(ZirInsn {
                address: addr,
                op,
                output: Some(dst.clone()),
                inputs: vec![src],
                note: None,
            });
            if matches!(mnem, "negs" | "mvns") {
                *last_cmp = Some(CmpState::int(dst, VarNode::constant(0, w)));
            }
        }
        _ => {
            if ext::try_lift_arch_ext(arch, insn, mnem, &ops, &mut seq, frame, out) {
                return;
            }
            if matches!(arch, Architecture::Thumb | Architecture::Arm)
                && let Some((base_mnem, cond_suf)) = ext::parse_arm_cond_suffix(mnem)
            {
                let mut inner_insn = insn.clone();
                inner_insn.mnemonic = base_mnem.to_string();
                let mut inner_cmp = last_cmp.clone();
                let mut inner_ops = Vec::new();
                lift_instruction(
                    arch,
                    &inner_insn,
                    &mut inner_cmp,
                    thumb_flags,
                    frame,
                    &mut inner_ops,
                );
                let cond_var = next_temp(addr, &mut seq, 1);
                let (cmp_op, lhs, rhs, cmp_note) =
                    condition_from_suffix(cond_suf, last_cmp.as_ref());
                out.push(ZirInsn {
                    address: addr,
                    op: cmp_op,
                    output: Some(cond_var.clone()),
                    inputs: vec![lhs, rhs],
                    note: cmp_note,
                });
                ext::emit_thumb_predicated(addr, cond_var, inner_ops, &mut seq, out);
                return;
            }
            out.push(unimplemented(insn));
        }
    }
}

fn unimplemented(insn: &Instruction) -> ZirInsn {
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

fn parse_sp_arg_offset(operand: &str) -> Option<i64> {
    let start = operand.find('[')?;
    if operand[..start].trim().ends_with(':') {
        return None;
    }
    let address = operand[start..].trim();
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

fn condition_from_suffix(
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

fn derive_branch_condition(
    arch: Architecture,
    mnem: &str,
    ops: &[&str],
    last_cmp: Option<&CmpState>,
) -> (Op, VarNode, VarNode, Option<String>) {
    let w = word_bytes(arch);
    match mnem {
        "cbz" | "c.beqz" if !ops.is_empty() => (
            Op::Eq,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
        "cbnz" | "c.bnez" if !ops.is_empty() => (
            Op::Ne,
            parse_atom(arch, ops[0]),
            VarNode::constant(0, w),
            None,
        ),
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

fn parse_x86_string_op(mnem: &str) -> Option<(crate::X86StringOp, u8)> {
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

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_insn(address: u64, mnemonic: &str, operands: &str, flow: Flow) -> Instruction {
        Instruction {
            address,
            size: 4,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow,
            target: None,
            data_target: None,
            delay_slots: 0,
            sleigh: None,
        }
    }

    #[test]
    fn mips_delay_slots_preserve_pre_slot_condition_and_slot_before_return() {
        // beq $t0, $zero, 0x1010 ; addi $t0, $t0, 1  -> condition checks OLD $t0!
        let branch = Instruction {
            address: 0x1000,
            size: 4,
            mnemonic: "beq".into(),
            operands: "$t0, $zero, 0x1010".into(),
            flow: Flow::Conditional,
            target: Some(0x1010),
            data_target: None,
            delay_slots: 1,
            sleigh: None,
        };
        let slot_add = mk_insn(0x1004, "addiu", "$t0, $t0, 1", Flow::Linear);
        let ret = Instruction {
            address: 0x1010,
            size: 4,
            mnemonic: "jr".into(),
            operands: "$ra".into(),
            flow: Flow::Return,
            target: None,
            data_target: None,
            delay_slots: 1,
            sleigh: None,
        };
        let slot_ret = mk_insn(0x1014, "addiu", "$v0, $t0, 5", Flow::Linear);
        let ir = lift_blocks(
            "mips_delay",
            Architecture::Mips32,
            &[
                (0x1000, &[branch, slot_add], vec![1]),
                (0x1010, &[ret, slot_ret], vec![]),
            ],
        );
        let b0 = &ir.blocks[0].insns;
        let eq_pos = b0.iter().position(|i| i.op == Op::Eq).expect("eq");
        let add_pos = b0.iter().position(|i| i.op == Op::Add).expect("slot add");
        let cbr_pos = b0
            .iter()
            .position(|i| i.op == Op::CBranch)
            .expect("cbranch");
        assert!(eq_pos < add_pos && add_pos < cbr_pos);
        assert_eq!(b0[cbr_pos].inputs[0], b0[eq_pos].output.clone().unwrap());

        let b1 = &ir.blocks[1].insns;
        let ret_add = b1
            .iter()
            .position(|i| i.op == Op::Add)
            .expect("slot return value");
        let ret_pos = b1.iter().position(|i| i.op == Op::Return).expect("return");
        assert!(ret_add < ret_pos);
    }

    #[test]
    fn infer_entry_arity_detects_live_in_abi_parameters() {
        let insns = vec![
            mk_insn(0x1000, "add", "w0, w0, w1", Flow::Linear),
            mk_insn(0x1004, "mov", "x2, #0", Flow::Linear),
            mk_insn(0x1008, "ret", "", Flow::Return),
        ];
        assert_eq!(
            infer_entry_arity(Architecture::Arm64, &insns, &["x0", "x1", "x2", "x3"]),
            2
        );
    }

    #[test]
    fn arm64_condition_reads_the_saved_compare_operands_across_blocks() {
        let test = [
            mk_insn(0x1000, "cmp", "w0, w1", Flow::Linear),
            mk_insn(0x1004, "cbz", "w2, #0x100c", Flow::Conditional),
        ];
        let overwrite = [mk_insn(0x1008, "mov", "w0, #5", Flow::Linear)];
        let use_flags = [
            mk_insn(0x100c, "cset", "w0, eq", Flow::Linear),
            mk_insn(0x1010, "ret", "", Flow::Return),
        ];
        let mut ir = lift_blocks(
            "saved_flags",
            Architecture::Arm64,
            &[
                (0x1000, &test, vec![1, 2]),
                (0x1008, &overwrite, vec![2]),
                (0x100c, &use_flags, vec![]),
            ],
        );
        crate::to_ssa(&mut ir);
        let state = ir.blocks[0].insns[0].output.as_ref().unwrap();
        assert_eq!(
            ir.blocks[2].insns.iter().find_map(|insn| {
                matches!(insn.op, Op::Arm64Condition(_)).then(|| &insn.inputs[0])
            }),
            Some(state)
        );
        crate::optimize(&mut ir);
        let compare = ir.blocks[2]
            .insns
            .iter()
            .find(|insn| insn.op == Op::Eq)
            .unwrap();
        assert_eq!(
            compare.inputs,
            vec![VarNode::reg("x0", 4), VarNode::reg("x1", 4)]
        );
    }

    #[test]
    fn arm64_signed_pair_loads_two_words_before_stack_writeback() {
        let mut decoder =
            zeus_arch::Decoder::new(Architecture::Arm64, zeus_core::arch::Endian::Little).unwrap();
        let rows: Vec<_> = [
            0xd10083ff_u32, // sub sp, sp, #32
            0x68c407e0,     // ldpsw x0, x1, [sp], #32
        ]
        .into_iter()
        .enumerate()
        .map(|(index, word)| {
            decoder
                .decode_one(&word.to_le_bytes(), 0x1000 + index as u64 * 4)
                .unwrap()
        })
        .collect();
        let zir = lift_blocks("pair", Architecture::Arm64, &[(0x1000, &rows, vec![])]);
        let pair: Vec<_> = zir.blocks[0]
            .insns
            .iter()
            .filter(|row| row.address == 0x1004)
            .collect();
        assert_eq!(
            pair.iter().map(|row| row.op).collect::<Vec<_>>(),
            [Op::Load, Op::SExt, Op::Load, Op::SExt, Op::Add],
        );
        for (load, extend, offset) in [(pair[0], pair[1], -32), (pair[2], pair[3], -28)] {
            assert_eq!(load.inputs, [VarNode::stack(offset, 8)]);
            assert_eq!(load.output.as_ref().unwrap().size, 4);
            assert_eq!(extend.inputs[0], *load.output.as_ref().unwrap());
            assert_eq!(extend.output.as_ref().unwrap().size, 8);
        }
        assert_eq!(pair[4].output, Some(VarNode::reg("sp", 8)));
    }

    #[test]
    fn arm64_frame_pointer_offset_and_vararg_sp_store_lift_cleanly() {
        let mut call = mk_insn(0x1010, "bl", "0x2000", Flow::Call);
        call.target = Some(0x2000);
        let insns = vec![
            mk_insn(0x1000, "sub", "sp, sp, #0x40", Flow::Linear),
            mk_insn(0x1004, "add", "x29, sp, #0x30", Flow::Linear),
            mk_insn(0x1008, "sub", "x8, x29, #0x20", Flow::Linear),
            mk_insn(0x100c, "str", "x8, [sp]", Flow::Linear),
            call,
        ];
        let mut zir = lift_blocks("caller", Architecture::Arm64, &[(0x1000, &insns, vec![])]);
        assert!(
            zir.blocks[0]
                .insns
                .iter()
                .any(|i| i.op == Op::Copy && i.note.as_deref() == Some("addr_of"))
        );
        let arities = BTreeMap::from([(0x2000u64, 1usize)]);
        let varargs = BTreeSet::from([0x2000u64]);
        attach_call_arguments_with_varargs(&mut zir, &["x0", "x1", "x2", "x3"], &arities, &varargs);
        let call_insn = zir.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Call)
            .unwrap();
        assert_eq!(call_insn.inputs.len(), 3); // target + x0 + vararg sp+0
        assert!(
            zir.blocks[0]
                .insns
                .iter()
                .all(|i| i.op != Op::Store || i.note.as_deref() != Some("sp_arg:0"))
        );
    }

    #[test]
    fn arm64_udf_and_brk_lift_to_trap_ops() {
        let insns = vec![
            mk_insn(0x1000, "udf", "#0x0", Flow::Linear),
            mk_insn(0x1004, "brk", "#0x1", Flow::Linear),
            mk_insn(0x1008, "bfm", "w10, w9, #0, #27", Flow::Linear),
        ];
        let zir = lift_blocks("traps", Architecture::Arm64, &[(0x1000, &insns, vec![])]);
        let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
        assert_eq!(
            ops,
            vec![
                Op::X86InvalidOpcode,
                Op::X86Breakpoint,
                Op::And,
                Op::And,
                Op::Or
            ]
        );
    }

    #[test]
    fn x86_string_ops_and_sse2_movsd_lift_distinctly() {
        let insns = vec![
            mk_insn(0x1000, "cld", "", Flow::Linear),
            mk_insn(0x1001, "std", "", Flow::Linear),
            mk_insn(
                0x1002,
                "rep",
                "movsb byte ptr [rdi], byte ptr [rsi]",
                Flow::Linear,
            ),
            mk_insn(0x1004, "rep", "stosq qword ptr [rdi], rax", Flow::Linear),
            mk_insn(
                0x1007,
                "repe",
                "cmpsb byte ptr [rsi], byte ptr [rdi]",
                Flow::Linear,
            ),
            mk_insn(0x1009, "repne", "scasb al, byte ptr [rdi]", Flow::Linear),
            mk_insn(
                0x100b,
                "movsd",
                "dword ptr [rdi], dword ptr [rsi]",
                Flow::Linear,
            ),
            mk_insn(0x100c, "movsd", "xmm0, qword ptr [rdi]", Flow::Linear),
        ];
        let zir = lift_blocks("strings", Architecture::X86_64, &[(0x1000, &insns, vec![])]);
        let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
        assert_eq!(
            ops,
            vec![
                Op::X86Direction(false),
                Op::X86Direction(true),
                Op::X86String {
                    op: crate::X86StringOp::Movs,
                    repeat: crate::X86Repeat::Rep,
                    elem_bytes: 1,
                },
                Op::X86String {
                    op: crate::X86StringOp::Stos,
                    repeat: crate::X86Repeat::Rep,
                    elem_bytes: 8,
                },
                Op::X86String {
                    op: crate::X86StringOp::Cmps,
                    repeat: crate::X86Repeat::Repe,
                    elem_bytes: 1,
                },
                Op::X86String {
                    op: crate::X86StringOp::Scas,
                    repeat: crate::X86Repeat::Repne,
                    elem_bytes: 1,
                },
                Op::X86String {
                    op: crate::X86StringOp::Movs,
                    repeat: crate::X86Repeat::None,
                    elem_bytes: 4,
                },
                Op::Load,
                Op::ZExt,
            ]
        );
    }

    #[test]
    fn arm64_extended_memory_index_applies_sxtw_and_shift() {
        let insns = [
            mk_insn(0x1000, "str", "x1, [x11, w12, sxtw #3]", Flow::Linear),
            mk_insn(0x1004, "ldr", "x0, [x11, w12, uxtw #3]", Flow::Linear),
        ];
        let zir = lift_blocks(
            "arm64_ext",
            Architecture::Arm64,
            &[(0x1000, &insns, vec![])],
        );
        let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
        assert!(ops.contains(&Op::SExt), "{ops:?}");
        assert!(ops.contains(&Op::ZExt), "{ops:?}");
        assert!(ops.contains(&Op::Shl), "{ops:?}");
        assert!(ops.contains(&Op::Store), "{ops:?}");
        assert!(ops.contains(&Op::Load), "{ops:?}");
    }

    #[test]
    fn x86_64_rol_and_ror_lift_without_unimplemented() {
        let insns = [
            mk_insn(0x1000, "rol", "r15d, 0x13", Flow::Linear),
            mk_insn(0x1004, "ror", "rax, 0xd", Flow::Linear),
        ];
        let zir = lift_blocks("rotates", Architecture::X86_64, &[(0x1000, &insns, vec![])]);
        let ops: Vec<_> = zir.blocks[0].insns.iter().map(|i| i.op).collect();
        assert!(!ops.contains(&Op::Unimplemented), "{ops:?}");
        assert!(ops.contains(&Op::Shl), "{ops:?}");
        assert!(ops.contains(&Op::LShr), "{ops:?}");
        assert!(ops.contains(&Op::Or), "{ops:?}");
    }
}
