use super::insns::lift_instruction;
use super::*;

fn parse_sleigh_marker(note: Option<&str>, prefix: &str) -> Option<u64> {
    note?.strip_prefix(prefix)?.parse::<u64>().ok()
}

pub(super) fn split_sleigh_local_blocks(blocks: &mut Vec<ZirBlock>) {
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

pub(super) fn lift_native_with_delay_slot(
    arch: Architecture,
    insn: &Instruction,
    slot: &Instruction,
    last_cmp: &mut Option<CmpState>,
    frame: Frame,
    out: &mut Vec<ZirInsn>,
) {
    let mnem = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        insn.mnemonic.trim_end_matches(".w")
    } else {
        insn.mnemonic.as_str()
    };
    let ops = split_operands(&insn.operands);
    let addr = insn.address;
    let w = word_bytes(arch);
    match insn.flow {
        Flow::Conditional => {
            let cond_var = instruction_temp(addr, NATIVE_CONTROL_SLOT, 1);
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
                let not_cond = instruction_temp(addr, NATIVE_CONTROL_SLOT + 1, 1);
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
            let mut pre_seq = NATIVE_CONTROL_SLOT;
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
                    VarNode::reg("ra", w)
                };
                if link_reg.space != Space::Constant {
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
