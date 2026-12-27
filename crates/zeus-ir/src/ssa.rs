//! Cooper–Harvey–Kennedy Dominator Tree + Cytron et al. Live-Pruned SSA construction.

use crate::arm64::{FlagOperation, nzcv};
use crate::ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use std::collections::{BTreeMap, BTreeSet, VecDeque};

const MAX_LIVENESS_BLOCKS: usize = 8_192;
const MAX_LIVENESS_WORKLIST_STEPS: usize = 500_000;
const MAX_PHI_NODES_PER_FUNCTION: usize = 250_000;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct Liveness {
    pub live_in: Vec<BTreeSet<(Space, u64)>>,
    pub live_out: Vec<BTreeSet<(Space, u64)>>,
    pub budgeted_out: bool,
}

/// Compute per-block liveness (`live_in` / `live_out`) for non-temp SSA variables using
/// compact dense bitsets with explicit safety budgets.
pub fn compute_liveness(func: &ZirFunction) -> Liveness {
    let n = func.blocks.len();
    if n == 0 {
        return Liveness::default();
    }
    if n > MAX_LIVENESS_BLOCKS {
        return Liveness {
            live_in: vec![BTreeSet::new(); n],
            live_out: vec![BTreeSet::new(); n],
            budgeted_out: true,
        };
    }

    let mut var_keys: Vec<(Space, u64)> = Vec::new();
    let mut key_to_id: BTreeMap<(Space, u64), usize> = BTreeMap::new();
    let mut register_var = |node: &VarNode| -> Option<usize> {
        if !node.is_ssa_trackable() || node.space == Space::Temp {
            return None;
        }
        let key = node.base_key();
        if let Some(&id) = key_to_id.get(&key) {
            Some(id)
        } else {
            let id = var_keys.len();
            key_to_id.insert(key, id);
            var_keys.push(key);
            Some(id)
        }
    };

    for block in &func.blocks {
        for insn in &block.insns {
            for inp in &insn.inputs {
                let _ = register_var(inp);
            }
            if let Some(out) = &insn.output {
                let _ = register_var(out);
            }
        }
    }
    drop(register_var);

    let var_id = |node: &VarNode| -> Option<usize> {
        if !node.is_ssa_trackable() || node.space == Space::Temp {
            return None;
        }
        key_to_id.get(&node.base_key()).copied()
    };

    let num_vars = var_keys.len();
    let words = num_vars.div_ceil(64).max(1);
    let mut uses = vec![vec![0u64; words]; n];
    let mut defs = vec![vec![0u64; words]; n];

    for (bid, block) in func.blocks.iter().enumerate() {
        for insn in &block.insns {
            if insn.op != Op::Phi {
                for inp in &insn.inputs {
                    if let Some(id) = var_id(inp) {
                        let w = id / 64;
                        let bit = 1u64 << (id % 64);
                        if (defs[bid][w] & bit) == 0 {
                            uses[bid][w] |= bit;
                        }
                    }
                }
            }
            if let Some(out) = &insn.output
                && let Some(id) = var_id(out)
            {
                let w = id / 64;
                let bit = 1u64 << (id % 64);
                defs[bid][w] |= bit;
            }
        }
    }

    let mut live_in_bits = vec![vec![0u64; words]; n];
    let mut live_out_bits = vec![vec![0u64; words]; n];

    let rpo = compute_rpo(func);
    let mut in_queue = vec![false; n];
    let mut worklist = VecDeque::with_capacity(n);
    for &bid in rpo.iter().rev() {
        worklist.push_back(bid);
        in_queue[bid] = true;
    }

    let mut steps = 0usize;
    let mut budgeted_out = false;
    while let Some(bid) = worklist.pop_front() {
        in_queue[bid] = false;
        steps += 1;
        if steps > MAX_LIVENESS_WORKLIST_STEPS {
            budgeted_out = true;
            break;
        }

        let mut new_out = vec![0u64; words];
        for &succ in &func.blocks[bid].successors {
            if succ < n {
                for (dst, src) in new_out.iter_mut().zip(&live_in_bits[succ]) {
                    *dst |= *src;
                }
            }
        }

        let mut new_in = vec![0u64; words];
        for w in 0..words {
            new_in[w] = uses[bid][w] | (new_out[w] & !defs[bid][w]);
        }

        live_out_bits[bid] = new_out;
        if new_in != live_in_bits[bid] {
            live_in_bits[bid] = new_in;
            for &pred in &func.blocks[bid].predecessors {
                if pred < n && !in_queue[pred] {
                    worklist.push_back(pred);
                    in_queue[pred] = true;
                }
            }
        }
    }

    if budgeted_out {
        return Liveness {
            live_in: vec![BTreeSet::new(); n],
            live_out: vec![BTreeSet::new(); n],
            budgeted_out: true,
        };
    }

    let decode_bits = |bits: &[u64]| -> BTreeSet<(Space, u64)> {
        let mut set = BTreeSet::new();
        for (wi, &word) in bits.iter().enumerate() {
            let mut rem = word;
            while rem != 0 {
                let tz = rem.trailing_zeros() as usize;
                let id = wi * 64 + tz;
                if let Some(&key) = var_keys.get(id) {
                    set.insert(key);
                }
                rem &= rem - 1;
            }
        }
        set
    };

    Liveness {
        live_in: live_in_bits.iter().map(|b| decode_bits(b)).collect(),
        live_out: live_out_bits.iter().map(|b| decode_bits(b)).collect(),
        budgeted_out: false,
    }
}

#[derive(Clone, Debug, Default)]
pub struct DomTree {
    pub entry: usize,
    /// Immediate dominator per block (`idom[entry] = Some(entry)`).
    pub idom: Vec<Option<usize>>,
    /// Children in the dominator tree.
    pub children: Vec<Vec<usize>>,
    /// Dominance frontier per block.
    pub frontiers: Vec<BTreeSet<usize>>,
}

impl DomTree {
    pub fn compute(func: &ZirFunction) -> Self {
        let n = func.blocks.len();
        if n == 0 {
            return Self {
                entry: 0,
                idom: Vec::new(),
                children: Vec::new(),
                frontiers: Vec::new(),
            };
        }

        // Reverse post-order (RPO) from entry
        let rpo = compute_rpo(func);
        let mut rpo_index = vec![usize::MAX; n];
        for (pos, &block) in rpo.iter().enumerate() {
            rpo_index[block] = pos;
        }

        let mut idom = vec![None; n];
        idom[func.entry] = Some(func.entry);

        let intersect = |mut b1: usize, mut b2: usize, idom: &[Option<usize>]| -> usize {
            while b1 != b2 {
                while rpo_index[b1] > rpo_index[b2] {
                    b1 = idom[b1].unwrap_or(func.entry);
                }
                while rpo_index[b2] > rpo_index[b1] {
                    b2 = idom[b2].unwrap_or(func.entry);
                }
            }
            b1
        };

        let mut changed = true;
        while changed {
            changed = false;
            for &b in &rpo {
                if b == func.entry {
                    continue;
                }
                let mut new_idom: Option<usize> = None;
                for &p in &func.blocks[b].predecessors {
                    if idom[p].is_some() {
                        new_idom = Some(match new_idom {
                            None => p,
                            Some(cur) => intersect(p, cur, &idom),
                        });
                    }
                }
                if new_idom.is_some() && idom[b] != new_idom {
                    idom[b] = new_idom;
                    changed = true;
                }
            }
        }

        let mut children = vec![Vec::new(); n];
        for (b, parent) in idom.iter().enumerate() {
            if let Some(p) = *parent
                && b != p
            {
                children[p].push(b);
            }
        }

        // Dominance frontiers (Cooper-Harvey-Kennedy)
        let mut frontiers = vec![BTreeSet::new(); n];
        for b in &func.blocks {
            if b.predecessors.len() >= 2 && idom[b.id].is_some() {
                for &p in &b.predecessors {
                    if idom[p].is_none() {
                        continue;
                    }
                    let mut runner = p;
                    while Some(runner) != idom[b.id] {
                        frontiers[runner].insert(b.id);
                        match idom[runner] {
                            Some(next) if next != runner => runner = next,
                            _ => break,
                        }
                    }
                }
            }
        }

        Self {
            entry: func.entry,
            idom,
            children,
            frontiers,
        }
    }

    pub fn dominates(&self, a: usize, mut b: usize) -> bool {
        if a == b {
            return true;
        }
        loop {
            match self.idom.get(b).copied().flatten() {
                Some(parent) if parent == a => return true,
                Some(parent) if parent == b => return false,
                Some(parent) => b = parent,
                None => return false,
            }
        }
    }
}

pub(crate) fn compute_rpo(func: &ZirFunction) -> Vec<usize> {
    let n = func.blocks.len();
    let mut visited = vec![false; n];
    let mut postorder = Vec::with_capacity(n);
    if func.entry >= n {
        return postorder;
    }
    visited[func.entry] = true;
    let mut stack = vec![(func.entry, 0usize)];
    while let Some((u, idx)) = stack.last_mut() {
        let u_id = *u;
        if *idx < func.blocks[u_id].successors.len() {
            let v = func.blocks[u_id].successors[*idx];
            *idx += 1;
            if v < n && !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            postorder.push(u_id);
            stack.pop();
        }
    }
    postorder.reverse();
    postorder
}

/// Convert `func` into live-pruned Static Single Assignment (SSA) form in place.
pub fn to_ssa(func: &mut ZirFunction) -> DomTree {
    to_ssa_with_mode(func, true)
}

/// Convert `func` into SSA form in place, choosing live-pruned (`pruned = true`) or minimal
/// (`pruned = false`) φ-placement.
pub fn to_ssa_with_mode(func: &mut ZirFunction, pruned: bool) -> DomTree {
    let flag_clobber =
        func.blocks
            .iter()
            .flat_map(|block| &block.insns)
            .find_map(|insn| match insn.op {
                Op::Arm64Condition(_) => Some((Op::Arm64Flags(FlagOperation::Unknown), nzcv())),
                Op::X86Condition(_) => Some((
                    Op::X86Flags(crate::x86::FlagOperation::Unknown),
                    crate::x86::flags(),
                )),
                _ => None,
            });
    if let Some((op, flags)) = flag_clobber {
        // Calls in the middle IR abstract over their bodies. The ABI does not preserve these flags.
        for block in &mut func.blocks {
            let mut index = 0;
            while index < block.insns.len() {
                let instruction = &block.insns[index];
                index += 1;
                if matches!(instruction.op, Op::Call | Op::CallInd) {
                    block.insns.insert(
                        index,
                        ZirInsn {
                            address: instruction.address,
                            op,
                            output: Some(flags.clone()),
                            inputs: vec![],
                            note: None,
                        },
                    );
                    index += 1;
                }
            }
        }
    }
    if func.entry < func.blocks.len() && !func.blocks[func.entry].predecessors.is_empty() {
        let old_entry = func.entry;
        let entry_addr = func.blocks[old_entry].start_address;
        let pre_id = func.blocks.len();
        func.blocks.push(ZirBlock {
            id: pre_id,
            start_address: entry_addr,
            insns: Vec::new(),
            predecessors: Vec::new(),
            successors: vec![old_entry],
        });
        func.blocks[old_entry].predecessors.insert(0, pre_id);
        func.entry = pre_id;
    }
    let dom = DomTree::compute(func);
    if func.blocks.is_empty() {
        func.is_ssa = true;
        return dom;
    }

    if dom.frontiers.iter().any(|frontier| !frontier.is_empty()) {
        insert_phis(func, &dom, pruned);
    }
    rename_block(func.entry, func, &dom, &mut BTreeMap::new());
    normalize_phi_widths(func);
    func.is_ssa = true;
    dom
}

/// Widen `Op::Phi` prototypes whose SSA inputs/uses include a wider (e.g. 64-bit) register view
/// after an earlier narrow (e.g. 32-bit) write to the same architectural register.
fn normalize_phi_widths(func: &mut ZirFunction) {
    let mut max_var_size: BTreeMap<(Space, u64), u16> = BTreeMap::new();
    let mut def_sizes: BTreeMap<(Space, u64, u32), u16> = BTreeMap::new();
    let mut max_use_size: BTreeMap<(Space, u64, u32), u16> = BTreeMap::new();

    for block in &func.blocks {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.is_ssa_trackable() {
                    max_var_size
                        .entry((inp.space, inp.offset))
                        .and_modify(|w| *w = (*w).max(inp.size))
                        .or_insert(inp.size);
                    max_use_size
                        .entry((inp.space, inp.offset, inp.version))
                        .and_modify(|w| *w = (*w).max(inp.size))
                        .or_insert(inp.size);
                }
            }
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
            {
                max_var_size
                    .entry((out.space, out.offset))
                    .and_modify(|w| *w = (*w).max(out.size))
                    .or_insert(out.size);
                if insn.op != Op::Phi && out.version > 0 {
                    def_sizes.insert((out.space, out.offset, out.version), out.size);
                }
            }
        }
    }

    loop {
        let mut changed = false;
        for block in &mut func.blocks {
            for insn in &mut block.insns {
                if insn.op != Op::Phi {
                    continue;
                }
                let Some(out) = &mut insn.output else {
                    continue;
                };
                if out.space != Space::Register {
                    continue;
                }
                let mut max_w = out.size.max(
                    max_use_size
                        .get(&(out.space, out.offset, out.version))
                        .copied()
                        .unwrap_or(0),
                );
                for inp in &insn.inputs {
                    let w = if inp.version == 0 {
                        max_var_size
                            .get(&(inp.space, inp.offset))
                            .copied()
                            .unwrap_or(inp.size)
                            .max(inp.size)
                    } else {
                        def_sizes
                            .get(&(inp.space, inp.offset, inp.version))
                            .copied()
                            .unwrap_or(inp.size)
                    };
                    max_w = max_w.max(w);
                }
                if max_w > out.size || insn.inputs.iter().any(|inp| inp.size != max_w) {
                    out.size = max_w;
                    for inp in &mut insn.inputs {
                        inp.size = max_w;
                    }
                    def_sizes.insert((out.space, out.offset, out.version), max_w);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn insert_phis(func: &mut ZirFunction, dom: &DomTree, pruned: bool) {
    let liveness = if pruned {
        Some(compute_liveness(func))
    } else {
        None
    };

    // Collect persistent variable definitions per block. Temporaries are local to a block.
    let mut defs_by_var: BTreeMap<(Space, u64), (VarNode, BTreeSet<usize>)> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.space != Space::Temp
            {
                let key = out.base_key();
                defs_by_var
                    .entry(key)
                    .or_insert_with(|| (out.with_version(0), BTreeSet::new()))
                    .1
                    .insert(block.id);
            }
        }
    }

    // Insert phi nodes at iterated dominance frontiers, filtered by live_in when pruned.
    let mut phi_placed: BTreeSet<(usize, Space, u64)> = BTreeSet::new();
    let mut total_phis = 0usize;
    'vars: for (&(space, offset), (prototype, def_blocks)) in &defs_by_var {
        let mut worklist: Vec<usize> = def_blocks.iter().copied().collect();
        while let Some(b) = worklist.pop() {
            for &df in &dom.frontiers[b] {
                if let Some(live) = &liveness
                    && !live.budgeted_out
                    && !live
                        .live_in
                        .get(df)
                        .is_some_and(|s| s.contains(&(space, offset)))
                {
                    continue;
                }
                if phi_placed.insert((df, space, offset)) {
                    if total_phis >= MAX_PHI_NODES_PER_FUNCTION {
                        break 'vars;
                    }
                    total_phis += 1;
                    let pred_count = func.blocks[df].predecessors.len();
                    let addr = func.blocks[df].start_address;
                    func.blocks[df].insns.insert(
                        0,
                        ZirInsn {
                            address: addr,
                            op: Op::Phi,
                            output: Some(prototype.clone()),
                            inputs: vec![prototype.clone(); pred_count],
                            note: None,
                        },
                    );
                    if !def_blocks.contains(&df) {
                        worklist.push(df);
                    }
                }
            }
        }
    }
}

#[derive(Default)]
struct Versions {
    last_allocated: u32,
    reaching: u32,
}

fn rename_block(
    entry_id: usize,
    func: &mut ZirFunction,
    dom: &DomTree,
    versions: &mut BTreeMap<(Space, u64), Versions>,
) {
    struct Frame {
        block_id: usize,
        child_idx: usize,
        pushed_keys: Vec<((Space, u64), u32)>,
    }

    let enter_block = |block_id: usize,
                       func: &mut ZirFunction,
                       versions: &mut BTreeMap<(Space, u64), Versions>|
     -> Frame {
        let mut pushed_keys = Vec::new();
        for insn in &mut func.blocks[block_id].insns {
            if insn.op != Op::Phi {
                for input in &mut insn.inputs {
                    if input.is_ssa_trackable() {
                        input.version = versions
                            .get(&input.base_key())
                            .map_or(0, |entry| entry.reaching);
                    }
                }
            }
            if let Some(output) = &mut insn.output
                && output.is_ssa_trackable()
            {
                let key = output.base_key();
                let entry = versions.entry(key).or_default();
                pushed_keys.push((key, entry.reaching));
                entry.last_allocated += 1;
                entry.reaching = entry.last_allocated;
                output.version = entry.reaching;
            }
        }

        let successors = func.blocks[block_id].successors.clone();
        for succ in successors {
            if succ >= func.blocks.len() {
                continue;
            }
            if let Some(pred_idx) = func.blocks[succ]
                .predecessors
                .iter()
                .position(|&p| p == block_id)
            {
                for insn in &mut func.blocks[succ].insns {
                    if insn.op != Op::Phi {
                        break;
                    }
                    if let Some(slot) = insn.inputs.get_mut(pred_idx) {
                        slot.version = versions
                            .get(&slot.base_key())
                            .map_or(0, |entry| entry.reaching);
                    }
                }
            }
        }

        Frame {
            block_id,
            child_idx: 0,
            pushed_keys,
        }
    };

    if entry_id >= func.blocks.len() {
        return;
    }
    let mut stack = vec![enter_block(entry_id, func, versions)];
    while let Some(frame) = stack.last_mut() {
        let bid = frame.block_id;
        if frame.child_idx < dom.children[bid].len() {
            let child = dom.children[bid][frame.child_idx];
            frame.child_idx += 1;
            stack.push(enter_block(child, func, versions));
        } else if let Some(done) = stack.pop() {
            for (key, previous) in done.pushed_keys.into_iter().rev() {
                versions.get_mut(&key).expect("renamed definition").reaching = previous;
            }
        }
    }
}

/// Eliminate `Op::Phi` nodes (out-of-SSA destruction) by inserting sequential copies along
/// incoming edges, splitting critical edges when needed, and coalescing parallel copies.
pub fn eliminate_phis(func: &mut ZirFunction) {
    let orig_block_count = func.blocks.len();
    let mut temp_seq = 0x00F0_0000_u64;
    let mut next_split_addr = func
        .blocks
        .iter()
        .map(|b| b.start_address)
        .max()
        .unwrap_or(0)
        .saturating_add(0x1_0000)
        .max(0xFFFF_0000_0000_0000);

    for bid in 0..orig_block_count {
        if !func.blocks[bid].insns.iter().any(|insn| insn.op == Op::Phi) {
            continue;
        }
        let mut phis = Vec::new();
        let mut remaining = Vec::with_capacity(func.blocks[bid].insns.len());
        for insn in std::mem::take(&mut func.blocks[bid].insns) {
            if insn.op == Op::Phi {
                if let Some(dst) = insn.output {
                    phis.push((dst, insn.inputs));
                }
            } else {
                remaining.push(insn);
            }
        }
        func.blocks[bid].insns = remaining;
        if phis.is_empty() {
            continue;
        }

        let target_addr = func.blocks[bid].start_address;
        let preds = func.blocks[bid].predecessors.clone();
        for (pred_idx, &pred_id) in preds.iter().enumerate() {
            if pred_id >= func.blocks.len() {
                continue;
            }
            let copy_addr = func.blocks[pred_id]
                .insns
                .last()
                .map_or(target_addr, |i| i.address);

            let mut pairs: Vec<(VarNode, VarNode)> = Vec::new();
            for (dst, inputs) in &phis {
                if let Some(src) = inputs.get(pred_idx)
                    && src != dst
                {
                    pairs.push((dst.clone(), src.clone()));
                }
            }
            if pairs.is_empty() {
                continue;
            }

            let mut emitted_copies = schedule_parallel_copies(&pairs, copy_addr, &mut temp_seq);
            let is_critical = func.blocks[pred_id].successors.len() > 1;
            if is_critical {
                let split_id = func.blocks.len();
                let split_addr = next_split_addr;
                next_split_addr = next_split_addr.wrapping_add(0x10);
                emitted_copies.push(ZirInsn {
                    address: split_addr,
                    op: Op::Branch,
                    output: None,
                    inputs: vec![VarNode::constant(target_addr, 8)],
                    note: None,
                });
                func.blocks.push(ZirBlock {
                    id: split_id,
                    start_address: split_addr,
                    insns: emitted_copies,
                    predecessors: vec![pred_id],
                    successors: vec![bid],
                });
                if let Some(term) = func.blocks[pred_id].insns.last_mut() {
                    if term.op == Op::Branch
                        && let Some(tgt) = term.inputs.first_mut()
                        && tgt.space == Space::Constant
                        && tgt.offset == target_addr
                    {
                        tgt.offset = split_addr;
                    } else if term.op == Op::CBranch
                        && let Some(tgt) = term.inputs.get_mut(1)
                        && tgt.space == Space::Constant
                        && tgt.offset == target_addr
                    {
                        tgt.offset = split_addr;
                    }
                }
                for s in &mut func.blocks[pred_id].successors {
                    if *s == bid {
                        *s = split_id;
                    }
                }
                for p in &mut func.blocks[bid].predecessors {
                    if *p == pred_id {
                        *p = split_id;
                    }
                }
            } else {
                insert_copies_before_terminator(&mut func.blocks[pred_id], emitted_copies);
            }
        }
    }
    func.is_ssa = false;
}

fn insert_copies_before_terminator(block: &mut ZirBlock, copies: Vec<ZirInsn>) {
    let pos = block
        .insns
        .iter()
        .rposition(|i| !matches!(i.op, Op::Branch | Op::CBranch | Op::BranchInd | Op::Return))
        .map_or(0, |last| last + 1);
    block.insns.splice(pos..pos, copies);
}

fn schedule_parallel_copies(
    pairs: &[(VarNode, VarNode)],
    address: u64,
    temp_seq: &mut u64,
) -> Vec<ZirInsn> {
    let mut result = Vec::with_capacity(pairs.len());
    let mut resolved_srcs: Vec<(VarNode, VarNode)> = Vec::with_capacity(pairs.len());
    let dst_keys: BTreeSet<(Space, u64, u32)> = pairs
        .iter()
        .map(|(d, _)| (d.space, d.offset, d.version))
        .collect();

    // Break potential write-before-read conflicts cleanly using temporary snapshots.
    for (idx, (dst, src)) in pairs.iter().enumerate() {
        let written_earlier = pairs[..idx].iter().any(|(d, _)| d == src)
            || (src.is_ssa_trackable()
                && dst_keys.contains(&(src.space, src.offset, src.version))
                && pairs.iter().position(|(d, _)| d == src) != Some(idx));
        if written_earlier {
            *temp_seq += 1;
            let mut tmp = VarNode::temp(*temp_seq, src.size);
            tmp.version = 1;
            result.push(ZirInsn {
                address,
                op: Op::Copy,
                output: Some(tmp.clone()),
                inputs: vec![src.clone()],
                note: None,
            });
            resolved_srcs.push((dst.clone(), tmp));
        } else {
            resolved_srcs.push((dst.clone(), src.clone()));
        }
    }

    for (dst, src) in resolved_srcs {
        result.push(ZirInsn {
            address,
            op: Op::Copy,
            output: Some(dst),
            inputs: vec![src],
            note: None,
        });
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;

    #[test]
    fn eliminate_phis_removes_all_phi_nodes_and_preserves_values() {
        let x = VarNode::reg("x0", 8);
        let mut func = ZirFunction {
            name: "diamond".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::reg("cond", 1), VarNode::constant(0x1008, 8)],
                        note: None,
                    }],
                    predecessors: vec![],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1004,
                    insns: vec![ZirInsn {
                        address: 0x1004,
                        op: Op::Copy,
                        output: Some(x.clone()),
                        inputs: vec![VarNode::constant(10, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1008,
                    insns: vec![ZirInsn {
                        address: 0x1008,
                        op: Op::Copy,
                        output: Some(x.clone()),
                        inputs: vec![VarNode::constant(20, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x100c,
                    insns: vec![ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x],
                        note: None,
                    }],
                    predecessors: vec![1, 2],
                    successors: vec![],
                },
            ],
        };
        to_ssa(&mut func);
        eliminate_phis(&mut func);
        assert!(
            func.blocks
                .iter()
                .all(|b| b.insns.iter().all(|i| i.op != Op::Phi))
        );
        assert!(!func.is_ssa);
        assert!(func.blocks[1].insns.iter().any(|i| i.op == Op::Copy));
        assert!(func.blocks[2].insns.iter().any(|i| i.op == Op::Copy));
    }

    #[test]
    fn diamond_cfg_inserts_phi_node_at_merge_block() {
        let x = VarNode::reg("x0", 8);
        let mut func = ZirFunction {
            name: "diamond".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![VarNode::reg("cond", 1), VarNode::constant(0x1008, 8)],
                        note: None,
                    }],
                    predecessors: vec![],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1004,
                    insns: vec![ZirInsn {
                        address: 0x1004,
                        op: Op::Copy,
                        output: Some(x.clone()),
                        inputs: vec![VarNode::constant(1, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1008,
                    insns: vec![ZirInsn {
                        address: 0x1008,
                        op: Op::Copy,
                        output: Some(x.clone()),
                        inputs: vec![VarNode::constant(2, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x100c,
                    insns: vec![ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x.clone()],
                        note: None,
                    }],
                    predecessors: vec![1, 2],
                    successors: vec![],
                },
            ],
        };

        let dom = to_ssa(&mut func);
        assert!(dom.dominates(0, 3));
        assert!(!dom.dominates(1, 3));
        assert_eq!(func.blocks[3].insns[0].op, Op::Phi);
        assert_eq!(func.blocks[3].insns[0].inputs.len(), 2);
        let phi_ver = func.blocks[3].insns[0].output.as_ref().unwrap().version;
        assert_eq!(func.blocks[3].insns[1].inputs[0].version, phi_ver);
    }

    #[test]
    fn normalize_phi_widths_widens_narrow_prototype_when_64bit_arm_reaches_phi() {
        let w8 = VarNode::reg("x8", 4);
        let x8 = VarNode::reg("x8", 8);
        let cond = VarNode::temp(1, 1);

        let mut func = ZirFunction {
            name: "phi_width_test".into(),
            entry: 0,
            architecture: Architecture::Arm64,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        // Earlier 4-byte write causes `insert_phis` prototype to start at size=4
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Copy,
                            output: Some(w8.clone()),
                            inputs: vec![VarNode::constant(0, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cond, VarNode::constant(0x1010, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1008,
                    insns: vec![ZirInsn {
                        address: 0x1008,
                        op: Op::Copy,
                        output: Some(x8.clone()),
                        inputs: vec![VarNode::constant(0x1_0000_1234, 8)],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![2],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1010,
                    insns: vec![ZirInsn {
                        address: 0x1010,
                        op: Op::Return,
                        output: None,
                        inputs: vec![x8.clone()],
                        note: None,
                    }],
                    predecessors: vec![0, 1],
                    successors: vec![],
                },
            ],
        };

        let _dom = to_ssa(&mut func);
        let phi = &func.blocks[2].insns[0];
        assert_eq!(phi.op, Op::Phi);
        assert_eq!(phi.output.as_ref().unwrap().size, 8);
        assert!(phi.inputs.iter().all(|inp| inp.size == 8));
    }

    #[test]
    fn pruned_ssa_omits_dead_diamond_phis_unlike_minimal_ssa() {
        let live = VarNode::reg("rax", 8);
        let dead = VarNode::reg("rcx", 8);
        let flags = VarNode::reg("r10", 8);
        let cond = VarNode::temp(1, 1);

        let template = ZirFunction {
            name: "pruned_vs_minimal".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::CBranch,
                        output: None,
                        inputs: vec![cond, VarNode::constant(0x1008, 8)],
                        note: None,
                    }],
                    predecessors: vec![],
                    successors: vec![1, 2],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1004,
                    insns: vec![
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Copy,
                            output: Some(live.clone()),
                            inputs: vec![VarNode::constant(11, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Copy,
                            output: Some(dead.clone()),
                            inputs: vec![VarNode::constant(99, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::Copy,
                            output: Some(flags.clone()),
                            inputs: vec![VarNode::constant(7, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x1008,
                    insns: vec![
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Copy,
                            output: Some(live.clone()),
                            inputs: vec![VarNode::constant(22, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Copy,
                            output: Some(dead),
                            inputs: vec![VarNode::constant(77, 8)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0],
                    successors: vec![3],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x100c,
                    insns: vec![ZirInsn {
                        address: 0x100c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![live],
                        note: None,
                    }],
                    predecessors: vec![1, 2],
                    successors: vec![],
                },
            ],
        };

        let mut min_fn = template.clone();
        to_ssa_with_mode(&mut min_fn, false);
        let min_phis: usize = min_fn.blocks[3]
            .insns
            .iter()
            .filter(|i| i.op == Op::Phi)
            .count();

        let mut pruned_fn = template;
        to_ssa_with_mode(&mut pruned_fn, true);
        let pruned_phis: Vec<_> = pruned_fn.blocks[3]
            .insns
            .iter()
            .filter(|i| i.op == Op::Phi)
            .collect();

        assert_eq!(min_phis, 3);
        assert_eq!(pruned_phis.len(), 1);
        assert_eq!(
            pruned_phis[0].output.as_ref().unwrap().name.as_deref(),
            Some("rax")
        );
    }

    #[test]
    fn entry_block_loop_receives_phi_and_preserves_update() {
        let r0 = VarNode::reg("r0", 4);
        let cond = VarNode::temp(1, 1);
        let mut func = ZirFunction {
            name: "entry_loop".into(),
            architecture: zeus_core::arch::Architecture::Thumb,
            entry: 0,
            is_ssa: false,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    insns: vec![
                        ZirInsn {
                            address: 0x1000,
                            op: Op::Load,
                            output: Some(VarNode::reg("r3", 1)),
                            inputs: vec![r0.clone()],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1002,
                            op: Op::Ne,
                            output: Some(cond.clone()),
                            inputs: vec![VarNode::reg("r3", 1), VarNode::constant(0, 1)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1004,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![cond, VarNode::constant(0x1006, 4)],
                            note: None,
                        },
                    ],
                    predecessors: vec![1],
                    successors: vec![2, 1],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1006,
                    insns: vec![
                        ZirInsn {
                            address: 0x1006,
                            op: Op::Add,
                            output: Some(r0.clone()),
                            inputs: vec![r0.clone(), VarNode::constant(1, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1008,
                            op: Op::Branch,
                            output: None,
                            inputs: vec![VarNode::constant(0x1000, 4)],
                            note: None,
                        },
                    ],
                    predecessors: vec![0],
                    successors: vec![0],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x100a,
                    insns: vec![ZirInsn {
                        address: 0x100a,
                        op: Op::Return,
                        output: None,
                        inputs: vec![r0],
                        note: None,
                    }],
                    predecessors: vec![0],
                    successors: vec![],
                },
            ],
        };
        to_ssa_with_mode(&mut func, true);
        assert_ne!(func.entry, 0, "expected synthetic entry preheader");
        let phi = func.blocks[0]
            .insns
            .iter()
            .find(|i| i.op == Op::Phi)
            .expect("entry loop header must receive Phi for r0");
        assert_eq!(phi.inputs.len(), 2);
        let backedge_def = func.blocks[1].insns[0].output.as_ref().unwrap().version;
        assert!(
            phi.inputs.iter().any(|inp| inp.version == backedge_def),
            "phi must consume loop backedge r0 update: {:?}",
            phi
        );
    }
}
