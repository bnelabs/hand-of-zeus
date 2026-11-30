//! Cooper–Harvey–Kennedy Dominator Tree + Cytron et al. Minimal SSA construction.

use crate::arm64::{FlagOperation, nzcv};
use crate::ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug)]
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
    let mut visited = vec![false; func.blocks.len()];
    let mut postorder = Vec::with_capacity(func.blocks.len());
    fn dfs(func: &ZirFunction, u: usize, visited: &mut [bool], postorder: &mut Vec<usize>) {
        if visited[u] {
            return;
        }
        visited[u] = true;
        for &v in &func.blocks[u].successors {
            if v < func.blocks.len() {
                dfs(func, v, visited, postorder);
            }
        }
        postorder.push(u);
    }
    dfs(func, func.entry, &mut visited, &mut postorder);
    postorder.reverse();
    postorder
}

/// Convert `func` into minimal Static Single Assignment (SSA) form in place.
pub fn to_ssa(func: &mut ZirFunction) -> DomTree {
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
    let dom = DomTree::compute(func);
    if func.blocks.is_empty() {
        func.is_ssa = true;
        return dom;
    }

    if dom.frontiers.iter().any(|frontier| !frontier.is_empty()) {
        insert_phis(func, &dom);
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

fn insert_phis(func: &mut ZirFunction, dom: &DomTree) {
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

    // Insert phi nodes at iterated dominance frontiers.
    let mut phi_placed: BTreeSet<(usize, Space, u64)> = BTreeSet::new();
    for (&(space, offset), (prototype, def_blocks)) in &defs_by_var {
        let mut worklist: Vec<usize> = def_blocks.iter().copied().collect();
        while let Some(b) = worklist.pop() {
            for &df in &dom.frontiers[b] {
                if phi_placed.insert((df, space, offset)) {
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
    block_id: usize,
    func: &mut ZirFunction,
    dom: &DomTree,
    versions: &mut BTreeMap<(Space, u64), Versions>,
) {
    let mut pushed_keys = Vec::new();

    for insn in &mut func.blocks[block_id].insns {
        // Rename uses for non-Phi instructions first
        if insn.op != Op::Phi {
            for input in &mut insn.inputs {
                if input.is_ssa_trackable() {
                    input.version = versions
                        .get(&input.base_key())
                        .map_or(0, |entry| entry.reaching);
                }
            }
        }
        // Assign fresh SSA version to output definition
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

    // Fill Phi operands in successor blocks corresponding to `block_id`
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

    // Recurse on dominator-tree children
    for &child in &dom.children[block_id] {
        rename_block(child, func, dom, versions);
    }

    // Restore the incoming versions, including multiple definitions of one register.
    for (key, previous) in pushed_keys.into_iter().rev() {
        versions.get_mut(&key).expect("renamed definition").reaching = previous;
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
}
