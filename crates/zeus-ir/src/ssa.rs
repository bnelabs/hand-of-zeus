//! Cooper–Harvey–Kennedy Dominator Tree + Cytron et al. Minimal SSA construction.

use crate::ir::{Op, Space, VarNode, ZirFunction, ZirInsn};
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

fn compute_rpo(func: &ZirFunction) -> Vec<usize> {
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
    let dom = DomTree::compute(func);
    if func.blocks.is_empty() {
        func.is_ssa = true;
        return dom;
    }

    // 1. Collect all trackable variable definitions per block
    let mut defs_by_var: BTreeMap<(Space, u64), (VarNode, BTreeSet<usize>)> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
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

    // 2. Insert Phi nodes at iterated dominance frontiers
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

    // 3. Rename definitions and uses via dominator tree DFS
    let mut counters: BTreeMap<(Space, u64), u32> = BTreeMap::new();
    let mut stacks: BTreeMap<(Space, u64), Vec<u32>> = BTreeMap::new();
    rename_block(func.entry, func, &dom, &mut counters, &mut stacks);
    func.is_ssa = true;
    dom
}

fn rename_block(
    block_id: usize,
    func: &mut ZirFunction,
    dom: &DomTree,
    counters: &mut BTreeMap<(Space, u64), u32>,
    stacks: &mut BTreeMap<(Space, u64), Vec<u32>>,
) {
    let mut pushed_keys = Vec::new();

    for insn in &mut func.blocks[block_id].insns {
        // Rename uses for non-Phi instructions first
        if insn.op != Op::Phi {
            for input in &mut insn.inputs {
                if input.is_ssa_trackable() {
                    let ver = stacks
                        .get(&input.base_key())
                        .and_then(|s| s.last().copied())
                        .unwrap_or(0);
                    input.version = ver;
                }
            }
        }
        // Assign fresh SSA version to output definition
        if let Some(output) = &mut insn.output
            && output.is_ssa_trackable()
        {
            let key = output.base_key();
            let next = counters.entry(key).or_insert(0);
            *next += 1;
            let version = *next;
            output.version = version;
            stacks.entry(key).or_default().push(version);
            pushed_keys.push(key);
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
                    let ver = stacks
                        .get(&slot.base_key())
                        .and_then(|s| s.last().copied())
                        .unwrap_or(0);
                    slot.version = ver;
                }
            }
        }
    }

    // Recurse on dominator-tree children
    for &child in &dom.children[block_id] {
        rename_block(child, func, dom, counters, stacks);
    }

    // Pop versions defined in this block
    for key in pushed_keys {
        if let Some(stack) = stacks.get_mut(&key) {
            stack.pop();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ir::ZirBlock;
    use zeus_core::arch::Architecture;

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
}
