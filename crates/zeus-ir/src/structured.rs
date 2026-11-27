//! Pure-Rust Cooper-Harvey-Kennedy dominator, post-dominator, natural-loop, and structured AST recovery.

use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum CfgTermKind {
    Fallthrough,
    CondBranch {
        true_target: usize,
        false_target: usize,
    },
    Switch {
        cases: Vec<(Vec<i64>, usize)>,
        default: Option<usize>,
    },
    Return,
    Throw,
    UncondJump(usize),
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CfgNode {
    pub id: usize,
    pub succs: Vec<usize>,
    pub preds: Vec<usize>,
    pub kind: CfgTermKind,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum Region {
    Block(usize),
    Seq(Vec<Region>),
    IfElse {
        head: usize,
        negate_cond: bool,
        then_body: Box<Region>,
        else_body: Option<Box<Region>>,
    },
    While {
        header: usize,
        negate_cond: bool,
        body: Box<Region>,
    },
    DoWhile {
        body: Box<Region>,
        latch: usize,
        negate_cond: bool,
    },
    Switch {
        head: usize,
        cases: Vec<(Vec<i64>, Region)>,
        default: Option<Box<Region>>,
    },
    Break,
    Continue,
    Goto(usize),
}

#[derive(Clone, Debug)]
pub struct NaturalLoop {
    pub header: usize,
    pub latches: Vec<usize>,
    pub body: BTreeSet<usize>,
    pub exits: BTreeSet<usize>,
}

#[derive(Clone, Debug)]
pub struct StructuredCfg {
    pub region: Region,
    pub idom: Vec<Option<usize>>,
    pub ipdom: Vec<Option<usize>>,
    pub loop_count: usize,
}

/// Compute Cooper-Harvey-Kennedy iterative dominators and post-dominators, detect natural loops,
/// and structure a CFG into high-level AST `Region`s with `Goto` only for irreducible edges.
pub fn structure_cfg(nodes: &[CfgNode], entry: usize) -> StructuredCfg {
    let n = nodes.len();
    if n == 0 || entry >= n {
        return StructuredCfg {
            region: Region::Seq(Vec::new()),
            idom: Vec::new(),
            ipdom: Vec::new(),
            loop_count: 0,
        };
    }

    let idom = compute_idom(nodes, entry);
    let ipdom = compute_ipdom(nodes, &idom, entry);
    let loops = find_natural_loops(nodes, &idom, entry);
    let loop_count = loops.len();

    let loop_by_header: BTreeMap<usize, NaturalLoop> =
        loops.into_iter().map(|lp| (lp.header, lp)).collect();

    let mut ctx = StructCtx {
        nodes,
        ipdom: &ipdom,
        loop_by_header: &loop_by_header,
        emitted: BTreeSet::new(),
    };
    let stops = BTreeSet::new();
    let region = simplify_region(ctx.build(entry, &stops, None, None));

    StructuredCfg {
        region,
        idom,
        ipdom,
        loop_count,
    }
}

fn postorder_dfs(nodes: &[CfgNode], entry: usize) -> Vec<usize> {
    let mut visited = vec![false; nodes.len()];
    let mut po = Vec::with_capacity(nodes.len());
    // Explicit stack of (node, next_succ_index) so deep CFGs never overflow the call stack.
    let mut stack = vec![(entry, 0usize)];
    visited[entry] = true;
    while let Some((u, idx)) = stack.last_mut() {
        let cur = *u;
        let cur_idx = *idx;
        if cur_idx < nodes[cur].succs.len() {
            *idx += 1;
            let v = nodes[cur].succs[cur_idx];
            if v < nodes.len() && !visited[v] {
                visited[v] = true;
                stack.push((v, 0));
            }
        } else {
            po.push(cur);
            stack.pop();
        }
    }
    po
}

fn chk_intersect(mut b1: usize, mut b2: usize, po_num: &[usize], idom: &[Option<usize>]) -> usize {
    let mut guard = 0usize;
    let limit = po_num.len().saturating_mul(2).max(16);
    while b1 != b2 && guard < limit {
        guard += 1;
        while po_num[b1] < po_num[b2] {
            if let Some(next) = idom[b1] {
                if next == b1 {
                    return b1;
                }
                b1 = next;
            } else {
                return b2;
            }
        }
        while po_num[b2] < po_num[b1] {
            if let Some(next) = idom[b2] {
                if next == b2 {
                    return b2;
                }
                b2 = next;
            } else {
                return b1;
            }
        }
    }
    b1
}

fn compute_idom(nodes: &[CfgNode], entry: usize) -> Vec<Option<usize>> {
    let n = nodes.len();
    let po = postorder_dfs(nodes, entry);
    let mut po_num = vec![usize::MAX; n];
    for (idx, &node) in po.iter().enumerate() {
        po_num[node] = idx;
    }

    let mut idom = vec![None; n];
    idom[entry] = Some(entry);

    let mut changed = true;
    while changed {
        changed = false;
        for &b in po.iter().rev() {
            if b == entry {
                continue;
            }
            let mut new_idom: Option<usize> = None;
            for &p in &nodes[b].preds {
                if p < n && po_num[p] != usize::MAX && idom[p].is_some() {
                    new_idom = Some(match new_idom {
                        None => p,
                        Some(cur) => chk_intersect(p, cur, &po_num, &idom),
                    });
                }
            }
            if let Some(ni) = new_idom
                && idom[b] != Some(ni)
            {
                idom[b] = Some(ni);
                changed = true;
            }
        }
    }
    idom
}

fn compute_ipdom(
    nodes: &[CfgNode],
    idom_fwd: &[Option<usize>],
    entry: usize,
) -> Vec<Option<usize>> {
    let n = nodes.len();
    let virtual_exit = n;
    let mut rev_succs = vec![Vec::new(); n + 1];
    let mut rev_preds = vec![Vec::new(); n + 1];

    let mut has_exit = false;
    for (u, node) in nodes.iter().enumerate() {
        if idom_fwd[u].is_none() {
            continue;
        }
        let is_exit =
            matches!(node.kind, CfgTermKind::Return | CfgTermKind::Throw) || node.succs.is_empty();
        if is_exit {
            has_exit = true;
            rev_succs[virtual_exit].push(u);
            rev_preds[u].push(virtual_exit);
        }
        for &v in &node.succs {
            if v < n && idom_fwd[v].is_some() {
                rev_succs[v].push(u);
                rev_preds[u].push(v);
            }
        }
    }
    if !has_exit {
        // Connect nodes without forward successors outside cycles to virtual exit as fallback.
        for (u, node) in nodes.iter().enumerate() {
            if idom_fwd[u].is_some() && node.succs.iter().all(|&s| s == entry || s == u) {
                rev_succs[virtual_exit].push(u);
                rev_preds[u].push(virtual_exit);
                has_exit = true;
            }
        }
        if !has_exit {
            return vec![None; n];
        }
    }

    let rev_nodes: Vec<CfgNode> = (0..=n)
        .map(|i| CfgNode {
            id: i,
            succs: rev_succs[i].clone(),
            preds: rev_preds[i].clone(),
            kind: CfgTermKind::Fallthrough,
        })
        .collect();
    let rev_idom = compute_idom(&rev_nodes, virtual_exit);
    rev_idom[..n]
        .iter()
        .map(|&d| d.filter(|&target| target != virtual_exit))
        .collect()
}

pub fn dominates(idom: &[Option<usize>], entry: usize, a: usize, mut b: usize) -> bool {
    if a == b {
        return idom.get(a).copied().flatten().is_some();
    }
    let mut guard = 0usize;
    let limit = idom.len().saturating_add(2);
    while guard < limit {
        guard += 1;
        if b == a {
            return true;
        }
        if b == entry {
            return a == entry;
        }
        let Some(next) = idom.get(b).copied().flatten() else {
            return false;
        };
        if next == b {
            return false;
        }
        b = next;
    }
    false
}

fn find_natural_loops(nodes: &[CfgNode], idom: &[Option<usize>], entry: usize) -> Vec<NaturalLoop> {
    let mut grouped: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
    for u in nodes {
        if idom.get(u.id).copied().flatten().is_none() {
            continue;
        }
        for &v in &u.succs {
            if v < nodes.len() && dominates(idom, entry, v, u.id) {
                grouped.entry(v).or_default().push(u.id);
            }
        }
    }

    let mut result = Vec::with_capacity(grouped.len());
    for (header, latches) in grouped {
        let mut body = BTreeSet::new();
        body.insert(header);
        let mut work = Vec::new();
        for &latch in &latches {
            if body.insert(latch) {
                work.push(latch);
            }
        }
        while let Some(cur) = work.pop() {
            for &p in &nodes[cur].preds {
                if p < nodes.len() && idom[p].is_some() && body.insert(p) {
                    work.push(p);
                }
            }
        }
        let mut exits = BTreeSet::new();
        for &b in &body {
            for &s in &nodes[b].succs {
                if !body.contains(&s) {
                    exits.insert(s);
                }
            }
        }
        result.push(NaturalLoop {
            header,
            latches,
            body,
            exits,
        });
    }
    result
}

struct StructCtx<'a> {
    nodes: &'a [CfgNode],
    ipdom: &'a [Option<usize>],
    loop_by_header: &'a BTreeMap<usize, NaturalLoop>,
    emitted: BTreeSet<usize>,
}

impl<'a> StructCtx<'a> {
    fn build(
        &mut self,
        node: usize,
        stops: &BTreeSet<usize>,
        active_loop: Option<&NaturalLoop>,
        skip_loop_header: Option<usize>,
    ) -> Region {
        if node >= self.nodes.len() {
            return Region::Seq(Vec::new());
        }
        if let Some(lp) = active_loop {
            if node == lp.header && skip_loop_header != Some(node) {
                return Region::Continue;
            }
            if lp.exits.contains(&node) {
                return Region::Break;
            }
        }
        if stops.contains(&node) {
            return Region::Seq(Vec::new());
        }
        if self.emitted.contains(&node) && skip_loop_header != Some(node) {
            return Region::Goto(node);
        }

        // Loop structuring when entering a loop header from outside (or after entering it).
        if skip_loop_header != Some(node)
            && let Some(lp) = self.loop_by_header.get(&node)
        {
            return self.build_loop(lp, stops);
        }

        self.emitted.insert(node);
        let cfg_node = &self.nodes[node];
        match &cfg_node.kind {
            CfgTermKind::Return | CfgTermKind::Throw => Region::Block(node),
            CfgTermKind::Fallthrough => {
                let mut seq = vec![Region::Block(node)];
                if let Some(&next) = cfg_node.succs.first() {
                    seq.push(self.build(next, stops, active_loop, None));
                }
                Region::Seq(seq)
            }
            CfgTermKind::UncondJump(tgt) => {
                let mut seq = vec![Region::Block(node)];
                seq.push(self.build(*tgt, stops, active_loop, None));
                Region::Seq(seq)
            }
            CfgTermKind::CondBranch {
                true_target,
                false_target,
            } => {
                // If this conditional branch is inside `active_loop` and jumps back to header as a do-while latch:
                if let Some(lp) = active_loop
                    && skip_loop_header != Some(node)
                    && ((*true_target == lp.header && lp.exits.contains(false_target))
                        || (*false_target == lp.header && lp.exits.contains(true_target)))
                {
                    return Region::Block(node);
                }

                let merge = self.ipdom.get(node).copied().flatten().filter(|&m| {
                    m != node
                        && !stops.contains(&m)
                        && !active_loop.is_some_and(|lp| !lp.body.contains(&m) && m != node)
                });
                let mut inner_stops = stops.clone();
                if let Some(m) = merge {
                    inner_stops.insert(m);
                }

                let tt = *true_target;
                let ft = *false_target;
                let t_empty = inner_stops.contains(&tt)
                    || active_loop.is_some_and(|lp| {
                        lp.exits.contains(&tt)
                            && ft != lp.header
                            && lp.body.contains(&ft)
                            && tt == merge.unwrap_or(usize::MAX)
                    });
                let f_empty = inner_stops.contains(&ft);

                let region = if t_empty && !f_empty {
                    let then_body = Box::new(self.build(ft, &inner_stops, active_loop, None));
                    Region::IfElse {
                        head: node,
                        negate_cond: true,
                        then_body,
                        else_body: None,
                    }
                } else if (f_empty && !t_empty) || tt == ft {
                    let then_body = Box::new(self.build(tt, &inner_stops, active_loop, None));
                    Region::IfElse {
                        head: node,
                        negate_cond: false,
                        then_body,
                        else_body: None,
                    }
                } else {
                    let then_body = Box::new(self.build(tt, &inner_stops, active_loop, None));
                    let else_reg = self.build(ft, &inner_stops, active_loop, None);
                    let else_body = if matches!(&else_reg, Region::Seq(v) if v.is_empty()) {
                        None
                    } else {
                        Some(Box::new(else_reg))
                    };
                    Region::IfElse {
                        head: node,
                        negate_cond: false,
                        then_body,
                        else_body,
                    }
                };

                if let Some(m) = merge {
                    let cont = self.build(m, stops, active_loop, None);
                    Region::Seq(vec![region, cont])
                } else {
                    region
                }
            }
            CfgTermKind::Switch { cases, default } => {
                let merge = self.ipdom.get(node).copied().flatten().filter(|&m| {
                    m != node
                        && !stops.contains(&m)
                        && !active_loop.is_some_and(|lp| !lp.body.contains(&m))
                });
                let mut inner_stops = stops.clone();
                if let Some(m) = merge {
                    inner_stops.insert(m);
                }

                // Deduplicate case regions sharing the exact same target block inside one switch cleanly.
                let mut target_groups: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
                let mut order = Vec::new();
                for (keys, tgt) in cases {
                    if !target_groups.contains_key(tgt) {
                        order.push(*tgt);
                    }
                    target_groups
                        .entry(*tgt)
                        .or_default()
                        .extend(keys.iter().copied());
                }

                let mut case_regions = Vec::new();
                for tgt in order {
                    let keys = target_groups.remove(&tgt).unwrap_or_default();
                    let body = if inner_stops.contains(&tgt) {
                        Region::Break
                    } else {
                        self.build(tgt, &inner_stops, active_loop, None)
                    };
                    case_regions.push((keys, body));
                }
                let def_reg = default.and_then(|d| {
                    if inner_stops.contains(&d) {
                        None
                    } else {
                        Some(Box::new(self.build(d, &inner_stops, active_loop, None)))
                    }
                });

                let sw = Region::Switch {
                    head: node,
                    cases: case_regions,
                    default: def_reg,
                };
                if let Some(m) = merge {
                    let cont = self.build(m, stops, active_loop, None);
                    Region::Seq(vec![sw, cont])
                } else {
                    sw
                }
            }
        }
    }

    fn build_loop(&mut self, lp: &NaturalLoop, stops: &BTreeSet<usize>) -> Region {
        let header = lp.header;
        let primary_exit = lp.exits.iter().next().copied();
        let mut loop_stops = stops.clone();
        loop_stops.extend(&lp.exits);

        let h_node = &self.nodes[header];
        // Check while-loop shape: header itself conditionally branches between inside-loop and exit.
        if let CfgTermKind::CondBranch {
            true_target,
            false_target,
        } = h_node.kind
        {
            let t_in = lp.body.contains(&true_target);
            let f_in = lp.body.contains(&false_target);
            if t_in != f_in {
                self.emitted.insert(header);
                let (negate_cond, body_entry, exit_tgt) = if t_in {
                    (false, true_target, false_target)
                } else {
                    (true, false_target, true_target)
                };
                let body = Box::new(self.build(body_entry, &loop_stops, Some(lp), None));
                let loop_reg = Region::While {
                    header,
                    negate_cond,
                    body,
                };
                if !stops.contains(&exit_tgt) {
                    let after = self.build(exit_tgt, stops, None, None);
                    return Region::Seq(vec![loop_reg, after]);
                }
                return loop_reg;
            }
        }

        // Check do-while shape: single latch with a conditional branch back to header and an exit outside loop.
        if lp.latches.len() == 1 {
            let latch = lp.latches[0];
            if let CfgTermKind::CondBranch {
                true_target,
                false_target,
            } = self.nodes[latch].kind
            {
                let t_hdr = true_target == header;
                let f_hdr = false_target == header;
                if t_hdr != f_hdr {
                    let (negate_cond, exit_tgt) = if t_hdr {
                        (false, false_target)
                    } else {
                        (true, true_target)
                    };
                    let body = Box::new(self.build(header, &loop_stops, Some(lp), Some(header)));
                    let loop_reg = Region::DoWhile {
                        body,
                        latch,
                        negate_cond,
                    };
                    if !stops.contains(&exit_tgt) {
                        let after = self.build(exit_tgt, stops, None, None);
                        return Region::Seq(vec![loop_reg, after]);
                    }
                    return loop_reg;
                }
            }
        }

        // General loop fallback (`while (true)` over body starting at header).
        let body = Box::new(self.build(header, &loop_stops, Some(lp), Some(header)));
        let loop_reg = Region::While {
            header,
            negate_cond: false,
            body,
        };
        if let Some(ex) = primary_exit
            && !stops.contains(&ex)
        {
            let after = self.build(ex, stops, None, None);
            return Region::Seq(vec![loop_reg, after]);
        }
        loop_reg
    }
}

fn simplify_region(reg: Region) -> Region {
    match reg {
        Region::Seq(items) => {
            let mut flat = Vec::with_capacity(items.len());
            for item in items {
                match simplify_region(item) {
                    Region::Seq(inner) => flat.extend(inner),
                    other => flat.push(other),
                }
            }
            if flat.len() == 1 {
                flat.pop().unwrap()
            } else {
                Region::Seq(flat)
            }
        }
        Region::IfElse {
            head,
            negate_cond,
            then_body,
            else_body,
        } => Region::IfElse {
            head,
            negate_cond,
            then_body: Box::new(simplify_region(*then_body)),
            else_body: else_body.map(|e| Box::new(simplify_region(*e))),
        },
        Region::While {
            header,
            negate_cond,
            body,
        } => Region::While {
            header,
            negate_cond,
            body: Box::new(simplify_region(*body)),
        },
        Region::DoWhile {
            body,
            latch,
            negate_cond,
        } => Region::DoWhile {
            body: Box::new(simplify_region(*body)),
            latch,
            negate_cond,
        },
        Region::Switch {
            head,
            cases,
            default,
        } => Region::Switch {
            head,
            cases: cases
                .into_iter()
                .map(|(k, r)| (k, simplify_region(r)))
                .collect(),
            default: default.map(|d| Box::new(simplify_region(*d))),
        },
        other => other,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn mk_cfg(specs: &[(Vec<usize>, CfgTermKind)]) -> Vec<CfgNode> {
        let mut nodes: Vec<CfgNode> = specs
            .iter()
            .enumerate()
            .map(|(id, (succs, kind))| CfgNode {
                id,
                succs: succs.clone(),
                preds: Vec::new(),
                kind: kind.clone(),
            })
            .collect();
        for u in 0..nodes.len() {
            let succs = nodes[u].succs.clone();
            for v in succs {
                nodes[v].preds.push(u);
            }
        }
        nodes
    }

    #[test]
    fn structures_diamond_if_else_and_nested_if() {
        // 0 -> (1, 2); 1 -> 3; 2 -> 3; 3 -> return
        let cfg = mk_cfg(&[
            (
                vec![1, 2],
                CfgTermKind::CondBranch {
                    true_target: 1,
                    false_target: 2,
                },
            ),
            (vec![3], CfgTermKind::UncondJump(3)),
            (vec![3], CfgTermKind::Fallthrough),
            (vec![], CfgTermKind::Return),
        ]);
        let res = structure_cfg(&cfg, 0);
        assert_eq!(res.ipdom[0], Some(3));
        assert_eq!(res.loop_count, 0);
        assert_eq!(
            res.region,
            Region::Seq(vec![
                Region::IfElse {
                    head: 0,
                    negate_cond: false,
                    then_body: Box::new(Region::Block(1)),
                    else_body: Some(Box::new(Region::Block(2))),
                },
                Region::Block(3),
            ])
        );
    }

    #[test]
    fn structures_while_and_do_while_loops() {
        // while: 0 -> 1; 1(cond) -> (2, 3); 2 -> 1; 3 -> return
        let while_cfg = mk_cfg(&[
            (vec![1], CfgTermKind::Fallthrough),
            (
                vec![2, 3],
                CfgTermKind::CondBranch {
                    true_target: 2,
                    false_target: 3,
                },
            ),
            (vec![1], CfgTermKind::UncondJump(1)),
            (vec![], CfgTermKind::Return),
        ]);
        let wres = structure_cfg(&while_cfg, 0);
        assert_eq!(wres.loop_count, 1);
        assert!(matches!(
            wres.region,
            Region::Seq(ref v) if v.iter().any(|r| matches!(r, Region::While { header: 1, .. }))
        ));

        // do-while: 0 -> 1; 1 -> 2; 2(latch) -> (1, 3); 3 -> return
        let do_cfg = mk_cfg(&[
            (vec![1], CfgTermKind::Fallthrough),
            (vec![2], CfgTermKind::Fallthrough),
            (
                vec![1, 3],
                CfgTermKind::CondBranch {
                    true_target: 1,
                    false_target: 3,
                },
            ),
            (vec![], CfgTermKind::Return),
        ]);
        let dres = structure_cfg(&do_cfg, 0);
        assert_eq!(dres.loop_count, 1);
        assert!(matches!(
            dres.region,
            Region::Seq(ref v) if v.iter().any(|r| matches!(r, Region::DoWhile { latch: 2, .. }))
        ));
    }

    #[test]
    fn structures_switch_cases_and_irreducible_goto() {
        let sw_cfg = mk_cfg(&[
            (
                vec![1, 2, 3],
                CfgTermKind::Switch {
                    cases: vec![(vec![0, 1], 1), (vec![2], 2)],
                    default: Some(3),
                },
            ),
            (vec![4], CfgTermKind::UncondJump(4)),
            (vec![4], CfgTermKind::UncondJump(4)),
            (vec![4], CfgTermKind::Fallthrough),
            (vec![], CfgTermKind::Return),
        ]);
        let sres = structure_cfg(&sw_cfg, 0);
        assert!(matches!(
            sres.region,
            Region::Seq(ref v) if matches!(v.first(), Some(Region::Switch { head: 0, cases, .. }) if cases.len() == 2)
        ));

        // Irreducible double-entry cycle: 0 -> (1, 2), 1 -> 2, 2 -> (1, 3), 3 -> return
        let irr_cfg = mk_cfg(&[
            (
                vec![1, 2],
                CfgTermKind::CondBranch {
                    true_target: 1,
                    false_target: 2,
                },
            ),
            (vec![2], CfgTermKind::Fallthrough),
            (
                vec![1, 3],
                CfgTermKind::CondBranch {
                    true_target: 1,
                    false_target: 3,
                },
            ),
            (vec![], CfgTermKind::Return),
        ]);
        let ires = structure_cfg(&irr_cfg, 0);
        fn has_goto(r: &Region) -> bool {
            match r {
                Region::Goto(_) => true,
                Region::Seq(v) => v.iter().any(has_goto),
                Region::IfElse {
                    then_body,
                    else_body,
                    ..
                } => has_goto(then_body) || else_body.as_deref().is_some_and(has_goto),
                Region::While { body, .. } | Region::DoWhile { body, .. } => has_goto(body),
                Region::Switch { cases, default, .. } => {
                    cases.iter().any(|(_, c)| has_goto(c))
                        || default.as_deref().is_some_and(has_goto)
                }
                _ => false,
            }
        }
        assert!(has_goto(&ires.region));
    }
}
