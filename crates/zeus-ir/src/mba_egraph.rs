#![forbid(unsafe_code)]
//! Bounded Pure-Rust E-Graph / Equality Saturation Simplifier for Mixed Boolean-Arithmetic (MBA).
//!
//! Models ProMBA-inspired equational rewriting modulo `2^w` over congruence-closed e-classes,
//! paired with bottom-up cost extraction. All rewrites preserve exact `Z / 2^w Z` semantics and
//! outputs remain guarded by `mba::simplify_mba_expr`'s soundness verification gate.

use crate::mba::MbaExpr;
use crate::smt::bv_mask;
use std::collections::{BTreeSet, HashMap};
use std::time::Instant;

type EId = u32;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Hash)]
enum ENode {
    Const(u64),
    Var(usize),
    Neg(EId),
    Not(EId),
    Add(EId, EId),
    Sub(EId, EId),
    Mul(EId, EId),
    And(EId, EId),
    Or(EId, EId),
    Xor(EId, EId),
    Shl(EId, u8),
    LShr(EId, u8),
}

impl ENode {
    #[inline]
    fn children(self) -> [Option<EId>; 2] {
        match self {
            Self::Const(_) | Self::Var(_) => [None, None],
            Self::Neg(a) | Self::Not(a) | Self::Shl(a, _) | Self::LShr(a, _) => [Some(a), None],
            Self::Add(a, b)
            | Self::Sub(a, b)
            | Self::Mul(a, b)
            | Self::And(a, b)
            | Self::Or(a, b)
            | Self::Xor(a, b) => [Some(a), Some(b)],
        }
    }
}

#[derive(Clone, Debug)]
struct EClass {
    nodes: Vec<ENode>,
    parents: Vec<(ENode, EId)>,
    const_val: Option<u64>,
}

#[inline]
fn find_ro(parent: &[EId], mut id: EId) -> EId {
    while parent[id as usize] != id {
        id = parent[id as usize];
    }
    id
}

#[inline]
fn same_pair_ro(parent: &[EId], u: EId, v: EId, a: EId, b: EId) -> bool {
    let (ru, rv) = (find_ro(parent, u), find_ro(parent, v));
    let (ra, rb) = (find_ro(parent, a), find_ro(parent, b));
    (ru == ra && rv == rb) || (ru == rb && rv == ra)
}

#[inline]
fn has_and_ro(parent: &[EId], nodes: &[ENode], a: EId, b: EId) -> bool {
    nodes
        .iter()
        .any(|&n| matches!(n, ENode::And(u, v) if same_pair_ro(parent, u, v, a, b)))
}

struct MbaEGraph {
    parent: Vec<EId>,
    classes: Vec<Option<EClass>>,
    memo: HashMap<ENode, EId>,
    worklist: Vec<EId>,
    width: u8,
    mask: u64,
    max_nodes: usize,
    total_nodes: usize,
}

impl MbaEGraph {
    fn new(width: u8, max_nodes: usize) -> Self {
        let w = width.clamp(1, 64);
        Self {
            parent: Vec::new(),
            classes: Vec::new(),
            memo: HashMap::new(),
            worklist: Vec::new(),
            width: w,
            mask: bv_mask(w),
            max_nodes,
            total_nodes: 0,
        }
    }

    #[inline]
    fn find(&mut self, mut id: EId) -> EId {
        while self.parent[id as usize] != id {
            let p = self.parent[id as usize];
            let gp = self.parent[p as usize];
            self.parent[id as usize] = gp;
            id = gp;
        }
        id
    }

    fn canonicalize(&mut self, node: ENode) -> ENode {
        match node {
            ENode::Const(c) => ENode::Const(c & self.mask),
            ENode::Var(v) => ENode::Var(v),
            ENode::Neg(a) => ENode::Neg(self.find(a)),
            ENode::Not(a) => ENode::Not(self.find(a)),
            ENode::Shl(a, s) => ENode::Shl(self.find(a), s),
            ENode::LShr(a, s) => ENode::LShr(self.find(a), s),
            ENode::Add(a, b) => {
                let (x, y) = (self.find(a), self.find(b));
                if x <= y {
                    ENode::Add(x, y)
                } else {
                    ENode::Add(y, x)
                }
            }
            ENode::Mul(a, b) => {
                let (x, y) = (self.find(a), self.find(b));
                if x <= y {
                    ENode::Mul(x, y)
                } else {
                    ENode::Mul(y, x)
                }
            }
            ENode::And(a, b) => {
                let (x, y) = (self.find(a), self.find(b));
                if x <= y {
                    ENode::And(x, y)
                } else {
                    ENode::And(y, x)
                }
            }
            ENode::Or(a, b) => {
                let (x, y) = (self.find(a), self.find(b));
                if x <= y {
                    ENode::Or(x, y)
                } else {
                    ENode::Or(y, x)
                }
            }
            ENode::Xor(a, b) => {
                let (x, y) = (self.find(a), self.find(b));
                if x <= y {
                    ENode::Xor(x, y)
                } else {
                    ENode::Xor(y, x)
                }
            }
            ENode::Sub(a, b) => ENode::Sub(self.find(a), self.find(b)),
        }
    }

    fn const_of_ro(&self, id: EId) -> Option<u64> {
        let root = find_ro(&self.parent, id);
        self.classes.get(root as usize)?.as_ref()?.const_val
    }

    fn try_eval_node(&self, node: ENode) -> Option<u64> {
        let m = self.mask;
        let w = self.width;
        let val = match node {
            ENode::Const(c) => c,
            ENode::Var(_) => return None,
            ENode::Neg(a) => self.const_of_ro(a)?.wrapping_neg(),
            ENode::Not(a) => !self.const_of_ro(a)?,
            ENode::Add(a, b) => self.const_of_ro(a)?.wrapping_add(self.const_of_ro(b)?),
            ENode::Sub(a, b) => self.const_of_ro(a)?.wrapping_sub(self.const_of_ro(b)?),
            ENode::Mul(a, b) => self.const_of_ro(a)?.wrapping_mul(self.const_of_ro(b)?),
            ENode::And(a, b) => self.const_of_ro(a)? & self.const_of_ro(b)?,
            ENode::Or(a, b) => self.const_of_ro(a)? | self.const_of_ro(b)?,
            ENode::Xor(a, b) => self.const_of_ro(a)? ^ self.const_of_ro(b)?,
            ENode::Shl(a, s) => {
                let av = self.const_of_ro(a)?;
                if s >= w { 0 } else { av << s }
            }
            ENode::LShr(a, s) => {
                let av = self.const_of_ro(a)?;
                if s >= w { 0 } else { av >> s }
            }
        };
        Some(val & m)
    }

    fn add(&mut self, raw: ENode) -> Option<EId> {
        let mut node = self.canonicalize(raw);
        if let Some(c) = self.try_eval_node(node) {
            node = ENode::Const(c);
        }
        if let Some(&id) = self.memo.get(&node) {
            return Some(self.find(id));
        }
        if self.total_nodes >= self.max_nodes {
            return None;
        }
        let id = self.classes.len() as EId;
        let const_val = match node {
            ENode::Const(c) => Some(c),
            _ => None,
        };
        self.parent.push(id);
        self.classes.push(Some(EClass {
            nodes: vec![node],
            parents: Vec::new(),
            const_val,
        }));
        self.total_nodes += 1;
        for ch in node.children().into_iter().flatten() {
            let root = self.find(ch);
            if let Some(cls) = self.classes[root as usize].as_mut() {
                cls.parents.push((node, id));
            }
        }
        self.memo.insert(node, id);
        Some(id)
    }

    fn union(&mut self, a: EId, b: EId) -> EId {
        let mut ra = self.find(a);
        let mut rb = self.find(b);
        if ra == rb {
            return ra;
        }
        let na = self.classes[ra as usize]
            .as_ref()
            .map_or(0, |c| c.nodes.len() + c.parents.len());
        let nb = self.classes[rb as usize]
            .as_ref()
            .map_or(0, |c| c.nodes.len() + c.parents.len());
        if na < nb {
            std::mem::swap(&mut ra, &mut rb);
        }
        self.parent[rb as usize] = ra;
        if let Some(moved) = self.classes[rb as usize].take()
            && let Some(dst) = self.classes[ra as usize].as_mut()
        {
            if dst.const_val.is_none() {
                dst.const_val = moved.const_val;
            }
            dst.nodes.extend(moved.nodes);
            dst.parents.extend(moved.parents);
        }
        self.worklist.push(ra);
        ra
    }

    fn rebuild(&mut self) {
        while !self.worklist.is_empty() {
            let drained = std::mem::take(&mut self.worklist);
            let mut todo: Vec<EId> = drained.into_iter().map(|id| self.find(id)).collect();
            todo.sort_unstable();
            todo.dedup();
            for cid in todo {
                self.repair(cid);
            }
        }
    }

    fn repair(&mut self, cid: EId) {
        let cid = self.find(cid);
        let Some(cls) = self.classes[cid as usize].as_mut() else {
            return;
        };
        let parents = std::mem::take(&mut cls.parents);
        let mut new_parents: HashMap<ENode, EId> = HashMap::new();
        for (pnode, pid) in parents {
            self.memo.remove(&pnode);
            let can = self.canonicalize(pnode);
            let prid = self.find(pid);
            self.memo.insert(can, prid);
            if let Some(&prev) = new_parents.get(&can) {
                let prev_r = self.find(prev);
                if prev_r != prid {
                    self.union(prev_r, prid);
                }
            } else {
                new_parents.insert(can, prid);
            }
        }
        let resolved_parents: Vec<(ENode, EId)> = new_parents
            .into_iter()
            .map(|(pn, pid)| (pn, self.find(pid)))
            .collect();
        let cid_now = self.find(cid);
        if let Some(cls) = self.classes[cid_now as usize].as_mut() {
            cls.nodes.sort();
            cls.nodes.dedup();
            cls.parents.extend(resolved_parents);
        }
    }

    fn insert_mba(&mut self, expr: &MbaExpr) -> Option<EId> {
        let node = match expr {
            MbaExpr::Const(c) => ENode::Const(*c & self.mask),
            MbaExpr::Var(v) => ENode::Var(*v),
            MbaExpr::Neg(a) => ENode::Neg(self.insert_mba(a)?),
            MbaExpr::Not(a) => ENode::Not(self.insert_mba(a)?),
            MbaExpr::Add(a, b) => ENode::Add(self.insert_mba(a)?, self.insert_mba(b)?),
            MbaExpr::Sub(a, b) => ENode::Sub(self.insert_mba(a)?, self.insert_mba(b)?),
            MbaExpr::Mul(a, b) => ENode::Mul(self.insert_mba(a)?, self.insert_mba(b)?),
            MbaExpr::And(a, b) => ENode::And(self.insert_mba(a)?, self.insert_mba(b)?),
            MbaExpr::Or(a, b) => ENode::Or(self.insert_mba(a)?, self.insert_mba(b)?),
            MbaExpr::Xor(a, b) => ENode::Xor(self.insert_mba(a)?, self.insert_mba(b)?),
            MbaExpr::Shl(a, s) => {
                let base = self.insert_mba(a)?;
                if *s >= self.width {
                    ENode::Const(0)
                } else {
                    ENode::Shl(base, *s)
                }
            }
            MbaExpr::LShr(a, s) => {
                let base = self.insert_mba(a)?;
                if *s >= self.width {
                    ENode::Const(0)
                } else {
                    ENode::LShr(base, *s)
                }
            }
            MbaExpr::Lookup(_, _) => return None,
        };
        self.add(node)
    }

    fn queue_union(&mut self, lhs: EId, node: ENode, merges: &mut Vec<(EId, EId)>) {
        if self.total_nodes >= self.max_nodes {
            return;
        }
        if let Some(rhs) = self.add(node) {
            let ra = self.find(lhs);
            let rb = self.find(rhs);
            if ra != rb {
                merges.push((ra, rb));
            }
        }
    }

    fn saturate(&mut self, max_iters: usize, deadline: Instant) {
        for _ in 0..max_iters {
            if Instant::now() >= deadline || self.total_nodes >= self.max_nodes {
                break;
            }
            let snapshot: HashMap<EId, (Option<u64>, Vec<ENode>)> = self
                .classes
                .iter()
                .enumerate()
                .filter_map(|(id, c)| {
                    c.as_ref()
                        .map(|cl| (id as EId, (cl.const_val, cl.nodes.clone())))
                })
                .collect();
            let parent_snap = self.parent.clone();

            let mut merges: Vec<(EId, EId)> = Vec::new();
            let mut order: Vec<EId> = snapshot.keys().copied().collect();
            order.sort_unstable();
            for cid in order {
                if self.total_nodes >= self.max_nodes {
                    break;
                }
                let Some((_, nodes)) = snapshot.get(&cid) else {
                    continue;
                };
                for &node in nodes {
                    if self.total_nodes >= self.max_nodes {
                        break;
                    }
                    self.apply_rules(cid, node, &snapshot, &parent_snap, &mut merges);
                }
            }

            if merges.is_empty() {
                break;
            }
            let mut changed = false;
            for (a, b) in merges {
                let ra = self.find(a);
                let rb = self.find(b);
                if ra != rb {
                    self.union(ra, rb);
                    changed = true;
                }
            }
            self.rebuild();
            if !changed {
                break;
            }
        }
    }

    fn apply_rules(
        &mut self,
        cid: EId,
        node: ENode,
        classes: &HashMap<EId, (Option<u64>, Vec<ENode>)>,
        parents: &[EId],
        merges: &mut Vec<(EId, EId)>,
    ) {
        let m = self.mask;
        let nodes_of = |id: EId| -> &[ENode] {
            let r = find_ro(parents, id);
            classes.get(&r).map_or(&[], |e| e.1.as_slice())
        };
        let const_of = |id: EId| -> Option<u64> {
            let r = find_ro(parents, id);
            classes.get(&r).and_then(|e| e.0)
        };
        let is_const = |id: EId, val: u64| const_of(id) == Some(val & m);

        match node {
            ENode::Neg(a) => {
                let ra = find_ro(parents, a);
                if let Some(c) = const_of(ra) {
                    self.queue_union(cid, ENode::Const(c.wrapping_neg() & m), merges);
                }
                for &inner in nodes_of(ra) {
                    match inner {
                        ENode::Neg(x) => merges.push((cid, x)),
                        ENode::Sub(x, y) => self.queue_union(cid, ENode::Sub(y, x), merges),
                        ENode::Not(x) => {
                            if let Some(one) = self.add(ENode::Const(1)) {
                                self.queue_union(cid, ENode::Add(x, one), merges);
                            }
                        }
                        _ => {}
                    }
                }
            }
            ENode::Not(a) => {
                let ra = find_ro(parents, a);
                if let Some(c) = const_of(ra) {
                    self.queue_union(cid, ENode::Const((!c) & m), merges);
                }
                for &inner in nodes_of(ra) {
                    match inner {
                        ENode::Not(x) => merges.push((cid, x)),
                        ENode::And(x, y) => {
                            if let (Some(nx), Some(ny)) =
                                (self.add(ENode::Not(x)), self.add(ENode::Not(y)))
                            {
                                self.queue_union(cid, ENode::Or(nx, ny), merges);
                            }
                        }
                        ENode::Or(x, y) => {
                            if let (Some(nx), Some(ny)) =
                                (self.add(ENode::Not(x)), self.add(ENode::Not(y)))
                            {
                                self.queue_union(cid, ENode::And(nx, ny), merges);
                            }
                        }
                        _ => {}
                    }
                }
                if self.total_nodes * 2 < self.max_nodes
                    && let (Some(neg_a), Some(one)) =
                        (self.add(ENode::Neg(ra)), self.add(ENode::Const(1)))
                {
                    self.queue_union(cid, ENode::Sub(neg_a, one), merges);
                }
            }
            ENode::LShr(a, s) => {
                let ra = find_ro(parents, a);
                if s == 0 {
                    merges.push((cid, ra));
                } else if u32::from(s) >= u32::from(self.width) || is_const(ra, 0) {
                    self.queue_union(cid, ENode::Const(0), merges);
                } else if let Some(c) = const_of(ra) {
                    self.queue_union(
                        cid,
                        ENode::Const((c & m).wrapping_shr(u32::from(s))),
                        merges,
                    );
                }
            }
            ENode::Shl(a, s) => {
                if s == 0 {
                    merges.push((cid, a));
                } else if s < self.width
                    && s < 63
                    && let Some(factor) = self.add(ENode::Const(1u64 << s))
                {
                    self.queue_union(cid, ENode::Mul(a, factor), merges);
                }
            }
            ENode::Add(a, b) => {
                let (ra, rb) = (find_ro(parents, a), find_ro(parents, b));
                if is_const(ra, 0) {
                    merges.push((cid, rb));
                }
                if is_const(rb, 0) {
                    merges.push((cid, ra));
                }
                if ra == rb
                    && let Some(two) = self.add(ENode::Const(2))
                {
                    self.queue_union(cid, ENode::Mul(ra, two), merges);
                }
                if nodes_of(ra).contains(&ENode::Neg(rb)) || nodes_of(rb).contains(&ENode::Neg(ra))
                {
                    self.queue_union(cid, ENode::Const(0), merges);
                }
                if nodes_of(ra).contains(&ENode::Not(rb)) || nodes_of(rb).contains(&ENode::Not(ra))
                {
                    self.queue_union(cid, ENode::Const(m), merges);
                }
                for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                    for &lnode in nodes_of(lhs) {
                        match lnode {
                            // (x ^ y) + 2*(x & y) -> x + y
                            ENode::Xor(x, y) => {
                                let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                                for &rnode in nodes_of(rhs) {
                                    let is_two_and = match rnode {
                                        ENode::Mul(u, v) => {
                                            (is_const(u, 2)
                                                && has_and_ro(parents, nodes_of(v), rx, ry))
                                                || (is_const(v, 2)
                                                    && has_and_ro(parents, nodes_of(u), rx, ry))
                                        }
                                        ENode::Shl(u, 1) => {
                                            has_and_ro(parents, nodes_of(u), rx, ry)
                                        }
                                        _ => false,
                                    };
                                    if is_two_and {
                                        self.queue_union(cid, ENode::Add(rx, ry), merges);
                                    }
                                }
                            }
                            // (x & y) + (x | y) -> x + y and (x & ~y) + (x & y) -> x
                            ENode::And(x, y) => {
                                let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                                for &rnode in nodes_of(rhs) {
                                    if matches!(rnode, ENode::Or(u, v) if same_pair_ro(parents, u, v, rx, ry))
                                    {
                                        self.queue_union(cid, ENode::Add(rx, ry), merges);
                                    }
                                    if let ENode::And(u, v) = rnode {
                                        let (ru, rv) = (find_ro(parents, u), find_ro(parents, v));
                                        for (p, q) in [(rx, ry), (ry, rx)] {
                                            if (p == ru && nodes_of(q).contains(&ENode::Not(rv)))
                                                || (p == rv
                                                    && nodes_of(q).contains(&ENode::Not(ru)))
                                            {
                                                merges.push((cid, p));
                                            }
                                        }
                                    }
                                }
                            }
                            // (p - q) + q -> p
                            ENode::Sub(p, q) if find_ro(parents, q) == rhs => {
                                merges.push((cid, p));
                            }
                            // Associative cancellation: (p + q) + (-q) -> p, plus Add-const fold
                            ENode::Add(p, q) => {
                                let (rp, rq) = (find_ro(parents, p), find_ro(parents, q));
                                if nodes_of(rhs).contains(&ENode::Neg(rp)) {
                                    merges.push((cid, rq));
                                } else if nodes_of(rhs).contains(&ENode::Neg(rq)) {
                                    merges.push((cid, rp));
                                } else if let (Some(c1), Some(c2)) = (const_of(rq), const_of(rhs))
                                    && let Some(csum) =
                                        self.add(ENode::Const(c1.wrapping_add(c2) & m))
                                {
                                    self.queue_union(cid, ENode::Add(rp, csum), merges);
                                }
                            }
                            // Factoring: (a * b) + (a * c) -> a * (b + c)
                            ENode::Mul(x, y) => {
                                let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                                for &rnode in nodes_of(rhs) {
                                    if let ENode::Mul(u, v) = rnode {
                                        let (ru, rv) = (find_ro(parents, u), find_ro(parents, v));
                                        for (common, b1, b2) in [
                                            (rx, ry, (ru == rx).then_some(rv)),
                                            (rx, ry, (rv == rx).then_some(ru)),
                                            (ry, rx, (ru == ry).then_some(rv)),
                                            (ry, rx, (rv == ry).then_some(ru)),
                                        ] {
                                            if let Some(b2) = b2
                                                && let Some(sum) = self.add(ENode::Add(b1, b2))
                                            {
                                                self.queue_union(
                                                    cid,
                                                    ENode::Mul(common, sum),
                                                    merges,
                                                );
                                            }
                                        }
                                    }
                                }
                                if let Some(c) = const_of(ry)
                                    && rx == rhs
                                    && let Some(c1) = self.add(ENode::Const(c.wrapping_add(1) & m))
                                {
                                    self.queue_union(cid, ENode::Mul(rx, c1), merges);
                                }
                                if let Some(c) = const_of(rx)
                                    && ry == rhs
                                    && let Some(c1) = self.add(ENode::Const(c.wrapping_add(1) & m))
                                {
                                    self.queue_union(cid, ENode::Mul(ry, c1), merges);
                                }
                            }
                            _ => {}
                        }
                    }
                }
                for &rnode in nodes_of(rb) {
                    if let ENode::Neg(x) = rnode {
                        self.queue_union(cid, ENode::Sub(ra, x), merges);
                    }
                }
                for &lnode in nodes_of(ra) {
                    if let ENode::Neg(x) = lnode {
                        self.queue_union(cid, ENode::Sub(rb, x), merges);
                    }
                }
                if self.total_nodes * 2 < self.max_nodes {
                    for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                        for &lnode in nodes_of(lhs) {
                            if let ENode::Add(x, y) = lnode
                                && let Some(yz) = self.add(ENode::Add(y, rhs))
                            {
                                self.queue_union(cid, ENode::Add(x, yz), merges);
                            }
                        }
                    }
                }
            }
            ENode::Sub(a, b) => {
                let (ra, rb) = (find_ro(parents, a), find_ro(parents, b));
                if ra == rb {
                    self.queue_union(cid, ENode::Const(0), merges);
                }
                if is_const(rb, 0) {
                    merges.push((cid, ra));
                }
                if is_const(ra, 0) {
                    self.queue_union(cid, ENode::Neg(rb), merges);
                }
                if is_const(rb, 1) {
                    for &lnode in nodes_of(ra) {
                        if let ENode::Neg(x) = lnode {
                            self.queue_union(cid, ENode::Not(x), merges);
                        }
                    }
                }
                if self.total_nodes + 16 < self.max_nodes
                    && let Some(nb) = self.add(ENode::Neg(rb))
                {
                    self.queue_union(cid, ENode::Add(ra, nb), merges);
                }
                for &lnode in nodes_of(ra) {
                    match lnode {
                        ENode::Add(p, q) => {
                            let (rp, rq) = (find_ro(parents, p), find_ro(parents, q));
                            // (p + q) - q -> p
                            if rq == rb {
                                merges.push((cid, rp));
                            } else if rp == rb {
                                merges.push((cid, rq));
                            }
                            // (x + y) - 2*(x & y) -> x ^ y
                            for &rnode in nodes_of(rb) {
                                let is_two_and = match rnode {
                                    ENode::Mul(u, v) => {
                                        (is_const(u, 2) && has_and_ro(parents, nodes_of(v), rp, rq))
                                            || (is_const(v, 2)
                                                && has_and_ro(parents, nodes_of(u), rp, rq))
                                    }
                                    ENode::Shl(u, 1) => has_and_ro(parents, nodes_of(u), rp, rq),
                                    _ => false,
                                };
                                if is_two_and {
                                    self.queue_union(cid, ENode::Xor(rp, rq), merges);
                                }
                            }
                        }
                        // (x | y) - (x & y) -> x ^ y
                        ENode::Or(x, y) => {
                            let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                            for &rnode in nodes_of(rb) {
                                if matches!(rnode, ENode::And(u, v) if same_pair_ro(parents, u, v, rx, ry))
                                {
                                    self.queue_union(cid, ENode::Xor(rx, ry), merges);
                                }
                            }
                        }
                        // 2*(x | y) - (x ^ y) -> x + y and (a * b) - (a * c) -> a * (b - c)
                        ENode::Mul(u, v) => {
                            let (ru, rv) = (find_ro(parents, u), find_ro(parents, v));
                            let or_pair = if is_const(ru, 2) {
                                nodes_of(rv).iter().find_map(|&n| match n {
                                    ENode::Or(x, y) => {
                                        Some((find_ro(parents, x), find_ro(parents, y)))
                                    }
                                    _ => None,
                                })
                            } else if is_const(rv, 2) {
                                nodes_of(ru).iter().find_map(|&n| match n {
                                    ENode::Or(x, y) => {
                                        Some((find_ro(parents, x), find_ro(parents, y)))
                                    }
                                    _ => None,
                                })
                            } else {
                                None
                            };
                            if let Some((rx, ry)) = or_pair {
                                for &rnode in nodes_of(rb) {
                                    if matches!(rnode, ENode::Xor(p, q) if same_pair_ro(parents, p, q, rx, ry))
                                    {
                                        self.queue_union(cid, ENode::Add(rx, ry), merges);
                                    }
                                }
                            }
                            for &rnode in nodes_of(rb) {
                                if let ENode::Mul(p, q) = rnode {
                                    let (rp, rq) = (find_ro(parents, p), find_ro(parents, q));
                                    for (common, b1, b2) in [
                                        (ru, rv, (rp == ru).then_some(rq)),
                                        (ru, rv, (rq == ru).then_some(rp)),
                                        (rv, ru, (rp == rv).then_some(rq)),
                                        (rv, ru, (rq == rv).then_some(rp)),
                                    ] {
                                        if let Some(b2) = b2
                                            && let Some(diff) = self.add(ENode::Sub(b1, b2))
                                        {
                                            self.queue_union(cid, ENode::Mul(common, diff), merges);
                                        }
                                    }
                                }
                            }
                        }
                        // (x ^ y) - 2*(~x & y) -> x - y
                        ENode::Xor(x, y) => {
                            let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                            for &rnode in nodes_of(rb) {
                                let two_inner = match rnode {
                                    ENode::Mul(u, v) if is_const(u, 2) => Some(v),
                                    ENode::Mul(u, v) if is_const(v, 2) => Some(u),
                                    ENode::Shl(u, 1) => Some(u),
                                    _ => None,
                                };
                                if let Some(inner) = two_inner {
                                    for &inode in nodes_of(inner) {
                                        if let ENode::And(p, q) = inode {
                                            let (rp, rq) =
                                                (find_ro(parents, p), find_ro(parents, q));
                                            if (nodes_of(rp).contains(&ENode::Not(rx)) && rq == ry)
                                                || (nodes_of(rq).contains(&ENode::Not(rx))
                                                    && rp == ry)
                                            {
                                                self.queue_union(cid, ENode::Sub(rx, ry), merges);
                                            } else if (nodes_of(rp).contains(&ENode::Not(ry))
                                                && rq == rx)
                                                || (nodes_of(rq).contains(&ENode::Not(ry))
                                                    && rp == rx)
                                            {
                                                self.queue_union(cid, ENode::Sub(ry, rx), merges);
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        // (x & ~y) - (~x & y) -> x - y
                        ENode::And(p, q) => {
                            let (rp, rq) = (find_ro(parents, p), find_ro(parents, q));
                            for (x_cand, ny_cand) in [(rp, rq), (rq, rp)] {
                                for &ny_node in nodes_of(ny_cand) {
                                    if let ENode::Not(y_cand) = ny_node {
                                        let ry = find_ro(parents, y_cand);
                                        for &rnode in nodes_of(rb) {
                                            if let ENode::And(u, v) = rnode {
                                                let (ru, rv) =
                                                    (find_ro(parents, u), find_ro(parents, v));
                                                if (ru == ry
                                                    && nodes_of(rv).contains(&ENode::Not(x_cand)))
                                                    || (rv == ry
                                                        && nodes_of(ru)
                                                            .contains(&ENode::Not(x_cand)))
                                                {
                                                    self.queue_union(
                                                        cid,
                                                        ENode::Sub(x_cand, ry),
                                                        merges,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }
            ENode::Mul(a, b) => {
                let (ra, rb) = (find_ro(parents, a), find_ro(parents, b));
                if is_const(ra, 0) || is_const(rb, 0) {
                    self.queue_union(cid, ENode::Const(0), merges);
                }
                if is_const(ra, 1) {
                    merges.push((cid, rb));
                }
                if is_const(rb, 1) {
                    merges.push((cid, ra));
                }
                if is_const(ra, m) {
                    self.queue_union(cid, ENode::Neg(rb), merges);
                }
                if is_const(rb, m) {
                    self.queue_union(cid, ENode::Neg(ra), merges);
                }
                if self.total_nodes * 2 < self.max_nodes {
                    for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                        for &rnode in nodes_of(rhs) {
                            match rnode {
                                ENode::Add(x, y) => {
                                    if let (Some(lx), Some(ly)) =
                                        (self.add(ENode::Mul(lhs, x)), self.add(ENode::Mul(lhs, y)))
                                    {
                                        self.queue_union(cid, ENode::Add(lx, ly), merges);
                                    }
                                }
                                ENode::Sub(x, y) => {
                                    if let (Some(lx), Some(ly)) =
                                        (self.add(ENode::Mul(lhs, x)), self.add(ENode::Mul(lhs, y)))
                                    {
                                        self.queue_union(cid, ENode::Sub(lx, ly), merges);
                                    }
                                }
                                _ => {}
                            }
                        }
                    }
                    for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                        for &lnode in nodes_of(lhs) {
                            if let ENode::Mul(x, y) = lnode
                                && let Some(yz) = self.add(ENode::Mul(y, rhs))
                            {
                                self.queue_union(cid, ENode::Mul(x, yz), merges);
                            }
                        }
                    }
                }
            }
            ENode::And(a, b) => {
                let (ra, rb) = (find_ro(parents, a), find_ro(parents, b));
                if ra == rb {
                    merges.push((cid, ra));
                }
                if is_const(ra, 0) || is_const(rb, 0) {
                    self.queue_union(cid, ENode::Const(0), merges);
                }
                if is_const(ra, m) {
                    merges.push((cid, rb));
                }
                if is_const(rb, m) {
                    merges.push((cid, ra));
                }
                if nodes_of(ra).contains(&ENode::Not(rb)) || nodes_of(rb).contains(&ENode::Not(ra))
                {
                    self.queue_union(cid, ENode::Const(0), merges);
                }
                if self.total_nodes * 2 < self.max_nodes {
                    for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                        for &lnode in nodes_of(lhs) {
                            if let ENode::And(x, y) = lnode
                                && let Some(yz) = self.add(ENode::And(y, rhs))
                            {
                                self.queue_union(cid, ENode::And(x, yz), merges);
                            }
                        }
                    }
                }
            }
            ENode::Or(a, b) => {
                let (ra, rb) = (find_ro(parents, a), find_ro(parents, b));
                if ra == rb {
                    merges.push((cid, ra));
                }
                if is_const(ra, 0) {
                    merges.push((cid, rb));
                }
                if is_const(rb, 0) {
                    merges.push((cid, ra));
                }
                if is_const(ra, m) || is_const(rb, m) {
                    self.queue_union(cid, ENode::Const(m), merges);
                }
                if nodes_of(ra).contains(&ENode::Not(rb)) || nodes_of(rb).contains(&ENode::Not(ra))
                {
                    self.queue_union(cid, ENode::Const(m), merges);
                }
                for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                    for &lnode in nodes_of(lhs) {
                        if let ENode::Xor(x, y) = lnode {
                            let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                            if has_and_ro(parents, nodes_of(rhs), rx, ry) {
                                self.queue_union(cid, ENode::Or(rx, ry), merges);
                            }
                        } else if let ENode::And(p, q) = lnode {
                            let (rp, rq) = (find_ro(parents, p), find_ro(parents, q));
                            for (x_cand, ny_cand) in [(rp, rq), (rq, rp)] {
                                for &ny_node in nodes_of(ny_cand) {
                                    if let ENode::Not(y_cand) = ny_node {
                                        let ry = find_ro(parents, y_cand);
                                        if has_and_ro(parents, nodes_of(rhs), x_cand, ry) {
                                            merges.push((cid, x_cand));
                                        }
                                        for &rnode in nodes_of(rhs) {
                                            if let ENode::And(u, v) = rnode {
                                                let (ru, rv) =
                                                    (find_ro(parents, u), find_ro(parents, v));
                                                if (ru == ry
                                                    && nodes_of(rv).contains(&ENode::Not(x_cand)))
                                                    || (rv == ry
                                                        && nodes_of(ru)
                                                            .contains(&ENode::Not(x_cand)))
                                                {
                                                    self.queue_union(
                                                        cid,
                                                        ENode::Xor(x_cand, ry),
                                                        merges,
                                                    );
                                                }
                                            }
                                        }
                                    }
                                }
                            }
                        }
                    }
                }
                if self.total_nodes * 2 < self.max_nodes {
                    for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                        for &lnode in nodes_of(lhs) {
                            if let ENode::Or(x, y) = lnode
                                && let Some(yz) = self.add(ENode::Or(y, rhs))
                            {
                                self.queue_union(cid, ENode::Or(x, yz), merges);
                            }
                        }
                    }
                }
            }
            ENode::Xor(a, b) => {
                let (ra, rb) = (find_ro(parents, a), find_ro(parents, b));
                if ra == rb {
                    self.queue_union(cid, ENode::Const(0), merges);
                }
                if is_const(ra, 0) {
                    merges.push((cid, rb));
                }
                if is_const(rb, 0) {
                    merges.push((cid, ra));
                }
                if is_const(ra, m) {
                    self.queue_union(cid, ENode::Not(rb), merges);
                }
                if is_const(rb, m) {
                    self.queue_union(cid, ENode::Not(ra), merges);
                }
                if nodes_of(ra).contains(&ENode::Not(rb)) || nodes_of(rb).contains(&ENode::Not(ra))
                {
                    self.queue_union(cid, ENode::Const(m), merges);
                }
                for (lhs, rhs) in [(ra, rb), (rb, ra)] {
                    for &lnode in nodes_of(lhs) {
                        if let ENode::Xor(p, q) = lnode {
                            let (rp, rq) = (find_ro(parents, p), find_ro(parents, q));
                            if rq == rhs {
                                merges.push((cid, rp));
                            } else if rp == rhs {
                                merges.push((cid, rq));
                            } else if self.total_nodes * 2 < self.max_nodes
                                && let Some(qr) = self.add(ENode::Xor(rq, rhs))
                            {
                                self.queue_union(cid, ENode::Xor(rp, qr), merges);
                            }
                        } else if let ENode::And(x, y) = lnode {
                            let (rx, ry) = (find_ro(parents, x), find_ro(parents, y));
                            for &rnode in nodes_of(rhs) {
                                if matches!(rnode, ENode::Or(u, v) if same_pair_ro(parents, u, v, rx, ry))
                                {
                                    self.queue_union(cid, ENode::Xor(rx, ry), merges);
                                }
                            }
                        }
                    }
                }
            }
            ENode::Const(_) | ENode::Var(_) => {}
        }
    }

    fn extract_best(&mut self, root: EId) -> MbaExpr {
        let root = self.find(root);
        let n = self.classes.len();
        let mut best_cost: Vec<usize> = vec![usize::MAX; n];
        let mut best_node: Vec<Option<ENode>> = vec![None; n];

        let max_passes = (n * 2).clamp(8, 256);
        for _ in 0..max_passes {
            let mut changed = false;
            for cid in 0..n {
                let Some(cls) = self.classes[cid].as_ref() else {
                    continue;
                };
                for &node in &cls.nodes {
                    let cost = match node.children() {
                        [None, None] => 1usize,
                        [Some(a), None] => {
                            let ra = find_ro(&self.parent, a) as usize;
                            let ca = best_cost[ra];
                            if ca == usize::MAX {
                                continue;
                            }
                            1usize.saturating_add(ca)
                        }
                        [Some(a), Some(b)] => {
                            let ra = find_ro(&self.parent, a) as usize;
                            let rb = find_ro(&self.parent, b) as usize;
                            let (ca, cb) = (best_cost[ra], best_cost[rb]);
                            if ca == usize::MAX || cb == usize::MAX {
                                continue;
                            }
                            1usize.saturating_add(ca).saturating_add(cb)
                        }
                        [None, Some(_)] => continue,
                    };
                    if cost < best_cost[cid] {
                        best_cost[cid] = cost;
                        best_node[cid] = Some(node);
                        changed = true;
                    }
                }
            }
            if !changed {
                break;
            }
        }

        let mut visiting = BTreeSet::new();
        self.reconstruct(root, &best_node, &mut visiting)
            .unwrap_or(MbaExpr::Const(0))
    }

    fn reconstruct(
        &self,
        cid: EId,
        best_node: &[Option<ENode>],
        visiting: &mut BTreeSet<EId>,
    ) -> Option<MbaExpr> {
        let r = find_ro(&self.parent, cid);
        if !visiting.insert(r) {
            return None;
        }
        let node = (*best_node.get(r as usize)?)?;
        let out = match node {
            ENode::Const(c) => MbaExpr::Const(c),
            ENode::Var(v) => MbaExpr::Var(v),
            ENode::Neg(a) => MbaExpr::Neg(Box::new(self.reconstruct(a, best_node, visiting)?)),
            ENode::Not(a) => MbaExpr::Not(Box::new(self.reconstruct(a, best_node, visiting)?)),
            ENode::Shl(a, s) => {
                MbaExpr::Shl(Box::new(self.reconstruct(a, best_node, visiting)?), s)
            }
            ENode::LShr(a, s) => {
                MbaExpr::LShr(Box::new(self.reconstruct(a, best_node, visiting)?), s)
            }
            ENode::Add(a, b) => MbaExpr::Add(
                Box::new(self.reconstruct(a, best_node, visiting)?),
                Box::new(self.reconstruct(b, best_node, visiting)?),
            ),
            ENode::Sub(a, b) => MbaExpr::Sub(
                Box::new(self.reconstruct(a, best_node, visiting)?),
                Box::new(self.reconstruct(b, best_node, visiting)?),
            ),
            ENode::Mul(a, b) => MbaExpr::Mul(
                Box::new(self.reconstruct(a, best_node, visiting)?),
                Box::new(self.reconstruct(b, best_node, visiting)?),
            ),
            ENode::And(a, b) => MbaExpr::And(
                Box::new(self.reconstruct(a, best_node, visiting)?),
                Box::new(self.reconstruct(b, best_node, visiting)?),
            ),
            ENode::Or(a, b) => MbaExpr::Or(
                Box::new(self.reconstruct(a, best_node, visiting)?),
                Box::new(self.reconstruct(b, best_node, visiting)?),
            ),
            ENode::Xor(a, b) => MbaExpr::Xor(
                Box::new(self.reconstruct(a, best_node, visiting)?),
                Box::new(self.reconstruct(b, best_node, visiting)?),
            ),
        };
        visiting.remove(&r);
        Some(out)
    }
}

/// Bounded e-graph equality saturation over `MbaExpr` modulo `2^width`.
pub(crate) fn egraph_simplify(expr: &MbaExpr, width: u8, deadline: Instant) -> Option<MbaExpr> {
    let orig_cost = expr.cost();
    if !(4..=512).contains(&orig_cost) {
        return None;
    }
    let mut eg = MbaEGraph::new(width, 2048);
    let root = eg.insert_mba(expr)?;
    eg.saturate(10, deadline);
    let extracted = eg.extract_best(root);
    (extracted.cost() < orig_cost).then_some(extracted)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::mba::{MbaConfig, eval_mba, simplify_mba_expr};

    #[test]
    fn egraph_collapses_nested_nonlinear_mba_and_cancels_squares() {
        let x = MbaExpr::Var(0);
        let y = MbaExpr::Var(1);
        // ((x ^ y) + 2*(x & y)) * ((x | y) - (x & y)) + ((y * y) - (y * y))
        // -> (x + y) * (x ^ y)
        let add_xy = MbaExpr::Add(
            Box::new(MbaExpr::Xor(Box::new(x.clone()), Box::new(y.clone()))),
            Box::new(MbaExpr::Mul(
                Box::new(MbaExpr::Const(2)),
                Box::new(MbaExpr::And(Box::new(x.clone()), Box::new(y.clone()))),
            )),
        );
        let xor_xy = MbaExpr::Sub(
            Box::new(MbaExpr::Or(Box::new(x.clone()), Box::new(y.clone()))),
            Box::new(MbaExpr::And(Box::new(x.clone()), Box::new(y.clone()))),
        );
        let prod = MbaExpr::Mul(Box::new(add_xy), Box::new(xor_xy));
        let y2 = MbaExpr::Mul(Box::new(y.clone()), Box::new(y.clone()));
        let zero_y2 = MbaExpr::Sub(Box::new(y2.clone()), Box::new(y2));
        let expr = MbaExpr::Add(Box::new(prod), Box::new(zero_y2));

        let dl = Instant::now() + std::time::Duration::from_millis(500);
        let simp = egraph_simplify(&expr, 32, dl).expect("egraph simplified nested nonlinear MBA");
        assert!(
            simp.cost() < expr.cost(),
            "{} vs {}",
            simp.cost(),
            expr.cost()
        );
        for a in [0u64, 1, 7, 0x1234_5678, 0xFFFF_FFFF] {
            for b in [0u64, 2, 19, 0x8765_4321, 0xFFFF_FFFF] {
                assert_eq!(eval_mba(&expr, &[a, b], 32), eval_mba(&simp, &[a, b], 32));
            }
        }

        // Full SMT-verified MBA pipeline collapses ((x^y)+2*(x&y)) * ((x&~y)-(~x&y)) + y*y -> x*x
        let add_xy2 = MbaExpr::Add(
            Box::new(MbaExpr::Xor(Box::new(x.clone()), Box::new(y.clone()))),
            Box::new(MbaExpr::Mul(
                Box::new(MbaExpr::Const(2)),
                Box::new(MbaExpr::And(Box::new(x.clone()), Box::new(y.clone()))),
            )),
        );
        let sub_xy2 = MbaExpr::Sub(
            Box::new(MbaExpr::And(
                Box::new(x.clone()),
                Box::new(MbaExpr::Not(Box::new(y.clone()))),
            )),
            Box::new(MbaExpr::And(
                Box::new(MbaExpr::Not(Box::new(x))),
                Box::new(y.clone()),
            )),
        );
        let y_sq = MbaExpr::Mul(Box::new(y.clone()), Box::new(y));
        let full = MbaExpr::Add(
            Box::new(MbaExpr::Mul(Box::new(add_xy2), Box::new(sub_xy2))),
            Box::new(y_sq),
        );
        let res = simplify_mba_expr(&full, 32, &MbaConfig::default());
        assert!(res.changed, "{res:?}");
        assert!(
            res.simplified_cost <= 3,
            "expected collapse to x*x, got {res:?}"
        );
    }

    #[test]
    fn egraph_handles_associativity_lshr_and_not_neg_identity() {
        let dl = || Instant::now() + std::time::Duration::from_secs(3);
        let x = MbaExpr::Var(0);
        let y = MbaExpr::Var(1);
        let z = MbaExpr::Var(2);

        // ~x - (-x - 1) -> 0
        let not_neg = MbaExpr::Sub(
            Box::new(MbaExpr::Not(Box::new(x.clone()))),
            Box::new(MbaExpr::Sub(
                Box::new(MbaExpr::Neg(Box::new(x.clone()))),
                Box::new(MbaExpr::Const(1)),
            )),
        );
        let s1 = egraph_simplify(&not_neg, 32, dl()).expect("simplify ~x - (-x - 1)");
        assert_eq!(s1, MbaExpr::Const(0));

        // ((x ^ y) ^ z) ^ (x ^ (y ^ z)) -> 0 via associativity
        let xor_assoc = MbaExpr::Xor(
            Box::new(MbaExpr::Xor(
                Box::new(MbaExpr::Xor(Box::new(x.clone()), Box::new(y.clone()))),
                Box::new(z.clone()),
            )),
            Box::new(MbaExpr::Xor(
                Box::new(x.clone()),
                Box::new(MbaExpr::Xor(Box::new(y), Box::new(z))),
            )),
        );
        let s2 = egraph_simplify(&xor_assoc, 32, dl()).expect("simplify xor associativity");
        assert_eq!(s2, MbaExpr::Const(0));

        // ((x >> 0) + (y >> 32)) + (x ^ x) -> x
        let lshr_test = MbaExpr::Add(
            Box::new(MbaExpr::Add(
                Box::new(MbaExpr::LShr(Box::new(x.clone()), 0)),
                Box::new(MbaExpr::LShr(Box::new(MbaExpr::Var(1)), 32)),
            )),
            Box::new(MbaExpr::Xor(Box::new(x.clone()), Box::new(x.clone()))),
        );
        let s3 = egraph_simplify(&lshr_test, 32, dl()).expect("simplify lshr rules");
        assert_eq!(s3, x);
    }
}
