use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian};
use zeus_ir::{DomTree, Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};

type Key = (Space, u64, u32);

fn key(value: &VarNode) -> Key {
    (value.space, value.offset, value.version)
}

#[derive(Clone, Debug, Serialize)]
pub struct Bounds {
    pub guard: u64,
    pub table: u64,
    pub entry_bytes: u16,
    pub first_case: i64,
    pub last_case: i64,
    pub index_bits: u16,
    pub out_of_range_target: u64,
}

#[derive(Clone, Debug)]
pub(crate) struct Switch {
    pub bounds: Bounds,
    pub selector: VarNode,
    pub targets: BTreeMap<u64, Vec<i64>>,
    pub has_default: bool,
    guard_block: usize,
    dispatch_block: usize,
}

pub(crate) fn recover(analysis: &Analysis, function: &ZirFunction) -> BTreeMap<u64, Switch> {
    let definitions: BTreeMap<_, _> = function
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let output = insn.output.as_ref()?;
            (output.version != 0).then_some((key(output), insn))
        })
        .collect();
    function
        .blocks
        .iter()
        .filter_map(|block| {
            let jump = block.insns.last().filter(|insn| insn.op == Op::BranchInd)?;
            let switch = recognize(analysis, function, &definitions, block, jump)?;
            Some((jump.address, switch))
        })
        .collect()
}

fn recognize(
    analysis: &Analysis,
    function: &ZirFunction,
    definitions: &BTreeMap<Key, &ZirInsn>,
    block: &ZirBlock,
    jump: &ZirInsn,
) -> Option<Switch> {
    let [predecessor] = block.predecessors.as_slice() else {
        return None;
    };
    let guard_block = &function.blocks[*predecessor];
    let guard = guard_block
        .insns
        .last()
        .filter(|insn| insn.op == Op::CBranch)?;
    let [fallthrough, taken] = guard_block.successors.as_slice() else {
        return None;
    };
    if block.successors.len() < 2 || fallthrough == taken {
        return None;
    }
    if guard.inputs.get(1)?.offset != function.blocks[*taken].start_address {
        return None;
    }
    let in_range_taken = *taken == block.id;
    let default = if in_range_taken {
        *fallthrough
    } else if *fallthrough == block.id {
        *taken
    } else {
        return None;
    };
    let default_target = function.blocks[default].start_address;
    let compare = definitions.get(&key(guard.inputs.first()?))?;
    let [left, right] = compare.inputs.as_slice() else {
        return None;
    };
    let (index, bound) = if in_range_taken {
        (left, right)
    } else {
        (right, left)
    };
    if bound.space != Space::Constant
        || index.space == Space::Constant
        || !matches!(index.size, 1 | 2 | 4 | 8)
    {
        return None;
    }
    let entries = match (compare.op, in_range_taken) {
        (Op::ULt, false) | (Op::ULe, true) => bound.offset.checked_add(1)?,
        (Op::ULe, false) | (Op::ULt, true) => bound.offset,
        _ => return None,
    };
    if !(2..=512).contains(&entries) {
        return None;
    }
    let (mut selector, mut bias) = (index.clone(), 0);
    if let Some(definition) = definitions.get(&key(index))
        && let [value, delta] = definition.inputs.as_slice()
        && delta.space == Space::Constant
        && value.space != Space::Constant
        && definition.output.as_ref()?.size == index.size
        && matches!(definition.op, Op::Add | Op::Sub)
    {
        selector = value.clone();
        selector.size = index.size;
        bias = if definition.op == Op::Add {
            delta.offset.wrapping_neg()
        } else {
            delta.offset
        };
    }
    let label = |entry| signed(mask(bias.wrapping_add(entry), index.size), index.size);
    let first_case = label(0);
    let last_case = label(entries - 1);
    if last_case.checked_sub(first_case)? != entries as i64 - 1 {
        return None;
    }

    let targets: BTreeSet<_> = block
        .successors
        .iter()
        .map(|&id| function.blocks[id].start_address)
        .collect();
    let mut observed = BTreeMap::<u64, Vec<i64>>::new();
    let mut table = None::<(u64, u16)>;
    for entry in 0..entries {
        let mut evaluation = Evaluation {
            analysis,
            definitions,
            index: key(index),
            index_bytes: index.size,
            entry,
            remaining: 128,
            read: None,
        };
        let destination = evaluation.read(jump.inputs.first()?)?;
        if !targets.contains(&destination) {
            return None;
        }
        let read = evaluation.read?;
        let (start, width) = *table.get_or_insert(read);
        if read != (start.checked_add(entry * u64::from(width))?, width) {
            return None;
        }
        observed.entry(destination).or_default().push(label(entry));
    }
    if !observed.keys().eq(targets.iter()) {
        return None;
    }
    let (table, entry_bytes) = table?;
    Some(Switch {
        bounds: Bounds {
            guard: guard.address,
            table,
            entry_bytes,
            first_case,
            last_case,
            index_bits: index.size * 8,
            out_of_range_target: default_target,
        },
        selector,
        targets: observed,
        has_default: false,
        guard_block: *predecessor,
        dispatch_block: block.id,
    })
}

/// Fold a proven out-of-range guard into the presentation CFG. Memory SSA
/// retains the original lookup and branch. Phi inputs still correspond to
/// the original incoming values when the default is also a table entry.
pub(crate) fn fold_guards(
    function: &mut ZirFunction,
    switches: &mut BTreeMap<u64, Switch>,
) -> bool {
    let mut changed = false;
    for table in switches.values_mut() {
        if fold_guard(function, table).is_some() {
            table.has_default = true;
            changed = true;
        }
    }
    changed
}

fn fold_guard(function: &mut ZirFunction, table: &Switch) -> Option<()> {
    let guard = table.guard_block;
    let dispatch = table.dispatch_block;
    let [first, second] = function.blocks[guard].successors.as_slice() else {
        return None;
    };
    let default = if *first == dispatch {
        *second
    } else if *second == dispatch {
        *first
    } else {
        return None;
    };
    let block = &function.blocks[dispatch];
    let [branch] = block.insns.as_slice() else {
        // A live operation in the dispatch block must remain conditional.
        return None;
    };
    if block.predecessors != [guard]
        || function.blocks[default].start_address != table.bounds.out_of_range_target
        || branch.op != Op::BranchInd
        || function.blocks[guard].insns.last()?.op != Op::CBranch
    {
        return None;
    }
    let branch = branch.clone();
    let mut cases = block.successors.clone();
    if cases.contains(&guard)
        || cases.contains(&dispatch)
        || default == guard
        || default == dispatch
    {
        return None;
    }
    let mut edits = Vec::with_capacity(cases.len());
    for &target in &cases {
        let block = &function.blocks[target];
        if block
            .insns
            .iter()
            .any(|insn| insn.op == Op::Phi && insn.inputs.len() != block.predecessors.len())
        {
            return None;
        }
        let prior = block.predecessors.iter().position(|&id| id == dispatch)?;
        let shared = block.predecessors.iter().position(|&id| id == guard);
        if let Some(other) = shared
            && (target != default
                || block
                    .insns
                    .iter()
                    .filter(|insn| insn.op == Op::Phi)
                    .any(|phi| phi.inputs.get(prior) != phi.inputs.get(other)))
        {
            return None;
        }
        edits.push((target, prior, shared.is_some()));
    }
    if !cases.contains(&default) {
        cases.push(default);
    }
    for (target, prior, shared) in edits {
        let block = &mut function.blocks[target];
        if shared {
            block.predecessors.remove(prior);
            for phi in block.insns.iter_mut().filter(|insn| insn.op == Op::Phi) {
                phi.inputs.remove(prior);
            }
        } else {
            block.predecessors[prior] = guard;
        }
    }
    let before = &mut function.blocks[guard];
    *before.insns.last_mut()? = branch;
    before.successors = cases;
    let removed = &mut function.blocks[dispatch];
    removed.predecessors.clear();
    removed.successors.clear();
    removed.insns.clear();
    Some(())
}

struct Evaluation<'a> {
    analysis: &'a Analysis,
    definitions: &'a BTreeMap<Key, &'a ZirInsn>,
    index: Key,
    index_bytes: u16,
    entry: u64,
    remaining: usize,
    read: Option<(u64, u16)>,
}

impl Evaluation<'_> {
    fn read(&mut self, value: &VarNode) -> Option<u64> {
        self.remaining = self.remaining.checked_sub(1)?;
        if value.space == Space::Constant {
            return Some(mask(value.offset, value.size));
        }
        if key(value) == self.index {
            if value.size > self.index_bytes
                && (self.index_bytes != 4
                    || (self.index.2 != 0
                        && self
                            .definitions
                            .get(&self.index)
                            .and_then(|definition| definition.output.as_ref())
                            .is_none_or(|output| output.size != 4))
                    || (self.index.2 == 0
                        && !matches!(
                            self.analysis.layout.architecture,
                            Architecture::Arm64 | Architecture::X86_64
                        )))
            {
                // A comparison of the low word says nothing about the source register's high bits.
                return None;
            }
            return Some(mask(self.entry, value.size));
        }
        let definition = self.definitions.get(&key(value))?;
        if definition.note.as_deref() == Some("addr_of") {
            return None;
        }
        let first = definition.inputs.first()?;
        let width = definition.output.as_ref()?.size;
        if !matches!(width, 1 | 2 | 4 | 8) {
            return None;
        }
        let a = self.read(first)?;
        let raw = match definition.op {
            Op::Copy | Op::ZExt | Op::Trunc => a,
            Op::SExt => signed(a, first.size) as u64,
            Op::Load => self.load(a, width)?,
            op => {
                let b = self.read(definition.inputs.get(1)?)?;
                match op {
                    Op::Add => a.wrapping_add(b),
                    Op::Sub => a.wrapping_sub(b),
                    Op::Mul => a.wrapping_mul(b),
                    Op::Shl => a.checked_shl(u32::try_from(b).ok()?)?,
                    Op::LShr => a.checked_shr(u32::try_from(b).ok()?)?,
                    Op::AShr => {
                        let shift = u32::try_from(b).ok()?;
                        if shift >= 64 {
                            return None;
                        }
                        (signed(a, width) >> shift) as u64
                    }
                    _ => return None,
                }
            }
        };
        Some(mask(mask(raw, width), value.size))
    }

    fn load(&mut self, address: u64, width: u16) -> Option<u64> {
        let section = self.analysis.layout.section(address)?;
        if section.writable
            || !section.contains_file_address(address.checked_add(u64::from(width) - 1)?)
            || self.read.replace((address, width)).is_some()
        {
            return None;
        }
        let bytes = self.analysis.bytes_at(address, usize::from(width));
        if bytes.len() != usize::from(width) {
            return None;
        }
        let mut raw = [0; 8];
        Some(match self.analysis.layout.endian {
            Endian::Little => {
                raw[..bytes.len()].copy_from_slice(bytes);
                u64::from_le_bytes(raw)
            }
            Endian::Big => {
                raw[8 - bytes.len()..].copy_from_slice(bytes);
                u64::from_be_bytes(raw)
            }
        })
    }
}

fn mask(value: u64, bytes: u16) -> u64 {
    match bytes {
        1 => value & 0xff,
        2 => value & 0xffff,
        4 => value & 0xffff_ffff,
        _ => value,
    }
}

fn signed(value: u64, bytes: u16) -> i64 {
    match bytes {
        1 => i64::from(value as i8),
        2 => i64::from(value as i16),
        4 => i64::from(value as i32),
        _ => value as i64,
    }
}

pub(crate) struct DecisionTreeSwitch {
    pub selector: VarNode,
    pub bounds: Bounds,
    pub cases: BTreeMap<usize, Vec<i64>>,
    pub default: Option<usize>,
    pub interior_blocks: BTreeSet<usize>,
}

fn unwrap_decision_var<'a>(
    defs: &BTreeMap<Key, &'a ZirInsn>,
    mut v: &'a VarNode,
) -> (&'a VarNode, i128) {
    let mut bias = 0i128;
    for _ in 0..6 {
        if let Some(insn) = defs.get(&key(v)) {
            match insn.op {
                Op::Copy | Op::ZExt | Op::SExt | Op::Trunc if insn.inputs.len() == 1 => {
                    v = &insn.inputs[0];
                    continue;
                }
                Op::Sub if insn.inputs.len() == 2 && insn.inputs[1].space == Space::Constant => {
                    bias += i128::from(signed(insn.inputs[1].offset, insn.inputs[1].size));
                    v = &insn.inputs[0];
                    continue;
                }
                Op::Add if insn.inputs.len() == 2 && insn.inputs[1].space == Space::Constant => {
                    bias -= i128::from(signed(insn.inputs[1].offset, insn.inputs[1].size));
                    v = &insn.inputs[0];
                    continue;
                }
                _ => {}
            }
        }
        break;
    }
    (v, bias)
}

#[derive(Clone, Copy)]
enum CmpBranchKind {
    Eq(i128),
    Ne(i128),
    Lt(i128),
    Le(i128),
    Gt(i128),
    Ge(i128),
}

fn extract_decision_cmp<'a>(
    defs: &BTreeMap<Key, &'a ZirInsn>,
    block: &'a ZirBlock,
) -> Option<(&'a VarNode, CmpBranchKind, usize, usize)> {
    let cbr = block.insns.last().filter(|i| i.op == Op::CBranch)?;
    let [fallthrough, taken] = block.successors.as_slice() else {
        return None;
    };
    if fallthrough == taken {
        return None;
    }
    let cond = defs.get(&key(cbr.inputs.first()?))?;
    let [lhs, rhs] = cond.inputs.as_slice() else {
        return None;
    };
    let is_unsigned = matches!(cond.op, Op::ULt | Op::ULe);
    let const_val = |v: &VarNode| -> Option<i128> {
        if v.space != Space::Constant {
            return None;
        }
        if is_unsigned {
            Some(i128::from(mask(v.offset, v.size)))
        } else {
            Some(i128::from(signed(v.offset, v.size)))
        }
    };
    let (var_node, cval, swapped) = if let Some(c) = const_val(rhs) {
        (lhs, c, false)
    } else {
        (rhs, const_val(lhs)?, true)
    };
    let (root, bias) = unwrap_decision_var(defs, var_node);
    if root.space == Space::Constant {
        return None;
    }
    let target_c = cval.checked_add(bias)?;
    let kind = match (cond.op, swapped) {
        (Op::Eq, _) => CmpBranchKind::Eq(target_c),
        (Op::Ne, _) => CmpBranchKind::Ne(target_c),
        (Op::SLt | Op::ULt, false) => CmpBranchKind::Lt(target_c),
        (Op::SLt | Op::ULt, true) => CmpBranchKind::Gt(target_c),
        (Op::SLe | Op::ULe, false) => CmpBranchKind::Le(target_c),
        (Op::SLe | Op::ULe, true) => CmpBranchKind::Ge(target_c),
        _ => return None,
    };
    Some((root, kind, *taken, *fallthrough))
}

fn split_interval(lo: i128, hi: i128, kind: CmpBranchKind) -> ((i128, i128), (i128, i128)) {
    match kind {
        CmpBranchKind::Eq(c) => {
            let t = if c >= lo && c <= hi { (c, c) } else { (1, 0) };
            let f = if c == lo {
                (lo.saturating_add(1), hi)
            } else if c == hi {
                (lo, hi.saturating_sub(1))
            } else {
                (lo, hi)
            };
            (t, f)
        }
        CmpBranchKind::Ne(c) => {
            let f = if c >= lo && c <= hi { (c, c) } else { (1, 0) };
            let t = if c == lo {
                (lo.saturating_add(1), hi)
            } else if c == hi {
                (lo, hi.saturating_sub(1))
            } else {
                (lo, hi)
            };
            (t, f)
        }
        CmpBranchKind::Lt(c) => ((lo, hi.min(c - 1)), (lo.max(c), hi)),
        CmpBranchKind::Le(c) => ((lo, hi.min(c)), (lo.max(c + 1), hi)),
        CmpBranchKind::Gt(c) => ((lo.max(c + 1), hi), (lo, hi.min(c))),
        CmpBranchKind::Ge(c) => ((lo.max(c), hi), (lo, hi.min(c - 1))),
    }
}

fn is_pure_decision_block(block: &ZirBlock) -> bool {
    let len = block.insns.len();
    if len == 0 {
        return false;
    }
    block.insns[..len - 1].iter().all(|insn| {
        !insn.op.has_side_effects()
            && !matches!(
                insn.op,
                Op::Load | Op::Call | Op::CallInd | Op::Unimplemented
            )
    })
}

/// Recover compiler-emitted binary-search or chained `if/else` decision trees (`>= 4` constant
/// cases on the same SSA variable) into structured `Switch` statements.
pub(crate) fn recover_decision_trees(
    function: &ZirFunction,
    dom: &DomTree,
    jump_switches: &BTreeMap<u64, Switch>,
) -> BTreeMap<usize, DecisionTreeSwitch> {
    let definitions: BTreeMap<_, _> = function
        .blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let output = insn.output.as_ref()?;
            (output.version != 0).then_some((key(output), insn))
        })
        .collect();
    let jump_blocks: BTreeSet<usize> = jump_switches
        .values()
        .flat_map(|s| [s.guard_block, s.dispatch_block])
        .collect();

    let mut result = BTreeMap::new();
    let mut consumed_globally = BTreeSet::new();

    for block in &function.blocks {
        let head = block.id;
        if jump_blocks.contains(&head) || consumed_globally.contains(&head) {
            continue;
        }
        // Do not swallow natural loop headers (blocks with a back-edge predecessor).
        if block.predecessors.iter().any(|&p| dom.dominates(head, p)) {
            continue;
        }
        let Some((root_var, kind, taken, fall)) = extract_decision_cmp(&definitions, block) else {
            continue;
        };
        let root_k = key(root_var);
        let init_lo = i128::from(i64::MIN);
        let init_hi = i128::from(i64::MAX);

        let mut interior = BTreeSet::from([head]);
        let mut cases: BTreeMap<usize, Vec<i64>> = BTreeMap::new();
        let mut defaults: BTreeSet<usize> = BTreeSet::new();
        let mut work = Vec::new();
        let (t_int, f_int) = split_interval(init_lo, init_hi, kind);
        work.push((taken, t_int.0, t_int.1));
        work.push((fall, f_int.0, f_int.1));

        let mut aborted = false;
        while let Some((node, lo, hi)) = work.pop() {
            if lo > hi {
                continue;
            }
            if lo == hi {
                let Ok(val) = i64::try_from(lo) else {
                    aborted = true;
                    break;
                };
                cases.entry(node).or_default().push(val);
                continue;
            }
            let b = &function.blocks[node];
            if node != head
                && !interior.contains(&node)
                && interior.len() < 64
                && dom.dominates(head, node)
                && b.predecessors.len() == 1
                && is_pure_decision_block(b)
                && let Some((v2, k2, t2, f2)) = extract_decision_cmp(&definitions, b)
                && key(v2) == root_k
            {
                interior.insert(node);
                let (ti, fi) = split_interval(lo, hi, k2);
                work.push((t2, ti.0, ti.1));
                work.push((f2, fi.0, fi.1));
            } else {
                defaults.insert(node);
            }
        }
        if aborted || interior.len() < 2 {
            continue;
        }
        // Ensure no case target was also treated as an interior decision node, and default is unique (or absent).
        if defaults.len() > 1 || cases.keys().any(|t| interior.contains(t)) {
            continue;
        }
        let default = defaults.into_iter().next();
        if let Some(def) = default {
            if interior.contains(&def) {
                continue;
            }
            // Remove case entries that merely branch to the default block? No, keep explicit cases unless identical.
            cases.remove(&def);
        }
        let total_cases: usize = cases.values().map(Vec::len).sum();
        if total_cases < 4 || cases.len() < 2 {
            continue;
        }
        let mut all_vals: Vec<i64> = cases.values().flatten().copied().collect();
        all_vals.sort_unstable();
        for list in cases.values_mut() {
            list.sort_unstable();
            list.dedup();
        }
        let bounds = Bounds {
            guard: block
                .insns
                .last()
                .map_or(block.start_address, |i| i.address),
            table: block.start_address,
            entry_bytes: 0,
            first_case: all_vals[0],
            last_case: *all_vals.last().unwrap(),
            index_bits: root_var.size * 8,
            out_of_range_target: default.map_or(0, |d| function.blocks[d].start_address),
        };
        consumed_globally.extend(interior.iter().copied());
        result.insert(
            head,
            DecisionTreeSwitch {
                selector: root_var.clone(),
                bounds,
                cases,
                default,
                interior_blocks: interior,
            },
        );
    }

    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;

    #[test]
    fn folding_a_shared_default_preserves_all_incoming_values() {
        let value = |n| VarNode::constant(n, 8);
        let selector = VarNode::reg("x0", 8);
        let block = |id, op, predecessors, successors, inputs| ZirBlock {
            id,
            start_address: id as u64 * 4,
            predecessors,
            successors,
            insns: vec![ZirInsn {
                address: id as u64 * 4,
                op,
                output: (op == Op::Phi).then(|| VarNode::reg("x1", 8)),
                inputs,
                note: None,
            }],
        };
        let mut code = ZirFunction {
            name: "table".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            blocks: vec![
                block(0, Op::CBranch, vec![], vec![1, 2], vec![value(1), value(8)]),
                block(
                    1,
                    Op::BranchInd,
                    vec![0],
                    vec![2, 3],
                    vec![selector.clone()],
                ),
                block(
                    2,
                    Op::Phi,
                    vec![1, 0, 3],
                    vec![],
                    vec![value(1), value(2), value(3)],
                ),
                block(3, Op::Branch, vec![1], vec![2], vec![value(8)]),
            ],
            is_ssa: true,
        };
        let table = Switch {
            bounds: Bounds {
                guard: 0,
                table: 16,
                entry_bytes: 1,
                first_case: 14,
                last_case: 15,
                index_bits: 64,
                out_of_range_target: 8,
            },
            selector,
            targets: BTreeMap::from([(8, vec![14]), (12, vec![15])]),
            has_default: false,
            guard_block: 0,
            dispatch_block: 1,
        };

        let original = code.clone();
        assert!(fold_guard(&mut code, &table).is_none());
        assert_eq!(code, original);

        code.blocks[2].insns[0].inputs[0] = value(2);
        assert!(fold_guard(&mut code, &table).is_some());
        assert_eq!(code.blocks[0].successors, [2, 3]);
        assert_eq!(code.blocks[2].predecessors, [0, 3]);
        assert_eq!(code.blocks[2].insns[0].inputs, [value(2), value(3)]);
        assert_eq!(code.blocks[3].predecessors, [0]);
        assert!(code.blocks[1].insns.is_empty());
    }
}
