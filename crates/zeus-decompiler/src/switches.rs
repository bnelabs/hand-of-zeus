use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian};
use zeus_ir::arm64::{Condition, FlagOperation};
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
    if !function.blocks.iter().any(|block| {
        block
            .insns
            .last()
            .is_some_and(|insn| insn.op == Op::BranchInd)
    }) {
        return BTreeMap::new();
    }
    let definitions: HashMap<_, _> = function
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
    definitions: &HashMap<Key, &ZirInsn>,
    block: &ZirBlock,
    jump: &ZirInsn,
) -> Option<Switch> {
    recognize_guarded(analysis, function, definitions, block, jump)
        .or_else(|| recognize_masked(analysis, function, definitions, block, jump))
        .or_else(|| recognize_multi_or_unguarded(analysis, function, definitions, block, jump))
}

fn recognize_multi_or_unguarded(
    analysis: &Analysis,
    function: &ZirFunction,
    definitions: &HashMap<Key, &ZirInsn>,
    block: &ZirBlock,
    jump: &ZirInsn,
) -> Option<Switch> {
    if block.successors.len() < 2 {
        return None;
    }
    let target_var = jump.inputs.first()?;
    let mut guard_entries: Option<u64> = None;
    for &pred_id in &block.predecessors {
        let guard_block = &function.blocks[pred_id];
        let Some(guard) = guard_block
            .insns
            .last()
            .filter(|insn| insn.op == Op::CBranch)
        else {
            continue;
        };
        let [fallthrough, taken] = guard_block.successors.as_slice() else {
            continue;
        };
        if fallthrough == taken
            || guard.inputs.get(1).map(|v| v.offset) != Some(function.blocks[*taken].start_address)
        {
            continue;
        }
        let in_range_taken = if *taken == block.id {
            true
        } else if *fallthrough == block.id {
            false
        } else {
            continue;
        };
        let Some((comparison, left, right)) = guard
            .inputs
            .first()
            .and_then(|p| guard_comparison(definitions, p))
        else {
            continue;
        };
        let bound = if in_range_taken { right } else { left };
        if bound.space != Space::Constant {
            continue;
        }
        let entries = match (comparison, in_range_taken) {
            (Op::ULt, false) | (Op::ULe, true) => bound.offset.checked_add(1),
            (Op::ULe, false) | (Op::ULt, true) => Some(bound.offset),
            _ => None,
        };
        if let Some(n) = entries.filter(|n| (2..=2048).contains(n)) {
            guard_entries = Some(guard_entries.map_or(n, |cur| cur.max(n)));
        }
    }

    let mut cands: Vec<&VarNode> = Vec::new();
    let mut seen: BTreeSet<Key> = BTreeSet::new();
    let mut queue = std::collections::VecDeque::from([(target_var, 0usize)]);
    while let Some((v, depth)) = queue.pop_front() {
        if depth > 16 || v.space == Space::Constant || !seen.insert(key(v)) {
            continue;
        }
        if matches!(v.size, 1 | 2 | 4 | 8) && v.is_ssa_trackable() {
            cands.push(v);
        }
        if let Some(def) = definitions.get(&key(v)) {
            for inp in &def.inputs {
                if inp.space != Space::Constant {
                    queue.push_back((inp, depth + 1));
                }
            }
        }
    }

    let targets: BTreeSet<_> = block
        .successors
        .iter()
        .map(|&id| function.blocks[id].start_address)
        .collect();
    let max_probe =
        guard_entries.unwrap_or_else(|| (targets.len().saturating_mul(2) as u64).clamp(64, 512));

    for cand in cands {
        let mut observed = BTreeMap::<u64, Vec<i64>>::new();
        let mut table = None::<(u64, u16)>;
        let mut valid_count = 0u64;
        let mut failed_guarded = false;
        for entry in 0..max_probe {
            let mut evaluation = Evaluation {
                analysis,
                definitions,
                index: key(cand),
                index_bytes: cand.size,
                entry,
                remaining: 128,
                first_read: None,
                load_count: 0,
            };
            let Some(dest) = evaluation.read(target_var) else {
                if guard_entries.is_some() {
                    failed_guarded = true;
                }
                break;
            };
            if !targets.contains(&dest) {
                if guard_entries.is_some() {
                    failed_guarded = true;
                }
                break;
            }
            let Some(read) = evaluation.first_read else {
                if guard_entries.is_some() {
                    failed_guarded = true;
                }
                break;
            };
            let (start, width) = *table.get_or_insert(read);
            let Some(expected) = start.checked_add(entry * u64::from(width)) else {
                if guard_entries.is_some() {
                    failed_guarded = true;
                }
                break;
            };
            if read != (expected, width) {
                if guard_entries.is_some() {
                    failed_guarded = true;
                }
                break;
            }
            observed.entry(dest).or_default().push(entry as i64);
            valid_count += 1;
        }
        if failed_guarded || valid_count < 2 || !observed.keys().eq(targets.iter()) {
            continue;
        }
        let (table_addr, entry_bytes) = table?;
        let mut selector = cand.clone();
        let mut bias = 0u64;
        if let Some(definition) = definitions.get(&key(cand))
            && let [value, delta] = definition.inputs.as_slice()
            && delta.space == Space::Constant
            && value.space != Space::Constant
            && definition.output.as_ref().map(|o| o.size) == Some(cand.size)
            && matches!(definition.op, Op::Add | Op::Sub)
        {
            selector = value.clone();
            selector.size = cand.size;
            bias = if definition.op == Op::Add {
                delta.offset.wrapping_neg()
            } else {
                delta.offset
            };
        }
        let label = |e: u64| signed(mask(bias.wrapping_add(e), cand.size), cand.size);
        let first_case = label(0);
        let last_case = label(valid_count - 1);
        let (final_selector, final_first, final_last, final_targets) =
            if last_case.checked_sub(first_case) == Some(valid_count as i64 - 1) {
                let mut rebiased = BTreeMap::<u64, Vec<i64>>::new();
                for (dest, raw_cases) in observed {
                    rebiased.insert(
                        dest,
                        raw_cases.into_iter().map(|c| label(c as u64)).collect(),
                    );
                }
                (selector, first_case, last_case, rebiased)
            } else {
                (cand.clone(), 0, valid_count as i64 - 1, observed)
            };
        return Some(Switch {
            bounds: Bounds {
                guard: jump.address,
                table: table_addr,
                entry_bytes,
                first_case: final_first,
                last_case: final_last,
                index_bits: cand.size * 8,
                out_of_range_target: 0,
            },
            selector: final_selector,
            targets: final_targets,
            has_default: false,
            guard_block: block.id,
            dispatch_block: block.id,
        });
    }
    None
}

fn find_masked_index<'a>(
    definitions: &HashMap<Key, &'a ZirInsn>,
    root: &'a VarNode,
) -> Option<(&'a VarNode, u64)> {
    let mut visited = BTreeSet::new();
    let mut queue = std::collections::VecDeque::from([(root, 0usize)]);
    while let Some((var, depth)) = queue.pop_front() {
        if depth > 16 || var.space == Space::Constant || !visited.insert(key(var)) {
            continue;
        }
        let Some(insn) = definitions.get(&key(var)) else {
            continue;
        };
        if insn.op == Op::And
            && let Some([a, b]) = insn.inputs.get(..2)
        {
            let mask_opt = if b.space == Space::Constant && a.space != Space::Constant {
                Some(b.offset)
            } else if a.space == Space::Constant && b.space != Space::Constant {
                Some(a.offset)
            } else {
                None
            };
            if let Some(mask) = mask_opt
                && (1..=255).contains(&mask)
                && ((mask + 1) & mask) == 0
                && let Some(out) = insn.output.as_ref()
            {
                return Some((out, mask));
            }
        }
        for inp in &insn.inputs {
            if inp.space != Space::Constant {
                queue.push_back((inp, depth + 1));
            }
        }
    }
    None
}

fn recognize_masked(
    analysis: &Analysis,
    function: &ZirFunction,
    definitions: &HashMap<Key, &ZirInsn>,
    block: &ZirBlock,
    jump: &ZirInsn,
) -> Option<Switch> {
    if block.successors.len() < 2 {
        return None;
    }
    let target_var = jump.inputs.first()?;
    let (index, mask) = find_masked_index(definitions, target_var)?;
    let entries = mask + 1;
    if !(2..=256).contains(&entries) || !matches!(index.size, 1 | 2 | 4 | 8) {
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
            first_read: None,
            load_count: 0,
        };
        let destination = evaluation.read(target_var)?;
        if !targets.contains(&destination) {
            return None;
        }
        let read = evaluation.first_read?;
        let (start, width) = *table.get_or_insert(read);
        if read != (start.checked_add(entry * u64::from(width))?, width) {
            return None;
        }
        observed.entry(destination).or_default().push(entry as i64);
    }
    if !observed.keys().eq(targets.iter()) {
        return None;
    }
    let (table, entry_bytes) = table?;
    Some(Switch {
        bounds: Bounds {
            guard: jump.address,
            table,
            entry_bytes,
            first_case: 0,
            last_case: mask as i64,
            index_bits: index.size * 8,
            out_of_range_target: 0,
        },
        selector: index.clone(),
        targets: observed,
        has_default: false,
        guard_block: block.id,
        dispatch_block: block.id,
    })
}

fn recognize_guarded(
    analysis: &Analysis,
    function: &ZirFunction,
    definitions: &HashMap<Key, &ZirInsn>,
    block: &ZirBlock,
    jump: &ZirInsn,
) -> Option<Switch> {
    if block.predecessors.is_empty() || block.predecessors.len() > 2 || block.successors.len() < 2 {
        return None;
    }
    let mut matched_guard: Option<(usize, &ZirInsn, usize, Op, &VarNode, &VarNode)> = None;
    for &pred_id in &block.predecessors {
        let guard_block = &function.blocks[pred_id];
        let Some(guard) = guard_block
            .insns
            .last()
            .filter(|insn| insn.op == Op::CBranch)
        else {
            continue;
        };
        let [fallthrough, taken] = guard_block.successors.as_slice() else {
            continue;
        };
        if fallthrough == taken {
            continue;
        }
        if guard.inputs.get(1)?.offset != function.blocks[*taken].start_address {
            continue;
        }
        let Some((comparison, left, right)) = guard_comparison(definitions, guard.inputs.first()?)
        else {
            continue;
        };
        if matched_guard.is_some() {
            return None;
        }
        matched_guard = Some((pred_id, guard, *taken, comparison, left, right));
    }
    let (predecessor, guard, taken, comparison, left, right) = matched_guard?;
    let guard_block = &function.blocks[predecessor];
    let [fallthrough, _] = guard_block.successors.as_slice() else {
        return None;
    };
    let in_range_taken = taken == block.id;
    let default = if in_range_taken {
        *fallthrough
    } else if *fallthrough == block.id {
        taken
    } else {
        return None;
    };
    let default_target = function.blocks[default].start_address;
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
    let entries = match (comparison, in_range_taken) {
        (Op::ULt, false) | (Op::ULe, true) => bound.offset.checked_add(1)?,
        (Op::ULe, false) | (Op::ULt, true) => bound.offset,
        _ => return None,
    };
    if !(2..=2048).contains(&entries) {
        return None;
    }
    // Unwrap `Trunc(wide)` when `wide` is already zero-extended to `<= index.size`
    // (e.g. `movzx eax, word ptr [esp]; cmp ax, 0x54; mov ecx, [ebx + eax*4 - disp]`).
    let mut index = index;
    if let Some(def) = definitions.get(&key(index))
        && def.op == Op::Trunc
        && let Some(wide) = def.inputs.first()
        && wide.space != Space::Constant
        && wide.size > index.size
    {
        let zero_extended = definitions.get(&key(wide)).is_some_and(|wdef| {
            let max_u = mask(u64::MAX, index.size);
            match wdef.op {
                Op::ZExt => wdef.inputs.first().is_some_and(|s| s.size <= index.size),
                Op::And => wdef
                    .inputs
                    .iter()
                    .any(|inp| inp.space == Space::Constant && inp.offset <= max_u),
                Op::Load => wdef.output.as_ref().is_some_and(|o| o.size <= index.size),
                _ => false,
            }
        });
        if zero_extended {
            index = wide;
        }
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
            first_read: None,
            load_count: 0,
        };
        let destination = evaluation.read(jump.inputs.first()?)?;
        if !targets.contains(&destination) {
            return None;
        }
        let read = evaluation.first_read?;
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
        guard_block: predecessor,
        dispatch_block: block.id,
    })
}

fn guard_comparison<'a>(
    definitions: &HashMap<Key, &'a ZirInsn>,
    predicate: &VarNode,
) -> Option<(Op, &'a VarNode, &'a VarNode)> {
    let compare = definitions.get(&key(predicate))?;
    match (compare.op, compare.inputs.as_slice()) {
        (op @ (Op::ULt | Op::ULe), [left, right]) => Some((op, left, right)),
        // Thumb NZCV guards can remain explicit after optimization. The SSA
        // definition must prove that their flags come from a subtraction.
        (Op::Arm64Condition(condition), [flags]) => {
            let source = definitions.get(&key(flags))?;
            let (Op::Arm64Flags(FlagOperation::Subtract), [left, right]) =
                (source.op, source.inputs.as_slice())
            else {
                return None;
            };
            match condition {
                Condition::Hi => Some((Op::ULt, right, left)),
                Condition::Hs => Some((Op::ULe, right, left)),
                Condition::Lo => Some((Op::ULt, left, right)),
                Condition::Ls => Some((Op::ULe, left, right)),
                _ => None,
            }
        }
        _ => None,
    }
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
    if guard == dispatch {
        return None;
    }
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
    definitions: &'a HashMap<Key, &'a ZirInsn>,
    index: Key,
    index_bytes: u16,
    entry: u64,
    remaining: usize,
    first_read: Option<(u64, u16)>,
    load_count: usize,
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
                let proven_zero_ext = self.definitions.get(&self.index).is_some_and(|wdef| {
                    let max_u = mask(u64::MAX, self.index_bytes);
                    match wdef.op {
                        Op::ZExt => wdef
                            .inputs
                            .first()
                            .is_some_and(|s| s.size <= self.index_bytes),
                        Op::And => wdef
                            .inputs
                            .iter()
                            .any(|inp| inp.space == Space::Constant && inp.offset <= max_u),
                        Op::Load => wdef
                            .output
                            .as_ref()
                            .is_some_and(|o| o.size <= self.index_bytes),
                        _ => false,
                    }
                });
                if !proven_zero_ext {
                    // A comparison of the low word says nothing about the source register's high bits.
                    return None;
                }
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
                    Op::And => a & b,
                    Op::Or => a | b,
                    Op::Xor => a ^ b,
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
            || self.load_count >= 2
        {
            return None;
        }
        if self.first_read.is_none() {
            self.first_read = Some((address, width));
        }
        self.load_count += 1;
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
    defs: &HashMap<Key, &'a ZirInsn>,
    mut v: &'a VarNode,
) -> (&'a VarNode, i128) {
    // Only unwrap lossless copies. Unwrapping Add/Sub biases or width casts
    // can desynchronize case constants from a 32-bit wrapped or coalesced selector.
    for _ in 0..6 {
        if let Some(insn) = defs.get(&key(v))
            && insn.op == Op::Copy
            && insn.inputs.len() == 1
        {
            v = &insn.inputs[0];
            continue;
        }
        break;
    }
    (v, 0)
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
    defs: &HashMap<Key, &'a ZirInsn>,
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
                Op::Load | Op::Call | Op::CallInd | Op::Unimplemented | Op::Opaque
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
    let definitions: HashMap<_, _> = function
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
        if total_cases < 3 || cases.len() < 2 {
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
    use std::sync::Arc;
    use zeus_core::arch::RawOptions;

    #[test]
    fn thumb_unsigned_flag_guard_recovers_switch_cases() {
        let code: &[u8] = &[
            0x02, 0x28, // cmp r0, #2
            0x09, 0xd8, // bhi 0x1018
            0xdf, 0xe8, 0x00, 0xf0, // tbb [pc, r0]
            2, 4, 6, 0, // case offsets and alignment
            0x07, 0x20, 0x70, 0x47, // case 0
            0x0e, 0x20, 0x70, 0x47, // case 1
            0x15, 0x20, 0x70, 0x47, // case 2
            0x63, 0x20, 0x70, 0x47, // default
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let output = crate::ssa_decompile::decompile_ssa(&analysis, 0x1000, None).unwrap();
        let text = output.pseudocode.text("switch");
        for expected in ["switch (", "case 0:", "case 1:", "case 2:", "default:"] {
            assert!(text.contains(expected), "{expected} in {text}");
        }
    }

    #[test]
    fn thumb_masked_non_adjacent_tbb_recovers_switch_cases() {
        let code: &[u8] = &[
            0x03, 0xf0, 0x03, 0x03, // and r3, r3, #3
            0xc1, 0xf8, 0x00, 0x00, // str.w r0, [r1]
            0xdf, 0xe8, 0x03, 0xf0, // tbb [pc, r3]
            2, 4, 6, 8, // 4 inline offsets -> 0x1010, 0x1014, 0x1018, 0x101c
            0x0a, 0x20, 0x70, 0x47, // case 0
            0x14, 0x20, 0x70, 0x47, // case 1
            0x1e, 0x20, 0x70, 0x47, // case 2
            0x28, 0x20, 0x70, 0x47, // case 3
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let output = crate::ssa_decompile::decompile_ssa(&analysis, 0x1000, None).unwrap();
        let text = output.pseudocode.text("switch");
        assert!(!text.contains("call_indirect"), "{text}");
        for expected in ["switch (", "case 0:", "case 1:", "case 2:", "case 3:"] {
            assert!(text.contains(expected), "{expected} in {text}");
        }
    }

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

    #[test]
    fn multi_predecessor_guarded_switch_and_select_clamped_recover() {
        let code: &[u8] = &[
            0x83, 0xF8, 0x02, // 0x1000: cmp eax, 2
            0x77, 0x19, //       0x1003: ja default (0x101e)
            0x48, 0x8D, 0x15, 0x20, 0x00, 0x00, 0x00, // 0x1005: lea rdx, [rip+0x20] -> 0x102c
            0x89, 0xC0, //       0x100c: mov eax, eax
            0x48, 0x63, 0x04, 0x82, // 0x100e: movsxd rax, dword ptr [rdx + rax*4]
            0x48, 0x01, 0xD0, // 0x1012: add rax, rdx
            0x3E, 0xFF, 0xE0, // 0x1015: notrack jmp rax
            // Case 0 @ 0x1018:
            0xB8, 0x0A, 0x00, 0x00, 0x00, 0xC3, // mov eax, 10; ret
            // Case 1/default @ 0x101e:
            0xB8, 0x14, 0x00, 0x00, 0x00, 0xC3, // mov eax, 20; ret
            // Case 2 @ 0x1024 (jumps back into shared dispatch 0x1005):
            0x31, 0xC0, // xor eax, eax
            0xEB, 0xDF, // jmp 0x1005
            0x90, 0x90, 0x90, 0x90, // pad to 0x102c
            // rel32 table @ 0x102c (offsets relative to 0x102c):
            0xEC, 0xFF, 0xFF, 0xFF, // case 0 -> 0x1018 (-0x14)
            0xF2, 0xFF, 0xFF, 0xFF, // case 1 -> 0x101e (-0x0e)
            0xF8, 0xFF, 0xFF, 0xFF, // case 2 -> 0x1024 (-0x08)
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::X86_64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let output = crate::ssa_decompile::decompile_ssa(&analysis, 0x1000, None).unwrap();
        let text = output.pseudocode.text("switch");
        assert!(text.contains("switch ("), "{text}");
        assert!(text.contains("case 0:"), "{text}");
        assert!(text.contains("case 1:"), "{text}");
        assert!(text.contains("case 2:"), "{text}");
    }

    #[test]
    fn decision_tree_preserves_wrapped_add_selector_and_case_labels() {
        let raw = VarNode::temp(0x10, 4).with_version(1);
        let biased = VarNode::temp(0x11, 4).with_version(1);
        let c0 = VarNode::temp(0x20, 1).with_version(1);
        let c1 = VarNode::temp(0x21, 1).with_version(1);
        let c2 = VarNode::temp(0x22, 1).with_version(1);
        let func = ZirFunction {
            name: "wrapped_br_table".into(),
            architecture: Architecture::Wasm,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x10,
                    predecessors: vec![],
                    successors: vec![1, 2],
                    insns: vec![
                        ZirInsn {
                            address: 0x10,
                            op: Op::Add,
                            output: Some(biased.clone()),
                            inputs: vec![raw, VarNode::constant(0xFFFF_FF40, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x14,
                            op: Op::Eq,
                            output: Some(c0.clone()),
                            inputs: vec![biased.clone(), VarNode::constant(0, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x14,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![c0, VarNode::constant(0x30, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x18,
                    predecessors: vec![0],
                    successors: vec![3, 4],
                    insns: vec![
                        ZirInsn {
                            address: 0x18,
                            op: Op::Eq,
                            output: Some(c1.clone()),
                            inputs: vec![biased.clone(), VarNode::constant(2, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x18,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![c1, VarNode::constant(0x40, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 2,
                    start_address: 0x30,
                    predecessors: vec![0],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x30,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(10, 4)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 3,
                    start_address: 0x1C,
                    predecessors: vec![1],
                    successors: vec![5, 6],
                    insns: vec![
                        ZirInsn {
                            address: 0x1C,
                            op: Op::Eq,
                            output: Some(c2.clone()),
                            inputs: vec![biased.clone(), VarNode::constant(3, 4)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1C,
                            op: Op::CBranch,
                            output: None,
                            inputs: vec![c2, VarNode::constant(0x50, 8)],
                            note: None,
                        },
                    ],
                },
                ZirBlock {
                    id: 4,
                    start_address: 0x40,
                    predecessors: vec![1],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x40,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(20, 4)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 5,
                    start_address: 0x60,
                    predecessors: vec![3],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x60,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(99, 4)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 6,
                    start_address: 0x50,
                    predecessors: vec![3],
                    successors: vec![],
                    insns: vec![ZirInsn {
                        address: 0x50,
                        op: Op::Return,
                        output: None,
                        inputs: vec![VarNode::constant(30, 4)],
                        note: None,
                    }],
                },
            ],
        };
        let dom = DomTree::compute(&func);
        let recovered = recover_decision_trees(&func, &dom, &BTreeMap::new());
        let dt = recovered.get(&0).expect("recovered decision tree");
        assert_eq!(dt.selector, biased);
        let mut vals: Vec<i64> = dt.cases.values().flatten().copied().collect();
        vals.sort_unstable();
        assert_eq!(vals, vec![0, 2, 3]);
    }
}
