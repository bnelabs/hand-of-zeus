#![forbid(unsafe_code)]

use crate::{Reference, ReferenceKind};
use std::ops::Range;
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Endian, Layout};

pub(crate) const LOOKBACK: usize = 16;

pub(crate) fn is_dispatch(row: &Instruction) -> bool {
    row.flow == Flow::Jump
        && row.target.is_none()
        && matches!(row.mnemonic.as_str(), "switch" | "jmp")
}

struct Dispatch {
    extent: Range<u64>,
    targets: Vec<u64>,
    protected: Range<u64>,
    guard: u64,
    guarded_entry: Option<u64>,
}

fn contiguous(a: &Instruction, b: &Instruction) -> bool {
    a.address.checked_add(u64::from(a.size)) == Some(b.address)
}

fn halfword_table(
    layout: &Layout,
    payload: &[u8],
    compare: &Instruction,
    guard: &Instruction,
    branch: &Instruction,
) -> Option<Dispatch> {
    if compare.mnemonic != "cmp"
        || guard.mnemonic != "bh"
        || !contiguous(compare, guard)
        || !contiguous(guard, branch)
    {
        return None;
    }
    let operands = split_operands(&compare.operands);
    let [upper, index] = operands.as_slice() else {
        return None;
    };
    if *index != branch.operands.trim() {
        return None;
    }
    let upper = signed_immediate(upper)?;
    // CMP uses a signed immediate here. The unsigned guard proves 0..=upper.
    if !(1..=15).contains(&upper) {
        return None;
    }
    let first = branch.address.checked_add(u64::from(branch.size))?;
    let end = first.checked_add((upper as u64 + 1) * 2)?;
    let extent = first..end;
    if extent.contains(&guard.target?) {
        return None;
    }
    let targets = read_slots(layout, payload, &extent, 2)?;
    Some(Dispatch {
        extent,
        targets,
        protected: guard.address..first,
        guard: guard.address,
        guarded_entry: None,
    })
}

// GCC can emit an inline array of signed word offsets from the table base.
fn word_table(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    branch: &Instruction,
) -> Option<Dispatch> {
    let [before @ .., base, shift, index_add, load, target_add] = history else {
        return None;
    };
    if [base, shift, index_add, load, target_add]
        .iter()
        .any(|row| row.flow != Flow::Linear)
        || ![base, shift, index_add, load, target_add, &branch]
            .windows(2)
            .all(|pair| contiguous(pair[0], pair[1]))
        || [
            base.mnemonic.as_str(),
            shift.mnemonic.as_str(),
            index_add.mnemonic.as_str(),
            load.mnemonic.as_str(),
            target_add.mnemonic.as_str(),
        ] != ["mov", "shl", "add", "ld.w", "add"]
    {
        return None;
    }
    let base_ops = split_operands(&base.operands);
    let shift_ops = split_operands(&shift.operands);
    let load_ops = split_operands(&load.operands);
    let ([table, base_reg], [count, index], [memory, dest]) = (
        base_ops.as_slice(),
        shift_ops.as_slice(),
        load_ops.as_slice(),
    ) else {
        return None;
    };
    let (displacement, address_reg) = memory.split_once('[')?;
    let branch_reg = branch
        .operands
        .trim()
        .strip_prefix('[')?
        .strip_suffix(']')?;
    if signed_immediate(count) != Some(2)
        || signed_immediate(displacement) != Some(0)
        || address_reg.strip_suffix(']')? != *index
        || base_reg == index
        || dest != index
        || branch_reg != *index
        || split_operands(&index_add.operands).as_slice() != [*base_reg, *index]
        || split_operands(&target_add.operands).as_slice() != [*base_reg, *index]
    {
        return None;
    }
    let table = u64::from(u32::try_from(signed_immediate(table)?).ok()?);
    let first = branch.address.checked_add(u64::from(branch.size))?;
    if table != first || !table.is_multiple_of(4) {
        return None;
    }
    let guard_start = before.windows(2).rposition(|pair| {
        let [cmp, guard] = pair else { return false };
        cmp.mnemonic == "cmp"
            && contiguous(cmp, guard)
            && guard.flow == Flow::Conditional
            && (guard.mnemonic == "bnh" && guard.target == Some(base.address)
                || guard.mnemonic == "bh" && contiguous(guard, base))
    })?;
    let compare = before[guard_start];
    let guard = before[guard_start + 1];
    let bounds = split_operands(&compare.operands);
    let [upper, guarded_index] = bounds.as_slice() else {
        return None;
    };
    let upper = u64::try_from(signed_immediate(upper)?).ok()?;
    if !(1..=15).contains(&upper) {
        return None;
    }
    let protected_start = if guarded_index == index {
        guard.address
    } else {
        let copy = before[guard_start.checked_sub(1)?];
        if copy.mnemonic != "mov"
            || !contiguous(copy, compare)
            || split_operands(&copy.operands).as_slice() != [*guarded_index, *index]
        {
            return None;
        }
        compare.address
    };
    if guard.mnemonic == "bnh" {
        let [body @ .., exit] = &before[guard_start + 2..] else {
            return None;
        };
        if exit.flow != Flow::Return
            || !contiguous(exit, base)
            || !std::iter::once(guard)
                .chain(body.iter().copied())
                .zip(body.iter().copied().chain(std::iter::once(*exit)))
                .all(|(a, b)| contiguous(a, b))
            || body.iter().any(|row| row.flow != Flow::Linear)
        {
            return None;
        }
    }
    let extent = table..table.checked_add((upper + 1) * 4)?;
    let protected = protected_start..first;
    let targets = read_slots(layout, payload, &extent, 4)?;
    if targets.iter().any(|target| protected.contains(target))
        || guard.mnemonic == "bh" && guard.target.is_some_and(|target| extent.contains(&target))
    {
        return None;
    }
    Some(Dispatch {
        extent,
        targets,
        protected,
        guard: guard.address,
        guarded_entry: (guard.mnemonic == "bnh").then_some(base.address),
    })
}

fn read_slots(
    layout: &Layout,
    payload: &[u8],
    extent: &Range<u64>,
    size: usize,
) -> Option<Vec<u64>> {
    let section = layout.section(extent.start)?;
    if !section.executable || section.writable || !section.contains_file_address(extent.end - 1) {
        return None;
    }
    let start = usize::try_from(extent.start - section.address).ok()?;
    let size_bytes = usize::try_from(extent.end - extent.start).ok()?;
    section
        .bytes(payload)
        .get(start..start.checked_add(size_bytes)?)?
        .chunks_exact(size)
        .map(|cell| {
            let offset = match (cell, layout.endian) {
                (&[a, b], Endian::Little) => i64::from(i16::from_le_bytes([a, b])) * 2,
                (&[a, b], Endian::Big) => i64::from(i16::from_be_bytes([a, b])) * 2,
                (&[a, b, c, d], Endian::Little) => i64::from(i32::from_le_bytes([a, b, c, d])),
                (&[a, b, c, d], Endian::Big) => i64::from(i32::from_be_bytes([a, b, c, d])),
                _ => return None,
            };
            let to = extent.start.checked_add_signed(offset)?;
            (to.is_multiple_of(2)
                && !extent.contains(&to)
                && layout.section(to).is_some_and(|section| {
                    section.executable && section.contains_file_address(to + 1)
                }))
            .then_some(to)
        })
        .collect()
}

fn dispatch(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    branch: &Instruction,
) -> Option<Dispatch> {
    match (branch.mnemonic.as_str(), history) {
        ("switch", [.., compare, guard]) => halfword_table(layout, payload, compare, guard, branch),
        ("jmp", _) => word_table(layout, payload, history, branch),
        _ => None,
    }
}

pub(crate) fn targets(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    branch: &Instruction,
) -> Option<Vec<u64>> {
    dispatch(layout, payload, history, branch).map(|dispatch| dispatch.targets)
}

fn tables<'a>(
    instructions: &'a [Instruction],
    layout: &'a Layout,
    payload: &'a [u8],
) -> impl Iterator<Item = (u64, Range<u64>, Vec<u64>)> + 'a {
    instructions
        .iter()
        .enumerate()
        .filter_map(move |(index, branch)| {
            if !is_dispatch(branch) {
                return None;
            }
            let history: Vec<_> = instructions[index.saturating_sub(LOOKBACK)..index]
                .iter()
                .collect();
            let table = dispatch(layout, payload, &history, branch)?;
            let bypass = |va| table.protected.contains(&va) || table.extent.contains(&va);
            if layout
                .entry
                .into_iter()
                .chain(layout.function_starts.iter().copied())
                .any(bypass)
                || instructions.iter().any(|row| {
                    row.target.is_some_and(|target| {
                        !table.extent.contains(&row.address)
                            && bypass(target)
                            && !(row.address == table.guard && table.guarded_entry == Some(target))
                    })
                })
            {
                return None;
            }
            Some((branch.address, table.extent, table.targets))
        })
}

pub(crate) fn exclude_data(instructions: &mut Vec<Instruction>, layout: &Layout, payload: &[u8]) {
    if layout.architecture != Architecture::Rh850 {
        return;
    }
    let data_tables: Vec<_> = tables(instructions, layout, payload)
        .map(|(_, extent, targets)| (extent, targets))
        .collect();
    for (extent, targets) in &data_tables {
        if targets.contains(&extent.end) {
            crate::automotive_table::repair_after_table(instructions, layout, payload, extent.end);
        }
    }
    if !data_tables.is_empty() {
        instructions.retain(|row| {
            !data_tables.iter().any(|(extent, _)| {
                extent.contains(&row.address)
                    || (row.address < extent.start
                        && row.address + u64::from(row.size) > extent.start)
            })
        });
    }
}

pub(crate) fn references(
    instructions: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    tables(instructions, layout, payload)
        .flat_map(|(from, _, targets)| {
            targets.into_iter().map(move |to| Reference {
                from,
                to,
                kind: ReferenceKind::Branch,
            })
        })
        .collect()
}
