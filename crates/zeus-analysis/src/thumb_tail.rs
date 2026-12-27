#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::{Architecture, Layout};

pub(crate) const TAIL_FUNCTION_SOURCE: &str = "Shared Thumb tail-call target";

/// A short wrapper can tail-branch into an independently framed routine. Require two known
/// wrappers that can reach the same entry. A branch target or a prologue alone is ambiguous.
pub(crate) fn discover(
    instructions: &[Instruction],
    layout: &Layout,
    seeds: &BTreeMap<u64, (String, u64, &'static str)>,
) -> Vec<u64> {
    if layout.raw.is_some() || !crate::analysis::has_thumb_code(layout) {
        return Vec::new();
    }
    let mut counts = BTreeMap::<u64, u8>::new();
    let mut entries = seeds.iter().peekable();
    while let Some((&start, (_, size, _))) = entries.next() {
        let Some(text) = layout.section(start).filter(|section| section.executable) else {
            continue;
        };
        let text_end = text.address.saturating_add(text.backed_size() as u64);
        let limit = entries
            .peek()
            .map_or(text_end, |&(&end, _)| end.min(text_end));
        let limit = if *size == 0 {
            limit
        } else {
            limit.min(start.saturating_add(*size))
        };
        let start_index = instructions.partition_point(|row| row.address < start);
        let rows = &instructions[start_index..];
        let Some(target) = wrapper_target(rows, start, limit).filter(|&target| {
            layout.architecture_at(target) == Architecture::Thumb
                && text.contains_file_address(target)
        }) else {
            continue;
        };
        let already_owned = seeds
            .range(..=target)
            .next_back()
            .is_some_and(|(&at, (_, size, _))| at == target || target < at.saturating_add(*size));
        if already_owned {
            continue;
        }
        if let Ok(index) = instructions.binary_search_by_key(&target, |row| row.address)
            && is_frame_prologue(&instructions[index])
        {
            let count = counts.entry(target).or_default();
            *count = count.saturating_add(1);
        }
    }
    counts
        .into_iter()
        .filter_map(|(target, count)| (count >= 2).then_some(target))
        .collect()
}

fn wrapper_target(rows: &[Instruction], start: u64, limit: u64) -> Option<u64> {
    let rows = &rows[..rows.len().min(24)];
    let mut pending = VecDeque::from([start]);
    let mut seen = BTreeSet::new();
    let mut returned = false;
    let mut exit = None;
    while let Some(address) = pending.pop_front() {
        if !seen.insert(address) {
            continue;
        }
        if !(start..limit).contains(&address) {
            return None;
        }
        let index = rows
            .binary_search_by_key(&address, |row| row.address)
            .ok()?;
        let row = &rows[index];
        if row.mnemonic.starts_with('.')
            || row.mnemonic.starts_with("it")
            || matches!(row.mnemonic.as_str(), "push" | "pop" | "vpush" | "vpop")
            || row
                .operands
                .split(|c: char| !c.is_ascii_alphanumeric())
                .any(|word| matches!(word, "sp" | "r13"))
        {
            return None;
        }
        let fallthrough = row.address.checked_add(u64::from(row.size))?;
        match row.flow {
            Flow::Return => returned = true,
            Flow::Call => return None,
            Flow::Linear => pending.push_back(fallthrough),
            Flow::Conditional => {
                let target = row.target?;
                if target <= row.address {
                    return None;
                }
                pending.extend([target, fallthrough]);
            }
            Flow::Jump => {
                let target = row.target?;
                if target < start && row.size == 4 && matches!(row.mnemonic.as_str(), "b" | "b.w") {
                    if exit.is_some_and(|prior| prior != target) {
                        return None;
                    }
                    exit = Some(target);
                } else if target > row.address {
                    pending.push_back(target);
                } else {
                    return None;
                }
            }
        }
    }
    if returned { exit } else { None }
}

pub(crate) fn is_frame_prologue(row: &Instruction) -> bool {
    matches!(row.mnemonic.as_str(), "push" | "push.w")
        && row
            .operands
            .trim_matches(['{', '}'])
            .split(',')
            .any(|reg| reg.trim() == "lr")
}
