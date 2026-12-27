#![forbid(unsafe_code)]

use crate::{Reference, ReferenceKind};
use std::ops::Range;
use zeus_arch::decode::{Decoder, Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Endian, Layout};

pub(crate) const LOOKBACK: usize = 12;
const MAX_CASES: i64 = 64;

struct Pattern {
    start: usize,
    guard: usize,
    address: u64,
    count: i64,
    encoding: EntryEncoding,
}

enum EntryEncoding {
    Address,
    Relative(u64),
    TriCoreJump,
}

struct Dispatch {
    start: u64,
    extent: Range<u64>,
    targets: Vec<u64>,
    section_data: bool,
}

pub(crate) fn is_dispatch(row: &Instruction, architecture: Architecture) -> bool {
    row.flow == Flow::Jump
        && row.target.is_none()
        && matches!(
            (architecture, row.mnemonic.as_str()),
            (Architecture::TriCore, "ji") | (Architecture::PowerPcVle, "se_bctr")
        )
}

fn ppc_base(rows: &[&Instruction], reg: &str) -> Option<u32> {
    match rows {
        [load] if load.mnemonic == "e_li" => {
            let ops = split_operands(&load.operands);
            let [dest, value] = ops.as_slice() else {
                return None;
            };
            (*dest == reg).then_some(signed_immediate(value)? as u32)
        }
        [high, low] if high.mnemonic == "e_lis" => {
            let high_ops = split_operands(&high.operands);
            let [dest, value] = high_ops.as_slice() else {
                return None;
            };
            if *dest != reg {
                return None;
            }
            let base = (signed_immediate(value)? as u32) << 16;
            let low_ops = split_operands(&low.operands);
            match (low.mnemonic.as_str(), low_ops.as_slice()) {
                ("e_add16i", [dst, src, value]) if *dst == reg && *src == reg => {
                    Some(base.wrapping_add(signed_immediate(value)? as u32))
                }
                ("e_or2i", [dst, value]) if *dst == reg => {
                    Some(base | signed_immediate(value)? as u32)
                }
                _ => None,
            }
        }
        [link, move_lr, add] if ppc_pc_materialization(link, move_lr.address) => {
            if !matches!(move_lr.mnemonic.as_str(), "se_mflr" | "mflr")
                || move_lr.operands.trim() != reg
            {
                return None;
            }
            let ops = split_operands(&add.operands);
            let offset = match (add.mnemonic.as_str(), ops.as_slice()) {
                ("e_add16i", [dst, source, offset]) if *dst == reg && *source == reg => offset,
                ("se_addi", [dst, offset]) if *dst == reg => offset,
                _ => return None,
            };
            Some((move_lr.address as u32).wrapping_add(signed_immediate(offset)? as u32))
        }
        _ => None,
    }
}

fn ppc_pc_materialization(row: &Instruction, following: u64) -> bool {
    matches!(row.mnemonic.as_str(), "se_bl" | "e_bl")
        && row.flow == Flow::Jump
        && row.target == Some(following)
        && row.address.checked_add(u64::from(row.size)) == Some(following)
}

fn ppc_table(history: &[&Instruction]) -> Option<Pattern> {
    ppc_table_encoding(history, false)
        .or_else(|| ppc_table_encoding(history, true))
        .or_else(|| ppc_indexed_table(history))
}

fn ppc_table_encoding(history: &[&Instruction], relative: bool) -> Option<Pattern> {
    let (&last, prefix) = history.split_last()?;
    if !matches!(last.mnemonic.as_str(), "se_mtctr" | "mtctr") {
        return None;
    }
    let (combine, prefix) = if relative {
        let (&add, prefix) = prefix.split_last()?;
        if add.mnemonic != "se_add" {
            return None;
        }
        (Some(add), prefix)
    } else {
        (None, prefix)
    };
    for address_rows in 1..=3 {
        let Some(start) = prefix.len().checked_sub(5 + address_rows) else {
            continue;
        };
        let [compare, guard, shift, loads @ .., add, load] = &prefix[start..] else {
            continue;
        };
        if compare.mnemonic != "se_cmpli"
            || guard.mnemonic != "se_bc"
            || shift.mnemonic != "se_slwi"
            || add.mnemonic != "se_add"
            || !matches!(load.mnemonic.as_str(), "se_lwz" | "e_lwz")
        {
            continue;
        }
        let compare = split_operands(&compare.operands);
        let guard = split_operands(&guard.operands);
        let shift = split_operands(&shift.operands);
        let add = split_operands(&add.operands);
        let load = split_operands(&load.operands);
        let (
            [index, count],
            [test, flag, _],
            [shifted, bits],
            [combined, addend],
            [target, memory],
        ) = (
            compare.as_slice(),
            guard.as_slice(),
            shift.as_slice(),
            add.as_slice(),
            load.as_slice(),
        )
        else {
            continue;
        };
        // The branch on a clear CR0.LT takes the default for index >= count.
        let (offset, base_register) = memory.split_once('(')?;
        let (base, indexed) = if relative {
            (addend, combined)
        } else {
            (combined, addend)
        };
        let load_base = if relative { *index } else { *base };
        if signed_immediate(test) != Some(0)
            || signed_immediate(flag) != Some(0)
            || index != shifted
            || index != indexed
            || base == index
            || signed_immediate(bits) != Some(2)
            || base_register.strip_suffix(')')? != load_base
        {
            continue;
        }
        if let Some(combine) = combine {
            let ops = split_operands(&combine.operands);
            if ops.as_slice() != [*base, *target] || base == target || last.operands.trim() != *base
            {
                continue;
            }
        } else if last.operands.trim() != *target {
            continue;
        }
        let Some(origin) = ppc_base(loads, base) else {
            continue;
        };
        let address = origin.wrapping_add(signed_immediate(offset)? as u32);
        return Some(Pattern {
            start,
            guard: start + 1,
            address: u64::from(address),
            count: signed_immediate(count)?,
            encoding: if relative {
                EntryEncoding::Relative(u64::from(origin))
            } else {
                EntryEncoding::Address
            },
        });
    }
    None
}

fn ppc_indexed_table(history: &[&Instruction]) -> Option<Pattern> {
    let [prefix @ .., load, add, move_ctr] = history else {
        return None;
    };
    if load.mnemonic != "lwzx"
        || add.mnemonic != "add"
        || !matches!(move_ctr.mnemonic.as_str(), "se_mtctr" | "mtctr")
    {
        return None;
    }
    let load_ops = split_operands(&load.operands);
    let add_ops = split_operands(&add.operands);
    let ([value, base, scaled], [dest, lhs, rhs]) = (load_ops.as_slice(), add_ops.as_slice())
    else {
        return None;
    };
    let combines = (*lhs == *value && *rhs == *base) || (*rhs == *value && *lhs == *base);
    if !combines || base == value || base == scaled || move_ctr.operands.trim() != *dest {
        return None;
    }
    for base_rows in 1..=3 {
        let Some(guard) = prefix.len().checked_sub(2 + base_rows) else {
            continue;
        };
        let [test, shift, load_base @ ..] = &prefix[guard..] else {
            continue;
        };
        if test.mnemonic != "e_bc" || shift.mnemonic != "e_slwi" {
            continue;
        }
        let test_ops = split_operands(&test.operands);
        let shift_ops = split_operands(&shift.operands);
        let ([sense, bit, _], [shifted, index, amount]) =
            (test_ops.as_slice(), shift_ops.as_slice())
        else {
            continue;
        };
        if signed_immediate(sense) != Some(1)
            || signed_immediate(bit) != Some(1)
            || shifted != scaled
            || signed_immediate(amount) != Some(2)
        {
            continue;
        }
        // The selected compiler can spill LR between CMP and the CR0.GT test.
        let start = if prefix.get(guard.checked_sub(1)?)?.mnemonic == "se_stw" {
            guard.checked_sub(2)?
        } else {
            guard - 1
        };
        let compare = prefix[start];
        let compare_ops = split_operands(&compare.operands);
        let [reg, highest] = compare_ops.as_slice() else {
            continue;
        };
        if compare.mnemonic != "se_cmpli" || reg != index {
            continue;
        }
        let Some(origin) = ppc_base(load_base, base).map(u64::from) else {
            continue;
        };
        return Some(Pattern {
            start,
            guard,
            address: origin,
            count: signed_immediate(highest)?.checked_add(1)?,
            encoding: EntryEncoding::Relative(origin),
        });
    }
    None
}

fn tricore_memory(text: &str) -> Option<(&str, &str)> {
    let (base, displacement) = text.strip_prefix('[')?.split_once(']')?;
    Some((base.trim(), displacement.trim()))
}

fn tricore_table(history: &[&Instruction], dispatch: &Instruction) -> Option<Pattern> {
    let (combine, prefix) = match history.split_last()? {
        (&add, prefix) if add.mnemonic == "addsc.a" => (Some(add), prefix),
        _ => (None, history),
    };
    let start = prefix.len().checked_sub(5)?;
    let [guard, upper, lower, scale, load] = &prefix[start..] else {
        return None;
    };
    if guard.mnemonic != "jge.u"
        || upper.mnemonic != "movh.a"
        || lower.mnemonic != "lea"
        || scale.mnemonic != "addsc.a"
        || load.mnemonic != if combine.is_some() { "ld.w" } else { "ld.a" }
    {
        return None;
    }
    let (guard, upper, lower, scale, load) = (
        split_operands(&guard.operands),
        split_operands(&upper.operands),
        split_operands(&lower.operands),
        split_operands(&scale.operands),
        split_operands(&load.operands),
    );
    let (
        [index, count, _],
        [high_reg, hi],
        [base, lower],
        [result, source, scaled, bits],
        [target, memory],
    ) = (
        guard.as_slice(),
        upper.as_slice(),
        lower.as_slice(),
        scale.as_slice(),
        load.as_slice(),
    )
    else {
        return None;
    };
    let (lower_reg, lo) = tricore_memory(lower)?;
    let (load_reg, addend) = tricore_memory(memory)?;
    let displacement = if addend.is_empty() {
        0
    } else {
        signed_immediate(addend)?
    };
    if *high_reg != lower_reg
        || base != source
        || result != &load_reg
        || scaled != index
        || signed_immediate(bits) != Some(2)
    {
        return None;
    }
    let branch_register = dispatch
        .operands
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if let Some(combine) = combine {
        let ops = split_operands(&combine.operands);
        let [dest, relative, delta, shift] = ops.as_slice() else {
            return None;
        };
        if *dest != branch_register
            || relative != base
            || delta != target
            || !delta.starts_with('d')
            || base == result
            || signed_immediate(shift) != Some(0)
        {
            return None;
        }
    } else if branch_register != *target {
        return None;
    }
    let origin = (signed_immediate(hi)? as u32)
        .wrapping_shl(16)
        .wrapping_add(signed_immediate(lo)? as u32);
    let address = origin.wrapping_add(displacement as u32);
    Some(Pattern {
        start,
        guard: start,
        address: u64::from(address),
        count: signed_immediate(count)?,
        encoding: if combine.is_some() {
            EntryEncoding::Relative(u64::from(origin))
        } else {
            EntryEncoding::Address
        },
    })
}

// GNU TriCore emits an inline array of four-byte J instructions for some switches.
fn tricore_jump_table(history: &[&Instruction], dispatch: &Instruction) -> Option<Pattern> {
    let start = history.len().checked_sub(4)?;
    let [guard, high, low, scale] = &history[start..] else {
        return None;
    };
    if guard.mnemonic != "jge.u"
        || high.mnemonic != "movh.a"
        || low.mnemonic != "lea"
        || scale.mnemonic != "addsc.a"
    {
        return None;
    }
    let guard = split_operands(&guard.operands);
    let high = split_operands(&high.operands);
    let low = split_operands(&low.operands);
    let scale = split_operands(&scale.operands);
    let ([index, count, _], [hi_reg, hi], [base, memory], [dest, scale_base, shift_reg, shift]) = (
        guard.as_slice(),
        high.as_slice(),
        low.as_slice(),
        scale.as_slice(),
    ) else {
        return None;
    };
    let (lo_reg, lo) = tricore_memory(memory)?;
    let jump_reg = dispatch
        .operands
        .trim()
        .trim_start_matches('[')
        .trim_end_matches(']');
    if *hi_reg != lo_reg
        || base != scale_base
        || index != shift_reg
        || signed_immediate(shift) != Some(2)
        || *dest != jump_reg
    {
        return None;
    }
    let base = (signed_immediate(hi)? as u32) << 16;
    let address = base.wrapping_add(signed_immediate(lo)? as u32);
    Some(Pattern {
        start,
        guard: start,
        address: u64::from(address),
        count: signed_immediate(count)?,
        encoding: EntryEncoding::TriCoreJump,
    })
}

fn dispatch(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    row: &Instruction,
) -> Option<Dispatch> {
    let Pattern {
        start,
        guard,
        address,
        count,
        encoding,
    } = match layout.architecture_at(row.address) {
        Architecture::PowerPcVle => ppc_table(history)?,
        Architecture::TriCore => {
            tricore_table(history, row).or_else(|| tricore_jump_table(history, row))?
        }
        _ => return None,
    };
    let first = history[start].address;
    if !(2..=MAX_CASES).contains(&count)
        || !address.is_multiple_of(4)
        || history[guard].flow != Flow::Conditional
        || history[start..].iter().enumerate().any(|(offset, prev)| {
            let following = history.get(start + offset + 1).unwrap_or(&row).address;
            prev.address.checked_add(u64::from(prev.size)) != Some(following)
                || (start + offset != guard
                    && prev.flow != Flow::Linear
                    && !ppc_pc_materialization(prev, following))
        })
    {
        return None;
    }
    let end = address.checked_add(count as u64 * 4)?;
    let extent = address..end;
    let condition = history[guard].target?;
    if (first..=row.address).contains(&condition) || extent.contains(&condition) {
        return None;
    }
    let section = layout.section(address)?;
    if section.writable || !section.contains_file_address(end - 1) {
        return None;
    }
    let offset = usize::try_from(address - section.address).ok()?;
    let bytes = section
        .bytes(payload)
        .get(offset..offset.checked_add(count as usize * 4)?)?;
    let valid_target = |target: u64| {
        target.is_multiple_of(2)
            && !extent.contains(&target)
            && !(first..=row.address).contains(&target)
            && layout.section(target).is_some_and(|section| {
                section.executable && section.contains_file_address(target + 1)
            })
    };
    let is_code = matches!(encoding, EntryEncoding::TriCoreJump);
    let mut decoder = is_code
        .then(|| Decoder::new(Architecture::TriCore, layout.endian).ok())
        .flatten();
    let targets = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .enumerate()
        .map(|(index, word)| {
            let entry = match layout.endian {
                Endian::Little => u32::from_le_bytes(*word),
                Endian::Big => u32::from_be_bytes(*word),
            };
            match encoding {
                EntryEncoding::TriCoreJump => {
                    let slot = address + index as u64 * 4;
                    let jump = decoder.as_mut()?.decode_one(word, slot)?;
                    (section.executable
                        && jump.mnemonic == "j"
                        && jump.size == 4
                        && jump.flow == Flow::Jump
                        && valid_target(jump.target?))
                    .then_some(slot)
                }
                EntryEncoding::Relative(base) => {
                    let target = base.checked_add_signed(i64::from(entry as i32))?;
                    valid_target(target).then_some(target)
                }
                EntryEncoding::Address => {
                    valid_target(u64::from(entry)).then_some(u64::from(entry))
                }
            }
        })
        .collect::<Option<Vec<_>>>()?;
    Some(Dispatch {
        start: first,
        extent,
        targets,
        section_data: !is_code,
    })
}

pub(crate) fn targets(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    row: &Instruction,
) -> Option<Vec<u64>> {
    dispatch(layout, payload, history, row).map(|dispatch| dispatch.targets)
}

fn tables<'a>(
    rows: &'a [Instruction],
    layout: &'a Layout,
    payload: &'a [u8],
) -> impl Iterator<Item = (u64, Dispatch)> + 'a {
    rows.iter().enumerate().filter_map(move |(index, row)| {
        if !is_dispatch(row, layout.architecture_at(row.address)) {
            return None;
        }
        let history: Vec<_> = rows[index.saturating_sub(LOOKBACK)..index].iter().collect();
        let table = dispatch(layout, payload, &history, row)?;
        let bypass = |address| {
            (table.section_data && table.extent.contains(&address))
                || (table.start < address && address <= row.address)
        };
        if layout
            .entry
            .into_iter()
            .chain(layout.function_starts.iter().copied())
            .any(bypass)
            || rows.iter().any(|other| {
                !table.extent.contains(&other.address)
                    && other.target.is_some_and(|target| {
                        bypass(target)
                            && (!((table.start..row.address).contains(&other.address))
                                || !ppc_pc_materialization(other, target))
                    })
            })
        {
            return None;
        }
        Some((row.address, table))
    })
}

pub(crate) fn exclude_data(rows: &mut Vec<Instruction>, layout: &Layout, payload: &[u8]) {
    if !matches!(
        layout.architecture,
        Architecture::TriCore | Architecture::PowerPcVle
    ) && !layout
        .mode_spans
        .iter()
        .any(|span| span.architecture == Architecture::PowerPcVle)
    {
        return;
    }
    let data_tables: Vec<_> = tables(rows, layout, payload)
        .filter_map(|(_, table)| table.section_data.then_some((table.extent, table.targets)))
        .collect();
    for (extent, targets) in &data_tables {
        if targets.contains(&extent.end) {
            repair_after_table(rows, layout, payload, extent.end);
        }
    }
    if !data_tables.is_empty() {
        rows.retain(|row| {
            !data_tables.iter().any(|(table, _)| {
                table.contains(&row.address)
                    || (row.address < table.start
                        && row.address + u64::from(row.size) > table.start)
            })
        });
    }
}

// Data may look like the first half of an instruction and swallow a case
// target. Restart at the proven target until the original listing rejoins.
pub(crate) fn repair_after_table(
    rows: &mut Vec<Instruction>,
    layout: &Layout,
    payload: &[u8],
    target: u64,
) {
    let first = rows.partition_point(|row| row.address < target);
    if rows.get(first).is_some_and(|row| row.address == target) {
        return;
    }
    let Some(section) = layout.section(target).filter(|section| section.executable) else {
        return;
    };
    let Ok(mut decoder) = Decoder::for_layout(layout, layout.architecture_at(target)) else {
        return;
    };
    let unit = usize::from(layout.address_unit_bytes().max(1));
    let mut repaired = Vec::new();
    let mut address = target;
    for _ in 0..16 {
        let offset = (address - section.address) as usize * unit;
        let Some(tail) = section.bytes(payload).get(offset..) else {
            return;
        };
        let Some(row) = decoder.decode_one(tail, address) else {
            return;
        };
        address += u64::from(row.size);
        repaired.push(row);
        let next = rows.partition_point(|row| row.address < address);
        if rows.get(next).is_none_or(|row| row.address == address)
            || offset + usize::from(repaired.last().unwrap().size) * unit == section.backed_size()
        {
            rows.splice(first..next, repaired);
            return;
        }
    }
}

pub(crate) fn references(rows: &[Instruction], layout: &Layout, payload: &[u8]) -> Vec<Reference> {
    tables(rows, layout, payload)
        .flat_map(|(from, table)| {
            table.targets.into_iter().map(move |to| Reference {
                from,
                to,
                kind: ReferenceKind::Branch,
            })
        })
        .collect()
}
