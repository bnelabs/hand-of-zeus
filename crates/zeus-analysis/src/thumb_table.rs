#![forbid(unsafe_code)]

use std::ops::Range;
use zeus_arch::decode::{Flow, Instruction, immediate, split_operands};
use zeus_core::arch::{Architecture, Endian, Layout, arm32_register};

pub(crate) const LOOKBACK: usize = 12;

pub(crate) fn is_dispatch(row: &Instruction) -> bool {
    matches!(row.mnemonic.as_str(), "tbb" | "tbh")
        || (matches!(row.mnemonic.as_str(), "ldr" | "ldr.w")
            && row.flow == Flow::Jump
            && row.operands.starts_with("pc, ["))
}

pub(crate) fn enters_after_compare(
    rows: &[Instruction],
    history: &[&Instruction],
    dispatch: &Instruction,
) -> bool {
    if matches!(dispatch.mnemonic.as_str(), "tbb" | "tbh") {
        let Some(inner) = dispatch
            .operands
            .strip_prefix('[')
            .and_then(|s| s.strip_suffix(']'))
        else {
            return false;
        };
        let parts = split_operands(inner);
        let Some(index) = parts.get(1).copied() else {
            return false;
        };
        let bound_addr = find_inline_bound(history, dispatch, index)
            .map(|(bound, _)| bound.address)
            .or_else(|| history.last().map(|r| r.address))
            .unwrap_or(dispatch.address);
        return rows.iter().any(|row| {
            row.target
                .is_some_and(|target| target > bound_addr && target <= dispatch.address)
        });
    }
    let protected = &history[history.len().saturating_sub(2)..];
    rows.iter().any(|row| {
        row.target.is_some_and(|target| {
            target == dispatch.address || protected.iter().any(|point| point.address == target)
        })
    })
}

/// Recover the targets of an inline TBB/TBH when a preceding unsigned bounds
/// check or bitmask (`and`/`ubfx`) guards the same index register.
pub(crate) fn table(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    dispatch: &Instruction,
) -> Option<(Range<u64>, Vec<u64>)> {
    if matches!(dispatch.mnemonic.as_str(), "tbb" | "tbh") {
        let targets = inline_targets_from_history(layout, payload, history, dispatch)?;
        let start = dispatch.address.checked_add(u64::from(dispatch.size))?;
        let width = if dispatch.mnemonic == "tbb" { 1 } else { 2 };
        let end = start.checked_add((targets.len() * width) as u64)?;
        return Some((start..end, targets));
    }
    let [.., compare, guard, setup] = history else {
        return None;
    };
    if layout.architecture_at(dispatch.address) != Architecture::Thumb
        || !is_dispatch(dispatch)
        || !matches!(setup.mnemonic.as_str(), "adr" | "adr.w")
        || ![(*compare, *guard), (*guard, *setup), (*setup, dispatch)]
            .into_iter()
            .all(|(a, b)| a.address.checked_add(u64::from(a.size)) == Some(b.address))
    {
        return None;
    }
    let [_, operands]: [&str; 2] = split_operands(&dispatch.operands).try_into().ok()?;
    let [base, index, shift]: [&str; 3] =
        split_operands(operands.strip_prefix('[')?.strip_suffix(']')?)
            .try_into()
            .ok()?;
    if immediate(shift.strip_prefix("lsl ")?) != Some(2)
        || setup.operands.split(',').next().map(arm32_register)? != arm32_register(base)
        || arm32_register(base) == arm32_register(index)
    {
        return None;
    }
    let count = guard_count(compare, guard, index)?;
    let start = setup.data_target?;
    let next = dispatch.address.checked_add(u64::from(dispatch.size))?;
    if start < next || start - next > 4 || !start.is_multiple_of(4) {
        return None;
    }
    let span = start..start.checked_add((count * 4) as u64)?;
    if span.contains(&guard.target?) {
        return None;
    }
    let code = layout
        .section(dispatch.address)
        .filter(|section| section.executable)?;
    let offset = usize::try_from(start.checked_sub(code.address)?).ok()?;
    let bytes = code
        .bytes(payload)
        .get(offset..offset.checked_add(count * 4)?)?;
    let targets = bytes
        .as_chunks::<4>()
        .0
        .iter()
        .map(|&bytes| {
            let pointer = u64::from(match layout.endian {
                Endian::Little => u32::from_le_bytes(bytes),
                Endian::Big => u32::from_be_bytes(bytes),
            });
            let address = pointer & !1;
            (pointer & 1 == 1
                && !span.contains(&address)
                && code.contains_file_address(address + 1)
                && !(guard.address..next).contains(&address)
                && layout.architecture_at(address) == Architecture::Thumb)
                .then_some(address)
        })
        .collect::<Option<Vec<_>>>()?;
    Some((span, targets))
}

fn guard_count(compare: &Instruction, guard: &Instruction, index: &str) -> Option<usize> {
    if !matches!(
        compare
            .mnemonic
            .trim_end_matches(".w")
            .trim_end_matches(".n"),
        "cmp"
    ) || guard.flow != Flow::Conditional
    {
        return None;
    }
    let [operand, limit]: [&str; 2] = split_operands(&compare.operands).try_into().ok()?;
    if arm32_register(operand) != arm32_register(index) {
        return None;
    }
    let limit = usize::try_from(immediate(limit)?).ok()?;
    let count = match guard.mnemonic.as_str() {
        "b.hi" => limit.checked_add(1)?,
        "b.hs" | "b.cs" => limit,
        _ => return None,
    };
    (1..=512).contains(&count).then_some(count)
}

fn writes_arm32_reg(insn: &Instruction, index: &str) -> bool {
    let mnem = insn.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    if matches!(mnem, "cmp" | "cmn" | "tst" | "teq" | "it" | "nop") {
        return false;
    }
    let reg = arm32_register(index);
    if mnem.starts_with("str") || mnem.starts_with("stm") || mnem == "push" {
        return insn.operands.contains('!')
            && insn
                .operands
                .split('[')
                .nth(1)
                .and_then(|s| split_operands(s).first().copied())
                .map(arm32_register)
                == Some(reg);
    }
    split_operands(&insn.operands)
        .first()
        .map(|op| arm32_register(op))
        == Some(reg)
}

fn masked_count(insn: &Instruction, index: &str) -> Option<usize> {
    let mnem = insn.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let ops = split_operands(&insn.operands);
    let target = arm32_register(index);
    if matches!(mnem, "and" | "ands") && ops.len() >= 2 && arm32_register(ops[0]) == target {
        let mask = immediate(ops.last().copied()?)?;
        if (1..=255).contains(&mask) && ((mask + 1) & mask) == 0 {
            return Some(mask as usize + 1);
        }
    } else if mnem == "ubfx"
        && ops.len() >= 4
        && arm32_register(ops[0]) == target
        && immediate(ops[2]) == Some(0)
        && let Some(width) = immediate(ops[3])
        && (1..=8).contains(&width)
    {
        return Some(1usize << width);
    }
    None
}

fn find_inline_bound<'a>(
    history: &[&'a Instruction],
    dispatch: &Instruction,
    index: &str,
) -> Option<(&'a Instruction, usize)> {
    let mut next_addr = dispatch.address;
    let mut steps = 0usize;
    for i in (0..history.len()).rev() {
        let insn = history[i];
        if insn.address.checked_add(u64::from(insn.size)) != Some(next_addr) || steps >= LOOKBACK {
            break;
        }
        next_addr = insn.address;
        steps += 1;

        if insn.flow == Flow::Conditional && steps <= 7 && i > 0 {
            let cmp = history[i - 1];
            if cmp.address.checked_add(u64::from(cmp.size)) == Some(insn.address)
                && let Some(count) = guard_count(cmp, insn, index)
            {
                return Some((insn, count));
            }
        }
        if let Some(count) = masked_count(insn, index) {
            return Some((insn, count));
        }
        if insn.flow != Flow::Linear || writes_arm32_reg(insn, index) {
            break;
        }
    }
    None
}

#[cfg(test)]
fn inline_targets(
    layout: &Layout,
    payload: &[u8],
    compare: &Instruction,
    guard: &Instruction,
    dispatch: &Instruction,
) -> Option<Vec<u64>> {
    inline_targets_from_history(layout, payload, &[compare, guard], dispatch)
}

fn inline_targets_from_history(
    layout: &Layout,
    payload: &[u8],
    history: &[&Instruction],
    dispatch: &Instruction,
) -> Option<Vec<u64>> {
    let width = match dispatch.mnemonic.as_str() {
        "tbb" => 1,
        "tbh" => 2,
        _ => return None,
    };
    if layout.architecture_at(dispatch.address) != Architecture::Thumb {
        return None;
    }
    let dispatch_operands = split_operands(dispatch.operands.strip_prefix('[')?.strip_suffix(']')?);
    let [base, index, ..] = dispatch_operands.as_slice() else {
        return None;
    };
    if *base != "pc" {
        return None;
    }
    let (bound_insn, count) = find_inline_bound(history, dispatch, index)?;
    let data_start = dispatch.address.checked_add(4)?;
    let data_end = data_start.checked_add((count * width) as u64)?;
    if bound_insn.flow == Flow::Conditional
        && bound_insn
            .target
            .is_some_and(|t| (dispatch.address..data_end).contains(&t))
    {
        return None;
    }
    let section = layout
        .section(dispatch.address)
        .filter(|section| section.executable)?;
    let offset = usize::try_from(data_start.checked_sub(section.address)?).ok()?;
    let bytes = section
        .bytes(payload)
        .get(offset..offset.checked_add(count * width)?)?;
    bytes
        .chunks_exact(width)
        .map(|entry| {
            let words = if width == 1 {
                u64::from(entry[0])
            } else {
                let word: [u8; 2] = entry.try_into().ok()?;
                u64::from(match layout.endian {
                    Endian::Little => u16::from_le_bytes(word),
                    Endian::Big => u16::from_be_bytes(word),
                })
            };
            let target = data_start.checked_add(2 * words)?;
            (target >= data_end
                && section.contains_file_address(target + 1)
                && layout.architecture_at(target) == Architecture::Thumb)
                .then_some(target)
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Function, ReferenceKind, analysis::discover_jump_tables, demand::decode_body};
    use std::collections::BTreeSet;
    use zeus_core::arch::Section;

    #[test]
    fn bounded_absolute_thumb_table_checks_tags_and_excludes_words() {
        let mut image = vec![0; 0x28];
        image[..12].copy_from_slice(&[
            0x02, 0x28, 0x0f, 0xd8, 0x01, 0xa2, 0x52, 0xf8, 0x20, 0xf0, 0x00, 0xbf,
        ]);
        for (index, pointer) in [0x1019_u32, 0x101d, 0x1021].into_iter().enumerate() {
            image[12 + index * 4..16 + index * 4].copy_from_slice(&pointer.to_le_bytes());
        }
        for offset in [0x18, 0x1c, 0x20, 0x24] {
            image[offset..offset + 4].copy_from_slice(&[0x01, 0x20, 0x70, 0x47]);
        }
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: image.len() as u64,
            offset: 0,
            file_size: image.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let function = Function {
            start: 0x1000,
            end: 0x1028,
            name: "switch".into(),
            source: "test",
        };
        let (rows, _) = decode_body(&layout, &image, &function, &BTreeSet::new(), 64);
        assert!(
            !rows
                .iter()
                .any(|row| (0x100c..0x1018).contains(&row.address))
        );
        assert_eq!(
            discover_jump_tables(&rows, &layout, &image)
                .iter()
                .map(|r| r.to)
                .collect::<Vec<_>>(),
            [0x1018, 0x101c, 0x1020]
        );
        image[12] &= !1;
        assert!(discover_jump_tables(&rows, &layout, &image).is_empty());
    }

    #[test]
    fn bounded_thumb_tables_add_case_paths_and_leave_inline_data_out_of_the_body() {
        let guard = [0x02, 0x28]; // cmp r0, #2
        let cases = [
            0x07, 0x20, 0x70, 0x47, 0x0e, 0x20, 0x70, 0x47, 0x15, 0x20, 0x70, 0x47, 0x63, 0x20,
            0x70, 0x47,
        ];
        for (table, case_offset) in [
            (vec![0x09, 0xd8, 0xdf, 0xe8, 0x00, 0xf0, 2, 4, 6, 0], 12),
            (
                vec![0x0a, 0xd8, 0xdf, 0xe8, 0x10, 0xf0, 3, 0, 5, 0, 7, 0],
                14,
            ),
        ] {
            let image = [guard.as_slice(), &table, &cases].concat();
            let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
            layout.sections.push(Section {
                group: "Memory".into(),
                name: ".text".into(),
                address: 0x1000,
                size: image.len() as u64,
                offset: 0,
                file_size: image.len(),
                executable: true,
                writable: false,
                data: None,
            });
            let function = Function {
                start: 0x1000,
                end: 0x1000 + image.len() as u64,
                name: "switch".into(),
                source: "test",
            };
            let (rows, coverage) = decode_body(&layout, &image, &function, &BTreeSet::new(), 64);
            assert!(!coverage.capped);
            assert!(
                !rows
                    .iter()
                    .any(|row| (0x1008..0x1000 + case_offset).contains(&row.address))
            );
            let refs = discover_jump_tables(&rows, &layout, &image);
            let hits: Vec<_> = refs
                .iter()
                .filter(|r| r.from == 0x1004 && r.kind == ReferenceKind::Branch)
                .map(|r| r.to)
                .collect();
            assert_eq!(hits, [0, 4, 8].map(|offset| 0x1000 + case_offset + offset));
            let mut wrong_compare = rows[0].clone();
            wrong_compare.operands = "r1, #2".into();
            assert!(inline_targets(&layout, &image, &wrong_compare, &rows[1], &rows[2]).is_none());
        }
    }

    #[test]
    fn masked_non_adjacent_tbb_table_recovers_all_targets() {
        // 0x1000: beq 0x1004 (branch to `and`)
        // 0x1002: movs r0, #0
        // 0x1004: and r3, r3, #3
        // 0x1008: str.w r0, [r1]
        // 0x100c: tbb [pc, r3] + 4 bytes [2, 4, 6, 8] -> targets 0x1014, 0x1018, 0x101c, 0x1020
        let image = [
            0xff,
            0xd0, // beq 0x1004 (offset 0 -> PC+4 = 0x1004? Wait: 0x1000+4-2 = 0x1002; offset 0: target = 0x1004)
            0x00, 0x20, // movs r0, #0
            0x03, 0xf0, 0x03, 0x03, // and r3, r3, #3
            0xc1, 0xf8, 0x00, 0x00, // str.w r0, [r1]
            0xdf, 0xe8, 0x03, 0xf0, // tbb [pc, r3]
            0x02, 0x04, 0x06, 0x08, // table bytes at 0x1010..0x1014
            0x10, 0x20, 0x70, 0x47, // case 0 @ 0x1014
            0x20, 0x20, 0x70, 0x47, // case 1 @ 0x1018
            0x30, 0x20, 0x70, 0x47, // case 2 @ 0x101c
            0x40, 0x20, 0x70, 0x47, // case 3 @ 0x1020
        ];
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x1000,
            size: image.len() as u64,
            offset: 0,
            file_size: image.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let function = Function {
            start: 0x1000,
            end: 0x1000 + image.len() as u64,
            name: "masked_tbb".into(),
            source: "test",
        };
        let (rows, coverage) = decode_body(&layout, &image, &function, &BTreeSet::new(), 64);
        assert!(!coverage.capped);
        assert!(!rows.iter().any(|r| (0x1010..0x1014).contains(&r.address)));
        let refs = discover_jump_tables(&rows, &layout, &image);
        let hits: Vec<_> = refs
            .iter()
            .filter(|r| r.from == 0x100c && r.kind == ReferenceKind::Branch)
            .map(|r| r.to)
            .collect();
        assert_eq!(hits, vec![0x1014, 0x1018, 0x101c, 0x1020]);
    }
}
