#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Layout};

fn register(operand: &str) -> Option<usize> {
    let op = operand.trim();
    match op {
        "sp" => Some(3),
        "gp" => Some(4),
        "tp" => Some(5),
        "ep" => Some(30),
        "lp" => Some(31),
        _ => op
            .strip_prefix('r')?
            .parse::<usize>()
            .ok()
            .filter(|&n| n < 32),
    }
}

fn framed_entry(rows: &[Instruction]) -> bool {
    let [first, body @ ..] = rows else {
        return false;
    };
    let operands = split_operands(&first.operands);
    let allocation = match (first.mnemonic.as_str(), operands.as_slice()) {
        ("prepare", [mask, ..]) => return signed_immediate(mask).is_some_and(|mask| mask != 0),
        ("add", [imm, "r3"]) | ("addi", [imm, "r3", "r3"]) => signed_immediate(imm),
        _ => None,
    };
    let Some(allocation) = allocation.filter(|&value| value < 0) else {
        return false;
    };
    let mut saved = 0u32;
    let mut next = first.address.saturating_add(u64::from(first.size));
    for row in body.iter().take(6) {
        if row.address != next || row.flow != Flow::Linear {
            break;
        }
        next = row.address.saturating_add(u64::from(row.size));
        if row.mnemonic == "st.w"
            && let [src, slot] = split_operands(&row.operands).as_slice()
            && let Some(reg @ (2 | 20..=29 | 31)) = register(src)
            && let Some(offset) = slot.strip_suffix("[r3]").and_then(signed_immediate)
            && u64::try_from(offset).is_ok_and(|slot| slot < allocation.unsigned_abs())
            && offset % 4 == 0
        {
            saved |= 1 << reg;
        }
    }
    saved & (1 << 31) != 0 || saved.count_ones() >= 2
}

/// Recover GCC register calls, callbacks, vector slots, and independent frame boundaries.
pub(crate) fn targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> BTreeMap<u64, &'static str> {
    if layout.architecture != Architecture::Rh850
        || !crate::tricore_calls::supports_embedded_stripped_scan(layout)
    {
        return BTreeMap::new();
    }
    const NOPS: &[&str] = &["nop"];
    let mut boundaries: BTreeSet<_> = rows.iter().filter_map(|row| row.target).collect();
    boundaries.extend(layout.function_starts.iter().copied());
    boundaries.extend(layout.entry);
    let mut cond_targets = BTreeSet::new();
    for row in rows {
        if row.flow == Flow::Conditional
            && let Some(t) = row.target
        {
            cond_targets.insert(t);
        }
    }
    let mut address_taken = BTreeSet::new();
    let mut next = None;
    let mut values = [None; 32];
    let mut results = BTreeMap::new();
    for row in rows {
        if next != Some(row.address) || boundaries.contains(&row.address) {
            values.fill(None);
        }
        values[0] = Some(0u32);
        let name = row.mnemonic.as_str();
        let operands = split_operands(&row.operands);
        let value = |operand| {
            signed_immediate(operand)
                .map(|bits| bits as u32)
                .or_else(|| values[register(operand)?])
        };
        if row.flow == Flow::Call
            && name == "jarl"
            && row.target.is_none()
            && let [target, link] = operands.as_slice()
            && matches!(*link, "r31" | "lp")
            && let Some(address) = target
                .strip_prefix('[')
                .and_then(|r| r.strip_suffix(']'))
                .and_then(value)
                .map(u64::from)
            && address != 0
            && address != row.address
            && address.is_multiple_of(2)
            && layout
                .section(address)
                .is_some_and(|section| section.executable)
            && rows
                .binary_search_by_key(&address, |row| row.address)
                .is_ok_and(|index| !rows[index].mnemonic.starts_with('.'))
        {
            results.insert(address, "Constant RH850 call target");
        }
        next = (row.flow == Flow::Linear).then_some(row.address + u64::from(row.size));
        if next.is_none() {
            continue;
        }
        match (name, operands.as_slice()) {
            ("mov", [src, dst]) if let Some(dst) = register(dst) => {
                values[dst] = value(src);
                if row.size == 6
                    && dst != 0
                    && let Some(address) = values[dst].map(u64::from)
                    && address != row.address
                    && address != 0
                    && address.is_multiple_of(2)
                {
                    address_taken.insert(address);
                }
            }
            ("movea" | "movhi", [imm, src, dst]) if let Some(dst) = register(dst) => {
                let shift = if name == "movhi" { 16 } else { 0 };
                values[dst] = value(src)
                    .zip(signed_immediate(imm))
                    .map(|(base, imm)| base.wrapping_add((imm as u32) << shift));
                if dst != 0
                    && let Some(address) = values[dst].map(u64::from)
                    && address != row.address
                    && address != 0
                    && address.is_multiple_of(2)
                {
                    address_taken.insert(address);
                }
            }
            ("ori", [imm, src, dst]) if let Some(dst) = register(dst) => {
                values[dst] = value(src)
                    .zip(signed_immediate(imm))
                    .map(|(base, imm)| base | u32::from(imm as u16));
                if dst != 0
                    && let Some(address) = values[dst].map(u64::from)
                    && address != row.address
                    && address != 0
                    && address.is_multiple_of(2)
                {
                    address_taken.insert(address);
                }
            }
            (
                "add" | "addi" | "and" | "andi" | "or" | "xor" | "xori" | "sxb" | "sxh" | "zxb"
                | "zxh" | "ld.b" | "ld.bu" | "ld.h" | "ld.hu" | "ld.w" | "setf",
                [.., dst],
            ) if let Some(dst) = register(dst) => values[dst] = None,
            ("nop" | "cmp" | "tst" | "st.b" | "st.h" | "st.w", _) => (),
            _ => values.fill(None),
        }
    }
    for address in address_taken {
        if boundaries.contains(&address)
            || results.contains_key(&address)
            || !layout
                .section(address)
                .is_some_and(|section| section.executable)
        {
            continue;
        }
        let Ok(index) = rows.binary_search_by_key(&address, |row| row.address) else {
            continue;
        };
        if !framed_entry(&rows[index..]) {
            continue;
        }
        let mut boundary = address;
        for row in rows[..index].iter().rev().take(8) {
            if row.address.checked_add(u64::from(row.size)) != Some(boundary) {
                break;
            }
            if row.mnemonic == "nop" && !boundaries.contains(&row.address) {
                boundary = row.address;
                continue;
            }
            if matches!(row.flow, Flow::Return | Flow::Jump) {
                results.insert(address, "Address-taken RH850 stack frame");
            }
            break;
        }
    }
    for (idx, row) in rows.iter().enumerate() {
        if !cond_targets.contains(&row.address)
            && crate::tricore_calls::is_clean_boundary(rows, layout, idx, NOPS)
            && framed_entry(&rows[idx..])
        {
            results
                .entry(row.address)
                .or_insert("RH850 function prologue");
        }
        if row.flow == Flow::Jump
            && matches!(row.mnemonic.as_str(), "jr" | "jmp")
            && let Some(tgt) = row.target
            && tgt != row.address
            && !cond_targets.contains(&tgt)
            && layout
                .section(tgt)
                .is_some_and(|s| s.executable && s.contains_file_address(tgt))
            && let Ok(tgt_idx) = rows.binary_search_by_key(&tgt, |r| r.address)
            && crate::tricore_calls::is_clean_boundary(rows, layout, tgt_idx, NOPS)
        {
            let between_ret =
                tgt < row.address && rows[tgt_idx..idx].iter().any(|r| r.flow == Flow::Return);
            if between_ret || framed_entry(&rows[tgt_idx..]) {
                results.entry(tgt).or_insert("RH850 tail jump target");
            }
        }
        if row.mnemonic == "switch"
            && let Some(bytes) = payload
            && let Some(sec) = layout.section(row.address)
        {
            let base = row.address + u64::from(row.size);
            let rel = usize::try_from(base.saturating_sub(sec.address)).unwrap_or(usize::MAX);
            let sec_bytes = sec.bytes(bytes);
            let tbl_bytes = sec_bytes
                .get(rel..sec_bytes.len().min(rel.saturating_add(64)))
                .unwrap_or(&[]);
            for slot in tbl_bytes.as_chunks::<2>().0 {
                let disp = i16::from_le_bytes(*slot) as i64;
                if disp == 0 {
                    break;
                }
                let tgt = (base as i64).wrapping_add(disp << 1) as u64;
                if tgt == row.address || cond_targets.contains(&tgt) {
                    continue;
                }
                if let Ok(tgt_idx) = rows.binary_search_by_key(&tgt, |r| r.address)
                    && crate::tricore_calls::is_clean_boundary(rows, layout, tgt_idx, NOPS)
                    && framed_entry(&rows[tgt_idx..])
                {
                    results.entry(tgt).or_insert("RH850 switch dispatch target");
                }
            }
        }
    }
    for section in layout.sections.iter().filter(|s| s.executable) {
        let mut slots = Vec::new();
        for k in 0..32u64 {
            let slot_va = section.address.saturating_add(k * 16);
            let Ok(idx) = rows.binary_search_by_key(&slot_va, |r| r.address) else {
                break;
            };
            let head = &rows[idx];
            if head.flow != Flow::Jump || !matches!(head.mnemonic.as_str(), "jr" | "jmp") {
                break;
            }
            let slot_end = slot_va.saturating_add(16);
            let mut pad_only = true;
            for tail in &rows[idx + 1..] {
                if tail.address >= slot_end {
                    break;
                }
                if tail.mnemonic != "nop" {
                    pad_only = false;
                    break;
                }
            }
            if !pad_only {
                break;
            }
            slots.push((slot_va, head.target));
        }
        if slots.len() >= 3 {
            for (slot_va, target) in slots {
                results
                    .entry(slot_va)
                    .or_insert("RH850 exception vector slot");
                if let Some(tgt) = target
                    && layout.section(tgt).is_some_and(|s| s.executable)
                    && rows.binary_search_by_key(&tgt, |r| r.address).is_ok()
                {
                    results.entry(tgt).or_insert("RH850 exception handler");
                }
            }
        }
    }
    if let Some(bytes) = payload {
        let mut data_ptrs = BTreeSet::new();
        crate::tricore_calls::collect_elf_data_pointers(
            rows,
            layout,
            bytes,
            &cond_targets,
            2,
            NOPS,
            &mut data_ptrs,
        );
        for (addr, src) in data_ptrs {
            results.entry(addr).or_insert(src);
        }
    }
    results
}
