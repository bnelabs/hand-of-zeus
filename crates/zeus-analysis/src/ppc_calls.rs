#![forbid(unsafe_code)]

//! PowerPC 32-bit and VLE indirect-call, callback, and prologue recovery.

use crate::tricore_calls::{
    collect_elf_data_pointers, is_clean_boundary, supports_embedded_stripped_scan,
};
use std::collections::BTreeSet;
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Layout};

const REG_CTR: usize = 32;
const REG_LR: usize = 33;

fn literal(operand: &str) -> Option<u32> {
    signed_immediate(operand).map(|value| value as u32)
}

fn gpr(operand: &str) -> Option<usize> {
    operand
        .trim()
        .strip_prefix('r')?
        .parse::<usize>()
        .ok()
        .filter(|&number| number < 32)
}

fn is_strong_prologue(row: &Instruction) -> bool {
    match row.mnemonic.as_str() {
        "e_stmvgprw" | "e_stmvsrrw" | "e_stmvcsrrw" | "se_mflr" | "mflr" | "e_stmw" => true,
        "e_stwu" | "stwu" | "se_stwu" => {
            split_operands(&row.operands).first().copied() == Some("r1")
                || row.operands.contains("(r1)")
        }
        _ => false,
    }
}

fn update_constants(
    regs: &mut [Option<u32>; 34],
    row: &Instruction,
    operands: &[&str],
) -> Option<u32> {
    match (row.mnemonic.as_str(), operands) {
        ("mtctr" | "se_mtctr", [src]) => {
            let val = gpr(src).and_then(|r| regs[r]);
            regs[REG_CTR] = val;
            None
        }
        ("mtlr" | "se_mtlr", [src]) => {
            let val = gpr(src).and_then(|r| regs[r]);
            regs[REG_LR] = val;
            None
        }
        _ => {
            let dest = operands.first().and_then(|dst| gpr(dst))?;
            let val = |operand: &str| literal(operand).or_else(|| regs[gpr(operand)?]);
            let computed = match (row.mnemonic.as_str(), operands) {
                ("lis" | "e_lis", [_, src]) => literal(src).map(|imm| imm << 16),
                ("li" | "e_li" | "se_li" | "mr" | "se_mr", [_, src]) => val(src),
                ("addi" | "e_add16i" | "addic", [_, src, imm]) => {
                    val(src).zip(literal(imm)).map(|(a, b)| a.wrapping_add(b))
                }
                ("ori" | "e_ori", [_, src, imm]) => val(src).zip(literal(imm)).map(|(a, b)| a | b),
                ("e_or2i", [_, imm]) => regs[dest].zip(literal(imm)).map(|(a, b)| a | b),
                ("e_add2i." | "se_addi", [_, imm]) => {
                    regs[dest].zip(literal(imm)).map(|(a, b)| a.wrapping_add(b))
                }
                _ => None,
            };
            regs[dest] = computed;
            computed
        }
    }
}

pub(crate) fn targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    if !matches!(
        layout.architecture,
        Architecture::PowerPcVle | Architecture::PowerPc32
    ) || rows.is_empty()
    {
        return Vec::new();
    }

    const NOPS: &[&str] = &["nop", "se_nop"];
    let align = if layout.architecture == Architecture::PowerPcVle {
        2
    } else {
        4
    };
    let mut all_targets = BTreeSet::new();
    let mut cond_targets = BTreeSet::new();
    let mut pic_next_targets = BTreeSet::new();
    for row in rows {
        if let Some(target) = row.target {
            all_targets.insert(target);
            if row.flow == Flow::Conditional {
                cond_targets.insert(target);
            }
            if matches!(row.flow, Flow::Call | Flow::Jump)
                && row.address.checked_add(u64::from(row.size)) == Some(target)
            {
                pic_next_targets.insert(target);
            }
        }
    }

    let mut found = BTreeSet::new();
    let mut regs = [None; 34];
    let mut next = None;
    let mut materialized = BTreeSet::new();

    for row in rows {
        if Some(row.address) != next || all_targets.contains(&row.address) {
            regs.fill(None);
        }
        next = (row.flow == Flow::Linear)
            .then(|| row.address.checked_add(u64::from(row.size)))
            .flatten();

        if matches!(
            row.mnemonic.as_str(),
            "se_bctrl" | "bctrl" | "se_bctr" | "bctr"
        ) {
            if let Some(raw) = regs[REG_CTR] {
                let target = u64::from(raw);
                if target != row.address
                    && target.is_multiple_of(align)
                    && !cond_targets.contains(&target)
                    && let Ok(tidx) = rows.binary_search_by_key(&target, |r| r.address)
                    && (matches!(row.mnemonic.as_str(), "se_bctrl" | "bctrl")
                        || is_clean_boundary(rows, layout, tidx, NOPS))
                {
                    found.insert((target, "PowerPC indirect CTR call target"));
                }
            }
            regs.fill(None);
            continue;
        }
        if matches!(row.mnemonic.as_str(), "se_blrl" | "blrl") {
            if let Some(raw) = regs[REG_LR] {
                let target = u64::from(raw);
                if target != row.address
                    && target.is_multiple_of(align)
                    && rows.binary_search_by_key(&target, |r| r.address).is_ok()
                {
                    found.insert((target, "PowerPC indirect LR call target"));
                }
            }
            regs.fill(None);
            continue;
        }
        if row.flow == Flow::Call {
            regs.fill(None);
            continue;
        }
        if row.flow == Flow::Linear {
            let operands = split_operands(&row.operands);
            if !NOPS.contains(&row.mnemonic.as_str())
                && let Some(computed) = update_constants(&mut regs, row, &operands)
            {
                let candidate = u64::from(computed);
                if candidate != 0
                    && candidate.is_multiple_of(align)
                    && layout.section(candidate).is_some_and(|s| s.executable)
                {
                    materialized.insert(candidate);
                }
            }
        }
    }

    if supports_embedded_stripped_scan(layout) {
        for candidate in materialized {
            if !cond_targets.contains(&candidate)
                && !pic_next_targets.contains(&candidate)
                && let Ok(idx) = rows.binary_search_by_key(&candidate, |r| r.address)
                && is_clean_boundary(rows, layout, idx, NOPS)
            {
                found.insert((candidate, "PowerPC materialized callback"));
            }
        }
        if let Some(bytes) = payload {
            collect_elf_data_pointers(rows, layout, bytes, &cond_targets, align, NOPS, &mut found);
        }
        for (idx, row) in rows.iter().enumerate() {
            if is_strong_prologue(row)
                && !cond_targets.contains(&row.address)
                && !pic_next_targets.contains(&row.address)
                && is_clean_boundary(rows, layout, idx, NOPS)
                && row.address.is_multiple_of(align)
            {
                found.insert((row.address, "PowerPC function prologue"));
            }
        }
    }

    found.into_iter().collect()
}
