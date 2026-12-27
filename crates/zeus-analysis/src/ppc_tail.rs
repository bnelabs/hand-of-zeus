#![forbid(unsafe_code)]

use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, split_operands};
use zeus_core::arch::{Architecture, Layout};

fn is_restore_ladder(rows: &[Instruction], start_idx: usize) -> bool {
    let max_idx = (start_idx + 24).min(rows.len());
    let mut saw_load = false;
    let mut idx = start_idx;
    while idx < max_idx {
        let row = &rows[idx];
        match row.mnemonic.as_str() {
            "e_lmw" | "lmw" | "e_lwz" | "se_lwz" | "lwz" | "e_lwzu" => saw_load = true,
            "se_mtlr" | "mtlr" | "se_addi" | "e_add16i" | "addi" | "se_nop" | "nop" => {}
            "se_blr" | "blr" => return saw_load,
            _ => return false,
        }
        if idx + 1 < max_idx
            && row.address.saturating_add(u64::from(row.size)) != rows[idx + 1].address
        {
            return false;
        }
        idx += 1;
    }
    false
}

fn is_frame_restoring_tail_window(rows: &[Instruction], jump_idx: usize) -> bool {
    let mut saw_mtlr = false;
    let mut saw_sp_pop = false;
    let floor = jump_idx.saturating_sub(5);
    let mut i = jump_idx;
    while i > floor {
        let prev = &rows[i - 1];
        if prev.flow != Flow::Linear
            || prev.address.saturating_add(u64::from(prev.size)) != rows[i].address
        {
            break;
        }
        match prev.mnemonic.as_str() {
            "se_mtlr" | "mtlr" => saw_mtlr = true,
            "se_addi" | "e_add16i" | "addi"
                if split_operands(&prev.operands).first().copied() == Some("r1") =>
            {
                saw_sp_pop = true;
            }
            _ => {}
        }
        if saw_mtlr && saw_sp_pop {
            return true;
        }
        i -= 1;
    }
    false
}

pub(crate) fn discover(
    rows: &[Instruction],
    layout: &Layout,
    seeds: &BTreeMap<u64, (String, u64, &'static str)>,
) -> Vec<u64> {
    if !matches!(
        layout.architecture,
        Architecture::PowerPcVle | Architecture::PowerPc32
    ) {
        return Vec::new();
    }

    let cond_targets: BTreeSet<u64> = rows
        .iter()
        .filter(|row| row.flow == Flow::Conditional)
        .filter_map(|row| row.target)
        .collect();

    let mut targets = BTreeSet::new();
    for (idx, row) in rows.iter().enumerate() {
        if row.flow != Flow::Jump || !matches!(row.mnemonic.as_str(), "e_b" | "se_b" | "b") {
            continue;
        }
        let Some(target) = row.target else {
            continue;
        };
        if seeds.contains_key(&target) || target == row.address {
            continue;
        }
        let Ok(tgt_idx) = rows.binary_search_by_key(&target, |candidate| candidate.address) else {
            continue;
        };
        if rows[tgt_idx].mnemonic.starts_with('.') {
            continue;
        }
        if is_frame_restoring_tail_window(rows, idx)
            || (!cond_targets.contains(&target) && is_restore_ladder(rows, tgt_idx))
        {
            targets.insert(target);
        }
    }
    targets.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Endian, Section};

    fn row(
        address: u64,
        size: u8,
        mnemonic: &str,
        operands: &str,
        flow: Flow,
        target: Option<u64>,
    ) -> Instruction {
        Instruction {
            address,
            size,
            mnemonic: mnemonic.into(),
            operands: operands.into(),
            flow,
            target,
            data_target: None,
            delay_slots: 0,
            packet_flags: 0,
            sleigh: None,
            structured: None,
        }
    }

    #[test]
    fn discovers_relaxed_tail_and_restore_ladder() {
        let mut layout = Layout::new("ELF", Architecture::PowerPcVle, Endian::Big, 32);
        layout.entry = Some(0x1000);
        layout.sections = vec![Section {
            group: String::new(),
            name: ".text".into(),
            address: 0x1000,
            size: 0x100,
            offset: 0,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        }];
        let rows = vec![
            row(0x1000, 4, "e_lwz", "r0, 20(r1)", Flow::Linear, None),
            row(0x1004, 2, "se_mtlr", "r0", Flow::Linear, None),
            row(0x1006, 2, "se_addi", "r1, 0x10", Flow::Linear, None),
            row(0x1008, 4, "e_b", "0x1020", Flow::Jump, Some(0x1020)),
            row(0x100c, 4, "e_b", "0x1030", Flow::Jump, Some(0x1030)),
            row(0x1020, 2, "se_blr", "", Flow::Return, None),
            row(0x1030, 4, "e_lmw", "r28, 0(r1)", Flow::Linear, None),
            row(0x1034, 2, "se_mtlr", "r0", Flow::Linear, None),
            row(0x1036, 2, "se_blr", "", Flow::Return, None),
        ];
        let found = discover(&rows, &layout, &BTreeMap::new());
        assert_eq!(found, vec![0x1020, 0x1030]);
    }
}
