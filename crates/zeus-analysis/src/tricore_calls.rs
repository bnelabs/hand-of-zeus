#![forbid(unsafe_code)]

//! TriCore indirect-call, callback, prologue, and tail-jump entry recovery.

use std::collections::BTreeSet;
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Endian, Layout};

fn literal(operand: &str) -> Option<u32> {
    signed_immediate(operand).map(|value| value as u32)
}

fn register(operand: &str) -> Option<usize> {
    let operand = operand.trim();
    if let Some(data) = operand.strip_prefix('d') {
        return data.parse::<usize>().ok().filter(|&number| number < 16);
    }
    operand
        .strip_prefix('a')?
        .parse::<usize>()
        .ok()
        .filter(|&number| number < 16)
        .map(|number| number + 16)
}

fn indirect_target_reg(operand: &str) -> Option<usize> {
    let stripped = operand
        .trim()
        .strip_prefix('[')
        .and_then(|rest| rest.strip_suffix(']'))
        .unwrap_or(operand);
    register(stripped)
}

fn section_index(layout: &Layout, address: u64) -> Option<usize> {
    layout
        .sections
        .iter()
        .position(|section| section.contains_file_address(address))
}

pub(super) fn read_u32_at_va(layout: &Layout, payload: &[u8], va: u64) -> Option<u32> {
    let sec = layout.section(va)?;
    let rel = usize::try_from(va.checked_sub(sec.address)?).ok()?;
    let raw: [u8; 4] = sec
        .bytes(payload)
        .get(rel..rel.checked_add(4)?)?
        .try_into()
        .ok()?;
    Some(match layout.endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

pub(super) fn supports_embedded_stripped_scan(layout: &Layout) -> bool {
    let f = layout.format;
    matches!(
        f,
        "ELF"
            | "Raw"
            | "Raw binary"
            | "Intel HEX"
            | "Motorola S-Record"
            | "UF2"
            | zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT
    ) || f.contains("VBF")
        || f.contains("SGO")
        || f.contains("FRF")
        || f.contains("BMW")
        || f.contains("GBF")
        || f.contains("ODX")
        || f.contains("Bosch")
        || f.contains("OEM")
}

fn normalize_tricore_code_va(layout: &Layout, addr: u64) -> u64 {
    if layout.architecture == Architecture::TriCore
        && !layout
            .section(addr)
            .is_some_and(|s| s.executable && s.contains_file_address(addr))
    {
        let alias = if (0xA000_0000..0xB000_0000).contains(&addr) {
            addr - 0x2000_0000
        } else if (0x8000_0000..0x9000_0000).contains(&addr) {
            addr + 0x2000_0000
        } else {
            addr
        };
        if alias != addr
            && layout
                .section(alias)
                .is_some_and(|s| s.executable && s.contains_file_address(alias))
        {
            return alias;
        }
    }
    addr
}

fn is_stub_section(layout: &Layout, address: u64) -> bool {
    layout
        .section(address)
        .is_some_and(|section| section.name.contains("stubs") || section.name.starts_with(".plt"))
}

fn is_valid_code_addr(layout: &Layout, address: u64, align: u64) -> bool {
    let addr = normalize_tricore_code_va(layout, address);
    addr != 0
        && addr.is_multiple_of(align)
        && !is_stub_section(layout, addr)
        && layout
            .section(addr)
            .is_some_and(|section| section.executable && section.contains_file_address(addr))
}

fn is_literal_pool_word(rows: &[Instruction], idx: usize, addr: u64) -> bool {
    let win_start = idx.saturating_sub(128);
    rows[win_start..idx].iter().any(|r| {
        matches!(
            r.mnemonic.trim_end_matches(".w").trim_end_matches(".n"),
            "ldr" | "ldrd" | "vldr" | "add" | "adr"
        ) && r.data_target.is_some_and(|dt| {
            let width = if matches!(r.mnemonic.as_str(), "ldrd")
                || (r.mnemonic == "vldr" && r.operands.starts_with('d'))
            {
                8
            } else {
                4
            };
            addr >= dt && addr < dt + width
        })
    })
}

pub(super) fn is_clean_boundary(
    rows: &[Instruction],
    layout: &Layout,
    idx: usize,
    nop_mnemonics: &[&str],
) -> bool {
    let is_pad = |r: &Instruction| {
        let mnem = r.mnemonic.as_str();
        nop_mnemonics.contains(&mnem)
            || matches!(mnem, "nop" | "nop.w" | "nop.n" | "udf" | "bkpt")
            || (rows.len() >= 256 && mnem == "movs" && r.size == 2 && r.operands.trim() == "r0, r0")
    };
    if idx >= rows.len() || is_pad(&rows[idx]) {
        return false;
    }
    let cur_sec = section_index(layout, rows[idx].address);
    let mut probe = idx;
    let mut skipped = 0usize;
    while probe > 0
        && skipped < 48
        && (is_pad(&rows[probe - 1])
            || is_literal_pool_word(rows, probe - 1, rows[probe - 1].address))
    {
        let prev = &rows[probe - 1];
        if prev.address.saturating_add(u64::from(prev.size)) < rows[probe].address
            || section_index(layout, prev.address) != cur_sec
        {
            return true;
        }
        probe -= 1;
        skipped += 1;
    }
    if probe == 0 {
        return true;
    }
    let prev = &rows[probe - 1];
    section_index(layout, prev.address) != cur_sec
        || prev.address.saturating_add(u64::from(prev.size)) < rows[probe].address
        || matches!(prev.flow, Flow::Return | Flow::Jump)
}

pub(super) fn collect_elf_data_pointers(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
    cond_targets: &BTreeSet<u64>,
    align: u64,
    nop_mnemonics: &[&str],
    out: &mut BTreeSet<(u64, &'static str)>,
) {
    if !supports_embedded_stripped_scan(layout) || rows.is_empty() {
        return;
    }
    for section in &layout.sections {
        if section.executable || section.backed_size() < 4 {
            continue;
        }
        if section.name.starts_with(".debug")
            || section.name.starts_with(".strtab")
            || section.name.starts_with(".symtab")
            || section.name.starts_with(".shstrtab")
            || section.name.starts_with(".comment")
            || section.name.starts_with(".note")
            || section.name.starts_with(".rel")
            || section.name.starts_with(".eh_frame")
        {
            continue;
        }
        let bytes = section.bytes(payload);
        for chunk in bytes.as_chunks::<4>().0 {
            let word = match layout.endian {
                Endian::Little => u32::from_le_bytes(*chunk),
                Endian::Big => u32::from_be_bytes(*chunk),
            };
            let raw_candidate = u64::from(word);
            let candidate = if matches!(
                layout.architecture_at(raw_candidate & !1),
                Architecture::Thumb
            ) && (raw_candidate & 1) != 0
            {
                raw_candidate & !1
            } else {
                normalize_tricore_code_va(layout, raw_candidate)
            };
            let eff_align = if matches!(layout.architecture_at(candidate), Architecture::Thumb) {
                align.min(2)
            } else {
                align
            };
            if !is_valid_code_addr(layout, candidate, eff_align)
                || cond_targets.contains(&candidate)
            {
                continue;
            }
            if let Ok(idx) = rows.binary_search_by_key(&candidate, |row| row.address)
                && is_clean_boundary(rows, layout, idx, nop_mnemonics)
            {
                out.insert((candidate, "ELF data-table function pointer"));
            }
        }
    }
}

fn is_strong_prologue(row: &Instruction) -> bool {
    match row.mnemonic.as_str() {
        "svlcx" | "bisr" => true,
        "sub.a" => split_operands(&row.operands).first().copied() == Some("a10"),
        "mov.aa" => split_operands(&row.operands) == ["a14", "a10"],
        "st.w" | "st.d" | "st.a" => row.operands.contains("[a10]"),
        _ => false,
    }
}

fn is_tail_restoring_site(rows: &[Instruction], idx: usize) -> bool {
    let start = idx.saturating_sub(3);
    rows[start..idx].iter().any(|row| {
        row.mnemonic == "rslcx"
            || (row.mnemonic == "add.a"
                && split_operands(&row.operands).first().copied() == Some("a10"))
            || (row.mnemonic == "ld.a" && row.operands.contains("[a10]"))
    })
}

fn set_constant(regs: &mut [Option<u32>; 32], row: &Instruction, operands: &[&str]) -> Option<u32> {
    let dest = operands.first().and_then(|dst| register(dst))?;
    let val = |operand: &str| literal(operand).or_else(|| regs[register(operand)?]);
    let computed = match (row.mnemonic.as_str(), operands) {
        ("movh" | "movh.a", [_, src]) => literal(src).map(|imm| imm << 16),
        ("mov" | "mov.u" | "mov.d" | "mov.a" | "mov.aa", [_, src]) => val(src),
        ("addi" | "add" | "add.a", [_, src, rhs]) => {
            val(src).zip(val(rhs)).map(|(a, b)| a.wrapping_add(b))
        }
        ("or", [_, src, rhs]) => val(src).zip(val(rhs)).map(|(a, b)| a | b),
        ("lea", [_, src]) => src
            .strip_prefix('[')
            .and_then(|rest| rest.split_once(']'))
            .and_then(|(base, offset)| {
                val(base).map(|b| b.wrapping_add(literal(offset).unwrap_or(0)))
            })
            .or_else(|| literal(src)),
        _ => None,
    };
    regs[dest] = computed;
    computed
}

pub(crate) fn targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    if layout.architecture != Architecture::TriCore || rows.is_empty() {
        return Vec::new();
    }

    const NOPS: &[&str] = &["nop"];
    let mut all_targets = BTreeSet::new();
    let mut cond_targets = BTreeSet::new();
    for row in rows {
        if let Some(target) = row.target {
            all_targets.insert(target);
            if row.flow == Flow::Conditional {
                cond_targets.insert(target);
            }
        }
    }

    let mut found = BTreeSet::new();
    let mut regs = [None; 32];
    let mut next = None;
    let mut materialized = BTreeSet::new();

    for row in rows {
        if Some(row.address) != next || all_targets.contains(&row.address) {
            regs.fill(None);
        }
        next = (row.flow == Flow::Linear)
            .then(|| row.address.checked_add(u64::from(row.size)))
            .flatten();

        let operands = split_operands(&row.operands);
        if matches!(row.mnemonic.as_str(), "calli" | "jli" | "fcalli" | "ji") {
            if let Some(reg) = operands.first().and_then(|op| indirect_target_reg(op))
                && let Some(raw) = regs[reg]
            {
                let target = normalize_tricore_code_va(layout, u64::from(raw));
                if target != row.address
                    && is_valid_code_addr(layout, target, 2)
                    && !cond_targets.contains(&target)
                    && let Ok(tidx) = rows.binary_search_by_key(&target, |r| r.address)
                    && (row.mnemonic != "ji" || is_clean_boundary(rows, layout, tidx, NOPS))
                {
                    found.insert((target, "TriCore indirect call target"));
                }
            }
            if row.mnemonic == "ji" {
                regs.fill(None);
            }
            continue;
        }
        if row.flow == Flow::Call {
            regs.fill(None);
            continue;
        }
        if row.flow == Flow::Linear
            && let Some(computed) = set_constant(&mut regs, row, &operands)
        {
            let candidate = u64::from(computed);
            if is_valid_code_addr(layout, candidate, 2) {
                materialized.insert(candidate);
            }
        }
    }

    if supports_embedded_stripped_scan(layout) {
        for candidate in materialized {
            if !cond_targets.contains(&candidate)
                && let Ok(idx) = rows.binary_search_by_key(&candidate, |r| r.address)
                && is_clean_boundary(rows, layout, idx, NOPS)
            {
                found.insert((candidate, "TriCore materialized callback"));
            }
        }
        if let Some(bytes) = payload {
            collect_elf_data_pointers(rows, layout, bytes, &cond_targets, 2, NOPS, &mut found);
        }
        for (idx, row) in rows.iter().enumerate() {
            if is_strong_prologue(row)
                && !cond_targets.contains(&row.address)
                && is_clean_boundary(rows, layout, idx, NOPS)
                && is_valid_code_addr(layout, row.address, 2)
            {
                found.insert((row.address, "TriCore function prologue"));
            }
            if row.flow == Flow::Jump
                && matches!(row.mnemonic.as_str(), "j" | "ja")
                && let Some(tgt) = row.target
                && tgt != row.address
                && !cond_targets.contains(&tgt)
                && is_valid_code_addr(layout, tgt, 2)
                && let Ok(tgt_idx) = rows.binary_search_by_key(&tgt, |r| r.address)
                && is_clean_boundary(rows, layout, tgt_idx, NOPS)
            {
                let has_between_ret =
                    tgt < row.address && rows[tgt_idx..idx].iter().any(|r| r.flow == Flow::Return);
                if is_strong_prologue(&rows[tgt_idx])
                    || has_between_ret
                    || is_tail_restoring_site(rows, idx)
                {
                    found.insert((tgt, "TriCore tail jump target"));
                }
            }
        }
    }

    found.into_iter().collect()
}
