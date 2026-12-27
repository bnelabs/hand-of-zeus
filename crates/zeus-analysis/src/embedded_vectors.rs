#![forbid(unsafe_code)]

use crate::{Reference, ReferenceKind};
use std::collections::BTreeSet;
use zeus_arch::decode::{Decoder, Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Layout};

const TRICORE_BIV: u32 = 0xfe20;
const TRICORE_BTV: u32 = 0xfe24;
const BOOK_E_IVPR: u32 = 63;
const BOOK_E_IVOR: std::ops::RangeInclusive<u32> = 400..=415;
pub(crate) const SOURCE: &str = "Interrupt vector table";

fn literal(operand: &str) -> Option<u32> {
    signed_immediate(operand).map(|value| value as u32)
}

fn register(operand: &str, architecture: Architecture) -> Option<usize> {
    let operand = operand.trim();
    if architecture == Architecture::TriCore {
        if let Some(data) = operand.strip_prefix('d') {
            return data.parse::<usize>().ok().filter(|&number| number < 16);
        }
        let address = operand.strip_prefix('a')?.parse::<usize>().ok()?;
        return (address < 16).then_some(address + 16);
    }
    if architecture == Architecture::Arm {
        return match operand {
            "sp" => Some(13),
            "lr" => Some(14),
            "pc" => Some(15),
            _ => operand
                .strip_prefix('r')?
                .parse::<usize>()
                .ok()
                .filter(|&number| number < 16),
        };
    }
    operand
        .strip_prefix('r')?
        .parse::<usize>()
        .ok()
        .filter(|&number| number < 32)
}

fn set_constant(
    regs: &mut [Option<u32>; 32],
    row: &Instruction,
    arch: Architecture,
    operands: &[&str],
    layout: &Layout,
    payload: &[u8],
) {
    let Some(dest) = operands.first().and_then(|dst| register(dst, arch)) else {
        regs.fill(None);
        return;
    };
    let value = |operand: &str| literal(operand).or_else(|| regs[register(operand, arch)?]);
    regs[dest] = match (row.mnemonic.as_str(), operands) {
        ("movh" | "movh.a" | "lis" | "e_lis", [_, src]) => literal(src).map(|value| value << 16),
        ("movw", [_, src]) if arch == Architecture::Arm => literal(src).map(|value| value & 0xFFFF),
        ("movt", [_, src]) if arch == Architecture::Arm => regs[dest]
            .zip(literal(src))
            .map(|(lo, hi)| (lo & 0xFFFF) | ((hi & 0xFFFF) << 16)),
        ("ldr", [_, _]) if arch == Architecture::Arm => row
            .data_target
            .and_then(|pool| crate::analysis::arm_image_word(layout, payload, pool)),
        (
            "mov" | "mov.u" | "mov.d" | "mov.a" | "mov.aa" | "li" | "e_li" | "se_li" | "se_mr",
            [_, src],
        ) => value(src),
        ("addi" | "e_add16i" | "add.a" | "add", [_, src, offset]) => value(src)
            .zip(literal(offset))
            .map(|(lo, hi)| lo.wrapping_add(hi)),
        ("ori" | "orr", [_, src, imm]) => value(src).zip(literal(imm)).map(|(lo, hi)| lo | hi),
        ("e_or2i", [_, imm]) => regs[dest].zip(literal(imm)).map(|(lo, hi)| lo | hi),
        ("lea", [_, src]) => src
            .strip_prefix('[')
            .and_then(|src| src.split_once(']'))
            .and_then(|(base, offset)| {
                value(base).map(|base| base.wrapping_add(literal(offset).unwrap_or(0)))
            })
            .or_else(|| literal(src)),
        _ => None,
    };
}

fn valid_entry(layout: &Layout, payload: &[u8], address: u64, size: usize) -> bool {
    scan_entry_stub(layout, payload, address, size, 0..0).0
}

fn scan_entry_stub(
    layout: &Layout,
    payload: &[u8],
    address: u64,
    size: usize,
    table_range: std::ops::Range<u64>,
) -> (bool, Vec<(u64, u64)>) {
    let Some(section) = layout
        .section(address)
        .filter(|s| s.executable && s.contains_file_address(address))
    else {
        return (false, Vec::new());
    };
    let offset = (address - section.address) as usize;
    let section = section.bytes(payload);
    let end = offset.saturating_add(size).min(section.len());
    let Ok(mut decoder) = Decoder::for_layout(layout, layout.architecture_at(address)) else {
        return (false, Vec::new());
    };
    let mut relative = offset;
    let mut targets = Vec::new();
    while relative < end {
        let Some(row) = decoder.decode_one(
            &section[relative..end],
            address + (relative - offset) as u64,
        ) else {
            return (false, Vec::new());
        };
        if row.size == 0 || row.mnemonic.starts_with('.') {
            return (false, Vec::new());
        }
        if matches!(
            row.mnemonic.as_str(),
            "j" | "ja" | "jl" | "jla" | "call" | "calla" | "fcall" | "fcalla"
        ) && let Some(target) = row.target
            && !table_range.contains(&target)
            && layout
                .section(target)
                .is_some_and(|s| s.executable && s.contains_file_address(target))
        {
            targets.push((row.address, target));
        }
        if matches!(row.flow, Flow::Jump | Flow::Return) {
            return (true, targets);
        }
        relative += usize::from(row.size);
    }
    (false, Vec::new())
}

fn fixed_vle_vectors(rows: &[Instruction], layout: &Layout) -> Vec<Reference> {
    if layout.format != "ELF"
        || !matches!(
            layout.architecture,
            Architecture::PowerPcVle | Architecture::PowerPc32
        )
    {
        return Vec::new();
    }
    let at = |address| rows.binary_search_by_key(&address, |row| row.address).ok();
    let followed_by =
        |row: &Instruction, address| row.address.checked_add(u64::from(row.size)) == Some(address);
    let mut references = Vec::new();
    for (index, row) in rows.iter().enumerate().skip(2) {
        let write = if matches!(row.mnemonic.as_str(), "se_b" | "e_b") {
            row.target.and_then(at).map(|target| &rows[target])
        } else if row.mnemonic == "mtivpr" {
            Some(row)
        } else {
            None
        };
        let Some(write) = write.filter(|write| {
            write.mnemonic == "mtivpr"
                && layout.architecture_at(write.address) == Architecture::PowerPcVle
        }) else {
            continue;
        };
        let [hi, lo] = &rows[index - 2..index] else {
            continue;
        };
        if hi.mnemonic != "e_lis"
            || lo.mnemonic != "e_or2i"
            || !followed_by(hi, lo.address)
            || !followed_by(lo, row.address)
        {
            continue;
        }
        let mut registers = [None; 32];
        for half in [hi, lo] {
            set_constant(
                &mut registers,
                half,
                Architecture::PowerPcVle,
                &split_operands(&half.operands),
                layout,
                &[],
            );
        }
        let Some(base) = register(&write.operands, Architecture::PowerPcVle)
            .and_then(|reg| registers[reg])
            .map(u64::from)
            .filter(|base| *base != 0 && base.is_multiple_of(256))
        else {
            continue;
        };
        let table_end = base + 256;
        let slots = (base..table_end)
            .step_by(16)
            .map(|address| {
                let index = at(address)?;
                let stub = &rows[index];
                let target = stub.target?;
                if !matches!(stub.mnemonic.as_str(), "se_b" | "e_b")
                    || layout.architecture_at(address) != Architecture::PowerPcVle
                    || !layout
                        .section(target)
                        .is_some_and(|section| section.executable)
                    || !at(target).is_some_and(|target| !rows[target].mnemonic.starts_with('.'))
                {
                    return None;
                }
                // A compiler may place the first common handler immediately after the last stub.
                if address + 16 != table_end {
                    let next = at(address + 16)?;
                    if rows[index + 1..next]
                        .iter()
                        .any(|row| row.mnemonic != "se_nop")
                    {
                        return None;
                    }
                }
                Some((address, target))
            })
            .collect::<Option<Vec<_>>>();
        if let Some(slots) = slots {
            for (stub, target) in slots {
                references.push(Reference {
                    from: write.address,
                    to: stub,
                    kind: ReferenceKind::Data,
                });
                if !((base..table_end).contains(&target) && target.is_multiple_of(16)) {
                    references.push(Reference {
                        from: stub,
                        to: target,
                        kind: ReferenceKind::Data,
                    });
                }
            }
        }
    }
    references
}

fn scan_arm_vector_table(
    layout: &Layout,
    payload: &[u8],
    base: u64,
    from_override: Option<u64>,
    out: &mut Vec<Reference>,
) {
    let Some(section) = layout
        .section(base)
        .filter(|s| s.executable && s.contains_file_address(base))
    else {
        return;
    };
    let Ok(mut decoder) = Decoder::for_layout(layout, Architecture::Arm) else {
        return;
    };
    let offset = (base - section.address) as usize;
    let sec_bytes = section.bytes(payload);
    if offset.saturating_add(32) > sec_bytes.len() {
        return;
    }
    for slot in 0..8u64 {
        let slot_addr = base + slot * 4;
        let slot_off = offset + (slot as usize) * 4;
        let Some(row) = decoder.decode_one(&sec_bytes[slot_off..slot_off + 4], slot_addr) else {
            continue;
        };
        let target = if row.flow == Flow::Jump && row.target.is_some() {
            row.target
        } else if row.mnemonic == "ldr"
            && row.operands.starts_with("pc,")
            && let Some(pool) = row.data_target
            && let Some(ptr) = crate::analysis::arm_image_word(layout, payload, pool)
        {
            Some(u64::from(ptr & !1))
        } else {
            None
        };
        if let Some(to) = target
            && layout
                .section(to)
                .is_some_and(|s| s.executable && s.contains_file_address(to))
        {
            out.push(Reference {
                from: from_override.unwrap_or(slot_addr),
                to,
                kind: ReferenceKind::Data,
            });
        }
    }
}

pub(crate) fn arm_thumb_mode_spans(
    layout: &Layout,
    payload: &[u8],
) -> Vec<zeus_core::arch::ModeSpan> {
    if layout.architecture != Architecture::Arm || !layout.mode_spans.is_empty() {
        return Vec::new();
    }
    let Ok(mut decoder) = Decoder::for_layout(layout, Architecture::Arm) else {
        return Vec::new();
    };
    let mut spans = Vec::new();
    for section in layout.sections.iter().filter(|s| {
        s.executable
            && s.backed_size() >= 40
            && (matches!(
                s.name.as_str(),
                ".vectors" | ".intvecs" | ".isr_vector" | ".vector_table"
            ) || matches!(s.address, 0 | 0xFFFF_0000))
    }) {
        let base = section.address;
        let sec_end = base.saturating_add(section.backed_size() as u64);
        let sec_bytes = section.bytes(payload);
        let mut min_thumb_target: Option<u64> = None;
        let mut max_pool_end: Option<u64> = None;
        for slot in 0..8usize {
            let slot_addr = base + (slot as u64) * 4;
            let Some(slice) = sec_bytes.get(slot * 4..slot * 4 + 4) else {
                break;
            };
            let Some(row) = decoder.decode_one(slice, slot_addr) else {
                continue;
            };
            if row.mnemonic == "ldr"
                && row.operands.starts_with("pc,")
                && let Some(pool) = row.data_target
                && let Some(ptr) = crate::analysis::arm_image_word(layout, payload, pool)
                && (ptr & 1) != 0
            {
                let clean = u64::from(ptr & !1);
                if clean >= base + 32 && clean < sec_end {
                    min_thumb_target = Some(min_thumb_target.map_or(clean, |cur| cur.min(clean)));
                    if pool >= base + 32 && pool < clean {
                        max_pool_end = Some(max_pool_end.map_or(pool + 4, |cur| cur.max(pool + 4)));
                    }
                }
            }
        }
        if let Some(min_target) = min_thumb_target {
            let thumb_start = max_pool_end.unwrap_or(base + 32).min(min_target);
            spans.push(zeus_core::arch::ModeSpan {
                start: base,
                end: base + 32,
                architecture: Architecture::Arm,
            });
            spans.push(zeus_core::arch::ModeSpan {
                start: thumb_start,
                end: sec_end,
                architecture: Architecture::Thumb,
            });
        }
    }
    spans.sort_by_key(|s| s.start);
    spans
}

pub(crate) fn arm_table_references(layout: &Layout, payload: &[u8]) -> Vec<Reference> {
    if layout.architecture != Architecture::Arm {
        return Vec::new();
    }
    let mut refs = Vec::new();
    for section in layout.sections.iter().filter(|s| {
        s.executable
            && s.backed_size() >= 32
            && (matches!(
                s.name.as_str(),
                ".vectors" | ".intvecs" | ".isr_vector" | ".vector_table"
            ) || matches!(s.address, 0 | 0xFFFF_0000))
    }) {
        scan_arm_vector_table(layout, payload, section.address, None, &mut refs);
    }
    refs.sort_unstable();
    refs.dedup();
    refs
}

fn read_le_u16_at(layout: &Layout, payload: &[u8], address: u64) -> Option<u16> {
    let section = layout
        .section(address)
        .filter(|s| s.contains_file_address(address))?;
    let rel = (address - section.address) as usize;
    let bytes = section.bytes(payload);
    let pair = bytes.get(rel..rel + 2)?;
    Some(u16::from_le_bytes([pair[0], pair[1]]))
}

fn rl78_valid_entry(layout: &Layout, payload: &[u8], address: u64) -> bool {
    let Some(section) = layout
        .section(address)
        .filter(|s| s.executable && s.contains_file_address(address))
    else {
        return false;
    };
    let offset = (address - section.address) as usize;
    let sec_bytes = section.bytes(payload);
    let end = offset.saturating_add(8).min(sec_bytes.len());
    let Ok(mut decoder) = Decoder::for_layout(layout, layout.architecture_at(address)) else {
        return false;
    };
    decoder
        .decode_one(&sec_bytes[offset..end], address)
        .is_some_and(|row| row.size > 0 && !row.mnemonic.starts_with('.'))
}

pub(crate) fn rl78_table_references(layout: &Layout, payload: &[u8]) -> Vec<Reference> {
    if layout.architecture != Architecture::Rl78 {
        return Vec::new();
    }
    let mut refs = Vec::new();
    for slot_addr in (0u64..0x0080).step_by(2) {
        let Some(target) = read_le_u16_at(layout, payload, slot_addr) else {
            continue;
        };
        if target < 0x00C0 || target == 0xFFFF {
            continue;
        }
        let target_addr = u64::from(target);
        if rl78_valid_entry(layout, payload, target_addr) {
            refs.push(Reference {
                from: slot_addr,
                to: target_addr,
                kind: ReferenceKind::Data,
            });
        }
    }
    refs.sort_unstable();
    refs.dedup();
    refs
}

fn rl78_references(rows: &[Instruction], layout: &Layout, payload: &[u8]) -> Vec<Reference> {
    let targeted: BTreeSet<_> = rows.iter().filter_map(|row| row.target).collect();
    let mut es: Option<u8> = None;
    let mut hl: Option<u16> = None;
    let mut de: Option<u16> = None;
    let mut next: Option<u64> = None;
    let mut references = Vec::new();

    for row in rows {
        if Some(row.address) != next || targeted.contains(&row.address) {
            es = None;
            hl = None;
            de = None;
        }
        next = (row.flow == Flow::Linear).then_some(row.address + u64::from(row.size));
        let operands = split_operands(&row.operands);
        if row.mnemonic.eq_ignore_ascii_case("callt")
            && let [idx_op] = operands.as_slice()
            && let Some(inner) = idx_op
                .trim()
                .strip_prefix('[')
                .and_then(|s| s.strip_suffix(']'))
            && let Some(idx) = literal(inner)
            && idx < 32
        {
            let slot_addr = 0x0080 + u64::from(idx) * 2;
            if let Some(target) = read_le_u16_at(layout, payload, slot_addr) {
                let target_addr = u64::from(target);
                if target != 0xFFFF && rl78_valid_entry(layout, payload, target_addr) {
                    references.push(Reference {
                        from: row.address,
                        to: target_addr,
                        kind: ReferenceKind::Call,
                    });
                }
            }
            es = None;
            hl = None;
            de = None;
            continue;
        }
        if matches!(row.flow, Flow::Call | Flow::Return) {
            es = None;
            hl = None;
            de = None;
            continue;
        }
        for op in &operands {
            let trimmed = op.trim().to_ascii_uppercase();
            if let Some(mem) = trimmed.strip_prefix("ES:") {
                let ptr16 = if mem == "[HL]" {
                    hl
                } else if let Some(disp) = mem
                    .strip_prefix("[HL+")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(literal)
                {
                    hl.map(|base| base.wrapping_add(disp as u16))
                } else if mem == "[DE]" {
                    de
                } else if let Some(disp) = mem
                    .strip_prefix("[DE+")
                    .and_then(|s| s.strip_suffix(']'))
                    .and_then(literal)
                {
                    de.map(|base| base.wrapping_add(disp as u16))
                } else {
                    mem.strip_prefix('!').and_then(literal).map(|v| v as u16)
                };
                if let (Some(es_val), Some(off)) = (es, ptr16) {
                    let ea = (u64::from(es_val) << 16) | u64::from(off);
                    if layout
                        .section(ea)
                        .is_some_and(|s| s.contains_file_address(ea))
                    {
                        references.push(Reference {
                            from: row.address,
                            to: ea,
                            kind: ReferenceKind::Data,
                        });
                    }
                }
            }
        }
        if row.mnemonic.eq_ignore_ascii_case("mov")
            && operands.len() == 2
            && operands[0].trim().eq_ignore_ascii_case("ES")
        {
            es = literal(operands[1]).map(|v| v as u8);
        } else if row.mnemonic.eq_ignore_ascii_case("movw") && operands.len() == 2 {
            let dst = operands[0].trim();
            if dst.eq_ignore_ascii_case("HL") {
                hl = literal(operands[1]).map(|v| v as u16);
            } else if dst.eq_ignore_ascii_case("DE") {
                de = literal(operands[1]).map(|v| v as u16);
            }
        }
    }
    references.sort_unstable();
    references.dedup();
    references
}

pub(crate) fn references(rows: &[Instruction], layout: &Layout, payload: &[u8]) -> Vec<Reference> {
    let arch = layout.architecture;
    if arch == Architecture::Rl78 {
        return rl78_references(rows, layout, payload);
    }
    if !matches!(
        arch,
        Architecture::TriCore
            | Architecture::PowerPcVle
            | Architecture::PowerPc32
            | Architecture::Arm
    ) {
        return Vec::new();
    }
    let targeted: BTreeSet<_> = rows.iter().filter_map(|row| row.target).collect();
    let mut registers: [Option<u32>; 32] = [None; 32];
    let mut next = None;
    let mut references = fixed_vle_vectors(rows, layout);
    let mut prefixes = BTreeSet::new();
    let mut offsets = BTreeSet::new();
    for row in rows {
        if Some(row.address) != next || targeted.contains(&row.address) {
            registers.fill(None);
        }
        next = (row.flow == Flow::Linear).then_some(row.address + u64::from(row.size));
        if next.is_none() {
            continue;
        }
        let operands = split_operands(&row.operands);
        let system_write = match (row.mnemonic.as_str(), operands.as_slice()) {
            ("mtcr", [id, operand]) if arch == Architecture::TriCore => {
                literal(id).zip(register(operand, arch))
            }
            ("mtivpr", [operand]) => register(operand, arch).map(|reg| (BOOK_E_IVPR, reg)),
            ("mtspr", [id, operand])
                if !matches!(arch, Architecture::TriCore | Architecture::Arm) =>
            {
                literal(id)
                    // The SLEIGH spr field encodes the two five-bit halves in reverse order.
                    .map(|value| ((value & 31) << 5) | ((value >> 5) & 31))
                    .zip(register(operand, arch))
            }
            ("mcr", [cp, opc1, rt, crn, crm, opc2]) if arch == Architecture::Arm => {
                if cp.trim() == "p15"
                    && literal(opc1) == Some(0)
                    && crn.trim() == "c12"
                    && crm.trim() == "c0"
                    && literal(opc2) == Some(0)
                {
                    register(rt, arch).map(|reg| (0xC0C0, reg))
                } else {
                    None
                }
            }
            _ => None,
        };
        if let Some((id, reg)) = system_write {
            let Some(value) = registers[reg] else {
                continue;
            };
            if arch == Architecture::Arm && id == 0xC0C0 {
                scan_arm_vector_table(
                    layout,
                    payload,
                    u64::from(value),
                    Some(row.address),
                    &mut references,
                );
                continue;
            }
            if arch == Architecture::TriCore {
                let (base, spacing, count): (u32, u32, u32) = match id {
                    TRICORE_BIV => (value & !1, if value & 1 == 0 { 32 } else { 8 }, 256),
                    TRICORE_BTV => (value, 32, 8),
                    _ => continue,
                };
                if base == 0 || !base.is_multiple_of(if id == TRICORE_BTV { 256 } else { spacing })
                {
                    continue;
                }
                let alignment_slots =
                    1u32 << (base.trailing_zeros() - spacing.trailing_zeros()).min(8);
                let active_slots = count.min(alignment_slots);
                let table_range =
                    u64::from(base)..u64::from(base) + u64::from(active_slots * spacing);
                for slot in 0..active_slots {
                    let to = u64::from(base) | u64::from(slot * spacing);
                    let (valid, stub_targets) =
                        scan_entry_stub(layout, payload, to, spacing as usize, table_range.clone());
                    if valid {
                        references.push(Reference {
                            from: row.address,
                            to,
                            kind: ReferenceKind::Data,
                        });
                        for (from_insn, handler) in stub_targets {
                            references.push(Reference {
                                from: from_insn,
                                to: handler,
                                kind: ReferenceKind::Data,
                            });
                        }
                    }
                }
            } else if id == BOOK_E_IVPR {
                prefixes.insert(u64::from(value & 0xffff_0000));
            } else if BOOK_E_IVOR.contains(&id) {
                offsets.insert((row.address, u64::from(value & 0xfff0)));
            }
        } else if !matches!(
            row.mnemonic.as_str(),
            "nop" | "se_nop" | "isync" | "dsync" | "sync" | "msync" | "dsb" | "dmb" | "isb"
        ) {
            set_constant(&mut registers, row, arch, &operands, layout, payload);
        }
    }
    if prefixes.len() == 1
        && let Some(prefix) = prefixes.first()
    {
        for (from, offset) in offsets {
            let to = prefix | offset;
            if valid_entry(layout, payload, to, 16) {
                references.push(Reference {
                    from,
                    to,
                    kind: ReferenceKind::Data,
                });
            }
        }
    }
    references.sort_unstable();
    references.dedup();
    references
}

#[cfg(test)]
mod tests {
    use crate::ReferenceKind;
    use crate::analysis::Analysis;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    #[test]
    fn rl78_recovers_vector_table_callt_and_es_far_pointer_xrefs() {
        // Stripped RL78 image layout:
        //   0x00000..0x00200 (.rom_low, executable):
        //     - 0x0000: reset vector -> 0x0100
        //     - 0x0004: ISR vector   -> 0x0140
        //     - 0x0080: CALLT [0]    -> 0x0160
        //     - 0x0100: MOV ES, #3; MOVW HL, #0x0120; MOV A, ES:[HL]; CALLT [0]; RET
        //     - 0x0140: RET
        //     - 0x0160: RET
        //   0x30000..0x30200 (.rodata_far, non-executable):
        //     - 0x30120: calibration constant byte 0x5A
        let mut image = vec![0xFFu8; 0x400];
        // Vector slots (0x0000..0x0080)
        image[0x00..0x02].copy_from_slice(&0x0100u16.to_le_bytes());
        image[0x04..0x06].copy_from_slice(&0x0140u16.to_le_bytes());
        // CALLT [0] slot at 0x0080
        image[0x80..0x82].copy_from_slice(&0x0160u16.to_le_bytes());
        // Code at 0x0100:
        //   41 03       MOV ES, 0x03
        //   36 20 01    MOVW HL, 0x0120
        //   11 8B       MOV A, ES:[HL]
        //   01 00       CALLT [0]
        //   D7          RET
        image[0x100..0x10A]
            .copy_from_slice(&[0x41, 0x03, 0x36, 0x20, 0x01, 0x11, 0x8B, 0x01, 0x00, 0xD7]);
        // Functions at 0x0140 and 0x0160: RET (0xD7)
        image[0x140] = 0xD7;
        image[0x160] = 0xD7;
        // Far constant at file offset 0x320 (mapped at 0x30120):
        image[0x320] = 0x5A;

        let mut layout = Layout::new("Raw", Architecture::Rl78, Endian::Little, 16);
        layout.slice = 0..image.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0x00000,
            size: 0x200,
            offset: 0,
            file_size: 0x200,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".rodata_far".into(),
            address: 0x30000,
            size: 0x200,
            offset: 0x200,
            file_size: 0x200,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(image), layout, &mut |_| {});
        for expected in [0x0100u64, 0x0140, 0x0160] {
            assert!(
                analysis.functions.iter().any(|f| f.start == expected),
                "missing stripped RL78 function 0x{expected:X}: {:?}",
                analysis
                    .functions
                    .iter()
                    .map(|f| (f.start, f.source))
                    .collect::<Vec<_>>()
            );
        }
        assert!(
            !analysis.functions.iter().any(|f| f.start == 0x30120),
            "far rodata pointer 0x30120 must not be seeded as a function"
        );
        assert!(
            analysis
                .incoming(0x30120)
                .iter()
                .any(|r| r.from == 0x0105 && r.kind == ReferenceKind::Data),
            "missing ES: far-pointer data xref to 0x30120 from 0x0105: {:?}",
            analysis.incoming(0x30120)
        );
        assert!(
            analysis
                .incoming(0x0160)
                .iter()
                .any(|r| r.from == 0x0107 && r.kind == ReferenceKind::Call),
            "missing CALLT call xref to 0x0160 from 0x0107: {:?}",
            analysis.incoming(0x0160)
        );
    }

    #[test]
    fn arm_thumb_mode_spans_starts_right_after_vector_literal_pool() {
        // 8-slot ARM `ldr pc, [pc, #0x18]` table at 0x00..0x20 + 8-word pool at 0x20..0x40.
        // Vector slots jump to Thumb reset_handler at 0x84 | 1, while Thumb helper starts earlier at 0x40.
        let mut image = vec![0u8; 0xA0];
        for slot in 0..8usize {
            image[slot * 4..slot * 4 + 4].copy_from_slice(&0xE59FF018u32.to_le_bytes());
            image[0x20 + slot * 4..0x24 + slot * 4].copy_from_slice(&0x00000085u32.to_le_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::Arm, Endian::Little, 32);
        layout.slice = 0..image.len();
        layout.sections.push(Section {
            group: "Memory".into(),
            name: ".text".into(),
            address: 0,
            size: image.len() as u64,
            offset: 0,
            file_size: image.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let spans = super::arm_thumb_mode_spans(&layout, &image);
        assert_eq!(spans.len(), 2, "{spans:?}");
        assert_eq!(spans[0].start, 0);
        assert_eq!(spans[0].end, 0x20);
        assert_eq!(spans[0].architecture, Architecture::Arm);
        assert_eq!(spans[1].start, 0x40);
        assert_eq!(spans[1].architecture, Architecture::Thumb);
    }
}
