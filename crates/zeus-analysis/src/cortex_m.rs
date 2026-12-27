#![forbid(unsafe_code)]

use crate::{
    Reference, ReferenceKind,
    analysis::{arm_image_word, thumb_elf},
};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Layout, arm32_register};

pub(crate) const VECTOR_SOURCE: &str = "Cortex-M interrupt vector";
pub(crate) const INSTALL_SOURCE: &str = "Cortex-M vector installation";
pub(crate) const CALLBACK_SOURCE: &str = "Cortex-M callback argument";

// ARMv7-M System Control Block and its Vector Table Offset Register.
const SCB_BASE: u32 = 0xe000_ed00;
const VTOR: u32 = SCB_BASE + 8;
const MAX_VECTOR_BYTES: u64 = 512 * 4;
const VECTOR_WINDOW: usize = 16;

/// Find callback addresses passed by more than one call site to the same
/// argument slot. The tagged value and an independent entry boundary must both
/// hold. In particular, a flag-setting instruction can precede the frame save.
pub(crate) fn callback_arguments(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    if !thumb_elf(layout) {
        return Vec::new();
    }
    let mut arguments = BTreeMap::<_, BTreeSet<_>>::new();
    let mut branch_targets = None;
    for (index, load) in rows.iter().enumerate() {
        if load.flow != Flow::Linear
            || !matches!(load.mnemonic.as_str(), "ldr" | "ldr.w" | "ldr.n")
            || layout.architecture_at(load.address) != Architecture::Thumb
        {
            continue;
        }
        let Some(pool) = load.data_target.filter(|pool| pool.is_multiple_of(4)) else {
            continue;
        };
        let Some(pointer) = layout
            .section(pool)
            .filter(|section| !section.writable)
            .and_then(|_| arm_image_word(layout, payload, pool))
        else {
            continue;
        };
        let (Some(target), Some(slot)) = (
            handler(layout, pointer),
            load.operands.split(',').next().and_then(register),
        ) else {
            continue;
        };
        if slot >= 4 || !callback_entry(rows, target) {
            continue;
        }
        let branch_targets = branch_targets.get_or_insert_with(|| {
            rows.iter()
                .filter_map(|row| row.target)
                .collect::<BTreeSet<_>>()
        });
        let mut regs = [None; 13];
        regs[slot] = Some(Value::Constant(pointer));
        let mut next = load.address + u64::from(load.size);
        for row in rows.iter().skip(index + 1).take(8) {
            if row.address != next || branch_targets.contains(&next) {
                break;
            }
            if row.flow == Flow::Call {
                if let Some(callee) = row.target {
                    for (slot, value) in regs[..4].iter().enumerate() {
                        if value.and_then(constant) == Some(pointer) {
                            arguments
                                .entry((target, callee, slot))
                                .or_default()
                                .insert(row.address);
                        }
                    }
                }
                break;
            }
            if row.flow != Flow::Linear || step(row, &mut regs, layout, payload, |_| {}).is_none() {
                break;
            }
            next += u64::from(row.size);
        }
    }
    arguments
        .into_iter()
        .filter(|(_, sites)| sites.len() >= 2)
        .flat_map(|((to, _, _), sites)| {
            sites.into_iter().map(move |from| Reference {
                from,
                to,
                kind: ReferenceKind::Data,
            })
        })
        .collect()
}

fn callback_entry(rows: &[Instruction], address: u64) -> bool {
    let Ok(at) = rows.binary_search_by_key(&address, |row| row.address) else {
        return false;
    };
    let Some(previous) = at.checked_sub(1).and_then(|index| rows.get(index)) else {
        return false;
    };
    let adjacent = |a: &Instruction, b: &Instruction| a.address + u64::from(a.size) == b.address;
    let first = &rows[at];
    previous.flow == Flow::Return
        && adjacent(previous, first)
        && (crate::thumb_tail::is_frame_prologue(first)
            || (first.flow == Flow::Linear
                && matches!(
                    first.mnemonic.trim_end_matches(".w"),
                    "cmp" | "tst" | "teq" | "cmn"
                )
                && first
                    .operands
                    .split(',')
                    .next()
                    .and_then(register)
                    .is_some_and(|reg| reg < 4)
                && rows.get(at + 1).is_some_and(|frame| {
                    adjacent(first, frame) && crate::thumb_tail::is_frame_prologue(frame)
                })))
}

fn handler(layout: &Layout, pointer: u32) -> Option<u64> {
    let addr = u64::from(pointer & !1);
    (pointer & 1 != 0
        && layout.architecture_at(addr) == Architecture::Thumb
        && layout
            .section(addr)
            .is_some_and(|s| s.executable && s.contains_file_address(addr + 1)))
    .then_some(addr)
}

pub(crate) fn table_references(layout: &Layout, payload: &[u8]) -> Vec<Reference> {
    if !thumb_elf(layout) {
        return Vec::new();
    }
    let mut refs = Vec::new();
    let first_sec_addr = layout.sections.first().map(|s| s.address);
    for section in layout.sections.iter().filter(|s| {
        let named_vec = matches!(
            s.name.as_str(),
            ".isr_vector" | ".vectors" | ".vector_table"
        ) && (64..=MAX_VECTOR_BYTES).contains(&(s.backed_size() as u64))
            && s.backed_size().is_multiple_of(4);
        let raw_head_vec = !matches!(
            layout.format,
            "ELF" | zeus_formats::ecu_flash::ASSEMBLED_FLASH_FORMAT
        ) && first_sec_addr == Some(s.address)
            && s.backed_size() >= 64;
        named_vec || raw_head_vec
    }) {
        let is_raw_combined = !matches!(
            section.name.as_str(),
            ".isr_vector" | ".vectors" | ".vector_table"
        );
        let base = section.address;
        let Some(sp) = arm_image_word(layout, payload, base).map(u64::from) else {
            continue;
        };
        if sp == 0
            || !sp.is_multiple_of(4)
            || !(0x1000_0000..=0x4000_0000).contains(&sp)
                && !layout
                    .section(sp.saturating_sub(1))
                    .is_some_and(|s| s.writable)
            || arm_image_word(layout, payload, base + 4)
                .and_then(|reset| handler(layout, reset))
                .is_none()
        {
            continue;
        }
        let max_end = base + (section.backed_size() as u64).min(MAX_VECTOR_BYTES);
        let mut min_handler_va = u64::MAX;
        for from in (base + 4..max_end).step_by(4) {
            if is_raw_combined && from >= min_handler_va {
                break;
            }
            let Some(word) = arm_image_word(layout, payload, from) else {
                break;
            };
            if word == 0 {
                continue;
            }
            if let Some(to) = handler(layout, word) {
                if to > base && to < base + section.backed_size() as u64 {
                    min_handler_va = min_handler_va.min(to);
                }
                refs.push(Reference {
                    from,
                    to,
                    kind: ReferenceKind::Data,
                });
            } else if is_raw_combined {
                break;
            }
        }
    }
    refs
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::Analysis;
    use std::sync::Arc;
    use zeus_core::arch::{Endian, Section};

    #[test]
    fn repeated_tagged_argument_recovers_a_callback_before_its_frame_save() {
        let mut image = vec![0; 0x38];
        image[..0x10].copy_from_slice(&[
            0x00, 0xb5, // push {lr}
            0x05, 0x4a, // ldr r2, [pc, #20]
            0x00, 0xf0, 0x14, 0xf8, // bl 0x1030
            0x03, 0x4a, // ldr r2, [pc, #12]
            0x00, 0xf0, 0x11, 0xf8, // bl 0x1030
            0x00, 0xbd, // pop {pc}
        ]);
        image[0x18..0x1c].copy_from_slice(&0x1021_u32.to_le_bytes());
        image[0x1e..0x26].copy_from_slice(&[0x70, 0x47, 0x00, 0x42, 0x00, 0xb5, 0x00, 0xbd]);
        image[0x30..0x32].copy_from_slice(&[0x70, 0x47]);
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(0x1000);
        layout.slice = 0..image.len();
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
        let analyze =
            |data: &[u8]| Analysis::with_layout(Arc::from(data), layout.clone(), &mut |_| {});
        let positive = analyze(&image);
        assert!(
            positive
                .functions
                .iter()
                .any(|f| f.start == 0x1020 && f.source == CALLBACK_SOURCE)
        );
        assert_eq!(
            positive
                .incoming(0x1020)
                .iter()
                .map(|r| r.from)
                .collect::<Vec<_>>(),
            [0x1004, 0x100a]
        );

        image[8..10].copy_from_slice(&[0x00, 0xbf]); // r2 is caller-clobbered across the first call.
        let single_site = analyze(&image);
        assert!(!single_site.functions.iter().any(|f| f.start == 0x1020));
    }

    #[test]
    fn vector_table_and_local_vtor_store_seed_handlers_but_not_unconsumed_literals() {
        let mut image = vec![0; 0x90];
        // ldr r3, SCB; ldr r2, callback; ldr r3, [r3,#8]; movs r0,#6;
        // str r2, [r3,#56]; ldr r2, decoy; bx lr.
        image[..14].copy_from_slice(&[
            0x03, 0x4b, 0x04, 0x4a, 0x9b, 0x68, 0x06, 0x20, 0x9a, 0x63, 0x03, 0x4a, 0x70, 0x47,
        ]);
        for offset in [0x30, 0x34, 0x40] {
            image[offset..offset + 2].copy_from_slice(&[0x70, 0x47]);
        }
        for (offset, word) in [
            (0x10, SCB_BASE),
            (0x14, 0x1031),
            (0x18, 0x1035),
            (0x50, 0x2000_2000),
            (0x54, 0x1001),
            (0x58, 0x1041),
        ] {
            image[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(0x1000);
        layout.slice = 0..image.len();
        for (address, offset, size, name, executable) in [
            (0x1000, 0, 0x50, ".text", true),
            (0x0800_0000, 0x50, 0x40, ".isr_vector", false),
        ] {
            layout.sections.push(Section {
                group: "Memory".into(),
                name: name.into(),
                address,
                size: size as u64,
                offset,
                file_size: size,
                executable,
                writable: false,
                data: None,
            });
        }
        for on_demand in [false, true] {
            let analysis = Analysis::with_source_and_hash(
                Arc::<[u8]>::from(image.clone()).into(),
                layout.clone(),
                String::new(),
                on_demand,
                &mut |_| {},
            );
            for (entry, source, origin) in [
                (0x1030, INSTALL_SOURCE, 0x1008),
                (0x1040, VECTOR_SOURCE, 0x0800_0008),
            ] {
                assert_eq!(
                    analysis.function(entry).map(|f| (f.start, f.source)),
                    Some((entry, source))
                );
                assert!(analysis.incoming(entry).iter().any(|r| r.from == origin));
            }
            assert!(analysis.functions.iter().all(|f| f.start != 0x1034));
        }
        image[4..6].copy_from_slice(&[0xdb, 0x68]); // ldr r3, [r3,#12], which is not VTOR.
        let analysis = Analysis::with_layout(Arc::from(image), layout, &mut |_| {});
        assert!(analysis.functions.iter().all(|f| f.start != 0x1030));
    }

    #[test]
    fn direct_and_resolved_indirect_wrappers_preserve_the_callers_irq_and_handler() {
        // Set IRQ 6 through a Thumb wrapper that adds 16, reads VTOR and
        // stores the handler using a scaled index. A second literal isn't used.
        let mut image = vec![0; 0x46];
        image[..0x1c].copy_from_slice(&[
            0x0b, 0x49, 0x06, 0x20, 0x00, 0xf0, 0x04, 0xf8, 0x0a, 0x49, 0x09, 0x20, 0x08, 0xe0,
            0x00, 0x00, 0x10, 0x30, 0x09, 0x4b, 0x9b, 0x68, 0x43, 0xf8, 0x20, 0x10, 0x70, 0x47,
        ]);
        for offset in [0x20, 0x40, 0x44] {
            image[offset..offset + 2].copy_from_slice(&[0x70, 0x47]);
        }
        for (offset, word) in [(0x30, 0x1041_u32), (0x34, 0x1045), (0x38, SCB_BASE)] {
            image[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(0x1000);
        layout.slice = 0..image.len();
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
        let mut indirect = image.clone();
        indirect[4..8].copy_from_slice(&[0x0d, 0x4b, 0x98, 0x47]);
        indirect[0x3c..0x40].copy_from_slice(&0x1011_u32.to_le_bytes());
        for (bytes, call) in [(image, 0x1004), (indirect, 0x1006)] {
            let analysis = Analysis::with_layout(Arc::from(bytes), layout.clone(), &mut |_| {});
            assert!(analysis.incoming(0x1040).iter().any(|r| r.from == call));
            assert!(analysis.functions.iter().all(|f| f.start != 0x1044));
        }
    }

    #[test]
    fn bounded_vector_table_copy_uses_only_consumed_entries() {
        let mut image = vec![0; 0x4a];
        image[..0x18].copy_from_slice(&[
            0x06, 0x4b, 0x9a, 0x68, 0x06, 0x49, 0x40, 0x32, 0x02, 0x20, 0x51, 0xf8, 0x04, 0x3b,
            0x42, 0xf8, 0x04, 0x3b, 0x01, 0x38, 0xf9, 0xd1, 0x70, 0x47,
        ]);
        for (offset, word) in [
            (0x1c, SCB_BASE),
            (0x20, 0x1028),
            (0x28, 0x1041),
            (0x2c, 0x1045),
            (0x30, 0x1049),
        ] {
            image[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        for offset in [0x40, 0x44, 0x48] {
            image[offset..offset + 2].copy_from_slice(&[0x70, 0x47]);
        }
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(0x1000);
        layout.slice = 0..image.len();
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
        let analysis = Analysis::with_layout(Arc::from(image.clone()), layout.clone(), &mut |_| {});
        assert_eq!(
            installed_vectors(&analysis.instructions, &layout, &image)
                .iter()
                .map(|reference| reference.to)
                .collect::<Vec<_>>(),
            [0x1040, 0x1044]
        );
        image[0x12] = 2; // Decrement by two, proving only one store.
        let analysis = Analysis::with_layout(Arc::from(image.clone()), layout.clone(), &mut |_| {});
        assert_eq!(
            installed_vectors(&analysis.instructions, &layout, &image)
                .iter()
                .map(|reference| reference.to)
                .collect::<Vec<_>>(),
            [0x1040]
        );
    }

    #[test]
    fn raw_thumb_binary_discovers_vector_table_and_stripped_prologues() {
        let mut rom = vec![0u8; 0x80];
        // Fill ROM with 2-byte Thumb NOPs (0xBF00 -> [0x00, 0xBF]) so gaps are valid clean boundaries.
        for chunk in rom.as_chunks_mut::<2>().0 {
            chunk.copy_from_slice(&[0x00, 0xBF]);
        }
        let base = 0x0800_0000u64;
        // Vector table: SP = 0x2000_5000, Reset = 0x0800_0041, SysTick (slot 15) = 0x0800_0051
        rom[0x00..0x04].copy_from_slice(&0x2000_5000u32.to_le_bytes());
        rom[0x04..0x08].copy_from_slice(&0x0800_0041u32.to_le_bytes());
        rom[0x3C..0x40].copy_from_slice(&0x0800_0051u32.to_le_bytes());
        // Reset @ 0x40: push {r4, lr}; bl 0x60 (+26 => imm11=13=0x0D); pop {r4, pc}
        rom[0x40..0x48].copy_from_slice(&[0x10, 0xB5, 0x00, 0xF0, 0x0D, 0xF8, 0x10, 0xBD]);
        // SysTick ISR @ 0x50: push {r3, lr}; pop {r3, pc}
        rom[0x50..0x54].copy_from_slice(&[0x08, 0xB5, 0x08, 0xBD]);
        // Callee helper @ 0x60: push {r4, r5, lr}; movs r0, #1; pop {r4, r5, pc}
        rom[0x60..0x66].copy_from_slice(&[0x30, 0xB5, 0x01, 0x20, 0x30, 0xBD]);
        // Unreferenced Thumb helper @ 0x70: push {r7, lr}; movs r0, #2; pop {r7, pc}
        rom[0x70..0x76].copy_from_slice(&[0x80, 0xB5, 0x02, 0x20, 0x80, 0xBD]);

        let analysis = Analysis::analyze(
            Arc::from(rom),
            None,
            Some(zeus_core::arch::RawOptions {
                architecture: Architecture::Thumb,
                base,
                endian: Some(zeus_core::arch::Endian::Little),
            }),
        )
        .unwrap();
        assert_eq!(analysis.layout.entry, Some(base + 0x40));
        let starts: BTreeSet<u64> = analysis.functions.iter().map(|f| f.start).collect();
        for exp in [base + 0x40, base + 0x50, base + 0x60, base + 0x70] {
            assert!(starts.contains(&exp), "missing 0x{exp:x} in {starts:?}");
        }
    }
}

#[derive(Clone, Copy)]
enum Value {
    Constant(u32),
    VectorOffset(i64),
}

fn register(text: &str) -> Option<usize> {
    let reg = arm32_register(text);
    let idx: usize = reg.strip_prefix('r')?.parse().ok()?;
    (idx < 13).then_some(idx)
}

fn value(regs: &[Option<Value>; 13], operand: &str) -> Option<Value> {
    match register(operand) {
        Some(index) => regs[index],
        None => Some(Value::Constant(signed_immediate(operand)? as u32)),
    }
}

fn add(base: Value, offset: i64) -> Option<Value> {
    match base {
        Value::Constant(base) => Some(Value::Constant(base.wrapping_add(offset as u32))),
        Value::VectorOffset(base) => Some(Value::VectorOffset(base.checked_add(offset)?)),
    }
}

fn constant(value: Value) -> Option<u32> {
    match value {
        Value::Constant(value) => Some(value),
        Value::VectorOffset(_) => None,
    }
}

fn memory(regs: &[Option<Value>; 13], text: &str) -> Option<Value> {
    let parts = split_operands(text.strip_prefix('[')?.strip_suffix(']')?);
    let base = regs[register(parts.first()?)?]?;
    let offset = match parts.as_slice() {
        [_] => 0,
        [_, offset] => {
            signed_immediate(offset).or_else(|| constant(value(regs, offset)?).map(i64::from))?
        }
        [_, index, shift] => {
            let bits = u32::try_from(signed_immediate(shift.strip_prefix("lsl ")?)?).ok()?;
            i64::from(constant(value(regs, index)?)?.checked_shl(bits)?)
        }
        _ => return None,
    };
    add(base, offset)
}

fn post_index(regs: &mut [Option<Value>; 13], address: &str, post: &[&str]) -> Option<()> {
    match post {
        [] => Some(()),
        [step] => {
            let [base]: [&str; 1] = split_operands(address.strip_prefix('[')?.strip_suffix(']')?)
                .try_into()
                .ok()?;
            let reg = register(base)?;
            let offset = signed_immediate(step)?;
            regs[reg] = regs[reg].and_then(|value| add(value, offset));
            Some(())
        }
        _ => None,
    }
}

fn step(
    row: &Instruction,
    regs: &mut [Option<Value>; 13],
    layout: &Layout,
    payload: &[u8],
    mut record: impl FnMut(u64),
) -> Option<()> {
    let op = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
    let ops = split_operands(&row.operands);
    match (op, ops.as_slice()) {
        ("ldr", [dst, src, post @ ..]) if !src.ends_with('!') => {
            let value = match row.data_target {
                Some(pool) => arm_image_word(layout, payload, pool).map(Value::Constant),
                None => match memory(regs, src) {
                    Some(Value::Constant(VTOR)) => Some(Value::VectorOffset(0)),
                    Some(Value::Constant(address)) => {
                        let address = u64::from(address);
                        layout
                            .section(address)
                            .filter(|section| !section.writable)
                            .and_then(|_| {
                                arm_image_word(layout, payload, address).map(Value::Constant)
                            })
                    }
                    _ => None,
                },
            };
            if !post.is_empty() && src.trim_matches(['[', ']']) == *dst {
                return None;
            }
            post_index(regs, src, post)?;
            regs[register(dst)?] = value;
        }
        ("mov" | "movs" | "movw" | "mvn" | "mvns", [dst, src]) => {
            regs[register(dst)?] = match (op, value(regs, src)) {
                ("mvn" | "mvns", Some(Value::Constant(x))) => Some(Value::Constant(!x)),
                ("mvn" | "mvns", _) => None,
                (_, value) => value,
            };
        }
        ("movt", [dst, high]) => {
            let dst = register(dst)?;
            regs[dst] = regs[dst]
                .and_then(constant)
                .zip(signed_immediate(high))
                .map(|(low, high)| Value::Constant((low & 0xffff) | ((high as u32) << 16)));
        }
        (
            "add" | "adds" | "addw" | "sub" | "subs" | "subw",
            [dst, src, offset] | [dst @ src, offset],
        ) => {
            let offset =
                signed_immediate(offset).or_else(|| constant(value(regs, offset)?).map(i64::from));
            let subtract = op.starts_with("sub");
            regs[register(dst)?] = value(regs, src).zip(offset).and_then(|(base, offset)| {
                add(
                    base,
                    if subtract {
                        offset.checked_neg()?
                    } else {
                        offset
                    },
                )
            });
        }
        ("lsl" | "lsls", [dst, src, shift]) => {
            regs[register(dst)?] = value(regs, src)
                .and_then(constant)
                .zip(signed_immediate(shift).and_then(|bits| u32::try_from(bits).ok()))
                .and_then(|(value, bits)| value.checked_shl(bits))
                .map(Value::Constant);
        }
        ("str", [src, dest, post @ ..]) if dest.ends_with(']') => {
            if let (Some(Value::Constant(ptr)), Some(Value::VectorOffset(offset))) =
                (value(regs, src), memory(regs, dest))
                && (4..MAX_VECTOR_BYTES as i64).contains(&offset)
                && offset % 4 == 0
                && let Some(to) = handler(layout, ptr)
            {
                record(to);
            }
            post_index(regs, dest, post)?;
        }
        ("nop" | "cmp" | "tst", _) => {}
        _ => return None,
    }
    Some(())
}

fn copy_vector_loop(
    body: &[Instruction],
    regs: &mut [Option<Value>; 13],
    layout: &Layout,
    payload: &[u8],
) -> Option<Vec<(u64, u64)>> {
    let branch = body.last()?;
    if branch.mnemonic != "b.ne"
        || branch.target != Some(body.first()?.address)
        || body[..body.len() - 1]
            .iter()
            .any(|row| row.flow != Flow::Linear)
        || body
            .windows(2)
            .any(|pair| pair[0].address + u64::from(pair[0].size) != pair[1].address)
    {
        return None;
    }
    let compare = body.get(body.len().checked_sub(2)?)?;
    let ops = split_operands(&compare.operands);
    let compare = match (compare.mnemonic.trim_end_matches(".w"), ops.as_slice()) {
        ("cmp", [lhs, rhs]) => (*lhs, *rhs),
        ("subs", [dst, _, _] | [dst, _]) => (*dst, "0"),
        _ => return None,
    };
    let mut replay = *regs;
    let mut installs = Vec::new();
    for _ in 0..MAX_VECTOR_BYTES / 4 {
        for row in &body[..body.len() - 1] {
            step(row, &mut replay, layout, payload, |to| {
                installs.push((row.address, to))
            })?;
        }
        let lhs = constant(value(&replay, compare.0)?)?;
        let rhs = constant(value(&replay, compare.1)?)?;
        if lhs == rhs {
            *regs = replay;
            return Some(installs);
        }
    }
    None
}

fn block_start(
    rows: &[Instruction],
    layout: &Layout,
    mut index: usize,
    entries: &BTreeSet<u64>,
) -> usize {
    let first = index.saturating_sub(VECTOR_WINDOW);
    while index > first && !entries.contains(&rows[index].address) {
        let prior = &rows[index - 1];
        if prior.flow != Flow::Linear
            || prior.address + u64::from(prior.size) != rows[index].address
            || layout.architecture_at(prior.address) != Architecture::Thumb
        {
            break;
        }
        index -= 1;
    }
    index
}

/// Recover stores of tagged Thumb pointers to a table obtained through VTOR.
/// Evaluate direct caller arguments independently when the store is in a wrapper.
pub(crate) fn installed_vectors(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    if !thumb_elf(layout) {
        return Vec::new();
    }
    let mut refs = Vec::new();
    let mut control = None;
    for (index, anchor) in rows.iter().enumerate() {
        if anchor.mnemonic.trim_end_matches(".w") != "ldr"
            || anchor.flow != Flow::Linear
            || layout.architecture_at(anchor.address) != Architecture::Thumb
        {
            continue;
        }
        let Some(base @ (SCB_BASE | VTOR)) = anchor
            .data_target
            .filter(|pool| pool.is_multiple_of(4))
            .and_then(|pool| arm_image_word(layout, payload, pool))
        else {
            continue;
        };
        let Some(dest) = anchor.operands.split(',').next().and_then(register) else {
            continue;
        };
        let (entries, calls) = control.get_or_insert_with(|| {
            let mut entries = BTreeSet::new();
            let mut calls = BTreeMap::<u64, Vec<usize>>::new();
            for (index, row) in rows.iter().enumerate() {
                if let Some(target) = row.target {
                    entries.insert(target);
                    if row.flow == Flow::Call {
                        calls.entry(target).or_default().push(index);
                    }
                }
            }
            for (index, row) in rows
                .iter()
                .enumerate()
                .filter(|(_, row)| row.flow == Flow::Call && row.target.is_none())
            {
                if row.mnemonic.trim_end_matches(".w") != "blx"
                    || layout.architecture_at(row.address) != Architecture::Thumb
                {
                    continue;
                }
                let Some(register) = register(&row.operands) else {
                    continue;
                };
                let start = block_start(rows, layout, index, &entries);
                let mut regs = [None; 13];
                for prior in &rows[start..index] {
                    if step(prior, &mut regs, layout, payload, |_| {}).is_none() {
                        regs.fill(None);
                    }
                }
                if let Some(entry) = regs[register]
                    .and_then(constant)
                    .and_then(|pointer| handler(layout, pointer))
                {
                    entries.insert(entry);
                    calls.entry(entry).or_default().push(index);
                }
            }
            (entries, calls)
        });
        let mut scan = |mut regs: [Option<Value>; 13], caller: Option<u64>| {
            regs[dest] = Some(Value::Constant(base));
            let mut next = anchor.address + u64::from(anchor.size);
            let tail = &rows[index + 1..rows.len().min(index + 1 + VECTOR_WINDOW)];
            let mut position = 0;
            while let Some(row) = tail.get(position) {
                if row.address != next
                    || row.flow != Flow::Linear
                    || layout.architecture_at(row.address) != Architecture::Thumb
                {
                    break;
                }
                if entries.contains(&row.address) {
                    let Some(end) = tail[position + 1..]
                        .iter()
                        .position(|branch| branch.target == Some(row.address))
                    else {
                        break;
                    };
                    let body = &tail[position..=position + 1 + end];
                    let last = body.last().expect("bounded body");
                    // The only independent entry into the copy is its own
                    // counted backedge. An unrelated caller cannot seed it.
                    if rows.iter().any(|edge| {
                        edge.address != last.address
                            && edge.target.is_some_and(|target| {
                                (row.address..=last.address).contains(&target)
                            })
                    }) {
                        break;
                    }
                    let Some(installs) = copy_vector_loop(body, &mut regs, layout, payload) else {
                        break;
                    };
                    refs.extend(installs.into_iter().map(|(at, to)| Reference {
                        from: caller.unwrap_or(at),
                        to,
                        kind: ReferenceKind::Data,
                    }));
                    next = last.address + u64::from(last.size);
                    position += body.len();
                    continue;
                }
                next += u64::from(row.size);
                if step(row, &mut regs, layout, payload, |to| {
                    refs.push(Reference {
                        from: caller.unwrap_or(row.address),
                        to,
                        kind: ReferenceKind::Data,
                    })
                })
                .is_none()
                {
                    break;
                }
                position += 1;
            }
        };
        scan([None; 13], None);
        let start = block_start(rows, layout, index, entries);
        let Some(callers) = calls.get(&rows[start].address) else {
            continue;
        };
        for &call in callers.iter().take(4 * VECTOR_WINDOW) {
            if layout.architecture_at(rows[call].address) != Architecture::Thumb {
                continue;
            }
            let mut arguments = [None; 13];
            let caller_start = block_start(rows, layout, call, entries);
            for row in &rows[caller_start..call] {
                if step(row, &mut arguments, layout, payload, |_| {}).is_none() {
                    // Unsupported effects cannot carry a proven argument to the call.
                    arguments.fill(None);
                }
            }
            arguments[4..].fill(None);
            if arguments[..4].iter().all(Option::is_none) {
                continue;
            }
            if rows[start..index]
                .iter()
                .all(|row| step(row, &mut arguments, layout, payload, |_| {}).is_some())
            {
                scan(arguments, Some(rows[call].address));
            }
        }
    }
    refs.sort_unstable();
    refs.dedup();
    refs
}
