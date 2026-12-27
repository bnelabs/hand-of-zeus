#![forbid(unsafe_code)]

use crate::{
    Reference, ReferenceKind,
    analysis::{arm_image_word, thumb_elf},
};
use std::collections::{BTreeSet, HashSet};
use zeus_arch::decode::{Flow, Instruction, signed_immediate};
use zeus_core::arch::{Architecture, Layout, arm32_register};

/// Discover null-RTTI primary vtables materialized into statically mapped objects. The
/// header and a tagged text pointer alone also occur in ordinary callback data.
pub(crate) fn find_vptr_stores(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
) -> Vec<Reference> {
    if !thumb_elf(layout) || rows.is_empty() {
        return Vec::new();
    }
    let branches: HashSet<_> = rows
        .iter()
        .filter_map(|row| row.target)
        .chain(layout.entry)
        .collect();
    let mut registers = [None; 16];
    let mut address_points = BTreeSet::new();
    let mut next = 0;
    let mut predicated = 0;
    for row in rows {
        if row.address != next
            || branches.contains(&row.address)
            || layout.function_starts.binary_search(&row.address).is_ok()
        {
            registers.fill(None);
            predicated = 0;
        }
        next = row.address.saturating_add(u64::from(row.size));
        let mnemonic = row
            .mnemonic
            .strip_suffix(".w")
            .or_else(|| row.mnemonic.strip_suffix(".n"))
            .unwrap_or(&row.mnemonic);
        if let Some(mask) = mnemonic.strip_prefix("it")
            && mask.len() <= 3
            && mask.bytes().all(|c| matches!(c, b't' | b'e'))
        {
            registers.fill(None);
            predicated = mask.len() + 1;
            continue;
        }
        if predicated > 0 {
            predicated -= 1;
            continue;
        }
        if row.flow == Flow::Call
            && row.target.is_some_and(|target| {
                layout.section(target).is_some_and(|section| {
                    section.executable && section.contains_file_address(target)
                })
            })
        {
            // AAPCS32 preserves r4-r8, r10 and r11 and leaves r9 platform-dependent.
            registers[..4].fill(None);
            registers[9] = None;
            registers[12] = None;
            continue;
        }
        if row.flow != Flow::Linear || layout.architecture_at(row.address) != Architecture::Thumb {
            registers.fill(None);
            continue;
        }
        let dest = row.operands.split(',').next().and_then(register);
        match mnemonic {
            "ldr" if let Some(dest) = dest => {
                // A non-literal load may also update the base, so discard other facts then.
                let address = row.data_target.filter(|pool| pool.is_multiple_of(4));
                if address.is_none() {
                    registers.fill(None);
                }
                registers[dest] = address
                    .and_then(|pool| arm_image_word(layout, payload, pool))
                    .map(u64::from);
            }
            "adr" | "add" | "adds" | "addw" | "sub" | "subs" | "subw" if let Some(dest) = dest => {
                registers[dest] = row.data_target;
            }
            "mov" | "movs" | "movw" | "movt" if let Some(dest) = dest => {
                let source = row
                    .operands
                    .split_once(',')
                    .map(|(_, source)| source.trim());
                registers[dest] = source.and_then(|source| {
                    let immediate = signed_immediate(source).map(|value| u64::from(value as u32));
                    match mnemonic {
                        "movt" => Some((registers[dest]? & 0xffff) | (immediate? << 16)),
                        "movw" => immediate,
                        _ => register(source)
                            .and_then(|reg| registers[reg])
                            .or(immediate),
                    }
                });
            }
            "str" | "strd" | "strb" | "strh" => {
                let Some((sources, memory)) = row
                    .operands
                    .split_once('[')
                    .and_then(|(sources, memory)| Some((sources, memory.strip_suffix(']')?)))
                else {
                    registers.fill(None); // May write back to the base.
                    continue;
                };
                if !matches!(mnemonic, "str" | "strd") {
                    continue;
                }
                let Some(receiver) = receiver_address(memory, &registers) else {
                    continue;
                };
                let count = if mnemonic == "strd" { 2 } else { 1 };
                for (index, source) in sources.split(',').take(count).enumerate() {
                    let address = receiver + (index * 4) as u64;
                    if address.is_multiple_of(4)
                        && layout.section(address).is_some_and(|section| {
                            section.writable && section.contains(address + 3)
                        })
                        && let Some(point) = register(source).and_then(|reg| registers[reg])
                    {
                        address_points.insert(point);
                    }
                }
            }
            "nop" | "vldr" | "vstr" => {}
            "vmov.f32" | "vmov.f64" if row.operands.contains(", #") => {}
            _ => registers.fill(None),
        }
    }

    let mut references = Vec::new();
    for point in address_points
        .into_iter()
        .filter(|point| point.is_multiple_of(4))
    {
        let Some(header) = point.checked_sub(8) else {
            continue;
        };
        let Some(table) = layout.section(header).filter(|section| {
            !section.writable && !section.executable && section.contains_file_address(point)
        }) else {
            continue;
        };
        if arm_image_word(layout, payload, header) != Some(0)
            || arm_image_word(layout, payload, header + 4) != Some(0)
        {
            continue;
        }
        for offset in (0..2048).step_by(4) {
            let Some(from) = point
                .checked_add(offset)
                .filter(|&from| table.contains_file_address(from + 3))
            else {
                break;
            };
            let Some(pointer) = arm_image_word(layout, payload, from).map(u64::from) else {
                break;
            };
            let to = pointer & !1;
            if pointer == to
                || layout.architecture_at(to) != Architecture::Thumb
                || !layout.section(to).is_some_and(|section| {
                    section.executable && section.contains_file_address(to + 1)
                })
            {
                break;
            }
            references.push(Reference {
                from,
                to,
                kind: ReferenceKind::Data,
            });
        }
    }
    references
}

fn receiver_address(memory: &str, registers: &[Option<u64>; 16]) -> Option<u64> {
    let (base, offset) = if let Some((base, offset)) = memory.split_once(',') {
        (base, signed_immediate(offset)?)
    } else {
        (memory, 0)
    };
    let address = registers[register(base)?]?.checked_add_signed(offset)?;
    (address <= u64::from(u32::MAX) - 7).then_some(address)
}

fn register(text: &str) -> Option<usize> {
    let index: usize = arm32_register(text).strip_prefix('r')?.parse().ok()?;
    (index < 13).then_some(index)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{Analysis, analysis::VIRTUAL_FUNCTION_SOURCE};
    use std::sync::Arc;
    use zeus_core::arch::{Endian, Section};

    #[test]
    fn stored_address_point_seeds_only_the_referenced_method_in_eager_and_demand_analysis() {
        let mut image = vec![0; 72];
        // Also load the unrelated decoy via the AAPCS "ip" spelling between
        // establishing the receiver and storing its vtable pointer.
        image[..16].copy_from_slice(&[
            0x03, 0x4a, 0x04, 0x4b, 0xdf, 0xf8, 0x10, 0xc0, 0xc3, 0xe9, 0x00, 0x24, 0x02, 0x49,
            0x70, 0x47,
        ]);
        for (offset, word) in [
            (16, 0x2308_u32),
            (20, 0x3700),
            (24, 0x2318),
            (48, 0x1221),
            (64, 0x1225),
        ] {
            image[offset..offset + 4].copy_from_slice(&word.to_le_bytes());
        }
        for offset in [32, 36] {
            image[offset..offset + 2].copy_from_slice(&[0x70, 0x47]);
        }
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(0x1200);
        layout.slice = 0..image.len();
        for (address, offset, file_size, executable, writable) in [
            (0x1200, 0, 40, true, false),
            (0x2300, 40, 32, false, false),
            (0x3700, 0, 0, false, true),
        ] {
            layout.sections.push(Section {
                group: String::new(),
                name: String::new(),
                address,
                size: if writable { 32 } else { file_size as u64 },
                offset,
                file_size,
                executable,
                writable,
                data: None,
            });
        }
        for demand in [false, true] {
            let mut analysis = Analysis::with_source_and_hash(
                Arc::<[u8]>::from(image.clone()).into(),
                layout.clone(),
                String::new(),
                demand,
                &mut |_| {},
            );
            assert_eq!(
                analysis.function(0x1220).unwrap().source,
                VIRTUAL_FUNCTION_SOURCE
            );
            assert!(
                analysis
                    .functions
                    .iter()
                    .all(|function| function.start != 0x1224)
            );
            assert_eq!(
                analysis.incoming(0x1220),
                [Reference {
                    from: 0x2308,
                    to: 0x1220,
                    kind: ReferenceKind::Data
                }]
            );
            let mut patched = image.clone();
            patched[48] &= !1;
            let changed = 48..49;
            analysis.redecode_patched(Arc::from(patched), std::slice::from_ref(&changed));
            assert!(
                analysis
                    .functions
                    .iter()
                    .all(|function| function.start != 0x1220)
            );
            assert!(analysis.incoming(0x1220).is_empty());
        }
        layout.function_starts.push(0x1204);
        let analysis = Analysis::with_layout(Arc::from(image), layout, &mut |_| {});
        assert!(analysis.incoming(0x1220).is_empty());
    }
}
