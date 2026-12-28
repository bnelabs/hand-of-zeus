//! Pure-Rust image rebasing for shared libraries (`ELF ET_DYN` and `Mach-O MH_DYLIB`).

use std::collections::BTreeMap;
use zeus_core::arch::{Architecture, Endian, Layout, Section};

fn read_word(buf: &[u8], off: usize, bits: u8, endian: Endian) -> Option<u64> {
    if bits == 64 {
        let bytes: [u8; 8] = buf.get(off..off + 8)?.try_into().ok()?;
        Some(match endian {
            Endian::Big => u64::from_be_bytes(bytes),
            Endian::Little => u64::from_le_bytes(bytes),
        })
    } else {
        let bytes: [u8; 4] = buf.get(off..off + 4)?.try_into().ok()?;
        Some(u64::from(match endian {
            Endian::Big => u32::from_be_bytes(bytes),
            Endian::Little => u32::from_le_bytes(bytes),
        }))
    }
}

fn write_word(buf: &mut [u8], off: usize, val: u64, bits: u8, endian: Endian) {
    if bits == 64 {
        if let Some(slot) = buf.get_mut(off..off + 8) {
            let bytes = match endian {
                Endian::Big => val.to_be_bytes(),
                Endian::Little => val.to_le_bytes(),
            };
            slot.copy_from_slice(&bytes);
        }
    } else if let Some(slot) = buf.get_mut(off..off + 4) {
        let bytes = match endian {
            Endian::Big => (val as u32).to_be_bytes(),
            Endian::Little => (val as u32).to_le_bytes(),
        };
        slot.copy_from_slice(&bytes);
    }
}

fn original_elf_base(layout: &Layout) -> u64 {
    layout.image_base.unwrap_or_else(|| {
        layout
            .sections
            .iter()
            .filter(|s| s.address != 0 && s.size > 0)
            .map(|s| s.address)
            .min()
            .unwrap_or(0)
    })
}

fn build_overlay(sec: &Section, payload: &[u8]) -> Vec<u8> {
    if let Some(existing) = &sec.data {
        return existing.to_vec();
    }
    let end = sec.offset.saturating_add(sec.file_size).min(payload.len());
    let mut owned = if sec.offset < end {
        payload[sec.offset..end].to_vec()
    } else {
        Vec::new()
    };
    let target_len = usize::try_from(sec.size)
        .unwrap_or(owned.len())
        .min(16 * 1024 * 1024);
    if owned.len() < target_len {
        owned.resize(target_len, 0);
    }
    owned
}

/// Rebase a parsed `ELF` layout to `new_base` and materialize `R_*_RELATIVE` data pointers.
pub fn rebase_elf(data: &[u8], layout: &Layout, new_base: u64) -> Result<Layout, String> {
    if layout.format != "ELF" {
        return Err(format!("Expected ELF layout, got {}", layout.format));
    }
    let orig_base = original_elf_base(layout);
    let delta = (new_base as i128) - (orig_base as i128);
    if delta == 0 {
        return Ok(layout.clone());
    }
    let shift = |addr: u64| -> u64 { addr.wrapping_add_signed(delta as i64) };

    let mut rebased = layout.clone();
    rebased.image_base = Some(new_base);
    rebased.entry = layout.entry.map(shift);
    for sec in &mut rebased.sections {
        if sec.size > 0 || sec.address >= orig_base {
            sec.address = shift(sec.address);
        }
    }
    for sym in &mut rebased.symbols {
        if let Some(addr) = sym.address.as_mut()
            && (*addr != 0 || orig_base == 0)
        {
            *addr = shift(*addr);
        }
    }
    for fn_start in &mut rebased.function_starts {
        *fn_start = shift(*fn_start);
    }
    rebased.unwind_ends = layout
        .unwind_ends
        .iter()
        .map(|(&s, &e)| (shift(s), shift(e)))
        .collect();
    rebased.cold_fragment_parents = layout
        .cold_fragment_parents
        .iter()
        .map(|(&s, &(e, p))| (shift(s), (shift(e), shift(p))))
        .collect();
    rebased.cold_fragment_candidates = layout
        .cold_fragment_candidates
        .iter()
        .map(|(&s, &(e, p))| (shift(s), (shift(e), shift(p))))
        .collect();
    let mut new_got = BTreeMap::new();
    for (&slot_va, name) in &layout.elf_got_imports {
        new_got.insert(shift(slot_va), name.clone());
    }
    rebased.elf_got_imports = new_got;
    rebased.elf_mips_local_got_range = layout
        .elf_mips_local_got_range
        .map(|(start, end)| (shift(start), shift(end)));
    let mut new_ifuncs = BTreeMap::new();
    for (&slot_va, &resolver_va) in &layout.elf_ifuncs {
        new_ifuncs.insert(shift(slot_va), shift(resolver_va));
    }
    rebased.elf_ifuncs = new_ifuncs;
    let mut new_rel_targets = BTreeMap::new();
    for (&slot_va, &target_va) in &layout.elf_relative_targets {
        new_rel_targets.insert(shift(slot_va), shift(target_va));
    }
    rebased.elf_relative_targets = new_rel_targets;

    // Materialize relative + IRELATIVE relocations from `.rela.dyn` / `.rel.dyn` into section overlays.
    let payload = data.get(layout.slice.clone()).unwrap_or(data);
    let wide = layout.bits == 64;
    let endian = layout.endian;
    let rel_type_match = |r_type: u64| -> bool {
        match layout.architecture {
            Architecture::X86_64 => matches!(r_type, 8 | 37), // R_X86_64_RELATIVE | IRELATIVE
            Architecture::Arm64 => matches!(r_type, 1027 | 1032), // R_AARCH64_RELATIVE | IRELATIVE
            Architecture::Arm => r_type == 23,                // R_ARM_RELATIVE
            Architecture::X86 => matches!(r_type, 8 | 42),    // R_386_RELATIVE | IRELATIVE
            _ => matches!(r_type, 8 | 1027),
        }
    };

    for rel_sec in layout
        .sections
        .iter()
        .filter(|s| matches!(s.name.as_str(), ".rela.dyn" | ".rel.dyn"))
    {
        let is_rela = rel_sec.name == ".rela.dyn";
        let stride = if wide {
            if is_rela { 24 } else { 16 }
        } else if is_rela {
            12
        } else {
            8
        };
        let rel_bytes = rel_sec.bytes(payload);
        for chunk in rel_bytes.chunks_exact(stride).take(100_000) {
            let Some(r_offset) = read_word(chunk, 0, layout.bits, endian) else {
                break;
            };
            let Some(r_info) = read_word(chunk, if wide { 8 } else { 4 }, layout.bits, endian)
            else {
                break;
            };
            let r_type = if wide {
                r_info & 0xFFFF_FFFF
            } else {
                r_info & 0xFF
            };
            if !rel_type_match(r_type) {
                continue;
            }
            let target_va = shift(r_offset);
            let addend = if is_rela {
                read_word(chunk, if wide { 16 } else { 8 }, layout.bits, endian)
                    .map(|v| if wide { v as i64 } else { (v as i32) as i64 })
                    .unwrap_or(0)
            } else {
                0
            };
            if let Some(target_sec) = rebased.sections.iter_mut().find(|s| s.contains(target_va)) {
                let sec_off = usize::try_from(target_va - target_sec.address).unwrap_or(usize::MAX);
                let mut overlay = build_overlay(target_sec, payload);
                let computed = if is_rela {
                    new_base.wrapping_add_signed(addend)
                } else {
                    read_word(&overlay, sec_off, layout.bits, endian)
                        .map(shift)
                        .unwrap_or(0)
                };
                write_word(&mut overlay, sec_off, computed, layout.bits, endian);
                target_sec.data = Some(std::sync::Arc::from(overlay));
            }
        }
    }

    Ok(rebased)
}

/// Rebase a parsed `Mach-O` layout to `new_base` (preserving `__PAGEZERO` if present).
pub fn rebase_macho(data: &[u8], layout: &Layout, new_base: u64) -> Result<Layout, String> {
    if layout.format != "Mach-O" {
        return Err(format!("Expected Mach-O layout, got {}", layout.format));
    }
    let orig_base = layout
        .image_base
        .or_else(|| {
            layout
                .sections
                .iter()
                .filter(|s| s.group != "__PAGEZERO" && s.size > 0)
                .map(|s| s.address)
                .min()
        })
        .unwrap_or(0);
    let delta = ((new_base as i128) - (orig_base as i128)) as i64;
    if delta == 0 {
        return Ok(layout.clone());
    }
    let shift = |addr: u64| -> u64 { addr.wrapping_add_signed(delta) };

    let mut rebased = layout.clone();
    rebased.image_base = Some(new_base);
    rebased.entry = layout.entry.map(shift);
    for sec in &mut rebased.sections {
        if sec.group != "__PAGEZERO" {
            sec.address = shift(sec.address);
        }
    }
    for sym in &mut rebased.symbols {
        if let Some(addr) = sym.address.as_mut()
            && *addr >= orig_base
        {
            *addr = shift(*addr);
        }
    }
    for fn_start in &mut rebased.function_starts {
        *fn_start = shift(*fn_start);
    }
    rebased.unwind_ends = layout
        .unwind_ends
        .iter()
        .map(|(&s, &e)| (shift(s), shift(e)))
        .collect();
    rebased.cold_fragment_parents = layout
        .cold_fragment_parents
        .iter()
        .map(|(&s, &(e, p))| (shift(s), (shift(e), shift(p))))
        .collect();
    rebased.cold_fragment_candidates = layout
        .cold_fragment_candidates
        .iter()
        .map(|(&s, &(e, p))| (shift(s), (shift(e), shift(p))))
        .collect();
    let mut new_got = BTreeMap::new();
    for (&slot_va, name) in &layout.macho_got_imports {
        new_got.insert(shift(slot_va), name.clone());
    }
    rebased.macho_got_imports = new_got;

    let payload = data.get(layout.slice.clone()).unwrap_or(data);
    // Apply rebase shift to any 64-bit pointer slots marked in section data or chained fixup offsets.
    if layout.bits == 64 && delta != 0 {
        let end_orig = layout
            .sections
            .iter()
            .filter(|s| s.group != "__PAGEZERO" && s.size > 0)
            .map(|s| s.address.saturating_add(s.size))
            .max()
            .unwrap_or(orig_base);
        for sec in &mut rebased.sections {
            if sec.executable || sec.group == "__PAGEZERO" || !sec.writable {
                continue;
            }
            let bytes = sec.bytes(payload);
            let mut edits = Vec::new();
            for (idx, chunk) in bytes.as_chunks::<8>().0.iter().enumerate() {
                let raw = match layout.endian {
                    Endian::Big => u64::from_be_bytes(*chunk),
                    Endian::Little => u64::from_le_bytes(*chunk),
                };
                if (orig_base..end_orig).contains(&raw) && orig_base > 0 {
                    edits.push((idx * 8, shift(raw)));
                }
            }
            if !edits.is_empty() {
                let mut overlay = build_overlay(sec, payload);
                for (off, val) in edits {
                    write_word(&mut overlay, off, val, 64, layout.endian);
                }
                sec.data = Some(std::sync::Arc::from(overlay));
            }
        }
    }

    Ok(rebased)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::{Symbol, SymbolKind};

    #[test]
    fn rebase_elf_shifts_sections_symbols_got_and_relative_relocs() {
        let mut blob = vec![0u8; 0x300];
        let mut layout = Layout::new("ELF", Architecture::Arm64, Endian::Little, 64);
        layout.slice = 0..blob.len();
        layout.image_base = Some(0);
        layout.entry = Some(0x1000);
        layout.function_starts.push(0x1000);
        layout.elf_got_imports.insert(0x2010, "helper".into());
        layout.symbols.push(Symbol {
            name: "compute".into(),
            kind: SymbolKind::Function,
            size: 16,
            address: Some(0x1020),
        });
        layout.sections = vec![
            Section {
                group: "Program".into(),
                name: ".text".into(),
                address: 0x1000,
                size: 0x100,
                offset: 0,
                file_size: 0x100,
                executable: true,
                writable: false,
                data: None,
            },
            Section {
                group: "Program".into(),
                name: ".data".into(),
                address: 0x2000,
                size: 0x40,
                offset: 0x100,
                file_size: 0x40,
                executable: false,
                writable: true,
                data: None,
            },
            Section {
                group: "Program".into(),
                name: ".rela.dyn".into(),
                address: 0x500,
                size: 24,
                offset: 0x200,
                file_size: 24,
                executable: false,
                writable: false,
                data: None,
            },
        ];
        // Elf64_Rela at offset 0x200: r_offset = 0x2000, r_info = R_AARCH64_RELATIVE (1027), r_addend = 0x1020
        blob[0x200..0x208].copy_from_slice(&0x2000_u64.to_le_bytes());
        blob[0x208..0x210].copy_from_slice(&1027_u64.to_le_bytes());
        blob[0x210..0x218].copy_from_slice(&0x1020_u64.to_le_bytes());

        let rebased = rebase_elf(&blob, &layout, 0x2_0000_0000).expect("rebase_elf");
        assert_eq!(rebased.image_base, Some(0x2_0000_0000));
        assert_eq!(rebased.entry, Some(0x2_0000_1000));
        assert_eq!(rebased.symbols[0].address, Some(0x2_0000_1020));
        assert_eq!(
            rebased
                .elf_got_imports
                .get(&0x2_0000_2010)
                .map(String::as_str),
            Some("helper")
        );
        let data_sec = rebased.section(0x2_0000_2000).expect("rebased .data");
        let ptr_bytes = &data_sec.bytes(&blob)[0..8];
        assert_eq!(
            u64::from_le_bytes(ptr_bytes.try_into().unwrap()),
            0x2_0000_1020
        );
    }
}
