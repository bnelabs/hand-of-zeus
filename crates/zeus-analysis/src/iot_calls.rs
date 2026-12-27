#![forbid(unsafe_code)]

//! Multi-ISA stripped function recovery for IoT & embedded firmware:
//! - MIPS32 / MIPS16e (`$gp` PIC prologues, `.got` indirect calls, `addiu $sp` + `sw $ra`, `save`)
//! - Xtensa LX6 / LX7 (`entry a1, imm`, `l32r` literal pools & `callx*`, `call0` stack frames)
//! - RISC-V RV32IMC / RV64 (`auipc`+`jalr`/`addi`, `gp`-relative globals, `addi sp`+`sw ra`/`c.swsp`)
//! - ARMv7-A / ARMv7-M PIC stubs & PC-relative callback/veneer resolution

use crate::tricore_calls::{collect_elf_data_pointers, is_clean_boundary, read_u32_at_va};
use std::collections::BTreeSet;
use zeus_arch::decode::{Flow, Instruction, immediate, signed_immediate, split_operands};
use zeus_core::arch::{Architecture, Endian, Layout};

fn is_exec_addr(layout: &Layout, va: u64, align: u64) -> bool {
    va != 0
        && va.is_multiple_of(align)
        && layout.section(va).is_some_and(|s| {
            s.executable
                && s.contains_file_address(va)
                && !s.name.contains("stubs")
                && !s.name.starts_with(".plt")
        })
}

/// Scan raw executable bytes of an Xtensa image for `entry a1, imm` (`0x36`, `(b1 & 0x0F) == 1`)
/// at 4-byte aligned (or clean post-return) addresses so linear decoding resynchronizes cleanly
/// past inline `l32r` literal pools.
pub(crate) fn xtensa_entry_starts(layout: &Layout, payload: &[u8]) -> Vec<u64> {
    if layout.architecture != Architecture::Xtensa {
        return Vec::new();
    }
    let mut out = BTreeSet::new();
    for sec in &layout.sections {
        if !sec.executable || sec.backed_size() < 6 || sec.name.contains("vectors") {
            continue;
        }
        let bytes = sec.bytes(payload);
        for off in (0..bytes.len().saturating_sub(5)).step_by(4) {
            let va = sec.address + off as u64;
            if bytes[off] == 0x36 && (bytes[off + 1] & 0x0F) == 1 {
                // Xtensa entry imm12 = (bytes[2] << 4) | (bytes[1] >> 4), framesize = imm12 * 8
                let imm12 = (u16::from(bytes[off + 2]) << 4) | u16::from(bytes[off + 1] >> 4);
                if (2..=512).contains(&imm12) {
                    let next_not_ill = !(bytes[off + 3] == 0x00
                        && bytes[off + 4] == 0x00
                        && bytes[off + 5] == 0x00)
                        && !(bytes[off + 3] == 0x6d && bytes[off + 4] == 0xf0);
                    let prev_ok = off == 0
                        || bytes[off - 1] == 0x00 // alignment zero pad or retw trailing 0x00
                        || bytes[off - 2..off] == [0x1d, 0xf0] // retw.n
                        || bytes[off - 2..off] == [0x0d, 0xf0] // ret.n
                        || bytes[off - 2..off] == [0x3d, 0xf0] // nop.n
                        || (off >= 3 && (bytes[off - 3] & 0x3F) == 0x06) // unconditional j tail
                        || (off >= 3
                            && bytes[off - 3] == 0x80
                            && (bytes[off - 2] == 0x00 || bytes[off - 2] == 0x10)
                            && bytes[off - 1] == 0x00) // ret / retw
                        || (off >= 3 && bytes[off - 3] == 0x00 && (bytes[off - 2] & 0x0F) == 0x0a) // jx
                        || (0x3c..=0x40).contains(&bytes[off - 1]) // literal pool 32-bit ESP32 VA MSB
                        || (off >= 4 && bytes[off - 4..off] == [0, 0, 0, 0]);
                    if prev_ok && next_not_ill {
                        out.insert(va);
                    }
                }
            }
        }
    }
    out.into_iter().collect()
}

/// Fast raw-byte RISC-V 32/64-bit function entry discovery for lazy ELF and ESP32-C3/C6/H2 images.
/// Scans executable sections for direct `jal ra, imm` targets and clean-boundary
/// stack-frame prologues saving `ra` (`c.addi16sp`/`c.addi`/`addi sp, sp, -N` followed
/// within 16 bytes by `c.swsp`/`sw` on RV32 or `c.sdsp`/`sd` on RV64).
pub(crate) fn riscv_fast_entry_starts(layout: &Layout, payload: &[u8]) -> Vec<u64> {
    if !matches!(
        layout.architecture,
        Architecture::RiscV32 | Architecture::RiscV64
    ) {
        return Vec::new();
    }
    let is_rv64 = layout.architecture == Architecture::RiscV64;
    let exec_secs: Vec<_> = layout
        .sections
        .iter()
        .filter(|s| {
            s.executable
                && s.backed_size() >= 4
                && !s.name.starts_with(".plt")
                && !s.name.contains("stubs")
                && !s.name.contains("vectors")
        })
        .collect();
    if exec_secs.is_empty() {
        return Vec::new();
    }
    let is_exec = |va: u64| -> bool {
        va != 0
            && (va & 1) == 0
            && exec_secs
                .iter()
                .any(|s| layout.contains_file_address(s, va))
    };
    let mut out = BTreeSet::new();
    if let Some(entry) = layout.entry
        && is_exec(entry)
    {
        out.insert(entry);
    }
    for sec in &exec_secs {
        let bytes = sec.bytes(payload);
        let len = bytes.len();
        let mut off = 0usize;
        while off + 2 <= len {
            let va = sec.address + off as u64;
            let hw = u16::from_le_bytes([bytes[off], bytes[off + 1]]);
            let is_32 = (hw & 3) == 3;
            if is_32 && off + 4 <= len {
                let w = u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
                // Direct `jal ra, imm` (opcode = 0x6F, rd = x1)
                if (w & 0x0000_0FFF) == 0x0000_00EF {
                    let imm20 = ((w >> 31) & 1) << 20;
                    let imm10_1 = ((w >> 21) & 0x3FF) << 1;
                    let imm11 = ((w >> 20) & 1) << 11;
                    let imm19_12 = ((w >> 12) & 0xFF) << 12;
                    let raw = imm20 | imm19_12 | imm11 | imm10_1;
                    let simm = ((raw as i32) << 11) >> 11;
                    let target = va.wrapping_add_signed(i64::from(simm));
                    if is_exec(target) {
                        out.insert(target);
                    }
                }
            }
            // Stack-frame prologue candidate:
            // - c.addi16sp sp, -N: (hw & 0xEF83) == 0x6101 && (hw & 0x1000) != 0
            // - c.addi sp, -N:     (hw & 0xEF83) == 0x0101 && (hw & 0x1000) != 0
            // - addi sp, sp, -N:   (w & 0x800F_FFFF) == 0x8001_0113
            let is_sp_sub = if is_32 && off + 4 <= len {
                let w = u32::from_le_bytes([
                    bytes[off],
                    bytes[off + 1],
                    bytes[off + 2],
                    bytes[off + 3],
                ]);
                (w & 0x800F_FFFF) == 0x8001_0113
            } else {
                ((hw & 0xEF83) == 0x6101 && (hw & 0x1000) != 0)
                    || ((hw & 0xEF83) == 0x0101 && (hw & 0x1000) != 0)
            };
            if is_sp_sub {
                let prev_clean = off == 0
                    || (off >= 2 && {
                        let p2 = u16::from_le_bytes([bytes[off - 2], bytes[off - 1]]);
                        p2 == 0x8082 // c.jr ra (ret)
                            || p2 == 0x0001 // c.nop
                            || p2 == 0x0000 // zero pad
                            || (p2 & 0xE003) == 0xA001 // c.j tail
                    })
                    || (off >= 4 && {
                        let p4 = u32::from_le_bytes([
                            bytes[off - 4],
                            bytes[off - 3],
                            bytes[off - 2],
                            bytes[off - 1],
                        ]);
                        p4 == 0x0000_8067 // ret
                            || p4 == 0x0000_0013 // nop
                            || (p4 & 0x0000_0FFF) == 0x0000_006F // j tail
                    });
                if prev_clean {
                    let scan_start = off + if is_32 { 4 } else { 2 };
                    let scan_end = (scan_start + 16).min(len);
                    let mut saves_ra = false;
                    let mut j = scan_start;
                    while j + 2 <= scan_end {
                        let h = u16::from_le_bytes([bytes[j], bytes[j + 1]]);
                        if (h & 3) == 3 {
                            if j + 4 <= len {
                                let w2 = u32::from_le_bytes([
                                    bytes[j],
                                    bytes[j + 1],
                                    bytes[j + 2],
                                    bytes[j + 3],
                                ]);
                                // sw ra, off(sp): funct3=010 -> 0x0011_2023
                                // sd ra, off(sp): funct3=011 -> 0x0011_3023 (RV64)
                                let masked = w2 & 0x01FF_F07F;
                                if masked == 0x0011_2023 || (is_rv64 && masked == 0x0011_3023) {
                                    saves_ra = true;
                                    break;
                                }
                            }
                            j += 4;
                        } else {
                            // c.swsp ra, uimm(sp): funct3=110, rs2=x1 -> 0xC006
                            // c.sdsp ra, uimm(sp): funct3=111, rs2=x1 -> 0xE006 (RV64)
                            let masked = h & 0xE07F;
                            if masked == 0xC006 || (is_rv64 && masked == 0xE006) {
                                saves_ra = true;
                                break;
                            }
                            j += 2;
                        }
                    }
                    if saves_ra {
                        out.insert(va);
                    }
                }
            }
            off += 2;
        }
    }
    out.into_iter().collect()
}

/// Remove decoded instructions that overlap `l32r` literal-pool 32-bit slots so literal bytes
/// inside Xtensa `.text` never trigger false `Direct call target` seeds.
pub(crate) fn exclude_xtensa_literals(instructions: &mut Vec<Instruction>, layout: &Layout) {
    if layout.architecture != Architecture::Xtensa || instructions.is_empty() {
        return;
    }
    let mut pools: Vec<(u64, u64)> = instructions
        .iter()
        .filter(|r| r.mnemonic == "l32r")
        .filter_map(|r| r.data_target.map(|dt| (dt, dt.saturating_add(4))))
        .collect();
    if pools.is_empty() {
        return;
    }
    pools.sort_unstable();
    pools.dedup();
    instructions.retain(|row| {
        if layout.entry == Some(row.address) {
            return true;
        }
        let row_end = row.address.saturating_add(u64::from(row.size));
        let idx = pools.partition_point(|&(s, _)| s < row_end);
        let overlaps_prev = idx > 0 && pools[idx - 1].1 > row.address;
        !overlaps_prev
    });
}

pub(crate) fn targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    if rows.is_empty() {
        return Vec::new();
    }
    match layout.architecture {
        Architecture::Mips32 | Architecture::Mips64 => mips_targets(rows, layout, payload),
        Architecture::Xtensa => xtensa_targets(rows, layout, payload),
        Architecture::RiscV32 | Architecture::RiscV64 => riscv_targets(rows, layout, payload),
        Architecture::Arm | Architecture::Thumb => arm_pic_targets(rows, layout, payload),
        _ => Vec::new(),
    }
}

fn mips_reg(op: &str) -> Option<usize> {
    match op.trim() {
        "$zero" | "$r0" => Some(0),
        "$at" => Some(1),
        "$v0" => Some(2),
        "$v1" => Some(3),
        "$a0" => Some(4),
        "$a1" => Some(5),
        "$a2" => Some(6),
        "$a3" => Some(7),
        "$t0" => Some(8),
        "$t1" => Some(9),
        "$t2" => Some(10),
        "$t3" => Some(11),
        "$t4" => Some(12),
        "$t5" => Some(13),
        "$t6" => Some(14),
        "$t7" => Some(15),
        "$s0" => Some(16),
        "$s1" => Some(17),
        "$s2" => Some(18),
        "$s3" => Some(19),
        "$s4" => Some(20),
        "$s5" => Some(21),
        "$s6" => Some(22),
        "$s7" => Some(23),
        "$t8" => Some(24),
        "$t9" => Some(25),
        "$gp" => Some(28),
        "$sp" => Some(29),
        "$fp" | "$s8" => Some(30),
        "$ra" => Some(31),
        _ => None,
    }
}

fn mips_clean_boundary(rows: &[Instruction], layout: &Layout, idx: usize, nops: &[&str]) -> bool {
    if is_clean_boundary(rows, layout, idx, nops) {
        return true;
    }
    // Check if preceded by `jr $ra` / `j` + 1 delay-slot instruction (optionally followed by nops)
    if idx >= 2 {
        let mut p = idx - 1;
        while p > 0 && nops.contains(&rows[p].mnemonic.as_str()) {
            p -= 1;
        }
        if p >= 1 {
            let maybe_branch = &rows[p - 1];
            if maybe_branch.delay_slots > 0
                && matches!(maybe_branch.flow, Flow::Return | Flow::Jump)
            {
                return true;
            }
        }
    }
    false
}

/// Detect whether a MIPS32 binary contains MIPS16e code (via ELF e_flags `EF_MIPS_ARCH_ASE_M16`,
/// odd function symbols, or dense MIPS16e `save`/`jr $ra` patterns).
pub(crate) fn is_mips16e_binary(layout: &Layout, payload: &[u8]) -> bool {
    if layout.architecture != Architecture::Mips32 || layout.bits != 32 {
        return false;
    }
    if layout.elf_mips16 {
        return true;
    }
    if layout.symbols.iter().any(|s| {
        s.kind == zeus_core::arch::SymbolKind::Function && s.address.is_some_and(|a| a & 1 == 1)
    }) {
        return true;
    }
    // ELF e_flags check (offset 36 in ELF32 header)
    if payload.starts_with(b"\x7fELF")
        && let Some(raw) = payload.get(36..40)
        && let Ok(bytes) = <[u8; 4]>::try_from(raw)
    {
        let flags = match layout.endian {
            Endian::Big => u32::from_be_bytes(bytes),
            Endian::Little => u32::from_le_bytes(bytes),
        };
        if (flags & 0x0400_0000) != 0 {
            return true;
        }
    }
    false
}

pub(crate) fn is_mips16e_prologue(bytes: &[u8], off: usize, endian: Endian) -> bool {
    let hw0 = read16_endian(bytes, off, endian).unwrap_or(0);
    let hw1 = read16_endian(bytes, off + 2, endian).unwrap_or(0);
    (hw0 & 0xFF80) == 0x6480
        || ((0xF000..=0xF7FF).contains(&hw0) && (hw1 & 0xFF80) == 0x6480)
        || ((0xF000..=0xF7FF).contains(&hw0)
            && (hw1 & 0xFF00) == 0x6A00
            && (4..=16).step_by(2).any(|d| {
                read16_endian(bytes, off + d, endian).is_some_and(|h| (h & 0xFF80) == 0x6480)
            }))
        || ((hw0 & 0xF800) == 0xB000 && (hw1 & 0xF800) == 0x9800)
}

fn looks_like_mips16e_stub_or_leaf(bytes: &[u8], off: usize, endian: Endian) -> bool {
    // Exclude obvious MIPS32 CRT prologues/stubs
    if off.is_multiple_of(4)
        && let Some(w0) = read32_endian(bytes, off, endian)
    {
        // `addiu $sp, $sp, -N` (0x27bd8000..), `lui $v0/$a0/$gp`, `bal`
        if (w0 & 0xFFFF_8000) == 0x27BD_8000
            || (w0 & 0xFFE0_0000) == 0x3C00_0000
            || (w0 & 0xFFFF_0000) == 0x0411_0000
        {
            return false;
        }
    }
    let mut cur = off;
    let limit = (off + 64).min(bytes.len());
    let mut saw_ret = false;
    while cur + 2 <= limit {
        let Some(insn) = zeus_arch::mips_avr::decode_mips16e(endian, &bytes[cur..], cur as u64)
        else {
            return false;
        };
        if matches!(
            insn.mnemonic.as_str(),
            "mips16" | "i8" | "rr" | "extend" | "extend.i8" | "break"
        ) {
            return false;
        }
        if insn.flow == Flow::Return {
            saw_ret = true;
            break;
        }
        cur += usize::from(insn.size);
    }
    saw_ret
}

pub(crate) fn is_mips16e_function_start(
    layout: &Layout,
    sec_bytes: &[u8],
    start_off: usize,
    va: u64,
) -> bool {
    if layout.architecture != Architecture::Mips32 || !layout.elf_mips16 {
        return false;
    }
    if (va & 2) != 0 {
        return true;
    }
    if layout.entry.is_some_and(|e| (e & !1) == va) {
        return layout.entry.is_some_and(|e| (e & 1) == 1);
    }
    if let Some(sym) = layout
        .symbols
        .iter()
        .find(|s| s.address.is_some_and(|a| (a & !1) == va))
    {
        return sym.address.is_some_and(|a| (a & 1) == 1);
    }
    if is_mips32_cpload(sec_bytes, start_off, layout.endian)
        || is_mips_lazy_stub(sec_bytes, start_off, layout.endian)
    {
        return false;
    }
    is_mips16e_prologue(sec_bytes, start_off, layout.endian)
        || looks_like_mips16e_stub_or_leaf(sec_bytes, start_off, layout.endian)
}

fn read16_endian(bytes: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Big => u16::from_be_bytes(raw),
        Endian::Little => u16::from_le_bytes(raw),
    })
}

fn read32_endian(bytes: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Big => u32::from_be_bytes(raw),
        Endian::Little => u32::from_le_bytes(raw),
    })
}

fn looks_like_ascii_rodata(layout: &Layout, bytes: &[u8], va: u64) -> bool {
    if !layout.elf_sectionless {
        return false;
    }
    let Some(sec) = layout.section(va) else {
        return false;
    };
    let rel = (va.saturating_sub(sec.address)) as usize;
    let sb = sec.bytes(bytes);
    let Some(win) = sb.get(rel..sb.len().min(rel + 12)) else {
        return false;
    };
    let nul = win.iter().position(|&b| b == 0).unwrap_or(win.len());
    nul >= 4
        && win[..nul]
            .iter()
            .all(|&b| b.is_ascii_graphic() || matches!(b, b' ' | b'\n' | b'\r' | b'\t'))
}

pub(crate) fn is_mips32_cpload_at(bytes: &[u8], off: usize, endian: Endian) -> bool {
    is_mips32_cpload(bytes, off, endian)
}

pub(crate) fn is_mips_lazy_stub_at(bytes: &[u8], off: usize, endian: Endian) -> bool {
    is_mips_lazy_stub(bytes, off, endian)
}

fn is_mips32_cpload(bytes: &[u8], off: usize, endian: Endian) -> bool {
    let Some(w0) = read32_endian(bytes, off, endian) else {
        return false;
    };
    let Some(w1) = read32_endian(bytes, off + 4, endian) else {
        return false;
    };
    let Some(w2) = read32_endian(bytes, off + 8, endian) else {
        return false;
    };
    // `lui $gp, imm; addiu $gp, $gp, imm; addu $gp, $gp, $t9`
    (w0 & 0xFFFF_0000) == 0x3C1C_0000 && (w1 & 0xFFFF_0000) == 0x279C_0000 && w2 == 0x0399_E021
}

fn is_mips_lazy_stub(bytes: &[u8], off: usize, endian: Endian) -> bool {
    let Some(w0) = read32_endian(bytes, off, endian) else {
        return false;
    };
    let Some(w1) = read32_endian(bytes, off + 4, endian) else {
        return false;
    };
    let Some(w2) = read32_endian(bytes, off + 8, endian) else {
        return false;
    };
    // Variant 1 (OpenWrt musl .MIPS.stubs): `lw $t9, off($gp); move $t7, $ra; jalr $t9`
    // Variant 2 (glibc/gnu .MIPS.stubs): `lui $t8, hi; lw $t9, lo($t8); jr $t9`
    ((w0 & 0xFFFF_0000) == 0x8F99_0000
        && (w1 == 0x03E0_7825 || w1 == 0x03E0_7821)
        && w2 == 0x0320_F809)
        || ((w0 & 0xFFFF_0000) == 0x3C18_0000
            && (w1 & 0xFFFF_0000) == 0x8F19_0000
            && w2 == 0x0320_0008)
}

/// Decode an executable section of a mixed MIPS32/MIPS16e binary, separating MIPS32 CRT/stubs
/// (`context=0`) from MIPS16e regions (`context=1`).
pub(crate) fn mips16e_decode_section(
    layout: &Layout,
    sec_bytes: &[u8],
    base_addr: u64,
    cap: usize,
    out: &mut Vec<Instruction>,
) -> bool {
    let Ok(mut dec32) = zeus_arch::Decoder::for_layout(layout, Architecture::Mips32) else {
        return false;
    };
    let Ok(mut dec16) = zeus_arch::Decoder::for_layout(layout, Architecture::Mips32) else {
        return false;
    };
    dec16.set_context(1);

    // Skip ELF header/PHDRs/dynstr if `PT_LOAD` starts at vaddr 0 and entry/symbols begin later
    let mut start_off = 0usize;
    if base_addr == 0 && sec_bytes.starts_with(b"\x7fELF") {
        let min_sym = layout
            .symbols
            .iter()
            .filter_map(|s| {
                (s.kind == zeus_core::arch::SymbolKind::Function)
                    .then_some(s.address.map(|a| a & !1))
                    .flatten()
            })
            .chain(layout.function_starts.iter().map(|&a| a & !1))
            .filter(|&a| a >= 0x40 && a < sec_bytes.len() as u64)
            .min();
        let entry_off = layout
            .entry
            .filter(|&a| a >= 0x40 && a < sec_bytes.len() as u64)
            .map(|a| a & !1);
        if let Some(m) = [min_sym, entry_off].into_iter().flatten().min() {
            start_off = (m as usize) & !3;
        }
    }

    let mut off = start_off;
    let mut in_mips16 = false;
    // Check if first code address is an odd symbol
    if layout.symbols.iter().any(|s| {
        s.address
            .is_some_and(|a| (a & !1) == base_addr + off as u64 && (a & 1) == 1)
    }) {
        in_mips16 = true;
    }

    while off < sec_bytes.len() && out.len() < cap {
        let va = base_addr + off as u64;
        // Mode switch hints:
        if off.is_multiple_of(4) {
            if Some(va) == layout.entry.map(|e| e & !1) {
                in_mips16 = layout.entry.is_some_and(|e| (e & 1) == 1);
            } else if let Some(sym) = layout
                .symbols
                .iter()
                .find(|s| s.address.is_some_and(|a| (a & !1) == va))
            {
                in_mips16 = sym.address.is_some_and(|a| (a & 1) == 1);
            } else if is_mips32_cpload(sec_bytes, off, layout.endian) {
                in_mips16 = false;
            } else if !in_mips16 {
                // Detect transition to MIPS16e (`save` 0x6480..0x64ff or `f0..f7 + 6a + ... + 64xx`)
                if is_mips16e_prologue(sec_bytes, off, layout.endian) {
                    in_mips16 = true;
                }
            } else {
                // Detect transition back from MIPS16e to MIPS32 (`.MIPS.stubs`)
                if is_mips_lazy_stub(sec_bytes, off, layout.endian) {
                    in_mips16 = false;
                }
            }
        }

        if in_mips16 {
            if let Some(insn) = dec16.decode_one(&sec_bytes[off..], va)
                && insn.size > 0
                && usize::from(insn.size) <= sec_bytes.len() - off
            {
                let sz = usize::from(insn.size);
                out.push(insn);
                off += sz;
                continue;
            }
            off += 2;
        } else {
            if let Some(insn) = dec32.decode_one(&sec_bytes[off..], va)
                && insn.size > 0
                && usize::from(insn.size) <= sec_bytes.len() - off
            {
                let sz = usize::from(insn.size);
                out.push(insn);
                off += sz;
                continue;
            }
            off += 4;
        }
    }
    true
}

fn mips_targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    const NOPS: &[&str] = &["nop", "ssnop", "ehb"];
    let mut found = BTreeSet::new();
    let mut cond_targets = BTreeSet::new();
    let mut all_targets = BTreeSet::new();
    for r in rows {
        if let Some(t) = r.target {
            let clean_t = t & !1;
            all_targets.insert(clean_t);
            if r.flow == Flow::Conditional {
                cond_targets.insert(clean_t);
            }
        }
    }

    if let Some(bytes) = payload {
        collect_elf_data_pointers(rows, layout, bytes, &cond_targets, 4, NOPS, &mut found);
        // For sectionless MIPS32 ELFs, also scan RW data segment words for aligned function pointers
        if layout.elf_sectionless && layout.bits == 32 && !is_mips16e_binary(layout, bytes) {
            for sec in &layout.sections {
                if !sec.writable || sec.backed_size() < 4 {
                    continue;
                }
                let sb = sec.bytes(bytes);
                for off in (0..sb.len().saturating_sub(3)).step_by(4) {
                    let Some(word) = read32_endian(sb, off, layout.endian) else {
                        continue;
                    };
                    let va = u64::from(word);
                    if va != 0
                        && is_exec_addr(layout, va, 4)
                        && !cond_targets.contains(&va)
                        && !looks_like_ascii_rodata(layout, bytes, va)
                        && let Ok(tidx) = rows.binary_search_by_key(&va, |r| r.address)
                        && mips_clean_boundary(rows, layout, tidx, NOPS)
                    {
                        found.insert((va, "MIPS data function pointer"));
                    }
                }
            }
        }
        // Recover MIPS32 PIC `cpload` (`lui $gp, hi; addiu $gp, $gp, lo; addu $gp, $gp, $t9`)
        // and MIPS16e `save` / PIC-`save` / `jal` targets directly from executable sections
        let m16_mode = is_mips16e_binary(layout, bytes);
        for sec in &layout.sections {
            if !sec.executable || sec.backed_size() < 12 {
                continue;
            }
            let sb = sec.bytes(bytes);
            let mut off = 0usize;
            while off + 12 <= sb.len() {
                let va = sec.address + off as u64;
                if (is_exec_addr(layout, va, 1) || is_mips_lazy_stub(sb, off, layout.endian))
                    && off.is_multiple_of(4)
                    && is_mips32_cpload(sb, off, layout.endian)
                    && !cond_targets.contains(&va)
                {
                    found.insert((va, "MIPS PIC $gp cpload prologue"));
                }
                if off.is_multiple_of(4)
                    && off + 12 <= sb.len()
                    && is_mips_lazy_stub(sb, off, layout.endian)
                    && !cond_targets.contains(&va)
                {
                    found.insert((va, "MIPS32 lazy-binding stub"));
                }
                if !m16_mode
                    && layout.elf_sectionless
                    && off.is_multiple_of(4)
                    && off >= 8
                    && off + 8 <= sb.len()
                    && read32_endian(sb, off - 8, layout.endian) == Some(0x03E0_0008)
                {
                    let w0 = read32_endian(sb, off, layout.endian).unwrap_or(0);
                    let is_valid_leaf_start = (w0 & 0xFFFF_0000) == 0x8F82_0000
                        || (w0 & 0xFFFF_0000) == 0x8F85_0000
                        || (w0 & 0xFFFF_0000) == 0x8F99_0000;
                    if is_valid_leaf_start
                        && is_exec_addr(layout, va, 4)
                        && !cond_targets.contains(&va)
                        && !all_targets.contains(&va)
                        && !looks_like_ascii_rodata(layout, bytes, va)
                    {
                        found.insert((va, "MIPS32 post-return leaf function"));
                    }
                }
                if m16_mode {
                    let hw0 = read16_endian(sb, off, layout.endian).unwrap_or(0);
                    if (hw0 & 0xFF80) == 0x6480 && !cond_targets.contains(&va) {
                        // Walk back over `extend` (2B) or MIPS16e PIC `$gp` setup (4..24B: `f0..f7 + 6a..`)
                        let pic_start = (4..=24).step_by(2).filter(|&d| off >= d).find_map(|d| {
                            let p = off - d;
                            let h0 = read16_endian(sb, p, layout.endian).unwrap_or(0);
                            let h1 = read16_endian(sb, p + 2, layout.endian).unwrap_or(0);
                            ((0xF000..=0xF7FF).contains(&h0) && (h1 & 0xFF00) == 0x6A00)
                                .then_some(sec.address + p as u64)
                        });
                        let ext_start = (off >= 2)
                            .then(|| {
                                let h_prev = read16_endian(sb, off - 2, layout.endian).unwrap_or(0);
                                (0xF000..=0xF7FF).contains(&h_prev).then_some(va - 2)
                            })
                            .flatten();
                        let fn_va = pic_start.or(ext_start).unwrap_or(va);
                        if fn_va > sec.address + 0x40 || sec.address != 0 {
                            found.insert((fn_va, "MIPS16e save prologue"));
                        }
                    } else if (0xF000..=0xF7FF).contains(&hw0)
                        && (read16_endian(sb, off + 2, layout.endian).unwrap_or(0) & 0xFF00)
                            == 0x6A00
                        && !cond_targets.contains(&va)
                        && (va > sec.address + 0x40 || sec.address != 0)
                    {
                        // Standalone MIPS16e PIC `$gp` prologue (leaf or non-`save` functions)
                        let next_pc_rel = read16_endian(sb, off + 4, layout.endian).unwrap_or(0);
                        let is_pic_seq = (0xF000..=0xF7FF).contains(&next_pc_rel)
                            || (next_pc_rel & 0xF800) == 0x0800;
                        if is_pic_seq {
                            found.insert((va, "MIPS16e PIC $gp prologue"));
                        }
                    }
                }
                off += 2;
            }
        }
    }

    // Track GOT base if present in ELF (`.got` section or PT_DYNAMIC DT_PLTGOT + 0x7ff0)
    let got_base = layout
        .sections
        .iter()
        .find(|s| s.name == ".got")
        .map(|s| s.address)
        .or_else(|| payload.and_then(|b| mips_dynamic_gp(layout, b)));

    let mut regs = [None::<u64>; 32];
    let mut next = None;

    for (idx, row) in rows.iter().enumerate() {
        if Some(row.address) != next || all_targets.contains(&row.address) {
            regs.fill(None);
        }
        regs[0] = Some(0);
        next = (row.flow == Flow::Linear || row.delay_slots > 0)
            .then(|| row.address.saturating_add(u64::from(row.size)));

        let ops = split_operands(&row.operands);
        match (row.mnemonic.as_str(), ops.as_slice()) {
            ("lui", [rt, imm]) if let Some(rt_idx) = mips_reg(rt) => {
                if let Some(v) = signed_immediate(imm) {
                    let hi = ((v as u32) << 16) as i32 as i64 as u64;
                    regs[rt_idx] = Some(hi);
                    // Detect MIPS PIC `$gp` prologue: `lui $gp, hi; addiu $gp, $gp, lo; addu $gp, $gp, $t9`
                    if rt_idx == 28
                        && mips_clean_boundary(rows, layout, idx, NOPS)
                        && is_exec_addr(layout, row.address, 4)
                    {
                        found.insert((row.address, "MIPS PIC $gp prologue"));
                    }
                }
            }
            ("addiu" | "addi", [rt, rs, imm]) => {
                if let (Some(rt_idx), Some(rs_idx), Some(v)) =
                    (mips_reg(rt), mips_reg(rs), signed_immediate(imm))
                {
                    if let Some(base) = regs[rs_idx] {
                        let val = base.wrapping_add(v as u64);
                        regs[rt_idx] = Some(val);
                        if layout.bits == 32 {
                            let val32 = u64::from(val as u32);
                            let in_rodata =
                                payload.is_some_and(|b| looks_like_ascii_rodata(layout, b, val32));
                            if !in_rodata
                                && is_exec_addr(layout, val32, 4)
                                && !cond_targets.contains(&val32)
                                && let Ok(tidx) = rows.binary_search_by_key(&val32, |r| r.address)
                                && mips_clean_boundary(rows, layout, tidx, NOPS)
                            {
                                found.insert((val32, "MIPS lui/addiu function pointer"));
                            }
                        }
                    }
                    // Stack frame prologue: `addiu $sp, $sp, -N` followed within 8 insns by `sw $ra, ...($sp)`
                    if rt_idx == 29
                        && rs_idx == 29
                        && v < 0
                        && is_exec_addr(layout, row.address, 2)
                        && !cond_targets.contains(&row.address)
                        && mips_clean_boundary(rows, layout, idx, NOPS)
                    {
                        let has_ra_save = rows[idx + 1..rows.len().min(idx + 8)].iter().any(|r| {
                            matches!(r.mnemonic.as_str(), "sw" | "sd")
                                && r.operands.contains("$ra")
                                && r.operands.contains("($sp)")
                        });
                        if has_ra_save {
                            found.insert((row.address, "MIPS stack-frame prologue"));
                        }
                    }
                }
            }
            ("ori", [rt, rs, imm]) => {
                if let (Some(rt_idx), Some(rs_idx), Some(v)) =
                    (mips_reg(rt), mips_reg(rs), immediate(imm))
                    && let Some(base) = regs[rs_idx]
                {
                    regs[rt_idx] = Some(base | v);
                }
            }
            ("lw", [rt, mem]) => {
                if let Some(rt_idx) = mips_reg(rt)
                    && let Some((off_str, base_str)) = mem.split_once('(')
                    && let Some(base_reg) = mips_reg(base_str.trim_end_matches(')'))
                    && let Some(off) = signed_immediate(off_str)
                {
                    if base_reg == 28
                        && let Some(bytes) = payload
                        && let Some(got) = got_base
                        && let Some(slot_va) = got.checked_add_signed(off)
                        && let Some(word) = read_u32_at_va(layout, bytes, slot_va)
                    {
                        let target = u64::from(word);
                        regs[rt_idx] = Some(target);
                        if is_exec_addr(layout, target, 4)
                            && rows.binary_search_by_key(&target, |r| r.address).is_ok()
                        {
                            found.insert((target, "MIPS $gp GOT call target"));
                        }
                    } else {
                        regs[rt_idx] = None;
                    }
                }
            }
            ("jalr", [op0]) | ("jalr", [_, op0]) => {
                if let Some(r_idx) = mips_reg(op0)
                    && let Some(val) = regs[r_idx]
                {
                    let target = if layout.bits == 32 {
                        u64::from(val as u32)
                    } else {
                        val
                    };
                    if is_exec_addr(layout, target, 4)
                        && rows.binary_search_by_key(&target, |r| r.address).is_ok()
                    {
                        found.insert((target, "MIPS indirect jalr call target"));
                    }
                }
            }
            ("save", _) => {
                if is_exec_addr(layout, row.address, 2)
                    && !cond_targets.contains(&row.address)
                    && mips_clean_boundary(rows, layout, idx, NOPS)
                {
                    found.insert((row.address, "MIPS16e save prologue"));
                }
            }
            ("jr" | "jrc" | "restore", _)
                if row.flow == Flow::Return
                    && payload.is_some_and(|b| is_mips16e_binary(layout, b)) =>
            {
                // In MIPS16e, a leaf function often immediately follows `jrc $ra` or `jr $ra` + delay slot + nop (`0x6500`)
                // Skip literal pools, zero padding, and nops before proposing a new function start.
                let mut next_idx = idx + 1;
                if row.mnemonic == "jr" && next_idx < rows.len() {
                    next_idx += 1; // skip delay slot
                }
                while next_idx < rows.len()
                    && (matches!(rows[next_idx].mnemonic.as_str(), "nop")
                        || (rows[next_idx].mnemonic == "move"
                            && rows[next_idx].operands.contains("$zero")))
                {
                    next_idx += 1;
                }
                if let Some(cand) = rows.get(next_idx)
                    && is_exec_addr(layout, cand.address, 2)
                    && !cond_targets.contains(&cand.address)
                    && !matches!(
                        cand.mnemonic.as_str(),
                        ".byte" | "mips16" | "i8" | "rr" | "jr" | "jrc" | "nop"
                    )
                    && let Some(bytes) = payload
                    && let Some(sec) = layout.section(cand.address)
                {
                    let rel = (cand.address - sec.address) as usize;
                    let sb = sec.bytes(bytes);
                    let w0 = read32_endian(sb, rel, layout.endian).unwrap_or(0);
                    let looks_like_va_pool = w0 != 0
                        && layout.sections.iter().any(|s| {
                            u64::from(w0) >= s.address
                                && u64::from(w0) < s.address.saturating_add(s.size)
                        });
                    if w0 != 0 && !looks_like_va_pool {
                        found.insert((cand.address, "MIPS16e post-return function"));
                    }
                }
            }
            _ => {}
        }
    }
    found.into_iter().collect()
}

fn xtensa_reg(op: &str) -> Option<usize> {
    op.trim()
        .strip_prefix('a')?
        .parse::<usize>()
        .ok()
        .filter(|&n| n < 16)
}

fn mips_dynamic_gp(layout: &Layout, payload: &[u8]) -> Option<u64> {
    if !payload.starts_with(b"\x7fELF") || layout.bits != 32 || payload.len() < 52 {
        return None;
    }
    let phoff = read32_endian(payload, 28, layout.endian)? as usize;
    let phentsize = read16_endian(payload, 42, layout.endian)? as usize;
    let phnum = read16_endian(payload, 44, layout.endian)? as usize;
    if phentsize < 32 || phnum > 128 {
        return None;
    }
    for i in 0..phnum {
        let base = phoff.checked_add(i * phentsize)?;
        if read32_endian(payload, base, layout.endian) == Some(2) {
            let off = read32_endian(payload, base + 4, layout.endian)? as usize;
            let fsz = read32_endian(payload, base + 16, layout.endian)? as usize;
            let slice = payload.get(off..off.checked_add(fsz)?)?;
            for chunk in slice.as_chunks::<8>().0 {
                let tag = read32_endian(chunk, 0, layout.endian).unwrap_or(0);
                let val = read32_endian(chunk, 4, layout.endian).unwrap_or(0);
                if tag == 0 {
                    break;
                }
                if tag == 3 && val != 0 {
                    // MIPS O32 PIC `$gp = DT_PLTGOT + 0x7ff0`
                    return Some(u64::from(val).wrapping_add(0x7ff0));
                }
            }
        }
    }
    None
}

fn xtensa_data_pointers(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
    cond_targets: &BTreeSet<u64>,
    literal_pool_addrs: &BTreeSet<u64>,
    switch_targets: &mut BTreeSet<u64>,
    found: &mut BTreeSet<(u64, &'static str)>,
) {
    const NOPS: &[&str] = &["nop", "nop.n"];
    let mut jump_targets = BTreeSet::new();
    for r in rows {
        if r.flow == Flow::Jump
            && let Some(t) = r.target
        {
            jump_targets.insert(t);
        }
    }
    for sec in &layout.sections {
        if sec.executable || sec.backed_size() < 4 {
            continue;
        }
        if sec.name.starts_with(".debug")
            || sec.name.starts_with(".strtab")
            || sec.name.starts_with(".symtab")
            || sec.name.starts_with(".shstrtab")
            || sec.name.starts_with(".comment")
            || sec.name.starts_with(".note")
            || sec.name.starts_with(".rel")
            || sec.name.starts_with(".eh_frame")
        {
            continue;
        }
        let bytes = sec.bytes(payload);
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| match layout.endian {
                Endian::Little => u32::from_le_bytes(*c),
                Endian::Big => u32::from_be_bytes(*c),
            })
            .collect();
        let mut is_switch_slot = vec![false; words.len()];
        let mut i = 0usize;
        while i < words.len() {
            let mut j = i;
            let mut min_t = u64::MAX;
            let mut max_t = 0u64;
            let mut non_entry = 0usize;
            while j < words.len() {
                let cand = u64::from(words[j]);
                if is_exec_addr(layout, cand, 1) && !literal_pool_addrs.contains(&cand) {
                    min_t = min_t.min(cand);
                    max_t = max_t.max(cand);
                    if let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address)
                        && rows[tidx].mnemonic != "entry"
                    {
                        non_entry += 1;
                    }
                    j += 1;
                } else {
                    break;
                }
            }
            if j - i >= 2 && non_entry >= 2 && max_t.saturating_sub(min_t) < 0x1000 {
                for slot in i..j {
                    is_switch_slot[slot] = true;
                    switch_targets.insert(u64::from(words[slot]));
                }
            }
            i = if j > i { j } else { i + 1 };
        }
        for (wi, &w) in words.iter().enumerate() {
            if is_switch_slot[wi] {
                continue;
            }
            let cand = u64::from(w);
            if !is_exec_addr(layout, cand, 1)
                || cond_targets.contains(&cand)
                || literal_pool_addrs.contains(&cand)
            {
                continue;
            }
            if let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address) {
                let tgt = &rows[tidx];
                if tgt.mnemonic == ".byte" {
                    continue;
                }
                let is_entry = tgt.mnemonic == "entry";
                let is_call0_pro = tgt.mnemonic == "addi"
                    && tgt.operands.starts_with("a1, a1, -")
                    && rows[tidx + 1..rows.len().min(tidx + 5)].iter().any(|r| {
                        matches!(r.mnemonic.as_str(), "s32i" | "s32i.n")
                            && r.operands.starts_with("a0, a1")
                    });
                let clean_ret = !jump_targets.contains(&cand)
                    && tidx > 0
                    && is_clean_boundary(rows, layout, tidx, NOPS)
                    && (rows[tidx - 1].flow == Flow::Return
                        || rows[tidx - 1]
                            .address
                            .saturating_add(u64::from(rows[tidx - 1].size))
                            < cand);
                if is_entry || is_call0_pro || clean_ret {
                    found.insert((cand, "ELF data-table function pointer"));
                }
            }
        }
    }
}

fn xtensa_targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    const NOPS: &[&str] = &["nop", "nop.n"];
    let mut found = BTreeSet::new();
    let mut cond_targets = BTreeSet::new();
    let mut all_targets = BTreeSet::new();
    let mut literal_pool_addrs = BTreeSet::new();
    let mut switch_targets = BTreeSet::new();

    for r in rows {
        if let Some(t) = r.target {
            all_targets.insert(t);
            if r.flow == Flow::Conditional {
                cond_targets.insert(t);
            }
        }
        if r.mnemonic == "l32r"
            && let Some(dt) = r.data_target
        {
            literal_pool_addrs.insert(dt);
        }
    }

    if let Some(bytes) = payload {
        for va in xtensa_entry_starts(layout, bytes) {
            if is_exec_addr(layout, va, 1)
                && !cond_targets.contains(&va)
                && !literal_pool_addrs.contains(&va)
                && rows
                    .binary_search_by_key(&va, |r| r.address)
                    .is_ok_and(|tidx| rows[tidx].mnemonic == "entry")
            {
                found.insert((va, "Xtensa entry prologue"));
            }
        }
        xtensa_data_pointers(
            rows,
            layout,
            bytes,
            &cond_targets,
            &literal_pool_addrs,
            &mut switch_targets,
            &mut found,
        );
    }

    let mut regs = [None::<u32>; 16];
    let mut next = None;

    for (idx, row) in rows.iter().enumerate() {
        if Some(row.address) != next {
            regs.fill(None);
        }
        next = (row.flow == Flow::Linear).then(|| row.address + u64::from(row.size));

        let ops = split_operands(&row.operands);
        if row.mnemonic == "entry"
            && row.address.is_multiple_of(4)
            && ops.first().copied() == Some("a1")
            && ops
                .get(1)
                .and_then(|s| signed_immediate(s))
                .is_some_and(|v| v >= 16)
            && is_exec_addr(layout, row.address, 4)
            && !cond_targets.contains(&row.address)
            && !literal_pool_addrs.contains(&row.address)
            && !layout
                .section(row.address)
                .is_some_and(|s| s.name.contains("vectors"))
        {
            found.insert((row.address, "Xtensa entry prologue"));
        }
        if row.mnemonic == "addi"
            && let [dst, src, imm] = ops.as_slice()
            && *dst == "a1"
            && *src == "a1"
            && signed_immediate(imm).is_some_and(|v| v < 0)
            && is_exec_addr(layout, row.address, 1)
            && !cond_targets.contains(&row.address)
            && is_clean_boundary(rows, layout, idx, NOPS)
            && rows[idx + 1..rows.len().min(idx + 5)].iter().any(|r| {
                matches!(r.mnemonic.as_str(), "s32i" | "s32i.n") && r.operands.starts_with("a0, a1")
            })
        {
            found.insert((row.address, "Xtensa call0 stack-frame prologue"));
        }
        // Recover Xtensa exception/interrupt vector stubs strictly within vector tables (first 0x500 B of IRAM/vectors)
        if row.address.is_multiple_of(0x40)
            && !literal_pool_addrs.contains(&row.address)
            && !cond_targets.contains(&row.address)
            && !all_targets.contains(&row.address)
            && row.mnemonic != ".byte"
            && layout
                .section(row.address)
                .is_some_and(|s| s.name.contains("vectors") || row.address < s.address + 0x500)
            && matches!(
                row.mnemonic.as_str(),
                "wsr" | "rsr" | "xsr" | "j" | "addi" | "s32i" | "s32e" | "movi" | "l32r" | "entry"
            )
            && is_exec_addr(layout, row.address, 4)
        {
            found.insert((row.address, "Xtensa vector/aligned stub"));
        }
        // Recover clean post-return leaf/wrapper functions not targeted by any branch/jump/switch
        if idx > 0
            && row.address.is_multiple_of(4)
            && !literal_pool_addrs.contains(&row.address)
            && !all_targets.contains(&row.address)
            && !switch_targets.contains(&row.address)
            && row.mnemonic != ".byte"
            && is_exec_addr(layout, row.address, 4)
            && matches!(
                row.mnemonic.as_str(),
                "entry"
                    | "addi"
                    | "movi.n"
                    | "movi"
                    | "l32r"
                    | "rsr"
                    | "wsr"
                    | "xsr"
                    | "memw"
                    | "mov.n"
                    | "l32i"
                    | "l32i.n"
                    | "l8ui"
                    | "l16ui"
                    | "s32i"
                    | "s32i.n"
                    | "call0"
                    | "call4"
                    | "call8"
                    | "call12"
                    | "j"
                    | "ret.n"
                    | "retw.n"
                    | "beqz"
                    | "bnez"
                    | "beqi"
                    | "bnei"
                    | "extui"
            )
            && is_clean_boundary_strict(rows, idx, NOPS)
            && rows[idx..rows.len().min(idx + 32)]
                .iter()
                .all(|r| r.mnemonic != ".byte")
        {
            let mut p = idx;
            while p > 0 && NOPS.contains(&rows[p - 1].mnemonic.as_str()) {
                p -= 1;
            }
            if p > 0 && rows[p - 1].flow == Flow::Return {
                found.insert((row.address, "Xtensa post-return function"));
            }
        }

        match (row.mnemonic.as_str(), ops.as_slice()) {
            ("l32r", [dst, _]) if let Some(d_idx) = xtensa_reg(dst) => {
                if let Some(bytes) = payload
                    && let Some(dt) = row.data_target
                    && let Some(val) = read_u32_at_va(layout, bytes, dt)
                {
                    regs[d_idx] = Some(val);
                    let cand = u64::from(val);
                    if is_exec_addr(layout, cand, 1)
                        && !cond_targets.contains(&cand)
                        && !literal_pool_addrs.contains(&cand)
                        && let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address)
                        && rows[tidx].mnemonic != ".byte"
                        && (rows[tidx].mnemonic == "entry"
                            || is_clean_boundary(rows, layout, tidx, NOPS))
                    {
                        found.insert((cand, "Xtensa l32r literal-pool function pointer"));
                    }
                } else {
                    regs[d_idx] = None;
                }
            }
            ("mov.n", [dst, src]) => {
                if let (Some(d), Some(s)) = (xtensa_reg(dst), xtensa_reg(src)) {
                    regs[d] = regs[s];
                }
            }
            ("callx0" | "callx4" | "callx8" | "callx12" | "jx", [target_reg]) => {
                if let Some(s) = xtensa_reg(target_reg)
                    && let Some(val) = regs[s]
                {
                    let cand = u64::from(val);
                    if is_exec_addr(layout, cand, 1)
                        && !literal_pool_addrs.contains(&cand)
                        && let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address)
                        && rows[tidx].mnemonic != ".byte"
                        && (rows[tidx].mnemonic == "entry"
                            || is_clean_boundary(rows, layout, tidx, NOPS))
                    {
                        found.insert((cand, "Xtensa indirect l32r call target"));
                    }
                }
                regs.fill(None);
            }
            _ => {}
        }
    }
    found.into_iter().collect()
}

fn riscv_reg(op: &str) -> Option<usize> {
    match op.trim() {
        "zero" | "x0" => Some(0),
        "ra" | "x1" => Some(1),
        "sp" | "x2" => Some(2),
        "gp" | "x3" => Some(3),
        "tp" | "x4" => Some(4),
        "t0" => Some(5),
        "t1" => Some(6),
        "t2" => Some(7),
        "s0" | "fp" => Some(8),
        "s1" => Some(9),
        "a0" => Some(10),
        "a1" => Some(11),
        "a2" => Some(12),
        "a3" => Some(13),
        "a4" => Some(14),
        "a5" => Some(15),
        "a6" => Some(16),
        "a7" => Some(17),
        "s2" => Some(18),
        "s3" => Some(19),
        "s4" => Some(20),
        "s5" => Some(21),
        "s6" => Some(22),
        "s7" => Some(23),
        "s8" => Some(24),
        "s9" => Some(25),
        "s10" => Some(26),
        "s11" => Some(27),
        "t3" => Some(28),
        "t4" => Some(29),
        "t5" => Some(30),
        "t6" => Some(31),
        _ => None,
    }
}

fn is_riscv_stack_prologue(rows: &[Instruction], idx: usize) -> bool {
    const NOPS: &[&str] = &["nop", "c.nop"];
    let row = &rows[idx];
    let ops = split_operands(&row.operands);
    let is_sp_alloc = match (row.mnemonic.as_str(), ops.as_slice()) {
        ("addi" | "c.addi", [rd, rs1, imm]) => {
            rd.trim() == "sp" && rs1.trim() == "sp" && signed_immediate(imm).is_some_and(|v| v < 0)
        }
        ("c.addi" | "c.addi16sp", [rd, imm]) => {
            rd.trim() == "sp" && signed_immediate(imm).is_some_and(|v| v < 0)
        }
        ("c.addi16sp", [_, rs1, imm]) => {
            rs1.trim() == "sp" && signed_immediate(imm).is_some_and(|v| v < 0)
        }
        ("c.addi16sp", [imm]) => signed_immediate(imm).is_some_and(|v| v < 0),
        _ => false,
    };
    if !is_sp_alloc {
        return false;
    }
    let window = &rows[idx + 1..rows.len().min(idx + 16)];
    let has_ra_save = window.iter().any(|r| {
        matches!(r.mnemonic.as_str(), "sw" | "sd" | "c.swsp" | "c.sdsp")
            && r.operands.contains("ra")
    });
    if has_ra_save {
        return true;
    }
    // Leaf functions or interrupt wrappers that save s0..s3 on a clean post-return boundary
    idx > 0
        && rows[idx - 1].flow == Flow::Return
        && is_clean_boundary_strict(rows, idx, NOPS)
        && window.iter().take(4).any(|r| {
            matches!(r.mnemonic.as_str(), "sw" | "sd" | "c.swsp" | "c.sdsp")
                && (r.operands.contains("s0") || r.operands.contains("s1"))
        })
}

fn is_clean_boundary_strict(rows: &[Instruction], idx: usize, nops: &[&str]) -> bool {
    if idx == 0 {
        return true;
    }
    let mut probe = idx;
    let mut skipped = 0usize;
    while probe > 0 && skipped < 16 && nops.contains(&rows[probe - 1].mnemonic.as_str()) {
        probe -= 1;
        skipped += 1;
    }
    if probe == 0 {
        return true;
    }
    let prev = &rows[probe - 1];
    prev.address.saturating_add(u64::from(prev.size)) < rows[probe].address
        || prev.flow == Flow::Return
}

fn riscv_data_pointers(
    rows: &[Instruction],
    layout: &Layout,
    payload: &[u8],
    cond_targets: &BTreeSet<u64>,
    indirect_jump_sites: &BTreeSet<u64>,
    switch_targets: &mut BTreeSet<u64>,
    found: &mut BTreeSet<(u64, &'static str)>,
) {
    const NOPS: &[&str] = &["nop", "c.nop"];
    for sec in &layout.sections {
        if sec.executable || sec.backed_size() < 4 {
            continue;
        }
        if sec.name.starts_with(".debug")
            || sec.name.starts_with(".strtab")
            || sec.name.starts_with(".symtab")
            || sec.name.starts_with(".shstrtab")
            || sec.name.starts_with(".comment")
            || sec.name.starts_with(".note")
            || sec.name.starts_with(".rel")
            || sec.name.starts_with(".eh_frame")
        {
            continue;
        }
        let bytes = sec.bytes(payload);
        let words: Vec<u32> = bytes
            .as_chunks::<4>()
            .0
            .iter()
            .map(|c| match layout.endian {
                Endian::Little => u32::from_le_bytes(*c),
                Endian::Big => u32::from_be_bytes(*c),
            })
            .collect();
        let mut is_switch_slot = vec![false; words.len()];
        let mut i = 0usize;
        while i < words.len() {
            let mut j = i;
            let mut min_t = u64::MAX;
            let mut max_t = 0u64;
            let mut no_pro = 0usize;
            while j < words.len() {
                let cand = u64::from(words[j]);
                if is_exec_addr(layout, cand, 2)
                    && rows.binary_search_by_key(&cand, |r| r.address).is_ok()
                {
                    min_t = min_t.min(cand);
                    max_t = max_t.max(cand);
                    if let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address)
                        && !is_riscv_stack_prologue(rows, tidx)
                    {
                        no_pro += 1;
                    }
                    j += 1;
                } else {
                    break;
                }
            }
            if j - i >= 2 && no_pro >= 2 && max_t.saturating_sub(min_t) < 0x1000 {
                for slot in i..j {
                    is_switch_slot[slot] = true;
                    switch_targets.insert(u64::from(words[slot]));
                }
            }
            i = if j > i { j } else { i + 1 };
        }
        for (wi, &w) in words.iter().enumerate() {
            if is_switch_slot[wi] {
                continue;
            }
            let cand = u64::from(w);
            if !is_exec_addr(layout, cand, 2) || cond_targets.contains(&cand) {
                continue;
            }
            if let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address) {
                if rows[tidx].mnemonic == ".byte" {
                    continue;
                }
                if is_riscv_stack_prologue(rows, tidx) {
                    found.insert((cand, "ELF data-table function pointer"));
                    continue;
                }
                if tidx > 0 && indirect_jump_sites.contains(&rows[tidx - 1].address) {
                    continue;
                }
                if is_clean_boundary_strict(rows, tidx, NOPS) {
                    found.insert((cand, "ELF data-table function pointer"));
                }
            }
        }
    }
}

fn riscv_targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    const NOPS: &[&str] = &["nop", "c.nop"];
    let mut found = BTreeSet::new();
    let mut cond_targets = BTreeSet::new();
    let mut all_targets = BTreeSet::new();
    let mut indirect_jump_sites = BTreeSet::new();
    let mut switch_targets = BTreeSet::new();
    for r in rows {
        if r.flow == Flow::Jump && r.target.is_none() {
            indirect_jump_sites.insert(r.address);
        }
        if let Some(t) = r.target {
            all_targets.insert(t);
            if r.flow == Flow::Conditional {
                cond_targets.insert(t);
            }
        }
    }

    if let Some(bytes) = payload {
        riscv_data_pointers(
            rows,
            layout,
            bytes,
            &cond_targets,
            &indirect_jump_sites,
            &mut switch_targets,
            &mut found,
        );
    }

    let mut gp_value: Option<u64> = None;
    let mut regs = [None::<u64>; 32];
    let mut next = None;
    let mut cur_sec_base: u64 = u64::MAX;
    let mut enclosing_max_tgt: u64 = 0;

    for (idx, row) in rows.iter().enumerate() {
        let sec_base = layout.section(row.address).map_or(u64::MAX, |s| s.address);
        if sec_base != cur_sec_base {
            cur_sec_base = sec_base;
            enclosing_max_tgt = 0;
        }
        if Some(row.address) != next || all_targets.contains(&row.address) {
            regs.fill(None);
        }
        regs[0] = Some(0);
        if gp_value.is_some() {
            regs[3] = gp_value;
        }
        next = (row.flow == Flow::Linear).then(|| row.address + u64::from(row.size));

        if is_exec_addr(layout, row.address, 2)
            && !cond_targets.contains(&row.address)
            && is_clean_boundary(rows, layout, idx, NOPS)
            && is_riscv_stack_prologue(rows, idx)
        {
            found.insert((row.address, "RISC-V stack-frame prologue"));
        }

        // Recover leaf/tail-wrapper functions cleanly following `ret` or a tail-call jump (`j`/`jr tX`)
        // strictly outside any enclosing forward branch/jump span (`row.address > enclosing_max_tgt`).
        if idx > 0
            && row.address > enclosing_max_tgt
            && is_exec_addr(layout, row.address, 2)
            && !all_targets.contains(&row.address)
            && !switch_targets.contains(&row.address)
            && row.mnemonic != ".byte"
            && matches!(
                row.mnemonic.as_str(),
                "ret"
                    | "j"
                    | "c.j"
                    | "mv"
                    | "c.mv"
                    | "li"
                    | "c.li"
                    | "lui"
                    | "c.lui"
                    | "auipc"
                    | "addi"
                    | "c.addi"
                    | "c.addi16sp"
                    | "c.addi4spn"
                    | "lw"
                    | "c.lw"
                    | "lb"
                    | "lbu"
                    | "lh"
                    | "lhu"
                    | "beqz"
                    | "bnez"
                    | "beq"
                    | "bne"
                    | "blt"
                    | "bge"
                    | "bltu"
                    | "bgeu"
            )
        {
            let mut p = idx;
            while p > 0 && NOPS.contains(&rows[p - 1].mnemonic.as_str()) {
                p -= 1;
            }
            if p > 0 {
                let prev = &rows[p - 1];
                let same_sec = layout.section(prev.address).map(|s| s.address) == Some(sec_base);
                let prev_is_ret_or_ind_tail = prev.flow == Flow::Return
                    || (prev.flow == Flow::Jump
                        && ((prev.mnemonic == "jalr" && prev.operands.starts_with("zero,"))
                            || (matches!(prev.mnemonic.as_str(), "jr" | "c.jr")
                                && prev.operands.starts_with('t'))));
                let prev_is_uncond_jump =
                    prev.flow == Flow::Jump && prev.target.is_some_and(|t| t != row.address);
                let prev_ok = if matches!(row.mnemonic.as_str(), "mv" | "c.mv") {
                    prev_is_ret_or_ind_tail
                } else {
                    prev_is_ret_or_ind_tail || prev_is_uncond_jump
                };
                let start_ok = if matches!(row.mnemonic.as_str(), "j" | "c.j") {
                    row.target.is_some_and(|t| {
                        t.abs_diff(row.address) >= 0x200
                            || rows
                                .binary_search_by_key(&t, |r| r.address)
                                .is_ok_and(|tidx| is_riscv_stack_prologue(rows, tidx))
                    })
                } else {
                    true
                };
                if same_sec
                    && prev_ok
                    && start_ok
                    && rows[idx..rows.len().min(idx + 16)]
                        .iter()
                        .any(|r| matches!(r.flow, Flow::Return | Flow::Jump | Flow::Call))
                {
                    found.insert((row.address, "RISC-V post-return/tail function"));
                }
            }
        }

        if matches!(row.flow, Flow::Conditional | Flow::Jump)
            && let Some(t) = row.target
            && t > row.address
            && t < row.address.saturating_add(0x1000)
        {
            enclosing_max_tgt = enclosing_max_tgt.max(t);
        }

        // Tail-call jumps (`j`/`c.j`/`jal zero, ...`) outside current function
        if row.flow == Flow::Jump
            && matches!(row.mnemonic.as_str(), "j" | "c.j" | "jal")
            && let Some(tgt) = row.target
            && tgt != row.address
            && !cond_targets.contains(&tgt)
            && is_exec_addr(layout, tgt, 2)
            && let Ok(tidx) = rows.binary_search_by_key(&tgt, |r| r.address)
            && rows[tidx].mnemonic != ".byte"
        {
            let has_between_ret = if tgt < row.address {
                rows[tidx..idx].iter().any(|r| r.flow == Flow::Return)
            } else {
                rows[idx + 1..tidx].iter().any(|r| r.flow == Flow::Return)
            };
            let after_epilogue = idx > 0
                && rows[idx.saturating_sub(4)..idx].iter().any(|r| {
                    matches!(
                        r.mnemonic.as_str(),
                        "lw" | "ld" | "c.lwsp" | "c.ldsp" | "c.addi16sp" | "addi" | "c.addi"
                    ) && (r.operands.contains("ra") || r.operands.starts_with("sp"))
                });
            if is_riscv_stack_prologue(rows, tidx)
                || (has_between_ret && after_epilogue && is_clean_boundary_strict(rows, tidx, NOPS))
            {
                found.insert((tgt, "RISC-V tail call target"));
            }
        }

        let ops = split_operands(&row.operands);
        match (row.mnemonic.as_str(), ops.as_slice()) {
            ("auipc", [rd, imm]) => {
                if let (Some(rd_idx), Some(v)) = (riscv_reg(rd), signed_immediate(imm)) {
                    let off = i64::from(((v as u32) << 12) as i32);
                    let val = row.address.wrapping_add_signed(off);
                    regs[rd_idx] = Some(val);
                }
            }
            ("lui", [rd, imm]) => {
                if let (Some(rd_idx), Some(v)) = (riscv_reg(rd), signed_immediate(imm)) {
                    let val = i64::from(((v as u32) << 12) as i32) as u64;
                    regs[rd_idx] = Some(val);
                }
            }
            ("c.lui", [rd, imm]) => {
                if let (Some(rd_idx), Some(v)) = (riscv_reg(rd), signed_immediate(imm)) {
                    let val = if (v & 0xFFF) == 0 && v != 0 {
                        v as u64
                    } else {
                        i64::from(((v as u32) << 12) as i32) as u64
                    };
                    regs[rd_idx] = Some(val);
                }
            }
            ("mv" | "c.mv", [rd, rs]) => {
                if let (Some(rd_idx), Some(rs_idx)) = (riscv_reg(rd), riscv_reg(rs)) {
                    regs[rd_idx] = regs[rs_idx];
                }
            }
            ("addi" | "c.addi", [rd, rs1, imm]) => {
                if let (Some(rd_idx), Some(rs_idx), Some(v)) =
                    (riscv_reg(rd), riscv_reg(rs1), signed_immediate(imm))
                    && let Some(base) = regs[rs_idx]
                {
                    let val = base.wrapping_add_signed(v);
                    regs[rd_idx] = Some(val);
                    if rd_idx == 3 && rs_idx == 3 && gp_value.is_none() {
                        gp_value = Some(val);
                    }
                    if is_exec_addr(layout, val, 2)
                        && !cond_targets.contains(&val)
                        && let Ok(tidx) = rows.binary_search_by_key(&val, |r| r.address)
                        && (is_riscv_stack_prologue(rows, tidx)
                            || is_clean_boundary_strict(rows, tidx, NOPS))
                    {
                        found.insert((val, "RISC-V auipc+addi function pointer"));
                    }
                }
            }
            ("jalr", [rd, mem]) => {
                if let Some((off_str, rs_str)) = mem.split_once('(')
                    && let (Some(rs_idx), Some(off)) = (
                        riscv_reg(rs_str.trim_end_matches(')')),
                        signed_immediate(off_str),
                    )
                    && let Some(base) = regs[rs_idx]
                {
                    let target = base.wrapping_add_signed(off) & !1;
                    if is_exec_addr(layout, target, 2)
                        && rows.binary_search_by_key(&target, |r| r.address).is_ok()
                    {
                        let kind = if riscv_reg(rd) == Some(0) {
                            "RISC-V auipc+jalr tail call"
                        } else {
                            "RISC-V auipc+jalr call target"
                        };
                        found.insert((target, kind));
                    }
                }
                regs.fill(None);
            }
            ("lw" | "ld", [rd, mem]) => {
                if let Some(rd_idx) = riscv_reg(rd)
                    && let Some((off_str, rs_str)) = mem.split_once('(')
                    && let (Some(rs_idx), Some(off)) = (
                        riscv_reg(rs_str.trim_end_matches(')')),
                        signed_immediate(off_str),
                    )
                    && rs_idx == 3
                    && let Some(gp) = gp_value
                    && let Some(bytes) = payload
                    && let Some(slot_va) = gp.checked_add_signed(off)
                    && let Some(word) = read_u32_at_va(layout, bytes, slot_va)
                {
                    let cand = u64::from(word);
                    regs[rd_idx] = Some(cand);
                    if is_exec_addr(layout, cand, 2)
                        && rows.binary_search_by_key(&cand, |r| r.address).is_ok()
                    {
                        found.insert((cand, "RISC-V gp-relative function pointer"));
                    }
                }
            }
            _ => {}
        }
    }
    found.into_iter().collect()
}

fn arm_pic_targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    let mut found = BTreeSet::new();
    let Some(bytes) = payload else {
        return Vec::new();
    };
    let endian = layout.endian;
    let read32 = |va: u64| -> Option<u32> {
        let sec = layout.section(va)?;
        let rel = usize::try_from(va.checked_sub(sec.address)?).ok()?;
        let raw: [u8; 4] = sec.bytes(bytes).get(rel..rel + 4)?.try_into().ok()?;
        Some(match endian {
            Endian::Little => u32::from_le_bytes(raw),
            Endian::Big => u32::from_be_bytes(raw),
        })
    };

    let mut cond_targets = BTreeSet::new();
    for r in rows {
        if r.flow == Flow::Conditional
            && let Some(t) = r.target
        {
            cond_targets.insert(t & !1);
        }
    }
    // In sstrip'd ARM ELFs (`LOAD 1` or `.rodata`), scan 4-byte words for ARM/Thumb function pointers
    for sec in &layout.sections {
        if sec.executable || sec.backed_size() < 4 {
            continue;
        }
        if !(sec.name.starts_with("LOAD")
            || sec.name.starts_with(".rodata")
            || sec.name.starts_with(".data"))
        {
            continue;
        }
        for chunk in sec.bytes(bytes).as_chunks::<4>().0 {
            let w = match endian {
                Endian::Little => u32::from_le_bytes(*chunk),
                Endian::Big => u32::from_be_bytes(*chunk),
            };
            let raw = u64::from(w);
            let cand = raw & !1;
            let is_thumb_ptr = layout.architecture_at(cand) == Architecture::Thumb;
            if cand != 0
                && (!is_thumb_ptr || (raw & 1) == 1)
                && !cond_targets.contains(&cand)
                && is_exec_addr(layout, cand, 2)
                && let Ok(tidx) = rows.binary_search_by_key(&cand, |r| r.address)
            {
                let rm = rows[tidx].mnemonic.trim_end_matches(".w");
                let is_pro =
                    matches!(rm, "push" | "stmdb" | "stmfd") && rows[tidx].operands.contains("lr");
                let strict_prev_end = tidx == 0
                    || rows[tidx - 1].address + u64::from(rows[tidx - 1].size)
                        != rows[tidx].address
                    || rows[tidx - 1].flow == Flow::Return
                    || matches!(
                        rows[tidx - 1].mnemonic.as_str(),
                        "nop" | "nop.n" | "nop.w" | "udf" | "bkpt"
                    );
                let short_switch_arm = !is_pro
                    && (0..3).any(|off| {
                        rows.get(tidx + off).is_some_and(|r| {
                            r.flow == Flow::Jump
                                && r.target.is_some_and(|t| t.abs_diff(cand) < 0x2000)
                        })
                    })
                    && !(0..3).any(|off| {
                        rows.get(tidx + off)
                            .is_some_and(|r| matches!(r.flow, Flow::Return | Flow::Call))
                    });
                if is_pro || (strict_prev_end && !short_switch_arm) {
                    found.insert((cand, "ARM/Thumb data-table function pointer"));
                }
            }
        }
    }

    let mut regs = [None::<u64>; 16];
    let mut next = None;
    for row in rows {
        if Some(row.address) != next {
            regs.fill(None);
        }
        next = (row.flow == Flow::Linear).then(|| row.address + u64::from(row.size));
        let m = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let ops = split_operands(&row.operands);
        match (m, ops.as_slice()) {
            ("ldr", [dst, _]) if let Some(dt) = row.data_target => {
                if let Some(idx) = zeus_core::arch::arm32_register(dst)
                    .strip_prefix('r')
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n < 16)
                    && let Some(w) = read32(dt)
                {
                    regs[idx] = Some(u64::from(w));
                }
            }
            ("add" | "adds", [dst, src]) | ("add" | "adds", [dst, src, "pc"]) => {
                if let Some(idx) = zeus_core::arch::arm32_register(dst)
                    .strip_prefix('r')
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n < 16)
                    && (*src == "pc" || ops.last() == Some(&"pc"))
                    && let Some(off) = regs[idx]
                {
                    let pc_val = row.address
                        + if layout.architecture_at(row.address) == Architecture::Thumb {
                            4
                        } else {
                            8
                        };
                    let target = pc_val.wrapping_add(off) & !1;
                    regs[idx] = Some(target);
                    if is_exec_addr(layout, target, 2)
                        && rows.binary_search_by_key(&target, |r| r.address).is_ok()
                    {
                        found.insert((target, "ARM PIC pc-relative callback/target"));
                    }
                }
            }
            ("blx", [target_reg]) => {
                if let Some(idx) = zeus_core::arch::arm32_register(target_reg)
                    .strip_prefix('r')
                    .and_then(|s| s.parse::<usize>().ok())
                    .filter(|&n| n < 16)
                    && let Some(val) = regs[idx]
                {
                    let target = val & !1;
                    let is_thumb_tgt = layout.architecture_at(target) == Architecture::Thumb;
                    if (!is_thumb_tgt || (val & 1) == 1)
                        && is_exec_addr(layout, target, 2)
                        && let Ok(tidx) = rows.binary_search_by_key(&target, |r| r.address)
                    {
                        let rm = rows[tidx].mnemonic.trim_end_matches(".w");
                        let is_pro = matches!(rm, "push" | "stmdb" | "stmfd")
                            && rows[tidx].operands.contains("lr");
                        if is_pro || is_clean_boundary(rows, layout, tidx, &["nop"]) {
                            found.insert((target, "ARM PIC indirect call target"));
                        }
                    }
                }
            }
            _ => {}
        }
    }
    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use crate::Analysis;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Endian, Layout, Section};

    #[test]
    fn recovers_stripped_mips_xtensa_and_riscv_prologues_and_indirect_calls() {
        // 1. MIPS32 LE: fn0 at 0x400000 (`lui $gp, 0x41; jr $ra; nop`), fn1 at 0x40000c (`addiu $sp, $sp, -16; sw $ra, 12($sp); jr $ra; nop`)
        let mut mips = Vec::new();
        for w in [
            0x3c1c_0041_u32, // lui $gp, 0x41
            0x03e0_0008_u32, // jr $ra
            0x0000_0000_u32, // nop
            0x27bd_fff0_u32, // addiu $sp, $sp, -16
            0xafbf_000c_u32, // sw $ra, 12($sp)
            0x03e0_0008_u32, // jr $ra
            0x0000_0000_u32, // nop
        ] {
            mips.extend_from_slice(&w.to_le_bytes());
        }
        let mut m_layout = Layout::new("ELF", Architecture::Mips32, Endian::Little, 32);
        m_layout.slice = 0..mips.len();
        m_layout.entry = Some(0x400000);
        m_layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x400000,
            size: mips.len() as u64,
            offset: 0,
            file_size: mips.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let m_analysis = Analysis::with_layout(Arc::from(mips), m_layout, &mut |_| {});
        assert!(m_analysis.functions.iter().any(|f| f.start == 0x40000c));

        // 2. Xtensa: fn0 at 0x400D0000 (`entry a1, 32; retw.n; pad`), fn1 at 0x400D0008 (`entry a1, 32; retw.n`)
        let xt = vec![
            0x36, 0x41, 0x00, 0x1d, 0xf0, 0x00, 0x00, 0x00, // fn0 + pad to 8
            0x36, 0x41, 0x00, 0x1d, 0xf0, 0x00, 0x00, 0x00, // fn1
        ];
        let mut x_layout = Layout::new("ELF", Architecture::Xtensa, Endian::Little, 32);
        x_layout.slice = 0..xt.len();
        x_layout.entry = Some(0x400D_0000);
        x_layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x400D_0000,
            size: xt.len() as u64,
            offset: 0,
            file_size: xt.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let x_analysis = Analysis::with_layout(Arc::from(xt), x_layout, &mut |_| {});
        assert!(x_analysis.functions.iter().any(|f| f.start == 0x400D_0008));

        // 3. RISC-V RV32IMC: fn0 (`ret`), fn1 at +4 (`addi sp, sp, -16; sw ra, 12(sp); ret`)
        let mut rv = Vec::new();
        for w in [
            0x0000_8067_u32, // ret
            0xff01_0113_u32, // addi sp, sp, -16
            0x0011_2623_u32, // sw ra, 12(sp)
            0x0000_8067_u32, // ret
        ] {
            rv.extend_from_slice(&w.to_le_bytes());
        }
        let mut r_layout = Layout::new("ELF", Architecture::RiscV32, Endian::Little, 32);
        r_layout.slice = 0..rv.len();
        r_layout.entry = Some(0x10000);
        r_layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: 0x10000,
            size: rv.len() as u64,
            offset: 0,
            file_size: rv.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let r_analysis = Analysis::with_layout(Arc::from(rv), r_layout, &mut |_| {});
        assert!(r_analysis.functions.iter().any(|f| f.start == 0x10004));
    }
}
