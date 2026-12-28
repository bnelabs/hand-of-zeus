#![forbid(unsafe_code)]

use crate::analysis::{
    EdgeKind, Function, Graph, GraphEdge, GraphNode, Reference, ReferenceKind,
    VIRTUAL_FUNCTION_SOURCE, hoisted_jump_table_base_regs, is_noreturn_symbol,
    parse_lea_reg_target, resolve_indirect_jump_targets, resolve_indirect_jump_targets_with_extra,
};
use rayon::prelude::*;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::{CompactInsn, Decoder, Flow, Instruction, x86 as arch_x86};
use zeus_core::arch::{Architecture, Endian, Layout, SymbolKind};

const COMPACT_MAX_INSTRUCTIONS: usize = 4_000_000;
const PARALLEL_COMPACT_THRESHOLD: usize = 256 * 1024;

pub(crate) type CompactDecodeOutput = (
    Vec<CompactInsn>,
    BTreeMap<u64, u64>,
    Vec<(u64, u64)>,
    Vec<String>,
);

pub(crate) fn decode_compact_sections(
    layout: &Layout,
    payload: &[u8],
    exec_sections: &[&zeus_core::arch::Section],
    total_exec_bytes: usize,
) -> CompactDecodeOutput {
    let unit = usize::from(layout.address_unit_bytes().max(1));
    let est_width = match layout.architecture {
        Architecture::Arm64 => 4,
        _ => 3,
    };
    let mut out = Vec::with_capacity((total_exec_bytes / est_width).min(COMPACT_MAX_INSTRUCTIONS));
    let mut extra_data_targets = BTreeMap::new();
    let mut adrp_refs = Vec::new();
    let mut warnings = Vec::new();

    for &section in exec_sections {
        let sec_bytes = section.bytes(payload);
        if sec_bytes.is_empty() {
            continue;
        }
        let sec_file_offset = u32::try_from(layout.slice.start + section.offset).unwrap_or(0);
        let proportional = ((COMPACT_MAX_INSTRUCTIONS as u128 * sec_bytes.len() as u128)
            / total_exec_bytes.max(1) as u128) as usize;
        let section_cap = out
            .len()
            .saturating_add(proportional.clamp(4_096, COMPACT_MAX_INSTRUCTIONS))
            .min(COMPACT_MAX_INSTRUCTIONS);
        let sec_start_idx = out.len();

        let complete = if sec_bytes.len() >= PARALLEL_COMPACT_THRESHOLD {
            decode_section_parallel(
                layout,
                section,
                sec_bytes,
                sec_file_offset,
                unit,
                section_cap.saturating_sub(sec_start_idx),
                &mut out,
                &mut extra_data_targets,
                &mut adrp_refs,
            )
        } else if let Ok(mut dec) = Decoder::for_layout(layout, layout.architecture) {
            dec.decode_compact_section(
                sec_bytes,
                section.address,
                sec_file_offset,
                section_cap,
                &mut out,
                &mut extra_data_targets,
                &mut adrp_refs,
            )
        } else {
            false
        };

        if !complete {
            warnings.push(format!(
                "Instruction decoding stopped in {}. The file and its bytes are still available.",
                section.name
            ));
        }
    }

    if !out.is_sorted_by_key(|c| c.address) {
        out.sort_unstable_by_key(|c| c.address);
    }
    if out.windows(2).any(|w| w[0].address == w[1].address) {
        out.dedup_by_key(|c| c.address);
    }
    if out.capacity() > out.len() + out.len() / 8 {
        out.shrink_to_fit();
    }

    (out, extra_data_targets, adrp_refs, warnings)
}

#[allow(clippy::too_many_arguments)]
fn decode_section_parallel(
    layout: &Layout,
    section: &zeus_core::arch::Section,
    sec_bytes: &[u8],
    sec_file_offset: u32,
    unit: usize,
    section_budget: usize,
    out: &mut Vec<CompactInsn>,
    extra_data_targets: &mut BTreeMap<u64, u64>,
    adrp_refs: &mut Vec<(u64, u64)>,
) -> bool {
    let ranges: Vec<(usize, usize)> = if matches!(
        layout.architecture,
        Architecture::X86 | Architecture::X86_64
    ) {
        let starts = layout
            .function_starts
            .iter()
            .copied()
            .chain(layout.entry)
            .chain(layout.symbols.iter().filter_map(|s| {
                (s.kind == SymbolKind::Function)
                    .then_some(s.address)
                    .flatten()
            }));
        let ends: BTreeSet<usize> = starts
            .filter(|&addr| layout.contains_file_address(section, addr))
            .map(|addr| (addr - section.address) as usize * unit)
            .filter(|&off| off > 0 && off < sec_bytes.len())
            .chain(std::iter::once(sec_bytes.len()))
            .collect();
        let mut grouped = Vec::new();
        let mut chunk_start = 0usize;
        for end in ends {
            if end - chunk_start >= 64 * 1024 {
                grouped.push((chunk_start, end));
                chunk_start = end;
            }
        }
        if chunk_start < sec_bytes.len() {
            grouped.push((chunk_start, sec_bytes.len()));
        }
        grouped
    } else {
        let chunk_len = 128 * 1024usize;
        (0..sec_bytes.len())
            .step_by(chunk_len)
            .map(|start| (start, (start + chunk_len).min(sec_bytes.len())))
            .collect()
    };

    let chunks: Vec<_> = ranges
        .par_iter()
        .map(|&(start, end)| {
            let mut local = Vec::new();
            let mut local_extra = BTreeMap::new();
            let mut local_adrp = Vec::new();
            let seg = &sec_bytes[start..end];
            let addr = section.address + (start / unit) as u64;
            let foff = sec_file_offset.saturating_add(start as u32);
            let ok = Decoder::for_layout(layout, layout.architecture)
                .map(|mut dec| {
                    dec.decode_compact_section(
                        seg,
                        addr,
                        foff,
                        section_budget.max(1),
                        &mut local,
                        &mut local_extra,
                        &mut local_adrp,
                    )
                })
                .unwrap_or(false);
            (ok, local, local_extra, local_adrp)
        })
        .collect();

    let mut all_ok = true;
    let mut added = 0usize;
    for (ok, local, local_extra, local_adrp) in chunks {
        if added >= section_budget {
            all_ok = false;
            break;
        }
        let room = section_budget - added;
        if local.len() > room {
            let max_addr = local[room].address;
            out.extend(local.into_iter().take(room));
            extra_data_targets.extend(local_extra.into_iter().filter(|&(a, _)| a < max_addr));
            adrp_refs.extend(local_adrp.into_iter().filter(|&(a, _)| a < max_addr));
            all_ok = false;
            break;
        }
        added += local.len();
        out.extend(local);
        extra_data_targets.extend(local_extra);
        adrp_refs.extend(local_adrp);
        all_ok &= ok;
    }
    all_ok
}

fn format_data_override_insn(
    bytes: &[u8],
    layout: &Layout,
    address: u64,
    width: u8,
) -> Option<Instruction> {
    let file_off = layout.file_offset(address)?;
    let slice = bytes.get(file_off..file_off.saturating_add(usize::from(width)))?;
    let big = layout.endian == Endian::Big;
    let (mnemonic, len, operands) = match (width, slice.len()) {
        (8, 8) => {
            let arr: [u8; 8] = slice.try_into().ok()?;
            let val = if big {
                u64::from_be_bytes(arr)
            } else {
                u64::from_le_bytes(arr)
            };
            ("dq", 8_u8, format!("0x{val:016X}"))
        }
        (4, 4..) => {
            let arr: [u8; 4] = slice[..4].try_into().ok()?;
            let val = if big {
                u32::from_be_bytes(arr)
            } else {
                u32::from_le_bytes(arr)
            };
            ("dd", 4_u8, format!("0x{val:08X}"))
        }
        (2, 2..) => {
            let arr: [u8; 2] = slice[..2].try_into().ok()?;
            let val = if big {
                u16::from_be_bytes(arr)
            } else {
                u16::from_le_bytes(arr)
            };
            ("dw", 2_u8, format!("0x{val:04X}"))
        }
        (1, 1..) => ("db", 1_u8, format!("0x{:02X}", slice[0])),
        _ => return None,
    };
    Some(Instruction {
        address,
        size: len,
        mnemonic: mnemonic.into(),
        operands,
        flow: Flow::Linear,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    })
}

fn format_invalid_compact(bytes: &[u8], c: CompactInsn, unit: usize) -> Instruction {
    let foff = c.file_offset as usize;
    let blen = (usize::from(c.size).max(1) * unit).min(bytes.len().saturating_sub(foff));
    let operands = bytes[foff..foff + blen]
        .iter()
        .map(|b| format!("0x{b:02X}"))
        .collect::<Vec<_>>()
        .join(", ");
    Instruction {
        address: c.address,
        size: c.size.max(1),
        mnemonic: ".byte".into(),
        operands,
        flow: Flow::Linear,
        target: None,
        data_target: None,
        delay_slots: 0,
        packet_flags: 0,
        sleigh: None,
        structured: None,
    }
}

pub(crate) fn decode_one_compact(
    bytes: &[u8],
    layout: &Layout,
    data_overrides: &BTreeMap<u64, u8>,
    c: CompactInsn,
    decoder: &mut Decoder,
) -> Option<Instruction> {
    if let Some(&width) = data_overrides.get(&c.address)
        && let Some(ov) = format_data_override_insn(bytes, layout, c.address, width)
    {
        return Some(ov);
    }
    let unit = usize::from(layout.address_unit_bytes().max(1));
    if c.is_invalid() {
        return Some(format_invalid_compact(bytes, c, unit));
    }
    let foff = c.file_offset as usize;
    let tail = bytes.get(foff..)?;
    if let Some(insn) = decoder.decode_one(tail, c.address) {
        Some(insn)
    } else {
        Some(format_invalid_compact(bytes, c, unit))
    }
}

pub(crate) fn decode_compact_slice(
    bytes: &[u8],
    layout: &Layout,
    data_overrides: &BTreeMap<u64, u8>,
    compact: &[CompactInsn],
) -> Vec<Instruction> {
    if compact.is_empty() {
        return Vec::new();
    }
    let unit = usize::from(layout.address_unit_bytes().max(1));
    let mut out = Vec::with_capacity(compact.len());

    // Fast path for contiguous x86/x86_64 runs without overrides or invalid markers:
    // reuses a single iced_x86::Decoder for the run.
    let is_x86 = matches!(
        layout.architecture,
        Architecture::X86 | Architecture::X86_64
    ) && layout.mode_spans.is_empty();
    if is_x86 && data_overrides.is_empty() {
        let mut i = 0usize;
        while i < compact.len() {
            if compact[i].is_invalid() {
                out.push(format_invalid_compact(bytes, compact[i], unit));
                i += 1;
                continue;
            }
            let start_i = i;
            let mut end_i = i + 1;
            while end_i < compact.len()
                && !compact[end_i].is_invalid()
                && compact[end_i - 1]
                    .address
                    .saturating_add(u64::from(compact[end_i - 1].size))
                    == compact[end_i].address
                && u64::from(compact[end_i - 1].file_offset)
                    + u64::from(compact[end_i - 1].size) * unit as u64
                    == u64::from(compact[end_i].file_offset)
            {
                end_i += 1;
            }
            let count = end_i - start_i;
            if count >= 4 {
                let fstart = compact[start_i].file_offset as usize;
                let last = compact[end_i - 1];
                let fend =
                    (last.file_offset as usize).saturating_add(usize::from(last.size) * unit);
                if let Some(seg) = bytes.get(fstart..fend) {
                    let prev_len = out.len();
                    if arch_x86::decode_slice(
                        layout.architecture,
                        seg,
                        compact[start_i].address,
                        count,
                        &mut out,
                    ) && out.len() == prev_len + count
                    {
                        i = end_i;
                        continue;
                    }
                    out.truncate(prev_len);
                }
            }
            if let Ok(mut dec) = Decoder::for_layout(layout, layout.architecture) {
                for &c in &compact[start_i..end_i] {
                    if let Some(insn) =
                        decode_one_compact(bytes, layout, data_overrides, c, &mut dec)
                    {
                        out.push(insn);
                    }
                }
            }
            i = end_i;
        }
        return out;
    }

    let mut cur_arch = layout.architecture_at(compact[0].address);
    let Ok(mut decoder) = Decoder::for_layout(layout, cur_arch) else {
        return out;
    };
    for &c in compact {
        let a = layout.architecture_at(c.address);
        if a != cur_arch
            && let Ok(d) = Decoder::for_layout(layout, a)
        {
            decoder = d;
            cur_arch = a;
        }
        if let Some(insn) = decode_one_compact(bytes, layout, data_overrides, c, &mut decoder) {
            out.push(insn);
        }
    }
    out
}

pub(crate) fn collect_references_compact(
    compact: &[CompactInsn],
    layout: &Layout,
    adrp_refs: &[(u64, u64)],
    extra_data_targets: &BTreeMap<u64, u64>,
) -> Vec<Reference> {
    let mut references = Vec::new();
    for &c in compact {
        let address = c.address;
        if let Some(to) = c.target().filter(|&to| layout.section(to).is_some()) {
            let kind = if c.flow() == Flow::Call {
                ReferenceKind::Call
            } else {
                ReferenceKind::Branch
            };
            references.push(Reference {
                from: address,
                to,
                kind,
            });
        }
        let dt = if c.has_dual_target() {
            extra_data_targets.get(&address).copied()
        } else {
            c.data_target()
        };
        if let Some(to) = dt.filter(|&to| layout.section(to).is_some()) {
            references.push(Reference {
                from: address,
                to,
                kind: ReferenceKind::Data,
            });
        }
    }
    for &(from, to) in adrp_refs {
        if layout.section(to).is_some() {
            references.push(Reference {
                from,
                to,
                kind: ReferenceKind::Data,
            });
        }
    }
    references.sort_unstable();
    references.dedup();
    references
}

pub(crate) fn discover_jump_tables_compact(
    compact: &[CompactInsn],
    layout: &Layout,
    payload: &[u8],
    bytes: &[u8],
    data_overrides: &BTreeMap<u64, u8>,
) -> Vec<Reference> {
    let mut jump_refs = Vec::new();
    for (idx, &c) in compact.iter().enumerate() {
        if c.flow() != Flow::Jump || c.target().is_some() || !c.is_indirect() {
            continue;
        }
        let Some(jmp_sec) = layout.section(c.address) else {
            continue;
        };
        let jmp_sec_end = jmp_sec.address.saturating_add(jmp_sec.file_size as u64);
        let window_start = idx.saturating_sub(48);
        let decoded_win =
            decode_compact_slice(bytes, layout, data_overrides, &compact[window_start..=idx]);
        let Some((jump_row, prior)) = decoded_win.split_last() else {
            continue;
        };
        let is_valid_case_target = |addr: u64| -> bool {
            addr >= jmp_sec.address
                && addr < jmp_sec_end
                && compact
                    .binary_search_by_key(&addr, |row| row.address)
                    .is_ok()
        };
        let mut resolved =
            resolve_indirect_jump_targets(prior, jump_row, layout, payload, is_valid_case_target);
        if resolved.is_empty() && layout.architecture == Architecture::X86_64 {
            let base_regs = hoisted_jump_table_base_regs(prior, jump_row);
            if !base_regs.is_empty()
                && let Ok(mut decoder) = Decoder::for_layout(layout, layout.architecture)
            {
                let scan_start = idx.saturating_sub(4096);
                let mut extra_tables = Vec::new();
                for &cand in &compact[scan_start..window_start] {
                    if cand.address < jmp_sec.address || cand.address >= jmp_sec_end {
                        continue;
                    }
                    if cand.flow() != Flow::Linear || cand.size != 7 || cand.is_invalid() {
                        continue;
                    }
                    let foff = cand.file_offset as usize;
                    if !matches!(bytes.get(foff..foff + 2), Some([0x48 | 0x4c, 0x8d])) {
                        continue;
                    }
                    if let Some(decoded) =
                        decode_one_compact(bytes, layout, data_overrides, cand, &mut decoder)
                        && let Some(addr) = parse_lea_reg_target(&decoded, &base_regs)
                        && layout.file_offset(addr).is_some()
                    {
                        extra_tables.push(addr);
                    }
                }
                if !extra_tables.is_empty() {
                    resolved = resolve_indirect_jump_targets_with_extra(
                        prior,
                        jump_row,
                        layout,
                        payload,
                        &extra_tables,
                        is_valid_case_target,
                    );
                }
            }
        } else if resolved.is_empty() && layout.architecture == Architecture::X86 {
            let base_regs = hoisted_jump_table_base_regs(prior, jump_row);
            if !base_regs.is_empty() {
                let scan_start = idx.saturating_sub(4096);
                let scan_decoded = decode_compact_slice(
                    bytes,
                    layout,
                    data_overrides,
                    &compact[scan_start..window_start],
                );
                let pic_bases: BTreeMap<String, u64> =
                    crate::analysis::collect_x86_pic_bases(&scan_decoded, layout, payload)
                        .into_iter()
                        .filter(|(r, _)| base_regs.iter().any(|br| br == r))
                        .collect();
                if !pic_bases.is_empty() {
                    resolved = crate::analysis::resolve_indirect_jump_targets_with_pic(
                        prior,
                        jump_row,
                        layout,
                        payload,
                        &[],
                        &pic_bases,
                        is_valid_case_target,
                    );
                }
            }
        }
        for to in resolved {
            jump_refs.push(Reference {
                from: c.address,
                to,
                kind: ReferenceKind::Branch,
            });
        }
    }
    jump_refs
}

pub(crate) fn merge_unwind_end(
    unwind_ends: &BTreeMap<u64, u64>,
    seeds: &BTreeMap<u64, (String, u64, &'static str)>,
    end: u64,
) -> u64 {
    let mut merged_end = end;
    while !seeds.contains_key(&merged_end) {
        if let Some(&next_end) = unwind_ends.get(&merged_end)
            && next_end > merged_end
        {
            merged_end = next_end;
        } else {
            break;
        }
    }
    merged_end
}

pub(crate) fn pe_reloc_and_ilt_entries(
    layout: &Layout,
    payload: &[u8],
) -> Vec<(u64, &'static str)> {
    if layout.format != "PE" {
        return Vec::new();
    }
    let is_exec_non_stub = |va: u64| -> bool {
        layout.section(va).is_some_and(|s| {
            s.executable
                && layout.contains_file_address(s, va)
                && !s.name.contains("stubs")
                && !s.name.starts_with(".plt")
        })
    };
    let mut found = BTreeMap::<u64, &'static str>::new();

    if let (Some(reloc_range), Some(base)) = (layout.pe_base_relocations.clone(), layout.image_base)
        && let Some(reloc_bytes) = payload.get(reloc_range)
    {
        let want_type: u16 = if layout.bits == 64 { 10 } else { 3 };
        let mut pos = 0usize;
        while pos + 8 <= reloc_bytes.len() {
            let page_rva = u32::from_le_bytes([
                reloc_bytes[pos],
                reloc_bytes[pos + 1],
                reloc_bytes[pos + 2],
                reloc_bytes[pos + 3],
            ]);
            let block_size = u32::from_le_bytes([
                reloc_bytes[pos + 4],
                reloc_bytes[pos + 5],
                reloc_bytes[pos + 6],
                reloc_bytes[pos + 7],
            ]) as usize;
            if block_size < 8 || pos.saturating_add(block_size) > reloc_bytes.len() {
                break;
            }
            let entries = &reloc_bytes[pos + 8..pos + block_size];
            for &chunk in entries.as_chunks::<2>().0 {
                let entry = u16::from_le_bytes([chunk[0], chunk[1]]);
                if (entry >> 12) != want_type {
                    continue;
                }
                let Some(loc_va) =
                    base.checked_add(u64::from(page_rva) + u64::from(entry & 0x0FFF))
                else {
                    continue;
                };
                if !layout.section(loc_va).is_some_and(|s| !s.executable) {
                    continue;
                }
                let Some(off) = layout
                    .file_offset(loc_va)
                    .and_then(|o| o.checked_sub(layout.slice.start))
                else {
                    continue;
                };
                let target_va = if layout.bits == 64 {
                    payload
                        .get(off..off + 8)
                        .and_then(|b| b.try_into().ok())
                        .map(u64::from_le_bytes)
                } else {
                    payload
                        .get(off..off + 4)
                        .and_then(|b| b.try_into().ok())
                        .map(|b| u64::from(u32::from_le_bytes(b)))
                };
                if let Some(target_va) = target_va
                    && is_exec_non_stub(target_va)
                {
                    found.entry(target_va).or_insert("PE relocation target");
                }
            }
            pos += block_size;
        }
    }

    if layout.architecture == Architecture::Arm64 {
        for sec in &layout.sections {
            if !sec.executable || sec.name.contains("stubs") || sec.name.starts_with(".plt") {
                continue;
            }
            let sec_bytes = sec.bytes(payload);
            let mut off = 0usize;
            while off + 12 <= sec_bytes.len() {
                let w0 = u32::from_le_bytes([
                    sec_bytes[off],
                    sec_bytes[off + 1],
                    sec_bytes[off + 2],
                    sec_bytes[off + 3],
                ]);
                let w1 = u32::from_le_bytes([
                    sec_bytes[off + 4],
                    sec_bytes[off + 5],
                    sec_bytes[off + 6],
                    sec_bytes[off + 7],
                ]);
                let w2 = u32::from_le_bytes([
                    sec_bytes[off + 8],
                    sec_bytes[off + 9],
                    sec_bytes[off + 10],
                    sec_bytes[off + 11],
                ]);
                if (w0 & 0x9F00_001F) == 0x9000_0010
                    && (w1 & 0xFFC0_03FF) == 0x9100_0210
                    && w2 == 0xD61F_0200
                {
                    let thunk_va = sec.address.saturating_add(off as u64);
                    found.entry(thunk_va).or_insert("ARM64 ILT thunk");
                    let imm21 = (((w0 >> 5) & 0x7_FFFF) << 2) | ((w0 >> 29) & 3);
                    let imm21_sext = ((imm21 as i32) << 11) >> 11;
                    let page = (thunk_va & !0xFFF).wrapping_add(((imm21_sext as i64) << 12) as u64);
                    let imm12 = u64::from((w1 >> 10) & 0xFFF);
                    let target_va = page.wrapping_add(imm12);
                    if is_exec_non_stub(target_va) {
                        found.entry(target_va).or_insert("ARM64 ILT target");
                    }
                    off += 12;
                } else {
                    off += 4;
                }
            }
        }
    }

    found.into_iter().collect()
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn collect_functions_compact(
    compact: &[CompactInsn],
    layout: &Layout,
    payload: &[u8],
    bytes: &[u8],
    cpp_virtual_references: &[Reference],
    vector_table: &[Reference],
    adrp_refs: &[(u64, u64)],
    extra_data_targets: &BTreeMap<u64, u64>,
) -> Vec<Function> {
    let mut seeds = BTreeMap::<u64, (String, u64, &'static str)>::new();
    let is_seed = |address| {
        compact
            .binary_search_by_key(&address, |c| c.address)
            .is_ok()
    };

    for symbol in &layout.symbols {
        if let Some(raw_addr) = symbol.address
            && symbol.kind == SymbolKind::Function
            && is_seed(raw_addr)
        {
            seeds
                .entry(raw_addr)
                .or_insert_with(|| (symbol.name.clone(), symbol.size, "Symbol table"));
        }
    }
    for &address in &layout.function_starts {
        if is_seed(address) {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, "Function starts table"));
        }
    }
    if let Some(address) = layout.entry.filter(|&address| is_seed(address)) {
        seeds
            .entry(address)
            .or_insert_with(|| ("entry".into(), 0, "File entry point"));
    }
    for (&start, &end) in &layout.unwind_ends {
        let merged_end = merge_unwind_end(&layout.unwind_ends, &seeds, end);
        if let Some((_, size, _)) = seeds.get_mut(&start)
            && *size == 0
        {
            *size = merged_end.saturating_sub(start);
        }
    }

    // Filter out tiny (<= 16B) unnamed .text.unlikely cold/abort tail thunks
    {
        let noreturn_addrs: BTreeSet<u64> = layout
            .symbols
            .iter()
            .filter_map(|s| is_noreturn_symbol(&s.name).then_some(s.address).flatten())
            .collect();
        let called_addrs: BTreeSet<u64> = compact
            .iter()
            .filter(|c| c.flow() == Flow::Call)
            .filter_map(|c| c.target())
            .collect();
        let mut tiny_thunks = Vec::new();
        let empty_ov = BTreeMap::new();
        for (&start, (_, size, source)) in &seeds {
            if *source != "Function starts table"
                || *size == 0
                || *size > 16
                || Some(start) == layout.entry
                || called_addrs.contains(&start)
            {
                continue;
            }
            let end = start.saturating_add(*size);
            let lo = compact.partition_point(|r| r.address < start);
            let hi = compact.partition_point(|r| r.address < end);
            if lo >= hi {
                continue;
            }
            let block = decode_compact_slice(bytes, layout, &empty_ov, &compact[lo..hi]);
            if !block.is_empty()
                && !block.iter().any(|r| r.flow == Flow::Return)
                && block.iter().all(|r| {
                    matches!(
                        r.mnemonic.as_str(),
                        "endbr64"
                            | "endbr32"
                            | "push"
                            | "mov"
                            | "nop"
                            | "ud2"
                            | "hlt"
                            | "int3"
                            | "brk"
                            | "udf"
                            | "bti"
                    ) || (matches!(r.flow, Flow::Call | Flow::Jump)
                        && r.target.is_some_and(|t| noreturn_addrs.contains(&t)))
                })
                && block.iter().any(|r| {
                    matches!(r.mnemonic.as_str(), "ud2" | "hlt" | "brk" | "udf")
                        || (matches!(r.flow, Flow::Call | Flow::Jump)
                            && r.target.is_some_and(|t| noreturn_addrs.contains(&t)))
                })
            {
                tiny_thunks.push(start);
            }
        }
        for addr in tiny_thunks {
            seeds.remove(&addr);
        }
    }
    if layout.elf_sectionless {
        let mut undecodable = Vec::new();
        for (&start, (_, _, source)) in &seeds {
            if *source != "Function starts table" || Some(start) == layout.entry {
                continue;
            }
            let can_decode = layout
                .sections
                .iter()
                .find(|s| s.executable && layout.contains_file_address(s, start))
                .and_then(|sec| {
                    let unit = usize::from(layout.address_unit_bytes().max(1));
                    let sec_bytes = sec.bytes(bytes);
                    let off = (start - sec.address) as usize * unit;
                    let tail = sec_bytes.get(off..)?;
                    let mut dec =
                        Decoder::for_layout(layout, layout.architecture_at(start)).ok()?;
                    dec.decode_one(tail, start)
                        .filter(|r| r.size > 0 && usize::from(r.size) * unit <= tail.len())
                })
                .is_some();
            if !can_decode {
                undecodable.push(start);
            }
        }
        for addr in undecodable {
            seeds.remove(&addr);
        }
    }

    let mut declared_ranges = BTreeMap::new();
    for (&address, (_, size, _)) in &seeds {
        if *size > 0 {
            declared_ranges.insert(address, address.saturating_add(*size));
        }
    }
    for (&start, &end) in &layout.unwind_ends {
        if end > start {
            declared_ranges
                .entry(start)
                .and_modify(|cur: &mut u64| *cur = (*cur).max(end))
                .or_insert(end);
        }
    }

    for c in compact {
        if c.flow() != Flow::Call {
            continue;
        }
        let Some(address) = c
            .target()
            .filter(|&t| t != c.address && t != c.address.saturating_add(u64::from(c.size)))
        else {
            continue;
        };
        if !is_seed(address) {
            continue;
        }
        let in_declared_function = declared_ranges
            .range(..=address)
            .next_back()
            .is_some_and(|(_, &end)| address < end);
        let is_import_stub = layout.section(address).is_some_and(|section| {
            section.name.contains("stubs") || section.name.starts_with(".plt")
        });
        if !in_declared_function && !is_import_stub {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, "Direct call target"));
        }
    }

    for (references, source) in [
        (cpp_virtual_references, VIRTUAL_FUNCTION_SOURCE),
        (vector_table, crate::cortex_m::VECTOR_SOURCE),
    ] {
        for reference in references {
            let address = reference.to;
            if is_seed(address)
                && !declared_ranges
                    .range(..=address)
                    .next_back()
                    .is_some_and(|(_, &end)| address < end)
            {
                seeds
                    .entry(address)
                    .or_insert_with(|| (format!("sub_{address:X}"), 0, source));
            }
        }
    }

    if layout.format == "PE" {
        let cond_targets: BTreeSet<u64> = if matches!(
            layout.architecture,
            Architecture::X86 | Architecture::X86_64
        ) {
            compact
                .iter()
                .filter(|c| c.flow() == Flow::Conditional)
                .filter_map(|c| c.target())
                .collect()
        } else {
            BTreeSet::new()
        };
        for (address, source) in pe_reloc_and_ilt_entries(layout, payload) {
            if source == "PE relocation target" && cond_targets.contains(&address) {
                continue;
            }
            if is_seed(address)
                && !declared_ranges
                    .range(..=address)
                    .next_back()
                    .is_some_and(|(_, &end)| address < end)
            {
                seeds
                    .entry(address)
                    .or_insert_with(|| (format!("sub_{address:X}"), 0, source));
            }
        }
    }

    for (address, source) in
        arm64_x64_vtable_entries_compact(compact, adrp_refs, extra_data_targets, layout, payload)
            .into_iter()
            .chain(x86_arm64_stripped_entries_compact(
                compact,
                layout,
                bytes,
                &seeds,
                &declared_ranges,
            ))
    {
        if is_seed(address)
            && !declared_ranges
                .range(..=address)
                .next_back()
                .is_some_and(|(_, &end)| address < end)
        {
            seeds
                .entry(address)
                .or_insert_with(|| (format!("sub_{address:X}"), 0, source));
        }
    }

    let unit = u64::from(layout.address_unit_bytes().max(1));
    for section in layout
        .sections
        .iter()
        .filter(|s| s.executable && s.backed_size() != 0)
    {
        let end = section.address + (section.backed_size() as u64) / unit;
        if seeds.range(section.address..end).next().is_none() && is_seed(section.address) {
            seeds.insert(section.address, (section.name.clone(), 0, "Section start"));
        }
    }

    let mut functions = Vec::with_capacity(seeds.len());
    let mut seeds = seeds.into_iter().peekable();
    while let Some((start, (name, size, source))) = seeds.next() {
        let Some(section) = layout
            .sections
            .iter()
            .find(|section| section.contains(start))
        else {
            continue;
        };
        let section_end = section
            .address
            .saturating_add((section.backed_size() as u64) / unit);
        let last_instruction = compact.partition_point(|row| row.address < section_end);
        let decoded_end = compact
            .get(last_instruction.saturating_sub(1))
            .map(|row| row.address.saturating_add(u64::from(row.size)))
            .unwrap_or(start);
        let limit = seeds
            .peek()
            .map_or(decoded_end, |(next, _)| (*next).min(decoded_end));
        let end = if size == 0 {
            limit
        } else {
            start.saturating_add(size).min(limit)
        };
        if end > start {
            functions.push(Function {
                start,
                end,
                name,
                source,
            });
        }
    }
    functions
}

fn arm64_x64_vtable_entries_compact(
    compact: &[CompactInsn],
    adrp_refs: &[(u64, u64)],
    extra_data_targets: &BTreeMap<u64, u64>,
    layout: &Layout,
    payload: &[u8],
) -> Vec<(u64, &'static str)> {
    if !matches!(
        layout.architecture,
        Architecture::Arm64 | Architecture::X86_64
    ) || layout.bits != 64
        || compact.is_empty()
    {
        return Vec::new();
    }
    let read_u64 = |va: u64| -> Option<u64> {
        let off = layout.file_offset(va)?.checked_sub(layout.slice.start)?;
        let arr: [u8; 8] = payload.get(off..off + 8)?.try_into().ok()?;
        Some(match layout.endian {
            Endian::Little => u64::from_le_bytes(arr),
            Endian::Big => u64::from_be_bytes(arr),
        })
    };
    let is_exec = |va: u64| -> bool {
        va != 0
            && layout
                .section(va)
                .is_some_and(|s| s.executable && layout.contains_file_address(s, va))
    };
    let is_ro_ptr = |va: u64| -> bool {
        va == 0
            || layout
                .section(va)
                .is_some_and(|s| !s.executable && layout.contains_file_address(s, va))
    };

    let mut text_data_refs = BTreeSet::new();
    if layout.architecture == Architecture::Arm64 {
        for &(_, target) in adrp_refs {
            text_data_refs.insert(target);
        }
        // Also collect `adr` targets (non-page-aligned data_target)
        for &c in compact {
            if let Some(dt) = c.data_target()
                && (dt & 0xFFF) != 0
            {
                text_data_refs.insert(dt);
            }
        }
    } else {
        for &c in compact {
            let dt = if c.has_dual_target() {
                extra_data_targets.get(&c.address).copied()
            } else {
                c.data_target()
            };
            if let Some(addr) = dt {
                text_data_refs.insert(addr);
            }
        }
    }

    let mut found = BTreeSet::new();
    for &addr_point in &text_data_refs {
        let Some(vt_start) = addr_point.checked_sub(16) else {
            continue;
        };
        let Some(offset_to_top) = read_u64(vt_start).map(|v| v as i64) else {
            continue;
        };
        let Some(rtti_ptr) = read_u64(vt_start + 8) else {
            continue;
        };
        if !(-8192..=0).contains(&offset_to_top) || !is_ro_ptr(rtti_ptr) {
            continue;
        }
        let mut slots = Vec::new();
        for idx in 0..128u64 {
            let Some(slot_va) = read_u64(addr_point + idx * 8) else {
                break;
            };
            if !is_exec(slot_va) {
                break;
            }
            slots.push(slot_va);
        }
        for va in slots {
            found.insert((va, VIRTUAL_FUNCTION_SOURCE));
        }
    }
    found.into_iter().collect()
}

fn x86_arm64_stripped_entries_compact(
    compact: &[CompactInsn],
    layout: &Layout,
    bytes: &[u8],
    seeds: &BTreeMap<u64, (String, u64, &'static str)>,
    declared_ranges: &BTreeMap<u64, u64>,
) -> Vec<(u64, &'static str)> {
    if compact.len() < 2
        || !matches!(
            layout.architecture,
            Architecture::X86 | Architecture::X86_64 | Architecture::Arm64
        )
    {
        return Vec::new();
    }
    let is_in_declared = |addr: u64| -> bool {
        seeds.contains_key(&addr)
            || declared_ranges
                .range(..=addr)
                .next_back()
                .is_some_and(|(_, &end)| addr < end)
    };
    let is_exec_non_stub = |addr: u64| -> bool {
        layout.section(addr).is_some_and(|s| {
            s.executable
                && layout.contains_file_address(s, addr)
                && !s.name.contains("stubs")
                && !s.name.starts_with(".plt")
        })
    };
    let mut branch_targets = BTreeSet::new();
    for c in compact {
        if matches!(c.flow(), Flow::Conditional | Flow::Jump)
            && let Some(t) = c.target()
        {
            branch_targets.insert(t);
        }
    }

    let insn_bytes = |c: &CompactInsn| -> &[u8] {
        let foff = c.file_offset as usize;
        let len = usize::from(c.size);
        bytes.get(foff..foff + len).unwrap_or(&[])
    };

    let is_x86_nop = |b: &[u8]| -> bool {
        let mut i = 0usize;
        while i < b.len() && matches!(b[i], 0x66 | 0x2E) {
            i += 1;
        }
        let rest = &b[i..];
        rest == [0x90] || rest.starts_with(&[0x0F, 0x1F])
    };

    let arm64_word = |c: &CompactInsn| -> Option<u32> {
        let b = insn_bytes(c);
        let arr: [u8; 4] = b.try_into().ok()?;
        Some(match layout.endian {
            Endian::Little => u32::from_le_bytes(arr),
            Endian::Big => u32::from_be_bytes(arr),
        })
    };

    let is_padding_or_term = |c: &CompactInsn| -> bool {
        if matches!(c.flow(), Flow::Return | Flow::Jump) {
            return true;
        }
        let b = insn_bytes(c);
        match layout.architecture {
            Architecture::X86 | Architecture::X86_64 => {
                is_x86_nop(b) || b == [0xCC] || b == [0x0F, 0x0B] || b == [0xF4]
            }
            Architecture::Arm64 => arm64_word(c).is_some_and(|w| {
                w == 0xD503_201F || (w & 0xFFE0_001F) == 0xD420_0000 || (w >> 16) == 0
            }),
            _ => false,
        }
    };

    let is_clean_gap = |idx: usize| -> bool {
        if idx == 0 {
            return true;
        }
        let cur = &compact[idx];
        let prev = &compact[idx - 1];
        let prev_end = prev.address.saturating_add(u64::from(prev.size));
        if prev_end != cur.address {
            return true;
        }
        if layout.section(prev.address).map(|s| &s.name)
            != layout.section(cur.address).map(|s| &s.name)
        {
            return true;
        }
        is_padding_or_term(prev)
    };

    let is_prologue_at = |idx: usize| -> bool {
        let cur = &compact[idx];
        let b = insn_bytes(cur);
        let next = compact
            .get(idx + 1)
            .filter(|n| cur.address.saturating_add(u64::from(cur.size)) == n.address);
        match layout.architecture {
            Architecture::X86_64 => {
                if b == [0xF3, 0x0F, 0x1E, 0xFA] {
                    return true;
                }
                if b == [0x55]
                    && next.is_some_and(|n| {
                        let nb = insn_bytes(n);
                        nb == [0x48, 0x89, 0xE5] || nb == [0x48, 0x8B, 0xEC]
                    })
                {
                    return true;
                }
                let is_callee_saved_push =
                    b == [0x53] || (b.len() == 2 && b[0] == 0x41 && (0x54..=0x57).contains(&b[1]));
                if is_callee_saved_push
                    && next.is_some_and(|n| {
                        let nb = insn_bytes(n);
                        (nb.len() == 1 && (0x50..=0x57).contains(&nb[0]))
                            || (nb.len() == 2 && nb[0] == 0x41 && (0x50..=0x57).contains(&nb[1]))
                            || nb.starts_with(&[0x48, 0x83, 0xEC])
                            || nb.starts_with(&[0x48, 0x81, 0xEC])
                    })
                {
                    return true;
                }
                (b.starts_with(&[0x48, 0x83, 0xEC]) || b.starts_with(&[0x48, 0x81, 0xEC]))
                    && idx > 0
                    && {
                        let pb = insn_bytes(&compact[idx - 1]);
                        is_x86_nop(pb) || pb == [0xCC]
                    }
            }
            Architecture::X86 => {
                if b == [0xF3, 0x0F, 0x1E, 0xFB] {
                    return true;
                }
                if b == [0x55]
                    && next.is_some_and(|n| {
                        let nb = insn_bytes(n);
                        nb == [0x89, 0xE5] || nb == [0x8B, 0xEC]
                    })
                {
                    return true;
                }
                b == [0x8B, 0xFF] && next.is_some_and(|n| insn_bytes(n) == [0x55])
            }
            Architecture::Arm64 => {
                let Some(w) = arm64_word(cur) else {
                    return false;
                };
                if matches!(w, 0xD503_237F | 0xD503_233F) || (w & 0xFFFF_FF3F) == 0xD503_241F {
                    return true;
                }
                // stp pre-index: 0xA980_0000 mask 0xFFC0_0000 with negative imm7 (bit 21 = 1 -> 0x0020_0000) and rn=sp (31 << 5)
                if (w & 0xFFE0_03E0) == 0xA9A0_03E0 {
                    let rt = w & 0x1F;
                    let rt2 = (w >> 10) & 0x1F;
                    if (rt == 29 && rt2 == 30) || matches!(rt, 19 | 21) {
                        return true;
                    }
                }
                // sub sp, sp, #imm followed by stp x29, x30
                (w & 0xFF80_03FF) == 0xD100_03FF
                    && next
                        .and_then(arm64_word)
                        .is_some_and(|nw| (nw & 0xFFC0_7FFF) == 0xA900_7BFD)
            }
            _ => false,
        }
    };

    let is_pe = layout.format == "PE";
    let pe_leaf_enabled =
        is_pe && layout.architecture == Architecture::X86_64 && !layout.unwind_ends.is_empty();
    let declared_ends: BTreeSet<u64> = if pe_leaf_enabled {
        declared_ranges.values().copied().collect()
    } else {
        BTreeSet::new()
    };
    let is_x86_pad = |c: &CompactInsn| -> bool {
        let b = insn_bytes(c);
        is_x86_nop(b) || b == [0xCC]
    };
    let is_x86_term = |c: &CompactInsn| -> bool {
        let b = insn_bytes(c);
        matches!(c.flow(), Flow::Return | Flow::Jump) || b == [0x0F, 0x0B] || b == [0xF4]
    };
    let is_pe_leaf_boundary = |idx: usize| -> bool {
        let cur = &compact[idx];
        if declared_ends.contains(&cur.address) {
            return true;
        }
        if idx == 0 || !is_x86_pad(&compact[idx - 1]) {
            return false;
        }
        let mut p = idx;
        while p > 0 {
            let prev = &compact[p - 1];
            let next_addr = compact[p].address;
            if prev.address.saturating_add(u64::from(prev.size)) != next_addr {
                return true;
            }
            if layout.section(prev.address).map(|s| &s.name)
                != layout.section(next_addr).map(|s| &s.name)
            {
                return true;
            }
            if !is_x86_pad(prev) {
                return is_x86_term(prev) || declared_ends.contains(&next_addr);
            }
            if declared_ends.contains(&prev.address) {
                return true;
            }
            p -= 1;
        }
        true
    };
    let is_bounded_leaf_body = |start_idx: usize| -> bool {
        let start_sec = layout.section(compact[start_idx].address).map(|s| &s.name);
        for step in 0..64usize {
            let Some(cur) = compact.get(start_idx + step) else {
                return false;
            };
            if step > 0 {
                let prev = &compact[start_idx + step - 1];
                if prev.address.saturating_add(u64::from(prev.size)) != cur.address
                    || layout.section(cur.address).map(|s| &s.name) != start_sec
                    || is_in_declared(cur.address)
                {
                    return false;
                }
            }
            let b = insn_bytes(cur);
            if cur.is_invalid() || b == [0xCC] || b.starts_with(&[0x00, 0x00]) || b.is_empty() {
                return false;
            }
            if matches!(cur.flow(), Flow::Return | Flow::Jump) {
                return true;
            }
        }
        false
    };

    let mut found = BTreeMap::<u64, &'static str>::new();
    for (idx, row) in compact.iter().enumerate() {
        if !is_exec_non_stub(row.address) {
            continue;
        }
        let in_decl = is_in_declared(row.address);
        if !is_pe && in_decl {
            continue;
        }
        if !in_decl && !branch_targets.contains(&row.address) {
            if is_clean_gap(idx) && is_prologue_at(idx) {
                found.insert(row.address, "Prologue heuristic");
            } else if pe_leaf_enabled && row.address.is_multiple_of(16) && !row.is_invalid() {
                let b = insn_bytes(row);
                if !is_x86_nop(b)
                    && !matches!(b, [0xCC] | [0x0F, 0x0B] | [0xF4])
                    && !b.starts_with(&[0x00, 0x00])
                    && is_pe_leaf_boundary(idx)
                    && is_bounded_leaf_body(idx)
                {
                    found.entry(row.address).or_insert("PE leaf gap heuristic");
                }
            }
        }
        let src_ok = !is_pe || in_decl;
        if src_ok
            && row.flow() == Flow::Jump
            && let Some(target) = row.target()
            && target != row.address
            && is_exec_non_stub(target)
            && !is_in_declared(target)
            && let Ok(tidx) = compact.binary_search_by_key(&target, |r| r.address)
            && (is_clean_gap(tidx) || is_prologue_at(tidx))
        {
            let same_declared = declared_ranges
                .range(..=row.address)
                .next_back()
                .is_some_and(|(&start, &end)| row.address < end && target >= start && target < end);
            let same_enclosing_seed =
                seeds
                    .range(..=row.address)
                    .next_back()
                    .is_some_and(|(&start, _)| {
                        let next = seeds
                            .range((std::ops::Bound::Excluded(start), std::ops::Bound::Unbounded))
                            .next()
                            .map(|(&n, _)| n)
                            .unwrap_or(u64::MAX);
                        target >= start && target < next
                    });
            if !same_declared && !same_enclosing_seed {
                found.entry(target).or_insert("Tail-call target");
            }
        }
    }
    found.into_iter().collect()
}

pub(crate) fn trim_to_reachable_compact(
    compact: &[CompactInsn],
    references: &[Reference],
    entries: impl IntoIterator<Item = u64>,
    instruction_limit: usize,
) -> Option<usize> {
    if compact.len() <= instruction_limit {
        return Some(compact.len());
    }
    let outgoing = |address| {
        let first = references.partition_point(|reference| reference.from < address);
        references[first..]
            .iter()
            .take_while(move |reference| reference.from == address)
    };
    let mut visited = BTreeSet::from([0usize]);
    let mut pending = Vec::from([0usize]);
    for entry in entries {
        if let Ok(idx) = compact.binary_search_by_key(&entry, |row| row.address)
            && visited.insert(idx)
        {
            pending.push(idx);
        }
    }
    let mut max_idx = 0usize;
    while let Some(mut idx) = pending.pop() {
        loop {
            let row = &compact[idx];
            if matches!(row.flow(), Flow::Conditional | Flow::Jump) {
                if let Some(target) = row.target() {
                    if let Ok(t_idx) = compact.binary_search_by_key(&target, |r| r.address)
                        && visited.insert(t_idx)
                    {
                        if visited.len() > instruction_limit {
                            return None;
                        }
                        max_idx = max_idx.max(t_idx);
                        pending.push(t_idx);
                    }
                } else if row.flow() == Flow::Jump {
                    for reference in outgoing(row.address) {
                        if reference.kind == ReferenceKind::Branch
                            && let Ok(t_idx) =
                                compact.binary_search_by_key(&reference.to, |r| r.address)
                            && visited.insert(t_idx)
                        {
                            if visited.len() > instruction_limit {
                                return None;
                            }
                            max_idx = max_idx.max(t_idx);
                            pending.push(t_idx);
                        }
                    }
                }
            }
            if row.delay_slots() == 1
                && matches!(row.flow(), Flow::Conditional | Flow::Jump | Flow::Return)
                && let Some(slot) = compact.get(idx + 1)
                && row.address.saturating_add(u64::from(row.size)) == slot.address
            {
                if visited.insert(idx + 1) {
                    if visited.len() > instruction_limit {
                        return None;
                    }
                    max_idx = max_idx.max(idx + 1);
                }
                if row.flow() == Flow::Conditional
                    && let Some(next) = compact.get(idx + 2)
                    && slot.address.saturating_add(u64::from(slot.size)) == next.address
                {
                    idx += 2;
                    continue;
                }
                break;
            }
            if matches!(row.flow(), Flow::Jump | Flow::Return) {
                break;
            }
            if let Some(next) = compact.get(idx + 1)
                && row.address.saturating_add(u64::from(row.size)) == next.address
            {
                idx += 1;
            } else {
                break;
            }
        }
    }
    let span = max_idx + 1;
    (span <= instruction_limit).then_some(span)
}

pub(crate) fn graph_from_compact_with_entries(
    compact: &[CompactInsn],
    references: &[Reference],
    base_index: usize,
    block_limit: usize,
    entries: impl IntoIterator<Item = u64>,
) -> Result<Graph, &'static str> {
    let Some(first) = compact.first() else {
        return Err("This function has no decoded instructions.");
    };
    let outgoing = |address| {
        let first = references.partition_point(|reference| reference.from < address);
        references[first..]
            .iter()
            .take_while(move |reference| reference.from == address)
    };
    let locations: BTreeSet<_> = compact.iter().map(|c| c.address).collect();
    let mut starts = BTreeSet::from([first.address]);
    starts.extend(
        entries
            .into_iter()
            .filter(|entry| locations.contains(entry)),
    );

    let mut index = 0usize;
    let mut pkt_has_term = false;
    while index < compact.len() {
        let c = &compact[index];
        if matches!(c.flow(), Flow::Conditional | Flow::Jump) {
            if let Some(target) = c.target().filter(|t| locations.contains(t)) {
                starts.insert(target);
            } else if c.flow() == Flow::Jump && c.target().is_none() {
                for reference in outgoing(c.address) {
                    if reference.kind == ReferenceKind::Branch && locations.contains(&reference.to)
                    {
                        starts.insert(reference.to);
                    }
                }
            }
        }
        if c.delay_slots() == 1
            && matches!(c.flow(), Flow::Conditional | Flow::Jump | Flow::Return)
            && let Some(slot) = compact.get(index + 1)
            && c.address.saturating_add(u64::from(c.size)) == slot.address
        {
            if let Some(after) = compact.get(index + 2) {
                starts.insert(after.address);
            }
            pkt_has_term = false;
            index += 2;
            continue;
        }
        let in_vliw_packet =
            c.packet_flags != 0 && (c.packet_flags & zeus_arch::decode::PKT_END) == 0;
        let row_term = matches!(c.flow(), Flow::Conditional | Flow::Jump | Flow::Return)
            || (c.packet_flags
                & (zeus_arch::decode::PKT_ENDLOOP0 | zeus_arch::decode::PKT_ENDLOOP1))
                != 0;
        if in_vliw_packet {
            pkt_has_term |= row_term;
            if let Some(next) = compact.get(index + 1)
                && c.address.saturating_add(u64::from(c.size)) != next.address
            {
                starts.insert(next.address);
                pkt_has_term = false;
            }
        } else {
            let any_term = pkt_has_term || row_term;
            pkt_has_term = false;
            if let Some(next) = compact.get(index + 1)
                && (any_term || c.address.saturating_add(u64::from(c.size)) != next.address)
            {
                starts.insert(next.address);
            }
        }
        index += 1;
    }

    if starts.len() > block_limit {
        return Err(
            "This function exceeds the block limit for this view. Use linear code to inspect it.",
        );
    }

    let mut starts = starts.into_iter().peekable();
    let mut nodes = Vec::new();
    while let Some(address) = starts.next() {
        let first = compact.partition_point(|row| row.address < address);
        let end = starts.peek().map_or(compact.len(), |end| {
            compact.partition_point(|row| row.address < *end)
        });
        nodes.push(GraphNode {
            address,
            instructions: base_index + first..base_index + end,
            rank: usize::MAX,
        });
    }

    let by_start: BTreeMap<_, _> = nodes
        .iter()
        .enumerate()
        .map(|(index, node)| (node.address, index))
        .collect();
    let mut edges = Vec::new();
    for (index, node) in nodes.iter().enumerate() {
        let end_idx = node.instructions.end - 1 - base_index;
        let last_row = &compact[end_idx];
        let branch_row = if node.instructions.len() >= 2 {
            let prev = &compact[end_idx - 1];
            if prev.delay_slots() == 1
                && matches!(prev.flow(), Flow::Conditional | Flow::Jump | Flow::Return)
            {
                prev
            } else {
                last_row
            }
        } else {
            last_row
        };
        if matches!(branch_row.flow(), Flow::Conditional | Flow::Jump) {
            if let Some(to) = branch_row
                .target()
                .and_then(|address| by_start.get(&address).copied())
            {
                let kind = if branch_row.flow() == Flow::Conditional {
                    EdgeKind::Taken
                } else {
                    EdgeKind::Jump
                };
                edges.push(GraphEdge {
                    from: index,
                    to,
                    kind,
                });
            } else if branch_row.flow() == Flow::Jump && branch_row.target().is_none() {
                let mut seen_targets = BTreeSet::new();
                for reference in outgoing(branch_row.address) {
                    if reference.kind == ReferenceKind::Branch
                        && let Some(&to) = by_start.get(&reference.to)
                        && seen_targets.insert(to)
                    {
                        edges.push(GraphEdge {
                            from: index,
                            to,
                            kind: EdgeKind::Jump,
                        });
                    }
                }
            }
        }
        if !matches!(branch_row.flow(), Flow::Jump | Flow::Return)
            && nodes.get(index + 1).is_some_and(|next| {
                last_row.address.saturating_add(u64::from(last_row.size)) == next.address
            })
        {
            edges.push(GraphEdge {
                from: index,
                to: index + 1,
                kind: EdgeKind::Fallthrough,
            });
        }
    }

    nodes[0].rank = 0;
    let mut pending = VecDeque::from([0]);
    while let Some(node) = pending.pop_front() {
        let rank = nodes[node].rank + 1;
        let first = edges.partition_point(|edge| edge.from < node);
        for edge in edges[first..].iter().take_while(|edge| edge.from == node) {
            if nodes[edge.to].rank == usize::MAX {
                nodes[edge.to].rank = rank;
                pending.push_back(edge.to);
            }
        }
    }
    let mut orphan_rank = nodes
        .iter()
        .map(|node| node.rank)
        .filter(|&rank| rank != usize::MAX)
        .max()
        .unwrap_or(0)
        + 1;
    for node in &mut nodes {
        if node.rank == usize::MAX {
            node.rank = orphan_rank;
            orphan_rank += 1;
        }
    }
    Ok(Graph { nodes, edges })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Section;

    fn make_x64_pe_layout_and_bytes() -> (Layout, Vec<u8>) {
        let base = 0x0001_8000_0000_u64;
        let mut bytes = vec![0u8; 0x300];
        let mut layout = Layout::new("PE", Architecture::X86_64, Endian::Little, 64);
        layout.image_base = Some(base);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: base + 0x1000,
            offset: 0,
            size: 0x100,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".rdata".into(),
            address: base + 0x2000,
            offset: 0x100,
            size: 0x100,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".reloc".into(),
            address: base + 0x3000,
            offset: 0x200,
            size: 0x100,
            file_size: 0x100,
            executable: false,
            writable: false,
            data: None,
        });

        // .text layout:
        // 0x1000..0x1010: .pdata primary fn:
        //   call 0x1030 (E8 2B 00 00 00)
        //   jmp  0x1040 (E9 36 00 00 00)
        //   nop..
        bytes[0x00..0x05].copy_from_slice(&[0xE8, 0x2B, 0x00, 0x00, 0x00]);
        bytes[0x05..0x0A].copy_from_slice(&[0xE9, 0x36, 0x00, 0x00, 0x00]);
        bytes[0x0A..0x10].fill(0x90);
        // 0x1010..0x1020: contiguous UNW_FLAG_CHAININFO fragment (no function_starts entry)
        bytes[0x10..0x13].copy_from_slice(&[0x31, 0xC0, 0xC3]); // xor eax, eax; ret
        bytes[0x13..0x30].fill(0xCC);
        // 0x1030: leaf reached via direct call (xor eax, eax; ret)
        bytes[0x30..0x33].copy_from_slice(&[0x31, 0xC0, 0xC3]);
        bytes[0x33..0x40].fill(0xCC);
        // 0x1040: leaf reached via tail jmp from .pdata (mov eax, 1; ret)
        bytes[0x40..0x46].copy_from_slice(&[0xB8, 0x01, 0x00, 0x00, 0x00, 0xC3]);
        bytes[0x46..0x50].fill(0xCC);
        // 0x1050: leaf reached via .reloc DIR64 pointer in .rdata (mov eax, 2; ret)
        bytes[0x50..0x56].copy_from_slice(&[0xB8, 0x02, 0x00, 0x00, 0x00, 0xC3]);
        bytes[0x56..0x60].fill(0xCC);
        // 0x1060: 16B-aligned unreferenced leaf after int3 padding (mov eax, 3; ret)
        bytes[0x60..0x66].copy_from_slice(&[0xB8, 0x03, 0x00, 0x00, 0x00, 0xC3]);
        bytes[0x66..0x100].fill(0xCC);

        // .rdata[0]: DIR64 pointer to 0x180001050
        bytes[0x100..0x108].copy_from_slice(&(base + 0x1050).to_le_bytes());

        // .reloc block: PageRVA=0x2000, BlockSize=12, entry=(10<<12)|0, padding=0
        bytes[0x200..0x204].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[0x204..0x208].copy_from_slice(&12_u32.to_le_bytes());
        bytes[0x208..0x20A].copy_from_slice(&(10_u16 << 12).to_le_bytes());
        layout.pe_base_relocations = Some(0x200..0x20C);

        layout.function_starts.push(base + 0x1000);
        layout.unwind_ends.insert(base + 0x1000, base + 0x1010);
        layout.unwind_ends.insert(base + 0x1010, base + 0x1020);
        (layout, bytes)
    }

    #[test]
    fn pe_x64_discovers_non_pdata_leaves_and_merges_chained_fragment() {
        let (layout, bytes) = make_x64_pe_layout_and_bytes();
        let base = 0x0001_8000_0000_u64;
        let exec_secs: Vec<_> = layout.sections.iter().filter(|s| s.executable).collect();
        let (compact, extra, adrp, _) = decode_compact_sections(&layout, &bytes, &exec_secs, 0x100);
        let funcs =
            collect_functions_compact(&compact, &layout, &bytes, &bytes, &[], &[], &adrp, &extra);
        let by_start: BTreeMap<u64, &Function> = funcs.iter().map(|f| (f.start, f)).collect();

        // Primary + chained segment merged without false split at 0x1010
        assert_eq!(
            by_start.get(&(base + 0x1000)).map(|f| f.end),
            Some(base + 0x1020)
        );
        assert!(!by_start.contains_key(&(base + 0x1010)));
        // All 4 non-.pdata leaf functions discovered
        assert!(
            by_start.contains_key(&(base + 0x1030)),
            "direct call leaf missing"
        );
        assert!(
            by_start.contains_key(&(base + 0x1040)),
            "tail jmp leaf missing"
        );
        assert!(
            by_start.contains_key(&(base + 0x1050)),
            ".reloc leaf missing"
        );
        assert!(
            by_start.contains_key(&(base + 0x1060)),
            "aligned gap leaf missing"
        );
    }

    #[test]
    fn pe_arm64_discovers_bl_reloc_and_ilt_without_end_c_split() {
        let base = 0x0001_8000_0000_u64;
        let mut bytes = vec![0u8; 0x200];
        let mut layout = Layout::new("PE", Architecture::Arm64, Endian::Little, 64);
        layout.image_base = Some(base);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: String::new(),
            name: ".text".into(),
            address: base + 0x1000,
            offset: 0,
            size: 0x100,
            file_size: 0x100,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".rdata".into(),
            address: base + 0x2000,
            offset: 0x100,
            size: 0x80,
            file_size: 0x80,
            executable: false,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: String::new(),
            name: ".reloc".into(),
            address: base + 0x3000,
            offset: 0x180,
            size: 0x80,
            file_size: 0x80,
            executable: false,
            writable: false,
            data: None,
        });

        // Fill .text with NOPs
        for off in (0..0x100).step_by(4) {
            bytes[off..off + 4].copy_from_slice(&0xD503_201F_u32.to_le_bytes());
        }
        // 0x1000: primary .pdata fn: bl 0x1020 (imm = +8)
        bytes[0x00..0x04].copy_from_slice(&0x9400_0008_u32.to_le_bytes());
        // 0x1010: fragment (in unwind_ends only, not function_starts): ret
        bytes[0x10..0x14].copy_from_slice(&0xD65F_03C0_u32.to_le_bytes());
        // 0x1020: leaf reached via bl: ret
        bytes[0x20..0x24].copy_from_slice(&0xD65F_03C0_u32.to_le_bytes());
        // 0x1030: leaf reached via .reloc DIR64 pointer: ret
        bytes[0x30..0x34].copy_from_slice(&0xD65F_03C0_u32.to_le_bytes());
        // 0x1040: 12B ARM64 ILT thunk -> target 0x1060
        //   adrp x16, 0x180001000 (imm=0 -> 0x9000_0010)
        //   add  x16, x16, #0x60  (0x9101_8210)
        //   br   x16              (0xD61F_0200)
        bytes[0x40..0x44].copy_from_slice(&0x9000_0010_u32.to_le_bytes());
        bytes[0x44..0x48].copy_from_slice(&0x9101_8210_u32.to_le_bytes());
        bytes[0x48..0x4C].copy_from_slice(&0xD61F_0200_u32.to_le_bytes());
        // 0x1060: ILT target leaf: ret
        bytes[0x60..0x64].copy_from_slice(&0xD65F_03C0_u32.to_le_bytes());

        // .rdata[0]: DIR64 pointer to 0x180001030
        bytes[0x100..0x108].copy_from_slice(&(base + 0x1030).to_le_bytes());
        // .reloc block: PageRVA=0x2000, BlockSize=12, entry=(10<<12)|0
        bytes[0x180..0x184].copy_from_slice(&0x2000_u32.to_le_bytes());
        bytes[0x184..0x188].copy_from_slice(&12_u32.to_le_bytes());
        bytes[0x188..0x18A].copy_from_slice(&(10_u16 << 12).to_le_bytes());
        layout.pe_base_relocations = Some(0x180..0x18C);

        layout.function_starts.push(base + 0x1000);
        layout.unwind_ends.insert(base + 0x1000, base + 0x1010);
        layout.unwind_ends.insert(base + 0x1010, base + 0x1014);

        let exec_secs: Vec<_> = layout.sections.iter().filter(|s| s.executable).collect();
        let (compact, extra, adrp, _) = decode_compact_sections(&layout, &bytes, &exec_secs, 0x100);
        let funcs =
            collect_functions_compact(&compact, &layout, &bytes, &bytes, &[], &[], &adrp, &extra);
        let by_start: BTreeMap<u64, &Function> = funcs.iter().map(|f| (f.start, f)).collect();

        assert_eq!(
            by_start.get(&(base + 0x1000)).map(|f| f.end),
            Some(base + 0x1014)
        );
        assert!(!by_start.contains_key(&(base + 0x1010)));
        assert!(by_start.contains_key(&(base + 0x1020)), "bl leaf missing");
        assert!(
            by_start.contains_key(&(base + 0x1030)),
            ".reloc leaf missing"
        );
        assert!(by_start.contains_key(&(base + 0x1040)), "ILT thunk missing");
        assert!(
            by_start.contains_key(&(base + 0x1060)),
            "ILT target missing"
        );
    }
}
