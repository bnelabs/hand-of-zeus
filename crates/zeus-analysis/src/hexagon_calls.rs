#![forbid(unsafe_code)]

//! Stripped Qualcomm Hexagon (`QDSP6`) function boundary recovery.
//!
//! Combines compact VLIW packet-boundary (`pp == 0b11 || pp == 0b00`) indexing with:
//! - entry-packet `allocframe` detection (resolving back to the containing packet start),
//! - packet-granular post-return / post-tail-jump leaf entry recovery guarded by
//!   forward-branch dominance and alignment `nop` skipping,
//! - tail-call (`deallocframe` + `jump`) target discovery,
//! - `.init_array`/`.fini_array`/`.data.rel.ro`/`.got`/`.rodata`/`.data` function
//!   pointer harvesting with `.rodata` switch jump-table FP suppression.

use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction, PKT_END, PKT_START};
use zeus_core::arch::{Architecture, Endian, Layout};

fn is_exec_addr(layout: &Layout, va: u64) -> bool {
    va != 0
        && va.is_multiple_of(4)
        && layout.section(va).is_some_and(|s| {
            s.executable
                && s.contains_file_address(va)
                && !s.name.contains("stubs")
                && !s.name.starts_with(".plt")
        })
}

/// Compact sorted packet-start index (`(pkt_start, pkt_end_exclusive)`), avoiding
/// multi-million-node `BTreeMap` allocations on multi-MB Qualcomm baseband images.
struct PacketIndex {
    ranges: Vec<(u64, u64)>,
}

impl PacketIndex {
    fn build(layout: &Layout, payload: Option<&[u8]>, rows: &[Instruction]) -> Self {
        let mut ranges = Vec::new();
        if let Some(bytes) = payload {
            for sec in &layout.sections {
                if !sec.executable || sec.backed_size() < 4 {
                    continue;
                }
                let sec_bytes = sec.bytes(bytes);
                let mut cur_pkt = sec.address;
                for (idx, chunk) in sec_bytes.as_chunks::<4>().0.iter().enumerate() {
                    let va = sec.address + (idx as u64) * 4;
                    let w = u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let pp = (w >> 14) & 0x3;
                    if pp == 0b11 || pp == 0b00 {
                        ranges.push((cur_pkt, va + 4));
                        cur_pkt = va + 4;
                    }
                }
                let sec_end = sec.address + ((sec_bytes.len() / 4) as u64) * 4;
                if cur_pkt < sec_end {
                    ranges.push((cur_pkt, sec_end));
                }
            }
        } else {
            let mut cur_pkt: Option<u64> = None;
            for r in rows {
                if cur_pkt.is_none() || (r.packet_flags & PKT_START) != 0 {
                    cur_pkt = Some(r.address);
                }
                let end = r.address + u64::from(r.size);
                if r.packet_flags == 0 || (r.packet_flags & PKT_END) != 0 {
                    let start = cur_pkt.take().unwrap_or(r.address);
                    ranges.push((start, end));
                }
            }
            if let Some(start) = cur_pkt
                && let Some(last) = rows.last()
            {
                ranges.push((start, last.address + u64::from(last.size)));
            }
        }
        ranges.sort_unstable_by_key(|r| r.0);
        Self { ranges }
    }

    #[inline]
    fn is_pkt_start(&self, va: u64) -> bool {
        self.ranges.binary_search_by_key(&va, |r| r.0).is_ok()
    }

    #[inline]
    fn pkt_start_of(&self, va: u64) -> u64 {
        let idx = self.ranges.partition_point(|r| r.0 <= va);
        if let Some(prev) = idx.checked_sub(1) {
            let (s, e) = self.ranges[prev];
            if va >= s && va < e {
                return s;
            }
        }
        va
    }
}

#[inline]
fn is_allocframe_insn(row: &Instruction) -> bool {
    row.mnemonic == "allocframe" || row.operands.contains("allocframe(")
}

#[inline]
fn is_deallocframe_insn(row: &Instruction) -> bool {
    row.mnemonic == "deallocframe" || row.operands.contains("deallocframe")
}

#[inline]
fn is_nop_or_pad_insn(row: &Instruction) -> bool {
    matches!(row.mnemonic.as_str(), "nop" | ".word")
}

#[inline]
fn is_return_insn(row: &Instruction) -> bool {
    row.flow == Flow::Return
}

#[inline]
fn is_uncond_jump_insn(row: &Instruction) -> bool {
    row.flow == Flow::Jump && row.target.is_some()
}

pub(crate) fn targets(
    rows: &[Instruction],
    layout: &Layout,
    payload: Option<&[u8]>,
) -> Vec<(u64, &'static str)> {
    if layout.architecture != Architecture::Hexagon || rows.is_empty() {
        return Vec::new();
    }

    let pkt_index = PacketIndex::build(layout, payload, rows);
    let mut found: BTreeMap<u64, &'static str> = BTreeMap::new();
    let mut cond_or_internal = BTreeSet::new();
    let mut call_targets = BTreeSet::new();
    let mut allocframe_pkts = BTreeSet::new();

    // Pass 0: Collect direct call targets, internal conditional/loop targets, and tail-call seeds.
    let mut i = 0usize;
    let mut prev_pkt_had_dealloc = false;
    while i < rows.len() {
        let pkt_va = pkt_index.pkt_start_of(rows[i].address);
        let mut pkt_end = i;
        while pkt_end + 1 < rows.len()
            && pkt_index.pkt_start_of(rows[pkt_end + 1].address) == pkt_va
        {
            pkt_end += 1;
        }
        let pkt_rows = &rows[i..=pkt_end];
        let pkt_has_dealloc = pkt_rows.iter().any(is_deallocframe_insn);
        if pkt_rows.iter().any(is_allocframe_insn) && is_exec_addr(layout, pkt_va) {
            allocframe_pkts.insert(pkt_va);
        }

        for r in pkt_rows {
            if r.flow == Flow::Call
                && let Some(t) = r.target
                && is_exec_addr(layout, t)
                && pkt_index.is_pkt_start(t)
            {
                call_targets.insert(t);
                found.entry(t).or_insert("Hexagon call target");
            }
            if r.flow == Flow::Conditional
                && let Some(t) = r.target
            {
                cond_or_internal.insert(t);
            }
            if r.mnemonic.starts_with("loop")
                && let Some(dt) = r.data_target
            {
                cond_or_internal.insert(dt);
            }
            if is_uncond_jump_insn(r)
                && let Some(t) = r.target
                && is_exec_addr(layout, t)
                && pkt_index.is_pkt_start(t)
            {
                if pkt_has_dealloc || prev_pkt_had_dealloc {
                    // `deallocframe; jump target` is a sibling tail-call to a separate function.
                    found.entry(t).or_insert("Hexagon tail-call target");
                } else if t > r.address && t.saturating_sub(r.address) < 0x8_000 {
                    // Forward intra-function unconditional jump (e.g. if/else join).
                    cond_or_internal.insert(t);
                }
            }
        }
        prev_pkt_had_dealloc = pkt_has_dealloc;
        i = pkt_end + 1;
    }

    // Pass 1: Entry-packet `allocframe` detection (resolving back to the packet start VA).
    for &pkt_va in &allocframe_pkts {
        if !cond_or_internal.contains(&pkt_va) {
            let pkt_idx = rows.partition_point(|x| x.address < pkt_va);
            let prev_pkt_va = pkt_idx
                .checked_sub(1)
                .map(|pi| pkt_index.pkt_start_of(rows[pi].address));
            let prev_pkt_has_cond = prev_pkt_va.is_some_and(|pp| {
                rows[..pkt_idx]
                    .iter()
                    .rev()
                    .take_while(|x| pkt_index.pkt_start_of(x.address) == pp)
                    .any(|x| x.flow == Flow::Conditional)
            });
            let prev_pkt_has_uncond_term = prev_pkt_va.is_some_and(|pp| {
                rows[..pkt_idx]
                    .iter()
                    .rev()
                    .take_while(|x| pkt_index.pkt_start_of(x.address) == pp)
                    .any(|x| matches!(x.flow, Flow::Return | Flow::Jump))
            });
            let prev_is_cond_fallthrough = pkt_idx > 0
                && rows[pkt_idx - 1].address + u64::from(rows[pkt_idx - 1].size) == pkt_va
                && prev_pkt_has_cond
                && !prev_pkt_has_uncond_term;
            if !prev_is_cond_fallthrough {
                found.entry(pkt_va).or_insert("Hexagon allocframe prologue");
            }
        }
    }

    // Pass 2: Packet-granular post-return / post-tail-jump function boundary walk.
    let mut i = 0usize;
    let mut max_fwd_target = 0u64;
    let mut saw_terminator = false;
    let mut prev_pkt_end_va = 0u64;
    let mut prev_sec_addr: Option<u64> = None;

    while i < rows.len() {
        let pkt_va = pkt_index.pkt_start_of(rows[i].address);
        let mut pkt_end = i;
        while pkt_end + 1 < rows.len()
            && pkt_index.pkt_start_of(rows[pkt_end + 1].address) == pkt_va
        {
            pkt_end += 1;
        }
        let pkt_rows = &rows[i..=pkt_end];
        let cur_sec_addr = layout.section(pkt_va).map(|s| s.address);
        let contiguous = prev_sec_addr == cur_sec_addr && prev_pkt_end_va == pkt_va;
        if !contiguous {
            max_fwd_target = 0;
            saw_terminator = false;
        } else if found.contains_key(&pkt_va) {
            max_fwd_target = 0;
        }

        let pkt_all_nop = pkt_rows.iter().all(is_nop_or_pad_insn);
        if saw_terminator && !pkt_all_nop {
            if pkt_va >= max_fwd_target
                && is_exec_addr(layout, pkt_va)
                && !cond_or_internal.contains(&pkt_va)
            {
                found
                    .entry(pkt_va)
                    .or_insert("Hexagon post-return leaf/entry");
                max_fwd_target = 0;
            }
            saw_terminator = false;
        }

        let mut pkt_has_return = false;
        let mut pkt_has_tail_jump = false;
        let pkt_has_dealloc = pkt_rows.iter().any(is_deallocframe_insn);

        for row in pkt_rows {
            if row.flow == Flow::Conditional
                && let Some(t) = row.target
                && t > row.address
                && layout.section(t).map(|s| s.address) == cur_sec_addr
                && t.saturating_sub(row.address) < 0x20_000
            {
                max_fwd_target = max_fwd_target.max(t);
            }
            if row.mnemonic.starts_with("loop")
                && let Some(dt) = row.data_target
                && dt > row.address
                && dt.saturating_sub(row.address) < 0x20_000
            {
                max_fwd_target = max_fwd_target.max(dt);
            }
            if is_return_insn(row) {
                pkt_has_return = true;
            } else if is_uncond_jump_insn(row)
                && let Some(t) = row.target
            {
                let tail_like = pkt_has_dealloc
                    || (t < row.address && call_targets.contains(&t))
                    || (t > row.address && t.saturating_sub(row.address) >= 0x8_000);
                if tail_like || row.address >= max_fwd_target {
                    pkt_has_tail_jump = true;
                } else if t > row.address
                    && layout.section(t).map(|s| s.address) == cur_sec_addr
                    && t.saturating_sub(row.address) < 0x8_000
                {
                    max_fwd_target = max_fwd_target.max(t);
                }
            }
        }

        if pkt_has_return || pkt_has_tail_jump {
            saw_terminator = true;
        } else if !pkt_all_nop {
            saw_terminator = false;
        }

        prev_pkt_end_va = rows[pkt_end].address + u64::from(rows[pkt_end].size);
        prev_sec_addr = cur_sec_addr;
        i = pkt_end + 1;
    }

    // Pass 3: `.init_array` / `.fini_array` / `.data.rel.ro` / `.got` / `.rodata` / `.data`
    // function pointers, filtering contiguous `.rodata` switch jump tables.
    if let Some(bytes) = payload {
        for sec in &layout.sections {
            if sec.executable || sec.backed_size() < 4 {
                continue;
            }
            let is_init_fini = matches!(
                sec.name.as_str(),
                ".init_array" | ".fini_array" | ".preinit_array" | ".ctors" | ".dtors"
            ) || sec.name.starts_with(".init_array.")
                || sec.name.starts_with(".fini_array.");
            let is_ptr_table = is_init_fini
                || sec.name.starts_with(".data.rel.ro")
                || sec.name.starts_with(".got")
                || sec.name.starts_with(".rodata")
                || sec.name.starts_with(".data");
            if !is_ptr_table {
                continue;
            }
            let is_rodata = sec.name.starts_with(".rodata");
            let chunks = sec.bytes(bytes).as_chunks::<4>().0;
            let mut idx = 0usize;
            while idx < chunks.len() {
                let raw = match layout.endian {
                    Endian::Little => u32::from_le_bytes(chunks[idx]),
                    Endian::Big => u32::from_be_bytes(chunks[idx]),
                };
                let va = u64::from(raw);
                if !(is_exec_addr(layout, va)
                    && pkt_index.is_pkt_start(va)
                    && !cond_or_internal.contains(&va)
                    && rows.binary_search_by_key(&va, |r| r.address).is_ok())
                {
                    idx += 1;
                    continue;
                }

                // Detect contiguous `.rodata` jump-table runs (`>= 3` close non-prologue pointers).
                if is_rodata {
                    let mut run_end = idx + 1;
                    let mut min_t = va;
                    let mut max_t = va;
                    let mut any_prologue_or_call =
                        allocframe_pkts.contains(&va) || call_targets.contains(&va);
                    while run_end < chunks.len() {
                        let nraw = match layout.endian {
                            Endian::Little => u32::from_le_bytes(chunks[run_end]),
                            Endian::Big => u32::from_be_bytes(chunks[run_end]),
                        };
                        let nva = u64::from(nraw);
                        if !(is_exec_addr(layout, nva) && pkt_index.is_pkt_start(nva)) {
                            break;
                        }
                        min_t = min_t.min(nva);
                        max_t = max_t.max(nva);
                        if allocframe_pkts.contains(&nva) || call_targets.contains(&nva) {
                            any_prologue_or_call = true;
                        }
                        run_end += 1;
                    }
                    let run_len = run_end - idx;
                    if run_len >= 3
                        && !any_prologue_or_call
                        && max_t.saturating_sub(min_t) < 0x8_000
                    {
                        idx = run_end;
                        continue;
                    }
                }

                let label = if is_init_fini {
                    "Hexagon init/fini array entry"
                } else {
                    "Hexagon data pointer entry"
                };
                found.entry(va).or_insert(label);
                idx += 1;
            }
        }
    }

    found.into_iter().collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_arch::decode::Decoder;
    use zeus_core::arch::Section;

    fn decode_sec(words: &[u32], base: u64) -> (Layout, Vec<u8>, Vec<Instruction>) {
        let mut bytes = Vec::with_capacity(words.len() * 4);
        for w in words {
            bytes.extend_from_slice(&w.to_le_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::Hexagon, Endian::Little, 32);
        layout.sections.push(Section {
            group: "Code".into(),
            name: ".text".into(),
            address: base,
            size: bytes.len() as u64,
            offset: 0,
            file_size: bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let mut dec = Decoder::new(Architecture::Hexagon, Endian::Little).unwrap();
        let mut rows = Vec::new();
        dec.section(&bytes, base, 4096, &mut rows);
        (layout, bytes, rows)
    }

    #[test]
    fn mid_packet_return_recovers_following_leaf_function() {
        // fn1 @ 0x1000: { r0 = r1; jumpr r31 } (wait: `jumpr r31` word 0, `r0 = #1` word 1)
        // fn2 @ 0x1008: { r0 = #2; jumpr r31 }
        // 0x529f_4000 = jumpr r31 (pp=01), 0x7800_c020 = r0 = #1 (pp=11), 0x5020_3fc0 = duplex r0=#2; jumpr r31
        let words = [0x529F_4000u32, 0x7800_C020, 0x2804_3FC0];
        let (layout, bytes, rows) = decode_sec(&words, 0x1000);
        let found = targets(&rows, &layout, Some(&bytes));
        assert!(
            found.iter().any(|&(va, _)| va == 0x1008),
            "expected leaf @ 0x1008 after mid-packet return, got: {found:?}"
        );
    }

    #[test]
    fn rodata_switch_jump_table_does_not_create_false_functions() {
        // fn @ 0x1000: nop; nop; nop; nop; jumpr r31 (case labels @ 0x1004, 0x1008, 0x100c)
        let words = [
            0x7F00_C000u32,
            0x7F00_C000,
            0x7F00_C000,
            0x7F00_C000,
            0x529F_C000,
        ];
        let (mut layout, mut bytes, rows) = decode_sec(&words, 0x1000);
        let ro_off = bytes.len();
        for target_va in [0x1004u32, 0x1008, 0x100c] {
            bytes.extend_from_slice(&target_va.to_le_bytes());
        }
        layout.sections.push(Section {
            group: "Data".into(),
            name: ".rodata".into(),
            address: 0x2000,
            size: 12,
            offset: ro_off,
            file_size: 12,
            executable: false,
            writable: false,
            data: None,
        });
        let found = targets(&rows, &layout, Some(&bytes));
        assert!(
            !found
                .iter()
                .any(|&(va, _)| matches!(va, 0x1004 | 0x1008 | 0x100c)),
            "switch jump table entries must not be promoted to functions: {found:?}"
        );
    }

    #[test]
    fn tail_call_after_deallocframe_recovers_callee_target() {
        // fn1 @ 0x1000: deallocframe; jump 0x1010 (word 0=0x901e_401e, word 1=0x5800_c008 -> +4*4=0x10)
        // padding @ 0x1008..0x1010: nop; nop
        // fn2 @ 0x1010: r0 = #0; jumpr r31
        let words = [
            0x901E_401Eu32,
            0x5800_C008,
            0x7F00_C000,
            0x7F00_C000,
            0x2800_3FC0,
        ];
        let (layout, bytes, rows) = decode_sec(&words, 0x1000);
        let found = targets(&rows, &layout, Some(&bytes));
        assert!(
            found
                .iter()
                .any(|&(va, lbl)| va == 0x1010 && lbl.contains("tail")),
            "expected tail-call target @ 0x1010, got: {found:?}"
        );
    }
}
