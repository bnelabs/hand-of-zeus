#![forbid(unsafe_code)]

use super::read_u32_endian;
use crate::{Analysis, analysis::Function, ecu_workspace::ipc_values::calibration_call_sites};
use std::{
    collections::{BTreeMap, BTreeSet},
    ops::Range,
};
use zeus_arch::decode::{Flow, Instruction, signed_immediate};
use zeus_core::arch::{Architecture, arm32_register};
use zeus_firmware::automotive::A2lDataType;

#[derive(Debug, Eq, PartialEq)]
pub(super) struct DefaultCopy {
    pub(super) call_site: u64,
    pub(super) caller_fn: Option<u64>,
    pub(super) destination: Range<u64>,
    pub(super) source: u64,
    pub(super) elem_count: usize,
    pub(super) source_datatype: Option<A2lDataType>,
    dest_stride: u64,
    pub(super) source_stride: u64,
}

impl DefaultCopy {
    pub(super) fn source_address(&self, destination: u64) -> Option<u64> {
        if !self.destination.contains(&destination) {
            return None;
        }
        let offset = destination - self.destination.start;
        if self.dest_stride == self.source_stride {
            Some(self.source + offset)
        } else if self.dest_stride > 0 && offset.is_multiple_of(self.dest_stride) {
            Some(self.source + (offset / self.dest_stride) * self.source_stride)
        } else {
            None
        }
    }

    pub(super) fn contains(&self, extent: Range<u64>) -> bool {
        if extent.start < self.source || extent.end < extent.start {
            return false;
        }
        let elem_count = (self.destination.end - self.destination.start) / self.dest_stride.max(1);
        let max_src_bytes = elem_count.saturating_mul(self.source_stride.max(1));
        extent.end - self.source <= max_src_bytes
    }
}

#[derive(Clone, Copy)]
struct CopyHelperSpec {
    unit_in_bytes: bool,
    source_stride: u64,
    dest_stride: u64,
    source_datatype: Option<A2lDataType>,
    /// True when the helper uses (src, dst, [count]) instead of (dst, src, [count]).
    src_first: bool,
    /// Fixed element count for compile-time constant loops or unrolled helpers.
    fixed_count: Option<u64>,
}

pub(super) fn default_copies(analysis: &Analysis) -> Vec<DefaultCopy> {
    let mut routines: BTreeMap<u64, CopyHelperSpec> = BTreeMap::new();
    for function in &analysis.functions {
        let arch = analysis.layout.architecture_at(function.start);
        let rows = &analysis.instructions[analysis.instruction_range(function.start, function.end)];
        if let Some(spec) = classify_copy_helper(arch, &function.name, rows) {
            routines.insert(function.start, spec);
        }
    }
    let unit = u64::from(analysis.layout.address_unit_bytes().max(1));
    let mut out: Vec<DefaultCopy> = if routines.is_empty() {
        Vec::new()
    } else {
        calibration_call_sites(analysis, &routines.keys().copied().collect())
            .into_iter()
            .filter_map(|site| {
                let spec = *routines.get(&site.target)?;
                let (dst, src, elems) = if let Some(fixed) = spec.fixed_count {
                    let [Some(a0), Some(a1), ..] = site.arguments.as_slice() else {
                        return None;
                    };
                    if spec.src_first {
                        (*a1, *a0, fixed)
                    } else {
                        (*a0, *a1, fixed)
                    }
                } else {
                    let (dst, src, count) = if spec.src_first {
                        let [Some(src), Some(dst), Some(count), ..] = site.arguments.as_slice()
                        else {
                            return None;
                        };
                        (*dst, *src, *count)
                    } else {
                        let [Some(dst), Some(src), Some(count), ..] = site.arguments.as_slice()
                        else {
                            return None;
                        };
                        (*dst, *src, *count)
                    };
                    let elems = if spec.unit_in_bytes {
                        count.checked_div(spec.source_stride.max(1))?
                    } else {
                        count
                    };
                    (dst, src, elems)
                };
                let elem_count = usize::try_from(elems).ok()?;
                if elem_count == 0 {
                    return None;
                }
                let dst_bytes = elems.checked_mul(spec.dest_stride)?;
                let src_bytes = elems.checked_mul(spec.source_stride)?;
                let dst_units = dst_bytes.div_ceil(unit).max(1);
                let src_units = src_bytes.div_ceil(unit).max(1);
                let end = dst.checked_add(dst_units)?;
                let last = src.checked_add(src_units.checked_sub(1)?)?;
                let destination = analysis.layout.section(dst)?;
                let source = analysis.layout.section(src)?;
                if !destination.writable
                    || !destination.contains(end - 1)
                    || source.writable
                    || !analysis.layout.contains_file_address(source, last)
                {
                    return None;
                }
                let caller_fn = analysis.function(site.address).map(|f| f.start);
                Some(DefaultCopy {
                    call_site: site.address,
                    caller_fn,
                    destination: dst..end,
                    source: src,
                    elem_count,
                    source_datatype: spec.source_datatype,
                    dest_stride: spec.dest_stride,
                    source_stride: spec.source_stride,
                })
            })
            .collect()
    };

    let mut seen: BTreeSet<(u64, u64)> = out
        .iter()
        .map(|c| (c.source, c.destination.start))
        .collect();
    for function in &analysis.functions {
        let arch = analysis.layout.architecture_at(function.start);
        if matches!(arch, Architecture::Arm | Architecture::Thumb) {
            let rows =
                &analysis.instructions[analysis.instruction_range(function.start, function.end)];
            for copy in inline_function_copies(analysis, function, rows, unit) {
                if seen.insert((copy.source, copy.destination.start)) {
                    out.push(copy);
                }
            }
        }
    }
    out
}

fn parse_u64_imm(tok: &str) -> Option<u64> {
    let clean = tok.trim().trim_start_matches(['#', '$']).trim();
    if let Some(hex) = clean
        .strip_prefix("0x")
        .or_else(|| clean.strip_prefix("0X"))
    {
        u64::from_str_radix(hex, 16).ok()
    } else {
        clean.parse::<u64>().ok()
    }
}

fn read_ro_word32(analysis: &Analysis, va: u64, unit: u64) -> Option<u32> {
    let sec = analysis.layout.section(va)?;
    if sec.writable
        || !analysis
            .layout
            .contains_file_address(sec, va.checked_add(3u64.div_ceil(unit))?)
    {
        return None;
    }
    let off = usize::try_from((va - sec.address).checked_mul(unit)?).ok()?;
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    read_u32_endian(sec.bytes(payload), off, analysis.layout.endian)
}

/// Detect tailcall-merged or inlined constant-pointer copy/convert sequences within a
/// single function (e.g., `.init_array` constructor tailcalling an unrolled template helper).
fn inline_function_copies(
    analysis: &Analysis,
    function: &Function,
    rows: &[Instruction],
    unit: u64,
) -> Vec<DefaultCopy> {
    if rows.is_empty() || rows.len() > 220 {
        return Vec::new();
    }
    let has_vcvt = rows.iter().any(|r| mnemonic(r).starts_with("vcvt"));
    let mut movw_lo: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    let mut reg_const: BTreeMap<String, u64> = BTreeMap::new();
    let mut rom_reads: BTreeMap<u64, Vec<(u64, u64, A2lDataType)>> = BTreeMap::new();
    let mut ram_writes: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();

    for (idx, row) in rows.iter().enumerate() {
        let m = mnemonic(row);
        if let Some((base, disp)) = parse_mem_base_disp(&row.operands)
            && disp >= 0
            && let Some(&base_va) = reg_const.get(&base)
            && let Some(sec) = analysis.layout.section(base_va)
        {
            if !sec.writable && !sec.executable {
                let info = match m {
                    "ldrb" => Some((1, A2lDataType::U8)),
                    "ldrsb" => Some((1, A2lDataType::I8)),
                    "ldrh" => Some((2, A2lDataType::U16)),
                    "ldrsh" => Some((2, A2lDataType::I16)),
                    "ldr" | "vldr" | "vldr.32" => Some((4, A2lDataType::F32)),
                    _ => None,
                };
                if let Some((stride, dt)) = info {
                    rom_reads
                        .entry(base_va)
                        .or_default()
                        .push((disp as u64, stride, dt));
                }
            } else if sec.writable {
                let stride = match m {
                    "strb" => Some(1),
                    "strh" => Some(2),
                    "str" | "vstr" | "vstr.32" => Some(4),
                    _ => None,
                };
                if let Some(s) = stride {
                    ram_writes
                        .entry(base_va)
                        .or_default()
                        .push((disp as u64, s));
                }
            }
        }

        // Update constant register tracking after recording any memory use at the old value
        if let Some(pool) = row.data_target
            && m.starts_with("ldr")
            && let Some((dst, _)) = row.operands.split_once(',')
        {
            let reg = arm32_register(dst);
            if let Some(word) = read_ro_word32(analysis, pool, unit) {
                reg_const.insert(reg, u64::from(word));
            } else {
                reg_const.remove(&reg);
            }
        } else if matches!(m, "mov" | "movs" | "movw")
            && let Some((dst, imm)) = row.operands.split_once(',')
        {
            let reg = arm32_register(dst);
            reg_const.remove(&reg);
            if let Some(lo) = parse_u64_imm(imm) {
                movw_lo.insert(reg, (lo & 0xFFFF, idx));
            }
        } else if m == "movt"
            && let Some((dst, imm)) = row.operands.split_once(',')
        {
            let reg = arm32_register(dst);
            if let Some(hi) = parse_u64_imm(imm)
                && let Some(&(lo, lo_idx)) = movw_lo.get(&reg)
                && idx.saturating_sub(lo_idx) <= 24
            {
                reg_const.insert(reg, ((hi & 0xFFFF) << 16) | lo);
            }
        } else if !matches!(
            m,
            "cmp"
                | "cmn"
                | "tst"
                | "teq"
                | "str"
                | "strb"
                | "strh"
                | "vstr"
                | "push"
                | "stmdb"
                | "stmia"
                | "cbz"
                | "cbnz"
                | "b"
                | "bl"
                | "bx"
        ) && let Some((dst, _)) = row.operands.split_once(',')
        {
            let reg = arm32_register(dst);
            reg_const.remove(&reg);
        }
    }

    let mut out = Vec::new();
    for (&rom_va, reads) in &rom_reads {
        if reads.len() < 4 {
            continue;
        }
        let (src_stride, src_dt) = (reads[0].1, reads[0].2);
        if !reads
            .iter()
            .all(|&(_, s, dt)| s == src_stride && dt == src_dt)
        {
            continue;
        }
        let mut r_offs: Vec<u64> = reads.iter().map(|&(o, _, _)| o).collect();
        r_offs.sort_unstable();
        r_offs.dedup();
        let n = r_offs.len();
        if n < 4
            || !r_offs
                .iter()
                .enumerate()
                .all(|(i, &o)| o == (i as u64) * src_stride)
        {
            continue;
        }
        for (&ram_va, writes) in &ram_writes {
            if writes.len() < n {
                continue;
            }
            let dst_stride = writes[0].1;
            if !writes.iter().all(|&(_, s)| s == dst_stride) {
                continue;
            }
            let mut w_offs: Vec<u64> = writes.iter().map(|&(o, _)| o).collect();
            w_offs.sort_unstable();
            w_offs.dedup();
            if w_offs.len() != n
                || !w_offs
                    .iter()
                    .enumerate()
                    .all(|(i, &o)| o == (i as u64) * dst_stride)
            {
                continue;
            }
            if has_vcvt && dst_stride == 4 && src_stride <= 4
                || (!has_vcvt && src_stride == dst_stride)
            {
                let src_units = ((n as u64) * src_stride).div_ceil(unit).max(1);
                let dst_units = ((n as u64) * dst_stride).div_ceil(unit).max(1);
                let Some(end) = ram_va.checked_add(dst_units) else {
                    continue;
                };
                let Some(last) = rom_va.checked_add(src_units.saturating_sub(1)) else {
                    continue;
                };
                let Some(dest_sec) = analysis.layout.section(ram_va) else {
                    continue;
                };
                let Some(src_sec) = analysis.layout.section(rom_va) else {
                    continue;
                };
                if dest_sec.writable
                    && dest_sec.contains(end - 1)
                    && !src_sec.writable
                    && analysis.layout.contains_file_address(src_sec, last)
                {
                    out.push(DefaultCopy {
                        call_site: function.start,
                        caller_fn: Some(function.start),
                        destination: ram_va..end,
                        source: rom_va,
                        elem_count: n,
                        source_datatype: has_vcvt.then_some(src_dt),
                        dest_stride: dst_stride,
                        source_stride: src_stride,
                    });
                }
            }
        }
    }
    out
}

fn classify_copy_helper(
    arch: Architecture,
    name: &str,
    rows: &[Instruction],
) -> Option<CopyHelperSpec> {
    if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        if let Some(stride) = copy_stride(rows) {
            return Some(CopyHelperSpec {
                unit_in_bytes: false,
                source_stride: stride,
                dest_stride: stride,
                source_datatype: None,
                src_first: false,
                fixed_count: None,
            });
        }
        if let Some(spec) = arm_thumb_general_copy_or_convert(name, rows) {
            return Some(spec);
        }
    }
    match arch {
        Architecture::TriCore => tricore_copy_helper(rows),
        Architecture::PowerPc32 | Architecture::PowerPcVle => ppc_copy_helper(rows),
        Architecture::Rh850 => rh850_copy_helper(rows),
        Architecture::TiC28x => c28x_copy_helper(rows),
        _ => None,
    }
}

fn mnemonic(row: &Instruction) -> &str {
    row.mnemonic.trim_end_matches(".w").trim_end_matches(".n")
}

fn post_increment(row: &Instruction, base: &str, stride: i64) -> Option<String> {
    let (register, address) = row.operands.split_once(',')?;
    let (base_operand, increment) = address.trim().split_once("],")?;
    if arm32_register(base_operand.strip_prefix('[')?) != base
        || signed_immediate(increment) != Some(stride)
    {
        return None;
    }
    Some(arm32_register(register))
}

// Require a counted copy with identical load/store widths and no side effects
// besides writes to the destination. Each iteration consumes one element.
fn copy_stride(rows: &[Instruction]) -> Option<u64> {
    let [zero, load, store, decrement, repeat, exit] = rows.get(..6)? else {
        return None;
    };
    if !rows[..6]
        .windows(2)
        .all(|pair| pair[0].address.checked_add(u64::from(pair[0].size)) == Some(pair[1].address))
    {
        return None;
    }
    let (store_mnemonic, stride) = match mnemonic(load) {
        "ldrb" => ("strb", 1),
        "ldrh" => ("strh", 2),
        "ldr" => ("str", 4),
        _ => return None,
    };
    let temporary = post_increment(load, "r1", stride)?;
    if !matches!(temporary.as_str(), "r3" | "r12")
        || mnemonic(store) != store_mnemonic
        || post_increment(store, "r0", stride)? != temporary
    {
        return None;
    }
    let (counter, amount) = decrement.operands.split_once(',')?;
    (mnemonic(zero) == "cbz"
        && zero
            .operands
            .split(',')
            .next()
            .is_some_and(|reg| arm32_register(reg) == "r2")
        && zero.target == Some(exit.address)
        && mnemonic(decrement) == "subs"
        && arm32_register(counter) == "r2"
        && signed_immediate(amount) == Some(1)
        && mnemonic(repeat) == "b.ne"
        && repeat.target == Some(load.address)
        && exit.flow == Flow::Return
        && mnemonic(exit) == "bx"
        && arm32_register(&exit.operands) == "lr")
        .then_some(stride as u64)
}

fn parse_mem_base_disp(operands: &str) -> Option<(String, i64)> {
    let start = operands.find('[')?;
    let end = operands[start + 1..].find(']')?;
    let inside = &operands[start + 1..start + 1 + end];
    let after = operands[start + 1 + end + 1..].trim();
    if after.starts_with(',') {
        // Post-increment forms `[r0], #2` are counted/looped, not static displacements.
        return None;
    }
    if let Some((base_tok, disp_tok)) = inside.split_once(',') {
        let base = arm32_register(base_tok);
        let disp = signed_immediate(disp_tok)?;
        Some((base, disp))
    } else {
        Some((arm32_register(inside), 0))
    }
}

fn infer_fixed_loop_count(rows: &[Instruction], src_stride: u64, dst_stride: u64) -> Option<u64> {
    let mut mov_imms: BTreeMap<String, i64> = BTreeMap::new();
    let mut subs_step: BTreeMap<String, i64> = BTreeMap::new();
    let mut cmp_vals: BTreeMap<String, i64> = BTreeMap::new();
    let mut end_bytes: Option<u64> = None;
    for r in rows {
        let m = mnemonic(r);
        if matches!(m, "mov" | "movs")
            && let Some((reg, imm)) = r.operands.split_once(',')
            && let Some(val) = signed_immediate(imm)
        {
            mov_imms.insert(arm32_register(reg), val);
        } else if matches!(m, "sub" | "subs")
            && let Some((reg, rest)) = r.operands.split_once(',')
            && let Some(step) = signed_immediate(rest.split(',').next_back().unwrap_or(rest))
        {
            subs_step.insert(arm32_register(reg), step);
        } else if matches!(m, "add" | "adds")
            && let Some((dst, rest)) = r.operands.split_once(',')
            && let Some((base, imm)) = rest.split_once(',')
            && matches!(arm32_register(base).as_str(), "r0" | "r1")
            && let Some(bytes) = signed_immediate(imm)
            && bytes > 0
            && arm32_register(dst) != arm32_register(base)
        {
            end_bytes = Some(bytes as u64);
        } else if m == "cmp"
            && let Some((reg, rhs)) = r.operands.split_once(',')
            && let Some(lim) = signed_immediate(rhs)
        {
            cmp_vals.insert(arm32_register(reg), lim);
        }
    }
    for (reg, &val) in &mov_imms {
        if (2..=4096).contains(&val) && subs_step.get(reg) == Some(&1) {
            return Some(val as u64);
        }
    }
    for &lim in cmp_vals.values() {
        if (2..=4096).contains(&lim) {
            return Some(lim as u64);
        }
        if lim > 0 {
            let l = lim as u64;
            if src_stride > 1
                && l.is_multiple_of(src_stride)
                && (2..=4096).contains(&(l / src_stride))
            {
                return Some(l / src_stride);
            }
            if dst_stride > 1
                && l.is_multiple_of(dst_stride)
                && (2..=4096).contains(&(l / dst_stride))
            {
                return Some(l / dst_stride);
            }
        }
    }
    if let Some(bytes) = end_bytes {
        let stride = src_stride.max(1);
        if bytes.is_multiple_of(stride) && (2..=4096).contains(&(bytes / stride)) {
            return Some(bytes / stride);
        }
    }
    None
}

fn unrolled_copy_or_convert(rows: &[Instruction]) -> Option<CopyHelperSpec> {
    if rows.len() > 160
        || !rows.iter().any(|r| r.flow == Flow::Return)
        || rows
            .iter()
            .any(|r| matches!(r.flow, Flow::Call | Flow::Conditional))
    {
        return None;
    }
    let has_vcvt = rows.iter().any(|r| mnemonic(r).starts_with("vcvt"));
    for (src_reg, dst_reg, src_first) in [("r0", "r1", true), ("r1", "r0", false)] {
        let mut src_accesses: Vec<(u64, u64, A2lDataType)> = Vec::new();
        let mut dst_accesses: Vec<(u64, u64)> = Vec::new();
        for r in rows {
            let m = mnemonic(r);
            if let Some((base, disp)) = parse_mem_base_disp(&r.operands)
                && disp >= 0
            {
                if base == src_reg {
                    let info = match m {
                        "ldrb" => Some((1, A2lDataType::U8)),
                        "ldrsb" => Some((1, A2lDataType::I8)),
                        "ldrh" => Some((2, A2lDataType::U16)),
                        "ldrsh" => Some((2, A2lDataType::I16)),
                        "ldr" | "vldr" | "vldr.32" => Some((4, A2lDataType::F32)),
                        _ => None,
                    };
                    if let Some((stride, dt)) = info {
                        src_accesses.push((disp as u64, stride, dt));
                    }
                } else if base == dst_reg {
                    let stride = match m {
                        "strb" => Some(1),
                        "strh" => Some(2),
                        "str" | "vstr" | "vstr.32" => Some(4),
                        _ => None,
                    };
                    if let Some(s) = stride {
                        dst_accesses.push((disp as u64, s));
                    }
                }
            }
        }
        if src_accesses.len() < 4 || dst_accesses.len() < 4 {
            continue;
        }
        let (src_stride, src_dt) = (src_accesses[0].1, src_accesses[0].2);
        let dst_stride = dst_accesses[0].1;
        if !src_accesses
            .iter()
            .all(|&(_, s, dt)| s == src_stride && dt == src_dt)
            || !dst_accesses.iter().all(|&(_, s)| s == dst_stride)
        {
            continue;
        }
        let mut src_offs: Vec<u64> = src_accesses.iter().map(|&(o, _, _)| o).collect();
        let mut dst_offs: Vec<u64> = dst_accesses.iter().map(|&(o, _)| o).collect();
        src_offs.sort_unstable();
        src_offs.dedup();
        dst_offs.sort_unstable();
        dst_offs.dedup();
        let n = src_offs.len();
        if n < 4 || dst_offs.len() != n {
            continue;
        }
        let src_ok = src_offs
            .iter()
            .enumerate()
            .all(|(i, &o)| o == (i as u64) * src_stride);
        let dst_ok = dst_offs
            .iter()
            .enumerate()
            .all(|(i, &o)| o == (i as u64) * dst_stride);
        if !src_ok || !dst_ok {
            continue;
        }
        if has_vcvt && dst_stride == 4 && src_stride <= 4 {
            return Some(CopyHelperSpec {
                unit_in_bytes: false,
                source_stride: src_stride,
                dest_stride: dst_stride,
                source_datatype: Some(src_dt),
                src_first,
                fixed_count: Some(n as u64),
            });
        }
        if !has_vcvt && src_stride == dst_stride {
            return Some(CopyHelperSpec {
                unit_in_bytes: false,
                source_stride: src_stride,
                dest_stride: dst_stride,
                source_datatype: None,
                src_first,
                fixed_count: Some(n as u64),
            });
        }
    }
    None
}

fn arm_thumb_general_copy_or_convert(name: &str, rows: &[Instruction]) -> Option<CopyHelperSpec> {
    if rows.len() > 160 {
        return None;
    }
    let lower = name.to_ascii_lowercase();
    if matches!(
        lower.as_str(),
        "memcpy" | "__aeabi_memcpy" | "__aeabi_memcpy4" | "__aeabi_memcpy8"
    ) {
        return Some(CopyHelperSpec {
            unit_in_bytes: true,
            source_stride: 1,
            dest_stride: 1,
            source_datatype: None,
            src_first: false,
            fixed_count: None,
        });
    }
    let has_backedge = rows
        .iter()
        .any(|r| r.flow == Flow::Conditional && r.target.is_some_and(|t| t < r.address));
    if !has_backedge {
        return unrolled_copy_or_convert(rows);
    }
    if rows.len() > 96 {
        return None;
    }
    let has_return = rows.iter().any(|r| r.flow == Flow::Return);
    if !has_return || rows.iter().any(|r| r.flow == Flow::Call) {
        return None;
    }

    // Detect typed conversion/scaling loop in both (dst=r0, src=r1) and (src=r0, dst=r1) orders.
    let has_vcvt = rows.iter().any(|r| mnemonic(r).starts_with("vcvt"));
    for (src_reg, dst_reg, src_first) in [("r1", "r0", false), ("r0", "r1", true)] {
        let mut src_type = None;
        let mut dst_stride = None;
        for r in rows {
            let m = mnemonic(r);
            let src_needle = format!("[{src_reg}");
            let dst_needle = format!("[{dst_reg}");
            if r.operands.contains(&src_needle) || r.operands.contains(&format!("{src_reg},")) {
                match m {
                    "ldrb" => src_type = Some((1, A2lDataType::U8)),
                    "ldrsb" => src_type = Some((1, A2lDataType::I8)),
                    "ldrh" => src_type = Some((2, A2lDataType::U16)),
                    "ldrsh" => src_type = Some((2, A2lDataType::I16)),
                    "ldr" | "vldr" | "vldr.32" => src_type = Some((4, A2lDataType::F32)),
                    _ => {}
                }
            }
            if r.operands.contains(&dst_needle) || r.operands.contains(&format!("{dst_reg},")) {
                match m {
                    "strb" => dst_stride = Some(1),
                    "strh" => dst_stride = Some(2),
                    "str" | "vstr" | "vstr.32" => dst_stride = Some(4),
                    _ => {}
                }
            }
        }
        if let (Some((src_stride, dt)), Some(d_stride)) = (src_type, dst_stride) {
            let fixed_count = infer_fixed_loop_count(rows, src_stride, d_stride);
            if src_first && fixed_count.is_none() {
                continue;
            }
            if has_vcvt && d_stride == 4 && src_stride <= 4 {
                return Some(CopyHelperSpec {
                    unit_in_bytes: false,
                    source_stride: src_stride,
                    dest_stride: d_stride,
                    source_datatype: Some(dt),
                    src_first,
                    fixed_count,
                });
            }
            if src_stride == d_stride && !has_vcvt {
                return Some(CopyHelperSpec {
                    unit_in_bytes: false,
                    source_stride: src_stride,
                    dest_stride: d_stride,
                    source_datatype: None,
                    src_first,
                    fixed_count,
                });
            }
        }
    }
    None
}

fn tricore_copy_helper(rows: &[Instruction]) -> Option<CopyHelperSpec> {
    if rows.len() > 32
        || !rows.iter().any(|r| r.flow == Flow::Return)
        || !rows.iter().any(|r| {
            r.mnemonic == "loop"
                || (r.flow == Flow::Conditional && r.target.is_some_and(|t| t < r.address))
        })
    {
        return None;
    }
    let mut load_w = None;
    let mut store_w = None;
    for r in rows {
        match r.mnemonic.as_str() {
            "ld.b" | "ld.bu" if r.operands.contains("[a5]") => load_w = Some(1),
            "ld.h" | "ld.hu" if r.operands.contains("[a5]") => load_w = Some(2),
            "ld.w" if r.operands.contains("[a5]") => load_w = Some(4),
            "st.b" if r.operands.contains("[a4]") => store_w = Some(1),
            "st.h" if r.operands.contains("[a4]") => store_w = Some(2),
            "st.w" if r.operands.contains("[a4]") => store_w = Some(4),
            _ => {}
        }
    }
    let (lw, sw) = (load_w?, store_w?);
    (lw == sw).then_some(CopyHelperSpec {
        unit_in_bytes: false,
        source_stride: lw,
        dest_stride: sw,
        source_datatype: None,
        src_first: false,
        fixed_count: None,
    })
}

fn ppc_copy_helper(rows: &[Instruction]) -> Option<CopyHelperSpec> {
    if rows.len() > 32
        || !rows.iter().any(|r| r.flow == Flow::Return)
        || !rows.iter().any(|r| {
            r.mnemonic.contains("bdnz")
                || (r.flow == Flow::Conditional && r.target.is_some_and(|t| t < r.address))
        })
    {
        return None;
    }
    let mut load_w = None;
    let mut store_w = None;
    for r in rows {
        let m = r.mnemonic.as_str();
        if r.operands.contains("(r4)") {
            if m.starts_with("lbz") || m.starts_with("e_lbz") || m.starts_with("se_lbz") {
                load_w = Some(1);
            } else if m.starts_with("lhz") || m.starts_with("e_lhz") || m.starts_with("se_lhz") {
                load_w = Some(2);
            } else if m.starts_with("lwz") || m.starts_with("e_lwz") || m.starts_with("se_lwz") {
                load_w = Some(4);
            }
        }
        if r.operands.contains("(r3)") {
            if m.starts_with("stb") || m.starts_with("e_stb") || m.starts_with("se_stb") {
                store_w = Some(1);
            } else if m.starts_with("sth") || m.starts_with("e_sth") || m.starts_with("se_sth") {
                store_w = Some(2);
            } else if m.starts_with("stw") || m.starts_with("e_stw") || m.starts_with("se_stw") {
                store_w = Some(4);
            }
        }
    }
    let (lw, sw) = (load_w?, store_w?);
    (lw == sw).then_some(CopyHelperSpec {
        unit_in_bytes: false,
        source_stride: lw,
        dest_stride: sw,
        source_datatype: None,
        src_first: false,
        fixed_count: None,
    })
}

fn rh850_copy_helper(rows: &[Instruction]) -> Option<CopyHelperSpec> {
    if rows.len() > 32
        || !rows.iter().any(|r| r.flow == Flow::Return)
        || !rows
            .iter()
            .any(|r| r.flow == Flow::Conditional && r.target.is_some_and(|t| t < r.address))
    {
        return None;
    }
    let mut load_w = None;
    let mut store_w = None;
    for r in rows {
        let m = r.mnemonic.as_str();
        if r.operands.contains("[r7]") {
            if matches!(m, "ld.b" | "ld.bu" | "sld.b" | "sld.bu") {
                load_w = Some(1);
            } else if matches!(m, "ld.h" | "ld.hu" | "sld.h" | "sld.hu") {
                load_w = Some(2);
            } else if matches!(m, "ld.w" | "sld.w") {
                load_w = Some(4);
            }
        }
        if r.operands.contains("[r6]") {
            if matches!(m, "st.b" | "sst.b") {
                store_w = Some(1);
            } else if matches!(m, "st.h" | "sst.h") {
                store_w = Some(2);
            } else if matches!(m, "st.w" | "sst.w") {
                store_w = Some(4);
            }
        }
    }
    let (lw, sw) = (load_w?, store_w?);
    (lw == sw).then_some(CopyHelperSpec {
        unit_in_bytes: false,
        source_stride: lw,
        dest_stride: sw,
        source_datatype: None,
        src_first: false,
        fixed_count: None,
    })
}

fn c28x_copy_helper(rows: &[Instruction]) -> Option<CopyHelperSpec> {
    if rows.len() > 32
        || !rows.iter().any(|r| r.flow == Flow::Return)
        || !rows.iter().any(|r| {
            r.mnemonic == "rpt"
                || r.mnemonic == "banz"
                || (r.flow == Flow::Conditional && r.target.is_some_and(|t| t < r.address))
        })
    {
        return None;
    }
    let has_xar5_read = rows.iter().any(|r| r.operands.contains("*xar5"));
    let has_xar4_write = rows.iter().any(|r| r.operands.contains("*xar4"));
    (has_xar5_read && has_xar4_write).then_some(CopyHelperSpec {
        unit_in_bytes: false,
        source_stride: 2,
        dest_stride: 2,
        source_datatype: None,
        src_first: false,
        fixed_count: None,
    })
}
