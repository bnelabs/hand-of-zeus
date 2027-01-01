use crate::analysis::Function;
use serde::{Deserialize, Serialize};
use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    ops::Range,
    sync::{Arc, OnceLock},
};
use zeus_arch::decode::{Decoder, Flow, Instruction};
use zeus_core::{
    arch::{Architecture, Layout},
    db::CodeIndex,
};
use zeus_formats::binary::{ExceptionMechanism, pe_c_exception_sites_in_image};

pub(crate) const LARGE_FILE_BYTES: usize = 64 * 1024 * 1024;
pub(crate) const LARGE_CODE_BYTES: usize = 16 * 1024 * 1024;
pub(crate) const FUNCTION_BUDGET: usize = 16_384;
pub(crate) const PREVIEW_BUDGET: usize = 256;
pub(crate) const STARTUP_FUNCTIONS: usize = 16;
pub(crate) const CODE_WINDOWS: usize = 16;

#[derive(Clone, Copy, Serialize, Deserialize)]
pub(crate) struct BodyCoverage {
    pub end: u64,
    pub capped: bool,
    pub budget: usize,
}

pub(crate) fn decode_body(
    layout: &Layout,
    payload: &[u8],
    function: &Function,
    noreturn: &BTreeSet<u64>,
    budget: usize,
) -> (Vec<Instruction>, BodyCoverage) {
    decode_body_with_exceptions(layout, payload, function, noreturn, budget, None)
}

pub(crate) fn decode_body_with_exceptions(
    layout: &Layout,
    payload: &[u8],
    function: &Function,
    noreturn: &BTreeSet<u64>,
    budget: usize,
    precomputed_exception_entries: Option<&[u64]>,
) -> (Vec<Instruction>, BodyCoverage) {
    decode_body_with_options(
        layout,
        payload,
        function,
        noreturn,
        budget,
        precomputed_exception_entries,
        None,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn decode_body_with_options(
    layout: &Layout,
    payload: &[u8],
    function: &Function,
    noreturn: &BTreeSet<u64>,
    budget: usize,
    precomputed_exception_entries: Option<&[u64]>,
    cold_target_ok: Option<&dyn Fn(u64) -> bool>,
    cold_noreturn_ok: Option<&dyn Fn(u64) -> bool>,
) -> (Vec<Instruction>, BodyCoverage) {
    let mut coverage = BodyCoverage {
        end: function.start,
        capped: false,
        budget,
    };
    let unit = usize::from(layout.address_unit_bytes().max(1));
    let Some(section) = layout.sections.iter().find(|section| {
        section.executable && layout.contains_file_address(section, function.start)
    }) else {
        return (Vec::new(), coverage);
    };
    let sec_bytes = section.bytes(payload);
    let start_offset = (function.start - section.address) as usize * unit;
    let end_offset = function
        .end
        .saturating_sub(section.address)
        .saturating_mul(unit as u64)
        .min(sec_bytes.len() as u64) as usize;
    let (Some(_primary_bytes), Ok(mut decoder)) = (
        sec_bytes.get(start_offset..end_offset),
        Decoder::for_layout(layout, layout.architecture_at(function.start)),
    ) else {
        return (Vec::new(), coverage);
    };
    let mips16_mode = crate::iot_calls::is_mips16e_function_start(
        layout,
        sec_bytes,
        start_offset,
        function.start,
    );
    if mips16_mode {
        decoder.set_context(1);
    }
    let mut probe_decoder: Option<Decoder> = None;

    let mut rows = Vec::new();
    let mut decoded = BTreeMap::<u64, Instruction>::new();
    let mut pending: Vec<(u64, Vec<u64>)> = if let Some(entries) = precomputed_exception_entries {
        entries.iter().map(|&lp| (lp, Vec::new())).collect()
    } else {
        pe_c_exception_sites_in_image(payload, layout, function.start..function.end)
            .into_iter()
            .flatten()
            .filter_map(|site| {
                matches!(site.mechanism, ExceptionMechanism::WindowsExcept { .. })
                    .then_some((site.landing_pad, Vec::new()))
            })
            .collect()
    };
    pending.push((function.start, Vec::new()));
    let is_pe = layout.format == "PE";
    let cur_pe_seg: std::cell::Cell<Option<(u64, u64)>> = std::cell::Cell::new(None);
    let can_branch_to = |address| {
        if (function.start..function.end).contains(&address) {
            return true;
        }
        if !is_pe || address < function.start || !layout.contains_file_address(section, address) {
            return false;
        }
        if let Some((s, e)) = cur_pe_seg.get()
            && (s..e).contains(&address)
        {
            return true;
        }
        if zeus_formats::binary::pe_shared_runtime_frame(payload, layout, function.start, address) {
            if let Some(seg) = zeus_formats::binary::pe_runtime_segment(layout, address)
                && let Some(&end) = layout.unwind_ends.get(&seg)
            {
                cur_pe_seg.set(Some((seg, end)));
            }
            return true;
        }
        false
    };
    let segment_end_offset = |addr: u64, cold_seeds: &BTreeSet<u64>| -> usize {
        let seg_end = if (function.start..function.end).contains(&addr) {
            function.end
        } else if let Some((s, e)) = cur_pe_seg.get()
            && (s..e).contains(&addr)
        {
            e
        } else if let Some(seg) = zeus_formats::binary::pe_runtime_segment(layout, addr)
            && let Some(&end) = layout.unwind_ends.get(&seg)
        {
            end
        } else if cold_seeds.contains(&addr) {
            section
                .address
                .saturating_add((sec_bytes.len() / unit) as u64)
        } else {
            function.end
        };
        seg_end
            .saturating_sub(section.address)
            .saturating_mul(unit as u64)
            .min(sec_bytes.len() as u64) as usize
    };
    let is_valid_code_addr = |addr: u64,
                              probe: &mut Option<Decoder>,
                              cold_seeds: &BTreeSet<u64>|
     -> bool {
        if !can_branch_to(addr) && !cold_seeds.contains(&addr) {
            return false;
        }
        let arch = layout.architecture_at(addr);
        if matches!(arch, Architecture::Arm64 | Architecture::Arm) && !addr.is_multiple_of(4) {
            return false;
        }
        let off = (addr - section.address) as usize * unit;
        let seg_end = segment_end_offset(addr, cold_seeds);
        let Some(tail) = sec_bytes.get(off..seg_end) else {
            return false;
        };
        if probe.is_none() {
            *probe = Decoder::for_layout(layout, arch).ok().map(|mut dec| {
                if mips16_mode {
                    dec.set_context(1);
                }
                dec
            });
        }
        let Some(dec) = probe.as_mut() else {
            return true;
        };
        dec.decode_one(tail, addr).is_some_and(|r| {
            r.size > 0 && usize::from(r.size) * unit <= tail.len() && !r.mnemonic.starts_with('.')
        })
    };
    let resolve_ind = |row: &Instruction,
                       trace_opt: Option<&[u64]>,
                       decoded: &BTreeMap<u64, Instruction>,
                       probe_decoder: &mut Option<Decoder>,
                       cold_seeds: &BTreeSet<u64>|
     -> Vec<u64> {
        let arch_at_addr = layout.architecture_at(row.address);
        let addr_window = || {
            let mut w: Vec<Instruction> = decoded
                .range(..row.address)
                .rev()
                .take(48)
                .map(|(_, r)| r.clone())
                .collect();
            w.reverse();
            w
        };
        let mut prior = Vec::new();
        let mut fallback_prior: Option<Vec<Instruction>> = None;
        let mut targets = if let Some(tr) = trace_opt.filter(|t| t.len() >= 2) {
            prior.reserve(48);
            for &addr in tr {
                if let Some(inst) = decoded.get(&addr) {
                    prior.push(inst.clone());
                }
            }
            crate::analysis::resolve_indirect_jump_targets(&prior, row, layout, payload, |addr| {
                is_valid_code_addr(addr, probe_decoder, cold_seeds)
            })
        } else {
            let w = addr_window();
            let t =
                crate::analysis::resolve_indirect_jump_targets(&w, row, layout, payload, |addr| {
                    is_valid_code_addr(addr, probe_decoder, cold_seeds)
                });
            fallback_prior = Some(w);
            t
        };
        if targets.is_empty() && fallback_prior.is_none() {
            let w = addr_window();
            targets =
                crate::analysis::resolve_indirect_jump_targets(&w, row, layout, payload, |addr| {
                    is_valid_code_addr(addr, probe_decoder, cold_seeds)
                });
            fallback_prior = Some(w);
        }
        if targets.is_empty() && arch_at_addr == Architecture::X86_64 {
            let win = fallback_prior.as_deref().unwrap_or(&prior);
            let base_regs = crate::analysis::hoisted_jump_table_base_regs(win, row);
            if !base_regs.is_empty() {
                let extra_tables: Vec<u64> = decoded
                    .values()
                    .filter_map(|inst| {
                        crate::analysis::parse_lea_reg_target(inst, &base_regs)
                            .filter(|&addr| layout.file_offset(addr).is_some())
                    })
                    .collect();
                if !extra_tables.is_empty() {
                    targets = crate::analysis::resolve_indirect_jump_targets_with_extra(
                        win,
                        row,
                        layout,
                        payload,
                        &extra_tables,
                        |addr| is_valid_code_addr(addr, probe_decoder, cold_seeds),
                    );
                }
            }
        } else if targets.is_empty() && arch_at_addr == Architecture::X86 {
            let win = fallback_prior.as_deref().unwrap_or(&prior);
            let base_regs = crate::analysis::hoisted_jump_table_base_regs(win, row);
            if !base_regs.is_empty() {
                let all_decoded: Vec<Instruction> = decoded.values().cloned().collect();
                let pic_bases: BTreeMap<String, u64> =
                    crate::analysis::collect_x86_pic_bases(&all_decoded, layout, payload)
                        .into_iter()
                        .filter(|(r, _)| base_regs.iter().any(|br| br == r))
                        .collect();
                if !pic_bases.is_empty() {
                    targets = crate::analysis::resolve_indirect_jump_targets_with_pic(
                        win,
                        row,
                        layout,
                        payload,
                        &[],
                        &pic_bases,
                        |addr| is_valid_code_addr(addr, probe_decoder, cold_seeds),
                    );
                }
            }
        } else if targets.is_empty()
            && matches!(
                arch_at_addr,
                Architecture::Arm64 | Architecture::RiscV64 | Architecture::RiscV32
            )
        {
            let win = fallback_prior.as_deref().unwrap_or(&prior);
            let base_regs = crate::analysis::hoisted_jump_table_base_regs(win, row);
            if !base_regs.is_empty() {
                let mut pages: std::collections::HashMap<String, u64> =
                    std::collections::HashMap::new();
                let mut extra_tables = Vec::new();
                for inst in decoded.values() {
                    let ops = zeus_arch::decode::split_operands(&inst.operands);
                    match (inst.mnemonic.as_str(), ops.as_slice()) {
                        ("adrp", [dst, _]) | ("auipc", [dst, _]) => {
                            if let Some(t) = inst.data_target {
                                pages.insert((*dst).to_owned(), t);
                            }
                        }
                        ("adr", [dst, _]) => {
                            if let Some(t) = inst.data_target
                                && base_regs.iter().any(|r| r == *dst)
                                && layout.file_offset(t).is_some()
                            {
                                extra_tables.push(t);
                            }
                        }
                        ("add" | "addi", [dst, src, off]) => {
                            let val = inst.data_target.or_else(|| {
                                pages.get(*src).and_then(|page| {
                                    zeus_arch::decode::signed_immediate(off)
                                        .map(|d| page.wrapping_add_signed(d))
                                })
                            });
                            if let Some(t) = val
                                && base_regs.iter().any(|r| r == *dst)
                                && layout.file_offset(t).is_some()
                            {
                                extra_tables.push(t);
                            }
                        }
                        _ => {}
                    }
                }
                if !extra_tables.is_empty() {
                    targets = crate::analysis::resolve_indirect_jump_targets_with_extra(
                        win,
                        row,
                        layout,
                        payload,
                        &extra_tables,
                        |addr| is_valid_code_addr(addr, probe_decoder, cold_seeds),
                    );
                }
            }
        }
        targets
    };
    let mut unresolved_indirects: BTreeSet<u64> = BTreeSet::new();
    let mut cold_seeds: BTreeSet<u64> = BTreeSet::new();
    for _round in 0..4 {
        'paths: while let Some((mut address, mut trace)) = pending.pop() {
            while can_branch_to(address) {
                if decoded
                    .range(..=address)
                    .next_back()
                    .is_some_and(|(_, row)| address - row.address < u64::from(row.size))
                {
                    break;
                }
                let offset = (address - section.address) as usize * unit;
                let seg_end = segment_end_offset(address, &cold_seeds);
                let Some(tail) = sec_bytes.get(offset..seg_end) else {
                    break;
                };
                let Some(row) = decoder
                    .decode_one(tail, address)
                    .filter(|row| row.size > 0 && usize::from(row.size) * unit <= tail.len())
                else {
                    break;
                };
                let Some(next) = address.checked_add(u64::from(row.size)) else {
                    break;
                };
                if decoded.range(address..next).next().is_some() {
                    break;
                }
                if decoded.len() == budget {
                    coverage.capped = true;
                    break 'paths;
                }
                let flow = row.flow;
                let target = row.target;
                let delay_slots = row.delay_slots();
                let arch_at_addr = layout.architecture_at(address);
                if flow == Flow::Jump && crate::thumb_table::is_dispatch(&row) {
                    let mut prior: Vec<_> = decoded
                        .range(..address)
                        .rev()
                        .take(crate::thumb_table::LOOKBACK)
                        .map(|(_, row)| row)
                        .collect();
                    prior.reverse();
                    if let Some((_, targets)) =
                        crate::thumb_table::table(layout, payload, &prior, &row)
                    {
                        for target in targets {
                            if can_branch_to(target) {
                                pending.push((target, Vec::new()));
                            }
                        }
                    }
                } else if arch_at_addr == Architecture::Rh850
                    && crate::rh850_table::is_dispatch(&row)
                {
                    let mut prior: Vec<_> = decoded
                        .range(..address)
                        .rev()
                        .take(crate::rh850_table::LOOKBACK)
                        .map(|(_, row)| row)
                        .collect();
                    prior.reverse();
                    if let Some(targets) =
                        crate::rh850_table::targets(layout, payload, &prior, &row)
                    {
                        for target in targets {
                            if can_branch_to(target) {
                                pending.push((target, Vec::new()));
                            }
                        }
                    }
                } else if crate::automotive_table::is_dispatch(&row, arch_at_addr) {
                    let mut history: Vec<_> = decoded
                        .range(..address)
                        .rev()
                        .take(crate::automotive_table::LOOKBACK)
                        .map(|(_, row)| row)
                        .collect();
                    history.reverse();
                    if let Some(targets) =
                        crate::automotive_table::targets(layout, payload, &history, &row)
                    {
                        for target in targets {
                            if can_branch_to(target) {
                                pending.push((target, Vec::new()));
                            }
                        }
                    }
                } else if flow == Flow::Jump
                    && target.is_none()
                    && !row.operands.trim().is_empty()
                    && matches!(
                        arch_at_addr,
                        Architecture::X86
                            | Architecture::X86_64
                            | Architecture::Arm64
                            | Architecture::Arm
                            | Architecture::Thumb
                            | Architecture::RiscV32
                            | Architecture::RiscV64
                    )
                {
                    let targets = resolve_ind(
                        &row,
                        Some(&trace),
                        &decoded,
                        &mut probe_decoder,
                        &cold_seeds,
                    );
                    if targets.is_empty() {
                        unresolved_indirects.insert(address);
                    } else {
                        for t in targets {
                            if can_branch_to(t) {
                                pending.push((t, Vec::new()));
                            }
                        }
                    }
                }
                if trace.len() >= 48 {
                    trace.remove(0);
                }
                trace.push(address);
                decoded.insert(address, row);
                if matches!(flow, Flow::Conditional | Flow::Jump)
                    && let Some(target) = target
                {
                    if can_branch_to(target) {
                        pending.push((target, trace.clone()));
                    } else if matches!(flow, Flow::Conditional | Flow::Jump)
                        && !is_pe
                        && layout.contains_file_address(section, target)
                    {
                        let owned_cold = layout
                            .cold_fragment_parent(target)
                            .is_some_and(|(_, _, p)| p == function.start)
                            || layout
                                .cold_fragment_candidate(target)
                                .is_some_and(|(_, _, p)| p == function.start);
                        if (owned_cold || cold_target_ok.is_some_and(|ok| ok(target)))
                            && (flow == Flow::Conditional || owned_cold)
                            && cold_seeds.len() < if owned_cold { 32 } else { 8 }
                        {
                            cold_seeds.insert(target);
                        }
                    }
                }
                if delay_slots == 1 && matches!(flow, Flow::Conditional | Flow::Jump | Flow::Return)
                {
                    let slot_off = (next - section.address) as usize * unit;
                    if let Some(slot_tail) =
                        sec_bytes.get(slot_off..segment_end_offset(next, &cold_seeds))
                        && let Some(slot) = decoder
                            .decode_one(slot_tail, next)
                            .filter(|s| s.size > 0 && usize::from(s.size) <= slot_tail.len())
                        && let Some(after_slot) = next.checked_add(u64::from(slot.size))
                        && can_branch_to(next)
                        && decoded.len() < budget
                    {
                        decoded.insert(next, slot);
                        if flow == Flow::Conditional {
                            address = after_slot;
                            continue;
                        }
                    }
                    break;
                }
                if matches!(flow, Flow::Jump | Flow::Return)
                    || (flow == Flow::Call
                        && target.is_some_and(|target| noreturn.contains(&target)))
                {
                    break;
                }
                address = next;
            }
        }
        if coverage.capped || unresolved_indirects.is_empty() {
            break;
        }
        let mut next_unresolved = BTreeSet::new();
        for ind_addr in unresolved_indirects {
            if let Some(row) = decoded.get(&ind_addr) {
                let targets = resolve_ind(row, None, &decoded, &mut probe_decoder, &cold_seeds);
                if targets.is_empty() {
                    next_unresolved.insert(ind_addr);
                } else {
                    for t in targets {
                        if can_branch_to(t) {
                            pending.push((t, Vec::new()));
                        }
                    }
                }
            }
        }
        unresolved_indirects = next_unresolved;
        if pending.is_empty() {
            break;
        }
    }
    if !cold_seeds.is_empty() && !coverage.capped {
        for seed in cold_seeds {
            if decoded.len() >= budget {
                break;
            }
            let owned_seed = layout
                .cold_fragment_parent(seed)
                .is_some_and(|(_, _, p)| p == function.start)
                || layout
                    .cold_fragment_candidate(seed)
                    .is_some_and(|(_, _, p)| p == function.start);
            let max_cold_insns = if owned_seed { 256usize } else { 64usize };
            let mut chunk_pending = VecDeque::from([seed]);
            let mut chunk_seen = BTreeSet::new();
            let mut chunk_count = 0usize;
            while let Some(mut addr) = chunk_pending.pop_front() {
                while chunk_count < max_cold_insns && decoded.len() < budget {
                    if (function.start..function.end).contains(&addr)
                        || !chunk_seen.insert(addr)
                        || !layout.contains_file_address(section, addr)
                    {
                        break;
                    }
                    if decoded
                        .range(..=addr)
                        .next_back()
                        .is_some_and(|(_, r)| addr - r.address < u64::from(r.size))
                    {
                        break;
                    }
                    let off = (addr - section.address) as usize * unit;
                    let Some(tail) = sec_bytes.get(off..) else {
                        break;
                    };
                    let Some(row) = decoder
                        .decode_one(tail, addr)
                        .filter(|r| r.size > 0 && usize::from(r.size) * unit <= tail.len())
                    else {
                        break;
                    };
                    let Some(next) = addr.checked_add(u64::from(row.size)) else {
                        break;
                    };
                    if decoded.range(addr..next).next().is_some() {
                        break;
                    }
                    let flow = row.flow;
                    let tgt = row.target;
                    let is_trap = matches!(row.mnemonic.as_str(), "ud2" | "int3" | "hlt" | "brk");
                    decoded.insert(addr, row);
                    chunk_count += 1;
                    if is_trap {
                        break;
                    }
                    if matches!(flow, Flow::Conditional | Flow::Jump)
                        && let Some(t) = tgt
                        && !(function.start..function.end).contains(&t)
                        && layout.contains_file_address(section, t)
                        && cold_target_ok.is_some_and(|ok| ok(t))
                        && (flow == Flow::Conditional
                            || layout
                                .cold_fragment_parent(t)
                                .is_some_and(|(_, _, p)| p == function.start)
                            || layout
                                .cold_fragment_candidate(t)
                                .is_some_and(|(_, _, p)| p == function.start))
                    {
                        chunk_pending.push_back(t);
                    }
                    if matches!(flow, Flow::Jump | Flow::Return)
                        || (flow == Flow::Call
                            && tgt.is_some_and(|t| {
                                noreturn.contains(&t) || cold_noreturn_ok.is_some_and(|ok| ok(t))
                            }))
                    {
                        break;
                    }
                    addr = next;
                }
            }
        }
    }
    rows.extend(decoded.into_values());
    if let Some(primary_end) = rows
        .iter()
        .filter(|r| r.address >= function.start && r.address < function.end)
        .map(|r| r.address.saturating_add(u64::from(r.size)))
        .max()
    {
        coverage.end = primary_end;
    }
    (rows, coverage)
}

/// Use a rooted Thumb body only when every path has a known successor or exit.
/// A failed decode, unexpected gap or unknown indirect branch keeps the linear view.
pub(crate) fn complete_thumb_body(
    layout: &Layout,
    payload: &[u8],
    function: &Function,
    noreturn: &BTreeSet<u64>,
    budget: usize,
) -> Option<(Vec<Instruction>, BodyCoverage)> {
    if layout.architecture_at(function.start) != Architecture::Thumb {
        return None;
    }
    let (rows, coverage) = decode_body(layout, payload, function, noreturn, budget);
    if coverage.capped || rows.first()?.address != function.start {
        return None;
    }
    let has_row = |target| {
        rows.binary_search_by_key(&target, |row| row.address)
            .is_ok()
    };
    let bounds = function.start..function.end;
    for (index, row) in rows.iter().enumerate() {
        if row.mnemonic.starts_with('.') {
            return None;
        }
        let next = row.address.checked_add(u64::from(row.size))?;
        let has_path = match row.flow {
            Flow::Return => true,
            Flow::Linear => has_row(next),
            Flow::Call => {
                has_row(next) || row.target.is_some_and(|target| noreturn.contains(&target))
            }
            Flow::Conditional => has_row(next) && row.target.is_some_and(has_row),
            Flow::Jump if let Some(target) = row.target => {
                !bounds.contains(&target) || has_row(target)
            }
            Flow::Jump if crate::thumb_table::is_dispatch(row) => {
                let prior: Vec<_> = rows[index.saturating_sub(crate::thumb_table::LOOKBACK)..index]
                    .iter()
                    .collect();
                !crate::thumb_table::enters_after_compare(&rows, &prior, row)
                    && crate::thumb_table::table(layout, payload, &prior, row)?
                        .1
                        .into_iter()
                        .all(has_row)
            }
            Flow::Jump
                if crate::automotive_table::is_dispatch(
                    row,
                    layout.architecture_at(row.address),
                ) =>
            {
                let start = index.saturating_sub(crate::automotive_table::LOOKBACK);
                let history: Vec<_> = rows[start..index].iter().collect();
                crate::automotive_table::targets(layout, payload, &history, row)?
                    .into_iter()
                    .all(has_row)
            }
            Flow::Jump => false,
        };
        if !has_path {
            return None;
        }
    }
    Some((rows, coverage))
}

#[derive(Clone)]
pub(crate) struct DemandState {
    pub(crate) function_limits: BTreeMap<u64, u64>,
    pub(crate) bodies: BTreeMap<u64, BodyCoverage>,
    pub(crate) calls: BTreeMap<u64, u64>,
    pub(crate) hot: VecDeque<(Window, Vec<u64>)>,
    pub(crate) manual: Vec<Range<u64>>,
    pub(crate) code_index: Arc<OnceLock<Option<CodeIndex>>>,
    pub(crate) use_disk_cache: bool,
    pub(crate) fast_lazy: bool,
}

impl Default for DemandState {
    fn default() -> Self {
        Self {
            function_limits: BTreeMap::new(),
            bodies: BTreeMap::new(),
            calls: BTreeMap::new(),
            hot: VecDeque::new(),
            manual: Vec::new(),
            code_index: Arc::new(OnceLock::new()),
            use_disk_cache: true,
            fast_lazy: false,
        }
    }
}

impl DemandState {
    pub(crate) fn fast_lazy() -> Self {
        Self {
            use_disk_cache: false,
            fast_lazy: true,
            ..Self::default()
        }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Window {
    Function(u64),
    Linear(u64),
}

impl DemandState {
    pub(crate) fn read_or_decode_with_exceptions(
        &self,
        layout: &Layout,
        bytes: &[u8],
        function: &Function,
        noreturn: &BTreeSet<u64>,
        precomputed_exception_entries: Option<&[u64]>,
    ) -> (Vec<Instruction>, BodyCoverage) {
        let index = if self.use_disk_cache {
            self.code_index
                .get_or_init(|| CodeIndex::temporary().ok())
                .as_ref()
        } else {
            None
        };
        if let Some(cached) =
            index.and_then(|index| index.read_body(function.start, function.end).ok().flatten())
            && let Ok(body) = crate::index::read_cached_body(&cached)
        {
            return body;
        }
        let result = decode_body_with_exceptions(
            layout,
            &bytes[layout.slice.clone()],
            function,
            noreturn,
            FUNCTION_BUDGET,
            precomputed_exception_entries,
        );
        if let Some(index) = index
            && let Ok(encoded) = crate::index::pack_body(&result.0, result.1)
        {
            let _ = index.write_body(function.start, function.end, &encoded);
        }
        result
    }

    pub(crate) fn record_calls(&mut self, rows: &[Instruction]) {
        for row in rows {
            if row.flow == Flow::Call
                && let Some(target) = row.target
            {
                self.calls.insert(row.address, target);
            }
        }
    }

    pub(crate) fn is_manual(&self, address: u64) -> bool {
        self.manual.iter().any(|range| range.contains(&address))
    }

    pub(crate) fn touch(&mut self, window: Window) -> bool {
        let Some(index) = self.hot.iter().position(|(key, _)| *key == window) else {
            return false;
        };
        let entry = self.hot.remove(index).expect("resident window");
        self.hot.push_back(entry);
        true
    }

    pub(crate) fn touch_row(&mut self, address: u64) {
        if let Some((window, _)) = self
            .hot
            .iter()
            .rev()
            .find(|(_, rows)| rows.binary_search(&address).is_ok())
        {
            self.touch(*window);
        }
    }

    pub(crate) fn remove(&mut self, window: Window, rows: &mut Vec<Instruction>) {
        if let Some(index) = self.hot.iter().position(|(key, _)| *key == window)
            && let Some((_, addresses)) = self.hot.remove(index)
        {
            self.release(&addresses, rows);
        }
    }

    pub(crate) fn admit(
        &mut self,
        window: Window,
        addresses: Vec<u64>,
        rows: &mut Vec<Instruction>,
    ) {
        let previous = self
            .hot
            .iter()
            .position(|(key, _)| *key == window)
            .and_then(|index| self.hot.remove(index));
        self.hot.push_back((window, addresses));
        if let Some((_, addresses)) = previous {
            self.release(&addresses, rows);
        }
        if self.hot.len() > CODE_WINDOWS
            && let Some((_, addresses)) = self.hot.pop_front()
        {
            self.release(&addresses, rows);
        }
    }

    fn release(&self, addresses: &[u64], rows: &mut Vec<Instruction>) {
        rows.retain(|row| {
            addresses.binary_search(&row.address).is_err()
                || self.is_manual(row.address)
                || self
                    .hot
                    .iter()
                    .any(|(_, other)| other.binary_search(&row.address).is_ok())
        });
    }

    pub(crate) fn apply_function_extents(&mut self, functions: &mut [Function]) {
        self.function_limits = functions
            .iter()
            .map(|function| (function.start, function.end))
            .collect();
        for function in functions {
            let limit = function.end;
            self.apply_extent(function, limit);
        }
    }

    pub(crate) fn apply_extent(&self, function: &mut Function, limit: u64) {
        if function.source != "User" {
            function.end = self
                .bodies
                .get(&function.start)
                .filter(|body| !body.capped && body.end > function.start)
                .map_or(limit, |body| limit.min(body.end));
        }
    }
}
