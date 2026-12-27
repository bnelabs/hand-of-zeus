#![forbid(unsafe_code)]

use crate::{Analysis, ReferenceKind};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Decoder, Flow, Instruction, immediate};
use zeus_core::arch::{Architecture, Endian, Layout};
use zeus_firmware::automotive::{AdaptiveManifest, BusCapture};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RecoveredCppVtable {
    pub vtable_va: u64,
    pub address_point_va: u64,
    pub offset_to_top: i64,
    pub has_rtti: bool,
    pub slots: Vec<u64>,
    pub ctor_xrefs: Vec<u64>,
    pub classification: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AraComMethodBinding {
    pub service_id: u16,
    pub instance_id: u16,
    pub method_id: u16,
    pub kind: String,
    pub handler_va: u64,
    pub vtable_va: Option<u64>,
    pub vtable_slot: Option<usize>,
    pub dispatcher_va: u64,
    pub has_iam_check: bool,
    pub forwards_to_classic: Option<u64>,
    pub manifest_name: Option<String>,
    pub confidence: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AraComService {
    pub service_id: u16,
    pub instance_id: u16,
    pub role: String,
    pub vtable_va: Option<u64>,
    pub dispatcher_va: u64,
    pub manifest_name: Option<String>,
    pub methods: Vec<AraComMethodBinding>,
    pub events: Vec<AraComMethodBinding>,
    pub classic_gateway_targets: Vec<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AraDiagBinding {
    pub uds_sid: u8,
    pub did_or_rid: Option<u16>,
    pub handler_va: u64,
    pub dispatcher_va: u64,
    pub has_security_check: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AraExecHook {
    pub call_site_va: u64,
    pub state: String,
    pub target_va: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ClassicGatewayEdge {
    pub service_id: u16,
    pub method_id: u16,
    pub source_handler_va: u64,
    pub gateway_target_va: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AraIamFinding {
    pub severity: String,
    pub category: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub method_id: u16,
    pub handler_va: Option<u64>,
    pub client_id: Option<u16>,
    pub detail: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SomeIpCorrelation {
    pub timestamp_s: f64,
    pub service_id: u16,
    pub instance_id: Option<u16>,
    pub method_id: u16,
    pub client_id: u16,
    pub msg_type: u8,
    pub kind: String,
    pub handler_va: Option<u64>,
    pub service_name: Option<String>,
    pub method_name: Option<String>,
    pub classic_gateway_va: Option<u64>,
    pub anomalous: bool,
    pub anomaly_reason: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdSummary {
    pub entry_type_name: String,
    pub service_id: u16,
    pub instance_id: u16,
    pub ipv4_endpoint: Option<String>,
    pub port: Option<u16>,
    pub matched_handler_count: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AdaptiveSummary {
    pub total_vtables: usize,
    pub ara_vtables: usize,
    pub decoy_vtables_filtered: usize,
    pub service_count: usize,
    pub method_count: usize,
    pub event_count: usize,
    pub diag_handler_count: usize,
    pub exec_hook_count: usize,
    pub classic_gateway_count: usize,
    pub pcap_correlated_count: usize,
    pub iam_finding_count: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AdaptiveAutosarReport {
    pub binary_name: String,
    pub architecture: String,
    pub vtables: Vec<RecoveredCppVtable>,
    pub decoy_vtables_filtered: usize,
    pub services: Vec<AraComService>,
    pub diag_handlers: Vec<AraDiagBinding>,
    pub exec_hooks: Vec<AraExecHook>,
    pub classic_gateway_edges: Vec<ClassicGatewayEdge>,
    pub pcap_correlations: Vec<SomeIpCorrelation>,
    pub someip_sd_services: Vec<SomeIpSdSummary>,
    pub iam_findings: Vec<AraIamFinding>,
    pub manifest_bound_count: usize,
    pub blind_only_count: usize,
    pub summary: AdaptiveSummary,
}

fn read_u64_layout(layout: &Layout, bytes: &[u8], va: u64) -> Option<u64> {
    let off = layout.file_offset(va)?.checked_sub(layout.slice.start)?;
    let arr: [u8; 8] = bytes.get(off..off + 8)?.try_into().ok()?;
    Some(match layout.endian {
        Endian::Little => u64::from_le_bytes(arr),
        Endian::Big => u64::from_be_bytes(arr),
    })
}

fn is_exec_target(layout: &Layout, va: u64) -> bool {
    va != 0
        && layout
            .section(va)
            .is_some_and(|s| s.executable && layout.contains_file_address(s, va))
}

fn is_ro_or_null(layout: &Layout, va: u64) -> bool {
    va == 0
        || layout
            .section(va)
            .is_some_and(|s| !s.executable && layout.contains_file_address(s, va))
}

fn canon_arm64_reg(reg: &str) -> Option<usize> {
    let r = reg.trim().to_ascii_lowercase();
    if matches!(r.as_str(), "sp" | "xzr" | "wzr") {
        return None;
    }
    let idx = r
        .strip_prefix('x')
        .or_else(|| r.strip_prefix('w'))
        .and_then(|s| s.parse::<usize>().ok())?;
    (idx < 31).then_some(idx)
}

fn parse_signed_imm(tok: &str) -> Option<i64> {
    let s = tok.trim().trim_start_matches('#').trim();
    if let Some(neg) = s.strip_prefix('-') {
        immediate(neg).map(|v| -(v as i64))
    } else {
        immediate(s).map(|v| v as i64)
    }
}

fn parse_mem_base_off(operands: &str) -> Option<(String, i64)> {
    let start = operands.find('[')?;
    let end = operands[start + 1..].find(']')? + start + 1;
    let inner = operands[start + 1..end].trim();
    if let Some((base, off_tok)) = inner.split_once(',') {
        let off = parse_signed_imm(off_tok)?;
        Some((base.trim().to_ascii_lowercase(), off))
    } else {
        Some((inner.to_ascii_lowercase(), 0))
    }
}

fn extract_shift_lsl(rest: &str) -> u32 {
    if let Some((_, amt)) = rest.split_once("lsl") {
        immediate(amt.trim().trim_start_matches('#')).unwrap_or(0) as u32
    } else {
        0
    }
}

fn decode_all_instructions(analysis: &Analysis) -> Vec<Instruction> {
    let existing = analysis.instructions.as_slice();
    if !existing.is_empty() {
        return existing.to_vec();
    }
    let mut out = Vec::new();
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    for sec in &analysis.layout.sections {
        if !sec.executable || sec.file_size == 0 {
            continue;
        }
        let Ok(mut dec) = Decoder::for_layout(&analysis.layout, analysis.layout.architecture)
        else {
            continue;
        };
        let start = sec.offset;
        let end = start.saturating_add(sec.file_size).min(payload.len());
        if end > start {
            dec.section(&payload[start..end], sec.address, 300_000, &mut out);
        }
    }
    out.sort_by_key(|r| r.address);
    out
}

#[allow(dead_code)]
fn containing_fn_va(analysis: &Analysis, addr: u64) -> u64 {
    let idx = analysis.functions.partition_point(|f| f.start <= addr);
    if idx > 0 {
        let f = &analysis.functions[idx - 1];
        if addr >= f.start && addr < f.end {
            return f.start;
        }
    }
    addr
}

/// Recover stripped `-fno-rtti` C++ vtables, `ara::com` ServiceSkeleton/Proxy method & event
/// dispatchers, `ara::diag` UDS handlers, `ara::exec` hooks, Classic ECU gateway edges, and
/// correlate live `SOME/IP` + `SOME/IP-SD` captures + optional Adaptive manifests.
pub fn analyze_adaptive_autosar(
    analysis: &Analysis,
    binary_name: &str,
    capture: Option<&BusCapture>,
    manifest: Option<&AdaptiveManifest>,
) -> AdaptiveAutosarReport {
    let layout = &analysis.layout;
    let payload = &analysis.bytes[layout.slice.clone()];
    let insns = decode_all_instructions(analysis);

    let mut string_by_va: BTreeMap<u64, String> = BTreeMap::new();
    for s in &analysis.strings {
        string_by_va.insert(s.address, s.text.clone());
    }

    // 1. Collect all data references from .text to discover vtable address points & constructors,
    //    splitting any `analysis.functions` range that contains an external tail-call entry (`b target`).
    let known_fn_starts: BTreeSet<u64> = analysis.functions.iter().map(|f| f.start).collect();
    let mut extra_tail_starts: BTreeSet<u64> = BTreeSet::new();
    for f in &analysis.functions {
        let range = analysis.instruction_range(f.start, f.end);
        for insn in &insns[range] {
            if insn.flow == Flow::Jump
                && matches!(insn.mnemonic.as_str(), "b" | "jmp")
                && let Some(t) = insn.target
                && (t < f.start || t >= f.end)
                && is_exec_target(layout, t)
                && !known_fn_starts.contains(&t)
            {
                extra_tail_starts.insert(t);
            }
        }
    }

    let mut fn_spans: Vec<(u64, u64)> =
        Vec::with_capacity(analysis.functions.len() + extra_tail_starts.len());
    for f in &analysis.functions {
        let mut cur = f.start;
        for &split in extra_tail_starts.range((f.start + 1)..f.end) {
            if split > cur {
                fn_spans.push((cur, split));
                cur = split;
            }
        }
        if cur < f.end {
            fn_spans.push((cur, f.end));
        }
    }

    let mut addr_refs: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut fn_strs: BTreeMap<u64, Vec<(u64, String)>> = BTreeMap::new();
    let mut fn_calls: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    let mut fn_consts: BTreeMap<u64, BTreeSet<u32>> = BTreeMap::new();

    for &(f_start, f_end) in &fn_spans {
        let range = analysis.instruction_range(f_start, f_end);
        let f_insns = &insns[range];
        let mut regs = [None::<u64>; 31];
        let mut pages = [None::<u64>; 31];
        for insn in f_insns {
            let is_external_tail = insn.flow == Flow::Jump
                && matches!(insn.mnemonic.as_str(), "b" | "jmp")
                && insn
                    .target
                    .is_some_and(|t| (t < f_start || t >= f_end) && is_exec_target(layout, t));
            if (insn.flow == Flow::Call || is_external_tail)
                && let Some(t) = insn.target
            {
                fn_calls.entry(f_start).or_default().push((insn.address, t));
                regs[..18].fill(None);
                pages[..18].fill(None);
                continue;
            }
            if layout.architecture == Architecture::Arm64 {
                let mut ops = insn.operands.split(',').map(str::trim);
                let dst = ops.next().unwrap_or_default();
                let src = ops.next().unwrap_or_default();
                let third = ops.next().unwrap_or_default();
                match insn.mnemonic.as_str() {
                    "adrp" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            let page = insn.data_target.or_else(|| immediate(src));
                            pages[idx] = page;
                            regs[idx] = page;
                        }
                    }
                    "adr" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(addr) = insn.data_target.or_else(|| immediate(src))
                        {
                            regs[idx] = Some(addr);
                            addr_refs.entry(addr).or_default().insert(f_start);
                            if let Some(s) = string_by_va.get(&addr) {
                                fn_strs
                                    .entry(f_start)
                                    .or_default()
                                    .push((insn.address, s.clone()));
                            }
                        }
                    }
                    "add" if !insn.operands.contains("lsl") => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(sidx) = canon_arm64_reg(src)
                            && let Some(page) = pages[sidx]
                            && let Some(off) = immediate(third)
                            && let Some(addr) = page.checked_add(off)
                        {
                            regs[idx] = Some(addr);
                            addr_refs.entry(addr).or_default().insert(f_start);
                            if let Some(s) = string_by_va.get(&addr) {
                                fn_strs
                                    .entry(f_start)
                                    .or_default()
                                    .push((insn.address, s.clone()));
                            }
                        }
                    }
                    "ldr" | "ldrb" | "ldrh" | "ldur" => {
                        if let Some((base, off)) = parse_mem_base_off(&insn.operands)
                            && let Some(bidx) = canon_arm64_reg(&base)
                            && let Some(page) = pages[bidx]
                            && off >= 0
                            && let Some(addr) = page.checked_add(off as u64)
                        {
                            addr_refs.entry(addr).or_default().insert(f_start);
                            if let Some(s) = string_by_va.get(&addr) {
                                fn_strs
                                    .entry(f_start)
                                    .or_default()
                                    .push((insn.address, s.clone()));
                            }
                        }
                    }
                    "mov" | "movz" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some(imm) = immediate(src) {
                                let val = imm << extract_shift_lsl(insn.operands.as_str());
                                regs[idx] = Some(val);
                                if let Ok(u) = u32::try_from(val) {
                                    fn_consts.entry(f_start).or_default().insert(u);
                                }
                            } else if let Some(sidx) = canon_arm64_reg(src) {
                                regs[idx] = regs[sidx];
                            } else {
                                regs[idx] = None;
                            }
                        }
                    }
                    "movk" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(imm) = immediate(src)
                        {
                            let shift = extract_shift_lsl(insn.operands.as_str());
                            let cur = regs[idx].unwrap_or(0);
                            let mask = !(0xFFFF_u64 << shift);
                            let val = (cur & mask) | ((imm & 0xFFFF) << shift);
                            regs[idx] = Some(val);
                            if let Ok(u) = u32::try_from(val) {
                                fn_consts.entry(f_start).or_default().insert(u);
                            }
                        }
                    }
                    "cmp" | "subs" => {
                        if let Some(imm) = immediate(src)
                            && let Ok(u) = u32::try_from(imm)
                        {
                            fn_consts.entry(f_start).or_default().insert(u);
                        }
                    }
                    _ => {}
                }
            } else if layout.architecture == Architecture::X86_64 {
                if let Some(addr) = insn.data_target {
                    addr_refs.entry(addr).or_default().insert(f_start);
                    if let Some(s) = string_by_va.get(&addr) {
                        fn_strs
                            .entry(f_start)
                            .or_default()
                            .push((insn.address, s.clone()));
                    }
                }
                if matches!(insn.mnemonic.as_str(), "mov" | "cmp")
                    && let Some(imm) = insn.operands.split(',').nth(1).and_then(immediate)
                    && let Ok(u) = u32::try_from(imm)
                {
                    fn_consts.entry(f_start).or_default().insert(u);
                }
            }
        }
    }

    // 2. Recover all C++ vtables referenced by constructors/initializers
    let mut vtables: Vec<RecoveredCppVtable> = Vec::new();
    let mut vtable_by_va: BTreeMap<u64, usize> = BTreeMap::new();
    let mut seen_vt_addr = BTreeSet::new();

    for (&addr_point, xrefs) in &addr_refs {
        let Some(vt_start) = addr_point.checked_sub(16) else {
            continue;
        };
        if !seen_vt_addr.insert(vt_start) {
            continue;
        }
        let Some(offset_to_top) = read_u64_layout(layout, payload, vt_start).map(|v| v as i64)
        else {
            continue;
        };
        let Some(rtti_ptr) = read_u64_layout(layout, payload, vt_start + 8) else {
            continue;
        };
        if !(-8192..=0).contains(&offset_to_top) || !is_ro_or_null(layout, rtti_ptr) {
            continue;
        }
        let mut slots = Vec::new();
        for idx in 0..128u64 {
            let Some(slot_va) = read_u64_layout(layout, payload, addr_point + idx * 8) else {
                break;
            };
            if !is_exec_target(layout, slot_va) {
                break;
            }
            slots.push(slot_va);
        }
        if slots.is_empty() {
            continue;
        }
        let idx = vtables.len();
        vtable_by_va.insert(vt_start, idx);
        vtables.push(RecoveredCppVtable {
            vtable_va: vt_start,
            address_point_va: addr_point,
            offset_to_top,
            has_rtti: rtti_ptr != 0,
            slots,
            ctor_xrefs: xrefs.iter().copied().collect(),
            classification: "non_ara_decoy".into(),
        });
    }

    // 3. Identify Classic ECU gateway helper functions (for downstream edge stitching)
    let mut classic_gateway_fns = BTreeSet::new();
    for (&f_va, strs) in &fn_strs {
        if strs.iter().any(|(_, s)| {
            let low = s.to_ascii_lowercase();
            low.contains("classic")
                || low.contains("can_gw")
                || low.contains("pdur")
                || low.contains("can0")
                || low.contains("/dev/veh_gateway")
                || low.contains("ecu_gw")
        }) {
            classic_gateway_fns.insert(f_va);
        }
    }

    let is_iam_helper_fn = |va: u64| -> bool {
        fn_strs.get(&va).is_some_and(|strs| {
            strs.iter().any(|(_, s)| {
                let low = s.to_ascii_lowercase();
                low.contains("iam")
                    || low.contains("grant")
                    || low.contains("denied")
                    || low.contains("unauth")
            })
        })
    };

    // Helper: detect IAM / capability check inside a function or its 1-hop callees (NOT dispatcher siblings)
    let fn_has_iam_check = |f_va: u64| -> bool {
        if is_iam_helper_fn(f_va) {
            return true;
        }
        if let Some(calls) = fn_calls.get(&f_va) {
            for &(_, c) in calls {
                if is_iam_helper_fn(c) {
                    return true;
                }
                if let Some(consts) = fn_consts.get(&c)
                    && consts.iter().any(|&v| {
                        matches!(v, 0xFFFF_FFFF | 0xFFFF_FFF3 | 0x21 | 0x05 | 0x06)
                            || (0x0100..=0x04FF).contains(&v)
                    })
                {
                    return true;
                }
            }
        }
        false
    };

    // Helper: detect Classic gateway forwarding target inside a handler or its 1-hop callees
    let fn_classic_target = |f_va: u64| -> Option<u64> {
        if classic_gateway_fns.contains(&f_va) {
            return Some(f_va);
        }
        let calls = fn_calls.get(&f_va)?;
        for &(_, callee) in calls {
            if classic_gateway_fns.contains(&callee) {
                return Some(callee);
            }
            if let Some(sub_calls) = fn_calls.get(&callee) {
                for &(_, sc) in sub_calls {
                    if classic_gateway_fns.contains(&sc) {
                        return Some(sc);
                    }
                }
            }
        }
        None
    };

    // 4. Analyze each function for SOME/IP `(ServiceId, InstanceId, MethodId/EventId)` dispatch
    //    AND virtual-slot resolution (`ldr x_vt, [this]; ldr x_fn, [x_vt, #off]; blr x_fn`)
    // Collect per-ctor `(service_id, instance_id)` bindings by inspecting constants stored
    // in constructors that reference a vtable.
    let mut vt_to_service: BTreeMap<usize, (u16, u16)> = BTreeMap::new();

    for (vt_idx, vt) in vtables.iter().enumerate() {
        for &ctor_va in &vt.ctor_xrefs {
            let Some(f) = analysis.functions.iter().find(|f| f.start == ctor_va) else {
                continue;
            };
            let range = analysis.instruction_range(f.start, f.end);
            let f_insns = &insns[range];
            let mut regs = [None::<u64>; 31];
            let mut stored_u16s: Vec<(i64, u16)> = Vec::new();
            let mut has_someip_evidence = false;

            if let Some(strs) = fn_strs.get(&ctor_va)
                && strs.iter().any(|(_, s)| {
                    let low = s.to_ascii_lowercase();
                    low.contains("ara::com") || low.contains("someip") || low.contains("skeleton")
                })
            {
                has_someip_evidence = true;
            }

            for insn in f_insns {
                if layout.architecture == Architecture::Arm64 {
                    let mut ops = insn.operands.split(',').map(str::trim);
                    let dst = ops.next().unwrap_or_default();
                    let src = ops.next().unwrap_or_default();
                    match insn.mnemonic.as_str() {
                        "mov" | "movz" => {
                            if let Some(idx) = canon_arm64_reg(dst) {
                                if let Some(imm) = immediate(src) {
                                    regs[idx] =
                                        Some(imm << extract_shift_lsl(insn.operands.as_str()));
                                } else if let Some(sidx) = canon_arm64_reg(src) {
                                    regs[idx] = regs[sidx];
                                } else {
                                    regs[idx] = None;
                                }
                            }
                        }
                        "movk" => {
                            if let Some(idx) = canon_arm64_reg(dst)
                                && let Some(imm) = immediate(src)
                            {
                                let shift = extract_shift_lsl(insn.operands.as_str());
                                let cur = regs[idx].unwrap_or(0);
                                regs[idx] = Some(
                                    (cur & !(0xFFFF_u64 << shift)) | ((imm & 0xFFFF) << shift),
                                );
                            }
                        }
                        "strh" => {
                            if let Some(sidx) = canon_arm64_reg(dst)
                                && let Some(val) = regs[sidx]
                                && let Some((_, off)) = parse_mem_base_off(&insn.operands)
                                && (8..=64).contains(&off)
                            {
                                stored_u16s.push((off, (val & 0xFFFF) as u16));
                            }
                        }
                        "str" => {
                            if let Some(sidx) = canon_arm64_reg(dst)
                                && let Some(val) = regs[sidx]
                                && let Some((_, off)) = parse_mem_base_off(&insn.operands)
                                && (8..=64).contains(&off)
                            {
                                let lo = (val & 0xFFFF) as u16;
                                let hi = ((val >> 16) & 0xFFFF) as u16;
                                if lo >= 0x0100 && (1..=64).contains(&hi) {
                                    stored_u16s.push((off, lo));
                                    stored_u16s.push((off + 2, hi));
                                } else if lo >= 0x0100 && val <= 0xFFFF {
                                    stored_u16s.push((off, lo));
                                }
                            }
                        }
                        _ => {}
                    }
                }
            }

            // Look for service_id (>= 0x0100, <= 0xFFFE) + instance_id (1..=255) pair
            if let Some((_, sid)) = stored_u16s
                .iter()
                .find(|&&(_, v)| (0x0100..=0xFFFE).contains(&v))
            {
                let iid = stored_u16s
                    .iter()
                    .find(|&&(off, v)| (1..=255).contains(&v) && *sid != v && off > 0)
                    .map(|&(_, v)| v)
                    .unwrap_or(1);
                let _ = has_someip_evidence;
                vt_to_service.entry(vt_idx).or_insert((*sid, iid));
            }
        }
    }

    // Now analyze every vtable slot AND non-vtable dispatcher function for SOME/IP dispatch
    // A true SOME/IP dispatcher either:
    //  - belongs to a vtable whose constructor bound `(service_id >= 0x0100, instance_id)` AND
    //    dispatches method/event IDs via virtual calls or direct calls, OR
    //  - explicitly parses/constructs a SOME/IP header (service_id + method_id + proto_ver/msg_type)
    //    or references `"ara::com"`/`"someip"`.
    let mut services_map: BTreeMap<(u16, u16), AraComService> = BTreeMap::new();
    let mut classic_gateway_edges: Vec<ClassicGatewayEdge> = Vec::new();
    let mut diag_handlers: Vec<AraDiagBinding> = Vec::new();
    let mut exec_hooks: Vec<AraExecHook> = Vec::new();

    // Reverse lookup: slot_va -> Vec<(vt_idx, slot_idx)>
    let mut slot_to_vts: BTreeMap<u64, Vec<(usize, usize)>> = BTreeMap::new();
    for (vt_idx, vt) in vtables.iter().enumerate() {
        for (slot_idx, &slot_va) in vt.slots.iter().enumerate() {
            slot_to_vts
                .entry(slot_va)
                .or_default()
                .push((vt_idx, slot_idx));
        }
    }

    // Track which vtables are genuine ara::com / ara::diag / classic_gateway vs decoy
    let mut ara_vt_indices: BTreeSet<usize> = BTreeSet::new();

    for &(f_start_va, f_end_va) in &fn_spans {
        let range = analysis.instruction_range(f_start_va, f_end_va);
        let f_insns = &insns[range];
        if f_insns.len() < 3 {
            continue;
        }

        // Check for ara::exec::ReportExecutionState hooks
        let has_exec_str = fn_strs.get(&f_start_va).is_some_and(|strs| {
            strs.iter().any(|(_, s)| {
                let low = s.to_ascii_lowercase();
                low.contains("ara::exec")
                    || low.contains("reportexecutionstate")
                    || low.contains("/run/em")
                    || low.contains("krunning")
                    || low.contains("kterminating")
            })
        });
        if has_exec_str {
            let state = if fn_strs
                .get(&f_start_va)
                .is_some_and(|s| s.iter().any(|(_, t)| t.contains("Terminat")))
            {
                "kTerminating"
            } else {
                "kRunning"
            };
            let target_va = fn_calls
                .get(&f_start_va)
                .and_then(|c| c.first().map(|x| x.1));
            exec_hooks.push(AraExecHook {
                call_site_va: f_start_va,
                state: state.to_owned(),
                target_va,
            });
        }

        // Check for ara::diag UDS dispatcher (`0x22`, `0x27`, `0x2E`, `0x31` + UDS NRC evidence)
        if let Some(consts) = fn_consts.get(&f_start_va) {
            let uds_sids: Vec<u8> = [0x22u32, 0x27, 0x2E, 0x31]
                .into_iter()
                .filter(|s| consts.contains(s))
                .map(|s| s as u8)
                .collect();
            let has_nrc = [0x11u32, 0x12, 0x22, 0x31, 0x33, 0x35]
                .iter()
                .any(|nrc| consts.contains(nrc))
                || fn_strs.get(&f_start_va).is_some_and(|strs| {
                    strs.iter().any(|(_, s)| {
                        let low = s.to_ascii_lowercase();
                        low.contains("ara::diag") || low.contains("uds") || low.contains("nrc")
                    })
                });
            if uds_sids.len() >= 2 && has_nrc {
                for sid in uds_sids {
                    let target = fn_calls
                        .get(&f_start_va)
                        .and_then(|c| c.first().map(|x| x.1))
                        .unwrap_or(f_start_va);
                    let has_sec = fn_has_iam_check(target) || consts.contains(&0x33);
                    diag_handlers.push(AraDiagBinding {
                        uds_sid: sid,
                        did_or_rid: consts
                            .iter()
                            .find(|&&c| (0x0100..=0xFFFF).contains(&c))
                            .map(|&c| c as u16),
                        handler_va: target,
                        dispatcher_va: f_start_va,
                        has_security_check: has_sec,
                    });
                }
            }
        }

        // Check if this function is a SOME/IP method/event dispatcher:
        // 1) Find associated vtable (either this function is a slot of `vt_idx` OR it references/receives `vt_idx`)
        let candidate_vt = slot_to_vts
            .get(&f_start_va)
            .and_then(|vts| {
                vts.iter()
                    .find(|&&(vi, _)| vt_to_service.contains_key(&vi))
                    .copied()
            })
            .map(|(vi, _)| vi)
            .or_else(|| {
                // Or calls/constructs a vtable with a service hint
                vtables
                    .iter()
                    .enumerate()
                    .find(|(vi, vt)| {
                        vt_to_service.contains_key(vi) && vt.ctor_xrefs.contains(&f_start_va)
                    })
                    .map(|(vi, _)| vi)
            });

        // Also allow standalone SOME/IP dispatchers that have a `service_id` constant >= 0x1000 + `>= 2` method IDs
        let f_consts = fn_consts.get(&f_start_va);
        let explicit_someip_str = fn_strs.get(&f_start_va).is_some_and(|strs| {
            strs.iter().any(|(_, s)| {
                let low = s.to_ascii_lowercase();
                low.contains("ara::com") || low.contains("someip") || low.contains("some/ip")
            })
        });

        let (service_id, instance_id, assoc_vt) = if let Some(vi) = candidate_vt {
            let (sid, iid) = vt_to_service[&vi];
            (sid, iid, Some(vi))
        } else if explicit_someip_str
            && let Some(sid) = f_consts.and_then(|cs| {
                cs.iter()
                    .copied()
                    .find(|&c| (0x0100..=0xFFFE).contains(&c))
                    .map(|c| c as u16)
            })
        {
            (sid, 1, None)
        } else {
            continue;
        };

        // Walk instructions of this dispatcher to pair `cmp`/`sub` method/event IDs (and jump tables!)
        // with concrete target handlers (`blr` via vtable slot OR direct `bl`/`b` call).
        let mut regs = [None::<u64>; 31];
        let mut reg_vptr = [false; 31];
        let mut reg_slot_byte_off: [Option<usize>; 31] = [None; 31];
        let mut last_cmp_id: Option<u16> = None;
        let mut case_targets: BTreeMap<u64, u16> = BTreeMap::new(); // branch_target_va -> method/event ID
        let mut arm_has_iam: BTreeMap<u16, bool> = BTreeMap::new();
        let mut active_case_id: Option<u16> = None;
        let mut bindings_found: Vec<(u16, u64, Option<usize>, bool)> = Vec::new(); // (mid, handler_va, slot_idx, has_iam)

        // Check if `Analysis` recovered jump-table Branch edges inside this dispatcher
        let mut jt_targets: Vec<u64> = Vec::new();
        for insn in f_insns {
            if let Ok(refs) = analysis.query_references(false, insn.address..=insn.address) {
                for r in refs.iter() {
                    if r.kind == ReferenceKind::Branch && r.to >= f_start_va && r.to < f_end_va {
                        jt_targets.push(r.to);
                    }
                }
            }
        }

        // If a jump table starts at `base_id` (`sub wT, wM, #base_id`), assign sequential case IDs
        let mut jt_base_id: Option<u16> = None;
        for insn in f_insns {
            if layout.architecture == Architecture::Arm64
                && matches!(insn.mnemonic.as_str(), "sub" | "subs")
                && let Some(imm) = insn.operands.split(',').nth(2).and_then(immediate)
                && (1..=0xFFFE).contains(&imm)
            {
                jt_base_id = Some(imm as u16);
                break;
            }
        }
        if let Some(base_id) = jt_base_id {
            for (idx, &t_va) in jt_targets.iter().enumerate() {
                case_targets
                    .entry(t_va)
                    .or_insert(base_id.saturating_add(idx as u16));
            }
        }

        for insn in f_insns {
            if let Some(&cid) = case_targets.get(&insn.address) {
                active_case_id = Some(cid);
            }
            if layout.architecture == Architecture::Arm64 {
                let mut ops = insn.operands.split(',').map(str::trim);
                let dst = ops.next().unwrap_or_default();
                let src = ops.next().unwrap_or_default();
                let third = ops.next().unwrap_or_default();
                match insn.mnemonic.as_str() {
                    "mov" | "movz" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some(imm) = immediate(src) {
                                regs[idx] = Some(imm << extract_shift_lsl(insn.operands.as_str()));
                            } else if let Some(sidx) = canon_arm64_reg(src) {
                                regs[idx] = regs[sidx];
                                reg_vptr[idx] = reg_vptr[sidx];
                                reg_slot_byte_off[idx] = reg_slot_byte_off[sidx];
                            } else {
                                regs[idx] = None;
                            }
                        }
                    }
                    "movk" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(imm) = immediate(src)
                        {
                            let shift = extract_shift_lsl(insn.operands.as_str());
                            let cur = regs[idx].unwrap_or(0);
                            regs[idx] =
                                Some((cur & !(0xFFFF_u64 << shift)) | ((imm & 0xFFFF) << shift));
                        }
                    }
                    "ldr" | "ldur" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some((base, off)) = parse_mem_base_off(&insn.operands)
                                && let Some(bidx) = canon_arm64_reg(&base)
                            {
                                if off == 0 && bidx == 0 {
                                    reg_vptr[idx] = true;
                                    reg_slot_byte_off[idx] = None;
                                } else if reg_vptr[bidx] && off >= 0 && off % 8 == 0 {
                                    reg_slot_byte_off[idx] = Some(off as usize);
                                    reg_vptr[idx] = false;
                                } else {
                                    reg_vptr[idx] = false;
                                    reg_slot_byte_off[idx] = None;
                                }
                            } else {
                                reg_vptr[idx] = false;
                                reg_slot_byte_off[idx] = None;
                            }
                        }
                    }
                    "cmp" | "subs" => {
                        let cand =
                            immediate(src).or_else(|| canon_arm64_reg(src).and_then(|i| regs[i]));
                        if let Some(v) = cand
                            && (1..=0xFFFE).contains(&v)
                            && v != u64::from(service_id)
                        {
                            last_cmp_id = Some(v as u16);
                            // Also set active_case_id if fallthrough handles the match
                            active_case_id = Some(v as u16);
                        }
                    }
                    "b.eq" => {
                        if let Some(id) = last_cmp_id
                            && let Some(t) = insn.target
                        {
                            case_targets.insert(t, id);
                        }
                    }
                    "b.ne" => {
                        // Typical `cmp w1, #id; b.ne next_case` -> fallthrough IS the case!
                        if let Some(id) = last_cmp_id {
                            active_case_id = Some(id);
                        }
                    }
                    "b" => {
                        active_case_id = None;
                    }
                    "blr" | "br" => {
                        if let Some(mid) = active_case_id
                            && let Some(idx) = canon_arm64_reg(dst)
                            && let Some(byte_off) = reg_slot_byte_off[idx]
                            && let Some(vi) = assoc_vt
                        {
                            let slot_idx = byte_off / 8;
                            if let Some(&handler_va) = vtables[vi].slots.get(slot_idx) {
                                let iam = arm_has_iam.get(&mid).copied().unwrap_or(false)
                                    || fn_has_iam_check(handler_va);
                                bindings_found.push((mid, handler_va, Some(slot_idx), iam));
                            }
                        }
                    }
                    _ => {
                        if insn.flow == Flow::Call
                            && let Some(target) = insn.target
                            && let Some(mid) = active_case_id
                            && is_exec_target(layout, target)
                        {
                            if is_iam_helper_fn(target) {
                                arm_has_iam.insert(mid, true);
                            } else {
                                let iam = arm_has_iam.get(&mid).copied().unwrap_or(false)
                                    || fn_has_iam_check(target);
                                bindings_found.push((mid, target, None, iam));
                            }
                        }
                    }
                }
                let _ = third;
            }
        }

        if bindings_found.is_empty() {
            continue;
        }

        if let Some(vi) = assoc_vt {
            ara_vt_indices.insert(vi);
            vtables[vi].classification = "ara_com_skeleton".into();
        }

        let svc = services_map
            .entry((service_id, instance_id))
            .or_insert_with(|| AraComService {
                service_id,
                instance_id,
                role: "skeleton".into(),
                vtable_va: assoc_vt.map(|vi| vtables[vi].vtable_va),
                dispatcher_va: f_start_va,
                manifest_name: None,
                methods: Vec::new(),
                events: Vec::new(),
                classic_gateway_targets: Vec::new(),
            });

        for (mid, handler_va, slot_idx, has_iam) in bindings_found {
            let is_event = mid >= 0x8000;
            let fwd_classic = fn_classic_target(handler_va);
            if let Some(gw_va) = fwd_classic {
                if !svc.classic_gateway_targets.contains(&gw_va) {
                    svc.classic_gateway_targets.push(gw_va);
                }
                classic_gateway_edges.push(ClassicGatewayEdge {
                    service_id,
                    method_id: mid,
                    source_handler_va: handler_va,
                    gateway_target_va: gw_va,
                    detail: format!(
                        "Adaptive service 0x{service_id:04X} method 0x{mid:04X} (0x{handler_va:x}) forwards to Classic ECU gateway 0x{gw_va:x}."
                    ),
                });
            }
            let binding = AraComMethodBinding {
                service_id,
                instance_id,
                method_id: mid,
                kind: if is_event { "event" } else { "method" }.into(),
                handler_va,
                vtable_va: assoc_vt.map(|vi| vtables[vi].vtable_va),
                vtable_slot: slot_idx,
                dispatcher_va: f_start_va,
                has_iam_check: has_iam,
                forwards_to_classic: fwd_classic,
                manifest_name: None,
                confidence: if slot_idx.is_some() {
                    "high_vtable_slot".into()
                } else {
                    "high_direct_dispatch".into()
                },
            };
            let list = if is_event {
                &mut svc.events
            } else {
                &mut svc.methods
            };
            if !list
                .iter()
                .any(|m| m.method_id == mid && m.handler_va == handler_va)
            {
                list.push(binding);
            }
        }
    }

    // 5. Bind optional AdaptiveManifest metadata + audit IAM grants
    let mut manifest_bound_count = 0usize;
    let mut blind_only_count = 0usize;
    let mut iam_findings: Vec<AraIamFinding> = Vec::new();

    for svc in services_map.values_mut() {
        let m_svc = manifest.and_then(|m| {
            m.services
                .iter()
                .find(|s| s.service_id == svc.service_id && s.instance_id == svc.instance_id)
        });
        if let Some(ms) = m_svc {
            svc.manifest_name = Some(ms.name.clone());
            manifest_bound_count += 1;
        } else {
            blind_only_count += 1;
        }
        for m in svc.methods.iter_mut().chain(svc.events.iter_mut()) {
            if let Some(ms) = m_svc {
                if let Some(mm) = ms.methods.iter().find(|x| x.method_id == m.method_id) {
                    m.manifest_name = Some(mm.name.clone());
                } else if let Some(ee) = ms.events.iter().find(|x| x.event_id == m.method_id) {
                    m.manifest_name = Some(ee.name.clone());
                }
            }
            if m.kind == "method" && !m.has_iam_check {
                iam_findings.push(AraIamFinding {
                    severity: "high".into(),
                    category: "missing_iam_check".into(),
                    service_id: svc.service_id,
                    instance_id: svc.instance_id,
                    method_id: m.method_id,
                    handler_va: Some(m.handler_va),
                    client_id: None,
                    detail: format!(
                        "Adaptive AUTOSAR SOME/IP method 0x{:04X}:0x{:04X} handler at 0x{:x} lacks ara::iam authorization check.",
                        svc.service_id, m.method_id, m.handler_va
                    ),
                });
            }
        }
    }

    // 6. Correlate live SOME/IP & SOME/IP-SD PCAPNG capture
    let mut pcap_correlations = Vec::new();
    let mut someip_sd_services = Vec::new();
    if let Some(cap) = capture {
        for sd in &cap.someip_sd_entries {
            let matched = services_map
                .get(&(sd.service_id, sd.instance_id))
                .map(|s| s.methods.len() + s.events.len())
                .unwrap_or(0);
            someip_sd_services.push(SomeIpSdSummary {
                entry_type_name: sd.entry_type_name.clone(),
                service_id: sd.service_id,
                instance_id: sd.instance_id,
                ipv4_endpoint: sd.ipv4_endpoint.clone(),
                port: sd.port,
                matched_handler_count: matched,
            });
        }
        for pkt in &cap.someip_packets {
            if pkt.service_id == 0xFFFF && pkt.method_id == 0x8100 {
                continue;
            }
            let svc_opt = services_map
                .values()
                .find(|s| s.service_id == pkt.service_id);
            let binding_opt = svc_opt.and_then(|s| {
                s.methods
                    .iter()
                    .chain(s.events.iter())
                    .find(|m| m.method_id == pkt.method_id)
            });
            let mut anomalous = false;
            let mut anomaly_reason = None;
            if let Some(b) = binding_opt
                && !b.has_iam_check
                && pkt.msg_type == 0x00
            {
                anomalous = true;
                anomaly_reason = Some(format!(
                    "Unauthenticated SOME/IP REQUEST from client 0x{:04X} hits unprotected handler 0x{:x}.",
                    pkt.client_id, b.handler_va
                ));
                iam_findings.push(AraIamFinding {
                    severity: "critical".into(),
                    category: "unauthenticated_someip_method".into(),
                    service_id: pkt.service_id,
                    instance_id: b.instance_id,
                    method_id: pkt.method_id,
                    handler_va: Some(b.handler_va),
                    client_id: Some(pkt.client_id),
                    detail: anomaly_reason.clone().unwrap(),
                });
            } else if let Some(m) = manifest {
                let grants: Vec<_> = m
                    .iam_grants
                    .iter()
                    .filter(|g| {
                        g.service_id == pkt.service_id
                            && (g.method_ids.is_empty() || g.method_ids.contains(&pkt.method_id))
                    })
                    .collect();
                if !grants.is_empty()
                    && !grants
                        .iter()
                        .any(|g| g.allowed_clients.contains(&pkt.client_id))
                {
                    anomalous = true;
                    anomaly_reason = Some(format!(
                        "Client 0x{:04X} is not authorized by ara::iam grant for 0x{:04X}:0x{:04X}.",
                        pkt.client_id, pkt.service_id, pkt.method_id
                    ));
                    iam_findings.push(AraIamFinding {
                        severity: "critical".into(),
                        category: "anomalous_someip_client".into(),
                        service_id: pkt.service_id,
                        instance_id: svc_opt.map(|s| s.instance_id).unwrap_or(1),
                        method_id: pkt.method_id,
                        handler_va: binding_opt.map(|b| b.handler_va),
                        client_id: Some(pkt.client_id),
                        detail: anomaly_reason.clone().unwrap(),
                    });
                }
            }
            pcap_correlations.push(SomeIpCorrelation {
                timestamp_s: pkt.timestamp_s,
                service_id: pkt.service_id,
                instance_id: svc_opt.map(|s| s.instance_id),
                method_id: pkt.method_id,
                client_id: pkt.client_id,
                msg_type: pkt.msg_type,
                kind: if pkt.method_id >= 0x8000 {
                    "event".into()
                } else {
                    "method".into()
                },
                handler_va: binding_opt.map(|b| b.handler_va),
                service_name: svc_opt.and_then(|s| s.manifest_name.clone()),
                method_name: binding_opt.and_then(|b| b.manifest_name.clone()),
                classic_gateway_va: binding_opt.and_then(|b| b.forwards_to_classic),
                anomalous,
                anomaly_reason,
            });
        }
    }

    let services: Vec<AraComService> = services_map.into_values().collect();
    let method_count: usize = services.iter().map(|s| s.methods.len()).sum();
    let event_count: usize = services.iter().map(|s| s.events.len()).sum();
    let decoy_vtables_filtered = vtables.len().saturating_sub(ara_vt_indices.len());

    let summary = AdaptiveSummary {
        total_vtables: vtables.len(),
        ara_vtables: ara_vt_indices.len(),
        decoy_vtables_filtered,
        service_count: services.len(),
        method_count,
        event_count,
        diag_handler_count: diag_handlers.len(),
        exec_hook_count: exec_hooks.len(),
        classic_gateway_count: classic_gateway_edges.len(),
        pcap_correlated_count: pcap_correlations
            .iter()
            .filter(|c| c.handler_va.is_some())
            .count(),
        iam_finding_count: iam_findings.len(),
    };

    AdaptiveAutosarReport {
        binary_name: binary_name.to_owned(),
        architecture: layout.architecture.label().to_owned(),
        vtables,
        decoy_vtables_filtered,
        services,
        diag_handlers,
        exec_hooks,
        classic_gateway_edges,
        pcap_correlations,
        someip_sd_services,
        iam_findings,
        manifest_bound_count,
        blind_only_count,
        summary,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_firmware::automotive::{SomeIpPacket, SomeIpSdEntry};

    fn make_arm64_cpp_elf(text: &[u8], rodata: &[u8], entry: u64) -> Vec<u8> {
        let ehdr_sz = 64usize;
        let phdr_sz = 56usize;
        let shdr_sz = 64usize;
        let text_va = 0x400000u64;
        let ro_va = 0x410000u64;
        let text_off = 0x200usize;
        let ro_off = text_off + ((text.len() + 15) & !15);
        let shstr = b"\0.shstrtab\0.text\0.rodata\0";
        let shstr_off = ro_off + ((rodata.len() + 15) & !15);
        let sh_off = shstr_off + ((shstr.len() + 15) & !15);
        let total = sh_off + 4 * shdr_sz;

        let mut elf = vec![0u8; total];
        elf[0..7].copy_from_slice(b"\x7fELF\x02\x01\x01");
        elf[16..18].copy_from_slice(&2u16.to_le_bytes());
        elf[18..20].copy_from_slice(&183u16.to_le_bytes());
        elf[20..24].copy_from_slice(&1u32.to_le_bytes());
        elf[24..32].copy_from_slice(&entry.to_le_bytes());
        elf[32..40].copy_from_slice(&(ehdr_sz as u64).to_le_bytes());
        elf[40..48].copy_from_slice(&(sh_off as u64).to_le_bytes());
        elf[52..54].copy_from_slice(&(ehdr_sz as u16).to_le_bytes());
        elf[54..56].copy_from_slice(&(phdr_sz as u16).to_le_bytes());
        elf[56..58].copy_from_slice(&2u16.to_le_bytes());
        elf[58..60].copy_from_slice(&(shdr_sz as u16).to_le_bytes());
        elf[60..62].copy_from_slice(&4u16.to_le_bytes());
        elf[62..64].copy_from_slice(&1u16.to_le_bytes());

        let p0 = ehdr_sz;
        elf[p0..p0 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p0 + 4..p0 + 8].copy_from_slice(&5u32.to_le_bytes());
        elf[p0 + 8..p0 + 16].copy_from_slice(&(text_off as u64).to_le_bytes());
        elf[p0 + 16..p0 + 24].copy_from_slice(&text_va.to_le_bytes());
        elf[p0 + 24..p0 + 32].copy_from_slice(&text_va.to_le_bytes());
        elf[p0 + 32..p0 + 40].copy_from_slice(&(text.len() as u64).to_le_bytes());
        elf[p0 + 40..p0 + 48].copy_from_slice(&(text.len() as u64).to_le_bytes());

        let p1 = ehdr_sz + phdr_sz;
        elf[p1..p1 + 4].copy_from_slice(&1u32.to_le_bytes());
        elf[p1 + 4..p1 + 8].copy_from_slice(&4u32.to_le_bytes());
        elf[p1 + 8..p1 + 16].copy_from_slice(&(ro_off as u64).to_le_bytes());
        elf[p1 + 16..p1 + 24].copy_from_slice(&ro_va.to_le_bytes());
        elf[p1 + 24..p1 + 32].copy_from_slice(&ro_va.to_le_bytes());
        elf[p1 + 32..p1 + 40].copy_from_slice(&(rodata.len() as u64).to_le_bytes());
        elf[p1 + 40..p1 + 48].copy_from_slice(&(rodata.len() as u64).to_le_bytes());

        elf[text_off..text_off + text.len()].copy_from_slice(text);
        elf[ro_off..ro_off + rodata.len()].copy_from_slice(rodata);
        elf[shstr_off..shstr_off + shstr.len()].copy_from_slice(shstr);

        let write_sh =
            |buf: &mut [u8], idx: usize, nm: u32, fl: u64, va: u64, off: u64, sz: u64| {
                let b = sh_off + idx * shdr_sz;
                buf[b..b + 4].copy_from_slice(&nm.to_le_bytes());
                buf[b + 4..b + 8]
                    .copy_from_slice(&(if idx == 1 { 3u32 } else { 1u32 }).to_le_bytes());
                buf[b + 8..b + 16].copy_from_slice(&fl.to_le_bytes());
                buf[b + 16..b + 24].copy_from_slice(&va.to_le_bytes());
                buf[b + 24..b + 32].copy_from_slice(&off.to_le_bytes());
                buf[b + 32..b + 40].copy_from_slice(&sz.to_le_bytes());
            };
        write_sh(&mut elf, 1, 1, 0, 0, shstr_off as u64, shstr.len() as u64);
        write_sh(
            &mut elf,
            2,
            11,
            6,
            text_va,
            text_off as u64,
            text.len() as u64,
        );
        write_sh(
            &mut elf,
            3,
            17,
            2,
            ro_va,
            ro_off as u64,
            rodata.len() as u64,
        );
        elf
    }

    fn arm64_adrp(rd: u32, pc: u64, target: u64) -> u32 {
        let delta_pages = ((target & !0xFFF) as i64 - (pc & !0xFFF) as i64) >> 12;
        let imm21 = (delta_pages as u32) & 0x1F_FFFF;
        0x9000_0000 | ((imm21 & 3) << 29) | (((imm21 >> 2) & 0x7_FFFF) << 5) | rd
    }

    fn arm64_add_imm(rd: u32, rn: u32, imm12: u32) -> u32 {
        0x9100_0000 | ((imm12 & 0xFFF) << 10) | (rn << 5) | rd
    }

    fn arm64_movz_w(rd: u32, imm16: u16, hw: u32) -> u32 {
        0x5280_0000 | (hw << 21) | (u32::from(imm16) << 5) | rd
    }

    #[test]
    fn recovers_stripped_no_rtti_ara_com_vtable_and_filters_decoy_vtable() {
        // .rodata @ 0x410000:
        // 0x00: TorqueSkeleton vtable (offset_to_top=0, rtti=0, slot0=dispatch@0x400100, slot1=set_torque@0x400180)
        // 0x40: DecoyLogger vtable (offset_to_top=0, rtti=0, slot0=log_msg@0x400200, slot1=flush@0x400220)
        // 0x80: "classic_can_gw\0"
        let mut rodata = vec![0u8; 0x100];
        rodata[0x10..0x18].copy_from_slice(&0x400100u64.to_le_bytes());
        rodata[0x18..0x20].copy_from_slice(&0x400180u64.to_le_bytes());
        rodata[0x50..0x58].copy_from_slice(&0x400200u64.to_le_bytes());
        rodata[0x58..0x60].copy_from_slice(&0x400220u64.to_le_bytes());
        rodata[0x80..0x8F].copy_from_slice(b"classic_can_gw\0");

        let mut text = vec![0u8; 0x300];
        let mut emit = |off: usize, word: u32| {
            text[off..off + 4].copy_from_slice(&word.to_le_bytes());
        };
        // 0x400000: TorqueSkeleton ctor stores vptr (0x410010) into [x0], stores sid=0x1234 into [x0, #8], iid=1 into [x0, #10]
        // Also installs DecoyLogger vptr (0x410050) for negative control
        emit(0x00, arm64_adrp(1, 0x400000, 0x410010));
        emit(0x04, arm64_add_imm(1, 1, 0x010));
        emit(0x08, 0xF900_0001); // str x1, [x0]
        emit(0x0C, arm64_movz_w(2, 0x1234, 0));
        emit(0x10, 0x7900_1002); // strh w2, [x0, #8]
        emit(0x14, arm64_movz_w(3, 1, 0));
        emit(0x18, 0x7900_1403); // strh w3, [x0, #10]
        emit(0x1C, arm64_adrp(4, 0x40001c, 0x410050));
        emit(0x20, arm64_add_imm(4, 4, 0x050));
        emit(0x24, 0xF900_0804); // str x4, [x0, #16]
        emit(0x28, 0xD65F_03C0);

        // 0x400100: dispatch(this=x0, method_id=w1): cmp w1, #1; b.eq 0x400110; ret; 0x400110: ldr x8, [x0]; ldr x9, [x8, #8]; blr x9; ret
        emit(0x100, 0x7100_043F); // cmp w1, #1
        emit(0x104, 0x5400_0040); // b.eq +8 (0x40010c)
        emit(0x108, 0xD65F_03C0);
        emit(0x10C, 0xF940_0008); // ldr x8, [x0]
        emit(0x110, 0xF940_0509); // ldr x9, [x8, #8]
        emit(0x114, 0xD63F_0120); // blr x9
        emit(0x118, 0xD65F_03C0);

        // 0x400180: set_torque (virtual slot 1, unauthenticated, calls Classic gateway 0x400280)
        emit(0x180, 0x9400_0040); // bl 0x400280
        emit(0x184, 0xD65F_03C0);

        // 0x400200 & 0x400220: decoy methods (no service_id, no SOME/IP)
        emit(0x200, 0xD65F_03C0);
        emit(0x220, 0xD65F_03C0);

        // 0x400280: classic_can_gw helper referencing "classic_can_gw"
        emit(0x280, arm64_adrp(0, 0x400280, 0x410080));
        emit(0x284, arm64_add_imm(0, 0, 0x080));
        emit(0x288, 0xD65F_03C0);

        let elf = make_arm64_cpp_elf(&text, &rodata, 0x400000);
        let analysis = Analysis::analyze(Arc::from(elf), None, None).unwrap();

        let cap = BusCapture {
            format: "PCAPNG".into(),
            someip_packets: vec![SomeIpPacket {
                timestamp_s: 0.5,
                service_id: 0x1234,
                method_id: 1,
                client_id: 0x0999,
                session_id: 1,
                proto_ver: 1,
                iface_ver: 1,
                msg_type: 0x00,
                return_code: 0,
                payload: vec![0x01, 0x02],
            }],
            someip_sd_entries: vec![SomeIpSdEntry {
                timestamp_s: 0.1,
                entry_type: 1,
                entry_type_name: "OfferService".into(),
                service_id: 0x1234,
                instance_id: 1,
                major_version: 1,
                ttl: 3,
                minor_version_or_eventgroup: 0,
                ipv4_endpoint: Some("10.0.0.2".into()),
                port: Some(30501),
                l4_proto: Some("udp".into()),
            }],
            ..Default::default()
        };

        let report = analyze_adaptive_autosar(&analysis, "zonal_ctrl", Some(&cap), None);
        assert_eq!(report.vtables.len(), 2);
        assert_eq!(report.decoy_vtables_filtered, 1);
        assert_eq!(report.services.len(), 1);
        assert_eq!(report.services[0].service_id, 0x1234);
        assert_eq!(report.services[0].methods.len(), 1);
        assert_eq!(report.services[0].methods[0].method_id, 1);
        assert_eq!(report.services[0].methods[0].handler_va, 0x400180);
        assert_eq!(report.services[0].methods[0].vtable_slot, Some(1));
        assert_eq!(
            report.services[0].methods[0].forwards_to_classic,
            Some(0x400280)
        );
        assert_eq!(report.pcap_correlations.len(), 1);
        assert_eq!(report.pcap_correlations[0].handler_va, Some(0x400180));
        assert_eq!(
            report.pcap_correlations[0].classic_gateway_va,
            Some(0x400280)
        );
        assert!(report.pcap_correlations[0].anomalous);
    }
}
