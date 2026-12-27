#![forbid(unsafe_code)]

use crate::Analysis;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use zeus_arch::decode::{Decoder, Flow, Instruction, immediate};
use zeus_core::arch::{Architecture, Endian, Layout};
use zeus_firmware::android_images::{
    InitServiceDef, SuperImage, VabDeltaAuditReport, VabModifiedByteRange, VintfHalDef,
    inspect_avb, parse_init_services_text, parse_vintf_hals_text, reconstruct_vab_partition,
};
use zeus_firmware::{ErofsReport, parse_erofs};

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VhalPropertyHandler {
    pub binary_name: String,
    pub property_id: u32,
    pub property_name: String,
    pub safety_critical: bool,
    pub operation: String,
    pub handler_va: u64,
    pub discovery_source: String,
    pub has_caller_auth: bool,
    pub vab_modified: bool,
    pub bridges: Vec<String>,
    pub target_paths: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AaosBridgeEdge {
    pub binary_name: String,
    pub property_id: u32,
    pub property_name: String,
    pub handler_va: u64,
    pub bridge_kind: String,
    pub target: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AaosSecurityFinding {
    pub severity: String,
    pub category: String,
    pub binary_name: String,
    pub property_id: Option<u32>,
    pub property_name: Option<String>,
    pub handler_va: Option<u64>,
    pub selinux_context: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AaosBinaryReport {
    pub binary_name: String,
    pub architecture: String,
    pub is_vhal: bool,
    pub selinux_context: Option<String>,
    pub vab_modified: bool,
    pub handlers: Vec<VhalPropertyHandler>,
    pub bridges: Vec<AaosBridgeEdge>,
    pub findings: Vec<AaosSecurityFinding>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AaosSummary {
    pub binaries_analyzed: usize,
    pub vhal_binaries: usize,
    pub recovered_handlers: usize,
    pub bridges_found: usize,
    pub vab_modified_files: usize,
    pub finding_count: usize,
    pub critical_findings: usize,
    pub high_findings: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AaosAvbSummary {
    pub algorithm: u32,
    pub signature_present: bool,
    pub signature_verified: bool,
    pub public_key_sha256: Option<String>,
    pub descriptor_count: usize,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AaosReport {
    pub source_kind: String,
    pub partition: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub avb: Option<AaosAvbSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub erofs: Option<ErofsReport>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub vab_delta: Option<VabDeltaAuditReport>,
    pub init_services: Vec<InitServiceDefView>,
    pub vintf_hals: Vec<VintfHalDefView>,
    pub binaries: Vec<AaosBinaryReport>,
    pub handlers: Vec<VhalPropertyHandler>,
    pub bridges: Vec<AaosBridgeEdge>,
    pub findings: Vec<AaosSecurityFinding>,
    pub summary: AaosSummary,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InitServiceDefView {
    pub name: String,
    pub executable: String,
    pub user: Option<String>,
    pub group: Option<String>,
    pub seclabel: Option<String>,
    pub capabilities: Vec<String>,
    pub sockets: Vec<String>,
    pub interfaces: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct VintfHalDefView {
    pub format: String,
    pub interface: String,
    pub instance: String,
    pub versions: Vec<String>,
}

impl From<InitServiceDef> for InitServiceDefView {
    fn from(s: InitServiceDef) -> Self {
        Self {
            name: s.name,
            executable: s.executable,
            user: s.user,
            group: s.group,
            seclabel: s.seclabel,
            capabilities: s.capabilities,
            sockets: s.sockets,
            interfaces: s.interfaces,
        }
    }
}

impl From<VintfHalDef> for VintfHalDefView {
    fn from(v: VintfHalDef) -> Self {
        Self {
            format: v.format,
            interface: v.interface,
            instance: v.instance,
            versions: v.versions,
        }
    }
}

/// Canonical AOSP `VehicleProperty` ID lookup + OEM vendor properties (`0x2100_0000..=0x2FFF_FFFF`).
pub fn lookup_vehicle_property(id: u32) -> Option<(String, bool)> {
    let known = match id {
        0x1160_0207 => Some(("PERF_VEHICLE_SPEED", true)),
        0x1140_0409 => Some(("IGNITION_STATE", true)),
        0x1620_0B02 => Some(("DOOR_LOCK", true)),
        0x1120_0B00 => Some(("DOOR_POS", true)),
        0x1160_0309 => Some(("EV_BATTERY_LEVEL", false)),
        0x1120_030A => Some(("EV_CHARGE_PORT_OPEN", true)),
        0x1160_030C => Some(("EV_CHARGE_LIMIT", true)),
        0x1140_0315 => Some(("EV_CURRENT_BATTERY_CHARGING_STATE", false)),
        0x1560_0503 => Some(("HVAC_TEMPERATURE_SET", false)),
        0x1540_0500 => Some(("HVAC_FAN_SPEED", false)),
        0x1120_0402 => Some(("PARKING_BRAKE_ON", true)),
        0x1140_0400 => Some(("GEAR_SELECTION", true)),
        0x1140_0401 => Some(("CURRENT_GEAR", false)),
        0x1120_0407 => Some(("NIGHT_MODE", false)),
        0x1160_0307 => Some(("FUEL_LEVEL", false)),
        0x1160_0209 => Some(("STEERING_ANGLE", true)),
        0x1160_0204 => Some(("ENGINE_RPM", false)),
        0x1140_0F01 => Some(("VEHICLE_MAP_SERVICE", false)),
        _ => None,
    };
    if let Some((name, critical)) = known {
        return Some((name.to_owned(), critical));
    }
    if (0x2100_0000..=0x2FFF_FFFF).contains(&id) {
        return Some((format!("VENDOR_PROPERTY_0x{id:08X}"), true));
    }
    None
}

fn read_u32_layout(layout: &Layout, bytes: &[u8], va: u64) -> Option<u32> {
    let off = layout.file_offset(va)?.checked_sub(layout.slice.start)?;
    let arr: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(match layout.endian {
        Endian::Little => u32::from_le_bytes(arr),
        Endian::Big => u32::from_be_bytes(arr),
    })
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

fn decode_all_instructions(analysis: &Analysis) -> Vec<Instruction> {
    if analysis.has_compact_instructions() {
        return analysis
            .decode_index_range(0..analysis.instruction_count())
            .into_owned();
    }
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
            dec.section(&payload[start..end], sec.address, 250_000, &mut out);
        }
    }
    out.sort_by_key(|r| r.address);
    out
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

fn extract_shift_lsl(rest: &str) -> u32 {
    if let Some((_, amt)) = rest.split_once("lsl") {
        immediate(amt.trim().trim_start_matches('#')).unwrap_or(0) as u32
    } else {
        0
    }
}

fn parse_mem_base_off(operands: &str) -> Option<(String, i64)> {
    let start = operands.find('[')?;
    let end = operands[start + 1..].find(']')? + start + 1;
    let inner = operands[start + 1..end].trim();
    if let Some((base, off_tok)) = inner.split_once(',') {
        let s = off_tok.trim().trim_start_matches('#').trim();
        let off = if let Some(neg) = s.strip_prefix('-') {
            -(immediate(neg)? as i64)
        } else {
            immediate(s)? as i64
        };
        Some((base.trim().to_ascii_lowercase(), off))
    } else {
        Some((inner.to_ascii_lowercase(), 0))
    }
}

fn function_bounds(analysis: &Analysis, va: u64) -> (u64, u64) {
    let idx = analysis.functions.partition_point(|f| f.start <= va);
    if idx > 0 {
        let f = &analysis.functions[idx - 1];
        if va >= f.start && va < f.end {
            return (f.start, f.end);
        }
    }
    (va, va + 0x100)
}

fn handler_overlaps_vab(
    layout: &Layout,
    fn_start: u64,
    fn_end: u64,
    vab_ranges: &[VabModifiedByteRange],
) -> bool {
    for r in vab_ranges {
        for off in (r.start..r.end).step_by(4) {
            if let Some(va) = layout.address_at(off)
                && va >= fn_start
                && va < fn_end
            {
                return true;
            }
        }
    }
    false
}

/// Analyze a stripped (or symbolized) AAOS VHAL or system ELF binary, correlating
/// `VehicleProperty` dispatch handlers, Binder caller UID checks, `vsock`/SOME/IP/QNX/CAN bridges,
/// `SELinux` contexts, and `VAB` COW modified byte ranges.
pub fn analyze_vhal_binary(
    analysis: &Analysis,
    binary_name: &str,
    init_services: &[InitServiceDef],
    vintf_hals: &[VintfHalDef],
    selinux_context: Option<&str>,
    vab_changed_ranges: &[VabModifiedByteRange],
    base_analysis: Option<&Analysis>,
) -> AaosBinaryReport {
    let layout = &analysis.layout;
    let payload = &analysis.bytes[layout.slice.clone()];
    let insns = decode_all_instructions(analysis);

    let mut string_by_va: BTreeMap<u64, String> = BTreeMap::new();
    for s in &analysis.strings {
        string_by_va.insert(s.address, s.text.clone());
    }

    // Collect named auth / bridge symbols when present
    let mut auth_sym_vas = BTreeSet::new();
    for sym in &layout.symbols {
        let Some(addr) = sym.address else {
            continue;
        };
        let low = sym.name.to_ascii_lowercase();
        if low.contains("getcallinguid")
            || low.contains("checkpermission")
            || low.contains("checkcallingpermission")
            || low.contains("verifycaller")
        {
            auth_sym_vas.insert(addr);
        }
    }

    // Per-function facts: strings, calls, constant comparisons, UID/error-return patterns
    #[derive(Default)]
    struct FnBehavior {
        strings: Vec<String>,
        calls: Vec<u64>,
        prop_cmps: Vec<u32>,
        calls_uid_check: bool,
        compares_uid_const: bool,
        returns_perm_denied: bool,
        mentions_af_vsock: bool,
        mentions_pf_can: bool,
        mentions_someip_port: bool,
    }

    let mut fn_list: Vec<(u64, u64)> = analysis
        .functions
        .iter()
        .map(|f| (f.start, f.end))
        .collect();
    if fn_list.is_empty() && !insns.is_empty() {
        fn_list.push((
            insns.first().unwrap().address,
            insns.last().unwrap().address + 4,
        ));
    }

    let mut fn_behaviors: BTreeMap<u64, FnBehavior> = BTreeMap::new();

    for &(f_start, f_end) in &fn_list {
        let range = analysis.instruction_range(f_start, f_end);
        let f_insns = &insns[range];
        let mut beh = FnBehavior::default();
        let mut regs: [Option<u64>; 31] = [None; 31];
        let mut pages: [Option<u64>; 31] = [None; 31];

        for insn in f_insns {
            if insn.flow == Flow::Call
                && let Some(t) = insn.target
            {
                beh.calls.push(t);
                if auth_sym_vas.contains(&t) {
                    beh.calls_uid_check = true;
                }
                if regs[0] == Some(40) {
                    beh.mentions_af_vsock = true;
                } else if regs[0] == Some(29) {
                    beh.mentions_pf_can = true;
                }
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
                            if let Some(s) = string_by_va.get(&addr) {
                                beh.strings.push(s.clone());
                            }
                        }
                    }
                    "add" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && !insn.operands.contains("lsl")
                            && let Some(sidx) = canon_arm64_reg(src)
                            && let Some(page) = pages[sidx]
                            && let Some(off) = immediate(third)
                            && let Some(addr) = page.checked_add(off)
                        {
                            regs[idx] = Some(addr);
                            if let Some(s) = string_by_va.get(&addr) {
                                beh.strings.push(s.clone());
                            }
                        }
                    }
                    "mov" | "movz" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some(imm) = immediate(src) {
                                let shift = extract_shift_lsl(insn.operands.as_str());
                                let val = imm << shift;
                                regs[idx] = Some(val);
                                if matches!(val, 30490 | 30500 | 30501 | 30502) {
                                    beh.mentions_someip_port = true;
                                }
                            } else if let Some(sidx) = canon_arm64_reg(src) {
                                regs[idx] = regs[sidx];
                            } else {
                                regs[idx] = None;
                            }
                        }
                    }
                    "movn" => {
                        if let Some(idx) = canon_arm64_reg(dst)
                            && let Some(imm) = immediate(src)
                        {
                            let shift = extract_shift_lsl(insn.operands.as_str());
                            let raw = !(imm << shift);
                            let val = if dst.starts_with('w') {
                                raw & 0xFFFF_FFFF
                            } else {
                                raw
                            };
                            regs[idx] = Some(val);
                            if matches!(val, 0xFFFF_FFFF | 0xFFFF_FFF3 | 0xFFFF_FFFC | 1 | 13) {
                                beh.returns_perm_denied = true;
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
                            regs[idx] = Some((cur & mask) | ((imm & 0xFFFF) << shift));
                        }
                    }
                    "ldr" | "ldur" => {
                        if let Some(idx) = canon_arm64_reg(dst) {
                            if let Some(pool_va) = insn.data_target {
                                let v = if dst.starts_with('w') {
                                    read_u32_layout(layout, payload, pool_va).map(u64::from)
                                } else {
                                    read_u64_layout(layout, payload, pool_va)
                                };
                                regs[idx] = v;
                                if let Some(val) = v
                                    && let Some(s) = string_by_va.get(&val)
                                {
                                    beh.strings.push(s.clone());
                                }
                            } else if let Some((base, off)) = parse_mem_base_off(&insn.operands)
                                && let Some(bidx) = canon_arm64_reg(&base)
                                && let Some(page) = pages[bidx]
                                && off >= 0
                            {
                                let addr = page.saturating_add(off as u64);
                                regs[idx] = if dst.starts_with('w') {
                                    read_u32_layout(layout, payload, addr).map(u64::from)
                                } else {
                                    read_u64_layout(layout, payload, addr)
                                };
                            } else {
                                regs[idx] = None;
                            }
                        }
                    }
                    "cmp" | "subs" => {
                        let lhs = canon_arm64_reg(dst).and_then(|i| regs[i]);
                        let rhs =
                            immediate(src).or_else(|| canon_arm64_reg(src).and_then(|i| regs[i]));
                        for cand in [lhs, rhs].into_iter().flatten() {
                            if let Ok(u) = u32::try_from(cand)
                                && lookup_vehicle_property(u).is_some()
                            {
                                beh.prop_cmps.push(u);
                            }
                        }
                        if matches!(immediate(src), Some(0 | 1000 | 1001 | 1002)) {
                            beh.compares_uid_const = true;
                        }
                    }
                    _ => {}
                }
            }
        }
        fn_behaviors.insert(f_start, beh);
    }

    // Helper: inspect a handler VA (and its 1-hop callees) for auth checks and outgoing bridges
    let inspect_handler_ctx = |handler_va: u64,
                               an: &Analysis,
                               behs: &BTreeMap<u64, FnBehavior>|
     -> (bool, Vec<String>, Vec<String>) {
        let mut has_auth = false;
        let mut bridges = BTreeSet::new();
        let mut targets = BTreeSet::new();

        let mut to_visit = vec![handler_va];
        if let Some(b) = behs.get(&handler_va) {
            for &c in &b.calls {
                to_visit.push(c);
            }
        }
        for va in to_visit {
            if auth_sym_vas.contains(&va) {
                has_auth = true;
            }
            let Some(b) = behs.get(&va) else {
                continue;
            };
            if b.calls_uid_check || (b.compares_uid_const && b.returns_perm_denied) {
                has_auth = true;
            }
            if b.mentions_af_vsock {
                bridges.insert("vsock".to_owned());
            }
            if b.mentions_pf_can {
                bridges.insert("can".to_owned());
            }
            if b.mentions_someip_port {
                bridges.insert("someip".to_owned());
            }
            for s in &b.strings {
                let low = s.to_ascii_lowercase();
                if low.contains("vsock") {
                    bridges.insert("vsock".to_owned());
                    targets.insert(s.clone());
                } else if low.contains("someip") || low.contains("some/ip") {
                    bridges.insert("someip".to_owned());
                    targets.insert(s.clone());
                } else if low.contains("/dev/veh_gateway")
                    || low.contains("/dev/qnx")
                    || low.contains("/dev/virtio")
                    || low.contains("qvm")
                {
                    bridges.insert("qnx_gateway".to_owned());
                    targets.insert(s.clone());
                } else if low.starts_with("/dev/") {
                    bridges.insert("dev_node".to_owned());
                    targets.insert(s.clone());
                } else if low.contains("can0") || low.contains("vcan") {
                    bridges.insert("can".to_owned());
                    targets.insert(s.clone());
                } else if low.contains("callinguid") || low.contains("permission") {
                    has_auth = true;
                }
            }
            let _ = an;
        }
        (
            has_auth,
            bridges.into_iter().collect(),
            targets.into_iter().collect(),
        )
    };

    // 1. Static VehicleProperty dispatch tables in .rodata / .data
    // Supports 24B `(prop_id: u32, flags: u32, get_fn: u64, set_fn: u64)`,
    // 32B `(prop_id: u32, flags: u32, get_fn: u64, set_fn: u64, sub_fn: u64)`,
    // and 16B `(prop_id: u32, flags: u32, handler_fn: u64)`
    let mut handlers: Vec<VhalPropertyHandler> = Vec::new();
    let mut seen_handler_keys = BTreeSet::new();

    for sec in &layout.sections {
        if sec.executable || sec.file_size < 32 {
            continue;
        }
        let sec_start = sec.address;
        let sec_end = sec.address.saturating_add(sec.file_size as u64);
        for stride in [32u64, 24, 16] {
            let mut cursor = (sec_start + 7) & !7;
            while cursor + stride * 2 <= sec_end {
                let mut rows = Vec::new();
                let mut probe = cursor;
                while probe + stride <= sec_end && rows.len() < 128 {
                    let Some(prop_id) = read_u32_layout(layout, payload, probe) else {
                        break;
                    };
                    let Some(flags) = read_u32_layout(layout, payload, probe + 4) else {
                        break;
                    };
                    let Some((prop_name, critical)) = lookup_vehicle_property(prop_id) else {
                        break;
                    };
                    if flags > 0xFFFF {
                        break;
                    }
                    let fn1 = read_u64_layout(layout, payload, probe + 8).unwrap_or(0);
                    let fn2 = if stride >= 24 {
                        read_u64_layout(layout, payload, probe + 16).unwrap_or(0)
                    } else {
                        0
                    };
                    let fn3 = if stride >= 32 {
                        read_u64_layout(layout, payload, probe + 24).unwrap_or(0)
                    } else {
                        0
                    };
                    let any_valid = [fn1, fn2, fn3]
                        .into_iter()
                        .any(|f| is_exec_target(layout, f));
                    let all_valid = [fn1, fn2, fn3]
                        .into_iter()
                        .all(|f| f == 0 || is_exec_target(layout, f));
                    if !any_valid || !all_valid {
                        break;
                    }
                    rows.push((prop_id, prop_name, critical, flags, fn1, fn2, fn3));
                    probe += stride;
                }
                if rows.len() >= 2 {
                    for (prop_id, prop_name, critical, flags, fn1, fn2, fn3) in rows {
                        let ops: Vec<(&str, u64)> = if stride == 16 {
                            let op = if flags & 2 != 0 { "set" } else { "get" };
                            vec![(op, fn1)]
                        } else {
                            let mut v = Vec::new();
                            if fn1 != 0 {
                                v.push(("get", fn1));
                            }
                            if fn2 != 0 {
                                v.push(("set", fn2));
                            }
                            if fn3 != 0 {
                                v.push(("subscribe", fn3));
                            }
                            v
                        };
                        for (op, hva) in ops {
                            if !seen_handler_keys.insert((prop_id, op.to_owned(), hva)) {
                                continue;
                            }
                            let (f_start, f_end) = function_bounds(analysis, hva);
                            let vab_mod =
                                handler_overlaps_vab(layout, f_start, f_end, vab_changed_ranges);
                            let (has_auth, bridges, targets) =
                                inspect_handler_ctx(hva, analysis, &fn_behaviors);
                            handlers.push(VhalPropertyHandler {
                                binary_name: binary_name.to_owned(),
                                property_id: prop_id,
                                property_name: prop_name.clone(),
                                safety_critical: critical,
                                operation: op.to_owned(),
                                handler_va: hva,
                                discovery_source: format!("vhal_table_{stride}B"),
                                has_caller_auth: has_auth,
                                vab_modified: vab_mod,
                                bridges,
                                target_paths: targets,
                            });
                        }
                    }
                    cursor = probe;
                } else {
                    cursor += 8;
                }
            }
        }
    }

    // 2. Fallback/supplement: code-level VehicleProperty comparisons in functions
    for (&f_va, beh) in &fn_behaviors {
        if beh.prop_cmps.is_empty() {
            continue;
        }
        let is_set_fn = beh.strings.iter().any(|s| {
            let low = s.to_ascii_lowercase();
            low.contains("set") || low.contains("write")
        }) || beh.compares_uid_const
            || !beh.strings.is_empty();
        for &prop_id in &beh.prop_cmps {
            let Some((prop_name, critical)) = lookup_vehicle_property(prop_id) else {
                continue;
            };
            if handlers.iter().any(|h| h.property_id == prop_id) {
                continue;
            }
            let op = if is_set_fn { "set" } else { "get" };
            if !seen_handler_keys.insert((prop_id, op.to_owned(), f_va)) {
                continue;
            }
            let (f_start, f_end) = function_bounds(analysis, f_va);
            let vab_mod = handler_overlaps_vab(layout, f_start, f_end, vab_changed_ranges);
            let (has_auth, bridges, targets) = inspect_handler_ctx(f_va, analysis, &fn_behaviors);
            handlers.push(VhalPropertyHandler {
                binary_name: binary_name.to_owned(),
                property_id: prop_id,
                property_name: prop_name,
                safety_critical: critical,
                operation: op.to_owned(),
                handler_va: f_va,
                discovery_source: "vhal_code_cmp".into(),
                has_caller_auth: has_auth,
                vab_modified: vab_mod,
                bridges,
                target_paths: targets,
            });
        }
    }

    // Match init.rc service metadata for this binary
    let matching_init = init_services.iter().find(|svc| {
        svc.executable == binary_name
            || svc.executable.trim_start_matches('/') == binary_name.trim_start_matches('/')
            || Path::new(&svc.executable).file_name() == Path::new(binary_name).file_name()
    });
    let eff_selinux = selinux_context
        .map(str::to_owned)
        .or_else(|| matching_init.and_then(|s| s.seclabel.clone()));

    let is_vhal = !handlers.is_empty()
        || vintf_hals
            .iter()
            .any(|h| h.interface.contains("automotive.vehicle"))
            && matching_init.is_some();

    let mut bridges = Vec::new();
    let mut findings = Vec::new();

    for h in &handlers {
        for bkind in &h.bridges {
            let target = h
                .target_paths
                .first()
                .cloned()
                .unwrap_or_else(|| bkind.clone());
            bridges.push(AaosBridgeEdge {
                binary_name: binary_name.to_owned(),
                property_id: h.property_id,
                property_name: h.property_name.clone(),
                handler_va: h.handler_va,
                bridge_kind: bkind.clone(),
                target,
            });
        }

        if h.operation == "set" && h.safety_critical && !h.has_caller_auth {
            let base_had_auth = base_analysis.map(|base_an| {
                let base_rep = analyze_vhal_binary(
                    base_an,
                    binary_name,
                    init_services,
                    vintf_hals,
                    selinux_context,
                    &[],
                    None,
                );
                base_rep.handlers.iter().any(|bh| {
                    bh.property_id == h.property_id && bh.operation == "set" && bh.has_caller_auth
                })
            });
            if h.vab_modified || base_had_auth == Some(true) {
                findings.push(AaosSecurityFinding {
                    severity: "critical".into(),
                    category: "vab_injected_vhal_bypass".into(),
                    binary_name: binary_name.to_owned(),
                    property_id: Some(h.property_id),
                    property_name: Some(h.property_name.clone()),
                    handler_va: Some(h.handler_va),
                    selinux_context: eff_selinux.clone(),
                    detail: format!(
                        "Virtual A/B COW delta modified VHAL set handler for {} (0x{:08X}) at 0x{:x}, bypassing Binder caller UID/permission verification.",
                        h.property_name, h.property_id, h.handler_va
                    ),
                });
            } else {
                findings.push(AaosSecurityFinding {
                    severity: "high".into(),
                    category: "vhal_missing_caller_auth".into(),
                    binary_name: binary_name.to_owned(),
                    property_id: Some(h.property_id),
                    property_name: Some(h.property_name.clone()),
                    handler_va: Some(h.handler_va),
                    selinux_context: eff_selinux.clone(),
                    detail: format!(
                        "Safety-critical VHAL set handler for {} (0x{:08X}) at 0x{:x} lacks Binder caller UID/permission checks.",
                        h.property_name, h.property_id, h.handler_va
                    ),
                });
            }
        } else if h.vab_modified {
            findings.push(AaosSecurityFinding {
                severity: "medium".into(),
                category: "vab_modified_vhal_handler".into(),
                binary_name: binary_name.to_owned(),
                property_id: Some(h.property_id),
                property_name: Some(h.property_name.clone()),
                handler_va: Some(h.handler_va),
                selinux_context: eff_selinux.clone(),
                detail: format!(
                    "VAB COW snapshot modified bytes inside VHAL {} handler for {} (0x{:08X}) at 0x{:x}.",
                    h.operation, h.property_name, h.property_id, h.handler_va
                ),
            });
        }
    }

    if is_vhal
        && let Some(ctx) = &eff_selinux
        && (ctx.contains("unconfined") || ctx.contains("permissive") || ctx.contains(":su:"))
    {
        findings.push(AaosSecurityFinding {
            severity: "high".into(),
            category: "selinux_overly_permissive".into(),
            binary_name: binary_name.to_owned(),
            property_id: None,
            property_name: None,
            handler_va: None,
            selinux_context: Some(ctx.clone()),
            detail: format!(
                "VHAL service '{binary_name}' runs under permissive SELinux context '{ctx}'."
            ),
        });
    }

    AaosBinaryReport {
        binary_name: binary_name.to_owned(),
        architecture: layout.architecture.label().to_owned(),
        is_vhal,
        selinux_context: eff_selinux,
        vab_modified: !vab_changed_ranges.is_empty(),
        handlers,
        bridges,
        findings,
    }
}

/// Inspect an AAOS `super.img` or raw `EROFS` partition (optionally applying a Virtual A/B COW
/// snapshot), extracting `SELinux` xattrs, `init.*.rc`, `vintf`, and analyzing every embedded ELF.
pub fn inspect_aaos_image(
    image_path: &Path,
    partition: Option<&str>,
    cow_path: Option<&Path>,
) -> Result<AaosReport, String> {
    let raw = std::fs::read(image_path).map_err(|e| format!("Read AAOS image failed: {e}"))?;
    let avb = inspect_avb(image_path, None).ok().map(|r| AaosAvbSummary {
        algorithm: r.algorithm,
        signature_present: r.signature_present,
        signature_verified: r.signature_verified,
        public_key_sha256: r.public_key_sha256,
        descriptor_count: r.descriptors.len(),
    });

    let (source_kind, chosen_part, base_bytes) =
        if raw.len() >= 1152 && raw[1024..1028] == [0xE2, 0xE1, 0xF5, 0xE0] {
            ("erofs".to_owned(), None, raw)
        } else {
            let mut super_img = SuperImage::open(image_path, Some(0))
                .or_else(|_| SuperImage::open(image_path, None))?;
            let part_name = if let Some(p) = partition {
                p.to_owned()
            } else {
                super_img
                    .report
                    .partitions
                    .iter()
                    .find(|p| p.name.starts_with("vendor"))
                    .or_else(|| super_img.report.partitions.first())
                    .map(|p| p.name.clone())
                    .ok_or("No logical partitions in super.img.")?
            };
            let bytes = super_img.read_partition_bytes(&part_name, 128 * 1024 * 1024)?;
            ("super_erofs".to_owned(), Some(part_name), bytes)
        };

    let (active_bytes, vab_delta, base_erofs_map) = if let Some(cow_file) = cow_path {
        let cow_bytes =
            std::fs::read(cow_file).map_err(|e| format!("Read VAB COW snapshot failed: {e}"))?;
        let base_erofs = parse_erofs(&base_bytes, 2048, 128 * 1024 * 1024).ok();
        let base_map: BTreeMap<String, Vec<u8>> = base_erofs
            .map(|r| {
                r.entries
                    .into_iter()
                    .filter(|e| !e.is_dir && e.data.starts_with(b"\x7fELF"))
                    .map(|e| (e.path, e.data))
                    .collect()
            })
            .unwrap_or_default();
        let (reconstructed, delta) =
            reconstruct_vab_partition(&base_bytes, &cow_bytes, 128 * 1024 * 1024)?;
        (reconstructed, Some(delta), base_map)
    } else {
        (base_bytes, None, BTreeMap::new())
    };

    let erofs = parse_erofs(&active_bytes, 2048, 128 * 1024 * 1024)?;

    let mut init_services = Vec::new();
    let mut vintf_hals = Vec::new();
    for entry in &erofs.entries {
        if entry.is_dir {
            continue;
        }
        if entry.path.ends_with(".rc")
            && let Ok(txt) = std::str::from_utf8(&entry.data)
        {
            init_services.extend(parse_init_services_text(txt));
        } else if entry.path.ends_with(".xml")
            && entry.path.contains("vintf")
            && let Ok(txt) = std::str::from_utf8(&entry.data)
            && let Ok(hals) = parse_vintf_hals_text(txt)
        {
            vintf_hals.extend(hals);
        }
    }

    let delta_ranges_by_path: BTreeMap<String, Vec<VabModifiedByteRange>> = vab_delta
        .as_ref()
        .map(|d| {
            d.file_deltas
                .iter()
                .map(|fd| (fd.path.clone(), fd.changed_ranges.clone()))
                .collect()
        })
        .unwrap_or_default();

    let mut binaries = Vec::new();
    let mut handlers = Vec::new();
    let mut bridges = Vec::new();
    let mut findings = Vec::new();

    for entry in &erofs.entries {
        if entry.is_dir || !entry.data.starts_with(b"\x7fELF") {
            continue;
        }
        let Ok(analysis) =
            Analysis::analyze(std::sync::Arc::from(entry.data.as_slice()), None, None)
        else {
            continue;
        };
        let base_an = base_erofs_map
            .get(&entry.path)
            .and_then(|b| Analysis::analyze(std::sync::Arc::from(b.as_slice()), None, None).ok());
        let changed = delta_ranges_by_path
            .get(&entry.path)
            .map(Vec::as_slice)
            .unwrap_or(&[]);
        let brep = analyze_vhal_binary(
            &analysis,
            &entry.path,
            &init_services,
            &vintf_hals,
            entry.selinux_context.as_deref(),
            changed,
            base_an.as_ref(),
        );
        handlers.extend(brep.handlers.clone());
        bridges.extend(brep.bridges.clone());
        findings.extend(brep.findings.clone());
        binaries.push(brep);
    }

    let vhal_binaries = binaries.iter().filter(|b| b.is_vhal).count();
    let critical_findings = findings.iter().filter(|f| f.severity == "critical").count();
    let high_findings = findings.iter().filter(|f| f.severity == "high").count();

    Ok(AaosReport {
        source_kind,
        partition: chosen_part,
        avb,
        erofs: Some(erofs),
        vab_delta,
        init_services: init_services.into_iter().map(Into::into).collect(),
        vintf_hals: vintf_hals.into_iter().map(Into::into).collect(),
        summary: AaosSummary {
            binaries_analyzed: binaries.len(),
            vhal_binaries,
            recovered_handlers: handlers.len(),
            bridges_found: bridges.len(),
            vab_modified_files: delta_ranges_by_path.len(),
            finding_count: findings.len(),
            critical_findings,
            high_findings,
        },
        binaries,
        handlers,
        bridges,
        findings,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;

    fn make_arm64_vhal_elf(text: &[u8], rodata: &[u8], entry: u64) -> Vec<u8> {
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
    fn recovers_vhal_table_bridges_and_vab_injected_bypass_with_zero_fps() {
        let mut rodata = vec![0u8; 0x100];
        rodata[0x00..0x18].copy_from_slice(b"vsock://2:5000/vhal_gw\0\0");
        // 24B descriptor table at 0x410040:
        // row 0: PERF_VEHICLE_SPEED (0x11600207), get=0x400100, set=0
        rodata[0x40..0x44].copy_from_slice(&0x1160_0207_u32.to_le_bytes());
        rodata[0x44..0x48].copy_from_slice(&1u32.to_le_bytes());
        rodata[0x48..0x50].copy_from_slice(&0x400100_u64.to_le_bytes());
        // row 1: DOOR_LOCK (0x16200B02), get=0x400100, set=0x400140
        rodata[0x58..0x5C].copy_from_slice(&0x1620_0B02_u32.to_le_bytes());
        rodata[0x5C..0x60].copy_from_slice(&3u32.to_le_bytes());
        rodata[0x60..0x68].copy_from_slice(&0x400100_u64.to_le_bytes());
        rodata[0x68..0x70].copy_from_slice(&0x400140_u64.to_le_bytes());

        let mut text = vec![0u8; 0x200];
        let emit = |buf: &mut [u8], off: usize, word: u32| {
            buf[off..off + 4].copy_from_slice(&word.to_le_bytes());
        };
        // entry @ 0x400000: calls get (0x400100) and set (0x400140)
        emit(&mut text, 0x00, 0x9400_0040); // bl 0x400100
        emit(&mut text, 0x04, 0x9400_004F); // bl 0x400140
        emit(&mut text, 0x08, 0xD65F_03C0);

        // get @ 0x400100
        emit(&mut text, 0x100, 0xD65F_03C0);

        // set_door_lock @ 0x400140: hardened version checks cmp w0, #1000 & movn w0, #0
        let mut base_text = text.clone();
        emit(&mut base_text, 0x140, 0x710FA01F); // cmp w0, #0x3e8 (1000)
        emit(&mut base_text, 0x144, arm64_adrp(1, 0x400144, 0x410000));
        emit(&mut base_text, 0x148, arm64_add_imm(1, 1, 0));
        emit(&mut base_text, 0x14C, 0x1280_0000); // mov w0, #-1
        emit(&mut base_text, 0x150, 0xD65F_03C0);

        // patched post-VAB version: NOPs out cmp w0, #1000 and mov w0, #-1!
        let mut vab_text = base_text.clone();
        emit(&mut vab_text, 0x140, 0xD503_201F); // nop
        emit(&mut vab_text, 0x14C, arm64_movz_w(0, 0, 0)); // mov w0, #0

        let base_elf = make_arm64_vhal_elf(&base_text, &rodata, 0x400000);
        let vab_elf = make_arm64_vhal_elf(&vab_text, &rodata, 0x400000);
        let base_an = Analysis::analyze(Arc::from(base_elf), None, None).unwrap();
        let vab_an = Analysis::analyze(Arc::from(vab_elf), None, None).unwrap();

        // Base hardened VHAL -> 0 findings!
        let base_rep = analyze_vhal_binary(
            &base_an,
            "vendor/bin/vhal",
            &[],
            &[],
            Some("u:r:hal_vehicle_default:s0"),
            &[],
            None,
        );
        assert!(base_rep.is_vhal);
        assert!(base_rep.findings.is_empty());

        // Post-VAB patched VHAL -> critical `vab_injected_vhal_bypass` + `vsock` bridge!
        let delta = vec![VabModifiedByteRange {
            start: 0x200 + 0x140,
            end: 0x200 + 0x150,
        }];
        let vab_rep = analyze_vhal_binary(
            &vab_an,
            "vendor/bin/vhal",
            &[],
            &[],
            Some("u:r:hal_vehicle_default:s0"),
            &delta,
            Some(&base_an),
        );
        assert!(
            vab_rep
                .bridges
                .iter()
                .any(|b| b.bridge_kind == "vsock" && b.property_name == "DOOR_LOCK")
        );
        assert!(
            vab_rep
                .findings
                .iter()
                .any(|f| f.category == "vab_injected_vhal_bypass"
                    && f.severity == "critical"
                    && f.property_name.as_deref() == Some("DOOR_LOCK"))
        );
    }
}
