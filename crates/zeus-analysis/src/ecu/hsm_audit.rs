#![forbid(unsafe_code)]

use super::{
    AutosarReport, SecurityMarkersReport, canonical_tricore_va, parse_imm, recover_autosar_tables,
    recover_sda_and_xrefs, scan_ecu_security_markers,
};
use crate::{
    Analysis,
    analysis::ReferenceKind,
    ecu_workspace::{SharedRegionKind, ipc_values},
    workspace::Workspace,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_arch::decode::Flow;
use zeus_core::arch::Architecture;
use zeus_formats::ecu_flash::{FlashDiagnosticKind, FlashInspectionReport, inspect_layout_flash};
use zeus_ir::{Op, Space, lift::lift_blocks};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum AuditSeverity {
    Critical,
    High,
    Medium,
    Low,
    Info,
}

impl AuditSeverity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Critical => "CRITICAL",
            Self::High => "HIGH",
            Self::Medium => "MEDIUM",
            Self::Low => "LOW",
            Self::Info => "INFO",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HsmMailboxAccess {
    pub core: String,
    pub architecture: String,
    pub family: String,
    pub register_name: String,
    pub mmio_address: u64,
    pub function_va: u64,
    pub instruction_va: u64,
    pub write: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HsmMailboxEdge {
    pub family: String,
    pub channel: String,
    pub writer_core: String,
    pub writer_function_va: u64,
    pub writer_instruction_va: u64,
    pub reader_core: String,
    pub reader_function_va: u64,
    pub reader_instruction_va: u64,
    pub mmio_or_offset: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct AuditedUdsHandler {
    pub core: String,
    pub sid: u8,
    pub service_name: String,
    pub handler_va: u64,
    pub session_mask: u8,
    pub sec_mask: u8,
    pub delegates_to_hsm: bool,
    pub uses_trng_or_crypto: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct HsmAuditFinding {
    pub id: String,
    pub severity: AuditSeverity,
    pub core: String,
    pub category: String,
    pub title: String,
    pub detail: String,
    pub function_va: Option<u64>,
    pub instruction_va: Option<u64>,
    pub evidence: Vec<String>,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct HsmAuditSummary {
    pub total_findings: usize,
    pub critical: usize,
    pub high: usize,
    pub medium: usize,
    pub low: usize,
    pub info: usize,
    pub mailbox_access_count: usize,
    pub mailbox_edge_count: usize,
    pub audited_handler_count: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct HsmAuditReport {
    pub summary: HsmAuditSummary,
    pub mailbox_accesses: Vec<HsmMailboxAccess>,
    pub mailbox_edges: Vec<HsmMailboxEdge>,
    pub audited_handlers: Vec<AuditedUdsHandler>,
    pub findings: Vec<HsmAuditFinding>,
    pub boot_security: Vec<(String, FlashInspectionReport)>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct RecoveredSecOcKey {
    pub va: u64,
    pub key_hex: String,
    pub entropy: f64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub referenced_by: Vec<u64>,
    pub evidence: String,
}

fn sixteen_byte_entropy(w: &[u8]) -> f64 {
    let mut counts = [0u32; 256];
    for &b in w {
        counts[usize::from(b)] += 1;
    }
    let len = w.len() as f64;
    counts
        .into_iter()
        .filter(|&c| c > 0)
        .map(|c| {
            let p = f64::from(c) / len;
            -p * p.log2()
        })
        .sum()
}

fn looks_like_ascii_or_padding(w: &[u8]) -> bool {
    let ascii_count = w
        .iter()
        .filter(|&&b| b.is_ascii_graphic() || b == b' ' || b == 0)
        .count();
    if ascii_count >= 14 {
        return true;
    }
    let zeros_or_ff = w.iter().filter(|&&b| b == 0 || b == 0xFF).count();
    zeros_or_ff >= 6
}

fn looks_like_pointer_table(w: &[u8], sections: &[zeus_core::arch::Section]) -> bool {
    let mut ptr_hits = 0usize;
    for chunk in w.as_chunks::<4>().0 {
        let v = u32::from_le_bytes(*chunk) as u64;
        if v > 0x1000
            && sections
                .iter()
                .any(|s| v >= s.address && v < s.address + s.size)
        {
            ptr_hits += 1;
        }
    }
    ptr_hits >= 2
}

/// Blindly scan `.rodata` / data / flash sections for 16-byte high-entropy AES-128 SecOC key candidates.
pub fn extract_secoc_key_candidates(
    analysis: &Analysis,
    _autosar: Option<&super::AutosarReport>,
) -> Vec<RecoveredSecOcKey> {
    let mut ref_map: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for f in &analysis.functions {
        for r in analysis.outgoing(f.start, f.end) {
            if r.to >= 0x1000 {
                ref_map.entry(r.to).or_default().push(r.from);
            }
        }
        let bytes = analysis.bytes_at(f.start, 256);
        if !bytes.is_empty() {
            for off in (0..bytes.len().saturating_sub(3)).step_by(2) {
                if off + 4 <= bytes.len() {
                    let val = u32::from_le_bytes(bytes[off..off + 4].try_into().unwrap()) as u64;
                    if analysis
                        .layout
                        .sections
                        .iter()
                        .any(|s| !s.executable && val >= s.address && val < s.address + s.size)
                    {
                        ref_map.entry(val).or_default().push(f.start);
                    }
                }
            }
        }
    }

    let mut out = Vec::new();
    let mut seen_keys = BTreeSet::new();
    for sec in &analysis.layout.sections {
        if sec.executable || sec.size < 16 {
            continue;
        }
        let scan_len = (sec.size as usize).min(2 * 1024 * 1024);
        let data = analysis.bytes_at(sec.address, scan_len);
        if data.len() < 16 {
            continue;
        }
        let mut offsets: Vec<usize> = ref_map
            .keys()
            .filter(|&&va| va >= sec.address && va + 16 <= sec.address + data.len() as u64)
            .map(|&va| (va - sec.address) as usize)
            .collect();
        for off in (0..=data.len().saturating_sub(16)).step_by(4) {
            offsets.push(off);
        }
        for off in offsets {
            let win = &data[off..off + 16];
            if !seen_keys.insert(win.to_vec()) {
                continue;
            }
            if looks_like_ascii_or_padding(win)
                || looks_like_pointer_table(win, &analysis.layout.sections)
                || looks_like_monotonic_u16_axis(win)
            {
                continue;
            }
            let zero_cnt = win.iter().filter(|&&b| b == 0x00).count();
            let ff_cnt = win.iter().filter(|&&b| b == 0xFF).count();
            if zero_cnt >= 4 || ff_cnt >= 4 {
                continue;
            }
            let distinct: BTreeSet<u8> = win.iter().copied().collect();
            if distinct.len() < 10 {
                continue;
            }
            let ent = sixteen_byte_entropy(win);
            if ent < 3.25 {
                continue;
            }
            if win.starts_with(&[0x63, 0x7c, 0x77, 0x7b]) {
                continue;
            }
            let va = sec.address + off as u64;
            let refs = ref_map.get(&va).cloned().unwrap_or_default();
            let key_hex: String = win.iter().map(|b| format!("{b:02x}")).collect();
            let evidence = if refs.is_empty() {
                format!(
                    "High-entropy 16B .rodata/{} candidate (H={ent:.2})",
                    sec.name
                )
            } else {
                format!(
                    "High-entropy 16B .rodata/{} candidate (H={ent:.2}), referenced by 0x{:x}",
                    sec.name, refs[0]
                )
            };
            out.push(RecoveredSecOcKey {
                va,
                key_hex,
                entropy: ent,
                referenced_by: refs,
                evidence,
            });
            if out.len() >= 128 {
                break;
            }
        }
    }
    out.sort_by(|a, b| {
        b.referenced_by
            .is_empty()
            .cmp(&a.referenced_by.is_empty())
            .then_with(|| b.entropy.total_cmp(&a.entropy))
            .then_with(|| (a.va % 16 == 0).cmp(&(b.va % 16 == 0)).reverse())
            .then_with(|| a.va.cmp(&b.va))
    });
    let mut non_overlapping: Vec<RecoveredSecOcKey> = Vec::with_capacity(out.len().min(64));
    for cand in out {
        if non_overlapping
            .iter()
            .any(|kept| kept.va.abs_diff(cand.va) < 16)
        {
            continue;
        }
        non_overlapping.push(cand);
        if non_overlapping.len() >= 64 {
            break;
        }
    }
    non_overlapping
}

fn looks_like_monotonic_u16_axis(win: &[u8]) -> bool {
    if win.len() < 16 {
        return false;
    }
    for le in [true, false] {
        let mut vals = [0u16; 8];
        for i in 0..8 {
            vals[i] = if le {
                u16::from_le_bytes([win[i * 2], win[i * 2 + 1]])
            } else {
                u16::from_be_bytes([win[i * 2], win[i * 2 + 1]])
            };
        }
        let inc = vals.windows(2).filter(|w| w[1] > w[0]).count();
        let dec = vals.windows(2).filter(|w| w[0] > w[1]).count();
        if inc >= 6 || dec >= 6 {
            return true;
        }
    }
    false
}

fn classify_hsm_mailbox(addr: u64) -> Option<(&'static str, &'static str)> {
    match addr {
        0xF004_0000..=0xF004_00FF => {
            let name = match addr & 0xFF {
                0x00 => "HSM_ID",
                0x20 => "HT2HSMS",
                0x24 => "HSM2HTS",
                0x28 => "HT2HSMF",
                0x2C => "HSM2HTF",
                0x30 => "HSM2HTIE",
                0x34 => "HSM2HTIS",
                0x38 => "HT2HSMIE",
                0x3C => "HT2HSMIS",
                _ => "AURIX_BRIDGE_REG",
            };
            Some(("AURIX_HSM_BRIDGE", name))
        }
        0xE800_0000..=0xE800_00FF => {
            let name = match addr & 0xFF {
                0x00 => "HSM_ID",
                0x20 => "HT2HSMS",
                0x24 => "HSM2HTS",
                0x28 => "HT2HSMF",
                0x2C => "HSM2HTF",
                0x30 => "HSM2HTIE",
                0x34 => "HSM2HTIS",
                0x38 => "HT2HSMIE",
                0x3C => "HT2HSMIS",
                _ => "HSM_BRIDGE_REG",
            };
            Some(("AURIX_HSM_BRIDGE", name))
        }
        0x4038_C000..=0x4038_DFFF | 0x4021_0000..=0x4021_1FFF | 0xFFF4_0000..=0xFFF4_0FFF => {
            let off = addr & 0xFFF;
            let name = match off {
                0x100 => "MU_CR",
                0x104 => "MU_SR",
                0x110 => "MU_FCR",
                0x114 => "MU_FSR",
                0x200..=0x20C => "MU_TR",
                0x280..=0x28C => "MU_RR",
                _ => "NXP_HSE_MU",
            };
            Some(("NXP_HSE_MU", name))
        }
        0xFF20_0000..=0xFF20_0FFF | 0xFFA0_0000..=0xFFA0_0FFF => {
            let name = match addr & 0xFF {
                0x00 => "ICU_CMD",
                0x04 => "ICU_STS",
                0x08..=0x1C => "ICU_DATA",
                _ => "RH850_ICU_REG",
            };
            Some(("RH850_ICU", name))
        }
        _ => None,
    }
}

fn is_hardware_trng_mmio(addr: u64) -> bool {
    (0x5006_0800..=0x5006_0BFF).contains(&addr)
        || (0x4006_0800..=0x4006_0BFF).contains(&addr)
        || (0x4004_0000..=0x4004_0FFF).contains(&addr)
        || (0x4038_C000..=0x4038_DFFF).contains(&addr)
        || (0xF004_0000..=0xF004_0FFF).contains(&addr)
        || (0xE800_0000..=0xE800_0FFF).contains(&addr)
        || (0xFF20_0000..=0xFF20_0FFF).contains(&addr)
        || (0xFFA0_0000..=0xFFA0_0FFF).contains(&addr)
}

fn is_likely_non_secret_mask(val: u64) -> bool {
    matches!(
        val,
        0..=0xFF | 0xFFFF | 0x7FFF | 0x8000 | 0x8000_0000 | 0xFFFF_0000 | 0x00FF_FFFF | 0xFFFF_FFFF
    )
}

fn is_mmio_region(u: u64) -> bool {
    (0x4000_0000..=0x5FFF_FFFF).contains(&u) || (0xE000_0000..=0xFFFF_FFFF).contains(&u)
}

fn is_rodata_ascii_string(analysis: &Analysis, va: u64) -> bool {
    let bytes = analysis.bytes_at(va, 12);
    if bytes.is_empty() {
        return false;
    }
    let prefix: Vec<u8> = bytes.iter().copied().take_while(|&b| b != 0).collect();
    prefix.len() >= 4 && prefix.iter().all(|b| (0x20..=0x7E).contains(b))
}

fn is_known_lcg_const(val: u64) -> bool {
    matches!(
        val & 0xFFFF_FFFF,
        0x41C6_4E6D
            | 0x0019_660D
            | 0x0003_43FD
            | 0x3C6E_F35F
            | 0x0000_4E35
            | 0x10A8_60C1
            | 0x0000_41A7
    )
}

pub fn detect_hsm_mailbox_accesses(analysis: &Analysis, core_name: &str) -> Vec<HsmMailboxAccess> {
    let mut out = Vec::new();
    let mut seen = BTreeSet::new();
    let arch_label = analysis.layout.architecture.label().to_owned();
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or(&[]);

    // 1. Concrete ZIR dataflow scan
    ipc_values::scan(analysis, |access| {
        if let Some(addr) = access.range.singleton()
            && let Some((family, reg_name)) = classify_hsm_mailbox(addr)
            && seen.insert((access.instruction, addr, access.write))
        {
            out.push(HsmMailboxAccess {
                core: core_name.to_owned(),
                architecture: arch_label.clone(),
                family: family.to_owned(),
                register_name: reg_name.to_owned(),
                mmio_address: addr,
                function_va: access.function.start,
                instruction_va: access.instruction,
                write: access.write,
            });
        }
    });

    // 2. SDA-resolved references
    let sda = recover_sda_and_xrefs(analysis);
    for xr in &sda.xrefs {
        if let Some((family, reg_name)) = classify_hsm_mailbox(xr.target_va) {
            let write = xr.access_kind == "write";
            let fn_va = analysis
                .function(xr.insn_address)
                .map_or(xr.insn_address, |f| f.start);
            if seen.insert((xr.insn_address, xr.target_va, write)) {
                out.push(HsmMailboxAccess {
                    core: core_name.to_owned(),
                    architecture: arch_label.clone(),
                    family: family.to_owned(),
                    register_name: reg_name.to_owned(),
                    mmio_address: xr.target_va,
                    function_va: fn_va,
                    instruction_va: xr.insn_address,
                    write,
                });
            }
        }
    }

    // 3. Literal-pool loads and high-page immediate loads targeting mailbox windows
    let mut active_hi: BTreeMap<String, u64> = BTreeMap::new();
    for insn in &analysis.instructions {
        if let Some(pool_va) = insn.data_target
            && matches!(
                analysis.layout.architecture_at(insn.address),
                Architecture::Arm | Architecture::Thumb
            )
            && let Some(word) = crate::analysis::arm_image_word(&analysis.layout, payload, pool_va)
            && let Some((family, reg_name)) = classify_hsm_mailbox(u64::from(word))
        {
            let fn_va = analysis
                .function(insn.address)
                .map_or(insn.address, |f| f.start);
            let addr = u64::from(word);
            if !seen
                .iter()
                .any(|&(iv, a, _)| iv == insn.address && a == addr)
            {
                seen.insert((insn.address, addr, false));
                out.push(HsmMailboxAccess {
                    core: core_name.to_owned(),
                    architecture: arch_label.clone(),
                    family: family.to_owned(),
                    register_name: reg_name.to_owned(),
                    mmio_address: addr,
                    function_va: fn_va,
                    instruction_va: insn.address,
                    write: false,
                });
            }
        }

        let mnem = insn.mnemonic.as_str();
        let ops: Vec<&str> = insn.operands.split(',').map(str::trim).collect();
        if matches!(mnem, "movh.a" | "movh" | "lis" | "e_lis" | "movhi") {
            let reg_idx = if mnem == "movhi" { 2 } else { 0 };
            let imm_idx = if mnem == "movhi" { 0 } else { 1 };
            if let (Some(reg), Some(imm)) = (
                ops.get(reg_idx),
                ops.get(imm_idx).and_then(|t| parse_imm(t)),
            ) {
                let page = ((imm as u64) & 0xFFFF) << 16;
                active_hi.insert((*reg).to_owned(), page);
                if let Some((family, reg_name)) = classify_hsm_mailbox(page)
                    && !seen
                        .iter()
                        .any(|&(iv, a, _)| iv == insn.address && (a & !0xFFFF) == page)
                {
                    let fn_va = analysis
                        .function(insn.address)
                        .map_or(insn.address, |f| f.start);
                    seen.insert((insn.address, page, false));
                    out.push(HsmMailboxAccess {
                        core: core_name.to_owned(),
                        architecture: arch_label.clone(),
                        family: family.to_owned(),
                        register_name: reg_name.to_owned(),
                        mmio_address: page,
                        function_va: fn_va,
                        instruction_va: insn.address,
                        write: false,
                    });
                }
            }
        } else if mnem == "mov"
            && insn.size == 6
            && ops.len() == 2
            && let Some(imm) = parse_imm(ops[0])
            && let Some((family, reg_name)) = classify_hsm_mailbox(imm as u32 as u64)
        {
            let addr = imm as u32 as u64;
            active_hi.insert(ops[1].to_owned(), addr);
            if !seen
                .iter()
                .any(|&(iv, a, _)| iv == insn.address && a == addr)
            {
                let fn_va = analysis
                    .function(insn.address)
                    .map_or(insn.address, |f| f.start);
                seen.insert((insn.address, addr, false));
                out.push(HsmMailboxAccess {
                    core: core_name.to_owned(),
                    architecture: arch_label.clone(),
                    family: family.to_owned(),
                    register_name: reg_name.to_owned(),
                    mmio_address: addr,
                    function_va: fn_va,
                    instruction_va: insn.address,
                    write: false,
                });
            }
        } else if (mnem.starts_with("st") || mnem.starts_with("ld"))
            && let Some((reg, off)) = super::parse_bracket_base_off(&insn.operands)
            && let Some(&hi) = active_hi.get(reg)
        {
            let target = (hi as i64).wrapping_add(off) as u32 as u64;
            if let Some((family, reg_name)) = classify_hsm_mailbox(target) {
                let write = mnem.starts_with("st");
                let fn_va = analysis
                    .function(insn.address)
                    .map_or(insn.address, |f| f.start);
                if seen.insert((insn.address, target, write)) {
                    out.push(HsmMailboxAccess {
                        core: core_name.to_owned(),
                        architecture: arch_label.clone(),
                        family: family.to_owned(),
                        register_name: reg_name.to_owned(),
                        mmio_address: target,
                        function_va: fn_va,
                        instruction_va: insn.address,
                        write,
                    });
                }
            }
        }
    }

    out
}

fn collect_callgraph(analysis: &Analysis, root: u64, max_depth: usize) -> Vec<u64> {
    let mut visited = BTreeSet::new();
    let mut out = Vec::new();
    let mut queue = VecDeque::from([(root, 0usize)]);
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or(&[]);
    while let Some((addr, depth)) = queue.pop_front() {
        let canon = canonical_tricore_va(analysis, addr);
        if !visited.insert(canon) || out.len() >= 64 {
            continue;
        }
        out.push(canon);
        let Some(f) = analysis.function(canon) else {
            continue;
        };
        if depth < max_depth {
            for r in analysis.outgoing(f.start, f.end) {
                if matches!(r.kind, ReferenceKind::Call | ReferenceKind::Branch) {
                    let target = if matches!(
                        analysis.layout.architecture_at(r.from),
                        Architecture::Thumb | Architecture::Arm
                    ) {
                        r.to & !1
                    } else {
                        r.to
                    };
                    if analysis
                        .function(target)
                        .is_some_and(|tf| tf.start == target)
                    {
                        queue.push_back((target, depth + 1));
                    }
                }
            }
            let range = analysis.instruction_range(f.start, f.end);
            let insns = &analysis.instructions[range];
            let has_indirect_call = insns
                .iter()
                .any(|insn| insn.flow == Flow::Call && insn.target.is_none());
            if has_indirect_call {
                let mut data_vas: BTreeSet<u64> = analysis
                    .outgoing(f.start, f.end)
                    .iter()
                    .filter(|r| r.kind == ReferenceKind::Data)
                    .map(|r| canonical_tricore_va(analysis, r.to))
                    .collect();
                for insn in insns {
                    if let Some(pool_va) = insn.data_target
                        && matches!(
                            analysis.layout.architecture_at(insn.address),
                            Architecture::Arm | Architecture::Thumb
                        )
                        && let Some(word) =
                            crate::analysis::arm_image_word(&analysis.layout, payload, pool_va)
                    {
                        data_vas.insert(u64::from(word));
                    }
                }
                let endian = analysis.layout.endian;
                let enqueue_table = |tbl_va: u64, q: &mut VecDeque<(u64, usize)>| {
                    let bytes = analysis.bytes_at(tbl_va, 16);
                    for chunk in bytes.as_chunks::<4>().0 {
                        let w = match endian {
                            zeus_core::arch::Endian::Little => {
                                u32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
                            }
                            zeus_core::arch::Endian::Big => {
                                u32::from_be_bytes([chunk[0], chunk[1], chunk[2], chunk[3]])
                            }
                        };
                        let cand = if matches!(
                            analysis.layout.architecture,
                            Architecture::Arm | Architecture::Thumb
                        ) {
                            u64::from(w) & !1
                        } else {
                            canonical_tricore_va(analysis, u64::from(w))
                        };
                        if analysis.function(cand).is_some_and(|tf| tf.start == cand) {
                            q.push_back((cand, depth + 1));
                        }
                    }
                };
                for dva in data_vas.into_iter().take(16) {
                    enqueue_table(dva, &mut queue);
                    if let Some(sec) = analysis.layout.section(dva)
                        && !sec.executable
                        && let Some(w) =
                            crate::analysis::arm_image_word(&analysis.layout, payload, dva)
                    {
                        let inner = u64::from(w);
                        if analysis
                            .layout
                            .section(inner)
                            .is_some_and(|s| !s.executable)
                        {
                            enqueue_table(inner, &mut queue);
                        }
                    }
                }
            }
        }
    }
    out
}

fn has_immediate_in_operands(operands: &str, targets: &[u64]) -> bool {
    let in_brackets = |pos: usize| {
        let before = &operands[..pos];
        before
            .rfind('[')
            .is_some_and(|lb| before.rfind(']').is_none_or(|rb| lb > rb))
    };
    let mut idx = 0usize;
    for part in operands.split([',', ' ']) {
        let trimmed = part.trim();
        if let Some(pos) = operands[idx..].find(trimmed) {
            let abs = idx + pos;
            idx = abs + trimmed.len();
            if trimmed.is_empty() || in_brackets(abs) {
                continue;
            }
            if let Some(v) = parse_imm(trimmed) {
                let u = v as u64;
                if targets.contains(&u) {
                    return true;
                }
            }
        }
    }
    false
}

struct HandlerEvidence {
    delegates_to_hsm: bool,
    uses_hw_trng: bool,
    uses_sw_crypto_table: bool,
    lcg_consts: Vec<(u64, u64)>,
    static_seed_consts: Vec<(u64, u64)>,
    xor_secret_consts: Vec<(u64, u64)>,
    cmp_magic_consts: Vec<(u64, u64)>,
    rodata_secret_refs: Vec<(u64, u64)>,
    binary_rodata_key_refs: Vec<(u64, u64)>,
    has_non_ct_compare: bool,
    ct_compare_evidence: bool,
    has_nrc_33: bool,
    has_nrc_35: bool,
    has_nrc_36_or_37: bool,
}

fn inspect_handler_callgraph(
    analysis: &Analysis,
    root: u64,
    max_depth: usize,
    mailboxes: &[HsmMailboxAccess],
    markers: &SecurityMarkersReport,
    autosar: &AutosarReport,
) -> HandlerEvidence {
    let cg = collect_callgraph(analysis, root, max_depth);
    let cg_set: BTreeSet<u64> = cg.iter().copied().collect();
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or(&[]);

    let mut ev = HandlerEvidence {
        delegates_to_hsm: mailboxes.iter().any(|m| cg_set.contains(&m.function_va)),
        uses_hw_trng: false,
        uses_sw_crypto_table: false,
        lcg_consts: Vec::new(),
        static_seed_consts: Vec::new(),
        xor_secret_consts: Vec::new(),
        cmp_magic_consts: Vec::new(),
        rodata_secret_refs: Vec::new(),
        binary_rodata_key_refs: Vec::new(),
        has_non_ct_compare: false,
        ct_compare_evidence: false,
        has_nrc_33: false,
        has_nrc_35: false,
        has_nrc_36_or_37: false,
    };

    let crypto_ranges: Vec<(u64, u64)> = markers
        .markers
        .iter()
        .filter(|m| m.kind == "crypto_table" || m.kind == "crypto_const" || m.kind == "crc_table")
        .map(|m| (m.address, m.address + 256))
        .collect();
    let bsw_table_vas: BTreeSet<u64> = autosar
        .dcm_sids
        .iter()
        .map(|x| x.table_va)
        .chain(autosar.dcm_dids.iter().map(|x| x.table_va))
        .chain(autosar.dcm_rids.iter().map(|x| x.table_va))
        .chain(autosar.canif_routes.iter().map(|x| x.table_va))
        .chain(autosar.nvm_blocks.iter().map(|x| x.table_va))
        .chain(autosar.dem_dtcs.iter().map(|x| x.table_va))
        .collect();

    for fn_va in cg {
        let Some(f) = analysis.function(fn_va) else {
            continue;
        };
        let range = analysis.instruction_range(f.start, f.end);
        let insns = &analysis.instructions[range];

        // Track loop, early-exit, and simple per-register literal constants
        let mut saw_xor = false;
        let mut saw_or = false;
        let mut saw_shift = false;
        let mut cond_branch_targets: BTreeMap<u64, usize> = BTreeMap::new();
        let mut loop_ranges: Vec<(u64, u64, bool)> = Vec::new();
        let mut cmp_seen = false;
        let mut reg_consts: BTreeMap<String, u64> = BTreeMap::new();
        let mut distinct_byte_xors: BTreeMap<u64, u64> = BTreeMap::new();
        let mut distinct_cmp_bytes: BTreeMap<u64, u64> = BTreeMap::new();

        for insn in insns {
            let mnem = insn.mnemonic.as_str();
            let ops = insn.operands.as_str();
            let op_parts: Vec<&str> = ops.split(',').map(str::trim).collect();

            if has_immediate_in_operands(ops, &[0x33]) {
                ev.has_nrc_33 = true;
            }
            if has_immediate_in_operands(ops, &[0x35]) {
                ev.has_nrc_35 = true;
            }
            if has_immediate_in_operands(ops, &[0x36, 0x37]) {
                ev.has_nrc_36_or_37 = true;
            }

            if mnem.starts_with("lsr")
                || mnem.starts_with("lsl")
                || mnem.starts_with("asr")
                || mnem.starts_with("ror")
                || mnem.starts_with("shl")
                || mnem.starts_with("shr")
            {
                saw_shift = true;
            }

            if mnem.starts_with("eor") || mnem.starts_with("xor") {
                saw_xor = true;
                for tok in &op_parts {
                    if let Some(imm) = parse_imm(tok) {
                        let u = imm as u64;
                        if (1..=0xFE).contains(&u) {
                            distinct_byte_xors.entry(u).or_insert(insn.address);
                        }
                        if !is_likely_non_secret_mask(u) && !is_hardware_trng_mmio(u) {
                            ev.xor_secret_consts.push((insn.address, u));
                        }
                        if saw_shift
                            && u >= 0x1_0000
                            && !is_likely_non_secret_mask(u)
                            && !is_hardware_trng_mmio(u)
                            && !is_mmio_region(u)
                        {
                            ev.static_seed_consts.push((insn.address, u));
                        }
                    } else if let Some(&u) = reg_consts.get(&tok.to_ascii_lowercase()) {
                        if !is_likely_non_secret_mask(u) && !is_hardware_trng_mmio(u) {
                            ev.xor_secret_consts.push((insn.address, u));
                        }
                        if saw_shift
                            && u >= 0x1_0000
                            && !is_likely_non_secret_mask(u)
                            && !is_hardware_trng_mmio(u)
                            && !is_mmio_region(u)
                        {
                            ev.static_seed_consts.push((insn.address, u));
                        }
                    }
                }
            }
            if (mnem.starts_with("orr") || mnem == "or" || mnem == "ori") && saw_xor {
                saw_or = true;
            }
            if matches!(mnem, "cmp" | "cmn" | "teq" | "tst" | "subs" | "sub") {
                cmp_seen = true;
                for tok in &op_parts {
                    if !tok.contains('[')
                        && !tok.contains(']')
                        && let Some(imm) = parse_imm(tok)
                    {
                        let u = imm as u64;
                        if (0x10..=0xFE).contains(&u)
                            && !matches!(
                                u,
                                0x10 | 0x11
                                    | 0x12
                                    | 0x13
                                    | 0x14
                                    | 0x22
                                    | 0x23
                                    | 0x27
                                    | 0x28
                                    | 0x29
                                    | 0x2E
                                    | 0x31
                                    | 0x33
                                    | 0x34
                                    | 0x35
                                    | 0x36
                                    | 0x37
                                    | 0x3D
                                    | 0x3E
                                    | 0x67
                                    | 0x7E
                                    | 0x7F
                            )
                        {
                            distinct_cmp_bytes.entry(u).or_insert(insn.address);
                        }
                    } else if let Some(&u) = reg_consts.get(&tok.to_ascii_lowercase())
                        && u >= 0x1_0000
                        && !is_likely_non_secret_mask(u)
                        && !is_mmio_region(u)
                        && (u & 0xFFFF_F000) != 0xFFFF_F000
                        && analysis.layout.section(u).is_none()
                    {
                        ev.cmp_magic_consts.push((insn.address, u));
                    }
                }
            }
            if matches!(insn.flow, Flow::Conditional | Flow::Jump)
                && let Some(target) = insn.target
            {
                if target < insn.address && target >= f.start {
                    loop_ranges.push((target, insn.address, insn.flow == Flow::Jump));
                } else if insn.flow == Flow::Conditional && target > insn.address {
                    *cond_branch_targets.entry(target).or_insert(0) += 1;
                }
            }

            // Classify resolved 32-bit constants (both movw+movt pairs and literal-pool loads)
            let mut observe_const = |u: u64, addr: u64| {
                if is_hardware_trng_mmio(u) {
                    ev.uses_hw_trng = true;
                }
                if is_known_lcg_const(u) {
                    ev.lcg_consts.push((addr, u));
                }
                if let Some(sec) = analysis.layout.section(u) {
                    if !sec.writable && !sec.executable && !bsw_table_vas.contains(&u) {
                        if crypto_ranges.iter().any(|&(s, e)| u >= s && u < e) {
                            ev.uses_sw_crypto_table = true;
                        } else {
                            let bytes = analysis.bytes_at(u, 4);
                            if bytes.len() == 4
                                && !bytes.iter().all(|&b| b == 0 || b == 0xFF)
                                && !is_rodata_ascii_string(analysis, u)
                            {
                                ev.rodata_secret_refs.push((addr, u));
                                ev.binary_rodata_key_refs.push((addr, u));
                            }
                        }
                    }
                } else if u >= 0x1000
                    && !is_likely_non_secret_mask(u)
                    && !is_mmio_region(u)
                    && (u & 0xFFFF_F000) != 0xFFFF_F000
                {
                    ev.static_seed_consts.push((addr, u));
                }
            };

            // Track simple constant loads into destination register
            let mnem_base = mnem.trim_end_matches(".w");
            if let Some(dst) = op_parts.first().map(|s| s.to_ascii_lowercase()) {
                if matches!(mnem_base, "mov" | "movs" | "mov.u" | "movw" | "li")
                    && op_parts.len() == 2
                    && let Some(imm) = parse_imm(op_parts[1])
                {
                    reg_consts.insert(dst.clone(), imm as u32 as u64);
                } else if matches!(mnem_base, "movt" | "movh")
                    && op_parts.len() == 2
                    && let Some(hi) = parse_imm(op_parts[1])
                {
                    let lo = reg_consts.get(&dst).copied().unwrap_or(0) & 0xFFFF;
                    let val = lo | (((hi as u64) & 0xFFFF) << 16);
                    reg_consts.insert(dst.clone(), val);
                    observe_const(val, insn.address);
                }
            }

            // Literal pool constants on ARM/Thumb
            if let Some(pool_va) = insn.data_target
                && matches!(
                    analysis.layout.architecture_at(insn.address),
                    Architecture::Arm | Architecture::Thumb
                )
                && let Some(word) =
                    crate::analysis::arm_image_word(&analysis.layout, payload, pool_va)
            {
                let u = u64::from(word);
                if let Some(dst) = op_parts.first() {
                    reg_consts.insert(dst.to_ascii_lowercase(), u);
                }
                observe_const(u, insn.address);
            }
        }

        // Lift ZIR for semantic XOR/MMIO/constant checks
        if let Ok(body) = analysis.function_body(f, 4096) {
            let arch = analysis.layout.architecture_at(f.start);
            let zir = lift_blocks(&f.name, arch, &body.graph.native_blocks(&body.instructions));
            for block in &zir.blocks {
                for z in &block.insns {
                    if z.op == Op::Xor {
                        for inp in &z.inputs {
                            if inp.space == Space::Constant
                                && !is_likely_non_secret_mask(inp.offset)
                            {
                                ev.xor_secret_consts.push((z.address, inp.offset));
                            }
                        }
                    }
                    for inp in &z.inputs {
                        if inp.space == Space::Constant {
                            if is_hardware_trng_mmio(inp.offset) {
                                ev.uses_hw_trng = true;
                            }
                            if is_known_lcg_const(inp.offset) {
                                ev.lcg_consts.push((z.address, inp.offset));
                            }
                            if crypto_ranges
                                .iter()
                                .any(|&(s, e)| inp.offset >= s && inp.offset < e)
                            {
                                ev.uses_sw_crypto_table = true;
                            }
                        }
                    }
                }
            }
        }

        // Data references from this function
        for r in analysis.outgoing(f.start, f.end) {
            if r.kind == ReferenceKind::Data {
                let target = canonical_tricore_va(analysis, r.to);
                if is_hardware_trng_mmio(target) {
                    ev.uses_hw_trng = true;
                }
                if crypto_ranges
                    .iter()
                    .any(|&(s, e)| target >= s && target < e)
                {
                    ev.uses_sw_crypto_table = true;
                } else if let Some(sec) = analysis.layout.section(target)
                    && !sec.writable
                    && !sec.executable
                    && !bsw_table_vas.contains(&target)
                {
                    let bytes = analysis.bytes_at(target, 4);
                    if bytes.len() == 4
                        && !bytes.iter().all(|&b| b == 0 || b == 0xFF)
                        && !is_rodata_ascii_string(analysis, target)
                    {
                        ev.rodata_secret_refs.push((r.from, target));
                        ev.binary_rodata_key_refs.push((r.from, target));
                    }
                }
            }
        }

        if distinct_byte_xors.len() >= 4
            && let Some((&val, &addr)) = distinct_byte_xors.iter().next()
        {
            ev.xor_secret_consts.push((addr, val));
        }
        if distinct_cmp_bytes.len() >= 4
            && let Some((&val, &addr)) = distinct_cmp_bytes.iter().next()
        {
            ev.cmp_magic_consts.push((addr, val));
        }

        if saw_xor && saw_or {
            ev.ct_compare_evidence = true;
        }

        // Early-exit compare detection:
        // (1) loop with conditional exit outside [loop_start..=loop_end], OR
        // (2) unrolled key-compare with >= 2 conditional branches to the same failure target without CT eor+orr.
        if !(saw_xor && saw_or) {
            let loop_early_exit = loop_ranges.iter().any(|&(ls, le, is_uncond_backedge)| {
                let exits = insns
                    .iter()
                    .filter(|insn| {
                        insn.address >= ls
                            && insn.address < le
                            && insn.flow == Flow::Conditional
                            && insn.target.is_some_and(|t| t > le || t < ls)
                    })
                    .count();
                if is_uncond_backedge {
                    exits >= 2
                } else {
                    exits >= 1
                }
            });
            let unrolled_early_exit = cond_branch_targets.values().any(|&cnt| cnt >= 2) && cmp_seen;
            if loop_early_exit || unrolled_early_exit {
                ev.has_non_ct_compare = true;
            }
        }
    }

    ev
}

fn add_boot_findings(
    core: &str,
    inspection: &FlashInspectionReport,
    findings: &mut Vec<HsmAuditFinding>,
) {
    for issue in &inspection.boot_security.issues {
        let severity = match issue.severity.as_str() {
            "critical" => AuditSeverity::Critical,
            "high" => AuditSeverity::High,
            "medium" => AuditSeverity::Medium,
            "low" => AuditSeverity::Low,
            _ => AuditSeverity::Info,
        };
        findings.push(HsmAuditFinding {
            id: issue.id.clone(),
            severity,
            core: core.to_owned(),
            category: "boot_security".into(),
            title: issue.title.clone(),
            detail: issue.detail.clone(),
            function_va: None,
            instruction_va: Some(issue.address),
            evidence: vec![format!("address=0x{:08X}", issue.address)],
        });
    }
    for diag in &inspection.diagnostics {
        if diag.kind == FlashDiagnosticKind::ChecksumMismatch {
            findings.push(HsmAuditFinding {
                id: "flash_checksum_mismatch".into(),
                severity: AuditSeverity::High,
                core: core.to_owned(),
                category: "flash_integrity".into(),
                title: format!("Flash checksum mismatch on {}", diag.previous_partition),
                detail: diag
                    .detail
                    .clone()
                    .unwrap_or_else(|| "Checksum verification failed.".into()),
                function_va: None,
                instruction_va: Some(diag.start),
                evidence: vec![format!("range=0x{:08X}..0x{:08X}", diag.start, diag.end)],
            });
        }
    }
}

fn audit_single_core(
    analysis: &Analysis,
    core_name: &str,
    mailboxes: &[HsmMailboxAccess],
    report: &mut HsmAuditReport,
) {
    let sda = recover_sda_and_xrefs(analysis);
    let autosar = recover_autosar_tables(analysis, Some(&sda));
    let markers = scan_ecu_security_markers(analysis, Some(&sda));
    let payload = analysis
        .bytes
        .get(analysis.layout.slice.clone())
        .unwrap_or(&[]);
    let inspection = inspect_layout_flash(payload, &analysis.layout);
    add_boot_findings(core_name, &inspection, &mut report.findings);
    report
        .boot_security
        .push((core_name.to_owned(), inspection));

    // Audit UDS 0x27 / 0x29 handlers (from Dcm SID table or security_27_candidates)
    let mut sec_handlers: BTreeMap<u64, (u8, String, u8, u8)> = BTreeMap::new();
    for entry in &autosar.dcm_sids {
        if matches!(entry.sid, 0x27 | 0x29) {
            sec_handlers.insert(
                entry.handler_va,
                (
                    entry.sid,
                    entry.service_name.clone(),
                    entry.session_mask,
                    entry.sec_mask,
                ),
            );
        }
    }
    for &va in &autosar.security_27_candidates {
        sec_handlers
            .entry(va)
            .or_insert((0x27, "SecurityAccess".into(), 0x03, 0x00));
    }

    for (handler_va, (sid, service_name, session_mask, sec_mask)) in sec_handlers {
        let ev = inspect_handler_callgraph(analysis, handler_va, 6, mailboxes, &markers, &autosar);
        let uses_trng_or_crypto = ev.uses_hw_trng || ev.uses_sw_crypto_table;
        report.audited_handlers.push(AuditedUdsHandler {
            core: core_name.to_owned(),
            sid,
            service_name: service_name.clone(),
            handler_va,
            session_mask,
            sec_mask,
            delegates_to_hsm: ev.delegates_to_hsm,
            uses_trng_or_crypto,
        });

        // 1. Weak / static / LCG / LFSR seed generation
        if !ev.delegates_to_hsm
            && !ev.uses_hw_trng
            && (!ev.lcg_consts.is_empty() || !ev.static_seed_consts.is_empty())
        {
            let mut evidence = Vec::new();
            let mut insn_va = None;
            for &(iv, c) in ev.lcg_consts.iter().take(3) {
                insn_va = insn_va.or(Some(iv));
                evidence.push(format!("LCG multiplier 0x{c:08X} @ 0x{iv:08X}"));
            }
            for &(iv, c) in ev.static_seed_consts.iter().take(3) {
                insn_va = insn_va.or(Some(iv));
                evidence.push(format!("Static/PRNG constant 0x{c:08X} @ 0x{iv:08X}"));
            }
            report.findings.push(HsmAuditFinding {
                id: "weak_seed_generation".into(),
                severity: AuditSeverity::Critical,
                core: core_name.to_owned(),
                category: "uds_0x27".into(),
                title: format!(
                    "Weak / predictable UDS 0x{sid:02X} seed generation without HSM/TRNG"
                ),
                detail: "Seed derivation relies on software PRNG/LCG/LFSR or static constant with no reachable TRNG MMIO or HSM mailbox delegation.".into(),
                function_va: Some(handler_va),
                instruction_va: insn_va,
                evidence,
            });
        }

        // 2. Non-constant-time key verification
        if !ev.delegates_to_hsm && ev.has_non_ct_compare && !ev.ct_compare_evidence {
            report.findings.push(HsmAuditFinding {
                id: "non_constant_time_key_compare".into(),
                severity: AuditSeverity::High,
                core: core_name.to_owned(),
                category: "uds_0x27".into(),
                title: format!(
                    "Non-constant-time key comparison in UDS 0x{sid:02X} handler"
                ),
                detail: "Key verification uses an early-exit branch on mismatch rather than constant-time XOR/OR accumulation or HSM verification.".into(),
                function_va: Some(handler_va),
                instruction_va: Some(handler_va),
                evidence: vec![format!("handler=0x{handler_va:08X}")],
            });
        }

        // 3. Hardcoded key / backdoor PIN / XOR-only KDF in host flash
        let has_host_key = !ev.cmp_magic_consts.is_empty()
            || !ev.binary_rodata_key_refs.is_empty()
            || (!ev.uses_hw_trng && !ev.xor_secret_consts.is_empty())
            || (!ev.uses_hw_trng && !ev.uses_sw_crypto_table && !ev.rodata_secret_refs.is_empty());
        if !ev.delegates_to_hsm && has_host_key {
            let mut evidence = Vec::new();
            let mut insn_va = None;
            for &(iv, c) in ev.cmp_magic_consts.iter().take(3) {
                insn_va = insn_va.or(Some(iv));
                evidence.push(format!("Backdoor/magic compare 0x{c:08X} @ 0x{iv:08X}"));
            }
            for &(iv, c) in ev.xor_secret_consts.iter().take(3) {
                insn_va = insn_va.or(Some(iv));
                evidence.push(format!("XOR constant 0x{c:X} @ 0x{iv:08X}"));
            }
            for &(iv, addr) in ev.binary_rodata_key_refs.iter().take(3) {
                insn_va = insn_va.or(Some(iv));
                evidence.push(format!("Host .rodata secret ref 0x{addr:08X} @ 0x{iv:08X}"));
            }
            report.findings.push(HsmAuditFinding {
                id: "hardcoded_key_or_xor_kdf".into(),
                severity: AuditSeverity::Critical,
                core: core_name.to_owned(),
                category: "uds_0x27".into(),
                title: format!(
                    "Hardcoded master key / backdoor or XOR-only KDF in UDS 0x{sid:02X} host flash"
                ),
                detail: "Key derivation/check embeds a hardcoded constant, backdoor PIN, or secret in host flash instead of delegating to HSM or authenticated KDF.".into(),
                function_va: Some(handler_va),
                instruction_va: insn_va,
                evidence,
            });
        }

        // 4. Missing brute-force lockout / delay counter (must emit NRC 0x36 or 0x37)
        if !ev.delegates_to_hsm && ev.has_nrc_35 && !ev.has_nrc_36_or_37 {
            report.findings.push(HsmAuditFinding {
                id: "missing_bruteforce_lockout".into(),
                severity: AuditSeverity::High,
                core: core_name.to_owned(),
                category: "uds_0x27".into(),
                title: format!(
                    "Missing brute-force attempt counter / delay lockout in UDS 0x{sid:02X}"
                ),
                detail: "Handler returns NRC 0x35 (invalidKey) without NRC 0x36/0x37 lockout enforcement.".into(),
                function_va: Some(handler_va),
                instruction_va: Some(handler_va),
                evidence: vec![format!("nrc_35=true, nrc_36_37=false @ 0x{handler_va:08X}")],
            });
        }
    }

    // 5. Unauthenticated privileged UDS services (0x23, 0x2E, 0x3D, 0x34, 0x36, 0x31)
    for entry in &autosar.dcm_sids {
        if !matches!(entry.sid, 0x23 | 0x2E | 0x3D | 0x34 | 0x36 | 0x31) {
            continue;
        }
        let ev =
            inspect_handler_callgraph(analysis, entry.handler_va, 2, mailboxes, &markers, &autosar);
        report.audited_handlers.push(AuditedUdsHandler {
            core: core_name.to_owned(),
            sid: entry.sid,
            service_name: entry.service_name.clone(),
            handler_va: entry.handler_va,
            session_mask: entry.session_mask,
            sec_mask: entry.sec_mask,
            delegates_to_hsm: ev.delegates_to_hsm,
            uses_trng_or_crypto: ev.uses_hw_trng || ev.uses_sw_crypto_table,
        });
        if entry.sec_mask == 0 && !ev.has_nrc_33 && !ev.delegates_to_hsm {
            let severity = if matches!(entry.sid, 0x3D | 0x34 | 0x31) {
                AuditSeverity::Critical
            } else {
                AuditSeverity::High
            };
            report.findings.push(HsmAuditFinding {
                id: "unauthenticated_privileged_uds".into(),
                severity,
                core: core_name.to_owned(),
                category: "uds_access_control".into(),
                title: format!(
                    "Unauthenticated privileged UDS 0x{:02X} ({})",
                    entry.sid, entry.service_name
                ),
                detail: "Dcm service entry has sec_mask=0 and handler callgraph shows no NRC 0x33 securityAccessDenied enforcement.".into(),
                function_va: Some(entry.handler_va),
                instruction_va: Some(entry.handler_va),
                evidence: vec![format!(
                    "dcm_table=0x{:08X}, sec_mask=0x{:02X}",
                    entry.table_va, entry.sec_mask
                )],
            });
        }
    }
}

fn finalize_summary(report: &mut HsmAuditReport) {
    report.findings.sort_by(|a, b| {
        (a.severity, &a.core, &a.id, a.function_va).cmp(&(
            b.severity,
            &b.core,
            &b.id,
            b.function_va,
        ))
    });
    let mut summary = HsmAuditSummary {
        total_findings: report.findings.len(),
        mailbox_access_count: report.mailbox_accesses.len(),
        mailbox_edge_count: report.mailbox_edges.len(),
        audited_handler_count: report.audited_handlers.len(),
        ..Default::default()
    };
    for f in &report.findings {
        match f.severity {
            AuditSeverity::Critical => summary.critical += 1,
            AuditSeverity::High => summary.high += 1,
            AuditSeverity::Medium => summary.medium += 1,
            AuditSeverity::Low => summary.low += 1,
            AuditSeverity::Info => summary.info += 1,
        }
    }
    report.summary = summary;
}

pub fn audit_hsm_analysis(analysis: &Analysis, core_name: &str) -> HsmAuditReport {
    let mut report = HsmAuditReport::default();
    let mailboxes = detect_hsm_mailbox_accesses(analysis, core_name);
    report.mailbox_accesses = mailboxes.clone();
    audit_single_core(analysis, core_name, &mailboxes, &mut report);
    finalize_summary(&mut report);
    report
}

pub fn audit_hsm_workspace(workspace: &Workspace) -> HsmAuditReport {
    let mut report = HsmAuditReport::default();
    let mut per_core_mailboxes: Vec<(String, Vec<HsmMailboxAccess>)> = Vec::new();
    for image in workspace.images() {
        let name = image.meta.name.clone();
        let accesses = detect_hsm_mailbox_accesses(&image.analysis, &name);
        report.mailbox_accesses.extend(accesses.clone());
        per_core_mailboxes.push((name, accesses));
    }

    // Build cross-core mailbox edges from IPC graph Mailbox/HSM regions + hardware mailbox register pairs
    let mut seen_edges = BTreeSet::new();
    if let Some(ipc) = workspace.ecu_ipc_graph() {
        for edge in &ipc.edges {
            let is_mailbox = ipc
                .regions
                .iter()
                .find(|r| r.name == edge.region)
                .is_some_and(|r| {
                    matches!(r.kind, SharedRegionKind::Mailbox)
                        || r.name.to_ascii_lowercase().contains("hsm")
                        || r.name.to_ascii_lowercase().contains("mailbox")
                });
            if is_mailbox
                && seen_edges.insert((
                    edge.writer.core.clone(),
                    edge.writer.instruction,
                    edge.reader.core.clone(),
                    edge.reader.instruction,
                ))
            {
                report.mailbox_edges.push(HsmMailboxEdge {
                    family: "IPC_MAILBOX".into(),
                    channel: edge.region.clone(),
                    writer_core: edge.writer.core.clone(),
                    writer_function_va: edge.writer.function_address,
                    writer_instruction_va: edge.writer.instruction,
                    reader_core: edge.reader.core.clone(),
                    reader_function_va: edge.reader.function_address,
                    reader_instruction_va: edge.reader.instruction,
                    mmio_or_offset: edge.offset,
                });
            }
        }
    }

    // Pair hardware mailbox register accesses across cores (matching family + register offset/channel)
    let all = &report.mailbox_accesses;
    for w in all {
        for r in all {
            if w.core == r.core || w.family != r.family {
                continue;
            }
            let same_reg = (w.mmio_address & 0xFF) == (r.mmio_address & 0xFF)
                || w.register_name == r.register_name;
            let direction_ok = w.write && !r.write
                || (w.register_name == "HT2HSMF" && r.register_name == "HT2HSMF")
                || (w.register_name == "HSM2HTF" && r.register_name == "HSM2HTF");
            if same_reg
                && direction_ok
                && seen_edges.insert((
                    w.core.clone(),
                    w.instruction_va,
                    r.core.clone(),
                    r.instruction_va,
                ))
            {
                report.mailbox_edges.push(HsmMailboxEdge {
                    family: w.family.clone(),
                    channel: w.register_name.clone(),
                    writer_core: w.core.clone(),
                    writer_function_va: w.function_va,
                    writer_instruction_va: w.instruction_va,
                    reader_core: r.core.clone(),
                    reader_function_va: r.function_va,
                    reader_instruction_va: r.instruction_va,
                    mmio_or_offset: w.mmio_address & 0xFF,
                });
            }
        }
    }

    for (image, (_, accesses)) in workspace.images().zip(per_core_mailboxes.iter()) {
        audit_single_core(&image.analysis, &image.meta.name, accesses, &mut report);
    }
    finalize_summary(&mut report);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::ecu_workspace::assemble_flash_project;
    use std::sync::Arc;
    use zeus_core::arch::{Endian, Layout, RawOptions, Section};

    #[test]
    fn detects_aurix_tricore_hsm_mailbox_edges_and_nxp_rh850_mailboxes() {
        let dir = tempfile::tempdir().expect("temp dir");
        // TriCore host writes HT2HSMF (0xF004_0028) and reads HSM2HTF (0xF004_002C):
        //   movh.a a4, #0xF004 -> 0x4F004091
        //   lea a4, [a4]0x0028 -> 0x440028D9? Let's encode exact TriCore st.w [a4]0x28 / ld.w [a4]0x2C:
        //   movh.a a4, #0xF004 -> 0x4F004091
        //   mov d2, #1         -> 0x1282
        //   st.w [a4]0x28, d2  -> wait: use lea a4, [a4]0x28 (0x440028D9? No, opc=0xD9, a=4, b=4, disp=0x28 -> check existing ecu.rs: lea a0,[a0]0x400 = 0x004000D9!)
        // Even simpler: use existing ipc test pattern: st.w [a4+], d2 writes 0xF004_0028 via a4 = 0xF004_0028?
        // Actually in ecu.rs line 1790: lea a0, [a0]0x400 = 0x0040_00D9 (a=0, b=0, off16=0x0400 in bits 12..27? Wait: 0x0040_00D9 = (0x00400 << 12)? No, bits 28..31=c=0, bits 12..27=0x0400? 0x0040 << 12 = 0x00400000!)
        // Wait: in ecu.rs line 1790: 0x0040_00D9 => bits 0..7=0xD9, bits 8..11=0(b), bits 12..27=0x0400? No: 0x00400_0D9 -> 0x0040_00D9 has bits 12..27 = 0x0400 -> 0x400!
        // With b=4, c=4, off=0x28: (4<<28) | (0x0028<<12) | (4<<8) | 0xD9 = 0x4002_84D9! Let's use 0xF004_0000 directly via movh.a a4, #0xF004 (0x4F004091) + st.w [a4+], d2 (0x4264) at +0x00, or shared_regions!
        // Let's also put a Thumb-2 Cortex-M3 HSM core reading 0xE800_0028 via literal pool!
        let tc_code: Vec<u8> = [
            0x91u8, 0x40, 0x00, 0x4F, // movh.a a4, #0xF004
            0x82, 0x12, // mov d2, #1
            0x64, 0x42, // st.w [a4+], d2 (writes 0xF004_0000)
            0x00, 0x90, // ret
        ]
        .to_vec();
        let tc_bin = dir.path().join("tc_host.bin");
        std::fs::write(&tc_bin, tc_code).unwrap();

        // Thumb-2 Cortex-M3 HSM core at 0x0000_0000:
        //   0x00: ldr r0, [pc, #4]  (0x4801 -> loads 0x0000_0008 = 0xE800_0000)
        //   0x02: ldr r1, [r0, #0]  (0x6801)
        //   0x04: bx lr             (0x4770)
        //   0x06: nop               (0xBF00)
        //   0x08: .word 0xE800_0000
        let mut hsm_code = Vec::new();
        hsm_code.extend_from_slice(&0x4801u16.to_le_bytes());
        hsm_code.extend_from_slice(&0x6801u16.to_le_bytes());
        hsm_code.extend_from_slice(&0x4770u16.to_le_bytes());
        hsm_code.extend_from_slice(&0xBF00u16.to_le_bytes());
        hsm_code.extend_from_slice(&0xE800_0000u32.to_le_bytes());
        let hsm_bin = dir.path().join("hsm_m3.bin");
        std::fs::write(&hsm_bin, hsm_code).unwrap();

        let manifest_path = dir.path().join("aurix_hsm.json");
        let manifest = serde_json::json!({
            "cores": [
                {
                    "name": "tc0",
                    "architecture": "TriCore",
                    "entry": 0x8000_0000u64,
                    "partitions": [{
                        "name": "pflash",
                        "path": "tc_host.bin",
                        "base": 0x8000_0000u64,
                        "executable": true,
                        "writable": false
                    }]
                },
                {
                    "name": "hsm_m3",
                    "architecture": "Thumb",
                    "entry": 0x0000_0000u64,
                    "partitions": [{
                        "name": "hsm_rom",
                        "path": "hsm_m3.bin",
                        "base": 0x0000_0000u64,
                        "executable": true,
                        "writable": false
                    }]
                }
            ],
            "shared_regions": [{
                "name": "aurix_hsm_bridge",
                "kind": "mailbox",
                "size": 0x100u64,
                "views": {
                    "tc0": 0xF004_0000u64,
                    "hsm_m3": 0xE800_0000u64
                }
            }]
        });
        std::fs::write(
            &manifest_path,
            serde_json::to_vec_pretty(&manifest).unwrap(),
        )
        .unwrap();
        let proj = dir.path().join("aurix_hsm.zeusdb");
        assemble_flash_project(&manifest_path, &proj).expect("assemble aurix+hsm");
        let (doc, _) = crate::document::Document::open_project(&proj, &mut |_| {}).expect("open");
        let mut ws = Workspace::from_document(&doc);
        ws.restore_from_zeusdb_into(&proj).expect("restore");

        let report = audit_hsm_workspace(&ws);
        assert!(
            report
                .mailbox_accesses
                .iter()
                .any(|m| m.core == "tc0" && m.family == "AURIX_HSM_BRIDGE"),
            "{:?}",
            report.mailbox_accesses
        );
        assert!(
            report
                .mailbox_accesses
                .iter()
                .any(|m| m.core == "hsm_m3" && m.family == "AURIX_HSM_BRIDGE"),
            "{:?}",
            report.mailbox_accesses
        );
        assert!(
            report
                .mailbox_edges
                .iter()
                .any(|e| e.writer_core == "tc0" && e.reader_core == "hsm_m3"),
            "{:?}",
            report.mailbox_edges
        );

        // Also check RH850 ICU-M mailbox detection (mov imm32, reg = 6 bytes)
        // RH850: mov 0xFF20_0000, r6 (opcode 0x0620 + imm32 = 6 bytes LE: [0x26, 0x06, 0x00, 0x00, 0x20, 0xFF])
        let mut rh_bytes = vec![
            0x26u8, 0x06, 0x00, 0x00, 0x20, 0xFF, // mov 0xFF200000, r6
            0x7F, 0x00, // jmp [lp]
        ];
        rh_bytes.resize(0x40, 0);
        let mut rh_layout = Layout::new("Raw", Architecture::Rh850, Endian::Little, 32);
        rh_layout.slice = 0..rh_bytes.len();
        rh_layout.entry = Some(0);
        rh_layout.raw = Some(RawOptions {
            architecture: Architecture::Rh850,
            base: 0,
            endian: Some(Endian::Little),
        });
        rh_layout.sections.push(Section {
            group: "ROM".into(),
            name: ".text".into(),
            address: 0,
            size: rh_bytes.len() as u64,
            offset: 0,
            file_size: rh_bytes.len(),
            executable: true,
            writable: false,
            data: None,
        });
        let rh_analysis = Analysis::with_layout(Arc::from(rh_bytes), rh_layout, &mut |_| {});
        let rh_rep = audit_hsm_analysis(&rh_analysis, "rh850");
        assert!(
            rh_rep
                .mailbox_accesses
                .iter()
                .any(|m| m.family == "RH850_ICU"),
            "{:?}",
            rh_rep.mailbox_accesses
        );
    }

    #[test]
    fn uds_27_auditor_flags_vulnerable_patterns_and_accepts_hardened_reference() {
        // Vulnerable Thumb-2 image:
        // 0x0800_0000: Entry (branches to 0x27 handler and 0x23 handler)
        // 0x0800_0020: UDS 0x27 handler (LCG seed 0x41C64E6D, XOR key const 0xA55A, non-CT early exit cmp/bne, NRC 0x35 only)
        // 0x0800_0080: UDS 0x23 handler (unauthenticated: sec_mask=0, no NRC 0x33)
        // 0x0800_00A0: UDS 0x10 handler
        let mut img = vec![0u8; 0x300];
        fn emit(buf: &mut [u8], off: usize, halfwords: &[u16]) {
            for (i, hw) in halfwords.iter().enumerate() {
                buf[off + i * 2..off + i * 2 + 2].copy_from_slice(&hw.to_le_bytes());
            }
        }
        // 0x000: movs r0, #0; bx lr
        emit(&mut img, 0x00, &[0x2000, 0x4770]);
        emit(
            &mut img,
            0x20,
            &[
                0x4908, 0x4A09, 0x4051, 0x2800, 0xD105, 0x3001, 0x2804, 0xD1FA, 0x2000, 0x4770,
                0xBF00, 0x2035, 0x4770,
            ],
        );
        img[0x44..0x48].copy_from_slice(&0x41C6_4E6Du32.to_le_bytes());
        img[0x48..0x4C].copy_from_slice(&0x1234_5678u32.to_le_bytes());
        // 0x80: movs r0, #1; bx lr (unauthenticated 0x23)
        emit(&mut img, 0x80, &[0x2001, 0x4770]);
        // 0xA0: movs r0, #0; bx lr (0x10)
        emit(&mut img, 0xA0, &[0x2000, 0x4770]);

        // Dcm SID table at 0x0800_0200 (stride 8, 3 entries: 0x10, 0x23(sec=0), 0x27)
        let base = 0x0800_0000u32;
        for (i, (sid, sess, sec, ptr)) in [
            (0x10u8, 0x03u8, 0x00u8, base + 0xA1),
            (0x23u8, 0x03u8, 0x00u8, base + 0x81),
            (0x27u8, 0x03u8, 0x00u8, base + 0x21),
        ]
        .into_iter()
        .enumerate()
        {
            let e = 0x200 + i * 8;
            img[e] = sid;
            img[e + 1] = sess;
            img[e + 2] = sec;
            img[e + 4..e + 8].copy_from_slice(&ptr.to_le_bytes());
        }

        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..img.len();
        layout.entry = Some(u64::from(base));
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: u64::from(base),
            size: img.len() as u64,
            offset: 0,
            file_size: img.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.function_starts.extend([
            u64::from(base),
            u64::from(base + 0x20),
            u64::from(base + 0x80),
            u64::from(base + 0xA0),
        ]);
        let vuln = Analysis::with_layout(Arc::from(img), layout, &mut |_| {});
        let rep = audit_hsm_analysis(&vuln, "cm7_vuln");
        let ids: BTreeSet<&str> = rep.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains("weak_seed_generation"), "{ids:?}");
        assert!(ids.contains("non_constant_time_key_compare"), "{ids:?}");
        assert!(ids.contains("hardcoded_key_or_xor_kdf"), "{ids:?}");
        assert!(ids.contains("missing_bruteforce_lockout"), "{ids:?}");
        assert!(ids.contains("unauthenticated_privileged_uds"), "{ids:?}");

        // Hardened Thumb-2 image: HSM mailbox / TRNG seed, CT eors+orrs compare, NRC 0x36 lockout, sec_mask=1 on 0x23
        let mut hard = vec![0u8; 0x300];
        emit(&mut hard, 0x00, &[0x2000, 0x4770]);
        emit(
            &mut hard,
            0x20,
            &[0x4907, 0x6809, 0x4041, 0x430A, 0x2036, 0x4770],
        );
        hard[0x40..0x44].copy_from_slice(&0x5006_0800u32.to_le_bytes());
        emit(&mut hard, 0x80, &[0x2001, 0x4770]);
        emit(&mut hard, 0xA0, &[0x2000, 0x4770]);
        for (i, (sid, sess, sec, ptr)) in [
            (0x10u8, 0x03u8, 0x00u8, base + 0xA1),
            (0x23u8, 0x03u8, 0x01u8, base + 0x81),
            (0x27u8, 0x03u8, 0x00u8, base + 0x21),
        ]
        .into_iter()
        .enumerate()
        {
            let e = 0x200 + i * 8;
            hard[e] = sid;
            hard[e + 1] = sess;
            hard[e + 2] = sec;
            hard[e + 4..e + 8].copy_from_slice(&ptr.to_le_bytes());
        }
        let mut hlayout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        hlayout.slice = 0..hard.len();
        hlayout.entry = Some(u64::from(base));
        hlayout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: u64::from(base),
            size: hard.len() as u64,
            offset: 0,
            file_size: hard.len(),
            executable: true,
            writable: false,
            data: None,
        });
        hlayout.function_starts.extend([
            u64::from(base),
            u64::from(base + 0x20),
            u64::from(base + 0x80),
            u64::from(base + 0xA0),
        ]);
        let hardened = Analysis::with_layout(Arc::from(hard), hlayout, &mut |_| {});
        let hard_rep = audit_hsm_analysis(&hardened, "cm7_hard");
        assert!(
            hard_rep.findings.is_empty(),
            "expected 0 findings on hardened reference, got: {:?}",
            hard_rep.findings
        );
    }

    #[test]
    fn audits_switch_dispatched_3d_backdoor_and_bypassable_lockout() {
        // Thumb-2 image:
        // 0x0800_0000: switch-like dispatcher: cmp r0, #0x27; beq 0x20; cmp r0, #0x3D; beq 0x60; bx lr
        // 0x0800_0020: 0x27 handler with TRNG (0x50060800), backdoor cmp against 0xCAFEBABE (literal pool),
        //              and NRC 0x35 only (no 0x36/0x37 despite RAM check)
        // 0x0800_0060: 0x3D WriteMemoryByAddress handler returning 1 (no NRC 0x33)
        let mut img = vec![0u8; 0x200];
        let mut emit = |off: usize, hw: &[u16]| {
            for (i, w) in hw.iter().enumerate() {
                img[off + i * 2..off + i * 2 + 2].copy_from_slice(&w.to_le_bytes());
            }
        };
        // 0x00: cmp r0, #0x27 (0x2827); beq +12 (0xD006 -> 0x10? let's emit bl directly!)
        // Wait: cmp r0, #0x27; bne +2 (0xD101); bl 0x20; cmp r0, #0x3D; bne +2; bl 0x60; bx lr
        emit(
            0x00,
            &[
                0x2827, 0xD101, 0xF000, 0xF80C, // cmp #0x27; bne +2; bl 0x20
                0x283D, 0xD101, 0xF000, 0xF828, // cmp #0x3D; bne +2; bl 0x60
                0x4770, // bx lr
            ],
        );
        // 0x20: ldr r1, [pc, #12] (0x4903 -> 0x30 TRNG); ldr r2, [pc, #16] (0x4A04 -> 0x34 CAFEBABE);
        //       cmp r0, r2 (0x4290); beq +2 (0xD001); movs r0, #0x35 (0x2035); bx lr
        emit(
            0x20,
            &[
                0x4903, 0x4A04, 0x4290, 0xD001, 0x2035, 0x4770, 0x2000, 0x4770,
            ],
        );
        // 0x60: movs r0, #1; bx lr
        emit(0x60, &[0x2001, 0x4770]);
        img[0x30..0x34].copy_from_slice(&0x5006_0800u32.to_le_bytes());
        img[0x34..0x38].copy_from_slice(&0xCAFE_BABEu32.to_le_bytes());

        let base = 0x0800_0000u64;
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..img.len();
        layout.entry = Some(base);
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: base,
            size: img.len() as u64,
            offset: 0,
            file_size: img.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout
            .function_starts
            .extend([base, base + 0x20, base + 0x60]);
        let analysis = Analysis::with_layout(Arc::from(img), layout, &mut |_| {});
        let rep = audit_hsm_analysis(&analysis, "cm7_sw");
        let ids: BTreeSet<&str> = rep.findings.iter().map(|f| f.id.as_str()).collect();
        assert!(ids.contains("hardcoded_key_or_xor_kdf"), "{ids:?}");
        assert!(ids.contains("missing_bruteforce_lockout"), "{ids:?}");
        assert!(ids.contains("unauthenticated_privileged_uds"), "{ids:?}");
    }

    #[test]
    fn key_scanner_rejects_monotonic_axes_and_zero_tails_but_keeps_aes128_key() {
        let mut rodata = vec![0u8; 0x80];
        let true_key: [u8; 16] = [
            0xa7, 0x3c, 0x91, 0xe4, 0xb2, 0x08, 0x5d, 0x19, 0x6f, 0x4a, 0x8e, 0x2c, 0x7d, 0x01,
            0x3b, 0x54,
        ];
        rodata[0x10..0x20].copy_from_slice(&true_key);
        // Monotonic Bosch axis words right next to zero padding
        let axis: [u16; 8] = [800, 1600, 2400, 3200, 4000, 4800, 5600, 6400];
        for (i, v) in axis.iter().enumerate() {
            rodata[0x40 + i * 2..0x42 + i * 2].copy_from_slice(&v.to_le_bytes());
        }

        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.slice = 0..rodata.len();
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".rodata".into(),
            address: 0x0800_1000,
            size: rodata.len() as u64,
            offset: 0,
            file_size: rodata.len(),
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(rodata), layout, &mut |_| {});
        let cands = extract_secoc_key_candidates(&analysis, None);
        assert_eq!(cands.len(), 1, "expected only 1 true key, got {cands:?}");
        assert_eq!(cands[0].key_hex, "a73c91e4b2085d196f4a8e2c7d013b54");
    }
}
