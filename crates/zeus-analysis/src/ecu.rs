#![forbid(unsafe_code)]

mod a2l_migration;
pub mod adaptive;
mod autosar_stack;
mod bsw;
mod calibration;
mod calibration_correlation;
mod hsm_audit;
mod mmio;
pub use a2l_migration::{
    A2lEntryKind, A2lMigrationEntry, A2lMigrationMethod, A2lMigrationReport, A2lMigrationStatus,
    ValueDeltaSummary, migrate_a2l,
};
pub use adaptive::{
    AdaptiveAutosarReport, AdaptiveSummary, AraComMethodBinding, AraComService, AraDiagBinding,
    AraExecHook, AraIamFinding, ClassicGatewayEdge, RecoveredCppVtable, SomeIpCorrelation,
    SomeIpSdSummary, analyze_adaptive_autosar,
};
pub use autosar_stack::{
    BswRoutingEdge, BswSymbolBinding, ComSignalEntry, CryIfJobEntry, FeeBlockEntry, OsObjectEntry,
    PduRRouteEntry, RteRunnableEntry, SecOcConfigEntry, apply_bsw_bindings_to_analysis,
    bind_arxml_to_autosar, build_bsw_routing_edges, correlate_com_with_dbc,
};
pub use bsw::{DemDtcEntry, DtcCorrelation, NvMBlockEntry};
pub use calibration::{
    CalibrationDiscoverySource, CalibrationReport, CalibrationScoreBreakdown, DiscoveredMap,
    MapAnnotation, SharedAxisEdge, SharedAxisNode, discover_calibration_maps,
    discover_calibration_maps_with_helpers,
};
pub use hsm_audit::{
    AuditSeverity, AuditedUdsHandler, HsmAuditFinding, HsmAuditReport, HsmAuditSummary,
    HsmMailboxAccess, HsmMailboxEdge, RecoveredSecOcKey, audit_hsm_analysis, audit_hsm_workspace,
    detect_hsm_mailbox_accesses, extract_secoc_key_candidates,
};

pub use calibration_correlation::{
    CalibrationA2lMatch, CalibrationCell, CalibrationCorrelation, CalibrationFirmwareXref,
};
pub use mmio::{
    EcuMmioReference, EcuMmioReport, SvdAccess, SvdField, SvdMap, SvdRegister, ecu_mmio_map,
    recover_mmio_references,
};

/// Report concrete live-in addresses at recovered direct callers of an ECU
/// routine. A missing parameter slot stays unknown in every call context.
pub fn ecu_pointer_arguments(analysis: &Analysis, target: u64) -> Vec<BTreeMap<String, u64>> {
    let architecture = analysis.layout.architecture_at(target);
    let registers: &[&str] = match architecture {
        Architecture::TriCore => &["a4", "a5", "a6", "a7"],
        Architecture::TiC28x => &["xar4", "xar5", "xar6", "xar7", "acc"],
        Architecture::Arm
        | Architecture::Thumb
        | Architecture::PowerPc32
        | Architecture::PowerPcVle
        | Architecture::Rh850 => zeus_types::abi::param_registers(
            zeus_types::abi::default_convention(architecture, analysis.layout.format),
        ),
        _ => return Vec::new(),
    };
    let Ok(references) = analysis.query_references(true, target..=target) else {
        return Vec::new();
    };
    let callers: BTreeSet<_> = references
        .iter()
        .filter(|row| row.kind == crate::ReferenceKind::Call)
        .map(|row| row.from)
        .collect();
    if callers.is_empty() || callers.len() > 12 {
        return Vec::new();
    }
    let sites = crate::ecu_workspace::ipc_values::calibration_call_sites(
        analysis,
        &BTreeSet::from([target]),
    );
    if callers
        .iter()
        .any(|caller| !sites.iter().any(|site| site.address == *caller))
    {
        return Vec::new();
    }
    sites
        .into_iter()
        .map(|site| {
            registers
                .iter()
                .zip(site.arguments)
                .filter_map(|(&reg, addr)| {
                    Some((reg.into(), calibration::calibration_va(analysis, addr?)))
                })
                .collect()
        })
        .collect()
}

use crate::Analysis;
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::{Architecture, Endian, Section};
use zeus_firmware::automotive::{
    A2lDatabase, BusCapture, BusDatabase, DiagDatabase, FrameReReport,
};
use zeus_formats::ecu_flash::{TriCoreBmhdInfo, parse_tricore_bmhd};

const SCAN_WINDOW: usize = 1024 * 1024;

fn read_section_window<'a>(
    analysis: &'a Analysis,
    section: &'a Section,
    offset: usize,
    count: usize,
) -> Option<Cow<'a, [u8]>> {
    if offset.checked_add(count)? > section.backed_size() {
        return None;
    }
    if let Some(data) = &section.data {
        return Some(Cow::Borrowed(&data[offset..offset + count]));
    }
    let start = analysis.layout.slice.start.checked_add(section.offset)?;
    if start.checked_add(section.file_size)? > analysis.layout.slice.end {
        return None;
    }
    analysis.bytes.read_window(start + offset, count).ok()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdaBase {
    pub register: String,
    pub base_address: u64,
    pub set_at: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdaXref {
    pub insn_address: u64,
    pub base_register: String,
    pub offset: i64,
    pub target_va: u64,
    pub normalized_va: u64,
    pub access_kind: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct SdaReport {
    pub bases: Vec<SdaBase>,
    pub xrefs: Vec<SdaXref>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcmSidEntry {
    pub table_va: u64,
    pub sid: u8,
    pub service_name: String,
    pub session_mask: u8,
    pub sec_mask: u8,
    pub handler_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcmDidEntry {
    pub table_va: u64,
    pub did: u16,
    pub data_len: u16,
    pub read_fn: u64,
    pub write_fn: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcmRidEntry {
    pub table_va: u64,
    pub rid: u16,
    pub start_fn: u64,
    pub stop_fn: Option<u64>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CanIfEntry {
    pub table_va: u64,
    pub can_id: u32,
    pub pdu_id: u16,
    pub rx_handler_va: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub arxml_name: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct AutosarReport {
    pub dcm_sids: Vec<DcmSidEntry>,
    pub dcm_dids: Vec<DcmDidEntry>,
    pub dcm_rids: Vec<DcmRidEntry>,
    pub canif_routes: Vec<CanIfEntry>,
    pub security_27_candidates: Vec<u64>,
    #[serde(default)]
    pub nvm_blocks: Vec<NvMBlockEntry>,
    #[serde(default)]
    pub dem_dtcs: Vec<DemDtcEntry>,
    #[serde(default)]
    pub pdur_routes: Vec<PduRRouteEntry>,
    #[serde(default)]
    pub com_signals: Vec<ComSignalEntry>,
    #[serde(default)]
    pub secoc_configs: Vec<SecOcConfigEntry>,
    #[serde(default)]
    pub os_objects: Vec<OsObjectEntry>,
    #[serde(default)]
    pub rte_runnables: Vec<RteRunnableEntry>,
    #[serde(default)]
    pub cryif_jobs: Vec<CryIfJobEntry>,
    #[serde(default)]
    pub fee_blocks: Vec<FeeBlockEntry>,
    #[serde(default)]
    pub routing_edges: Vec<BswRoutingEdge>,
    #[serde(default)]
    pub arxml_bindings: Vec<BswSymbolBinding>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecurityMarker {
    pub kind: String,
    pub name: String,
    pub address: u64,
    pub detail: String,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct SecurityMarkersReport {
    pub bmhd: Vec<TriCoreBmhdInfo>,
    pub markers: Vec<SecurityMarker>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct CortexRMpuRegion {
    pub region_index: u32,
    pub base_address: u64,
    pub size_bytes: u64,
    pub enabled: bool,
    pub drsr: u32,
    pub dracr: u32,
    pub insn_address: u64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct EcuTriageReport {
    pub architecture: String,
    pub format: String,
    pub section_count: usize,
    pub function_count: usize,
    pub sda: SdaReport,
    pub calibration: CalibrationReport,
    pub autosar: AutosarReport,
    pub security: SecurityMarkersReport,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub mpu_regions: Vec<CortexRMpuRegion>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanCorrelation {
    pub can_id: u32,
    pub frame_count: usize,
    pub dbc_name: Option<String>,
    pub firmware_canif_handler: Option<u64>,
    pub matched_crc_table: Option<u64>,
    pub auth_hint: String,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct UdsCorrelation {
    pub sid: u8,
    pub service_name: String,
    pub did: Option<u16>,
    pub rid: Option<u16>,
    pub odx_name: Option<String>,
    pub firmware_handler_va: Option<u64>,
    pub observed_seeds: Vec<String>,
    pub observed_keys: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FlexRayCorrelation {
    pub slot_id: u16,
    pub frame_count: usize,
    pub fibex_frame_name: Option<String>,
    pub firmware_handler_va: Option<u64>,
    pub header_crc_errors: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct CanXlCorrelation {
    pub priority_id: u16,
    pub sdt: u8,
    pub vcid: u8,
    pub frame_count: usize,
    pub tunneled_ethernet: bool,
    pub firmware_handler_va: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SomeIpSdCorrelation {
    pub service_id: u16,
    pub instance_id: u16,
    pub action: String,
    pub src_ip: String,
    pub endpoints: Vec<String>,
    pub rogue: bool,
    pub gateway_handler_va: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct SecOcCorrelation {
    pub bus: String,
    pub id: u32,
    pub total_frames: usize,
    pub valid_frames: usize,
    pub mac_mismatches: usize,
    pub freshness_replays: usize,
    pub key_source: String,
    pub recovered_key_va: Option<u64>,
    pub ecu_canif_or_secoc_va: Option<u64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct TlsDoipCorrelation {
    pub session_id: usize,
    pub tls_version: String,
    pub cipher_suite: String,
    pub src_ip: String,
    pub dst_ip: String,
    pub dst_port: u16,
    pub uds_sid: Option<u8>,
    pub did: Option<u16>,
    pub gateway_handler_va: Option<u64>,
    pub ecu_dcm_handler_va: Option<u64>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusFirmwareCorrelationReport {
    pub can_correlations: Vec<CanCorrelation>,
    pub uds_correlations: Vec<UdsCorrelation>,
    pub security_27_handler_va: Option<u64>,
    #[serde(default)]
    pub dtc_correlations: Vec<DtcCorrelation>,
    #[serde(default)]
    pub calibration_correlations: Vec<CalibrationCorrelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub flexray_correlations: Vec<FlexRayCorrelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub canxl_correlations: Vec<CanXlCorrelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub someip_sd_correlations: Vec<SomeIpSdCorrelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub secoc_correlations: Vec<SecOcCorrelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tls_doip_correlations: Vec<TlsDoipCorrelation>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub recovered_secoc_keys: Vec<RecoveredSecOcKey>,
}

pub(crate) fn parse_imm(tok: &str) -> Option<i64> {
    let t = tok.trim().trim_start_matches(['#', '$']).trim();
    if let Some(neg) = t.strip_prefix('-') {
        let pos = parse_imm(neg)?;
        return pos.checked_neg();
    }
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok().map(|v| v as i64)
    } else {
        t.parse::<i64>().ok()
    }
}

/// Normalize TriCore uncached `0xA0xxxxxx` window pointers back to `0x80xxxxxx` when mapped.
pub fn normalize_ecu_va(analysis: &Analysis, va: u64) -> u64 {
    if analysis.layout.architecture == Architecture::TriCore {
        if analysis.layout.section(va).is_some() {
            return va;
        }
        if (0xA000_0000..=0xAFFF_FFFF).contains(&va) {
            let cached = va & !0x2000_0000;
            if analysis.layout.section(cached).is_some() {
                return cached;
            }
        } else if (0x8000_0000..=0x8FFF_FFFF).contains(&va) {
            let uncached = va | 0x2000_0000;
            if analysis.layout.section(uncached).is_some() {
                return uncached;
            }
        }
    }
    va
}

fn canonical_tricore_va(analysis: &Analysis, va: u64) -> u64 {
    if analysis.layout.architecture == Architecture::TriCore
        && (0xA000_0000..=0xAFFF_FFFF).contains(&va)
    {
        let cached = va & !0x2000_0000;
        if analysis.layout.section(cached).is_some() {
            return cached;
        }
    }
    va
}

pub(crate) fn parse_bracket_base_off(ops: &str) -> Option<(&str, i64)> {
    let lb = ops.find('[')?;
    let rb = ops[lb..].find(']')? + lb;
    let reg = ops[lb + 1..rb].trim().trim_end_matches('+');
    let after = ops[rb + 1..].trim();
    let off_str = after
        .split(',')
        .next()
        .unwrap_or("")
        .trim()
        .trim_start_matches('+');
    let off = if off_str.is_empty() {
        0
    } else {
        parse_imm(off_str)?
    };
    Some((reg, off))
}

fn parse_paren_disp_reg(ops: &str) -> Option<(&str, i64)> {
    let lp = ops.find('(')?;
    let rp = ops[lp..].find(')')? + lp;
    let reg = ops[lp + 1..rp].trim();
    let before = ops[..lp].trim();
    let disp_tok = before.rsplit(',').next().unwrap_or("").trim();
    let disp = if disp_tok.is_empty() {
        0
    } else {
        parse_imm(disp_tok)?
    };
    Some((reg, disp))
}

fn rh850_memory_operand(ops: &str) -> Option<(&str, i64)> {
    let (before, rest) = ops.split_once('[')?;
    let (register, _) = rest.split_once(']')?;
    let displacement = before.rsplit(',').next()?.trim();
    let offset = if displacement.is_empty() {
        0
    } else {
        parse_imm(displacement)?
    };
    Some((register.trim(), offset))
}

/// Resolve constant data-page setup and direct paged operands in straight-line code.
fn recover_paged_xrefs(analysis: &Analysis) -> SdaReport {
    let mut report = SdaReport::default();
    let entries: BTreeSet<_> = analysis
        .instructions
        .iter()
        .filter(|insn| insn.flow != Flow::Linear)
        .filter_map(|insn| insn.target)
        .chain(analysis.functions.iter().map(|function| function.start))
        .collect();
    let mut pages = [None; 4];
    let mut prefix = None;
    let mut ppage = None;
    let mut accumulator = None;
    let mut next = None;
    for insn in &analysis.instructions {
        if next != Some(insn.address) || entries.contains(&insn.address) {
            pages = [None; 4];
            prefix = None;
            ppage = None;
            accumulator = None;
        }
        next = (insn.flow == Flow::Linear && insn.mnemonic != ".byte")
            .then_some(insn.address + u64::from(insn.size));
        let mnemonic = insn.mnemonic.as_str();
        let operands = insn.operands.trim();
        let mut record_base = |register: &str, value| {
            report.bases.push(SdaBase {
                register: register.to_owned(),
                base_address: value,
                set_at: insn.address,
            });
        };
        let resolved = if analysis.layout.architecture == Architecture::Hcs12 {
            let absolute = parse_imm(operands);
            let write = mnemonic.starts_with("st");
            if write && absolute == Some(0x30) {
                ppage = accumulator
                    .filter(|&(load, _)| {
                        matches!((load, mnemonic), ("ldaa", "staa") | ("ldab", "stab"))
                    })
                    .map(|(_, value): (&str, u64)| value << 16);
                if let Some(base) = ppage {
                    record_base("ppage", base);
                }
            } else if write && matches!(absolute, None | Some(0x2f)) {
                ppage = None;
            }
            accumulator = match mnemonic {
                "ldaa" | "ldab" if operands.starts_with('#') => {
                    parse_imm(operands).map(|value| (mnemonic, (value as u64) & 0xff))
                }
                _ => None,
            };
            if (write || mnemonic.starts_with("ld")) && !operands.starts_with('#') {
                ppage
                    .zip(absolute.filter(|offset| (0x8000..0xc000).contains(offset)))
                    .map(|(base, offset)| ("ppage", base, offset, write))
            } else {
                None
            }
        } else {
            let Some((left, right)) = operands.split_once(',').map(|(a, b)| (a.trim(), b.trim()))
            else {
                prefix = prefix.and_then(|(name, base, mask, remaining)| {
                    (remaining > 1).then(|| (name, base, mask, remaining - 1))
                });
                continue;
            };
            if matches!(mnemonic, "extp" | "exts") {
                // Register-driven prefixes override DPPs too, even when their base is unknown.
                let (shift, mask) = if mnemonic == "extp" {
                    (14, 0x3fff)
                } else {
                    (16, 0xffff)
                };
                let base = left
                    .starts_with('#')
                    .then(|| parse_imm(left))
                    .flatten()
                    .map(|value| (value as u64) << shift);
                if let Some(value) = base {
                    record_base(mnemonic, value);
                }
                prefix = Some((
                    mnemonic,
                    base,
                    mask,
                    parse_imm(right).unwrap_or(4).clamp(1, 4),
                ));
                continue;
            }
            let active_prefix = prefix;
            prefix = prefix.and_then(|(name, base, mask, remaining)| {
                (remaining > 1).then(|| (name, base, mask, remaining - 1))
            });
            const DPP: [&str; 4] = ["dpp0", "dpp1", "dpp2", "dpp3"];
            if let Some(index) = DPP.iter().position(|&reg| reg == left) {
                pages[index] = if mnemonic == "mov" && right.starts_with('#') {
                    parse_imm(right).map(|value| ((value as u64) & 0x3ff) << 14)
                } else {
                    None
                };
                if let Some(base) = pages[index] {
                    record_base(DPP[index], base);
                }
            }
            // Word MOV with an absolute data operand. Indirect operands require GPR dataflow.
            if mnemonic != "mov" || right.starts_with('#') {
                continue;
            }
            let candidate = parse_imm(left)
                .map(|offset| (offset, true))
                .or_else(|| parse_imm(right).map(|offset| (offset, false)));
            candidate.and_then(|(offset, write)| {
                let offset = offset & 0xffff;
                if let Some((name, base, mask, _)) = active_prefix {
                    base.map(|base| (name, base, offset & mask, write))
                } else {
                    let index = (offset >> 14) as usize;
                    pages[index].map(|base| (DPP[index], base, offset & 0x3fff, write))
                }
            })
        };
        if let Some((name, base, offset, write)) = resolved {
            let target = base + offset as u64;
            report.xrefs.push(SdaXref {
                insn_address: insn.address,
                base_register: name.to_owned(),
                offset,
                target_va: target,
                normalized_va: normalize_ecu_va(analysis, target),
                access_kind: if write { "write" } else { "read" }.to_owned(),
            });
        }
    }
    report
}

fn c28x_dp_operand(ops: &str) -> Option<(i64, bool)> {
    for (idx, part) in ops.split(',').map(str::trim).enumerate() {
        let Some(rest) = part.strip_prefix('@') else {
            continue;
        };
        if rest.starts_with("ar")
            || matches!(rest, "al" | "ah" | "pl" | "ph" | "t" | "tl" | "sp" | "dp")
        {
            continue;
        }
        if let Some(off) = parse_imm(rest)
            && (0..64).contains(&off)
        {
            return Some((off, idx == 0));
        }
    }
    None
}

fn c28x_movl_imm(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_start_matches('#');
    if let Some((hi_s, lo_s)) = t.split_once(':') {
        let hi = parse_imm(hi_s)? as u64;
        let lo = parse_imm(lo_s)? as u64;
        return Some(((hi & 0x3F) << 16) | (lo & 0xFFFF));
    }
    parse_imm(t).map(|v| (v as u64) & 0x3F_FFFF)
}

/// Recover small data area register setup and resolve base-relative memory operands.
pub fn recover_sda_and_xrefs(analysis: &Analysis) -> SdaReport {
    let mut bases: Vec<SdaBase> = Vec::new();
    let mut active_bases: BTreeMap<String, u64> = BTreeMap::new();
    let mut xrefs: Vec<SdaXref> = Vec::new();
    let arch = analysis.layout.architecture;
    if matches!(arch, Architecture::Hcs12 | Architecture::C166) {
        return recover_paged_xrefs(analysis);
    }
    if !matches!(
        arch,
        Architecture::TriCore
            | Architecture::PowerPc32
            | Architecture::PowerPc64
            | Architecture::PowerPcVle
            | Architecture::Rh850
            | Architecture::TiC28x
            | Architecture::Rl78
    ) {
        return SdaReport::default();
    }

    let mut pending_hi: BTreeMap<String, (u64, usize)> = BTreeMap::new();

    for (idx, insn) in analysis.instructions.iter().enumerate() {
        let mnem = insn.mnemonic.as_str();
        let ops = insn.operands.as_str();

        match arch {
            Architecture::TriCore => {
                if insn.flow != Flow::Linear {
                    pending_hi.retain(|r, _| matches!(r.as_str(), "a0" | "a1" | "a8" | "a9"));
                }
                if mnem == "movh.a" {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 2
                        && parts[0]
                            .strip_prefix('a')
                            .and_then(|n| n.parse::<usize>().ok())
                            .is_some_and(|n| n < 16)
                        && let Some(hi) = parse_imm(parts[1])
                    {
                        let val = ((hi as u64) & 0xFFFF) << 16;
                        pending_hi.insert(parts[0].to_owned(), (val, idx));
                        if matches!(parts[0], "a0" | "a1" | "a8" | "a9") {
                            active_bases.insert(parts[0].to_owned(), val);
                        }
                    }
                } else if mnem == "lea" {
                    if let Some((dst, rest)) = ops.split_once(',') {
                        let dst = dst.trim();
                        if dst
                            .strip_prefix('a')
                            .and_then(|n| n.parse::<usize>().ok())
                            .is_some_and(|n| n < 16)
                            && let Some((src_reg, off)) = parse_bracket_base_off(rest)
                            && src_reg == dst
                            && let Some(&(hi_val, hi_idx)) = pending_hi.get(dst)
                            && idx.saturating_sub(hi_idx) <= 24
                        {
                            let full = (hi_val as i64).wrapping_add(off) as u32 as u64;
                            let norm = canonical_tricore_va(analysis, full);
                            if matches!(dst, "a0" | "a1" | "a8" | "a9") {
                                active_bases.insert(dst.to_owned(), full);
                                bases.push(SdaBase {
                                    register: dst.to_owned(),
                                    base_address: full,
                                    set_at: insn.address,
                                });
                            } else if analysis.layout.section(norm).is_some() {
                                xrefs.push(SdaXref {
                                    insn_address: insn.address,
                                    base_register: dst.to_owned(),
                                    offset: off,
                                    target_va: full,
                                    normalized_va: norm,
                                    access_kind: "address".to_owned(),
                                });
                            }
                        }
                    }
                } else if mnem == "addih.a" {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 3
                        && matches!(parts[0], "a0" | "a1" | "a8" | "a9")
                        && parts[1] == parts[0]
                        && let Some(hi) = parse_imm(parts[2])
                        && let Some(prev) = active_bases.get(parts[0]).copied()
                    {
                        let full = prev.wrapping_add(((hi as u64) & 0xFFFF) << 16) & 0xFFFF_FFFF;
                        active_bases.insert(parts[0].to_owned(), full);
                        bases.push(SdaBase {
                            register: parts[0].to_owned(),
                            base_address: full,
                            set_at: insn.address,
                        });
                    }
                }
            }
            Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::PowerPcVle => {
                if matches!(mnem, "lis" | "e_lis") {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 2
                        && matches!(parts[0], "r2" | "r13")
                        && let Some(hi) = parse_imm(parts[1])
                    {
                        let val = ((hi as u64) & 0xFFFF) << 16;
                        pending_hi.insert(parts[0].to_owned(), (val, idx));
                        active_bases.insert(parts[0].to_owned(), val);
                    }
                } else if matches!(mnem, "addi" | "ori" | "e_add16i" | "e_add2i." | "e_or2i") {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() >= 2 && matches!(parts[0], "r2" | "r13") {
                        let imm_tok = parts.last().copied().unwrap_or("");
                        if let Some(lo) = parse_imm(imm_tok)
                            && let Some(&(hi_val, hi_idx)) = pending_hi.get(parts[0])
                            && idx.saturating_sub(hi_idx) <= 24
                        {
                            let full = if mnem.contains("or") {
                                hi_val | ((lo as u64) & 0xFFFF)
                            } else {
                                (hi_val as i64).wrapping_add(lo) as u32 as u64
                            };
                            active_bases.insert(parts[0].to_owned(), full);
                            bases.push(SdaBase {
                                register: parts[0].to_owned(),
                                base_address: full,
                                set_at: insn.address,
                            });
                        }
                    }
                }
            }
            Architecture::Rh850 => {
                let norm_sda_reg = |r: &str| match r.trim() {
                    "gp" | "r4" => Some("r4"),
                    "tp" | "r5" => Some("r5"),
                    "ep" | "r30" => Some("r30"),
                    _ => None,
                };
                if mnem == "mov"
                    && insn.size == 6
                    && let Some((imm, reg_raw)) = ops.split_once(',')
                    && let Some(reg) = norm_sda_reg(reg_raw)
                    && let Some(value) = parse_imm(imm)
                {
                    let full = value as u32 as u64;
                    pending_hi.remove(reg);
                    active_bases.insert(reg.to_owned(), full);
                    bases.push(SdaBase {
                        register: reg.to_owned(),
                        base_address: full,
                        set_at: insn.address,
                    });
                } else if mnem == "movhi" {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 3
                        && let Some(reg) = norm_sda_reg(parts[2])
                        && let Some(hi) = parse_imm(parts[0])
                    {
                        let val = ((hi as u64) & 0xFFFF) << 16;
                        pending_hi.insert(reg.to_owned(), (val, idx));
                        active_bases.insert(reg.to_owned(), val);
                    }
                } else if matches!(mnem, "movea" | "addi") {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 3
                        && let Some(reg) = norm_sda_reg(parts[2])
                        && let Some(lo) = parse_imm(parts[0])
                        && let Some(&(hi_val, hi_idx)) = pending_hi.get(reg)
                        && idx.saturating_sub(hi_idx) <= 24
                    {
                        let full = (hi_val as i64).wrapping_add(lo) as u32 as u64;
                        active_bases.insert(reg.to_owned(), full);
                        bases.push(SdaBase {
                            register: reg.to_owned(),
                            base_address: full,
                            set_at: insn.address,
                        });
                    }
                }
            }
            Architecture::TiC28x => {
                if mnem == "movw"
                    && let Some((dst, src)) = ops.split_once(',').map(|(a, b)| (a.trim(), b.trim()))
                    && dst == "dp"
                    && let Some(imm) = parse_imm(src)
                {
                    let base = ((imm as u64) & 0xFFFF) << 6;
                    active_bases.insert("dp".to_owned(), base);
                    bases.push(SdaBase {
                        register: "dp".to_owned(),
                        base_address: base,
                        set_at: insn.address,
                    });
                    continue;
                } else if mnem == "movl"
                    && let Some((dst, src)) = ops.split_once(',').map(|(a, b)| (a.trim(), b.trim()))
                    && matches!(
                        dst,
                        "xar0" | "xar1" | "xar2" | "xar3" | "xar4" | "xar5" | "xar6" | "xar7"
                    )
                    && src.contains('#')
                    && let Some(target) = c28x_movl_imm(src)
                {
                    active_bases.insert(dst.to_owned(), target);
                    bases.push(SdaBase {
                        register: dst.to_owned(),
                        base_address: target,
                        set_at: insn.address,
                    });
                    if analysis.layout.section(target).is_some() {
                        xrefs.push(SdaXref {
                            insn_address: insn.address,
                            base_register: dst.to_owned(),
                            offset: 0,
                            target_va: target,
                            normalized_va: target,
                            access_kind: "address".to_owned(),
                        });
                    }
                    continue;
                }
            }
            _ => {}
        }

        // Resolve SDA-relative memory accesses using recovered base registers
        let is_mem = mnem.starts_with("ld")
            || mnem.starts_with("st")
            || mnem == "lea"
            || mnem.starts_with("lwz")
            || mnem.starts_with("stw")
            || mnem.starts_with("lbz")
            || mnem.starts_with("stb")
            || mnem.starts_with("lhz")
            || mnem.starts_with("sth")
            || mnem.starts_with("e_l")
            || mnem.starts_with("e_s")
            || mnem.starts_with("se_l")
            || mnem.starts_with("se_s")
            || mnem.starts_with("sld")
            || mnem.starts_with("sst")
            || (arch == Architecture::TiC28x && ops.contains('@'));
        if !is_mem {
            continue;
        }

        let resolved = match arch {
            Architecture::TriCore => parse_bracket_base_off(ops)
                .and_then(|(reg, off)| active_bases.get(reg).map(|&b| (reg.to_owned(), off, b))),
            Architecture::PowerPc32 | Architecture::PowerPc64 | Architecture::PowerPcVle => {
                parse_paren_disp_reg(ops).and_then(|(reg, disp)| {
                    active_bases.get(reg).map(|&b| (reg.to_owned(), disp, b))
                })
            }
            Architecture::Rh850 => rh850_memory_operand(ops).and_then(|(reg, disp)| {
                let mapped = if reg == "ep" { "r30" } else { reg };
                active_bases
                    .get(mapped)
                    .map(|&b| (mapped.to_owned(), disp, b))
            }),
            Architecture::TiC28x => c28x_dp_operand(ops)
                .and_then(|(disp, _)| active_bases.get("dp").map(|&b| ("dp".to_owned(), disp, b))),
            _ => None,
        };

        if let Some((base_reg, off, base_val)) = resolved {
            let target_va = (base_val as i64).wrapping_add(off) as u32 as u64;
            let normalized_va = canonical_tricore_va(analysis, target_va);
            let access_kind = if mnem.starts_with("st")
                || mnem.starts_with("e_s")
                || mnem.starts_with("se_s")
                || mnem.starts_with("sst")
                || (arch == Architecture::TiC28x
                    && c28x_dp_operand(ops).is_some_and(|(_, dst)| dst)
                    && matches!(mnem, "mov" | "movw" | "movl" | "movb" | "mov32"))
            {
                "write"
            } else if mnem == "lea" {
                "address"
            } else {
                "read"
            }
            .to_owned();
            xrefs.push(SdaXref {
                insn_address: insn.address,
                base_register: base_reg,
                offset: off,
                target_va,
                normalized_va,
                access_kind,
            });
        }
    }

    SdaReport { bases, xrefs }
}

pub(super) fn read_u16_endian(bytes: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(raw),
        Endian::Big => u16::from_be_bytes(raw),
    })
}

pub(super) fn read_u32_endian(bytes: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

pub(super) struct CodePtrValidator<'a> {
    analysis: &'a Analysis,
    dec: Option<Decoder>,
    cache: BTreeMap<u64, Option<u64>>,
}

impl<'a> CodePtrValidator<'a> {
    pub(super) fn new(analysis: &'a Analysis) -> Self {
        Self {
            analysis,
            dec: Decoder::for_layout(&analysis.layout, analysis.layout.architecture).ok(),
            cache: BTreeMap::new(),
        }
    }

    pub(super) fn check(&mut self, raw_ptr: u64) -> Option<u64> {
        if let Some(&res) = self.cache.get(&raw_ptr) {
            return res;
        }
        let res = check_code_ptr_inner(self.analysis, self.dec.as_mut(), raw_ptr);
        if self.cache.len() < 8192 {
            self.cache.insert(raw_ptr, res);
        }
        res
    }
}

fn check_code_ptr_inner(
    analysis: &Analysis,
    dec: Option<&mut Decoder>,
    raw_ptr: u64,
) -> Option<u64> {
    if raw_ptr == 0 || raw_ptr == 0xFFFF_FFFF {
        return None;
    }
    let stripped = if matches!(
        analysis.layout.architecture,
        Architecture::Thumb | Architecture::Arm
    ) && (raw_ptr & 1) == 1
        && (analysis.layout.architecture == Architecture::Thumb
            || analysis.layout.architecture_at(raw_ptr & !1) == Architecture::Thumb)
    {
        raw_ptr & !1
    } else {
        raw_ptr
    };
    let cand = normalize_ecu_va(analysis, stripped);
    let sec = analysis.layout.section(cand)?;
    if !sec.executable {
        return None;
    }
    let (min_align, max_encoding) = match analysis.layout.architecture {
        Architecture::TriCore | Architecture::PowerPcVle | Architecture::Thumb => (2, 4),
        Architecture::Hcs12 | Architecture::Rx => (1, 8),
        Architecture::C166 | Architecture::Rh850 => (2, 6),
        Architecture::TiC28x => (1, 4),
        Architecture::Rl78 => (1, 5),
        _ => (4, 4),
    };
    if !cand.is_multiple_of(min_align) {
        return None;
    }
    let canon = canonical_tricore_va(analysis, cand);
    if analysis.function(canon).is_some() || analysis.function(cand).is_some() {
        return Some(canon);
    }
    let bytes = analysis.bytes_at(cand, max_encoding);
    if bytes.len() < min_align as usize || bytes.iter().all(|&b| b == 0x00 || b == 0xFF) {
        return None;
    }
    let dec = dec?;
    let insn = dec.decode_one(bytes, cand)?;
    (insn.mnemonic != ".byte" && insn.size > 0).then_some(canon)
}

fn uds_sid_label(sid: u8) -> Option<&'static str> {
    Some(match sid {
        0x10 => "DiagnosticSessionControl",
        0x11 => "ECUReset",
        0x14 => "ClearDiagnosticInformation",
        0x19 => "ReadDTCInformation",
        0x22 => "ReadDataByIdentifier",
        0x23 => "ReadMemoryByAddress",
        0x24 => "ReadScalingDataByIdentifier",
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x29 => "Authentication",
        0x2A => "ReadDataByPeriodicIdentifier",
        0x2C => "DynamicallyDefineDataIdentifier",
        0x2E => "WriteDataByIdentifier",
        0x2F => "InputOutputControlByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x38 => "RequestFileTransfer",
        0x3D => "WriteMemoryByAddress",
        0x3E => "TesterPresent",
        0x83 => "AccessTimingParameter",
        0x84 => "SecuredDataTransmission",
        0x85 => "ControlDTCSetting",
        0x86 => "ResponseOnEvent",
        0x87 => "LinkControl",
        _ => return None,
    })
}

/// Recover AUTOSAR Classic `Dcm` (SID/DID/RID dispatch tables), `CanIf` Rx/Tx CAN-ID routing tables,
/// and UDS `0x27` SecurityAccess handler candidates directly from stripped ECU firmware.
pub fn recover_autosar_tables(analysis: &Analysis, sda: Option<&SdaReport>) -> AutosarReport {
    let endian = analysis.layout.endian;
    let mut report = AutosarReport::default();
    let mut claimed_tables: Vec<(u64, u64)> = Vec::new();
    let mut ptr_val = CodePtrValidator::new(analysis);

    for sec in &analysis.layout.sections {
        if sec.group.contains("Mirror") {
            continue;
        }
        let sec_bytes = analysis.bytes_at(sec.address, sec.backed_size().min(4 * 1024 * 1024));
        if sec_bytes.len() < 8 {
            continue;
        }

        // 1. Dcm SID dispatch tables (strides 8, 12, 16)
        let mut off = 0usize;
        while off + 8 <= sec_bytes.len() {
            if off + 16 <= sec_bytes.len() {
                let slice16 = &sec_bytes[off..off + 16];
                if slice16.iter().all(|&b| b == 0x00) || slice16.iter().all(|&b| b == 0xFF) {
                    off += 16;
                    continue;
                }
            }
            let table_va = sec.address + off as u64;
            if claimed_tables
                .iter()
                .any(|&(s, e)| table_va >= s && table_va < e)
            {
                off += 4;
                continue;
            }
            let mut matched_sids = false;
            for stride in [8usize, 12, 16, 24] {
                let mut entries = Vec::new();
                let mut seen = BTreeSet::new();
                let mut cur = off;
                while cur + stride <= sec_bytes.len() {
                    let sid = sec_bytes[cur];
                    if uds_sid_label(sid).is_none() || !seen.insert(sid) {
                        break;
                    }
                    let (sess, sec_mask, ptr_off) = if stride == 24 {
                        let min_len = sec_bytes[cur + 1];
                        let sess16 =
                            read_u16_endian(sec_bytes, cur + 2, endian).unwrap_or(u16::MAX);
                        let sec32 = read_u32_endian(sec_bytes, cur + 4, endian).unwrap_or(u32::MAX);
                        let sub_cnt =
                            read_u32_endian(sec_bytes, cur + 8, endian).unwrap_or(u32::MAX);
                        let flags =
                            read_u32_endian(sec_bytes, cur + 20, endian).unwrap_or(u32::MAX);
                        if min_len > 64
                            || sess16 == 0
                            || sess16 > 0xFF
                            || sec32 > 0xFF
                            || sub_cnt > 64
                            || flags > 0xFFFF
                        {
                            break;
                        }
                        (sess16 as u8, sec32 as u8, cur + 16)
                    } else {
                        let sess = sec_bytes[cur + 1];
                        let sec_mask = sec_bytes[cur + 2];
                        if sess == 0 || sess > 0x3F || sec_mask > 0x3F {
                            break;
                        }
                        let po = if stride == 16 {
                            let min_len =
                                read_u32_endian(sec_bytes, cur + 4, endian).unwrap_or(u32::MAX);
                            let resv =
                                read_u32_endian(sec_bytes, cur + 8, endian).unwrap_or(u32::MAX);
                            if min_len > 4096 || resv != 0 {
                                break;
                            }
                            cur + 12
                        } else {
                            cur + 4
                        };
                        (sess, sec_mask, po)
                    };
                    let ptr_raw =
                        u64::from(read_u32_endian(sec_bytes, ptr_off, endian).unwrap_or(0));
                    let Some(handler_va) = ptr_val.check(ptr_raw) else {
                        break;
                    };
                    if analysis.functions.len() >= 256
                        && analysis
                            .function(handler_va)
                            .is_none_or(|f| f.start != handler_va)
                    {
                        break;
                    }
                    entries.push(DcmSidEntry {
                        table_va,
                        sid,
                        service_name: uds_sid_label(sid).unwrap().into(),
                        session_mask: sess,
                        sec_mask,
                        handler_va,
                        arxml_name: None,
                    });
                    cur += stride;
                }
                let exec_tbl_uds_ok = !sec.executable
                    || analysis.functions.len() < 256
                    || entries.iter().any(|e| {
                        analysis.function(e.handler_va).is_some_and(|hf| {
                            let r = analysis.instruction_range(hf.start, hf.end);
                            analysis.instructions[r].iter().any(|insn| {
                                let bm = insn
                                    .mnemonic
                                    .split('.')
                                    .next()
                                    .unwrap_or(insn.mnemonic.as_str());
                                matches!(bm, "mov" | "movs" | "movw" | "strb" | "stb" | "orr")
                                    && insn
                                        .operands
                                        .split([',', ' ', '#'])
                                        .filter_map(parse_imm)
                                        .any(|v| {
                                            matches!(
                                                v,
                                                0x11..=0x13
                                                    | 0x22
                                                    | 0x31
                                                    | 0x33
                                                    | 0x35..=0x37
                                                    | 0x7F
                                            ) || v == i64::from(e.sid.wrapping_add(0x40))
                                        })
                            })
                        })
                    });
                let two_row_sec_ok = entries.len() == 2
                    && (!sec.executable || exec_tbl_uds_ok)
                    && entries
                        .iter()
                        .any(|e| matches!(e.sid, 0x27 | 0x29 | 0x34 | 0x31))
                    && entries
                        .iter()
                        .all(|e| e.session_mask <= 0x1F && e.sec_mask <= 0x1F);
                let single_row_sec_ok = entries.len() == 1
                    && matches!(entries[0].sid, 0x27 | 0x29)
                    && entries[0].session_mask <= 0x1F
                    && entries[0].sec_mask <= 0x1F
                    && sec_bytes[off + 3] == 0
                    && (stride != 12 || read_u32_endian(sec_bytes, off + 8, endian) == Some(0))
                    && analysis.function(entries[0].handler_va).is_some_and(|tf| {
                        let r = analysis.instruction_range(tf.start, tf.end);
                        analysis.instructions[r].iter().any(|insn| {
                            insn.operands
                                .split([',', ' ', '#'])
                                .filter_map(parse_imm)
                                .any(|v| matches!(v, 0x35..=0x37))
                        })
                    });
                if (entries.len() >= 3 && exec_tbl_uds_ok) || two_row_sec_ok || single_row_sec_ok {
                    let end_va = table_va + (entries.len() * stride) as u64;
                    claimed_tables.push((table_va, end_va));
                    report.dcm_sids.extend(entries);
                    off += (end_va - table_va) as usize;
                    matched_sids = true;
                    break;
                }
            }
            if matched_sids {
                continue;
            }

            if off + 24 > sec_bytes.len() {
                off += 4;
                continue;
            }

            // 2. Dcm DID tables: { did: u16, len: u16, read_fn: u32, [write_fn: u32] }
            let mut matched_dids = false;
            for stride in [12usize, 8] {
                let mut entries = Vec::new();
                let mut prev_did: Option<u16> = None;
                let mut has_anchor = false;
                let mut cur = off;
                while cur + stride <= sec_bytes.len() {
                    let did = read_u16_endian(sec_bytes, cur, endian).unwrap_or(0);
                    let data_len = read_u16_endian(sec_bytes, cur + 2, endian).unwrap_or(0);
                    if did == 0 || data_len == 0 || data_len > 4096 {
                        break;
                    }
                    if let Some(p) = prev_did
                        && did <= p
                    {
                        break;
                    }
                    let read_raw =
                        u64::from(read_u32_endian(sec_bytes, cur + 4, endian).unwrap_or(0));
                    let Some(read_fn) = ptr_val.check(read_raw) else {
                        break;
                    };
                    let write_fn = if stride >= 12 {
                        let w_raw =
                            u64::from(read_u32_endian(sec_bytes, cur + 8, endian).unwrap_or(0));
                        if w_raw == 0 {
                            None
                        } else {
                            ptr_val.check(w_raw)
                        }
                    } else {
                        None
                    };
                    if (0xF180..=0xF19F).contains(&did) {
                        has_anchor = true;
                    }
                    prev_did = Some(did);
                    entries.push(DcmDidEntry {
                        table_va,
                        did,
                        data_len,
                        read_fn,
                        write_fn,
                        arxml_name: None,
                    });
                    cur += stride;
                }
                let looks_like_lin_schedule = stride == 8
                    && !has_anchor
                    && entries.iter().all(|e| {
                        (e.did >> 8) <= 8
                            && matches!(
                                e.data_len,
                                10 | 20 | 25 | 50 | 100 | 200 | 250 | 500 | 1000
                            )
                    });
                if !looks_like_lin_schedule
                    && ((has_anchor && entries.len() >= 2) || entries.len() >= 4)
                {
                    let end_va = table_va + (entries.len() * stride) as u64;
                    claimed_tables.push((table_va, end_va));
                    report.dcm_dids.extend(entries);
                    off += (end_va - table_va) as usize;
                    matched_dids = true;
                    break;
                }
            }
            if matched_dids {
                continue;
            }

            // 3. Dcm RID tables: { rid: u16, flags: u16, start_fn: u32, [stop_fn: u32] }
            let mut matched_rids = false;
            for stride in [12usize, 8] {
                let mut entries = Vec::new();
                let mut prev_rid: Option<u16> = None;
                let mut has_known_rid = false;
                let mut cur = off;
                while cur + stride <= sec_bytes.len() {
                    let rid = read_u16_endian(sec_bytes, cur, endian).unwrap_or(0);
                    if rid == 0 || (prev_rid.is_some_and(|p| rid <= p)) {
                        break;
                    }
                    let start_raw =
                        u64::from(read_u32_endian(sec_bytes, cur + 4, endian).unwrap_or(0));
                    let Some(start_fn) = ptr_val.check(start_raw) else {
                        break;
                    };
                    let stop_fn = if stride >= 12 {
                        let s_raw =
                            u64::from(read_u32_endian(sec_bytes, cur + 8, endian).unwrap_or(0));
                        if s_raw == 0 {
                            None
                        } else {
                            ptr_val.check(s_raw)
                        }
                    } else {
                        None
                    };
                    if matches!(rid, 0x0202 | 0x0203 | 0xFF00 | 0xFF01 | 0xFF02) {
                        has_known_rid = true;
                    }
                    prev_rid = Some(rid);
                    entries.push(DcmRidEntry {
                        table_va,
                        rid,
                        start_fn,
                        stop_fn,
                    });
                    cur += stride;
                }
                let high_rid_majority =
                    entries.iter().filter(|e| e.rid >= 0x0100).count() * 2 >= entries.len();
                if (has_known_rid && entries.len() >= 2)
                    || (entries.len() >= 4 && high_rid_majority)
                {
                    let end_va = table_va + (entries.len() * stride) as u64;
                    claimed_tables.push((table_va, end_va));
                    report.dcm_rids.extend(entries);
                    off += (end_va - table_va) as usize;
                    matched_rids = true;
                    break;
                }
            }
            if matched_rids {
                continue;
            }

            // 4. CanIf routing tables: { can_id: u32, pdu_id: u16, dlc/flags: u16, rx_handler: u32 }
            for stride in [12usize, 8] {
                let mut entries = Vec::new();
                let mut prev_id: Option<u32> = None;
                let mut nonzero_dlc_count = 0usize;
                let mut cur = off;
                while cur + stride <= sec_bytes.len() {
                    let can_id = read_u32_endian(sec_bytes, cur, endian).unwrap_or(0);
                    if can_id == 0 || can_id > 0x7FF || prev_id.is_some_and(|p| can_id <= p) {
                        break;
                    }
                    let (pdu_id, ptr_off) = if stride >= 12 {
                        let dlc = read_u16_endian(sec_bytes, cur + 6, endian).unwrap_or(u16::MAX);
                        if dlc > 64 {
                            break;
                        }
                        if dlc > 0 {
                            nonzero_dlc_count += 1;
                        }
                        (
                            read_u16_endian(sec_bytes, cur + 4, endian).unwrap_or(0),
                            cur + 8,
                        )
                    } else {
                        (entries.len() as u16, cur + 4)
                    };
                    let ptr_raw =
                        u64::from(read_u32_endian(sec_bytes, ptr_off, endian).unwrap_or(0));
                    let Some(rx_handler_va) = ptr_val.check(ptr_raw) else {
                        break;
                    };
                    prev_id = Some(can_id);
                    entries.push(CanIfEntry {
                        table_va,
                        can_id,
                        pdu_id,
                        rx_handler_va,
                        arxml_name: None,
                    });
                    cur += stride;
                }
                let has_real_can_id = entries.iter().all(|e| e.can_id >= 0x10)
                    && (entries.iter().any(|e| e.can_id >= 0x80) || nonzero_dlc_count > 0);
                if entries.len() >= 3 && has_real_can_id {
                    let end_va = table_va + (entries.len() * stride) as u64;
                    claimed_tables.push((table_va, end_va));
                    report.canif_routes.extend(entries);
                    off += (end_va - table_va) as usize;
                    break;
                }
            }

            off += 4;
        }
    }

    // 5. SecurityAccess 0x27/0x29 handler & switch-dispatcher candidates
    let mut sec27 = BTreeSet::new();
    for entry in &report.dcm_sids {
        if matches!(entry.sid, 0x27 | 0x29) {
            sec27.insert(entry.handler_va);
        }
    }
    let fn_has_nrc_or_subfn = |fn_va: u64| -> (bool, bool, bool) {
        let Some(tf) = analysis.function(fn_va) else {
            return (false, false, false);
        };
        let range = analysis.instruction_range(tf.start, tf.end);
        let insns = &analysis.instructions[range];
        let mut saw_nrc = false;
        let mut saw_subfn = false;
        let mut saw_zero_cmp_xor = false;
        for insn in insns {
            let mnem = insn.mnemonic.as_str();
            if mnem.starts_with("eor") || mnem.starts_with("xor") {
                saw_zero_cmp_xor = true;
            }
            for tok in insn.operands.split([',', ' ', '#']) {
                if let Some(v) = parse_imm(tok) {
                    if v == 0x35 || v == 0x36 || v == 0x37 {
                        saw_nrc = true;
                    }
                    if v == 1 || v == 2 {
                        saw_subfn = true;
                    }
                }
            }
        }
        (saw_nrc, saw_subfn, saw_zero_cmp_xor)
    };
    let resolve_callee = |target: u64| -> Option<u64> {
        let canon = if matches!(
            analysis.layout.architecture,
            Architecture::Arm | Architecture::Thumb
        ) {
            target & !1
        } else {
            canonical_tricore_va(analysis, target)
        };
        analysis.function(canon).map(|f| f.start)
    };

    let mut switch_sids: Vec<DcmSidEntry> = Vec::new();
    let existing_sids: BTreeSet<u8> = report.dcm_sids.iter().map(|d| d.sid).collect();
    let mut resp_write_imms: BTreeSet<i64> = BTreeSet::new();
    let mut non_uds_cmp_imms: BTreeSet<i64> = BTreeSet::new();
    for f in &analysis.functions {
        let range = analysis.instruction_range(f.start, f.end);
        let insns = &analysis.instructions[range];
        let mut saw_nrc35 = false;
        let mut saw_27_or_67 = false;
        let mut saw_subfn = false;
        let mut saw_cmp_or_xor = false;
        resp_write_imms.clear();
        non_uds_cmp_imms.clear();

        // Detect switch/if-else UDS SID dispatchers (mapping >= 2 valid UDS SIDs to callees)
        let mut active_sid: Option<(String, u8, u64)> = None;
        let mut active_sid_age = 0usize;
        let mut fn_switch_cases: Vec<(String, u8, u64, u64)> = Vec::new();
        let mut cond_target_sid: BTreeMap<u64, (String, u8, u64)> = BTreeMap::new();

        for insn in insns {
            let mnem = insn.mnemonic.as_str();
            let base_mnem = mnem.split('.').next().unwrap_or(mnem);
            if mnem.starts_with("eor")
                || mnem.starts_with("xor")
                || matches!(mnem, "cmp" | "cmn" | "subs" | "sub" | "tst")
            {
                saw_cmp_or_xor = true;
            }
            if let Some(csid) = cond_target_sid.get(&insn.address).cloned() {
                active_sid = Some(csid);
                active_sid_age = 0;
            } else if active_sid.is_some() {
                active_sid_age += 1;
                if active_sid_age > 6 {
                    active_sid = None;
                }
            }

            let is_cmp_like = matches!(
                base_mnem,
                "cmp" | "cmn" | "subs" | "sub" | "e_cmpi" | "cmpwi" | "cmplwi" | "eq" | "ne"
            );
            let first_op = insn.operands.split(',').next().map(str::trim).unwrap_or("");
            let is_sp_or_pc = matches!(first_op, "sp" | "r13" | "pc" | "r15" | "a10" | "r1");
            let is_resp_write_insn = !is_sp_or_pc
                && matches!(base_mnem, "mov" | "movs" | "movw" | "strb" | "stb" | "orr");
            let cmp_reg = if is_cmp_like && !is_sp_or_pc && !first_op.is_empty() {
                Some(first_op.to_owned())
            } else {
                None
            };
            for tok in insn.operands.split([',', ' ', '#']) {
                if let Some(v) = parse_imm(tok) {
                    if is_resp_write_insn && (0..=0xFF).contains(&v) {
                        resp_write_imms.insert(v);
                    }
                    if v == 0x35 || v == 0x36 || v == 0x37 {
                        saw_nrc35 = true;
                    }
                    if v == 0x27 || v == 0x67 {
                        saw_27_or_67 = true;
                    }
                    if v == 1 || v == 2 {
                        saw_subfn = true;
                    }
                    if let Some(creg) = cmp_reg.as_ref()
                        && (0x04..=0x8F).contains(&v)
                    {
                        let v_u8 = v as u8;
                        if (0x10..=0x87).contains(&v) && uds_sid_label(v_u8).is_some() {
                            active_sid = Some((creg.clone(), v_u8, insn.address));
                            active_sid_age = 0;
                        } else if v != 0x7F
                            && !(v >= 0x50 && uds_sid_label(v_u8.wrapping_sub(0x40)).is_some())
                        {
                            non_uds_cmp_imms.insert(v);
                        }
                    }
                }
            }

            if insn.flow == zeus_arch::decode::Flow::Conditional
                && let Some((ref creg, sid_u8, sid_va)) = active_sid
                && let Some(tgt) = insn.target
            {
                if tgt >= f.start && tgt < f.end {
                    cond_target_sid.insert(tgt, (creg.clone(), sid_u8, sid_va));
                } else if let Some(callee) = resolve_callee(tgt)
                    && callee != f.start
                {
                    fn_switch_cases.push((creg.clone(), sid_u8, callee, sid_va));
                }
            } else if matches!(
                insn.flow,
                zeus_arch::decode::Flow::Call | zeus_arch::decode::Flow::Jump
            ) && let Some((ref creg, sid_u8, sid_va)) = active_sid
                && let Some(tgt) = insn.target
                && let Some(callee) = resolve_callee(tgt)
                && callee != f.start
            {
                fn_switch_cases.push((creg.clone(), sid_u8, callee, sid_va));
                active_sid = None;
            }
        }

        // Also inspect Thumb-2 TBB/TBH jump-table UDS switch dispatchers (`sub reg, base_sid; cmp reg, span; b.hi default; tbb/tbh`)
        let mut from_jump_table = false;
        for (j_idx, j_insn) in insns.iter().enumerate() {
            if !matches!(j_insn.mnemonic.as_str(), "tbb" | "tbh") {
                continue;
            }
            let width = if j_insn.mnemonic == "tbb" {
                1usize
            } else {
                2usize
            };
            let mut base_sid: Option<u8> = None;
            let mut span: Option<usize> = None;
            let mut default_tgt: Option<u64> = None;
            for p in &insns[j_idx.saturating_sub(5)..j_idx] {
                let pm = p.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
                if matches!(pm, "sub" | "subs")
                    && let Some(imm) = p.operands.split(',').next_back().and_then(parse_imm)
                    && (0x10..=0x3E).contains(&imm)
                {
                    base_sid = Some(imm as u8);
                } else if pm == "cmp"
                    && let Some(imm) = p.operands.split(',').next_back().and_then(parse_imm)
                    && (1..=0x80).contains(&imm)
                {
                    span = Some(imm as usize + 1);
                } else if p.flow == Flow::Conditional && p.target.is_some() {
                    default_tgt = p.target;
                }
            }
            if let (Some(base), Some(count)) = (base_sid, span) {
                let data_start = j_insn.address + 4;
                let tbl = analysis.bytes_at(data_start, count * width);
                if tbl.len() == count * width {
                    for idx in 0..count {
                        let Some(sid_u8) = base.checked_add(idx as u8) else {
                            break;
                        };
                        if uds_sid_label(sid_u8).is_none() {
                            continue;
                        }
                        let off_words = if width == 1 {
                            u64::from(tbl[idx])
                        } else {
                            u64::from(u16::from_le_bytes([tbl[idx * 2], tbl[idx * 2 + 1]]))
                        };
                        let case_va = data_start + off_words * 2;
                        if Some(case_va) == default_tgt {
                            continue;
                        }
                        // Trace from case_va (or fallthrough into function) to first Call or tail-Jump
                        if let Some(pos) = insns.iter().position(|r| r.address == case_va) {
                            for step in insns[pos..].iter().take(6) {
                                if matches!(step.flow, Flow::Call | Flow::Jump)
                                    && let Some(tgt) = step.target
                                    && let Some(callee) = resolve_callee(tgt)
                                    && callee != f.start
                                {
                                    fn_switch_cases.push((
                                        "tbb".to_owned(),
                                        sid_u8,
                                        callee,
                                        j_insn.address,
                                    ));
                                    from_jump_table = true;
                                    break;
                                }
                            }
                        }
                    }
                }
            }
        }

        if saw_nrc35
            && (saw_27_or_67 || (report.dcm_sids.is_empty() && saw_subfn && saw_cmp_or_xor))
        {
            sec27.insert(f.start);
        }

        // Group switch cases by compared register so unrelated compares in large C++ functions
        // cannot merge into spurious UDS SID clusters.
        let mut by_reg: BTreeMap<String, Vec<(u8, u64, u64)>> = BTreeMap::new();
        for (creg, sid, callee, site_va) in fn_switch_cases {
            by_reg.entry(creg).or_default().push((sid, callee, site_va));
        }
        let best_cases = by_reg
            .into_values()
            .max_by_key(|cases| {
                cases
                    .iter()
                    .map(|&(s, _, _)| s)
                    .collect::<BTreeSet<_>>()
                    .len()
            })
            .unwrap_or_default();

        let distinct_sids: BTreeSet<u8> = best_cases.iter().map(|&(s, _, _)| s).collect();
        let distinct_callees: BTreeSet<u64> = best_cases.iter().map(|&(_, c, _)| c).collect();
        if (distinct_sids.len() >= 2
            && distinct_callees.len() >= 2
            && non_uds_cmp_imms.len() <= distinct_sids.len())
            || (analysis.functions.len() < 256
                && best_cases
                    .iter()
                    .any(|&(s, c, _)| matches!(s, 0x27 | 0x29) && fn_has_nrc_or_subfn(c).0))
        {
            let mut pos_resp_hits = distinct_sids
                .iter()
                .filter(|&&s| resp_write_imms.contains(&i64::from(s.wrapping_add(0x40))))
                .count();
            if pos_resp_hits < 2 && non_uds_cmp_imms.len() <= distinct_sids.len() {
                for &(_, callee, _) in &best_cases {
                    if let Some(cf) = analysis.function(callee) {
                        let cr = analysis.instruction_range(cf.start, cf.end);
                        for ci in &analysis.instructions[cr] {
                            let cbase = ci
                                .mnemonic
                                .split('.')
                                .next()
                                .unwrap_or(ci.mnemonic.as_str());
                            let cfirst = ci.operands.split(',').next().map(str::trim).unwrap_or("");
                            if matches!(cfirst, "sp" | "r13" | "pc" | "r15" | "a10" | "r1")
                                || !matches!(
                                    cbase,
                                    "mov" | "movs" | "movw" | "strb" | "stb" | "orr"
                                )
                            {
                                continue;
                            }
                            for tok in ci.operands.split([',', ' ', '#']) {
                                if let Some(v) = parse_imm(tok)
                                    && (0x50..=0xFF).contains(&v)
                                {
                                    resp_write_imms.insert(v);
                                }
                            }
                        }
                    }
                }
                pos_resp_hits = distinct_sids
                    .iter()
                    .filter(|&&s| resp_write_imms.contains(&i64::from(s.wrapping_add(0x40))))
                    .count();
            }
            let saw_0x7f_resp = resp_write_imms.contains(&0x7F);
            let saw_nrc_pair = resp_write_imms.contains(&0x11)
                && [0x12i64, 0x13, 0x22, 0x31, 0x33, 0x35]
                    .iter()
                    .any(|n| resp_write_imms.contains(n));
            let saw_uds_str = analysis.strings.iter().any(|s| {
                if s.address < f.start || s.address >= f.end {
                    false
                } else {
                    let low = s.text.to_ascii_lowercase();
                    low.contains("dcm") || low.contains("uds") || low.contains("nrc")
                }
            });
            let saw_sec27_nrc = best_cases
                .iter()
                .any(|&(s, c, _)| matches!(s, 0x27 | 0x29) && fn_has_nrc_or_subfn(c).0);
            let strong_uds = (saw_0x7f_resp && (saw_nrc_pair || distinct_sids.len() >= 3))
                || pos_resp_hits >= 2
                || saw_uds_str
                || saw_sec27_nrc
                || (from_jump_table && saw_nrc_pair && distinct_sids.len() >= 3);
            if !strong_uds {
                continue;
            }
            for (sid_u8, callee, site_va) in best_cases {
                if matches!(sid_u8, 0x27 | 0x29) {
                    sec27.insert(callee);
                }
                if !existing_sids.contains(&sid_u8)
                    && !switch_sids
                        .iter()
                        .any(|d| d.sid == sid_u8 && d.handler_va == callee)
                    && let Some(name) = uds_sid_label(sid_u8)
                {
                    switch_sids.push(DcmSidEntry {
                        table_va: site_va,
                        sid: sid_u8,
                        service_name: name.into(),
                        session_mask: 0x03,
                        sec_mask: 0x00,
                        handler_va: callee,
                        arxml_name: None,
                    });
                }
            }
        }
    }
    report.dcm_sids.extend(switch_sids);
    report.security_27_candidates = sec27.into_iter().collect();
    bsw::scan_bsw(analysis, sda, &mut report, &claimed_tables);
    report
}

const AES_SBOX_PREFIX: [u8; 16] = [
    0x63, 0x7C, 0x77, 0x7B, 0xF2, 0x6B, 0x6F, 0xC5, 0x30, 0x01, 0x67, 0x2B, 0xFE, 0xD7, 0xAB, 0x76,
];
const AES_INV_SBOX_PREFIX: [u8; 16] = [
    0x52, 0x09, 0x6A, 0xD5, 0x30, 0x36, 0xA5, 0x38, 0xBF, 0x40, 0xA3, 0x9E, 0x81, 0xF3, 0xD7, 0xFB,
];
const SHA256_IV_BE: [u8; 16] = [
    0x6A, 0x09, 0xE6, 0x67, 0xBB, 0x67, 0xAE, 0x85, 0x3C, 0x6E, 0xF3, 0x72, 0xA5, 0x4F, 0xF5, 0x3A,
];
const SHA256_IV_LE: [u8; 16] = [
    0x67, 0xE6, 0x09, 0x6A, 0x85, 0xAE, 0x67, 0xBB, 0x72, 0xF3, 0x6E, 0x3C, 0x3A, 0xF5, 0x4F, 0xA5,
];
const SHA256_K_BE: [u8; 16] = [
    0x42, 0x8A, 0x2F, 0x98, 0x71, 0x37, 0x44, 0x91, 0xB5, 0xC0, 0xFB, 0xCF, 0xE9, 0xB5, 0xDB, 0xA5,
];
const SHA256_K_LE: [u8; 16] = [
    0x98, 0x2F, 0x8A, 0x42, 0x91, 0x44, 0x37, 0x71, 0xCF, 0xFB, 0xC0, 0xB5, 0xA5, 0xDB, 0xB5, 0xE9,
];

fn build_crc8_table(poly: u8) -> [u8; 256] {
    let mut tbl = [0u8; 256];
    for (idx, slot) in tbl.iter_mut().enumerate() {
        let mut c = idx as u8;
        for _ in 0..8 {
            c = if c & 0x80 != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            };
        }
        *slot = c;
    }
    tbl
}

fn build_crc32_le_prefix() -> [u8; 16] {
    let mut out = [0u8; 16];
    for idx in 0..4u32 {
        let mut c = idx;
        for _ in 0..8 {
            c = if c & 1 != 0 {
                (c >> 1) ^ 0xEDB8_8320
            } else {
                c >> 1
            };
        }
        out[idx as usize * 4..idx as usize * 4 + 4].copy_from_slice(&c.to_le_bytes());
    }
    out
}

/// Scan ECU firmware for crypto primitives (AES S-box, CRC-8/16/32 tables, SHA-256, RSA),
/// TriCore BMHD / UCB_DBG headers, HSM IPC mailbox MMIO, and SCU/WDT safety registers.
pub fn scan_ecu_security_markers(
    analysis: &Analysis,
    sda: Option<&SdaReport>,
) -> SecurityMarkersReport {
    let mut rep = SecurityMarkersReport::default();
    let crc8_j1850 = build_crc8_table(0x1D);
    let crc8_h2f = build_crc8_table(0x2F);
    let crc32_prefix = build_crc32_le_prefix();

    for sec in &analysis.layout.sections {
        if sec.group.contains("Mirror") {
            continue;
        }
        let sec_bytes = analysis.bytes_at(sec.address, sec.backed_size().min(4 * 1024 * 1024));
        if sec_bytes.len() < 16 {
            continue;
        }
        if analysis.layout.architecture == Architecture::TriCore {
            rep.bmhd.extend(parse_tricore_bmhd(sec_bytes, sec.address));
        }
        for pos in memchr::memmem::find_iter(sec_bytes, &AES_SBOX_PREFIX) {
            if pos + 256 <= sec_bytes.len() {
                rep.markers.push(SecurityMarker {
                    kind: "crypto_table".into(),
                    name: "AES_SBOX".into(),
                    address: sec.address + pos as u64,
                    detail: "256-byte AES forward substitution box (SecOC CMAC / UDS 0x27 AES)"
                        .into(),
                });
            }
        }
        for pos in memchr::memmem::find_iter(sec_bytes, &AES_INV_SBOX_PREFIX) {
            if pos + 256 <= sec_bytes.len() {
                rep.markers.push(SecurityMarker {
                    kind: "crypto_table".into(),
                    name: "AES_INV_SBOX".into(),
                    address: sec.address + pos as u64,
                    detail: "256-byte AES inverse substitution box".into(),
                });
            }
        }
        for (name, tbl) in [
            ("CRC8_SAE_J1850_TABLE", &crc8_j1850),
            ("CRC8_AUTOSAR_H2F_TABLE", &crc8_h2f),
        ] {
            for pos in memchr::memmem::find_iter(sec_bytes, &tbl[..16]) {
                if pos + 256 <= sec_bytes.len() && &sec_bytes[pos..pos + 256] == tbl {
                    rep.markers.push(SecurityMarker {
                        kind: "crc_table".into(),
                        name: name.into(),
                        address: sec.address + pos as u64,
                        detail: format!("Exact 256-byte {name} lookup table"),
                    });
                }
            }
        }
        for pos in memchr::memmem::find_iter(sec_bytes, &crc32_prefix) {
            if pos + 1024 <= sec_bytes.len() {
                rep.markers.push(SecurityMarker {
                    kind: "crc_table".into(),
                    name: "CRC32_IEEE_TABLE".into(),
                    address: sec.address + pos as u64,
                    detail: "1024-byte IEEE 802.3 CRC-32 (0xEDB88320) lookup table".into(),
                });
            }
        }
        for (pat, label) in [
            (&SHA256_IV_BE, "SHA256_IV"),
            (&SHA256_IV_LE, "SHA256_IV"),
            (&SHA256_K_BE, "SHA256_K"),
            (&SHA256_K_LE, "SHA256_K"),
        ] {
            for pos in memchr::memmem::find_iter(sec_bytes, pat) {
                rep.markers.push(SecurityMarker {
                    kind: "crypto_const".into(),
                    name: label.into(),
                    address: sec.address + pos as u64,
                    detail: if label == "SHA256_K" {
                        "SHA-256 round constants (K0..K3)".into()
                    } else {
                        "SHA-256 initial hash constants (H0..H3)".into()
                    },
                });
            }
        }
    }

    // Detect HSM IPC / SCU_WDT MMIO references via recovered SDA bases/xrefs or instruction immediates
    let mut seen_mmio = BTreeSet::new();
    if let Some(sda_rep) = sda {
        for xr in &sda_rep.xrefs {
            if (0xF004_0000..=0xF004_0FFF).contains(&xr.target_va)
                && seen_mmio.insert((xr.insn_address, "HSM_IPC"))
            {
                rep.markers.push(SecurityMarker {
                    kind: "hsm_ipc".into(),
                    name: "AURIX_HSM_BRIDGE_MMIO".into(),
                    address: xr.insn_address,
                    detail: format!("HSM mailbox MMIO access @ 0x{:08X}", xr.target_va),
                });
            } else if (0xF003_6000..=0xF003_63FF).contains(&xr.target_va)
                && seen_mmio.insert((xr.insn_address, "SCU_WDT"))
            {
                rep.markers.push(SecurityMarker {
                    kind: "safety_wdt".into(),
                    name: "AURIX_SCU_WDT_MMIO".into(),
                    address: xr.insn_address,
                    detail: format!("SCU / Watchdog / ENDINIT register @ 0x{:08X}", xr.target_va),
                });
            }
        }
    }
    for insn in &analysis.instructions {
        if insn.mnemonic == "movh.a" || insn.mnemonic == "movh" || insn.mnemonic == "lis" {
            for tok in insn.operands.split([',', ' ', '#']) {
                if let Some(imm) = parse_imm(tok) {
                    if imm == 0xF004 && seen_mmio.insert((insn.address, "HSM_IPC")) {
                        rep.markers.push(SecurityMarker {
                            kind: "hsm_ipc".into(),
                            name: "AURIX_HSM_BRIDGE_MMIO".into(),
                            address: insn.address,
                            detail: "HSM IPC bridge high-page load (0xF004_0000)".into(),
                        });
                    } else if imm == 0xF003 && seen_mmio.insert((insn.address, "SCU_WDT")) {
                        rep.markers.push(SecurityMarker {
                            kind: "safety_wdt".into(),
                            name: "AURIX_SCU_WDT_MMIO".into(),
                            address: insn.address,
                            detail: "AURIX SCU / Watchdog high-page load (0xF003_0000)".into(),
                        });
                    }
                }
            }
        }
    }

    rep
}

fn arm_reg_index(op: &str) -> Option<usize> {
    match op.trim().to_ascii_lowercase().as_str() {
        "sb" => Some(9),
        "sl" => Some(10),
        "fp" => Some(11),
        "ip" => Some(12),
        "sp" => Some(13),
        "lr" => Some(14),
        "pc" => Some(15),
        s => s
            .strip_prefix('r')?
            .parse::<usize>()
            .ok()
            .filter(|&n| n < 16),
    }
}

fn decode_drsr_size(drsr: u32) -> u64 {
    let rsize = (drsr >> 1) & 0x1F;
    if (4..31).contains(&rsize) {
        1u64 << (rsize + 1)
    } else if rsize == 31 {
        1u64 << 32
    } else {
        0
    }
}

fn try_recover_looped_mpu_table(
    analysis: &Analysis,
    payload: &[u8],
    loop_rows: &[zeus_arch::decode::Instruction],
    entry_regs: &[Option<u32>; 16],
    regions: &mut BTreeMap<u32, CortexRMpuRegion>,
) {
    let mut rgnr_reg = None;
    let mut bar_reg = None;
    let mut sr_reg = None;
    let mut acr_reg = None;
    for row in loop_rows {
        let ops: Vec<&str> = row.operands.split(',').map(str::trim).collect();
        if row.mnemonic == "mcr"
            && ops.len() >= 6
            && ops[0] == "p15"
            && parse_imm(ops[1]) == Some(0)
            && ops[3] == "c6"
            && let Some(rt) = arm_reg_index(ops[2])
        {
            match (ops[4], parse_imm(ops[5]).unwrap_or(-1)) {
                ("c2", 0) => rgnr_reg = Some((rt, row.address)),
                ("c1", 0) => bar_reg = Some(rt),
                ("c1", 2) => sr_reg = Some(rt),
                ("c1", 4) => acr_reg = Some(rt),
                _ => {}
            }
        }
    }
    let (Some((rgnr, insn_addr)), Some(bar), Some(sr)) = (rgnr_reg, bar_reg, sr_reg) else {
        return;
    };

    // Trace register aliases (`mov rd, rn`) and loop bound (`cmp rgnr, #N`).
    let mut local_const: [Option<u32>; 16] = *entry_regs;
    let mut count: Option<u32> = None;
    let mut base_candidates: Vec<u32> = Vec::new();
    let mut stride_bytes: Option<u64> = None;

    for row in loop_rows {
        let ops: Vec<&str> = row.operands.split(',').map(str::trim).collect();
        match (row.mnemonic.as_str(), ops.as_slice()) {
            ("mov" | "movs", [dst, src]) => {
                if let Some(d) = arm_reg_index(dst) {
                    local_const[d] = parse_imm(src)
                        .map(|v| v as u32)
                        .or_else(|| arm_reg_index(src).and_then(|s| local_const[s]));
                }
            }
            ("cmp", [lhs, rhs])
                if arm_reg_index(lhs) == Some(rgnr)
                    && parse_imm(rhs).is_some_and(|n| (1..=16).contains(&n)) =>
            {
                count = parse_imm(rhs).map(|n| n as u32);
            }
            ("ldr", [dst, rest @ ..]) => {
                let d = arm_reg_index(dst);
                let mem_joined = rest.join(",");
                let inner = mem_joined
                    .trim()
                    .trim_end_matches('!')
                    .trim_start_matches('[')
                    .trim_end_matches(']');
                let mem_parts: Vec<&str> = inner.split(',').map(str::trim).collect();
                if let Some(base) = mem_parts.first().and_then(|b| arm_reg_index(b))
                    && let Some(ptr) = local_const[base]
                    && d.is_some_and(|r| r == bar || r == sr || acr_reg == Some(r))
                {
                    if !base_candidates.contains(&ptr) {
                        base_candidates.push(ptr);
                    }
                    if let Some(shift_tok) = mem_parts.get(2)
                        && shift_tok.eq_ignore_ascii_case("lsl #3")
                    {
                        stride_bytes = Some(8);
                    } else if let Some(off_tok) = mem_parts.get(1)
                        && let Some(off) = parse_imm(off_tok)
                        && (off == 4 || off == 8)
                    {
                        let min_stride = if acr_reg.is_some() { 12 } else { 8 };
                        stride_bytes = Some(min_stride.max(u64::from(off as u32 + 4)));
                    }
                }
                if let Some(d) = d
                    && let Some(pool) = row.data_target
                    && let Some(val) =
                        crate::analysis::arm_image_word(&analysis.layout, payload, pool)
                {
                    local_const[d] = Some(val);
                }
            }
            _ => {}
        }
    }

    let n = count.unwrap_or(4).min(16);
    let stride = stride_bytes.unwrap_or(if acr_reg.is_some() { 12 } else { 8 });
    let Some(table_va) = base_candidates.into_iter().find(|&va| {
        (0..n).all(|i| {
            let entry_va = u64::from(va) + u64::from(i) * stride;
            let Some(bar_val) =
                crate::analysis::arm_image_word(&analysis.layout, payload, entry_va)
            else {
                return false;
            };
            let Some(sr_val) =
                crate::analysis::arm_image_word(&analysis.layout, payload, entry_va + 4)
            else {
                return false;
            };
            (bar_val & 0x1F) == 0 && (4..=31).contains(&((sr_val >> 1) & 0x1F))
        })
    }) else {
        return;
    };

    let start_idx = local_const[rgnr].filter(|&v| v < 16).unwrap_or(0);
    for i in 0..n {
        let idx = (start_idx + i) & 0xF;
        let entry_va = u64::from(table_va) + u64::from(i) * stride;
        let Some(rbar) = crate::analysis::arm_image_word(&analysis.layout, payload, entry_va)
        else {
            break;
        };
        let Some(rsr) = crate::analysis::arm_image_word(&analysis.layout, payload, entry_va + 4)
        else {
            break;
        };
        let dracr = if stride >= 12 {
            crate::analysis::arm_image_word(&analysis.layout, payload, entry_va + 8).unwrap_or(0)
        } else {
            0
        };
        regions.insert(
            idx,
            CortexRMpuRegion {
                region_index: idx,
                base_address: u64::from(rbar & !0x1F),
                size_bytes: decode_drsr_size(rsr),
                enabled: (rsr & 1) != 0,
                drsr: rsr,
                dracr,
                insn_address: insn_addr,
            },
        );
    }
}

/// Recover ARM Cortex-R5/R52 CP15 MPU region programming (`RGNR`, `DRBAR`, `DRSR`, `DRACR`).
pub fn recover_cortex_r_mpu_regions(analysis: &Analysis) -> Vec<CortexRMpuRegion> {
    if !matches!(
        analysis.layout.architecture,
        Architecture::Arm | Architecture::Thumb
    ) || !analysis
        .instructions
        .iter()
        .any(|r| r.mnemonic.eq_ignore_ascii_case("mcr"))
    {
        return Vec::new();
    }
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    let mut regions: BTreeMap<u32, CortexRMpuRegion> = BTreeMap::new();
    let mut current_region: Option<u32> = None;
    let mut regs: [Option<u32>; 16] = [None; 16];
    let mut next_addr: Option<u64> = None;
    let mut recent_regs: std::collections::VecDeque<(u64, [Option<u32>; 16])> =
        std::collections::VecDeque::with_capacity(64);

    for (inst_idx, row) in analysis.instructions.iter().enumerate() {
        if Some(row.address) != next_addr {
            regs = [None; 16];
        }
        if recent_regs.len() == 64 {
            recent_regs.pop_front();
        }
        recent_regs.push_back((row.address, regs));
        next_addr = (row.flow == Flow::Linear).then_some(row.address + u64::from(row.size));
        if row.flow == Flow::Conditional
            && let Some(target) = row.target.filter(|&t| t < row.address)
            && let Ok(start_idx) = analysis
                .instructions
                .binary_search_by_key(&target, |r| r.address)
            && inst_idx > start_idx
            && inst_idx - start_idx <= 48
        {
            let pre_regs = recent_regs
                .iter()
                .find(|(va, _)| *va == target)
                .map_or([None; 16], |(_, r)| *r);
            try_recover_looped_mpu_table(
                analysis,
                payload,
                &analysis.instructions[start_idx..=inst_idx],
                &pre_regs,
                &mut regions,
            );
            continue;
        }
        let ops: Vec<&str> = row.operands.split(',').map(str::trim).collect();
        if row.mnemonic == "mcr"
            && ops.len() >= 6
            && ops[0] == "p15"
            && parse_imm(ops[1]) == Some(0)
            && ops[3] == "c6"
        {
            let Some(val) = arm_reg_index(ops[2]).and_then(|idx| regs[idx]) else {
                continue;
            };
            let crm = ops[4];
            let opc2 = parse_imm(ops[5]).unwrap_or(-1);
            match (crm, opc2) {
                ("c2", 0) => {
                    // RGNR: MPU Region Number Register
                    current_region = Some(val & 0xF);
                }
                ("c1", 0) => {
                    // DRBAR: Data Region Base Address Register
                    if let Some(idx) = current_region {
                        let entry = regions.entry(idx).or_insert(CortexRMpuRegion {
                            region_index: idx,
                            base_address: 0,
                            size_bytes: 0,
                            enabled: false,
                            drsr: 0,
                            dracr: 0,
                            insn_address: row.address,
                        });
                        entry.base_address = u64::from(val & !0x1F);
                        entry.insn_address = row.address;
                    }
                }
                ("c1", 2) => {
                    // DRSR: Data Region Size and Enable Register
                    if let Some(idx) = current_region {
                        let entry = regions.entry(idx).or_insert(CortexRMpuRegion {
                            region_index: idx,
                            base_address: 0,
                            size_bytes: 0,
                            enabled: false,
                            drsr: 0,
                            dracr: 0,
                            insn_address: row.address,
                        });
                        entry.drsr = val;
                        entry.enabled = (val & 1) != 0;
                        entry.size_bytes = decode_drsr_size(val);
                    }
                }
                ("c1", 4) => {
                    // DRACR: Data Region Access Control Register
                    if let Some(idx) = current_region {
                        let entry = regions.entry(idx).or_insert(CortexRMpuRegion {
                            region_index: idx,
                            base_address: 0,
                            size_bytes: 0,
                            enabled: false,
                            drsr: 0,
                            dracr: 0,
                            insn_address: row.address,
                        });
                        entry.dracr = val;
                    }
                }
                _ => {}
            }
            continue;
        }
        let Some(dst) = ops.first().and_then(|s| arm_reg_index(s)) else {
            regs = [None; 16];
            continue;
        };
        let val = |op: &str| {
            parse_imm(op)
                .map(|v| v as u32)
                .or_else(|| arm_reg_index(op).and_then(|idx| regs[idx]))
        };
        regs[dst] = match (row.mnemonic.as_str(), ops.as_slice()) {
            ("mov" | "movs", [_, src]) => val(src),
            ("movw", [_, src]) => parse_imm(src).map(|v| (v as u32) & 0xFFFF),
            ("movt", [_, src]) => regs[dst]
                .zip(parse_imm(src))
                .map(|(lo, hi)| (lo & 0xFFFF) | (((hi as u32) & 0xFFFF) << 16)),
            ("orr" | "orrs", [_, src, rhs]) => val(src).zip(val(rhs)).map(|(a, b)| a | b),
            ("add" | "adds", [_, src, rhs]) => {
                val(src).zip(val(rhs)).map(|(a, b)| a.wrapping_add(b))
            }
            ("ldr", [_, _]) => row
                .data_target
                .and_then(|pool| crate::analysis::arm_image_word(&analysis.layout, payload, pool)),
            _ => None,
        };
    }
    regions
        .into_values()
        .filter(|r| {
            !(r.base_address == 0 && r.size_bytes == 0 && !r.enabled && r.drsr == 0 && r.dracr == 0)
        })
        .collect()
}

pub fn run_ecu_triage(analysis: &Analysis, a2l: Option<&A2lDatabase>) -> EcuTriageReport {
    run_ecu_triage_with_helpers(analysis, a2l, &[])
}

pub fn run_ecu_triage_with_helpers(
    analysis: &Analysis,
    a2l: Option<&A2lDatabase>,
    helpers: &[u64],
) -> EcuTriageReport {
    let sda = recover_sda_and_xrefs(analysis);
    let calibration = discover_calibration_maps_with_helpers(analysis, Some(&sda), a2l, helpers);
    let autosar = recover_autosar_tables(analysis, Some(&sda));
    let security = scan_ecu_security_markers(analysis, Some(&sda));
    let mpu_regions = recover_cortex_r_mpu_regions(analysis);
    EcuTriageReport {
        architecture: analysis.layout.architecture.label().into(),
        format: analysis.layout.format.into(),
        section_count: analysis.layout.sections.len(),
        function_count: analysis.functions.len(),
        sda,
        calibration,
        autosar,
        security,
        mpu_regions,
    }
}

/// Cross-link an offline CAN/UDS capture + optional DBC/ARXML/ODX against static ECU firmware findings.
pub fn correlate_bus_to_firmware(
    triage: &EcuTriageReport,
    capture: &BusCapture,
    bus_db: Option<&BusDatabase>,
    diag_db: Option<&DiagDatabase>,
    frame_re: Option<&FrameReReport>,
) -> BusFirmwareCorrelationReport {
    let mut can_counts: BTreeMap<u32, usize> = BTreeMap::new();
    for f in &capture.frames {
        *can_counts.entry(f.id).or_insert(0) += 1;
    }

    let mut can_correlations = Vec::new();
    for (can_id, count) in can_counts {
        let dbc_name = bus_db.and_then(|db| {
            db.messages
                .iter()
                .find(|m| m.id == can_id)
                .map(|m| m.name.clone())
        });
        let firmware_canif_handler = triage
            .autosar
            .canif_routes
            .iter()
            .find(|r| r.can_id == can_id)
            .map(|r| r.rx_handler_va);
        let re_entry = frame_re.and_then(|r| r.entries.iter().find(|e| e.can_id == can_id));
        let auth_hint = re_entry
            .map(|e| format!("{:?}", e.auth_classification))
            .unwrap_or_else(|| "None".into());
        let matched_crc_table = if auth_hint.contains("CRC8_SAE_J1850") {
            triage
                .security
                .markers
                .iter()
                .find(|m| m.name == "CRC8_SAE_J1850_TABLE")
                .map(|m| m.address)
        } else if auth_hint.contains("CRC8_AUTOSAR_H2F") {
            triage
                .security
                .markers
                .iter()
                .find(|m| m.name == "CRC8_AUTOSAR_H2F_TABLE")
                .map(|m| m.address)
        } else if auth_hint.contains("SecOc") {
            triage
                .security
                .markers
                .iter()
                .find(|m| m.name == "AES_SBOX")
                .map(|m| m.address)
        } else {
            None
        };
        can_correlations.push(CanCorrelation {
            can_id,
            frame_count: count,
            dbc_name,
            firmware_canif_handler,
            matched_crc_table,
            auth_hint,
        });
    }

    type UdsGroupMap = BTreeMap<(u8, Option<u16>, Option<u16>), (String, Vec<String>, Vec<String>)>;
    let mut uds_grouped: UdsGroupMap = BTreeMap::new();
    for tx in &capture.uds_transactions {
        let key = (tx.sid, tx.did, tx.rid);
        let entry = uds_grouped
            .entry(key)
            .or_insert_with(|| (tx.service_name.clone(), Vec::new(), Vec::new()));
        if let Some(seed) = &tx.seed_hex
            && !entry.1.contains(seed)
        {
            entry.1.push(seed.clone());
        }
        if let Some(k) = &tx.key_hex
            && !entry.2.contains(k)
        {
            entry.2.push(k.clone());
        }
    }

    let mut uds_correlations = Vec::new();
    for ((sid, did, rid), (service_name, observed_seeds, observed_keys)) in uds_grouped {
        let odx_name = diag_db.and_then(|db| {
            if let Some(d) = did {
                db.dids.iter().find(|x| x.did == d).map(|x| x.name.clone())
            } else if let Some(r) = rid {
                db.rids.iter().find(|x| x.rid == r).map(|x| x.name.clone())
            } else {
                db.services
                    .iter()
                    .find(|s| s.sid == Some(sid))
                    .map(|s| s.short_name.clone())
            }
        });
        let firmware_handler_va = if let Some(d) = did {
            triage
                .autosar
                .dcm_dids
                .iter()
                .find(|x| x.did == d)
                .map(|x| x.read_fn)
        } else if let Some(r) = rid {
            triage
                .autosar
                .dcm_rids
                .iter()
                .find(|x| x.rid == r)
                .map(|x| x.start_fn)
        } else {
            triage
                .autosar
                .dcm_sids
                .iter()
                .find(|x| x.sid == sid)
                .map(|x| x.handler_va)
        };
        uds_correlations.push(UdsCorrelation {
            sid,
            service_name,
            did,
            rid,
            odx_name,
            firmware_handler_va,
            observed_seeds,
            observed_keys,
        });
    }

    BusFirmwareCorrelationReport {
        can_correlations,
        uds_correlations,
        security_27_handler_va: triage.autosar.security_27_candidates.first().copied(),
        dtc_correlations: bsw::correlate_dtcs(&triage.autosar, capture),
        calibration_correlations: Vec::new(),
        ..Default::default()
    }
}

/// Correlate automotive bus security captures (`FlexRay`/`FIBEX`, `CAN XL`, `SOME/IP-SD`,
/// `DoIP/SOME/IP-over-TLS`, and `SecOC`) against stripped Gateway and Classic ECU firmware.
pub fn correlate_p6_bus_security(
    gateway_analysis: Option<&Analysis>,
    gateway_adaptive: Option<&AdaptiveAutosarReport>,
    ecu_analysis: Option<&Analysis>,
    ecu_triage: Option<&EcuTriageReport>,
    capture: &BusCapture,
    fibex: Option<&zeus_firmware::automotive::FibexDatabase>,
) -> BusFirmwareCorrelationReport {
    let mut report = if let Some(triage) = ecu_triage {
        correlate_bus_to_firmware(triage, capture, None, None, None)
    } else {
        BusFirmwareCorrelationReport::default()
    };

    if let Some(ecu) = ecu_analysis {
        report.recovered_secoc_keys =
            extract_secoc_key_candidates(ecu, ecu_triage.map(|t| &t.autosar));
    }

    // FlexRay + FIBEX correlations
    let mut fr_by_slot: BTreeMap<u16, (usize, usize)> = BTreeMap::new();
    for fr in &capture.flexray_frames {
        let ent = fr_by_slot.entry(fr.slot_id).or_insert((0, 0));
        ent.0 += 1;
        if !fr.header_crc_valid {
            ent.1 += 1;
        }
    }
    for (slot_id, (count, hcrc_errs)) in fr_by_slot {
        let fibex_name = fibex.and_then(|db| {
            db.triggerings
                .iter()
                .find(|t| t.slot_id == slot_id)
                .map(|t| t.frame_name.clone())
        });
        let fw_va = ecu_triage.and_then(|t| {
            t.autosar
                .canif_routes
                .iter()
                .find(|r| r.can_id == u32::from(slot_id))
                .map(|r| r.rx_handler_va)
                .or_else(|| {
                    t.autosar
                        .pdur_routes
                        .iter()
                        .find(|r| r.src_pdu_id == slot_id)
                        .map(|r| r.handler_va)
                })
        });
        report.flexray_correlations.push(FlexRayCorrelation {
            slot_id,
            frame_count: count,
            fibex_frame_name: fibex_name,
            firmware_handler_va: fw_va,
            header_crc_errors: hcrc_errs,
        });
    }

    // CAN XL correlations
    let mut xl_groups: BTreeMap<(u16, u8, u8), usize> = BTreeMap::new();
    for xl in &capture.canxl_frames {
        *xl_groups
            .entry((xl.priority_id, xl.sdt, xl.vcid))
            .or_insert(0) += 1;
    }
    for ((prio, sdt, vcid), count) in xl_groups {
        let fw_va = gateway_adaptive
            .and_then(|ad| {
                ad.services
                    .first()
                    .and_then(|s| s.methods.first().map(|m| m.handler_va))
            })
            .or_else(|| {
                ecu_triage.and_then(|t| {
                    t.autosar
                        .canif_routes
                        .iter()
                        .find(|r| r.can_id == u32::from(prio))
                        .map(|r| r.rx_handler_va)
                })
            });
        report.canxl_correlations.push(CanXlCorrelation {
            priority_id: prio,
            sdt,
            vcid,
            frame_count: count,
            tunneled_ethernet: matches!(sdt, 0x04 | 0x05),
            firmware_handler_va: fw_va,
        });
    }

    // SOME/IP-SD correlations (offers + rogue anomalies -> gateway handlers)
    if let Some(sd_rep) = &capture.someip_sd_report {
        for off in &sd_rep.active_offers {
            let gw_va = gateway_adaptive.and_then(|ad| {
                ad.services
                    .iter()
                    .find(|s| s.service_id == off.service_id)
                    .and_then(|s| s.methods.first().map(|m| m.handler_va))
            });
            report.someip_sd_correlations.push(SomeIpSdCorrelation {
                service_id: off.service_id,
                instance_id: off.instance_id,
                action: "OfferService".into(),
                src_ip: off.src_ip.clone(),
                endpoints: off.endpoints.clone(),
                rogue: off.rogue,
                gateway_handler_va: gw_va,
            });
        }
        for anom in &sd_rep.anomalies {
            if anom.kind == "rogue_offer_service" {
                let gw_va = gateway_adaptive.and_then(|ad| {
                    ad.services
                        .iter()
                        .find(|s| s.service_id == anom.service_id)
                        .and_then(|s| s.methods.first().map(|m| m.handler_va))
                });
                report.someip_sd_correlations.push(SomeIpSdCorrelation {
                    service_id: anom.service_id,
                    instance_id: anom.instance_id,
                    action: anom.kind.clone(),
                    src_ip: anom.src_ip.clone(),
                    endpoints: anom.endpoint.iter().cloned().collect(),
                    rogue: true,
                    gateway_handler_va: gw_va,
                });
            }
        }
    }

    // SecOC correlations -> ECU CanIf/SecOC handler + .rodata key VA
    if let Some(secoc) = &capture.secoc_audit {
        for st in &secoc.streams {
            let ecu_va = ecu_triage.and_then(|t| {
                t.autosar
                    .canif_routes
                    .iter()
                    .find(|r| r.can_id == st.id)
                    .map(|r| r.rx_handler_va)
                    .or_else(|| {
                        t.autosar
                            .secoc_configs
                            .iter()
                            .find(|p| u32::from(p.pdu_id) == st.id || Some(p.pdu_id) == st.data_id)
                            .and_then(|p| p.mac_verify_fn.or(p.mac_generate_fn))
                    })
                    .or_else(|| {
                        t.security
                            .markers
                            .iter()
                            .find(|m| m.name == "AES_SBOX")
                            .map(|m| m.address)
                    })
            });
            let key_va = if st.key_source.starts_with("firmware") {
                st.key_source
                    .split("0x")
                    .nth(1)
                    .and_then(|h| u64::from_str_radix(h.trim_end_matches(')'), 16).ok())
                    .or_else(|| report.recovered_secoc_keys.first().map(|k| k.va))
            } else {
                None
            };
            report.secoc_correlations.push(SecOcCorrelation {
                bus: st.bus.clone(),
                id: st.id,
                total_frames: st.total_frames,
                valid_frames: st.valid_frames,
                mac_mismatches: st.mac_mismatches,
                freshness_replays: st.freshness_replays,
                key_source: st.key_source.clone(),
                recovered_key_va: key_va,
                ecu_canif_or_secoc_va: ecu_va,
            });
        }
    }

    // TLS-decrypted DoIP / UDS -> Gateway DoIP router + Stripped ECU Dcm handler
    let gw_doip_va = gateway_analysis.and_then(|ga| {
        ga.functions
            .iter()
            .find(|f| {
                let n = f.name.to_ascii_lowercase();
                n.contains("doip") || n.contains("diag") || n.contains("uds") || n.contains("route")
            })
            .or_else(|| {
                gateway_adaptive
                    .and_then(|ad| ad.diag_handlers.first().map(|d| d.handler_va))
                    .and_then(|va| ga.functions.iter().find(|f| f.start == va))
            })
            .or_else(|| ga.functions.first())
            .map(|f| f.start)
    });
    for sess in &capture.tls_sessions {
        let mut emitted_uds = false;
        for (idx, meta) in capture.doip_meta.iter().enumerate() {
            if meta.tls_session_id != Some(sess.session_id) {
                continue;
            }
            if let Some(dp) = capture.doip_packets.get(idx)
                && dp.payload_type == 0x8001
                && let Some(&sid) = dp.uds_payload.first()
                && sid < 0x50
            {
                let did = if matches!(sid, 0x22 | 0x2E) && dp.uds_payload.len() >= 3 {
                    Some(u16::from_be_bytes([dp.uds_payload[1], dp.uds_payload[2]]))
                } else {
                    None
                };
                let ecu_va = ecu_triage.and_then(|t| {
                    if let Some(d) = did {
                        t.autosar
                            .dcm_dids
                            .iter()
                            .find(|x| x.did == d)
                            .map(|x| x.write_fn.unwrap_or(x.read_fn))
                    } else {
                        None
                    }
                    .or_else(|| {
                        t.autosar
                            .dcm_sids
                            .iter()
                            .find(|x| x.sid == sid)
                            .map(|x| x.handler_va)
                    })
                });
                report.tls_doip_correlations.push(TlsDoipCorrelation {
                    session_id: sess.session_id,
                    tls_version: sess.tls_version.clone(),
                    cipher_suite: sess.cipher_suite_name.clone(),
                    src_ip: sess.src_ip.clone(),
                    dst_ip: sess.dst_ip.clone(),
                    dst_port: sess.dst_port,
                    uds_sid: Some(sid),
                    did,
                    gateway_handler_va: gw_doip_va,
                    ecu_dcm_handler_va: ecu_va,
                });
                emitted_uds = true;
            }
        }
        if !emitted_uds {
            let gw_someip_va = gateway_adaptive.and_then(|ad| {
                ad.services
                    .first()
                    .and_then(|s| s.methods.first().map(|m| m.handler_va))
            });
            report.tls_doip_correlations.push(TlsDoipCorrelation {
                session_id: sess.session_id,
                tls_version: sess.tls_version.clone(),
                cipher_suite: sess.cipher_suite_name.clone(),
                src_ip: sess.src_ip.clone(),
                dst_ip: sess.dst_ip.clone(),
                dst_port: sess.dst_port,
                uds_sid: None,
                did: None,
                gateway_handler_va: gw_someip_va.or(gw_doip_va),
                ecu_dcm_handler_va: None,
            });
        }
    }

    report
}

/// Correlate passive calibration and diagnostic observations with the current firmware view.
pub fn correlate_calibration_capture(
    analysis: &Analysis,
    triage: &EcuTriageReport,
    capture: &BusCapture,
    a2l: Option<&A2lDatabase>,
    bus_db: Option<&BusDatabase>,
    diag_db: Option<&DiagDatabase>,
    frame_re: Option<&FrameReReport>,
) -> BusFirmwareCorrelationReport {
    let mut report = correlate_bus_to_firmware(triage, capture, bus_db, diag_db, frame_re);
    report.calibration_correlations =
        calibration_correlation::correlate(analysis, triage, capture, a2l);
    report
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Layout, RawOptions, Section};

    #[test]
    fn ecu_triage_recovers_tricore_sda_maps_dcm_canif_and_crypto() {
        let mut rom = vec![0u8; 0x1000];
        let base = 0x8000_0000u64;

        // 0x8000_0000: movh.a a0, #0x8000 (opcode 0x91, c=0 (a0), a=0, imm16=0x8000)
        // Little-endian 32-bit: opc=0x91 | a=0 | f_imm16=(12..27)=0x8000 | c=0 -> 0x0800_0091
        rom[0..4].copy_from_slice(&0x0800_0091u32.to_le_bytes());
        // 0x8000_0004: lea a0, [a0]0x400 (base + long offset)
        rom[4..8].copy_from_slice(&0x0040_00D9u32.to_le_bytes());
        // 0x8000_0008: ld.w d2, [a0]0x000 (opcode 0x19, a=2, b=0) -> 0x0000_0219
        rom[8..12].copy_from_slice(&0x0000_0219u32.to_le_bytes());
        // 0x8000_000C: ret
        rom[12..14].copy_from_slice(&0x9000u16.to_le_bytes());

        // Handler stubs at 0x8000_0100, 0x8000_0110, 0x8000_0120 (mov d2, #1; ret)
        for addr_off in [0x100usize, 0x110, 0x120] {
            rom[addr_off..addr_off + 2].copy_from_slice(&0x1282u16.to_le_bytes());
            rom[addr_off + 2..addr_off + 4].copy_from_slice(&0x9000u16.to_le_bytes());
        }

        // Calibration 2D map (4x4) at 0x8000_0400
        let map_off = 0x400usize;
        rom[map_off..map_off + 2].copy_from_slice(&4u16.to_le_bytes());
        rom[map_off + 2..map_off + 4].copy_from_slice(&4u16.to_le_bytes());
        for (i, v) in [100u16, 200, 400, 800].into_iter().enumerate() {
            rom[map_off + 4 + i * 2..map_off + 6 + i * 2].copy_from_slice(&v.to_le_bytes());
            rom[map_off + 12 + i * 2..map_off + 14 + i * 2]
                .copy_from_slice(&(v + 50).to_le_bytes());
        }
        for i in 0..16usize {
            rom[map_off + 20 + i * 2..map_off + 22 + i * 2]
                .copy_from_slice(&((i as u16) * 10 + 5).to_le_bytes());
        }

        // Dcm SID table at 0x8000_0500 (3 entries, stride 8)
        for (idx, (sid, fn_va)) in [
            (0x10u8, 0x8000_0100u32),
            (0x22u8, 0x8000_0110u32),
            (0x27u8, 0x8000_0120u32),
        ]
        .into_iter()
        .enumerate()
        {
            let e = 0x500 + idx * 8;
            rom[e] = sid;
            rom[e + 1] = 0x03;
            rom[e + 2] = 0x01;
            rom[e + 4..e + 8].copy_from_slice(&fn_va.to_le_bytes());
        }

        // CRC-8 SAE J1850 table at 0x8000_0600
        let tbl = build_crc8_table(0x1D);
        rom[0x600..0x700].copy_from_slice(&tbl);

        let mut layout = Layout::new("Raw", Architecture::TriCore, Endian::Little, 32);
        layout.slice = 0..rom.len();
        layout.entry = Some(base);
        layout.raw = Some(RawOptions {
            architecture: Architecture::TriCore,
            base,
            endian: Some(Endian::Little),
        });
        layout.sections.push(Section {
            group: "PFLASH".into(),
            name: ".text_and_cal".into(),
            address: base,
            size: rom.len() as u64,
            offset: 0,
            file_size: rom.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout
            .function_starts
            .extend([base, 0x8000_0100, 0x8000_0110, 0x8000_0120]);
        let analysis = Analysis::with_layout(Arc::from(rom), layout, &mut |_| {});

        let triage = run_ecu_triage(&analysis, None);
        assert!(
            triage
                .sda
                .bases
                .iter()
                .any(|b| b.register == "a0" && b.base_address == 0x8000_0400),
            "expected a0 SDA base 0x8000_0400, got {:?}",
            triage.sda.bases
        );
        assert!(
            triage.sda.xrefs.iter().any(|x| x.target_va == 0x8000_0400),
            "expected SDA xref to 0x8000_0400, got {:?}",
            triage.sda.xrefs
        );
        assert!(
            triage
                .calibration
                .maps
                .iter()
                .any(|m| m.address == 0x8000_0400 && m.nx == 4 && m.ny == 4),
            "expected 4x4 cal map at 0x8000_0400, got {:?}",
            triage.calibration.maps
        );
        assert_eq!(triage.autosar.dcm_sids.len(), 3);
        assert!(
            triage
                .security
                .markers
                .iter()
                .any(|m| m.name == "CRC8_SAE_J1850_TABLE" && m.address == 0x8000_0600)
        );
    }

    #[test]
    fn cortex_r_be32_and_be8_recover_vectors_and_mpu_regions() {
        // BE-32 image: 8-slot exception table at 0x0, VBAR relocation + MPU region 2 programming at 0x40.
        // Slot 0 (0x00): b 0x40 -> 0xEA00_000E
        // Slot 1 (0x04): ldr pc, [pc, #0x14] -> 0xE59F_F014 -> literal at 0x20 = 0x0000_0080
        // 0x40: mov r0, #2; mcr p15, #0, r0, c6, c2, #0 (RGNR=2)
        //       movw r0, #0x0000; movt r0, #0x0800; mcr p15, #0, r0, c6, c1, #0 (DRBAR=0x0800_0000)
        //       mov r0, #0x1F; mcr p15, #0, r0, c6, c1, #2 (DRSR: enable=1, rsize=15 -> 64 KiB)
        //       movw r0, #0x0308; mcr p15, #0, r0, c6, c1, #4 (DRACR=0x0308)
        //       bx lr
        // 0x80: mov r0, #42; bx lr
        let words: &[(usize, u32)] = &[
            (0x00, 0xEA00_000E),
            (0x04, 0xE59F_F014),
            (0x20, 0x0000_0080),
            (0x40, 0xE3A0_0002),
            (0x44, 0xEE06_0F12),
            (0x48, 0xE300_0000),
            (0x4C, 0xE340_0800),
            (0x50, 0xEE06_0F11),
            (0x54, 0xE3A0_001F),
            (0x58, 0xEE06_0F51),
            (0x5C, 0xE300_0308),
            (0x60, 0xEE06_0F91),
            (0x64, 0xE12F_FF1E),
            (0x80, 0xE3A0_002A),
            (0x84, 0xE12F_FF1E),
        ];
        for be8 in [false, true] {
            let mut img = vec![0u8; 0x90];
            for &(off, w) in words {
                let bytes = if be8 && off != 0x20 {
                    w.to_le_bytes()
                } else {
                    w.to_be_bytes()
                };
                img[off..off + 4].copy_from_slice(&bytes);
            }
            let mut layout = Layout::new("ELF", Architecture::Arm, Endian::Big, 32);
            layout.elf_arm_be8 = be8;
            layout.entry = Some(0x40);
            layout.slice = 0..img.len();
            layout.sections.push(Section {
                group: "LOAD".into(),
                name: ".text".into(),
                address: 0,
                size: img.len() as u64,
                offset: 0,
                file_size: img.len(),
                executable: true,
                writable: false,
                data: None,
            });
            let analysis = Analysis::with_layout(Arc::from(img), layout, &mut |_| {});
            assert!(
                analysis.function(0x40).is_some() && analysis.function(0x80).is_some(),
                "be8={be8}: expected vector targets 0x40 and 0x80, got {:?}",
                analysis
                    .functions
                    .iter()
                    .map(|f| f.start)
                    .collect::<Vec<_>>()
            );
            let mpu = recover_cortex_r_mpu_regions(&analysis);
            assert_eq!(mpu.len(), 1, "be8={be8}");
            assert_eq!(mpu[0].region_index, 2);
            assert_eq!(mpu[0].base_address, 0x0800_0000);
            assert_eq!(mpu[0].size_bytes, 65_536);
            assert!(mpu[0].enabled);
            assert_eq!(mpu[0].dracr, 0x0308);
        }
    }

    #[test]
    fn cortex_r_recovers_looped_rodata_mpu_table() {
        // BE-32 image: 0x00..0x30 loops r1=0..2 reading {rbar, rsr} pairs from .rodata @ 0x80.
        // 0x00: mov r1, #0          -> E3A0_1000
        // 0x04: movw r12, #0x80     -> E300_C080
        // 0x08: movt r12, #0x0      -> E340_C000
        // 0x0C: mov r3, r12         -> E1A0_300C
        // 0x10: ldr r2, [r3, r1, lsl #3]! -> E7B3_2181
        // 0x14: ldr r3, [r3, #4]    -> E593_3004
        // 0x18: mcr p15,#0,r1,c6,c2,#0 -> EE06_1F12
        // 0x1C: mcr p15,#0,r2,c6,c1,#0 -> EE06_2F11
        // 0x20: mcr p15,#0,r3,c6,c1,#2 -> EE06_3F51
        // 0x24: add r1, r1, #1      -> E281_1001
        // 0x28: cmp r1, #2          -> E351_0002
        // 0x2C: bne 0x0C            -> 1AFF_FFF6
        // 0x30: bx lr               -> E12F_FF1E
        let code: &[u32] = &[
            0xE3A0_1000,
            0xE300_C080,
            0xE340_C000,
            0xE1A0_300C,
            0xE7B3_2181,
            0xE593_3004,
            0xEE06_1F12,
            0xEE06_2F11,
            0xEE06_3F51,
            0xE281_1001,
            0xE351_0002,
            0x1AFF_FFF6,
            0xE12F_FF1E,
        ];
        let ro_words: &[u32] = &[
            0x0000_0000,
            0x0000_0323, // region 0: 0x00000000, size=2^(17+1)=256KiB, enabled
            0x0800_0000,
            0x0000_031D, // region 1: 0x08000000, size=2^(14+1)=32KiB, enabled
        ];
        let mut img = vec![0u8; 0xA0];
        for (i, w) in code.iter().enumerate() {
            img[i * 4..i * 4 + 4].copy_from_slice(&w.to_be_bytes());
        }
        for (i, w) in ro_words.iter().enumerate() {
            let off = 0x80 + i * 4;
            img[off..off + 4].copy_from_slice(&w.to_be_bytes());
        }
        let mut layout = Layout::new("ELF", Architecture::Arm, Endian::Big, 32);
        layout.entry = Some(0);
        layout.slice = 0..img.len();
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: 0,
            size: 0x40,
            offset: 0,
            file_size: 0x40,
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".rodata".into(),
            address: 0x80,
            size: 0x10,
            offset: 0x80,
            file_size: 0x10,
            executable: false,
            writable: false,
            data: None,
        });
        let analysis = Analysis::with_layout(Arc::from(img), layout, &mut |_| {});
        let mpu = recover_cortex_r_mpu_regions(&analysis);
        assert_eq!(mpu.len(), 2, "expected 2 table-driven MPU regions: {mpu:?}");
        assert_eq!(mpu[0].region_index, 0);
        assert_eq!(mpu[0].base_address, 0x0000_0000);
        assert_eq!(mpu[0].size_bytes, 262_144);
        assert!(mpu[0].enabled);
        assert_eq!(mpu[1].region_index, 1);
        assert_eq!(mpu[1].base_address, 0x0800_0000);
        assert_eq!(mpu[1].size_bytes, 32_768);
        assert!(mpu[1].enabled);
    }
}
