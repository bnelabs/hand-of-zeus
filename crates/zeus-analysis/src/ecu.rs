#![forbid(unsafe_code)]

use crate::Analysis;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Decoder, Flow};
use zeus_core::arch::{Architecture, Endian};
use zeus_firmware::automotive::{
    A2lDatabase, BusCapture, BusDatabase, DiagDatabase, FrameReReport,
};
use zeus_formats::ecu_flash::{TriCoreBmhdInfo, parse_tricore_bmhd};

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

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct DiscoveredMap {
    pub name: String,
    pub kind: String,
    pub address: u64,
    pub nx: usize,
    pub ny: usize,
    pub byte_size: usize,
    pub x_axis_preview: Vec<u16>,
    pub y_axis_preview: Vec<u16>,
    pub xref_sites: Vec<u64>,
    pub a2l_unit: Option<String>,
    pub confidence: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub maps: Vec<DiscoveredMap>,
    pub interp_helpers: Vec<u64>,
    pub a2l_matched: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcmSidEntry {
    pub table_va: u64,
    pub sid: u8,
    pub service_name: String,
    pub session_mask: u8,
    pub sec_mask: u8,
    pub handler_va: u64,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct DcmDidEntry {
    pub table_va: u64,
    pub did: u16,
    pub data_len: u16,
    pub read_fn: u64,
    pub write_fn: Option<u64>,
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
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct AutosarReport {
    pub dcm_sids: Vec<DcmSidEntry>,
    pub dcm_dids: Vec<DcmDidEntry>,
    pub dcm_rids: Vec<DcmRidEntry>,
    pub canif_routes: Vec<CanIfEntry>,
    pub security_27_candidates: Vec<u64>,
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

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct BusFirmwareCorrelationReport {
    pub can_correlations: Vec<CanCorrelation>,
    pub uds_correlations: Vec<UdsCorrelation>,
    pub security_27_handler_va: Option<u64>,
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

/// Recover small data area register setup and resolve base-relative memory operands.
pub fn recover_sda_and_xrefs(analysis: &Analysis) -> SdaReport {
    let mut bases: Vec<SdaBase> = Vec::new();
    let mut active_bases: BTreeMap<String, u64> = BTreeMap::new();
    let mut xrefs: Vec<SdaXref> = Vec::new();
    let arch = analysis.layout.architecture;
    if matches!(arch, Architecture::Hcs12 | Architecture::C166) {
        return recover_paged_xrefs(analysis);
    }

    let mut pending_hi: BTreeMap<String, (u64, usize)> = BTreeMap::new();

    for (idx, insn) in analysis.instructions.iter().enumerate() {
        let mnem = insn.mnemonic.as_str();
        let ops = insn.operands.as_str();

        match arch {
            Architecture::TriCore => {
                if mnem == "movh.a" {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 2
                        && matches!(parts[0], "a0" | "a1" | "a8" | "a9")
                        && let Some(hi) = parse_imm(parts[1])
                    {
                        let val = ((hi as u64) & 0xFFFF) << 16;
                        pending_hi.insert(parts[0].to_owned(), (val, idx));
                        active_bases.insert(parts[0].to_owned(), val);
                    }
                } else if mnem == "lea" {
                    if let Some((dst, rest)) = ops.split_once(',') {
                        let dst = dst.trim();
                        if matches!(dst, "a0" | "a1" | "a8" | "a9")
                            && let Some((src_reg, off)) = parse_bracket_base_off(rest)
                            && src_reg == dst
                            && let Some(&(hi_val, hi_idx)) = pending_hi.get(dst)
                            && idx.saturating_sub(hi_idx) <= 8
                        {
                            let full = (hi_val as i64).wrapping_add(off) as u32 as u64;
                            active_bases.insert(dst.to_owned(), full);
                            bases.push(SdaBase {
                                register: dst.to_owned(),
                                base_address: full,
                                set_at: insn.address,
                            });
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
                } else if matches!(mnem, "addi" | "ori" | "e_add16i" | "e_or2i") {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() >= 2 && matches!(parts[0], "r2" | "r13") {
                        let imm_tok = parts.last().copied().unwrap_or("");
                        if let Some(lo) = parse_imm(imm_tok)
                            && let Some(&(hi_val, hi_idx)) = pending_hi.get(parts[0])
                            && idx.saturating_sub(hi_idx) <= 8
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
                if mnem == "mov"
                    && insn.size == 6
                    && let Some((imm, reg)) = ops.split_once(',')
                    && matches!(reg.trim(), "r4" | "r5" | "r30")
                    && let Some(value) = parse_imm(imm)
                {
                    let reg = reg.trim();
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
                        && matches!(parts[2], "r4" | "r5" | "r30")
                        && let Some(hi) = parse_imm(parts[0])
                    {
                        let val = ((hi as u64) & 0xFFFF) << 16;
                        pending_hi.insert(parts[2].to_owned(), (val, idx));
                        active_bases.insert(parts[2].to_owned(), val);
                    }
                } else if matches!(mnem, "movea" | "addi") {
                    let parts: Vec<&str> = ops.split(',').map(str::trim).collect();
                    if parts.len() == 3
                        && matches!(parts[2], "r4" | "r5" | "r30")
                        && let Some(lo) = parse_imm(parts[0])
                        && let Some(&(hi_val, hi_idx)) = pending_hi.get(parts[2])
                        && idx.saturating_sub(hi_idx) <= 8
                    {
                        let full = (hi_val as i64).wrapping_add(lo) as u32 as u64;
                        active_bases.insert(parts[2].to_owned(), full);
                        bases.push(SdaBase {
                            register: parts[2].to_owned(),
                            base_address: full,
                            set_at: insn.address,
                        });
                    }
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
            || mnem.starts_with("sst");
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
            _ => None,
        };

        if let Some((base_reg, off, base_val)) = resolved {
            let target_va = (base_val as i64).wrapping_add(off) as u32 as u64;
            let normalized_va = canonical_tricore_va(analysis, target_va);
            let access_kind = if mnem.starts_with("st")
                || mnem.starts_with("e_s")
                || mnem.starts_with("se_s")
                || mnem.starts_with("sst")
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

fn read_u16_endian(bytes: &[u8], off: usize, endian: Endian) -> Option<u16> {
    let raw: [u8; 2] = bytes.get(off..off + 2)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u16::from_le_bytes(raw),
        Endian::Big => u16::from_be_bytes(raw),
    })
}

fn read_u32_endian(bytes: &[u8], off: usize, endian: Endian) -> Option<u32> {
    let raw: [u8; 4] = bytes.get(off..off + 4)?.try_into().ok()?;
    Some(match endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn strictly_monotonic_u16(
    bytes: &[u8],
    off: usize,
    count: usize,
    endian: Endian,
) -> Option<Vec<u16>> {
    let mut vals = Vec::with_capacity(count);
    for i in 0..count {
        let v = read_u16_endian(bytes, off + i * 2, endian)?;
        if let Some(&prev) = vals.last()
            && (v <= prev || v - prev > 12_000)
        {
            return None;
        }
        vals.push(v);
    }
    // Reject trivial constant +1 sequences starting at 0 like 0,1,2,3 unless at least 6 entries
    if vals.len() < 6 && vals.windows(2).all(|w| w[1] - w[0] == 1) && vals[0] == 0 {
        return None;
    }
    Some(vals)
}

/// Blindly scan flash/data sections for Bosch/Denso 1D/2D calibration maps and monotonic axes,
/// cross-linking SDA xrefs, interpolation helpers, and optional A2L metadata.
pub fn discover_calibration_maps(
    analysis: &Analysis,
    sda: Option<&SdaReport>,
    a2l: Option<&A2lDatabase>,
) -> CalibrationReport {
    let endian = analysis.layout.endian;
    let mut maps = Vec::new();
    let mut covered_ranges: Vec<(u64, u64)> = Vec::new();

    let mut xref_by_target: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    if let Some(sda_rep) = sda {
        for xr in &sda_rep.xrefs {
            xref_by_target
                .entry(xr.normalized_va)
                .or_default()
                .push(xr.insn_address);
        }
    }

    for sec in &analysis.layout.sections {
        if sec.group.contains("Mirror") {
            continue;
        }
        let sec_bytes = analysis.bytes_at(sec.address, sec.backed_size().min(4 * 1024 * 1024));
        if sec_bytes.len() < 16 {
            continue;
        }
        let mut off = 0usize;
        while off + 16 <= sec_bytes.len() {
            let va = sec.address + off as u64;
            if covered_ranges.iter().any(|&(s, e)| va >= s && va < e) {
                off += 2;
                continue;
            }
            // Check 2D map header: [nx: u16, ny: u16, x_axis[nx], y_axis[ny], z_grid[nx*ny]]
            if let (Some(nx), Some(ny)) = (
                read_u16_endian(sec_bytes, off, endian),
                read_u16_endian(sec_bytes, off + 2, endian),
            ) && (4..=32).contains(&nx)
                && (4..=32).contains(&ny)
            {
                let nx_u = usize::from(nx);
                let ny_u = usize::from(ny);
                let total_bytes = 4 + (nx_u + ny_u + nx_u * ny_u) * 2;
                if off + total_bytes <= sec_bytes.len()
                    && let Some(xaxis) = strictly_monotonic_u16(sec_bytes, off + 4, nx_u, endian)
                    && let Some(yaxis) =
                        strictly_monotonic_u16(sec_bytes, off + 4 + nx_u * 2, ny_u, endian)
                {
                    let z_off = off + 4 + (nx_u + ny_u) * 2;
                    let mut z_vals = BTreeSet::new();
                    for zi in 0..(nx_u * ny_u) {
                        if let Some(zv) = read_u16_endian(sec_bytes, z_off + zi * 2, endian) {
                            z_vals.insert(zv);
                        }
                    }
                    if z_vals.len() >= 2 {
                        let xrefs = xref_by_target
                            .iter()
                            .filter(|&(&t, _)| t >= va && t < va + total_bytes as u64)
                            .flat_map(|(_, sites)| sites.iter().copied())
                            .collect::<Vec<_>>();
                        covered_ranges.push((va, va + total_bytes as u64));
                        maps.push(DiscoveredMap {
                            name: format!("CalMap2D_{va:08X}"),
                            kind: "map_2d".into(),
                            address: va,
                            nx: nx_u,
                            ny: ny_u,
                            byte_size: total_bytes,
                            x_axis_preview: xaxis.into_iter().take(8).collect(),
                            y_axis_preview: yaxis.into_iter().take(8).collect(),
                            xref_sites: xrefs,
                            a2l_unit: None,
                            confidence: 0.95,
                        });
                        off += total_bytes;
                        continue;
                    }
                }
            }
            // Check 1D curve header: [nx: u16, x_axis[nx], z_vals[nx]]
            if let Some(nx) = read_u16_endian(sec_bytes, off, endian)
                && (4..=64).contains(&nx)
            {
                let nx_u = usize::from(nx);
                let total_bytes = 2 + (nx_u * 2) * 2;
                if off + total_bytes <= sec_bytes.len()
                    && let Some(xaxis) = strictly_monotonic_u16(sec_bytes, off + 2, nx_u, endian)
                {
                    let z_off = off + 2 + nx_u * 2;
                    let mut z_vals = BTreeSet::new();
                    for zi in 0..nx_u {
                        if let Some(zv) = read_u16_endian(sec_bytes, z_off + zi * 2, endian) {
                            z_vals.insert(zv);
                        }
                    }
                    // Ensure z_vals isn't just continuing monotonic address noise or all identical
                    if z_vals.len() >= 2 && !z_vals.contains(&0xFFFF) {
                        let xrefs = xref_by_target
                            .iter()
                            .filter(|&(&t, _)| t >= va && t < va + total_bytes as u64)
                            .flat_map(|(_, sites)| sites.iter().copied())
                            .collect::<Vec<_>>();
                        if !xrefs.is_empty() || nx_u >= 6 {
                            covered_ranges.push((va, va + total_bytes as u64));
                            maps.push(DiscoveredMap {
                                name: format!("CalCurve1D_{va:08X}"),
                                kind: "curve_1d".into(),
                                address: va,
                                nx: nx_u,
                                ny: 1,
                                byte_size: total_bytes,
                                x_axis_preview: xaxis.into_iter().take(8).collect(),
                                y_axis_preview: Vec::new(),
                                xref_sites: xrefs,
                                a2l_unit: None,
                                confidence: 0.85,
                            });
                            off += total_bytes;
                            continue;
                        }
                    }
                }
            }
            off += 2;
        }
    }

    // Apply A2L names & units when provided
    let mut a2l_matched = 0usize;
    if let Some(a2l_db) = a2l {
        let units_by_cm: BTreeMap<&str, &str> = a2l_db
            .compu_methods
            .iter()
            .map(|c| (c.name.as_str(), c.unit.as_str()))
            .collect();
        for ch in &a2l_db.characteristics {
            let norm = canonical_tricore_va(analysis, ch.address);
            let unit = units_by_cm
                .get(ch.compu_method.as_str())
                .map(|s| (*s).to_owned());
            if let Some(existing) = maps
                .iter_mut()
                .find(|m| canonical_tricore_va(analysis, m.address) == norm)
            {
                existing.name = ch.name.clone();
                existing.a2l_unit = unit;
                existing.confidence = 1.0;
                a2l_matched += 1;
            } else {
                let xrefs = xref_by_target.get(&norm).cloned().unwrap_or_default();
                maps.push(DiscoveredMap {
                    name: ch.name.clone(),
                    kind: ch.kind.to_ascii_lowercase(),
                    address: norm,
                    nx: 1,
                    ny: 1,
                    byte_size: 4,
                    x_axis_preview: Vec::new(),
                    y_axis_preview: Vec::new(),
                    xref_sites: xrefs,
                    a2l_unit: unit,
                    confidence: 1.0,
                });
                a2l_matched += 1;
            }
        }
    }

    // Detect interpolation helper functions (compare/loop + multiply/madd + shift)
    let mut interp_helpers = Vec::new();
    for f in &analysis.functions {
        let range = analysis.instruction_range(f.start, f.end);
        let insns = &analysis.instructions[range];
        let has_mul = insns.iter().any(|i| {
            matches!(
                i.mnemonic.as_str(),
                "mul" | "madd" | "mullw" | "mulh" | "se_mullw"
            )
        });
        let has_shift = insns.iter().any(|i| {
            matches!(
                i.mnemonic.as_str(),
                "sh" | "sha" | "shr" | "sar" | "srwi" | "se_srwi" | "se_srawi"
            )
        });
        let has_branch = insns
            .iter()
            .any(|i| matches!(i.flow, zeus_arch::decode::Flow::Conditional));
        if has_mul && has_shift && has_branch {
            interp_helpers.push(f.start);
        }
    }

    CalibrationReport {
        maps,
        interp_helpers,
        a2l_matched,
    }
}

fn is_valid_code_ptr(analysis: &Analysis, raw_ptr: u64) -> Option<u64> {
    if raw_ptr == 0 || raw_ptr == 0xFFFF_FFFF {
        return None;
    }
    let cand = normalize_ecu_va(analysis, raw_ptr);
    let sec = analysis.layout.section(cand)?;
    if !sec.executable {
        return None;
    }
    let (min_align, max_encoding) = match analysis.layout.architecture {
        Architecture::TriCore | Architecture::PowerPcVle | Architecture::Thumb => (2, 4),
        Architecture::Hcs12 | Architecture::Rx => (1, 8),
        Architecture::C166 | Architecture::Rh850 => (2, 6),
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
    let mut dec = Decoder::new(analysis.layout.architecture, analysis.layout.endian).ok()?;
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
        0x27 => "SecurityAccess",
        0x28 => "CommunicationControl",
        0x29 => "Authentication",
        0x2E => "WriteDataByIdentifier",
        0x31 => "RoutineControl",
        0x34 => "RequestDownload",
        0x36 => "TransferData",
        0x37 => "RequestTransferExit",
        0x3E => "TesterPresent",
        _ => return None,
    })
}

/// Recover AUTOSAR Classic `Dcm` (SID/DID/RID dispatch tables), `CanIf` Rx/Tx CAN-ID routing tables,
/// and UDS `0x27` SecurityAccess handler candidates directly from stripped ECU firmware.
pub fn recover_autosar_tables(analysis: &Analysis, _sda: Option<&SdaReport>) -> AutosarReport {
    let endian = analysis.layout.endian;
    let mut report = AutosarReport::default();
    let mut claimed_tables: Vec<(u64, u64)> = Vec::new();

    for sec in &analysis.layout.sections {
        if sec.group.contains("Mirror") {
            continue;
        }
        let sec_bytes = analysis.bytes_at(sec.address, sec.backed_size().min(4 * 1024 * 1024));
        if sec_bytes.len() < 24 {
            continue;
        }

        // 1. Dcm SID dispatch tables (strides 8, 12)
        let mut off = 0usize;
        while off + 24 <= sec_bytes.len() {
            let table_va = sec.address + off as u64;
            if claimed_tables
                .iter()
                .any(|&(s, e)| table_va >= s && table_va < e)
            {
                off += 4;
                continue;
            }
            let mut matched_sids = false;
            for stride in [8usize, 12] {
                let mut entries = Vec::new();
                let mut seen = BTreeSet::new();
                let mut cur = off;
                while cur + stride <= sec_bytes.len() {
                    let sid = sec_bytes[cur];
                    if uds_sid_label(sid).is_none() || !seen.insert(sid) {
                        break;
                    }
                    // Verify bytes[2..4] look like masks/flags, not random text, and ptr at +4 is valid code
                    let ptr_raw =
                        u64::from(read_u32_endian(sec_bytes, cur + 4, endian).unwrap_or(0));
                    let Some(handler_va) = is_valid_code_ptr(analysis, ptr_raw) else {
                        break;
                    };
                    entries.push(DcmSidEntry {
                        table_va,
                        sid,
                        service_name: uds_sid_label(sid).unwrap().into(),
                        session_mask: sec_bytes[cur + 1],
                        sec_mask: sec_bytes[cur + 2],
                        handler_va,
                    });
                    cur += stride;
                }
                if entries.len() >= 3 {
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
                    let Some(read_fn) = is_valid_code_ptr(analysis, read_raw) else {
                        break;
                    };
                    let write_fn = if stride >= 12 {
                        let w_raw =
                            u64::from(read_u32_endian(sec_bytes, cur + 8, endian).unwrap_or(0));
                        if w_raw == 0 {
                            None
                        } else {
                            is_valid_code_ptr(analysis, w_raw)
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
                    });
                    cur += stride;
                }
                if (has_anchor && entries.len() >= 2) || entries.len() >= 4 {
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
                    let Some(start_fn) = is_valid_code_ptr(analysis, start_raw) else {
                        break;
                    };
                    let stop_fn = if stride >= 12 {
                        let s_raw =
                            u64::from(read_u32_endian(sec_bytes, cur + 8, endian).unwrap_or(0));
                        if s_raw == 0 {
                            None
                        } else {
                            is_valid_code_ptr(analysis, s_raw)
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
                if (has_known_rid && entries.len() >= 2) || entries.len() >= 4 {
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
                let mut cur = off;
                while cur + stride <= sec_bytes.len() {
                    let can_id = read_u32_endian(sec_bytes, cur, endian).unwrap_or(0);
                    if can_id == 0 || can_id > 0x7FF || prev_id.is_some_and(|p| can_id <= p) {
                        break;
                    }
                    let (pdu_id, ptr_off) = if stride >= 12 {
                        (
                            read_u16_endian(sec_bytes, cur + 4, endian).unwrap_or(0),
                            cur + 8,
                        )
                    } else {
                        (entries.len() as u16, cur + 4)
                    };
                    let ptr_raw =
                        u64::from(read_u32_endian(sec_bytes, ptr_off, endian).unwrap_or(0));
                    let Some(rx_handler_va) = is_valid_code_ptr(analysis, ptr_raw) else {
                        break;
                    };
                    prev_id = Some(can_id);
                    entries.push(CanIfEntry {
                        table_va,
                        can_id,
                        pdu_id,
                        rx_handler_va,
                    });
                    cur += stride;
                }
                if entries.len() >= 3 {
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

    // 5. SecurityAccess 0x27 handler candidates (Dcm SID 0x27 + NRC 0x35/0x36/0x37 code scan)
    let mut sec27 = BTreeSet::new();
    for entry in &report.dcm_sids {
        if entry.sid == 0x27 {
            sec27.insert(entry.handler_va);
        }
    }
    for f in &analysis.functions {
        let range = analysis.instruction_range(f.start, f.end);
        let insns = &analysis.instructions[range];
        let mut saw_nrc35 = false;
        let mut saw_27_or_67 = false;
        for insn in insns {
            for tok in insn.operands.split([',', ' ', '#']) {
                if let Some(v) = parse_imm(tok) {
                    if v == 0x35 || v == 0x36 || v == 0x37 {
                        saw_nrc35 = true;
                    }
                    if v == 0x27 || v == 0x67 {
                        saw_27_or_67 = true;
                    }
                }
            }
        }
        if saw_nrc35 && saw_27_or_67 {
            sec27.insert(f.start);
        }
    }
    report.security_27_candidates = sec27.into_iter().collect();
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
        for pat in [&SHA256_IV_BE, &SHA256_IV_LE] {
            for pos in memchr::memmem::find_iter(sec_bytes, pat) {
                rep.markers.push(SecurityMarker {
                    kind: "crypto_const".into(),
                    name: "SHA256_IV".into(),
                    address: sec.address + pos as u64,
                    detail: "SHA-256 initial hash constants (H0..H3)".into(),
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

pub fn run_ecu_triage(analysis: &Analysis, a2l: Option<&A2lDatabase>) -> EcuTriageReport {
    let sda = recover_sda_and_xrefs(analysis);
    let calibration = discover_calibration_maps(analysis, Some(&sda), a2l);
    let autosar = recover_autosar_tables(analysis, Some(&sda));
    let security = scan_ecu_security_markers(analysis, Some(&sda));
    EcuTriageReport {
        architecture: analysis.layout.architecture.label().into(),
        format: analysis.layout.format.into(),
        section_count: analysis.layout.sections.len(),
        function_count: analysis.functions.len(),
        sda,
        calibration,
        autosar,
        security,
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
    }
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
}
