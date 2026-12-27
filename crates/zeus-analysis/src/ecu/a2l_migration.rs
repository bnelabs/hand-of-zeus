#![forbid(unsafe_code)]

use super::{
    CalibrationReport, SdaReport, calibration::calibration_va, discover_calibration_maps,
    recover_sda_and_xrefs,
};
use crate::{
    Analysis,
    analysis::{Function, ReferenceKind},
    bindiff::{MatchStatus, diff_analyses},
    ecu_workspace::ipc_values::calibration_call_sites,
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::Flow;
use zeus_core::arch::Endian;
use zeus_firmware::automotive::{A2lCharacteristic, A2lDataType, A2lDatabase, render_ported_a2l};

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A2lMigrationStatus {
    Migrated,
    Ambiguous,
    Unmatched,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A2lEntryKind {
    Characteristic,
    AxisPts,
    Measurement,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum A2lMigrationMethod {
    FunctionXrefMatch,
    CallSiteArgMatch,
    SdaXrefMatch,
    SharedAxisPropagation,
    DataSignatureMatch,
    Unmatched,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct ValueDeltaSummary {
    pub compared_cells: usize,
    pub changed_cells: usize,
    pub max_abs_delta: f64,
    pub mean_abs_delta: f64,
    pub max_pct_delta: f64,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct A2lMigrationEntry {
    pub name: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub module: Option<String>,
    pub kind: A2lEntryKind,
    pub a2l_type: String,
    pub old_addr: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub new_addr: Option<u64>,
    pub confidence: f64,
    pub method: A2lMigrationMethod,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_function_v1: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_function_v2: Option<u64>,
    pub status: A2lMigrationStatus,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub candidate_addrs: Vec<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub value_delta: Option<ValueDeltaSummary>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub note: Option<String>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct A2lMigrationReport {
    pub v1_sha256: String,
    pub v2_sha256: String,
    pub total_entries: usize,
    pub migrated_count: usize,
    pub ambiguous_count: usize,
    pub unmatched_count: usize,
    pub entries: Vec<A2lMigrationEntry>,
    pub ported_a2l: String,
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum RefKind {
    DataXref,
    LiteralPool,
    ImmLoad,
    Sda,
    CallArg,
}

type RawRefEntry = (u64, u64, RefKind, Option<(usize, usize)>, Option<u8>);

#[derive(Clone)]
struct RefSite {
    target_va: u64,
    kind: RefKind,
    ordinal: usize,
    total_in_fn: usize,
    call_slot: Option<(usize, usize)>,
    window_mnems: Vec<String>,
    writable_target: bool,
    access_width: Option<u8>,
}

#[derive(Clone)]
struct MatchedFn {
    v1_addr: u64,
    v2_addr: u64,
    similarity: f64,
}

fn read_bytes_va(analysis: &Analysis, va: u64, count: usize) -> Option<Vec<u8>> {
    if count == 0 {
        return Some(Vec::new());
    }
    let unit = u64::from(analysis.layout.address_unit_bytes().max(1));
    let span_units = (count as u64).div_ceil(unit).max(1);
    let last = va.checked_add(span_units - 1)?;
    let sec = analysis.layout.section(va)?;
    if !analysis.layout.contains_file_address(sec, last) {
        return None;
    }
    let offset = usize::try_from((va - sec.address).checked_mul(unit)?).ok()?;
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    sec.bytes(payload)
        .get(offset..offset.checked_add(count)?)
        .map(|s| s.to_vec())
}

fn read_word32_va(analysis: &Analysis, va: u64) -> Option<u32> {
    let b = read_bytes_va(analysis, va, 4)?;
    let raw: [u8; 4] = b.try_into().ok()?;
    Some(match analysis.layout.endian {
        Endian::Little => u32::from_le_bytes(raw),
        Endian::Big => u32::from_be_bytes(raw),
    })
}

fn is_writable_va(analysis: &Analysis, va: u64) -> Option<bool> {
    let sec = analysis.layout.section(va)?;
    (!sec.executable).then_some(sec.writable)
}

fn match_functions(v1: &Analysis, v2: &Analysis) -> Vec<MatchedFn> {
    let diff = diff_analyses(v1, v2);
    let mut matched = Vec::new();
    let mut used_v1 = BTreeSet::new();
    let mut used_v2 = BTreeSet::new();
    for fd in &diff.functions {
        if matches!(fd.status, MatchStatus::Identical | MatchStatus::Modified)
            && let (Some(a1), Some(a2)) = (fd.before_address, fd.after_address)
        {
            used_v1.insert(a1);
            used_v2.insert(a2);
            matched.push(MatchedFn {
                v1_addr: a1,
                v2_addr: a2,
                similarity: f64::from(fd.similarity),
            });
        }
    }

    // Structural fallback for remaining functions (recompiled/reordered with shifted literals)
    fn struct_features<'a>(
        analysis: &'a Analysis,
        f: &Function,
    ) -> (usize, BTreeSet<(&'a str, &'a str)>, usize, usize) {
        let rows = &analysis.instructions[analysis.instruction_range(f.start, f.end)];
        let mnems: Vec<&str> = rows.iter().map(|r| r.mnemonic.as_str()).collect();
        let bigrams: BTreeSet<(&str, &str)> = mnems.windows(2).map(|w| (w[0], w[1])).collect();
        let calls = rows.iter().filter(|r| r.flow == Flow::Call).count();
        let branches = rows
            .iter()
            .filter(|r| matches!(r.flow, Flow::Conditional | Flow::Jump))
            .count();
        (mnems.len(), bigrams, calls, branches)
    }
    let rem_v1: Vec<_> = v1
        .functions
        .iter()
        .filter(|f| !used_v1.contains(&f.start))
        .map(|f| (f.start, struct_features(v1, f)))
        .collect();
    let rem_v2: Vec<_> = v2
        .functions
        .iter()
        .filter(|f| !used_v2.contains(&f.start))
        .map(|f| (f.start, struct_features(v2, f)))
        .collect();
    for (a1, (n1, bg1, c1, b1)) in &rem_v1 {
        let mut best: Option<(u64, f64)> = None;
        for (a2, (n2, bg2, c2, b2)) in &rem_v2 {
            if used_v2.contains(a2) {
                continue;
            }
            let len_ratio = (*n1).min(*n2) as f64 / (*n1).max(*n2).max(1) as f64;
            let bg_sim = if bg1.is_empty() && bg2.is_empty() {
                1.0
            } else {
                let inter = bg1.intersection(bg2).count() as f64;
                let uni = bg1.union(bg2).count().max(1) as f64;
                inter / uni
            };
            let cfg_diff = (c1.abs_diff(*c2) + b1.abs_diff(*b2)) as f64;
            let cfg_sim = 1.0 / (1.0 + 0.25 * cfg_diff);
            let score = 0.55 * bg_sim + 0.25 * len_ratio + 0.20 * cfg_sim;
            if score >= 0.50 && best.is_none_or(|(_, s)| score > s) {
                best = Some((*a2, score));
            }
        }
        if let Some((a2, score)) = best {
            used_v2.insert(a2);
            matched.push(MatchedFn {
                v1_addr: *a1,
                v2_addr: a2,
                similarity: score.min(0.95),
            });
        }
    }
    matched
}

fn parse_imm_tok(tok: &str) -> Option<u64> {
    let t = tok.trim().trim_start_matches(['#', '$']).trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}

fn mem_access_info(
    rows: &[zeus_arch::decode::Instruction],
    def_idx: usize,
    reg: &str,
) -> (u64, Option<u8>) {
    let caller_saved = matches!(reg, "r0" | "r1" | "r2" | "r3" | "r12");
    let mut reg_needle = String::from("[");
    reg_needle.push_str(reg);
    for row in &rows[def_idx + 1..] {
        let mnem = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        let is_mem = matches!(
            mnem,
            "ldr" | "ldrb" | "ldrsb" | "ldrh" | "ldrsh" | "vldr" | "str" | "strb" | "strh" | "vstr"
        );
        if is_mem && let Some(pos) = row.operands.find('[') {
            let after = row.operands[pos + 1..].trim_start();
            if let Some(rest) = after.strip_prefix(reg)
                && (rest.is_empty() || rest.starts_with([',', ']', '+', ' ', '-']))
            {
                let width = match mnem {
                    "ldrb" | "ldrsb" | "strb" => 1,
                    "ldrh" | "ldrsh" | "strh" => 2,
                    _ => 4,
                };
                return (row.address, Some(width));
            }
        }
        if row.flow == Flow::Call && caller_saved {
            break;
        }
        if !matches!(
            mnem,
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
            && zeus_core::arch::arm32_register(dst) == reg
        {
            break;
        }
    }
    (rows[def_idx].address, None)
}

fn extract_function_refs(
    analysis: &Analysis,
    sda: &SdaReport,
    cal_report: &CalibrationReport,
) -> BTreeMap<u64, Vec<RefSite>> {
    let mut helpers: BTreeSet<u64> = cal_report.interp_helpers.iter().copied().collect();
    // Include all functions called by code so call-argument extraction catches custom helpers too.
    for r in analysis.outgoing(0, u64::MAX) {
        if r.kind == ReferenceKind::Call {
            helpers.insert(r.to);
        }
    }
    let sites = calibration_call_sites(analysis, &helpers);
    let mut sites_by_fn: BTreeMap<u64, Vec<_>> = BTreeMap::new();
    for s in sites {
        if let Some(func) = analysis.function(s.address) {
            sites_by_fn.entry(func.start).or_default().push(s);
        }
    }

    let mut sda_by_fn: BTreeMap<u64, Vec<(u64, u64)>> = BTreeMap::new();
    for xr in &sda.xrefs {
        if let Some(func) = analysis.function(xr.insn_address) {
            sda_by_fn
                .entry(func.start)
                .or_default()
                .push((xr.insn_address, calibration_va(analysis, xr.normalized_va)));
        }
    }

    let mut result: BTreeMap<u64, Vec<RefSite>> = BTreeMap::new();
    for func in &analysis.functions {
        let rows = &analysis.instructions[analysis.instruction_range(func.start, func.end)];
        if rows.is_empty() {
            continue;
        }
        let window_at = |insn_va: u64| -> Vec<String> {
            let idx = rows.partition_point(|r| r.address < insn_va);
            let lo = idx.saturating_sub(1);
            let hi = (idx + 2).min(rows.len());
            rows[lo..hi].iter().map(|r| r.mnemonic.clone()).collect()
        };

        let mut raw_refs: Vec<RawRefEntry> = Vec::new();
        for r in analysis.outgoing(func.start, func.end) {
            if r.kind == ReferenceKind::Data {
                let va = calibration_va(analysis, r.to);
                if is_writable_va(analysis, va).is_some() {
                    raw_refs.push((r.from, va, RefKind::DataXref, None, None));
                }
            }
        }

        // Literal pool dereferences & movw/movt immediate materializations
        let mut movw_lo: BTreeMap<String, (u64, usize)> = BTreeMap::new();
        for (idx, row) in rows.iter().enumerate() {
            if let Some(pool) = row.data_target
                && (row.mnemonic.starts_with("ldr") || row.mnemonic == "l.lwz")
                && let Some(word) = read_word32_va(analysis, pool)
            {
                let va = calibration_va(analysis, u64::from(word));
                if is_writable_va(analysis, va).is_some() {
                    let (use_pc, width) = row
                        .operands
                        .split_once(',')
                        .map(|(dst, _)| {
                            mem_access_info(rows, idx, &zeus_core::arch::arm32_register(dst))
                        })
                        .unwrap_or((row.address, None));
                    raw_refs.push((use_pc, va, RefKind::LiteralPool, None, width));
                }
            }
            if matches!(
                row.mnemonic.as_str(),
                "mov" | "mov.w" | "movs" | "movw" | "movw.w"
            ) && let Some((dst, imm)) = row.operands.split_once(',')
                && let Some(lo) = parse_imm_tok(imm)
            {
                if lo >= 0x1000 {
                    let va = calibration_va(analysis, lo);
                    if is_writable_va(analysis, va).is_some() {
                        let (use_pc, width) =
                            mem_access_info(rows, idx, &zeus_core::arch::arm32_register(dst));
                        raw_refs.push((use_pc, va, RefKind::ImmLoad, None, width));
                    }
                }
                movw_lo.insert(zeus_core::arch::arm32_register(dst), (lo & 0xFFFF, idx));
            } else if matches!(row.mnemonic.as_str(), "movt" | "movt.w")
                && let Some((dst, imm)) = row.operands.split_once(',')
                && let Some(hi) = parse_imm_tok(imm)
                && let Some(&(lo, lo_idx)) = movw_lo.get(&zeus_core::arch::arm32_register(dst))
                && idx.saturating_sub(lo_idx) <= 24
            {
                let va = calibration_va(analysis, ((hi & 0xFFFF) << 16) | lo);
                if is_writable_va(analysis, va).is_some() {
                    let (use_pc, width) =
                        mem_access_info(rows, idx, &zeus_core::arch::arm32_register(dst));
                    raw_refs.push((use_pc, va, RefKind::ImmLoad, None, width));
                }
            }
        }

        if let Some(sx) = sda_by_fn.get(&func.start) {
            for &(insn_va, target_va) in sx {
                if is_writable_va(analysis, target_va).is_some() {
                    raw_refs.push((insn_va, target_va, RefKind::Sda, None, None));
                }
            }
        }

        if let Some(calls) = sites_by_fn.get(&func.start) {
            for (call_ord, site) in calls.iter().enumerate() {
                for (arg_slot, &arg) in site.arguments.iter().enumerate() {
                    let Some(ptr) = arg.map(|va| calibration_va(analysis, va)) else {
                        continue;
                    };
                    if is_writable_va(analysis, ptr).is_some() {
                        raw_refs.push((
                            site.address,
                            ptr,
                            RefKind::CallArg,
                            Some((call_ord, arg_slot)),
                            None,
                        ));
                    }
                }
            }
        }

        raw_refs.sort_by_key(|r| (r.0, r.1, r.3));
        raw_refs.dedup_by(|a, b| a.0 == b.0 && a.1 == b.1 && a.3 == b.3);
        let total = raw_refs.len();
        let sites: Vec<RefSite> = raw_refs
            .into_iter()
            .enumerate()
            .map(
                |(ord, (insn_va, target_va, kind, call_slot, access_width))| RefSite {
                    target_va,
                    kind,
                    ordinal: ord,
                    total_in_fn: total,
                    call_slot,
                    window_mnems: window_at(insn_va),
                    writable_target: is_writable_va(analysis, target_va).unwrap_or(false),
                    access_width,
                },
            )
            .collect();
        if !sites.is_empty() {
            result.insert(func.start, sites);
        }
    }
    result
}

fn decode_characteristic_values(
    analysis: &Analysis,
    db: &A2lDatabase,
    ch: &A2lCharacteristic,
    base_va: u64,
) -> Option<(A2lDataType, Endian, usize, Vec<f64>)> {
    let module = ch.module.as_deref();
    let layout = db.record_layout_in(module, &ch.record_layout)?;
    let endian = ch
        .byte_order
        .or_else(|| db.byte_order_in(module))
        .unwrap_or(analysis.layout.endian);
    let mut cursor = calibration_va(analysis, base_va);
    let mut counts = [1usize; 3];
    for (i, ax) in ch.axes.iter().enumerate().take(3) {
        counts[i] = usize::try_from(ax.max_pts).ok()?;
    }
    for field in &layout.fields {
        cursor = db.align_field(layout, field.datatype, cursor)?;
        match field.kind.as_str() {
            "RESERVED" => cursor = cursor.checked_add(field.datatype.width() as u64)?,
            "NO_AXIS_PTS_X" | "NO_AXIS_PTS_Y" | "NO_AXIS_PTS_Z" => {
                let idx = match field.kind.as_str() {
                    "NO_AXIS_PTS_X" => 0,
                    "NO_AXIS_PTS_Y" => 1,
                    _ => 2,
                };
                if let Some(b) = read_bytes_va(analysis, cursor, field.datatype.width())
                    && let Some(raw) = field.datatype.decode(&b, endian)
                    && raw >= 1.0
                    && raw <= counts[idx] as f64
                {
                    counts[idx] = raw as usize;
                }
                cursor = cursor.checked_add(field.datatype.width() as u64)?;
            }
            "AXIS_PTS_X" | "AXIS_PTS_Y" | "AXIS_PTS_Z" => {
                let idx = match field.kind.as_str() {
                    "AXIS_PTS_X" => 0,
                    "AXIS_PTS_Y" => 1,
                    _ => 2,
                };
                cursor = cursor.checked_add((counts[idx] * field.datatype.width()) as u64)?;
            }
            "FNC_VALUES" => {
                let n = counts[0]
                    .saturating_mul(counts[1])
                    .saturating_mul(counts[2]);
                if n == 0 || n > 65_536 {
                    return None;
                }
                let bytes = read_bytes_va(analysis, cursor, n * field.datatype.width())?;
                let vals: Option<Vec<f64>> = bytes
                    .chunks_exact(field.datatype.width())
                    .map(|c| field.datatype.decode(c, endian))
                    .collect();
                let vals = vals?;
                let total_bytes = (cursor - calibration_va(analysis, base_va)) as usize
                    + n * field.datatype.width();
                return Some((field.datatype, endian, total_bytes, vals));
            }
            _ => return None,
        }
    }
    None
}

fn decode_axis_values(
    analysis: &Analysis,
    db: &A2lDatabase,
    module: Option<&str>,
    record_layout: &str,
    max_pts: u32,
    byte_order: Option<Endian>,
    base_va: u64,
) -> Option<(A2lDataType, Endian, usize, Vec<f64>)> {
    let layout = db.record_layout_in(module, record_layout)?;
    let endian = byte_order
        .or_else(|| db.byte_order_in(module))
        .unwrap_or(analysis.layout.endian);
    let mut cursor = calibration_va(analysis, base_va);
    let mut count = usize::try_from(max_pts).ok()?;
    for field in &layout.fields {
        cursor = db.align_field(layout, field.datatype, cursor)?;
        match field.kind.as_str() {
            "RESERVED" => cursor = cursor.checked_add(field.datatype.width() as u64)?,
            "NO_AXIS_PTS_X" => {
                if let Some(b) = read_bytes_va(analysis, cursor, field.datatype.width())
                    && let Some(raw) = field.datatype.decode(&b, endian)
                    && raw >= 1.0
                    && raw <= count as f64
                {
                    count = raw as usize;
                }
                cursor = cursor.checked_add(field.datatype.width() as u64)?;
            }
            "AXIS_PTS_X" | "FNC_VALUES" => {
                let bytes = read_bytes_va(analysis, cursor, count * field.datatype.width())?;
                let vals: Option<Vec<f64>> = bytes
                    .chunks_exact(field.datatype.width())
                    .map(|c| field.datatype.decode(c, endian))
                    .collect();
                let total_bytes = (cursor - calibration_va(analysis, base_va)) as usize
                    + count * field.datatype.width();
                return Some((field.datatype, endian, total_bytes, vals?));
            }
            _ => return None,
        }
    }
    None
}

fn value_profile_similarity(a: &[f64], b: &[f64]) -> f64 {
    if a.len() != b.len() || a.is_empty() {
        return 0.0;
    }
    if a == b {
        return 1.0;
    }
    let n = a.len() as f64;
    let mean_a = a.iter().sum::<f64>() / n;
    let mean_b = b.iter().sum::<f64>() / n;
    let mut num = 0.0;
    let mut den_a = 0.0;
    let mut den_b = 0.0;
    let mut abs_diff = 0.0;
    let mut scale = 0.0;
    for (&x, &y) in a.iter().zip(b) {
        if !x.is_finite() || !y.is_finite() {
            return 0.0;
        }
        let dx = x - mean_a;
        let dy = y - mean_b;
        num += dx * dy;
        den_a += dx * dx;
        den_b += dy * dy;
        abs_diff += (x - y).abs();
        scale += x.abs().max(y.abs()).max(1e-6);
    }
    let rel_l1 = (abs_diff / scale.max(1e-6)).min(1.0);
    let corr = if den_a > 1e-12 && den_b > 1e-12 {
        (num / (den_a * den_b).sqrt()).clamp(0.0, 1.0)
    } else if rel_l1 < 0.15 {
        1.0
    } else {
        0.0
    };
    let base = 0.55 * corr + 0.45 * (1.0 - rel_l1);
    let mag_gate = 0.30 + 0.70 * (1.0 - rel_l1);
    (base * mag_gate).clamp(0.0, 0.99)
}

fn axis_monotonic_dir(vals: &[f64]) -> i8 {
    if vals.len() < 2 {
        return 0;
    }
    let mut dir = 0i8;
    for w in vals.windows(2) {
        let d = w[1] - w[0];
        if d.abs() > 1e-9 {
            let s = if d > 0.0 { 1 } else { -1 };
            if dir == 0 {
                dir = s;
            } else if dir != s {
                return 0;
            }
        }
    }
    dir
}

/// Exact maximum-weight exclusive bipartite matching where unmatched nodes are allowed.
/// Returns `match_l[left_idx] = Some(right_idx)` for matched pairs.
fn max_weight_bipartite_match(
    left_count: usize,
    right_count: usize,
    edges: &[Vec<(usize, f64)>],
) -> Vec<Option<usize>> {
    let mut match_l: Vec<Option<usize>> = vec![None; left_count];
    let mut match_r: Vec<Option<usize>> = vec![None; right_count];
    let eps = 1e-11;

    for start_l in 0..left_count {
        if edges[start_l].is_empty() {
            continue;
        }
        let mut dist_l = vec![f64::NEG_INFINITY; left_count];
        let mut dist_r = vec![f64::NEG_INFINITY; right_count];
        let mut parent_l: Vec<Option<usize>> = vec![None; right_count];
        let mut in_queue = vec![false; left_count];
        let mut queue = std::collections::VecDeque::new();
        let mut relax_steps = 0usize;
        let max_steps = (left_count + right_count + 1) * (left_count + 2);

        dist_l[start_l] = 0.0;
        queue.push_back(start_l);
        in_queue[start_l] = true;

        while let Some(u) = queue.pop_front() {
            in_queue[u] = false;
            let base = dist_l[u];
            for &(r, w) in &edges[u] {
                if w <= 0.0 {
                    continue;
                }
                let cand = base + w;
                if cand > dist_r[r] + eps {
                    dist_r[r] = cand;
                    parent_l[r] = Some(u);
                    if let Some(prev_u) = match_r[r]
                        && let Some(&(_, prev_w)) = edges[prev_u].iter().find(|&&(rr, _)| rr == r)
                    {
                        let back = cand - prev_w;
                        if back > dist_l[prev_u] + eps && relax_steps < max_steps {
                            dist_l[prev_u] = back;
                            relax_steps += 1;
                            if !in_queue[prev_u] {
                                queue.push_back(prev_u);
                                in_queue[prev_u] = true;
                            }
                        }
                    }
                }
            }
        }

        let mut best_gain = 0.0_f64;
        let mut best_r: Option<usize> = None;
        let mut evict_l: Option<usize> = None;
        for r in 0..right_count {
            if match_r[r].is_none() && dist_r[r] > best_gain + eps {
                best_gain = dist_r[r];
                best_r = Some(r);
                evict_l = None;
            }
        }
        for (l, &d) in dist_l.iter().enumerate() {
            if l != start_l && match_l[l].is_some() && d > best_gain + eps {
                best_gain = d;
                evict_l = Some(l);
                best_r = None;
            }
        }

        if let Some(l_evict) = evict_l {
            let mut cr = match_l[l_evict];
            match_l[l_evict] = None;
            while let Some(r) = cr {
                let Some(l) = parent_l[r] else {
                    break;
                };
                let old_r = match_l[l];
                match_l[l] = Some(r);
                match_r[r] = Some(l);
                cr = old_r;
            }
        } else if let Some(end_r) = best_r {
            let mut cr = Some(end_r);
            while let Some(r) = cr {
                let Some(l) = parent_l[r] else {
                    break;
                };
                let old_r = match_l[l];
                match_l[l] = Some(r);
                match_r[r] = Some(l);
                cr = old_r;
            }
        }
    }
    match_l
}

fn compute_value_delta(v1_vals: &[f64], v2_vals: &[f64]) -> ValueDeltaSummary {
    let n = v1_vals.len().min(v2_vals.len());
    if n == 0 {
        return ValueDeltaSummary::default();
    }
    let mut changed = 0usize;
    let mut max_abs = 0.0_f64;
    let mut sum_abs = 0.0_f64;
    let mut max_pct = 0.0_f64;
    for (&a, &b) in v1_vals[..n].iter().zip(&v2_vals[..n]) {
        let d = (b - a).abs();
        if d > 1e-6 {
            changed += 1;
        }
        max_abs = max_abs.max(d);
        sum_abs += d;
        let denom = a.abs().max(1e-9);
        if a.abs() > 1e-9 {
            max_pct = max_pct.max((d / denom) * 100.0);
        }
    }
    ValueDeltaSummary {
        compared_cells: n,
        changed_cells: changed,
        max_abs_delta: max_abs,
        mean_abs_delta: sum_abs / n as f64,
        max_pct_delta: max_pct,
    }
}

fn window_similarity(a: &[String], b: &[String]) -> f64 {
    if a.is_empty() || b.is_empty() {
        return 0.0;
    }
    let sa: BTreeSet<&str> = a.iter().map(String::as_str).collect();
    let sb: BTreeSet<&str> = b.iter().map(String::as_str).collect();
    let inter = sa.intersection(&sb).count() as f64;
    let uni = sa.union(&sb).count().max(1) as f64;
    inter / uni
}

fn fallback_ro_scan(
    v1_vals: &[f64],
    datatype: A2lDataType,
    endian: Endian,
    total_bytes: usize,
    v2: &Analysis,
    v2_maps: &CalibrationReport,
) -> Vec<(u64, f64)> {
    let mut candidates: BTreeMap<u64, f64> = BTreeMap::new();
    let elem_w = datatype.width();
    let unit = u64::from(v2.layout.address_unit_bytes().max(1));
    let header_bytes = total_bytes.saturating_sub(v1_vals.len() * elem_w);

    // 1. Check blind-discovered v2 maps first
    for m in &v2_maps.maps {
        if m.nx * m.ny * m.nz == v1_vals.len()
            && let Some(vals_va) = m.values_va
            && let Some(bytes) = read_bytes_va(v2, vals_va, v1_vals.len() * elem_w)
            && let Some(v2_vals) = bytes
                .chunks_exact(elem_w)
                .map(|c| datatype.decode(c, endian))
                .collect::<Option<Vec<_>>>()
        {
            let sim = value_profile_similarity(v1_vals, &v2_vals);
            if sim >= 0.72 {
                let va = if header_bytes == 0 {
                    vals_va
                } else {
                    m.address
                };
                candidates
                    .entry(va)
                    .and_modify(|s| *s = s.max(sim))
                    .or_insert(sim);
            }
        }
    }

    // 2. Scan v2 read-only sections at aligned offsets
    let step = elem_w.max(2);
    for sec in &v2.layout.sections {
        if sec.writable || sec.executable || sec.group.contains("Mirror") {
            continue;
        }
        let payload = &v2.bytes[v2.layout.slice.clone()];
        let bytes = sec.bytes(payload);
        if bytes.len() < total_bytes {
            continue;
        }
        let limit = bytes.len().min(512 * 1024);
        let mut off = 0usize;
        while off + total_bytes <= limit {
            let val_slice = &bytes[off + header_bytes..off + total_bytes];
            if let Some(v2_vals) = val_slice
                .chunks_exact(elem_w)
                .map(|c| datatype.decode(c, endian))
                .collect::<Option<Vec<_>>>()
            {
                let sim = value_profile_similarity(v1_vals, &v2_vals);
                if sim >= 0.85 {
                    let va = sec.address + (off as u64) / unit;
                    candidates
                        .entry(va)
                        .and_modify(|s| *s = s.max(sim))
                        .or_insert(sim);
                    off += total_bytes;
                    continue;
                }
            }
            off += step;
        }
    }

    let mut ranked: Vec<(u64, f64)> = candidates.into_iter().collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
    ranked
}

/// Port `CHARACTERISTIC`, `AXIS_PTS`, and `MEASUREMENT` addresses from ECU SW v1.0 (+ `.a2l`)
/// onto a stripped / recompiled ECU SW v2.0 binary.
pub fn migrate_a2l(v1: &Analysis, v1_a2l: &A2lDatabase, v2: &Analysis) -> A2lMigrationReport {
    let sda1 = recover_sda_and_xrefs(v1);
    let sda2 = recover_sda_and_xrefs(v2);
    let cal1 = discover_calibration_maps(v1, Some(&sda1), Some(v1_a2l));
    let cal2 = discover_calibration_maps(v2, Some(&sda2), None);

    let fn_matches = match_functions(v1, v2);
    let fn_map: BTreeMap<u64, (u64, f64)> = fn_matches
        .iter()
        .map(|m| (m.v1_addr, (m.v2_addr, m.similarity)))
        .collect();

    let refs_v1 = extract_function_refs(v1, &sda1, &cal1);
    let refs_v2 = extract_function_refs(v2, &sda2, &cal2);

    let v1_map_by_addr: BTreeMap<u64, _> = cal1.maps.iter().map(|m| (m.address, m)).collect();
    let v2_map_by_addr: BTreeMap<u64, _> = cal2
        .maps
        .iter()
        .flat_map(|m| {
            let mut keys = vec![(m.address, m)];
            if let Some(v) = m.values_va {
                keys.push((v, m));
            }
            keys
        })
        .collect();

    struct Vote {
        score: f64,
        fn1: u64,
        fn2: u64,
        best_kind: RefKind,
        slot_matched: bool,
    }

    #[derive(Clone)]
    struct CandChoice {
        va: u64,
        raw_score: f64,
        conf: f64,
        method: A2lMigrationMethod,
        fn1: Option<u64>,
        fn2: Option<u64>,
        from_fallback: bool,
    }

    let mut entries = Vec::new();
    let mut ch_addrs: BTreeMap<(Option<String>, String), u64> = BTreeMap::new();
    let mut ax_addrs: BTreeMap<(Option<String>, String), u64> = BTreeMap::new();
    let mut meas_addrs: BTreeMap<(Option<String>, String), u64> = BTreeMap::new();

    // Helper: score v2 candidate addresses from matched function references.
    // Deduplicates multiple reference sightings within each matched (fn1, fn2) pair
    // by taking the max pair_score rather than double-counting.
    let code_vote = |target_vas: &[u64],
                     expected_writable: Option<bool>,
                     v1_vals: Option<&[f64]>,
                     decode_dt: Option<(A2lDataType, Endian, usize)>,
                     is_axis: bool,
                     expected_width: Option<u8>| {
        let mut votes: BTreeMap<u64, Vote> = BTreeMap::new();
        for (&fn1, sites1) in &refs_v1 {
            let Some(&(fn2, fn_sim)) = fn_map.get(&fn1) else {
                continue;
            };
            let Some(sites2) = refs_v2.get(&fn2) else {
                continue;
            };
            let mut fn_best: BTreeMap<u64, Vote> = BTreeMap::new();
            for s1 in sites1 {
                if !target_vas.contains(&s1.target_va) {
                    continue;
                }
                for s2 in sites2 {
                    if let Some(w) = expected_writable
                        && s2.writable_target != w
                    {
                        continue;
                    }
                    let ord1 = s1.ordinal as f64 / s1.total_in_fn.max(1) as f64;
                    let ord2 = s2.ordinal as f64 / s2.total_in_fn.max(1) as f64;
                    let ord_sim = (1.0 - (ord1 - ord2).abs()).clamp(0.0, 1.0);
                    let w_sim = window_similarity(&s1.window_mnems, &s2.window_mnems);
                    let kind_bonus = if s1.kind == s2.kind { 0.15 } else { 0.0 };
                    let (slot_bonus, slot_matched) = match (s1.call_slot, s2.call_slot) {
                        (Some((c1, a1)), Some((c2, a2))) if c1 == c2 && a1 == a2 => (0.50, true),
                        (Some((_, a1)), Some((_, a2))) if a1 == a2 => (0.30, true),
                        _ => (0.0, false),
                    };
                    let mut pair_score =
                        fn_sim + ord_sim * 0.25 + w_sim * 0.20 + kind_bonus + slot_bonus;
                    if let (Some(ew), Some(w2)) =
                        (expected_width.or(s1.access_width), s2.access_width)
                    {
                        if ew == w2 {
                            pair_score += 0.45;
                        } else {
                            pair_score -= 0.65;
                        }
                    }
                    if let (Some(vals1), Some((dt, endian, total_bytes))) = (v1_vals, decode_dt) {
                        let header = total_bytes.saturating_sub(vals1.len() * dt.width());
                        let read_va = if header > 0
                            && v2_map_by_addr.get(&s2.target_va).is_some_and(|m| {
                                m.values_va == Some(s2.target_va) && m.address != s2.target_va
                            }) {
                            s2.target_va
                        } else {
                            s2.target_va + header as u64
                        };
                        if let Some(b2) = read_bytes_va(v2, read_va, vals1.len() * dt.width())
                            && let Some(vals2) = b2
                                .chunks_exact(dt.width())
                                .map(|c| dt.decode(c, endian))
                                .collect::<Option<Vec<_>>>()
                        {
                            let vs = value_profile_similarity(vals1, &vals2);
                            pair_score += vs * 1.30;
                            if vs < 0.30 {
                                pair_score -= 0.75;
                            }
                            if is_axis {
                                let d1 = axis_monotonic_dir(vals1);
                                let d2 = axis_monotonic_dir(&vals2);
                                if d1 != 0 && d1 != d2 {
                                    pair_score -= 0.35;
                                }
                            }
                        }
                        if let Some(m2) = v2_map_by_addr.get(&s2.target_va) {
                            let m_cells = m2.nx.saturating_mul(m2.ny).saturating_mul(m2.nz);
                            if is_axis {
                                if [
                                    m2.x_axis_va.map(|_| m2.nx),
                                    m2.y_axis_va.map(|_| m2.ny),
                                    m2.z_axis_va.map(|_| m2.nz),
                                ]
                                .into_iter()
                                .flatten()
                                .any(|len| len == vals1.len())
                                    || m_cells == vals1.len()
                                {
                                    pair_score += 0.20;
                                }
                            } else if m_cells == vals1.len() {
                                pair_score += 0.20;
                            } else if m_cells > 0 {
                                pair_score -= 0.35;
                            }
                        }
                    }
                    fn_best
                        .entry(s2.target_va)
                        .and_modify(|v| {
                            if pair_score > v.score {
                                v.score = pair_score;
                                v.best_kind = s1.kind;
                            }
                            if slot_matched {
                                v.slot_matched = true;
                            }
                        })
                        .or_insert(Vote {
                            score: pair_score,
                            fn1,
                            fn2,
                            best_kind: s1.kind,
                            slot_matched,
                        });
                }
            }
            for (va2, bv) in fn_best {
                votes
                    .entry(va2)
                    .and_modify(|v| {
                        v.score += bv.score;
                        if bv.slot_matched {
                            v.slot_matched = true;
                        }
                    })
                    .or_insert(bv);
            }
        }
        let min_score = if v1_vals.is_some() { 0.65 } else { 0.55 };
        let mut ranked: Vec<(u64, Vote)> = votes
            .into_iter()
            .filter(|(_, v)| v.score >= min_score)
            .collect();
        ranked.sort_by(|a, b| b.1.score.total_cmp(&a.1.score).then_with(|| a.0.cmp(&b.0)));
        ranked
    };

    // Helper: solve exclusive 1-to-1 bipartite assignment across distinct `old_va` groups.
    let solve_group_assignment = |groups: &[(u64, Vec<CandChoice>)]| -> Vec<Option<CandChoice>> {
        let mut right_vas: Vec<u64> = groups
            .iter()
            .flat_map(|(_, cands)| cands.iter().map(|c| c.va))
            .collect();
        right_vas.sort_unstable();
        right_vas.dedup();
        let right_idx: BTreeMap<u64, usize> = right_vas
            .iter()
            .enumerate()
            .map(|(i, &va)| (va, i))
            .collect();
        let edges: Vec<Vec<(usize, f64)>> = groups
            .iter()
            .map(|(_, cands)| {
                cands
                    .iter()
                    .filter_map(|c| {
                        let r = *right_idx.get(&c.va)?;
                        (c.raw_score > 0.0).then_some((r, c.raw_score))
                    })
                    .collect()
            })
            .collect();
        let matched_r = max_weight_bipartite_match(groups.len(), right_vas.len(), &edges);
        matched_r
            .into_iter()
            .enumerate()
            .map(|(g_idx, opt_r)| {
                let r = opt_r?;
                let va = right_vas[r];
                groups[g_idx].1.iter().find(|c| c.va == va).cloned()
            })
            .collect()
    };

    // 1. Collect candidate lists for CHARACTERISTIC and AXIS_PTS entries, then assign 1-to-1
    // across distinct `old_va`s so no two unrelated symbols collapse onto the same v2 address.
    struct PendingCalItem {
        is_char: bool,
        idx: usize,
        old_va: u64,
        cands: Vec<CandChoice>,
        preset_ambiguous: Vec<u64>,
        decoded1: Option<(A2lDataType, Endian, usize, Vec<f64>)>,
    }

    let mut pending_cal: Vec<PendingCalItem> = Vec::new();

    for (idx, ch) in v1_a2l.characteristics.iter().enumerate() {
        let old_va = calibration_va(v1, ch.address);
        let decoded1 = decode_characteristic_values(v1, v1_a2l, ch, old_va);
        let mut target_vas = vec![old_va];
        let mut header_delta = 0u64;
        if let Some(m1) = v1_map_by_addr.get(&old_va)
            && let Some(v_va) = m1.values_va
            && v_va > old_va
        {
            target_vas.push(v_va);
            header_delta = v_va - old_va;
        }
        let expected_writable = is_writable_va(v1, old_va);
        let v1_vals_ref = decoded1.as_ref().map(|d| d.3.as_slice());
        let decode_meta = decoded1.as_ref().map(|d| (d.0, d.1, d.2));

        let ranked = code_vote(
            &target_vas,
            expected_writable,
            v1_vals_ref,
            decode_meta,
            false,
            decode_meta.map(|d| d.0.width() as u8),
        );
        let mut cands: Vec<CandChoice> = Vec::new();
        let mut seen_va = BTreeSet::new();
        for (va, vote) in &ranked {
            let adj_va = if header_delta > 0
                && v2_map_by_addr
                    .get(va)
                    .is_some_and(|m| m.values_va == Some(*va) && m.address != *va)
            {
                va.saturating_sub(header_delta)
            } else {
                *va
            };
            if seen_va.insert(adj_va) {
                let method = if vote.slot_matched {
                    A2lMigrationMethod::CallSiteArgMatch
                } else if vote.best_kind == RefKind::Sda {
                    A2lMigrationMethod::SdaXrefMatch
                } else {
                    A2lMigrationMethod::FunctionXrefMatch
                };
                cands.push(CandChoice {
                    va: adj_va,
                    raw_score: vote.score,
                    conf: (vote.score / 2.8).clamp(0.70, 0.99),
                    method,
                    fn1: Some(vote.fn1),
                    fn2: Some(vote.fn2),
                    from_fallback: false,
                });
            }
        }

        let mut preset_ambiguous = Vec::new();
        if cands.is_empty()
            && expected_writable == Some(false)
            && let Some((dt, endian, total_bytes, ref vals1)) = decoded1
        {
            let fb = fallback_ro_scan(vals1, dt, endian, total_bytes, v2, &cal2);
            if let Some(&(_, s1)) = fb.first()
                && fb.get(1).is_some_and(|&(_, s2)| (s1 - s2).abs() <= 0.04)
            {
                preset_ambiguous = fb.iter().take(4).map(|&(va, _)| va).collect();
            } else {
                for &(va, s) in fb.iter().take(6) {
                    if seen_va.insert(va) {
                        cands.push(CandChoice {
                            va,
                            raw_score: s * 0.85,
                            conf: s.clamp(0.65, 0.96),
                            method: A2lMigrationMethod::DataSignatureMatch,
                            fn1: None,
                            fn2: None,
                            from_fallback: true,
                        });
                    }
                }
            }
        }

        pending_cal.push(PendingCalItem {
            is_char: true,
            idx,
            old_va,
            cands,
            preset_ambiguous,
            decoded1,
        });
    }

    for (idx, ax) in v1_a2l.axis_pts.iter().enumerate() {
        let old_va = calibration_va(v1, ax.address);
        let decoded1 = decode_axis_values(
            v1,
            v1_a2l,
            ax.module.as_deref(),
            &ax.record_layout,
            ax.max_pts,
            ax.byte_order,
            old_va,
        );
        let expected_writable = is_writable_va(v1, old_va);
        let v1_vals_ref = decoded1.as_ref().map(|d| d.3.as_slice());
        let decode_meta = decoded1.as_ref().map(|d| (d.0, d.1, d.2));

        let ranked = code_vote(
            &[old_va],
            expected_writable,
            v1_vals_ref,
            decode_meta,
            true,
            decode_meta.map(|d| d.0.width() as u8),
        );
        let mut cands: Vec<CandChoice> = ranked
            .iter()
            .map(|(va, vote)| {
                let method = if vote.slot_matched {
                    A2lMigrationMethod::CallSiteArgMatch
                } else if vote.best_kind == RefKind::Sda {
                    A2lMigrationMethod::SdaXrefMatch
                } else {
                    A2lMigrationMethod::FunctionXrefMatch
                };
                CandChoice {
                    va: *va,
                    raw_score: vote.score,
                    conf: (vote.score / 2.8).clamp(0.70, 0.99),
                    method,
                    fn1: Some(vote.fn1),
                    fn2: Some(vote.fn2),
                    from_fallback: false,
                }
            })
            .collect();

        let mut preset_ambiguous = Vec::new();
        if cands.is_empty()
            && expected_writable == Some(false)
            && let Some((dt, endian, total_bytes, ref vals1)) = decoded1
        {
            let fb = fallback_ro_scan(vals1, dt, endian, total_bytes, v2, &cal2);
            if let Some(&(_, s1)) = fb.first()
                && fb.get(1).is_some_and(|&(_, s2)| (s1 - s2).abs() <= 0.04)
            {
                preset_ambiguous = fb.iter().take(4).map(|&(va, _)| va).collect();
            } else {
                for &(va, s) in fb.iter().take(6) {
                    cands.push(CandChoice {
                        va,
                        raw_score: s * 0.85,
                        conf: s.clamp(0.65, 0.96),
                        method: A2lMigrationMethod::DataSignatureMatch,
                        fn1: None,
                        fn2: None,
                        from_fallback: true,
                    });
                }
            }
        }

        pending_cal.push(PendingCalItem {
            is_char: false,
            idx,
            old_va,
            cands,
            preset_ambiguous,
            decoded1,
        });
    }

    // Group active (non-preset-ambiguous) items by distinct `old_va` for 1-to-1 assignment.
    let mut cal_group_map: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (item_pos, item) in pending_cal.iter().enumerate() {
        if item.preset_ambiguous.is_empty() && !item.cands.is_empty() {
            cal_group_map.entry(item.old_va).or_default().push(item_pos);
        }
    }
    let cal_groups: Vec<(u64, Vec<CandChoice>)> = cal_group_map
        .iter()
        .map(|(&old_va, item_indices)| {
            let mut merged: BTreeMap<u64, CandChoice> = BTreeMap::new();
            for &pos in item_indices {
                for c in &pending_cal[pos].cands {
                    merged
                        .entry(c.va)
                        .and_modify(|prev| {
                            if c.raw_score > prev.raw_score {
                                *prev = c.clone();
                            }
                        })
                        .or_insert_with(|| c.clone());
                }
            }
            let mut list: Vec<CandChoice> = merged.into_values().collect();
            list.sort_by(|a, b| {
                b.raw_score
                    .total_cmp(&a.raw_score)
                    .then_with(|| a.va.cmp(&b.va))
            });
            (old_va, list)
        })
        .collect();
    let cal_assigned = solve_group_assignment(&cal_groups);
    let mut claimed_v2_cal = BTreeSet::new();
    for ch_opt in cal_assigned.iter().flatten() {
        claimed_v2_cal.insert(ch_opt.va);
    }

    let mut chosen_by_item: Vec<Option<CandChoice>> = vec![None; pending_cal.len()];
    let mut tied_ambig_by_item: Vec<Vec<u64>> = pending_cal
        .iter()
        .map(|item| item.preset_ambiguous.clone())
        .collect();

    for ((&old_va, item_indices), assigned_opt) in cal_group_map.iter().zip(cal_assigned) {
        let _ = old_va;
        let Some(chosen) = assigned_opt else {
            continue;
        };
        let group_cands = &cal_groups
            .iter()
            .find(|(va, _)| *va == old_va)
            .expect("group exists")
            .1;
        let tol = if chosen.from_fallback { 0.04 } else { 0.03 };
        let has_unclaimed_tie = group_cands.iter().any(|other| {
            other.va != chosen.va
                && !claimed_v2_cal.contains(&other.va)
                && (chosen.raw_score - other.raw_score).abs() < tol
        });
        if has_unclaimed_tie {
            let cands_list: Vec<u64> = group_cands.iter().take(4).map(|c| c.va).collect();
            for &pos in item_indices {
                tied_ambig_by_item[pos] = cands_list.clone();
            }
        } else {
            for &pos in item_indices {
                chosen_by_item[pos] = Some(chosen.clone());
            }
        }
    }

    // Materialize CHARACTERISTIC entries first so SharedAxisPropagation can use ch_addrs
    for (item_pos, item) in pending_cal.iter().enumerate() {
        if !item.is_char {
            continue;
        }
        let ch = &v1_a2l.characteristics[item.idx];
        let (status, new_addr, confidence, method, fn1, fn2, value_delta, note) =
            if let Some(ref c) = chosen_by_item[item_pos] {
                ch_addrs.insert((ch.module.clone(), ch.name.clone()), c.va);
                let delta = item.decoded1.as_ref().and_then(|d| {
                    let (_, _, _, v2_vals) = decode_characteristic_values(v2, v1_a2l, ch, c.va)?;
                    Some(compute_value_delta(&d.3, &v2_vals))
                });
                (
                    A2lMigrationStatus::Migrated,
                    Some(c.va),
                    c.conf,
                    c.method,
                    c.fn1,
                    c.fn2,
                    delta,
                    None,
                )
            } else if !tied_ambig_by_item[item_pos].is_empty() {
                (
                    A2lMigrationStatus::Ambiguous,
                    None,
                    0.50,
                    A2lMigrationMethod::DataSignatureMatch,
                    None,
                    None,
                    None,
                    Some("Multiple indistinguishable v2 candidates found.".into()),
                )
            } else {
                (
                    A2lMigrationStatus::Unmatched,
                    None,
                    0.0,
                    A2lMigrationMethod::Unmatched,
                    None,
                    None,
                    None,
                    Some("No matching code xref or data signature in v2.".into()),
                )
            };

        entries.push(A2lMigrationEntry {
            name: ch.name.clone(),
            module: ch.module.clone(),
            kind: A2lEntryKind::Characteristic,
            a2l_type: ch.kind.clone(),
            old_addr: ch.address,
            new_addr,
            confidence,
            method,
            matched_function_v1: fn1,
            matched_function_v2: fn2,
            status,
            candidate_addrs: tied_ambig_by_item[item_pos].clone(),
            value_delta,
            note,
        });
    }

    // Materialize AXIS_PTS entries (preserving SharedAxisPropagation rescue for unmatched items)
    for (item_pos, item) in pending_cal.iter().enumerate() {
        if item.is_char {
            continue;
        }
        let ax = &v1_a2l.axis_pts[item.idx];
        let mut chosen = chosen_by_item[item_pos].clone();
        let ambig = &tied_ambig_by_item[item_pos];

        if chosen.is_none() && ambig.is_empty() {
            for ch in &v1_a2l.characteristics {
                if ch.module != ax.module {
                    continue;
                }
                let Some(slot) = ch
                    .axes
                    .iter()
                    .position(|d| d.axis_pts_ref.as_deref() == Some(ax.name.as_str()))
                else {
                    continue;
                };
                let Some(&ch_v2_va) = ch_addrs.get(&(ch.module.clone(), ch.name.clone())) else {
                    continue;
                };
                if let Some(m2) = v2_map_by_addr.get(&ch_v2_va) {
                    let ax_va = match slot {
                        0 => m2.axis_count_addresses[0].or(m2.x_axis_va),
                        1 => m2.axis_count_addresses[1].or(m2.y_axis_va),
                        _ => m2.axis_count_addresses[2].or(m2.z_axis_va),
                    };
                    if let Some(va2) = ax_va
                        && claimed_v2_cal.insert(va2)
                    {
                        chosen = Some(CandChoice {
                            va: va2,
                            raw_score: 2.5,
                            conf: 0.92,
                            method: A2lMigrationMethod::SharedAxisPropagation,
                            fn1: None,
                            fn2: None,
                            from_fallback: false,
                        });
                        break;
                    }
                }
            }
        }

        let (status, new_addr, confidence, method, fn1, fn2, value_delta, note) =
            if let Some(c) = chosen {
                ax_addrs.insert((ax.module.clone(), ax.name.clone()), c.va);
                let delta = item.decoded1.as_ref().and_then(|d| {
                    let (_, _, _, v2_vals) = decode_axis_values(
                        v2,
                        v1_a2l,
                        ax.module.as_deref(),
                        &ax.record_layout,
                        ax.max_pts,
                        ax.byte_order,
                        c.va,
                    )?;
                    Some(compute_value_delta(&d.3, &v2_vals))
                });
                (
                    A2lMigrationStatus::Migrated,
                    Some(c.va),
                    c.conf,
                    c.method,
                    c.fn1,
                    c.fn2,
                    delta,
                    None,
                )
            } else if !ambig.is_empty() {
                (
                    A2lMigrationStatus::Ambiguous,
                    None,
                    0.50,
                    A2lMigrationMethod::DataSignatureMatch,
                    None,
                    None,
                    None,
                    Some("Multiple indistinguishable v2 axis candidates found.".into()),
                )
            } else {
                (
                    A2lMigrationStatus::Unmatched,
                    None,
                    0.0,
                    A2lMigrationMethod::Unmatched,
                    None,
                    None,
                    None,
                    Some("No matching code xref or axis signature in v2.".into()),
                )
            };

        entries.push(A2lMigrationEntry {
            name: ax.name.clone(),
            module: ax.module.clone(),
            kind: A2lEntryKind::AxisPts,
            a2l_type: "AXIS_PTS".into(),
            old_addr: ax.address,
            new_addr,
            confidence,
            method,
            matched_function_v1: fn1,
            matched_function_v2: fn2,
            status,
            candidate_addrs: ambig.clone(),
            value_delta,
            note,
        });
    }

    // 3. Migrate MEASUREMENT entries (RAM / BSS / MMIO variables anchored by code xrefs,
    // assigned exclusively 1-to-1 across distinct `old_va`s)
    let mut meas_items: Vec<(usize, u64, Vec<CandChoice>)> = Vec::new();
    for (idx, meas) in v1_a2l.measurements.iter().enumerate() {
        if !meas.address_present {
            continue;
        }
        let old_va = calibration_va(v1, meas.address);
        let expected_writable = is_writable_va(v1, old_va);
        let expected_width = A2lDataType::from_asap2(&meas.datatype).map(|dt| dt.width() as u8);
        let ranked = code_vote(
            &[old_va],
            expected_writable,
            None,
            None,
            false,
            expected_width,
        );
        let cands = ranked
            .into_iter()
            .map(|(va, vote)| {
                let meth = if vote.best_kind == RefKind::Sda {
                    A2lMigrationMethod::SdaXrefMatch
                } else {
                    A2lMigrationMethod::FunctionXrefMatch
                };
                CandChoice {
                    va,
                    raw_score: vote.score,
                    conf: (vote.score / 1.8).clamp(0.70, 0.99),
                    method: meth,
                    fn1: Some(vote.fn1),
                    fn2: Some(vote.fn2),
                    from_fallback: false,
                }
            })
            .collect();
        meas_items.push((idx, old_va, cands));
    }

    let mut meas_group_map: BTreeMap<u64, Vec<usize>> = BTreeMap::new();
    for (pos, (_, old_va, cands)) in meas_items.iter().enumerate() {
        if !cands.is_empty() {
            meas_group_map.entry(*old_va).or_default().push(pos);
        }
    }
    let meas_groups: Vec<(u64, Vec<CandChoice>)> = meas_group_map
        .iter()
        .map(|(&old_va, positions)| {
            let mut merged: BTreeMap<u64, CandChoice> = BTreeMap::new();
            for &pos in positions {
                for c in &meas_items[pos].2 {
                    merged
                        .entry(c.va)
                        .and_modify(|prev| {
                            if c.raw_score > prev.raw_score {
                                *prev = c.clone();
                            }
                        })
                        .or_insert_with(|| c.clone());
                }
            }
            let mut list: Vec<CandChoice> = merged.into_values().collect();
            list.sort_by(|a, b| {
                b.raw_score
                    .total_cmp(&a.raw_score)
                    .then_with(|| a.va.cmp(&b.va))
            });
            (old_va, list)
        })
        .collect();
    let meas_assigned = solve_group_assignment(&meas_groups);
    let mut claimed_v2_meas = BTreeSet::new();
    for m_opt in meas_assigned.iter().flatten() {
        claimed_v2_meas.insert(m_opt.va);
    }
    let mut chosen_meas: Vec<Option<CandChoice>> = vec![None; meas_items.len()];
    let mut ambig_meas: Vec<Vec<u64>> = vec![Vec::new(); meas_items.len()];
    for ((&old_va, positions), assigned_opt) in meas_group_map.iter().zip(meas_assigned) {
        let Some(chosen) = assigned_opt else {
            continue;
        };
        let group_cands = &meas_groups
            .iter()
            .find(|(va, _)| *va == old_va)
            .expect("meas group exists")
            .1;
        let has_unclaimed_tie = group_cands.iter().any(|other| {
            other.va != chosen.va
                && !claimed_v2_meas.contains(&other.va)
                && (chosen.raw_score - other.raw_score).abs() < 0.03
        });
        if has_unclaimed_tie {
            let cands_list: Vec<u64> = group_cands.iter().take(4).map(|c| c.va).collect();
            for &pos in positions {
                ambig_meas[pos] = cands_list.clone();
            }
        } else {
            for &pos in positions {
                chosen_meas[pos] = Some(chosen.clone());
            }
        }
    }

    for (pos, &(idx, _, _)) in meas_items.iter().enumerate() {
        let meas = &v1_a2l.measurements[idx];
        let (status, new_addr, confidence, method, fn1, fn2, ambiguous_cands, note) =
            if let Some(ref c) = chosen_meas[pos] {
                meas_addrs.insert((meas.module.clone(), meas.name.clone()), c.va);
                (
                    A2lMigrationStatus::Migrated,
                    Some(c.va),
                    c.conf,
                    c.method,
                    c.fn1,
                    c.fn2,
                    Vec::new(),
                    None,
                )
            } else if !ambig_meas[pos].is_empty() {
                (
                    A2lMigrationStatus::Ambiguous,
                    None,
                    0.50,
                    A2lMigrationMethod::FunctionXrefMatch,
                    None,
                    None,
                    ambig_meas[pos].clone(),
                    Some("Multiple equally ranked v2 measurement addresses.".into()),
                )
            } else {
                (
                    A2lMigrationStatus::Unmatched,
                    None,
                    0.0,
                    A2lMigrationMethod::Unmatched,
                    None,
                    None,
                    Vec::new(),
                    Some("No matching code xref in v2.".into()),
                )
            };

        entries.push(A2lMigrationEntry {
            name: meas.name.clone(),
            module: meas.module.clone(),
            kind: A2lEntryKind::Measurement,
            a2l_type: meas.datatype.clone(),
            old_addr: meas.address,
            new_addr,
            confidence,
            method,
            matched_function_v1: fn1,
            matched_function_v2: fn2,
            status,
            candidate_addrs: ambiguous_cands,
            value_delta: None,
            note,
        });
    }

    let migrated_count = entries
        .iter()
        .filter(|e| e.status == A2lMigrationStatus::Migrated)
        .count();
    let ambiguous_count = entries
        .iter()
        .filter(|e| e.status == A2lMigrationStatus::Ambiguous)
        .count();
    let unmatched_count = entries
        .iter()
        .filter(|e| e.status == A2lMigrationStatus::Unmatched)
        .count();

    let summary_comment = format!(
        "Ported {migrated_count}/{} entries (ambiguous={ambiguous_count}, unmatched={unmatched_count})",
        entries.len()
    );
    let ported_a2l = render_ported_a2l(
        v1_a2l,
        &ch_addrs,
        &ax_addrs,
        &meas_addrs,
        Some(&summary_comment),
    );

    A2lMigrationReport {
        v1_sha256: v1.hash.clone(),
        v2_sha256: v2.hash.clone(),
        total_entries: entries.len(),
        migrated_count,
        ambiguous_count,
        unmatched_count,
        entries,
        ported_a2l,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Architecture, Layout, Section};
    use zeus_firmware::automotive::parse_a2l;

    fn build_thumb_test_image_with_entry(
        code: &[u8],
        rodata: &[u8],
        bss_size: u64,
        text_va: u64,
        ro_va: u64,
        bss_va: u64,
        entry: u64,
    ) -> Analysis {
        let mut bytes = code.to_vec();
        bytes.extend_from_slice(rodata);
        let mut layout = Layout::new("ELF", Architecture::Thumb, Endian::Little, 32);
        layout.entry = Some(entry);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".text".into(),
            address: text_va,
            size: code.len() as u64,
            offset: 0,
            file_size: code.len(),
            executable: true,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".rodata".into(),
            address: ro_va,
            size: rodata.len() as u64,
            offset: code.len(),
            file_size: rodata.len(),
            executable: false,
            writable: false,
            data: None,
        });
        layout.sections.push(Section {
            group: "LOAD".into(),
            name: ".bss".into(),
            address: bss_va,
            size: bss_size,
            offset: bytes.len(),
            file_size: 0,
            executable: false,
            writable: true,
            data: None,
        });
        Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {})
    }

    fn build_thumb_test_image(
        code: &[u8],
        rodata: &[u8],
        bss_size: u64,
        text_va: u64,
        ro_va: u64,
        bss_va: u64,
    ) -> Analysis {
        build_thumb_test_image_with_entry(code, rodata, bss_size, text_va, ro_va, bss_va, text_va)
    }

    #[test]
    fn migrates_shifted_characteristics_axes_and_measurements_with_deltas_and_edge_cases() {
        // v1.0:
        // fn @ 0x0800_0000: ldr r0, [pc, #8] (0x0C -> Curve1); ldr r1, [pc, #12] (0x10 -> RpmVar);
        //                   str r0, [r1]; bx lr
        // Thumb encodings: 02 48 | 03 49 | 08 60 | 70 47 | 00 bf 00 bf | .word Curve1 | .word RpmVar
        let mut code1 = vec![
            0x02u8, 0x48, 0x03, 0x49, 0x08, 0x60, 0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf,
        ];
        code1.extend(0x0800_1000u32.to_le_bytes()); // Curve1 @ 0x0800_1000
        code1.extend(0x2000_0100u32.to_le_bytes()); // RpmVar @ 0x2000_0100

        let mut ro1 = vec![0u8; 0x100];
        // Curve1 @ 0x0800_1000: F32 4 values [10.0, 20.0, 30.0, 40.0]
        for (i, v) in [10.0_f32, 20.0, 30.0, 40.0].into_iter().enumerate() {
            ro1[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        // Unreferenced unique curve @ 0x0800_1040: F32 [100.0, 200.0, 300.0, 400.0]
        for (i, v) in [100.0_f32, 200.0, 300.0, 400.0].into_iter().enumerate() {
            ro1[0x40 + i * 4..0x40 + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        // Duplicate-to-be curve @ 0x0800_1080: F32 [5.0, 10.0, 15.0, 20.0]
        for (i, v) in [5.0_f32, 10.0, 15.0, 20.0].into_iter().enumerate() {
            ro1[0x80 + i * 4..0x80 + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        // Removed curve @ 0x0800_10C0: F32 [777.0, 888.0, 999.0, 1111.0]
        for (i, v) in [777.0_f32, 888.0, 999.0, 1111.0].into_iter().enumerate() {
            ro1[0xC0 + i * 4..0xC0 + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        let v1 = build_thumb_test_image(&code1, &ro1, 0x400, 0x0800_0000, 0x0800_1000, 0x2000_0000);

        // v2.0: code shifted by +0x40 (entry at 0x00 calls fn2 at 0x40), rodata shifted & reordered,
        // Curve1 tuned (+5.0 on 2 cells), Duplicate curve appears twice unreferenced, Removed curve omitted.
        let mut code2 = vec![0x00u8; 0x40];
        // 0x0800_0000: bl 0x0800_0040 (0x00, 0xf0, 0x1e, 0xf8); bx lr (0x70, 0x47)
        code2[0..6].copy_from_slice(&[0x00, 0xf0, 0x1e, 0xf8, 0x70, 0x47]);
        let mut fn2 = vec![
            0x02u8, 0x48, 0x03, 0x49, 0x08, 0x60, 0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf,
        ];
        fn2.extend(0x0800_2120u32.to_le_bytes()); // Curve1 moved to 0x0800_2120
        fn2.extend(0x2000_0280u32.to_le_bytes()); // RpmVar moved to 0x2000_0280
        code2.extend(fn2);

        let mut ro2 = vec![0u8; 0x240];
        // Tuned Curve1 @ 0x0800_2120: [10.0, 25.0, 35.0, 40.0]
        for (i, v) in [10.0_f32, 25.0, 35.0, 40.0].into_iter().enumerate() {
            ro2[0x120 + i * 4..0x120 + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        // Unreferenced unique curve shifted to 0x0800_2020
        for (i, v) in [100.0_f32, 200.0, 300.0, 400.0].into_iter().enumerate() {
            ro2[0x20 + i * 4..0x20 + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
        }
        // Duplicate curve at 0x0800_2180 and 0x0800_21C0
        for off in [0x180usize, 0x1C0] {
            for (i, v) in [5.0_f32, 10.0, 15.0, 20.0].into_iter().enumerate() {
                ro2[off + i * 4..off + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
            }
        }
        let v2 = build_thumb_test_image(&code2, &ro2, 0x400, 0x0800_0000, 0x0800_2000, 0x2000_0000);

        let a2l_src = r#"
        ASAP2_VERSION 1 71
        /begin PROJECT TestMigr ""
          /begin MODULE ECU ""
            /begin COMPU_METHOD CM_RPM "" LINEAR "%6.2" "rpm" COEFFS_LINEAR 1.0 0.0 /end COMPU_METHOD
            /begin RECORD_LAYOUT RL_F32_4
              FNC_VALUES 1 FLOAT32_IEEE ROW_DIR DIRECT
            /end RECORD_LAYOUT
            /begin CHARACTERISTIC Curve1 "" CURVE 0x08001000 RL_F32_4 0 CM_RPM 0 1000
              /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_RPM 4 0 3
                FIX_AXIS_PAR_DIST 0 1 4
              /end AXIS_DESCR
            /end CHARACTERISTIC
            /begin CHARACTERISTIC UnrefCurve "" CURVE 0x08001040 RL_F32_4 0 CM_RPM 0 1000
              /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_RPM 4 0 3
                FIX_AXIS_PAR_DIST 0 1 4
              /end AXIS_DESCR
            /end CHARACTERISTIC
            /begin CHARACTERISTIC DupCurve "" CURVE 0x08001080 RL_F32_4 0 CM_RPM 0 1000
              /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_RPM 4 0 3
                FIX_AXIS_PAR_DIST 0 1 4
              /end AXIS_DESCR
            /end CHARACTERISTIC
            /begin CHARACTERISTIC RemovedCurve "" CURVE 0x080010C0 RL_F32_4 0 CM_RPM 0 2000
              /begin AXIS_DESCR FIX_AXIS NO_INPUT_QUANTITY CM_RPM 4 0 3
                FIX_AXIS_PAR_DIST 0 1 4
              /end AXIS_DESCR
            /end CHARACTERISTIC
            /begin MEASUREMENT RpmVar "" UWORD CM_RPM 0 0 0 8000
              ECU_ADDRESS 0x20000100
            /end MEASUREMENT
          /end MODULE
        /end PROJECT
        "#;
        let db1 = parse_a2l(a2l_src).unwrap();
        let report = migrate_a2l(&v1, &db1, &v2);
        assert_eq!(report.total_entries, 5);
        assert_eq!(report.migrated_count, 3);
        assert_eq!(report.ambiguous_count, 1);
        assert_eq!(report.unmatched_count, 1);

        let c1 = report.entries.iter().find(|e| e.name == "Curve1").unwrap();
        assert_eq!(c1.status, A2lMigrationStatus::Migrated);
        assert_eq!(c1.new_addr, Some(0x0800_2120));
        assert_eq!(c1.value_delta.as_ref().unwrap().changed_cells, 2);
        assert!((c1.value_delta.as_ref().unwrap().max_abs_delta - 5.0).abs() < 1e-6);

        let unref = report
            .entries
            .iter()
            .find(|e| e.name == "UnrefCurve")
            .unwrap();
        assert_eq!(unref.status, A2lMigrationStatus::Migrated);
        assert_eq!(unref.new_addr, Some(0x0800_2020));
        assert_eq!(unref.method, A2lMigrationMethod::DataSignatureMatch);

        let dup = report
            .entries
            .iter()
            .find(|e| e.name == "DupCurve")
            .unwrap();
        assert_eq!(dup.status, A2lMigrationStatus::Ambiguous);
        assert_eq!(dup.new_addr, None);
        assert!(dup.candidate_addrs.len() >= 2);

        let rem = report
            .entries
            .iter()
            .find(|e| e.name == "RemovedCurve")
            .unwrap();
        assert_eq!(rem.status, A2lMigrationStatus::Unmatched);
        assert_eq!(rem.new_addr, None);

        let meas = report.entries.iter().find(|e| e.name == "RpmVar").unwrap();
        assert_eq!(meas.status, A2lMigrationStatus::Migrated);
        assert_eq!(meas.new_addr, Some(0x2000_0280));

        let ported_db = parse_a2l(&report.ported_a2l).expect("parse ported A2L");
        assert_eq!(ported_db.characteristics.len(), 2);
        assert_eq!(ported_db.measurements.len(), 1);
        assert_eq!(ported_db.measurements[0].address, 0x2000_0280);
    }

    #[test]
    fn migrates_multiple_same_function_arrays_with_call_ordinal_shift_exclusively() {
        // Test that 4 symbols referenced inside a single function (rpm_axis, load_axis,
        // fuel_bank1, fuel_bank2) do not collapse onto a single address even when v2 shifts
        // call ordinals by inserting an extra helper call in front and scales magnitudes differently.
        // Helper stub at 0x0800_0000: bx lr (0x70, 0x47, 0x00, 0xbf)
        // Caller v1 at 0x0800_0004:
        //   ldr r0, [pc, #16] -> rpm_axis
        //   bl helper
        //   ldr r0, [pc, #16] -> load_axis
        //   bl helper
        //   ldr r0, [pc, #12] -> fuel_bank1
        //   bl helper
        //   ldr r0, [pc, #12] -> fuel_bank2
        //   bl helper
        //   bx lr
        let mut code1 = vec![0x70u8, 0x47, 0x00, 0xbf];
        // Thumb literal pool PC-relative offsets: PC = align4(addr + 4)
        // insn @ 0x04 (pc=0x08): pool @ 0x24 -> diff=0x1C -> imm8=7 -> 07 48
        // bl 0x00 @ 0x06 -> ff f7 fb ff
        // insn @ 0x0A (pc=0x0C): pool @ 0x28 -> diff=0x1C -> imm8=7 -> 07 48
        // bl 0x00 @ 0x0C -> ff f7 f8 ff
        // insn @ 0x10 (pc=0x14): pool @ 0x2C -> diff=0x18 -> imm8=6 -> 06 48
        // bl 0x00 @ 0x12 -> ff f7 f5 ff
        // insn @ 0x16 (pc=0x18): pool @ 0x30 -> diff=0x18 -> imm8=6 -> 06 48
        // bl 0x00 @ 0x18 -> ff f7 f2 ff
        // 0x1C: bx lr (70 47), 0x1E: nop (00 bf), 0x20: nop (00 bf)
        // 0x24: rpm_axis, 0x28: load_axis, 0x2C: fuel_bank1, 0x30: fuel_bank2
        code1.extend([
            0x07, 0x48, 0xff, 0xf7, 0xfb, 0xff, 0x07, 0x48, 0xff, 0xf7, 0xf8, 0xff, 0x06, 0x48,
            0xff, 0xf7, 0xf5, 0xff, 0x06, 0x48, 0xff, 0xf7, 0xf2, 0xff, 0x70, 0x47, 0x00, 0xbf,
            0x00, 0xbf,
        ]);
        // Wait: check offset alignment:
        // code1 len before words = 4 + 30 = 34 -> pad 2 bytes to 36 (0x24)
        code1.extend([0x00, 0xbf]);
        assert_eq!(code1.len(), 0x24);
        code1.extend(0x0800_1000u32.to_le_bytes()); // rpm_axis
        code1.extend(0x0800_1020u32.to_le_bytes()); // load_axis
        code1.extend(0x0800_1040u32.to_le_bytes()); // fuel_bank1
        code1.extend(0x0800_1060u32.to_le_bytes()); // fuel_bank2

        let mut ro1 = vec![0u8; 0x100];
        // rpm_axis @ 0x00: 6 x u16 [800, 1600, 2400, 4000, 5600, 7200]
        for (i, v) in [800u16, 1600, 2400, 4000, 5600, 7200]
            .into_iter()
            .enumerate()
        {
            ro1[i * 2..i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        // load_axis @ 0x20: 4 x u16 [20, 45, 75, 100]
        for (i, v) in [20u16, 45, 75, 100].into_iter().enumerate() {
            ro1[0x20 + i * 2..0x20 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        // fuel_bank1 @ 0x40: 6 x u16 [100, 140, 180, 220, 260, 300]
        for (i, v) in [100u16, 140, 180, 220, 260, 300].into_iter().enumerate() {
            ro1[0x40 + i * 2..0x40 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        // fuel_bank2 @ 0x60: 6 x u16 [500, 540, 580, 620, 660, 700]
        for (i, v) in [500u16, 540, 580, 620, 660, 700].into_iter().enumerate() {
            ro1[0x60 + i * 2..0x60 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        let v1 = build_thumb_test_image_with_entry(
            &code1,
            &ro1,
            0x100,
            0x0800_0000,
            0x0800_1000,
            0x2000_0000,
            0x0800_0004,
        );

        // v2 shifts addresses AND inserts an extra `bl helper` in front, shifting call ordinals by +1
        let mut code2 = vec![0x70u8, 0x47, 0x00, 0xbf];
        // 0x04: bl helper (ff f7 fc ff)
        // 0x08: ldr r0, [pc, #0x1C] (pc=0x0C, pool=0x28 -> imm=7 -> 07 48); bl (ff f7 f8 ff)
        // 0x0E: ldr r0, [pc, #0x1C] (pc=0x10, pool=0x2C -> imm=7 -> 07 48); bl (ff f7 f5 ff)
        // 0x14: ldr r0, [pc, #0x18] (pc=0x18, pool=0x30 -> imm=6 -> 06 48); bl (ff f7 f2 ff)
        // 0x1A: ldr r0, [pc, #0x18] (pc=0x1C, pool=0x34 -> imm=6 -> 06 48); bl (ff f7 ef ff)
        // 0x20: bx lr (70 47); 0x22: nop (00 bf); 0x24: nop (00 bf)
        // Note: 0x08+4=0x0C, 0x0C+0x1C=0x28; 0x0E+4=0x12 aligned4=0x10, 0x10+0x1C=0x2C;
        //       0x14+4=0x18, 0x18+0x18=0x30; 0x1A+4=0x1E aligned4=0x1C, 0x1C+0x18=0x34!
        code2.extend([
            0xff, 0xf7, 0xfc, 0xff, 0x07, 0x48, 0xff, 0xf7, 0xf8, 0xff, 0x07, 0x48, 0xff, 0xf7,
            0xf5, 0xff, 0x06, 0x48, 0xff, 0xf7, 0xf2, 0xff, 0x06, 0x48, 0xff, 0xf7, 0xef, 0xff,
            0x70, 0x47, 0x00, 0xbf, 0x00, 0xbf,
        ]);
        // len = 4 + 34 = 38 -> pad to 0x28 (40)
        code2.extend([0x00, 0xbf]);
        assert_eq!(code2.len(), 0x28);
        code2.extend(0x0800_2100u32.to_le_bytes()); // rpm_axis moved to 0x2100
        code2.extend(0x0800_2040u32.to_le_bytes()); // load_axis moved to 0x2040
        code2.extend(0x0800_2180u32.to_le_bytes()); // fuel_bank1 moved to 0x2180
        code2.extend(0x0800_2080u32.to_le_bytes()); // fuel_bank2 moved to 0x2080

        let mut ro2 = vec![0u8; 0x200];
        for (i, v) in [800u16, 1600, 2400, 4000, 5600, 7200]
            .into_iter()
            .enumerate()
        {
            ro2[0x100 + i * 2..0x100 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in [20u16, 45, 75, 100].into_iter().enumerate() {
            ro2[0x40 + i * 2..0x40 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in [105u16, 145, 185, 225, 265, 305].into_iter().enumerate() {
            ro2[0x180 + i * 2..0x180 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        for (i, v) in [510u16, 550, 590, 630, 670, 710].into_iter().enumerate() {
            ro2[0x80 + i * 2..0x80 + i * 2 + 2].copy_from_slice(&v.to_le_bytes());
        }
        let v2 = build_thumb_test_image_with_entry(
            &code2,
            &ro2,
            0x100,
            0x0800_0000,
            0x0800_2000,
            0x2000_0000,
            0x0800_0004,
        );

        let a2l_src = r#"
        ASAP2_VERSION 1 71
        /begin PROJECT Exclusive ""
          /begin MODULE ECU ""
            /begin COMPU_METHOD CM_RAW "" IDENTICAL "%6.2" "raw" /end COMPU_METHOD
            /begin RECORD_LAYOUT RL_U16_VAL
              FNC_VALUES 1 UWORD ROW_DIR DIRECT
            /end RECORD_LAYOUT
            /begin RECORD_LAYOUT RL_U16_AX
              AXIS_PTS_X 1 UWORD INDEX_INCR DIRECT
            /end RECORD_LAYOUT
            /begin AXIS_PTS RpmAxis "" 0x08001000 NO_INPUT_QUANTITY RL_U16_AX 0 CM_RAW 6 0 10000 /end AXIS_PTS
            /begin AXIS_PTS LoadAxis "" 0x08001020 NO_INPUT_QUANTITY RL_U16_AX 0 CM_RAW 4 0 200 /end AXIS_PTS
            /begin CHARACTERISTIC FuelBank1 "" CURVE 0x08001040 RL_U16_VAL 0 CM_RAW 0 1000
              /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY CM_RAW 6 0 10000
                AXIS_PTS_REF RpmAxis
              /end AXIS_DESCR
            /end CHARACTERISTIC
            /begin CHARACTERISTIC FuelBank2 "" CURVE 0x08001060 RL_U16_VAL 0 CM_RAW 0 1000
              /begin AXIS_DESCR COM_AXIS NO_INPUT_QUANTITY CM_RAW 6 0 10000
                AXIS_PTS_REF RpmAxis
              /end AXIS_DESCR
            /end CHARACTERISTIC
          /end MODULE
        /end PROJECT
        "#;
        let db1 = parse_a2l(a2l_src).unwrap();
        let report = migrate_a2l(&v1, &db1, &v2);
        assert_eq!(report.migrated_count, 4);
        let find = |name: &str| {
            report
                .entries
                .iter()
                .find(|e| e.name == name)
                .unwrap()
                .new_addr
        };
        assert_eq!(find("RpmAxis"), Some(0x0800_2100));
        assert_eq!(find("LoadAxis"), Some(0x0800_2040));
        assert_eq!(find("FuelBank1"), Some(0x0800_2180));
        assert_eq!(find("FuelBank2"), Some(0x0800_2080));
    }
}
