#![forbid(unsafe_code)]

use super::{
    Axis, Candidate, DiscoveredMap, ImageData, MAX_AXIS_POINTS, SharedAxisEdge, SharedAxisNode,
    TYPES, cell_count, floats_ok, plausible_values, read_u16_endian, read_u32_endian,
    separate_axis,
};
use crate::{
    analysis::ReferenceKind,
    ecu_workspace::ipc_values::{CallSiteArguments, calibration_call_sites},
};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::{Architecture, Endian, arm32_register};
use zeus_firmware::automotive::{A2lDataType, A2lDatabase};

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibrationScoreBreakdown {
    pub code_xref_score: f64,
    pub surface_smoothness_score: f64,
    pub axis_monotonicity_score: f64,
    pub gradient_coherence_score: f64,
    pub composite: f64,
}

const AXIS_SCAN_TYPES: [A2lDataType; 5] = [
    A2lDataType::F32,
    A2lDataType::I16,
    A2lDataType::U16,
    A2lDataType::I32,
    A2lDataType::U8,
];

#[derive(Clone)]
pub(super) struct AxisDescriptor {
    pub descriptor_va: u64,
    pub axis: Axis,
}

fn norm_ro_va(image: &ImageData<'_>, raw: u32) -> u64 {
    let va = image.address(u64::from(raw));
    crate::ecu::canonical_tricore_va(image.analysis, va)
}

fn is_ro_mapped(image: &ImageData<'_>, va: u64, min_bytes: usize) -> bool {
    let va = crate::ecu::canonical_tricore_va(image.analysis, va);
    let Some(section) = image.analysis.layout.section(va) else {
        return false;
    };
    !section.writable && !section.executable && image.read(va, min_bytes).is_some()
}

pub(super) fn looks_like_ascii_or_pointers(
    image: &ImageData<'_>,
    address: u64,
    byte_size: usize,
    endian: Endian,
) -> bool {
    let Some(bytes) = image.read(address, byte_size.min(256)) else {
        return false;
    };
    if bytes.len() >= 8 {
        let printable = bytes
            .iter()
            .filter(|&&b| b == 0 || (0x20..=0x7e).contains(&b) || b == b'\n' || b == b'\r')
            .count();
        let nonzero_ascii = bytes
            .iter()
            .filter(|&&b| (0x20..=0x7e).contains(&b))
            .count();
        if printable * 100 >= bytes.len() * 90 && nonzero_ascii * 100 >= bytes.len() * 65 {
            return true;
        }
    }
    if bytes.len() >= 16 && bytes.len().is_multiple_of(4) {
        let mut ptr_hits = 0usize;
        let words = bytes.len() / 4;
        for chunk in bytes.as_chunks::<4>().0 {
            let v = u64::from(read_u32_endian(chunk, 0, endian).unwrap_or(0));
            let nv = image.address(v);
            if v >= 0x1000 && image.analysis.layout.section(nv).is_some() {
                ptr_hits += 1;
            }
        }
        if ptr_hits * 2 >= words {
            return true;
        }
    }
    false
}

fn is_trivial_sequence(candidate: &Candidate) -> bool {
    let unit_step = |vals: &[f64]| {
        vals.len() >= 3
            && vals.windows(2).all(|w| (w[1] - w[0] - 1.0).abs() < 1e-9)
            && (vals[0] == 0.0 || vals[0] == 1.0)
    };
    candidate.axes.iter().all(|a| unit_step(&a.points)) && unit_step(&candidate.values)
}

pub(super) fn negative_control_reject(
    image: &ImageData<'_>,
    candidate: &Candidate,
    xref_count: usize,
) -> bool {
    if is_trivial_sequence(candidate) {
        return true;
    }
    if looks_like_ascii_or_pointers(
        image,
        candidate.values_va,
        candidate.record_size,
        candidate.endian,
    ) {
        return true;
    }
    for axis in &candidate.axes {
        if let Some(va) = axis.address
            && looks_like_ascii_or_pointers(
                image,
                va,
                axis.points.len() * axis.datatype.width(),
                axis.endian,
            )
        {
            return true;
        }
    }
    // High-entropy or noisy arrays with no code xrefs are rejected strictly.
    let score = compute_score_from_parts(
        &candidate.axes,
        &candidate.values,
        candidate.shape(),
        xref_count,
        candidate.helper.is_some(),
        candidate.linked_default.is_some(),
    );
    xref_count == 0 && candidate.helper.is_none() && score.composite < 0.58
}

pub(super) fn compute_score(map: &DiscoveredMap, values: &[f64]) -> CalibrationScoreBreakdown {
    let mut axes = Vec::new();
    for (pts, dt) in [
        (&map.x_axis_raw, map.axis_types[0]),
        (&map.y_axis_raw, map.axis_types[1]),
        (&map.z_axis_raw, map.axis_types[2]),
    ] {
        if !pts.is_empty() {
            axes.push(Axis {
                address: None,
                count_address: None,
                count_datatype: None,
                datatype: dt.unwrap_or(map.element_type),
                endian: map.byte_order.unwrap_or(Endian::Little),
                points: pts.clone(),
                reverse_index: map.axis_index_reversed[0],
            });
        }
    }
    compute_score_from_parts(
        &axes,
        values,
        [map.nx, map.ny, map.nz],
        map.xref_sites.len(),
        map.interpolation_helper.is_some(),
        map.linked_default.is_some(),
    )
}

pub(super) fn compute_score_from_parts(
    axes: &[Axis],
    values: &[f64],
    dims: [usize; 3],
    xref_count: usize,
    has_helper: bool,
    has_linked_default: bool,
) -> CalibrationScoreBreakdown {
    let code_xref_score = if has_linked_default || (has_helper && xref_count > 0) {
        1.0
    } else if has_helper || xref_count >= 2 {
        0.90
    } else if xref_count == 1 {
        0.72
    } else {
        0.25
    };

    let axis_monotonicity_score = if axes.is_empty() {
        0.5
    } else {
        let mut total = 0.0;
        let mut count = 0usize;
        for axis in axes {
            if axis.points.len() >= 2 {
                let sign = (axis.points[1] - axis.points[0]).signum();
                let mut mono = 0usize;
                let mut min_step = f64::INFINITY;
                let mut max_step = 0.0_f64;
                for w in axis.points.windows(2) {
                    let s = (w[1] - w[0]) * sign;
                    if s > 0.0 {
                        mono += 1;
                        min_step = min_step.min(s);
                        max_step = max_step.max(s);
                    }
                }
                let ratio = mono as f64 / (axis.points.len() - 1) as f64;
                let reg = if min_step.is_finite() && max_step > 0.0 {
                    (min_step / max_step).powf(0.25).clamp(0.2, 1.0)
                } else {
                    0.0
                };
                total += 0.65 * ratio + 0.35 * reg;
                count += 1;
            }
        }
        if count > 0 { total / count as f64 } else { 0.5 }
    };

    let mut strides = 1usize;
    let mut dim_smoothness = Vec::new();
    let mut dim_coherence = Vec::new();
    for n in dims.into_iter().filter(|&c| c > 1) {
        let mut variation = 0.0;
        let mut curvature = 0.0;
        let mut samples = 0usize;
        let mut reversals = 0usize;
        for (i, &val) in values.iter().enumerate() {
            let p = (i / strides) % n;
            if p + 1 < n {
                let d0 = values[i + strides] - val;
                variation += d0.abs();
                if p + 2 < n {
                    let d1 = values[i + 2 * strides] - values[i + strides];
                    curvature += (d1 - d0).abs();
                    samples += 1;
                    if d0 * d1 < 0.0 {
                        reversals += 1;
                    }
                }
            }
        }
        let s = if variation > 0.0 {
            (1.0 - (curvature / (variation * 1.5)).clamp(0.0, 1.0)).max(0.0)
        } else {
            0.2
        };
        let c = if samples > 0 {
            1.0 - (reversals as f64 / samples as f64).clamp(0.0, 1.0)
        } else {
            0.8
        };
        dim_smoothness.push(s);
        dim_coherence.push(c);
        strides *= n;
    }

    let surface_smoothness_score = if dim_smoothness.is_empty() {
        0.5
    } else {
        dim_smoothness.iter().sum::<f64>() / dim_smoothness.len() as f64
    };
    let gradient_coherence_score = if dim_coherence.is_empty() {
        0.5
    } else {
        dim_coherence.iter().sum::<f64>() / dim_coherence.len() as f64
    };
    let composite = (0.35 * code_xref_score
        + 0.25 * axis_monotonicity_score
        + 0.20 * surface_smoothness_score
        + 0.20 * gradient_coherence_score)
        .clamp(0.0, 1.0);

    CalibrationScoreBreakdown {
        code_xref_score,
        surface_smoothness_score,
        axis_monotonicity_score,
        gradient_coherence_score,
        composite,
    }
}

pub(super) fn try_axis_descriptor(
    image: &ImageData<'_>,
    desc_va: u64,
    preferred_type: Option<A2lDataType>,
) -> Option<AxisDescriptor> {
    let endian = image.analysis.layout.endian;
    let bytes = image.read(desc_va, 8)?;
    let w0 = read_u32_endian(&bytes, 0, endian)?;
    let w1 = read_u32_endian(&bytes, 4, endian)?;
    let h0 = read_u16_endian(&bytes, 0, endian).map(usize::from)?;
    let h1 = read_u16_endian(&bytes, 2, endian).map(usize::from)?;
    let h2 = read_u16_endian(&bytes, 4, endian).map(usize::from)?;

    let mut patterns: Vec<(usize, u64)> = Vec::new();
    // {u32 len, u32 ptr}
    if let Ok(len) = usize::try_from(w0)
        && (3..=MAX_AXIS_POINTS).contains(&len)
        && w1 != 0
    {
        patterns.push((len, image.address(u64::from(w1))));
    }
    // {u16 len, u16 pad/stride, u32 ptr}
    if (3..=MAX_AXIS_POINTS).contains(&h0) && (h1 == 0 || h1 <= 4) && w1 != 0 {
        patterns.push((h0, image.address(u64::from(w1))));
    }
    // {u32 ptr, u32 len} or {u32 ptr, u16 len}
    if w0 != 0 {
        let ptr = image.address(u64::from(w0));
        if let Ok(len) = usize::try_from(w1)
            && (3..=MAX_AXIS_POINTS).contains(&len)
        {
            patterns.push((len, ptr));
        }
        if (3..=MAX_AXIS_POINTS).contains(&h2) {
            patterns.push((h2, ptr));
        }
    }

    let types: Vec<A2lDataType> = if let Some(dt) = preferred_type {
        std::iter::once(dt)
            .chain(AXIS_SCAN_TYPES.into_iter().filter(|&t| t != dt))
            .collect()
    } else {
        AXIS_SCAN_TYPES.to_vec()
    };

    for (len, axis_ptr) in patterns {
        if !is_ro_mapped(image, axis_ptr, len) {
            continue;
        }
        for &dt in &types {
            if dt == A2lDataType::U8 && len < 4 {
                continue;
            }
            if looks_like_ascii_or_pointers(image, axis_ptr, len * dt.width(), endian) {
                continue;
            }
            if let Some(axis) = separate_axis(image, axis_ptr, Some(len), dt, endian) {
                return Some(AxisDescriptor {
                    descriptor_va: desc_va,
                    axis,
                });
            }
        }
    }
    None
}

fn parse_map_descriptor_at(
    image: &ImageData<'_>,
    desc_va: u64,
    axis_descs: &BTreeMap<u64, AxisDescriptor>,
    xrefs: &BTreeMap<u64, Vec<u64>>,
) -> Option<(Candidate, usize)> {
    let endian = image.analysis.layout.endian;
    let bytes = image.read(desc_va, 20)?;
    let w: [u32; 5] = std::array::from_fn(|i| read_u32_endian(&bytes, i * 4, endian).unwrap_or(0));

    // Form G: 3D Bosch map with three separate axis descriptor pointers: {x_desc_ptr, y_desc_ptr, z_desc_ptr, values_ptr} (16 bytes)
    if let (Some(dx), Some(dy), Some(dz)) = (
        axis_descs.get(&norm_ro_va(image, w[0])),
        axis_descs.get(&norm_ro_va(image, w[1])),
        axis_descs.get(&norm_ro_va(image, w[2])),
    ) && dx.axis.address != dy.axis.address
        && dy.axis.address != dz.axis.address
        && dx.axis.address != dz.axis.address
    {
        let values_va = norm_ro_va(image, w[3]);
        if let Some(cand) = build_separate_candidate(
            image,
            desc_va,
            vec![dx.axis.clone(), dy.axis.clone(), dz.axis.clone()],
            values_va,
            16,
            None,
            xrefs,
        ) {
            return Some((cand, 16));
        }
    }

    // Form A: 2D with two separate axis descriptor pointers: {x_desc_ptr, y_desc_ptr, values_ptr} (12 bytes)
    if let (Some(dx), Some(dy)) = (
        axis_descs.get(&norm_ro_va(image, w[0])),
        axis_descs.get(&norm_ro_va(image, w[1])),
    ) && dx.axis.address != dy.axis.address
    {
        let values_va = norm_ro_va(image, w[2]);
        if let Some(cand) = build_separate_candidate(
            image,
            desc_va,
            vec![dx.axis.clone(), dy.axis.clone()],
            values_va,
            12,
            None,
            xrefs,
        ) {
            return Some((cand, 12));
        }
    }

    // Form B: 1D with one axis descriptor pointer: {x_desc_ptr, values_ptr} (8 bytes)
    if let Some(dx) = axis_descs.get(&norm_ro_va(image, w[0])) {
        let values_va = norm_ro_va(image, w[1]);
        if values_va != dx.descriptor_va
            && let Some(cand) = build_separate_candidate(
                image,
                desc_va,
                vec![dx.axis.clone()],
                values_va,
                8,
                None,
                xrefs,
            )
        {
            return Some((cand, 8));
        }
    }

    // Form C: 2D flat struct {u16 nx, u16 ny, x_ptr, y_ptr, values_ptr} (16 bytes)
    let h0 = read_u16_endian(&bytes, 0, endian)
        .map(usize::from)
        .unwrap_or(0);
    let h1 = read_u16_endian(&bytes, 2, endian)
        .map(usize::from)
        .unwrap_or(0);
    if (3..=MAX_AXIS_POINTS).contains(&h0) && (3..=MAX_AXIS_POINTS).contains(&h1) {
        let x_va = norm_ro_va(image, w[1]);
        let y_va = norm_ro_va(image, w[2]);
        let val_va = norm_ro_va(image, w[3]);
        if x_va != y_va
            && x_va != val_va
            && y_va != val_va
            && is_ro_mapped(image, x_va, h0)
            && is_ro_mapped(image, y_va, h1)
            && is_ro_mapped(image, val_va, h0 * h1)
            && let Some(cand) = build_separate_from_ptrs(
                image,
                desc_va,
                &[(x_va, h0), (y_va, h1)],
                val_va,
                16,
                xrefs,
            )
        {
            return Some((cand, 16));
        }
    }

    // Form D: 2D struct {u32 nx, u32 ny, x_ptr, y_ptr, values_ptr} (20 bytes)
    let n0 = usize::try_from(w[0]).unwrap_or(0);
    let n1 = usize::try_from(w[1]).unwrap_or(0);
    if (3..=MAX_AXIS_POINTS).contains(&n0) && (3..=MAX_AXIS_POINTS).contains(&n1) {
        let x_va = norm_ro_va(image, w[2]);
        let y_va = norm_ro_va(image, w[3]);
        let val_va = norm_ro_va(image, w[4]);
        if x_va != y_va
            && x_va != val_va
            && y_va != val_va
            && is_ro_mapped(image, x_va, n0)
            && is_ro_mapped(image, y_va, n1)
            && is_ro_mapped(image, val_va, n0 * n1)
            && let Some(cand) = build_separate_from_ptrs(
                image,
                desc_va,
                &[(x_va, n0), (y_va, n1)],
                val_va,
                20,
                xrefs,
            )
        {
            return Some((cand, 20));
        }
    }

    // Form E: 2D struct {x_ptr, y_ptr, values_ptr, u16 nx, u16 ny} (16 bytes)
    let t0 = read_u16_endian(&bytes, 12, endian)
        .map(usize::from)
        .unwrap_or(0);
    let t1 = read_u16_endian(&bytes, 14, endian)
        .map(usize::from)
        .unwrap_or(0);
    if (3..=MAX_AXIS_POINTS).contains(&t0) && (3..=MAX_AXIS_POINTS).contains(&t1) {
        let x_va = norm_ro_va(image, w[0]);
        let y_va = norm_ro_va(image, w[1]);
        let val_va = norm_ro_va(image, w[2]);
        if x_va != y_va
            && x_va != val_va
            && y_va != val_va
            && is_ro_mapped(image, x_va, t0)
            && is_ro_mapped(image, y_va, t1)
            && is_ro_mapped(image, val_va, t0 * t1)
            && let Some(cand) = build_separate_from_ptrs(
                image,
                desc_va,
                &[(x_va, t0), (y_va, t1)],
                val_va,
                16,
                xrefs,
            )
        {
            return Some((cand, 16));
        }
    }

    // Form F: 1D struct {u16 nx, u16 pad, x_ptr, values_ptr} or {x_ptr, values_ptr, u16 nx}
    if (3..=MAX_AXIS_POINTS).contains(&h0) && h1 == 0 {
        let x_va = norm_ro_va(image, w[1]);
        let val_va = norm_ro_va(image, w[2]);
        if x_va != val_va
            && is_ro_mapped(image, x_va, h0)
            && is_ro_mapped(image, val_va, h0)
            && let Some(cand) =
                build_separate_from_ptrs(image, desc_va, &[(x_va, h0)], val_va, 12, xrefs)
        {
            return Some((cand, 12));
        }
    }
    None
}

fn build_separate_from_ptrs(
    image: &ImageData<'_>,
    desc_va: u64,
    axis_specs: &[(u64, usize)],
    values_va: u64,
    desc_bytes: usize,
    xrefs: &BTreeMap<u64, Vec<u64>>,
) -> Option<Candidate> {
    let endian = image.analysis.layout.endian;
    for &dt in &TYPES {
        let mut axes = Vec::with_capacity(axis_specs.len());
        let mut ok = true;
        for &(ptr, len) in axis_specs {
            if let Some(axis) = separate_axis(image, ptr, Some(len), dt, endian) {
                axes.push(axis);
            } else {
                ok = false;
                break;
            }
        }
        if !ok {
            continue;
        }
        if let Some(cand) =
            build_separate_candidate(image, desc_va, axes, values_va, desc_bytes, Some(dt), xrefs)
        {
            return Some(cand);
        }
    }
    None
}

fn build_separate_candidate(
    image: &ImageData<'_>,
    desc_va: u64,
    axes: Vec<Axis>,
    values_va: u64,
    _desc_bytes: usize,
    forced_dt: Option<A2lDataType>,
    xrefs: &BTreeMap<u64, Vec<u64>>,
) -> Option<Candidate> {
    if !is_ro_mapped(image, values_va, 4) {
        return None;
    }
    let endian = image.analysis.layout.endian;
    let mut dims = [1usize; 3];
    for (i, axis) in axes.iter().enumerate() {
        dims[i] = axis.points.len();
    }
    let count = cell_count(dims)?;
    let primary_dt = axes.first().map(|a| a.datatype).unwrap_or(A2lDataType::U16);
    let types: Vec<A2lDataType> = if let Some(dt) = forced_dt {
        vec![dt]
    } else {
        std::iter::once(primary_dt)
            .chain(TYPES.into_iter().filter(|&t| t != primary_dt))
            .collect()
    };
    for dt in types {
        let Some(values) = image.points(values_va, count, dt, endian) else {
            continue;
        };
        if dt == A2lDataType::F32 && !floats_ok(&values) {
            continue;
        }
        let record_size = count * dt.width();
        let axis_bytes: usize = axes
            .iter()
            .map(|a| a.points.len() * a.datatype.width())
            .sum();
        let mut site_set = BTreeSet::new();
        if let Some(sites) = xrefs.get(&desc_va) {
            site_set.extend(sites.iter().copied());
        }
        if let Some(sites) = xrefs.get(&values_va) {
            site_set.extend(sites.iter().copied());
        }
        let cand = Candidate {
            address: values_va,
            axes: axes.clone(),
            values_va,
            datatype: dt,
            endian,
            values,
            byte_size: record_size + axis_bytes,
            record_size,
            separate: true,
            column_major: false,
            helper: None,
            xrefs: site_set,
            linked_default: None,
            header_padding_bytes: 0,
        };
        let mut ranges = cand.ranges_with_unit(image.unit());
        ranges.sort_unstable();
        if !ranges.windows(2).all(|w| w[0].1 <= w[1].0) {
            continue;
        }
        if plausible_values(&cand) && !negative_control_reject(image, &cand, cand.xrefs.len()) {
            return Some(cand);
        }
    }
    None
}

/// Discover Bosch/Denso-style separate-axis descriptors, map descriptors, and two-stage
/// axis-search + interpolation call chains across all supported ECU ISAs.
pub(super) fn discover_descriptor_candidates(
    image: &ImageData<'_>,
    xrefs: &BTreeMap<u64, Vec<u64>>,
    helpers: &BTreeSet<u64>,
) -> Vec<Candidate> {
    let unit = u64::from(image.analysis.layout.address_unit_bytes().max(1));
    let step = if unit >= 2 { unit } else { 4 };
    let mut axis_descs: BTreeMap<u64, AxisDescriptor> = BTreeMap::new();

    // Pass 1: Collect candidate separate axis descriptors referenced from code or RO sections.
    let mut ro_xref_addrs: BTreeSet<u64> = BTreeSet::new();
    for (&va, sites) in xrefs {
        if !sites.is_empty() && is_ro_mapped(image, va, 8) {
            ro_xref_addrs.insert(va);
        }
    }
    for &va in &ro_xref_addrs {
        if let Some(desc) = try_axis_descriptor(image, va, None) {
            axis_descs.insert(va, desc);
        }
    }
    for section in &image.analysis.layout.sections {
        if section.writable || section.executable || section.group.contains("Mirror") {
            continue;
        }
        let size = section.backed_size();
        if size < 8 {
            continue;
        }
        let limit = size.min(512 * 1024);
        let mut off = 0usize;
        while off + 8 <= limit {
            let va = section.address + (off as u64) / unit;
            if !axis_descs.contains_key(&va)
                && let Some(desc) = try_axis_descriptor(image, va, None)
            {
                axis_descs.insert(va, desc);
            }
            off += step as usize;
        }
    }

    let mut out = Vec::new();
    let mut seen_values = BTreeSet::new();

    // Pass 2: Scan RO xrefs and RO sections for explicit map descriptors.
    for &va in &ro_xref_addrs {
        if let Some((cand, _)) = parse_map_descriptor_at(image, va, &axis_descs, xrefs)
            && seen_values.insert(cand.values_va)
        {
            out.push(cand);
        }
    }
    for section in &image.analysis.layout.sections {
        if section.writable || section.executable || section.group.contains("Mirror") {
            continue;
        }
        let size = section.backed_size();
        if size < 12 {
            continue;
        }
        let limit = size.min(512 * 1024);
        let mut off = 0usize;
        while off + 12 <= limit {
            let va = section.address + (off as u64) / unit;
            if let Some((cand, advance)) = parse_map_descriptor_at(image, va, &axis_descs, xrefs)
                && cand.xrefs.is_empty().then_some(()).is_none_or(|()| {
                    // Unreferenced struct descriptors must have a strong composite score.
                    compute_score_from_parts(
                        &cand.axes,
                        &cand.values,
                        cand.shape(),
                        0,
                        false,
                        false,
                    )
                    .composite
                        >= 0.65
                })
                && seen_values.insert(cand.values_va)
            {
                out.push(cand);
                off += advance.max(step as usize);
                continue;
            }
            off += step as usize;
        }
    }

    // Pass 3: Bosch SSC/Sst/Ifl/Mfx direct descriptor-argument calls & two-stage lookup inference:
    // A caller invokes axis-search helper(s) and/or passes axis descriptor(s) + a values pointer
    // directly to a lookup/interpolation callee.
    let search_helpers = axis_search_helpers(image, helpers);
    let mut call_targets = helpers.clone();
    call_targets.extend(&search_helpers);
    if !axis_descs.is_empty() {
        let mut desc_vas: BTreeSet<u64> = axis_descs.keys().copied().collect();
        for d in axis_descs.values() {
            if let Some(a) = d.axis.address {
                desc_vas.insert(a);
            }
        }
        let mut callers_with_desc = BTreeSet::new();
        for r in image.analysis.outgoing(0, u64::MAX) {
            if r.kind == ReferenceKind::Data {
                let norm = crate::ecu::canonical_tricore_va(image.analysis, r.to);
                if (desc_vas.contains(&r.to) || desc_vas.contains(&norm))
                    && let Some(func) = image.analysis.function(r.from)
                {
                    callers_with_desc.insert(func.start);
                }
            }
        }
        for fn_start in callers_with_desc {
            if let Some(func) = image.analysis.function(fn_start) {
                for r in image.analysis.outgoing(func.start, func.end) {
                    if r.kind == ReferenceKind::Call {
                        let raw = if matches!(
                            image.analysis.layout.architecture,
                            Architecture::Arm | Architecture::Thumb
                        ) {
                            r.to & !1
                        } else {
                            r.to
                        };
                        let target = crate::ecu::canonical_tricore_va(image.analysis, raw);
                        if image
                            .analysis
                            .function(target)
                            .is_some_and(|f| f.start == target)
                        {
                            call_targets.insert(target);
                        }
                    }
                }
            }
        }
    }
    if !call_targets.is_empty() {
        let sites = calibration_call_sites(image.analysis, &call_targets);
        let mut by_caller: BTreeMap<u64, Vec<CallSiteArguments>> = BTreeMap::new();
        for site in sites {
            if let Some(func) = image.analysis.function(site.address) {
                by_caller.entry(func.start).or_default().push(site);
            }
        }
        for (fn_start, mut fn_sites) in by_caller {
            let Some(func) = image.analysis.function(fn_start) else {
                continue;
            };

            // 3a: Single-call descriptor-argument sites, e.g. lookup(tbl, &rpm_desc, &load_desc, ix, iy)
            for site in &fn_sites {
                let mut site_axes: Vec<Axis> = Vec::new();
                let mut site_vals: Vec<u64> = Vec::new();
                for &arg in site.arguments.iter().flatten() {
                    let ptr = image.address(arg);
                    if let Some(desc) = axis_descs.get(&ptr) {
                        if !site_axes.iter().any(|a| a.address == desc.axis.address) {
                            site_axes.push(desc.axis.clone());
                        }
                    } else if is_ro_mapped(image, ptr, 6) {
                        site_vals.push(ptr);
                    }
                }
                site_vals.retain(|p| !site_axes.iter().any(|a| a.address == Some(*p)));
                if (1..=2).contains(&site_axes.len()) && site_vals.len() == 1 {
                    let val_va = site_vals[0];
                    if !seen_values.contains(&val_va)
                        && let Some(mut cand) = build_separate_candidate(
                            image, val_va, site_axes, val_va, 0, None, xrefs,
                        )
                    {
                        cand.helper = Some(site.target);
                        cand.xrefs.insert(site.address);
                        if seen_values.insert(cand.values_va) {
                            out.push(cand);
                        }
                    }
                }
            }

            // 3b: Two-stage search helper(s) -> lookup helper(s) or direct-indexed loads sharing caller axes.
            // Supports functions invoking >2 axis searches (multiple 1D/2D maps in one task)
            // as well as direct `movw`/`movt`/literal-pool array loads without a helper call.
            if search_helpers.is_empty() {
                continue;
            }
            let mut known_axis_vas: BTreeSet<u64> = axis_descs
                .iter()
                .flat_map(|(&desc_va, desc)| std::iter::once(desc_va).chain(desc.axis.address))
                .collect();
            let mut axis_args: Vec<(u64, Axis)> = Vec::new();
            let mut call_val_candidates: Vec<(u64, u64, Option<u64>)> = Vec::new();
            let mut xref_pcs: BTreeSet<u64> = BTreeSet::new();

            fn_sites.sort_by_key(|s| s.address);
            for site in &fn_sites {
                if search_helpers.contains(&site.target) {
                    xref_pcs.insert(site.address);
                    if let Some(arg0) = site.arguments.first().copied().flatten() {
                        let ptr = image.address(arg0);
                        if let Some(desc) = axis_descs.get(&ptr) {
                            if let Some(ax_va) = desc.axis.address {
                                known_axis_vas.insert(ax_va);
                            }
                            axis_args.push((site.address, desc.axis.clone()));
                        } else {
                            let explicit = site
                                .arguments
                                .get(1)
                                .copied()
                                .flatten()
                                .or_else(|| site.tricore_data_arguments.first().copied().flatten())
                                .and_then(|v| usize::try_from(v).ok())
                                .filter(|n| (3..=MAX_AXIS_POINTS).contains(n));
                            if let Some(axis) = AXIS_SCAN_TYPES.into_iter().find_map(|dt| {
                                separate_axis(
                                    image,
                                    ptr,
                                    explicit,
                                    dt,
                                    image.analysis.layout.endian,
                                )
                            }) {
                                if let Some(ax_va) = axis.address {
                                    known_axis_vas.insert(ax_va);
                                }
                                axis_args.push((site.address, axis));
                            }
                        }
                    }
                } else {
                    for &arg in site.arguments.iter().flatten() {
                        let ptr = image.address(arg);
                        if is_ro_mapped(image, ptr, 6) && !known_axis_vas.contains(&ptr) {
                            xref_pcs.insert(site.address);
                            call_val_candidates.push((site.address, ptr, Some(site.target)));
                        }
                    }
                }
            }
            if axis_args.is_empty() {
                continue;
            }
            axis_args.sort_by_key(|(pc, _)| *pc);

            let rows = &image.analysis.instructions
                [image.analysis.instruction_range(func.start, func.end)];
            let mut direct_loads = extract_direct_ro_loads(image, rows);
            direct_loads.retain(|&(_, ptr, _)| !known_axis_vas.contains(&ptr));
            let direct_seen: BTreeSet<u64> = direct_loads.iter().map(|&(_, ptr, _)| ptr).collect();

            let mut xref_loads: Vec<(u64, u64, Option<u64>, Option<DirectLoadHint>)> = image
                .analysis
                .outgoing(func.start, func.end)
                .iter()
                .filter(|r| r.kind == ReferenceKind::Data)
                .filter_map(|r| {
                    let ptr = image.address(r.to);
                    (is_ro_mapped(image, ptr, 6)
                        && !known_axis_vas.contains(&ptr)
                        && !direct_seen.contains(&ptr))
                    .then_some((r.from, ptr, None, None))
                })
                .collect();

            // Prefer explicit interpolation helper calls first, then direct indexed loads,
            // then generic data xrefs.
            let mut val_candidates: Vec<(u64, u64, Option<u64>, Option<DirectLoadHint>)> =
                call_val_candidates
                    .into_iter()
                    .map(|(pc, va, helper)| (pc, va, helper, None))
                    .collect();
            val_candidates.extend(
                direct_loads
                    .into_iter()
                    .map(|(pc, va, hint)| (pc, va, None, hint)),
            );
            val_candidates.append(&mut xref_loads);

            for (val_pc, val_va, helper_va, load_hint) in val_candidates {
                if seen_values.contains(&val_va) {
                    continue;
                }
                let paired = pair_axes_for_load(&axis_args, val_pc);
                if paired.is_empty() {
                    continue;
                }
                let build_for = |axes_vec: Vec<Axis>| -> Option<Candidate> {
                    let reject_small_u16_1d = |c: &Candidate| {
                        helper_va.is_none()
                            && c.axes.len() == 1
                            && c.datatype == A2lDataType::U16
                            && c.axes[0].points.len() < 6
                    };
                    match load_hint {
                        Some(DirectLoadHint::Exact(dt)) => build_separate_candidate(
                            image,
                            val_va,
                            axes_vec,
                            val_va,
                            0,
                            Some(dt),
                            xrefs,
                        )
                        .filter(|c| !reject_small_u16_1d(c)),
                        Some(DirectLoadHint::Word32) => [A2lDataType::F32, A2lDataType::I32]
                            .into_iter()
                            .find_map(|dt| {
                                build_separate_candidate(
                                    image,
                                    val_va,
                                    axes_vec.clone(),
                                    val_va,
                                    0,
                                    Some(dt),
                                    xrefs,
                                )
                            })
                            .filter(|c| !reject_small_u16_1d(c)),
                        None => build_separate_candidate(
                            image, val_va, axes_vec, val_va, 0, None, xrefs,
                        )
                        .filter(|c| !reject_small_u16_1d(c)),
                    }
                };
                let mut matched = None;
                if paired.len() >= 2 {
                    let k = paired.len();
                    // Try contiguous pairs first (reverse recency), then skip pairs.
                    'pair2d: for gap in 1..k {
                        for j in (gap..k).rev() {
                            let i = j - gap;
                            if let Some(cand) =
                                build_for(vec![paired[i].clone(), paired[j].clone()])
                            {
                                matched = Some(cand);
                                break 'pair2d;
                            }
                        }
                    }
                }
                if matched.is_none() {
                    matched = build_for(vec![paired.last().unwrap().clone()]);
                }
                if let Some(ref mut cand) = matched {
                    cand.helper = helper_va;
                    cand.xrefs.insert(val_pc);
                    cand.xrefs.extend(xref_pcs.iter().copied());
                    if seen_values.insert(cand.values_va) {
                        out.push(matched.unwrap());
                    }
                }
            }
        }
    }

    out
}

#[derive(Clone, Copy)]
enum DirectLoadHint {
    Exact(A2lDataType),
    Word32,
}

fn pair_axes_for_load(axis_args: &[(u64, Axis)], val_pc: u64) -> Vec<Axis> {
    let mut picked: Vec<(u64, Axis)> = Vec::new();
    for (call_pc, axis) in axis_args.iter().rev() {
        if *call_pc <= val_pc
            && !picked
                .iter()
                .any(|(_, existing)| existing.address == axis.address)
        {
            picked.push((*call_pc, axis.clone()));
            if picked.len() == 4 {
                break;
            }
        }
    }
    if !picked.is_empty() {
        picked.reverse();
        return picked.into_iter().map(|(_, ax)| ax).collect();
    }
    // Fallback when constant address materialization precedes the search calls.
    let mut after: Vec<Axis> = Vec::new();
    for (call_pc, axis) in axis_args {
        if *call_pc > val_pc
            && call_pc.saturating_sub(val_pc) <= 96
            && !after
                .iter()
                .any(|existing| existing.address == axis.address)
        {
            after.push(axis.clone());
            if after.len() == 4 {
                break;
            }
        }
    }
    if !after.is_empty() {
        return after;
    }
    let mut distinct: Vec<Axis> = Vec::new();
    for (_, axis) in axis_args {
        if !distinct
            .iter()
            .any(|existing| existing.address == axis.address)
        {
            distinct.push(axis.clone());
        }
    }
    if distinct.len() <= 2 {
        distinct
    } else {
        Vec::new()
    }
}

fn parse_imm_operand(tok: &str) -> Option<u64> {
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

fn operands_read_base_reg(operands: &str, reg: &str) -> bool {
    let mut search = operands;
    while let Some(pos) = search.find('[') {
        let after = search[pos + 1..].trim_start();
        if let Some(rest) = after.strip_prefix(reg)
            && (rest.is_empty() || rest.starts_with([',', ']', '+', ' ', '-']))
        {
            return true;
        }
        search = &search[pos + 1..];
    }
    false
}

fn find_indexed_load_info(
    rows: &[Instruction],
    def_idx: usize,
    reg: &str,
) -> (u64, Option<DirectLoadHint>) {
    let caller_saved = matches!(reg, "r0" | "r1" | "r2" | "r3" | "r12");
    for row in &rows[def_idx + 1..] {
        let mnem = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        if (mnem.starts_with("ldr") || mnem.starts_with("vldr"))
            && operands_read_base_reg(&row.operands, reg)
        {
            let hint = match mnem {
                "ldrb" => Some(DirectLoadHint::Exact(A2lDataType::U8)),
                "ldrsb" => Some(DirectLoadHint::Exact(A2lDataType::I8)),
                "ldrh" => Some(DirectLoadHint::Exact(A2lDataType::U16)),
                "ldrsh" => Some(DirectLoadHint::Exact(A2lDataType::I16)),
                "vldr" | "vldr.32" => Some(DirectLoadHint::Exact(A2lDataType::F32)),
                "ldr" => Some(DirectLoadHint::Word32),
                _ => None,
            };
            return (row.address, hint);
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
        ) && let Some((dst, _)) = row.operands.split_once(',')
            && arm32_register(dst) == reg
        {
            break;
        }
    }
    (rows[def_idx].address, None)
}

fn extract_direct_ro_loads(
    image: &ImageData<'_>,
    rows: &[Instruction],
) -> Vec<(u64, u64, Option<DirectLoadHint>)> {
    let mut loads = Vec::new();
    let arch = image.analysis.layout.architecture;
    if !matches!(arch, Architecture::Arm | Architecture::Thumb) {
        return loads;
    }
    let endian = image.analysis.layout.endian;
    let mut movw_lo: BTreeMap<String, (u64, usize)> = BTreeMap::new();
    for (idx, row) in rows.iter().enumerate() {
        let mnem = row.mnemonic.trim_end_matches(".w").trim_end_matches(".n");
        if let Some(pool) = row.data_target
            && mnem.starts_with("ldr")
            && let Some(bytes) = image.read(pool, 4)
            && let Some(word) = read_u32_endian(&bytes, 0, endian)
        {
            let va = image.address(u64::from(word));
            if is_ro_mapped(image, va, 6) {
                let (pc, hint) = row
                    .operands
                    .split_once(',')
                    .map(|(dst, _)| find_indexed_load_info(rows, idx, &arm32_register(dst)))
                    .unwrap_or((row.address, None));
                loads.push((pc, va, hint));
            }
        }
        if matches!(mnem, "mov" | "movs" | "movw")
            && let Some((dst_tok, imm_tok)) = row.operands.split_once(',')
            && let Some(lo) = parse_imm_operand(imm_tok)
        {
            let reg = arm32_register(dst_tok);
            movw_lo.insert(reg, (lo & 0xFFFF, idx));
        } else if mnem == "movt"
            && let Some((dst_tok, imm_tok)) = row.operands.split_once(',')
            && let Some(hi) = parse_imm_operand(imm_tok)
        {
            let reg = arm32_register(dst_tok);
            if let Some(&(lo, lo_idx)) = movw_lo.get(&reg)
                && idx.saturating_sub(lo_idx) <= 24
            {
                let va = image.address(((hi & 0xFFFF) << 16) | lo);
                if is_ro_mapped(image, va, 6) {
                    let (pc, hint) = find_indexed_load_info(rows, idx, &reg);
                    loads.push((pc, va, hint));
                }
            }
        }
    }
    loads
}

fn axis_search_helpers(image: &ImageData<'_>, interp_helpers: &BTreeSet<u64>) -> BTreeSet<u64> {
    let mut helpers = BTreeSet::new();
    for function in &image.analysis.functions {
        if interp_helpers.contains(&function.start) {
            continue;
        }
        let lower = function.name.to_ascii_lowercase();
        let name_hit = lower.contains("axis")
            || lower.contains("search")
            || lower.contains("ssc_")
            || lower.contains("sst_")
            || lower.contains("ifl_")
            || lower.contains("mfx_");
        let rows = &image.analysis.instructions[image
            .analysis
            .instruction_range(function.start, function.end)];
        if rows.is_empty() || rows.len() > 120 {
            continue;
        }
        let has_loop = rows
            .iter()
            .any(|r| r.flow == Flow::Conditional && r.target.is_some_and(|t| t <= r.address));
        let has_cmp = rows.iter().any(|r| {
            r.mnemonic.starts_with("cmp")
                || r.mnemonic.starts_with("vcmp")
                || r.mnemonic.starts_with("fcmp")
                || matches!(
                    r.mnemonic.as_str(),
                    "lt" | "lt.u" | "ge" | "ge.u" | "cmpw" | "e_cmpi" | "se_cmp"
                )
        });
        let has_ret = rows.iter().any(|r| r.flow == Flow::Return);
        if name_hit || (has_loop && has_cmp && has_ret && rows.len() <= 64) {
            helpers.insert(function.start);
        }
    }
    helpers
}

pub(super) fn build_shared_axis_graph(
    maps: &mut [DiscoveredMap],
    a2l: Option<&A2lDatabase>,
) -> (Vec<SharedAxisNode>, Vec<SharedAxisEdge>) {
    let mut a2l_axis_names: BTreeMap<u64, String> = BTreeMap::new();
    if let Some(db) = a2l {
        for ax in &db.axis_pts {
            a2l_axis_names
                .entry(ax.address)
                .or_insert_with(|| ax.name.clone());
        }
    }

    struct AxisGroup {
        axis_va: u64,
        count_address: Option<u64>,
        point_count: usize,
        datatype: A2lDataType,
        byte_order: Option<Endian>,
        points_preview: Vec<f64>,
        consumers: Vec<(usize, u8, u64)>,
    }

    let mut groups: BTreeMap<u64, AxisGroup> = BTreeMap::new();
    for (idx, map) in maps.iter().enumerate() {
        let separate = map.kind.ends_with("_separate");
        let axis_slots = [
            (0u8, map.nx, map.x_axis_va, &map.x_axis_raw),
            (1u8, map.ny, map.y_axis_va, &map.y_axis_raw),
            (2u8, map.nz, map.z_axis_va, &map.z_axis_raw),
        ];
        for (slot, count, va_opt, raw_pts) in axis_slots {
            let Some(axis_va) = va_opt else {
                continue;
            };
            let count_addr = map.axis_count_addresses[slot as usize];
            let canonical_va = count_addr.unwrap_or(axis_va);
            let external = separate
                || axis_va < map.address
                || axis_va >= map.values_va.unwrap_or(map.address);
            if !external || !separate {
                continue;
            }
            let entry = groups.entry(canonical_va).or_insert_with(|| AxisGroup {
                axis_va,
                count_address: count_addr,
                point_count: count,
                datatype: map.axis_types[slot as usize].unwrap_or(map.element_type),
                byte_order: map.axis_byte_orders[slot as usize].or(map.byte_order),
                points_preview: raw_pts.iter().copied().take(8).collect(),
                consumers: Vec::new(),
            });
            entry.consumers.push((idx, slot, map.address));
        }
    }

    let mut nodes = Vec::new();
    let mut edges = Vec::new();
    for (canonical_va, group) in groups {
        let name = a2l_axis_names
            .get(&canonical_va)
            .cloned()
            .unwrap_or_else(|| {
                if group.consumers.len() >= 2 {
                    format!("HOZ_SHARED_AXIS_{canonical_va:08X}")
                } else {
                    format!("HOZ_AXIS_{canonical_va:08X}")
                }
            });
        let mut consumer_maps = Vec::new();
        for (map_idx, slot, map_addr) in group.consumers {
            maps[map_idx].shared_axis_names[slot as usize] = Some(name.clone());
            if !consumer_maps.contains(&map_addr) {
                consumer_maps.push(map_addr);
            }
            edges.push(SharedAxisEdge {
                axis_name: name.clone(),
                axis_address: canonical_va,
                map_address: map_addr,
                axis_slot: slot,
            });
        }
        nodes.push(SharedAxisNode {
            name,
            address: group.axis_va,
            count_address: group.count_address,
            point_count: group.point_count,
            datatype: group.datatype,
            byte_order: group.byte_order,
            points_preview: group.points_preview,
            consumer_maps,
        });
    }
    (nodes, edges)
}

pub(super) fn append_call_site_variants(
    image: &ImageData<'_>,
    site: &CallSiteArguments,
    axis_descs: &BTreeMap<u64, AxisDescriptor>,
    xrefs: &BTreeMap<u64, Vec<u64>>,
) -> Option<Candidate> {
    let arch = image.analysis.layout.architecture_at(site.address);
    if !matches!(
        arch,
        Architecture::TriCore
            | Architecture::Arm
            | Architecture::Thumb
            | Architecture::PowerPc32
            | Architecture::PowerPcVle
            | Architecture::Rh850
            | Architecture::TiC28x
    ) {
        return None;
    }
    let ptrs: Vec<u64> = site
        .arguments
        .iter()
        .take(4)
        .flatten()
        .copied()
        .filter(|&va| va != 0)
        .map(|va| image.address(va))
        .filter(|&va| is_ro_mapped(image, va, 2))
        .collect();
    if ptrs.len() < 2 {
        return None;
    }
    // Check reversed calling convention: (values_ptr, x_ptr, [y_ptr])
    let (&values_va, axis_ptrs) = ptrs.split_first()?;
    if !(1..=2).contains(&axis_ptrs.len()) {
        return None;
    }
    let remaining = if arch == Architecture::TriCore {
        &site.tricore_data_arguments[..]
    } else {
        &site.arguments[ptrs.len()..]
    };
    let endian = image.analysis.layout.endian;
    for &dt in &TYPES {
        let mut axes = Vec::new();
        let mut ok = true;
        for (i, &ptr) in axis_ptrs.iter().enumerate() {
            if let Some(desc) = axis_descs.get(&ptr) {
                axes.push(desc.axis.clone());
                continue;
            }
            let explicit = remaining
                .get(i)
                .copied()
                .flatten()
                .and_then(|v| usize::try_from(v).ok())
                .filter(|len| (3..=MAX_AXIS_POINTS).contains(len));
            if let Some(axis) = separate_axis(image, ptr, explicit, dt, endian) {
                axes.push(axis);
            } else {
                ok = false;
                break;
            }
        }
        if ok
            && let Some(mut cand) =
                build_separate_candidate(image, values_va, axes, values_va, 0, Some(dt), xrefs)
        {
            cand.helper = Some(site.target);
            cand.xrefs.insert(site.address);
            return Some(cand);
        }
    }
    None
}
