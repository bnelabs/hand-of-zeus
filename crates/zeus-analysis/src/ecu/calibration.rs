#![forbid(unsafe_code)]

use super::{SdaReport, canonical_tricore_va, normalize_ecu_va, read_u16_endian};
use crate::{
    Analysis,
    analysis::ReferenceKind,
    ecu_workspace::ipc_values::{CallSiteArguments, calibration_call_sites},
};
use serde::{Deserialize, Serialize};
use std::{
    borrow::Cow,
    collections::{BTreeMap, BTreeSet},
};
use zeus_arch::decode::Flow;
use zeus_core::{
    arch::{Architecture, Endian},
    memory::AddressSpace,
};
use zeus_firmware::automotive::{
    A2lAxisDescription, A2lCharacteristic, A2lDataType, A2lDatabase, A2lExportAxis, A2lExportMap,
    A2lPhysicalValue, convert_raw_to_physical_in,
};

const MAX_AXIS_POINTS: usize = 64;
const MAX_GRID_CELLS: usize = 65_536;
const PREVIEW: usize = 8;
const SCAN_WINDOW: usize = 1024 * 1024;
const MAX_INLINE_BYTES: usize = 6 + (3 * MAX_AXIS_POINTS + MAX_GRID_CELLS) * 4;
const TYPES: [A2lDataType; 4] = [
    A2lDataType::F32,
    A2lDataType::I32,
    A2lDataType::I16,
    A2lDataType::U16,
];
const AXIS_COUNTS: [&str; 3] = ["NO_AXIS_PTS_X", "NO_AXIS_PTS_Y", "NO_AXIS_PTS_Z"];
const AXIS_POINTS: [&str; 3] = ["AXIS_PTS_X", "AXIS_PTS_Y", "AXIS_PTS_Z"];

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2l_module: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub a2l_limits: Option<[f64; 2]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub discovery_source: Option<CalibrationDiscoverySource>,
    pub confidence: f64,
    #[serde(default = "one")]
    pub nz: usize,
    #[serde(default)]
    pub element_type: A2lDataType,
    #[serde(default)]
    pub x_axis_va: Option<u64>,
    #[serde(default)]
    pub y_axis_va: Option<u64>,
    #[serde(default)]
    pub z_axis_va: Option<u64>,
    #[serde(default)]
    pub values_va: Option<u64>,
    #[serde(default)]
    pub x_axis_raw: Vec<f64>,
    #[serde(default)]
    pub y_axis_raw: Vec<f64>,
    #[serde(default)]
    pub z_axis_raw: Vec<f64>,
    #[serde(default)]
    pub z_preview: Vec<f64>,
    #[serde(default)]
    pub x_axis_physical: Vec<Option<A2lPhysicalValue>>,
    #[serde(default)]
    pub y_axis_physical: Vec<Option<A2lPhysicalValue>>,
    #[serde(default)]
    pub z_axis_physical: Vec<Option<A2lPhysicalValue>>,
    #[serde(default)]
    pub z_preview_physical: Vec<Option<A2lPhysicalValue>>,
    #[serde(default)]
    pub compu_method: Option<String>,
    #[serde(default)]
    pub axis_units: [Option<String>; 3],
    #[serde(default)]
    pub axis_types: [Option<A2lDataType>; 3],
    #[serde(default)]
    pub axis_byte_orders: [Option<Endian>; 3],
    #[serde(default)]
    pub axis_count_addresses: [Option<u64>; 3],
    #[serde(default, skip_serializing_if = "all_axes_missing")]
    pub axis_count_types: [Option<A2lDataType>; 3],
    #[serde(default)]
    pub axis_index_reversed: [bool; 3],
    #[serde(default)]
    pub byte_order: Option<Endian>,
    #[serde(default)]
    pub column_major: bool,
    #[serde(default)]
    pub interpolation_helper: Option<u64>,
    #[serde(default)]
    pub annotation: Option<String>,
}

const fn one() -> usize {
    1
}

fn all_axes_missing(types: &[Option<A2lDataType>; 3]) -> bool {
    types.iter().all(Option::is_none)
}

impl DiscoveredMap {
    pub(super) fn logical_cell(&self, stored_index: usize) -> [usize; 3] {
        let shape = [self.nx, self.ny, self.nz];
        let steps = grid_strides(shape, self.column_major);
        std::array::from_fn(|i| {
            let index = stored_index / steps[i] % shape[i];
            if self.axis_index_reversed[i] {
                shape[i] - 1 - index
            } else {
                index
            }
        })
    }

    pub fn can_export_a2l(&self) -> bool {
        if self.axis_index_reversed.contains(&true)
            || (self.x_axis_va.is_none() && !self.x_axis_raw.is_empty())
            || (self.y_axis_va.is_none() && !self.y_axis_raw.is_empty())
            || (self.z_axis_va.is_none() && !self.z_axis_raw.is_empty())
        {
            return false;
        }
        let axes = [
            (self.nx, self.x_axis_va),
            (self.ny, self.y_axis_va),
            (self.nz, self.z_axis_va),
        ];
        let separate = self.kind.ends_with("_separate");
        let mut cursor = self.address;
        for (i, &count_address) in self.axis_count_addresses.iter().enumerate() {
            let Some(count_address) = count_address else {
                continue;
            };
            if self.axis_count_types[i] != Some(A2lDataType::U16) {
                return false;
            }
            if separate {
                if count_address.checked_add(2) != axes[i].1 {
                    return false;
                }
            } else {
                if count_address != cursor {
                    return false;
                }
                cursor = cursor.saturating_add(2);
            }
        }
        if !separate {
            for (i, (count, address)) in axes.into_iter().enumerate() {
                let Some(address) = address else { continue };
                if address != cursor {
                    return false;
                }
                let width = self.axis_types[i].unwrap_or(self.element_type).width();
                cursor = cursor.saturating_add(count.saturating_mul(width) as u64);
            }
        }
        self.values_va == Some(cursor)
    }

    pub fn a2l_export(&self) -> A2lExportMap {
        let mut axes = Vec::new();
        for (index, (count, address)) in [
            (self.nx, self.x_axis_va),
            (self.ny, self.y_axis_va),
            (self.nz, self.z_axis_va),
        ]
        .into_iter()
        .enumerate()
        {
            let Some(address) = address else { break };
            let count_address = self.axis_count_addresses[index];
            axes.push(A2lExportAxis {
                point_count: count,
                address: self
                    .kind
                    .ends_with("_separate")
                    .then_some(count_address.unwrap_or(address)),
                count_prefix: count_address.is_some(),
                datatype: self.axis_types[index],
                byte_order: self.axis_byte_orders[index],
            });
        }
        A2lExportMap {
            name: self.name.clone(),
            address: self.address,
            datatype: self.element_type,
            byte_order: self.byte_order,
            axes,
            value_count: self.nx.saturating_mul(self.ny).saturating_mul(self.nz),
            column_major: self.column_major,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct MapAnnotation {
    pub address: u64,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationDiscoverySource {
    A2lLayout,
    CallArguments,
    InlineLayout,
    A2lAddress,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize, Deserialize)]
pub struct CalibrationReport {
    pub maps: Vec<DiscoveredMap>,
    pub interp_helpers: Vec<u64>,
    pub a2l_matched: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub ambiguous_a2l_addresses: Vec<u64>,
    #[serde(default)]
    pub annotations: Vec<MapAnnotation>,
}

struct ImageData<'a> {
    analysis: &'a Analysis,
    overlay: Option<AddressSpace>,
}

impl<'a> ImageData<'a> {
    fn new(analysis: &'a Analysis) -> Self {
        let overlay = analysis
            .layout
            .banks
            .iter()
            .any(|b| b.active && b.redirects_tricore_data())
            .then(|| AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout));
        Self { analysis, overlay }
    }

    fn address(&self, address: u64) -> u64 {
        calibration_va(self.analysis, address)
    }

    fn read(&self, address: u64, count: usize) -> Option<Cow<'a, [u8]>> {
        let last = address.checked_add(count.checked_sub(1)? as u64)?;
        if let Some(space) = &self.overlay
            && space.banks().iter().any(|bank| {
                bank.active
                    && bank.redirects_tricore_data()
                    && bank.virtual_base <= last
                    && address < bank.virtual_base.saturating_add(bank.size)
            })
        {
            return space.read_virtual(address, count).map(Cow::Owned);
        }
        let section = self.analysis.layout.section(address)?;
        if !section.contains_file_address(last) {
            return None;
        }
        let bytes = self.analysis.bytes_at(address, count);
        (bytes.len() == count).then_some(Cow::Borrowed(bytes))
    }

    fn points(
        &self,
        address: u64,
        count: usize,
        datatype: A2lDataType,
        endian: Endian,
    ) -> Option<Vec<f64>> {
        let bytes = self.read(address, count.checked_mul(datatype.width())?)?;
        words(&bytes, count, datatype, endian)
    }
}

pub(super) fn calibration_va(analysis: &Analysis, address: u64) -> u64 {
    if analysis.layout.architecture != Architecture::TriCore {
        return address;
    }
    // Normalize observed accesses to active OVC backing RAM to the flash
    // calibration address used by the firmware and its A2L.
    let mut redirected = analysis
        .layout
        .banks
        .iter()
        .filter(|bank| bank.active && bank.redirects_tricore_data())
        .filter_map(|bank| bank.linear_to_virtual(address))
        .map(|address| canonical_tricore_va(analysis, address));
    let first = redirected.next();
    let address = first
        .filter(|va| redirected.all(|other| other == *va))
        .unwrap_or(address);
    canonical_tricore_va(analysis, normalize_ecu_va(analysis, address))
}

#[derive(Clone)]
struct Axis {
    address: Option<u64>,
    count_address: Option<u64>,
    count_datatype: Option<A2lDataType>,
    datatype: A2lDataType,
    endian: Endian,
    points: Vec<f64>,
    reverse_index: bool,
}

struct Candidate {
    address: u64,
    axes: Vec<Axis>,
    values_va: u64,
    datatype: A2lDataType,
    endian: Endian,
    values: Vec<f64>,
    byte_size: usize,
    record_size: usize,
    separate: bool,
    column_major: bool,
    helper: Option<u64>,
    xrefs: BTreeSet<u64>,
}

impl Candidate {
    fn shape(&self) -> [usize; 3] {
        let mut dims = [1; 3];
        for (dim, axis) in dims.iter_mut().zip(&self.axes) {
            *dim = axis.points.len();
        }
        dims
    }

    fn ranges(&self) -> Vec<(u64, u64)> {
        let record_end = self.address.saturating_add(self.record_size as u64);
        let mut ranges = vec![(self.address, record_end)];
        for axis in &self.axes {
            if let Some(va) = axis.address {
                let start = axis.count_address.unwrap_or(va);
                let end = va.saturating_add((axis.points.len() * axis.datatype.width()) as u64);
                if start < self.address || end > record_end {
                    ranges.push((start, end));
                }
            }
        }
        ranges
    }
}

fn grid_strides([nx, ny, nz]: [usize; 3], column_major: bool) -> [usize; 3] {
    if column_major {
        [ny * nz, nz, 1]
    } else {
        [1, nx, nx * ny]
    }
}

fn words(bytes: &[u8], count: usize, datatype: A2lDataType, endian: Endian) -> Option<Vec<f64>> {
    let width = datatype.width();
    bytes
        .get(..count.checked_mul(width)?)?
        .chunks_exact(width)
        .map(|bytes| datatype.decode(bytes, endian))
        .collect()
}

fn count_valid(count: usize) -> Option<usize> {
    (1..=MAX_GRID_CELLS).contains(&count).then_some(count)
}

fn cell_count(dims: [usize; 3]) -> Option<usize> {
    let count = dims.into_iter().try_fold(1usize, usize::checked_mul)?;
    (count <= MAX_GRID_CELLS).then_some(count)
}

fn axis_ok(values: &[f64], datatype: A2lDataType) -> bool {
    if values.len() < 3 || (datatype == A2lDataType::F32 && !floats_ok(values)) {
        return false;
    }
    let sign = (values[1] - values[0]).signum();
    let (mut min, mut max) = (f64::INFINITY, 0.0_f64);
    for pair in values.windows(2) {
        let step = (pair[1] - pair[0]) * sign;
        if step <= 0.0 || (datatype == A2lDataType::U16 && step > 12_000.0) {
            return false;
        }
        min = min.min(step);
        max = max.max(step);
    }
    max <= min * 64.0
        && !(datatype == A2lDataType::U16 && values.len() < 6 && values[0] == 0.0 && max == 1.0)
}

fn floats_ok(values: &[f64]) -> bool {
    values.iter().all(|&v| {
        v == 0.0 || {
            let abs = v.abs();
            (1.0e-15..=1.0e15).contains(&abs) && (v as f32).is_normal()
        }
    })
}

fn smooth_grid(values: &[f64], dims: [usize; 3], independent: bool) -> bool {
    let mut strides = 1;
    let mut varying = false;
    for n in dims.into_iter().filter(|&count| count > 1) {
        let mut variation = 0.0;
        let mut curvature = 0.0;
        for (i, &value) in values.iter().enumerate() {
            let point = (i / strides) % n;
            if point + 1 < n {
                let delta = values[i + strides] - value;
                variation += delta.abs();
                if point + 2 < n {
                    curvature += ((values[i + 2 * strides] - values[i + strides]) - delta).abs();
                }
            }
        }
        if (independent && variation == 0.0) || curvature > variation * 0.95 {
            return false;
        }
        varying |= variation > 0.0;
        strides *= n;
    }
    varying
}

fn plausible_values(candidate: &Candidate) -> bool {
    let has_negative = || {
        candidate
            .axes
            .iter()
            .flat_map(|axis| &axis.points)
            .chain(&candidate.values)
            .any(|&value| value < 0.0)
    };
    match candidate.datatype {
        A2lDataType::F32 if !floats_ok(&candidate.values) => return false,
        A2lDataType::I16 | A2lDataType::I32 if !has_negative() => return false,
        A2lDataType::U16 if candidate.axes.len() == 1 && candidate.values.contains(&65535.0) => {
            return false;
        }
        _ => {}
    }
    smooth_grid(
        &candidate.values,
        candidate.shape(),
        candidate.axes.len() == 3,
    )
}

fn inline_map(
    bytes: &[u8],
    address: u64,
    dimensions: usize,
    datatype: A2lDataType,
    endian: Endian,
) -> Option<Candidate> {
    let mut shape = [1; 3];
    for (i, dimension) in shape.iter_mut().take(dimensions).enumerate() {
        let count = usize::from(read_u16_endian(bytes, i * 2, endian)?);
        let bounds = if dimensions == 3 {
            3..=32
        } else if i == 0 && dimensions == 1 {
            4..=64
        } else {
            4..=32
        };
        if !bounds.contains(&count) {
            return None;
        }
        *dimension = count;
    }
    let width = datatype.width();
    let count = cell_count(shape)?;
    let mut offset = dimensions * 2;
    let total = offset + (shape[..dimensions].iter().sum::<usize>() + count) * width;
    let bytes = bytes.get(..total)?;
    let mut axes = Vec::with_capacity(dimensions);
    for (i, len) in shape.into_iter().take(dimensions).enumerate() {
        let points = words(&bytes[offset..], len, datatype, endian)?;
        if !axis_ok(&points, datatype) {
            return None;
        }
        axes.push(Axis {
            address: Some(address.checked_add(offset as u64)?),
            count_address: Some(address.checked_add((i * 2) as u64)?),
            count_datatype: Some(A2lDataType::U16),
            datatype,
            endian,
            points,
            reverse_index: false,
        });
        offset += len * width;
    }
    let candidate = Candidate {
        address,
        axes,
        values_va: address.checked_add(offset as u64)?,
        datatype,
        endian,
        values: words(&bytes[offset..], count, datatype, endian)?,
        byte_size: total,
        record_size: total,
        separate: false,
        column_major: false,
        helper: None,
        xrefs: BTreeSet::new(),
    };
    plausible_values(&candidate).then_some(candidate)
}

fn reverse_axis_index(mode: Option<&str>) -> Option<bool> {
    match mode {
        Some("INDEX_INCR") => Some(false),
        Some("INDEX_DECR") => Some(true),
        _ => None,
    }
}

fn read_declared_axis(
    image: &ImageData<'_>,
    db: &A2lDatabase,
    module: Option<&str>,
    desc: &A2lAxisDescription,
    endian: Endian,
) -> Option<Axis> {
    let ref_name = desc.axis_pts_ref.as_ref()?;
    let axis = db.axis_pts_in(module, ref_name)?;
    let layout = db.record_layout_in(module, &axis.record_layout)?;
    if layout.unmodeled_storage {
        return None;
    }
    let mut address = image.address(axis.address);
    let endian = axis.byte_order.or(desc.byte_order).unwrap_or(endian);
    let mut count_address = None;
    let mut count_datatype = None;
    let mut count = count_valid(axis.max_pts.try_into().ok()?)?;
    for field in &layout.fields {
        address = db.align_field(layout, field.datatype, address)?;
        match field.kind.as_str() {
            "RESERVED" => address = address.checked_add(field.datatype.width() as u64)?,
            "NO_AXIS_PTS_X" => {
                count_address = Some(address);
                count_datatype = Some(field.datatype);
                count = read_count(image, address, field.datatype, endian, count)?;
                address = address.checked_add(field.datatype.width() as u64)?;
            }
            "AXIS_PTS_X" if field.address_type.as_deref() == Some("DIRECT") => {
                let reverse_index = reverse_axis_index(field.index_mode.as_deref())?;
                let mut points = image.points(address, count, field.datatype, endian)?;
                if reverse_index {
                    points.reverse();
                }
                return Some(Axis {
                    address: Some(address),
                    count_address,
                    count_datatype,
                    datatype: field.datatype,
                    endian,
                    points,
                    reverse_index,
                });
            }
            _ => return None,
        }
    }
    None
}

fn read_count(
    image: &ImageData<'_>,
    address: u64,
    datatype: A2lDataType,
    endian: Endian,
    max: usize,
) -> Option<usize> {
    let bytes = image.read(address, datatype.width())?;
    let raw = datatype.decode(&bytes, endian)?;
    (raw.fract() == 0.0 && raw >= 1.0 && raw <= max as f64).then_some(raw as usize)
}

fn declared_map(
    image: &ImageData<'_>,
    db: &A2lDatabase,
    ch: &A2lCharacteristic,
) -> Option<Candidate> {
    let dimensions = match ch.kind.as_str() {
        "CURVE" => 1,
        "MAP" => 2,
        "CUBOID" => 3,
        "VALUE" => 0,
        _ => return None,
    };
    if ch.axes.len() != dimensions
        || ch.address_extension.unwrap_or(0) != 0
        || ch.bit_mask.is_some()
    {
        return None;
    }
    let module = ch.module.as_deref();
    let layout = db.record_layout_in(module, &ch.record_layout)?;
    if layout.unmodeled_storage {
        return None;
    }
    let start = image.address(ch.address);
    let endian = ch
        .byte_order
        .or_else(|| db.byte_order_in(module))
        .unwrap_or(image.analysis.layout.endian);
    let mut cursor = start;
    let mut axes = [None, None, None];
    let mut counts = [1; 3];
    let mut count_addresses = [None; 3];
    let mut count_datatypes = [None; 3];
    for (i, desc) in ch.axes.iter().enumerate() {
        counts[i] = count_valid(desc.max_pts.try_into().ok()?)?;
        match desc.kind.as_str() {
            "COM_AXIS" => {
                let axis = read_declared_axis(image, db, module, desc, endian)?;
                if axis.points.len() > counts[i] {
                    return None;
                }
                counts[i] = axis.points.len();
                axes[i] = Some(axis);
            }
            "FIX_AXIS" => {
                let points = desc.fixed_axis.as_ref()?.points(counts[i])?;
                counts[i] = points.len();
                axes[i] = Some(Axis {
                    address: None,
                    count_address: None,
                    count_datatype: None,
                    datatype: A2lDataType::F64,
                    endian,
                    points,
                    reverse_index: false,
                });
            }
            "STD_AXIS" => {}
            _ => return None,
        }
    }
    let mut grid = None;
    for field in &layout.fields {
        cursor = db.align_field(layout, field.datatype, cursor)?;
        if field.kind == "RESERVED" {
            cursor = cursor.checked_add(field.datatype.width() as u64)?;
        } else if let Some(i) = AXIS_COUNTS.iter().position(|&kind| kind == field.kind) {
            if axes[i].is_some() || grid.is_some() {
                return None;
            }
            let desc = ch.axes.get(i)?;
            let order = desc.byte_order.unwrap_or(endian);
            counts[i] = read_count(image, cursor, field.datatype, order, counts[i])?;
            count_addresses[i] = Some(cursor);
            count_datatypes[i] = Some(field.datatype);
            cursor = cursor.checked_add(field.datatype.width() as u64)?;
        } else if let Some(i) = AXIS_POINTS.iter().position(|&kind| kind == field.kind) {
            if axes[i].is_some() || field.address_type.as_deref() != Some("DIRECT") {
                return None;
            }
            let reverse_index = reverse_axis_index(field.index_mode.as_deref())?;
            let order = ch.axes.get(i)?.byte_order.unwrap_or(endian);
            let mut points = image.points(cursor, counts[i], field.datatype, order)?;
            if reverse_index {
                points.reverse();
            }
            axes[i] = Some(Axis {
                address: Some(cursor),
                datatype: field.datatype,
                endian: order,
                count_address: count_addresses[i],
                count_datatype: count_datatypes[i],
                points,
                reverse_index,
            });
            cursor = cursor.checked_add((counts[i] * field.datatype.width()) as u64)?;
        } else if field.kind == "FNC_VALUES" && field.address_type.as_deref() == Some("DIRECT") {
            let column_major = match field.index_mode.as_deref() {
                Some("ROW_DIR") => false,
                Some("COLUMN_DIR") => true,
                _ => return None,
            };
            let count = cell_count(counts)?;
            grid = Some((
                cursor,
                field.datatype,
                column_major,
                image.points(cursor, count, field.datatype, endian)?,
            ));
            cursor = cursor.checked_add((count * field.datatype.width()) as u64)?;
        } else {
            return None;
        }
    }
    let (values_va, datatype, column_major, mut values) = grid?;
    let axes = axes
        .into_iter()
        .take(dimensions)
        .collect::<Option<Vec<_>>>()?;
    let separate = ch.axes.iter().all(|desc| desc.kind != "STD_AXIS") && !axes.is_empty();
    let steps = grid_strides(counts, column_major);
    for (i, axis) in axes
        .iter()
        .enumerate()
        .filter(|(_, axis)| axis.reverse_index)
    {
        let (count, stride) = (axis.points.len(), steps[i]);
        for index in 0..values.len() {
            let coordinate = index / stride % count;
            if coordinate < count / 2 {
                let other = index + (count - 1 - 2 * coordinate) * stride;
                values.swap(index, other);
            }
        }
    }
    let external_size: usize = ch
        .axes
        .iter()
        .zip(&axes)
        .filter(|(desc, _)| desc.kind == "COM_AXIS")
        .filter_map(|(_, axis)| {
            let address = axis.address?;
            Some(
                axis.points.len() * axis.datatype.width()
                    + axis
                        .count_address
                        .map_or(0, |count| (address - count) as usize),
            )
        })
        .sum();
    let record_size = (cursor - start) as usize;
    Some(Candidate {
        address: start,
        axes,
        values_va,
        datatype,
        endian,
        values,
        byte_size: record_size + external_size,
        record_size,
        separate,
        column_major,
        helper: None,
        xrefs: BTreeSet::new(),
    })
}

fn separate_axis(
    image: &ImageData<'_>,
    address: u64,
    explicit: Option<usize>,
    datatype: A2lDataType,
    endian: Endian,
) -> Option<Axis> {
    let decode = |address, count_address, count| {
        let points = image.points(address, count, datatype, endian)?;
        axis_ok(&points, datatype).then_some(Axis {
            address: Some(address),
            count_address,
            count_datatype: count_address.map(|_| A2lDataType::U16),
            datatype,
            endian,
            points,
            reverse_index: false,
        })
    };
    if let Some(header) = image.read(address, 2)
        && let Some(count) = read_u16_endian(&header, 0, endian).map(usize::from)
        && (3..=MAX_AXIS_POINTS).contains(&count)
        && explicit.is_none_or(|len| len == count)
        && let Some(axis) = decode(address.checked_add(2)?, Some(address), count)
    {
        return Some(axis);
    }
    if let Some(count) = explicit {
        return decode(address, None, count);
    }
    let width = datatype.width();
    let mut points = Vec::new();
    for index in 0..=MAX_AXIS_POINTS {
        let cursor = address.checked_add((index * width) as u64)?;
        let Some(value) = image
            .read(cursor, width)
            .and_then(|bytes| datatype.decode(&bytes, endian))
        else {
            break;
        };
        points.push(value);
        if points.len() >= 3 && !axis_ok(&points, datatype) {
            points.pop();
            break;
        }
    }
    (points.len() <= MAX_AXIS_POINTS && axis_ok(&points, datatype)).then_some(Axis {
        address: Some(address),
        count_address: None,
        count_datatype: None,
        datatype,
        endian,
        points,
        reverse_index: false,
    })
}

fn join_call(
    image: &ImageData<'_>,
    site: &CallSiteArguments,
    declared: Option<&Candidate>,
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
    ) {
        return None;
    }
    let mut pointers = Vec::new();
    for &argument in site.arguments.iter().take(4) {
        let Some(address) = argument.filter(|&va| va != 0).map(|va| image.address(va)) else {
            break;
        };
        if image.read(address, 2).is_none() {
            break;
        }
        pointers.push(address);
    }
    let (&values_va, axes_pointers) = pointers.split_last()?;
    if !(1..=3).contains(&axes_pointers.len()) {
        return None;
    }
    if let Some(declared) = declared
        && declared.values_va == values_va
        && declared.axes.len() == axes_pointers.len()
        && declared
            .axes
            .iter()
            .zip(axes_pointers)
            .all(|(axis, &ptr)| Some(ptr) == axis.address || Some(ptr) == axis.count_address)
    {
        return Some(Candidate {
            address: declared.address,
            axes: declared.axes.clone(),
            values_va,
            datatype: declared.datatype,
            endian: declared.endian,
            values: declared.values.clone(),
            byte_size: declared.byte_size,
            record_size: declared.record_size,
            separate: true,
            column_major: declared.column_major,
            helper: Some(site.target),
            xrefs: BTreeSet::from([site.address]),
        });
    }
    let remaining = if arch == Architecture::TriCore {
        &site.tricore_data_arguments[..]
    } else {
        &site.arguments[pointers.len()..]
    };
    let endian = image.analysis.layout.endian;
    TYPES.into_iter().find_map(|datatype| {
        let mut dims = [1; 3];
        let mut axes = Vec::new();
        for (i, &pointer) in axes_pointers.iter().enumerate() {
            let explicit = remaining
                .get(i)
                .copied()
                .flatten()
                .and_then(|v| usize::try_from(v).ok())
                .filter(|len| (3..=MAX_AXIS_POINTS).contains(len));
            let axis = separate_axis(image, pointer, explicit, datatype, endian)?;
            dims[i] = axis.points.len();
            axes.push(axis);
        }
        let count = cell_count(dims)?;
        let byte_size = (count + dims[..axes.len()].iter().sum::<usize>()) * datatype.width()
            + 2 * axes
                .iter()
                .filter(|axis| axis.count_address.is_some())
                .count();
        let candidate = Candidate {
            address: values_va,
            axes,
            values_va,
            datatype,
            endian,
            values: image.points(values_va, count, datatype, endian)?,
            byte_size,
            record_size: count * datatype.width(),
            separate: true,
            column_major: false,
            helper: Some(site.target),
            xrefs: BTreeSet::from([site.address]),
        };
        let mut ranges = candidate.ranges();
        ranges.sort_unstable();
        (ranges.windows(2).all(|w| w[0].1 <= w[1].0) && plausible_values(&candidate))
            .then_some(candidate)
    })
}

fn interpolation_helpers(analysis: &Analysis, supplied: &[u64]) -> BTreeSet<u64> {
    let mut helpers: BTreeSet<_> = supplied
        .iter()
        .map(|&address| {
            let address = if matches!(
                analysis.layout.architecture,
                Architecture::Arm | Architecture::Thumb
            ) {
                address & !1
            } else {
                address
            };
            canonical_tricore_va(analysis, address)
        })
        .collect();
    for function in &analysis.functions {
        let insns =
            &analysis.instructions[analysis.instruction_range(function.start, function.end)];
        if insns.is_empty() {
            continue;
        }
        let mut multiply = false;
        let mut shift = false;
        let mut conditional = false;
        let mut float = false;
        for row in insns {
            let op = row.mnemonic.as_str();
            multiply |= matches!(
                op,
                "mul"
                    | "muls"
                    | "madd"
                    | "mullw"
                    | "mulh"
                    | "se_mullw"
                    | "mul.f"
                    | "madd.f"
                    | "vmul.f32"
                    | "vmla.f32"
            );
            shift |= matches!(
                op,
                "sh" | "sha"
                    | "shr"
                    | "sar"
                    | "srwi"
                    | "se_srwi"
                    | "se_srawi"
                    | "lsl"
                    | "lsls"
                    | "lsr"
                    | "lsrs"
                    | "asr"
                    | "asrs"
                    | "shl"
            );
            float |= matches!(
                op,
                "add.f" | "sub.f" | "madd.f" | "vadd.f32" | "vsub.f32" | "vmla.f32"
            );
            conditional |= matches!(row.flow, Flow::Conditional);
        }
        if (conditional && multiply && (shift || float))
            || function.name.to_ascii_lowercase().contains("interp")
        {
            helpers.insert(canonical_tricore_va(analysis, function.start));
        }
    }
    helpers
}

fn map_kind(dimensions: usize, separate: bool) -> &'static str {
    match (dimensions, separate) {
        (1, false) => "curve_1d",
        (1, true) => "curve_1d_separate",
        (2, false) => "map_2d",
        (2, true) => "map_2d_separate",
        (3, false) => "cuboid_3d",
        (3, true) => "cuboid_3d_separate",
        _ => "value",
    }
}

fn map_unit(db: &A2lDatabase, module: Option<&str>, method: &str) -> Option<String> {
    db.compu_method_in(module, method)
        .map(|method| method.unit.clone())
        .filter(|unit| !unit.is_empty())
}

fn physical(
    db: &A2lDatabase,
    module: Option<&str>,
    method: &str,
    values: &[f64],
    limits: [f64; 2],
) -> Vec<Option<A2lPhysicalValue>> {
    values
        .iter()
        .map(|&raw| convert_raw_to_physical_in(db, module, method, raw, Some(limits)))
        .collect()
}

fn render_range(
    values: &[f64],
    converted: &[Option<A2lPhysicalValue>],
    unit: Option<&str>,
) -> String {
    let mut extrema = [f64::INFINITY, f64::NEG_INFINITY];
    let mut enum_values = BTreeSet::new();
    let mut include = |value: f64| {
        extrema[0] = extrema[0].min(value);
        extrema[1] = extrema[1].max(value);
    };
    if converted.is_empty() {
        values.iter().copied().for_each(&mut include);
    } else {
        for value in converted.iter().flatten() {
            match value {
                A2lPhysicalValue::Number(value) => include(*value),
                A2lPhysicalValue::Text(text) => {
                    enum_values.insert(text.as_str());
                }
            }
        }
    }
    let format = |value: f64| {
        if value != 0.0 && !(0.001..1.0e6).contains(&value.abs()) {
            format!("{value:.4e}")
        } else {
            let display = format!("{value:.4}");
            display
                .trim_end_matches('0')
                .trim_end_matches('.')
                .to_owned()
        }
    };
    if extrema[0].is_finite() {
        let [low, high] = extrema.map(format);
        let range = if low == high {
            low
        } else {
            format!("{low}..{high}")
        };
        let unit = unit.map_or(if converted.is_empty() { "raw" } else { "" }, str::trim);
        if unit.is_empty() {
            range
        } else {
            format!("{range} {unit}")
        }
    } else if !enum_values.is_empty() {
        enum_values
            .into_iter()
            .take(4)
            .collect::<Vec<_>>()
            .join("/")
    } else {
        "unavailable".into()
    }
}

fn materialize(
    candidate: Candidate,
    db: Option<&A2lDatabase>,
    ch: Option<&A2lCharacteristic>,
    xrefs: &BTreeMap<u64, Vec<u64>>,
) -> DiscoveredMap {
    let module = ch.and_then(|ch| ch.module.as_deref());
    let address = candidate.address;
    let dims = candidate.shape();
    let mut sites = candidate.xrefs.clone();
    for (start, end) in candidate.ranges() {
        sites.extend(
            xrefs
                .range(start..end)
                .flat_map(|(_, sites)| sites)
                .copied(),
        );
    }
    let label = match candidate.axes.len() {
        1 => "CalCurve1D",
        2 => "CalMap2D",
        3 => "CalCuboid3D",
        _ => "CalValue",
    };
    let mut map = DiscoveredMap {
        name: ch.map_or_else(|| format!("{label}_{address:08X}"), |ch| ch.name.clone()),
        a2l_module: module.map(str::to_owned),
        discovery_source: Some(if ch.is_some() {
            CalibrationDiscoverySource::A2lLayout
        } else if candidate.helper.is_some() {
            CalibrationDiscoverySource::CallArguments
        } else {
            CalibrationDiscoverySource::InlineLayout
        }),
        kind: map_kind(candidate.axes.len(), candidate.separate).into(),
        address,
        nx: dims[0],
        ny: dims[1],
        nz: dims[2],
        byte_size: candidate.byte_size,
        values_va: Some(candidate.values_va),
        element_type: candidate.datatype,
        byte_order: Some(candidate.endian),
        column_major: candidate.column_major,
        interpolation_helper: candidate.helper,
        xref_sites: sites.into_iter().collect(),
        z_preview: candidate.values.iter().copied().take(PREVIEW).collect(),
        confidence: if ch.is_some() {
            1.0
        } else if candidate.helper.is_some() {
            0.95
        } else {
            0.85
        },
        ..DiscoveredMap::default()
    };
    let mut annotations = Vec::new();
    for (i, axis) in candidate.axes.iter().enumerate() {
        let spec = ch.and_then(|ch| ch.axes.get(i));
        let converted = match (db, spec) {
            (Some(db), Some(spec)) => {
                map.axis_units[i] = map_unit(db, module, &spec.compu_method);
                physical(db, module, &spec.compu_method, &axis.points, spec.limits)
            }
            _ => Vec::new(),
        };
        let range = render_range(&axis.points, &converted, map.axis_units[i].as_deref());
        annotations.push(format!("{}={range}", ["X", "Y", "Z"][i]));
        let raw = axis.points.iter().copied().take(PREVIEW).collect();
        let preview = if axis.datatype == A2lDataType::U16 {
            axis.points
                .iter()
                .take(PREVIEW)
                .map(|&value| value as u16)
                .collect()
        } else {
            Vec::new()
        };
        let converted = converted.into_iter().take(PREVIEW).collect();
        map.axis_types[i] = axis.address.map(|_| axis.datatype);
        map.axis_byte_orders[i] = axis.address.map(|_| axis.endian);
        map.axis_count_addresses[i] = axis.count_address;
        map.axis_count_types[i] = axis.count_datatype;
        map.axis_index_reversed[i] = axis.reverse_index;
        match i {
            0 => {
                map.x_axis_va = axis.address;
                map.x_axis_preview = preview;
                map.x_axis_raw = raw;
                map.x_axis_physical = converted;
            }
            1 => {
                map.y_axis_va = axis.address;
                map.y_axis_preview = preview;
                map.y_axis_raw = raw;
                map.y_axis_physical = converted;
            }
            _ => {
                map.z_axis_va = axis.address;
                map.z_axis_raw = raw;
                map.z_axis_physical = converted;
            }
        }
    }
    let converted = if let (Some(db), Some(ch)) = (db, ch) {
        map.compu_method = Some(ch.compu_method.clone());
        map.a2l_unit = map_unit(db, module, &ch.compu_method);
        map.a2l_limits = Some([ch.lower_limit, ch.upper_limit]);
        physical(
            db,
            module,
            &ch.compu_method,
            &candidate.values,
            [ch.lower_limit, ch.upper_limit],
        )
    } else {
        Vec::new()
    };
    let range = render_range(&candidate.values, &converted, map.a2l_unit.as_deref());
    let axis_label = if candidate.axes.len() == 3 {
        "Values"
    } else {
        "Z"
    };
    annotations.push(format!("{axis_label}={range}"));
    map.z_preview_physical = converted.into_iter().take(PREVIEW).collect();
    let shape = dims
        .into_iter()
        .take(candidate.axes.len())
        .map(|dim| dim.to_string())
        .collect::<Vec<_>>()
        .join("x");
    let dtype = match candidate.datatype {
        A2lDataType::F32 => "f32",
        A2lDataType::I16 => "i16",
        A2lDataType::I32 => "i32",
        A2lDataType::U16 => "u16",
        other => other.asap2(),
    };
    let annotation = format!(
        "{label} {} [{}{}{}] {}",
        map.name,
        shape,
        if shape.is_empty() { "" } else { " " },
        dtype,
        annotations.join(", ")
    );
    map.annotation = Some(annotation.split_whitespace().collect::<Vec<_>>().join(" "));
    map
}

fn add_candidate(
    maps: &mut BTreeMap<u64, DiscoveredMap>,
    claimed: &mut BTreeMap<u64, u64>,
    candidate: Candidate,
    db: Option<&A2lDatabase>,
    ch: Option<&A2lCharacteristic>,
    xrefs: &BTreeMap<u64, Vec<u64>>,
) {
    let ranges = candidate.ranges();
    let map = materialize(candidate, db, ch, xrefs);
    if let Some(existing) = maps.get_mut(&map.address) {
        if existing.values_va == map.values_va
            && existing.x_axis_va == map.x_axis_va
            && existing.y_axis_va == map.y_axis_va
            && existing.z_axis_va == map.z_axis_va
        {
            existing.xref_sites.extend(map.xref_sites);
            existing.xref_sites.sort_unstable();
            existing.xref_sites.dedup();
            existing.interpolation_helper =
                existing.interpolation_helper.or(map.interpolation_helper);
        }
        return;
    }
    claim_ranges(claimed, ranges);
    maps.insert(map.address, map);
}

fn claim_ranges(claimed: &mut BTreeMap<u64, u64>, ranges: Vec<(u64, u64)>) {
    for (mut start, mut end) in ranges {
        if let Some((&previous, &previous_end)) = claimed.range(..=start).next_back()
            && previous_end >= start
        {
            start = previous;
            end = end.max(previous_end);
        }
        while let Some((&next, &next_end)) = claimed.range(start..=end).next() {
            claimed.remove(&next);
            end = end.max(next_end);
        }
        claimed.insert(start, end);
    }
}

fn overlapping_end(claimed: &BTreeMap<u64, u64>, start: u64, end: u64) -> Option<u64> {
    claimed
        .range(..end)
        .next_back()
        .and_then(|(_, &claimed_end)| (claimed_end > start).then_some(claimed_end))
}

/// Recover calibration maps using direct A2L layouts, interpolation call sites and inline headers.
pub fn discover_calibration_maps(
    analysis: &Analysis,
    sda: Option<&SdaReport>,
    a2l: Option<&A2lDatabase>,
) -> CalibrationReport {
    discover_calibration_maps_with_helpers(analysis, sda, a2l, &[])
}

pub fn discover_calibration_maps_with_helpers(
    analysis: &Analysis,
    sda: Option<&SdaReport>,
    a2l: Option<&A2lDatabase>,
    helpers: &[u64],
) -> CalibrationReport {
    let image = ImageData::new(analysis);
    let mut xrefs: BTreeMap<u64, Vec<u64>> = BTreeMap::new();
    for xr in sda.into_iter().flat_map(|report| &report.xrefs) {
        xrefs
            .entry(image.address(xr.normalized_va))
            .or_default()
            .push(xr.insn_address);
    }
    for reference in analysis
        .outgoing(0, u64::MAX)
        .iter()
        .filter(|reference| reference.kind == ReferenceKind::Data)
    {
        xrefs
            .entry(image.address(reference.to))
            .or_default()
            .push(reference.from);
    }
    let mut definitions_by_address = BTreeMap::<u64, Vec<&A2lCharacteristic>>::new();
    if let Some(db) = a2l {
        for ch in &db.characteristics {
            if ch.address_extension.unwrap_or(0) == 0 {
                let address = image.address(ch.address);
                definitions_by_address.entry(address).or_default().push(ch);
            }
        }
    }
    let definitions: BTreeMap<_, _> = definitions_by_address
        .iter()
        .filter_map(|(&address, group)| match group.as_slice() {
            [definition] => Some((address, *definition)),
            _ => None,
        })
        .collect();
    let conflicts: BTreeSet<_> = definitions_by_address
        .iter()
        .filter_map(|(&address, group)| (group.len() > 1).then_some(address))
        .collect();
    let mut maps = BTreeMap::new();
    let mut claimed = BTreeMap::new();
    let mut aliases = Vec::new();
    if let Some(db) = a2l {
        for &ch in definitions.values() {
            if let Some(candidate) = declared_map(&image, db, ch) {
                add_candidate(
                    &mut maps,
                    &mut claimed,
                    candidate,
                    Some(db),
                    Some(ch),
                    &xrefs,
                );
            }
        }
        for address in &conflicts {
            let group = &definitions_by_address[address];
            let module = &group[0].module;
            let mut names = BTreeSet::new();
            if !group
                .iter()
                .all(|ch| &ch.module == module && names.insert(&ch.name))
            {
                continue;
            }
            // Several names in one module can describe separate logical views
            // over one stored map. Preserve each verified view for inspection.
            for &ch in group.iter().filter(|ch| !ch.axes.is_empty()) {
                if let Some(candidate) = declared_map(&image, db, ch) {
                    claim_ranges(&mut claimed, candidate.ranges());
                    aliases.push(materialize(candidate, Some(db), Some(ch), &xrefs));
                }
            }
        }
    }
    let helpers = interpolation_helpers(analysis, helpers);
    for site in calibration_call_sites(analysis, &helpers) {
        let decl = site
            .arguments
            .iter()
            .take(4)
            .flatten()
            .filter_map(|&addr| definitions.get(&image.address(addr)))
            .find_map(|ch| a2l.and_then(|db| declared_map(&image, db, ch)));
        if let Some(joined) = join_call(&image, &site, decl.as_ref()) {
            add_candidate(&mut maps, &mut claimed, joined, None, None, &xrefs);
        }
    }

    let endian = analysis.layout.endian;
    for section in &analysis.layout.sections {
        if section.group.contains("Mirror") || section.writable || section.backed_size() < 16 {
            continue;
        }
        let start = section.address;
        let size = section.backed_size();
        let mut offset = 0;
        for window in (0..size).step_by(SCAN_WINDOW) {
            let end = window.saturating_add(SCAN_WINDOW).min(size);
            if offset >= end {
                continue;
            }
            // Start each candidate once and keep enough lookahead for maps
            // whose headers begin just before the end of this window.
            let backed_end = end.saturating_add(MAX_INLINE_BYTES - 1).min(size);
            let Some(bytes) = image.read(start + window as u64, backed_end - window) else {
                offset = end;
                continue;
            };
            while offset < end && size - offset >= 16 {
                let address = start + offset as u64;
                let local = offset - window;
                if let Some(end) = overlapping_end(&claimed, address, address + 1) {
                    offset = ((end - start) as usize + 1) & !1;
                    continue;
                }
                if !read_u16_endian(&bytes, local, endian)
                    .is_some_and(|n| (3..=MAX_AXIS_POINTS as u16).contains(&n))
                {
                    offset += 2;
                    continue;
                }
                let candidate = [3, 2, 1].into_iter().find_map(|dimensions| {
                    TYPES.into_iter().find_map(|datatype| {
                        let candidate =
                            inline_map(&bytes[local..], address, dimensions, datatype, endian)?;
                        let end = address.checked_add(candidate.byte_size as u64)?;
                        let referenced = xrefs.range(address..end).next().is_some();
                        if (dimensions == 1
                            && datatype == A2lDataType::U16
                            && candidate.axes[0].points.len() < 6
                            && !referenced)
                            || overlapping_end(&claimed, address, end).is_some()
                        {
                            return None;
                        }
                        Some(candidate)
                    })
                });
                if let Some(candidate) = candidate {
                    offset += candidate.byte_size;
                    add_candidate(&mut maps, &mut claimed, candidate, None, None, &xrefs);
                } else {
                    offset += 2;
                }
            }
        }
    }

    let mut a2l_matched = aliases.len();
    if let Some(db) = a2l {
        for (&address, &ch) in &definitions {
            maps.entry(address).or_insert_with(|| DiscoveredMap {
                name: ch.name.clone(),
                kind: ch.kind.to_ascii_lowercase(),
                address,
                nx: 1,
                ny: 1,
                nz: 1,
                a2l_module: ch.module.clone(),
                discovery_source: Some(CalibrationDiscoverySource::A2lAddress),
                a2l_unit: map_unit(db, ch.module.as_deref(), &ch.compu_method),
                compu_method: Some(ch.compu_method.clone()),
                xref_sites: xrefs.get(&address).cloned().unwrap_or_default(),
                ..DiscoveredMap::default()
            });
            a2l_matched += 1;
        }
    }
    let mut maps: Vec<_> = maps.into_values().chain(aliases).collect();
    maps.sort_by(|a, b| (a.address, &a.name).cmp(&(b.address, &b.name)));
    let annotations = maps
        .iter()
        .filter(|map| !conflicts.contains(&map.address))
        .filter_map(|map| Some((map, map.annotation.as_ref()?)))
        .flat_map(|(map, text)| {
            std::iter::once(map.address)
                .chain(map.xref_sites.iter().copied())
                .map(move |address| MapAnnotation {
                    address,
                    text: text.clone(),
                })
        })
        .collect();
    CalibrationReport {
        maps,
        interp_helpers: helpers.into_iter().collect(),
        a2l_matched,
        ambiguous_a2l_addresses: conflicts.into_iter().collect(),
        annotations,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::{
        arch::{Layout, Section},
        mapping::{BankController, MemoryBank},
    };

    #[test]
    fn logical_cell_coordinates_apply_each_axes_index_direction() {
        let mut map = DiscoveredMap {
            nx: 3,
            ny: 2,
            nz: 4,
            axis_index_reversed: [true, false, true],
            ..DiscoveredMap::default()
        };
        assert_eq!(map.logical_cell(0), [2, 0, 3]);
        assert_eq!(map.logical_cell(7), [1, 0, 2]);
        map.column_major = true;
        assert_eq!(map.logical_cell(7), [2, 1, 0]);
    }

    #[test]
    fn separate_axis_curve_reads_across_active_ovc_boundaries() {
        let base = 0x8000_0000;
        let axis = base + 0x20;
        let values = base + 0x60;
        let mut bytes = vec![0xff; 160];
        for (offset, words) in [(0x20, [-40_i16, -10, 0, 50]), (0x60, [10, 20, 30, 40])] {
            for (i, value) in words.into_iter().enumerate() {
                bytes[offset + i * 2..][..2].copy_from_slice(&value.to_le_bytes());
            }
        }
        bytes[0x80..0x84].copy_from_slice(&[15, 0, 25, 0]);
        let mut layout = Layout::new("test", Architecture::TriCore, Endian::Little, 32);
        layout.slice = 0..bytes.len();
        layout.sections.push(Section {
            name: "cal".into(),
            group: "PFlash".into(),
            address: base,
            size: 128,
            offset: 0,
            file_size: 128,
            executable: false,
            writable: false,
            data: None,
        });
        layout.banks.push(MemoryBank {
            id: 0,
            name: "test-ovc".into(),
            group: "OVC".into(),
            virtual_base: values,
            size: 4,
            file_offset: 0x80,
            file_size: 4,
            executable: false,
            writable: true,
            active: true,
            overlay: true,
            linear_base: Some(0x9000_0000),
            controller: BankController::TriCoreOvc,
        });
        let analysis = Analysis::with_layout(Arc::from(bytes), layout, &mut |_| {});
        let image = ImageData::new(&analysis);
        let site = CallSiteArguments {
            address: base,
            target: base + 2,
            arguments: vec![Some(axis | 0x2000_0000), Some(values | 0x2000_0000)],
            tricore_data_arguments: vec![Some(4)],
        };
        let candidate = join_call(&image, &site, None).expect("separate curve");
        assert_eq!(candidate.datatype, A2lDataType::I16);
        assert_eq!(candidate.values, [15.0, 25.0, 30.0, 40.0]);
        assert_eq!(candidate.axes[0].points, [-40.0, -10.0, 0.0, 50.0]);
        assert_eq!(image.address(0x9000_0002), values + 2);
    }

    #[test]
    fn typed_inline_rejects_nan_subnormal_and_nonmonotonic_axes() {
        let layout = |axes: [f32; 4]| {
            [4, 0]
                .into_iter()
                .chain(
                    axes.into_iter()
                        .chain([1.0, 3.0, 6.0, 10.0])
                        .flat_map(f32::to_le_bytes),
                )
                .collect::<Vec<_>>()
        };
        let parse = |bytes: &[u8]| inline_map(bytes, 32, 1, A2lDataType::F32, Endian::Little);
        assert!(parse(&layout([1.0, 3.0, 5.0, 7.0])).is_some());
        assert!(parse(&layout([1.0, 5.0, 3.0, 7.0])).is_none());
        assert!(parse(&layout([f32::from_bits(1), 3.0, 5.0, 7.0])).is_none());
        assert!(parse(&layout([1.0, f32::NAN, 5.0, 7.0])).is_none());
    }
}
