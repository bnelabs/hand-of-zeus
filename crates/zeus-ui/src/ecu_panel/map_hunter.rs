#![forbid(unsafe_code)]

use super::surface_view::CalibrationDiffMode;
use super::{CellTuneDiff, MapCellView, MapGridView, cell_color};
use eframe::egui::{self, Ui};
use serde::{Deserialize, Serialize};
use zeus_analysis::{
    Analysis,
    ecu::{CalibrationDiscoverySource, CalibrationScoreBreakdown, DiscoveredMap},
};
use zeus_core::{ByteSource, arch::Endian, memory::AddressSpace};
use zeus_firmware::automotive::{A2lDataType, A2lPhysicalValue};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CellEditOp {
    #[default]
    Set,
    AddDelta,
    MultiplyPercent,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
pub struct MapHunterConfig {
    pub enabled: bool,
    pub address: u64,
    pub address_text: String,
    pub nx: usize,
    pub ny: usize,
    pub nz: usize,
    pub element_type: A2lDataType,
    pub endian: Endian,
    pub column_major: bool,
    pub row_stride_bytes: Option<usize>,
    pub header_skip_bytes: usize,
    pub scale: f64,
    pub offset: f64,
    pub unit: String,
    pub min_rank_score: f64,
    pub name_draft: String,
}

impl Default for MapHunterConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            address: 0,
            address_text: "0x0".into(),
            nx: 8,
            ny: 8,
            nz: 1,
            element_type: A2lDataType::U16,
            endian: Endian::Little,
            column_major: false,
            row_stride_bytes: None,
            header_skip_bytes: 0,
            scale: 1.0,
            offset: 0.0,
            unit: String::new(),
            min_rank_score: 0.0,
            name_draft: String::new(),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Deserialize, Serialize)]
pub struct PromotedMap {
    pub name: String,
    pub address: u64,
    pub nx: usize,
    pub ny: usize,
    pub nz: usize,
    pub element_type: A2lDataType,
    pub endian: Endian,
    pub column_major: bool,
    pub row_stride_bytes: Option<usize>,
    pub header_skip_bytes: usize,
    pub scale: f64,
    pub offset: f64,
    pub unit: Option<String>,
    pub preview_score: f64,
}

impl PromotedMap {
    pub fn to_discovered_map(&self, analysis: &Analysis) -> DiscoveredMap {
        let unit = u64::from(analysis.layout.address_unit_bytes().max(1));
        let values_va = self
            .address
            .saturating_add((self.header_skip_bytes as u64).div_ceil(unit));
        let elem_w = self.element_type.width();
        let count = self.nx.saturating_mul(self.ny).saturating_mul(self.nz);
        let row_bytes = self.row_stride_bytes.unwrap_or(self.nx * elem_w);
        let byte_size = self.header_skip_bytes
            + if self.column_major {
                count * elem_w
            } else {
                self.ny.saturating_mul(self.nz).saturating_mul(row_bytes)
            };
        let mut z_preview = Vec::new();
        let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
        let preview_span = byte_size.saturating_sub(self.header_skip_bytes);
        if preview_span >= elem_w
            && let Some(raw_bytes) = space.read_virtual(values_va, preview_span)
        {
            'preview: for y in 0..self.ny {
                for x in 0..self.nx {
                    if z_preview.len() >= 8 {
                        break 'preview;
                    }
                    if let Some(off) = cell_byte_offset(
                        self.nx,
                        self.ny,
                        [x, y, 0],
                        elem_w,
                        self.column_major,
                        self.row_stride_bytes,
                    ) && let Some(chunk) = raw_bytes.get(off..off + elem_w)
                        && let Some(v) = self.element_type.decode(chunk, self.endian)
                    {
                        z_preview.push(v);
                    }
                }
            }
        }
        let kind = if self.ny <= 1 && self.nz <= 1 {
            "curve_1d"
        } else if self.nz <= 1 {
            "map_2d"
        } else {
            "cuboid_3d"
        };
        DiscoveredMap {
            name: self.name.clone(),
            kind: kind.into(),
            address: self.address,
            nx: self.nx,
            ny: self.ny,
            nz: self.nz,
            byte_size,
            a2l_unit: self.unit.clone(),
            discovery_source: Some(CalibrationDiscoverySource::InlineLayout),
            confidence: 0.99,
            element_type: self.element_type,
            values_va: Some(values_va),
            z_preview,
            byte_order: Some(self.endian),
            column_major: self.column_major,
            annotation: Some(format!(
                "MapHunter {} [{}x{}x{} {}]",
                self.name,
                self.nx,
                self.ny,
                self.nz,
                self.element_type.asap2()
            )),
            score: Some(CalibrationScoreBreakdown {
                code_xref_score: 0.85,
                surface_smoothness_score: self.preview_score,
                axis_monotonicity_score: 0.85,
                gradient_coherence_score: self.preview_score,
                composite: self.preview_score.clamp(0.5, 1.0),
            }),
            address_unit: unit,
            ..DiscoveredMap::default()
        }
    }
}

pub(super) fn encode_cell_value(
    datatype: A2lDataType,
    endian: Endian,
    value: f64,
) -> Result<Vec<u8>, String> {
    if !value.is_finite() {
        return Err("Cell value must be finite.".into());
    }
    let out = match (datatype, endian) {
        (A2lDataType::U8, _) => vec![value.round().clamp(0.0, 255.0) as u8],
        (A2lDataType::I8, _) => vec![(value.round().clamp(-128.0, 127.0) as i8) as u8],
        (A2lDataType::U16, Endian::Little) => (value.round().clamp(0.0, f64::from(u16::MAX))
            as u16)
            .to_le_bytes()
            .to_vec(),
        (A2lDataType::U16, Endian::Big) => (value.round().clamp(0.0, f64::from(u16::MAX)) as u16)
            .to_be_bytes()
            .to_vec(),
        (A2lDataType::I16, Endian::Little) => (value
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX))
            as i16)
            .to_le_bytes()
            .to_vec(),
        (A2lDataType::I16, Endian::Big) => (value
            .round()
            .clamp(f64::from(i16::MIN), f64::from(i16::MAX))
            as i16)
            .to_be_bytes()
            .to_vec(),
        (A2lDataType::U32, Endian::Little) => (value.round().clamp(0.0, f64::from(u32::MAX))
            as u32)
            .to_le_bytes()
            .to_vec(),
        (A2lDataType::U32, Endian::Big) => (value.round().clamp(0.0, f64::from(u32::MAX)) as u32)
            .to_be_bytes()
            .to_vec(),
        (A2lDataType::I32, Endian::Little) => (value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX))
            as i32)
            .to_le_bytes()
            .to_vec(),
        (A2lDataType::I32, Endian::Big) => (value
            .round()
            .clamp(f64::from(i32::MIN), f64::from(i32::MAX))
            as i32)
            .to_be_bytes()
            .to_vec(),
        (A2lDataType::U64, Endian::Little) => {
            (value.round().max(0.0) as u64).to_le_bytes().to_vec()
        }
        (A2lDataType::U64, Endian::Big) => (value.round().max(0.0) as u64).to_be_bytes().to_vec(),
        (A2lDataType::I64, Endian::Little) => (value.round() as i64).to_le_bytes().to_vec(),
        (A2lDataType::I64, Endian::Big) => (value.round() as i64).to_be_bytes().to_vec(),
        (A2lDataType::F32, Endian::Little) => (value as f32).to_le_bytes().to_vec(),
        (A2lDataType::F32, Endian::Big) => (value as f32).to_be_bytes().to_vec(),
        (A2lDataType::F64, Endian::Little) => value.to_le_bytes().to_vec(),
        (A2lDataType::F64, Endian::Big) => value.to_be_bytes().to_vec(),
    };
    Ok(out)
}

pub(super) fn cell_byte_offset(
    nx: usize,
    ny: usize,
    coord: [usize; 3],
    elem_width: usize,
    column_major: bool,
    row_stride_bytes: Option<usize>,
) -> Option<usize> {
    let [x, y, z] = coord;
    if column_major {
        let idx = z
            .checked_mul(nx * ny)?
            .checked_add(x * ny)?
            .checked_add(y)?;
        idx.checked_mul(elem_width)
    } else {
        let stride = row_stride_bytes.unwrap_or(nx * elem_width);
        let row_idx = z.checked_mul(ny)?.checked_add(y)?;
        row_idx
            .checked_mul(stride)?
            .checked_add(x.checked_mul(elem_width)?)
    }
}

pub(super) fn build_hunter_grid(
    analysis: &Analysis,
    original_bytes: &ByteSource,
    cfg: &MapHunterConfig,
    slice: usize,
    physical: bool,
    diff_mode: CalibrationDiffMode,
) -> Result<(MapGridView, f64), String> {
    if !(1..=128).contains(&cfg.nx) || !(1..=128).contains(&cfg.ny) || !(1..=64).contains(&cfg.nz) {
        return Err(
            "Map Hunter dimensions must satisfy 1 <= nx,ny <= 128 and 1 <= nz <= 64.".into(),
        );
    }
    let width = cfg.element_type.width();
    let unit = u64::from(analysis.layout.address_unit_bytes().max(1));
    let start_va = cfg
        .address
        .saturating_add((cfg.header_skip_bytes as u64).div_ceil(unit));
    let max_byte_off = cell_byte_offset(
        cfg.nx,
        cfg.ny,
        [cfg.nx - 1, cfg.ny - 1, cfg.nz - 1],
        width,
        cfg.column_major,
        cfg.row_stride_bytes,
    )
    .ok_or("Map Hunter byte span overflow.")?
        + width;
    let live_space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let live_bytes = live_space
        .read_virtual(start_va, max_byte_off)
        .ok_or_else(|| {
            format!("Map Hunter range at 0x{start_va:X} ({max_byte_off} B) is unmapped.")
        })?;
    let stock_bytes = AddressSpace::from_source(original_bytes.clone(), &analysis.layout)
        .read_virtual(start_va, max_byte_off);

    let slice = slice.min(cfg.nz - 1);
    let mut range: Option<[f64; 2]> = None;
    let mut slice_cells = Vec::with_capacity(cfg.nx * cfg.ny);
    let mut slice_vals = Vec::with_capacity(cfg.nx * cfg.ny);

    for y in 0..cfg.ny {
        for x in 0..cfg.nx {
            let off = cell_byte_offset(
                cfg.nx,
                cfg.ny,
                [x, y, slice],
                width,
                cfg.column_major,
                cfg.row_stride_bytes,
            )
            .ok_or("Invalid Map Hunter cell coordinate.")?;
            let bytes = &live_bytes[off..off + width];
            let raw = cfg
                .element_type
                .decode(bytes, cfg.endian)
                .filter(|v| v.is_finite());
            let phys_num = raw.map(|r| cfg.scale * r + cfg.offset);
            let physical_val = phys_num.map(A2lPhysicalValue::Number);
            let tune_diff = stock_bytes.as_ref().and_then(|sb| {
                let sbytes = &sb[off..off + width];
                if sbytes == bytes {
                    return None;
                }
                let stock_raw = cfg
                    .element_type
                    .decode(sbytes, cfg.endian)
                    .filter(|v| v.is_finite());
                let stock_phys = stock_raw.map(|r| cfg.scale * r + cfg.offset);
                let delta_raw = stock_raw.zip(raw).map(|(a, b)| b - a);
                let delta_physical = stock_phys.zip(phys_num).map(|(a, b)| b - a);
                let delta_pct = stock_raw
                    .zip(delta_raw)
                    .and_then(|(a, d)| (a.abs() > 1e-9).then_some((d / a.abs()) * 100.0));
                Some(CellTuneDiff {
                    stock_raw,
                    tuned_raw: raw,
                    delta_raw,
                    stock_physical: stock_phys,
                    tuned_physical: phys_num,
                    delta_physical,
                    delta_pct,
                })
            });
            let cell = MapCellView {
                x,
                y,
                z: slice,
                address: start_va + (off as u64) / unit,
                raw,
                physical: physical_val,
                overlay: None,
                tune_diff,
                color: [0; 3],
            };
            let display = super::surface_view::cell_display_value(&cell, physical, diff_mode);
            if let Some(v) = display {
                let [lo, hi] = range.get_or_insert([v, v]);
                *lo = lo.min(v);
                *hi = hi.max(v);
            }
            if let Some(v) = raw {
                slice_vals.push(v);
            }
            slice_cells.push(cell);
        }
    }
    for cell in &mut slice_cells {
        let display = super::surface_view::cell_display_value(cell, physical, diff_mode);
        cell.color = cell_color(display, range);
    }

    let score = preview_smoothness_score(&slice_vals, cfg.nx, cfg.ny);
    let grid = MapGridView {
        address: cfg.address,
        nx: cfg.nx,
        ny: cfg.ny,
        nz: cfg.nz,
        slice,
        unit: (!cfg.unit.is_empty()).then(|| cfg.unit.clone()),
        cells: slice_cells,
        range,
        curve_x: None,
        curve_x_unit: None,
    };
    Ok((grid, score))
}

fn preview_smoothness_score(values: &[f64], nx: usize, ny: usize) -> f64 {
    if values.len() != nx * ny || values.len() < 3 {
        return 0.0;
    }
    let mut scores = Vec::new();
    for (dim, stride) in [(nx, 1usize), (ny, nx)] {
        if dim < 3 {
            continue;
        }
        let mut variation = 0.0;
        let mut curvature = 0.0;
        let mut samples = 0usize;
        let mut reversals = 0usize;
        for (i, &v) in values.iter().enumerate() {
            let p = (i / stride) % dim;
            if p + 1 < dim {
                let d0 = values[i + stride] - v;
                variation += d0.abs();
                if p + 2 < dim {
                    let d1 = values[i + 2 * stride] - values[i + stride];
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
        scores.push(0.5 * s + 0.5 * c);
    }
    if scores.is_empty() {
        0.5
    } else {
        scores.iter().sum::<f64>() / scores.len() as f64
    }
}

pub(super) fn draw_hunter_controls(
    ui: &mut Ui,
    cfg: &mut MapHunterConfig,
    preview_score: Option<f64>,
) -> (bool, bool) {
    let mut changed = false;
    let mut promote = false;
    ui.group(|ui| {
        ui.horizontal_wrapped(|ui| {
            ui.strong("Map Hunter Slicer");
            if ui.checkbox(&mut cfg.enabled, "Active").changed() {
                changed = true;
            }
            if let Some(sc) = preview_score {
                ui.label(format!("Score: {:.2}", sc));
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Addr:");
            let addr_resp =
                ui.add(egui::TextEdit::singleline(&mut cfg.address_text).desired_width(92.0));
            if addr_resp.changed()
                && let Some(parsed) = parse_addr(&cfg.address_text)
            {
                cfg.address = parsed;
                changed = true;
            }
            ui.label("nx:");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.nx).range(1..=128))
                .changed();
            ui.label("ny:");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.ny).range(1..=128))
                .changed();
            ui.label("skip:");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.header_skip_bytes).range(0..=1024))
                .changed();
            egui::ComboBox::from_id_salt("hunter_dtype")
                .selected_text(cfg.element_type.asap2())
                .show_ui(ui, |ui| {
                    for dt in [
                        A2lDataType::U8,
                        A2lDataType::I8,
                        A2lDataType::U16,
                        A2lDataType::I16,
                        A2lDataType::U32,
                        A2lDataType::I32,
                        A2lDataType::F32,
                    ] {
                        if ui
                            .selectable_label(cfg.element_type == dt, dt.asap2())
                            .clicked()
                        {
                            cfg.element_type = dt;
                            changed = true;
                        }
                    }
                });
            for (ord, label) in [(Endian::Little, "LE"), (Endian::Big, "BE")] {
                if ui.selectable_label(cfg.endian == ord, label).clicked() {
                    cfg.endian = ord;
                    changed = true;
                }
            }
            if ui.checkbox(&mut cfg.column_major, "ColMajor").changed() {
                changed = true;
            }
        });
        ui.horizontal_wrapped(|ui| {
            ui.label("Scale:");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.scale).speed(0.01))
                .changed();
            ui.label("Offset:");
            changed |= ui
                .add(egui::DragValue::new(&mut cfg.offset).speed(0.1))
                .changed();
            ui.label("Unit:");
            changed |= ui
                .add(egui::TextEdit::singleline(&mut cfg.unit).desired_width(48.0))
                .changed();
            ui.label("Name:");
            ui.add(
                egui::TextEdit::singleline(&mut cfg.name_draft)
                    .hint_text("Map name")
                    .desired_width(110.0),
            );
            if ui.button("Promote to Project Map").clicked() {
                promote = true;
            }
        });
    });
    (changed, promote)
}

fn parse_addr(raw: &str) -> Option<u64> {
    let t = raw.trim();
    if let Some(h) = t.strip_prefix("0x").or_else(|| t.strip_prefix("0X")) {
        u64::from_str_radix(h, 16).ok()
    } else {
        t.parse::<u64>().ok()
    }
}
