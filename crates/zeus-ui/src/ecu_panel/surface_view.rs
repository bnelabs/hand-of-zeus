#![forbid(unsafe_code)]

use super::{MapCellView, MapGridView};
use eframe::egui::{self, Color32, Pos2, Rect, Sense, Shape, Stroke, Ui, pos2, vec2};
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SurfacePlotMode {
    HeatmapOnly,
    Curve2D,
    Surface3D,
    #[default]
    Split,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SliceAxis {
    #[default]
    Row,
    Column,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CalibrationDiffMode {
    #[default]
    Tuned,
    DeltaRaw,
    DeltaPhysical,
    DeltaPercent,
}

#[derive(Clone, Debug, Serialize)]
pub struct SurfaceViewState {
    pub mode: SurfacePlotMode,
    pub yaw_deg: f32,
    pub pitch_deg: f32,
    pub wireframe: bool,
    pub shaded: bool,
    pub slice_axis: SliceAxis,
    pub selected_cell: Option<(usize, usize)>,
    pub diff_mode: CalibrationDiffMode,
    pub last_quads_drawn: usize,
    pub last_curve_points_drawn: usize,
}

impl Default for SurfaceViewState {
    fn default() -> Self {
        Self {
            mode: SurfacePlotMode::Split,
            yaw_deg: 38.0,
            pitch_deg: 28.0,
            wireframe: true,
            shaded: true,
            slice_axis: SliceAxis::Row,
            selected_cell: None,
            diff_mode: CalibrationDiffMode::Tuned,
            last_quads_drawn: 0,
            last_curve_points_drawn: 0,
        }
    }
}

impl SurfaceViewState {
    pub fn clamp_selection(&mut self, nx: usize, ny: usize) {
        if nx == 0 || ny == 0 {
            self.selected_cell = None;
            return;
        }
        let (x, y) = self.selected_cell.unwrap_or((0, 0));
        self.selected_cell = Some((x.min(nx - 1), y.min(ny - 1)));
    }
}

pub(super) fn cell_display_value(
    cell: &MapCellView,
    physical: bool,
    diff_mode: CalibrationDiffMode,
) -> Option<f64> {
    match diff_mode {
        CalibrationDiffMode::Tuned => cell.number(physical),
        CalibrationDiffMode::DeltaRaw => cell
            .tune_diff
            .as_ref()
            .and_then(|d| d.delta_raw)
            .or(Some(0.0)),
        CalibrationDiffMode::DeltaPhysical => cell
            .tune_diff
            .as_ref()
            .and_then(|d| d.delta_physical.or(d.delta_raw))
            .or(Some(0.0)),
        CalibrationDiffMode::DeltaPercent => cell
            .tune_diff
            .as_ref()
            .and_then(|d| d.delta_pct)
            .or(Some(0.0)),
    }
}

pub(super) fn draw_surface_controls(ui: &mut Ui, state: &mut SurfaceViewState, ny: usize) {
    ui.horizontal_wrapped(|ui| {
        for (mode, label) in [
            (SurfacePlotMode::HeatmapOnly, "Table"),
            (SurfacePlotMode::Curve2D, "2D Curve"),
            (SurfacePlotMode::Surface3D, "3D Surface"),
            (SurfacePlotMode::Split, "2D + 3D + Table"),
        ] {
            if ui.selectable_label(state.mode == mode, label).clicked() {
                state.mode = mode;
            }
        }
        ui.separator();
        for (dm, label) in [
            (CalibrationDiffMode::Tuned, "Tuned"),
            (CalibrationDiffMode::DeltaRaw, "Δ Raw"),
            (CalibrationDiffMode::DeltaPhysical, "Δ Phys"),
            (CalibrationDiffMode::DeltaPercent, "Δ %"),
        ] {
            if ui.selectable_label(state.diff_mode == dm, label).clicked() {
                state.diff_mode = dm;
            }
        }
        if ny > 1 {
            ui.separator();
            for (ax, label) in [
                (SliceAxis::Row, "Slice Row"),
                (SliceAxis::Column, "Slice Col"),
            ] {
                if ui.selectable_label(state.slice_axis == ax, label).clicked() {
                    state.slice_axis = ax;
                }
            }
        }
        if matches!(
            state.mode,
            SurfacePlotMode::Surface3D | SurfacePlotMode::Split
        ) {
            ui.separator();
            ui.checkbox(&mut state.shaded, "Shaded");
            ui.checkbox(&mut state.wireframe, "Wire");
            ui.add(egui::Slider::new(&mut state.yaw_deg, -180.0..=180.0).text("Yaw"));
            ui.add(egui::Slider::new(&mut state.pitch_deg, 5.0..=85.0).text("Pitch"));
        }
    });
}

pub(super) fn draw_2d_curve(
    ui: &mut Ui,
    grid: &MapGridView,
    physical: bool,
    state: &mut SurfaceViewState,
    widget_rects: &mut BTreeMap<String, Rect>,
) {
    let (response, painter) = ui.allocate_painter(
        vec2(ui.available_width().max(220.0), 145.0),
        Sense::click_and_drag(),
    );
    widget_rects.insert("ecu_curve_2d".into(), response.rect);
    let rect = response.rect.shrink2(vec2(14.0, 14.0));
    painter.rect_filled(response.rect, 4.0, ui.visuals().extreme_bg_color);
    painter.rect_stroke(
        response.rect,
        4.0,
        Stroke::new(1.0_f32, ui.visuals().widgets.noninteractive.bg_stroke.color),
        egui::StrokeKind::Inside,
    );

    let (sel_x, sel_y) = state.selected_cell.unwrap_or((0, 0));
    let slice_cells: Vec<&MapCellView> = if grid.ny <= 1 || state.slice_axis == SliceAxis::Row {
        let y = sel_y.min(grid.ny.saturating_sub(1));
        grid.cells.iter().filter(|c| c.y == y).collect()
    } else {
        let x = sel_x.min(grid.nx.saturating_sub(1));
        grid.cells.iter().filter(|c| c.x == x).collect()
    };
    if slice_cells.is_empty() {
        state.last_curve_points_drawn = 0;
        return;
    }

    let mut y_lo = f64::INFINITY;
    let mut y_hi = f64::NEG_INFINITY;
    for cell in &slice_cells {
        if let Some(v) = cell_display_value(cell, physical, state.diff_mode) {
            y_lo = y_lo.min(v);
            y_hi = y_hi.max(v);
        }
        if state.diff_mode == CalibrationDiffMode::Tuned
            && let Some(stock) = cell.tune_diff.as_ref().and_then(|d| {
                if physical {
                    d.stock_physical.or(d.stock_raw)
                } else {
                    d.stock_raw
                }
            })
        {
            y_lo = y_lo.min(stock);
            y_hi = y_hi.max(stock);
        }
    }
    if !y_lo.is_finite() {
        state.last_curve_points_drawn = 0;
        return;
    }
    if (y_hi - y_lo).abs() < 1e-12 {
        y_lo -= 1.0;
        y_hi += 1.0;
    }

    // Background gridlines
    let grid_col = Color32::from_gray(55);
    for step in 0..=4 {
        let f = step as f32 / 4.0;
        let gy = rect.top() + rect.height() * f;
        painter.line_segment(
            [pos2(rect.left(), gy), pos2(rect.right(), gy)],
            Stroke::new(1.0_f32, grid_col),
        );
    }

    let n = slice_cells.len();
    let x_pos_for = |idx: usize, cell: &MapCellView| -> (f64, f32) {
        if grid.ny == 1
            && let Some(xs) = &grid.curve_x
            && xs.len() == grid.nx
        {
            let lo = xs.iter().copied().fold(f64::INFINITY, f64::min);
            let hi = xs.iter().copied().fold(f64::NEG_INFINITY, f64::max);
            let xv = xs[cell.x];
            let ratio = if hi > lo { (xv - lo) / (hi - lo) } else { 0.5 };
            return (xv, rect.left() + rect.width() * ratio as f32);
        }
        let ratio = if n > 1 {
            idx as f32 / (n - 1) as f32
        } else {
            0.5
        };
        let xv = if state.slice_axis == SliceAxis::Row {
            cell.x as f64
        } else {
            cell.y as f64
        };
        (xv, rect.left() + rect.width() * ratio)
    };
    let y_pos_for = |val: f64| -> f32 {
        let t = ((val - y_lo) / (y_hi - y_lo)).clamp(0.0, 1.0) as f32;
        rect.bottom() - rect.height() * t
    };

    // Stock ghost curve when tuned differs
    if state.diff_mode == CalibrationDiffMode::Tuned {
        let stock_col = Color32::from_rgba_unmultiplied(120, 210, 240, 140);
        let mut prev_stock: Option<Pos2> = None;
        let has_diff = slice_cells.iter().any(|c| c.tune_diff.is_some());
        if has_diff {
            for (idx, cell) in slice_cells.iter().enumerate() {
                let stock_v = cell
                    .tune_diff
                    .as_ref()
                    .and_then(|d| {
                        if physical {
                            d.stock_physical.or(d.stock_raw)
                        } else {
                            d.stock_raw
                        }
                    })
                    .or_else(|| cell.number(physical));
                if let Some(sv) = stock_v {
                    let (_, px) = x_pos_for(idx, cell);
                    let pt = pos2(px, y_pos_for(sv));
                    if let Some(prev) = prev_stock {
                        painter.line_segment([prev, pt], Stroke::new(1.5_f32, stock_col));
                    }
                    prev_stock = Some(pt);
                }
            }
        }
    }

    let accent = ui.visuals().selection.stroke.color;
    let mut prev_pt: Option<Pos2> = None;
    let mut points_drawn = 0usize;
    let pointer = response.hover_pos();
    let clicked = response.clicked();
    let mut closest: Option<(f32, Pos2, f64, &MapCellView, Option<f64>)> = None;

    for (idx, cell) in slice_cells.iter().enumerate() {
        let Some(val) = cell_display_value(cell, physical, state.diff_mode) else {
            prev_pt = None;
            continue;
        };
        let (xv, px) = x_pos_for(idx, cell);
        let pt = pos2(px, y_pos_for(val));
        if let Some(prev) = prev_pt {
            painter.line_segment([prev, pt], Stroke::new(2.0_f32, accent));
        }
        let is_sel = (cell.x, cell.y) == (sel_x, sel_y);
        let fill = if cell.tune_diff.is_some() {
            Color32::from_rgb(119, 239, 178)
        } else {
            accent
        };
        painter.circle_filled(pt, if is_sel { 4.5 } else { 2.8 }, fill);
        if is_sel {
            painter.circle_stroke(pt, 6.5, Stroke::new(1.8_f32, Color32::WHITE));
        }
        prev_pt = Some(pt);
        points_drawn += 1;

        if let Some(cur) = pointer {
            let dist = (cur.x - pt.x).abs();
            if closest.is_none_or(|(best, _, _, _, _)| dist < best) {
                closest = Some((dist, pt, xv, cell, Some(val)));
            }
        }
    }
    state.last_curve_points_drawn = points_drawn;

    if let Some((_, pt, xv, cell, val)) = closest {
        painter.circle_stroke(pt, 5.5, ui.visuals().selection.stroke);
        if clicked {
            state.selected_cell = Some((cell.x, cell.y));
        }
        response.on_hover_text(format!(
            "X/Idx {xv} · [{}, {}]\nValue: {}",
            cell.x,
            cell.y,
            val.map_or_else(|| "—".into(), |v| format!("{v:.4}"))
        ));
    }
}

pub(super) fn draw_3d_surface(
    ui: &mut Ui,
    grid: &MapGridView,
    physical: bool,
    state: &mut SurfaceViewState,
    widget_rects: &mut BTreeMap<String, Rect>,
) {
    if grid.nx < 2 || grid.ny < 2 {
        state.last_quads_drawn = 0;
        draw_2d_curve(ui, grid, physical, state, widget_rects);
        return;
    }
    let (response, painter) = ui.allocate_painter(
        vec2(ui.available_width().max(260.0), 230.0),
        Sense::click_and_drag(),
    );
    widget_rects.insert("ecu_surface_3d".into(), response.rect);
    if response.dragged() {
        let d = response.drag_delta();
        state.yaw_deg = (state.yaw_deg + d.x * 0.6).clamp(-180.0, 180.0);
        state.pitch_deg = (state.pitch_deg + d.y * 0.4).clamp(5.0, 85.0);
    }

    let rect = response.rect;
    painter.rect_filled(rect, 4.0, ui.visuals().extreme_bg_color);
    painter.rect_stroke(
        rect,
        4.0,
        Stroke::new(1.0_f32, ui.visuals().widgets.noninteractive.bg_stroke.color),
        egui::StrokeKind::Inside,
    );

    let mut z_lo = f64::INFINITY;
    let mut z_hi = f64::NEG_INFINITY;
    for c in &grid.cells {
        if let Some(v) = cell_display_value(c, physical, state.diff_mode) {
            z_lo = z_lo.min(v);
            z_hi = z_hi.max(v);
        }
        if state.diff_mode == CalibrationDiffMode::Tuned
            && let Some(sv) = c.tune_diff.as_ref().and_then(|d| {
                if physical {
                    d.stock_physical.or(d.stock_raw)
                } else {
                    d.stock_raw
                }
            })
        {
            z_lo = z_lo.min(sv);
            z_hi = z_hi.max(sv);
        }
    }
    if !z_lo.is_finite() {
        state.last_quads_drawn = 0;
        return;
    }
    if (z_hi - z_lo).abs() < 1e-12 {
        z_lo -= 1.0;
        z_hi += 1.0;
    }

    let yaw = state.yaw_deg.to_radians();
    let pitch = state.pitch_deg.to_radians();
    let (sy, cy) = yaw.sin_cos();
    let (sp, cp) = pitch.sin_cos();
    let scale = rect.width().min(rect.height()) * 0.68;
    let center = pos2(rect.center().x, rect.center().y + rect.height() * 0.08);

    let project = |gx: f32, gy: f32, gz: f32| -> (Pos2, f32) {
        let nx = gx * 2.0 - 1.0;
        let ny = gy * 2.0 - 1.0;
        let nz = gz - 0.5;
        let rx = nx * cy - ny * sy;
        let ry = nx * sy + ny * cy;
        let py = ry * cp - nz * sp;
        let depth = ry * sp + nz * cp;
        let screen = pos2(
            center.x + rx * scale * 0.62,
            center.y - py * scale * 0.56 - nz * scale * 0.35,
        );
        (screen, depth)
    };

    let mut lookup: Vec<Option<&MapCellView>> = vec![None; grid.nx * grid.ny];
    for c in &grid.cells {
        if c.x < grid.nx && c.y < grid.ny {
            lookup[c.y * grid.nx + c.x] = Some(c);
        }
    }

    let norm_z = |v: f64| ((v - z_lo) / (z_hi - z_lo)).clamp(0.0, 1.0) as f32;
    type SurfacePt = (Pos2, f32, f32, [u8; 3]);
    let mut pts: Vec<Option<SurfacePt>> = vec![None; grid.nx * grid.ny];
    for y in 0..grid.ny {
        for x in 0..grid.nx {
            let Some(cell) = lookup[y * grid.nx + x] else {
                continue;
            };
            let z_val = cell_display_value(cell, physical, state.diff_mode).unwrap_or(z_lo);
            let gz = norm_z(z_val);
            let gx = x as f32 / (grid.nx - 1).max(1) as f32;
            let gy = y as f32 / (grid.ny - 1).max(1) as f32;
            let (pos, depth) = project(gx, gy, gz);
            pts[y * grid.nx + x] = Some((pos, depth, gz, cell.color));
        }
    }

    struct Quad {
        depth: f32,
        corners: [Pos2; 4],
        color: Color32,
    }
    let mut quads = Vec::with_capacity((grid.nx - 1) * (grid.ny - 1));
    for y in 0..grid.ny - 1 {
        for x in 0..grid.nx - 1 {
            let i00 = y * grid.nx + x;
            let i10 = y * grid.nx + x + 1;
            let i11 = (y + 1) * grid.nx + x + 1;
            let i01 = (y + 1) * grid.nx + x;
            if let (Some(p00), Some(p10), Some(p11), Some(p01)) =
                (pts[i00], pts[i10], pts[i11], pts[i01])
            {
                let avg_depth = (p00.1 + p10.1 + p11.1 + p01.1) * 0.25;
                let avg_z = (p00.2 + p10.2 + p11.2 + p01.2) * 0.25;
                let shade = 0.72 + 0.28 * avg_z;
                let r = ((f32::from(p00.3[0])
                    + f32::from(p10.3[0])
                    + f32::from(p11.3[0])
                    + f32::from(p01.3[0]))
                    * 0.25
                    * shade)
                    .clamp(0.0, 255.0) as u8;
                let g = ((f32::from(p00.3[1])
                    + f32::from(p10.3[1])
                    + f32::from(p11.3[1])
                    + f32::from(p01.3[1]))
                    * 0.25
                    * shade)
                    .clamp(0.0, 255.0) as u8;
                let b = ((f32::from(p00.3[2])
                    + f32::from(p10.3[2])
                    + f32::from(p11.3[2])
                    + f32::from(p01.3[2]))
                    * 0.25
                    * shade)
                    .clamp(0.0, 255.0) as u8;
                quads.push(Quad {
                    depth: avg_depth,
                    corners: [p00.0, p10.0, p11.0, p01.0],
                    color: Color32::from_rgb(r, g, b),
                });
            }
        }
    }
    quads.sort_by(|a, b| a.depth.total_cmp(&b.depth));

    let wire_stroke = Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(230, 235, 245, 95));
    for q in &quads {
        if state.shaded {
            painter.add(Shape::convex_polygon(
                q.corners.to_vec(),
                q.color,
                Stroke::NONE,
            ));
        }
        if state.wireframe {
            for e in 0..4 {
                painter.line_segment([q.corners[e], q.corners[(e + 1) % 4]], wire_stroke);
            }
        }
    }
    state.last_quads_drawn = quads.len();

    // Stock ghost wireframe when tuned cells differ
    if state.diff_mode == CalibrationDiffMode::Tuned
        && grid.cells.iter().any(|c| c.tune_diff.is_some())
    {
        let stock_stroke =
            Stroke::new(1.0_f32, Color32::from_rgba_unmultiplied(120, 220, 255, 110));
        let stock_pt = |x: usize, y: usize| -> Option<Pos2> {
            let cell = lookup[y * grid.nx + x]?;
            let sv = cell
                .tune_diff
                .as_ref()
                .and_then(|d| {
                    if physical {
                        d.stock_physical.or(d.stock_raw)
                    } else {
                        d.stock_raw
                    }
                })
                .or_else(|| cell.number(physical))?;
            let gx = x as f32 / (grid.nx - 1).max(1) as f32;
            let gy = y as f32 / (grid.ny - 1).max(1) as f32;
            Some(project(gx, gy, norm_z(sv)).0)
        };
        for y in 0..grid.ny {
            for x in 0..grid.nx {
                if let Some(p) = stock_pt(x, y) {
                    if x + 1 < grid.nx
                        && let Some(px) = stock_pt(x + 1, y)
                    {
                        painter.line_segment([p, px], stock_stroke);
                    }
                    if y + 1 < grid.ny
                        && let Some(py) = stock_pt(x, y + 1)
                    {
                        painter.line_segment([p, py], stock_stroke);
                    }
                }
            }
        }
    }

    // Highlight selected cell & handle click-to-select
    if let Some((sx, sy)) = state.selected_cell
        && sx < grid.nx
        && sy < grid.ny
        && let Some((pos, _, _, _)) = pts[sy * grid.nx + sx]
    {
        painter.circle_filled(pos, 4.5, Color32::from_rgb(255, 220, 80));
        painter.circle_stroke(pos, 6.5, Stroke::new(1.5_f32, Color32::BLACK));
    }

    if response.clicked()
        && let Some(click) = response.interact_pointer_pos()
    {
        let mut best = None;
        for y in 0..grid.ny {
            for x in 0..grid.nx {
                if let Some((pos, _, _, _)) = pts[y * grid.nx + x] {
                    let d = pos.distance_sq(click);
                    if best.is_none_or(|(bd, _, _)| d < bd) {
                        best = Some((d, x, y));
                    }
                }
            }
        }
        if let Some((_, x, y)) = best {
            state.selected_cell = Some((x, y));
        }
    }
}
