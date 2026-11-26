use super::{views::filter_match, *};
use eframe::egui::{
    Align2, Color32, FontId, Frame, Margin, Rect, RichText, ScrollArea, Sense, Stroke, StrokeKind,
    TextEdit, pos2, vec2,
};
use std::{fmt::Write as _, ops::Range};
use zeus_firmware::{CortexM, Kind, Region, Report};

#[derive(Default)]
pub(super) struct FirmwareUi {
    selected: Option<usize>,
    mapping: Option<MappingDialog>,
    export: Option<mpsc::Receiver<Result<String, String>>>,
}

impl FirmwareUi {
    pub(super) fn reset(&mut self, document: &Document) {
        self.selected = document.firmware.as_ref().and_then(|firmware| {
            firmware
                .report
                .region_at(document.analysis.layout.slice.start)
                .or_else(|| (!firmware.report.regions.is_empty()).then_some(0))
        });
        self.mapping = None;
    }

    pub(super) fn mapping_open(&self) -> bool {
        self.mapping.is_some()
    }

    pub(super) fn close_mapping(&mut self) {
        self.mapping = None;
    }

    pub(super) fn exporting(&self) -> bool {
        self.export.is_some()
    }
}

struct MappingDialog {
    offset: String,
    length: String,
    base: String,
    architecture: Architecture,
    suggestion: Option<(Range<usize>, CortexM)>,
    error: Option<String>,
}

impl MappingDialog {
    fn parse(&self, file_size: usize) -> Result<FirmwareMapping, String> {
        let hex = |text: &str| {
            let text = text.trim();
            let digits = text
                .strip_prefix("0x")
                .or_else(|| text.strip_prefix("0X"))
                .unwrap_or(text);
            u64::from_str_radix(digits, 16)
                .map_err(|_| "Enter hexadecimal values for the range and load address.")
        };
        let offset =
            usize::try_from(hex(&self.offset)?).map_err(|_| "The file offset is too large.")?;
        let length =
            usize::try_from(hex(&self.length)?).map_err(|_| "The code length is too large.")?;
        let base = hex(&self.base)?;
        let end = offset
            .checked_add(length)
            .filter(|&end| length > 0 && end <= file_size)
            .ok_or("Enter a nonempty range inside the firmware image.")?;
        base.checked_add(length as u64)
            .ok_or("The mapping exceeds the address range.")?;
        let (code_start, entry) = match &self.suggestion {
            Some((range, hint))
                if *range == (offset..end) && self.architecture == Architecture::Thumb =>
            {
                (hint.code_start, hint.reset)
            }
            _ => (0, 0),
        };
        Ok(FirmwareMapping::Raw {
            offset,
            length,
            options: RawOptions {
                architecture: self.architecture,
                base,
                endian: None,
            },
            code_start,
            entry,
        })
    }
}

impl Zeus {
    pub(super) fn firmware_workspace(&mut self, ui: &mut Ui, document: &Document) {
        let Some(firmware) = &document.firmware else {
            return;
        };
        let report = &firmware.report;
        let busy = self.pending.is_some();
        Frame::NONE
            .inner_margin(Margin::symmetric(22, 13))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.label(RichText::new("Firmware map").size(27.0).strong());
                        small(
                            ui,
                            format!(
                                "{}  ·  {} detected regions",
                                body_size(report.scanned_bytes as u64),
                                report.regions.len(),
                            ),
                        );
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui
                            .button("Copy report")
                            .on_hover_text(
                                "Copy the image fingerprint, detected regions, and file offsets",
                            )
                            .clicked()
                        {
                            ui.ctx().copy_text(inspection_report(document, report));
                            self.notify("Copied firmware report", false);
                        }
                        if ui
                            .add_enabled(!busy, egui::Button::new("Map raw code…"))
                            .clicked()
                        {
                            self.open_firmware_mapping(None, report.scanned_bytes);
                        }
                        if !firmware.mapping.is_image()
                            && ui
                                .add_enabled(!busy, egui::Button::new("Inspect whole image"))
                                .clicked()
                        {
                            self.apply_firmware_mapping(ui.ctx(), FirmwareMapping::Image);
                        }
                    });
                });
                ui.add_space(12.0);
                card(ui, |ui| {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new("Byte entropy").strong().size(15.0));
                        small(
                            ui,
                            format!(
                                "Bits per byte · {} windows",
                                body_size(report.entropy_window as u64)
                            ),
                        );
                        ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                            small(
                                ui,
                                format!(
                                    "{} in sized regions",
                                    body_size(report.sized_bytes as u64)
                                ),
                            );
                        });
                    });
                    ui.add_space(5.0);
                    if let Some((offset, region)) =
                        entropy_plot(ui, report, self.firmware_ui.selected)
                    {
                        if let Some(region) = region {
                            self.firmware_ui.selected = Some(region);
                            self.subview_filter.clear();
                        } else {
                            self.view_file_offset(offset);
                        }
                    }
                });
                ui.add_space(12.0);
                let width = ui.available_width();
                let height = ui.available_height();
                let gap = 12.0;
                let left_width = (width - gap) * 0.56;
                ui.spacing_mut().item_spacing.x = gap;
                ui.horizontal_top(|ui| {
                    ui.allocate_ui_with_layout(
                        vec2(left_width, height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(left_width);
                            self.firmware_regions(ui, report);
                        },
                    );
                    let right_width = width - left_width - gap;
                    ui.allocate_ui_with_layout(
                        vec2(right_width, height),
                        Layout::top_down(Align::Min),
                        |ui| {
                            ui.set_max_width(right_width);
                            card(ui, |ui| {
                                ScrollArea::vertical()
                                    .id_salt("firmware-region-details")
                                    .auto_shrink([false, false])
                                    .show(ui, |ui| {
                                        self.firmware_details(ui, document, report);
                                    });
                            });
                        },
                    );
                });
            });
    }

    fn firmware_regions(&mut self, ui: &mut Ui, report: &Report) {
        card(ui, |ui| {
            ui.horizontal(|ui| {
                ui.label(RichText::new("Detected regions").size(16.0).strong());
                ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                    let input = ui.add(
                        TextEdit::singleline(&mut self.subview_filter)
                            .id(Id::new(SUBVIEW_FILTER))
                            .hint_text("Filter by type or offset")
                            .desired_width((ui.available_width() - 6.0).clamp(80.0, 210.0)),
                    );
                    if self.focus_search {
                        input.request_focus();
                        self.focus_search = false;
                    }
                });
            });
            if report.limited {
                ui.colored_label(palette().warm, "The scan reached its region limit.");
            }
            ui.add_space(4.0);
            let query = self.subview_filter.trim().to_ascii_lowercase();
            let entries: Vec<_> = report
                .regions
                .iter()
                .enumerate()
                .filter(|(_, region)| {
                    filter_match(&query, region.kind.label(), region.offset as u64)
                        || region.detail.to_ascii_lowercase().contains(&query)
                })
                .collect();
            if entries.is_empty() {
                ui.add_space(10.0);
                ui.label(if report.regions.is_empty() {
                    "No supported headers found"
                } else {
                    "No matching regions"
                });
                if report.regions.is_empty() {
                    small(
                        ui,
                        "Explore the bytes or map the image with a known processor and load address.",
                    );
                }
            }
            ui.spacing_mut().item_spacing.y = 2.0;
            ScrollArea::vertical()
                .id_salt("firmware-regions")
                .auto_shrink([false, false])
                .show_rows(ui, 42.0, entries.len(), |ui, rows| {
                    for &(index, region) in &entries[rows] {
                        let active = self.firmware_ui.selected == Some(index);
                        let clicked = region_row(ui, region, active);
                        if clicked {
                            self.firmware_ui.selected = Some(index);
                        }
                    }
                });
        });
    }

    fn firmware_details(&mut self, ui: &mut Ui, document: &Document, report: &Report) {
        let busy = self.pending.is_some();
        let Some(region) = self
            .firmware_ui
            .selected
            .and_then(|index| report.regions.get(index))
        else {
            ui.label(RichText::new("Inspect the image").size(19.0).strong());
            ui.label(
                "Use the entropy plot to jump to an offset or scan the file’s readable strings.",
            );
            ui.add_space(7.0);
            ui.horizontal(|ui| {
                if primary(ui, "View bytes").clicked() {
                    self.view_file_offset(0);
                }
                if ui.button("Show strings").clicked() {
                    self.set_view(View::Strings);
                }
            });
            return;
        };
        ui.label(
            RichText::new(region.kind.evidence())
                .color(region_color(region.kind))
                .strong(),
        );
        ui.label(RichText::new(region.kind.label()).size(21.0).strong());
        ui.add_space(4.0);
        ui.label(&region.detail);
        ui.add_space(7.0);
        egui::Grid::new("firmware-region-facts")
            .spacing([18.0, 5.0])
            .num_columns(2)
            .show(ui, |ui| {
                small(ui, "File offset");
                mono(ui, address_text(region.offset as u64), palette().fg);
                ui.end_row();
                if let Some(range) = region.sized_range() {
                    small(ui, "Region size");
                    mono(ui, body_size(range.len() as u64), palette().fg);
                    ui.end_row();
                }
                if let Kind::CortexM(hint) = region.kind {
                    small(ui, "Suggested load address");
                    mono(ui, address_text(hint.base), palette().fg);
                    ui.end_row();
                    small(ui, "Reset handler");
                    mono(
                        ui,
                        address_text(hint.base + hint.reset as u64),
                        palette().fg,
                    );
                    ui.end_row();
                    small(ui, "Initial stack pointer");
                    mono(ui, address_text(u64::from(hint.stack)), palette().fg);
                    ui.end_row();
                    small(ui, "Matching handler entries");
                    mono(ui, hint.handlers.to_string(), palette().fg);
                    ui.end_row();
                }
            });
        ui.add_space(12.0);
        ui.horizontal_wrapped(|ui| {
            match region.kind {
                Kind::Executable(_) => {
                    if ui
                        .add_enabled_ui(!busy, |ui| primary(ui, "Open in code"))
                        .inner
                        .clicked()
                        && let Some(mapping) = region.code_mapping()
                    {
                        self.apply_firmware_mapping(ui.ctx(), mapping);
                    }
                }
                Kind::CortexM(hint) => {
                    if ui
                        .add_enabled_ui(!busy, |ui| primary(ui, "Review code mapping…"))
                        .inner
                        .clicked()
                    {
                        self.open_firmware_mapping(
                            region.range().map(|range| (range, hint)),
                            report.scanned_bytes,
                        );
                    }
                }
                Kind::Gzip
                    if ui
                        .add_enabled_ui(!self.firmware_ui.exporting(), |ui| {
                            primary(ui, "Expand and save…")
                        })
                        .inner
                        .clicked() =>
                {
                    self.save_firmware_region(
                        ui.ctx(),
                        document,
                        region,
                        report.gzip_source(region.offset),
                        true,
                    );
                }
                _ => {}
            }
            if ui.button("View bytes").clicked() {
                self.view_file_offset(region.offset);
            }
            if let Some(range) = region.sized_range()
                && ui
                    .add_enabled(
                        !self.firmware_ui.exporting(),
                        egui::Button::new("Save region…"),
                    )
                    .clicked()
            {
                self.save_firmware_region(ui.ctx(), document, region, range, false);
            }
        });
    }

    fn open_firmware_mapping(
        &mut self,
        suggestion: Option<(Range<usize>, CortexM)>,
        length: usize,
    ) {
        let (range, base, architecture) = suggestion
            .as_ref()
            .map_or((0..length, 0, Architecture::Arm), |(range, hint)| {
                (range.clone(), hint.base, Architecture::Thumb)
            });
        self.firmware_ui.mapping = Some(MappingDialog {
            offset: format!("0x{:X}", range.start),
            length: format!("0x{:X}", range.len()),
            base: address_text(base),
            architecture,
            suggestion,
            error: None,
        });
    }

    pub(super) fn firmware_mapping_window(&mut self, ctx: &Context) {
        let Some(mut dialog) = self.firmware_ui.mapping.take() else {
            return;
        };
        let mut mapping = None;
        let mut cancel = false;
        let response = egui::Modal::new(Id::new("map-firmware-code")).show(ctx, |ui| {
            ui.set_width(395.0);
            ui.label(RichText::new("Map firmware code").size(22.0).strong());
            if let Some((_, hint)) = &dialog.suggestion {
                small(
                    ui,
                    format!(
                        "The vector table suggests Thumb code and a reset handler at {}.",
                        address_text(hint.base + hint.reset as u64)
                    ),
                );
            } else {
                small(
                    ui,
                    "Choose the processor and where the selected bytes load in memory.",
                );
            }
            ui.add_space(8.0);
            egui::Grid::new("firmware-mapping-fields")
                .num_columns(2)
                .spacing([14.0, 7.0])
                .show(ui, |ui| {
                    ui.label("Processor");
                    egui::ComboBox::from_id_salt("firmware-processor")
                        .selected_text(dialog.architecture.label())
                        .show_ui(ui, |ui| {
                            for architecture in Architecture::RAW {
                                ui.selectable_value(
                                    &mut dialog.architecture,
                                    architecture,
                                    architecture.label(),
                                );
                            }
                        });
                    ui.end_row();
                    for (label, text) in [
                        ("File offset (hex)", &mut dialog.offset),
                        ("Byte length (hex)", &mut dialog.length),
                        ("Load address (hex)", &mut dialog.base),
                    ] {
                        ui.label(label);
                        ui.add(
                            TextEdit::singleline(text)
                                .font(egui::TextStyle::Monospace)
                                .desired_width(160.0),
                        );
                        ui.end_row();
                    }
                });
            if let Some(error) = &dialog.error {
                ui.colored_label(palette().warm, error);
            }
            ui.add_space(11.0);
            ui.horizontal(|ui| {
                if primary(ui, "Analyze code").clicked() {
                    match dialog.parse(self.document.analysis.bytes.len()) {
                        Ok(options) => mapping = Some(options),
                        Err(error) => dialog.error = Some(error),
                    }
                }
                cancel = ui.button("Cancel").clicked();
            });
        });
        if let Some(mapping) = mapping {
            self.apply_firmware_mapping(ctx, mapping);
        } else if !cancel && !response.should_close() {
            self.firmware_ui.mapping = Some(dialog);
        }
    }

    fn apply_firmware_mapping(&mut self, ctx: &Context, mapping: FirmwareMapping) {
        if self.pending.is_some() || !self.allow_change() {
            return;
        }
        let source = Arc::clone(&self.document);
        self.begin_open(ctx, source.title.clone(), move |stage| {
            Ok(Opened {
                document: source.remap(mapping, None, stage)?,
                project: None,
            })
        });
    }

    fn save_firmware_region(
        &mut self,
        ctx: &Context,
        document: &Document,
        region: &Region,
        range: Range<usize>,
        expand: bool,
    ) {
        let name = format!(
            "{}-{:X}.{}",
            document.title,
            region.offset,
            region.kind.extension()
        );
        let Some(path) = rfd::FileDialog::new()
            .set_title(if expand {
                "Save expanded gzip member"
            } else {
                "Save firmware region"
            })
            .set_file_name(name)
            .save_file()
        else {
            return;
        };
        let bytes = document.analysis.bytes.clone();
        let ctx = ctx.clone();
        let (sender, receiver) = mpsc::channel();
        self.firmware_ui.export = Some(receiver);
        std::thread::spawn(move || {
            let result = firmware::export(&path, &bytes[range.clone()], expand).map(|size| {
                format!(
                    "Saved {} ({}) from offset 0x{:X}",
                    file_title(&path),
                    body_size(size),
                    range.start
                )
            });
            let _ = sender.send(result);
            ctx.request_repaint();
        });
    }

    pub(super) fn poll_firmware_export(&mut self) {
        let Some(receiver) = &self.firmware_ui.export else {
            return;
        };
        let result = match receiver.try_recv() {
            Ok(result) => result,
            Err(mpsc::TryRecvError::Disconnected) => Err("The export did not finish.".into()),
            Err(mpsc::TryRecvError::Empty) => return,
        };
        self.firmware_ui.export = None;
        match result {
            Ok(message) => self.notify(message, false),
            Err(error) => self.notify(error, true),
        }
    }
}

fn card(ui: &mut Ui, inner: impl FnOnce(&mut Ui)) {
    Frame::NONE
        .fill(palette().nav)
        .stroke(Stroke::new(1.0_f32, palette().rule))
        .corner_radius(9)
        .inner_margin(Margin::same(13))
        .show(ui, |ui| {
            ui.set_width(ui.available_width());
            inner(ui);
        });
}

fn inspection_report(document: &Document, report: &Report) -> String {
    let mut text = format!(
        "Hand of Zeus firmware report\n{}\n{} bytes scanned\nSHA-256 {}\n{} bytes in sized regions\n\n",
        document.title, report.scanned_bytes, document.analysis.hash, report.sized_bytes,
    );
    let _ = writeln!(text, "{} detected regions", report.regions.len());
    if report.limited {
        text.push_str("The scan reached its region or header-check limit.\n");
    }
    for region in &report.regions {
        let _ = writeln!(
            text,
            "\n{}  {}  [{}]",
            address_text(region.offset as u64),
            region.kind.label(),
            region.kind.evidence(),
        );
        if let Some(length) = region.sized_range().map(|range| range.len()) {
            let _ = writeln!(text, "{length} bytes");
        }
        let _ = writeln!(text, "{}", region.detail);
        if let Kind::CortexM(hint) = region.kind {
            let _ = writeln!(
                text,
                "Thumb load address {} · Reset handler {}",
                address_text(hint.base),
                address_text(hint.base + hint.reset as u64)
            );
        }
    }
    text
}

fn region_color(kind: Kind) -> Color32 {
    match kind {
        Kind::UBoot | Kind::Uefi => palette().blue,
        Kind::DeviceTree | Kind::SquashFs | Kind::Filesystem(_) => palette().teal,
        Kind::Gzip | Kind::Compressed(_) => palette().warm,
        Kind::Executable(_) | Kind::CortexM(_) => palette().accent,
    }
}

fn region_row(ui: &mut Ui, region: &Region, active: bool) -> bool {
    let response = ui.add(
        egui::Button::new("")
            .selected(active)
            .min_size(vec2(ui.available_width(), 42.0))
            .stroke(Stroke::NONE),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            active,
            region.kind.label(),
        )
    });
    let row = response.rect;
    let painter = ui.painter_at(row);
    let color = region_color(region.kind);
    painter.circle_filled(pos2(row.left() + 12.0, row.center().y), 3.5, color);
    let right = row.right() - 11.0;
    painter
        .with_clip_rect(Rect::from_min_max(
            row.min,
            pos2(right - 98.0, row.bottom()),
        ))
        .text(
            pos2(row.left() + 24.0, row.top() + 7.0),
            Align2::LEFT_TOP,
            region.kind.label(),
            FontId::proportional(14.0),
            palette().fg,
        );
    painter.text(
        pos2(row.left() + 24.0, row.bottom() - 6.0),
        Align2::LEFT_BOTTOM,
        region.kind.evidence(),
        FontId::proportional(11.0),
        color,
    );
    painter.text(
        pos2(right, row.center().y),
        Align2::RIGHT_CENTER,
        address_text(region.offset as u64),
        code_font(12.0),
        palette().soft,
    );
    response.clicked()
}

fn entropy_plot(
    ui: &mut Ui,
    report: &Report,
    active: Option<usize>,
) -> Option<(usize, Option<usize>)> {
    let width = ui.available_width().max(1.0);
    let (area, response) = ui.allocate_exact_size(vec2(width, 124.0), Sense::click());
    let p = ui.painter_at(area);
    let plot = Rect::from_min_max(
        pos2(area.left() + 22.0, area.top() + 7.0),
        pos2(area.right() - 3.0, area.bottom() - 43.0),
    );
    let x = |offset: usize| {
        plot.left() + (offset as f64 / report.scanned_bytes as f64) as f32 * plot.width()
    };
    let y = |value: f32| plot.bottom() - value.clamp(0.0, 8.0) * plot.height() / 8.0;
    p.rect_filled(plot, 3, palette().canvas);
    for value in [0.0, 4.0, 8.0] {
        p.hline(
            plot.x_range(),
            y(value),
            Stroke::new(1.0_f32, palette().rule),
        );
        p.text(
            pos2(plot.left() - 7.0, y(value)),
            Align2::RIGHT_CENTER,
            format!("{value:.0}"),
            code_font(10.5),
            palette().muted,
        );
    }
    let trace = p.with_clip_rect(plot);
    for (index, &entropy) in report.entropy.iter().enumerate() {
        let start = x(index * report.entropy_window);
        let end = x(((index + 1) * report.entropy_window).min(report.scanned_bytes));
        let top = y(entropy);
        trace.rect_filled(
            Rect::from_min_max(pos2(start, top), pos2(end, plot.bottom())),
            0,
            palette().card.lerp_to_gamma(palette().accent, 0.18),
        );
        trace.hline(start..=end, top, Stroke::new(1.4_f32, palette().accent));
    }
    let band = Rect::from_min_max(
        pos2(plot.left(), plot.bottom() + 8.0),
        pos2(plot.right(), plot.bottom() + 21.0),
    );
    p.rect_filled(band, 3, palette().card);
    let bands = p.with_clip_rect(band);
    for (index, region) in report.regions.iter().enumerate() {
        let start = x(region.offset);
        let end = region.sized_range().map_or(start, |range| x(range.end));
        let color = region_color(region.kind);
        let rect = Rect::from_min_max(
            pos2(start, band.top()),
            pos2(end.max(start + 3.0), band.bottom()),
        );
        bands.rect_filled(
            rect,
            2,
            palette()
                .card
                .lerp_to_gamma(color, if active == Some(index) { 0.44 } else { 0.25 }),
        );
        if active == Some(index) {
            bands.rect_stroke(rect, 2, Stroke::new(1.0_f32, color), StrokeKind::Inside);
            p.vline(start, plot.y_range(), Stroke::new(1.0_f32, color));
        }
    }
    p.text(
        pos2(plot.left(), area.bottom() - 2.0),
        Align2::LEFT_BOTTOM,
        "0x00000000",
        code_font(10.5),
        palette().muted,
    );
    p.text(
        pos2(plot.right(), area.bottom() - 2.0),
        Align2::RIGHT_BOTTOM,
        address_text(report.scanned_bytes as u64),
        code_font(10.5),
        palette().muted,
    );
    p.text(
        pos2(plot.center().x, area.bottom() - 2.0),
        Align2::CENTER_BOTTOM,
        "File offset",
        FontId::proportional(11.0),
        palette().muted,
    );

    let clicked = response.clicked();
    let pointer = response
        .hover_pos()
        .or_else(|| response.interact_pointer_pos())?;
    if !(plot.contains(pointer) || band.contains(pointer)) {
        return None;
    }
    let ratio = (pointer.x - plot.left()) / plot.width();
    let offset =
        ((ratio as f64 * report.scanned_bytes as f64) as usize).min(report.scanned_bytes - 1);
    let index = if band.contains(pointer) {
        report
            .regions
            .iter()
            .enumerate()
            .filter(|(_, region)| (pointer.x - x(region.offset)).abs() <= 3.0)
            .min_by_key(|(_, region)| region.offset.abs_diff(offset))
            .map(|(index, _)| index)
            .or_else(|| report.region_at(offset))
    } else {
        None
    };
    if let Some(&entropy) = report.entropy.get(offset / report.entropy_window) {
        let target = index.map_or("Open bytes", |index| report.regions[index].kind.label());
        response.on_hover_text(format!(
            "{} · {entropy:.2} bits per byte\n{target}",
            address_text(offset as u64)
        ));
    }
    clicked.then_some((offset, index))
}
