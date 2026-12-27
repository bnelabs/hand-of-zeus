use super::*;
use eframe::egui::{
    Align2, Frame, Label, Margin, Rect, RichText, ScrollArea, Sense, Stroke, pos2, vec2,
};
use zeus_core::arch::Endian;

impl Zeus {
    pub(super) fn overview(&mut self, ui: &mut Ui, document: &Document) {
        let analysis = &document.analysis;
        let layout = &analysis.layout;
        let strings = analysis
            .project_index()
            .map_or(analysis.strings.len() as u64, |index| {
                index.metadata.counts.strings
            });
        let stats = if let Some(artifact) = &document.artifact {
            [
                ("File size", body_size(analysis.bytes.len() as u64)),
                ("Indexed entries", artifact.entries.len().to_string()),
                (
                    "Linked to file bytes",
                    artifact
                        .entries
                        .iter()
                        .filter(|entry| entry.file_offset.is_some())
                        .count()
                        .to_string(),
                ),
                ("Readable strings", strings.to_string()),
            ]
        } else if let Some(firmware) = &document.firmware {
            [
                ("File size", body_size(analysis.bytes.len() as u64)),
                (
                    "Detected regions",
                    firmware.report.regions.len().to_string(),
                ),
                (
                    "Bytes in sized regions",
                    body_size(firmware.report.sized_bytes as u64),
                ),
                ("Readable strings", strings.to_string()),
            ]
        } else {
            [
                ("File size", body_size(analysis.bytes.len() as u64)),
                ("Functions", analysis.functions.len().to_string()),
                ("Instructions", analysis.instruction_count().to_string()),
                ("Readable strings", strings.to_string()),
            ]
        };
        ScrollArea::vertical()
            .id_salt("overview")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::NONE
                    .inner_margin(Margin::symmetric(24, 20))
                    .show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        ui.label(
                            RichText::new("File overview")
                                .size(26.0)
                                .strong()
                                .color(palette().fg),
                        );
                        if let Some(artifact) = &document.artifact {
                            small(ui, artifact.format);
                        } else if document.image_only() {
                            small(ui, "Firmware image");
                        } else {
                            let byte_order = match layout.endian {
                                Endian::Little => "little-endian",
                                Endian::Big => "big-endian",
                            };
                            small(
                                ui,
                                format!(
                                    "{} · {} · {}-bit · {byte_order}",
                                    layout.format,
                                    layout.architecture.label(),
                                    layout.bits,
                                ),
                            );
                        }
                        ui.add_space(11.0);
                        ui.columns(stats.len(), |columns| {
                            for ((title, value), col) in stats.into_iter().zip(columns) {
                                card_frame(palette().card, 13).show(col, |ui| {
                                    ui.set_width(ui.available_width());
                                    ui.label(
                                        RichText::new(value)
                                            .size(21.0)
                                            .strong()
                                            .color(palette().accent),
                                    );
                                    small(ui, title);
                                });
                            }
                        });
                        ui.add_space(11.0);
                        ui.horizontal_wrapped(|ui| {
                            if document.artifact.is_some() {
                                if primary(ui, "Inspect file contents").clicked() {
                                    self.set_view(View::Contents);
                                }
                            } else if document.firmware.is_some() {
                                if primary(ui, "Inspect firmware").clicked() {
                                    self.set_view(View::Firmware);
                                }
                            } else if let Some(entry) = layout
                                .entry
                                .filter(|&entry| layout.section(entry).is_some())
                                && primary(ui, "Go to entry point").clicked()
                            {
                                self.jump(entry, None);
                            }
                            if ui.button("Browse strings").clicked() {
                                self.set_view(View::Strings);
                            }
                            if ui.button("View file bytes").clicked() {
                                self.set_view(View::Hex);
                            }
                        });
                        if !document.image_only() && !layout.sections.is_empty() {
                            ui.add_space(12.0);
                            card_frame(palette().card, 15).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.horizontal(|ui| {
                                    ui.label(
                                        RichText::new("Memory map")
                                            .size(16.0)
                                            .strong()
                                            .color(palette().fg),
                                    );
                                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                                        if ui.button("Browse segments").clicked() {
                                            self.set_view(View::File);
                                        }
                                    });
                                });
                                ui.add_space(4.0);
                                self.section_map(ui, analysis);
                                ui.horizontal_wrapped(|ui| {
                                    for (label, color) in [
                                        ("Executable", palette().accent),
                                        ("Writable", palette().warm),
                                        ("Read-only", palette().blue),
                                    ] {
                                        ui.label(RichText::new(label).color(color).size(12.0));
                                    }
                                });
                            });
                        }
                        let meta = &analysis.metadata;
                        if !meta.is_empty() {
                            ui.add_space(12.0);
                            card_frame(palette().card, 15).show(ui, |ui| {
                                ui.set_width(ui.available_width());
                                ui.label(
                                    RichText::new("Runtime metadata")
                                        .size(16.0)
                                        .strong()
                                        .color(palette().fg),
                                );
                                ui.add_space(4.0);
                                small(
                                    ui,
                                    format!(
                                        "{} ObjC classes  ·  {} Swift types  ·  {} Go funcs  ·  {} C++ vtables",
                                        meta.objc_classes.len(),
                                        meta.swift_types.len(),
                                        meta.go_functions.len(),
                                        meta.cpp_vtables.len(),
                                    ),
                                );
                                for cls in meta.objc_classes.iter().take(6) {
                                    mono(
                                        ui,
                                        format!(
                                            "@interface {}{} ({} methods)",
                                            cls.name,
                                            cls.superclass
                                                .as_deref()
                                                .map(|s| format!(" : {s}"))
                                                .unwrap_or_default(),
                                            cls.methods.len()
                                        ),
                                        palette().soft,
                                    );
                                }
                                for name in meta.swift_types.iter().take(4) {
                                    mono(ui, format!("swift type {name}"), palette().soft);
                                }
                                for (addr, name) in meta.cpp_vtables.iter().take(4) {
                                    mono(ui, format!("0x{addr:X}  {name}"), palette().soft);
                                }
                                for class in meta.cpp_classes.iter().take(6) {
                                    let bases = class.bases.iter().map(|base| base.name.as_str()).collect::<Vec<_>>().join(", ");
                                    let label = if bases.is_empty() { class.name.clone() } else { format!("{} : {bases}", class.name) };
                                    mono(ui, format!("{label} ({} virtual tables)", class.vtables.len()), palette().soft);
                                }
                            });
                        }
                        ui.add_space(12.0);
                        card_frame(palette().card, 15).show(ui, |ui| {
                            ui.set_width(ui.available_width());
                            ui.label(
                                RichText::new("File identity")
                                    .size(16.0)
                                    .strong()
                                    .color(palette().fg),
                            );
                            section_label(ui, "Source");
                            if let Some(path) = &document.path {
                                let path = path.display().to_string();
                                ui.add(Label::new(&path).truncate()).on_hover_text(path);
                            } else {
                                ui.label("Built-in sample");
                            }
                            section_label(ui, "SHA-256");
                            ui.add(
                                Label::new(
                                    RichText::new(&analysis.hash)
                                        .monospace()
                                        .color(palette().soft),
                                )
                                .wrap(),
                            );
                            if ui.button("Copy fingerprint").clicked() {
                                ui.ctx().copy_text(analysis.hash.clone());
                                self.notify("Copied file fingerprint", false);
                            }
                            if let Some(path) = &self.project_path {
                                section_label(ui, "Saved project");
                                let path = path.display().to_string();
                                ui.add(Label::new(&path).truncate()).on_hover_text(path);
                            }
                        });
                    });
            });
    }

    fn section_map(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let sections = &analysis.layout.sections;
        let (track, _) = ui.allocate_exact_size(vec2(ui.available_width(), 28.0), Sense::hover());
        let painter = ui.painter_at(track);
        let minimum = (track.width() / (2.0 * sections.len() as f32)).min(38.0);
        let variable_width = track.width() - minimum * sections.len() as f32;
        let total_size = sections
            .iter()
            .map(|section| section.size.max(1) as f64)
            .sum::<f64>();
        let mut left = track.left();
        let mut target = None;
        for (index, section) in sections.iter().enumerate() {
            let width = minimum + variable_width * (section.size.max(1) as f64 / total_size) as f32;
            let rect =
                Rect::from_min_max(pos2(left, track.top()), pos2(left + width, track.bottom()));
            left += width;
            let response = ui
                .interact(rect, ui.id().with(index), Sense::click())
                .on_hover_text(format!(
                    "{} · {} · {}",
                    section.name,
                    address_text(section.address),
                    body_size(section.size)
                ));
            let color = if section.executable {
                palette().accent
            } else if section.writable {
                palette().warm
            } else {
                palette().blue
            };
            let segment = rect.shrink2(vec2(0.8_f32.min(width / 4.0), 0.0));
            painter.rect_filled(
                segment,
                4,
                palette()
                    .card
                    .lerp_to_gamma(color, if response.hovered() { 0.24 } else { 0.13 }),
            );
            if width >= 56.0 {
                painter.with_clip_rect(segment).text(
                    segment.center(),
                    Align2::CENTER_CENTER,
                    &section.name,
                    code_font(11.0),
                    color,
                );
            }
            if section.contains(self.address) {
                let relative = (self.address - section.address) as f64 / section.size as f64;
                let x = segment.left() + segment.width() * relative as f32;
                painter.vline(x, segment.y_range(), Stroke::new(2.0_f32, color));
            }
            if response.clicked() {
                target = Some(section.address);
            }
        }
        if let Some(address) = target {
            self.jump(address, None);
        }
    }
}
