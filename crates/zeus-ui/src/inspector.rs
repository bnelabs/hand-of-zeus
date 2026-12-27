use super::*;
use eframe::egui::{Label, RichText, ScrollArea};

impl Zeus {
    pub(super) fn inspector_visible(&self, ctx: &Context) -> bool {
        self.show_inspector
            .unwrap_or_else(|| ctx.content_rect().width() >= 1100.0)
    }

    pub(super) fn inspector(&mut self, ui: &mut Ui, analysis: &Analysis) {
        ui.label(
            RichText::new("Inspector")
                .size(17.0)
                .strong()
                .color(palette().fg),
        );
        ui.separator();
        ScrollArea::vertical()
            .id_salt("selection-inspector")
            .auto_shrink([false, false])
            .show(ui, |ui| self.inspect_location(ui, analysis));
    }

    fn inspect_location(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let Some(address) = self.selected_address() else {
            section_label(ui, "File offset");
            mono(ui, format!("0x{:X}", self.hex_offset), palette().accent);
            ui.label("This offset has no mapped address.");
            return;
        };
        let section = analysis.layout.section(address);
        section_label(
            ui,
            if self.document.image_only() {
                "File offset"
            } else {
                "Address"
            },
        );
        ui.horizontal(|ui| {
            mono(ui, address_text(address), palette().accent);
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                if ui
                    .small_button("Copy")
                    .on_hover_text("Copy selected address")
                    .clicked()
                {
                    ui.ctx().copy_text(address_text(address));
                    self.notify("Copied location", false);
                }
            });
        });
        if let Some(name) = self.name_at(analysis, address) {
            ui.add(Label::new(RichText::new(name).monospace().color(palette().fg)).wrap());
        }
        if !self.document.image_only() {
            ui.horizontal_wrapped(|ui| {
                if let Some(section) = section {
                    small(ui, &section.name);
                }
                if let Some(offset) = analysis.layout.file_offset(address) {
                    if self.view != View::Hex
                        && ui.link(format!("File offset 0x{offset:X}")).clicked()
                    {
                        self.view_file_offset(offset);
                    } else if self.view == View::Hex {
                        small(ui, format!("File offset 0x{offset:X}"));
                    }
                }
            });
        }
        if let Some(index) = analysis.instruction_index(address)
            && let Some(row) = analysis.decode_instruction_at_index(index)
        {
            ui.add_space(8.0);
            section_label(ui, "Assembly instruction");
            card_frame(palette().card, 9).show(ui, |ui| {
                ui.set_width(ui.available_width());
                let asm = format!("{} {}", row.mnemonic, row.operands);
                ui.add(
                    Label::new(RichText::new(asm.trim()).monospace().color(palette().fg)).wrap(),
                );
                let bytes = analysis
                    .bytes_at(row.address, usize::from(row.size))
                    .iter()
                    .map(|byte| format!("{byte:02X}"))
                    .collect::<Vec<_>>()
                    .join(" ");
                ui.add(
                    Label::new(
                        RichText::new(bytes)
                            .monospace()
                            .size(11.0)
                            .color(palette().muted),
                    )
                    .wrap(),
                );
            });
        }
        if !self.document.image_only() {
            ui.add_space(8.0);
            let incoming = analysis.incoming(address).len();
            let outgoing = analysis.outgoing(address, address.saturating_add(1));
            section_label(ui, "Cross-references");
            for reference in outgoing.iter().take(4) {
                let label = self
                    .name_at(analysis, reference.to)
                    .map(str::to_owned)
                    .unwrap_or_else(|| address_text(reference.to));
                if ui
                    .link(&label)
                    .on_hover_text(format!(
                        "{} · {}",
                        reference.kind.label(),
                        address_text(reference.to)
                    ))
                    .clicked()
                {
                    self.jump(reference.to, None);
                    return;
                }
            }
            if ui
                .add_enabled(
                    incoming > 0 || !outgoing.is_empty(),
                    egui::Button::new(format!("{incoming} in · {} out", outgoing.len())),
                )
                .on_hover_text("Browse incoming and outgoing references")
                .clicked()
            {
                self.open_references_at(address, incoming > 0);
            }
        }
        ui.add_space(10.0);
        ui.separator();
        let annotation = self.annotations.get(&address);
        section_label(ui, "Location note");
        let note = annotation.map_or("", |annotation| annotation.note.as_str());
        let bookmarked = annotation.is_some_and(|annotation| annotation.bookmarked);
        let note_button = if note.is_empty() {
            small(ui, "No note here yet.");
            "Add note"
        } else {
            ui.add(Label::new(note).wrap());
            "Edit note"
        };
        ui.add_enabled_ui(self.pending.is_none(), |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button(note_button).clicked() {
                    self.open_annotation(address, AnnotationField::Comment);
                }
                if ui
                    .add(
                        egui::Button::new(if bookmarked { "Bookmarked" } else { "Bookmark" })
                            .selected(bookmarked),
                    )
                    .on_hover_text(if bookmarked {
                        "Remove bookmark (Alt+M)"
                    } else {
                        "Bookmark location (Alt+M)"
                    })
                    .clicked()
                {
                    self.toggle_bookmark(address);
                }
            });
        });
    }
}
