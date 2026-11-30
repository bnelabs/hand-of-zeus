use super::*;
use crate::tokens::{
    ActiveTokenSelection, RenderedTokenRect, count_highlighted_occurrences, paint_tokenized_line,
};
use eframe::egui::{
    Align2, Frame, Label, Margin, RichText, ScrollArea, Sense, Stroke, TextFormat, UiBuilder, pos2,
    text::LayoutJob, vec2,
};
use zeus_decompiler::{LineKind, Pseudocode, Token, TokenKind};

enum Action {
    Select(u64),
    Follow(u64),
    FollowTarget(u64),
    ClickToken {
        line_index: usize,
        token_index: usize,
        token: Token,
        line_address: u64,
        double_click: bool,
    },
    Rename(u64),
    Comment(u64),
    EditPrototype(String),
    EditLocalVars(u64, String),
    Assembly,
    Retry,
}

impl Zeus {
    pub(super) fn pseudocode(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let Some(function) = analysis.function(self.address) else {
            Frame::NONE.inner_margin(Margin::same(22)).show(ui, |ui| {
                ui.heading("Select a function");
                small(
                    ui,
                    "Choose a function to see its C-like code and the instructions behind it.",
                );
            });
            return;
        };
        self.prepare_pseudocode(ui.ctx(), false);
        let address = function.start;
        let name = self
            .name_at(analysis, address)
            .unwrap_or(&function.name)
            .to_owned();
        let raw_fn_name = function.name.clone();
        let result = self.decompile_result.get(&address);
        let code = result.and_then(|result| result.as_ref().ok());
        let scroll_to = code
            .filter(|_| std::mem::take(&mut self.scroll_code))
            .and_then(|code| {
                code.lines
                    .iter()
                    .position(|row| row.address == self.address)
            })
            .map(|line| line.saturating_sub(3));
        let mut action = None;
        Frame::NONE
            .inner_margin(Margin::symmetric(20, 15))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.vertical(|ui| {
                        ui.add(
                            Label::new(RichText::new(&name).size(23.0).strong().monospace())
                                .truncate(),
                        );
                        ui.horizontal(|ui| {
                            mono(ui, address_text(address), palette().accent);
                            small(ui, function.source);
                        });
                    });
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if let Some(code) = code
                            && primary(ui, "Copy code").clicked()
                        {
                            ui.ctx().copy_text(code.text(&name));
                        }
                        if ui
                            .button("Open assembly")
                            .on_hover_text("Show the selected instruction in Code")
                            .clicked()
                        {
                            action = Some(Action::Assembly);
                        }
                        if ui
                            .button("Prototype (Y)")
                            .on_hover_text("Edit C prototype and re-decompile")
                            .clicked()
                        {
                            action = Some(Action::EditPrototype(raw_fn_name.clone()));
                        }
                        if ui
                            .button("Variables (L)")
                            .on_hover_text("Rename and retype local variables")
                            .clicked()
                        {
                            action = Some(Action::EditLocalVars(address, name.clone()));
                        }
                        if ui
                            .button("Rename (N)")
                            .on_hover_text("Rename selected address or function")
                            .clicked()
                        {
                            action = Some(Action::Rename(address));
                        }
                        if ui
                            .button("Note (;)")
                            .on_hover_text("Add or edit note at current address")
                            .clicked()
                        {
                            action = Some(Action::Comment(self.address));
                        }
                    });
                });
                ui.add_space(12.0);
                if let Some(code) = code {
                    ui.horizontal_wrapped(|ui| {
                        small(ui, format!("{} instructions", code.instructions));
                        ui.separator();
                        small(ui, format!("{} control-flow blocks", code.blocks));
                        if code.review > 0 {
                            ui.separator();
                            if ui
                                .link(
                                    RichText::new(format!("{} to review", code.review))
                                        .color(palette().warm),
                                )
                                .on_hover_text(
                                    "Go to the next unsupported instruction or indirect target",
                                )
                                .clicked()
                            {
                                let mut review =
                                    code.lines.iter().filter(|row| row.kind == LineKind::Review);
                                if let Some(row) = review
                                    .clone()
                                    .find(|row| row.address > self.address)
                                    .or_else(|| review.next())
                                {
                                    action = Some(Action::Follow(row.address));
                                }
                            }
                        }
                        if let Some(sel) = &self.active_token {
                            let occ = count_highlighted_occurrences(code, sel);
                            ui.separator();
                            mono(
                                ui,
                                format!(
                                    "Token: {} ({occ} hit{})",
                                    sel.text,
                                    if occ == 1 { "" } else { "s" }
                                ),
                                palette().accent,
                            );
                        }
                    });
                    ui.add_space(8.0);
                    let height = ui.available_height();
                    self.last_token_rects.clear();
                    if let Some(edit_action) = editor(
                        ui,
                        code,
                        &name,
                        self.address,
                        &self.annotations,
                        scroll_to,
                        height,
                        self.active_token.as_ref(),
                        &mut self.last_token_rects,
                    ) {
                        action = Some(edit_action);
                    }
                } else {
                    card_frame(palette().card, 12).show(ui, |ui| {
                        ui.set_width(ui.available_width());
                        if let Some(Err(error)) = result
                            && !self
                                .decompile_job
                                .as_ref()
                                .is_some_and(|(running, _)| *running == address)
                        {
                            ui.colored_label(palette().warm, *error);
                            if ui.button("Retry").clicked() {
                                action = Some(Action::Retry);
                            }
                        } else {
                            ui.horizontal(|ui| {
                                ui.spinner();
                                small(ui, "Reading the selected function…");
                            });
                        }
                    });
                }
            });
        match action {
            Some(Action::Select(address)) => {
                self.select_row(address);
                ui.ctx().request_repaint();
            }
            Some(Action::ClickToken {
                line_index,
                token_index,
                token,
                line_address,
                double_click,
            }) => {
                self.active_token = Some(ActiveTokenSelection::from_token(
                    &token,
                    line_index,
                    token_index,
                    Some(address),
                ));
                let sync_addr = token
                    .address
                    .filter(|&a| self.document.analysis.layout.section(a).is_some())
                    .unwrap_or(line_address);
                if double_click
                    && matches!(token.kind, TokenKind::Func | TokenKind::Addr)
                    && sync_addr != line_address
                    && self.document.analysis.layout.section(sync_addr).is_some()
                {
                    self.jump(sync_addr, None);
                } else {
                    self.sync_all_panes_to(sync_addr);
                }
                ui.ctx().request_repaint();
            }
            Some(Action::Follow(address)) => self.jump(address, None),
            Some(Action::FollowTarget(address)) => {
                if let Some(target) = self.operand_target(address) {
                    self.jump(target, None);
                } else {
                    self.select_row(address);
                    self.set_graph_mode(false);
                }
            }
            Some(Action::Rename(addr)) => self.open_annotation(addr, AnnotationField::Name),
            Some(Action::Comment(addr)) => self.open_annotation(addr, AnnotationField::Comment),
            Some(Action::EditPrototype(fn_name)) => self.open_prototype_editor(fn_name),
            Some(Action::EditLocalVars(fn_addr, fn_name)) => {
                self.open_local_vars_editor(fn_addr, fn_name)
            }
            Some(Action::Assembly) => self.set_graph_mode(false),
            Some(Action::Retry) => self.prepare_pseudocode(ui.ctx(), true),
            None => {}
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn editor(
    ui: &mut Ui,
    code: &Pseudocode,
    name: &str,
    address: u64,
    annotations: &BTreeMap<u64, Annotation>,
    scroll_to: Option<usize>,
    height: f32,
    active_token: Option<&ActiveTokenSelection>,
    token_rects_out: &mut Vec<RenderedTokenRect>,
) -> Option<Action> {
    let mut action = None;
    let rect = ui.available_rect_before_wrap();
    let height = height.max(96.0);
    ui.scope_builder(
        UiBuilder::new().max_rect(egui::Rect::from_min_size(
            rect.min,
            vec2(rect.width(), height),
        )),
        |ui| {
            Frame::NONE
                .fill(palette().canvas)
                .stroke(Stroke::new(1.0_f32, palette().rule))
                .corner_radius(9)
                .show(ui, |ui| {
                    ui.set_min_size(vec2((rect.width() - 2.0).max(0.0), (height - 2.0).max(0.0)));
                    ui.set_clip_rect(ui.clip_rect().intersect(rect));
                    let signature = code
                        .signature
                        .clone()
                        .unwrap_or_else(|| Pseudocode::signature(name));
                    let (heading, _) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 34.0), Sense::hover());
                    let painter = ui.painter().with_clip_rect(heading);
                    painter.rect_filled(
                        heading,
                        egui::CornerRadius {
                            nw: 8,
                            ne: 8,
                            ..Default::default()
                        },
                        palette().header,
                    );
                    painter.hline(
                        heading.x_range(),
                        heading.bottom(),
                        Stroke::new(1.0_f32, palette().rule),
                    );
                    painter.vline(
                        heading.left() + 48.0,
                        heading.y_range(),
                        Stroke::new(1.0_f32, palette().faint),
                    );
                    painter.text(
                        pos2(heading.left() + 37.0, heading.center().y),
                        Align2::RIGHT_CENTER,
                        "1",
                        code_font(11.0),
                        palette().muted,
                    );
                    paint_code(
                        &painter,
                        heading.min + vec2(60.0, 9.0),
                        &signature,
                        LineKind::Control,
                    );

                    ui.spacing_mut().item_spacing.y = 0.0;
                    let row_height = 22.0;
                    let text_width = code
                        .lines
                        .iter()
                        .map(|line| line.text.len() + line.indent * 4)
                        .max()
                        .unwrap_or(0) as f32
                        * 8.2
                        + 64.0;
                    let width = ui.available_width().max(text_width);
                    let mut scroll = ScrollArea::both()
                        .id_salt(("pseudocode", name))
                        .max_height((height - 40.0).max(row_height))
                        .auto_shrink([false, false]);
                    if let Some(row) = scroll_to {
                        scroll = scroll.vertical_scroll_offset(row as f32 * row_height);
                    }
                    scroll.show_rows(ui, row_height, code.lines.len() + 1, |ui, rows| {
                        for index in rows {
                            let line = code.lines.get(index);
                            let sense = if line.is_some() {
                                Sense::click()
                            } else {
                                Sense::hover()
                            };
                            let (rect, response) =
                                ui.allocate_exact_size(vec2(width, row_height), sense);
                            let clip_rect = rect.intersect(ui.clip_rect());
                            let painter = ui.painter().with_clip_rect(clip_rect);
                            let current = line.is_some_and(|line| {
                                line.address == address && line.kind != LineKind::Block
                            });
                            if current
                                || response.hovered()
                                || response.has_focus()
                                || index % 2 == 0
                            {
                                let fill = if current {
                                    palette().selected
                                } else if response.hovered() || response.has_focus() {
                                    palette().hover
                                } else {
                                    palette().card
                                };
                                painter.rect_filled(rect, 0, fill);
                            }
                            let gutter = rect.left() + 48.0;
                            painter.rect_filled(
                                egui::Rect::from_min_max(rect.min, pos2(gutter, rect.bottom())),
                                0,
                                if current {
                                    palette().selected
                                } else {
                                    palette().header
                                },
                            );
                            if current {
                                painter.vline(
                                    rect.left() + 1.0,
                                    rect.y_range(),
                                    Stroke::new(2.0_f32, palette().accent),
                                );
                            }
                            painter.vline(
                                gutter,
                                rect.y_range(),
                                Stroke::new(1.0_f32, palette().faint),
                            );
                            painter.text(
                                pos2(gutter - 11.0, rect.center().y),
                                Align2::RIGHT_CENTER,
                                index + 2,
                                code_font(11.0),
                                if current {
                                    palette().accent
                                } else {
                                    palette().muted
                                },
                            );
                            let clicked_pos = if response.clicked() || response.double_clicked() {
                                response.interact_pointer_pos()
                            } else {
                                None
                            };
                            let text_pos = pos2(
                                gutter + 12.0 + line.map_or(0, |l| l.indent) as f32 * 28.0,
                                rect.top() + 3.0,
                            );
                            let hit_token = if let Some(line_ref) = line {
                                let note =
                                    annotations.get(&line_ref.address).map(|a| a.note.as_str());
                                paint_tokenized_line(
                                    &painter,
                                    text_pos,
                                    line_ref,
                                    note,
                                    active_token,
                                    token_rects_out,
                                    clicked_pos,
                                )
                            } else {
                                paint_code(&painter, text_pos, "}", LineKind::Control);
                                None
                            };
                            if let Some(line) = line {
                                response.widget_info(|| {
                                    egui::WidgetInfo::labeled(
                                        egui::WidgetType::Button,
                                        true,
                                        format!("{} at {}", line.text, address_text(line.address)),
                                    )
                                });
                                if let Some((token_index, token)) = hit_token {
                                    action = Some(Action::ClickToken {
                                        line_index: index,
                                        token_index,
                                        token,
                                        line_address: line.address,
                                        double_click: response.double_clicked(),
                                    });
                                } else if response.double_clicked() {
                                    action = Some(Action::FollowTarget(line.address));
                                } else if response.clicked() {
                                    action = Some(Action::Select(line.address));
                                }
                                response
                                    .on_hover_cursor(egui::CursorIcon::PointingHand)
                                    .on_hover_text(if line.kind == LineKind::Review {
                                        format!(
                                            "{}  ·  Review in assembly (double-click to follow)",
                                            address_text(line.address)
                                        )
                                    } else {
                                        format!(
                                            "{}  ·  Double-click to follow target / assembly",
                                            address_text(line.address)
                                        )
                                    });
                            }
                        }
                    });
                });
        },
    );
    action
}

fn paint_code(painter: &egui::Painter, position: egui::Pos2, code: &str, kind: LineKind) {
    let font = code_font(13.0);
    if matches!(kind, LineKind::Block | LineKind::Review) {
        painter.text(
            position,
            Align2::LEFT_TOP,
            code,
            font,
            if kind == LineKind::Review {
                palette().warm
            } else {
                palette().muted
            },
        );
        return;
    }
    let mut job = LayoutJob::default();
    // Group identifiers and integers into spans while keeping punctuation and spaces intact.
    for token in code.split_inclusive(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_') {
        let word = token.trim_end_matches(|ch: char| !ch.is_ascii_alphanumeric() && ch != '_');
        let color = match word {
            "function" | "if" | "else" | "goto" | "do" | "while" | "switch" | "case" | "break"
            | "continue" | "return" | "jump" | "call" => palette().blue,
            "entry_sp" => palette().soft,
            _ if word.starts_with("block_") => palette().accent,
            _ if word.starts_with("load") || word.starts_with("store") => palette().teal,
            _ if word.starts_with(|ch: char| ch.is_ascii_digit()) => palette().warm,
            _ => palette().fg,
        };
        job.append(word, 0.0, TextFormat::simple(font.clone(), color));
        job.append(
            &token[word.len()..],
            0.0,
            TextFormat::simple(font.clone(), palette().soft),
        );
    }
    painter.galley(position, painter.layout_job(job), palette().fg);
}
