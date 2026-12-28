use super::*;

type StringPage = Result<(Vec<zeus_analysis::TextString>, bool), String>;

pub(super) struct IndexedStrings {
    query: String,
    wide: bool,
    page: usize,
    result: Option<StringPage>,
    job: Option<mpsc::Receiver<StringPage>>,
}
use eframe::egui::{
    Align2, CornerRadius, FontId, Frame, Label, Margin, Pos2, Rect, RichText, ScrollArea, Sense,
    Stroke, StrokeKind, TextEdit, pos2, vec2,
};
use zeus_arch::decode::Flow;
use zeus_core::arch::SymbolKind;

impl Zeus {
    pub(super) fn capabilities_window(&mut self, ctx: &Context) {
        if !self.show_capabilities {
            return;
        }
        egui::Window::new(format!("{APP_NAME} capabilities"))
            .open(&mut self.show_capabilities)
            .collapsible(false)
            .resizable(false)
            .anchor(Align2::CENTER_CENTER, vec2(0.0, 0.0))
            .show(ctx, |ui| {
                ui.set_width(490.0);
                ui.vertical_centered(|ui| {
                    ui.add(
                        egui::Image::new((self.monogram.id(), vec2(180.0, 100.0)))
                            .corner_radius(6.0),
                    );
                    ui.add_space(4.0);
                    ui.label(
                        RichText::new(format!("{APP_NAME}  v{}", env!("CARGO_PKG_VERSION")))
                            .strong()
                            .size(14.0),
                    );
                    ui.label(
                        RichText::new(APP_MOTTO)
                            .italics()
                            .color(palette().muted),
                    );
                });
                ui.add_space(4.0);
                ui.separator();
                ui.add_space(4.0);
                section_label(ui, "Firmware images");
                ui.label("Map U-Boot images, UEFI volumes, SquashFS filesystems, device trees, gzip headers and embedded executables. Inspect bytes, save sized regions or expand a gzip member.");
                ui.label("Open embedded code in the code workspace. For a flat image, specify its processor and load address or review the suggested Cortex-M mapping when available.");
                ui.add_space(6.0);
                section_label(ui, "Binary analysis");
                ui.label("Open Mach-O, ELF, Windows PE and raw machine code.");
                let processors = Architecture::RAW.map(Architecture::label).join(", ");
                ui.label(format!("Decoder modes include {processors}."));
                ui.label("Browse instructions, strings, hex, control flow, references and direct call paths. Save labels, notes and bookmarks in a project.");
                ui.label("Read C-like pseudocode and select a line to inspect its assembly. Unsupported instructions and indirect targets are marked for review.");
                ui.add_space(6.0);
                section_label(ui, "Packages and bytecode");
                ui.label("Browse ZIP, APK, AAB, IPA and Electron ASAR files, Android DEX indexes, .NET metadata, and WebAssembly imports and exports. Compare any two files by byte offset from the Analysis menu.");
            });
    }

    pub(super) fn functions(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let query = self.function_filter.trim().to_ascii_lowercase();
        let entries: Vec<_> = analysis
            .functions
            .iter()
            .filter(|function| {
                let label = self
                    .name_at(analysis, function.start)
                    .unwrap_or(&function.name);
                filter_match(&query, label, function.start)
            })
            .collect();
        ui.horizontal(|ui| {
            ui.label(
                RichText::new("Functions")
                    .strong()
                    .size(17.0)
                    .color(palette().fg),
            );
            ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                small(
                    ui,
                    if query.is_empty() {
                        analysis.functions.len().to_string()
                    } else {
                        format!("{} of {}", entries.len(), analysis.functions.len())
                    },
                );
            });
        });
        let input = ui.add(
            TextEdit::singleline(&mut self.function_filter)
                .id(Id::new(FUNCTION_FILTER))
                .hint_text("Filter by name or address")
                .min_size(vec2(0.0, 30.0))
                .desired_width(f32::INFINITY),
        );
        if self.focus_search && !self.view.has_filter() {
            input.request_focus();
            self.focus_search = false;
        }
        let open_first = input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
        let mut target = open_first
            .then(|| entries.first().map(|entry| entry.start))
            .flatten();
        ui.add_space(4.0);
        ui.separator();
        if entries.is_empty() {
            small(
                ui,
                if query.is_empty() {
                    "No functions found."
                } else {
                    "No matching functions."
                },
            );
        }
        let active = analysis
            .function(self.address)
            .map(|function| function.start);
        ui.spacing_mut().item_spacing.y = 3.0;
        ScrollArea::vertical()
            .id_salt("function-list")
            .auto_shrink([false, false])
            .show_rows(ui, 42.0, entries.len(), |ui, rows| {
                for function in &entries[rows] {
                    let label = self
                        .name_at(analysis, function.start)
                        .unwrap_or(&function.name);
                    let address = address_text(function.start);
                    let tooltip = format!(
                        "{label}\n{address} · {} · {}",
                        body_size(function.end - function.start),
                        function.source
                    );
                    let selected = active == Some(function.start);
                    let response = ui.add(
                        egui::Button::new("")
                            .min_size(vec2(ui.available_width(), 42.0))
                            .selected(selected)
                            .frame_when_inactive(selected)
                            .stroke(Stroke::NONE),
                    );
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::SelectableLabel,
                            true,
                            selected,
                            &tooltip,
                        )
                    });
                    let rect = response.rect;
                    let painter = ui.painter_at(rect.shrink2(vec2(10.0, 0.0)));
                    painter.text(
                        pos2(rect.left() + 11.0, rect.top() + 12.0),
                        Align2::LEFT_CENTER,
                        label,
                        code_font(12.0),
                        if selected {
                            palette().accent
                        } else {
                            palette().fg
                        },
                    );
                    painter.text(
                        pos2(rect.left() + 11.0, rect.bottom() - 12.0),
                        Align2::LEFT_CENTER,
                        address,
                        code_font(10.5),
                        palette().muted,
                    );
                    if response.clicked() {
                        target = Some(function.start);
                    }
                    response.on_hover_text(tooltip).context_menu(|ui| {
                        self.location_actions(ui, function.start);
                    });
                }
            });
        if let Some(address) = target {
            let view = (!self.view.is_code() && self.view != View::Pseudocode)
                .then(|| self.preferred_code(address));
            self.jump(address, view);
        }
    }

    pub(super) fn workspace(&mut self, ui: &mut Ui, document: &Document) {
        let analysis = &document.analysis;
        if self.view.is_code() {
            self.code_header(ui, analysis);
        }
        match self.view {
            View::Overview => self.overview(ui, document),
            View::Firmware => self.firmware_workspace(ui, document),
            View::Contents => self.contents(ui, document),
            View::Disassembly => self.disassembly(ui, analysis),
            View::Flow => self.control_flow(ui, analysis),
            View::Pseudocode => self.pseudocode(ui, analysis),
            View::Hex => self.hex(ui, analysis),
            View::Names | View::Strings | View::Notes => self.location_list(ui, analysis),
            View::File => self.file_details(ui, document),
        }
    }

    fn code_header(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let function = analysis.function(self.address);
        let title = function
            .map(|function| {
                self.name_at(analysis, function.start)
                    .unwrap_or(&function.name)
            })
            .or_else(|| {
                analysis
                    .layout
                    .section(self.address)
                    .map(|section| section.name.as_str())
            })
            .unwrap_or("Code")
            .to_owned();
        Frame::NONE
            .fill(palette().nav)
            .inner_margin(Margin::symmetric(13, 5))
            .show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.add(
                        Label::new(
                            RichText::new(title)
                                .monospace()
                                .strong()
                                .color(palette().fg),
                        )
                        .truncate(),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if tab(ui, "Linear", self.view == View::Disassembly)
                            .on_hover_text("Show instructions as text (Space)")
                            .clicked()
                        {
                            self.set_graph_mode(false);
                        }
                        if function.is_some()
                            && tab(ui, "Graph", self.view == View::Flow)
                                .on_hover_text("Show control flow (Space)")
                                .clicked()
                        {
                            self.set_graph_mode(true);
                        }
                        if self.view == View::Disassembly {
                            ui.checkbox(&mut self.show_bytes, "Bytes");
                        }
                    });
                });
            });
    }

    pub(super) fn location_list(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let view = self.view;
        let mut enter = false;
        Frame::NONE
            .fill(palette().nav)
            .inner_margin(Margin::symmetric(12, 6))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    let input = ui.add(
                        TextEdit::singleline(&mut self.subview_filter)
                            .id(Id::new(SUBVIEW_FILTER))
                            .hint_text(if view == View::Notes {
                                "Filter names, notes, or addresses".into()
                            } else {
                                format!("Filter {}", view.label().to_ascii_lowercase())
                            })
                            .desired_width(250.0),
                    );
                    if self.focus_search {
                        input.request_focus();
                        self.focus_search = false;
                    }
                    enter = input.lost_focus() && ui.input(|input| input.key_pressed(Key::Enter));
                    if view == View::Strings {
                        ui.checkbox(&mut self.show_utf16, "Include UTF-16");
                    }
                    if view == View::Notes {
                        ui.checkbox(&mut self.bookmarks_only, "Bookmarked only");
                        let address = self.selected_address();
                        if ui
                            .add_enabled(
                                address.is_some() && self.pending.is_none(),
                                egui::Button::new("Edit location note…"),
                            )
                            .clicked()
                            && let Some(address) = address
                        {
                            self.open_annotation(address, AnnotationField::Comment);
                        }
                    }
                });
            });
        let query = self.subview_filter.trim().to_ascii_lowercase();
        let indexed = if view == View::Strings && analysis.project_index().is_some() {
            let Some(rows) = self.indexed_string_rows(ui, &query) else {
                return;
            };
            Some(rows)
        } else {
            None
        };
        let entries: Vec<(u64, &str, &str, Option<usize>)> = match view {
            View::Names => {
                let mut names: BTreeMap<_, _> = analysis.named_addresses().collect();
                for function in &analysis.functions {
                    names.entry(function.start).or_insert(&function.name);
                }
                for (&address, annotation) in &self.annotations {
                    if !annotation.label.is_empty() {
                        names.insert(address, &annotation.label);
                    }
                }
                names
                    .into_iter()
                    .filter(|&(address, label)| {
                        analysis.layout.section(address).is_some()
                            && filter_match(&query, label, address)
                    })
                    .map(|(address, label)| {
                        let kind = if analysis
                            .function(address)
                            .is_some_and(|function| function.start == address)
                        {
                            "Function"
                        } else {
                            "Symbol"
                        };
                        (address, label, kind, None)
                    })
                    .collect()
            }
            View::Strings => indexed
                .as_deref()
                .unwrap_or(&analysis.strings)
                .iter()
                .filter(|string| {
                    (self.show_utf16 || string.encoding == "ASCII")
                        && filter_match(&query, &string.text, string.address)
                })
                .map(|string| {
                    (
                        string.address,
                        string.text.as_str(),
                        string.encoding,
                        Some(string.length),
                    )
                })
                .collect(),
            View::Notes => self
                .annotations
                .iter()
                .filter_map(|(&address, annotation)| {
                    let label =
                        self.name_at(analysis, address)
                            .unwrap_or(if annotation.bookmarked {
                                "Bookmarked location"
                            } else {
                                "Unnamed location"
                            });
                    (!annotation.is_empty()
                        && analysis.layout.section(address).is_some()
                        && (!self.bookmarks_only || annotation.bookmarked)
                        && (filter_match(&query, label, address)
                            || annotation.note.to_ascii_lowercase().contains(&query)))
                    .then_some((
                        address,
                        label,
                        annotation.note.lines().next().unwrap_or_default(),
                        None,
                    ))
                })
                .collect(),
            _ => unreachable!("location subview"),
        };
        if entries.is_empty() {
            let message = if !query.is_empty() {
                "No matching locations."
            } else if view == View::Notes {
                if self.bookmarks_only {
                    "No bookmarks in this project."
                } else {
                    "Add a note or bookmark from the inspector or Edit menu."
                }
            } else {
                "No entries found in this file."
            };
            empty_work_area(ui, view.label(), message);
            return;
        }
        let mut target = enter
            .then(|| entries.first().map(|entry| entry.0))
            .flatten();
        let width = ui.available_width();
        let detail_x = match view {
            View::Notes => width * 0.62,
            View::Strings => width - 142.0,
            _ => width - 100.0,
        };
        let columns = if view == View::Strings {
            ["Address", "String", "Encoding"]
        } else if view == View::Notes {
            ["Address", "Name", "Note"]
        } else {
            ["Address", "Name", "Kind"]
        };
        let (header, _) = ui.allocate_exact_size(vec2(width, 27.0), Sense::hover());
        let p = ui.painter_at(header);
        p.rect_filled(header, 0, palette().card);
        for (x, label) in [14.0, 142.0, detail_x].into_iter().zip(columns) {
            p.text(
                pos2(header.left() + x, header.center().y),
                Align2::LEFT_CENTER,
                label,
                FontId::proportional(12.0),
                palette().muted,
            );
        }
        ui.spacing_mut().item_spacing.y = 0.0;
        ScrollArea::vertical()
            .id_salt(view.label())
            .auto_shrink([false, false])
            .show_rows(ui, 24.0, entries.len(), |ui, rows| {
                for &(address, label, detail, length) in &entries[rows] {
                    let (rect, response) =
                        ui.allocate_exact_size(vec2(ui.available_width(), 24.0), Sense::click());
                    let p = ui.painter_at(rect);
                    let active = self.address == address;
                    paint_table_row(&p, rect, &response, active);
                    p.text(
                        pos2(rect.left() + 14.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        address_text(address),
                        code_font(12.0),
                        if active {
                            palette().accent
                        } else {
                            palette().muted
                        },
                    );
                    let label = visible_text(label);
                    let label = if view == View::Notes
                        && self
                            .annotations
                            .get(&address)
                            .is_some_and(|note| note.bookmarked)
                    {
                        format!("★ {label}")
                    } else {
                        label
                    };
                    let text_rect = Rect::from_min_max(
                        rect.min,
                        pos2(rect.left() + detail_x - 12.0, rect.bottom()),
                    );
                    p.with_clip_rect(text_rect).text(
                        pos2(rect.left() + 142.0, rect.center().y),
                        Align2::LEFT_CENTER,
                        &label,
                        code_font(12.5),
                        palette().fg,
                    );
                    let metadata = length.map(|length| format!("{detail} · {length} chars"));
                    p.with_clip_rect(rect).text(
                        pos2(rect.left() + detail_x, rect.center().y),
                        Align2::LEFT_CENTER,
                        metadata.as_deref().unwrap_or(detail),
                        code_font(11.5),
                        palette().soft,
                    );
                    if response.clicked() {
                        target = Some(address);
                    }
                    response.widget_info(|| {
                        egui::WidgetInfo::selected(
                            egui::WidgetType::SelectableLabel,
                            true,
                            active,
                            format!("{label} at {}", address_text(address)),
                        )
                    });
                    response.on_hover_text(if view == View::Notes && !detail.is_empty() {
                        format!("{label}\n{}", self.annotations[&address].note)
                    } else {
                        label
                    });
                }
            });
        if let Some(address) = target {
            let view = if view == View::Strings {
                Some(View::Hex)
            } else {
                None
            };
            self.jump(address, view);
        }
    }

    fn indexed_string_rows(
        &mut self,
        ui: &mut Ui,
        query: &str,
    ) -> Option<Vec<zeus_analysis::TextString>> {
        const PAGE_SIZE: usize = 256;
        let wide = self.show_utf16;
        let state = self.indexed_strings.get_or_insert_with(|| IndexedStrings {
            query: query.into(),
            wide,
            page: 0,
            result: None,
            job: None,
        });
        if state.query != query || state.wide != wide {
            *state = IndexedStrings {
                query: query.into(),
                wide,
                page: 0,
                result: None,
                job: None,
            };
        }
        if let Some(job) = &state.job {
            match job.try_recv() {
                Ok(result) => {
                    state.result = Some(result);
                    state.job = None;
                }
                Err(mpsc::TryRecvError::Disconnected) => {
                    state.result = Some(Err("The index query ended early.".into()));
                    state.job = None;
                }
                Err(mpsc::TryRecvError::Empty) => {}
            }
        }
        let more = matches!(state.result, Some(Ok((_, true))));
        ui.horizontal(|ui| {
            let current = state.page;
            if ui
                .add_enabled(
                    current > 0 && state.job.is_none(),
                    egui::Button::new("Previous"),
                )
                .clicked()
            {
                state.page -= 1;
            }
            small(ui, format!("Page {}", current + 1));
            if ui.add_enabled(more, egui::Button::new("Next")).clicked() {
                state.page += 1;
            }
            if current != state.page {
                state.result = None;
            }
        });
        if state.result.is_none() && state.job.is_none() {
            let (tx, rx) = mpsc::channel();
            let document = Arc::clone(&self.document);
            let query = state.query.clone();
            let skip = state.page.saturating_mul(PAGE_SIZE);
            let ctx = ui.ctx().clone();
            std::thread::spawn(move || {
                let result = document
                    .analysis
                    .indexed_strings(skip, PAGE_SIZE, |string| {
                        (wide || string.encoding == "ASCII")
                            && filter_match(&query, &string.text, string.address)
                    });
                let _ = tx.send(result);
                ctx.request_repaint();
            });
            state.job = Some(rx);
        }
        match state.result.as_ref() {
            Some(Ok((rows, _))) => Some(rows.clone()),
            Some(Err(error)) => {
                small(ui, error);
                None
            }
            None => {
                ui.spinner();
                None
            }
        }
    }

    pub(super) fn disassembly(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let range = if let Some(section) = analysis.layout.section(self.address) {
            analysis.instruction_range(
                section.address,
                section.address.saturating_add(section.size),
            )
        } else {
            0..0
        };
        if range.is_empty() {
            empty_work_area(
                ui,
                "No instructions at this address",
                "Open the hex view to inspect the file bytes.",
            );
            return;
        }
        let has_bytes = self.show_bytes;
        let row_height = 21.0;
        let op_x = if has_bytes { 263.0 } else { 144.0 };
        let arg_x = op_x + 79.0;
        let min_width = arg_x + 225.0;
        let mut selected = None;
        let mut follow = None;
        let first = if self.scroll_code {
            self.scroll_code = false;
            analysis
                .instruction_index(self.address)
                .map(|index| index.saturating_sub(range.start).saturating_sub(5))
        } else {
            None
        };

        ScrollArea::horizontal()
            .id_salt("code-x")
            .auto_shrink([false, false])
            .show(ui, |ui| {
                ui.set_min_width(min_width);
                let width = ui.available_width();
                let (header, _) = ui.allocate_exact_size(vec2(width, 27.0), Sense::hover());
                let p = ui.painter();
                p.rect_filled(header, 0, palette().card);
                p.hline(
                    header.x_range(),
                    header.bottom(),
                    Stroke::new(1.0_f32, palette().rule),
                );
                for (x, label) in [
                    (23.0, "Address"),
                    (op_x, "Instruction"),
                    (arg_x + 7.0, "Operands"),
                ] {
                    p.text(
                        pos2(header.left() + x, header.center().y),
                        Align2::LEFT_CENTER,
                        label,
                        FontId::proportional(12.0),
                        palette().muted,
                    );
                }
                if has_bytes {
                    p.text(
                        pos2(header.left() + 146.0, header.center().y),
                        Align2::LEFT_CENTER,
                        "Bytes",
                        FontId::proportional(12.0),
                        palette().muted,
                    );
                }

                ui.spacing_mut().item_spacing.y = 0.0;
                let mut scroll = ScrollArea::vertical()
                    .id_salt("code-y")
                    .auto_shrink([false, false]);
                if let Some(first) = first {
                    scroll = scroll.vertical_scroll_offset(first as f32 * row_height);
                }
                let active_patches = self.patches.active_ranges();
                scroll.show_rows(ui, row_height, range.len(), |ui, rows| {
                    for row in rows {
                        let Some(instruction) =
                            analysis.decode_instruction_at_index(range.start + row)
                        else {
                            continue;
                        };
                        let instruction = &instruction;
                        let patched_ins = analysis
                            .layout
                            .file_offset(instruction.address)
                            .is_some_and(|off| {
                                let end = off.saturating_add(usize::from(instruction.size));
                                active_patches.iter().any(|r| r.start < end && r.end > off)
                            });
                        let (rect, response) =
                            ui.allocate_exact_size(vec2(width, row_height), Sense::click());
                        let painter = ui.painter().with_clip_rect(rect.intersect(ui.clip_rect()));
                        let active = self.address >= instruction.address
                            && self.address - instruction.address < u64::from(instruction.size);
                        let is_dbg_pc = self
                            .workstation
                            .live_debugger
                            .active_pc()
                            .or_else(|| {
                                self.workstation
                                    .emu_session
                                    .as_ref()
                                    .map(|s| s.cpu_state().pc)
                            })
                            .is_some_and(|pc| {
                                pc >= instruction.address
                                    && pc - instruction.address < u64::from(instruction.size)
                            });
                        let is_bp = self
                            .workstation
                            .live_debugger
                            .has_breakpoint_at(instruction.address)
                            || self.workstation.emu_session.as_ref().is_some_and(|s| {
                                s.breakpoints()
                                    .iter()
                                    .any(|b| b.enabled && b.address == instruction.address)
                            });
                        let background = if is_dbg_pc || active {
                            palette().selected
                        } else if response.hovered() {
                            palette().hover
                        } else if row % 2 == 0 {
                            palette().canvas
                        } else {
                            palette().bar
                        };
                        painter.rect_filled(rect, 0, background);
                        if active || is_dbg_pc {
                            painter.rect_filled(
                                Rect::from_min_size(rect.min, vec2(2.5, row_height)),
                                0,
                                palette().accent,
                            );
                        } else if patched_ins {
                            painter.rect_filled(
                                Rect::from_min_size(rect.min, vec2(2.5, row_height)),
                                0,
                                palette().warm,
                            );
                        }
                        if is_bp {
                            painter.circle_filled(
                                pos2(rect.left() + 10.0, rect.center().y),
                                3.5,
                                palette().warm,
                            );
                        } else if is_dbg_pc {
                            painter.text(
                                pos2(rect.left() + 6.0, rect.center().y),
                                Align2::LEFT_CENTER,
                                "▶",
                                code_font(10.0),
                                palette().teal,
                            );
                        }
                        painter.text(
                            pos2(rect.left() + 23.0, rect.center().y),
                            Align2::LEFT_CENTER,
                            address_text(instruction.address),
                            code_font(12.5),
                            if active {
                                palette().accent
                            } else if patched_ins {
                                palette().warm
                            } else {
                                palette().muted
                            },
                        );
                        if has_bytes {
                            let bytes = analysis
                                .bytes_at(instruction.address, usize::from(instruction.size));
                            let data = bytes
                                .iter()
                                .map(|byte| format!("{byte:02X}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            let area = Rect::from_min_max(
                                pos2(rect.left() + 143.0, rect.top()),
                                pos2(rect.left() + op_x - 5.0, rect.bottom()),
                            );
                            painter.with_clip_rect(area).text(
                                pos2(rect.left() + 146.0, rect.center().y),
                                Align2::LEFT_CENTER,
                                data,
                                code_font(11.5),
                                palette().muted,
                            );
                        }
                        let color = match instruction.flow {
                            Flow::Call => palette().warm,
                            Flow::Conditional | Flow::Jump | Flow::Return => palette().blue,
                            Flow::Linear => palette().accent,
                        };
                        painter.text(
                            pos2(rect.left() + op_x, rect.center().y),
                            Align2::LEFT_CENTER,
                            &instruction.mnemonic,
                            code_font(13.0),
                            color,
                        );
                        let target = self.operand_target(instruction.address);
                        let target_label = target.and_then(|address| {
                            self.name_at(analysis, address)
                                .map(str::to_owned)
                                .or_else(|| {
                                    let index = analysis
                                        .strings
                                        .binary_search_by_key(&address, |string| string.address)
                                        .ok()?;
                                    Some(visible_text(&analysis.strings[index].text))
                                })
                        });
                        let annotation = self.annotations.get(&instruction.address);
                        let row_note = annotation
                            .filter(|annotation| !annotation.note.is_empty())
                            .map(|annotation| annotation.note.lines().next().unwrap_or_default());
                        let mut operands = instruction.operands.clone();
                        if let Some(label) = target_label {
                            operands.push_str(&format!("   -> {label}"));
                        }
                        if let Some(note) = row_note {
                            operands.push_str(&format!("   ; {note}"));
                        }
                        if patched_ins {
                            operands.push_str("   [PATCHED]");
                        }
                        painter.text(
                            pos2(rect.left() + arg_x + 7.0, rect.center().y),
                            Align2::LEFT_CENTER,
                            operands,
                            code_font(13.0),
                            palette().fg,
                        );
                        if response.double_clicked() && target.is_some() {
                            self.select_row(instruction.address);
                            follow = target;
                        } else if response.clicked() {
                            selected = Some(instruction.address);
                        }
                        let response = if target.is_some() {
                            response
                                .on_hover_text("Double-click or press Enter to follow the operand")
                        } else {
                            response
                        };
                        response.context_menu(|ui| {
                            if super::desktop::menu_action(ui, "Cross-references…", "X", true) {
                                self.open_references(instruction.address);
                            }
                            self.location_actions(ui, instruction.address);
                        });
                    }
                });
            });
        if let Some(address) = follow {
            self.jump(address, None);
        } else if let Some(address) = selected {
            self.select_row(address);
        }
    }

    pub(super) fn control_flow(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let Some(function) = analysis.function(self.address) else {
            empty_work_area(
                ui,
                "Select a function",
                "Choose a function to see its basic blocks and direct branches.",
            );
            return;
        };
        if self
            .graph
            .as_ref()
            .is_none_or(|(address, _)| *address != function.start)
        {
            self.graph = Some((function.start, Graph::build(analysis, function)));
        }
        let Some((_, graph)) = &self.graph else {
            return;
        };
        let graph = match graph {
            Ok(graph) => graph,
            Err(error) => {
                empty_work_area(ui, "Graph unavailable", error);
                return;
            }
        };
        // Ctrl/Cmd + Scroll zooms CFG smoothly between 40% and 200%
        let zoom_delta = ui.ctx().input(|input| {
            if input.modifiers.command || input.modifiers.ctrl {
                input.smooth_scroll_delta.y * 0.002
            } else {
                0.0
            }
        });
        if zoom_delta != 0.0 {
            self.workstation.graph_zoom =
                (self.workstation.graph_zoom + zoom_delta).clamp(0.4, 2.0);
        }
        Frame::NONE
            .fill(palette().nav)
            .inner_margin(Margin::symmetric(13, 4))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    small(ui, format!("{} basic blocks", graph.nodes.len()));
                    ui.separator();
                    if ui.small_button("−").clicked() {
                        self.workstation.graph_zoom =
                            (self.workstation.graph_zoom - 0.1).clamp(0.4, 2.0);
                    }
                    if ui
                        .small_button(format!("{:.0}%", self.workstation.graph_zoom * 100.0))
                        .clicked()
                    {
                        self.workstation.graph_zoom = 1.0;
                    }
                    if ui.small_button("+").clicked() {
                        self.workstation.graph_zoom =
                            (self.workstation.graph_zoom + 0.1).clamp(0.4, 2.0);
                    }
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        ui.label(RichText::new("Back-edge").size(11.0).color(palette().teal));
                        ui.label(RichText::new("Jump").size(11.0).color(palette().muted));
                        ui.label(
                            RichText::new("Fallthrough")
                                .size(11.0)
                                .color(palette().blue),
                        );
                        ui.label(RichText::new("Taken").size(11.0).color(palette().accent));
                    });
                });
            });
        let scroll_to_selection = std::mem::take(&mut self.scroll_graph);
        let action = ScrollArea::both()
            .auto_shrink([false, false])
            .id_salt(("graph", function.start))
            .show(ui, |ui| {
                draw_graph(ui, self, analysis, graph, scroll_to_selection)
            })
            .inner;
        if let Some((address, follow)) = action {
            self.select_row(address);
            if follow {
                self.follow_operand();
            }
        }
    }

    pub(super) fn hex(&mut self, ui: &mut Ui, analysis: &Analysis) {
        let total = analysis.bytes.len();
        let bytes_per_row = HEX_ROW_BYTES;
        let row_height = 25.0;
        Frame::NONE
            .inner_margin(Margin::symmetric(15, 8))
            .show(ui, |ui| {
                ui.horizontal(|ui| {
                    ui.label(RichText::new("File bytes").size(18.0).strong());
                    small(
                        ui,
                        format!(
                            "{}  ·  Offset 0x{:X}",
                            body_size(total as u64),
                            self.hex_offset
                        ),
                    );
                    ui.with_layout(Layout::right_to_left(Align::Center), |ui| {
                        if ui.button("Copy bytes").clicked() {
                            let offset = self.hex_offset / bytes_per_row * bytes_per_row;
                            let bytes =
                                &analysis.bytes[offset..(offset + bytes_per_row).min(total)];
                            let formatted = bytes
                                .iter()
                                .map(|byte| format!("{byte:02X}"))
                                .collect::<Vec<_>>()
                                .join(" ");
                            ui.ctx().copy_text(formatted);
                        }
                    });
                });
                ui.horizontal(|ui| {
                    small(ui, "Edit bytes at cursor:");
                    let edit = ui.add(
                        TextEdit::singleline(&mut self.workstation.hex_patch_input)
                            .hint_text("e.g. 90 90 or C0035FD6")
                            .desired_width(200.0),
                    );
                    let submit = edit.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
                    if ui.small_button("Patch bytes").clicked() || submit {
                        match parse_hex_patch_bytes(&self.workstation.hex_patch_input) {
                            Ok(bytes) => {
                                self.workstation.pending_hex_patch = Some((self.hex_offset, bytes));
                                self.workstation.patch_feedback = None;
                            }
                            Err(err) => {
                                self.workstation.patch_feedback = Some(err);
                            }
                        }
                    }
                    if let Some(msg) = &self.workstation.patch_feedback {
                        small(ui, msg);
                    }
                });
            });
        let mut scroll = ScrollArea::both()
            .auto_shrink([false, false])
            .id_salt("hex-table");
        if self.scroll_hex {
            scroll = scroll.vertical_scroll_offset(
                (self.hex_offset / bytes_per_row).saturating_sub(3) as f32 * row_height,
            );
            self.scroll_hex = false;
        }
        let mut selected = None;
        let active_patches = self.patches.active_ranges();
        let width = ui.available_width().max(661.0);
        ui.spacing_mut().item_spacing.y = 0.0;
        scroll.show_rows(ui, row_height, total.div_ceil(bytes_per_row), |ui, rows| {
            for row in rows {
                let offset = row * bytes_per_row;
                let target = self.hex_offset / bytes_per_row == row;
                let bytes = &analysis.bytes[offset..(offset + bytes_per_row).min(total)];
                let (rect, response) =
                    ui.allocate_exact_size(vec2(width, row_height), Sense::click());
                let p = ui.painter();
                p.rect_filled(
                    rect,
                    0,
                    if target {
                        palette().selected
                    } else if response.hovered() {
                        palette().hover
                    } else if row % 2 == 0 {
                        palette().canvas
                    } else {
                        palette().bar
                    },
                );
                p.text(
                    pos2(rect.left() + 22.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    format!("{offset:08X}"),
                    code_font(13.0),
                    if target {
                        palette().accent
                    } else {
                        palette().muted
                    },
                );
                for (index, &byte) in bytes.iter().enumerate() {
                    let byte_off = offset + index;
                    let byte_patched = active_patches.iter().any(|r| r.contains(&byte_off));
                    let x = rect.left()
                        + 115.0
                        + index as f32 * 23.0
                        + if index >= 8 { 12.0 } else { 0.0 };
                    if target && byte_off == self.hex_offset {
                        let cell = Rect::from_center_size(
                            pos2(x + 5.0, rect.center().y),
                            vec2(20.0, row_height - 4.0),
                        );
                        p.rect_stroke(
                            cell,
                            3,
                            Stroke::new(1.0_f32, palette().accent),
                            StrokeKind::Inside,
                        );
                    }
                    p.text(
                        pos2(x, rect.center().y),
                        Align2::LEFT_CENTER,
                        format!("{byte:02X}"),
                        code_font(12.5),
                        if byte_patched {
                            palette().warm
                        } else if byte == 0 {
                            palette().muted
                        } else {
                            palette().fg
                        },
                    );
                }
                let ascii: String = bytes
                    .iter()
                    .map(|&byte| {
                        if byte.is_ascii_graphic() || byte == b' ' {
                            char::from(byte)
                        } else {
                            '·'
                        }
                    })
                    .collect();
                p.text(
                    pos2(rect.left() + 507.0, rect.center().y),
                    Align2::LEFT_CENTER,
                    ascii,
                    code_font(12.5),
                    palette().soft,
                );
                if response.clicked() {
                    let index = response
                        .interact_pointer_pos()
                        .map(|pos| {
                            let local = pos.x - rect.left() - 112.0;
                            let adjusted = if local >= 196.0 { local - 12.0 } else { local };
                            (adjusted / 23.0).max(0.0) as usize
                        })
                        .unwrap_or(0);
                    selected = Some(offset + if index < bytes.len() { index } else { 0 });
                }
            }
        });
        if let Some(offset) = selected {
            ui.ctx().request_repaint();
            if let Some(address) = analysis.layout.address_at(offset) {
                self.select_row(address);
            }
            self.hex_offset = offset;
            self.scroll_hex = false;
        }
    }

    fn file_details(&mut self, ui: &mut Ui, document: &Document) {
        let analysis = &document.analysis;
        let layout = &analysis.layout;
        let mut target = None;
        ScrollArea::both()
            .auto_shrink([false, false])
            .show(ui, |ui| {
                Frame::NONE.inner_margin(Margin::same(16)).show(ui, |ui| {
                    ui.set_min_width(410.0);
                    ui.label(RichText::new("File details").size(19.0).strong());
                    egui::Grid::new("file-metadata")
                        .num_columns(2)
                        .spacing([18.0, 7.0])
                        .show(ui, |ui| {
                            small(ui, "Format");
                            ui.label(format!(
                                "{} · {} · {}-bit · {}-endian",
                                layout.format,
                                layout.architecture.label(),
                                layout.bits,
                                if layout.endian == zeus_core::arch::Endian::Little {
                                    "little"
                                } else {
                                    "big"
                                }
                            ));
                            ui.end_row();
                            small(ui, "File size");
                            ui.label(body_size(analysis.bytes.len() as u64));
                            ui.end_row();
                            small(ui, "Entry point");
                            if let Some(entry) = layout.entry {
                                if ui.link(address_text(entry)).clicked() {
                                    target = Some(entry);
                                }
                            } else {
                                ui.label("—");
                            }
                            ui.end_row();
                            small(ui, "SHA-256");
                            if ui
                                .add(
                                    Label::new(
                                        RichText::new(&analysis.hash)
                                            .monospace()
                                            .size(10.5)
                                            .color(palette().soft),
                                    )
                                    .sense(Sense::click()),
                                )
                                .on_hover_text("Copy SHA-256")
                                .clicked()
                            {
                                ui.ctx().copy_text(analysis.hash.clone());
                            }
                            ui.end_row();
                        });
                    if !analysis.warnings.is_empty() {
                        for warning in &analysis.warnings {
                            ui.colored_label(palette().warm, warning);
                        }
                    }
                    ui.add_space(14.0);
                    ui.label(RichText::new("Sections").strong().size(16.0));
                    egui::Grid::new("section-map")
                        .num_columns(5)
                        .striped(true)
                        .spacing([12.0, 6.0])
                        .show(ui, |ui| {
                            for label in ["Section", "Address", "File offset", "Size", "Access"] {
                                section_label(ui, label);
                            }
                            ui.end_row();
                            for section in &layout.sections {
                                let label = if section.group.starts_with("__") {
                                    format!("{} / {}", section.group, section.name)
                                } else {
                                    section.name.clone()
                                };
                                if ui.link(label).clicked() {
                                    target = Some(section.address);
                                }
                                mono(ui, address_text(section.address), palette().soft);
                                mono(
                                    ui,
                                    if section.file_size != 0 {
                                        format!("0x{:X}", layout.slice.start + section.offset)
                                    } else {
                                        "—".into()
                                    },
                                    palette().muted,
                                );
                                small(ui, body_size(section.size));
                                let access = if section.executable {
                                    "Execute"
                                } else if section.writable {
                                    "Write"
                                } else {
                                    "Read"
                                };
                                small(ui, access);
                                ui.end_row();
                            }
                        });
                    ui.add_space(9.0);
                    if !layout.libraries.is_empty() {
                        ui.collapsing(format!("Libraries ({})", layout.libraries.len()), |ui| {
                            for library in &layout.libraries {
                                mono(ui, library, palette().soft);
                            }
                        });
                    }
                    let imports: Vec<_> = layout
                        .symbols
                        .iter()
                        .filter(|symbol| symbol.kind == SymbolKind::Import)
                        .collect();
                    if !imports.is_empty() {
                        ui.collapsing(format!("Imports ({})", imports.len()), |ui| {
                            ScrollArea::vertical()
                                .id_salt("imports")
                                .max_height(270.0)
                                .show_rows(ui, 23.0, imports.len(), |ui, rows| {
                                    for import in &imports[rows] {
                                        if let Some(address) = import.address {
                                            if ui
                                                .link(&import.name)
                                                .on_hover_text(address_text(address))
                                                .clicked()
                                            {
                                                target = Some(address);
                                            }
                                        } else {
                                            mono(ui, &import.name, palette().soft);
                                        }
                                    }
                                });
                        });
                    }
                });
            });
        if let Some(address) = target {
            self.jump(address, None);
        }
    }
}

fn visible_text(text: &str) -> String {
    text.replace('\n', "\\n")
        .replace('\r', "\\r")
        .replace('\t', "\\t")
}

pub(super) fn filter_match(query: &str, label: &str, address: u64) -> bool {
    let hex = query.trim_start_matches("0x");
    query.is_empty()
        || label.to_ascii_lowercase().contains(query)
        || (!hex.is_empty() && address_text(address).to_ascii_lowercase().contains(hex))
}

fn paint_table_row(painter: &egui::Painter, rect: Rect, response: &egui::Response, active: bool) {
    if active || response.hovered() {
        painter.rect_filled(
            rect,
            0,
            if active {
                palette().selected
            } else {
                palette().hover
            },
        );
    }
    if active {
        painter.rect_filled(
            Rect::from_min_size(rect.min, vec2(2.0, rect.height())),
            0,
            palette().accent,
        );
    }
}

fn fit_text_to_width(
    painter: &egui::Painter,
    text: &str,
    font: &egui::FontId,
    color: egui::Color32,
    max_width: f32,
) -> String {
    if max_width <= 8.0 {
        return String::new();
    }
    let full = painter.layout_no_wrap(text.to_owned(), font.clone(), color);
    if full.size().x <= max_width {
        return text.to_owned();
    }
    let chars: Vec<char> = text.chars().collect();
    let mut lo = 0usize;
    let mut hi = chars.len();
    let mut best = String::from("...");
    while lo <= hi {
        let mid = (lo + hi) / 2;
        let mut cand: String = chars[..mid].iter().collect();
        cand.push_str("...");
        let w = painter
            .layout_no_wrap(cand.clone(), font.clone(), color)
            .size()
            .x;
        if w <= max_width {
            best = cand;
            lo = mid + 1;
        } else if mid == 0 {
            break;
        } else {
            hi = mid - 1;
        }
    }
    best
}

fn format_cfg_operands(
    zeus: &Zeus,
    analysis: &Analysis,
    instruction: &zeus_arch::decode::Instruction,
) -> String {
    let mut operands = instruction.operands.clone();
    let target = zeus.operand_target(instruction.address);
    if let Some(name) = target.and_then(|address| zeus.name_at(analysis, address)) {
        operands.push_str(&format!("  -> {name}"));
    }
    if let Some(note) = zeus
        .annotations
        .get(&instruction.address)
        .and_then(|annotation| annotation.note.lines().next())
    {
        operands.push_str(&format!("  ; {note}"));
    }
    operands
}

fn clamp_cfg_node_width(measured_max: f32, zoom: f32) -> f32 {
    measured_max.clamp(305.0 * zoom, 560.0 * zoom)
}

fn draw_graph(
    ui: &mut Ui,
    zeus: &Zeus,
    analysis: &Analysis,
    graph: &Graph,
    scroll_to_selection: bool,
) -> Option<(u64, bool)> {
    let zoom = zeus.workstation.graph_zoom.clamp(0.4, 2.0);
    let header_height = 26.0 * zoom;
    let line_height = 16.0 * zoom;
    let font_size = (11.5 * zoom).max(7.0);
    let font = code_font(font_size);
    let operand_x = 66.0 * zoom;
    let right_pad = 16.0 * zoom;
    let mut measured_width = 305.0 * zoom;
    let measure_painter = ui.painter();
    for node in &graph.nodes {
        let addr_w = measure_painter
            .layout_no_wrap(address_text(node.address), font.clone(), palette().soft)
            .size()
            .x;
        measured_width = measured_width.max(addr_w + 24.0 * zoom);
        let block = analysis.decode_index_range(node.instructions.clone());
        for instruction in block.as_ref() {
            let operands = format_cfg_operands(zeus, analysis, instruction);
            let op_w = measure_painter
                .layout_no_wrap(operands, font.clone(), palette().fg)
                .size()
                .x;
            measured_width = measured_width.max(operand_x + op_w + right_pad);
        }
    }
    let node_width = clamp_cfg_node_width(measured_width, zoom);
    let node_height = |len: usize| header_height + line_height * len as f32 + 5.0 * zoom;

    let heights: Vec<f32> = graph
        .nodes
        .iter()
        .map(|node| node_height(node.instructions.len()))
        .collect();
    let cfg = crate::cfg_layout::LayoutConfig {
        node_width,
        column_gap: 62.0 * zoom,
        row_gap: 35.0 * zoom,
        channel_spacing: 7.0 * zoom,
        back_edge_gutter: 24.0 * zoom,
    };
    let sugiyama = crate::cfg_layout::compute_sugiyama_layout(graph, &heights, &cfg);
    let width = sugiyama.width.max(ui.available_width());
    let height = sugiyama.height.max(ui.available_height());
    let (canvas, _) = ui.allocate_exact_size(vec2(width, height), Sense::hover());
    let x_offset = if width > sugiyama.width {
        (width - sugiyama.width) * 0.5
    } else {
        0.0
    };
    let nodes: Vec<Rect> = sugiyama
        .nodes
        .iter()
        .map(|r| {
            Rect::from_min_size(
                pos2(canvas.left() + x_offset + r.x, canvas.top() + r.y),
                vec2(r.width, r.height),
            )
        })
        .collect();
    let painter = ui
        .painter()
        .with_clip_rect(canvas.intersect(ui.clip_rect()));
    for edge in &sugiyama.edges {
        let color = match edge.kind {
            crate::cfg_layout::RoutedEdgeKind::TrueBranch => palette().accent,
            crate::cfg_layout::RoutedEdgeKind::FalseBranch => palette().blue,
            crate::cfg_layout::RoutedEdgeKind::Unconditional => palette().muted,
            crate::cfg_layout::RoutedEdgeKind::BackEdge => palette().teal,
        };
        let stroke_w = if edge.kind == crate::cfg_layout::RoutedEdgeKind::BackEdge {
            1.75_f32
        } else {
            1.5_f32
        };
        let points: Vec<Pos2> = edge
            .points
            .iter()
            .map(|&(px, py)| pos2(canvas.left() + x_offset + px, canvas.top() + py))
            .collect();
        let tip = pos2(
            canvas.left() + x_offset + edge.tip.0,
            canvas.top() + edge.tip.1,
        );
        let arrow = vec2(edge.arrow.0, edge.arrow.1);
        painter.add(egui::Shape::line(points, Stroke::new(stroke_w, color)));
        painter.arrow(tip - arrow, arrow, Stroke::new(stroke_w, color));
    }
    let mut clicked = None;
    for (node, rect) in graph.nodes.iter().zip(nodes) {
        let block = analysis.decode_index_range(node.instructions.clone());
        let block = block.as_ref();
        let active_row = block.iter().position(|line| {
            zeus.address >= line.address && zeus.address - line.address < u64::from(line.size)
        });
        if scroll_to_selection && let Some(row) = active_row {
            let y = rect.top() + header_height + row as f32 * line_height;
            ui.scroll_to_rect(
                Rect::from_min_size(pos2(rect.left(), y), vec2(node_width, line_height)),
                None,
            );
        }
        if !rect.intersects(ui.clip_rect()) {
            continue;
        }
        let active = active_row.is_some();
        let trace_hits = if zeus.workstation.overlay_trace_on_cfg {
            zeus.workstation
                .trace_overlay
                .as_ref()
                .and_then(|ov| ov.instruction_hits.get(&node.address).copied())
        } else {
            None
        };
        let border_color = if active {
            palette().accent
        } else if trace_hits.is_some() {
            palette().teal
        } else {
            palette().rule
        };
        painter.rect_filled(rect, CornerRadius::same(6), palette().card);
        painter.rect_stroke(
            rect,
            6,
            Stroke::new(
                if trace_hits.is_some() {
                    1.8_f32
                } else {
                    1.0_f32
                },
                border_color,
            ),
            StrokeKind::Inside,
        );
        let inside = painter.with_clip_rect(rect.shrink(1.0).intersect(ui.clip_rect()));
        inside.text(
            rect.min + vec2(10.0 * zoom, 6.0 * zoom),
            Align2::LEFT_TOP,
            address_text(node.address),
            code_font(font_size),
            if active {
                palette().accent
            } else if trace_hits.is_some() {
                palette().teal
            } else {
                palette().soft
            },
        );
        if let Some(hits) = trace_hits {
            inside.text(
                pos2(rect.right() - 8.0 * zoom, rect.top() + 6.0 * zoom),
                Align2::RIGHT_TOP,
                format!("[hits: {hits}]"),
                code_font(font_size * 0.9),
                palette().teal,
            );
        }
        inside.hline(
            (rect.left() + 1.0)..=(rect.right() - 1.0),
            rect.top() + header_height - 2.0,
            Stroke::new(1.0_f32, palette().rule),
        );
        let header = Rect::from_min_size(rect.min, vec2(node_width, header_height));
        if ui
            .interact(
                header,
                ui.id().with(("block", node.address)),
                Sense::click(),
            )
            .clicked()
        {
            clicked = Some((node.address, false));
        }
        for (index, instruction) in block.iter().enumerate() {
            let row = Rect::from_min_size(
                rect.min + vec2(0.0, header_height + line_height * index as f32),
                vec2(node_width, line_height),
            );
            if !row.intersects(ui.clip_rect()) {
                continue;
            }
            let response = ui.interact(
                row,
                ui.id().with(("graph-row", instruction.address)),
                Sense::click(),
            );
            paint_table_row(&inside, row, &response, active_row == Some(index));
            inside.text(
                row.left_center() + vec2(10.0 * zoom, 0.0),
                Align2::LEFT_CENTER,
                &instruction.mnemonic,
                code_font(font_size),
                match instruction.flow {
                    Flow::Call => palette().warm,
                    Flow::Conditional | Flow::Jump | Flow::Return => palette().blue,
                    Flow::Linear => palette().accent,
                },
            );
            let operands = format_cfg_operands(zeus, analysis, instruction);
            let target = zeus.operand_target(instruction.address);
            let max_op_width = (node_width - operand_x - 10.0 * zoom).max(40.0 * zoom);
            let display_operands =
                fit_text_to_width(&inside, &operands, &font, palette().fg, max_op_width);
            inside.text(
                row.left_center() + vec2(operand_x, 0.0),
                Align2::LEFT_CENTER,
                &display_operands,
                font.clone(),
                palette().fg,
            );
            if response.double_clicked() && target.is_some() {
                clicked = Some((instruction.address, true));
            } else if response.clicked() {
                clicked = Some((instruction.address, false));
            }
            if target.is_some() {
                response.on_hover_text(format!(
                    "{operands}\nDouble-click or press Enter to follow the operand"
                ));
            }
        }
    }
    clicked
}

fn parse_hex_patch_bytes(input: &str) -> Result<Vec<u8>, String> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err("Enter hex bytes (for example: 90 90 or C0035FD6).".into());
    }
    let cleaned: String = trimmed
        .split_whitespace()
        .flat_map(|tok| {
            tok.strip_prefix("0x")
                .or_else(|| tok.strip_prefix("0X"))
                .unwrap_or(tok)
                .chars()
        })
        .filter(|ch| !ch.is_whitespace() && *ch != '_' && *ch != ',')
        .collect();
    if cleaned.is_empty() || !cleaned.len().is_multiple_of(2) {
        return Err("Hex bytes must contain pairs of hex digits.".into());
    }
    let mut out = Vec::with_capacity(cleaned.len() / 2);
    for i in (0..cleaned.len()).step_by(2) {
        let byte = u8::from_str_radix(&cleaned[i..i + 2], 16)
            .map_err(|_| format!("Invalid hex byte `{}`.", &cleaned[i..i + 2]))?;
        out.push(byte);
    }
    Ok(out)
}

fn empty_work_area(ui: &mut Ui, title: &str, description: &str) {
    Frame::NONE.inner_margin(Margin::same(18)).show(ui, |ui| {
        ui.label(RichText::new(title).strong().size(16.0));
        small(ui, description);
    });
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cfg_node_width_expands_for_long_targets_and_clamps() {
        assert!((clamp_cfg_node_width(240.0, 1.0) - 305.0).abs() < 0.01);
        assert!((clamp_cfg_node_width(390.0, 1.0) - 390.0).abs() < 0.01);
        assert!((clamp_cfg_node_width(800.0, 1.0) - 560.0).abs() < 0.01);
        assert!((clamp_cfg_node_width(480.0, 1.5) - 480.0).abs() < 0.01);
        assert!((clamp_cfg_node_width(1200.0, 1.5) - 840.0).abs() < 0.01);
    }
}
