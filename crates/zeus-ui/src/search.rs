use super::*;
use crate::dialogs::choose_row;
use eframe::egui::{
    Align2, Button, FontId, Modal, RichText, ScrollArea, Stroke, TextEdit, pos2, vec2,
};

#[derive(Clone, Copy, Default, PartialEq, Eq)]
enum Scope {
    #[default]
    All,
    Commands,
    File,
}

#[derive(Clone, Copy)]
enum Action {
    OpenFile,
    OpenProject,
    OpenFirmware,
    OpenRaw,
    SaveProject,
    Compare,
    Sample(bool),
    Jump,
    References,
    CallPaths,
    EditNote,
    Bookmark,
    Assistant,
    View(View),
    Address(u64, Option<View>),
    Offset(usize),
}

struct Match {
    title: String,
    detail: String,
    kind: &'static str,
    action: Action,
}

#[derive(Default)]
pub(super) struct WorkspaceSearch {
    query: String,
    scope: Scope,
    matches: Vec<Match>,
    selected: usize,
    focused: bool,
}

impl Zeus {
    pub(super) fn open_search(&mut self) {
        self.search = Some(WorkspaceSearch::default());
    }

    pub(super) fn search_window(&mut self, ctx: &Context) {
        let Some(mut search) = self.search.take() else {
            return;
        };
        let up = shortcut(ctx, Modifiers::NONE, Key::ArrowUp);
        let down = shortcut(ctx, Modifiers::NONE, Key::ArrowDown);
        let enter = shortcut(ctx, Modifiers::NONE, Key::Enter);
        let id = Id::new("workspace-search");
        let modal = Modal::new(id)
            .area(Modal::default_area(id).anchor(Align2::CENTER_TOP, vec2(0.0, 79.0)))
            .frame(card_frame(palette().card, 16))
            .show(ctx, |ui| {
                ui.set_width(590.0);
                ui.label(
                    RichText::new("Search workspace")
                        .size(20.0)
                        .strong()
                        .color(palette().fg),
                );
                let input = ui.add(
                    TextEdit::singleline(&mut search.query)
                        .hint_text("Names, strings, notes, addresses, or commands")
                        .char_limit(300)
                        .min_size(vec2(0.0, 33.0))
                        .desired_width(f32::INFINITY),
                );
                let mut refresh = input.changed() || !search.focused;
                if !search.focused {
                    input.request_focus();
                    search.focused = true;
                }
                ui.horizontal(|ui| {
                    for (scope, label) in [
                        (Scope::All, "All"),
                        (Scope::File, "Locations"),
                        (Scope::Commands, "Commands"),
                    ] {
                        if tab(ui, label, search.scope == scope).clicked() && search.scope != scope
                        {
                            search.scope = scope;
                            refresh = true;
                            input.request_focus();
                        }
                    }
                });
                ui.separator();
                if refresh {
                    search.matches = self.search_matches(&search.query, search.scope);
                    search.selected = 0;
                }
                choose_row(&mut search.selected, search.matches.len(), up, down);
                let mut chosen = enter
                    .then(|| search.matches.get(search.selected).map(|item| item.action))
                    .flatten();
                if search.matches.is_empty() {
                    ui.add_space(8.0);
                    small(
                        ui,
                        if search.query.trim().is_empty() {
                            "Enter a name, text, address, or a file offset such as offset 0x40."
                        } else {
                            "No matches in this scope."
                        },
                    );
                    ui.add_space(8.0);
                } else {
                    let height = (ctx.content_rect().height() - 280.0).clamp(165.0, 380.0);
                    ScrollArea::vertical()
                        .max_height(height)
                        .auto_shrink([false, true])
                        .show(ui, |ui| {
                            ui.spacing_mut().item_spacing.y = 2.0;
                            for (index, item) in search.matches.iter().enumerate() {
                                let selected = search.selected == index;
                                let row = result_row(ui, item, selected);
                                if selected && (up || down || refresh) {
                                    row.scroll_to_me(None);
                                }
                                if row.clicked() {
                                    chosen = Some(item.action);
                                }
                            }
                        });
                }
                ui.separator();
                small(ui, "↑ ↓  Move      Enter  Open      Esc  Close");
                chosen
            });
        if let Some(action) = modal.inner {
            self.activate_result(ctx, action);
        } else if !modal.should_close() {
            self.search = Some(search);
        }
    }

    fn search_matches(&self, query: &str, scope: Scope) -> Vec<Match> {
        let query = query.trim().to_ascii_lowercase();
        let mut results = Vec::new();
        if scope != Scope::Commands && !query.is_empty() {
            self.content_matches(&query, &mut results);
        }
        if scope != Scope::File {
            let limit = if scope == Scope::All && query.is_empty() {
                6
            } else {
                usize::MAX
            };
            results.extend(self.command_matches(&query).into_iter().take(limit));
        }
        results
    }

    fn content_matches(&self, query: &str, results: &mut Vec<Match>) {
        const PER_KIND: usize = 6;
        let analysis = &self.document.analysis;
        if let Some(text) = query.strip_prefix("offset ") {
            if let Some(offset) = hexadecimal(text.trim())
                .and_then(|value| usize::try_from(value).ok())
                .filter(|&offset| offset < analysis.bytes.len())
            {
                results.push(Match {
                    title: format!("Open file offset 0x{offset:X}"),
                    detail: "View the original file bytes".into(),
                    kind: "Offset",
                    action: Action::Offset(offset),
                });
            }
        } else if let Some(address) = hexadecimal(query)
            && analysis.layout.section(address).is_some()
        {
            results.push(location_match(
                &if self.document.image_only() {
                    format!("File offset 0x{address:X}")
                } else {
                    address_text(address)
                },
                "",
                if self.document.image_only() {
                    "Offset"
                } else {
                    "Address"
                },
                address,
                None,
            ));
        }
        results.extend(
            analysis
                .functions
                .iter()
                .filter_map(|function| {
                    let label = self
                        .name_at(analysis, function.start)
                        .unwrap_or(&function.name);
                    (label.to_ascii_lowercase().contains(query)
                        || function.name.to_ascii_lowercase().contains(query))
                    .then(|| {
                        location_match(label, function.source, "Function", function.start, None)
                    })
                })
                .take(PER_KIND),
        );
        results.extend(
            analysis
                .named_addresses()
                .filter_map(|(address, original)| {
                    let label = self.name_at(analysis, address).unwrap_or(original);
                    ((label.to_ascii_lowercase().contains(query)
                        || original.to_ascii_lowercase().contains(query))
                        && analysis.layout.section(address).is_some()
                        && analysis
                            .function(address)
                            .is_none_or(|function| function.start != address))
                    .then(|| location_match(label, "", "Symbol", address, None))
                })
                .take(PER_KIND),
        );
        results.extend(
            self.annotations
                .iter()
                .filter_map(|(&address, annotation)| {
                    let name =
                        self.name_at(analysis, address)
                            .unwrap_or(if annotation.bookmarked {
                                "Bookmarked location"
                            } else {
                                "Location note"
                            });
                    let matches = name.to_ascii_lowercase().contains(query)
                        || annotation.note.to_ascii_lowercase().contains(query);
                    (!annotation.is_empty()
                        && matches
                        && analysis.layout.section(address).is_some())
                    .then(|| location_match(name, &annotation.note, "Note", address, None))
                })
                .take(PER_KIND),
        );
        results.extend(
            analysis
                .strings
                .iter()
                .filter(|string| string.text.to_ascii_lowercase().contains(query))
                .take(PER_KIND)
                .map(|string| {
                    location_match(
                        &string.text,
                        string.encoding,
                        "String",
                        string.address,
                        Some(View::Hex),
                    )
                }),
        );
    }

    fn command_matches(&self, query: &str) -> Vec<Match> {
        let code = !self.document.image_only();
        let idle = self.pending.is_none();
        let located = self.selected_address().is_some();
        let targets = [
            ("Open file", "Ctrl/⌘+O", Action::OpenFile, idle),
            (
                if code {
                    "Jump to address or name"
                } else {
                    "Go to file offset"
                },
                "G",
                Action::Jump,
                true,
            ),
            ("Save project", "Ctrl/⌘+S", Action::SaveProject, idle),
            ("Open a saved project", "", Action::OpenProject, idle),
            (
                "Inspect a firmware image",
                "Ctrl/⌘+Shift+O",
                Action::OpenFirmware,
                idle,
            ),
            ("AI access settings", "", Action::Assistant, idle),
            ("Compare files", "", Action::Compare, idle),
            ("Open raw machine code", "", Action::OpenRaw, idle),
            (
                "Browse cross-references",
                "X",
                Action::References,
                code && located,
            ),
            (
                "Find direct call paths",
                "Shift+F9",
                Action::CallPaths,
                code,
            ),
            (
                "Edit a location note",
                ":",
                Action::EditNote,
                idle && located,
            ),
            (
                "Toggle bookmark",
                "Alt+M",
                Action::Bookmark,
                idle && located,
            ),
            ("Try the executable sample", "", Action::Sample(false), idle),
            ("Try the firmware sample", "", Action::Sample(true), idle),
        ];
        let mut commands: Vec<_> = targets
            .into_iter()
            .filter(|(title, _, _, enabled)| *enabled && title.to_ascii_lowercase().contains(query))
            .map(|(title, keys, action, _)| command(title.to_owned(), keys, action))
            .collect();
        commands.extend(
            View::TABS
                .into_iter()
                .filter(|view| view.available(&self.document))
                .filter_map(|view| {
                    let title = format!("Show {}", view.label());
                    title.to_ascii_lowercase().contains(query).then(|| {
                        let keys = match view {
                            View::Pseudocode => "F5",
                            View::Names => "Shift+F4",
                            View::File => "Shift+F7",
                            View::Strings => "Shift+F12",
                            _ => "",
                        };
                        command(title, keys, Action::View(view))
                    })
                }),
        );
        commands
    }

    fn activate_result(&mut self, ctx: &Context, action: Action) {
        match action {
            Action::OpenFile => self.choose_binary(ctx, false),
            Action::OpenProject => self.choose_project(ctx),
            Action::OpenFirmware => self.choose_firmware(ctx),
            Action::OpenRaw => self.choose_binary(ctx, true),
            Action::SaveProject => {
                self.save_project(false);
            }
            Action::Compare => self.choose_comparison(ctx),
            Action::Sample(firmware) => self.open_sample(ctx, firmware),
            Action::Jump => self.open_jump(),
            Action::CallPaths => self.open_call_paths(),
            Action::Assistant => {
                self.assistant_setup.get_or_insert_with(Default::default);
            }
            Action::View(view) => self.open_view(ctx, view),
            Action::Address(address, view) => self.jump(address, view),
            Action::Offset(offset) => self.view_file_offset(offset),
            Action::References | Action::EditNote | Action::Bookmark => {
                if let Some(address) = self.selected_address() {
                    match action {
                        Action::References => self.open_references(address),
                        Action::EditNote => self.open_annotation(address, AnnotationField::Comment),
                        Action::Bookmark => self.toggle_bookmark(address),
                        _ => unreachable!("location command"),
                    }
                }
            }
        }
    }
}

fn hexadecimal(value: &str) -> Option<u64> {
    u64::from_str_radix(value.strip_prefix("0x").unwrap_or(value), 16).ok()
}

fn command(title: String, keys: &str, action: Action) -> Match {
    Match {
        title,
        detail: keys.into(),
        kind: "Command",
        action,
    }
}

fn location_match(
    title: &str,
    detail: &str,
    kind: &'static str,
    address: u64,
    view: Option<View>,
) -> Match {
    let detail = if detail.is_empty() {
        address_text(address)
    } else {
        format!("{}  ·  {}", address_text(address), preview(detail))
    };
    Match {
        title: preview(title),
        detail,
        kind,
        action: Action::Address(address, view),
    }
}

fn preview(value: &str) -> String {
    value
        .chars()
        .take(170)
        .map(|ch| if ch.is_control() { ' ' } else { ch })
        .collect()
}

fn result_row(ui: &mut Ui, item: &Match, selected: bool) -> egui::Response {
    let response = ui.add(
        Button::new("")
            .min_size(vec2(ui.available_width(), 43.0))
            .selected(selected)
            .frame_when_inactive(selected)
            .stroke(Stroke::NONE),
    );
    response.widget_info(|| {
        egui::WidgetInfo::selected(
            egui::WidgetType::SelectableLabel,
            true,
            selected,
            format!("{} · {} · {}", item.title, item.kind, item.detail),
        )
    });
    let rect = response.rect;
    let clip = egui::Rect::from_min_max(rect.min, pos2(rect.right() - 83.0, rect.bottom()));
    let painter = ui.painter_at(rect);
    let text = painter.with_clip_rect(clip);
    let left = rect.left() + 10.0;
    text.text(
        pos2(
            left,
            if item.detail.is_empty() {
                rect.center().y
            } else {
                rect.top() + 13.0
            },
        ),
        Align2::LEFT_CENTER,
        &item.title,
        FontId::proportional(14.0),
        if selected {
            palette().accent
        } else {
            palette().fg
        },
    );
    if !item.detail.is_empty() {
        text.text(
            pos2(left, rect.bottom() - 11.0),
            Align2::LEFT_CENTER,
            &item.detail,
            code_font(10.5),
            palette().muted,
        );
    }
    painter.text(
        pos2(rect.right() - 10.0, rect.center().y),
        Align2::RIGHT_CENTER,
        item.kind,
        FontId::proportional(11.0),
        if selected {
            palette().accent
        } else {
            palette().muted
        },
    );
    response.on_hover_text(format!("{}\n{}", item.title, item.detail))
}
