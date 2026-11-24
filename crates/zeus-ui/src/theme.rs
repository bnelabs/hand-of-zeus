use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, Response, RichText, Stroke, TextStyle,
    Ui, Vec2,
};

pub const BAR: Color32 = Color32::WHITE;
pub const HEADER: Color32 = Color32::from_rgb(248, 247, 252);
pub const NAV: Color32 = Color32::from_rgb(241, 240, 248);
pub const CANVAS: Color32 = Color32::from_rgb(250, 250, 253);
pub const CARD: Color32 = Color32::WHITE;
pub const SELECTED: Color32 = Color32::from_rgb(233, 226, 253);
pub const HOVER: Color32 = Color32::from_rgb(239, 235, 249);
pub const RULE: Color32 = Color32::from_rgb(216, 213, 229);
pub const FAINT: Color32 = Color32::from_rgb(233, 230, 242);
pub const FG: Color32 = Color32::from_rgb(27, 28, 51);
pub const SOFT: Color32 = Color32::from_rgb(69, 68, 92);
pub const MUTED: Color32 = Color32::from_rgb(98, 95, 122);
pub const ACCENT: Color32 = Color32::from_rgb(82, 52, 181);
pub const BLUE: Color32 = Color32::from_rgb(44, 84, 157);
pub const TEAL: Color32 = Color32::from_rgb(0, 112, 96);
pub const WARM: Color32 = Color32::from_rgb(152, 71, 22);

pub fn configure(ctx: &egui::Context) {
    configure_theme(ctx, false);
}

pub fn configure_theme(ctx: &egui::Context, dark: bool) {
    let mut style = egui::Style::default();
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(13.0));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(13.0));
    style
        .text_styles
        .insert(TextStyle::Heading, FontId::proportional(22.0));
    style
        .text_styles
        .insert(TextStyle::Monospace, code_font(12.5));
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.interact_size.y = 26.0;
    style.spacing.scroll.bar_width = 8.0;
    style.spacing.scroll.floating_width = 4.0;
    if dark {
        style.visuals = egui::Visuals::dark();
        ctx.set_theme(egui::Theme::Dark);
        ctx.set_style_of(egui::Theme::Dark, style);
        return;
    }
    style.visuals = egui::Visuals::light();
    style.visuals.panel_fill = CANVAS;
    style.visuals.window_fill = CARD;
    style.visuals.window_stroke = Stroke::new(1.0_f32, RULE);
    style.visuals.window_corner_radius = CornerRadius::same(12);
    style.visuals.faint_bg_color = FAINT;
    style.visuals.extreme_bg_color = CARD;
    style.visuals.selection.bg_fill = SELECTED;
    style.visuals.selection.stroke = Stroke::new(1.0_f32, ACCENT);
    style.visuals.hyperlink_color = ACCENT;
    let widgets = &mut style.visuals.widgets;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, RULE);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, SOFT);
    for (widget, bg, edge) in [
        (&mut widgets.inactive, CARD, RULE),
        (&mut widgets.hovered, HOVER, MUTED),
        (&mut widgets.active, SELECTED, ACCENT),
        (&mut widgets.open, CARD, RULE),
    ] {
        widget.bg_fill = bg;
        widget.weak_bg_fill = bg;
        widget.bg_stroke = Stroke::new(1.0_f32, edge);
        widget.fg_stroke = Stroke::new(1.0_f32, FG);
        widget.corner_radius = CornerRadius::same(7);
        widget.expansion = 0.0;
    }
    ctx.set_theme(egui::Theme::Light);
    ctx.set_style_of(egui::Theme::Light, style);
}

pub fn surface(fill: Color32) -> egui::Frame {
    egui::Frame::NONE
        .fill(fill)
        .inner_margin(Margin::symmetric(14, 10))
        .stroke(Stroke::new(1.0_f32, RULE))
}

pub fn card_frame(fill: Color32, padding: i8) -> egui::Frame {
    egui::Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, RULE))
        .corner_radius(10)
        .inner_margin(Margin::same(padding))
}

pub fn primary(ui: &mut Ui, title: &str) -> Response {
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for (widget, fill) in [
            (&mut widgets.inactive, ACCENT),
            (&mut widgets.hovered, Color32::from_rgb(67, 42, 156)),
            (&mut widgets.active, Color32::from_rgb(56, 33, 133)),
        ] {
            widget.bg_fill = fill;
            widget.weak_bg_fill = fill;
            widget.bg_stroke = Stroke::new(1.0_f32, fill);
        }
        ui.add(
            egui::Button::new(RichText::new(title).strong().color(BAR))
                .min_size(Vec2::new(0.0, 33.0)),
        )
    })
    .inner
}

pub fn small(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text).size(12.0).color(MUTED))
}

pub fn mono(ui: &mut Ui, text: impl Into<String>, color: Color32) -> Response {
    ui.label(RichText::new(text).monospace().size(12.5).color(color))
}

pub fn tab(ui: &mut Ui, title: &str, selected: bool) -> Response {
    let text = RichText::new(title)
        .size(13.0)
        .color(if selected { ACCENT } else { SOFT });
    let response = ui.add(
        egui::Button::new(text)
            .selected(selected)
            .frame_when_inactive(selected)
            .stroke(Stroke::NONE)
            .min_size(Vec2::new(0.0, 29.0)),
    );
    if selected {
        let underline = response.rect.shrink2(Vec2::new(5.0, 0.0));
        ui.painter().hline(
            underline.x_range(),
            underline.bottom() - 1.0,
            Stroke::new(2.0_f32, ACCENT),
        );
    }
    response
}

pub fn section_label(ui: &mut Ui, text: &str) {
    ui.label(RichText::new(text).size(12.0).strong().color(MUTED));
}

pub fn code_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}
