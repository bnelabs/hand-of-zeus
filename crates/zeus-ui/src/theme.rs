use eframe::egui::{
    self, Color32, CornerRadius, FontFamily, FontId, Margin, Response, RichText, Stroke, TextStyle,
    Ui, Vec2,
};
#[cfg(not(test))]
use std::sync::atomic::{AtomicBool, Ordering};

#[derive(Clone, Copy)]
pub struct Palette {
    pub bar: Color32,
    pub header: Color32,
    pub nav: Color32,
    pub canvas: Color32,
    pub card: Color32,
    pub selected: Color32,
    pub hover: Color32,
    pub rule: Color32,
    pub faint: Color32,
    pub fg: Color32,
    pub soft: Color32,
    pub muted: Color32,
    pub accent: Color32,
    pub blue: Color32,
    pub teal: Color32,
    pub warm: Color32,
}

pub const LIGHT: Palette = Palette {
    bar: Color32::WHITE,
    header: Color32::from_rgb(248, 247, 252),
    nav: Color32::from_rgb(241, 240, 248),
    canvas: Color32::from_rgb(250, 250, 253),
    card: Color32::WHITE,
    selected: Color32::from_rgb(233, 226, 253),
    hover: Color32::from_rgb(239, 235, 249),
    rule: Color32::from_rgb(216, 213, 229),
    faint: Color32::from_rgb(233, 230, 242),
    fg: Color32::from_rgb(27, 28, 51),
    soft: Color32::from_rgb(69, 68, 92),
    muted: Color32::from_rgb(98, 95, 122),
    accent: Color32::from_rgb(82, 52, 181),
    blue: Color32::from_rgb(44, 84, 157),
    teal: Color32::from_rgb(0, 112, 96),
    warm: Color32::from_rgb(152, 71, 22),
};

pub const DARK: Palette = Palette {
    bar: Color32::from_rgb(24, 24, 34),
    header: Color32::from_rgb(28, 29, 41),
    nav: Color32::from_rgb(21, 22, 31),
    canvas: Color32::from_rgb(17, 18, 26),
    card: Color32::from_rgb(26, 27, 38),
    selected: Color32::from_rgb(57, 45, 98),
    hover: Color32::from_rgb(40, 41, 58),
    rule: Color32::from_rgb(52, 54, 74),
    faint: Color32::from_rgb(33, 35, 49),
    fg: Color32::from_rgb(235, 236, 246),
    soft: Color32::from_rgb(184, 186, 206),
    muted: Color32::from_rgb(138, 141, 166),
    accent: Color32::from_rgb(156, 132, 242),
    blue: Color32::from_rgb(112, 165, 242),
    teal: Color32::from_rgb(66, 200, 174),
    warm: Color32::from_rgb(235, 152, 96),
};

#[cfg(not(test))]
static DARK_MODE: AtomicBool = AtomicBool::new(false);

#[cfg(test)]
thread_local! {
    static DARK_MODE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

pub fn palette() -> &'static Palette {
    if is_dark() { &DARK } else { &LIGHT }
}

pub fn is_dark() -> bool {
    #[cfg(not(test))]
    {
        DARK_MODE.load(Ordering::Relaxed)
    }
    #[cfg(test)]
    {
        DARK_MODE.with(std::cell::Cell::get)
    }
}

pub fn configure(ctx: &egui::Context) {
    configure_theme(ctx, false);
}

pub fn configure_theme(ctx: &egui::Context, dark: bool) {
    #[cfg(not(test))]
    DARK_MODE.store(dark, Ordering::Relaxed);
    #[cfg(test)]
    DARK_MODE.with(|flag| flag.set(dark));
    let pal = palette();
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

    style.visuals = if dark {
        egui::Visuals::dark()
    } else {
        egui::Visuals::light()
    };
    style.visuals.panel_fill = pal.canvas;
    style.visuals.window_fill = pal.card;
    style.visuals.window_stroke = Stroke::new(1.0_f32, pal.rule);
    style.visuals.window_corner_radius = CornerRadius::same(12);
    style.visuals.faint_bg_color = pal.faint;
    style.visuals.extreme_bg_color = pal.card;
    style.visuals.selection.bg_fill = pal.selected;
    style.visuals.selection.stroke = Stroke::new(1.0_f32, pal.accent);
    style.visuals.hyperlink_color = pal.accent;
    let widgets = &mut style.visuals.widgets;
    widgets.noninteractive.bg_stroke = Stroke::new(1.0_f32, pal.rule);
    widgets.noninteractive.fg_stroke = Stroke::new(1.0_f32, pal.soft);
    for (widget, bg, edge) in [
        (&mut widgets.inactive, pal.card, pal.rule),
        (&mut widgets.hovered, pal.hover, pal.muted),
        (&mut widgets.active, pal.selected, pal.accent),
        (&mut widgets.open, pal.card, pal.rule),
    ] {
        widget.bg_fill = bg;
        widget.weak_bg_fill = bg;
        widget.bg_stroke = Stroke::new(1.0_f32, edge);
        widget.fg_stroke = Stroke::new(1.0_f32, pal.fg);
        widget.corner_radius = CornerRadius::same(7);
        widget.expansion = 0.0;
    }
    if dark {
        ctx.set_theme(egui::Theme::Dark);
        ctx.set_style_of(egui::Theme::Dark, style);
    } else {
        ctx.set_theme(egui::Theme::Light);
        ctx.set_style_of(egui::Theme::Light, style);
    }
}

pub fn surface(fill: Color32) -> egui::Frame {
    egui::Frame::NONE
        .fill(fill)
        .inner_margin(Margin::symmetric(14, 10))
        .stroke(Stroke::new(1.0_f32, palette().rule))
}

pub fn card_frame(fill: Color32, padding: i8) -> egui::Frame {
    egui::Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, palette().rule))
        .corner_radius(10)
        .inner_margin(Margin::same(padding))
}

pub fn primary(ui: &mut Ui, title: &str) -> Response {
    let pal = palette();
    let accent = if is_dark() {
        Color32::from_rgb(104, 72, 204)
    } else {
        pal.accent
    };
    let hovered = if is_dark() {
        Color32::from_rgb(120, 88, 224)
    } else {
        Color32::from_rgb(67, 42, 156)
    };
    let active = if is_dark() {
        Color32::from_rgb(88, 58, 184)
    } else {
        Color32::from_rgb(56, 33, 133)
    };
    ui.scope(|ui| {
        let widgets = &mut ui.visuals_mut().widgets;
        for (widget, fill) in [
            (&mut widgets.inactive, accent),
            (&mut widgets.hovered, hovered),
            (&mut widgets.active, active),
        ] {
            widget.bg_fill = fill;
            widget.weak_bg_fill = fill;
            widget.bg_stroke = Stroke::new(1.0_f32, fill);
        }
        ui.add(
            egui::Button::new(RichText::new(title).strong().color(Color32::WHITE))
                .min_size(Vec2::new(0.0, 33.0)),
        )
    })
    .inner
}

pub fn small(ui: &mut Ui, text: impl Into<String>) -> Response {
    ui.label(RichText::new(text).size(12.0).color(palette().muted))
}

pub fn mono(ui: &mut Ui, text: impl Into<String>, color: Color32) -> Response {
    ui.label(RichText::new(text).monospace().size(12.5).color(color))
}

pub fn tab(ui: &mut Ui, title: &str, selected: bool) -> Response {
    let pal = palette();
    let text = RichText::new(title)
        .size(13.0)
        .color(if selected { pal.accent } else { pal.soft });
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
            Stroke::new(2.0_f32, pal.accent),
        );
    }
    response
}

pub fn section_label(ui: &mut Ui, text: &str) {
    ui.label(
        RichText::new(text)
            .size(12.0)
            .strong()
            .color(palette().muted),
    );
}

pub fn code_font(size: f32) -> FontId {
    FontId::new(size, FontFamily::Monospace)
}
