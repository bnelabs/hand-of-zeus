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
    pub danger: Color32,
    pub success: Color32,
    pub warning: Color32,
    pub highlight: Color32,
    pub wireframe: Color32,
    pub ghost_stroke: Color32,
    pub byte_zero: Color32,
    pub byte_ff: Color32,
}

pub const LIGHT: Palette = Palette {
    bar: Color32::WHITE,
    header: Color32::from_rgb(242, 244, 248),
    nav: Color32::from_rgb(238, 241, 245),
    canvas: Color32::from_rgb(246, 248, 250),
    card: Color32::WHITE,
    selected: Color32::from_rgb(214, 231, 252),
    hover: Color32::from_rgb(230, 235, 242),
    rule: Color32::from_rgb(208, 215, 222),
    faint: Color32::from_rgb(240, 243, 247),
    fg: Color32::from_rgb(27, 31, 36),
    soft: Color32::from_rgb(66, 74, 83),
    muted: Color32::from_rgb(101, 109, 118),
    accent: Color32::from_rgb(9, 105, 218),
    blue: Color32::from_rgb(5, 80, 174),
    teal: Color32::from_rgb(17, 118, 92),
    warm: Color32::from_rgb(179, 89, 0),
    danger: Color32::from_rgb(207, 34, 46),
    success: Color32::from_rgb(26, 127, 55),
    warning: Color32::from_rgb(154, 103, 0),
    highlight: Color32::from_rgb(191, 135, 0),
    wireframe: Color32::from_rgba_premultiplied(19, 24, 31, 110),
    ghost_stroke: Color32::from_rgba_premultiplied(5, 54, 111, 130),
    byte_zero: Color32::from_rgb(36, 41, 47),
    byte_ff: Color32::from_rgb(220, 226, 234),
};

pub const DARK: Palette = Palette {
    bar: Color32::from_rgb(25, 28, 33),
    header: Color32::from_rgb(28, 31, 37),
    nav: Color32::from_rgb(22, 24, 28),
    canvas: Color32::from_rgb(18, 20, 23),
    card: Color32::from_rgb(31, 35, 42),
    selected: Color32::from_rgb(33, 52, 78),
    hover: Color32::from_rgb(40, 46, 56),
    rule: Color32::from_rgb(48, 54, 65),
    faint: Color32::from_rgb(25, 28, 34),
    fg: Color32::from_rgb(230, 234, 240),
    soft: Color32::from_rgb(176, 184, 196),
    muted: Color32::from_rgb(122, 132, 146),
    accent: Color32::from_rgb(88, 166, 255),
    blue: Color32::from_rgb(121, 192, 255),
    teal: Color32::from_rgb(63, 185, 148),
    warm: Color32::from_rgb(227, 160, 82),
    danger: Color32::from_rgb(248, 81, 73),
    success: Color32::from_rgb(63, 185, 80),
    warning: Color32::from_rgb(210, 153, 34),
    highlight: Color32::from_rgb(255, 220, 80),
    wireframe: Color32::from_rgba_premultiplied(86, 88, 91, 95),
    ghost_stroke: Color32::from_rgba_premultiplied(52, 95, 110, 110),
    byte_zero: Color32::from_rgb(20, 22, 26),
    byte_ff: Color32::from_rgb(235, 235, 242),
};

#[cfg(not(test))]
static DARK_MODE: AtomicBool = AtomicBool::new(true);

#[cfg(test)]
thread_local! {
    static DARK_MODE: std::cell::Cell<bool> = const { std::cell::Cell::new(true) };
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
    configure_theme(ctx, true);
}

fn build_style(pal: &Palette, dark: bool) -> egui::Style {
    let mut style = egui::Style::default();
    style
        .text_styles
        .insert(TextStyle::Body, FontId::proportional(13.0));
    style
        .text_styles
        .insert(TextStyle::Button, FontId::proportional(13.0));
    style
        .text_styles
        .insert(TextStyle::Heading, FontId::proportional(20.0));
    style
        .text_styles
        .insert(TextStyle::Monospace, code_font(12.5));
    style.spacing.item_spacing = Vec2::new(8.0, 6.0);
    style.spacing.button_padding = Vec2::new(10.0, 5.0);
    style.spacing.interact_size.y = 24.0;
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
    style.visuals.window_corner_radius = CornerRadius::same(8);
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
        widget.corner_radius = CornerRadius::same(6);
        widget.expansion = 0.0;
    }
    style
}

pub fn configure_theme(ctx: &egui::Context, dark: bool) {
    #[cfg(not(test))]
    DARK_MODE.store(dark, Ordering::Relaxed);
    #[cfg(test)]
    DARK_MODE.with(|flag| flag.set(dark));
    ctx.set_style_of(egui::Theme::Dark, build_style(&DARK, true));
    ctx.set_style_of(egui::Theme::Light, build_style(&LIGHT, false));
    ctx.set_theme(if dark {
        egui::ThemePreference::Dark
    } else {
        egui::ThemePreference::Light
    });
}

pub fn surface(fill: Color32) -> egui::Frame {
    egui::Frame::NONE
        .fill(fill)
        .inner_margin(Margin::symmetric(12, 8))
        .stroke(Stroke::new(1.0_f32, palette().rule))
}

pub fn card_frame(fill: Color32, padding: i8) -> egui::Frame {
    egui::Frame::NONE
        .fill(fill)
        .stroke(Stroke::new(1.0_f32, palette().rule))
        .corner_radius(8)
        .inner_margin(Margin::same(padding))
}

pub fn primary(ui: &mut Ui, title: &str) -> Response {
    let accent = if is_dark() {
        Color32::from_rgb(37, 99, 235)
    } else {
        Color32::from_rgb(9, 105, 218)
    };
    let hovered = if is_dark() {
        Color32::from_rgb(59, 130, 246)
    } else {
        Color32::from_rgb(5, 80, 174)
    };
    let active = if is_dark() {
        Color32::from_rgb(29, 78, 216)
    } else {
        Color32::from_rgb(3, 61, 139)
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
                .min_size(Vec2::new(0.0, 25.0)),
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
            .min_size(Vec2::new(0.0, 24.0)),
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dark_and_light_semantic_tokens_are_distinct_and_visible() {
        for pal in [&DARK, &LIGHT] {
            assert!(pal.wireframe.a() > 0);
            assert!(pal.ghost_stroke.a() > 0);
            assert_ne!(pal.byte_ff, pal.card);
            assert_ne!(pal.byte_zero, pal.byte_ff);
            assert_ne!(pal.danger, pal.success);
            assert_ne!(pal.danger, pal.warning);
        }
    }
}
