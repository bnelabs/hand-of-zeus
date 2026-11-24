//! IDA-style full-binary horizontal Navigation Band showing code, functions, strings,
//! active patches, and the current cursor address.

use super::*;
use eframe::egui::{Color32, CornerRadius, Rect, Sense, Stroke, pos2, vec2};

impl Zeus {
    pub(super) fn navigation_band(&mut self, ctx: &Context, document: &Document) {
        if document.image_only() || document.analysis.layout.sections.is_empty() {
            return;
        }
        let sections = &document.analysis.layout.sections;
        let Some(min_addr) = sections.iter().map(|s| s.address).min() else {
            return;
        };
        let max_addr = sections
            .iter()
            .map(|s| s.address.saturating_add(s.size))
            .max()
            .unwrap_or(min_addr)
            .max(min_addr + 1);
        let span = (max_addr - min_addr) as f64;

        egui::TopBottomPanel::top("nav-band")
            .exact_height(20.0)
            .frame(
                egui::Frame::NONE
                    .fill(palette().nav)
                    .inner_margin(egui::Margin::symmetric(14, 3)),
            )
            .show(ctx, |ui| {
                let (rect, response) = ui
                    .allocate_exact_size(vec2(ui.available_width(), 14.0), Sense::click_and_drag());
                let painter = ui.painter_at(rect);
                painter.rect_filled(rect, CornerRadius::same(3), palette().faint);

                let addr_to_x = |addr: u64| -> f32 {
                    let t = (addr.saturating_sub(min_addr) as f64 / span).clamp(0.0, 1.0);
                    rect.left() + (t as f32) * rect.width()
                };

                // Paint mapped sections (Blue = executable, Teal = ro/data, Muted = writable)
                for sec in sections {
                    let x0 = addr_to_x(sec.address);
                    let x1 = addr_to_x(sec.address.saturating_add(sec.size)).max(x0 + 1.5);
                    let color = if sec.executable {
                        palette().blue
                    } else if sec.writable {
                        palette().warm.gamma_multiply(0.65)
                    } else {
                        palette().teal.gamma_multiply(0.7)
                    };
                    painter.rect_filled(
                        Rect::from_min_max(pos2(x0, rect.top()), pos2(x1, rect.bottom())),
                        0,
                        color,
                    );
                }

                // Highlight discovered functions in ACCENT
                for func in document.analysis.functions.iter().take(4096) {
                    let x0 = addr_to_x(func.start);
                    let x1 = addr_to_x(func.end).max(x0 + 1.5);
                    painter.rect_filled(
                        Rect::from_min_max(
                            pos2(x0, rect.top() + 2.0),
                            pos2(x1, rect.bottom() - 2.0),
                        ),
                        0,
                        palette().accent,
                    );
                }

                // Highlight active CoW patches in bright gold
                for patch in self.patches.patches().iter().filter(|p| p.enabled) {
                    if let Some(addr) = patch.address {
                        let x = addr_to_x(addr);
                        painter.rect_filled(
                            Rect::from_min_max(
                                pos2(x - 1.5, rect.top()),
                                pos2(x + 1.5, rect.bottom()),
                            ),
                            0,
                            Color32::from_rgb(245, 194, 17),
                        );
                    }
                }

                // Current cursor indicator
                let cursor_x = addr_to_x(self.address);
                painter.line_segment(
                    [
                        pos2(cursor_x, rect.top() - 1.0),
                        pos2(cursor_x, rect.bottom() + 1.0),
                    ],
                    Stroke::new(2.0_f32, Color32::from_rgb(220, 38, 38)),
                );

                // Click or drag to jump to proportional address
                if (response.clicked() || response.dragged())
                    && let Some(pointer) = response.interact_pointer_pos()
                {
                    let frac = ((pointer.x - rect.left()) / rect.width().max(1.0)).clamp(0.0, 1.0);
                    let target = min_addr.saturating_add((frac as f64 * span) as u64);
                    if let Some(sec) = document.analysis.layout.section(target) {
                        let clamped =
                            target.clamp(sec.address, sec.address + sec.size.saturating_sub(1));
                        self.jump(clamped, None);
                    }
                }
            });
    }
}
