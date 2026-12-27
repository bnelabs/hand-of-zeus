use eframe::egui::{self, ColorImage, IconData, TextureHandle};
use std::sync::OnceLock;

const PNG: &[u8] = include_bytes!("../../../assets/hand-of-zeus.png");
const MONOGRAM_PNG: &[u8] = include_bytes!("../../../assets/hoz-monogram.png");
static WINDOW_ICON: OnceLock<IconData> = OnceLock::new();

pub(super) fn window() -> IconData {
    WINDOW_ICON
        .get_or_init(|| {
            let pixels = image::load_from_memory_with_format(PNG, image::ImageFormat::Png)
                .expect("the bundled HoZ icon is a PNG")
                .resize_exact(128, 128, image::imageops::FilterType::Lanczos3)
                .into_rgba8();
            IconData {
                width: pixels.width(),
                height: pixels.height(),
                rgba: pixels.into_raw(),
            }
        })
        .clone()
}

pub(super) fn toolbar(ctx: &egui::Context) -> TextureHandle {
    let icon = window();
    let image =
        ColorImage::from_rgba_unmultiplied([icon.width as usize, icon.height as usize], &icon.rgba);
    ctx.load_texture("hand-of-zeus", image, egui::TextureOptions::LINEAR)
}

pub(super) fn monogram(ctx: &egui::Context) -> TextureHandle {
    let pixels = image::load_from_memory_with_format(MONOGRAM_PNG, image::ImageFormat::Png)
        .expect("the bundled HoZ monogram is a PNG")
        .into_rgba8();
    let image = ColorImage::from_rgba_unmultiplied(
        [pixels.width() as usize, pixels.height() as usize],
        pixels.as_raw(),
    );
    ctx.load_texture("hoz-monogram", image, egui::TextureOptions::LINEAR)
}

#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub(super) fn set_dock_icon() {
    use objc2::{AllocAnyThread, MainThreadMarker};
    use objc2_app_kit::{NSApplication, NSImage};
    use objc2_foundation::NSData;

    let Some(main_thread) = MainThreadMarker::new() else {
        return;
    };
    let data = NSData::with_bytes(PNG);
    if let Some(icon) = NSImage::initWithData(NSImage::alloc(), &data) {
        // SAFETY: AppKit retains the image and this runs on the main UI thread (verified by MainThreadMarker).
        unsafe {
            NSApplication::sharedApplication(main_thread).setApplicationIconImage(Some(&icon))
        };
    }
}
