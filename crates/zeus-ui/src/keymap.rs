//! Customizable keymap presets.

use eframe::egui::Key;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeymapPreset {
    #[default]
    Default,
    AltLabel,
}

impl KeymapPreset {
    pub const ALL: [Self; 2] = [Self::Default, Self::AltLabel];

    pub fn label(self) -> &'static str {
        match self {
            Self::Default => "Hand of Zeus (Default)",
            Self::AltLabel => "Alternate (L to rename)",
        }
    }

    pub fn rename_key(self) -> Key {
        match self {
            Self::AltLabel => Key::L,
            Self::Default => Key::N,
        }
    }

    pub fn comment_key(self) -> Key {
        Key::Semicolon
    }

    pub fn jump_key(self) -> Key {
        Key::G
    }

    pub fn xref_key(self) -> Key {
        Key::X
    }
}
