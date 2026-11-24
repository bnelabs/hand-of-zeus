//! Customizable keymap presets (HoZ, IDA Pro, Ghidra).

use eframe::egui::Key;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum KeymapPreset {
    #[default]
    Hoz,
    Ida,
    Ghidra,
}

impl KeymapPreset {
    pub const ALL: [Self; 3] = [Self::Hoz, Self::Ida, Self::Ghidra];

    pub fn label(self) -> &'static str {
        match self {
            Self::Hoz => "Hand of Zeus (Default)",
            Self::Ida => "IDA Pro",
            Self::Ghidra => "Ghidra",
        }
    }

    pub fn rename_key(self) -> Key {
        match self {
            Self::Ghidra => Key::L,
            Self::Hoz | Self::Ida => Key::N,
        }
    }

    pub fn comment_key(self) -> Key {
        match self {
            Self::Ida | Self::Ghidra => Key::Semicolon,
            Self::Hoz => Key::Colon,
        }
    }

    pub fn jump_key(self) -> Key {
        Key::G
    }

    pub fn xref_key(self) -> Key {
        Key::X
    }
}
