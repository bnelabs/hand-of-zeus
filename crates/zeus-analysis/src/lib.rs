pub mod analysis;
mod arm_vtables;
pub mod bindiff;
mod demand;
pub mod document;
pub mod dsc_index;
pub mod dsc_loader;
pub mod ecu;
pub mod ecu_workspace;
pub mod flirt;
pub mod index;
pub mod objc_blocks;
pub mod signatures;
pub mod symbol_resolver;
mod thumb_tail;
pub mod warp;
pub mod workspace;
pub mod yara;

pub use analysis::{
    Analysis, EdgeKind, Function, Graph, Reference, ReferenceKind, StructOverlay, TextString,
};
pub use bindiff::{BinaryDiff, DiffInstruction, FunctionDiff, MatchStatus, diff_analyses};
pub use document::{DEMO, Document, FirmwareDocument, Selection, file_title, is_project};
pub use flirt::{
    FlirtMatch, FlirtPattern, builtin_flirt_patterns, flirt_crc16, match_flirt_patterns,
    parse_pat_file,
};
pub use signatures::{BinaryFingerprint, SignatureHit, SignatureRule};
pub use workspace::{MountedImage, Workspace};
pub use yara::{YaraHit, YaraOccurrence};
