pub mod aaos;
pub mod analysis;
mod arm_vtables;
mod automotive_table;
pub mod bindiff;
mod compact;
mod cortex_m;
mod demand;
pub mod document;
pub mod dsc_index;
pub mod dsc_loader;
pub mod ecu;
pub mod ecu_workspace;
mod embedded_vectors;
pub mod flirt;
mod hexagon_calls;
pub mod index;
mod iot_calls;
pub mod iot_correlate;
pub mod iot_dataflow;
pub mod iot_rootfs;
pub mod mitigations;
pub mod objc_blocks;
mod ppc_calls;
mod ppc_tail;
pub mod qnx;
mod rh850_calls;
mod rh850_table;
pub mod rtos;
pub mod sdv;
pub mod signatures;
pub mod symbol_resolver;
pub mod tee_audit;
pub mod telecom_audit;
mod thumb_data;
mod thumb_table;
mod thumb_tail;
pub mod tricore_calls;
pub mod vehicle_graph;
pub mod warp;
pub mod warp_format;
pub mod workspace;
pub mod yara;

pub use zeus_firmware::automotive as automotive_bus;

pub use analysis::{
    Analysis, EdgeKind, Function, Graph, Reference, ReferenceKind, SharedAnalysis, StructOverlay,
    TextString,
};
pub use bindiff::{
    BinaryDiff, DiffInstruction, FunctionDiff, MatchStatus, diff_analyses, myers_diff_lines,
};
pub use document::{DEMO, Document, FirmwareDocument, Selection, file_title, is_project};
pub use flirt::{
    FlirtMatch, FlirtPattern, FlirtSigFile, FlirtSigHeader, FlirtTrie, builtin_flirt_patterns,
    encode_sig_file, extract_flirt_patterns_from_analysis, flirt_crc16, match_flirt_patterns,
    parse_pat_file, parse_sig_file,
};
pub use signatures::{BinaryFingerprint, SignatureHit, SignatureRule};
pub use workspace::{MountedImage, Workspace};
pub use yara::{YaraHit, YaraOccurrence};
