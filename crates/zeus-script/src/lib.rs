//! Embedded pure-Rust scripting (Rhai) and sandboxed WebAssembly (`wasmi`) plugins.
//!
//! No external interpreter, runtime, or C library is required.

pub mod rhai_engine;
pub mod wasm_host;

pub use rhai_engine::ZeusScript;
pub use wasm_host::{DEFAULT_FUEL, WasmPlugin};

#[derive(Clone, Debug, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum ScriptMutation {
    Rename {
        address: u64,
        name: String,
    },
    SetComment {
        address: u64,
        note: String,
    },
    SetBookmark {
        address: u64,
        bookmarked: bool,
    },
    PatchBytes {
        file_offset: usize,
        address: Option<u64>,
        bytes: Vec<u8>,
        description: String,
    },
    PatchAsm {
        address: u64,
        asm: String,
    },
    DefineTypes {
        c_header: String,
    },
    CreateFunction {
        address: u64,
        name: Option<String>,
    },
}

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ScriptResult {
    pub stdout: String,
    pub return_value: Option<String>,
    #[serde(default)]
    pub mutations: Vec<ScriptMutation>,
}

pub trait ScriptEngine {
    fn language(&self) -> &'static str;
    fn eval(&mut self, source: &str) -> Result<ScriptResult, String>;
}
