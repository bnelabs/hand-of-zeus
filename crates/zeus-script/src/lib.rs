//! Embedded pure-Rust scripting (Rhai) and sandboxed WebAssembly (`wasmi`) plugins.
//!
//! No external interpreter, runtime, or C library is required.

pub mod rhai_engine;
pub mod wasm_host;

pub use rhai_engine::ZeusScript;
pub use wasm_host::{DEFAULT_FUEL, WasmPlugin};

#[derive(Clone, Debug, Default, Eq, PartialEq, serde::Serialize, serde::Deserialize)]
pub struct ScriptResult {
    pub stdout: String,
    pub return_value: Option<String>,
}

pub trait ScriptEngine {
    fn language(&self) -> &'static str;
    fn eval(&mut self, source: &str) -> Result<ScriptResult, String>;
}
