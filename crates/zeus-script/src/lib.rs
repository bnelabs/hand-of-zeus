//! Embedded scripting and plugin abstractions.
//!
//! Phase 6 embeds pure-Rust Rhai, RustPython, and sandboxed WebAssembly (`wasmi`)
//! runtimes with zero external interpreter dependencies.

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ScriptResult {
    pub stdout: String,
    pub return_value: Option<String>,
}

pub trait ScriptEngine {
    fn language(&self) -> &'static str;
    fn eval(&mut self, source: &str) -> Result<ScriptResult, String>;
}
