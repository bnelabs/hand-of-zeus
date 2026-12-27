//! Embedded pure-Rust scripting (Rhai) and sandboxed WebAssembly (`wasmi`) plugins.
//!
//! No external interpreter, runtime, or C library is required.

pub mod hil_engine;
pub mod ipc_plugin;
pub mod plugin_api;
pub mod registry;
pub mod rhai_engine;
pub mod wasm_host;

pub use ipc_plugin::{
    run_ipc_decryptor, run_ipc_plugin, run_ipc_plugin_with_context, run_ipc_plugin_with_env,
};
pub use plugin_api::{
    CustomLoaderImage, CustomLoaderSegment, CustomLoaderSymbol, DEFAULT_PLUGIN_FUEL,
    DEFAULT_PLUGIN_MEMORY_BYTES, DEFAULT_PLUGIN_OUTPUT_BYTES, DEFAULT_PLUGIN_TIMEOUT_MS,
    PluginCapability, PluginEvidenceItem, PluginManifest, PluginResourceLimits, PluginRole,
    PluginRunResult, PluginUiPanel, UiTreeNode, UiWidget, ZEUS_PLUGIN_ABI_VERSION,
    build_analysis_from_loader_image,
};
pub use registry::{
    InstalledPluginInfo, PLUGIN_MANIFEST_FILENAME, PluginKind, PluginPackageManifest,
    PluginRegistry, PluginVerificationReport, REGISTRY_STATE_FILENAME, TrustedKeyRing,
    default_official_signer, serialize_manifest_json, sign_plugin_dir, verify_plugin_dir,
};
pub use rhai_engine::ZeusScript;
pub use wasm_host::{
    DEFAULT_FUEL, WasmCertifyOracle, WasmOracleOutcome, WasmOracleValKind, WasmPlugin,
    WasmPluginHost, run_wasm_decryptor,
};

/// Locate the Python plugin SDK directory (`zeus_plugin_sdk.py`) across explicit overrides,
/// `ZEUS_PLUGIN_SDK_DIR`, executable-relative `sdk/python`, or workspace checkout paths.
pub fn discover_python_sdk_dir(explicit: Option<&str>) -> Option<std::path::PathBuf> {
    if let Some(p) = explicit {
        return Some(std::path::PathBuf::from(p));
    }
    if let Ok(env_dir) = std::env::var("ZEUS_PLUGIN_SDK_DIR") {
        let p = std::path::PathBuf::from(env_dir);
        if p.join("zeus_plugin_sdk.py").exists() {
            return Some(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        for cand in [
            cwd.join("sdk").join("python"),
            cwd.join("crates").join("zeus-script").join("sdk"),
        ] {
            if cand.join("zeus_plugin_sdk.py").exists() {
                return Some(cand);
            }
        }
    }
    if let Ok(exe) = std::env::current_exe() {
        for up in exe.ancestors().take(5) {
            let p = up.join("sdk").join("python");
            if p.join("zeus_plugin_sdk.py").exists() {
                return Some(p);
            }
        }
    }
    None
}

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
