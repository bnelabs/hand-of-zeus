#![forbid(unsafe_code)]
//! Signed plugin registry (`zeus-plugin.toml`, SHA-256 + ECDSA P-256 verification,
//! enable/disable persistence, and capability-gated execution).

use crate::{
    PluginCapability, PluginManifest, PluginResourceLimits, PluginRole, PluginRunResult,
    ScriptMutation, WasmPluginHost, ZeusScript, ipc_plugin::run_ipc_plugin_with_context,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Component, Path, PathBuf},
    sync::Arc,
};
use zeus_analysis::document::Document;
use zeus_core::evidence_chain::{EvidenceSigner, verify_signature_hex};
use zeus_types::TypeLibrary;

pub const PLUGIN_MANIFEST_FILENAME: &str = "zeus-plugin.toml";
pub const REGISTRY_STATE_FILENAME: &str = "registry_state.json";

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginKind {
    #[default]
    Ipc,
    Wasm,
    Rhai,
}

impl PluginKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Ipc => "ipc",
            Self::Wasm => "wasm",
            Self::Rhai => "rhai",
        }
    }

    pub fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "ipc" | "python" | "jsonrpc" => Ok(Self::Ipc),
            "wasm" | "wat" => Ok(Self::Wasm),
            "rhai" => Ok(Self::Rhai),
            other => Err(format!("Unsupported plugin kind '{other}'.")),
        }
    }
}

pub fn parse_capability(raw: &str) -> Result<PluginCapability, String> {
    match raw.trim() {
        "read_memory" => Ok(PluginCapability::ReadMemory),
        "read_disasm" => Ok(PluginCapability::ReadDisasm),
        "read_ssa" => Ok(PluginCapability::ReadSsa),
        "write_annotations" => Ok(PluginCapability::WriteAnnotations),
        "write_patches" => Ok(PluginCapability::WritePatches),
        "register_loader" => Ok(PluginCapability::RegisterLoader),
        "deobfuscate_ir" => Ok(PluginCapability::DeobfuscateIr),
        "render_ui_panel" => Ok(PluginCapability::RenderUiPanel),
        other => Err(format!("Unknown plugin capability '{other}'.")),
    }
}

pub fn parse_role(raw: &str) -> Result<PluginRole, String> {
    match raw.trim().to_ascii_lowercase().as_str() {
        "loader" => Ok(PluginRole::Loader),
        "deobfuscator" => Ok(PluginRole::Deobfuscator),
        "analyzer" => Ok(PluginRole::Analyzer),
        "ui_panel" => Ok(PluginRole::UiPanel),
        "composite" => Ok(PluginRole::Composite),
        other => Err(format!("Unknown plugin role '{other}'.")),
    }
}

pub fn role_label(role: PluginRole) -> &'static str {
    match role {
        PluginRole::Loader => "loader",
        PluginRole::Deobfuscator => "deobfuscator",
        PluginRole::Analyzer => "analyzer",
        PluginRole::UiPanel => "ui_panel",
        PluginRole::Composite => "composite",
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginPackageManifest {
    pub name: String,
    pub version: String,
    pub kind: PluginKind,
    pub entry: String,
    pub role: PluginRole,
    pub capabilities: BTreeSet<PluginCapability>,
    pub limits: PluginResourceLimits,
    #[serde(default)]
    pub description: String,
    #[serde(default)]
    pub author: String,
    #[serde(default)]
    pub tags: Vec<String>,
    #[serde(default)]
    pub interpreter: Option<String>,
    #[serde(default)]
    pub interpreter_args: Vec<String>,
    #[serde(default)]
    pub sha256: String,
    #[serde(default)]
    pub package_sha256: String,
    #[serde(default)]
    pub signer_id: String,
    #[serde(default)]
    pub pubkey_hex: String,
    #[serde(default)]
    pub signature_hex: String,
}

impl Default for PluginPackageManifest {
    fn default() -> Self {
        Self {
            name: String::new(),
            version: "1.0.0".to_owned(),
            kind: PluginKind::Ipc,
            entry: "plugin.py".to_owned(),
            role: PluginRole::Analyzer,
            capabilities: BTreeSet::new(),
            limits: PluginResourceLimits::default(),
            description: String::new(),
            author: String::new(),
            tags: Vec::new(),
            interpreter: None,
            interpreter_args: Vec::new(),
            sha256: String::new(),
            package_sha256: String::new(),
            signer_id: String::new(),
            pubkey_hex: String::new(),
            signature_hex: String::new(),
        }
    }
}

impl PluginPackageManifest {
    pub fn validate(&self) -> Result<(), String> {
        validate_plugin_name(&self.name)?;
        if self.version.trim().is_empty() {
            return Err("Plugin version must not be empty.".into());
        }
        validate_relative_entry(&self.entry)?;
        if let Some(ref interp) = self.interpreter {
            validate_interpreter(interp)?;
        }
        self.to_abi_manifest().validate()
    }

    pub fn to_abi_manifest(&self) -> PluginManifest {
        PluginManifest {
            abi_version: crate::ZEUS_PLUGIN_ABI_VERSION,
            name: self.name.clone(),
            version: self.version.clone(),
            role: self.role,
            capabilities: self.capabilities.clone(),
            limits: self.limits.clone(),
        }
    }

    pub fn canonical_signing_digest(
        &self,
        entry_sha256_hex: &str,
        package_sha256_hex: &str,
    ) -> String {
        let caps: Vec<&'static str> = self.capabilities.iter().map(|c| c.label()).collect();
        let interp = self.interpreter.as_deref().unwrap_or("").trim();
        let interp_args = self.interpreter_args.join("\x1f");
        let canonical = format!(
            concat!(
                "zeus-plugin-v2\n",
                "name={}\nversion={}\nkind={}\nentry={}\nrole={}\ncapabilities={}\n",
                "interpreter={}\ninterpreter_args={}\n",
                "limits={},{},{},{},{},{},{}\n",
                "sha256={}\npackage_sha256={}\n"
            ),
            self.name.trim(),
            self.version.trim(),
            self.kind.label(),
            self.entry.trim(),
            role_label(self.role),
            caps.join(","),
            interp,
            interp_args,
            self.limits.max_fuel,
            self.limits.max_memory_bytes,
            self.limits.max_output_bytes,
            self.limits.max_log_lines,
            self.limits.max_mutations,
            self.limits.timeout_ms,
            self.limits.max_ipc_requests,
            entry_sha256_hex.trim().to_ascii_lowercase(),
            package_sha256_hex.trim().to_ascii_lowercase(),
        );
        sha256_hex(canonical.as_bytes())
    }

    pub fn render_toml(&self) -> String {
        let mut out = String::new();
        out.push_str("[plugin]\n");
        out.push_str(&format!("name = {}\n", toml_quote(&self.name)));
        out.push_str(&format!("version = {}\n", toml_quote(&self.version)));
        out.push_str(&format!("kind = {}\n", toml_quote(self.kind.label())));
        out.push_str(&format!("entry = {}\n", toml_quote(&self.entry)));
        out.push_str(&format!("role = {}\n", toml_quote(role_label(self.role))));
        let caps: Vec<String> = self
            .capabilities
            .iter()
            .map(|c| toml_quote(c.label()))
            .collect();
        out.push_str(&format!("capabilities = [{}]\n", caps.join(", ")));
        if !self.description.is_empty() {
            out.push_str(&format!(
                "description = {}\n",
                toml_quote(&self.description)
            ));
        }
        if !self.author.is_empty() {
            out.push_str(&format!("author = {}\n", toml_quote(&self.author)));
        }
        if !self.tags.is_empty() {
            let tags: Vec<String> = self.tags.iter().map(|t| toml_quote(t)).collect();
            out.push_str(&format!("tags = [{}]\n", tags.join(", ")));
        }
        if let Some(interp) = &self.interpreter {
            out.push_str(&format!("interpreter = {}\n", toml_quote(interp)));
        }
        if !self.interpreter_args.is_empty() {
            let args: Vec<String> = self
                .interpreter_args
                .iter()
                .map(|a| toml_quote(a))
                .collect();
            out.push_str(&format!("interpreter_args = [{}]\n", args.join(", ")));
        }

        out.push_str("\n[limits]\n");
        out.push_str(&format!("max_fuel = {}\n", self.limits.max_fuel));
        out.push_str(&format!(
            "max_memory_bytes = {}\n",
            self.limits.max_memory_bytes
        ));
        out.push_str(&format!(
            "max_output_bytes = {}\n",
            self.limits.max_output_bytes
        ));
        out.push_str(&format!("max_log_lines = {}\n", self.limits.max_log_lines));
        out.push_str(&format!("max_mutations = {}\n", self.limits.max_mutations));
        out.push_str(&format!("timeout_ms = {}\n", self.limits.timeout_ms));
        out.push_str(&format!(
            "max_ipc_requests = {}\n",
            self.limits.max_ipc_requests
        ));

        out.push_str("\n[signature]\n");
        out.push_str(&format!("sha256 = {}\n", toml_quote(&self.sha256)));
        out.push_str(&format!(
            "package_sha256 = {}\n",
            toml_quote(&self.package_sha256)
        ));
        out.push_str(&format!("signer_id = {}\n", toml_quote(&self.signer_id)));
        out.push_str(&format!("pubkey_hex = {}\n", toml_quote(&self.pubkey_hex)));
        out.push_str(&format!(
            "signature_hex = {}\n",
            toml_quote(&self.signature_hex)
        ));
        out
    }

    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let kv = parse_toml_kv(raw)?;
        let mut m = Self::default();
        if let Some(v) = kv.get("plugin.name").or_else(|| kv.get("name")) {
            m.name = parse_toml_str(v)?;
        }
        if let Some(v) = kv.get("plugin.version").or_else(|| kv.get("version")) {
            m.version = parse_toml_str(v)?;
        }
        if let Some(v) = kv.get("plugin.kind").or_else(|| kv.get("kind")) {
            m.kind = PluginKind::parse(&parse_toml_str(v)?)?;
        }
        if let Some(v) = kv.get("plugin.entry").or_else(|| kv.get("entry")) {
            m.entry = parse_toml_str(v)?;
        }
        if let Some(v) = kv.get("plugin.role").or_else(|| kv.get("role")) {
            m.role = parse_role(&parse_toml_str(v)?)?;
        }
        if let Some(v) = kv
            .get("plugin.capabilities")
            .or_else(|| kv.get("capabilities"))
        {
            for item in parse_toml_str_array(v)? {
                m.capabilities.insert(parse_capability(&item)?);
            }
        }
        if let Some(v) = kv
            .get("plugin.description")
            .or_else(|| kv.get("description"))
        {
            m.description = parse_toml_str(v)?;
        }
        if let Some(v) = kv.get("plugin.author").or_else(|| kv.get("author")) {
            m.author = parse_toml_str(v)?;
        }
        if let Some(v) = kv.get("plugin.tags").or_else(|| kv.get("tags")) {
            m.tags = parse_toml_str_array(v)?;
        }
        if let Some(v) = kv
            .get("plugin.interpreter")
            .or_else(|| kv.get("interpreter"))
        {
            let s = parse_toml_str(v)?;
            if !s.is_empty() {
                m.interpreter = Some(s);
            }
        }
        if let Some(v) = kv
            .get("plugin.interpreter_args")
            .or_else(|| kv.get("interpreter_args"))
        {
            m.interpreter_args = parse_toml_str_array(v)?;
        }

        if let Some(v) = kv.get("limits.max_fuel").or_else(|| kv.get("max_fuel")) {
            m.limits.max_fuel = parse_toml_u64(v)?;
        }
        if let Some(v) = kv
            .get("limits.max_memory_bytes")
            .or_else(|| kv.get("max_memory_bytes"))
        {
            m.limits.max_memory_bytes = parse_toml_u64(v)? as usize;
        }
        if let Some(v) = kv
            .get("limits.max_output_bytes")
            .or_else(|| kv.get("max_output_bytes"))
        {
            m.limits.max_output_bytes = parse_toml_u64(v)? as usize;
        }
        if let Some(v) = kv
            .get("limits.max_log_lines")
            .or_else(|| kv.get("max_log_lines"))
        {
            m.limits.max_log_lines = parse_toml_u64(v)? as usize;
        }
        if let Some(v) = kv
            .get("limits.max_mutations")
            .or_else(|| kv.get("max_mutations"))
        {
            m.limits.max_mutations = parse_toml_u64(v)? as usize;
        }
        if let Some(v) = kv.get("limits.timeout_ms").or_else(|| kv.get("timeout_ms")) {
            m.limits.timeout_ms = parse_toml_u64(v)?;
        }
        if let Some(v) = kv
            .get("limits.max_ipc_requests")
            .or_else(|| kv.get("max_ipc_requests"))
        {
            m.limits.max_ipc_requests = parse_toml_u64(v)? as usize;
        }

        if let Some(v) = kv.get("signature.sha256").or_else(|| kv.get("sha256")) {
            m.sha256 = parse_toml_str(v)?.to_ascii_lowercase();
        }
        if let Some(v) = kv
            .get("signature.package_sha256")
            .or_else(|| kv.get("package_sha256"))
        {
            m.package_sha256 = parse_toml_str(v)?.to_ascii_lowercase();
        }
        if let Some(v) = kv
            .get("signature.signer_id")
            .or_else(|| kv.get("signer_id"))
        {
            m.signer_id = parse_toml_str(v)?;
        }
        if let Some(v) = kv
            .get("signature.pubkey_hex")
            .or_else(|| kv.get("pubkey_hex"))
        {
            m.pubkey_hex = parse_toml_str(v)?.to_ascii_lowercase();
        }
        if let Some(v) = kv
            .get("signature.signature_hex")
            .or_else(|| kv.get("signature_hex"))
        {
            m.signature_hex = parse_toml_str(v)?.to_ascii_lowercase();
        }

        m.validate()?;
        Ok(m)
    }
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct TrustedKeyRing {
    /// Mapping of lowercase P-256 compressed pubkey hex -> signer_id label.
    pub keys_by_pubkey: BTreeMap<String, String>,
}

impl TrustedKeyRing {
    pub fn insert(&mut self, signer_id: impl Into<String>, pubkey_hex: impl Into<String>) {
        self.keys_by_pubkey.insert(
            pubkey_hex.into().trim().to_ascii_lowercase(),
            signer_id.into(),
        );
    }

    pub fn load_toml(path: &Path) -> Result<Self, String> {
        let raw = fs::read_to_string(path)
            .map_err(|e| format!("Failed to read trusted keys '{}': {e}", path.display()))?;
        Self::parse_toml(&raw)
    }

    pub fn parse_toml(raw: &str) -> Result<Self, String> {
        let kv = parse_toml_kv(raw)?;
        let mut ring = Self::default();
        for (full_key, raw_val) in kv {
            let signer = full_key
                .rsplit_once('.')
                .map_or(full_key.as_str(), |(_, k)| k)
                .trim();
            let pubkey = parse_toml_str(&raw_val)?.to_ascii_lowercase();
            if pubkey.is_empty() {
                continue;
            }
            ring.keys_by_pubkey.insert(pubkey, signer.to_owned());
        }
        Ok(ring)
    }

    pub fn render_toml(&self) -> String {
        let mut out = String::from("[trusted_keys]\n");
        for (pk, id) in &self.keys_by_pubkey {
            out.push_str(&format!("{id} = {}\n", toml_quote(pk)));
        }
        out
    }

    pub fn is_trusted(&self, pubkey_hex: &str) -> bool {
        self.keys_by_pubkey
            .contains_key(&pubkey_hex.trim().to_ascii_lowercase())
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginVerificationReport {
    pub manifest: PluginPackageManifest,
    pub verified: bool,
    pub entry_path: PathBuf,
    pub entry_sha256: String,
    pub package_sha256: String,
    pub package_file_count: usize,
    pub signing_digest: String,
    pub trusted_signer: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct RegistryState {
    #[serde(default)]
    pub enabled: BTreeMap<String, bool>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct InstalledPluginInfo {
    pub name: String,
    pub version: String,
    pub kind: PluginKind,
    pub role: PluginRole,
    pub enabled: bool,
    pub verified: bool,
    pub trusted_signer: bool,
    pub signer_id: String,
    pub sha256: String,
    pub capabilities: Vec<String>,
    pub description: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub verification_error: Option<String>,
}

#[derive(Clone, Debug)]
pub struct PluginRegistry {
    pub root: PathBuf,
    state: RegistryState,
}

impl PluginRegistry {
    pub fn open(root: impl Into<PathBuf>) -> Result<Self, String> {
        let root = root.into();
        let state_path = root.join(REGISTRY_STATE_FILENAME);
        let state = if state_path.exists() {
            let raw = fs::read_to_string(&state_path).map_err(|e| {
                format!(
                    "Failed to read plugin registry state '{}': {e}",
                    state_path.display()
                )
            })?;
            serde_json::from_str(&raw).map_err(|e| format!("Invalid registry state JSON: {e}"))?
        } else {
            RegistryState::default()
        };
        Ok(Self { root, state })
    }

    fn save_state(&self) -> Result<(), String> {
        fs::create_dir_all(&self.root).map_err(|e| {
            format!(
                "Failed to create plugin registry dir '{}': {e}",
                self.root.display()
            )
        })?;
        let state_path = self.root.join(REGISTRY_STATE_FILENAME);
        let json = serde_json::to_string_pretty(&self.state)
            .map_err(|e| format!("Serialize error: {e}"))?;
        fs::write(&state_path, json).map_err(|e| {
            format!(
                "Failed to save plugin registry state '{}': {e}",
                state_path.display()
            )
        })
    }

    pub fn install(
        &mut self,
        src_dir: &Path,
        trusted: Option<&TrustedKeyRing>,
        enable: bool,
    ) -> Result<PluginVerificationReport, String> {
        let report = verify_plugin_dir(src_dir, trusted)?;
        let dst_dir = self.root.join(&report.manifest.name);
        if dst_dir.exists() {
            fs::remove_dir_all(&dst_dir).map_err(|e| {
                format!(
                    "Failed replacing installed plugin '{}': {e}",
                    dst_dir.display()
                )
            })?;
        }
        copy_plugin_dir(src_dir, &dst_dir)?;
        let post = verify_plugin_dir(&dst_dir, trusted)?;
        self.state
            .enabled
            .insert(post.manifest.name.clone(), enable);
        self.save_state()?;
        Ok(post)
    }

    pub fn set_enabled(&mut self, name: &str, enabled: bool) -> Result<(), String> {
        validate_plugin_name(name)?;
        let pdir = self.root.join(name);
        if !pdir.join(PLUGIN_MANIFEST_FILENAME).exists() {
            return Err(format!(
                "Plugin '{name}' is not installed in '{}'.",
                self.root.display()
            ));
        }
        self.state.enabled.insert(name.to_owned(), enabled);
        self.save_state()
    }

    pub fn is_enabled(
        &self,
        name: &str,
        workspace_overrides: Option<&BTreeMap<String, bool>>,
    ) -> bool {
        if let Some(ov) = workspace_overrides
            && let Some(&flag) = ov.get(name)
        {
            return flag;
        }
        self.state.enabled.get(name).copied().unwrap_or(true)
    }

    pub fn list(
        &self,
        workspace_overrides: Option<&BTreeMap<String, bool>>,
        trusted: Option<&TrustedKeyRing>,
    ) -> Result<Vec<InstalledPluginInfo>, String> {
        if !self.root.exists() {
            return Ok(Vec::new());
        }
        let mut entries = Vec::new();
        let rd = fs::read_dir(&self.root).map_err(|e| {
            format!(
                "Failed listing plugin registry '{}': {e}",
                self.root.display()
            )
        })?;
        for item in rd {
            let Ok(de) = item else { continue };
            let path = de.path();
            if !path.is_dir() {
                continue;
            }
            let manifest_path = path.join(PLUGIN_MANIFEST_FILENAME);
            if !manifest_path.exists() {
                continue;
            }
            let raw = match fs::read_to_string(&manifest_path) {
                Ok(s) => s,
                Err(_) => continue,
            };
            let manifest = match PluginPackageManifest::parse_toml(&raw) {
                Ok(m) => m,
                Err(_) => continue,
            };
            let ver = verify_plugin_dir(&path, trusted);
            let (verified, trusted_signer, verification_error) = match ver {
                Ok(rep) => (true, rep.trusted_signer, None),
                Err(e) => (false, false, Some(e)),
            };
            let enabled = self.is_enabled(&manifest.name, workspace_overrides);
            entries.push(InstalledPluginInfo {
                name: manifest.name,
                version: manifest.version,
                kind: manifest.kind,
                role: manifest.role,
                enabled,
                verified,
                trusted_signer,
                signer_id: manifest.signer_id,
                sha256: manifest.sha256,
                capabilities: manifest
                    .capabilities
                    .iter()
                    .map(|c| c.label().to_owned())
                    .collect(),
                description: manifest.description,
                verification_error,
            });
        }
        entries.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(entries)
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_registered(
        &self,
        name: &str,
        document: Arc<Document>,
        types: Arc<TypeLibrary>,
        plugin_args: &Value,
        trusted: Option<&TrustedKeyRing>,
        workspace_overrides: Option<&BTreeMap<String, bool>>,
        sdk_dir: Option<&Path>,
    ) -> Result<(PluginRunResult, PluginVerificationReport), String> {
        let empty = BTreeMap::new();
        self.run_registered_with_notes(
            name,
            document,
            types,
            &empty,
            plugin_args,
            trusted,
            workspace_overrides,
            sdk_dir,
        )
    }

    #[allow(clippy::too_many_arguments)]
    pub fn run_registered_with_notes(
        &self,
        name: &str,
        document: Arc<Document>,
        types: Arc<TypeLibrary>,
        existing_notes: &BTreeMap<u64, zeus_core::project::Annotation>,
        plugin_args: &Value,
        trusted: Option<&TrustedKeyRing>,
        workspace_overrides: Option<&BTreeMap<String, bool>>,
        sdk_dir: Option<&Path>,
    ) -> Result<(PluginRunResult, PluginVerificationReport), String> {
        validate_plugin_name(name)?;
        let pdir = self.root.join(name);
        if !pdir.join(PLUGIN_MANIFEST_FILENAME).exists() {
            return Err(format!(
                "Plugin '{name}' is not installed in '{}'.",
                self.root.display()
            ));
        }
        if !self.is_enabled(name, workspace_overrides) {
            return Err(format!("Plugin '{name}' is disabled."));
        }
        let report = verify_plugin_dir(&pdir, trusted)?;
        let res = run_verified_plugin_with_notes(
            &report,
            document,
            types,
            existing_notes,
            plugin_args,
            sdk_dir,
            Some(&self.root),
        )?;
        Ok((res, report))
    }
}

pub fn run_verified_plugin(
    report: &PluginVerificationReport,
    document: Arc<Document>,
    types: Arc<TypeLibrary>,
    plugin_args: &Value,
    sdk_dir: Option<&Path>,
    registry_root: Option<&Path>,
) -> Result<PluginRunResult, String> {
    let empty = BTreeMap::new();
    run_verified_plugin_with_notes(
        report,
        document,
        types,
        &empty,
        plugin_args,
        sdk_dir,
        registry_root,
    )
}

pub fn run_verified_plugin_with_notes(
    report: &PluginVerificationReport,
    document: Arc<Document>,
    types: Arc<TypeLibrary>,
    existing_notes: &BTreeMap<u64, zeus_core::project::Annotation>,
    plugin_args: &Value,
    sdk_dir: Option<&Path>,
    registry_root: Option<&Path>,
) -> Result<PluginRunResult, String> {
    let manifest = report.manifest.to_abi_manifest();
    match report.manifest.kind {
        PluginKind::Ipc => {
            let mut cmd = Vec::new();
            let interp = report.manifest.interpreter.clone().unwrap_or_else(|| {
                if cfg!(windows) {
                    "python".to_owned()
                } else {
                    "python3".to_owned()
                }
            });
            cmd.push(interp.clone());
            if report.manifest.interpreter_args.is_empty() && interp.contains("python") {
                cmd.push("-B".to_owned());
            } else {
                cmd.extend(report.manifest.interpreter_args.clone());
            }
            cmd.push(report.entry_path.display().to_string());

            let discovered_sdk = sdk_dir
                .map(PathBuf::from)
                .or_else(|| discover_sdk_dir(&report.entry_path, registry_root));
            let mut env_pairs: Vec<(String, String)> = Vec::new();
            if let Some(sdk) = discovered_sdk {
                let mut py_path = sdk.display().to_string();
                if let Ok(prev) = std::env::var("PYTHONPATH")
                    && !prev.is_empty()
                {
                    py_path.push(if cfg!(windows) { ';' } else { ':' });
                    py_path.push_str(&prev);
                }
                env_pairs.push(("PYTHONPATH".to_owned(), py_path));
                env_pairs.push(("ZEUS_PLUGIN_SDK_DIR".to_owned(), sdk.display().to_string()));
            }
            let env_refs: Vec<(&str, &str)> = env_pairs
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            run_ipc_plugin_with_context(
                &cmd,
                &manifest,
                &document,
                &types,
                existing_notes,
                plugin_args,
                &env_refs,
            )
        }
        PluginKind::Wasm => {
            let bytes = fs::read(&report.entry_path).map_err(|e| {
                format!(
                    "Failed reading Wasm plugin entry '{}': {e}",
                    report.entry_path.display()
                )
            })?;
            let entry_func = plugin_args
                .get("entry_func")
                .and_then(Value::as_str)
                .unwrap_or("analyze");
            let payload_str = plugin_args
                .get("payload")
                .and_then(Value::as_str)
                .unwrap_or("");
            WasmPluginHost::run(
                &bytes,
                &manifest,
                document,
                types,
                entry_func,
                payload_str.as_bytes(),
            )
        }
        PluginKind::Rhai => {
            let src = fs::read_to_string(&report.entry_path).map_err(|e| {
                format!(
                    "Failed reading Rhai plugin entry '{}': {e}",
                    report.entry_path.display()
                )
            })?;
            let mut engine = ZeusScript::with_types(document, types);
            engine.set_max_operations(manifest.limits.max_fuel.min(1_000_000));
            let sres = engine.run(&src)?;
            let mut out = PluginRunResult {
                plugin_name: manifest.name.clone(),
                abi_version: crate::ZEUS_PLUGIN_ABI_VERSION,
                role: manifest.role,
                return_value: sres.return_value.as_deref().and_then(|s| s.parse().ok()),
                logs: if sres.stdout.is_empty() {
                    Vec::new()
                } else {
                    vec![sres.stdout]
                },
                ..PluginRunResult::default()
            };
            for m in sres.mutations {
                let allowed = match &m {
                    ScriptMutation::PatchBytes { .. } | ScriptMutation::PatchAsm { .. } => {
                        manifest.allows(PluginCapability::WritePatches)
                    }
                    ScriptMutation::Rename { .. }
                    | ScriptMutation::SetComment { .. }
                    | ScriptMutation::SetBookmark { .. }
                    | ScriptMutation::DefineTypes { .. }
                    | ScriptMutation::CreateFunction { .. } => {
                        manifest.allows(PluginCapability::WriteAnnotations)
                    }
                };
                if !allowed {
                    return Err(format!(
                        "Rhai plugin '{}' attempted mutation without required capability.",
                        manifest.name
                    ));
                }
                out.mutations.push(m);
            }
            if let Some(rv) = sres.return_value
                && out.return_value.is_none()
            {
                out.logs.push(rv);
            }
            Ok(json_check_limits(out, &manifest))
        }
    }
}

fn json_check_limits(mut out: PluginRunResult, manifest: &PluginManifest) -> PluginRunResult {
    if out.mutations.len() > manifest.limits.max_mutations {
        out.mutations.truncate(manifest.limits.max_mutations);
    }
    out
}

pub fn sign_plugin_dir(
    dir: &Path,
    signer: &EvidenceSigner,
) -> Result<PluginPackageManifest, String> {
    let manifest_path = dir.join(PLUGIN_MANIFEST_FILENAME);
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Failed to read manifest '{}': {e}", manifest_path.display()))?;
    let mut manifest = PluginPackageManifest::parse_toml(&raw)?;
    let entry_path = resolve_safe_entry(dir, &manifest.entry)?;
    let entry_bytes = fs::read(&entry_path).map_err(|e| {
        format!(
            "Failed reading plugin entry '{}': {e}",
            entry_path.display()
        )
    })?;
    let hash_hex = sha256_hex(&entry_bytes);
    let (pkg_sha, _) = compute_package_tree_sha256(dir)?;
    manifest.sha256 = hash_hex.clone();
    manifest.package_sha256 = pkg_sha.clone();
    manifest.signer_id = signer.signer_id.clone();
    manifest.pubkey_hex = signer.pubkey_hex();
    let digest = manifest.canonical_signing_digest(&hash_hex, &pkg_sha);
    manifest.signature_hex = signer.sign_hex(&digest);
    fs::write(&manifest_path, manifest.render_toml()).map_err(|e| {
        format!(
            "Failed writing signed manifest '{}': {e}",
            manifest_path.display()
        )
    })?;
    Ok(manifest)
}

pub fn verify_plugin_dir(
    dir: &Path,
    trusted: Option<&TrustedKeyRing>,
) -> Result<PluginVerificationReport, String> {
    let manifest_path = dir.join(PLUGIN_MANIFEST_FILENAME);
    let raw = fs::read_to_string(&manifest_path)
        .map_err(|e| format!("Missing or unreadable '{}': {e}", manifest_path.display()))?;
    let manifest = PluginPackageManifest::parse_toml(&raw)?;
    let entry_path = resolve_safe_entry(dir, &manifest.entry)?;
    let entry_bytes = fs::read(&entry_path).map_err(|e| {
        format!(
            "Failed reading plugin entry '{}': {e}",
            entry_path.display()
        )
    })?;
    let actual_sha = sha256_hex(&entry_bytes);
    if manifest.sha256.is_empty() {
        return Err(format!("Plugin '{}' has no SHA-256 digest.", manifest.name));
    }
    if manifest.sha256 != actual_sha {
        return Err(format!(
            "Plugin '{}' payload SHA-256 mismatch (manifest={}, actual={actual_sha}).",
            manifest.name, manifest.sha256
        ));
    }
    let (actual_pkg_sha, pkg_files) = compute_package_tree_sha256(dir)?;
    if manifest.package_sha256.is_empty() {
        return Err(format!(
            "Plugin '{}' is missing signed package_sha256 tree digest.",
            manifest.name
        ));
    }
    if manifest.package_sha256 != actual_pkg_sha {
        return Err(format!(
            "Plugin '{}' package tree SHA-256 mismatch (manifest={}, actual={actual_pkg_sha}).",
            manifest.name, manifest.package_sha256
        ));
    }
    if manifest.pubkey_hex.is_empty() || manifest.signature_hex.is_empty() {
        return Err(format!(
            "Plugin '{}' is missing P-256 signature metadata.",
            manifest.name
        ));
    }
    let trusted_signer = match trusted {
        Some(ring) => {
            if !ring.is_trusted(&manifest.pubkey_hex) {
                return Err(format!(
                    "Plugin '{}' signer pubkey '{}' is not in the trusted keyring.",
                    manifest.name, manifest.pubkey_hex
                ));
            }
            true
        }
        None => false,
    };
    let digest = manifest.canonical_signing_digest(&actual_sha, &actual_pkg_sha);
    verify_signature_hex(&manifest.pubkey_hex, &digest, &manifest.signature_hex)?;
    Ok(PluginVerificationReport {
        manifest,
        verified: true,
        entry_path,
        entry_sha256: actual_sha,
        package_sha256: actual_pkg_sha,
        package_file_count: pkg_files,
        signing_digest: digest,
        trusted_signer,
    })
}

fn validate_interpreter(interp: &str) -> Result<(), String> {
    let t = interp.trim();
    if t.is_empty() || t.len() > 256 || t.contains("..") {
        return Err(format!("Invalid plugin interpreter '{interp}'."));
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'/' | b'+'))
    {
        return Err(format!(
            "Unsafe character in plugin interpreter '{interp}'."
        ));
    }
    Ok(())
}

pub fn compute_package_tree_sha256(dir: &Path) -> Result<(String, usize), String> {
    let canon_root = fs::canonicalize(dir)
        .map_err(|e| format!("Failed to canonicalize plugin dir '{}': {e}", dir.display()))?;
    let mut files: Vec<(String, String)> = Vec::new();
    collect_pkg_hashes(&canon_root, &canon_root, &mut files)?;
    files.sort_by(|a, b| a.0.cmp(&b.0));
    let mut listing = String::new();
    for (rel, digest) in &files {
        listing.push_str(rel);
        listing.push(':');
        listing.push_str(digest);
        listing.push('\n');
    }
    Ok((sha256_hex(listing.as_bytes()), files.len()))
}

fn collect_pkg_hashes(
    root: &Path,
    cur: &Path,
    out: &mut Vec<(String, String)>,
) -> Result<(), String> {
    for item in fs::read_dir(cur)
        .map_err(|e| format!("Failed listing plugin dir '{}': {e}", cur.display()))?
    {
        let de = item.map_err(|e| e.to_string())?;
        let name = de.file_name();
        let name_s = name.to_string_lossy();
        if name_s.starts_with('.') || name_s == "__pycache__" || name_s == PLUGIN_MANIFEST_FILENAME
        {
            continue;
        }
        let sp = de.path();
        let meta = fs::symlink_metadata(&sp).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlink '{}' inside signed plugin package.",
                sp.display()
            ));
        }
        let canon = fs::canonicalize(&sp).map_err(|e| e.to_string())?;
        if !canon.starts_with(root) {
            return Err(format!("Path escape detected at '{}'.", sp.display()));
        }
        if meta.is_dir() {
            collect_pkg_hashes(root, &canon, out)?;
        } else if meta.is_file() {
            let rel = canon
                .strip_prefix(root)
                .map_err(|e| e.to_string())?
                .components()
                .map(|c| c.as_os_str().to_string_lossy())
                .collect::<Vec<_>>()
                .join("/");
            let bytes = fs::read(&canon).map_err(|e| e.to_string())?;
            out.push((rel, sha256_hex(&bytes)));
        }
    }
    Ok(())
}

fn validate_plugin_name(name: &str) -> Result<(), String> {
    let t = name.trim();
    if t.is_empty() || t.len() > 64 {
        return Err("Plugin name must be 1..=64 characters.".into());
    }
    if !t
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
        || t.contains("..")
    {
        return Err(format!("Invalid plugin name '{name}'."));
    }
    Ok(())
}

fn validate_relative_entry(entry: &str) -> Result<(), String> {
    let trimmed = entry.trim();
    if trimmed.is_empty()
        || trimmed.contains('\0')
        || trimmed.starts_with('/')
        || trimmed.starts_with('\\')
        || trimmed.contains('\\')
    {
        return Err(format!("Unsafe plugin entry path '{entry}'."));
    }
    let p = Path::new(trimmed);
    for comp in p.components() {
        match comp {
            Component::Normal(_) | Component::CurDir => {}
            Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return Err(format!("Unsafe path traversal in plugin entry '{entry}'."));
            }
        }
    }
    Ok(())
}

fn resolve_safe_entry(dir: &Path, entry: &str) -> Result<PathBuf, String> {
    validate_relative_entry(entry)?;
    let canon_root = fs::canonicalize(dir)
        .map_err(|e| format!("Failed to canonicalize plugin dir '{}': {e}", dir.display()))?;
    let joined = dir.join(entry);
    let canon_entry = fs::canonicalize(&joined)
        .map_err(|e| format!("Plugin entry '{}' does not exist: {e}", joined.display()))?;
    if !canon_entry.starts_with(&canon_root) {
        return Err(format!(
            "Plugin entry '{}' escapes plugin directory.",
            entry
        ));
    }
    Ok(canon_entry)
}

fn copy_plugin_dir(src: &Path, dst: &Path) -> Result<(), String> {
    let canon_src = fs::canonicalize(src)
        .map_err(|e| format!("Failed reading plugin dir '{}': {e}", src.display()))?;
    fs::create_dir_all(dst)
        .map_err(|e| format!("Failed creating plugin dir '{}': {e}", dst.display()))?;
    copy_dir_rec(&canon_src, &canon_src, dst)
}

fn copy_dir_rec(root: &Path, cur: &Path, dst: &Path) -> Result<(), String> {
    for item in fs::read_dir(cur)
        .map_err(|e| format!("Failed listing plugin dir '{}': {e}", cur.display()))?
    {
        let de = item.map_err(|e| e.to_string())?;
        let name = de.file_name();
        let name_s = name.to_string_lossy();
        if name_s.starts_with('.') || name_s == "__pycache__" {
            continue;
        }
        let sp = de.path();
        let meta = fs::symlink_metadata(&sp).map_err(|e| e.to_string())?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "Refusing symlink '{}' inside plugin package.",
                sp.display()
            ));
        }
        let canon_sp = fs::canonicalize(&sp).map_err(|e| e.to_string())?;
        if !canon_sp.starts_with(root) {
            return Err(format!("Path escape detected at '{}'.", sp.display()));
        }
        let dp = dst.join(&name);
        if meta.is_dir() {
            fs::create_dir_all(&dp).map_err(|e| e.to_string())?;
            copy_dir_rec(root, &canon_sp, &dp)?;
        } else if meta.is_file() {
            fs::copy(&canon_sp, &dp).map_err(|e| {
                format!(
                    "Failed copying '{}' to '{}': {e}",
                    sp.display(),
                    dp.display()
                )
            })?;
        }
    }
    Ok(())
}

fn discover_sdk_dir(entry_path: &Path, registry_root: Option<&Path>) -> Option<PathBuf> {
    if let Ok(env_dir) = std::env::var("ZEUS_PLUGIN_SDK_DIR") {
        let p = PathBuf::from(env_dir);
        if p.join("zeus_plugin_sdk.py").exists() {
            return Some(p);
        }
    }
    if let Ok(cwd) = std::env::current_dir() {
        let p = cwd.join("sdk").join("python");
        if p.join("zeus_plugin_sdk.py").exists() {
            return Some(p);
        }
    }
    for anchor in [entry_path.parent(), registry_root].into_iter().flatten() {
        for up in anchor.ancestors().take(5) {
            let p = up.join("sdk").join("python");
            if p.join("zeus_plugin_sdk.py").exists() {
                return Some(p);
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

fn sha256_hex(data: &[u8]) -> String {
    let mut hasher = Sha256::new();
    hasher.update(data);
    let digest = hasher.finalize();
    let mut out = String::with_capacity(digest.len() * 2);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(out, "{b:02x}");
    }
    out
}

fn toml_quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

fn parse_toml_kv(raw: &str) -> Result<BTreeMap<String, String>, String> {
    let mut map = BTreeMap::new();
    let mut section = String::new();
    let chars: Vec<char> = raw.chars().collect();
    let mut i = 0usize;
    let n = chars.len();
    while i < n {
        while i < n && (chars[i] == ' ' || chars[i] == '\t' || chars[i] == '\r' || chars[i] == '\n')
        {
            i += 1;
        }
        if i >= n {
            break;
        }
        if chars[i] == '#' {
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        if chars[i] == '[' {
            i += 1;
            let start = i;
            while i < n && chars[i] != ']' && chars[i] != '\n' {
                i += 1;
            }
            if i >= n || chars[i] != ']' {
                return Err("Unterminated TOML section header.".into());
            }
            section = chars[start..i].iter().collect::<String>().trim().to_owned();
            i += 1;
            while i < n && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let kstart = i;
        while i < n && chars[i] != '=' && chars[i] != '\n' {
            i += 1;
        }
        if i >= n || chars[i] != '=' {
            return Err("Expected '=' in TOML key-value line.".into());
        }
        let key = chars[kstart..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_owned();
        i += 1;
        while i < n && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        let vstart = i;
        let mut in_str = false;
        let mut esc = false;
        let mut bracket_depth = 0usize;
        while i < n {
            let c = chars[i];
            if in_str {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    in_str = false;
                }
            } else if c == '"' {
                in_str = true;
            } else if c == '[' {
                bracket_depth += 1;
            } else if c == ']' && bracket_depth > 0 {
                bracket_depth -= 1;
            } else if (c == '#' || c == '\n') && bracket_depth == 0 {
                break;
            }
            i += 1;
        }
        let val = chars[vstart..i]
            .iter()
            .collect::<String>()
            .trim()
            .to_owned();
        while i < n && chars[i] != '\n' {
            i += 1;
        }
        let full_key = if section.is_empty() {
            key
        } else {
            format!("{section}.{key}")
        };
        map.insert(full_key, val);
    }
    Ok(map)
}

fn parse_toml_str(raw: &str) -> Result<String, String> {
    let t = raw.trim();
    if t.starts_with('"') && t.ends_with('"') && t.len() >= 2 {
        let inner = &t[1..t.len() - 1];
        let mut out = String::with_capacity(inner.len());
        let mut chars = inner.chars();
        while let Some(c) = chars.next() {
            if c == '\\' {
                match chars.next() {
                    Some('\\') => out.push('\\'),
                    Some('"') => out.push('"'),
                    Some('n') => out.push('\n'),
                    Some('r') => out.push('\r'),
                    Some('t') => out.push('\t'),
                    Some(other) => out.push(other),
                    None => return Err("Trailing escape in TOML string.".into()),
                }
            } else {
                out.push(c);
            }
        }
        Ok(out)
    } else if t.starts_with('\'') && t.ends_with('\'') && t.len() >= 2 {
        Ok(t[1..t.len() - 1].to_owned())
    } else {
        Ok(t.to_owned())
    }
}

fn parse_toml_u64(raw: &str) -> Result<u64, String> {
    let cleaned: String = raw.trim().chars().filter(|&c| c != '_').collect();
    cleaned
        .parse::<u64>()
        .map_err(|_| format!("Invalid integer in TOML: '{raw}'"))
}

fn parse_toml_str_array(raw: &str) -> Result<Vec<String>, String> {
    let t = raw.trim();
    if !t.starts_with('[') || !t.ends_with(']') {
        return Err(format!("Expected TOML array, got '{raw}'."));
    }
    let inner = &t[1..t.len() - 1];
    let mut items = Vec::new();
    let chars: Vec<char> = inner.chars().collect();
    let mut i = 0usize;
    while i < chars.len() {
        while i < chars.len() && (chars[i].is_whitespace() || chars[i] == ',') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        if chars[i] == '#' {
            while i < chars.len() && chars[i] != '\n' {
                i += 1;
            }
            continue;
        }
        let start = i;
        let mut in_str = false;
        let mut esc = false;
        while i < chars.len() {
            let c = chars[i];
            if in_str {
                if esc {
                    esc = false;
                } else if c == '\\' {
                    esc = true;
                } else if c == '"' {
                    in_str = false;
                }
            } else if c == '"' {
                in_str = true;
            } else if c == ',' {
                break;
            }
            i += 1;
        }
        let tok: String = chars[start..i].iter().collect();
        let trimmed = tok.trim();
        if !trimmed.is_empty() {
            items.push(parse_toml_str(trimmed)?);
        }
    }
    Ok(items)
}

pub fn default_official_signer() -> Result<EvidenceSigner, String> {
    EvidenceSigner::from_passphrase("hoz-official-v1", "hand-of-zeus-first-party-plugins-v1")
}

pub fn serialize_manifest_json(report: &PluginVerificationReport) -> Value {
    json!({
        "name": report.manifest.name,
        "version": report.manifest.version,
        "kind": report.manifest.kind.label(),
        "role": role_label(report.manifest.role),
        "verified": report.verified,
        "trusted_signer": report.trusted_signer,
        "signer_id": report.manifest.signer_id,
        "pubkey_hex": report.manifest.pubkey_hex,
        "sha256": report.entry_sha256,
        "package_sha256": report.package_sha256,
        "package_file_count": report.package_file_count,
        "signing_digest": report.signing_digest,
        "capabilities": report.manifest.capabilities.iter().map(|c| c.label()).collect::<Vec<_>>(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_analysis::document::Document;

    fn sample_doc() -> (Arc<Document>, Arc<TypeLibrary>) {
        (
            Arc::new(Document::sample().unwrap()),
            Arc::new(TypeLibrary::with_builtins()),
        )
    }

    fn write_rhai_pkg(dir: &Path, name: &str, script: &str) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("plugin.rhai"), script).unwrap();
        let mut m = PluginPackageManifest {
            name: name.to_owned(),
            version: "1.0.0".to_owned(),
            kind: PluginKind::Rhai,
            entry: "plugin.rhai".to_owned(),
            role: PluginRole::Analyzer,
            description: "test rhai plugin".to_owned(),
            ..PluginPackageManifest::default()
        };
        m.capabilities.insert(PluginCapability::WriteAnnotations);
        fs::write(dir.join(PLUGIN_MANIFEST_FILENAME), m.render_toml()).unwrap();
    }

    #[test]
    fn registry_signs_verifies_installs_enforces_tamper_and_disable() {
        let base = std::env::temp_dir().join(format!("hoz_n7_reg_test_{}", std::process::id()));
        let _ = fs::remove_dir_all(&base);
        let src_dir = base.join("src_plugin");
        let reg_dir = base.join("reg");
        write_rhai_pkg(
            &src_dir,
            "test-annot",
            "set_comment(0x1000, \"signed ok\"); 42",
        );

        let signer = EvidenceSigner::from_passphrase("dev-1", "secret-key-seed").unwrap();
        let other = EvidenceSigner::from_passphrase("dev-2", "other-key-seed").unwrap();
        let signed = sign_plugin_dir(&src_dir, &signer).unwrap();
        assert_eq!(signed.signer_id, "dev-1");

        let mut trusted = TrustedKeyRing::default();
        trusted.insert("dev-1", signer.pubkey_hex());
        let mut untrusted_ring = TrustedKeyRing::default();
        untrusted_ring.insert("dev-2", other.pubkey_hex());

        // Untrusted signer must be rejected
        assert!(verify_plugin_dir(&src_dir, Some(&untrusted_ring)).is_err());

        // Install into registry
        let mut reg = PluginRegistry::open(&reg_dir).unwrap();
        let rep = reg.install(&src_dir, Some(&trusted), true).unwrap();
        assert!(rep.verified && rep.trusted_signer);

        // Execute signed plugin
        let (doc, types) = sample_doc();
        let (res, _) = reg
            .run_registered(
                "test-annot",
                Arc::clone(&doc),
                Arc::clone(&types),
                &json!({}),
                Some(&trusted),
                None,
                None,
            )
            .unwrap();
        assert_eq!(res.return_value, Some(42));
        assert_eq!(res.mutations.len(), 1);

        // Disable & confirm blocked
        reg.set_enabled("test-annot", false).unwrap();
        assert!(
            reg.run_registered(
                "test-annot",
                Arc::clone(&doc),
                Arc::clone(&types),
                &json!({}),
                Some(&trusted),
                None,
                None,
            )
            .is_err()
        );
        reg.set_enabled("test-annot", true).unwrap();

        // Tamper entry file in registry & confirm rejected on run
        let inst_entry = reg_dir.join("test-annot").join("plugin.rhai");
        let saved_entry = fs::read_to_string(&inst_entry).unwrap();
        fs::write(&inst_entry, "set_comment(0x1000, \"evil\"); 99").unwrap();
        let err = reg
            .run_registered(
                "test-annot",
                Arc::clone(&doc),
                Arc::clone(&types),
                &json!({}),
                Some(&trusted),
                None,
                None,
            )
            .unwrap_err();
        assert!(err.contains("SHA-256 mismatch"), "{err}");
        fs::write(&inst_entry, &saved_entry).unwrap();

        // Inject extra sibling file -> package_sha256 mismatch rejected
        let extra = reg_dir.join("test-annot").join("injected.txt");
        fs::write(&extra, "evil sidecar").unwrap();
        let pkg_err = reg
            .run_registered(
                "test-annot",
                Arc::clone(&doc),
                Arc::clone(&types),
                &json!({}),
                Some(&trusted),
                None,
                None,
            )
            .unwrap_err();
        assert!(
            pkg_err.contains("package tree SHA-256 mismatch"),
            "{pkg_err}"
        );
        fs::remove_file(&extra).unwrap();

        // Mutate limits.timeout_ms & interpreter without re-signing -> P-256 sig rejected
        let man_path = reg_dir.join("test-annot").join(PLUGIN_MANIFEST_FILENAME);
        let orig_man = fs::read_to_string(&man_path).unwrap();
        fs::write(
            &man_path,
            orig_man.replace("timeout_ms = 5000", "timeout_ms = 59000"),
        )
        .unwrap();
        assert!(verify_plugin_dir(&reg_dir.join("test-annot"), Some(&trusted)).is_err());
        fs::write(
            &man_path,
            orig_man.replace("[limits]", "interpreter = \"sh\"\n\n[limits]"),
        )
        .unwrap();
        assert!(verify_plugin_dir(&reg_dir.join("test-annot"), Some(&trusted)).is_err());

        // Reject unsafe interpreter & path traversal
        let bad_interp = PluginPackageManifest {
            name: "bad2".to_owned(),
            interpreter: Some("sh -c".to_owned()),
            ..PluginPackageManifest::default()
        };
        assert!(bad_interp.validate().is_err());
        let bad = PluginPackageManifest {
            name: "bad".to_owned(),
            entry: "../escape.py".to_owned(),
            ..PluginPackageManifest::default()
        };
        assert!(bad.validate().is_err());

        let _ = fs::remove_dir_all(&base);
    }
}
