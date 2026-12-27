#![forbid(unsafe_code)]
//! Shared capability-gated plugin ABI, resource bounds, custom loader images,
//! and declarative UI panel models for both Wasm (`wasmi`) and out-of-process
//! JSON-RPC plugins.

use crate::ScriptMutation;
use serde::{Deserialize, Serialize};
use std::collections::BTreeSet;
use std::sync::Arc;
use zeus_analysis::{analysis::Analysis, document::Document};
use zeus_core::{
    arch::{Architecture, Endian, Layout, Section, Symbol, SymbolKind},
    collab::DeobfRule,
};
use zeus_decompiler::decompile_ssa;
use zeus_ir::deobf::ZirTransform;
use zeus_types::TypeLibrary;

pub const ZEUS_PLUGIN_ABI_VERSION: u32 = 2;
pub const DEFAULT_PLUGIN_FUEL: u64 = 50_000_000;
pub const DEFAULT_PLUGIN_MEMORY_BYTES: usize = 8 * 1024 * 1024;
pub const DEFAULT_PLUGIN_OUTPUT_BYTES: usize = 1024 * 1024;
pub const DEFAULT_PLUGIN_TIMEOUT_MS: u64 = 5_000;

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginCapability {
    ReadMemory,
    ReadDisasm,
    ReadSsa,
    WriteAnnotations,
    WritePatches,
    RegisterLoader,
    DeobfuscateIr,
    RenderUiPanel,
}

impl PluginCapability {
    pub fn label(self) -> &'static str {
        match self {
            Self::ReadMemory => "read_memory",
            Self::ReadDisasm => "read_disasm",
            Self::ReadSsa => "read_ssa",
            Self::WriteAnnotations => "write_annotations",
            Self::WritePatches => "write_patches",
            Self::RegisterLoader => "register_loader",
            Self::DeobfuscateIr => "deobfuscate_ir",
            Self::RenderUiPanel => "render_ui_panel",
        }
    }
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PluginRole {
    Loader,
    Deobfuscator,
    #[default]
    Analyzer,
    UiPanel,
    Composite,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginResourceLimits {
    #[serde(default = "default_fuel")]
    pub max_fuel: u64,
    #[serde(default = "default_mem")]
    pub max_memory_bytes: usize,
    #[serde(default = "default_out")]
    pub max_output_bytes: usize,
    #[serde(default = "default_logs")]
    pub max_log_lines: usize,
    #[serde(default = "default_muts")]
    pub max_mutations: usize,
    #[serde(default = "default_timeout")]
    pub timeout_ms: u64,
    #[serde(default = "default_ipc_reqs")]
    pub max_ipc_requests: usize,
}

fn default_fuel() -> u64 {
    DEFAULT_PLUGIN_FUEL
}
fn default_mem() -> usize {
    DEFAULT_PLUGIN_MEMORY_BYTES
}
fn default_out() -> usize {
    DEFAULT_PLUGIN_OUTPUT_BYTES
}
fn default_logs() -> usize {
    1024
}
fn default_muts() -> usize {
    4096
}
fn default_timeout() -> u64 {
    DEFAULT_PLUGIN_TIMEOUT_MS
}
fn default_ipc_reqs() -> usize {
    512
}

impl Default for PluginResourceLimits {
    fn default() -> Self {
        Self {
            max_fuel: default_fuel(),
            max_memory_bytes: default_mem(),
            max_output_bytes: default_out(),
            max_log_lines: default_logs(),
            max_mutations: default_muts(),
            timeout_ms: default_timeout(),
            max_ipc_requests: default_ipc_reqs(),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginManifest {
    #[serde(default = "default_abi_version")]
    pub abi_version: u32,
    pub name: String,
    #[serde(default = "default_plugin_version")]
    pub version: String,
    #[serde(default)]
    pub role: PluginRole,
    #[serde(default)]
    pub capabilities: BTreeSet<PluginCapability>,
    #[serde(default)]
    pub limits: PluginResourceLimits,
}

fn default_abi_version() -> u32 {
    ZEUS_PLUGIN_ABI_VERSION
}
fn default_plugin_version() -> String {
    "1.0.0".into()
}

impl PluginManifest {
    pub fn validate(&self) -> Result<(), String> {
        if self.abi_version != ZEUS_PLUGIN_ABI_VERSION {
            return Err(format!(
                "Unsupported plugin ABI version {} (expected {}).",
                self.abi_version, ZEUS_PLUGIN_ABI_VERSION
            ));
        }
        if self.name.trim().is_empty() || self.name.len() > 128 {
            return Err("Plugin name must be 1..=128 characters.".into());
        }
        if self.limits.max_memory_bytes == 0 || self.limits.max_memory_bytes > 128 * 1024 * 1024 {
            return Err("Plugin max_memory_bytes must be within 1 B..=128 MiB.".into());
        }
        if self.limits.max_output_bytes == 0 || self.limits.max_output_bytes > 16 * 1024 * 1024 {
            return Err("Plugin max_output_bytes must be within 1 B..=16 MiB.".into());
        }
        if self.limits.timeout_ms == 0 || self.limits.timeout_ms > 60_000 {
            return Err("Plugin timeout_ms must be within 1..=60000 ms.".into());
        }
        Ok(())
    }

    pub fn allows(&self, cap: PluginCapability) -> bool {
        self.capabilities.contains(&cap)
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct UiTreeNode {
    pub label: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub children: Vec<UiTreeNode>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum UiWidget {
    Metric {
        label: String,
        value: String,
    },
    Badge {
        label: String,
        #[serde(default)]
        tone: String,
    },
    Markdown {
        text: String,
    },
    Table {
        columns: Vec<String>,
        rows: Vec<Vec<String>>,
    },
    Tree {
        nodes: Vec<UiTreeNode>,
    },
    AddressLink {
        label: String,
        address: u64,
    },
    ActionButton {
        label: String,
        action_id: String,
        #[serde(default)]
        payload: serde_json::Value,
    },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginUiPanel {
    #[serde(default)]
    pub plugin: String,
    pub title: String,
    #[serde(default)]
    pub widgets: Vec<UiWidget>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomLoaderSegment {
    pub name: String,
    pub virtual_address: u64,
    pub file_offset: usize,
    pub file_size: usize,
    pub virtual_size: u64,
    #[serde(default)]
    pub executable: bool,
    #[serde(default)]
    pub writable: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub data_hex: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomLoaderSymbol {
    pub name: String,
    pub address: u64,
    #[serde(default)]
    pub is_function: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct CustomLoaderImage {
    pub name: String,
    #[serde(default = "default_loader_format")]
    pub format: String,
    pub architecture: Architecture,
    #[serde(default)]
    pub endian: Option<Endian>,
    #[serde(default)]
    pub entry: Option<u64>,
    #[serde(default)]
    pub segments: Vec<CustomLoaderSegment>,
    #[serde(default)]
    pub symbols: Vec<CustomLoaderSymbol>,
}

fn default_loader_format() -> String {
    "CustomPlugin".into()
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginEvidenceItem {
    pub title: String,
    pub category: String,
    pub address: u64,
    #[serde(default)]
    pub details: String,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize, Deserialize)]
pub struct PluginRunResult {
    pub plugin_name: String,
    pub abi_version: u32,
    pub role: PluginRole,
    pub return_value: Option<i64>,
    pub mutations: Vec<ScriptMutation>,
    pub deobf_rules: Vec<(u64, DeobfRule)>,
    #[serde(default)]
    pub ir_transforms: Vec<ZirTransform>,
    pub loader_images: Vec<CustomLoaderImage>,
    pub ui_panels: Vec<PluginUiPanel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub evidence_items: Vec<PluginEvidenceItem>,
    pub logs: Vec<String>,
    pub denied_capabilities: Vec<String>,
    pub fuel_consumed: u64,
    pub memory_bytes_used: usize,
    pub output_bytes_used: usize,
}

/// Build a fully decoded [`Analysis`] from a plugin-contributed [`CustomLoaderImage`].
pub fn build_analysis_from_loader_image(
    image: &CustomLoaderImage,
    fallback_bytes: &[u8],
) -> Result<Analysis, String> {
    if image.segments.is_empty() {
        return Err("Custom loader image must define at least one segment.".into());
    }
    let endian = image
        .endian
        .unwrap_or_else(|| image.architecture.default_endian());
    let bits = image.architecture.bits();
    let mut layout = Layout::new("CustomPlugin", image.architecture, endian, bits);
    layout.entry = image.entry;
    layout.image_base = image.segments.iter().map(|s| s.virtual_address).min();

    let mut owned_backing = fallback_bytes.to_vec();
    for seg in &image.segments {
        let data_arc = if let Some(hex) = seg.data_hex.as_deref() {
            let bytes = decode_hex_bytes(hex)?;
            Some(Arc::<[u8]>::from(bytes))
        } else {
            let end = seg.file_offset.saturating_add(seg.file_size);
            if end > owned_backing.len() {
                return Err(format!(
                    "Segment '{}' file range 0x{:X}..0x{:X} exceeds input length 0x{:X}.",
                    seg.name,
                    seg.file_offset,
                    end,
                    owned_backing.len()
                ));
            }
            None
        };
        if let Some(ref custom) = data_arc
            && owned_backing.len() < seg.file_offset.saturating_add(custom.len())
        {
            owned_backing.resize(seg.file_offset.saturating_add(custom.len()), 0);
            owned_backing[seg.file_offset..seg.file_offset + custom.len()].copy_from_slice(custom);
        }
        layout.sections.push(Section {
            group: image.format.clone(),
            name: seg.name.clone(),
            address: seg.virtual_address,
            size: seg.virtual_size.max(seg.file_size as u64),
            offset: seg.file_offset,
            file_size: data_arc.as_ref().map_or(seg.file_size, |d| d.len()),
            executable: seg.executable,
            writable: seg.writable,
            data: data_arc,
        });
    }

    for sym in &image.symbols {
        layout.symbols.push(Symbol {
            name: sym.name.clone(),
            address: Some(sym.address),
            size: 0,
            kind: if sym.is_function {
                SymbolKind::Function
            } else {
                SymbolKind::Data
            },
        });
        if sym.is_function && !layout.function_starts.contains(&sym.address) {
            layout.function_starts.push(sym.address);
        }
    }
    if let Some(entry) = image.entry
        && !layout.function_starts.contains(&entry)
    {
        layout.function_starts.push(entry);
    }
    layout.slice = 0..owned_backing.len();
    Ok(Analysis::with_layout(
        Arc::<[u8]>::from(owned_backing),
        layout,
        &mut |_| {},
    ))
}

pub(crate) fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("Hex payload must have even length.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let bytes = clean.as_bytes();
    let (pairs, _) = bytes.as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).map_err(|_| "Non-ASCII hex byte.")?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'."))?;
        out.push(b);
    }
    Ok(out)
}

pub(crate) fn query_functions_json(doc: &Document, limit: usize) -> Vec<u8> {
    let items: Vec<serde_json::Value> = doc
        .analysis
        .functions
        .iter()
        .take(limit)
        .map(|f| {
            serde_json::json!({
                "name": f.name,
                "start": f.start,
                "end": f.end,
            })
        })
        .collect();
    serde_json::to_vec(&items).unwrap_or_else(|_| b"[]".to_vec())
}

pub(crate) fn query_disasm_json(doc: &Document, va: u64, max_insns: usize) -> Vec<u8> {
    let cap = max_insns.clamp(1, 256);
    let idx = doc
        .analysis
        .instruction_index(va)
        .unwrap_or_else(|| doc.analysis.instruction_range(va, u64::MAX).start);
    let end = idx
        .saturating_add(cap)
        .min(doc.analysis.instruction_count());
    let rows = doc.analysis.decode_index_range(idx..end);
    let items: Vec<serde_json::Value> = rows
        .iter()
        .map(|insn| {
            serde_json::json!({
                "address": insn.address,
                "bytes_len": insn.size,
                "mnemonic": insn.mnemonic,
                "operands": insn.operands,
            })
        })
        .collect();
    serde_json::to_vec(&items).unwrap_or_else(|_| b"[]".to_vec())
}

pub(crate) fn query_ssa_json(
    doc: &Document,
    types: &TypeLibrary,
    va: u64,
) -> Result<Vec<u8>, String> {
    let res = decompile_ssa(&doc.analysis, va, Some(types)).map_err(|e| e.to_owned())?;
    let lines: Vec<serde_json::Value> = res
        .pseudocode
        .lines
        .iter()
        .map(|line| {
            serde_json::json!({
                "address": line.address,
                "indent": line.indent,
                "text": line.text,
            })
        })
        .collect();
    serde_json::to_vec(&serde_json::json!({
        "address": va,
        "signature": res.pseudocode.signature,
        "zir_before": res.zir_instructions_before,
        "zir_after": res.zir_instructions_after,
        "lines": lines,
    }))
    .map_err(|e| e.to_string())
}

pub(crate) fn push_bounded_output(
    used: &mut usize,
    max: usize,
    extra: usize,
) -> Result<(), String> {
    let next = used.saturating_add(extra);
    if next > max {
        return Err(format!(
            "Plugin output cap exceeded ({next} > {max} bytes)."
        ));
    }
    *used = next;
    Ok(())
}
