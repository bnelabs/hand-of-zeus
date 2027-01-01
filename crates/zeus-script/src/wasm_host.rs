#![forbid(unsafe_code)]
//! Sandboxed, fuel-bounded, memory-capped WebAssembly plugin host built on pure-Rust `wasmi`.
//!
//! Legacy compatibility ABI ([`WasmPlugin`]):
//! - `memory` export + `alloc(len: i32) -> i32` + `fn(ptr: i32, len: i32) -> i32|i64`
//! - `env.zeus_log(ptr: i32, len: i32)`
//!
//! Versioned capability-gated Plugin SDK v2 ([`WasmPluginHost`]):
//! - Enforces [`PluginManifest`] capabilities, linear memory limits via `wasmi::StoreLimits`,
//!   fuel bounds, output byte caps, and optional `zeus_abi_version() -> i32 == 2`.
//! - Exposes narrow `env.*` hostcalls for memory/disasm/SSA reads, annotations, byte patches,
//!   custom binary loaders, deobfuscation rules, and declarative UI panels.
//! - Zero ambient filesystem, network, clock, or WASI access.

use crate::ScriptMutation;
use crate::plugin_api::{
    CustomLoaderImage, PluginCapability, PluginManifest, PluginRunResult, PluginUiPanel,
    ZEUS_PLUGIN_ABI_VERSION, push_bounded_output, query_disasm_json, query_functions_json,
    query_ssa_json,
};
use std::sync::Arc;
use wasmi::{
    Caller, Config, Engine, Extern, ExternType, F32, F64, Instance, Linker, Module, Store,
    StoreLimits, StoreLimitsBuilder, Val, ValType,
};
use zeus_analysis::document::Document;
use zeus_core::collab::DeobfRule;
use zeus_ir::deobf::ZirTransform;
use zeus_types::TypeLibrary;

pub const DEFAULT_FUEL: u64 = 50_000_000;
const MAX_LOG_LINES: usize = 1024;

#[derive(Default)]
struct LegacyHostState {
    logs: Vec<String>,
}

pub struct WasmPlugin {
    store: Store<LegacyHostState>,
    instance: Instance,
    fuel_limit: u64,
}

impl WasmPlugin {
    /// Load a plugin from a WebAssembly binary or WAT text module.
    pub fn load(source: &[u8], fuel: u64) -> Result<Self, String> {
        let binary = parse_wasm_or_wat(source)?;
        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module =
            Module::new(&engine, &binary[..]).map_err(|e| format!("Invalid Wasm plugin: {e}"))?;
        let mut store = Store::new(&engine, LegacyHostState::default());
        store
            .set_fuel(fuel)
            .map_err(|e| format!("Could not set plugin fuel: {e}"))?;

        let mut linker = <Linker<LegacyHostState>>::new(&engine);
        linker
            .func_wrap(
                "env",
                "zeus_log",
                |mut caller: Caller<'_, LegacyHostState>, ptr: i32, len: i32| {
                    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory)
                    else {
                        return;
                    };
                    let len = (len.max(0) as usize).min(64 * 1024);
                    let mut buf = vec![0u8; len];
                    if memory.read(&caller, ptr.max(0) as usize, &mut buf).is_ok()
                        && caller.data().logs.len() < MAX_LOG_LINES
                    {
                        let line = String::from_utf8_lossy(&buf).into_owned();
                        caller.data_mut().logs.push(line);
                    }
                },
            )
            .map_err(|e| format!("Could not link host functions: {e}"))?;
        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| format!("Could not instantiate plugin: {e}"))?;
        Ok(Self {
            store,
            instance,
            fuel_limit: fuel,
        })
    }

    pub fn exports(&self) -> Vec<String> {
        self.instance
            .exports(&self.store)
            .map(|e| e.name().to_owned())
            .collect()
    }

    pub fn logs(&self) -> &[String] {
        &self.store.data().logs
    }

    pub fn fuel_consumed(&self) -> u64 {
        self.fuel_limit
            .saturating_sub(self.store.get_fuel().unwrap_or(0))
    }

    /// Call an exported function with integer arguments (coerced to each parameter's i32/i64 type).
    pub fn call(&mut self, name: &str, args: &[i64]) -> Result<Vec<i64>, String> {
        let func = self
            .instance
            .get_func(&self.store, name)
            .ok_or_else(|| format!("Plugin does not export a function named `{name}`."))?;
        let ty = func.ty(&self.store);
        if ty.params().len() != args.len() {
            return Err(format!(
                "`{name}` expects {} argument(s), got {}.",
                ty.params().len(),
                args.len()
            ));
        }
        let inputs: Vec<Val> = ty
            .params()
            .iter()
            .zip(args)
            .map(|(t, &a)| match t {
                ValType::I64 => Ok(Val::I64(a)),
                ValType::I32 => Ok(Val::I32(a as i32)),
                other => Err(format!("Unsupported plugin parameter type {other:?}")),
            })
            .collect::<Result<_, _>>()?;
        let mut outputs: Vec<Val> = ty
            .results()
            .iter()
            .map(|t| match t {
                ValType::I64 => Val::I64(0),
                _ => Val::I32(0),
            })
            .collect();
        func.call(&mut self.store, &inputs, &mut outputs)
            .map_err(|e| format!("Plugin `{name}` trapped: {e}"))?;
        outputs
            .iter()
            .map(|v| match v {
                Val::I32(x) => Ok(i64::from(*x)),
                Val::I64(x) => Ok(*x),
                other => Err(format!("Unsupported plugin result {other:?}")),
            })
            .collect()
    }

    /// Copy `data` into plugin memory via `alloc` and call `func(ptr, len)`.
    pub fn analyze_bytes(&mut self, func: &str, data: &[u8]) -> Result<i64, String> {
        let len = i32::try_from(data.len()).map_err(|_| "Input exceeds 2 GiB.")?;
        let ptr = *self
            .call("alloc", &[i64::from(len)])?
            .first()
            .ok_or("`alloc` must return a pointer.")?;
        let memory = self
            .instance
            .get_memory(&self.store, "memory")
            .ok_or("Plugin must export `memory` to receive bytes.")?;
        memory
            .write(&mut self.store, ptr as usize, data)
            .map_err(|e| format!("Plugin memory too small for {} bytes: {e}", data.len()))?;
        self.call(func, &[ptr, i64::from(len)])?
            .first()
            .copied()
            .ok_or_else(|| format!("`{func}` must return a value."))
    }
}

fn parse_wasm_or_wat(source: &[u8]) -> Result<Vec<u8>, String> {
    if source.starts_with(b"\0asm") {
        Ok(source.to_vec())
    } else {
        let text = std::str::from_utf8(source)
            .map_err(|_| "Plugin is neither a Wasm binary nor UTF-8 WAT text.")?;
        wat::parse_str(text).map_err(|e| format!("Invalid WAT plugin: {e}"))
    }
}

struct SdkHostState {
    manifest: PluginManifest,
    document: Arc<Document>,
    types: Arc<TypeLibrary>,
    store_limits: StoreLimits,
    logs: Vec<String>,
    mutations: Vec<ScriptMutation>,
    deobf_rules: Vec<(u64, DeobfRule)>,
    ir_transforms: Vec<ZirTransform>,
    loader_images: Vec<CustomLoaderImage>,
    ui_panels: Vec<PluginUiPanel>,
    denied_capabilities: Vec<String>,
    output_bytes_used: usize,
    error: Option<String>,
}

impl SdkHostState {
    fn require_cap(&mut self, cap: PluginCapability) -> bool {
        if self.manifest.allows(cap) {
            true
        } else {
            let label = cap.label().to_owned();
            if !self.denied_capabilities.contains(&label) {
                self.denied_capabilities.push(label);
            }
            false
        }
    }

    fn check_mutation_budget(&mut self) -> bool {
        if self.mutations.len() >= self.manifest.limits.max_mutations {
            self.error = Some(format!(
                "Plugin exceeded mutation limit ({}).",
                self.manifest.limits.max_mutations
            ));
            false
        } else {
            true
        }
    }

    fn record_output(&mut self, bytes: usize) -> bool {
        if let Err(err) = push_bounded_output(
            &mut self.output_bytes_used,
            self.manifest.limits.max_output_bytes,
            bytes,
        ) {
            self.error = Some(err);
            false
        } else {
            true
        }
    }
}

pub struct WasmPluginHost;

impl WasmPluginHost {
    pub fn run(
        source: &[u8],
        manifest: &PluginManifest,
        document: Arc<Document>,
        types: Arc<TypeLibrary>,
        entry_func: &str,
        input_payload: &[u8],
    ) -> Result<PluginRunResult, String> {
        manifest.validate()?;
        let binary = parse_wasm_or_wat(source)?;

        let mut config = Config::default();
        config.consume_fuel(true);
        let engine = Engine::new(&config);
        let module =
            Module::new(&engine, &binary[..]).map_err(|e| format!("Invalid Wasm plugin: {e}"))?;

        let store_limits = StoreLimitsBuilder::new()
            .memory_size(manifest.limits.max_memory_bytes)
            .instances(1)
            .tables(4)
            .build();
        let state = SdkHostState {
            manifest: manifest.clone(),
            document,
            types,
            store_limits,
            logs: Vec::new(),
            mutations: Vec::new(),
            deobf_rules: Vec::new(),
            ir_transforms: Vec::new(),
            loader_images: Vec::new(),
            ui_panels: Vec::new(),
            denied_capabilities: Vec::new(),
            output_bytes_used: 0,
            error: None,
        };
        let mut store = Store::new(&engine, state);
        store.limiter(|s| &mut s.store_limits);
        store
            .set_fuel(manifest.limits.max_fuel)
            .map_err(|e| format!("Could not set plugin fuel: {e}"))?;

        let mut linker = <Linker<SdkHostState>>::new(&engine);
        link_sdk_imports(&mut linker)?;

        let instance = linker
            .instantiate_and_start(&mut store, &module)
            .map_err(|e| format!("Could not instantiate plugin (memory/limit check): {e}"))?;

        if let Some(abi_fn) = instance.get_func(&store, "zeus_abi_version") {
            let mut res = [Val::I32(0)];
            abi_fn
                .call(&mut store, &[], &mut res)
                .map_err(|e| format!("`zeus_abi_version` trapped: {e}"))?;
            let got = match res[0] {
                Val::I32(v) => v,
                _ => -1,
            };
            if got != ZEUS_PLUGIN_ABI_VERSION as i32 {
                return Err(format!(
                    "Plugin reported ABI version {got}, expected {ZEUS_PLUGIN_ABI_VERSION}."
                ));
            }
        }

        let func = instance
            .get_func(&store, entry_func)
            .ok_or_else(|| format!("Plugin does not export `{entry_func}`."))?;
        let ty = func.ty(&store);
        let return_value = match ty.params().len() {
            0 => {
                let mut out: Vec<Val> = ty
                    .results()
                    .iter()
                    .map(|t| match t {
                        ValType::I64 => Val::I64(0),
                        _ => Val::I32(0),
                    })
                    .collect();
                func.call(&mut store, &[], &mut out)
                    .map_err(|e| format!("Plugin `{entry_func}` trapped: {e}"))?;
                out.first().and_then(|v| match v {
                    Val::I32(x) => Some(i64::from(*x)),
                    Val::I64(x) => Some(*x),
                    _ => None,
                })
            }
            2 => {
                let alloc = instance
                    .get_func(&store, "alloc")
                    .ok_or("2-arg plugin entrypoint requires `alloc(i32) -> i32`.")?;
                let len = i32::try_from(input_payload.len())
                    .map_err(|_| "Plugin payload exceeds 2 GiB.")?;
                let mut ptr_out = [Val::I32(0)];
                alloc
                    .call(&mut store, &[Val::I32(len)], &mut ptr_out)
                    .map_err(|e| format!("Plugin `alloc` trapped: {e}"))?;
                let ptr = match ptr_out[0] {
                    Val::I32(p) => p,
                    _ => return Err("`alloc` must return i32.".into()),
                };
                if !input_payload.is_empty() {
                    let memory = instance
                        .get_memory(&store, "memory")
                        .ok_or("Plugin must export `memory`.")?;
                    memory
                        .write(&mut store, ptr.max(0) as usize, input_payload)
                        .map_err(|e| format!("Could not write payload into plugin memory: {e}"))?;
                }
                let mut out: Vec<Val> = ty
                    .results()
                    .iter()
                    .map(|t| match t {
                        ValType::I64 => Val::I64(0),
                        _ => Val::I32(0),
                    })
                    .collect();
                func.call(&mut store, &[Val::I32(ptr), Val::I32(len)], &mut out)
                    .map_err(|e| format!("Plugin `{entry_func}` trapped: {e}"))?;
                out.first().and_then(|v| match v {
                    Val::I32(x) => Some(i64::from(*x)),
                    Val::I64(x) => Some(*x),
                    _ => None,
                })
            }
            n => {
                return Err(format!(
                    "Entrypoint `{entry_func}` has {n} parameters (expected 0 or 2)."
                ));
            }
        };

        let memory_bytes_used = instance
            .get_memory(&store, "memory")
            .map_or(0, |m| m.data_size(&store));
        let fuel_consumed = manifest
            .limits
            .max_fuel
            .saturating_sub(store.get_fuel().unwrap_or(0));
        let final_state = store.into_data();
        if let Some(err) = final_state.error {
            return Err(err);
        }

        Ok(PluginRunResult {
            plugin_name: manifest.name.clone(),
            abi_version: manifest.abi_version,
            role: manifest.role,
            return_value,
            mutations: final_state.mutations,
            deobf_rules: final_state.deobf_rules,
            ir_transforms: final_state.ir_transforms,
            loader_images: final_state.loader_images,
            ui_panels: final_state.ui_panels,
            evidence_items: Vec::new(),
            logs: final_state.logs,
            denied_capabilities: final_state.denied_capabilities,
            fuel_consumed,
            memory_bytes_used,
            output_bytes_used: final_state.output_bytes_used,
        })
    }
}

fn read_guest_bytes(caller: &mut Caller<'_, SdkHostState>, ptr: i32, len: i32) -> Option<Vec<u8>> {
    if ptr < 0 || len < 0 {
        return None;
    }
    let len = (len as usize).min(1024 * 1024);
    let memory = caller.get_export("memory").and_then(Extern::into_memory)?;
    let mut buf = vec![0u8; len];
    memory.read(&*caller, ptr as usize, &mut buf).ok()?;
    Some(buf)
}

fn write_guest_bytes(caller: &mut Caller<'_, SdkHostState>, ptr: i32, bytes: &[u8]) -> i32 {
    if ptr < 0 {
        return -1;
    }
    let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory) else {
        return -1;
    };
    if memory.write(caller, ptr as usize, bytes).is_err() {
        return -1;
    }
    bytes.len() as i32
}

fn link_sdk_imports(linker: &mut Linker<SdkHostState>) -> Result<(), String> {
    linker
        .func_wrap(
            "env",
            "zeus_log",
            |mut caller: Caller<'_, SdkHostState>, ptr: i32, len: i32| {
                let Some(buf) = read_guest_bytes(&mut caller, ptr, len) else {
                    return;
                };
                let max_logs = caller.data().manifest.limits.max_log_lines;
                if caller.data().logs.len() < max_logs && caller.data_mut().record_output(buf.len())
                {
                    caller
                        .data_mut()
                        .logs
                        .push(String::from_utf8_lossy(&buf).into_owned());
                }
            },
        )
        .map_err(|e| format!("Link zeus_log: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_read_bytes",
            |mut caller: Caller<'_, SdkHostState>, va: i64, dst_ptr: i32, len: i32| -> i32 {
                if !caller.data_mut().require_cap(PluginCapability::ReadMemory) {
                    return -1;
                }
                if len <= 0 {
                    return 0;
                }
                let count = (len as usize).min(64 * 1024);
                let slice = caller.data().document.analysis.bytes_at(va as u64, count);
                let copied = slice.to_vec();
                write_guest_bytes(&mut caller, dst_ptr, &copied)
            },
        )
        .map_err(|e| format!("Link zeus_read_bytes: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_read_file_bytes",
            |mut caller: Caller<'_, SdkHostState>, file_off: i32, dst_ptr: i32, len: i32| -> i32 {
                if !caller.data_mut().require_cap(PluginCapability::ReadMemory) {
                    return -1;
                }
                if file_off < 0 || len <= 0 {
                    return 0;
                }
                let off = file_off as usize;
                let count = (len as usize).min(256 * 1024);
                let bytes = &caller.data().document.analysis.bytes;
                let Some(end) = off.checked_add(count) else {
                    return -1;
                };
                let avail = bytes
                    .get(off..end.min(bytes.len()))
                    .unwrap_or_default()
                    .to_vec();
                write_guest_bytes(&mut caller, dst_ptr, &avail)
            },
        )
        .map_err(|e| format!("Link zeus_read_file_bytes: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_get_symbol",
            |mut caller: Caller<'_, SdkHostState>, name_ptr: i32, name_len: i32| -> i64 {
                if !caller.data_mut().require_cap(PluginCapability::ReadDisasm) {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, name_ptr, name_len) else {
                    return -1;
                };
                let name = String::from_utf8_lossy(&buf);
                caller
                    .data()
                    .document
                    .analysis
                    .by_name(name.as_ref())
                    .map_or(-1, |a| a as i64)
            },
        )
        .map_err(|e| format!("Link zeus_get_symbol: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_list_functions",
            |mut caller: Caller<'_, SdkHostState>, dst_ptr: i32, dst_cap: i32| -> i32 {
                if !caller.data_mut().require_cap(PluginCapability::ReadDisasm) {
                    return -1;
                }
                if dst_cap <= 0 {
                    return 0;
                }
                let json = query_functions_json(&caller.data().document, 256);
                if json.len() > dst_cap as usize {
                    return -2;
                }
                write_guest_bytes(&mut caller, dst_ptr, &json)
            },
        )
        .map_err(|e| format!("Link zeus_list_functions: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_read_disasm",
            |mut caller: Caller<'_, SdkHostState>,
             va: i64,
             max_insns: i32,
             dst_ptr: i32,
             dst_cap: i32|
             -> i32 {
                if !caller.data_mut().require_cap(PluginCapability::ReadDisasm) {
                    return -1;
                }
                if dst_cap <= 0 {
                    return 0;
                }
                let json = query_disasm_json(
                    &caller.data().document,
                    va as u64,
                    max_insns.max(1) as usize,
                );
                if json.len() > dst_cap as usize {
                    return -2;
                }
                write_guest_bytes(&mut caller, dst_ptr, &json)
            },
        )
        .map_err(|e| format!("Link zeus_read_disasm: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_read_ssa",
            |mut caller: Caller<'_, SdkHostState>, va: i64, dst_ptr: i32, dst_cap: i32| -> i32 {
                if !caller.data_mut().require_cap(PluginCapability::ReadSsa) {
                    return -1;
                }
                if dst_cap <= 0 {
                    return 0;
                }
                let doc = Arc::clone(&caller.data().document);
                let types = Arc::clone(&caller.data().types);
                let Ok(json) = query_ssa_json(&doc, &types, va as u64) else {
                    return -3;
                };
                if json.len() > dst_cap as usize {
                    return -2;
                }
                write_guest_bytes(&mut caller, dst_ptr, &json)
            },
        )
        .map_err(|e| format!("Link zeus_read_ssa: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_add_comment",
            |mut caller: Caller<'_, SdkHostState>, va: i64, ptr: i32, len: i32| -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::WriteAnnotations)
                {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, ptr, len) else {
                    return -2;
                };
                if !caller.data_mut().record_output(buf.len())
                    || !caller.data_mut().check_mutation_budget()
                {
                    return -3;
                }
                caller
                    .data_mut()
                    .mutations
                    .push(ScriptMutation::SetComment {
                        address: va as u64,
                        note: String::from_utf8_lossy(&buf).into_owned(),
                    });
                0
            },
        )
        .map_err(|e| format!("Link zeus_add_comment: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_rename_symbol",
            |mut caller: Caller<'_, SdkHostState>, va: i64, ptr: i32, len: i32| -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::WriteAnnotations)
                {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, ptr, len) else {
                    return -2;
                };
                if !caller.data_mut().record_output(buf.len())
                    || !caller.data_mut().check_mutation_budget()
                {
                    return -3;
                }
                caller.data_mut().mutations.push(ScriptMutation::Rename {
                    address: va as u64,
                    name: String::from_utf8_lossy(&buf).into_owned(),
                });
                0
            },
        )
        .map_err(|e| format!("Link zeus_rename_symbol: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_apply_patch",
            |mut caller: Caller<'_, SdkHostState>,
             file_off: i32,
             bytes_ptr: i32,
             bytes_len: i32,
             desc_ptr: i32,
             desc_len: i32|
             -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::WritePatches)
                {
                    return -1;
                }
                if file_off < 0 || bytes_len <= 0 {
                    return -2;
                }
                let Some(patch_bytes) = read_guest_bytes(&mut caller, bytes_ptr, bytes_len) else {
                    return -2;
                };
                let desc = read_guest_bytes(&mut caller, desc_ptr, desc_len)
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
                    .unwrap_or_else(|| "wasm plugin patch".into());
                if !caller
                    .data_mut()
                    .record_output(patch_bytes.len() + desc.len())
                    || !caller.data_mut().check_mutation_budget()
                {
                    return -3;
                }
                caller
                    .data_mut()
                    .mutations
                    .push(ScriptMutation::PatchBytes {
                        file_offset: file_off as usize,
                        address: None,
                        bytes: patch_bytes,
                        description: desc,
                    });
                0
            },
        )
        .map_err(|e| format!("Link zeus_apply_patch: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_register_loader",
            |mut caller: Caller<'_, SdkHostState>, json_ptr: i32, json_len: i32| -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::RegisterLoader)
                {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, json_ptr, json_len) else {
                    return -2;
                };
                if !caller.data_mut().record_output(buf.len()) {
                    return -3;
                }
                let Ok(img) = serde_json::from_slice::<CustomLoaderImage>(&buf) else {
                    return -4;
                };
                caller.data_mut().loader_images.push(img);
                0
            },
        )
        .map_err(|e| format!("Link zeus_register_loader: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_emit_deobf_rule",
            |mut caller: Caller<'_, SdkHostState>, va: i64, json_ptr: i32, json_len: i32| -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::DeobfuscateIr)
                {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, json_ptr, json_len) else {
                    return -2;
                };
                if !caller.data_mut().record_output(buf.len()) {
                    return -3;
                }
                let Ok(rule) = serde_json::from_slice::<DeobfRule>(&buf) else {
                    return -4;
                };
                caller.data_mut().deobf_rules.push((va as u64, rule));
                0
            },
        )
        .map_err(|e| format!("Link zeus_emit_deobf_rule: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_emit_ir_transform",
            |mut caller: Caller<'_, SdkHostState>, json_ptr: i32, json_len: i32| -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::DeobfuscateIr)
                {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, json_ptr, json_len) else {
                    return -2;
                };
                if !caller.data_mut().record_output(buf.len()) {
                    return -3;
                }
                if caller.data().ir_transforms.len() >= 128 {
                    caller.data_mut().error =
                        Some("Plugin exceeded IR transform limit (128).".into());
                    return -3;
                }
                let Ok(xform) = serde_json::from_slice::<ZirTransform>(&buf) else {
                    return -4;
                };
                caller.data_mut().ir_transforms.push(xform);
                0
            },
        )
        .map_err(|e| format!("Link zeus_emit_ir_transform: {e}"))?;

    linker
        .func_wrap(
            "env",
            "zeus_emit_ui_panel",
            |mut caller: Caller<'_, SdkHostState>, json_ptr: i32, json_len: i32| -> i32 {
                if !caller
                    .data_mut()
                    .require_cap(PluginCapability::RenderUiPanel)
                {
                    return -1;
                }
                let Some(buf) = read_guest_bytes(&mut caller, json_ptr, json_len) else {
                    return -2;
                };
                if !caller.data_mut().record_output(buf.len()) {
                    return -3;
                }
                let Ok(mut panel) = serde_json::from_slice::<PluginUiPanel>(&buf) else {
                    return -4;
                };
                if panel.plugin.is_empty() {
                    panel.plugin = caller.data().manifest.name.clone();
                }
                caller.data_mut().ui_panels.push(panel);
                0
            },
        )
        .map_err(|e| format!("Link zeus_emit_ui_panel: {e}"))?;

    Ok(())
}

struct DecryptHostState {
    limits: StoreLimits,
    logs: Vec<String>,
}

/// Run a sandboxed, fuel-bounded, memory-capped Wasm/WAT metadata decryptor module (`alloc` + `func_name`).
///
/// Supports `func_name(ptr, len) -> i32|i64` or `func_name(ptr, len, key_ptr, key_len) -> i32|i64`:
/// - An `i32` return specifies the decrypted byte length starting at `ptr`.
/// - An `i64` return packs `(out_ptr << 32) | out_len` (defaulting to `ptr` if high 32 bits are 0).
pub fn run_wasm_decryptor(
    source: &[u8],
    func_name: &str,
    input: &[u8],
    key: Option<&[u8]>,
    max_fuel: u64,
    max_memory_bytes: usize,
) -> Result<Vec<u8>, String> {
    if input.len() > 64 * 1024 * 1024 {
        return Err("Encrypted metadata payload exceeds 64 MiB Wasm decryptor cap.".into());
    }
    let binary = parse_wasm_or_wat(source)?;
    let mut config = Config::default();
    config.consume_fuel(true);
    let engine = Engine::new(&config);
    let module =
        Module::new(&engine, &binary[..]).map_err(|e| format!("Invalid Wasm decryptor: {e}"))?;

    let capped_mem = max_memory_bytes.clamp(64 * 1024, 128 * 1024 * 1024);
    let limits = StoreLimitsBuilder::new()
        .memory_size(capped_mem)
        .instances(1)
        .tables(4)
        .build();
    let mut store = Store::new(
        &engine,
        DecryptHostState {
            limits,
            logs: Vec::new(),
        },
    );
    store.limiter(|s| &mut s.limits);
    store
        .set_fuel(max_fuel.max(1))
        .map_err(|e| format!("Could not set decryptor fuel: {e}"))?;

    let mut linker = <Linker<DecryptHostState>>::new(&engine);
    linker
        .func_wrap(
            "env",
            "zeus_log",
            |mut caller: Caller<'_, DecryptHostState>, ptr: i32, len: i32| {
                let Some(memory) = caller.get_export("memory").and_then(Extern::into_memory) else {
                    return;
                };
                let len = (len.max(0) as usize).min(4096);
                let mut buf = vec![0u8; len];
                if memory.read(&caller, ptr.max(0) as usize, &mut buf).is_ok()
                    && caller.data().logs.len() < 256
                {
                    caller
                        .data_mut()
                        .logs
                        .push(String::from_utf8_lossy(&buf).into_owned());
                }
            },
        )
        .map_err(|e| format!("Could not link Wasm decryptor host: {e}"))?;

    let instance = linker
        .instantiate_and_start(&mut store, &module)
        .map_err(|e| format!("Could not instantiate Wasm decryptor: {e}"))?;
    let memory = instance
        .get_memory(&store, "memory")
        .ok_or("Wasm decryptor must export `memory`.")?;
    let alloc_fn = instance
        .get_func(&store, "alloc")
        .ok_or("Wasm decryptor must export `alloc(len: i32) -> i32`.")?;

    let alloc_buf = |st: &mut Store<DecryptHostState>, n: usize| -> Result<i32, String> {
        let sz = i32::try_from(n).map_err(|_| "Buffer exceeds i32.".to_owned())?;
        let mut res = [Val::I32(0)];
        alloc_fn
            .call(st, &[Val::I32(sz)], &mut res)
            .map_err(|e| format!("Wasm decryptor `alloc` trapped: {e}"))?;
        match res[0] {
            Val::I32(p) if p >= 0 => Ok(p),
            _ => Err("Wasm decryptor `alloc` returned invalid pointer.".into()),
        }
    };

    let in_len = i32::try_from(input.len()).map_err(|_| "Input exceeds i32.".to_owned())?;
    let in_ptr = alloc_buf(&mut store, input.len())?;
    memory
        .write(&mut store, in_ptr as usize, input)
        .map_err(|e| {
            format!(
                "Wasm decryptor memory write failed ({} bytes): {e}",
                input.len()
            )
        })?;

    let func = instance
        .get_func(&store, func_name)
        .ok_or_else(|| format!("Wasm decryptor does not export `{func_name}`."))?;
    let ty = func.ty(&store);
    let call_args: Vec<Val> = match ty.params().len() {
        2 => vec![Val::I32(in_ptr), Val::I32(in_len)],
        4 => {
            let k = key.unwrap_or(&[]);
            let k_len = i32::try_from(k.len()).map_err(|_| "Key exceeds i32.".to_owned())?;
            let k_ptr = alloc_buf(&mut store, k.len().max(1))?;
            if !k.is_empty() {
                memory
                    .write(&mut store, k_ptr as usize, k)
                    .map_err(|e| format!("Wasm decryptor key write failed: {e}"))?;
            }
            vec![
                Val::I32(in_ptr),
                Val::I32(in_len),
                Val::I32(k_ptr),
                Val::I32(k_len),
            ]
        }
        n => {
            return Err(format!(
                "Wasm decryptor `{func_name}` must take 2 or 4 i32 args, found {n}."
            ));
        }
    };

    let mut outputs: Vec<Val> = ty
        .results()
        .iter()
        .map(|t| match t {
            ValType::I64 => Val::I64(0),
            _ => Val::I32(0),
        })
        .collect();
    if outputs.len() != 1 {
        return Err(format!(
            "Wasm decryptor `{func_name}` must return 1 value (i32 or i64)."
        ));
    }
    func.call(&mut store, &call_args, &mut outputs)
        .map_err(|e| format!("Wasm decryptor `{func_name}` trapped: {e}"))?;

    let (out_ptr, out_len) = match outputs[0] {
        Val::I32(len) => {
            if len <= 0 {
                return Err(format!(
                    "Wasm decryptor `{func_name}` returned error {len}."
                ));
            }
            (in_ptr as usize, len as usize)
        }
        Val::I64(packed) => {
            let u = packed as u64;
            let len = (u & 0xFFFF_FFFF) as usize;
            let hi = (u >> 32) as usize;
            let ptr = if hi == 0 { in_ptr as usize } else { hi };
            if len == 0 {
                return Err(format!(
                    "Wasm decryptor `{func_name}` returned empty output."
                ));
            }
            (ptr, len)
        }
        _ => return Err("Unsupported Wasm decryptor return type.".into()),
    };
    if out_len > 64 * 1024 * 1024 {
        return Err("Wasm decryptor output exceeds 64 MiB cap.".into());
    }
    let mut out = vec![0u8; out_len];
    memory
        .read(&store, out_ptr, &mut out)
        .map_err(|e| format!("Wasm decryptor output read out of bounds: {e}"))?;
    Ok(out)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::plugin_api::{PluginResourceLimits, PluginRole, build_analysis_from_loader_image};
    use std::collections::BTreeSet;

    const PLUGIN: &str = r#"
    (module
      (import "env" "zeus_log" (func $log (param i32 i32)))
      (memory (export "memory") 1)
      (global $heap (mut i32) (i32.const 1024))
      (data (i32.const 16) "scanning buffer")
      (func (export "add") (param i32 i32) (result i32)
        local.get 0 local.get 1 i32.add)
      (func (export "alloc") (param $n i32) (result i32) (local $p i32)
        global.get $heap local.set $p
        global.get $heap local.get $n i32.add global.set $heap
        local.get $p)
      (func (export "count_nops") (param $ptr i32) (param $len i32) (result i32)
        (local $i i32) (local $c i32)
        i32.const 16 i32.const 15 call $log
        block $done
          loop $next
            local.get $i local.get $len i32.ge_u br_if $done
            local.get $ptr local.get $i i32.add i32.load8_u
            i32.const 0x90 i32.eq
            if local.get $c i32.const 1 i32.add local.set $c end
            local.get $i i32.const 1 i32.add local.set $i
            br $next
          end
        end
        local.get $c)
      (func (export "spin") (loop $l br $l)))
    "#;

    #[test]
    fn wasm_plugin_exchanges_buffers_logs_and_is_fuel_bounded() {
        let mut plugin = WasmPlugin::load(PLUGIN.as_bytes(), DEFAULT_FUEL).unwrap();
        assert!(plugin.exports().contains(&"count_nops".to_owned()));
        assert_eq!(plugin.call("add", &[40, 2]).unwrap(), vec![42]);
        let data = [0x90, 0x31, 0xC0, 0x90, 0x90, 0xC3];
        assert_eq!(plugin.analyze_bytes("count_nops", &data).unwrap(), 3);
        assert_eq!(plugin.logs(), ["scanning buffer"]);
        assert!(plugin.fuel_consumed() > 0);

        let mut bounded = WasmPlugin::load(PLUGIN.as_bytes(), 10_000).unwrap();
        let error = bounded.call("spin", &[]).unwrap_err();
        assert!(error.to_lowercase().contains("fuel"), "{error}");
    }

    #[test]
    fn wasm_plugin_rejects_invalid_modules() {
        assert!(WasmPlugin::load(b"\0asm\x01\0\0\0\xff", DEFAULT_FUEL).is_err());
        assert!(WasmPlugin::load(b"(module (func (export", DEFAULT_FUEL).is_err());
    }

    #[test]
    fn wasm_sdk_enforces_capabilities_memory_cap_abi_and_runs_loader_deobf_panel() {
        let doc = Arc::new(Document::sample().unwrap());
        let types = Arc::new(TypeLibrary::default());

        // 1. Capability denial & allowed annotations/deobf/panel
        let deobf_json = r#"{"kind":"opaque_branch","summary":"always true","branch_taken":true}"#;
        let panel_json = r#"{"title":"Wasm Analyzer","widgets":[{"kind":"metric","label":"Rules","value":"1"}]}"#;
        let sdk_wat = format!(
            r#"
        (module
          (import "env" "zeus_add_comment" (func $comment (param i64 i32 i32) (result i32)))
          (import "env" "zeus_apply_patch" (func $patch (param i32 i32 i32 i32 i32) (result i32)))
          (import "env" "zeus_emit_deobf_rule" (func $deobf (param i64 i32 i32) (result i32)))
          (import "env" "zeus_emit_ui_panel" (func $panel (param i32 i32) (result i32)))
          (memory (export "memory") 1)
          (data (i32.const 0) "wasm verified note")
          (data (i32.const 64) "\90")
          (data (i32.const 80) "no-cap patch")
          (data (i32.const 128) "{deobf_esc}")
          (data (i32.const 256) "{panel_esc}")
          (func (export "zeus_abi_version") (result i32) (i32.const 2))
          (func (export "run") (result i32)
            (drop (call $comment (i64.const 4096) (i32.const 0) (i32.const 18)))
            (drop (call $deobf (i64.const 4096) (i32.const 128) (i32.const {deobf_len})))
            (drop (call $panel (i32.const 256) (i32.const {panel_len})))
            ;; Attempt unauthorized patch: should return -1 and record denied capability
            (call $patch (i32.const 0) (i32.const 64) (i32.const 1) (i32.const 80) (i32.const 12))))
        "#,
            deobf_esc = deobf_json.replace('"', "\\\""),
            deobf_len = deobf_json.len(),
            panel_esc = panel_json.replace('"', "\\\""),
            panel_len = panel_json.len(),
        );

        let manifest = PluginManifest {
            abi_version: ZEUS_PLUGIN_ABI_VERSION,
            name: "sdk-test".into(),
            version: "1.0.0".into(),
            role: PluginRole::Deobfuscator,
            capabilities: BTreeSet::from([
                PluginCapability::WriteAnnotations,
                PluginCapability::DeobfuscateIr,
                PluginCapability::RenderUiPanel,
            ]),
            limits: PluginResourceLimits::default(),
        };
        let res = WasmPluginHost::run(
            sdk_wat.as_bytes(),
            &manifest,
            Arc::clone(&doc),
            Arc::clone(&types),
            "run",
            &[],
        )
        .unwrap();
        assert_eq!(res.return_value, Some(-1));
        assert_eq!(res.denied_capabilities, vec!["write_patches"]);
        assert_eq!(res.mutations.len(), 1);
        assert_eq!(res.deobf_rules.len(), 1);
        assert_eq!(res.ui_panels.len(), 1);

        // 2. Linear memory limit rejected (100 pages = 6.4 MiB > 1 MiB cap)
        let big_mem_wat = r#"(module (memory (export "memory") 100) (func (export "run") (result i32) (i32.const 0)))"#;
        let mut tight = manifest.clone();
        tight.limits.max_memory_bytes = 512 * 1024;
        assert!(
            WasmPluginHost::run(
                big_mem_wat.as_bytes(),
                &tight,
                Arc::clone(&doc),
                Arc::clone(&types),
                "run",
                &[],
            )
            .is_err()
        );

        // 3. ABI version mismatch rejected
        let bad_abi_wat = r#"(module (func (export "zeus_abi_version") (result i32) (i32.const 1)) (func (export "run") (result i32) (i32.const 0)))"#;
        let err = WasmPluginHost::run(
            bad_abi_wat.as_bytes(),
            &manifest,
            Arc::clone(&doc),
            Arc::clone(&types),
            "run",
            &[],
        )
        .unwrap_err();
        assert!(err.contains("ABI version 1"), "{err}");

        // 4. Custom loader plugin builds valid Analysis
        let loader_json = r#"{"name":"zbin_seg","format":"ZBIN","architecture":"Arm64","entry":4096,"segments":[{"name":"text","virtual_address":4096,"file_offset":0,"file_size":8,"virtual_size":8,"executable":true,"data_hex":"400580d2c0035fd6"}],"symbols":[{"name":"zbin_entry","address":4096,"is_function":true}]}"#;
        let loader_wat = format!(
            r#"
            (module
              (import "env" "zeus_register_loader" (func $reg (param i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{}")
              (func (export "run") (result i32)
                (call $reg (i32.const 0) (i32.const {}))))
            "#,
            loader_json.replace('"', "\\\""),
            loader_json.len()
        );
        let loader_manifest = PluginManifest {
            abi_version: ZEUS_PLUGIN_ABI_VERSION,
            name: "zbin-loader".into(),
            version: "1.0.0".into(),
            role: PluginRole::Loader,
            capabilities: BTreeSet::from([PluginCapability::RegisterLoader]),
            limits: PluginResourceLimits::default(),
        };
        let lres = WasmPluginHost::run(
            loader_wat.as_bytes(),
            &loader_manifest,
            doc,
            types,
            "run",
            &[],
        )
        .unwrap();
        assert_eq!(lres.return_value, Some(0));
        assert_eq!(lres.loader_images.len(), 1);
        let custom_analysis =
            build_analysis_from_loader_image(&lres.loader_images[0], &[]).unwrap();
        assert!(custom_analysis.function(4096).is_some());

        // 5. In-pass ZirTransform emission via zeus_emit_ir_transform
        let xform_json = r#"{"kind":"prune_branch","address":4096,"taken":false}"#;
        let xform_wat = format!(
            r#"
            (module
              (import "env" "zeus_emit_ir_transform" (func $xf (param i32 i32) (result i32)))
              (memory (export "memory") 1)
              (data (i32.const 0) "{}")
              (func (export "run") (result i32)
                (call $xf (i32.const 0) (i32.const {}))))
            "#,
            xform_json.replace('"', "\\\""),
            xform_json.len()
        );
        let xres = WasmPluginHost::run(
            xform_wat.as_bytes(),
            &manifest,
            Arc::new(Document::sample().unwrap()),
            Arc::new(TypeLibrary::default()),
            "run",
            &[],
        )
        .unwrap();
        assert_eq!(xres.return_value, Some(0));
        assert_eq!(
            xres.ir_transforms,
            vec![ZirTransform::PruneBranch {
                address: 4096,
                taken: false,
            }]
        );
    }

    #[test]
    fn wasm_decryptor_recovers_xor_payload_and_enforces_fuel() {
        let dec_wat = r#"
        (module
          (memory (export "memory") 2)
          (global $heap (mut i32) (i32.const 1024))
          (func (export "alloc") (param $n i32) (result i32) (local $p i32)
            global.get $heap local.set $p
            global.get $heap local.get $n i32.add global.set $heap
            local.get $p)
          (func (export "decrypt") (param $ptr i32) (param $len i32) (param $kptr i32) (param $klen i32) (result i32)
            (local $i i32) (local $b i32) (local $kb i32)
            block $done
              loop $next
                local.get $i local.get $len i32.ge_u br_if $done
                local.get $ptr local.get $i i32.add i32.load8_u local.set $b
                local.get $kptr local.get $i local.get $klen i32.rem_u i32.add i32.load8_u local.set $kb
                local.get $ptr local.get $i i32.add
                local.get $b local.get $kb i32.xor
                i32.store8
                local.get $i i32.const 1 i32.add local.set $i
                br $next
              end
            end
            local.get $len))
        "#;
        let plain = b"FAB11BAF_IL2CPP_PAYLOAD";
        let key = b"\x5A\xA5\x33";
        let enc: Vec<u8> = plain
            .iter()
            .enumerate()
            .map(|(i, &b)| b ^ key[i % key.len()])
            .collect();
        let dec = run_wasm_decryptor(
            dec_wat.as_bytes(),
            "decrypt",
            &enc,
            Some(key),
            1_000_000,
            4 * 1024 * 1024,
        )
        .expect("wasm decrypt");
        assert_eq!(dec, plain);

        // Fuel exhaustion trap
        assert!(
            run_wasm_decryptor(
                dec_wat.as_bytes(),
                "decrypt",
                &enc,
                Some(key),
                5,
                4 * 1024 * 1024,
            )
            .is_err()
        );
    }

    #[test]
    fn wasm_certify_oracle_supports_simd128() {
        let wat_src = r#"
          (module
            (func (export "simd_add_lane0") (param i32 i32) (result i32)
              (i32x4.extract_lane 0
                (i32x4.add
                  (i32x4.splat (local.get 0))
                  (i32x4.splat (local.get 1))))))
        "#;
        let oracle = WasmCertifyOracle::from_bytes(wat_src.as_bytes()).expect("simd128 oracle");
        let outcomes = oracle
            .run_export_vectors(
                "simd_add_lane0",
                &[WasmOracleValKind::I32, WasmOracleValKind::I32],
                &[WasmOracleValKind::I32],
                &[vec![19, 23]],
                100_000,
                0,
            )
            .expect("run simd128 export");
        assert_eq!(outcomes.len(), 1);
        match outcomes[0] {
            WasmOracleOutcome::Ok { ret_bits, .. } => assert_eq!(ret_bits, 42),
            other => panic!("unexpected outcome: {other:?}"),
        }
    }
}

/// Scalar value kinds supported by [`WasmCertifyOracle`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WasmOracleValKind {
    I32,
    I64,
    F32,
    F64,
}

impl WasmOracleValKind {
    fn matches_val_type(self, vt: ValType) -> bool {
        matches!(
            (self, vt),
            (Self::I32, ValType::I32)
                | (Self::I64, ValType::I64)
                | (Self::F32, ValType::F32)
                | (Self::F64, ValType::F64)
        )
    }

    fn to_wasmi_val(self, raw_bits: u64) -> Val {
        match self {
            Self::I32 => Val::I32(raw_bits as i32),
            Self::I64 => Val::I64(raw_bits as i64),
            Self::F32 => Val::F32(F32::from_bits(raw_bits as u32)),
            Self::F64 => Val::F64(F64::from_bits(raw_bits)),
        }
    }

    fn default_wasmi_val(self) -> Val {
        self.to_wasmi_val(0)
    }

    fn extract_canon_bits(self, val: &Val) -> Result<u64, String> {
        match (self, val) {
            (Self::I32, Val::I32(v)) => Ok(u64::from(*v as u32)),
            (Self::I64, Val::I64(v)) => Ok(*v as u64),
            (Self::F32, Val::F32(v)) => Ok(u64::from(canon_f32_bits(v.to_bits()))),
            (Self::F64, Val::F64(v)) => Ok(canon_f64_bits(v.to_bits())),
            (expected, got) => Err(format!(
                "wasm return type mismatch: expected {expected:?}, got {got:?}"
            )),
        }
    }
}

/// Outcome of executing a single input vector inside [`WasmCertifyOracle`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum WasmOracleOutcome {
    Ok {
        ret_bits: u64,
        ret_bits_hi: Option<u64>,
        mem_hash: u64,
    },
    Trap {
        host_import_called: bool,
        fuel_exhausted: bool,
    },
}

#[derive(Default)]
struct CertifyOracleState {
    limits: StoreLimits,
    host_import_called: bool,
}

fn canon_f32_bits(bits: u32) -> u32 {
    if (bits & 0x7f80_0000) == 0x7f80_0000 && (bits & 0x007f_ffff) != 0 {
        0x7fc0_0000
    } else {
        bits
    }
}

fn canon_f64_bits(bits: u64) -> u64 {
    if (bits & 0x7ff0_0000_0000_0000) == 0x7ff0_0000_0000_0000
        && (bits & 0x000f_ffff_ffff_ffff) != 0
    {
        0x7ff8_0000_0000_0000
    } else {
        bits
    }
}

fn fnv1a_64_bytes(bytes: &[u8]) -> u64 {
    let mut acc = 0xcbf2_9ce4_8422_2325u64;
    for &b in bytes {
        acc ^= u64::from(b);
        acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
    }
    acc
}

/// Safe, sandboxed, fuel-bounded WebAssembly execution oracle built on pure-Rust `wasmi`.
///
/// Executes the raw `.wasm` module directly (completely independent of `zeus-ir` lifting)
/// with zero ambient host imports/WASI and a strict memory cap per vector.
pub struct WasmCertifyOracle {
    engine: Engine,
    module: Module,
    has_non_func_imports: bool,
}

impl WasmCertifyOracle {
    pub fn from_bytes(wasm_bytes: &[u8]) -> Result<Self, String> {
        let mut config = Config::default();
        config.consume_fuel(true);
        config.wasm_simd(true);
        let engine = Engine::new(&config);
        let module = Module::new(&engine, wasm_bytes)
            .map_err(|e| format!("wasmi module compile failed: {e}"))?;
        let has_non_func_imports = module
            .imports()
            .any(|imp| !matches!(imp.ty(), ExternType::Func(_)));
        Ok(Self {
            engine,
            module,
            has_non_func_imports,
        })
    }

    pub fn has_non_func_imports(&self) -> bool {
        self.has_non_func_imports
    }

    fn instantiate_fresh(
        &self,
        fuel: u64,
    ) -> Result<(Store<CertifyOracleState>, Instance), String> {
        if self.has_non_func_imports {
            return Err("requires_host_imports".to_owned());
        }
        let limits = StoreLimitsBuilder::new()
            .memory_size(16 * 1024 * 1024)
            .instances(2)
            .tables(4)
            .build();
        let mut store = Store::new(
            &self.engine,
            CertifyOracleState {
                limits,
                host_import_called: false,
            },
        );
        store.limiter(|state| &mut state.limits);
        store
            .set_fuel(fuel)
            .map_err(|e| format!("wasmi set_fuel failed: {e}"))?;
        let mut linker = <Linker<CertifyOracleState>>::new(&self.engine);
        for imp in self.module.imports() {
            let ExternType::Func(func_ty) = imp.ty().clone() else {
                return Err("requires_host_imports".to_owned());
            };
            linker
                .func_new(
                    imp.module(),
                    imp.name(),
                    func_ty,
                    |mut caller: Caller<'_, CertifyOracleState>, _params, _results| {
                        caller.data_mut().host_import_called = true;
                        Err(wasmi::Error::new("requires_host_imports"))
                    },
                )
                .map_err(|e| format!("wasmi import stub failed: {e}"))?;
        }
        match linker.instantiate_and_start(&mut store, &self.module) {
            Ok(instance) => Ok((store, instance)),
            Err(err) => {
                if store.data().host_import_called {
                    Err("requires_host_imports".to_owned())
                } else {
                    Err(format!("wasmi instantiate failed: {err}"))
                }
            }
        }
    }

    pub fn initial_memory_snapshot(
        &self,
        max_bytes: usize,
        fuel: u64,
    ) -> Result<Option<Vec<u8>>, String> {
        let (store, instance) = self.instantiate_fresh(fuel)?;
        let Some(memory) = instance.get_memory(&store, "memory") else {
            return Ok(None);
        };
        let data = memory.data(&store);
        if data.len() > max_bytes {
            return Err("wasm_memory_exceeds_snapshot_cap".to_owned());
        }
        Ok(Some(data.to_vec()))
    }

    pub fn run_export_vectors(
        &self,
        export_name: &str,
        params: &[WasmOracleValKind],
        results: &[WasmOracleValKind],
        vectors: &[Vec<u64>],
        fuel_per_vector: u64,
        mem_hash_len: usize,
    ) -> Result<Vec<WasmOracleOutcome>, String> {
        if self.has_non_func_imports {
            return Err("requires_host_imports".to_owned());
        }
        if results.len() > 2 {
            return Err("wasm_multivalue_unsupported".to_owned());
        }
        let mut outcomes = Vec::with_capacity(vectors.len());
        for vec_args in vectors {
            if vec_args.len() != params.len() {
                return Err(format!(
                    "wasm vector arity mismatch for `{export_name}`: expected {}, got {}",
                    params.len(),
                    vec_args.len()
                ));
            }
            let (mut store, instance) = self.instantiate_fresh(fuel_per_vector)?;
            let func = instance
                .get_func(&store, export_name)
                .ok_or_else(|| format!("wasm export `{export_name}` not found"))?;
            let ty = func.ty(&store);
            if ty.params().len() != params.len()
                || !params
                    .iter()
                    .zip(ty.params().iter())
                    .all(|(k, vt)| k.matches_val_type(*vt))
            {
                return Err(format!(
                    "wasm parameter signature mismatch for `{export_name}`"
                ));
            }
            if ty.results().len() != results.len()
                || !results
                    .iter()
                    .zip(ty.results().iter())
                    .all(|(k, vt)| k.matches_val_type(*vt))
            {
                return Err(format!(
                    "wasm return signature mismatch for `{export_name}`"
                ));
            }
            let inputs: Vec<Val> = params
                .iter()
                .zip(vec_args.iter())
                .map(|(k, &bits)| k.to_wasmi_val(bits))
                .collect();
            let mut outputs: Vec<Val> = results
                .iter()
                .copied()
                .map(WasmOracleValKind::default_wasmi_val)
                .collect();
            match func.call(&mut store, &inputs, &mut outputs) {
                Ok(()) => {
                    let ret_bits = match (results.first(), outputs.first()) {
                        (Some(&k), Some(v)) => k.extract_canon_bits(v)?,
                        (None, _) => 0,
                        _ => return Err("wasm call returned unexpected empty output".to_owned()),
                    };
                    let ret_bits_hi = match (results.get(1), outputs.get(1)) {
                        (Some(&k), Some(v)) => Some(k.extract_canon_bits(v)?),
                        (None, _) => None,
                        _ => {
                            return Err(
                                "wasm call returned unexpected missing second output".to_owned()
                            );
                        }
                    };
                    let mem_hash = if mem_hash_len > 0 {
                        if let Some(memory) = instance.get_memory(&store, "memory") {
                            let data = memory.data(&store);
                            let n = data.len().min(mem_hash_len);
                            fnv1a_64_bytes(&data[..n])
                        } else {
                            fnv1a_64_bytes(&[])
                        }
                    } else {
                        fnv1a_64_bytes(&[])
                    };
                    outcomes.push(WasmOracleOutcome::Ok {
                        ret_bits,
                        ret_bits_hi,
                        mem_hash,
                    });
                }
                Err(err) => {
                    let host_import_called = store.data().host_import_called;
                    let fuel_exhausted =
                        matches!(err.as_trap_code(), Some(wasmi::TrapCode::OutOfFuel))
                            || store.get_fuel().ok() == Some(0);
                    outcomes.push(WasmOracleOutcome::Trap {
                        host_import_called,
                        fuel_exhausted,
                    });
                }
            }
        }
        Ok(outcomes)
    }
}
