//! Implementations for the Phase 6 pure-Rust RE suite MCP tools.

use crate::evidence::{self, ToolResult};
use serde::Deserialize;
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::Path;
use std::sync::Arc;
use zeus_analysis::{
    bindiff::diff_analyses,
    document::{Document, Selection},
    signatures::{SignatureRule, scan_signatures},
    yara,
};
use zeus_arch::encode::{assemble_line, nop_sled};
use zeus_core::patch::PatchLayer;
use zeus_decompiler::decompile_ssa;
use zeus_dynamic::{
    GdbRspClient, Interval, TaintSource, analyze_intervals, analyze_taint_on_analysis,
    decode_g_packet, emulate_analysis_function, lift_analysis_function, native_platform_info,
    parse_target_xml_registers,
};
use zeus_firmware::{chi_square, decompile_dtb_to_dts, extract_recursive, triage_bytes};
use zeus_formats::patch_export::build_patched_binary;
use zeus_script::{DEFAULT_FUEL, WasmPlugin, ZeusScript};
use zeus_types::{TypeLibrary, compute_layout};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct YaraArgs {
    #[serde(default)]
    pub rule: Option<String>,
}

pub(crate) fn run_yara(document: &Document, args: YaraArgs) -> ToolResult {
    let analysis = &document.analysis;
    let hits = match args
        .rule
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    {
        Some(rule) => yara::scan_custom(&analysis.bytes, Some(&analysis.layout), rule)?,
        None => analysis.scan_yara_builtin()?,
    };
    Ok(json!({
        "mode": if args.rule.is_some() { "custom" } else { "builtin" },
        "hit_count": hits.len(),
        "hits": hits
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignaturesArgs {
    #[serde(default)]
    pub pattern: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub max_hits: Option<usize>,
    #[serde(default)]
    pub pat_source: Option<String>,
    #[serde(default)]
    pub flirt: Option<bool>,
    #[serde(default)]
    pub apply_flirt: Option<bool>,
}

pub(crate) fn run_signatures(
    document: &mut Arc<Document>,
    revision: &mut u64,
    cached_code: &mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
    args: SignaturesArgs,
) -> ToolResult {
    let limit = args.max_hits.unwrap_or(256).clamp(1, 2048);
    let hits = if let Some(pat) = args.pattern.as_deref() {
        let rule = SignatureRule::parse(args.name.as_deref().unwrap_or("custom"), "custom", pat)?;
        scan_signatures(
            &document.analysis.bytes,
            Some(&document.analysis.layout),
            &[rule],
            limit,
        )
    } else {
        document.analysis.scan_signatures_builtin()
    };
    let run_flirt = args.pat_source.is_some()
        || args.flirt.unwrap_or(false)
        || args.apply_flirt.unwrap_or(false);
    if !run_flirt {
        return Ok(json!({
            "fingerprint": document.analysis.fingerprint,
            "hit_count": hits.len(),
            "hits": hits
        }));
    }
    let patterns = match args.pat_source.as_deref() {
        Some(src) => zeus_analysis::flirt::parse_pat_file(src)?,
        None => zeus_analysis::flirt::builtin_flirt_patterns(),
    };
    let flirt_hits =
        zeus_analysis::flirt::match_flirt_patterns(&document.analysis, &patterns, limit);
    let mut flirt_applied = 0usize;
    if args.apply_flirt.unwrap_or(false) && !flirt_hits.is_empty() {
        flirt_applied = Arc::make_mut(document)
            .analysis
            .apply_flirt_names(&flirt_hits);
        if flirt_applied > 0 {
            *revision += 1;
            *cached_code = None;
        }
    }
    Ok(json!({
        "fingerprint": document.analysis.fingerprint,
        "hit_count": hits.len(),
        "hits": hits,
        "flirt_hit_count": flirt_hits.len(),
        "flirt_applied": flirt_applied,
        "flirt_hits": flirt_hits
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TypesArgs {
    pub action: String,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub type_name: Option<String>,
}

pub(crate) fn run_types(
    document: &Document,
    types: &mut TypeLibrary,
    args: TypesArgs,
) -> ToolResult {
    match args.action.as_str() {
        "load" => {
            let source = args
                .header
                .as_deref()
                .ok_or("Provide `header` C declaration source text when action is 'load'.")?;
            let loaded = types.load_c_header(source)?;
            Ok(json!({
                "action": "load",
                "loaded_count": loaded,
                "total_types": types.definitions.len(),
                "total_functions": types.functions.len()
            }))
        }
        "list" => {
            let type_names: Vec<&String> = types.definitions.keys().collect();
            let func_names: Vec<&String> = types.functions.keys().collect();
            Ok(json!({
                "action": "list",
                "types": type_names,
                "functions": func_names
            }))
        }
        "layout" => {
            let name = args
                .type_name
                .as_deref()
                .ok_or("Provide `type_name` when action is 'layout'.")?;
            let ty = types.get(name).ok_or_else(|| {
                format!("Type '{name}' is not defined in the session type library.")
            })?;
            let ptr_bytes = u64::from(document.analysis.layout.architecture.bits() / 8).max(4);
            let layout = compute_layout(ty, types, ptr_bytes)?;
            Ok(json!({
                "action": "layout",
                "type_name": name,
                "pointer_bytes": ptr_bytes,
                "layout": layout
            }))
        }
        other => Err(format!(
            "Unknown types action '{other}'. Use 'load', 'list', or 'layout'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecompileSsaArgs {
    pub location: String,
}

pub(crate) fn run_decompile_ssa(
    document: &Document,
    types: &TypeLibrary,
    address: u64,
) -> ToolResult {
    let analysis = &document.analysis;
    let func = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let res = decompile_ssa(analysis, func.start, Some(types))?;
    let lines: Vec<Value> = res
        .pseudocode
        .lines
        .iter()
        .enumerate()
        .map(|(idx, line)| {
            json!({
                "line": idx + 1,
                "text": format!("{}{}", "    ".repeat(line.indent), line.text),
                "address": (line.address != 0).then(|| format!("0x{:X}", line.address)),
                "file_offset": (line.address != 0).then(|| analysis.layout.file_offset(line.address)).flatten(),
                "needs_review": matches!(line.kind, zeus_decompiler::LineKind::Review)
            })
        })
        .collect();
    Ok(json!({
        "function": func.name,
        "address": format!("0x{:X}", func.start),
        "signature": res.signature,
        "zir_instructions_before": res.zir_instructions_before,
        "zir_instructions_after": res.zir_instructions_after,
        "ssa_folded": res.ssa_folded,
        "ssa_eliminated": res.ssa_eliminated,
        "lines": lines
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DiffArgs {
    pub other_path: String,
    #[serde(default)]
    pub max_functions: Option<usize>,
}

pub(crate) fn run_diff(document: &Document, args: DiffArgs) -> ToolResult {
    let other_path = Path::new(&args.other_path);
    let other_doc = Document::read(other_path, Selection::default(), true, &mut |_| {})?;
    let mut diff = diff_analyses(&document.analysis, &other_doc.analysis);
    let cap = args.max_functions.unwrap_or(100).clamp(1, 2000);
    let truncated = diff.functions.len() > cap;
    diff.functions.truncate(cap);
    Ok(json!({
        "before_title": document.title,
        "after_title": other_doc.title,
        "before_sha256": diff.before_sha256,
        "after_sha256": diff.after_sha256,
        "identical": diff.identical,
        "modified": diff.modified,
        "added": diff.added,
        "removed": diff.removed,
        "truncated": truncated,
        "functions": diff.functions
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct FirmwareExtractArgs {
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub dtb_offset: Option<usize>,
}

pub(crate) fn run_firmware_extract(document: &Document, args: FirmwareExtractArgs) -> ToolResult {
    let bytes = &document.analysis.bytes;
    let depth = args.max_depth.unwrap_or(4).clamp(1, 8);
    let budget = args
        .max_bytes
        .unwrap_or(16 * 1024 * 1024)
        .clamp(4096, 64 * 1024 * 1024);
    let tree = extract_recursive(document.title.clone(), bytes, depth, budget);
    let triage = triage_bytes(bytes, 128);
    let chi = chi_square(bytes);
    let dts = if let Some(offset) = args.dtb_offset {
        if offset >= bytes.len() {
            return Err("`dtb_offset` exceeds file length.".into());
        }
        Some(decompile_dtb_to_dts(&bytes[offset..])?)
    } else {
        None
    };
    Ok(json!({
        "chi_square": chi,
        "triage_count": triage.len(),
        "triage": triage,
        "extraction_tree": tree,
        "dts": dts
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct EmulateArgs {
    pub location: String,
    #[serde(default)]
    pub registers: BTreeMap<String, Value>,
    #[serde(default)]
    pub memory: Vec<MemorySeed>,
    #[serde(default)]
    pub max_steps: Option<u64>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemorySeed {
    pub address: String,
    pub hex: String,
}

fn parse_u64_val(v: &Value) -> Result<u64, String> {
    if let Some(n) = v.as_u64() {
        return Ok(n);
    }
    if let Some(s) = v.as_str() {
        let trimmed = s.trim();
        if let Some(hex) = trimmed
            .strip_prefix("0x")
            .or_else(|| trimmed.strip_prefix("0X"))
        {
            return u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex integer '{s}'."));
        }
        return trimmed
            .parse::<u64>()
            .map_err(|_| format!("Invalid integer '{s}'."));
    }
    Err("Register values must be unsigned integers or hex strings.".into())
}

fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
    let clean: String = hex.chars().filter(|c| !c.is_whitespace()).collect();
    if !clean.len().is_multiple_of(2) {
        return Err("Hex byte string must have an even number of hex digits.".into());
    }
    let mut out = Vec::with_capacity(clean.len() / 2);
    let (pairs, _) = clean.as_bytes().as_chunks::<2>();
    for pair in pairs {
        let s = std::str::from_utf8(pair).map_err(|_| "Non-ASCII hex.")?;
        let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'."))?;
        out.push(b);
    }
    Ok(out)
}

pub(crate) fn run_emulate(document: &Document, address: u64, args: EmulateArgs) -> ToolResult {
    let mut regs = BTreeMap::new();
    for (k, v) in &args.registers {
        regs.insert(k.clone(), parse_u64_val(v)?);
    }
    let mut mem = Vec::new();
    for seed in &args.memory {
        let addr = evidence::address(&seed.address)?;
        let bytes = decode_hex_bytes(&seed.hex)?;
        mem.push((addr, bytes));
    }
    let max_steps = args.max_steps.unwrap_or(50_000).clamp(1, 2_000_000);
    let res = emulate_analysis_function(&document.analysis, address, &regs, &mem, max_steps)?;
    Ok(json!({
        "stop_reason": res.stop_reason,
        "return_value": format!("0x{:X}", res.return_value),
        "return_value_dec": res.return_value,
        "steps_executed": res.steps_executed,
        "unlifted_steps": res.unlifted_steps,
        "final_pc": format!("0x{:X}", res.final_state.pc),
        "registers": res.final_state.registers,
        "recovered_strings": res.recovered_strings.iter().map(|(a, s)| json!({
            "address": format!("0x{a:X}"),
            "text": s
        })).collect::<Vec<_>>(),
        "written_ranges_count": res.written_ranges.len()
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaintArgs {
    pub location: String,
    pub sources: Vec<TaintSourceArg>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TaintSourceArg {
    pub location: String,
    pub label: String,
}

pub(crate) fn run_taint(document: &Document, address: u64, args: TaintArgs) -> ToolResult {
    let sources: Vec<TaintSource> = args
        .sources
        .into_iter()
        .map(|s| TaintSource {
            location: s.location,
            label: s.label,
        })
        .collect();
    let taint_report = analyze_taint_on_analysis(&document.analysis, address, &sources)?;
    let func = lift_analysis_function(&document.analysis, address)?;
    let intervals = analyze_intervals(&func, &BTreeMap::<String, Interval>::new());
    Ok(json!({
        "taint": taint_report,
        "opaque_predicates": intervals.opaque_predicates
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PatchArgs {
    pub action: String,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub file_offset: Option<usize>,
    #[serde(default)]
    pub assembly: Option<String>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub id: Option<u64>,
    #[serde(default)]
    pub enabled: Option<bool>,
    #[serde(default)]
    pub description: Option<String>,
}

pub(crate) fn run_patch(
    document: &Document,
    patches: &mut PatchLayer,
    resolved_addr: Option<u64>,
    args: PatchArgs,
) -> ToolResult {
    let analysis = &document.analysis;
    match args.action.as_str() {
        "list" => Ok(json!({
            "action": "list",
            "active_count": patches.active_count(),
            "patches": patches.patches()
        })),
        "assemble" => {
            let addr = resolved_addr.ok_or("Provide `location` when action is 'assemble'.")?;
            let asm = args
                .assembly
                .as_deref()
                .ok_or("Provide `assembly` text when action is 'assemble'.")?;
            let offset = analysis
                .layout
                .file_offset(addr)
                .ok_or("Target address is not file-backed.")?;
            let bytes = assemble_line(analysis.layout.architecture, addr, asm)?;
            let desc = args.description.unwrap_or_else(|| format!("asm: {asm}"));
            let id = patches.record(&analysis.bytes, offset, Some(addr), bytes.clone(), desc)?;
            Ok(json!({
                "action": "assemble",
                "id": id,
                "address": format!("0x{addr:X}"),
                "file_offset": offset,
                "bytes": bytes
            }))
        }
        "nop" => {
            let addr = resolved_addr.ok_or("Provide `location` when action is 'nop'.")?;
            let idx = analysis
                .instruction_index(addr)
                .ok_or("No decoded instruction at that address.")?;
            let insn_size = usize::from(analysis.instructions[idx].size);
            let offset = analysis
                .layout
                .file_offset(addr)
                .ok_or("Target address is not file-backed.")?;
            let bytes = nop_sled(analysis.layout.architecture, insn_size)?;
            let id = patches.record(
                &analysis.bytes,
                offset,
                Some(addr),
                bytes.clone(),
                format!("nop ({insn_size} B)"),
            )?;
            Ok(json!({
                "action": "nop",
                "id": id,
                "address": format!("0x{addr:X}"),
                "file_offset": offset,
                "bytes": bytes
            }))
        }
        "hex" => {
            let hex = args
                .hex
                .as_deref()
                .ok_or("Provide `hex` bytes when action is 'hex'.")?;
            let bytes = decode_hex_bytes(hex)?;
            let (offset, addr) = match (args.file_offset, resolved_addr) {
                (Some(off), a) => (off, a.or_else(|| analysis.layout.address_at(off))),
                (None, Some(a)) => (
                    analysis
                        .layout
                        .file_offset(a)
                        .ok_or("Target address is not file-backed.")?,
                    Some(a),
                ),
                (None, None) => {
                    return Err("Provide `location` or `file_offset` for 'hex'.".into());
                }
            };
            let desc = args.description.unwrap_or_else(|| format!("hex: {hex}"));
            let id = patches.record(&analysis.bytes, offset, addr, bytes.clone(), desc)?;
            Ok(json!({
                "action": "hex",
                "id": id,
                "file_offset": offset,
                "bytes": bytes
            }))
        }
        "toggle" => {
            let id = args.id.ok_or("Provide patch `id` for 'toggle'.")?;
            let enabled = args
                .enabled
                .ok_or("Provide `enabled` boolean for 'toggle'.")?;
            let ok = patches.set_enabled(id, enabled);
            Ok(json!({ "action": "toggle", "id": id, "enabled": enabled, "updated": ok }))
        }
        "remove" => {
            let id = args.id.ok_or("Provide patch `id` for 'remove'.")?;
            let removed = patches.remove(id).is_some();
            Ok(json!({ "action": "remove", "id": id, "removed": removed }))
        }
        "preview" => {
            let (_, report) = build_patched_binary(&analysis.bytes, patches);
            Ok(json!({
                "action": "preview",
                "report": report
            }))
        }
        other => Err(format!(
            "Unknown patch action '{other}'. Use 'list', 'assemble', 'nop', 'hex', 'toggle', 'remove', or 'preview'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ScriptArgs {
    #[serde(default)]
    pub language: Option<String>,
    pub source: String,
    #[serde(default)]
    pub func: Option<String>,
    #[serde(default)]
    pub max_operations: Option<u64>,
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn run_script(
    document: &mut Arc<Document>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    types: &mut TypeLibrary,
    patches: &mut PatchLayer,
    original_bytes: &[u8],
    revision: &mut u64,
    cached_code: &mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
    args: ScriptArgs,
) -> ToolResult {
    let lang = args.language.as_deref().unwrap_or("rhai");
    match lang {
        "rhai" => {
            let mut engine = ZeusScript::with_types(Arc::clone(document), Arc::new(types.clone()));
            if let Some(ops) = args.max_operations {
                engine.set_max_operations(ops);
            }
            let res = engine.run(&args.source)?;
            let mut applied = 0_usize;
            let mut sync_patches = false;
            let prev_ranges = patches.active_ranges();
            let arch = document.analysis.layout.architecture;
            for mutation in &res.mutations {
                match mutation.clone() {
                    zeus_script::ScriptMutation::Rename { address, name } => {
                        let entry = notes.entry(address).or_default();
                        entry.label = name.clone();
                        if entry.is_empty() {
                            notes.remove(&address);
                        }
                        Arc::make_mut(document)
                            .analysis
                            .rename_symbol(address, name);
                        applied += 1;
                    }
                    zeus_script::ScriptMutation::SetComment { address, note } => {
                        let entry = notes.entry(address).or_default();
                        entry.note = note;
                        if entry.is_empty() {
                            notes.remove(&address);
                        }
                        applied += 1;
                    }
                    zeus_script::ScriptMutation::SetBookmark {
                        address,
                        bookmarked,
                    } => {
                        let entry = notes.entry(address).or_default();
                        entry.bookmarked = bookmarked;
                        if entry.is_empty() {
                            notes.remove(&address);
                        }
                        applied += 1;
                    }
                    zeus_script::ScriptMutation::PatchBytes {
                        file_offset,
                        address,
                        bytes,
                        description,
                    } => {
                        if patches
                            .record(original_bytes, file_offset, address, bytes, description)
                            .is_ok()
                        {
                            sync_patches = true;
                            applied += 1;
                        }
                    }
                    zeus_script::ScriptMutation::PatchAsm { address, asm } => {
                        if let Ok(bytes) = assemble_line(arch, address, &asm)
                            && let Some(off) = document.analysis.layout.file_offset(address)
                            && patches
                                .record(
                                    original_bytes,
                                    off,
                                    Some(address),
                                    bytes,
                                    format!("script asm: {asm}"),
                                )
                                .is_ok()
                        {
                            sync_patches = true;
                            applied += 1;
                        }
                    }
                    zeus_script::ScriptMutation::DefineTypes { c_header } => {
                        if types.load_c_header(&c_header).is_ok() {
                            applied += 1;
                        }
                    }
                    zeus_script::ScriptMutation::CreateFunction { address, name } => {
                        if Arc::make_mut(document)
                            .analysis
                            .define_code(address, 512, name)
                        {
                            applied += 1;
                        }
                    }
                }
            }
            if sync_patches {
                let mut changed = prev_ranges;
                changed.extend(patches.active_ranges());
                let patched: Arc<[u8]> = if patches.active_ranges().is_empty() {
                    Arc::from(original_bytes.to_vec())
                } else {
                    Arc::from(patches.apply_to(original_bytes))
                };
                Arc::make_mut(document)
                    .analysis
                    .redecode_patched(patched, &changed);
            }
            if applied > 0 {
                *revision += 1;
                *cached_code = None;
            }
            Ok(json!({
                "language": "rhai",
                "stdout": res.stdout,
                "return_value": res.return_value,
                "mutations": res.mutations,
                "applied_mutations": applied,
                "mapping_revision": *revision
            }))
        }
        "wat" => {
            let fuel = args.max_operations.unwrap_or(DEFAULT_FUEL);
            let mut plugin = WasmPlugin::load(args.source.as_bytes(), fuel)?;
            let func = args.func.as_deref().unwrap_or("analyze");
            let value = plugin.analyze_bytes(func, &document.analysis.bytes)?;
            Ok(json!({
                "language": "wat",
                "func": func,
                "result": value,
                "logs": plugin.logs(),
                "fuel_consumed": plugin.fuel_consumed(),
                "applied_mutations": 0,
                "mapping_revision": *revision
            }))
        }
        other => Err(format!(
            "Unsupported script language '{other}'. Use 'rhai' or 'wat'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DebugGdbArgs {
    pub host_port: String,
    #[serde(default)]
    pub endian: Option<String>,
    #[serde(default)]
    pub step: Option<bool>,
    #[serde(default)]
    pub memory_address: Option<String>,
    #[serde(default)]
    pub memory_length: Option<usize>,
}

pub(crate) fn run_debug_info() -> ToolResult {
    serde_json::to_value(native_platform_info()).map_err(|e| e.to_string())
}

pub(crate) fn run_debug_gdb(args: DebugGdbArgs) -> ToolResult {
    let target = args.host_port.trim();
    if target.is_empty() {
        return Err("Provide `host_port` such as `127.0.0.1:1234`.".into());
    }
    let endian = match args
        .endian
        .as_deref()
        .map(str::to_ascii_lowercase)
        .as_deref()
    {
        Some("big") => zeus_core::arch::Endian::Big,
        _ => zeus_core::arch::Endian::Little,
    };
    let mut client = GdbRspClient::connect(target, std::time::Duration::from_secs(3))?;
    let supported = client.query_supported().unwrap_or_default();
    let target_regs = client
        .read_target_xml()
        .and_then(|xml| parse_target_xml_registers(&xml))
        .unwrap_or_default();
    let step_reply = if args.step.unwrap_or(false) {
        Some(client.single_step()?)
    } else {
        None
    };
    let raw_regs = client.read_registers()?;
    let cpu = if !target_regs.is_empty() {
        decode_g_packet(&raw_regs, &target_regs, endian)
    } else {
        let mut registers = BTreeMap::new();
        for (idx, chunk) in raw_regs.as_chunks::<8>().0.iter().enumerate() {
            let val = if endian == zeus_core::arch::Endian::Big {
                u64::from_be_bytes(*chunk)
            } else {
                u64::from_le_bytes(*chunk)
            };
            registers.insert(format!("r{idx}"), val);
        }
        zeus_dynamic::CpuState { pc: 0, registers }
    };
    let memory = if let Some(addr_str) = args.memory_address.as_deref() {
        let addr = evidence::address(addr_str)?;
        let len = args.memory_length.unwrap_or(64).clamp(1, 4096);
        let bytes = client.read_memory(addr, len)?;
        let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
        let ascii: String = bytes
            .iter()
            .map(|&b| {
                if (0x20..=0x7E).contains(&b) {
                    b as char
                } else {
                    '.'
                }
            })
            .collect();
        Some(json!({
            "address": format!("0x{addr:X}"),
            "length": bytes.len(),
            "hex": hex,
            "ascii": ascii
        }))
    } else {
        None
    };
    let _ = client.detach();
    Ok(json!({
        "host_port": target,
        "supported": supported,
        "target_xml_registers": target_regs.len(),
        "step_reply": step_reply,
        "pc": format!("0x{:X}", cpu.pc),
        "registers": cpu.registers,
        "memory": memory
    }))
}

pub(crate) fn run_metadata(document: &Document) -> ToolResult {
    let meta = &document.analysis.metadata;
    let layout = &document.analysis.layout;
    Ok(json!({
        "format": layout.format,
        "architecture": layout.architecture,
        "subtype": layout.subtype,
        "objc_classes_count": meta.objc_classes.len(),
        "go_functions_count": meta.go_functions.len(),
        "swift_types_count": meta.swift_types.len(),
        "cpp_vtables_count": meta.cpp_vtables.len(),
        "objc_classes": meta.objc_classes.iter().take(200).map(|c| json!({
            "name": c.name,
            "address": format!("0x{:X}", c.address),
            "superclass": c.superclass,
            "methods": c.methods.iter().take(64).map(|(m, imp)| json!({
                "name": m,
                "imp": imp.map(|a| format!("0x{a:X}"))
            })).collect::<Vec<_>>()
        })).collect::<Vec<_>>(),
        "go_functions": meta.go_functions.iter().take(200).map(|(va, name)| json!({
            "address": format!("0x{va:X}"),
            "name": name
        })).collect::<Vec<_>>(),
        "swift_types": meta.swift_types.iter().take(200).collect::<Vec<_>>(),
        "cpp_vtables": meta.cpp_vtables.iter().take(200).map(|(va, name)| json!({
            "address": format!("0x{va:X}"),
            "name": name
        })).collect::<Vec<_>>()
    }))
}
