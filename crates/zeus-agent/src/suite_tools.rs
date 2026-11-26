//! Implementations for the Phase 6 pure-Rust RE suite MCP tools.

use crate::evidence::{self, ToolResult};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeus_analysis::{
    bindiff::diff_analyses,
    document::{Document, Selection},
    signatures::{SignatureRule, scan_signatures},
    yara,
};
use zeus_arch::encode::{assemble_line, nop_sled};
use zeus_core::{arch::Layout, patch::PatchLayer};
use zeus_decompiler::{SsaDecompileResult, add_prototype_fingerprints, decompile_ssa};
use zeus_dynamic::{
    GdbRspClient, Interval, TaintSource, analyze_intervals, analyze_taint_on_analysis,
    decode_g_packet, emulate_analysis_function_with_loader, emulate_analysis_function_with_modules,
    lift_analysis_function, load_windows_dependencies_with_search, load_windows_modules,
    native_platform_info, parse_target_xml_registers,
};
use zeus_firmware::{chi_square, decompile_dtb_to_dts, extract_recursive, triage_bytes};
use zeus_formats::patch_export::preview_patched_source;
use zeus_script::{DEFAULT_FUEL, WasmPlugin, ZeusScript};
use zeus_types::pack::{self, PackTarget};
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
    pub path: Option<String>,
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
        "save_pack" | "load_pack" => {
            let path = args
                .path
                .as_deref()
                .map(Path::new)
                .ok_or("Provide a type pack path.")?;
            let target = PackTarget::from_layout(&document.analysis.layout);
            let mut data = json!({
                "action": args.action,
                "path": path,
                "schema_version": pack::SCHEMA_VERSION,
                "target": target,
            });
            if args.action == "save_pack" {
                let mut library = types.clone();
                if let Some(header) = args.header.as_deref() {
                    let mut declarations = TypeLibrary::default();
                    declarations.load_c_header(header)?;
                    pack::merge(&mut library, declarations)?;
                }
                add_prototype_fingerprints(&document.analysis, &mut library)?;
                pack::save(path, target, &library)?;
                data["type_count"] = json!(library.definitions.len());
                data["prototype_count"] = json!(library.functions.len());
                data["fingerprint_count"] = json!(library.fingerprints.len());
            } else {
                let (revision, incoming) = pack::open_with_revision(path, &target)?;
                data["schema_version"] = json!(revision);
                data["fingerprint_count"] = json!(incoming.fingerprints.len());
                data["loaded_count"] = json!(pack::merge(types, incoming)?);
            }
            Ok(data)
        }
        other => Err(format!(
            "Unknown types action '{other}'. Use 'load', 'list', 'layout', 'save_pack', or 'load_pack'."
        )),
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecompileSsaArgs {
    pub location: String,
    pub memory_page: Option<evidence::Page>,
    pub hir_page: Option<evidence::Page>,
    pub expression_page: Option<evidence::Page>,
    pub exception_page: Option<evidence::Page>,
    pub range_page: Option<evidence::Page>,
    pub virtual_page: Option<evidence::Page>,
    pub type_pack: Option<String>,
}

pub(crate) fn compute_decompile_ssa(
    document: &Document,
    types: &TypeLibrary,
    address: u64,
    type_pack: Option<&str>,
) -> Result<SsaDecompileResult, String> {
    let analysis = &document.analysis;
    let func = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let mut staged;
    let types = if let Some(path) = type_pack {
        let target = PackTarget::from_layout(&analysis.layout);
        let incoming = pack::open(Path::new(path), &target)?;
        staged = types.clone();
        pack::merge(&mut staged, incoming)?;
        &staged
    } else {
        types
    };
    decompile_ssa(analysis, func.start, Some(types))
}

#[derive(Serialize)]
pub(crate) struct DecompileSummary<'a> {
    address: String,
    call_graph: Value,
    function: &'a str,
    lines: DecompileLines<'a>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_prototype: Option<Value>,
    memory_ssa: Value,
    signature: &'a str,
    ssa_eliminated: usize,
    ssa_folded: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_flow: Option<Value>,
    zir_instructions_after: usize,
    zir_instructions_before: usize,
}

struct DecompileLines<'a> {
    lines: &'a [zeus_decompiler::Line],
    layout: &'a Layout,
}

#[derive(Serialize)]
struct DecompileLine {
    address: Option<String>,
    file_offset: Option<usize>,
    line: usize,
    needs_review: bool,
    text: String,
}

impl Serialize for DecompileLines<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.lines.iter().enumerate().map(|(index, line)| {
            let address = (line.address != 0).then_some(line.address);
            DecompileLine {
                address: address.map(|address| format!("0x{address:X}")),
                file_offset: address.and_then(|address| self.layout.file_offset(address)),
                line: index + 1,
                needs_review: matches!(line.kind, zeus_decompiler::LineKind::Review),
                text: format!("{:width$}{}", "", line.text, width = 4 * line.indent),
            }
        }))
    }
}

pub(crate) fn decompile_summary<'a>(
    document: &'a Document,
    address: u64,
    res: &'a SsaDecompileResult,
) -> Result<DecompileSummary<'a>, String> {
    let analysis = &document.analysis;
    let func = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let blocks = &res.memory.blocks;
    let memory_ssa = json!({
        "entry_version": 0,
        "block_count": blocks.len(),
        "phi_count": blocks.iter().filter(|block| !block.phi_inputs.is_empty()).count(),
        "access_count": blocks.iter().map(|block| block.accesses.len()).sum::<usize>(),
    });
    let value_flow = res.value_flow.as_ref().map(|flow| {
        let mut view = json!(flow);
        view["call_result_count"] = json!(flow.calls.len());
        view
    });
    Ok(DecompileSummary {
        address: format!("0x{:X}", func.start),
        call_graph: json!(res.call_graph),
        function: &func.name,
        lines: DecompileLines {
            lines: &res.pseudocode.lines,
            layout: &analysis.layout,
        },
        matched_prototype: res.matched_prototype.as_ref().map(|matched| json!(matched)),
        memory_ssa,
        signature: &res.signature,
        ssa_eliminated: res.ssa_eliminated,
        ssa_folded: res.ssa_folded,
        value_flow,
        zir_instructions_after: res.zir_instructions_after,
        zir_instructions_before: res.zir_instructions_before,
    })
}

pub(crate) fn render_decompile_ssa(
    document: &Document,
    address: u64,
    args: DecompileSsaArgs,
    res: &SsaDecompileResult,
) -> ToolResult {
    let analysis = &document.analysis;
    let mut result = serde_json::to_value(decompile_summary(document, address, res)?)
        .map_err(|error| error.to_string())?;
    if let Some(page) = args.memory_page {
        let definitions = res.memory.definitions();
        let events = res.memory.blocks.iter().flat_map(|block| {
            (!block.phi_inputs.is_empty())
                .then_some((block, None))
                .into_iter()
                .chain(
                    block
                        .accesses
                        .iter()
                        .map(move |access| (block, Some(access))),
                )
        });
        result["memory_ssa"]["events"] = page.read(events, |(block, access)| match access {
            Some(access) => {
                let reaching_store = definitions.reaching_store(access).map(|store| {
                    json!({
                        "location": evidence::location(analysis, store.address),
                        "lifted_instruction": store.lifted_instruction,
                        "version": store.version,
                    })
                });
                json!({
                    "kind": "access",
                    "block": block.id,
                    "location": evidence::location(analysis, access.address),
                    "lifted_instruction": access.lifted_instruction,
                    "input": access.input,
                    "output": access.output,
                    "effect": access.effect,
                    "reaching_store": reaching_store,
                })
            }
            None => json!({
                "kind": "phi",
                "block": block.id,
                "location": evidence::location(analysis, block.address),
                "inputs": block.phi_inputs,
                "output": block.entry,
            }),
        })?;
    }
    if let (Some(flow), Some(page)) = (&res.value_flow, args.range_page) {
        result["value_flow"]["call_results"] = page.read(flow.calls.iter(), |call| {
            json!({
                "location": evidence::location(analysis, call.address),
                "target": evidence::location(analysis, call.target),
                "arguments": call.arguments,
                "result": call.result,
            })
        })?;
    }
    if let Some(page) = args.virtual_page {
        result["virtual_calls"] = page.read(res.virtual_calls.iter(), |call| {
            json!({
                "location": evidence::location(analysis, call.address),
                "enclosing_function": evidence::location(analysis, call.enclosing_function),
                "target": evidence::location(analysis, call.target),
                "class": call.class,
                "vtable": evidence::location(analysis, call.vtable),
                "slot_offset": call.slot,
                "through_call": call.via.map(|address| evidence::location(analysis, address)),
            })
        })?;
    }
    if args.hir_page.is_some() || args.expression_page.is_some() || args.exception_page.is_some() {
        let hir = &res.hir;
        let mut view = json!({
            "schema_version": 2,
            "parameters": hir.parameters,
            "return_type": hir.return_type,
            "declared_signature": hir.declared_signature,
            "parameter_order": hir.parameter_order,
            "return_evidence": hir.return_evidence,
            "aggregate_layouts": hir.aggregate_layouts,
            "statement_count": hir.statements.len(),
            "expression_count": hir.expressions.len(),
            "exception_site_count": res.exception_sites.as_ref().map(Vec::len),
        });
        if let Some(page) = args.hir_page {
            view["statements"] = page.read(hir.walk(), |(id, parent, alternate)| {
                use zeus_decompiler::hir::StatementKind;
                let statement = &hir.statements[id];
                let node = match &statement.kind {
                    StatementKind::Region { header, alternative, end_address, post_test, .. } => json!({
                        "kind": "region",
                        "header": header,
                        "alternative_location": alternative.as_ref().map(|arm| evidence::location(analysis, arm.address)),
                        "end_location": evidence::location(analysis, *end_address),
                        "post_test": post_test,
                    }),
                    kind => json!(kind),
                };
                json!({
                    "id": id,
                    "parent": parent,
                    "alternative_arm": alternate,
                    "location": evidence::location(analysis, statement.address),
                    "node": node,
                })
            })?;
        }
        if let Some(page) = args.expression_page {
            view["expressions"] = page.read(hir.expressions.iter().enumerate(), |(id, expr)| {
                json!({
                    "id": id,
                    "location": evidence::location(analysis, expr.address),
                    "type": expr.ty,
                    "expression": expr.kind,
                })
            })?;
        }
        if let Some(page) = args.exception_page
            && let Some(sites) = &res.exception_sites
        {
            view["exception_sites"] = page.read(sites.iter(), |site| {
                json!({
                    "start": evidence::location(analysis, site.range.start),
                    "end": evidence::location(analysis, site.range.end),
                    "landing_pad": evidence::location(analysis, site.landing_pad),
                    "table": evidence::location(analysis, site.table),
                    "mechanism": site.mechanism,
                    "type_filters": site.filters,
                    "catches": site.catches,
                })
            })?;
        }
        result["hir"] = view;
    }
    Ok(result)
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
        "partial": diff.partial,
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
    pub modules: Vec<PathBuf>,
    #[serde(default)]
    pub load_dependencies: bool,
    #[serde(default)]
    pub dependency_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub max_steps: Option<u64>,
    pub write_page: Option<evidence::Page>,
    pub exception_page: Option<evidence::Page>,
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
    let modules = if args.load_dependencies {
        let image = document
            .path
            .as_deref()
            .ok_or("Open a Win64 PE file before discovering dependencies.")?;
        load_windows_dependencies_with_search(
            &document.analysis,
            image,
            &args.modules,
            &args.dependency_dirs,
        )?
    } else {
        if !args.dependency_dirs.is_empty() {
            return Err("Win64 dependency directories require load_dependencies.".into());
        }
        load_windows_modules(&document.analysis, &args.modules)?
    };
    let emulate = if args.load_dependencies {
        emulate_analysis_function_with_loader
    } else {
        emulate_analysis_function_with_modules
    };
    let res = emulate(
        &document.analysis,
        &modules,
        address,
        &regs,
        &mem,
        max_steps,
    )?;
    let mut result = json!({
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
    });
    if !modules.is_empty() {
        result["modules"] = json!(
            modules
                .iter()
                .map(|module| {
                    let range = module.mapped_range();
                    json!({
                        "name": module.name(),
                        "sha256": module.sha256(),
                        "preferred_base": format!("0x{:X}", module.preferred_base()),
                        "loaded_base": format!("0x{:X}", range.start),
                        "end_exclusive": format!("0x{:X}", range.end),
                    })
                })
                .collect::<Vec<_>>()
        );
    }
    if let Some(page) = args.write_page {
        result["written_ranges"] = page.read(res.written_ranges.iter(), |(address, bytes)| {
            let preview = &bytes[..bytes.len().min(256)];
            json!({
                "address": format!("0x{address:X}"),
                "length": bytes.len(),
                "hex": evidence::hex_bytes(preview),
                "truncated": preview.len() < bytes.len(),
            })
        })?;
    }
    if let Some(page) = args.exception_page {
        let analysis = &document.analysis;
        let location = |address| {
            if let Some(module) = modules
                .iter()
                .find(|module| module.mapped_range().contains(&address))
            {
                let mut location = evidence::location(module.analysis(), address);
                location["module"] = json!(module.name());
                location["rva"] = json!(format!("0x{:X}", address - module.mapped_range().start));
                location
            } else {
                evidence::location(analysis, address)
            }
        };
        result["exception_events"] = page.read(res.exception_events.iter(), |event| {
            let mut row = json!({
                "phase": event.phase,
                "code": format!("0x{:08X}", event.code),
                "location": location(event.address),
                "depth": event.depth,
                "target": event.target.map(location),
                "disposition": event.disposition,
            });
            if let Some(ty) = &event.thrown_type {
                row["thrown_type"] = json!(ty);
            }
            row
        })?;
        result["exception_events_truncated"] = json!(res.exception_events_truncated);
    }
    Ok(result)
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
            let report = preview_patched_source(&analysis.bytes, patches)?;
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
    original_bytes: &zeus_core::ByteSource,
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
                let patched = original_bytes
                    .with_patches(patches)
                    .map_err(|error| format!("Could not update patch preview. {error}"))?;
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
        "cpp_classes_count": meta.cpp_classes.len(),
        "cpp_classes": meta.cpp_classes.iter().take(200).collect::<Vec<_>>(),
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

pub(crate) fn run_banks(document: &Document) -> ToolResult {
    let banks: Vec<Value> = document
        .analysis
        .layout
        .banks
        .iter()
        .map(|bank| {
            json!({
                "id": bank.id,
                "name": bank.name,
                "group": bank.group,
                "virtual_base": format!("0x{:X}", bank.virtual_base),
                "size": bank.size,
                "file_offset": bank.file_offset,
                "file_size": bank.file_size,
                "executable": bank.executable,
                "writable": bank.writable,
                "active": bank.active,
                "overlay": bank.overlay,
                "linear_base": bank.linear_base.map(|addr| format!("0x{addr:X}")),
                "controller": bank.controller,
            })
        })
        .collect();
    Ok(json!({
        "count": banks.len(),
        "banks": banks
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MapBankArgs {
    pub action: String,
    pub id: u16,
    pub virtual_base: String,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub file_offset: Option<usize>,
    #[serde(default)]
    pub file_size: Option<usize>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub group: Option<String>,
    #[serde(default)]
    pub executable: Option<bool>,
    #[serde(default)]
    pub writable: Option<bool>,
    #[serde(default)]
    pub active: Option<bool>,
    #[serde(default)]
    pub overlay: Option<bool>,
    #[serde(default)]
    pub linear_base: Option<String>,
}

pub(crate) fn run_map_bank(
    document: &mut Arc<Document>,
    revision: &mut u64,
    cached_code: &mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
    args: MapBankArgs,
) -> ToolResult {
    let vbase = evidence::address(&args.virtual_base)?;
    let doc = Arc::make_mut(document);
    match args.action.as_str() {
        "switch" => {
            let mut found = false;
            let mut window_size = 0u64;
            for bank in &doc.analysis.layout.banks {
                if bank.virtual_base == vbase && bank.id == args.id {
                    found = true;
                    window_size = bank.size;
                    break;
                }
            }
            if !found {
                return Err(format!(
                    "No bank {} registered at virtual base 0x{vbase:X}.",
                    args.id
                ));
            }
            for bank in &mut doc.analysis.layout.banks {
                if bank.virtual_base == vbase && bank.size == window_size {
                    bank.active = bank.id == args.id;
                }
            }
            *revision += 1;
            *cached_code = None;
            run_banks(document)
        }
        "add" => {
            let size = args
                .size
                .filter(|&s| s > 0)
                .ok_or("Provide positive `size` when adding a bank.")?;
            let file_offset = args.file_offset.unwrap_or(0);
            let file_size = args
                .file_size
                .unwrap_or_else(|| usize::try_from(size).unwrap_or(0));
            let active = args.active.unwrap_or(true);
            let linear_base = args
                .linear_base
                .as_deref()
                .map(evidence::address)
                .transpose()?;
            if active {
                for existing in &mut doc.analysis.layout.banks {
                    if existing.virtual_base == vbase && existing.size == size {
                        existing.active = false;
                    }
                }
            }
            doc.analysis
                .layout
                .banks
                .push(zeus_core::mapping::MemoryBank {
                    id: args.id,
                    name: args.name.unwrap_or_else(|| format!("bank_{}", args.id)),
                    group: args.group.unwrap_or_else(|| "Bank".into()),
                    virtual_base: vbase,
                    size,
                    file_offset,
                    file_size,
                    executable: args.executable.unwrap_or(true),
                    writable: args.writable.unwrap_or(false),
                    active,
                    overlay: args.overlay.unwrap_or(false),
                    linear_base,
                    controller: zeus_core::mapping::BankController::Custom,
                });
            *revision += 1;
            *cached_code = None;
            run_banks(document)
        }
        other => Err(format!(
            "Unknown map_bank action '{other}'. Use 'add' or 'switch'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SleighCompileArgs {
    pub source: String,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub endian: Option<String>,
    #[serde(default)]
    pub context: Option<u32>,
}

pub(crate) fn run_sleigh_compile(args: SleighCompileArgs) -> ToolResult {
    let format = args.format.as_deref().unwrap_or("slaspec");
    let engine = match format {
        "slaspec" => zeus_sleigh::SleighEngine::from_slaspec(&args.source)?,
        "sla_xml" => zeus_sleigh::SleighEngine::from_sla_xml(&args.source)?,
        other => {
            return Err(format!(
                "Unknown SLEIGH format '{other}' (use 'slaspec' or 'sla_xml')."
            ));
        }
    };
    let endian = match args
        .endian
        .as_deref()
        .map(|s| s.to_ascii_lowercase())
        .as_deref()
    {
        None => engine.spec.endian,
        Some("little" | "le") => zeus_core::arch::Endian::Little,
        Some("big" | "be") => zeus_core::arch::Endian::Big,
        Some(other) => return Err(format!("Unknown endian '{other}'.")),
    };
    let mut instructions = Vec::new();
    let mut zir_insns = Vec::new();
    if let Some(hex_str) = args.hex.as_deref() {
        let cleaned: String = hex_str.chars().filter(|c| !c.is_whitespace()).collect();
        if !cleaned.len().is_multiple_of(2) {
            return Err("Hex byte string must have an even number of digits.".into());
        }
        let mut bytes = Vec::with_capacity(cleaned.len() / 2);
        for chunk in cleaned.as_bytes().as_chunks::<2>().0 {
            let s = std::str::from_utf8(chunk).unwrap();
            let b = u8::from_str_radix(s, 16).map_err(|_| format!("Invalid hex byte '{s}'."))?;
            bytes.push(b);
        }
        let base = args
            .address
            .as_deref()
            .map(evidence::address)
            .transpose()?
            .unwrap_or(0);
        let mut off = 0usize;
        let mut ctx = args.context.unwrap_or(0);
        let mut seq = 0u64;
        let mut temps = BTreeMap::new();
        while off < bytes.len() {
            let addr = base.wrapping_add(off as u64);
            let Some(lifted) = engine.lift(&bytes[off..], addr, Some(endian), ctx) else {
                break;
            };
            ctx = lifted.decoded.context_out;
            let sz = usize::from(lifted.decoded.size).max(1);
            zeus_ir::sleigh::lower_sleigh_ops(
                zeus_core::arch::Architecture::Other(0),
                addr,
                &lifted.ops,
                &mut seq,
                &mut temps,
                &mut zir_insns,
            );
            instructions.push(lifted.decoded);
            off += sz;
        }
    }
    Ok(json!({
        "endian": endian,
        "alignment": engine.spec.alignment,
        "pointer_bytes": engine.spec.pointer_bytes,
        "registers": engine.spec.registers.len(),
        "tokens": engine.spec.tokens.len(),
        "tables": engine.spec.tables.len(),
        "instructions": instructions,
        "zir_count": zir_insns.len(),
    }))
}
