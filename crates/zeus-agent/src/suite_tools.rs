//! Implementations for the Phase 6 pure-Rust RE suite MCP tools.

use crate::evidence::{self, ToolResult};
use serde::{Deserialize, Serialize, Serializer};
use serde_json::{Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use zeus_analysis::{
    analysis::Analysis,
    bindiff::diff_analyses,
    document::{Document, Selection},
    dsc_loader::DscSession,
    signatures::{SignatureRule, scan_signatures},
    workspace::Workspace,
    yara,
};
use zeus_android::dex::ACC_STATIC;
use zeus_android::jni::jni_function_signature;
use zeus_arch::encode::{assemble_line, nop_sled};
use zeus_core::{
    arch::{Architecture, Layout},
    collab::{CrdtLog, CrdtOp, DeobfRule, MutationKind, ProjectedState, SyncClient, git_merge3},
    evidence_chain::{EvidenceChain, ExperimentBounds, NewEvidenceRecord, VerificationStatus},
    memory::AddressSpace,
    patch::PatchLayer,
    project::Annotation,
    workspace::{CrossImageXref, CrossXrefKind, ImageOrigin},
};
use zeus_decompiler::{
    DecompileOptions, LocalVarOverride, SsaDecompileResult, VerifiedDeobfOverrides,
    add_prototype_fingerprints, decompile_ssa_with_deobf, decompile_ssa_with_options,
    decompile_zir_function,
};
use zeus_dynamic::{
    ExecutionTrace, GdbRspClient, Interval, PersistedTraceOverlay, RecoveredJniMethod, TaintSource,
    UnpackConfig, ZirEmulator, analyze_intervals, analyze_taint_on_analysis,
    analyze_trace_hotspots, decode_g_packet, devirtualize_from_traces_layered,
    emulate_analysis_function_with_loader, emulate_analysis_function_with_modules,
    emulate_analysis_with_hooks, emulate_workspace_function, explore_and_devirtualize_layered,
    import_jsonl_trace, import_pc_list_trace, lift_analysis_function, lift_exception_driven_cfg,
    load_windows_dependencies_with_search, load_windows_modules, native_platform_info,
    parse_target_xml_registers, record_function_trace, recover_il2cpp_init_registration,
    recover_jni_register_natives, resolve_elf_ifunc_via_emu, unpack_binary_via_emu,
};
use zeus_firmware::{chi_square, decompile_dtb_to_dts, extract_recursive, triage_bytes};
use zeus_formats::{
    patch_export::preview_patched_source,
    rebuild::{RebuildOptions, rebuild_unpacked_binary_with_options},
    swift_demangle::{SwiftParamType, parse_swift_symbol},
};
use zeus_ir::deobf::{DeobfConfig, ZirTransform, deobfuscate_function};
use zeus_ir::mba::{
    MbaConfig, format_mba_expr, parse_mba_expr, simplify_mba_expr,
    simplify_mba_in_function_with_mem,
};
use zeus_ir::smt::{SolverConfig, parse_bv_predicates_shared, prove_predicate};
use zeus_ir::{ZirFunction, infer_entry_arity, optimize, to_ssa};
use zeus_script::{
    DEFAULT_FUEL, PluginCapability, PluginManifest, PluginRegistry, PluginResourceLimits,
    PluginRole, PluginRunResult, ScriptMutation, TrustedKeyRing, WasmPlugin, WasmPluginHost,
    ZEUS_PLUGIN_ABI_VERSION, ZeusScript, build_analysis_from_loader_image, default_official_signer,
    run_ipc_decryptor, run_ipc_plugin_with_context, run_wasm_decryptor, serialize_manifest_json,
    sign_plugin_dir, verify_plugin_dir,
};
use zeus_types::pack::{self, PackTarget};
use zeus_types::{
    CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary, compute_layout,
    default_convention, param_registers, parse_objc_block_signature, parse_objc_method_signature,
    parse_objc_type_encoding, synthesize_objc_stub_signature_from_selector,
};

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
    pub action: Option<String>,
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
    #[serde(default)]
    pub pack_path: Option<String>,
    #[serde(default)]
    pub inputs: Vec<String>,
    #[serde(default)]
    pub header: Option<String>,
    #[serde(default)]
    pub apply: Option<bool>,
    #[serde(default)]
    pub min_confidence: Option<f64>,
    #[serde(default)]
    pub symbol_dirs: Vec<String>,
    #[serde(default)]
    pub allow_network: Option<bool>,
}

pub(crate) fn run_signatures(
    document: &mut Arc<Document>,
    notes: &mut BTreeMap<u64, Annotation>,
    types: &mut TypeLibrary,
    revision: &mut u64,
    cached_code: &mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
    args: SignaturesArgs,
) -> ToolResult {
    match args.action.as_deref().unwrap_or("scan") {
        "warp_build" => {
            let out = args
                .pack_path
                .as_deref()
                .ok_or("Provide `pack_path` output path for action='warp_build'.")?;
            if args.inputs.is_empty() {
                return Err("Provide `inputs` paths for action='warp_build'.".into());
            }
            let input_paths: Vec<PathBuf> = args.inputs.iter().map(PathBuf::from).collect();
            let header_text = if let Some(h) = args.header.as_deref() {
                let p = Path::new(h);
                if p.is_file() {
                    Some(
                        std::fs::read_to_string(p)
                            .map_err(|e| format!("Failed reading header `{h}`: {e}"))?,
                    )
                } else {
                    Some(h.to_owned())
                }
            } else {
                None
            };
            let report = zeus_analysis::warp::build_warp_pack(
                &input_paths,
                Path::new(out),
                header_text.as_deref(),
            )?;
            return serde_json::to_value(report).map_err(|e| e.to_string());
        }
        "warp_match" => {
            let pack = args
                .pack_path
                .as_deref()
                .ok_or("Provide `pack_path` for action='warp_match'.")?;
            let min_conf = args.min_confidence.unwrap_or(0.80);
            let report = zeus_analysis::warp::match_warp_pack(
                &document.analysis,
                Path::new(pack),
                min_conf,
            )?;
            let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            if args.apply.unwrap_or(false) {
                let doc_mut = Arc::make_mut(document);
                let applied = zeus_analysis::warp::apply_warp_matches(
                    &mut doc_mut.analysis,
                    types,
                    &report,
                    min_conf,
                );
                for (addr, sym_name) in &applied.applied {
                    notes.entry(*addr).or_default().label = sym_name.clone();
                }
                if applied.renamed_count > 0 || applied.prototypes_imported > 0 {
                    *revision += 1;
                    *cached_code = None;
                }
                value["applied"] = serde_json::to_value(applied).map_err(|e| e.to_string())?;
            }
            return Ok(value);
        }
        "resolve_symbols" => {
            let dirs: Vec<PathBuf> = args.symbol_dirs.iter().map(PathBuf::from).collect();
            if dirs.is_empty() {
                return Err(
                    "Provide `symbol_dirs` local directories for action='resolve_symbols'.".into(),
                );
            }
            let allow_network = args.allow_network.unwrap_or(false);
            let cfg = zeus_analysis::symbol_resolver::SymbolResolverConfig {
                search_dirs: dirs,
                allow_network,
            };
            let report =
                zeus_analysis::symbol_resolver::resolve_offline_symbols(&document.analysis, &cfg)?;
            let mut value = serde_json::to_value(&report).map_err(|e| e.to_string())?;
            if args.apply.unwrap_or(false) {
                let doc_mut = Arc::make_mut(document);
                let applied = zeus_analysis::symbol_resolver::apply_resolved_symbols(
                    &mut doc_mut.analysis,
                    types,
                    &report,
                );
                for (addr, sym_name) in &applied.applied {
                    notes.entry(*addr).or_default().label = sym_name.clone();
                }
                if applied.renamed_count > 0
                    || applied.prototypes_imported > 0
                    || applied.types_imported > 0
                {
                    *revision += 1;
                    *cached_code = None;
                }
                value["applied"] = serde_json::to_value(applied).map_err(|e| e.to_string())?;
            }
            return Ok(value);
        }
        "scan" => {}
        other => {
            return Err(format!(
                "Unknown zeus_signatures action '{other}'; expected 'scan', 'warp_build', 'warp_match', or 'resolve_symbols'."
            ));
        }
    }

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
            for hit in &flirt_hits {
                if let Some(f) = document.analysis.function(hit.address)
                    && f.name == hit.matched_symbol
                {
                    notes.entry(hit.address).or_default().label = hit.matched_symbol.clone();
                }
            }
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
    #[serde(default)]
    pub deobfuscate: Option<bool>,
    #[serde(default)]
    pub smt_solver: Option<String>,
    #[serde(default)]
    pub fold_arc: Option<bool>,
}

fn swift_param_to_type_kind(ty: &SwiftParamType) -> TypeKind {
    match ty {
        SwiftParamType::Void => TypeKind::Void,
        SwiftParamType::Bool => TypeKind::Bool,
        SwiftParamType::Int(bits, signed) => TypeKind::Int {
            bits: *bits,
            signed: *signed,
        },
        SwiftParamType::Float(bits) => TypeKind::Float { bits: *bits },
        SwiftParamType::Pointer(Some(name)) => {
            TypeKind::Pointer(Box::new(TypeKind::Named(name.clone())))
        }
        SwiftParamType::Pointer(None) => TypeKind::Pointer(Box::new(TypeKind::Void)),
        SwiftParamType::Unknown => TypeKind::Int {
            bits: 64,
            signed: false,
        },
    }
}

fn extract_objc_stub_selector(sym: &str) -> Option<&str> {
    sym.split_once("objc_msgSend$")
        .or_else(|| sym.split_once("objc_msgSendSuper2$"))
        .map(|(_, sel)| sel)
        .filter(|sel| !sel.is_empty())
}

fn has_objc_swift_metadata(ws: &Workspace, analysis: &Analysis) -> bool {
    let img_has = |a: &Analysis| {
        !a.metadata.objc_classes.is_empty()
            || !a.metadata.objc_categories.is_empty()
            || !a.metadata.objc_blocks.is_empty()
            || !a.metadata.objc_method_types.is_empty()
            || !a.metadata.objc_selector_types.is_empty()
            || !a.metadata.swift_field_offsets.is_empty()
            || !a.metadata.swift_nominal_types.is_empty()
            || a.layout.symbols.iter().any(|s| {
                s.name.contains("objc_msgSend$")
                    || s.name.starts_with("$s")
                    || s.name.starts_with("_$s")
                    || s.name.starts_with("$S")
                    || s.name.starts_with("_$S")
            })
    };
    img_has(analysis) || ws.images().any(|img| img_has(&img.analysis))
}

fn swift_type_name_to_type_kind(name: Option<&str>, bits: u16) -> TypeKind {
    match name.unwrap_or("") {
        "Bool" => TypeKind::Bool,
        "Int8" => TypeKind::Int {
            bits: 8,
            signed: true,
        },
        "UInt8" => TypeKind::Int {
            bits: 8,
            signed: false,
        },
        "Int16" => TypeKind::Int {
            bits: 16,
            signed: true,
        },
        "UInt16" => TypeKind::Int {
            bits: 16,
            signed: false,
        },
        "Int32" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "UInt32" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "Int" | "Int64" => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        "UInt" | "UInt64" => TypeKind::Int {
            bits: 64,
            signed: false,
        },
        "Float" => TypeKind::Float { bits: 32 },
        "Double" => TypeKind::Float { bits: 64 },
        "UnsafeRawPointer" | "UnsafeMutableRawPointer" | "AnyObject" => {
            TypeKind::Pointer(Box::new(TypeKind::Void))
        }
        _ => TypeKind::Int {
            bits,
            signed: false,
        },
    }
}

fn c_type_str_to_type_kind(ty: &str, bits: u16) -> TypeKind {
    match ty.trim() {
        "BlockByref *" => TypeKind::Pointer(Box::new(TypeKind::Named("BlockByref".into()))),
        "void *" => TypeKind::Pointer(Box::new(TypeKind::Void)),
        "uint32_t" => TypeKind::Int {
            bits: 32,
            signed: false,
        },
        "int32_t" => TypeKind::Int {
            bits: 32,
            signed: true,
        },
        "int64_t" => TypeKind::Int {
            bits: 64,
            signed: true,
        },
        _ => TypeKind::Int {
            bits,
            signed: false,
        },
    }
}

fn populate_objc_swift_types(ws: &Workspace, analysis: &Analysis, staged: &mut TypeLibrary) {
    let mut all_sel_types: BTreeMap<&str, &str> = BTreeMap::new();
    for img in ws.images() {
        for (sel, enc) in &img.analysis.metadata.objc_selector_types {
            all_sel_types.entry(sel.as_str()).or_insert(enc.as_str());
        }
    }
    for (sel, enc) in &analysis.metadata.objc_selector_types {
        all_sel_types.entry(sel.as_str()).or_insert(enc.as_str());
    }

    let register_sig =
        |staged: &mut TypeLibrary, names: &[Option<&str>], sig: &FunctionSignature| {
            for name in names.iter().flatten() {
                if !name.is_empty() && !name.starts_with("sub_") && !name.starts_with("fn_") {
                    staged
                        .functions
                        .entry((*name).to_owned())
                        .or_insert_with(|| sig.clone());
                }
            }
        };

    // 1. ObjC classes (struct definitions), ObjC method IMPs, and Swift field-offset structs across workspace images.
    for img_analysis in std::iter::once(analysis).chain(ws.images().map(|i| &i.analysis)) {
        let bits = u16::from(img_analysis.layout.bits.max(32));
        let default_conv =
            default_convention(img_analysis.layout.architecture, img_analysis.layout.format);

        for cls in &img_analysis.metadata.objc_classes {
            if !cls.ivars.is_empty() && !staged.definitions.contains_key(&cls.name) {
                let mut fields = vec![Field {
                    name: "isa".into(),
                    ty: TypeKind::Pointer(Box::new(TypeKind::Void)),
                    offset: Some(0),
                }];
                let mut sorted_ivars: Vec<_> = cls
                    .ivars
                    .iter()
                    .filter_map(|iv| Some((u64::from(iv.offset?), iv)))
                    .collect();
                sorted_ivars.sort_by_key(|(off, _)| *off);
                for (off, iv) in sorted_ivars {
                    if off == 0 {
                        continue;
                    }
                    let ty = iv
                        .type_encoding
                        .as_deref()
                        .and_then(|enc| parse_objc_type_encoding(enc, bits))
                        .unwrap_or(TypeKind::Int {
                            bits,
                            signed: false,
                        });
                    fields.push(Field {
                        name: iv.name.clone(),
                        ty,
                        offset: Some(off),
                    });
                }
                staged.definitions.insert(
                    cls.name.clone(),
                    TypeKind::Struct {
                        fields,
                        packed: true,
                    },
                );
            }

            let register_objc_list = |staged: &mut TypeLibrary,
                                      methods: &[(String, Option<u64>)],
                                      receiver: Option<&str>,
                                      is_class_method: bool| {
                for (sel, imp_opt) in methods {
                    let Some(imp_va) = *imp_opt else {
                        continue;
                    };
                    let enc = img_analysis
                        .metadata
                        .objc_method_types
                        .get(&imp_va)
                        .map(String::as_str)
                        .or_else(|| all_sel_types.get(sel.as_str()).copied());
                    let Some(enc) = enc else {
                        continue;
                    };
                    let Some(sig) =
                        parse_objc_method_signature(enc, sel, receiver, default_conv, bits)
                    else {
                        continue;
                    };
                    let fn_name = img_analysis.function(imp_va).map(|f| f.name.as_str());
                    let disp = img_analysis.display_name(imp_va);
                    let pretty = if is_class_method {
                        format!("+[{} {sel}]", cls.name)
                    } else {
                        format!("-[{} {sel}]", cls.name)
                    };
                    register_sig(staged, &[fn_name, disp, Some(pretty.as_str())], &sig);
                }
            };

            register_objc_list(staged, &cls.methods, Some(cls.name.as_str()), false);
            register_objc_list(staged, &cls.class_methods, None, true);
        }

        for cat in &img_analysis.metadata.objc_categories {
            let receiver = cat.class_name.as_deref();
            for (sel, imp_opt) in &cat.methods {
                let Some(imp_va) = *imp_opt else {
                    continue;
                };
                let enc = img_analysis
                    .metadata
                    .objc_method_types
                    .get(&imp_va)
                    .map(String::as_str)
                    .or_else(|| all_sel_types.get(sel.as_str()).copied());
                let Some(enc) = enc else {
                    continue;
                };
                if let Some(sig) =
                    parse_objc_method_signature(enc, sel, receiver, default_conv, bits)
                {
                    let fn_name = img_analysis.function(imp_va).map(|f| f.name.as_str());
                    let disp = img_analysis.display_name(imp_va);
                    register_sig(staged, &[fn_name, disp], &sig);
                }
            }
        }

        // Synthesize standard Apple runtime structs (`BlockByref`, `SwiftAsyncContext`, `SwiftExistentialContainer`).
        if !staged.definitions.contains_key("BlockByref") {
            let ptr_void = || TypeKind::Pointer(Box::new(TypeKind::Void));
            let int64 = TypeKind::Int {
                bits: 64,
                signed: true,
            };
            let uint32 = TypeKind::Int {
                bits: 32,
                signed: false,
            };
            staged.definitions.insert(
                "BlockByref".into(),
                TypeKind::Struct {
                    fields: vec![
                        Field {
                            name: "isa".into(),
                            ty: ptr_void(),
                            offset: Some(0),
                        },
                        Field {
                            name: "forwarding".into(),
                            ty: ptr_void(),
                            offset: Some(8),
                        },
                        Field {
                            name: "flags".into(),
                            ty: uint32.clone(),
                            offset: Some(16),
                        },
                        Field {
                            name: "size".into(),
                            ty: uint32,
                            offset: Some(20),
                        },
                        Field {
                            name: "value".into(),
                            ty: int64,
                            offset: Some(24),
                        },
                    ],
                    packed: true,
                },
            );
        }
        if !staged.definitions.contains_key("SwiftAsyncContext") {
            let ptr_void = || TypeKind::Pointer(Box::new(TypeKind::Void));
            staged.definitions.insert(
                "SwiftAsyncContext".into(),
                TypeKind::Struct {
                    fields: vec![
                        Field {
                            name: "parent".into(),
                            ty: ptr_void(),
                            offset: Some(0),
                        },
                        Field {
                            name: "resume_fn".into(),
                            ty: ptr_void(),
                            offset: Some(8),
                        },
                        Field {
                            name: "flags".into(),
                            ty: TypeKind::Int {
                                bits: 64,
                                signed: false,
                            },
                            offset: Some(16),
                        },
                    ],
                    packed: true,
                },
            );
        }
        if !staged.definitions.contains_key("SwiftExistentialContainer") {
            let u64_ty = TypeKind::Int {
                bits: 64,
                signed: false,
            };
            let ptr_void = || TypeKind::Pointer(Box::new(TypeKind::Void));
            staged.definitions.insert(
                "SwiftExistentialContainer".into(),
                TypeKind::Struct {
                    fields: vec![
                        Field {
                            name: "buf0".into(),
                            ty: u64_ty.clone(),
                            offset: Some(0),
                        },
                        Field {
                            name: "buf1".into(),
                            ty: u64_ty.clone(),
                            offset: Some(8),
                        },
                        Field {
                            name: "buf2".into(),
                            ty: u64_ty,
                            offset: Some(16),
                        },
                        Field {
                            name: "metadata".into(),
                            ty: ptr_void(),
                            offset: Some(24),
                        },
                        Field {
                            name: "witness_table".into(),
                            ty: ptr_void(),
                            offset: Some(32),
                        },
                    ],
                    packed: true,
                },
            );
        }

        // Synthesize `BlockLiteral_<addr>` structs and register block invoke signatures.
        for blk in &img_analysis.metadata.objc_blocks {
            let struct_name = format!("BlockLiteral_{:X}", blk.literal_address);
            if !staged.definitions.contains_key(&struct_name) {
                let ptr_void = || TypeKind::Pointer(Box::new(TypeKind::Void));
                let uint32 = TypeKind::Int {
                    bits: 32,
                    signed: false,
                };
                let mut fields = vec![
                    Field {
                        name: "isa".into(),
                        ty: ptr_void(),
                        offset: Some(0),
                    },
                    Field {
                        name: "flags".into(),
                        ty: uint32.clone(),
                        offset: Some(8),
                    },
                    Field {
                        name: "reserved".into(),
                        ty: uint32,
                        offset: Some(12),
                    },
                    Field {
                        name: "invoke".into(),
                        ty: ptr_void(),
                        offset: Some(16),
                    },
                    Field {
                        name: "descriptor".into(),
                        ty: ptr_void(),
                        offset: Some(24),
                    },
                ];
                for cap in &blk.captures {
                    fields.push(Field {
                        name: cap.name.clone(),
                        ty: c_type_str_to_type_kind(&cap.c_type, bits),
                        offset: Some(cap.offset),
                    });
                }
                staged.definitions.insert(
                    struct_name.clone(),
                    TypeKind::Struct {
                        fields,
                        packed: true,
                    },
                );
            }
            if let Some(inv_va) = blk.invoke_address {
                let sig = blk
                    .signature
                    .as_deref()
                    .and_then(|enc| {
                        parse_objc_block_signature(enc, Some(&struct_name), default_conv, bits)
                    })
                    .unwrap_or_else(|| FunctionSignature {
                        convention: default_conv,
                        return_type: Box::new(TypeKind::Int {
                            bits,
                            signed: false,
                        }),
                        params: vec![(
                            "block".into(),
                            TypeKind::Pointer(Box::new(TypeKind::Named(struct_name.clone()))),
                        )],
                        variadic: false,
                    });
                let fn_name = img_analysis.function(inv_va).map(|f| f.name.as_str());
                let disp = img_analysis.display_name(inv_va);
                let fallback = format!("__block_invoke_0x{:X}", blk.literal_address);
                register_sig(staged, &[fn_name, disp, Some(fallback.as_str())], &sig);
            }
        }

        // Register Swift nominal type structs with recovered `__swift5_fieldmd` types + offsets.
        for nt in &img_analysis.metadata.swift_nominal_types {
            if !nt.fields.is_empty() && !staged.definitions.contains_key(&nt.name) {
                let mut fields = Vec::new();
                if nt.kind == "Class" {
                    fields.push(Field {
                        name: "metadata".into(),
                        ty: TypeKind::Pointer(Box::new(TypeKind::Void)),
                        offset: Some(0),
                    });
                }
                for f in &nt.fields {
                    if let Some(off) = f.offset {
                        if nt.kind == "Class" && off == 0 {
                            continue;
                        }
                        fields.push(Field {
                            name: f.name.clone(),
                            ty: swift_type_name_to_type_kind(f.type_name.as_deref(), bits),
                            offset: Some(off),
                        });
                    }
                }
                if !fields.is_empty() {
                    staged.definitions.insert(
                        nt.name.clone(),
                        TypeKind::Struct {
                            fields,
                            packed: true,
                        },
                    );
                }
            }
        }

        for (owner, raw_fields) in &img_analysis.metadata.swift_field_offsets {
            if !raw_fields.is_empty() && !staged.definitions.contains_key(owner) {
                let mut fields = vec![Field {
                    name: "metadata".into(),
                    ty: TypeKind::Pointer(Box::new(TypeKind::Void)),
                    offset: Some(0),
                }];
                let mut sorted = raw_fields.clone();
                sorted.sort_by_key(|(_, off)| *off);
                for (fname, off) in sorted {
                    if off == 0 {
                        continue;
                    }
                    fields.push(Field {
                        name: fname,
                        ty: TypeKind::Int {
                            bits,
                            signed: false,
                        },
                        offset: Some(off),
                    });
                }
                staged.definitions.insert(
                    owner.clone(),
                    TypeKind::Struct {
                        fields,
                        packed: true,
                    },
                );
            }
        }
    }

    // 2. ObjC stub islands (`objc_msgSend$<selector>`) on the target analysis and cross-xrefs.
    let bits = u16::from(analysis.layout.bits.max(32));
    let default_conv = default_convention(analysis.layout.architecture, analysis.layout.format);
    let stub_conv = match analysis.layout.architecture {
        Architecture::Arm64 => CallingConvention::ObjcStubArm64,
        Architecture::X86_64 => CallingConvention::ObjcStubX64,
        _ => default_conv,
    };
    let mut register_objc_stub = |sym_name: &str, addr_opt: Option<u64>| {
        let Some(selector) = extract_objc_stub_selector(sym_name) else {
            return;
        };
        let sig = all_sel_types
            .get(selector)
            .and_then(|enc| parse_objc_method_signature(enc, selector, None, stub_conv, bits))
            .unwrap_or_else(|| {
                synthesize_objc_stub_signature_from_selector(selector, stub_conv, bits)
            });
        let disp = addr_opt.and_then(|a| analysis.display_name(a));
        let fn_name = addr_opt.and_then(|a| analysis.function(a).map(|f| f.name.as_str()));
        let bare = format!("objc_msgSend${selector}");
        let under = format!("_objc_msgSend${selector}");
        register_sig(
            staged,
            &[Some(sym_name), disp, fn_name, Some(&bare), Some(&under)],
            &sig,
        );
    };
    for sym in &analysis.layout.symbols {
        register_objc_stub(&sym.name, sym.address);
    }
    for func in &analysis.functions {
        register_objc_stub(&func.name, Some(func.start));
    }
    for xref in ws.cross_xrefs() {
        if let Some(ref sym) = xref.symbol {
            register_objc_stub(sym, Some(xref.from_addr));
        }
    }

    // 3. Swift symbols (`$s` / `_$s`) with Swift calling convention (`x20`/`x21`/`x22` or `r13`/`r12`/`r14`).
    let swift_conv = match analysis.layout.architecture {
        Architecture::Arm64 => CallingConvention::SwiftArm64,
        Architecture::X86_64 => CallingConvention::SwiftX64,
        _ => default_conv,
    };
    let register_swift = |staged: &mut TypeLibrary, raw_name: &str, addr: Option<u64>| {
        if !(raw_name.starts_with("$s")
            || raw_name.starts_with("_$s")
            || raw_name.starts_with("$S")
            || raw_name.starts_with("_$S"))
        {
            return;
        }
        let Some(info) = parse_swift_symbol(raw_name) else {
            return;
        };
        if info.is_field_offset || (info.is_init && raw_name.ends_with("cfC")) {
            return;
        }
        let mut params: Vec<(String, TypeKind)> = info
            .params
            .iter()
            .map(|(n, ty)| (n.clone(), swift_param_to_type_kind(ty)))
            .collect();
        if info.is_method {
            let self_ty = match &info.owner_type {
                Some(ot) => TypeKind::Pointer(Box::new(TypeKind::Named(ot.clone()))),
                None => TypeKind::Pointer(Box::new(TypeKind::Void)),
            };
            params.push(("self".into(), self_ty));
        }
        if info.is_throwing {
            params.push((
                "swift_error".into(),
                TypeKind::Pointer(Box::new(TypeKind::Void)),
            ));
        }
        if info.is_async {
            params.push((
                "async_ctx".into(),
                TypeKind::Pointer(Box::new(TypeKind::Named("SwiftAsyncContext".into()))),
            ));
        }
        let sig = FunctionSignature {
            convention: swift_conv,
            return_type: Box::new(swift_param_to_type_kind(&info.return_type)),
            params,
            variadic: false,
        };
        let disp = addr.and_then(|a| analysis.display_name(a));
        let fn_name = addr.and_then(|a| analysis.function(a).map(|f| f.name.as_str()));
        register_sig(
            staged,
            &[Some(raw_name), Some(info.full_name.as_str()), disp, fn_name],
            &sig,
        );
    };
    for img_analysis in std::iter::once(analysis).chain(ws.images().map(|i| &i.analysis)) {
        for sym in &img_analysis.layout.symbols {
            register_swift(staged, &sym.name, sym.address);
        }
        for func in &img_analysis.functions {
            register_swift(staged, &func.name, Some(func.start));
        }
    }
}

pub(crate) fn effective_workspace_types(
    ws: &Workspace,
    base: &TypeLibrary,
    analysis: &Analysis,
    owner_id: u32,
) -> Option<TypeLibrary> {
    if ws.images().count() <= 1
        && ws.cross_xrefs().is_empty()
        && !has_objc_swift_metadata(ws, analysis)
        && ws.managed_modules().is_empty()
        && ws.managed_bridges().is_empty()
        && ws.il2cpp_overlays().is_empty()
    {
        return None;
    }
    let mut staged = base.clone();
    populate_objc_swift_types(ws, analysis, &mut staged);
    populate_managed_types(ws, analysis, owner_id, &mut staged);
    for img in ws.images() {
        if let Some(debug) = img.analysis.embedded_debug() {
            for (name, def) in &debug.types.definitions {
                staged
                    .definitions
                    .entry(name.clone())
                    .or_insert_with(|| def.clone());
            }
            for (&addr, sig) in &debug.prototypes {
                if let Some(name) = img.analysis.display_name(addr) {
                    staged
                        .functions
                        .entry(name.to_owned())
                        .or_insert_with(|| sig.clone());
                }
                if let Some(func) = img.analysis.function(addr)
                    && !func.name.starts_with("sub_")
                    && !func.name.starts_with("fn_")
                {
                    staged
                        .functions
                        .entry(func.name.clone())
                        .or_insert_with(|| sig.clone());
                }
            }
        }
    }
    for xref in ws.cross_xrefs() {
        if xref.from_image != owner_id {
            continue;
        }
        let Some(target_img) = ws.image(xref.to_image) else {
            continue;
        };
        let target_func = target_img.analysis.function(xref.to_addr);
        let sig = target_img
            .analysis
            .embedded_debug()
            .and_then(|d| d.prototypes.get(&xref.to_addr).cloned())
            .or_else(|| {
                let func = target_func?;
                let insns = target_img
                    .analysis
                    .function_entry_instructions(func, 64)
                    .ok()?;
                if insns.is_empty() {
                    return None;
                }
                let conv = default_convention(
                    target_img.analysis.layout.architecture,
                    target_img.analysis.layout.format,
                );
                let abi_regs = param_registers(conv);
                let arity =
                    infer_entry_arity(target_img.analysis.layout.architecture, &insns, abi_regs);
                let bits = u16::from(target_img.analysis.layout.bits.max(32));
                let ret_ty = TypeKind::Int {
                    bits,
                    signed: false,
                };
                let params = (0..arity)
                    .map(|idx| {
                        (
                            format!("a{idx}"),
                            TypeKind::Int {
                                bits,
                                signed: false,
                            },
                        )
                    })
                    .collect();
                Some(FunctionSignature {
                    convention: conv,
                    return_type: Box::new(ret_ty),
                    params,
                    variadic: false,
                })
            });
        let Some(sig) = sig else {
            continue;
        };
        if let Some(disp) = analysis.display_name(xref.from_addr) {
            staged
                .functions
                .entry(disp.to_owned())
                .or_insert_with(|| sig.clone());
        }
        if let Some(ref sym) = xref.symbol {
            staged
                .functions
                .entry(sym.clone())
                .or_insert_with(|| sig.clone());
        }
        if let Some(func) = target_func
            && !func.name.starts_with("sub_")
            && !func.name.starts_with("fn_")
        {
            staged
                .functions
                .entry(func.name.clone())
                .or_insert_with(|| sig.clone());
            let trimmed = func.name.trim_start_matches('_');
            if !trimmed.is_empty() && trimmed != func.name {
                staged
                    .functions
                    .entry(trimmed.to_owned())
                    .or_insert_with(|| sig.clone());
            }
        }
    }
    if staged.functions.len() > base.functions.len()
        || staged.definitions.len() > base.definitions.len()
    {
        Some(staged)
    } else {
        None
    }
}

pub(crate) fn compute_decompile_ssa(
    analysis: &Analysis,
    types: &TypeLibrary,
    address: u64,
    type_pack: Option<&str>,
    fold_arc: bool,
) -> Result<SsaDecompileResult, String> {
    compute_decompile_ssa_with_options(analysis, types, address, type_pack, false, None, fold_arc)
}

pub(crate) fn compute_decompile_ssa_with_options(
    analysis: &Analysis,
    types: &TypeLibrary,
    address: u64,
    type_pack: Option<&str>,
    deobfuscate: bool,
    smt_solver: Option<&str>,
    fold_arc: bool,
) -> Result<SsaDecompileResult, String> {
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
    let opts = DecompileOptions { fold_arc };
    if deobfuscate || smt_solver.is_some() {
        let solver = build_solver_config(smt_solver, None);
        let cfg = DeobfConfig {
            mba: MbaConfig {
                solver: solver.clone(),
                ..MbaConfig::default()
            },
            solver,
            ..DeobfConfig::default()
        };
        decompile_ssa_with_options(
            analysis,
            func.start,
            Some(types),
            None,
            Some(&cfg),
            None,
            opts,
        )
    } else {
        decompile_ssa_with_options(analysis, func.start, Some(types), None, None, None, opts)
    }
}

pub(crate) fn workspace_has_decompile_pipeline_overrides(
    ws: &Workspace,
    analysis: &Analysis,
    address: u64,
) -> bool {
    let Some(func) = analysis.function(address) else {
        return false;
    };
    if !ws.m16_ir_transforms.is_empty() {
        return true;
    }
    if let Some(ov) = ws.m14_deobf_overlays.get(&func.start)
        && ov.get("committed").and_then(|v| v.as_bool()) == Some(true)
        && ov.get("lifted_zir").is_some()
    {
        return true;
    }
    if ws.m16_deobf_rules.iter().any(|((addr, kind), _)| {
        (*addr == 0 || (*addr >= func.start && *addr < func.end))
            && matches!(kind.as_str(), "opaque_branch" | "mba_formula" | "vm_devirt")
    }) {
        return true;
    }
    ws.m16_collab_log.as_ref().is_some_and(|log| {
        log.project()
            .local_vars
            .keys()
            .any(|(fn_addr, _)| *fn_addr == func.start)
    })
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn compute_decompile_ssa_with_pipeline(
    ws: &Workspace,
    analysis: &Analysis,
    types: &TypeLibrary,
    address: u64,
    type_pack: Option<&str>,
    deobfuscate: bool,
    smt_solver: Option<&str>,
    fold_arc: bool,
) -> Result<SsaDecompileResult, String> {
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

    let mut transforms: Vec<ZirTransform> = ws
        .m16_ir_transforms
        .iter()
        .filter_map(|v| serde_json::from_value::<ZirTransform>(v.clone()).ok())
        .collect();

    let mut has_verified_deobf = false;
    for ((addr, kind), rule) in &ws.m16_deobf_rules {
        if *addr == 0 || (*addr >= func.start && *addr < func.end) {
            if matches!(kind.as_str(), "opaque_branch" | "mba_formula") {
                has_verified_deobf = true;
            }
            if *addr != 0
                && let Some(taken) = rule.branch_taken
            {
                let xf = ZirTransform::PruneBranch {
                    address: *addr,
                    taken,
                };
                if !transforms.contains(&xf) {
                    transforms.push(xf);
                }
            }
        }
    }

    let mut local_overrides = BTreeMap::new();
    if let Some(log) = &ws.m16_collab_log {
        let proj = log.project();
        for ((fn_addr, slot), lv) in &proj.local_vars {
            if *fn_addr == func.start {
                local_overrides.insert(
                    slot.clone(),
                    LocalVarOverride {
                        name: lv.name.clone(),
                        c_type: lv.ty.clone(),
                    },
                );
            }
        }
    }

    let cfg_opt = if deobfuscate || smt_solver.is_some() || has_verified_deobf {
        let solver = build_solver_config(smt_solver, None);
        Some(DeobfConfig {
            mba: MbaConfig {
                solver: solver.clone(),
                ..MbaConfig::default()
            },
            solver,
            ..DeobfConfig::default()
        })
    } else {
        None
    };

    let verified_opt = (!transforms.is_empty()).then_some(VerifiedDeobfOverrides { transforms });
    if !deobfuscate
        && let Some(ov) = ws.m14_deobf_overlays.get(&func.start)
        && ov.get("committed").and_then(|v| v.as_bool()) == Some(true)
        && let Some(zir_val) = ov.get("lifted_zir")
        && let Ok(lifted_zir) = serde_json::from_value::<ZirFunction>(zir_val.clone())
    {
        return decompile_zir_function(analysis, &lifted_zir, Some(types));
    }
    let overrides_opt = (!local_overrides.is_empty()).then_some(&local_overrides);
    decompile_ssa_with_options(
        analysis,
        func.start,
        Some(types),
        overrides_opt,
        cfg_opt.as_ref(),
        verified_opt.as_ref(),
        DecompileOptions { fold_arc },
    )
}

#[derive(Serialize)]
pub(crate) struct DecompileSummary<'a> {
    address: String,
    call_graph: Value,
    #[serde(skip_serializing_if = "Option::is_none")]
    deobf_report: Option<Value>,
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
    analysis: &'a Analysis,
    address: u64,
    res: &'a SsaDecompileResult,
) -> Result<DecompileSummary<'a>, String> {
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
        deobf_report: res.deobf_report.as_ref().map(|r| json!(r)),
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
    analysis: &Analysis,
    address: u64,
    args: DecompileSsaArgs,
    res: &SsaDecompileResult,
) -> ToolResult {
    let fold_arc = args.fold_arc.unwrap_or(true);
    let mut result = serde_json::to_value(decompile_summary(analysis, address, res)?)
        .map_err(|error| error.to_string())?;
    if let Some(map) = result.as_object_mut() {
        if res.arc_folded_calls > 0 || args.fold_arc.is_some() {
            map.insert("fold_arc".into(), json!(fold_arc));
            map.insert("arc_folded_calls".into(), json!(res.arc_folded_calls));
        }
        if res.resolved_witness_calls > 0 {
            map.insert(
                "resolved_witness_calls".into(),
                json!(res.resolved_witness_calls),
            );
        }
        if !res.swift_async_links.is_empty() {
            map.insert("swift_async_links".into(), json!(res.swift_async_links));
        }
    }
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
    #[serde(default)]
    pub sve_vl_bytes: Option<u16>,
    #[serde(default)]
    pub vlen_bytes: Option<u16>,
    pub write_page: Option<evidence::Page>,
    pub exception_page: Option<evidence::Page>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MemorySeed {
    pub address: String,
    pub hex: String,
}

pub(crate) fn parse_u64_val(v: &Value) -> Result<u64, String> {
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

pub(crate) fn decode_hex_bytes(hex: &str) -> Result<Vec<u8>, String> {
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
    let res = if let Some(vl) = args.sve_vl_bytes.or(args.vlen_bytes) {
        zeus_dynamic::emu::emulate_analysis_function_with_options(
            &document.analysis,
            &modules,
            address,
            &regs,
            &mem,
            max_steps,
            args.load_dependencies,
            Some(vl),
        )?
    } else {
        let emulate = if args.load_dependencies {
            emulate_analysis_function_with_loader
        } else {
            emulate_analysis_function_with_modules
        };
        emulate(
            &document.analysis,
            &modules,
            address,
            &regs,
            &mem,
            max_steps,
        )?
    };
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
    if let Some(stdout) = &res.wasi_stdout {
        result["wasi_stdout"] = json!(stdout);
    }
    if let Some(code) = res.wasi_exit_code {
        result["wasi_exit_code"] = json!(code);
    }
    if !res.multi_value_returns.is_empty() {
        result["multi_value_returns"] = json!(res.multi_value_returns);
    }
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
            let applied = apply_script_mutations_shared(
                &res.mutations,
                document,
                notes,
                types,
                patches,
                original_bytes,
                revision,
                cached_code,
            )?;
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

pub(crate) fn run_metadata_workspace(
    ws: &Workspace,
    document: &Document,
    args: MetadataArgs,
) -> ToolResult {
    let target_img = if let Some(ref query) = args.image {
        Some(
            ws.image_by_name(query)
                .ok_or_else(|| format!("Mounted image '{query}' not found in workspace."))?,
        )
    } else {
        None
    };
    let analysis = target_img
        .map(|img| &img.analysis)
        .unwrap_or(&document.analysis);
    let mut result = run_metadata_for_analysis(analysis)?;
    if let Some(map) = result.as_object_mut() {
        let meta = &analysis.metadata;
        map.insert(
            "objc_protocols_count".into(),
            json!(meta.objc_protocols.len()),
        );
        map.insert(
            "objc_categories_count".into(),
            json!(meta.objc_categories.len()),
        );
        map.insert("objc_blocks_count".into(), json!(meta.objc_blocks.len()));
        map.insert(
            "objc_method_types_count".into(),
            json!(meta.objc_method_types.len()),
        );
        map.insert(
            "objc_selector_types_count".into(),
            json!(meta.objc_selector_types.len()),
        );
        map.insert(
            "swift_field_offsets_count".into(),
            json!(meta.swift_field_offsets.len()),
        );
        map.insert(
            "objc_selector_refs_count".into(),
            json!(meta.objc_selector_refs.len()),
        );
        map.insert(
            "objc_protocols".into(),
            json!(meta.objc_protocols.iter().take(100).collect::<Vec<_>>()),
        );
        map.insert(
            "objc_categories".into(),
            json!(meta.objc_categories.iter().take(100).collect::<Vec<_>>()),
        );
        map.insert(
            "objc_blocks".into(),
            json!(meta.objc_blocks.iter().take(100).collect::<Vec<_>>()),
        );
        map.insert(
            "swift_nominal_types_count".into(),
            json!(meta.swift_nominal_types.len()),
        );
        map.insert(
            "swift_protocols_count".into(),
            json!(meta.swift_protocols.len()),
        );
        map.insert(
            "swift_conformances_count".into(),
            json!(meta.swift_conformances.len()),
        );
        map.insert(
            "swift_async_functions_count".into(),
            json!(meta.swift_async_functions.len()),
        );
        map.insert(
            "swift_protocols".into(),
            json!(meta.swift_protocols.iter().take(100).collect::<Vec<_>>()),
        );
        map.insert(
            "swift_conformances".into(),
            json!(meta.swift_conformances.iter().take(100).collect::<Vec<_>>()),
        );
        map.insert(
            "swift_async_functions".into(),
            json!(
                meta.swift_async_functions
                    .iter()
                    .take(100)
                    .collect::<Vec<_>>()
            ),
        );
        map.insert(
            "swift_nominal_types".into(),
            json!(
                meta.swift_nominal_types
                    .iter()
                    .take(100)
                    .collect::<Vec<_>>()
            ),
        );
        map.insert(
            "swift_field_descriptors_count".into(),
            json!(meta.swift_field_descriptors.len()),
        );
        map.insert(
            "swift_associated_types_count".into(),
            json!(meta.swift_associated_types.len()),
        );
        map.insert(
            "swift_associated_types".into(),
            json!(
                meta.swift_associated_types
                    .iter()
                    .take(100)
                    .collect::<Vec<_>>()
            ),
        );
        map.insert(
            "swift_value_witness_tables_count".into(),
            json!(meta.swift_value_witness_tables.len()),
        );
        map.insert(
            "swift_value_witness_tables".into(),
            json!(
                meta.swift_value_witness_tables
                    .iter()
                    .take(100)
                    .collect::<Vec<_>>()
            ),
        );
        map.insert(
            "swift_metadata_accessors_count".into(),
            json!(meta.swift_metadata_accessors.len()),
        );
        map.insert(
            "swift_metadata_accessors".into(),
            json!(
                meta.swift_metadata_accessors
                    .iter()
                    .take(100)
                    .collect::<Vec<_>>()
            ),
        );
        map.insert(
            "swift_reflection_strings_count".into(),
            json!(meta.swift_reflection_strings_count),
        );
        map.insert("cross_xrefs_count".into(), json!(ws.cross_xrefs().len()));
    }
    Ok(result)
}

#[allow(dead_code)]
pub(crate) fn run_metadata(document: &Document) -> ToolResult {
    run_metadata_for_analysis(&document.analysis)
}

fn run_metadata_for_analysis(analysis: &zeus_analysis::analysis::Analysis) -> ToolResult {
    let meta = &analysis.metadata;
    let layout = &analysis.layout;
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

#[derive(Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub(crate) struct SleighCompileArgs {
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub path: Option<PathBuf>,
    #[serde(default)]
    pub include_dirs: Vec<PathBuf>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub save_zsla: Option<PathBuf>,
    #[serde(default)]
    pub zsla_path: Option<PathBuf>,
    #[serde(default)]
    pub db_path: Option<PathBuf>,
    #[serde(default)]
    pub cache_key: Option<String>,
    #[serde(default)]
    pub expected_sha256: Option<String>,
    #[serde(default)]
    pub verify_digest: Option<bool>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub endian: Option<String>,
    #[serde(default)]
    pub context: Option<u32>,
}

fn parse_sha256_hex_32(hex_str: &str) -> Result<[u8; 32], String> {
    let trimmed = hex_str.trim();
    if trimmed.len() != 64 {
        return Err("expected_sha256 must be 64 hex characters.".into());
    }
    let bytes = decode_hex_bytes(trimmed)?;
    bytes
        .try_into()
        .map_err(|_| "expected_sha256 must decode to 32 bytes.".to_string())
}

pub(crate) fn run_sleigh_compile(args: SleighCompileArgs) -> ToolResult {
    let format = args.format.as_deref().unwrap_or("slaspec");
    let expected_digest = args
        .expected_sha256
        .as_deref()
        .map(parse_sha256_hex_32)
        .transpose()?;

    let t0 = std::time::Instant::now();
    let mut cache_hit = false;
    let mut includes: Vec<String> = Vec::new();
    let source_sha256: Option<[u8; 32]>;
    let mut zsla_bytes: Option<usize> = None;

    let engine = if format == "zsla"
        || (args.source.is_none()
            && args.path.is_none()
            && (args.zsla_path.is_some() || (args.db_path.is_some() && args.cache_key.is_some())))
    {
        let blob = if let Some(zp) = args.zsla_path.as_deref() {
            std::fs::read(zp)
                .map_err(|e| format!("Could not read .zsla cache '{}': {e}", zp.display()))?
        } else if let (Some(db_path), Some(key)) =
            (args.db_path.as_deref(), args.cache_key.as_deref())
        {
            let db = zeus_core::db::ZeusDb::open(db_path)?;
            db.get_zsla_blob(key)?
                .ok_or_else(|| format!("No .zsla cache entry '{key}' in .zeusdb."))?
        } else {
            return Err("Loading .zsla requires zsla_path or db_path + cache_key.".into());
        };
        let verify_against = if args.verify_digest.unwrap_or(false)
            && let Some(path) = args.path.as_deref()
        {
            let (_, bundle) =
                zeus_sleigh::SleighEngine::from_slaspec_file(path, &args.include_dirs)?;
            Some(bundle.sha256)
        } else {
            expected_digest
        };
        let (eng, meta) = zeus_sleigh::SleighEngine::from_zsla(&blob, verify_against)?;
        cache_hit = true;
        zsla_bytes = Some(blob.len());
        source_sha256 = Some(parse_sha256_hex_32(&meta.source_digest_hex)?);
        eng
    } else if let Some(path) = args.path.as_deref() {
        let (eng, bundle) = zeus_sleigh::SleighEngine::from_slaspec_file(path, &args.include_dirs)?;
        includes = bundle.includes;
        source_sha256 = Some(bundle.sha256);
        eng
    } else if let Some(source) = args.source.as_deref() {
        match format {
            "slaspec" => {
                let eng = zeus_sleigh::SleighEngine::from_slaspec(source)?;
                source_sha256 = Some(zeus_sleigh::compute_source_digest("<inline>", source, &[]));
                eng
            }
            "sla_xml" => {
                let eng = zeus_sleigh::SleighEngine::from_sla_xml(source)?;
                source_sha256 = Some(zeus_sleigh::compute_source_digest("<xml>", source, &[]));
                eng
            }
            other => {
                return Err(format!(
                    "Unknown SLEIGH format '{other}' (use 'slaspec', 'sla_xml', or 'zsla')."
                ));
            }
        }
    } else {
        return Err(
            "zeus_sleigh_compile requires 'source', 'path', 'zsla_path', or 'db_path' + 'cache_key'."
                .into(),
        );
    };
    let load_ms = t0.elapsed().as_secs_f64() * 1000.0;

    if !cache_hit
        && (args.save_zsla.is_some() || (args.db_path.is_some() && args.cache_key.is_some()))
    {
        let digest = source_sha256.unwrap_or([0u8; 32]);
        let blob = engine.to_zsla(digest)?;
        zsla_bytes = Some(blob.len());
        if let Some(out_path) = args.save_zsla.as_deref() {
            if let Some(parent) = out_path.parent()
                && !parent.as_os_str().is_empty()
            {
                std::fs::create_dir_all(parent).map_err(|e| {
                    format!(
                        "Could not create directory for '{}': {e}",
                        out_path.display()
                    )
                })?;
            }
            std::fs::write(out_path, &blob)
                .map_err(|e| format!("Could not write .zsla '{}': {e}", out_path.display()))?;
        }
        if let (Some(db_path), Some(key)) = (args.db_path.as_deref(), args.cache_key.as_deref()) {
            let db = zeus_core::db::ZeusDb::open_or_create(db_path)?;
            db.set_zsla_blob(key, Some(&blob))?;
        }
    }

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
    let mut global_context_sets = Vec::new();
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
            for &(gaddr, gmask, gval) in &lifted.decoded.global_context_sets {
                global_context_sets.push(json!({
                    "address": format!("0x{gaddr:X}"),
                    "mask": format!("0x{gmask:X}"),
                    "value": format!("0x{gval:X}"),
                }));
            }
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
    let constructors: usize = engine.spec.tables.values().map(Vec::len).sum();
    let (decision_nodes, decision_max_depth) = engine.decision_stats();
    let zir_ops: Vec<Value> = zir_insns
        .iter()
        .map(|z| {
            json!({
                "address": format!("0x{:X}", z.address),
                "op": format!("{:?}", z.op),
                "note": z.note,
            })
        })
        .collect();
    Ok(json!({
        "endian": endian,
        "alignment": engine.spec.alignment,
        "pointer_bytes": engine.spec.pointer_bytes,
        "registers": engine.spec.registers.len(),
        "tokens": engine.spec.tokens.len(),
        "tables": engine.spec.tables.len(),
        "constructors": constructors,
        "decision_nodes": decision_nodes,
        "decision_max_depth": decision_max_depth,
        "pcode_ops": engine.spec.pcode_ops,
        "includes": includes,
        "cache_hit": cache_hit,
        "load_ms": load_ms,
        "source_sha256": source_sha256.map(|d| zeus_sleigh::digest_hex(&d)),
        "zsla_bytes": zsla_bytes,
        "global_context_sets": global_context_sets,
        "instructions": instructions,
        "zir_count": zir_insns.len(),
        "zir_ops": zir_ops,
    }))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct MetadataArgs {
    #[serde(default)]
    pub image: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkspaceArgs {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub base: Option<String>,
    #[serde(default)]
    pub resolve_deps: bool,
    #[serde(default)]
    pub search_dirs: Vec<String>,
    #[serde(default)]
    pub image_id: Option<u32>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub abi: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DscArgs {
    pub action: String,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub transitive_depth: Option<usize>,
    #[serde(default)]
    pub with_deps: bool,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub slot_address: Option<String>,
    #[serde(default)]
    pub raw_value: Option<String>,
    #[serde(default)]
    pub images: Option<Vec<String>>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub max_images: Option<usize>,
}

pub(crate) fn run_emulate_workspace(
    ws: &Workspace,
    document: &Document,
    address: u64,
    args: EmulateArgs,
) -> ToolResult {
    // Preserve Win64 multi-module SEH/loader behavior whenever Win64 loader flags are requested.
    if args.load_dependencies || !args.modules.is_empty() || ws.images().count() <= 1 {
        return run_emulate(document, address, args);
    }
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
    let primary = &ws.primary().analysis;
    let extra: Vec<&zeus_analysis::analysis::Analysis> = ws
        .images()
        .filter(|img| img.meta.id != ws.primary_id())
        .map(|img| &img.analysis)
        .collect();
    let res = emulate_workspace_function(
        primary,
        &extra,
        ws.slot_bindings(),
        ws.stub_redirects(),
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
        "written_ranges_count": res.written_ranges.len(),
        "workspace_images": ws.images().map(|img| json!({
            "id": img.meta.id,
            "name": img.meta.name,
            "mapped_base": format!("0x{:X}", img.meta.mapped_base),
            "mapped_size": img.meta.mapped_size,
        })).collect::<Vec<_>>(),
    });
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
    Ok(result)
}

pub(crate) fn apply_jni_recovery(
    ws: &mut Workspace,
    mut doc: Option<&mut Analysis>,
) -> Vec<RecoveredJniMethod> {
    let Some((onload_owner_id, onload_va)) = ws.images().find_map(|img| {
        img.analysis
            .by_name("JNI_OnLoad")
            .map(|va| (img.meta.id, va))
    }) else {
        return Vec::new();
    };
    let methods = {
        let extra = ws.extra_analyses();
        recover_jni_register_natives(
            &ws.primary().analysis,
            &extra,
            ws.slot_bindings(),
            ws.stub_redirects(),
            50_000,
        )
    };
    let primary_id = ws.primary_id();
    for m in &methods {
        let jni_name = format!("Java_{}_{}", m.class_name.replace('/', "_"), m.method_name);
        let Some(tid) = ws.image_at(m.address).map(|i| i.meta.id) else {
            continue;
        };
        if let Some(img) = ws.image_mut(tid) {
            if img.analysis.function(m.address).is_none() {
                let _ = img
                    .analysis
                    .define_code(m.address, 256, Some(jni_name.clone()));
            }
            img.analysis.set_symbol_name(m.address, jni_name.clone());
        }
        if tid == primary_id
            && let Some(d) = doc.as_deref_mut()
        {
            if d.function(m.address).is_none() {
                let _ = d.define_code(m.address, 256, Some(jni_name.clone()));
            }
            d.set_symbol_name(m.address, jni_name.clone());
        }
        ws.add_cross_xref(CrossImageXref {
            from_image: onload_owner_id,
            from_addr: onload_va,
            to_image: tid,
            to_addr: m.address,
            kind: CrossXrefKind::StubCall,
            symbol: Some(jni_name),
        });
    }
    let recovered_tuples: Vec<(String, String, String, u64)> = methods
        .iter()
        .map(|m| {
            (
                m.class_name.clone(),
                m.method_name.clone(),
                m.signature.clone(),
                m.address,
            )
        })
        .collect();
    ws.link_managed_native_bridges(&recovered_tuples);
    methods
}

pub(crate) fn resolve_workspace_ifuncs_with_emu(
    ws: &mut Workspace,
    mut doc: Option<&mut Analysis>,
) -> usize {
    let slot_bindings = ws.slot_bindings();
    let mut pending: Vec<(u32, u64, u64)> = Vec::new();
    for img in ws.images() {
        let img_id = img.meta.id;
        for (&slot_va, &resolver_va) in &img.analysis.layout.elf_ifuncs {
            if slot_bindings
                .get(&slot_va)
                .copied()
                .is_none_or(|cur| cur == resolver_va)
            {
                pending.push((img_id, slot_va, resolver_va));
            }
        }
    }
    if pending.is_empty() {
        return 0;
    }
    let primary_id = ws.primary_id();
    let mut resolved = 0usize;
    for (img_id, slot_va, resolver_va) in pending {
        let impl_va = {
            let extra = ws.extra_analyses();
            resolve_elf_ifunc_via_emu(
                &ws.primary().analysis,
                &extra,
                ws.slot_bindings(),
                ws.stub_redirects(),
                resolver_va,
            )
        };
        let Some(impl_va) = impl_va.filter(|&va| va != 0 && va != resolver_va) else {
            continue;
        };
        ws.insert_slot_binding(slot_va, impl_va);
        let is_exec = ws.image(img_id).is_some_and(|i| {
            i.analysis
                .layout
                .section(slot_va)
                .is_some_and(|s| s.executable)
        });
        if is_exec {
            ws.insert_stub_redirect(slot_va, impl_va);
        }
        let owner_id = ws.image_at(impl_va).map_or(img_id, |i| i.meta.id);
        let target_label = ws
            .image(owner_id)
            .and_then(|img| {
                img.analysis
                    .function(impl_va)
                    .map(|f| f.name.as_str())
                    .or_else(|| img.analysis.display_name(impl_va))
                    .filter(|n| !n.starts_with("sub_") && !n.starts_with("fn_"))
                    .map(str::to_owned)
            })
            .map_or_else(
                || format!("ifunc_0x{impl_va:X}"),
                |name| format!("ifunc_{name}"),
            );
        if let Some(img) = ws.image_mut(img_id) {
            img.analysis.set_symbol_name(slot_va, target_label.clone());
        }
        if img_id == primary_id
            && let Some(d) = doc.as_deref_mut()
        {
            d.set_symbol_name(slot_va, target_label.clone());
        }
        ws.add_cross_xref(CrossImageXref {
            from_image: img_id,
            from_addr: slot_va,
            to_image: owner_id,
            to_addr: impl_va,
            kind: CrossXrefKind::GotImport,
            symbol: Some(target_label),
        });
        resolved += 1;
    }
    resolved
}

pub(crate) fn run_workspace(
    ws: &mut Workspace,
    document: &mut Arc<Document>,
    annotations: &BTreeMap<u64, zeus_core::project::Annotation>,
    args: WorkspaceArgs,
    stage: &mut dyn FnMut(&'static str),
) -> ToolResult {
    match args.action.as_str() {
        "list" => {
            let images: Vec<Value> = ws
                .images()
                .map(|img| {
                    json!({
                        "id": img.meta.id,
                        "name": img.meta.name,
                        "install_name": img.meta.install_name,
                        "is_primary": img.meta.is_primary,
                        "format": img.meta.format,
                        "architecture": img.meta.architecture,
                        "bits": img.meta.bits,
                        "preferred_base": format!("0x{:X}", img.meta.preferred_base),
                        "mapped_base": format!("0x{:X}", img.meta.mapped_base),
                        "mapped_size": img.meta.mapped_size,
                        "slide": img.meta.slide,
                        "sha256": img.meta.sha256,
                        "dependencies": img.meta.dependencies,
                        "functions_count": img.analysis.functions.len(),
                        "symbols_count": img.analysis.layout.symbols.len(),
                        "origin": img.meta.origin,
                    })
                })
                .collect();
            Ok(json!({
                "primary_id": ws.primary_id(),
                "images_count": images.len(),
                "images": images,
                "cross_xrefs_count": ws.cross_xrefs().len(),
                "slot_bindings_count": ws.slot_bindings().len(),
                "stub_redirects_count": ws.stub_redirects().len(),
                "dsc_cache_path": ws.dsc_cache_path,
                "apk_path": ws.apk_path,
                "apk_abi": ws.apk_abi,
            }))
        }
        "mount" => {
            let path = args
                .path
                .as_deref()
                .ok_or("Supply path for workspace mount.")?;
            let path = Path::new(path);
            let search_dirs: Vec<PathBuf> = args.search_dirs.iter().map(PathBuf::from).collect();
            let mounted_ids = if args.resolve_deps {
                ws.mount_with_dependencies(path, &search_dirs)?
            } else {
                let base = args.base.as_deref().map(evidence::address).transpose()?;
                vec![ws.mount_file(path, base)?]
            };
            let ifuncs_resolved =
                resolve_workspace_ifuncs_with_emu(ws, Some(&mut Arc::make_mut(document).analysis));
            let jni = apply_jni_recovery(ws, Some(&mut Arc::make_mut(document).analysis));
            Ok(json!({
                "mounted_ids": mounted_ids,
                "images_count": ws.images().count(),
                "cross_xrefs_count": ws.cross_xrefs().len(),
                "slot_bindings_count": ws.slot_bindings().len(),
                "stub_redirects_count": ws.stub_redirects().len(),
                "ifuncs_resolved": ifuncs_resolved,
                "recovered_jni_count": jni.len(),
            }))
        }
        "mount_apk" => {
            let path = args
                .path
                .as_deref()
                .ok_or("Supply path for workspace mount_apk.")?;
            let ids = ws.mount_apk(Path::new(path), args.abi.as_deref())?;
            let jni = apply_jni_recovery(ws, Some(&mut Arc::make_mut(document).analysis));
            Ok(json!({
                "mounted_ids": ids,
                "apk_abi": ws.apk_abi,
                "images_count": ws.images().count(),
                "cross_xrefs_count": ws.cross_xrefs().len(),
                "recovered_jni_count": jni.len(),
                "recovered_jni": jni,
            }))
        }
        "recover_jni" => {
            let methods = apply_jni_recovery(ws, Some(&mut Arc::make_mut(document).analysis));
            Ok(json!({
                "recovered_count": methods.len(),
                "methods": methods,
            }))
        }
        "unmount" => {
            let target_id = if let Some(id) = args.image_id {
                id
            } else if let Some(ref name) = args.name {
                ws.image_by_name(name)
                    .map(|i| i.meta.id)
                    .ok_or_else(|| format!("Mounted image '{name}' not found."))?
            } else {
                return Err("Supply image_id or name for workspace unmount.".into());
            };
            ws.unmount_image(target_id)?;
            Ok(json!({
                "unmounted_id": target_id,
                "images_count": ws.images().count(),
            }))
        }
        "xrefs" => {
            let filter_img = args
                .image
                .as_deref()
                .and_then(|n| ws.image_by_name(n).map(|i| i.meta.id));
            let filter_addr = args.address.as_deref().map(evidence::address).transpose()?;
            let kind_lower = args.kind.as_deref().map(str::to_ascii_lowercase);
            let xrefs: Vec<Value> = ws
                .cross_xrefs()
                .iter()
                .filter(|x| filter_img.is_none_or(|id| x.from_image == id || x.to_image == id))
                .filter(|x| filter_addr.is_none_or(|a| x.from_addr == a || x.to_addr == a))
                .filter(|x| {
                    kind_lower.as_deref().is_none_or(|k| {
                        let lbl = x.kind.label().to_ascii_lowercase();
                        lbl == k || serde_json::to_string(&x.kind).is_ok_and(|s| s.contains(k))
                    })
                })
                .take(500)
                .map(|x| {
                    json!({
                        "from_image": ws.image(x.from_image).map(|i| i.meta.name.as_str()).unwrap_or("?"),
                        "from_addr": format!("0x{:X}", x.from_addr),
                        "to_image": ws.image(x.to_image).map(|i| i.meta.name.as_str()).unwrap_or("?"),
                        "to_addr": format!("0x{:X}", x.to_addr),
                        "kind": x.kind.label(),
                        "symbol": x.symbol,
                    })
                })
                .collect();
            Ok(json!({
                "total": ws.cross_xrefs().len(),
                "count": xrefs.len(),
                "xrefs": xrefs,
                "kinds": [
                    CrossXrefKind::StubCall.label(),
                    CrossXrefKind::GotImport.label(),
                    CrossXrefKind::IatImport.label(),
                    CrossXrefKind::ExportForward.label(),
                    CrossXrefKind::ObjcSuperclass.label(),
                    CrossXrefKind::ObjcProtocol.label(),
                    CrossXrefKind::ObjcBlock.label(),
                    CrossXrefKind::SwiftConformance.label(),
                    CrossXrefKind::SwiftWitness.label(),
                    CrossXrefKind::SwiftAsyncResume.label(),
                ],
            }))
        }
        "resolve" => {
            let query = args
                .query
                .as_deref()
                .ok_or("Supply query (symbol name or 0xVA) for workspace resolve.")?;
            if query.starts_with("0x") || query.starts_with("0X") {
                let va = evidence::address(query)?;
                let img = ws.image_at(va).ok_or_else(|| {
                    format!("Address 0x{va:X} does not belong to any mounted image.")
                })?;
                let sym = img
                    .analysis
                    .layout
                    .symbols
                    .iter()
                    .find(|s| s.address == Some(va))
                    .map(|s| s.name.clone());
                let func = img.analysis.function(va).map(|f| f.name.clone());
                return Ok(json!({
                    "image_id": img.meta.id,
                    "image": img.meta.name,
                    "address": format!("0x{va:X}"),
                    "symbol": sym,
                    "function": func,
                }));
            }
            let (img_id, va) = ws.resolve_location(query)?;
            let img = ws
                .images()
                .find(|i| i.meta.id == img_id)
                .ok_or_else(|| format!("Resolved image id {img_id} missing."))?;
            Ok(json!({
                "image_id": img_id,
                "image": img.meta.name,
                "address": format!("0x{va:X}"),
                "symbol": query,
            }))
        }
        "save_project" => {
            let out = args
                .output
                .as_deref()
                .ok_or("Supply output (.zeusdb path) for workspace save_project.")?;
            let out_path = Path::new(out);
            let mut primary_doc = Document::from_analysis(
                ws.primary().meta.name.clone(),
                document.path.clone(),
                ws.primary().analysis.clone(),
            );
            // If primary image is a DSC dylib, do not bind project.binary to the raw multi-GB cache path.
            if matches!(
                ws.primary().meta.origin,
                zeus_core::workspace::ImageOrigin::DscDylib { .. }
            ) {
                primary_doc.path = None;
            }
            let project = primary_doc.project(primary_doc.start_address(), annotations.clone());
            let counts = ws.save_to_zeusdb(&primary_doc, &project, None, out_path, stage)?;
            *document = Arc::new(primary_doc);
            Ok(json!({
                "project": out_path,
                "primary_sha256": document.analysis.hash,
                "images_count": ws.images().count(),
                "cross_xrefs_count": ws.cross_xrefs().len(),
                "coverage": counts,
            }))
        }
        other => Err(format!("Unknown workspace action '{other}'.")),
    }
}

pub(crate) fn run_dsc(
    dsc: &DscSession,
    ws: &mut Workspace,
    document: &mut Arc<Document>,
    args: DscArgs,
) -> ToolResult {
    match args.action.as_str() {
        "info" => Ok(json!({
            "cache_path": dsc.cache_path,
            "magic": dsc.header.magic,
            "architecture": dsc.header.architecture,
            "shared_region_start": format!("0x{:X}", dsc.header.shared_region_start),
            "shared_region_size": dsc.header.shared_region_size,
            "subcaches_count": dsc.subcache_entries.len(),
            "images_count": dsc.images.len(),
            "relative_selector_base": dsc.objc_relative_selector_base().map(|v| format!("0x{v:X}")),
            "mounted_images_count": ws.images().count(),
        })),
        "list" => {
            let filter = args.query.as_deref().unwrap_or("");
            let limit = args.limit.unwrap_or(100).min(2000);
            let matches = dsc.list_images(filter);
            let total = matches.len();
            let items: Vec<Value> = matches
                .into_iter()
                .take(limit)
                .map(|img| {
                    json!({
                        "basename": img.basename,
                        "path": img.path,
                        "address": format!("0x{:X}", img.address),
                    })
                })
                .collect();
            Ok(json!({
                "total": total,
                "returned": items.len(),
                "images": items,
            }))
        }
        "mount" => {
            let query =
                args.query.as_deref().or(args.image.as_deref()).ok_or(
                    "Supply query (dylib/framework name or install_name) for zeus_dsc mount.",
                )?;
            let depth = if args.with_deps {
                args.transitive_depth.unwrap_or(1)
            } else {
                args.transitive_depth.unwrap_or(0)
            };
            let mounted_ids = dsc.mount_dylib_into(ws, query, depth)?;
            // Refresh Document from primary image if primary was updated/mounted.
            let primary_analysis = ws.primary().analysis.clone();
            let primary_name = ws.primary().meta.name.clone();
            *document = Arc::new(Document::from_analysis(
                primary_name,
                None,
                primary_analysis,
            ));
            Ok(json!({
                "mounted_ids": mounted_ids,
                "primary_image": ws.primary().meta.name,
                "primary_base": format!("0x{:X}", ws.primary().meta.mapped_base),
                "workspace_images_count": ws.images().count(),
                "cross_xrefs_count": ws.cross_xrefs().len(),
                "slot_bindings_count": ws.slot_bindings().len(),
                "stub_redirects_count": ws.stub_redirects().len(),
            }))
        }
        "symbols" => {
            let query = args.image.as_deref().or(args.query.as_deref());
            let filter = args.filter.as_deref().unwrap_or("").to_ascii_lowercase();
            let limit = args.limit.unwrap_or(100).min(2000);
            let mut results = Vec::new();
            for img in ws.images() {
                if let Some(q) = query {
                    let ql = q.to_ascii_lowercase();
                    if !img.meta.name.to_ascii_lowercase().contains(&ql)
                        && !img
                            .meta
                            .install_name
                            .as_deref()
                            .is_some_and(|p| p.to_ascii_lowercase().contains(&ql))
                    {
                        continue;
                    }
                }
                for sym in &img.analysis.layout.symbols {
                    if !filter.is_empty() && !sym.name.to_ascii_lowercase().contains(&filter) {
                        continue;
                    }
                    results.push(json!({
                        "image": img.meta.name,
                        "name": sym.name,
                        "kind": sym.kind,
                        "address": sym.address.map(|a| format!("0x{a:X}")),
                    }));
                    if results.len() >= limit {
                        break;
                    }
                }
                if results.len() >= limit {
                    break;
                }
            }
            Ok(json!({
                "returned": results.len(),
                "symbols": results,
            }))
        }
        "resolve_pointer" => {
            let slot_va = args
                .slot_address
                .as_deref()
                .or(args.address.as_deref())
                .map(evidence::address)
                .transpose()?
                .ok_or("Supply address or slot_address for resolve_pointer.")?;
            let raw = if let Some(ref raw_str) = args.raw_value {
                evidence::address(raw_str)?
            } else {
                let bytes = dsc
                    .read_va(slot_va, 8)
                    .ok_or_else(|| format!("Could not read 8 bytes at 0x{slot_va:X} in DSC."))?;
                u64::from_le_bytes(bytes.try_into().map_err(|_| "Short read.")?)
            };
            let decoded = dsc
                .decode_pointer_at(slot_va, raw)
                .ok_or_else(|| format!("No slide/rebase decoding available at 0x{slot_va:X}."))?;
            let owner = dsc
                .image_owning_va(decoded.target_va)
                .map(|i| i.path.as_str());
            Ok(json!({
                "slot_va": format!("0x{slot_va:X}"),
                "raw_value": format!("0x{raw:X}"),
                "target_va": format!("0x{:X}", decoded.target_va),
                "is_auth": decoded.is_auth,
                "key": decoded.key,
                "diversity": decoded.diversity,
                "addr_div": decoded.addr_div,
                "slide_version": decoded.slide_version,
                "owner_image": owner,
            }))
        }
        "resolve_stub" => {
            let stub_va = args
                .address
                .as_deref()
                .map(evidence::address)
                .transpose()?
                .ok_or("Supply address for resolve_stub.")?;
            let (target, symbol) = dsc
                .resolve_stub_label(stub_va)
                .ok_or_else(|| format!("No stub target decoded at 0x{stub_va:X}."))?;
            let owner = dsc
                .image_owning_va(target.target_va)
                .map(|i| i.path.as_str());
            Ok(json!({
                "stub_va": format!("0x{stub_va:X}"),
                "target_va": format!("0x{:X}", target.target_va),
                "got_slot_va": target.got_slot_va.map(|va| format!("0x{va:X}")),
                "is_auth_stub": target.pac.as_ref().is_some_and(|p| p.is_auth),
                "pattern": target.pattern,
                "objc_selector": target.objc_selector,
                "symbol": symbol,
                "owner_image": owner,
            }))
        }
        "index_build" => {
            let queries: Vec<String> =
                if let Some(imgs) = args.images.clone().filter(|v| !v.is_empty()) {
                    imgs
                } else {
                    ws.images()
                        .filter_map(|m| m.meta.install_name.clone())
                        .collect()
                };
            if queries.is_empty() {
                return Err(
                    "Supply images:[...] or mount frameworks before zeus_dsc index_build.".into(),
                );
            }
            let out_path = if let Some(ref p) = args.output {
                PathBuf::from(p)
            } else if let Some(ref existing) = ws.dsc_index_path {
                existing.clone()
            } else {
                std::env::temp_dir().join(format!("hoz-dsc-index-{}.zeusdb", std::process::id()))
            };
            let max_images = args.max_images.unwrap_or(32);
            let meta = zeus_analysis::dsc_index::build_streaming_dsc_index(
                dsc, &queries, &out_path, max_images,
            )?;
            ws.dsc_index_path = Some(out_path.clone());
            Ok(json!({
                "index_path": out_path,
                "images_count": meta.images.len(),
                "symbols_count": meta.symbols_count,
                "selectors_count": meta.selectors_count,
                "edges_count": meta.edges_count,
                "images": meta.images,
            }))
        }
        "index_open" | "index_stats" | "query_symbol" | "query_selector" | "query_protocol" => {
            run_dsc_index_action(ws, args)
        }
        other => Err(format!("Unknown zeus_dsc action '{other}'.")),
    }
}

pub(crate) fn run_dsc_index_action(ws: &mut Workspace, args: DscArgs) -> ToolResult {
    let limit = args.limit.unwrap_or(100);
    match args.action.as_str() {
        "index_open" => {
            let raw_path = args
                .path
                .as_deref()
                .or(args.output.as_deref())
                .ok_or("Supply path to a .zeusdb DSC index for zeus_dsc index_open.")?;
            let path = PathBuf::from(raw_path);
            let idx = zeus_core::db::DscCrossIndex::open(&path)?
                .ok_or_else(|| format!("No DSC cross-image index found in {}", path.display()))?;
            ws.dsc_index_path = Some(path.clone());
            let meta = idx.meta();
            Ok(json!({
                "index_path": path,
                "schema_version": meta.schema_version,
                "cache_path": meta.cache_path,
                "cache_uuid": meta.cache_uuid,
                "images_count": meta.images.len(),
                "symbols_count": meta.symbols_count,
                "selectors_count": meta.selectors_count,
                "edges_count": meta.edges_count,
                "images": meta.images,
            }))
        }
        "index_stats" => {
            let path = args
                .path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| ws.dsc_index_path.clone())
                .ok_or("No DSC cross-image index is open in this session.")?;
            let idx = zeus_core::db::DscCrossIndex::open(&path)?
                .ok_or_else(|| format!("No DSC cross-image index found in {}", path.display()))?;
            let meta = idx.meta();
            Ok(json!({
                "index_path": path,
                "schema_version": meta.schema_version,
                "cache_path": meta.cache_path,
                "cache_uuid": meta.cache_uuid,
                "images_count": meta.images.len(),
                "symbols_count": meta.symbols_count,
                "selectors_count": meta.selectors_count,
                "edges_count": meta.edges_count,
                "images": meta.images,
            }))
        }
        "query_symbol" => {
            let query = args
                .query
                .as_deref()
                .ok_or("Supply query (symbol name) for zeus_dsc query_symbol.")?;
            let path = args
                .path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| ws.dsc_index_path.clone())
                .ok_or("No DSC cross-image index is open in this session.")?;
            let idx = zeus_core::db::DscCrossIndex::open(&path)?
                .ok_or_else(|| format!("No DSC cross-image index found in {}", path.display()))?;
            let res = idx.query_symbol(query, limit)?;
            Ok(json!(res))
        }
        "query_selector" => {
            let sel = args
                .query
                .as_deref()
                .ok_or("Supply query (ObjC selector name) for zeus_dsc query_selector.")?;
            let path = args
                .path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| ws.dsc_index_path.clone())
                .ok_or("No DSC cross-image index is open in this session.")?;
            let idx = zeus_core::db::DscCrossIndex::open(&path)?
                .ok_or_else(|| format!("No DSC cross-image index found in {}", path.display()))?;
            let res = idx.query_selector(sel, limit)?;
            Ok(json!(res))
        }
        "query_protocol" => {
            let proto = args.query.as_deref().unwrap_or("");
            let path = args
                .path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| ws.dsc_index_path.clone())
                .ok_or("No DSC cross-image index is open in this session.")?;
            let idx = zeus_core::db::DscCrossIndex::open(&path)?
                .ok_or_else(|| format!("No DSC cross-image index found in {}", path.display()))?;
            let res = idx.query_protocol(proto, limit)?;
            Ok(json!(res))
        }
        other => Err(format!("Unknown zeus_dsc action '{other}'.")),
    }
}

fn populate_managed_types(
    ws: &Workspace,
    analysis: &Analysis,
    owner_id: u32,
    staged: &mut TypeLibrary,
) {
    let bits = u16::from(analysis.layout.bits.max(32));
    let conv = default_convention(analysis.layout.architecture, analysis.layout.format);

    let register_addr_sig =
        |staged: &mut TypeLibrary, addr: u64, label: &str, sig: &FunctionSignature| {
            staged
                .functions
                .entry(label.to_owned())
                .or_insert_with(|| sig.clone());
            if let Some(disp) = analysis.display_name(addr) {
                staged
                    .functions
                    .entry(disp.to_owned())
                    .or_insert_with(|| sig.clone());
            }
            if let Some(func) = analysis.function(addr) {
                staged
                    .functions
                    .entry(func.name.clone())
                    .or_insert_with(|| sig.clone());
            }
        };

    // 1. IL2CPP class structs & method signatures
    for (_, recon) in ws.il2cpp_overlays().values() {
        let (structs, sigs) = recon.to_type_entries(conv, bits);
        for (sname, sty) in structs {
            staged.definitions.entry(sname).or_insert(sty);
        }
        let sig_map: BTreeMap<String, FunctionSignature> = sigs.into_iter().collect();
        for m in &recon.methods {
            if let Some(sig) = sig_map.get(&m.full_name)
                && ws.image_at(m.va).is_some_and(|i| i.meta.id == owner_id)
            {
                register_addr_sig(staged, m.va, &m.full_name, sig);
            }
        }
    }

    // 2. JNI & P/Invoke & R2R bridges targeting `owner_id`
    for b in ws.managed_bridges() {
        if b.native_image_id != owner_id {
            continue;
        }
        match b.kind {
            CrossXrefKind::JniStaticExport | CrossXrefKind::JniRegisterNatives => {
                let is_static = ws.android_bundles().values().any(|bundle| {
                    bundle
                        .find_method(Some(&b.managed_class), &b.managed_method)
                        .is_some_and(|(_, _, m)| (m.access_flags & ACC_STATIC) != 0)
                });
                if let Some(sig) =
                    jni_function_signature(is_static, &b.managed_signature, conv, bits)
                {
                    register_addr_sig(staged, b.native_addr, &b.native_symbol, &sig);
                }
            }
            CrossXrefKind::PInvokeImport => {
                for asm in ws.dotnet_assemblies().values() {
                    if let Some((_, m)) = asm.find_method(Some(&b.managed_class), &b.managed_method)
                    {
                        let sig = asm.pinvoke_native_signature(m, conv, bits);
                        register_addr_sig(staged, b.native_addr, &b.native_symbol, &sig);
                        break;
                    }
                }
            }
            CrossXrefKind::R2RPrecompiled => {
                for asm in ws.dotnet_assemblies().values() {
                    if let Some((_, m)) = asm.find_method(Some(&b.managed_class), &b.managed_method)
                    {
                        let sig = asm.pinvoke_native_signature(m, conv, bits);
                        register_addr_sig(staged, b.native_addr, &b.native_symbol, &sig);
                        break;
                    }
                }
            }
            _ => {}
        }
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ManagedArgs {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub image: Option<String>,
    #[serde(default)]
    pub image_id: Option<u32>,
    #[serde(default)]
    pub class_name: Option<String>,
    #[serde(default)]
    pub method: Option<String>,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub query: Option<String>,
    #[serde(default)]
    pub kind: Option<String>,
    #[serde(default)]
    pub from: Option<String>,
    #[serde(default)]
    pub to: Option<String>,
    #[serde(default)]
    pub param_index: Option<usize>,
    #[serde(default)]
    pub source_substring: Option<String>,
    #[serde(default)]
    pub xor_key: Option<String>,
    #[serde(default)]
    pub raw: Option<bool>,
    #[serde(default)]
    pub decrypt_wasm_path: Option<String>,
    #[serde(default)]
    pub decrypt_func: Option<String>,
    #[serde(default)]
    pub decrypt_fuel: Option<u64>,
    #[serde(default)]
    pub decrypt_command: Option<Vec<String>>,
    #[serde(default)]
    pub decrypt_args: Option<Value>,
    #[serde(default)]
    pub decrypt_timeout_ms: Option<u64>,
    #[serde(default)]
    pub emulate_init: Option<bool>,
    #[serde(default)]
    pub limit: Option<usize>,
}

pub(crate) fn sync_workspace_analysis_symbols(
    ws: &Workspace,
    doc_analysis: &mut zeus_analysis::Analysis,
) {
    let pid = ws.primary_id();
    let updates: Vec<(u64, String, bool)> = ws
        .primary()
        .analysis
        .layout
        .symbols
        .iter()
        .filter_map(|s| s.address.map(|a| (a, s.name.clone(), false)))
        .chain(
            ws.cross_xrefs()
                .iter()
                .filter(|x| x.from_image == pid || x.to_image == pid)
                .filter_map(|x| {
                    let addr = if x.to_image == pid {
                        x.to_addr
                    } else {
                        x.from_addr
                    };
                    let is_managed_rename = matches!(
                        x.kind,
                        CrossXrefKind::Il2CppMethod
                            | CrossXrefKind::R2RPrecompiled
                            | CrossXrefKind::OatPrecompiled
                            | CrossXrefKind::JniRegisterNatives
                    );
                    x.symbol
                        .as_ref()
                        .map(|s| (addr, s.clone(), is_managed_rename))
                }),
        )
        .collect();
    // Cap eager per-entrypoint `define_code` refreshes on massive R2R assemblies (> 128 methods)
    // so initial load stays sub-second; individual methods still decode on demand.
    let mut split_budget = 128usize;
    for (addr, sym_name, rename_fn) in updates {
        if split_budget > 0
            && doc_analysis
                .function(addr)
                .is_none_or(|f| rename_fn && f.start != addr)
        {
            let _ = doc_analysis.define_code(addr, 256, Some(sym_name.clone()));
            split_budget -= 1;
        }
        if rename_fn {
            doc_analysis.rename_symbol(addr, sym_name);
        } else {
            doc_analysis.set_symbol_name(addr, sym_name);
        }
    }
}

fn sync_workspace_primary_symbols(ws: &Workspace, doc: &mut Arc<Document>) {
    let doc_analysis = &mut Arc::make_mut(doc).analysis;
    sync_workspace_analysis_symbols(ws, doc_analysis);
}

pub(crate) fn run_managed(
    ws: &mut Workspace,
    document: &mut Arc<Document>,
    args: ManagedArgs,
) -> ToolResult {
    let limit = args.limit.unwrap_or(200).clamp(1, 5000);
    match args.action.as_str() {
        "info" => {
            let android_summaries: Vec<Value> = ws
                .android_bundles()
                .values()
                .map(|b| {
                    let class_count: usize = b.dex_files.iter().map(|d| d.classes.len()).sum();
                    let method_count: usize = b
                        .dex_files
                        .iter()
                        .map(|d| d.classes.iter().map(|c| c.methods.len()).sum::<usize>())
                        .sum();
                    json!({
                        "name": b.name,
                        "kind": b.kind.label(),
                        "dex_count": b.dex_files.len(),
                        "classes_count": class_count,
                        "methods_count": method_count,
                        "manifest_package": b.manifest.as_ref().map(|m| m.package.as_str()),
                        "resources_count": b.resources.as_ref().map_or(0, |r| r.entries.len()),
                        "vdex": b.vdex,
                        "oat": b.oat,
                    })
                })
                .collect();
            let dotnet_summaries: Vec<Value> = ws
                .dotnet_assemblies()
                .values()
                .map(|a| {
                    let method_count: usize = a.cli.types.iter().map(|t| t.methods.len()).sum();
                    let pinvoke_count: usize = a
                        .cli
                        .types
                        .iter()
                        .map(|t| t.methods.iter().filter(|m| m.pinvoke.is_some()).count())
                        .sum();
                    json!({
                        "name": a.name,
                        "runtime_version": a.cli.runtime_version,
                        "types_count": a.cli.types.len(),
                        "methods_count": method_count,
                        "pinvoke_count": pinvoke_count,
                        "r2r": a.r2r,
                    })
                })
                .collect();
            let il2cpp_summaries: Vec<Value> = ws
                .il2cpp_overlays()
                .values()
                .map(|(meta, recon)| {
                    json!({
                        "version": meta.version,
                        "images_count": meta.images.len(),
                        "types_count": meta.types.len(),
                        "generic_params_count": meta.generic_params.len(),
                        "properties_count": meta.properties.len(),
                        "decrypted_xor_key": meta.decrypted_xor_key,
                        "header_recovered_heuristically": meta.header_recovered_heuristically,
                        "decryption_method": meta.decryption_method,
                        "reconstructed_methods": recon.methods.len(),
                        "reconstructed_classes": recon.classes.len(),
                        "string_literals_count": recon.string_literals.len(),
                        "code_registration_va": recon.code_registration_va.map(|v| format!("0x{v:X}")),
                        "metadata_registration_va": recon.metadata_registration_va.map(|v| format!("0x{v:X}")),
                    })
                })
                .collect();
            let native_aot_summaries: Vec<Value> = ws
                .native_aot_modules()
                .iter()
                .map(|(&img_id, aot)| {
                    json!({
                        "image_id": img_id,
                        "image_name": ws.images().find(|i| i.meta.id == img_id).map(|i| i.meta.name.as_str()),
                        "format": aot.format,
                        "rtr_header_va": aot.rtr_header_va.map(|v| format!("0x{v:X}")),
                        "major_version": aot.major_version,
                        "minor_version": aot.minor_version,
                        "has_hydrated_section": aot.has_hydrated_section,
                        "sections_count": aot.sections.len(),
                        "frozen_strings_count": aot.frozen_strings.len(),
                        "method_tables_count": aot.method_tables.len(),
                        "methods_count": aot.methods.len(),
                        "gc_info_count": aot.gc_info_count,
                        "dispatch_map_count": aot.dispatch_map_count,
                        "reflection_blob_size": aot.reflection_blob_size,
                    })
                })
                .collect();
            Ok(json!({
                "managed_modules": ws.managed_modules(),
                "android": android_summaries,
                "dotnet": dotnet_summaries,
                "il2cpp": il2cpp_summaries,
                "native_aot": native_aot_summaries,
                "bridges_count": ws.managed_bridges().len(),
            }))
        }
        "native_aot" => {
            let target_img_id = args.image_id.or_else(|| {
                args.image
                    .as_deref()
                    .and_then(|n| ws.image_by_name(n).map(|i| i.meta.id))
            });
            let q = args.query.as_deref().unwrap_or("").to_ascii_lowercase();
            let modules: Vec<Value> = ws
                .native_aot_modules()
                .iter()
                .filter(|&(&id, _)| target_img_id.is_none_or(|t| t == id))
                .map(|(&img_id, aot)| {
                    let methods: Vec<_> = aot
                        .methods
                        .iter()
                        .filter(|m| {
                            q.is_empty()
                                || m.name.to_ascii_lowercase().contains(&q)
                                || m.class_name.to_ascii_lowercase().contains(&q)
                        })
                        .take(limit)
                        .collect();
                    let frozen_strings: Vec<_> = aot
                        .frozen_strings
                        .iter()
                        .filter(|s| q.is_empty() || s.value.to_ascii_lowercase().contains(&q))
                        .take(limit)
                        .collect();
                    let method_tables: Vec<_> = aot
                        .method_tables
                        .iter()
                        .filter(|mt| {
                            q.is_empty()
                                || mt
                                    .name
                                    .as_deref()
                                    .unwrap_or("")
                                    .to_ascii_lowercase()
                                    .contains(&q)
                        })
                        .take(limit)
                        .collect();
                    json!({
                        "image_id": img_id,
                        "image_name": ws.images().find(|i| i.meta.id == img_id).map(|i| i.meta.name.as_str()),
                        "format": aot.format,
                        "rtr_header_va": aot.rtr_header_va.map(|v| format!("0x{v:X}")),
                        "major_version": aot.major_version,
                        "minor_version": aot.minor_version,
                        "has_hydrated_section": aot.has_hydrated_section,
                        "module_section_name": aot.module_section_name,
                        "sections_count": aot.sections.len(),
                        "sections": aot.sections,
                        "frozen_strings_count": aot.frozen_strings.len(),
                        "frozen_strings": frozen_strings,
                        "method_tables_count": aot.method_tables.len(),
                        "method_tables": method_tables,
                        "methods_count": aot.methods.len(),
                        "methods": methods,
                        "gc_info_count": aot.gc_info_count,
                        "dispatch_map_count": aot.dispatch_map_count,
                        "reflection_blob_size": aot.reflection_blob_size,
                    })
                })
                .collect();
            Ok(json!({ "count": modules.len(), "modules": modules }))
        }
        "manifest" => {
            let manifest = ws
                .android_bundles()
                .values()
                .find_map(|b| b.manifest.clone())
                .ok_or("No AndroidManifest.xml is loaded in this workspace.")?;
            Ok(json!({ "manifest": manifest }))
        }
        "resources" => {
            let q = args.query.as_deref().unwrap_or("").to_ascii_lowercase();
            let mut items = Vec::new();
            for b in ws.android_bundles().values() {
                if let Some(res) = &b.resources {
                    for e in res.entries.values() {
                        if !q.is_empty()
                            && !e.r_name.to_ascii_lowercase().contains(&q)
                            && !e
                                .value
                                .as_deref()
                                .unwrap_or("")
                                .to_ascii_lowercase()
                                .contains(&q)
                        {
                            continue;
                        }
                        items.push(json!({
                            "id": format!("0x{:08X}", e.id),
                            "r_name": e.r_name,
                            "type": e.type_name,
                            "name": e.name,
                            "value": e.value,
                            "package": e.package,
                        }));
                        if items.len() >= limit {
                            break;
                        }
                    }
                }
            }
            Ok(json!({ "count": items.len(), "resources": items }))
        }
        "classes" => {
            let q = args.query.as_deref().unwrap_or("").to_ascii_lowercase();
            let mut items = Vec::new();
            for b in ws.android_bundles().values() {
                for (dex, cls) in b.all_classes() {
                    if !q.is_empty() && !cls.java_name.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    items.push(json!({
                        "runtime": "android",
                        "source": dex.name,
                        "name": cls.java_name,
                        "superclass": cls.superclass,
                        "methods_count": cls.methods.len(),
                        "fields_count": cls.fields.len(),
                        "is_kotlin": cls.kotlin_metadata.is_some(),
                        "has_coroutines": cls.kotlin_metadata.as_ref().is_some_and(|k| k.has_coroutines),
                        "is_data_class": cls.kotlin_metadata.as_ref().is_some_and(|k| k.is_data_class),
                        "is_sealed": cls.kotlin_metadata.as_ref().is_some_and(|k| k.is_sealed),
                        "is_object": cls.kotlin_metadata.as_ref().is_some_and(|k| k.is_object),
                        "is_value_class": cls.kotlin_metadata.as_ref().is_some_and(|k| k.is_value_class),
                        "fq_name": cls.kotlin_metadata.as_ref().and_then(|k| k.fq_name.as_deref()),
                    }));
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            for a in ws.dotnet_assemblies().values() {
                for td in &a.cli.types {
                    if !q.is_empty() && !td.full_name.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    items.push(json!({
                        "runtime": "dotnet",
                        "source": a.name,
                        "name": td.full_name,
                        "extends": td.extends,
                        "methods_count": td.methods.len(),
                        "fields_count": td.fields.len(),
                        "properties_count": td.properties.len(),
                        "events_count": td.events.len(),
                        "is_record": td.is_record,
                        "record_declaration": td.record_declaration,
                    }));
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            for (_, recon) in ws.il2cpp_overlays().values() {
                for cls in &recon.classes {
                    if !q.is_empty() && !cls.full_name.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    items.push(json!({
                        "runtime": "il2cpp",
                        "name": cls.full_name,
                        "methods_count": cls.methods.len(),
                        "fields_count": cls.fields.len(),
                    }));
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            for (&img_id, aot) in ws.native_aot_modules() {
                let mut per_class: BTreeMap<&str, usize> = BTreeMap::new();
                for m in &aot.methods {
                    *per_class.entry(m.class_name.as_str()).or_insert(0) += 1;
                }
                for (cname, mcount) in per_class {
                    if items.len() >= limit {
                        break;
                    }
                    if !q.is_empty() && !cname.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    items.push(json!({
                        "runtime": "native_aot",
                        "image_id": img_id,
                        "name": cname,
                        "methods_count": mcount,
                    }));
                }
            }
            Ok(json!({ "count": items.len(), "classes": items }))
        }
        "methods" => {
            let cls_q = args.class_name.as_deref().map(str::to_ascii_lowercase);
            let q = args.query.as_deref().unwrap_or("").to_ascii_lowercase();
            let mut items = Vec::new();
            for b in ws.android_bundles().values() {
                for m in b.all_methods() {
                    if let Some(ref cq) = cls_q
                        && !m.class_name.to_ascii_lowercase().contains(cq)
                    {
                        continue;
                    }
                    if !q.is_empty()
                        && !m.method_name.to_ascii_lowercase().contains(&q)
                        && !m.class_name.to_ascii_lowercase().contains(&q)
                    {
                        continue;
                    }
                    items.push(json!({ "runtime": "android", "info": m }));
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            for a in ws.dotnet_assemblies().values() {
                for m in a.all_methods() {
                    if let Some(ref cq) = cls_q
                        && !m.type_name.to_ascii_lowercase().contains(cq)
                    {
                        continue;
                    }
                    if !q.is_empty()
                        && !m.method_name.to_ascii_lowercase().contains(&q)
                        && !m.type_name.to_ascii_lowercase().contains(&q)
                    {
                        continue;
                    }
                    items.push(json!({ "runtime": "dotnet", "info": m }));
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            for (_, recon) in ws.il2cpp_overlays().values() {
                for m in &recon.methods {
                    if let Some(ref cq) = cls_q
                        && !m.class_name.to_ascii_lowercase().contains(cq)
                    {
                        continue;
                    }
                    if !q.is_empty() && !m.full_name.to_ascii_lowercase().contains(&q) {
                        continue;
                    }
                    items.push(json!({
                        "runtime": "il2cpp",
                        "full_name": m.full_name,
                        "va": format!("0x{:X}", m.va),
                        "is_static": m.is_static,
                        "params": m.param_names,
                    }));
                    if items.len() >= limit {
                        break;
                    }
                }
            }
            for (&img_id, aot) in ws.native_aot_modules() {
                for m in &aot.methods {
                    if items.len() >= limit {
                        break;
                    }
                    if let Some(ref cq) = cls_q
                        && !m.class_name.to_ascii_lowercase().contains(cq)
                    {
                        continue;
                    }
                    if !q.is_empty()
                        && !m.name.to_ascii_lowercase().contains(&q)
                        && !m.class_name.to_ascii_lowercase().contains(&q)
                    {
                        continue;
                    }
                    items.push(json!({
                        "runtime": "native_aot",
                        "image_id": img_id,
                        "class_name": m.class_name,
                        "method_name": m.method_name,
                        "full_name": m.name,
                        "va": format!("0x{:X}", m.native_va),
                        "size": m.size,
                        "source": m.source,
                    }));
                }
            }
            Ok(json!({ "count": items.len(), "methods": items }))
        }
        "disassemble" => {
            let loc = args
                .method
                .as_deref()
                .or(args.location.as_deref())
                .ok_or("Supply `method` or `location` for zeus_managed disassemble.")?;
            let cls = args.class_name.as_deref();
            for b in ws.android_bundles().values() {
                if let Ok(lines) = b.disassemble_method(cls, loc) {
                    return Ok(json!({
                        "runtime": "android",
                        "method": loc,
                        "lines": lines,
                    }));
                }
            }
            for a in ws.dotnet_assemblies().values() {
                if let Ok(lines) = a.disassemble_method(cls, loc) {
                    return Ok(json!({
                        "runtime": "dotnet",
                        "method": loc,
                        "lines": lines,
                    }));
                }
            }
            Err(format!("Managed method '{loc}' not found in workspace."))
        }
        "decompile" => {
            let loc = args
                .method
                .as_deref()
                .or(args.location.as_deref())
                .ok_or("Supply `method` or `location` for zeus_managed decompile.")?;
            let cls = args.class_name.as_deref();
            let raw = args.raw.unwrap_or(false);
            for b in ws.android_bundles().values() {
                if let Ok(res) = b.decompile_method_with_options(cls, loc, raw) {
                    return Ok(json!({
                        "runtime": "android",
                        "result": res,
                    }));
                }
            }
            for a in ws.dotnet_assemblies().values() {
                if let Ok(res) = a.decompile_method(cls, loc) {
                    return Ok(json!({
                        "runtime": "dotnet",
                        "result": res,
                    }));
                }
            }
            Err(format!("Managed method '{loc}' not found in workspace."))
        }
        "bridges" => {
            let kind_q = args.kind.as_deref().map(str::to_ascii_lowercase);
            let q = args.query.as_deref().unwrap_or("").to_ascii_lowercase();
            let bridges: Vec<Value> = ws
                .managed_bridges()
                .iter()
                .filter(|b| {
                    kind_q
                        .as_deref()
                        .is_none_or(|k| b.kind.label().to_ascii_lowercase().contains(k))
                })
                .filter(|b| {
                    q.is_empty()
                        || b.managed_class.to_ascii_lowercase().contains(&q)
                        || b.managed_method.to_ascii_lowercase().contains(&q)
                        || b.native_symbol.to_ascii_lowercase().contains(&q)
                })
                .map(|b| {
                    json!({
                        "managed_module": b.managed_module,
                        "managed_class": b.managed_class,
                        "managed_method": b.managed_method,
                        "managed_signature": b.managed_signature,
                        "native_image": b.native_image_name,
                        "native_addr": format!("0x{:X}", b.native_addr),
                        "native_symbol": b.native_symbol,
                        "kind": b.kind.label(),
                        "direction": b.direction,
                    })
                })
                .collect();
            Ok(json!({ "count": bridges.len(), "bridges": bridges }))
        }
        "apply_il2cpp" => {
            let path = args
                .path
                .as_deref()
                .ok_or("Supply `path` to global-metadata.dat for apply_il2cpp.")?;
            let target_id = args.image_id.or_else(|| {
                args.image
                    .as_deref()
                    .and_then(|n| ws.image_by_name(n).map(|i| i.meta.id))
            });
            let key_bytes: Option<Vec<u8>> = args.xor_key.as_deref().and_then(|s| {
                let hex_str = s
                    .strip_prefix("0x")
                    .or_else(|| s.strip_prefix("0X"))
                    .unwrap_or(s);
                if hex_str.len() >= 2
                    && hex_str.len().is_multiple_of(2)
                    && hex_str.bytes().all(|b| b.is_ascii_hexdigit())
                {
                    (0..hex_str.len())
                        .step_by(2)
                        .map(|i| u8::from_str_radix(&hex_str[i..i + 2], 16).ok())
                        .collect()
                } else {
                    Some(s.as_bytes().to_vec())
                }
            });
            let meta_abs = std::fs::canonicalize(path)
                .map_err(|e| format!("Could not resolve {path}: {e}"))?;
            let mut payload =
                std::fs::read(&meta_abs).map_err(|e| format!("Could not read {path}: {e}"))?;
            let mut decrypt_method: Option<String> = None;
            if let Some(ref wasm_path) = args.decrypt_wasm_path {
                let wasm_abs = std::fs::canonicalize(wasm_path)
                    .map_err(|e| format!("Could not resolve decryptor {wasm_path}: {e}"))?;
                let wasm_bytes = std::fs::read(&wasm_abs)
                    .map_err(|e| format!("Could not read decryptor {wasm_path}: {e}"))?;
                let func = args.decrypt_func.as_deref().unwrap_or("decrypt_metadata");
                let fuel = args.decrypt_fuel.unwrap_or(2_000_000);
                payload = run_wasm_decryptor(
                    &wasm_bytes,
                    func,
                    &payload,
                    key_bytes.as_deref(),
                    fuel,
                    64 * 1024 * 1024,
                )?;
                decrypt_method = Some("wasm_plugin".into());
            } else if let Some(ref cmd) = args.decrypt_command {
                let ipc_args = args.decrypt_args.as_ref().unwrap_or(&Value::Null);
                let timeout_ms = args.decrypt_timeout_ms.unwrap_or(10_000);
                payload = run_ipc_decryptor(cmd, &payload, ipc_args, timeout_ms)?;
                decrypt_method = Some("ipc_plugin".into());
            }

            let resolved_tid = target_id
                .or_else(|| {
                    ws.images()
                        .find(|i| {
                            let low = i.meta.name.to_ascii_lowercase();
                            low.contains("il2cpp") || low.contains("gameassembly")
                        })
                        .map(|i| i.meta.id)
                })
                .unwrap_or_else(|| ws.primary_id());

            let init_recovery = if args.emulate_init.unwrap_or(false) {
                let target_img = ws
                    .images()
                    .find(|i| i.meta.id == resolved_tid)
                    .ok_or_else(|| format!("Target image id {resolved_tid} not found."))?;
                let extra: Vec<&zeus_analysis::analysis::Analysis> = ws
                    .images()
                    .filter(|i| i.meta.id != resolved_tid)
                    .map(|i| &i.analysis)
                    .collect();
                recover_il2cpp_init_registration(
                    &target_img.analysis,
                    &extra,
                    ws.slot_bindings(),
                    ws.stub_redirects(),
                    100_000,
                )
            } else {
                None
            };
            let reg_overrides = init_recovery.as_ref().map(|r| {
                (
                    Some(r.code_registration_va).filter(|&v| v != 0),
                    Some(r.metadata_registration_va).filter(|&v| v != 0),
                    r.ram_overlay.clone(),
                )
            });

            let (meta, methods_applied, classes_count) = ws.apply_il2cpp_metadata_bytes(
                &meta_abs,
                &payload,
                Some(resolved_tid),
                if decrypt_method.is_some() {
                    None
                } else {
                    key_bytes.as_deref()
                },
                decrypt_method,
                reg_overrides,
            )?;
            let overlay_pair = ws.il2cpp_overlays().get(&meta.id).cloned();
            let overlay_meta = overlay_pair.as_ref().map(|(m, _)| m);
            let overlay_recon = overlay_pair.as_ref().map(|(_, r)| r);
            sync_workspace_primary_symbols(ws, document);
            Ok(json!({
                "module": meta,
                "methods_applied": methods_applied,
                "classes_count": classes_count,
                "bridges_count": ws.managed_bridges().len(),
                "decrypted_xor_key": overlay_meta.and_then(|m| m.decrypted_xor_key.clone()),
                "decryption_method": overlay_meta.and_then(|m| m.decryption_method.clone()),
                "header_recovered_heuristically": overlay_meta.is_some_and(|m| m.header_recovered_heuristically),
                "init_emulated": init_recovery.is_some(),
                "init_func_va": init_recovery.as_ref().map(|r| format!("0x{:X}", r.init_func_va)),
                "code_registration_va": overlay_recon.and_then(|r| r.code_registration_va).map(|v| format!("0x{v:X}")),
                "metadata_registration_va": overlay_recon.and_then(|r| r.metadata_registration_va).map(|v| format!("0x{v:X}")),
                "generic_params_count": overlay_meta.map_or(0, |m| m.generic_params.len()),
                "properties_count": overlay_meta.map_or(0, |m| m.properties.len()),
            }))
        }
        "mount" => {
            let path = args
                .path
                .as_deref()
                .ok_or("Supply `path` for zeus_managed mount.")?;
            let target_id = args.image_id.or_else(|| {
                args.image
                    .as_deref()
                    .and_then(|n| ws.image_by_name(n).map(|i| i.meta.id))
            });
            let meta = ws.mount_managed_file(Path::new(path), target_id)?;
            sync_workspace_primary_symbols(ws, document);
            Ok(json!({
                "module": meta,
                "bridges_count": ws.managed_bridges().len(),
                "cross_xrefs_count": ws.cross_xrefs().len(),
            }))
        }
        "call_path" => {
            let from = args
                .from
                .as_deref()
                .ok_or("Supply `from` for zeus_managed call_path.")?;
            let to = args
                .to
                .as_deref()
                .ok_or("Supply `to` for zeus_managed call_path.")?;
            let mut adj: BTreeMap<String, Vec<String>> = BTreeMap::new();
            for b in ws.android_bundles().values() {
                for (u, v) in b.call_edges() {
                    adj.entry(u).or_default().push(v);
                }
            }
            for a in ws.dotnet_assemblies().values() {
                for (u, v) in a.call_edges() {
                    adj.entry(u).or_default().push(v);
                }
            }
            for br in ws.managed_bridges() {
                let mnode = format!("{}.{}", br.managed_class, br.managed_method);
                let nnode = ws
                    .image(br.native_image_id)
                    .and_then(|img| {
                        img.analysis
                            .function(br.native_addr)
                            .map(|f| f.name.clone())
                    })
                    .unwrap_or_else(|| br.native_symbol.clone());
                if br.direction == "native_to_managed" {
                    adj.entry(nnode).or_default().push(mnode);
                } else {
                    adj.entry(mnode.clone()).or_default().push(nnode.clone());
                    if nnode != br.native_symbol {
                        adj.entry(nnode).or_default().push(br.native_symbol.clone());
                    }
                }
            }
            for img in ws.images() {
                for func in &img.analysis.functions {
                    let from_name = func.name.clone();
                    for r in img.analysis.outgoing(func.start, func.end) {
                        if let Some(callee) = img.analysis.function(r.to) {
                            adj.entry(from_name.clone())
                                .or_default()
                                .push(callee.name.clone());
                        }
                    }
                }
            }
            let match_node = |q: &str| -> String {
                if adj.contains_key(q) {
                    return q.to_owned();
                }
                adj.keys()
                    .find(|k| k.ends_with(&format!(".{q}")) || k.eq_ignore_ascii_case(q))
                    .cloned()
                    .unwrap_or_else(|| q.to_owned())
            };
            let start = match_node(from);
            let goal = to;
            let mut q = std::collections::VecDeque::new();
            let mut parent: BTreeMap<String, Option<String>> = BTreeMap::new();
            q.push_back(start.clone());
            parent.insert(start.clone(), None);
            let mut found_end: Option<String> = None;
            while let Some(cur) = q.pop_front() {
                if cur == goal || cur.ends_with(&format!(".{goal}")) || cur.contains(goal) {
                    found_end = Some(cur);
                    break;
                }
                if let Some(neighbors) = adj.get(&cur) {
                    for nxt in neighbors {
                        if !parent.contains_key(nxt) {
                            parent.insert(nxt.clone(), Some(cur.clone()));
                            q.push_back(nxt.clone());
                        }
                    }
                }
            }
            let path = if let Some(end) = found_end {
                let mut chain = Vec::new();
                let mut cur = Some(end);
                while let Some(c) = cur {
                    chain.push(c.clone());
                    cur = parent.get(&c).cloned().flatten();
                }
                chain.reverse();
                chain
            } else {
                Vec::new()
            };
            Ok(json!({
                "found": !path.is_empty(),
                "hops": path.len().saturating_sub(1),
                "path": path,
            }))
        }
        "taint" => {
            let loc = args
                .method
                .as_deref()
                .or(args.location.as_deref())
                .ok_or("Supply `method` or `location` for zeus_managed taint.")?;
            let cls = args.class_name.as_deref();
            let sub = args.source_substring.as_deref();

            for b in ws.android_bundles().values() {
                if let Ok(report) = b.trace_taint(cls, loc, args.param_index, sub) {
                    let mut native_hops = Vec::new();
                    for hit in &report.call_hits {
                        if let Some(bridge) = ws.managed_bridges().iter().find(|br| {
                            br.managed_class == hit.target_class
                                && br.managed_method == hit.target_method
                        }) && let Some(img) = ws.image(bridge.native_image_id)
                        {
                            let mut native_sources = Vec::new();
                            let gp = param_registers(default_convention(
                                img.analysis.layout.architecture,
                                img.analysis.layout.format,
                            ));
                            // JNI signature starts with (env, thiz/clazz, arg0, arg1, ...) -> offset +2.
                            for &arg_idx in &hit.tainted_arg_indices {
                                if let Some(&reg) = gp.get(arg_idx + 2) {
                                    native_sources.push(TaintSource {
                                        location: reg.to_owned(),
                                        label: format!("jni_arg_{arg_idx}"),
                                    });
                                }
                            }
                            if let Ok(nt) = analyze_taint_on_analysis(
                                &img.analysis,
                                bridge.native_addr,
                                &native_sources,
                            ) {
                                native_hops.push(json!({
                                    "native_image": bridge.native_image_name,
                                    "native_symbol": bridge.native_symbol,
                                    "native_addr": format!("0x{:X}", bridge.native_addr),
                                    "seeded_sources": native_sources.iter().map(|s| &s.location).collect::<Vec<_>>(),
                                    "native_taint": nt,
                                }));
                            }
                        }
                    }
                    return Ok(json!({
                        "runtime": "android",
                        "managed_taint": report,
                        "native_taint_hops": native_hops,
                    }));
                }
            }

            for a in ws.dotnet_assemblies().values() {
                if let Ok(report) = a.trace_taint(cls, loc, args.param_index, sub) {
                    let mut native_hops = Vec::new();
                    for hit in &report.call_hits {
                        if hit.is_pinvoke
                            && let Some(bridge) = ws.managed_bridges().iter().find(|br| {
                                br.kind == CrossXrefKind::PInvokeImport
                                    && br.managed_class == hit.target_type
                                    && br.managed_method == hit.target_method
                            })
                            && let Some(img) = ws.image(bridge.native_image_id)
                        {
                            let mut native_sources = Vec::new();
                            let gp = param_registers(default_convention(
                                img.analysis.layout.architecture,
                                img.analysis.layout.format,
                            ));
                            for &arg_idx in &hit.tainted_arg_indices {
                                if let Some(&reg) = gp.get(arg_idx) {
                                    native_sources.push(TaintSource {
                                        location: reg.to_owned(),
                                        label: format!("pinvoke_arg_{arg_idx}"),
                                    });
                                }
                            }
                            if let Ok(nt) = analyze_taint_on_analysis(
                                &img.analysis,
                                bridge.native_addr,
                                &native_sources,
                            ) {
                                native_hops.push(json!({
                                    "native_image": bridge.native_image_name,
                                    "native_symbol": bridge.native_symbol,
                                    "native_addr": format!("0x{:X}", bridge.native_addr),
                                    "seeded_sources": native_sources.iter().map(|s| &s.location).collect::<Vec<_>>(),
                                    "native_taint": nt,
                                }));
                            }
                        }
                    }
                    return Ok(json!({
                        "runtime": "dotnet",
                        "managed_taint": report,
                        "native_taint_hops": native_hops,
                    }));
                }
            }
            Err(format!("Managed method '{loc}' not found in workspace."))
        }
        other => Err(format!("Unknown zeus_managed action '{other}'.")),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ApiStubArg {
    pub address: String,
    pub library: String,
    pub symbol: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CodePatchArg {
    pub address: String,
    pub bytes_hex: String,
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeobfArgs {
    pub action: String,
    #[serde(default)]
    pub location: Option<String>,
    #[serde(default)]
    pub expr: Option<String>,
    #[serde(default)]
    pub width_bits: Option<u8>,
    #[serde(default)]
    pub assumptions: Vec<String>,
    #[serde(default)]
    pub smt_solver: Option<String>,
    #[serde(default)]
    pub max_steps: Option<u64>,
    #[serde(default)]
    pub max_blocks: Option<usize>,
    #[serde(default)]
    pub enable_mba: Option<bool>,
    #[serde(default)]
    pub enable_bcf: Option<bool>,
    #[serde(default)]
    pub enable_cff: Option<bool>,
    #[serde(default)]
    pub enable_indirect: Option<bool>,
    #[serde(default)]
    pub emulate_strings: Option<bool>,
    #[serde(default)]
    pub test_inputs: Vec<BTreeMap<String, Value>>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub trace_ids: Vec<String>,
    #[serde(default)]
    pub format: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub data: Option<String>,
    #[serde(default)]
    pub regs: BTreeMap<String, Value>,
    #[serde(default)]
    pub memory: Vec<MemorySeed>,
    #[serde(default)]
    pub input_sets: Vec<BTreeMap<String, Value>>,
    #[serde(default)]
    pub input_regs: Vec<String>,
    #[serde(default)]
    pub stop_address: Option<String>,
    #[serde(default)]
    pub api_stubs: Vec<ApiStubArg>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub mount: Option<bool>,
    #[serde(default)]
    pub max_stages: Option<usize>,
    #[serde(default)]
    pub verify_equivalence: Option<bool>,
    #[serde(default)]
    pub auto_explore: Option<bool>,
    #[serde(default)]
    pub max_paths: Option<usize>,
    #[serde(default)]
    pub verify_inputs: Vec<BTreeMap<String, Value>>,
    #[serde(default)]
    pub max_layers: Option<usize>,
    #[serde(default)]
    pub shadow_clean_read: Option<bool>,
    #[serde(default)]
    pub code_patches: Vec<CodePatchArg>,
    #[serde(default)]
    pub sbox_tables: BTreeMap<String, Vec<u64>>,
    #[serde(default)]
    pub enable_cegis: Option<bool>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub rebuild_pdata: Option<bool>,
    #[serde(default)]
    pub relocate_iat: Option<bool>,
    #[serde(default)]
    pub rebuild_reloc: Option<bool>,
    #[serde(default)]
    pub trace_iat_thunks: Option<bool>,
    #[serde(default)]
    pub stolen_oep_prefix_hex: Option<String>,
    #[serde(default)]
    pub initialize_executable: Option<bool>,
    #[serde(default)]
    pub commit: Option<bool>,
}

pub(crate) fn build_solver_config(
    smt_solver: Option<&str>,
    max_steps: Option<u64>,
) -> SolverConfig {
    let mut cfg = SolverConfig::default();
    if let Some(steps) = max_steps {
        cfg.max_steps = usize::try_from(steps)
            .unwrap_or(1_000_000)
            .clamp(64, 1_000_000);
    }
    if let Some(bin) = smt_solver.map(str::trim).filter(|s| !s.is_empty()) {
        cfg.smtlib2_binary = Some(PathBuf::from(bin));
    }
    cfg
}

pub(crate) fn parse_reg_map(
    raw: &BTreeMap<String, Value>,
) -> Result<BTreeMap<String, u64>, String> {
    let mut out = BTreeMap::new();
    for (k, v) in raw {
        out.insert(k.clone(), parse_u64_val(v)?);
    }
    Ok(out)
}

pub(crate) fn parse_mem_seeds(raw: &[MemorySeed]) -> Result<Vec<(u64, Vec<u8>)>, String> {
    let mut out = Vec::with_capacity(raw.len());
    for seed in raw {
        out.push((
            evidence::address(&seed.address)?,
            decode_hex_bytes(&seed.hex)?,
        ));
    }
    Ok(out)
}

fn upsert_trace_overlay(ws: &mut Workspace, overlay: &PersistedTraceOverlay) -> Result<(), String> {
    let val = serde_json::to_value(overlay).map_err(|e| e.to_string())?;
    ws.m14_traces
        .retain(|item| item.get("trace_id").and_then(|v| v.as_str()) != Some(&overlay.trace_id));
    ws.m14_traces.push(val);
    Ok(())
}

pub(crate) fn analysis_for_addr<'a>(
    ws: &'a Workspace,
    document: &'a Document,
    addr: u64,
) -> &'a Analysis {
    if let Some(img) = ws.image_at(addr)
        && img.meta.id != ws.primary_id()
    {
        return &img.analysis;
    }
    &document.analysis
}

pub(crate) fn run_deobf(
    ws: &mut Workspace,
    document: &mut Arc<Document>,
    types: &TypeLibrary,
    resolved_addr: Option<u64>,
    args: DeobfArgs,
) -> ToolResult {
    match args.action.as_str() {
        "mba_simplify" => {
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let mba_cfg = MbaConfig {
                solver,
                sbox_tables: args.sbox_tables.clone(),
                enable_cegis: args.enable_cegis.unwrap_or(true),
                timeout_ms: args.timeout_ms.unwrap_or(1_800).clamp(10, 60_000),
                ..MbaConfig::default()
            };
            if let Some(expr_text) = args.expr.as_deref() {
                let width = args.width_bits.unwrap_or(64).clamp(1, 64);
                let (expr, vars) = parse_mba_expr(expr_text, width)?;
                let cost_before = expr.cost();
                let start = std::time::Instant::now();
                let res = simplify_mba_expr(&expr, width, &mba_cfg);
                let elapsed_ms = start.elapsed().as_millis() as u64;
                let simplified_str = format_mba_expr(&res.simplified, &vars, width);
                return Ok(json!({
                    "action": "mba_simplify",
                    "mode": "expression",
                    "width_bits": width,
                    "original": expr_text,
                    "simplified": simplified_str,
                    "changed": res.changed,
                    "verified_by": res.verified_by,
                    "cost_before": cost_before,
                    "cost_after": res.simplified_cost,
                    "vars": vars,
                    "elapsed_ms": elapsed_ms,
                }));
            }
            let addr = resolved_addr
                .ok_or("Supply `expr` or `location` for zeus_deobf action='mba_simplify'.")?;
            let analysis = analysis_for_addr(ws, document, addr);
            let func = analysis
                .function(addr)
                .ok_or_else(|| format!("No recognized function at 0x{addr:X}."))?;
            let mut zir = lift_analysis_function(analysis, func.start)?;
            to_ssa(&mut zir);
            optimize(&mut zir);
            let reader = |a: u64, len: usize| -> Option<Vec<u8>> {
                let sec = analysis.layout.section(a)?;
                if sec.writable {
                    return None;
                }
                let off = analysis.layout.file_offset(a)?;
                analysis
                    .bytes
                    .get(off..off.saturating_add(len))
                    .map(|s| s.to_vec())
            };
            let stats = simplify_mba_in_function_with_mem(&mut zir, &mba_cfg, Some(&reader));
            Ok(json!({
                "action": "mba_simplify",
                "mode": "function",
                "address": format!("0x{:X}", func.start),
                "function": func.name,
                "auto_sboxes_extracted": stats.auto_sboxes_extracted,
                "stats": stats,
            }))
        }
        "prove" => {
            let expr_text = args
                .expr
                .as_deref()
                .ok_or("Supply `expr` predicate for zeus_deobf action='prove'.")?;
            let width = args.width_bits.unwrap_or(64).clamp(1, 64);
            let (pred, assumptions, vars) =
                parse_bv_predicates_shared(expr_text, &args.assumptions, width)?;
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let start = std::time::Instant::now();
            let outcome = prove_predicate(&pred, &assumptions, &solver);
            let elapsed_ms = start.elapsed().as_millis() as u64;
            Ok(json!({
                "action": "prove",
                "predicate": expr_text,
                "assumptions": args.assumptions,
                "width_bits": width,
                "vars": vars,
                "result": outcome.result,
                "engine": outcome.engine,
                "steps": outcome.steps,
                "detail": outcome.detail,
                "elapsed_ms": elapsed_ms,
            }))
        }
        "deobfuscate" => {
            let addr =
                resolved_addr.ok_or("Supply `location` for zeus_deobf action='deobfuscate'.")?;
            let analysis = analysis_for_addr(ws, document, addr);
            let func = analysis
                .function(addr)
                .ok_or_else(|| format!("No recognized function at 0x{addr:X}."))?
                .clone();

            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let cfg = DeobfConfig {
                enable_mba: args.enable_mba.unwrap_or(true),
                enable_opaque: args.enable_bcf.unwrap_or(true),
                enable_unflatten: args.enable_cff.unwrap_or(true)
                    && args.max_blocks.is_none_or(|cap| cap >= 2),
                enable_indirect: args.enable_indirect.unwrap_or(true),
                mba: MbaConfig {
                    solver: solver.clone(),
                    ..MbaConfig::default()
                },
                solver,
                ..DeobfConfig::default()
            };

            let res =
                decompile_ssa_with_deobf(analysis, func.start, Some(types), None, Some(&cfg))?;
            let lines = serde_json::to_value(DecompileLines {
                lines: &res.pseudocode.lines,
                layout: &analysis.layout,
            })
            .map_err(|e| e.to_string())?;

            let mut recovered_strings: Vec<Value> = Vec::new();
            let mut indirect_targets: Vec<Value> = Vec::new();
            let mut unlifted_steps = 0u64;
            if args.emulate_strings.unwrap_or(true) {
                let first_regs = if let Some(first) = args.test_inputs.first() {
                    parse_reg_map(first)?
                } else if !args.regs.is_empty() {
                    parse_reg_map(&args.regs)?
                } else {
                    BTreeMap::new()
                };
                let mem_seeds = parse_mem_seeds(&args.memory)?;
                let emu_budget = args.max_steps.unwrap_or(50_000).clamp(1, 200_000);
                if let Ok((emu_res, ind_obs)) = emulate_analysis_with_hooks(
                    analysis,
                    func.start,
                    &first_regs,
                    &mem_seeds,
                    emu_budget,
                    false,
                    |emu| {
                        emu.include_stack_strings = true;
                    },
                    |emu| std::mem::take(&mut emu.indirect_observations),
                ) {
                    unlifted_steps = emu_res.unlifted_steps;
                    for (sa, st) in emu_res.recovered_strings {
                        recovered_strings.push(json!({
                            "address": format!("0x{sa:X}"),
                            "text": st,
                        }));
                    }
                    for (site, tgt) in ind_obs {
                        indirect_targets.push(json!({
                            "site": format!("0x{site:X}"),
                            "target": format!("0x{tgt:X}"),
                        }));
                    }
                }
            }

            let mut equivalence_checks = Vec::new();
            let mut all_equivalent = true;
            if !args.test_inputs.is_empty() {
                let orig_zir = lift_analysis_function(analysis, func.start)?;
                let mut deobf_zir = orig_zir.clone();
                to_ssa(&mut deobf_zir);
                optimize(&mut deobf_zir);
                let read_ro = |va: u64, len: usize| -> Option<Vec<u8>> {
                    let section = analysis.layout.section(va)?;
                    let end_va = va.checked_add(u64::try_from(len).ok()?.saturating_sub(1))?;
                    if section.writable || !section.contains_file_address(end_va) {
                        return None;
                    }
                    let bytes = analysis.bytes_at(va, len);
                    (bytes.len() == len).then(|| bytes.to_vec())
                };
                deobfuscate_function(&mut deobf_zir, &cfg, Some(&read_ro));
                optimize(&mut deobf_zir);

                let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
                let emu_budget = args.max_steps.unwrap_or(50_000).clamp(1, 200_000);
                for inp in &args.test_inputs {
                    let reg_map = parse_reg_map(inp)?;
                    let mut orig_emu =
                        ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
                            .with_address_space(space.clone())
                            .with_max_steps(emu_budget);
                    let mut deobf_emu =
                        ZirEmulator::new(analysis.layout.architecture, analysis.layout.endian)
                            .with_address_space(space.clone())
                            .with_max_steps(emu_budget);
                    for (r, &v) in &reg_map {
                        orig_emu.set_reg(r, v);
                        deobf_emu.set_reg(r, v);
                    }
                    let ores = orig_emu.run_function(&orig_zir);
                    let dres = deobf_emu.run_function(&deobf_zir);
                    unlifted_steps = unlifted_steps
                        .max(ores.unlifted_steps)
                        .max(dres.unlifted_steps);
                    let matched = ores.return_value == dres.return_value
                        && ores.unlifted_steps == 0
                        && dres.unlifted_steps == 0;
                    if !matched {
                        all_equivalent = false;
                    }
                    equivalence_checks.push(json!({
                        "input_regs": reg_map,
                        "original_return": ores.return_value,
                        "deobf_return": dres.return_value,
                        "original_unlifted": ores.unlifted_steps,
                        "deobf_unlifted": dres.unlifted_steps,
                        "matched": matched,
                    }));
                }
            }

            let response = json!({
                "action": "deobfuscate",
                "address": format!("0x{:X}", func.start),
                "function": func.name,
                "signature": res.signature,
                "lines": lines,
                "deobf_report": res.deobf_report,
                "zir_instructions_before": res.zir_instructions_before,
                "zir_instructions_after": res.zir_instructions_after,
                "recovered_strings": recovered_strings,
                "indirect_targets": indirect_targets,
                "equivalence_checks": equivalence_checks,
                "all_equivalent": all_equivalent,
                "unlifted_steps": unlifted_steps,
            });
            ws.m14_deobf_overlays.insert(func.start, response.clone());
            Ok(response)
        }
        "trace_record" => {
            let addr =
                resolved_addr.ok_or("Supply `location` for zeus_deobf action='trace_record'.")?;
            let analysis = analysis_for_addr(ws, document, addr);
            let trace_id = args
                .trace_id
                .clone()
                .unwrap_or_else(|| format!("trace_0x{addr:X}_{}", ws.m14_traces.len() + 1));
            let reg_map = parse_reg_map(&args.regs)?;
            let mem_seeds = parse_mem_seeds(&args.memory)?;
            let budget = args.max_steps.unwrap_or(50_000).clamp(1, 200_000);
            let (trace, emu_res) =
                record_function_trace(analysis, addr, &trace_id, &reg_map, &mem_seeds, budget)?;
            let hotspots = analyze_trace_hotspots(&trace);
            let overlay = PersistedTraceOverlay {
                trace_id: trace.trace_id.clone(),
                input_sha256: analysis.hash.clone(),
                mapping_revision: 0,
                hotspots: hotspots.clone(),
                trace: trace.clone(),
            };
            upsert_trace_overlay(ws, &overlay)?;
            Ok(json!({
                "action": "trace_record",
                "trace_id": trace.trace_id,
                "function_addr": format!("0x{:X}", trace.function_addr),
                "source": trace.source,
                "total_steps": trace.total_steps,
                "unlifted_steps": trace.unlifted_steps,
                "return_value": trace.return_value,
                "return_value_hex": format!("0x{:X}", trace.return_value),
                "stop_reason": emu_res.stop_reason,
                "indirect_targets_count": trace.indirect_targets.len(),
                "recovered_strings": trace.recovered_strings,
                "hotspots": hotspots,
            }))
        }
        "trace_import" => {
            let raw_text = if let Some(path) = args.path.as_deref() {
                std::fs::read_to_string(path)
                    .map_err(|e| format!("Could not read trace file '{path}': {e}"))?
            } else if let Some(data) = args.data.as_deref() {
                data.to_owned()
            } else {
                return Err("Supply `path` or `data` for zeus_deobf action='trace_import'.".into());
            };
            let fn_addr = resolved_addr.unwrap_or(0);
            let trace_id = args
                .trace_id
                .clone()
                .unwrap_or_else(|| format!("imported_{}", ws.m14_traces.len() + 1));
            let arch = document.analysis.layout.architecture;
            let trace = match args.format.as_deref().unwrap_or("jsonl") {
                "jsonl" => import_jsonl_trace(&raw_text, arch, &trace_id, fn_addr)?,
                "pc_list" => import_pc_list_trace(&raw_text, arch, &trace_id, fn_addr)?,
                other => {
                    return Err(format!(
                        "Unsupported trace format '{other}'. Use 'jsonl' or 'pc_list'."
                    ));
                }
            };
            let hotspots = analyze_trace_hotspots(&trace);
            let overlay = PersistedTraceOverlay {
                trace_id: trace.trace_id.clone(),
                input_sha256: document.analysis.hash.clone(),
                mapping_revision: 0,
                hotspots: hotspots.clone(),
                trace: trace.clone(),
            };
            upsert_trace_overlay(ws, &overlay)?;
            Ok(json!({
                "action": "trace_import",
                "trace_id": trace.trace_id,
                "function_addr": format!("0x{:X}", trace.function_addr),
                "source": trace.source,
                "total_steps": trace.total_steps,
                "indirect_targets_count": trace.indirect_targets.len(),
                "hotspots": hotspots,
            }))
        }
        "trace_list" => {
            let mut trace_summaries = Vec::with_capacity(ws.m14_traces.len());
            for item in &ws.m14_traces {
                if let Ok(ov) = serde_json::from_value::<PersistedTraceOverlay>(item.clone()) {
                    trace_summaries.push(json!({
                        "trace_id": ov.trace_id,
                        "function_addr": format!("0x{:X}", ov.trace.function_addr),
                        "source": ov.trace.source,
                        "total_steps": ov.trace.total_steps,
                        "unlifted_steps": ov.trace.unlifted_steps,
                        "return_value": ov.trace.return_value,
                        "unique_pcs": ov.hotspots.unique_pcs,
                        "hot_indirect_branches": ov.hotspots.hot_indirect_branches.len(),
                    }));
                }
            }
            let overlay_summaries: Vec<Value> = ws
                .m14_deobf_overlays
                .iter()
                .map(|(addr, val)| {
                    json!({
                        "address": format!("0x{addr:X}"),
                        "action": val.get("action").and_then(|v| v.as_str()),
                        "function": val.get("function").and_then(|v| v.as_str()),
                        "all_equivalent": val.get("all_equivalent"),
                        "oep": val.get("oep"),
                    })
                })
                .collect();
            Ok(json!({
                "action": "trace_list",
                "traces_count": trace_summaries.len(),
                "traces": trace_summaries,
                "deobf_overlays_count": overlay_summaries.len(),
                "deobf_overlays": overlay_summaries,
            }))
        }
        "devirt" => {
            let addr = resolved_addr.ok_or("Supply `location` for zeus_deobf action='devirt'.")?;
            let extra_verify: Vec<BTreeMap<String, u64>> = args
                .verify_inputs
                .iter()
                .map(parse_reg_map)
                .collect::<Result<Vec<_>, _>>()?;
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let cfg = DeobfConfig {
                enable_mba: args.enable_mba.unwrap_or(true),
                enable_opaque: args.enable_bcf.unwrap_or(true),
                enable_unflatten: args.enable_cff.unwrap_or(true)
                    && args.max_blocks.is_none_or(|cap| cap >= 2),
                enable_indirect: args.enable_indirect.unwrap_or(true),
                mba: MbaConfig {
                    solver: solver.clone(),
                    ..MbaConfig::default()
                },
                solver,
                ..DeobfConfig::default()
            };
            let input_reg_filter =
                (!args.input_regs.is_empty()).then_some(args.input_regs.as_slice());
            let max_layers = args.max_layers.unwrap_or(4).clamp(1, 16);

            let (mut devirt_res, traces, total_trace_unlifted, explored_paths) = if args
                .auto_explore
                .unwrap_or(false)
            {
                let mut seed_inputs: Vec<BTreeMap<String, u64>> = Vec::new();
                if !args.input_sets.is_empty() {
                    for reg_json in &args.input_sets {
                        seed_inputs.push(parse_reg_map(reg_json)?);
                    }
                } else if !args.regs.is_empty() {
                    seed_inputs.push(parse_reg_map(&args.regs)?);
                } else if !args.trace_ids.is_empty() {
                    for tid in &args.trace_ids {
                        let found = ws
                            .m14_traces
                            .iter()
                            .filter_map(|v| {
                                serde_json::from_value::<PersistedTraceOverlay>(v.clone()).ok()
                            })
                            .find(|ov| ov.trace_id == *tid)
                            .ok_or_else(|| format!("Trace ID '{tid}' not found in workspace."))?;
                        seed_inputs.push(found.trace.input_regs);
                    }
                }
                let analysis = analysis_for_addr(ws, document, addr);
                let sha = analysis.hash.clone();
                let max_paths = args.max_paths.unwrap_or(8).clamp(1, 32);
                let (res, explored_traces) = explore_and_devirtualize_layered(
                    analysis,
                    addr,
                    &seed_inputs,
                    &extra_verify,
                    input_reg_filter,
                    &cfg,
                    max_paths,
                    max_layers,
                )?;
                let mut total_unlifted = 0u64;
                for tr in &explored_traces {
                    total_unlifted += tr.unlifted_steps;
                    let ov = PersistedTraceOverlay {
                        trace_id: tr.trace_id.clone(),
                        input_sha256: sha.clone(),
                        mapping_revision: 0,
                        hotspots: analyze_trace_hotspots(tr),
                        trace: tr.clone(),
                    };
                    upsert_trace_overlay(ws, &ov)?;
                }
                let n = explored_traces.len();
                (res, explored_traces, total_unlifted, Some(n))
            } else {
                let mut traces: Vec<ExecutionTrace> = Vec::new();
                let mut total_trace_unlifted = 0u64;

                if !args.trace_ids.is_empty() {
                    for tid in &args.trace_ids {
                        let found = ws
                            .m14_traces
                            .iter()
                            .filter_map(|v| {
                                serde_json::from_value::<PersistedTraceOverlay>(v.clone()).ok()
                            })
                            .find(|ov| ov.trace_id == *tid)
                            .ok_or_else(|| format!("Trace ID '{tid}' not found in workspace."))?;
                        total_trace_unlifted += found.trace.unlifted_steps;
                        traces.push(found.trace);
                    }
                } else if !args.input_sets.is_empty() {
                    let analysis = analysis_for_addr(ws, document, addr);
                    let budget = args.max_steps.unwrap_or(50_000).clamp(1, 200_000);
                    let mem_seeds = parse_mem_seeds(&args.memory)?;
                    let sha = analysis.hash.clone();
                    let mut recorded_overlays = Vec::new();
                    for (idx, reg_json) in args.input_sets.iter().enumerate() {
                        let reg_map = parse_reg_map(reg_json)?;
                        let tid = format!("devirt_0x{addr:X}_{}", idx + 1);
                        let (tr, _) = record_function_trace(
                            analysis, addr, &tid, &reg_map, &mem_seeds, budget,
                        )?;
                        total_trace_unlifted += tr.unlifted_steps;
                        let hs = analyze_trace_hotspots(&tr);
                        recorded_overlays.push(PersistedTraceOverlay {
                            trace_id: tid,
                            input_sha256: sha.clone(),
                            mapping_revision: 0,
                            hotspots: hs,
                            trace: tr.clone(),
                        });
                        traces.push(tr);
                    }
                    for ov in &recorded_overlays {
                        upsert_trace_overlay(ws, ov)?;
                    }
                } else {
                    for item in &ws.m14_traces {
                        if let Ok(ov) =
                            serde_json::from_value::<PersistedTraceOverlay>(item.clone())
                            && ov.trace.function_addr == addr
                        {
                            total_trace_unlifted += ov.trace.unlifted_steps;
                            traces.push(ov.trace);
                        }
                    }
                    if traces.is_empty() {
                        let analysis = analysis_for_addr(ws, document, addr);
                        let budget = args.max_steps.unwrap_or(50_000).clamp(1, 200_000);
                        let tid = format!("devirt_0x{addr:X}_default");
                        let reg_map = parse_reg_map(&args.regs)?;
                        let mem_seeds = parse_mem_seeds(&args.memory)?;
                        let sha = analysis.hash.clone();
                        let (tr, _) = record_function_trace(
                            analysis, addr, &tid, &reg_map, &mem_seeds, budget,
                        )?;
                        total_trace_unlifted += tr.unlifted_steps;
                        let hs = analyze_trace_hotspots(&tr);
                        let ov = PersistedTraceOverlay {
                            trace_id: tid,
                            input_sha256: sha,
                            mapping_revision: 0,
                            hotspots: hs,
                            trace: tr.clone(),
                        };
                        upsert_trace_overlay(ws, &ov)?;
                        traces.push(tr);
                    }
                }
                let analysis = analysis_for_addr(ws, document, addr);
                let res = devirtualize_from_traces_layered(
                    analysis,
                    addr,
                    &traces,
                    &extra_verify,
                    input_reg_filter,
                    &cfg,
                    max_layers,
                )?;
                (res, traces, total_trace_unlifted, None)
            };

            let analysis = analysis_for_addr(ws, document, addr);
            let func_name = analysis
                .function(addr)
                .map_or_else(|| format!("sub_{addr:x}"), |f| f.name.clone());
            if args.verify_equivalence == Some(false) {
                devirt_res.equivalence_checks.clear();
                devirt_res.all_equivalent = true;
            }
            let decomp = decompile_zir_function(analysis, &devirt_res.devirt_zir, Some(types))?;
            let lines = serde_json::to_value(DecompileLines {
                lines: &decomp.pseudocode.lines,
                layout: &analysis.layout,
            })
            .map_err(|e| e.to_string())?;
            let equiv_unlifted: u64 = devirt_res
                .equivalence_checks
                .iter()
                .map(|c| c.unlifted_steps)
                .sum();
            let total_unlifted = total_trace_unlifted.max(equiv_unlifted);

            let mut response = json!({
                "action": "devirt",
                "address": format!("0x{addr:X}"),
                "function": func_name,
                "traces_used": traces.iter().map(|t| t.trace_id.as_str()).collect::<Vec<_>>(),
                "explored_paths": explored_paths,
                "layers_peeled": devirt_res.vm_structure.layers_peeled,
                "rolling_key_detected": devirt_res.vm_structure.rolling_key_detected,
                "dead_junk_ops_eliminated": devirt_res.vm_structure.dead_junk_ops_eliminated,
                "converged": devirt_res.vm_structure.converged,
                "threaded_dispatch_detected": devirt_res.vm_structure.threaded_dispatch_detected,
                "threaded_handler_sites": devirt_res.vm_structure.threaded_handler_sites.iter().map(|a| format!("0x{a:X}")).collect::<Vec<_>>(),
                "vtil_context_stores_pruned": devirt_res.vm_structure.vtil_context_stores_pruned,
                "virtual_cfg_blocks": devirt_res.vm_structure.virtual_cfg_blocks,
                "vm_structure": devirt_res.vm_structure,
                "deobf_report": devirt_res.deobf_report,
                "signature": decomp.signature,
                "lines": lines,
                "equivalence_checks": devirt_res.equivalence_checks,
                "all_equivalent": devirt_res.all_equivalent,
                "unlifted_steps": total_unlifted,
            });
            if args.commit == Some(true) {
                let mut committed_ov = response.clone();
                if let Some(obj) = committed_ov.as_object_mut() {
                    obj.insert("committed".into(), json!(true));
                    if let Ok(jv) = serde_json::to_value(&devirt_res.devirt_zir) {
                        obj.insert("lifted_zir".into(), jv);
                    }
                }
                ws.m14_deobf_overlays.insert(addr, committed_ov);
                if let Some(obj) = response.as_object_mut() {
                    obj.insert("committed".into(), json!(true));
                }
            } else {
                ws.m14_deobf_overlays.insert(addr, response.clone());
            }
            Ok(response)
        }
        "lift_exceptions" => {
            let addr = resolved_addr
                .ok_or("Supply `location` for zeus_deobf action='lift_exceptions'.")?;
            let analysis = analysis_for_addr(ws, document, addr);
            let func_name = analysis
                .function(addr)
                .map_or_else(|| format!("sub_{addr:x}"), |f| f.name.clone());
            let mut seed_inputs: Vec<BTreeMap<String, u64>> = Vec::new();
            for reg_json in &args.input_sets {
                seed_inputs.push(parse_reg_map(reg_json)?);
            }
            if seed_inputs.is_empty() && !args.regs.is_empty() {
                seed_inputs.push(parse_reg_map(&args.regs)?);
            }
            if seed_inputs.is_empty() {
                seed_inputs.push(BTreeMap::new());
            }
            let extra_verify: Vec<BTreeMap<String, u64>> = args
                .verify_inputs
                .iter()
                .map(parse_reg_map)
                .collect::<Result<Vec<_>, _>>()?;
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let cfg = DeobfConfig {
                enable_mba: args.enable_mba.unwrap_or(true),
                enable_opaque: args.enable_bcf.unwrap_or(true),
                enable_unflatten: args.enable_cff.unwrap_or(true)
                    && args.max_blocks.is_none_or(|cap| cap >= 2),
                enable_indirect: args.enable_indirect.unwrap_or(true),
                mba: MbaConfig {
                    solver: solver.clone(),
                    sbox_tables: args.sbox_tables.clone(),
                    enable_cegis: args.enable_cegis.unwrap_or(true),
                    timeout_ms: args.timeout_ms.unwrap_or(1_800).clamp(10, 60_000),
                    ..MbaConfig::default()
                },
                solver,
                ..DeobfConfig::default()
            };
            let init_exec = args.initialize_executable.unwrap_or(false);
            let mut exc_res = lift_exception_driven_cfg(
                analysis,
                addr,
                &seed_inputs,
                &extra_verify,
                init_exec,
                &cfg,
            )?;
            if args.verify_equivalence == Some(false) {
                exc_res.equivalence_checks.clear();
                exc_res.all_equivalent = true;
            }
            let decomp = decompile_zir_function(analysis, &exc_res.lifted_zir, Some(types))?;
            let lines = serde_json::to_value(DecompileLines {
                lines: &decomp.pseudocode.lines,
                layout: &analysis.layout,
            })
            .map_err(|e| e.to_string())?;
            let commit = args.commit.unwrap_or(true);
            let response = json!({
                "action": "lift_exceptions",
                "address": format!("0x{addr:X}"),
                "function": func_name,
                "edges": exc_res.edges,
                "edges_lifted": exc_res.edges_lifted,
                "reg_mutations_lifted": exc_res.reg_mutations_lifted,
                "handlers_inlined": exc_res.handlers_inlined,
                "anti_debug_virtualized_reads": exc_res.anti_debug_virtualized_reads,
                "deobf_report": exc_res.deobf_report,
                "signature": decomp.signature,
                "lines": lines,
                "equivalence_checks": exc_res.equivalence_checks,
                "all_equivalent": exc_res.all_equivalent,
                "unlifted_steps": exc_res.unlifted_steps,
                "committed": commit,
            });
            if commit {
                let mut persisted = response.clone();
                if let Some(obj) = persisted.as_object_mut()
                    && let Ok(jv) = serde_json::to_value(&exc_res.lifted_zir)
                {
                    obj.insert("lifted_zir".into(), jv);
                }
                ws.m14_deobf_overlays.insert(addr, persisted);
            }
            Ok(response)
        }
        "unpack" => {
            let analysis = &document.analysis;
            let stop_address = args
                .stop_address
                .as_deref()
                .map(evidence::address)
                .transpose()?;
            let mut api_stubs = BTreeMap::new();
            for st in &args.api_stubs {
                let va = evidence::address(&st.address)?;
                api_stubs.insert(va, (st.library.clone(), st.symbol.clone()));
            }
            let mut code_patches = Vec::with_capacity(args.code_patches.len());
            for cp in &args.code_patches {
                let va = evidence::address(&cp.address)?;
                let bytes = decode_hex_bytes(&cp.bytes_hex)?;
                code_patches.push((va, bytes));
            }
            let stolen_oep_prefix = args
                .stolen_oep_prefix_hex
                .as_deref()
                .map(decode_hex_bytes)
                .transpose()?
                .unwrap_or_default();
            let cfg = UnpackConfig {
                start_address: resolved_addr,
                stop_address,
                max_steps: args.max_steps.unwrap_or(500_000).clamp(1, 20_000_000),
                registers: parse_reg_map(&args.regs)?,
                api_stubs,
                resolver_va: None,
                shadow_clean_read: args.shadow_clean_read.unwrap_or(!code_patches.is_empty()),
                code_patches,
                trace_iat_thunks: args.trace_iat_thunks.unwrap_or(true),
                stolen_oep_prefix,
            };
            let unpack_res = unpack_binary_via_emu(analysis, &cfg)?;
            let max_stages = args.max_stages.unwrap_or(16).clamp(1, 64);
            let stages = unpack_res.wx_transitions.len().min(max_stages);

            let mut rebuild_report = None;
            let mut mounted_image_id = None;
            let mut mounted_name = None;
            let mut mounted_oep = None;
            let mut oep_function = None;
            let mut output_written = None;

            if let Some(out_str) = args.output.as_deref() {
                let rebuild_opts = RebuildOptions {
                    relocate_iat: args.relocate_iat.unwrap_or(true),
                    rebuild_pdata: args.rebuild_pdata.unwrap_or(true),
                    rebuild_reloc: args.rebuild_reloc.unwrap_or(true),
                    recovered_functions: unpack_res.recovered_functions.clone(),
                };
                let (rebuilt_bytes, report) = rebuild_unpacked_binary_with_options(
                    &analysis.bytes,
                    &analysis.layout,
                    &unpack_res.memory_overlay,
                    unpack_res.oep,
                    &unpack_res.recovered_imports,
                    &rebuild_opts,
                )?;
                let out_path = Path::new(out_str);
                if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                    std::fs::create_dir_all(parent)
                        .map_err(|e| format!("Failed creating output directory: {e}"))?;
                }
                std::fs::write(out_path, &rebuilt_bytes).map_err(|e| {
                    format!(
                        "Failed writing rebuilt binary '{}': {e}",
                        out_path.display()
                    )
                })?;
                rebuild_report = Some(report);
                output_written = Some(out_str.to_owned());

                if args.mount.unwrap_or(false) {
                    let img_id = ws.mount_file(out_path, None)?;
                    mounted_image_id = Some(img_id);
                    if let Some(img) = ws.image_mut(img_id) {
                        mounted_name = Some(img.meta.name.clone());
                        let rebased_oep = img.analysis.layout.entry.unwrap_or(unpack_res.oep);
                        mounted_oep = Some(format!("0x{rebased_oep:X}"));
                        if img.analysis.function(rebased_oep).is_none() {
                            let _ = img.analysis.define_code(
                                rebased_oep,
                                512,
                                Some(format!("oep_0x{:x}", unpack_res.oep)),
                            );
                        }
                        img.analysis.ensure_function_decoded(rebased_oep);
                        oep_function = img.analysis.function(rebased_oep).map(|f| f.name.clone());
                    }
                }
            }

            let iat_relocs_rewritten = rebuild_report
                .as_ref()
                .map_or(0, |r| r.iat_relocs_rewritten);
            let pdata_entries_rebuilt = rebuild_report
                .as_ref()
                .map_or(0, |r| r.pdata_entries_rebuilt);
            let unwind_codes_emitted = rebuild_report
                .as_ref()
                .map_or(0, |r| r.unwind_codes_emitted);
            let base_relocs_rebuilt = rebuild_report.as_ref().map_or(0, |r| r.base_relocs_rebuilt);

            let response = json!({
                "action": "unpack",
                "start_address": resolved_addr.or(analysis.layout.entry).map(|a| format!("0x{a:X}")),
                "oep": format!("0x{:X}", unpack_res.oep),
                "oep_dec": unpack_res.oep,
                "mounted_oep": mounted_oep,
                "stages": stages,
                "wx_transitions": unpack_res.wx_transitions,
                "memory_snapshots": unpack_res.snapshots,
                "recovered_imports": unpack_res.recovered_imports,
                "recovered_strings": unpack_res.recovered_strings.iter().map(|(a, s)| json!({
                    "address": format!("0x{a:X}"),
                    "text": s,
                })).collect::<Vec<_>>(),
                "pre_unpack_entropy": unpack_res.pre_unpack_entropy,
                "post_unpack_entropy": unpack_res.post_unpack_entropy,
                "written_ranges_count": unpack_res.written_ranges.len(),
                "modified_bytes_count": unpack_res.memory_overlay.len(),
                "anti_tamper_detections": unpack_res.anti_tamper_detections,
                "shadow_clean_reads_served": unpack_res.shadow_clean_reads_served,
                "iat_thunks_traced": unpack_res.iat_thunks_traced,
                "anti_debug_virtualized_reads": unpack_res.anti_debug_virtualized_reads,
                "recovered_functions": unpack_res.recovered_functions.iter().map(|(s, e)| json!({
                    "start": format!("0x{s:X}"),
                    "end": format!("0x{e:X}"),
                })).collect::<Vec<_>>(),
                "iat_relocs_rewritten": iat_relocs_rewritten,
                "pdata_entries_rebuilt": pdata_entries_rebuilt,
                "unwind_codes_emitted": unwind_codes_emitted,
                "base_relocs_rebuilt": base_relocs_rebuilt,
                "steps_executed": unpack_res.steps_executed,
                "unlifted_steps": unpack_res.unlifted_steps,
                "stop_reason": unpack_res.stop_reason,
                "return_value": unpack_res.return_value,
                "rebuild_report": rebuild_report,
                "output": output_written,
                "mounted_image_id": mounted_image_id,
                "mounted_name": mounted_name,
                "oep_function": oep_function,
            });
            ws.m14_deobf_overlays
                .insert(unpack_res.oep, response.clone());
            Ok(response)
        }
        other => Err(format!(
            "Unknown zeus_deobf action '{other}'. Use 'mba_simplify', 'prove', 'deobfuscate', 'trace_record', 'trace_import', 'trace_list', 'devirt', 'lift_exceptions', or 'unpack'."
        )),
    }
}

pub(crate) fn apply_dynamic_feedback_to_decompile(
    ws: &Workspace,
    analysis: &Analysis,
    func_addr: u64,
    result: &mut Value,
) {
    if ws.m15_dynamic_feedback.is_null() {
        return;
    }
    let Ok(bundle) = serde_json::from_value::<zeus_dynamic::DynamicFeedbackBundle>(
        ws.m15_dynamic_feedback.clone(),
    ) else {
        return;
    };
    let Some(func) = analysis.function(func_addr) else {
        return;
    };

    let indirects: Vec<_> = bundle
        .indirect_calls
        .iter()
        .filter(|ic| ic.call_site >= func.start && ic.call_site < func.end)
        .cloned()
        .collect();
    let fn_obs: Vec<_> = bundle
        .function_observations
        .iter()
        .filter(|fo| fo.address >= func.start && fo.address < func.end)
        .cloned()
        .collect();
    let strings: Vec<_> = bundle
        .recovered_strings
        .iter()
        .filter(|s| s.address == 0 || (s.address >= func.start && s.address < func.end))
        .cloned()
        .collect();

    if indirects.is_empty() && fn_obs.is_empty() && strings.is_empty() {
        return;
    }

    result["dynamic_feedback"] = json!({
        "indirect_calls": indirects,
        "function_observations": fn_obs,
        "recovered_strings": strings,
    });

    let mut summary_parts = Vec::new();
    if !fn_obs.is_empty() {
        let total_hits: u64 = fn_obs.iter().map(|f| f.call_count).sum();
        summary_parts.push(format!("observed_calls={total_hits}"));
    }
    for ic in &indirects {
        let tgt = ic.target_symbol.as_deref().unwrap_or("target");
        summary_parts.push(format!(
            "indirect(0x{:X}->{}@0x{:X}, hits={})",
            ic.call_site, tgt, ic.target, ic.hit_count
        ));
    }
    for s in &strings {
        summary_parts.push(format!("buffer=\"{}\"", s.utf8_preview));
    }
    let summary_comment = format!("/* [dynamic] {} */", summary_parts.join("; "));

    if let Some(lines) = result.get_mut("lines").and_then(Value::as_array_mut) {
        let mut annotated_indirect = false;
        for line in lines.iter_mut() {
            let line_addr = line
                .get("address")
                .and_then(Value::as_str)
                .and_then(|s| evidence::address(s).ok());
            if let Some(addr) = line_addr
                && let Some(ic) = indirects.iter().find(|i| i.call_site == addr)
            {
                let sym = ic.target_symbol.as_deref().unwrap_or("resolved_target");
                if let Some(txt) = line.get("text").and_then(Value::as_str) {
                    let updated = format!(
                        "{txt} // [dynamic] -> {sym} (0x{:X}, hits={})",
                        ic.target, ic.hit_count
                    );
                    line["text"] = Value::String(updated);
                    annotated_indirect = true;
                }
            }
        }
        if !annotated_indirect
            && !indirects.is_empty()
            && let Some(line) = lines.iter_mut().find(|l| {
                l.get("text")
                    .and_then(Value::as_str)
                    .is_some_and(|t| t.contains("(*") || t.contains("call"))
            })
        {
            let ic = &indirects[0];
            let sym = ic.target_symbol.as_deref().unwrap_or("resolved_target");
            if let Some(txt) = line.get("text").and_then(Value::as_str) {
                let updated = format!(
                    "{txt} // [dynamic] -> {sym} (0x{:X}, hits={})",
                    ic.target, ic.hit_count
                );
                line["text"] = Value::String(updated);
            }
        }
        lines.insert(
            0,
            json!({
                "address": format!("0x{:X}", func.start),
                "file_offset": analysis.layout.file_offset(func.start),
                "line": 0,
                "needs_review": false,
                "text": summary_comment,
            }),
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DebugDumpArgs {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub pdb_path: Option<String>,
    #[serde(default)]
    pub thread_id: Option<u32>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub cr3: Option<String>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub ki_wait_never: Option<String>,
    #[serde(default)]
    pub ki_wait_always: Option<String>,
}

pub(crate) fn run_debug_dump(
    ws: &mut Workspace,
    dump_session: &mut Option<zeus_dynamic::DumpDebugSession>,
    args: DebugDumpArgs,
) -> ToolResult {
    if let Some(path_str) = args.path.as_deref() {
        let path = Path::new(path_str);
        let bytes = zeus_core::read_bounded_file(path)?;
        let session = zeus_dynamic::DumpDebugSession::open(bytes)?;
        let meta = json!({
            "path": path_str,
            "kind": session.dump().kind,
            "architecture": session.dump().architecture.label(),
            "modules_count": session.modules().len(),
            "threads_count": session.threads().len(),
            "has_exception": session.dump().exception.is_some(),
            "has_kernel": session.dump().kernel.is_some(),
        });
        ws.m15_dumps.push(meta);
        *dump_session = Some(session);
    }
    let session = dump_session
        .as_mut()
        .ok_or("Provide `path` to a Windows Minidump (.dmp) or Kernel Crash Dump (PAGEDU64).")?;
    if args.action == "kdbg_deobfuscate" {
        let never = args
            .ki_wait_never
            .as_deref()
            .map(evidence::address)
            .transpose()?
            .unwrap_or(0);
        let always = args
            .ki_wait_always
            .as_deref()
            .map(evidence::address)
            .transpose()?
            .unwrap_or(0);
        let info = session.deobfuscate_kdbg(never, always)?;
        return Ok(json!({
            "action": "kdbg_deobfuscate",
            "kdbg": info,
            "kernel": session.dump().kernel,
        }));
    }
    let dump = session.dump();
    match args.action.as_str() {
        "inspect" => Ok(json!({
            "action": "inspect",
            "kind": dump.kind,
            "architecture": dump.architecture.label(),
            "system_info": dump.system_info,
            "modules": dump.modules,
            "threads_count": dump.threads.len(),
            "exception": dump.exception,
            "kernel": dump.kernel,
            "bitmap": dump.bitmap,
            "kdbg": dump.kdbg,
            "memory_ranges_count": dump.memory_ranges.len(),
            "physical_runs_count": dump.physical_runs.len(),
            "peb_teb_count": dump.peb_teb.len(),
        })),
        "threads" => Ok(json!({
            "action": "threads",
            "threads": session.threads(),
        })),
        "peb_teb" => Ok(json!({
            "action": "peb_teb",
            "peb_teb": session.peb_teb(),
        })),
        "read_memory" => {
            let addr_s = args
                .address
                .as_deref()
                .ok_or("Provide `address` for zeus_debug_dump action='read_memory'.")?;
            let va = evidence::address(addr_s)?;
            let len = args.length.unwrap_or(64).clamp(1, 65536);
            let cr3_val = args.cr3.as_deref().map(evidence::address).transpose()?;
            let bytes = if let Some(cr3) = cr3_val {
                session.read_memory_with_cr3(cr3, va, len)?
            } else {
                session.read_memory(va, len)?
            };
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
            Ok(json!({
                "action": "read_memory",
                "address": format!("0x{va:X}"),
                "cr3": cr3_val.map(|c| format!("0x{c:X}")),
                "length": bytes.len(),
                "hex": hex,
                "ascii": ascii,
            }))
        }
        "kernel_objects" => {
            let explicit_offsets = if let Some(pdb_p) = args.pdb_path.as_deref() {
                let pdb_bytes = std::fs::read(pdb_p)
                    .map_err(|e| format!("Failed to read kernel PDB {pdb_p}: {e}"))?;
                Some(zeus_formats::minidump::KernelProcessOffsets::from_pdb_bytes(&pdb_bytes)?)
            } else {
                None
            };
            let mods = session.kernel_modules();
            let procs = session.kernel_processes_with_offsets(explicit_offsets);
            if let (Err(e), Err(_)) = (&mods, &procs) {
                return Err(e.clone());
            }
            let offsets_used =
                explicit_offsets.unwrap_or_else(|| session.effective_kernel_offsets());
            let procs_vec = procs.unwrap_or_default();
            let mut threads_by_pid = serde_json::Map::new();
            for p in &procs_vec {
                if let Ok(thrs) = session.kernel_threads(p.eprocess_va, Some(offsets_used))
                    && !thrs.is_empty()
                {
                    threads_by_pid.insert(
                        p.pid.to_string(),
                        serde_json::to_value(&thrs).unwrap_or(Value::Null),
                    );
                }
            }
            Ok(json!({
                "action": "kernel_objects",
                "offsets_used": offsets_used,
                "modules": mods.unwrap_or_default(),
                "processes": procs_vec,
                "threads_by_pid": threads_by_pid,
            }))
        }
        "backtrace" => {
            let frames = session.backtrace(args.thread_id, None)?;
            Ok(json!({
                "action": "backtrace",
                "frames": frames,
            }))
        }
        "mount" => {
            let dump_analysis = session.build_analysis()?;
            let entry = dump_analysis.layout.entry;
            let base = dump_analysis.layout.image_base.unwrap_or(0);
            let fn_count = dump_analysis.functions.len();
            let id = ws.mount_analysis(
                "crash_dump".into(),
                None,
                zeus_core::workspace::ImageOrigin::Memory {
                    label: "crash_dump".into(),
                },
                base,
                0,
                dump_analysis,
            )?;
            Ok(json!({
                "action": "mount",
                "mounted_image_id": id,
                "image_base": format!("0x{base:X}"),
                "entry": entry.map(|e| format!("0x{e:X}")),
                "functions_count": fn_count,
            }))
        }
        other => Err(format!(
            "Unknown zeus_debug_dump action '{other}'. Use 'inspect', 'mount', 'read_memory', 'threads', 'backtrace', 'peb_teb', 'kdbg_deobfuscate', or 'kernel_objects'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ProbeArgs {
    pub action: String,
    #[serde(default)]
    pub script: Option<String>,
    #[serde(default)]
    pub specs: Option<Vec<zeus_dynamic::HookSpec>>,
    #[serde(default)]
    pub templates: Option<Vec<zeus_dynamic::ProbeTemplate>>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub trampoline_base: Option<String>,
    #[serde(default)]
    pub wasm_filter_wat: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub output: Option<String>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub events: Option<Vec<zeus_dynamic::ProbeEventRecord>>,
    #[serde(default)]
    pub apply: Option<bool>,
    #[serde(default)]
    pub persist_notes: Option<bool>,
    #[serde(default)]
    pub record_evidence: Option<bool>,
    #[serde(default)]
    pub pid: Option<u32>,
    #[serde(default)]
    pub explicit_user_consent: Option<bool>,
    #[serde(default)]
    pub host_port: Option<String>,
    #[serde(default)]
    pub install_hook: Option<zeus_dynamic::StubProbeInstall>,
    #[serde(default)]
    pub drain: Option<bool>,
    #[serde(default)]
    pub query_modules: Option<bool>,
    #[serde(default)]
    pub ingest_shm_path: Option<String>,
    #[serde(default)]
    pub record_ttd_steps: Option<usize>,
    #[serde(default)]
    pub read_registers: Option<bool>,
}

fn merge_dynamic_feedback(
    ws: &mut Workspace,
    incoming: zeus_dynamic::DynamicFeedbackBundle,
) -> zeus_dynamic::DynamicFeedbackBundle {
    let mut current: zeus_dynamic::DynamicFeedbackBundle = if ws.m15_dynamic_feedback.is_null() {
        zeus_dynamic::DynamicFeedbackBundle::default()
    } else {
        serde_json::from_value(ws.m15_dynamic_feedback.clone()).unwrap_or_default()
    };
    current.hook_events_total += incoming.hook_events_total;
    for ic in incoming.indirect_calls {
        if let Some(existing) = current
            .indirect_calls
            .iter_mut()
            .find(|e| e.call_site == ic.call_site && e.target == ic.target)
        {
            existing.hit_count += ic.hit_count;
            if existing.target_symbol.is_none() {
                existing.target_symbol = ic.target_symbol;
            }
        } else {
            current.indirect_calls.push(ic);
        }
    }
    for fo in incoming.function_observations {
        if let Some(existing) = current
            .function_observations
            .iter_mut()
            .find(|e| e.address == fo.address)
        {
            existing.call_count += fo.call_count;
            if fo.last_return.is_some() {
                existing.last_return = fo.last_return;
            }
        } else {
            current.function_observations.push(fo);
        }
    }
    for s in incoming.recovered_strings {
        if !current
            .recovered_strings
            .iter()
            .any(|e| e.utf8_preview == s.utf8_preview && e.address == s.address)
        {
            current.recovered_strings.push(s);
        }
    }
    current.heap_allocations.extend(incoming.heap_allocations);
    ws.m15_dynamic_feedback = serde_json::to_value(&current).unwrap_or(Value::Null);
    current
}

pub(crate) fn run_probe(
    ws: &mut Workspace,
    document: &mut Arc<Document>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    revision: u64,
    args: ProbeArgs,
) -> ToolResult {
    match args.action.as_str() {
        "compile_template" => {
            let templates = args
                .templates
                .ok_or("Provide `templates` array for zeus_probe action='compile_template'.")?;
            let arch = args
                .arch
                .as_deref()
                .and_then(Architecture::from_name)
                .unwrap_or(document.analysis.layout.architecture);
            let tramp_base = args
                .trampoline_base
                .as_deref()
                .map(evidence::address)
                .transpose()?
                .unwrap_or(0x1000_0000);
            let compiled = zeus_dynamic::compile_probe_template(
                &templates,
                arch,
                Some(&document.analysis),
                tramp_base,
            )?;
            Ok(serde_json::to_value(compiled).map_err(|e| e.to_string())?)
        }
        "compile_plan" => {
            let mut specs = if let Some(script) = args.script.as_deref() {
                zeus_dynamic::compile_rhai_hook_script(script)?
            } else if let Some(s) = args.specs {
                s
            } else {
                return Err(
                    "Provide `script` (Rhai) or `specs` for zeus_probe action='compile_plan'."
                        .into(),
                );
            };
            if let Some(wat_src) = args.wasm_filter_wat.as_deref()
                && let Some(first) = specs.first_mut()
            {
                first.wasm_filter_wat = Some(wat_src.to_owned());
            }
            let arch = args
                .arch
                .as_deref()
                .and_then(Architecture::from_name)
                .unwrap_or(document.analysis.layout.architecture);
            let tramp_base = args
                .trampoline_base
                .as_deref()
                .map(evidence::address)
                .transpose()?
                .unwrap_or(0x1000_0000);
            let plan = zeus_dynamic::compile_probe_plan(
                &specs,
                arch,
                Some(&document.analysis),
                tramp_base,
            )?;
            Ok(serde_json::to_value(plan).map_err(|e| e.to_string())?)
        }
        "ingest_ring" => {
            let events = if let Some(path) = args.path.as_deref() {
                let bytes = std::fs::read(path)
                    .map_err(|e| format!("Failed to read probe ring {path}: {e}"))?;
                zeus_dynamic::decode_probe_ring(&bytes)?.events
            } else if let Some(hex) = args.hex.as_deref() {
                let bytes = zeus_dynamic::gdb_rsp::hex_decode(hex)?;
                zeus_dynamic::decode_probe_ring(&bytes)?.events
            } else if let Some(evs) = args.events {
                evs
            } else {
                return Err(
                    "Provide `path`, `hex`, or `events` for zeus_probe action='ingest_ring'."
                        .into(),
                );
            };
            let bundle = zeus_dynamic::aggregate_probe_feedback(&events, Some(&document.analysis));
            let applied = args.apply.unwrap_or(true);
            let merged = if applied {
                let m = merge_dynamic_feedback(ws, bundle.clone());
                let doc_an = &mut Arc::make_mut(document).analysis;
                for ic in &m.indirect_calls {
                    if let Some(sym) = &ic.target_symbol {
                        doc_an.set_symbol_name(ic.target, sym.clone());
                    }
                }
                m
            } else {
                bundle
            };
            let mut notes_added = 0usize;
            if args.persist_notes.unwrap_or(false) {
                for ev in &events {
                    if ev.pc == 0 {
                        continue;
                    }
                    let txt = if !ev.payload.is_empty() {
                        String::from_utf8_lossy(&ev.payload).into_owned()
                    } else {
                        format!(
                            "{:?} hook_id={} ret=0x{:X}",
                            ev.event_kind, ev.hook_id, ev.ret_val
                        )
                    };
                    let entry = notes.entry(ev.pc).or_default();
                    if entry.note.is_empty() {
                        entry.note = txt;
                        notes_added += 1;
                    } else if !entry.note.contains(&txt) && entry.note.len() < 1024 {
                        entry.note.push_str("; ");
                        entry.note.push_str(&txt);
                        notes_added += 1;
                    }
                }
            }
            let evidence_seq = if args.record_evidence.unwrap_or(false) {
                let chain = ws.ensure_evidence_chain();
                let entry = chain.append(zeus_core::evidence_chain::NewEvidenceRecord {
                    mapping_revision: revision,
                    hypothesis_kind: "live_probe_capture".into(),
                    location: events.first().map(|e| format!("0x{:X}", e.pc)),
                    claim: format!("Captured {} live probe events", events.len()),
                    engine: "zeus_probe".into(),
                    status: zeus_core::evidence_chain::VerificationStatus::Verified,
                    bounds: zeus_core::evidence_chain::ExperimentBounds {
                        max_steps: events.len(),
                        timeout_ms: 0,
                        steps_used: events.len(),
                        elapsed_ms: 0,
                    },
                    inputs: json!({ "events_count": events.len() }),
                    outputs: serde_json::to_value(&merged).unwrap_or(Value::Null),
                    witness: merged
                        .recovered_strings
                        .first()
                        .map(|s| s.utf8_preview.clone()),
                    committed: true,
                    committed_op_ids: Vec::new(),
                });
                Some(entry.seq)
            } else {
                None
            };
            Ok(json!({
                "action": "ingest_ring",
                "applied": applied,
                "events_ingested": events.len(),
                "notes_added": notes_added,
                "evidence_seq": evidence_seq,
                "feedback": merged,
            }))
        }
        "apply_feedback" => {
            let events = args.events.unwrap_or_default();
            let bundle = zeus_dynamic::aggregate_probe_feedback(&events, Some(&document.analysis));
            let merged = merge_dynamic_feedback(ws, bundle);
            Ok(json!({
                "action": "apply_feedback",
                "feedback": merged,
            }))
        }
        "feedback_status" => Ok(json!({
            "action": "feedback_status",
            "has_feedback": !ws.m15_dynamic_feedback.is_null(),
            "feedback": ws.m15_dynamic_feedback,
        })),
        "live_attach_check" => {
            let pid = args.pid.unwrap_or(0);
            let consent = args.explicit_user_consent.unwrap_or(false);
            let gate = zeus_dynamic::validate_live_attach_consent(pid, consent);
            Ok(json!({
                "action": "live_attach_check",
                "allowed": gate.is_ok(),
                "error": gate.err(),
                "platform": zeus_dynamic::native_platform_info(),
            }))
        }
        "stub_query" => {
            let ep = args
                .host_port
                .as_deref()
                .ok_or("Provide `host_port` for zeus_probe action='stub_query'.")?;
            let mut client =
                zeus_dynamic::GdbRspClient::connect(ep.trim(), std::time::Duration::from_secs(3))?;
            let supported = client.query_supported().unwrap_or_default();
            let info_raw = client.command("qZeus.Info")?;
            let info: Value = serde_json::from_str(&info_raw).unwrap_or(Value::String(info_raw));
            let modules = if args.query_modules.unwrap_or(false) {
                let raw = client.command("qZeus.Modules")?;
                serde_json::from_str::<Value>(&raw).unwrap_or(Value::String(raw))
            } else {
                Value::Null
            };
            let ingest_reply = if let Some(shm) = args.ingest_shm_path.as_deref() {
                Some(client.command(&format!("qZeus.ProbeIngest:{}", shm.trim()))?)
            } else {
                None
            };
            let install_reply = if let Some(inst) = args.install_hook {
                let payload = format!(
                    "qZeus.ProbeInstall:{}",
                    serde_json::to_string(&inst).map_err(|e| e.to_string())?
                );
                Some(client.command(&payload)?)
            } else {
                None
            };
            let drained = if args.drain.unwrap_or(false) {
                let raw = client.command("qZeus.ProbeDrain")?;
                serde_json::from_str::<Value>(&raw).unwrap_or(Value::String(raw))
            } else {
                Value::Null
            };
            let registers = if args.read_registers.unwrap_or(false) {
                let xml = client.read_target_xml()?;
                let layout = zeus_dynamic::parse_target_xml_registers(&xml)?;
                let g_hex = client.read_registers()?;
                Some(zeus_dynamic::decode_g_packet(
                    &g_hex,
                    &layout,
                    zeus_core::arch::Endian::Little,
                ))
            } else {
                None
            };
            let ttd_trace = if let Some(steps) = args.record_ttd_steps {
                let raw = client.command(&format!("qZeus.RecordTtd:{steps}"))?;
                let val: Value = serde_json::from_str(&raw)
                    .map_err(|e| format!("Invalid RecordTtd JSON: {e}"))?;
                ws.m15_ttd_traces.push(val.clone());
                val
            } else {
                Value::Null
            };
            let _ = client.detach();
            Ok(json!({
                "action": "stub_query",
                "host_port": ep,
                "supported": supported,
                "info": info,
                "modules": modules,
                "ingest_reply": ingest_reply,
                "install_reply": install_reply,
                "drained_events": drained,
                "registers": registers,
                "ttd_trace": ttd_trace,
            }))
        }
        "export_runtime_c" => {
            let src = zeus_dynamic::probe_runtime_c_source();
            if let Some(out_path) = args.output.as_deref() {
                std::fs::write(out_path, src)
                    .map_err(|e| format!("Failed to write probe C runtime to {out_path}: {e}"))?;
            }
            Ok(json!({
                "action": "export_runtime_c",
                "bytes": src.len(),
                "output": args.output,
                "source": src,
            }))
        }
        other => Err(format!(
            "Unknown zeus_probe action '{other}'. Use 'compile_plan', 'compile_template', 'ingest_ring', 'apply_feedback', 'feedback_status', 'live_attach_check', 'stub_query', or 'export_runtime_c'."
        )),
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TtdArgs {
    pub action: String,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub output_path: Option<String>,
    #[serde(default)]
    pub aux_format: Option<String>,
    #[serde(default)]
    pub cpu: Option<u32>,
    #[serde(default)]
    pub arch: Option<String>,
    #[serde(default)]
    pub data_hex: Option<String>,
    #[serde(default)]
    pub initial_regs: Option<std::collections::BTreeMap<String, u64>>,
    #[serde(default)]
    pub trap_data_writes: Option<bool>,
    #[serde(default)]
    pub single_step: Option<bool>,
    #[serde(default)]
    pub max_steps: Option<usize>,
    #[serde(default)]
    pub test_snapshot_rollback: Option<bool>,
    #[serde(default)]
    pub hex: Option<String>,
    #[serde(default)]
    pub trace: Option<zeus_dynamic::TtdTrace>,
    #[serde(default)]
    pub trace_id: Option<String>,
    #[serde(default)]
    pub seq: Option<usize>,
    #[serde(default)]
    pub steps: Option<u64>,
    #[serde(default)]
    pub stream: Option<bool>,
    #[serde(default)]
    pub target_reg: Option<String>,
    #[serde(default)]
    pub register: Option<String>,
    #[serde(default)]
    pub max_hops: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub breakpoints: Option<Vec<String>>,
    #[serde(default)]
    pub address: Option<String>,
    #[serde(default)]
    pub addresses: Option<Vec<String>>,
    #[serde(default)]
    pub size: Option<u64>,
    #[serde(default)]
    pub length: Option<usize>,
    #[serde(default)]
    pub apply_feedback: Option<bool>,
    #[serde(default)]
    pub persist_notes: Option<bool>,
    #[serde(default)]
    pub dsym_paths: Option<Vec<String>>,
    #[serde(default)]
    pub dwarf_paths: Option<Vec<String>>,
    #[serde(default)]
    pub pdb_paths: Option<Vec<String>>,
    #[serde(default)]
    pub debuginfod_dirs: Option<Vec<String>>,
    #[serde(default)]
    pub build_id: Option<String>,
    #[serde(default)]
    pub image_base: Option<String>,
    #[serde(default)]
    pub host_port: Option<String>,
    #[serde(default)]
    pub gdb_host_port: Option<String>,
    #[serde(default)]
    pub qmp_command: Option<String>,
    #[serde(default)]
    pub snapshot_name: Option<String>,
    #[serde(default)]
    pub hmp_command: Option<String>,
    #[serde(default)]
    pub kdnet_key: Option<String>,
    #[serde(default)]
    pub kdnet_op: Option<String>,
    #[serde(default)]
    pub protocol: Option<String>,
}

fn read_bytes_from_path_or_hex(path: Option<&str>, hex: Option<&str>) -> Result<Vec<u8>, String> {
    if let Some(p) = path {
        std::fs::read(p).map_err(|e| format!("Failed to read {p}: {e}"))
    } else if let Some(h) = hex {
        zeus_dynamic::gdb_rsp::hex_decode(h)
    } else {
        Err("Provide `path` or `hex` byte payload.".into())
    }
}

pub(crate) fn run_ttd(
    ws: &mut Workspace,
    document: &Document,
    ttd_session: &mut Option<zeus_dynamic::TimeTravelSession>,
    streaming_ttd: &mut Option<zeus_dynamic::StreamingTtdSession>,
    project_path: Option<&Path>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    args: TtdArgs,
) -> ToolResult {
    match args.action.as_str() {
        "decode_pt" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let pkts = zeus_dynamic::decode_intel_pt(&bytes)?;
            let tid = args.trace_id.as_deref().unwrap_or("intel_pt_1");
            let exec_trace =
                zeus_dynamic::reconstruct_pt_trace(&pkts, Some(&document.analysis), tid);
            let ttd = zeus_dynamic::TtdTrace::from_execution_trace(&exec_trace);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let s = zeus_dynamic::TimeTravelSession::new(ttd.clone());
                let fb = s.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(ttd));
            *streaming_ttd = None;
            Ok(json!({
                "action": "decode_pt",
                "packets_count": pkts.len(),
                "events_count": exec_trace.total_steps,
                "indirect_targets": exec_trace.indirect_targets.iter().map(|(a, b)| json!([format!("0x{a:X}"), format!("0x{b:X}")])).collect::<Vec<_>>(),
                "feedback": feedback,
            }))
        }
        "decode_coresight" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let pkts = zeus_dynamic::decode_coresight_etmv4(&bytes)?;
            let tid = args.trace_id.as_deref().unwrap_or("coresight_etmv4_1");
            let exec_trace = zeus_dynamic::reconstruct_etmv4_trace_with_analysis(
                &pkts,
                Some(&document.analysis),
                tid,
            );
            let ttd = zeus_dynamic::TtdTrace::from_execution_trace(&exec_trace);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let s = zeus_dynamic::TimeTravelSession::new(ttd.clone());
                let fb = s.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(ttd));
            *streaming_ttd = None;
            Ok(json!({
                "action": "decode_coresight",
                "packets_count": pkts.len(),
                "events_count": exec_trace.total_steps,
                "indirect_targets": exec_trace.indirect_targets.iter().map(|(a, b)| json!([format!("0x{a:X}"), format!("0x{b:X}")])).collect::<Vec<_>>(),
                "feedback": feedback,
            }))
        }
        "decode_perf_data" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let perf = zeus_dynamic::parse_perf_data_aux(&bytes)?;
            let tid = args.trace_id.as_deref().unwrap_or("perf_aux_1");
            let aux_fmt = args.aux_format.as_deref().unwrap_or("pt");
            let aux_slice: &[u8] = if let Some(cpu) = args.cpu {
                perf.aux_by_cpu
                    .get(&cpu)
                    .map(Vec::as_slice)
                    .ok_or_else(|| {
                        format!("No AUX trace bytes recorded for CPU {cpu} in perf.data")
                    })?
            } else {
                &perf.aux_bytes
            };
            let (pkts_count, exec_trace) = match aux_fmt {
                "etmv4" | "coresight" => {
                    let pkts = zeus_dynamic::decode_coresight_etmv4(aux_slice)?;
                    let tr = zeus_dynamic::reconstruct_etmv4_trace_with_analysis(
                        &pkts,
                        Some(&document.analysis),
                        tid,
                    );
                    (pkts.len(), tr)
                }
                _ => {
                    let pkts = zeus_dynamic::decode_intel_pt(aux_slice)?;
                    let tr =
                        zeus_dynamic::reconstruct_pt_trace(&pkts, Some(&document.analysis), tid);
                    (pkts.len(), tr)
                }
            };
            let ttd = zeus_dynamic::TtdTrace::from_execution_trace(&exec_trace);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let s = zeus_dynamic::TimeTravelSession::new(ttd.clone());
                let fb = s.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(ttd));
            *streaming_ttd = None;
            Ok(json!({
                "action": "decode_perf_data",
                "aux_format": aux_fmt,
                "cpu": args.cpu,
                "aux_cpus": perf.aux_by_cpu.keys().copied().collect::<Vec<_>>(),
                "mmaps": perf.mmaps,
                "aux_chunks": perf.aux_chunks,
                "sideband_events": perf.sideband_events,
                "packets_count": pkts_count,
                "events_count": exec_trace.total_steps,
                "indirect_targets": exec_trace.indirect_targets.iter().map(|(a, b)| json!([format!("0x{a:X}"), format!("0x{b:X}")])).collect::<Vec<_>>(),
                "feedback": feedback,
            }))
        }
        "from_probe_ring" => {
            let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let snap = zeus_dynamic::decode_probe_ring(&bytes)?;
            let arch = match args.arch.as_deref().map(str::to_ascii_lowercase).as_deref() {
                Some("x86_64" | "x64") => zeus_core::arch::Architecture::X86_64,
                Some("x86") => zeus_core::arch::Architecture::X86,
                Some("arm") => zeus_core::arch::Architecture::Arm,
                Some("arm64" | "aarch64") => zeus_core::arch::Architecture::Arm64,
                _ => document.analysis.layout.architecture,
            };
            let tid = args.trace_id.as_deref().unwrap_or("probe_ring_ttd");
            let ttd = zeus_dynamic::TtdTrace::from_probe_events(&snap.events, arch, tid);
            let count = ttd.events.len();
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            let sess = zeus_dynamic::TimeTravelSession::new(ttd);
            let feedback = if args.apply_feedback.unwrap_or(false) {
                let fb = sess.to_dynamic_feedback(Some(&document.analysis));
                Some(merge_dynamic_feedback(ws, fb))
            } else {
                None
            };
            *ttd_session = Some(sess);
            *streaming_ttd = None;
            Ok(json!({
                "action": "from_probe_ring",
                "trace_id": tid,
                "events_count": count,
                "ring_events_raw": snap.events.len(),
                "feedback": feedback,
            }))
        }
        "load" => {
            let ttd = if let Some(t) = args.trace {
                t
            } else {
                let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
                if bytes.starts_with(&zeus_dynamic::HZTT_MAGIC) {
                    zeus_dynamic::TtdTrace::decode_hztt(&bytes)?
                } else {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("Invalid TtdTrace JSON: {e}"))?
                }
            };
            let count = ttd.events.len();
            let id = ttd.trace_id.clone();
            if let Ok(v) = serde_json::to_value(&ttd) {
                ws.m15_ttd_traces.push(v);
            }
            let sess = zeus_dynamic::TimeTravelSession::new(ttd);
            if args.apply_feedback.unwrap_or(false) {
                let fb = sess.to_dynamic_feedback(Some(&document.analysis));
                merge_dynamic_feedback(ws, fb);
            }
            *ttd_session = Some(sess);
            *streaming_ttd = None;
            Ok(json!({
                "action": "load",
                "trace_id": id,
                "events_count": count,
            }))
        }
        "stream_ingest" => {
            let db_p = args
                .db_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| project_path.map(Path::to_path_buf))
                .ok_or(
                    "Provide `db_path` (or open a .zeusdb project) for action='stream_ingest'.",
                )?;
            let tid = args
                .trace_id
                .clone()
                .unwrap_or_else(|| "streaming_ttd_1".to_owned());
            let arch = args
                .arch
                .as_deref()
                .and_then(Architecture::from_name)
                .unwrap_or(document.analysis.layout.architecture);
            let meta = if let Some(n_steps) = args.steps {
                zeus_dynamic::stream_generate_synthetic_workload(&db_p, &tid, arch, n_steps)?
            } else if let Some(t) = args.trace {
                zeus_dynamic::stream_ingest_ttd_trace(&db_p, &t)?
            } else if args.path.is_some() || args.hex.is_some() {
                let bytes = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
                let trace = if bytes.starts_with(&zeus_dynamic::PROBE_RING_MAGIC.to_le_bytes()) {
                    let snap = zeus_dynamic::decode_probe_ring(&bytes)?;
                    zeus_dynamic::TtdTrace::from_probe_events(&snap.events, arch, &tid)
                } else if bytes.starts_with(&zeus_dynamic::HZTT_MAGIC) {
                    zeus_dynamic::TtdTrace::decode_hztt(&bytes)?
                } else {
                    serde_json::from_slice(&bytes)
                        .map_err(|e| format!("Invalid TtdTrace JSON: {e}"))?
                };
                zeus_dynamic::stream_ingest_ttd_trace(&db_p, &trace)?
            } else if let Some(sess) = ttd_session.as_ref() {
                zeus_dynamic::stream_ingest_ttd_trace(&db_p, sess.trace())?
            } else {
                return Err(
                    "Provide `steps`, `trace`, `path`, `hex`, or load a TTD trace first for stream_ingest."
                        .into(),
                );
            };
            let opened = zeus_dynamic::StreamingTtdSession::open(&db_p, &meta.trace_id)?;
            *streaming_ttd = Some(opened);
            *ttd_session = None;
            Ok(json!({
                "action": "stream_ingest",
                "db_path": db_p,
                "meta": meta,
            }))
        }
        "stream_open" => {
            let db_p = args
                .db_path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| args.path.as_deref().map(PathBuf::from))
                .or_else(|| project_path.map(Path::to_path_buf))
                .ok_or("Provide `db_path` (or open a .zeusdb project) for action='stream_open'.")?;
            let tid = if let Some(id) = args.trace_id.clone() {
                id
            } else {
                zeus_core::db::StreamingTtdStore::list_traces(&db_p)?
                    .last()
                    .map(|m| m.trace_id.clone())
                    .ok_or_else(|| format!("No streaming TTD traces found in {}", db_p.display()))?
            };
            let sess = zeus_dynamic::StreamingTtdSession::open(&db_p, &tid)?;
            let meta = sess.meta().clone();
            *streaming_ttd = Some(sess);
            *ttd_session = None;
            Ok(json!({
                "action": "stream_open",
                "db_path": db_p,
                "meta": meta,
            }))
        }
        "reverse_watchpoint" => {
            let addr_s = args
                .address
                .as_deref()
                .ok_or("Provide `address` for action='reverse_watchpoint'.")?;
            let va = evidence::address(addr_s)?;
            let size = args.size.unwrap_or(4).clamp(1, 4096);
            if (args.stream.unwrap_or(false) || ttd_session.is_none())
                && let Some(ss) = streaming_ttd.as_mut()
            {
                let hit = ss.reverse_watchpoint(va, size)?;
                let mem_after = ss.read_memory(va, size as usize);
                return Ok(json!({
                    "action": "reverse_watchpoint",
                    "streaming": true,
                    "seq": ss.current_seq(),
                    "pc": format!("0x{:X}", ss.current_pc()),
                    "hit": hit,
                    "memory_hex": zeus_dynamic::gdb_rsp::hex_encode(&mem_after),
                }));
            }
            let sess = ttd_session
                .as_mut()
                .ok_or("No active TTD trace loaded; call `load` or `stream_open` first.")?;
            let hit = sess.reverse_watchpoint(va, size)?;
            let mem_after = sess.read_memory(va, size as usize);
            Ok(json!({
                "action": "reverse_watchpoint",
                "streaming": false,
                "seq": sess.current_seq(),
                "pc": format!("0x{:X}", sess.current_pc()),
                "hit": hit,
                "memory_hex": zeus_dynamic::gdb_rsp::hex_encode(&mem_after),
            }))
        }
        "taint_backslice" => {
            let target_addr = if let Some(addr_s) = args.address.as_deref() {
                let va = evidence::address(addr_s)?;
                Some((va, args.size.unwrap_or(4).clamp(1, 4096)))
            } else {
                None
            };
            let max_hops = args.max_hops.unwrap_or(32).clamp(1, 512);
            if (args.stream.unwrap_or(false) || ttd_session.is_none())
                && let Some(ss) = streaming_ttd.as_ref()
            {
                let target_seq = args
                    .seq
                    .map(|s| s as u64)
                    .unwrap_or_else(|| ss.total_steps().saturating_sub(1));
                let res = ss.taint_backslice(
                    target_seq,
                    args.target_reg.as_deref(),
                    target_addr,
                    max_hops,
                )?;
                return Ok(json!({
                    "action": "taint_backslice",
                    "streaming": true,
                    "slice": res,
                }));
            }
            let sess = ttd_session
                .as_ref()
                .ok_or("No active TTD trace loaded; call `load` or `stream_open` first.")?;
            let target_seq = args
                .seq
                .map(|s| s as u64)
                .unwrap_or_else(|| (sess.total_events() as u64).saturating_sub(1));
            let res = sess.taint_backslice(
                target_seq,
                args.target_reg.as_deref(),
                target_addr,
                max_hops,
            )?;
            Ok(json!({
                "action": "taint_backslice",
                "streaming": false,
                "slice": res,
            }))
        }
        "symbolicate" => {
            let mut addrs = Vec::new();
            if let Some(list) = args.addresses {
                for s in list {
                    addrs.push(evidence::address(&s)?);
                }
            } else if let Some(addr_s) = args.address.as_deref() {
                addrs.push(evidence::address(addr_s)?);
            } else if let Some(sess) = ttd_session.as_ref() {
                let mut seen = std::collections::BTreeSet::new();
                for ev in &sess.trace().events {
                    if ev.pc != 0 && seen.insert(ev.pc) {
                        addrs.push(ev.pc);
                        if addrs.len() >= 128 {
                            break;
                        }
                    }
                }
            } else if let Some(ss) = streaming_ttd.as_mut() {
                let pc = ss.current_pc();
                if pc != 0 {
                    addrs.push(pc);
                }
            }
            if addrs.is_empty() {
                return Err("Provide `addresses`, `address`, or load a TTD trace first.".into());
            }
            let image_base = args
                .image_base
                .as_deref()
                .map(evidence::address)
                .transpose()?;
            let cfg = zeus_dynamic::SymbolicationConfig {
                dsym_paths: args
                    .dsym_paths
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                dwarf_paths: args
                    .dwarf_paths
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                pdb_paths: args
                    .pdb_paths
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                debuginfod_dirs: args
                    .debuginfod_dirs
                    .unwrap_or_default()
                    .into_iter()
                    .map(PathBuf::from)
                    .collect(),
                build_id: args.build_id,
                image_base,
            };
            let frames =
                zeus_dynamic::symbolicate_addresses(&addrs, Some(&document.analysis), &cfg)?;
            let mut notes_added = 0usize;
            if args.persist_notes.unwrap_or(false) {
                for f in &frames {
                    if let Some(name) = f.demangled.as_ref().or(f.symbol.as_ref()) {
                        let loc = match (&f.source_file, f.line) {
                            (Some(sf), Some(ln)) => format!("{name} ({sf}:{ln})"),
                            _ => name.clone(),
                        };
                        let entry = notes.entry(f.address).or_default();
                        if entry.note.is_empty() {
                            entry.note = loc;
                            notes_added += 1;
                        }
                    }
                }
            }
            Ok(json!({
                "action": "symbolicate",
                "frames_count": frames.len(),
                "notes_added": notes_added,
                "frames": frames,
            }))
        }
        "step" | "reverse_step" | "continue" | "reverse_continue" | "seek" | "query_state"
        | "watch_history" | "register_history" => {
            if (args.stream.unwrap_or(false) || ttd_session.is_none())
                && let Some(ss) = streaming_ttd.as_mut()
            {
                match args.action.as_str() {
                    "step" => {
                        ss.step_forward()?;
                    }
                    "reverse_step" => {
                        ss.reverse_step()?;
                    }
                    "seek" => {
                        let target = args.seq.ok_or("Provide `seq` for action='seek'.")? as u64;
                        ss.seek(target)?;
                    }
                    "watch_history" => {
                        let addr_s = args
                            .address
                            .as_deref()
                            .ok_or("Provide `address` for action='watch_history'.")?;
                        let va = evidence::address(addr_s)?;
                        let size = args.size.unwrap_or(4).clamp(1, 4096);
                        let limit = args.limit.unwrap_or(64).clamp(1, 256);
                        let hits = ss.watch_history(va, size, limit)?;
                        return Ok(json!({
                            "action": "watch_history",
                            "streaming": true,
                            "address": format!("0x{va:X}"),
                            "hits_count": hits.len(),
                            "hits": hits,
                        }));
                    }
                    "register_history" => {
                        let reg = args
                            .register
                            .as_deref()
                            .or(args.target_reg.as_deref())
                            .ok_or("Provide `register` for action='register_history'.")?;
                        let limit = args.limit.unwrap_or(64).clamp(1, 512);
                        let entries = ss.register_history(reg, limit)?;
                        return Ok(json!({
                            "action": "register_history",
                            "streaming": true,
                            "register": reg,
                            "entries_count": entries.len(),
                            "entries": entries,
                        }));
                    }
                    "query_state" => {}
                    other => {
                        return Err(format!(
                            "Action '{other}' is only supported for in-memory bounded TTD sessions; use 'seek', 'step', 'reverse_step', 'watch_history', 'register_history', 'reverse_watchpoint', or 'taint_backslice' for streaming TTD."
                        ));
                    }
                }
                let mem_preview = if let Some(addr_s) = args.address.as_deref() {
                    let va = evidence::address(addr_s)?;
                    let len = args.length.unwrap_or(16).clamp(1, 4096);
                    let bytes = ss.read_memory(va, len);
                    Some(json!({
                        "address": format!("0x{va:X}"),
                        "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                        "ascii": bytes.iter().map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' }).collect::<String>(),
                    }))
                } else {
                    None
                };
                let trace_id = ss.meta().trace_id.clone();
                let seq = ss.current_seq();
                let total_events = ss.total_steps();
                let pc = ss.current_pc();
                let regs = ss.registers().clone();
                return Ok(json!({
                    "action": args.action,
                    "streaming": true,
                    "trace_id": trace_id,
                    "seq": seq,
                    "total_events": total_events,
                    "pc": format!("0x{pc:X}"),
                    "registers": regs,
                    "memory": mem_preview,
                }));
            }
            let sess = ttd_session.as_mut().ok_or(
                "No active TTD trace loaded in session; call `zeus_ttd` action='load' or 'stream_open' first.",
            )?;
            let bps: Vec<u64> = args
                .breakpoints
                .unwrap_or_default()
                .iter()
                .filter_map(|s| evidence::address(s).ok())
                .collect();
            match args.action.as_str() {
                "step" => {
                    sess.step_forward()?;
                }
                "reverse_step" => {
                    sess.reverse_step()?;
                }
                "continue" => {
                    sess.continue_forward(&bps);
                }
                "reverse_continue" => {
                    sess.reverse_continue(&bps);
                }
                "seek" => {
                    let target = args.seq.ok_or("Provide `seq` for action='seek'.")?;
                    sess.seek(target)?;
                }
                "watch_history" => {
                    let addr_s = args
                        .address
                        .as_deref()
                        .ok_or("Provide `address` for action='watch_history'.")?;
                    let va = evidence::address(addr_s)?;
                    let size = args.size.unwrap_or(4).clamp(1, 4096);
                    let hits = sess.watch_history(va, size);
                    return Ok(json!({
                        "action": "watch_history",
                        "address": format!("0x{va:X}"),
                        "hits_count": hits.len(),
                        "hits": hits,
                    }));
                }
                "register_history" => {
                    let reg = args
                        .register
                        .as_deref()
                        .or(args.target_reg.as_deref())
                        .ok_or("Provide `register` for action='register_history'.")?;
                    let limit = args.limit.unwrap_or(64).clamp(1, 512);
                    let entries = sess.register_history(reg, limit);
                    return Ok(json!({
                        "action": "register_history",
                        "streaming": false,
                        "register": reg,
                        "entries_count": entries.len(),
                        "entries": entries,
                    }));
                }
                _ => {}
            }
            let mem_preview = if let Some(addr_s) = args.address.as_deref() {
                let va = evidence::address(addr_s)?;
                let len = args.length.unwrap_or(16).clamp(1, 4096);
                let bytes = sess.read_memory(va, len);
                Some(json!({
                    "address": format!("0x{va:X}"),
                    "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                    "ascii": bytes.iter().map(|&b| if (0x20..=0x7E).contains(&b) { b as char } else { '.' }).collect::<String>(),
                }))
            } else {
                None
            };
            Ok(json!({
                "action": args.action,
                "trace_id": sess.trace().trace_id,
                "seq": sess.current_seq(),
                "total_events": sess.total_events(),
                "pc": format!("0x{:X}", sess.current_pc()),
                "registers": sess.registers(),
                "memory": mem_preview,
            }))
        }
        "hypervisor_qmp" => {
            let ep = args
                .host_port
                .as_deref()
                .ok_or("Provide `host_port` for zeus_ttd action='hypervisor_qmp'.")?;
            let mut hv = zeus_dynamic::HypervisorDebugSession::connect_endpoint(
                ep.trim(),
                args.gdb_host_port.as_deref(),
                std::time::Duration::from_secs(3),
            )?;
            let cmd = args.qmp_command.as_deref().unwrap_or("query-status");
            let qmp_result = match cmd {
                "query-status" => {
                    serde_json::to_value(hv.qmp.query_status()?).unwrap_or(Value::Null)
                }
                "stop" => {
                    hv.qmp.stop()?;
                    serde_json::to_value(hv.qmp.query_status()?).unwrap_or(Value::Null)
                }
                "cont" => {
                    hv.qmp.cont()?;
                    serde_json::to_value(hv.qmp.query_status()?).unwrap_or(Value::Null)
                }
                "snapshot_save" => {
                    let tag = args.snapshot_name.as_deref().unwrap_or("zeus_snap");
                    json!({ "output": hv.qmp.save_snapshot(tag)? })
                }
                "snapshot_load" => {
                    let tag = args.snapshot_name.as_deref().unwrap_or("zeus_snap");
                    json!({ "output": hv.qmp.load_snapshot(tag)? })
                }
                "pmemsave" => {
                    let phys = args
                        .address
                        .as_deref()
                        .map(evidence::address)
                        .transpose()?
                        .unwrap_or(0);
                    let size = args.size.unwrap_or(4096);
                    let out =
                        args.output_path.as_deref().or(args.path.as_deref()).ok_or(
                            "Provide `output_path` or `path` when qmp_command='pmemsave'.",
                        )?;
                    hv.qmp.pmemsave(phys, size, out)?
                }
                "dump_guest_memory" => {
                    let out = args.output_path.as_deref().or(args.path.as_deref()).ok_or(
                        "Provide `output_path` or `path` when qmp_command='dump_guest_memory'.",
                    )?;
                    hv.qmp
                        .dump_guest_memory(false, &format!("file:{out}"), None, None)?
                }
                "hmp" => {
                    let hmp = args
                        .hmp_command
                        .as_deref()
                        .ok_or("Provide `hmp_command` when qmp_command='hmp'.")?;
                    json!({ "output": hv.qmp.human_monitor_command(hmp)? })
                }
                other => hv.qmp.execute(other, None)?,
            };
            let gdb_regs = if let Some(ref mut gdb) = hv.gdb {
                let raw = gdb.read_registers().ok();
                let _ = gdb.detach();
                raw.map(|b| zeus_dynamic::gdb_rsp::hex_encode(&b))
            } else {
                None
            };
            Ok(json!({
                "action": "hypervisor_qmp",
                "qmp_command": cmd,
                "result": qmp_result,
                "async_events_count": hv.qmp.events.len(),
                "gdb_registers_hex": gdb_regs,
            }))
        }
        "kdnet_probe" => {
            use std::net::ToSocketAddrs;
            use zeus_dynamic::ExdiTarget;
            let ep = args
                .host_port
                .as_deref()
                .ok_or("Provide `host_port` for zeus_ttd action='kdnet_probe'.")?;
            let remote = ep
                .trim()
                .to_socket_addrs()
                .map_err(|e| format!("Invalid KDNet address '{ep}': {e}"))?
                .next()
                .ok_or("KDNet host resolved to zero addresses")?;
            let key_str = args
                .kdnet_key
                .as_deref()
                .ok_or("Provide `kdnet_key` (w.x.y.z) for kdnet_probe.")?;
            let client = match args.protocol.as_deref() {
                Some("ms_cbc") => {
                    let key = zeus_dynamic::KdNetKey::from_microsoft_base36(key_str)?;
                    zeus_dynamic::KdNetClient::connect_ms_cbc(
                        remote,
                        key,
                        std::time::Duration::from_secs(3),
                    )?
                }
                Some("ms_v2" | "v2") => {
                    let key = zeus_dynamic::KdNetKey::from_microsoft_base36(key_str)?;
                    zeus_dynamic::KdNetClient::connect_v2(
                        remote,
                        key,
                        std::time::Duration::from_secs(3),
                    )?
                }
                _ => {
                    let key = zeus_dynamic::KdNetKey::from_dotted_base36(key_str)?;
                    zeus_dynamic::KdNetClient::connect(
                        remote,
                        key,
                        std::time::Duration::from_secs(3),
                    )?
                }
            };
            let mut exdi = zeus_dynamic::ExdiKdNetAdapter { client };
            let op = args.kdnet_op.as_deref().unwrap_or("get_version");
            let data = match op {
                "get_version" => {
                    let (maj, min) = exdi.get_version()?;
                    json!({ "major": maj, "minor": min })
                }
                "read_virtual" => {
                    let addr_s = args
                        .address
                        .as_deref()
                        .ok_or("Provide `address` for kdnet_op='read_virtual'.")?;
                    let va = evidence::address(addr_s)?;
                    let len = args.length.unwrap_or(64).clamp(1, 4096) as u32;
                    let bytes = exdi.read_virtual(va, len)?;
                    json!({
                        "address": format!("0x{va:X}"),
                        "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                    })
                }
                "read_physical" => {
                    let addr_s = args
                        .address
                        .as_deref()
                        .ok_or("Provide `address` for kdnet_op='read_physical'.")?;
                    let phys = evidence::address(addr_s)?;
                    let len = args.length.unwrap_or(64).clamp(1, 4096) as u32;
                    let bytes = exdi.read_physical(phys, len)?;
                    json!({
                        "address": format!("0x{phys:X}"),
                        "hex": zeus_dynamic::gdb_rsp::hex_encode(&bytes),
                    })
                }
                "read_context" => {
                    let regs = exdi.read_context(0)?;
                    json!({ "registers": regs })
                }
                other => return Err(format!("Unknown kdnet_op '{other}'.")),
            };
            Ok(json!({
                "action": "kdnet_probe",
                "op": op,
                "result": data,
            }))
        }
        "hv_run" => {
            let code = read_bytes_from_path_or_hex(args.path.as_deref(), args.hex.as_deref())?;
            let data = match args.data_hex.as_deref() {
                Some(h) => zeus_dynamic::gdb_rsp::hex_decode(h)?,
                None => Vec::new(),
            };
            let trap_writes = args.trap_data_writes.unwrap_or(true);
            let mut vm = zeus_dynamic::AppleHvfVm::new(trap_writes)?;
            let cfg = zeus_dynamic::HvfRunConfig {
                code,
                data,
                initial_regs: args.initial_regs.unwrap_or_default(),
                trap_data_writes: trap_writes,
                single_step: args.single_step.unwrap_or(false),
                max_steps: args.max_steps.unwrap_or(256),
                trace_id: args.trace_id.unwrap_or_else(|| "hvf_el2_ttd".to_owned()),
            };
            let snap = if args.test_snapshot_rollback.unwrap_or(false) {
                Some(vm.save_snapshot())
            } else {
                None
            };
            let summary = vm.run_with_ttd(&cfg)?;
            let rollback_ok = if let Some(s) = snap {
                vm.restore_snapshot(&s, trap_writes);
                let replay = vm.run_with_ttd(&cfg)?;
                replay.final_regs == summary.final_regs
                    && replay.mem_writes_count == summary.mem_writes_count
            } else {
                false
            };
            let events_count = summary.trace.events.len();
            if let Ok(v) = serde_json::to_value(&summary.trace) {
                ws.m15_ttd_traces.push(v);
            }
            *ttd_session = Some(zeus_dynamic::TimeTravelSession::new(summary.trace.clone()));
            *streaming_ttd = None;
            Ok(json!({
                "action": "hv_run",
                "stop_reason": summary.stop_reason,
                "exits": summary.exits,
                "events_count": events_count,
                "mem_writes_count": summary.mem_writes_count,
                "final_regs": summary.final_regs,
                "final_data_preview_hex": summary.final_data_preview_hex,
                "snapshot_rollback_verified": rollback_ok,
            }))
        }
        other => Err(format!(
            "Unknown zeus_ttd action '{other}'. Use 'decode_pt', 'decode_coresight', 'decode_perf_data', 'from_probe_ring', 'hv_run', 'load', 'stream_ingest', 'stream_open', 'step', 'reverse_step', 'continue', 'reverse_continue', 'seek', 'watch_history', 'reverse_watchpoint', 'register_history', 'taint_backslice', 'symbolicate', 'query_state', 'hypervisor_qmp', or 'kdnet_probe'."
        )),
    }
}

pub(crate) fn apply_m16_verified_overlays_to_decompile(
    ws: &Workspace,
    analysis: &Analysis,
    func_addr: u64,
    result: &mut Value,
) {
    let Some(func) = analysis.function(func_addr) else {
        return;
    };
    let rules: Vec<&DeobfRule> = ws
        .m16_deobf_rules
        .iter()
        .filter(|((addr, _), _)| *addr == 0 || (*addr >= func.start && *addr < func.end))
        .map(|(_, r)| r)
        .collect();
    if rules.is_empty() {
        return;
    }
    let summaries: Vec<String> = rules
        .iter()
        .map(|r| format!("{}:{}", r.kind, r.summary))
        .collect();
    result["verified_m16_rules"] = json!(rules);
    let banner = format!("/* [verified-m16] {} */", summaries.join("; "));
    if let Some(lines) = result.get_mut("lines").and_then(Value::as_array_mut) {
        lines.insert(
            0,
            json!({
                "address": format!("0x{:X}", func.start),
                "file_offset": analysis.layout.file_offset(func.start),
                "line": 0,
                "needs_review": false,
                "text": banner,
            }),
        );
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct CollabArgs {
    pub action: String,
    #[serde(default)]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub mutation: Option<Value>,
    #[serde(default)]
    pub ops: Option<Vec<CrdtOp>>,
    #[serde(default)]
    pub jsonl: Option<String>,
    #[serde(default)]
    pub base_jsonl: Option<String>,
    #[serde(default)]
    pub ours_jsonl: Option<String>,
    #[serde(default)]
    pub theirs_jsonl: Option<String>,
    #[serde(default)]
    pub apply: Option<bool>,
    #[serde(default)]
    pub server_url: Option<String>,
    #[serde(default)]
    pub auth_token: Option<String>,
    #[serde(default)]
    pub target_key: Option<String>,
    #[serde(default)]
    pub chosen_op_hash: Option<String>,
    #[serde(default)]
    pub address: Option<Value>,
    #[serde(default)]
    pub function_name: Option<String>,
    #[serde(default)]
    pub status: Option<String>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub since_seq: Option<u64>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub max_events: Option<usize>,
}

pub(crate) struct CollabContext<'a> {
    pub ws: &'a mut Workspace,
    pub document: &'a mut Arc<Document>,
    pub notes: &'a mut BTreeMap<u64, zeus_core::project::Annotation>,
    pub types: &'a mut TypeLibrary,
    pub patches: &'a mut PatchLayer,
    pub original_bytes: &'a zeus_core::ByteSource,
    pub revision: &'a mut u64,
}

pub(crate) fn run_collab(mut ctx: CollabContext<'_>, args: CollabArgs) -> ToolResult {
    let peer = args.peer_id.as_deref().unwrap_or("local").to_owned();
    let sample_sha = ctx.document.analysis.hash.clone();
    match args.action.as_str() {
        "status" => {
            let log = ctx.ws.ensure_collab_log(&peer);
            let proj = log.project();
            Ok(json!({
                "action": "status",
                "peer_id": log.peer_id,
                "sample_sha256": log.sample_sha256,
                "lamport": log.lamport,
                "seq": log.seq,
                "total_ops": log.ops.len(),
                "heads_count": log.heads.len(),
                "vector_clock": log.vector_clock,
                "conflicts_count": proj.conflicts.len(),
            }))
        }
        "record" => {
            let raw_mut = args
                .mutation
                .ok_or("Supply `mutation` object for zeus_collab action='record'.")?;
            let mutation: MutationKind = serde_json::from_value(raw_mut)
                .map_err(|e| format!("Invalid CRDT mutation: {e}"))?;
            let rev = *ctx.revision;
            let op = ctx.ws.ensure_collab_log(&peer).record_local(rev, mutation);
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "record",
                "op": op,
                "applied_to_session": applied,
                "conflicts_count": state.conflicts.len(),
            }))
        }
        "apply_ops" => {
            let ops = args
                .ops
                .ok_or("Supply `ops` array for zeus_collab action='apply_ops'.")?;
            let log = ctx.ws.ensure_collab_log(&peer);
            let mut accepted = 0usize;
            let mut duplicates = 0usize;
            for op in ops {
                if log.apply_op(op)? {
                    accepted += 1;
                } else {
                    duplicates += 1;
                }
            }
            let state = log.project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "apply_ops",
                "accepted": accepted,
                "duplicates": duplicates,
                "total_ops": ctx.ws.ensure_collab_log(&peer).ops.len(),
                "conflicts_count": state.conflicts.len(),
                "conflicts": state.conflicts,
                "applied_to_session": applied,
            }))
        }
        "export_jsonl" => {
            let jsonl = ctx.ws.ensure_collab_log(&peer).export_jsonl();
            Ok(json!({
                "action": "export_jsonl",
                "sample_sha256": sample_sha,
                "total_ops": ctx.ws.ensure_collab_log(&peer).ops.len(),
                "jsonl": jsonl,
            }))
        }
        "import_jsonl" => {
            let jsonl = args
                .jsonl
                .as_deref()
                .ok_or("Supply `jsonl` text for zeus_collab action='import_jsonl'.")?;
            let incoming = CrdtLog::import_jsonl(&sample_sha, &peer, jsonl)?;
            let summary = ctx.ws.ensure_collab_log(&peer).merge(&incoming)?;
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "import_jsonl",
                "summary": summary,
                "applied_to_session": applied,
                "conflicts": state.conflicts,
            }))
        }
        "git_merge3" => {
            let base = args.base_jsonl.as_deref().unwrap_or("");
            let ours = args
                .ours_jsonl
                .as_deref()
                .ok_or("Supply `ours_jsonl` for git_merge3.")?;
            let theirs = args
                .theirs_jsonl
                .as_deref()
                .ok_or("Supply `theirs_jsonl` for git_merge3.")?;
            let res = git_merge3(&sample_sha, base, ours, theirs)?;
            if args.apply.unwrap_or(true) {
                let incoming = CrdtLog::import_jsonl(&sample_sha, &peer, &res.merged_jsonl)?;
                let _ = ctx.ws.ensure_collab_log(&peer).merge(&incoming)?;
                let _ = project_crdt_state_into_session(&res.state, &mut ctx)?;
            }
            Ok(json!({
                "action": "git_merge3",
                "result": res,
            }))
        }
        "conflicts" => {
            let state = ctx.ws.ensure_collab_log(&peer).project();
            Ok(json!({
                "action": "conflicts",
                "count": state.conflicts.len(),
                "conflicts": state.conflicts,
            }))
        }
        "project_state" => {
            let state = ctx.ws.ensure_collab_log(&peer).project();
            Ok(json!({
                "action": "project_state",
                "state": state,
            }))
        }
        "sync_push" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for sync_push.")?;
            let client = SyncClient::new(url, args.auth_token);
            let log = ctx.ws.ensure_collab_log(&peer);
            let push = client.push(log)?;
            Ok(json!({
                "action": "sync_push",
                "push": push,
            }))
        }
        "sync_pull" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for sync_pull.")?;
            let client = SyncClient::new(url, args.auth_token);
            let pull = {
                let log = ctx.ws.ensure_collab_log(&peer);
                client.pull(log, None)?
            };
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "sync_pull",
                "pull": pull,
                "applied_to_session": applied,
                "conflicts": state.conflicts,
            }))
        }
        "sync_bidirectional" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for sync_bidirectional.")?;
            let client = SyncClient::new(url, args.auth_token);
            let (push, pull) = {
                let log = ctx.ws.ensure_collab_log(&peer);
                client.sync_bidirectional(log)?
            };
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "sync_bidirectional",
                "push": push,
                "pull": pull,
                "applied_to_session": applied,
                "conflicts": state.conflicts,
            }))
        }
        "resolve_conflict" => {
            let target_key = args
                .target_key
                .as_deref()
                .ok_or("Supply `target_key` for zeus_collab action='resolve_conflict'.")?;
            let chosen_op_hash = args
                .chosen_op_hash
                .as_deref()
                .ok_or("Supply `chosen_op_hash` for zeus_collab action='resolve_conflict'.")?;
            let rev = *ctx.revision;
            let op = ctx.ws.ensure_collab_log(&peer).resolve_conflict(
                target_key,
                chosen_op_hash,
                rev,
            )?;
            let state = ctx.ws.ensure_collab_log(&peer).project();
            let applied = project_crdt_state_into_session(&state, &mut ctx)?;
            Ok(json!({
                "action": "resolve_conflict",
                "op": op,
                "applied_to_session": applied,
                "conflicts_count": state.conflicts.len(),
                "conflicts": state.conflicts,
                "resolved_conflicts": state.resolved_conflicts,
            }))
        }
        "presence_update" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for presence_update.")?;
            let addr = args
                .address
                .as_ref()
                .map(parse_u64_val)
                .transpose()?
                .unwrap_or_else(|| ctx.document.start_address());
            let fn_name = args
                .function_name
                .as_deref()
                .or_else(|| {
                    ctx.document
                        .analysis
                        .function(addr)
                        .map(|f| f.name.as_str())
                })
                .unwrap_or("entry");
            let status_str = args.status.as_deref().unwrap_or("active");
            let client = SyncClient::new(url, args.auth_token);
            let peers = client.update_presence(&sample_sha, &peer, addr, fn_name, status_str)?;
            Ok(json!({
                "action": "presence_update",
                "sample_sha256": sample_sha,
                "peers": peers,
            }))
        }
        "presence_list" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for presence_list.")?;
            let client = SyncClient::new(url, args.auth_token);
            let peers = client.get_presence(&sample_sha)?;
            Ok(json!({
                "action": "presence_list",
                "sample_sha256": sample_sha,
                "count": peers.len(),
                "peers": peers,
            }))
        }
        "audit_log" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for audit_log.")?;
            let limit = args.limit.unwrap_or(100).clamp(1, 1024);
            let client = SyncClient::new(url, args.auth_token);
            let events = client.get_audit(limit)?;
            Ok(json!({
                "action": "audit_log",
                "count": events.len(),
                "events": events,
            }))
        }
        "subscribe_sse" => {
            let url = args
                .server_url
                .as_deref()
                .ok_or("Supply `server_url` for subscribe_sse.")?;
            let timeout_ms = args.timeout_ms.unwrap_or(1_500).clamp(50, 30_000);
            let max_events = args.max_events.unwrap_or(8).clamp(1, 128);
            let client = SyncClient::new(url, args.auth_token);
            let events =
                client.subscribe_sse_events(&sample_sha, args.since_seq, timeout_ms, max_events)?;
            let mut applied_ops = 0usize;
            if args.apply.unwrap_or(true) {
                let log = ctx.ws.ensure_collab_log(&peer);
                for ev in &events {
                    if ev.event == "op"
                        && let Ok(op) = serde_json::from_str::<CrdtOp>(&ev.data)
                        && log.apply_op(op)?
                    {
                        applied_ops += 1;
                    }
                }
                if applied_ops > 0 {
                    let state = log.project();
                    let _ = project_crdt_state_into_session(&state, &mut ctx)?;
                }
            }
            Ok(json!({
                "action": "subscribe_sse",
                "count": events.len(),
                "applied_ops": applied_ops,
                "events": events,
            }))
        }
        other => Err(format!(
            "Unknown zeus_collab action '{other}'. Use 'status', 'record', 'apply_ops', 'export_jsonl', 'import_jsonl', 'git_merge3', 'conflicts', 'project_state', 'sync_push', 'sync_pull', 'sync_bidirectional', 'resolve_conflict', 'presence_update', 'presence_list', 'audit_log', or 'subscribe_sse'."
        )),
    }
}

fn project_crdt_state_into_session(
    state: &ProjectedState,
    ctx: &mut CollabContext<'_>,
) -> Result<usize, String> {
    let mut applied = 0usize;
    let doc = Arc::make_mut(ctx.document);
    for (&addr, name) in &state.symbols {
        ctx.notes.entry(addr).or_default().label = name.clone();
        doc.analysis.rename_symbol(addr, name.clone());
        applied += 1;
    }
    for (&addr, comment) in &state.comments {
        ctx.notes.entry(addr).or_default().note = comment.clone();
        applied += 1;
    }
    for (&addr, &bookmarked) in &state.bookmarks {
        ctx.notes.entry(addr).or_default().bookmarked = bookmarked;
        applied += 1;
    }
    for c_decl in state.types.values() {
        if ctx.types.load_c_header(c_decl).is_ok() {
            applied += 1;
        }
    }
    for (_, proto) in state.prototypes.values() {
        if ctx.types.load_c_header(proto).is_ok() {
            applied += 1;
        }
    }
    let mut sync_patches = false;
    let prev_ranges = ctx.patches.active_ranges();
    for patch in state.patches.values() {
        let already = ctx
            .patches
            .patches()
            .iter()
            .any(|p| p.file_offset == patch.file_offset && p.replacement == patch.replacement);
        if !already
            && ctx
                .patches
                .record(
                    ctx.original_bytes,
                    patch.file_offset,
                    patch.address,
                    patch.replacement.clone(),
                    patch.description.clone(),
                )
                .is_ok()
        {
            sync_patches = true;
            applied += 1;
        }
    }
    if sync_patches {
        let mut changed = prev_ranges;
        changed.extend(ctx.patches.active_ranges());
        let patched = ctx
            .original_bytes
            .with_patches(ctx.patches)
            .map_err(|e| format!("Could not update synced patches: {e}"))?;
        doc.analysis.redecode_patched(patched, &changed);
    }
    for (k, rule) in &state.deobf_rules {
        ctx.ws.m16_deobf_rules.insert(k.clone(), rule.clone());
        applied += 1;
    }
    if !doc.analysis.struct_overlays.is_empty() {
        doc.analysis.reapply_struct_overlays(ctx.types);
    }
    Ok(applied)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct PluginArgs {
    pub action: String,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub abi_version: Option<u32>,
    #[serde(default)]
    pub role: Option<PluginRole>,
    #[serde(default)]
    pub capabilities: Vec<PluginCapability>,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub path: Option<String>,
    #[serde(default)]
    pub func: Option<String>,
    #[serde(default)]
    pub payload_hex: Option<String>,
    #[serde(default)]
    pub command: Vec<String>,
    #[serde(default)]
    pub plugin_args: Option<Value>,
    #[serde(default)]
    pub max_fuel: Option<u64>,
    #[serde(default)]
    pub max_memory_bytes: Option<usize>,
    #[serde(default)]
    pub max_output_bytes: Option<usize>,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub peer_id: Option<String>,
    #[serde(default)]
    pub registry_dir: Option<String>,
    #[serde(default)]
    pub trusted_keys_path: Option<String>,
    #[serde(default)]
    pub sdk_dir: Option<String>,
    #[serde(default)]
    pub signer_id: Option<String>,
    #[serde(default)]
    pub signer_passphrase: Option<String>,
    #[serde(default)]
    pub signer_secret_hex: Option<String>,
    #[serde(default)]
    pub enable: Option<bool>,
}

fn discover_python_sdk_dir(explicit: Option<&str>) -> Option<PathBuf> {
    if let Some(p) = explicit {
        return Some(PathBuf::from(p));
    }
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

fn resolve_registry_dir(ws: &mut Workspace, explicit: Option<&str>) -> PathBuf {
    if let Some(dir) = explicit {
        ws.n7_plugin_registry_dir = Some(dir.to_owned());
        return PathBuf::from(dir);
    }
    if let Some(saved) = ws.n7_plugin_registry_dir.as_deref() {
        return PathBuf::from(saved);
    }
    let cwd_plugins = std::env::current_dir()
        .map(|d| d.join("plugins"))
        .ok()
        .filter(|d| d.exists());
    cwd_plugins.unwrap_or_else(|| PathBuf::from(".zeus/plugins"))
}

fn load_trusted_ring(path: Option<&str>) -> Result<Option<TrustedKeyRing>, String> {
    match path {
        Some(p) => TrustedKeyRing::load_toml(Path::new(p)).map(Some),
        None => Ok(None),
    }
}

pub(crate) fn signer_from_args(
    signer_id: Option<&str>,
    secret_hex: Option<&str>,
    passphrase: Option<&str>,
) -> Result<zeus_core::evidence_chain::EvidenceSigner, String> {
    let id = signer_id.unwrap_or("hoz-official-v1");
    if let Some(sk) = secret_hex {
        return zeus_core::evidence_chain::EvidenceSigner::from_secret_hex(id, sk);
    }
    if let Some(pass) = passphrase {
        return zeus_core::evidence_chain::EvidenceSigner::from_passphrase(id, pass);
    }
    default_official_signer()
}

pub(crate) struct PluginContext<'a> {
    pub ws: &'a mut Workspace,
    pub document: &'a mut Arc<Document>,
    pub notes: &'a mut BTreeMap<u64, zeus_core::project::Annotation>,
    pub types: &'a mut TypeLibrary,
    pub patches: &'a mut PatchLayer,
    pub original_bytes: &'a zeus_core::ByteSource,
    pub revision: &'a mut u64,
    pub cached_code: &'a mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
}

pub(crate) fn run_plugin(ctx: PluginContext<'_>, args: PluginArgs) -> ToolResult {
    match args.action.as_str() {
        "list_panels" => Ok(json!({
            "action": "list_panels",
            "count": ctx.ws.m16_plugin_panels.len(),
            "panels": ctx.ws.m16_plugin_panels,
        })),
        "run_wasm" => {
            let manifest = build_manifest(&args, "wasm-plugin")?;
            let bytes = if let Some(src) = args.source.as_deref() {
                src.as_bytes().to_vec()
            } else if let Some(path) = args.path.as_deref() {
                std::fs::read(path)
                    .map_err(|e| format!("Could not read Wasm plugin {path}: {e}"))?
            } else {
                return Err("Supply `source` or `path` for zeus_plugin action='run_wasm'.".into());
            };
            let payload = match args.payload_hex.as_deref() {
                Some(h) => decode_hex_bytes(h)?,
                None => Vec::new(),
            };
            let entry = args.func.as_deref().unwrap_or("run");
            let result = WasmPluginHost::run(
                &bytes,
                &manifest,
                Arc::clone(ctx.document),
                Arc::new(ctx.types.clone()),
                entry,
                &payload,
            )?;
            finalize_plugin_run("run_wasm", &args, ctx, result)
        }
        "run_ipc" => {
            if args.command.is_empty() {
                return Err("Supply `command` array for zeus_plugin action='run_ipc'.".into());
            }
            let manifest = build_manifest(&args, "ipc-plugin")?;
            let p_args = args.plugin_args.clone().unwrap_or_else(|| json!({}));
            let sdk = discover_python_sdk_dir(args.sdk_dir.as_deref());
            let mut extra_env: Vec<(String, String)> = Vec::new();
            if let Some(ref sdk_path) = sdk {
                let mut py_path = sdk_path.display().to_string();
                if let Ok(prev) = std::env::var("PYTHONPATH")
                    && !prev.is_empty()
                {
                    py_path.push(':');
                    py_path.push_str(&prev);
                }
                extra_env.push(("PYTHONPATH".to_owned(), py_path));
                extra_env.push((
                    "ZEUS_PLUGIN_SDK_DIR".to_owned(),
                    sdk_path.display().to_string(),
                ));
            }
            let env_refs: Vec<(&str, &str)> = extra_env
                .iter()
                .map(|(k, v)| (k.as_str(), v.as_str()))
                .collect();
            let result = run_ipc_plugin_with_context(
                &args.command,
                &manifest,
                ctx.document,
                ctx.types,
                ctx.notes,
                &p_args,
                &env_refs,
            )?;
            finalize_plugin_run("run_ipc", &args, ctx, result)
        }
        "registry_sign" => {
            let dir = args
                .path
                .as_deref()
                .ok_or("Supply `path` (plugin directory) for action='registry_sign'.")?;
            let signer = signer_from_args(
                args.signer_id.as_deref(),
                args.signer_secret_hex.as_deref(),
                args.signer_passphrase.as_deref(),
            )?;
            let signed = sign_plugin_dir(Path::new(dir), &signer)?;
            let report = verify_plugin_dir(Path::new(dir), None)?;
            let mut val = serialize_manifest_json(&report);
            val["action"] = json!("registry_sign");
            val["signature_hex"] = json!(signed.signature_hex);
            Ok(val)
        }
        "registry_verify" => {
            let dir = args
                .path
                .as_deref()
                .ok_or("Supply `path` (plugin directory) for action='registry_verify'.")?;
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let report = verify_plugin_dir(Path::new(dir), trusted.as_ref())?;
            let mut val = serialize_manifest_json(&report);
            val["action"] = json!("registry_verify");
            Ok(val)
        }
        "registry_install" => {
            let src = args
                .path
                .as_deref()
                .ok_or("Supply `path` (source plugin directory) for action='registry_install'.")?;
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let mut reg = PluginRegistry::open(&reg_dir)?;
            let enable = args.enable.unwrap_or(true);
            let report = reg.install(Path::new(src), trusted.as_ref(), enable)?;
            ctx.ws
                .n7_plugin_states
                .insert(report.manifest.name.clone(), enable);
            *ctx.revision += 1;
            let mut val = serialize_manifest_json(&report);
            val["action"] = json!("registry_install");
            val["installed"] = json!(true);
            val["enabled"] = json!(enable);
            val["registry_dir"] = json!(reg_dir.display().to_string());
            val["mapping_revision"] = json!(*ctx.revision);
            Ok(val)
        }
        "registry_list" => {
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let reg = PluginRegistry::open(&reg_dir)?;
            let plugins = reg.list(Some(&ctx.ws.n7_plugin_states), trusted.as_ref())?;
            Ok(json!({
                "action": "registry_list",
                "registry_dir": reg_dir.display().to_string(),
                "count": plugins.len(),
                "plugins": plugins,
                "workspace_states": ctx.ws.n7_plugin_states,
            }))
        }
        "registry_enable" | "registry_disable" => {
            let name = args
                .name
                .as_deref()
                .ok_or("Supply `name` for registry_enable/registry_disable.")?;
            let enable = args.action == "registry_enable";
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let mut reg = PluginRegistry::open(&reg_dir)?;
            reg.set_enabled(name, enable)?;
            ctx.ws.n7_plugin_states.insert(name.to_owned(), enable);
            *ctx.revision += 1;
            Ok(json!({
                "action": args.action,
                "name": name,
                "enabled": enable,
                "registry_dir": reg_dir.display().to_string(),
                "mapping_revision": *ctx.revision,
            }))
        }
        "registry_run" => {
            let name = args
                .name
                .as_deref()
                .ok_or("Supply `name` for action='registry_run'.")?;
            let reg_dir = resolve_registry_dir(ctx.ws, args.registry_dir.as_deref());
            let trusted = load_trusted_ring(args.trusted_keys_path.as_deref())?;
            let reg = PluginRegistry::open(&reg_dir)?;
            let p_args = args.plugin_args.clone().unwrap_or_else(|| json!({}));
            let sdk = discover_python_sdk_dir(args.sdk_dir.as_deref());
            let (result, rep) = reg.run_registered_with_notes(
                name,
                Arc::clone(ctx.document),
                Arc::new(ctx.types.clone()),
                ctx.notes,
                &p_args,
                trusted.as_ref(),
                Some(&ctx.ws.n7_plugin_states),
                sdk.as_deref(),
            )?;
            let mut val = finalize_plugin_run("registry_run", &args, ctx, result)?;
            val["verified"] = json!(rep.verified);
            val["trusted_signer"] = json!(rep.trusted_signer);
            val["signer_id"] = json!(rep.manifest.signer_id);
            val["sha256"] = json!(rep.entry_sha256);
            val["package_sha256"] = json!(rep.package_sha256);
            val["package_file_count"] = json!(rep.package_file_count);
            Ok(val)
        }
        other => Err(format!(
            "Unknown zeus_plugin action '{other}'. Use 'run_wasm', 'run_ipc', 'list_panels', or 'registry_*'."
        )),
    }
}

fn build_manifest(args: &PluginArgs, default_name: &str) -> Result<PluginManifest, String> {
    let mut limits = PluginResourceLimits::default();
    if let Some(f) = args.max_fuel {
        limits.max_fuel = f;
    }
    if let Some(m) = args.max_memory_bytes {
        limits.max_memory_bytes = m;
    }
    if let Some(o) = args.max_output_bytes {
        limits.max_output_bytes = o;
    }
    if let Some(t) = args.timeout_ms {
        limits.timeout_ms = t;
    }
    let manifest = PluginManifest {
        abi_version: args.abi_version.unwrap_or(ZEUS_PLUGIN_ABI_VERSION),
        name: args.name.clone().unwrap_or_else(|| default_name.into()),
        version: "1.0.0".into(),
        role: args.role.unwrap_or(PluginRole::Composite),
        capabilities: args.capabilities.iter().copied().collect(),
        limits,
    };
    manifest.validate()?;
    Ok(manifest)
}

#[allow(clippy::too_many_arguments)]
fn apply_script_mutations_shared(
    mutations: &[ScriptMutation],
    document: &mut Arc<Document>,
    notes: &mut BTreeMap<u64, zeus_core::project::Annotation>,
    types: &mut TypeLibrary,
    patches: &mut PatchLayer,
    original_bytes: &zeus_core::ByteSource,
    revision: &mut u64,
    cached_code: &mut Option<(u64, Result<zeus_decompiler::Pseudocode, &'static str>)>,
) -> Result<usize, String> {
    let mut applied = 0_usize;
    let mut sync_patches = false;
    let prev_ranges = patches.active_ranges();
    let arch = document.analysis.layout.architecture;
    for mutation in mutations {
        match mutation.clone() {
            ScriptMutation::Rename { address, name } => {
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
            ScriptMutation::SetComment { address, note } => {
                let entry = notes.entry(address).or_default();
                entry.note = note;
                if entry.is_empty() {
                    notes.remove(&address);
                }
                applied += 1;
            }
            ScriptMutation::SetBookmark {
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
            ScriptMutation::PatchBytes {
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
            ScriptMutation::PatchAsm { address, asm } => {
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
            ScriptMutation::DefineTypes { c_header } => {
                if types.load_c_header(&c_header).is_ok() {
                    applied += 1;
                }
            }
            ScriptMutation::CreateFunction { address, name } => {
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
    Ok(applied)
}

fn finalize_plugin_run(
    action: &str,
    args: &PluginArgs,
    ctx: PluginContext<'_>,
    result: PluginRunResult,
) -> ToolResult {
    let applied = apply_script_mutations_shared(
        &result.mutations,
        ctx.document,
        ctx.notes,
        ctx.types,
        ctx.patches,
        ctx.original_bytes,
        ctx.revision,
        ctx.cached_code,
    )?;

    let peer_id = args
        .peer_id
        .as_deref()
        .unwrap_or(&result.plugin_name)
        .to_owned();
    let rev = *ctx.revision;
    for mutation in &result.mutations {
        let crdt_mut = match mutation.clone() {
            ScriptMutation::Rename { address, name } => {
                Some(MutationKind::SetSymbolName { address, name })
            }
            ScriptMutation::SetComment { address, note } => Some(MutationKind::SetComment {
                address,
                comment: note,
            }),
            ScriptMutation::SetBookmark {
                address,
                bookmarked,
            } => Some(MutationKind::SetBookmark {
                address,
                bookmarked,
            }),
            ScriptMutation::PatchBytes {
                file_offset,
                address,
                bytes,
                description,
            } => Some(MutationKind::ApplyBytePatch {
                file_offset,
                address,
                original: Vec::new(),
                replacement: bytes,
                description,
            }),
            ScriptMutation::DefineTypes { c_header } => Some(MutationKind::DefineType {
                name: result.plugin_name.clone(),
                c_decl: c_header,
            }),
            _ => None,
        };
        if let Some(m) = crdt_mut {
            ctx.ws.ensure_collab_log(&peer_id).record_local(rev, m);
        }
    }

    for (addr, rule) in &result.deobf_rules {
        ctx.ws
            .m16_deobf_rules
            .insert((*addr, rule.kind.clone()), rule.clone());
        ctx.ws.ensure_collab_log(&peer_id).record_local(
            rev,
            MutationKind::SetDeobfRule {
                address: *addr,
                rule: rule.clone(),
            },
        );
    }

    for xform in &result.ir_transforms {
        if let Ok(val) = serde_json::to_value(xform)
            && !ctx.ws.m16_ir_transforms.iter().any(|v| v == &val)
        {
            ctx.ws.m16_ir_transforms.push(val);
        }
    }

    let mut mounted_loader_ids = Vec::new();
    for img in &result.loader_images {
        let analysis = build_analysis_from_loader_image(img, &ctx.document.analysis.bytes)?;
        let (base, _) = zeus_analysis::workspace::layout_span(&analysis.layout);
        let id = ctx.ws.mount_analysis(
            img.name.clone(),
            Some(img.format.clone()),
            ImageOrigin::Memory {
                label: format!("plugin:{}", result.plugin_name),
            },
            base,
            0,
            analysis,
        )?;
        mounted_loader_ids.push(id);
        if let Ok(val) = serde_json::to_value(img) {
            ctx.ws
                .m16_plugin_loaders
                .retain(|existing| existing.get("name").and_then(Value::as_str) != Some(&img.name));
            ctx.ws.m16_plugin_loaders.push(val);
        }
    }

    for panel in &result.ui_panels {
        if let Ok(val) = serde_json::to_value(panel) {
            ctx.ws.m16_plugin_panels.push(val);
        }
    }

    let evidence_recorded = if !result.evidence_items.is_empty() {
        let sample_sha = ctx.document.analysis.hash.clone();
        let chain = ctx
            .ws
            .m16_evidence_chain
            .get_or_insert_with(|| EvidenceChain::new(&sample_sha));
        let count = result.evidence_items.len();
        for item in &result.evidence_items {
            chain.append(NewEvidenceRecord {
                mapping_revision: *ctx.revision,
                hypothesis_kind: item.category.clone(),
                location: Some(format!("0x{:X}", item.address)),
                claim: item.title.clone(),
                engine: format!("plugin:{}", result.plugin_name),
                status: VerificationStatus::Verified,
                bounds: ExperimentBounds {
                    max_steps: 1,
                    timeout_ms: 0,
                    steps_used: 1,
                    elapsed_ms: 0,
                },
                inputs: json!({"action": action, "plugin": result.plugin_name}),
                outputs: json!({"details": item.details}),
                witness: if item.details.is_empty() {
                    None
                } else {
                    Some(item.details.clone())
                },
                committed: false,
                committed_op_ids: Vec::new(),
            });
        }
        count
    } else {
        0
    };

    Ok(json!({
        "action": action,
        "plugin": result.plugin_name,
        "abi_version": result.abi_version,
        "role": result.role,
        "return_value": result.return_value,
        "applied_mutations": applied,
        "mutations": result.mutations,
        "deobf_rules_count": result.deobf_rules.len(),
        "ir_transforms_count": result.ir_transforms.len(),
        "evidence_recorded": evidence_recorded,
        "mounted_loader_ids": mounted_loader_ids,
        "ui_panels": result.ui_panels,
        "logs": result.logs,
        "denied_capabilities": result.denied_capabilities,
        "fuel_consumed": result.fuel_consumed,
        "memory_bytes_used": result.memory_bytes_used,
        "output_bytes_used": result.output_bytes_used,
        "mapping_revision": *ctx.revision,
    }))
}
