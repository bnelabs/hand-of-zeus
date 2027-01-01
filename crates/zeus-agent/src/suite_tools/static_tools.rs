use super::prelude::*;
#[allow(unused_imports)]
use super::*;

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
    let identified = zeus_analysis::signatures::identify_functions_by_anchors_and_crypto(
        &document.analysis,
        &hits,
    );
    let mut identified_applied = 0usize;
    if args.apply.unwrap_or(false) && !identified.is_empty() {
        let doc_mut = Arc::make_mut(document);
        for id in &identified {
            if let Some(f) = doc_mut.analysis.function(id.address)
                && (f.name.starts_with("sub_")
                    || f.name.starts_with("fn_")
                    || f.name.starts_with("func_")
                    || f.name.starts_with("FUN_"))
            {
                doc_mut
                    .analysis
                    .rename_symbol(id.address, id.suggested_name.clone());
                let ann = notes.entry(id.address).or_default();
                ann.label = id.suggested_name.clone();
                if ann.note.is_empty() {
                    ann.note = format!("origin={} evidence={}", id.origin, id.evidence);
                }
                identified_applied += 1;
            }
        }
        if identified_applied > 0 {
            *revision += 1;
            *cached_code = None;
        }
    }
    let run_flirt = args.pat_source.is_some()
        || args.flirt.unwrap_or(false)
        || args.apply_flirt.unwrap_or(false);
    let hardware_crypto = zeus_analysis::signatures::detect_hardware_crypto(&document.analysis);
    if !run_flirt {
        return Ok(json!({
            "fingerprint": document.analysis.fingerprint,
            "hit_count": hits.len(),
            "hits": hits,
            "hardware_crypto_count": hardware_crypto.len(),
            "hardware_crypto": hardware_crypto,
            "identified_count": identified.len(),
            "identified_applied": identified_applied,
            "identified_functions": identified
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
        "identified_count": identified.len(),
        "identified_applied": identified_applied,
        "identified_functions": identified,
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
    pub action: Option<String>,
    #[serde(default)]
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub max_bytes: Option<usize>,
    #[serde(default)]
    pub dtb_offset: Option<usize>,
    #[serde(default)]
    pub other_path: Option<String>,
    #[serde(default)]
    pub db_path: Option<String>,
    #[serde(default)]
    pub firmware_name: Option<String>,
    #[serde(default)]
    pub query_kind: Option<String>,
    #[serde(default)]
    pub search: Option<String>,
    #[serde(default)]
    pub filter: Option<String>,
    #[serde(default)]
    pub max_binaries: Option<usize>,
    #[serde(default)]
    pub capture_path: Option<String>,
    #[serde(default)]
    pub keylog_path: Option<String>,
    #[serde(default)]
    pub zigbee_key: Option<String>,
    #[serde(default)]
    pub matter_key: Option<String>,
    #[serde(default)]
    pub matter_keyfile: Option<String>,
    #[serde(default)]
    pub offset: Option<usize>,
    #[serde(default)]
    pub limit: Option<usize>,
    #[serde(default)]
    pub protocol: Option<String>,
    #[serde(default)]
    pub entry: Option<String>,
    #[serde(default)]
    pub buf_addr: Option<String>,
    #[serde(default)]
    pub iterations: Option<usize>,
    #[serde(default)]
    pub seed: Option<u64>,
    #[serde(default)]
    pub max_seconds: Option<u64>,
    #[serde(default)]
    pub max_packets: Option<usize>,
}

pub(crate) fn run_firmware_extract(document: &Document, args: FirmwareExtractArgs) -> ToolResult {
    if let Some(action) = args.action.as_deref()
        && action != "extract"
    {
        return crate::iot_tools::run_iot_firmware_extract_action(document, action, &args);
    }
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
    #[serde(default)]
    pub output_path: Option<String>,
}

pub(crate) fn run_patch(
    document: &Document,
    original_bytes: &zeus_core::ByteSource,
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
            let id = patches.record(original_bytes, offset, Some(addr), bytes.clone(), desc)?;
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
            let insn_size = usize::from(
                analysis
                    .instruction_size_at(idx)
                    .ok_or("No decoded instruction at that address.")?,
            );
            let offset = analysis
                .layout
                .file_offset(addr)
                .ok_or("Target address is not file-backed.")?;
            let bytes = nop_sled(analysis.layout.architecture, insn_size)?;
            let id = patches.record(
                original_bytes,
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
            let id = patches.record(original_bytes, offset, addr, bytes.clone(), desc)?;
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
            let report = preview_patched_source(original_bytes, patches)?;
            Ok(json!({
                "action": "preview",
                "report": report
            }))
        }
        "export" => {
            let out_str = args
                .output_path
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .ok_or("Provide `output_path` when action is 'export'.")?;
            let out_path = Path::new(out_str);
            let report = export_patched_source(out_path, original_bytes, patches)?;
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                if let Some(ref src_path) = document.path
                    && let Ok(src_meta) = std::fs::metadata(src_path)
                {
                    let mode = src_meta.permissions().mode();
                    if mode & 0o111 != 0 {
                        let _ = std::fs::set_permissions(
                            out_path,
                            std::fs::Permissions::from_mode(mode),
                        );
                    }
                }
            }
            Ok(json!({
                "action": "export",
                "output_path": out_path.display().to_string(),
                "report": report
            }))
        }
        other => Err(format!(
            "Unknown patch action '{other}'. Use 'list', 'assemble', 'nop', 'hex', 'toggle', 'remove', 'preview', or 'export'."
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
        if format == "sla" || path.extension().and_then(|e| e.to_str()) == Some("sla") {
            let raw = std::fs::read(path).map_err(|e| format!("Failed reading .sla: {e}"))?;
            let eng = zeus_sleigh::SleighEngine::from_sla_bytes(&raw)?;
            source_sha256 = Some(zeus_sleigh::compute_source_digest(
                &path.to_string_lossy(),
                "",
                &[],
            ));
            eng
        } else {
            let (eng, bundle) =
                zeus_sleigh::SleighEngine::from_slaspec_file(path, &args.include_dirs)?;
            includes = bundle.includes;
            source_sha256 = Some(bundle.sha256);
            eng
        }
    } else if let Some(source) = args.source.as_deref() {
        match format {
            "slaspec" => {
                let eng = zeus_sleigh::SleighEngine::from_slaspec(source)?;
                source_sha256 = Some(zeus_sleigh::compute_source_digest("<inline>", source, &[]));
                eng
            }
            "sla_xml" | "sla" => {
                let eng = zeus_sleigh::SleighEngine::from_sla_bytes(source.as_bytes())?;
                source_sha256 = Some(zeus_sleigh::compute_source_digest("<xml>", source, &[]));
                eng
            }
            other => {
                return Err(format!(
                    "Unknown SLEIGH format '{other}' (use 'slaspec', 'sla_xml', 'sla', or 'zsla')."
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
        let bytes = decode_hex_bytes(hex_str)?;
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
