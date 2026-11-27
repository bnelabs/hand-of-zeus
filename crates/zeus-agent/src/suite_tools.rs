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
use zeus_arch::encode::{assemble_line, nop_sled};
use zeus_core::{
    arch::{Architecture, Layout},
    patch::PatchLayer,
    workspace::{CrossImageXref, CrossXrefKind},
};
use zeus_decompiler::{SsaDecompileResult, add_prototype_fingerprints, decompile_ssa};
use zeus_dynamic::{
    GdbRspClient, Interval, RecoveredJniMethod, TaintSource, analyze_intervals,
    analyze_taint_on_analysis, decode_g_packet, emulate_analysis_function_with_loader,
    emulate_analysis_function_with_modules, emulate_workspace_function, lift_analysis_function,
    load_windows_dependencies_with_search, load_windows_modules, native_platform_info,
    parse_target_xml_registers, recover_jni_register_natives, resolve_elf_ifunc_via_emu,
};
use zeus_firmware::{chi_square, decompile_dtb_to_dts, extract_recursive, triage_bytes};
use zeus_formats::{
    patch_export::preview_patched_source,
    swift_demangle::{SwiftParamType, parse_swift_symbol},
};
use zeus_ir::infer_entry_arity;
use zeus_script::{DEFAULT_FUEL, WasmPlugin, ZeusScript};
use zeus_types::pack::{self, PackTarget};
use zeus_types::{
    CallingConvention, Field, FunctionSignature, TypeKind, TypeLibrary, compute_layout,
    default_convention, param_registers, parse_objc_method_signature, parse_objc_type_encoding,
    synthesize_objc_stub_signature_from_selector,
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
                TypeKind::Pointer(Box::new(TypeKind::Void)),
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
    {
        return None;
    }
    let mut staged = base.clone();
    populate_objc_swift_types(ws, analysis, &mut staged);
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
    let mut result = serde_json::to_value(decompile_summary(analysis, address, res)?)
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
        other => Err(format!("Unknown zeus_dsc action '{other}'.")),
    }
}
