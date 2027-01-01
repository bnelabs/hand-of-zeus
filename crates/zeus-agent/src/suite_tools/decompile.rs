use super::prelude::*;
#[allow(unused_imports)]
use super::*;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Deserialize)]
#[serde(rename_all = "snake_case")]
pub(crate) enum ProvenanceMode {
    #[default]
    Compact,
    Full,
    Summary,
    None,
}

impl ProvenanceMode {
    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Compact => "compact",
            Self::Full => "full",
            Self::Summary => "summary",
            Self::None => "none",
        }
    }
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DecompileSsaArgs {
    pub location: String,
    pub line_page: Option<evidence::Page>,
    pub memory_page: Option<evidence::Page>,
    pub hir_page: Option<evidence::Page>,
    pub expression_page: Option<evidence::Page>,
    pub exception_page: Option<evidence::Page>,
    pub range_page: Option<evidence::Page>,
    pub virtual_page: Option<evidence::Page>,
    pub provenance_page: Option<evidence::Page>,
    pub provenance_mode: Option<ProvenanceMode>,
    pub type_pack: Option<String>,
    pub svd_path: Option<String>,
    pub a2l_path: Option<String>,
    #[serde(default)]
    pub autosar_types: bool,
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
    for img_analysis in std::iter::once(analysis).chain(ws.images().map(|i| i.analysis.as_ref())) {
        let bits = u16::from(img_analysis.layout.bits.max(32));
        let default_conv =
            default_convention(img_analysis.layout.architecture, img_analysis.layout.format);

        for cls in &img_analysis.metadata.objc_classes {
            if !cls.ivars.is_empty() && !staged.definitions.contains_key(&cls.name) {
                let mut fields = vec![Field::new(
                    "isa",
                    TypeKind::Pointer(Box::new(TypeKind::Void)),
                    Some(0),
                )];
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
                    fields.push(Field::new(iv.name.clone(), ty, Some(off)));
                }
                staged.definitions.insert(
                    cls.name.clone(),
                    TypeKind::Struct {
                        fields,
                        packed: true,
                        pack: None,
                        align: None,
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
                        Field::new("isa", ptr_void(), Some(0)),
                        Field::new("forwarding", ptr_void(), Some(8)),
                        Field::new("flags", uint32.clone(), Some(16)),
                        Field::new("size", uint32, Some(20)),
                        Field::new("value", int64, Some(24)),
                    ],
                    packed: true,
                    pack: None,
                    align: None,
                },
            );
        }
        if !staged.definitions.contains_key("SwiftAsyncContext") {
            let ptr_void = || TypeKind::Pointer(Box::new(TypeKind::Void));
            staged.definitions.insert(
                "SwiftAsyncContext".into(),
                TypeKind::Struct {
                    fields: vec![
                        Field::new("parent", ptr_void(), Some(0)),
                        Field::new("resume_fn", ptr_void(), Some(8)),
                        Field::new(
                            "flags",
                            TypeKind::Int {
                                bits: 64,
                                signed: false,
                            },
                            Some(16),
                        ),
                    ],
                    packed: true,
                    pack: None,
                    align: None,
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
                        Field::new("buf0", u64_ty.clone(), Some(0)),
                        Field::new("buf1", u64_ty.clone(), Some(8)),
                        Field::new("buf2", u64_ty, Some(16)),
                        Field::new("metadata", ptr_void(), Some(24)),
                        Field::new("witness_table", ptr_void(), Some(32)),
                    ],
                    packed: true,
                    pack: None,
                    align: None,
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
                    Field::new("isa", ptr_void(), Some(0)),
                    Field::new("flags", uint32.clone(), Some(8)),
                    Field::new("reserved", uint32, Some(12)),
                    Field::new("invoke", ptr_void(), Some(16)),
                    Field::new("descriptor", ptr_void(), Some(24)),
                ];
                for cap in &blk.captures {
                    fields.push(Field::new(
                        cap.name.clone(),
                        c_type_str_to_type_kind(&cap.c_type, bits),
                        Some(cap.offset),
                    ));
                }
                staged.definitions.insert(
                    struct_name.clone(),
                    TypeKind::Struct {
                        fields,
                        packed: true,
                        pack: None,
                        align: None,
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
                        noreturn: false,
                        format_arg_index: None,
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
                    fields.push(Field::new(
                        "metadata",
                        TypeKind::Pointer(Box::new(TypeKind::Void)),
                        Some(0),
                    ));
                }
                for f in &nt.fields {
                    if let Some(off) = f.offset {
                        if nt.kind == "Class" && off == 0 {
                            continue;
                        }
                        fields.push(Field::new(
                            f.name.clone(),
                            swift_type_name_to_type_kind(f.type_name.as_deref(), bits),
                            Some(off),
                        ));
                    }
                }
                if !fields.is_empty() {
                    staged.definitions.insert(
                        nt.name.clone(),
                        TypeKind::Struct {
                            fields,
                            packed: true,
                            pack: None,
                            align: None,
                        },
                    );
                }
            }
        }

        for (owner, raw_fields) in &img_analysis.metadata.swift_field_offsets {
            if !raw_fields.is_empty() && !staged.definitions.contains_key(owner) {
                let mut fields = vec![Field::new(
                    "metadata",
                    TypeKind::Pointer(Box::new(TypeKind::Void)),
                    Some(0),
                )];
                let mut sorted = raw_fields.clone();
                sorted.sort_by_key(|(_, off)| *off);
                for (fname, off) in sorted {
                    if off == 0 {
                        continue;
                    }
                    fields.push(Field::new(
                        fname,
                        TypeKind::Int {
                            bits,
                            signed: false,
                        },
                        Some(off),
                    ));
                }
                staged.definitions.insert(
                    owner.clone(),
                    TypeKind::Struct {
                        fields,
                        packed: true,
                        pack: None,
                        align: None,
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
            noreturn: false,
            format_arg_index: None,
        };
        let disp = addr.and_then(|a| analysis.display_name(a));
        let fn_name = addr.and_then(|a| analysis.function(a).map(|f| f.name.as_str()));
        register_sig(
            staged,
            &[Some(raw_name), Some(info.full_name.as_str()), disp, fn_name],
            &sig,
        );
    };
    for img_analysis in std::iter::once(analysis).chain(ws.images().map(|i| i.analysis.as_ref())) {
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
        let debug_info_bytes = img.analysis.layout.dwarf_section_len(".debug_info");
        if debug_info_bytes <= 64 * 1024 * 1024
            && let Some(debug) = img.analysis.embedded_debug()
        {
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
        let debug_info_bytes = target_img.analysis.layout.dwarf_section_len(".debug_info");
        let sig = (debug_info_bytes <= 64 * 1024 * 1024)
            .then(|| {
                target_img
                    .analysis
                    .embedded_debug()
                    .and_then(|d| d.prototypes.get(&xref.to_addr).cloned())
            })
            .flatten()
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
                    noreturn: false,
                    format_arg_index: None,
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
    cancel: Option<Arc<AtomicBool>>,
) -> Result<SsaDecompileResult, String> {
    compute_decompile_ssa_with_value_flow(
        analysis, types, address, type_pack, fold_arc, true, cancel,
    )
}

pub(crate) fn compute_decompile_ssa_with_value_flow(
    analysis: &Analysis,
    types: &TypeLibrary,
    address: u64,
    type_pack: Option<&str>,
    fold_arc: bool,
    include_value_flow: bool,
    cancel: Option<Arc<AtomicBool>>,
) -> Result<SsaDecompileResult, String> {
    compute_decompile_ssa_internal(
        analysis,
        types,
        address,
        type_pack,
        false,
        None,
        fold_arc,
        include_value_flow,
        cancel,
    )
}

#[allow(clippy::too_many_arguments)]
fn compute_decompile_ssa_internal(
    analysis: &Analysis,
    types: &TypeLibrary,
    address: u64,
    type_pack: Option<&str>,
    deobfuscate: bool,
    smt_solver: Option<&str>,
    fold_arc: bool,
    include_value_flow: bool,
    cancel: Option<Arc<AtomicBool>>,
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
    let opts = DecompileOptions {
        fold_arc,
        include_value_flow,
        emit_stage_lines: false,
        cancel,
        ..DecompileOptions::default()
    };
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
    cancel: Option<Arc<AtomicBool>>,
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
        DecompileOptions {
            fold_arc,
            cancel,
            ..DecompileOptions::default()
        },
    )
}

#[derive(Serialize)]
pub(crate) struct DecompileSummary<'a> {
    address: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    budget_reason: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    call_graph: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    code: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    deobf_report: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    epistemic: Option<Value>,
    function: std::borrow::Cow<'a, str>,
    function_origin: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_function: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lines: Option<DecompileLines<'a>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    matched_prototype: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    prototype_origin: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    memory_ssa: Option<Value>,
    origin: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    provenance: Option<Value>,
    signature: &'a str,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssa_eliminated: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    ssa_folded: Option<usize>,
    status: zeus_decompiler::DecompileStatus,
    #[serde(skip_serializing_if = "Option::is_none")]
    value_flow: Option<Value>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zir_instructions_after: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    zir_instructions_before: Option<usize>,
}

pub(super) struct DecompileLines<'a> {
    pub(super) lines: &'a [zeus_decompiler::Line],
    pub(super) analysis: &'a Analysis,
    pub(super) raw_bytes: &'a [u8],
    pub(super) line_to_addresses: &'a [Vec<u64>],
    pub(super) compact: bool,
}

#[derive(Serialize)]
struct DecompileLine {
    #[serde(skip_serializing_if = "Option::is_none")]
    address: Option<String>,
    addresses: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    bytes: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    file_offset: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    needs_review: Option<bool>,
    text: String,
}

const MAX_LINE_RAW_BYTES: usize = 32;

fn line_raw_bytes_hex(analysis: &Analysis, raw_bytes: &[u8], addrs: &[u64]) -> Option<String> {
    let mut collected = Vec::new();
    for &addr in addrs {
        if collected.len() >= MAX_LINE_RAW_BYTES {
            break;
        }
        let Some(index) = analysis.instruction_index(addr) else {
            continue;
        };
        if analysis.instruction_address_at(index) != Some(addr) {
            continue;
        }
        let Some(size) = analysis.instruction_size_at(index) else {
            continue;
        };
        let Some(file_offset) = analysis.layout.file_offset(addr) else {
            continue;
        };
        let end = file_offset.saturating_add(usize::from(size));
        if let Some(slice) = raw_bytes.get(file_offset..end) {
            let take = (MAX_LINE_RAW_BYTES - collected.len()).min(slice.len());
            collected.extend_from_slice(&slice[..take]);
        }
    }
    (!collected.is_empty()).then(|| evidence::hex_bytes(&collected))
}

impl Serialize for DecompileLines<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.lines.iter().enumerate().map(|(index, line)| {
            let mapped = self
                .line_to_addresses
                .get(index)
                .map(Vec::as_slice)
                .unwrap_or(&[]);
            let fallback = (line.address != 0).then_some(line.address);
            let mut addrs: Vec<u64> = if !mapped.is_empty() {
                mapped.to_vec()
            } else if let Some(addr) = fallback {
                vec![addr]
            } else {
                Vec::new()
            };
            addrs.sort_unstable();
            addrs.dedup();
            let primary_addr = fallback.or_else(|| addrs.first().copied());
            let bytes = line_raw_bytes_hex(self.analysis, self.raw_bytes, &addrs);
            let is_review = matches!(line.kind, zeus_decompiler::LineKind::Review);
            DecompileLine {
                address: (!self.compact || addrs.is_empty())
                    .then(|| primary_addr.map(|address| format!("0x{address:X}")))
                    .flatten(),
                addresses: addrs.into_iter().map(|a| format!("0x{a:X}")).collect(),
                bytes,
                file_offset: (!self.compact)
                    .then(|| {
                        primary_addr.and_then(|address| self.analysis.layout.file_offset(address))
                    })
                    .flatten(),
                line: (!self.compact).then_some(index + 1),
                needs_review: if self.compact {
                    is_review.then_some(true)
                } else {
                    Some(is_review)
                },
                text: format!("{:width$}{}", "", line.text, width = 4 * line.indent),
            }
        }))
    }
}

pub(crate) fn decompile_summary<'a>(
    analysis: &'a Analysis,
    raw_bytes: &'a [u8],
    address: u64,
    res: &'a SsaDecompileResult,
    has_user_note: bool,
) -> Result<DecompileSummary<'a>, String> {
    decompile_summary_with_mode(
        analysis,
        raw_bytes,
        address,
        res,
        has_user_note,
        ProvenanceMode::Compact,
    )
}

fn memory_ssa_summary(res: &SsaDecompileResult) -> Value {
    let blocks = &res.memory.blocks;
    json!({
        "entry_version": 0,
        "block_count": blocks.len(),
        "phi_count": blocks.iter().filter(|block| !block.phi_inputs.is_empty()).count(),
        "access_count": blocks.iter().map(|block| block.accesses.len()).sum::<usize>(),
    })
}

fn value_flow_summary(res: &SsaDecompileResult) -> Option<Value> {
    res.value_flow.as_ref().map(|flow| {
        let mut view = json!(flow);
        view["call_result_count"] = json!(flow.calls.len());
        view
    })
}

pub(crate) fn decompile_summary_with_mode<'a>(
    analysis: &'a Analysis,
    raw_bytes: &'a [u8],
    address: u64,
    res: &'a SsaDecompileResult,
    has_user_note: bool,
    mode: ProvenanceMode,
) -> Result<DecompileSummary<'a>, String> {
    let func = analysis
        .function(address)
        .ok_or_else(|| format!("No recognized function at 0x{address:X}."))?;
    let memory_ssa = (mode == ProvenanceMode::Full).then(|| memory_ssa_summary(res));
    let value_flow = (mode == ProvenanceMode::Full)
        .then(|| value_flow_summary(res))
        .flatten();
    let opaque_addresses: Vec<String> = res
        .provenance
        .instructions
        .iter()
        .filter(|insn| matches!(insn.fate, zeus_decompiler::provenance::Fate::Opaque))
        .take(32)
        .map(|insn| format!("0x{:X}", insn.address))
        .collect();
    let provenance = if mode == ProvenanceMode::Full {
        json!({
            "summary": &res.provenance.summary,
            "opaque_addresses": opaque_addresses,
            "origin": "inferred",
        })
    } else if opaque_addresses.is_empty() {
        json!({
            "summary": &res.provenance.summary,
            "origin": "inferred",
        })
    } else {
        json!({
            "summary": &res.provenance.summary,
            "opaque_addresses": opaque_addresses,
            "origin": "inferred",
        })
    };
    let summary = &res.provenance.summary;
    let total_insns = summary.total_instructions;
    let accounted_insns = total_insns.saturating_sub(summary.unaccounted);
    let decoded_coverage_pct = if total_insns == 0 {
        100.0
    } else {
        ((accounted_insns as f64 / total_insns as f64) * 1000.0).round() / 10.0
    };
    let lowered_coverage_pct = if total_insns == 0 {
        100.0
    } else {
        ((summary.lowered as f64 / total_insns as f64) * 1000.0).round() / 10.0
    };
    let is_capped = analysis.is_body_capped(func.start);
    let mut partial_reasons: Vec<String> = Vec::new();
    let mut push_reason = |tag: String| {
        if !tag.is_empty() && !partial_reasons.iter().any(|existing| existing == &tag) {
            partial_reasons.push(tag);
        }
    };
    if let Some(reason) = res.budget_reason.as_deref() {
        for part in reason.split(';').map(str::trim) {
            push_reason(part.to_owned());
        }
    }
    if summary.unaccounted > 0 {
        push_reason(format!("unaccounted_instructions:{}", summary.unaccounted));
    }
    if summary.opaque > 0 {
        push_reason(format!("opaque_instructions:{}", summary.opaque));
    }
    if res.pseudocode.review > 0 {
        push_reason(format!("needs_review_lines:{}", res.pseudocode.review));
    }
    if is_capped {
        push_reason("function_decode_budget_capped".into());
    }
    let effective_status = if res.status == zeus_decompiler::DecompileStatus::BudgetExceeded {
        zeus_decompiler::DecompileStatus::BudgetExceeded
    } else if res.status == zeus_decompiler::DecompileStatus::Partial
        || !partial_reasons.is_empty()
        || summary.opaque > 0
        || summary.unaccounted > 0
        || res.pseudocode.review > 0
        || is_capped
    {
        zeus_decompiler::DecompileStatus::Partial
    } else {
        zeus_decompiler::DecompileStatus::Complete
    };
    let mut unmodeled_ops: Vec<Value> = res
        .provenance
        .instructions
        .iter()
        .filter(|insn| {
            matches!(
                insn.fate,
                zeus_decompiler::provenance::Fate::Opaque
                    | zeus_decompiler::provenance::Fate::Unaccounted
            )
        })
        .take(16)
        .map(|insn| {
            let fate = match insn.fate {
                zeus_decompiler::provenance::Fate::Opaque => "opaque",
                zeus_decompiler::provenance::Fate::Unaccounted => "unaccounted",
                _ => "other",
            };
            json!({
                "address": format!("0x{:X}", insn.address),
                "mnemonic": insn.mnemonic,
                "fate": fate,
            })
        })
        .collect();
    for line in &res.pseudocode.lines {
        if unmodeled_ops.len() >= 16 {
            break;
        }
        if matches!(line.kind, zeus_decompiler::LineKind::Review) || line.text.contains("/* asm:") {
            let addr_hex = format!("0x{:X}", line.address);
            if !unmodeled_ops.iter().any(|entry| {
                entry.get("address").and_then(Value::as_str) == Some(addr_hex.as_str())
            }) {
                unmodeled_ops.push(json!({
                    "address": addr_hex,
                    "mnemonic": line.text.trim(),
                    "fate": "review",
                }));
            }
        }
    }
    let mut blind_spots: Vec<String> = Vec::new();
    if analysis.is_body_capped(func.start) {
        blind_spots.push("function_decode_budget_capped".into());
    }
    if summary.unaccounted > 0 {
        blind_spots.push(format!(
            "{}_unaccounted_instructions_not_verified_in_output",
            summary.unaccounted
        ));
    }
    if summary.opaque > 0 {
        blind_spots.push(format!(
            "{}_opaque_instructions_may_have_unmodeled_side_effects",
            summary.opaque
        ));
    }
    if res.pseudocode.review > 0 {
        blind_spots.push(format!(
            "{}_lines_flagged_for_manual_review",
            res.pseudocode.review
        ));
    }
    if let Some(n) = partial_reasons
        .iter()
        .find_map(|r| r.strip_prefix("unresolved_indirect_branches:"))
    {
        blind_spots.push(format!("{n}_unresolved_indirect_branches_not_in_cfg"));
    }
    if let Some(regs) = partial_reasons
        .iter()
        .find_map(|r| r.strip_prefix("unresolved_live_registers:"))
    {
        blind_spots.push(format!("unresolved_live_registers_{regs}_zero_initialized"));
    }
    if analysis.layout.elf_mips16
        && (effective_status != zeus_decompiler::DecompileStatus::Complete || summary.opaque > 0)
    {
        blind_spots.push("mips16e_ase_partial_lifting".into());
    }
    if analysis.layout.elf_micromips {
        blind_spots.push("micromips_ase_unsupported".into());
    }
    if effective_status != zeus_decompiler::DecompileStatus::Complete && blind_spots.is_empty() {
        blind_spots.push("incomplete_decompilation_status".into());
    }
    let epistemic = json!({
        "status": effective_status,
        "total_instructions": total_insns,
        "accounted_instructions": accounted_insns,
        "lowered_instructions": summary.lowered,
        "decoded_coverage_pct": decoded_coverage_pct,
        "lowered_coverage_pct": lowered_coverage_pct,
        "partial_reasons": partial_reasons,
        "unmodeled_ops": unmodeled_ops,
        "blind_spots": blind_spots,
    });
    let function_origin = evidence::origin_for_function(func, has_user_note);
    let prototype_origin = res.matched_prototype.as_ref().map(|proto| {
        if proto.digest.is_empty() {
            "inferred"
        } else {
            "warp"
        }
    });
    let joined_code = || {
        res.pseudocode
            .lines
            .iter()
            .map(|line| format!("{:width$}{}", "", line.text, width = 4 * line.indent))
            .collect::<Vec<_>>()
            .join("\n")
    };
    let (
        call_graph,
        code,
        epistemic,
        lines,
        memory_ssa,
        provenance,
        ssa_eliminated,
        ssa_folded,
        value_flow,
        zir_instructions_after,
        zir_instructions_before,
    ) = match mode {
        ProvenanceMode::Compact => (
            None,
            None,
            Some(epistemic),
            Some(DecompileLines {
                lines: &res.pseudocode.lines,
                analysis,
                raw_bytes,
                line_to_addresses: &res.provenance.line_to_addresses,
                compact: true,
            }),
            None,
            Some(provenance),
            None,
            None,
            None,
            None,
            None,
        ),
        ProvenanceMode::Full => (
            Some(json!(res.call_graph)),
            None,
            Some(epistemic),
            Some(DecompileLines {
                lines: &res.pseudocode.lines,
                analysis,
                raw_bytes,
                line_to_addresses: &res.provenance.line_to_addresses,
                compact: false,
            }),
            memory_ssa,
            Some(provenance),
            Some(res.ssa_eliminated),
            Some(res.ssa_folded),
            value_flow,
            Some(res.zir_instructions_after),
            Some(res.zir_instructions_before),
        ),
        ProvenanceMode::Summary => (
            None,
            Some(joined_code()),
            Some(epistemic),
            None,
            None,
            Some(provenance),
            None,
            None,
            None,
            None,
            None,
        ),
        ProvenanceMode::None => (
            None,
            Some(joined_code()),
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
            None,
        ),
    };
    let demangle_with_suffix = |s: &str| -> Option<String> {
        if let Some(base) = s.strip_suffix("@plt") {
            zeus_formats::demangle::demangle(base).map(|d| format!("{d}@plt"))
        } else {
            zeus_formats::demangle::demangle(s)
        }
    };
    let (function_disp, raw_function) = match analysis
        .display_name(func.start)
        .filter(|d| *d != func.name)
        .map(std::borrow::Cow::Borrowed)
        .or_else(|| demangle_with_suffix(&func.name).map(std::borrow::Cow::Owned))
    {
        Some(d) if d.as_ref() != func.name => (d, Some(func.name.as_str())),
        _ => (std::borrow::Cow::Borrowed(func.name.as_str()), None),
    };
    Ok(DecompileSummary {
        address: format!("0x{:X}", func.start),
        budget_reason: res.budget_reason.as_deref(),
        call_graph,
        code,
        deobf_report: res.deobf_report.as_ref().map(|r| json!(r)),
        epistemic,
        function: function_disp,
        function_origin,
        raw_function,
        lines,
        matched_prototype: res.matched_prototype.as_ref().map(|matched| json!(matched)),
        prototype_origin,
        memory_ssa,
        origin: "inferred",
        provenance,
        signature: &res.signature,
        ssa_eliminated,
        ssa_folded,
        status: effective_status,
        value_flow,
        zir_instructions_after,
        zir_instructions_before,
    })
}

pub(crate) fn render_decompile_ssa(
    analysis: &Analysis,
    raw_bytes: &[u8],
    address: u64,
    args: DecompileSsaArgs,
    res: &SsaDecompileResult,
    has_user_note: bool,
) -> ToolResult {
    let fold_arc = args.fold_arc.unwrap_or(true);
    let mut base_call_args = json!({ "location": args.location.clone() });
    if let Some(fold) = args.fold_arc {
        base_call_args["fold_arc"] = json!(fold);
    }
    if let Some(deobf) = args.deobfuscate {
        base_call_args["deobfuscate"] = json!(deobf);
    }
    if let Some(ref pack) = args.type_pack {
        base_call_args["type_pack"] = json!(pack);
    }
    let provenance_mode = args.provenance_mode.unwrap_or_default();
    if let Some(mode) = args.provenance_mode {
        base_call_args["provenance_mode"] = json!(mode.as_str());
    }
    let mut result = serde_json::to_value(decompile_summary_with_mode(
        analysis,
        raw_bytes,
        address,
        res,
        has_user_note,
        provenance_mode,
    )?)
    .map_err(|error| error.to_string())?;
    if let Some((_, _, parent)) = analysis.resolved_cold_fragment_parent(address)
        && analysis
            .function(address)
            .is_some_and(|f| f.start == parent)
        && let Some(map) = result.as_object_mut()
    {
        map.insert("cold_fragment_of".into(), json!(format!("0x{parent:X}")));
        map.insert("queried_address".into(), json!(format!("0x{address:X}")));
    }
    if let Some(path) = args.svd_path.as_deref() {
        let function = analysis.function(address).map(|function| function.start);
        let report = crate::ecu_tools::svd_references(analysis, path, function)?;
        if let Some(lines) = result.get_mut("lines").and_then(Value::as_array_mut) {
            for line in lines {
                let Some(address) = line
                    .get("address")
                    .and_then(Value::as_str)
                    .or_else(|| {
                        line.get("addresses")
                            .and_then(Value::as_array)
                            .and_then(|a| a.first())
                            .and_then(Value::as_str)
                    })
                    .and_then(|value| crate::evidence::address(value).ok())
                else {
                    continue;
                };
                let symbols: Vec<_> = report
                    .references
                    .iter()
                    .filter(|access| access.instruction == address)
                    .map(|access| access.symbol.as_str())
                    .collect();
                if !symbols.is_empty() {
                    line["mmio_symbols"] = json!(symbols);
                }
            }
        }
        result["mmio_references"] = json!(report.references);
    }
    if let Some(page) = args.line_page {
        let all_lines = result
            .get_mut("lines")
            .and_then(Value::as_array_mut)
            .map(std::mem::take)
            .unwrap_or_default();
        let mut paged = page.read(all_lines, |line| line)?;
        if paged.get("budget_too_small") == Some(&json!(true)) {
            result["status"] = json!("budget_too_small");
            result["budget_too_small"] = json!(true);
            result["retry_offset"] = paged["retry_offset"].clone();
            result["required_bytes"] = paged["required_bytes"].clone();
            result["lines"] = json!([]);
        } else {
            let items = paged
                .get_mut("items")
                .and_then(Value::as_array_mut)
                .map(std::mem::take)
                .unwrap_or_default();
            evidence::attach_next_call(
                &mut paged,
                "zeus_decompile_ssa",
                base_call_args.clone(),
                Some("line_page"),
                page.limit(),
            );
            result["lines"] = Value::Array(items);
            result["lines_page"] = paged;
        }
    }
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
        let mut mem_events = page.read(events, |(block, access)| match access {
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
        evidence::attach_next_call(
            &mut mem_events,
            "zeus_decompile_ssa",
            base_call_args.clone(),
            Some("memory_page"),
            page.limit(),
        );
        if result.get("memory_ssa").is_none() {
            result["memory_ssa"] = memory_ssa_summary(res);
        }
        result["memory_ssa"]["events"] = mem_events;
    }
    if let (Some(flow), Some(page)) = (&res.value_flow, args.range_page) {
        let mut call_results = page.read(flow.calls.iter(), |call| {
            json!({
                "location": evidence::location(analysis, call.address),
                "target": evidence::location(analysis, call.target),
                "arguments": call.arguments,
                "result": call.result,
            })
        })?;
        evidence::attach_next_call(
            &mut call_results,
            "zeus_decompile_ssa",
            base_call_args.clone(),
            Some("range_page"),
            page.limit(),
        );
        if result.get("value_flow").is_none()
            && let Some(view) = value_flow_summary(res)
        {
            result["value_flow"] = view;
        }
        result["value_flow"]["call_results"] = call_results;
    }
    if let Some(page) = args.virtual_page {
        let mut virtual_calls = page.read(res.virtual_calls.iter(), |call| {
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
        evidence::attach_next_call(
            &mut virtual_calls,
            "zeus_decompile_ssa",
            base_call_args.clone(),
            Some("virtual_page"),
            page.limit(),
        );
        result["virtual_calls"] = virtual_calls;
    }
    if let Some(page) = args.provenance_page {
        let mut insns = page.read(res.provenance.instructions.iter(), |insn| {
            json!({
                "location": evidence::location(analysis, insn.address),
                "mnemonic": insn.mnemonic,
                "fate": insn.fate,
                "lines": insn.lines,
                "detail": insn.detail,
                "origin": "direct_bytes",
            })
        })?;
        evidence::attach_next_call(
            &mut insns,
            "zeus_decompile_ssa",
            base_call_args.clone(),
            Some("provenance_page"),
            page.limit(),
        );
        result["provenance"]["instructions"] = insns;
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
            let mut stmts = page.read(hir.walk(), |(id, parent, alternate)| {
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
            evidence::attach_next_call(
                &mut stmts,
                "zeus_decompile_ssa",
                base_call_args.clone(),
                Some("hir_page"),
                page.limit(),
            );
            view["statements"] = stmts;
        }
        if let Some(page) = args.expression_page {
            let mut exprs = page.read(hir.expressions.iter().enumerate(), |(id, expr)| {
                json!({
                    "id": id,
                    "location": evidence::location(analysis, expr.address),
                    "type": expr.ty,
                    "expression": expr.kind,
                })
            })?;
            evidence::attach_next_call(
                &mut exprs,
                "zeus_decompile_ssa",
                base_call_args.clone(),
                Some("expression_page"),
                page.limit(),
            );
            view["expressions"] = exprs;
        }
        if let Some(page) = args.exception_page
            && let Some(sites) = &res.exception_sites
        {
            let mut exc_sites = page.read(sites.iter(), |site| {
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
            evidence::attach_next_call(
                &mut exc_sites,
                "zeus_decompile_ssa",
                base_call_args.clone(),
                Some("exception_page"),
                page.limit(),
            );
            view["exception_sites"] = exc_sites;
        }
        result["hir"] = view;
    }
    Ok(result)
}
