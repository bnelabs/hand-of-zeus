use super::prelude::*;
#[allow(unused_imports)]
use super::*;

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
    let is_ecu = ws.ecu_ipc_graph().is_some();
    if is_ecu && (args.load_dependencies || !args.modules.is_empty()) {
        return Err("ECU emulation uses the selected core from the assembled project.".into());
    }
    // Preserve Win64 multi-module SEH/loader behavior whenever Win64 loader flags are requested.
    if !is_ecu && (args.load_dependencies || !args.modules.is_empty() || ws.images().count() <= 1) {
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
    let res = if is_ecu {
        let (image_id, entry) = ws.resolve_location(&args.location)?;
        let image = ws
            .image(image_id)
            .ok_or("The selected ECU core is unavailable.")?;
        let space = ws.ecu_address_space(image_id)?;
        zeus_dynamic::emu::emulate_analysis_with_hooks(
            &image.analysis,
            entry,
            &regs,
            &mem,
            max_steps,
            false,
            |emu| emu.set_address_space(space),
            |_| (),
        )?
        .0
    } else {
        emulate_workspace_function(
            &ws.primary().analysis,
            &ws.extra_analyses(),
            ws.slot_bindings(),
            ws.stub_redirects(),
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
        "written_ranges_count": res.written_ranges.len(),
        "stack_written_ranges_count": res.stack_written_ranges.len(),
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

pub(crate) fn run_dsc_read_only(
    dsc: Option<&DscSession>,
    ws: &Workspace,
    args: DscArgs,
) -> Option<ToolResult> {
    let limit = args.limit.unwrap_or(100);
    match args.action.as_str() {
        "info" => {
            let Some(dsc) = dsc else {
                return Some(Err(
                    "No Apple dyld_shared_cache is opened in this session.".into()
                ));
            };
            Some(Ok(json!({
                "cache_path": dsc.cache_path,
                "magic": dsc.header.magic,
                "architecture": dsc.header.architecture,
                "shared_region_start": format!("0x{:X}", dsc.header.shared_region_start),
                "shared_region_size": dsc.header.shared_region_size,
                "subcaches_count": dsc.subcache_entries.len(),
                "images_count": dsc.images.len(),
                "relative_selector_base": dsc.objc_relative_selector_base().map(|v| format!("0x{v:X}")),
                "mounted_images_count": ws.images().count(),
            })))
        }
        "list" => {
            let Some(dsc) = dsc else {
                return Some(Err(
                    "No Apple dyld_shared_cache is opened in this session.".into()
                ));
            };
            let filter = args.query.as_deref().unwrap_or("");
            let matches = dsc.list_images(filter);
            let total = matches.len();
            let items: Vec<Value> = matches
                .into_iter()
                .take(limit.min(2000))
                .map(|img| {
                    json!({
                        "basename": img.basename,
                        "path": img.path,
                        "address": format!("0x{:X}", img.address),
                    })
                })
                .collect();
            Some(Ok(json!({
                "total": total,
                "returned": items.len(),
                "images": items,
            })))
        }
        "index_stats" | "query_symbol" | "query_selector" | "query_protocol" => {
            let path = args
                .path
                .as_deref()
                .map(PathBuf::from)
                .or_else(|| ws.dsc_index_path.clone());
            let Some(path) = path else {
                return Some(Err(
                    "No DSC cross-image index is open in this session.".into()
                ));
            };
            let idx = match zeus_core::db::DscCrossIndex::open(&path) {
                Ok(Some(idx)) => idx,
                Ok(None) => {
                    return Some(Err(format!(
                        "No DSC cross-image index found in {}",
                        path.display()
                    )));
                }
                Err(e) => return Some(Err(e)),
            };
            let res = match args.action.as_str() {
                "index_stats" => {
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
                "query_symbol" => match args.query.as_deref() {
                    Some(query) => idx.query_symbol(query, limit).map(|r| json!(r)),
                    None => Err("Supply query (symbol name) for zeus_dsc query_symbol.".into()),
                },
                "query_selector" => match args.query.as_deref() {
                    Some(sel) => idx.query_selector(sel, limit).map(|r| json!(r)),
                    None => {
                        Err("Supply query (ObjC selector name) for zeus_dsc query_selector.".into())
                    }
                },
                "query_protocol" => {
                    let proto = args.query.as_deref().unwrap_or("");
                    idx.query_protocol(proto, limit).map(|r| json!(r))
                }
                _ => unreachable!(),
            };
            Some(res)
        }
        _ => None,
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

pub(super) fn populate_managed_types(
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
                    .map(|i| i.analysis.as_ref())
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
