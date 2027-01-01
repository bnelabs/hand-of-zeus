use super::prelude::*;
#[allow(unused_imports)]
use super::*;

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
    pub max_depth: Option<usize>,
    #[serde(default)]
    pub target_address: Option<String>,
    #[serde(default)]
    pub expected_return: Option<Value>,
    #[serde(default)]
    pub max_candidates: Option<usize>,
    #[serde(default)]
    pub max_callsites: Option<usize>,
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

            let timeout_ms = args.timeout_ms.unwrap_or(5_000).clamp(10, 60_000);
            let deobf_deadline =
                std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let cfg = DeobfConfig {
                enable_mba: args.enable_mba.unwrap_or(true),
                enable_opaque: args.enable_bcf.unwrap_or(true),
                enable_unflatten: args.enable_cff.unwrap_or(true)
                    && args.max_blocks.is_none_or(|cap| cap >= 2),
                enable_indirect: args.enable_indirect.unwrap_or(true),
                mba: MbaConfig {
                    solver: solver.clone(),
                    deadline: Some(deobf_deadline),
                    ..MbaConfig::default()
                },
                solver,
                deadline: Some(deobf_deadline),
                ..DeobfConfig::default()
            };

            let res =
                decompile_ssa_with_deobf(analysis, func.start, Some(types), None, Some(&cfg))?;
            let lines = serde_json::to_value(DecompileLines {
                lines: &res.pseudocode.lines,
                analysis,
                raw_bytes: &analysis.bytes,
                line_to_addresses: &res.provenance.line_to_addresses,
                compact: false,
            })
            .map_err(|e| e.to_string())?;

            let mut recovered_strings: Vec<Value> = Vec::new();
            let mut runtime_crypto_tables: Vec<Value> = Vec::new();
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
                    for tbl in emu_res.runtime_crypto_tables {
                        runtime_crypto_tables.push(json!({
                            "kind": tbl.kind,
                            "address": format!("0x{:X}", tbl.address),
                            "size": tbl.size,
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
            let mut has_mismatch = false;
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
                        has_mismatch = true;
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

            let budget_exceeded = res.status == zeus_decompiler::DecompileStatus::BudgetExceeded
                || res.deobf_report.is_none();
            let (all_equivalent, equivalence_status) = if budget_exceeded {
                (false, "budget_exceeded")
            } else if unlifted_steps > 0 {
                (false, "unlifted_steps")
            } else if equivalence_checks.is_empty() {
                (false, "unchecked")
            } else if has_mismatch {
                (false, "mismatch")
            } else {
                (true, "verified")
            };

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
                "runtime_crypto_tables": runtime_crypto_tables,
                "indirect_targets": indirect_targets,
                "equivalence_checks": equivalence_checks,
                "all_equivalent": all_equivalent,
                "equivalence_status": equivalence_status,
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
            let timeout_ms = args.timeout_ms.unwrap_or(5_000).clamp(10, 60_000);
            let deobf_deadline =
                std::time::Instant::now() + std::time::Duration::from_millis(timeout_ms);
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let cfg = DeobfConfig {
                enable_mba: args.enable_mba.unwrap_or(true),
                enable_opaque: args.enable_bcf.unwrap_or(true),
                enable_unflatten: args.enable_cff.unwrap_or(true)
                    && args.max_blocks.is_none_or(|cap| cap >= 2),
                enable_indirect: args.enable_indirect.unwrap_or(true),
                mba: MbaConfig {
                    solver: solver.clone(),
                    deadline: Some(deobf_deadline),
                    ..MbaConfig::default()
                },
                solver,
                deadline: Some(deobf_deadline),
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
                analysis,
                raw_bytes: &analysis.bytes,
                line_to_addresses: &decomp.provenance.line_to_addresses,
                compact: false,
            })
            .map_err(|e| e.to_string())?;
            let equiv_unlifted: u64 = devirt_res
                .equivalence_checks
                .iter()
                .map(|c| c.unlifted_steps)
                .sum();
            let total_unlifted = total_trace_unlifted.max(equiv_unlifted);

            let training_checks: Vec<_> = devirt_res
                .equivalence_checks
                .iter()
                .filter(|c| !c.is_held_out)
                .collect();
            let held_out_checks: Vec<_> = devirt_res
                .equivalence_checks
                .iter()
                .filter(|c| c.is_held_out)
                .collect();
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
                "training_checks": training_checks,
                "held_out_checks": held_out_checks,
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
                analysis,
                raw_bytes: &analysis.bytes,
                line_to_addresses: &decomp.provenance.line_to_addresses,
                compact: false,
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
                max_steps: args.max_steps.unwrap_or(100_000_000).clamp(1, 200_000_000),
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
                let oep = unpack_res.oep.ok_or_else(|| {
                    let detail = unpack_res
                        .status_detail
                        .as_deref()
                        .unwrap_or("no verified OEP transition was reached");
                    format!("Cannot rebuild unpacked binary: unpack status is partial ({detail}).")
                })?;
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
                    oep,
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
                        let rebased_oep = img.analysis.layout.entry.unwrap_or(oep);
                        mounted_oep = Some(format!("0x{rebased_oep:X}"));
                        if img.analysis.function(rebased_oep).is_none() {
                            let _ = img.analysis.define_code(
                                rebased_oep,
                                512,
                                Some(format!("oep_0x{oep:x}")),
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
                "status": unpack_res.status,
                "status_detail": unpack_res.status_detail,
                "start_address": resolved_addr.or(analysis.layout.entry).map(|a| format!("0x{a:X}")),
                "oep": unpack_res.oep.map(|a| format!("0x{a:X}")),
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
                "filtered_noise_count": unpack_res.filtered_noise_count,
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
            if let Some(oep) = unpack_res.oep {
                ws.m14_deobf_overlays.insert(oep, response.clone());
            }
            Ok(response)
        }
        "decrypt_strings" => {
            let analysis = &document.analysis;
            let cfg = zeus_dynamic::DecryptStringsConfig {
                max_candidates: args.max_candidates.unwrap_or(8).clamp(1, 32),
                max_callsites: args.max_callsites.unwrap_or(32).clamp(1, 128),
                max_steps: args.max_steps.unwrap_or(50_000).clamp(256, 200_000),
            };
            let res = zeus_dynamic::decrypt_strings_auto(analysis, &cfg);
            let strings_json: Vec<Value> = res
                .recovered_strings
                .into_iter()
                .map(|s| {
                    json!({
                        "text": s.text,
                        "call_site": s.call_site.map(|a| format!("0x{a:X}")),
                        "decryptor": format!("0x{:X}", s.decryptor),
                        "buffer_va": format!("0x{:X}", s.buffer_va),
                        "method": s.method,
                        "steps": s.steps,
                        "truncated": s.truncated,
                    })
                })
                .collect();
            let tables_json: Vec<Value> = res
                .runtime_crypto_tables
                .into_iter()
                .map(|t| {
                    json!({
                        "kind": t.kind,
                        "address": format!("0x{:X}", t.address),
                        "size": t.size,
                    })
                })
                .collect();
            Ok(json!({
                "action": "decrypt_strings",
                "candidates_scanned": res.candidates_scanned,
                "candidates_tried": res.candidates_tried,
                "callsites_emulated": res.callsites_emulated,
                "recovered_strings": strings_json,
                "runtime_crypto_tables": tables_json,
            }))
        }
        "solve" => {
            let solver = build_solver_config(args.smt_solver.as_deref(), args.max_steps);
            let res = if let Some(expr_text) = args.expr.as_deref() {
                let width = args.width_bits.unwrap_or(64).clamp(1, 64);
                zeus_dynamic::solve_predicate_expr(expr_text, &args.assumptions, width, &solver)?
            } else {
                let addr = resolved_addr.ok_or(
                    "Supply `expr` or `location` (with `target_address` or `expected_return`) for zeus_deobf action='solve'.",
                )?;
                let analysis = analysis_for_addr(ws, document, addr);
                let target_address = args
                    .target_address
                    .as_deref()
                    .map(evidence::address)
                    .transpose()?;
                let expected_return = args
                    .expected_return
                    .as_ref()
                    .map(parse_u64_val)
                    .transpose()?;
                let cfg = zeus_dynamic::SymSolveConfig {
                    max_paths: args.max_paths.unwrap_or(64).clamp(1, 256),
                    max_depth: args.max_depth.unwrap_or(32).clamp(1, 128),
                    max_steps: args.max_steps.unwrap_or(50_000).clamp(256, 200_000),
                    solver,
                };
                zeus_dynamic::solve_function_target(
                    analysis,
                    addr,
                    target_address,
                    expected_return,
                    &cfg,
                )?
            };
            Ok(json!({
                "action": "solve",
                "mode": res.mode,
                "status": res.status,
                "engine": res.engine,
                "verified": res.verified,
                "model": res.model,
                "paths_explored": res.paths_explored,
                "observed_return": res.observed_return,
                "unlifted_steps": res.unlifted_steps,
                "detail": res.detail,
            }))
        }
        other => Err(format!(
            "Unknown zeus_deobf action '{other}'. Use 'mba_simplify', 'prove', 'deobfuscate', 'trace_record', 'trace_import', 'trace_list', 'devirt', 'lift_exceptions', 'unpack', 'decrypt_strings', or 'solve'."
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
