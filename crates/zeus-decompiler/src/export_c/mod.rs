#![forbid(unsafe_code)]
//! Whole-binary compilable C11 project exporter (`zeus export-c` / `zeus_export_c`).

mod bare_metal;
mod emit;
mod globals;
mod project;
pub mod runtime_helpers;
mod wasm_simd;

use emit::*;
use globals::*;
use project::*;

pub use bare_metal::{
    initial_registers as bare_metal_initial_registers, register_name as bare_metal_register,
    supports as supports_bare_metal_export,
};

use crate::LineKind;
use crate::hir::c_backend::{CEmitMode, render_hir_plain};
use crate::hir::cleanup_control_flow_bounded;
use crate::hir::{
    Event, EventKind, ExprId, ExpressionKind, HirExpression, HirFunction,
    Instruction as HirInstruction, Jump, Predicate, Region, StatementKind,
};
use crate::native_abi::{VarargKind, format_arg_index_for_import};
use crate::ssa_decompile::{
    PreparedSsaFunction, prepare_ssa_function, prepare_ssa_function_with_summaries,
};
use crate::switches::Switch;
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet};
use std::fmt::Write as _;
use std::io::{BufWriter, Read as _, Seek as _, SeekFrom, Write as IoWrite};
use std::path::Path;
use std::sync::Mutex;
use std::sync::atomic::{AtomicUsize, Ordering};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::{Architecture, Endian, Section, WasmModuleInfo, WasmValType};
use zeus_formats::metadata::{MachoFixupTarget, macho_chained_fixup_entries};
use zeus_ir::{DomTree, Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn};
use zeus_types::{TypeFact, TypeKind, TypeLibrary};

const MAX_ARENA_GAP: u64 = 4 * 1024 * 1024;
const MAX_ARENA_SPAN: u64 = 64 * 1024 * 1024;

#[derive(Clone, Debug, Default)]
pub struct FastRehostExportOptions {
    pub iterations: usize,
    pub max_steps_per_iter: u64,
    pub seed: u64,
    pub protocol_id: u8,
    pub irq_vectors: Vec<u64>,
    pub irq_vector_nums: Vec<u32>,
    pub systick_va: Option<u64>,
    pub irq_period_steps: u32,
    pub ram_ranges: Vec<(u64, u64)>,
    pub flash_ranges: Vec<(u64, u64)>,
    pub mmio_ranges: Vec<(u64, u64)>,
    pub stack_min: u64,
    pub stack_max: u64,
    pub initial_sp: u64,
    pub seed_inputs: Vec<Vec<u8>>,
    pub whole_firmware: bool,
    pub arg_buf_va: Option<u64>,
    pub ptr_reg: Option<String>,
    pub len_reg: Option<String>,
    /// Wall-clock budget for the generated fuzz engine in seconds; 0 means
    /// no cap (a pathological input must not stall the session - issue #33).
    pub max_seconds: u64,
}

#[derive(Clone, Debug, Default)]
pub struct ExportCOptions {
    pub verify_compile: bool,
    pub binary_name: Option<String>,
    pub function_filter: Option<Vec<u64>>,
    /// Expand a `function_filter` to the transitive callee closure. When
    /// false (the CLI default) only the requested roots are exported -
    /// unexported callees become zero-return import stubs (issues #4/#19).
    pub expand_callees: bool,
    pub differential_vectors: Vec<DifferentialVector>,
    pub mmio_symbols: BTreeMap<u64, BTreeSet<String>>,
    pub mmio_models: Option<zeus_core::mmio::MmioModelSet>,
    pub subsystem_mode: bool,
    pub max_closure_functions: Option<usize>,
    pub native_fuzz_iters: Option<usize>,
    pub reproducer_inputs: Vec<(String, Vec<u8>)>,
    pub fast_compile: bool,
    pub fast_rehost: Option<FastRehostExportOptions>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExportMemory {
    pub address: u64,
    pub bytes: Vec<u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DifferentialVector {
    pub function_va: u64,
    #[serde(default)]
    pub initial_registers: BTreeMap<String, u64>,
    #[serde(default)]
    pub initial_memory: Vec<ExportMemory>,
    #[serde(default)]
    pub expected_return: Option<u64>,
    #[serde(default)]
    pub expected_registers: BTreeMap<String, u64>,
    #[serde(default)]
    pub expected_memory: Vec<ExportMemory>,
    #[serde(default)]
    pub mmio: zeus_core::mmio::MmioScript,
    #[serde(default)]
    pub expected_mmio_writes: Vec<zeus_core::mmio::MmioWrite>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportedFunctionInfo {
    pub address: u64,
    pub hex_address: String,
    pub original_name: String,
    pub c_name: String,
    pub gp_arity: usize,
    pub fp_arity: usize,
    pub status: String,
    pub runtime_helpers_used: Vec<String>,
    pub unsupported_constructs: Vec<String>,
    pub instruction_count: usize,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ExportCReport {
    pub output_dir: String,
    pub architecture: String,
    pub format: String,
    pub endian: String,
    pub files: Vec<String>,
    pub functions: Vec<ExportedFunctionInfo>,
    pub idiomatic_clean_count: usize,
    pub runtime_assisted_count: usize,
    pub strings_recovered: usize,
    pub globals_bytes: usize,
    pub relocations_applied: usize,
    pub unresolved_imports: Vec<String>,
    /// Requested `--function` roots, recorded so the manifest explains why
    /// the exported set (and harness entry) is what it is (issue #19).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub requested_functions: Vec<u64>,
    pub entry_function: Option<String>,
    pub compile_checked: bool,
    pub compile_ok: Option<bool>,
    pub compile_stderr: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_vectors_total: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_vectors_passed: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub differential_ok: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub harness_output: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub native_execs_per_sec: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub subsystem_closure_count: Option<usize>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mmio_models_embedded: Option<usize>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub register_slots: BTreeMap<String, usize>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd)]
pub(super) struct LocalKey {
    pub(super) space: Space,
    pub(super) offset: u64,
    pub(super) version: u32,
    pub(super) is_vec128: bool,
}

#[derive(Clone, Debug)]
pub(super) struct ExportedFuncMeta {
    pub(super) address: u64,
    pub(super) original_name: String,
    pub(super) c_name: String,
    pub(super) gp_arity: usize,
    pub(super) fp_arity: usize,
    pub(super) has_sret_x8: bool,
    pub(super) returns_void: bool,
}

#[cfg(test)]
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct ArityCallEdge {
    pub(super) caller: u64,
    pub(super) callee: u64,
    pub(super) caller_req_gp: u8,
    pub(super) caller_req_fp: u8,
    pub(super) seen_gp: u8,
    pub(super) seen_fp: u8,
}

/// Export a self-contained, buildable C11 project from `analysis` into `out_dir`.
pub fn export_compilable_c_project(
    analysis: &Analysis,
    types: Option<&TypeLibrary>,
    out_dir: &Path,
    options: &ExportCOptions,
) -> Result<ExportCReport, String> {
    if options.function_filter.as_ref().is_some_and(Vec::is_empty) {
        return Err("Select at least one function for export.".into());
    }
    let use_bare_metal = bare_metal::supports(analysis.layout.architecture)
        || (analysis.layout.architecture == Architecture::Arm64
            && (options.subsystem_mode
                || options.mmio_models.is_some()
                || !options.differential_vectors.is_empty()));
    if use_bare_metal {
        return bare_metal::export(analysis, types, out_dir, options);
    }
    if !options.differential_vectors.is_empty() {
        return Err(
            "Differential export requires a supported 32-bit automotive architecture.".into(),
        );
    }
    std::fs::create_dir_all(out_dir).map_err(|e| {
        format!(
            "Failed to create output directory {}: {e}",
            out_dir.display()
        )
    })?;

    let is_wasm =
        analysis.layout.architecture == Architecture::Wasm && analysis.layout.wasm.is_some();
    let ptr_bytes = u64::from(analysis.layout.architecture.bits() / 8).max(4);
    let little_endian = analysis.layout.endian == Endian::Little;

    struct EmittedFn {
        body: String,
        used_imports: BTreeSet<String>,
        unresolved_imports: BTreeSet<String>,
        helpers_used: BTreeSet<String>,
        unsupported: BTreeSet<String>,
        instruction_count: usize,
    }

    let mut whole_summaries: Option<
        std::collections::HashMap<u64, zeus_core::db::StoredInterprocSummary>,
    > = None;
    let mut prepared_list: Vec<PreparedSsaFunction> = Vec::new();
    let mut func_metas: BTreeMap<u64, ExportedFuncMeta> = BTreeMap::new();
    let mut streaming_workers = 1usize;

    let mut func_sizes: BTreeMap<u64, u64> = BTreeMap::new();

    // 1. Collect & prepare user functions + canonical metadata.
    // With --function, keep single-pass in-memory preparation on the requested closure.
    // On whole-binary exports (>256 functions), use single-pass bounded-window streaming:
    // compute_whole_binary_summaries_with_arities extracts SCC summaries + GP/FP arities
    // once from compact/demand ZIR, then workers prepare & emit in a bounded sliding window
    // flushed directly to funcs.c in deterministic VA order.
    let use_streaming = if let Some(roots) = &options.function_filter {
        let by_addr: BTreeMap<u64, &str> = analysis
            .functions
            .iter()
            .filter(|f| !is_stub_or_import_func(analysis, f.start, &f.name))
            .map(|f| (f.start, f.name.as_str()))
            .collect();
        let mut selected: BTreeMap<u64, PreparedSsaFunction> = BTreeMap::new();
        let mut pending: Vec<(u64, usize)> = roots.iter().map(|&r| (r, 0usize)).collect();
        while let Some((address, depth)) = pending.pop() {
            if selected.contains_key(&address) {
                continue;
            }
            if !by_addr.contains_key(&address) {
                continue; // import/stub callee: left as an import stub
            }
            let Ok(prep) = prepare_ssa_function(analysis, address, types) else {
                continue;
            };
            if options.expand_callees {
                pending.extend(
                    direct_callees(&prep.zir)
                        .filter(|va| by_addr.contains_key(va))
                        .map(|va| (va, depth + 1)),
                );
            } else if depth == 0 {
                pending.extend(
                    direct_tail_callees(&prep.zir)
                        .filter(|va| by_addr.contains_key(va))
                        .take(8)
                        .map(|va| (va, depth + 1)),
                );
            }
            selected.insert(address, prep);
        }
        for root in roots {
            if !selected.contains_key(root) {
                return Err(format!("No exportable function at 0x{root:X}."));
            }
        }
        let mut ordered = Vec::with_capacity(selected.len());
        for root in roots {
            if let Some(prep) = selected.remove(root) {
                ordered.push(prep);
            }
        }
        ordered.extend(selected.into_values());
        prepared_list = ordered;
        for prep in &prepared_list {
            let (gp_arity, fp_arity) = initial_function_arity(analysis, prep, is_wasm);
            func_metas.insert(
                prep.address,
                ExportedFuncMeta {
                    address: prep.address,
                    original_name: prep.name.clone(),
                    c_name: format!("hoz_fn_{:X}", prep.address),
                    gp_arity,
                    fp_arity,
                    has_sret_x8: prep.has_sret_x8 && !is_wasm,
                    returns_void: prep.returns_void
                        && !is_wasm
                        && !matches!(prep.name.as_str(), "main" | "_start" | "entry"),
                },
            );
        }
        reconcile_interprocedural_arities(&prepared_list, &mut func_metas, is_wasm);
        false
    } else {
        let workers = zeus_core::HostComputeProfile::detect()
            .default_workers
            .clamp(1, 10);
        streaming_workers = workers;

        let mut seen_addrs = BTreeSet::new();
        let mut work: Vec<(u64, u64)> = Vec::new();
        for f in &analysis.functions {
            if !seen_addrs.insert(f.start) {
                continue;
            }
            if is_stub_or_import_func(analysis, f.start, &f.name) {
                continue;
            }
            let sz = f.end.saturating_sub(f.start);
            func_sizes.insert(f.start, sz);
            work.push((f.start, sz));
        }

        if work.len() > 256 && !is_wasm {
            let (summaries, arities) =
                if let Some(existing) = analysis.interproc_summaries.as_deref() {
                    let mut arity_map = std::collections::HashMap::with_capacity(work.len());
                    for &(addr, _) in &work {
                        if let Some(sum) = existing.get(&addr) {
                            arity_map.insert(
                                addr,
                                crate::interproc::ExportAritySummary {
                                    gp_arity: usize::from(sum.arity.unwrap_or(0)),
                                    fp_arity: 0,
                                    has_sret_x8: sum.sret_x8,
                                    exportable: true,
                                },
                            );
                        }
                    }
                    (None, arity_map)
                } else {
                    let (sums, arity_map) =
                        crate::interproc::compute_whole_binary_summaries_with_arities(
                            analysis, workers,
                        );
                    (Some(sums), arity_map)
                };
            whole_summaries = summaries;
            for f in &analysis.functions {
                if is_stub_or_import_func(analysis, f.start, &f.name)
                    || func_metas.contains_key(&f.start)
                {
                    continue;
                }
                let Some(arity) = arities.get(&f.start).filter(|a| a.exportable) else {
                    continue;
                };
                func_metas.insert(
                    f.start,
                    ExportedFuncMeta {
                        address: f.start,
                        original_name: f.name.clone(),
                        c_name: format!("hoz_fn_{:X}", f.start),
                        gp_arity: arity.gp_arity,
                        fp_arity: arity.fp_arity,
                        has_sret_x8: arity.has_sret_x8,
                        returns_void: false,
                    },
                );
            }
            drop(work);
            true
        } else {
            if analysis.interproc_summaries.is_none() {
                whole_summaries = Some(crate::interproc::compute_whole_binary_summaries(
                    analysis, workers,
                ));
            }
            let summary_ref = whole_summaries
                .as_ref()
                .or(analysis.interproc_summaries.as_deref());
            // LPT schedule: start largest functions first to avoid tail latency.
            work.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));
            let prep_workers = workers.min(work.len().max(1));
            let next_idx = AtomicUsize::new(0);
            let results: Mutex<Vec<PreparedSsaFunction>> = Mutex::new(Vec::new());
            if prep_workers <= 1 || work.len() <= 4 {
                for (addr, _) in &work {
                    if let Ok(prep) =
                        prepare_ssa_function_with_summaries(analysis, *addr, types, summary_ref)
                        && let Ok(mut guard) = results.lock()
                    {
                        guard.push(prep);
                    }
                }
            } else {
                std::thread::scope(|scope| {
                    for _ in 0..prep_workers {
                        scope.spawn(|| {
                            let mut local = Vec::new();
                            loop {
                                let idx = next_idx.fetch_add(1, Ordering::Relaxed);
                                let Some(&(addr, _)) = work.get(idx) else {
                                    break;
                                };
                                if let Ok(prep) = prepare_ssa_function_with_summaries(
                                    analysis,
                                    addr,
                                    types,
                                    summary_ref,
                                ) {
                                    local.push(prep);
                                }
                            }
                            if !local.is_empty()
                                && let Ok(mut guard) = results.lock()
                            {
                                guard.extend(local);
                            }
                        });
                    }
                });
            }
            let mut res = results.into_inner().unwrap_or_default();
            res.sort_by_key(|p| p.address);
            prepared_list = res;
            for prep in &prepared_list {
                let (gp_arity, fp_arity) = initial_function_arity(analysis, prep, is_wasm);
                func_metas.insert(
                    prep.address,
                    ExportedFuncMeta {
                        address: prep.address,
                        original_name: prep.name.clone(),
                        c_name: format!("hoz_fn_{:X}", prep.address),
                        gp_arity,
                        fp_arity,
                        has_sret_x8: prep.has_sret_x8 && !is_wasm,
                        returns_void: prep.returns_void
                            && !is_wasm
                            && !matches!(prep.name.as_str(), "main" | "_start" | "entry"),
                    },
                );
            }
            reconcile_interprocedural_arities(&prepared_list, &mut func_metas, is_wasm);
            false
        }
    };

    // 2. Build data arenas & relocations (or Wasm memory/globals/tables)
    let arenas = if is_wasm {
        Vec::new()
    } else {
        build_data_arenas(analysis)
    };
    let globals_bytes: usize = if is_wasm {
        analysis.layout.wasm.as_deref().map_or(0, |w| {
            w.memories
                .iter()
                .map(|m| m.min_pages.max(1) as usize * 65536)
                .sum()
        })
    } else {
        arenas.iter().map(|a| a.span_bytes).sum()
    };

    let mut used_imports: BTreeSet<String> = BTreeSet::new();
    let mut used_got_data: BTreeSet<String> = BTreeSet::new();
    let mut unresolved_imports: BTreeSet<String> = BTreeSet::new();

    let relocs = if is_wasm {
        BTreeMap::new()
    } else {
        collect_relocations(
            analysis,
            &arenas,
            &func_metas,
            &mut used_imports,
            &mut used_got_data,
            &mut unresolved_imports,
        )
    };

    if !use_streaming && !is_wasm {
        let mut keep_non_void: BTreeSet<u64> = BTreeSet::new();
        for target in relocs.values() {
            if let RelocTarget::Func(va) = *target {
                keep_non_void.insert(va);
            }
        }
        for prep in &prepared_list {
            let mut used_vals: BTreeSet<(Space, u64, u32)> = BTreeSet::new();
            for block in &prep.zir.blocks {
                for insn in &block.insns {
                    for inp in &insn.inputs {
                        if matches!(inp.space, Space::Register | Space::Temp) {
                            used_vals.insert((inp.space, inp.offset, inp.version));
                        }
                    }
                }
            }
            let caller_void = func_metas
                .get(&prep.address)
                .is_some_and(|m| m.returns_void);
            for block in &prep.zir.blocks {
                for insn in &block.insns {
                    if insn.op == Op::Call
                        && let Some(t) = insn
                            .inputs
                            .first()
                            .filter(|v| v.space == Space::Constant)
                            .map(|v| v.offset)
                        && insn
                            .output
                            .as_ref()
                            .is_some_and(|o| used_vals.contains(&(o.space, o.offset, o.version)))
                    {
                        keep_non_void.insert(t);
                    } else if insn.op == Op::Branch
                        && !caller_void
                        && let Some(t) = insn
                            .inputs
                            .first()
                            .filter(|v| v.space == Space::Constant)
                            .map(|v| v.offset)
                        && func_metas.contains_key(&t)
                        && !block.insns.iter().any(|other| other.address == t)
                    {
                        keep_non_void.insert(t);
                    }
                }
            }
        }
        for va in keep_non_void {
            if let Some(meta) = func_metas.get_mut(&va) {
                meta.returns_void = false;
            }
        }
    }

    // 3. Stream funcs.c directly to disk so large C projects stay memory-bounded.
    let mut func_infos = Vec::with_capacity(func_metas.len());
    let mut all_helpers_used: BTreeSet<String> = BTreeSet::new();
    let funcs_file = std::fs::File::create(out_dir.join("funcs.c"))
        .map_err(|e| format!("Failed to create funcs.c: {e}"))?;
    let mut funcs_writer = BufWriter::with_capacity(256 * 1024, funcs_file);
    writeln!(
        funcs_writer,
        "/* Auto-generated by Hand of Zeus (HoZ) C11 Recompilation Engine */"
    )
    .and_then(|()| writeln!(funcs_writer, "#include \"hoz_runtime.h\""))
    .and_then(|()| writeln!(funcs_writer, "#include \"hoz_globals.h\""))
    .and_then(|()| writeln!(funcs_writer, "#include \"hoz_imports.h\"\n"))
    .map_err(|e| format!("Failed writing funcs.c header: {e}"))?;

    if use_streaming {
        let ordered_addrs: Vec<u64> = func_metas.keys().copied().collect();
        for &addr in &ordered_addrs {
            let meta = &func_metas[&addr];
            writeln!(
                funcs_writer,
                "{}; /* {} @ 0x{:X} */",
                format_c_prototype(meta),
                sanitize_comment(&meta.original_name),
                meta.address
            )
            .map_err(|e| format!("Failed writing funcs.c prototypes: {e}"))?;
        }
        funcs_writer
            .write_all(b"\n")
            .map_err(|e| format!("Failed writing funcs.c prototypes: {e}"))?;

        let workers = streaming_workers.min(ordered_addrs.len().max(1));
        if workers <= 1 || ordered_addrs.len() <= 4 {
            let summary_ref = whole_summaries
                .as_ref()
                .or(analysis.interproc_summaries.as_deref());
            for &addr in &ordered_addrs {
                let meta = &func_metas[&addr];
                let emitted = if let Ok(prep) =
                    prepare_ssa_function_with_summaries(analysis, addr, types, summary_ref)
                {
                    let mut local_used_imports = BTreeSet::new();
                    let mut local_unresolved_imports = BTreeSet::new();
                    let mut helpers_used = BTreeSet::new();
                    let mut unsupported = BTreeSet::new();
                    let instruction_count = prep.zir.instruction_count();
                    let body = emit_function_c(
                        analysis,
                        &prep,
                        meta,
                        &func_metas,
                        &arenas,
                        is_wasm,
                        ptr_bytes,
                        &mut local_used_imports,
                        &mut local_unresolved_imports,
                        &mut helpers_used,
                        &mut unsupported,
                    );
                    drop(prep);
                    EmittedFn {
                        body,
                        used_imports: local_used_imports,
                        unresolved_imports: local_unresolved_imports,
                        helpers_used,
                        unsupported,
                        instruction_count,
                    }
                } else {
                    let body = format!(
                        "{} {{ /* {} @ 0x{:X} */\n    return 0ULL;\n}}\n",
                        format_c_prototype(meta),
                        sanitize_comment(&meta.original_name),
                        meta.address
                    );
                    let mut unsupported = BTreeSet::new();
                    unsupported.insert("prepare_failed".to_owned());
                    EmittedFn {
                        body,
                        used_imports: BTreeSet::new(),
                        unresolved_imports: BTreeSet::new(),
                        helpers_used: BTreeSet::new(),
                        unsupported,
                        instruction_count: 0,
                    }
                };
                used_imports.extend(emitted.used_imports);
                unresolved_imports.extend(emitted.unresolved_imports);
                all_helpers_used.extend(emitted.helpers_used.iter().cloned());
                funcs_writer
                    .write_all(emitted.body.as_bytes())
                    .and_then(|()| funcs_writer.write_all(b"\n"))
                    .map_err(|e| format!("Failed writing funcs.c: {e}"))?;

                let status = export_function_status(
                    &emitted.unsupported,
                    &emitted.helpers_used,
                    emitted.instruction_count,
                );
                func_infos.push(ExportedFunctionInfo {
                    address: addr,
                    hex_address: format!("0x{addr:X}"),
                    original_name: meta.original_name.clone(),
                    c_name: meta.c_name.clone(),
                    gp_arity: meta.gp_arity,
                    fp_arity: meta.fp_arity,
                    status,
                    runtime_helpers_used: emitted.helpers_used.into_iter().collect(),
                    unsupported_constructs: emitted.unsupported.into_iter().collect(),
                    instruction_count: emitted.instruction_count,
                });
            }
        } else {
            struct TempFileGuard(std::path::PathBuf);
            impl Drop for TempFileGuard {
                fn drop(&mut self) {
                    let _ = std::fs::remove_file(&self.0);
                }
            }
            struct SpillState {
                tmp_writer: BufWriter<std::fs::File>,
                tmp_offset: u64,
                spans: Vec<(u64, usize)>,
                records: Vec<Option<ExportedFunctionInfo>>,
                used_imports: BTreeSet<String>,
                unresolved_imports: BTreeSet<String>,
                helpers_used: BTreeSet<String>,
                write_err: Option<String>,
            }

            let tmp_guard = TempFileGuard(out_dir.join(".funcs.tmp"));
            let tmp_file = std::fs::File::create(&tmp_guard.0)
                .map_err(|e| format!("Failed to create .funcs.tmp: {e}"))?;

            #[derive(Clone, Copy)]
            enum QueueClass {
                Mega,
                Large,
                Normal,
            }

            // Partition into mega (> 32 KiB, max 1 active), large (> 16 KiB, max 2 active), and
            // normal (<= 16 KiB) LPT queues so large functions run first without stalling or spiking RAM.
            let mut mega_indices: Vec<usize> = Vec::new();
            let mut large_indices: Vec<usize> = Vec::new();
            let mut normal_indices: Vec<usize> = Vec::new();
            for (idx, &addr) in ordered_addrs.iter().enumerate() {
                let sz = func_sizes.get(&addr).copied().unwrap_or(0);
                if sz > 32_768 {
                    mega_indices.push(idx);
                } else if sz > 16_384 {
                    large_indices.push(idx);
                } else {
                    normal_indices.push(idx);
                }
            }
            for bucket in [&mut mega_indices, &mut large_indices, &mut normal_indices] {
                bucket.sort_by(|&a, &b| {
                    let sa = func_sizes.get(&ordered_addrs[a]).copied().unwrap_or(0);
                    let sb = func_sizes.get(&ordered_addrs[b]).copied().unwrap_or(0);
                    sb.cmp(&sa).then_with(|| a.cmp(&b))
                });
            }
            func_sizes.clear();

            let mega_cursor = AtomicUsize::new(0);
            let large_cursor = AtomicUsize::new(0);
            let normal_cursor = AtomicUsize::new(0);
            let active_mega = AtomicUsize::new(0);
            let active_large = AtomicUsize::new(0);

            let spill_lock = Mutex::new(SpillState {
                tmp_writer: BufWriter::with_capacity(256 * 1024, tmp_file),
                tmp_offset: 0,
                spans: vec![(0, 0); ordered_addrs.len()],
                records: vec![None; ordered_addrs.len()],
                used_imports: BTreeSet::new(),
                unresolved_imports: BTreeSet::new(),
                helpers_used: BTreeSet::new(),
                write_err: None,
            });

            {
                let summary_ref = whole_summaries
                    .as_ref()
                    .or(analysis.interproc_summaries.as_deref());
                let emit_one = |addr: u64| -> EmittedFn {
                    let meta = &func_metas[&addr];
                    if let Ok(prep) =
                        prepare_ssa_function_with_summaries(analysis, addr, types, summary_ref)
                    {
                        let mut local_used_imports = BTreeSet::new();
                        let mut local_unresolved_imports = BTreeSet::new();
                        let mut helpers_used = BTreeSet::new();
                        let mut unsupported = BTreeSet::new();
                        let instruction_count = prep.zir.instruction_count();
                        let body = emit_function_c(
                            analysis,
                            &prep,
                            meta,
                            &func_metas,
                            &arenas,
                            is_wasm,
                            ptr_bytes,
                            &mut local_used_imports,
                            &mut local_unresolved_imports,
                            &mut helpers_used,
                            &mut unsupported,
                        );
                        drop(prep);
                        EmittedFn {
                            body,
                            used_imports: local_used_imports,
                            unresolved_imports: local_unresolved_imports,
                            helpers_used,
                            unsupported,
                            instruction_count,
                        }
                    } else {
                        let body = format!(
                            "{} {{ /* {} @ 0x{:X} */\n    return 0ULL;\n}}\n",
                            format_c_prototype(meta),
                            sanitize_comment(&meta.original_name),
                            meta.address
                        );
                        let mut unsupported = BTreeSet::new();
                        unsupported.insert("prepare_failed".to_owned());
                        EmittedFn {
                            body,
                            used_imports: BTreeSet::new(),
                            unresolved_imports: BTreeSet::new(),
                            helpers_used: BTreeSet::new(),
                            unsupported,
                            instruction_count: 0,
                        }
                    }
                };

                std::thread::scope(|scope| {
                    for _ in 0..workers {
                        scope.spawn(|| {
                            loop {
                                let (idx, class) = {
                                    let mut claimed: Option<(usize, QueueClass)> = None;
                                    if mega_cursor.load(Ordering::Relaxed) < mega_indices.len()
                                        && active_mega
                                            .try_update(Ordering::Acquire, Ordering::Relaxed, |n| {
                                                (n < 1).then_some(n + 1)
                                            })
                                            .is_ok()
                                    {
                                        let pos = mega_cursor.fetch_add(1, Ordering::Relaxed);
                                        if let Some(&idx) = mega_indices.get(pos) {
                                            claimed = Some((idx, QueueClass::Mega));
                                        } else {
                                            active_mega.fetch_sub(1, Ordering::Release);
                                        }
                                    }
                                    if claimed.is_none()
                                        && large_cursor.load(Ordering::Relaxed)
                                            < large_indices.len()
                                        && active_large
                                            .try_update(Ordering::Acquire, Ordering::Relaxed, |n| {
                                                (n < 2).then_some(n + 1)
                                            })
                                            .is_ok()
                                    {
                                        let pos = large_cursor.fetch_add(1, Ordering::Relaxed);
                                        if let Some(&idx) = large_indices.get(pos) {
                                            claimed = Some((idx, QueueClass::Large));
                                        } else {
                                            active_large.fetch_sub(1, Ordering::Release);
                                        }
                                    }
                                    if claimed.is_none() {
                                        let npos = normal_cursor.fetch_add(1, Ordering::Relaxed);
                                        if let Some(&idx) = normal_indices.get(npos) {
                                            claimed = Some((idx, QueueClass::Normal));
                                        }
                                    }
                                    match claimed {
                                        Some(pair) => pair,
                                        None => {
                                            if mega_cursor.load(Ordering::Relaxed)
                                                < mega_indices.len()
                                                || large_cursor.load(Ordering::Relaxed)
                                                    < large_indices.len()
                                            {
                                                std::thread::yield_now();
                                                continue;
                                            }
                                            break;
                                        }
                                    }
                                };

                                let addr = ordered_addrs[idx];
                                let emitted = emit_one(addr);
                                match class {
                                    QueueClass::Mega => {
                                        active_mega.fetch_sub(1, Ordering::Release);
                                    }
                                    QueueClass::Large => {
                                        active_large.fetch_sub(1, Ordering::Release);
                                    }
                                    QueueClass::Normal => {}
                                }

                                let meta = &func_metas[&addr];
                                let status = export_function_status(
                                    &emitted.unsupported,
                                    &emitted.helpers_used,
                                    emitted.instruction_count,
                                );
                                let info = ExportedFunctionInfo {
                                    address: addr,
                                    hex_address: format!("0x{addr:X}"),
                                    original_name: meta.original_name.clone(),
                                    c_name: meta.c_name.clone(),
                                    gp_arity: meta.gp_arity,
                                    fp_arity: meta.fp_arity,
                                    status,
                                    runtime_helpers_used: emitted
                                        .helpers_used
                                        .iter()
                                        .cloned()
                                        .collect(),
                                    unsupported_constructs: emitted
                                        .unsupported
                                        .into_iter()
                                        .collect(),
                                    instruction_count: emitted.instruction_count,
                                };

                                let mut st = spill_lock.lock().unwrap_or_else(|e| e.into_inner());
                                if st.write_err.is_some() {
                                    break;
                                }
                                st.used_imports.extend(emitted.used_imports);
                                st.unresolved_imports.extend(emitted.unresolved_imports);
                                st.helpers_used.extend(emitted.helpers_used);
                                let offset = st.tmp_offset;
                                let bytes = emitted.body.as_bytes();
                                let write_res = st
                                    .tmp_writer
                                    .write_all(bytes)
                                    .and_then(|()| st.tmp_writer.write_all(b"\n"));
                                if let Err(e) = write_res {
                                    st.write_err = Some(format!("Failed writing .funcs.tmp: {e}"));
                                    break;
                                }
                                let len = bytes.len() + 1;
                                st.spans[idx] = (offset, len);
                                st.tmp_offset += len as u64;
                                st.records[idx] = Some(info);
                            }
                        });
                    }
                });
            }

            // Release whole-binary summaries before copying spilled function bodies to funcs.c.
            whole_summaries = None;

            let mut spill = spill_lock.into_inner().unwrap_or_else(|e| e.into_inner());
            if let Some(err) = spill.write_err.take() {
                return Err(err);
            }
            spill
                .tmp_writer
                .flush()
                .map_err(|e| format!("Failed flushing .funcs.tmp: {e}"))?;
            drop(spill.tmp_writer);

            used_imports.extend(spill.used_imports);
            unresolved_imports.extend(spill.unresolved_imports);
            all_helpers_used.extend(spill.helpers_used);

            let mut tmp_read = std::fs::File::open(&tmp_guard.0)
                .map_err(|e| format!("Failed opening .funcs.tmp for copy: {e}"))?;
            let mut copy_buf = vec![0u8; 256 * 1024];
            let mut cur_pos = 0u64;
            for (idx, (offset, len)) in spill.spans.into_iter().enumerate() {
                if offset != cur_pos {
                    tmp_read
                        .seek(SeekFrom::Start(offset))
                        .map_err(|e| format!("Failed seeking .funcs.tmp: {e}"))?;
                }
                let mut remaining = len;
                while remaining > 0 {
                    let chunk = remaining.min(copy_buf.len());
                    tmp_read
                        .read_exact(&mut copy_buf[..chunk])
                        .map_err(|e| format!("Failed reading .funcs.tmp: {e}"))?;
                    funcs_writer
                        .write_all(&copy_buf[..chunk])
                        .map_err(|e| format!("Failed copying function body to funcs.c: {e}"))?;
                    remaining -= chunk;
                }
                cur_pos = offset + len as u64;
                if let Some(info) = spill.records[idx].take() {
                    func_infos.push(info);
                }
            }
            drop(tmp_read);
            drop(tmp_guard);
        }
    } else {
        for prep in &prepared_list {
            let meta = &func_metas[&prep.address];
            writeln!(
                funcs_writer,
                "{}; /* {} @ 0x{:X} */",
                format_c_prototype(meta),
                sanitize_comment(&meta.original_name),
                meta.address
            )
            .map_err(|e| format!("Failed writing funcs.c prototypes: {e}"))?;
        }
        funcs_writer
            .write_all(b"\n")
            .map_err(|e| format!("Failed writing funcs.c prototypes: {e}"))?;

        let n_funcs = prepared_list.len();
        let mut emit_slots: Vec<Option<EmittedFn>> = (0..n_funcs).map(|_| None).collect();
        if n_funcs <= 4 {
            for (idx, prep) in prepared_list.iter().enumerate() {
                let meta = &func_metas[&prep.address];
                let mut local_used_imports = BTreeSet::new();
                let mut local_unresolved_imports = BTreeSet::new();
                let mut helpers_used = BTreeSet::new();
                let mut unsupported = BTreeSet::new();
                let instruction_count = prep.zir.instruction_count();
                let body = emit_function_c(
                    analysis,
                    prep,
                    meta,
                    &func_metas,
                    &arenas,
                    is_wasm,
                    ptr_bytes,
                    &mut local_used_imports,
                    &mut local_unresolved_imports,
                    &mut helpers_used,
                    &mut unsupported,
                );
                emit_slots[idx] = Some(EmittedFn {
                    body,
                    used_imports: local_used_imports,
                    unresolved_imports: local_unresolved_imports,
                    helpers_used,
                    unsupported,
                    instruction_count,
                });
            }
        } else {
            let workers = std::thread::available_parallelism()
                .map_or(4, |n| n.get())
                .clamp(1, 8)
                .min(n_funcs);
            let mut order: Vec<(usize, usize)> = prepared_list
                .iter()
                .enumerate()
                .map(|(i, p)| (i, p.zir.instruction_count()))
                .collect();
            order.sort_by(|a, b| b.1.cmp(&a.1).then_with(|| a.0.cmp(&b.0)));

            let next_idx = AtomicUsize::new(0);
            let collected: Mutex<Vec<(usize, EmittedFn)>> = Mutex::new(Vec::with_capacity(n_funcs));
            std::thread::scope(|scope| {
                for _ in 0..workers {
                    scope.spawn(|| {
                        let mut local = Vec::new();
                        loop {
                            let pos = next_idx.fetch_add(1, Ordering::Relaxed);
                            let Some(&(idx, _)) = order.get(pos) else {
                                break;
                            };
                            let prep = &prepared_list[idx];
                            let meta = &func_metas[&prep.address];
                            let mut local_used_imports = BTreeSet::new();
                            let mut local_unresolved_imports = BTreeSet::new();
                            let mut helpers_used = BTreeSet::new();
                            let mut unsupported = BTreeSet::new();
                            let instruction_count = prep.zir.instruction_count();
                            let body = emit_function_c(
                                analysis,
                                prep,
                                meta,
                                &func_metas,
                                &arenas,
                                is_wasm,
                                ptr_bytes,
                                &mut local_used_imports,
                                &mut local_unresolved_imports,
                                &mut helpers_used,
                                &mut unsupported,
                            );
                            local.push((
                                idx,
                                EmittedFn {
                                    body,
                                    used_imports: local_used_imports,
                                    unresolved_imports: local_unresolved_imports,
                                    helpers_used,
                                    unsupported,
                                    instruction_count,
                                },
                            ));
                        }
                        if !local.is_empty()
                            && let Ok(mut guard) = collected.lock()
                        {
                            guard.extend(local);
                        }
                    });
                }
            });
            for (idx, item) in collected.into_inner().unwrap_or_default() {
                emit_slots[idx] = Some(item);
            }
        }

        for (prep, slot) in prepared_list.iter().zip(emit_slots) {
            let Some(emitted) = slot else {
                continue;
            };
            let meta = &func_metas[&prep.address];
            used_imports.extend(emitted.used_imports);
            unresolved_imports.extend(emitted.unresolved_imports);
            all_helpers_used.extend(emitted.helpers_used.iter().cloned());
            funcs_writer
                .write_all(emitted.body.as_bytes())
                .and_then(|()| funcs_writer.write_all(b"\n"))
                .map_err(|e| format!("Failed writing funcs.c: {e}"))?;

            let status = export_function_status(
                &emitted.unsupported,
                &emitted.helpers_used,
                emitted.instruction_count,
            );
            func_infos.push(ExportedFunctionInfo {
                address: prep.address,
                hex_address: format!("0x{:X}", prep.address),
                original_name: prep.name.clone(),
                c_name: meta.c_name.clone(),
                gp_arity: meta.gp_arity,
                fp_arity: meta.fp_arity,
                status,
                runtime_helpers_used: emitted.helpers_used.into_iter().collect(),
                unsupported_constructs: emitted.unsupported.into_iter().collect(),
                instruction_count: emitted.instruction_count,
            });
        }
    }
    funcs_writer
        .flush()
        .map_err(|e| format!("Failed flushing funcs.c: {e}"))?;
    drop(funcs_writer);
    drop(prepared_list);
    drop(whole_summaries);

    // 4. Generate hoz_runtime.h, hoz_imports.h, hoz_globals.h, hoz_globals.c, main.c, Makefile.
    let runtime_h = {
        let base = generate_runtime_h(little_endian);
        format!(
            "{base}{}{}",
            runtime_helpers::defs_for_missing_helpers(&base, &all_helpers_used),
            wasm_simd::defs_for_helpers(&all_helpers_used)
        )
    };
    let imports_h = generate_imports_h(&used_imports, &used_got_data, &mut unresolved_imports);
    let globals_h = if is_wasm {
        let default_wasm = WasmModuleInfo::default();
        let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
        let (gh, gc) = generate_wasm_globals(analysis, wasm, &func_metas);
        std::fs::write(out_dir.join("hoz_globals.c"), gc)
            .map_err(|e| format!("Failed to write hoz_globals.c: {e}"))?;
        gh
    } else {
        let gc_file = std::fs::File::create(out_dir.join("hoz_globals.c"))
            .map_err(|e| format!("Failed to create hoz_globals.c: {e}"))?;
        let mut gc_writer = BufWriter::with_capacity(256 * 1024, gc_file);
        let gh = write_native_globals_to(&arenas, &relocs, &func_metas, &mut gc_writer)
            .map_err(|e| format!("Failed to write hoz_globals.c: {e}"))?;
        gc_writer
            .flush()
            .map_err(|e| format!("Failed to flush hoz_globals.c: {e}"))?;
        gh
    };
    let (entry_fn, main_c) = match (&options.fast_rehost, is_wasm) {
        (Some(fr), false) => generate_native_fuzz_main(analysis, &func_metas, fr),
        _ => generate_main_c(
            analysis,
            &func_metas,
            is_wasm,
            options.function_filter.as_deref(),
        ),
    };
    let target_name = options
        .binary_name
        .as_deref()
        .map(sanitize_c_ident)
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "rebuilt".to_owned());
    let makefile = generate_makefile(&target_name);

    let file_map = [
        ("hoz_runtime.h", runtime_h),
        ("hoz_globals.h", globals_h),
        ("hoz_imports.h", imports_h),
        ("main.c", main_c),
        ("Makefile", makefile),
    ];
    let mut emitted_files = vec!["funcs.c".to_owned(), "hoz_globals.c".to_owned()];
    for (fname, content) in &file_map {
        std::fs::write(out_dir.join(fname), content)
            .map_err(|e| format!("Failed to write {fname}: {e}"))?;
        emitted_files.push((*fname).to_owned());
    }

    let idiomatic_clean_count = func_infos
        .iter()
        .filter(|f| f.status == "idiomatic_clean")
        .count();
    let runtime_assisted_count = func_infos
        .iter()
        .filter(|f| f.status == "runtime_assisted")
        .count();

    let (compile_checked, compile_ok, compile_stderr) = if options.verify_compile {
        let out = std::process::Command::new("cc")
            .args([
                "-std=c11",
                "-O2",
                "-Wall",
                "-Wno-unused-variable",
                "-Wno-unused-label",
                "-Wno-unused-function",
                "-Wno-unused-but-set-variable",
                "-Wno-format-security",
                "main.c",
                "funcs.c",
                "hoz_globals.c",
                "-o",
                &target_name,
                "-lm",
            ])
            .current_dir(out_dir)
            .output();
        match out {
            Ok(res) => {
                let stderr = String::from_utf8_lossy(&res.stderr).into_owned();
                (
                    true,
                    Some(res.status.success()),
                    (!stderr.is_empty()).then_some(stderr),
                )
            }
            Err(e) => (true, Some(false), Some(format!("Failed to invoke cc: {e}"))),
        }
    } else {
        (false, None, None)
    };

    emitted_files.push("manifest.json".to_owned());
    let report = ExportCReport {
        output_dir: out_dir.display().to_string(),
        architecture: analysis.layout.architecture.label().to_owned(),
        format: analysis.layout.format.to_owned(),
        endian: match analysis.layout.endian {
            Endian::Little => "little".to_owned(),
            Endian::Big => "big".to_owned(),
        },
        files: emitted_files,
        functions: func_infos,
        idiomatic_clean_count,
        runtime_assisted_count,
        strings_recovered: analysis.strings.len(),
        globals_bytes,
        relocations_applied: relocs.len(),
        unresolved_imports: unresolved_imports.into_iter().collect(),
        requested_functions: options.function_filter.clone().unwrap_or_default(),
        entry_function: entry_fn,
        compile_checked,
        compile_ok,
        compile_stderr,
        harness_vectors_total: None,
        harness_vectors_passed: None,
        differential_ok: None,
        harness_output: None,
        native_execs_per_sec: None,
        subsystem_closure_count: None,
        mmio_models_embedded: None,
        register_slots: BTreeMap::new(),
    };

    let mf_file = std::fs::File::create(out_dir.join("manifest.json"))
        .map_err(|e| format!("Failed to create manifest.json: {e}"))?;
    let mut mf_writer = BufWriter::with_capacity(64 * 1024, mf_file);
    write_report_json_to(&report, &mut mf_writer)
        .and_then(|()| mf_writer.flush())
        .map_err(|e| format!("Failed to write manifest.json: {e}"))?;

    Ok(report)
}

fn export_function_status(
    unsupported: &BTreeSet<String>,
    helpers_used: &BTreeSet<String>,
    instruction_count: usize,
) -> String {
    if !unsupported.is_empty() || instruction_count == 0 {
        "partial".to_owned()
    } else if !helpers_used.is_empty() {
        "runtime_assisted".to_owned()
    } else {
        "idiomatic_clean".to_owned()
    }
}

pub(super) fn direct_callees(zir: &ZirFunction) -> impl Iterator<Item = u64> {
    zir.blocks
        .iter()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let slot = match insn.op {
                Op::Call | Op::Branch => 0,
                Op::CBranch => 1,
                _ => return None,
            };
            let target = insn.inputs.get(slot)?;
            (target.space == Space::Constant
                && !insn
                    .note
                    .as_deref()
                    .is_some_and(|note| note.starts_with("__sleigh_l"))
                && (insn.op == Op::Call
                    || !zir.blocks.iter().any(|b| b.start_address == target.offset)))
            .then_some(target.offset)
        })
}

pub(super) fn direct_tail_callees(zir: &ZirFunction) -> impl Iterator<Item = u64> {
    zir.blocks.iter().flat_map(|block| {
        block.insns.iter().enumerate().filter_map(|(idx, insn)| {
            let target = insn.inputs.first()?;
            if target.space != Space::Constant
                || insn
                    .note
                    .as_deref()
                    .is_some_and(|note| note.starts_with("__sleigh_l"))
            {
                return None;
            }
            match insn.op {
                Op::Branch => (!zir.blocks.iter().any(|b| b.start_address == target.offset))
                    .then_some(target.offset),
                Op::Call => {
                    let is_marked_tail = insn.note.as_deref() == Some("tail_call");
                    let followed_by_ret = {
                        let rest = &block.insns[idx + 1..];
                        let non_trivial: Vec<_> = rest
                            .iter()
                            .filter(|next| !matches!(next.op, Op::Nop | Op::Copy))
                            .collect();
                        non_trivial.len() == 1 && non_trivial[0].op == Op::Return
                    };
                    (is_marked_tail || followed_by_ret).then_some(target.offset)
                }
                _ => None,
            }
        })
    })
}

pub(super) fn json_escape(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

pub(super) fn format_json_str_array(items: &[String]) -> String {
    let inner: Vec<String> = items.iter().map(|s| json_escape(s)).collect();
    format!("[{}]", inner.join(", "))
}

pub(super) fn write_report_json_to<W: IoWrite>(
    r: &ExportCReport,
    w: &mut W,
) -> std::io::Result<()> {
    writeln!(w, "{{")?;
    writeln!(w, "  \"output_dir\": {},", json_escape(&r.output_dir))?;
    writeln!(w, "  \"architecture\": {},", json_escape(&r.architecture))?;
    writeln!(w, "  \"format\": {},", json_escape(&r.format))?;
    writeln!(w, "  \"endian\": {},", json_escape(&r.endian))?;
    writeln!(w, "  \"files\": {},", format_json_str_array(&r.files))?;
    writeln!(
        w,
        "  \"idiomatic_clean_count\": {},",
        r.idiomatic_clean_count
    )?;
    writeln!(
        w,
        "  \"runtime_assisted_count\": {},",
        r.runtime_assisted_count
    )?;
    writeln!(w, "  \"strings_recovered\": {},", r.strings_recovered)?;
    writeln!(w, "  \"globals_bytes\": {},", r.globals_bytes)?;
    writeln!(w, "  \"relocations_applied\": {},", r.relocations_applied)?;
    writeln!(
        w,
        "  \"unresolved_imports\": {},",
        format_json_str_array(&r.unresolved_imports)
    )?;
    writeln!(
        w,
        "  \"entry_function\": {},",
        r.entry_function
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_escape)
    )?;
    writeln!(w, "  \"compile_checked\": {},", r.compile_checked)?;
    writeln!(
        w,
        "  \"compile_ok\": {},",
        r.compile_ok
            .map_or_else(|| "null".to_owned(), |b| b.to_string())
    )?;
    writeln!(
        w,
        "  \"compile_stderr\": {},",
        r.compile_stderr
            .as_deref()
            .map_or_else(|| "null".to_owned(), json_escape)
    )?;
    if let Some(total) = r.harness_vectors_total {
        writeln!(w, "  \"harness_vectors_total\": {total},")?;
        writeln!(
            w,
            "  \"harness_vectors_passed\": {},",
            r.harness_vectors_passed
                .map_or_else(|| "null".into(), |n| n.to_string())
        )?;
        writeln!(
            w,
            "  \"differential_ok\": {},",
            r.differential_ok
                .map_or_else(|| "null".into(), |passed| passed.to_string())
        )?;
        writeln!(
            w,
            "  \"harness_output\": {},",
            r.harness_output
                .as_deref()
                .map_or_else(|| "null".into(), json_escape)
        )?;
    }
    writeln!(w, "  \"functions\": [")?;
    for (idx, f) in r.functions.iter().enumerate() {
        let comma = if idx + 1 < r.functions.len() { "," } else { "" };
        writeln!(w, "    {{")?;
        writeln!(w, "      \"address\": {},", f.address)?;
        writeln!(w, "      \"hex_address\": {},", json_escape(&f.hex_address))?;
        writeln!(
            w,
            "      \"original_name\": {},",
            json_escape(&f.original_name)
        )?;
        writeln!(w, "      \"c_name\": {},", json_escape(&f.c_name))?;
        writeln!(w, "      \"gp_arity\": {},", f.gp_arity)?;
        writeln!(w, "      \"fp_arity\": {},", f.fp_arity)?;
        writeln!(w, "      \"status\": {},", json_escape(&f.status))?;
        writeln!(
            w,
            "      \"runtime_helpers_used\": {},",
            format_json_str_array(&f.runtime_helpers_used)
        )?;
        writeln!(
            w,
            "      \"unsupported_constructs\": {},",
            format_json_str_array(&f.unsupported_constructs)
        )?;
        writeln!(w, "      \"instruction_count\": {}", f.instruction_count)?;
        writeln!(w, "    }}{comma}")?;
    }
    writeln!(w, "  ]")?;
    writeln!(w, "}}")?;
    Ok(())
}

pub(super) fn format_report_json(r: &ExportCReport) -> String {
    let mut buf = Vec::new();
    let _ = write_report_json_to(r, &mut buf);
    String::from_utf8(buf).unwrap_or_default()
}

pub(super) fn is_stub_or_import_func(analysis: &Analysis, address: u64, name: &str) -> bool {
    if matches!(
        name,
        "__stubs" | "__stub_helper" | "__objc_stubs" | "_dyld_stub_binder"
    ) {
        return true;
    }
    if analysis.layout.section(address).is_some_and(|sec| {
        sec.name.contains("stubs")
            || sec.name.contains("stub_helper")
            || sec.name.starts_with(".plt")
            || sec.name == ".wasm_imports"
    }) {
        return true;
    }
    if let Some(wasm) = analysis.layout.wasm.as_deref()
        && wasm.import_by_va(address).is_some()
    {
        return true;
    }
    false
}

pub(super) fn canonical_reg(arch: Architecture, name: &str) -> String {
    match arch {
        Architecture::Arm64 => zeus_ir::arm64::canonical_register(name),
        Architecture::Mips32 | Architecture::Mips64 => {
            name.strip_prefix('$').unwrap_or(name).to_owned()
        }
        Architecture::X86_64 => match name {
            "eax" | "ax" | "al" | "ah" => "rax".into(),
            "ebx" | "bx" | "bl" | "bh" => "rbx".into(),
            "ecx" | "cx" | "cl" | "ch" => "rcx".into(),
            "edx" | "dx" | "dl" | "dh" => "rdx".into(),
            "esi" | "si" | "sil" => "rsi".into(),
            "edi" | "di" | "dil" => "rdi".into(),
            "ebp" | "bp" | "bpl" => "rbp".into(),
            "esp" | "sp" | "spl" => "rsp".into(),
            "r8d" | "r8w" | "r8b" => "r8".into(),
            "r9d" | "r9w" | "r9b" => "r9".into(),
            "r10d" | "r10w" | "r10b" => "r10".into(),
            "r11d" | "r11w" | "r11b" => "r11".into(),
            "r12d" | "r12w" | "r12b" => "r12".into(),
            "r13d" | "r13w" | "r13b" => "r13".into(),
            "r14d" | "r14w" | "r14b" => "r14".into(),
            "r15d" | "r15w" | "r15b" => "r15".into(),
            other => other.to_owned(),
        },
        _ => name.to_owned(),
    }
}

pub(super) fn initial_function_arity(
    analysis: &Analysis,
    prep: &PreparedSsaFunction,
    is_wasm: bool,
) -> (usize, usize) {
    if is_wasm && let Some(wasm) = analysis.layout.wasm.as_deref() {
        let gp = wasm
            .func_by_va(prep.address)
            .and_then(|wf| wasm.func_type(wf.type_idx))
            .map_or(0, |ft| ft.params.len());
        return (gp, 0);
    }
    let arch = prep.zir.architecture;
    let gp_regs: Vec<String> = prep
        .param_regs
        .iter()
        .map(|r| canonical_reg(arch, r))
        .collect();
    let fp_regs: Vec<String> = prep
        .float_param_regs
        .iter()
        .map(|r| canonical_reg(arch, r))
        .collect();

    let mut max_gp = 0usize;
    let mut max_fp = 0usize;
    for block in &prep.zir.blocks {
        for insn in &block.insns {
            for inp in &insn.inputs {
                if inp.space == Space::Register
                    && inp.version == 0
                    && let Some(name) = inp.name.as_deref()
                {
                    let c = canonical_reg(arch, name);
                    if let Some(pos) = gp_regs.iter().position(|r| r == &c) {
                        max_gp = max_gp.max(pos + 1);
                    } else if let Some(pos) = fp_regs.iter().position(|r| r == &c) {
                        max_fp = max_fp.max(pos + 1);
                    }
                }
            }
        }
    }
    (max_gp, max_fp)
}

#[cfg(test)]
pub(super) fn extract_arity_and_edges(
    analysis: &Analysis,
    prep: &PreparedSsaFunction,
    is_wasm: bool,
) -> (ExportedFuncMeta, Vec<ArityCallEdge>) {
    let (gp_arity, fp_arity) = initial_function_arity(analysis, prep, is_wasm);
    let meta = ExportedFuncMeta {
        address: prep.address,
        original_name: prep.name.clone(),
        c_name: format!("hoz_fn_{:X}", prep.address),
        gp_arity,
        fp_arity,
        has_sret_x8: prep.has_sret_x8 && !is_wasm,
        returns_void: false,
    };
    if is_wasm {
        return (meta, Vec::new());
    }
    let arch = prep.zir.architecture;
    let gp_regs: Vec<String> = prep
        .param_regs
        .iter()
        .map(|r| canonical_reg(arch, r))
        .collect();
    let fp_regs: Vec<String> = prep
        .float_param_regs
        .iter()
        .map(|r| canonical_reg(arch, r))
        .collect();
    let mut edges = Vec::new();
    for block in &prep.zir.blocks {
        for insn in &block.insns {
            if insn.op == Op::Call
                && let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
            {
                let mut seen_gp = 0usize;
                let mut seen_fp = 0usize;
                let mut caller_req_gp = 0usize;
                let mut caller_req_fp = 0usize;
                for arg in insn.inputs.iter().skip(1) {
                    let is_fp = arg
                        .name
                        .as_deref()
                        .is_some_and(|n| fp_regs.contains(&canonical_reg(arch, n)));
                    if is_fp {
                        seen_fp += 1;
                    } else {
                        seen_gp += 1;
                    }
                    if arg.space == Space::Register
                        && arg.version == 0
                        && let Some(name) = arg.name.as_deref()
                    {
                        let c = canonical_reg(arch, name);
                        if let Some(pos) = gp_regs.iter().position(|r| r == &c) {
                            caller_req_gp = caller_req_gp.max(pos + 1);
                        }
                        if let Some(pos) = fp_regs.iter().position(|r| r == &c) {
                            caller_req_fp = caller_req_fp.max(pos + 1);
                        }
                    }
                }
                edges.push(ArityCallEdge {
                    caller: prep.address,
                    callee: target.offset,
                    caller_req_gp: u8::try_from(caller_req_gp).unwrap_or(u8::MAX),
                    caller_req_fp: u8::try_from(caller_req_fp).unwrap_or(u8::MAX),
                    seen_gp: u8::try_from(seen_gp).unwrap_or(u8::MAX),
                    seen_fp: u8::try_from(seen_fp).unwrap_or(u8::MAX),
                });
            }
        }
    }
    (meta, edges)
}

#[cfg(test)]
pub(super) fn reconcile_interprocedural_arities_from_edges(
    edges: &[ArityCallEdge],
    metas: &mut BTreeMap<u64, ExportedFuncMeta>,
    is_wasm: bool,
) {
    if is_wasm {
        return;
    }
    for _ in 0..4 {
        let mut changed = false;
        for edge in edges {
            if !metas.contains_key(&edge.callee) {
                continue;
            }
            if let Some(caller) = metas.get_mut(&edge.caller) {
                let req_gp = usize::from(edge.caller_req_gp);
                let req_fp = usize::from(edge.caller_req_fp);
                if req_gp > caller.gp_arity {
                    caller.gp_arity = req_gp;
                    changed = true;
                }
                if req_fp > caller.fp_arity {
                    caller.fp_arity = req_fp;
                    changed = true;
                }
            }
            if let Some(target_meta) = metas.get_mut(&edge.callee) {
                let seen_gp = usize::from(edge.seen_gp);
                let seen_fp = usize::from(edge.seen_fp);
                if seen_gp > target_meta.gp_arity || seen_fp > target_meta.fp_arity {
                    target_meta.gp_arity = target_meta.gp_arity.max(seen_gp);
                    target_meta.fp_arity = target_meta.fp_arity.max(seen_fp);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

pub(super) fn reconcile_interprocedural_arities(
    prepared: &[PreparedSsaFunction],
    metas: &mut BTreeMap<u64, ExportedFuncMeta>,
    is_wasm: bool,
) {
    if is_wasm {
        return;
    }
    for _ in 0..4 {
        let mut changed = false;
        for prep in prepared {
            let arch = prep.zir.architecture;
            let gp_regs: Vec<String> = prep
                .param_regs
                .iter()
                .map(|r| canonical_reg(arch, r))
                .collect();
            let fp_regs: Vec<String> = prep
                .float_param_regs
                .iter()
                .map(|r| canonical_reg(arch, r))
                .collect();
            for block in &prep.zir.blocks {
                for insn in &block.insns {
                    if insn.op == Op::Call
                        && let Some(target) =
                            insn.inputs.first().filter(|v| v.space == Space::Constant)
                        && let Some(callee) = metas.get(&target.offset).cloned()
                    {
                        let mut callee_gp = callee.gp_arity;
                        let mut callee_fp = callee.fp_arity;
                        let mut seen_gp = 0usize;
                        let mut seen_fp = 0usize;
                        for arg in insn.inputs.iter().skip(1) {
                            let is_fp = arg
                                .name
                                .as_deref()
                                .is_some_and(|n| fp_regs.contains(&canonical_reg(arch, n)));
                            if is_fp {
                                seen_fp += 1;
                            } else {
                                seen_gp += 1;
                            }
                            if arg.space == Space::Register
                                && arg.version == 0
                                && let Some(name) = arg.name.as_deref()
                            {
                                let c = canonical_reg(arch, name);
                                if let Some(pos) = gp_regs.iter().position(|r| r == &c)
                                    && let Some(caller) = metas.get_mut(&prep.address)
                                    && pos + 1 > caller.gp_arity
                                {
                                    caller.gp_arity = pos + 1;
                                    changed = true;
                                }
                                if let Some(pos) = fp_regs.iter().position(|r| r == &c)
                                    && let Some(caller) = metas.get_mut(&prep.address)
                                    && pos + 1 > caller.fp_arity
                                {
                                    caller.fp_arity = pos + 1;
                                    changed = true;
                                }
                            }
                        }
                        if callee_gp < seen_gp {
                            callee_gp = seen_gp;
                        }
                        if callee_fp < seen_fp {
                            callee_fp = seen_fp;
                        }
                        if let Some(target_meta) = metas.get_mut(&target.offset)
                            && (callee_gp > target_meta.gp_arity
                                || callee_fp > target_meta.fp_arity)
                        {
                            target_meta.gp_arity = target_meta.gp_arity.max(callee_gp);
                            target_meta.fp_arity = target_meta.fp_arity.max(callee_fp);
                            changed = true;
                        }
                    }
                }
            }
        }
        if !changed {
            break;
        }
    }
}

pub(super) fn format_c_prototype(meta: &ExportedFuncMeta) -> String {
    let ret = if meta.returns_void {
        "void"
    } else {
        "uint64_t"
    };
    let total = meta.gp_arity + meta.fp_arity + usize::from(meta.has_sret_x8);
    if total == 0 {
        format!("{ret} {}(void)", meta.c_name)
    } else {
        let params: Vec<String> = (0..total).map(|i| format!("uint64_t a{i}")).collect();
        format!("{ret} {}({})", meta.c_name, params.join(", "))
    }
}

#[cfg(test)]
mod tests;
