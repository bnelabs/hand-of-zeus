#![forbid(unsafe_code)]
//! CLI & MCP handlers for autonomous bare-metal ECU rehosting,
//! coverage-guided fuzzing, synthesized MMIO model inspection, and
//! multi-function strict C11 subsystem recompilation.

use crate::ecu_tools::{EcuArgs, load_svd, page_bounds, page_items, svd_references};
use serde_json::{Value, json};
use std::collections::{BTreeMap, BTreeSet};
use std::io::{BufRead, BufReader, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use zeus_analysis::{Analysis, Document};
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_core::mmio::{IrqScheduleConfig, MmioModelSet};
use zeus_decompiler::{
    ExportCOptions, ExportCReport, FastRehostExportOptions, export_compilable_c_project,
    supports_bare_metal_export,
};
use zeus_dynamic::{
    FuzzConfig, FuzzInputDelivery, FuzzProtocol, MmioRuntimeEngine, MmioSynthesisConfig,
    RehostConfig, ZirEmulator, fault_monitor_for_analysis, finalize_fast_rehost_report,
    fuzz_ecu_firmware, prepare_fast_rehost, rehost_firmware, resolve_firmware_entry,
    run_native_fuzz_engine,
};

fn parse_va_text(analysis: &Analysis, text: &str) -> Result<u64, String> {
    let trimmed = text.trim();
    if let Some(hex) = trimmed
        .strip_prefix("0x")
        .or_else(|| trimmed.strip_prefix("0X"))
    {
        return u64::from_str_radix(hex, 16).map_err(|_| format!("Invalid hex address '{text}'."));
    }
    if let Ok(val) = trimmed.parse::<u64>() {
        return Ok(val);
    }
    analysis
        .by_name(trimmed)
        .ok_or_else(|| format!("Unknown symbol or address '{text}'."))
}

fn parse_va_val(analysis: &Analysis, v: &Value) -> Result<u64, String> {
    if let Some(u) = v.as_u64() {
        return Ok(u);
    }
    if let Some(s) = v.as_str() {
        return parse_va_text(analysis, s);
    }
    Err("Expected integer or hex/symbol string address.".into())
}

fn parse_va_list(analysis: &Analysis, spec: Option<&str>) -> Result<Vec<u64>, String> {
    let Some(raw) = spec else {
        return Ok(Vec::new());
    };
    let mut out = Vec::new();
    for item in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        out.push(parse_va_text(analysis, item)?);
    }
    Ok(out)
}

fn load_models_opt(path: Option<&str>) -> Result<Option<MmioModelSet>, String> {
    let Some(p) = path else {
        return Ok(None);
    };
    let txt =
        std::fs::read_to_string(p).map_err(|e| format!("Failed to read MMIO models '{p}': {e}"))?;
    MmioModelSet::from_json(&txt).map(Some)
}

fn parse_irq_schedule(
    analysis: &Analysis,
    irq_vectors: Option<&str>,
) -> Result<Option<IrqScheduleConfig>, String> {
    let Some(raw) = irq_vectors else {
        return Ok(None);
    };
    let mut vectors = Vec::new();
    for part in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
        let v = part
            .parse::<u32>()
            .map_err(|_| format!("Invalid IRQ vector number '{part}'."))?;
        vectors.push(v);
    }
    if vectors.is_empty() {
        return Ok(None);
    }
    let vec_base = analysis.layout.image_base.unwrap_or(0x0800_0000);
    Ok(Some(IrqScheduleConfig {
        enabled: true,
        period_steps: 2_000,
        vector_table_base: vec_base,
        active_vectors: vectors,
        trigger_on_wfi: true,
        max_irqs_per_run: 32,
    }))
}

fn default_abi_arg_regs(arch: Architecture) -> &'static [&'static str] {
    match arch {
        Architecture::TriCore => &["a4", "d4", "d5"],
        Architecture::PowerPc32 | Architecture::PowerPcVle => &["r3", "r4", "r5"],
        Architecture::Rh850 => &["r6", "r7", "r8"],
        Architecture::Arm64 => &["x0", "x1", "x2"],
        Architecture::TiC28x => &["acc", "r0h"],
        _ => &["r0", "r1", "r2"],
    }
}

fn scan_pointer_derefs_in_fn(
    analysis: &Analysis,
    fn_va: u64,
    arg_regs: &[&str],
    max_insns: usize,
    is_ptr: &mut [bool],
    is_2level: &mut [bool],
    depth: usize,
) {
    let arch = analysis.layout.architecture;
    let norm = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        fn_va & !1
    } else {
        fn_va
    };
    let Some(func) = analysis.functions.iter().find(|f| {
        f.start == fn_va
            || (matches!(arch, Architecture::Arm | Architecture::Thumb) && (f.start & !1) == norm)
    }) else {
        return;
    };
    let Ok(body) = analysis.function_body(func, max_insns) else {
        return;
    };
    let mut origins: BTreeMap<String, usize> = arg_regs
        .iter()
        .enumerate()
        .map(|(i, r)| (r.to_ascii_lowercase(), i))
        .collect();
    let mut deref_lvl1: BTreeMap<String, usize> = BTreeMap::new();
    for insn in body.instructions.iter().take(max_insns) {
        let mnem = insn.mnemonic.to_ascii_lowercase();
        let ops = insn.operands.to_ascii_lowercase();
        let mut loaded_from_arg: Option<usize> = None;
        for part in ops.split('[').skip(1) {
            let base = part
                .split([']', ',', '+', '-', ' '])
                .next()
                .unwrap_or("")
                .trim();
            if let Some(&idx) = origins.get(base) {
                is_ptr[idx] = true;
                loaded_from_arg = Some(idx);
            }
            if let Some(&idx2) = deref_lvl1.get(base) {
                is_ptr[idx2] = true;
                is_2level[idx2] = true;
            }
        }
        if depth == 0
            && (mnem.starts_with("bl") || mnem == "call")
            && let Some(target) = insn.target
        {
            let mut sub_regs: Vec<&str> = Vec::with_capacity(arg_regs.len());
            let mut sub_map: Vec<Option<usize>> = Vec::with_capacity(arg_regs.len());
            for &ar in arg_regs {
                let low = ar.to_ascii_lowercase();
                sub_regs.push(ar);
                sub_map.push(origins.get(&low).copied());
            }
            let mut sub_ptrs = vec![false; arg_regs.len()];
            let mut sub_l2 = vec![false; arg_regs.len()];
            scan_pointer_derefs_in_fn(
                analysis,
                target,
                &sub_regs,
                32,
                &mut sub_ptrs,
                &mut sub_l2,
                1,
            );
            for (slot, hit) in sub_ptrs.into_iter().enumerate() {
                if hit && let Some(orig_idx) = sub_map[slot] {
                    is_ptr[orig_idx] = true;
                    if sub_l2[slot] {
                        is_2level[orig_idx] = true;
                    }
                }
            }
        }
        if mnem.starts_with('b') || mnem.starts_with("pop") || mnem.starts_with("push") {
            continue;
        }
        if let Some((dst_raw, rest)) = ops.split_once(',') {
            let dst = dst_raw.trim().trim_start_matches('{').trim();
            if dst.contains('[') || rest.contains('[') {
                if !dst.contains('[') && !mnem.starts_with("st") && !mnem.starts_with("cmp") {
                    origins.remove(dst);
                    if let Some(orig_idx) = loaded_from_arg
                        && (mnem.starts_with("ld") || mnem.starts_with("e_l"))
                    {
                        deref_lvl1.insert(dst.to_owned(), orig_idx);
                    } else {
                        deref_lvl1.remove(dst);
                    }
                }
                continue;
            }
            let src = rest.split(',').next().unwrap_or("").trim();
            if mnem.starts_with("mov") || mnem.starts_with("add") || mnem.starts_with("sub") {
                if let Some(&orig_idx) = origins.get(src) {
                    origins.insert(dst.to_owned(), orig_idx);
                } else if !mnem.starts_with("cmp") && !mnem.starts_with("tst") {
                    origins.remove(dst);
                }
                if let Some(&l1_idx) = deref_lvl1.get(src) {
                    deref_lvl1.insert(dst.to_owned(), l1_idx);
                } else if !mnem.starts_with("cmp") && !mnem.starts_with("tst") {
                    deref_lvl1.remove(dst);
                }
            } else if !mnem.starts_with("cmp")
                && !mnem.starts_with("tst")
                && !mnem.starts_with("str")
            {
                origins.remove(dst);
                deref_lvl1.remove(dst);
            }
        }
    }
}

fn detect_pointer_arg_shapes(
    analysis: &Analysis,
    entry_va: u64,
    arg_regs: &[&str],
) -> Vec<(bool, bool)> {
    let mut is_ptr = vec![false; arg_regs.len()];
    let mut is_2level = vec![false; arg_regs.len()];
    scan_pointer_derefs_in_fn(
        analysis,
        entry_va,
        arg_regs,
        64,
        &mut is_ptr,
        &mut is_2level,
        0,
    );
    is_ptr.into_iter().zip(is_2level).collect()
}

#[cfg(test)]
fn detect_pointer_arg_slots(analysis: &Analysis, entry_va: u64, arg_regs: &[&str]) -> Vec<bool> {
    detect_pointer_arg_shapes(analysis, entry_va, arg_regs)
        .into_iter()
        .map(|(p, _)| p)
        .collect()
}

struct TempDirGuard(std::path::PathBuf);

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

pub(crate) fn run_compiled_fast_rehost(
    analysis: &Analysis,
    cfg: &FuzzConfig,
    max_closure: Option<usize>,
) -> Result<zeus_dynamic::FuzzReport, String> {
    let total_start = std::time::Instant::now();
    let prep = prepare_fast_rehost(analysis, cfg)?;
    let unique_id = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let temp_path = std::env::temp_dir().join(format!(
        "hoz-fast-rehost-{}-{unique_id}",
        std::process::id()
    ));
    let _guard = TempDirGuard(temp_path.clone());
    let protocol_id = zeus_dynamic::protocol_id(cfg.protocol);
    let (arg_buf_va, ptr_reg, len_reg) = match &cfg.delivery {
        FuzzInputDelivery::MemoryBuffer {
            buf_addr,
            ptr_reg,
            len_reg,
            ..
        }
        | FuzzInputDelivery::Hybrid {
            buf_addr,
            ptr_reg,
            len_reg,
            ..
        } => (Some(*buf_addr), ptr_reg.clone(), len_reg.clone()),
        FuzzInputDelivery::MmioStream => (None, None, None),
    };
    let mut ram_ranges: Vec<(u64, u64)> = prep
        .fault_monitor
        .ram_ranges
        .iter()
        .map(|r| (r.start, r.end))
        .collect();
    if let Some(buf_va) = arg_buf_va {
        ram_ranges.push((buf_va, buf_va.saturating_add(1024)));
    }
    let fr_opts = FastRehostExportOptions {
        iterations: cfg.iterations,
        max_steps_per_iter: cfg.max_steps_per_iter,
        seed: cfg.seed,
        protocol_id,
        irq_vectors: prep.irq_handler_vas.clone(),
        irq_vector_nums: prep.irq_vector_nums.clone(),
        systick_va: prep.systick_va,
        irq_period_steps: prep
            .irq_schedule
            .as_ref()
            .map_or(250, |s| s.period_steps.clamp(50, 10_000) as u32),
        ram_ranges,
        flash_ranges: prep
            .fault_monitor
            .flash_ranges
            .iter()
            .map(|r| (r.start, r.end))
            .collect(),
        mmio_ranges: prep
            .fault_monitor
            .allowed_mmio_ranges
            .iter()
            .map(|r| (r.start, r.end))
            .collect(),
        stack_min: prep.fault_monitor.stack_min,
        stack_max: prep.fault_monitor.stack_max,
        initial_sp: prep.initial_sp,
        seed_inputs: prep.seed_inputs.clone(),
        whole_firmware: cfg.harness_va.is_none(),
        arg_buf_va,
        ptr_reg,
        len_reg,
        max_seconds: cfg.max_seconds.unwrap_or(0),
    };
    let export_opts = ExportCOptions {
        verify_compile: true,
        binary_name: Some("fuzz_engine".into()),
        function_filter: Some(vec![prep.entry_va]),
        expand_callees: true,
        mmio_models: Some(prep.learned_models.clone()),
        subsystem_mode: true,
        max_closure_functions: Some(max_closure.unwrap_or(2048)),
        fast_compile: true,
        fast_rehost: Some(fr_opts),
        ..ExportCOptions::default()
    };
    let export_rep = export_compilable_c_project(analysis, None, &temp_path, &export_opts)?;
    if export_rep.compile_ok != Some(true) {
        return Err(format!(
            "Fast-rehost C11 compilation failed: {:?}",
            export_rep.compile_stderr
        ));
    }
    let native = run_native_fuzz_engine(&temp_path.join("fuzz_engine"))?;
    let elapsed_ms = total_start.elapsed().as_millis().max(1) as u64;
    finalize_fast_rehost_report(analysis, cfg, &prep, native, elapsed_ms)
}

pub(crate) fn run_rehost_action(
    document: Option<&Document>,
    args: EcuArgs,
) -> Result<Value, String> {
    let (off, lim) = page_bounds(args.offset, args.limit)?;
    match args.action.as_str() {
        "rehost" => {
            let doc = document.ok_or("Open an ECU binary first for rehost.")?;
            let entry_va = args
                .location
                .as_deref()
                .map(|s| parse_va_text(&doc.analysis, s))
                .transpose()?;
            let stop_pcs = parse_va_list(&doc.analysis, args.stop_pcs.as_deref())?;
            let svd = load_svd(args.svd_path.as_deref())?;
            let initial_models = load_models_opt(args.models_path.as_deref())?;
            let irq_schedule = parse_irq_schedule(&doc.analysis, args.irq_vectors.as_deref())?;
            let cfg = RehostConfig {
                entry_va,
                stop_pcs,
                max_steps: args.max_steps.unwrap_or(25_000),
                svd,
                initial_models,
                irq_schedule,
                ..Default::default()
            };
            let report = rehost_firmware(&doc.analysis, &cfg)?;
            if let Some(out) = args.output_path.as_deref() {
                let out_path = Path::new(out);
                if out_path.extension().is_some_and(|e| e == "json") {
                    if let Some(parent) = out_path.parent().filter(|p| !p.as_os_str().is_empty()) {
                        std::fs::create_dir_all(parent).map_err(|e| e.to_string())?;
                    }
                    let txt = serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?;
                    std::fs::write(out_path, txt).map_err(|e| e.to_string())?;
                } else {
                    std::fs::create_dir_all(out_path).map_err(|e| e.to_string())?;
                    std::fs::write(
                        out_path.join("mmio_models.json"),
                        report.mmio_models.to_json()?,
                    )
                    .map_err(|e| e.to_string())?;
                    std::fs::write(
                        out_path.join("rehost_report.json"),
                        serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
                    )
                    .map_err(|e| e.to_string())?;
                }
            }
            Ok(json!({
                "backend": "zir_emu",
                "architecture": report.architecture,
                "entry_va": report.entry_va,
                "hex_entry_va": report.hex_entry_va,
                "stop_reason": report.stop_reason,
                "steps_executed": report.steps_executed,
                "unlifted_steps": report.unlifted_steps,
                "unique_edges": report.unique_edges,
                "covered_blocks": report.covered_blocks,
                "mmio_model_count": report.mmio_models.entries.len(),
                "mmio_models": report.mmio_models,
                "mmio_models_page": page_items(&report.mmio_models.entries, off, lim),
                "dma_injections_page": page_items(&report.dma_injections, off, lim),
                "irq_events_page": page_items(&report.irq_events, off, lim),
                "mmio_write_log_page": page_items(&report.mmio_write_log, off, lim),
                "final_registers": report.final_registers,
            }))
        }
        "mmio_models" => {
            if let Some(models) = load_models_opt(args.models_path.as_deref())? {
                return Ok(json!({
                    "architecture": models.architecture,
                    "device_name": models.device_name,
                    "total_models": models.entries.len(),
                    "entries_page": page_items(&models.entries, off, lim),
                    "dma_rings": models.dma_rings,
                }));
            }
            let doc = document.ok_or("Open an ECU binary or supply models_path.")?;
            let entry_va = args
                .location
                .as_deref()
                .map(|s| parse_va_text(&doc.analysis, s))
                .transpose()?;
            let svd = load_svd(args.svd_path.as_deref())?;
            let report = rehost_firmware(
                &doc.analysis,
                &RehostConfig {
                    entry_va,
                    max_steps: args.max_steps.unwrap_or(25_000),
                    svd,
                    ..Default::default()
                },
            )?;
            Ok(json!({
                "architecture": report.mmio_models.architecture,
                "device_name": report.mmio_models.device_name,
                "total_models": report.mmio_models.entries.len(),
                "entries_page": page_items(&report.mmio_models.entries, off, lim),
                "dma_rings": report.mmio_models.dma_rings,
            }))
        }
        "fuzz" => {
            let doc = document.ok_or("Open an ECU binary first for fuzz.")?;
            let protocol = args
                .protocol
                .as_deref()
                .map(FuzzProtocol::parse)
                .transpose()?
                .unwrap_or(FuzzProtocol::Uds);
            let boot_entry_va = args
                .location
                .as_deref()
                .map(|s| parse_va_text(&doc.analysis, s))
                .transpose()?;
            let harness_va = args
                .handler_va
                .as_ref()
                .map(|v| parse_va_val(&doc.analysis, v))
                .transpose()?;
            let boot_stop_pcs = parse_va_list(&doc.analysis, args.stop_pcs.as_deref())?;
            let svd = load_svd(args.svd_path.as_deref())?;
            let initial_models = load_models_opt(args.models_path.as_deref())?;
            let irq_schedule = parse_irq_schedule(&doc.analysis, args.irq_vectors.as_deref())?;

            let abi_regs = default_abi_arg_regs(doc.analysis.layout.architecture);
            let default_ptr = abi_regs[0];
            let default_len = abi_regs[1];
            let delivery = if let Some(buf_val) = args.buf_addr.as_ref() {
                let buf_addr = parse_va_val(&doc.analysis, buf_val)?;
                FuzzInputDelivery::Hybrid {
                    buf_addr,
                    max_len: 512,
                    ptr_reg: Some(args.ptr_reg.clone().unwrap_or_else(|| default_ptr.into())),
                    len_reg: Some(args.len_reg.clone().unwrap_or_else(|| default_len.into())),
                }
            } else if harness_va.is_some() {
                FuzzInputDelivery::Hybrid {
                    buf_addr: 0x2000_8000,
                    max_len: 512,
                    ptr_reg: Some(args.ptr_reg.clone().unwrap_or_else(|| default_ptr.into())),
                    len_reg: Some(args.len_reg.clone().unwrap_or_else(|| default_len.into())),
                }
            } else {
                FuzzInputDelivery::MmioStream
            };

            let whole_firmware_mode = harness_va.is_none()
                && args.stop_pcs.is_none()
                && matches!(delivery, FuzzInputDelivery::MmioStream);
            let cfg = FuzzConfig {
                boot_entry_va,
                boot_stop_pcs,
                boot_max_steps: 25_000,
                max_seconds: None,
                harness_va,
                protocol,
                delivery,
                packet_sequence: args.packet_sequence,
                iterations: args.iterations.unwrap_or(500).clamp(1, 200_000),
                max_steps_per_iter: args.max_steps.unwrap_or(20_000),
                max_call_depth: 24,
                seed: args.fuzz_seed.unwrap_or(0x5EED_F00D_2026_0007),
                svd,
                initial_models,
                irq_schedule,
                fault_monitor: fault_monitor_for_analysis(&doc.analysis),
                seed_inputs: Vec::new(),
                minimize_crashes: true,
                ttd_backslice_crashes: true,
            };
            let try_fast = args.fast_rehost
                || (whole_firmware_mode
                    && cfg.iterations >= 200
                    && supports_bare_metal_export(doc.analysis.layout.architecture));
            let (report, backend_used) = if try_fast {
                match run_compiled_fast_rehost(&doc.analysis, &cfg, args.max_closure) {
                    Ok(r) => (r, "fast_c11"),
                    Err(e) if args.fast_rehost => return Err(e),
                    Err(_) => (fuzz_ecu_firmware(&doc.analysis, &cfg)?, "zir_emu"),
                }
            } else {
                (fuzz_ecu_firmware(&doc.analysis, &cfg)?, "zir_emu")
            };

            let mut reproducers_written = Vec::new();
            if let Some(out) = args.output_path.as_deref() {
                let out_dir = Path::new(out);
                std::fs::create_dir_all(out_dir).map_err(|e| e.to_string())?;
                std::fs::write(
                    out_dir.join("fuzz_report.json"),
                    serde_json::to_string_pretty(&report).map_err(|e| e.to_string())?,
                )
                .map_err(|e| e.to_string())?;
                std::fs::write(
                    out_dir.join("mmio_models.json"),
                    report.mmio_models.to_json()?,
                )
                .map_err(|e| e.to_string())?;
                for f in &report.findings {
                    let bytes = decode_hex(&f.minimized_input_hex);
                    let bin_name = format!("crash_{}.bin", f.id);
                    std::fs::write(out_dir.join(&bin_name), &bytes).map_err(|e| e.to_string())?;
                    reproducers_written.push(bin_name);
                }
                if !report.findings.is_empty() {
                    let repro_dir = out_dir.join("repro_c11");
                    let repro_inputs: Vec<(String, Vec<u8>)> = report
                        .findings
                        .iter()
                        .map(|f| (format!("{}", f.id), decode_hex(&f.minimized_input_hex)))
                        .collect();
                    let _ = export_compilable_c_project(
                        &doc.analysis,
                        None,
                        &repro_dir,
                        &ExportCOptions {
                            verify_compile: false,
                            subsystem_mode: true,
                            function_filter: Some(vec![report.harness_va]),
                            expand_callees: true,
                            mmio_models: Some(report.mmio_models.clone()),
                            reproducer_inputs: repro_inputs,
                            ..ExportCOptions::default()
                        },
                    );
                }
            }

            Ok(json!({
                "backend": backend_used,
                "architecture": report.architecture,
                "protocol": report.protocol,
                "boot_entry_va": report.boot_entry_va,
                "harness_va": report.harness_va,
                "iterations_executed": report.iterations_executed,
                "elapsed_ms": report.elapsed_ms,
                "execs_per_sec": report.execs_per_sec,
                "corpus_size": report.corpus_size,
                "new_coverage_inputs": report.new_coverage_inputs,
                "unique_edges": report.unique_edges,
                "covered_blocks": report.covered_blocks,
                "total_crashes": report.total_crashes,
                "unique_crashes": report.unique_crashes,
                "findings": report.findings,
                "findings_page": page_items(&report.findings, off, lim),
                "mmio_models": report.mmio_models,
                "mmio_models_page": page_items(&report.mmio_models.entries, off, lim),
                "reproducers_written": reproducers_written,
            }))
        }
        "export_subsystem" => {
            let doc = document.ok_or("Open an ECU binary first for export_subsystem.")?;
            let out_dir = args
                .output_path
                .as_deref()
                .ok_or("Supply output_path (--output) for the recompiled C11 subsystem.")?;
            let mut roots = parse_va_list(&doc.analysis, args.location.as_deref())?;
            if let Some(hva) = args.handler_va.as_ref() {
                roots.push(parse_va_val(&doc.analysis, hva)?);
            }
            if roots.is_empty() && !args.harness_vectors.is_empty() {
                for v in &args.harness_vectors {
                    roots.push(v.function_va);
                }
            }
            if roots.is_empty() {
                roots.push(resolve_firmware_entry(&doc.analysis, None)?);
            }
            let function_filter = Some(roots.clone());
            let mmio_models = load_models_opt(args.models_path.as_deref())?;

            let mut mmio_symbols = BTreeMap::<u64, BTreeSet<String>>::new();
            if let Some(path) = args.svd_path.as_deref() {
                for row in svd_references(&doc.analysis, path, None)?.references {
                    mmio_symbols
                        .entry(row.instruction)
                        .or_default()
                        .insert(row.symbol);
                }
            }

            let options = ExportCOptions {
                verify_compile: true,
                binary_name: Some("subsystem".into()),
                function_filter,
                expand_callees: true,
                differential_vectors: args.harness_vectors.clone(),
                mmio_symbols,
                mmio_models: mmio_models.clone(),
                subsystem_mode: true,
                max_closure_functions: args.max_closure,
                native_fuzz_iters: args.native_fuzz_iters,
                reproducer_inputs: Vec::new(),
                fast_compile: args.fast_compile,
                ..ExportCOptions::default()
            };
            let report: ExportCReport =
                export_compilable_c_project(&doc.analysis, None, Path::new(out_dir), &options)?;
            let verify_count = args
                .verify_vectors
                .as_ref()
                .and_then(|v| {
                    v.as_u64()
                        .or_else(|| v.as_str().and_then(|s| s.parse::<u64>().ok()))
                })
                .map(|n| n as usize);
            let differential_parity = if let Some(count) = verify_count.filter(|&c| c > 0) {
                if report.compile_ok != Some(true) {
                    return Err(format!(
                        "Subsystem C11 compilation failed: {:?}",
                        report.compile_stderr
                    ));
                }
                let entry = roots[0];
                let bin_path = {
                    let exe = Path::new(out_dir).join("subsystem.exe");
                    if cfg!(windows) && exe.exists() {
                        exe
                    } else {
                        Path::new(out_dir).join("subsystem")
                    }
                };
                Some(run_stream_differential_parity(
                    &doc.analysis,
                    entry,
                    &bin_path,
                    &report.register_slots,
                    mmio_models.as_ref(),
                    count,
                )?)
            } else {
                None
            };

            Ok(json!({
                "output_dir": report.output_dir,
                "architecture": report.architecture,
                "endian": report.endian,
                "files": report.files,
                "subsystem_closure_count": report.subsystem_closure_count,
                "idiomatic_clean_count": report.idiomatic_clean_count,
                "runtime_assisted_count": report.runtime_assisted_count,
                "globals_bytes": report.globals_bytes,
                "entry_function": report.entry_function,
                "compile_checked": report.compile_checked,
                "compile_ok": report.compile_ok,
                "compile_stderr": report.compile_stderr,
                "harness_vectors_total": report.harness_vectors_total,
                "harness_vectors_passed": report.harness_vectors_passed,
                "differential_ok": report.differential_ok,
                "native_execs_per_sec": report.native_execs_per_sec,
                "mmio_models_embedded": report.mmio_models_embedded,
                "differential_parity": differential_parity,
                "functions_page": page_items(&report.functions, off, lim),
            }))
        }
        other => Err(format!("Unsupported rehost/fuzz action '{other}'.")),
    }
}

fn run_stream_differential_parity(
    analysis: &Analysis,
    entry_va: u64,
    binary_path: &Path,
    register_slots: &BTreeMap<String, usize>,
    mmio_models: Option<&MmioModelSet>,
    count: usize,
) -> Result<Value, String> {
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let norm_entry = if matches!(arch, Architecture::Arm | Architecture::Thumb) {
        entry_va & !1
    } else {
        entry_va
    };
    let arg_regs_all = default_abi_arg_regs(arch);
    let mut arg_specs: Vec<(&str, usize)> = Vec::with_capacity(arg_regs_all.len());
    for (idx, &name) in arg_regs_all.iter().enumerate() {
        if idx < 2 {
            arg_specs.push((name, register_slots.get(name).copied().unwrap_or(idx)));
        } else if let Some(&slot) = register_slots.get(name) {
            arg_specs.push((name, slot));
        }
    }
    let arg_names: Vec<&str> = arg_specs.iter().map(|(n, _)| *n).collect();
    let ptr_shapes = detect_pointer_arg_shapes(analysis, norm_entry, &arg_names);
    let is_ptr: Vec<bool> = ptr_shapes.iter().map(|&(p, _)| p).collect();
    let has_ptr = is_ptr.iter().any(|&b| b);
    let has_2level = ptr_shapes.iter().any(|&(_, l2)| l2);
    let ret_reg = match arch {
        Architecture::TriCore => "d2",
        Architecture::PowerPc32 | Architecture::PowerPcVle => "r3",
        Architecture::Rh850 => "r10",
        Architecture::Arm64 => "x0",
        Architecture::TiC28x => "acc",
        _ => "r0",
    };
    let out_reg_names: Vec<&str> = match arch {
        Architecture::TriCore => vec!["d2", "d3"],
        Architecture::PowerPc32 | Architecture::PowerPcVle => vec!["r3", "r4"],
        Architecture::Rh850 => vec!["r10"],
        Architecture::Arm64 => vec!["x0", "x1"],
        Architecture::TiC28x => vec!["acc", "r0h", "p"],
        _ => vec!["r0", "r1"],
    };
    let out_slots: Vec<usize> = out_reg_names
        .iter()
        .map(|name| register_slots.get(*name).copied().unwrap_or(0))
        .collect();

    let mut emu = ZirEmulator::new(arch, endian)
        .with_address_space(AddressSpace::from_source(
            analysis.bytes.clone(),
            &analysis.layout,
        ))
        .with_max_steps(200_000);
    emu.enable_function_cache(true);
    if let Some(models) = mmio_models {
        emu.set_mmio_engine(Some(MmioRuntimeEngine::new(MmioSynthesisConfig {
            initial_models: Some(models.clone()),
            auto_synthesize: false,
            detect_dma_rings: false,
            architecture: arch,
            endian,
            ..Default::default()
        })));
    }
    let snap = emu.freeze_cow_snapshot();

    let mut child = Command::new(binary_path)
        .arg("--diff-stream")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .map_err(|e| format!("Failed to spawn {}: {e}", binary_path.display()))?;
    let mut stdin = child.stdin.take().ok_or("Missing child stdin")?;
    let mut reader = BufReader::new(child.stdout.take().ok_or("Missing child stdout")?);

    let mut seed: u64 = 0xD1FF_2026_0001_CAFE;
    let mut next_u64 = || {
        seed = seed.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = seed;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    };

    let mut passed = 0usize;
    let mut clean_return_passed = 0usize;
    let mut identical_stop_passed = 0usize;
    let mut mismatches = Vec::new();
    let buf_addr = 0x2000_8000u64;
    let buf_addr2 = 0x2000_8080u64;
    let buf_l2_addr = 0x2000_8100u64;
    let out_addr = 0x2000_8200u64;
    let out_len = 16usize;

    for i in 0..count {
        let mut mem_in = [0u8; 64];
        let mut mem_in2 = [0u8; 64];
        let mut mem_l2 = [0u8; 64];
        for b in &mut mem_in {
            *b = (next_u64() & 0xFF) as u8;
        }
        for b in &mut mem_in2 {
            *b = (next_u64() & 0xFF) as u8;
        }
        for b in &mut mem_l2 {
            *b = (next_u64() & 0xFF) as u8;
        }
        if has_2level {
            for w in 0..8usize {
                let target = (buf_l2_addr + ((w * 8) as u64 & 0x20)) as u32;
                let bytes = match endian {
                    zeus_core::arch::Endian::Little => target.to_le_bytes(),
                    zeus_core::arch::Endian::Big => target.to_be_bytes(),
                };
                mem_in[w * 8..w * 8 + 4].copy_from_slice(&bytes);
                mem_in2[w * 8..w * 8 + 4].copy_from_slice(&bytes);
                let len_w = ((next_u64() % 17) as u32) & 0x1F;
                let len_bytes = match endian {
                    zeus_core::arch::Endian::Little => len_w.to_le_bytes(),
                    zeus_core::arch::Endian::Big => len_w.to_be_bytes(),
                };
                mem_in[w * 8 + 4..w * 8 + 8].copy_from_slice(&len_bytes);
                mem_in2[w * 8 + 4..w * 8 + 8].copy_from_slice(&len_bytes);
            }
        }
        let mut arg_vals = Vec::with_capacity(arg_specs.len());
        if !has_ptr {
            for k in 0..arg_specs.len() {
                let v = match k {
                    0 => match i {
                        0 => 0,
                        1 => 1,
                        2 => 0xFFFF_FFFF,
                        3 => 0x7FFF_FFFF,
                        4 => 0x8000_0000,
                        _ => next_u64() & 0xFFFF_FFFF,
                    },
                    1 => match i {
                        0 => 0,
                        1 => 1,
                        2 => 8,
                        _ => next_u64() & 0xFFFF_FFFF,
                    },
                    _ => match i {
                        0 => 0,
                        1 => 1,
                        _ => next_u64() & 0xFFFF_FFFF,
                    },
                };
                arg_vals.push(v);
            }
        } else {
            let mut ptr_idx = 0usize;
            let mut prev_was_ptr = false;
            for &slot_is_ptr in &is_ptr {
                if slot_is_ptr {
                    let addr = if ptr_idx == 0 { buf_addr } else { buf_addr2 };
                    ptr_idx += 1;
                    prev_was_ptr = true;
                    arg_vals.push(addr);
                } else if prev_was_ptr {
                    prev_was_ptr = false;
                    let len = match i {
                        0 => 0,
                        1 => 1,
                        2 => 8,
                        3 => 16,
                        4 => 32,
                        _ => next_u64() % 33,
                    };
                    arg_vals.push(len);
                } else {
                    prev_was_ptr = false;
                    let scalar = match i {
                        0 => 0,
                        1 => 1,
                        2 => 0xFFFF_FFFF,
                        3 => 0x7FFF_FFFF,
                        4 => 0x8000_0000,
                        _ => next_u64() & 0xFFFF_FFFF,
                    };
                    arg_vals.push(scalar);
                }
            }
        }
        let mem_hex = encode_hex_bytes(&mem_in);
        let mem_hex2 = encode_hex_bytes(&mem_in2);
        let mem_l2_hex = encode_hex_bytes(&mem_l2);

        emu.restore_cow_snapshot(&snap, &[]);
        for ((name, _), &val) in arg_specs.iter().zip(&arg_vals) {
            emu.set_reg(name, val);
        }
        emu.seed_memory(buf_addr, &mem_in);
        emu.seed_memory(buf_addr2, &mem_in2);
        emu.seed_memory(buf_l2_addr, &mem_l2);
        let emu_res = emu.run_with_analysis(analysis, norm_entry, 24)?;
        let emu_stop_code: u32 = match emu_res.stop_reason {
            zeus_dynamic::EmuStopReason::Returned(_) => 0,
            zeus_dynamic::EmuStopReason::StepLimitReached => 2,
            zeus_dynamic::EmuStopReason::UnresolvedBranch(_) => 3,
            _ => 1,
        };
        let emu_ret = emu_res
            .final_state
            .registers
            .get(ret_reg)
            .copied()
            .unwrap_or(emu_res.return_value);
        let emu_out_regs: Vec<u64> = out_reg_names
            .iter()
            .map(|r| emu_res.final_state.registers.get(*r).copied().unwrap_or(0))
            .collect();
        let emu_out_mem = emu.read_memory(out_addr, out_len);
        let emu_mmio_writes = emu_res.mmio_write_log;

        use std::fmt::Write as _;
        let mut req = String::new();
        let _ = write!(req, "R 30d40 {:x} {}", norm_entry, arg_specs.len());
        for ((_, slot), &val) in arg_specs.iter().zip(&arg_vals) {
            let _ = write!(req, " {slot}={val:x}");
        }
        let _ = write!(
            req,
            " 3 {buf_addr:x}={mem_hex} {buf_addr2:x}={mem_hex2} {buf_l2_addr:x}={mem_l2_hex} {}",
            out_slots.len()
        );
        for s in &out_slots {
            let _ = write!(req, " {s}");
        }
        let _ = writeln!(req, " {out_addr:x} {out_len}");
        stdin
            .write_all(req.as_bytes())
            .map_err(|e| format!("Write diff-stream: {e}"))?;
        stdin
            .flush()
            .map_err(|e| format!("Flush diff-stream: {e}"))?;

        let mut line = String::new();
        reader
            .read_line(&mut line)
            .map_err(|e| format!("Read diff-stream: {e}"))?;
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() < 3 + out_slots.len() + 2 || parts[0] != "OK" {
            mismatches.push(json!({"iter": i, "error": format!("Bad response: {line}")}));
            continue;
        }
        let c_code = parts[1].parse::<u32>().unwrap_or(1);
        let clean_return = emu_stop_code == 0 && c_code == 0;
        let identical_stop =
            emu_stop_code != 0 && emu_stop_code == c_code && matches!(c_code, 2 | 3);
        let _c_ret = u64::from_str_radix(parts[2], 16).unwrap_or(0);
        let mut reg_match = clean_return || identical_stop;
        if !reg_match && mismatches.len() < 8 {
            mismatches.push(json!({
                "iter": i,
                "c_failed": c_code != 0,
                "c_stop_code": c_code,
                "emu_stop_code": emu_stop_code,
                "line": line.trim(),
            }));
        }
        for (ri, &exp) in emu_out_regs.iter().enumerate() {
            let got = u64::from_str_radix(parts[3 + ri], 16).unwrap_or(u64::MAX);
            if got != exp {
                reg_match = false;
                if mismatches.len() < 8 {
                    mismatches.push(json!({
                        "iter": i,
                        "reg": out_reg_names[ri],
                        "emu": format!("0x{exp:X}"),
                        "c11": format!("0x{got:X}"),
                    }));
                }
            }
        }
        let mem_idx = 3 + out_slots.len();
        let c_mem = if parts[mem_idx] == "-" {
            Vec::new()
        } else {
            decode_hex(parts[mem_idx])
        };
        let mem_match = c_mem == emu_out_mem;
        if !mem_match && mismatches.len() < 8 {
            mismatches.push(json!({
                "iter": i,
                "mem_mismatch": true,
                "emu": encode_hex_bytes(&emu_out_mem),
                "c11": parts[mem_idx],
            }));
        }
        let mmio_field = parts[mem_idx + 1];
        let mut mmio_parts = mmio_field.split(',');
        let c_mmio_cnt = mmio_parts
            .next()
            .and_then(|s| s.parse::<usize>().ok())
            .unwrap_or(0);
        let mut mmio_match = c_mmio_cnt == emu_mmio_writes.len();
        if !mmio_match && mismatches.len() < 8 {
            mismatches.push(json!({
                "iter": i,
                "mmio_count_mismatch": true,
                "emu_count": emu_mmio_writes.len(),
                "c11_count": c_mmio_cnt,
            }));
        }
        if mmio_match {
            for (wi, w) in emu_mmio_writes.iter().enumerate() {
                if let Some(tok) = mmio_parts.next() {
                    let expected = format!("{:x}:{}:{:x}", w.address, w.width, w.value);
                    if tok != expected {
                        mmio_match = false;
                        if mismatches.len() < 8 {
                            mismatches.push(json!({
                                "iter": i,
                                "mmio_idx": wi,
                                "emu": expected,
                                "c11": tok,
                            }));
                        }
                    }
                }
            }
        }
        if reg_match && mem_match && mmio_match {
            let _ = emu_ret;
            passed += 1;
            if clean_return {
                clean_return_passed += 1;
            } else {
                identical_stop_passed += 1;
            }
        }
    }
    drop(stdin);
    let _ = child.wait();

    Ok(json!({
        "verified": count,
        "passed": passed,
        "clean_return_passed": clean_return_passed,
        "identical_stop_passed": identical_stop_passed,
        "bit_exact": passed == count,
        "parity_pct": (passed as f64) * 100.0 / (count.max(1) as f64),
        "mismatches": mismatches,
    }))
}

fn decode_hex(s: &str) -> Vec<u8> {
    let bytes = s.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    for chunk in bytes.as_chunks::<2>().0 {
        if let Ok(text) = std::str::from_utf8(chunk.as_slice())
            && let Ok(b) = u8::from_str_radix(text, 16)
        {
            out.push(b);
        }
    }
    out
}

fn encode_hex_bytes(bytes: &[u8]) -> String {
    use std::fmt::Write as _;
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        let _ = write!(out, "{b:02x}");
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Arc;
    use zeus_core::arch::{Endian, RawOptions};

    #[test]
    fn detects_thumb_pointer_vs_scalar_arg_slots() {
        // Function @ 0x0800_0000: ldrb r3, [r0]; add r0, r0, r1; bx lr -> arg0 is pointer, arg1/arg2 scalar.
        let code: Vec<u8> = vec![
            0x03, 0x78, // ldrb r3, [r0]
            0x08, 0x44, // add r0, r1
            0x70, 0x47, // bx lr
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analyze thumb pointer fn");
        let flags = detect_pointer_arg_slots(&analysis, 0x0800_0000, &["r0", "r1", "r2"]);
        assert_eq!(flags, vec![true, false, false]);
    }

    #[test]
    fn detects_two_level_pointer_dereference_in_thumb_object_graph() {
        // ldr r3, [r0, #0]; ldr r0, [r3, #0]; bx lr -> arg0 is 2-level pointer, arg1 scalar.
        let code: Vec<u8> = vec![
            0x03, 0x68, // ldr r3, [r0]
            0x18, 0x68, // ldr r0, [r3]
            0x70, 0x47, // bx lr
        ];
        let analysis = Analysis::analyze(
            Arc::from(code),
            None,
            Some(RawOptions {
                architecture: Architecture::Thumb,
                base: 0x0800_0000,
                endian: Some(Endian::Little),
            }),
        )
        .expect("analyze thumb 2-level pointer fn");
        let shapes = detect_pointer_arg_shapes(&analysis, 0x0800_0000, &["r0", "r1"]);
        assert_eq!(shapes, vec![(true, true), (false, false)]);
    }
}
