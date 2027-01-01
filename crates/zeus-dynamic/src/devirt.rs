#![forbid(unsafe_code)]
//! Trace-Guided VM Devirtualization Pipeline for bytecode-interpreted and threaded-dispatch VMs.
//!
//! Pipeline:
//! 1. Automatic VM structure detection (dispatcher PCs, handler jump targets, `vPC` & `vSP`)
//! 2. Concrete+symbolic shadow unrolling over `ZirFunction` guided by execution traces:
//!    - Input-register taint seeding (`x0..x7` / `rdi,rsi,rdx,rcx,r8,r9`)
//!    - Concrete-address VM stack store-to-load forwarding
//!    - Immutable bytecode/rodata constant folding (eliminates fetch/decode/rolling-key noise)
//!    - Backward dependency slicing from return value & tainted branch points
//! 3. Multi-trace CFG reconstruction along diverging tainted branches
//! 4. SSA + `opt::optimize` + `deobf::deobfuscate_function` (collapsing MBA handlers & dead ops)
//! 5. Behavioral equivalence verification via `ZirEmulator` (`devirt_ret == orig_ret`, `unlifted_steps == 0`)

use crate::emu::{EmuStopReason, ZirEmulator, canonical_reg, lift_analysis_function};
use crate::trace::{ExecutionTrace, analyze_trace_hotspots, record_function_trace};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::analysis::Analysis;
use zeus_core::arch::Architecture;
use zeus_core::memory::AddressSpace;
use zeus_ir::arm64::{Condition as Arm64Cond, FlagOperation as Arm64FlagOp};
use zeus_ir::deobf::{DeobfConfig, DeobfReport, deobfuscate_function, lower_ssa_for_fusion};
use zeus_ir::smt::{BvExpr, BvPred, find_model};
use zeus_ir::x86::{Condition as X86Cond, FlagOperation as X86FlagOp};
use zeus_ir::{Op, Space, VarNode, ZirBlock, ZirFunction, ZirInsn, optimize, to_ssa};

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VmLayerReport {
    pub layer_index: usize,
    pub function_addr: u64,
    pub dispatcher_pcs: Vec<u64>,
    pub vpc_register: Option<String>,
    pub vsp_register: Option<String>,
    pub rolling_key_detected: bool,
    pub rolling_key_updates: usize,
    pub handlers_recovered: usize,
    pub dead_ops_eliminated: usize,
    pub surviving_insns: usize,
}

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct VmStructureReport {
    pub dispatcher_pcs: Vec<u64>,
    pub vpc_register: Option<String>,
    pub vsp_register: Option<String>,
    pub handler_count: usize,
    pub unique_handlers: Vec<u64>,
    pub total_trace_steps: usize,
    pub surviving_slice_insns: usize,
    pub noise_reduction_ratio: f64,
    #[serde(default)]
    pub layers_peeled: usize,
    #[serde(default)]
    pub layer_reports: Vec<VmLayerReport>,
    #[serde(default)]
    pub rolling_key_detected: bool,
    #[serde(default)]
    pub rolling_key_updates: usize,
    #[serde(default)]
    pub dead_junk_ops_eliminated: usize,
    #[serde(default)]
    pub converged: bool,
    #[serde(default)]
    pub threaded_dispatch_detected: bool,
    #[serde(default)]
    pub threaded_handler_sites: Vec<u64>,
    #[serde(default)]
    pub vtil_context_stores_pruned: usize,
    #[serde(default)]
    pub virtual_cfg_blocks: usize,
    #[serde(default)]
    pub synthesized_handlers: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct EquivalenceCheck {
    pub trace_id: String,
    pub input_regs: BTreeMap<String, u64>,
    pub original_return: u64,
    pub devirt_return: u64,
    pub matched: bool,
    pub unlifted_steps: u64,
    #[serde(default)]
    pub is_held_out: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DevirtResult {
    pub vm_structure: VmStructureReport,
    pub devirt_zir: ZirFunction,
    pub deobf_report: DeobfReport,
    pub equivalence_checks: Vec<EquivalenceCheck>,
    pub all_equivalent: bool,
}

#[derive(Clone, Debug)]
struct BranchPoint {
    pc: u64,
    vpc_val: Option<u64>,
    cond: VarNode,
    taken: bool,
    emitted_idx: usize,
}

#[derive(Clone, Debug)]
struct DiscoveredCallee {
    target: u64,
    arg_regs: BTreeMap<String, u64>,
    ram_chunks: Vec<(u64, Vec<u8>)>,
}

#[derive(Clone, Debug)]
struct SlicedTrace {
    trace_id: String,
    input_regs: BTreeMap<String, u64>,
    original_return: u64,
    insns: Vec<ZirInsn>,
    branches: Vec<BranchPoint>,
    ret_var: VarNode,
    raw_steps: usize,
    discovered_callees: Vec<DiscoveredCallee>,
}

/// Detect VM dispatcher PCs, handler targets, rolling keys, and `vPC`/`vSP` registers from traces.
pub fn detect_vm_structure(traces: &[ExecutionTrace], arch: Architecture) -> VmStructureReport {
    let mut dispatcher_set = BTreeSet::new();
    let mut handler_set = BTreeSet::new();
    let mut total_steps = 0usize;
    let mut reg_deltas: BTreeMap<String, Vec<i64>> = BTreeMap::new();
    let mut mem_read_bases: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();
    let mut handler_hits = 0usize;
    let mut xor_mul_reg_updates: BTreeMap<String, usize> = BTreeMap::new();
    let mut reg_val_history: BTreeMap<String, Vec<u64>> = BTreeMap::new();
    let mut indirect_site_targets: BTreeMap<u64, BTreeSet<u64>> = BTreeMap::new();

    let sp_name = match arch {
        Architecture::X86_64 => "rsp",
        Architecture::X86 => "esp",
        _ => "sp",
    };

    for trace in traces {
        total_steps += trace.events.len();
        let hotspots = analyze_trace_hotspots(trace);
        for &(from_pc, to_pc) in &trace.indirect_targets {
            indirect_site_targets
                .entry(from_pc)
                .or_default()
                .insert(to_pc);
        }
        for (pc, targets) in &hotspots.hot_indirect_branches {
            for &t in targets {
                indirect_site_targets.entry(*pc).or_default().insert(t);
            }
            if targets.len() >= 2 {
                dispatcher_set.insert(*pc);
                for &t in targets {
                    handler_set.insert(t);
                }
            }
        }
        for ev in &trace.events {
            if matches!(ev.op.as_str(), "BranchInd" | "branch_ind")
                && let Some(bt) = ev.branch_target
            {
                indirect_site_targets.entry(ev.pc).or_default().insert(bt);
            }
        }
        // Fallback: if a dispatcher used a switch/if-else chain instead of indirect jump,
        // detect high-frequency loop headers from hot_pcs.
        if dispatcher_set.is_empty() && indirect_site_targets.len() < 3 {
            for &(pc, count) in hotspots.hot_pcs.iter().take(4) {
                if count >= 3 {
                    dispatcher_set.insert(pc);
                }
            }
        }

        let mut prev_snap: Option<&BTreeMap<String, u64>> = None;
        for ev in &trace.events {
            if dispatcher_set.contains(&ev.pc) || indirect_site_targets.contains_key(&ev.pc) {
                handler_hits += 1;
            }
            if let Some(maddr) = ev.mem_addr
                && !ev.is_mem_write
            {
                mem_read_bases.entry(ev.pc).or_default().insert(maddr);
            }
            if (ev.op.eq_ignore_ascii_case("xor") || ev.op.eq_ignore_ascii_case("mul"))
                && let Some(dst) = ev.dst_reg.as_deref()
            {
                let canon = canonical_reg(arch, dst);
                if canon != sp_name && canon != "nzcv" && canon != "x86_flags" {
                    *xor_mul_reg_updates.entry(canon.clone()).or_default() += 1;
                    if let Some(v) = ev.dst_val {
                        reg_val_history.entry(canon).or_default().push(v);
                    }
                }
            }
            if !ev.regs_snapshot.is_empty() {
                if let Some(prev) = prev_snap {
                    for (r, &v) in &ev.regs_snapshot {
                        if r == sp_name || r == "nzcv" || r == "x86_flags" {
                            continue;
                        }
                        if let Some(&pv) = prev.get(r)
                            && v != pv
                        {
                            let diff = (v as i128 - pv as i128).clamp(-4096, 4096) as i64;
                            reg_deltas.entry(r.clone()).or_default().push(diff);
                        }
                    }
                }
                prev_snap = Some(&ev.regs_snapshot);
            }
        }
    }

    // Score vPC candidate: small positive strides (1..=16) most frequently
    let vpc_register = reg_deltas
        .iter()
        .filter_map(|(r, diffs)| {
            let pos_small = diffs.iter().filter(|&&d| (1..=16).contains(&d)).count();
            (pos_small >= 2).then_some((pos_small, r.clone()))
        })
        .max_by_key(|(c, _)| *c)
        .map(|(_, r)| r);

    // Score vSP candidate: symmetric small +/- strides (e.g. +4/-4 or +8/-8 or +1/-1)
    let vsp_register = reg_deltas
        .iter()
        .filter(|(r, _)| Some((*r).as_str()) != vpc_register.as_deref())
        .filter_map(|(r, diffs)| {
            let inc = diffs.iter().filter(|&&d| matches!(d, 1 | 4 | 8)).count();
            let dec = diffs.iter().filter(|&&d| matches!(d, -1 | -4 | -8)).count();
            (inc >= 1 && dec >= 1).then_some((inc + dec, r.clone()))
        })
        .max_by_key(|(c, _)| *c)
        .map(|(_, r)| r);

    // Rolling-key detection: non-vPC/non-vSP register repeatedly transformed by XOR/MUL
    // alongside bytecode/table reads in a dispatcher loop.
    let mut rolling_key_updates = 0usize;
    for (r, cnt) in &xor_mul_reg_updates {
        if Some(r.as_str()) == vpc_register.as_deref()
            || Some(r.as_str()) == vsp_register.as_deref()
        {
            continue;
        }
        let distinct = reg_val_history.get(r).map_or(0, |vals| {
            vals.iter().copied().collect::<BTreeSet<_>>().len()
        });
        if *cnt >= 2 && distinct >= 2 {
            rolling_key_updates += *cnt;
        }
    }
    if rolling_key_updates == 0 && !dispatcher_set.is_empty() && !mem_read_bases.is_empty() {
        for (r, diffs) in &reg_deltas {
            if Some(r.as_str()) == vpc_register.as_deref()
                || Some(r.as_str()) == vsp_register.as_deref()
            {
                continue;
            }
            let non_unit = diffs.iter().filter(|&&d| d.abs() > 16).count();
            if non_unit >= 3 {
                rolling_key_updates += non_unit;
            }
        }
    }
    let threaded_dispatch_detected = indirect_site_targets.len() >= 3;
    let threaded_handler_sites: Vec<u64> = if threaded_dispatch_detected {
        for (&site_pc, targets) in &indirect_site_targets {
            dispatcher_set.insert(site_pc);
            for &t in targets {
                handler_set.insert(t);
            }
        }
        indirect_site_targets.keys().copied().collect()
    } else {
        Vec::new()
    };

    let rolling_key_detected =
        (!dispatcher_set.is_empty() || handler_hits >= 2) && rolling_key_updates >= 2;

    VmStructureReport {
        dispatcher_pcs: dispatcher_set.into_iter().collect(),
        vpc_register,
        vsp_register,
        handler_count: handler_hits,
        unique_handlers: handler_set.into_iter().collect(),
        total_trace_steps: total_steps,
        surviving_slice_insns: 0,
        noise_reduction_ratio: 0.0,
        layers_peeled: 1,
        layer_reports: Vec::new(),
        rolling_key_detected,
        rolling_key_updates,
        dead_junk_ops_eliminated: 0,
        converged: false,
        threaded_dispatch_detected,
        threaded_handler_sites,
        vtil_context_stores_pruned: 0,
        virtual_cfg_blocks: 0,
        synthesized_handlers: 0,
    }
}

/// Devirtualize a VM-obfuscated function using one or more recorded/imported execution traces.
pub fn devirtualize_from_traces(
    analysis: &Analysis,
    function_addr: u64,
    traces: &[ExecutionTrace],
    input_reg_names: Option<&[String]>,
    deobf_cfg: &DeobfConfig,
) -> Result<DevirtResult, String> {
    devirtualize_from_traces_layered(
        analysis,
        function_addr,
        traces,
        &[],
        input_reg_names,
        deobf_cfg,
        4,
    )
}

/// Devirtualize a VM-obfuscated function from traces and verify behavioral equivalence on both
/// those traces and any additional held-out `extra_verify_inputs`.
pub fn devirtualize_from_traces_verified(
    analysis: &Analysis,
    function_addr: u64,
    traces: &[ExecutionTrace],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    input_reg_names: Option<&[String]>,
    deobf_cfg: &DeobfConfig,
) -> Result<DevirtResult, String> {
    devirtualize_from_traces_layered(
        analysis,
        function_addr,
        traces,
        extra_verify_inputs,
        input_reg_names,
        deobf_cfg,
        4,
    )
}

/// Multi-layer / nested VM devirtualization from recorded traces with configurable `max_layers`.
pub fn devirtualize_from_traces_layered(
    analysis: &Analysis,
    function_addr: u64,
    traces: &[ExecutionTrace],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    input_reg_names: Option<&[String]>,
    deobf_cfg: &DeobfConfig,
    max_layers: usize,
) -> Result<DevirtResult, String> {
    if traces.is_empty() {
        return Err("Provide at least one execution trace for devirtualization.".into());
    }

    let arch = analysis.layout.architecture;
    let vm_structure = detect_vm_structure(traces, arch);
    let default_inputs = default_abi_input_regs(arch, analysis.layout.format);
    let tainted_regs: Vec<String> = match input_reg_names {
        Some(list) if !list.is_empty() => list.iter().map(|r| canonical_reg(arch, r)).collect(),
        _ => default_inputs.iter().map(|&r| r.to_owned()).collect(),
    };

    let max_l = max_layers.clamp(1, 8);
    let func = lift_analysis_function(analysis, function_addr)?;
    let vpc_reg = vm_structure.vpc_register.as_deref();
    let mut sliced_traces = Vec::with_capacity(traces.len());
    for trace in traces {
        if deobf_cfg
            .deadline
            .is_some_and(|dl| std::time::Instant::now() >= dl)
        {
            return Err("devirt timed out before completion (deadline exceeded).".into());
        }
        sliced_traces.push(shadow_slice_trace_with_options_and_deadline(
            analysis,
            &func,
            trace,
            &tainted_regs,
            vpc_reg,
            &[],
            max_l > 1,
            deobf_cfg.deadline,
        )?);
    }

    devirtualize_nested_from_slices(
        analysis,
        function_addr,
        &func,
        &sliced_traces,
        extra_verify_inputs,
        deobf_cfg,
        vm_structure,
        max_l,
        false,
        8,
    )
}

fn devirtualize_from_slices(
    analysis: &Analysis,
    function_addr: u64,
    func: &ZirFunction,
    sliced_traces: &[SlicedTrace],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    deobf_cfg: &DeobfConfig,
    mut vm_structure: VmStructureReport,
) -> Result<DevirtResult, String> {
    let arch = analysis.layout.architecture;
    let raw_total: usize = sliced_traces.iter().map(|s| s.raw_steps).sum();
    let reader = |addr: u64, len: usize| -> Option<Vec<u8>> {
        let sec = analysis.layout.section(addr)?;
        if sec.writable {
            return None;
        }
        let off = analysis.layout.file_offset(addr)?;
        analysis
            .bytes
            .get(off..off.saturating_add(len))
            .map(|s| s.to_vec())
    };

    let mut chosen_zir: Option<(ZirFunction, DeobfReport)> = None;
    if let Some(mut loop_zir) = try_build_virtual_loop_cfg(&func.name, arch, sliced_traces) {
        to_ssa(&mut loop_zir);
        optimize(&mut loop_zir);
        let loop_report = deobfuscate_function(&mut loop_zir, deobf_cfg, Some(&reader));
        optimize(&mut loop_zir);
        let (_, matched_all) = verify_devirt_equivalence(
            analysis,
            function_addr,
            func,
            &loop_zir,
            sliced_traces,
            &[],
            false,
        );
        if matched_all {
            chosen_zir = Some((loop_zir, loop_report));
        }
    }

    let (mut devirt_zir, deobf_report) = if let Some(pair) = chosen_zir {
        pair
    } else {
        let mut dag_zir = merge_sliced_traces(&func.name, arch, sliced_traces);
        to_ssa(&mut dag_zir);
        optimize(&mut dag_zir);
        let rep = deobfuscate_function(&mut dag_zir, deobf_cfg, Some(&reader));
        optimize(&mut dag_zir);
        (dag_zir, rep)
    };

    let vtil_pruned = prune_vtil_context_stores(&mut devirt_zir, arch);
    let surviving = devirt_zir.instruction_count();
    vm_structure.surviving_slice_insns = surviving;
    vm_structure.dead_junk_ops_eliminated = deobf_report.dead_junk_ops_eliminated;
    vm_structure.vtil_context_stores_pruned = vtil_pruned;
    vm_structure.virtual_cfg_blocks = devirt_zir.blocks.len();
    if raw_total > 0 {
        vm_structure.noise_reduction_ratio = 1.0
            - (surviving as f64 / (raw_total as f64 / sliced_traces.len().max(1) as f64)).min(1.0);
    }

    let (mut equivalence_checks, mut all_equivalent) = verify_devirt_equivalence(
        analysis,
        function_addr,
        func,
        &devirt_zir,
        sliced_traces,
        extra_verify_inputs,
        true,
    );

    if (!all_equivalent
        || (surviving > 48
            && sliced_traces
                .iter()
                .all(|t| t.discovered_callees.is_empty())
            && devirt_zir.blocks.len() <= 2))
        && !sliced_traces.is_empty()
        && analysis.function(function_addr).is_some()
    {
        let mut reg_set = std::collections::BTreeSet::new();
        for st in sliced_traces {
            for r in st.input_regs.keys() {
                reg_set.insert(canonical_reg(arch, r));
            }
        }
        let input_regs: Vec<String> = reg_set.into_iter().collect();
        if !input_regs.is_empty() {
            let seed_inputs: Vec<Vec<u64>> = sliced_traces
                .iter()
                .map(|st| {
                    input_regs
                        .iter()
                        .map(|r| {
                            st.input_regs
                                .iter()
                                .find(|(k, _)| canonical_reg(arch, k) == *r)
                                .map(|(_, &v)| v)
                                .unwrap_or(0)
                        })
                        .collect()
                })
                .collect();
            let widths: &[u16] = if sliced_traces
                .iter()
                .all(|t| t.original_return <= u64::from(u32::MAX))
            {
                &[4, 8]
            } else {
                &[8, 4]
            };
            let synth_cfg = crate::handler_synth::SynthConfig::default();
            for &w in widths {
                if let Some(synth) = crate::handler_synth::synthesize_function_from_emulator(
                    analysis,
                    function_addr,
                    &input_regs,
                    &seed_inputs,
                    w,
                    &synth_cfg,
                ) && synth.verification_passed
                {
                    let (synth_checks, synth_all_eq) = verify_devirt_equivalence(
                        analysis,
                        function_addr,
                        func,
                        &synth.function,
                        sliced_traces,
                        extra_verify_inputs,
                        true,
                    );
                    if synth_all_eq
                        && (!all_equivalent
                            || synth.function.instruction_count() < devirt_zir.instruction_count())
                    {
                        devirt_zir = synth.function;
                        equivalence_checks = synth_checks;
                        all_equivalent = true;
                        vm_structure.synthesized_handlers += 1;
                        let new_surviving = devirt_zir.instruction_count();
                        vm_structure.surviving_slice_insns = new_surviving;
                        vm_structure.virtual_cfg_blocks = devirt_zir.blocks.len();
                        if raw_total > 0 {
                            vm_structure.noise_reduction_ratio = 1.0
                                - (new_surviving as f64
                                    / (raw_total as f64 / sliced_traces.len().max(1) as f64))
                                    .min(1.0);
                        }
                        break;
                    }
                }
            }
        }
    }

    Ok(DevirtResult {
        vm_structure,
        devirt_zir,
        deobf_report,
        equivalence_checks,
        all_equivalent,
    })
}

fn collect_call_targets_in_zir(func: &ZirFunction) -> Vec<u64> {
    let mut targets = BTreeSet::new();
    for block in &func.blocks {
        for insn in &block.insns {
            if matches!(insn.op, Op::Call)
                && let Some(t) = insn.inputs.first()
                && t.space == Space::Constant
            {
                targets.insert(t.offset);
            }
        }
    }
    targets.into_iter().collect()
}

fn has_embedded_vm_dispatcher(func: &ZirFunction) -> bool {
    let mut has_non_devirt_cycle = false;
    let mut cbranch_count = 0usize;
    for block in &func.blocks {
        for insn in &block.insns {
            if insn.op == Op::BranchInd {
                return true;
            }
            if insn.op == Op::CBranch {
                cbranch_count += 1;
            }
        }
        if block.successors.iter().any(|&s| s <= block.id) {
            let is_clean_devirt_loop = block.insns.last().is_some_and(|i| {
                i.note
                    .as_deref()
                    .is_some_and(|n| n == "devirt_loop_backedge")
            });
            if !is_clean_devirt_loop {
                has_non_devirt_cycle = true;
            }
        }
    }
    has_non_devirt_cycle && cbranch_count >= 3 && func.blocks.len() >= 4
}

#[allow(clippy::too_many_arguments)]
fn devirtualize_nested_from_slices(
    analysis: &Analysis,
    function_addr: u64,
    func: &ZirFunction,
    sliced_traces: &[SlicedTrace],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    deobf_cfg: &DeobfConfig,
    mut vm_structure: VmStructureReport,
    max_layers: usize,
    auto_explore_inner: bool,
    max_paths: usize,
) -> Result<DevirtResult, String> {
    let base = devirtualize_from_slices(
        analysis,
        function_addr,
        func,
        sliced_traces,
        &[],
        deobf_cfg,
        vm_structure.clone(),
    )?;

    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let default_inputs = default_abi_input_regs(arch, analysis.layout.format);
    let tainted_regs: Vec<String> = default_inputs.iter().map(|&r| r.to_owned()).collect();
    let reader = |addr: u64, len: usize| -> Option<Vec<u8>> {
        let sec = analysis.layout.section(addr)?;
        if sec.writable {
            return None;
        }
        let off = analysis.layout.file_offset(addr)?;
        analysis
            .bytes
            .get(off..off.saturating_add(len))
            .map(|s| s.to_vec())
    };

    let mut current_zir = base.devirt_zir;
    let mut deobf_report = base.deobf_report;
    let mut layer_reports = vec![VmLayerReport {
        layer_index: 1,
        function_addr,
        dispatcher_pcs: vm_structure.dispatcher_pcs.clone(),
        vpc_register: vm_structure.vpc_register.clone(),
        vsp_register: vm_structure.vsp_register.clone(),
        rolling_key_detected: vm_structure.rolling_key_detected,
        rolling_key_updates: vm_structure.rolling_key_updates,
        handlers_recovered: vm_structure
            .unique_handlers
            .len()
            .max(vm_structure.handler_count),
        dead_ops_eliminated: deobf_report.dead_junk_ops_eliminated,
        surviving_insns: current_zir.instruction_count(),
    }];

    let mut callee_pool: BTreeMap<u64, Vec<DiscoveredCallee>> = BTreeMap::new();
    for st in sliced_traces {
        for dc in &st.discovered_callees {
            callee_pool.entry(dc.target).or_default().push(dc.clone());
        }
    }

    let mut fused_targets: BTreeSet<u64> = BTreeSet::new();
    let mut inline_seq = 1usize;
    let mut converged = false;

    while layer_reports.len() < max_layers {
        if deobf_cfg
            .deadline
            .is_some_and(|dl| std::time::Instant::now() >= dl)
        {
            return Err("devirt timed out before completion (deadline exceeded).".into());
        }
        let call_targets = collect_call_targets_in_zir(&current_zir);
        let next_callee = call_targets
            .into_iter()
            .find(|t| !fused_targets.contains(t) && callee_pool.contains_key(t));

        if let Some(callee_va) = next_callee {
            fused_targets.insert(callee_va);
            let entries = callee_pool.get(&callee_va).cloned().unwrap_or_default();
            let ram_chunks = entries
                .first()
                .map(|e| e.ram_chunks.clone())
                .unwrap_or_default();
            let seed_regs: Vec<BTreeMap<String, u64>> =
                entries.into_iter().map(|e| e.arg_regs).collect();

            let inner_res = if auto_explore_inner {
                explore_and_devirtualize_internal(
                    analysis,
                    callee_va,
                    &seed_regs,
                    &[],
                    None,
                    deobf_cfg,
                    max_paths,
                    &ram_chunks,
                    1,
                )
                .map(|(r, _)| r)
            } else {
                let mut inner_traces = Vec::new();
                for (idx, sregs) in seed_regs.iter().take(max_paths).enumerate() {
                    let tid = format!("inner_0x{callee_va:X}_{}", idx + 1);
                    if let Ok((tr, _)) = record_function_trace(
                        analysis,
                        callee_va,
                        &tid,
                        sregs,
                        &ram_chunks,
                        100_000,
                    ) {
                        inner_traces.push(tr);
                    }
                }
                if inner_traces.is_empty() {
                    Err("No inner traces".into())
                } else {
                    let inner_vm = detect_vm_structure(&inner_traces, arch);
                    let inner_fn = lift_analysis_function(analysis, callee_va)?;
                    let mut inner_sliced = Vec::with_capacity(inner_traces.len());
                    for tr in &inner_traces {
                        inner_sliced.push(shadow_slice_trace_with_options(
                            analysis,
                            &inner_fn,
                            tr,
                            &tainted_regs,
                            inner_vm.vpc_register.as_deref(),
                            &ram_chunks,
                            false,
                        )?);
                    }
                    devirtualize_from_slices(
                        analysis,
                        callee_va,
                        &inner_fn,
                        &inner_sliced,
                        &[],
                        deobf_cfg,
                        inner_vm,
                    )
                }
            };

            if let Ok(callee_devirt) = inner_res
                && callee_devirt.all_equivalent
                && inline_callee_zir(
                    &mut current_zir,
                    callee_va,
                    &callee_devirt.devirt_zir,
                    arch,
                    analysis.layout.format,
                    &mut inline_seq,
                )
            {
                to_ssa(&mut current_zir);
                optimize(&mut current_zir);
                let rep = deobfuscate_function(&mut current_zir, deobf_cfg, Some(&reader));
                optimize(&mut current_zir);
                deobf_report.mba_rewrites += rep.mba_rewrites;
                deobf_report.opaque_branches_pruned += rep.opaque_branches_pruned;
                deobf_report.cff_dispatchers_removed += rep.cff_dispatchers_removed;
                deobf_report.dead_junk_ops_eliminated += rep.dead_junk_ops_eliminated;
                deobf_report.insns_after = current_zir.instruction_count();
                deobf_report.blocks_after = current_zir.blocks.len();

                vm_structure.rolling_key_detected |=
                    callee_devirt.vm_structure.rolling_key_detected;
                vm_structure.rolling_key_updates += callee_devirt.vm_structure.rolling_key_updates;
                for pc in &callee_devirt.vm_structure.dispatcher_pcs {
                    if !vm_structure.dispatcher_pcs.contains(pc) {
                        vm_structure.dispatcher_pcs.push(*pc);
                    }
                }
                for h in &callee_devirt.vm_structure.unique_handlers {
                    if !vm_structure.unique_handlers.contains(h) {
                        vm_structure.unique_handlers.push(*h);
                    }
                }
                vm_structure.handler_count += callee_devirt.vm_structure.handler_count;
                layer_reports.push(VmLayerReport {
                    layer_index: layer_reports.len() + 1,
                    function_addr: callee_va,
                    dispatcher_pcs: callee_devirt.vm_structure.dispatcher_pcs,
                    vpc_register: callee_devirt.vm_structure.vpc_register,
                    vsp_register: callee_devirt.vm_structure.vsp_register,
                    rolling_key_detected: callee_devirt.vm_structure.rolling_key_detected,
                    rolling_key_updates: callee_devirt.vm_structure.rolling_key_updates,
                    handlers_recovered: callee_devirt.vm_structure.unique_handlers.len(),
                    dead_ops_eliminated: rep.dead_junk_ops_eliminated
                        + callee_devirt.deobf_report.dead_junk_ops_eliminated,
                    surviving_insns: current_zir.instruction_count(),
                });
                continue;
            }
        }

        // Case B: Embedded inlined inner VM dispatcher still present in `current_zir`
        if has_embedded_vm_dispatcher(&current_zir) {
            let mut inner_traces = Vec::new();
            let mut inner_sliced = Vec::new();
            for (idx, st) in sliced_traces.iter().enumerate() {
                let mut emu = ZirEmulator::new(arch, endian)
                    .with_address_space(space.clone())
                    .with_max_steps(100_000);
                emu.record_detailed_trace = true;
                for (r, &v) in &st.input_regs {
                    emu.set_reg(r, v);
                }
                let er = emu.run_function(&current_zir);
                if er.unlifted_steps == 0 && matches!(er.stop_reason, EmuStopReason::Returned(_)) {
                    let events = std::mem::take(&mut emu.detailed_events);
                    let tr = ExecutionTrace {
                        trace_id: format!("inlined_layer_{}_{}", layer_reports.len() + 1, idx + 1),
                        architecture: arch,
                        function_addr,
                        source: crate::trace::TraceSourceKind::ZirEmulator,
                        input_regs: st.input_regs.clone(),
                        return_value: er.return_value,
                        total_steps: events.len(),
                        unlifted_steps: 0,
                        events,
                        indirect_targets: std::mem::take(&mut emu.indirect_observations),
                        recovered_strings: er.recovered_strings,
                    };
                    if let Ok(sl) = shadow_slice_func_with_session(
                        Some(analysis),
                        &current_zir,
                        &st.input_regs,
                        &tr.trace_id,
                        Some(er.return_value),
                        true,
                        &tainted_regs,
                        None,
                        &[],
                        false,
                        arch,
                        endian,
                        space.clone(),
                        deobf_cfg.deadline,
                    ) {
                        inner_traces.push(tr);
                        inner_sliced.push(sl);
                    }
                }
            }
            if !inner_traces.is_empty() {
                let inner_vm = detect_vm_structure(&inner_traces, arch);
                if (!inner_vm.dispatcher_pcs.is_empty() || inner_vm.handler_count >= 2)
                    && let Ok(peeled) = devirtualize_from_slices(
                        analysis,
                        function_addr,
                        &current_zir,
                        &inner_sliced,
                        &[],
                        deobf_cfg,
                        inner_vm.clone(),
                    )
                    && peeled.all_equivalent
                {
                    current_zir = peeled.devirt_zir;
                    deobf_report.mba_rewrites += peeled.deobf_report.mba_rewrites;
                    deobf_report.dead_junk_ops_eliminated +=
                        peeled.deobf_report.dead_junk_ops_eliminated;
                    deobf_report.insns_after = current_zir.instruction_count();
                    deobf_report.blocks_after = current_zir.blocks.len();
                    vm_structure.rolling_key_detected |= inner_vm.rolling_key_detected;
                    vm_structure.rolling_key_updates += inner_vm.rolling_key_updates;
                    layer_reports.push(VmLayerReport {
                        layer_index: layer_reports.len() + 1,
                        function_addr,
                        dispatcher_pcs: inner_vm.dispatcher_pcs,
                        vpc_register: inner_vm.vpc_register,
                        vsp_register: inner_vm.vsp_register,
                        rolling_key_detected: inner_vm.rolling_key_detected,
                        rolling_key_updates: inner_vm.rolling_key_updates,
                        handlers_recovered: inner_vm.unique_handlers.len(),
                        dead_ops_eliminated: peeled.deobf_report.dead_junk_ops_eliminated,
                        surviving_insns: current_zir.instruction_count(),
                    });
                    continue;
                }
            }
        }

        converged = true;
        break;
    }

    if !converged && !has_embedded_vm_dispatcher(&current_zir) {
        let remaining_vm_calls = collect_call_targets_in_zir(&current_zir)
            .into_iter()
            .any(|t| !fused_targets.contains(&t) && callee_pool.contains_key(&t));
        if !remaining_vm_calls {
            converged = true;
        }
    }

    let vtil_pruned = prune_vtil_context_stores(&mut current_zir, arch);
    let final_surviving = current_zir.instruction_count();
    vm_structure.surviving_slice_insns = final_surviving;
    vm_structure.layers_peeled = layer_reports.len();
    vm_structure.layer_reports = layer_reports;
    vm_structure.dead_junk_ops_eliminated = deobf_report.dead_junk_ops_eliminated;
    vm_structure.vtil_context_stores_pruned = vtil_pruned;
    vm_structure.virtual_cfg_blocks = current_zir.blocks.len();
    vm_structure.converged = converged;

    let raw_total: usize = sliced_traces.iter().map(|s| s.raw_steps).sum();
    if raw_total > 0 {
        vm_structure.noise_reduction_ratio = 1.0
            - (final_surviving as f64 / (raw_total as f64 / sliced_traces.len().max(1) as f64))
                .min(1.0);
    }

    let (equivalence_checks, all_equivalent) = verify_devirt_equivalence(
        analysis,
        function_addr,
        func,
        &current_zir,
        sliced_traces,
        extra_verify_inputs,
        true,
    );

    Ok(DevirtResult {
        vm_structure,
        devirt_zir: current_zir,
        deobf_report,
        equivalence_checks,
        all_equivalent,
    })
}

fn inline_callee_zir(
    caller: &mut ZirFunction,
    callee_va: u64,
    callee: &ZirFunction,
    arch: Architecture,
    format: &str,
    inline_seq: &mut usize,
) -> bool {
    if callee.blocks.is_empty() {
        return false;
    }
    lower_ssa_for_fusion(caller);
    let mut inlined_any = false;
    let abi_regs = default_abi_input_regs(arch, format);
    let ret_reg_name = ret_reg_for_arch(arch);

    loop {
        let mut call_site: Option<(usize, usize)> = None;
        for (bid, block) in caller.blocks.iter().enumerate() {
            for (iidx, insn) in block.insns.iter().enumerate() {
                if insn.op == Op::Call
                    && insn
                        .inputs
                        .first()
                        .is_some_and(|v| v.space == Space::Constant && v.offset == callee_va)
                {
                    call_site = Some((bid, iidx));
                    break;
                }
            }
            if call_site.is_some() {
                break;
            }
        }
        let Some((bid, iidx)) = call_site else {
            break;
        };

        let seq = *inline_seq;
        *inline_seq += 1;

        let mut next_temp = 0x10_0000_u64;
        for b in &caller.blocks {
            for insn in &b.insns {
                for n in insn.inputs.iter().chain(insn.output.iter()) {
                    if n.space == Space::Temp {
                        next_temp = next_temp.max(n.offset.saturating_add(1));
                    }
                }
            }
        }
        let mut callee_copy = callee.clone();
        lower_ssa_for_fusion(&mut callee_copy);

        let mut temp_remap: BTreeMap<u64, u64> = BTreeMap::new();
        let mut remap_node = |node: &mut VarNode, temp_remap: &mut BTreeMap<u64, u64>| {
            node.version = 0;
            match node.space {
                Space::Temp => {
                    let mapped = *temp_remap.entry(node.offset).or_insert_with(|| {
                        let id = next_temp;
                        next_temp += 1;
                        id
                    });
                    node.offset = mapped;
                    node.name = Some(format!("t{mapped}"));
                }
                Space::Register => {
                    let rname = canonical_reg(arch, node.name.as_deref().unwrap_or("r0"));
                    if !matches!(rname.as_str(), "sp" | "rsp" | "esp") {
                        let scoped = format!("__inl_{seq}_{rname}");
                        *node = VarNode::reg(scoped, node.size);
                    }
                }
                Space::Stack => {
                    let shifted = (node.offset as i64).saturating_sub(0x4000 * (seq as i64));
                    *node = VarNode::stack(shifted, node.size);
                }
                Space::Constant | Space::Ram => {}
            }
        };

        let base_bid = caller.blocks.len();
        let base_addr = 0x8000_0000_u64 + (seq as u64) * 0x10_0000;
        let mut addr_map: BTreeMap<u64, u64> = BTreeMap::new();
        for (cb_idx, cb) in callee_copy.blocks.iter().enumerate() {
            addr_map.insert(cb.start_address, base_addr + (cb_idx as u64) * 0x100);
        }
        let cont_bid = base_bid + callee_copy.blocks.len();
        let cont_addr = base_addr + (callee_copy.blocks.len() as u64) * 0x100;

        let call_insn = caller.blocks[bid].insns[iidx].clone();
        let call_args: Vec<VarNode> = call_insn.inputs.iter().skip(1).cloned().collect();
        let pre_insns = caller.blocks[bid].insns[..iidx].to_vec();
        let post_insns = caller.blocks[bid].insns[iidx + 1..].to_vec();
        let orig_succs = std::mem::take(&mut caller.blocks[bid].successors);

        let mut callee_reads_abi: BTreeSet<String> = BTreeSet::new();
        for cb in &callee_copy.blocks {
            for ci in &cb.insns {
                for inp in &ci.inputs {
                    if inp.space == Space::Register {
                        let cname = canonical_reg(arch, inp.name.as_deref().unwrap_or("r0"));
                        if abi_regs.contains(&cname.as_str()) {
                            callee_reads_abi.insert(cname);
                        }
                    }
                }
            }
        }

        let mut caller_pre = pre_insns;
        for (arg_idx, arg_val) in call_args.iter().enumerate() {
            if let Some(&abi_name) = abi_regs.get(arg_idx) {
                let target_reg = VarNode::reg(format!("__inl_{seq}_{abi_name}"), arg_val.size);
                caller_pre.push(ZirInsn {
                    address: call_insn.address,
                    op: Op::Copy,
                    output: Some(target_reg),
                    inputs: vec![arg_val.clone()],
                    note: None,
                });
            }
        }
        for &abi_name in abi_regs.iter().skip(call_args.len()) {
            if callee_reads_abi.contains(abi_name) {
                let src_reg = VarNode::reg(abi_name, 8);
                let target_reg = VarNode::reg(format!("__inl_{seq}_{abi_name}"), 8);
                caller_pre.push(ZirInsn {
                    address: call_insn.address,
                    op: Op::Copy,
                    output: Some(target_reg),
                    inputs: vec![src_reg],
                    note: None,
                });
            }
        }
        let callee_entry_bid = base_bid + callee_copy.entry;
        let callee_entry_addr = addr_map
            .get(&callee_copy.blocks[callee_copy.entry].start_address)
            .copied()
            .unwrap_or(base_addr);
        caller_pre.push(ZirInsn {
            address: call_insn.address,
            op: Op::Branch,
            output: None,
            inputs: vec![VarNode::constant(callee_entry_addr, 8)],
            note: Some("devirt_inline_enter".into()),
        });
        caller.blocks[bid].insns = caller_pre;
        caller.blocks[bid].successors = vec![callee_entry_bid];

        let scoped_ret_reg = VarNode::reg(format!("__inl_{seq}_{ret_reg_name}"), 8);
        for cb in &mut callee_copy.blocks {
            cb.id += base_bid;
            if let Some(&new_sa) = addr_map.get(&cb.start_address) {
                cb.start_address = new_sa;
            }
            cb.predecessors = cb.predecessors.iter().map(|&p| p + base_bid).collect();
            cb.successors = cb.successors.iter().map(|&s| s + base_bid).collect();

            let mut new_insns = Vec::with_capacity(cb.insns.len() + 2);
            let mut returned = false;
            for mut insn in std::mem::take(&mut cb.insns) {
                if insn.op == Op::Return {
                    let ret_src = if let Some(mut v) = insn.inputs.into_iter().next() {
                        remap_node(&mut v, &mut temp_remap);
                        v
                    } else {
                        scoped_ret_reg.clone()
                    };
                    let out_dst = call_insn
                        .output
                        .clone()
                        .unwrap_or_else(|| VarNode::reg(ret_reg_name, 8));
                    new_insns.push(ZirInsn {
                        address: insn.address,
                        op: Op::Copy,
                        output: Some(out_dst),
                        inputs: vec![ret_src],
                        note: None,
                    });
                    new_insns.push(ZirInsn {
                        address: insn.address,
                        op: Op::Branch,
                        output: None,
                        inputs: vec![VarNode::constant(cont_addr, 8)],
                        note: Some("devirt_inline_exit".into()),
                    });
                    returned = true;
                    break;
                }
                if insn.op == Op::Branch
                    && let Some(tgt) = insn.inputs.first_mut()
                    && tgt.space == Space::Constant
                    && let Some(&mapped_addr) = addr_map.get(&tgt.offset)
                {
                    tgt.offset = mapped_addr;
                } else if insn.op == Op::CBranch
                    && let Some(tgt) = insn.inputs.get_mut(1)
                    && tgt.space == Space::Constant
                    && let Some(&mapped_addr) = addr_map.get(&tgt.offset)
                {
                    tgt.offset = mapped_addr;
                }
                if let Some(out) = &mut insn.output {
                    remap_node(out, &mut temp_remap);
                }
                for inp in &mut insn.inputs {
                    remap_node(inp, &mut temp_remap);
                }
                new_insns.push(insn);
            }
            cb.insns = new_insns;
            if returned {
                cb.successors = vec![cont_bid];
            }
        }

        caller.blocks.extend(callee_copy.blocks);
        caller.blocks.push(ZirBlock {
            id: cont_bid,
            start_address: cont_addr,
            insns: post_insns,
            predecessors: Vec::new(),
            successors: orig_succs,
        });
        inlined_any = true;
    }

    if inlined_any {
        for b in &mut caller.blocks {
            b.predecessors.clear();
        }
        let edges: Vec<(usize, usize)> = caller
            .blocks
            .iter()
            .flat_map(|b| b.successors.iter().map(move |&s| (b.id, s)))
            .collect();
        for (u, v) in edges {
            if let Some(t) = caller.blocks.get_mut(v)
                && !t.predecessors.contains(&u)
            {
                t.predecessors.push(u);
            }
        }
    }
    inlined_any
}

fn verify_devirt_equivalence(
    analysis: &Analysis,
    orig_func_addr: u64,
    orig_func: &ZirFunction,
    devirt_zir: &ZirFunction,
    sliced_traces: &[SlicedTrace],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    use_interproc_orig: bool,
) -> (Vec<EquivalenceCheck>, bool) {
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let mut checks = Vec::with_capacity(sliced_traces.len() + extra_verify_inputs.len());
    let mut all_equivalent = true;

    for st in sliced_traces {
        let mut emu = ZirEmulator::new(arch, endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        for (r, &v) in &st.input_regs {
            emu.set_reg(r, v);
        }
        let res = emu.run_function(devirt_zir);
        let matched = matches!(res.stop_reason, EmuStopReason::Returned(_))
            && res.return_value == st.original_return
            && res.unlifted_steps == 0;
        if !matched {
            all_equivalent = false;
        }
        checks.push(EquivalenceCheck {
            trace_id: st.trace_id.clone(),
            input_regs: st.input_regs.clone(),
            original_return: st.original_return,
            devirt_return: res.return_value,
            matched,
            unlifted_steps: res.unlifted_steps,
            is_held_out: false,
        });
    }

    for (idx, raw_regs) in extra_verify_inputs.iter().enumerate() {
        let mut canon_regs = BTreeMap::new();
        for (r, &v) in raw_regs {
            canon_regs.insert(canonical_reg(arch, r), v);
        }

        let orig_res = if use_interproc_orig && analysis.function(orig_func_addr).is_some() {
            crate::emu::emulate_analysis_function(
                analysis,
                orig_func_addr,
                &canon_regs,
                &[],
                200_000,
            )
            .unwrap_or_else(|_| {
                let mut emu_orig = ZirEmulator::new(arch, endian)
                    .with_address_space(space.clone())
                    .with_max_steps(100_000);
                for (r, &v) in &canon_regs {
                    emu_orig.set_reg(r, v);
                }
                emu_orig.run_function(orig_func)
            })
        } else {
            let mut emu_orig = ZirEmulator::new(arch, endian)
                .with_address_space(space.clone())
                .with_max_steps(100_000);
            for (r, &v) in &canon_regs {
                emu_orig.set_reg(r, v);
            }
            emu_orig.run_function(orig_func)
        };

        let mut emu_dev = ZirEmulator::new(arch, endian)
            .with_address_space(space.clone())
            .with_max_steps(50_000);
        for (r, &v) in &canon_regs {
            emu_dev.set_reg(r, v);
        }
        let dev_res = emu_dev.run_function(devirt_zir);

        let unlifted = orig_res
            .unlifted_steps
            .saturating_add(dev_res.unlifted_steps);
        let matched = matches!(orig_res.stop_reason, EmuStopReason::Returned(_))
            && matches!(dev_res.stop_reason, EmuStopReason::Returned(_))
            && orig_res.return_value == dev_res.return_value
            && unlifted == 0;
        if !matched {
            all_equivalent = false;
        }
        checks.push(EquivalenceCheck {
            trace_id: format!("verify_unseen_{}", idx + 1),
            input_regs: canon_regs,
            original_return: orig_res.return_value,
            devirt_return: dev_res.return_value,
            matched,
            unlifted_steps: unlifted,
            is_held_out: true,
        });
    }

    (checks, all_equivalent)
}

/// Automatically explore multi-path VM control flow using SMT-guided concolic branch flipping
/// starting from `seed_inputs`, then devirtualize and verify equivalence on discovered + held-out inputs.
pub fn explore_and_devirtualize(
    analysis: &Analysis,
    function_addr: u64,
    seed_inputs: &[BTreeMap<String, u64>],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    input_reg_names: Option<&[String]>,
    deobf_cfg: &DeobfConfig,
    max_paths: usize,
) -> Result<(DevirtResult, Vec<ExecutionTrace>), String> {
    explore_and_devirtualize_layered(
        analysis,
        function_addr,
        seed_inputs,
        extra_verify_inputs,
        input_reg_names,
        deobf_cfg,
        max_paths,
        4,
    )
}

/// Multi-layer / nested VM concolic exploration and iterative outer->inner devirtualization.
#[allow(clippy::too_many_arguments)]
pub fn explore_and_devirtualize_layered(
    analysis: &Analysis,
    function_addr: u64,
    seed_inputs: &[BTreeMap<String, u64>],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    input_reg_names: Option<&[String]>,
    deobf_cfg: &DeobfConfig,
    max_paths: usize,
    max_layers: usize,
) -> Result<(DevirtResult, Vec<ExecutionTrace>), String> {
    explore_and_devirtualize_internal(
        analysis,
        function_addr,
        seed_inputs,
        extra_verify_inputs,
        input_reg_names,
        deobf_cfg,
        max_paths,
        &[],
        max_layers,
    )
}

#[allow(clippy::too_many_arguments)]
fn explore_and_devirtualize_internal(
    analysis: &Analysis,
    function_addr: u64,
    seed_inputs: &[BTreeMap<String, u64>],
    extra_verify_inputs: &[BTreeMap<String, u64>],
    input_reg_names: Option<&[String]>,
    deobf_cfg: &DeobfConfig,
    max_paths: usize,
    initial_mem: &[(u64, Vec<u8>)],
    max_layers: usize,
) -> Result<(DevirtResult, Vec<ExecutionTrace>), String> {
    let cap = max_paths.clamp(1, 32);
    let max_l = max_layers.clamp(1, 8);
    let arch = analysis.layout.architecture;
    let default_inputs = default_abi_input_regs(arch, analysis.layout.format);
    let tainted_regs: Vec<String> = match input_reg_names {
        Some(list) if !list.is_empty() => list.iter().map(|r| canonical_reg(arch, r)).collect(),
        _ => default_inputs.iter().map(|&r| r.to_owned()).collect(),
    };
    let func = lift_analysis_function(analysis, function_addr)?;

    let mut worklist: VecDeque<BTreeMap<String, u64>> = VecDeque::new();
    let mut tried_inputs: BTreeSet<Vec<(String, u64)>> = BTreeSet::new();
    let canonicalize_map = |m: &BTreeMap<String, u64>| -> BTreeMap<String, u64> {
        let mut out = BTreeMap::new();
        for (k, &v) in m {
            out.insert(canonical_reg(arch, k), v);
        }
        out
    };
    if seed_inputs.is_empty() {
        let mut init = BTreeMap::new();
        if let Some(&first_reg) = default_inputs.first() {
            init.insert(first_reg.to_owned(), 1);
        }
        worklist.push_back(init);
    } else {
        for s in seed_inputs {
            worklist.push_back(canonicalize_map(s));
        }
    }

    let mut seen_sigs: BTreeSet<Vec<(u64, bool)>> = BTreeSet::new();
    let mut traces: Vec<ExecutionTrace> = Vec::new();
    let mut sliced_traces: Vec<SlicedTrace> = Vec::new();
    let mut eval_count = 0usize;
    let max_evals = cap.saturating_mul(6).max(16);

    while let Some(regs) = worklist.pop_front() {
        if deobf_cfg
            .deadline
            .is_some_and(|dl| std::time::Instant::now() >= dl)
        {
            return Err("devirt timed out before completion (deadline exceeded).".into());
        }
        if traces.len() >= cap || eval_count >= max_evals {
            break;
        }
        let key: Vec<(String, u64)> = regs.iter().map(|(k, &v)| (k.clone(), v)).collect();
        if !tried_inputs.insert(key) {
            continue;
        }
        eval_count += 1;

        let tid = format!("concolic_0x{function_addr:X}_{eval_count}");
        let (trace, _) =
            record_function_trace(analysis, function_addr, &tid, &regs, initial_mem, 100_000)?;
        let sliced = shadow_slice_trace_with_options_and_deadline(
            analysis,
            &func,
            &trace,
            &tainted_regs,
            None,
            initial_mem,
            max_l > 1,
            deobf_cfg.deadline,
        )?;
        let sig: Vec<(u64, bool)> = sliced.branches.iter().map(|b| (b.pc, b.taken)).collect();
        if !seen_sigs.insert(sig) {
            continue;
        }

        // Lift path branch conditions to SMT and synthesize inputs to flip each branch
        let mut lifter = SliceSmtLifter::new(&sliced.insns, arch);
        let mut prefix: Vec<BvPred> = Vec::new();
        let mut consec_same_branch = 0usize;
        let mut prev_branch_key: Option<(u64, bool)> = None;
        for bp in &sliced.branches {
            let key = (bp.pc, bp.taken);
            if prev_branch_key == Some(key) {
                consec_same_branch += 1;
            } else {
                consec_same_branch = 1;
                prev_branch_key = Some(key);
            }
            let Some(cond_pred) = lifter.lift_pred(&bp.cond, 0) else {
                continue;
            };
            // Avoid wasting concolic budget unrolling > 3 iterations of the exact same loop branch
            if consec_same_branch <= 3 {
                let flip_pred = if bp.taken {
                    BvPred::Not(Box::new(cond_pred.clone()))
                } else {
                    cond_pred.clone()
                };
                if let Some(model) = find_model(&flip_pred, &prefix, &deobf_cfg.solver) {
                    let mut next_regs = sliced.input_regs.clone();
                    for (id, val) in model {
                        if let Some(reg_name) = lifter.id_to_reg.get(&id) {
                            next_regs.insert(reg_name.clone(), val);
                        }
                    }
                    worklist.push_back(canonicalize_map(&next_regs));
                }
            }
            let taken_pred = if bp.taken {
                cond_pred
            } else {
                BvPred::Not(Box::new(cond_pred))
            };
            prefix.push(taken_pred);
        }

        traces.push(trace);
        sliced_traces.push(sliced);
    }

    if traces.is_empty() {
        return Err("Concolic exploration produced zero execution traces.".into());
    }
    let vm_structure = detect_vm_structure(&traces, arch);
    let res = if max_l > 1 {
        devirtualize_nested_from_slices(
            analysis,
            function_addr,
            &func,
            &sliced_traces,
            extra_verify_inputs,
            deobf_cfg,
            vm_structure,
            max_l,
            true,
            cap,
        )?
    } else {
        devirtualize_from_slices(
            analysis,
            function_addr,
            &func,
            &sliced_traces,
            extra_verify_inputs,
            deobf_cfg,
            vm_structure,
        )?
    };
    Ok((res, traces))
}

fn default_abi_input_regs(arch: Architecture, format: &str) -> &'static [&'static str] {
    match (arch, format) {
        (Architecture::X86_64, "PE") => &["rcx", "rdx", "r8", "r9"],
        (Architecture::X86_64, _) => &["rdi", "rsi", "rdx", "rcx", "r8", "r9"],
        (Architecture::Arm64, _) => &["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"],
        (Architecture::Arm | Architecture::Thumb, _) => &["r0", "r1", "r2", "r3"],
        (Architecture::RiscV32 | Architecture::RiscV64, _) => &["a0", "a1", "a2", "a3"],
        _ => &["eax", "ecx", "edx"],
    }
}

fn ret_reg_for_arch(arch: Architecture) -> &'static str {
    match arch {
        Architecture::Arm64 => "x0",
        Architecture::X86_64 => "rax",
        Architecture::X86 => "eax",
        Architecture::RiscV32 | Architecture::RiscV64 => "a0",
        _ => "r0",
    }
}

fn pack_ram_overlay_chunks(ram: &BTreeMap<u64, u8>) -> Vec<(u64, Vec<u8>)> {
    let mut chunks: Vec<(u64, Vec<u8>)> = Vec::new();
    for (&addr, &b) in ram {
        match chunks.last_mut() {
            Some((start, buf)) if start.saturating_add(buf.len() as u64) == addr => {
                buf.push(b);
            }
            _ => chunks.push((addr, vec![b])),
        }
    }
    chunks
}

#[allow(clippy::too_many_arguments)]
fn shadow_slice_trace_with_options_and_deadline(
    analysis: &Analysis,
    func: &ZirFunction,
    trace: &ExecutionTrace,
    tainted_regs: &[String],
    vpc_reg: Option<&str>,
    initial_mem: &[(u64, Vec<u8>)],
    layered_mode: bool,
    deadline: Option<std::time::Instant>,
) -> Result<SlicedTrace, String> {
    shadow_slice_trace_with_options_inner(
        analysis,
        func,
        trace,
        tainted_regs,
        vpc_reg,
        initial_mem,
        layered_mode,
        deadline,
    )
}

fn shadow_slice_trace_with_options(
    analysis: &Analysis,
    func: &ZirFunction,
    trace: &ExecutionTrace,
    tainted_regs: &[String],
    vpc_reg: Option<&str>,
    initial_mem: &[(u64, Vec<u8>)],
    layered_mode: bool,
) -> Result<SlicedTrace, String> {
    shadow_slice_trace_with_options_inner(
        analysis,
        func,
        trace,
        tainted_regs,
        vpc_reg,
        initial_mem,
        layered_mode,
        None,
    )
}

#[allow(clippy::too_many_arguments)]
fn shadow_slice_trace_with_options_inner(
    analysis: &Analysis,
    func: &ZirFunction,
    trace: &ExecutionTrace,
    tainted_regs: &[String],
    vpc_reg: Option<&str>,
    initial_mem: &[(u64, Vec<u8>)],
    layered_mode: bool,
    deadline: Option<std::time::Instant>,
) -> Result<SlicedTrace, String> {
    let arch = analysis.layout.architecture;
    let endian = analysis.layout.endian;
    let space = AddressSpace::from_source(analysis.bytes.clone(), &analysis.layout);
    let ret_override = if trace.source == crate::trace::TraceSourceKind::ZirEmulator {
        Some(trace.return_value)
    } else {
        None
    };
    shadow_slice_func_with_session(
        Some(analysis),
        func,
        &trace.input_regs,
        &trace.trace_id,
        ret_override,
        trace.source == crate::trace::TraceSourceKind::ZirEmulator,
        tainted_regs,
        vpc_reg,
        initial_mem,
        layered_mode,
        arch,
        endian,
        space,
        deadline,
    )
}

/// Shadow-execute `func` along concrete `trace`, performing forward taint,
/// VM stack store-to-load forwarding, symbolic-address forwarding, immutable bytecode
/// constant folding, and backward slicing.
#[allow(clippy::too_many_arguments)]
fn shadow_slice_func_with_session(
    analysis_opt: Option<&Analysis>,
    func: &ZirFunction,
    input_regs: &BTreeMap<String, u64>,
    trace_id: &str,
    trace_return_value: Option<u64>,
    is_emu_trace: bool,
    tainted_regs: &[String],
    vpc_reg: Option<&str>,
    initial_mem: &[(u64, Vec<u8>)],
    layered_mode: bool,
    arch: Architecture,
    endian: zeus_core::arch::Endian,
    space: AddressSpace,
    deadline: Option<std::time::Instant>,
) -> Result<SlicedTrace, String> {
    let mut emu = ZirEmulator::new(arch, endian)
        .with_address_space(space.clone())
        .with_max_steps(100_000);
    for (r, &v) in input_regs {
        emu.set_reg(r, v);
    }
    for (addr, data) in initial_mem {
        emu.seed_memory(*addr, data);
    }

    // Concrete execution to establish exact baseline return value if trace was imported without one
    let orig_ret = if is_emu_trace && let Some(rv) = trace_return_value {
        rv
    } else if let Some(analysis) = analysis_opt
        && layered_mode
        && func
            .blocks
            .first()
            .is_some_and(|b| analysis.function(b.start_address).is_some())
    {
        let entry_va = func.blocks[0].start_address;
        crate::emu::emulate_analysis_function(analysis, entry_va, input_regs, initial_mem, 100_000)
            .map(|r| r.return_value)
            .unwrap_or_else(|_| {
                let mut emu_probe = ZirEmulator::new(arch, endian)
                    .with_address_space(space)
                    .with_max_steps(100_000);
                for (r, &v) in input_regs {
                    emu_probe.set_reg(r, v);
                }
                for (addr, data) in initial_mem {
                    emu_probe.seed_memory(*addr, data);
                }
                emu_probe.run_function(func).return_value
            })
    } else {
        let mut emu_probe = ZirEmulator::new(arch, endian)
            .with_address_space(space)
            .with_max_steps(100_000);
        for (r, &v) in input_regs {
            emu_probe.set_reg(r, v);
        }
        for (addr, data) in initial_mem {
            emu_probe.seed_memory(*addr, data);
        }
        emu_probe.run_function(func).return_value
    };

    // Symbolic state
    let mut sym_regs: BTreeMap<String, (VarNode, bool)> = BTreeMap::new();
    for r in tainted_regs {
        let canon = canonical_reg(arch, r);
        sym_regs.insert(canon.clone(), (VarNode::reg(canon, 8), true));
    }
    let mut sym_temps: BTreeMap<u64, (VarNode, bool)> = BTreeMap::new();
    // Keyed by concrete byte address -> (SSA VarNode, size_bytes, tainted)
    let mut sym_mem: BTreeMap<u64, (VarNode, u16, bool)> = BTreeMap::new();
    // Keyed by symbolic address VarNode -> (value VarNode, size_bytes) when no unknown stores intervene
    let mut sym_addr_mem: BTreeMap<VarNode, (VarNode, u16)> = BTreeMap::new();
    let mut next_temp_id = 0x1000_u64;
    let mut emitted: Vec<ZirInsn> = Vec::new();
    let mut branches: Vec<BranchPoint> = Vec::new();
    let mut discovered_callees: Vec<DiscoveredCallee> = Vec::new();

    // Map blocks by start_address and initialize emulator root frame
    let mut addr_to_block: BTreeMap<u64, usize> = func
        .blocks
        .iter()
        .map(|b| (b.start_address, b.id))
        .collect();
    let mut block_id = func.entry;
    let mut insn_idx = 0usize;
    let mut steps = 0usize;

    // Seed initial SP in emu
    let sp_name = match arch {
        Architecture::X86_64 => "rsp",
        Architecture::X86 => "esp",
        _ => "sp",
    };
    let entry_sp = emu.get_reg(sp_name);
    let mut temp_shadow: BTreeMap<u64, u64> = BTreeMap::new();

    let mut dbg_sess = crate::native::EmulatedDebugSession::new(func.clone(), emu);
    let format_str = analysis_opt.map_or("ELF", |a| a.layout.format);
    let abi_regs = default_abi_input_regs(arch, format_str);

    while steps < 100_000 {
        if steps.is_multiple_of(64) && deadline.is_some_and(|dl| std::time::Instant::now() >= dl) {
            return Err("devirt timed out before completion (deadline exceeded).".into());
        }
        let (insn, block_succs) = {
            let Some(block) = dbg_sess.func().blocks.get(block_id) else {
                break;
            };
            if insn_idx >= block.insns.len() {
                if let Some(&next) = block.successors.first() {
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                break;
            }
            (block.insns[insn_idx].clone(), block.successors.clone())
        };
        steps += 1;

        let pre_cpu = dbg_sess.cpu_state().clone();
        let pre_mem_addr = match insn.op {
            Op::Load => Some(resolve_concrete_addr(
                dbg_sess.emulator(),
                entry_sp,
                &insn.inputs[0],
                &temp_shadow,
            )),
            Op::Store if insn.inputs.len() >= 2 => Some(resolve_concrete_addr(
                dbg_sess.emulator(),
                entry_sp,
                &insn.inputs[0],
                &temp_shadow,
            )),
            _ => None,
        };

        // Resolve symbolic inputs BEFORE stepping concrete emulator
        let mut sym_inputs = Vec::with_capacity(insn.inputs.len());
        let mut any_tainted = false;
        for (idx, inp) in insn.inputs.iter().enumerate() {
            if inp.space == Space::Stack
                && ((insn.op == Op::Copy && insn.note.as_deref() == Some("addr_of"))
                    || (idx == 0 && matches!(insn.op, Op::Load | Op::Store)))
            {
                sym_inputs.push((
                    VarNode::constant(entry_sp.wrapping_add(inp.offset), inp.size),
                    false,
                ));
                continue;
            }
            let (sv, t) = resolve_sym_var(
                arch,
                dbg_sess.emulator(),
                &temp_shadow,
                &sym_regs,
                &sym_temps,
                &sym_mem,
                entry_sp,
                insn.address,
                &mut next_temp_id,
                &mut emitted,
                inp,
            );
            if t {
                any_tainted = true;
            }
            sym_inputs.push((sv, t));
        }

        // For layered devirtualization, concretely emulate internal binary callees before stepping `Op::Call`
        type InternalCallInfo = (
            u64,
            u64,
            Vec<(VarNode, bool)>,
            BTreeMap<String, u64>,
            Vec<(u64, Vec<u8>)>,
        );
        let mut internal_call_info: Option<InternalCallInfo> = None;
        if layered_mode
            && matches!(insn.op, Op::Call | Op::CallInd)
            && let Some(analysis) = analysis_opt
            && let Some(target_inp) = insn.inputs.first()
        {
            let target = resolve_concrete_val(target_inp, &pre_cpu, &temp_shadow, arch);
            let is_internal = target != 0
                && !dbg_sess.emulator().has_call_stub(target)
                && analysis
                    .layout
                    .section(target)
                    .is_some_and(|s| s.executable)
                && (analysis.function(target).is_some()
                    || lift_analysis_function(analysis, target).is_ok());
            if is_internal {
                let ram_snap = dbg_sess.emulator().ram_overlay_snapshot();
                let ram_chunks = pack_ram_overlay_chunks(&ram_snap);
                let mut callee_regs = BTreeMap::new();
                for (r, &v) in &pre_cpu.registers {
                    if !matches!(
                        r.as_str(),
                        "pc" | "nzcv" | "x86_flags" | "sp" | "rsp" | "esp"
                    ) {
                        callee_regs.insert(r.clone(), v);
                    }
                }
                if let Ok((callee_res, ())) = crate::emu::emulate_analysis_with_hooks(
                    analysis,
                    target,
                    &callee_regs,
                    &ram_chunks,
                    100_000,
                    false,
                    |_| {},
                    |_| (),
                ) && matches!(callee_res.stop_reason, EmuStopReason::Returned(_))
                {
                    let stack_lo = crate::emu::DEFAULT_STACK_BASE.saturating_sub(0x10_0000);
                    let stack_hi = crate::emu::DEFAULT_STACK_BASE.saturating_add(0x1000);
                    for (start, bytes) in &callee_res.written_ranges {
                        if *start < stack_lo || *start >= stack_hi {
                            dbg_sess.emulator_mut().write_memory(*start, bytes);
                        }
                    }
                    let rv = callee_res.return_value;
                    dbg_sess
                        .emulator_mut()
                        .register_call_stub(target, std::sync::Arc::new(move |_| rv));

                    // Keep tainted ABI args plus any constant ABI args that the callee actually reads before writing.
                    let mut callee_live_in = BTreeSet::new();
                    if let Ok(cz) = lift_analysis_function(analysis, target) {
                        let mut defined = BTreeSet::new();
                        if let Some(entry_blk) = cz.blocks.get(cz.entry) {
                            for ci in &entry_blk.insns {
                                for inp in &ci.inputs {
                                    if inp.space == Space::Register {
                                        let cname = canonical_reg(
                                            arch,
                                            inp.name.as_deref().unwrap_or("r0"),
                                        );
                                        if !defined.contains(&cname) {
                                            callee_live_in.insert(cname);
                                        }
                                    }
                                }
                                if let Some(out) = &ci.output
                                    && out.space == Space::Register
                                {
                                    defined.insert(canonical_reg(
                                        arch,
                                        out.name.as_deref().unwrap_or("r0"),
                                    ));
                                }
                            }
                        }
                    }

                    let mut max_arg_idx: Option<usize> = None;
                    let mut sym_args = Vec::new();
                    let mut any_tainted_arg = false;
                    for (idx, &abi_r) in abi_regs.iter().take(6).enumerate() {
                        let canon = canonical_reg(arch, abi_r);
                        let (sv, t) = if let Some((v, true)) = sym_regs.get(&canon) {
                            any_tainted_arg = true;
                            max_arg_idx = Some(idx);
                            (v.clone(), true)
                        } else {
                            let cval = pre_cpu.registers.get(&canon).copied().unwrap_or(0);
                            if callee_live_in.contains(&canon) && sym_regs.contains_key(&canon) {
                                max_arg_idx = Some(idx);
                            }
                            (VarNode::constant(cval, 8), false)
                        };
                        sym_args.push((sv, t));
                    }
                    if any_tainted_arg && let Some(max_idx) = max_arg_idx {
                        sym_args.truncate(max_idx + 1);
                        let mut abi_only_regs = BTreeMap::new();
                        for &abi_r in abi_regs.iter().take(max_idx + 1) {
                            let canon = canonical_reg(arch, abi_r);
                            let cval = pre_cpu.registers.get(&canon).copied().unwrap_or(0);
                            abi_only_regs.insert(canon, cval);
                        }
                        internal_call_info =
                            Some((target, rv, sym_args, abi_only_regs, ram_chunks));
                    }
                }
            }
        }

        // Step concrete emulator one instruction
        let stop_opt = dbg_sess.step();
        let post_cpu = dbg_sess.cpu_state();

        // Update concrete temp shadow from dst if Temp
        if let Some(out) = &insn.output
            && out.space == Space::Temp
            && let Some(val) = eval_concrete_temp(
                &insn,
                &pre_cpu,
                dbg_sess.emulator(),
                &temp_shadow,
                pre_mem_addr,
                entry_sp,
            )
        {
            temp_shadow.insert(out.offset, val);
        }

        // Apply symbolic shadow semantics
        match insn.op {
            Op::Nop | Op::Phi => {}
            Op::Store if insn.inputs.len() >= 2 => {
                if let Some(c_addr) = pre_mem_addr {
                    let sz = insn.inputs[1].size;
                    let (mut val_node, val_tainted) = sym_inputs[1].clone();
                    let addr_tainted = sym_inputs[0].1;
                    // Invalidate overlapping entries in [c_addr .. c_addr + sz)
                    let end = c_addr.saturating_add(u64::from(sz));
                    sym_mem.retain(|&k, (_, ksz, _)| {
                        let kend = k.saturating_add(u64::from(*ksz));
                        kend <= c_addr || k >= end
                    });
                    if addr_tainted {
                        sym_addr_mem.insert(sym_inputs[0].0.clone(), (val_node.clone(), sz));
                    } else {
                        sym_addr_mem.clear();
                    }
                    if !val_tainted {
                        let cval = dbg_sess.emulator().read_int_for_shadow(c_addr, sz);
                        val_node = VarNode::constant(cval, sz);
                    }
                    sym_mem.insert(c_addr, (val_node.clone(), sz, val_tainted));
                    if addr_tainted {
                        emitted.push(ZirInsn {
                            address: insn.address,
                            op: Op::Store,
                            output: None,
                            inputs: vec![sym_inputs[0].0.clone(), val_node],
                            note: None,
                        });
                    }
                }
            }
            Op::Load => {
                if let (Some(c_addr), Some(out)) = (pre_mem_addr, &insn.output) {
                    let addr_tainted = sym_inputs.first().is_some_and(|x| x.1);
                    if let Some((stored_var, stored_sz, true)) = sym_mem.get(&c_addr).cloned() {
                        let adapted = if stored_sz == out.size {
                            stored_var
                        } else {
                            next_temp_id += 1;
                            let t = VarNode::temp(next_temp_id, out.size);
                            emitted.push(ZirInsn {
                                address: insn.address,
                                op: if out.size < stored_sz {
                                    Op::Trunc
                                } else {
                                    Op::ZExt
                                },
                                output: Some(t.clone()),
                                inputs: vec![stored_var],
                                note: None,
                            });
                            t
                        };
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (adapted, true),
                        );
                    } else if addr_tainted
                        && let Some((sym_val, stored_sz)) =
                            sym_addr_mem.get(&sym_inputs[0].0).cloned()
                        && stored_sz == out.size
                    {
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (sym_val, true),
                        );
                    } else if addr_tainted {
                        next_temp_id += 1;
                        let dst = VarNode::temp(next_temp_id, out.size);
                        emitted.push(ZirInsn {
                            address: insn.address,
                            op: Op::Load,
                            output: Some(dst.clone()),
                            inputs: vec![sym_inputs[0].0.clone()],
                            note: None,
                        });
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (dst, true),
                        );
                    } else {
                        let cval = dbg_sess.emulator().read_int_for_shadow(c_addr, out.size);
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (VarNode::constant(cval, out.size), false),
                        );
                    }
                }
            }
            Op::Branch => {
                let target = insn.inputs[0].offset;
                if let Some(&next) = addr_to_block.get(&target) {
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                if dbg_sess.jump_or_load_target(analysis_opt, target) {
                    addr_to_block = dbg_sess
                        .func()
                        .blocks
                        .iter()
                        .map(|b| (b.start_address, b.id))
                        .collect();
                    (block_id, insn_idx) = dbg_sess.position();
                    continue;
                }
                break;
            }
            Op::CBranch => {
                let (cond_var, cond_tainted) = sym_inputs
                    .first()
                    .cloned()
                    .unwrap_or_else(|| (VarNode::constant(0, 1), false));
                let target_addr = insn.inputs.get(1).map_or(0, |v| v.offset);
                let taken_block = addr_to_block.get(&target_addr).copied();
                let fall_block = block_succs
                    .iter()
                    .copied()
                    .find(|&s| Some(s) != taken_block);
                let cond_concrete =
                    resolve_concrete_cond(&insn.inputs[0], &pre_cpu, &temp_shadow, arch);
                let taken = cond_concrete != 0;
                if cond_tainted {
                    let vpc_val = vpc_reg.and_then(|r| pre_cpu.registers.get(r).copied());
                    branches.push(BranchPoint {
                        pc: insn.address,
                        vpc_val,
                        cond: cond_var,
                        taken,
                        emitted_idx: emitted.len(),
                    });
                }
                let next_blk = if taken { taken_block } else { fall_block };
                if let Some(next) = next_blk {
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                if taken && dbg_sess.jump_or_load_target(analysis_opt, target_addr) {
                    addr_to_block = dbg_sess
                        .func()
                        .blocks
                        .iter()
                        .map(|b| (b.start_address, b.id))
                        .collect();
                    (block_id, insn_idx) = dbg_sess.position();
                    continue;
                }
                break;
            }
            Op::BranchInd => {
                let target = resolve_concrete_val(&insn.inputs[0], &pre_cpu, &temp_shadow, arch);
                if let Some(&next) = addr_to_block.get(&target) {
                    block_id = next;
                    insn_idx = 0;
                    continue;
                }
                if dbg_sess.jump_or_load_target(analysis_opt, target) {
                    addr_to_block = dbg_sess
                        .func()
                        .blocks
                        .iter()
                        .map(|b| (b.start_address, b.id))
                        .collect();
                    (block_id, insn_idx) = dbg_sess.position();
                    continue;
                }
                break;
            }
            Op::Return => {
                break;
            }
            Op::Select
                if sym_inputs.len() >= 3
                    && sym_inputs[0].1
                    && !sym_inputs[1].1
                    && !sym_inputs[2].1 =>
            {
                let cond_concrete =
                    resolve_concrete_cond(&insn.inputs[0], &pre_cpu, &temp_shadow, arch);
                let taken = cond_concrete != 0;
                let vpc_val = vpc_reg.and_then(|r| pre_cpu.registers.get(r).copied());
                branches.push(BranchPoint {
                    pc: insn.address,
                    vpc_val,
                    cond: sym_inputs[0].0.clone(),
                    taken,
                    emitted_idx: emitted.len(),
                });
                if let Some(out) = &insn.output {
                    let chosen = if taken {
                        sym_inputs[1].0.offset
                    } else {
                        sym_inputs[2].0.offset
                    };
                    bind_sym_out(
                        arch,
                        &mut sym_regs,
                        &mut sym_temps,
                        &mut sym_mem,
                        entry_sp,
                        out,
                        (VarNode::constant(chosen, out.size), false),
                    );
                }
            }
            Op::Call | Op::CallInd => {
                if let Some((target, _rv, sym_args, arg_regs, ram_chunks)) = internal_call_info {
                    let out_sz = insn.output.as_ref().map_or(8, |o| o.size);
                    next_temp_id += 1;
                    let dst = VarNode::temp(next_temp_id, out_sz);
                    let mut call_inputs = Vec::with_capacity(1 + sym_args.len());
                    call_inputs.push(VarNode::constant(target, 8));
                    for (sv, _) in sym_args {
                        call_inputs.push(sv);
                    }
                    emitted.push(ZirInsn {
                        address: insn.address,
                        op: Op::Call,
                        output: Some(dst.clone()),
                        inputs: call_inputs,
                        note: Some("devirt_nested_call".into()),
                    });
                    if let Some(out) = &insn.output {
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (dst, true),
                        );
                    } else {
                        let rreg = VarNode::reg(ret_reg_for_arch(arch), out_sz);
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            &rreg,
                            (dst, true),
                        );
                    }
                    discovered_callees.push(DiscoveredCallee {
                        target,
                        arg_regs,
                        ram_chunks,
                    });
                } else if let Some(out) = &insn.output {
                    let cval = if out.space == Space::Register {
                        post_cpu
                            .registers
                            .get(&canonical_reg(arch, out.name.as_deref().unwrap_or("")))
                            .copied()
                            .unwrap_or(0)
                    } else {
                        0
                    };
                    bind_sym_out(
                        arch,
                        &mut sym_regs,
                        &mut sym_temps,
                        &mut sym_mem,
                        entry_sp,
                        out,
                        (VarNode::constant(cval, out.size), false),
                    );
                }
            }
            _ => {
                if let Some(out) = &insn.output {
                    let self_zero = matches!(insn.op, Op::Xor | Op::Sub)
                        && sym_inputs.len() == 2
                        && sym_inputs[0].0 == sym_inputs[1].0;
                    if self_zero {
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (VarNode::constant(0, out.size), false),
                        );
                    } else if insn.op == Op::Copy && insn.note.as_deref() != Some("addr_of") {
                        let (src_v, src_t) = sym_inputs[0].clone();
                        let adapted = adapt_width(
                            src_v,
                            out.size,
                            insn.address,
                            &mut next_temp_id,
                            &mut emitted,
                            src_t,
                        );
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (adapted, src_t),
                        );
                    } else if any_tainted {
                        next_temp_id += 1;
                        let dst = VarNode::temp(next_temp_id, out.size);
                        let inputs: Vec<VarNode> = sym_inputs.into_iter().map(|(v, _)| v).collect();
                        emitted.push(ZirInsn {
                            address: insn.address,
                            op: insn.op,
                            output: Some(dst.clone()),
                            inputs,
                            note: insn.note.clone(),
                        });
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (dst, true),
                        );
                    } else {
                        let cval = if out.space == Space::Register {
                            post_cpu
                                .registers
                                .get(&canonical_reg(arch, out.name.as_deref().unwrap_or("")))
                                .copied()
                                .unwrap_or(0)
                        } else if out.space == Space::Stack {
                            dbg_sess
                                .emulator()
                                .read_int_for_shadow(entry_sp.wrapping_add(out.offset), out.size)
                        } else {
                            temp_shadow.get(&out.offset).copied().unwrap_or(0)
                        };
                        bind_sym_out(
                            arch,
                            &mut sym_regs,
                            &mut sym_temps,
                            &mut sym_mem,
                            entry_sp,
                            out,
                            (VarNode::constant(cval, out.size), false),
                        );
                    }
                }
            }
        }

        if stop_opt.is_some() {
            break;
        }
        insn_idx += 1;
    }

    // Extract return variable
    let rreg = ret_reg_for_arch(arch);
    let ret_var = sym_regs
        .get(rreg)
        .map(|(v, _)| v.clone())
        .unwrap_or_else(|| VarNode::constant(orig_ret, 8));

    // Backward dependency slice from `ret_var`, `branches`, and emitted tainted `Store`s
    let mut live_keys: BTreeSet<(Space, u64)> = BTreeSet::new();
    if ret_var.space != Space::Constant {
        live_keys.insert(ret_var.base_key());
    }
    for bp in &branches {
        if bp.cond.space != Space::Constant {
            live_keys.insert(bp.cond.base_key());
        }
    }
    for insn in &emitted {
        if insn.op == Op::Store {
            for inp in &insn.inputs {
                if inp.space != Space::Constant {
                    live_keys.insert(inp.base_key());
                }
            }
        }
    }

    let mut keep = vec![false; emitted.len()];
    for (idx, insn) in emitted.iter().enumerate().rev() {
        let needed = insn.op == Op::Store
            || insn
                .output
                .as_ref()
                .is_some_and(|o| live_keys.contains(&o.base_key()));
        if needed {
            keep[idx] = true;
            for inp in &insn.inputs {
                if inp.space != Space::Constant {
                    live_keys.insert(inp.base_key());
                }
            }
        }
    }

    // Remap branch `emitted_idx` across filtered instructions
    let mut prefix_map = vec![0usize; emitted.len() + 1];
    let mut kept_insns = Vec::new();
    for (i, (insn, &k)) in emitted.into_iter().zip(&keep).enumerate() {
        prefix_map[i] = kept_insns.len();
        if k {
            kept_insns.push(insn);
        }
    }
    prefix_map[keep.len()] = kept_insns.len();
    for bp in &mut branches {
        bp.emitted_idx = prefix_map[bp.emitted_idx.min(keep.len())];
    }

    Ok(SlicedTrace {
        trace_id: trace_id.to_owned(),
        input_regs: input_regs.clone(),
        original_return: orig_ret,
        insns: kept_insns,
        branches,
        ret_var,
        raw_steps: steps,
        discovered_callees,
    })
}

fn adapt_width(
    v: VarNode,
    target_bytes: u16,
    addr: u64,
    next_id: &mut u64,
    emitted: &mut Vec<ZirInsn>,
    tainted: bool,
) -> VarNode {
    if v.size == target_bytes || v.space == Space::Constant {
        let mut out = v;
        out.size = target_bytes;
        return out;
    }
    if !tainted {
        return v;
    }
    *next_id += 1;
    let dst = VarNode::temp(*next_id, target_bytes);
    emitted.push(ZirInsn {
        address: addr,
        op: if target_bytes < v.size {
            Op::Trunc
        } else {
            Op::ZExt
        },
        output: Some(dst.clone()),
        inputs: vec![v],
        note: None,
    });
    dst
}

fn bind_sym_out(
    arch: Architecture,
    sym_regs: &mut BTreeMap<String, (VarNode, bool)>,
    sym_temps: &mut BTreeMap<u64, (VarNode, bool)>,
    sym_mem: &mut BTreeMap<u64, (VarNode, u16, bool)>,
    entry_sp: u64,
    out: &VarNode,
    val: (VarNode, bool),
) {
    match out.space {
        Space::Register => {
            if let Some(name) = &out.name {
                sym_regs.insert(canonical_reg(arch, name), val);
            }
        }
        Space::Temp => {
            sym_temps.insert(out.offset, val);
        }
        Space::Stack => {
            let c_addr = entry_sp.wrapping_add(out.offset);
            let end = c_addr.saturating_add(u64::from(out.size));
            sym_mem.retain(|&k, (_, ksz, _)| {
                let kend = k.saturating_add(u64::from(*ksz));
                kend <= c_addr || k >= end
            });
            sym_mem.insert(c_addr, (val.0, out.size, val.1));
        }
        _ => {}
    }
}

#[allow(clippy::too_many_arguments)]
fn resolve_sym_var(
    arch: Architecture,
    emu: &ZirEmulator,
    temp_shadow: &BTreeMap<u64, u64>,
    sym_regs: &BTreeMap<String, (VarNode, bool)>,
    sym_temps: &BTreeMap<u64, (VarNode, bool)>,
    sym_mem: &BTreeMap<u64, (VarNode, u16, bool)>,
    entry_sp: u64,
    addr: u64,
    next_temp_id: &mut u64,
    emitted: &mut Vec<ZirInsn>,
    node: &VarNode,
) -> (VarNode, bool) {
    match node.space {
        Space::Constant => (node.clone(), false),
        Space::Register => {
            let name = node.name.as_deref().unwrap_or("");
            let canon = canonical_reg(arch, name);
            if let Some((sv, tainted)) = sym_regs.get(&canon)
                && *tainted
            {
                let v = if matches!(arch, Architecture::X86 | Architecture::X86_64)
                    && matches!(
                        name.to_ascii_lowercase().as_str(),
                        "ah" | "bh" | "ch" | "dh"
                    ) {
                    let wide = adapt_width(
                        sv.clone(),
                        sv.size.max(2),
                        addr,
                        next_temp_id,
                        emitted,
                        true,
                    );
                    let wide_sz = wide.size;
                    *next_temp_id += 1;
                    let shifted = VarNode::temp(*next_temp_id, wide_sz);
                    emitted.push(ZirInsn {
                        address: addr,
                        op: Op::LShr,
                        output: Some(shifted.clone()),
                        inputs: vec![wide, VarNode::constant(8, wide_sz)],
                        note: None,
                    });
                    adapt_width(shifted, 1, addr, next_temp_id, emitted, true)
                } else {
                    adapt_width(sv.clone(), node.size, addr, next_temp_id, emitted, true)
                };
                return (v, true);
            }
            let mask = if node.size >= 8 {
                u64::MAX
            } else {
                (1u64 << (node.size * 8)) - 1
            };
            (
                VarNode::constant(emu.get_reg(name) & mask, node.size),
                false,
            )
        }
        Space::Temp => {
            if let Some((sv, tainted)) = sym_temps.get(&node.offset) {
                let v = if *tainted && sv.size != node.size {
                    adapt_width(sv.clone(), node.size, addr, next_temp_id, emitted, true)
                } else {
                    sv.clone()
                };
                return (v, *tainted);
            }
            let mask = if node.size >= 8 {
                u64::MAX
            } else {
                (1u64 << (node.size * 8)) - 1
            };
            let cv = temp_shadow.get(&node.offset).copied().unwrap_or(0) & mask;
            (VarNode::constant(cv, node.size), false)
        }
        Space::Stack => {
            let c_addr = entry_sp.wrapping_add(node.offset);
            if let Some((stored_var, stored_sz, true)) = sym_mem.get(&c_addr).cloned() {
                let adapted = if stored_sz == node.size {
                    stored_var
                } else {
                    adapt_width(stored_var, node.size, addr, next_temp_id, emitted, true)
                };
                return (adapted, true);
            }
            let cv = emu.read_int_for_shadow(c_addr, node.size);
            (VarNode::constant(cv, node.size), false)
        }
        _ => (node.clone(), false),
    }
}

fn resolve_concrete_val(
    node: &VarNode,
    cpu: &crate::CpuState,
    temp_shadow: &BTreeMap<u64, u64>,
    arch: Architecture,
) -> u64 {
    let mask = if node.size >= 8 {
        u64::MAX
    } else {
        (1u64 << (node.size * 8)) - 1
    };
    let raw = match node.space {
        Space::Constant => node.offset,
        Space::Register => {
            let canon = canonical_reg(arch, node.name.as_deref().unwrap_or(""));
            cpu.registers.get(&canon).copied().unwrap_or(0)
        }
        Space::Temp => temp_shadow.get(&node.offset).copied().unwrap_or(0),
        _ => node.offset,
    };
    raw & mask
}

fn resolve_concrete_cond(
    node: &VarNode,
    cpu: &crate::CpuState,
    temp_shadow: &BTreeMap<u64, u64>,
    arch: Architecture,
) -> u64 {
    resolve_concrete_val(node, cpu, temp_shadow, arch)
}

fn resolve_concrete_addr(
    emu: &ZirEmulator,
    entry_sp: u64,
    node: &VarNode,
    temp_shadow: &BTreeMap<u64, u64>,
) -> u64 {
    match node.space {
        Space::Constant | Space::Ram => node.offset,
        Space::Stack => entry_sp.wrapping_add_signed(node.offset as i64),
        Space::Temp => temp_shadow.get(&node.offset).copied().unwrap_or(0),
        Space::Register => {
            let name = node.name.as_deref().unwrap_or("");
            if name.contains(['+', '-', '*', ',']) {
                // Evaluate simple register offset expression like "x29 - 16" or "rsp + 8"
                let parts: Vec<&str> = name.split_whitespace().collect();
                if parts.len() == 3 {
                    let base = emu.get_reg(parts[0]);
                    let off = if let Some(h) = parts[2]
                        .strip_prefix("0x")
                        .or_else(|| parts[2].strip_prefix("0X"))
                    {
                        u64::from_str_radix(h, 16).unwrap_or(0)
                    } else {
                        parts[2].parse::<u64>().unwrap_or(0)
                    };
                    return match parts[1] {
                        "+" => base.wrapping_add(off),
                        "-" => base.wrapping_sub(off),
                        _ => base,
                    };
                }
            }
            emu.get_reg(name)
        }
    }
}

fn eval_concrete_temp(
    insn: &ZirInsn,
    cpu: &crate::CpuState,
    post_emu: &ZirEmulator,
    temp_shadow: &BTreeMap<u64, u64>,
    pre_mem_addr: Option<u64>,
    entry_sp: u64,
) -> Option<u64> {
    let arch = post_emu.architecture;
    let in_at = |i: usize| {
        insn.inputs.get(i).map(|n| {
            if n.space == Space::Stack {
                post_emu.read_int_for_shadow(entry_sp.wrapping_add(n.offset), n.size)
            } else {
                resolve_concrete_val(n, cpu, temp_shadow, arch)
            }
        })
    };
    let sz = insn.output.as_ref().map_or(8, |o| o.size).clamp(1, 8);
    let mask = if sz == 8 {
        u64::MAX
    } else {
        (1u64 << (sz * 8)) - 1
    };
    let val = match insn.op {
        Op::Copy if insn.note.as_deref() == Some("addr_of") => {
            let inp = insn.inputs.first()?;
            match inp.space {
                Space::Stack => entry_sp.wrapping_add(inp.offset),
                Space::Ram | Space::Constant => inp.offset,
                _ => in_at(0)?,
            }
        }
        Op::Copy => in_at(0)?,
        Op::Load => post_emu.read_int_for_shadow(pre_mem_addr?, sz),
        Op::Add => in_at(0)?.wrapping_add(in_at(1)?),
        Op::Sub => in_at(0)?.wrapping_sub(in_at(1)?),
        Op::Mul => in_at(0)?.wrapping_mul(in_at(1)?),
        Op::UDiv => in_at(0)?.checked_div(in_at(1)?).unwrap_or(0),
        Op::URem => in_at(0)?.checked_rem(in_at(1)?).unwrap_or(0),
        Op::And => in_at(0)? & in_at(1)?,
        Op::Or => in_at(0)? | in_at(1)?,
        Op::Xor => in_at(0)? ^ in_at(1)?,
        Op::Not => !in_at(0)?,
        Op::Neg => in_at(0)?.wrapping_neg(),
        Op::Shl => in_at(0)?.wrapping_shl((in_at(1)? & 63) as u32),
        Op::LShr => in_at(0)?.wrapping_shr((in_at(1)? & 63) as u32),
        Op::ZExt | Op::Trunc => in_at(0)?,
        Op::SExt => {
            let src_sz = insn.inputs.first()?.size.clamp(1, 8);
            zeus_ir::smt::sign_extend_u64(in_at(0)?, (src_sz * 8) as u8)
        }
        Op::Eq => u64::from(in_at(0)? == in_at(1)?),
        Op::Ne => u64::from(in_at(0)? != in_at(1)?),
        Op::ULt => u64::from(in_at(0)? < in_at(1)?),
        Op::ULe => u64::from(in_at(0)? <= in_at(1)?),
        Op::SLt => {
            let src_sz = insn.inputs.first()?.size.clamp(1, 8);
            let a = zeus_ir::smt::sign_extend_u64(in_at(0)?, (src_sz * 8) as u8) as i64;
            let b = zeus_ir::smt::sign_extend_u64(in_at(1)?, (src_sz * 8) as u8) as i64;
            u64::from(a < b)
        }
        Op::SLe => {
            let src_sz = insn.inputs.first()?.size.clamp(1, 8);
            let a = zeus_ir::smt::sign_extend_u64(in_at(0)?, (src_sz * 8) as u8) as i64;
            let b = zeus_ir::smt::sign_extend_u64(in_at(1)?, (src_sz * 8) as u8) as i64;
            u64::from(a <= b)
        }
        Op::Select => {
            if in_at(0)? != 0 {
                in_at(1)?
            } else {
                in_at(2)?
            }
        }
        Op::Arm64Flags(kind) => kind.evaluate(in_at(0)?, in_at(1)?, insn.inputs.first()?.size)?,
        Op::Arm64Condition(cond) => u64::from(cond.evaluate(in_at(0)?)?),
        Op::X86Flags(kind) => {
            let extra = in_at(2).unwrap_or(0);
            kind.evaluate(in_at(0)?, in_at(1)?, insn.inputs.first()?.size, extra)
        }
        Op::X86Condition(cond) => u64::from(cond.evaluate(in_at(0)?)?),
        _ => return None,
    };
    Some(val & mask)
}

/// Attempt to fold repeated VM loop iterations into a genuine cyclic guarded `do-while`
/// `ZirFunction` CFG with named loop-carried state Phi registers (`__vm_loop_*`).
///
/// Supports:
/// - Repeating loop-header branch groups of stride `1..=4` (e.g. multiple `cmov*` updates
///   guarded by the same condition in compiled VMs).
/// - Optional dead-update pruning on the final exiting iteration (matched as an ordered
///   subsequence of the continuing iteration body).
/// - Optional pre-loop zero-trip guard branching to an early-exit trace.
/// - Optional 2-way post-loop exit branch diamond when traces observe both post-loop outcomes.
fn try_build_virtual_loop_cfg(
    name: &str,
    arch: Architecture,
    traces: &[SlicedTrace],
) -> Option<ZirFunction> {
    let main_trace = traces.iter().max_by_key(|t| t.branches.len())?;
    if main_trace.branches.len() < 3 {
        return None;
    }

    // Locate a contiguous repeating loop header group of stride `1..=4` with >= 2 continue
    // iterations followed by a matching exit group where the first branch flips direction.
    let mut best_run: Option<(usize, usize, usize, bool)> = None;
    let brs = &main_trace.branches;
    for stride in 1..=4usize {
        let mut i = 0usize;
        while i + stride * 2 < brs.len() {
            let cont_taken = brs[i].taken;
            let same_shape = |a: usize, b: usize| -> bool {
                (0..stride).all(|s| {
                    brs[a + s].pc == brs[b + s].pc && brs[a + s].vpc_val == brs[b + s].vpc_val
                })
            };
            let same_dirs = |a: usize, b: usize| -> bool {
                (0..stride).all(|s| brs[a + s].taken == brs[b + s].taken)
            };
            let mut k = 1usize;
            while i + (k + 1) * stride <= brs.len()
                && same_shape(i, i + k * stride)
                && same_dirs(i, i + k * stride)
            {
                k += 1;
            }
            if k >= 2
                && i + (k + 1) * stride <= brs.len()
                && same_shape(i, i + k * stride)
                && brs[i + k * stride].taken != cont_taken
            {
                let total_groups = k + 1;
                if best_run.as_ref().is_none_or(|&(_, btot, bstride, _)| {
                    total_groups > btot || (total_groups == btot && stride < bstride)
                }) {
                    best_run = Some((i, total_groups, stride, cont_taken));
                }
                i += (k + 1) * stride;
            } else {
                i += 1;
            }
        }
    }
    let (start_b, run_len, stride, cont_taken) = best_run?;
    let exit_b = start_b + (run_len - 1) * stride;
    let total_iters = run_len - 1;

    // Optional pre-loop guard (e.g. zero-trip `cnt == 0` guard) observed taking the opposite
    // direction in another trace.
    let pre_guard_idx: Option<usize> = (0..start_b).find(|&g| {
        traces.iter().any(|t| {
            t.branches.get(g).is_some_and(|tb| {
                tb.pc == brs[g].pc && tb.vpc_val == brs[g].vpc_val && tb.taken != brs[g].taken
            })
        })
    });

    for peel in [0usize, 1usize] {
        if peel >= total_iters || (total_iters - peel) < 2 {
            continue;
        }
        let hdr_b = start_b + peel * stride;
        let num_matched = total_iters - peel;
        let all_slices: Vec<&[ZirInsn]> = (0..num_matched)
            .map(|m| {
                let s = brs[hdr_b + m * stride].emitted_idx;
                let e = brs[hdr_b + (m + 1) * stride].emitted_idx;
                &main_trace.insns[s..e]
            })
            .collect();
        let body_len = all_slices[0].len();
        if body_len == 0 {
            continue;
        }

        // Check whether all iterations have identical shape, or whether only the final exiting
        // iteration dropped dead loop-carried updates (e.g. `cnt -= 1` pruned by backward slicing).
        let shapes_equal = |a: &[ZirInsn], b: &[ZirInsn]| -> bool {
            a.len() == b.len()
                && a.iter().zip(b.iter()).all(|(x, y)| {
                    x.op == y.op
                        && x.inputs.len() == y.inputs.len()
                        && x.output.is_some() == y.output.is_some()
                })
        };
        let exact_last = shapes_equal(all_slices[0], all_slices[num_matched - 1]);
        let core_len = if exact_last {
            num_matched
        } else {
            if num_matched < 3 {
                continue;
            }
            num_matched - 1
        };
        let slices = &all_slices[..core_len];
        if slices[1..].iter().any(|sl| !shapes_equal(slices[0], sl)) {
            continue;
        }

        // For a shortened exiting slice, map each exiting instruction index to its matching
        // position in `slices[0]` as an ordered subsequence (matching op, arity, address).
        let last_slice = all_slices[num_matched - 1];
        let last_to_body_pos: Option<Vec<usize>> = if exact_last {
            Some((0..body_len).collect())
        } else {
            let mut mapping = Vec::with_capacity(last_slice.len());
            let mut bp = 0usize;
            let mut ok = true;
            for li in last_slice {
                let mut found = None;
                while bp < body_len {
                    let bi = &slices[0][bp];
                    bp += 1;
                    if bi.op == li.op
                        && bi.address == li.address
                        && bi.inputs.len() == li.inputs.len()
                        && bi.output.is_some() == li.output.is_some()
                    {
                        found = Some(bp - 1);
                        break;
                    }
                }
                if let Some(pos) = found {
                    mapping.push(pos);
                } else {
                    ok = false;
                    break;
                }
            }
            if ok { Some(mapping) } else { None }
        };
        let Some(last_pos_map) = last_to_body_pos else {
            continue;
        };

        let iter_def_maps: Vec<BTreeMap<u64, usize>> = slices
            .iter()
            .map(|sl| {
                let mut map = BTreeMap::new();
                for (p, insn) in sl.iter().enumerate() {
                    if let Some(out) = &insn.output
                        && out.space == Space::Temp
                    {
                        map.insert(out.offset, p);
                    }
                }
                map
            })
            .collect();

        #[derive(Clone, Eq, PartialEq, Ord, PartialOrd)]
        enum StateDesc {
            Carried {
                init: VarNode,
                step_pos: usize,
                size: u16,
            },
            Induction {
                init: u64,
                step: u64,
                size: u16,
            },
        }

        let mut next_synth_temp = 0x9000_0000_u64;
        for insn in &main_trace.insns {
            if let Some(out) = &insn.output
                && out.space == Space::Temp
            {
                next_synth_temp = next_synth_temp.max(out.offset.saturating_add(1));
            }
        }

        let mut next_loop_reg = 0usize;
        let mut alloc_loop_reg = |size: u16| -> VarNode {
            let id = next_loop_reg;
            next_loop_reg += 1;
            VarNode::reg(format!("__vm_loop_{id}"), size)
        };

        let mut state_map: BTreeMap<StateDesc, VarNode> = BTreeMap::new();
        let mut body_template: Vec<ZirInsn> = Vec::with_capacity(body_len);
        let mut local_temps: Vec<VarNode> = Vec::with_capacity(body_len);
        for insn in slices[0] {
            if let Some(out) = &insn.output {
                next_synth_temp += 1;
                local_temps.push(VarNode::temp(next_synth_temp, out.size));
            } else {
                local_temps.push(VarNode::constant(0, 1));
            }
        }

        let mut valid_loop = true;
        for p in 0..body_len {
            let i0 = &slices[0][p];
            let mut new_inputs = Vec::with_capacity(i0.inputs.len());
            for arg_idx in 0..i0.inputs.len() {
                let v0 = &slices[0][p].inputs[arg_idx];
                let v1 = &slices[1][p].inputs[arg_idx];

                // Case A: identical across ALL matched iterations -> loop-invariant!
                if slices.iter().all(|sl| sl[p].inputs[arg_idx] == *v0)
                    && !(v0.space == Space::Temp && iter_def_maps[0].contains_key(&v0.offset))
                {
                    new_inputs.push(v0.clone());
                    continue;
                }

                // Case B: intra-iteration temp defined at same `def_p < p` in every slice
                if v0.space == Space::Temp
                    && let Some(&def_p) = iter_def_maps[0].get(&v0.offset)
                    && def_p < p
                    && (1..slices.len()).all(|m| {
                        slices[m][p].inputs[arg_idx].space == Space::Temp
                            && iter_def_maps[m].get(&slices[m][p].inputs[arg_idx].offset)
                                == Some(&def_p)
                    })
                {
                    new_inputs.push(local_temps[def_p].clone());
                    continue;
                }

                // Case C: loop-carried value from previous iteration's instruction `step_pos`!
                if v1.space == Space::Temp
                    && let Some(&step_pos) = iter_def_maps[0].get(&v1.offset)
                    && (1..slices.len()).all(|m| {
                        slices[m][p].inputs[arg_idx].space == Space::Temp
                            && iter_def_maps[m - 1].get(&slices[m][p].inputs[arg_idx].offset)
                                == Some(&step_pos)
                    })
                    && !(v0.space == Space::Temp && iter_def_maps[0].contains_key(&v0.offset))
                {
                    let desc = StateDesc::Carried {
                        init: v0.clone(),
                        step_pos,
                        size: v0.size,
                    };
                    let lvar = state_map
                        .entry(desc)
                        .or_insert_with(|| alloc_loop_reg(v0.size));
                    new_inputs.push(lvar.clone());
                    continue;
                }

                // Case D: linearly stepping concrete induction variable (Const(c0), Const(c1), ...)
                if v0.space == Space::Constant && v1.space == Space::Constant {
                    let c0 = v0.offset;
                    let c1 = v1.offset;
                    let step = c1.wrapping_sub(c0);
                    let linear_ok = step != 0
                        && (2..slices.len()).all(|m| {
                            let vm = &slices[m][p].inputs[arg_idx];
                            vm.space == Space::Constant
                                && vm.offset == c0.wrapping_add(step.wrapping_mul(m as u64))
                        });
                    if linear_ok {
                        let desc = StateDesc::Induction {
                            init: c0,
                            step,
                            size: v0.size,
                        };
                        let lvar = state_map
                            .entry(desc)
                            .or_insert_with(|| alloc_loop_reg(v0.size));
                        new_inputs.push(lvar.clone());
                        continue;
                    }
                }

                valid_loop = false;
                break;
            }
            if !valid_loop {
                break;
            }
            body_template.push(ZirInsn {
                address: i0.address,
                op: i0.op,
                output: i0.output.as_ref().map(|_| local_temps[p].clone()),
                inputs: new_inputs,
                note: i0.note.clone(),
            });
        }
        if !valid_loop || state_map.is_empty() {
            continue;
        }

        // Locate the canonical condition temp computed inside `slices[m]` for
        // `br[hdr_b + (m + 1) * stride].cond`.
        let cond_pos = if brs[hdr_b + stride].cond.space == Space::Temp {
            iter_def_maps[0]
                .get(&brs[hdr_b + stride].cond.offset)
                .copied()
        } else {
            None
        };
        let Some(cond_idx) = cond_pos else {
            continue;
        };
        let cond_consistent = (1..slices.len()).all(|m| {
            let bc = &brs[hdr_b + (m + 1) * stride].cond;
            bc.space == Space::Temp && iter_def_maps[m].get(&bc.offset) == Some(&cond_idx)
        });
        if !cond_consistent {
            continue;
        }
        let cond_var = local_temps[cond_idx].clone();

        // Build `last_temp_to_lvar` mapping temps from the exiting iteration (and carried step
        // positions) back to their loop-carried registers.
        let mut step_pos_to_lvar: BTreeMap<usize, VarNode> = BTreeMap::new();
        for (desc, lvar) in &state_map {
            if let StateDesc::Carried { step_pos, .. } = desc {
                step_pos_to_lvar.insert(*step_pos, lvar.clone());
            }
        }
        let mut last_def_map: BTreeMap<u64, usize> = BTreeMap::new();
        let mut last_temp_to_lvar: BTreeMap<u64, VarNode> = BTreeMap::new();
        for (li, &bpos) in last_slice.iter().zip(last_pos_map.iter()) {
            if let Some(out) = &li.output
                && out.space == Space::Temp
            {
                last_def_map.insert(out.offset, bpos);
                if let Some(lvar) = step_pos_to_lvar.get(&bpos) {
                    last_temp_to_lvar.insert(out.offset, lvar.clone());
                }
            }
        }
        // Also collect the exact `(address, op)` of each carried `step_pos` so we can remap
        // post-loop branch tails from shorter exiting traces (e.g. 1-iteration traces).
        let carried_sigs: Vec<(u64, Op, VarNode)> = step_pos_to_lvar
            .iter()
            .map(|(&sp, lv)| (slices[0][sp].address, slices[0][sp].op, lv.clone()))
            .collect();

        let post_start = brs[exit_b + stride - 1].emitted_idx;
        let remap_post_var = |v: &VarNode| -> Option<VarNode> {
            if v.space == Space::Temp && last_def_map.contains_key(&v.offset) {
                last_temp_to_lvar.get(&v.offset).cloned()
            } else {
                Some(v.clone())
            }
        };

        // Check if there is a post-loop conditional branch after `exit_b + stride - 1` whose
        // opposite direction appears in another trace.
        let post_br_idx = (exit_b + stride..brs.len()).find(|&pb| {
            traces.iter().any(|t| {
                t.branches.iter().any(|tb| {
                    tb.pc == brs[pb].pc
                        && tb.vpc_val == brs[pb].vpc_val
                        && tb.taken != brs[pb].taken
                })
            })
        });

        let ret_reg = VarNode::reg(ret_reg_for_arch(arch), main_trace.ret_var.size);
        let pre_addr = 0x10_0000_u64;
        let pre_guard_early_addr = 0x10_0080_u64;
        let prolog_addr = 0x10_0100_u64;
        let early_addr = 0x10_0200_u64;
        let body_addr = 0x10_0400_u64;
        let exit_addr = 0x10_0500_u64;
        let exit_then_addr = 0x10_0600_u64;
        let exit_else_addr = 0x10_0700_u64;

        struct ExitBranchInfo {
            cond: VarNode,
            then_tail: Vec<ZirInsn>,
            then_ret: VarNode,
            else_tail: Vec<ZirInsn>,
            else_ret: VarNode,
        }
        let mut exit_prefix: Vec<ZirInsn> = Vec::new();
        let mut exit_branch_info: Option<ExitBranchInfo> = None;
        let mut post_ok = true;

        if let Some(pb) = post_br_idx {
            let pbr = &brs[pb];
            // Prefix before the post-loop branch
            for insn in &main_trace.insns[post_start..pbr.emitted_idx] {
                let mut ni = insn.clone();
                for inp in &mut ni.inputs {
                    if let Some(rv) = remap_post_var(inp) {
                        *inp = rv;
                    } else {
                        post_ok = false;
                        break;
                    }
                }
                if !post_ok {
                    break;
                }
                exit_prefix.push(ni);
            }
            let Some(remapped_pcond) = remap_post_var(&pbr.cond) else {
                continue;
            };
            // Taken/main tail
            let mut main_tail = Vec::new();
            for insn in &main_trace.insns[pbr.emitted_idx..] {
                let mut ni = insn.clone();
                for inp in &mut ni.inputs {
                    if let Some(rv) = remap_post_var(inp) {
                        *inp = rv;
                    } else {
                        post_ok = false;
                        break;
                    }
                }
                if !post_ok {
                    break;
                }
                main_tail.push(ni);
            }
            let Some(main_ret) = remap_post_var(&main_trace.ret_var) else {
                continue;
            };

            // Find an alternative trace taking the opposite outcome at the same post-loop PC.
            let alt_pair = traces.iter().find_map(|t| {
                let ab = t.branches.iter().rev().find(|tb| {
                    tb.pc == pbr.pc && tb.vpc_val == pbr.vpc_val && tb.taken != pbr.taken
                })?;
                // Map temps defined in `t` before `ab.emitted_idx` matching carried `(address, op)`
                // (most recent definition wins) to their `__vm_loop_*` registers.
                let mut alt_map: BTreeMap<u64, VarNode> = BTreeMap::new();
                for ti in &t.insns[..ab.emitted_idx] {
                    if let Some(out) = &ti.output
                        && out.space == Space::Temp
                        && let Some((_, _, lv)) = carried_sigs
                            .iter()
                            .find(|(a, o, _)| *a == ti.address && *o == ti.op)
                    {
                        alt_map.insert(out.offset, lv.clone());
                    }
                }
                let mut alt_temp_renumber: BTreeMap<u64, VarNode> = BTreeMap::new();
                let mut alt_tail: Vec<ZirInsn> =
                    Vec::with_capacity(t.insns[ab.emitted_idx..].len());
                for ti in &t.insns[ab.emitted_idx..] {
                    let mut ni = ti.clone();
                    for inp in &mut ni.inputs {
                        if inp.space == Space::Temp {
                            if let Some(rv) = alt_temp_renumber.get(&inp.offset) {
                                *inp = rv.clone();
                            } else if let Some(lv) = alt_map.get(&inp.offset) {
                                *inp = lv.clone();
                            }
                        }
                    }
                    if let Some(out) = &ni.output
                        && out.space == Space::Temp
                    {
                        next_synth_temp += 1;
                        let fresh = VarNode::temp(next_synth_temp, out.size);
                        alt_temp_renumber.insert(out.offset, fresh.clone());
                        ni.output = Some(fresh);
                    }
                    alt_tail.push(ni);
                }
                let alt_ret = if t.ret_var.space == Space::Temp {
                    alt_temp_renumber
                        .get(&t.ret_var.offset)
                        .or_else(|| alt_map.get(&t.ret_var.offset))
                        .cloned()
                        .unwrap_or_else(|| t.ret_var.clone())
                } else {
                    t.ret_var.clone()
                };
                Some((alt_tail, alt_ret))
            });
            let Some((alt_tail, alt_ret)) = alt_pair else {
                continue;
            };
            let (then_tail, then_ret, else_tail, else_ret) = if pbr.taken {
                (main_tail, main_ret, alt_tail, alt_ret)
            } else {
                (alt_tail, alt_ret, main_tail, main_ret)
            };
            exit_branch_info = Some(ExitBranchInfo {
                cond: remapped_pcond,
                then_tail,
                then_ret,
                else_tail,
                else_ret,
            });
        } else {
            for insn in &main_trace.insns[post_start..] {
                let mut ni = insn.clone();
                for inp in &mut ni.inputs {
                    if let Some(rv) = remap_post_var(inp) {
                        *inp = rv;
                    } else {
                        post_ok = false;
                        break;
                    }
                }
                if !post_ok {
                    break;
                }
                exit_prefix.push(ni);
            }
        }
        if !post_ok {
            continue;
        }
        let remapped_ret_single = if exit_branch_info.is_none() {
            match remap_post_var(&main_trace.ret_var) {
                Some(r) => Some(r),
                None => continue,
            }
        } else {
            None
        };

        // Guarded do-while CFG:
        //   [optional pre_guard] -> pre -> [if peel>0: prolog | early]
        //     -> loop_body (runs full body_template, updates state vars, checks cond_var)
        //     -> loop_exit (remapped post + optional 2-way exit diamond)
        let mut blocks: Vec<ZirBlock> = Vec::new();
        let emit_state_init = |insns: &mut Vec<ZirInsn>, addr: u64| {
            for (desc, lvar) in &state_map {
                let init_node = match desc {
                    StateDesc::Carried { init, .. } => init.clone(),
                    StateDesc::Induction { init, size, .. } => VarNode::constant(*init, *size),
                };
                insns.push(ZirInsn {
                    address: addr,
                    op: Op::Copy,
                    output: Some(lvar.clone()),
                    inputs: vec![init_node],
                    note: None,
                });
            }
        };

        let mut loop_pre_id: usize = 0;
        let mut entry_preds: Vec<usize> = Vec::new();

        if let Some(pg) = pre_guard_idx
            && peel == 0
        {
            let pg_br = &brs[pg];
            let pg_early_trace = traces.iter().find(|t| {
                t.branches.get(pg).is_some_and(|tb| {
                    tb.pc == pg_br.pc && tb.vpc_val == pg_br.vpc_val && tb.taken != pg_br.taken
                })
            });
            let pg_early_tail = pg_early_trace
                .map(|et| et.insns[et.branches[pg].emitted_idx..].to_vec())
                .unwrap_or_default();
            let pg_early_ret = pg_early_trace
                .map(|et| et.ret_var.clone())
                .unwrap_or_else(|| VarNode::constant(0, main_trace.ret_var.size));

            let guard_id = 0usize;
            let guard_early_id = 1usize;
            let pre_id = 2usize;
            loop_pre_id = pre_id;
            entry_preds.push(guard_id);

            let mut g_insns = main_trace.insns[..pg_br.emitted_idx].to_vec();
            let go_pre_on_true = pg_br.taken;
            g_insns.push(ZirInsn {
                address: pg_br.pc,
                op: Op::CBranch,
                output: None,
                inputs: vec![
                    pg_br.cond.clone(),
                    VarNode::constant(
                        if go_pre_on_true {
                            prolog_addr
                        } else {
                            pre_guard_early_addr
                        },
                        8,
                    ),
                ],
                note: Some("devirt_pre_loop_guard".into()),
            });
            blocks.push(ZirBlock {
                id: guard_id,
                start_address: pre_addr,
                insns: g_insns,
                predecessors: Vec::new(),
                successors: if go_pre_on_true {
                    vec![guard_early_id, pre_id]
                } else {
                    vec![pre_id, guard_early_id]
                },
            });

            let mut ge_insns = pg_early_tail;
            if pg_early_ret != ret_reg {
                ge_insns.push(ZirInsn {
                    address: pre_guard_early_addr,
                    op: Op::Copy,
                    output: Some(ret_reg.clone()),
                    inputs: vec![pg_early_ret],
                    note: None,
                });
            }
            ge_insns.push(ZirInsn {
                address: pre_guard_early_addr,
                op: Op::Return,
                output: None,
                inputs: vec![ret_reg.clone()],
                note: None,
            });
            blocks.push(ZirBlock {
                id: guard_early_id,
                start_address: pre_guard_early_addr,
                insns: ge_insns,
                predecessors: vec![guard_id],
                successors: Vec::new(),
            });
        }

        let body_id: usize;
        let exit_id: usize;
        let body_pre_pred: usize;
        let exit_pre_pred: usize;
        if peel > 0 {
            let early_trace = traces.iter().find(|t| {
                t.branches
                    .get(start_b)
                    .is_some_and(|b| b.taken != cont_taken)
            });
            let early_insns_tail = early_trace
                .map(|et| et.insns[et.branches[start_b].emitted_idx..].to_vec())
                .unwrap_or_default();
            let early_ret = early_trace
                .map(|et| et.ret_var.clone())
                .unwrap_or_else(|| VarNode::constant(0, main_trace.ret_var.size));

            let pre_id = blocks.len();
            let prolog_id = pre_id + 1;
            let early_id = pre_id + 2;
            body_id = pre_id + 3;
            exit_id = pre_id + 4;
            body_pre_pred = prolog_id;
            exit_pre_pred = prolog_id;

            let mut pre_insns = main_trace.insns[..brs[start_b].emitted_idx].to_vec();
            pre_insns.push(ZirInsn {
                address: brs[start_b].pc,
                op: Op::CBranch,
                output: None,
                inputs: vec![
                    brs[start_b].cond.clone(),
                    VarNode::constant(if cont_taken { prolog_addr } else { early_addr }, 8),
                ],
                note: Some("devirt_loop_guard".into()),
            });
            blocks.push(ZirBlock {
                id: pre_id,
                start_address: pre_addr,
                insns: pre_insns,
                predecessors: entry_preds,
                successors: if cont_taken {
                    vec![early_id, prolog_id]
                } else {
                    vec![prolog_id, early_id]
                },
            });

            let mut prolog_insns =
                main_trace.insns[brs[start_b].emitted_idx..brs[hdr_b].emitted_idx].to_vec();
            emit_state_init(&mut prolog_insns, prolog_addr);
            prolog_insns.push(ZirInsn {
                address: brs[hdr_b].pc,
                op: Op::CBranch,
                output: None,
                inputs: vec![
                    brs[hdr_b].cond.clone(),
                    VarNode::constant(if cont_taken { body_addr } else { exit_addr }, 8),
                ],
                note: Some("devirt_loop_prolog_guard".into()),
            });
            blocks.push(ZirBlock {
                id: prolog_id,
                start_address: prolog_addr,
                insns: prolog_insns,
                predecessors: vec![pre_id],
                successors: if cont_taken {
                    vec![exit_id, body_id]
                } else {
                    vec![body_id, exit_id]
                },
            });

            let mut early_body = early_insns_tail;
            if early_ret != ret_reg {
                early_body.push(ZirInsn {
                    address: early_addr,
                    op: Op::Copy,
                    output: Some(ret_reg.clone()),
                    inputs: vec![early_ret],
                    note: None,
                });
            }
            early_body.push(ZirInsn {
                address: early_addr,
                op: Op::Return,
                output: None,
                inputs: vec![ret_reg.clone()],
                note: None,
            });
            blocks.push(ZirBlock {
                id: early_id,
                start_address: early_addr,
                insns: early_body,
                predecessors: vec![pre_id],
                successors: Vec::new(),
            });
        } else {
            let pre_id = loop_pre_id;
            body_id = pre_id + 1;
            exit_id = pre_id + 2;
            body_pre_pred = pre_id;
            exit_pre_pred = pre_id;

            let pre_slice_start = pre_guard_idx.map_or(0, |pg| brs[pg].emitted_idx);
            let mut pre_insns =
                main_trace.insns[pre_slice_start..brs[start_b].emitted_idx].to_vec();
            emit_state_init(&mut pre_insns, prolog_addr);
            pre_insns.push(ZirInsn {
                address: brs[start_b].pc,
                op: Op::CBranch,
                output: None,
                inputs: vec![
                    brs[start_b].cond.clone(),
                    VarNode::constant(if cont_taken { body_addr } else { exit_addr }, 8),
                ],
                note: Some("devirt_loop_guard".into()),
            });
            blocks.push(ZirBlock {
                id: pre_id,
                start_address: if pre_guard_idx.is_some() {
                    prolog_addr
                } else {
                    pre_addr
                },
                insns: pre_insns,
                predecessors: entry_preds,
                successors: if cont_taken {
                    vec![exit_id, body_id]
                } else {
                    vec![body_id, exit_id]
                },
            });
        }

        // Guarded do-while body block: executes `body_template` (which also computes `cond_var`),
        // updates `__vm_loop_*` registers, then branches back to `body_addr` on `cont_taken`!
        let mut body_insns: Vec<ZirInsn> = body_template;
        let mut staged_updates: Vec<(VarNode, VarNode)> = Vec::new();
        for (desc, lvar) in &state_map {
            let next_val = match desc {
                StateDesc::Carried { step_pos, .. } => local_temps[*step_pos].clone(),
                StateDesc::Induction { step, size, .. } => {
                    next_synth_temp += 1;
                    let iv_next = VarNode::temp(next_synth_temp, *size);
                    body_insns.push(ZirInsn {
                        address: body_addr,
                        op: Op::Add,
                        output: Some(iv_next.clone()),
                        inputs: vec![lvar.clone(), VarNode::constant(*step, *size)],
                        note: None,
                    });
                    iv_next
                }
            };
            next_synth_temp += 1;
            let stage = VarNode::temp(next_synth_temp, lvar.size);
            body_insns.push(ZirInsn {
                address: body_addr,
                op: Op::Copy,
                output: Some(stage.clone()),
                inputs: vec![next_val],
                note: None,
            });
            staged_updates.push((lvar.clone(), stage));
        }
        for (lvar, stage) in staged_updates {
            body_insns.push(ZirInsn {
                address: body_addr,
                op: Op::Copy,
                output: Some(lvar),
                inputs: vec![stage],
                note: None,
            });
        }
        body_insns.push(ZirInsn {
            address: body_addr,
            op: Op::CBranch,
            output: None,
            inputs: vec![
                cond_var.clone(),
                VarNode::constant(if cont_taken { body_addr } else { exit_addr }, 8),
            ],
            note: Some("devirt_loop_backedge".into()),
        });
        blocks.push(ZirBlock {
            id: body_id,
            start_address: body_addr,
            insns: body_insns,
            predecessors: vec![body_pre_pred, body_id],
            successors: if cont_taken {
                vec![exit_id, body_id]
            } else {
                vec![body_id, exit_id]
            },
        });

        // Exit block (receives both guarded fallthrough and loop exit), optionally branching
        // into a 2-way post-loop diamond.
        if let Some(ExitBranchInfo {
            cond: pcond,
            mut then_tail,
            then_ret,
            mut else_tail,
            else_ret,
        }) = exit_branch_info
        {
            let then_id = exit_id + 1;
            let else_id = exit_id + 2;
            exit_prefix.push(ZirInsn {
                address: exit_addr,
                op: Op::CBranch,
                output: None,
                inputs: vec![pcond, VarNode::constant(exit_then_addr, 8)],
                note: Some("devirt_post_loop_branch".into()),
            });
            blocks.push(ZirBlock {
                id: exit_id,
                start_address: exit_addr,
                insns: exit_prefix,
                predecessors: vec![exit_pre_pred, body_id],
                successors: vec![else_id, then_id],
            });

            if then_ret != ret_reg {
                then_tail.push(ZirInsn {
                    address: exit_then_addr,
                    op: Op::Copy,
                    output: Some(ret_reg.clone()),
                    inputs: vec![then_ret],
                    note: None,
                });
            }
            then_tail.push(ZirInsn {
                address: exit_then_addr,
                op: Op::Return,
                output: None,
                inputs: vec![ret_reg.clone()],
                note: None,
            });
            blocks.push(ZirBlock {
                id: then_id,
                start_address: exit_then_addr,
                insns: then_tail,
                predecessors: vec![exit_id],
                successors: Vec::new(),
            });

            if else_ret != ret_reg {
                else_tail.push(ZirInsn {
                    address: exit_else_addr,
                    op: Op::Copy,
                    output: Some(ret_reg.clone()),
                    inputs: vec![else_ret],
                    note: None,
                });
            }
            else_tail.push(ZirInsn {
                address: exit_else_addr,
                op: Op::Return,
                output: None,
                inputs: vec![ret_reg],
                note: None,
            });
            blocks.push(ZirBlock {
                id: else_id,
                start_address: exit_else_addr,
                insns: else_tail,
                predecessors: vec![exit_id],
                successors: Vec::new(),
            });
        } else {
            let remapped_ret = remapped_ret_single.unwrap();
            if remapped_ret != ret_reg {
                exit_prefix.push(ZirInsn {
                    address: exit_addr,
                    op: Op::Copy,
                    output: Some(ret_reg.clone()),
                    inputs: vec![remapped_ret],
                    note: None,
                });
            }
            exit_prefix.push(ZirInsn {
                address: exit_addr,
                op: Op::Return,
                output: None,
                inputs: vec![ret_reg],
                note: None,
            });
            blocks.push(ZirBlock {
                id: exit_id,
                start_address: exit_addr,
                insns: exit_prefix,
                predecessors: vec![exit_pre_pred, body_id],
                successors: Vec::new(),
            });
        }

        return Some(ZirFunction {
            name: format!("{name}_devirt"),
            architecture: arch,
            entry: 0,
            blocks,
            is_ssa: false,
        });
    }

    None
}

/// Merge multiple sliced traces into a structured multi-path `ZirFunction` CFG.
fn merge_sliced_traces(name: &str, arch: Architecture, traces: &[SlicedTrace]) -> ZirFunction {
    let mut blocks: Vec<ZirBlock> = Vec::new();
    let refs: Vec<(&SlicedTrace, usize)> = traces.iter().map(|t| (t, 0)).collect();
    build_cfg_node(&refs, &mut blocks, arch, 0x10_0000);

    // Populate predecessors from successors
    let edges: Vec<(usize, usize)> = blocks
        .iter()
        .flat_map(|b| b.successors.iter().map(move |&s| (b.id, s)))
        .collect();
    for (u, v) in edges {
        if let Some(target) = blocks.get_mut(v)
            && !target.predecessors.contains(&u)
        {
            target.predecessors.push(u);
        }
    }

    ZirFunction {
        name: format!("{name}_devirt"),
        architecture: arch,
        entry: 0,
        blocks,
        is_ssa: false,
    }
}

fn build_cfg_node(
    items: &[(&SlicedTrace, usize)],
    blocks: &mut Vec<ZirBlock>,
    arch: Architecture,
    synth_base: u64,
) -> usize {
    let bid = blocks.len();
    let start_address = synth_base + (bid as u64) * 0x100;
    blocks.push(ZirBlock {
        id: bid,
        start_address,
        insns: Vec::new(),
        predecessors: Vec::new(),
        successors: Vec::new(),
    });

    // Find first branch index where traces diverge (some took true, some took false).
    // Use the item with the most remaining branches as representative so shorter early-exit
    // paths cannot mask later branch points in 3+ path VMs.
    let rep = items
        .iter()
        .max_by_key(|(t, cur)| t.branches.len().saturating_sub(*cur))
        .copied()
        .unwrap_or(items[0]);
    let mut div_branch: Option<(usize, VarNode, u64)> = None;
    for (rel_idx, bp) in rep.0.branches[rep.1..].iter().enumerate() {
        let b_idx = rep.1 + rel_idx;
        let any_true = items
            .iter()
            .any(|(t, _)| t.branches.get(b_idx).is_some_and(|b| b.taken));
        let any_false = items
            .iter()
            .any(|(t, _)| t.branches.get(b_idx).is_some_and(|b| !b.taken));
        if any_true && any_false {
            div_branch = Some((b_idx, bp.cond.clone(), bp.pc));
            break;
        }
    }

    let insn_start = if rep.1 == 0 {
        0
    } else {
        rep.0.branches[rep.1 - 1].emitted_idx
    };

    if let Some((b_idx, cond, pc)) = div_branch {
        let insn_end = rep.0.branches[b_idx].emitted_idx;
        let mut prefix: Vec<ZirInsn> = rep.0.insns[insn_start..insn_end].to_vec();

        let then_items: Vec<(&SlicedTrace, usize)> = items
            .iter()
            .filter(|(t, _)| t.branches.get(b_idx).is_some_and(|b| b.taken))
            .map(|(t, _)| (*t, b_idx + 1))
            .collect();
        let else_items: Vec<(&SlicedTrace, usize)> = items
            .iter()
            .filter(|(t, _)| t.branches.get(b_idx).is_some_and(|b| !b.taken))
            .map(|(t, _)| (*t, b_idx + 1))
            .collect();

        let else_id = build_cfg_node(&else_items, blocks, arch, synth_base);
        let then_id = build_cfg_node(&then_items, blocks, arch, synth_base);
        let then_addr = blocks[then_id].start_address;
        prefix.push(ZirInsn {
            address: pc,
            op: Op::CBranch,
            output: None,
            inputs: vec![cond, VarNode::constant(then_addr, 8)],
            note: Some("devirt_branch".into()),
        });
        blocks[bid].insns = prefix;
        blocks[bid].successors = vec![else_id, then_id];
    } else {
        let mut body: Vec<ZirInsn> = rep.0.insns[insn_start..].to_vec();
        let ret_reg = VarNode::reg(ret_reg_for_arch(arch), rep.0.ret_var.size);
        let ret_addr = body.last().map_or(start_address, |i| i.address);
        if rep.0.ret_var != ret_reg {
            body.push(ZirInsn {
                address: ret_addr,
                op: Op::Copy,
                output: Some(ret_reg.clone()),
                inputs: vec![rep.0.ret_var.clone()],
                note: None,
            });
        }
        body.push(ZirInsn {
            address: ret_addr,
            op: Op::Return,
            output: None,
            inputs: vec![ret_reg],
            note: None,
        });
        blocks[bid].insns = body;
    }

    bid
}

struct SliceSmtLifter<'a> {
    arch: Architecture,
    defs: BTreeMap<u64, &'a ZirInsn>,
    reg_to_id: BTreeMap<String, usize>,
    id_to_reg: BTreeMap<usize, String>,
    misc_to_id: BTreeMap<(Space, u64, String), usize>,
    next_id: usize,
}

impl<'a> SliceSmtLifter<'a> {
    fn new(insns: &'a [ZirInsn], arch: Architecture) -> Self {
        let mut defs = BTreeMap::new();
        for insn in insns {
            if let Some(out) = &insn.output
                && out.space == Space::Temp
            {
                defs.insert(out.offset, insn);
            }
        }
        Self {
            arch,
            defs,
            reg_to_id: BTreeMap::new(),
            id_to_reg: BTreeMap::new(),
            misc_to_id: BTreeMap::new(),
            next_id: 0,
        }
    }

    fn var_for(&mut self, node: &VarNode, w: u8) -> BvExpr {
        if node.space == Space::Register {
            let name = canonical_reg(self.arch, node.name.as_deref().unwrap_or("reg"));
            let id = if let Some(&id) = self.reg_to_id.get(&name) {
                id
            } else {
                let id = self.next_id;
                self.next_id += 1;
                self.reg_to_id.insert(name.clone(), id);
                self.id_to_reg.insert(id, name);
                id
            };
            let base = BvExpr::Var { id, width: 64 };
            return if w < 64 {
                BvExpr::Trunc {
                    expr: Box::new(base),
                    to_width: w,
                }
            } else {
                base
            };
        }
        let key = (
            node.space,
            node.offset,
            node.name.clone().unwrap_or_default(),
        );
        let id = if let Some(&id) = self.misc_to_id.get(&key) {
            id
        } else {
            let id = self.next_id;
            self.next_id += 1;
            self.misc_to_id.insert(key, id);
            id
        };
        BvExpr::Var {
            id,
            width: w.clamp(1, 64),
        }
    }

    fn lift_expr(&mut self, node: &VarNode, width_hint: u8, depth: usize) -> BvExpr {
        let w = (node.size.clamp(1, 8) as u8) * 8;
        if node.space == Space::Constant {
            return BvExpr::c(node.offset, w);
        }
        if depth >= 64 || node.space != Space::Temp {
            return self.var_for(node, w.min(64));
        }
        let Some(&insn) = self.defs.get(&node.offset) else {
            return self.var_for(node, w.max(width_hint.min(64)));
        };
        match (insn.op, insn.inputs.as_slice()) {
            (Op::Copy, [a]) => self.lift_expr(a, w, depth + 1),
            (Op::ZExt, [a]) => {
                let inner = self.lift_expr(a, w, depth + 1);
                if inner.width() >= w {
                    inner
                } else {
                    BvExpr::ZExt {
                        expr: Box::new(inner),
                        to_width: w,
                    }
                }
            }
            (Op::SExt, [a]) => {
                let inner = self.lift_expr(a, w, depth + 1);
                if inner.width() >= w {
                    inner
                } else {
                    BvExpr::SExt {
                        expr: Box::new(inner),
                        to_width: w,
                    }
                }
            }
            (Op::Trunc, [a]) => {
                let inner = self.lift_expr(a, w, depth + 1);
                if inner.width() <= w {
                    inner
                } else {
                    BvExpr::Trunc {
                        expr: Box::new(inner),
                        to_width: w,
                    }
                }
            }
            (Op::Neg, [a]) => BvExpr::Neg(Box::new(self.lift_expr(a, w, depth + 1))),
            (Op::Not, [a]) => BvExpr::Not(Box::new(self.lift_expr(a, w, depth + 1))),
            (
                op @ (Op::Add
                | Op::Sub
                | Op::Mul
                | Op::UDiv
                | Op::URem
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Shl
                | Op::LShr
                | Op::AShr),
                [a, b],
            ) => {
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                match op {
                    Op::Add => BvExpr::Add(Box::new(la), Box::new(lb)),
                    Op::Sub => BvExpr::Sub(Box::new(la), Box::new(lb)),
                    Op::Mul => BvExpr::Mul(Box::new(la), Box::new(lb)),
                    Op::UDiv => BvExpr::UDiv(Box::new(la), Box::new(lb)),
                    Op::URem => BvExpr::URem(Box::new(la), Box::new(lb)),
                    Op::And => BvExpr::And(Box::new(la), Box::new(lb)),
                    Op::Or => BvExpr::Or(Box::new(la), Box::new(lb)),
                    Op::Xor => BvExpr::Xor(Box::new(la), Box::new(lb)),
                    Op::Shl => BvExpr::Shl(Box::new(la), Box::new(lb)),
                    Op::LShr => BvExpr::LShr(Box::new(la), Box::new(lb)),
                    Op::AShr => BvExpr::AShr(Box::new(la), Box::new(lb)),
                    _ => unreachable!(),
                }
            }
            (Op::Select, [c, t, e]) => {
                if let Some(cond) = self.lift_pred(c, depth + 1) {
                    let (lt, le) = self.lift_bin_aligned(t, e, w, depth + 1);
                    BvExpr::Ite {
                        cond: Box::new(cond),
                        then_e: Box::new(lt),
                        else_e: Box::new(le),
                    }
                } else {
                    self.var_for(node, w)
                }
            }
            _ => self.var_for(node, w),
        }
    }

    fn lift_bin_aligned(
        &mut self,
        a: &VarNode,
        b: &VarNode,
        target_w: u8,
        depth: usize,
    ) -> (BvExpr, BvExpr) {
        let la = if a.space == Space::Constant {
            BvExpr::c(a.offset, target_w)
        } else {
            self.lift_expr(a, target_w, depth)
        };
        let lb = if b.space == Space::Constant {
            BvExpr::c(b.offset, target_w)
        } else {
            self.lift_expr(b, target_w, depth)
        };
        align_widths(la, lb, target_w)
    }

    fn lift_pred(&mut self, cond: &VarNode, depth: usize) -> Option<BvPred> {
        if depth >= 64 {
            return None;
        }
        if cond.space == Space::Constant {
            return Some(BvPred::Bool(cond.offset != 0));
        }
        if cond.space != Space::Temp {
            let expr = self.var_for(cond, (cond.size.clamp(1, 8) as u8) * 8);
            let w = expr.width();
            return Some(BvPred::Ne(expr, BvExpr::c(0, w)));
        }
        let insn = self.defs.get(&cond.offset).copied()?;
        match (insn.op, insn.inputs.as_slice()) {
            (Op::Copy, [a]) => self.lift_pred(a, depth + 1),
            (Op::Not, [a]) => Some(BvPred::Not(Box::new(self.lift_pred(a, depth + 1)?))),
            (Op::Xor, [a, b])
                if b.space == Space::Constant && (b.offset & 1) == 1 && a.size == 1 =>
            {
                Some(BvPred::Not(Box::new(self.lift_pred(a, depth + 1)?)))
            }
            (Op::Eq, [a, b]) if b.space == Space::Constant && b.offset == 0 && a.size == 1 => {
                if let Some(inner) = self.lift_pred(a, depth + 1) {
                    return Some(BvPred::Not(Box::new(inner)));
                }
                let w = ((a.size.clamp(1, 8)) as u8) * 8;
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                Some(BvPred::Eq(la, lb))
            }
            (Op::Ne, [a, b]) if b.space == Space::Constant && b.offset == 0 && a.size == 1 => {
                if let Some(inner) = self.lift_pred(a, depth + 1) {
                    return Some(inner);
                }
                let w = ((a.size.clamp(1, 8)) as u8) * 8;
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                Some(BvPred::Ne(la, lb))
            }
            (op @ (Op::Eq | Op::Ne | Op::ULt | Op::ULe | Op::SLt | Op::SLe), [a, b]) => {
                let w = (a.size.max(b.size).clamp(1, 8) as u8) * 8;
                let (la, lb) = self.lift_bin_aligned(a, b, w, depth + 1);
                Some(match op {
                    Op::Eq => BvPred::Eq(la, lb),
                    Op::Ne => BvPred::Ne(la, lb),
                    Op::ULt => BvPred::ULt(la, lb),
                    Op::ULe => BvPred::ULe(la, lb),
                    Op::SLt => BvPred::SLt(la, lb),
                    Op::SLe => BvPred::SLe(la, lb),
                    _ => unreachable!(),
                })
            }
            (Op::Arm64Condition(c), [flags]) => self.lift_arm64_cond(c, flags, depth + 1),
            (Op::X86Condition(c), [flags]) => self.lift_x86_cond(c, flags, depth + 1),
            _ => {
                let expr = self.lift_expr(cond, 64, depth);
                let w = expr.width();
                Some(BvPred::Ne(expr, BvExpr::c(0, w)))
            }
        }
    }

    fn lift_arm64_cond(
        &mut self,
        cond: Arm64Cond,
        flags: &VarNode,
        depth: usize,
    ) -> Option<BvPred> {
        if cond == Arm64Cond::Always {
            return Some(BvPred::Bool(true));
        }
        let writer = self.defs.get(&flags.offset).copied()?;
        let Op::Arm64Flags(kind) = writer.op else {
            return None;
        };
        let [lhs, rhs] = writer.inputs.as_slice() else {
            return None;
        };
        let w = (lhs.size.clamp(1, 8) as u8) * 8;
        let (la, lb) = self.lift_bin_aligned(lhs, rhs, w, depth + 1);
        match (kind, cond) {
            (Arm64FlagOp::And, Arm64Cond::Eq) => Some(BvPred::Eq(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (Arm64FlagOp::And, Arm64Cond::Ne) => Some(BvPred::Ne(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (Arm64FlagOp::Subtract, Arm64Cond::Eq) => Some(BvPred::Eq(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Ne) => Some(BvPred::Ne(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Lo) => Some(BvPred::ULt(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Hs) => Some(BvPred::ULe(lb, la)),
            (Arm64FlagOp::Subtract, Arm64Cond::Ls) => Some(BvPred::ULe(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Hi) => Some(BvPred::ULt(lb, la)),
            (Arm64FlagOp::Subtract, Arm64Cond::Lt) => Some(BvPred::SLt(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Ge) => Some(BvPred::SLe(lb, la)),
            (Arm64FlagOp::Subtract, Arm64Cond::Le) => Some(BvPred::SLe(la, lb)),
            (Arm64FlagOp::Subtract, Arm64Cond::Gt) => Some(BvPred::SLt(lb, la)),
            _ => None,
        }
    }

    fn lift_x86_cond(&mut self, cond: X86Cond, flags: &VarNode, depth: usize) -> Option<BvPred> {
        let writer = self.defs.get(&flags.offset).copied()?;
        let Op::X86Flags(kind) = writer.op else {
            return None;
        };
        let [lhs, rhs, ..] = writer.inputs.as_slice() else {
            return None;
        };
        let w = (lhs.size.clamp(1, 8) as u8) * 8;
        let (la, lb) = self.lift_bin_aligned(lhs, rhs, w, depth + 1);
        match (kind, cond) {
            (X86FlagOp::And, X86Cond::Equal) => Some(BvPred::Eq(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (X86FlagOp::And, X86Cond::NotEqual) => Some(BvPred::Ne(
                BvExpr::And(Box::new(la), Box::new(lb)),
                BvExpr::c(0, w),
            )),
            (X86FlagOp::Subtract, c) => {
                let (op, swap) = c.subtraction_comparison()?;
                let (a, b) = if swap { (lb, la) } else { (la, lb) };
                match op {
                    Op::Eq => Some(BvPred::Eq(a, b)),
                    Op::Ne => Some(BvPred::Ne(a, b)),
                    Op::ULt => Some(BvPred::ULt(a, b)),
                    Op::ULe => Some(BvPred::ULe(a, b)),
                    Op::SLt => Some(BvPred::SLt(a, b)),
                    Op::SLe => Some(BvPred::SLe(a, b)),
                    _ => None,
                }
            }
            _ => None,
        }
    }
}

fn align_widths(a: BvExpr, b: BvExpr, target_w: u8) -> (BvExpr, BvExpr) {
    let w = a.width().max(b.width()).max(target_w);
    let fit = |e: BvExpr| {
        if e.width() == w {
            e
        } else if e.width() < w {
            if let BvExpr::Const { value, .. } = e {
                BvExpr::c(value, w)
            } else {
                BvExpr::ZExt {
                    expr: Box::new(e),
                    to_width: w,
                }
            }
        } else {
            BvExpr::Trunc {
                expr: Box::new(e),
                to_width: w,
            }
        }
    };
    (fit(a), fit(b))
}

fn is_stack_frame_reg_name(arch: Architecture, name: &str) -> bool {
    let canon = canonical_reg(arch, name);
    matches!(canon.as_str(), "sp" | "rsp" | "esp" | "rbp" | "ebp" | "x29")
}

/// VTIL-style dead VM-context & overwritten stack/frame store elimination.
pub fn prune_vtil_context_stores(func: &mut ZirFunction, arch: Architecture) -> usize {
    let insns_before = func.instruction_count();
    let stores_dropped = prune_vtil_redundant_stores_and_dead_sp_slots(func, arch);
    if stores_dropped > 0 {
        optimize(func);
    }
    let after = func.instruction_count();
    insns_before.saturating_sub(after).max(stores_dropped)
}

fn prune_vtil_redundant_stores_and_dead_sp_slots(
    func: &mut ZirFunction,
    arch: Architecture,
) -> usize {
    type SsaKey = (Space, u64, u32);
    let key_of = |v: &VarNode| -> SsaKey { (v.space, v.offset, v.version) };

    let mut sp_offsets: BTreeMap<SsaKey, (SsaKey, i64)> = BTreeMap::new();
    for block in &func.blocks {
        for insn in &block.insns {
            for inp in insn.inputs.iter().chain(insn.output.iter()) {
                if inp.space == Space::Register
                    && let Some(name) = inp.name.as_deref()
                    && is_stack_frame_reg_name(arch, name)
                {
                    let k = key_of(inp);
                    sp_offsets.entry(k).or_insert((k, 0));
                }
            }
        }
    }

    for _ in 0..8 {
        let mut changed = false;
        for block in &func.blocks {
            for insn in &block.insns {
                let Some(out) = &insn.output else {
                    continue;
                };
                let ok = key_of(out);
                if sp_offsets.contains_key(&ok) {
                    continue;
                }
                let derived = match (insn.op, insn.inputs.as_slice()) {
                    (Op::Copy | Op::ZExt | Op::SExt | Op::Trunc, [a]) => {
                        sp_offsets.get(&key_of(a)).copied()
                    }
                    (Op::Add, [a, b]) if b.space == Space::Constant => sp_offsets
                        .get(&key_of(a))
                        .map(|&(base, off)| (base, off.wrapping_add(b.offset as i64))),
                    (Op::Add, [a, b]) if a.space == Space::Constant => sp_offsets
                        .get(&key_of(b))
                        .map(|&(base, off)| (base, off.wrapping_add(a.offset as i64))),
                    (Op::Sub, [a, b]) if b.space == Space::Constant => sp_offsets
                        .get(&key_of(a))
                        .map(|&(base, off)| (base, off.wrapping_sub(b.offset as i64))),
                    _ => None,
                };
                if let Some(entry) = derived {
                    sp_offsets.insert(ok, entry);
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }

    let mut sp_escapes = false;
    let mut loaded_sp_slots: BTreeSet<(SsaKey, i64)> = BTreeSet::new();
    for block in &func.blocks {
        for insn in &block.insns {
            match insn.op {
                Op::Call | Op::CallInd => {
                    if insn.inputs.len() > 1 {
                        sp_escapes = true;
                    }
                }
                Op::Return => {
                    for inp in &insn.inputs {
                        if sp_offsets.contains_key(&key_of(inp)) {
                            sp_escapes = true;
                        }
                    }
                }
                Op::Store if insn.inputs.len() >= 2 => {
                    if !sp_offsets.contains_key(&key_of(&insn.inputs[0]))
                        && sp_offsets.contains_key(&key_of(&insn.inputs[1]))
                    {
                        sp_escapes = true;
                    }
                }
                Op::Load if !insn.inputs.is_empty() => {
                    if let Some(&slot) = sp_offsets.get(&key_of(&insn.inputs[0])) {
                        loaded_sp_slots.insert(slot);
                    } else if matches!(insn.inputs[0].space, Space::Temp | Space::Register) {
                        // A dynamic Load from a non-stack-constant address might read an escaped pointer
                    }
                }
                _ => {
                    if let Some(out) = &insn.output
                        && !sp_offsets.contains_key(&key_of(out))
                        && insn
                            .inputs
                            .iter()
                            .any(|i| sp_offsets.contains_key(&key_of(i)))
                    {
                        sp_escapes = true;
                    }
                }
            }
        }
    }

    let mut dropped = 0usize;
    for block in &mut func.blocks {
        let len = block.insns.len();
        let mut kill = vec![false; len];

        let mut last_store: BTreeMap<SsaKey, usize> = BTreeMap::new();
        for (i, insn) in block.insns.iter().enumerate() {
            match insn.op {
                Op::Store if insn.inputs.len() >= 2 => {
                    let ak = key_of(&insn.inputs[0]);
                    if let Some(prev_i) = last_store.insert(ak, i) {
                        kill[prev_i] = true;
                    }
                }
                Op::Load | Op::Call | Op::CallInd | Op::Return => {
                    last_store.clear();
                }
                _ => {}
            }
        }

        if !sp_escapes {
            for (i, insn) in block.insns.iter().enumerate() {
                if insn.op == Op::Store
                    && insn.inputs.len() >= 2
                    && let Some(&slot) = sp_offsets.get(&key_of(&insn.inputs[0]))
                    && !loaded_sp_slots.contains(&slot)
                {
                    kill[i] = true;
                }
            }
        }

        let before = block.insns.len();
        let mut idx = 0usize;
        block.insns.retain(|_| {
            let keep = !kill[idx];
            idx += 1;
            keep
        });
        dropped += before - block.insns.len();
    }
    dropped
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::trace::import_jsonl_trace;

    #[test]
    fn detect_vm_structure_identifies_dispatcher_and_handlers() {
        let jsonl = r#"
{"step":1,"pc":"0x401000","op":"branch_ind","branch_target":"0x401100","regs":{"x0":"1","sp":"0x7fff0000"}}
{"step":2,"pc":"0x401100","op":"exec","regs":{"x0":"1","sp":"0x7fff0000"}}
{"step":3,"pc":"0x401000","op":"branch_ind","branch_target":"0x401200","regs":{"x0":"2","sp":"0x7fff0000"}}
{"step":4,"pc":"0x401200","op":"exec","regs":{"x0":"2","sp":"0x7fff0000"}}
{"step":5,"pc":"0x401000","op":"branch_ind","branch_target":"0x401100","regs":{"x0":"3","sp":"0x7fff0000"}}
"#;
        let tr = import_jsonl_trace(jsonl, Architecture::Arm64, "vm1", 0x401000).expect("jsonl");
        let report = detect_vm_structure(&[tr], Architecture::Arm64);
        assert_eq!(report.dispatcher_pcs, vec![0x401000]);
        assert_eq!(report.unique_handlers, vec![0x401100, 0x401200]);
        assert_eq!(report.handler_count, 3);
        assert_eq!(report.total_trace_steps, 5);
    }

    #[test]
    fn devirtualizes_looping_vm_trace_into_cyclic_cfg() {
        // Synthetic VM loop trace matching `sum = 0; for (i = 0; i < n; i++) sum = sum ^ (a + i)`
        // Trace 1 (n=3): 3 iterations + exit
        // Trace 2 (n=0): immediate exit returning 0
        let n_reg = VarNode::reg("x1", 8);
        let a_reg = VarNode::reg("x0", 8);

        let build_trace = |n: u64, a: u64, tid: &str| -> SlicedTrace {
            let mut insns = Vec::new();
            let mut branches = Vec::new();
            let mut sum_var = VarNode::constant(0, 8);
            let mut sum_val = 0u64;
            let mut next_t = 0x2000_u64;
            for iter in 0..=n {
                next_t += 1;
                let cond = VarNode::temp(next_t, 1);
                insns.push(ZirInsn {
                    address: 0x10_1000,
                    op: Op::ULt,
                    output: Some(cond.clone()),
                    inputs: vec![VarNode::constant(iter, 8), n_reg.clone()],
                    note: None,
                });
                let taken = iter < n;
                branches.push(BranchPoint {
                    pc: 0x10_1004,
                    vpc_val: Some(0x10),
                    cond,
                    taken,
                    emitted_idx: insns.len(),
                });
                if !taken {
                    break;
                }
                next_t += 1;
                let add_t = VarNode::temp(next_t, 8);
                insns.push(ZirInsn {
                    address: 0x10_1010,
                    op: Op::Add,
                    output: Some(add_t.clone()),
                    inputs: vec![a_reg.clone(), VarNode::constant(iter, 8)],
                    note: None,
                });
                next_t += 1;
                let next_sum = VarNode::temp(next_t, 8);
                insns.push(ZirInsn {
                    address: 0x10_1014,
                    op: Op::Xor,
                    output: Some(next_sum.clone()),
                    inputs: vec![sum_var, add_t],
                    note: None,
                });
                sum_val ^= a.wrapping_add(iter);
                sum_var = next_sum;
            }
            let mut input_regs = BTreeMap::new();
            input_regs.insert("x0".into(), a);
            input_regs.insert("x1".into(), n);
            SlicedTrace {
                trace_id: tid.into(),
                input_regs,
                original_return: sum_val,
                insns,
                branches,
                ret_var: sum_var,
                raw_steps: 100,
                discovered_callees: Vec::new(),
            }
        };

        let tr0 = build_trace(0, 5, "t0");
        let tr3 = build_trace(3, 5, "t3");
        let mut loop_zir = try_build_virtual_loop_cfg("loop_vm", Architecture::Arm64, &[tr0, tr3])
            .expect("should recover cyclic loop CFG");
        // Must contain an actual back-edge!
        assert!(
            loop_zir
                .blocks
                .iter()
                .any(|b| b.successors.iter().any(|&s| s <= b.id)),
            "{loop_zir:#?}"
        );
        to_ssa(&mut loop_zir);
        optimize(&mut loop_zir);

        // Execute synthesized loop CFG directly in ZirEmulator across unseen trip counts n = 0, 1, 7, 15, 25!
        for (a, n) in [(5u64, 0u64), (5, 1), (9, 7), (42, 15), (0x123, 25)] {
            let mut expected = 0u64;
            for i in 0..n {
                expected ^= a.wrapping_add(i);
            }
            let mut emu = ZirEmulator::new(Architecture::Arm64, zeus_core::arch::Endian::Little)
                .with_max_steps(50_000);
            emu.set_reg("x0", a);
            emu.set_reg("x1", n);
            let res = emu.run_function(&loop_zir);
            assert_eq!(res.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(res.return_value, expected);
        }
    }

    #[test]
    fn detect_vm_structure_flags_rolling_key_updates() {
        let jsonl = r#"
{"step":1,"pc":"0x401000","op":"branch_ind","branch_target":"0x401100","regs":{"x0":"1","x9":"0x5d","sp":"0x7fff0000"}}
{"step":2,"pc":"0x401100","op":"Xor","dst_reg":"x9","dst_val":"0x33","regs":{"x0":"1","x9":"0x33","sp":"0x7fff0000"}}
{"step":3,"pc":"0x401000","op":"branch_ind","branch_target":"0x401200","regs":{"x0":"2","x9":"0x33","sp":"0x7fff0000"}}
{"step":4,"pc":"0x401200","op":"Mul","dst_reg":"x9","dst_val":"0xa7","regs":{"x0":"2","x9":"0xa7","sp":"0x7fff0000"}}
{"step":5,"pc":"0x401000","op":"branch_ind","branch_target":"0x401100","regs":{"x0":"3","x9":"0xa7","sp":"0x7fff0000"}}
"#;
        let tr = import_jsonl_trace(jsonl, Architecture::Arm64, "vm_rk", 0x401000).expect("jsonl");
        let report = detect_vm_structure(&[tr], Architecture::Arm64);
        assert!(report.rolling_key_detected, "{report:?}");
        assert!(report.rolling_key_updates >= 2, "{report:?}");
    }

    #[test]
    fn inline_callee_zir_fuses_two_layer_vm_into_single_ssa_function() {
        // Outer function: computes arg0 = x0 + 5, calls inner(0x5000, arg0), returns (res ^ 0x11)
        let x0 = VarNode::reg("x0", 8);
        let t1 = VarNode::temp(10, 8);
        let t2 = VarNode::temp(11, 8);
        let t3 = VarNode::temp(12, 8);
        let mut outer = ZirFunction {
            name: "outer_vm".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x10_0000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x10_0000,
                        op: Op::Add,
                        output: Some(t1.clone()),
                        inputs: vec![x0.clone(), VarNode::constant(5, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x10_0004,
                        op: Op::Call,
                        output: Some(t2.clone()),
                        inputs: vec![VarNode::constant(0x5000, 8), t1],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x10_0008,
                        op: Op::Xor,
                        output: Some(t3.clone()),
                        inputs: vec![t2, VarNode::constant(0x11, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x10_000c,
                        op: Op::Return,
                        output: None,
                        inputs: vec![t3],
                        note: None,
                    },
                ],
            }],
        };

        // Inner function: computes (x0 * 3) + 1
        let it1 = VarNode::temp(20, 8);
        let it2 = VarNode::temp(21, 8);
        let inner = ZirFunction {
            name: "inner_vm".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x20_0000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x20_0000,
                        op: Op::Mul,
                        output: Some(it1.clone()),
                        inputs: vec![x0, VarNode::constant(3, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x20_0004,
                        op: Op::Add,
                        output: Some(it2.clone()),
                        inputs: vec![it1, VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x20_0008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![it2],
                        note: None,
                    },
                ],
            }],
        };

        let mut seq = 1usize;
        assert!(inline_callee_zir(
            &mut outer,
            0x5000,
            &inner,
            Architecture::Arm64,
            "Mach-O",
            &mut seq
        ));
        to_ssa(&mut outer);
        optimize(&mut outer);

        for x in [0u64, 1, 7, 42] {
            let expected = (x.wrapping_add(5).wrapping_mul(3).wrapping_add(1)) ^ 0x11;
            let mut emu = ZirEmulator::new(Architecture::Arm64, zeus_core::arch::Endian::Little)
                .with_max_steps(10_000);
            emu.set_reg("x0", x);
            let res = emu.run_function(&outer);
            assert_eq!(res.stop_reason, EmuStopReason::Returned(expected));
            assert_eq!(res.return_value, expected);
        }
    }

    #[test]
    fn detects_threaded_dispatch_and_prunes_vtil_context_stores() {
        let jsonl = r#"
{"step":1,"pc":"0x501010","op":"branch_ind","branch_target":"0x501100","regs":{"x0":"1","x20":"100","x21":"0x600000","sp":"0x7fff0000"}}
{"step":2,"pc":"0x501120","op":"branch_ind","branch_target":"0x501200","regs":{"x0":"1","x20":"104","x21":"0x600008","sp":"0x7fff0000"}}
{"step":3,"pc":"0x501230","op":"branch_ind","branch_target":"0x501300","regs":{"x0":"1","x20":"108","x21":"0x600000","sp":"0x7fff0000"}}
{"step":4,"pc":"0x501310","op":"xor","dst_reg":"x19","dst_val":"0x55","regs":{"x0":"1","x20":"112","x19":"0x55","sp":"0x7fff0000"}}
{"step":5,"pc":"0x501320","op":"mul","dst_reg":"x19","dst_val":"0xaa","regs":{"x0":"1","x20":"116","x19":"0xaa","sp":"0x7fff0000"}}
"#;
        let tr =
            import_jsonl_trace(jsonl, Architecture::Arm64, "threaded", 0x501000).expect("jsonl");
        let rep = detect_vm_structure(&[tr], Architecture::Arm64);
        assert!(rep.threaded_dispatch_detected, "{rep:?}");
        assert_eq!(rep.threaded_handler_sites.len(), 3);
        assert!(rep.rolling_key_detected, "{rep:?}");

        let sp = VarNode::reg("sp", 8);
        let x0 = VarNode::reg("x0", 8);
        let addr_dead = VarNode::temp(10, 8);
        let val_dead = VarNode::temp(11, 8);
        let ret_t = VarNode::temp(12, 8);
        let mut func = ZirFunction {
            name: "vtil_fn".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Add,
                        output: Some(addr_dead.clone()),
                        inputs: vec![sp, VarNode::constant(0x20, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Xor,
                        output: Some(val_dead.clone()),
                        inputs: vec![x0.clone(), VarNode::constant(0x77, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Store,
                        output: None,
                        inputs: vec![addr_dead, val_dead],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Add,
                        output: Some(ret_t.clone()),
                        inputs: vec![x0, VarNode::constant(5, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Return,
                        output: None,
                        inputs: vec![ret_t],
                        note: None,
                    },
                ],
            }],
        };
        to_ssa(&mut func);
        optimize(&mut func);
        let pruned = prune_vtil_context_stores(&mut func, Architecture::Arm64);
        assert!(pruned >= 1, "expected dead vctx store pruned, got {pruned}");
        assert!(
            func.blocks
                .iter()
                .flat_map(|b| &b.insns)
                .all(|i| i.op != Op::Store)
        );
    }

    #[test]
    fn devirt_enforces_expired_deadline_immediately() {
        let code: &[u8] = &[0x89, 0xF8, 0xC3]; // mov eax, edi; ret
        let analysis = Analysis::analyze(
            std::sync::Arc::from(code),
            None,
            Some(zeus_core::arch::RawOptions {
                architecture: Architecture::X86_64,
                base: 0x1000,
                endian: None,
            }),
        )
        .unwrap();
        let cfg = DeobfConfig {
            deadline: Some(std::time::Instant::now() - std::time::Duration::from_millis(1)),
            ..DeobfConfig::default()
        };
        let err = explore_and_devirtualize_layered(&analysis, 0x1000, &[], &[], None, &cfg, 4, 2)
            .expect_err("expired deadline must abort devirt immediately");
        assert!(
            err.contains("deadline exceeded"),
            "got unexpected err: {err}"
        );
    }
}
