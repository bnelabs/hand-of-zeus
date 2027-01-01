//! Reachable native bodies and call boundaries.

use crate::dispatch::{self, Tables, VirtualCall};
use crate::native_abi;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, HashMap, VecDeque};
use zeus_analysis::analysis::{Analysis, Function};
use zeus_core::arch::Architecture;
use zeus_core::db::StoredInterprocSummary;
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks};
use zeus_types::{CallingConvention, FunctionSignature, ScalarAbi, TypeLibrary, param_registers};

pub(crate) const MAX_CALLEE_BODIES: usize = 128;
const MAX_CALLEE_INSTRUCTIONS: usize = 8_000;
const MAX_GRAPH_INSTRUCTIONS: usize = 64_000;
const MAX_GRAPH_ZIR_INSTRUCTIONS: usize = 24_000;

#[derive(Clone, Copy, Debug)]
pub(crate) struct CallGraphBudget {
    pub max_bodies: usize,
    pub max_callee_insns: usize,
    pub max_graph_zir: usize,
    pub transitive: bool,
}

impl CallGraphBudget {
    pub const fn full() -> Self {
        Self {
            max_bodies: MAX_CALLEE_BODIES,
            max_callee_insns: MAX_CALLEE_INSTRUCTIONS,
            max_graph_zir: MAX_GRAPH_ZIR_INSTRUCTIONS,
            transitive: true,
        }
    }

    pub const fn lazy() -> Self {
        Self {
            max_bodies: 4,
            max_callee_insns: 192,
            max_graph_zir: 1_000,
            transitive: false,
        }
    }

    pub const fn sweep() -> Self {
        Self {
            max_bodies: 0,
            max_callee_insns: 0,
            max_graph_zir: 0,
            transitive: false,
        }
    }
}

#[derive(Clone, Debug, Default, Serialize)]
pub struct CallGraphCoverage {
    pub analyzed_functions: usize,
    pub skipped_bodies: usize,
    pub resolved_indirect_calls: usize,
    pub unresolved_indirect_calls: usize,
    pub tail_calls: usize,
    pub resolved_virtual_calls: usize,
    pub contextual_virtual_calls: usize,
}

#[derive(Default)]
pub(crate) struct CallGraph<'a> {
    pub signatures: BTreeMap<u64, &'a FunctionSignature>,
    pub summaries: BTreeMap<u64, zeus_core::db::StoredInterprocSummary>,
    pub layouts: BTreeMap<u64, ScalarAbi>,
    pub stack_arguments: BTreeMap<u64, Vec<(i64, u16)>>,
    pub regparm_regs: BTreeMap<u64, Vec<&'static str>>,
    pub inferred_layouts: BTreeSet<u64>,
    pub bodies: BTreeMap<u64, ZirFunction>,
    pub arities: BTreeMap<u64, usize>,
    pub variadic: BTreeSet<u64>,
    pub sret_x8: BTreeSet<u64>,
    pub go_write_barriers: BTreeSet<u64>,
    pub coverage: CallGraphCoverage,
    pub virtual_calls: Vec<VirtualCall>,
    pub noreturn: BTreeSet<u64>,
    pub truncated_bodies: BTreeSet<u64>,
    pub root_local_abi_reads: u16,
}

impl CallGraph<'_> {
    pub fn classify_prototypes(
        &mut self,
        root: &ZirFunction,
        library: &TypeLibrary,
        convention: CallingConvention,
    ) {
        self.layouts = self
            .signatures
            .iter()
            .filter_map(|(&address, &signature)| {
                Some((
                    address,
                    ScalarAbi::classify(signature, library, convention)?,
                ))
            })
            .collect();
        let inferred = native_abi::recover_leaf_layouts(
            root,
            &self.bodies,
            &self.signatures.keys().copied().collect(),
            convention,
        );
        self.inferred_layouts = inferred.keys().copied().collect();
        self.layouts.extend(inferred);
        let is_x86_32 = matches!(
            convention,
            CallingConvention::Cdecl
                | CallingConvention::Stdcall
                | CallingConvention::Fastcall
                | CallingConvention::Thiscall
        );
        let (stack_base, stack_stride) = match convention {
            CallingConvention::SysVAmd64 | CallingConvention::SwiftX64 => (8, 8usize),
            CallingConvention::Win64 => (40, 8usize),
            CallingConvention::MipsO32 => (16, 4usize),
            CallingConvention::Cdecl
            | CallingConvention::Stdcall
            | CallingConvention::Fastcall
            | CallingConvention::Thiscall => (4, 4usize),
            _ => return,
        };
        for (&target, body) in &self.bodies {
            if self.signatures.contains_key(&target) || self.layouts.contains_key(&target) {
                continue;
            }
            if is_x86_32 {
                // Detect internal GCC `-mregparm` helpers reading eax/edx/ecx before writing.
                let reads = AbiReads::collect(body, &["eax", "edx", "ecx"]);
                let count = (u16::BITS - reads.local.leading_zeros()) as usize;
                if count > 0 {
                    let regs = &["eax", "edx", "ecx"][..count.min(3)];
                    self.regparm_regs.insert(target, regs.to_vec());
                }
            }
            if !is_x86_32
                && self.arities.get(&target).copied() != Some(param_registers(convention).len())
            {
                continue;
            }
            let slots = crate::native_types::entry_stack_arguments(body, convention);
            let mut prefix = Vec::new();
            let mut expected = stack_base;
            for (offset, bytes) in slots {
                if offset != expected {
                    break;
                }
                prefix.push((offset, bytes));
                expected += i64::from(bytes.max(stack_stride as u16));
            }
            if !prefix.is_empty() {
                self.stack_arguments.insert(target, prefix);
            }
        }
    }
}

pub(crate) fn collect_with_budget<'a>(
    analysis: &Analysis,
    root: &Function,
    lifted: &mut ZirFunction,
    registers: &[&str],
    prototype: impl Fn(u64) -> Option<&'a FunctionSignature>,
    budget: CallGraphBudget,
    precomputed_summaries: Option<&HashMap<u64, StoredInterprocSummary>>,
) -> CallGraph<'a> {
    let summaries_map = precomputed_summaries.or(analysis.interproc_summaries.as_deref());
    let mut graph = CallGraph {
        signatures: BTreeMap::new(),
        summaries: BTreeMap::new(),
        layouts: BTreeMap::new(),
        stack_arguments: BTreeMap::new(),
        regparm_regs: BTreeMap::new(),
        inferred_layouts: BTreeSet::new(),
        bodies: BTreeMap::new(),
        arities: BTreeMap::new(),
        variadic: BTreeSet::new(),
        sret_x8: BTreeSet::new(),
        go_write_barriers: BTreeSet::new(),
        coverage: CallGraphCoverage::default(),
        virtual_calls: Vec::new(),
        noreturn: BTreeSet::new(),
        truncated_bodies: BTreeSet::new(),
        root_local_abi_reads: 0,
    };
    let tables = Tables::new(analysis);
    let receiver = registers.first().copied();
    let root_evidence = dispatch::resolve(&tables, root, lifted, receiver, None);
    graph.virtual_calls.extend(root_evidence.virtual_calls);
    let mut receivers = root_evidence.receivers;
    let root_abi = AbiReads::collect(lifted, registers);
    graph.root_local_abi_reads = root_abi.local;
    graph.coverage.add(&root_abi);
    let mut detected_variadic: BTreeMap<u64, usize> = BTreeMap::new();
    let is_go_runtime_stub = |addr: u64| -> bool {
        analysis.display_name(addr).is_some_and(|n| {
            n.contains("morestack")
                || n.starts_with("runtime.gcWriteBarrier")
                || n.starts_with("runtime.panic")
        })
    };
    let record_go_barrier = |addr: u64, graph: &mut CallGraph<'_>| {
        if analysis
            .display_name(addr)
            .is_some_and(|n| n.starts_with("runtime.gcWriteBarrier"))
        {
            graph.go_write_barriers.insert(addr);
        }
    };
    for insn in lifted.blocks.iter().flat_map(|block| &block.insns) {
        if insn.op == Op::Call
            && let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
        {
            record_go_barrier(target.offset, &mut graph);
        }
    }
    let mut pending: VecDeque<u64> = root_abi.forwarded.keys().copied().collect();
    let mut abi = BTreeMap::from([(root.start, root_abi)]);
    let mut visited = BTreeSet::new();
    let mut remaining = MAX_GRAPH_INSTRUCTIONS;
    let mut remaining_zir = budget.max_graph_zir;

    while let Some(address) = pending.pop_front() {
        if !visited.insert(address) {
            continue;
        }
        if let Some(signature) = prototype(address) {
            let arity = signature.params.len();
            graph.signatures.insert(address, signature);
            graph.arities.insert(address, arity);
            if signature.variadic {
                graph.variadic.insert(address);
            }
        }
        if address == root.start {
            continue;
        }
        if is_go_runtime_stub(address) {
            record_go_barrier(address, &mut graph);
            graph.arities.insert(address, 0);
            detected_variadic.insert(address, 0);
            continue;
        }
        let (function, provisional_body, prov_limit) =
            if let Some(f) = analysis.function(address).filter(|f| f.start == address) {
                (Some(f), None, 0)
            } else if analysis.is_fast_lazy()
                && graph.bodies.len() < budget.max_bodies
                && remaining > 0
                && remaining_zir > 0
                && !analysis.layout.section(address).is_some_and(|section| {
                    section.name.contains("stubs") || section.name.starts_with(".plt")
                })
            {
                let limit = remaining.min(budget.max_callee_insns).min(128);
                let prov = analysis.decode_provisional_function_body(address, limit);
                (None, prov, limit)
            } else {
                continue;
            };
        let fn_name_owned;
        let fn_start;
        let fn_name = if let Some(f) = function {
            fn_start = f.start;
            f.name.as_str()
        } else {
            fn_start = address;
            fn_name_owned = format!("sub_{address:x}");
            fn_name_owned.as_str()
        };
        if analysis.layout.section(address).is_some_and(|section| {
            section.name.contains("stubs") || section.name.starts_with(".plt")
        }) {
            continue;
        }
        if let Some(summary) = summaries_map.and_then(|map| map.get(&address)) {
            graph.summaries.insert(address, summary.clone());
            if !graph.signatures.contains_key(&address)
                && let Some(arity) = summary.arity
            {
                graph.arities.insert(address, usize::from(arity));
            }
            if summary.variadic {
                graph.variadic.insert(address);
            }
            if summary.sret_x8 {
                graph.sret_x8.insert(address);
            }
            if summary.noreturn {
                graph.noreturn.insert(address);
            }
            if !summary.stack_args.is_empty() && !graph.signatures.contains_key(&address) {
                graph
                    .stack_arguments
                    .insert(address, summary.stack_args.clone());
            }
            graph.coverage.skipped_bodies += 1;
            continue;
        }
        let (body_opt, decode_limit) = if provisional_body.is_some() {
            (provisional_body, prov_limit)
        } else if let Some(f) = function {
            let limit = remaining.min(budget.max_callee_insns);
            let b = (graph.bodies.len() < budget.max_bodies && remaining > 0 && remaining_zir > 0)
                .then(|| analysis.function_body(f, limit))
                .and_then(Result::ok);
            (b, limit)
        } else {
            (None, 0)
        };
        if let Some(body) = body_opt {
            remaining = remaining.saturating_sub(body.instructions.len());
            let mut body_truncated = decode_limit > 0 && body.instructions.len() >= decode_limit;
            let mut code = if analysis.layout.architecture == zeus_core::arch::Architecture::Wasm
                && body.instructions.iter().all(|ins| ins.sleigh.is_none())
            {
                let default_wasm = zeus_core::arch::WasmModuleInfo::default();
                let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
                let (slice, from_full_analysis) = if let Some(wf) = wasm.func_by_va(fn_start) {
                    let start_idx = analysis
                        .instructions
                        .partition_point(|ins| ins.address < wf.va);
                    let end_idx = analysis
                        .instructions
                        .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
                    if end_idx > start_idx {
                        (&analysis.instructions[start_idx..end_idx], true)
                    } else {
                        (&body.instructions[..], false)
                    }
                } else {
                    (&body.instructions[..], false)
                };
                if from_full_analysis {
                    body_truncated = slice.last().is_none_or(|ins| ins.mnemonic != "end");
                } else if slice.last().is_none_or(|ins| ins.mnemonic != "end") {
                    body_truncated = true;
                }
                zeus_ir::lift_wasm_function(fn_name, fn_start, slice, wasm)
            } else {
                let arch_at = analysis.layout.architecture_at(fn_start);
                let native_blocks = body.graph.native_blocks(&body.instructions);
                let mut z = if matches!(
                    arch_at,
                    zeus_core::arch::Architecture::X86 | zeus_core::arch::Architecture::X86_64
                ) {
                    let frame_info =
                        native_abi::collect_x86_call_frame_info(analysis, &native_blocks);
                    zeus_ir::lift_blocks_with_call_deltas(
                        fn_name,
                        arch_at,
                        &native_blocks,
                        &[],
                        &frame_info.deltas,
                        &frame_info.noreturn,
                    )
                } else {
                    lift_blocks(fn_name, arch_at, &native_blocks)
                };
                native_abi::fold_x86_pic_thunk_calls(analysis, &mut z);
                z
            };
            if body_truncated {
                graph.truncated_bodies.insert(address);
            }
            let lifted_zir: usize = code.blocks.iter().map(|b| b.insns.len()).sum();
            remaining_zir = remaining_zir.saturating_sub(lifted_zir);
            if let Some(f) = function {
                let evidence = dispatch::resolve(&tables, f, &mut code, receiver, None);
                graph.virtual_calls.extend(evidence.virtual_calls);
                receivers.extend(evidence.receivers);
            }
            if function_reads_live_in_x8(&code) {
                graph.sret_x8.insert(address);
            }
            if !graph.signatures.contains_key(&address)
                && let Some(fixed_arity) =
                    detect_variadic_prologue(&code, registers, analysis.layout.format)
            {
                graph.variadic.insert(address);
                graph.arities.insert(address, fixed_arity);
                detected_variadic.insert(address, fixed_arity);
            }
            let reads = AbiReads::collect(&code, registers);
            graph.coverage.add(&reads);
            if budget.transitive {
                pending.extend(reads.forwarded.keys().copied());
            }
            abi.insert(address, reads);
            graph.bodies.insert(address, code);
        } else {
            graph.coverage.skipped_bodies += 1;
            if let Some(f) = function
                && !graph.signatures.contains_key(&address)
                && let Ok(entry) = analysis.function_entry_instructions(f, 32)
                && !entry.is_empty()
            {
                let arch_at = analysis.layout.architecture_at(f.start);
                let mut entry_code = if entry.len() < 32
                    && entry
                        .last()
                        .is_some_and(|r| r.flow == zeus_arch::decode::Flow::Conditional)
                    && let Ok(body) = analysis.function_body(f, 40)
                {
                    lift_blocks(
                        &f.name,
                        arch_at,
                        &body.graph.native_blocks(&body.instructions),
                    )
                } else {
                    lift_blocks(&f.name, arch_at, &[(entry[0].address, &entry[..], vec![])])
                };
                native_abi::fold_x86_pic_thunk_calls(analysis, &mut entry_code);
                if let Some(fixed_arity) =
                    detect_variadic_prologue(&entry_code, registers, analysis.layout.format)
                {
                    graph.variadic.insert(address);
                    graph.arities.insert(address, fixed_arity);
                    detected_variadic.insert(address, fixed_arity);
                } else {
                    let entry_reads = AbiReads::collect(&entry_code, registers);
                    let count = (u16::BITS - entry_reads.local.leading_zeros()) as usize;
                    if count > 0
                        || (entry_reads.forwarded.is_empty()
                            && (entry.len() > 4
                                || entry
                                    .last()
                                    .is_some_and(|row| row.flow != zeus_arch::decode::Flow::Jump)))
                    {
                        graph.arities.insert(address, count);
                    }
                }
            }
        }
    }

    if let Some(signature) = prototype(root.start) {
        graph.signatures.insert(root.start, signature);
        graph
            .arities
            .entry(root.start)
            .or_insert(signature.params.len());
    }
    solve_arities(
        &abi,
        &graph.signatures,
        &detected_variadic,
        &mut graph.arities,
        registers.len(),
    );
    if function_reads_live_in_x8(lifted) {
        graph.sret_x8.insert(root.start);
    }
    graph.coverage.resolved_virtual_calls = graph.virtual_calls.len();
    let mut receivers: VecDeque<_> = receivers.into();
    let mut contexts = BTreeSet::new();
    while let Some(fact) = receivers.pop_front() {
        if contexts.len() >= 64 {
            break;
        }
        if !contexts.insert((fact.target, fact.call_site, fact.vtable)) {
            continue;
        }
        if let Some(body) = graph.bodies.get(&fact.target)
            && body.blocks.len() <= 32
            && body.instruction_count() <= 256
            && let Some(function) = analysis
                .function(fact.target)
                .filter(|f| f.start == fact.target)
        {
            let evidence =
                dispatch::resolve(&tables, function, &mut body.clone(), receiver, Some(fact));
            graph.virtual_calls.extend(evidence.virtual_calls);
            receivers.extend(evidence.receivers);
        }
    }
    graph.coverage.contextual_virtual_calls =
        graph.virtual_calls.len() - graph.coverage.resolved_virtual_calls;

    // Seed and interprocedurally propagate non-returning function targets.
    let mut all_targets = BTreeSet::new();
    for code in std::iter::once(&*lifted).chain(graph.bodies.values()) {
        for block in &code.blocks {
            for insn in &block.insns {
                if matches!(insn.op, Op::Call | Op::Branch)
                    && let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
                {
                    all_targets.insert(target.offset);
                }
            }
        }
    }
    graph
        .noreturn
        .extend(analysis.noreturn_functions.iter().copied());
    for target in all_targets {
        if graph
            .signatures
            .get(&target)
            .is_some_and(|sig| sig.noreturn)
            || analysis
                .display_name(target)
                .or_else(|| {
                    analysis
                        .layout
                        .elf_got_imports
                        .get(&target)
                        .map(String::as_str)
                })
                .is_some_and(is_known_noreturn_name)
            || summaries_map
                .and_then(|m| m.get(&target))
                .is_some_and(|s| s.noreturn)
        {
            graph.noreturn.insert(target);
        }
    }
    for _ in 0..16 {
        let mut changed = false;
        for (&address, body) in &graph.bodies {
            if !graph.noreturn.contains(&address)
                && !graph.truncated_bodies.contains(&address)
                && is_body_noreturn(body, &graph.noreturn)
            {
                graph.noreturn.insert(address);
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }

    graph
}

pub(crate) fn function_has_sret_rdi(code: &ZirFunction) -> bool {
    if code.architecture != zeus_core::arch::Architecture::X86_64 || code.blocks.is_empty() {
        return false;
    }
    let is_rdi0 = |v: &VarNode| {
        v.space == Space::Register && v.version == 0 && v.name.as_deref() == Some("rdi")
    };
    let mut rdi_keys = BTreeSet::new();
    let mut defs: BTreeMap<(Space, u64, u32), &ZirInsn> = BTreeMap::new();
    let mut has_ret = false;
    for block in &code.blocks {
        for insn in &block.insns {
            if let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                defs.insert((out.space, out.offset, out.version), insn);
            }
            if insn.op == Op::Copy
                && insn.inputs.len() == 1
                && is_rdi0(&insn.inputs[0])
                && let Some(out) = &insn.output
                && out.is_ssa_trackable()
                && out.version > 0
            {
                rdi_keys.insert((out.space, out.offset, out.version));
            }
        }
    }
    // Expand copies of live-in rdi.
    for _ in 0..4 {
        let mut added = false;
        for (&k, insn) in &defs {
            if !rdi_keys.contains(&k)
                && insn.op == Op::Copy
                && insn.inputs.len() == 1
                && (is_rdi0(&insn.inputs[0])
                    || rdi_keys.contains(&(
                        insn.inputs[0].space,
                        insn.inputs[0].offset,
                        insn.inputs[0].version,
                    )))
            {
                added |= rdi_keys.insert(k);
            }
        }
        if !added {
            break;
        }
    }
    let mut writes_through_rdi = false;
    let is_rdi_derived =
        |v: &VarNode| -> bool { is_rdi0(v) || rdi_keys.contains(&(v.space, v.offset, v.version)) };
    for block in &code.blocks {
        for insn in &block.insns {
            if insn.op == Op::Store
                && let Some(ptr) = insn.inputs.first()
            {
                if is_rdi_derived(ptr) {
                    writes_through_rdi = true;
                } else if ptr.is_ssa_trackable()
                    && ptr.version > 0
                    && let Some(d) = defs.get(&(ptr.space, ptr.offset, ptr.version))
                    && d.op == Op::Add
                    && d.inputs.len() >= 2
                    && d.inputs[1].space == Space::Constant
                    && is_rdi_derived(&d.inputs[0])
                {
                    writes_through_rdi = true;
                }
            } else if insn.op == Op::Return {
                has_ret = true;
                let Some(rv) = insn.inputs.first() else {
                    return false;
                };
                if !is_rdi_derived(rv) {
                    return false;
                }
            }
        }
    }
    has_ret && writes_through_rdi
}

pub(crate) fn function_reads_live_in_x8(code: &ZirFunction) -> bool {
    if code.architecture != zeus_core::arch::Architecture::Arm64 || code.blocks.is_empty() {
        return false;
    }
    let is_x8 = |v: &zeus_ir::VarNode| {
        v.space == zeus_ir::Space::Register
            && v.name
                .as_deref()
                .is_some_and(|n| zeus_ir::arm64::canonical_register(n) == "x8")
    };
    let n = code.blocks.len();
    let mut visited = vec![false; n];
    let mut order = Vec::with_capacity(n);
    let mut stack = vec![code.entry];
    while let Some(bid) = stack.pop() {
        if bid >= n || visited[bid] {
            continue;
        }
        visited[bid] = true;
        order.push(bid);
        for &s in code.blocks[bid].successors.iter().rev() {
            if !visited.get(s).copied().unwrap_or(true) {
                stack.push(s);
            }
        }
    }
    if code.is_ssa {
        return order.iter().any(|&bid| {
            code.blocks[bid]
                .insns
                .iter()
                .any(|insn| insn.inputs.iter().any(|v| is_x8(v) && v.version == 0))
        });
    }
    let mut def_in = vec![true; n];
    let mut def_out = vec![true; n];
    if code.entry < n {
        def_in[code.entry] = false;
    }
    for _ in 0..8 {
        let mut changed = false;
        for &bid in &order {
            let preds = &code.blocks[bid].predecessors;
            let incoming = if bid == code.entry {
                false
            } else {
                let mut any_reach = false;
                let mut all_def = true;
                for &p in preds {
                    if visited.get(p).copied().unwrap_or(false) {
                        any_reach = true;
                        if !def_out[p] {
                            all_def = false;
                            break;
                        }
                    }
                }
                any_reach && all_def
            };
            def_in[bid] = incoming;
            let mut cur = incoming;
            for insn in &code.blocks[bid].insns {
                if insn.output.as_ref().is_some_and(is_x8)
                    || matches!(insn.op, zeus_ir::Op::Call | zeus_ir::Op::CallInd)
                {
                    cur = true;
                }
            }
            if cur != def_out[bid] {
                def_out[bid] = cur;
                changed = true;
            }
        }
        if !changed {
            break;
        }
    }
    for &bid in &order {
        let mut cur = def_in[bid];
        for insn in &code.blocks[bid].insns {
            if insn.inputs.iter().any(is_x8) && !cur {
                return true;
            }
            if insn.output.as_ref().is_some_and(is_x8)
                || matches!(insn.op, zeus_ir::Op::Call | zeus_ir::Op::CallInd)
            {
                cur = true;
            }
        }
    }
    false
}

pub(crate) fn is_known_noreturn_name(raw: &str) -> bool {
    let base = raw
        .trim()
        .trim_end_matches("@plt")
        .trim_end_matches("$stub")
        .trim_start_matches("__imp_");
    let stripped = base.strip_prefix('_').unwrap_or(base);
    let is_match = |s: &str| {
        matches!(
            s,
            "abort"
                | "exit"
                | "_exit"
                | "_Exit"
                | "quick_exit"
                | "thrd_exit"
                | "__stack_chk_fail"
                | "__stack_chk_fail_local"
                | "__chk_fail"
                | "__assert_fail"
                | "__assert_rtn"
                | "__assert_perror_fail"
                | "_wassert"
                | "_Unwind_Resume"
                | "_Unwind_Resume_or_Rethrow"
                | "__cxa_throw"
                | "__cxa_rethrow"
                | "__cxa_pure_virtual"
                | "__cxa_deleted_virtual"
                | "__cxa_bad_cast"
                | "__cxa_bad_typeid"
                | "__cxa_throw_bad_array_new_length"
                | "_ZSt9terminatev"
                | "std::terminate"
                | "rust_begin_unwind"
                | "ExitProcess"
                | "TerminateProcess"
                | "RaiseException"
                | "_CxxThrowException"
                | "FatalAppExitA"
                | "FatalAppExitW"
                | "__fastfail"
                | "longjmp"
                | "siglongjmp"
                | "err"
                | "errx"
                | "verr"
                | "verrx"
                | "gpgrt_log_fatal"
                | "_gpgrt_log_assert"
                | "gpgrt_log_assert"
                | "gpgrt_log_bug"
                | "log_fatal"
                | "g_assertion_message"
                | "g_assertion_message_expr"
                | "g_assertion_message_cmpnum"
                | "g_assertion_message_cmpstr"
                | "g_assertion_message_error"
                | "OPENSSL_die"
                | "xalloc_die"
                | "__assert"
                | "__assert_func"
        )
    };
    is_match(base)
        || is_match(stripped)
        || base.contains("__cxa_throw")
        || base.contains("_ZSt20__throw_")
        || base.contains("_ZSt9terminatev")
        || base.contains("panicking::panic")
        || base.contains("rust_begin_unwind")
        || base.contains("std::__throw_")
}

fn is_body_noreturn(body: &ZirFunction, noreturn: &BTreeSet<u64>) -> bool {
    if body.blocks.is_empty() || body.entry >= body.blocks.len() {
        return false;
    }
    let mut visited = vec![false; body.blocks.len()];
    let mut stack = vec![body.entry];
    visited[body.entry] = true;
    let mut has_noreturn_sink = false;
    while let Some(bid) = stack.pop() {
        let block = &body.blocks[bid];
        let mut terminates_early = false;
        for (idx, insn) in block.insns.iter().enumerate() {
            if insn.op == Op::Call
                && let Some(target) = call_target(insn)
                && noreturn.contains(&target)
            {
                has_noreturn_sink = true;
                terminates_early = true;
                break;
            }
            if matches!(insn.op, Op::Call | Op::CallInd)
                && insn.note.as_deref() == Some("tail call")
            {
                return false;
            }
            if insn.op == Op::X86InvalidOpcode {
                has_noreturn_sink = true;
                terminates_early = true;
                break;
            }
            if insn.op == Op::Return {
                // Only synthetic tail-call return immediately after a noreturn call doesn't return.
                let after_noreturn_tail = idx > 0
                    && block.insns[idx - 1].op == Op::Call
                    && block.insns[idx - 1].note.as_deref() == Some("tail call")
                    && call_target(&block.insns[idx - 1]).is_some_and(|t| noreturn.contains(&t));
                if !after_noreturn_tail {
                    return false;
                }
            }
        }
        if !terminates_early {
            for &succ in &block.successors {
                if succ < body.blocks.len() && !visited[succ] {
                    visited[succ] = true;
                    stack.push(succ);
                }
            }
        }
    }
    has_noreturn_sink
}

fn solve_arities(
    functions: &BTreeMap<u64, AbiReads>,
    declared: &BTreeMap<u64, &FunctionSignature>,
    pinned: &BTreeMap<u64, usize>,
    arities: &mut BTreeMap<u64, usize>,
    register_count: usize,
) {
    let tracked = register_count.min(15);
    let mut callers = BTreeMap::<_, Vec<_>>::new();
    for (&address, reads) in functions {
        for &callee in reads.forwarded.keys() {
            callers.entry(callee).or_default().push(address);
        }
    }
    let mut pending: VecDeque<_> = functions.keys().copied().collect();
    let mut queued: BTreeSet<_> = functions.keys().copied().collect();
    while let Some(address) = pending.pop_front() {
        queued.remove(&address);
        if declared.contains_key(&address) || pinned.contains_key(&address) {
            continue;
        }
        let reads = &functions[&address];
        let mut required = reads.local;
        for (&callee, &entry_values) in &reads.forwarded {
            if let Some(&arity) = arities.get(&callee) {
                let bits = arity.min(tracked);
                let supplied = if bits >= 16 {
                    u16::MAX
                } else {
                    (1u16 << bits) - 1
                };
                required |= supplied & entry_values;
            }
        }
        let arity = (u16::BITS - required.leading_zeros()) as usize;
        if arities.insert(address, arity) != Some(arity)
            && let Some(callers) = callers.get(&address)
        {
            for &caller in callers {
                if queued.insert(caller) {
                    pending.push_back(caller);
                }
            }
        }
    }
}

pub(crate) fn detect_variadic_prologue(
    code: &ZirFunction,
    registers: &[&str],
    format: &str,
) -> Option<usize> {
    if code.blocks.is_empty() {
        return None;
    }
    // Win64: consecutive home-space reg saves ending at `r9` (+32) paired with `&stack[16|24|32|40]` (`va_start`).
    if registers == ["rcx", "rdx", "r8", "r9"] {
        let mut home_saved = [false; 4];
        let mut va_start_off: Option<u64> = None;
        #[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
        enum SpKey {
            Reg(String),
            Temp(u64),
        }
        let sp_key = |v: &VarNode| -> Option<SpKey> {
            match v.space {
                Space::Temp => Some(SpKey::Temp(v.offset)),
                Space::Register => v.name.as_deref().map(|n| SpKey::Reg(n.to_owned())),
                _ => None,
            }
        };
        let mut sp_derived: BTreeMap<SpKey, (i64, bool)> = BTreeMap::new();
        let mut rsp_delta: i64 = 0;
        let eval_sp =
            |v: &VarNode, map: &BTreeMap<SpKey, (i64, bool)>, rsp_d: i64| -> Option<(i64, bool)> {
                if v.space == Space::Stack {
                    Some((v.offset as i64, false))
                } else if v.space == Space::Register && v.name.as_deref() == Some("rsp") {
                    Some((rsp_d, false))
                } else {
                    sp_key(v).and_then(|k| map.get(&k).copied())
                }
            };
        for block in code.blocks.iter().take(4) {
            for insn in &block.insns {
                if let Some(out) = &insn.output
                    && let Some(okey) = sp_key(out)
                {
                    if out.space == Space::Register && out.name.as_deref() == Some("rsp") {
                        match (insn.op, insn.inputs.as_slice()) {
                            (Op::Sub, [base, delta])
                                if base.name.as_deref() == Some("rsp")
                                    && delta.space == Space::Constant =>
                            {
                                rsp_delta = rsp_delta.wrapping_sub(delta.offset as i64);
                            }
                            (Op::Add, [base, delta])
                                if base.name.as_deref() == Some("rsp")
                                    && delta.space == Space::Constant =>
                            {
                                rsp_delta = rsp_delta.wrapping_add(delta.offset as i64);
                            }
                            _ => {}
                        }
                        continue;
                    }
                    let off = match (insn.op, insn.inputs.as_slice()) {
                        (Op::Copy, [src]) => {
                            let is_addr = insn.note.as_deref() == Some("addr_of");
                            eval_sp(src, &sp_derived, rsp_delta).map(|(b, f)| (b, f || is_addr))
                        }
                        (Op::Add, [base, delta]) if delta.space == Space::Constant => {
                            eval_sp(base, &sp_derived, rsp_delta)
                                .map(|(b, _)| (b.wrapping_add(delta.offset as i64), true))
                        }
                        (Op::Sub, [base, delta]) if delta.space == Space::Constant => {
                            eval_sp(base, &sp_derived, rsp_delta)
                                .map(|(b, _)| (b.wrapping_sub(delta.offset as i64), true))
                        }
                        _ => None,
                    };
                    if let Some((val, is_derived_addr)) = off {
                        sp_derived.insert(okey, (val, is_derived_addr));
                        if matches!(val, 16 | 24 | 32 | 40)
                            && is_derived_addr
                            && out.space == Space::Register
                        {
                            va_start_off =
                                Some(va_start_off.map_or(val as u64, |cur| cur.min(val as u64)));
                        }
                    } else {
                        sp_derived.remove(&okey);
                    }
                }
                if insn.op == Op::Store
                    && let [ptr, val] = insn.inputs.as_slice()
                {
                    let slot_off = if ptr.space == Space::Stack
                        || insn
                            .note
                            .as_deref()
                            .is_some_and(|n| n.starts_with("sp_arg:"))
                    {
                        Some(ptr.offset)
                    } else {
                        sp_key(ptr)
                            .and_then(|k| sp_derived.get(&k).copied())
                            .and_then(|(o, _)| u64::try_from(o).ok())
                    };
                    if let Some(off) = slot_off
                        && matches!(off, 8 | 16 | 24 | 32)
                        && let Some(rname) = val.name.as_deref()
                        && let Some(idx) = registers.iter().position(|&r| r == rname)
                        && off == ((idx as u64) + 1) * 8
                    {
                        home_saved[idx] = true;
                    }
                }
                if insn.op == Op::Copy
                    && insn.note.as_deref() == Some("addr_of")
                    && let Some(inp) = insn.inputs.first()
                    && inp.space == Space::Stack
                    && matches!(inp.offset, 16 | 24 | 32 | 40)
                {
                    va_start_off = Some(va_start_off.map_or(inp.offset, |cur| cur.min(inp.offset)));
                }
            }
        }
        if let Some(off) = va_start_off {
            let fixed = ((off - 8) / 8) as usize;
            if (1..=3).contains(&fixed) && (fixed..4).all(|i| home_saved[i]) {
                return Some(fixed);
            }
        }
        if home_saved[1] && home_saved[2] && home_saved[3] && !home_saved[0] {
            return Some(1);
        }
        return None;
    }
    // SysV AMD64: either (a) test al, al guard saving >= 4 xmm regs into reg_save_area + gp_offset,
    // or (b) GP-only va_list init storing gp_offset at [slot], overflow_arg_area (stack >= 0x10)
    // at [slot+8], and reg_save_area (stack < 0) at [slot+16].
    if registers == ["rdi", "rsi", "rdx", "rcx", "r8", "r9"] {
        let mut xmm_saved = 0usize;
        let mut gp_saved = [false; 6];
        let mut gp_offset_hint: Option<usize> = None;
        let mut va_gp_slots: BTreeMap<i64, usize> = BTreeMap::new();
        let mut va_overflow_slots: BTreeSet<i64> = BTreeSet::new();
        let mut va_regsave_slots: BTreeSet<i64> = BTreeSet::new();
        let mut stack_exprs: BTreeMap<(Space, u64, u32), i64> = BTreeMap::new();
        let mut frame_bias: BTreeMap<&str, i64> = BTreeMap::new();
        let eval_off = |v: &VarNode,
                        exprs: &BTreeMap<(Space, u64, u32), i64>,
                        bias: &BTreeMap<&str, i64>|
         -> Option<i64> {
            if v.space == Space::Stack {
                Some(v.offset as i64)
            } else if v.space == Space::Register
                && let Some(rn) = v.name.as_deref()
                && matches!(rn, "rbp" | "rsp")
            {
                Some(bias.get(rn).copied().unwrap_or(0))
            } else {
                exprs.get(&(v.space, v.offset, v.version)).copied()
            }
        };
        for block in code.blocks.iter().take(6) {
            for insn in &block.insns {
                if let Some(out) = &insn.output {
                    let derived = match (insn.op, insn.inputs.as_slice()) {
                        (Op::Copy, [src]) => eval_off(src, &stack_exprs, &frame_bias),
                        (Op::Add, [base, delta]) if delta.space == Space::Constant => {
                            eval_off(base, &stack_exprs, &frame_bias)
                                .map(|b| b.wrapping_add(delta.offset as i64))
                        }
                        (Op::Sub, [base, delta]) if delta.space == Space::Constant => {
                            eval_off(base, &stack_exprs, &frame_bias)
                                .map(|b| b.wrapping_sub(delta.offset as i64))
                        }
                        _ => None,
                    };
                    if let Some(off) = derived {
                        if out.space == Space::Register
                            && let Some(rn @ ("rbp" | "rsp")) = out.name.as_deref()
                        {
                            frame_bias.insert(rn, off);
                        } else {
                            stack_exprs.insert((out.space, out.offset, out.version), off);
                        }
                    } else if out.space == Space::Register
                        && let Some(rn @ ("rbp" | "rsp")) = out.name.as_deref()
                    {
                        frame_bias.remove(rn);
                    } else {
                        stack_exprs.remove(&(out.space, out.offset, out.version));
                    }
                }
                if insn.op == Op::Store
                    && let [ptr, val] = insn.inputs.as_slice()
                {
                    let slot_off = eval_off(ptr, &stack_exprs, &frame_bias);
                    let is_stack_ptr = slot_off.is_some()
                        || ptr.space == Space::Stack
                        || ptr.space == Space::Temp
                        || insn
                            .note
                            .as_deref()
                            .is_some_and(|n| n.starts_with("sp_arg:"));
                    if is_stack_ptr {
                        if let Some(rname) = val.name.as_deref() {
                            if rname.starts_with("xmm") {
                                xmm_saved += 1;
                            } else if let Some(idx) = registers.iter().position(|&r| r == rname) {
                                gp_saved[idx] = true;
                            }
                        } else if val.space == Space::Constant
                            && val.size == 4
                            && matches!(val.offset, 8 | 16 | 24 | 32 | 40 | 48)
                        {
                            let k = (val.offset / 8) as usize;
                            gp_offset_hint = Some(gp_offset_hint.map_or(k, |cur| cur.min(k)));
                            if let Some(off) = slot_off {
                                va_gp_slots.insert(off, k);
                            }
                        } else if val.space == Space::Constant
                            && val.size == 8
                            && let Some(off) = slot_off
                        {
                            let lo = val.offset & 0xffff_ffff;
                            let hi = val.offset >> 32;
                            if matches!(lo, 8 | 16 | 24 | 32 | 40 | 48)
                                && matches!(hi, 48 | 64 | 80 | 96 | 112 | 128 | 144 | 160 | 176)
                            {
                                let k = (lo / 8) as usize;
                                gp_offset_hint = Some(gp_offset_hint.map_or(k, |cur| cur.min(k)));
                                va_gp_slots.insert(off, k);
                            }
                        }
                    }
                    if let Some(off) = slot_off
                        && let Some(val_off) = eval_off(val, &stack_exprs, &frame_bias)
                    {
                        if (8..=0x100).contains(&val_off) {
                            va_overflow_slots.insert(off);
                        } else if (-0x200..0).contains(&val_off) {
                            va_regsave_slots.insert(off);
                        }
                    }
                }
            }
        }
        let gp_saved_count = gp_saved.iter().filter(|&&b| b).count();
        if xmm_saved >= 4 && (gp_saved_count >= 1 || gp_offset_hint.is_some()) {
            if gp_saved.iter().all(|&b| b) && gp_offset_hint.is_none() {
                return Some(0);
            }
            if let Some(k) = gp_offset_hint {
                return Some(k);
            }
            if let Some(first_saved) = gp_saved.iter().position(|&b| b) {
                return Some(first_saved.max(1));
            }
        }
        for (slot, k) in va_gp_slots {
            if va_overflow_slots.contains(&slot.wrapping_add(8))
                && va_regsave_slots.contains(&slot.wrapping_add(16))
            {
                return Some(k);
            }
        }
        return None;
    }
    // AAPCS64 (non-Darwin): saving x{k}..x7 into contiguous stack slots and __gr_offs = -(8 - k)*8.
    if registers == ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"] && format != "Mach-O" {
        let mut gp_saved = [false; 8];
        let mut gp_offs: [Option<i64>; 8] = [None; 8];
        let mut gr_offs_k: Option<usize> = None;
        for block in code.blocks.iter().take(4) {
            let mut sp_derived: BTreeMap<(Space, u64, u32), i64> = BTreeMap::new();
            let mut sp_bias: i64 = 0;
            for insn in &block.insns {
                if let Some(out) = &insn.output {
                    let eval_base = |v: &VarNode| -> Option<i64> {
                        if v.space == Space::Stack {
                            Some(v.offset as i64)
                        } else if v.name.as_deref() == Some("sp") {
                            Some(sp_bias)
                        } else {
                            sp_derived.get(&(v.space, v.offset, v.version)).copied()
                        }
                    };
                    let stack_off = match (insn.op, insn.inputs.as_slice()) {
                        (Op::Copy, [src]) => eval_base(src),
                        (Op::Add, [base, delta]) if delta.space == Space::Constant => {
                            eval_base(base).map(|b| b.wrapping_add(delta.offset as i64))
                        }
                        (Op::Sub, [base, delta]) if delta.space == Space::Constant => {
                            eval_base(base).map(|b| b.wrapping_sub(delta.offset as i64))
                        }
                        _ => None,
                    };
                    if let Some(off) = stack_off {
                        if out.space == Space::Register && out.name.as_deref() == Some("sp") {
                            sp_bias = off;
                        } else if out.space == Space::Temp {
                            sp_derived.insert((out.space, out.offset, out.version), off);
                        }
                    }
                }
                if insn.op == Op::Store
                    && let [ptr, val] = insn.inputs.as_slice()
                {
                    let stack_off = if ptr.space == Space::Stack {
                        Some(ptr.offset as i64)
                    } else if let Some(rest) =
                        insn.note.as_deref().and_then(|n| n.strip_prefix("sp_arg:"))
                        && let Ok(off) = rest.parse::<i64>()
                    {
                        Some(off)
                    } else {
                        sp_derived
                            .get(&(ptr.space, ptr.offset, ptr.version))
                            .copied()
                    };
                    if let Some(off) = stack_off {
                        if let Some(rname) = val.name.as_deref() {
                            if let Some(idx) = registers.iter().position(|&r| r == rname) {
                                gp_saved[idx] = true;
                                gp_offs[idx] = Some(off);
                            }
                        } else if val.space == Space::Constant && val.size <= 4 {
                            let signed = val.offset as i32;
                            if (-56..=-8).contains(&signed) && signed % 8 == 0 {
                                let k = (8 + signed / 8) as usize;
                                gr_offs_k = Some(gr_offs_k.map_or(k, |cur| cur.min(k)));
                            }
                        }
                    }
                }
            }
        }
        if (3..=7).any(|i| gp_saved[i]) && gp_saved[5] && gp_saved[6] && gp_saved[7] {
            if let Some(k) = gr_offs_k {
                return Some(k.max(1));
            }
            if format == "PE"
                && let Some(first_saved) = gp_saved.iter().position(|&b| b)
                && (1..=6).contains(&first_saved)
                && (first_saved..8).all(|i| gp_saved[i])
                && (first_saved..7).all(
                    |i| matches!((gp_offs[i], gp_offs[i + 1]), (Some(a), Some(b)) if b == a + 8),
                )
            {
                return Some(first_saved);
            }
        }
    }
    None
}

/// Identify Go x86-64 instruction addresses whose reads of entry ABI registers
/// are dead (morestack prologue spills and never-loaded caller-frame spills).
#[inline(never)]
pub(crate) fn go_dead_abi_read_addrs(code: &ZirFunction) -> BTreeSet<u64> {
    let mut dead = BTreeSet::new();
    let entry_succs: BTreeSet<usize> = code
        .blocks
        .get(code.entry)
        .map(|b| b.successors.iter().copied().collect())
        .unwrap_or_default();
    for block in &code.blocks {
        if block.id != code.entry
            && entry_succs.contains(&block.id)
            && block.successors.as_slice() == [code.entry]
            && block.insns.iter().any(|i| i.op == Op::Call)
        {
            for insn in &block.insns {
                dead.insert(insn.address);
            }
        }
    }
    let key_of = |v: &VarNode| (v.space, v.offset, v.version);
    let mut rsp_rel: BTreeMap<(Space, u64, u32), i64> = BTreeMap::new();
    for block in &code.blocks {
        for insn in &block.insns {
            let Some(out) = insn.output.as_ref() else {
                continue;
            };
            let get_rel = |v: &VarNode, map: &BTreeMap<(Space, u64, u32), i64>| -> Option<i64> {
                if v.space == Space::Register && v.version == 0 && v.name.as_deref() == Some("rsp")
                {
                    Some(0)
                } else {
                    map.get(&key_of(v)).copied()
                }
            };
            let rel = match (insn.op, insn.inputs.as_slice()) {
                (Op::Copy, [src]) => get_rel(src, &rsp_rel),
                (Op::Add, [base, off]) if off.space == Space::Constant => {
                    get_rel(base, &rsp_rel).map(|b| b.wrapping_add(off.offset as i64))
                }
                (Op::Sub, [base, off]) if off.space == Space::Constant => {
                    get_rel(base, &rsp_rel).map(|b| b.wrapping_sub(off.offset as i64))
                }
                _ => None,
            };
            if let Some(r) = rel {
                rsp_rel.insert(key_of(out), r);
            }
        }
    }
    let slot_off = |v: &VarNode| -> Option<i64> {
        if v.space == Space::Stack {
            Some(v.offset as i64)
        } else {
            rsp_rel.get(&key_of(v)).copied()
        }
    };
    let mut live_offs: BTreeSet<i64> = BTreeSet::new();
    for block in &code.blocks {
        for insn in &block.insns {
            for (slot, inp) in insn.inputs.iter().enumerate() {
                if insn.op == Op::Store && slot == 0 {
                    continue;
                }
                if let Some(off) = slot_off(inp)
                    && (insn.op == Op::Load && slot == 0
                        || (!matches!(insn.op, Op::Add | Op::Sub | Op::Copy) && off >= 8))
                {
                    live_offs.insert(off);
                }
            }
        }
    }
    let is_go_arg_reg = |n: &str| {
        matches!(
            n,
            "rbx" | "rcx" | "rdi" | "rsi" | "r8" | "r9" | "r10" | "r11"
        )
    };
    for block in &code.blocks {
        for insn in &block.insns {
            if insn.op == Op::Store
                && let [ptr, val] = insn.inputs.as_slice()
                && let Some(off) = slot_off(ptr)
                && off >= 8
                && !live_offs.contains(&off)
                && val.space == Space::Register
                && val.name.as_deref().is_some_and(is_go_arg_reg)
            {
                dead.insert(insn.address);
            }
        }
    }
    dead
}

#[derive(Default, Clone, Debug)]
pub(crate) struct AbiReads {
    pub local: u16,
    pub forwarded: BTreeMap<u64, u16>,
    pub resolved_indirect: BTreeSet<u64>,
    pub unresolved_indirect: BTreeSet<u64>,
    pub tails: BTreeSet<u64>,
}

impl AbiReads {
    pub(crate) fn collect(function: &ZirFunction, registers: &[&str]) -> Self {
        let mut facts = Self::default();
        let register_count = registers.len().min(15);
        let register_bit = |value: &VarNode| {
            if value.space == Space::Register
                && let Some(name) = &value.name
            {
                let canon = match function.architecture {
                    Architecture::X86_64 => match name.as_str() {
                        "eax" | "ax" | "al" | "ah" => "rax",
                        "ebx" | "bx" | "bl" | "bh" => "rbx",
                        "ecx" | "cx" | "cl" | "ch" => "rcx",
                        "edx" | "dx" | "dl" | "dh" => "rdx",
                        "esi" | "si" | "sil" => "rsi",
                        "edi" | "di" | "dil" => "rdi",
                        "r8d" | "r8w" | "r8b" => "r8",
                        "r9d" | "r9w" | "r9b" => "r9",
                        other => other,
                    },
                    Architecture::X86 => match name.as_str() {
                        "ax" | "al" | "ah" => "eax",
                        "bx" | "bl" | "bh" => "ebx",
                        "cx" | "cl" | "ch" => "ecx",
                        "dx" | "dl" | "dh" => "edx",
                        "si" | "sil" => "esi",
                        "di" | "dil" => "edi",
                        other => other,
                    },
                    _ => name.as_str(),
                };
                if let Some(index) = registers[..register_count]
                    .iter()
                    .position(|reg| *reg == canon)
                {
                    1 << index
                } else {
                    0
                }
            } else {
                0
            }
        };
        let dead_go_spill_addrs =
            if registers.first().copied() == Some("rax") && registers.len() >= 9 {
                go_dead_abi_read_addrs(function)
            } else {
                BTreeSet::new()
            };
        // Pre-scan sibling indirect calls loading from the same vtable slot offset
        // so an early call forwarding a live-in ABI argument inherits the slot's arity.
        let mut vtable_slot_max_arity: BTreeMap<u64, usize> = BTreeMap::new();
        let mut vtable_slots_by_call: BTreeMap<(usize, usize), u64> = BTreeMap::new();
        let resolve_vtable_slot = |block: &zeus_ir::ZirBlock, call_idx: usize| -> Option<u64> {
            let mut target = block.insns[call_idx].inputs.first()?.clone();
            let mut steps = 0usize;
            for prev in block.insns[..call_idx].iter().rev() {
                if steps >= 12 {
                    break;
                }
                if let Some(out) = &prev.output
                    && out.space == target.space
                    && out.offset == target.offset
                    && (out.space != Space::Register || out.name == target.name)
                {
                    steps += 1;
                    match prev.op {
                        Op::Copy | Op::ZExt | Op::SExt => {
                            target = prev.inputs.first()?.clone();
                        }
                        Op::Load => {
                            let ptr = prev.inputs.first()?;
                            if ptr.space == Space::Constant {
                                return None;
                            }
                            target = ptr.clone();
                            for p2 in block.insns[..call_idx].iter().rev() {
                                if let Some(o2) = &p2.output
                                    && o2.space == target.space
                                    && o2.offset == target.offset
                                    && (o2.space != Space::Register || o2.name == target.name)
                                {
                                    return match p2.op {
                                        Op::Add if p2.inputs.len() >= 2 => {
                                            if p2.inputs[1].space == Space::Constant {
                                                Some(p2.inputs[1].offset)
                                            } else if p2.inputs[0].space == Space::Constant {
                                                Some(p2.inputs[0].offset)
                                            } else {
                                                None
                                            }
                                        }
                                        Op::Sub
                                            if p2.inputs.len() >= 2
                                                && p2.inputs[1].space == Space::Constant =>
                                        {
                                            Some(0u64.wrapping_sub(p2.inputs[1].offset))
                                        }
                                        Op::Copy | Op::ZExt | Op::SExt => {
                                            if p2.inputs.first()?.space == Space::Register {
                                                Some(0)
                                            } else {
                                                None
                                            }
                                        }
                                        _ => None,
                                    };
                                }
                            }
                            return Some(0);
                        }
                        _ => return None,
                    }
                }
            }
            None
        };
        for (bid, block) in function.blocks.iter().enumerate() {
            let mut written: u16 = 0;
            for (idx, insn) in block.insns.iter().enumerate() {
                if insn.op == Op::CallInd {
                    if let Some(slot_off) = resolve_vtable_slot(block, idx) {
                        vtable_slots_by_call.insert((bid, idx), slot_off);
                        let arity_hint = (0..register_count.min(4))
                            .take_while(|&i| (written & (1u16 << i)) != 0)
                            .count();
                        if arity_hint > 0 {
                            let e = vtable_slot_max_arity.entry(slot_off).or_insert(0);
                            if arity_hint > *e {
                                *e = arity_hint;
                            }
                        }
                    }
                    written = 0;
                } else if insn.op == Op::Call {
                    written = 0;
                } else if let Some(out) = &insn.output {
                    written |= register_bit(out);
                }
            }
        }
        let mut incoming = vec![None; function.blocks.len()];
        incoming[function.entry] = Some(if register_count >= 16 {
            u16::MAX
        } else {
            (1u16 << register_count) - 1
        });
        let mut pending = VecDeque::from([function.entry]);
        while let Some(id) = pending.pop_front() {
            let block = &function.blocks[id];
            let mut from_entry = incoming[id].expect("reachable block");
            let mut local_written: u16 = 0;
            for (insn_idx, insn) in block.insns.iter().enumerate() {
                if insn.op != Op::Return && !dead_go_spill_addrs.contains(&insn.address) {
                    for (inp_idx, input) in insn.inputs.iter().enumerate() {
                        let is_partial_overwrite_base = insn.op == Op::InsertBits
                            && inp_idx == 0
                            && insn
                                .inputs
                                .get(2)
                                .is_some_and(|off| off.space == Space::Constant && off.offset == 0);
                        if !is_partial_overwrite_base {
                            facts.local |= register_bit(input) & from_entry;
                        }
                    }
                }
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    if insn.op == Op::CallInd
                        && from_entry != 0
                        && local_written != 0
                        && let Some(&slot_off) = vtable_slots_by_call.get(&(id, insn_idx))
                        && let Some(&sib_arity) = vtable_slot_max_arity.get(&slot_off)
                        && sib_arity >= 2
                    {
                        let bits = sib_arity.min(register_count);
                        let sib_mask = if bits >= 16 {
                            u16::MAX
                        } else {
                            (1u16 << bits) - 1
                        };
                        facts.local |= sib_mask & from_entry;
                    }
                    if register_count < 9
                        && let Some(target) = call_target(insn)
                    {
                        *facts.forwarded.entry(target).or_default() |= from_entry;
                    }
                    match (insn.op, insn.note.as_deref()) {
                        (Op::CallInd, _) => {
                            facts.unresolved_indirect.insert(insn.address);
                        }
                        (_, Some("resolved indirect call" | "resolved virtual call")) => {
                            facts.resolved_indirect.insert(insn.address);
                        }
                        (_, Some("tail call")) => {
                            facts.tails.insert(insn.address);
                        }
                        _ => {}
                    }
                    from_entry = 0;
                    local_written = 0;
                } else if let Some(out) = &insn.output
                    && (out.size >= 4
                        || !matches!(
                            function.architecture,
                            Architecture::X86 | Architecture::X86_64
                        ))
                {
                    let bit = register_bit(out);
                    from_entry &= !bit;
                    local_written |= bit;
                }
            }
            for &next in &block.successors {
                let merged = Some(incoming[next].unwrap_or(0) | from_entry);
                if incoming[next] != merged {
                    incoming[next] = merged;
                    pending.push_back(next);
                }
            }
        }
        facts
    }
}

impl CallGraphCoverage {
    fn add(&mut self, reads: &AbiReads) {
        self.analyzed_functions += 1;
        self.resolved_indirect_calls += reads.resolved_indirect.len();
        self.unresolved_indirect_calls += reads.unresolved_indirect.len();
        self.tail_calls += reads.tails.len();
    }
}

pub(crate) fn call_target(insn: &ZirInsn) -> Option<u64> {
    (insn.op == Op::Call)
        .then(|| {
            insn.inputs
                .first()
                .filter(|input| input.space == Space::Constant)
        })?
        .map(|input| input.offset)
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_ir::ZirBlock;

    #[test]
    fn arm64_pe_variadic_prologue_detects_contiguous_x2_to_x7_stores() {
        let sp = VarNode::reg("sp", 8);
        let mk_add = |addr: u64, off: u64, out: u64| ZirInsn {
            address: addr,
            op: Op::Add,
            output: Some(VarNode::temp(out, 8)),
            inputs: vec![sp.clone(), VarNode::constant(off, 8)],
            note: None,
        };
        let mk_store = |addr: u64, ptr: VarNode, reg: &str| ZirInsn {
            address: addr,
            op: Op::Store,
            output: None,
            inputs: vec![ptr, VarNode::reg(reg, 8)],
            note: None,
        };
        let insns = vec![
            mk_add(0x1008, 32, 1),
            mk_store(0x1008, VarNode::temp(1, 8), "x2"),
            mk_add(0x1008, 40, 2),
            mk_store(0x1008, VarNode::temp(2, 8), "x3"),
            mk_add(0x100c, 48, 3),
            mk_store(0x100c, VarNode::temp(3, 8), "x4"),
            mk_add(0x100c, 56, 4),
            mk_store(0x100c, VarNode::temp(4, 8), "x5"),
            mk_add(0x1010, 64, 5),
            mk_store(0x1010, VarNode::temp(5, 8), "x6"),
            mk_add(0x1010, 72, 6),
            mk_store(0x1010, VarNode::temp(6, 8), "x7"),
        ];
        let code = ZirFunction {
            name: "vararg_fn".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns,
            }],
            is_ssa: false,
        };
        let regs = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
        assert_eq!(detect_variadic_prologue(&code, &regs, "PE"), Some(2));
    }

    #[test]
    fn arm64_pe_variadic_prologue_tracks_sub_sp_writeback() {
        let sp = VarNode::reg("sp", 8);
        let mk_store = |addr: u64, ptr: VarNode, reg: &str| ZirInsn {
            address: addr,
            op: Op::Store,
            output: None,
            inputs: vec![ptr, VarNode::reg(reg, 8)],
            note: None,
        };
        let mut insns = vec![ZirInsn {
            address: 0x1000,
            op: Op::Sub,
            output: Some(sp.clone()),
            inputs: vec![sp.clone(), VarNode::constant(80, 8)],
            note: None,
        }];
        for (i, reg) in ["x2", "x3", "x4", "x5", "x6", "x7"].iter().enumerate() {
            let t = VarNode::temp(10 + i as u64, 8);
            insns.push(ZirInsn {
                address: 0x1004 + (i as u64) * 4,
                op: Op::Add,
                output: Some(t.clone()),
                inputs: vec![sp.clone(), VarNode::constant(32 + (i as u64) * 8, 8)],
                note: None,
            });
            insns.push(mk_store(0x1004 + (i as u64) * 4, t, reg));
        }
        let code = ZirFunction {
            name: "vararg_sub_fn".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns,
            }],
            is_ssa: false,
        };
        let regs = ["x0", "x1", "x2", "x3", "x4", "x5", "x6", "x7"];
        assert_eq!(detect_variadic_prologue(&code, &regs, "PE"), Some(2));
    }

    #[test]
    fn sysv_amd64_variadic_prologue_with_six_fixed_gp_args() {
        let mut insns = Vec::new();
        for i in 0..8u64 {
            insns.push(ZirInsn {
                address: 0x5b717 + i * 4,
                op: Op::Store,
                output: None,
                inputs: vec![
                    VarNode::temp(10 + i, 8),
                    VarNode::reg(format!("xmm{i}"), 16),
                ],
                note: None,
            });
        }
        insns.push(ZirInsn {
            address: 0x5b752,
            op: Op::Store,
            output: None,
            inputs: vec![VarNode::stack(-0xd0, 8), VarNode::constant(0x30, 4)],
            note: None,
        });
        insns.push(ZirInsn {
            address: 0x5b76a,
            op: Op::Store,
            output: None,
            inputs: vec![VarNode::stack(-0xcc, 8), VarNode::constant(0x30, 4)],
            note: None,
        });
        let code = ZirFunction {
            name: "sshlog_like".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x5b700,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns,
            }],
            is_ssa: false,
        };
        let regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        assert_eq!(detect_variadic_prologue(&code, &regs, "ELF"), Some(6));
    }

    #[test]
    fn truncated_body_with_early_noreturn_sink_is_not_inferred_noreturn() {
        let panic_va = 0x2000u64;
        let body = ZirFunction {
            name: "big_callee".into(),
            architecture: Architecture::Wasm,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns: vec![ZirInsn {
                    address: 0x1000,
                    op: Op::Call,
                    output: None,
                    inputs: vec![VarNode::constant(panic_va, 8)],
                    note: None,
                }],
            }],
            is_ssa: false,
        };
        let mut nr = BTreeSet::new();
        nr.insert(panic_va);
        // Without the truncated_bodies guard, `is_body_noreturn` sees only the early sink.
        assert!(is_body_noreturn(&body, &nr));
        let mut truncated = BTreeSet::new();
        truncated.insert(0x1000u64);
        let mut bodies = BTreeMap::new();
        bodies.insert(0x1000u64, body);
        for (&address, b) in &bodies {
            if !nr.contains(&address) && !truncated.contains(&address) && is_body_noreturn(b, &nr) {
                nr.insert(address);
            }
        }
        assert!(!nr.contains(&0x1000u64));
    }

    #[test]
    fn win64_variadic_prologue_detects_mov_rsp_rax_and_lea_va_start() {
        use zeus_core::arch::Architecture;
        let regs = ["rcx", "rdx", "r8", "r9"];
        let mut insns = vec![ZirInsn {
            address: 0x37cc,
            op: Op::Copy,
            output: Some(VarNode::reg("rax", 8)),
            inputs: vec![VarNode::reg("rsp", 8)],
            note: None,
        }];
        let mut push_store = |off: u64, reg: &str| {
            let t = VarNode::temp(off, 8);
            insns.push(ZirInsn {
                address: 0x37d0 + off,
                op: Op::Add,
                output: Some(t.clone()),
                inputs: vec![VarNode::reg("rax", 8), VarNode::constant(off, 8)],
                note: None,
            });
            insns.push(ZirInsn {
                address: 0x37d0 + off + 1,
                op: Op::Store,
                output: None,
                inputs: vec![t, VarNode::reg(reg, 8)],
                note: None,
            });
        };
        push_store(8, "rcx");
        push_store(16, "rdx");
        push_store(24, "r8");
        push_store(32, "r9");
        let t_va = VarNode::temp(99, 8);
        insns.push(ZirInsn {
            address: 0x37ed,
            op: Op::Add,
            output: Some(t_va.clone()),
            inputs: vec![VarNode::reg("rax", 8), VarNode::constant(16, 8)],
            note: None,
        });
        insns.push(ZirInsn {
            address: 0x37ed,
            op: Op::Copy,
            output: Some(VarNode::reg("rax", 8)),
            inputs: vec![t_va],
            note: None,
        });
        let code = ZirFunction {
            name: "sub_37CC".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x37cc,
                insns,
                predecessors: vec![],
                successors: vec![],
            }],
        };
        assert_eq!(detect_variadic_prologue(&code, &regs, "PE"), Some(1));
    }

    #[test]
    fn abi_reads_ignores_insert_bits_offset0_clobber_and_preserves_r8_copy() {
        use zeus_core::arch::Architecture;
        let regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let code = ZirFunction {
            name: "f".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x4e6d0,
                insns: vec![
                    ZirInsn {
                        address: 0x4e72c,
                        op: Op::Copy,
                        output: Some(VarNode::reg("r12", 8)),
                        inputs: vec![VarNode::reg("r8", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x4e730,
                        op: Op::InsertBits,
                        output: Some(VarNode::reg("rdx", 8)),
                        inputs: vec![
                            VarNode::reg("rdx", 8),
                            VarNode::constant(0, 4),
                            VarNode::constant(0, 1),
                        ],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let reads = AbiReads::collect(&code, &regs);
        assert_ne!(reads.local & (1 << 4), 0, "live-in r8 copy must be tracked");
        assert_eq!(
            reads.local & (1 << 2),
            0,
            "InsertBits at offset 0 must not mark rdx live-in"
        );
    }

    #[test]
    fn body_noreturn_returns_false_on_non_noreturn_tail_call() {
        use zeus_core::arch::Architecture;
        let body = ZirFunction {
            name: "wrapper".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0xde790,
                insns: vec![ZirInsn {
                    address: 0xde795,
                    op: Op::Call,
                    output: None,
                    inputs: vec![VarNode::constant(0xde510, 8)],
                    note: Some("tail call".into()),
                }],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let nr = BTreeSet::new();
        assert!(!is_body_noreturn(&body, &nr));
    }

    #[test]
    fn abi_reads_inherits_forwarded_rsi_from_sibling_vtable_slot_call() {
        use zeus_core::arch::Architecture;
        let regs = ["rdi", "rsi", "rdx", "rcx", "r8", "r9"];
        let code = ZirFunction {
            name: "apply_codecs".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rdi", 8)),
                        inputs: vec![VarNode::reg("r14", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Add,
                        output: Some(VarNode::temp(1, 8)),
                        inputs: vec![VarNode::reg("r12", 8), VarNode::constant(0x20, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Load,
                        output: Some(VarNode::temp(2, 8)),
                        inputs: vec![VarNode::temp(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::CallInd,
                        output: None,
                        inputs: vec![VarNode::temp(2, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rdi", 8)),
                        inputs: vec![VarNode::reg("r15", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Copy,
                        output: Some(VarNode::reg("rsi", 8)),
                        inputs: vec![VarNode::constant(7, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::Add,
                        output: Some(VarNode::temp(3, 8)),
                        inputs: vec![VarNode::reg("r12", 8), VarNode::constant(0x20, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x101c,
                        op: Op::Load,
                        output: Some(VarNode::temp(4, 8)),
                        inputs: vec![VarNode::temp(3, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1020,
                        op: Op::CallInd,
                        output: None,
                        inputs: vec![VarNode::temp(4, 8)],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let reads = AbiReads::collect(&code, &regs);
        assert_ne!(
            reads.local & (1 << 1),
            0,
            "sibling vtable slot 0x20 arity=2 must mark live-in rsi as read"
        );
    }
}
