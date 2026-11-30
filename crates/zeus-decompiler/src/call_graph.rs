//! Reachable native bodies and call boundaries.

use crate::dispatch::{self, Tables, VirtualCall};
use crate::native_abi;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::analysis::{Analysis, Function};
use zeus_core::arch::Architecture;
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn, lift_blocks};
use zeus_types::{CallingConvention, FunctionSignature, ScalarAbi, TypeLibrary, param_registers};

const MAX_CALLEE_BODIES: usize = 128;
const MAX_CALLEE_INSTRUCTIONS: usize = 8_000;
const MAX_GRAPH_INSTRUCTIONS: usize = 64_000;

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
    pub layouts: BTreeMap<u64, ScalarAbi>,
    pub stack_arguments: BTreeMap<u64, Vec<(i64, u16)>>,
    pub inferred_layouts: BTreeSet<u64>,
    pub bodies: BTreeMap<u64, ZirFunction>,
    pub arities: BTreeMap<u64, usize>,
    pub variadic: BTreeSet<u64>,
    pub sret_x8: BTreeSet<u64>,
    pub coverage: CallGraphCoverage,
    pub virtual_calls: Vec<VirtualCall>,
    pub noreturn: BTreeSet<u64>,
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
        let stack_base = match convention {
            CallingConvention::SysVAmd64 | CallingConvention::SwiftX64 => 8,
            CallingConvention::Win64 => 40,
            _ => return,
        };
        for (&target, body) in &self.bodies {
            if self.signatures.contains_key(&target)
                || self.layouts.contains_key(&target)
                || self.arities.get(&target).copied() != Some(param_registers(convention).len())
            {
                continue;
            }
            let slots = crate::native_types::entry_stack_arguments(body, convention);
            let prefix: Vec<_> = slots
                .into_iter()
                .zip((stack_base..).step_by(8))
                .take_while(|((offset, _), expected)| offset == expected)
                .map(|(slot, _)| slot)
                .collect();
            if !prefix.is_empty() {
                self.stack_arguments.insert(target, prefix);
            }
        }
    }
}

pub(crate) fn collect<'a>(
    analysis: &Analysis,
    root: &Function,
    lifted: &mut ZirFunction,
    registers: &[&str],
    prototype: impl Fn(u64) -> Option<&'a FunctionSignature>,
) -> CallGraph<'a> {
    let mut graph = CallGraph {
        signatures: BTreeMap::new(),
        layouts: BTreeMap::new(),
        stack_arguments: BTreeMap::new(),
        inferred_layouts: BTreeSet::new(),
        bodies: BTreeMap::new(),
        arities: BTreeMap::new(),
        variadic: BTreeSet::new(),
        sret_x8: BTreeSet::new(),
        coverage: CallGraphCoverage::default(),
        virtual_calls: Vec::new(),
        noreturn: BTreeSet::new(),
    };
    let tables = Tables::new(analysis);
    let receiver = registers.first().copied();
    let root_evidence = dispatch::resolve(&tables, root, lifted, receiver, None);
    graph.virtual_calls.extend(root_evidence.virtual_calls);
    let mut receivers = root_evidence.receivers;
    let root_abi = AbiReads::collect(lifted, registers);
    graph.coverage.add(&root_abi);
    let mut pending: VecDeque<u64> = root_abi.forwarded.keys().copied().collect();
    let mut abi = BTreeMap::from([(root.start, root_abi)]);
    let mut visited = BTreeSet::new();
    let mut remaining = MAX_GRAPH_INSTRUCTIONS;

    while let Some(address) = pending.pop_front() {
        if !visited.insert(address) {
            continue;
        }
        if let Some(signature) = prototype(address) {
            let darwin_arm64_vararg = signature.variadic
                && analysis.layout.architecture == Architecture::Arm64
                && analysis.layout.format == "Mach-O";
            let arity = if signature.variadic && !darwin_arm64_vararg {
                signature.params.len().max(2)
            } else {
                signature.params.len()
            };
            graph.signatures.insert(address, signature);
            graph.arities.insert(address, arity);
            if signature.variadic {
                graph.variadic.insert(address);
            }
        }
        if address == root.start {
            continue;
        }
        let Some(function) = analysis.function(address).filter(|f| f.start == address) else {
            continue;
        };
        if analysis.layout.section(address).is_some_and(|section| {
            section.name.contains("stubs") || section.name.starts_with(".plt")
        }) {
            continue;
        }
        if let Some(body) = (graph.bodies.len() < MAX_CALLEE_BODIES && remaining > 0)
            .then(|| analysis.function_body(function, remaining.min(MAX_CALLEE_INSTRUCTIONS)))
            .and_then(Result::ok)
        {
            remaining -= body.instructions.len();
            let mut code = if analysis.layout.architecture == zeus_core::arch::Architecture::Wasm
                && body.instructions.iter().all(|ins| ins.sleigh.is_none())
            {
                let default_wasm = zeus_core::arch::WasmModuleInfo::default();
                let wasm = analysis.layout.wasm.as_deref().unwrap_or(&default_wasm);
                let slice = if let Some(wf) = wasm.func_by_va(function.start) {
                    let start_idx = analysis
                        .instructions
                        .partition_point(|ins| ins.address < wf.va);
                    let end_idx = analysis
                        .instructions
                        .partition_point(|ins| ins.address < wf.va.saturating_add(wf.size));
                    if end_idx > start_idx {
                        &analysis.instructions[start_idx..end_idx]
                    } else {
                        &body.instructions[..]
                    }
                } else {
                    &body.instructions[..]
                };
                zeus_ir::lift_wasm_function(&function.name, function.start, slice, wasm)
            } else {
                lift_blocks(
                    &function.name,
                    analysis.layout.architecture_at(function.start),
                    &body.graph.native_blocks(&body.instructions),
                )
            };
            let evidence = dispatch::resolve(&tables, function, &mut code, receiver, None);
            graph.virtual_calls.extend(evidence.virtual_calls);
            receivers.extend(evidence.receivers);
            if function_reads_live_in_x8(&code) {
                graph.sret_x8.insert(address);
            }
            let reads = AbiReads::collect(&code, registers);
            graph.coverage.add(&reads);
            pending.extend(reads.forwarded.keys().copied());
            abi.insert(address, reads);
            graph.bodies.insert(address, code);
        } else {
            graph.coverage.skipped_bodies += 1;
            if !graph.signatures.contains_key(&address)
                && let Ok(entry) = analysis.function_entry_instructions(function, 32)
                && !entry.is_empty()
            {
                let count =
                    zeus_ir::infer_entry_arity(analysis.layout.architecture, &entry, registers);
                if count > 0
                    || entry.len() > 4
                    || entry
                        .last()
                        .is_some_and(|row| row.flow != zeus_arch::decode::Flow::Jump)
                {
                    graph.arities.insert(address, count);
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
    solve_arities(&abi, &graph.signatures, &mut graph.arities, registers.len());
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
    for target in all_targets {
        if analysis
            .display_name(target)
            .is_some_and(is_known_noreturn_name)
        {
            graph.noreturn.insert(target);
        }
    }
    for _ in 0..16 {
        let mut changed = false;
        for (&address, body) in &graph.bodies {
            if !graph.noreturn.contains(&address) && is_body_noreturn(body, &graph.noreturn) {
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
    matches!(
        stripped,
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
    ) || base.contains("__cxa_throw")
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
    arities: &mut BTreeMap<u64, usize>,
    register_count: usize,
) {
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
        if declared.contains_key(&address) {
            continue;
        }
        let reads = &functions[&address];
        let mut required = reads.local;
        for (&callee, &entry_values) in &reads.forwarded {
            if let Some(&arity) = arities.get(&callee) {
                let supplied = (1u16 << arity.min(register_count).min(8)) - 1;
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

#[derive(Default)]
struct AbiReads {
    local: u16,
    forwarded: BTreeMap<u64, u16>,
    resolved_indirect: BTreeSet<u64>,
    unresolved_indirect: BTreeSet<u64>,
    tails: BTreeSet<u64>,
}

impl AbiReads {
    fn collect(function: &ZirFunction, registers: &[&str]) -> Self {
        let mut facts = Self::default();
        let register_count = registers.len().min(8);
        let register_bit = |value: &VarNode| {
            if value.space == Space::Register
                && let Some(name) = &value.name
                && let Some(index) = registers[..register_count]
                    .iter()
                    .position(|reg| *reg == name)
            {
                1 << index
            } else {
                0
            }
        };
        let mut incoming = vec![None; function.blocks.len()];
        incoming[function.entry] = Some((1 << register_count) - 1);
        let mut pending = VecDeque::from([function.entry]);
        while let Some(id) = pending.pop_front() {
            let block = &function.blocks[id];
            let mut from_entry = incoming[id].expect("reachable block");
            for insn in &block.insns {
                if insn.op != Op::Return {
                    for input in &insn.inputs {
                        facts.local |= register_bit(input) & from_entry;
                    }
                }
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    if let Some(target) = call_target(insn) {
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
                } else if let Some(out) = &insn.output
                    && (out.size >= 4
                        || !matches!(
                            function.architecture,
                            Architecture::X86 | Architecture::X86_64
                        ))
                {
                    from_entry &= !register_bit(out);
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

fn call_target(insn: &ZirInsn) -> Option<u64> {
    (insn.op == Op::Call)
        .then(|| {
            insn.inputs
                .first()
                .filter(|input| input.space == Space::Constant)
        })?
        .map(|input| input.offset)
}
