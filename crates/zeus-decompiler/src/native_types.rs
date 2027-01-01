#![forbid(unsafe_code)]
//! Type facts over optimized value SSA and the recovered call graph.

use crate::aggregates::{AggregateLayout, AggregateRootKind, Observations, PointerElementHint};
use crate::call_graph::CallGraph;
use crate::hir::HirParameter;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::{Analysis, ReferenceKind};
use zeus_core::arch::Architecture;
use zeus_ir::arm64::FlagOperation;
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction, lift_blocks};
use zeus_types::{
    AbiLocation, CalleeTypeSummary, CallingConvention, FunctionSignature, ScalarAbi,
    TypeConstraints, TypeEvidence, TypeFact, TypeKind, TypeLibrary, TypeVariable, compute_layout,
    floating_registers, param_registers,
};

type Storage = (Space, u64, u32);

pub(crate) struct FunctionTypes {
    facts: BTreeMap<Storage, TypeFact>,
    pointer_bytes: u64,
    pub parameters: Vec<HirParameter>,
    pub return_type: TypeFact,
    pub aggregates: Vec<AggregateLayout>,
    pub const_params: BTreeSet<String>,
    pub pointer_elements: BTreeMap<String, PointerElementHint>,
    pub signedness: BTreeMap<Storage, bool>,
}

impl FunctionTypes {
    pub fn empty(pointer_bytes: u64) -> Self {
        Self {
            facts: BTreeMap::new(),
            pointer_bytes,
            parameters: Vec::new(),
            return_type: TypeFact::Unknown,
            aggregates: Vec::new(),
            const_params: BTreeSet::new(),
            pointer_elements: BTreeMap::new(),
            signedness: BTreeMap::new(),
        }
    }

    pub fn is_signed(&self, value: &VarNode) -> bool {
        if let Some(&signed) = self.signedness.get(&key(value)) {
            return signed;
        }
        matches!(
            self.facts.get(&key(value)),
            Some(TypeFact::Concrete(TypeKind::Int { signed: true, .. }))
        )
    }

    pub fn for_value(&self, value: &VarNode) -> TypeFact {
        if value.space == Space::Stack {
            return pointer(TypeKind::Void);
        }
        let fact = self.facts.get(&key(value));
        match fact {
            Some(TypeFact::Concrete(ty)) if fits_view(ty, value.size, self.pointer_bytes) => {
                TypeFact::Concrete(ty.clone())
            }
            Some(TypeFact::IntAmbiguous { bits }) if *bits <= value.size.saturating_mul(8) => {
                TypeFact::IntAmbiguous { bits: *bits }
            }
            Some(TypeFact::Conflict) => TypeFact::Conflict,
            _ => TypeFact::Bits(value.size.saturating_mul(8)),
        }
    }

    pub fn known_storage(&self, storage: Storage) -> Option<&TypeKind> {
        match self.facts.get(&storage) {
            Some(TypeFact::Concrete(ty)) => Some(ty),
            _ => None,
        }
    }

    pub(crate) fn pointer_bytes(&self) -> u64 {
        self.pointer_bytes
    }

    pub fn apply_object_types(
        &mut self,
        analysis: &zeus_analysis::Analysis,
        function: u64,
        library: &TypeLibrary,
    ) {
        if library.data_object_types.is_empty() || self.parameters.is_empty() {
            return;
        }
        let calls = zeus_analysis::ecu::ecu_pointer_arguments(analysis, function);
        for parameter in &mut self.parameters {
            let Some(register) = parameter.register.as_deref() else {
                continue;
            };
            let TypeFact::Concrete(TypeKind::Pointer(pointee)) = &parameter.ty else {
                continue;
            };
            if !matches!(
                pointee.as_ref(),
                TypeKind::Void | TypeKind::Int { .. } | TypeKind::Struct { .. }
            ) {
                continue;
            }
            let mut candidates = calls.iter().map(|values| {
                values
                    .get(register)
                    .and_then(|address| library.data_object_types.get(address))
            });
            let Some(Some(object)) = candidates.next() else {
                continue;
            };
            if !candidates.all(|found| found == Some(object)) {
                continue;
            }
            let fact = pointer(object.clone());
            let storage = VarNode::reg(register, self.pointer_bytes as u16);
            self.facts.insert(key(&storage), fact.clone());
            parameter.ty = fact;
        }
    }

    pub fn apply_caller_types(
        &mut self,
        analysis: &Analysis,
        target: u64,
        convention: CallingConvention,
        library: &TypeLibrary,
    ) {
        if self.parameters.is_empty() {
            return;
        }
        let needs_refinement = self.parameters.iter().any(|p| {
            matches!(p.ty, TypeFact::Bits(_))
                || matches!(
                    p.ty,
                    TypeFact::Concrete(TypeKind::Pointer(ref inner)) if **inner == TypeKind::Void
                )
        });
        if !needs_refinement {
            return;
        }
        let target_base = target & !1;
        let Ok(references) =
            analysis.query_references(true, target_base..=target_base.saturating_add(1))
        else {
            return;
        };
        let mut caller_addrs = BTreeSet::new();
        for row in references.iter() {
            if row.kind == ReferenceKind::Call
                && let Some(caller_fn) = analysis.function(row.from)
                && caller_fn.start != target
            {
                caller_addrs.insert(caller_fn.start);
            }
        }
        if caller_addrs.is_empty() || caller_addrs.len() > 8 {
            return;
        }
        let regs = param_registers(convention);
        let empty_graph = CallGraph::default();
        let mut param_candidates: Vec<Vec<TypeFact>> = vec![Vec::new(); self.parameters.len()];
        for caller_addr in caller_addrs.into_iter().take(4) {
            let Some(caller_fn) = analysis.function(caller_addr) else {
                continue;
            };
            if caller_fn.end.saturating_sub(caller_fn.start) > 4096 {
                continue;
            }
            let Ok(body) = analysis.function_body(caller_fn, 600) else {
                continue;
            };
            let arch = analysis.layout.architecture_at(caller_fn.start);
            let mut caller_zir = lift_blocks(
                &caller_fn.name,
                arch,
                &body.graph.native_blocks(&body.instructions),
            );
            zeus_ir::to_ssa(&mut caller_zir);
            let caller_proto = library.functions.get(&caller_fn.name);
            let caller_types = infer(
                caller_fn.start,
                &caller_zir,
                convention,
                caller_proto,
                &empty_graph,
                library,
            );
            for block in &caller_zir.blocks {
                for insn in &block.insns {
                    if insn.op != Op::Call {
                        continue;
                    }
                    let Some(callee) = insn.inputs.first() else {
                        continue;
                    };
                    if callee.space != Space::Constant || (callee.offset & !1) != target_base {
                        continue;
                    }
                    for (slot, arg) in insn.inputs.iter().skip(1).enumerate() {
                        if slot >= self.parameters.len() {
                            break;
                        }
                        let mut arg_fact = caller_types.for_value(arg);
                        if matches!(arg_fact, TypeFact::Concrete(TypeKind::Pointer(ref p)) if **p == TypeKind::Void)
                            && arg.space == Space::Constant
                            && let Some(obj_ty) = library.data_object_types.get(&arg.offset)
                        {
                            arg_fact = pointer(obj_ty.clone());
                        }
                        if matches!(arg_fact, TypeFact::Concrete(TypeKind::Pointer(ref p)) if **p == TypeKind::Void)
                            && let Some(name) = arg.name.as_deref()
                            && let Some(caller_param) = caller_types
                                .parameters
                                .iter()
                                .find(|p| p.register.as_deref() == Some(name))
                            && !matches!(caller_param.ty, TypeFact::Concrete(TypeKind::Pointer(ref p)) if **p == TypeKind::Void)
                        {
                            arg_fact = caller_param.ty.clone();
                        }
                        if matches!(
                            arg_fact,
                            TypeFact::Concrete(TypeKind::Pointer(ref inner)) if **inner != TypeKind::Void
                        ) || matches!(arg_fact, TypeFact::Concrete(TypeKind::Float { .. }))
                        {
                            param_candidates[slot].push(arg_fact);
                        }
                    }
                }
            }
        }
        for (idx, candidates) in param_candidates.into_iter().enumerate() {
            let Some(first) = candidates.first().cloned() else {
                continue;
            };
            if !candidates.iter().all(|c| *c == first) {
                continue;
            }
            let param = &mut self.parameters[idx];
            let can_upgrade = matches!(param.ty, TypeFact::Bits(_))
                || matches!(
                    param.ty,
                    TypeFact::Concrete(TypeKind::Pointer(ref inner)) if **inner == TypeKind::Void
                );
            if !can_upgrade {
                continue;
            }
            param.ty = first.clone();
            if let Some(reg) = param.register.as_deref().or_else(|| regs.get(idx).copied()) {
                let storage = VarNode::reg(reg, self.pointer_bytes as u16);
                self.facts.insert(key(&storage), first);
            }
        }
    }
}

pub(crate) fn object_parameter_type<'a>(
    parameter: &'a HirParameter,
    library: &TypeLibrary,
) -> Option<&'a TypeKind> {
    let TypeFact::Concrete(ty @ TypeKind::Pointer(pointee)) = &parameter.ty else {
        return None;
    };
    library
        .data_object_types
        .values()
        .any(|candidate| candidate == pointee.as_ref())
        .then_some(ty)
}

fn fits_view(ty: &TypeKind, bytes: u16, pointer_bytes: u64) -> bool {
    match ty {
        TypeKind::Pointer(_) => pointer_bytes <= u64::from(bytes),
        TypeKind::Int { bits, .. } | TypeKind::Float { bits } | TypeKind::Enum { bits, .. } => {
            *bits <= bytes.saturating_mul(8)
        }
        _ => true,
    }
}

fn key(value: &VarNode) -> Storage {
    (value.space, value.offset, value.version)
}

fn pointer(ty: TypeKind) -> TypeFact {
    TypeFact::Concrete(TypeKind::Pointer(Box::new(ty)))
}

fn integer_register_type(ty: &TypeKind, library: &TypeLibrary) -> bool {
    matches!(
        library.resolve_alias(ty),
        Some(TypeKind::Bool | TypeKind::Int { .. } | TypeKind::Enum { .. } | TypeKind::Pointer(_))
    )
}

struct Boundary {
    params: Vec<(AbiLocation, TypeVariable)>,
    result: Option<TypeVariable>,
}

impl Boundary {
    fn new(
        constraints: &mut TypeConstraints,
        library: &TypeLibrary,
        registers: &[&'static str],
        floating: &[&'static str],
        signature: Option<&FunctionSignature>,
        layout: Option<&ScalarAbi>,
        returns: bool,
    ) -> Self {
        let params = if let Some(signature) = signature {
            if let Some(layout) = layout {
                layout
                    .arguments
                    .iter()
                    .zip(&signature.params)
                    .map(|(location, (_, ty))| {
                        (
                            location.location,
                            constraints.variable(TypeFact::Concrete(ty.clone())),
                        )
                    })
                    .collect()
            } else {
                let mut int_idx = 0usize;
                let mut fp_idx = 0usize;
                let mut stack_off = 8i64;
                signature
                    .params
                    .iter()
                    .map(|(_, ty)| {
                        let resolved = library.resolve_alias(ty);
                        let is_fp = signature.convention != CallingConvention::WasmAbi
                            && matches!(resolved, Some(TypeKind::Float { .. }));
                        let location = if is_fp {
                            if let Some(&reg) = floating.get(fp_idx) {
                                fp_idx += 1;
                                AbiLocation::Register(reg)
                            } else {
                                let off = stack_off;
                                stack_off += 8;
                                AbiLocation::Stack(off)
                            }
                        } else if let Some(&reg) = registers.get(int_idx) {
                            int_idx += 1;
                            AbiLocation::Register(reg)
                        } else {
                            let off = stack_off;
                            stack_off += 8;
                            AbiLocation::Stack(off)
                        };
                        (
                            location,
                            constraints.variable(TypeFact::Concrete(ty.clone())),
                        )
                    })
                    .collect()
            }
        } else if let Some(layout) = layout {
            layout
                .arguments
                .iter()
                .map(|argument| {
                    let bits = argument.bytes * 8;
                    let fact = if argument
                        .location
                        .register()
                        .is_some_and(|name| name.starts_with("xmm") || name.starts_with('v'))
                    {
                        TypeFact::Concrete(TypeKind::Float { bits })
                    } else {
                        TypeFact::Bits(bits)
                    };
                    (argument.location, constraints.variable(fact))
                })
                .collect()
        } else {
            registers
                .iter()
                .map(|&reg| {
                    (
                        AbiLocation::Register(reg),
                        constraints.variable(TypeFact::Unknown),
                    )
                })
                .collect()
        };
        let result = match signature {
            Some(signature)
                if layout.is_some_and(|abi| abi.result.is_some())
                    || integer_register_type(&signature.return_type, library) =>
            {
                Some(constraints.variable(TypeFact::Concrete(*signature.return_type.clone())))
            }
            None if returns => Some(constraints.variable(TypeFact::Unknown)),
            _ => None,
        };
        Self { params, result }
    }
}

#[derive(Default)]
struct Values {
    storage: BTreeMap<Storage, TypeVariable>,
    input_widths: Vec<u16>,
    non_phi_widths: Vec<u16>,
    return_width: u16,
}

impl Values {
    fn get(&mut self, value: &VarNode, constraints: &mut TypeConstraints) -> Option<TypeVariable> {
        matches!(value.space, Space::Register | Space::Temp).then(|| {
            *self
                .storage
                .entry(key(value))
                .or_insert_with(|| constraints.variable(TypeFact::Unknown))
        })
    }
}

#[derive(Clone, Copy)]
enum RelationKind {
    Offset { delta: u64, bits: u16 },
    Dereference { bytes: u16 },
    PointerBase,
}

struct Relation {
    input: TypeVariable,
    output: TypeVariable,
    kind: RelationKind,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub(crate) struct CalleeEffectSummary {
    pub is_void_return: bool,
    pub live_params: usize,
}

struct Solver<'a> {
    analysis: Option<&'a Analysis>,
    library: &'a TypeLibrary,
    convention: CallingConvention,
    registers: &'a [&'a str],
    pointer_bytes: u64,
    fp_result: Option<&'static str>,
    constraints: TypeConstraints,
    relations: Vec<Relation>,
    boundaries: BTreeMap<u64, Boundary>,
    callee_summaries: BTreeMap<u64, CalleeTypeSummary>,
    callee_effects: BTreeMap<u64, CalleeEffectSummary>,
    call_site_counts: BTreeMap<u64, usize>,
    observations: Observations,
    trunc_zext_links: Vec<(TypeVariable, TypeVariable)>,
    root_local_abi_reads: u16,
}

fn count_call_sites(func: &ZirFunction, counts: &mut BTreeMap<u64, usize>) {
    for block in &func.blocks {
        for insn in &block.insns {
            if insn.op == Op::Call
                && let Some(target) = insn.inputs.first().filter(|v| v.space == Space::Constant)
            {
                *counts.entry(target.offset).or_insert(0) += 1;
            }
        }
    }
}

pub(crate) fn infer(
    address: u64,
    function: &ZirFunction,
    convention: CallingConvention,
    signature: Option<&FunctionSignature>,
    calls: &CallGraph<'_>,
    library: &TypeLibrary,
) -> FunctionTypes {
    infer_with_analysis(
        None, address, function, convention, signature, calls, library,
    )
}

pub(crate) fn infer_with_analysis(
    analysis: Option<&Analysis>,
    address: u64,
    function: &ZirFunction,
    convention: CallingConvention,
    signature: Option<&FunctionSignature>,
    calls: &CallGraph<'_>,
    library: &TypeLibrary,
) -> FunctionTypes {
    let split_banks = convention == CallingConvention::TriCoreAbi && signature.is_none();
    let registers = if split_banks {
        &["d4", "d5", "d6", "d7", "a4", "a5", "a6", "a7"][..]
    } else {
        param_registers(convention)
    };
    let floating = floating_registers(convention);
    let pointer_bytes = u64::from(function.architecture.bits() / 8).max(4);
    let mut call_site_counts = BTreeMap::new();
    count_call_sites(function, &mut call_site_counts);
    for body in calls.bodies.values() {
        count_call_sites(body, &mut call_site_counts);
    }
    let mut solver = Solver {
        analysis,
        library,
        convention,
        registers,
        pointer_bytes,
        fp_result: zeus_types::float_return_register(convention),
        constraints: TypeConstraints::default(),
        relations: Vec::new(),
        boundaries: BTreeMap::new(),
        callee_summaries: BTreeMap::new(),
        callee_effects: BTreeMap::new(),
        call_site_counts,
        observations: Observations::default(),
        trunc_zext_links: Vec::new(),
        root_local_abi_reads: calls.root_local_abi_reads,
    };
    let root = Boundary::new(
        &mut solver.constraints,
        library,
        registers,
        floating,
        signature,
        calls.layouts.get(&address),
        true,
    );
    solver.boundaries.insert(address, root);
    for (&target, prototype) in &calls.signatures {
        solver.callee_effects.insert(
            target,
            CalleeEffectSummary {
                is_void_return: *prototype.return_type == TypeKind::Void,
                live_params: prototype.params.len(),
            },
        );
        solver.boundaries.entry(target).or_insert_with(|| {
            Boundary::new(
                &mut solver.constraints,
                library,
                registers,
                floating,
                Some(prototype),
                calls.layouts.get(&target),
                true,
            )
        });
    }
    for (&target, body) in &calls.bodies {
        let returns = body
            .blocks
            .iter()
            .any(|block| block.insns.last().is_some_and(|insn| insn.op == Op::Return));
        let returns_value = body.blocks.iter().any(|block| {
            block
                .insns
                .last()
                .is_some_and(|insn| insn.op == Op::Return && !insn.inputs.is_empty())
        });
        let live_params = calls.arities.get(&target).copied().unwrap_or(0);
        solver
            .callee_effects
            .entry(target)
            .or_insert(CalleeEffectSummary {
                is_void_return: returns && !returns_value,
                live_params,
            });
        solver.boundaries.entry(target).or_insert_with(|| {
            Boundary::new(
                &mut solver.constraints,
                library,
                &registers[..live_params.min(registers.len())],
                floating,
                None,
                calls.layouts.get(&target),
                returns,
            )
        });
    }
    for (&target, body) in &calls.bodies {
        solver.record(target, body, false);
    }
    for (&target, summary) in &calls.summaries {
        if solver.boundaries.contains_key(&target) {
            continue;
        }
        let arity = summary
            .arity
            .map(usize::from)
            .unwrap_or_else(|| calls.arities.get(&target).copied().unwrap_or(0));
        let returns = !summary.noreturn;
        solver
            .callee_effects
            .entry(target)
            .or_insert(CalleeEffectSummary {
                is_void_return: returns && !summary.returns_value,
                live_params: arity,
            });
        let param_slice = &registers[..arity.min(registers.len())];
        let boundary = Boundary::new(
            &mut solver.constraints,
            library,
            param_slice,
            floating,
            None,
            calls.layouts.get(&target),
            returns,
        );
        for (i, &(_, pvar)) in boundary.params.iter().enumerate() {
            if i < 64 && (summary.param_ptr_mask & (1u64 << i)) != 0 {
                solver.constraints.constrain(pvar, pointer(TypeKind::Void));
            } else if let Some(&w) = summary.param_widths.get(i)
                && matches!(w, 1 | 2 | 4 | 8)
            {
                solver.constraints.constrain(pvar, TypeFact::Bits(w * 8));
            }
        }
        if let Some(rv) = boundary.result
            && summary.returns_value
            && summary.return_bits > 0
        {
            let rfact = if summary.return_type == "void *" || summary.return_type.ends_with('*') {
                pointer(TypeKind::Void)
            } else {
                TypeFact::Bits(summary.return_bits)
            };
            solver.constraints.constrain(rv, rfact);
        }
        let mut params_summary = Vec::with_capacity(boundary.params.len());
        for &(_, pvar) in &boundary.params {
            params_summary.push((
                solver.constraints.fact(pvar).clone(),
                solver.constraints.evidence(pvar).clone(),
            ));
        }
        let res_summary = boundary.result.map(|rv| {
            (
                solver.constraints.fact(rv).clone(),
                solver.constraints.evidence(rv).clone(),
            )
        });
        if !params_summary.is_empty() || res_summary.is_some() {
            solver
                .callee_summaries
                .entry(target)
                .or_insert(CalleeTypeSummary {
                    params: params_summary,
                    result: res_summary,
                    param_to_result: None,
                    correlated_params: Vec::new(),
                });
        }
        solver.boundaries.insert(target, boundary);
    }
    solver.materialize_callee_summaries(address);
    let ptr_bits_u16 = (pointer_bytes * 8) as u16;
    let can_promote_to_ptr = |fact: &TypeFact| {
        matches!(fact, TypeFact::Unknown) || matches!(fact, TypeFact::Bits(b) if *b == ptr_bits_u16)
    };
    for (&target, summary) in &calls.summaries {
        if let Some(existing) = solver.boundaries.get(&target) {
            for (i, &(_, pvar)) in existing.params.iter().enumerate() {
                if i < 64
                    && (summary.param_ptr_mask & (1u64 << i)) != 0
                    && can_promote_to_ptr(solver.constraints.fact(pvar))
                {
                    solver.constraints.constrain(pvar, pointer(TypeKind::Void));
                }
            }
        }
        if let Some(cs) = solver.callee_summaries.get_mut(&target) {
            for i in 0..64usize {
                if (summary.param_ptr_mask & (1u64 << i)) != 0
                    && let Some((fact, _)) = cs.params.get_mut(i)
                    && can_promote_to_ptr(fact)
                {
                    *fact = pointer(TypeKind::Void);
                }
            }
        }
    }
    let values = solver.record(address, function, true);
    solver.propagate();
    solver.propagate_signedness_votes();

    let root_result = solver.boundaries[&address].result;
    let root_params = solver.boundaries[&address].params.clone();
    let root = &solver.boundaries[&address];
    let (mut parameters, return_type) = if let Some(signature) = signature {
        let mut parameters: Vec<_> = signature
            .params
            .iter()
            .enumerate()
            .map(|(index, (name, ty))| HirParameter {
                name: name.clone(),
                register: root
                    .params
                    .get(index)
                    .and_then(|(location, _)| location.register())
                    .map(str::to_owned),
                stack_offset: root
                    .params
                    .get(index)
                    .and_then(|(location, _)| location.stack_offset()),
                ty: TypeFact::Concrete(ty.clone()),
            })
            .collect();
        // Reconcile prototype arity mismatches by preserving declared params and appending
        // any additional live-in ABI registers observed in the function body.
        let observed_arity = values
            .input_widths
            .iter()
            .rposition(|&width| width != 0)
            .map_or(0, |index| index + 1);
        let declared_regs: BTreeSet<String> = parameters
            .iter()
            .filter_map(|param| param.register.clone())
            .collect();
        for (index, &reg) in registers.iter().take(observed_arity).enumerate() {
            if declared_regs.contains(reg) || values.input_widths[index] == 0 {
                continue;
            }
            let extra_idx = parameters.len();
            let reg_var = VarNode::reg(reg, pointer_bytes as u16);
            let ty = values
                .storage
                .get(&key(&reg_var))
                .map(|&id| display_fact(solver.constraints.fact(id), values.input_widths[index]))
                .unwrap_or_else(|| TypeFact::Bits(values.input_widths[index]));
            parameters.push(HirParameter {
                name: format!("arg{extra_idx}"),
                register: Some(reg.to_owned()),
                stack_offset: None,
                ty,
            });
        }
        (
            parameters,
            TypeFact::Concrete(*signature.return_type.clone()),
        )
    } else {
        let stack_args = entry_stack_arguments(function, convention);
        let float_params: Vec<(usize, HirParameter)> = if floating.is_empty() {
            Vec::new()
        } else {
            let infer_live_in_fp_bits = |reg_name: &str| -> Option<u16> {
                let mut seen_read = false;
                let mut work: VecDeque<(Space, u64, u32)> = VecDeque::new();
                let mut visited: BTreeSet<(Space, u64, u32)> = BTreeSet::new();
                for block in &function.blocks {
                    for insn in &block.insns {
                        if insn.op == Op::Xor
                            && insn.inputs.len() == 2
                            && insn.inputs[0] == insn.inputs[1]
                        {
                            continue;
                        }
                        if insn.op == Op::Sub
                            && insn.inputs.len() == 2
                            && insn.inputs[0] == insn.inputs[1]
                        {
                            continue;
                        }
                        for inp in &insn.inputs {
                            if inp.space == Space::Register
                                && inp.version == 0
                                && inp.name.as_deref() == Some(reg_name)
                            {
                                seen_read = true;
                                if insn.op == Op::Store
                                    && insn.inputs.get(1) == Some(inp)
                                    && matches!(inp.size, 4 | 8)
                                {
                                    return Some(inp.size * 8);
                                }
                                if matches!(inp.size, 4 | 8)
                                    && matches!(
                                        insn.op,
                                        Op::FAdd
                                            | Op::FSub
                                            | Op::FMul
                                            | Op::FDiv
                                            | Op::FCmp
                                            | Op::FloatToInt
                                    )
                                {
                                    return Some(inp.size * 8);
                                }
                                if let Some(out) = &insn.output
                                    && out.is_ssa_trackable()
                                    && out.version > 0
                                    && matches!(
                                        insn.op,
                                        Op::Copy | Op::Trunc | Op::ZExt | Op::InsertBits
                                    )
                                    && visited.insert((out.space, out.offset, out.version))
                                {
                                    work.push_back((out.space, out.offset, out.version));
                                }
                            }
                        }
                    }
                }
                if !seen_read {
                    return None;
                }
                let mut inferred_bits: Option<u16> = None;
                let mut steps = 0usize;
                while let Some(cur) = work.pop_front() {
                    if steps >= 64 {
                        break;
                    }
                    steps += 1;
                    for block in &function.blocks {
                        for insn in &block.insns {
                            let uses_cur = insn
                                .inputs
                                .iter()
                                .any(|v| (v.space, v.offset, v.version) == cur);
                            if !uses_cur {
                                continue;
                            }
                            if matches!(
                                insn.op,
                                Op::FAdd
                                    | Op::FSub
                                    | Op::FMul
                                    | Op::FDiv
                                    | Op::FCmp
                                    | Op::FloatToInt
                            ) {
                                let w = insn
                                    .inputs
                                    .iter()
                                    .find(|v| (v.space, v.offset, v.version) == cur)
                                    .map(|v| v.size * 8)
                                    .unwrap_or(64);
                                if matches!(w, 32 | 64) {
                                    return Some(w);
                                }
                            }
                            if insn.op == Op::Store && insn.inputs.len() >= 2 {
                                let val = &insn.inputs[1];
                                if (val.space, val.offset, val.version) == cur
                                    && matches!(val.size, 4 | 8)
                                {
                                    inferred_bits = Some(
                                        inferred_bits.map_or(val.size * 8, |p| p.max(val.size * 8)),
                                    );
                                }
                            }
                            if let Some(out) = &insn.output
                                && out.is_ssa_trackable()
                                && out.version > 0
                                && matches!(
                                    insn.op,
                                    Op::Copy | Op::Trunc | Op::ZExt | Op::InsertBits
                                )
                                && visited.insert((out.space, out.offset, out.version))
                            {
                                work.push_back((out.space, out.offset, out.version));
                            }
                        }
                    }
                }
                Some(inferred_bits.unwrap_or(64))
            };
            floating
                .iter()
                .enumerate()
                .filter_map(|(slot, name)| {
                    let entry = VarNode::reg(*name, 8);
                    let solved_ty = values
                        .storage
                        .get(&key(&entry))
                        .map(|&id| solver.constraints.fact(id).clone());
                    let ty = match solved_ty {
                        Some(ty @ TypeFact::Concrete(TypeKind::Float { bits: 32 | 64 })) => ty,
                        _ if matches!(
                            convention,
                            CallingConvention::SysVAmd64 | CallingConvention::Win64
                        ) =>
                        {
                            let bits = infer_live_in_fp_bits(name)?;
                            TypeFact::Concrete(TypeKind::Float { bits })
                        }
                        _ => return None,
                    };
                    let pname = if function.architecture == Architecture::Arm64 {
                        let scalar = if ty == TypeFact::Concrete(TypeKind::Float { bits: 64 }) {
                            'd'
                        } else {
                            's'
                        };
                        format!("{scalar}{slot}")
                    } else {
                        (*name).to_owned()
                    };
                    Some((
                        slot,
                        HirParameter {
                            name: pname,
                            register: Some(floating[slot].to_owned()),
                            stack_offset: None,
                            ty,
                        },
                    ))
                })
                .collect()
        };
        let float_slots: BTreeSet<usize> = float_params.iter().map(|(slot, _)| *slot).collect();
        let effective_width = |index: usize| -> u16 {
            let np = values.non_phi_widths.get(index).copied().unwrap_or(0);
            if np != 0 {
                return np;
            }
            let w = values.input_widths.get(index).copied().unwrap_or(0);
            let pre_opt_live = index < 16 && (calls.root_local_abi_reads & (1u16 << index)) != 0;
            if w != 0
                && (pre_opt_live
                    || !(0..index).any(|j| values.non_phi_widths.get(j).copied().unwrap_or(0) == 0))
            {
                w
            } else {
                0
            }
        };
        let mut arity = (0..values.input_widths.len())
            .rposition(|index| effective_width(index) != 0)
            .map_or(0, |index| index + 1);
        if matches!(
            convention,
            CallingConvention::Win64 | CallingConvention::MipsO32
        ) && !stack_args.is_empty()
        {
            arity = arity.max(registers.len());
        }
        let mut parameters: Vec<_> = registers
            .iter()
            .take(arity)
            .enumerate()
            .filter(|(index, _)| {
                !split_banks
                    || values.input_widths[*index] != 0
                    || (convention == CallingConvention::Win64 && !float_slots.contains(index))
            })
            .map(|(index, reg)| {
                let width = if values.input_widths[index] != 0 {
                    values.input_widths[index]
                } else {
                    u16::try_from(pointer_bytes.saturating_mul(8)).unwrap_or(64)
                };
                let ty = display_fact(solver.constraints.fact(root_params[index].1), width);
                HirParameter {
                    name: format!("arg{index}"),
                    register: Some((*reg).into()),
                    stack_offset: None,
                    ty,
                }
            })
            .collect();
        parameters.extend(float_params.into_iter().map(|(_, param)| param));
        parameters.extend(stack_args.into_iter().map(|(offset, bytes)| {
            let inferred_ty = infer_stack_arg_type(function, &values, &mut solver, offset, bytes);
            HirParameter {
                name: format!("arg_stack_{offset:x}"),
                register: None,
                stack_offset: Some(offset),
                ty: inferred_ty,
            }
        }));
        let return_type = root_result.map_or(TypeFact::Unknown, |variable| {
            display_fact(solver.constraints.fact(variable), values.return_width)
        });
        (parameters, return_type)
    };
    let elem_hints = solver.observations.pointer_elements(
        &mut solver.constraints,
        parameters.iter().filter_map(|param| {
            let register = param.register.as_ref()?;
            let id = root_params
                .iter()
                .find(|(location, _)| location.register() == Some(register.as_str()))
                .map(|(_, id)| *id)
                .or_else(|| {
                    values
                        .storage
                        .get(&key(&VarNode::reg(register, pointer_bytes as u16)))
                        .copied()
                })?;
            Some((param.name.clone(), register.clone(), id))
        }),
    );
    let mut const_params = BTreeSet::new();
    let mut pointer_elements = BTreeMap::new();
    if signature.is_none() {
        for hint in elem_hints {
            if let Some(param) = parameters.iter_mut().find(|p| p.name == hint.parameter) {
                let can_upgrade = matches!(
                    param.ty,
                    TypeFact::Concrete(TypeKind::Pointer(ref inner)) if **inner == TypeKind::Void
                ) || matches!(
                    param.ty,
                    TypeFact::Bits(bits) if u64::from(bits) == pointer_bytes.saturating_mul(8)
                );
                if can_upgrade {
                    let elem_bits = hint.bytes.saturating_mul(8);
                    let elem_ty = match &hint.element_type {
                        TypeFact::Concrete(TypeKind::Float { bits }) if *bits == elem_bits => {
                            TypeKind::Float { bits: *bits }
                        }
                        TypeFact::Concrete(TypeKind::Int { signed, .. }) => TypeKind::Int {
                            bits: elem_bits,
                            signed: *signed,
                        },
                        _ => TypeKind::Int {
                            bits: elem_bits,
                            signed: false,
                        },
                    };
                    let ptr_fact = pointer(elem_ty);
                    param.ty = ptr_fact.clone();
                    if let Some(reg) = &param.register {
                        let reg_var = VarNode::reg(reg, pointer_bytes as u16);
                        if let Some(&id) = values.storage.get(&key(&reg_var)) {
                            solver.constraints.constrain(id, ptr_fact);
                        }
                    }
                }
            }
            if !hint.has_write {
                const_params.insert(hint.parameter.clone());
            }
            pointer_elements.insert(hint.parameter.clone(), hint.clone());
            pointer_elements.insert(hint.register.clone(), hint);
        }
    }
    let mut aggregates = solver.observations.layouts_with_roots(
        &mut solver.constraints,
        parameters.iter().filter_map(|param| {
            let register = param.register.as_ref()?;
            let id = root_params
                .iter()
                .find(|(location, _)| location.register() == Some(register.as_str()))
                .map(|(_, id)| *id)
                .or_else(|| {
                    values
                        .storage
                        .get(&key(&VarNode::reg(register, pointer_bytes as u16)))
                        .copied()
                })?;
            Some((param.name.clone(), register.clone(), id))
        }),
    );
    if signature.is_none() {
        for layout in &aggregates {
            if layout.root_kind == AggregateRootKind::Parameter
                && !layout.has_write
                && layout.uniform_element.is_none()
            {
                const_params.insert(layout.parameter.clone());
            }
        }
    }
    for layout in &mut aggregates {
        if let Some(param) = parameters
            .iter()
            .find(|param| param.name == layout.parameter)
            && let TypeFact::Concrete(ty) = &param.ty
        {
            layout.bind_fields(ty, library, pointer_bytes);
        }
    }
    let mut signedness = BTreeMap::new();
    for (&storage, &id) in &values.storage {
        let votes = solver.constraints.evidence(id).signedness_votes;
        let pick = votes.dominant().or_else(|| {
            if votes.signed >= votes.unsigned.saturating_mul(2) && votes.signed >= 2 {
                Some(true)
            } else if votes.unsigned >= votes.signed.saturating_mul(2) && votes.unsigned >= 2 {
                Some(false)
            } else {
                None
            }
        });
        if let Some(signed) = pick {
            signedness.insert(storage, signed);
        }
    }
    let facts = values
        .storage
        .into_iter()
        .filter_map(|(storage, id)| {
            let fact = solver.constraints.fact(id);
            (*fact != TypeFact::Unknown).then(|| (storage, fact.clone()))
        })
        .collect();
    FunctionTypes {
        facts,
        pointer_bytes,
        parameters,
        return_type,
        aggregates,
        const_params,
        pointer_elements,
        signedness,
    }
}

pub(crate) fn entry_stack_arguments(
    function: &ZirFunction,
    convention: CallingConvention,
) -> BTreeMap<i64, u16> {
    let (base, stride) = match convention {
        CallingConvention::Win64 => (40, 8),
        CallingConvention::SysVAmd64 | CallingConvention::SwiftX64 => (8, 8),
        CallingConvention::MipsO32 => (16, 4),
        CallingConvention::Cdecl
        | CallingConvention::Stdcall
        | CallingConvention::Fastcall
        | CallingConvention::Thiscall => (4, 4),
        _ => return BTreeMap::new(),
    };
    let mut observed = BTreeMap::<i64, u16>::new();
    let Some(_) = function.blocks.get(function.entry) else {
        return observed;
    };
    let dom = DomTree::compute(function);
    let mut written_in_block: Vec<Vec<std::ops::Range<i64>>> =
        vec![Vec::new(); function.blocks.len()];
    for block in &function.blocks {
        if dom.idom[block.id].is_none() {
            continue;
        }
        for insn in &block.insns {
            if insn.op == Op::Store
                && let [ptr, value] = insn.inputs.as_slice()
                && ptr.space == Space::Stack
            {
                let start = ptr.offset as i64;
                if start >= base {
                    written_in_block[block.id]
                        .push(start..start.saturating_add(i64::from(value.size)));
                }
            }
        }
    }
    for block in &function.blocks {
        if dom.idom[block.id].is_none() {
            continue;
        }
        let mut dom_stores: Vec<std::ops::Range<i64>> = Vec::new();
        let mut cur = dom.idom[block.id];
        let mut hops = 0usize;
        while let Some(d) = cur {
            if d == block.id || hops > function.blocks.len() {
                break;
            }
            dom_stores.extend(written_in_block[d].iter().cloned());
            if d == function.entry {
                break;
            }
            cur = dom.idom[d];
            hops += 1;
        }
        let mut written_before = Vec::new();
        for insn in &block.insns {
            match (insn.op, insn.inputs.as_slice()) {
                (Op::Store, [ptr, value]) if ptr.space == Space::Stack => {
                    let start = ptr.offset as i64;
                    if start >= base {
                        written_before.push(start..start.saturating_add(i64::from(value.size)));
                    }
                }
                (Op::Load, [ptr]) if ptr.space == Space::Stack => {
                    let offset = ptr.offset as i64;
                    let bytes = insn.output.as_ref().map_or(0, |value| value.size);
                    let overlap = |store: &std::ops::Range<i64>| {
                        store.start < offset + i64::from(bytes) && offset < store.end
                    };
                    if (base..base + 512).contains(&offset)
                        && (offset - base) % stride == 0
                        && matches!(bytes, 1 | 2 | 4 | 8)
                        && !written_before.iter().any(overlap)
                        && !dom_stores.iter().any(overlap)
                    {
                        observed
                            .entry(offset)
                            .and_modify(|width| *width = (*width).max(bytes))
                            .or_insert(bytes);
                    }
                }
                _ => {}
            }
        }
    }
    observed
}

fn infer_stack_arg_type(
    function: &ZirFunction,
    values: &Values,
    solver: &mut Solver<'_>,
    offset: i64,
    bytes: u16,
) -> TypeFact {
    let mut loaded_keys = Vec::new();
    for block in &function.blocks {
        for insn in &block.insns {
            if insn.op == Op::Load
                && let [ptr] = insn.inputs.as_slice()
                && ptr.space == Space::Stack
                && ptr.offset as i64 == offset
                && let Some(out) = &insn.output
            {
                loaded_keys.push((out.space, out.offset, out.version));
            }
        }
    }
    for k in &loaded_keys {
        if let Some(&id) = values.storage.get(k) {
            let fact = solver.constraints.fact(id);
            if *fact != TypeFact::Unknown {
                return fact.clone();
            }
        }
    }
    // Direct x87 float load detection (e.g., `fld qword ptr [esp+4]` -> `Copy(st0, tmp)`).
    for block in &function.blocks {
        for insn in &block.insns {
            if insn.op == Op::Copy
                && insn
                    .output
                    .as_ref()
                    .and_then(|o| o.name.as_deref())
                    .is_some_and(|n| n.starts_with("st"))
                && insn
                    .inputs
                    .first()
                    .is_some_and(|inp| loaded_keys.contains(&(inp.space, inp.offset, inp.version)))
            {
                return TypeFact::Concrete(TypeKind::Float {
                    bits: (bytes * 8).max(64),
                });
            }
            if insn.op == Op::CallOther
                && insn.note.as_deref() == Some("pcodeop:float2float")
                && insn
                    .inputs
                    .first()
                    .is_some_and(|inp| loaded_keys.contains(&(inp.space, inp.offset, inp.version)))
            {
                return TypeFact::Concrete(TypeKind::Float {
                    bits: (bytes * 8).max(32),
                });
            }
        }
    }
    TypeFact::Bits(bytes * 8)
}

fn display_fact(fact: &TypeFact, width: u16) -> TypeFact {
    if *fact == TypeFact::Unknown && width != 0 {
        TypeFact::Bits(width)
    } else {
        fact.clone()
    }
}

impl Solver<'_> {
    fn record(&mut self, address: u64, function: &ZirFunction, record_local_roots: bool) -> Values {
        let mut state = Values {
            input_widths: vec![0; self.registers.len()],
            non_phi_widths: vec![0; self.registers.len()],
            ..Values::default()
        };
        let dom = DomTree::compute(function);
        let is_go_abi = matches!(
            self.convention,
            CallingConvention::GoAbiX64 | CallingConvention::GoAbiArm64
        );
        let check_post_call = matches!(
            self.convention,
            CallingConvention::SysVAmd64 | CallingConvention::Win64
        );
        let mut pre_call_any = vec![false; self.registers.len()];
        let mut copy_phi_uses: BTreeMap<Storage, (bool, bool)> = BTreeMap::new();
        if check_post_call {
            for block in function
                .blocks
                .iter()
                .filter(|block| dom.idom[block.id].is_some())
            {
                for insn in &block.insns {
                    let is_phi = insn.op == Op::Phi;
                    for inp in &insn.inputs {
                        if inp.is_ssa_trackable() {
                            let e = copy_phi_uses.entry(key(inp)).or_insert((false, false));
                            if is_phi {
                                e.0 = true;
                            } else {
                                e.1 = true;
                            }
                        }
                    }
                }
            }
        }
        let morestack_blocks: Vec<bool> = function
            .blocks
            .iter()
            .map(|b| {
                is_go_abi
                    && b.insns.iter().any(|ins| {
                        ins.op == Op::Call
                            && ins.inputs.first().is_some_and(|t| {
                                t.space == Space::Constant
                                    && self
                                        .analysis
                                        .and_then(|a| a.display_name(t.offset))
                                        .is_some_and(|n| n.contains("morestack"))
                            })
                    })
            })
            .collect();
        let block_has_call: Vec<bool> = function
            .blocks
            .iter()
            .map(|b| {
                b.insns
                    .iter()
                    .any(|ins| matches!(ins.op, Op::Call | Op::CallInd))
            })
            .collect();
        let mut block_dom_call = vec![false; function.blocks.len()];
        if check_post_call {
            for b in &function.blocks {
                let mut cur = dom.idom[b.id];
                let mut hops = 0usize;
                while let Some(d) = cur {
                    if d == b.id || hops > function.blocks.len() {
                        break;
                    }
                    if block_has_call.get(d).copied().unwrap_or(false) {
                        block_dom_call[b.id] = true;
                        break;
                    }
                    cur = dom.idom[d];
                    hops += 1;
                }
            }
        }
        let const_offset_def: BTreeSet<_> = function
            .blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
            .filter(|insn| {
                matches!(insn.op, Op::Add | Op::Sub)
                    && insn
                        .inputs
                        .get(1)
                        .is_some_and(|rhs| rhs.space == Space::Constant)
            })
            .filter_map(|insn| insn.output.as_ref().map(key))
            .collect();
        let dead_go_abi_addrs = if self.convention == CallingConvention::GoAbiX64 {
            crate::call_graph::go_dead_abi_read_addrs(function)
        } else {
            BTreeSet::new()
        };
        for block in function
            .blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
        {
            let in_morestack = morestack_blocks.get(block.id).copied().unwrap_or(false);
            let mut seen_call = block_dom_call.get(block.id).copied().unwrap_or(false);
            for insn in &block.insns {
                let is_dead_go_spill =
                    is_go_abi && insn.op != Op::Call && dead_go_abi_addrs.contains(&insn.address);
                let inputs: Vec<_> = insn
                    .inputs
                    .iter()
                    .map(|value| state.get(value, &mut self.constraints))
                    .collect();
                let output = insn
                    .output
                    .as_ref()
                    .and_then(|value| state.get(value, &mut self.constraints));
                if insn.op != Op::Return
                    && !(in_morestack && insn.op != Op::Call)
                    && !is_dead_go_spill
                {
                    for (inp_idx, (value, variable)) in insn.inputs.iter().zip(&inputs).enumerate()
                    {
                        if value.space == Space::Register
                            && value.version == 0
                            && let Some(id) = *variable
                        {
                            if let Some(index) = self
                                .registers
                                .iter()
                                .position(|&reg| value.name.as_deref() == Some(reg))
                            {
                                let bits = value.size.saturating_mul(8);
                                state.input_widths[index] = state.input_widths[index].max(bits);
                                if !seen_call {
                                    pre_call_any[index] = true;
                                }
                                let is_phi_bridge_copy = check_post_call
                                    && insn.op == Op::Copy
                                    && insn.note.is_none()
                                    && insn.output.as_ref().is_some_and(|out| {
                                        copy_phi_uses.get(&key(out)).is_some_and(
                                            |&(used_phi, used_non_phi)| used_phi && !used_non_phi,
                                        )
                                    });
                                let is_partial_overwrite_base = check_post_call
                                    && index >= 1
                                    && insn.op == Op::InsertBits
                                    && inp_idx == 0
                                    && insn.inputs.get(2).is_some_and(|off| {
                                        off.space == Space::Constant && off.offset == 0
                                    });
                                if insn.op != Op::Phi
                                    && !is_phi_bridge_copy
                                    && !is_partial_overwrite_base
                                {
                                    state.non_phi_widths[index] =
                                        state.non_phi_widths[index].max(bits);
                                }
                            }
                            if !matches!(insn.op, Op::Call | Op::CallInd) {
                                self.constraints
                                    .constrain(id, TypeFact::Bits(value.size.saturating_mul(8)));
                            }
                            if let Some(&(_, parameter)) = self.boundaries[&address]
                                .params
                                .iter()
                                .find(|(location, _)| value.name.as_deref() == location.register())
                            {
                                self.constraints.equate(id, parameter);
                            }
                        }
                    }
                }
                let first = inputs.first().copied().flatten();
                let width = insn.output.as_ref().map_or(0, |value| value.size);
                let bits = width.saturating_mul(8);
                let constrain = |constraints: &mut TypeConstraints,
                                 var: Option<TypeVariable>,
                                 fact: TypeFact| {
                    if let Some(var) = var {
                        constraints.constrain(var, fact);
                    }
                };
                if !matches!(insn.op, Op::Call | Op::CallInd) {
                    constrain(&mut self.constraints, output, TypeFact::Bits(bits));
                }
                let float_operands = matches!(
                    insn.op,
                    Op::FCmp
                        | Op::FAdd
                        | Op::FSub
                        | Op::FMul
                        | Op::FDiv
                        | Op::FloatToInt
                        | Op::Arm64Flags(FlagOperation::FloatCompare)
                        | Op::X86Flags(zeus_ir::x86::FlagOperation::FloatCompare)
                ) || crate::native_abi::scalar_vfp_width(insn).is_some();
                let tricore_float = function.architecture == Architecture::TriCore
                    && crate::automotive_abi::tricore_float_operands(insn);
                if float_operands || tricore_float {
                    // TriCore floating-point user operations also take the integer PSW.
                    for (value, variable) in insn
                        .inputs
                        .iter()
                        .zip(&inputs)
                        .skip(usize::from(tricore_float))
                    {
                        let fbits = value.size.saturating_mul(8);
                        constrain(
                            &mut self.constraints,
                            *variable,
                            TypeFact::Concrete(TypeKind::Float { bits: fbits }),
                        );
                        if let Some(id) = *variable {
                            self.constraints.vote_float(id, fbits, 3);
                        }
                    }
                }
                match insn.op {
                    Op::Vector(_) if crate::native_abi::scalar_vfp_width(insn).is_some() => {
                        constrain(
                            &mut self.constraints,
                            output,
                            TypeFact::Concrete(TypeKind::Float { bits }),
                        );
                        if let Some(out) = output {
                            self.constraints.vote_float(out, bits, 3);
                        }
                    }
                    Op::Copy | Op::Phi | Op::Select => {
                        let start = usize::from(insn.op == Op::Select);
                        if insn.note.as_deref() == Some("addr_of") {
                            constrain(&mut self.constraints, output, pointer(TypeKind::Void));
                        } else if let Some(out) = output {
                            for (value, id) in insn.inputs.iter().zip(&inputs).skip(start) {
                                if value.size == width
                                    && let Some(id) = *id
                                {
                                    self.constraints.equate(out, id);
                                }
                            }
                        }
                    }
                    Op::Eq
                    | Op::Ne
                    | Op::ULt
                    | Op::ULe
                    | Op::SLt
                    | Op::SLe
                    | Op::FCmp
                    | Op::Arm64Condition(_)
                    | Op::X86Condition(_)
                    | Op::UAddCarry => {
                        constrain(
                            &mut self.constraints,
                            output,
                            TypeFact::Concrete(TypeKind::Bool),
                        );
                    }
                    Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat => {
                        constrain(
                            &mut self.constraints,
                            output,
                            TypeFact::Concrete(TypeKind::Float { bits }),
                        );
                        if let Some(out) = output {
                            self.constraints.vote_float(out, bits, 3);
                        }
                    }
                    Op::SExt
                    | Op::ZExt
                    | Op::Trunc
                    | Op::SDiv
                    | Op::SRem
                    | Op::UDiv
                    | Op::URem
                    | Op::FloatToInt => {
                        let signed = matches!(insn.op, Op::SExt | Op::SDiv | Op::SRem)
                            || (insn.op == Op::FloatToInt
                                && insn.note.as_deref() != Some("unsigned"));
                        constrain(
                            &mut self.constraints,
                            output,
                            TypeFact::Concrete(TypeKind::Int { bits, signed }),
                        );
                    }
                    Op::Add | Op::Sub => {
                        if let (Some(input), Some(output), [base, delta]) =
                            (first, output, insn.inputs.as_slice())
                            && base.size == width
                            && delta.space == Space::Constant
                        {
                            let delta = if insn.op == Op::Sub {
                                delta.offset.wrapping_neg()
                            } else {
                                delta.offset
                            };
                            self.relations.push(Relation {
                                input,
                                output,
                                kind: RelationKind::Offset { delta, bits },
                            });
                            self.relations.push(Relation {
                                input: output,
                                output: input,
                                kind: RelationKind::PointerBase,
                            });
                        }
                    }
                    Op::Load | Op::Store => {
                        if let Some(input) = first
                            && u64::from(insn.inputs[0].size) == self.pointer_bytes
                        {
                            self.constraints.constrain(input, pointer(TypeKind::Void));
                            let memory_value = if insn.op == Op::Load {
                                output.map(|out| (out, width))
                            } else {
                                insn.inputs
                                    .get(1)
                                    .zip(inputs.get(1))
                                    .and_then(|(value, id)| id.map(|id| (id, value.size)))
                            };
                            if let Some((output, bytes)) = memory_value {
                                self.relations.push(Relation {
                                    input,
                                    output,
                                    kind: RelationKind::Dereference { bytes },
                                });
                            }
                        }
                    }
                    Op::Atomic(aop) if aop != zeus_ir::AtomicOp::Fence => {
                        if let Some(input) = first
                            && u64::from(insn.inputs[0].size) == self.pointer_bytes
                        {
                            self.constraints.constrain(input, pointer(TypeKind::Void));
                        }
                    }
                    Op::Call => {
                        if let Some(target) = insn
                            .inputs
                            .first()
                            .filter(|value| value.space == Space::Constant)
                        {
                            let target_addr = target.offset;
                            let is_void_ret = self
                                .callee_effects
                                .get(&target_addr)
                                .is_some_and(|e| e.is_void_return);
                            let call_ret = if is_void_ret { None } else { output };
                            if target_addr != address
                                && let Some(summary) =
                                    self.callee_summaries.get(&target_addr).cloned()
                            {
                                let arg_vars: Vec<Option<TypeVariable>> =
                                    inputs.iter().skip(1).copied().collect();
                                self.constraints
                                    .instantiate_call_site(&summary, &arg_vars, call_ret);
                                if let Some(boundary) = self.boundaries.get(&target_addr) {
                                    for (&input, &(_, parameter)) in
                                        inputs.iter().skip(1).zip(&boundary.params)
                                    {
                                        if let Some(input) = input {
                                            self.observations.forward(input, parameter);
                                        }
                                    }
                                }
                            } else if let Some(boundary) = self.boundaries.get(&target_addr) {
                                for (&input, &(_, parameter)) in
                                    inputs.iter().skip(1).zip(&boundary.params)
                                {
                                    if let Some(input) = input {
                                        self.constraints.equate(input, parameter);
                                        self.observations.forward(input, parameter);
                                    }
                                }
                                if let (Some(out), Some(result)) = (call_ret, boundary.result) {
                                    self.constraints.equate(out, result);
                                }
                            }
                        }
                    }
                    Op::CallInd => {
                        if u64::from(insn.inputs[0].size) == self.pointer_bytes {
                            constrain(&mut self.constraints, first, pointer(TypeKind::Void));
                        }
                    }
                    Op::Return => {
                        if insn
                            .note
                            .as_deref()
                            .and_then(|note| note.strip_prefix(crate::thumb_abi::FLOAT_RESULT))
                            == Some(":32")
                        {
                            for &value in &inputs {
                                constrain(
                                    &mut self.constraints,
                                    value,
                                    TypeFact::Concrete(TypeKind::Float { bits: 32 }),
                                );
                            }
                        }
                        if let Some(value) = insn.inputs.first() {
                            state.return_width =
                                state.return_width.max(value.size.saturating_mul(8));
                            if value
                                .name
                                .as_deref()
                                .is_some_and(|name| Some(name) == self.fp_result)
                                && matches!(value.size, 4 | 8)
                            {
                                constrain(
                                    &mut self.constraints,
                                    first,
                                    TypeFact::Concrete(TypeKind::Float {
                                        bits: value.size * 8,
                                    }),
                                );
                            }
                        }
                        if let (Some(input), Some(result)) =
                            (first, self.boundaries[&address].result)
                        {
                            self.constraints.equate(input, result);
                        }
                    }
                    _ => {}
                }
                match insn.op {
                    Op::SLt | Op::SLe => {
                        let is_zero_or_neg1 = |v: &VarNode| {
                            v.space == Space::Constant
                                && (v.offset == 0
                                    || (v.size > 0
                                        && v.size <= 8
                                        && v.offset == (u64::MAX >> (64 - u32::from(v.size) * 8))))
                        };
                        let vs_zero_or_neg1 = insn.inputs.first().is_some_and(is_zero_or_neg1)
                            || insn.inputs.get(1).is_some_and(is_zero_or_neg1);
                        let weight = if vs_zero_or_neg1 { 6 } else { 2 };
                        for (inp, id) in insn.inputs.iter().zip(&inputs).take(2) {
                            if let Some(id) = id
                                && !(vs_zero_or_neg1 && is_zero_or_neg1(inp))
                            {
                                self.constraints.vote_signedness(*id, true, weight);
                            }
                        }
                    }
                    Op::ULt | Op::ULe => {
                        for (inp, id) in insn.inputs.iter().zip(&inputs).take(2) {
                            if let Some(id) = id
                                && !const_offset_def.contains(&key(inp))
                            {
                                self.constraints.vote_signedness(*id, false, 2);
                            }
                        }
                    }
                    Op::SDiv | Op::SRem => {
                        for id in inputs.iter().take(2).flatten().chain(output.iter()) {
                            self.constraints.vote_signedness(*id, true, 3);
                        }
                    }
                    Op::UDiv | Op::URem => {
                        for id in inputs.iter().take(2).flatten().chain(output.iter()) {
                            self.constraints.vote_signedness(*id, false, 3);
                        }
                    }
                    Op::AShr => {
                        if let Some(id) = first {
                            self.constraints.vote_signedness(id, true, 2);
                        }
                        if let Some(out) = output {
                            self.constraints.vote_signedness(out, true, 2);
                        }
                    }
                    Op::LShr => {
                        if let Some(id) = first {
                            self.constraints.vote_signedness(id, false, 2);
                        }
                        if let Some(out) = output {
                            self.constraints.vote_signedness(out, false, 2);
                        }
                    }
                    Op::SExt => {
                        if let Some(id) = first {
                            self.constraints.vote_signedness(id, true, 3);
                        }
                        if let Some(out) = output {
                            self.constraints.vote_signedness(out, true, 3);
                        }
                    }
                    Op::ZExt => {
                        let is_narrow = insn.inputs.first().is_some_and(|v| v.size <= 2);
                        if is_narrow {
                            if let Some(id) = first {
                                self.constraints.vote_signedness(id, false, 2);
                            }
                            if let Some(out) = output {
                                self.constraints.vote_signedness(out, false, 2);
                            }
                        } else if let (Some(id), Some(out)) = (first, output) {
                            self.trunc_zext_links.push((id, out));
                        }
                    }
                    Op::Trunc => {
                        if let (Some(id), Some(out)) = (first, output) {
                            self.trunc_zext_links.push((id, out));
                        }
                    }
                    _ => {}
                }
                seen_call |= matches!(insn.op, Op::Call | Op::CallInd);
            }
        }
        if check_post_call {
            for (index, &had_pre_any) in pre_call_any.iter().enumerate().take(self.registers.len())
            {
                let pre_opt_live = index < 16 && (self.root_local_abi_reads & (1u16 << index)) != 0;
                if state.non_phi_widths[index] == 0
                    && state.input_widths[index] != 0
                    && !had_pre_any
                    && !pre_opt_live
                {
                    state.input_widths[index] = 0;
                }
            }
        }
        for &(location, boundary) in &self.boundaries[&address].params {
            let Some(register) = location.register() else {
                continue;
            };
            let key = key(&VarNode::reg(register, self.pointer_bytes as u16));
            if let Some(&input) = state.storage.get(&key) {
                self.observations.forward(boundary, input);
            }
        }
        let analysis_ref = self.analysis;
        for &obj_va in self.library.data_object_types.keys() {
            self.observations.record_global_barrier(obj_va);
        }
        self.observations.record_with_roots_opts(
            address,
            function,
            &dom,
            &state.storage,
            &mut self.constraints,
            |va| {
                analysis_ref.is_some_and(|a| {
                    a.layout.section(va).is_some_and(|sec| {
                        !sec.executable
                            && !sec.name.contains("debug")
                            && !matches!(
                                sec.name.as_str(),
                                ".eh_frame" | ".eh_frame_hdr" | ".pdata" | ".xdata" | ".comment"
                            )
                    })
                })
            },
            |target| {
                analysis_ref
                    .and_then(|a| a.display_name(target))
                    .map(str::to_owned)
            },
            record_local_roots,
        );
        state
    }

    fn materialize_callee_summaries(&mut self, root_addr: u64) {
        let targets: Vec<u64> = self
            .boundaries
            .keys()
            .copied()
            .filter(|&target| target != root_addr)
            .collect();
        for target in targets {
            let boundary = &self.boundaries[&target];
            let call_count = self.call_site_counts.get(&target).copied().unwrap_or(0);
            let mut has_poly_param = false;
            let mut params = Vec::with_capacity(boundary.params.len());
            for &(_, pv) in &boundary.params {
                let fact = self.constraints.fact(pv).clone();
                if matches!(fact, TypeFact::Concrete(TypeKind::Pointer(ref p)) if **p == TypeKind::Void)
                {
                    has_poly_param = true;
                }
                let ev: TypeEvidence = self.constraints.evidence(pv).clone();
                params.push((fact, ev));
            }
            let result = boundary.result.map(|rv| {
                (
                    self.constraints.fact(rv).clone(),
                    self.constraints.evidence(rv).clone(),
                )
            });
            if call_count >= 2 || has_poly_param {
                let mut correlated_params = Vec::new();
                for i in 0..boundary.params.len() {
                    let ri = self.constraints.representative(boundary.params[i].1);
                    for j in (i + 1)..boundary.params.len() {
                        if self.constraints.representative(boundary.params[j].1) == ri {
                            correlated_params.push((i, j));
                        }
                    }
                }
                let param_to_result = boundary.result.and_then(|rv| {
                    let rr = self.constraints.representative(rv);
                    boundary
                        .params
                        .iter()
                        .position(|&(_, pv)| self.constraints.representative(pv) == rr)
                });
                self.callee_summaries.insert(
                    target,
                    CalleeTypeSummary {
                        params,
                        result,
                        param_to_result,
                        correlated_params,
                    },
                );
            }
        }
    }

    fn propagate(&mut self) {
        let mut dependents: BTreeMap<TypeVariable, Vec<usize>> = BTreeMap::new();
        for (index, relation) in self.relations.iter().enumerate() {
            let input = self.constraints.representative(relation.input);
            dependents.entry(input).or_default().push(index);
        }
        let mut queue: VecDeque<_> = (0..self.relations.len()).collect();
        let mut pending = vec![true; self.relations.len()];
        while let Some(index) = queue.pop_front() {
            pending[index] = false;
            let relation = &self.relations[index];
            let input = self.constraints.fact(relation.input).clone();
            let fact = match (input, relation.kind) {
                (TypeFact::Concrete(TypeKind::Pointer(_)), RelationKind::PointerBase) => {
                    pointer(TypeKind::Void)
                }
                (
                    TypeFact::Conflict,
                    RelationKind::Offset { .. } | RelationKind::Dereference { .. },
                ) => TypeFact::Conflict,
                (
                    TypeFact::Concrete(TypeKind::Int { bits, signed }),
                    RelationKind::Offset { bits: out, .. },
                ) if bits == out => TypeFact::Concrete(TypeKind::Int { bits, signed }),
                (TypeFact::IntAmbiguous { bits }, RelationKind::Offset { bits: out, .. })
                    if bits == out =>
                {
                    TypeFact::IntAmbiguous { bits }
                }
                (
                    TypeFact::Concrete(TypeKind::Pointer(pointee)),
                    RelationKind::Offset { delta, .. },
                ) => {
                    if delta == 0 {
                        pointer(*pointee)
                    } else {
                        pointer(
                            self.field_at(&pointee, delta, None)
                                .unwrap_or(TypeKind::Void),
                        )
                    }
                }
                (
                    TypeFact::Concrete(TypeKind::Pointer(pointee)),
                    RelationKind::Dereference { bytes },
                ) => {
                    let ty = self
                        .field_at(&pointee, 0, Some(u64::from(bytes)))
                        .or_else(|| {
                            let layout =
                                compute_layout(&pointee, self.library, self.pointer_bytes).ok()?;
                            (layout.size == u64::from(bytes)
                                && layout.fields.is_empty()
                                && *pointee != TypeKind::Void)
                                .then_some(*pointee)
                        });
                    ty.map_or(TypeFact::Unknown, TypeFact::Concrete)
                }
                _ => TypeFact::Unknown,
            };
            if fact != TypeFact::Unknown && self.constraints.constrain(relation.output, fact) {
                let output = self.constraints.representative(relation.output);
                if let Some(indices) = dependents.get(&output) {
                    for &next in indices {
                        if !std::mem::replace(&mut pending[next], true) {
                            queue.push_back(next);
                        }
                    }
                }
            }
        }
    }

    fn propagate_signedness_votes(&mut self) {
        if self.trunc_zext_links.is_empty() {
            return;
        }
        for _ in 0..4 {
            let mut updates: Vec<(TypeVariable, bool)> = Vec::new();
            for &(src, dst) in &self.trunc_zext_links {
                let src_votes = self.constraints.evidence(src).signedness_votes;
                let dst_votes = self.constraints.evidence(dst).signedness_votes;
                if src_votes.signed == 0
                    && src_votes.unsigned == 0
                    && let Some(signed) = dst_votes.dominant()
                {
                    updates.push((src, signed));
                } else if dst_votes.signed == 0
                    && dst_votes.unsigned == 0
                    && let Some(signed) = src_votes.dominant()
                {
                    updates.push((dst, signed));
                }
            }
            if updates.is_empty() {
                break;
            }
            for (var, signed) in updates {
                let ev = self.constraints.evidence(var).signedness_votes;
                if ev.signed == 0 && ev.unsigned == 0 {
                    self.constraints.vote_signedness(var, signed, 1);
                }
            }
        }
    }

    fn field_at(&self, parent: &TypeKind, offset: u64, size: Option<u64>) -> Option<TypeKind> {
        let resolved = self.library.resolve_alias(parent)?;
        match resolved {
            TypeKind::Struct { fields, .. } => {
                let layout = compute_layout(resolved, self.library, self.pointer_bytes).ok()?;
                let mut exact = fields.iter().zip(&layout.fields).filter(|(_, field)| {
                    field.offset == offset && size.is_none_or(|size| size == field.size)
                });
                if let Some((field, _)) = exact.next()
                    && exact.next().is_none()
                {
                    return Some(field.ty.clone());
                }
                let mut nested = fields
                    .iter()
                    .zip(&layout.fields)
                    .filter_map(|(field, layout)| {
                        let end = layout.offset.saturating_add(layout.size);
                        (offset >= layout.offset
                            && offset < end
                            && size.is_none_or(|s| offset.saturating_add(s) <= end))
                        .then(|| self.field_at(&field.ty, offset - layout.offset, size))?
                    });
                let first = nested.next()?;
                nested.next().is_none().then_some(first)
            }
            TypeKind::Array { elem, len } => {
                let elem_size = compute_layout(elem, self.library, self.pointer_bytes)
                    .ok()?
                    .size;
                let total = elem_size.checked_mul(*len as u64)?;
                if elem_size == 0 || offset >= total {
                    return None;
                }
                let rem = offset % elem_size;
                if rem == 0 && size.is_none_or(|s| s == elem_size) {
                    Some((**elem).clone())
                } else {
                    self.field_at(elem, rem, size)
                }
            }
            TypeKind::Union { fields, .. } => {
                let layout = compute_layout(resolved, self.library, self.pointer_bytes).ok()?;
                let mut candidates =
                    fields
                        .iter()
                        .zip(&layout.fields)
                        .filter_map(|(field, layout)| {
                            if offset == 0 && size.is_none_or(|s| s == layout.size) {
                                Some(field.ty.clone())
                            } else if offset < layout.size
                                && size.is_none_or(|s| offset.saturating_add(s) <= layout.size)
                            {
                                self.field_at(&field.ty, offset, size)
                            } else {
                                None
                            }
                        });
                let first = candidates.next()?;
                candidates.next().is_none().then_some(first)
            }
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_ir::{ZirBlock, ZirInsn};
    use zeus_types::Field;

    #[test]
    fn field_at_descends_nested_structs_arrays_and_unique_unions() {
        let inner = TypeKind::Struct {
            fields: vec![
                Field {
                    name: "x".into(),
                    ty: TypeKind::Int {
                        bits: 32,
                        signed: true,
                    },
                    offset: Some(0),
                    bit_width: None,
                    align: None,
                },
                Field {
                    name: "y".into(),
                    ty: TypeKind::Int {
                        bits: 32,
                        signed: true,
                    },
                    offset: Some(4),
                    bit_width: None,
                    align: None,
                },
            ],
            packed: false,
            pack: None,
            align: None,
        };
        let mut library = TypeLibrary::default();
        library.definitions.insert("Point".into(), inner.clone());
        let solver = Solver {
            analysis: None,
            convention: CallingConvention::Unknown,
            library: &library,
            registers: &[],
            pointer_bytes: 8,
            fp_result: None,
            constraints: TypeConstraints::default(),
            relations: Vec::new(),
            boundaries: BTreeMap::new(),
            callee_summaries: BTreeMap::new(),
            callee_effects: BTreeMap::new(),
            call_site_counts: BTreeMap::new(),
            observations: Observations::default(),
            trunc_zext_links: Vec::new(),
            root_local_abi_reads: 0,
        };

        let outer = TypeKind::Struct {
            fields: vec![
                Field {
                    name: "tag".into(),
                    ty: TypeKind::Int {
                        bits: 8,
                        signed: false,
                    },
                    offset: Some(0),
                    bit_width: None,
                    align: None,
                },
                Field {
                    name: "pts".into(),
                    ty: TypeKind::Array {
                        elem: Box::new(TypeKind::Named("Point".into())),
                        len: 2,
                    },
                    offset: Some(4),
                    bit_width: None,
                    align: None,
                },
            ],
            packed: false,
            pack: None,
            align: None,
        };
        assert_eq!(
            solver.field_at(&outer, 16, Some(4)),
            Some(TypeKind::Int {
                bits: 32,
                signed: true
            })
        );
        assert_eq!(solver.field_at(&outer, 20, Some(4)), None);

        let union_ty = TypeKind::Union {
            fields: vec![
                Field {
                    name: "small".into(),
                    ty: TypeKind::Int {
                        bits: 16,
                        signed: false,
                    },
                    offset: Some(0),
                    bit_width: None,
                    align: None,
                },
                Field {
                    name: "pt".into(),
                    ty: TypeKind::Named("Point".into()),
                    offset: Some(0),
                    bit_width: None,
                    align: None,
                },
            ],
        };
        assert_eq!(
            solver.field_at(&union_ty, 0, Some(2)),
            Some(TypeKind::Int {
                bits: 16,
                signed: false
            })
        );
        assert_eq!(
            solver.field_at(&union_ty, 4, Some(4)),
            Some(TypeKind::Int {
                bits: 32,
                signed: true
            })
        );
    }

    #[test]
    fn infers_const_typed_element_pointers_soft_signedness_unions_and_array_of_structs() {
        use zeus_ir::{ZirBlock, ZirInsn};

        let tv = |id: u64, size: u16| {
            let mut v = VarNode::temp(id, size);
            v.version = 1;
            v
        };
        let mut insns = vec![
            // arg0 (r0): uniform read-only u16 pointer via r0[0] and r0[1] (offset 0, 2)
            ZirInsn {
                address: 0x100,
                op: Op::Load,
                output: Some(tv(1, 2)),
                inputs: vec![VarNode::reg("r0", 4)],
                note: None,
            },
            ZirInsn {
                address: 0x104,
                op: Op::Add,
                output: Some(tv(2, 4)),
                inputs: vec![VarNode::reg("r0", 4), VarNode::constant(2, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x108,
                op: Op::Load,
                output: Some(tv(3, 2)),
                inputs: vec![tv(2, 4)],
                note: None,
            },
            // arg1 (r1): struct with overlapping union at +0 (u16 and u32) + non-overlapping u8 at +4
            ZirInsn {
                address: 0x10c,
                op: Op::Load,
                output: Some(tv(4, 2)),
                inputs: vec![VarNode::reg("r1", 4)],
                note: None,
            },
            ZirInsn {
                address: 0x110,
                op: Op::Store,
                output: None,
                inputs: vec![VarNode::reg("r1", 4), VarNode::constant(0x12345678, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x114,
                op: Op::Add,
                output: Some(tv(5, 4)),
                inputs: vec![VarNode::reg("r1", 4), VarNode::constant(4, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x118,
                op: Op::Load,
                output: Some(tv(6, 1)),
                inputs: vec![tv(5, 4)],
                note: None,
            },
            // arg2 (r2): soft signedness both SLt and ULt on same register -> keeps Bits(32) without Conflict!
            ZirInsn {
                address: 0x11c,
                op: Op::SLt,
                output: Some(tv(7, 1)),
                inputs: vec![VarNode::reg("r2", 4), VarNode::constant(10, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x120,
                op: Op::ULt,
                output: Some(tv(8, 1)),
                inputs: vec![VarNode::reg("r2", 4), VarNode::constant(20, 4)],
                note: None,
            },
            // arg3 (r3): array of structs: *(uint32_t *)(r3 + i*8), *(uint16_t *)((r3 + i*8) + 4)
            ZirInsn {
                address: 0x124,
                op: Op::Shl,
                output: Some(tv(9, 4)),
                inputs: vec![tv(1, 2), VarNode::constant(3, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x128,
                op: Op::Add,
                output: Some(tv(10, 4)),
                inputs: vec![VarNode::reg("r3", 4), tv(9, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x12c,
                op: Op::Load,
                output: Some(tv(11, 4)),
                inputs: vec![tv(10, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x130,
                op: Op::Add,
                output: Some(tv(12, 4)),
                inputs: vec![tv(10, 4), VarNode::constant(4, 4)],
                note: None,
            },
            ZirInsn {
                address: 0x134,
                op: Op::Load,
                output: Some(tv(13, 2)),
                inputs: vec![tv(12, 4)],
                note: None,
            },
        ];
        insns.push(ZirInsn {
            address: 0x138,
            op: Op::Return,
            output: None,
            inputs: vec![VarNode::constant(0, 4)],
            note: None,
        });
        let func = ZirFunction {
            name: "test_types".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x100,
                insns,
                predecessors: Vec::new(),
                successors: Vec::new(),
            }],
        };
        let library = TypeLibrary::default();
        let types = infer(
            0x100,
            &func,
            CallingConvention::Aapcs32,
            None,
            &CallGraph::default(),
            &library,
        );
        assert!(
            types.const_params.contains("arg0"),
            "{:?}",
            types.const_params
        );
        assert!(
            !types.const_params.contains("arg1"),
            "{:?}",
            types.const_params
        );
        assert_eq!(
            types.parameters[0].ty,
            pointer(TypeKind::Int {
                bits: 16,
                signed: false
            })
        );
        // Mixed signedness on arg2 does not erase width into Conflict
        assert_eq!(types.parameters[2].ty, TypeFact::Bits(32));
        let arg1_layout = types
            .aggregates
            .iter()
            .find(|a| a.parameter == "arg1")
            .expect("arg1 struct/union layout");
        assert_eq!(arg1_layout.union_groups.len(), 1);
        assert_eq!(arg1_layout.union_groups[0].offset, 0);
        assert_eq!(arg1_layout.union_groups[0].size, 4);
        assert_eq!(arg1_layout.union_groups[0].members.len(), 2);
        let arg3_layout = types
            .aggregates
            .iter()
            .find(|a| a.parameter == "arg3")
            .expect("arg3 array-of-struct layout");
        assert_eq!(arg3_layout.array_struct.as_ref().map(|s| s.stride), Some(8));
    }

    #[test]
    fn entry_stack_arguments_keeps_read_before_write_slot() {
        let func = ZirFunction {
            name: "win64_stack".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![
                ZirBlock {
                    id: 0,
                    start_address: 0x1000,
                    predecessors: Vec::new(),
                    successors: vec![1],
                    insns: vec![ZirInsn {
                        address: 0x1000,
                        op: Op::Load,
                        output: Some(VarNode::temp(1, 8).with_version(1)),
                        inputs: vec![VarNode::stack(0x38, 8)],
                        note: None,
                    }],
                },
                ZirBlock {
                    id: 1,
                    start_address: 0x1010,
                    predecessors: vec![0],
                    successors: Vec::new(),
                    insns: vec![
                        // Overwritten in non-dominating/later block -> still an input stack arg!
                        ZirInsn {
                            address: 0x1010,
                            op: Op::Store,
                            output: None,
                            inputs: vec![VarNode::stack(0x38, 8), VarNode::constant(0, 8)],
                            note: None,
                        },
                        // Written BEFORE read -> scratch spill, NOT an incoming stack arg!
                        ZirInsn {
                            address: 0x1014,
                            op: Op::Store,
                            output: None,
                            inputs: vec![VarNode::stack(0x40, 8), VarNode::constant(1, 8)],
                            note: None,
                        },
                        ZirInsn {
                            address: 0x1018,
                            op: Op::Load,
                            output: Some(VarNode::temp(2, 8).with_version(1)),
                            inputs: vec![VarNode::stack(0x40, 8)],
                            note: None,
                        },
                    ],
                },
            ],
        };
        let args = entry_stack_arguments(&func, CallingConvention::Win64);
        assert_eq!(args.get(&0x38), Some(&8));
        assert!(!args.contains_key(&0x40));
    }

    #[test]
    fn sysv_insertbits_partial_overwrite_after_gap_does_not_fabricate_param() {
        let rdi_in = VarNode::reg("rdi", 8).with_version(0);
        let rdx_in = VarNode::reg("rdx", 8).with_version(0);
        let rdx_low = VarNode::temp(1, 8).with_version(1);
        let func = ZirFunction {
            name: "partial_dl_overwrite".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: Vec::new(),
                successors: Vec::new(),
                insns: vec![
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Load,
                        output: Some(VarNode::temp(2, 8).with_version(1)),
                        inputs: vec![rdi_in],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::InsertBits,
                        output: Some(rdx_low.clone()),
                        inputs: vec![rdx_in, VarNode::constant(1, 1), VarNode::constant(0, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Return,
                        output: None,
                        inputs: vec![rdx_low],
                        note: None,
                    },
                ],
            }],
        };
        let calls = crate::call_graph::CallGraph::default();
        let lib = TypeLibrary::default();
        let tys = infer(
            0x1000,
            &func,
            CallingConvention::SysVAmd64,
            None,
            &calls,
            &lib,
        );
        assert_eq!(tys.parameters.len(), 1);
        assert_eq!(tys.parameters[0].register.as_deref(), Some("rdi"));
    }
}
