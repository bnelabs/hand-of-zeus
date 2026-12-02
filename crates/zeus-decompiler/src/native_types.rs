//! Type facts over optimized value SSA and the recovered call graph.

use crate::aggregates::{AggregateLayout, Observations};
use crate::call_graph::CallGraph;
use crate::hir::HirParameter;
use std::collections::{BTreeMap, VecDeque};
use zeus_core::arch::Architecture;
use zeus_ir::arm64::FlagOperation;
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction};
use zeus_types::{
    AbiLocation, CallingConvention, FunctionSignature, ScalarAbi, TypeConstraints, TypeFact,
    TypeKind, TypeLibrary, TypeVariable, compute_layout, floating_registers, param_registers,
};

type Storage = (Space, u64, u32);

pub(crate) struct FunctionTypes {
    facts: BTreeMap<Storage, TypeFact>,
    pointer_bytes: u64,
    pub parameters: Vec<HirParameter>,
    pub return_type: TypeFact,
    pub aggregates: Vec<AggregateLayout>,
}

impl FunctionTypes {
    pub fn empty(pointer_bytes: u64) -> Self {
        Self {
            facts: BTreeMap::new(),
            pointer_bytes,
            parameters: Vec::new(),
            return_type: TypeFact::Unknown,
            aggregates: Vec::new(),
        }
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

fn compatible_parameters(signature: &FunctionSignature, library: &TypeLibrary) -> bool {
    signature
        .params
        .iter()
        .all(|(_, ty)| integer_register_type(ty, library))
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
            } else if compatible_parameters(signature, library) {
                signature
                    .params
                    .iter()
                    .zip(registers)
                    .map(|((_, ty), &reg)| {
                        (
                            AbiLocation::Register(reg),
                            constraints.variable(TypeFact::Concrete(ty.clone())),
                        )
                    })
                    .collect()
            } else {
                Vec::new()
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

struct Solver<'a> {
    library: &'a TypeLibrary,
    registers: &'a [&'a str],
    pointer_bytes: u64,
    fp_result: Option<&'static str>,
    constraints: TypeConstraints,
    relations: Vec<Relation>,
    boundaries: BTreeMap<u64, Boundary>,
    observations: Observations,
}

pub(crate) fn infer(
    address: u64,
    function: &ZirFunction,
    convention: CallingConvention,
    signature: Option<&FunctionSignature>,
    calls: &CallGraph<'_>,
    library: &TypeLibrary,
) -> FunctionTypes {
    let registers = param_registers(convention);
    let floating = floating_registers(convention);
    let pointer_bytes = u64::from(function.architecture.bits() / 8).max(4);
    let mut solver = Solver {
        library,
        registers,
        pointer_bytes,
        fp_result: floating.first().copied(),
        constraints: TypeConstraints::default(),
        relations: Vec::new(),
        boundaries: BTreeMap::new(),
        observations: Observations::default(),
    };
    let root = Boundary::new(
        &mut solver.constraints,
        library,
        registers,
        signature,
        calls.layouts.get(&address),
        true,
    );
    solver.boundaries.insert(address, root);
    for (&target, prototype) in &calls.signatures {
        solver.boundaries.entry(target).or_insert_with(|| {
            Boundary::new(
                &mut solver.constraints,
                library,
                registers,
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
        solver.boundaries.entry(target).or_insert_with(|| {
            Boundary::new(
                &mut solver.constraints,
                library,
                &registers[..calls.arities[&target].min(registers.len())],
                None,
                calls.layouts.get(&target),
                returns,
            )
        });
    }
    let values = solver.record(address, function);
    for (&target, body) in &calls.bodies {
        solver.record(target, body);
    }
    solver.propagate();

    let root = &solver.boundaries[&address];
    let (parameters, return_type) = if let Some(signature) = signature {
        let parameters = signature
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
        (
            parameters,
            TypeFact::Concrete(*signature.return_type.clone()),
        )
    } else {
        let arity = values
            .input_widths
            .iter()
            .rposition(|&width| width != 0)
            .map_or(0, |index| index + 1);
        let mut parameters: Vec<_> = registers
            .iter()
            .take(arity)
            .enumerate()
            .map(|(index, reg)| {
                let ty = display_fact(
                    solver.constraints.fact(root.params[index].1),
                    values.input_widths[index],
                );
                HirParameter {
                    name: format!("arg{index}"),
                    register: Some((*reg).into()),
                    stack_offset: None,
                    ty,
                }
            })
            .collect();
        if !floating.is_empty() {
            parameters.extend(floating.iter().enumerate().filter_map(|(slot, name)| {
                let entry = VarNode::reg(*name, 8);
                let id = *values.storage.get(&key(&entry))?;
                let ty = solver.constraints.fact(id).clone();
                let TypeFact::Concrete(TypeKind::Float { bits: 32 | 64 }) = ty else {
                    return None;
                };
                let name = if function.architecture == Architecture::Arm64 {
                    let scalar = if ty == TypeFact::Concrete(TypeKind::Float { bits: 64 }) {
                        'd'
                    } else {
                        's'
                    };
                    format!("{scalar}{slot}")
                } else {
                    (*name).to_owned()
                };
                Some(HirParameter {
                    name,
                    register: Some(floating[slot].to_owned()),
                    stack_offset: None,
                    ty,
                })
            }));
        }
        parameters.extend(entry_stack_arguments(function, convention).into_iter().map(
            |(offset, bytes)| HirParameter {
                name: format!("arg_stack_{offset:x}"),
                register: None,
                stack_offset: Some(offset),
                ty: TypeFact::Bits(bytes * 8),
            },
        ));
        let return_type = root.result.map_or(TypeFact::Unknown, |variable| {
            display_fact(solver.constraints.fact(variable), values.return_width)
        });
        (parameters, return_type)
    };
    let mut aggregates = solver.observations.layouts(
        &mut solver.constraints,
        parameters.iter().filter_map(|param| {
            let register = param.register.as_ref()?;
            let (_, id) = root
                .params
                .iter()
                .find(|(location, _)| location.register() == Some(register.as_str()))?;
            Some((param.name.clone(), register.clone(), *id))
        }),
    );
    for layout in &mut aggregates {
        if let Some(param) = parameters
            .iter()
            .find(|param| param.name == layout.parameter)
            && let TypeFact::Concrete(ty) = &param.ty
        {
            layout.bind_fields(ty, library, pointer_bytes);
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
    }
}

pub(crate) fn entry_stack_arguments(
    function: &ZirFunction,
    convention: CallingConvention,
) -> BTreeMap<i64, u16> {
    let base = match convention {
        CallingConvention::Win64 => 40,
        CallingConvention::SysVAmd64 | CallingConvention::SwiftX64 => 8,
        _ => return BTreeMap::new(),
    };
    let mut observed = BTreeMap::<i64, u16>::new();
    let mut written = Vec::new();
    let Some(entry) = function.blocks.get(function.entry) else {
        return observed;
    };
    for insn in &entry.insns {
        match (insn.op, insn.inputs.as_slice()) {
            (Op::Store, [ptr, value]) if ptr.space == Space::Stack => {
                let start = ptr.offset as i64;
                written.push(start..start.saturating_add(i64::from(value.size)));
            }
            (Op::Store | Op::Call | Op::CallInd | Op::Unimplemented, _) => break,
            (Op::Load, [ptr]) if ptr.space == Space::Stack => {
                let offset = ptr.offset as i64;
                let bytes = insn.output.as_ref().map_or(0, |value| value.size);
                if (base..base + 512).contains(&offset)
                    && (offset - base) % 8 == 0
                    && matches!(bytes, 1 | 2 | 4 | 8)
                    && !written
                        .iter()
                        .any(|store| store.start < offset + i64::from(bytes) && offset < store.end)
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
    observed
}

fn display_fact(fact: &TypeFact, width: u16) -> TypeFact {
    if *fact == TypeFact::Unknown && width != 0 {
        TypeFact::Bits(width)
    } else {
        fact.clone()
    }
}

impl Solver<'_> {
    fn record(&mut self, address: u64, function: &ZirFunction) -> Values {
        let mut state = Values {
            input_widths: vec![0; self.registers.len()],
            ..Values::default()
        };
        let dom = DomTree::compute(function);
        for insn in function
            .blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
        {
            let inputs: Vec<_> = insn
                .inputs
                .iter()
                .map(|value| state.get(value, &mut self.constraints))
                .collect();
            let output = insn
                .output
                .as_ref()
                .and_then(|value| state.get(value, &mut self.constraints));
            if insn.op != Op::Return {
                for (value, variable) in insn.inputs.iter().zip(&inputs) {
                    if value.space == Space::Register
                        && value.version == 0
                        && let Some(id) = *variable
                    {
                        if let Some(index) = self
                            .registers
                            .iter()
                            .position(|&reg| value.name.as_deref() == Some(reg))
                        {
                            state.input_widths[index] =
                                state.input_widths[index].max(value.size.saturating_mul(8));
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
            let constrain =
                |constraints: &mut TypeConstraints, var: Option<TypeVariable>, fact: TypeFact| {
                    if let Some(var) = var {
                        constraints.constrain(var, fact);
                    }
                };
            if !matches!(insn.op, Op::Call | Op::CallInd) {
                constrain(&mut self.constraints, output, TypeFact::Bits(bits));
            }
            if matches!(
                insn.op,
                Op::FCmp
                    | Op::FAdd
                    | Op::FSub
                    | Op::FMul
                    | Op::FDiv
                    | Op::FloatToInt
                    | Op::Arm64Flags(FlagOperation::FloatCompare)
                    | Op::X86Flags(zeus_ir::x86::FlagOperation::FloatCompare)
            ) || crate::native_abi::scalar_vfp_width(insn).is_some()
            {
                for (value, variable) in insn.inputs.iter().zip(&inputs) {
                    constrain(
                        &mut self.constraints,
                        *variable,
                        TypeFact::Concrete(TypeKind::Float {
                            bits: value.size.saturating_mul(8),
                        }),
                    );
                }
            }
            match insn.op {
                Op::Vector(_) if crate::native_abi::scalar_vfp_width(insn).is_some() => {
                    constrain(
                        &mut self.constraints,
                        output,
                        TypeFact::Concrete(TypeKind::Float { bits }),
                    );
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
                        || (insn.op == Op::FloatToInt && insn.note.as_deref() != Some("unsigned"));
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
                Op::Call => {
                    if let Some(target) = insn
                        .inputs
                        .first()
                        .filter(|value| value.space == Space::Constant)
                        && let Some(boundary) = self.boundaries.get(&target.offset)
                    {
                        for (&input, &(_, parameter)) in inputs.iter().skip(1).zip(&boundary.params)
                        {
                            if let Some(input) = input {
                                self.constraints.equate(input, parameter);
                                self.observations.forward(input, parameter);
                            }
                        }
                        if let (Some(out), Some(result)) = (output, boundary.result) {
                            self.constraints.equate(out, result);
                        }
                    }
                }
                Op::CallInd => {
                    if u64::from(insn.inputs[0].size) == self.pointer_bytes {
                        constrain(&mut self.constraints, first, pointer(TypeKind::Void));
                    }
                }
                Op::Return => {
                    if let Some(value) = insn.inputs.first() {
                        state.return_width = state.return_width.max(value.size.saturating_mul(8));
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
                    if let (Some(input), Some(result)) = (first, self.boundaries[&address].result) {
                        self.constraints.equate(input, result);
                    }
                }
                _ => {}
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
        self.observations.record(address, function, &dom, |node| {
            state.storage.get(&key(node)).copied()
        });
        state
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
                },
                Field {
                    name: "y".into(),
                    ty: TypeKind::Int {
                        bits: 32,
                        signed: true,
                    },
                    offset: Some(4),
                    bit_width: None,
                },
            ],
            packed: false,
        };
        let mut library = TypeLibrary::default();
        library.definitions.insert("Point".into(), inner.clone());
        let solver = Solver {
            library: &library,
            registers: &[],
            pointer_bytes: 8,
            fp_result: None,
            constraints: TypeConstraints::default(),
            relations: Vec::new(),
            boundaries: BTreeMap::new(),
            observations: Observations::default(),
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
                },
                Field {
                    name: "pts".into(),
                    ty: TypeKind::Array {
                        elem: Box::new(TypeKind::Named("Point".into())),
                        len: 2,
                    },
                    offset: Some(4),
                    bit_width: None,
                },
            ],
            packed: false,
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
                },
                Field {
                    name: "pt".into(),
                    ty: TypeKind::Named("Point".into()),
                    offset: Some(0),
                    bit_width: None,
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
}
