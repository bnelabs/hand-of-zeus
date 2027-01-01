#![forbid(unsafe_code)]
//! Observed memory layouts, anchored to SSA values and call boundaries.

use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction, ZirInsn};
use zeus_types::{TypeConstraints, TypeFact, TypeKind, TypeLibrary, TypeVariable, compute_layout};

const MAX_FACTS: usize = 8192;
const MAX_PATHS: usize = 192;
const MAX_OFFSET: u64 = 1 << 20;
type Key = (Space, u64, u32);

fn key(value: &VarNode) -> Key {
    (value.space, value.offset, value.version)
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnionMember {
    pub offset: u64,
    pub bytes: u16,
    pub field_name: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct UnionGroup {
    pub offset: u64,
    pub size: u64,
    pub members: Vec<UnionMember>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct ArrayStructLayout {
    pub stride: u64,
    pub element_fields: Vec<(u64, u16)>,
}

#[derive(Clone, Debug)]
pub(crate) struct PointerElementHint {
    pub parameter: String,
    pub register: String,
    pub bytes: u16,
    pub element_type: TypeFact,
    pub has_write: bool,
    pub is_array: bool,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum AggregateRootKind {
    #[default]
    Parameter,
    StackLocal {
        base_offset: i64,
    },
    HeapLocal {
        ssa_space: u8,
        ssa_offset: u64,
        ssa_version: u32,
        from_load: bool,
    },
    Global {
        address: u64,
    },
}

#[derive(Clone, Debug, Serialize)]
pub struct AggregateLayout {
    pub parameter: String,
    pub register: String,
    #[serde(default)]
    pub root_kind: AggregateRootKind,
    pub minimum_observed_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_hint: Option<String>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub has_write: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub uniform_element: Option<(u16, TypeFact)>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub union_groups: Vec<UnionGroup>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub array_struct: Option<ArrayStructLayout>,
    pub fields: Vec<AggregateField>,
}

#[derive(Clone, Debug, Serialize)]
pub struct AggregateField {
    pub offset: u64,
    pub bytes: u16,
    /// A scaled index changes the address by this many bytes per element.
    pub stride: Option<u64>,
    pub ty: TypeFact,
    pub overlaps: bool,
    /// A loaded field value reaches an indirect call target.
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub callable: bool,
    /// Loaded pointer value flows back into the same base pointer variable (e.g. linked list `next`).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub self_referential: bool,
    pub accesses: Vec<Access>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_array_length: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub fixed_array_len: Option<usize>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub nested_fields: Vec<AggregateField>,
}

impl AggregateLayout {
    pub(crate) fn bind_fields(&mut self, ty: &TypeKind, library: &TypeLibrary, pointer_bytes: u64) {
        let TypeKind::Pointer(pointee) = ty else {
            return;
        };
        for field in &mut self.fields {
            let Some((name, bound)) = resolve_member(
                pointee,
                field.offset,
                field.bytes,
                field.stride,
                library,
                pointer_bytes,
            ) else {
                continue;
            };
            field.field_name = Some(name);
            field.declared_array_length = bound;
        }
    }
}

pub(crate) fn resolve_member(
    ty: &TypeKind,
    offset: u64,
    bytes: u16,
    stride: Option<u64>,
    library: &TypeLibrary,
    pointer_bytes: u64,
) -> Option<(String, Option<usize>)> {
    let path = member_at(ty, offset, bytes, stride, library, pointer_bytes, 12)?;
    (!path.0.is_empty()).then_some(path)
}

/// Resolve an element-relative struct member when indexing an array of `ty` with element stride `stride`.
pub(crate) fn resolve_indexed_struct_member(
    ty: &TypeKind,
    offset: u64,
    bytes: u16,
    stride: u64,
    library: &TypeLibrary,
    pointer_bytes: u64,
) -> Option<String> {
    if stride == 0 {
        return None;
    }
    let resolved = library.resolve_alias(ty)?;
    if let TypeKind::Array { elem, .. } = resolved {
        return resolve_indexed_struct_member(elem, offset, bytes, stride, library, pointer_bytes);
    }
    if !matches!(resolved, TypeKind::Struct { .. } | TypeKind::Union { .. }) {
        return None;
    }
    let layout = compute_layout(resolved, library, pointer_bytes).ok()?;
    if layout.size != stride {
        return None;
    }
    resolve_member(
        resolved,
        offset % stride,
        bytes,
        None,
        library,
        pointer_bytes,
    )
    .map(|(name, _)| name)
}

fn member_at(
    ty: &TypeKind,
    offset: u64,
    bytes: u16,
    stride: Option<u64>,
    library: &TypeLibrary,
    pointer_bytes: u64,
    depth: u8,
) -> Option<(String, Option<usize>)> {
    let depth = depth.checked_sub(1)?;
    let ty = library.resolve_alias(ty)?;
    match ty {
        TypeKind::Struct { fields, .. } | TypeKind::Union { fields } => {
            let layout = compute_layout(ty, library, pointer_bytes).ok()?;
            let mut choices = fields
                .iter()
                .zip(&layout.fields)
                .filter_map(|(field, shape)| {
                    let relative = offset.checked_sub(shape.offset)?;
                    if relative >= shape.size {
                        return None;
                    }
                    let (child, len) = member_at(
                        &field.ty,
                        relative,
                        bytes,
                        stride,
                        library,
                        pointer_bytes,
                        depth,
                    )?;
                    let name = if child.is_empty() {
                        field.name.clone()
                    } else {
                        format!("{}.{}", field.name, child)
                    };
                    Some((name, len))
                });
            let path = choices.next()?;
            choices.next().is_none().then_some(path)
        }
        TypeKind::Array { elem, len } => {
            let width = compute_layout(elem, library, pointer_bytes).ok()?.size;
            (offset == 0 && stride == Some(width) && u64::from(bytes) == width)
                .then_some((String::new(), Some(*len)))
        }
        TypeKind::Int { .. }
        | TypeKind::Float { .. }
        | TypeKind::Enum { .. }
        | TypeKind::Bool
        | TypeKind::Pointer(_) => {
            let width = compute_layout(ty, library, pointer_bytes).ok()?.size;
            (offset == 0 && stride.is_none() && u64::from(bytes) == width)
                .then_some((String::new(), None))
        }
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
pub struct Access {
    pub function: u64,
    pub address: u64,
    pub write: bool,
}

#[derive(Clone, Copy)]
struct Offset {
    target: TypeVariable,
    delta: i64,
    stride: Option<u64>,
}

struct Memory {
    base: TypeVariable,
    bytes: u16,
    value: Option<TypeVariable>,
    access: Access,
}

struct UnscaledAdd {
    left: TypeVariable,
    right: TypeVariable,
    target: TypeVariable,
    left_index_like: bool,
    right_index_like: bool,
}

type HeapRootEntry = (String, (u8, u64, u32), TypeVariable, bool, bool);
type GlobalRawAccess = (u64, u16, bool, u64, u64, Option<TypeVariable>);
type GlobalPtrDef = (u64, TypeVariable, i64, Option<u64>);

#[derive(Default)]
pub(crate) struct Observations {
    offsets: Vec<(TypeVariable, Offset)>,
    unscaled_adds: Vec<UnscaledAdd>,
    memory: Vec<Memory>,
    callable: BTreeSet<TypeVariable>,
    phi_links: Vec<(TypeVariable, TypeVariable)>,
    stack_roots: BTreeMap<i64, TypeVariable>,
    heap_roots: Vec<HeapRootEntry>,
    global_roots: BTreeMap<u64, TypeVariable>,
    global_raw_accesses: Vec<GlobalRawAccess>,
    global_access_counts: BTreeMap<(u64, u16, bool), u8>,
    global_ptr_defs: Vec<GlobalPtrDef>,
    global_barriers: BTreeSet<u64>,
    pointer_bytes: u16,
}

impl Observations {
    pub fn record_global_barrier(&mut self, addr: u64) {
        self.global_barriers.insert(addr);
    }
}

fn space_to_u8(space: Space) -> u8 {
    match space {
        Space::Register => 0,
        Space::Ram => 1,
        Space::Stack => 2,
        Space::Constant => 3,
        Space::Temp => 4,
    }
}

fn is_allocator_name(raw: &str) -> bool {
    let norm = raw
        .trim()
        .trim_end_matches("@plt")
        .trim_end_matches("$stub")
        .trim_start_matches("__imp_");
    let stripped = norm.strip_prefix('_').unwrap_or(norm);
    matches!(
        stripped,
        "malloc"
            | "calloc"
            | "realloc"
            | "reallocarray"
            | "aligned_alloc"
            | "memalign"
            | "posix_memalign"
            | "strdup"
            | "strndup"
            | "xmalloc"
            | "xcalloc"
            | "xrealloc"
            | "HeapAlloc"
            | "LocalAlloc"
            | "GlobalAlloc"
            | "VirtualAlloc"
            | "CoTaskMemAlloc"
            | "CRYPTO_malloc"
            | "CRYPTO_zalloc"
            | "sqlite3_malloc"
            | "sqlite3_malloc64"
            | "_Znwm"
            | "_Znam"
            | "Znwm"
            | "Znam"
    ) || norm.starts_with("_Znwm")
        || norm.starts_with("_Znam")
        || norm.contains("operator new")
}

impl Observations {
    pub fn forward(&mut self, input: TypeVariable, output: TypeVariable) {
        self.connect(
            input,
            Offset {
                target: output,
                delta: 0,
                stride: None,
            },
        );
    }

    fn connect(&mut self, input: TypeVariable, offset: Offset) {
        if input != offset.target && self.offsets.len() < MAX_FACTS {
            self.offsets.push((input, offset));
        }
    }

    #[cfg(test)]
    #[allow(clippy::too_many_arguments)]
    pub fn record_with_roots(
        &mut self,
        function_address: u64,
        function: &ZirFunction,
        dom: &DomTree,
        storage: &BTreeMap<Key, TypeVariable>,
        constraints: &mut TypeConstraints,
        is_global_addr: impl Fn(u64) -> bool,
        callee_name: impl Fn(u64) -> Option<String>,
    ) {
        self.record_with_roots_opts(
            function_address,
            function,
            dom,
            storage,
            constraints,
            is_global_addr,
            callee_name,
            true,
        );
    }

    #[allow(clippy::too_many_arguments)]
    pub fn record_with_roots_opts(
        &mut self,
        function_address: u64,
        function: &ZirFunction,
        dom: &DomTree,
        storage: &BTreeMap<Key, TypeVariable>,
        constraints: &mut TypeConstraints,
        is_global_addr: impl Fn(u64) -> bool,
        callee_name: impl Fn(u64) -> Option<String>,
        record_local_roots: bool,
    ) {
        let lookup = |node: &VarNode| storage.get(&key(node)).copied();
        self.record_inner(
            function_address,
            function,
            dom,
            &lookup,
            Some(constraints),
            &is_global_addr,
            &callee_name,
            record_local_roots,
        );
    }

    #[allow(clippy::too_many_arguments)]
    fn record_inner(
        &mut self,
        function_address: u64,
        function: &ZirFunction,
        dom: &DomTree,
        variable: &dyn Fn(&VarNode) -> Option<TypeVariable>,
        mut root_constraints: Option<&mut TypeConstraints>,
        is_global_addr: &dyn Fn(u64) -> bool,
        callee_name: &dyn Fn(u64) -> Option<String>,
        record_local_roots: bool,
    ) {
        let instructions = || {
            function
                .blocks
                .iter()
                .filter(|block| dom.idom[block.id].is_some())
                .flat_map(|block| &block.insns)
        };
        let all_defs: BTreeMap<_, _> = instructions()
            .filter_map(|insn| Some((key(insn.output.as_ref()?), insn)))
            .collect();
        let definitions = &all_defs;
        let index_like = |node: &VarNode| -> bool {
            all_defs.get(&key(node)).is_some_and(|def| {
                matches!(
                    def.op,
                    Op::ZExt | Op::SExt | Op::Trunc | Op::And | Op::LShr | Op::AShr
                ) || (def.op == Op::Phi
                    && def.inputs.iter().any(|inp| inp.space == Space::Constant))
            })
        };
        let pointer_bytes = u16::from(function.architecture.bits() / 8);
        self.pointer_bytes = pointer_bytes;

        // Pre-pass when full root discovery is enabled: identify address-taken stack bases
        // and allocator call returns (HeapLocal).
        let mut stack_base_set = BTreeSet::<i64>::new();
        let mut stack_slot_vars = BTreeMap::<i64, TypeVariable>::new();

        if record_local_roots && root_constraints.is_some() {
            for insn in instructions() {
                if insn.op == Op::Copy
                    && insn.inputs.len() == 1
                    && insn.inputs[0].space == Space::Stack
                    && (insn.inputs[0].offset as i64) < 0
                {
                    stack_base_set.insert(insn.inputs[0].offset as i64);
                } else if matches!(insn.op, Op::Add | Op::Sub)
                    && insn.inputs.len() >= 2
                    && insn.inputs[0].space == Space::Stack
                    && (insn.inputs[0].offset as i64) < 0
                    && let Some(c) = constant_offset(insn.op, &insn.inputs[1])
                    && (insn.inputs[0].offset as i64).saturating_add(c) < 0
                {
                    stack_base_set.insert((insn.inputs[0].offset as i64).saturating_add(c));
                }
            }
        }

        for insn in instructions() {
            if let Some(constraints) = root_constraints.as_deref_mut() {
                if record_local_roots {
                    if insn.op == Op::Call
                        && let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                        && let Some(tv) = variable(out)
                    {
                        let is_alloc = insn
                            .inputs
                            .first()
                            .filter(|t| t.space == Space::Constant)
                            .and_then(|t| callee_name(t.offset))
                            .is_some_and(|n| is_allocator_name(&n));
                        let name = format!("heap_{:x}", insn.address);
                        let key_tuple = (space_to_u8(out.space), out.offset, out.version);
                        if !self.heap_roots.iter().any(|(_, _, v, _, _)| *v == tv) {
                            self.heap_roots.push((name, key_tuple, tv, is_alloc, false));
                        }
                    } else if insn.op == Op::Load
                        && let Some(ptr) = insn.inputs.first()
                        && !(ptr.space == Space::Stack && (ptr.offset as i64) < 0)
                        && let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                        && let Some(tv) = variable(out)
                    {
                        let name = format!("heap_{:x}", insn.address);
                        let key_tuple = (space_to_u8(out.space), out.offset, out.version);
                        if !self.heap_roots.iter().any(|(_, _, v, _, _)| *v == tv) {
                            self.heap_roots.push((name, key_tuple, tv, false, true));
                        }
                    } else if insn.op == Op::Add
                        && let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                        && let Some(tv) = variable(out)
                        && let Some((base, 0, Some(stride))) = offset(insn, definitions)
                        && stride >= 8
                        && base.space != Space::Stack
                    {
                        let name = format!("elem_{:x}", insn.address);
                        let key_tuple = (space_to_u8(out.space), out.offset, out.version);
                        if !self.heap_roots.iter().any(|(_, _, v, _, _)| *v == tv) {
                            self.heap_roots.push((name, key_tuple, tv, false, true));
                        }
                    } else if insn.op == Op::Phi
                        && insn.note.is_none()
                        && let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                        && let Some(tv) = variable(out)
                    {
                        let has_scaled_or_induction = insn.inputs.iter().any(|inp| {
                            trace_pointer_induction_step(inp, out, definitions, 4)
                                .is_some_and(|step| step >= 8)
                                || definitions.get(&key(inp)).is_some_and(|d| {
                                    d.op == Op::Add
                                        && offset(d, definitions).is_some_and(|(b, delta, st)| {
                                            delta == 0
                                                && b.space != Space::Stack
                                                && st.is_some_and(|s| s >= 8)
                                        })
                                })
                        });
                        if has_scaled_or_induction {
                            let name = format!("phi_elem_{:x}", insn.address);
                            let key_tuple = (space_to_u8(out.space), out.offset, out.version);
                            if !self.heap_roots.iter().any(|(_, _, v, _, _)| *v == tv) {
                                self.heap_roots.push((name, key_tuple, tv, false, true));
                            }
                        }
                    }
                    if insn.op == Op::Copy
                        && insn.inputs.len() == 1
                        && insn.inputs[0].space == Space::Stack
                        && (insn.inputs[0].offset as i64) < 0
                        && let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                        && let Some(dst_tv) = variable(out)
                    {
                        let soff = insn.inputs[0].offset as i64;
                        let root_tv = *self
                            .stack_roots
                            .entry(soff)
                            .or_insert_with(|| constraints.variable(TypeFact::Unknown));
                        self.forward(root_tv, dst_tv);
                    } else if matches!(insn.op, Op::Add | Op::Sub)
                        && insn.inputs.len() >= 2
                        && insn.inputs[0].space == Space::Stack
                        && (insn.inputs[0].offset as i64) < 0
                        && let Some(c) = constant_offset(insn.op, &insn.inputs[1])
                        && let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                        && let Some(dst_tv) = variable(out)
                    {
                        let base_off = insn.inputs[0].offset as i64;
                        let target_off = base_off.saturating_add(c);
                        if let Some(&root_off) = stack_base_set
                            .range(..=target_off)
                            .next_back()
                            .filter(|&&b| (target_off - b) >= 0 && (target_off - b) < 512)
                        {
                            let root_tv = *self
                                .stack_roots
                                .entry(root_off)
                                .or_insert_with(|| constraints.variable(TypeFact::Unknown));
                            self.connect(
                                root_tv,
                                Offset {
                                    target: dst_tv,
                                    delta: target_off - root_off,
                                    stride: None,
                                },
                            );
                        }
                    }
                    if matches!(insn.op, Op::Load | Op::Store | Op::Atomic(_))
                        && let Some(ptr) = insn.inputs.first()
                        && ptr.space == Space::Stack
                        && (ptr.offset as i64) < 0
                    {
                        let slot_off = ptr.offset as i64;
                        if let Some(&root_off) = stack_base_set
                            .range(..=slot_off)
                            .next_back()
                            .filter(|&&b| (slot_off - b) >= 0 && (slot_off - b) < 512)
                        {
                            let root_tv = *self
                                .stack_roots
                                .entry(root_off)
                                .or_insert_with(|| constraints.variable(TypeFact::Unknown));
                            let slot_tv = if slot_off == root_off {
                                root_tv
                            } else {
                                *stack_slot_vars.entry(slot_off).or_insert_with(|| {
                                    let v = constraints.variable(TypeFact::Unknown);
                                    self.connect(
                                        root_tv,
                                        Offset {
                                            target: v,
                                            delta: slot_off - root_off,
                                            stride: None,
                                        },
                                    );
                                    v
                                })
                            };
                            let value = match insn.op {
                                Op::Load => insn.output.as_ref(),
                                Op::Store => insn.inputs.get(1),
                                Op::Atomic(aop) if aop != zeus_ir::AtomicOp::Fence => match aop {
                                    zeus_ir::AtomicOp::LoadAcquire
                                    | zeus_ir::AtomicOp::LoadExclusive => insn.output.as_ref(),
                                    _ => insn.inputs.get(1),
                                },
                                _ => None,
                            };
                            if let Some(value) = value
                                && self.memory.len() < MAX_FACTS
                            {
                                self.memory.push(Memory {
                                    base: slot_tv,
                                    bytes: value.size,
                                    value: variable(value),
                                    access: Access {
                                        function: function_address,
                                        address: insn.address,
                                        write: insn.op == Op::Store,
                                    },
                                });
                            }
                        }
                    }
                }
                if matches!(insn.op, Op::Load | Op::Store | Op::Atomic(_))
                    && let Some(ptr) = insn.inputs.first()
                    && ptr.space == Space::Constant
                    && ptr.offset >= 0x1000
                    && is_global_addr(ptr.offset)
                    && !self.global_barriers.contains(&ptr.offset)
                {
                    let value = match insn.op {
                        Op::Load => insn.output.as_ref(),
                        Op::Store => insn.inputs.get(1),
                        _ => None,
                    };
                    if let Some(value) = value {
                        let k = (ptr.offset, value.size, insn.op == Op::Store);
                        let count = self.global_access_counts.entry(k).or_insert(0);
                        if *count < 4 {
                            *count += 1;
                            self.global_raw_accesses.push((
                                ptr.offset,
                                value.size,
                                insn.op == Op::Store,
                                function_address,
                                insn.address,
                                variable(value),
                            ));
                        }
                    }
                }
                if let Some(out) = insn.output.as_ref().filter(|o| o.size == pointer_bytes)
                    && let Some(dst_tv) = variable(out)
                {
                    if insn.op == Op::Copy
                        && insn.inputs.len() == 1
                        && insn.inputs[0].space == Space::Constant
                        && insn.inputs[0].offset >= 0x1000
                        && is_global_addr(insn.inputs[0].offset)
                    {
                        self.global_ptr_defs
                            .push((insn.inputs[0].offset, dst_tv, 0, None));
                    } else if matches!(insn.op, Op::Add | Op::Sub)
                        && insn.inputs.len() >= 2
                        && let Some((base, delta, stride)) = offset(insn, definitions)
                        && base.space == Space::Constant
                        && base.offset >= 0x1000
                        && is_global_addr(base.offset)
                    {
                        self.global_ptr_defs
                            .push((base.offset, dst_tv, delta, stride));
                    }
                }
            }
            if insn.op == Op::CallInd
                && self.callable.len() < MAX_FACTS
                && let Some(target) = insn
                    .inputs
                    .first()
                    .filter(|target| target.size == pointer_bytes)
                && let Some(id) = variable(target)
            {
                self.callable.insert(id);
            }
            if self.memory.len() < MAX_FACTS
                && let [ptr, ..] = insn.inputs.as_slice()
                && ptr.size == pointer_bytes
                && let Some(base) = variable(ptr)
            {
                let value = match insn.op {
                    Op::Load => insn.output.as_ref(),
                    Op::Store => insn.inputs.get(1),
                    Op::Atomic(aop) if aop != zeus_ir::AtomicOp::Fence => match aop {
                        zeus_ir::AtomicOp::LoadAcquire | zeus_ir::AtomicOp::LoadExclusive => {
                            insn.output.as_ref()
                        }
                        _ => insn.inputs.get(1),
                    },
                    _ => None,
                };
                if let Some(value) = value {
                    self.memory.push(Memory {
                        base,
                        bytes: value.size,
                        value: variable(value),
                        access: Access {
                            function: function_address,
                            address: insn.address,
                            write: insn.op == Op::Store
                                || matches!(
                                    insn.op,
                                    Op::Atomic(aop)
                                        if !matches!(
                                            aop,
                                            zeus_ir::AtomicOp::Fence
                                                | zeus_ir::AtomicOp::LoadAcquire
                                                | zeus_ir::AtomicOp::LoadExclusive
                                        )
                                ),
                        },
                    });
                }
            }
            if let Some(out) = insn.output.as_ref().filter(|out| out.size == pointer_bytes)
                && let Some(target) = variable(out)
            {
                match insn.op {
                    Op::Add | Op::Sub => {
                        if let Some((base, delta, stride)) = offset(insn, definitions)
                            && base.size == pointer_bytes
                            && let Some(base) = variable(base)
                        {
                            self.connect(
                                base,
                                Offset {
                                    target,
                                    delta,
                                    stride,
                                },
                            );
                        } else if insn.op == Op::Add
                            && self.unscaled_adds.len() < MAX_FACTS
                            && let [left, right] = insn.inputs.as_slice()
                            && left.size == pointer_bytes
                            && right.size == pointer_bytes
                            && let (Some(lvar), Some(rvar)) = (variable(left), variable(right))
                        {
                            self.unscaled_adds.push(UnscaledAdd {
                                left: lvar,
                                right: rvar,
                                target,
                                left_index_like: index_like(left),
                                right_index_like: index_like(right),
                            });
                        }
                    }
                    Op::Phi if insn.note.is_none() => {
                        let mut skip_back_indices = Vec::new();
                        for (idx, input) in insn.inputs.iter().enumerate() {
                            if input.size == pointer_bytes
                                && let Some(step) =
                                    trace_pointer_induction_step(input, out, definitions, 4)
                            {
                                skip_back_indices.push((idx, step));
                            }
                        }
                        if !skip_back_indices.is_empty() {
                            for (idx, input) in insn.inputs.iter().enumerate() {
                                if let Some((_, step)) =
                                    skip_back_indices.iter().find(|(bi, _)| *bi == idx)
                                {
                                    let _ = step;
                                    continue;
                                }
                                if input.size == pointer_bytes
                                    && let Some(input_var) = variable(input)
                                {
                                    for &(_, step) in &skip_back_indices {
                                        self.connect(
                                            input_var,
                                            Offset {
                                                target,
                                                delta: 0,
                                                stride: Some(step),
                                            },
                                        );
                                    }
                                    if self.phi_links.len() < MAX_FACTS {
                                        self.phi_links.push((input_var, target));
                                    }
                                }
                            }
                        } else {
                            for input in &insn.inputs {
                                if input.size == pointer_bytes
                                    && let Some(input_var) = variable(input)
                                {
                                    self.forward(input_var, target);
                                    if self.phi_links.len() < MAX_FACTS {
                                        self.phi_links.push((input_var, target));
                                    }
                                }
                            }
                        }
                    }
                    Op::Copy | Op::Select if insn.note.is_none() => {
                        for input in insn.inputs.iter().skip(usize::from(insn.op == Op::Select)) {
                            if input.size == pointer_bytes
                                && let Some(input) = variable(input)
                            {
                                self.forward(input, target);
                            }
                        }
                    }
                    _ => {}
                }
            }
        }
        let _ = root_constraints;
    }

    fn materialize_global_clusters(&mut self, constraints: &mut TypeConstraints) {
        if self.global_raw_accesses.is_empty() && self.global_ptr_defs.is_empty() {
            return;
        }
        let mut candidate_addrs: BTreeSet<u64> =
            self.global_raw_accesses.iter().map(|a| a.0).collect();
        let ptr_backed_bases: BTreeSet<u64> =
            self.global_ptr_defs.iter().map(|&(b, _, _, _)| b).collect();
        for &base in &ptr_backed_bases {
            candidate_addrs.insert(base);
        }
        let mut global_clusters: Vec<(u64, u64)> = Vec::new();
        for addr in candidate_addrs {
            let can_merge = if let Some(last) = global_clusters.last() {
                let barrier_between = self.global_barriers.range(last.0..=addr).next().is_some();
                if barrier_between {
                    false
                } else if ptr_backed_bases.contains(&last.0) {
                    addr.saturating_sub(last.0) <= 128
                } else {
                    addr.saturating_sub(last.1) <= 32 && addr.saturating_sub(last.0) <= 64
                }
            } else {
                false
            };
            if can_merge && let Some(last) = global_clusters.last_mut() {
                last.1 = last.1.max(addr);
            } else {
                global_clusters.push((addr, addr));
            }
        }
        // Single-function anti-fusion: two direct pointer-sized globals without a shared computed
        // base pointer are almost always independent globals (e.g. adjacent `.bss` pointers).
        let ptr_bytes = self.pointer_bytes.max(4);
        let mut split_clusters: Vec<(u64, u64)> = Vec::with_capacity(global_clusters.len());
        for (cluster_base, cluster_end) in global_clusters {
            let has_ptr_def = ptr_backed_bases
                .range(cluster_base..=cluster_end)
                .next()
                .is_some();
            if !has_ptr_def && cluster_end > cluster_base {
                let mut fns = BTreeSet::new();
                let mut distinct_addrs = BTreeSet::new();
                let mut all_ptr_sized = true;
                for &(addr, bytes, _, fn_addr, _, _) in &self.global_raw_accesses {
                    if addr >= cluster_base && addr <= cluster_end {
                        fns.insert(fn_addr);
                        distinct_addrs.insert(addr);
                        if bytes != ptr_bytes {
                            all_ptr_sized = false;
                        }
                    }
                }
                if fns.len() == 1 && distinct_addrs.len() == 2 && all_ptr_sized {
                    for a in distinct_addrs {
                        split_clusters.push((a, a));
                    }
                    continue;
                }
            }
            split_clusters.push((cluster_base, cluster_end));
        }
        let raw_accesses = std::mem::take(&mut self.global_raw_accesses);
        let ptr_defs = std::mem::take(&mut self.global_ptr_defs);
        for (cluster_base, cluster_end) in split_clusters {
            let g_var = *self
                .global_roots
                .entry(cluster_base)
                .or_insert_with(|| constraints.variable(TypeFact::Unknown));
            let mut off_vars = BTreeMap::<u64, TypeVariable>::new();
            for &(addr, bytes, write, fn_addr, insn_addr, val_tv) in &raw_accesses {
                if addr >= cluster_base && addr <= cluster_end {
                    let off_var = if addr == cluster_base {
                        g_var
                    } else {
                        *off_vars.entry(addr).or_insert_with(|| {
                            let v = constraints.variable(TypeFact::Unknown);
                            self.connect(
                                g_var,
                                Offset {
                                    target: v,
                                    delta: (addr - cluster_base) as i64,
                                    stride: None,
                                },
                            );
                            v
                        })
                    };
                    if self.memory.len() < MAX_FACTS {
                        self.memory.push(Memory {
                            base: off_var,
                            bytes,
                            value: val_tv,
                            access: Access {
                                function: fn_addr,
                                address: insn_addr,
                                write,
                            },
                        });
                    }
                }
            }
            for &(base, dst_tv, delta, stride) in &ptr_defs {
                if base >= cluster_base
                    && base <= cluster_end
                    && let Some(full_delta) = i64::try_from(base - cluster_base)
                        .ok()
                        .and_then(|d| d.checked_add(delta))
                {
                    self.connect(
                        g_var,
                        Offset {
                            target: dst_tv,
                            delta: full_delta,
                            stride,
                        },
                    );
                }
            }
        }
    }

    pub fn layouts_with_roots(
        mut self,
        constraints: &mut TypeConstraints,
        parameters: impl Iterator<Item = (String, String, TypeVariable)>,
    ) -> Vec<AggregateLayout> {
        self.materialize_global_clusters(constraints);
        let mut roots: Vec<(String, String, AggregateRootKind, TypeVariable)> = Vec::new();
        let mut seen_reps = BTreeSet::new();
        for (parameter, register, tv) in parameters {
            seen_reps.insert(constraints.representative(tv));
            roots.push((parameter, register, AggregateRootKind::Parameter, tv));
        }
        let mut heap_alloc_roots = Vec::new();
        let mut heap_other_roots = Vec::new();
        for (name, (sp, off, ver), tv, is_alloc, from_load) in &self.heap_roots {
            let rep = constraints.representative(*tv);
            if !seen_reps.insert(rep) {
                continue;
            }
            let rk = AggregateRootKind::HeapLocal {
                ssa_space: *sp,
                ssa_offset: *off,
                ssa_version: *ver,
                from_load: *from_load,
            };
            if *is_alloc {
                heap_alloc_roots.push((name.clone(), name.clone(), rk, *tv));
            } else {
                heap_other_roots.push((name.clone(), name.clone(), rk, *tv));
            }
        }
        roots.extend(heap_alloc_roots);
        roots.extend(heap_other_roots);
        for (&soff, &tv) in &self.stack_roots {
            let name = format!("stack_{:x}", soff.unsigned_abs());
            let rep = constraints.representative(tv);
            if seen_reps.insert(rep) {
                roots.push((
                    name.clone(),
                    name,
                    AggregateRootKind::StackLocal { base_offset: soff },
                    tv,
                ));
            }
        }
        for (&addr, &tv) in &self.global_roots {
            let name = format!("g_{addr:X}");
            let rep = constraints.representative(tv);
            if seen_reps.insert(rep) {
                roots.push((
                    name.clone(),
                    name,
                    AggregateRootKind::Global { address: addr },
                    tv,
                ));
            }
        }
        self.collect_layouts_for_roots(constraints, roots.into_iter())
    }

    fn collect_parameter_fields(
        &self,
        constraints: &mut TypeConstraints,
        parameters: impl Iterator<Item = (String, String, TypeVariable)>,
    ) -> Vec<(String, String, Vec<AggregateField>)> {
        let callable: BTreeSet<_> = self
            .callable
            .iter()
            .map(|variable| constraints.representative(*variable))
            .collect();
        let mut offsets = BTreeMap::<_, Vec<_>>::new();
        for (from, offset) in &self.offsets {
            offsets.entry(*from).or_default().push(*offset);
        }
        let byte_targets: BTreeSet<_> = self
            .memory
            .iter()
            .filter(|m| m.bytes == 1)
            .map(|m| m.base)
            .collect();
        let is_concrete_non_ptr = |constraints: &mut TypeConstraints, var: TypeVariable| {
            matches!(
                constraints.fact(var),
                TypeFact::Concrete(TypeKind::Int { .. } | TypeKind::Bool | TypeKind::Float { .. })
            )
        };
        for add in &self.unscaled_adds {
            if !byte_targets.contains(&add.target) {
                continue;
            }
            let right_is_index =
                add.right_index_like || is_concrete_non_ptr(constraints, add.right);
            let left_is_index = add.left_index_like || is_concrete_non_ptr(constraints, add.left);
            if right_is_index && !left_is_index && add.left != add.target {
                offsets.entry(add.left).or_default().push(Offset {
                    target: add.target,
                    delta: 0,
                    stride: Some(1),
                });
            } else if left_is_index && !right_is_index && add.right != add.target {
                offsets.entry(add.right).or_default().push(Offset {
                    target: add.target,
                    delta: 0,
                    stride: Some(1),
                });
            }
        }
        let mut memory = BTreeMap::<_, Vec<_>>::new();
        for access in &self.memory {
            memory.entry(access.base).or_default().push(access);
        }
        let mut phi_adj = BTreeMap::<TypeVariable, Vec<TypeVariable>>::new();
        for &(from, to) in &self.phi_links {
            phi_adj
                .entry(constraints.representative(from))
                .or_default()
                .push(constraints.representative(to));
        }
        parameters
            .filter_map(|(parameter, register, root)| {
                let mut pending = VecDeque::from([(root, 0i64, None)]);
                let mut visited = BTreeSet::new();
                let mut visited_bases = BTreeSet::new();
                let mut fields =
                    BTreeMap::<_, (TypeFact, BTreeSet<Access>, bool, Vec<TypeVariable>)>::new();
                while let Some((base, delta, stride)) = pending.pop_front() {
                    if visited.len() >= MAX_PATHS {
                        break;
                    }
                    if delta.unsigned_abs() > MAX_OFFSET || !visited.insert((base, delta, stride)) {
                        continue;
                    }
                    visited_bases.insert(constraints.representative(base));
                    if let (Ok(offset), Some(reads)) = (u64::try_from(delta), memory.get(&base)) {
                        for memory in reads {
                            let field = fields.entry((offset, memory.bytes, stride)).or_default();
                            if let Some(id) = memory.value {
                                let mut fact = constraints.fact(id).clone();
                                if matches!(fact, TypeFact::Unknown | TypeFact::Bits(_))
                                    && matches!(memory.bytes, 1 | 2 | 4 | 8)
                                {
                                    let ev = constraints.evidence(id);
                                    if ev.float_votes == 0
                                        && ev.ptr_target.is_none()
                                        && let Some(signed) = ev.signedness_votes.dominant()
                                    {
                                        fact = TypeFact::Concrete(TypeKind::Int {
                                            bits: memory.bytes * 8,
                                            signed,
                                        });
                                    }
                                }
                                field.0 = std::mem::take(&mut field.0).join(fact);
                                field.2 |= callable.contains(&constraints.representative(id));
                                field.3.push(id);
                                let hint = match &field.0 {
                                    TypeFact::Concrete(kind) => Some(kind.clone()),
                                    _ => None,
                                };
                                constraints.record_field_access(root, offset, memory.bytes, hint);
                            }
                            field.1.insert(memory.access);
                        }
                    }
                    if let Some(edges) = offsets.get(&base) {
                        for edge in edges {
                            if pending.len() < MAX_PATHS
                                && (stride.is_none() || edge.stride.is_none())
                                && let Some(delta) = delta.checked_add(edge.delta)
                            {
                                pending.push_back((edge.target, delta, stride.or(edge.stride)));
                            }
                        }
                    }
                }
                if fields.is_empty() {
                    return None;
                }
                let reaches_base =
                    |val_var: TypeVariable, constraints: &mut TypeConstraints| -> bool {
                        let start = constraints.representative(val_var);
                        let mut q = VecDeque::from([(start, 0u8)]);
                        let mut seen = BTreeSet::from([start]);
                        while let Some((cur, depth)) = q.pop_front() {
                            if visited_bases.contains(&cur) {
                                return true;
                            }
                            if depth >= 4 {
                                continue;
                            }
                            if let Some(nexts) = phi_adj.get(&cur) {
                                for &nxt in nexts {
                                    if seen.insert(nxt) {
                                        q.push_back((nxt, depth + 1));
                                    }
                                }
                            }
                            if let Some(edges) = offsets.get(&cur) {
                                for edge in edges {
                                    if edge.delta == 0 && edge.stride.is_none() {
                                        let nxt = constraints.representative(edge.target);
                                        if seen.insert(nxt) {
                                            q.push_back((nxt, depth + 1));
                                        }
                                    }
                                }
                            }
                        }
                        false
                    };
                let mut fields: Vec<_> = fields
                    .into_iter()
                    .map(
                        |((offset, bytes, stride), (ty, accesses, callable, value_vars))| {
                            let self_referential = (bytes == 4 || bytes == 8)
                                && !callable
                                && value_vars.iter().any(|&v| reaches_base(v, constraints));
                            AggregateField {
                                offset,
                                bytes,
                                stride,
                                ty: if ty == TypeFact::Unknown {
                                    TypeFact::Bits(bytes * 8)
                                } else {
                                    ty
                                },
                                overlaps: false,
                                callable,
                                self_referential,
                                accesses: accesses.into_iter().collect(),
                                field_name: None,
                                declared_array_length: None,
                                fixed_array_len: None,
                                nested_fields: Vec::new(),
                            }
                        },
                    )
                    .collect();
                let mark_overlaps = |fields: &mut [AggregateField]| {
                    let mut previous: Option<usize> = None;
                    let mut end = 0;
                    for i in 0..fields.len() {
                        fields[i].overlaps = false;
                        if fields[i].stride.is_some() {
                            continue;
                        }
                        let limit = fields[i].offset + u64::from(fields[i].bytes);
                        if let Some(j) = previous
                            && fields[i].offset < end
                        {
                            fields[i].overlaps = true;
                            fields[j].overlaps = true;
                        }
                        if limit > end {
                            previous = Some(i);
                            end = limit;
                        }
                    }
                };
                mark_overlaps(&mut fields);
                if prune_simd_bulk_overlaps(&mut fields) {
                    mark_overlaps(&mut fields);
                }
                // Detect interior fixed-size arrays when a strided access precedes a subsequent field.
                for i in 0..fields.len() {
                    if let Some(stride) = fields[i].stride
                        && stride > 0
                        && stride == u64::from(fields[i].bytes)
                        && !fields[i].overlaps
                    {
                        let start = fields[i].offset;
                        if let Some(next) = fields
                            .iter()
                            .find(|other| other.stride.is_none() && other.offset > start)
                        {
                            let span = next.offset - start;
                            let count = span / stride;
                            if span % stride == 0 && (2..=4096).contains(&count) {
                                fields[i].fixed_array_len = Some(count as usize);
                            }
                        }
                    }
                }
                Some((parameter, register, fields))
            })
            .collect()
    }

    pub fn pointer_elements(
        &self,
        constraints: &mut TypeConstraints,
        parameters: impl Iterator<Item = (String, String, TypeVariable)>,
    ) -> Vec<PointerElementHint> {
        self.collect_parameter_fields(constraints, parameters)
            .into_iter()
            .filter_map(|(parameter, register, fields)| {
                let (bytes, element_type) = compute_uniform_element(&fields)?;
                let has_write = fields
                    .iter()
                    .any(|f| f.accesses.iter().any(|access| access.write));
                let is_array =
                    fields.len() > 1 || fields.iter().any(|f| f.stride == Some(u64::from(bytes)));
                Some(PointerElementHint {
                    parameter,
                    register,
                    bytes,
                    element_type,
                    has_write,
                    is_array,
                })
            })
            .collect()
    }

    fn collect_layouts_for_roots(
        self,
        constraints: &mut TypeConstraints,
        roots: impl Iterator<Item = (String, String, AggregateRootKind, TypeVariable)>,
    ) -> Vec<AggregateLayout> {
        let root_vec: Vec<_> = roots.collect();
        let kind_by_name: BTreeMap<String, AggregateRootKind> = root_vec
            .iter()
            .map(|(p, _, rk, _)| (p.clone(), *rk))
            .collect();
        self.collect_parameter_fields(
            constraints,
            root_vec.into_iter().map(|(p, r, _, tv)| (p, r, tv)),
        )
        .into_iter()
        .filter_map(|(parameter, register, fields)| {
            let root_kind = kind_by_name
                .get(&parameter)
                .copied()
                .unwrap_or(AggregateRootKind::Parameter);
            if fields.len() < 2
                && fields.iter().all(|field| {
                    field.stride.is_none()
                        && !field.callable
                        && !field.self_referential
                        && field.fixed_array_len.is_none()
                        && field.nested_fields.is_empty()
                })
            {
                return None;
            }
            let mut previous: Option<usize> = None;
            let mut end = 0;
            for (i, field) in fields.iter().enumerate() {
                if field.stride.is_some() && field.fixed_array_len.is_none() {
                    continue;
                }
                let span = if let Some(cnt) = field.fixed_array_len {
                    u64::from(field.bytes).saturating_mul(cnt as u64)
                } else {
                    u64::from(field.bytes)
                };
                let limit = field.offset.saturating_add(span);
                if limit > end {
                    previous = Some(i);
                    end = limit;
                }
            }
            let has_write = fields
                .iter()
                .any(|f| f.accesses.iter().any(|access| access.write));
            let uniform_element = compute_uniform_element(&fields);
            let union_groups = compute_union_groups(&fields);
            let array_struct = if matches!(root_kind, AggregateRootKind::StackLocal { .. }) {
                None
            } else {
                compute_array_struct(&fields)
            };
            let mut layout = AggregateLayout {
                parameter,
                register,
                root_kind,
                minimum_observed_size: previous.map(|_| end),
                container_hint: None,
                has_write,
                uniform_element,
                union_groups,
                array_struct,
                fields,
            };
            infer_container_hint(&mut layout);
            Some(layout)
        })
        .collect()
    }
}

pub fn cast_savings_score(layout: &AggregateLayout) -> i32 {
    let raw_cast_cost: i32 = layout
        .fields
        .iter()
        .map(|f| {
            let uses = f.accesses.len().max(1) as i32;
            let per_use =
                1 + i32::from(f.offset > 0) + i32::from(f.stride.is_some()) + i32::from(f.callable);
            uses.saturating_mul(per_use)
        })
        .sum();
    let mut ordered: Vec<(u64, u64)> = layout
        .fields
        .iter()
        .filter(|f| f.stride.is_none() || f.fixed_array_len.is_some())
        .map(|f| {
            let span = if let Some(cnt) = f.fixed_array_len {
                u64::from(f.bytes).saturating_mul(cnt as u64)
            } else {
                u64::from(f.bytes)
            };
            (f.offset, span)
        })
        .collect();
    ordered.sort_unstable();
    let mut cursor = 0u64;
    let mut gap_count = 0i32;
    for (off, span) in ordered {
        if off > cursor {
            gap_count += 1;
        }
        cursor = cursor.max(off.saturating_add(span));
    }
    let struct_overhead = 1 + (gap_count / 3);
    raw_cast_cost - struct_overhead
}

pub fn qualifies_for_struct_synthesis(layout: &AggregateLayout) -> bool {
    if layout.uniform_element.is_some()
        && (matches!(layout.root_kind, AggregateRootKind::Parameter)
            || layout.fields.len() < 2
            || layout
                .fields
                .iter()
                .any(|f| f.stride.is_some() && f.fixed_array_len.is_none()))
    {
        return false;
    }
    if let Some(arr) = &layout.array_struct {
        if arr.element_fields.iter().any(|&(off, bytes)| {
            bytes == 0 || bytes > 4096 || (bytes > 1 && off % u64::from(bytes.min(4)) != 0)
        }) {
            return false;
        }
    } else {
        if layout.fields.iter().any(|f| f.bytes == 0 || f.bytes > 4096) {
            return false;
        }
        let flex_count = layout
            .fields
            .iter()
            .filter(|f| f.stride.is_some() && f.fixed_array_len.is_none())
            .count();
        let has_flex_issue = if flex_count > 1 {
            true
        } else if let Some(flex) = layout
            .fields
            .iter()
            .find(|f| f.stride.is_some() && f.fixed_array_len.is_none())
        {
            let has_before = layout.fields.iter().any(|f| {
                (f.stride.is_none() || f.fixed_array_len.is_some()) && f.offset < flex.offset
            });
            let has_after_or_same = layout.fields.iter().any(|f| {
                (f.stride.is_none() || f.fixed_array_len.is_some()) && f.offset >= flex.offset
            });
            !has_before || has_after_or_same
        } else {
            false
        };
        if has_flex_issue {
            // Skip non-trailing flexible fields (build_synthesized_struct skips them safely)
            // and qualify if the remaining non-flexible fields form a valid struct.
            let non_flex: Vec<&AggregateField> = layout
                .fields
                .iter()
                .filter(|f| f.stride.is_none() || f.fixed_array_len.is_some())
                .collect();
            let non_flex_structural = layout.array_struct.is_some()
                || !layout.union_groups.is_empty()
                || non_flex.iter().any(|f| {
                    f.callable
                        || f.self_referential
                        || f.fixed_array_len.is_some()
                        || !f.nested_fields.is_empty()
                })
                || non_flex.len() >= 2;
            return non_flex_structural && cast_savings_score(layout) > 0;
        }
    }
    let structural = layout.array_struct.is_some()
        || !layout.union_groups.is_empty()
        || layout.fields.iter().any(|f| {
            f.callable
                || f.self_referential
                || f.fixed_array_len.is_some()
                || !f.nested_fields.is_empty()
        })
        || layout.fields.len() >= 2;
    structural && cast_savings_score(layout) > 0
}

fn compute_uniform_element(fields: &[AggregateField]) -> Option<(u16, TypeFact)> {
    let first = fields.first()?;
    let bytes = first.bytes;
    if !matches!(bytes, 1 | 2 | 4 | 8) {
        return None;
    }
    let b = u64::from(bytes);
    if fields.iter().any(|f| {
        f.overlaps
            || f.callable
            || f.self_referential
            || f.bytes != bytes
            || f.stride.is_some_and(|s| s != b)
            || f.offset % b != 0
    }) {
        return None;
    }
    let has_matching_stride = fields.iter().any(|f| f.stride == Some(b))
        && fields
            .iter()
            .filter(|f| f.stride.is_none())
            .all(|f| f.offset < b.saturating_mul(4));
    let contiguous_from_zero = {
        let mut expected = 0u64;
        fields.iter().all(|f| {
            let ok = f.stride.is_none() && f.offset == expected;
            expected = expected.saturating_add(b);
            ok
        })
    };
    let max_offset = fields.iter().map(|f| f.offset).max().unwrap_or(0);
    let dense_small =
        bytes <= 2 && max_offset <= b.saturating_mul(fields.len() as u64).saturating_mul(4);
    if !(dense_small || fields.len() == 1 || has_matching_stride || contiguous_from_zero) {
        return None;
    }
    let mut saw_signed = false;
    let mut saw_unsigned = false;
    let mut saw_float = false;
    let mut saw_ptr = false;
    let mut saw_non_ptr_concrete = false;
    for f in fields {
        match &f.ty {
            TypeFact::Concrete(TypeKind::Int { signed: true, .. }) => {
                saw_signed = true;
                saw_non_ptr_concrete = true;
            }
            TypeFact::Concrete(TypeKind::Int { signed: false, .. }) => {
                saw_unsigned = true;
                saw_non_ptr_concrete = true;
            }
            TypeFact::Concrete(TypeKind::Float { .. }) => {
                saw_float = true;
                saw_non_ptr_concrete = true;
            }
            TypeFact::Concrete(TypeKind::Pointer(_)) => {
                saw_ptr = true;
            }
            TypeFact::IntAmbiguous { .. } => {
                saw_signed = true;
                saw_unsigned = true;
                saw_non_ptr_concrete = true;
            }
            _ => {}
        }
    }
    if (saw_signed && saw_unsigned)
        || (saw_ptr && saw_non_ptr_concrete)
        || (saw_float && (saw_signed || saw_unsigned))
    {
        return None;
    }
    let mut joined = TypeFact::Unknown;
    for f in fields {
        let candidate = match &f.ty {
            TypeFact::Bits(_) if bytes <= 8 => TypeFact::Bits(bytes * 8),
            other => other.clone(),
        };
        joined = joined.join(candidate);
        if joined == TypeFact::Conflict {
            return None;
        }
    }
    if joined == TypeFact::Unknown {
        joined = TypeFact::Bits(bytes * 8);
    }
    Some((bytes, joined))
}

fn prune_simd_bulk_overlaps(fields: &mut Vec<AggregateField>) -> bool {
    let ov_indices: Vec<usize> = fields
        .iter()
        .enumerate()
        .filter(|(_, f)| f.stride.is_none() && f.overlaps)
        .map(|(idx, _)| idx)
        .collect();
    let mut remove = BTreeSet::new();
    let mut i = 0;
    while i < ov_indices.len() {
        let mut end = fields[ov_indices[i]]
            .offset
            .saturating_add(u64::from(fields[ov_indices[i]].bytes));
        let mut j = i + 1;
        while j < ov_indices.len() && fields[ov_indices[j]].offset < end {
            end = end.max(
                fields[ov_indices[j]]
                    .offset
                    .saturating_add(u64::from(fields[ov_indices[j]].bytes)),
            );
            j += 1;
        }
        let group = &ov_indices[i..j];
        let wide: Vec<usize> = group
            .iter()
            .copied()
            .filter(|&idx| matches!(fields[idx].bytes, 16 | 32))
            .collect();
        let narrow: Vec<usize> = group
            .iter()
            .copied()
            .filter(|&idx| fields[idx].bytes < 16)
            .collect();
        let narrow_disjoint = narrow.windows(2).all(|w| {
            fields[w[0]]
                .offset
                .saturating_add(u64::from(fields[w[0]].bytes))
                <= fields[w[1]].offset
        });
        if !wide.is_empty() && !narrow.is_empty() && narrow_disjoint {
            let max_other_end = fields
                .iter()
                .enumerate()
                .filter(|(idx, _)| !wide.contains(idx))
                .map(|(_, f)| {
                    let span = f.fixed_array_len.map_or(u64::from(f.bytes), |cnt| {
                        u64::from(f.bytes).saturating_mul(cnt as u64)
                    });
                    f.offset.saturating_add(span)
                })
                .max()
                .unwrap_or(0);
            for idx in wide {
                if fields[idx]
                    .offset
                    .saturating_add(u64::from(fields[idx].bytes))
                    <= max_other_end
                {
                    remove.insert(idx);
                }
            }
        }
        i = j;
    }
    if remove.is_empty() {
        return false;
    }
    let mut idx = 0usize;
    fields.retain(|_| {
        let keep = !remove.contains(&idx);
        idx += 1;
        keep
    });
    true
}

fn compute_union_groups(fields: &[AggregateField]) -> Vec<UnionGroup> {
    let overlapping: Vec<_> = fields
        .iter()
        .filter(|f| f.stride.is_none() && f.overlaps)
        .collect();
    let mut groups = Vec::new();
    let mut i = 0;
    while i < overlapping.len() {
        let start = overlapping[i].offset;
        let mut end = start.saturating_add(u64::from(overlapping[i].bytes));
        let mut j = i + 1;
        while j < overlapping.len() && overlapping[j].offset < end {
            end = end.max(
                overlapping[j]
                    .offset
                    .saturating_add(u64::from(overlapping[j].bytes)),
            );
            j += 1;
        }
        let members = overlapping[i..j]
            .iter()
            .map(|f| {
                let rel = f.offset.saturating_sub(start);
                let field_name = if rel == 0 {
                    format!("as_u{}", f.bytes * 8)
                } else {
                    format!("at_{rel:x}_u{}", f.bytes * 8)
                };
                UnionMember {
                    offset: rel,
                    bytes: f.bytes,
                    field_name,
                }
            })
            .collect();
        groups.push(UnionGroup {
            offset: start,
            size: end.saturating_sub(start),
            members,
        });
        i = j;
    }
    groups
}

fn compute_array_struct(fields: &[AggregateField]) -> Option<ArrayStructLayout> {
    if let Some(stride) = fields
        .iter()
        .filter_map(|f| f.stride.filter(|&s| s > u64::from(f.bytes)))
        .min()
    {
        let mut element_fields = BTreeSet::new();
        for f in fields {
            if f.overlaps {
                return None;
            }
            if let Some(s) = f.stride {
                if s != stride {
                    return None;
                }
                element_fields.insert((f.offset % stride, f.bytes));
            } else if f.offset < stride {
                element_fields.insert((f.offset, f.bytes));
            } else {
                return None;
            }
        }
        return (element_fields.len() >= 2
            || (element_fields.len() == 1
                && element_fields
                    .iter()
                    .next()
                    .is_some_and(|&(off, _)| off > 0)))
        .then(|| ArrayStructLayout {
            stride,
            element_fields: element_fields.into_iter().collect(),
        });
    }
    // Also detect unrolled / pointer-bumped periodic struct arrays (e.g. +8, +16, +24...)
    if fields.len() >= 6 && fields.iter().all(|f| f.stride.is_none() && !f.overlaps) {
        let first = &fields[0];
        if first.offset == 0 {
            for cand in fields.iter().skip(1) {
                let period = cand.offset;
                if period <= u64::from(first.bytes) || period > 256 {
                    continue;
                }
                let mut elem_set = BTreeSet::new();
                let mut first_bucket = BTreeSet::new();
                let mut buckets = BTreeSet::new();
                for f in fields {
                    let b = f.offset / period;
                    let rel = (f.offset % period, f.bytes);
                    elem_set.insert(rel);
                    buckets.insert(b);
                    if b == 0 {
                        first_bucket.insert(rel);
                    }
                }
                if elem_set.len() >= 2 && buckets.len() >= 3 && first_bucket == elem_set {
                    return Some(ArrayStructLayout {
                        stride: period,
                        element_fields: elem_set.into_iter().collect(),
                    });
                }
            }
        }
    }
    None
}

fn infer_container_hint(layout: &mut AggregateLayout) {
    let ptr_bytes = if layout.fields.iter().any(|f| f.bytes == 8) {
        8u16
    } else {
        return;
    };
    let at = |off: u64| {
        layout
            .fields
            .iter()
            .find(|f| f.offset == off && !f.overlaps)
    };
    // std::vector<T> layout: { T* begin (0), T* end (8), T* cap (16) }
    if let (Some(f0), Some(f8), Some(f16)) = (at(0), at(8), at(16))
        && f0.bytes == ptr_bytes
        && f8.bytes == ptr_bytes
        && f16.bytes == ptr_bytes
        && layout.minimum_observed_size.is_some_and(|sz| sz <= 32)
        && !f0.callable
    {
        layout.container_hint = Some("std::vector".into());
        for (field, name) in [(0u64, "__begin_"), (8u64, "__end_"), (16u64, "__cap_")] {
            if let Some(f) = layout.fields.iter_mut().find(|f| f.offset == field)
                && f.field_name.is_none()
            {
                f.field_name = Some(name.into());
            }
        }
        return;
    }
    // libc++ std::string SSO (24 bytes): flag byte at +23 or +0, size at +8, data ptr at +16 or +0
    let has_byte_23 = layout.fields.iter().any(|f| f.offset == 23 && f.bytes == 1);
    let has_byte_0 = layout.fields.iter().any(|f| f.offset == 0 && f.bytes == 1);
    if (has_byte_23 || has_byte_0)
        && at(8).is_some_and(|f| f.bytes == 8)
        && at(16).is_some_and(|f| f.bytes == 8)
        && layout.minimum_observed_size.is_some_and(|sz| sz <= 24)
    {
        layout.container_hint = Some("std::string (SSO)".into());
        for (field, name) in [
            (8u64, "__size_"),
            (16u64, "__data_"),
            (23u64, "__sso_flag_"),
        ] {
            if let Some(f) = layout.fields.iter_mut().find(|f| f.offset == field)
                && f.field_name.is_none()
            {
                f.field_name = Some(name.into());
            }
        }
    } else if at(0).is_some_and(|f| f.bytes == 8)
        && at(8).is_some_and(|f| f.bytes == 8)
        && layout.fields.iter().any(|f| f.offset == 16 && f.bytes <= 8)
        && layout.minimum_observed_size == Some(32)
    {
        // libstdc++ std::string SSO (32 bytes): { char* _M_p (0), size_t _M_len (8), union { size_t _M_cap, char[16] _M_buf } (16) }
        layout.container_hint = Some("std::string (SSO)".into());
        for (field, name) in [
            (0u64, "_M_p"),
            (8u64, "_M_string_length"),
            (16u64, "_M_local_buf"),
        ] {
            if let Some(f) = layout.fields.iter_mut().find(|f| f.offset == field)
                && f.field_name.is_none()
            {
                f.field_name = Some(name.into());
            }
        }
    }
}

fn peel_ext_node<'a>(
    mut node: &'a VarNode,
    definitions: &BTreeMap<Key, &'a ZirInsn>,
) -> &'a VarNode {
    for _ in 0..4 {
        let Some(def) = definitions.get(&key(node)) else {
            break;
        };
        if matches!(def.op, Op::Copy | Op::SExt | Op::ZExt)
            && let Some(src) = def.inputs.first()
        {
            node = src;
        } else {
            break;
        }
    }
    node
}

fn trace_pointer_induction_step<'a>(
    mut cur: &'a VarNode,
    target_phi: &'a VarNode,
    definitions: &BTreeMap<Key, &'a ZirInsn>,
    depth: u8,
) -> Option<u64> {
    let target_k = key(target_phi);
    let mut total_step = 0u64;
    for _ in 0..depth {
        let def = definitions.get(&key(cur))?;
        match def.op {
            Op::Copy => {
                let next = def.inputs.first()?;
                if key(next) == target_k {
                    return (2..=4096).contains(&total_step).then_some(total_step);
                }
                cur = next;
            }
            Op::Add => {
                let [a, b] = def.inputs.as_slice() else {
                    return None;
                };
                let (other, step) = if b.space == Space::Constant {
                    (a, b.offset)
                } else if a.space == Space::Constant {
                    (b, a.offset)
                } else {
                    return None;
                };
                if step == 0 || step > 4096 {
                    return None;
                }
                total_step = total_step.checked_add(step)?;
                if total_step > 4096 {
                    return None;
                }
                if key(other) == target_k {
                    return (2..=4096).contains(&total_step).then_some(total_step);
                }
                cur = other;
            }
            _ => return None,
        }
    }
    None
}

pub(crate) fn scaled_index_expr<'a>(
    value: &'a VarNode,
    definitions: &BTreeMap<Key, &'a ZirInsn>,
) -> Option<(&'a VarNode, u64)> {
    scaled_index_rec(value, definitions, 6)
}

fn scaled_index_rec<'a>(
    value: &'a VarNode,
    definitions: &BTreeMap<Key, &'a ZirInsn>,
    depth: u8,
) -> Option<(&'a VarNode, u64)> {
    let depth = depth.checked_sub(1)?;
    let def = definitions.get(&key(value))?;
    if let Some((slot, stride)) = scaled_operand(def) {
        let base = peel_ext_node(def.inputs.get(slot)?, definitions);
        return Some((base, stride));
    }
    match def.op {
        Op::Copy | Op::SExt | Op::ZExt => {
            let src = def.inputs.first()?;
            scaled_index_rec(src, definitions, depth)
        }
        Op::Shl => {
            let [lhs, rhs] = def.inputs.as_slice() else {
                return None;
            };
            if rhs.space != Space::Constant || rhs.offset > 12 {
                return None;
            }
            let (base, inner) = scaled_index_rec(lhs, definitions, depth)?;
            let factor = 1u64 << rhs.offset;
            let stride = inner.checked_mul(factor)?;
            (2..=4096).contains(&stride).then_some((base, stride))
        }
        Op::Mul => {
            let [lhs, rhs] = def.inputs.as_slice() else {
                return None;
            };
            let (src, factor) = match (lhs.space, rhs.space) {
                (Space::Constant, _) => (rhs, lhs.offset),
                (_, Space::Constant) => (lhs, rhs.offset),
                _ => return None,
            };
            let (base, inner) = scaled_index_rec(src, definitions, depth)?;
            let stride = inner.checked_mul(factor)?;
            (2..=4096).contains(&stride).then_some((base, stride))
        }
        Op::Add => {
            let [lhs, rhs] = def.inputs.as_slice() else {
                return None;
            };
            let l_scaled = scaled_index_rec(lhs, definitions, depth);
            let r_scaled = scaled_index_rec(rhs, definitions, depth);
            let l_peeled = peel_ext_node(lhs, definitions);
            let r_peeled = peel_ext_node(rhs, definitions);
            if let (Some((lb, ls)), Some((rb, rs))) = (l_scaled, r_scaled)
                && key(lb) == key(rb)
            {
                let stride = ls.checked_add(rs)?;
                return (2..=4096).contains(&stride).then_some((lb, stride));
            }
            if let Some((rb, rs)) = r_scaled
                && key(l_peeled) == key(rb)
            {
                let stride = rs.checked_add(1)?;
                return (2..=4096).contains(&stride).then_some((rb, stride));
            }
            if let Some((lb, ls)) = l_scaled
                && key(r_peeled) == key(lb)
            {
                let stride = ls.checked_add(1)?;
                return (2..=4096).contains(&stride).then_some((lb, stride));
            }
            None
        }
        Op::Sub => {
            let [lhs, rhs] = def.inputs.as_slice() else {
                return None;
            };
            let (lb, ls) = scaled_index_rec(lhs, definitions, depth)?;
            let r_peeled = peel_ext_node(rhs, definitions);
            if key(r_peeled) == key(lb) && ls > 2 {
                return Some((lb, ls - 1));
            }
            None
        }
        _ => None,
    }
}

pub(crate) fn scaled_index_with_offset<'a>(
    value: &'a VarNode,
    definitions: &BTreeMap<Key, &'a ZirInsn>,
) -> Option<(&'a VarNode, i64, u64)> {
    if let Some((base, stride)) = scaled_index_expr(value, definitions) {
        return Some((base, 0, stride));
    }
    let def = definitions.get(&key(value))?;
    if !matches!(def.op, Op::Add | Op::Sub) {
        return None;
    }
    let [mut left, mut right] = [def.inputs.first()?, def.inputs.get(1)?];
    if def.op == Op::Add && left.space == Space::Constant {
        std::mem::swap(&mut left, &mut right);
    }
    let delta = constant_offset(def.op, right)?;
    let (idx, stride) = scaled_index_expr(left, definitions)?;
    Some((idx, delta, stride))
}

fn offset<'a>(
    insn: &'a ZirInsn,
    definitions: &BTreeMap<Key, &ZirInsn>,
) -> Option<(&'a VarNode, i64, Option<u64>)> {
    let [mut base, mut added] = [insn.inputs.first()?, insn.inputs.get(1)?];
    if insn.op == Op::Add && base.space == Space::Constant {
        std::mem::swap(&mut base, &mut added);
    }
    if added.space == Space::Constant {
        return Some((base, constant_offset(insn.op, added)?, None));
    }
    if insn.op != Op::Add {
        return None;
    }
    if let Some((_, delta, stride)) = scaled_index_with_offset(added, definitions) {
        Some((base, delta, Some(stride)))
    } else if let Some((_, delta, stride)) = scaled_index_with_offset(base, definitions) {
        Some((added, delta, Some(stride)))
    } else {
        None
    }
}

pub(crate) fn constant_offset(op: Op, added: &VarNode) -> Option<i64> {
    if added.space != Space::Constant {
        return None;
    }
    let delta = match added.size {
        1 => i64::from(added.offset as i8),
        2 => i64::from(added.offset as i16),
        4 => i64::from(added.offset as i32),
        8 => added.offset as i64,
        _ => return None,
    };
    if op == Op::Sub {
        delta.checked_neg()
    } else {
        Some(delta)
    }
}

pub(crate) fn scaled_operand(insn: &ZirInsn) -> Option<(usize, u64)> {
    let [left, right] = insn.inputs.as_slice() else {
        return None;
    };
    let (index, stride) = match (insn.op, left.space, right.space) {
        (Op::Shl, _, Space::Constant) if right.offset <= 12 => (0, 1 << right.offset),
        (Op::Mul, Space::Constant, _) => (1, left.offset),
        (Op::Mul, _, Space::Constant) => (0, right.offset),
        _ => return None,
    };
    (2..=4096).contains(&stride).then_some((index, stride))
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;
    use zeus_ir::{ZirBlock, to_ssa};

    fn mk_field(
        offset: u64,
        bytes: u16,
        stride: Option<u64>,
        fixed_array_len: Option<usize>,
    ) -> AggregateField {
        AggregateField {
            offset,
            bytes,
            stride,
            ty: TypeFact::Bits(bytes * 8),
            overlaps: false,
            callable: false,
            self_referential: false,
            accesses: vec![Access {
                function: 0x1000,
                address: 0x1000 + offset,
                write: false,
            }],
            field_name: None,
            declared_array_length: None,
            fixed_array_len,
            nested_fields: Vec::new(),
        }
    }

    #[test]
    fn qualifies_structs_with_large_fields_and_interior_fixed_arrays() {
        let layout = AggregateLayout {
            parameter: "arg0".into(),
            register: "rdi".into(),
            root_kind: AggregateRootKind::Parameter,
            minimum_observed_size: Some(44),
            container_hint: None,
            has_write: true,
            uniform_element: None,
            union_groups: vec![],
            array_struct: None,
            fields: vec![
                mk_field(0, 4, None, None),
                mk_field(4, 4, Some(4), Some(8)),
                mk_field(36, 8, None, None),
            ],
        };
        assert!(qualifies_for_struct_synthesis(&layout));

        let wide_field_layout = AggregateLayout {
            parameter: "arg0".into(),
            register: "rdi".into(),
            root_kind: AggregateRootKind::Parameter,
            minimum_observed_size: Some(24),
            container_hint: None,
            has_write: false,
            uniform_element: None,
            union_groups: vec![],
            array_struct: None,
            fields: vec![mk_field(0, 16, None, None), mk_field(16, 8, None, None)],
        };
        assert!(qualifies_for_struct_synthesis(&wide_field_layout));
    }

    #[test]
    fn recovers_stack_heap_and_global_aggregate_layouts() {
        let mut func = ZirFunction {
            name: "agg_roots".into(),
            architecture: Architecture::X86_64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    // 1. HeapLocal from malloc call
                    ZirInsn {
                        address: 0x1000,
                        op: Op::Call,
                        output: Some(VarNode::reg("rax", 8)),
                        inputs: vec![VarNode::constant(0x9000, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("rax", 8), VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Add,
                        output: Some(VarNode::temp(1, 8)),
                        inputs: vec![VarNode::reg("rax", 8), VarNode::constant(8, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x100c,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::temp(1, 8), VarNode::constant(2, 8)],
                        note: None,
                    },
                    // 2. StackLocal via addr_of Stack(-0x20) + direct Stack(-0x18)
                    ZirInsn {
                        address: 0x1010,
                        op: Op::Copy,
                        output: Some(VarNode::temp(2, 8)),
                        inputs: vec![VarNode::stack(-0x20, 8)],
                        note: Some("addr_of".into()),
                    },
                    ZirInsn {
                        address: 0x1014,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::temp(2, 8), VarNode::constant(10, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1018,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::stack(-0x18, 8), VarNode::constant(20, 8)],
                        note: None,
                    },
                    // 3. Global struct at 0x600000 and 0x600008
                    ZirInsn {
                        address: 0x101c,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::constant(0x600000, 8), VarNode::constant(3, 4)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x1020,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::constant(0x600008, 8), VarNode::constant(4, 8)],
                        note: None,
                    },
                ],
            }],
        };
        to_ssa(&mut func);
        let dom = DomTree::compute(&func);
        let mut constraints = TypeConstraints::default();
        let mut storage = BTreeMap::new();
        for b in &func.blocks {
            for insn in &b.insns {
                for node in insn.inputs.iter().chain(insn.output.iter()) {
                    if matches!(node.space, Space::Register | Space::Temp) {
                        storage
                            .entry(key(node))
                            .or_insert_with(|| constraints.variable(TypeFact::Unknown));
                    }
                }
            }
        }
        let mut obs = Observations::default();
        obs.record_with_roots(
            0x1000,
            &func,
            &dom,
            &storage,
            &mut constraints,
            |addr| (0x600000..0x601000).contains(&addr),
            |target| (target == 0x9000).then(|| "malloc".into()),
        );
        let layouts = obs.layouts_with_roots(&mut constraints, std::iter::empty());
        assert!(
            layouts.iter().any(
                |l| matches!(l.root_kind, AggregateRootKind::HeapLocal { .. })
                    && l.fields.len() == 2
            ),
            "expected HeapLocal struct layout: {layouts:?}"
        );
        assert!(
            layouts.iter().any(|l| matches!(
                l.root_kind,
                AggregateRootKind::StackLocal { base_offset: -32 }
            ) && l.fields.len() == 2),
            "expected StackLocal struct layout: {layouts:?}"
        );
        assert!(
            layouts.iter().any(|l| matches!(
                l.root_kind,
                AggregateRootKind::Global { address: 0x600000 }
            ) && l.fields.len() == 2),
            "expected Global struct layout: {layouts:?}"
        );
    }

    #[test]
    fn packed_flex_and_loaded_ptr_structs_qualify() {
        let packed_layout = AggregateLayout {
            parameter: "p0".into(),
            register: "x0".into(),
            root_kind: AggregateRootKind::Parameter,
            minimum_observed_size: None,
            container_hint: None,
            has_write: true,
            uniform_element: None,
            array_struct: None,
            fields: vec![mk_field(0, 8, None, None), mk_field(0x63, 8, None, None)],
            union_groups: vec![],
        };
        assert!(qualifies_for_struct_synthesis(&packed_layout));

        let non_trailing_flex = AggregateLayout {
            parameter: "v0".into(),
            register: "v0".into(),
            root_kind: AggregateRootKind::HeapLocal {
                ssa_space: 0,
                ssa_offset: 0,
                ssa_version: 1,
                from_load: false,
            },
            minimum_observed_size: None,
            container_hint: None,
            has_write: true,
            uniform_element: None,
            array_struct: None,
            fields: vec![
                mk_field(0x10, 8, None, None),
                mk_field(0x20, 4, Some(4), None),
                mk_field(0x2c8, 4, None, None),
            ],
            union_groups: vec![],
        };
        assert!(qualifies_for_struct_synthesis(&non_trailing_flex));

        // Verify Op::Load non-stack-spill pointer yields HeapLocal struct layout.
        let mut func = ZirFunction {
            name: "loaded_heap_root".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: false,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x2000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![
                    ZirInsn {
                        address: 0x2000,
                        op: Op::Load,
                        output: Some(VarNode::reg("x2", 8)),
                        inputs: vec![VarNode::reg("x0", 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2004,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::reg("x2", 8), VarNode::constant(1, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x2008,
                        op: Op::Add,
                        output: Some(VarNode::temp(1, 8)),
                        inputs: vec![VarNode::reg("x2", 8), VarNode::constant(0x18, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x200c,
                        op: Op::Store,
                        output: None,
                        inputs: vec![VarNode::temp(1, 8), VarNode::constant(2, 8)],
                        note: None,
                    },
                ],
            }],
        };
        to_ssa(&mut func);
        let dom = DomTree::compute(&func);
        let mut constraints = TypeConstraints::default();
        let mut storage = BTreeMap::new();
        for b in &func.blocks {
            for insn in &b.insns {
                for node in insn.inputs.iter().chain(insn.output.iter()) {
                    if matches!(node.space, Space::Register | Space::Temp) {
                        storage
                            .entry(key(node))
                            .or_insert_with(|| constraints.variable(TypeFact::Unknown));
                    }
                }
            }
        }
        let mut obs = Observations::default();
        obs.record_with_roots(
            0x2000,
            &func,
            &dom,
            &storage,
            &mut constraints,
            |_| false,
            |_| None,
        );
        let layouts = obs.layouts_with_roots(&mut constraints, std::iter::empty());
        assert!(
            layouts.iter().any(|l| {
                matches!(l.root_kind, AggregateRootKind::HeapLocal { .. }) && l.fields.len() == 2
            }),
            "expected HeapLocal layout from loaded pointer: {layouts:?}"
        );
    }

    #[test]
    fn uniform_heap_struct_qualifies_while_uniform_param_defers() {
        let mk_u64 = |offset: u64| AggregateField {
            offset,
            bytes: 8,
            stride: None,
            fixed_array_len: None,
            overlaps: false,
            callable: false,
            self_referential: false,
            field_name: None,
            ty: TypeFact::Concrete(TypeKind::Int {
                bits: 64,
                signed: false,
            }),
            declared_array_length: None,
            nested_fields: vec![],
            accesses: vec![],
        };
        let fields = vec![mk_u64(0), mk_u64(8)];
        let uniform = Some((
            8u16,
            TypeFact::Concrete(TypeKind::Int {
                bits: 64,
                signed: false,
            }),
        ));
        let heap_layout = AggregateLayout {
            parameter: "v1".into(),
            register: "v1".into(),
            root_kind: AggregateRootKind::HeapLocal {
                ssa_space: 0,
                ssa_offset: 0,
                ssa_version: 1,
                from_load: false,
            },
            minimum_observed_size: None,
            container_hint: None,
            has_write: true,
            uniform_element: uniform.clone(),
            array_struct: None,
            fields: fields.clone(),
            union_groups: vec![],
        };
        assert!(qualifies_for_struct_synthesis(&heap_layout));

        let param_layout = AggregateLayout {
            parameter: "arg0".into(),
            register: "rdi".into(),
            root_kind: AggregateRootKind::Parameter,
            minimum_observed_size: None,
            container_hint: None,
            has_write: true,
            uniform_element: uniform,
            array_struct: None,
            fields,
            union_groups: vec![],
        };
        assert!(!qualifies_for_struct_synthesis(&param_layout));
    }

    #[test]
    fn scaled_add_discovers_struct_element_root() {
        let base_reg = VarNode::reg("x0", 8);
        let idx_reg = VarNode {
            version: 1,
            ..VarNode::reg("x1", 8)
        };
        let scaled = VarNode {
            version: 1,
            ..VarNode::temp(0x100, 8)
        };
        let elem = VarNode {
            version: 1,
            ..VarNode::reg("x2", 8)
        };
        let f0 = VarNode {
            version: 1,
            ..VarNode::reg("x3", 8)
        };
        let f8 = VarNode {
            version: 1,
            ..VarNode::reg("x4", 4)
        };
        let ptr_f8 = VarNode {
            version: 2,
            ..VarNode::temp(0x108, 8)
        };
        let func = ZirFunction {
            name: "scaled_elem".into(),
            architecture: Architecture::Arm64,
            entry: 0,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x3000,
                insns: vec![
                    ZirInsn {
                        address: 0x3000,
                        op: Op::Mul,
                        output: Some(scaled.clone()),
                        inputs: vec![idx_reg.clone(), VarNode::constant(0x18, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3004,
                        op: Op::Add,
                        output: Some(elem.clone()),
                        inputs: vec![base_reg.clone(), scaled.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3008,
                        op: Op::Load,
                        output: Some(f0.clone()),
                        inputs: vec![elem.clone()],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x300c,
                        op: Op::Add,
                        output: Some(ptr_f8.clone()),
                        inputs: vec![elem.clone(), VarNode::constant(8, 8)],
                        note: None,
                    },
                    ZirInsn {
                        address: 0x3010,
                        op: Op::Load,
                        output: Some(f8.clone()),
                        inputs: vec![ptr_f8.clone()],
                        note: None,
                    },
                ],
                predecessors: vec![],
                successors: vec![],
            }],
        };
        let dom = DomTree::compute(&func);
        let mut constraints = TypeConstraints::default();
        let mut storage = BTreeMap::new();
        for node in [&base_reg, &idx_reg, &scaled, &elem, &f0, &f8, &ptr_f8] {
            storage.insert(
                (node.space, node.offset, node.version),
                constraints.variable(TypeFact::Bits(node.size * 8)),
            );
        }
        let mut obs = Observations::default();
        obs.record_with_roots(
            0x3000,
            &func,
            &dom,
            &storage,
            &mut constraints,
            |_| false,
            |_| None,
        );
        let layouts = obs.layouts_with_roots(&mut constraints, std::iter::empty());
        assert!(
            layouts.iter().any(|l| {
                matches!(
                    l.root_kind,
                    AggregateRootKind::HeapLocal {
                        from_load: true,
                        ..
                    }
                ) && l.fields.len() == 2
            }),
            "expected HeapLocal element struct from scaled Add: {layouts:?}"
        );
    }

    #[test]
    fn cross_callee_global_clustering() {
        let base_addr = 0x128BC0u64;
        let other_addr = 0x128DC0u64;
        let mut constraints = TypeConstraints::default();

        let mk_fn = |name: &str,
                     start: u64,
                     accesses: &[(u64, u16)],
                     constraints: &mut TypeConstraints|
         -> (ZirFunction, BTreeMap<Key, TypeVariable>) {
            let mut storage = BTreeMap::new();
            let mut insns = Vec::new();
            for (idx, &(addr, size)) in accesses.iter().enumerate() {
                let dst = VarNode {
                    version: 1,
                    ..VarNode::temp(0x100 + idx as u64 * 8, size)
                };
                storage.insert(
                    (dst.space, dst.offset, dst.version),
                    constraints.variable(TypeFact::Concrete(TypeKind::Int {
                        bits: size * 8,
                        signed: false,
                    })),
                );
                insns.push(ZirInsn {
                    address: start + idx as u64 * 4,
                    op: Op::Load,
                    output: Some(dst),
                    inputs: vec![VarNode::constant(addr, 8)],
                    note: None,
                });
            }
            let func = ZirFunction {
                name: name.into(),
                architecture: Architecture::Arm64,
                entry: 0,
                is_ssa: true,
                blocks: vec![ZirBlock {
                    id: 0,
                    start_address: start,
                    insns,
                    predecessors: vec![],
                    successors: vec![],
                }],
            };
            (func, storage)
        };

        // Callee accesses base+0 and base+0x28; root accesses base+4, base+0xC, base+0x24, and a distant global.
        let (callee_fn, callee_storage) = mk_fn(
            "callee",
            0x3000,
            &[(base_addr, 4), (base_addr + 0x28, 4)],
            &mut constraints,
        );
        let (root_fn, root_storage) = mk_fn(
            "root",
            0x4000,
            &[
                (base_addr + 4, 4),
                (base_addr + 0xC, 4),
                (base_addr + 0x24, 4),
                (other_addr, 4),
            ],
            &mut constraints,
        );
        let mut obs = Observations::default();
        let callee_dom = DomTree::compute(&callee_fn);
        obs.record_with_roots(
            0x3000,
            &callee_fn,
            &callee_dom,
            &callee_storage,
            &mut constraints,
            |a| (0x128000..=0x129000).contains(&a),
            |_| None,
        );
        let root_dom = DomTree::compute(&root_fn);
        obs.record_with_roots(
            0x4000,
            &root_fn,
            &root_dom,
            &root_storage,
            &mut constraints,
            |a| (0x128000..=0x129000).contains(&a),
            |_| None,
        );
        let layouts = obs.layouts_with_roots(&mut constraints, std::iter::empty());
        let g_layout = layouts
            .iter()
            .find(|l| {
                matches!(
                    l.root_kind,
                    AggregateRootKind::Global { address } if address == base_addr
                )
            })
            .expect("expected unified global cluster rooted at base_addr");
        let offsets: BTreeSet<u64> = g_layout.fields.iter().map(|f| f.offset).collect();
        assert_eq!(offsets, BTreeSet::from([0, 4, 0xC, 0x24, 0x28]));
        assert!(
            !layouts.iter().any(|l| matches!(
                l.root_kind,
                AggregateRootKind::Global { address } if address == base_addr + 4
            )),
            "inner address must not form a separate shadowed cluster: {layouts:?}"
        );
    }

    #[test]
    fn independent_pointer_globals_and_barriers_do_not_coalesce() {
        let mut constraints = TypeConstraints::default();
        let make_two_ptr_fn = |a1: u64, a2: u64, constraints: &mut TypeConstraints| {
            let mut storage = BTreeMap::new();
            let mut insns = Vec::new();
            for (idx, addr) in [a1, a2].into_iter().enumerate() {
                let dst = VarNode {
                    version: 1,
                    ..VarNode::temp(0x200 + idx as u64 * 8, 8)
                };
                storage.insert(
                    (dst.space, dst.offset, dst.version),
                    constraints.variable(TypeFact::Bits(64)),
                );
                insns.push(ZirInsn {
                    address: 0x5000 + idx as u64 * 4,
                    op: Op::Load,
                    output: Some(dst),
                    inputs: vec![VarNode::constant(addr, 8)],
                    note: None,
                });
            }
            let func = ZirFunction {
                name: "f".into(),
                architecture: Architecture::X86_64,
                entry: 0,
                is_ssa: true,
                blocks: vec![ZirBlock {
                    id: 0,
                    start_address: 0x5000,
                    insns,
                    predecessors: vec![],
                    successors: vec![],
                }],
            };
            (func, storage)
        };

        // 1. Two adjacent 8-byte globals in a single function without ptr_defs stay split.
        let (f, st) = make_two_ptr_fn(0xD300, 0xD308, &mut constraints);
        let dom = DomTree::compute(&f);
        let mut obs = Observations::default();
        obs.record_with_roots(
            0x5000,
            &f,
            &dom,
            &st,
            &mut constraints,
            |a| (0xD000..=0xE000).contains(&a),
            |_| None,
        );
        let layouts = obs.layouts_with_roots(&mut constraints, std::iter::empty());
        assert!(
            !layouts.iter().any(|l| {
                matches!(l.root_kind, AggregateRootKind::Global { address: 0xD300 })
                    && l.fields.len() > 1
            }),
            "two independent pointer globals must not fuse into a struct: {layouts:?}"
        );

        // 2. A global barrier blocks clustering across it even when gap <= 32.
        let (f2, st2) = make_two_ptr_fn(0xD360, 0xD378, &mut constraints);
        let dom2 = DomTree::compute(&f2);
        let mut obs2 = Observations::default();
        obs2.record_global_barrier(0xD370);
        obs2.record_with_roots(
            0x5000,
            &f2,
            &dom2,
            &st2,
            &mut constraints,
            |a| (0xD000..=0xE000).contains(&a),
            |_| None,
        );
        let layouts2 = obs2.layouts_with_roots(&mut constraints, std::iter::empty());
        assert!(
            !layouts2.iter().any(|l| {
                matches!(l.root_kind, AggregateRootKind::Global { address: 0xD360 })
                    && l.fields.len() > 1
            }),
            "barrier must prevent global clustering across it: {layouts2:?}"
        );
    }

    #[test]
    fn simd_16byte_bulk_overlap_pruned_leaving_flat_fields() {
        let mk_field = |offset: u64, bytes: u16| AggregateField {
            offset,
            bytes,
            stride: None,
            ty: TypeFact::Bits(bytes * 8),
            overlaps: true,
            callable: false,
            self_referential: false,
            accesses: Vec::new(),
            field_name: None,
            declared_array_length: None,
            fixed_array_len: None,
            nested_fields: Vec::new(),
        };
        let mut fields = vec![
            mk_field(0, 8),
            mk_field(0, 16),
            mk_field(8, 8),
            mk_field(16, 8),
            mk_field(16, 16),
            mk_field(24, 8),
        ];
        assert!(prune_simd_bulk_overlaps(&mut fields));
        for f in &mut fields {
            f.overlaps = false;
        }
        assert_eq!(
            fields
                .iter()
                .map(|f| (f.offset, f.bytes))
                .collect::<Vec<_>>(),
            vec![(0, 8), (8, 8), (16, 8), (24, 8)]
        );
        assert!(compute_union_groups(&fields).is_empty());

        // Narrow 4-byte overlap must NOT be pruned.
        let mut narrow = vec![mk_field(0, 4), mk_field(2, 4)];
        assert!(!prune_simd_bulk_overlaps(&mut narrow));
        assert_eq!(compute_union_groups(&narrow).len(), 1);
    }

    #[test]
    fn record_with_roots_opts_skips_callee_local_roots() {
        let mut constraints = TypeConstraints::default();
        let func = ZirFunction {
            name: "alloc_wrap".into(),
            architecture: Architecture::X86_64,
            is_ssa: true,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x4000,
                predecessors: vec![],
                successors: vec![],
                insns: vec![ZirInsn {
                    address: 0x4000,
                    op: Op::Call,
                    output: Some(VarNode::reg("rax", 8)),
                    inputs: vec![VarNode::constant(0x5000, 8)],
                    note: None,
                }],
            }],
            entry: 0,
        };
        let dom = DomTree::compute(&func);
        let mut storage = BTreeMap::new();
        let rax = VarNode::reg("rax", 8);
        storage.insert(key(&rax), constraints.variable(TypeFact::Unknown));

        let mut obs_callee = Observations::default();
        obs_callee.record_with_roots_opts(
            0x4000,
            &func,
            &dom,
            &storage,
            &mut constraints,
            |_| false,
            |_| None,
            false,
        );
        assert!(
            obs_callee.heap_roots.is_empty(),
            "callee recording must not populate heap_roots"
        );
        assert!(
            obs_callee.stack_roots.is_empty(),
            "callee recording must not populate stack_roots"
        );

        let mut obs_root = Observations::default();
        obs_root.record_with_roots_opts(
            0x4000,
            &func,
            &dom,
            &storage,
            &mut constraints,
            |_| false,
            |_| None,
            true,
        );
        assert_eq!(obs_root.heap_roots.len(), 1);
    }

    #[test]
    fn stack_local_six_slot_fat_pointer_array_does_not_collapse() {
        let mut constraints = TypeConstraints::default();
        let mut insns = Vec::new();
        let mut storage = BTreeMap::new();
        for i in 0..6u64 {
            let off = -0x30i64 + (i * 8) as i64;
            let val = VarNode::constant(0x100 + i, 8);
            storage.insert(key(&val), constraints.variable(TypeFact::Unknown));
            insns.push(ZirInsn {
                address: 0x1000 + i * 4,
                op: Op::Store,
                output: None,
                inputs: vec![VarNode::stack(off, 8), val],
                note: None,
            });
        }
        let ptr = VarNode::temp(1, 8);
        storage.insert(key(&ptr), constraints.variable(TypeFact::Unknown));
        insns.push(ZirInsn {
            address: 0x1020,
            op: Op::Copy,
            output: Some(ptr.clone()),
            inputs: vec![VarNode::stack(-0x30, 8)],
            note: Some("addr_of".into()),
        });
        let func = ZirFunction {
            name: "trait_dispatch".into(),
            architecture: zeus_core::arch::Architecture::X86_64,
            is_ssa: true,
            entry: 0,
            blocks: vec![zeus_ir::ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns,
                predecessors: Vec::new(),
                successors: Vec::new(),
            }],
        };
        let dom = DomTree::compute(&func);
        let mut obs = Observations::default();
        obs.record_with_roots(
            0x1000,
            &func,
            &dom,
            &storage,
            &mut constraints,
            |_| false,
            |_| None,
        );
        let layouts = obs.layouts_with_roots(&mut constraints, std::iter::empty());
        let stack_agg = layouts
            .iter()
            .find(|l| {
                matches!(
                    l.root_kind,
                    AggregateRootKind::StackLocal { base_offset: -0x30 }
                )
            })
            .expect("expected StackLocal aggregate at -0x30");
        assert!(
            stack_agg.array_struct.is_none(),
            "StackLocal must not collapse into array_struct"
        );
        assert_eq!(stack_agg.fields.len(), 6);
    }
}
