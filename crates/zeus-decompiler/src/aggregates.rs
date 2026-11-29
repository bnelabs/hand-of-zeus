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

#[derive(Clone, Debug, Serialize)]
pub struct AggregateLayout {
    pub parameter: String,
    pub register: String,
    pub minimum_observed_size: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub container_hint: Option<String>,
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
    pub accesses: Vec<Access>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field_name: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub declared_array_length: Option<usize>,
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

#[derive(Default)]
pub(crate) struct Observations {
    offsets: Vec<(TypeVariable, Offset)>,
    memory: Vec<Memory>,
    callable: BTreeSet<TypeVariable>,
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

    pub fn record(
        &mut self,
        function_address: u64,
        function: &ZirFunction,
        dom: &DomTree,
        variable: impl Fn(&VarNode) -> Option<TypeVariable>,
    ) {
        let instructions = || {
            function
                .blocks
                .iter()
                .filter(|block| dom.idom[block.id].is_some())
                .flat_map(|block| &block.insns)
        };
        let definitions: BTreeMap<_, _> = instructions()
            .filter(|insn| matches!(insn.op, Op::Shl | Op::Mul))
            .filter_map(|insn| Some((key(insn.output.as_ref()?), insn)))
            .collect();
        let pointer_bytes = u16::from(function.architecture.bits() / 8);
        for insn in instructions() {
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
                            write: insn.op == Op::Store,
                        },
                    });
                }
            }
            if let Some(out) = insn.output.as_ref().filter(|out| out.size == pointer_bytes)
                && let Some(target) = variable(out)
            {
                match insn.op {
                    Op::Add | Op::Sub => {
                        if let Some((base, delta, stride)) = offset(insn, &definitions)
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
                        }
                    }
                    Op::Copy | Op::Phi | Op::Select if insn.note.is_none() => {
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
    }

    pub fn layouts(
        self,
        constraints: &mut TypeConstraints,
        parameters: impl Iterator<Item = (String, String, TypeVariable)>,
    ) -> Vec<AggregateLayout> {
        let callable: BTreeSet<_> = self
            .callable
            .into_iter()
            .map(|variable| constraints.representative(variable))
            .collect();
        let mut offsets = BTreeMap::<_, Vec<_>>::new();
        for (from, offset) in self.offsets {
            offsets.entry(from).or_default().push(offset);
        }
        let mut memory = BTreeMap::<_, Vec<_>>::new();
        for access in self.memory {
            memory.entry(access.base).or_default().push(access);
        }
        parameters
            .filter_map(|(parameter, register, root)| {
                let mut pending = VecDeque::from([(root, 0i64, None)]);
                let mut visited = BTreeSet::new();
                let mut fields = BTreeMap::<_, (TypeFact, BTreeSet<Access>, bool)>::new();
                while let Some((base, delta, stride)) = pending.pop_front() {
                    if visited.len() >= MAX_PATHS {
                        break;
                    }
                    if delta.unsigned_abs() > MAX_OFFSET || !visited.insert((base, delta, stride)) {
                        continue;
                    }
                    if let (Ok(offset), Some(reads)) = (u64::try_from(delta), memory.get(&base)) {
                        for memory in reads {
                            let field = fields.entry((offset, memory.bytes, stride)).or_default();
                            if let Some(id) = memory.value {
                                let fact = constraints.fact(id).clone();
                                field.0 = std::mem::take(&mut field.0).join(fact);
                                field.2 |= callable.contains(&constraints.representative(id));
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
                if fields.len() < 2
                    && fields
                        .iter()
                        .all(|((_, _, stride), (_, _, call))| stride.is_none() && !call)
                {
                    return None;
                }
                let mut fields: Vec<_> = fields
                    .into_iter()
                    .map(
                        |((offset, bytes, stride), (ty, accesses, callable))| AggregateField {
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
                            accesses: accesses.into_iter().collect(),
                            field_name: None,
                            declared_array_length: None,
                        },
                    )
                    .collect();
                let mut previous: Option<usize> = None;
                let mut end = 0;
                for i in 0..fields.len() {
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
                let mut layout = AggregateLayout {
                    parameter,
                    register,
                    minimum_observed_size: previous.map(|_| end),
                    container_hint: None,
                    fields,
                };
                infer_container_hint(&mut layout);
                Some(layout)
            })
            .collect()
    }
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
    if let Some(stride) = scale(added, definitions) {
        Some((base, 0, Some(stride)))
    } else {
        Some((added, 0, Some(scale(base, definitions)?)))
    }
}

fn scale(value: &VarNode, definitions: &BTreeMap<Key, &ZirInsn>) -> Option<u64> {
    scaled_operand(definitions.get(&key(value))?).map(|(_, stride)| stride)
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
