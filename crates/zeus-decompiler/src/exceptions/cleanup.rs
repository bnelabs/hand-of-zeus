//! Match the normal cleanup to the unwind funclet before structuring it.

use std::{collections::BTreeMap, ops::RangeInclusive, sync::Arc};
use zeus_analysis::analysis::{Analysis, ExceptionMechanism, ExceptionSite};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::Architecture;
use zeus_ir::{
    Op, Space, VarNode, ZirInsn,
    frame::{Frame, NativeBlock},
    lift_blocks,
};
use zeus_types::{CallingConvention, param_registers};

const MAX_PATH_INSTRUCTIONS: usize = 128;
const MAX_EFFECTS: usize = 24;

pub(crate) struct Cleanup {
    pub(crate) range: RangeInclusive<u64>,
    pub(crate) body: CleanupBody,
    pub(crate) protected_call: u64,
}

#[derive(Clone, Copy, Eq, PartialEq)]
pub(crate) enum CleanupBody {
    Inline,
    Helper,
    HelperWithFlag,
}

#[derive(Clone, Debug, Eq, PartialEq)]
enum Value {
    Parent(i64),
    Scratch(i64),
    Number(u64),
    Load(usize, u16),
    Operation(Arc<(Op, u16, Value, Value)>),
}

#[derive(Eq, PartialEq)]
enum Effect {
    Load(Value, u16),
    Store(Value, u16, Value),
    Outlined(u64, Option<bool>, i64),
}

struct Trace {
    entry: Value,
    registers: BTreeMap<(Space, u64), Value>,
    rcx_low_byte: Option<u8>,
    scratch: BTreeMap<(i64, u16), Option<Value>>,
    effects: Vec<Effect>,
}

impl Trace {
    fn new(entry: Value) -> Self {
        Self {
            entry,
            registers: BTreeMap::new(),
            rcx_low_byte: None,
            scratch: BTreeMap::new(),
            effects: Vec::new(),
        }
    }

    fn seed(&mut self, register: &str, value: Value) {
        self.registers
            .insert((Space::Register, VarNode::reg(register, 8).offset), value);
    }

    fn input(&self, var: &VarNode) -> Option<Value> {
        match var.space {
            Space::Constant => Some(Value::Number(var.offset)),
            Space::Register | Space::Temp => self.registers.get(&(var.space, var.offset)).cloned(),
            _ => None,
        }
    }

    fn address(&self, var: &VarNode) -> Option<Value> {
        if var.space == Space::Stack {
            add(self.entry.clone(), var.offset as i64)
        } else {
            self.input(var)
        }
    }

    fn step(&mut self, insn: &ZirInsn) -> Option<()> {
        let args = &insn.inputs;
        let width = insn.output.as_ref().map_or(0, |out| out.size);
        let mut low_byte = None;
        let result = match insn.op {
            Op::Nop | Op::Branch | Op::Return | Op::X86Flags(_) => None,
            Op::Copy if insn.note.as_deref() == Some("addr_of") => self.address(args.first()?),
            Op::Copy => self.input(args.first()?),
            Op::Load => {
                let address = self.address(args.first()?)?;
                if let Value::Scratch(offset) = address {
                    self.scratch.get(&(offset, width)).cloned().flatten()
                } else {
                    let index = self.effects.len();
                    self.effects.push(Effect::Load(address, width));
                    Some(Value::Load(index, width))
                }
            }
            Op::Store => {
                let address = self.address(args.first()?)?;
                let operand = args.get(1)?;
                let value = self.input(operand);
                if let Value::Scratch(offset) = address {
                    self.scratch.retain(|&(other, width), _| {
                        other.saturating_add(i64::from(width)) <= offset
                            || offset.saturating_add(i64::from(operand.size)) <= other
                    });
                    self.scratch.insert((offset, operand.size), value);
                } else {
                    self.effects
                        .push(Effect::Store(address, operand.size, value?));
                }
                None
            }
            Op::Call => {
                let target = args
                    .first()
                    .filter(|value| value.space == Space::Constant)?
                    .offset;
                let first = self
                    .input(&VarNode::reg("rcx", 8))
                    .or_else(|| self.rcx_low_byte.map(|value| Value::Number(value.into())))?;
                let (flag, offset) = match first {
                    Value::Parent(offset) => (None, offset),
                    Value::Number(flag @ 0..=1) => {
                        let Value::Parent(offset) = self.input(&VarNode::reg("rdx", 8))? else {
                            return None;
                        };
                        (Some(flag != 0), offset)
                    }
                    _ => return None,
                };
                self.effects.push(Effect::Outlined(target, flag, offset));
                for reg in ["rax", "rcx", "rdx", "r8", "r9", "r10", "r11"] {
                    self.registers
                        .remove(&(Space::Register, VarNode::reg(reg, 8).offset));
                }
                self.rcx_low_byte = None;
                None
            }
            Op::InsertBits => {
                let shift = u32::try_from(args.get(2)?.offset).ok()?;
                match (self.input(args.first()?), self.input(args.get(1)?)) {
                    (Some(Value::Number(before)), Some(Value::Number(value))) => {
                        let mask = mask(args[1].size).checked_shl(shift)?;
                        Some(Value::Number(
                            (before & !mask) | (value.checked_shl(shift)? & mask),
                        ))
                    }
                    (_, Some(Value::Number(value))) if shift == 0 && args[1].size == 1 => {
                        low_byte = Some(value as u8);
                        None
                    }
                    _ => None,
                }
            }
            Op::ZExt | Op::Trunc => self.input(args.first()?).map(|value| match value {
                Value::Number(number) => Value::Number(number & mask(width)),
                other => Value::Operation(Arc::new((
                    insn.op,
                    width,
                    other,
                    Value::Number(u64::from(args[0].size)),
                ))),
            }),
            Op::Xor if args.first() == args.get(1) => Some(Value::Number(0)),
            Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor | Op::Shl | Op::LShr => self
                .input(args.first()?)
                .zip(self.input(args.get(1)?))
                .and_then(|(left, right)| binary(insn.op, width, left, right)),
            _ => return None,
        };
        if let Some(output) = &insn.output {
            let key = (output.space, output.offset);
            if output.space == Space::Register && output.name.as_deref() == Some("rcx") {
                self.rcx_low_byte = low_byte;
            }
            if let Some(value) = result {
                self.registers.insert(key, value);
            } else {
                self.registers.remove(&key);
            }
        }
        (self.effects.len() <= MAX_EFFECTS).then_some(())
    }
}

fn mask(bytes: u16) -> u64 {
    1u64.checked_shl(u32::from(bytes) * 8)
        .unwrap_or(0)
        .wrapping_sub(1)
}

fn add(pointer: Value, displacement: i64) -> Option<Value> {
    match pointer {
        Value::Parent(offset) => Some(Value::Parent(offset.checked_add(displacement)?)),
        Value::Scratch(offset) => Some(Value::Scratch(offset.checked_add(displacement)?)),
        _ => None,
    }
}

fn binary(op: Op, width: u16, left: Value, right: Value) -> Option<Value> {
    if let (Value::Number(a), Value::Number(b)) = (&left, &right) {
        let result = match op {
            Op::Add => a.wrapping_add(*b),
            Op::Sub => a.wrapping_sub(*b),
            Op::Mul => a.wrapping_mul(*b),
            Op::And => a & b,
            Op::Or => a | b,
            Op::Xor => a ^ b,
            Op::Shl => a.checked_shl(u32::try_from(*b).ok()?)?,
            Op::LShr => a.checked_shr(u32::try_from(*b).ok()?)?,
            _ => return None,
        };
        return Some(Value::Number(result & mask(width)));
    }
    if width == 8
        && matches!(left, Value::Parent(_) | Value::Scratch(_))
        && let Value::Number(displacement) = right
        && matches!(op, Op::Add | Op::Sub)
    {
        return add(
            left,
            if op == Op::Sub {
                (displacement as i64).checked_neg()?
            } else {
                displacement as i64
            },
        );
    }
    Some(Value::Operation(Arc::new((op, width, left, right))))
}

fn linear_rows(blocks: &[NativeBlock<'_>]) -> Option<Vec<Instruction>> {
    let mut rows = Vec::new();
    let mut next = 0;
    loop {
        let (_, instructions, successors) = blocks.get(next)?;
        if rows.len() + instructions.len() > MAX_PATH_INSTRUCTIONS {
            return None;
        }
        rows.extend_from_slice(instructions);
        match successors.as_slice() {
            [successor] if blocks.get(*successor)?.0 > blocks[next].0 => next = *successor,
            [] if rows.last()?.flow == Flow::Return => return Some(rows),
            _ => return None,
        }
    }
}

fn funclet_rows(analysis: &Analysis, address: u64) -> Option<Vec<Instruction>> {
    let body = if let Some(function) = analysis
        .function(address)
        .filter(|function| function.start == address)
    {
        analysis
            .function_body(function, MAX_PATH_INSTRUCTIONS)
            .ok()?
    } else {
        analysis
            .detached_function_body(address, MAX_PATH_INSTRUCTIONS)
            .ok()?
    };
    linear_rows(&body.graph.native_blocks(&body.instructions))
}

fn outlined_helper(analysis: &Analysis, address: u64, arity: usize) -> bool {
    let Some(rows) = funclet_rows(analysis, address).filter(|rows| rows.len() <= 32) else {
        return false;
    };
    if rows.iter().any(|row| row.flow == Flow::Call) {
        return false;
    }
    let arch = Architecture::X86_64;
    let abi = param_registers(CallingConvention::Win64);
    if zeus_ir::infer_entry_arity(arch, &rows, abi) != arity {
        return false;
    }
    let body = lift_blocks("outlined_cleanup", arch, &[(address, &rows, Vec::new())]);
    if arity == 2 {
        // A Win64 bool can be set with a write to CL, leaving the upper
        // bytes of RCX unknown. Prove the helper treats the argument that way.
        let rcx = VarNode::reg("rcx", 8);
        let is_rcx = |node: &VarNode| node.space == rcx.space && node.offset == rcx.offset;
        for insn in &body.blocks[0].insns {
            if insn
                .inputs
                .iter()
                .any(|input| is_rcx(input) && input.size > 1)
                && (insn.op != Op::Trunc || insn.output.as_ref().is_none_or(|out| out.size != 1))
            {
                return false;
            }
            if insn.output.as_ref().is_some_and(is_rcx) {
                break;
            }
        }
    }
    body.blocks[0].insns.iter().all(|instruction| {
        !matches!(instruction.op, Op::Unimplemented | Op::Opaque)
            && instruction.inputs.iter().all(|input| match input.space {
                Space::Stack => (input.offset as i64) < 40,
                Space::Register => input
                    .name
                    .as_deref()
                    .is_none_or(|name| !name.starts_with("xmm")),
                _ => true,
            })
    })
}

pub(crate) fn recover(
    analysis: &Analysis,
    blocks: &[NativeBlock<'_>],
    site: &ExceptionSite,
) -> Option<Cleanup> {
    let ExceptionMechanism::WindowsFinally { .. } = site.mechanism else {
        return None;
    };
    let rows = linear_rows(blocks)?;
    let handler = funclet_rows(analysis, site.landing_pad)?;
    let entry = rows.first()?.address;
    let header = *analysis.layout.pe_unwind_info.get(&entry)?;
    let payload = analysis.bytes.get(analysis.layout.slice.clone())?;
    let section = analysis.layout.section(header)?;
    let offset = usize::try_from(header.checked_sub(section.address)?).ok()?;
    let frame_byte = *section.bytes(payload).get(offset.checked_add(3)?)?;
    // Use the parent RBP described by the unwind record to anchor both paths.
    if frame_byte & 15 != 5 {
        return None;
    }
    let bias = i64::from(frame_byte >> 4) * 16;
    let call = rows
        .iter()
        .position(|row| row.flow == Flow::Call && site.range.contains(&row.address))?;
    let last_call = rows
        .iter()
        .rposition(|row| row.flow == Flow::Call && site.range.contains(&row.address))?;
    let arch = Architecture::X86_64;
    let normal = [(entry, rows.as_slice(), Vec::new())];
    let mut frame = Frame::at_blocks(arch, &normal)[0];
    let mut frames = Vec::with_capacity(rows.len());
    for row in &rows {
        frames.push(frame);
        frame = frame.after(arch, row);
    }
    let parent = bias.checked_sub(frames[call].relative_offset(arch, "rbp", 0)?)?;
    if frames[call..=last_call]
        .iter()
        .any(|frame| frame.relative_offset(arch, "rbp", parent) != Some(bias))
    {
        return None;
    }
    let normal = lift_blocks("normal_cleanup", arch, &normal);
    let abnormal = lift_blocks(
        "unwind_cleanup",
        arch,
        &[(site.landing_pad, &handler, Vec::new())],
    );
    let mut expected = Trace::new(Value::Scratch(0));
    expected.seed("rsp", Value::Scratch(0));
    expected.seed("rdx", Value::Parent(0));
    expected.seed("rcx", Value::Number(1));
    for instruction in &abnormal.blocks[0].insns {
        expected.step(instruction)?;
    }
    let body = match expected.effects.as_slice() {
        [Effect::Outlined(target, Some(true), _)] if outlined_helper(analysis, *target, 2) => {
            CleanupBody::HelperWithFlag
        }
        [Effect::Outlined(target, None, _)] if outlined_helper(analysis, *target, 1) => {
            CleanupBody::Helper
        }
        effects
            if effects
                .iter()
                .any(|effect| matches!(effect, Effect::Store(..)))
                && effects
                    .iter()
                    .all(|effect| !matches!(effect, Effect::Outlined(..))) =>
        {
            CleanupBody::Inline
        }
        _ => return None,
    };

    // The latest matching start keeps unrelated result assignments ahead of the cleanup.
    for index in (last_call + 1..rows.len()).rev() {
        let Some(sp) = frames[index].relative_offset(arch, "rsp", parent) else {
            continue;
        };
        if frames[index].relative_offset(arch, "rbp", parent) != Some(bias) {
            continue;
        }
        let start = rows[index].address;
        let after_call = rows[last_call].address + u64::from(rows[last_call].size);
        if normal.blocks[0].insns.iter().any(|insn| {
            (after_call..start).contains(&insn.address)
                && !site.range.contains(&insn.address)
                && match insn.op {
                    Op::Load | Op::Store => insn
                        .inputs
                        .first()
                        .is_none_or(|input| input.space != Space::Stack),
                    Op::Nop
                    | Op::Copy
                    | Op::Add
                    | Op::Sub
                    | Op::Mul
                    | Op::And
                    | Op::Or
                    | Op::Xor
                    | Op::ZExt
                    | Op::SExt
                    | Op::Trunc
                    | Op::InsertBits
                    | Op::X86Flags(_)
                    | Op::Branch => false,
                    _ => true,
                }
        }) {
            continue;
        }
        let mut observed = Trace::new(Value::Parent(parent));
        observed.seed("rbp", Value::Parent(bias));
        observed.seed("rsp", Value::Parent(sp));
        let insns = &normal.blocks[0].insns;
        let begin = insns.partition_point(|instruction| instruction.address < start);
        for group in insns[begin..].chunk_by(|a, b| a.address == b.address) {
            if group.iter().any(|insn| observed.step(insn).is_none())
                || observed.effects.len() > expected.effects.len()
            {
                break;
            }
            let equal = if body == CleanupBody::HelperWithFlag {
                matches!(
                    (observed.effects.as_slice(), expected.effects.as_slice()),
                    ([Effect::Outlined(actual, Some(false), actual_frame)], [Effect::Outlined(target, Some(true), frame)])
                        if actual == target && actual_frame == frame
                )
            } else {
                observed.effects == expected.effects
            };
            if equal {
                return Some(Cleanup {
                    range: start..=group[0].address,
                    body,
                    protected_call: rows[call].address,
                });
            }
        }
    }
    None
}
