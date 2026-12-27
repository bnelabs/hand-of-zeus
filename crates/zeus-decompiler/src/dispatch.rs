//! A bounded proof of direct and C++ virtual call targets from proven frame and register values.

use std::collections::{BTreeMap, VecDeque};
use zeus_analysis::analysis::{Analysis, Function};
use zeus_core::arch::Architecture;
use zeus_formats::binary::pe_shared_runtime_frame;
use zeus_formats::metadata::CppVtable;
use zeus_ir::lift::return_reg;
use zeus_ir::{Op, Space, VarNode, ZirFunction, ZirInsn};

#[derive(Clone, Debug)]
pub struct VirtualCall {
    pub address: u64,
    pub enclosing_function: u64,
    pub target: u64,
    pub class: String,
    pub vtable: u64,
    pub slot: u64,
    pub via: Option<u64>,
}

#[derive(Clone, Copy)]
pub(crate) struct Receiver {
    pub target: u64,
    pub call_site: u64,
    pub vtable: u64,
}

#[derive(Default)]
pub(crate) struct Evidence {
    pub virtual_calls: Vec<VirtualCall>,
    pub receivers: Vec<Receiver>,
}

pub(crate) fn is_readonly_or_relro(
    layout: &zeus_core::arch::Layout,
    section: &zeus_core::arch::Section,
) -> bool {
    !section.executable
        && (!section.writable
            || section.name == ".data.rel.ro"
            || section.name.starts_with(".data.rel.ro.")
            || (layout.format == "Mach-O" && section.group == "__DATA_CONST"))
}

pub(crate) struct Tables<'a> {
    analysis: &'a Analysis,
    points: BTreeMap<u64, Option<(&'a str, &'a CppVtable)>>,
    swift_slots: BTreeMap<u64, (String, u64, u64, u64)>, // slot_va -> (label, table_base, slot_off, impl_va)
}

impl<'a> Tables<'a> {
    pub fn new(analysis: &'a Analysis) -> Self {
        if analysis.metadata.cpp_classes.is_empty()
            && analysis.metadata.swift_conformances.is_empty()
            && analysis.metadata.swift_value_witness_tables.is_empty()
        {
            return Self {
                analysis,
                points: BTreeMap::new(),
                swift_slots: BTreeMap::new(),
            };
        }
        let mut points = BTreeMap::new();
        for class in &analysis.metadata.cpp_classes {
            for table in &class.vtables {
                points
                    .entry(table.address_point)
                    .and_modify(|entry| *entry = None)
                    .or_insert(Some((class.name.as_str(), table)));
            }
        }
        let ptr_bytes = u64::from(analysis.layout.bits / 8).max(4);
        let mut swift_slots = BTreeMap::new();
        for conf in &analysis.metadata.swift_conformances {
            if let Some(wt_va) = conf.witness_table_pattern {
                let label = conf
                    .protocol_name
                    .as_deref()
                    .or(conf.type_name.as_deref())
                    .unwrap_or("SwiftWitness")
                    .to_owned();
                for entry in &conf.witness_entries {
                    let off = (entry.slot as u64) * ptr_bytes;
                    let slot_va = wt_va.saturating_add(off);
                    let full_label = match entry.requirement_name.as_deref() {
                        Some(req) => format!("{label}::{req}"),
                        None => format!("{label}::slot_{}", entry.slot),
                    };
                    swift_slots.insert(slot_va, (full_label, wt_va, off, entry.implementation_va));
                }
            }
        }
        for vwt in &analysis.metadata.swift_value_witness_tables {
            const VWT_NAMES: &[(&str, u64)] = &[
                ("initializeBufferWithCopyOfBuffer", 0x00),
                ("destroy", 0x08),
                ("initializeWithCopy", 0x10),
                ("assignWithCopy", 0x18),
                ("initializeWithTake", 0x20),
                ("assignWithTake", 0x28),
                ("getEnumTagSinglePayload", 0x30),
                ("storeEnumTagSinglePayload", 0x38),
                ("getEnumTag", 0x58),
                ("destructiveProjectEnumData", 0x60),
                ("destructiveInjectEnumTag", 0x68),
            ];
            for (name, target_va) in &vwt.slots {
                if let Some(&(_, off)) = VWT_NAMES.iter().find(|(n, _)| *n == name.as_str()) {
                    let slot_va = vwt.address.saturating_add(off);
                    let label = format!(
                        "{}::vwt.{name}",
                        vwt.type_name.as_deref().unwrap_or("Value")
                    );
                    swift_slots.insert(slot_va, (label, vwt.address, off, *target_va));
                }
            }
        }
        Self {
            analysis,
            points,
            swift_slots,
        }
    }

    fn method(&self, address: u64) -> Option<(&str, u64, u64)> {
        if let Some((label, table_base, _, impl_va)) = self.swift_slots.get(&address) {
            return Some((label.as_str(), *table_base, *impl_va));
        }
        let (&point, table) = self.points.range(..=address).next_back()?;
        let (class, table) = table.as_ref()?;
        let section = self.analysis.layout.section(address)?;
        if !is_readonly_or_relro(&self.analysis.layout, section) {
            return None;
        }
        let offset = address - point;
        let slot = table.slots.iter().find(|slot| slot.offset == offset)?;
        let target = slot.target.or_else(|| {
            self.analysis
                .layout
                .elf_relative_targets
                .get(&address)
                .copied()
                .filter(|&t| {
                    self.analysis
                        .layout
                        .section(t)
                        .is_some_and(|s| s.executable)
                        && self.analysis.function(t).is_some_and(|f| f.start == t)
                })
        })?;
        Some((class, point, target))
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum Value {
    Integer(u64),
    Stack(i64),
    Receiver,
    Method { slot: u64, target: u64 },
}

impl Value {
    fn address(self) -> Option<u64> {
        match self {
            Self::Integer(address)
            | Self::Method {
                target: address, ..
            } => Some(address),
            _ => None,
        }
    }
}

pub(crate) fn resolve(
    tables: &Tables<'_>,
    function: &Function,
    code: &mut ZirFunction,
    receiver_register: Option<&str>,
    context: Option<Receiver>,
) -> Evidence {
    let mut evidence = Evidence::default();
    let word = u16::from(code.architecture.bits() / 8).max(4);
    let stack_register = match code.architecture {
        Architecture::X86 => "esp",
        Architecture::X86_64 => "rsp",
        _ => "sp",
    };
    let stack_key = VarNode::reg(stack_register, word).base_key();
    let receiver_key = receiver_register.map(|reg| VarNode::reg(reg, word).base_key());
    let is_entry = |address| {
        tables
            .analysis
            .function(address)
            .is_some_and(|f| f.start == address)
    };
    let is_tail_target = |source, target| {
        (is_entry(target) || tables.analysis.display_name(target).is_some())
            && (tables.analysis.layout.format != "PE"
                || !pe_shared_runtime_frame(
                    &tables.analysis.bytes,
                    &tables.analysis.layout,
                    source,
                    target,
                ))
    };
    let mut initial = State::default();
    initial.values.insert(stack_key, Value::Stack(0));
    if context.is_some()
        && let Some(key) = receiver_key
    {
        initial.values.insert(key, Value::Receiver);
        initial.receiver_live = true;
    }
    let incoming = if code.blocks.len() > 1
        && (!tables.points.is_empty()
            || !tables.swift_slots.is_empty()
            || code
                .blocks
                .iter()
                .any(|block| block.insns.iter().any(|insn| insn.op == Op::CallInd)))
    {
        propagate(code, &initial, tables, context, word)
    } else {
        Vec::new()
    };
    for block in &mut code.blocks {
        let mut state = incoming
            .get(block.id)
            .and_then(Clone::clone)
            .unwrap_or_else(|| {
                if block.id == code.entry && block.predecessors.is_empty() {
                    initial.clone()
                } else {
                    State::default()
                }
            });
        for instruction in &mut block.insns {
            let value_of = |value| state.value_of(value, word);
            if instruction.op == Op::CallInd
                && let Some(value) = instruction.inputs.first().and_then(value_of)
                && let Some(address) = value.address().filter(|&address| is_entry(address))
            {
                instruction.op = Op::Call;
                instruction.inputs[0] = VarNode::constant(address, word);
                instruction.note = Some("resolved indirect call".into());
                if let Value::Method { slot, target } = value
                    && let Some((class, vtable, _)) = tables.method(slot)
                {
                    instruction.note = Some("resolved virtual call".into());
                    evidence.virtual_calls.push(VirtualCall {
                        address: instruction.address,
                        enclosing_function: function.start,
                        target,
                        class: class.to_owned(),
                        vtable,
                        slot: slot - vtable,
                        via: context.map(|context| context.call_site),
                    });
                }
            }
            if (instruction.op == Op::Call
                || (instruction.op == Op::Branch && block.successors.is_empty()))
                && let Some(receiver_key) = receiver_key
                && let Some(target) = instruction.inputs.first().filter(|input| {
                    input.space == Space::Constant
                        && if instruction.op == Op::Branch {
                            is_tail_target(instruction.address, input.offset)
                        } else {
                            is_entry(input.offset)
                        }
                })
            {
                let vtable = match state.values.get(&receiver_key) {
                    Some(Value::Receiver) if state.receiver_live => context.map(|fact| fact.vtable),
                    Some(Value::Stack(offset)) if matches!(state.values.get(&stack_key), Some(Value::Stack(sp)) if offset >= sp) => {
                        state.stack.get(offset).and_then(|(width, value)| {
                            value.address().filter(|vtable| {
                                *width == word
                                    && tables.points.get(vtable).is_some_and(Option::is_some)
                            })
                        })
                    }
                    _ => None,
                };
                if let Some(vtable) = vtable {
                    evidence.receivers.push(Receiver {
                        target: target.offset,
                        call_site: context.map_or(instruction.address, |fact| fact.call_site),
                        vtable,
                    });
                }
            }
            state.step(instruction, tables, context, word);
        }
        if block.successors.is_empty()
            && let Some(last) = block.insns.last_mut()
        {
            if last.op == Op::Branch
                && let Some(address) = last.inputs.first().map(|input| input.offset)
                && !(function.start..function.end).contains(&address)
                && is_tail_target(last.address, address)
            {
                let result = return_reg(code.architecture);
                last.op = Op::Call;
                last.output = Some(result.clone());
                last.note = Some("tail call".into());
                let address = last.address;
                block.insns.push(ZirInsn {
                    address,
                    op: Op::Return,
                    output: None,
                    inputs: vec![result],
                    note: None,
                });
            } else if last.op == Op::BranchInd
                && code.architecture != zeus_core::arch::Architecture::Wasm
            {
                let result = return_reg(code.architecture);
                last.op = Op::CallInd;
                last.output = Some(result.clone());
                last.note = Some("tail call".into());
                let address = last.address;
                block.insns.push(ZirInsn {
                    address,
                    op: Op::Return,
                    output: None,
                    inputs: vec![result],
                    note: None,
                });
            }
        }
    }
    evidence
}

#[derive(Clone, Default)]
struct State {
    values: BTreeMap<(Space, u64), Value>,
    stack: BTreeMap<i64, (u16, Value)>,
    receiver_live: bool,
}

impl State {
    fn value_of(&self, value: &VarNode, word: u16) -> Option<Value> {
        match value.space {
            Space::Constant if (1..=8).contains(&value.size) => Some(Value::Integer(
                value.offset & (u64::MAX >> (64 - value.size * 8)),
            )),
            Space::Stack => Some(Value::Stack(value.offset as i64)),
            Space::Register | Space::Temp if value.size == word => {
                self.values.get(&value.base_key()).copied()
            }
            _ => None,
        }
    }

    fn intersect(&mut self, other: &Self) -> bool {
        let before = (self.values.len(), self.stack.len(), self.receiver_live);
        self.values
            .retain(|key, value| other.values.get(key) == Some(value));
        self.stack
            .retain(|key, value| other.stack.get(key) == Some(value));
        self.receiver_live &= other.receiver_live;
        before != (self.values.len(), self.stack.len(), self.receiver_live)
    }

    fn step(
        &mut self,
        instruction: &ZirInsn,
        tables: &Tables<'_>,
        context: Option<Receiver>,
        word: u16,
    ) {
        if matches!(
            instruction.op,
            Op::Unimplemented | Op::Opaque | Op::Call | Op::CallInd
        ) {
            self.values.clear();
            self.stack.clear();
            self.receiver_live = false;
            return;
        }
        if instruction.op == Op::Store
            && let [dest, source] = instruction.inputs.as_slice()
        {
            if let Some(Value::Stack(offset)) = self.value_of(dest, word) {
                let end = i128::from(offset) + i128::from(source.size);
                self.stack.retain(|&start, (width, _)| {
                    i128::from(start) + i128::from(*width) <= i128::from(offset)
                        || i128::from(start) >= end
                });
                if source.size == word
                    && let Some(value) = self.value_of(source, word)
                {
                    self.stack.insert(offset, (word, value));
                }
                self.receiver_live &= end <= 0;
            } else {
                self.stack.clear();
                self.receiver_live = false;
            }
        }
        let Some(output) = &instruction.output else {
            return;
        };
        let value_of = |value| self.value_of(value, word);
        let value = match (instruction.op, instruction.inputs.as_slice()) {
            (Op::Copy, [source])
                if matches!(instruction.note.as_deref(), None | Some("addr_of")) =>
            {
                if source.space == Space::Stack && instruction.note.as_deref() != Some("addr_of") {
                    None
                } else {
                    value_of(source)
                }
            }
            (op @ (Op::Add | Op::Sub), [a, b]) => arithmetic(op, value_of(a), value_of(b)),
            (Op::Load, [pointer]) => match value_of(pointer) {
                Some(Value::Stack(offset)) => self
                    .stack
                    .get(&offset)
                    .filter(|(size, _)| *size == output.size)
                    .map(|(_, value)| *value),
                Some(Value::Integer(slot)) => tables
                    .method(slot)
                    .map(|(_, _, target)| Value::Method { slot, target }),
                Some(Value::Receiver) if self.receiver_live => {
                    context.map(|ctx| Value::Integer(ctx.vtable))
                }
                _ => None,
            },
            _ => None,
        };
        if let Some(value) = value.filter(|_| output.size == word) {
            self.values.insert(output.base_key(), value);
        } else {
            self.values.remove(&output.base_key());
        }
    }
}

fn propagate(
    code: &ZirFunction,
    initial: &State,
    tables: &Tables<'_>,
    context: Option<Receiver>,
    word: u16,
) -> Vec<Option<State>> {
    let mut incoming = vec![None; code.blocks.len()];
    incoming[code.entry] = Some(initial.clone());
    let mut pending = VecDeque::from([code.entry]);
    let mut budget = 128_000usize;
    while let Some(id) = pending.pop_front() {
        let block = &code.blocks[id];
        if block.insns.len() > budget {
            // Leaving the input states empty retains the original block-local proof.
            return Vec::new();
        }
        budget -= block.insns.len();
        let mut state = incoming[id].clone().expect("queued block has an input");
        for insn in &block.insns {
            state.step(insn, tables, context, word);
        }
        for &successor in &block.successors {
            let Some(next) = incoming.get_mut(successor) else {
                continue;
            };
            let changed = if let Some(next) = next {
                next.intersect(&state)
            } else {
                *next = Some(state.clone());
                true
            };
            if changed {
                pending.push_back(successor);
            }
        }
    }
    incoming
}

fn arithmetic(op: Op, left: Option<Value>, right: Option<Value>) -> Option<Value> {
    let Value::Integer(delta) = right? else {
        return None;
    };
    match left? {
        Value::Integer(base) => {
            let value = if op == Op::Add {
                base.checked_add(delta)
            } else {
                base.checked_sub(delta)
            };
            value.map(Value::Integer)
        }
        Value::Stack(base) => {
            let delta = i64::try_from(delta).ok()?;
            let offset = if op == Op::Add {
                base.checked_add(delta)
            } else {
                base.checked_sub(delta)
            };
            offset.map(Value::Stack)
        }
        _ => None,
    }
}
