#![forbid(unsafe_code)]

use crate::analysis::{Analysis, Function, ReferenceKind};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_core::arch::{Architecture, Endian};
use zeus_ir::{
    Op, Space, VarNode, ZirBlock, ZirInsn,
    lift::lift_blocks,
    middle::{MemoryBlock, MemoryEffect, MemorySsa},
    range::{ValueRange, binary_range},
};
use zeus_types::abi::{default_convention, param_registers};

const BODY_LIMIT: usize = 4_096;
const CALL_DEPTH: u8 = 4;
const CONTEXTS_PER_FUNCTION: usize = 8;

type Register = (Space, u64);
type Values = BTreeMap<Register, ValueRange>;

#[derive(Default)]
pub(super) struct ScanStats {
    pub functions: usize,
    pub skipped: usize,
    pub contexts: usize,
    pub omitted_contexts: usize,
}

pub(super) struct Access<'a> {
    pub function: &'a Function,
    pub instruction: u64,
    pub range: ValueRange,
    pub width: u8,
    pub write: bool,
    pub caller_instruction: Option<u64>,
}

pub(super) fn scan(analysis: &Analysis, record: impl FnMut(Access<'_>)) -> ScanStats {
    scan_selected(analysis, None, record, |_, _, _| {})
}

#[derive(Clone, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub(crate) struct CallSiteArguments {
    pub address: u64,
    pub target: u64,
    pub arguments: Vec<Option<u64>>,
    pub tricore_data_arguments: Vec<Option<u64>>,
}

pub(crate) fn calibration_call_sites(
    analysis: &Analysis,
    targets: &BTreeSet<u64>,
) -> BTreeSet<CallSiteArguments> {
    // Include the callers of callers so a startup-established SDA base can
    // reach the interpolation caller through a validated call context.
    let mut selected = BTreeSet::new();
    let mut layer = targets.clone();
    for _ in 0..=CALL_DEPTH {
        let mut parents = BTreeSet::new();
        for target in layer {
            if let Ok(incoming) = analysis.query_references(true, target..=target) {
                for call in incoming
                    .iter()
                    .filter(|item| item.kind == ReferenceKind::Call)
                {
                    if let Some(caller) = analysis.function(call.from)
                        && selected.insert(caller.start)
                    {
                        parents.insert(caller.start);
                    }
                }
            }
        }
        layer = parents;
    }
    let mut sites = BTreeSet::new();
    let mut collect = |address, target, values: &Values| {
        if !targets.contains(&target) {
            return;
        }
        let arch = analysis.layout.architecture_at(address);
        let names = param_registers(default_convention(arch, analysis.layout.format));
        let values_for = |registers: &[&str]| {
            registers
                .iter()
                .map(|name| {
                    let key = VarNode::reg(*name, u16::from(arch.bits()) / 8).base_key();
                    values.get(&key).and_then(|range| range.singleton())
                })
                .collect::<Vec<_>>()
        };
        let (arguments, tricore_data_arguments) = if arch == Architecture::TriCore {
            (values_for(&["a4", "a5", "a6", "a7"]), values_for(names))
        } else {
            (values_for(names), Vec::new())
        };
        sites.insert(CallSiteArguments {
            address,
            target,
            arguments,
            tricore_data_arguments,
        });
    };
    scan_selected(analysis, Some(&selected), |_| {}, &mut collect);
    sites
}

fn scan_selected(
    analysis: &Analysis,
    selected: Option<&BTreeSet<u64>>,
    mut record: impl FnMut(Access<'_>),
    mut observe_call: impl FnMut(u64, u64, &Values),
) -> ScanStats {
    let mut stats = ScanStats::default();
    let mut seen = BTreeMap::<u64, BTreeSet<Values>>::new();
    let mut pending = VecDeque::new();
    for function in &analysis.functions {
        if selected.is_some_and(|callers| !callers.contains(&function.start)) {
            continue;
        }
        if analysis
            .layout
            .section(function.start)
            .is_some_and(|section| {
                section.group == "TriCore Mirror"
                    && analysis
                        .layout
                        .function_starts
                        .binary_search(&function.start)
                        .is_err()
            })
        {
            continue;
        }
        let mut current = Context {
            function,
            arguments: Values::new(),
            caller: None,
            depth: 0,
            preserve_sda: selected.is_some(),
        };
        loop {
            let mut call = |address, target, arguments| {
                observe_call(address, target, &arguments);
                if selected.is_some_and(|callers| !callers.contains(&target)) {
                    return;
                }
                let Some(function) = analysis.function(target).filter(|f| f.start == target) else {
                    return;
                };
                let entries = seen.entry(target).or_default();
                if entries.contains(&arguments) {
                    return;
                }
                if current.depth >= CALL_DEPTH || entries.len() >= CONTEXTS_PER_FUNCTION {
                    stats.omitted_contexts += 1;
                    return;
                }
                entries.insert(arguments.clone());
                pending.push_back(Context {
                    function,
                    arguments,
                    caller: Some(address),
                    depth: current.depth + 1,
                    preserve_sda: current.preserve_sda,
                });
            };
            if scan_function(analysis, &current, &mut record, &mut call) {
                if current.depth == 0 {
                    stats.functions += 1;
                } else {
                    stats.contexts += 1;
                }
            } else {
                stats.skipped += 1;
            }
            let Some(next) = pending.pop_front() else {
                break;
            };
            current = next;
        }
    }
    stats
}

struct Context<'a> {
    function: &'a Function,
    arguments: Values,
    caller: Option<u64>,
    depth: u8,
    preserve_sda: bool,
}

#[derive(Clone, Default)]
struct Facts {
    values: Values,
    stack: BTreeMap<(i64, u16), ValueRange>,
}

impl Facts {
    fn read(&self, value: &VarNode) -> ValueRange {
        if value.space == Space::Constant {
            return ValueRange::exact(value.offset).as_width(value.size);
        }
        self.values.get(&value.base_key()).copied().map_or_else(
            || ValueRange::full(value.size),
            |range| range.as_width(value.size),
        )
    }

    fn merge(&mut self, other: &Self) -> bool {
        let before = self.values.len() + self.stack.len();
        // Keep only facts shared by all incoming paths. In particular, a loop
        // can invalidate a fact but cannot repeatedly expand its bounds.
        self.values
            .retain(|key, value| other.values.get(key) == Some(value));
        self.stack
            .retain(|key, value| other.stack.get(key) == Some(value));
        before != self.values.len() + self.stack.len()
    }
}

fn scan_function(
    analysis: &Analysis,
    context: &Context<'_>,
    record: &mut impl FnMut(Access<'_>),
    call: &mut impl FnMut(u64, u64, Values),
) -> bool {
    let Ok(body) = analysis.function_body(context.function, BODY_LIMIT) else {
        return false;
    };
    let architecture = analysis.layout.architecture_at(context.function.start);
    let function = lift_blocks(
        &context.function.name,
        architecture,
        &body.graph.native_blocks(&body.instructions),
    );
    let memory = MemorySsa::build(&function);
    if memory.blocks.is_empty() {
        return false;
    }
    let mut by_id = vec![None; function.blocks.len()];
    for block in &memory.blocks {
        by_id[block.id] = Some(block);
    }
    let mut incoming = vec![None; function.blocks.len()];
    incoming[function.entry] = Some(Facts {
        values: context.arguments.clone(),
        stack: BTreeMap::new(),
    });
    let mut queue = VecDeque::from([function.entry]);
    while let Some(id) = queue.pop_front() {
        let block = &function.blocks[id];
        let mut facts = incoming[id].as_ref().expect("queued block").clone();
        walk(
            analysis,
            block,
            by_id[id].expect("reachable block"),
            &mut facts,
            context.preserve_sda,
            |_, _, _| {},
            |_, _, _| {},
        );
        for &successor in &block.successors {
            if let Some(entry) = &mut incoming[successor] {
                if !entry.merge(&facts) {
                    continue;
                }
            } else {
                incoming[successor] = Some(facts.clone());
            }
            queue.push_back(successor);
        }
    }

    // Replay only after the predecessor facts converge. A transient value on
    // the first path reaching a join cannot become an evidence record.
    for (block, entry) in function.blocks.iter().zip(incoming) {
        let Some(mut facts) = entry else { continue };
        walk(
            analysis,
            block,
            by_id[block.id].expect("reachable block"),
            &mut facts,
            context.preserve_sda,
            |instruction, range, (width, write)| {
                record(Access {
                    function: context.function,
                    instruction,
                    range,
                    width,
                    write,
                    caller_instruction: context.caller,
                });
            },
            &mut *call,
        );
    }
    true
}

fn walk(
    analysis: &Analysis,
    block: &ZirBlock,
    memory: &MemoryBlock,
    facts: &mut Facts,
    preserve_sda: bool,
    mut access: impl FnMut(u64, ValueRange, (u8, bool)),
    mut call: impl FnMut(u64, u64, Values),
) {
    let mut effects = memory.accesses.iter().peekable();
    let mut last_address = block.insns.first().map(|insn| insn.address);
    for (index, insn) in block.insns.iter().enumerate() {
        if last_address != Some(insn.address) {
            facts.values.retain(|&(space, _), _| space != Space::Temp);
            last_address = Some(insn.address);
        }
        let effect = effects.next_if(|effect| effect.lifted_instruction == index);
        let value = match effect.map(|effect| effect.effect) {
            Some(MemoryEffect::Load {
                lifted_bytes: Some(width),
                ..
            }) => {
                let operand = &insn.inputs[0];
                if operand.space == Space::Stack {
                    facts.stack.get(&(operand.offset as i64, width)).copied()
                } else {
                    let range = address_range(facts, operand);
                    if let Ok(width) = u8::try_from(width)
                        && (1..=8).contains(&width)
                    {
                        access(insn.address, range, (width, false));
                    }
                    range
                        .singleton()
                        .and_then(|address| immutable_word(analysis, address, width))
                }
            }
            Some(MemoryEffect::Store {
                lifted_bytes: Some(width),
                ..
            }) => {
                let operand = &insn.inputs[0];
                if operand.space == Space::Stack {
                    let offset = operand.offset as i64;
                    let end = offset.saturating_add(i64::from(width));
                    facts.stack.retain(|&(other, bytes), _| {
                        other >= end || other.saturating_add(i64::from(bytes)) <= offset
                    });
                    let value = facts.read(&insn.inputs[1]);
                    if value != ValueRange::full(width) {
                        facts.stack.insert((offset, width), value);
                    }
                } else {
                    if let Ok(width) = u8::try_from(width)
                        && (1..=8).contains(&width)
                    {
                        access(insn.address, address_range(facts, operand), (width, true));
                    }
                    facts.stack.clear();
                }
                None
            }
            Some(MemoryEffect::Call { .. }) => {
                let architecture = analysis.layout.architecture_at(insn.address);
                if let Some(mut target) = insn
                    .inputs
                    .first()
                    .and_then(|node| facts.read(node).singleton())
                {
                    if matches!(architecture, Architecture::Thumb | Architecture::Arm) {
                        target &= !1;
                    }
                    let arguments = call_arguments(analysis, architecture, facts, preserve_sda);
                    if !arguments.is_empty() {
                        call(insn.address, target, arguments);
                    }
                }
                // Calls and opaque instructions have no register or memory
                // preservation guarantee in this pass.
                *facts = Facts::default();
                None
            }
            Some(MemoryEffect::Unlifted) | None
                if insn.op == Op::CallOther
                    && insn.note.as_deref() == Some("pcodeop:tricore_save_upper") =>
            {
                // TriCore CALL saves the upper context before transferring
                // control. The saved argument registers still reach the call.
                None
            }
            Some(MemoryEffect::Unlifted) | None
                if insn.op == Op::CallOther || insn.op == Op::Unimplemented =>
            {
                *facts = Facts::default();
                None
            }
            _ => scalar(insn, facts),
        };
        if let Some(output) = &insn.output {
            facts.values.remove(&output.base_key());
            if let Some(value) = value.filter(|value| *value != ValueRange::full(output.size)) {
                facts.values.insert(output.base_key(), value);
            }
        }
    }
}

fn call_arguments(
    analysis: &Analysis,
    architecture: Architecture,
    facts: &Facts,
    preserve_sda: bool,
) -> Values {
    let register_names = param_registers(default_convention(architecture, analysis.layout.format));
    // The TriCore EABI has a separate bank for pointer arguments.
    let address_arguments: &[&str] = if architecture == Architecture::TriCore {
        &["a4", "a5", "a6", "a7"]
    } else {
        &[]
    };
    let sda: &[&str] = if preserve_sda {
        match architecture {
            Architecture::TriCore => &["a0", "a1", "a8", "a9"],
            Architecture::PowerPc32 | Architecture::PowerPcVle => &["r2", "r13"],
            Architecture::Rh850 => &["r4", "r5", "r30"],
            _ => &[],
        }
    } else {
        &[]
    };
    let width = u16::from(architecture.bits()) / 8;
    register_names
        .iter()
        .chain(address_arguments)
        .chain(sda)
        .filter_map(|name| {
            let key = VarNode::reg(*name, width).base_key();
            facts.values.get(&key).map(|&value| (key, value))
        })
        .collect()
}

fn scalar(insn: &ZirInsn, facts: &Facts) -> Option<ValueRange> {
    let width = insn.output.as_ref()?.size;
    if !(1..=8).contains(&width) {
        return None;
    }
    let input = |i| insn.inputs.get(i).map(|node| facts.read(node));
    let first = input(0)?;
    let value = match insn.op {
        Op::Copy if insn.note.as_deref() != Some("addr_of") => first,
        Op::ZExt | Op::Trunc => first,
        Op::SExt => {
            let shift = 64_u32.checked_sub(u32::from(insn.inputs[0].size) * 8)?;
            let value = first.singleton()?;
            ValueRange::exact((((value << shift) as i64) >> shift) as u64)
        }
        Op::Neg => ValueRange::exact(first.singleton()?.wrapping_neg()),
        Op::Not => ValueRange::exact(!first.singleton()?),
        Op::Select => match first.singleton() {
            Some(0) => input(2)?,
            Some(_) => input(1)?,
            None => input(1)?.join(input(2)?),
        },
        Op::Add | Op::Sub | Op::Mul | Op::And | Op::Or | Op::Xor | Op::Shl | Op::LShr => {
            binary_range(insn.op, width, first, input(1)?)
        }
        _ => return None,
    };
    Some(value.as_width(width))
}

fn address_range(facts: &Facts, operand: &VarNode) -> ValueRange {
    if operand.space == Space::Ram {
        ValueRange::exact(operand.offset)
    } else {
        facts.read(operand)
    }
}

fn immutable_word(analysis: &Analysis, address: u64, width: u16) -> Option<ValueRange> {
    if !(1..=8).contains(&width) {
        return None;
    }
    let last = address.checked_add(u64::from(width) - 1)?;
    let section = analysis.layout.section(address)?;
    if section.writable
        || !section.contains_file_address(last)
        || analysis.layout.banks.iter().any(|bank| {
            bank.redirects_tricore_data()
                && bank.virtual_base <= last
                && address < bank.virtual_base.saturating_add(bank.size)
        })
    {
        return None;
    }
    let payload = &analysis.bytes[analysis.layout.slice.clone()];
    let offset = usize::try_from(address - section.address).ok()?;
    let width = usize::from(width);
    let bytes = section
        .bytes(payload)
        .get(offset..offset.checked_add(width)?)?;
    let mut word = [0; 8];
    let value = match analysis.layout.endian {
        Endian::Little => {
            word[..width].copy_from_slice(bytes);
            u64::from_le_bytes(word)
        }
        Endian::Big => {
            word[8 - width..].copy_from_slice(bytes);
            u64::from_be_bytes(word)
        }
    };
    Some(ValueRange::exact(value))
}
