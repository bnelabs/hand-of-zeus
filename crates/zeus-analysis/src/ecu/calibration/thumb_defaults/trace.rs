#![forbid(unsafe_code)]

use crate::{Analysis, analysis::ReferenceKind, ecu_workspace::ipc_values::immutable_word};
use std::{collections::BTreeMap, ops::Range, rc::Rc};
use zeus_arch::decode::{Flow, Instruction};
use zeus_core::arch::Endian;
use zeus_firmware::automotive::A2lDataType;
use zeus_ir::{
    Op, Space, VarNode, ZirInsn, arm64::Condition, lift::lift_thumb_instruction,
    opt::evaluate_scalar,
};

const MAX_ROOT_ROWS: usize = 4096;
const MAX_CALLEE_BYTES: u64 = 768;
const MAX_LOOP_ROWS: usize = 200;
const MAX_REPLAY_STEPS: usize = 30_000;
const MAX_ROOT_STEPS: usize = 100_000;
const MAX_CALL_DEPTH: usize = 4;
const FRAME_BYTES: u64 = 4096;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(super) struct Origin {
    pub address: u64,
    pub datatype: A2lDataType,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
struct Word {
    bits: u64,
    known: u64,
    origin: Option<Origin>,
}

impl Word {
    fn constant(bits: u64) -> Self {
        Self {
            bits,
            known: u64::MAX,
            origin: None,
        }
    }

    fn exact(self, size: u16) -> Option<u64> {
        let mask = width_mask(size);
        (self.known & mask == mask).then_some(self.bits & mask)
    }
}

#[derive(Clone, Copy, Debug)]
pub(super) struct Write {
    pub pc: u64,
    pub address: u64,
    pub width: u16,
    pub bits: Option<u64>,
    pub source: Option<Origin>,
}

#[derive(Default)]
pub(super) struct Trace {
    pub writes: Vec<Write>,
    pub latches: BTreeMap<u64, Vec<usize>>,
    reads: Vec<u64>,
}

impl Trace {
    fn append(&mut self, mut other: Self) {
        let base = self.writes.len();
        for (pc, indices) in other.latches {
            self.latches
                .entry(pc)
                .or_default()
                .extend(indices.into_iter().map(|i| base + i));
        }
        self.writes.append(&mut other.writes);
    }
}

#[derive(Clone, Default)]
struct State {
    regs: BTreeMap<u64, Word>,
    stack: BTreeMap<u64, (u16, Word)>,
}

impl State {
    fn join(&mut self, other: &Self) {
        self.regs
            .retain(|key, value| other.regs.get(key) == Some(value));
        self.stack
            .retain(|key, value| other.stack.get(key) == Some(value));
    }

    fn register(&self, name: &str) -> Option<u64> {
        self.regs.get(&VarNode::reg(name, 4).offset)?.exact(4)
    }

    fn forget_call(&mut self) {
        self.regs
            .retain(|key, _| PRESERVED_KEYS.with(|keys| keys.contains(key)));
        self.stack.clear();
    }
}

thread_local! {
    static PRESERVED_KEYS: Vec<u64> = ["r4", "r5", "r6", "r7", "r8", "r9", "r10", "r11", "sp"]
        .into_iter().map(|name| VarNode::reg(name, 4).offset)
        .chain((16..32).map(|index| VarNode::reg(format!("s{index}"), 4).offset)).collect();
}

#[derive(Clone, Copy)]
pub(super) struct Call {
    pub owner: u64,
    pub pc: u64,
    pub target: u64,
    pub args: [Option<u64>; 4],
}

pub(super) struct Probe {
    pub result: Option<f32>,
    pub reads: Vec<u64>,
}

enum Edge {
    Linear,
    Branch(Option<bool>),
    Return,
}

pub(super) struct Tracer<'a> {
    image: &'a Analysis,
    stack: Range<u64>,
    ops: BTreeMap<u64, Rc<[ZirInsn]>>,
    probe: BTreeMap<u64, u8>,
}

impl<'a> Tracer<'a> {
    pub fn new(image: &'a Analysis) -> Option<Self> {
        // Place the analysis-only frame in an unmapped interval. Firmware
        // memory, peripheral state, and the input bytes are never modified.
        let stack = (0x1_0000..0xffff_0000)
            .step_by(0x1_0000)
            .find_map(|start| {
                let span = start..start + FRAME_BYTES;
                image
                    .layout
                    .sections
                    .iter()
                    .all(|section| {
                        section.address >= span.end
                            || section.address.saturating_add(section.size) <= span.start
                    })
                    .then_some(span)
            })?;
        Some(Self {
            image,
            stack,
            ops: BTreeMap::new(),
            probe: BTreeMap::new(),
        })
    }

    pub fn backing_pointer(&self, row: &Instruction) -> Option<u64> {
        if !matches!(row.mnemonic.as_str(), "ldr" | "ldr.w") {
            return None;
        }
        let address = row.data_target?;
        self.immutable(address, 4)
    }

    pub fn storage(&self, address: u64) -> Option<bool> {
        let section = self.image.layout.section(address)?;
        (!section.executable).then_some(section.writable)
    }

    pub fn probe_lookup(
        &mut self,
        call: Call,
        inputs: [f32; 2],
        memory: &[(u64, &[u8])],
    ) -> Option<Probe> {
        self.ops.clear();
        self.probe.clear();
        for &(address, bytes) in memory {
            self.probe.extend(
                bytes
                    .iter()
                    .enumerate()
                    .map(|(i, &byte)| (address + i as u64, byte)),
            );
        }
        let mut state = State::default();
        for (name, value) in ["r0", "r1", "r2", "r3"].into_iter().zip(call.args) {
            if let Some(bits) = value {
                state
                    .regs
                    .insert(VarNode::reg(name, 4).offset, Word::constant(bits));
            }
        }
        state
            .regs
            .insert(VarNode::reg("sp", 4).offset, Word::constant(self.stack.end));
        for (name, input) in ["s0", "s1"].into_iter().zip(inputs) {
            state.regs.insert(
                VarNode::reg(name, 4).offset,
                Word::constant(u64::from(input.to_bits())),
            );
        }
        let mut trace = Trace::default();
        let mut budget = MAX_REPLAY_STEPS;
        let result = self.call(call.target, &mut state, &mut trace, &mut budget, 1);
        self.probe.clear();
        if !trace.writes.is_empty() {
            return None;
        }
        let result = result
            .and_then(|_| state.register("s0"))
            .map(|bits| f32::from_bits(bits as u32))
            .filter(|value| value.is_finite());
        Some(Probe {
            result,
            reads: trace.reads,
        })
    }

    pub fn root(
        &mut self,
        rows: &[Instruction],
        track_writes: bool,
        mut observe: impl FnMut(Trace),
        mut call: impl FnMut(Call),
    ) {
        if rows.is_empty() || rows.len() > MAX_ROOT_ROWS {
            return;
        }
        self.ops.clear();
        let mut initial = State::default();
        initial
            .regs
            .insert(VarNode::reg("sp", 4).offset, Word::constant(self.stack.end));
        let mut pending = BTreeMap::from([(0, initial)]);
        let mut loop_headers = BTreeMap::<_, usize>::new();
        for (index, row) in rows.iter().enumerate() {
            if row.flow == Flow::Conditional
                && let Some(target) = row.target.filter(|&t| t <= row.address)
            {
                loop_headers
                    .entry(target)
                    .and_modify(|end| *end = (*end).max(index))
                    .or_insert(index);
            }
        }
        let mut budget = MAX_ROOT_STEPS;
        let mut log = Trace::default();
        let mut previous = None;
        let mut revisits = BTreeMap::<(usize, usize), u8>::new();
        while let Some((index, mut state)) = pending.pop_first() {
            if budget == 0 {
                break;
            }
            budget -= 1;
            let row = &rows[index];
            if previous != Some(row.address) && !log.writes.is_empty() {
                observe(std::mem::take(&mut log));
            }
            let mut queue = |next: Option<u64>, state: State| {
                let Some(at) = next.and_then(|address| row_index(rows, address)) else {
                    return;
                };
                if at <= index {
                    // A cold path can set the induction state and branch
                    // back into the main initializer. Natural conditional
                    // loops are handled separately with an exact replay.
                    if row.flow != Flow::Jump {
                        return;
                    }
                    let visits = revisits.entry((index, at)).or_default();
                    if *visits >= 4 {
                        return;
                    }
                    *visits += 1;
                }
                pending
                    .entry(at)
                    .and_modify(|known| known.join(&state))
                    .or_insert(state);
            };
            let next = row.address + u64::from(row.size);
            previous = None;
            if let Some(&end) = loop_headers.get(&row.address) {
                let after = rows[end].address + u64::from(rows[end].size);
                let loop_rows = &rows[index..=end];
                let mut replay = state.clone();
                let mut traced = Trace::default();
                let mut allowance = MAX_REPLAY_STEPS;
                if track_writes
                    && loop_rows.len() <= MAX_LOOP_ROWS
                    && self
                        .run(
                            loop_rows,
                            Some(after),
                            &mut replay,
                            &mut traced,
                            &mut allowance,
                            0,
                        )
                        .is_some()
                {
                    log.append(traced);
                    previous = Some(after);
                    queue(Some(after), replay);
                    continue;
                }
                if track_writes {
                    // Unknown loops may overwrite locals. Forget their written
                    // registers before continuing at the loop's fallthrough.
                    for item in loop_rows {
                        if item.flow == Flow::Call {
                            state.forget_call();
                        }
                        for insn in self.lower(item).iter() {
                            if let Some(out) = &insn.output {
                                state.regs.remove(&out.offset);
                            }
                        }
                    }
                    state.stack.clear();
                    observe(std::mem::take(&mut log));
                    let entries = loop_rows.iter().filter_map(|item| {
                        matches!(item.flow, Flow::Conditional | Flow::Jump)
                            .then_some(item.target)
                            .flatten()
                            .filter(|&target| target >= after)
                    });
                    for target in entries.chain([after]) {
                        queue(Some(target), state.clone());
                    }
                    continue;
                }
            }

            if row.flow == Flow::Call {
                if let Some(target) = row.target {
                    call(Call {
                        owner: rows[0].address,
                        pc: row.address,
                        target,
                        args: ["r0", "r1", "r2", "r3"].map(|r| state.register(r)),
                    });
                }
                let mut replay = state.clone();
                let mut traced = Trace::default();
                let mut allowance = MAX_REPLAY_STEPS;
                if track_writes
                    && self.useful_call(&state)
                    && row.target.is_some_and(|target| {
                        self.call(target, &mut replay, &mut traced, &mut allowance, 1)
                            .is_some()
                    })
                {
                    state = replay;
                    if !log.writes.is_empty() {
                        observe(std::mem::take(&mut log));
                    }
                    if !traced.writes.is_empty() {
                        observe(traced);
                    }
                } else {
                    state.forget_call();
                    if !log.writes.is_empty() {
                        observe(std::mem::take(&mut log));
                    }
                }
                previous = Some(next);
                queue(Some(next), state);
                continue;
            }
            match self.step(row, &mut state, &mut log, false) {
                Some(Edge::Linear) => {
                    previous = Some(next);
                    queue(Some(next), state);
                }
                Some(Edge::Branch(choice)) => {
                    if choice != Some(false) {
                        if row.target.is_some() {
                            queue(row.target, state.clone());
                        } else {
                            for edge in self.image.outgoing(row.address, next) {
                                if edge.kind == ReferenceKind::Branch {
                                    queue(Some(edge.to), state.clone());
                                }
                            }
                        }
                    }
                    if row.flow == Flow::Conditional && choice != Some(true) {
                        queue(Some(next), state);
                    }
                }
                Some(Edge::Return) => {}
                None => {
                    // A known decoder gap is a barrier to a provenance proof.
                    let sp = state.register("sp");
                    state = State::default();
                    if let Some(sp) = sp {
                        state
                            .regs
                            .insert(VarNode::reg("sp", 4).offset, Word::constant(sp));
                    }
                    let it_slots = row
                        .mnemonic
                        .strip_prefix("it")
                        .filter(|tail| {
                            tail.len() <= 3 && tail.bytes().all(|c| matches!(c, b't' | b'e'))
                        })
                        .map_or(0, |tail| tail.len() + 1);
                    queue(
                        rows.get(index + it_slots + 1).map(|item| item.address),
                        state,
                    );
                }
            }
        }
        if !log.writes.is_empty() {
            observe(log);
        }
    }

    fn useful_call(&self, state: &State) -> bool {
        ["r0", "r1"]
            .into_iter()
            .filter_map(|reg| state.register(reg))
            .any(|ptr| self.storage(ptr).is_some() || self.stack.contains(&ptr))
            || state.register("s0").is_some()
    }

    fn call(
        &mut self,
        target: u64,
        state: &mut State,
        trace: &mut Trace,
        budget: &mut usize,
        depth: usize,
    ) -> Option<()> {
        if depth > MAX_CALL_DEPTH {
            return None;
        }
        let section = self
            .image
            .layout
            .section(target)
            .filter(|section| section.executable)?;
        let end = self
            .image
            .function(target)
            .filter(|f| f.start == target)
            .map_or_else(
                || section.address.saturating_add(section.backed_size() as u64),
                |f| f.end,
            )
            .min(target.saturating_add(MAX_CALLEE_BYTES));
        let rows = &self.image.instructions[self.image.instruction_range(target, end)];
        if rows.first()?.address != target {
            return None;
        }
        let sp = state.register("sp")?;
        self.run(rows, None, state, trace, budget, depth)?;
        (state.register("sp") == Some(sp)).then_some(())
    }

    fn run(
        &mut self,
        rows: &[Instruction],
        after: Option<u64>,
        state: &mut State,
        trace: &mut Trace,
        budget: &mut usize,
        depth: usize,
    ) -> Option<()> {
        let mut address = rows.first()?.address;
        let limit = budget.saturating_sub(MAX_REPLAY_STEPS);
        while *budget > limit {
            if after == Some(address) {
                return Some(());
            }
            if trace.writes.len() >= 4096 {
                return None;
            }
            *budget -= 1;
            let row = &rows[row_index(rows, address)?];
            let next = address + u64::from(row.size);
            if row.flow == Flow::Call {
                self.call(row.target?, state, trace, budget, depth + 1)?;
                address = next;
                continue;
            }
            match self.step(row, state, trace, true)? {
                Edge::Linear => address = next,
                Edge::Branch(choice) => {
                    let target = row.target?;
                    if row.flow == Flow::Conditional && target <= address {
                        trace
                            .latches
                            .entry(row.address)
                            .or_default()
                            .push(trace.writes.len());
                    }
                    address = if choice? { target } else { next };
                    if row.flow == Flow::Jump
                        && row_index(rows, address).is_none()
                        && after.is_none()
                    {
                        return self.call(target, state, trace, budget, depth + 1);
                    }
                }
                Edge::Return => return after.is_none().then_some(()),
            }
        }
        None
    }

    fn lower(&mut self, row: &Instruction) -> Rc<[ZirInsn]> {
        self.ops
            .entry(row.address)
            .or_insert_with(|| lift_thumb_instruction(row).into())
            .clone()
    }

    fn step(
        &mut self,
        row: &Instruction,
        state: &mut State,
        trace: &mut Trace,
        strict: bool,
    ) -> Option<Edge> {
        let mut temps = BTreeMap::new();
        let mut edge = Edge::Linear;
        for op in self.lower(row).iter() {
            let value = |node: &VarNode| match node.space {
                Space::Constant | Space::Ram => Some(Word::constant(node.offset)),
                Space::Register => state.regs.get(&node.offset).copied(),
                Space::Temp => temps.get(&node.offset).copied(),
                Space::Stack => None,
            };
            let output = match op.op {
                Op::Load => {
                    let width = op.output.as_ref()?.size;
                    let pointer = value(op.inputs.first()?).and_then(|word| word.exact(4));
                    if !self.probe.is_empty()
                        && let Some(address) =
                            pointer.filter(|address| self.probe.contains_key(address))
                    {
                        trace.reads.push(address);
                    }
                    pointer.and_then(|address| self.load(row, state, address, width))
                }
                Op::Store => {
                    let source = op.inputs.get(1)?;
                    let data = value(source);
                    let pointer = value(op.inputs.first()?).and_then(|word| word.exact(4));
                    if let Some(address) = pointer {
                        let end = address.checked_add(u64::from(source.size))?;
                        if self.stack.contains(&address) && end <= self.stack.end {
                            state.stack.retain(|&start, (width, _)| {
                                start >= end || start + u64::from(*width) <= address
                            });
                            if let Some(word) = data {
                                state.stack.insert(address, (source.size, word));
                            }
                        } else if self.storage(address) == Some(true)
                            && self.storage(end - 1) == Some(true)
                        {
                            trace.writes.push(Write {
                                pc: row.address,
                                address,
                                width: source.size,
                                bits: data.and_then(|w| w.exact(source.size)),
                                source: data.and_then(|w| w.origin),
                            });
                        } else if strict {
                            return None;
                        }
                    } else if strict {
                        return None;
                    }
                    continue;
                }
                Op::Branch | Op::BranchInd => {
                    edge = Edge::Branch(Some(true));
                    continue;
                }
                Op::CBranch => {
                    let cond = op.inputs.first()?;
                    edge = Edge::Branch(
                        value(cond)
                            .and_then(|word| word.exact(cond.size))
                            .map(|bits| bits != 0),
                    );
                    continue;
                }
                Op::Return => {
                    edge = Edge::Return;
                    continue;
                }
                Op::Nop => continue,
                Op::Unimplemented | Op::Opaque if strict || row.flow == Flow::Linear => {
                    return None;
                }
                Op::Unimplemented | Op::Opaque if row.flow == Flow::Jump => {
                    edge = Edge::Branch(None);
                    continue;
                }
                Op::CallOther if op.output.is_none() => return None,
                _ => evaluate(op, value),
            };
            if let Some(dst) = &op.output {
                let store = if dst.space == Space::Temp {
                    &mut temps
                } else {
                    &mut state.regs
                };
                if let Some(output) = output {
                    store.insert(dst.offset, output);
                } else {
                    store.remove(&dst.offset);
                }
            }
        }
        Some(edge)
    }

    fn immutable(&self, address: u64, width: u16) -> Option<u64> {
        immutable_word(self.image, address, width)?.singleton()
    }

    fn load(&self, row: &Instruction, state: &State, address: u64, width: u16) -> Option<Word> {
        if !(1..=8).contains(&width) {
            return None;
        }
        if self.stack.contains(&address) {
            let (&base, &(stored, mut word)) = state.stack.range(..=address).next_back()?;
            let displacement = u16::try_from(address - base).ok()?;
            let remaining = stored.checked_sub(displacement.checked_add(width)?)?;
            let shift = if self.image.layout.endian == Endian::Big {
                remaining
            } else {
                displacement
            };
            word.bits = (word.bits >> (shift * 8)) & (u64::MAX >> (64 - width * 8));
            word.known >>= shift * 8;
            return Some(word);
        }
        if let Some(&first) = self.probe.get(&address) {
            let mut bits = u64::from(first);
            for index in 1..width {
                bits |= u64::from(*self.probe.get(&(address + u64::from(index)))?) << (index * 8);
            }
            return Some(Word::constant(bits));
        }
        let bits = self.immutable(address, width)?;
        let origin = if row.data_target.is_some() || self.storage(address) != Some(false) {
            None
        } else {
            let datatype = match (row.mnemonic.as_str(), width) {
                (_, 1) if row.mnemonic.starts_with("ldrsb") => A2lDataType::I8,
                (_, 1) => A2lDataType::U8,
                (_, 2) if row.mnemonic.starts_with("ldrsh") => A2lDataType::I16,
                (_, 2) => A2lDataType::U16,
                (_, 4) if row.mnemonic.starts_with("vld") => A2lDataType::F32,
                (_, 4) => A2lDataType::U32,
                (_, 8) if row.mnemonic.starts_with("vld") => A2lDataType::F64,
                (_, 8) => A2lDataType::U64,
                _ => return None,
            };
            Some(Origin { address, datatype })
        };
        Some(Word {
            origin,
            ..Word::constant(bits)
        })
    }
}

fn row_index(rows: &[Instruction], address: u64) -> Option<usize> {
    rows.binary_search_by_key(&address, |row| row.address).ok()
}

fn evaluate(op: &ZirInsn, value: impl Fn(&VarNode) -> Option<Word>) -> Option<Word> {
    if op.op == Op::Select {
        let condition = value(op.inputs.first()?)?.exact(op.inputs[0].size)? != 0;
        return value(op.inputs.get(if condition { 1 } else { 2 })?);
    }
    if op.op == Op::Copy {
        return value(op.inputs.first()?);
    }
    if let Op::Arm64Condition(condition) = op.op {
        let flags = value(op.inputs.first()?)?;
        let required = condition_flags(condition);
        return (flags.known & required == required)
            .then(|| Word::constant(u64::from(condition.evaluate(flags.bits).unwrap_or(false))));
    }
    if matches!(op.op, Op::And | Op::Or) && op.inputs.len() == 2 {
        let unknown = Word {
            bits: 0,
            known: 0,
            origin: None,
        };
        let a = value(&op.inputs[0]).unwrap_or(unknown);
        let b = value(&op.inputs[1]).unwrap_or(unknown);
        if a.exact(op.inputs[0].size).is_none() || b.exact(op.inputs[1].size).is_none() {
            // Thumb logical flag writers can preserve unknown C/V while
            // defining N/Z. A branch that reads only Z can still be decided.
            let (a_one, a_zero) = (a.bits & a.known, !a.bits & a.known);
            let (b_one, b_zero) = (b.bits & b.known, !b.bits & b.known);
            let (one, zero) = if op.op == Op::And {
                (a_one & b_one, a_zero | b_zero)
            } else {
                (a_one | b_one, a_zero & b_zero)
            };
            return Some(Word {
                bits: one,
                known: one | zero,
                origin: None,
            });
        }
    }
    let mut bits = [0; 3];
    let mut origin = None;
    let mut shared_origin = true;
    for (index, input) in op.inputs.iter().enumerate() {
        let word = value(input)?;
        *bits.get_mut(index)? = word.exact(input.size)?;
        if word.origin.is_some() {
            shared_origin &= origin.is_none() || origin == word.origin;
            origin = word.origin;
        }
    }
    let result = evaluate_scalar(op, &bits[..op.inputs.len()])?;
    if let Some(mut orig) = origin.filter(|_| shared_origin) {
        if (op.op == Op::SExt
            || (op.op == Op::IntToFloat && op.note.as_deref() != Some("unsigned")))
            && op.inputs.first().is_some_and(|n| n.size <= 2)
        {
            orig.datatype = match orig.datatype {
                A2lDataType::U8 => A2lDataType::I8,
                A2lDataType::U16 => A2lDataType::I16,
                other => other,
            };
        }
        return Some(Word {
            origin: Some(orig),
            ..Word::constant(result)
        });
    }
    Some(Word::constant(result))
}

fn width_mask(bytes: u16) -> u64 {
    u64::MAX >> (64 - bytes.clamp(1, 8) * 8)
}

fn condition_flags(condition: Condition) -> u64 {
    match condition {
        Condition::Eq | Condition::Ne => 4,
        Condition::Hs | Condition::Lo => 2,
        Condition::Mi | Condition::Pl => 8,
        Condition::Vs | Condition::Vc => 1,
        Condition::Hi | Condition::Ls => 6,
        Condition::Ge | Condition::Lt => 9,
        Condition::Gt | Condition::Le => 13,
        Condition::Always => 0,
    }
}
