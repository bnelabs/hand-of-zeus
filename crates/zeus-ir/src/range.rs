//! Conservative unsigned intervals for native SSA values.

use crate::{Op, Space, VarNode, ZirFunction, ZirInsn};
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};

type Key = (Space, u64, u32);

fn key(value: &VarNode) -> Key {
    (value.space, value.offset, value.version)
}

#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct ValueRange {
    pub min: u64,
    pub max: u64,
}

impl ValueRange {
    pub fn exact(value: u64) -> Self {
        Self {
            min: value,
            max: value,
        }
    }

    pub fn full(bytes: u16) -> Self {
        Self {
            min: 0,
            max: mask(bytes),
        }
    }

    pub fn singleton(self) -> Option<u64> {
        (self.min == self.max).then_some(self.min)
    }

    pub fn join(self, other: Self) -> Self {
        Self {
            min: self.min.min(other.min),
            max: self.max.max(other.max),
        }
    }

    fn narrow(low: u128, high: u128, bytes: u16) -> Self {
        let cap = u128::from(mask(bytes));
        let modulus = cap + 1;
        if low / modulus == high / modulus {
            Self {
                min: (low & cap) as u64,
                max: (high & cap) as u64,
            }
        } else {
            Self::full(bytes)
        }
    }

    pub fn as_width(self, bytes: u16) -> Self {
        Self::narrow(u128::from(self.min), u128::from(self.max), bytes)
    }
}

fn mask(bytes: u16) -> u64 {
    u64::MAX >> (64 - u32::from(bytes.clamp(1, 8)) * 8)
}

#[derive(Clone, Debug, Serialize)]
pub struct CallRange {
    pub address: u64,
    pub target: u64,
    pub arguments: Vec<ValueRange>,
    pub result: ValueRange,
}

#[derive(Default)]
pub struct RangeResult {
    pub result: Option<ValueRange>,
    pub calls: Vec<CallRange>,
}

/// Use a caller-supplied summary for direct call instructions. Caller-clobbered
/// registers must already be represented as definitions in the function's SSA.
pub fn evaluate(
    function: &ZirFunction,
    arguments: &BTreeMap<u64, ValueRange>,
    mut call: impl FnMut(u64, &[ValueRange]) -> Option<ValueRange>,
) -> RangeResult {
    if !function.is_ssa
        || function.blocks.is_empty()
        || !function.blocks[function.entry].predecessors.is_empty()
    {
        return RangeResult::default();
    }
    let reachable = crate::ssa::compute_rpo(function);
    let instructions: Vec<_> = reachable
        .iter()
        .flat_map(|&id| &function.blocks[id].insns)
        .collect();
    if instructions
        .iter()
        .any(|insn| matches!(insn.op, Op::Unimplemented | Op::Opaque | Op::BranchInd))
        || reachable.iter().any(|&id| {
            let block = &function.blocks[id];
            if block.insns.last().is_some_and(|op| op.op == Op::CBranch) {
                block.successors.len() != 2
            } else {
                block.successors.is_empty()
                    && block.insns.last().is_none_or(|op| op.op != Op::Return)
            }
        })
    {
        return RangeResult::default();
    }
    let definitions = instructions
        .iter()
        .filter_map(|insn| {
            let output = insn.output.as_ref()?;
            (output.version != 0).then_some((key(output), *insn))
        })
        .collect();
    let mut environment = Evaluator {
        call: &mut call,
        definitions,
        arguments,
        memo: BTreeMap::new(),
        active: BTreeSet::new(),
        calls: Vec::new(),
    };
    let mut result: Option<ValueRange> = None;
    for insn in &instructions {
        if insn.op == Op::Return {
            let Some(value) = insn.inputs.first() else {
                return RangeResult::default();
            };
            let value = environment.read(value);
            result = Some(result.map_or(value, |old| old.join(value)));
        }
    }
    // A return can be independent of some call results. Keep evidence for those calls too.
    for insn in &instructions {
        if insn.op == Op::Call
            && let Some(output) = &insn.output
        {
            environment.read(output);
        }
    }
    environment
        .calls
        .sort_unstable_by_key(|value| value.address);
    RangeResult {
        result,
        calls: environment.calls,
    }
}

struct Evaluator<'a, F> {
    call: &'a mut F,
    definitions: BTreeMap<Key, &'a ZirInsn>,
    arguments: &'a BTreeMap<u64, ValueRange>,
    memo: BTreeMap<Key, ValueRange>,
    active: BTreeSet<Key>,
    calls: Vec<CallRange>,
}

impl<F: FnMut(u64, &[ValueRange]) -> Option<ValueRange>> Evaluator<'_, F> {
    fn read(&mut self, value: &VarNode) -> ValueRange {
        let full = ValueRange::full(value.size);
        if value.size > 8 {
            return full;
        }
        if value.space == Space::Constant {
            return ValueRange::exact(value.offset & mask(value.size));
        }
        if value.version == 0 {
            return self
                .arguments
                .get(&value.offset)
                .filter(|_| value.space == Space::Register)
                .map_or(full, |range| range.as_width(value.size));
        }
        let id = key(value);
        if let Some(range) = self.memo.get(&id) {
            return range.as_width(value.size);
        }
        // A full range on a backedge (or an excessively deep dependency) is sound.
        if self.active.len() >= 128 || !self.active.insert(id) {
            return full;
        }
        let range = self
            .definitions
            .get(&id)
            .copied()
            .and_then(|insn| self.definition(insn));
        self.active.remove(&id);
        if let Some(range) = range {
            self.memo.insert(id, range);
            range.as_width(value.size)
        } else {
            full
        }
    }

    fn definition(&mut self, insn: &ZirInsn) -> Option<ValueRange> {
        let bytes = insn.output.as_ref()?.size;
        let full = ValueRange::full(bytes);
        if bytes > 8 {
            return Some(full);
        }
        let input = |this: &mut Self, index| insn.inputs.get(index).map(|node| this.read(node));
        match insn.op {
            Op::Clobber | Op::Load | Op::CallInd => Some(full),
            Op::Copy if insn.note.as_deref() == Some("addr_of") => Some(full),
            Op::Copy | Op::ZExt | Op::Trunc => Some(input(self, 0)?.as_width(bytes)),
            Op::SExt => {
                let range = input(self, 0)?;
                let bits = u32::from(insn.inputs[0].size.min(8)) * 8;
                let sign = 1u64.checked_shl(bits.checked_sub(1)?)?;
                let extend = |n: u64| (n | !mask(insn.inputs[0].size)) & mask(bytes);
                Some(if range.max < sign {
                    range.as_width(bytes)
                } else if range.min >= sign {
                    ValueRange {
                        min: extend(range.min),
                        max: extend(range.max),
                    }
                } else {
                    full
                })
            }
            Op::Phi => insn
                .inputs
                .iter()
                .map(|node| self.read(node))
                .reduce(ValueRange::join)
                .map(|range| range.as_width(bytes)),
            Op::Select => {
                let condition = input(self, 0)?;
                match condition.singleton() {
                    Some(0) => Some(input(self, 2)?.as_width(bytes)),
                    Some(_) => Some(input(self, 1)?.as_width(bytes)),
                    None => Some(input(self, 1)?.join(input(self, 2)?).as_width(bytes)),
                }
            }
            Op::Call => {
                let target = insn
                    .inputs
                    .first()
                    .filter(|node| node.space == Space::Constant)?
                    .offset;
                let args: Vec<_> = insn.inputs[1..]
                    .iter()
                    .map(|node| self.read(node))
                    .collect();
                let result = (self.call)(target, &args)?.as_width(bytes);
                if result != full {
                    self.calls.push(CallRange {
                        address: insn.address,
                        target,
                        arguments: args,
                        result,
                    });
                }
                Some(result)
            }
            Op::Eq | Op::Ne | Op::ULt | Op::ULe => {
                let (a, b) = (input(self, 0)?, input(self, 1)?);
                let outcome = match insn.op {
                    Op::Eq | Op::Ne if a.max < b.min || b.max < a.min => Some(insn.op == Op::Ne),
                    Op::Eq | Op::Ne if a.singleton().is_some() && a == b => Some(insn.op == Op::Eq),
                    Op::ULt if a.max < b.min => Some(true),
                    Op::ULt if a.min >= b.max => Some(false),
                    Op::ULe if a.max <= b.min => Some(true),
                    Op::ULe if a.min > b.max => Some(false),
                    _ => None,
                };
                Some(outcome.map_or(ValueRange { min: 0, max: 1 }, |v| {
                    ValueRange::exact(u64::from(v))
                }))
            }
            Op::SLt
            | Op::SLe
            | Op::FCmp
            | Op::Arm64Condition(_)
            | Op::X86Condition(_)
            | Op::UAddCarry => Some(ValueRange { min: 0, max: 1 }),
            Op::Add | Op::Sub | Op::Mul | Op::And | Op::Shl | Op::LShr | Op::Or | Op::Xor => {
                let (a, b) = (input(self, 0)?, input(self, 1)?);
                Some(binary_range(insn.op, bytes, a, b))
            }
            _ => Some(full),
        }
    }
}

/// Evaluate scalar arithmetic using the unsigned range of each operand.
pub fn binary_range(op: Op, bytes: u16, a: ValueRange, b: ValueRange) -> ValueRange {
    let (a0, a1, b0, b1) = (
        u128::from(a.min),
        u128::from(a.max),
        u128::from(b.min),
        u128::from(b.max),
    );
    let (low, high) = match op {
        Op::Add => (a0 + b0, a1 + b1),
        Op::Sub if a0 >= b1 => (a0 - b1, a1 - b0),
        Op::Sub if a0 == a1 && b0 == b1 => {
            let value = a.min.wrapping_sub(b.min);
            (u128::from(value), u128::from(value))
        }
        Op::Mul => (a0 * b0, a1 * b1),
        Op::And if a.singleton().is_some() && b.singleton().is_some() => (a0 & b0, a0 & b0),
        Op::And => (0, a1.min(b1)),
        Op::Or if a.singleton().is_some() && b.singleton().is_some() => (a0 | b0, a0 | b0),
        Op::Xor if a.singleton().is_some() && b.singleton().is_some() => (a0 ^ b0, a0 ^ b0),
        Op::Shl if b0 == b1 && b1 < 64 => (a0 << b0, a1 << b0),
        Op::LShr if b0 == b1 && b1 < 64 => (a0 >> b0, a1 >> b0),
        _ => return ValueRange::full(bytes),
    };
    ValueRange::narrow(low, high, bytes)
}
