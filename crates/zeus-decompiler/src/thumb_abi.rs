//! Preserve proven Arm VFP exit registers without assigning a source prototype to ambiguous values.

use crate::{
    hir::{HirParameter, ReturnEvidence},
    native_abi, return_flow,
};
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use zeus_analysis::{Analysis, Function};
use zeus_core::arch::Architecture;
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction, ZirInsn};
use zeus_types::{TypeFact, TypeKind};

pub(crate) const EXIT_VALUES: &str = "vfp_exit_values";
type Key = (Space, u64, u32);

const CORE_SHIFT: u32 = 16;
const CORE_MASK: u32 = 0xf << CORE_SHIFT;
const DOUBLE_SHIFT: u32 = 20;

fn slot(name: &str, prefix: char, limit: u32) -> Option<u32> {
    let index = name.strip_prefix(prefix)?.parse().ok()?;
    (index < limit).then_some(index)
}

fn core_slot(name: &str) -> Option<u32> {
    slot(name, 'r', 4).map(|index| CORE_SHIFT + index)
}

fn lane_mask(name: &str) -> u32 {
    if let Some(index) = slot(name, 's', 16).or_else(|| core_slot(name)) {
        1 << index
    } else {
        slot(name, 'd', 8).map_or(0, |index| 3 << (index * 2))
    }
}

fn register(value: &VarNode) -> Option<&str> {
    (value.space == Space::Register).then_some(value.name.as_deref())?
}

fn float_inputs(insn: &ZirInsn) -> bool {
    matches!(
        insn.op,
        Op::FAdd
            | Op::FSub
            | Op::FMul
            | Op::FDiv
            | Op::FCmp
            | Op::FloatToInt
            | Op::Arm64Flags(zeus_ir::arm64::FlagOperation::FloatCompare)
    ) || native_abi::scalar_vfp_width(insn).is_some()
        || matches!(
            insn.note.as_deref(),
            Some("vfp_float" | "pcodeop:float2float")
        )
}

#[derive(Default)]
struct BodyInputs {
    reads: u32,
    forwarded: BTreeMap<u64, u32>,
}

impl BodyInputs {
    fn collect(code: &ZirFunction) -> Self {
        let mut observed = Self::default();
        let mut entry = vec![0; code.blocks.len()];
        let Some(initial) = entry.get_mut(code.entry) else {
            return observed;
        };
        *initial = (1 << DOUBLE_SHIFT) - 1;
        let mut pending = VecDeque::from([code.entry]);
        while let Some(id) = pending.pop_front() {
            let mut live = entry[id];
            let mut pairs = BTreeMap::new();
            let mut opposites = BTreeMap::new();
            let mut predicated_writes = BTreeMap::new();
            let block = &code.blocks[id];
            for insn in &block.insns {
                if matches!(insn.op, Op::Call | Op::CallInd) {
                    if insn.op == Op::Call
                        && let Some(target) =
                            insn.inputs.first().filter(|v| v.space == Space::Constant)
                    {
                        *observed.forwarded.entry(target.offset).or_default() |= live;
                    }
                    if insn.op == Op::CallInd {
                        observed.reads |= live & CORE_MASK;
                    }
                    live = 0;
                    break;
                }
                if matches!(insn.op, Op::Unimplemented | Op::Opaque) {
                    observed.reads |= live & CORE_MASK;
                    live = 0;
                    break;
                }
                if insn.op == Op::Return {
                    continue;
                }
                let conditional = insn.op == Op::Select
                    && insn.output.as_ref().is_some_and(|out| {
                        insn.inputs
                            .get(2)
                            .is_some_and(|old| old.base_key() == out.base_key())
                    });
                let typed = float_inputs(insn);
                for (operand, input) in insn.inputs.iter().enumerate() {
                    if conditional && operand == 2 {
                        continue;
                    }
                    if let Some(name) = register(input) {
                        let lanes = lane_mask(name);
                        if typed && let Some(index) = slot(name, 'd', 8) {
                            if live & lanes == lanes {
                                observed.reads |= 1 << (DOUBLE_SHIFT + index);
                            }
                        } else {
                            observed.reads |=
                                live & lanes & if typed { u32::MAX } else { CORE_MASK };
                        }
                    } else if typed
                        && input.space == Space::Temp
                        && let Some(&index) = pairs.get(&input.offset)
                        && live & (3_u32 << (index * 2)) == 3_u32 << (index * 2)
                    {
                        observed.reads |= 1_u32 << (DOUBLE_SHIFT + index);
                    }
                }
                if let Some(output) = &insn.output {
                    if let Some(index) = insn
                        .note
                        .as_deref()
                        .and_then(|note| note.strip_prefix("vfp_pair:"))
                        .and_then(|name| slot(name, 'd', 8))
                    {
                        pairs.insert(output.offset, index);
                    }
                    if insn.op == Op::Eq
                        && let [flag, zero] = insn.inputs.as_slice()
                        && flag.space == Space::Temp
                        && flag.size == 1
                        && zero.space == Space::Constant
                        && zero.offset == 0
                    {
                        opposites.insert(flag.base_key(), output.base_key());
                        opposites.insert(output.base_key(), flag.base_key());
                    }
                    if let Some(name) = register(output) {
                        let covered = conditional && {
                            let pred = insn.inputs[0].base_key();
                            let previous = predicated_writes.insert(output.base_key(), pred);
                            previous.is_some_and(|old| opposites.get(&pred) == Some(&old))
                        };
                        if !conditional || covered {
                            live &= !lane_mask(name);
                            predicated_writes.remove(&output.base_key());
                        }
                    }
                }
            }
            for &next in &block.successors {
                let merged = entry[next] | live;
                if merged != entry[next] {
                    entry[next] = merged;
                    pending.push_back(next);
                }
            }
        }
        observed
    }
}

pub(crate) fn recover_parameters(
    root: u64,
    code: &ZirFunction,
    callees: &BTreeMap<u64, ZirFunction>,
) -> (u8, Vec<HirParameter>) {
    let reads: BTreeMap<_, _> = std::iter::once((root, code))
        .chain(callees.iter().map(|(&address, body)| (address, body)))
        .map(|(address, body)| (address, BodyInputs::collect(body)))
        .collect();
    let mut combined: BTreeMap<_, _> = reads
        .iter()
        .map(|(&address, read)| (address, read.reads))
        .collect();
    loop {
        let mut changed = false;
        for (&address, read) in &reads {
            let mut input = combined[&address];
            for (&callee, &live) in &read.forwarded {
                let Some(&wanted) = combined.get(&callee) else {
                    continue;
                };
                input |= live & wanted;
                for index in 0..8 {
                    let pair = 3 << (index * 2);
                    if live & pair == pair {
                        input |= wanted & (1 << (DOUBLE_SHIFT + index));
                    }
                }
            }
            changed |= combined.insert(address, input) != Some(input);
        }
        if !changed {
            break;
        }
    }
    let mask = combined[&root];
    let fp = |register: String, bits| HirParameter {
        name: register.clone(),
        register: Some(register),
        stack_offset: None,
        ty: TypeFact::Concrete(TypeKind::Float { bits }),
    };
    let mut params = Vec::new();
    // A hole can mean an unused argument or a scratch value reaching an
    // unspecified path. Promote the ABI prefix, allowing double alignment.
    let mut next_lane = 0_u32;
    for index in 0..8 {
        let lane = index * 2;
        let singles = mask & (3 << (index * 2));
        if mask & (1 << (DOUBLE_SHIFT + index)) != 0 {
            if singles == 0 && lane == next_lane.next_multiple_of(2) {
                params.push(fp(format!("d{index}"), 64));
                next_lane = lane + 2;
            }
        } else {
            for lane in lane..lane + 2 {
                if lane == next_lane && singles & (1 << lane) != 0 {
                    params.push(fp(format!("s{lane}"), 32));
                    next_lane += 1;
                }
            }
        }
    }
    (((mask & CORE_MASK) >> CORE_SHIFT) as u8, params)
}

pub(crate) fn observed_core_parameter(register: &str, mask: u8) -> bool {
    slot(register, 'r', 4).is_none_or(|index| mask & (1 << index) != 0)
}

pub(crate) const CORE_PAIR: &str = "aapcs32_result_pair";
pub(crate) const FLOAT_RESULT: &str = "aapcs32_float_result";
pub(crate) const CALLER_STORAGE: &str = "caller_storage";
const FIRST_FLOAT: usize = 2;
const FLOAT_LANES: usize = 8;

pub(crate) type Definitions<'a> = BTreeMap<Key, &'a ZirInsn>;

pub(crate) fn prepare(code: &mut ZirFunction) {
    for ret in code.blocks.iter_mut().flat_map(|block| &mut block.insns) {
        if ret.op == Op::Return && ret.inputs.len() == 1 {
            ret.inputs.push(VarNode::reg("r1", 4));
            ret.inputs
                .extend((0..FLOAT_LANES).map(|lane| VarNode::reg(format!("s{lane}"), 4)));
        }
    }
}

fn definition<'a>(defs: &Definitions<'a>, val: &VarNode) -> Option<&'a ZirInsn> {
    defs.get(&(val.space, val.offset, val.version)).copied()
}

pub(crate) fn written(val: &VarNode, defs: &Definitions<'_>, budget: &mut usize) -> bool {
    let Some(left) = budget.checked_sub(1) else {
        return false;
    };
    *budget = left;
    let Some(insn) = definition(defs, val) else {
        return false;
    };
    match insn.op {
        Op::Clobber => false,
        Op::Phi | Op::Select => {
            let args = &insn.inputs[usize::from(insn.op == Op::Select)..];
            !args.is_empty() && args.iter().all(|val| written(val, defs, budget))
        }
        Op::Copy
            if insn
                .inputs
                .first()
                .is_some_and(|old| old.base_key() == val.base_key()) =>
        {
            written(&insn.inputs[0], defs, budget)
        }
        _ => true,
    }
}

pub(crate) fn reaches(
    val: &VarNode,
    defs: &Definitions<'_>,
    budget: &mut usize,
    predicate: fn(&ZirInsn) -> bool,
) -> bool {
    let Some(left) = budget.checked_sub(1) else {
        return false;
    };
    *budget = left;
    let Some(insn) = definition(defs, val) else {
        return false;
    };
    predicate(insn)
        || matches!(insn.op, Op::Copy | Op::Phi | Op::Select)
            && insn.inputs[usize::from(insn.op == Op::Select)..]
                .iter()
                .any(|src| reaches(src, defs, budget, predicate))
}

pub(crate) fn float_definition(insn: &ZirInsn) -> bool {
    matches!(
        insn.op,
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat
    ) || native_abi::scalar_vfp_width(insn).is_some()
        || matches!(
            insn.note.as_deref(),
            Some("vfp_float" | "pcodeop:float2float")
        )
}

fn tail_destination(insns: &[ZirInsn], ret: &ZirInsn) -> Option<u64> {
    insns
        .iter()
        .find(|insn| {
            insn.address == ret.address
                && insn.op == Op::Call
                && insn.note.as_deref() == Some("tail call")
        })
        .and_then(|insn| insn.inputs.first())
        .filter(|target| target.space == Space::Constant)
        .map(|target| target.offset)
}

fn pair_caller_sites(analysis: &Analysis, function: &Function) -> Vec<u64> {
    return_flow::thumb_result_uses(analysis, function)
        .into_iter()
        .filter_map(|(site, core, fp)| (core == 3 && fp == 0).then_some(site))
        .collect()
}

fn vfp_result(
    written: u8,
    typed: u8,
    paired: u8,
    uses: &[(u64, u8, u8)],
) -> Option<(usize, u16, ReturnEvidence, TypeFact)> {
    let observed = uses.iter().fold(0_u8, |mask, &(_, _, fp)| mask | fp);
    let lanes = observed.count_ones() as usize;
    if lanes == 0
        || u16::from(observed) != (1 << lanes) - 1
        || written & observed != observed
        || uses.iter().any(|&(_, core, _)| core != 0)
    {
        return None;
    }
    let paired = paired & observed;
    let (count, bits, prefix) = if paired == observed && lanes.is_multiple_of(2) {
        (lanes / 2, 64, 'd')
    } else if paired == 0 && typed & observed != 0 {
        (lanes, 32, 's')
    } else {
        return None;
    };
    if count > 4 {
        return None;
    }
    let fp = TypeKind::Float { bits };
    let ty = if count == 1 {
        fp
    } else {
        TypeKind::Struct {
            fields: (0..count)
                .map(|index| {
                    let offset = index as u64 * u64::from(bits / 8);
                    zeus_types::Field::new(format!("field_{offset:x}"), fp.clone(), Some(offset))
                })
                .collect(),
            packed: false,
            pack: None,
            align: None,
        }
    };
    let evidence = ReturnEvidence::VfpResult {
        registers: (0..count).map(|index| format!("{prefix}{index}")).collect(),
        call_sites: uses
            .iter()
            .filter_map(|&(site, _, fp)| (fp != 0).then_some(site))
            .collect(),
    };
    Some((lanes, bits, evidence, TypeFact::Concrete(ty)))
}

/// Corroborate native exit definitions with the registers observed at call sites.
/// A directly forwarded return can also inherit evidence from the tail callee.
pub(crate) fn resolve(
    analysis: &Analysis,
    function: &Function,
    code: &mut ZirFunction,
) -> Option<(ReturnEvidence, Option<TypeFact>)> {
    let dom = DomTree::compute(code);
    let reachable = || {
        code.blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
    };
    let defs: Definitions<'_> = reachable()
        .flat_map(|block| &block.insns)
        .filter_map(|insn| {
            let out = insn.output.as_ref()?;
            Some(((out.space, out.offset, out.version), insn))
        })
        .collect();
    let returns: Vec<_> = reachable()
        .flat_map(|block| {
            block
                .insns
                .iter()
                .filter(|insn| insn.op == Op::Return)
                .map(|ret| (ret, tail_destination(&block.insns, ret)))
        })
        .collect();
    let mut written_lanes = 0_u8;
    let mut typed_lanes = 0_u8;
    let mut paired_lanes = 0_u8;
    for (ret, _) in &returns {
        for (lane, val) in ret.inputs.iter().skip(FIRST_FLOAT).enumerate() {
            if written(val, &defs, &mut 64) {
                written_lanes |= 1 << lane;
            }
            if reaches(val, &defs, &mut 64, float_definition) {
                typed_lanes |= 1 << lane;
            }
            if reaches(val, &defs, &mut 64, |insn| {
                matches!(insn.note.as_deref(), Some("vfp_pair_low" | "vfp_pair_high"))
            }) {
                paired_lanes |= 1 << lane;
            }
        }
    }
    let tail_callees: BTreeSet<_> = returns.iter().filter_map(|&(_, tail)| tail).collect();
    let tails: BTreeMap<_, _> = tail_callees
        .into_iter()
        .filter_map(|address| {
            let callee = analysis
                .function(address)
                .filter(|callee| callee.start == address && address != function.start)?;
            let sites = pair_caller_sites(analysis, callee);
            (!sites.is_empty()).then_some((address, sites))
        })
        .collect();
    let uses = if written_lanes != 0
        || returns.iter().any(|(ret, _)| {
            ret.inputs
                .get(1)
                .is_some_and(|val| written(val, &defs, &mut 64))
        }) {
        return_flow::thumb_result_uses(analysis, function)
    } else {
        Vec::new()
    };
    let fp = vfp_result(written_lanes, typed_lanes, paired_lanes, &uses);
    let pairs: Vec<_> = uses
        .iter()
        .filter_map(|&(site, core, fp)| (core == 3 && fp == 0).then_some(site))
        .chain(tails.values().flatten().copied())
        .collect();
    let has_pair = fp.is_none()
        && !pairs.is_empty()
        && uses.iter().all(|&(_, _, fp)| fp == 0)
        && returns.iter().all(|&(ret, tail)| {
            tail.map_or_else(
                || {
                    ret.inputs.len() == FIRST_FLOAT + FLOAT_LANES
                        && ret.inputs[..FIRST_FLOAT]
                            .iter()
                            .all(|val| written(val, &defs, &mut 64))
                },
                |address| tails.contains_key(&address),
            )
        });
    let explicit_core = !returns.is_empty()
        && returns.iter().all(|(ret, tail)| {
            tail.is_none()
                && ret
                    .inputs
                    .first()
                    .and_then(|val| definition(&defs, val))
                    .is_some_and(|def| {
                        def.op == Op::Copy
                            && def
                                .inputs
                                .first()
                                .is_some_and(|value| value.space == Space::Constant)
                            && ret
                                .address
                                .checked_sub(def.address)
                                .is_some_and(|distance| distance <= 16)
                    })
        })
        && uses.iter().all(|&(_, _, fp)| fp == 0);
    let keep = if has_pair || explicit_core {
        0
    } else {
        typed_lanes & 0xf
    };
    for block in &mut code.blocks {
        let tail = block
            .insns
            .last()
            .and_then(|ret| tail_destination(&block.insns, ret));
        if has_pair
            && tail.is_some()
            && let Some((ret, prior)) = block.insns.split_last_mut()
            && let Some(result) = ret.inputs.first_mut()
            && let Some(output) = prior
                .iter_mut()
                .rev()
                .find(|insn| {
                    insn.address == ret.address
                        && insn.op == Op::Call
                        && insn.note.as_deref() == Some("tail call")
                })
                .and_then(|insn| insn.output.as_mut())
            && *output == *result
        {
            // The SSA tail value stands for the full result of this call.
            // No native register is widened in the execution pipeline.
            output.size = 8;
            result.size = 8;
        }
        for ret in block
            .insns
            .iter_mut()
            .filter(|insn| insn.op == Op::Return && insn.inputs.len() == FIRST_FLOAT + FLOAT_LANES)
        {
            if let Some((lanes, bits, _, _)) = &fp {
                ret.inputs.drain(..FIRST_FLOAT);
                ret.inputs.truncate(*lanes);
                ret.note = Some(format!("{FLOAT_RESULT}:{bits}"));
            } else if has_pair && tail.is_none() {
                ret.inputs.truncate(FIRST_FLOAT);
                if analysis.layout.endian == zeus_core::arch::Endian::Big {
                    ret.inputs.swap(0, 1);
                }
                ret.note = Some(CORE_PAIR.into());
            } else {
                let mut index = 0;
                ret.inputs.retain(|_| {
                    let retain = index == 0
                        || (index >= FIRST_FLOAT && keep & (1 << (index - FIRST_FLOAT)) != 0);
                    index += 1;
                    retain
                });
                if ret.inputs.len() > 1 {
                    ret.note = Some(EXIT_VALUES.into());
                }
            }
        }
    }
    if let Some((_, _, evidence, ty)) = fp {
        Some((evidence, Some(ty)))
    } else if has_pair {
        Some((
            ReturnEvidence::RegisterPair {
                registers: ["r0".into(), "r1".into()],
                call_sites: pairs
                    .into_iter()
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect(),
                tail_callees: tails.keys().copied().collect(),
            },
            Some(TypeFact::Bits(64)),
        ))
    } else if keep != 0 {
        Some((ReturnEvidence::Unresolved { register: None }, None))
    } else {
        None
    }
}

/// A stack-backed output is visible in a direct caller. Its machine behavior
/// is compatible with either a hidden result or an explicit output pointer.
pub(crate) fn caller_storage(
    analysis: &Analysis,
    function: &Function,
    code: &mut ZirFunction,
    layouts: &[crate::aggregates::AggregateLayout],
) -> Option<ReturnEvidence> {
    let (convention, pointer) = match code.architecture {
        Architecture::Thumb | Architecture::Arm => (zeus_types::CallingConvention::Aapcs32, "r0"),
        Architecture::TriCore => (zeus_types::CallingConvention::TriCoreAbi, "a4"),
        _ => return None,
    };
    let layout = layouts.iter().find(|layout| layout.register == pointer)?;
    let minimum_bytes = layout.minimum_observed_size.filter(|&size| size > 4)?;
    let fields: Vec<_> = layout
        .fields
        .iter()
        .filter_map(|field| {
            (field.stride.is_none()
                && !field.overlaps
                && field
                    .accesses
                    .iter()
                    .any(|access| access.function == function.start && access.write))
            .then_some((field.offset, field.bytes))
        })
        .collect();
    if fields.len() < 2 {
        return None;
    }
    let dom = DomTree::compute(code);
    let mut exits = code
        .blocks
        .iter()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &block.insns)
        .filter(|insn| insn.op == Op::Return)
        .peekable();
    if exits.peek().is_none()
        || (convention == zeus_types::CallingConvention::Aapcs32
            && exits.any(|ret| {
                !ret.inputs
                    .first()
                    .is_some_and(|reg| register(reg) == Some(pointer) && reg.version == 0)
            }))
    {
        return None;
    }
    let call_sites =
        return_flow::stack_result_uses(analysis, function, convention, pointer, &fields);
    if call_sites.is_empty() {
        return None;
    }
    for ret in code
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.insns)
        .filter(|insn| insn.op == Op::Return)
    {
        ret.inputs.clear();
        ret.note = Some(CALLER_STORAGE.into());
    }
    Some(ReturnEvidence::CallerStorage {
        register: pointer.into(),
        minimum_bytes,
        call_sites,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use zeus_core::arch::Architecture;
    use zeus_ir::ZirBlock;

    #[test]
    fn live_vfp_arguments_ignore_a_gap_and_values_consumed_after_a_call() {
        let float_use = |address, input: &str| ZirInsn {
            address,
            op: Op::FAdd,
            output: Some(VarNode::reg("s16", 4)),
            inputs: vec![VarNode::reg(input, 4), VarNode::constant(0, 4)],
            note: None,
        };
        let code = ZirFunction {
            name: "float_use".into(),
            architecture: Architecture::Thumb,
            entry: 0,
            blocks: vec![ZirBlock {
                id: 0,
                start_address: 0x1000,
                insns: vec![
                    float_use(0x1000, "s0"),
                    float_use(0x1004, "s14"),
                    ZirInsn {
                        address: 0x1008,
                        op: Op::Call,
                        output: None,
                        inputs: vec![VarNode::constant(0x1018, 4)],
                        note: None,
                    },
                    float_use(0x100c, "s1"),
                ],
                predecessors: vec![],
                successors: vec![],
            }],
            is_ssa: false,
        };
        let (_, params) = recover_parameters(0x1000, &code, &BTreeMap::new());
        assert_eq!(
            params
                .iter()
                .filter_map(|param| param.register.as_deref())
                .collect::<Vec<_>>(),
            ["s0"]
        );
    }

    #[test]
    fn result_shape_requires_matching_defined_lanes_and_no_core_consumer() {
        let proof = vfp_result(0b111, 0b011, 0, &[(0x2000, 0, 0b111)]).unwrap();
        assert!(
            matches!(proof.2, ReturnEvidence::VfpResult { registers, .. } if registers == ["s0", "s1", "s2"])
        );
        assert!(
            matches!(proof.3, TypeFact::Concrete(TypeKind::Struct { fields, .. }) if fields.len() == 3)
        );
        let double = vfp_result(0b11, 0, 0b11, &[(0x2000, 0, 0b11)]).unwrap();
        assert_eq!(double.3, TypeFact::Concrete(TypeKind::Float { bits: 64 }));
        assert!(vfp_result(0b011, 0b011, 0, &[(0x2000, 0, 0b111)]).is_none());
        assert!(vfp_result(0b111, 0b011, 0, &[(0x2000, 1, 0b111)]).is_none());
        assert!(vfp_result(0b111, 0b011, 0, &[(0x2000, 0, 0b101)]).is_none());
    }
}
