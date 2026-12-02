//! Preserve proven Arm VFP exit registers without assigning a source prototype to ambiguous values.

use crate::{hir::ReturnEvidence, native_abi, return_flow};
use std::collections::{BTreeMap, BTreeSet};
use zeus_analysis::{Analysis, Function};
use zeus_ir::{DomTree, Op, Space, VarNode, ZirFunction, ZirInsn};

pub(crate) const EXIT_VALUES: &str = "vfp_exit_values";
type Key = (Space, u64, u32);

pub(crate) fn prepare(code: &mut ZirFunction) {
    for ret in code.blocks.iter_mut().flat_map(|block| &mut block.insns) {
        if ret.op == Op::Return && ret.inputs.len() == 1 {
            ret.inputs
                .extend(["s0", "s1", "s2", "s3"].map(|name| VarNode::reg(name, 4)));
        }
    }
}

/// A source return is selected only when the calling convention and observed callers agree.
/// Additional independently defined registers still appear as machine state at the return.
pub(crate) fn resolve(
    analysis: &Analysis,
    function: &Function,
    code: &mut ZirFunction,
) -> Option<ReturnEvidence> {
    let dom = DomTree::compute(code);
    let reachable = || {
        code.blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
    };
    let definitions: BTreeMap<_, _> = reachable()
        .filter_map(|insn| {
            let output = insn.output.as_ref()?;
            Some(((output.space, output.offset, output.version), insn))
        })
        .collect();
    let mut keep = BTreeSet::new();
    for index in 1..=4 {
        let proofs: Option<Vec<_>> = reachable()
            .filter(|insn| insn.op == Op::Return)
            .map(|ret| reaches_float(ret.inputs.get(index)?, &definitions, &mut 64))
            .collect();
        if proofs.is_some_and(|values| values.contains(&true)) {
            keep.insert(index);
        }
    }
    let calls = if keep == BTreeSet::from([1]) {
        return_flow::thumb_scalar_callers(analysis, function)
    } else {
        Vec::new()
    };
    for ret in code
        .blocks
        .iter_mut()
        .flat_map(|block| &mut block.insns)
        .filter(|insn| insn.op == Op::Return)
    {
        if !calls.is_empty() && ret.inputs.len() == 5 {
            ret.inputs = vec![ret.inputs[1].clone()];
        } else if ret.inputs.len() == 5 {
            let mut i = 0;
            ret.inputs.retain(|_| {
                let retain = i == 0 || keep.contains(&i);
                i += 1;
                retain
            });
            if ret.inputs.len() > 1 {
                ret.note = Some(EXIT_VALUES.into());
            }
        }
    }
    if !calls.is_empty() {
        Some(ReturnEvidence::CallerUse {
            register: "s0".into(),
            call_sites: calls,
        })
    } else if !keep.is_empty() {
        Some(ReturnEvidence::Unresolved { register: None })
    } else {
        None
    }
}

fn reaches_float(
    value: &VarNode,
    definitions: &BTreeMap<Key, &ZirInsn>,
    budget: &mut u32,
) -> Option<bool> {
    *budget = budget.checked_sub(1)?;
    if value.version == 0 || value.size != 4 {
        return None;
    }
    let definition = definitions.get(&(value.space, value.offset, value.version))?;
    match definition.op {
        Op::FAdd | Op::FSub | Op::FMul | Op::FDiv | Op::IntToFloat => Some(true),
        _ if native_abi::scalar_vfp_width(definition) == Some(4) => Some(true),
        Op::Load => Some(false),
        Op::Copy | Op::Phi | Op::Select => {
            let inputs = definition
                .inputs
                .get(usize::from(definition.op == Op::Select)..)?;
            inputs.iter().try_fold(false, |seen, input| {
                Some(reaches_float(input, definitions, budget)? || seen)
            })
        }
        _ => None,
    }
}
