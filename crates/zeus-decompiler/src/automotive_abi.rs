#![forbid(unsafe_code)]

use crate::{hir::ReturnEvidence, return_flow, thumb_abi};
use zeus_analysis::analysis::{Analysis, Function};
use zeus_core::arch::{Architecture, Endian};
use zeus_ir::{DomTree, Op, VarNode, ZirFunction, ZirInsn};
use zeus_types::{CallingConvention, TypeFact, TypeKind};

pub(crate) const CORE_PAIR: &str = "automotive_result_pair";

fn tricore_float_operation(insn: &ZirInsn) -> Option<&str> {
    (insn.op == Op::CallOther)
        .then_some(insn.note.as_deref()?)?
        .strip_prefix("pcodeop:tricore_")
}

pub(crate) fn tricore_float_operands(insn: &ZirInsn) -> bool {
    matches!(
        tricore_float_operation(insn),
        Some(
            "fadd"
                | "fsub"
                | "fmul"
                | "fdiv"
                | "fmadd"
                | "fmsub"
                | "fcmp"
                | "ftoi"
                | "ftoiz"
                | "ftou"
                | "ftouz"
        )
    )
}

fn tricore_float_result(insn: &ZirInsn) -> bool {
    matches!(
        tricore_float_operation(insn),
        Some("fadd" | "fsub" | "fmul" | "fdiv" | "fmadd" | "fmsub" | "itof" | "utof")
    )
}

fn float_result(
    value: &VarNode,
    defs: &thumb_abi::Definitions<'_>,
    budget: &mut usize,
    packed: bool,
) -> bool {
    let Some(remaining) = budget.checked_sub(1) else {
        return false;
    };
    *budget = remaining;
    let Some(insn) = defs.get(&(value.space, value.offset, value.version)) else {
        return false;
    };
    let is_origin = if packed {
        value.size == 8 && tricore_float_result(insn)
    } else {
        value.size == 4 && thumb_abi::float_definition(insn)
    };
    if is_origin {
        return true;
    }
    match (insn.op, insn.inputs.as_slice()) {
        (Op::Trunc, [source]) if !packed && value.size == 4 && source.size == 8 => {
            // TriCore p-code packs the F32 result below the updated PSW.
            float_result(source, defs, budget, true)
        }
        (Op::Copy | Op::Phi, [first, rest @ ..]) => std::iter::once(first)
            .chain(rest)
            .all(|source| source.size == value.size && float_result(source, defs, budget, packed)),
        (Op::Select, [_, yes, no]) => {
            yes.size == value.size
                && no.size == value.size
                && float_result(yes, defs, budget, packed)
                && float_result(no, defs, budget, packed)
        }
        _ => false,
    }
}

pub(crate) fn result_registers(architecture: Architecture) -> &'static [&'static str] {
    match architecture {
        Architecture::TriCore => &["d2", "d3", "a2"],
        Architecture::PowerPcVle => &["r3", "r4"],
        Architecture::Rh850 => &["r10", "r11"],
        _ => &[],
    }
}

pub(crate) fn prepare(code: &mut ZirFunction) {
    let banks = result_registers(code.architecture);
    for ret in code.blocks.iter_mut().flat_map(|block| &mut block.insns) {
        if ret.op == Op::Return
            && ret.inputs.len() == 1
            && ret.inputs[0].name.as_deref() == banks.first().copied()
        {
            ret.inputs
                .extend(banks.iter().skip(1).map(|name| VarNode::reg(*name, 4)));
        }
    }
}

pub(crate) fn resolve(
    analysis: &Analysis,
    function: &Function,
    code: &mut ZirFunction,
    convention: CallingConvention,
) -> Option<(ReturnEvidence, Option<TypeFact>)> {
    let banks = result_registers(code.architecture);
    let dom = DomTree::compute(code);
    let instructions = || {
        code.blocks
            .iter()
            .filter(|block| dom.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
    };
    let definitions: thumb_abi::Definitions<'_> = instructions()
        .filter_map(|insn| {
            let out = insn.output.as_ref()?;
            Some(((out.space, out.offset, out.version), insn))
        })
        .collect();
    let returns: Vec<_> = instructions()
        .filter(|insn| insn.op == Op::Return)
        .collect();
    let written = |slot| {
        !returns.is_empty()
            && returns.iter().all(|ret| {
                ret.inputs
                    .get(slot)
                    .is_some_and(|value| thumb_abi::written(value, &definitions, &mut 64))
            })
    };
    let paired = written(0) && written(1);
    let pointer = banks.len() == 3 && written(2);
    let fp = written(0)
        && returns
            .iter()
            .all(|ret| float_result(&ret.inputs[0], &definitions, &mut 64, false));
    let (mut pair_uses, mut pointer_uses) = (Vec::new(), Vec::new());
    let mut combined = 0;
    if paired || pointer {
        for (site, observed) in
            return_flow::result_register_uses(analysis, function, convention, banks)
        {
            combined |= observed;
            if observed == 3 {
                pair_uses.push(site);
            } else if observed == 4 {
                pointer_uses.push(site);
            }
        }
    }
    let paired = paired && combined == 3 && !pair_uses.is_empty();
    let pointer = pointer && combined == 4 && !pointer_uses.is_empty();
    for ret in code
        .blocks
        .iter_mut()
        .filter(|block| dom.idom[block.id].is_some())
        .flat_map(|block| &mut block.insns)
        .filter(|insn| insn.op == Op::Return && insn.inputs.len() == banks.len())
    {
        if paired {
            ret.inputs.truncate(2);
            if code.architecture == Architecture::PowerPcVle
                && analysis.layout.endian == Endian::Big
            {
                ret.inputs.swap(0, 1);
            }
            ret.note = Some(CORE_PAIR.into());
        } else if pointer {
            let value = ret.inputs[2].clone();
            ret.inputs.clear();
            ret.inputs.push(value);
        } else {
            ret.inputs.truncate(1);
        }
    }
    if paired {
        Some((
            ReturnEvidence::RegisterPair {
                registers: [banks[0].into(), banks[1].into()],
                call_sites: pair_uses,
                tail_callees: Vec::new(),
            },
            Some(TypeFact::Bits(64)),
        ))
    } else if pointer {
        Some((
            ReturnEvidence::CallerUse {
                register: banks[2].into(),
                call_sites: pointer_uses,
            },
            Some(TypeFact::Concrete(TypeKind::Pointer(Box::new(
                TypeKind::Void,
            )))),
        ))
    } else if fp {
        Some((
            crate::native_abi::return_evidence(code),
            Some(TypeFact::Concrete(TypeKind::Float { bits: 32 })),
        ))
    } else {
        None
    }
}
