//! Call-site-specialized integer ranges over native middle IR.

use crate::call_graph::CallGraph;
use serde::Serialize;
use std::collections::{BTreeMap, BTreeSet};
use std::sync::Arc;
use zeus_ir::range::{self, CallRange, RangeResult, ValueRange};
use zeus_ir::{
    Op, VarNode, ZirFunction, ZirInsn, attach_call_arguments_with_varargs, optimize, to_ssa,
};
use zeus_types::{
    CallingConvention, TypeKind, floating_registers, param_registers, return_register,
};

const MAX_CONTEXTS: usize = 64;
const MAX_DEPTH: usize = 12;
const MAX_BODY_OPS: usize = 1_500;
const MAX_TOTAL_OPS: usize = 8_000;
type Context = (u64, Vec<ValueRange>);

#[derive(Clone, Default, Debug, Serialize)]
pub struct ValueFlow {
    pub normal_return: Option<ValueRange>,
    pub analyzed_contexts: usize,
    pub budget_exhausted: bool,
    #[serde(skip)]
    pub calls: Vec<CallRange>,
}

pub(crate) fn analyze(
    root: u64,
    lifted: &ZirFunction,
    convention: CallingConvention,
    graph: &CallGraph<'_>,
) -> Option<ValueFlow> {
    analyze_with_budget(root, lifted, convention, graph, MAX_CONTEXTS, MAX_TOTAL_OPS)
}

pub(crate) fn analyze_with_budget(
    root: u64,
    lifted: &ZirFunction,
    convention: CallingConvention,
    graph: &CallGraph<'_>,
    max_contexts: usize,
    max_total_ops: usize,
) -> Option<ValueFlow> {
    let volatile: &[&str] = match convention {
        CallingConvention::Aapcs64
        | CallingConvention::SwiftArm64
        | CallingConvention::ObjcStubArm64 => &[
            "x1", "x2", "x3", "x4", "x5", "x6", "x7", "x8", "x9", "x10", "x11", "x12", "x13",
            "x14", "x15", "x16", "x17", "x18", "x30", "v0", "v1", "v2", "v3", "v4", "v5", "v6",
            "v7", "v16", "v17", "v18", "v19", "v20", "v21", "v22", "v23", "v24", "v25", "v26",
            "v27", "v28", "v29", "v30", "v31",
        ],
        CallingConvention::SysVAmd64
        | CallingConvention::SwiftX64
        | CallingConvention::ObjcStubX64 => &[
            "rcx", "rdx", "r8", "r9", "r10", "r11", "rdi", "rsi", "xmm0", "xmm1", "xmm2", "xmm3",
            "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13",
            "xmm14", "xmm15",
        ],
        CallingConvention::Win64 => &[
            "rcx", "rdx", "r8", "r9", "r10", "r11", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5",
        ],
        _ => return None,
    };
    let mut solver = Solver {
        root,
        lifted,
        convention,
        graph,
        volatile,
        prepared: BTreeMap::new(),
        active: BTreeSet::new(),
        memo: BTreeMap::new(),
        root_calls: Vec::new(),
        remaining_ops: max_total_ops,
        max_contexts,
        contexts: 0,
        budget_exhausted: false,
    };
    let normal_return = solver
        .run(root, &[])
        .filter(|range| *range != ValueRange::full(8));
    Some(ValueFlow {
        normal_return,
        analyzed_contexts: solver.contexts,
        budget_exhausted: solver.budget_exhausted,
        calls: solver.root_calls,
    })
}

struct Solver<'a, 'library> {
    root: u64,
    lifted: &'a ZirFunction,
    convention: CallingConvention,
    graph: &'a CallGraph<'library>,
    volatile: &'static [&'static str],
    prepared: BTreeMap<u64, Arc<ZirFunction>>,
    active: BTreeSet<u64>,
    memo: BTreeMap<Context, Option<ValueRange>>,
    root_calls: Vec<CallRange>,
    remaining_ops: usize,
    max_contexts: usize,
    contexts: usize,
    budget_exhausted: bool,
}

impl Solver<'_, '_> {
    fn run(&mut self, address: u64, args: &[ValueRange]) -> Option<ValueRange> {
        let registers = param_registers(self.convention);
        let context = (
            address,
            args.iter().take(registers.len()).copied().collect(),
        );
        if let Some(value) = self.memo.get(&context) {
            return *value;
        }
        if self.contexts >= self.max_contexts || self.active.len() >= MAX_DEPTH {
            self.budget_exhausted = true;
            return None;
        }
        if self.active.contains(&address)
            || self.graph.layouts.get(&address).is_some_and(|layout| {
                layout.arguments.len() > registers.len()
                    || layout
                        .arguments
                        .iter()
                        .zip(registers)
                        .any(|(slot, &reg)| slot.location.register() != Some(reg))
                    || layout.result.is_some_and(|slot| {
                        floating_registers(self.convention).contains(&slot.name)
                    })
            })
            || self.graph.signatures.get(&address).is_some_and(|sig| {
                !matches!(
                    *sig.return_type,
                    TypeKind::Int { .. } | TypeKind::Bool | TypeKind::Pointer(_)
                )
            })
        {
            return None;
        }
        let body = self.body(address)?;
        self.contexts += 1;
        self.active.insert(address);
        let input = registers
            .iter()
            .zip(args)
            .map(|(&name, &range)| (VarNode::reg(name, 8).offset, range))
            .collect();
        let RangeResult { result, calls } = range::evaluate(&body, &input, |target, arguments| {
            self.run(target, arguments)
        });
        self.active.remove(&address);
        self.memo.insert(context, result);
        if address == self.root {
            self.root_calls = calls;
        }
        result
    }

    fn body(&mut self, address: u64) -> Option<Arc<ZirFunction>> {
        if let Some(body) = self.prepared.get(&address) {
            return Some(Arc::clone(body));
        }
        let input = if address == self.root {
            self.lifted
        } else {
            self.graph.bodies.get(&address)?
        };
        let count = input.instruction_count();
        if count > MAX_BODY_OPS || count > self.remaining_ops {
            self.budget_exhausted = true;
            return None;
        }
        self.remaining_ops -= count;
        let mut function = input.clone();
        attach_call_arguments_with_varargs(
            &mut function,
            param_registers(self.convention),
            &self.graph.arities,
            &self.graph.variadic,
        );
        let read_registers: BTreeSet<_> = function
            .blocks
            .iter()
            .flat_map(|block| &block.insns)
            .flat_map(|insn| &insn.inputs)
            .filter(|input| input.space == zeus_ir::Space::Register)
            .filter_map(|input| input.name.as_deref())
            .collect();
        let result = return_register(self.convention);
        let clobbers: Vec<_> = self
            .volatile
            .iter()
            .copied()
            .filter(|&name| name != result && read_registers.contains(name))
            .map(|reg| VarNode::reg(reg, 8))
            .collect();
        for block in &mut function.blocks {
            if clobbers.is_empty()
                || !block
                    .insns
                    .iter()
                    .any(|insn| matches!(insn.op, Op::Call | Op::CallInd))
            {
                continue;
            }
            let old = std::mem::take(&mut block.insns);
            for insn in old {
                let address = insn.address;
                let call = matches!(insn.op, Op::Call | Op::CallInd);
                block.insns.push(insn);
                if call {
                    block.insns.extend(clobbers.iter().map(|reg| ZirInsn {
                        address,
                        op: Op::Clobber,
                        output: Some(reg.clone()),
                        inputs: vec![],
                        note: None,
                    }));
                }
            }
        }
        to_ssa(&mut function);
        optimize(&mut function);
        let result = Arc::new(function);
        self.prepared.insert(address, Arc::clone(&result));
        Some(result)
    }
}
