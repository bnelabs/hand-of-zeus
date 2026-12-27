//! Use the Win64 C++ try-state hierarchy to structure calls and their funclets.

use super::WIN64_CLOBBERED_BY_CALL;
use crate::hir::{Event, EventKind, Region, StatementKind, WindowsCppContinuation};
use std::{collections::BTreeMap, ops::Range};
use zeus_analysis::analysis::{Analysis, ExceptionMechanism, ExceptionSite};
use zeus_arch::decode::Flow;
use zeus_core::arch::Architecture;
use zeus_formats::binary::pe_shared_runtime_frame;
use zeus_ir::{Op, Space, VarNode, ZirInsn, frame::NativeBlock, lift_blocks, optimize, to_ssa};

const MAX_HIR_SITES: usize = 96;
const MAX_FUNCLET_INSTRUCTIONS: usize = 96;

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
struct TryStates {
    table: u64,
    version: u8,
    low: u32,
    high: u32,
    catch_high: u32,
}

impl TryStates {
    fn contains(self, nested: Self) -> bool {
        self.table == nested.table
            && self.version == nested.version
            && self.low < nested.low
            && nested.catch_high <= self.high
    }
}

struct Handler<'a> {
    site: &'a ExceptionSite,
    ranges: Vec<Range<u64>>,
}

struct PlannedTry<'a> {
    states: TryStates,
    protected_ranges: Vec<Range<u64>>,
    handlers: Handlers<'a>,
    events: Range<usize>,
}

type Handlers<'a> = BTreeMap<i64, Handler<'a>>;

pub(crate) fn structure(
    events: &mut Vec<Event>,
    analysis: &Analysis,
    native: &[NativeBlock<'_>],
    sites: &[ExceptionSite],
) {
    if sites.len() > MAX_HIR_SITES
        || !sites.iter().any(|site| {
            matches!(
                site.mechanism,
                ExceptionMechanism::WindowsCppCatch { .. }
                    | ExceptionMechanism::WindowsCppCleanup { .. }
            )
        })
    {
        return;
    }
    let calls: BTreeMap<_, _> = native
        .iter()
        .flat_map(|(_, rows, _)| *rows)
        .filter(|row| row.flow == Flow::Call)
        .map(|row| (row.address, row.address + u64::from(row.size)))
        .collect();
    let covered = |event: &Event, range: &Range<u64>| {
        let pc = calls.get(&event.address).copied().unwrap_or(event.address);
        range.contains(&pc)
    };
    let mut tries = plan_tries(events, sites, covered).unwrap_or_default();
    tries.sort_by_key(|plan| {
        (
            plan.events.start,
            std::cmp::Reverse(plan.events.end),
            plan.states.low,
        )
    });
    if !valid_nesting(&tries) {
        tries.clear();
    }

    let mut cleanup_at = BTreeMap::<_, Vec<_>>::new();
    for site in sites {
        let ExceptionMechanism::WindowsCppCleanup {
            state,
            next_state,
            object_offset,
            indirect_object,
            ..
        } = site.mechanism
        else {
            continue;
        };
        if let Some(position) = events.iter().position(|event| {
            matches!(
                event.kind,
                EventKind::Statement(StatementKind::Instruction { .. })
            ) && covered(event, &site.range)
        }) {
            cleanup_at.entry(position).or_default().push((
                site,
                StatementKind::WindowsCppCleanup {
                    target: site.landing_pad,
                    protected_range: site.range.clone(),
                    state,
                    next_state,
                    object_offset,
                    indirect_object,
                },
            ));
        }
    }
    if tries.is_empty() && cleanup_at.is_empty() {
        return;
    }

    let base = std::mem::take(events);
    events.reserve(base.len());
    let mut plans = tries.iter().peekable();
    let mut open = Vec::<(&PlannedTry<'_>, usize)>::new();
    let mut continuations = BTreeMap::new();
    for (position, event) in base.into_iter().map(Some).chain([None]).enumerate() {
        while open
            .last()
            .is_some_and(|(plan, _)| plan.events.end == position)
        {
            let (plan, indent) = open.pop().unwrap();
            events.push(Event::new(
                plan.protected_ranges.last().unwrap().end,
                indent,
                EventKind::Close(None),
            ));
            for handler in plan.handlers.values() {
                emit_handler(events, indent, handler.site, || {
                    continuations
                        .entry(handler.site.landing_pad)
                        .or_insert_with(|| {
                            funclet_continuation(
                                analysis,
                                native,
                                handler.site.range.start,
                                handler.site.landing_pad,
                            )
                        })
                        .clone()
                });
            }
        }
        let Some(mut event) = event else { break };
        while plans
            .peek()
            .is_some_and(|plan| plan.events.start == position)
        {
            let plan = plans.next().unwrap();
            let indent = event.indent + open.len();
            events.push(Event::new(
                event.address,
                indent,
                EventKind::Open(Region::WindowsCppTry {
                    table: plan.states.table,
                    version: plan.states.version,
                    try_low: plan.states.low,
                    try_high: plan.states.high,
                    catch_high: plan.states.catch_high,
                    protected_ranges: plan.protected_ranges.clone(),
                }),
            ));
            open.push((plan, indent));
        }
        event.indent += open.len();
        if let Some(cleanups) = cleanup_at.remove(&position) {
            events.extend(cleanups.into_iter().map(|(site, kind)| {
                Event::new(site.landing_pad, event.indent, EventKind::Statement(kind))
            }));
        }
        events.push(event);
    }
}

fn plan_tries<'a>(
    events: &[Event],
    sites: &'a [ExceptionSite],
    covered: impl Fn(&Event, &Range<u64>) -> bool,
) -> Option<Vec<PlannedTry<'a>>> {
    let mut groups = BTreeMap::<TryStates, Handlers<'_>>::new();
    for site in sites {
        let ExceptionMechanism::WindowsCppCatch {
            version,
            try_low,
            try_high,
            catch_high,
            ..
        } = site.mechanism
        else {
            continue;
        };
        let [descriptor] = site.catches.as_slice() else {
            return None;
        };
        let group = groups
            .entry(TryStates {
                table: site.table,
                version,
                low: try_low,
                high: try_high,
                catch_high,
            })
            .or_default();
        let handler = group.entry(descriptor.filter).or_insert_with(|| Handler {
            site,
            ranges: Vec::new(),
        });
        if handler.site.landing_pad != site.landing_pad
            || handler.site.catches != site.catches
            || handler.site.mechanism != site.mechanism
        {
            return None;
        }
        handler.ranges.push(site.range.clone());
    }
    let mut plans = Vec::new();
    for (states, mut handlers) in groups {
        for handler in handlers.values_mut() {
            handler
                .ranges
                .sort_unstable_by_key(|range| (range.start, range.end));
        }
        let protected_ranges = handlers.values().next()?.ranges.clone();
        if handlers
            .values()
            .any(|handler| handler.ranges != protected_ranges)
        {
            return None;
        }
        let is_protected =
            |event: &Event| protected_ranges.iter().any(|range| covered(event, range));
        let matches = |event: &Event| {
            let EventKind::Statement(StatementKind::Instruction { instruction }) = &event.kind
            else {
                return false;
            };
            is_protected(event) && matches!(instruction.op, Op::Call | Op::CallInd)
        };
        let start = events.iter().position(matches)?;
        let indent = events[start].indent;
        let last = events.iter().rposition(matches)?;
        let is_flat = |event: &Event| {
            event.indent == indent
                && matches!(
                    event.kind,
                    EventKind::Statement(StatementKind::Instruction { .. })
                )
        };
        let owns = |event: &Event| is_flat(event) && is_protected(event);
        let start = start
            - events[..start]
                .iter()
                .rev()
                .take_while(|event| owns(event))
                .count();
        let end = last
            + 1
            + events[last + 1..]
                .iter()
                .take_while(|event| owns(event))
                .count();
        if !events[start..end].iter().all(owns) {
            // Joining distinct call ranges would move unprotected work into the try.
            return None;
        }
        plans.push(PlannedTry {
            states,
            protected_ranges,
            handlers,
            events: start..end,
        });
    }
    Some(plans)
}

fn valid_nesting(tries: &[PlannedTry<'_>]) -> bool {
    let mut parents = Vec::<&PlannedTry<'_>>::new();
    for plan in tries {
        while parents
            .last()
            .is_some_and(|parent| parent.events.end <= plan.events.start)
        {
            parents.pop();
        }
        if parents.last().is_some_and(|parent| {
            plan.events.end > parent.events.end || !parent.states.contains(plan.states)
        }) {
            return false;
        }
        parents.push(plan);
    }
    true
}

fn emit_handler(
    events: &mut Vec<Event>,
    indent: usize,
    site: &ExceptionSite,
    infer: impl FnOnce() -> WindowsCppContinuation,
) {
    let [descriptor] = site.catches.as_slice() else {
        return;
    };
    let ExceptionMechanism::WindowsCppCatch {
        adjectives,
        object_offset,
        continuations,
        ..
    } = site.mechanism
    else {
        return;
    };
    let target = site.landing_pad;
    let continuation = if continuations[0].is_some() {
        WindowsCppContinuation::FromMetadata(continuations)
    } else {
        infer()
    };
    events.push(Event::new(
        target,
        indent,
        EventKind::Open(Region::WindowsCppCatch {
            type_name: descriptor.type_name.clone(),
            type_descriptor: descriptor.reference,
            adjectives,
            object_offset,
            landing_pad: target,
        }),
    ));
    events.push(Event::new(
        target,
        indent + 1,
        EventKind::Statement(StatementKind::WindowsCppFunclet {
            target,
            continuation,
        }),
    ));
    events.push(Event::new(target, indent, EventKind::Close(None)));
}

fn funclet_continuation(
    analysis: &Analysis,
    parent: &[NativeBlock<'_>],
    protected_pc: u64,
    address: u64,
) -> WindowsCppContinuation {
    let targets = || {
        let function = analysis
            .function(address)
            .filter(|function| function.start == address)?;
        let body = analysis
            .function_body(function, MAX_FUNCLET_INSTRUCTIONS)
            .ok()?;
        let blocks = body.graph.native_blocks(&body.instructions);
        let mut funclet = lift_blocks(&function.name, Architecture::X86_64, &blocks);
        for block in &mut funclet.blocks {
            if !block
                .insns
                .iter()
                .any(|insn| matches!(insn.op, Op::Call | Op::CallInd))
            {
                continue;
            }
            let raw = std::mem::take(&mut block.insns);
            block.insns.reserve(raw.len());
            for insn in raw {
                let address = insn.address;
                let call = matches!(insn.op, Op::Call | Op::CallInd);
                block.insns.push(insn);
                if call {
                    // The call already defines RAX in the raw IR.
                    block
                        .insns
                        .extend(WIN64_CLOBBERED_BY_CALL.iter().map(|&(reg, size)| ZirInsn {
                            address,
                            op: Op::Clobber,
                            output: Some(VarNode::reg(reg, size)),
                            inputs: Vec::new(),
                            note: None,
                        }));
                }
            }
        }
        let dominators = to_ssa(&mut funclet);
        if funclet
            .blocks
            .iter()
            .filter(|block| dominators.idom[block.id].is_some())
            .flat_map(|block| &block.insns)
            .any(|insn| matches!(insn.op, Op::Unimplemented | Op::Opaque))
        {
            return None;
        }
        optimize(&mut funclet);
        let mut targets = Vec::new();
        for block in funclet
            .blocks
            .iter()
            .filter(|block| dominators.idom[block.id].is_some() && block.successors.is_empty())
        {
            let terminal = block.insns.last()?;
            let [target] = terminal.inputs.as_slice() else {
                return None;
            };
            if terminal.op != Op::Return || target.space != Space::Constant {
                return None;
            }
            let in_body = parent.iter().any(|(_, rows, _)| {
                rows.binary_search_by_key(&target.offset, |row| row.address)
                    .is_ok()
            });
            if !in_body
                && !pe_shared_runtime_frame(
                    &analysis.bytes,
                    &analysis.layout,
                    protected_pc,
                    target.offset,
                )
            {
                return None;
            }
            targets.push(target.offset);
        }
        targets.sort_unstable();
        targets.dedup();
        (!targets.is_empty()).then_some(targets)
    };
    targets().map_or(
        WindowsCppContinuation::Unresolved,
        WindowsCppContinuation::FromFunclet,
    )
}
