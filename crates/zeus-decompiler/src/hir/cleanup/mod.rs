#![forbid(unsafe_code)]

use super::{
    Event, EventKind, ExprId, ExpressionKind, ForAssignOp, ForClause, HirExpression, HirFunction,
    Instruction, Jump, Predicate, PredicateTree, Region, StatementKind,
};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;
use zeus_ir::Op;
use zeus_types::{TypeFact, TypeKind};

mod casts;
mod gotos;
mod loops;
mod stores;
mod switches;

#[cfg(test)]
pub(crate) use casts::enforce_c11_uintptr_cast_hygiene;
pub(crate) use casts::simplify_redundant_casts;
#[cfg(test)]
use casts::*;
use gotos::*;
use loops::*;
pub(crate) use stores::compact_hir_stores_and_copies;
use switches::*;

#[derive(Default)]
pub(crate) struct UsizeFxHasher(u64);

impl std::hash::Hasher for UsizeFxHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0.rotate_left(5) ^ u64::from(b)).wrapping_mul(0x517c_c1b7_2722_0a95);
        }
    }

    #[inline]
    fn write_usize(&mut self, v: usize) {
        self.0 = (self.0.rotate_left(5) ^ (v as u64)).wrapping_mul(0x517c_c1b7_2722_0a95);
    }

    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}

pub(crate) type FastMap<K, V> = HashMap<K, V, std::hash::BuildHasherDefault<UsizeFxHasher>>;

pub(crate) struct EventIndex {
    pub(crate) open_to_close: Vec<Option<usize>>,
    pub(crate) close_to_open: Vec<Option<usize>>,
    pub(crate) else_of_open: Vec<Option<usize>>,
    pub(crate) else_to_close: Vec<Option<usize>>,
    pub(crate) goto_sites: FastMap<usize, Vec<usize>>,
    pub(crate) label_pos: FastMap<usize, usize>,
    pub(crate) labels_in_order: Vec<(usize, usize)>,
}

pub(crate) struct EventIndexCache {
    index: EventIndex,
    dirty: bool,
}

impl EventIndexCache {
    pub(crate) fn new() -> Self {
        Self {
            index: EventIndex {
                open_to_close: Vec::new(),
                close_to_open: Vec::new(),
                else_of_open: Vec::new(),
                else_to_close: Vec::new(),
                goto_sites: HashMap::with_hasher(Default::default()),
                label_pos: HashMap::with_hasher(Default::default()),
                labels_in_order: Vec::new(),
            },
            dirty: true,
        }
    }

    #[inline]
    pub(crate) fn invalidate(&mut self) {
        self.dirty = true;
    }

    #[inline]
    pub(crate) fn get(&mut self, events: &[Event]) -> &EventIndex {
        if self.dirty {
            self.index.rebuild(events);
            self.dirty = false;
        }
        &self.index
    }
}

impl EventIndex {
    pub(crate) fn build(events: &[Event]) -> Self {
        let mut idx = Self {
            open_to_close: Vec::new(),
            close_to_open: Vec::new(),
            else_of_open: Vec::new(),
            else_to_close: Vec::new(),
            goto_sites: HashMap::with_hasher(Default::default()),
            label_pos: HashMap::with_hasher(Default::default()),
            labels_in_order: Vec::new(),
        };
        idx.rebuild(events);
        idx
    }

    pub(crate) fn rebuild(&mut self, events: &[Event]) {
        let n = events.len();
        self.open_to_close.clear();
        self.open_to_close.resize(n, None);
        self.close_to_open.clear();
        self.close_to_open.resize(n, None);
        self.else_of_open.clear();
        self.else_of_open.resize(n, None);
        self.else_to_close.clear();
        self.else_to_close.resize(n, None);
        self.goto_sites.clear();
        self.label_pos.clear();
        self.labels_in_order.clear();
        let mut stack: Vec<(usize, Option<usize>)> = Vec::with_capacity(32);
        for (idx, ev) in events.iter().enumerate() {
            match &ev.kind {
                EventKind::Open(_) => stack.push((idx, None)),
                EventKind::Else => {
                    if let Some((open_idx, else_slot)) = stack.last_mut()
                        && else_slot.is_none()
                    {
                        *else_slot = Some(idx);
                        self.else_of_open[*open_idx] = Some(idx);
                    }
                }
                EventKind::Close(_) => {
                    if let Some((open_idx, else_slot)) = stack.pop() {
                        self.open_to_close[open_idx] = Some(idx);
                        self.close_to_open[idx] = Some(open_idx);
                        if let Some(e_idx) = else_slot {
                            self.else_to_close[e_idx] = Some(idx);
                        }
                    }
                }
                EventKind::Statement(StatementKind::Label { block }) => {
                    self.label_pos.entry(*block).or_insert(idx);
                    self.labels_in_order.push((idx, *block));
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Block(target),
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Block(target),
                        ..
                    },
                ) => {
                    self.goto_sites.entry(*target).or_default().push(idx);
                }
                _ => {}
            }
        }
    }

    pub(crate) fn goto_count(&self, label: usize) -> usize {
        self.goto_sites.get(&label).map_or(0, Vec::len)
    }

    pub(crate) fn has_external_entry(
        &self,
        range: std::ops::Range<usize>,
        events: &[Event],
    ) -> bool {
        for ev in &events[range.clone()] {
            if let Some(lbl) = ev.label()
                && let Some(sites) = self.goto_sites.get(&lbl)
                && sites.iter().any(|&k| !range.contains(&k))
            {
                return true;
            }
        }
        false
    }
}

impl Event {
    pub(crate) fn label(&self) -> Option<usize> {
        match self.kind {
            EventKind::Statement(StatementKind::Label { block }) => Some(block),
            _ => None,
        }
    }

    fn bare_goto(&self) -> Option<usize> {
        match self.kind {
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(block),
            }) => Some(block),
            _ => None,
        }
    }

    fn goto(&self) -> Option<usize> {
        match self.kind {
            EventKind::Statement(StatementKind::ConditionalJump {
                jump: Jump::Block(block),
                ..
            }) => Some(block),
            _ => self.bare_goto(),
        }
    }

    pub(crate) fn terminates(&self) -> bool {
        match &self.kind {
            EventKind::Statement(
                StatementKind::Jump { .. } | StatementKind::WindowsCppFunclet { .. },
            ) => true,
            EventKind::Statement(StatementKind::Instruction { instruction }) => {
                matches!(instruction.op, Op::Return | Op::Branch | Op::BranchInd)
            }
            _ => false,
        }
    }
}

pub(super) const MAX_QUADRATIC_CLEANUP_EVENTS: usize = 64_000;

pub(crate) fn cleanup_control_flow(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    enable_sailr: bool,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
    invert: impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> (usize, usize, bool) {
    cleanup_control_flow_bounded(
        events,
        expressions,
        enable_sailr,
        deadline,
        cancel,
        MAX_QUADRATIC_CLEANUP_EVENTS,
        invert,
    )
}

pub(crate) fn cleanup_control_flow_bounded(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    enable_sailr: bool,
    deadline: Option<Instant>,
    cancel: Option<&AtomicBool>,
    max_heavy_events: usize,
    mut invert: impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> (usize, usize, bool) {
    let mut eager_folded = 0usize;
    let mut tails_merged = 0usize;
    let mut partial = false;
    let deadline_hit = || {
        deadline.is_some_and(|d| Instant::now() >= d)
            || cancel.is_some_and(|c| c.load(Ordering::Relaxed))
    };

    let prof = crate::ssa_decompile::profile_enabled();
    let t_outer = prof.then(Instant::now);
    let mut eidx_cache = EventIndexCache::new();
    let start_events_len = events.len();
    let mut outer_iters_run = 0usize;
    let max_heavy_iters = if events.len() > 24_000 { 192 } else { 512 };
    let max_outer_iters = if events.len() > max_heavy_events {
        32
    } else {
        512
    };
    for iter in 0..max_outer_iters {
        outer_iters_run += 1;
        if deadline_hit() {
            partial = true;
            break;
        }
        let mut changed = forward_trampolines(events, expressions);
        changed |= forward_break_continue_labels(events, expressions);
        changed |= strip_unreachable_after_terminators(events);
        let mut dead = None;
        events.retain(|event| {
            // Preserve the lexical boundaries even if a preceding transfer makes a
            // following straight-line instruction unreachable.
            if !matches!(event.kind, EventKind::Statement(_)) || event.label().is_some() {
                dead = None;
            } else if dead.is_some_and(|indent| event.indent >= indent) {
                changed = true;
                return false;
            } else {
                dead = event.terminates().then_some(event.indent);
            }
            true
        });

        let fallthroughs: BTreeSet<_> = events
            .iter()
            .enumerate()
            .filter_map(|(index, event)| {
                let target = event.bare_goto()?;
                let direct = events[index + 1..]
                    .iter()
                    .map_while(Event::label)
                    .any(|label| label == target);
                if direct {
                    return Some(index);
                }
                // Switch case fallthrough: `goto L; } case X: L:`
                let sw_fall = matches!(
                    (
                        events.get(index + 1).map(|e| &e.kind),
                        events.get(index + 2).map(|e| &e.kind),
                    ),
                    (
                        Some(EventKind::Close(None)),
                        Some(EventKind::Open(Region::Case { .. })),
                    )
                ) && find_matching_open_hir(events, index + 1).is_some_and(|o| {
                    matches!(events[o].kind, EventKind::Open(Region::Case { .. }))
                }) && events[index + 3..]
                    .iter()
                    .map_while(Event::label)
                    .any(|label| label == target);
                sw_fall.then_some(index)
            })
            .collect();
        changed |= remove(events, &fallthroughs);

        let mut inverted = BTreeSet::new();
        let mut index = 0;
        while index + 2 < events.len() {
            let (first, next) = (&events[index], &events[index + 1]);
            if first.indent == next.indent
                && let EventKind::Statement(StatementKind::ConditionalJump {
                    test,
                    jump: Jump::Block(taken),
                }) = &first.kind
                && events[index + 2].label() == Some(*taken)
                && let Some(skip) = next.bare_goto()
            {
                let test = invert(expressions, first.address, test.clone());
                events[index].kind = EventKind::Statement(StatementKind::ConditionalJump {
                    test,
                    jump: Jump::Block(skip),
                });
                inverted.insert(index + 1);
                index += 1;
            }
            index += 1;
        }
        changed |= remove(events, &inverted);
        let needed_loop: BTreeSet<_> = events.iter().filter_map(Event::goto).collect();
        let before_prune = events.len();
        events.retain(|event| {
            event
                .label()
                .is_none_or(|label| needed_loop.contains(&label))
        });
        if events.len() != before_prune {
            changed = true;
        }
        if rewrite_loop_header_and_exit_gotos(events, expressions) {
            changed = true;
        }
        eidx_cache.invalidate();
        let allow_heavy =
            iter < max_heavy_iters && events.len() <= max_heavy_events && !deadline_hit();
        if allow_heavy {
            let has_gotos = events.iter().any(|e| e.goto().is_some());
            if has_gotos {
                let c = collapse_single_jump_if_to_cond_jump(events);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = coalesce_adjacent_labels(events);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = fold_consecutive_same_target_gotos(events, expressions);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
            }
            let c = strip_empty_if_else(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = inline_one_tail(events);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = uninvert_backward_if_label(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = flatten_if_followed_by_term(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = absorb_terminating_else_post_suffix(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = absorb_if_else_branch_skip_goto(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            if has_gotos {
                for _ in 0..16 {
                    if deadline_hit()
                        || !inline_single_use_blocks_cached(
                            events,
                            expressions,
                            eidx_cache.get(events),
                        )
                    {
                        break;
                    }
                    eidx_cache.invalidate();
                    changed = true;
                }
                let c = duplicate_sibling_fallthrough_joins(events);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
            }
            let c = collapse_ternary_diamonds(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = rewrite_loop_header_and_exit_gotos(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = hoist_label_before_else(events);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = absorb_post_loop_exit_arm(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            if has_gotos {
                let c = hoist_while_one_dominant_exit_goto(events, expressions);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = hoist_switch_dominant_exit_goto(events, expressions, false);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = duplicate_resolving_prefixes(events, expressions);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
            }
            let c = strip_stack_chk_fail_epilogue(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            if enable_sailr {
                let ef = crate::sailr::eager_return_fold(events, expressions, &mut invert);
                if ef > 0 {
                    eager_folded += ef;
                    changed = true;
                    eidx_cache.invalidate();
                }
                let tm = crate::sailr::shared_exit_tail_merge(events, expressions);
                if tm > 0 {
                    tails_merged += tm;
                    changed = true;
                    eidx_cache.invalidate();
                }
            }
            let c = drop_else_after_terminating_then(events);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = invert_if_with_terminating_else(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = flatten_tail_if_else_via_scope_exit(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = fold_assign_before_return(events, expressions);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = normalize_labeled_do_while_latch(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            if has_gotos {
                if enable_sailr {
                    for _ in 0..16 {
                        if deadline_hit()
                            || crate::sailr::duplicate_sailr_tails_cached(
                                events,
                                expressions,
                                false,
                                eidx_cache.get(events),
                            ) == 0
                        {
                            break;
                        }
                        eidx_cache.invalidate();
                        changed = true;
                    }
                    let c = crate::sailr::eliminate_trailing_region_fallthrough_goto(
                        events,
                        expressions,
                    ) > 0;
                    changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                    let c = crate::sailr::structure_if_goto_else(events) > 0;
                    changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                    let c = crate::sailr::structure_backward_goto_loop_cached(
                        events,
                        expressions,
                        eidx_cache.get(events),
                    ) > 0;
                    changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                } else {
                    let c = duplicate_trivial_tails(events, expressions);
                    changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                }
                let c = structure_forward_gotos(events, expressions, &mut invert);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = structure_if_end_forward_gotos(events, expressions);
                changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
            }
            let c = normalize_bottom_tested_while(events, expressions, &mut invert);
            changed |= c;
            if c {
                eidx_cache.invalidate();
            }
        } else if deadline_hit() {
            partial = true;
            break;
        }
        if !changed {
            break;
        }
    }
    if let Some(t) = t_outer {
        eprintln!(
            "[cleanup] outer={}ms iters={} events={}->{}",
            t.elapsed().as_millis(),
            outer_iters_run,
            start_events_len,
            events.len()
        );
    }
    let t_late = prof.then(Instant::now);
    let mut late_iters_run = 0usize;
    if !partial && !deadline_hit() && events.len() <= max_heavy_events {
        lift_for_loops(events, expressions);
        lift_while_latch_to_for(events, expressions);
        lift_while_one_labeled_post_test(events, expressions, &mut invert);
        normalize_labeled_do_while_latch(events, expressions, &mut invert);
        eidx_cache.invalidate();
        let max_late_iters = if events.len() > 24_000 { 96 } else { 256 };
        for _ in 0..max_late_iters {
            late_iters_run += 1;
            if deadline_hit() {
                break;
            }
            let has_gotos = events.iter().any(|e| e.goto().is_some());
            let mut late_changed = false;
            late_changed |= forward_trampolines(events, expressions);
            late_changed |= strip_unreachable_after_terminators(events);
            late_changed |= forward_break_continue_labels(events, expressions);
            late_changed |= unwrap_redundant_do_while_zero(events, expressions);
            if has_gotos {
                late_changed |= collapse_single_jump_if_to_cond_jump(events);
                late_changed |= fold_consecutive_same_target_gotos(events, expressions);
            }
            late_changed |= structure_if_else_absorb(events, expressions, &mut invert);
            late_changed |= uninvert_backward_if_label(events, expressions, &mut invert);
            late_changed |= flatten_if_followed_by_term(events, expressions, &mut invert);
            late_changed |= unlift_else_entry_label(events, expressions);
            late_changed |= absorb_terminating_else_post_suffix(events, expressions);
            late_changed |= absorb_if_else_branch_skip_goto(events, expressions);
            late_changed |= invert_if_with_terminating_else(events, expressions, &mut invert);
            late_changed |= flatten_tail_if_else_via_scope_exit(events, expressions);
            late_changed |= flatten_deep_else_chain_to_dowhile0(events, expressions);
            late_changed |= uninvert_if_else_cross_goto(events, expressions, &mut invert);
            if late_changed {
                eidx_cache.invalidate();
            }
            if has_gotos {
                for _ in 0..12 {
                    if deadline_hit() || !wrap_forward_cleanup_do_while_zero(events, expressions) {
                        break;
                    }
                    eidx_cache.invalidate();
                    late_changed = true;
                }
                for _ in 0..8 {
                    if deadline_hit() || !hoist_while_one_dominant_exit_goto(events, expressions) {
                        break;
                    }
                    eidx_cache.invalidate();
                    late_changed = true;
                }
                let c = hoist_switch_dominant_exit_goto(events, expressions, true);
                late_changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = wrap_switch_second_exit_in_do_while_zero(events, expressions);
                late_changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                for _ in 0..12 {
                    if deadline_hit()
                        || !wrap_same_target_subrange_do_while_zero_cached(
                            events,
                            expressions,
                            eidx_cache.get(events),
                        )
                    {
                        break;
                    }
                    eidx_cache.invalidate();
                    late_changed = true;
                }
            }
            let c = rewrite_loop_header_and_exit_gotos(events, expressions);
            late_changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = lift_while_latch_to_for(events, expressions);
            late_changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = lift_while_one_labeled_post_test(events, expressions, &mut invert);
            late_changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = normalize_labeled_do_while_latch(events, expressions, &mut invert);
            late_changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            let c = hoist_label_before_else(events);
            late_changed |= c;
            if c {
                eidx_cache.invalidate();
            }
            if has_gotos {
                let c = duplicate_resolving_prefixes(events, expressions);
                late_changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                for _ in 0..8 {
                    if deadline_hit() || !duplicate_trivial_loop_tails(events, expressions) {
                        break;
                    }
                    eidx_cache.invalidate();
                    late_changed = true;
                }
                for _ in 0..16 {
                    if deadline_hit()
                        || !inline_single_use_blocks_cached(
                            events,
                            expressions,
                            eidx_cache.get(events),
                        )
                    {
                        break;
                    }
                    eidx_cache.invalidate();
                    late_changed = true;
                }
                let c = duplicate_sibling_fallthrough_joins(events);
                late_changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                if enable_sailr {
                    let c = crate::sailr::eliminate_trailing_region_fallthrough_goto(
                        events,
                        expressions,
                    ) > 0;
                    late_changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                    let c = crate::sailr::structure_if_goto_else(events) > 0;
                    late_changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                }
                let c = structure_forward_gotos(events, expressions, &mut invert);
                late_changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                let c = structure_if_end_forward_gotos(events, expressions);
                late_changed |= c;
                if c {
                    eidx_cache.invalidate();
                }
                if enable_sailr {
                    let c = crate::sailr::structure_backward_goto_loop_cached(
                        events,
                        expressions,
                        eidx_cache.get(events),
                    ) > 0;
                    late_changed |= c;
                    if c {
                        eidx_cache.invalidate();
                    }
                    for _ in 0..16 {
                        if deadline_hit()
                            || crate::sailr::duplicate_sailr_tails_cached(
                                events,
                                expressions,
                                true,
                                eidx_cache.get(events),
                            ) == 0
                        {
                            break;
                        }
                        eidx_cache.invalidate();
                        late_changed = true;
                    }
                }
            }
            if !late_changed {
                break;
            }
            let needed_late: BTreeSet<_> = events.iter().filter_map(Event::goto).collect();
            events.retain(|event| {
                event
                    .label()
                    .is_none_or(|label| needed_late.contains(&label))
            });
            eidx_cache.invalidate();
        }
    }
    if let Some(t) = t_late {
        eprintln!(
            "[cleanup] late={}ms iters={} events={}",
            t.elapsed().as_millis(),
            late_iters_run,
            events.len()
        );
    }
    unwrap_redundant_do_while_zero(events, expressions);
    rewrite_loop_header_and_exit_gotos(events, expressions);
    let needed: BTreeSet<_> = events.iter().filter_map(Event::goto).collect();
    events.retain(|event| event.label().is_none_or(|label| needed.contains(&label)));
    strip_empty_if_else(events, expressions, &mut invert);
    eliminate_redundant_copies(events, expressions);
    (eager_folded, tails_merged, partial)
}

pub(super) fn remove(events: &mut Vec<Event>, indices: &BTreeSet<usize>) -> bool {
    if indices.is_empty() {
        return false;
    }
    let mut index = 0;
    events.retain(|_| {
        let keep = !indices.contains(&index);
        index += 1;
        keep
    });
    true
}

pub(super) fn find_matching_open_hir(events: &[Event], close_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for k in (0..=close_idx).rev() {
        match events[k].kind {
            EventKind::Close(_) => depth += 1,
            EventKind::Open(_) => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(k);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn find_top_level_else_hir(
    events: &[Event],
    open_idx: usize,
    close_idx: usize,
) -> Option<usize> {
    let mut depth = 0isize;
    for (k, ev) in events.iter().enumerate().take(close_idx).skip(open_idx + 1) {
        match ev.kind {
            EventKind::Open(_) => depth += 1,
            EventKind::Close(_) => depth -= 1,
            EventKind::Else if depth == 0 => return Some(k),
            _ => {}
        }
    }
    None
}

pub(crate) fn prev_event_terminates(events: &[Event], idx: usize) -> bool {
    prev_event_terminates_ex(events, None, idx)
}

pub(crate) fn prev_event_terminates_ex(
    events: &[Event],
    expressions: Option<&[HirExpression]>,
    idx: usize,
) -> bool {
    prev_event_terminates_inner(events, expressions, idx, 0)
}

fn has_unnested_break_to_scope(events: &[Event], open_idx: usize, close_idx: usize) -> bool {
    let mut depth = 0usize;
    let mut breakable_stack: Vec<bool> = Vec::new();
    for ev in &events[open_idx + 1..close_idx] {
        match &ev.kind {
            EventKind::Open(
                Region::While { .. } | Region::For { .. } | Region::DoWhile | Region::Switch { .. },
            ) => {
                breakable_stack.push(true);
                depth += 1;
            }
            EventKind::Open(_) => {
                breakable_stack.push(false);
            }
            EventKind::Close(_) => {
                if breakable_stack.pop() == Some(true) {
                    depth = depth.saturating_sub(1);
                }
            }
            EventKind::Statement(
                StatementKind::Jump { jump: Jump::Break }
                | StatementKind::ConditionalJump {
                    jump: Jump::Break, ..
                },
            ) if depth == 0 => return true,
            _ => {}
        }
    }
    false
}

fn switch_has_top_level_default(events: &[Event], open_idx: usize, close_idx: usize) -> bool {
    let mut depth = 0usize;
    for ev in &events[open_idx + 1..close_idx] {
        match &ev.kind {
            EventKind::Open(Region::Case { is_default, .. }) if depth == 0 && *is_default => {
                return true;
            }
            EventKind::Open(_) => depth += 1,
            EventKind::Close(_) => depth = depth.saturating_sub(1),
            _ => {}
        }
    }
    false
}

fn prev_event_terminates_inner(
    events: &[Event],
    expressions: Option<&[HirExpression]>,
    idx: usize,
    depth: usize,
) -> bool {
    if idx == 0 || depth > 8 {
        return false;
    }
    if events[idx - 1].terminates() {
        return true;
    }
    match &events[idx - 1].kind {
        EventKind::Close(None) => {
            let Some(open_idx) = find_matching_open_hir(events, idx - 1) else {
                return false;
            };
            match &events[open_idx].kind {
                EventKind::Open(Region::If { .. }) => {
                    if let Some(else_idx) = find_top_level_else_hir(events, open_idx, idx - 1) {
                        return else_idx > open_idx + 1
                            && idx - 1 > else_idx + 1
                            && prev_event_terminates_inner(
                                events,
                                expressions,
                                else_idx,
                                depth + 1,
                            )
                            && prev_event_terminates_inner(
                                events,
                                expressions,
                                idx - 1,
                                depth + 1,
                            );
                    }
                    false
                }
                EventKind::Open(Region::While { test } | Region::For { test, .. }) => {
                    expressions.is_some_and(|e| is_const_one_pred(e, test))
                        && !has_unnested_break_to_scope(events, open_idx, idx - 1)
                }
                EventKind::Open(Region::Switch { .. }) => {
                    switch_has_top_level_default(events, open_idx, idx - 1)
                        && all_cases_terminate(events, idx - 1)
                        && !has_unnested_break_to_scope(events, open_idx, idx - 1)
                }
                _ => false,
            }
        }
        EventKind::Close(Some(pt)) => {
            if let Some(exprs) = expressions
                && is_const_zero_pred(exprs, pt)
                && let Some(open_idx) = find_matching_open_hir(events, idx - 1)
                && matches!(events[open_idx].kind, EventKind::Open(Region::DoWhile))
            {
                return prev_event_terminates_inner(events, expressions, idx - 1, depth + 1)
                    && !has_unnested_break_to_scope(events, open_idx, idx - 1);
            }
            false
        }
        _ => false,
    }
}

pub(crate) fn transparent_dowhile_zero_skip_end(
    events: &[Event],
    expressions: &[HirExpression],
    open_to_close: Option<&[Option<usize>]>,
    pos: usize,
) -> Option<usize> {
    if !matches!(
        events.get(pos).map(|e| &e.kind),
        Some(EventKind::Open(Region::DoWhile))
    ) {
        return None;
    }
    if !matches!(
        events.get(pos + 1).map(|e| &e.kind),
        Some(EventKind::Statement(StatementKind::Jump {
            jump: Jump::Break
        }))
    ) {
        return None;
    }
    let close_idx = match open_to_close {
        Some(otc) => otc.get(pos).copied().flatten()?,
        None => find_matching_close(events, pos)?,
    };
    if close_idx <= pos + 1 {
        return None;
    }
    match events.get(close_idx).map(|e| &e.kind) {
        Some(EventKind::Close(Some(pt))) if is_const_zero_pred(expressions, pt) => {
            Some(close_idx + 1)
        }
        _ => None,
    }
}

pub(super) fn matching_open_is_dowhile(events: &[Event], close_idx: usize) -> bool {
    let mut depth = 0usize;
    for k in (0..=close_idx).rev() {
        match events[k].kind {
            EventKind::Close(_) => depth += 1,
            EventKind::Open(ref r) => {
                let Some(next) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next;
                if depth == 0 {
                    return matches!(r, Region::DoWhile);
                }
            }
            _ => {}
        }
    }
    false
}

pub(crate) fn is_const_zero_pred(expressions: &[HirExpression], pred: &Predicate) -> bool {
    pred.comparison.is_none()
        && pred.tree.is_none()
        && matches!(
            expressions.get(pred.expression).map(|e| &e.kind),
            Some(ExpressionKind::Constant { value: 0 })
        )
}

pub(crate) fn is_const_nonzero_pred(expressions: &[HirExpression], pred: &Predicate) -> bool {
    pred.comparison.is_none()
        && pred.tree.is_none()
        && matches!(
            expressions.get(pred.expression).map(|e| &e.kind),
            Some(ExpressionKind::Constant { value }) if *value != 0
        )
}

/// Returns true iff `ev` is a direct call to a standard C/POSIX/runtime noreturn function.
///
/// NOTE: Intentionally NOT wired into `Event::terminates()` so dead-code stripping cannot
/// drop cold blocks after noreturn calls (preserving Rule 7 provenance counts).
pub(crate) fn is_noreturn_hir_call(expressions: &[HirExpression], ev: &Event) -> bool {
    let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind else {
        return false;
    };
    if !matches!(instruction.op, Op::Call | Op::CallInd) {
        return false;
    }
    let txt = crate::hir::printer::render_instruction(expressions, instruction);
    let call_part = txt
        .rsplit_once(" = ")
        .map_or(txt.as_str(), |(_, rhs)| rhs)
        .trim();
    let Some((callee_raw, _)) = call_part.split_once('(') else {
        return false;
    };
    let callee = callee_raw.trim().split('@').next().unwrap_or("");
    let bare = callee.trim_start_matches('_');
    matches!(
        callee,
        "abort"
            | "exit"
            | "_exit"
            | "_Exit"
            | "__assert_fail"
            | "__stack_chk_fail"
            | "__stack_chk_fail_local"
            | "__chk_fail"
            | "_gpgrt_log_assert"
            | "gpgrt_log_assert"
            | "gpgrt_log_fatal"
            | "gpgrt_log_bug"
            | "longjmp"
            | "_longjmp"
            | "siglongjmp"
            | "__cxa_throw"
            | "__cxa_rethrow"
            | "err"
            | "errx"
            | "verr"
            | "verrx"
    ) || matches!(
        bare,
        "assert_fail" | "stack_chk_fail" | "stack_chk_fail_local" | "chk_fail"
    )
}

/// Returns true iff `events[idx..=idx+2]` is `while (const_nonzero) { <noreturn/single call>; }`.
pub(crate) fn is_infinite_noreturn_loop_at(
    events: &[Event],
    expressions: &[HirExpression],
    idx: usize,
) -> bool {
    let (Some(open_ev), Some(body_ev), Some(close_ev)) =
        (events.get(idx), events.get(idx + 1), events.get(idx + 2))
    else {
        return false;
    };
    matches!(
        &open_ev.kind,
        EventKind::Open(Region::While { test }) if is_const_nonzero_pred(expressions, test)
    ) && matches!(&close_ev.kind, EventKind::Close(None))
        && matches!(
            &body_ev.kind,
            EventKind::Statement(StatementKind::Instruction { instruction })
                if matches!(instruction.op, Op::Call | Op::CallInd)
        )
}

pub(super) fn if_fallthrough_reaches_label_or_goto(
    events: &[Event],
    expressions: Option<&[HirExpression]>,
    start: usize,
    target: usize,
    allow_bare_goto: bool,
) -> bool {
    let mut k = start;
    let mut hops = 0usize;
    while k < events.len() && hops < 64 {
        hops += 1;
        match &events[k].kind {
            EventKind::Open(Region::DoWhile) => {
                if let Some(exprs) = expressions
                    && let Some(next_k) = transparent_dowhile_zero_skip_end(events, exprs, None, k)
                {
                    k = next_k;
                } else {
                    return false;
                }
            }
            EventKind::Else => {
                let Some(cidx) = find_else_close(events, k) else {
                    return false;
                };
                k = cidx + 1;
            }
            EventKind::Close(None) => {
                let Some(open_idx) = find_matching_open_hir(events, k) else {
                    return false;
                };
                match &events[open_idx].kind {
                    EventKind::Open(Region::If { .. } | Region::Switch { .. }) => {
                        k += 1;
                    }
                    EventKind::Open(Region::Case { .. })
                        if matches!(
                            events.get(k + 1).map(|e| &e.kind),
                            Some(EventKind::Close(None))
                        ) && find_matching_open_hir(events, k + 1).is_some_and(|sw| {
                            matches!(events[sw].kind, EventKind::Open(Region::Switch { .. }))
                        }) =>
                    {
                        k += 2;
                    }
                    EventKind::Open(Region::Case { .. }) => return false,
                    _ => return false,
                }
            }
            EventKind::Close(Some(pt)) => {
                if expressions.is_some_and(|exprs| {
                    matching_open_is_dowhile(events, k) && is_const_zero_pred(exprs, pt)
                }) {
                    k += 1;
                } else {
                    return false;
                }
            }
            EventKind::Statement(StatementKind::Label { block }) => {
                if *block == target {
                    return true;
                }
                k += 1;
            }
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(dst),
            }) if allow_bare_goto && *dst == target => return true,
            _ => return false,
        }
    }
    false
}

pub(super) fn if_fallthrough_reaches_label(events: &[Event], start: usize, target: usize) -> bool {
    if_fallthrough_reaches_label_or_goto(events, None, start, target, false)
}

pub(super) fn is_const_one_pred(expressions: &[HirExpression], pred: &Predicate) -> bool {
    pred.comparison.is_none()
        && pred.tree.is_none()
        && matches!(
            expressions.get(pred.expression).map(|e| &e.kind),
            Some(ExpressionKind::Constant { value: 1 })
        )
}

pub(crate) fn max_event_label(events: &[Event]) -> usize {
    let mut max_lbl = 0usize;
    for ev in events {
        if let Some(l) = ev.label() {
            max_lbl = max_lbl.max(l);
        }
        match &ev.kind {
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(t),
            })
            | EventKind::Statement(StatementKind::ConditionalJump {
                jump: Jump::Block(t),
                ..
            }) => {
                max_lbl = max_lbl.max(*t);
            }
            _ => {}
        }
    }
    max_lbl
}

pub(super) fn is_c_cast_leading_type_token(tok: &str) -> bool {
    matches!(
        tok,
        "void"
            | "char"
            | "short"
            | "int"
            | "long"
            | "float"
            | "double"
            | "bool"
            | "_Bool"
            | "signed"
            | "unsigned"
            | "const"
            | "volatile"
            | "struct"
            | "union"
            | "enum"
            | "int8_t"
            | "uint8_t"
            | "int16_t"
            | "uint16_t"
            | "int32_t"
            | "uint32_t"
            | "int64_t"
            | "uint64_t"
            | "intptr_t"
            | "uintptr_t"
            | "size_t"
            | "ssize_t"
            | "ptrdiff_t"
            | "__int128"
    ) || tok.starts_with("auto_s_")
}

/// Counts C type-cast expressions in a formatted override string, ignoring
/// plain calls, grouping parens, `sizeof(...)`, and string/char literals.
pub(crate) fn count_format_override_casts(s: &str) -> usize {
    let bytes = s.as_bytes();
    let n = bytes.len();
    let mut casts = 0usize;
    let mut i = 0usize;
    while i < n {
        let b = bytes[i];
        if b == b'"' || b == b'\'' {
            let quote = b;
            i += 1;
            while i < n {
                if bytes[i] == b'\\' {
                    i += 2;
                } else if bytes[i] == quote {
                    i += 1;
                    break;
                } else {
                    i += 1;
                }
            }
            continue;
        }
        if b != b'(' {
            i += 1;
            continue;
        }
        let prefix = s[..i].trim_end();
        let preceded_by_sizeof = prefix.ends_with("sizeof")
            && prefix[..prefix.len() - 6]
                .chars()
                .next_back()
                .is_none_or(|c| !(c.is_ascii_alphanumeric() || c == '_'));
        // Find matching ')' respecting quotes and nested parens.
        let mut depth = 1usize;
        let mut j = i + 1;
        while j < n && depth > 0 {
            let bj = bytes[j];
            if bj == b'"' || bj == b'\'' {
                let quote = bj;
                j += 1;
                while j < n {
                    if bytes[j] == b'\\' {
                        j += 2;
                    } else if bytes[j] == quote {
                        j += 1;
                        break;
                    } else {
                        j += 1;
                    }
                }
                continue;
            }
            if bj == b'(' {
                depth += 1;
            } else if bj == b')' {
                depth -= 1;
            }
            j += 1;
        }
        if depth != 0 {
            i += 1;
            continue;
        }
        let inner = s[i + 1..j - 1].trim_start();
        let lead: String = inner
            .chars()
            .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
            .collect();
        if !preceded_by_sizeof && is_c_cast_leading_type_token(&lead) {
            casts += 1;
            i = j;
        } else {
            i += 1;
        }
    }
    casts
}

pub(crate) fn count_expr_casts(
    expressions: &[HirExpression],
    expr_id: ExprId,
    depth: usize,
) -> usize {
    if depth > 12 {
        return 0;
    }
    let Some(expr) = expressions.get(expr_id) else {
        return 0;
    };
    if let Some(ov) = expr.format_override.as_deref() {
        return count_format_override_casts(ov);
    }
    match &expr.kind {
        ExpressionKind::Cast { operand, .. } => {
            1 + count_expr_casts(expressions, *operand, depth + 1)
        }
        ExpressionKind::Operation { operands, .. } => operands
            .iter()
            .map(|&id| count_expr_casts(expressions, id, depth + 1))
            .sum(),
        ExpressionKind::LogicalNot { operand }
        | ExpressionKind::AddrOf { operand }
        | ExpressionKind::FieldAccess { base: operand, .. } => {
            count_expr_casts(expressions, *operand, depth + 1)
        }
        ExpressionKind::LogicalAnd { left, right }
        | ExpressionKind::LogicalOr { left, right }
        | ExpressionKind::ArrayIndex {
            base: left,
            index: right,
        } => {
            count_expr_casts(expressions, *left, depth + 1)
                + count_expr_casts(expressions, *right, depth + 1)
        }
        ExpressionKind::Ternary {
            cond,
            then_val,
            else_val,
        } => {
            count_expr_casts(expressions, *cond, depth + 1)
                + count_expr_casts(expressions, *then_val, depth + 1)
                + count_expr_casts(expressions, *else_val, depth + 1)
        }
        ExpressionKind::Call { args, .. } => args
            .iter()
            .map(|&id| count_expr_casts(expressions, id, depth + 1))
            .sum(),
        _ => 0,
    }
}

pub(super) fn count_pred_casts(expressions: &[HirExpression], pred: &Predicate) -> usize {
    if let Some(tree) = &pred.tree {
        match tree {
            PredicateTree::And(v) | PredicateTree::Or(v) => {
                v.iter().map(|p| count_pred_casts(expressions, p)).sum()
            }
        }
    } else if let Some(cmp) = &pred.comparison {
        count_expr_casts(expressions, cmp.left, 0) + count_expr_casts(expressions, cmp.right, 0)
    } else {
        count_expr_casts(expressions, pred.expression, 0)
    }
}

pub(crate) fn count_events_casts(events: &[Event], expressions: &[HirExpression]) -> usize {
    let mut total = 0usize;
    for ev in events {
        match &ev.kind {
            EventKind::Statement(StatementKind::Instruction { instruction }) => {
                if let Some(ov) = instruction.format_override.as_deref() {
                    total += count_format_override_casts(ov);
                } else {
                    if let Some(res) = instruction.result {
                        total += count_expr_casts(expressions, res, 0);
                    }
                    for &op in &instruction.operands {
                        total += count_expr_casts(expressions, op, 0);
                    }
                }
            }
            EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                total += count_pred_casts(expressions, test);
            }
            EventKind::Open(Region::If { test } | Region::While { test }) => {
                total += count_pred_casts(expressions, test);
            }
            EventKind::Open(Region::For { init, test, step }) => {
                total += count_pred_casts(expressions, test);
                for clause in [init, step] {
                    if clause.op != ForAssignOp::Nop {
                        total += count_expr_casts(expressions, clause.target, 0)
                            + count_expr_casts(expressions, clause.value, 0);
                    }
                }
            }
            EventKind::Open(Region::Switch { selector, .. }) => {
                total += count_expr_casts(expressions, *selector, 0);
            }
            EventKind::Close(Some(test)) => {
                total += count_pred_casts(expressions, test);
            }
            _ => {}
        }
    }
    total
}

pub(super) fn return_is_cast_free(ev: &Event, expressions: &[HirExpression]) -> bool {
    let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind else {
        return false;
    };
    instruction.op == Op::Return
        && instruction
            .format_override
            .as_deref()
            .is_none_or(|s| !s.contains('('))
        && instruction
            .operands
            .iter()
            .all(|&id| expr_is_cast_free(expressions, id, 0))
}

pub(super) fn expr_is_cast_free(
    expressions: &[HirExpression],
    expr_id: ExprId,
    depth: usize,
) -> bool {
    if depth > 8 {
        return false;
    }
    let Some(expr) = expressions.get(expr_id) else {
        return false;
    };
    if expr
        .format_override
        .as_deref()
        .is_some_and(|s| s.contains('('))
    {
        return false;
    }
    match &expr.kind {
        ExpressionKind::Variable { .. }
        | ExpressionKind::Constant { .. }
        | ExpressionKind::StringLiteral { .. }
        | ExpressionKind::Symbol { .. } => true,
        ExpressionKind::Operation {
            op:
                Op::Copy
                | Op::Add
                | Op::Sub
                | Op::Mul
                | Op::And
                | Op::Or
                | Op::Xor
                | Op::Not
                | Op::Neg
                | Op::Shl
                | Op::LShr
                | Op::AShr,
            operands,
            ..
        } => operands
            .iter()
            .all(|&id| expr_is_cast_free(expressions, id, depth + 1)),
        ExpressionKind::LogicalNot { operand } | ExpressionKind::AddrOf { operand } => {
            expr_is_cast_free(expressions, *operand, depth + 1)
        }
        _ => false,
    }
}

pub(crate) fn stmt_is_simple_cast_free(ev: &Event, expressions: &[HirExpression]) -> bool {
    let EventKind::Statement(StatementKind::Instruction { instruction }) = &ev.kind else {
        return false;
    };
    matches!(
        instruction.op,
        Op::Copy
            | Op::Add
            | Op::Sub
            | Op::Mul
            | Op::And
            | Op::Or
            | Op::Xor
            | Op::Not
            | Op::Neg
            | Op::Shl
            | Op::LShr
            | Op::AShr
    ) && instruction
        .format_override
        .as_deref()
        .is_none_or(|s| !s.contains('('))
        && instruction
            .result
            .is_none_or(|id| expr_is_cast_free(expressions, id, 0))
        && instruction
            .operands
            .iter()
            .all(|&id| expr_is_cast_free(expressions, id, 0))
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum CleanupScopeKind {
    Loop(usize),
    Switch(usize),
    Other,
}

pub(crate) fn breakable_scopes_at(events: &[Event]) -> Vec<(Option<usize>, Option<usize>)> {
    let mut loop_stack: Vec<usize> = Vec::new();
    let mut breakable_stack: Vec<usize> = Vec::new();
    let mut scope_stack: Vec<CleanupScopeKind> = Vec::new();
    let mut out = Vec::with_capacity(events.len());
    for (idx, ev) in events.iter().enumerate() {
        out.push((loop_stack.last().copied(), breakable_stack.last().copied()));
        match &ev.kind {
            EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                loop_stack.push(idx);
                breakable_stack.push(idx);
                scope_stack.push(CleanupScopeKind::Loop(idx));
            }
            EventKind::Open(Region::Switch { .. }) => {
                breakable_stack.push(idx);
                scope_stack.push(CleanupScopeKind::Switch(idx));
            }
            EventKind::Open(_) => scope_stack.push(CleanupScopeKind::Other),
            EventKind::Close(_) => match scope_stack.pop() {
                Some(CleanupScopeKind::Loop(_)) => {
                    loop_stack.pop();
                    breakable_stack.pop();
                }
                Some(CleanupScopeKind::Switch(_)) => {
                    breakable_stack.pop();
                }
                _ => {}
            },
            _ => {}
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum BreakDest {
    Pos(usize),
    Continue(usize),
}

pub(crate) fn effective_break_dest(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    scopes: &[(Option<usize>, Option<usize>)],
    mut break_open: usize,
) -> Option<BreakDest> {
    for _ in 0..6 {
        let close_idx = eidx.open_to_close.get(break_open).copied().flatten()?;
        let mut walk_pos = close_idx + 1;
        for _ in 0..64 {
            match events.get(walk_pos).map(|e| &e.kind) {
                Some(EventKind::Statement(StatementKind::Label { .. })) => {
                    walk_pos += 1;
                }
                Some(EventKind::Else) => {
                    let c_idx = eidx.else_to_close.get(walk_pos).copied().flatten()?;
                    if c_idx <= walk_pos {
                        return None;
                    }
                    walk_pos = c_idx + 1;
                }
                Some(EventKind::Close(Some(pt))) => {
                    let o_idx = eidx.close_to_open.get(walk_pos).copied().flatten()?;
                    if matches!(events[o_idx].kind, EventKind::Open(Region::DoWhile)) {
                        if is_const_zero_pred(expressions, pt) {
                            walk_pos += 1;
                        } else {
                            return Some(BreakDest::Continue(o_idx));
                        }
                    } else {
                        break;
                    }
                }
                Some(EventKind::Close(None)) => {
                    let o_idx = eidx.close_to_open.get(walk_pos).copied().flatten()?;
                    match &events[o_idx].kind {
                        EventKind::Open(Region::If { .. } | Region::Switch { .. }) => {
                            walk_pos += 1;
                        }
                        EventKind::Open(Region::Case { .. }) => {
                            let next_close = walk_pos + 1;
                            if matches!(
                                events.get(next_close).map(|e| &e.kind),
                                Some(EventKind::Close(None))
                            ) && eidx
                                .close_to_open
                                .get(next_close)
                                .copied()
                                .flatten()
                                .is_some_and(|sw| {
                                    matches!(
                                        events[sw].kind,
                                        EventKind::Open(Region::Switch { .. })
                                    )
                                })
                            {
                                walk_pos += 2;
                            } else {
                                break;
                            }
                        }
                        EventKind::Open(Region::While { .. } | Region::For { .. }) => {
                            return Some(BreakDest::Continue(o_idx));
                        }
                        _ => break,
                    }
                }
                _ => break,
            }
        }
        match events.get(walk_pos).map(|e| &e.kind) {
            Some(EventKind::Statement(StatementKind::Jump { jump: Jump::Break })) => {
                break_open = scopes.get(walk_pos).and_then(|s| s.1)?;
            }
            Some(EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            })) => {
                let cont_open = scopes.get(walk_pos).and_then(|s| s.0)?;
                return Some(BreakDest::Continue(cont_open));
            }
            _ => return Some(BreakDest::Pos(walk_pos)),
        }
    }
    None
}

pub(crate) fn break_scopes_equiv(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    scopes: &[(Option<usize>, Option<usize>)],
    b1: usize,
    b2: usize,
) -> bool {
    if b1 == b2 {
        return true;
    }
    matches!(
        (
            effective_break_dest(events, expressions, eidx, scopes, b1),
            effective_break_dest(events, expressions, eidx, scopes, b2),
        ),
        (Some(d1), Some(d2)) if d1 == d2
    )
}

pub(crate) fn effective_cont_dest(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    scopes: &[(Option<usize>, Option<usize>)],
    cont_open: usize,
) -> Option<usize> {
    if matches!(
        events.get(cont_open).map(|e| &e.kind),
        Some(EventKind::Open(Region::DoWhile))
    ) && let Some(close_idx) = eidx.open_to_close.get(cont_open).copied().flatten()
        && matches!(
            events.get(close_idx).map(|e| &e.kind),
            Some(EventKind::Close(Some(pt))) if is_const_zero_pred(expressions, pt)
        )
    {
        return match effective_break_dest(events, expressions, eidx, scopes, cont_open) {
            Some(BreakDest::Continue(loop_open)) => Some(loop_open),
            _ => Some(cont_open),
        };
    }
    Some(cont_open)
}

pub(crate) fn cont_scopes_equiv(
    events: &[Event],
    expressions: &[HirExpression],
    eidx: &EventIndex,
    scopes: &[(Option<usize>, Option<usize>)],
    c1: usize,
    c2: usize,
) -> bool {
    if c1 == c2 {
        return true;
    }
    matches!(
        (
            effective_cont_dest(events, expressions, eidx, scopes, c1),
            effective_cont_dest(events, expressions, eidx, scopes, c2),
        ),
        (Some(d1), Some(d2)) if d1 == d2
    )
}

pub(super) fn find_matching_close(events: &[Event], open_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (idx, ev) in events.iter().enumerate().skip(open_idx) {
        match ev.kind {
            EventKind::Open(_) => depth += 1,
            EventKind::Close(_) => {
                depth = depth.checked_sub(1)?;
                if depth == 0 {
                    return Some(idx);
                }
            }
            _ => {}
        }
    }
    None
}

pub(super) fn matching_open_is_if(events: &[Event], close_idx: usize) -> bool {
    let mut depth = 0usize;
    for k in (0..=close_idx).rev() {
        match events[k].kind {
            EventKind::Close(_) => depth += 1,
            EventKind::Open(ref r) => {
                let Some(next) = depth.checked_sub(1) else {
                    return false;
                };
                depth = next;
                if depth == 0 {
                    return matches!(r, Region::If { .. });
                }
            }
            _ => {}
        }
    }
    false
}

pub(super) fn find_else_close(events: &[Event], else_idx: usize) -> Option<usize> {
    let mut depth = 0usize;
    for (m, ev) in events.iter().enumerate().skip(else_idx + 1) {
        match ev.kind {
            EventKind::Open(_) => depth += 1,
            EventKind::Close(_) => {
                if depth == 0 {
                    return Some(m);
                }
                depth -= 1;
            }
            _ => {}
        }
    }
    None
}

#[cfg(test)]
mod tests;
