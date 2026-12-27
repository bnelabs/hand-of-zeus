#![forbid(unsafe_code)]

use super::*;

pub(super) fn header_labels_before(events: &[Event], open_idx: usize, target: usize) -> bool {
    let mut idx = open_idx;
    while idx > 0 {
        idx -= 1;
        let Some(lbl) = events[idx].label() else {
            break;
        };
        if lbl == target {
            return true;
        }
    }
    false
}

pub(super) fn is_header_continuable_loop(region: &Region) -> bool {
    matches!(region, Region::While { .. })
        || matches!(
            region,
            Region::For { init, step, .. }
                if init.op == crate::hir::ForAssignOp::Nop
                    && step.op == crate::hir::ForAssignOp::Nop
        )
}

pub(super) fn outer_loop_header_or_tail_matches(
    events: &[Event],
    open_to_close: &[Option<usize>],
    loop_open: usize,
    target: usize,
) -> bool {
    let Some(EventKind::Open(region)) = events.get(loop_open).map(|e| &e.kind) else {
        return false;
    };
    if !is_header_continuable_loop(region) {
        return false;
    }
    if header_labels_before(events, loop_open, target) {
        return true;
    }
    open_to_close
        .get(loop_open)
        .copied()
        .flatten()
        .and_then(|c| c.checked_sub(1))
        .and_then(|p| events.get(p).and_then(Event::label))
        == Some(target)
}

pub(super) fn rewrite_loop_header_and_exit_gotos(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    #[derive(Clone, Copy)]
    enum ActiveScope {
        Loop {
            open_idx: usize,
            tail_label: Option<usize>,
            exit_label: Option<usize>,
            close_idx: Option<usize>,
            is_while: bool,
            allow_header_continue: bool,
            is_dw_zero: bool,
        },
        Switch {
            exit_label: Option<usize>,
            close_idx: Option<usize>,
        },
        Other,
    }

    let label_matches_run_after = |evs: &[Event], pos: usize, target: usize| -> bool {
        evs[pos..]
            .iter()
            .map_while(Event::label)
            .any(|l| l == target)
    };
    let label_matches_run_before = |evs: &[Event], pos: usize, target: usize| -> bool {
        evs[..pos]
            .iter()
            .rev()
            .map_while(Event::label)
            .any(|l| l == target)
    };

    let eidx = EventIndex::build(events);
    let scopes_bc = breakable_scopes_at(events);
    let open_to_close = &eidx.open_to_close;

    let mut changed = false;
    let mut remove_indices = BTreeSet::new();
    let mut scopes: Vec<ActiveScope> = Vec::new();
    let mut i = 0usize;
    while i < events.len() {
        match &events[i].kind {
            EventKind::Open(region) => {
                let is_while = matches!(region, Region::While { .. });
                let is_for = matches!(region, Region::For { .. });
                let allow_header_continue = is_header_continuable_loop(region);
                let is_loop = matches!(
                    region,
                    Region::While { .. } | Region::For { .. } | Region::DoWhile
                );
                let is_switch = matches!(region, Region::Switch { .. });
                let close_idx = open_to_close[i];
                let exit_label = close_idx.and_then(|c| events.get(c + 1).and_then(Event::label));
                let tail_label = if is_while || is_for {
                    close_idx.and_then(|c| c.checked_sub(1).and_then(|p| events[p].label()))
                } else {
                    None
                };
                if is_loop {
                    let is_dw_zero = matches!(region, Region::DoWhile)
                        && close_idx.is_some_and(|c| {
                            matches!(
                                &events[c].kind,
                                EventKind::Close(Some(pt)) if is_const_zero_pred(expressions, pt)
                            )
                        });
                    scopes.push(ActiveScope::Loop {
                        open_idx: i,
                        tail_label,
                        exit_label,
                        close_idx,
                        is_while: is_while || is_for,
                        allow_header_continue,
                        is_dw_zero,
                    });
                } else if is_switch {
                    scopes.push(ActiveScope::Switch {
                        exit_label,
                        close_idx,
                    });
                } else {
                    scopes.push(ActiveScope::Other);
                }
            }
            EventKind::Close(_) => {
                if let Some(ActiveScope::Loop { .. }) = scopes.pop()
                    && i > 0
                    && matches!(
                        events[i - 1].kind,
                        EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Continue
                        })
                    )
                {
                    remove_indices.insert(i - 1);
                    changed = true;
                }
            }
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(t),
            })
            | EventKind::Statement(StatementKind::ConditionalJump {
                jump: Jump::Block(t),
                ..
            }) => {
                let target = *t;
                let innermost_loop_header = scopes.iter().rev().find_map(|s| match s {
                    ActiveScope::Loop {
                        open_idx,
                        tail_label,
                        close_idx,
                        is_while,
                        allow_header_continue,
                        is_dw_zero,
                        ..
                    } => Some((
                        *open_idx,
                        *tail_label,
                        *close_idx,
                        *is_while,
                        *allow_header_continue,
                        *is_dw_zero,
                    )),
                    _ => None,
                });
                let innermost_exit = scopes.iter().rev().find_map(|s| match s {
                    ActiveScope::Loop {
                        exit_label,
                        close_idx,
                        ..
                    }
                    | ActiveScope::Switch {
                        exit_label,
                        close_idx,
                    } => Some((*exit_label, *close_idx)),
                    ActiveScope::Other => None,
                });
                let in_switch_under_loop = scopes.iter().rev().find_map(|s| match s {
                    ActiveScope::Loop { .. } => Some(false),
                    ActiveScope::Switch { .. } => Some(true),
                    ActiveScope::Other => None,
                }) == Some(true);
                let cont_match =
                    (if let Some((open_idx, tail, close_idx, is_w, allow_hdr, is_dw_zero)) =
                        innermost_loop_header
                    {
                        (allow_hdr && header_labels_before(events, open_idx, target))
                            || (is_w
                                && (tail == Some(target)
                                    || open_to_close[open_idx].is_some_and(|c| {
                                        label_matches_run_before(events, c, target)
                                    })))
                            || (is_dw_zero
                                && in_switch_under_loop
                                && close_idx.is_some_and(|c| {
                                    label_matches_run_after(events, c + 1, target)
                                }))
                    } else {
                        false
                    }) || scopes_bc[i].0.is_some_and(|c_open| {
                        effective_cont_dest(events, expressions, &eidx, &scopes_bc, c_open)
                            .is_some_and(|outer_loop| {
                                outer_loop != c_open
                                    && outer_loop_header_or_tail_matches(
                                        events,
                                        open_to_close,
                                        outer_loop,
                                        target,
                                    )
                            })
                    });
                let break_match = if let Some((ex, close_idx)) = innermost_exit
                    && (ex == Some(target)
                        || close_idx.is_some_and(|c| {
                            label_matches_run_after(events, c + 1, target)
                                || if_fallthrough_reaches_label_or_goto(
                                    events,
                                    Some(expressions),
                                    c + 1,
                                    target,
                                    true,
                                )
                        })) {
                    true
                } else if let Some(b_open) = scopes_bc[i].1 {
                    match effective_break_dest(events, expressions, &eidx, &scopes_bc, b_open) {
                        Some(BreakDest::Pos(pos)) => {
                            events.get(pos).is_some_and(|e| {
                                e.label() == Some(target) || e.bare_goto() == Some(target)
                            }) || if_fallthrough_reaches_label_or_goto(
                                events,
                                Some(expressions),
                                pos,
                                target,
                                true,
                            )
                        }
                        Some(BreakDest::Continue(loop_open)) => outer_loop_header_or_tail_matches(
                            events,
                            open_to_close,
                            loop_open,
                            target,
                        ),
                        None => false,
                    }
                } else {
                    false
                };
                let replacement = if cont_match {
                    Some(Jump::Continue)
                } else if break_match {
                    Some(Jump::Break)
                } else {
                    None
                };
                if let Some(new_jump) = replacement {
                    match &mut events[i].kind {
                        EventKind::Statement(StatementKind::Jump { jump })
                        | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                            *jump = new_jump;
                            changed = true;
                        }
                        _ => {}
                    }
                }
            }
            _ => {}
        }
        i += 1;
    }

    if !remove_indices.is_empty() {
        remove(events, &remove_indices);
    }
    changed
}

pub(super) fn unwrap_redundant_do_while_zero(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    let eidx = EventIndex::build(events);
    let mut changed = false;
    let mut to_remove: BTreeSet<usize> = BTreeSet::new();
    let mut dedent_ranges: Vec<(usize, usize)> = Vec::new();
    for (o, ev) in events.iter().enumerate() {
        if !matches!(ev.kind, EventKind::Open(Region::DoWhile)) {
            continue;
        }
        let Some(c) = eidx.open_to_close[o] else {
            continue;
        };
        if !matches!(
            &events[c].kind,
            EventKind::Close(Some(pt)) if is_const_zero_pred(expressions, pt)
        ) {
            continue;
        }
        let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
        let mut has_bc = false;
        for (rel, inner) in events[o + 1..c].iter().enumerate() {
            match &inner.kind {
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                    rel_scopes.push(CleanupScopeKind::Loop(rel));
                }
                EventKind::Open(Region::Switch { .. }) => {
                    rel_scopes.push(CleanupScopeKind::Switch(rel));
                }
                EventKind::Open(_) => rel_scopes.push(CleanupScopeKind::Other),
                EventKind::Close(_) => {
                    rel_scopes.pop();
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Break | Jump::Continue,
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Break | Jump::Continue,
                        ..
                    },
                ) if !rel_scopes.iter().any(|s| match s {
                    CleanupScopeKind::Loop(_) => true,
                    CleanupScopeKind::Switch(_) => matches!(
                        inner.kind,
                        EventKind::Statement(
                            StatementKind::Jump { jump: Jump::Break }
                                | StatementKind::ConditionalJump {
                                    jump: Jump::Break,
                                    ..
                                }
                        )
                    ),
                    CleanupScopeKind::Other => false,
                }) =>
                {
                    has_bc = true;
                    break;
                }
                _ => {}
            }
        }
        if !has_bc {
            to_remove.insert(o);
            to_remove.insert(c);
            dedent_ranges.push((o + 1, c));
            changed = true;
        }
    }
    if changed {
        for (lo, hi) in dedent_ranges {
            for ev in &mut events[lo..hi] {
                if ev.label().is_none() {
                    ev.indent = ev.indent.saturating_sub(1);
                }
            }
        }
        remove(events, &to_remove);
    }
    changed
}

pub(super) fn absorb_post_loop_exit_arm(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    let eidx = EventIndex::build(events);
    let open_to_close = &eidx.open_to_close;

    for i in 0..events.len() {
        let (is_while_region, while_const_one, do_cond_opt) = match &events[i].kind {
            EventKind::Open(Region::While { test }) => {
                (true, is_const_one_pred(expressions, test), None)
            }
            EventKind::Open(Region::DoWhile) => {
                if let Some(cc) = open_to_close[i]
                    && let EventKind::Close(Some(do_cond)) = &events[cc].kind
                {
                    (false, false, Some(do_cond.clone()))
                } else {
                    continue;
                }
            }
            _ => continue,
        };
        let Some(c) = open_to_close[i] else {
            continue;
        };
        if c <= i + 1 || c + 1 >= events.len() {
            continue;
        }
        let base_indent = events[i].indent;
        let while_addr = events[i].address;

        // Scan loop body for unnested Break and Jump::Block targets.
        let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
        let mut unnested_breaks: Vec<usize> = Vec::new();
        let mut unnested_block_jumps: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (idx, ev) in events.iter().enumerate().take(c).skip(i + 1) {
            match &ev.kind {
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                    rel_scopes.push(CleanupScopeKind::Loop(idx));
                }
                EventKind::Open(Region::Switch { .. }) => {
                    rel_scopes.push(CleanupScopeKind::Switch(idx));
                }
                EventKind::Open(_) => rel_scopes.push(CleanupScopeKind::Other),
                EventKind::Close(_) => {
                    rel_scopes.pop();
                }
                EventKind::Statement(
                    StatementKind::Jump { jump: Jump::Break }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Break, ..
                    },
                ) if !rel_scopes.iter().any(|s| {
                    matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                }) =>
                {
                    unnested_breaks.push(idx);
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Block(t),
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Block(t),
                        ..
                    },
                ) if !rel_scopes.iter().any(|s| {
                    matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                }) =>
                {
                    unnested_block_jumps.entry(*t).or_default().push(idx);
                }
                _ => {}
            }
        }
        if unnested_block_jumps.is_empty() {
            continue;
        }
        if (is_while_region && !while_const_one && !unnested_breaks.is_empty())
            || (!is_while_region && !unnested_breaks.is_empty())
            || (is_while_region && while_const_one && unnested_breaks.len() != 1)
        {
            continue;
        }

        let max_scan = if while_const_one { 12 } else { 48 };
        for (target_l, jump_sites) in unnested_block_jumps {
            let mut depth = 0isize;
            let mut exit_end = None;
            for (k, ev) in events.iter().enumerate().skip(c + 1).take(max_scan) {
                if depth == 0 && (ev.label() == Some(target_l) || ev.bare_goto() == Some(target_l))
                {
                    exit_end = Some(k);
                    break;
                }
                match &ev.kind {
                    EventKind::Open(_) => depth += 1,
                    EventKind::Close(_) => {
                        if depth == 0 {
                            if k > c + 1
                                && matches!(ev.kind, EventKind::Close(None))
                                && matching_open_is_if(events, k)
                                && if_fallthrough_reaches_label(events, k, target_l)
                            {
                                exit_end = Some(k);
                            }
                            break;
                        }
                        depth -= 1;
                    }
                    EventKind::Else if depth == 0 => break,
                    _ => {}
                }
            }
            let Some(end_k) = exit_end else {
                continue;
            };
            if end_k <= c + 1 {
                continue;
            }
            let internal_labels: BTreeSet<usize> = events[c + 1..end_k]
                .iter()
                .filter_map(Event::label)
                .collect();
            let has_external_entry = !internal_labels.is_empty()
                && events.iter().enumerate().any(|(idx, ev)| {
                    !(c + 1..end_k).contains(&idx)
                        && ev.goto().is_some_and(|t| internal_labels.contains(&t))
                });
            if has_external_entry {
                continue;
            }
            // Reject unnested Break/Continue inside the drained exit slice.
            let mut exit_rel: Vec<CleanupScopeKind> = Vec::new();
            let mut has_unnested_ctrl = false;
            for (rel_idx, ev) in events[c + 1..end_k].iter().enumerate() {
                match &ev.kind {
                    EventKind::Open(
                        Region::While { .. } | Region::For { .. } | Region::DoWhile,
                    ) => {
                        exit_rel.push(CleanupScopeKind::Loop(rel_idx));
                    }
                    EventKind::Open(Region::Switch { .. }) => {
                        exit_rel.push(CleanupScopeKind::Switch(rel_idx));
                    }
                    EventKind::Open(_) => exit_rel.push(CleanupScopeKind::Other),
                    EventKind::Close(_) => {
                        exit_rel.pop();
                    }
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Continue,
                    }) if !exit_rel
                        .iter()
                        .any(|s| matches!(s, CleanupScopeKind::Loop(_))) =>
                    {
                        has_unnested_ctrl = true;
                        break;
                    }
                    EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
                        if !exit_rel.iter().any(|s| {
                            matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                        }) =>
                    {
                        has_unnested_ctrl = true;
                        break;
                    }
                    _ => {}
                }
            }
            if has_unnested_ctrl {
                continue;
            }

            if !is_while_region {
                if end_k - (c + 1) > 32 {
                    continue;
                }
                for js in jump_sites {
                    match &mut events[js].kind {
                        EventKind::Statement(StatementKind::Jump { jump })
                        | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                            *jump = Jump::Break;
                        }
                        _ => {}
                    }
                }
                let do_cond = do_cond_opt.expect("DoWhile condition checked above");
                let exit_body: Vec<Event> = events
                    .drain(c + 1..end_k)
                    .map(|mut ev| {
                        if ev.label().is_none() {
                            ev.indent += 2;
                        }
                        ev
                    })
                    .collect();
                let one_id = expressions.len();
                expressions.push(HirExpression {
                    address: while_addr,
                    ty: TypeFact::Concrete(TypeKind::Bool),
                    kind: ExpressionKind::Constant { value: 1 },
                    format_override: None,
                });
                events[i].kind = EventKind::Open(Region::While {
                    test: Predicate {
                        expression: one_id,
                        comparison: None,
                        tree: None,
                    },
                });
                events[c].kind = EventKind::Close(None);
                let inv_cond = invert(expressions, while_addr, do_cond);
                let needs_break = !exit_body.last().is_some_and(Event::terminates);
                let mut suffix = Vec::with_capacity(exit_body.len() + 3);
                suffix.push(Event::new(
                    while_addr,
                    base_indent + 1,
                    EventKind::Open(Region::If { test: inv_cond }),
                ));
                suffix.extend(exit_body);
                if needs_break {
                    suffix.push(Event::new(
                        while_addr,
                        base_indent + 2,
                        EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                    ));
                }
                suffix.push(Event::new(
                    while_addr,
                    base_indent + 1,
                    EventKind::Close(None),
                ));
                events.splice(c..c, suffix);
                return true;
            }

            // Rewrite all unnested gotos to `target_l` inside the loop to `Jump::Break`.
            for js in jump_sites {
                match &mut events[js].kind {
                    EventKind::Statement(StatementKind::Jump { jump })
                    | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                        *jump = Jump::Break;
                    }
                    _ => {}
                }
            }

            if !while_const_one {
                let test_clone = match &events[i].kind {
                    EventKind::Open(Region::While { test }) => test.clone(),
                    _ => unreachable!(),
                };
                let exit_body: Vec<Event> = events
                    .drain(c + 1..end_k)
                    .map(|mut ev| {
                        if ev.label().is_none() {
                            ev.indent += 2;
                        }
                        ev
                    })
                    .collect();
                let one_id = expressions.len();
                expressions.push(HirExpression {
                    address: while_addr,
                    ty: TypeFact::Concrete(TypeKind::Bool),
                    kind: ExpressionKind::Constant { value: 1 },
                    format_override: None,
                });
                events[i].kind = EventKind::Open(Region::While {
                    test: Predicate {
                        expression: one_id,
                        comparison: None,
                        tree: None,
                    },
                });
                let inv_test = invert(expressions, while_addr, test_clone);
                let needs_break = !exit_body.last().is_some_and(Event::terminates);
                let mut prefix = Vec::with_capacity(exit_body.len() + 3);
                prefix.push(Event::new(
                    while_addr,
                    base_indent + 1,
                    EventKind::Open(Region::If { test: inv_test }),
                ));
                prefix.extend(exit_body);
                if needs_break {
                    prefix.push(Event::new(
                        while_addr,
                        base_indent + 2,
                        EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                    ));
                }
                prefix.push(Event::new(
                    while_addr,
                    base_indent + 1,
                    EventKind::Close(None),
                ));
                events.splice(i + 1..i + 1, prefix);
                return true;
            } else {
                let b_idx = unnested_breaks[0];
                let b_indent = events[b_idx].indent;
                let b_addr = events[b_idx].address;
                let cond_test = match &events[b_idx].kind {
                    EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                        Some(test.clone())
                    }
                    EventKind::Statement(StatementKind::Jump { jump: Jump::Break }) => None,
                    _ => continue,
                };
                let body_target_indent = if cond_test.is_some() {
                    b_indent + 1
                } else {
                    b_indent
                };
                let delta = body_target_indent as isize - base_indent as isize;
                let exit_body: Vec<Event> = events
                    .drain(c + 1..end_k)
                    .map(|mut ev| {
                        if ev.label().is_none() {
                            ev.indent = (ev.indent as isize + delta).max(1) as usize;
                        }
                        ev
                    })
                    .collect();
                let needs_break = !exit_body.last().is_some_and(Event::terminates);
                let mut replacement = Vec::with_capacity(exit_body.len() + 3);
                if let Some(ref ct) = cond_test {
                    replacement.push(Event::new(
                        b_addr,
                        b_indent,
                        EventKind::Open(Region::If { test: ct.clone() }),
                    ));
                }
                replacement.extend(exit_body);
                if needs_break {
                    replacement.push(Event::new(
                        b_addr,
                        body_target_indent,
                        EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                    ));
                }
                if cond_test.is_some() {
                    replacement.push(Event::new(b_addr, b_indent, EventKind::Close(None)));
                }
                events.splice(b_idx..=b_idx, replacement);
                return true;
            }
        }
    }
    false
}

pub(super) fn hoist_while_one_dominant_exit_goto(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    #[derive(Clone, Copy, PartialEq, Eq)]
    enum HoistKind {
        WhileOne,
        Switch,
        DoWhileZero,
    }

    let eidx = EventIndex::build(events);
    let label_pos = &eidx.label_pos;
    let open_to_close = &eidx.open_to_close;

    for i in 0..events.len() {
        let Some(c) = open_to_close[i] else {
            continue;
        };
        if c <= i + 1 {
            continue;
        }
        let kind = match &events[i].kind {
            EventKind::Open(Region::While { test } | Region::For { test, .. })
                if is_const_one_pred(expressions, test) =>
            {
                HoistKind::WhileOne
            }
            EventKind::Open(Region::Switch { .. }) => HoistKind::Switch,
            EventKind::Open(Region::DoWhile)
                if matches!(
                    &events[c].kind,
                    EventKind::Close(Some(pt)) if is_const_zero_pred(expressions, pt)
                ) =>
            {
                HoistKind::DoWhileZero
            }
            _ => continue,
        };
        let mut rel_scopes: Vec<CleanupScopeKind> = Vec::new();
        let mut unnested_break_sites: Vec<usize> = Vec::new();
        let mut has_default_case = false;
        let mut target_sites: BTreeMap<usize, Vec<usize>> = BTreeMap::new();
        for (idx, ev) in events.iter().enumerate().take(c).skip(i + 1) {
            match &ev.kind {
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                    rel_scopes.push(CleanupScopeKind::Loop(idx));
                }
                EventKind::Open(Region::Switch { .. }) => {
                    rel_scopes.push(CleanupScopeKind::Switch(idx));
                }
                EventKind::Open(Region::Case { is_default, .. }) => {
                    if *is_default
                        && !rel_scopes.iter().any(|s| {
                            matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                        })
                    {
                        has_default_case = true;
                    }
                    rel_scopes.push(CleanupScopeKind::Other);
                }
                EventKind::Open(_) => rel_scopes.push(CleanupScopeKind::Other),
                EventKind::Close(_) => {
                    rel_scopes.pop();
                }
                EventKind::Statement(
                    StatementKind::Jump { jump: Jump::Break }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Break, ..
                    },
                ) if !rel_scopes.iter().any(|s| {
                    matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                }) =>
                {
                    unnested_break_sites.push(idx);
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Continue,
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Continue,
                        ..
                    },
                ) if kind == HoistKind::DoWhileZero
                    && !rel_scopes
                        .iter()
                        .any(|s| matches!(s, CleanupScopeKind::Loop(_))) =>
                {
                    unnested_break_sites.push(idx);
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Block(t),
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Block(t),
                        ..
                    },
                ) if !rel_scopes.iter().any(|s| {
                    matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                }) =>
                {
                    target_sites.entry(*t).or_default().push(idx);
                }
                _ => {}
            }
        }
        if kind == HoistKind::Switch && (!has_default_case || !unnested_break_sites.is_empty()) {
            continue;
        }
        let body_falls_through = kind == HoistKind::DoWhileZero
            && !prev_event_terminates_ex(events, Some(expressions), c);
        let extra_exits = unnested_break_sites.len() + usize::from(body_falls_through);
        if kind != HoistKind::Switch && extra_exits > 0 {
            // Sub-case 2a: `while (1)` / `do { ... } while (0)` immediately followed by bare `goto post_t;`.
            if let Some(EventKind::Statement(StatementKind::Jump {
                jump: Jump::Block(post_t),
            })) = events.get(c + 1).map(|e| &e.kind)
            {
                let post_t = *post_t;
                if let Some((best_t, best_sites, reaches_best)) = target_sites
                    .iter()
                    .filter_map(|(&t, v)| {
                        if t == post_t || label_pos.get(&t).is_some_and(|&p| p >= i && p <= c) {
                            return None;
                        }
                        let reaches = if_fallthrough_reaches_label_or_goto(
                            events,
                            Some(expressions),
                            c + 2,
                            t,
                            true,
                        );
                        (v.len() + usize::from(reaches) > extra_exits)
                            .then(|| (t, v.clone(), reaches))
                    })
                    .max_by_key(|(t, v, reaches)| {
                        (
                            v.len() + usize::from(*reaches),
                            label_pos.get(t).is_some_and(|&p| p > c),
                            std::cmp::Reverse(*t),
                        )
                    })
                {
                    for s in unnested_break_sites {
                        match &mut events[s].kind {
                            EventKind::Statement(StatementKind::Jump { jump })
                            | EventKind::Statement(StatementKind::ConditionalJump {
                                jump, ..
                            }) => {
                                *jump = Jump::Block(post_t);
                            }
                            _ => {}
                        }
                    }
                    for s in best_sites {
                        match &mut events[s].kind {
                            EventKind::Statement(StatementKind::Jump { jump })
                            | EventKind::Statement(StatementKind::ConditionalJump {
                                jump, ..
                            }) => {
                                *jump = Jump::Break;
                            }
                            _ => {}
                        }
                    }
                    if reaches_best {
                        events.remove(c + 1);
                    } else {
                        events[c + 1] = Event::new(
                            events[c].address,
                            events[i].indent,
                            EventKind::Statement(StatementKind::Jump {
                                jump: Jump::Block(best_t),
                            }),
                        );
                    }
                    if body_falls_through {
                        events.insert(
                            c,
                            Event::new(
                                events[c].address,
                                events[i].indent + 1,
                                EventKind::Statement(StatementKind::Jump {
                                    jump: Jump::Block(post_t),
                                }),
                            ),
                        );
                    }
                    return true;
                }
            }

            // Sub-case 2b: `!body_falls_through`, `<= 16` breaks (bare or conditional), followed by a 0-cast `return` or noreturn call.
            if !body_falls_through
                && unnested_break_sites.len() <= 16
                && unnested_break_sites.iter().all(|&s| {
                    matches!(
                        events[s].kind,
                        EventKind::Statement(
                            StatementKind::Jump { jump: Jump::Break }
                                | StatementKind::ConditionalJump {
                                    jump: Jump::Break,
                                    ..
                                }
                        )
                    )
                })
                && let Some(ret_ev_ref) = events.get(c + 1)
                && (matches!(
                    ret_ev_ref.kind,
                    EventKind::Statement(StatementKind::Instruction {
                        instruction: Instruction { op: Op::Return, .. }
                    })
                ) || is_noreturn_hir_call(expressions, ret_ev_ref))
                && count_events_casts(&events[c + 1..=c + 1], expressions) == 0
                && let Some((best_t, best_sites, reaches_best)) = target_sites
                    .iter()
                    .filter_map(|(&t, v)| {
                        if label_pos.get(&t).is_some_and(|&p| p >= i && p <= c) {
                            return None;
                        }
                        let reaches = if_fallthrough_reaches_label_or_goto(
                            events,
                            Some(expressions),
                            c + 2,
                            t,
                            true,
                        );
                        let min_s = if reaches { 1 } else { 2 };
                        (v.len() >= min_s).then(|| (t, v.clone(), reaches))
                    })
                    .max_by_key(|(t, v, reaches)| {
                        (
                            v.len() + usize::from(*reaches),
                            label_pos.get(t).is_some_and(|&p| p > c),
                            std::cmp::Reverse(*t),
                        )
                    })
            {
                let ret_ev = events[c + 1].clone();
                if reaches_best {
                    events.remove(c + 1);
                } else {
                    events[c + 1] = Event::new(
                        events[c].address,
                        events[i].indent,
                        EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Block(best_t),
                        }),
                    );
                }
                for s in best_sites {
                    match &mut events[s].kind {
                        EventKind::Statement(StatementKind::Jump { jump })
                        | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                            *jump = Jump::Break;
                        }
                        _ => {}
                    }
                }
                unnested_break_sites.sort_unstable();
                for s in unnested_break_sites.into_iter().rev() {
                    let s_indent = events[s].indent;
                    let s_addr = events[s].address;
                    match &events[s].kind {
                        EventKind::Statement(StatementKind::Jump { jump: Jump::Break }) => {
                            let mut repl = ret_ev.clone();
                            repl.indent = s_indent;
                            events[s] = repl;
                        }
                        EventKind::Statement(StatementKind::ConditionalJump {
                            test,
                            jump: Jump::Break,
                        }) => {
                            let test = test.clone();
                            let mut r = ret_ev.clone();
                            r.indent = s_indent + 1;
                            events.splice(
                                s..=s,
                                [
                                    Event::new(
                                        s_addr,
                                        s_indent,
                                        EventKind::Open(Region::If { test }),
                                    ),
                                    r,
                                    Event::new(s_addr, s_indent, EventKind::Close(None)),
                                ],
                            );
                        }
                        _ => {}
                    }
                }
                return true;
            }

            // Sub-case 2c: `while (1)` with 1 bare break followed immediately by post-block `< 32` reaching `Label(best_t)`,
            // or `2..=8` bare breaks with a flat, cast-free `<= 4`-stmt post-block reaching a `>= 2`-site `best_t`.
            if kind == HoistKind::WhileOne
                && !body_falls_through
                && !unnested_break_sites.is_empty()
                && unnested_break_sites.len() <= 8
                && unnested_break_sites.iter().all(|&s| {
                    matches!(
                        events[s].kind,
                        EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
                    )
                })
            {
                let multi_break = unnested_break_sites.len() > 1;
                let min_target_sites = if multi_break { 2 } else { 1 };
                let mut scan_d = 0usize;
                let mut found_post: Option<(usize, usize)> = None;
                for (off, ev) in events.iter().enumerate().skip(c + 1).take(32) {
                    if scan_d == 0
                        && let Some(lbl) = ev.label()
                    {
                        if off > c + 1
                            && target_sites
                                .get(&lbl)
                                .is_some_and(|v| v.len() >= min_target_sites)
                            && label_pos.get(&lbl).is_none_or(|&p| p < i || p > c)
                        {
                            found_post = Some((lbl, off));
                        }
                        break;
                    }
                    if scan_d == 0
                        && matches!(ev.kind, EventKind::Open(Region::DoWhile))
                        && let Some(after_dw) = transparent_dowhile_zero_skip_end(
                            events,
                            expressions,
                            Some(open_to_close),
                            off,
                        )
                    {
                        if off > c + 1 {
                            found_post = target_sites
                                .iter()
                                .filter(|&(&lbl, v)| {
                                    v.len() >= min_target_sites
                                        && label_pos.get(&lbl).is_none_or(|&p| p < i || p > c)
                                        && if_fallthrough_reaches_label_or_goto(
                                            events,
                                            Some(expressions),
                                            after_dw,
                                            lbl,
                                            true,
                                        )
                                })
                                .max_by_key(|&(&lbl, v)| {
                                    (
                                        v.len(),
                                        label_pos.get(&lbl).is_some_and(|&p| p > c),
                                        std::cmp::Reverse(lbl),
                                    )
                                })
                                .map(|(&lbl, _)| (lbl, off));
                        }
                        break;
                    }
                    match &ev.kind {
                        EventKind::Open(_) => scan_d += 1,
                        EventKind::Else if scan_d == 0 => break,
                        EventKind::Close(_) => {
                            let Some(nd) = scan_d.checked_sub(1) else {
                                break;
                            };
                            scan_d = nd;
                        }
                        _ => {}
                    }
                }
                let post_ok = found_post.is_some_and(|(_, post_end)| {
                    if !multi_break {
                        true
                    } else {
                        let post_slice = &events[c + 1..post_end];
                        post_slice.len() <= 4
                            && count_events_casts(post_slice, expressions) == 0
                            && post_slice.iter().all(|ev| {
                                matches!(ev.kind, EventKind::Statement(_))
                                    && ev.label().is_none()
                                    && ev.goto().is_none()
                            })
                    }
                });
                if post_ok
                    && let Some((best_t, post_end)) = found_post
                    && !eidx.has_external_entry(c + 1..post_end, events)
                {
                    let mut p_scopes: Vec<CleanupScopeKind> = Vec::new();
                    let mut has_unnested_bc = false;
                    for (rel, ev) in events[c + 1..post_end].iter().enumerate() {
                        match &ev.kind {
                            EventKind::Open(
                                Region::While { .. } | Region::For { .. } | Region::DoWhile,
                            ) => p_scopes.push(CleanupScopeKind::Loop(rel)),
                            EventKind::Open(Region::Switch { .. }) => {
                                p_scopes.push(CleanupScopeKind::Switch(rel));
                            }
                            EventKind::Open(_) => p_scopes.push(CleanupScopeKind::Other),
                            EventKind::Close(_) => {
                                p_scopes.pop();
                            }
                            EventKind::Statement(
                                StatementKind::Jump { jump: Jump::Break }
                                | StatementKind::ConditionalJump {
                                    jump: Jump::Break, ..
                                },
                            ) if !p_scopes.iter().any(|s| {
                                matches!(s, CleanupScopeKind::Loop(_) | CleanupScopeKind::Switch(_))
                            }) =>
                            {
                                has_unnested_bc = true;
                                break;
                            }
                            EventKind::Statement(
                                StatementKind::Jump {
                                    jump: Jump::Continue,
                                }
                                | StatementKind::ConditionalJump {
                                    jump: Jump::Continue,
                                    ..
                                },
                            ) if !p_scopes
                                .iter()
                                .any(|s| matches!(s, CleanupScopeKind::Loop(_))) =>
                            {
                                has_unnested_bc = true;
                                break;
                            }
                            _ => {}
                        }
                    }
                    if !has_unnested_bc {
                        let loop_indent = events[i].indent;
                        let best_sites = target_sites.get(&best_t).cloned().unwrap_or_default();
                        let moved_tpl: Vec<Event> = events.drain(c + 1..post_end).collect();
                        for s in best_sites {
                            match &mut events[s].kind {
                                EventKind::Statement(StatementKind::Jump { jump })
                                | EventKind::Statement(StatementKind::ConditionalJump {
                                    jump,
                                    ..
                                }) => {
                                    *jump = Jump::Break;
                                }
                                _ => {}
                            }
                        }
                        unnested_break_sites.sort_unstable();
                        for brk_s in unnested_break_sites.into_iter().rev() {
                            let brk_indent = events[brk_s].indent;
                            let brk_addr = events[brk_s].address;
                            let mut moved = moved_tpl.clone();
                            let delta = brk_indent as isize - loop_indent as isize;
                            for ev in &mut moved {
                                if ev.label().is_none() {
                                    ev.indent = (ev.indent as isize + delta)
                                        .max(brk_indent as isize)
                                        as usize;
                                }
                            }
                            if !prev_event_terminates(&moved, moved.len()) {
                                moved.push(Event::new(
                                    brk_addr,
                                    brk_indent,
                                    EventKind::Statement(StatementKind::Jump { jump: Jump::Break }),
                                ));
                            }
                            events.splice(brk_s..=brk_s, moved);
                        }
                        return true;
                    }
                }
            }

            let min_sites = extra_exits + 2;
            let Some((best_t, best_sites)) = target_sites
                .into_iter()
                .filter(|&(t, ref v)| {
                    v.len() >= min_sites
                        && label_pos.get(&t).is_none_or(|&p| p < i || p > c)
                        && !if_fallthrough_reaches_label_or_goto(
                            events,
                            Some(expressions),
                            c + 1,
                            t,
                            true,
                        )
                })
                .max_by_key(|&(t, ref v)| {
                    (
                        v.len(),
                        label_pos.get(&t).is_some_and(|&p| p > c),
                        std::cmp::Reverse(t),
                    )
                })
            else {
                continue;
            };
            let existing_after = events.get(c + 1).and_then(Event::label);
            let after_lbl = existing_after.unwrap_or_else(|| max_event_label(events) + 1);
            for s in unnested_break_sites {
                match &mut events[s].kind {
                    EventKind::Statement(StatementKind::Jump { jump })
                    | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                        *jump = Jump::Block(after_lbl);
                    }
                    _ => {}
                }
            }
            for s in best_sites {
                match &mut events[s].kind {
                    EventKind::Statement(StatementKind::Jump { jump })
                    | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                        *jump = Jump::Break;
                    }
                    _ => {}
                }
            }
            let w_addr = events[c].address;
            let w_indent = events[i].indent;
            if existing_after.is_none() {
                events.insert(
                    c + 1,
                    Event::new(
                        w_addr,
                        w_indent,
                        EventKind::Statement(StatementKind::Label { block: after_lbl }),
                    ),
                );
            }
            events.insert(
                c + 1,
                Event::new(
                    w_addr,
                    w_indent,
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Block(best_t),
                    }),
                ),
            );
            if body_falls_through {
                events.insert(
                    c,
                    Event::new(
                        w_addr,
                        w_indent + 1,
                        EventKind::Statement(StatementKind::Jump {
                            jump: Jump::Block(after_lbl),
                        }),
                    ),
                );
            }
            return true;
        }
        let Some((best_t, best_sites)) = target_sites
            .into_iter()
            .filter(|&(t, ref v)| match kind {
                HoistKind::Switch => v.len() >= 2,
                HoistKind::WhileOne => {
                    !v.is_empty() && label_pos.get(&t).is_none_or(|&p| p < i || p > c)
                }
                HoistKind::DoWhileZero => {
                    label_pos.get(&t).is_none_or(|&p| p < i || p > c)
                        && (v.len() >= 2
                            || (!v.is_empty()
                                && if_fallthrough_reaches_label_or_goto(
                                    events,
                                    Some(expressions),
                                    c + 1,
                                    t,
                                    true,
                                )))
                }
            })
            .max_by_key(|&(t, ref v)| {
                (
                    v.len(),
                    label_pos.get(&t).is_some_and(|&p| p > c),
                    std::cmp::Reverse(t),
                )
            })
        else {
            continue;
        };
        for s in best_sites {
            match &mut events[s].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Break;
                }
                _ => {}
            }
        }
        if !if_fallthrough_reaches_label_or_goto(events, Some(expressions), c + 1, best_t, true) {
            let jump_ev = Event::new(
                events[c].address,
                events[i].indent,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(best_t),
                }),
            );
            events.insert(c + 1, jump_ev);
        }
        return true;
    }
    false
}

pub(super) fn lift_while_one_labeled_post_test(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    let eidx = EventIndex::build(events);
    let scopes = breakable_scopes_at(events);
    for i in 0..events.len() {
        let EventKind::Open(Region::While { test }) = &events[i].kind else {
            continue;
        };
        if !is_const_one_pred(expressions, test) {
            continue;
        }
        let Some(c) = eidx.open_to_close[i] else {
            continue;
        };
        if c < i + 3 {
            continue;
        }
        // Match trailing labeled post-test patterns right before `c`:
        // Form 1a: `Label(lbl), ConditionalJump(cond, Continue), Jump(Break)` (lbl_idx = c - 3)
        // Form 1b: `Label(lbl), Open(If(cond)), Jump(Continue), Close, Jump(Break)` (lbl_idx = c - 5)
        // Form 2a: `Label(lbl), ConditionalJump(cond, Break)` (lbl_idx = c - 2)
        // Form 2b: `Label(lbl), Open(If(cond)), Jump(Break), Close` (lbl_idx = c - 4)
        enum MatchedLatch {
            Direct(Predicate),
            Inverted(Predicate, u64),
        }
        let matched = if c >= i + 5
            && let Some(lbl) = events[c - 5].label()
            && let EventKind::Open(Region::If { test: cond }) = &events[c - 4].kind
            && matches!(
                events[c - 3].kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue
                })
            )
            && matches!(events[c - 2].kind, EventKind::Close(_))
            && matches!(
                events[c - 1].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            ) {
            Some((c - 5, lbl, MatchedLatch::Direct(cond.clone())))
        } else if c >= i + 3
            && let Some(lbl) = events[c - 3].label()
            && let EventKind::Statement(StatementKind::ConditionalJump {
                test: cond,
                jump: Jump::Continue,
            }) = &events[c - 2].kind
            && matches!(
                events[c - 1].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
        {
            Some((c - 3, lbl, MatchedLatch::Direct(cond.clone())))
        } else if c >= i + 4
            && let Some(lbl) = events[c - 4].label()
            && let EventKind::Open(Region::If { test: cond }) = &events[c - 3].kind
            && matches!(
                events[c - 2].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
            && matches!(events[c - 1].kind, EventKind::Close(_))
        {
            Some((
                c - 4,
                lbl,
                MatchedLatch::Inverted(cond.clone(), events[c - 3].address),
            ))
        } else if c >= i + 2
            && let Some(lbl) = events[c - 2].label()
            && let EventKind::Statement(StatementKind::ConditionalJump {
                test: cond,
                jump: Jump::Break,
            }) = &events[c - 1].kind
        {
            Some((
                c - 2,
                lbl,
                MatchedLatch::Inverted(cond.clone(), events[c - 1].address),
            ))
        } else {
            None
        };
        let Some((lbl_idx, lbl, form)) = matched else {
            continue;
        };
        if lbl_idx <= i + 1 {
            continue;
        }
        let Some(sites) = eidx.goto_sites.get(&lbl) else {
            continue;
        };
        if sites.is_empty()
            || !sites
                .iter()
                .all(|&s| (i + 1..lbl_idx).contains(&s) && scopes[s].0 == Some(i))
        {
            continue;
        }
        let has_conflicting_continue = (i + 1..lbl_idx).any(|idx| {
            scopes[idx].0 == Some(i)
                && matches!(
                    events[idx].kind,
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: Jump::Continue
                        } | StatementKind::ConditionalJump {
                            jump: Jump::Continue,
                            ..
                        }
                    )
                )
        });
        if has_conflicting_continue {
            continue;
        }
        let latch_test = match form {
            MatchedLatch::Direct(cond) => cond,
            MatchedLatch::Inverted(cond, addr) => invert(expressions, addr, cond),
        };
        events[i].kind = EventKind::Open(Region::DoWhile);
        events[c].kind = EventKind::Close(Some(latch_test));
        for &s in sites {
            match &mut events[s].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Continue;
                }
                _ => {}
            }
        }
        events.drain(lbl_idx..c);
        return true;
    }
    false
}

pub(super) fn expr_uses_var(
    expressions: &[HirExpression],
    id: ExprId,
    target: &str,
    depth: usize,
) -> bool {
    if depth >= 32 {
        return false;
    }
    let Some(expr) = expressions.get(id) else {
        return false;
    };
    match &expr.kind {
        ExpressionKind::Variable { name, .. } => name == target,
        ExpressionKind::Operation { operands, .. }
        | ExpressionKind::Call { args: operands, .. } => operands
            .iter()
            .any(|&op| expr_uses_var(expressions, op, target, depth + 1)),
        ExpressionKind::LogicalNot { operand }
        | ExpressionKind::Cast { operand, .. }
        | ExpressionKind::FieldAccess { base: operand, .. }
        | ExpressionKind::AddrOf { operand } => {
            expr_uses_var(expressions, *operand, target, depth + 1)
        }
        ExpressionKind::LogicalAnd { left, right }
        | ExpressionKind::LogicalOr { left, right }
        | ExpressionKind::ArrayIndex {
            base: left,
            index: right,
        } => {
            expr_uses_var(expressions, *left, target, depth + 1)
                || expr_uses_var(expressions, *right, target, depth + 1)
        }
        ExpressionKind::Ternary {
            cond,
            then_val,
            else_val,
        } => {
            expr_uses_var(expressions, *cond, target, depth + 1)
                || expr_uses_var(expressions, *then_val, target, depth + 1)
                || expr_uses_var(expressions, *else_val, target, depth + 1)
        }
        _ => false,
    }
}

pub(super) fn predicate_uses_var(
    expressions: &[HirExpression],
    pred: &Predicate,
    target: &str,
) -> bool {
    if expr_uses_var(expressions, pred.expression, target, 0) {
        return true;
    }
    if let Some(cmp) = &pred.comparison
        && (expr_uses_var(expressions, cmp.left, target, 0)
            || expr_uses_var(expressions, cmp.right, target, 0))
    {
        return true;
    }
    match &pred.tree {
        Some(PredicateTree::And(items) | PredicateTree::Or(items)) => items
            .iter()
            .any(|p| predicate_uses_var(expressions, p, target)),
        None => false,
    }
}

pub(super) fn step_clause_for_insn(
    expressions: &[HirExpression],
    insn: &Instruction,
    init_lhs: &str,
    target_id: ExprId,
) -> Option<ForClause> {
    if insn.format_override.is_some() || !is_pure_hir_op(insn.op) {
        return None;
    }
    let res = insn.result?;
    if expr_var_name(expressions, res) != Some(init_lhs) {
        return None;
    }
    match insn.op {
        Op::Add if insn.operands.len() == 2 => {
            if expr_var_name(expressions, insn.operands[0]) == Some(init_lhs) {
                return Some(ForClause {
                    target: target_id,
                    op: ForAssignOp::AddAssign,
                    value: insn.operands[1],
                });
            }
        }
        Op::Sub if insn.operands.len() == 2 => {
            if expr_var_name(expressions, insn.operands[0]) == Some(init_lhs) {
                return Some(ForClause {
                    target: target_id,
                    op: ForAssignOp::SubAssign,
                    value: insn.operands[1],
                });
            }
        }
        Op::Copy if insn.operands.len() == 1 => {
            if let Some(expr) = expressions.get(insn.operands[0])
                && let ExpressionKind::Operation {
                    op: Op::Add | Op::Sub,
                    operands,
                    ..
                } = &expr.kind
                && operands.len() == 2
                && expr_uses_var(expressions, operands[0], init_lhs, 0)
            {
                return Some(ForClause {
                    target: target_id,
                    op: if matches!(expr.kind, ExpressionKind::Operation { op: Op::Add, .. }) {
                        ForAssignOp::AddAssign
                    } else {
                        ForAssignOp::SubAssign
                    },
                    value: operands[1],
                });
            }
        }
        _ => {}
    }
    None
}

pub(super) fn is_valid_latch_var_name(name: &str) -> bool {
    !name.is_empty()
        && !name.starts_with("g_")
        && name.chars().all(|c| c.is_ascii_alphanumeric() || c == '_')
        && !name.chars().next().is_some_and(|c| c.is_ascii_digit())
}

pub(super) fn build_latch_for_clause(
    expressions: &mut Vec<HirExpression>,
    addr: u64,
    instruction: &Instruction,
) -> Option<ForClause> {
    if instruction.format_override.is_none()
        && let Some(res) = instruction.result
        && let Some(lhs_name) = expr_var_name(expressions, res).map(str::to_owned)
        && is_valid_latch_var_name(&lhs_name)
    {
        if let Some(clause) = step_clause_for_insn(expressions, instruction, &lhs_name, res) {
            return Some(clause);
        }
        if is_pure_hir_op(instruction.op)
            && !matches!(instruction.op, Op::Return | Op::Load | Op::Store | Op::Phi)
            && !expr_uses_call_in_clause(expressions, instruction)
            && let Some(rhs_expr) = insn_rhs_expr(expressions, addr, instruction)
        {
            return Some(ForClause {
                target: res,
                op: ForAssignOp::Assign,
                value: rhs_expr,
            });
        }
    }
    let ov = instruction.format_override.as_deref()?;
    let body = ov.trim().strip_suffix(';')?;
    let bytes = body.as_bytes();
    let mut depth = 0usize;
    for i in 1..bytes.len().saturating_sub(2) {
        match bytes[i] {
            b'(' | b'[' => depth += 1,
            b')' | b']' => depth = depth.saturating_sub(1),
            b' ' if depth == 0 && bytes.get(i..i + 3) == Some(b" = ") => {
                let lhs = body[..i].trim();
                let rhs = body[i + 3..].trim();
                if !is_valid_latch_var_name(lhs) || rhs.contains(';') || rhs.contains('?') {
                    return None;
                }
                let target_id = expressions.len();
                expressions.push(HirExpression {
                    address: addr,
                    ty: TypeFact::Unknown,
                    kind: ExpressionKind::Variable {
                        name: lhs.to_owned(),
                        space: zeus_ir::Space::Temp,
                        offset: 0,
                        version: 0,
                        bits: 64,
                    },
                    format_override: None,
                });
                let val_id = expressions.len();
                expressions.push(HirExpression {
                    address: addr,
                    ty: TypeFact::Unknown,
                    kind: ExpressionKind::Constant { value: 0 },
                    format_override: Some(rhs.to_owned()),
                });
                return Some(ForClause {
                    target: target_id,
                    op: ForAssignOp::Assign,
                    value: val_id,
                });
            }
            _ => {}
        }
    }
    None
}

pub(super) fn expr_uses_call_in_clause(
    expressions: &[HirExpression],
    instruction: &Instruction,
) -> bool {
    matches!(instruction.op, Op::Call | Op::CallInd)
        || instruction.operands.iter().any(|&id| {
            expressions
                .get(id)
                .is_some_and(|e| matches!(e.kind, ExpressionKind::Call { .. }))
        })
}

pub(super) fn lift_while_latch_to_for(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
) -> bool {
    let eidx = EventIndex::build(events);
    let mut any_changed = false;
    let mut i = 0usize;
    while i < events.len() {
        let test = match &events[i].kind {
            EventKind::Open(Region::While { test }) if is_const_one_pred(expressions, test) => {
                test.clone()
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let Some(c) = eidx.open_to_close[i] else {
            i += 1;
            continue;
        };
        if c < i + 4 {
            i += 1;
            continue;
        }
        let base_indent = events[i].indent;
        let Some(latch_label) = events[c - 2].label() else {
            i += 1;
            continue;
        };
        let EventKind::Statement(StatementKind::Instruction {
            instruction: latch_insn,
        }) = &events[c - 1].kind
        else {
            i += 1;
            continue;
        };
        if events[c - 1].indent != base_indent + 1
            || events[c - 1].terminates()
            || matches!(latch_insn.op, Op::Call | Op::CallInd | Op::Phi | Op::Store)
        {
            i += 1;
            continue;
        }
        let Some(sites) = eidx.goto_sites.get(&latch_label) else {
            i += 1;
            continue;
        };
        if sites.is_empty() || !sites.iter().all(|&idx| idx > i && idx < c - 2) {
            i += 1;
            continue;
        }
        // Scan body (i+1..c-2) for loop nesting: every goto to latch_label and every existing
        // unnested Continue must satisfy strict soundness preconditions.
        let latch_text = crate::hir::printer::render_instruction(expressions, latch_insn);
        let mut loop_depth = 0usize;
        let mut unsafe_body = false;
        let mut goto_site_set = BTreeSet::new();
        let mut redundant_preceding_latches: Vec<usize> = Vec::new();
        for idx in i + 1..c - 2 {
            match &events[idx].kind {
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                    loop_depth += 1;
                }
                EventKind::Close(_) => {
                    loop_depth = loop_depth.saturating_sub(1);
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Block(t),
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Block(t),
                        ..
                    },
                ) if *t == latch_label => {
                    if loop_depth > 0 {
                        unsafe_body = true;
                        break;
                    }
                    goto_site_set.insert(idx);
                }
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue,
                }) if loop_depth == 0 => {
                    if idx > i + 1
                        && events[idx - 1].indent == events[idx].indent
                        && let EventKind::Statement(StatementKind::Instruction {
                            instruction: prev_insn,
                        }) = &events[idx - 1].kind
                        && crate::hir::printer::render_instruction(expressions, prev_insn)
                            == latch_text
                    {
                        redundant_preceding_latches.push(idx - 1);
                    } else {
                        unsafe_body = true;
                        break;
                    }
                }
                EventKind::Statement(StatementKind::ConditionalJump {
                    jump: Jump::Continue,
                    ..
                }) if loop_depth == 0 => {
                    unsafe_body = true;
                    break;
                }
                _ => {}
            }
        }
        if unsafe_body || goto_site_set.len() != sites.len() {
            i += 1;
            continue;
        }
        let latch_addr = events[c - 1].address;
        let latch_clone = latch_insn.clone();
        let Some(step_clause) = build_latch_for_clause(expressions, latch_addr, &latch_clone)
        else {
            i += 1;
            continue;
        };
        let dummy_zero = expressions.len();
        expressions.push(HirExpression {
            address: events[i].address,
            ty: TypeFact::Unknown,
            kind: ExpressionKind::Constant { value: 0 },
            format_override: None,
        });
        events[i].kind = EventKind::Open(Region::For {
            init: ForClause {
                target: dummy_zero,
                op: ForAssignOp::Nop,
                value: dummy_zero,
            },
            test,
            step: step_clause,
        });
        for js in goto_site_set {
            match &mut events[js].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Continue;
                }
                _ => {}
            }
        }
        let mut to_remove: BTreeSet<usize> = redundant_preceding_latches.into_iter().collect();
        to_remove.insert(c - 2);
        to_remove.insert(c - 1);
        remove(events, &to_remove);
        any_changed = true;
        // Rebuild index lazily only if another loop follows, by breaking and restarting next iteration.
        break;
    }
    any_changed
}

pub(super) fn normalize_labeled_do_while_latch(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    let eidx = EventIndex::build(events);
    let mut i = 0usize;
    while i < events.len() {
        let Some(c) = eidx.open_to_close[i] else {
            i += 1;
            continue;
        };
        let is_while_one = matches!(
            &events[i].kind,
            EventKind::Open(Region::While { test }) if is_const_one_pred(expressions, test)
        );
        if !is_while_one || c <= i + 2 {
            i += 1;
            continue;
        }
        let base_indent = events[i].indent;
        let latch_match: Option<(usize, usize, Predicate)> = if c >= i + 6
            && let Some(lbl) = events[c - 5].label()
            && events[c - 4].indent == base_indent + 1
            && let EventKind::Open(Region::If { test }) = &events[c - 4].kind
            && let EventKind::Statement(StatementKind::Jump { jump: j_in }) = &events[c - 3].kind
            && matches!(events[c - 2].kind, EventKind::Close(None))
            && let EventKind::Statement(StatementKind::Jump { jump: j_out }) = &events[c - 1].kind
            && ((*j_in == Jump::Continue && *j_out == Jump::Break)
                || (*j_in == Jump::Break && *j_out == Jump::Continue))
        {
            let cont_cond = if *j_in == Jump::Continue {
                test.clone()
            } else {
                invert(expressions, events[c - 4].address, test.clone())
            };
            Some((c - 5, lbl, cont_cond))
        } else if c >= i + 4
            && let Some(lbl) = events[c - 3].label()
            && events[c - 2].indent == base_indent + 1
            && events[c - 1].indent == base_indent + 1
            && let EventKind::Statement(StatementKind::ConditionalJump {
                test,
                jump: Jump::Continue,
            }) = &events[c - 2].kind
            && matches!(
                events[c - 1].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
        {
            Some((c - 3, lbl, test.clone()))
        } else if c >= i + 3
            && let Some(lbl) = events[c - 2].label()
            && events[c - 1].indent == base_indent + 1
            && let EventKind::Statement(StatementKind::ConditionalJump {
                test,
                jump: Jump::Break,
            }) = &events[c - 1].kind
        {
            let cond = invert(expressions, events[c - 1].address, test.clone());
            Some((c - 2, lbl, cond))
        } else {
            None
        };
        let Some((latch_pos, latch_lbl, cont_cond)) = latch_match else {
            i += 1;
            continue;
        };
        let sites_ok = eidx
            .goto_sites
            .get(&latch_lbl)
            .is_none_or(|sites| sites.iter().all(|&idx| idx > i && idx < latch_pos));
        if !sites_ok {
            i += 1;
            continue;
        }
        let mut loop_depth = 0usize;
        let mut unsafe_body = false;
        let mut goto_site_set = BTreeSet::new();
        for (idx, ev) in events.iter().enumerate().take(latch_pos).skip(i + 1) {
            match &ev.kind {
                EventKind::Open(Region::While { .. } | Region::For { .. } | Region::DoWhile) => {
                    loop_depth += 1;
                }
                EventKind::Close(_) => {
                    loop_depth = loop_depth.saturating_sub(1);
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Block(t),
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Block(t),
                        ..
                    },
                ) if *t == latch_lbl => {
                    if loop_depth > 0 {
                        unsafe_body = true;
                        break;
                    }
                    goto_site_set.insert(idx);
                }
                EventKind::Statement(
                    StatementKind::Jump {
                        jump: Jump::Continue,
                    }
                    | StatementKind::ConditionalJump {
                        jump: Jump::Continue,
                        ..
                    },
                ) if loop_depth == 0 => {
                    unsafe_body = true;
                    break;
                }
                _ => {}
            }
        }
        if unsafe_body {
            i += 1;
            continue;
        }
        let expected_len = eidx.goto_sites.get(&latch_lbl).map_or(0, Vec::len);
        if goto_site_set.len() != expected_len {
            i += 1;
            continue;
        }
        events[i].kind = EventKind::Open(Region::DoWhile);
        events[c].kind = EventKind::Close(Some(cont_cond));
        for js in goto_site_set {
            match &mut events[js].kind {
                EventKind::Statement(StatementKind::Jump { jump })
                | EventKind::Statement(StatementKind::ConditionalJump { jump, .. }) => {
                    *jump = Jump::Continue;
                }
                _ => {}
            }
        }
        let to_remove: BTreeSet<usize> = (latch_pos..c).collect();
        remove(events, &to_remove);
        return true;
    }
    false
}

pub(super) fn lift_for_loops(events: &mut Vec<Event>, expressions: &mut Vec<HirExpression>) {
    let mut i = 0;
    while i + 1 < events.len() {
        let Some(close_idx) = (matches!(events[i + 1].kind, EventKind::Open(Region::While { .. }))
            && events[i].indent == events[i + 1].indent)
            .then(|| find_matching_close(events, i + 1))
            .flatten()
        else {
            i += 1;
            continue;
        };
        if close_idx <= i + 2 {
            i += 1;
            continue;
        }
        let Some((init_lhs, target_id, init_addr, init_insn)) = (match &events[i].kind {
            EventKind::Statement(StatementKind::Instruction { instruction })
                if instruction.format_override.is_none()
                    && is_pure_hir_op(instruction.op)
                    && instruction.result.is_some() =>
            {
                let res = instruction.result.unwrap();
                expr_var_name(expressions, res)
                    .map(|lhs| (lhs.to_owned(), res, events[i].address, instruction.clone()))
            }
            _ => None,
        }) else {
            i += 1;
            continue;
        };
        let test = match &events[i + 1].kind {
            EventKind::Open(Region::While { test })
                if predicate_uses_var(expressions, test, &init_lhs) =>
            {
                test.clone()
            }
            _ => {
                i += 1;
                continue;
            }
        };
        let step_idx = close_idx - 1;
        let Some(step_clause) = (if events[step_idx].indent == events[i + 1].indent + 1
            && let EventKind::Statement(StatementKind::Instruction { instruction }) =
                &events[step_idx].kind
        {
            step_clause_for_insn(expressions, instruction, &init_lhs, target_id)
        } else {
            None
        }) else {
            i += 1;
            continue;
        };
        let body_mutates_or_continues = events[i + 2..step_idx].iter().any(|ev| match &ev.kind {
            EventKind::Statement(StatementKind::Jump {
                jump: Jump::Continue,
            })
            | EventKind::Statement(StatementKind::ConditionalJump {
                jump: Jump::Continue,
                ..
            }) => true,
            EventKind::Statement(StatementKind::Instruction { instruction }) => instruction
                .result
                .is_some_and(|r| expr_var_name(expressions, r) == Some(init_lhs.as_str())),
            _ => false,
        });
        if body_mutates_or_continues {
            i += 1;
            continue;
        }
        let Some(init_rhs) = insn_rhs_expr(expressions, init_addr, &init_insn) else {
            i += 1;
            continue;
        };
        events[i + 1].kind = EventKind::Open(Region::For {
            init: ForClause {
                target: target_id,
                op: ForAssignOp::Assign,
                value: init_rhs,
            },
            test,
            step: step_clause,
        });
        events.remove(step_idx);
        events.remove(i);
    }
}

/// Duplicates short (`<= 3` statements + `continue;` / `break;` / implicit loop-close),
/// cast-free loop/switch tails into scope-equivalent `goto` sites.
pub(super) fn duplicate_trivial_loop_tails(
    events: &mut Vec<Event>,
    expressions: &[HirExpression],
) -> bool {
    #[derive(Clone, Copy)]
    enum TailKind {
        Continue(usize),
        Break(usize),
        Return,
    }

    let eidx = EventIndex::build(events);
    let scopes = breakable_scopes_at(events);
    for start in 0..events.len() {
        let Some(label) = events[start].label() else {
            continue;
        };
        let Some(all_sites_ref) = eidx.goto_sites.get(&label) else {
            continue;
        };
        let site_count = all_sites_ref.len();
        if site_count == 0 || site_count > 12 {
            continue;
        }
        let Some(first_body) = events.get(start + 1) else {
            continue;
        };
        let body_indent = first_body.indent;

        let max_offset = if site_count <= 4 { 6 } else { 4 };
        let mut matched: Option<(TailKind, usize, Vec<Event>)> = None;
        for offset in 0..max_offset {
            let idx = start + 1 + offset;
            if idx >= events.len() {
                break;
            }
            let ev = &events[idx];
            if offset > 0
                && matches!(ev.kind, EventKind::Close(None))
                && let Some(loop_open) = eidx.close_to_open[idx]
                && matches!(
                    events[loop_open].kind,
                    EventKind::Open(Region::While { .. } | Region::For { .. })
                )
            {
                let mut tpl = events[start + 1..idx].to_vec();
                tpl.push(Event::new(
                    ev.address,
                    body_indent,
                    EventKind::Statement(StatementKind::Jump {
                        jump: Jump::Continue,
                    }),
                ));
                matched = Some((TailKind::Continue(loop_open), idx - 1, tpl));
                break;
            }
            if ev.indent != body_indent {
                break;
            }
            if matches!(
                ev.kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue
                })
            ) {
                if let Some(target_loop) = scopes[start].0 {
                    matched = Some((
                        TailKind::Continue(target_loop),
                        idx,
                        events[start + 1..=idx].to_vec(),
                    ));
                }
                break;
            }
            if matches!(
                ev.kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            ) {
                if let Some(target_brk) = scopes[start].1 {
                    matched = Some((
                        TailKind::Break(target_brk),
                        idx,
                        events[start + 1..=idx].to_vec(),
                    ));
                }
                break;
            }
            if offset < 5
                && site_count <= 6
                && matches!(
                    ev.kind,
                    EventKind::Statement(StatementKind::Instruction {
                        instruction: Instruction { op: Op::Return, .. }
                    })
                )
            {
                matched = Some((TailKind::Return, idx, events[start + 1..=idx].to_vec()));
                break;
            }
            if !matches!(ev.kind, EventKind::Statement(_))
                || ev.label().is_some()
                || ev.goto().is_some()
                || ev.terminates()
                || matches!(
                    ev.kind,
                    EventKind::Statement(StatementKind::ConditionalJump { .. })
                )
            {
                break;
            }
        }
        let Some((tail_kind, end, tail_template)) = matched else {
            continue;
        };
        if count_events_casts(&tail_template, expressions) > 0 {
            continue;
        }
        let all_sites: Vec<usize> = all_sites_ref.clone();
        let mut eligible_sites: Vec<usize> = all_sites
            .iter()
            .copied()
            .filter(|&s| {
                if (start..=end).contains(&s) {
                    return false;
                }
                let matches_target = matches!(
                    events[s].kind,
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: Jump::Block(t)
                        } | StatementKind::ConditionalJump {
                            jump: Jump::Block(t),
                            ..
                        }
                    ) if t == label
                );
                if !matches_target {
                    return false;
                }
                match tail_kind {
                    TailKind::Continue(tl) => scopes[s].0.is_some_and(|cl| {
                        cont_scopes_equiv(events, expressions, &eidx, &scopes, cl, tl)
                    }),
                    TailKind::Break(tb) => scopes[s].1.is_some_and(|cb| {
                        break_scopes_equiv(events, expressions, &eidx, &scopes, cb, tb)
                    }),
                    TailKind::Return => true,
                }
            })
            .collect();
        if eligible_sites.is_empty() {
            continue;
        }

        let all_inlined = eligible_sites.len() == all_sites.len()
            && !all_sites.iter().any(|&s| (start..=end).contains(&s));
        if all_inlined {
            let drop_original = prev_event_terminates_ex(events, Some(expressions), start);
            let removed_count = if drop_original {
                events.drain(start..=end);
                end - start + 1
            } else {
                events.remove(start);
                1
            };
            for site in &mut eligible_sites {
                if *site > start {
                    *site -= removed_count;
                }
            }
        }
        eligible_sites.sort_unstable();
        for site in eligible_sites.into_iter().rev() {
            let site_indent = events[site].indent;
            let site_addr = events[site].address;
            match &events[site].kind {
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Block(_),
                }) => {
                    let expanded = tail_template.iter().cloned().map(|mut ev| {
                        ev.indent = site_indent;
                        ev
                    });
                    events.splice(site..=site, expanded);
                }
                EventKind::Statement(StatementKind::ConditionalJump { test, .. }) => {
                    let test = test.clone();
                    if tail_template.len() == 1
                        && let EventKind::Statement(StatementKind::Jump { jump }) =
                            tail_template[0].kind
                    {
                        events[site] = Event::new(
                            site_addr,
                            site_indent,
                            EventKind::Statement(StatementKind::ConditionalJump { test, jump }),
                        );
                    } else {
                        let body = tail_template.iter().cloned().map(|mut ev| {
                            ev.indent = site_indent + 1;
                            ev
                        });
                        let replacement = std::iter::once(Event::new(
                            site_addr,
                            site_indent,
                            EventKind::Open(Region::If { test }),
                        ))
                        .chain(body)
                        .chain(std::iter::once(Event::new(
                            site_addr,
                            site_indent,
                            EventKind::Close(None),
                        )));
                        events.splice(site..=site, replacement);
                    }
                }
                _ => {}
            }
        }
        return true;
    }
    false
}

pub(super) fn normalize_bottom_tested_while(
    events: &mut Vec<Event>,
    expressions: &mut Vec<HirExpression>,
    invert: &mut impl FnMut(&mut Vec<HirExpression>, u64, Predicate) -> Predicate,
) -> bool {
    let eidx = EventIndex::build(events);
    for open_idx in 0..events.len() {
        let EventKind::Open(Region::While { test }) = &events[open_idx].kind else {
            continue;
        };
        if !crate::sailr::is_const_one(expressions, test.expression) {
            continue;
        }
        let Some(close_idx) = eidx.open_to_close[open_idx] else {
            continue;
        };
        let loop_indent = events[open_idx].indent;
        let tail_match = if close_idx > open_idx + 1
            && events[close_idx - 1].indent == loop_indent + 1
            && let EventKind::Statement(StatementKind::ConditionalJump {
                test: exit_test,
                jump: Jump::Break,
            }) = &events[close_idx - 1].kind
        {
            Some((
                close_idx - 1,
                exit_test.clone(),
                events[close_idx - 1].address,
                true,
            ))
        } else if close_idx > open_idx + 3
            && events[close_idx - 3].indent == loop_indent + 1
            && let EventKind::Open(Region::If { test: exit_test }) = &events[close_idx - 3].kind
            && matches!(
                events[close_idx - 2].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
            && matches!(events[close_idx - 1].kind, EventKind::Close(None))
        {
            Some((
                close_idx - 3,
                exit_test.clone(),
                events[close_idx - 3].address,
                true,
            ))
        } else if close_idx > open_idx + 2
            && events[close_idx - 1].indent == loop_indent + 1
            && matches!(
                events[close_idx - 1].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
            && events[close_idx - 2].indent == loop_indent + 1
            && let EventKind::Statement(StatementKind::ConditionalJump {
                test: cont_test,
                jump: Jump::Continue,
            }) = &events[close_idx - 2].kind
        {
            Some((
                close_idx - 2,
                cont_test.clone(),
                events[close_idx - 2].address,
                false,
            ))
        } else if close_idx > open_idx + 4
            && events[close_idx - 1].indent == loop_indent + 1
            && matches!(
                events[close_idx - 1].kind,
                EventKind::Statement(StatementKind::Jump { jump: Jump::Break })
            )
            && events[close_idx - 4].indent == loop_indent + 1
            && let EventKind::Open(Region::If { test: cont_test }) = &events[close_idx - 4].kind
            && matches!(
                events[close_idx - 3].kind,
                EventKind::Statement(StatementKind::Jump {
                    jump: Jump::Continue
                })
            )
            && matches!(events[close_idx - 2].kind, EventKind::Close(None))
        {
            Some((
                close_idx - 4,
                cont_test.clone(),
                events[close_idx - 4].address,
                false,
            ))
        } else {
            None
        };
        let Some((tail_start, pred_test, exit_addr, need_invert)) = tail_match else {
            continue;
        };
        if tail_start <= open_idx + 1 {
            continue;
        }
        if !need_invert {
            let mut loop_depth = 0usize;
            let mut has_body_continue = false;
            for ev in &events[open_idx + 1..tail_start] {
                match &ev.kind {
                    EventKind::Open(
                        Region::While { .. } | Region::For { .. } | Region::DoWhile,
                    ) => loop_depth += 1,
                    EventKind::Close(_) => loop_depth = loop_depth.saturating_sub(1),
                    EventKind::Statement(
                        StatementKind::Jump {
                            jump: Jump::Continue,
                        }
                        | StatementKind::ConditionalJump {
                            jump: Jump::Continue,
                            ..
                        },
                    ) if loop_depth == 0 => {
                        has_body_continue = true;
                        break;
                    }
                    _ => {}
                }
            }
            if has_body_continue {
                continue;
            }
        }
        let cont_test = if need_invert {
            invert(expressions, exit_addr, pred_test)
        } else {
            pred_test
        };
        events[open_idx].kind = EventKind::Open(Region::DoWhile);
        events[close_idx].kind = EventKind::Close(Some(cont_test));
        events.drain(tail_start..close_idx);
        return true;
    }
    false
}
